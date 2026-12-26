// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IArbSys {
    function sendTxToL1(address destination, bytes calldata data) external payable returns (uint256);
}

/**
 * @title PenumbraV2BridgeVaultV2
 * @notice Permissionless, storage-proof-friendly deposit & withdrawal vault for Penumbra v2.
 *
 * Key upgrades over V1:
 *  - Permissionless ERC-20 / BEP-20 deposits (no allowlist revert).
 *  - Fee-on-transfer and non-standard ERC-20 safety (USDT etc.) via balanceBefore/After delta
 *    and low-level transferFrom return check.
 *  - Immutable per-token decimals lock on first deposit so a malicious token cannot flip decimals.
 *  - Explicit on-chain `depositCommitments[nonce]` mapping (slot 4) for O(1) EIP-1186 / ICS-23 /
 *    Substrate child-trie storage proofs.
 *  - Arbitrum Outbox hook: on chainId 421614/42161 emits an `ArbSys.sendTxToL1` message so deposits
 *    are provable with a compact binary Keccak Merkle branch against `AssertionConfirmed.sendRoot`.
 */
contract PenumbraV2BridgeVaultV2 {
    // Explicit storage layout (verified with `solc --storage-layout`):
    // slot 0: guardian
    address public guardian;
    // slot 1: latestQmdbRoot
    bytes32 public latestQmdbRoot;
    // slot 2: latestPenumbraHeight (u64) | depositNonce (u64)
    uint64 public latestPenumbraHeight;
    uint64 public depositNonce;
    // slot 3: executedWithdrawals
    mapping(uint64 => bool) public executedWithdrawals;
    // slot 4: depositCommitments  <-- VAULT_V2_DEPOSIT_COMMITMENTS_SLOT = 4
    mapping(uint64 => bytes32) public depositCommitments;
    // slot 5: lockedTokenDecimals
    mapping(address => uint8) public lockedTokenDecimals;
    // slot 6: tokenDecimalsLocked
    mapping(address => bool) public tokenDecimalsLocked;
    // slot 7: _reentrancyStatus (1 = unlocked, 2 = locked); appended after slot 6 so slot 4 never shifts!
    uint256 private _reentrancyStatus;
    // slot 8: pendingGuardian (20B, 2-step rotation) + paused (1B, emergency circuit breaker)
    address public pendingGuardian;
    bool public paused;

    event ShieldedDeposit(
        uint256 indexed chainId,
        address indexed token,
        address indexed sender,
        uint256 amount,
        bytes32 recipientPqAddr,
        uint64 nonce
    );

    event ShieldedDepositV2(
        uint256 indexed chainId,
        address indexed token,
        address indexed sender,
        uint256 amount,
        uint8 decimals,
        bytes32 recipientPqAddr,
        uint64 nonce
    );

    event QmdbRootUpdated(uint64 indexed penumbraHeight, bytes32 indexed qmdbRoot);

    event ShieldedWithdrawalReleased(
        uint64 indexed sequence,
        address indexed token,
        address indexed recipient,
        uint256 amount,
        bytes32 qmdbRoot
    );

    error OnlyGuardian();
    error OnlyPendingGuardian();
    error ContractPaused();
    error ZeroAmount();
    error ZeroRecipient();
    error ZeroRoot();
    error StaleHeight();
    error InvalidDecimals();
    error WithdrawalAlreadyExecuted();
    error TransferFailed();
    error Reentrancy();
    error UseDepositNative();

    modifier onlyGuardian() {
        if (msg.sender != guardian) revert OnlyGuardian();
        _;
    }

    modifier whenNotPaused() {
        if (paused) revert ContractPaused();
        _;
    }

    modifier nonReentrant() {
        if (_reentrancyStatus == 2) revert Reentrancy();
        _reentrancyStatus = 2;
        _;
        _reentrancyStatus = 1;
    }

    constructor(address _guardian) {
        guardian = _guardian == address(0) ? msg.sender : _guardian;
        _reentrancyStatus = 1;
    }

    function transferGuardian(address nextGuardian) external onlyGuardian {
        if (nextGuardian == address(0)) revert ZeroRecipient();
        pendingGuardian = nextGuardian;
    }

    function acceptGuardian() external {
        if (msg.sender != pendingGuardian) revert OnlyPendingGuardian();
        guardian = pendingGuardian;
        pendingGuardian = address(0);
    }

    function setPaused(bool _paused) external onlyGuardian {
        paused = _paused;
    }

    function _balanceOf(address token, address owner) internal view returns (uint256) {
        if (token.code.length == 0) revert TransferFailed();
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSelector(0x70a08231, owner));
        if (!ok || ret.length < 32) revert TransferFailed();
        return abi.decode(ret, (uint256));
    }

    function _safeTransferFrom(address token, address from, address to, uint256 amount) internal {
        if (token.code.length == 0) revert TransferFailed();
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(0x23b872dd, from, to, amount));
        if (!ok || (ret.length > 0 && !abi.decode(ret, (bool)))) revert TransferFailed();
    }

    function _safeTransfer(address token, address to, uint256 amount) internal {
        if (token.code.length == 0) revert TransferFailed();
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(0xa9059cbb, to, amount));
        if (!ok || (ret.length > 0 && !abi.decode(ret, (bool)))) revert TransferFailed();
    }

    function _lockAndGetDecimals(address token) internal returns (uint8 dec) {
        if (tokenDecimalsLocked[token]) {
            return lockedTokenDecimals[token];
        }
        if (token.code.length == 0) revert TransferFailed();
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSelector(0x313ce567));
        if (!ok || ret.length < 32) revert InvalidDecimals();
        uint256 raw = abi.decode(ret, (uint256));
        if (raw > 18) revert InvalidDecimals();
        dec = uint8(raw);
        lockedTokenDecimals[token] = dec;
        tokenDecimalsLocked[token] = true;
    }

    function _recordDeposit(
        address token,
        uint256 received,
        uint8 dec,
        bytes32 recipientPqAddr
    ) internal returns (uint64 nonce) {
        if (received == 0) revert ZeroAmount();
        if (recipientPqAddr == bytes32(0)) revert ZeroRecipient();
        nonce = ++depositNonce;
        bytes memory encoded = abi.encode(
            block.chainid,
            token,
            msg.sender,
            received,
            uint256(dec),
            recipientPqAddr,
            nonce
        );
        depositCommitments[nonce] = keccak256(encoded);
        emit ShieldedDeposit(block.chainid, token, msg.sender, received, recipientPqAddr, nonce);
        emit ShieldedDepositV2(block.chainid, token, msg.sender, received, dec, recipientPqAddr, nonce);
        if (block.chainid == 421614 || block.chainid == 42161) {
            IArbSys(address(0x64)).sendTxToL1(address(this), encoded);
        }
    }

    /**
     * @notice Deposit native coin (BNB on BSC, ETH on Base/Arbitrum/Ethereum, INJ, PAS).
     */
    function depositNative(bytes32 recipientPqAddr) external payable nonReentrant whenNotPaused returns (uint64 nonce) {
        return _recordDeposit(address(0), msg.value, 18, recipientPqAddr);
    }

    /**
     * @notice Permissionlessly deposit any ERC-20 / BEP-20 token (fee-on-transfer safe).
     */
    function depositErc20(address token, uint256 amount, bytes32 recipientPqAddr) external nonReentrant whenNotPaused returns (uint64 nonce) {
        if (token == address(0)) revert ZeroRecipient();
        if (amount == 0) revert ZeroAmount();
        if (recipientPqAddr == bytes32(0)) revert ZeroRecipient();
        uint8 dec = _lockAndGetDecimals(token);
        uint256 beforeBal = _balanceOf(token, address(this));
        _safeTransferFrom(token, msg.sender, address(this), amount);
        uint256 afterBal = _balanceOf(token, address(this));
        if (afterBal <= beforeBal) revert ZeroAmount();
        return _recordDeposit(token, afterBal - beforeBal, dec, recipientPqAddr);
    }

    function updateQmdbRoot(uint64 penumbraHeight, bytes32 qmdbRoot) external onlyGuardian {
        if (qmdbRoot == bytes32(0)) revert ZeroRoot();
        if (penumbraHeight < latestPenumbraHeight || (penumbraHeight == latestPenumbraHeight && qmdbRoot != latestQmdbRoot)) {
            revert StaleHeight();
        }
        latestPenumbraHeight = penumbraHeight;
        latestQmdbRoot = qmdbRoot;
        emit QmdbRootUpdated(penumbraHeight, qmdbRoot);
    }

    function releaseWithdrawal(
        uint64 sequence,
        address token,
        address payable recipient,
        uint256 amount,
        bytes32 qmdbRoot
    ) external onlyGuardian nonReentrant whenNotPaused {
        if (executedWithdrawals[sequence]) revert WithdrawalAlreadyExecuted();
        if (recipient == address(0)) revert ZeroRecipient();
        if (amount == 0) revert ZeroAmount();
        if (qmdbRoot == bytes32(0)) revert ZeroRoot();
        require(qmdbRoot == latestQmdbRoot, "root mismatch");
        executedWithdrawals[sequence] = true;

        if (token == address(0)) {
            (bool ok, ) = recipient.call{value: amount}("");
            if (!ok) revert TransferFailed();
        } else {
            _safeTransfer(token, recipient, amount);
        }
        emit ShieldedWithdrawalReleased(sequence, token, recipient, amount, qmdbRoot);
    }

    receive() external payable {
        revert UseDepositNative();
    }
}
