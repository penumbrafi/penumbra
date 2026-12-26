// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
}

/**
 * @title PenumbraV2BridgeVault (DEPRECATED — use PenumbraV2BridgeVaultV2)
 * @notice Minimal, auditable EVM deposit & withdrawal vault for Penumbra v2
 *         (deployed first on BNB Smart Chain Testnet chainId=97; identical
 *         bytecode deploys cleanly to Base Sepolia, Arbitrum Sepolia, and Ethereum Sepolia).
 *
 * Inbound:
 *   Users call `depositNative(recipientPqAddr)` or `depositErc20(token, amount, recipientPqAddr)`.
 *   `pd` verifies the finalized receipt (`eth_getTransactionReceipt` + `eth_blockNumber`) and
 *   mints shielded assets inside `penumbra-2` once > 2/3 validator stake attests.
 *
 * Outbound:
 *   Penumbra validators post the finalized QMDB BLAKE3 MMR root via `updateQmdbRoot`, and
 *   release funds via `releaseWithdrawal` guarded by sequence replay protection.
 */
contract PenumbraV2BridgeVault {
    address public guardian;
    bytes32 public latestQmdbRoot;
    uint64 public latestPenumbraHeight;
    uint64 public depositNonce;

    mapping(address => bool) public allowedTokens;
    mapping(uint64 => bool) public executedWithdrawals;
    uint256 private _reentrancyStatus;

    event ShieldedDeposit(
        uint256 indexed chainId,
        address indexed token,
        address indexed sender,
        uint256 amount,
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
    error ZeroAmount();
    error ZeroRecipient();
    error TokenNotAllowed();
    error WithdrawalAlreadyExecuted();
    error TransferFailed();
    error Reentrancy();
    error ZeroRoot();
    error UseDepositNative();

    modifier onlyGuardian() {
        if (msg.sender != guardian) revert OnlyGuardian();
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

    function setAllowedToken(address token, bool allowed) external onlyGuardian {
        allowedTokens[token] = allowed;
    }

    function transferGuardian(address nextGuardian) external onlyGuardian {
        if (nextGuardian == address(0)) revert ZeroRecipient();
        guardian = nextGuardian;
    }

    /**
     * @notice Deposit native coin (BNB on BSC, ETH on Base/Arbitrum/Ethereum) into Penumbra v2.
     */
    function depositNative(bytes32 recipientPqAddr) external payable nonReentrant returns (uint64 nonce) {
        if (msg.value == 0) revert ZeroAmount();
        if (recipientPqAddr == bytes32(0)) revert ZeroRecipient();
        nonce = ++depositNonce;
        emit ShieldedDeposit(block.chainid, address(0), msg.sender, msg.value, recipientPqAddr, nonce);
    }

    /**
     * @notice Deposit an allowlisted ERC-20 (fee-on-transfer & non-standard safe).
     */
    function depositErc20(address token, uint256 amount, bytes32 recipientPqAddr) external nonReentrant returns (uint64 nonce) {
        if (!allowedTokens[token]) revert TokenNotAllowed();
        if (amount == 0) revert ZeroAmount();
        if (recipientPqAddr == bytes32(0)) revert ZeroRecipient();
        uint256 beforeBal = _balanceOf(token, address(this));
        _safeTransferFrom(token, msg.sender, address(this), amount);
        uint256 afterBal = _balanceOf(token, address(this));
        if (afterBal <= beforeBal) revert ZeroAmount();
        uint256 received = afterBal - beforeBal;
        nonce = ++depositNonce;
        emit ShieldedDeposit(block.chainid, token, msg.sender, received, recipientPqAddr, nonce);
    }

    /**
     * @notice Commit the latest Simplex-finalized Penumbra v2 QMDB BLAKE3 MMR root.
     */
    function updateQmdbRoot(uint64 penumbraHeight, bytes32 qmdbRoot) external onlyGuardian {
        if (qmdbRoot == bytes32(0)) revert ZeroRoot();
        require(penumbraHeight > latestPenumbraHeight || (penumbraHeight == latestPenumbraHeight && qmdbRoot == latestQmdbRoot), "stale height");
        latestPenumbraHeight = penumbraHeight;
        latestQmdbRoot = qmdbRoot;
        emit QmdbRootUpdated(penumbraHeight, qmdbRoot);
    }

    /**
     * @notice Release a Penumbra v2 outbound withdrawal backed by `latestQmdbRoot`.
     */
    function releaseWithdrawal(
        uint64 sequence,
        address token,
        address payable recipient,
        uint256 amount,
        bytes32 qmdbRoot
    ) external onlyGuardian nonReentrant {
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

    receive() external payable nonReentrant {
        revert UseDepositNative();
    }
}
