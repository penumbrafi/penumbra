// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IArbSysOrVaultV2 {
    function depositErc20(address token, uint256 amount, bytes32 recipientPqAddr) external returns (uint64 nonce);
}

/**
 * @title PenumbraWrappedUM (V2 — Hardened)
 * @notice Minimal, non-upgradeable 6-decimal ERC-20 representation of Penumbra `UM` (`upenumbra`)
 *         on EVM / Polkadot Hub counterparty chains with defense-in-depth security controls:
 *
 *  - `vault` is immutable and points to the chain's existing `PenumbraV2BridgeVaultV2`.
 *  - Role separation:
 *      * `guardian` (cold admin, 2-step rotation via `proposeGuardian`/`acceptGuardian`) controls
 *        `setMinter`, `setMintRateLimit`, `pause`/`unpause`, and `burnVaultEscrow`.
 *      * `minter` (rate-limited hot relayer EOA OR on-chain PQ Simplex verifier contract) updates
 *        monotonic QMDB roots and executes 1:1 `mintFromPenumbra` packets.
 *  - Strict root binding: `mintFromPenumbra` NEVER overwrites `latestQmdbRoot` inline; the root
 *    must first be committed via monotonic `updateQmdbRoot(penumbraHeight, qmdbRoot)`.
 *  - Rolling-window mint rate limit circuit breaker (`mintCapPerWindow` / `rateWindowSeconds`).
 *  - Emergency circuit breaker (`pause` / `unpause`) halting `mintFromPenumbra` and `bridgeToPenumbra`.
 *  - Inbound `wUM -> UM`: 1-tx `bridgeToPenumbra(amount, recipientPqAddr)` writes Vault V2 slot 4
 *    (`depositCommitments[nonce]`) and emits `ShieldedDepositV2`, proven by Penumbra light clients.
 */
contract PenumbraWrappedUM {
    string public constant name = "Wrapped Penumbra";
    string public constant symbol = "wUM";
    uint8 public constant decimals = 6;

    address public immutable vault;
    address public guardian;
    address public pendingGuardian;
    address public minter;
    bool public paused;

    uint64 public latestPenumbraHeight;
    bytes32 public latestQmdbRoot;

    uint256 public mintCapPerWindow;
    uint64 public rateWindowSeconds;
    uint64 public windowStart;
    uint256 public mintedInWindow;

    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(uint64 => bool) public executedMints;

    /// Bounded ring window of committed historical Penumbra QMDB roots for out-of-order settlement.
    uint64 public constant MAX_ROOT_HISTORY = 256;
    mapping(uint256 => uint64) public rootHistoryHeight;
    mapping(uint256 => bytes32) public rootHistoryValue;
    mapping(bytes32 => uint256) public committedRootMaxHeight;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    event GuardianProposed(address indexed currentGuardian, address indexed proposedGuardian);
    event GuardianTransferred(address indexed previousGuardian, address indexed newGuardian);
    event MinterUpdated(address indexed previousMinter, address indexed newMinter);
    event PausedStateChanged(bool paused, address indexed caller);
    event MintRateLimitUpdated(uint256 capPerWindow, uint64 windowSeconds);
    event QmdbRootUpdated(uint64 indexed penumbraHeight, bytes32 indexed qmdbRoot);
    event WrappedUmMinted(uint64 indexed sequence, address indexed recipient, uint256 amount, bytes32 qmdbRoot);
    event WrappedUmEscrowBurned(uint256 amount);

    error OnlyGuardian();
    error OnlyPendingGuardian();
    error OnlyMinter();
    error ContractPaused();
    error ZeroAddress();
    error ZeroAmount();
    error ZeroRoot();
    error StaleHeight();
    error RootMismatch();
    error InvalidRateWindow();
    error MintCapExceeded();
    error InvalidMintCap();
    error VaultEscrowLocked();
    error MintAlreadyExecuted();
    error InsufficientBalance();
    error InsufficientAllowance();

    modifier onlyGuardian() {
        if (msg.sender != guardian) revert OnlyGuardian();
        _;
    }

    modifier onlyMinter() {
        if (msg.sender != minter) revert OnlyMinter();
        _;
    }

    modifier whenNotPaused() {
        if (paused) revert ContractPaused();
        _;
    }

    constructor(
        address _vault,
        address _guardian,
        address _minter,
        uint256 _mintCapPerWindow,
        uint64 _rateWindowSeconds
    ) {
        if (_vault == address(0)) revert ZeroAddress();
        vault = _vault;
        guardian = _guardian == address(0) ? msg.sender : _guardian;
        minter = _minter == address(0) ? guardian : _minter;
        rateWindowSeconds = _rateWindowSeconds == 0 ? 3600 : _rateWindowSeconds;
        if (rateWindowSeconds < 60) revert InvalidRateWindow();
        mintCapPerWindow = _mintCapPerWindow == 0 ? 100_000 * 1e6 : _mintCapPerWindow;
        windowStart = uint64(block.timestamp);

        emit GuardianTransferred(address(0), guardian);
        emit MinterUpdated(address(0), minter);
        emit MintRateLimitUpdated(mintCapPerWindow, rateWindowSeconds);
    }

    // --- Admin / Governance (Cold Guardian, 2-step rotation) ---

    function proposeGuardian(address nextGuardian) external onlyGuardian {
        if (nextGuardian == address(0)) revert ZeroAddress();
        pendingGuardian = nextGuardian;
        emit GuardianProposed(guardian, nextGuardian);
    }

    function acceptGuardian() external {
        if (msg.sender != pendingGuardian) revert OnlyPendingGuardian();
        address prev = guardian;
        guardian = pendingGuardian;
        pendingGuardian = address(0);
        emit GuardianTransferred(prev, guardian);
    }

    function setMinter(address nextMinter) external onlyGuardian {
        if (nextMinter == address(0)) revert ZeroAddress();
        address prev = minter;
        minter = nextMinter;
        emit MinterUpdated(prev, nextMinter);
    }

    function setMintRateLimit(uint256 capPerWindow, uint64 windowSeconds) external onlyGuardian {
        if (capPerWindow == 0) revert InvalidMintCap();
        if (windowSeconds < 60) revert InvalidRateWindow();
        mintCapPerWindow = capPerWindow;
        rateWindowSeconds = windowSeconds;
        emit MintRateLimitUpdated(capPerWindow, windowSeconds);
    }

    function pause() external onlyGuardian {
        paused = true;
        emit PausedStateChanged(true, msg.sender);
    }

    function unpause() external onlyGuardian {
        paused = false;
        emit PausedStateChanged(false, msg.sender);
    }

    // --- Standard ERC-20 ---

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _transfer(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        if (allowed != type(uint256).max) {
            if (allowed < amount) revert InsufficientAllowance();
            unchecked {
                allowance[from][msg.sender] = allowed - amount;
            }
        }
        _transfer(from, to, amount);
        return true;
    }

    // --- Outbound Bridge (Penumbra UM -> wUM) ---

    /**
     * @notice Commit a Penumbra QMDB root into the bounded historical ring window while advancing
     *         `latestPenumbraHeight` / `latestQmdbRoot` strictly monotonically. Out-of-order heights
     *         within the last `MAX_ROOT_HISTORY` blocks are recorded idempotently without reverting
     *         `StaleHeight()`, while conflicting roots at the same height revert `RootMismatch()`.
     */
    function updateQmdbRoot(uint64 penumbraHeight, bytes32 qmdbRoot) external onlyMinter whenNotPaused {
        if (qmdbRoot == bytes32(0)) revert ZeroRoot();
        if (latestPenumbraHeight >= MAX_ROOT_HISTORY && penumbraHeight <= latestPenumbraHeight - MAX_ROOT_HISTORY) {
            revert StaleHeight();
        }
        uint256 slot = uint256(penumbraHeight) % MAX_ROOT_HISTORY;
        bytes32 existing = rootHistoryValue[slot];
        uint64 existingHeight = rootHistoryHeight[slot];
        if (existing != bytes32(0) && existingHeight == penumbraHeight) {
            if (existing != qmdbRoot) revert RootMismatch();
            return;
        }
        rootHistoryHeight[slot] = penumbraHeight;
        rootHistoryValue[slot] = qmdbRoot;
        uint256 hPlus1 = uint256(penumbraHeight) + 1;
        if (hPlus1 > committedRootMaxHeight[qmdbRoot]) {
            committedRootMaxHeight[qmdbRoot] = hPlus1;
        }
        if (penumbraHeight > latestPenumbraHeight || latestQmdbRoot == bytes32(0)) {
            latestPenumbraHeight = penumbraHeight;
            latestQmdbRoot = qmdbRoot;
        }
        emit QmdbRootUpdated(penumbraHeight, qmdbRoot);
    }

    /**
     * @notice Mint canonical `wUM` (6 decimals) for a verified Penumbra outbound packet anchored to
     *         `latestQmdbRoot` or a committed historical root within `MAX_ROOT_HISTORY`, subject to
     *         the rolling-window rate cap.
     */
    function mintFromPenumbra(
        uint64 sequence,
        address recipient,
        uint256 amount,
        bytes32 qmdbRoot
    ) external onlyMinter whenNotPaused {
        if (executedMints[sequence]) revert MintAlreadyExecuted();
        if (recipient == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        if (qmdbRoot == bytes32(0)) revert ZeroRoot();
        if (qmdbRoot != latestQmdbRoot) {
            uint256 maxHPlus1 = committedRootMaxHeight[qmdbRoot];
            if (maxHPlus1 == 0) revert RootMismatch();
            uint64 maxH = uint64(maxHPlus1 - 1);
            if (latestPenumbraHeight >= MAX_ROOT_HISTORY && maxH <= latestPenumbraHeight - MAX_ROOT_HISTORY) {
                revert StaleHeight();
            }
            uint256 slot = uint256(maxH) % MAX_ROOT_HISTORY;
            if (rootHistoryHeight[slot] != maxH || rootHistoryValue[slot] != qmdbRoot) {
                revert RootMismatch();
            }
        }

        // Linear token-bucket refill (eliminates 2x tumbling-window boundary burst!).
        uint256 nowTs = block.timestamp;
        if (nowTs > uint256(windowStart)) {
            uint256 elapsed = nowTs - uint256(windowStart);
            if (elapsed >= uint256(rateWindowSeconds)) {
                mintedInWindow = 0;
                windowStart = uint64(nowTs);
            } else {
                uint256 decay = (mintCapPerWindow * elapsed) / uint256(rateWindowSeconds);
                if (decay > 0) {
                    mintedInWindow = decay >= mintedInWindow ? 0 : mintedInWindow - decay;
                    windowStart = uint64(nowTs);
                }
            }
        }
        if (mintedInWindow + amount > mintCapPerWindow) revert MintCapExceeded();
        mintedInWindow += amount;
        executedMints[sequence] = true;

        totalSupply += amount;
        unchecked {
            balanceOf[recipient] += amount;
        }
        emit Transfer(address(0), recipient, amount);
        emit WrappedUmMinted(sequence, recipient, amount, qmdbRoot);
    }

    // --- Inbound Bridge (wUM -> Penumbra UM) ---

    /**
     * @notice Single-transaction bridge back to Penumbra `UM` via the existing Vault V2.
     *         Writes `depositCommitments[nonce]` (slot 4) and emits `ShieldedDepositV2`.
     */
    function bridgeToPenumbra(uint256 amount, bytes32 recipientPqAddr) external whenNotPaused returns (uint64 nonce) {
        if (amount == 0) revert ZeroAmount();
        if (recipientPqAddr == bytes32(0)) revert ZeroAddress();

        _transfer(msg.sender, address(this), amount);
        allowance[address(this)][vault] = amount;
        emit Approval(address(this), vault, amount);
        return IArbSysOrVaultV2(vault).depositErc20(address(this), amount, recipientPqAddr);
    }

    /**
     * @notice Burn `wUM` locked inside `vault` after inbound deposits settle on Penumbra.
     */
    function burnVaultEscrow(uint256 amount) external onlyGuardian {
        if (amount == 0) revert ZeroAmount();
        uint256 bal = balanceOf[vault];
        if (bal < amount) revert InsufficientBalance();
        unchecked {
            balanceOf[vault] = bal - amount;
            totalSupply -= amount;
        }
        emit Transfer(vault, address(0), amount);
        emit WrappedUmEscrowBurned(amount);
    }

    function _transfer(address from, address to, uint256 amount) internal {
        if (to == address(0)) revert ZeroAddress();
        // Security fixes F-WUM-1 & F-WUM-2:
        // - Never allow outbound transfers from vault (escrowed wUM must only be burned).
        // - Block inbound transfers into vault while paused (closes approve+depositErc20 bypass).
        if (from == vault) revert VaultEscrowLocked();
        if (paused && to == vault) revert ContractPaused();
        uint256 bal = balanceOf[from];
        if (bal < amount) revert InsufficientBalance();
        unchecked {
            balanceOf[from] = bal - amount;
            balanceOf[to] += amount;
        }
        emit Transfer(from, to, amount);
    }
}
