//! Command-line interface utilities for the `pd` daemon.

use {
    clap::{Parser, Subcommand},
    std::{net::SocketAddr, path::PathBuf},
    url::Url,
};

#[derive(Debug, Parser)]
#[clap(name = "pd", about = "The Penumbra daemon.", version)]
pub struct Opt {
    /// Command to run.
    #[clap(subcommand)]
    pub cmd: RootCommand,
}

#[derive(Debug, Subcommand)]
pub enum RootCommand {
    /// Starts the Penumbra daemon.
    Start {
        /// The path used to store all `pd`-related data and configuration.
        /// If unset, defaults to ~/.penumbra/network_data/node0/pd.
        #[clap(long, env = "PENUMBRA_PD_HOME", display_order = 100)]
        home: Option<PathBuf>,
        /// Bind the ABCI server to this socket.
        ///
        /// The ABCI server is used by Tendermint to drive the application state.
        #[clap(
            short,
            long,
            env = "PENUMBRA_PD_ABCI_BIND",
            default_value = "127.0.0.1:26658",
            display_order = 400
        )]
        // TODO: Add support for Unix domain sockets, available in tower-abci >=0.10.0
        abci_bind: SocketAddr,
        /// Bind the gRPC server to this socket.
        ///
        /// The gRPC server supports both grpc (HTTP/2) and grpc-web (HTTP/1.1) clients.
        ///
        /// If `grpc_auto_https` is set, this defaults to `0.0.0.0:443` and uses HTTPS.
        ///
        /// If `grpc_auto_https` is not set, this defaults to `127.0.0.1:8080` without HTTPS.
        #[clap(short, long, env = "PENUMBRA_PD_GRPC_BIND", display_order = 201)]
        grpc_bind: Option<SocketAddr>,
        /// If set, serve gRPC using auto-managed HTTPS with this domain name.
        ///
        /// NOTE: This option automatically provisions TLS certificates from
        /// Let's Encrypt and caches them in the `home` directory.  The
        /// production LE CA has rate limits, so be careful using this option
        /// with `pd network unsafe-reset-all`, which will delete the certificates
        /// and force re-issuance, possibly hitting the rate limit. See the
        /// `--acme-staging` option.
        #[clap(long, value_name = "DOMAIN", display_order = 200)]
        grpc_auto_https: Option<String>,
        /// Enable use of the LetsEncrypt ACME staging API (https://letsencrypt.org/docs/staging-environment/),
        /// which is more forgiving of ratelimits. Set this option to `true`
        /// if you're trying out the `--grpc-auto-https` option for the first time,
        /// to validate your configuration, before subjecting yourself to production
        /// ratelimits. This option has no effect if `--grpc-auto-https` is not set.
        #[clap(long, display_order = 201)]
        acme_staging: bool,
        /// Bind the metrics endpoint to this socket.
        #[clap(
            short,
            long,
            env = "PENUMBRA_PD_METRICS_BIND",
            default_value = "127.0.0.1:9000",
            display_order = 300
        )]
        metrics_bind: SocketAddr,
        /// The JSON-RPC address of the CometBFT node driving this `pd`
        /// instance.
        ///
        /// This is used to proxy requests from the gRPC server to CometBFT,
        /// so clients only need to connect to one endpoint and don't need to
        /// worry about the peculiarities of CometBFT's JSON-RPC encoding
        /// format.
        #[clap(
            short,
            long,
            env = "PENUMBRA_PD_COMETBFT_PROXY_URL",
            default_value = "http://127.0.0.1:26657",
            display_order = 401,
            // Support old arg name for a while, as we migrate Tendermint -> CometBFT.
            alias = "tendermint-addr",
        )]
        cometbft_addr: Url,
        /// Enable expensive RPCs, currently a no-op.
        #[clap(short, long, display_order = 500)]
        enable_expensive_rpc: bool,
    },

    /// Generate, join, or reset a network.
    Network {
        /// Path to directory to store output in. Must not exist. Defaults to
        /// ~/.penumbra/network_data".
        #[clap(long)]
        network_dir: Option<PathBuf>,
        #[clap(subcommand)]
        net_cmd: NetworkCommand,
    },

    /// Export the storage state the full node.
    Export {
        /// The home directory of the full node.
        #[clap(long, env = "PENUMBRA_PD_HOME", display_order = 100)]
        home: PathBuf,
        /// The directory where the exported node state will be written.
        #[clap(long, display_order = 200, alias = "export-path")]
        export_directory: PathBuf,
        /// An optional filepath for a compressed archive containing the exported
        /// node state, e.g. ~/pd-backup.tar.gz.
        #[clap(long, display_order = 200)]
        export_archive: Option<PathBuf>,
        /// Whether to prune the JMT tree.
        #[clap(long, display_order = 300)]
        prune: bool,
    },

    /// Run a migration before resuming post-upgrade.
    Migrate {
        /// The home directory of the full node.
        ///
        /// Migration is performed in-place on the home directory.
        #[clap(long, env = "PENUMBRA_PD_HOME", display_order = 100)]
        home: Option<PathBuf>,
        /// If set, also migrate the CometBFT state located in this home directory.
        /// If both `--home` and `--comet-home` are unset, will attempt to migrate
        /// CometBFT state alongside the auto-located `pd` state.
        // Note: this does _NOT_ use an env var because we are trying to
        // get explicit consent to muck around in another daemon's state.
        #[clap(long, display_order = 200)]
        comet_home: Option<PathBuf>,
        /// If set, force a migration to occur even if the chain is not halted.
        /// Will not override a detected mismatch in state versions, or on signs
        /// of corruption. This is "expert mode" and potentially destructive.
        #[clap(long, display_order = 1000)]
        force: bool,
        /// If set, edit local state to permit the node to start, despite
        /// a pre-existing halt order, e.g. via governance. This option
        /// can be useful for relayer operators, to run a temporary archive node
        /// across upgrade boundaries.
        #[clap(long, display_order = 1000)]
        ready_to_start: bool,
        /// Optional migration subcommand. If not specified, runs the default migration.
        #[clap(subcommand)]
        migration_type: Option<MigrateCommand>,
    },

    /// Run an in-process Commonware-style Simplex BFT + ZODA DA + `penumbra-2` PQ shielded pool devnet.
    PqDevnet {
        /// Number of PQ Simplex validators (default 7, f=2, BFT quorum 5, FROST 5-of-7).
        #[clap(long, default_value_t = 7)]
        validators: usize,
        /// ZODA erasure-coding systematic shards k out of n=validators (default 3-of-7).
        #[clap(long, default_value_t = 3)]
        zoda_k: usize,
        /// Blocks per Tachyon nullifier pruning epoch.
        #[clap(long, default_value_t = 4)]
        blocks_per_epoch: u64,
        /// HTTP RPC bind address for `pcli pq` and `pd custody-signer`.
        #[clap(long, default_value = "127.0.0.1:26657")]
        rpc_bind: SocketAddr,
    },

    /// Generate a fresh `OsRng` 32-byte validator seed file (`chmod 0600`) and print ONLY its
    /// public `ValidatorPublicEntry` JSON (for assembling `validators-public.json` without sharing secrets).
    PqKeygen {
        /// Zero-based validator index in the validator set (`0..n-1`).
        #[clap(long)]
        validator_id: usize,
        /// Output path for the private 32-byte hex seed file (refuses to overwrite existing files).
        #[clap(long)]
        seed_out: PathBuf,
        /// Optional Simplex EpochTree upper depth (`views_per_epoch = 32 << depth`; default 4 = 512 views).
        #[clap(long)]
        epoch_upper_depth: Option<usize>,
    },

    /// Run one independent multi-process TCP P2P Simplex BFT + ZODA + QMDB validator node.
    PqNode {
        /// Zero-based validator index in `--peers` (0..n-1).
        #[clap(long)]
        validator_id: usize,
        /// Local TCP P2P listen address for Simplex BFT + ZODA frames.
        #[clap(long)]
        p2p_bind: SocketAddr,
        /// Comma-separated ordered list of all validator P2P socket addresses (`0..n-1`).
        #[clap(long, use_value_delimiter = true, value_delimiter = ',')]
        peers: Vec<SocketAddr>,
        /// ZODA systematic shard count `k` out of `n = peers.len()`.
        #[clap(long, default_value_t = 3)]
        zoda_k: usize,
        /// Blocks per Tachyon nullifier pruning epoch.
        #[clap(long, default_value_t = 4)]
        blocks_per_epoch: u64,
        /// JAM-style deterministic slot duration in milliseconds (default 3000 = 3s blocks; 0 = instant).
        #[clap(long, default_value_t = 3000)]
        slot_ms: u64,
        /// Shared JAM genesis Unix timestamp in milliseconds (0 = align to current wall clock).
        #[clap(long, default_value_t = 0)]
        genesis_unix_ms: u64,
        /// Timeout in ms past slot open before casting a `144 B` PQ `NullifyVote` to skip an offline leader.
        #[clap(long, default_value_t = 2000)]
        nullify_timeout_ms: u64,
        /// Optional persistent QMDB data directory (pure-Rust BLAKE3 MMR + rolling ZODA shards; zero RocksDB).
        #[clap(long)]
        data_dir: Option<PathBuf>,
        /// Number of recent ZODA DA shards retained on disk before rolling pruning.
        #[clap(long, default_value_t = 64)]
        zoda_retain_blocks: usize,
        /// HTTP RPC bind address for `pcli pq` and ZODA shard queries.
        #[clap(long)]
        rpc_bind: SocketAddr,
        /// Path to THIS validator's 32-byte hex private seed file (`chmod 0600`).
        #[clap(long)]
        validator_seed_file: Option<PathBuf>,
        /// Path to the shared public `validators-public.json` registry (zero private keys).
        #[clap(long)]
        validators_public_file: Option<PathBuf>,
        /// Enforce mainnet lockdown (forbids devnet seeds, requires explicit seed/public files & Qrom128).
        #[clap(long)]
        mainnet: bool,
    },

    /// Isolated validator `frostito` threshold-custody signer for `pZEC` (Orchard) & `pBTC` (Taproot).
    CustodySigner {
        #[clap(subcommand)]
        cmd: crate::pq::CustodySignerCommand,
    },

    /// Paid OpenAI-compatible front for a compute provider (PayWord-metered penumbra-2 channels).
    ComputeProvider {
        #[clap(long, default_value = "127.0.0.1:26910")]
        bind: SocketAddr,
        /// OpenAI-compatible upstream base URL, e.g. http://127.0.0.1:11434/v1 (Ollama).
        #[clap(long)]
        upstream: String,
        #[clap(long, default_value = "http://127.0.0.1:26657")]
        pq_rpc: String,
        /// This provider's id (from `pcli pq compute register-provider`).
        #[clap(long)]
        provider_id: String,
        /// MODEL_ID=UPSTREAM_MODEL, repeatable.
        #[clap(long)]
        serve: Vec<String>,
        /// Channel accounting and best payment tokens (keep it: it is what you settle with).
        #[clap(long)]
        state: PathBuf,
    },
    /// Serve a content-addressed open-source model hub (manifests + verified file blobs).
    HubServe {
        /// Store directory.
        #[clap(long)]
        store: PathBuf,
        #[clap(long, default_value = "127.0.0.1:26900")]
        bind: SocketAddr,
        /// penumbra-2 PQ RPC; when set, only models published on chain are accepted.
        #[clap(long)]
        pq_rpc: Option<String>,
    },
    /// Join a Penumbra Simplex network with one command: fetch `/network/bootstrap`, generate
    /// isolated `0600` keys (preserving existing secrets), write `<home>/node.toml` +
    /// `<home>/validator-public.json` + ready-to-install systemd units with zero placeholders.
    /// Starts in permissionless observer mode (0 stake required; never requests free tokens).
    SimplexJoin {
        /// Base URL of a running network node serving `GET /network/bootstrap` (e.g. `https://pq.penumbra2.rotko.net`).
        bootstrap_url: String,
        /// Node home directory to initialize.
        #[clap(long, env = "PENUMBRA_PD_HOME")]
        home: PathBuf,
        /// Human-readable node moniker (defaults to hostname).
        #[clap(long)]
        moniker: Option<String>,
        /// Optional public `IP:PORT` where peers can reach this node's P2P port when promoted to validator.
        #[clap(long)]
        external_address: Option<String>,
        /// Local TCP P2P listen address for validator mode.
        #[clap(long, default_value = "0.0.0.0:26660")]
        p2p_bind: SocketAddr,
        /// Bind address for Penumbra gRPC + gRPC-Web server.
        #[clap(long, default_value = "127.0.0.1:18080")]
        grpc_bind: SocketAddr,
        /// Bind address for PQ HTTP RPC (`/status`, `/network/bootstrap`, `/consensus/blocks`, etc.).
        #[clap(long, default_value = "127.0.0.1:26657")]
        pq_rpc_bind: SocketAddr,
        /// Local loopback bind address for the external Ed25519 KMS signer daemon.
        #[clap(long, default_value = "127.0.0.1:26690")]
        kms_bind: SocketAddr,
        /// Linux user placed in generated systemd unit files.
        #[clap(long, default_value = "penumbra")]
        systemd_user: String,
        /// Copy generated systemd units directly into `/etc/systemd/system/`.
        #[clap(long)]
        systemd_install: bool,
        /// Path to the `pd` binary referenced by generated systemd units.
        #[clap(long, default_value = "/usr/local/bin/pd")]
        pd_bin: PathBuf,
        /// Refresh `node.toml` and `validators-public.json` if already present (never overwrites private keys).
        #[clap(long)]
        force: bool,
        /// Optional expected BLAKE3 hex hash of `validators-public.json` to prevent TOFU bootstrap MITM.
        #[clap(long)]
        expected_validators_hash: Option<String>,
    },
    /// Start a FULL Penumbra node (`penumbra_sdk_app::App` + full gRPC/gRPC-Web `:8080` + DEX +
    /// `penumbra-2` PQ pool) driven directly by Commonware-style Simplex BFT + ZODA DA (NO CometBFT!).
    /// When `<home>/node.toml` exists (created by `pd simplex-join`), unset flags load from it.
    SimplexStart {
        /// Storage directory for RocksDB + QMDB state (defaults to temporary dir if omitted).
        #[clap(long, env = "PENUMBRA_PD_HOME")]
        home: Option<PathBuf>,
        /// Chain ID (defaults from `<home>/node.toml` or `penumbra-1`).
        #[clap(long)]
        chain_id: Option<String>,
        /// Bind address for full Penumbra gRPC + gRPC-Web server (`DexService`, `AppService`, `CompactBlock`, etc.).
        #[clap(long)]
        grpc_bind: Option<SocketAddr>,
        /// Bind address for `penumbra-2` PQ JSON RPC (`/status`, `/witness/:pos`, `/submit_tx`).
        #[clap(long)]
        pq_rpc_bind: Option<SocketAddr>,
        /// Bind address for privileged/operator admin RPC (defaults to `127.0.0.1:26659`).
        #[clap(long, env = "PENUMBRA_ADMIN_RPC_BIND")]
        admin_rpc_bind: Option<SocketAddr>,
        /// JAM-style deterministic block slot duration in ms (defaults from `node.toml` or 3000).
        #[clap(long)]
        slot_ms: Option<u64>,
        /// Idle heartbeat interval in ms when no transactions are queued (defaults from `<home>/node.toml` or `60000`, i.e. 60s).
        /// Active blocks (queued txs, overflow, or the 1 follow-up block committing `app_hash` after a non-empty block) still pace at `--slot-ms`.
        /// Set to `0` (or `<= slot_ms`) to restore continuous empty blocks every `--slot-ms`.
        #[clap(long, env = "PENUMBRA_EMPTY_BLOCK_INTERVAL_MS")]
        empty_block_interval_ms: Option<u64>,
        /// Number of PQ Simplex validators in local devnet mode (defaults from `node.toml` or 7).
        #[clap(long)]
        validators: Option<usize>,
        /// Seed realistic DEX liquidity positions (UM/USDC, pZEC/USDC, pBTC/USDC, UM/pZEC) at genesis.
        #[clap(long)]
        seed_dex: bool,
        /// Bootstrap RPC URL for permissionless QC-verified observer / full-node sync mode.
        #[clap(long)]
        bootstrap_url: Option<String>,
        /// Force permissionless observer sync mode (enabled automatically when `bootstrap_url` is set without `validator_index`).
        #[clap(long)]
        observer: bool,
        /// Optional single-validator P2P index (`0..peers.len()-1`). When set, runs ONLY this
        /// single validator over X25519+ML-KEM-768 TCP P2P (`penumbra-consensus-simplex::p2p`)
        /// instead of running an in-process multi-validator devnet committee.
        #[clap(long)]
        validator_index: Option<usize>,
        /// Local TCP P2P listen address (required when `--validator-index` is set).
        #[clap(long)]
        p2p_bind: Option<SocketAddr>,
        /// Comma-separated ordered validator P2P peer addresses `0..n-1` (required when `--validator-index` is set).
        #[clap(long, use_value_delimiter = true, value_delimiter = ',')]
        peers: Vec<SocketAddr>,
        /// Path to THIS single validator's 32-byte hex private seed file (`chmod 0600`).
        #[clap(long)]
        validator_seed_file: Option<PathBuf>,
        /// Path to the shared public `validators-public.json` registry (zero other validators' secrets).
        #[clap(long)]
        validators_public_file: Option<PathBuf>,
        /// ZODA systematic shard count `k` for P2P single-validator mode (defaults from `node.toml` or 3).
        #[clap(long)]
        zoda_k: Option<usize>,
        /// Shared JAM genesis Unix timestamp in ms for multi-process P2P slot alignment (`0` = align to next slot).
        #[clap(long)]
        genesis_unix_ms: Option<u64>,
        /// Nullify vote timeout in ms for P2P single-validator mode (defaults from `node.toml` or 2000).
        #[clap(long)]
        nullify_timeout_ms: Option<u64>,
        /// Optional Simplex EpochTree upper depth (`views_per_epoch = 32 << depth`; default 4 = 512 views).
        #[clap(long)]
        epoch_upper_depth: Option<usize>,
        /// Explicitly allow unsafe devnet/testnet mode (faucet, demo tokens, permissive CORS, devnet policies).
        /// Ignored when `chain_id` is `penumbra-1` or `PENUMBRA_MAINNET_MODE=1`.
        #[clap(long)]
        unsafe_devnet: bool,
        /// Keep all historical JMT versions forever (archive / RPC / snapshot node).
        /// Disables online JMT pruning.
        #[clap(long, env = "PENUMBRA_ARCHIVE")]
        archive: bool,
        /// Number of recent JMT state versions to retain when not running with `--archive`
        /// (defaults from `<home>/node.toml` or `10000`, ~5.5 hours at 2s slots).
        /// Non-verifiable data (`compactblock/*`) is never pruned.
        #[clap(long, env = "PENUMBRA_JMT_KEEP_VERSIONS")]
        jmt_keep_versions: Option<u64>,
        /// Use NOMT-style unversioned in-place JMT storage (`RetentionPolicy::LatestOnly`).
        /// Must be enabled on a fresh DB; mutually exclusive with `--archive`.
        #[clap(long, env = "PENUMBRA_JMT_IN_PLACE", conflicts_with = "archive")]
        jmt_in_place: bool,
        /// Send compact shard-only `ProposeCompact` proposals (ordered tx IDs + ZODA shard)
        /// instead of full block payloads on every peer unicast. Default `false` for rolling upgrades.
        #[clap(long, env = "PENUMBRA_COMPACT_PROPOSALS", default_value_t = false)]
        compact_proposals: bool,
        /// Enable async post-finality `LigeritoPqBatchV1` block proof worker (`Release128`).
        #[clap(long, env = "PENUMBRA_BLOCK_PROVER", default_value_t = false)]
        block_prover: bool,
    },
    /// Run an isolated operator threshold custody signer holding ONLY this operator's OsRng share.
    CustodyNode {
        /// Zero-based operator signer index.
        #[clap(long)]
        signer_index: usize,
        /// HTTP listen address for this isolated signer.
        #[clap(long)]
        bind: SocketAddr,
        /// Path to this operator's 32-byte hex share file (`chmod 0600`, created via OsRng if absent).
        #[clap(long)]
        share_file: PathBuf,
        /// Custody cryptographic backend (`orchard-frost` or `zcash-pq-bonsai`).
        #[clap(long, default_value = "zcash-pq-bonsai")]
        backend: String,
        /// Network label (`test` or `main`).
        #[clap(long, default_value = "test")]
        network: String,
        /// Custody epoch / reshare version number.
        #[clap(long, default_value_t = 1)]
        epoch: u64,
        /// Optional path for the persisted anti-equivocation withdrawal ledger (defaults to `<share_file>.withdrawals.json`).
        #[clap(long)]
        ledger_file: Option<PathBuf>,
    },
    /// Permissionless Ethereum Sepolia Beacon light-client relayer (earns Community Pool UM bounties).
    RelayEvm {
        /// Ethereum Beacon REST API URL.
        #[clap(long, default_value = "https://ethereum-sepolia-beacon-api.publicnode.com")]
        beacon_rpc: String,
        /// Ethereum execution JSON-RPC URL.
        #[clap(long, default_value = "https://ethereum-sepolia-rpc.publicnode.com")]
        eth_rpc: String,
        /// Target Penumbra v2 `pd` HTTP RPC URL.
        #[clap(long, default_value = "https://pq.penumbra2.rotko.net")]
        pd_rpc: String,
        /// Optional `penumbra2_...` address to receive shielded UM relayer bounties.
        #[clap(long)]
        relayer_address: Option<String>,
        /// Vault contract address to scan for `ShieldedDeposit` events.
        #[clap(long, default_value = "0xC798999BA7db45A6F7AC34b8aE6de0332cf1dc51")]
        vault_address: String,
        /// Number of recent finalized execution blocks to scan for deposit receipt proofs (0 disables).
        #[clap(long, default_value_t = 64)]
        scan_blocks: u64,
        /// Verify bit-exact receipts MPT root parity against the given block tag (e.g. `finalized` or `0x...`) and exit.
        #[clap(long)]
        verify_receipts_block: Option<String>,
        /// Poll interval in seconds.
        #[clap(long, default_value_t = 30)]
        poll_secs: u64,
        /// Run a single sync/relay pass and exit.
        #[clap(long)]
        once: bool,
    },
    /// Permissionless BNB Smart Chain Testnet Parlia + BEP-126 BLS12-381 relayer (earns Community Pool UM bounties).
    RelayBnb {
        /// BSC Testnet execution JSON-RPC URL.
        #[clap(long, default_value = "https://bsc-testnet-rpc.publicnode.com")]
        bsc_rpc: String,
        /// Target Penumbra v2 `pd` HTTP RPC URL.
        #[clap(long, default_value = "https://pq.penumbra2.rotko.net")]
        pd_rpc: String,
        /// Optional `penumbra2_...` address to receive shielded UM relayer bounties.
        #[clap(long)]
        relayer_address: Option<String>,
        /// Vault contract address to scan for `ShieldedDeposit` events.
        #[clap(long, default_value = "0xC798999BA7db45A6F7AC34b8aE6de0332cf1dc51")]
        vault_address: String,
        /// Number of recent finalized execution blocks to scan for deposit receipt proofs (0 disables).
        #[clap(long, default_value_t = 64)]
        scan_blocks: u64,
        /// Verify live BSC block header hash, BEP-126 BLS12-381 VoteAttestation, and receiptsRoot parity then exit.
        #[clap(long)]
        verify_block: Option<String>,
        /// Poll interval in seconds.
        #[clap(long, default_value_t = 30)]
        poll_secs: u64,
        /// Run a single sync/relay pass and exit.
        #[clap(long)]
        once: bool,
    },
    /// Permissionless Base + Arbitrum Sepolia L2 light-client relayer (anchored to Sepolia L1 LC).
    RelayL2 {
        #[clap(long, default_value = "https://ethereum-sepolia-rpc.publicnode.com")]
        eth_rpc: String,
        #[clap(long, default_value = "https://base-sepolia-rpc.publicnode.com")]
        base_rpc: String,
        #[clap(long, default_value = "https://sepolia-rollup.arbitrum.io/rpc")]
        arb_rpc: String,
        #[clap(long, default_value = "https://pq.penumbra2.rotko.net")]
        pd_rpc: String,
        #[clap(long)]
        relayer_address: Option<String>,
        #[clap(long, default_value = "0x982494c173b3482821d8b2e845f044704d24fb57")]
        vault_address: String,
        #[clap(long)]
        verify_arb: bool,
        #[clap(long)]
        verify_base: bool,
        #[clap(long, default_value_t = 60)]
        poll_secs: u64,
        #[clap(long)]
        once: bool,
    },
    /// Permissionless Injective EVM Testnet (`injective-888`) CometBFT + ICS-23 IAVL relayer.
    RelayInj {
        #[clap(long, default_value = "https://testnet.sentry.tm.injective.network:443")]
        tm_rpc: String,
        #[clap(long, default_value = "https://injectiveevm-testnet-rpc.polkachu.com")]
        evm_rpc: String,
        #[clap(long, default_value = "https://pq.penumbra2.rotko.net")]
        pd_rpc: String,
        #[clap(long)]
        relayer_address: Option<String>,
        #[clap(long, default_value = "0xe22b4d203b36729ab58686bcd648b85ded3e141b")]
        vault_address: String,
        #[clap(long)]
        verify_live: bool,
        #[clap(long, default_value_t = 30)]
        poll_secs: u64,
        #[clap(long)]
        once: bool,
    },
    /// Permissionless Polkadot Hub Paseo GRANDPA + 4-hop Blake2-256 trie relayer.
    RelayDot {
        #[clap(long, default_value = "https://paseo-rpc.n.dwellir.com")]
        relay_rpc: String,
        #[clap(long, default_value = "https://asset-hub-paseo-rpc.n.dwellir.com")]
        ah_rpc: String,
        #[clap(long, default_value = "https://eth-rpc-testnet.polkadot.io/")]
        evm_rpc: String,
        #[clap(long, default_value = "https://pq.penumbra2.rotko.net")]
        pd_rpc: String,
        #[clap(long)]
        relayer_address: Option<String>,
        #[clap(long, default_value = "0x982494c173b3482821d8b2e845f044704d24fb57")]
        vault_address: String,
        #[clap(long)]
        verify_live: bool,
        #[clap(long, default_value_t = 30)]
        poll_secs: u64,
        #[clap(long)]
        once: bool,
    },
    /// Burn-verified outbound wUM mint relayer (verifies QMDB MMR proofs locally before minting).
    RelayWum {
        #[clap(long, default_value = "http://127.0.0.1:26657")]
        pd_rpc: String,
        #[clap(long, default_value = "/opt/penumbra2/keys/wum-minter.key")]
        minter_key_file: std::path::PathBuf,
        #[clap(long, default_value_t = 10_000_000_000)]
        max_mint_micro: u64,
        #[clap(long, default_value_t = 10)]
        poll_secs: u64,
        #[clap(long)]
        once: bool,
    },
    /// Permissionless Zcash Equihash(200, 9) / ZIP-221 FlyClient verifier and relayer.
    RelayZcash {
        #[clap(long, default_value = "http://127.0.0.1:18232")]
        zcash_rpc: String,
        #[clap(long, default_value = "https://pq.penumbra2.rotko.net")]
        pd_rpc: String,
        #[clap(long)]
        verify_live: bool,
        #[clap(long, default_value_t = 30)]
        poll_secs: u64,
        #[clap(long)]
        once: bool,
        #[clap(long, default_value_t = 8)]
        window_blocks: u32,
        #[clap(long, default_value_t = 6)]
        min_confirmations: u32,
        #[clap(long)]
        state_file: Option<PathBuf>,
        #[clap(long)]
        epoch_start: Option<u32>,
    },
    /// Standalone permissionless fast-bridge intent filler (real Ligerito HVZK fills).
    FillBridge {
        #[clap(long, default_value = "http://127.0.0.1:26657")]
        pd_rpc: String,
        #[clap(long, default_value = "https://ethereum-sepolia-rpc.publicnode.com")]
        eth_rpc: String,
        #[clap(long, default_value = "https://sepolia-rollup.arbitrum.io/rpc")]
        arb_rpc: String,
        #[clap(long, default_value = "https://base-sepolia-rpc.publicnode.com")]
        base_rpc: String,
        #[clap(long, default_value = "0x982494c173b3482821d8b2e845f044704d24fb57")]
        vault_address: String,
        #[clap(long, default_value = "/opt/penumbra2/filler.seed")]
        seed_file: PathBuf,
        #[clap(long, default_value_t = 10)]
        fee_bps: u16,
        #[clap(long, default_value_t = 2)]
        min_confirmations: u64,
        #[clap(long, default_value_t = 500_000)]
        max_fill_micro: u64,
        #[clap(long, default_value_t = 5)]
        poll_secs: u64,
        #[clap(long)]
        qrom: bool,
        #[clap(long)]
        once: bool,
    },
    /// Generate/load a `chmod 0600` OsRng custody share file and print ONLY its public operator entry JSON.
    CustodyKeygen {
        /// Zero-based operator signer index.
        #[clap(long)]
        signer_index: usize,
        /// Path to this operator's 32-byte hex share file (`chmod 0600`).
        #[clap(long)]
        share_file: PathBuf,
        /// Base URL where this operator's `pd custody-node` will listen.
        #[clap(long)]
        url: String,
        /// Human-readable operator name for the pinned manifest.
        #[clap(long, default_value = "")]
        operator_name: String,
        /// Custody cryptographic backend (`orchard-frost` or `zcash-pq-bonsai`).
        #[clap(long, default_value = "zcash-pq-bonsai")]
        backend: String,
        /// Network label (`test` or `main`).
        #[clap(long, default_value = "test")]
        network: String,
    },
    /// Run a stateless, keyless threshold custody coordinator querying t-of-n isolated custody-node peers.
    CustodyCoordinator {
        /// HTTP listen address for `pd simplex-start` (`PENUMBRA_CUSTODY_RPC_URL`).
        #[clap(long)]
        bind: SocketAddr,
        /// Comma-separated base URLs of independent `pd custody-node` operator daemons (optional if `--manifest` is set).
        #[clap(long, use_value_delimiter = true, value_delimiter = ',')]
        signers: Vec<String>,
        /// Minimum verified distinct Bonsai-160 signer attestations required (`t` of `n`, optional if `--manifest` is set).
        #[clap(long)]
        threshold: Option<usize>,
        /// Custody cryptographic backend (`orchard-frost` or `zcash-pq-bonsai`).
        #[clap(long, default_value = "zcash-pq-bonsai")]
        backend: String,
        /// Network label (`test` or `main`).
        #[clap(long, default_value = "test")]
        network: String,
        /// Custody epoch / reshare version number (overridden by `--manifest` when set).
        #[clap(long, default_value_t = 1)]
        epoch: u64,
        /// Optional path to pinned `custody-manifest.json` (`CustodyOperatorManifest`).
        #[clap(long)]
        manifest: Option<PathBuf>,
    },
    /// Initialize a distributed custody committee (`orchard-frost` or `zcash-pq-bonsai`; `chmod 0600` per-operator share bundles + public manifest).
    CustodyInitCommittee {
        /// Output directory for `operator-<i>.share.json` (`0600`) and `custody-manifest.json`.
        #[clap(long)]
        out_dir: PathBuf,
        /// Comma-separated base URLs of the independent `pd custody-node` operator daemons.
        #[clap(long, use_value_delimiter = true, value_delimiter = ',')]
        urls: Vec<String>,
        /// Custody backend (`orchard-frost` or `zcash-pq-bonsai`).
        #[clap(long, default_value = "orchard-frost")]
        backend: String,
        /// RedPallas FROST signing threshold (`t` of `n`, used for `orchard-frost`).
        #[clap(long, default_value_t = 2)]
        frost_threshold: u32,
        /// Comma-separated operator stake weights (used for `zcash-pq-bonsai`; defaults to 100 each).
        #[clap(long, use_value_delimiter = true, value_delimiter = ',')]
        stakes: Vec<u64>,
        /// Optional weighted quorum threshold in basis points (used for `zcash-pq-bonsai`).
        #[clap(long)]
        threshold_bps: Option<u32>,
        /// Network label (`test` or `main`).
        #[clap(long, default_value = "test")]
        network: String,
        /// Custody epoch number.
        #[clap(long, default_value_t = 1)]
        epoch: u64,
        /// Optional path to existing `zcash_custody_vault_<net>.json` to split its existing Orchard `sk` with zero deposit address change.
        #[clap(long)]
        existing_vault: Option<PathBuf>,
    },
    /// Run a standalone external Ed25519 `CanonicalVote` KMS signer daemon (`tmkms`-style) with persisted anti-double-sign watermark.
    KmsSigner {
        /// HTTP listen address for `pd simplex-start` remote `CanonicalVote` signing.
        #[clap(long)]
        bind: SocketAddr,
        /// Path to this validator's 32-byte hex Ed25519 seed file (`chmod 0600`, created via OsRng if absent).
        #[clap(long)]
        key_file: PathBuf,
        /// Optional path for the persisted anti-double-sign watermark (defaults to `<key_file>.watermark.json`).
        #[clap(long)]
        watermark_file: Option<PathBuf>,
        /// Chain ID enforced by this KMS signer.
        #[clap(long, default_value = "penumbra2-testnet")]
        chain_id: String,
    },
    /// Generate/load a `chmod 0600` OsRng Ed25519 KMS key file and print ONLY its public key hex to stdout.
    KmsKeygen {
        /// Path to this validator's 32-byte hex Ed25519 seed file (`chmod 0600`).
        #[clap(long)]
        key_file: PathBuf,
    },
    /// Coordinated-restart migration for a chain halted by liveness loss: remove the given
    /// validators from the active set (Jailed, or Disabled with --disable) and write a
    /// checkpoint genesis. Does not require the halt bit. EXPERT MODE: all participants must
    /// run the identical binary with the identical --remove list.
    MigrateRestart {
        /// The home directory of the full node (contains `rocksdb`).
        #[clap(long, env = "PENUMBRA_PD_HOME", display_order = 100)]
        home: Option<PathBuf>,
        /// If set, also write the genesis into this CometBFT home and bump its
        /// priv_validator_state height.
        #[clap(long, display_order = 200)]
        comet_home: Option<PathBuf>,
        /// CometBFT consensus address (40 hex chars) of a validator to remove. Repeatable.
        #[clap(long = "remove", required = true, display_order = 300)]
        remove: Vec<String>,
        /// Mark removed validators Disabled (no downtime penalty) instead of Jailed.
        #[clap(long, display_order = 400)]
        disable: bool,
        /// DRILL ONLY: override the chain id so the drill can never talk to mainnet.
        #[clap(long, hide = true)]
        unsafe_test_chain_id: Option<String>,
        /// DRILL ONLY: replace a kept validator's consensus key, `OLD_B64:NEW_B64`. Repeatable.
        #[clap(long, hide = true)]
        unsafe_test_rekey: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum MigrateCommand {
    /// Reset the chain's halt bit to allow it to start.
    ReadyToStart,
    /// Perform IBC client recovery, overwriting an old client ID with a new one.
    IbcRecovery {
        /// The old IBC client ID to replace.
        #[clap(long, short = 'o', value_name = "OLD_CLIENT_ID")]
        old_client_id: String,
        /// The new IBC client ID to use.
        #[clap(long, short = 'n', value_name = "NEW_CLIENT_ID")]
        new_client_id: String,
        /// Optional app version to set during migration.
        #[clap(long, value_name = "VERSION")]
        target_app_version: Option<u64>,
    },
    /// Upgrade mainnet to APP_VERSION 12 and recover the expired Cosmos Hub, Celestia
    /// and Osmosis IBC clients. Takes no arguments: the recoveries are hardcoded.
    Mainnet6,
    /// Perform a no-op migration that resets the halt bit and produces a new genesis.
    NoOp {
        /// Optional app version to set during migration.
        #[clap(long, value_name = "VERSION")]
        target_app_version: Option<u64>,
    },
    /// In-place continuous-height upgrade for Penumbra v2 Simplex BFT nodes
    /// (verifies PQ pool JMT integrity, bumps app_version, resets halt bit, writes upgrade_receipt.json).
    SimplexUpgrade {
        /// Optional app version to set during migration (defaults to current APP_VERSION if behind).
        #[clap(long, value_name = "VERSION")]
        target_app_version: Option<u64>,
    },
    /// Prune historical JMT nodes to reclaim storage space.
    ///
    /// This is a non-consensus-breaking local optimization that removes
    /// old versioned nodes while preserving the latest state. The root
    /// hash remains unchanged.
    ///
    /// The unpruned database is kept at `<pd_home>/rocksdb_old` unless
    /// `--delete-old-db` is passed, so the operator can roll back until the
    /// pruned node has been verified.
    Prune {
        /// Number of key-value pairs per chunk.
        #[clap(long, env = "PRUNE_CHUNK_SIZE", default_value_t = 100_000)]
        chunk_size: usize,
        /// Delete the unpruned database after a successful swap instead of
        /// keeping it at `rocksdb_old` for rollback.
        #[clap(long)]
        delete_old_db: bool,
        /// Print the preflight report (source size, estimated duration, RAM
        /// peak, faster alternatives, live-node detection) and exit without
        /// touching disk. Safe on a running node.
        #[clap(long)]
        dry_run: bool,
        /// Skip the confirmation prompt that fires when a long prune is
        /// about to be run on what looks like a live node. Intended for
        /// automation; interactive operators should read the report and
        /// answer the prompt themselves.
        #[clap(long, short = 'y')]
        yes: bool,
        /// Skip per-chunk range-proof generation and verification. About 3×
        /// faster on penumbra-1 mainnet-scale JMTs (from ~15 h to ~5 h).
        /// The rebuilt root hash is still compared against the source's
        /// root at the end of each substore, so gross iteration or write
        /// errors are still caught — but a corrupted source that produces
        /// the same final root will not be detected per-chunk.
        ///
        /// Requires `--i-understand-this-drops-per-chunk-verification` to
        /// actually take effect, so nobody trips into this by mistake.
        /// Strongly recommend taking a filesystem snapshot (ZFS, btrfs,
        /// LVM) before running with this flag so you have a working
        /// rollback path even outside pd's own `rocksdb_old`.
        #[clap(long)]
        unverified: bool,
        /// Confirmation flag that unblocks `--unverified`. Split off from
        /// `--unverified` itself so operators can't set it accidentally.
        #[clap(long)]
        i_understand_this_drops_per_chunk_verification: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum NetworkCommand {
    /// Generates a directory structure containing necessary files to create a new
    /// network config from genesis, based on input configuration.
    Generate {
        /// The `timeout_commit` parameter (block interval) to configure Tendermint with.
        #[clap(long)]
        timeout_commit: Option<tendermint::Timeout>,
        /// Number of blocks per epoch.
        #[clap(long)]
        epoch_duration: Option<u64>,
        /// Number of blocks that must elapse before unbonding stake is released.
        #[clap(long)]
        unbonding_delay: Option<u64>,
        /// Maximum number of validators in the consensus set.
        #[clap(long)]
        active_validator_limit: Option<u64>,
        /// Whether to preserve the chain ID (useful for public networks) or append a random suffix (useful for dev/testing).
        #[clap(long)]
        preserve_chain_id: bool,
        /// Path to CSV file containing initial allocations [default: latest testnet].
        #[clap(long, parse(from_os_str))]
        allocations_input_file: Option<PathBuf>,
        /// Penumbra wallet address to include in genesis allocations.
        /// Intended to make dev experience nicer on first run:
        /// generate a wallet, view its address, then generate a devnet
        /// with that address included in the base allocations.
        #[clap(long)]
        allocation_address: Option<penumbra_sdk_keys::Address>,
        #[clap(long, parse(from_os_str))]
        /// Path to JSON file containing initial validator configs [default: latest testnet].
        validators_input_file: Option<PathBuf>,
        /// Testnet name [default: latest testnet].
        #[clap(long)]
        chain_id: Option<String>,
        /// The duration, in number of blocks, that a governance proposal
        /// can be voted on.
        #[clap(long)]
        proposal_voting_blocks: Option<u64>,
        /// The fixed gas price for all transactions on the network.
        /// Described as "simple" because the single value will be reused
        /// for all gas price types: block space, compact block space, verification, and execution.
        /// The numeric value is one-thousandths of the base unit of the fee token,
        /// so `--gas-price-simple=1000` means all resources will have a cost of 1upenumbra.
        #[clap(long)]
        gas_price_simple: Option<u64>,
        /// Base hostname for a validator's p2p service. If multiple validators
        /// exist in the genesis, e.g. via `--validators-input-file`, then
        /// numeric suffixes are automatically added, e.g. "-0", "-1", etc.
        /// Helpful for when you know the validator DNS names ahead of time,
        /// e.g. in Kubernetes service addresses. These option is most useful
        /// to provide peering on a private network setup. If you plan to expose
        /// the validator P2P services to the internet, see the `--external-addresses` option.
        #[clap(long)]
        peer_address_template: Option<String>,
        /// Public addresses and ports for the Tendermint P2P services of the genesis
        /// validator. Accepts comma-separated values, to support multiple validators.
        /// If `--validators-input-file` is used to increase the number
        /// of validators, and the `--external-addresses` flag is set, then the number of
        /// external addresses must equal the number of validators. See the
        /// `--peer-address-template` flag if you don't plan to expose the network
        /// to public peers.
        #[clap(long)]
        // TODO we should support DNS names here. However, there are complications:
        // https://github.com/tendermint/tendermint/issues/1521
        external_addresses: Option<String>,
    },

    /// Like `network generate`, but joins the network to which the specified node belongs.
    /// Requires a URL for the CometBFT RPC for the bootstrap node.
    Join {
        /// URL of the remote CometBFT RPC endpoint for bootstrapping connection.
        #[clap(env = "PENUMBRA_PD_JOIN_URL")]
        node: Url,
        /// Optional URL of archived node state in .tar.gz format. The archive will be
        /// downloaded and extracted locally, allowing the node to join a network at a block height
        /// higher than 0. Supports loading the archive from a local file, if set with file scheme
        /// explicitly, e.g. `file:///path/to/archive.tar.gz`.
        #[clap(long, env = "PENUMBRA_PD_ARCHIVE_URL")]
        archive_url: Option<Url>,
        /// Human-readable name to identify node on network
        // Default: 'node-#'
        #[clap(long, env = "PENUMBRA_PD_TM_EXTERNAL_ADDR")]
        moniker: Option<String>,
        /// Public URL to advertise for this node's Tendermint P2P service.
        /// Setting this option will instruct other nodes on the network to connect
        /// to yours. Must be in the form of a socket, e.g. "1.2.3.4:26656".
        #[clap(long, env = "PENUMBRA_PD_TM_EXTERNAL_ADDR")]
        external_address: Option<SocketAddr>,
        /// When generating Tendermint config, use this socket to bind the Tendermint RPC service.
        #[clap(long, env = "PENUMBRA_PD_TM_RPC_BIND", default_value = "0.0.0.0:26657")]
        tendermint_rpc_bind: SocketAddr,
        /// When generating Tendermint config, use this socket to bind the Tendermint P2P service.
        #[clap(long, env = "PENUMBRA_PD_TM_P2P_BIND", default_value = "0.0.0.0:26656")]
        tendermint_p2p_bind: SocketAddr,
        /// Leave the downloaded archive file on disk after extraction.
        #[clap(long, env = "PENUMBRA_PD_LEAVE_ARCHIVE", action)]
        leave_archive: bool,
    },

    /// Reset all `pd` network state. This is a destructive action!
    UnsafeResetAll {},
}
