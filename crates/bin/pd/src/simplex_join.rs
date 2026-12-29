//! One-command permissionless network bootstrap (`pd simplex-join`) and `node.toml` config.
//!
//! Designed to work identically on testnet and mainnet:
//! - Anyone can join with 0 tokens and zero peer whitelisting in permissionless observer mode,
//!   verifying block quorum certificates cryptographically against the active validator set.
//! - Generates isolated operator keys (`validator.seed`, `kms.key`, `kms.token`, `kms.env` all
//!   `chmod 0600`) without ever overwriting existing private key files.
//! - Never requests or distributes free tokens; validator promotion uses standard on-chain
//!   `ValidatorDefinition` upload + stake delegation.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use penumbra_consensus_simplex::{
    validator_bonsai_pk_from_seed, EpochAnnouncePayload, SimplexBlockHeader, SimplexValidatorNode,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::pq::{load_validator_seed_file, ValidatorPublicEntry};

pub const NODE_CONFIG_FILENAME: &str = "node.toml";
pub const VALIDATOR_SEED_FILENAME: &str = "validator.seed";
pub const VALIDATORS_PUBLIC_FILENAME: &str = "validators-public.json";
pub const VALIDATOR_PUBLIC_FILENAME: &str = "validator-public.json";
pub const KMS_KEY_FILENAME: &str = "kms.key";
pub const KMS_TOKEN_FILENAME: &str = "kms.token";
pub const KMS_ENV_FILENAME: &str = "kms.env";
pub const KMS_WATERMARK_FILENAME: &str = "kms.watermark.json";

/// Public bootstrap metadata served by `GET /network/bootstrap`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkBootstrapInfo {
    pub schema_version: u32,
    pub chain_id: String,
    pub genesis_unix_ms: u64,
    pub slot_ms: u64,
    pub nullify_timeout_ms: u64,
    pub epoch_upper_depth: usize,
    pub zoda_k: usize,
    pub zoda_n: usize,
    pub current_height: u64,
    pub current_view: u64,
    pub current_epoch: u64,
    pub latest_app_hash_hex: String,
    pub latest_header_digest_hex: String,
    pub replicated_p2p: bool,
    pub peers: Vec<String>,
    pub validators: Vec<ValidatorPublicEntry>,
    #[serde(default)]
    pub epoch_announces: Vec<EpochAnnouncePayload>,
}

/// One archived finalized block with full PQ quorum certificates served by `GET /consensus/blocks`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArchivedBlockDto {
    pub header: SimplexBlockHeader,
    pub slot_time_ms: u64,
    /// `"replicated"` (`(v1_txs, pq_txs)` DA layout) or `"single_host"` (`Vec<Vec<u8>>` DA layout).
    pub da_mode: String,
    pub v1_txs_b64: Vec<String>,
    pub pq_txs_b64: Vec<String>,
    pub notarize_votes_b64: Vec<(usize, String)>,
    pub finalize_votes_b64: Vec<(usize, String)>,
    pub post_app_hash_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_rollup_tx_hashes: Option<Vec<[u8; 32]>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_rollup_tx_proof: Option<penumbra_consensus_simplex::QmdbInclusionProof>,
}

/// Response payload for `GET /consensus/blocks?from=<H>&limit=<N>`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConsensusBlocksResponse {
    pub chain_id: String,
    pub latest_height: u64,
    pub earliest_archived_height: u64,
    pub current_epoch: u64,
    pub zoda_k: usize,
    pub zoda_n: usize,
    pub validators: Vec<ValidatorPublicEntry>,
    #[serde(default)]
    pub epoch_announces: Vec<EpochAnnouncePayload>,
    pub blocks: Vec<ArchivedBlockDto>,
}

fn default_schema_version() -> u32 {
    1
}

/// Self-contained node configuration persisted at `<home>/node.toml`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SimplexNodeConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub chain_id: String,
    pub moniker: String,
    /// `"observer"` or `"validator"`.
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_address: Option<String>,
    pub grpc_bind: SocketAddr,
    pub pq_rpc_bind: SocketAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p2p_bind: Option<SocketAddr>,
    pub slot_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub empty_block_interval_ms: Option<u64>,
    pub nullify_timeout_ms: u64,
    pub genesis_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch_upper_depth: Option<usize>,
    pub zoda_k: usize,
    pub validators: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validator_index: Option<usize>,
    #[serde(default)]
    pub peers: Vec<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validator_seed_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validators_public_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kms_key_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kms_bind: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kms_token_file: Option<PathBuf>,
    #[serde(default)]
    pub unsafe_devnet: bool,
    #[serde(default)]
    pub archive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jmt_keep_versions: Option<u64>,
    #[serde(default)]
    pub jmt_in_place: bool,
}

impl SimplexNodeConfig {
    /// Load `<home>/node.toml` if present; returns `Ok(None)` when absent.
    pub fn load_from_home(home: &Path) -> Result<Option<Self>> {
        let path = home.join(NODE_CONFIG_FILENAME);
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("read node config {}", path.display()))?;
        let cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("parse node config {}", path.display()))?;
        Ok(Some(cfg))
    }

    /// Resolve a config path relative to `home` if it is not already absolute.
    pub fn resolve_path(home: &Path, p: &Path) -> PathBuf {
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            home.join(p)
        }
    }
}

/// Public registration artifact written to `<home>/validator-public.json` (zero private keys).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ValidatorPublicBundle {
    pub moniker: String,
    pub chain_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_address: Option<String>,
    pub bonsai_pk_hex: String,
    pub ed25519_kms_pubkey_hex: String,
    pub epoch0_identity: ValidatorPublicEntry,
}

/// Options for `pd simplex-join`.
#[derive(Clone, Debug)]
pub struct SimplexJoinOptions {
    pub bootstrap_url: String,
    pub home: PathBuf,
    pub moniker: Option<String>,
    pub external_address: Option<String>,
    pub p2p_bind: SocketAddr,
    pub grpc_bind: SocketAddr,
    pub pq_rpc_bind: SocketAddr,
    pub kms_bind: SocketAddr,
    pub systemd_user: String,
    pub systemd_install: bool,
    pub pd_bin: PathBuf,
    pub force: bool,
    pub expected_validators_hash: Option<String>,
}

fn default_moniker() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "penumbra-node".to_string())
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("chmod {mode:04o} {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

fn write_secret_file(path: &Path, content: &str) -> Result<()> {
    use std::io::Write as _;
    static SAVE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("create parent dir {}", parent.display()))?;
    let seq = SAVE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = parent.join(format!(
        "{}.{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("secret"),
        std::process::id(),
        seq
    ));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .with_context(|| format!("create secret file {}", tmp.display()))?;
    let wres = f.write_all(content.as_bytes()).and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = wres {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("write/fsync secret file {}", tmp.display()));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("rename secret file {}", path.display()));
    }
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Execute `pd simplex-join`: fetch network bootstrap metadata, create isolated `0600` keys
/// (preserving any existing secrets), write `node.toml` + `validator-public.json` + ready-to-use
/// systemd units with zero placeholders, and print concise next steps.
pub async fn run_simplex_join(opts: SimplexJoinOptions) -> Result<ValidatorPublicBundle> {
    let base_url = opts.bootstrap_url.trim().trim_end_matches('/').to_string();
    if base_url.is_empty() {
        anyhow::bail!("bootstrap URL must not be empty");
    }
    let endpoint = format!("{base_url}/network/bootstrap");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .context("build HTTP client")?;
    let resp = client
        .get(&endpoint)
        .send()
        .await
        .with_context(|| format!("fetch bootstrap info from {endpoint}"))?;
    if !resp.status().is_success() {
        anyhow::bail!(
            "bootstrap endpoint {endpoint} returned HTTP {}",
            resp.status()
        );
    }
    let info: NetworkBootstrapInfo = resp
        .json()
        .await
        .with_context(|| format!("parse bootstrap JSON from {endpoint}"))?;

    if info.chain_id.trim().is_empty()
        || info.chain_id.len() > 64
        || !info
            .chain_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        anyhow::bail!("bootstrap response has invalid chain_id (allowed: [A-Za-z0-9._-]{{1,64}})");
    }
    if info.validators.is_empty() {
        anyhow::bail!("bootstrap response contains zero validators");
    }
    if info.replicated_p2p && info.validators.len() < 4 {
        anyhow::bail!(
            "replicated P2P bootstrap must list at least 4 validators (got {})",
            info.validators.len()
        );
    }

    std::fs::create_dir_all(&opts.home)
        .with_context(|| format!("create home directory {}", opts.home.display()))?;
    set_mode(&opts.home, 0o700)?;

    let config_path = opts.home.join(NODE_CONFIG_FILENAME);
    if config_path.exists() && !opts.force {
        anyhow::bail!(
            "{} already exists; pass --force to refresh node.toml and validators-public.json (existing private keys are preserved)",
            config_path.display()
        );
    }

    // 1. Validator PQ seed (never overwrite existing secret!).
    let seed_path = opts.home.join(VALIDATOR_SEED_FILENAME);
    let mut seed = if seed_path.exists() {
        load_validator_seed_file(&seed_path, false)?
    } else {
        let mut s = zeroize::Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *s);
        let hex_seed = zeroize::Zeroizing::new(format!("{}\n", hex::encode(&*s)));
        write_secret_file(&seed_path, &hex_seed)?;
        *s
    };
    let upper_depth = info.epoch_upper_depth;
    let bonsai_pk = validator_bonsai_pk_from_seed(&seed);
    let epoch0_node = SimplexValidatorNode::new(0, seed, 0, upper_depth);
    let epoch0_identity =
        ValidatorPublicEntry::from_identity_with_bonsai(&epoch0_node.public_identity(), &bonsai_pk);
    // Scrub local stack seed copy.
    for b in &mut seed {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);

    // 2. External Ed25519 KMS key (idempotent, chmod 0600).
    let kms_key_path = opts.home.join(KMS_KEY_FILENAME);
    let kms_pk = crate::kms_signer::load_or_create_kms_pubkey(&kms_key_path)?;
    let kms_pk_hex = hex::encode(kms_pk);

    // 3. KMS bearer token & systemd EnvironmentFile (never overwrite existing token!).
    let kms_token_path = opts.home.join(KMS_TOKEN_FILENAME);
    let kms_env_path = opts.home.join(KMS_ENV_FILENAME);
    let token_hex = if kms_token_path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&kms_token_path)
                .with_context(|| format!("stat {}", kms_token_path.display()))?
                .permissions()
                .mode();
            if (mode & 0o077) != 0 {
                anyhow::bail!(
                    "KMS token {} has insecure permissions {:04o}; expected 0600",
                    kms_token_path.display(),
                    mode & 0o777
                );
            }
        }
        let raw = zeroize::Zeroizing::new(
            std::fs::read_to_string(&kms_token_path)
                .with_context(|| format!("read {}", kms_token_path.display()))?,
        );
        let trimmed = zeroize::Zeroizing::new(raw.trim().to_string());
        if trimmed.is_empty() {
            let mut t = zeroize::Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(&mut *t);
            let h = zeroize::Zeroizing::new(hex::encode(*t));
            let content = zeroize::Zeroizing::new(format!("{}\n", *h));
            write_secret_file(&kms_token_path, &content)?;
            h
        } else {
            set_mode(&kms_token_path, 0o600)?;
            trimmed
        }
    } else {
        let mut t = zeroize::Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *t);
        let h = zeroize::Zeroizing::new(hex::encode(*t));
        let content = zeroize::Zeroizing::new(format!("{}\n", *h));
        write_secret_file(&kms_token_path, &content)?;
        h
    };
    let env_content = zeroize::Zeroizing::new(format!("PENUMBRA_KMS_RPC_TOKEN={}\n", *token_hex));
    write_secret_file(&kms_env_path, &env_content)?;

    // 4. Shared public validator set from bootstrap (verify pinned hash BEFORE writing state!).
    let validators_json = serde_json::to_string_pretty(&info.validators)
        .context("serialize validators-public.json")?;
    let validators_hash_hex = hex::encode(penumbra_pq_pool::blake3_hash(
        b"penumbra2-validators-public-v1",
        validators_json.as_bytes(),
    ));
    if let Some(ref expected) = opts.expected_validators_hash {
        let exp_norm = expected.trim().to_ascii_lowercase();
        if exp_norm != validators_hash_hex {
            anyhow::bail!(
                "validators-public.json BLAKE3 hash mismatch: expected {exp_norm}, got {validators_hash_hex}"
            );
        }
    }
    let validators_public_path = opts.home.join(VALIDATORS_PUBLIC_FILENAME);
    std::fs::write(&validators_public_path, &validators_json)
        .with_context(|| format!("write {}", validators_public_path.display()))?;

    let moniker = opts
        .moniker
        .clone()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(default_moniker);
    if moniker.len() > 64
        || !moniker
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        anyhow::bail!("invalid moniker (allowed: [A-Za-z0-9._-]{{1,64}})");
    }

    // 5. Public registration bundle (ZERO secret material).
    let public_bundle = ValidatorPublicBundle {
        moniker: moniker.clone(),
        chain_id: info.chain_id.clone(),
        external_address: opts.external_address.clone(),
        bonsai_pk_hex: hex::encode(bonsai_pk),
        ed25519_kms_pubkey_hex: kms_pk_hex,
        epoch0_identity,
    };
    let public_bundle_path = opts.home.join(VALIDATOR_PUBLIC_FILENAME);
    let public_bundle_json = serde_json::to_string_pretty(&public_bundle)
        .context("serialize validator-public.json")?;
    std::fs::write(&public_bundle_path, public_bundle_json)
        .with_context(|| format!("write {}", public_bundle_path.display()))?;

    // 6. Self-contained node.toml.
    let parsed_peers: Vec<SocketAddr> = info
        .peers
        .iter()
        .filter_map(|s| s.parse::<SocketAddr>().ok())
        .collect();
    let cfg = SimplexNodeConfig {
        schema_version: 1,
        chain_id: info.chain_id.clone(),
        moniker: moniker.clone(),
        role: "observer".to_string(),
        bootstrap_url: Some(base_url.clone()),
        external_address: opts.external_address.clone(),
        grpc_bind: opts.grpc_bind,
        pq_rpc_bind: opts.pq_rpc_bind,
        p2p_bind: Some(opts.p2p_bind),
        slot_ms: info.slot_ms,
        empty_block_interval_ms: None,
        nullify_timeout_ms: info.nullify_timeout_ms,
        genesis_unix_ms: info.genesis_unix_ms,
        epoch_upper_depth: Some(info.epoch_upper_depth),
        zoda_k: info.zoda_k,
        validators: info.zoda_n.max(info.validators.len()),
        validator_index: None,
        peers: parsed_peers,
        validator_seed_file: Some(PathBuf::from(VALIDATOR_SEED_FILENAME)),
        validators_public_file: Some(PathBuf::from(VALIDATORS_PUBLIC_FILENAME)),
        kms_key_file: Some(PathBuf::from(KMS_KEY_FILENAME)),
        kms_bind: Some(opts.kms_bind),
        kms_token_file: Some(PathBuf::from(KMS_TOKEN_FILENAME)),
        unsafe_devnet: false,
        archive: false,
        jmt_keep_versions: Some(10_000),
        jmt_in_place: false,
    };
    let cfg_toml = toml::to_string_pretty(&cfg).context("serialize node.toml")?;
    std::fs::write(&config_path, cfg_toml)
        .with_context(|| format!("write {}", config_path.display()))?;

    // 7. Render ready-to-install systemd units with zero placeholders.
    let abs_home = std::fs::canonicalize(&opts.home).unwrap_or_else(|_| opts.home.clone());
    let abs_home_str = abs_home.display().to_string();
    let pd_bin_str = opts.pd_bin.display().to_string();
    let kms_unit = format!(
        "[Unit]\n\
         Description=Penumbra External Ed25519 KMS Signer\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         User={user}\n\
         EnvironmentFile={home}/{kms_env}\n\
         ExecStart={pd_bin} kms-signer \\\n\
           --bind {kms_bind} \\\n\
           --key-file {home}/{kms_key} \\\n\
           --watermark-file {home}/{kms_wm} \\\n\
           --chain-id {chain_id}\n\
         Restart=always\n\
         RestartSec=2\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        user = opts.systemd_user,
        home = abs_home_str,
        kms_env = KMS_ENV_FILENAME,
        pd_bin = pd_bin_str,
        kms_bind = opts.kms_bind,
        kms_key = KMS_KEY_FILENAME,
        kms_wm = KMS_WATERMARK_FILENAME,
        chain_id = info.chain_id,
    );
    let pd_unit = format!(
        "[Unit]\n\
         Description=Penumbra Node ({moniker})\n\
         After=network-online.target penumbra2-kms.service\n\
         Wants=penumbra2-kms.service\n\
         \n\
         [Service]\n\
         Type=simple\n\
         User={user}\n\
         ExecStart={pd_bin} simplex-start --home {home}\n\
         Restart=always\n\
         RestartSec=3\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        moniker = moniker,
        user = opts.systemd_user,
        pd_bin = pd_bin_str,
        home = abs_home_str,
    );
    let systemd_dir = opts.home.join("systemd");
    std::fs::create_dir_all(&systemd_dir)
        .with_context(|| format!("create {}", systemd_dir.display()))?;
    let kms_unit_path = systemd_dir.join("penumbra2-kms.service");
    let pd_unit_path = systemd_dir.join("penumbra2-pd.service");
    std::fs::write(&kms_unit_path, kms_unit.as_bytes())
        .with_context(|| format!("write {}", kms_unit_path.display()))?;
    std::fs::write(&pd_unit_path, pd_unit.as_bytes())
        .with_context(|| format!("write {}", pd_unit_path.display()))?;

    if opts.systemd_install {
        let sys_dir = Path::new("/etc/systemd/system");
        std::fs::copy(&kms_unit_path, sys_dir.join("penumbra2-kms.service"))
            .context("install penumbra2-kms.service to /etc/systemd/system")?;
        std::fs::copy(&pd_unit_path, sys_dir.join("penumbra2-pd.service"))
            .context("install penumbra2-pd.service to /etc/systemd/system")?;
    }

    println!("Joined {} as observer node '{}'", info.chain_id, moniker);
    println!("  home:             {}", abs_home_str);
    println!("  config:           {}", config_path.display());
    println!("  public bundle:    {}", public_bundle_path.display());
    println!("  systemd units:    {}", systemd_dir.display());
    println!("  bootstrap height: {}", info.current_height);
    println!("  validators hash:  {}", validators_hash_hex);
    println!();
    println!("Next steps:");
    println!("  1. Start syncing immediately (no stake required):");
    println!("       pd simplex-start --home {}", abs_home_str);
    if opts.systemd_install {
        println!("     Or enable systemd services:");
        println!("       sudo systemctl daemon-reload && sudo systemctl enable --now penumbra2-kms penumbra2-pd");
    } else {
        println!("     Or install generated systemd units:");
        println!(
            "       sudo cp {}/penumbra2-*.service /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now penumbra2-kms penumbra2-pd",
            systemd_dir.display()
        );
    }
    println!("  2. Check sync status:");
    println!("       curl -fsS http://{}/status", opts.pq_rpc_bind);
    println!("  3. When ready to validate (same flow on testnet and mainnet):");
    println!("     Fund your operator wallet, publish a validator definition (`pcli validator definition template` / `upload`), and delegate stake.");
    println!("     Your public keys are saved in {}.", public_bundle_path.display());

    Ok(public_bundle)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use axum::{routing::get, Json, Router};
    use penumbra_consensus_simplex::{validator_bonsai_pk_from_seed, SimplexValidatorNode};

    fn sample_bootstrap_info() -> NetworkBootstrapInfo {
        let validators: Vec<ValidatorPublicEntry> = (0..4usize)
            .map(|i| {
                let seed = [0x30u8 + i as u8; 32];
                let node = SimplexValidatorNode::new(i, seed, 0, 1);
                let bpk = validator_bonsai_pk_from_seed(&seed);
                ValidatorPublicEntry::from_identity_with_bonsai(&node.public_identity(), &bpk)
            })
            .collect();
        NetworkBootstrapInfo {
            schema_version: 1,
            chain_id: "penumbra2-testnet".to_string(),
            genesis_unix_ms: 1_700_000_000_000,
            slot_ms: 2000,
            nullify_timeout_ms: 1500,
            epoch_upper_depth: 1,
            zoda_k: 2,
            zoda_n: 4,
            current_height: 42,
            current_view: 41,
            current_epoch: 0,
            latest_app_hash_hex: hex::encode([0x11u8; 32]),
            latest_header_digest_hex: hex::encode([0x22u8; 32]),
            replicated_p2p: false,
            peers: Vec::new(),
            validators,
            epoch_announces: Vec::new(),
        }
    }

    #[tokio::test]
    async fn test_simplex_join_roundtrip_and_permissions() {
        let info = sample_bootstrap_info();
        let app = Router::new().route(
            "/network/bootstrap",
            get(move || {
                let payload = info.clone();
                async move { Json(payload) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("node-home");
        let opts = SimplexJoinOptions {
            bootstrap_url: format!("http://{addr}"),
            home: home.clone(),
            moniker: Some("unit-test-val".to_string()),
            external_address: Some("203.0.113.10:26660".to_string()),
            p2p_bind: "0.0.0.0:26660".parse().unwrap(),
            grpc_bind: "127.0.0.1:18080".parse().unwrap(),
            pq_rpc_bind: "127.0.0.1:26657".parse().unwrap(),
            kms_bind: "127.0.0.1:26690".parse().unwrap(),
            systemd_user: "penumbra".to_string(),
            systemd_install: false,
            pd_bin: PathBuf::from("/usr/local/bin/pd"),
            force: false,
            expected_validators_hash: None,
        };

        let bundle = run_simplex_join(opts.clone()).await.unwrap();
        assert_eq!(bundle.chain_id, "penumbra2-testnet");
        assert_eq!(bundle.moniker, "unit-test-val");
        assert_eq!(bundle.bonsai_pk_hex.len(), 80);
        assert_eq!(bundle.ed25519_kms_pubkey_hex.len(), 64);

        let loaded = SimplexNodeConfig::load_from_home(&home)
            .unwrap()
            .expect("node.toml must exist");
        assert_eq!(loaded.role, "observer");
        assert_eq!(loaded.chain_id, "penumbra2-testnet");
        assert_eq!(loaded.slot_ms, 2000);
        assert_eq!(loaded.zoda_k, 2);
        assert_eq!(loaded.bootstrap_url.as_deref(), Some(opts.bootstrap_url.as_str()));

        let seed_raw = std::fs::read_to_string(home.join(VALIDATOR_SEED_FILENAME)).unwrap();
        let kms_raw = std::fs::read_to_string(home.join(KMS_KEY_FILENAME)).unwrap();
        let pub_raw = std::fs::read_to_string(home.join(VALIDATOR_PUBLIC_FILENAME)).unwrap();
        assert!(!pub_raw.contains(seed_raw.trim()), "public bundle must not leak validator seed");
        assert!(!pub_raw.contains(kms_raw.trim()), "public bundle must not leak KMS key");

        let (ids, pks) =
            crate::pq::load_validators_public_bundle(&home.join(VALIDATORS_PUBLIC_FILENAME))
                .unwrap();
        assert_eq!(ids.len(), 4);
        assert_eq!(pks.unwrap().len(), 4);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let home_mode = std::fs::metadata(&home).unwrap().permissions().mode() & 0o777;
            assert_eq!(home_mode, 0o700);
            for secret in [
                VALIDATOR_SEED_FILENAME,
                KMS_KEY_FILENAME,
                KMS_TOKEN_FILENAME,
                KMS_ENV_FILENAME,
            ] {
                let m = std::fs::metadata(home.join(secret))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(m, 0o600, "{secret} must be chmod 0600");
            }
        }

        let kms_unit =
            std::fs::read_to_string(home.join("systemd/penumbra2-kms.service")).unwrap();
        let pd_unit = std::fs::read_to_string(home.join("systemd/penumbra2-pd.service")).unwrap();
        assert!(!kms_unit.contains('<') && !kms_unit.contains('>'));
        assert!(!pd_unit.contains('<') && !pd_unit.contains('>'));
        assert!(kms_unit.contains("--bind 127.0.0.1:26690"));
        assert!(!kms_unit.contains("--listen"));

        // Re-run without --force must fail.
        assert!(run_simplex_join(opts.clone()).await.is_err());

        // Re-run with mismatched --expected-validators-hash must fail closed.
        let mut bad_hash_opts = opts.clone();
        bad_hash_opts.force = true;
        bad_hash_opts.expected_validators_hash = Some("00".repeat(32));
        assert!(run_simplex_join(bad_hash_opts).await.is_err());

        // Re-run with --force and matching hash must succeed and preserve existing secrets.
        let vjson = std::fs::read_to_string(home.join(VALIDATORS_PUBLIC_FILENAME)).unwrap();
        let expected_vhash = hex::encode(penumbra_pq_pool::blake3_hash(
            b"penumbra2-validators-public-v1",
            vjson.as_bytes(),
        ));
        let mut force_opts = opts;
        force_opts.force = true;
        force_opts.expected_validators_hash = Some(expected_vhash);
        run_simplex_join(force_opts).await.unwrap();
        assert_eq!(
            std::fs::read_to_string(home.join(VALIDATOR_SEED_FILENAME)).unwrap(),
            seed_raw
        );
        assert_eq!(
            std::fs::read_to_string(home.join(KMS_KEY_FILENAME)).unwrap(),
            kms_raw
        );

        srv.abort();
    }
}
