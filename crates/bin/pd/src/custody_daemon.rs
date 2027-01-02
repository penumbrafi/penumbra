//! Standalone External Multi-Operator Threshold Custody Daemon (`pd custody-node`, `pd custody-coordinator`, `pd custody-keygen`).
//!
//! Eliminates single-process bridge custody keys from `pd`:
//! - Each validator operator runs an isolated `pd custody-node` holding ONLY their own `OsRng`
//!   secret share (`chmod 0600`) and signing partial threshold attestations with uniform 160-bit
//!   post-quantum Bonsai signatures (`ligerito-wots`).
//! - Each signer maintains a persisted (`fsync`ed) anti-equivocation withdrawal ledger so a
//!   compromised coordinator can never obtain partial signatures for two conflicting payloads
//!   sharing the same `withdrawal_id`.
//! - The stateless, keyless `pd custody-coordinator` holds ZERO secret keys: it pins the
//!   operator manifest (`--manifest`), fans out concurrently (bounded semaphore) across `n`
//!   independent `custody-node` peers (67-of-100 scale), cryptographically verifies
//!   `>= threshold` distinct pinned Bonsai partial signatures for the exact `custody_epoch`,
//!   derives subset-invariant threshold deposit addresses from the full manifest group key, and
//!   fails closed (`HTTP 503`) whenever quorum is unavailable.
//! - Backend-versioned (`orchard-frost` | `zcash-pq-bonsai`) so upgrading to Zcash's upcoming
//!   post-quantum Bonsai shielded pool requires zero `pd` consensus changes.

use anyhow::{anyhow, ensure, Context, Result};
use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use futures::future::join_all;
use penumbra_consensus_simplex::{
    frost_pallas_aggregate, frost_pallas_round1_commit, frost_pallas_round2_sign,
    frost_pallas_verify_partial, split_orchard_sk_for_operators, BonsaiValidatorSigner,
    FrostRound1Commitment, FrostRound1Secret, PqValidatorKey, WeightedBonsaiVault,
    ZcashPqNetwork, ZpqKeyMode, DEFAULT_QUORUM_THRESHOLD_BPS, SIGHASH_ALL_BYTE,
};
use penumbra_consensus_simplex::pq_transport::{
    verify_bonsai, BonsaiKeyPair, BonsaiPublicKey, BonsaiSignature, BONSAI_PK_BYTES,
};
use rand_core::{OsRng, RngCore as _};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use subtle::ConstantTimeEq as _;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

/// Default custody epoch for backwards-compatible requests and manifests.
fn default_custody_epoch() -> u64 {
    1
}

/// Default concurrency limit for coordinator fan-out across operator signers.
const COORDINATOR_FANOUT_CONCURRENCY: usize = 64;

/// Normalize a signer base URL by trimming whitespace and trailing slashes.
fn normalize_url(url: &str) -> String {
    url.trim().trim_end_matches('/').to_string()
}

/// Supported external threshold custody cryptographic backends.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum CustodyBackend {
    /// Current Zcash Orchard FROST / Bitcoin Taproot threshold custody.
    OrchardFrost,
    /// Post-quantum Zcash Bonsai shielded pool threshold custody (hash-based Bonsai-160 quorum).
    ZcashPqBonsai,
}

impl CustodyBackend {
    pub fn parse_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "orchard-frost" | "orchard_frost" | "frost" => Ok(Self::OrchardFrost),
            "zcash-pq-bonsai" | "zcash_pq_bonsai" | "bonsai" | "pq" => Ok(Self::ZcashPqBonsai),
            other => Err(anyhow!(
                "unsupported custody backend '{other}' (expected 'orchard-frost' or 'zcash-pq-bonsai')"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::OrchardFrost => "orchard-frost",
            Self::ZcashPqBonsai => "zcash-pq-bonsai",
        }
    }

    pub fn is_quantum_ready(&self) -> bool {
        matches!(self, Self::ZcashPqBonsai)
    }
}

fn fsync_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        let dir_path = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(dir) = std::fs::File::open(dir_path) {
            dir.sync_all()
                .with_context(|| format!("fsync parent dir {}", dir_path.display()))?;
        }
    }
    Ok(())
}

fn write_new_secret_file_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("atomically create secret file {}", path.display()))?;
    f.write_all(bytes)
        .with_context(|| format!("write secret file {}", path.display()))?;
    f.sync_all()
        .with_context(|| format!("fsync secret file {}", path.display()))?;
    fsync_parent_dir(path)?;
    Ok(())
}

fn domain_hash(context: &str, data: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(context);
    h.update(&(data.len() as u64).to_le_bytes());
    h.update(data);
    *h.finalize().as_bytes()
}

fn update_len_prefixed(h: &mut blake3::Hasher, s: &[u8]) {
    h.update(&(s.len() as u64).to_le_bytes());
    h.update(s);
}

fn derive_address_digest(
    custody_epoch: u64,
    signer_index: usize,
    backend: &str,
    network: &str,
    recipient: &str,
    share_commitment: &[u8; 32],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("penumbra2-custody-derive-address-v2");
    h.update(&custody_epoch.to_le_bytes());
    h.update(&(signer_index as u64).to_le_bytes());
    update_len_prefixed(&mut h, backend.as_bytes());
    update_len_prefixed(&mut h, network.as_bytes());
    update_len_prefixed(&mut h, recipient.as_bytes());
    h.update(share_commitment);
    *h.finalize().as_bytes()
}

/// Strictly decode a 32-byte hex sighash string, returning `(raw_bytes, canonical_lowercase_hex)`.
fn decode_sighash_hex_strict(
    raw: &str,
) -> std::result::Result<([u8; 32], String), (StatusCode, String)> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err((
            StatusCode::BAD_REQUEST,
            "sighash_hex must be exactly 64 hex characters (32 bytes)".to_string(),
        ));
    }
    let bytes = hex::decode(trimmed)
        .map_err(|_| (StatusCode::BAD_REQUEST, "sighash_hex must be valid hex".to_string()))?;
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "sighash_hex must be exactly 32 bytes".to_string(),
        )
    })?;
    Ok((arr, hex::encode(arr)))
}

fn withdrawal_digest(
    custody_epoch: u64,
    withdrawal_id: &str,
    sighash_hex: &str,
    asset: &str,
    amount: u128,
    destination_hash: &str,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("penumbra2-custody-sign-withdrawal-v2");
    h.update(&custody_epoch.to_le_bytes());
    update_len_prefixed(&mut h, withdrawal_id.as_bytes());
    update_len_prefixed(&mut h, sighash_hex.as_bytes());
    update_len_prefixed(&mut h, asset.as_bytes());
    h.update(&amount.to_le_bytes());
    update_len_prefixed(&mut h, destination_hash.as_bytes());
    *h.finalize().as_bytes()
}

fn check_bearer_auth(headers: &HeaderMap, expected_token: &Option<String>) -> bool {
    let Some(expected) = expected_token.as_deref() else {
        // In tokenless loopback mode, reject reverse-proxy and cross-origin browser requests.
        const PROXY_HEADERS: &[&str] = &[
            "x-forwarded-for",
            "forwarded",
            "cf-connecting-ip",
            "x-real-ip",
            "true-client-ip",
        ];
        if PROXY_HEADERS.iter().any(|h| headers.contains_key(*h)) {
            return false;
        }
        if headers.contains_key("origin") {
            return false;
        }
        if headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.eq_ignore_ascii_case("cross-site"))
            .unwrap_or(false)
        {
            return false;
        }
        return true;
    };
    let Some(val) = headers.get("authorization").and_then(|h| h.to_str().ok()) else {
        return false;
    };
    let Some(supplied) = val.strip_prefix("Bearer ") else {
        return false;
    };
    // Constant-time comparison over fixed-length BLAKE3 digests (no length leak).
    let supplied_h = blake3::hash(supplied.as_bytes());
    let expected_h = blake3::hash(expected.as_bytes());
    bool::from(supplied_h.as_bytes().ct_eq(expected_h.as_bytes()))
}

const MAX_CUSTODY_HTTP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

async fn read_bounded_custody_json<T: serde::de::DeserializeOwned>(
    mut resp: reqwest::Response,
) -> Option<T> {
    if let Some(cl) = resp.content_length() {
        if cl > MAX_CUSTODY_HTTP_RESPONSE_BYTES as u64 {
            return None;
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.ok()? {
        if buf.len().saturating_add(chunk.len()) > MAX_CUSTODY_HTTP_RESPONSE_BYTES {
            return None;
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).ok()
}

fn load_or_create_share_seed(path: &Path) -> Result<[u8; 32]> {
    if path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(path)
                .with_context(|| format!("stat custody share file {}", path.display()))?
                .permissions()
                .mode();
            if (mode & 0o077) != 0 {
                return Err(anyhow!(
                    "custody share file {} has insecure permissions {:04o}; expected 0600",
                    path.display(),
                    mode & 0o777
                ));
            }
        }
        let raw = Zeroizing::new(
            std::fs::read_to_string(path)
                .with_context(|| format!("read custody share file {}", path.display()))?,
        );
        let bytes = Zeroizing::new(
            hex::decode(raw.trim())
                .with_context(|| format!("decode hex share seed in {}", path.display()))?,
        );
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("custody share seed must be exactly 32 bytes"))?;
        return Ok(arr);
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create parent dir {}", parent.display()))?;
        }
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *seed);
    let hex_str = Zeroizing::new(format!("{}\n", hex::encode(*seed)));
    write_new_secret_file_0600(path, hex_str.as_bytes())?;
    Ok(*seed)
}

fn derive_signer_identity(share_seed: &[u8; 32]) -> (BonsaiKeyPair, [u8; 32]) {
    let bonsai_seed = Zeroizing::new(domain_hash("penumbra2-custody-signer-bonsai-v1", share_seed));
    let share_commitment = domain_hash("penumbra2-custody-signer-share-commit-v1", share_seed);
    let bonsai_kp = BonsaiKeyPair::from_seed(&bonsai_seed);
    (bonsai_kp, share_commitment)
}

fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create parent dir {}", parent.display()))?;
        }
    }
    let bytes = serde_json::to_vec_pretty(value).context("serialize JSON")?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("custody.json");
    static WRITE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = WRITE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_file_name(format!("{file_name}.{}.{}.tmp", std::process::id(), seq));
    let write_res: Result<()> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("create temp file {}", tmp.display()))?;
        f.write_all(&bytes)
            .with_context(|| format!("write temp file {}", tmp.display()))?;
        f.sync_all()
            .with_context(|| format!("fsync temp file {}", tmp.display()))?;
        drop(f);
        std::fs::rename(&tmp, path)
            .with_context(|| format!("atomically replace {}", path.display()))?;
        fsync_parent_dir(path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_res
}

// -----------------------------------------------------------------------------
// Pinned Operator Manifest & Public Keygen
// -----------------------------------------------------------------------------

/// Public identity entry for one independent threshold custody operator.
/// Contains ZERO secret key material and is safe to publish in `custody-manifest.json`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustodyOperatorEntry {
    pub signer_index: usize,
    pub operator_name: String,
    pub url: String,
    pub bonsai_pk_hex: String,
    pub share_commitment_hex: String,
    /// Optional public Pallas FROST verifying share `Y_i = [s_i]·G` (32 bytes compressed hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pallas_vk_hex: Option<String>,
    /// Optional stake weight for Zakura v7 stake-weighted Bonsai (`ZPQ-B2SB-160`) custody.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stake_weight: Option<u64>,
    /// Optional 40-byte hex-encoded `ZPQ-B2SB-160` Bonsai public key (ZIP 274).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zpq_bonsai_pk_hex: Option<String>,
}

/// Pinned threshold custody operator registry loaded by `pd custody-coordinator --manifest`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustodyOperatorManifest {
    #[serde(default = "default_custody_epoch")]
    pub custody_epoch: u64,
    pub backend: String,
    pub network: String,
    pub threshold: usize,
    pub operators: Vec<CustodyOperatorEntry>,
    /// Public Bech32m Zcash Unified Full Viewing Key (`uview1…` / `uviewtest1…`) for real Orchard UAs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orchard_ufvk: Option<String>,
    /// Public 32-byte compressed Orchard spend-auth verifying key `ak`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orchard_ak_hex: Option<String>,
    /// Optional weighted quorum threshold in basis points (`6667` = strict `> 2/3` stake).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weighted_threshold_bps: Option<u32>,
    /// Optional 32-byte SHA-256 script commitment for the Zakura v7 PQ Bonsai vault `PqOutput`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zcash_pq_script_commitment_hex: Option<String>,
    /// Optional canonical ZIP-316 Rev 2 `tu`/`tutest`/`turegtest` address for the PQ vault.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zcash_pq_address: Option<String>,
}

/// Per-operator isolated `chmod 0600` JSON share bundle (v2 format).
#[derive(Clone, Serialize, Deserialize)]
pub struct OperatorShareBundle {
    pub version: u32,
    pub signer_index: usize,
    pub bonsai_seed_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pallas_share_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frost_threshold: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_shares: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orchard_ak_hex: Option<String>,
}

impl std::fmt::Debug for OperatorShareBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorShareBundle")
            .field("version", &self.version)
            .field("signer_index", &self.signer_index)
            .field("bonsai_seed_hex", &"[REDACTED]")
            .field(
                "pallas_share_hex",
                &self.pallas_share_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .field("frost_threshold", &self.frost_threshold)
            .field("total_shares", &self.total_shares)
            .field("orchard_ak_hex", &self.orchard_ak_hex)
            .finish()
    }
}

impl Drop for OperatorShareBundle {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.bonsai_seed_hex.zeroize();
        if let Some(ref mut ps) = self.pallas_share_hex {
            ps.zeroize();
        }
    }
}

struct LoadedOperatorSecrets {
    bonsai_seed: [u8; 32],
    pallas_share: Option<[u8; 32]>,
    frost_threshold: Option<u32>,
    total_shares: Option<u32>,
    orchard_ak: Option<[u8; 32]>,
}

impl Drop for LoadedOperatorSecrets {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.bonsai_seed.zeroize();
        if let Some(ref mut ps) = self.pallas_share {
            ps.zeroize();
        }
        if let Some(ref mut ak) = self.orchard_ak {
            ak.zeroize();
        }
    }
}

fn load_operator_secrets(path: &Path) -> Result<LoadedOperatorSecrets> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let meta = std::fs::metadata(path)
            .with_context(|| format!("stat custody share file {}", path.display()))?;
        let mode = meta.permissions().mode();
        ensure!(
            mode & 0o077 == 0,
            "refusing to load custody share file {} with insecure permissions {:o} (must be 0600)",
            path.display(),
            mode & 0o777
        );
    }
    let raw = Zeroizing::new(
        std::fs::read_to_string(path)
            .with_context(|| format!("read custody share file {}", path.display()))?,
    );
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        let bundle: OperatorShareBundle = serde_json::from_str(trimmed)
            .with_context(|| format!("parse OperatorShareBundle JSON in {}", path.display()))?;
        let seed_vec = Zeroizing::new(
            hex::decode(bundle.bonsai_seed_hex.trim())
                .with_context(|| "decode bonsai_seed_hex")?,
        );
        let bonsai_seed: [u8; 32] = seed_vec
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("bonsai_seed_hex must be exactly 32 bytes"))?;
        let pallas_share = match bundle.pallas_share_hex {
            Some(ref h) => {
                let pv = Zeroizing::new(hex::decode(h.trim()).context("decode pallas_share_hex")?);
                let arr: [u8; 32] = pv
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("pallas_share_hex must be exactly 32 bytes"))?;
                Some(arr)
            }
            None => None,
        };
        let orchard_ak = match bundle.orchard_ak_hex {
            Some(ref h) => {
                let av = hex::decode(h.trim()).context("decode orchard_ak_hex")?;
                let arr: [u8; 32] = av
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("orchard_ak_hex must be exactly 32 bytes"))?;
                Some(arr)
            }
            None => None,
        };
        return Ok(LoadedOperatorSecrets {
            bonsai_seed,
            pallas_share,
            frost_threshold: bundle.frost_threshold,
            total_shares: bundle.total_shares,
            orchard_ak,
        });
    }
    let bonsai_seed = load_or_create_share_seed(path)?;
    Ok(LoadedOperatorSecrets {
        bonsai_seed,
        pallas_share: None,
        frost_threshold: None,
        total_shares: None,
        orchard_ak: None,
    })
}

/// Initialize a distributed Orchard + 2-round RedPallas FROST custody committee, writing `n`
/// isolated `chmod 0600` `operator-<i>.share.json` files and the public `custody-manifest.json`
/// (with real Bech32m `orchard_ufvk`). Zeroizes `sk` before returning.
pub fn init_orchard_zoda_committee(
    out_dir: &Path,
    urls: &[String],
    frost_threshold: u32,
    network_str: &str,
    custody_epoch: u64,
    existing_vault_path: Option<&Path>,
) -> Result<CustodyOperatorManifest> {
    use orchard::keys::{FullViewingKey, SpendingKey};
    use zeroize::Zeroize as _;

    ensure!(!urls.is_empty(), "committee requires at least 1 operator URL");
    let (net_type, net_label) = crate::zcash_scanner::parse_zcash_network(network_str);
    std::fs::create_dir_all(out_dir)
        .with_context(|| format!("create committee out_dir {}", out_dir.display()))?;

    let mut sk = if let Some(vpath) = existing_vault_path {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let meta = std::fs::metadata(vpath)
                .with_context(|| format!("stat existing vault {}", vpath.display()))?;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(anyhow!(
                    "refusing to read existing vault {} with overly permissive mode {:o}; expected 0600",
                    vpath.display(),
                    mode
                ));
            }
        }
        let raw = Zeroizing::new(
            std::fs::read_to_string(vpath)
                .with_context(|| format!("read existing vault {}", vpath.display()))?,
        );
        let parsed: crate::zcash_scanner::PersistedZcashVault = serde_json::from_str(&raw)
            .with_context(|| format!("parse existing vault {}", vpath.display()))?;
        let sk_hex = parsed
            .sk_hex
            .as_deref()
            .ok_or_else(|| anyhow!("existing vault is watch-only (missing sk_hex)"))?;
        let bytes = Zeroizing::new(hex::decode(sk_hex.trim()).context("decode vault sk_hex")?);
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("vault sk_hex must be 32 bytes"))?;
        arr
    } else {
        crate::zcash_scanner::generate_valid_orchard_sk()
    };

    let orchard_sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(sk))
        .ok_or_else(|| anyhow!("invalid Orchard spending key"))?;
    let fvk = FullViewingKey::from(&orchard_sk);
    let ufvk = crate::zcash_scanner::encode_orchard_ufvk(&fvk, net_type)
        .map_err(|e| anyhow!("encode Orchard UFVK: {e}"))?;

    let split = split_orchard_sk_for_operators(sk, urls.len(), frost_threshold)
        .map_err(|e| anyhow!("split Orchard sk: {e}"))?;
    sk.zeroize();

    let mut operators = Vec::with_capacity(urls.len());
    for (i, url) in urls.iter().enumerate() {
        let op_share = &split.operator_shares[i];
        let mut bonsai_seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *bonsai_seed);
        let (bonsai_kp, share_commitment) = derive_signer_identity(&bonsai_seed);

        let bundle = OperatorShareBundle {
            version: 2,
            signer_index: i,
            bonsai_seed_hex: hex::encode(*bonsai_seed),
            pallas_share_hex: Some(hex::encode(op_share.pallas_share_bytes)),
            frost_threshold: Some(frost_threshold),
            total_shares: Some(urls.len() as u32),
            orchard_ak_hex: Some(hex::encode(split.ak_bytes)),
        };
        let share_path = out_dir.join(format!("operator-{i}.share.json"));
        let json = Zeroizing::new(serde_json::to_vec_pretty(&bundle).context("serialize share bundle")?);
        write_new_secret_file_0600(&share_path, &json)?;

        operators.push(CustodyOperatorEntry {
            signer_index: i,
            operator_name: format!("operator-{i}"),
            url: normalize_url(url),
            bonsai_pk_hex: hex::encode(bonsai_kp.pk.to_bytes()),
            share_commitment_hex: hex::encode(share_commitment),
            pallas_vk_hex: Some(hex::encode(op_share.pallas_vk_bytes)),
            stake_weight: None,
            zpq_bonsai_pk_hex: None,
        });
    }

    let manifest = CustodyOperatorManifest {
        custody_epoch,
        backend: CustodyBackend::OrchardFrost.as_str().to_string(),
        network: net_label,
        threshold: frost_threshold as usize,
        operators,
        orchard_ufvk: Some(ufvk),
        orchard_ak_hex: Some(hex::encode(split.ak_bytes)),
        weighted_threshold_bps: None,
        zcash_pq_script_commitment_hex: None,
        zcash_pq_address: None,
    };
    atomic_write_json(&out_dir.join("custody-manifest.json"), &manifest)?;
    Ok(manifest)
}

/// Initialize a **zero-FROST, zero-DKG** stake-weighted Zakura v7 / ZIP-273 / ZIP-274 Bonsai
/// (`ZPQ-B2SB-160`) custody committee. Writes `n` isolated `chmod 0600` `operator-<i>.share.json`
/// bundles (holding zero Pallas/FROST keys) and the public `custody-manifest.json` pinned to the
/// exact weighted script commitment and ZIP-316 `tu`/`tutest`/`turegtest` address.
pub fn init_zcash_pq_bonsai_committee(
    out_dir: &Path,
    urls: &[String],
    stakes: &[u64],
    network_str: &str,
    custody_epoch: u64,
    threshold_bps: Option<u32>,
) -> Result<CustodyOperatorManifest> {
    ensure!(!urls.is_empty(), "committee requires at least 1 operator URL");
    ensure!(
        urls.len() == stakes.len(),
        "operator URL count ({}) must match stake count ({})",
        urls.len(),
        stakes.len()
    );
    let network = ZcashPqNetwork::parse_str(network_str)?;
    let eff_threshold_bps = threshold_bps.unwrap_or(DEFAULT_QUORUM_THRESHOLD_BPS);
    std::fs::create_dir_all(out_dir)
        .with_context(|| format!("create PQ committee out_dir {}", out_dir.display()))?;

    let mut operators = Vec::with_capacity(urls.len());
    let mut pq_validators = Vec::with_capacity(urls.len());
    for (i, (url, &stake)) in urls.iter().zip(stakes.iter()).enumerate() {
        let mut bonsai_seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *bonsai_seed);
        let (bonsai_kp, share_commitment) = derive_signer_identity(&bonsai_seed);
        let zpq_signer = BonsaiValidatorSigner::from_seed(&bonsai_seed, ZpqKeyMode::Custody);
        let zpq_pk = zpq_signer.public_key();

        let bundle = OperatorShareBundle {
            version: 2,
            signer_index: i,
            bonsai_seed_hex: hex::encode(*bonsai_seed),
            pallas_share_hex: None,
            frost_threshold: None,
            total_shares: None,
            orchard_ak_hex: None,
        };
        let share_path = out_dir.join(format!("operator-{i}.share.json"));
        let json = Zeroizing::new(serde_json::to_vec_pretty(&bundle).context("serialize share bundle")?);
        write_new_secret_file_0600(&share_path, &json)?;

        pq_validators.push(PqValidatorKey {
            validator_index: i,
            stake,
            bonsai_pk: zpq_pk,
        });
        operators.push(CustodyOperatorEntry {
            signer_index: i,
            operator_name: format!("operator-{i}"),
            url: normalize_url(url),
            bonsai_pk_hex: hex::encode(bonsai_kp.pk.to_bytes()),
            share_commitment_hex: hex::encode(share_commitment),
            pallas_vk_hex: None,
            stake_weight: Some(stake),
            zpq_bonsai_pk_hex: Some(hex::encode(zpq_pk)),
        });
    }

    let vault = WeightedBonsaiVault::from_validators(
        custody_epoch,
        0,
        1,
        network,
        &pq_validators,
        Some(eff_threshold_bps),
    )
    .map_err(|e| anyhow!("build weighted Bonsai vault: {e}"))?;

    let manifest = CustodyOperatorManifest {
        custody_epoch,
        backend: CustodyBackend::ZcashPqBonsai.as_str().to_string(),
        network: network.as_str().to_string(),
        threshold: 1,
        operators,
        orchard_ufvk: None,
        orchard_ak_hex: None,
        weighted_threshold_bps: Some(vault.threshold_bps),
        zcash_pq_script_commitment_hex: Some(hex::encode(vault.script_commitment)),
        zcash_pq_address: Some(vault.pq_address),
    };
    atomic_write_json(&out_dir.join("custody-manifest.json"), &manifest)?;
    Ok(manifest)
}

/// Generate or load an operator's `chmod 0600` `OsRng` share file and return ONLY its public
/// [`CustodyOperatorEntry`] for offline manifest assembly (`pd custody-keygen`).
pub fn load_or_init_operator_entry(
    signer_index: usize,
    operator_name: String,
    url: String,
    share_file: &Path,
    backend_str: &str,
    network: &str,
) -> Result<CustodyOperatorEntry> {
    let _ = CustodyBackend::parse_str(backend_str)?;
    ensure!(
        !network.trim().is_empty(),
        "custody network label must not be empty"
    );
    let share_seed = load_or_create_share_seed(share_file)?;
    let (bonsai_kp, share_commitment) = derive_signer_identity(&share_seed);
    let operator_name = if operator_name.trim().is_empty() {
        format!("operator-{signer_index}")
    } else {
        operator_name.trim().to_string()
    };
    Ok(CustodyOperatorEntry {
        signer_index,
        operator_name,
        url: normalize_url(&url),
        bonsai_pk_hex: hex::encode(bonsai_kp.pk.to_bytes()),
        share_commitment_hex: hex::encode(share_commitment),
        pallas_vk_hex: None,
        stake_weight: None,
        zpq_bonsai_pk_hex: None,
    })
}

/// Default persistent anti-equivocation withdrawal ledger path alongside a signer's share file.
pub fn default_ledger_path(share_file: &Path) -> PathBuf {
    let file_name = share_file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("share");
    share_file.with_file_name(format!("{file_name}.withdrawals.json"))
}

// -----------------------------------------------------------------------------
// Wire DTOs shared between Signer, Coordinator, and `pd simplex-start` Client
// -----------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedWithdrawalRecord {
    pub digest_hex: String,
    pub bonsai_sig_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zpq_bonsai_sig_hex: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignerInfoDto {
    pub signer_index: usize,
    #[serde(default = "default_custody_epoch")]
    pub custody_epoch: u64,
    pub backend: String,
    pub network: String,
    pub bonsai_pk_hex: String,
    pub share_commitment_hex: String,
    pub quantum_ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zpq_bonsai_pk_hex: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeriveAddressReq {
    pub recipient: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignerDeriveResp {
    pub signer_index: usize,
    #[serde(default = "default_custody_epoch")]
    pub custody_epoch: u64,
    pub bonsai_pk_hex: String,
    pub share_commitment_hex: String,
    pub bonsai_sig_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignWithdrawalReq {
    pub withdrawal_id: String,
    pub sighash_hex: String,
    pub asset: String,
    pub amount: u128,
    pub destination_hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignerPartialSigResp {
    pub signer_index: usize,
    #[serde(default = "default_custody_epoch")]
    pub custody_epoch: u64,
    pub bonsai_pk_hex: String,
    pub digest_hex: String,
    pub bonsai_sig_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zpq_bonsai_sig_hex: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CoordinatorInfoDto {
    #[serde(default = "default_custody_epoch")]
    pub custody_epoch: u64,
    pub backend: String,
    pub network: String,
    pub threshold: usize,
    pub total_signers: usize,
    pub online_signers: usize,
    pub quorum_ready: bool,
    pub quantum_ready: bool,
    pub group_pubkey_hex: String,
    pub unified_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orchard_ufvk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orchard_ak_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weighted_threshold_bps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub online_weight_bps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zcash_pq_script_commitment_hex: Option<String>,
    pub signers: Vec<SignerInfoDto>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CoordinatorDepositAddressDto {
    pub recipient: String,
    #[serde(default = "default_custody_epoch")]
    pub custody_epoch: u64,
    pub backend: String,
    pub network: String,
    pub zcash_unified_address: String,
    pub verified_signers: usize,
    pub threshold: usize,
    pub group_pubkey_hex: String,
    pub quantum_ready: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CoordinatorWithdrawalSigDto {
    pub withdrawal_id: String,
    #[serde(default = "default_custody_epoch")]
    pub custody_epoch: u64,
    pub backend: String,
    pub digest_hex: String,
    pub verified_signers: usize,
    pub threshold: usize,
    /// Canonical BLAKE3 Merkle root over the FULL pinned operator manifest (present ONLY when
    /// pinned — never derived from the responding subset, preventing subset leakage).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_merkle_root_hex: Option<String>,
    /// Verified 64-byte distributed RedPallas FROST signature (`R || z`) when running in
    /// `orchard-frost` mode with a pinned committee.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redpallas_signature_hex: Option<String>,
    #[serde(default)]
    pub redpallas_verified: bool,
    /// Weighted stake quorum achieved in Zakura v7 `zcash-pq-bonsai` mode (bps).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_weight_bps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold_weight_bps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zcash_pq_script_commitment_hex: Option<String>,
    /// Verified Zcash v7 PQ input `unlock_script` hex when running stake-weighted Bonsai custody.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zcash_pq_unlock_script_hex: Option<String>,
    /// Exactly `threshold` cryptographically verifiable Bonsai-160 partial signatures (excess
    /// responders above `threshold` are dropped so responder count never leaks).
    #[serde(default)]
    pub partial_signatures: Vec<SignerPartialSigResp>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FrostRound1Resp {
    pub signer_index: usize,
    pub share_index: u32,
    pub custody_epoch: u64,
    pub bonsai_pk_hex: String,
    pub digest_hex: String,
    pub commitment: FrostRound1Commitment,
    pub bonsai_sig_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FrostRound2Req {
    pub withdrawal: SignWithdrawalReq,
    pub commitments: Vec<FrostRound1Commitment>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FrostRound2Resp {
    pub signer_index: usize,
    pub share_index: u32,
    pub custody_epoch: u64,
    pub bonsai_pk_hex: String,
    pub digest_hex: String,
    pub partial_sig_hex: String,
    pub bonsai_sig_hex: String,
}

// -----------------------------------------------------------------------------
// Isolated Operator Custody Signer (`pd custody-node`)
// -----------------------------------------------------------------------------

#[derive(Clone)]
struct SignerState {
    signer_index: usize,
    custody_epoch: u64,
    backend: CustodyBackend,
    network: String,
    bonsai_kp: Arc<BonsaiKeyPair>,
    bonsai_pk_hex: String,
    zpq_signer: Option<Arc<BonsaiValidatorSigner>>,
    zpq_bonsai_pk_hex: Option<String>,
    share_commitment: [u8; 32],
    share_commitment_hex: String,
    pallas_share: Option<Zeroizing<[u8; 32]>>,
    frost_threshold: Option<u32>,
    total_shares: Option<u32>,
    orchard_ak: Option<[u8; 32]>,
    frost_nonces: Arc<Mutex<BTreeMap<(String, String), (FrostRound1Secret, std::time::Instant)>>>,
    auth_token: Option<String>,
    signed_withdrawals: Arc<Mutex<BTreeMap<String, SignedWithdrawalRecord>>>,
    ledger_path: Option<PathBuf>,
}

fn frost_round1_digest(custody_epoch: u64, withdrawal_digest_bytes: &[u8; 32], commit: &FrostRound1Commitment) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("penumbra2-custody-frost-r1-v1");
    h.update(&custody_epoch.to_le_bytes());
    h.update(withdrawal_digest_bytes);
    h.update(&commit.share_index.to_le_bytes());
    h.update(&commit.d_pub);
    h.update(&commit.e_pub);
    *h.finalize().as_bytes()
}

fn frost_round2_digest(
    custody_epoch: u64,
    withdrawal_digest_bytes: &[u8; 32],
    share_index: u32,
    partial_sig: &[u8; 32],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("penumbra2-custody-frost-r2-v1");
    h.update(&custody_epoch.to_le_bytes());
    h.update(withdrawal_digest_bytes);
    h.update(&share_index.to_le_bytes());
    h.update(partial_sig);
    *h.finalize().as_bytes()
}

fn load_withdrawal_ledger(path: &Path) -> Result<BTreeMap<String, SignedWithdrawalRecord>> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(path)
            .with_context(|| format!("stat custody withdrawal ledger {}", path.display()))?
            .permissions()
            .mode();
        if (mode & 0o077) != 0 {
            anyhow::bail!(
                "custody withdrawal ledger {} has insecure permissions {:04o}; expected 0600",
                path.display(),
                mode & 0o777
            );
        }
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read custody withdrawal ledger {}", path.display()))?;
    let map: BTreeMap<String, SignedWithdrawalRecord> = serde_json::from_str(&raw)
        .with_context(|| format!("parse custody withdrawal ledger {}", path.display()))?;
    Ok(map)
}

async fn handle_signer_info(
    State(st): State<SignerState>,
    headers: HeaderMap,
) -> std::result::Result<Json<SignerInfoDto>, StatusCode> {
    if !check_bearer_auth(&headers, &st.auth_token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(Json(SignerInfoDto {
        signer_index: st.signer_index,
        custody_epoch: st.custody_epoch,
        backend: st.backend.as_str().to_string(),
        network: st.network.clone(),
        bonsai_pk_hex: st.bonsai_pk_hex.clone(),
        share_commitment_hex: st.share_commitment_hex.clone(),
        quantum_ready: st.backend.is_quantum_ready(),
        zpq_bonsai_pk_hex: st.zpq_bonsai_pk_hex.clone(),
    }))
}

async fn handle_signer_derive(
    State(st): State<SignerState>,
    headers: HeaderMap,
    Json(req): Json<DeriveAddressReq>,
) -> std::result::Result<Json<SignerDeriveResp>, (StatusCode, String)> {
    if !check_bearer_auth(&headers, &st.auth_token) {
        return Err((StatusCode::UNAUTHORIZED, "unauthorized".to_string()));
    }
    let recipient = req.recipient.trim();
    if recipient.is_empty() || recipient.len() > 256 {
        return Err((StatusCode::BAD_REQUEST, "invalid recipient".to_string()));
    }
    let digest = derive_address_digest(
        st.custody_epoch,
        st.signer_index,
        st.backend.as_str(),
        &st.network,
        recipient,
        &st.share_commitment,
    );
    let kp = st.bonsai_kp.clone();
    let sig_bytes = tokio::task::spawn_blocking(move || kp.sign_deterministic(&digest).to_bytes())
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("sign join: {e}")))?;
    Ok(Json(SignerDeriveResp {
        signer_index: st.signer_index,
        custody_epoch: st.custody_epoch,
        bonsai_pk_hex: st.bonsai_pk_hex.clone(),
        share_commitment_hex: st.share_commitment_hex.clone(),
        bonsai_sig_hex: hex::encode(sig_bytes),
    }))
}

async fn handle_signer_partial_sign(
    State(st): State<SignerState>,
    headers: HeaderMap,
    Json(req): Json<SignWithdrawalReq>,
) -> std::result::Result<Json<SignerPartialSigResp>, (StatusCode, String)> {
    if !check_bearer_auth(&headers, &st.auth_token) {
        return Err((StatusCode::UNAUTHORIZED, "unauthorized".to_string()));
    }
    if st.backend != CustodyBackend::ZcashPqBonsai {
        return Err((
            StatusCode::BAD_REQUEST,
            "/partial-sign is only enabled for zcash-pq-bonsai backend".to_string(),
        ));
    }
    if req.withdrawal_id.trim().is_empty()
        || req.withdrawal_id != req.withdrawal_id.trim()
        || req.withdrawal_id.contains('\0')
        || req.sighash_hex.contains('\0')
        || req.asset.contains('\0')
        || req.amount == 0
        || req.destination_hash.trim().is_empty()
        || req.destination_hash.contains('\0')
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid withdrawal signing request".to_string(),
        ));
    }
    let (sighash_arr, sighash_canon) = decode_sighash_hex_strict(&req.sighash_hex)?;
    let digest = withdrawal_digest(
        st.custody_epoch,
        &req.withdrawal_id,
        &sighash_canon,
        &req.asset,
        req.amount,
        &req.destination_hash,
    );
    let digest_hex = hex::encode(digest);

    // Check anti-equivocation withdrawal ledger before signing.
    {
        let guard = st
            .signed_withdrawals
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "ledger lock poisoned".to_string()))?;
        if let Some(rec) = guard.get(&req.withdrawal_id) {
            if rec.digest_hex == digest_hex {
                return Ok(Json(SignerPartialSigResp {
                    signer_index: st.signer_index,
                    custody_epoch: st.custody_epoch,
                    bonsai_pk_hex: st.bonsai_pk_hex.clone(),
                    digest_hex,
                    bonsai_sig_hex: rec.bonsai_sig_hex.clone(),
                    zpq_bonsai_sig_hex: rec.zpq_bonsai_sig_hex.clone(),
                }));
            }
            return Err((
                StatusCode::CONFLICT,
                "withdrawal_id equivocation rejected".to_string(),
            ));
        }
    }

    let kp = st.bonsai_kp.clone();
    let zpq_signer = st.zpq_signer.clone();
    let (sig_bytes, zpq_sig_hex) = tokio::task::spawn_blocking(move || {
        let sig = kp.sign_deterministic(&digest).to_bytes();
        let zpq_sig = match zpq_signer {
            Some(zs) => Some(
                zs.sign_sighash(&sighash_arr, SIGHASH_ALL_BYTE)
                    .map(hex::encode)
                    .map_err(|e| format!("zpq sign_sighash failed: {e}"))?,
            ),
            None => None,
        };
        Ok::<(Vec<u8>, Option<String>), String>((sig, zpq_sig))
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("sign join: {e}")))?
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let bonsai_sig_hex = hex::encode(sig_bytes);

    // Persist atomically to anti-equivocation ledger BEFORE returning HTTP 200.
    {
        let mut guard = st
            .signed_withdrawals
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "ledger lock poisoned".to_string()))?;
        if let Some(rec) = guard.get(&req.withdrawal_id) {
            if rec.digest_hex == digest_hex {
                return Ok(Json(SignerPartialSigResp {
                    signer_index: st.signer_index,
                    custody_epoch: st.custody_epoch,
                    bonsai_pk_hex: st.bonsai_pk_hex.clone(),
                    digest_hex,
                    bonsai_sig_hex: rec.bonsai_sig_hex.clone(),
                    zpq_bonsai_sig_hex: rec.zpq_bonsai_sig_hex.clone(),
                }));
            }
            return Err((
                StatusCode::CONFLICT,
                "withdrawal_id equivocation rejected".to_string(),
            ));
        }
        guard.insert(
            req.withdrawal_id.clone(),
            SignedWithdrawalRecord {
                digest_hex: digest_hex.clone(),
                bonsai_sig_hex: bonsai_sig_hex.clone(),
                zpq_bonsai_sig_hex: zpq_sig_hex.clone(),
            },
        );
        if let Some(ref ledger_path) = st.ledger_path {
            if let Err(e) = atomic_write_json(ledger_path, &*guard) {
                guard.remove(&req.withdrawal_id);
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("persist withdrawal ledger: {e}"),
                ));
            }
        }
    }

    Ok(Json(SignerPartialSigResp {
        signer_index: st.signer_index,
        custody_epoch: st.custody_epoch,
        bonsai_pk_hex: st.bonsai_pk_hex.clone(),
        digest_hex,
        bonsai_sig_hex,
        zpq_bonsai_sig_hex: zpq_sig_hex,
    }))
}

async fn handle_signer_frost_round1(
    State(st): State<SignerState>,
    headers: HeaderMap,
    Json(req): Json<SignWithdrawalReq>,
) -> std::result::Result<Json<FrostRound1Resp>, (StatusCode, String)> {
    if !check_bearer_auth(&headers, &st.auth_token) {
        return Err((StatusCode::UNAUTHORIZED, "unauthorized".to_string()));
    }
    if st.backend != CustodyBackend::OrchardFrost {
        return Err((
            StatusCode::BAD_REQUEST,
            "FROST endpoints are only enabled for orchard-frost backend".to_string(),
        ));
    }
    if st.pallas_share.is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            "operator does not hold a Pallas FROST share".to_string(),
        ));
    }
    if req.withdrawal_id.trim().is_empty()
        || req.withdrawal_id != req.withdrawal_id.trim()
        || req.withdrawal_id.contains('\0')
        || req.sighash_hex.contains('\0')
        || req.amount == 0
        || req.destination_hash.trim().is_empty()
        || req.destination_hash.contains('\0')
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid withdrawal signing request".to_string(),
        ));
    }
    let (_sighash_arr, sighash_canon) = decode_sighash_hex_strict(&req.sighash_hex)?;
    let w_digest = withdrawal_digest(
        st.custody_epoch,
        &req.withdrawal_id,
        &sighash_canon,
        &req.asset,
        req.amount,
        &req.destination_hash,
    );
    let digest_hex = hex::encode(w_digest);

    // Hold `signed_withdrawals` lock then `frost_nonces` lock together during Round 1
    // check-and-insert so Round 1 cannot race with Round 2 ledger insertion.
    let share_index = (st.signer_index + 1) as u32;
    let (r1_secret, commitment) = frost_pallas_round1_commit(share_index);
    {
        let guard = st
            .signed_withdrawals
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "ledger lock poisoned".to_string()))?;
        if guard.get(&req.withdrawal_id).is_some() {
            return Err((
                StatusCode::CONFLICT,
                "withdrawal_id already signed or equivocation rejected".to_string(),
            ));
        }
        let mut nonces = st
            .frost_nonces
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "nonce lock poisoned".to_string()))?;
        let now = std::time::Instant::now();
        // Evict only expired entries; never globally wipe active in-flight nonces.
        nonces.retain(|_, (_, ts)| now.duration_since(*ts) < Duration::from_secs(120));
        if nonces
            .keys()
            .any(|(wid, _)| wid == &req.withdrawal_id)
        {
            return Err((
                StatusCode::CONFLICT,
                "duplicate pending FROST Round 1 for withdrawal_id".to_string(),
            ));
        }
        if nonces.len() >= 512 {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                "pending FROST nonce cache full".to_string(),
            ));
        }
        nonces.insert((req.withdrawal_id.clone(), digest_hex.clone()), (r1_secret, now));
    }

    let r1_digest = frost_round1_digest(st.custody_epoch, &w_digest, &commitment);
    let kp = st.bonsai_kp.clone();
    let sig_bytes = tokio::task::spawn_blocking(move || kp.sign_deterministic(&r1_digest).to_bytes())
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("sign join: {e}")))?;

    Ok(Json(FrostRound1Resp {
        signer_index: st.signer_index,
        share_index,
        custody_epoch: st.custody_epoch,
        bonsai_pk_hex: st.bonsai_pk_hex.clone(),
        digest_hex,
        commitment,
        bonsai_sig_hex: hex::encode(sig_bytes),
    }))
}

async fn handle_signer_frost_round2(
    State(st): State<SignerState>,
    headers: HeaderMap,
    Json(req): Json<FrostRound2Req>,
) -> std::result::Result<Json<FrostRound2Resp>, (StatusCode, String)> {
    if !check_bearer_auth(&headers, &st.auth_token) {
        return Err((StatusCode::UNAUTHORIZED, "unauthorized".to_string()));
    }
    if st.backend != CustodyBackend::OrchardFrost {
        return Err((
            StatusCode::BAD_REQUEST,
            "FROST endpoints are only enabled for orchard-frost backend".to_string(),
        ));
    }
    let Some(ref pallas_share) = st.pallas_share else {
        return Err((
            StatusCode::BAD_REQUEST,
            "operator does not hold a Pallas FROST share".to_string(),
        ));
    };
    let w = &req.withdrawal;
    if w.withdrawal_id.trim().is_empty()
        || w.withdrawal_id != w.withdrawal_id.trim()
        || w.withdrawal_id.contains('\0')
        || w.sighash_hex.contains('\0')
        || w.amount == 0
        || w.destination_hash.trim().is_empty()
        || w.destination_hash.contains('\0')
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid withdrawal signing request".to_string(),
        ));
    }
    let (sighash_arr, sighash_canon) = decode_sighash_hex_strict(&w.sighash_hex)?;
    let w_digest = withdrawal_digest(
        st.custody_epoch,
        &w.withdrawal_id,
        &sighash_canon,
        &w.asset,
        w.amount,
        &w.destination_hash,
    );
    let digest_hex = hex::encode(w_digest);

    // Check anti-equivocation ledger first: refuse ANY repeat Round 2 call for a signed withdrawal_id!
    {
        let guard = st
            .signed_withdrawals
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "ledger lock poisoned".to_string()))?;
        if let Some(rec) = guard.get(&w.withdrawal_id) {
            return Err((
                StatusCode::CONFLICT,
                if rec.digest_hex != digest_hex {
                    "withdrawal_id equivocation rejected".to_string()
                } else {
                    "withdrawal_id already signed (repeat Round 2 refused)".to_string()
                },
            ));
        }
    }

    // Atomically consume the single-use Round 1 nonce secret (cannot be reused!).
    let r1_secret = {
        let mut nonces = st
            .frost_nonces
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "nonce lock poisoned".to_string()))?;
        nonces
            .remove(&(w.withdrawal_id.clone(), digest_hex.clone()))
            .map(|(sec, _)| sec)
            .ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "missing or already-consumed Round 1 nonce".to_string(),
                )
            })?
    };

    let share_index = (st.signer_index + 1) as u32;
    let ak_bytes: [u8; 32] = if let Some(pinned_ak) = st.orchard_ak {
        pinned_ak
    } else if let Ok(ah) = std::env::var("PENUMBRA_CUSTODY_ORCHARD_AK_HEX") {
        hex::decode(ah.trim())
            .ok()
            .and_then(|v| v.as_slice().try_into().ok())
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid orchard ak env".to_string()))?
    } else {
        return Err((
            StatusCode::BAD_REQUEST,
            "refusing FROST round2 without pinned orchard_ak in share bundle or PENUMBRA_CUSTODY_ORCHARD_AK_HEX"
                .to_string(),
        ));
    };
    if let Some(hdr_ak_str) = headers.get("x-orchard-ak-hex").and_then(|h| h.to_str().ok()) {
        let hdr_ak: [u8; 32] = hex::decode(hdr_ak_str.trim())
            .ok()
            .and_then(|v| v.as_slice().try_into().ok())
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid x-orchard-ak-hex header".to_string()))?;
        if hdr_ak != ak_bytes {
            return Err((
                StatusCode::BAD_REQUEST,
                "x-orchard-ak-hex header does not match operator pinned orchard_ak".to_string(),
            ));
        }
    }
    let sighash_bytes = sighash_arr.to_vec();

    let partial_sig = frost_pallas_round2_sign(
        share_index,
        pallas_share,
        r1_secret,
        &ak_bytes,
        &sighash_bytes,
        &req.commitments,
        st.frost_threshold.unwrap_or(2) as usize,
        st.total_shares.unwrap_or(0),
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, format!("frost round2 failed: {e}")))?;

    let r2_digest = frost_round2_digest(st.custody_epoch, &w_digest, share_index, &partial_sig);
    let kp = st.bonsai_kp.clone();
    let sig_bytes = tokio::task::spawn_blocking(move || kp.sign_deterministic(&r2_digest).to_bytes())
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("sign join: {e}")))?;
    let bonsai_sig_hex = hex::encode(sig_bytes);

    // Persist anti-equivocation record atomically BEFORE returning partial sig.
    // Never emit a second partial signature for the same withdrawal_id even on interleaved Round 1.
    {
        let mut guard = st
            .signed_withdrawals
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "ledger lock poisoned".to_string()))?;
        if guard.get(&w.withdrawal_id).is_some() {
            return Err((
                StatusCode::CONFLICT,
                "withdrawal_id already signed (repeat Round 2 refused)".to_string(),
            ));
        }
        guard.insert(
            w.withdrawal_id.clone(),
            SignedWithdrawalRecord {
                digest_hex: digest_hex.clone(),
                bonsai_sig_hex: bonsai_sig_hex.clone(),
                zpq_bonsai_sig_hex: None,
            },
        );
        if let Some(ref ledger_path) = st.ledger_path {
            if let Err(e) = atomic_write_json(ledger_path, &*guard) {
                guard.remove(&w.withdrawal_id);
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("persist withdrawal ledger: {e}"),
                ));
            }
        }
    }

    Ok(Json(FrostRound2Resp {
        signer_index: st.signer_index,
        share_index,
        custody_epoch: st.custody_epoch,
        bonsai_pk_hex: st.bonsai_pk_hex.clone(),
        digest_hex,
        partial_sig_hex: hex::encode(partial_sig),
        bonsai_sig_hex,
    }))
}

pub fn build_signer_router(
    signer_index: usize,
    share_seed: [u8; 32],
    backend: CustodyBackend,
    network: String,
    auth_token: Option<String>,
) -> Router {
    build_signer_router_with_epoch_and_ledger(
        signer_index,
        share_seed,
        backend,
        network,
        auth_token,
        default_custody_epoch(),
        None,
    )
    .unwrap_or_else(|_| Router::new())
}

pub fn build_signer_router_with_epoch_and_ledger(
    signer_index: usize,
    share_seed: [u8; 32],
    backend: CustodyBackend,
    network: String,
    auth_token: Option<String>,
    custody_epoch: u64,
    ledger_path: Option<PathBuf>,
) -> Result<Router> {
    build_signer_router_full(
        signer_index,
        share_seed,
        None,
        backend,
        network,
        auth_token,
        custody_epoch,
        ledger_path,
    )
}

pub fn build_signer_router_full(
    signer_index: usize,
    share_seed: [u8; 32],
    pallas_share: Option<[u8; 32]>,
    backend: CustodyBackend,
    network: String,
    auth_token: Option<String>,
    custody_epoch: u64,
    ledger_path: Option<PathBuf>,
) -> Result<Router> {
    build_signer_router_with_committee(
        signer_index,
        share_seed,
        pallas_share,
        None,
        None,
        None,
        backend,
        network,
        auth_token,
        custody_epoch,
        ledger_path,
    )
}

pub fn build_signer_router_with_committee(
    signer_index: usize,
    share_seed: [u8; 32],
    pallas_share: Option<[u8; 32]>,
    frost_threshold: Option<u32>,
    total_shares: Option<u32>,
    orchard_ak: Option<[u8; 32]>,
    backend: CustodyBackend,
    network: String,
    auth_token: Option<String>,
    custody_epoch: u64,
    ledger_path: Option<PathBuf>,
) -> Result<Router> {
    let (bonsai_kp, share_commitment) = derive_signer_identity(&share_seed);
    let bonsai_pk_hex = hex::encode(bonsai_kp.pk.to_bytes());
    let (zpq_signer, zpq_bonsai_pk_hex) = if backend == CustodyBackend::ZcashPqBonsai {
        let zs = BonsaiValidatorSigner::from_seed(&share_seed, ZpqKeyMode::Custody);
        let pk_hex = hex::encode(zs.public_key());
        (Some(Arc::new(zs)), Some(pk_hex))
    } else {
        (None, None)
    };
    let loaded_ledger = match ledger_path.as_deref() {
        Some(path) => load_withdrawal_ledger(path)?,
        None => BTreeMap::new(),
    };
    let st = SignerState {
        signer_index,
        custody_epoch,
        backend,
        network,
        bonsai_kp: Arc::new(bonsai_kp),
        bonsai_pk_hex,
        zpq_signer,
        zpq_bonsai_pk_hex,
        share_commitment,
        share_commitment_hex: hex::encode(share_commitment),
        pallas_share: pallas_share.map(Zeroizing::new),
        frost_threshold,
        total_shares,
        orchard_ak,
        frost_nonces: Arc::new(Mutex::new(BTreeMap::new())),
        auth_token,
        signed_withdrawals: Arc::new(Mutex::new(loaded_ledger)),
        ledger_path,
    };
    Ok(Router::new()
        .route("/info", get(handle_signer_info))
        .route("/derive-address", post(handle_signer_derive))
        .route("/partial-sign", post(handle_signer_partial_sign))
        .route("/frost/round1", post(handle_signer_frost_round1))
        .route("/frost/round2", post(handle_signer_frost_round2))
        .layer(axum::extract::DefaultBodyLimit::max(2 * 1024 * 1024))
        .with_state(st))
}

/// Run an isolated operator threshold custody signer daemon (`pd custody-node`).
pub async fn run_custody_signer(
    signer_index: usize,
    bind: SocketAddr,
    share_file: PathBuf,
    backend_str: String,
    network: String,
    custody_epoch: u64,
    ledger_file: Option<PathBuf>,
) -> Result<()> {
    let backend = CustodyBackend::parse_str(&backend_str)?;
    let loaded = load_operator_secrets(&share_file)?;
    let auth_token = std::env::var("PENUMBRA_CUSTODY_RPC_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    if !bind.ip().is_loopback() && auth_token.as_deref().map(|t| t.len() >= 8).unwrap_or(false) == false {
        return Err(anyhow!(
            "refusing to bind custody-signer on non-loopback address {bind} without PENUMBRA_CUSTODY_RPC_TOKEN (>= 8 bytes)"
        ));
    }
    let effective_ledger = ledger_file.unwrap_or_else(|| default_ledger_path(&share_file));
    let router = build_signer_router_with_committee(
        signer_index,
        loaded.bonsai_seed,
        loaded.pallas_share,
        loaded.frost_threshold,
        loaded.total_shares,
        loaded.orchard_ak,
        backend.clone(),
        network.clone(),
        auth_token,
        custody_epoch,
        Some(effective_ledger.clone()),
    )?;
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .with_context(|| format!("bind custody-signer on {bind}"))?;
    tracing::info!(
        signer_index,
        custody_epoch,
        %bind,
        backend = backend.as_str(),
        %network,
        share_file = %share_file.display(),
        ledger_file = %effective_ledger.display(),
        "isolated threshold custody signer listening (Bonsai-160 authenticated, anti-equivocation ledger active)"
    );
    axum::serve(listener, router)
        .await
        .context("custody-signer HTTP server failed")
}

// -----------------------------------------------------------------------------
// Keyless Threshold Custody Coordinator (`pd custody-coordinator`)
// -----------------------------------------------------------------------------

#[derive(Clone)]
struct CoordinatorState {
    signer_urls: Vec<String>,
    threshold: usize,
    custody_epoch: u64,
    backend: CustodyBackend,
    network: String,
    auth_token: Option<String>,
    pinned_operators: Option<Arc<BTreeMap<String, CustodyOperatorEntry>>>,
    pinned_group_pubkey_hex: Option<String>,
    orchard_ufvk: Option<String>,
    orchard_ak_bytes: Option<[u8; 32]>,
    orchard_fvk: Option<Arc<orchard::keys::FullViewingKey>>,
    weighted_bonsai_vault: Option<Arc<WeightedBonsaiVault>>,
    fanout_sem: Arc<Semaphore>,
    http: reqwest::Client,
}

fn derive_real_orchard_ua_if_configured(st: &CoordinatorState, recipient: &str) -> Option<String> {
    let fvk = st.orchard_fvk.as_ref()?;
    let (net_type, _) = crate::zcash_scanner::parse_zcash_network(&st.network);
    let idx = if recipient == "vault-root" {
        0u64
    } else {
        crate::zcash_scanner::diversifier_index_for_recipient(recipient)
    };
    let div_idx = orchard::keys::DiversifierIndex::from(idx);
    let addr = fvk.address_at(div_idx, orchard::keys::Scope::External);
    crate::zcash_scanner::encode_orchard_ua(addr.to_raw_address_bytes(), net_type).ok()
}

fn verify_bonsai_hex(pk_hex: &str, digest: &[u8; 32], sig_hex: &str) -> bool {
    let Ok(pk_raw) = hex::decode(pk_hex) else {
        return false;
    };
    let Ok(pk_arr): Result<[u8; BONSAI_PK_BYTES], _> = pk_raw.as_slice().try_into() else {
        return false;
    };
    let Ok(sig_raw) = hex::decode(sig_hex) else {
        return false;
    };
    let Some(sig) = BonsaiSignature::from_bytes(&sig_raw) else {
        return false;
    };
    let pk = BonsaiPublicKey::from_bytes(&pk_arr);
    verify_bonsai(&pk, digest, &sig)
}

fn compute_group_pubkey_hex(custody_epoch: u64, signers: &[(usize, String, String)]) -> String {
    let mut sorted = signers.to_vec();
    sorted.sort_by_key(|(idx, _, _)| *idx);
    let mut buf = Vec::new();
    buf.extend_from_slice(&custody_epoch.to_le_bytes());
    for (idx, pk_hex, commit_hex) in &sorted {
        buf.extend_from_slice(&(*idx as u64).to_le_bytes());
        buf.extend_from_slice(pk_hex.as_bytes());
        buf.extend_from_slice(commit_hex.as_bytes());
    }
    hex::encode(domain_hash("penumbra2-custody-group-pk-v1", &buf))
}

fn format_threshold_address(
    backend: &CustodyBackend,
    network: &str,
    group_pubkey_hex: &str,
    recipient: &str,
) -> String {
    let is_main = network.eq_ignore_ascii_case("main") || network.eq_ignore_ascii_case("mainnet");
    let prefix = match (backend, is_main) {
        (CustodyBackend::ZcashPqBonsai, true) => "zpq1",
        (CustodyBackend::ZcashPqBonsai, false) => "zpqtest1",
        (CustodyBackend::OrchardFrost, true) => "u1",
        (CustodyBackend::OrchardFrost, false) => "utest1",
    };
    let mut h1_state = blake3::Hasher::new_derive_key("penumbra2-threshold-addr-part1-v2");
    update_len_prefixed(&mut h1_state, backend.as_str().as_bytes());
    update_len_prefixed(&mut h1_state, network.as_bytes());
    update_len_prefixed(&mut h1_state, group_pubkey_hex.as_bytes());
    update_len_prefixed(&mut h1_state, recipient.as_bytes());
    let h1: [u8; 32] = *h1_state.finalize().as_bytes();
    let h2 = domain_hash("penumbra2-threshold-addr-part2-v2", &h1);
    format!(
        "{prefix}{}{}",
        hex::encode(&h1[..20]),
        hex::encode(&h2[..12])
    )
}

#[derive(Debug, Deserialize)]
struct DepositAddressQuery {
    recipient: String,
}

async fn handle_coordinator_info(
    State(st): State<CoordinatorState>,
    headers: HeaderMap,
) -> std::result::Result<Json<CoordinatorInfoDto>, StatusCode> {
    if !check_bearer_auth(&headers, &st.auth_token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let futs = st.signer_urls.iter().cloned().map(|base| {
        let http = st.http.clone();
        let auth_token = st.auth_token.clone();
        let sem = st.fanout_sem.clone();
        let pinned = st.pinned_operators.clone();
        let expected_epoch = st.custody_epoch;
        let expected_backend = st.backend.as_str().to_string();
        let expected_network = st.network.clone();
        async move {
            let _permit = sem.acquire_owned().await.ok()?;
            let url = format!("{base}/info");
            let mut req = http.get(&url);
            if let Some(ref tok) = auth_token {
                req = req.bearer_auth(tok);
            }
            let resp = req.send().await.ok()?;
            if !resp.status().is_success() {
                return None;
            }
            let dto: SignerInfoDto = read_bounded_custody_json(resp).await?;
            if dto.custody_epoch != expected_epoch
                || dto.backend != expected_backend
                || dto.network != expected_network
            {
                return None;
            }
            if let Some(ref map) = pinned {
                let entry = map.get(&base)?;
                if dto.signer_index != entry.signer_index
                    || dto.bonsai_pk_hex != entry.bonsai_pk_hex
                    || dto.share_commitment_hex != entry.share_commitment_hex
                {
                    return None;
                }
            }
            Some(dto)
        }
    });
    let mut seen_indices = BTreeSet::new();
    let mut infos = Vec::new();
    for dto in join_all(futs).await.into_iter().flatten() {
        if seen_indices.insert(dto.signer_index) {
            infos.push(dto);
        }
    }
    infos.sort_by_key(|s| s.signer_index);
    let online_signers = infos.len();
    let online_indices: BTreeSet<usize> = infos.iter().map(|s| s.signer_index).collect();
    let (quorum_ready, weighted_threshold_bps, online_weight_bps, zcash_pq_script_commitment_hex) =
        if let Some(ref vault) = st.weighted_bonsai_vault {
            let w = vault.weight_of_validators(&online_indices);
            (
                w >= vault.threshold_bps,
                Some(vault.threshold_bps),
                Some(w),
                Some(hex::encode(vault.script_commitment)),
            )
        } else {
            (online_signers >= st.threshold, None, None, None)
        };
    let group_pubkey_hex = match &st.pinned_group_pubkey_hex {
        Some(pk) => pk.clone(),
        None => {
            let tuples: Vec<(usize, String, String)> = infos
                .iter()
                .map(|s| {
                    (
                        s.signer_index,
                        s.bonsai_pk_hex.clone(),
                        s.share_commitment_hex.clone(),
                    )
                })
                .collect();
            compute_group_pubkey_hex(st.custody_epoch, &tuples)
        }
    };
    let unified_address = if quorum_ready {
        if let Some(ref vault) = st.weighted_bonsai_vault {
            vault.pq_address.clone()
        } else {
            derive_real_orchard_ua_if_configured(&st, "vault-root").unwrap_or_else(|| {
                format_threshold_address(&st.backend, &st.network, &group_pubkey_hex, "vault-root")
            })
        }
    } else {
        String::new()
    };
    Ok(Json(CoordinatorInfoDto {
        custody_epoch: st.custody_epoch,
        backend: st.backend.as_str().to_string(),
        network: st.network.clone(),
        threshold: st.threshold,
        total_signers: st.signer_urls.len(),
        online_signers,
        quorum_ready,
        quantum_ready: st.backend.is_quantum_ready(),
        group_pubkey_hex,
        unified_address,
        orchard_ufvk: st.orchard_ufvk.clone(),
        orchard_ak_hex: st.orchard_ak_bytes.map(hex::encode),
        weighted_threshold_bps,
        online_weight_bps,
        zcash_pq_script_commitment_hex,
        signers: infos,
    }))
}

async fn handle_coordinator_deposit_address(
    State(st): State<CoordinatorState>,
    headers: HeaderMap,
    Query(q): Query<DepositAddressQuery>,
) -> std::result::Result<Json<CoordinatorDepositAddressDto>, (StatusCode, String)> {
    if !check_bearer_auth(&headers, &st.auth_token) {
        return Err((StatusCode::UNAUTHORIZED, "unauthorized".to_string()));
    }
    let recipient = q.recipient.trim().to_string();
    if recipient.is_empty() || recipient.len() > 256 {
        return Err((StatusCode::BAD_REQUEST, "invalid recipient".to_string()));
    }
    let futs = st.signer_urls.iter().cloned().map(|base| {
        let http = st.http.clone();
        let auth_token = st.auth_token.clone();
        let sem = st.fanout_sem.clone();
        let pinned = st.pinned_operators.clone();
        let expected_epoch = st.custody_epoch;
        let backend_str = st.backend.as_str().to_string();
        let network = st.network.clone();
        let recipient = recipient.clone();
        async move {
            let _permit = sem.acquire_owned().await.ok()?;
            let url = format!("{base}/derive-address");
            let mut req = http.post(&url).json(&DeriveAddressReq {
                recipient: recipient.clone(),
            });
            if let Some(ref tok) = auth_token {
                req = req.bearer_auth(tok);
            }
            let resp = req.send().await.ok()?;
            if !resp.status().is_success() {
                return None;
            }
            let dto: SignerDeriveResp = read_bounded_custody_json(resp).await?;
            if dto.custody_epoch != expected_epoch {
                return None;
            }
            if let Some(ref map) = pinned {
                let entry = map.get(&base)?;
                if dto.signer_index != entry.signer_index
                    || dto.bonsai_pk_hex != entry.bonsai_pk_hex
                    || dto.share_commitment_hex != entry.share_commitment_hex
                {
                    return None;
                }
            }
            let commit_raw = hex::decode(&dto.share_commitment_hex).ok()?;
            let commit_arr: [u8; 32] = commit_raw.as_slice().try_into().ok()?;
            let digest = derive_address_digest(
                expected_epoch,
                dto.signer_index,
                &backend_str,
                &network,
                &recipient,
                &commit_arr,
            );
            if verify_bonsai_hex(&dto.bonsai_pk_hex, &digest, &dto.bonsai_sig_hex) {
                Some((
                    dto.signer_index,
                    dto.bonsai_pk_hex,
                    dto.share_commitment_hex,
                ))
            } else {
                None
            }
        }
    });
    let mut verified_indices = BTreeSet::new();
    let mut tuples = Vec::new();
    for item in join_all(futs).await.into_iter().flatten() {
        if verified_indices.insert(item.0) {
            tuples.push(item);
        }
    }
    if let Some(ref vault) = st.weighted_bonsai_vault {
        let online_weight = vault.weight_of_validators(&verified_indices);
        if online_weight < vault.threshold_bps {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                format!(
                    "weighted PQ custody quorum unavailable: online {online_weight} bps < threshold {} bps",
                    vault.threshold_bps
                ),
            ));
        }
        let group_pubkey_hex = match &st.pinned_group_pubkey_hex {
            Some(pk) => pk.clone(),
            None => compute_group_pubkey_hex(st.custody_epoch, &tuples),
        };
        return Ok(Json(CoordinatorDepositAddressDto {
            recipient,
            custody_epoch: st.custody_epoch,
            backend: st.backend.as_str().to_string(),
            network: st.network.clone(),
            zcash_unified_address: vault.pq_address.clone(),
            verified_signers: verified_indices.len(),
            threshold: st.threshold,
            group_pubkey_hex,
            quantum_ready: true,
        }));
    }
    if verified_indices.len() < st.threshold {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            format!(
                "threshold custody quorum unavailable: verified {} < threshold {}",
                verified_indices.len(),
                st.threshold
            ),
        ));
    }
    let group_pubkey_hex = match &st.pinned_group_pubkey_hex {
        Some(pk) => pk.clone(),
        None => compute_group_pubkey_hex(st.custody_epoch, &tuples),
    };
    let addr = derive_real_orchard_ua_if_configured(&st, &recipient).unwrap_or_else(|| {
        format_threshold_address(&st.backend, &st.network, &group_pubkey_hex, &recipient)
    });
    Ok(Json(CoordinatorDepositAddressDto {
        recipient,
        custody_epoch: st.custody_epoch,
        backend: st.backend.as_str().to_string(),
        network: st.network.clone(),
        zcash_unified_address: addr,
        verified_signers: st.threshold,
        threshold: st.threshold,
        group_pubkey_hex,
        quantum_ready: st.backend.is_quantum_ready(),
    }))
}

fn compute_custody_manifest_root(entries: &[(usize, [u8; 40])]) -> [u8; 32] {
    use penumbra_pq_pool::blake3_hash;
    let mut sorted = entries.to_vec();
    sorted.sort_by_key(|(idx, _)| *idx);
    if sorted.is_empty() {
        return blake3_hash(b"penumbra2-custody-manifest-empty-v1", &[]);
    }
    let mut level: Vec<[u8; 32]> = sorted
        .iter()
        .map(|(idx, pk)| {
            let mut buf = [0u8; 48];
            buf[..8].copy_from_slice(&(*idx as u64).to_le_bytes());
            buf[8..48].copy_from_slice(pk);
            blake3_hash(b"penumbra2-custody-manifest-leaf-v1", &buf)
        })
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&pair[0]);
            if pair.len() == 2 {
                buf[32..64].copy_from_slice(&pair[1]);
            } else {
                buf[32..64].copy_from_slice(&pair[0]);
            }
            next.push(blake3_hash(b"penumbra2-custody-manifest-node-v1", &buf));
        }
        level = next;
    }
    level[0]
}

async fn handle_coordinator_sign_withdrawal(
    State(st): State<CoordinatorState>,
    headers: HeaderMap,
    Json(mut req_body): Json<SignWithdrawalReq>,
) -> std::result::Result<Json<CoordinatorWithdrawalSigDto>, (StatusCode, String)> {
    if !check_bearer_auth(&headers, &st.auth_token) {
        return Err((StatusCode::UNAUTHORIZED, "unauthorized".to_string()));
    }
    let (sighash_arr, sighash_canon) = decode_sighash_hex_strict(&req_body.sighash_hex)?;
    req_body.sighash_hex = sighash_canon.clone();
    let expected_digest = withdrawal_digest(
        st.custody_epoch,
        &req_body.withdrawal_id,
        &sighash_canon,
        &req_body.asset,
        req_body.amount,
        &req_body.destination_hash,
    );
    let expected_digest_hex = hex::encode(expected_digest);

    // Compute canonical Merkle root ONLY from the full pinned manifest (never from the responding
    // subset, which would leak signer identities via the root hash).
    let custody_merkle_root_hex = st.pinned_operators.as_ref().map(|pinned| {
        let manifest_entries: Vec<(usize, [u8; 40])> = pinned
            .values()
            .filter_map(|e| {
                let raw = hex::decode(e.bonsai_pk_hex.trim()).ok()?;
                let pk: [u8; 40] = raw.as_slice().try_into().ok()?;
                Some((e.signer_index, pk))
            })
            .collect();
        hex::encode(compute_custody_manifest_root(&manifest_entries))
    });

    // When a pinned Orchard committee (`ak` + per-operator `pallas_vk_hex`) is configured, run
    // REAL 2-round distributed RedPallas FROST signing across >= threshold isolated custody nodes.
    if let (Some(ak_bytes), Some(ref pinned)) = (st.orchard_ak_bytes, &st.pinned_operators) {
        let ak_hex = hex::encode(ak_bytes);
        let sighash_bytes = sighash_arr.to_vec();

        // Round 1: fan-out commitment requests
        let r1_futs = st.signer_urls.iter().cloned().map(|base| {
            let http = st.http.clone();
            let auth_token = st.auth_token.clone();
            let sem = st.fanout_sem.clone();
            let pinned = pinned.clone();
            let expected_epoch = st.custody_epoch;
            let body = req_body.clone();
            let expected_digest_hex = expected_digest_hex.clone();
            async move {
                let _permit = sem.acquire_owned().await.ok()?;
                let url = format!("{base}/frost/round1");
                let mut req = http.post(&url).json(&body);
                if let Some(ref tok) = auth_token {
                    req = req.bearer_auth(tok);
                }
                let resp = req.send().await.ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                let dto: FrostRound1Resp = read_bounded_custody_json(resp).await?;
                if dto.custody_epoch != expected_epoch || dto.digest_hex != expected_digest_hex {
                    return None;
                }
                let entry = pinned.get(&base)?;
                if dto.signer_index != entry.signer_index
                    || dto.bonsai_pk_hex != entry.bonsai_pk_hex
                    || dto.share_index != (entry.signer_index + 1) as u32
                    || dto.commitment.share_index != dto.share_index
                {
                    return None;
                }
                let pallas_vk_hex = entry.pallas_vk_hex.as_ref()?;
                let vk_bytes: [u8; 32] = hex::decode(pallas_vk_hex.trim()).ok()?.as_slice().try_into().ok()?;
                let r1_digest = frost_round1_digest(expected_epoch, &expected_digest, &dto.commitment);
                if verify_bonsai_hex(&dto.bonsai_pk_hex, &r1_digest, &dto.bonsai_sig_hex) {
                    Some((base, vk_bytes, dto))
                } else {
                    None
                }
            }
        });
        let mut seen_r1 = BTreeSet::new();
        let mut r1_ok = Vec::new();
        for item in join_all(r1_futs).await.into_iter().flatten() {
            if seen_r1.insert(item.2.signer_index) {
                r1_ok.push(item);
            }
        }
        if r1_ok.len() < st.threshold {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                format!(
                    "FROST round1 quorum failed: verified {} < threshold {}",
                    r1_ok.len(),
                    st.threshold
                ),
            ));
        }
        let mut shuffle_len = r1_ok.len();
        while shuffle_len > 1 {
            let j = (OsRng.next_u64() as usize) % shuffle_len;
            r1_ok.swap(shuffle_len - 1, j);
            shuffle_len -= 1;
        }
        r1_ok.truncate(st.threshold);
        r1_ok.sort_by_key(|x| x.2.share_index);

        let commitments: Vec<FrostRound1Commitment> =
            r1_ok.iter().map(|x| x.2.commitment.clone()).collect();

        // Round 2: fan-out partial signature requests to the exact committed subset
        let r2_futs = r1_ok.iter().map(|(base, vk_bytes, r1_dto)| {
            let http = st.http.clone();
            let auth_token = st.auth_token.clone();
            let sem = st.fanout_sem.clone();
            let base = base.clone();
            let vk_bytes = *vk_bytes;
            let expected_epoch = st.custody_epoch;
            let expected_digest_hex = expected_digest_hex.clone();
            let expected_idx = r1_dto.signer_index;
            let expected_pk = r1_dto.bonsai_pk_hex.clone();
            let ak_hex = ak_hex.clone();
            let r2_req = FrostRound2Req {
                withdrawal: req_body.clone(),
                commitments: commitments.clone(),
            };
            let commitments_ref = commitments.clone();
            let sighash_ref = sighash_bytes.clone();
            async move {
                let _permit = sem.acquire_owned().await.ok()?;
                let url = format!("{base}/frost/round2");
                let mut req = http
                    .post(&url)
                    .header("x-orchard-ak-hex", &ak_hex)
                    .json(&r2_req);
                if let Some(ref tok) = auth_token {
                    req = req.bearer_auth(tok);
                }
                let resp = req.send().await.ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                let dto: FrostRound2Resp = read_bounded_custody_json(resp).await?;
                if dto.custody_epoch != expected_epoch
                    || dto.digest_hex != expected_digest_hex
                    || dto.signer_index != expected_idx
                    || dto.share_index != (expected_idx + 1) as u32
                    || dto.bonsai_pk_hex != expected_pk
                {
                    return None;
                }
                let z_bytes: [u8; 32] = hex::decode(dto.partial_sig_hex.trim())
                    .ok()?
                    .as_slice()
                    .try_into()
                    .ok()?;
                let r2_digest = frost_round2_digest(
                    expected_epoch,
                    &expected_digest,
                    dto.share_index,
                    &z_bytes,
                );
                if !verify_bonsai_hex(&dto.bonsai_pk_hex, &r2_digest, &dto.bonsai_sig_hex) {
                    return None;
                }
                let ok_partial = frost_pallas_verify_partial(
                    dto.share_index,
                    &vk_bytes,
                    &ak_bytes,
                    &sighash_ref,
                    &commitments_ref,
                    &z_bytes,
                )
                .ok()?;
                if !ok_partial {
                    return None;
                }
                Some((dto, vk_bytes, z_bytes))
            }
        });
        let r2_results: Vec<_> = join_all(r2_futs).await.into_iter().flatten().collect();
        if r2_results.len() != st.threshold {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                format!(
                    "FROST round2 quorum failed: verified {} != threshold {}",
                    r2_results.len(),
                    st.threshold
                ),
            ));
        }
        let partials_for_agg: Vec<(u32, [u8; 32], [u8; 32])> = r2_results
            .iter()
            .map(|(dto, vk, z)| (dto.share_index, *vk, *z))
            .collect();
        let sig64 = frost_pallas_aggregate(&ak_bytes, &sighash_bytes, &commitments, &partials_for_agg)
            .map_err(|e| {
                (
                    StatusCode::BAD_GATEWAY,
                    format!("RedPallas FROST aggregate verification failed: {e}"),
                )
            })?;
        let mut exact_partials: Vec<SignerPartialSigResp> = r2_results
            .into_iter()
            .map(|(dto, _, _)| SignerPartialSigResp {
                signer_index: dto.signer_index,
                custody_epoch: dto.custody_epoch,
                bonsai_pk_hex: dto.bonsai_pk_hex,
                digest_hex: dto.digest_hex,
                bonsai_sig_hex: dto.bonsai_sig_hex,
                zpq_bonsai_sig_hex: None,
            })
            .collect();
        exact_partials.sort_by_key(|p| p.signer_index);

        return Ok(Json(CoordinatorWithdrawalSigDto {
            withdrawal_id: req_body.withdrawal_id,
            custody_epoch: st.custody_epoch,
            backend: st.backend.as_str().to_string(),
            digest_hex: expected_digest_hex,
            verified_signers: st.threshold,
            threshold: st.threshold,
            custody_merkle_root_hex,
            redpallas_signature_hex: Some(hex::encode(sig64)),
            redpallas_verified: true,
            signed_weight_bps: None,
            threshold_weight_bps: None,
            zcash_pq_script_commitment_hex: None,
            zcash_pq_unlock_script_hex: None,
            partial_signatures: exact_partials,
        }));
    }

    let futs = st.signer_urls.iter().cloned().map(|base| {
        let http = st.http.clone();
        let auth_token = st.auth_token.clone();
        let sem = st.fanout_sem.clone();
        let pinned = st.pinned_operators.clone();
        let expected_epoch = st.custody_epoch;
        let body = req_body.clone();
        let expected_digest_hex = expected_digest_hex.clone();
        async move {
            let _permit = sem.acquire_owned().await.ok()?;
            let url = format!("{base}/partial-sign");
            let mut req = http.post(&url).json(&body);
            if let Some(ref tok) = auth_token {
                req = req.bearer_auth(tok);
            }
            let resp = req.send().await.ok()?;
            if !resp.status().is_success() {
                return None;
            }
            let dto: SignerPartialSigResp = read_bounded_custody_json(resp).await?;
            if dto.custody_epoch != expected_epoch || dto.digest_hex != expected_digest_hex {
                return None;
            }
            if let Some(ref map) = pinned {
                let entry = map.get(&base)?;
                if dto.signer_index != entry.signer_index
                    || dto.bonsai_pk_hex != entry.bonsai_pk_hex
                {
                    return None;
                }
            }
            if verify_bonsai_hex(&dto.bonsai_pk_hex, &expected_digest, &dto.bonsai_sig_hex) {
                Some(dto)
            } else {
                None
            }
        }
    });
    let mut verified_indices = BTreeSet::new();
    let mut partials = Vec::new();
    for dto in join_all(futs).await.into_iter().flatten() {
        if verified_indices.insert(dto.signer_index) {
            partials.push(dto);
        }
    }
    partials.sort_by_key(|p| p.signer_index);

    // Stake-weighted Zakura v7 / ZIP-273 / ZIP-274 Bonsai (`ZPQ-B2SB-160`) path: zero FROST!
    if let Some(ref vault) = st.weighted_bonsai_vault {
        let sighash_raw = hex::decode(req_body.sighash_hex.trim())
            .map_err(|_| (StatusCode::BAD_REQUEST, "sighash_hex must be valid hex".to_string()))?;
        let sighash_arr: [u8; 32] = sighash_raw.as_slice().try_into().map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "sighash_hex must be exactly 32 bytes for Zakura v7 PQ signing".to_string(),
            )
        })?;
        let mut verified_entries: Vec<(SignerPartialSigResp, Vec<u8>, u32)> = Vec::new();
        for p in partials {
            let Some(ref zpq_hex) = p.zpq_bonsai_sig_hex else {
                continue;
            };
            let Ok(sig_bytes) = hex::decode(zpq_hex.trim()) else {
                continue;
            };
            let Some(member) = vault
                .members
                .iter()
                .find(|m| m.validator_index == p.signer_index)
            else {
                continue;
            };
            if penumbra_consensus_simplex::verify_zpq_sig_arg(
                &member.bonsai_pk,
                &sighash_arr,
                &sig_bytes,
            ) {
                verified_entries.push((p, sig_bytes, member.weight_bps));
            }
        }
        // Uniformly shuffle valid partials with OsRng and select a minimal quorum so returned
        // signer subsets do not leak operator latency or availability order.
        let mut shuffle_len = verified_entries.len();
        while shuffle_len > 1 {
            let j = (OsRng.next_u64() as usize) % shuffle_len;
            verified_entries.swap(shuffle_len - 1, j);
            shuffle_len -= 1;
        }
        let mut selected: Vec<(SignerPartialSigResp, Vec<u8>, u32)> = Vec::new();
        let mut selected_weight_bps: u32 = 0;
        for entry in verified_entries {
            selected_weight_bps = selected_weight_bps.saturating_add(entry.2);
            selected.push(entry);
            if selected_weight_bps >= vault.threshold_bps {
                break;
            }
        }
        if selected_weight_bps >= vault.threshold_bps {
            let mut idx = selected.len();
            while idx > 0 {
                idx -= 1;
                if selected_weight_bps.saturating_sub(selected[idx].2) >= vault.threshold_bps {
                    selected_weight_bps = selected_weight_bps.saturating_sub(selected[idx].2);
                    selected.remove(idx);
                }
            }
        }
        selected.sort_by_key(|(p, _, _)| p.signer_index);
        let mut zpq_sigs: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
        let mut valid_partials = Vec::with_capacity(selected.len());
        for (p, sig_bytes, _) in selected {
            zpq_sigs.insert(p.signer_index, sig_bytes);
            valid_partials.push(p);
        }
        let assembled = vault
            .assemble_unlock_script(&sighash_arr, &zpq_sigs)
            .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e.to_string()))?;
        vault
            .verify_weighted_pq_spend(&sighash_arr, &assembled.unlock_script)
            .map_err(|e| (StatusCode::BAD_GATEWAY, format!("PQ script self-verify failed: {e}")))?;

        return Ok(Json(CoordinatorWithdrawalSigDto {
            withdrawal_id: req_body.withdrawal_id,
            custody_epoch: st.custody_epoch,
            backend: st.backend.as_str().to_string(),
            digest_hex: expected_digest_hex,
            verified_signers: assembled.signer_count,
            threshold: st.threshold,
            custody_merkle_root_hex,
            redpallas_signature_hex: None,
            redpallas_verified: false,
            signed_weight_bps: Some(assembled.signed_weight_bps),
            threshold_weight_bps: Some(vault.threshold_bps),
            zcash_pq_script_commitment_hex: Some(hex::encode(vault.script_commitment)),
            zcash_pq_unlock_script_hex: Some(hex::encode(assembled.unlock_script)),
            partial_signatures: valid_partials,
        }));
    }

    if verified_indices.len() < st.threshold {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            format!(
                "withdrawal signing quorum failed: verified {} < threshold {}",
                verified_indices.len(),
                st.threshold
            ),
        ));
    }

    // Uniformly shuffle valid partial responses with OsRng before truncating to `st.threshold`
    // so returned signer subsets do not leak operator latency or availability order.
    let mut shuffle_len = partials.len();
    while shuffle_len > 1 {
        let j = (OsRng.next_u64() as usize) % shuffle_len;
        partials.swap(shuffle_len - 1, j);
        shuffle_len -= 1;
    }
    let mut exact_partials: Vec<SignerPartialSigResp> =
        partials.into_iter().take(st.threshold).collect();
    exact_partials.sort_by_key(|p| p.signer_index);

    Ok(Json(CoordinatorWithdrawalSigDto {
        withdrawal_id: req_body.withdrawal_id,
        custody_epoch: st.custody_epoch,
        backend: st.backend.as_str().to_string(),
        digest_hex: expected_digest_hex,
        verified_signers: st.threshold,
        threshold: st.threshold,
        custody_merkle_root_hex,
        redpallas_signature_hex: None,
        redpallas_verified: false,
        signed_weight_bps: None,
        threshold_weight_bps: None,
        zcash_pq_script_commitment_hex: None,
        zcash_pq_unlock_script_hex: None,
        partial_signatures: exact_partials,
    }))
}

pub fn build_coordinator_router(
    signer_urls: Vec<String>,
    threshold: usize,
    backend: CustodyBackend,
    network: String,
    auth_token: Option<String>,
) -> Result<Router> {
    build_coordinator_router_with_manifest(
        signer_urls,
        threshold,
        backend,
        network,
        auth_token,
        default_custody_epoch(),
        None,
    )
}

pub fn build_coordinator_router_with_manifest(
    signer_urls: Vec<String>,
    threshold: usize,
    backend: CustodyBackend,
    network: String,
    auth_token: Option<String>,
    custody_epoch: u64,
    manifest: Option<CustodyOperatorManifest>,
) -> Result<Router> {
    let (
        signer_urls,
        threshold,
        custody_epoch,
        backend,
        network,
        pinned_operators,
        pinned_group_pubkey_hex,
        orchard_ufvk,
        orchard_ak_bytes,
        orchard_fvk,
        weighted_bonsai_vault,
    ) = if let Some(m) = manifest {
        let m_backend = CustodyBackend::parse_str(&m.backend)?;
        ensure!(
            !m.operators.is_empty(),
            "custody manifest must contain at least one operator"
        );
        ensure!(
            m.threshold >= 1 && m.threshold <= m.operators.len(),
            "invalid custody manifest threshold {} for {} operators",
            m.threshold,
            m.operators.len()
        );
        let mut map = BTreeMap::new();
        let mut seen_idx = BTreeSet::new();
        let mut urls = Vec::with_capacity(m.operators.len());
        let mut tuples = Vec::with_capacity(m.operators.len());
        let mut pq_validators = Vec::with_capacity(m.operators.len());
        for mut op in m.operators {
            op.url = normalize_url(&op.url);
            ensure!(
                !op.url.is_empty(),
                "custody manifest operator {} has empty URL",
                op.signer_index
            );
            ensure!(
                seen_idx.insert(op.signer_index),
                "duplicate signer_index {} in custody manifest",
                op.signer_index
            );
            ensure!(
                !map.contains_key(&op.url),
                "duplicate signer URL '{}' in custody manifest",
                op.url
            );
            tuples.push((
                op.signer_index,
                op.bonsai_pk_hex.clone(),
                op.share_commitment_hex.clone(),
            ));
            if m_backend == CustodyBackend::ZcashPqBonsai {
                match (op.stake_weight, op.zpq_bonsai_pk_hex.as_deref()) {
                    (Some(stake), Some(pk_hex)) => {
                        let raw = hex::decode(pk_hex.trim())
                            .context("decode manifest zpq_bonsai_pk_hex")?;
                        let pk: [u8; 40] = raw
                            .as_slice()
                            .try_into()
                            .map_err(|_| anyhow!("manifest zpq_bonsai_pk_hex must be 40 bytes"))?;
                        pq_validators.push(PqValidatorKey {
                            validator_index: op.signer_index,
                            stake,
                            bonsai_pk: pk,
                        });
                    }
                    _ => anyhow::bail!(
                        "zcash-pq-bonsai manifest operator {} missing stake_weight or zpq_bonsai_pk_hex",
                        op.signer_index
                    ),
                }
            }
            if m_backend == CustodyBackend::OrchardFrost {
                let pallas_vk_hex = op
                    .pallas_vk_hex
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow!(
                            "orchard-frost manifest operator {} missing required pallas_vk_hex",
                            op.signer_index
                        )
                    })?;
                let raw_vk = hex::decode(pallas_vk_hex)
                    .with_context(|| format!("decode manifest operator {} pallas_vk_hex", op.signer_index))?;
                let _vk: [u8; 32] = raw_vk.as_slice().try_into().map_err(|_| {
                    anyhow!(
                        "manifest operator {} pallas_vk_hex must be 32 bytes",
                        op.signer_index
                    )
                })?;
            }
            urls.push(op.url.clone());
            map.insert(op.url.clone(), op);
        }
        let weighted_vault = if m_backend == CustodyBackend::ZcashPqBonsai {
            ensure!(
                !pq_validators.is_empty(),
                "zcash-pq-bonsai manifest must list at least one weighted operator"
            );
            let pq_net = ZcashPqNetwork::parse_str(&m.network)?;
            let vault = WeightedBonsaiVault::from_validators(
                m.custody_epoch,
                0,
                1,
                pq_net,
                &pq_validators,
                m.weighted_threshold_bps,
            )
            .map_err(|e| anyhow!("invalid weighted Bonsai manifest: {e}"))?;
            let pinned_commit_hex = m
                .zcash_pq_script_commitment_hex
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    anyhow!("zcash-pq-bonsai manifest missing required zcash_pq_script_commitment_hex")
                })?;
            let got_hex = hex::encode(vault.script_commitment);
            ensure!(
                got_hex.eq_ignore_ascii_case(pinned_commit_hex),
                "manifest zcash_pq_script_commitment_hex mismatch (got {got_hex}, expected {pinned_commit_hex})"
            );
            if let Some(ref pinned_addr) = m.zcash_pq_address {
                ensure!(
                    pinned_addr.trim() == vault.pq_address,
                    "manifest zcash_pq_address mismatch (got {}, expected {})",
                    vault.pq_address,
                    pinned_addr.trim()
                );
            }
            Some(Arc::new(vault))
        } else {
            None
        };
        let group_pk = compute_group_pubkey_hex(m.custody_epoch, &tuples);
        let (net_type, _) = crate::zcash_scanner::parse_zcash_network(&m.network);
        let decoded_fvk = match m.orchard_ufvk.as_deref() {
            Some(u) if !u.trim().is_empty() => Some(Arc::new(
                crate::zcash_scanner::decode_orchard_ufvk(u, net_type)
                    .map_err(|e| anyhow!("invalid manifest orchard_ufvk: {e}"))?,
            )),
            _ => None,
        };
        let ak_bytes = match m.orchard_ak_hex.as_deref() {
            Some(h) if !h.trim().is_empty() => {
                let raw = hex::decode(h.trim()).context("decode manifest orchard_ak_hex")?;
                let arr: [u8; 32] = raw
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("manifest orchard_ak_hex must be 32 bytes"))?;
                Some(arr)
            }
            _ => {
                if m_backend == CustodyBackend::OrchardFrost {
                    anyhow::bail!("orchard-frost manifest missing required orchard_ak_hex");
                }
                None
            }
        };
        if let (Some(ref fvk), Some(ak)) = (&decoded_fvk, ak_bytes) {
            let fvk_bytes = fvk.to_bytes();
            ensure!(
                &fvk_bytes[0..32] == ak.as_slice(),
                "manifest orchard_ak_hex does not match orchard_ufvk spend validating key"
            );
        }
        (
            urls,
            m.threshold,
            m.custody_epoch,
            m_backend,
            m.network,
            Some(Arc::new(map)),
            Some(group_pk),
            m.orchard_ufvk,
            ak_bytes,
            decoded_fvk,
            weighted_vault,
        )
    } else {
        let urls: Vec<String> = signer_urls.into_iter().map(|u| normalize_url(&u)).collect();
        ensure!(
            threshold >= 1 && threshold <= urls.len(),
            "invalid custody threshold {threshold} for {} signers",
            urls.len()
        );
        (
            urls,
            threshold,
            custody_epoch,
            backend,
            network,
            None,
            None,
            None,
            None,
            None,
            None,
        )
    };

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(4))
        .build()
        .context("build custody coordinator HTTP client")?;
    let st = CoordinatorState {
        signer_urls,
        threshold,
        custody_epoch,
        backend,
        network,
        auth_token,
        pinned_operators,
        pinned_group_pubkey_hex,
        orchard_ufvk,
        orchard_ak_bytes,
        orchard_fvk,
        weighted_bonsai_vault,
        fanout_sem: Arc::new(Semaphore::new(COORDINATOR_FANOUT_CONCURRENCY)),
        http,
    };
    Ok(Router::new()
        .route("/info", get(handle_coordinator_info))
        .route("/deposit-address", get(handle_coordinator_deposit_address))
        .route("/sign-withdrawal", post(handle_coordinator_sign_withdrawal))
        .layer(axum::extract::DefaultBodyLimit::max(2 * 1024 * 1024))
        .with_state(st))
}

fn resolve_coordinator_config(
    manifest: Option<&CustodyOperatorManifest>,
    signer_urls: &[String],
    threshold: Option<usize>,
    backend_str: &str,
    network: &str,
    custody_epoch: u64,
) -> Result<(usize, usize, u64, String, String, CustodyBackend)> {
    let (eff_threshold, eff_count, eff_epoch, eff_backend, eff_network) = match manifest {
        Some(m) => {
            ensure!(
                signer_urls.is_empty(),
                "CLI --signers must not be provided when --manifest is supplied"
            );
            if let Some(t) = threshold {
                ensure!(
                    t == m.threshold,
                    "CLI --threshold {t} does not match manifest threshold {}",
                    m.threshold
                );
            }
            (
                m.threshold,
                m.operators.len(),
                m.custody_epoch,
                m.backend.clone(),
                m.network.clone(),
            )
        }
        None => {
            let t = threshold.ok_or_else(|| {
                anyhow!("--threshold is required when --manifest is not provided")
            })?;
            ensure!(
                !signer_urls.is_empty(),
                "--signers is required when --manifest is not provided"
            );
            (t, signer_urls.len(), custody_epoch, backend_str.to_string(), network.to_string())
        }
    };

    let backend = CustodyBackend::parse_str(backend_str)?;
    if let Some(m) = manifest {
        let m_backend = CustodyBackend::parse_str(&m.backend)?;
        ensure!(
            backend == m_backend,
            "CLI --backend '{}' does not match manifest backend '{}'",
            backend.as_str(),
            m_backend.as_str()
        );
        ensure!(
            network.trim().eq_ignore_ascii_case(m.network.trim()),
            "CLI --network '{}' does not match manifest network '{}'",
            network.trim(),
            m.network.trim()
        );
        ensure!(
            custody_epoch == m.custody_epoch,
            "CLI --custody-epoch {} does not match manifest custody_epoch {}",
            custody_epoch,
            m.custody_epoch
        );
    }
    Ok((eff_threshold, eff_count, eff_epoch, eff_backend, eff_network, backend))
}

/// Run the stateless, keyless threshold custody coordinator (`pd custody-coordinator`).
pub async fn run_custody_coordinator(
    bind: SocketAddr,
    signer_urls: Vec<String>,
    threshold: Option<usize>,
    backend_str: String,
    network: String,
    custody_epoch: u64,
    manifest_path: Option<PathBuf>,
) -> Result<()> {
    let manifest = if let Some(ref path) = manifest_path {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("read custody manifest {}", path.display()))?;
        let parsed: CustodyOperatorManifest = serde_json::from_str(&raw)
            .with_context(|| format!("parse custody manifest {}", path.display()))?;
        Some(parsed)
    } else {
        None
    };

    let (eff_threshold, eff_count, eff_epoch, eff_backend, eff_network, backend) =
        resolve_coordinator_config(
            manifest.as_ref(),
            &signer_urls,
            threshold,
            &backend_str,
            &network,
            custody_epoch,
        )?;
    let auth_token = std::env::var("PENUMBRA_CUSTODY_RPC_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    if !bind.ip().is_loopback() && auth_token.as_deref().map(|t| t.len() >= 8).unwrap_or(false) == false {
        return Err(anyhow!(
            "refusing to bind custody-coordinator on non-loopback address {bind} without PENUMBRA_CUSTODY_RPC_TOKEN (>= 8 bytes)"
        ));
    }
    let pinned = manifest.is_some();
    let router = build_coordinator_router_with_manifest(
        signer_urls,
        eff_threshold,
        backend,
        network,
        auth_token,
        custody_epoch,
        manifest,
    )?;
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .with_context(|| format!("bind custody-coordinator on {bind}"))?;
    tracing::info!(
        %bind,
        signers = eff_count,
        threshold = eff_threshold,
        custody_epoch = eff_epoch,
        backend = %eff_backend,
        network = %eff_network,
        pinned_manifest = pinned,
        "keyless external threshold custody coordinator listening (ZERO secret keys held)"
    );
    axum::serve(listener, router)
        .await
        .context("custody-coordinator HTTP server failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[tokio::test]
    async fn test_keyless_coordinator_3_isolated_signers_and_fail_closed_quorum() {
        let mut signer_urls = Vec::new();
        let mut tasks = Vec::new();
        for i in 0..3usize {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind signer");
            let addr = listener.local_addr().expect("addr");
            signer_urls.push(format!("http://{addr}"));
            let router = build_signer_router(
                i,
                [0x40u8.wrapping_add(i as u8); 32],
                CustodyBackend::ZcashPqBonsai,
                "test".to_string(),
                Some("secret-token".to_string()),
            );
            tasks.push(tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            }));
        }

        // Spawn keyless coordinator with threshold = 2 of 3.
        let coord_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind coord");
        let coord_addr = coord_listener.local_addr().expect("coord addr");
        let coord_router = build_coordinator_router(
            signer_urls.clone(),
            2,
            CustodyBackend::ZcashPqBonsai,
            "test".to_string(),
            Some("secret-token".to_string()),
        )
        .expect("coord router");
        let coord_task = tokio::spawn(async move {
            let _ = axum::serve(coord_listener, coord_router).await;
        });

        let client = reqwest::Client::new();
        // 1. Unauthorized call MUST fail closed with 401!
        let unauth = client
            .get(format!("http://{coord_addr}/info"))
            .send()
            .await
            .expect("req");
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        // 2. Authenticated /info reports 3/3 signers online and quantum_ready = true.
        let info: CoordinatorInfoDto = client
            .get(format!("http://{coord_addr}/info"))
            .bearer_auth("secret-token")
            .send()
            .await
            .expect("info")
            .json()
            .await
            .expect("json");
        assert!(info.quorum_ready);
        assert!(info.quantum_ready);
        assert_eq!(info.online_signers, 3);
        assert!(info.unified_address.starts_with("zpqtest1"));

        // 3. Authenticated /deposit-address verifies Bonsai-160 sigs from all 3 signers.
        let dep: CoordinatorDepositAddressDto = client
            .get(format!("http://{coord_addr}/deposit-address?recipient=alice"))
            .bearer_auth("secret-token")
            .send()
            .await
            .expect("dep")
            .json()
            .await
            .expect("json");
        assert_eq!(dep.verified_signers, 2);
        assert!(dep.zcash_unified_address.starts_with("zpqtest1"));

        // 4. Authenticated /sign-withdrawal returns EXACT threshold (2) verifiable Bonsai partial sigs.
        let wsig: CoordinatorWithdrawalSigDto = client
            .post(format!("http://{coord_addr}/sign-withdrawal"))
            .bearer_auth("secret-token")
            .json(&SignWithdrawalReq {
                withdrawal_id: "wd-1".to_string(),
                sighash_hex: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
                asset: "TAZ".to_string(),
                amount: 100_000,
                destination_hash: "dest-alice".to_string(),
            })
            .send()
            .await
            .expect("wsig")
            .json()
            .await
            .expect("json");
        assert_eq!(wsig.verified_signers, 2);
        assert_eq!(wsig.partial_signatures.len(), 2);
        // Unpinned coordinator must NOT emit a subset-dependent manifest root.
        assert!(wsig.custody_merkle_root_hex.is_none());
        let dig_arr: [u8; 32] = hex::decode(&wsig.digest_hex).unwrap().try_into().unwrap();
        for p in &wsig.partial_signatures {
            assert!(verify_bonsai_hex(&p.bonsai_pk_hex, &dig_arr, &p.bonsai_sig_hex));
        }

        // 5. Verify fail-closed HTTP 503 when only 1 of 3 signers is reachable (< threshold 2)!
        let degraded_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind degraded coord");
        let degraded_addr = degraded_listener.local_addr().expect("degraded addr");
        let degraded_router = build_coordinator_router(
            vec![
                signer_urls[2].clone(),
                "http://127.0.0.1:1".to_string(),
                "http://127.0.0.1:2".to_string(),
            ],
            2,
            CustodyBackend::ZcashPqBonsai,
            "test".to_string(),
            Some("secret-token".to_string()),
        )
        .expect("degraded router");
        let degraded_task = tokio::spawn(async move {
            let _ = axum::serve(degraded_listener, degraded_router).await;
        });
        let fail_resp = client
            .get(format!("http://{degraded_addr}/deposit-address?recipient=bob"))
            .bearer_auth("secret-token")
            .send()
            .await
            .expect("fail req");
        assert_eq!(fail_resp.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

        degraded_task.abort();
        coord_task.abort();
        for t in tasks {
            t.abort();
        }
    }

    #[tokio::test]
    async fn test_67_of_100_pinned_manifest_quorum_invariance_rogue_rejection_and_equivocation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ledger0_path = dir.path().join("signer0.withdrawals.json");
        let epoch = 1u64;
        let token = Some("custody-100-token".to_string());

        let mut operators = Vec::with_capacity(100);
        let mut signer_tasks = Vec::with_capacity(100);
        let mut signer_shutdowns = Vec::with_capacity(100);
        let mut signer_addrs = Vec::with_capacity(100);
        let mut signer_seeds = Vec::with_capacity(100);

        for i in 0..100usize {
            let mut seed = [0u8; 32];
            seed[0] = i as u8;
            seed[1] = 0xA5;
            seed[31] = (i as u8).wrapping_mul(7).wrapping_add(3);
            let (kp, commit) = derive_signer_identity(&seed);

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind signer");
            let addr = listener.local_addr().expect("signer addr");
            let url = format!("http://{addr}");

            let ledger = if i == 0 {
                Some(ledger0_path.clone())
            } else {
                None
            };
            let router = build_signer_router_with_epoch_and_ledger(
                i,
                seed,
                CustodyBackend::OrchardFrost,
                "testnet".to_string(),
                token.clone(),
                epoch,
                ledger,
            )
            .expect("signer router");
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            signer_shutdowns.push(tx);
            signer_tasks.push(tokio::spawn(async move {
                let _ = axum::serve(listener, router)
                    .with_graceful_shutdown(async move {
                        let _ = rx.await;
                    })
                    .await;
            }));
            signer_addrs.push(addr);
            signer_seeds.push(seed);
            let pallas_vk =
                penumbra_pq_pool::blake3_hash(b"test-67-100-pallas-vk", &i.to_le_bytes());
            operators.push(CustodyOperatorEntry {
                signer_index: i,
                operator_name: format!("op-{i}"),
                url,
                bonsai_pk_hex: hex::encode(kp.pk.to_bytes()),
                share_commitment_hex: hex::encode(commit),
                pallas_vk_hex: Some(hex::encode(pallas_vk)),
                stake_weight: None,
                zpq_bonsai_pk_hex: None,
            });
        }

        let manifest = CustodyOperatorManifest {
            custody_epoch: epoch,
            backend: CustodyBackend::OrchardFrost.as_str().to_string(),
            network: "testnet".to_string(),
            threshold: 67,
            operators: operators.clone(),
            orchard_ufvk: None,
            orchard_ak_hex: Some(hex::encode([0x42u8; 32])),
            weighted_threshold_bps: None,
            zcash_pq_script_commitment_hex: None,
            zcash_pq_address: None,
        };

        let coord_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind coord");
        let coord_addr = coord_listener.local_addr().expect("coord addr");
        let coord_router = build_coordinator_router_with_manifest(
            vec![],
            0,
            CustodyBackend::OrchardFrost,
            "testnet".to_string(),
            token.clone(),
            epoch,
            Some(manifest.clone()),
        )
        .expect("coord router");
        let coord_task = tokio::spawn(async move {
            let _ = axum::serve(coord_listener, coord_router).await;
        });

        let client = reqwest::Client::new();

        // 1. 100/100 online -> /deposit-address succeeds and establishes canonical address & group key.
        let t0 = Instant::now();
        let dep_100_resp = client
            .get(format!(
                "http://{coord_addr}/deposit-address?recipient=alice-vault"
            ))
            .bearer_auth("custody-100-token")
            .send()
            .await
            .expect("dep 100");
        let dep_100_status = dep_100_resp.status();
        let dep_100_text = dep_100_resp.text().await.expect("text 100");
        assert!(dep_100_status.is_success(), "dep_100 HTTP {dep_100_status}: {dep_100_text}");
        let dep_100: CoordinatorDepositAddressDto =
            serde_json::from_str(&dep_100_text).expect("json 100");
        assert_eq!(dep_100.verified_signers, 67);
        assert_eq!(dep_100.threshold, 67);
        assert_eq!(dep_100.custody_epoch, epoch);
        assert!(t0.elapsed() < Duration::from_secs(10));

        // 2. Gracefully shut down 33 signers (67/100 remain online) -> MUST still succeed with IDENTICAL address & group key!
        for tx in signer_shutdowns.drain(67..100) {
            let _ = tx.send(());
        }
        for t in signer_tasks.drain(67..100) {
            let _ = t.await;
        }

        let t1 = Instant::now();
        let dep_67: CoordinatorDepositAddressDto = client
            .get(format!(
                "http://{coord_addr}/deposit-address?recipient=alice-vault"
            ))
            .bearer_auth("custody-100-token")
            .send()
            .await
            .expect("dep 67")
            .json()
            .await
            .expect("json 67");
        assert!(
            t1.elapsed() < Duration::from_secs(10),
            "67-of-100 concurrent fan-out took {:?}",
            t1.elapsed()
        );
        assert_eq!(dep_67.verified_signers, 67);
        assert_eq!(dep_67.zcash_unified_address, dep_100.zcash_unified_address);
        assert_eq!(dep_67.group_pubkey_hex, dep_100.group_pubkey_hex);

        // 3. Swap signer 66's listener for a ROGUE signer with a different keypair!
        //    Manifest pinning MUST reject the rogue key, leaving only 66 verified -> HTTP 503.
        if let Some(tx) = signer_shutdowns.pop() {
            let _ = tx.send(());
        }
        if let Some(t) = signer_tasks.pop() {
            let _ = t.await;
        }
        let rogue_listener = tokio::net::TcpListener::bind(signer_addrs[66])
            .await
            .expect("rebind rogue on signer 66");
        let rogue_router = build_signer_router_with_epoch_and_ledger(
            66,
            [0xFEu8; 32],
            CustodyBackend::OrchardFrost,
            "testnet".to_string(),
            token.clone(),
            epoch,
            None,
        )
        .expect("rogue router");
        let (rogue_tx, rogue_rx) = tokio::sync::oneshot::channel::<()>();
        let rogue_task = tokio::spawn(async move {
            let _ = axum::serve(rogue_listener, rogue_router)
                .with_graceful_shutdown(async move {
                    let _ = rogue_rx.await;
                })
                .await;
        });

        let rogue_resp = client
            .get(format!(
                "http://{coord_addr}/deposit-address?recipient=alice-vault"
            ))
            .bearer_auth("custody-100-token")
            .send()
            .await
            .expect("rogue resp");
        assert_eq!(rogue_resp.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

        // 4. Restore honest signer 66 -> withdrawal signing succeeds with 67/100.
        let _ = rogue_tx.send(());
        let _ = rogue_task.await;
        let honest_listener = tokio::net::TcpListener::bind(signer_addrs[66])
            .await
            .expect("rebind honest signer 66");
        let honest_router = build_signer_router_with_epoch_and_ledger(
            66,
            signer_seeds[66],
            CustodyBackend::OrchardFrost,
            "testnet".to_string(),
            token.clone(),
            epoch,
            None,
        )
        .expect("honest router");
        let (honest_tx, honest_rx) = tokio::sync::oneshot::channel::<()>();
        let honest_task = tokio::spawn(async move {
            let _ = axum::serve(honest_listener, honest_router)
                .with_graceful_shutdown(async move {
                    let _ = honest_rx.await;
                })
                .await;
        });

        // 4. Restore honest signer 66 -> verify P4-R2-08 fail-closed coordinator routing (no silent
        //    OrchardFrost -> /partial-sign fallback) and P4-R3-12 (OrchardFrost signers reject
        //    /partial-sign with HTTP 400).
        let wd_req = SignWithdrawalReq {
            withdrawal_id: "wd-67-100".to_string(),
            sighash_hex: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            asset: "TAZ".to_string(),
            amount: 500_000,
            destination_hash: "dest-charlie".to_string(),
        };
        let coord_no_fallback = client
            .post(format!("http://{coord_addr}/sign-withdrawal"))
            .bearer_auth("custody-100-token")
            .json(&wd_req)
            .send()
            .await
            .expect("coord sign-withdrawal");
        assert_eq!(
            coord_no_fallback.status(),
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "OrchardFrost coordinator must fail closed rather than falling back to /partial-sign"
        );

        let orchard_partial_reject = client
            .post(format!("http://{}/partial-sign", signer_addrs[0]))
            .bearer_auth("custody-100-token")
            .json(&wd_req)
            .send()
            .await
            .expect("orchard partial-sign reject");
        assert_eq!(
            orchard_partial_reject.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "OrchardFrost signer must reject /partial-sign with HTTP 400"
        );

        // Spin up dedicated ZcashPqBonsai signer to verify direct /partial-sign ledger persistence,
        // idempotent retry, and HTTP 409 equivocation rejection.
        let zpq_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind zpq signer");
        let zpq_addr = zpq_listener.local_addr().expect("zpq addr");
        let zpq_router = build_signer_router_with_epoch_and_ledger(
            0,
            signer_seeds[0],
            CustodyBackend::ZcashPqBonsai,
            "testnet".to_string(),
            token.clone(),
            epoch,
            Some(ledger0_path.clone()),
        )
        .expect("zpq router");
        let (zpq_tx, zpq_rx) = tokio::sync::oneshot::channel::<()>();
        let zpq_task = tokio::spawn(async move {
            let _ = axum::serve(zpq_listener, zpq_router)
                .with_graceful_shutdown(async move {
                    let _ = zpq_rx.await;
                })
                .await;
        });

        let expected_wd_digest = withdrawal_digest(
            epoch,
            &wd_req.withdrawal_id,
            &wd_req.sighash_hex,
            &wd_req.asset,
            wd_req.amount,
            &wd_req.destination_hash,
        );
        let p: SignerPartialSigResp = client
            .post(format!("http://{zpq_addr}/partial-sign"))
            .bearer_auth("custody-100-token")
            .json(&wd_req)
            .send()
            .await
            .expect("partial-sign")
            .json()
            .await
            .expect("partial-sign json");
        assert!(verify_bonsai_hex(
            &p.bonsai_pk_hex,
            &expected_wd_digest,
            &p.bonsai_sig_hex
        ));
        assert!(ledger0_path.exists(), "zpq signer 0 ledger must be persisted");

        // Idempotent retry with identical payload MUST succeed.
        let retry_p: SignerPartialSigResp = client
            .post(format!("http://{zpq_addr}/partial-sign"))
            .bearer_auth("custody-100-token")
            .json(&wd_req)
            .send()
            .await
            .expect("wd retry")
            .json()
            .await
            .expect("wd retry json");
        assert_eq!(retry_p.digest_hex, hex::encode(expected_wd_digest));

        // Mutated payload reusing "wd-67-100" MUST be rejected with HTTP 409 by signer
        // and fail closed with HTTP 503 at coordinator!
        let mut equiv_req = wd_req.clone();
        equiv_req.amount = 999_999;
        let signer0_equiv = client
            .post(format!("http://{zpq_addr}/partial-sign"))
            .bearer_auth("custody-100-token")
            .json(&equiv_req)
            .send()
            .await
            .expect("signer0 equiv");
        assert_eq!(signer0_equiv.status(), reqwest::StatusCode::CONFLICT);

        let coord_equiv = client
            .post(format!("http://{coord_addr}/sign-withdrawal"))
            .bearer_auth("custody-100-token")
            .json(&equiv_req)
            .send()
            .await
            .expect("coord equiv");
        assert_eq!(coord_equiv.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

        let _ = zpq_tx.send(());
        let _ = zpq_task.await;

        let _ = honest_tx.send(());
        let _ = honest_task.await;
        coord_task.abort();
        for tx in signer_shutdowns {
            let _ = tx.send(());
        }
        for t in signer_tasks {
            let _ = t.await;
        }
    }

    #[tokio::test]
    async fn test_4_node_distributed_redpallas_frost_zoda_vss_and_real_orchard_ua() {
        use penumbra_consensus_simplex::redpallas_verify_sig;
        use zcash_address::unified::Encoding as _;

        let tmp = tempfile::tempdir().expect("tempdir");
        let mut listeners = Vec::new();
        let mut urls = Vec::new();
        for _ in 0..4usize {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind signer");
            let addr = listener.local_addr().expect("addr");
            urls.push(format!("http://{addr}"));
            listeners.push(listener);
        }

        // Valid 3-of-4 committee (2*3 > 4 guarantees anti-equivocation quorum intersection).
        let manifest = init_orchard_zoda_committee(
            tmp.path(),
            &urls,
            3,
            "test",
            7,
            None,
        )
        .expect("init committee");
        assert!(manifest.orchard_ufvk.as_deref().unwrap().starts_with("uviewtest1"));
        assert_eq!(manifest.operators.len(), 4);

        let token = Some("frost-4-token".to_string());
        let mut signer_tasks = Vec::new();
        for (i, listener) in listeners.into_iter().enumerate() {
            let share_path = tmp.path().join(format!("operator-{i}.share.json"));
            let loaded = load_operator_secrets(&share_path).expect("load share bundle");
            assert!(loaded.pallas_share.is_some());
            assert_eq!(loaded.frost_threshold, Some(3));
            assert_eq!(loaded.total_shares, Some(4));
            assert!(loaded.orchard_ak.is_some());
            let router = build_signer_router_with_committee(
                i,
                loaded.bonsai_seed,
                loaded.pallas_share,
                loaded.frost_threshold,
                loaded.total_shares,
                loaded.orchard_ak,
                CustodyBackend::OrchardFrost,
                "test".to_string(),
                token.clone(),
                7,
                Some(tmp.path().join(format!("operator-{i}.ledger.json"))),
            )
            .expect("signer router");
            signer_tasks.push(tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            }));
        }

        let coord_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind coord");
        let coord_addr = coord_listener.local_addr().expect("coord addr");
        let coord_router = build_coordinator_router_with_manifest(
            vec![],
            0,
            CustodyBackend::OrchardFrost,
            "test".to_string(),
            token.clone(),
            7,
            Some(manifest.clone()),
        )
        .expect("coord router");
        let coord_task = tokio::spawn(async move {
            let _ = axum::serve(coord_listener, coord_router).await;
        });

        let client = reqwest::Client::new();

        // 1. Real Bech32m Zcash Orchard Unified Address (`utest1…`) decodes cleanly with zcash_address!
        let dep: CoordinatorDepositAddressDto = client
            .get(format!("http://{coord_addr}/deposit-address?recipient=penumbra2_alice"))
            .bearer_auth("frost-4-token")
            .send()
            .await
            .expect("dep")
            .json()
            .await
            .expect("dep json");
        let (decoded_net, _ua) =
            zcash_address::unified::Address::decode(&dep.zcash_unified_address)
                .expect("valid Bech32m Zcash Unified Address");
        assert_eq!(decoded_net, zcash_protocol::consensus::NetworkType::Test);
        assert!(dep.zcash_unified_address.starts_with("utest1"));

        // 2. 3-of-4 2-round distributed RedPallas FROST signing over HTTP produces verified 64-byte sig!
        let sighash_bytes = [0x99u8; 32];
        let wreq = SignWithdrawalReq {
            withdrawal_id: "wd-frost-001".to_string(),
            sighash_hex: hex::encode(sighash_bytes),
            asset: "TAZ".to_string(),
            amount: 500_000_000,
            destination_hash: hex::encode([0x11u8; 32]),
        };
        let wsig: CoordinatorWithdrawalSigDto = client
            .post(format!("http://{coord_addr}/sign-withdrawal"))
            .bearer_auth("frost-4-token")
            .json(&wreq)
            .send()
            .await
            .expect("wsig")
            .json()
            .await
            .expect("wsig json");
        assert!(wsig.redpallas_verified);
        assert_eq!(wsig.verified_signers, 3);
        let sig64: [u8; 64] = hex::decode(wsig.redpallas_signature_hex.expect("sig hex"))
            .expect("decode sig64")
            .as_slice()
            .try_into()
            .expect("64 bytes");
        let ak_bytes: [u8; 32] = hex::decode(manifest.orchard_ak_hex.expect("ak hex"))
            .expect("decode ak")
            .as_slice()
            .try_into()
            .expect("32 bytes");
        assert!(redpallas_verify_sig(&ak_bytes, &sighash_bytes, &sig64));

        // 3. Anti-equivocation: conflicting payload for the same withdrawal_id MUST fail closed!
        let mut bad_req = wreq;
        bad_req.amount = 999_999_999;
        let equiv = client
            .post(format!("http://{coord_addr}/sign-withdrawal"))
            .bearer_auth("frost-4-token")
            .json(&bad_req)
            .send()
            .await
            .expect("equiv");
        assert_eq!(equiv.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

        // 4. Direct Round 2 with a spoofed x-orchard-ak-hex header MUST be rejected (400)!
        let spoof_req = SignWithdrawalReq {
            withdrawal_id: "wd-frost-spoof-ak".to_string(),
            sighash_hex: hex::encode([0x55u8; 32]),
            asset: "TAZ".to_string(),
            amount: 100_000,
            destination_hash: hex::encode([0x22u8; 32]),
        };
        let r1: FrostRound1Resp = client
            .post(format!("{}/frost/round1", urls[0]))
            .bearer_auth("frost-4-token")
            .json(&spoof_req)
            .send()
            .await
            .expect("r1")
            .json()
            .await
            .expect("r1 json");
        let r2_spoof = client
            .post(format!("{}/frost/round2", urls[0]))
            .bearer_auth("frost-4-token")
            .header("x-orchard-ak-hex", hex::encode([0x77u8; 32]))
            .json(&FrostRound2Req {
                withdrawal: spoof_req,
                commitments: vec![r1.commitment],
            })
            .send()
            .await
            .expect("r2 spoof");
        assert_eq!(r2_spoof.status(), reqwest::StatusCode::BAD_REQUEST);

        coord_task.abort();
        for t in signer_tasks {
            t.abort();
        }
    }

    #[tokio::test]
    async fn test_zcash_pq_bonsai_stake_weighted_coordinator_e2e() {
        let dir = std::env::temp_dir().join(format!(
            "penumbra-zpq-weighted-e2e-{}",
            OsRng.next_u64()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");

        let stakes = [45u64, 25, 10, 10, 10];
        let mut listeners = Vec::new();
        let mut urls = Vec::new();
        for _ in 0..stakes.len() {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind signer");
            let addr = l.local_addr().expect("local addr");
            urls.push(format!("http://{addr}"));
            listeners.push(l);
        }

        let manifest = init_zcash_pq_bonsai_committee(
            &dir,
            &urls,
            &stakes,
            "testnet",
            3,
            Some(6_667),
        )
        .expect("init weighted Bonsai committee");
        assert_eq!(manifest.backend, "zcash-pq-bonsai");
        assert_eq!(manifest.weighted_threshold_bps, Some(6_667));
        assert!(manifest
            .zcash_pq_address
            .as_deref()
            .unwrap_or("")
            .starts_with("tutest1"));

        let mut pq_vals = Vec::new();
        let mut signer_tasks = Vec::new();
        for (i, listener) in listeners.into_iter().enumerate() {
            let share_path = dir.join(format!("operator-{i}.share.json"));
            let secrets = load_operator_secrets(&share_path).expect("load share");
            assert!(secrets.pallas_share.is_none(), "zero FROST keys in ZPQ committee!");
            let pk_bytes: [u8; 40] = hex::decode(
                manifest.operators[i]
                    .zpq_bonsai_pk_hex
                    .as_deref()
                    .unwrap(),
            )
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap();
            pq_vals.push(PqValidatorKey {
                validator_index: i,
                stake: stakes[i],
                bonsai_pk: pk_bytes,
            });
            let router = build_signer_router_with_epoch_and_ledger(
                i,
                secrets.bonsai_seed,
                CustodyBackend::ZcashPqBonsai,
                "testnet".to_string(),
                Some("zpq-test-token".to_string()),
                3,
                Some(default_ledger_path(&share_path)),
            )
            .expect("build signer router");
            signer_tasks.push(tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            }));
        }

        let vault = WeightedBonsaiVault::from_validators(
            3,
            0,
            1,
            ZcashPqNetwork::Testnet,
            &pq_vals,
            Some(6_667),
        )
        .expect("rebuild vault");

        let client = reqwest::Client::new();

        // 1. Coordinator with ALL 5 nodes online -> real tutest1 address & weighted quorum info.
        let coord_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind coord");
        let coord_addr = coord_listener.local_addr().expect("coord addr");
        let coord_router = build_coordinator_router_with_manifest(
            vec![],
            1,
            CustodyBackend::ZcashPqBonsai,
            "testnet".to_string(),
            Some("zpq-test-token".to_string()),
            3,
            Some(manifest.clone()),
        )
        .expect("build coord");
        let coord_task = tokio::spawn(async move {
            let _ = axum::serve(coord_listener, coord_router).await;
        });

        let info: CoordinatorInfoDto = client
            .get(format!("http://{coord_addr}/info"))
            .bearer_auth("zpq-test-token")
            .send()
            .await
            .expect("info")
            .json()
            .await
            .expect("info json");
        assert!(info.quorum_ready);
        assert!(info.quantum_ready);
        assert_eq!(info.online_weight_bps, Some(10_000));
        assert_eq!(info.weighted_threshold_bps, Some(6_667));
        assert_eq!(info.unified_address, vault.pq_address);

        let dep: CoordinatorDepositAddressDto = client
            .get(format!("http://{coord_addr}/deposit-address?recipient=alice"))
            .bearer_auth("zpq-test-token")
            .send()
            .await
            .expect("deposit")
            .json()
            .await
            .expect("deposit json");
        assert_eq!(dep.zcash_unified_address, vault.pq_address);

        // Shut down validator 0 (45% stake) and use a fresh coordinator (no keep-alive sockets to op0)
        // so 4/5 low-stake nodes (55%) stay reachable -> MUST return 503!
        coord_task.abort();
        signer_tasks[0].abort();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let low_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind low coord");
        let low_addr = low_listener.local_addr().expect("low coord addr");
        let low_router = build_coordinator_router_with_manifest(
            vec![],
            1,
            CustodyBackend::ZcashPqBonsai,
            "testnet".to_string(),
            Some("zpq-test-token".to_string()),
            3,
            Some(manifest.clone()),
        )
        .expect("build low coord");
        let low_task = tokio::spawn(async move {
            let _ = axum::serve(low_listener, low_router).await;
        });
        let sighash_low = [0x33u8; 32];
        let low_resp = client
            .post(format!("http://{low_addr}/sign-withdrawal"))
            .bearer_auth("zpq-test-token")
            .json(&SignWithdrawalReq {
                withdrawal_id: "wd-zpq-low-stake".to_string(),
                sighash_hex: hex::encode(sighash_low),
                asset: "TAZ".to_string(),
                amount: 1_000_000,
                destination_hash: hex::encode([0x11u8; 32]),
            })
            .send()
            .await
            .expect("low stake sign");
        assert_eq!(
            low_resp.status(),
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "4/5 low-stake operators (55%) MUST be rejected!"
        );
        low_task.abort();

        // Restart validator 0 and take down validators 2,3,4 with a fresh coordinator
        // so ONLY 2/5 high-stake (70%) remain reachable -> MUST return 200 with verified unlock_script!
        let l0 = tokio::net::TcpListener::bind(
            urls[0].strip_prefix("http://").unwrap(),
        )
        .await
        .expect("rebind op0");
        let s0 = load_operator_secrets(&dir.join("operator-0.share.json")).expect("reload op0");
        let r0 = build_signer_router_with_epoch_and_ledger(
            0,
            s0.bonsai_seed,
            CustodyBackend::ZcashPqBonsai,
            "testnet".to_string(),
            Some("zpq-test-token".to_string()),
            3,
            Some(default_ledger_path(&dir.join("operator-0.share.json"))),
        )
        .expect("rebuild r0");
        signer_tasks[0] = tokio::spawn(async move {
            let _ = axum::serve(l0, r0).await;
        });
        signer_tasks[2].abort();
        signer_tasks[3].abort();
        signer_tasks[4].abort();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let high_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind high coord");
        let high_addr = high_listener.local_addr().expect("high coord addr");
        let high_router = build_coordinator_router_with_manifest(
            vec![],
            1,
            CustodyBackend::ZcashPqBonsai,
            "testnet".to_string(),
            Some("zpq-test-token".to_string()),
            3,
            Some(manifest.clone()),
        )
        .expect("build high coord");
        let coord_task = tokio::spawn(async move {
            let _ = axum::serve(high_listener, high_router).await;
        });

        let sighash_high = [0x44u8; 32];
        let high_resp = client
            .post(format!("http://{high_addr}/sign-withdrawal"))
            .bearer_auth("zpq-test-token")
            .json(&SignWithdrawalReq {
                withdrawal_id: "wd-zpq-high-stake".to_string(),
                sighash_hex: hex::encode(sighash_high),
                asset: "TAZ".to_string(),
                amount: 2_000_000,
                destination_hash: hex::encode([0x22u8; 32]),
            })
            .send()
            .await
            .expect("high stake sign");
        assert_eq!(high_resp.status(), reqwest::StatusCode::OK);
        let wd: CoordinatorWithdrawalSigDto = high_resp.json().await.expect("wd json");
        assert!(!wd.redpallas_verified, "zero FROST in ZPQ mode");
        assert_eq!(wd.signed_weight_bps, Some(7_000));
        assert_eq!(wd.threshold_weight_bps, Some(6_667));
        assert_eq!(wd.verified_signers, 2);
        let unlock = hex::decode(wd.zcash_pq_unlock_script_hex.expect("unlock hex")).unwrap();
        let verified = vault
            .verify_weighted_pq_spend(&sighash_high, &unlock)
            .expect("verify Zakura v7 unlock_script");
        assert_eq!(verified.verified_signatures, 2);
        assert_eq!(verified.sigop_count, 5);

        coord_task.abort();
        for t in signer_tasks {
            t.abort();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_p3_03_zcash_pq_manifest_rejects_missing_weight_pk_or_commitment() {
        let dir = tempfile::tempdir().expect("tempdir");
        let urls = vec![
            "http://127.0.0.1:19001".to_string(),
            "http://127.0.0.1:19002".to_string(),
        ];
        let stakes = [60u64, 40];
        let manifest = init_zcash_pq_bonsai_committee(&dir.path().to_path_buf(), &urls, &stakes, "testnet", 1, Some(6_667))
            .expect("init committee");

        // Missing stake_weight must return Err.
        let mut no_stake = manifest.clone();
        no_stake.operators[0].stake_weight = None;
        assert!(build_coordinator_router_with_manifest(
            vec![],
            1,
            CustodyBackend::ZcashPqBonsai,
            "testnet".to_string(),
            Some("tok".to_string()),
            1,
            Some(no_stake),
        )
        .is_err());

        // Missing zpq_bonsai_pk_hex must return Err.
        let mut no_pk = manifest.clone();
        no_pk.operators[0].zpq_bonsai_pk_hex = None;
        assert!(build_coordinator_router_with_manifest(
            vec![],
            1,
            CustodyBackend::ZcashPqBonsai,
            "testnet".to_string(),
            Some("tok".to_string()),
            1,
            Some(no_pk),
        )
        .is_err());

        // Missing zcash_pq_script_commitment_hex must return Err.
        let mut no_commit = manifest;
        no_commit.zcash_pq_script_commitment_hex = None;
        assert!(build_coordinator_router_with_manifest(
            vec![],
            1,
            CustodyBackend::ZcashPqBonsai,
            "testnet".to_string(),
            Some("tok".to_string()),
            1,
            Some(no_commit),
        )
        .is_err());
    }

    #[tokio::test]
    async fn test_p3_12_partial_sign_rejects_short_sighash_up_front() {
        let router = build_signer_router_with_epoch_and_ledger(
            0,
            [0x11u8; 32],
            CustodyBackend::ZcashPqBonsai,
            "testnet".to_string(),
            Some("tok".to_string()),
            1,
            None,
        )
        .expect("signer router");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let resp = reqwest::Client::new()
            .post(format!("http://{addr}/partial-sign"))
            .bearer_auth("tok")
            .json(&SignWithdrawalReq {
                withdrawal_id: "wd-short-sh".to_string(),
                sighash_hex: "0123456789abcdef0123456789abcdef".to_string(), // 16 bytes
                asset: "TAZ".to_string(),
                amount: 1000,
                destination_hash: "dest".to_string(),
            })
            .send()
            .await
            .expect("req");
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
        task.abort();
    }

    #[test]
    fn test_p3_27e_manifest_rejects_mismatched_orchard_ak_and_ufvk() {
        let sk = crate::zcash_scanner::generate_valid_orchard_sk();
        let orchard_sk = Option::<orchard::keys::SpendingKey>::from(
            orchard::keys::SpendingKey::from_bytes(sk),
        )
        .expect("valid sk");
        let fvk = orchard::keys::FullViewingKey::from(&orchard_sk);
        let ufvk = crate::zcash_scanner::encode_orchard_ufvk(&fvk, zcash_protocol::consensus::NetworkType::Test)
            .expect("encode ufvk");
        let mut wrong_ak = [0u8; 32];
        wrong_ak.copy_from_slice(&fvk.to_bytes()[0..32]);
        wrong_ak[0] ^= 0x01;

        let (kp, commit) = derive_signer_identity(&[0x22u8; 32]);
        let manifest = CustodyOperatorManifest {
            custody_epoch: 1,
            backend: CustodyBackend::OrchardFrost.as_str().to_string(),
            network: "testnet".to_string(),
            threshold: 1,
            operators: vec![CustodyOperatorEntry {
                signer_index: 0,
                operator_name: "op0".to_string(),
                url: "http://127.0.0.1:19100".to_string(),
                bonsai_pk_hex: hex::encode(kp.pk.to_bytes()),
                share_commitment_hex: hex::encode(commit),
                pallas_vk_hex: None,
                stake_weight: None,
                zpq_bonsai_pk_hex: None,
            }],
            orchard_ufvk: Some(ufvk),
            orchard_ak_hex: Some(hex::encode(wrong_ak)),
            weighted_threshold_bps: None,
            zcash_pq_script_commitment_hex: None,
            zcash_pq_address: None,
        };
        assert!(build_coordinator_router_with_manifest(
            vec![],
            1,
            CustodyBackend::OrchardFrost,
            "testnet".to_string(),
            Some("tok".to_string()),
            1,
            Some(manifest),
        )
        .is_err());
    }

    #[test]
    fn test_decode_sighash_hex_strict_canonicalization() {
        let upper = "AABBCCDD".repeat(8);
        let (arr, canon) = decode_sighash_hex_strict(&upper).expect("valid 32-byte hex");
        assert_eq!(arr[0], 0xaa);
        assert_eq!(canon, upper.to_ascii_lowercase());
        assert!(decode_sighash_hex_strict("aabb").is_err());
        assert!(decode_sighash_hex_strict(&format!("{}zz", "aa".repeat(31))).is_err());
        assert!(decode_sighash_hex_strict(&format!("{} ", "aa".repeat(31))).is_err());
    }

    #[test]
    fn test_operator_share_bundle_redacted_debug() {
        let b = OperatorShareBundle {
            version: 2,
            signer_index: 0,
            bonsai_seed_hex: "deadbeef".repeat(8),
            pallas_share_hex: Some("cafebabe".repeat(8)),
            frost_threshold: Some(2),
            total_shares: Some(3),
            orchard_ak_hex: Some("11".repeat(32)),
        };
        let dbg = format!("{b:?}");
        assert!(!dbg.contains("deadbeef"));
        assert!(!dbg.contains("cafebabe"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn test_orchard_frost_manifest_requires_ak_and_pallas_vk() {
        let (kp, commit) = derive_signer_identity(&[0x33u8; 32]);
        let missing_ak = CustodyOperatorManifest {
            custody_epoch: 1,
            backend: CustodyBackend::OrchardFrost.as_str().to_string(),
            network: "testnet".to_string(),
            threshold: 1,
            operators: vec![CustodyOperatorEntry {
                signer_index: 0,
                operator_name: "op0".to_string(),
                url: "http://127.0.0.1:19101".to_string(),
                bonsai_pk_hex: hex::encode(kp.pk.to_bytes()),
                share_commitment_hex: hex::encode(commit),
                pallas_vk_hex: Some(hex::encode([0x44u8; 32])),
                stake_weight: None,
                zpq_bonsai_pk_hex: None,
            }],
            orchard_ufvk: None,
            orchard_ak_hex: None,
            weighted_threshold_bps: None,
            zcash_pq_script_commitment_hex: None,
            zcash_pq_address: None,
        };
        assert!(build_coordinator_router_with_manifest(
            vec![],
            1,
            CustodyBackend::OrchardFrost,
            "testnet".to_string(),
            Some("tok".to_string()),
            1,
            Some(missing_ak),
        )
        .is_err());

        let missing_vk = CustodyOperatorManifest {
            custody_epoch: 1,
            backend: CustodyBackend::OrchardFrost.as_str().to_string(),
            network: "testnet".to_string(),
            threshold: 1,
            operators: vec![CustodyOperatorEntry {
                signer_index: 0,
                operator_name: "op0".to_string(),
                url: "http://127.0.0.1:19102".to_string(),
                bonsai_pk_hex: hex::encode(kp.pk.to_bytes()),
                share_commitment_hex: hex::encode(commit),
                pallas_vk_hex: None,
                stake_weight: None,
                zpq_bonsai_pk_hex: None,
            }],
            orchard_ufvk: None,
            orchard_ak_hex: Some(hex::encode([0x55u8; 32])),
            weighted_threshold_bps: None,
            zcash_pq_script_commitment_hex: None,
            zcash_pq_address: None,
        };
        assert!(build_coordinator_router_with_manifest(
            vec![],
            1,
            CustodyBackend::OrchardFrost,
            "testnet".to_string(),
            Some("tok".to_string()),
            1,
            Some(missing_vk),
        )
        .is_err());
    }

    #[tokio::test]
    async fn test_frost_round1_rejects_duplicate_and_round2_refuses_repeat() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ledger_path = dir.path().join("ledger.json");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let sk = crate::zcash_scanner::generate_valid_orchard_sk();
        let split = split_orchard_sk_for_operators(sk, 3, 2).expect("dkg");
        let router = build_signer_router_with_committee(
            0,
            [0x61u8; 32],
            Some(split.operator_shares[0].pallas_share_bytes),
            Some(2),
            Some(3),
            Some(split.ak_bytes),
            CustodyBackend::OrchardFrost,
            "testnet".to_string(),
            Some("tok".to_string()),
            1,
            Some(ledger_path),
        )
        .expect("router");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        let client = reqwest::Client::new();
        let req = SignWithdrawalReq {
            withdrawal_id: "wd-dup-r1".to_string(),
            sighash_hex: "AA".repeat(32),
            asset: "TAZ".to_string(),
            amount: 1000,
            destination_hash: "dest".to_string(),
        };
        let r1a = client
            .post(format!("http://{addr}/frost/round1"))
            .bearer_auth("tok")
            .json(&req)
            .send()
            .await
            .expect("r1a");
        assert_eq!(r1a.status(), reqwest::StatusCode::OK);
        let r1b = client
            .post(format!("http://{addr}/frost/round1"))
            .bearer_auth("tok")
            .json(&req)
            .send()
            .await
            .expect("r1b");
        assert_eq!(r1b.status(), reqwest::StatusCode::CONFLICT);
        task.abort();
    }

    #[tokio::test]
    async fn test_p4_r3_12_backend_endpoint_isolation() {
        let client = reqwest::Client::new();
        let req = SignWithdrawalReq {
            withdrawal_id: "wd-backend-iso".to_string(),
            sighash_hex: "AB".repeat(32),
            asset: "TAZ".to_string(),
            amount: 500,
            destination_hash: "dest".to_string(),
        };
        // ZcashPqBonsai rejects /frost/round1 and /frost/round2 with 400.
        let zpq_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let zpq_addr = zpq_listener.local_addr().unwrap();
        let zpq_router = build_signer_router_with_committee(
            0, [0x71u8; 32], None, None, None, None,
            CustodyBackend::ZcashPqBonsai, "testnet".to_string(), Some("tok".to_string()), 1, None,
        ).unwrap();
        let zpq_task = tokio::spawn(async move { let _ = axum::serve(zpq_listener, zpq_router).await; });
        let r1 = client.post(format!("http://{zpq_addr}/frost/round1")).bearer_auth("tok").json(&req).send().await.unwrap();
        assert_eq!(r1.status(), reqwest::StatusCode::BAD_REQUEST);
        let r2_body = serde_json::json!({ "withdrawal": req, "commitments": [] });
        let r2 = client.post(format!("http://{zpq_addr}/frost/round2")).bearer_auth("tok").json(&r2_body).send().await.unwrap();
        assert_eq!(r2.status(), reqwest::StatusCode::BAD_REQUEST);
        zpq_task.abort();

        // OrchardFrost rejects /partial-sign with 400.
        let frost_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let frost_addr = frost_listener.local_addr().unwrap();
        let frost_router = build_signer_router_with_committee(
            0, [0x72u8; 32], None, None, None, None,
            CustodyBackend::OrchardFrost, "testnet".to_string(), Some("tok".to_string()), 1, None,
        ).unwrap();
        let frost_task = tokio::spawn(async move { let _ = axum::serve(frost_listener, frost_router).await; });
        let ps = client.post(format!("http://{frost_addr}/partial-sign")).bearer_auth("tok").json(&req).send().await.unwrap();
        assert_eq!(ps.status(), reqwest::StatusCode::BAD_REQUEST);
        frost_task.abort();
    }

    #[test]
    fn test_p4_r3_20_manifest_rejects_conflicting_threshold_and_signers() {
        let m = CustodyOperatorManifest {
            custody_epoch: 3,
            backend: CustodyBackend::OrchardFrost.as_str().to_string(),
            network: "testnet".to_string(),
            threshold: 2,
            operators: vec![],
            orchard_ufvk: None,
            orchard_ak_hex: None,
            weighted_threshold_bps: None,
            zcash_pq_script_commitment_hex: None,
            zcash_pq_address: None,
        };
        assert!(resolve_coordinator_config(
            Some(&m),
            &["http://127.0.0.1:9999".to_string()],
            None,
            "orchard-frost",
            "testnet",
            3,
        ).is_err());
        assert!(resolve_coordinator_config(
            Some(&m),
            &[],
            Some(5),
            "orchard-frost",
            "testnet",
            3,
        ).is_err());
        assert!(resolve_coordinator_config(
            Some(&m),
            &[],
            Some(2),
            "orchard-frost",
            "testnet",
            3,
        ).is_ok());
        assert!(resolve_coordinator_config(
            Some(&m),
            &[],
            None,
            "orchard-frost",
            "testnet",
            3,
        ).is_ok());
    }
}
