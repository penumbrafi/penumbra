//! Standalone External Ed25519 `CanonicalVote` KMS Signer Daemon (`pd kms-signer`).
//!
//! Modeled on `tmkms` / Horcrux so `pd simplex-start` holds **ZERO raw Ed25519 consensus keys**
//! in memory:
//! - Loads or creates a `chmod 0600` 32-byte `OsRng` Ed25519 seed file (`--key-file`).
//! - Persists an atomic (`tmp` + `File::sync_all()` + `rename`) anti-double-sign watermark
//!   (`--watermark-file`) **BEFORE** returning any signature.
//! - Rejects chain ID mismatches (`HTTP 400`), height/round regressions (`HTTP 409`), and
//!   equivocating `CanonicalVote` payloads for the same `(height, round, vote_type)` (`HTTP 409`),
//!   while allowing safe idempotent retries of the exact same `sign_bytes`.
//! - Authenticates every endpoint with constant-time `Authorization: Bearer <PENUMBRA_KMS_RPC_TOKEN>`
//!   when configured.

use anyhow::{anyhow, Context, Result};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use ed25519_consensus::{SigningKey, VerificationKey};
use prost::Message as _;
use rand_core::{OsRng, RngCore as _};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq as _;
use tendermint::{account, public_key::PublicKey};
use tendermint_proto::v0_37::types::CanonicalVote as RawCanonicalVote;
use zeroize::Zeroizing;

/// Maximum number of recent signed `(height, round, vote_type)` votes cached for idempotent retries.
const MAX_RECENT_SIGNED_VOTES: usize = 64;

/// Cached idempotent signature record for a recently signed vote.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachedKmsVote {
    pub sign_bytes_hash_hex: String,
    pub signature_hex: String,
}

/// Persisted anti-double-sign high-water mark stored atomically before returning signatures.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KmsWatermark {
    pub chain_id: String,
    pub last_height: u64,
    pub last_round: u32,
    pub last_vote_type: u8,
    pub last_sign_bytes_hash_hex: String,
    pub last_signature_hex: String,
    #[serde(default)]
    pub recent_signed: BTreeMap<String, CachedKmsVote>,
}

fn vote_cache_key(height: u64, round: u32, vote_type: u8) -> String {
    format!("{height}:{round}:{vote_type}")
}

fn prune_recent_signed_cap(map: &mut BTreeMap<String, CachedKmsVote>, max_cap: usize) {
    while map.len() > max_cap {
        let oldest = map
            .keys()
            .filter_map(|k| {
                let mut parts = k.split(':');
                let h: u64 = parts.next()?.parse().ok()?;
                let r: u32 = parts.next()?.parse().ok()?;
                let v: u8 = parts.next()?.parse().ok()?;
                Some(((h, r, v), k.clone()))
            })
            .min_by_key(|(ord, _)| *ord)
            .map(|(_, k)| k);
        match oldest {
            Some(k) => {
                map.remove(&k);
            }
            None => break,
        }
    }
}

/// Strictly decode a length-delimited `CanonicalVote` (rejecting any trailing bytes),
/// validate it matches `(expected_chain_id, req.height, req.round, req.vote_type)`, and return
/// `(sign_bytes_hash_hex)`.
pub(crate) fn validate_canonical_vote_payload(
    expected_chain_id: &str,
    req: &KmsSignVoteReq,
    sign_bytes: &[u8],
) -> std::result::Result<String, (StatusCode, String)> {
    if req.chain_id != expected_chain_id {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "chain_id mismatch: expected '{}', got '{}'",
                expected_chain_id, req.chain_id
            ),
        ));
    }
    if sign_bytes.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "empty sign_bytes".to_string()));
    }
    let mut slice = sign_bytes;
    let decoded = RawCanonicalVote::decode_length_delimited(&mut slice).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("sign_bytes is not a valid length-delimited CanonicalVote: {e}"),
        )
    })?;
    if !slice.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "trailing bytes ({}) after length-delimited CanonicalVote",
                slice.len()
            ),
        ));
    }
    if decoded.chain_id != expected_chain_id {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "CanonicalVote chain_id mismatch: expected '{}', got '{}'",
                expected_chain_id, decoded.chain_id
            ),
        ));
    }
    if decoded.height <= 0 || (decoded.height as u64) != req.height {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "CanonicalVote height mismatch: req={}, decoded={}",
                req.height, decoded.height
            ),
        ));
    }
    if i32::try_from(decoded.round).is_err() || u32::try_from(decoded.round).ok() != Some(req.round) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "CanonicalVote round mismatch: req={}, decoded={}",
                req.round, decoded.round
            ),
        ));
    }
    if (decoded.r#type != 1 && decoded.r#type != 2) || (decoded.r#type as u8) != req.vote_type {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "CanonicalVote vote_type mismatch: req={}, decoded={}",
                req.vote_type, decoded.r#type
            ),
        ));
    }
    Ok(hex::encode(blake3::hash(sign_bytes).as_bytes()))
}

pub(crate) enum WatermarkDecision {
    Cached(String),
    SignNew { new_wm: KmsWatermark },
}

/// Pure anti-double-sign watermark transition logic shared by the HTTP handler and formal verifier.
pub(crate) fn check_and_prepare_watermark(
    wm: Option<&KmsWatermark>,
    expected_chain_id: &str,
    req: &KmsSignVoteReq,
    sign_bytes: &[u8],
    max_cache: usize,
    sign_fn: impl FnOnce(&[u8]) -> String,
) -> std::result::Result<WatermarkDecision, (StatusCode, String)> {
    let sign_bytes_hash_hex = validate_canonical_vote_payload(expected_chain_id, req, sign_bytes)?;
    let cache_key = vote_cache_key(req.height, req.round, req.vote_type);

    if let Some(wm) = wm {
        if wm.chain_id != expected_chain_id {
            return Err((
                StatusCode::CONFLICT,
                format!(
                    "watermark chain_id mismatch: watermark='{}', request='{}'",
                    wm.chain_id, expected_chain_id
                ),
            ));
        }
        if let Some(cached) = wm.recent_signed.get(&cache_key) {
            if cached.sign_bytes_hash_hex == sign_bytes_hash_hex {
                return Ok(WatermarkDecision::Cached(cached.signature_hex.clone()));
            }
            return Err((
                StatusCode::CONFLICT,
                format!(
                    "double-sign refused at height={} round={} vote_type={}",
                    req.height, req.round, req.vote_type
                ),
            ));
        }
        if req.height < wm.last_height {
            return Err((
                StatusCode::CONFLICT,
                format!(
                    "height regression refused: {} < watermark {}",
                    req.height, wm.last_height
                ),
            ));
        }
        if req.height == wm.last_height {
            if req.round < wm.last_round {
                return Err((
                    StatusCode::CONFLICT,
                    format!(
                        "round regression refused at height {}: {} < watermark {}",
                        req.height, req.round, wm.last_round
                    ),
                ));
            }
            if req.round == wm.last_round {
                if req.vote_type == wm.last_vote_type {
                    if sign_bytes_hash_hex == wm.last_sign_bytes_hash_hex {
                        return Ok(WatermarkDecision::Cached(wm.last_signature_hex.clone()));
                    }
                    return Err((
                        StatusCode::CONFLICT,
                        format!(
                            "double-sign refused at height={} round={} vote_type={}",
                            req.height, req.round, req.vote_type
                        ),
                    ));
                }
                if req.vote_type < wm.last_vote_type {
                    return Err((
                        StatusCode::CONFLICT,
                        format!(
                            "vote_type regression refused at height={} round={}",
                            req.height, req.round
                        ),
                    ));
                }
            }
        }
    }

    let signature_hex = sign_fn(sign_bytes);
    let mut recent_signed = wm.map(|w| w.recent_signed.clone()).unwrap_or_default();
    recent_signed.insert(
        cache_key,
        CachedKmsVote {
            sign_bytes_hash_hex: sign_bytes_hash_hex.clone(),
            signature_hex: signature_hex.clone(),
        },
    );
    prune_recent_signed_cap(&mut recent_signed, max_cache);

    let new_wm = KmsWatermark {
        chain_id: expected_chain_id.to_string(),
        last_height: req.height,
        last_round: req.round,
        last_vote_type: req.vote_type,
        last_sign_bytes_hash_hex: sign_bytes_hash_hex.clone(),
        last_signature_hex: signature_hex,
        recent_signed,
    };
    Ok(WatermarkDecision::SignNew { new_wm })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KmsPubkeyResp {
    pub chain_id: String,
    pub ed25519_pubkey_hex: String,
    pub tendermint_address_hex: String,
    pub last_signed_height: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KmsSignVoteReq {
    pub chain_id: String,
    pub height: u64,
    pub round: u32,
    pub vote_type: u8,
    pub sign_bytes_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KmsSignVoteResp {
    pub ed25519_pubkey_hex: String,
    pub signature_hex: String,
}

/// Default persisted anti-double-sign watermark path alongside a KMS key file.
pub fn default_watermark_path(key_file: &Path) -> PathBuf {
    let file_name = key_file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("kms.key");
    key_file.with_file_name(format!("{file_name}.watermark.json"))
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

fn is_loopback_host_header(host: &str) -> bool {
    let h = host.trim();
    if h.is_empty() {
        return false;
    }
    if let Some(rest) = h.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return false;
        };
        if addr != "::1" {
            return false;
        }
        return after.is_empty()
            || after
                .strip_prefix(':')
                .and_then(|p| (!p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())).then_some(p))
                .and_then(|p| p.parse::<u16>().ok())
                .is_some();
    }
    let (name, port_opt) = match h.rsplit_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (h, None),
    };
    if let Some(p) = port_opt {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().is_err() {
            return false;
        }
    }
    name == "127.0.0.1" || name.eq_ignore_ascii_case("localhost")
}

fn check_bearer_auth(headers: &HeaderMap, expected_token: &Option<String>) -> bool {
    let Some(expected) = expected_token.as_deref() else {
        // In tokenless loopback mode, enforce loopback Host (DNS-rebinding defense) and reject
        // reverse-proxy and cross-origin browser requests.
        let Some(host_val) = headers.get("host").and_then(|v| v.to_str().ok()) else {
            return false;
        };
        if !is_loopback_host_header(host_val) {
            return false;
        }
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

fn load_or_create_ed25519_seed(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    if path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let meta = std::fs::metadata(path)
                .with_context(|| format!("stat KMS key file {}", path.display()))?;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(anyhow!(
                    "refusing to load KMS key file {} with overly permissive mode {:o}; expected 0600",
                    path.display(),
                    mode
                ));
            }
        }
        let raw = Zeroizing::new(
            std::fs::read_to_string(path)
                .with_context(|| format!("read KMS key file {}", path.display()))?,
        );
        let bytes = Zeroizing::new(
            hex::decode(raw.trim())
                .with_context(|| format!("decode hex Ed25519 seed in {}", path.display()))?,
        );
        if bytes.len() != 32 {
            return Err(anyhow!("KMS Ed25519 seed must be exactly 32 bytes"));
        }
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(bytes.as_slice());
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
    Ok(seed)
}

fn load_watermark(path: &Path) -> Result<Option<KmsWatermark>> {
    if !path.exists() {
        return Ok(None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(path)
            .with_context(|| format!("stat KMS watermark {}", path.display()))?
            .permissions()
            .mode();
        if (mode & 0o077) != 0 {
            anyhow::bail!(
                "KMS watermark {} has insecure permissions {:04o}; expected 0600",
                path.display(),
                mode & 0o777
            );
        }
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read KMS watermark {}", path.display()))?;
    let wm: KmsWatermark = serde_json::from_str(&raw)
        .with_context(|| format!("parse KMS watermark {}", path.display()))?;
    Ok(Some(wm))
}

fn persist_watermark_atomic(path: &Path, wm: &KmsWatermark) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create parent dir {}", parent.display()))?;
        }
    }
    let bytes = serde_json::to_vec_pretty(wm).context("serialize KMS watermark")?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("watermark.json");
    static WM_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = WM_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_file_name(format!("{file_name}.{}.{seq}.tmp", std::process::id()));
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
            .with_context(|| format!("create temp watermark {}", tmp.display()))?;
        f.write_all(&bytes)
            .with_context(|| format!("write temp watermark {}", tmp.display()))?;
        f.sync_all()
            .with_context(|| format!("fsync temp watermark {}", tmp.display()))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("atomically replace KMS watermark {}", path.display()));
    }
    fsync_parent_dir(path)?;
    Ok(())
}

/// Load or initialize a KMS Ed25519 key file (`chmod 0600`) and return its public key bytes.
pub fn load_or_create_kms_pubkey(key_file: &Path) -> Result<[u8; 32]> {
    let seed = load_or_create_ed25519_seed(key_file)?;
    let sk = SigningKey::from(*seed);
    drop(seed);
    Ok(sk.verification_key().to_bytes())
}

#[derive(Clone)]
struct KmsState {
    chain_id: String,
    signing_key: Arc<SigningKey>,
    pubkey_hex: String,
    tendermint_address_hex: String,
    auth_token: Option<String>,
    watermark: Arc<Mutex<Option<KmsWatermark>>>,
    watermark_path: PathBuf,
}

async fn handle_kms_pubkey(
    State(st): State<KmsState>,
    headers: HeaderMap,
) -> std::result::Result<Json<KmsPubkeyResp>, StatusCode> {
    if !check_bearer_auth(&headers, &st.auth_token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let last_signed_height = st
        .watermark
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .as_ref()
        .map(|w| w.last_height)
        .unwrap_or(0);
    Ok(Json(KmsPubkeyResp {
        chain_id: st.chain_id.clone(),
        ed25519_pubkey_hex: st.pubkey_hex.clone(),
        tendermint_address_hex: st.tendermint_address_hex.clone(),
        last_signed_height,
    }))
}

async fn handle_kms_sign_canonical_vote(
    State(st): State<KmsState>,
    headers: HeaderMap,
    Json(req): Json<KmsSignVoteReq>,
) -> std::result::Result<Json<KmsSignVoteResp>, (StatusCode, String)> {
    if !check_bearer_auth(&headers, &st.auth_token) {
        return Err((StatusCode::UNAUTHORIZED, "unauthorized".to_string()));
    }
    let sign_bytes = hex::decode(req.sign_bytes_hex.trim())
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid sign_bytes_hex: {e}")))?;

    let mut guard = st
        .watermark
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "watermark lock poisoned".to_string()))?;

    let signature_hex = match check_and_prepare_watermark(
        guard.as_ref(),
        &st.chain_id,
        &req,
        &sign_bytes,
        MAX_RECENT_SIGNED_VOTES,
        |sb| {
            let sig_bytes: [u8; 64] = st.signing_key.sign(sb).to_bytes();
            hex::encode(sig_bytes)
        },
    )? {
        WatermarkDecision::Cached(sig_hex) => sig_hex,
        WatermarkDecision::SignNew { new_wm, .. } => {
            persist_watermark_atomic(&st.watermark_path, &new_wm).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("persist KMS watermark: {e}"),
                )
            })?;
            let sig_hex = new_wm.last_signature_hex.clone();
            *guard = Some(new_wm);
            sig_hex
        }
    };

    Ok(Json(KmsSignVoteResp {
        ed25519_pubkey_hex: st.pubkey_hex.clone(),
        signature_hex,
    }))
}

async fn kms_auth_middleware(
    State(st): State<KmsState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if !check_bearer_auth(req.headers(), &st.auth_token) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    next.run(req).await
}

pub fn build_kms_router(
    chain_id: String,
    seed: Zeroizing<[u8; 32]>,
    watermark_path: PathBuf,
    auth_token: Option<String>,
) -> Result<(Router, [u8; 32])> {
    let signing_key = SigningKey::from(*seed);
    drop(seed);
    let vk: VerificationKey = signing_key.verification_key();
    let vk_bytes = vk.to_bytes();
    let tm_pk = PublicKey::from_raw_ed25519(&vk_bytes)
        .ok_or_else(|| anyhow!("failed to build tendermint ed25519 public key"))?;
    let tm_addr = account::Id::from(tm_pk);
    let loaded_wm = load_watermark(&watermark_path)?;

    let st = KmsState {
        chain_id,
        signing_key: Arc::new(signing_key),
        pubkey_hex: hex::encode(vk_bytes),
        tendermint_address_hex: hex::encode(tm_addr.as_bytes()),
        auth_token,
        watermark: Arc::new(Mutex::new(loaded_wm)),
        watermark_path,
    };
    let router = Router::new()
        .route("/pubkey", get(handle_kms_pubkey))
        .route("/sign-canonical-vote", post(handle_kms_sign_canonical_vote))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .layer(axum::middleware::from_fn_with_state(
            st.clone(),
            kms_auth_middleware,
        ))
        .with_state(st);
    Ok((router, vk_bytes))
}

/// Run the standalone external Ed25519 `CanonicalVote` KMS signer daemon (`pd kms-signer`).
pub async fn run_kms_signer(
    bind: SocketAddr,
    key_file: PathBuf,
    watermark_file: Option<PathBuf>,
    chain_id: String,
) -> Result<()> {
    let seed = load_or_create_ed25519_seed(&key_file)?;
    let auth_token = std::env::var("PENUMBRA_KMS_RPC_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    if !bind.ip().is_loopback() && auth_token.as_deref().map(|t| t.len() >= 8).unwrap_or(false) == false {
        return Err(anyhow!(
            "refusing to bind kms-signer on non-loopback address {bind} without PENUMBRA_KMS_RPC_TOKEN (>= 8 bytes)"
        ));
    }
    let wm_path = watermark_file.unwrap_or_else(|| default_watermark_path(&key_file));
    let (router, vk_bytes) =
        build_kms_router(chain_id.clone(), seed, wm_path.clone(), auth_token)?;
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .with_context(|| format!("bind kms-signer on {bind}"))?;
    tracing::info!(
        %bind,
        %chain_id,
        pubkey_hex = %hex::encode(vk_bytes),
        key_file = %key_file.display(),
        watermark_file = %wm_path.display(),
        "external Ed25519 CanonicalVote KMS signer listening (anti-double-sign watermark active)"
    );
    axum::serve(listener, router)
        .await
        .context("kms-signer HTTP server failed")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_test_canonical_vote(
        chain_id: &str,
        height: i64,
        round: i64,
        vote_type: i32,
        hash_byte: u8,
    ) -> Vec<u8> {
        let vote = RawCanonicalVote {
            r#type: vote_type,
            height,
            round,
            block_id: Some(tendermint_proto::v0_37::types::CanonicalBlockId {
                hash: vec![hash_byte; 32],
                part_set_header: Some(tendermint_proto::v0_37::types::CanonicalPartSetHeader {
                    total: 1,
                    hash: vec![hash_byte; 32],
                }),
            }),
            timestamp: None,
            chain_id: chain_id.to_string(),
        };
        vote.encode_length_delimited_to_vec()
    }

    #[tokio::test]
    async fn test_kms_signer_watermark_blocks_regression_double_sign_and_persists_across_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wm_path = dir.path().join("val0.watermark.json");
        let seed = [0x55u8; 32];
        let token = Some("kms-secret".to_string());
        let (router, pk_bytes) = build_kms_router(
            "penumbra2-testnet".to_string(),
            Zeroizing::new(seed),
            wm_path.clone(),
            token.clone(),
        )
        .expect("build kms router");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let client = reqwest::Client::new();

        // 1. Unauthorized call fails closed with 401.
        let unauth = client
            .get(format!("http://{addr}/pubkey"))
            .send()
            .await
            .expect("unauth");
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        // 2. Authorized /pubkey returns expected Ed25519 key.
        let pk_resp: KmsPubkeyResp = client
            .get(format!("http://{addr}/pubkey"))
            .bearer_auth("kms-secret")
            .send()
            .await
            .expect("pk")
            .json()
            .await
            .expect("pk json");
        assert_eq!(pk_resp.ed25519_pubkey_hex, hex::encode(pk_bytes));
        assert_eq!(pk_resp.last_signed_height, 0);

        // 3. Wrong chain_id rejected with 400.
        let v1 = encode_test_canonical_vote("penumbra2-testnet", 1, 0, 2, 0x01);
        let v2 = encode_test_canonical_vote("penumbra2-testnet", 2, 0, 2, 0x02);
        let v2_evil = encode_test_canonical_vote("penumbra2-testnet", 2, 0, 2, 0xEE);
        let v4 = encode_test_canonical_vote("penumbra2-testnet", 4, 0, 2, 0x04);
        let v5 = encode_test_canonical_vote("penumbra2-testnet", 5, 0, 2, 0x05);
        let v5_evil = encode_test_canonical_vote("penumbra2-testnet", 5, 0, 2, 0xFF);
        let v6 = encode_test_canonical_vote("penumbra2-testnet", 6, 0, 2, 0x06);
        let v_wrong_chain = encode_test_canonical_vote("wrong-chain", 1, 0, 2, 0x01);

        let bad_chain = client
            .post(format!("http://{addr}/sign-canonical-vote"))
            .bearer_auth("kms-secret")
            .json(&KmsSignVoteReq {
                chain_id: "wrong-chain".to_string(),
                height: 1,
                round: 0,
                vote_type: 2,
                sign_bytes_hex: hex::encode(&v1),
            })
            .send()
            .await
            .expect("bad chain");
        assert_eq!(bad_chain.status(), reqwest::StatusCode::BAD_REQUEST);

        // 3b. Arbitrary non-protobuf bytes rejected with 400.
        let bad_raw = client
            .post(format!("http://{addr}/sign-canonical-vote"))
            .bearer_auth("kms-secret")
            .json(&KmsSignVoteReq {
                chain_id: "penumbra2-testnet".to_string(),
                height: 1,
                round: 0,
                vote_type: 2,
                sign_bytes_hex: hex::encode(b"vote-1"),
            })
            .send()
            .await
            .expect("bad raw");
        assert_eq!(bad_raw.status(), reqwest::StatusCode::BAD_REQUEST);

        // 3c. Spoofed height around watermark (req.height=99, sign_bytes.height=5) rejected with 400!
        let spoof_height = client
            .post(format!("http://{addr}/sign-canonical-vote"))
            .bearer_auth("kms-secret")
            .json(&KmsSignVoteReq {
                chain_id: "penumbra2-testnet".to_string(),
                height: 99,
                round: 0,
                vote_type: 2,
                sign_bytes_hex: hex::encode(&v5),
            })
            .send()
            .await
            .expect("spoof height");
        assert_eq!(spoof_height.status(), reqwest::StatusCode::BAD_REQUEST);

        // 3d. Spoofed chain_id inside sign_bytes (req.chain_id matches) rejected with 400!
        let spoof_chain = client
            .post(format!("http://{addr}/sign-canonical-vote"))
            .bearer_auth("kms-secret")
            .json(&KmsSignVoteReq {
                chain_id: "penumbra2-testnet".to_string(),
                height: 1,
                round: 0,
                vote_type: 2,
                sign_bytes_hex: hex::encode(&v_wrong_chain),
            })
            .send()
            .await
            .expect("spoof chain");
        assert_eq!(spoof_chain.status(), reqwest::StatusCode::BAD_REQUEST);

        // 4. Valid progression: height 1 -> 2 -> 5 succeeds.
        for (h, msg) in [(1u64, v1.as_slice()), (2, v2.as_slice()), (5, v5.as_slice())] {
            let resp = client
                .post(format!("http://{addr}/sign-canonical-vote"))
                .bearer_auth("kms-secret")
                .json(&KmsSignVoteReq {
                    chain_id: "penumbra2-testnet".to_string(),
                    height: h,
                    round: 0,
                    vote_type: 2,
                    sign_bytes_hex: hex::encode(msg),
                })
                .send()
                .await
                .expect("sign");
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
        }

        // 5. Idempotent retry of height 5 with IDENTICAL payload succeeds.
        let retry: KmsSignVoteResp = client
            .post(format!("http://{addr}/sign-canonical-vote"))
            .bearer_auth("kms-secret")
            .json(&KmsSignVoteReq {
                chain_id: "penumbra2-testnet".to_string(),
                height: 5,
                round: 0,
                vote_type: 2,
                sign_bytes_hex: hex::encode(&v5),
            })
            .send()
            .await
            .expect("retry")
            .json()
            .await
            .expect("retry json");
        let sig_bytes = hex::decode(&retry.signature_hex).expect("sig hex");
        let sig = ed25519_consensus::Signature::try_from(sig_bytes.as_slice()).expect("sig");
        let vk = VerificationKey::try_from(pk_bytes).expect("vk");
        vk.verify(&sig, &v5).expect("verify ed25519 sig");

        // 6. Idempotent retrieval of already-signed height 2 with IDENTICAL payload succeeds.
        let retry_h2 = client
            .post(format!("http://{addr}/sign-canonical-vote"))
            .bearer_auth("kms-secret")
            .json(&KmsSignVoteReq {
                chain_id: "penumbra2-testnet".to_string(),
                height: 2,
                round: 0,
                vote_type: 2,
                sign_bytes_hex: hex::encode(&v2),
            })
            .send()
            .await
            .expect("retry h2");
        assert_eq!(retry_h2.status(), reqwest::StatusCode::OK);

        // 7. Mutated payload for already-signed height 2 -> HTTP 409 CONFLICT.
        let equiv_h2 = client
            .post(format!("http://{addr}/sign-canonical-vote"))
            .bearer_auth("kms-secret")
            .json(&KmsSignVoteReq {
                chain_id: "penumbra2-testnet".to_string(),
                height: 2,
                round: 0,
                vote_type: 2,
                sign_bytes_hex: hex::encode(&v2_evil),
            })
            .send()
            .await
            .expect("equiv h2");
        assert_eq!(equiv_h2.status(), reqwest::StatusCode::CONFLICT);

        // 8. Never-signed historical height 4 regression -> HTTP 409 CONFLICT.
        let regr = client
            .post(format!("http://{addr}/sign-canonical-vote"))
            .bearer_auth("kms-secret")
            .json(&KmsSignVoteReq {
                chain_id: "penumbra2-testnet".to_string(),
                height: 4,
                round: 0,
                vote_type: 2,
                sign_bytes_hex: hex::encode(&v4),
            })
            .send()
            .await
            .expect("regr");
        assert_eq!(regr.status(), reqwest::StatusCode::CONFLICT);

        // 9. Height 5 equivocation -> HTTP 409 CONFLICT.
        let equiv = client
            .post(format!("http://{addr}/sign-canonical-vote"))
            .bearer_auth("kms-secret")
            .json(&KmsSignVoteReq {
                chain_id: "penumbra2-testnet".to_string(),
                height: 5,
                round: 0,
                vote_type: 2,
                sign_bytes_hex: hex::encode(&v5_evil),
            })
            .send()
            .await
            .expect("equiv");
        assert_eq!(equiv.status(), reqwest::StatusCode::CONFLICT);

        // 10. Restart KMS signer from persisted watermark_file -> regression & equivocation STILL blocked,
        //     and identical height 2 retry still works!
        task.abort();
        let (router2, _) = build_kms_router(
            "penumbra2-testnet".to_string(),
            Zeroizing::new(seed),
            wm_path,
            token,
        )
        .expect("rebuild kms router");
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind2");
        let addr2 = listener2.local_addr().expect("addr2");
        let task2 = tokio::spawn(async move {
            let _ = axum::serve(listener2, router2).await;
        });

        let regr2 = client
            .post(format!("http://{addr2}/sign-canonical-vote"))
            .bearer_auth("kms-secret")
            .json(&KmsSignVoteReq {
                chain_id: "penumbra2-testnet".to_string(),
                height: 4,
                round: 0,
                vote_type: 2,
                sign_bytes_hex: hex::encode(&v4),
            })
            .send()
            .await
            .expect("regr2");
        assert_eq!(regr2.status(), reqwest::StatusCode::CONFLICT);

        let equiv2 = client
            .post(format!("http://{addr2}/sign-canonical-vote"))
            .bearer_auth("kms-secret")
            .json(&KmsSignVoteReq {
                chain_id: "penumbra2-testnet".to_string(),
                height: 5,
                round: 0,
                vote_type: 2,
                sign_bytes_hex: hex::encode(&v5_evil),
            })
            .send()
            .await
            .expect("equiv2");
        assert_eq!(equiv2.status(), reqwest::StatusCode::CONFLICT);

        // Advancing to height 6 succeeds after restart.
        let h6 = client
            .post(format!("http://{addr2}/sign-canonical-vote"))
            .bearer_auth("kms-secret")
            .json(&KmsSignVoteReq {
                chain_id: "penumbra2-testnet".to_string(),
                height: 6,
                round: 0,
                vote_type: 2,
                sign_bytes_hex: hex::encode(&v6),
            })
            .send()
            .await
            .expect("h6");
        assert_eq!(h6.status(), reqwest::StatusCode::OK);

        task2.abort();
    }

    #[tokio::test]
    async fn kms_middleware_fails_closed_before_json_and_caps_body_size() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wm_path = dir.path().join("hwm-mw.json");
        let (router, _pk) = build_kms_router(
            "penumbra2-testnet".to_string(),
            Zeroizing::new([0x42u8; 32]),
            wm_path,
            Some("kms-secret".to_string()),
        )
        .expect("router");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let client = reqwest::Client::new();
        // Unauthenticated request with empty JSON `{}` must return 401 BEFORE JSON extraction (not 422).
        let unauth = client
            .post(format!("http://{addr}/sign-canonical-vote"))
            .header("content-type", "application/json")
            .body("{}")
            .send()
            .await
            .expect("unauth");
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Oversized (> 64 KiB) authenticated body must return 413 Payload Too Large.
        let big_body = format!("{{\"pad\":\"{}\"}}", "a".repeat(70 * 1024));
        let too_big = client
            .post(format!("http://{addr}/sign-canonical-vote"))
            .bearer_auth("kms-secret")
            .header("content-type", "application/json")
            .body(big_body)
            .send()
            .await
            .expect("too_big");
        assert_eq!(too_big.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);

        task.abort();
    }

    #[test]
    fn fv_bug6_kms_rejects_trailing_bytes_and_bfs_zero_double_sign() {
        use std::collections::VecDeque;

        let chain_id = "penumbra2-fv";
        // BUG-6: trailing byte after valid length-delimited CanonicalVote MUST be rejected!
        let mut with_trailing = encode_test_canonical_vote(chain_id, 1, 0, 1, 0xAA);
        with_trailing.push(0xFF);
        let req_bad = KmsSignVoteReq {
            chain_id: chain_id.to_string(),
            height: 1,
            round: 0,
            vote_type: 1,
            sign_bytes_hex: hex::encode(&with_trailing),
        };
        assert_eq!(
            validate_canonical_vote_payload(chain_id, &req_bad, &with_trailing)
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );

        // Exhaustive BFS over (height in 1..=3, round in 0..=1, vote_type in {1,2}, block in {A,B})
        // with small max_cache=2 to force frequent cache evictions!
        let payloads: Vec<(u64, u32, u8, Vec<u8>)> = {
            let mut v = Vec::new();
            for h in 1u64..=3 {
                for r in 0u32..=1 {
                    for vt in [1u8, 2u8] {
                        for hb in [0xAAu8, 0xBBu8] {
                            v.push((
                                h,
                                r,
                                vt,
                                encode_test_canonical_vote(chain_id, h as i64, r as i64, vt as i32, hb),
                            ));
                        }
                    }
                }
            }
            v
        };

        let mut visited = std::collections::BTreeSet::new();
        let mut queue = VecDeque::new();
        let init_wm: Option<KmsWatermark> = None;
        let key_of = |w: &Option<KmsWatermark>| {
            w.as_ref().map(|m| {
                (
                    m.last_height,
                    m.last_round,
                    m.last_vote_type,
                    m.last_sign_bytes_hash_hex.clone(),
                    m.recent_signed.len(),
                )
            })
        };
        visited.insert(key_of(&init_wm));
        queue.push_back((init_wm, std::collections::BTreeMap::<(u64, u32, u8), String>::new()));

        let mut transitions = 0usize;
        let mut equiv_blocked = 0usize;

        while let Some((wm, ghost_signed)) = queue.pop_front() {
            for (h, r, vt, sb) in &payloads {
                let req = KmsSignVoteReq {
                    chain_id: chain_id.to_string(),
                    height: *h,
                    round: *r,
                    vote_type: *vt,
                    sign_bytes_hex: String::new(),
                };
                let sb_hash = hex::encode(blake3::hash(sb).as_bytes());
                match check_and_prepare_watermark(wm.as_ref(), chain_id, &req, sb, 2, |b| {
                    hex::encode(blake3::hash(b).as_bytes())
                }) {
                    Ok(WatermarkDecision::Cached(_)) => {
                        if let Some(prev) = ghost_signed.get(&(*h, *r, *vt)) {
                            assert_eq!(prev, &sb_hash, "cached vote differed from signed payload!");
                        }
                    }
                    Ok(WatermarkDecision::SignNew { new_wm, .. }) => {
                        if let Some(prev) = ghost_signed.get(&(*h, *r, *vt)) {
                            assert_eq!(
                                prev, &sb_hash,
                                "DOUBLE-SIGN at h={h} r={r} vt={vt}!"
                            );
                        }
                        let mut next_ghost = ghost_signed.clone();
                        next_ghost.insert((*h, *r, *vt), sb_hash);
                        // Verify crash-restart JSON roundtrip preserves anti-double-sign watermark.
                        let enc = serde_json::to_vec(&new_wm).expect("enc wm");
                        let dec: KmsWatermark = serde_json::from_slice(&enc).expect("dec wm");
                        let next_wm = Some(dec);
                        transitions += 1;
                        if visited.len() < 4000 && visited.insert(key_of(&next_wm)) {
                            queue.push_back((next_wm, next_ghost));
                        }
                    }
                    Err((StatusCode::CONFLICT, _)) => {
                        equiv_blocked += 1;
                    }
                    Err(e) => panic!("unexpected error on valid payload: {e:?}"),
                }
            }
        }

        assert!(visited.len() > 20);
        eprintln!(
            "fv_exhaustive_bfs_kms_watermark: states={}, transitions={}, equiv_blocked={}",
            visited.len(),
            transitions,
            equiv_blocked
        );
    }

    #[test]
    fn test_kms_rejects_truncating_round_overflow() {
        let chain_id = "penumbra2-round-check";
        // 1 << 32 truncates to 0 as u32; must be rejected!
        let sb_trunc = encode_test_canonical_vote(chain_id, 1, 1i64 << 32, 2, 0xAA);
        let req_zero = KmsSignVoteReq {
            chain_id: chain_id.to_string(),
            height: 1,
            round: 0,
            vote_type: 2,
            sign_bytes_hex: hex::encode(&sb_trunc),
        };
        assert_eq!(
            validate_canonical_vote_payload(chain_id, &req_zero, &sb_trunc)
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );

        let sb_i32_over = encode_test_canonical_vote(chain_id, 1, (i32::MAX as i64) + 1, 2, 0xAA);
        let req_i32_over = KmsSignVoteReq {
            chain_id: chain_id.to_string(),
            height: 1,
            round: (i32::MAX as u32) + 1,
            vote_type: 2,
            sign_bytes_hex: hex::encode(&sb_i32_over),
        };
        assert_eq!(
            validate_canonical_vote_payload(chain_id, &req_i32_over, &sb_i32_over)
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );

        let sb_neg = encode_test_canonical_vote(chain_id, 1, -1, 2, 0xAA);
        assert_eq!(
            validate_canonical_vote_payload(chain_id, &req_zero, &sb_neg)
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn test_kms_tokenless_mode_enforces_loopback_host_header() {
        let mut h = HeaderMap::new();
        assert!(!check_bearer_auth(&h, &None)); // missing Host rejected
        for ok_host in [
            "127.0.0.1",
            "127.0.0.1:8080",
            "localhost",
            "LOCALHOST:9000",
            "[::1]",
            "[::1]:8080",
        ] {
            h.insert("host", ok_host.parse().unwrap());
            assert!(check_bearer_auth(&h, &None), "expected ok for {ok_host}");
        }
        for bad_host in [
            "evil.com",
            "evil.com:8080",
            "127.0.0.1.evil.com",
            "127.0.0.1:99999",
            "127.0.0.1:abc",
            "[::1].evil.com",
            "[::1]:99999",
            "[::2]:8080",
            "127.0.0.2:8080",
        ] {
            h.insert("host", bad_host.parse().unwrap());
            assert!(!check_bearer_auth(&h, &None), "expected reject for {bad_host}");
        }

        // End-to-end HTTP check against tokenless router.
        let dir = tempfile::tempdir().expect("tempdir");
        let wm_path = dir.path().join("tokenless-host.json");
        let (router, _) = build_kms_router(
            "penumbra2-testnet".to_string(),
            Zeroizing::new([0x33u8; 32]),
            wm_path,
            None,
        )
        .expect("router");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let client = reqwest::Client::new();
        let ok_resp = client
            .get(format!("http://{addr}/pubkey"))
            .send()
            .await
            .expect("ok resp");
        assert_eq!(ok_resp.status(), reqwest::StatusCode::OK);

        let rebind_resp = client
            .get(format!("http://{addr}/pubkey"))
            .header("host", "attacker.example:8080")
            .send()
            .await
            .expect("rebind resp");
        assert_eq!(rebind_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

        task.abort();
    }
}
