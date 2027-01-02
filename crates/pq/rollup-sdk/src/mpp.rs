//! Machine Payments Protocol (**MPP / HTTP 402**) adapter for Penumbra v2 (`method="penumbra"`).
//!
//! Enables zero-account, post-quantum, shielded HTTP 402 machine-to-machine payments for
//! Permanent Capital Syndicates and Penumbra Rollups — with **zero L1 consensus changes**:
//!
//! 1. **`intent="charge"`** — one-shot multi-asset shielded payments (`USDC`, `USDT`, `TAZ`, `UM`,
//!    or any asset ID). Clients pay a shielded [`PqNote`] and submit proof in
//!    `Authorization: Payment`; servers verify finalized note commitment inclusion via
//!    `GET <rpc>/pq/notes?since=<output_pos>&limit=1` and enforce replay protection.
//! 2. **`intent="session"`** — metered streaming micro-payments (e.g., LLM tokens, API quotas,
//!    bandwidth) backed by Penumbra's BLAKE3 **PayWord hash chains** (`penumbra_pq_pool::compute`).
//!    Each HTTP request advances the revealed preimage monotonically; servers verify in ~1 µs via
//!    `O(delta)` hashing and settle on-chain once when closing the session.
//!
//! Multi-rail friendly: `parse_www_authenticate` parses comma-separated `Payment` challenges so a
//! server can advertise `method="penumbra"` right alongside `method="stripe"` or `method="tempo"`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use penumbra_consensus_simplex::tempo_light_client::tip20_transfer_with_memo_topic0;
use penumbra_pq_pool::compute::{chain_hash, payword_token};
use penumbra_pq_pool::{asset_id_from_denom, blake3_hash, Hash32, PqAddress, PqNote};
use serde::{Deserialize, Serialize};

pub const MPP_SCHEME: &str = "Payment";
pub const MPP_METHOD_PENUMBRA: &str = "penumbra";
pub const MPP_METHOD_TEMPO: &str = "tempo";
pub const PAYWORD_CHAIN_DOMAIN: &str = "penumbra2-compute-payword-v1";
const CHALLENGE_MAC_DOMAIN: &[u8] = b"penumbra2-mpp-challenge-v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MppError {
    MalformedHeader(&'static str),
    MissingPenumbraChallenge,
    BadBase64(String),
    BadJson(String),
    BadHex(&'static str),
    BadNote(String),
    BadRecipient,
    BadAsset { expected: String, got: String },
    InsufficientAmount { expected: u64, got: u64 },
    InvalidChallengeId,
    ChallengeExpired { expires: u64, now: u64 },
    ChallengeReplayed,
    NoteReplayed,
    WrongIntent { expected: MppIntent, got: MppIntent },
    WrongPayload(&'static str),
    NoteNotFoundOnChain(u64),
    CommitmentMismatch { expected: String, got: String },
    InvalidPaywordChain(&'static str),
    SessionNotMonotonic { last: u64, got: u64 },
    InsufficientDelta { required: u64, got: u64 },
    RealmMismatch { expected: String, got: String },
    UnknownSessionChannel(String),
    SessionExpired { expires: u64, now: u64 },
    ChainIdMismatch { expected: u64, got: u64 },
    Rpc(String),
}

impl fmt::Display for MppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedHeader(s) => write!(f, "malformed MPP header: {s}"),
            Self::MissingPenumbraChallenge => write!(f, "no method=\"penumbra\" Payment challenge found"),
            Self::BadBase64(e) => write!(f, "invalid base64url payload: {e}"),
            Self::BadJson(e) => write!(f, "invalid JSON payload: {e}"),
            Self::BadHex(what) => write!(f, "invalid hex for {what}"),
            Self::BadNote(e) => write!(f, "invalid PqNote encoding: {e}"),
            Self::BadRecipient => write!(f, "note recipient does not match challenge recipient"),
            Self::BadAsset { expected, got } => {
                write!(f, "note asset mismatch: expected {expected}, got {got}")
            }
            Self::InsufficientAmount { expected, got } => {
                write!(f, "insufficient payment amount: expected >= {expected}, got {got}")
            }
            Self::InvalidChallengeId => write!(f, "challenge MAC verification failed"),
            Self::ChallengeExpired { expires, now } => {
                write!(f, "challenge expired at {expires} (now={now})")
            }
            Self::ChallengeReplayed => write!(f, "challenge id already redeemed"),
            Self::NoteReplayed => write!(f, "shielded note already redeemed for an MPP charge"),
            Self::WrongIntent { expected, got } => {
                write!(f, "intent mismatch: expected {expected:?}, got {got:?}")
            }
            Self::WrongPayload(s) => write!(f, "credential payload mismatch: {s}"),
            Self::NoteNotFoundOnChain(pos) => write!(f, "note position {pos} not found on chain"),
            Self::CommitmentMismatch { expected, got } => {
                write!(f, "note commitment mismatch: expected {expected}, got {got}")
            }
            Self::InvalidPaywordChain(s) => write!(f, "invalid PayWord hash chain: {s}"),
            Self::SessionNotMonotonic { last, got } => {
                write!(f, "non-monotonic PayWord voucher: last={last}, got={got}")
            }
            Self::InsufficientDelta { required, got } => {
                write!(f, "PayWord delta too small: required >= {required}, got {got}")
            }
            Self::RealmMismatch { expected, got } => {
                write!(f, "MPP realm mismatch: expected '{expected}', got '{got}'")
            }
            Self::UnknownSessionChannel(id) => {
                write!(f, "unregistered or unfunded PayWord session channel: {id}")
            }
            Self::SessionExpired { expires, now } => {
                write!(f, "PayWord session channel expired at {expires} (now={now})")
            }
            Self::ChainIdMismatch { expected, got } => {
                write!(f, "Tempo RPC chain_id mismatch: expected {expected}, got {got}")
            }
            Self::Rpc(e) => write!(f, "Penumbra RPC error: {e}"),
        }
    }
}

impl std::error::Error for MppError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MppIntent {
    Charge,
    Session,
}

impl MppIntent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Charge => "charge",
            Self::Session => "session",
        }
    }
}

/// Decoded challenge parameters advertised via `WWW-Authenticate: Payment ...`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MppChallenge {
    pub id: String,
    pub realm: String,
    pub method: String,
    pub intent: MppIntent,
    /// Base64url-encoded JSON [`ChargeRequest`] or [`SessionRequest`].
    pub request: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<u64>,
}

/// Request body inside `MppChallenge::request` for `intent="charge"`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChargeRequest {
    /// Base-unit amount (e.g., `10_000_000` for `10.00 USDC`).
    pub amount: u64,
    /// Human-readable asset denom (e.g., `"USDC"`, `"USDT"`, `"TAZ"`, `"UM"`).
    pub currency: String,
    /// Shielded Penumbra v2 recipient address (`penumbra2_...`).
    pub recipient: String,
    /// Hex-encoded 32-byte `AssetId` derived from `currency`.
    pub asset_id_hex: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub memo: String,
    pub network: String,
}

/// Request body inside `MppChallenge::request` for `intent="session"`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRequest {
    /// Base-unit price per metered unit (e.g., per 1k tokens or per request).
    pub unit_price: u64,
    pub currency: String,
    pub recipient: String,
    pub asset_id_hex: String,
    /// Maximum units accepted in a single PayWord channel session.
    pub max_units: u64,
    /// Hash-chain domain separator matching `penumbra_pq_pool::compute`.
    pub chain_domain: String,
    pub network: String,
}

/// Request body inside `MppChallenge::request` for `method="tempo", intent="charge"`.
/// Allows unmodified Tempo MPP agents to pay TIP-20 `pathUSD`/`USDC` on Tempo while a
/// competing Penumbra solver settles shielded funds into the Syndicate's Penumbra treasury.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TempoChargeRequest {
    pub amount: u64,
    pub currency: String,
    pub token_address: String,
    pub recipient_evm: String,
    pub chain_id: u64,
    pub memo_hex: String,
}

/// Intent emitted by a shielded Penumbra user/Syndicate to pay an external `method="tempo"`
/// MPP API privately through a competing solver.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateTempoProxyIntent {
    pub external_challenge: MppChallenge,
    pub penumbra_escrow_note_cm: String,
    pub max_fee_bps: u16,
    pub intent_hash_hex: String,
}

pub fn build_private_tempo_proxy_intent(
    tempo_challenge: MppChallenge,
    penumbra_escrow_note_cm: impl Into<String>,
    max_fee_bps: u16,
) -> Result<PrivateTempoProxyIntent, MppError> {
    if !tempo_challenge.method.eq_ignore_ascii_case(MPP_METHOD_TEMPO) {
        return Err(MppError::WrongPayload("expected method=\"tempo\" challenge"));
    }
    let cm = penumbra_escrow_note_cm.into().trim().to_ascii_lowercase();
    let mut pre = Vec::with_capacity(tempo_challenge.id.len() + cm.len() + 4);
    pre.extend_from_slice(tempo_challenge.id.as_bytes());
    pre.push(0);
    pre.extend_from_slice(cm.as_bytes());
    pre.push(0);
    pre.extend_from_slice(&max_fee_bps.to_le_bytes());
    Ok(PrivateTempoProxyIntent {
        external_challenge: tempo_challenge,
        penumbra_escrow_note_cm: cm,
        max_fee_bps,
        intent_hash_hex: hex::encode(blake3_hash(b"penumbra2-private-tempo-mpp-v1", &pre)),
    })
}

fn parse_u128_hex_quantity(s: &str) -> Result<u128, MppError> {
    let trimmed = s.trim();
    let body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let body = if body.is_empty() { "0" } else { body };
    u128::from_str_radix(body, 16).map_err(|_| MppError::BadHex("uint256 hex data"))
}

/// Default safety margin (seconds) before channel expiry to allow L1 settlement inclusion.
pub const SETTLEMENT_SAFETY_MARGIN_SECS: u64 = 60;
/// Default maximum PayWord chain steps hashed in a single HTTP request (CPU DoS bound).
pub const DEFAULT_MAX_DELTA_PER_VOUCHER: u64 = 10_000;

/// Derive a deterministic `rseed` binding a shielded MPP `charge` note to `(challenge_id, client_nonce)`.
pub fn derive_mpp_charge_rseed(challenge_id: &str, client_nonce: &[u8; 32]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(challenge_id.len() + 36);
    push_lp_field(&mut pre, challenge_id.trim().as_bytes());
    pre.extend_from_slice(client_nonce);
    blake3_hash(b"penumbra2-mpp-charge-rseed-v1", &pre)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum MppCredentialPayload {
    /// Proof of a finalized shielded `PqNote` payment (`method="penumbra", intent="charge"`).
    Charge {
        tx_hash: String,
        output_pos: u64,
        note_postcard_hex: String,
        #[serde(default)]
        client_nonce_hex: Option<String>,
    },
    /// Proof of a Tempo TIP-20 `TransferWithMemo` / ERC-20 `Transfer` (`method="tempo", intent="charge"`).
    TempoCharge {
        tx_hash: String,
        payer_evm: String,
        memo_hex: String,
    },
    /// Monotonic BLAKE3 PayWord hash-chain voucher (`method="penumbra", intent="session"`).
    Voucher {
        channel_id_hex: String,
        root_hex: String,
        max_units: u64,
        units_paid: u64,
        preimage_hex: String,
    },
}

/// Client proof echoed in `Authorization: Payment <base64url>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MppCredential {
    pub challenge: MppChallenge,
    pub payload: MppCredentialPayload,
}

/// Server acknowledgement returned in `Payment-Receipt: <base64url>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MppReceipt {
    pub method: String,
    pub intent: MppIntent,
    pub status: String,
    pub reference: String,
    pub challenge_id: String,
    pub amount: u64,
    pub currency: String,
    pub timestamp_unix: u64,
}

fn default_max_delta() -> u64 {
    DEFAULT_MAX_DELTA_PER_VOUCHER
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct MppSessionState {
    root: Hash32,
    max_units: u64,
    expiry_unix: u64,
    last_units_paid: u64,
    last_preimage: Hash32,
    #[serde(default)]
    currency: Option<String>,
    #[serde(default)]
    asset_id_hex: Option<String>,
    #[serde(default)]
    unit_price: Option<u64>,
    #[serde(default)]
    recipient: Option<String>,
    #[serde(default)]
    sku_id: Option<String>,
    #[serde(default)]
    expiry_height: Option<u64>,
    #[serde(default = "default_max_delta")]
    max_delta_per_voucher: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct MppReplaySnapshot {
    spent_challenge_ids: BTreeMap<String, u64>,
    spent_note_commitments: BTreeSet<(u64, String)>,
    spent_tempo_txs: BTreeSet<(u64, String)>,
    #[serde(default)]
    channels: BTreeMap<String, MppSessionState>,
}

fn canonicalize_evm_tx_hash(raw: &str) -> Result<String, MppError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let hex_part = trimmed.strip_prefix("0x").unwrap_or(&trimmed);
    if hex_part.len() != 64 || hex::decode(hex_part).is_err() {
        return Err(MppError::BadHex("tx_hash"));
    }
    Ok(format!("0x{hex_part}"))
}

fn b64url_encode_json<T: Serialize>(v: &T) -> Result<String, MppError> {
    let raw = serde_json::to_vec(v).map_err(|e| MppError::BadJson(e.to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(raw))
}

fn b64url_decode_json<T: serde::de::DeserializeOwned>(s: &str) -> Result<T, MppError> {
    let raw = URL_SAFE_NO_PAD
        .decode(s.trim())
        .map_err(|e| MppError::BadBase64(e.to_string()))?;
    serde_json::from_slice(&raw).map_err(|e| MppError::BadJson(e.to_string()))
}

fn decode_hex32(s: &str, what: &'static str) -> Result<Hash32, MppError> {
    let b = hex::decode(s.trim()).map_err(|_| MppError::BadHex(what))?;
    if b.len() != 32 {
        return Err(MppError::BadHex(what));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&b);
    Ok(out)
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn push_lp_field(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn compute_challenge_id(
    secret: &[u8; 32],
    realm: &str,
    method: &str,
    intent: MppIntent,
    request: &str,
    expires: Option<u64>,
) -> String {
    let mut buf = Vec::with_capacity(64 + realm.len() + method.len() + request.len());
    push_lp_field(&mut buf, secret);
    push_lp_field(&mut buf, realm.as_bytes());
    push_lp_field(&mut buf, method.as_bytes());
    push_lp_field(&mut buf, intent.as_str().as_bytes());
    push_lp_field(&mut buf, request.as_bytes());
    if let Some(exp) = expires {
        buf.push(1);
        buf.extend_from_slice(&exp.to_le_bytes());
    } else {
        buf.push(0);
    }
    hex::encode(blake3_hash(CHALLENGE_MAC_DOMAIN, &buf))
}

fn escape_auth_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' => {}
            c => out.push(c),
        }
    }
    out
}

/// Format a single `WWW-Authenticate` header value for an MPP challenge.
pub fn format_www_authenticate(ch: &MppChallenge) -> String {
    let mut s = format!(
        "{MPP_SCHEME} id=\"{}\", realm=\"{}\", method=\"{}\", intent=\"{}\", request=\"{}\"",
        escape_auth_value(&ch.id),
        escape_auth_value(&ch.realm),
        escape_auth_value(&ch.method),
        escape_auth_value(ch.intent.as_str()),
        escape_auth_value(&ch.request)
    );
    if let Some(exp) = ch.expires {
        s.push_str(&format!(", expires=\"{exp}\""));
    }
    s
}

/// Parse one or more comma-separated `Payment ...` challenges from a `WWW-Authenticate` header.
/// Supports multi-rail responses such as `Payment method="stripe", ..., Payment method="penumbra", ...`.
pub fn parse_www_authenticate(header: &str) -> Result<Vec<MppChallenge>, MppError> {
    let mut challenges = Vec::new();
    let trimmed = header.trim();
    if trimmed.is_empty() {
        return Err(MppError::MalformedHeader("empty WWW-Authenticate header"));
    }

    // Split on occurrences of `Payment ` (case-insensitive) at start or after `, `.
    let mut starts = Vec::new();
    let bytes = trimmed.as_bytes();
    let prefix = b"payment ";
    let mut i = 0;
    let mut in_quotes = false;
    let mut escaped = false;
    while i < bytes.len() {
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if in_quotes && bytes[i] == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_quotes = !in_quotes;
        }
        if !in_quotes && i + prefix.len() <= bytes.len() {
            let mut j = i;
            while j > 0 && bytes[j - 1].is_ascii_whitespace() {
                j -= 1;
            }
            let at_boundary = i == 0 || (j > 0 && bytes[j - 1] == b',');
            if at_boundary && bytes[i..i + prefix.len()].eq_ignore_ascii_case(prefix) {
                starts.push(i + prefix.len());
            }
        }
        i += 1;
    }
    if starts.is_empty() {
        return Err(MppError::MalformedHeader("missing Payment scheme prefix"));
    }

    for (idx, &start) in starts.iter().enumerate() {
        let mut end = if idx + 1 < starts.len() {
            // Walk back past `Payment ` and trailing comma before next challenge.
            let next_scheme_start = starts[idx + 1] - prefix.len();
            trimmed[..next_scheme_start].trim_end().trim_end_matches(',').len()
        } else {
            trimmed.len()
        };
        if end < start {
            end = start;
        }
        let body = trimmed[start..end].trim();
        let mut kv = BTreeMap::new();
        for pair in split_auth_params(body) {
            let Some((k, v)) = pair.split_once('=') else {
                return Err(MppError::MalformedHeader("parameter missing '='"));
            };
            let key = k.trim().to_ascii_lowercase();
            let val = unquote_auth_value(v.trim())?;
            if kv.insert(key, val).is_some() {
                return Err(MppError::MalformedHeader("duplicate parameter key"));
            }
        }
        let id = kv.remove("id").ok_or(MppError::MalformedHeader("missing id"))?;
        let realm = kv
            .remove("realm")
            .ok_or(MppError::MalformedHeader("missing realm"))?;
        let method = kv
            .remove("method")
            .ok_or(MppError::MalformedHeader("missing method"))?;
        let intent_str = kv
            .remove("intent")
            .ok_or(MppError::MalformedHeader("missing intent"))?;
        let intent = match intent_str.as_str() {
            "charge" => MppIntent::Charge,
            "session" => MppIntent::Session,
            _ => return Err(MppError::MalformedHeader("unknown intent")),
        };
        let request = kv
            .remove("request")
            .ok_or(MppError::MalformedHeader("missing request"))?;
        let expires = match kv.remove("expires") {
            Some(s) => Some(
                s.parse::<u64>()
                    .map_err(|_| MppError::MalformedHeader("invalid expires integer"))?,
            ),
            None => None,
        };
        challenges.push(MppChallenge {
            id,
            realm,
            method,
            intent,
            request,
            expires,
        });
    }
    Ok(challenges)
}

fn split_auth_params(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0;
    for (i, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                let s = input[start..i].trim();
                if !s.is_empty() {
                    parts.push(s);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = input[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn unquote_auth_value(raw: &str) -> Result<String, MppError> {
    if !raw.starts_with('"') {
        return Ok(raw.to_string());
    }
    if raw.len() < 2 || !raw.ends_with('"') {
        return Err(MppError::MalformedHeader("unterminated quoted value"));
    }
    let inner = &raw[1..raw.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Err(MppError::MalformedHeader("unescaped quote in value"));
        } else {
            out.push(ch);
        }
    }
    if escaped {
        return Err(MppError::MalformedHeader("dangling escape in quoted value"));
    }
    Ok(out)
}

/// Extract the first `method="penumbra"` challenge from a (possibly multi-rail) `WWW-Authenticate` header.
pub fn parse_penumbra_challenge(header: &str) -> Result<MppChallenge, MppError> {
    parse_www_authenticate(header)?
        .into_iter()
        .find(|c| c.method.eq_ignore_ascii_case(MPP_METHOD_PENUMBRA))
        .ok_or(MppError::MissingPenumbraChallenge)
}

pub fn format_authorization(cred: &MppCredential) -> Result<String, MppError> {
    let encoded = b64url_encode_json(cred)?;
    Ok(format!("{MPP_SCHEME} {encoded}"))
}

pub fn parse_authorization(header: &str) -> Result<MppCredential, MppError> {
    let trimmed = header.trim();
    let Some((scheme, rest)) = trimmed.split_once(' ') else {
        return Err(MppError::MalformedHeader("expected 'Payment <base64url>'"));
    };
    if !scheme.eq_ignore_ascii_case(MPP_SCHEME) {
        return Err(MppError::MalformedHeader("scheme must be Payment"));
    }
    b64url_decode_json(rest)
}

pub fn format_payment_receipt(receipt: &MppReceipt) -> Result<String, MppError> {
    b64url_encode_json(receipt)
}

pub fn parse_payment_receipt(header: &str) -> Result<MppReceipt, MppError> {
    b64url_decode_json(header)
}

/// Build an `MppCredential` for a finalized shielded `PqNote` (`intent="charge"`).
pub fn build_charge_credential(
    challenge: MppChallenge,
    tx_hash: String,
    output_pos: u64,
    note: &PqNote,
) -> Result<MppCredential, MppError> {
    build_charge_credential_with_nonce(challenge, tx_hash, output_pos, note, None)
}

/// Build an `MppCredential` binding the payment note's `rseed` to `(challenge.id, client_nonce)`.
pub fn build_charge_credential_with_nonce(
    challenge: MppChallenge,
    tx_hash: String,
    output_pos: u64,
    note: &PqNote,
    client_nonce: Option<[u8; 32]>,
) -> Result<MppCredential, MppError> {
    let raw = postcard::to_allocvec(note).map_err(|e| MppError::BadNote(format!("{e:?}")))?;
    Ok(MppCredential {
        challenge,
        payload: MppCredentialPayload::Charge {
            tx_hash,
            output_pos,
            note_postcard_hex: hex::encode(raw),
            client_nonce_hex: client_nonce.map(hex::encode),
        },
    })
}

/// Stateful client helper that emits monotonically advancing BLAKE3 PayWord vouchers
/// for `method="penumbra", intent="session"`.
pub struct MppPaywordClient {
    channel_id: Hash32,
    seed: Hash32,
    max_units: u64,
    units_paid: u64,
    root: Hash32,
}

impl MppPaywordClient {
    pub fn new(channel_id: Hash32, seed: Hash32, max_units: u64) -> Self {
        let root = chain_hash(&seed, max_units);
        Self {
            channel_id,
            seed,
            max_units,
            units_paid: 0,
            root,
        }
    }

    pub fn root_hex(&self) -> String {
        hex::encode(self.root)
    }

    pub fn units_paid(&self) -> u64 {
        self.units_paid
    }

    pub fn next_voucher_header(
        &mut self,
        challenge: MppChallenge,
        delta_units: u64,
    ) -> Result<String, MppError> {
        let next_units = self
            .units_paid
            .checked_add(delta_units)
            .ok_or(MppError::InvalidPaywordChain("unit counter overflow"))?;
        if next_units > self.max_units {
            return Err(MppError::InvalidPaywordChain("voucher exceeds channel max_units"));
        }
        let preimage = payword_token(&self.seed, self.max_units, next_units);
        self.units_paid = next_units;
        let cred = MppCredential {
            challenge,
            payload: MppCredentialPayload::Voucher {
                channel_id_hex: hex::encode(self.channel_id),
                root_hex: hex::encode(self.root),
                max_units: self.max_units,
                units_paid: next_units,
                preimage_hex: hex::encode(preimage),
            },
        };
        format_authorization(&cred)
    }
}

/// Drop-in MPP server verifier for any Permanent Capital Syndicate or Penumbra Rollup HTTP API.
pub struct MppServer {
    pub realm: String,
    pub network: String,
    pub rpc_url: String,
    secret_key: [u8; 32],
    http: reqwest::Client,
    spent_challenge_ids: BTreeMap<String, u64>,
    spent_note_commitments: BTreeSet<(u64, String)>,
    spent_tempo_txs: BTreeSet<(u64, String)>,
    replay_path: Option<PathBuf>,
    channels: BTreeMap<String, MppSessionState>,
}

const MPP_MAX_HTTP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

async fn read_bounded_json(mut resp: reqwest::Response) -> Result<serde_json::Value, MppError> {
    if let Some(len) = resp.content_length() {
        if len as usize > MPP_MAX_HTTP_RESPONSE_BYTES {
            return Err(MppError::Rpc("HTTP response exceeded 2 MiB limit".into()));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| MppError::Rpc(e.to_string()))?
    {
        if buf.len().saturating_add(chunk.len()) > MPP_MAX_HTTP_RESPONSE_BYTES {
            return Err(MppError::Rpc("HTTP response exceeded 2 MiB limit".into()));
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).map_err(|e| MppError::Rpc(format!("invalid JSON response: {e}")))
}

impl MppServer {
    pub fn new(realm: impl Into<String>, secret_key: [u8; 32], rpc_url: impl Into<String>) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            realm: realm.into(),
            network: "penumbra-2".to_string(),
            rpc_url: rpc_url.into().trim_end_matches('/').to_string(),
            secret_key,
            http,
            spent_challenge_ids: BTreeMap::new(),
            spent_note_commitments: BTreeSet::new(),
            spent_tempo_txs: BTreeSet::new(),
            replay_path: None,
            channels: BTreeMap::new(),
        }
    }

    /// Fallibly attach a persistent replay-protection snapshot file; fails closed if the file
    /// exists and cannot be read or decoded so spent vouchers can never become replayable.
    pub fn try_with_replay_path(mut self, path: impl Into<PathBuf>) -> Result<Self, MppError> {
        let p = path.into();
        if p.exists() {
            let raw = std::fs::read_to_string(&p)
                .map_err(|e| MppError::Rpc(format!("read replay state {}: {e}", p.display())))?;
            let snap: MppReplaySnapshot = serde_json::from_str(&raw)
                .map_err(|e| MppError::Rpc(format!("corrupt replay state {}: {e}", p.display())))?;
            self.spent_challenge_ids = snap.spent_challenge_ids;
            self.spent_note_commitments = snap.spent_note_commitments;
            self.spent_tempo_txs = snap.spent_tempo_txs;
            self.channels = snap.channels;
        }
        self.replay_path = Some(p);
        Ok(self)
    }

    /// Attach a persistent replay-protection snapshot file (fails closed on corrupt files).
    pub fn with_replay_path(self, path: impl Into<PathBuf>) -> Self {
        self.try_with_replay_path(path)
            .expect("failed to load MPP replay protection state")
    }

    /// Evict expired challenge IDs and expired session channels so replay storage stays bounded.
    pub fn prune_expired_challenges(&mut self, now_unix: u64) {
        self.spent_challenge_ids.retain(|_, exp| *exp == u64::MAX || *exp >= now_unix);
        self.channels.retain(|_, st| st.expiry_unix >= now_unix);
    }

    fn persist_replay_state(&self) -> Result<(), MppError> {
        use std::io::Write;
        static SAVE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let Some(ref path) = self.replay_path else {
            return Ok(());
        };
        let parent_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        if !parent_dir.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent_dir);
        }
        let snap = MppReplaySnapshot {
            spent_challenge_ids: self.spent_challenge_ids.clone(),
            spent_note_commitments: self.spent_note_commitments.clone(),
            spent_tempo_txs: self.spent_tempo_txs.clone(),
            channels: self.channels.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&snap)
            .map_err(|e| MppError::Rpc(format!("serialize replay state: {e}")))?;
        let seq = SAVE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = path.with_extension(format!("json.{}.{}.tmp", std::process::id(), seq));
        let write_res = (|| -> std::io::Result<()> {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp, path)?;
            if let Ok(dir) = std::fs::File::open(parent_dir) {
                let _ = dir.sync_all();
            }
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp);
            return Err(MppError::Rpc(format!("persist replay state: {e}")));
        }
        Ok(())
    }

    /// Register a funded, L1-verified PayWord channel before accepting session vouchers.
    pub fn register_verified_channel(
        &mut self,
        channel_id_hex: &str,
        root_hex: &str,
        max_units: u64,
        expiry_unix: u64,
    ) -> Result<(), MppError> {
        self.register_verified_channel_bound(
            channel_id_hex,
            root_hex,
            max_units,
            expiry_unix,
            None,
            None,
            None,
            DEFAULT_MAX_DELTA_PER_VOUCHER,
        )
    }

    /// Register a PayWord channel strictly bound to `(currency, unit_price, recipient)` and a per-voucher delta cap.
    #[allow(clippy::too_many_arguments)]
    pub fn register_verified_channel_bound(
        &mut self,
        channel_id_hex: &str,
        root_hex: &str,
        max_units: u64,
        expiry_unix: u64,
        currency: Option<&str>,
        unit_price: Option<u64>,
        recipient: Option<&str>,
        max_delta_per_voucher: u64,
    ) -> Result<(), MppError> {
        let cid = channel_id_hex.trim().to_ascii_lowercase();
        let _ = decode_hex32(&cid, "channel_id_hex")?;
        let root = decode_hex32(root_hex, "root_hex")?;
        if max_units == 0 {
            return Err(MppError::InvalidPaywordChain("max_units must be > 0"));
        }
        let asset_id_hex = currency.map(|c| hex::encode(asset_id_from_denom(c.trim())));
        if let Some(existing) = self.channels.get(&cid) {
            if existing.root == root
                && existing.max_units == max_units
                && existing.expiry_unix == expiry_unix
                && existing.currency.as_deref() == currency.map(str::trim)
                && existing.unit_price == unit_price
                && existing.recipient.as_deref() == recipient.map(str::trim)
            {
                // Idempotent retry: preserve `last_units_paid` and `last_preimage`.
                return Ok(());
            }
            return Err(MppError::InvalidPaywordChain(
                "channel_id already registered with different parameters",
            ));
        }
        self.channels.insert(
            cid.clone(),
            MppSessionState {
                root,
                max_units,
                expiry_unix,
                last_units_paid: 0,
                last_preimage: root,
                currency: currency.map(|c| c.trim().to_string()),
                asset_id_hex,
                unit_price,
                recipient: recipient.map(|r| r.trim().to_string()),
                sku_id: None,
                expiry_height: None,
                max_delta_per_voucher: max_delta_per_voucher.max(1),
            },
        );
        if let Err(e) = self.persist_replay_state() {
            self.channels.remove(&cid);
            return Err(e);
        }
        Ok(())
    }

    /// Extract the deepest verified `(last_units_paid, last_preimage)` for L1 channel settlement.
    pub fn take_settlement_voucher(&self, channel_id_hex: &str) -> Option<(u64, Hash32)> {
        let cid = channel_id_hex.trim().to_ascii_lowercase();
        let st = self.channels.get(&cid)?;
        if st.last_units_paid == 0 {
            return None;
        }
        Some((st.last_units_paid, st.last_preimage))
    }

    /// Verify and register an open L1 `ComputeChannel` directly from `pd`'s `GET /compute/market`.
    pub async fn register_channel_from_rpc(
        &mut self,
        channel_id_hex: &str,
        expected_recipient: &str,
        expiry_unix: u64,
    ) -> Result<(), MppError> {
        let cid = channel_id_hex.trim().to_ascii_lowercase();
        let _ = decode_hex32(&cid, "channel_id_hex")?;
        let url = format!("{}/compute/market", self.rpc_url);
        let resp_raw = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| MppError::Rpc(e.to_string()))?
            .error_for_status()
            .map_err(|e| MppError::Rpc(e.to_string()))?;
        let resp = read_bounded_json(resp_raw).await?;
        let ch = resp["channels"]
            .as_array()
            .and_then(|arr| {
                arr.iter().find(|c| {
                    c["channel_id"]
                        .as_str()
                        .map(|s| s.eq_ignore_ascii_case(&cid))
                        .unwrap_or(false)
                })
            })
            .ok_or_else(|| MppError::UnknownSessionChannel(cid.clone()))?;
        if !ch["settled_units"].is_null() {
            return Err(MppError::InvalidPaywordChain("channel already settled on L1"));
        }
        let l1_height = resp["height"]
            .as_u64()
            .ok_or_else(|| MppError::Rpc("missing height in /compute/market response".into()))?;
        let expiry_height = ch["expiry_height"]
            .as_u64()
            .ok_or_else(|| MppError::Rpc("missing expiry_height on L1 channel".into()))?;
        if expiry_height <= l1_height {
            return Err(MppError::InvalidPaywordChain("channel expired on L1"));
        }
        let root_hex = ch["hash_root"]
            .as_str()
            .ok_or_else(|| MppError::Rpc("missing hash_root on L1 channel".into()))?;
        let credits = ch["credits"]
            .as_u64()
            .ok_or_else(|| MppError::Rpc("missing credits on L1 channel".into()))?;
        let sku_obj = resp["skus"].as_array().and_then(|arr| {
            if let Some(sid_str) = ch["sku_id"].as_str() {
                arr.iter().find(|s| {
                    s["sku_id"]
                        .as_str()
                        .is_some_and(|v| v.eq_ignore_ascii_case(sid_str))
                })
            } else if let Some(sid) = ch["sku_id"].as_u64() {
                arr.iter().find(|s| s["sku_id"].as_u64() == Some(sid))
            } else {
                None
            }
        });
        let price_um = ch["price_um"]
            .as_u64()
            .or_else(|| sku_obj.and_then(|s| s["price_um"].as_u64()))
            .filter(|&p| p > 0)
            .ok_or_else(|| MppError::Rpc("missing or zero price_um on L1 channel".into()))?;
        let ch_provider = ch["provider_id"]
            .as_str()
            .or_else(|| sku_obj.and_then(|s| s["provider_id"].as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| MppError::Rpc("missing provider_id on L1 channel".into()))?;
        if !ch_provider.eq_ignore_ascii_case(expected_recipient.trim()) {
            return Err(MppError::BadRecipient);
        }
        let prov_obj = resp["providers"]
            .as_array()
            .and_then(|arr| {
                arr.iter().find(|p| {
                    p["provider_id"]
                        .as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case(ch_provider))
                })
            })
            .ok_or_else(|| MppError::Rpc("channel provider not found in /compute/market".into()))?;
        if prov_obj["exited"].as_bool() != Some(false)
            || prov_obj["slashed"].as_bool() != Some(false)
        {
            return Err(MppError::InvalidPaywordChain("provider is exited or slashed on L1"));
        }
        self.register_verified_channel_bound(
            &cid,
            root_hex,
            credits,
            expiry_unix,
            Some("UM"),
            Some(price_um),
            Some(expected_recipient),
            DEFAULT_MAX_DELTA_PER_VOUCHER,
        )
    }

    pub fn issue_charge_challenge(
        &self,
        amount_micro: u64,
        currency: &str,
        recipient_pq_addr: &str,
        memo: &str,
        ttl_secs: u64,
        now_unix: u64,
    ) -> Result<MppChallenge, MppError> {
        let req = ChargeRequest {
            amount: amount_micro,
            currency: currency.trim().to_string(),
            recipient: recipient_pq_addr.trim().to_string(),
            asset_id_hex: hex::encode(asset_id_from_denom(currency.trim())),
            memo: memo.to_string(),
            network: self.network.clone(),
        };
        let request = b64url_encode_json(&req)?;
        let expires = Some(now_unix.saturating_add(ttl_secs));
        let id = compute_challenge_id(
            &self.secret_key,
            &self.realm,
            MPP_METHOD_PENUMBRA,
            MppIntent::Charge,
            &request,
            expires,
        );
        Ok(MppChallenge {
            id,
            realm: self.realm.clone(),
            method: MPP_METHOD_PENUMBRA.to_string(),
            intent: MppIntent::Charge,
            request,
            expires,
        })
    }

    pub fn issue_session_challenge(
        &self,
        unit_price_micro: u64,
        currency: &str,
        recipient_pq_addr: &str,
        max_units: u64,
        ttl_secs: u64,
        now_unix: u64,
    ) -> Result<MppChallenge, MppError> {
        let req = SessionRequest {
            unit_price: unit_price_micro,
            currency: currency.trim().to_string(),
            recipient: recipient_pq_addr.trim().to_string(),
            asset_id_hex: hex::encode(asset_id_from_denom(currency.trim())),
            max_units,
            chain_domain: PAYWORD_CHAIN_DOMAIN.to_string(),
            network: self.network.clone(),
        };
        let request = b64url_encode_json(&req)?;
        let expires = Some(now_unix.saturating_add(ttl_secs));
        let id = compute_challenge_id(
            &self.secret_key,
            &self.realm,
            MPP_METHOD_PENUMBRA,
            MppIntent::Session,
            &request,
            expires,
        );
        Ok(MppChallenge {
            id,
            realm: self.realm.clone(),
            method: MPP_METHOD_PENUMBRA.to_string(),
            intent: MppIntent::Session,
            request,
            expires,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_tempo_charge_challenge(
        &self,
        amount_micro: u64,
        currency: &str,
        token_address: &str,
        recipient_evm: &str,
        chain_id: u64,
        memo_hex: &str,
        ttl_secs: u64,
        now_unix: u64,
    ) -> Result<MppChallenge, MppError> {
        let req = TempoChargeRequest {
            amount: amount_micro,
            currency: currency.trim().to_string(),
            token_address: token_address.trim().to_ascii_lowercase(),
            recipient_evm: recipient_evm.trim().to_ascii_lowercase(),
            chain_id,
            memo_hex: memo_hex.trim().to_ascii_lowercase(),
        };
        let request = b64url_encode_json(&req)?;
        let expires = Some(now_unix.saturating_add(ttl_secs));
        let id = compute_challenge_id(
            &self.secret_key,
            &self.realm,
            MPP_METHOD_TEMPO,
            MppIntent::Charge,
            &request,
            expires,
        );
        Ok(MppChallenge {
            id,
            realm: self.realm.clone(),
            method: MPP_METHOD_TEMPO.to_string(),
            intent: MppIntent::Charge,
            request,
            expires,
        })
    }

    /// Format a combined multi-rail `WWW-Authenticate` header offering both
    /// `method="penumbra"` (shielded PQ note) and `method="tempo"` (TIP-20 solver rail).
    #[allow(clippy::too_many_arguments)]
    pub fn issue_multi_rail_charge_header(
        &self,
        amount_micro: u64,
        currency: &str,
        recipient_pq_addr: &str,
        memo: &str,
        tempo_token_address: &str,
        tempo_recipient_evm: &str,
        tempo_chain_id: u64,
        tempo_memo_hex: &str,
        ttl_secs: u64,
        now_unix: u64,
    ) -> Result<String, MppError> {
        let pen = self.issue_charge_challenge(
            amount_micro,
            currency,
            recipient_pq_addr,
            memo,
            ttl_secs,
            now_unix,
        )?;
        let tmp = self.issue_tempo_charge_challenge(
            amount_micro,
            currency,
            tempo_token_address,
            tempo_recipient_evm,
            tempo_chain_id,
            tempo_memo_hex,
            ttl_secs,
            now_unix,
        )?;
        Ok(format!(
            "{}, {}",
            format_www_authenticate(&pen),
            format_www_authenticate(&tmp)
        ))
    }

    fn verify_challenge_mac(
        &self,
        ch: &MppChallenge,
        expected_method: &str,
        expected_intent: MppIntent,
        now_unix: u64,
    ) -> Result<(), MppError> {
        if !ch.method.eq_ignore_ascii_case(expected_method) {
            return Err(MppError::MissingPenumbraChallenge);
        }
        if ch.realm != self.realm {
            return Err(MppError::RealmMismatch {
                expected: self.realm.clone(),
                got: ch.realm.clone(),
            });
        }
        if ch.intent != expected_intent {
            return Err(MppError::WrongIntent {
                expected: expected_intent,
                got: ch.intent,
            });
        }
        if let Some(exp) = ch.expires {
            if now_unix > exp {
                return Err(MppError::ChallengeExpired {
                    expires: exp,
                    now: now_unix,
                });
            }
        }
        let expected_id = compute_challenge_id(
            &self.secret_key,
            &ch.realm,
            &ch.method,
            ch.intent,
            &ch.request,
            ch.expires,
        );
        if !ct_eq_str(&ch.id, &expected_id) {
            return Err(MppError::InvalidChallengeId);
        }
        Ok(())
    }

    /// Verify a `charge` credential against an already-fetched on-chain note commitment hex.
    pub fn verify_charge_note_locally(
        &mut self,
        cred: &MppCredential,
        onchain_commitment_hex: &str,
        now_unix: u64,
    ) -> Result<MppReceipt, MppError> {
        self.prune_expired_challenges(now_unix);
        self.verify_challenge_mac(&cred.challenge, MPP_METHOD_PENUMBRA, MppIntent::Charge, now_unix)?;
        if self.spent_challenge_ids.contains_key(&cred.challenge.id) {
            return Err(MppError::ChallengeReplayed);
        }
        let req: ChargeRequest = b64url_decode_json(&cred.challenge.request)?;
        if req.network != self.network {
            return Err(MppError::WrongPayload("challenge network mismatch"));
        }
        let (tx_hash, output_pos, note_hex, client_nonce_hex) = match &cred.payload {
            MppCredentialPayload::Charge {
                tx_hash,
                output_pos,
                note_postcard_hex,
                client_nonce_hex,
            } => (
                tx_hash.clone(),
                *output_pos,
                note_postcard_hex.as_str(),
                client_nonce_hex.as_deref(),
            ),
            _ => return Err(MppError::WrongPayload("expected charge payload")),
        };
        let note_raw = hex::decode(note_hex.trim()).map_err(|_| MppError::BadHex("note_postcard_hex"))?;
        let note: PqNote = penumbra_pq_pool::postcard_from_bytes_exact(&note_raw)
            .map_err(|e| MppError::BadNote(format!("{e:?}")))?;
        let cm_hex = hex::encode(note.commitment());
        let expected_cm = onchain_commitment_hex.trim().to_ascii_lowercase();
        if cm_hex != expected_cm {
            return Err(MppError::CommitmentMismatch {
                expected: expected_cm,
                got: cm_hex,
            });
        }
        let replay_key = (output_pos, cm_hex.clone());
        if self.spent_note_commitments.contains(&replay_key) {
            return Err(MppError::NoteReplayed);
        }
        let nonce_hex = client_nonce_hex
            .ok_or(MppError::WrongPayload("missing client_nonce_hex binding challenge_id"))?;
        let nonce = decode_hex32(nonce_hex, "client_nonce_hex")?;
        let expected_rseed = derive_mpp_charge_rseed(&cred.challenge.id, &nonce);
        if note.rseed != expected_rseed {
            return Err(MppError::WrongPayload("note rseed does not bind challenge_id and client_nonce"));
        }
        let expected_recipient = PqAddress::from_penumbra2_string(&req.recipient)
            .ok_or(MppError::BadRecipient)?;
        if note.address != expected_recipient {
            return Err(MppError::BadRecipient);
        }
        let got_asset_hex = hex::encode(note.asset_id);
        if !got_asset_hex.eq_ignore_ascii_case(&req.asset_id_hex) {
            return Err(MppError::BadAsset {
                expected: req.asset_id_hex,
                got: got_asset_hex,
            });
        }
        if note.amount < req.amount {
            return Err(MppError::InsufficientAmount {
                expected: req.amount,
                got: note.amount,
            });
        }
        self.spent_challenge_ids
            .insert(cred.challenge.id.clone(), cred.challenge.expires.unwrap_or(u64::MAX));
        self.spent_note_commitments.insert(replay_key.clone());
        if let Err(e) = self.persist_replay_state() {
            self.spent_challenge_ids.remove(&cred.challenge.id);
            self.spent_note_commitments.remove(&replay_key);
            return Err(e);
        }

        Ok(MppReceipt {
            method: MPP_METHOD_PENUMBRA.to_string(),
            intent: MppIntent::Charge,
            status: "success".to_string(),
            reference: tx_hash,
            challenge_id: cred.challenge.id.clone(),
            amount: note.amount,
            currency: req.currency,
            timestamp_unix: now_unix,
        })
    }

    /// Parse `Authorization: Payment`, verify finalized note inclusion against `pd`'s
    /// `GET /pq/notes?since=<output_pos>&limit=1`, and return a signed receipt.
    pub async fn verify_charge_header(
        &mut self,
        auth_header: &str,
        now_unix: u64,
    ) -> Result<MppReceipt, MppError> {
        let cred = parse_authorization(auth_header)?;
        // Verify MAC and replay state BEFORE making any outbound HTTP/RPC request.
        self.prune_expired_challenges(now_unix);
        self.verify_challenge_mac(&cred.challenge, MPP_METHOD_PENUMBRA, MppIntent::Charge, now_unix)?;
        if self.spent_challenge_ids.contains_key(&cred.challenge.id) {
            return Err(MppError::ChallengeReplayed);
        }
        let output_pos = match &cred.payload {
            MppCredentialPayload::Charge { output_pos, .. } => *output_pos,
            _ => return Err(MppError::WrongPayload("expected charge payload")),
        };
        let url = format!("{}/pq/notes?since={output_pos}&limit=1", self.rpc_url);
        let resp_raw = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| MppError::Rpc(e.to_string()))?
            .error_for_status()
            .map_err(|e| MppError::Rpc(e.to_string()))?;
        let resp = read_bounded_json(resp_raw).await?;
        let note_entry = resp["notes"]
            .as_array()
            .and_then(|arr| arr.iter().find(|n| n["position"].as_u64() == Some(output_pos)))
            .ok_or(MppError::NoteNotFoundOnChain(output_pos))?;
        let cm_hex = note_entry["commitment_hex"]
            .as_str()
            .ok_or_else(|| MppError::Rpc("missing commitment_hex on /pq/notes entry".to_string()))?;
        self.verify_charge_note_locally(&cred, cm_hex, now_unix)
    }

    /// Verify a `method="tempo", intent="charge"` payment credential against an
    /// `eth_getTransactionReceipt` JSON response. Strictly requires TIP-20 `TransferWithMemo`
    /// with exact 12 zero padding bytes on `topic2` and matching `memo_hex` (NO memo-less
    /// ERC-20 `Transfer` fallback) plus replay protection on `(chain_id, tx_hash)`.
    pub fn verify_tempo_receipt_json(
        &mut self,
        cred: &MppCredential,
        receipt_json: &serde_json::Value,
        now_unix: u64,
    ) -> Result<MppReceipt, MppError> {
        self.prune_expired_challenges(now_unix);
        self.verify_challenge_mac(&cred.challenge, MPP_METHOD_TEMPO, MppIntent::Charge, now_unix)?;
        if self.spent_challenge_ids.contains_key(&cred.challenge.id) {
            return Err(MppError::ChallengeReplayed);
        }
        let req: TempoChargeRequest = b64url_decode_json(&cred.challenge.request)?;
        let (tx_hash_raw, cred_memo_hex) = match &cred.payload {
            MppCredentialPayload::TempoCharge {
                tx_hash, memo_hex, ..
            } => (tx_hash.as_str(), memo_hex.trim().to_ascii_lowercase()),
            _ => return Err(MppError::WrongPayload("expected tempo_charge payload")),
        };
        let tx_hash = canonicalize_evm_tx_hash(tx_hash_raw)?;
        if receipt_json["status"].as_str() != Some("0x1") {
            return Err(MppError::Rpc("Tempo transaction failed or pending (status != 0x1)".into()));
        }
        if let Some(rcpt_tx) = receipt_json["transactionHash"].as_str() {
            if !canonicalize_evm_tx_hash(rcpt_tx)
                .map(|h| h == tx_hash)
                .unwrap_or(false)
            {
                return Err(MppError::Rpc("receipt transactionHash does not match credential tx_hash".into()));
            }
        }
        let replay_key = (req.chain_id, tx_hash.clone());
        if self.spent_tempo_txs.contains(&replay_key) {
            return Err(MppError::NoteReplayed);
        }
        let logs = receipt_json["logs"]
            .as_array()
            .ok_or_else(|| MppError::Rpc("missing logs array in Tempo receipt".into()))?;
        let want_memo_topic = format!("0x{}", hex::encode(tip20_transfer_with_memo_topic0()));
        let want_to_40 = req.recipient_evm.trim_start_matches("0x").to_ascii_lowercase();
        if want_to_40.len() != 40 || hex::decode(&want_to_40).is_err() {
            return Err(MppError::BadRecipient);
        }
        let want_t2_exact = format!("0x000000000000000000000000{want_to_40}");
        let want_memo = req.memo_hex.trim_start_matches("0x").to_ascii_lowercase();
        if want_memo.len() != 64 || hex::decode(&want_memo).is_err() {
            return Err(MppError::BadHex("memo_hex"));
        }
        if !cred_memo_hex.trim_start_matches("0x").eq_ignore_ascii_case(&want_memo) {
            return Err(MppError::WrongPayload("credential memo_hex mismatch"));
        }

        let mut matched_amount: Option<u128> = None;
        for log in logs {
            let Some(addr) = log["address"].as_str() else {
                continue;
            };
            if !addr.eq_ignore_ascii_case(&req.token_address) {
                continue;
            }
            let Some(topics) = log["topics"].as_array() else {
                continue;
            };
            if topics.len() < 4 {
                continue;
            }
            let t0 = topics[0].as_str().unwrap_or_default();
            if !t0.eq_ignore_ascii_case(&want_memo_topic) {
                continue;
            }
            let t2 = topics[2].as_str().unwrap_or_default().to_ascii_lowercase();
            if t2.len() != 66 || t2 != want_t2_exact {
                continue;
            }
            let t3 = topics[3]
                .as_str()
                .unwrap_or_default()
                .trim_start_matches("0x")
                .to_ascii_lowercase();
            if t3 != want_memo {
                continue;
            }
            let data = log["data"].as_str().unwrap_or("0x0");
            let amt = parse_u128_hex_quantity(data)?;
            if amt >= req.amount as u128 {
                matched_amount = Some(amt);
                break;
            }
        }
        let Some(paid_amount) = matched_amount else {
            return Err(MppError::InsufficientAmount {
                expected: req.amount,
                got: 0,
            });
        };

        self.spent_challenge_ids
            .insert(cred.challenge.id.clone(), cred.challenge.expires.unwrap_or(u64::MAX));
        self.spent_tempo_txs.insert(replay_key.clone());
        if let Err(e) = self.persist_replay_state() {
            self.spent_challenge_ids.remove(&cred.challenge.id);
            self.spent_tempo_txs.remove(&replay_key);
            return Err(e);
        }
        Ok(MppReceipt {
            method: MPP_METHOD_TEMPO.to_string(),
            intent: MppIntent::Charge,
            status: "success".to_string(),
            reference: tx_hash,
            challenge_id: cred.challenge.id.clone(),
            amount: u64::try_from(paid_amount).unwrap_or(req.amount),
            currency: req.currency,
            timestamp_unix: now_unix,
        })
    }

    pub async fn verify_tempo_charge_header(
        &mut self,
        auth_header: &str,
        tempo_rpc_url: &str,
        now_unix: u64,
    ) -> Result<MppReceipt, MppError> {
        let cred = parse_authorization(auth_header)?;
        // Verify MAC and replay state BEFORE making any outbound HTTP/JSON-RPC request.
        self.prune_expired_challenges(now_unix);
        self.verify_challenge_mac(&cred.challenge, MPP_METHOD_TEMPO, MppIntent::Charge, now_unix)?;
        if self.spent_challenge_ids.contains_key(&cred.challenge.id) {
            return Err(MppError::ChallengeReplayed);
        }
        let req: TempoChargeRequest = b64url_decode_json(&cred.challenge.request)?;
        let tx_hash_raw = match &cred.payload {
            MppCredentialPayload::TempoCharge { tx_hash, .. } => tx_hash.as_str(),
            _ => return Err(MppError::WrongPayload("expected tempo_charge payload")),
        };
        let tx_hash = canonicalize_evm_tx_hash(tx_hash_raw)?;
        if self.spent_tempo_txs.contains(&(req.chain_id, tx_hash.clone())) {
            return Err(MppError::NoteReplayed);
        }
        // Verify RPC chain_id matches challenge before trusting any receipt.
        let cid_body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_chainId",
            "params": [],
        });
        let cid_resp_raw = self
            .http
            .post(tempo_rpc_url)
            .json(&cid_body)
            .send()
            .await
            .map_err(|e| MppError::Rpc(e.to_string()))?
            .error_for_status()
            .map_err(|e| MppError::Rpc(e.to_string()))?;
        let cid_resp = read_bounded_json(cid_resp_raw).await?;
        let got_chain_id = cid_resp["result"]
            .as_str()
            .and_then(|s| parse_u128_hex_quantity(s).ok())
            .and_then(|v| u64::try_from(v).ok())
            .ok_or_else(|| MppError::Rpc("missing or invalid eth_chainId response".into()))?;
        if got_chain_id != req.chain_id {
            return Err(MppError::ChainIdMismatch {
                expected: req.chain_id,
                got: got_chain_id,
            });
        }
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "eth_getTransactionReceipt",
            "params": [tx_hash],
        });
        let resp_raw = self
            .http
            .post(tempo_rpc_url)
            .json(&body)
            .send()
            .await
            .map_err(|e| MppError::Rpc(e.to_string()))?
            .error_for_status()
            .map_err(|e| MppError::Rpc(e.to_string()))?;
        let resp = read_bounded_json(resp_raw).await?;
        let receipt = resp
            .get("result")
            .filter(|v| !v.is_null())
            .ok_or_else(|| MppError::Rpc("Tempo receipt not found".into()))?;
        self.verify_tempo_receipt_json(&cred, receipt, now_unix)
    }

    /// Verify a metered BLAKE3 PayWord voucher in `O(delta)` hashing time (~1 µs).
    /// Returns `(receipt, delta_units_paid)`.
    pub fn verify_session_voucher(
        &mut self,
        cred: &MppCredential,
        required_delta_units: u64,
        now_unix: u64,
    ) -> Result<(MppReceipt, u64), MppError> {
        self.verify_challenge_mac(&cred.challenge, MPP_METHOD_PENUMBRA, MppIntent::Session, now_unix)?;
        let req: SessionRequest = b64url_decode_json(&cred.challenge.request)?;
        if req.chain_domain != PAYWORD_CHAIN_DOMAIN {
            return Err(MppError::InvalidPaywordChain("unsupported chain_domain"));
        }
        let (channel_id_hex, root_hex, max_units, units_paid, preimage_hex) = match &cred.payload {
            MppCredentialPayload::Voucher {
                channel_id_hex,
                root_hex,
                max_units,
                units_paid,
                preimage_hex,
            } => (
                channel_id_hex.trim().to_ascii_lowercase(),
                root_hex.as_str(),
                *max_units,
                *units_paid,
                preimage_hex.as_str(),
            ),
            _ => return Err(MppError::WrongPayload("expected voucher payload")),
        };
        let _ = decode_hex32(&channel_id_hex, "channel_id_hex")?;
        let root = decode_hex32(root_hex, "root_hex")?;
        let preimage = decode_hex32(preimage_hex, "preimage_hex")?;
        if max_units > req.max_units || units_paid > max_units {
            return Err(MppError::InvalidPaywordChain("units exceed allowed max_units"));
        }

        let state = self
            .channels
            .get_mut(&channel_id_hex)
            .ok_or_else(|| MppError::UnknownSessionChannel(channel_id_hex.clone()))?;
        if now_unix.saturating_add(SETTLEMENT_SAFETY_MARGIN_SECS) > state.expiry_unix {
            return Err(MppError::SessionExpired {
                expires: state.expiry_unix,
                now: now_unix,
            });
        }
        if let Some(ref c) = state.currency {
            if c != &req.currency {
                return Err(MppError::BadAsset {
                    expected: c.clone(),
                    got: req.currency.clone(),
                });
            }
        }
        if let Some(p) = state.unit_price {
            if p != req.unit_price {
                return Err(MppError::InsufficientAmount {
                    expected: p,
                    got: req.unit_price,
                });
            }
        }
        if let Some(ref r) = state.recipient {
            if r != &req.recipient {
                return Err(MppError::BadRecipient);
            }
        }
        if state.root != root || state.max_units != max_units {
            return Err(MppError::InvalidPaywordChain("channel root/max_units changed"));
        }
        if units_paid <= state.last_units_paid {
            return Err(MppError::SessionNotMonotonic {
                last: state.last_units_paid,
                got: units_paid,
            });
        }
        let delta = units_paid - state.last_units_paid;
        if delta > state.max_delta_per_voucher {
            return Err(MppError::InvalidPaywordChain(
                "voucher delta exceeds per-request max_delta_per_voucher cap",
            ));
        }
        if delta < required_delta_units {
            return Err(MppError::InsufficientDelta {
                required: required_delta_units,
                got: delta,
            });
        }
        if chain_hash(&preimage, delta) != state.last_preimage {
            return Err(MppError::InvalidPaywordChain(
                "incremental preimage does not chain to prior voucher",
            ));
        }
        let prev_units = state.last_units_paid;
        let prev_preimage = state.last_preimage;
        state.last_units_paid = units_paid;
        state.last_preimage = preimage;
        if let Err(e) = self.persist_replay_state() {
            if let Some(st_rb) = self.channels.get_mut(&channel_id_hex) {
                st_rb.last_units_paid = prev_units;
                st_rb.last_preimage = prev_preimage;
            }
            return Err(e);
        }

        let receipt = MppReceipt {
            method: MPP_METHOD_PENUMBRA.to_string(),
            intent: MppIntent::Session,
            status: "success".to_string(),
            reference: format!("{channel_id_hex}:{units_paid}"),
            challenge_id: cred.challenge.id.clone(),
            amount: delta.saturating_mul(req.unit_price),
            currency: req.currency,
            timestamp_unix: now_unix,
        };
        Ok((receipt, delta))
    }

    pub fn verify_session_header(
        &mut self,
        auth_header: &str,
        required_delta_units: u64,
        now_unix: u64,
    ) -> Result<(MppReceipt, u64), MppError> {
        let cred = parse_authorization(auth_header)?;
        self.verify_session_voucher(&cred, required_delta_units, now_unix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use penumbra_consensus_simplex::eth_mpt::keccak256;
    use penumbra_pq_pool::PqSpendKey;

    fn test_addr(tag: u8) -> String {
        PqSpendKey::from_seed([tag; 32]).address(0).to_penumbra2_string()
    }

    #[test]
    fn www_authenticate_roundtrip_and_multi_rail_selection() {
        let server = MppServer::new("stitches.net", [0x42u8; 32], "http://127.0.0.1:26657");
        let addr = test_addr(0x11);
        let ch = server
            .issue_charge_challenge(10_000_000, "USDC", &addr, "ord-101", 300, 1_700_000_000)
            .unwrap();
        let pen_hdr = format_www_authenticate(&ch);
        let combined = format!(
            "Payment id=\"st_1\", realm=\"stitches.net\", method=\"stripe\", intent=\"charge\", request=\"eyJ0IjoxfQ\", {pen_hdr}"
        );
        let all = parse_www_authenticate(&combined).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].method, "stripe");
        let picked = parse_penumbra_challenge(&combined).unwrap();
        assert_eq!(picked, ch);
    }

    #[test]
    fn charge_flow_verifies_shielded_usdc_note_and_blocks_replay_and_tampering() {
        let mut server = MppServer::new("stitches.net", [0x77u8; 32], "http://127.0.0.1:26657");
        let recipient_sk = PqSpendKey::from_seed([0x22u8; 32]);
        let recipient_addr = recipient_sk.address(0);
        let ch = server
            .issue_charge_challenge(
                10_000_000,
                "USDC",
                &recipient_addr.to_penumbra2_string(),
                "ord-101",
                120,
                1000,
            )
            .unwrap();

        let nonce = [0x44u8; 32];
        let note = PqNote::new(
            asset_id_from_denom("USDC"),
            10_000_000,
            recipient_addr,
            derive_mpp_charge_rseed(&ch.id, &nonce),
        );
        let cm_hex = hex::encode(note.commitment());
        let cred = build_charge_credential_with_nonce(
            ch.clone(),
            "0xtx_ord_101".into(),
            42,
            &note,
            Some(nonce),
        )
        .unwrap();
        let auth = format_authorization(&cred).unwrap();
        let parsed = parse_authorization(&auth).unwrap();

        let receipt = server.verify_charge_note_locally(&parsed, &cm_hex, 1050).unwrap();
        assert_eq!(receipt.method, "penumbra");
        assert_eq!(receipt.amount, 10_000_000);
        assert_eq!(receipt.currency, "USDC");
        let r_hdr = format_payment_receipt(&receipt).unwrap();
        assert_eq!(parse_payment_receipt(&r_hdr).unwrap(), receipt);

        // Replay of the exact same challenge must fail.
        assert!(matches!(
            server.verify_charge_note_locally(&parsed, &cm_hex, 1051),
            Err(MppError::ChallengeReplayed)
        ));

        // Same note replayed against a fresh challenge must fail.
        let ch2 = server
            .issue_charge_challenge(
                10_000_000,
                "USDC",
                &recipient_addr.to_penumbra2_string(),
                "ord-102",
                120,
                1052,
            )
            .unwrap();
        let cred2 = build_charge_credential_with_nonce(
            ch2,
            "0xtx_ord_101".into(),
            42,
            &note,
            Some(nonce),
        )
        .unwrap();
        assert!(matches!(
            server.verify_charge_note_locally(&cred2, &cm_hex, 1053),
            Err(MppError::NoteReplayed)
        ));

        // Tampered challenge id must fail MAC verification.
        let mut bad = ch;
        bad.id = "0".repeat(64);
        let bad_cred = build_charge_credential(bad, "0xbad".into(), 43, &note).unwrap();
        assert!(matches!(
            server.verify_charge_note_locally(&bad_cred, &cm_hex, 1053),
            Err(MppError::InvalidChallengeId)
        ));

        // Wrong asset (USDT instead of USDC) must fail.
        let ch3 = server
            .issue_charge_challenge(
                10_000_000,
                "USDC",
                &recipient_addr.to_penumbra2_string(),
                "ord-103",
                120,
                1054,
            )
            .unwrap();
        let wrong_note = PqNote::new(
            asset_id_from_denom("USDT"),
            10_000_000,
            recipient_addr,
            derive_mpp_charge_rseed(&ch3.id, &nonce),
        );
        let wrong_cm = hex::encode(wrong_note.commitment());
        let wrong_cred = build_charge_credential_with_nonce(
            ch3,
            "0xwrong".into(),
            44,
            &wrong_note,
            Some(nonce),
        )
        .unwrap();
        assert!(matches!(
            server.verify_charge_note_locally(&wrong_cred, &wrong_cm, 1055),
            Err(MppError::BadAsset { .. })
        ));
    }

    #[test]
    fn session_payword_streaming_verifies_incremental_vouchers_and_blocks_replay() {
        let mut server = MppServer::new("compute.rotko.net", [0x88u8; 32], "http://127.0.0.1:26657");
        let addr = test_addr(0x33);
        let ch = server
            .issue_session_challenge(2_000, "USDC", &addr, 10_000, 600, 2000)
            .unwrap();

        let mut client = MppPaywordClient::new([0xAAu8; 32], [0xBBu8; 32], 10_000);
        let v1 = client.next_voucher_header(ch.clone(), 1_000).unwrap();

        // Unregistered/unfunded channel MUST fail closed!
        assert!(matches!(
            server.verify_session_header(&v1, 1_000, 2010),
            Err(MppError::UnknownSessionChannel(_))
        ));

        // Once registered against L1-funded channel state, streaming succeeds!
        server
            .register_verified_channel(&hex::encode([0xAAu8; 32]), &client.root_hex(), 10_000, 3000)
            .unwrap();
        let (r1, d1) = server.verify_session_header(&v1, 1_000, 2010).unwrap();
        assert_eq!(d1, 1_000);
        assert_eq!(r1.amount, 2_000_000);

        // Replaying v1 must fail monotonicity check.
        assert!(matches!(
            server.verify_session_header(&v1, 1, 2011),
            Err(MppError::SessionNotMonotonic { last: 1_000, got: 1_000 })
        ));

        // Incremental voucher v2 pays +1_500 units via O(1_500) hash check against v1 preimage.
        let v2 = client.next_voucher_header(ch, 1_500).unwrap();
        let (r2, d2) = server.verify_session_header(&v2, 1_500, 2015).unwrap();
        assert_eq!(d2, 1_500);
        assert_eq!(r2.amount, 3_000_000);
        assert_eq!(client.units_paid(), 2_500);
    }

    #[test]
    fn multi_rail_penumbra_and_tempo_402_header_roundtrip() {
        let server = MppServer::new("stitches.net", [0x91u8; 32], "http://127.0.0.1:26657");
        let addr = test_addr(0x44);
        let memo_hex = format!("0x{}", hex::encode([0xABu8; 32]));
        let hdr = server
            .issue_multi_rail_charge_header(
                10_000_000,
                "pathUSD",
                &addr,
                "ord-202",
                "0x20c0000000000000000000000000000000000000",
                "0x982494c173b3482821d8b2e845f044704d24fb57",
                42_431,
                &memo_hex,
                300,
                3000,
            )
            .unwrap();
        let all = parse_www_authenticate(&hdr).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].method, "penumbra");
        assert_eq!(all[1].method, "tempo");
        assert_eq!(parse_penumbra_challenge(&hdr).unwrap().method, "penumbra");
    }

    #[test]
    fn tempo_tip20_transfer_with_memo_receipt_verification_and_replay_guard() {
        let mut server = MppServer::new("stitches.net", [0x92u8; 32], "http://127.0.0.1:26657");
        let token = "0x20c0000000000000000000000000000000000000";
        let recipient = "0x982494c173b3482821d8b2e845f044704d24fb57";
        let memo = format!("0x{}", hex::encode([0x55u8; 32]));
        let ch = server
            .issue_tempo_charge_challenge(
                15_000_000,
                "pathUSD",
                token,
                recipient,
                42_431,
                &memo,
                300,
                4000,
            )
            .unwrap();
        let cred = MppCredential {
            challenge: ch,
            payload: MppCredentialPayload::TempoCharge {
                tx_hash: "0xdeadbeef01deadbeef01deadbeef01deadbeef01deadbeef01deadbeef01dead".into(),
                payer_evm: "0x1111111111111111111111111111111111111111".into(),
                memo_hex: memo.clone(),
            },
        };
        let topic0 = format!("0x{}", hex::encode(tip20_transfer_with_memo_topic0()));
        let receipt = serde_json::json!({
            "status": "0x1",
            "logs": [{
                "address": token,
                "topics": [
                    topic0,
                    "0x0000000000000000000000001111111111111111111111111111111111111111",
                    "0x000000000000000000000000982494c173b3482821d8b2e845f044704d24fb57",
                    memo,
                ],
                "data": format!("0x{:064x}", 15_000_000u64),
            }]
        });
        let r = server.verify_tempo_receipt_json(&cred, &receipt, 4005).unwrap();
        assert_eq!(r.method, "tempo");
        assert_eq!(r.amount, 15_000_000);
        // Replay must fail!
        assert!(matches!(
            server.verify_tempo_receipt_json(&cred, &receipt, 4006),
            Err(MppError::ChallengeReplayed)
        ));
        // Fresh challenge reusing same tx_hash must also fail!
        let ch2 = server
            .issue_tempo_charge_challenge(
                15_000_000,
                "pathUSD",
                token,
                recipient,
                42_431,
                &memo,
                300,
                4010,
            )
            .unwrap();
        let cred2 = MppCredential {
            challenge: ch2,
            payload: cred.payload,
        };
        assert!(matches!(
            server.verify_tempo_receipt_json(&cred2, &receipt, 4011),
            Err(MppError::NoteReplayed)
        ));
    }

    #[test]
    fn private_tempo_proxy_intent_binds_external_402_challenge() {
        let server = MppServer::new("api.partner.xyz", [0x93u8; 32], "http://127.0.0.1:26657");
        let ch = server
            .issue_tempo_charge_challenge(
                5_000_000,
                "pathUSD",
                "0x20c0000000000000000000000000000000000000",
                "0x982494c173b3482821d8b2e845f044704d24fb57",
                42_431,
                &format!("0x{}", hex::encode([0x77u8; 32])),
                300,
                5000,
            )
            .unwrap();
        let intent = build_private_tempo_proxy_intent(ch.clone(), "0xabcd1234", 25).unwrap();
        assert_eq!(intent.external_challenge.id, ch.id);
        assert_eq!(intent.max_fee_bps, 25);
        assert_eq!(intent.intent_hash_hex.len(), 64);

        // Rejects non-tempo challenges.
        let pen_ch = server
            .issue_charge_challenge(5_000_000, "USDC", &test_addr(0x55), "memo", 300, 5000)
            .unwrap();
        assert!(build_private_tempo_proxy_intent(pen_ch, "0xabcd", 10).is_err());
    }

    #[test]
    fn adversarial_mpp_blocks_memoless_transfer_dirty_t2_cross_realm_bad_header_and_persists_replay() {
        let token = "0x20c0000000000000000000000000000000000000";
        let recipient = "0x982494c173b3482821d8b2e845f044704d24fb57";
        let memo = format!("0x{}", hex::encode([0x44u8; 32]));
        let tmp_path = std::env::temp_dir().join(format!(
            "mpp_replay_test_{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp_path);

        let mut server = MppServer::new("stitches.net", [0x99u8; 32], "http://127.0.0.1:26657")
            .with_replay_path(&tmp_path);

        // 1. Plain memo-less ERC-20 Transfer MUST be rejected.
        let ch = server
            .issue_tempo_charge_challenge(1_000_000, "pathUSD", token, recipient, 42_431, &memo, 100, 1000)
            .unwrap();
        let cred = MppCredential {
            challenge: ch.clone(),
            payload: MppCredentialPayload::TempoCharge {
                tx_hash: "0xabcdef01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01abcdef01".into(),
                payer_evm: "0x1111111111111111111111111111111111111111".into(),
                memo_hex: memo.clone(),
            },
        };
        let plain_erc20_topic = format!("0x{}", hex::encode(keccak256(b"Transfer(address,address,uint256)")));
        let plain_receipt = serde_json::json!({
            "status": "0x1",
            "logs": [{
                "address": token,
                "topics": [
                    plain_erc20_topic,
                    "0x0000000000000000000000001111111111111111111111111111111111111111",
                    "0x000000000000000000000000982494c173b3482821d8b2e845f044704d24fb57",
                ],
                "data": format!("0x{:064x}", 1_000_000u64),
            }]
        });
        assert!(matches!(
            server.verify_tempo_receipt_json(&cred, &plain_receipt, 1005),
            Err(MppError::InsufficientAmount { .. })
        ));

        // 2. Dirty upper-12-byte padding in topic2 MUST be rejected.
        let memo_topic = format!("0x{}", hex::encode(tip20_transfer_with_memo_topic0()));
        let dirty_receipt = serde_json::json!({
            "status": "0x1",
            "logs": [{
                "address": token,
                "topics": [
                    memo_topic,
                    "0x0000000000000000000000001111111111111111111111111111111111111111",
                    "0x0000000000000000000000ff982494c173b3482821d8b2e845f044704d24fb57",
                    memo,
                ],
                "data": format!("0x{:064x}", 1_000_000u64),
            }]
        });
        assert!(matches!(
            server.verify_tempo_receipt_json(&cred, &dirty_receipt, 1005),
            Err(MppError::InsufficientAmount { .. })
        ));

        // 3. Valid receipt persists replay across server restart.
        let good_receipt = serde_json::json!({
            "status": "0x1",
            "logs": [{
                "address": token,
                "topics": [
                    memo_topic,
                    "0x0000000000000000000000001111111111111111111111111111111111111111",
                    "0x000000000000000000000000982494c173b3482821d8b2e845f044704d24fb57",
                    memo,
                ],
                "data": format!("0x{:064x}", 1_000_000u64),
            }]
        });
        server.verify_tempo_receipt_json(&cred, &good_receipt, 1005).unwrap();
        let mut reloaded = MppServer::new("stitches.net", [0x99u8; 32], "http://127.0.0.1:26657")
            .with_replay_path(&tmp_path);
        assert!(matches!(
            reloaded.verify_tempo_receipt_json(&cred, &good_receipt, 1010),
            Err(MppError::ChallengeReplayed)
        ));
        // Expired challenge ID gets pruned cleanly.
        reloaded.prune_expired_challenges(1200);
        assert!(reloaded.spent_challenge_ids.is_empty());

        // 4. Cross-realm challenge replay MUST fail even with shared secret key.
        let mut other_realm = MppServer::new("other.app", [0x99u8; 32], "http://127.0.0.1:26657");
        assert!(matches!(
            other_realm.verify_tempo_receipt_json(&cred, &good_receipt, 1006),
            Err(MppError::RealmMismatch { .. })
        ));

        // 5. Malformed WWW-Authenticate parameter lacking '=' MUST fail closed.
        let bad_hdr = "Payment id=\"x\", realm=\"a\", garbage_token, method=\"penumbra\", intent=\"charge\", request=\"abc\"";
        assert!(matches!(
            parse_www_authenticate(bad_hdr),
            Err(MppError::MalformedHeader(_))
        ));

        // 6. Non-ASCII UTF-8 header must never panic.
        let utf8_hdr = "Payment id=\"x\", realm=\"ééé\", method=\"penumbra\", intent=\"charge\", request=\"abc\"";
        assert!(parse_www_authenticate(utf8_hdr).is_ok());

        let _ = std::fs::remove_file(&tmp_path);
    }

    #[test]
    fn session_binding_safety_margin_delta_cap_and_charge_nonce_binding() {
        let tmp_path = std::env::temp_dir().join(format!(
            "mpp_sess_test_{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp_path);
        let mut server = MppServer::new("compute.rotko.net", [0x88u8; 32], "http://127.0.0.1:26657")
            .with_replay_path(&tmp_path);
        let addr = test_addr(0x33);
        let ch_ok = server.issue_session_challenge(2_000, "USDC", &addr, 20_000, 1200, 2000).unwrap();
        let ch_price = server.issue_session_challenge(5_000, "USDC", &addr, 20_000, 600, 2000).unwrap();
        let mut client = MppPaywordClient::new([0xCCu8; 32], [0xDDu8; 32], 20_000);
        server
            .register_verified_channel_bound(
                &hex::encode([0xCCu8; 32]),
                &client.root_hex(),
                20_000,
                3000,
                Some("USDC"),
                Some(2_000),
                Some(&addr),
                5_000,
            )
            .unwrap();

        // Wrong unit_price rejected.
        let v_bad_price = client.next_voucher_header(ch_price, 100).unwrap();
        assert!(matches!(
            server.verify_session_header(&v_bad_price, 100, 2010),
            Err(MppError::InsufficientAmount { .. })
        ));
        // Excess delta rejected BEFORE hashing chain.
        let v_huge = client.next_voucher_header(ch_ok.clone(), 10_000).unwrap();
        assert!(matches!(
            server.verify_session_header(&v_huge, 1, 2010),
            Err(MppError::InvalidPaywordChain(_))
        ));
        // Within expiry safety margin rejected.
        let mut c2 = MppPaywordClient::new([0xCCu8; 32], [0xDDu8; 32], 20_000);
        let v_ok = c2.next_voucher_header(ch_ok, 100).unwrap();
        assert!(matches!(
            server.verify_session_header(&v_ok, 100, 2950),
            Err(MppError::SessionExpired { .. })
        ));
        // Valid voucher persists across restart and exports for settlement.
        server.verify_session_header(&v_ok, 100, 2010).unwrap();
        let reloaded = MppServer::new("compute.rotko.net", [0x88u8; 32], "http://127.0.0.1:26657")
            .with_replay_path(&tmp_path);
        assert_eq!(reloaded.take_settlement_voucher(&hex::encode([0xCCu8; 32])).unwrap().0, 100);

        // Charge note with mismatched client_nonce MUST fail.
        let ch = server.issue_charge_challenge(100, "USDC", &addr, "inv", 120, 2000).unwrap();
        let nonce = [0x42u8; 32];
        let good_note = PqNote::new(
            asset_id_from_denom("USDC"),
            100,
            PqAddress::from_penumbra2_string(&addr).unwrap(),
            derive_mpp_charge_rseed(&ch.id, &nonce),
        );
        let good_cred = build_charge_credential_with_nonce(
            ch.clone(),
            "0xtx".into(),
            0,
            &good_note,
            Some(nonce),
        )
        .unwrap();
        assert!(server.verify_charge_note_locally(&good_cred, &hex::encode(good_note.commitment()), 2010).is_ok());

        let ch2 = server.issue_charge_challenge(100, "USDC", &addr, "inv2", 120, 2000).unwrap();
        let bad_note = PqNote::new(
            asset_id_from_denom("USDC"),
            100,
            PqAddress::from_penumbra2_string(&addr).unwrap(),
            [0x99u8; 32],
        );
        let bad_cred = build_charge_credential_with_nonce(
            ch2,
            "0xtx2".into(),
            1,
            &bad_note,
            Some(nonce),
        )
        .unwrap();
        assert!(matches!(
            server.verify_charge_note_locally(&bad_cred, &hex::encode(bad_note.commitment()), 2010),
            Err(MppError::WrongPayload(_))
        ));
        let _ = std::fs::remove_file(&tmp_path);
    }

    #[test]
    fn corrupt_replay_file_fails_closed_and_crlf_stripped() {
        let tmp_path = std::env::temp_dir().join(format!("mpp-corrupt-{}.json", std::process::id()));
        std::fs::write(&tmp_path, b"{not valid json").unwrap();
        let res = MppServer::new("test", [7u8; 32], "http://127.0.0.1:9")
            .try_with_replay_path(&tmp_path);
        assert!(res.is_err());
        let _ = std::fs::remove_file(&tmp_path);
        assert!(!escape_auth_value("a\r\nb").contains('\r'));
        assert!(!escape_auth_value("a\r\nb").contains('\n'));
    }
}
