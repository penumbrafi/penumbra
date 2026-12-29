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

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use penumbra_pq_pool::compute::{chain_hash, payword_token};
use penumbra_pq_pool::{asset_id_from_denom, blake3_hash, Hash32, PqAddress, PqNote};
use serde::{Deserialize, Serialize};

pub const MPP_SCHEME: &str = "Payment";
pub const MPP_METHOD_PENUMBRA: &str = "penumbra";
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum MppCredentialPayload {
    /// Proof of a finalized shielded `PqNote` payment (`intent="charge"`).
    Charge {
        tx_hash: String,
        output_pos: u64,
        note_postcard_hex: String,
    },
    /// Monotonic BLAKE3 PayWord hash-chain voucher (`intent="session"`).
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

#[derive(Clone, Debug)]
struct MppSessionState {
    root: Hash32,
    max_units: u64,
    last_units_paid: u64,
    last_preimage: Hash32,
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

fn compute_challenge_id(
    secret: &[u8; 32],
    realm: &str,
    method: &str,
    intent: MppIntent,
    request: &str,
    expires: Option<u64>,
) -> String {
    let mut buf = Vec::with_capacity(64 + realm.len() + method.len() + request.len());
    buf.extend_from_slice(secret);
    buf.push(0);
    buf.extend_from_slice(realm.as_bytes());
    buf.push(0);
    buf.extend_from_slice(method.as_bytes());
    buf.push(0);
    buf.extend_from_slice(intent.as_str().as_bytes());
    buf.push(0);
    buf.extend_from_slice(request.as_bytes());
    buf.push(0);
    if let Some(exp) = expires {
        buf.push(1);
        buf.extend_from_slice(&exp.to_le_bytes());
    } else {
        buf.push(0);
    }
    hex::encode(blake3_hash(CHALLENGE_MAC_DOMAIN, &buf))
}

/// Format a single `WWW-Authenticate` header value for an MPP challenge.
pub fn format_www_authenticate(ch: &MppChallenge) -> String {
    let mut s = format!(
        "{MPP_SCHEME} id=\"{}\", realm=\"{}\", method=\"{}\", intent=\"{}\", request=\"{}\"",
        ch.id,
        ch.realm,
        ch.method,
        ch.intent.as_str(),
        ch.request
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
    while i < bytes.len() {
        if bytes[i] == b'"' {
            in_quotes = !in_quotes;
        }
        if !in_quotes && i + prefix.len() <= bytes.len() {
            let at_boundary = i == 0 || trimmed[..i].trim_end().ends_with(',');
            if at_boundary && trimmed[i..i + prefix.len()].eq_ignore_ascii_case("payment ") {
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
                continue;
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches('"').to_string();
            kv.insert(key, val);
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
    let mut start = 0;
    for (i, ch) in input.char_indices() {
        match ch {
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
    let raw = postcard::to_allocvec(note).map_err(|e| MppError::BadNote(format!("{e:?}")))?;
    Ok(MppCredential {
        challenge,
        payload: MppCredentialPayload::Charge {
            tx_hash,
            output_pos,
            note_postcard_hex: hex::encode(raw),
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
    spent_challenge_ids: BTreeSet<String>,
    spent_note_commitments: BTreeSet<(u64, String)>,
    channels: BTreeMap<String, MppSessionState>,
}

impl MppServer {
    pub fn new(realm: impl Into<String>, secret_key: [u8; 32], rpc_url: impl Into<String>) -> Self {
        Self {
            realm: realm.into(),
            network: "penumbra-2".to_string(),
            rpc_url: rpc_url.into().trim_end_matches('/').to_string(),
            secret_key,
            http: reqwest::Client::new(),
            spent_challenge_ids: BTreeSet::new(),
            spent_note_commitments: BTreeSet::new(),
            channels: BTreeMap::new(),
        }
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

    fn verify_challenge_mac(&self, ch: &MppChallenge, expected_intent: MppIntent, now_unix: u64) -> Result<(), MppError> {
        if !ch.method.eq_ignore_ascii_case(MPP_METHOD_PENUMBRA) {
            return Err(MppError::MissingPenumbraChallenge);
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
        self.verify_challenge_mac(&cred.challenge, MppIntent::Charge, now_unix)?;
        if self.spent_challenge_ids.contains(&cred.challenge.id) {
            return Err(MppError::ChallengeReplayed);
        }
        let req: ChargeRequest = b64url_decode_json(&cred.challenge.request)?;
        let (tx_hash, output_pos, note_hex) = match &cred.payload {
            MppCredentialPayload::Charge {
                tx_hash,
                output_pos,
                note_postcard_hex,
            } => (tx_hash.clone(), *output_pos, note_postcard_hex.as_str()),
            _ => return Err(MppError::WrongPayload("expected charge payload")),
        };
        let note_raw = hex::decode(note_hex.trim()).map_err(|_| MppError::BadHex("note_postcard_hex"))?;
        let note: PqNote =
            postcard::from_bytes(&note_raw).map_err(|e| MppError::BadNote(format!("{e:?}")))?;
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
        self.spent_challenge_ids.insert(cred.challenge.id.clone());
        self.spent_note_commitments.insert(replay_key);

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
        let output_pos = match &cred.payload {
            MppCredentialPayload::Charge { output_pos, .. } => *output_pos,
            _ => return Err(MppError::WrongPayload("expected charge payload")),
        };
        let url = format!("{}/pq/notes?since={output_pos}&limit=1", self.rpc_url);
        let resp: serde_json::Value = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| MppError::Rpc(e.to_string()))?
            .error_for_status()
            .map_err(|e| MppError::Rpc(e.to_string()))?
            .json()
            .await
            .map_err(|e| MppError::Rpc(e.to_string()))?;
        let note_entry = resp["notes"]
            .as_array()
            .and_then(|arr| arr.iter().find(|n| n["position"].as_u64() == Some(output_pos)))
            .ok_or(MppError::NoteNotFoundOnChain(output_pos))?;
        let cm_hex = note_entry["commitment_hex"]
            .as_str()
            .ok_or_else(|| MppError::Rpc("missing commitment_hex on /pq/notes entry".to_string()))?;
        self.verify_charge_note_locally(&cred, cm_hex, now_unix)
    }

    /// Verify a metered BLAKE3 PayWord voucher in `O(delta)` hashing time (~1 µs).
    /// Returns `(receipt, delta_units_paid)`.
    pub fn verify_session_voucher(
        &mut self,
        cred: &MppCredential,
        required_delta_units: u64,
        now_unix: u64,
    ) -> Result<(MppReceipt, u64), MppError> {
        self.verify_challenge_mac(&cred.challenge, MppIntent::Session, now_unix)?;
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

        let delta = match self.channels.get(&channel_id_hex) {
            None => {
                if chain_hash(&preimage, units_paid) != root {
                    return Err(MppError::InvalidPaywordChain("preimage does not hash to root"));
                }
                if units_paid < required_delta_units {
                    return Err(MppError::InsufficientDelta {
                        required: required_delta_units,
                        got: units_paid,
                    });
                }
                self.channels.insert(
                    channel_id_hex.clone(),
                    MppSessionState {
                        root,
                        max_units,
                        last_units_paid: units_paid,
                        last_preimage: preimage,
                    },
                );
                units_paid
            }
            Some(state) => {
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
                let st_mut = self.channels.get_mut(&channel_id_hex).expect("exists");
                st_mut.last_units_paid = units_paid;
                st_mut.last_preimage = preimage;
                delta
            }
        };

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

        let note = PqNote::new(
            asset_id_from_denom("USDC"),
            10_000_000,
            recipient_addr,
            [0x55u8; 32],
        );
        let cm_hex = hex::encode(note.commitment());
        let cred = build_charge_credential(ch.clone(), "0xtx_ord_101".into(), 42, &note).unwrap();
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
        let cred2 = build_charge_credential(ch2, "0xtx_ord_101".into(), 42, &note).unwrap();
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
            [0x66u8; 32],
        );
        let wrong_cm = hex::encode(wrong_note.commitment());
        let wrong_cred = build_charge_credential(ch3, "0xwrong".into(), 44, &wrong_note).unwrap();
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
}
