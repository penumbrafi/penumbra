//! Fail-closed `zebrad` (Zcash) and `bitcoind` (Bitcoin) JSON-RPC deposit watcher +
//! 5-of-7 PQ validator mint-attestation quorum verification for `pd custody-signer`.
//!
//! Enforces:
//! 1. Exact pinned mainnet genesis block hash (`getblockhash(0)`).
//! 2. Exact network name (`"main"`, rejecting `"test"`, `"signet"`, `"regtest"`).
//! 3. Zcash mainnet `consensus_branch_id` allowlist (NU6/NU6.1/NU7/NU8 — rejects testnet branch IDs).
//! 4. Active heaviest-PoW chain + minimum confirmation depth (`getrawtransaction` + `getblockheader`).
//! 5. Bitcoin exact Taproot P2TR `scriptPubKey` (`5120<32B x-only key>`) and satoshi amount check.
//! 6. `>= 2f + 1` (`5-of-7`) PQ WOTS+C validator quorum attestation over the verified deposit digest.

use std::time::Duration;

use frost_secp256k1_tr::keys::Tweak as _;
use ligerito_wots::consensus::{verify_notarize_batch, EpochRegistration, NotarizeVote};
use penumbra_pq_pool::{blake3_hash, Hash32};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

use crate::proxy::{EscrowProxyRegistry, EscrowProxyScope};
use crate::simplex::ValidatorIdentity;

/// Zcash mainnet block 0 hash.
pub const ZCASH_MAINNET_GENESIS: &str =
    "00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08";

/// Bitcoin mainnet block 0 hash.
pub const BITCOIN_MAINNET_GENESIS: &str =
    "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";

#[derive(Debug, Error)]
pub enum WatcherError {
    #[error("RPC transport error: {0}")]
    Transport(String),
    #[error("RPC returned error: {0}")]
    RpcError(String),
    #[error("wrong network: expected '{expected}', node reported '{got}'")]
    WrongNetwork { expected: String, got: String },
    #[error("genesis hash mismatch: expected {expected}, node reported {got}")]
    GenesisHashMismatch { expected: String, got: String },
    #[error("node is still in initial block download (IBD)")]
    NodeInIbd,
    #[error("disallowed Zcash consensus_branch_id '{got}' (not in mainnet allowlist)")]
    DisallowedBranchId { got: String },
    #[error("insufficient confirmations on active chain: need {needed}, got {got}")]
    InsufficientConfirmations { needed: i64, got: i64 },
    #[error("deposit output not found or amount {got} < expected {expected}")]
    OutputMismatch { expected: u64, got: u64 },
    #[error("invalid L1 txid '{0}' (expected 64 ASCII hex chars)")]
    InvalidTxid(String),
    #[error("invalid Bitcoin P2TR scriptPubKey '{0}' (expected 5120 + 64 ASCII hex chars)")]
    InvalidScriptPubKey(String),
    #[error("insufficient PQ validator mint quorum voting power: need {needed}, got {got}")]
    InsufficientQuorum { needed: u64, got: u64 },
    #[error("invalid PQ validator mint attestation signature")]
    InvalidQuorumSignature,
}

#[derive(Clone, Debug)]
pub struct ZcashChainSpec {
    pub expected_chain: String,
    pub genesis_hash: String,
    pub allowed_branch_ids: Vec<String>,
    pub min_confirmations: i64,
}

impl ZcashChainSpec {
    /// Strict fail-closed Zcash Mainnet specification (NU6 / NU6.1 / NU7 / NU8).
    pub fn mainnet(min_confirmations: i64) -> Self {
        Self {
            expected_chain: "main".to_string(),
            genesis_hash: ZCASH_MAINNET_GENESIS.to_string(),
            allowed_branch_ids: vec![
                "c8e71055".to_string(), // NU6
                "4dec4df0".to_string(), // NU6.1
                "37a5165b".to_string(), // NU6.3 / Ironwood
                "42e13092".to_string(), // NU8
            ],
            min_confirmations: min_confirmations.max(1),
        }
    }
}

#[derive(Clone, Debug)]
pub struct BitcoinChainSpec {
    pub expected_chain: String,
    pub genesis_hash: String,
    pub min_confirmations: i64,
}

impl BitcoinChainSpec {
    /// Strict fail-closed Bitcoin Mainnet specification.
    pub fn mainnet(min_confirmations: i64) -> Self {
        Self {
            expected_chain: "main".to_string(),
            genesis_hash: BITCOIN_MAINNET_GENESIS.to_string(),
            min_confirmations: min_confirmations.max(1),
        }
    }
}

/// Canonical deposit attestation signed by each validator who independently verified the L1 tx
/// against its own local `zebrad` or `bitcoind`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositAttestation {
    pub chain_tag: String,
    pub genesis_hash: String,
    pub branch_id: String,
    pub block_hash: String,
    pub confirmations: i64,
    pub txid: String,
    pub amount: u64,
    pub recipient_pq_addr: String,
}

impl DepositAttestation {
    /// Deterministic attestation digest over **immutable** L1 fields only.
    /// Intentionally excludes `confirmations` (a moving block counter) so honest validators
    /// observing the same finalized deposit at different L1 heights agree on the exact same digest.
    pub fn digest(&self) -> Hash32 {
        #[derive(Serialize)]
        struct CanonicalDeposit<'a> {
            chain_tag: &'a str,
            genesis_hash: &'a str,
            branch_id: &'a str,
            block_hash: &'a str,
            txid: &'a str,
            amount: u64,
            recipient_pq_addr: &'a str,
        }
        let canon = CanonicalDeposit {
            chain_tag: &self.chain_tag,
            genesis_hash: &self.genesis_hash,
            branch_id: &self.branch_id,
            block_hash: &self.block_hash,
            txid: &self.txid,
            amount: self.amount,
            recipient_pq_addr: &self.recipient_pq_addr,
        };
        let bytes = postcard::to_allocvec(&canon).unwrap_or_default();
        blake3_hash(b"penumbra2-frost-deposit-attestation-v2", &bytes)
    }
}

/// 5-of-7 PQ validator quorum certificate authorizing `penumbra-2` to mint `pZEC` or `pBTC`.
#[derive(Clone, Debug)]
pub struct DepositQuorumCert {
    pub attestation: DepositAttestation,
    pub view: u64,
    pub signatures: Vec<(usize, NotarizeVote)>,
}

/// Verify a L1 deposit attestation quorum signed by validators' isolated hot `EscrowOperatorNFT`
/// proxy keys (requiring `SCOPE_DEPOSIT_WATCH`, never requiring consensus keys on `zebrad`/`bitcoind`).
pub fn verify_deposit_quorum_via_proxy(
    cert: &DepositQuorumCert,
    registry: &EscrowProxyRegistry,
    current_epoch: u64,
) -> Result<(), WatcherError> {
    let watch_ids =
        registry.scoped_identities_for_quorum(EscrowProxyScope::DEPOSIT_WATCH, current_epoch);
    verify_deposit_quorum(cert, &watch_ids)
}

/// Verify `> 2/3` of total bonded voting power in unique PQ validator signatures over a verified L1 deposit attestation.
///
/// When all validators have equal `voting_power == 1` (e.g. 7-validator devnet), this reduces identically
/// to `5-of-7`. With real Penumbra PoS stakes, it enforces exact unquantized `> 2/3` bonded stake!
pub fn verify_deposit_quorum(
    cert: &DepositQuorumCert,
    validators: &[ValidatorIdentity],
) -> Result<(), WatcherError> {
    let total_power: u128 = validators.iter().map(|v| v.voting_power as u128).sum();
    if total_power == 0 {
        return Err(WatcherError::InsufficientQuorum { needed: 1, got: 0 });
    }
    let quorum_power: u128 = (total_power * 2) / 3 + 1;
    let mut seen = std::collections::HashSet::new();
    let mut signed_power: u128 = 0;
    for (idx, _) in &cert.signatures {
        let Some(v) = validators.get(*idx) else {
            return Err(WatcherError::InvalidQuorumSignature);
        };
        if !seen.insert(*idx) || !v.registration.contains(cert.view) {
            return Err(WatcherError::InvalidQuorumSignature);
        }
        signed_power = signed_power.saturating_add(v.voting_power as u128);
    }
    if signed_power < quorum_power {
        return Err(WatcherError::InsufficientQuorum {
            needed: quorum_power.min(u64::MAX as u128) as u64,
            got: signed_power.min(u64::MAX as u128) as u64,
        });
    }
    let digest = cert.attestation.digest();
    let mut items: Vec<(&EpochRegistration, &NotarizeVote)> =
        Vec::with_capacity(cert.signatures.len());
    for (idx, vote) in &cert.signatures {
        let Some(v) = validators.get(*idx) else {
            return Err(WatcherError::InvalidQuorumSignature);
        };
        items.push((&v.registration, vote));
    }
    if !verify_notarize_batch(cert.view, &digest, &items) {
        return Err(WatcherError::InvalidQuorumSignature);
    }
    Ok(())
}

async fn json_rpc(
    client: &reqwest::Client,
    rpc_url: &str,
    basic_auth: Option<(&str, &str)>,
    method: &str,
    params: Value,
) -> Result<Value, WatcherError> {
    let mut req = client.post(rpc_url).json(&json!({
        "jsonrpc": "2.0",
        "id": "pd-custody-signer",
        "method": method,
        "params": params,
    }));
    if let Some((user, pass)) = basic_auth {
        req = req.basic_auth(user, Some(pass));
    }
    let resp: Value = req
        .send()
        .await
        .map_err(|e| WatcherError::Transport(format!("{method}: {e}")))?
        .error_for_status()
        .map_err(|e| WatcherError::Transport(format!("{method} status: {e}")))?
        .json()
        .await
        .map_err(|e| WatcherError::Transport(format!("{method} json: {e}")))?;

    if let Some(err) = resp.get("error").filter(|v| !v.is_null()) {
        return Err(WatcherError::RpcError(err.to_string()));
    }
    resp.get("result")
        .cloned()
        .ok_or_else(|| WatcherError::RpcError(format!("{method}: missing result")))
}

fn build_watcher_http_client() -> Result<reqwest::Client, WatcherError> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| WatcherError::Transport(format!("http client: {e}")))
}

/// Exact decimal BTC JSON value -> satoshis conversion (zero IEEE-754 float rounding error;
/// rejects negative, NaN, infinite, or > 21M BTC values!).
pub fn parse_btc_value_to_sats(val: &Value) -> Option<u64> {
    let raw = match val {
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.trim().to_string(),
        _ => return None,
    };
    if raw.is_empty() || raw.starts_with('-') {
        return None;
    }
    // Exact integer scientific-notation parsing (zero IEEE-754 f64 rounding error).
    let (mantissa, exp10): (&str, i32) = if let Some(pos) = raw.find(['e', 'E']) {
        let exp: i32 = raw[pos + 1..].parse().ok()?;
        if !(-32..=32).contains(&exp) {
            return None;
        }
        (&raw[..pos], exp)
    } else {
        (raw.as_str(), 0)
    };
    let mut parts = mantissa.split('.');
    let whole_str = parts.next()?;
    let frac_str = parts.next().unwrap_or("");
    if parts.next().is_some()
        || (whole_str.is_empty() && frac_str.is_empty())
        || !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    // Combine digits and compute effective shift in satoshis (10^8).
    let mut digits = format!("{whole_str}{frac_str}");
    let scale = 8i32.checked_add(exp10)?.checked_sub(frac_str.len() as i32)?;
    if scale < 0 {
        let drop = (-scale) as usize;
        if drop >= digits.len() {
            if digits.bytes().any(|b| b != b'0') {
                return None;
            }
            return Some(0);
        }
        let split_at = digits.len() - drop;
        if digits[split_at..].bytes().any(|b| b != b'0') {
            return None;
        }
        digits.truncate(split_at);
    } else {
        let trimmed = digits.trim_start_matches('0');
        if trimmed.is_empty() {
            return Some(0);
        }
        let max_len = 16usize; // 2_100_000_000_000_000 has 16 digits
        if trimmed.len().saturating_add(scale as usize) > max_len {
            return None;
        }
        digits = format!("{trimmed}{}", "0".repeat(scale as usize));
    }
    let trimmed = digits.trim_start_matches('0');
    let sats: u64 = if trimmed.is_empty() {
        0
    } else {
        trimmed.parse().ok()?
    };
    (sats <= 2_100_000_000_000_000).then_some(sats)
}

/// Canonicalize an L1 txid (exact 64 ASCII hex chars -> lowercase) so case/whitespace
/// variations cannot produce distinct `DepositAttestation::digest()` values for the same tx.
pub fn canonicalize_l1_txid(txid: &str) -> Result<String, WatcherError> {
    let trimmed = txid.trim();
    if trimmed.len() != 64 || !trimmed.is_ascii() || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(WatcherError::InvalidTxid(trimmed.to_string()));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Strictly validate a Bitcoin Taproot P2TR `scriptPubKey` (`5120` + 64 ASCII hex chars).
pub fn validate_p2tr_spk_hex(spk: &str) -> Result<String, WatcherError> {
    let trimmed = spk.trim().to_ascii_lowercase();
    if trimmed.len() != 68
        || !trimmed.starts_with("5120")
        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(WatcherError::InvalidScriptPubKey(spk.trim().to_string()));
    }
    Ok(trimmed)
}

/// Canonical Bitcoin `OP_RETURN` scriptPubKey (`6a20 || blake3(recipient_pq_addr)`)
/// binding an L1 Taproot deposit to a single Penumbra PQ recipient (prevents front-running).
pub fn btc_recipient_op_return_hex(recipient_pq_addr: &str) -> String {
    let tag = blake3_hash(
        b"penumbra2-btc-deposit-recipient-v1",
        recipient_pq_addr.trim().as_bytes(),
    );
    format!("6a20{}", hex::encode(tag))
}

/// Fail-closed target specifying what a Zcash deposit transaction MUST actually pay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ZcashDepositTarget {
    /// Transparent deposit paying ONLY to the exact pinned vault P2PKH/P2SH `scriptPubKey`
    /// plus an `OP_RETURN` commitment binding `recipient_pq_addr`.
    TransparentVaultSpk { vault_spk_hex: String },
    /// Shielded Orchard deposit verified against a decrypted note belonging to the vault's
    /// viewing key: `expected_cmx_hex` MUST appear in `tx.orchard.actions[*].cmx`,
    /// `decrypted_value_zat >= expected_amount_zat`, and `decrypted_memo_recipient` MUST match
    /// `recipient_pq_addr`.
    OrchardDecryptedNote {
        expected_cmx_hex: String,
        decrypted_value_zat: u64,
        decrypted_memo_recipient: String,
    },
}

/// Strictly validate a Zcash transparent vault `scriptPubKey` (P2PKH `76a914<40hex>88ac`
/// or P2SH `a914<40hex>87`).
pub fn validate_zec_vault_spk_hex(spk: &str) -> Result<String, WatcherError> {
    let trimmed = spk.trim().to_ascii_lowercase();
    let is_p2pkh = trimmed.len() == 50
        && trimmed.starts_with("76a914")
        && trimmed.ends_with("88ac")
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit());
    let is_p2sh = trimmed.len() == 46
        && trimmed.starts_with("a914")
        && trimmed.ends_with("87")
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit());
    if !is_p2pkh && !is_p2sh {
        return Err(WatcherError::InvalidScriptPubKey(spk.trim().to_string()));
    }
    Ok(trimmed)
}

/// Canonical per-recipient BIP-341 Taproot tweak commitment (`merkle_root`) binding a Bitcoin
/// Taproot deposit output directly to a single Penumbra PQ recipient without requiring `OP_RETURN`.
pub fn btc_recipient_taproot_merkle_root(recipient_pq_addr: &str) -> [u8; 32] {
    blake3_hash(
        b"penumbra2-btc-taproot-recipient-tweak-v1",
        recipient_pq_addr.trim().as_bytes(),
    )
}

/// Derive the unique per-recipient BIP-341 Taproot P2TR `scriptPubKey` (`5120<32B x-only pk>`)
/// by tweaking the committee `VerifyingKey` with `btc_recipient_taproot_merkle_root(recipient)`.
pub fn derive_btc_recipient_p2tr_spk_hex(
    committee_verifying_key: &frost_secp256k1_tr::VerifyingKey,
    recipient_pq_addr: &str,
) -> Result<String, WatcherError> {
    let clean_recip = recipient_pq_addr.trim();
    if clean_recip.is_empty() {
        return Err(WatcherError::InvalidScriptPubKey(
            "recipient_pq_addr must be non-empty".to_string(),
        ));
    }
    let merkle_root = btc_recipient_taproot_merkle_root(clean_recip);
    let pkg = frost_secp256k1_tr::keys::PublicKeyPackage::new(
        std::collections::BTreeMap::new(),
        *committee_verifying_key,
        None,
    );
    let tweaked = pkg.tweak(Some(&merkle_root));
    let bytes = tweaked
        .verifying_key()
        .serialize()
        .map_err(|e| WatcherError::InvalidScriptPubKey(format!("taproot tweak serialize: {e}")))?;
    if bytes.len() != 33 {
        return Err(WatcherError::InvalidScriptPubKey(format!(
            "unexpected tweaked Taproot key length: {}",
            bytes.len()
        )));
    }
    Ok(format!("5120{}", hex::encode(&bytes[1..33])))
}

pub fn zec_recipient_op_return_hex(recipient_pq_addr: &str) -> String {
    let tag = blake3_hash(
        b"penumbra2-zec-deposit-recipient-v1",
        recipient_pq_addr.trim().as_bytes(),
    );
    format!("6a20{}", hex::encode(tag))
}

/// Fail-closed Zcash deposit verification against a validator's own local `zebrad` RPC.
/// Requires an explicit [`ZcashDepositTarget`]:
/// - `OrchardDecryptedNote`: exact `cmx` present in `tx.orchard.actions`, `decrypted_value_zat >= expected_amount_zat`,
///   and `decrypted_memo_recipient == recipient_pq_addr`.
/// - `TransparentVaultSpk`: ONLY `vout`s paying the exact pinned vault P2PKH/P2SH `scriptPubKey`
///   summing to `>= expected_amount_zat`, PLUS an `OP_RETURN` recipient commitment.
pub async fn verify_zcash_deposit(
    rpc_url: &str,
    basic_auth: Option<(&str, &str)>,
    spec: &ZcashChainSpec,
    txid: &str,
    target: &ZcashDepositTarget,
    expected_amount_zat: u64,
    recipient_pq_addr: &str,
) -> Result<DepositAttestation, WatcherError> {
    let clean_recipient = recipient_pq_addr.trim();
    if clean_recipient.is_empty() || expected_amount_zat == 0 {
        return Err(WatcherError::OutputMismatch { expected: 1, got: 0 });
    }
    let canon_txid = canonicalize_l1_txid(txid)?;
    let txid = canon_txid.as_str();
    let client = build_watcher_http_client()?;

    // 1. Check network, IBD state & consensus branch ID
    let info = json_rpc(&client, rpc_url, basic_auth, "getblockchaininfo", json!([])).await?;
    if info
        .get("initialblockdownload")
        .and_then(|v| v.as_bool())
        .unwrap_or(true)
    {
        return Err(WatcherError::NodeInIbd);
    }
    let chain = info
        .get("chain")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    if chain != spec.expected_chain {
        return Err(WatcherError::WrongNetwork {
            expected: spec.expected_chain.clone(),
            got: chain,
        });
    }
    let branch_id = info
        .pointer("/consensus/chaintip")
        .and_then(|v| v.as_str())
        .or_else(|| info.pointer("/consensus/nextblock").and_then(|v| v.as_str()))
        .unwrap_or_default()
        .to_lowercase();
    if !spec
        .allowed_branch_ids
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&branch_id))
    {
        return Err(WatcherError::DisallowedBranchId { got: branch_id });
    }

    // 2. Pin exact Zcash mainnet block 0 genesis hash (kills testnet & spoofed forks!)
    let genesis = json_rpc(&client, rpc_url, basic_auth, "getblockhash", json!([0]))
        .await?
        .as_str()
        .unwrap_or_default()
        .to_lowercase();
    if genesis != spec.genesis_hash.to_lowercase() {
        return Err(WatcherError::GenesisHashMismatch {
            expected: spec.genesis_hash.clone(),
            got: genesis,
        });
    }

    // 3. Fetch tx & verify confirmation depth + active heaviest-PoW block header
    let tx = json_rpc(
        &client,
        rpc_url,
        basic_auth,
        "getrawtransaction",
        json!([txid, 1]),
    )
    .await?;
    let tx_confs = tx.get("confirmations").and_then(|v| v.as_i64()).unwrap_or(0);
    if tx_confs < spec.min_confirmations {
        return Err(WatcherError::InsufficientConfirmations {
            needed: spec.min_confirmations,
            got: tx_confs,
        });
    }
    let tx_branch = tx
        .get("consensusbranchid")
        .and_then(|v| v.as_str())
        .ok_or_else(|| WatcherError::DisallowedBranchId {
            got: "missing".to_string(),
        })?;
    if !spec
        .allowed_branch_ids
        .iter()
        .any(|a| a.eq_ignore_ascii_case(tx_branch))
    {
        return Err(WatcherError::DisallowedBranchId {
            got: tx_branch.to_string(),
        });
    }
    let block_hash = tx
        .get("blockhash")
        .and_then(|v| v.as_str())
        .ok_or(WatcherError::InsufficientConfirmations {
            needed: spec.min_confirmations,
            got: 0,
        })?
        .to_string();

    // Cross-check `getblockheader` to confirm the block is on the node's active main chain!
    let hdr = json_rpc(
        &client,
        rpc_url,
        basic_auth,
        "getblockheader",
        json!([block_hash, true]),
    )
    .await?;
    let hdr_confs = hdr.get("confirmations").and_then(|v| v.as_i64()).unwrap_or(-1);
    if hdr_confs < spec.min_confirmations {
        return Err(WatcherError::InsufficientConfirmations {
            needed: spec.min_confirmations,
            got: hdr_confs,
        });
    }

    // 4. Fail-closed verification against the explicit deposit target (never sum arbitrary vouts!).
    let attested_amount = match target {
        ZcashDepositTarget::OrchardDecryptedNote {
            expected_cmx_hex,
            decrypted_value_zat,
            decrypted_memo_recipient,
        } => {
            let want_cmx = expected_cmx_hex.trim().to_ascii_lowercase();
            if want_cmx.len() != 64
                || !want_cmx.is_ascii()
                || !want_cmx.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(WatcherError::InvalidScriptPubKey(
                    expected_cmx_hex.trim().to_string(),
                ));
            }
            let has_matching_cmx = tx
                .pointer("/orchard/actions")
                .and_then(|v| v.as_array())
                .is_some_and(|actions| {
                    actions.iter().any(|act| {
                        act.get("cmx")
                            .and_then(|v| v.as_str())
                            .is_some_and(|c| c.trim().eq_ignore_ascii_case(&want_cmx))
                    })
                });
            if !has_matching_cmx || decrypted_memo_recipient.trim() != clean_recipient {
                return Err(WatcherError::OutputMismatch {
                    expected: expected_amount_zat,
                    got: 0,
                });
            }
            if *decrypted_value_zat < expected_amount_zat {
                return Err(WatcherError::OutputMismatch {
                    expected: expected_amount_zat,
                    got: *decrypted_value_zat,
                });
            }
            *decrypted_value_zat
        }
        ZcashDepositTarget::TransparentVaultSpk { vault_spk_hex } => {
            let expected_vault_spk = validate_zec_vault_spk_hex(vault_spk_hex)?;
            let zec_recip_spk = zec_recipient_op_return_hex(clean_recipient);
            let mut has_zec_recip_commit = false;
            let mut op_return_count = 0usize;
            let mut paid_sats = 0u64;
            if let Some(vouts) = tx.get("vout").and_then(|v| v.as_array()) {
                for vout in vouts {
                    let spk = vout
                        .pointer("/scriptPubKey/hex")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    if spk.starts_with("6a") {
                        op_return_count += 1;
                    }
                    if spk == expected_vault_spk {
                        if let Some(sats) = vout.get("value").and_then(parse_btc_value_to_sats) {
                            paid_sats =
                                paid_sats.checked_add(sats).ok_or(WatcherError::OutputMismatch {
                                    expected: expected_amount_zat,
                                    got: u64::MAX,
                                })?;
                        }
                    } else if spk == zec_recip_spk {
                        has_zec_recip_commit = true;
                    }
                }
            }
            if op_return_count != 1 || !has_zec_recip_commit {
                return Err(WatcherError::OutputMismatch {
                    expected: expected_amount_zat,
                    got: 0,
                });
            }
            if paid_sats < expected_amount_zat {
                return Err(WatcherError::OutputMismatch {
                    expected: expected_amount_zat,
                    got: paid_sats,
                });
            }
            paid_sats
        }
    };

    Ok(DepositAttestation {
        chain_tag: "zcash-orchard".to_string(),
        genesis_hash: genesis,
        branch_id,
        block_hash,
        confirmations: hdr_confs,
        txid: txid.to_string(),
        amount: attested_amount,
        recipient_pq_addr: clean_recipient.to_string(),
    })
}

/// Fail-closed Bitcoin Taproot (P2TR) deposit verification against a validator's own local `bitcoind`.
pub async fn verify_bitcoin_deposit(
    rpc_url: &str,
    basic_auth: Option<(&str, &str)>,
    spec: &BitcoinChainSpec,
    txid: &str,
    expected_p2tr_spk_hex: &str,
    expected_amount_sats: u64,
    recipient_pq_addr: &str,
) -> Result<DepositAttestation, WatcherError> {
    let clean_recipient = recipient_pq_addr.trim();
    if clean_recipient.is_empty() || expected_amount_sats == 0 {
        return Err(WatcherError::OutputMismatch { expected: 1, got: 0 });
    }
    let canon_txid = canonicalize_l1_txid(txid)?;
    let txid = canon_txid.as_str();
    let expected_spk = validate_p2tr_spk_hex(expected_p2tr_spk_hex)?;
    verify_bitcoin_deposit_inner(
        rpc_url,
        basic_auth,
        spec,
        txid,
        &expected_spk,
        expected_amount_sats,
        clean_recipient,
        true,
    )
    .await
}

/// Fail-closed Bitcoin Taproot deposit verification bound directly to `recipient_pq_addr`
/// via the per-recipient BIP-341 Taproot tweak (`derive_btc_recipient_p2tr_spk_hex`).
/// Does NOT require an `OP_RETURN` output because the tweaked P2TR output key itself commits
/// to `recipient_pq_addr`.
pub async fn verify_bitcoin_tweaked_deposit(
    rpc_url: &str,
    basic_auth: Option<(&str, &str)>,
    spec: &BitcoinChainSpec,
    txid: &str,
    committee_verifying_key: &frost_secp256k1_tr::VerifyingKey,
    expected_amount_sats: u64,
    recipient_pq_addr: &str,
) -> Result<DepositAttestation, WatcherError> {
    let clean_recipient = recipient_pq_addr.trim();
    if clean_recipient.is_empty() || expected_amount_sats == 0 {
        return Err(WatcherError::OutputMismatch { expected: 1, got: 0 });
    }
    let canon_txid = canonicalize_l1_txid(txid)?;
    let txid = canon_txid.as_str();
    let expected_spk = derive_btc_recipient_p2tr_spk_hex(committee_verifying_key, clean_recipient)?;
    verify_bitcoin_deposit_inner(
        rpc_url,
        basic_auth,
        spec,
        txid,
        &expected_spk,
        expected_amount_sats,
        clean_recipient,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn verify_bitcoin_deposit_inner(
    rpc_url: &str,
    basic_auth: Option<(&str, &str)>,
    spec: &BitcoinChainSpec,
    txid: &str,
    expected_spk: &str,
    expected_amount_sats: u64,
    clean_recipient: &str,
    require_op_return: bool,
) -> Result<DepositAttestation, WatcherError> {
    let client = build_watcher_http_client()?;

    // 1. Verify mainnet & not in IBD
    let info = json_rpc(&client, rpc_url, basic_auth, "getblockchaininfo", json!([])).await?;
    let chain = info
        .get("chain")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    if chain != spec.expected_chain {
        return Err(WatcherError::WrongNetwork {
            expected: spec.expected_chain.clone(),
            got: chain,
        });
    }
    if info
        .get("initialblockdownload")
        .and_then(|v| v.as_bool())
        .unwrap_or(true)
    {
        return Err(WatcherError::NodeInIbd);
    }

    // 2. Pin exact Bitcoin mainnet genesis hash
    let genesis = json_rpc(&client, rpc_url, basic_auth, "getblockhash", json!([0]))
        .await?
        .as_str()
        .unwrap_or_default()
        .to_lowercase();
    if genesis != spec.genesis_hash.to_lowercase() {
        return Err(WatcherError::GenesisHashMismatch {
            expected: spec.genesis_hash.clone(),
            got: genesis,
        });
    }

    // 3. Fetch tx & verify confirmation depth + exact P2TR Taproot escrow scriptPubKey output
    let tx = json_rpc(
        &client,
        rpc_url,
        basic_auth,
        "getrawtransaction",
        json!([txid, true]),
    )
    .await?;
    let tx_confs = tx.get("confirmations").and_then(|v| v.as_i64()).unwrap_or(0);
    if tx_confs < spec.min_confirmations {
        return Err(WatcherError::InsufficientConfirmations {
            needed: spec.min_confirmations,
            got: tx_confs,
        });
    }
    let block_hash = tx
        .get("blockhash")
        .and_then(|v| v.as_str())
        .ok_or(WatcherError::InsufficientConfirmations {
            needed: spec.min_confirmations,
            got: 0,
        })?
        .to_string();

    let hdr = json_rpc(
        &client,
        rpc_url,
        basic_auth,
        "getblockheader",
        json!([block_hash, true]),
    )
    .await?;
    let hdr_confs = hdr.get("confirmations").and_then(|v| v.as_i64()).unwrap_or(-1);
    if hdr_confs < spec.min_confirmations {
        return Err(WatcherError::InsufficientConfirmations {
            needed: spec.min_confirmations,
            got: hdr_confs,
        });
    }

    // Sum satoshis paid to the exact Taproot committee scriptPubKey (`5120<32B x-only pk>`)
    // AND require an `OP_RETURN` recipient commitment (`6a20<blake3(recipient_pq_addr)>`) to prevent front-running.
    let expected_recip_op_return = btc_recipient_op_return_hex(clean_recipient);
    let mut paid_sats = 0u64;
    let mut has_recipient_commit = !require_op_return;
    let mut op_return_count = 0usize;
    if let Some(vouts) = tx.get("vout").and_then(|v| v.as_array()) {
        for vout in vouts {
            let spk = vout
                .pointer("/scriptPubKey/hex")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_lowercase();
            if spk.starts_with("6a") {
                op_return_count += 1;
            }
            if spk == expected_spk {
                if let Some(sats) = vout.get("value").and_then(parse_btc_value_to_sats) {
                    paid_sats = paid_sats.checked_add(sats).ok_or(WatcherError::OutputMismatch {
                        expected: expected_amount_sats,
                        got: u64::MAX,
                    })?;
                }
            } else if require_op_return && spk == expected_recip_op_return {
                has_recipient_commit = true;
            }
        }
    }
    if require_op_return && (op_return_count != 1 || !has_recipient_commit) {
        return Err(WatcherError::OutputMismatch {
            expected: expected_amount_sats,
            got: 0,
        });
    }
    if paid_sats < expected_amount_sats {
        return Err(WatcherError::OutputMismatch {
            expected: expected_amount_sats,
            got: paid_sats,
        });
    }

    Ok(DepositAttestation {
        chain_tag: "bitcoin-taproot".to_string(),
        genesis_hash: genesis,
        branch_id: "bip341-taproot".to_string(),
        block_hash,
        confirmations: hdr_confs,
        txid: txid.to_string(),
        amount: paid_sats,
        recipient_pq_addr: clean_recipient.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simplex::SimplexValidatorNode;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_rpc(responder: impl Fn(&str, &Value) -> Value + Send + Sync + 'static) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let responder = std::sync::Arc::new(responder);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let r = responder.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    let body = req_str.split("\r\n\r\n").nth(1).unwrap_or("{}");
                    let parsed: Value = serde_json::from_str(body).unwrap_or(json!({}));
                    let method = parsed.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    let params = parsed.get("params").cloned().unwrap_or(json!([]));
                    let result = r(method, &params);
                    let resp_body = json!({"jsonrpc":"2.0","id":"1","result":result,"error":null}).to_string();
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = stream.write_all(http.as_bytes()).await;
                });
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn test_zcash_and_bitcoin_fail_closed_deposit_watcher_and_5_of_7_quorum() {
        let zec_spec = ZcashChainSpec::mainnet(24);
        let btc_spec = BitcoinChainSpec::mainnet(6);

        // 1. Valid Zcash mainnet zebrad (NU8 branch 42e13092, 30 confs, verified Orchard note cmx + memo)
        let alice_cmx = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
        let wrong_cmx = "ffeeddccbbaa00998877665544332211ffeeddccbbaa00998877665544332211";
        let good_zec_rpc = spawn_mock_rpc(move |m, _| match m {
            "getblockchaininfo" => json!({"chain": "main", "initialblockdownload": false, "consensus": {"chaintip": "42e13092"}}),
            "getblockhash" => json!(ZCASH_MAINNET_GENESIS),
            "getrawtransaction" => json!({
                "confirmations": 30,
                "blockhash": "0000aa",
                "consensusbranchid": "42e13092",
                "orchard": {
                    "actions": [{"cmx": alice_cmx, "cv": "00"}],
                    "valueBalanceZat": -50_000
                }
            }),
            "getblockheader" => json!({"confirmations": 30}),
            _ => json!(null),
        })
        .await;
        let zec_txid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let alice_orchard_target = ZcashDepositTarget::OrchardDecryptedNote {
            expected_cmx_hex: alice_cmx.to_string(),
            decrypted_value_zat: 50_000,
            decrypted_memo_recipient: "penumbra2_alice".to_string(),
        };
        let att = verify_zcash_deposit(
            &good_zec_rpc,
            None,
            &zec_spec,
            zec_txid,
            &alice_orchard_target,
            50_000,
            "penumbra2_alice",
        )
        .await
        .expect("valid mainnet ZEC Orchard note deposit must pass");
        assert_eq!(att.confirmations, 30);
        // Confirmations is a moving counter and MUST NOT alter the attestation digest!
        let mut att_later = att.clone();
        att_later.confirmations = 45;
        assert_eq!(att_later.digest(), att.digest());
        // Uppercase vs lowercase txid canonicalize identically (blocks replay via casing)
        let att_upper = verify_zcash_deposit(
            &good_zec_rpc,
            None,
            &zec_spec,
            &zec_txid.to_uppercase(),
            &alice_orchard_target,
            50_000,
            "penumbra2_alice",
        )
        .await
        .expect("uppercase txid must canonicalize");
        assert_eq!(att_upper.digest(), att.digest());
        // Underpaid decrypted note MUST fail closed!
        assert!(matches!(
            verify_zcash_deposit(
                &good_zec_rpc,
                None,
                &zec_spec,
                zec_txid,
                &alice_orchard_target,
                50_001,
                "penumbra2_alice",
            )
            .await,
            Err(WatcherError::OutputMismatch { .. })
        ));
        // Wrong cmx (stranger Orchard tx) MUST fail closed!
        let stranger_cmx_target = ZcashDepositTarget::OrchardDecryptedNote {
            expected_cmx_hex: wrong_cmx.to_string(),
            decrypted_value_zat: 50_000,
            decrypted_memo_recipient: "penumbra2_alice".to_string(),
        };
        assert!(matches!(
            verify_zcash_deposit(
                &good_zec_rpc,
                None,
                &zec_spec,
                zec_txid,
                &stranger_cmx_target,
                50_000,
                "penumbra2_alice",
            )
            .await,
            Err(WatcherError::OutputMismatch { .. })
        ));
        // Attacker front-running memo recipient MUST fail closed!
        assert!(matches!(
            verify_zcash_deposit(
                &good_zec_rpc,
                None,
                &zec_spec,
                zec_txid,
                &alice_orchard_target,
                50_000,
                "penumbra2_attacker",
            )
            .await,
            Err(WatcherError::OutputMismatch { .. })
        ));
        // Arbitrary confirmed tx with zero Orchard actions and no vault vout MUST fail closed!
        let empty_zec_rpc = spawn_mock_rpc(|m, _| match m {
            "getblockchaininfo" => json!({"chain": "main", "initialblockdownload": false, "consensus": {"chaintip": "42e13092"}}),
            "getblockhash" => json!(ZCASH_MAINNET_GENESIS),
            "getrawtransaction" => json!({"confirmations": 30, "blockhash": "0000aa", "consensusbranchid": "42e13092"}),
            "getblockheader" => json!({"confirmations": 30}),
            _ => json!(null),
        })
        .await;
        assert!(matches!(
            verify_zcash_deposit(
                &empty_zec_rpc,
                None,
                &zec_spec,
                zec_txid,
                &alice_orchard_target,
                50_000,
                "penumbra2_alice",
            )
            .await,
            Err(WatcherError::OutputMismatch { .. })
        ));
        assert!(matches!(
            verify_zcash_deposit(
                &good_zec_rpc,
                None,
                &zec_spec,
                "not-a-txid",
                &alice_orchard_target,
                50_000,
                "penumbra2_alice",
            )
            .await,
            Err(WatcherError::InvalidTxid(_))
        ));

        // 1b. Transparent Zcash vault SPK check: only exact vault SPK + matching OP_RETURN passes!
        let zec_vault_spk = "76a9140123456789abcdef0123456789abcdef0123456788ac";
        let zec_stranger_spk = "76a914deadbeefdeadbeefdeadbeefdeadbeefdeadbeef88ac";
        let zec_recip_spk = zec_recipient_op_return_hex("penumbra2_alice");
        let zec_t_target = ZcashDepositTarget::TransparentVaultSpk {
            vault_spk_hex: zec_vault_spk.to_string(),
        };
        let zec_t_rpc = spawn_mock_rpc(move |m, _| match m {
            "getblockchaininfo" => json!({"chain": "main", "initialblockdownload": false, "consensus": {"chaintip": "42e13092"}}),
            "getblockhash" => json!(ZCASH_MAINNET_GENESIS),
            "getrawtransaction" => json!({
                "confirmations": 30,
                "blockhash": "0000bb",
                "consensusbranchid": "42e13092",
                "vout": [
                    {"value": 0.005, "scriptPubKey": {"hex": zec_vault_spk}},
                    {"value": 0.0, "scriptPubKey": {"hex": zec_recip_spk}}
                ]
            }),
            "getblockheader" => json!({"confirmations": 30}),
            _ => json!(null),
        })
        .await;
        let tatt = verify_zcash_deposit(
            &zec_t_rpc,
            None,
            &zec_spec,
            zec_txid,
            &zec_t_target,
            500_000,
            "penumbra2_alice",
        )
        .await
        .expect("valid transparent ZEC vault deposit must pass");
        assert_eq!(tatt.amount, 500_000);
        // Wrong OP_RETURN recipient MUST fail closed!
        assert!(matches!(
            verify_zcash_deposit(
                &zec_t_rpc,
                None,
                &zec_spec,
                zec_txid,
                &zec_t_target,
                500_000,
                "penumbra2_attacker",
            )
            .await,
            Err(WatcherError::OutputMismatch { .. })
        ));
        // Stranger vout paying another address + valid OP_RETURN MUST fail closed!
        let zec_stranger_target = ZcashDepositTarget::TransparentVaultSpk {
            vault_spk_hex: zec_stranger_spk.to_string(),
        };
        assert!(matches!(
            verify_zcash_deposit(
                &zec_t_rpc,
                None,
                &zec_spec,
                zec_txid,
                &zec_stranger_target,
                500_000,
                "penumbra2_alice",
            )
            .await,
            Err(WatcherError::OutputMismatch { .. })
        ));

        // 5-of-7 PQ validator quorum over the verified Zcash deposit attestation!
        let mut nodes: Vec<SimplexValidatorNode> = (0..7)
            .map(|i| SimplexValidatorNode::new(i, [0x20u8 + i as u8; 32], 0, 2))
            .collect();
        let ids: Vec<ValidatorIdentity> = nodes.iter().map(|n| n.public_identity()).collect();
        let digest = att.digest();
        let mut sigs = Vec::new();
        for i in 0..5 {
            sigs.push((i, nodes[i].sign_notarize_digest(0, &digest)));
        }
        let qcert = DepositQuorumCert {
            attestation: att.clone(),
            view: 0,
            signatures: sigs,
        };
        verify_deposit_quorum(&qcert, &ids).expect("5-of-7 PQ mint quorum must verify");

        // Exact stake-weighted PQ mint quorum: 7 validators with stakes [35, 25, 15, 10, 8, 5, 2] = 100 total
        // Quorum requires >= 67 stake.
        // Coalition of 5 small validators (indices 2..7) has 15+10+8+5+2 = 40 stake -> MUST BE REJECTED!
        // Coalition of 3 large validators (indices 0,1,2) has 35+25+15 = 75 stake -> MUST SUCCEED!
        let stakes = [35u64, 25, 15, 10, 8, 5, 2];
        let weighted_ids: Vec<ValidatorIdentity> = ids
            .iter()
            .zip(stakes.iter())
            .map(|(v, &w)| v.clone().with_voting_power(w))
            .collect();
        let small_sigs: Vec<(usize, NotarizeVote)> = (2..7)
            .map(|i| (i, nodes[i].sign_notarize_digest(0, &digest)))
            .collect();
        assert!(matches!(
            verify_deposit_quorum(
                &DepositQuorumCert {
                    attestation: att.clone(),
                    view: 0,
                    signatures: small_sigs,
                },
                &weighted_ids,
            ),
            Err(WatcherError::InsufficientQuorum { needed: 67, got: 40 })
        ));
        let large_sigs: Vec<(usize, NotarizeVote)> = (0..3)
            .map(|i| (i, nodes[i].sign_notarize_digest(0, &digest)))
            .collect();
        verify_deposit_quorum(
            &DepositQuorumCert {
                attestation: att,
                view: 0,
                signatures: large_sigs,
            },
            &weighted_ids,
        )
        .expect("75% stake coalition (3 validators) must satisfy >2/3 stake-weighted mint quorum");

        // 2. Zcash TESTNET node MUST be rejected!
        let testnet_zec_rpc = spawn_mock_rpc(|m, _| match m {
            "getblockchaininfo" => json!({"chain": "test", "initialblockdownload": false, "consensus": {"chaintip": "37519621"}}),
            "getblockhash" => json!("05a60a92d99d85997cce3b87616c089f6124d7342af37106edc76126334a2c38"),
            _ => json!(null),
        })
        .await;
        assert!(matches!(
            verify_zcash_deposit(&testnet_zec_rpc, None, &zec_spec, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", &alice_orchard_target, 50_000, "penumbra2_alice").await,
            Err(WatcherError::WrongNetwork { .. })
        ));

        // 3. Spoofed fork claiming chain="main" with wrong genesis hash MUST be rejected!
        let fork_zec_rpc = spawn_mock_rpc(|m, _| match m {
            "getblockchaininfo" => json!({"chain": "main", "initialblockdownload": false, "consensus": {"chaintip": "42e13092"}}),
            "getblockhash" => json!("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
            _ => json!(null),
        })
        .await;
        assert!(matches!(
            verify_zcash_deposit(&fork_zec_rpc, None, &zec_spec, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", &alice_orchard_target, 50_000, "penumbra2_alice").await,
            Err(WatcherError::GenesisHashMismatch { .. })
        ));

        // 4. Side-fork / reorged block (getblockheader returns confirmations = -1) MUST be rejected!
        let reorg_zec_rpc = spawn_mock_rpc(|m, _| match m {
            "getblockchaininfo" => json!({"chain": "main", "initialblockdownload": false, "consensus": {"chaintip": "42e13092"}}),
            "getblockhash" => json!(ZCASH_MAINNET_GENESIS),
            "getrawtransaction" => json!({"confirmations": 30, "blockhash": "0000stale", "consensusbranchid": "42e13092"}),
            "getblockheader" => json!({"confirmations": -1}),
            _ => json!(null),
        })
        .await;
        assert!(matches!(
            verify_zcash_deposit(&reorg_zec_rpc, None, &zec_spec, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", &alice_orchard_target, 50_000, "penumbra2_alice").await,
            Err(WatcherError::InsufficientConfirmations { .. })
        ));

        // 4b. Missing consensusbranchid on getrawtransaction MUST fail closed!
        let no_branch_zec_rpc = spawn_mock_rpc(|m, _| match m {
            "getblockchaininfo" => json!({"chain": "main", "initialblockdownload": false, "consensus": {"chaintip": "42e13092"}}),
            "getblockhash" => json!(ZCASH_MAINNET_GENESIS),
            "getrawtransaction" => json!({"confirmations": 30, "blockhash": "0000aa"}),
            _ => json!(null),
        })
        .await;
        assert!(matches!(
            verify_zcash_deposit(&no_branch_zec_rpc, None, &zec_spec, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", &alice_orchard_target, 50_000, "penumbra2_alice").await,
            Err(WatcherError::DisallowedBranchId { .. })
        ));

        // 5. Valid Bitcoin mainnet Taproot P2TR deposit (6 confs, exact 5120... scriptPubKey + OP_RETURN recipient)
        let spk = "5120aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let btc_recip_spk = btc_recipient_op_return_hex("penumbra2_alice");
        let btc_txid = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let good_btc_rpc = spawn_mock_rpc(move |m, _| match m {
            "getblockchaininfo" => json!({"chain": "main", "initialblockdownload": false}),
            "getblockhash" => json!(BITCOIN_MAINNET_GENESIS),
            "getrawtransaction" => json!({
                "confirmations": 6,
                "blockhash": "00000000000000000001abc",
                "vout": [
                    {"value": 0.005, "scriptPubKey": {"hex": spk}},
                    {"value": 0.0, "scriptPubKey": {"hex": btc_recip_spk}}
                ]
            }),
            "getblockheader" => json!({"confirmations": 6}),
            _ => json!(null),
        })
        .await;
        let batt = verify_bitcoin_deposit(&good_btc_rpc, None, &btc_spec, btc_txid, spk, 500_000, "penumbra2_alice")
            .await
            .expect("valid mainnet BTC P2TR deposit must pass");
        assert_eq!(batt.amount, 500_000);

        // Front-running attempt with different recipient_pq_addr MUST be rejected!
        assert!(matches!(
            verify_bitcoin_deposit(&good_btc_rpc, None, &btc_spec, btc_txid, spk, 500_000, "penumbra2_attacker").await,
            Err(WatcherError::OutputMismatch { .. })
        ));

        // Empty or malformed P2TR scriptPubKey MUST be rejected!
        assert!(matches!(
            verify_bitcoin_deposit(&good_btc_rpc, None, &btc_spec, btc_txid, "", 500_000, "penumbra2_alice").await,
            Err(WatcherError::InvalidScriptPubKey(_))
        ));

        // Wrong P2TR output MUST be rejected!
        assert!(matches!(
            verify_bitcoin_deposit(
                &good_btc_rpc,
                None,
                &btc_spec,
                btc_txid,
                "5120bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                500_000,
                "penumbra2_alice"
            )
            .await,
            Err(WatcherError::OutputMismatch { .. })
        ));

        // 6. Per-recipient BIP-341 Taproot tweak binding (no OP_RETURN needed!)
        let committee = crate::custody::BitcoinTaprootCommittee::run_dkg(0, 5, 7)
            .expect("bitcoin taproot DKG");
        let committee_vk = committee.pubkeys.verifying_key();
        let alice_tweaked_spk = derive_btc_recipient_p2tr_spk_hex(committee_vk, "penumbra2_alice")
            .expect("alice tweaked spk");
        let attacker_tweaked_spk =
            derive_btc_recipient_p2tr_spk_hex(committee_vk, "penumbra2_attacker")
                .expect("attacker tweaked spk");
        assert_ne!(alice_tweaked_spk, attacker_tweaked_spk);
        let tweaked_btc_rpc = spawn_mock_rpc(move |m, _| match m {
            "getblockchaininfo" => json!({"chain": "main", "initialblockdownload": false}),
            "getblockhash" => json!(BITCOIN_MAINNET_GENESIS),
            "getrawtransaction" => json!({
                "confirmations": 6,
                "blockhash": "00000000000000000001def",
                "vout": [
                    {"value": 0.005, "scriptPubKey": {"hex": alice_tweaked_spk}}
                ]
            }),
            "getblockheader" => json!({"confirmations": 6}),
            _ => json!(null),
        })
        .await;
        let tw_att = verify_bitcoin_tweaked_deposit(
            &tweaked_btc_rpc,
            None,
            &btc_spec,
            btc_txid,
            committee_vk,
            500_000,
            "penumbra2_alice",
        )
        .await
        .expect("tweaked BTC deposit must pass for exact recipient");
        assert_eq!(tw_att.amount, 500_000);
        // Claiming Alice's tweaked Taproot output for attacker MUST fail closed!
        assert!(matches!(
            verify_bitcoin_tweaked_deposit(
                &tweaked_btc_rpc,
                None,
                &btc_spec,
                btc_txid,
                committee_vk,
                500_000,
                "penumbra2_attacker",
            )
            .await,
            Err(WatcherError::OutputMismatch { .. })
        ));
    }

    #[test]
    fn parse_btc_value_to_sats_uses_exact_integer_sci_notation() {
        assert_eq!(parse_btc_value_to_sats(&json!("1e-8")), Some(1));
        assert_eq!(parse_btc_value_to_sats(&json!("2.5e-7")), Some(25));
        assert_eq!(parse_btc_value_to_sats(&json!("1.23e2")), Some(12_300_000_000));
        assert_eq!(parse_btc_value_to_sats(&json!("1e-9")), None);
        assert_eq!(parse_btc_value_to_sats(&json!("2.1e7")), Some(2_100_000_000_000_000));
        assert_eq!(parse_btc_value_to_sats(&json!("2.10000001e7")), None);
    }
}
