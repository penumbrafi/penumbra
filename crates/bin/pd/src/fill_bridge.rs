//! Standalone permissionless intent-filler daemon (`pd fill-bridge`).
//!
//! Watches `GET /bridge/fast/intents?status=open` on a Penumbra v2 node, independently verifies
//! each matching `ShieldedDeposit` / `ShieldedDepositV2` transaction on the source EVM chain
//! (Ethereum Sepolia `11155111`, Arbitrum Sepolia `421614`, or Base Sepolia `84532`) using the
//! filler's own RPC, and submits a **real Ligerito HVZK `PqTransaction`** moving the filler's
//! own shielded funds to the depositor for a fee bounded by `min(fee_bps, intent.max_fee_bps)`.
//!
//! Zero validator trust: consensus never mints unbacked assets. The filler is repaid later when
//! the canonical offline cryptographic light client proves the deposit.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use penumbra_consensus_simplex::eth_mpt::shielded_deposit_v2_topic0;
use penumbra_consensus_simplex::evm_bridge::{
    canonical_evm_asset_denom, scale_raw_amount_to_micro,
};
use penumbra_consensus_simplex::fast_bridge::{
    sha256_recipient, FastBridgeIntentView, PROTOCOL_MAX_FAST_FEE_BPS,
};
use penumbra_pq_pool::{
    asset_id_from_denom, blake3_hash, DaMemoTier, MerklePath, PqAddress, PqEncryptedMemo, PqNote,
    PqSpendKey, PqTransactionPlan, PqTxProver, SecurityProfile, SpendPlan,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::relay_evm::{fetch_json, fetch_json_rpc, hex_to_bytes, hex_to_u64};

pub const DEFAULT_VAULT_V2: &str = "0x982494c173b3482821d8b2e845f044704d24fb57";

#[derive(Clone, Debug)]
pub struct FillBridgeOptions {
    pub pd_rpc: String,
    pub eth_rpc: String,
    pub arb_rpc: String,
    pub base_rpc: String,
    pub vault_address: String,
    pub seed_file: PathBuf,
    pub fee_bps: u16,
    pub min_confirmations: u64,
    pub max_fill_micro: u64,
    pub poll_secs: u64,
    pub qrom: bool,
    pub once: bool,
}

impl Default for FillBridgeOptions {
    fn default() -> Self {
        Self {
            pd_rpc: "http://127.0.0.1:26657".to_string(),
            eth_rpc: "https://ethereum-sepolia-rpc.publicnode.com".to_string(),
            arb_rpc: "https://sepolia-rollup.arbitrum.io/rpc".to_string(),
            base_rpc: "https://base-sepolia-rpc.publicnode.com".to_string(),
            vault_address: DEFAULT_VAULT_V2.to_string(),
            seed_file: PathBuf::from("/opt/penumbra2/filler.seed"),
            fee_bps: 10,
            min_confirmations: 2,
            max_fill_micro: 500_000,
            poll_secs: 5,
            qrom: false,
            once: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct EncryptedNotePayload {
    denom: String,
    note_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredFillerNote {
    position: u64,
    denom: String,
    note_hex: String,
    amount: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct FillerState {
    #[serde(default)]
    last_scanned_pos: u64,
    #[serde(default)]
    notes: BTreeMap<u64, StoredFillerNote>,
    #[serde(default)]
    spent_positions: BTreeSet<u64>,
    #[serde(default)]
    attempted_intents: BTreeSet<String>,
}

impl FillerState {
    fn load(path: &Path) -> Self {
        #[cfg(unix)]
        if let Ok(meta) = std::fs::metadata(path) {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = meta.permissions().mode();
            if (mode & 0o077) != 0 {
                panic!(
                    "filler state {} has insecure permissions {:04o}; expected 0600",
                    path.display(),
                    mode & 0o777
                );
            }
        }
        match std::fs::read_to_string(path) {
            Ok(s) => serde_json::from_str(&s).unwrap_or_else(|e| {
                panic!("failed to parse filler state {}: {e}", path.display());
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(e) => panic!("failed to read filler state {}: {e}", path.display()),
        }
    }

    fn save(&self, path: &Path) -> Result<()> {
        use std::io::Write as _;
        static SAVE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(self)?;
        let seq = SAVE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = path.with_extension(format!("json.{}.{}.tmp", std::process::id(), seq));
        let res = (|| -> Result<()> {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp, path)?;
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                if let Ok(dir) = std::fs::File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
            Ok(())
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        res
    }

    fn balances(&self) -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        for (pos, n) in &self.notes {
            if !self.spent_positions.contains(pos) {
                *out.entry(n.denom.clone()).or_insert(0) += n.amount;
            }
        }
        out
    }
}

fn address_memo_key(addr: &PqAddress) -> [u8; 32] {
    blake3_hash(b"penumbra2-p2p-note-memo-v1", &addr.to_bytes())
}

fn encrypt_note_memo(key: &[u8; 32], denom: &str, note: &PqNote) -> Result<String> {
    let note_raw = postcard::to_allocvec(note).map_err(|e| anyhow::anyhow!("encode note: {e:?}"))?;
    let payload = serde_json::to_vec(&EncryptedNotePayload {
        denom: denom.to_string(),
        note_hex: hex::encode(note_raw),
    })?;
    let cm = note.commitment();
    let memo = PqEncryptedMemo::encrypt(key, DaMemoTier::Standard512, &payload, &cm)
        .map_err(|e| anyhow::anyhow!("encrypt memo: {e}"))?;
    let bytes = postcard::to_allocvec(&memo).map_err(|e| anyhow::anyhow!("encode memo: {e:?}"))?;
    Ok(hex::encode(bytes))
}

fn load_or_create_seed(path: &Path) -> Result<[u8; 32]> {
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const O_NOFOLLOW: i32 = 0o400000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        const O_NOFOLLOW: i32 = 0x0100;
        opts.custom_flags(O_NOFOLLOW);
    }
    match opts.open(path) {
        Ok(mut file) => {
            let meta = file
                .metadata()
                .with_context(|| format!("stat seed file {}", path.display()))?;
            if !meta.file_type().is_file() {
                return Err(anyhow::anyhow!(
                    "refusing to load non-regular seed file {}",
                    path.display()
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = meta.permissions().mode();
                if (mode & 0o077) != 0 {
                    return Err(anyhow::anyhow!(
                        "seed file {} has insecure permissions {:04o}; expected 0600",
                        path.display(),
                        mode & 0o777
                    ));
                }
            }
            let mut raw = zeroize::Zeroizing::new(String::new());
            file.read_to_string(&mut raw)
                .with_context(|| format!("read seed file {}", path.display()))?;
            let bytes = zeroize::Zeroizing::new(
                hex_to_bytes(raw.trim()).map_err(|_| anyhow::anyhow!("invalid seed file hex"))?,
            );
            let arr = zeroize::Zeroizing::new(
                <[u8; 32]>::try_from(bytes.as_slice())
                    .map_err(|_| anyhow::anyhow!("seed file must contain 32-byte hex"))?,
            );
            return Ok(*arr);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| format!("open seed file {}", path.display()));
        }
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    use rand::RngCore as _;
    rand::rngs::OsRng.fill_bytes(&mut *seed);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    use std::io::Write as _;
    let mut f = opts
        .open(path)
        .with_context(|| format!("create seed file {}", path.display()))?;
    let seed_line = zeroize::Zeroizing::new(format!("{}\n", hex::encode(&*seed)));
    f.write_all(seed_line.as_bytes())
        .with_context(|| format!("write seed file {}", path.display()))?;
    f.sync_all()
        .with_context(|| format!("sync seed file {}", path.display()))?;
    Ok(*seed)
}

fn random_32() -> [u8; 32] {
    let mut out = [0u8; 32];
    use rand::RngCore as _;
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

fn state_path_for(seed_file: &Path) -> PathBuf {
    let mut p = seed_file.as_os_str().to_os_string();
    p.push(".state.json");
    PathBuf::from(p)
}

fn rpc_for_chain<'a>(opts: &'a FillBridgeOptions, chain_id: u64) -> Option<&'a str> {
    match chain_id {
        11155111 => Some(opts.eth_rpc.as_str()),
        421614 => Some(opts.arb_rpc.as_str()),
        84532 => Some(opts.base_rpc.as_str()),
        _ => None,
    }
}

async fn scan_inbox_notes(
    client: &reqwest::Client,
    pd: &str,
    sk: &PqSpendKey,
    state: &mut FillerState,
    state_path: &Path,
) -> Result<usize> {
    let mut candidate_keys = Vec::with_capacity(9);
    candidate_keys.push(*sk.ivk());
    for idx in 0..8u32 {
        candidate_keys.push(address_memo_key(&sk.address(idx)));
    }
    let mut discovered = 0usize;
    let mut dirty = false;

    loop {
        let url = format!("{pd}/pq/notes?since={}&limit=500", state.last_scanned_pos);
        let resp = fetch_json(client, &url).await?;
        let Some(notes) = resp.get("notes").and_then(|v| v.as_array()) else {
            break;
        };
        if notes.is_empty() {
            break;
        }
        let mut max_pos = state.last_scanned_pos;
        for entry in notes {
            let pos = entry.get("position").and_then(|v| v.as_u64()).unwrap_or(0);
            if pos.saturating_add(1) > max_pos {
                max_pos = pos.saturating_add(1);
            }
            if state.notes.contains_key(&pos) {
                continue;
            }
            let Some(cm_hex) = entry.get("commitment_hex").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(memo_hex) = entry.get("memo_hex").and_then(|v| v.as_str()) else {
                continue;
            };
            let Ok(cm_bytes) = hex_to_bytes(cm_hex) else {
                continue;
            };
            let Ok(expected_cm): Result<[u8; 32], _> = cm_bytes.try_into() else {
                continue;
            };
            let Ok(memo_bytes) = hex_to_bytes(memo_hex) else {
                continue;
            };
            let Ok(memo) = postcard::from_bytes::<PqEncryptedMemo>(&memo_bytes) else {
                continue;
            };
            for key in &candidate_keys {
                let Ok(plain) = memo.decrypt(key, &expected_cm) else {
                    continue;
                };
                let Ok(payload) = serde_json::from_slice::<EncryptedNotePayload>(&plain) else {
                    continue;
                };
                let Ok(note_raw) = hex_to_bytes(&payload.note_hex) else {
                    continue;
                };
                let Ok(note) = postcard::from_bytes::<PqNote>(&note_raw) else {
                    continue;
                };
                // Cross-asset spoofing protection: verify payload.denom hashes to note.asset_id!
                if note.commitment() == expected_cm
                    && sk.owns_address(&note.address)
                    && penumbra_pq_pool::asset_id_from_denom(&payload.denom) == note.asset_id
                {
                    state.notes.insert(
                        pos,
                        StoredFillerNote {
                            position: pos,
                            denom: payload.denom.clone(),
                            note_hex: payload.note_hex.clone(),
                            amount: note.amount,
                        },
                    );
                    discovered += 1;
                    dirty = true;
                    break;
                }
            }
        }
        if max_pos > state.last_scanned_pos {
            state.last_scanned_pos = max_pos;
            dirty = true;
        }
        if notes.len() < 500 {
            break;
        }
    }

    if dirty {
        state.save(state_path)?;
    }
    Ok(discovered)
}

#[derive(Debug)]
struct VerifiedOnChainDeposit {
    token: [u8; 20],
    denom: String,
    amount_micro: u64,
    recipient_sha256: [u8; 32],
    nonce: u64,
    confirmations: u64,
}

fn parse_word_u64(data: &[u8], word_idx: usize) -> Option<u64> {
    let start = word_idx.checked_mul(32)?;
    let slice = data.get(start..start.checked_add(32)?)?;
    if slice[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&slice[24..32]);
    Some(u64::from_be_bytes(b))
}

fn parse_word_u128(data: &[u8], word_idx: usize) -> Option<u128> {
    let start = word_idx.checked_mul(32)?;
    let slice = data.get(start..start.checked_add(32)?)?;
    if slice[..16].iter().any(|&b| b != 0) {
        return None;
    }
    let mut b = [0u8; 16];
    b.copy_from_slice(&slice[16..32]);
    Some(u128::from_be_bytes(b))
}

fn parse_word_32(data: &[u8], word_idx: usize) -> Option<[u8; 32]> {
    let start = word_idx.checked_mul(32)?;
    let slice = data.get(start..start + 32)?;
    let mut b = [0u8; 32];
    b.copy_from_slice(slice);
    Some(b)
}

async fn verify_deposit_on_chain(
    client: &reqwest::Client,
    rpc_url: &str,
    vault_address: &str,
    expected_chain_id: u64,
    tx_hash: &str,
    expected_nonce: u64,
    min_confirmations: u64,
) -> Result<Option<VerifiedOnChainDeposit>> {
    let receipt = fetch_json_rpc(client, rpc_url, "eth_getTransactionReceipt", json!([tx_hash]))
        .await?;
    if receipt.is_null() {
        return Ok(None);
    }
    if receipt.get("status").and_then(|v| v.as_str()) != Some("0x1") {
        return Ok(None);
    }
    let Some(blk_hex) = receipt.get("blockNumber").and_then(|v| v.as_str()) else {
        return Ok(None);
    };
    let tx_blk = hex_to_u64(blk_hex)?;
    let latest_blk = hex_to_u64(
        fetch_json_rpc(client, rpc_url, "eth_blockNumber", json!([]))
            .await?
            .as_str()
            .context("missing eth_blockNumber")?,
    )?;
    if latest_blk < tx_blk {
        return Ok(None);
    }
    let confs = latest_blk.saturating_sub(tx_blk).saturating_add(1);
    if confs < min_confirmations.max(1) {
        return Ok(None);
    }
    let got_chain_id = hex_to_u64(
        fetch_json_rpc(client, rpc_url, "eth_chainId", json!([]))
            .await?
            .as_str()
            .context("missing eth_chainId")?,
    )?;
    if got_chain_id != expected_chain_id {
        bail!("RPC eth_chainId mismatch: expected {expected_chain_id}, got {got_chain_id}");
    }
    let Some(logs) = receipt.get("logs").and_then(|v| v.as_array()) else {
        return Ok(None);
    };
    let t0_v2 = format!("0x{}", hex::encode(shielded_deposit_v2_topic0()));
    // Always prefer ShieldedDepositV2 (locked decimals) over V1!
    for log in logs {
        let Some(addr) = log.get("address").and_then(|v| v.as_str()) else {
            continue;
        };
        if !addr.eq_ignore_ascii_case(vault_address) {
            continue;
        }
        let Some(topics) = log.get("topics").and_then(|v| v.as_array()) else {
            continue;
        };
        if topics.len() < 4 {
            continue;
        }
        let Some(t0) = topics[0].as_str() else {
            continue;
        };
        if !t0.eq_ignore_ascii_case(&t0_v2) {
            continue;
        }
        let Some(cid_str) = topics[1].as_str() else {
            continue;
        };
        if hex_to_u64(cid_str).ok() != Some(expected_chain_id) {
            continue;
        }
        let Some(tok_str) = topics[2].as_str() else {
            continue;
        };
        let Ok(tok_full) = hex_to_bytes(tok_str) else {
            continue;
        };
        if tok_full.len() != 32 {
            continue;
        }
        let mut token = [0u8; 20];
        token.copy_from_slice(&tok_full[12..32]);
        let Ok(data) = hex_to_bytes(log.get("data").and_then(|v| v.as_str()).unwrap_or("0x"))
        else {
            continue;
        };
        // (uint256 amount, uint8 decimals, bytes32 recipientPqAddr, uint64 nonce)
        let (Some(a), Some(d), Some(r), Some(n)) = (
            parse_word_u128(&data, 0),
            parse_word_u64(&data, 1),
            parse_word_32(&data, 2),
            parse_word_u64(&data, 3),
        ) else {
            continue;
        };
        if d > 18 || n != expected_nonce {
            continue;
        }
        let Some(amount_micro) = scale_raw_amount_to_micro(a, d as u8) else {
            continue;
        };
        let denom = canonical_evm_asset_denom(expected_chain_id, token);
        return Ok(Some(VerifiedOnChainDeposit {
            token,
            denom,
            amount_micro,
            recipient_sha256: r,
            nonce: n,
            confirmations: confs,
        }));
    }
    Ok(None)
}

async fn try_fill_intent(
    client: &reqwest::Client,
    opts: &FillBridgeOptions,
    pd: &str,
    sk: &PqSpendKey,
    filler_addr: &PqAddress,
    filler_addr_str: &str,
    state: &mut FillerState,
    state_path: &Path,
    view: &FastBridgeIntentView,
) -> Result<bool> {
    let it = &view.intent;
    let Some(rpc_url) = rpc_for_chain(opts, it.chain_id) else {
        return Ok(false);
    };
    if it.gross_amount_micro == 0 || it.gross_amount_micro > opts.max_fill_micro {
        return Ok(false);
    }
    let Some(recipient_addr) = PqAddress::from_penumbra2_string(it.recipient_pq_addr.trim()) else {
        return Ok(false);
    };
    let intent_id = format!("{}:{}", it.chain_id, it.nonce);
    if state.attempted_intents.contains(&intent_id) {
        return Ok(false);
    }

    let Some(verified) = verify_deposit_on_chain(
        client,
        rpc_url,
        &opts.vault_address,
        it.chain_id,
        &it.tx_hash,
        it.nonce,
        opts.min_confirmations,
    )
    .await?
    else {
        return Ok(false);
    };

    // Strict independent verification against intent fields.
    if verified.nonce != it.nonce
        || verified.denom != it.denom
        || verified.amount_micro != it.gross_amount_micro
        || verified.recipient_sha256 != sha256_recipient(&it.recipient_pq_addr)
    {
        tracing::warn!(
            chain_id = it.chain_id,
            nonce = it.nonce,
            verified_denom = %verified.denom,
            verified_amount = verified.amount_micro,
            "on-chain deposit does not match intent fields; refusing to fill"
        );
        return Ok(false);
    }
    let expected_tok = format!("0x{}", hex::encode(verified.token));
    if !it.token_hex.is_empty() && !it.token_hex.eq_ignore_ascii_case(&expected_tok) {
        tracing::warn!(chain_id = it.chain_id, nonce = it.nonce, "token address mismatch");
        return Ok(false);
    }

    let applied_fee_bps = opts.fee_bps.min(it.max_fee_bps).min(PROTOCOL_MAX_FAST_FEE_BPS);
    let fee_micro = ((it.gross_amount_micro as u128) * (applied_fee_bps as u128) / 10_000u128) as u64;
    let net_amount = it.gross_amount_micro.saturating_sub(fee_micro);
    if net_amount == 0 {
        return Ok(false);
    }

    // Select 1..=8 unspent notes matching denom (largest first for fewest spends).
    let mut candidates: Vec<StoredFillerNote> = state
        .notes
        .iter()
        .filter(|(pos, n)| !state.spent_positions.contains(*pos) && n.denom == it.denom && n.amount > 0)
        .map(|(_, n)| n.clone())
        .collect();
    candidates.sort_by(|a, b| b.amount.cmp(&a.amount));

    let mut selected: Vec<(StoredFillerNote, PqNote)> = Vec::new();
    let mut total_in = 0u64;
    for cand in candidates.into_iter().take(8) {
        let Ok(raw) = hex_to_bytes(&cand.note_hex) else {
            continue;
        };
        let Ok(note) = postcard::from_bytes::<PqNote>(&raw) else {
            continue;
        };
        total_in = total_in.saturating_add(note.amount);
        selected.push((cand, note));
        if total_in >= net_amount {
            break;
        }
    }
    if total_in < net_amount || selected.is_empty() {
        tracing::info!(
            chain_id = it.chain_id,
            nonce = it.nonce,
            denom = %it.denom,
            need = net_amount,
            have = total_in,
            "insufficient filler balance to fill intent"
        );
        return Ok(false);
    }

    // Fetch Merkle witnesses from node (all must share the same active epoch).
    let mut witnesses = Vec::with_capacity(selected.len());
    let mut spends = Vec::with_capacity(selected.len());
    let mut anchor_root: Option<[u8; 32]> = None;
    let mut tx_epoch: Option<u64> = None;
    for (cand, note) in &selected {
        let wresp = fetch_json(client, &format!("{pd}/witness/{}", cand.position)).await?;
        let epoch = wresp.get("epoch").and_then(|v| v.as_u64()).context("witness missing epoch")?;
        let ar_hex = wresp
            .get("anchor_root")
            .and_then(|v| v.as_str())
            .context("witness missing anchor_root")?;
        let ar: [u8; 32] = hex_to_bytes(ar_hex)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("anchor_root not 32 bytes"))?;
        let path_bytes = hex_to_bytes(
            wresp
                .get("path_hex")
                .and_then(|v| v.as_str())
                .context("witness missing path_hex")?,
        )?;
        let path: MerklePath = postcard::from_bytes(&path_bytes)
            .map_err(|e| anyhow::anyhow!("decode MerklePath: {e:?}"))?;
        if let Some(prev_e) = tx_epoch {
            if prev_e != epoch {
                bail!("epoch rolled over while fetching witnesses; retrying next tick");
            }
        }
        tx_epoch = Some(epoch);
        anchor_root = Some(ar);
        witnesses.push(path);
        spends.push(SpendPlan {
            note: note.clone(),
            position: cand.position,
        });
    }
    let anchor = anchor_root.context("missing anchor_root")?;
    let epoch = tx_epoch.context("missing epoch")?;

    let asset_id = asset_id_from_denom(&it.denom);
    let recipient_note = PqNote::new(asset_id, net_amount, recipient_addr, random_32());
    let mut outputs = vec![recipient_note.clone()];
    // Never encrypt third-party recipient memos under a publicly derivable address_memo_key.
    let mut encrypted_memos = vec![String::new()];
    let _ = address_memo_key;
    let change = total_in.saturating_sub(net_amount);
    if change > 0 {
        let change_note = PqNote::new(asset_id, change, *filler_addr, random_32());
        encrypted_memos.push(encrypt_note_memo(sk.ivk(), &it.denom, &change_note)?);
        outputs.push(change_note);
    }

    let plan = PqTransactionPlan {
        epoch,
        spends,
        outputs,
        swaps: Vec::new(),
        external_flows: Vec::new(),
    };
    let profile = if opts.qrom {
        SecurityProfile::Qrom128
    } else {
        SecurityProfile::Classical100
    };
    let sk_clone = sk.clone();
    let t0 = std::time::Instant::now();
    let (tx, _metrics) = tokio::task::spawn_blocking(move || {
        let prover = PqTxProver::with_profile(profile);
        prover.prove_tx_with_witnesses(&plan, anchor, &witnesses, &sk_clone)
    })
    .await
    .context("prove join error")?
    .map_err(|e| anyhow::anyhow!("prove fill tx failed: {e}"))?;
    let prove_ms = t0.elapsed().as_millis();

    let tx_hex = hex::encode(
        postcard::to_allocvec(&tx).map_err(|e| anyhow::anyhow!("encode tx: {e:?}"))?,
    );
    let recipient_note_hex = hex::encode(
        postcard::to_allocvec(&recipient_note)
            .map_err(|e| anyhow::anyhow!("encode recipient note: {e:?}"))?,
    );

    let post = client
        .post(format!("{pd}/bridge/fast/fill"))
        .json(&json!({
            "chain_id": it.chain_id,
            "nonce": it.nonce,
            "denom": it.denom,
            "gross_amount_micro": it.gross_amount_micro,
            "net_amount_micro": net_amount,
            "recipient_pq_addr": it.recipient_pq_addr,
            "filler_pq_addr": filler_addr_str,
            "tx_hex": tx_hex,
            "encrypted_memos": encrypted_memos,
            "recipient_output_index": 0,
            "recipient_note_hex": recipient_note_hex,
        }))
        .send()
        .await
        .context("POST /bridge/fast/fill")?;
    let status = post.status();
    let body = post.text().await.unwrap_or_default();
    if status.is_success() {
        for (cand, _) in &selected {
            state.spent_positions.insert(cand.position);
        }
        state.attempted_intents.insert(intent_id);
        state.save(state_path)?;
        tracing::info!(
            chain_id = it.chain_id,
            nonce = it.nonce,
            net_amount,
            fee_micro,
            confs = verified.confirmations,
            prove_ms,
            resp = %body,
            "fast-filled bridge intent with real Ligerito HVZK tx"
        );
        return Ok(true);
    }
    if status == reqwest::StatusCode::CONFLICT {
        let lower = body.to_ascii_lowercase();
        let is_transient = lower.contains("inflight")
            || lower.contains("in-flight")
            || lower.contains("in_flight")
            || lower.contains("pending")
            || lower.contains("retry");
        if is_transient {
            tracing::info!(
                chain_id = it.chain_id,
                nonce = it.nonce,
                %body,
                "intent fill currently in-flight; will retry later without blacklisting"
            );
            return Ok(false);
        }
        state.attempted_intents.insert(intent_id);
        state.save(state_path)?;
        tracing::info!(chain_id = it.chain_id, nonce = it.nonce, %body, "intent already filled/claimed");
        return Ok(false);
    }
    tracing::warn!(chain_id = it.chain_id, nonce = it.nonce, %status, %body, "fast fill rejected");
    Ok(false)
}

pub async fn run_fill_bridge(opts: FillBridgeOptions) -> Result<()> {
    if opts.fee_bps > PROTOCOL_MAX_FAST_FEE_BPS {
        bail!(
            "fee_bps ({}) exceeds PROTOCOL_MAX_FAST_FEE_BPS ({})",
            opts.fee_bps,
            PROTOCOL_MAX_FAST_FEE_BPS
        );
    }
    let seed = load_or_create_seed(&opts.seed_file)?;
    let sk = PqSpendKey::from_seed(seed);
    let filler_addr = sk.address(0);
    let filler_addr_str = filler_addr.to_penumbra2_string();
    let state_path = state_path_for(&opts.seed_file);
    let mut state = FillerState::load(&state_path);
    let pd = opts.pd_rpc.trim_end_matches('/').to_string();

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;

    tracing::info!(
        filler_pq_addr = %filler_addr_str,
        pd_rpc = %pd,
        fee_bps = opts.fee_bps,
        min_confirmations = opts.min_confirmations,
        max_fill_micro = opts.max_fill_micro,
        "starting permissionless Penumbra v2 fast-bridge filler"
    );

    let mut last_bal_log = std::time::Instant::now()
        .checked_sub(Duration::from_secs(120))
        .unwrap_or_else(std::time::Instant::now);

    loop {
        match scan_inbox_notes(&client, &pd, &sk, &mut state, &state_path).await {
            Ok(n) if n > 0 => {
                tracing::info!(
                    discovered = n,
                    balances = ?state.balances(),
                    "discovered new filler shielded notes"
                );
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "inbox note scan failed"),
        }

        if last_bal_log.elapsed() >= Duration::from_secs(60) {
            tracing::info!(
                filler_pq_addr = %filler_addr_str,
                scanned_pos = state.last_scanned_pos,
                balances = ?state.balances(),
                "filler heartbeat"
            );
            last_bal_log = std::time::Instant::now();
        }

        match fetch_json(&client, &format!("{pd}/bridge/fast/intents?status=open")).await {
            Ok(resp) => {
                if let Some(arr) = resp.get("intents").and_then(|v| v.as_array()) {
                    for item in arr {
                        let Ok(view) = serde_json::from_value::<FastBridgeIntentView>(item.clone())
                        else {
                            continue;
                        };
                        if let Err(e) = try_fill_intent(
                            &client,
                            &opts,
                            &pd,
                            &sk,
                            &filler_addr,
                            &filler_addr_str,
                            &mut state,
                            &state_path,
                            &view,
                        )
                        .await
                        {
                            tracing::warn!(
                                chain_id = view.intent.chain_id,
                                nonce = view.intent.nonce,
                                error = %e,
                                "fill attempt failed"
                            );
                        }
                    }
                }
            }
            Err(e) => tracing::warn!(error = %e, "failed fetching open fast-bridge intents"),
        }

        if opts.once {
            break;
        }
        tokio::time::sleep(Duration::from_secs(opts.poll_secs.max(1))).await;
    }
    Ok(())
}
