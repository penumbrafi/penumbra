//! Burn-verified outbound `wUM` (`PenumbraWrappedUM` V2) mint relayer (`pd relay-wum`).
//!
//! Polls `GET /evm/withdrawals` and `GET /evm/info` on the Penumbra v2 node, then for every
//! outbound `UM -> wUM` withdrawal packet:
//! 1. Verifies `burn_verified == true`, `mmr_verified == true`, `pq_burn_tx_hash.is_some()`,
//!    `0 < amount_micro <= max_mint_micro`, and exact `wrapped_um_contract` match.
//! 2. **Independently verifies the QMDB BLAKE3 MMR inclusion proof locally** against
//!    `ibcv2/packets/{chain_id}/{seq}` and payload `{chain_id}:UM:{amount_micro}:{recipient}`.
//! 3. Checks on-chain `executedMints(seq)` (skip if already minted) and `paused()` (skip if paused).
//! 4. If on-chain `latestQmdbRoot() != packet.qmdb_root`, submits monotonic
//!    `updateQmdbRoot(penumbraHeight, qmdbRoot)` and waits for receipt `status == 0x1`.
//! 5. Submits `mintFromPenumbra(sequence, recipient, amount_micro, qmdbRoot)` and waits for receipt.
//!
//! Zero `.unwrap()` in non-test code. Uses least-privilege hot minter key (`wum-minter.key`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use k256::ecdsa::SigningKey;
use penumbra_consensus_simplex::{
    parse_evm_address, verify_qmdb_inclusion, EvmTestnetSpec, QmdbInclusionProof,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};

use crate::relay_evm::{fetch_json, fetch_json_rpc, hex_to_bytes};

const PASEO_CHAIN_ID: u64 = 420_420_417;

#[derive(Clone, Debug, Deserialize)]
struct WithdrawalProofResponse {
    simplex_epoch: u64,
    packet_proof_hex: String,
    #[serde(default)]
    verified_by_no_std_verifier: bool,
}

#[derive(Clone, Debug, Deserialize)]
struct EpochRotationProofResponse {
    epoch: u64,
    rotation_proof_hex: String,
    #[serde(default)]
    verified_by_no_std_verifier: bool,
}

/// Parse the 25-byte `0x04` read-only state summary returned by `penumbra-pq-bridge-polkavm`.
/// Layout: `chain_id (u64 LE) || epoch (u64 LE) || validators (u32 LE) || processed (u32 LE) || paused (u8)`.
pub fn parse_polkavm_info(bytes: &[u8]) -> Result<(u64, u64, u32, u32, bool)> {
    if bytes.len() < 25 {
        bail!("PolkaVM 0x04 response too short: {} bytes (expected 25)", bytes.len());
    }
    let chain_id = u64::from_le_bytes(
        bytes[0..8]
            .try_into()
            .map_err(|_| anyhow!("decode chain_id"))?,
    );
    let epoch = u64::from_le_bytes(
        bytes[8..16]
            .try_into()
            .map_err(|_| anyhow!("decode epoch"))?,
    );
    let validators = u32::from_le_bytes(
        bytes[16..20]
            .try_into()
            .map_err(|_| anyhow!("decode validators"))?,
    );
    let processed = u32::from_le_bytes(
        bytes[20..24]
            .try_into()
            .map_err(|_| anyhow!("decode processed"))?,
    );
    let paused = bytes[24] != 0;
    Ok((chain_id, epoch, validators, processed, paused))
}

/// Encode PolkaVM `0x02 || rot_proof_bytes` epoch-rotation calldata.
pub fn encode_polkavm_rotate_call(rot_proof_bytes: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(1 + rot_proof_bytes.len());
    data.push(0x02);
    data.extend_from_slice(rot_proof_bytes);
    data
}

/// Encode PolkaVM `0x03 || wum_addr[20] || packet_proof_bytes` settle-and-mint calldata.
pub fn encode_polkavm_settle_and_mint_call(
    wum_addr: &[u8; 20],
    packet_proof_bytes: &[u8],
) -> Vec<u8> {
    let mut data = Vec::with_capacity(21 + packet_proof_bytes.len());
    data.push(0x03);
    data.extend_from_slice(wum_addr);
    data.extend_from_slice(packet_proof_bytes);
    data
}

#[derive(Clone, Debug)]
pub struct RelayWumOptions {
    pub pd_rpc: String,
    pub minter_key_file: PathBuf,
    pub max_mint_micro: u64,
    pub poll_secs: u64,
    pub once: bool,
}

#[derive(Clone, Debug, Deserialize)]
struct EvmInfoResponse {
    chains: Vec<EvmTestnetSpec>,
}

#[derive(Clone, Debug, Deserialize)]
struct EvmWithdrawalItem {
    sequence: u64,
    chain_id: u64,
    asset: String,
    amount_micro: u64,
    recipient_evm_addr: String,
    #[serde(default)]
    wrapped_um_contract: Option<String>,
    #[serde(default)]
    pq_burn_tx_hash: Option<String>,
    #[serde(default)]
    burn_verified: bool,
    #[serde(default)]
    penumbra_height: u64,
    qmdb_key: String,
    qmdb_root: String,
    mmr_proof_hex: String,
    mmr_verified: bool,
}

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(data);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

pub fn fn_selector(sig: &str) -> [u8; 4] {
    let hash = keccak256(sig.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

pub fn evm_address_from_signing_key(sk: &SigningKey) -> [u8; 20] {
    let vk = sk.verifying_key().to_encoded_point(false);
    let bytes = vk.as_bytes();
    // Skip leading 0x04 uncompressed tag byte
    let payload = bytes.get(1..).unwrap_or(&[]);
    let hash = keccak256(payload);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..32]);
    addr
}

fn load_signing_key(path: &Path) -> Result<SigningKey> {
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(penumbra_pq_pool::UNIX_O_NOFOLLOW);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("open minter key file {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("stat minter key file {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!("refusing to load non-regular minter key file {}", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode();
        if mode & 0o077 != 0 {
            bail!(
                "refusing to load minter key file {} with insecure permissions {:04o}; require 0600 (mode & 0o077 == 0)",
                path.display(),
                mode & 0o777
            );
        }
    }
    let mut raw = zeroize::Zeroizing::new(String::new());
    file.read_to_string(&mut raw)
        .with_context(|| format!("read minter key file {}", path.display()))?;
    let bytes = zeroize::Zeroizing::new(hex_to_bytes(raw.trim()).context("decode minter key hex")?);
    if bytes.len() != 32 {
        bail!("minter key must be 32 bytes hex");
    }
    let mut arr = zeroize::Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(&bytes);
    SigningKey::from_bytes((&*arr).into()).map_err(|_| anyhow!("invalid secp256k1 key"))
}

fn load_inflight_journal(path: &Path) -> Result<std::collections::BTreeSet<u64>> {
    match std::fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str(&raw)
            .with_context(|| format!("parse inflight journal {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(std::collections::BTreeSet::new()),
        Err(e) => Err(e).with_context(|| format!("read inflight journal {}", path.display())),
    }
}

fn save_inflight_journal(path: &Path, inflight: &std::collections::BTreeSet<u64>) -> Result<()> {
    use std::io::Write as _;
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let parent_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent_dir.as_os_str().is_empty() {
        std::fs::create_dir_all(parent_dir)
            .with_context(|| format!("create inflight journal dir {}", parent_dir.display()))?;
    }
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("inflight");
    let tmp = path.with_file_name(format!("{fname}.tmp.{}.{}", std::process::id(), seq));
    let data = serde_json::to_vec(inflight).context("serialize inflight journal")?;
    let res = (|| -> Result<()> {
        let mut opts_f = std::fs::OpenOptions::new();
        opts_f.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts_f.mode(0o600);
        }
        let mut f = opts_f.open(&tmp)?;
        f.write_all(&data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        #[cfg(unix)]
        {
            let dir = std::fs::File::open(parent_dir)?;
            dir.sync_all()?;
        }
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res.with_context(|| format!("persist inflight journal {}", path.display()))
}

fn encode_u256_be_u128(val: u128) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[16..32].copy_from_slice(&val.to_be_bytes());
    word
}

fn encode_address_word(addr: &[u8; 20]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..32].copy_from_slice(addr);
    word
}

pub fn encode_executed_mints_call(sequence: u64) -> Vec<u8> {
    let mut data = Vec::with_capacity(36);
    data.extend_from_slice(&fn_selector("executedMints(uint64)"));
    data.extend_from_slice(&encode_u256_be_u128(sequence as u128));
    data
}

pub fn encode_paused_call() -> Vec<u8> {
    fn_selector("paused()").to_vec()
}

pub fn encode_latest_qmdb_root_call() -> Vec<u8> {
    fn_selector("latestQmdbRoot()").to_vec()
}

pub fn encode_latest_penumbra_height_call() -> Vec<u8> {
    fn_selector("latestPenumbraHeight()").to_vec()
}

pub fn encode_update_qmdb_root_call(penumbra_height: u64, qmdb_root: &[u8; 32]) -> Vec<u8> {
    let mut data = Vec::with_capacity(68);
    data.extend_from_slice(&fn_selector("updateQmdbRoot(uint64,bytes32)"));
    data.extend_from_slice(&encode_u256_be_u128(penumbra_height as u128));
    data.extend_from_slice(qmdb_root);
    data
}

pub fn encode_mint_from_penumbra_call(
    sequence: u64,
    recipient: &[u8; 20],
    amount_micro: u64,
    qmdb_root: &[u8; 32],
) -> Vec<u8> {
    let mut data = Vec::with_capacity(132);
    data.extend_from_slice(&fn_selector("mintFromPenumbra(uint64,address,uint256,bytes32)"));
    data.extend_from_slice(&encode_u256_be_u128(sequence as u128));
    data.extend_from_slice(&encode_address_word(recipient));
    data.extend_from_slice(&encode_u256_be_u128(amount_micro as u128));
    data.extend_from_slice(qmdb_root);
    data
}

fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    let idx = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[idx..]
}

fn rlp_encode_length(len: usize, offset: u8) -> Vec<u8> {
    if len <= 55 {
        vec![offset + len as u8]
    } else {
        let len_bytes = len.to_be_bytes();
        let trimmed = trim_leading_zeros(&len_bytes);
        let mut out = Vec::with_capacity(1 + trimmed.len());
        out.push(offset + 55 + trimmed.len() as u8);
        out.extend_from_slice(trimmed);
        out
    }
}

pub fn rlp_encode_bytes(data: &[u8]) -> Vec<u8> {
    if data.len() == 1 && data[0] < 0x80 {
        return vec![data[0]];
    }
    let mut out = rlp_encode_length(data.len(), 0x80);
    out.extend_from_slice(data);
    out
}

pub fn rlp_encode_u128(val: u128) -> Vec<u8> {
    if val == 0 {
        return vec![0x80];
    }
    let be = val.to_be_bytes();
    rlp_encode_bytes(trim_leading_zeros(&be))
}

pub fn rlp_encode_list(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(Vec::len).sum();
    let mut out = rlp_encode_length(total, 0xc0);
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

/// Sign an EIP-155 legacy EVM transaction (`rawTx` ready for `eth_sendRawTransaction`).
pub fn sign_eip155_legacy_tx(
    sk: &SigningKey,
    chain_id: u64,
    nonce: u64,
    gas_price: u128,
    gas_limit: u64,
    to: &[u8; 20],
    value: u128,
    data: &[u8],
) -> Result<(Vec<u8>, [u8; 32])> {
    let unsigned_items = vec![
        rlp_encode_u128(nonce as u128),
        rlp_encode_u128(gas_price),
        rlp_encode_u128(gas_limit as u128),
        rlp_encode_bytes(to),
        rlp_encode_u128(value),
        rlp_encode_bytes(data),
        rlp_encode_u128(chain_id as u128),
        rlp_encode_u128(0),
        rlp_encode_u128(0),
    ];
    let sighash = keccak256(&rlp_encode_list(&unsigned_items));
    let (sig, rec_id) = sk
        .sign_prehash_recoverable(&sighash)
        .map_err(|e| anyhow!("ecdsa sign failed: {e}"))?;
    let sig_bytes = sig.to_bytes();
    let r = &sig_bytes[0..32];
    let s = &sig_bytes[32..64];
    let v = (chain_id as u128)
        .checked_mul(2)
        .and_then(|x| x.checked_add(35))
        .and_then(|x| x.checked_add(rec_id.to_byte() as u128))
        .ok_or_else(|| anyhow!("EIP-155 v overflow"))?;

    let signed_items = vec![
        rlp_encode_u128(nonce as u128),
        rlp_encode_u128(gas_price),
        rlp_encode_u128(gas_limit as u128),
        rlp_encode_bytes(to),
        rlp_encode_u128(value),
        rlp_encode_bytes(data),
        rlp_encode_u128(v),
        rlp_encode_bytes(trim_leading_zeros(r)),
        rlp_encode_bytes(trim_leading_zeros(s)),
    ];
    let raw = rlp_encode_list(&signed_items);
    let tx_hash = keccak256(&raw);
    Ok((raw, tx_hash))
}

fn parse_hex_u128(val: &Value) -> Result<u128> {
    let s = val
        .as_str()
        .ok_or_else(|| anyhow!("expected hex string, got {val}"))?;
    let stripped = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if stripped.is_empty() {
        return Ok(0);
    }
    u128::from_str_radix(stripped, 16).with_context(|| format!("parse hex u128 '{s}'"))
}

fn parse_hex_32(s: &str) -> Result<[u8; 32]> {
    let b = hex_to_bytes(s.trim())?;
    b.try_into()
        .map_err(|_| anyhow!("expected 32-byte hex value, got '{s}'"))
}

async fn eth_call_bytes(
    client: &reqwest::Client,
    rpc_url: &str,
    to: &str,
    data: &[u8],
) -> Result<Vec<u8>> {
    let res = fetch_json_rpc(
        client,
        rpc_url,
        "eth_call",
        json!([{"to": to, "data": format!("0x{}", hex::encode(data))}, "latest"]),
    )
    .await?;
    let hex_str = res
        .as_str()
        .ok_or_else(|| anyhow!("eth_call returned non-string: {res}"))?;
    hex_to_bytes(hex_str)
}

async fn wait_for_receipt(
    client: &reqwest::Client,
    rpc_url: &str,
    tx_hash_hex: &str,
) -> Result<()> {
    for _ in 0..45 {
        let res = fetch_json_rpc(
            client,
            rpc_url,
            "eth_getTransactionReceipt",
            json!([tx_hash_hex]),
        )
        .await;
        if let Ok(val) = res {
            if !val.is_null() {
                let status = val.get("status").and_then(Value::as_str).unwrap_or("");
                if status == "0x1" {
                    return Ok(());
                }
                bail!("tx {tx_hash_hex} reverted (status={status})");
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    bail!("timed out waiting for receipt of {tx_hash_hex}")
}

async fn prepare_contract_tx(
    client: &reqwest::Client,
    sk: &SigningKey,
    minter_addr_hex: &str,
    rpc_url: &str,
    chain_id: u64,
    to_addr: &[u8; 20],
    to_hex: &str,
    data: &[u8],
) -> Result<(String, String)> {
    let nonce_val = fetch_json_rpc(
        client,
        rpc_url,
        "eth_getTransactionCount",
        json!([minter_addr_hex, "pending"]),
    )
    .await?;
    let nonce = u64::try_from(parse_hex_u128(&nonce_val)?)
        .map_err(|_| anyhow!("nonce overflow"))?;

    let got_cid_val = fetch_json_rpc(client, rpc_url, "eth_chainId", json!([])).await?;
    let got_cid = u64::try_from(parse_hex_u128(&got_cid_val)?)
        .map_err(|_| anyhow!("chainId overflow"))?;
    if got_cid != chain_id {
        bail!("RPC eth_chainId mismatch: expected {chain_id}, got {got_cid}");
    }
    let gas_price_val = fetch_json_rpc(client, rpc_url, "eth_gasPrice", json!([])).await?;
    let base_gas_price = parse_hex_u128(&gas_price_val)?.max(1);
    // +20% headroom, hard-capped at 500 gwei to prevent malicious RPC fee drain
    const MAX_GAS_PRICE_WEI: u128 = 500_000_000_000;
    let gas_price = base_gas_price.saturating_mul(120) / 100;
    if gas_price > MAX_GAS_PRICE_WEI {
        bail!("RPC gasPrice {gas_price} exceeds safety cap {MAX_GAS_PRICE_WEI}");
    }

    let est_val = fetch_json_rpc(
        client,
        rpc_url,
        "eth_estimateGas",
        json!([{
            "from": minter_addr_hex,
            "to": to_hex,
            "data": format!("0x{}", hex::encode(data)),
        }]),
    )
    .await?;
    let est_gas = u64::try_from(parse_hex_u128(&est_val)?)
        .map_err(|_| anyhow!("gas estimate overflow"))?;
    const MAX_GAS_LIMIT: u64 = 5_000_000;
    let gas_limit = (est_gas.saturating_mul(130) / 100).max(60_000);
    if gas_limit > MAX_GAS_LIMIT {
        bail!("RPC gas estimate {gas_limit} exceeds safety cap {MAX_GAS_LIMIT}");
    }

    let (raw, tx_hash) = sign_eip155_legacy_tx(
        sk,
        chain_id,
        nonce,
        gas_price,
        gas_limit,
        to_addr,
        0,
        data,
    )?;
    Ok((
        format!("0x{}", hex::encode(&raw)),
        format!("0x{}", hex::encode(tx_hash)),
    ))
}

async fn broadcast_and_wait_tx(
    client: &reqwest::Client,
    rpc_url: &str,
    raw_hex: &str,
    local_hash_hex: &str,
) -> Result<String> {
    let send_res =
        fetch_json_rpc(client, rpc_url, "eth_sendRawTransaction", json!([raw_hex])).await?;
    let returned_hash = send_res
        .as_str()
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| local_hash_hex.to_string());
    wait_for_receipt(client, rpc_url, &returned_hash).await?;
    Ok(returned_hash)
}

async fn send_contract_tx(
    client: &reqwest::Client,
    sk: &SigningKey,
    minter_addr_hex: &str,
    rpc_url: &str,
    chain_id: u64,
    to_addr: &[u8; 20],
    to_hex: &str,
    data: &[u8],
) -> Result<String> {
    let (raw_hex, local_hash_hex) = prepare_contract_tx(
        client,
        sk,
        minter_addr_hex,
        rpc_url,
        chain_id,
        to_addr,
        to_hex,
        data,
    )
    .await?;
    broadcast_and_wait_tx(client, rpc_url, &raw_hex, &local_hash_hex).await
}

fn verify_withdrawal_mmr_locally(w: &EvmWithdrawalItem) -> Result<([u8; 32], [u8; 20])> {
    if !w.burn_verified || !w.mmr_verified {
        bail!("withdrawal #{} missing burn_verified or mmr_verified flag", w.sequence);
    }
    if w.pq_burn_tx_hash
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        bail!("withdrawal #{} missing pq_burn_tx_hash", w.sequence);
    }
    let clean_recip = w.recipient_evm_addr.trim().to_lowercase();
    let recip_bytes = parse_evm_address(&clean_recip)
        .map_err(|e| anyhow!("invalid recipient addr on #{}: {e}", w.sequence))?;
    let expected_key = format!("ibcv2/packets/{}/{}", w.chain_id, w.sequence);
    if w.qmdb_key != expected_key {
        bail!(
            "withdrawal #{} qmdb_key mismatch: expected '{expected_key}', got '{}'",
            w.sequence,
            w.qmdb_key
        );
    }
    let expected_payload = format!("{}:UM:{}:{}", w.chain_id, w.amount_micro, clean_recip);
    let qmdb_root = parse_hex_32(&w.qmdb_root)?;
    let proof_bytes = hex_to_bytes(&w.mmr_proof_hex)?;
    let proof: QmdbInclusionProof = penumbra_pq_pool::postcard_from_bytes_exact(&proof_bytes)
        .map_err(|e| anyhow!("decode QmdbInclusionProof for #{}: {e:?}", w.sequence))?;
    if !verify_qmdb_inclusion(
        &qmdb_root,
        expected_key.as_bytes(),
        expected_payload.as_bytes(),
        &proof,
    ) {
        bail!("local QMDB BLAKE3 MMR verification FAILED for withdrawal #{}", w.sequence);
    }
    Ok((qmdb_root, recip_bytes))
}

pub async fn relay_wum_once(
    client: &reqwest::Client,
    sk: &SigningKey,
    minter_addr_hex: &str,
    opts: &RelayWumOptions,
) -> Result<()> {
    let base = opts.pd_rpc.trim_end_matches('/');
    let info_val = fetch_json(client, &format!("{base}/evm/info")).await?;
    let info: EvmInfoResponse =
        serde_json::from_value(info_val).context("decode /evm/info response")?;
    let mut chain_map: HashMap<u64, EvmTestnetSpec> = HashMap::new();
    for c in info.chains {
        chain_map.insert(c.chain_id, c);
    }

    let wd_val = fetch_json(client, &format!("{base}/evm/withdrawals")).await?;
    let mut withdrawals: Vec<EvmWithdrawalItem> =
        serde_json::from_value(wd_val).context("decode /evm/withdrawals response")?;
    // Process oldest-first so sequence ordering stays deterministic.
    withdrawals.sort_by_key(|w| w.sequence);

    for w in withdrawals {
        if w.asset != "UM" {
            continue;
        }
        if w.amount_micro == 0 || w.amount_micro > opts.max_mint_micro {
            tracing::warn!(
                seq = w.sequence,
                amount = w.amount_micro,
                max = opts.max_mint_micro,
                "skipping wUM withdrawal outside per-tx mint cap"
            );
            continue;
        }
        let Some(spec) = chain_map.get(&w.chain_id) else {
            continue;
        };
        let Some(configured_wum) = spec.wrapped_um_contract.as_deref() else {
            continue;
        };
        if w.wrapped_um_contract
            .as_deref()
            .map(|s| s.eq_ignore_ascii_case(configured_wum))
            != Some(true)
        {
            tracing::warn!(
                seq = w.sequence,
                chain_id = w.chain_id,
                "skipping wUM withdrawal with mismatched wrapped_um_contract"
            );
            continue;
        }
        let (qmdb_root, recip_bytes) = match verify_withdrawal_mmr_locally(&w) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(seq = w.sequence, error = %e, "rejected outbound wUM withdrawal");
                continue;
            }
        };
        let wum_addr_bytes = parse_evm_address(configured_wum)
            .map_err(|e| anyhow!("invalid configured wUM addr '{configured_wum}': {e}"))?;
        let rpc_url = spec.default_rpc_url.as_str();

        // Check executedMints(seq) on-chain (fail closed on malformed ABI word!).
        let exec_ret = eth_call_bytes(
            client,
            rpc_url,
            configured_wum,
            &encode_executed_mints_call(w.sequence),
        )
        .await?;
        if exec_ret.len() != 32 {
            tracing::warn!(seq = w.sequence, len = exec_ret.len(), "malformed executedMints ABI return; skipping");
            continue;
        }
        if exec_ret[31] == 1 {
            continue;
        }

        // Check paused() on-chain (fail closed on malformed ABI word!).
        let paused_ret = eth_call_bytes(client, rpc_url, configured_wum, &encode_paused_call()).await?;
        if paused_ret.len() != 32 || paused_ret[31] == 1 {
            tracing::warn!(chain_id = w.chain_id, wum = configured_wum, "wUM contract paused or unreadable; skipping");
            continue;
        }

        // Permissionless zero-guardian PolkaVM path for Polkadot Hub Paseo when configured.
        let polkavm_verifier_opt = std::env::var("PENUMBRA_PASEO_POLKAVM_VERIFIER")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if w.chain_id == PASEO_CHAIN_ID {
            if let Some(ref verifier_hex) = polkavm_verifier_opt {
                let verifier_addr = parse_evm_address(verifier_hex)
                    .map_err(|e| anyhow!("invalid PENUMBRA_PASEO_POLKAVM_VERIFIER '{verifier_hex}': {e}"))?;
                let proof_url = format!("{base}/evm/withdrawals/{}/proof", w.sequence);
                let resp = client
                    .get(&proof_url)
                    .send()
                    .await
                    .with_context(|| format!("GET {proof_url}"))?;
                if resp.status() == reqwest::StatusCode::CONFLICT
                    || resp.status() == reqwest::StatusCode::NOT_FOUND
                {
                    tracing::info!(
                        seq = w.sequence,
                        status = %resp.status(),
                        "Paseo PolkaVM proof not yet finalized; skipping this pass"
                    );
                    continue;
                }
                if !resp.status().is_success() {
                    let st = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    bail!("GET {proof_url} failed ({st}): {body}");
                }
                let proof_doc: WithdrawalProofResponse =
                    resp.json().await.context("decode withdrawal proof JSON")?;
                if !proof_doc.verified_by_no_std_verifier {
                    tracing::warn!(
                        seq = w.sequence,
                        "skipping Paseo proof not self-verified by no_std verifier"
                    );
                    continue;
                }
                let packet_proof_bytes = hex_to_bytes(&proof_doc.packet_proof_hex)
                    .context("decode packet_proof_hex")?;

                // Locally decode and verify the BridgePacketProof before relaying 0x03 on-chain.
                let expected_payload = format!(
                    "{}:UM:{}:{}",
                    w.chain_id,
                    w.amount_micro,
                    w.recipient_evm_addr.trim().to_lowercase()
                );
                let pkt_proof: penumbra_pq_bridge_verifier::BridgePacketProof =
                    penumbra_pq_pool::postcard_from_bytes_exact(&packet_proof_bytes)
                        .map_err(|e| anyhow!("decode BridgePacketProof for #{}: {e:?}", w.sequence))?;
                if pkt_proof.key != w.qmdb_key.as_bytes()
                    || pkt_proof.value != expected_payload.as_bytes()
                {
                    bail!(
                        "BridgePacketProof key/value mismatch for withdrawal #{}",
                        w.sequence
                    );
                }
                penumbra_pq_bridge_verifier::verify_qmdb_inclusion(
                    &pkt_proof.finality.header.app_state_root,
                    &pkt_proof.key,
                    &pkt_proof.value,
                    &pkt_proof.qmdb_proof,
                )
                .map_err(|e| {
                    anyhow!(
                        "BridgePacketProof QMDB inclusion failed for #{}: {e:?}",
                        w.sequence
                    )
                })?;
                let vfile = std::env::var("PENUMBRA_PASEO_VALIDATORS_FILE")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow!(
                            "PENUMBRA_PASEO_VALIDATORS_FILE must be set for Paseo PolkaVM relay (fail-closed; refusing unpinned verification)"
                        )
                    })?;
                let raw = std::fs::read(&vfile)
                    .with_context(|| format!("read PENUMBRA_PASEO_VALIDATORS_FILE {vfile}"))?;
                let pinned_vals: Vec<penumbra_pq_bridge_verifier::ValidatorEntry> =
                    penumbra_pq_pool::postcard_from_bytes_exact(&raw).map_err(|e| {
                        anyhow!("decode PENUMBRA_PASEO_VALIDATORS_FILE {vfile}: {e:?}")
                    })?;
                let penumbra_chain_id = std::env::var("PENUMBRA_CHAIN_ID")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow!(
                            "PENUMBRA_CHAIN_ID must be set for Paseo PolkaVM relay (fail-closed; required for chain-bound header digest)"
                        )
                    })?;
                let penumbra_chain_id_hash = penumbra_pq_bridge_verifier::blake3_hash(
                    b"penumbra2-chain-id-v1",
                    penumbra_chain_id.as_bytes(),
                );

                let info_bytes = eth_call_bytes(client, rpc_url, verifier_hex, &[0x04]).await?;
                let (v_chain_id, mut verifier_epoch, _n_val, _processed, v_paused) =
                    parse_polkavm_info(&info_bytes)?;
                if v_chain_id != PASEO_CHAIN_ID {
                    bail!("PolkaVM verifier chain_id mismatch: got {v_chain_id}, expected {PASEO_CHAIN_ID}");
                }
                if v_paused {
                    tracing::warn!(verifier = %verifier_hex, "Paseo PolkaVM verifier paused; skipping");
                    continue;
                }

                const MAX_EPOCH_ROTATIONS_PER_PASS: u64 = 64;
                let epoch_delta = proof_doc.simplex_epoch.saturating_sub(verifier_epoch);
                if epoch_delta > MAX_EPOCH_ROTATIONS_PER_PASS {
                    bail!(
                        "Paseo PolkaVM epoch lag ({epoch_delta}) exceeds MAX_EPOCH_ROTATIONS_PER_PASS ({MAX_EPOCH_ROTATIONS_PER_PASS})"
                    );
                }

                let mut current_vals = pinned_vals;
                while verifier_epoch < proof_doc.simplex_epoch {
                    let next_epoch = verifier_epoch.saturating_add(1);
                    let rot_url = format!("{base}/consensus/epoch-rotation/{next_epoch}/proof");
                    let rot_resp = client
                        .get(&rot_url)
                        .send()
                        .await
                        .with_context(|| format!("GET {rot_url}"))?;
                    if !rot_resp.status().is_success() {
                        let st = rot_resp.status();
                        let body = rot_resp.text().await.unwrap_or_default();
                        bail!("GET {rot_url} failed ({st}): {body}");
                    }
                    let rot_doc: EpochRotationProofResponse =
                        rot_resp.json().await.context("decode epoch rotation proof JSON")?;
                    if rot_doc.epoch != next_epoch || !rot_doc.verified_by_no_std_verifier {
                        bail!("invalid epoch rotation proof returned for epoch {next_epoch}");
                    }
                    let rot_bytes = hex_to_bytes(&rot_doc.rotation_proof_hex)
                        .context("decode rotation_proof_hex")?;
                    let (rot_pkt, rot_trailing): (
                        penumbra_pq_bridge_verifier::BridgePacketProof,
                        _,
                    ) = postcard::take_from_bytes(&rot_bytes).map_err(|e| {
                        anyhow!("decode rotation BridgePacketProof for epoch {next_epoch}: {e:?}")
                    })?;
                    if !rot_trailing.is_empty() {
                        bail!("trailing bytes in rotation BridgePacketProof for epoch {next_epoch}");
                    }
                    let expected_epoch_key = format!("consensus/epochs/{next_epoch}");
                    if rot_pkt.key != expected_epoch_key.as_bytes() {
                        bail!(
                            "epoch rotation proof key mismatch for epoch {next_epoch}: expected {expected_epoch_key}"
                        );
                    }
                    let (_rot_hdr, _rot_key, rot_val) =
                        penumbra_pq_bridge_verifier::verify_bridge_packet_bytes(
                            &rot_bytes,
                            &current_vals,
                            &penumbra_chain_id_hash,
                        )
                        .map_err(|e| {
                            anyhow!(
                                "epoch rotation proof verification failed for epoch {next_epoch}: {e:?}"
                            )
                        })?;
                    let (next_vals, val_trailing): (
                        Vec<penumbra_pq_bridge_verifier::ValidatorEntry>,
                        _,
                    ) = postcard::take_from_bytes(&rot_val).map_err(|e| {
                        anyhow!("decode rotated validator set for epoch {next_epoch}: {e:?}")
                    })?;
                    if !val_trailing.is_empty() {
                        bail!("trailing bytes in rotated validator set for epoch {next_epoch}");
                    }
                    if next_vals.is_empty() {
                        bail!("rotated validator set for epoch {next_epoch} is empty");
                    }
                    let mut seen_ids = std::collections::BTreeSet::new();
                    let mut total_stake: u128 = 0;
                    for v in &next_vals {
                        if v.voting_power == 0 {
                            bail!(
                                "rotated validator set for epoch {next_epoch} contains zero voting_power"
                            );
                        }
                        if !seen_ids.insert(v.validator_id) {
                            bail!(
                                "rotated validator set for epoch {next_epoch} contains duplicate validator_id"
                            );
                        }
                        total_stake = total_stake
                            .checked_add(v.voting_power as u128)
                            .ok_or_else(|| {
                                anyhow!(
                                    "rotated validator set stake overflow for epoch {next_epoch}"
                                )
                            })?;
                    }
                    if total_stake == 0 {
                        bail!("rotated validator set for epoch {next_epoch} has zero total stake");
                    }
                    let rot_calldata = encode_polkavm_rotate_call(&rot_bytes);
                    let rot_tx = send_contract_tx(
                        client,
                        sk,
                        minter_addr_hex,
                        rpc_url,
                        w.chain_id,
                        &verifier_addr,
                        verifier_hex,
                        &rot_calldata,
                    )
                    .await
                    .with_context(|| format!("PolkaVM 0x02 rotate to epoch {next_epoch}"))?;
                    tracing::info!(
                        epoch = next_epoch,
                        verifier = %verifier_hex,
                        tx = %rot_tx,
                        "rotated Paseo PolkaVM verifier epoch"
                    );
                    current_vals = next_vals;
                    verifier_epoch = next_epoch;
                }

                // Verify the withdrawal packet proof against the post-rotation active validator set
                // (not the stale pre-rotation pinned set) before relaying 0x03 on-chain.
                penumbra_pq_bridge_verifier::verify_bridge_packet_bytes(
                    &packet_proof_bytes,
                    &current_vals,
                    &penumbra_chain_id_hash,
                )
                .map_err(|e| {
                    anyhow!(
                        "active validator set (epoch {verifier_epoch}) rejected Paseo BridgePacketProof #{}: {e:?}",
                        w.sequence
                    )
                })?;

                let settle_calldata =
                    encode_polkavm_settle_and_mint_call(&wum_addr_bytes, &packet_proof_bytes);
                let settle_tx = send_contract_tx(
                    client,
                    sk,
                    minter_addr_hex,
                    rpc_url,
                    w.chain_id,
                    &verifier_addr,
                    verifier_hex,
                    &settle_calldata,
                )
                .await
                .with_context(|| format!("PolkaVM 0x03 settle-and-mint seq={}", w.sequence))?;
                tracing::info!(
                    seq = w.sequence,
                    chain_id = w.chain_id,
                    amount_micro = w.amount_micro,
                    recipient = %w.recipient_evm_addr,
                    verifier = %verifier_hex,
                    tx = %settle_tx,
                    "settled and minted wUM permissionlessly via Paseo PolkaVM"
                );
                continue;
            }
        }

        // Check latestQmdbRoot(); update monotonically if needed.
        let root_ret =
            eth_call_bytes(client, rpc_url, configured_wum, &encode_latest_qmdb_root_call()).await?;
        let onchain_root: [u8; 32] = root_ret
            .get(0..32)
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0u8; 32]);
        if onchain_root != qmdb_root {
            let h_ret = eth_call_bytes(
                client,
                rpc_url,
                configured_wum,
                &encode_latest_penumbra_height_call(),
            )
            .await?;
            let mut h_bytes = [0u8; 8];
            if h_ret.len() >= 32 {
                h_bytes.copy_from_slice(&h_ret[24..32]);
            }
            let onchain_height = u64::from_be_bytes(h_bytes);
            if w.penumbra_height < onchain_height {
                bail!(
                    "refusing updateQmdbRoot regression for seq={} on chain {}: withdrawal height {} < on-chain height {}",
                    w.sequence,
                    w.chain_id,
                    w.penumbra_height,
                    onchain_height
                );
            }
            let next_height = w.penumbra_height;
            let update_calldata = encode_update_qmdb_root_call(next_height, &qmdb_root);
            let tx_hash = send_contract_tx(
                client,
                sk,
                minter_addr_hex,
                rpc_url,
                w.chain_id,
                &wum_addr_bytes,
                configured_wum,
                &update_calldata,
            )
            .await
            .with_context(|| format!("updateQmdbRoot on chain {}", w.chain_id))?;
            tracing::info!(
                chain_id = w.chain_id,
                height = next_height,
                qmdb_root = %hex::encode(qmdb_root),
                tx = %tx_hash,
                "committed monotonic QMDB root on wUM"
            );
        }

        let inflight_path = crate::relay_evm::scan_cursor_path(&format!("wum-inflight-{}", w.chain_id));
        let mut inflight = load_inflight_journal(&inflight_path)?;
        if inflight.contains(&w.sequence) {
            tracing::info!(
                seq = w.sequence,
                chain_id = w.chain_id,
                "withdrawal already recorded in inflight journal; skipping duplicate mint broadcast"
            );
            continue;
        }

        let mint_calldata =
            encode_mint_from_penumbra_call(w.sequence, &recip_bytes, w.amount_micro, &qmdb_root);
        // Complete all pre-broadcast RPC checks (eth_getTransactionCount, eth_chainId,
        // eth_gasPrice, eth_estimateGas) and signing BEFORE recording inflight journal state.
        let (raw_hex, local_hash_hex) = prepare_contract_tx(
            client,
            sk,
            minter_addr_hex,
            rpc_url,
            w.chain_id,
            &wum_addr_bytes,
            configured_wum,
            &mint_calldata,
        )
        .await
        .with_context(|| format!("prepare mintFromPenumbra seq={} on chain {}", w.sequence, w.chain_id))?;

        inflight.insert(w.sequence);
        save_inflight_journal(&inflight_path, &inflight)?;

        let mint_tx = broadcast_and_wait_tx(client, rpc_url, &raw_hex, &local_hash_hex)
            .await
            .with_context(|| format!("mintFromPenumbra seq={} on chain {}", w.sequence, w.chain_id))?;
        tracing::info!(
            seq = w.sequence,
            chain_id = w.chain_id,
            amount_micro = w.amount_micro,
            recipient = %w.recipient_evm_addr,
            tx = %mint_tx,
            "minted burn-verified wUM"
        );
    }

    Ok(())
}

pub async fn run_relay_wum(opts: RelayWumOptions) -> Result<()> {
    let sk = load_signing_key(&opts.minter_key_file)?;
    let minter_addr = evm_address_from_signing_key(&sk);
    let minter_addr_hex = format!("0x{}", hex::encode(minter_addr));
    tracing::info!(
        minter = %minter_addr_hex,
        pd_rpc = %opts.pd_rpc,
        max_mint_micro = opts.max_mint_micro,
        poll_secs = opts.poll_secs,
        "starting burn-verified outbound wUM relayer"
    );

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .context("build reqwest client")?;

    loop {
        if let Err(e) = relay_wum_once(&client, &sk, &minter_addr_hex, &opts).await {
            tracing::warn!(error = %e, "relay-wum pass failed");
        }
        if opts.once {
            break;
        }
        tokio::time::sleep(Duration::from_secs(opts.poll_secs.max(3))).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};

    #[test]
    fn rlp_and_selectors_match_ethereum_spec() {
        assert_eq!(rlp_encode_u128(0), vec![0x80]);
        assert_eq!(rlp_encode_u128(15), vec![0x0f]);
        assert_eq!(rlp_encode_u128(0x0400), vec![0x82, 0x04, 0x00]);
        assert_eq!(rlp_encode_bytes(b"dog"), vec![0x83, b'd', b'o', b'g']);
        assert_eq!(
            rlp_encode_list(&[rlp_encode_bytes(b"cat"), rlp_encode_bytes(b"dog")]),
            vec![0xc8, 0x83, b'c', b'a', b't', 0x83, b'd', b'o', b'g']
        );
        // paused() selector = 0x5c975abb
        assert_eq!(fn_selector("paused()"), [0x5c, 0x97, 0x5a, 0xbb]);
        let recip = [0x11u8; 20];
        let root = [0x22u8; 32];
        assert_eq!(encode_executed_mints_call(7).len(), 36);
        assert_eq!(encode_update_qmdb_root_call(42, &root).len(), 68);
        assert_eq!(encode_mint_from_penumbra_call(7, &recip, 1_000_000, &root).len(), 132);
    }

    #[test]
    fn eip155_signature_recovers_exact_sender_address() {
        let sk_bytes = [0x42u8; 32];
        let sk = SigningKey::from_bytes((&sk_bytes).into()).expect("valid test key");
        let expected_addr = evm_address_from_signing_key(&sk);
        let to = [0x99u8; 20];
        let chain_id = 84532u64;
        let data = encode_update_qmdb_root_call(123, &[0xaa; 32]);

        let (raw, tx_hash) = sign_eip155_legacy_tx(
            &sk,
            chain_id,
            5,
            1_000_000_000,
            120_000,
            &to,
            0,
            &data,
        )
        .expect("sign tx");
        assert_eq!(tx_hash, keccak256(&raw));

        // Recompute sighash and recover pubkey from the EIP-155 v, r, s tail.
        let unsigned = rlp_encode_list(&[
            rlp_encode_u128(5),
            rlp_encode_u128(1_000_000_000),
            rlp_encode_u128(120_000),
            rlp_encode_bytes(&to),
            rlp_encode_u128(0),
            rlp_encode_bytes(&data),
            rlp_encode_u128(chain_id as u128),
            rlp_encode_u128(0),
            rlp_encode_u128(0),
        ]);
        let sighash = keccak256(&unsigned);
        let (sig, rec_id) = sk.sign_prehash_recoverable(&sighash).expect("resign");
        let recovered =
            VerifyingKey::recover_from_prehash(&sighash, &Signature::from_bytes(&sig.to_bytes()).expect("sig"), RecoveryId::from_byte(rec_id.to_byte()).expect("rec"))
                .expect("recover");
        let encoded = recovered.to_encoded_point(false);
        let hash = keccak256(&encoded.as_bytes()[1..]);
        let mut got_addr = [0u8; 20];
        got_addr.copy_from_slice(&hash[12..32]);
        assert_eq!(got_addr, expected_addr);
    }

    #[test]
    fn polkavm_helpers_encode_and_parse_exact_wire_format() {
        let mut info = [0u8; 25];
        info[0..8].copy_from_slice(&PASEO_CHAIN_ID.to_le_bytes());
        info[8..16].copy_from_slice(&3u64.to_le_bytes());
        info[16..20].copy_from_slice(&7u32.to_le_bytes());
        info[20..24].copy_from_slice(&12u32.to_le_bytes());
        info[24] = 1;
        let (cid, epoch, nval, proc, paused) = parse_polkavm_info(&info).expect("parse 0x04");
        assert_eq!(cid, PASEO_CHAIN_ID);
        assert_eq!(epoch, 3);
        assert_eq!(nval, 7);
        assert_eq!(proc, 12);
        assert!(paused);
        assert!(parse_polkavm_info(&info[..24]).is_err());

        let rot = encode_polkavm_rotate_call(&[0xaa, 0xbb]);
        assert_eq!(rot, vec![0x02, 0xaa, 0xbb]);

        let wum = [0x11u8; 20];
        let proof = [0x22u8, 0x33u8, 0x44u8];
        let settle = encode_polkavm_settle_and_mint_call(&wum, &proof);
        assert_eq!(settle.len(), 24);
        assert_eq!(settle[0], 0x03);
        assert_eq!(&settle[1..21], &wum);
        assert_eq!(&settle[21..24], &proof);
    }

    #[cfg(unix)]
    #[test]
    fn load_signing_key_rejects_insecure_permissions_and_accepts_0600() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("minter.key");
        std::fs::write(&key_path, "11".repeat(32)).expect("write key");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        let err = load_signing_key(&key_path).expect_err("0644 key must be rejected");
        assert!(err.to_string().contains("insecure permissions"), "unexpected err: {err}");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o640)).expect("chmod 0640");
        assert!(load_signing_key(&key_path).is_err(), "0640 key must be rejected");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        assert!(load_signing_key(&key_path).is_ok(), "0600 key must succeed");
    }

    #[test]
    fn inflight_journal_fails_closed_on_corrupt_and_roundtrips_atomically() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("wum-inflight-1.json");
        assert!(load_inflight_journal(&path).expect("missing returns empty").is_empty());

        std::fs::write(&path, b"{not-valid-json").expect("write corrupt");
        assert!(
            load_inflight_journal(&path).is_err(),
            "corrupt inflight journal must fail closed"
        );

        let mut set = std::collections::BTreeSet::new();
        set.insert(7);
        set.insert(42);
        save_inflight_journal(&path, &set).expect("save inflight journal");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "inflight journal must be written with 0600 mode");
        }
        assert_eq!(load_inflight_journal(&path).expect("reload"), set);
        // Directory entry must be a directory error (non-NotFound), not silently empty.
        assert!(load_inflight_journal(dir.path()).is_err());
    }
}
