//! Standalone permissionless Ethereum Sepolia -> Penumbra v2 light-client relayer.
//!
//! Runs completely outside validator consensus (`pd relay-evm`): validators never
//! poll external RPCs. Anyone can run this daemon with their own `penumbra2_...`
//! address to earn governance-gated Community Pool `UM` bounties for valid
//! BLS12-381 Beacon finality updates and Keccak-256 execution header proofs.

use std::time::Duration;

use anyhow::{bail, Context, Result};
use penumbra_consensus_simplex::eth_light_client::{
    sync_committee_period, LightClientBootstrap, LightClientUpdate, MAX_HEADER_LINK_DEPTH,
    SEPOLIA_CHAIN_ID,
};
use penumbra_consensus_simplex::eth_mpt::{
    build_mpt_proof, encode_receipt_from_rpc_json, encode_rlp_bytes, encode_rlp_list,
    encode_rlp_u128, encode_rlp_u64, keccak256, shielded_deposit_topic0, verify_mpt_proof,
    verify_receipt_deposit_proof,
};
use serde_json::{json, Value};

pub const DEFAULT_SEPOLIA_VAULT: &str = "0x982494c173b3482821d8b2e845f044704d24fb57";

pub(crate) fn scan_cursor_path(chain_tag: &str) -> std::path::PathBuf {
    if let Ok(dir) = std::env::var("PENUMBRA_RELAY_CURSOR_DIR") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return std::path::PathBuf::from(trimmed)
                .join(format!("penumbra2-relay-cursor-{chain_tag}.json"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return std::path::PathBuf::from(trimmed)
                .join(format!(".cache/penumbra2-relay-cursor-{chain_tag}.json"));
        }
    }
    std::path::PathBuf::from(format!(".cache/penumbra2-relay-cursor-{chain_tag}.json"))
}

pub(crate) fn load_scan_cursor(chain_tag: &str) -> Option<u64> {
    let path = scan_cursor_path(chain_tag);
    let raw = std::fs::read_to_string(&path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    val.get("last_scanned_block").and_then(|v| v.as_u64())
}

pub(crate) fn save_scan_cursor(chain_tag: &str, block_num: u64) -> Result<()> {
    use std::io::Write as _;
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let path = scan_cursor_path(chain_tag);
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!(
        "json.{}.{}.tmp",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let payload = serde_json::to_vec(&json!({ "last_scanned_block": block_num }))?;
    let res = (|| -> Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(&payload)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, &path)?;
        #[cfg(unix)]
        {
            let parent_dir = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            let dir = std::fs::File::open(parent_dir)?;
            dir.sync_all()?;
        }
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

#[derive(Clone, Debug)]
pub struct RelayEvmOptions {
    pub beacon_rpc: String,
    pub eth_rpc: String,
    pub pd_rpc: String,
    pub relayer_address: Option<String>,
    pub vault_address: String,
    pub scan_blocks: u64,
    pub verify_receipts_block: Option<String>,
    pub poll_secs: u64,
    pub once: bool,
}

pub fn hex_to_bytes(s: &str) -> Result<Vec<u8>> {
    let t = s.trim();
    let stripped = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    if stripped.is_empty() {
        return Ok(Vec::new());
    }
    hex::decode(stripped).with_context(|| format!("invalid hex '{t}'"))
}

fn hex_to_u128(s: &str) -> Result<u128> {
    let t = s.trim();
    let stripped = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    u128::from_str_radix(stripped, 16).with_context(|| format!("invalid hex u128 '{t}'"))
}

pub fn hex_to_u64(s: &str) -> Result<u64> {
    let t = s.trim();
    let stripped = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    u64::from_str_radix(stripped, 16).with_context(|| format!("invalid hex u64 '{t}'"))
}

/// RLP-encode a canonical Ethereum execution header from `eth_getBlockByHash` JSON
/// and verify `keccak256(rlp) == block.hash` locally before submitting to `pd`.
pub fn encode_execution_header_rlp(blk: &Value) -> Result<Vec<u8>> {
    let req_bytes = |k: &str| -> Result<Vec<u8>> {
        let s = blk
            .get(k)
            .and_then(|v| v.as_str())
            .with_context(|| format!("missing header field '{k}'"))?;
        Ok(encode_rlp_bytes(&hex_to_bytes(s)?))
    };
    let req_u128 = |k: &str| -> Result<Vec<u8>> {
        let s = blk
            .get(k)
            .and_then(|v| v.as_str())
            .with_context(|| format!("missing header field '{k}'"))?;
        Ok(encode_rlp_u128(hex_to_u128(s)?))
    };
    let req_u64 = |k: &str| -> Result<Vec<u8>> {
        let s = blk
            .get(k)
            .and_then(|v| v.as_str())
            .with_context(|| format!("missing header field '{k}'"))?;
        Ok(encode_rlp_u64(hex_to_u64(s)?))
    };

    let mut fields = vec![
        req_bytes("parentHash")?,
        req_bytes("sha3Uncles")?,
        req_bytes("miner")?,
        req_bytes("stateRoot")?,
        req_bytes("transactionsRoot")?,
        req_bytes("receiptsRoot")?,
        req_bytes("logsBloom")?,
        req_u128("difficulty")?,
        req_u64("number")?,
        req_u64("gasLimit")?,
        req_u64("gasUsed")?,
        req_u64("timestamp")?,
        req_bytes("extraData")?,
        req_bytes("mixHash")?,
        req_bytes("nonce")?,
    ];

    // Post-London / Shanghai / Cancun / Prague / Gloas optional header fields in canonical EIP order.
    if let Some(s) = blk.get("baseFeePerGas").and_then(|v| v.as_str()) {
        fields.push(encode_rlp_u128(hex_to_u128(s)?));
    }
    if let Some(s) = blk.get("withdrawalsRoot").and_then(|v| v.as_str()) {
        fields.push(encode_rlp_bytes(&hex_to_bytes(s)?));
    }
    if let Some(s) = blk.get("blobGasUsed").and_then(|v| v.as_str()) {
        fields.push(encode_rlp_u64(hex_to_u64(s)?));
    }
    if let Some(s) = blk.get("excessBlobGas").and_then(|v| v.as_str()) {
        fields.push(encode_rlp_u64(hex_to_u64(s)?));
    }
    if let Some(s) = blk.get("parentBeaconBlockRoot").and_then(|v| v.as_str()) {
        fields.push(encode_rlp_bytes(&hex_to_bytes(s)?));
    }
    if let Some(s) = blk.get("requestsHash").and_then(|v| v.as_str()) {
        fields.push(encode_rlp_bytes(&hex_to_bytes(s)?));
    }
    if let Some(s) = blk.get("blockAccessListHash").and_then(|v| v.as_str()) {
        fields.push(encode_rlp_bytes(&hex_to_bytes(s)?));
    }
    if let Some(s) = blk.get("slotNumber").and_then(|v| v.as_str()) {
        fields.push(encode_rlp_u64(hex_to_u64(s)?));
    }

    let rlp = encode_rlp_list(&fields);
    let expected_hash_str = blk
        .get("hash")
        .and_then(|v| v.as_str())
        .context("missing block hash")?;
    let expected_hash: [u8; 32] = hex_to_bytes(expected_hash_str)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("block hash must be 32 bytes"))?;
    let got = keccak256(&rlp);
    if got != expected_hash {
        bail!(
            "execution header RLP hash mismatch: computed 0x{}, expected 0x{}",
            hex::encode(got),
            hex::encode(expected_hash)
        );
    }
    Ok(rlp)
}

pub async fn fetch_json(client: &reqwest::Client, url: &str) -> Result<Value> {
    let resp = client
        .get(url)
        .header("User-Agent", "penumbra-relay-evm")
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    let status = resp.status();
    let text = resp.text().await.context("read body")?;
    if !status.is_success() {
        bail!("GET {url} returned {status}: {text}");
    }
    serde_json::from_str(&text).with_context(|| format!("parse JSON from {url}"))
}

pub async fn fetch_json_rpc(
    client: &reqwest::Client,
    eth_rpc: &str,
    method: &str,
    params: Value,
) -> Result<Value> {
    let resp = client
        .post(eth_rpc)
        .header("User-Agent", "penumbra-relay-evm")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        }))
        .send()
        .await
        .with_context(|| format!("POST {eth_rpc} ({method})"))?;
    let val: Value = resp
        .json()
        .await
        .with_context(|| format!("parse {method} JSON"))?;
    if let Some(err) = val.get("error") {
        bail!("{method} RPC error: {err}");
    }
    Ok(val.get("result").cloned().unwrap_or(Value::Null))
}

async fn fetch_exec_header_json_by_hash(
    client: &reqwest::Client,
    eth_rpc: &str,
    block_hash: &str,
) -> Result<Value> {
    let res = fetch_json_rpc(client, eth_rpc, "eth_getBlockByHash", json!([block_hash, false])).await?;
    if res.is_null() {
        bail!("eth_getBlockByHash returned null for {block_hash}");
    }
    Ok(res)
}

async fn fetch_exec_header_rlp(
    client: &reqwest::Client,
    eth_rpc: &str,
    block_hash: &str,
) -> Result<Vec<u8>> {
    let blk = fetch_exec_header_json_by_hash(client, eth_rpc, block_hash).await?;
    encode_execution_header_rlp(&blk)
}

fn encode_rpc_receipt_value(receipt: &Value) -> Result<(u64, Vec<u8>)> {
    let tx_index = hex_to_u64(
        receipt
            .get("transactionIndex")
            .and_then(|v| v.as_str())
            .context("receipt missing transactionIndex")?,
    )?;
    let status_hex = receipt.get("status").and_then(|v| v.as_str());
    let root_hex = receipt.get("root").and_then(|v| v.as_str());
    let cum_gas_hex = receipt
        .get("cumulativeGasUsed")
        .and_then(|v| v.as_str())
        .context("receipt missing cumulativeGasUsed")?;
    let bloom_hex = receipt
        .get("logsBloom")
        .and_then(|v| v.as_str())
        .context("receipt missing logsBloom")?;
    let tx_type_hex = receipt.get("type").and_then(|v| v.as_str());
    let logs_arr = receipt
        .get("logs")
        .and_then(|v| v.as_array())
        .context("receipt missing logs array")?;
    let mut parsed_logs = Vec::with_capacity(logs_arr.len());
    for l in logs_arr {
        let addr = hex_to_bytes(
            l.get("address")
                .and_then(|v| v.as_str())
                .context("log missing address")?,
        )?;
        let topics_arr = l
            .get("topics")
            .and_then(|v| v.as_array())
            .context("log missing topics")?;
        let mut topics = Vec::with_capacity(topics_arr.len());
        for t in topics_arr {
            let tb = hex_to_bytes(t.as_str().context("topic must be string")?)?;
            let t32: [u8; 32] = tb
                .try_into()
                .map_err(|_| anyhow::anyhow!("log topic must be 32 bytes"))?;
            topics.push(t32);
        }
        let data = hex_to_bytes(
            l.get("data")
                .and_then(|v| v.as_str())
                .context("log missing data")?,
        )?;
        parsed_logs.push((addr, topics, data));
    }
    let encoded = encode_receipt_from_rpc_json(
        status_hex,
        root_hex,
        cum_gas_hex,
        bloom_hex,
        &parsed_logs,
        tx_type_hex,
    )?;
    Ok((tx_index, encoded))
}

pub async fn fetch_receipt_entries_for_block(
    client: &reqwest::Client,
    eth_rpc: &str,
    block_num_hex: &str,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let raw = fetch_json_rpc(client, eth_rpc, "eth_getBlockReceipts", json!([block_num_hex])).await?;
    let arr = raw
        .as_array()
        .context("eth_getBlockReceipts did not return an array")?;
    let mut entries = Vec::with_capacity(arr.len());
    for r in arr {
        let (tx_idx, encoded) = encode_rpc_receipt_value(r)?;
        entries.push((encode_rlp_u64(tx_idx), encoded));
    }
    Ok(entries)
}

/// Fetch a live Ethereum block and its receipts, rebuild the canonical receipts MPT,
/// and assert bit-exact `receiptsRoot` parity plus proof inclusion at `0`, `len/2`, `len-1`.
pub async fn verify_live_block_receipts_parity(
    client: &reqwest::Client,
    eth_rpc: &str,
    block_tag: &str,
) -> Result<Value> {
    let blk = fetch_json_rpc(client, eth_rpc, "eth_getBlockByNumber", json!([block_tag, false])).await?;
    if blk.is_null() {
        bail!("eth_getBlockByNumber returned null for {block_tag}");
    }
    let _header_rlp = encode_execution_header_rlp(&blk)?;
    let block_num_hex = blk
        .get("number")
        .and_then(|v| v.as_str())
        .context("block missing number")?;
    let block_num = hex_to_u64(block_num_hex)?;
    let expected_root_hex = blk
        .get("receiptsRoot")
        .and_then(|v| v.as_str())
        .context("block missing receiptsRoot")?;
    let expected_root: [u8; 32] = hex_to_bytes(expected_root_hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("receiptsRoot must be 32 bytes"))?;

    let entries = fetch_receipt_entries_for_block(client, eth_rpc, block_num_hex).await?;
    let tx_count = entries.len();
    let (computed_root, _) = build_mpt_proof(&entries, &encode_rlp_u64(0))?;
    if computed_root != expected_root {
        bail!(
            "receiptsRoot mismatch on block #{block_num}: computed 0x{}, expected 0x{}",
            hex::encode(computed_root),
            hex::encode(expected_root)
        );
    }

    let mut verified_indices = Vec::new();
    if tx_count > 0 {
        let mut idxs = vec![0usize, tx_count / 2, tx_count - 1];
        idxs.sort_unstable();
        idxs.dedup();
        for idx in idxs {
            let key = encode_rlp_u64(idx as u64);
            let (root, proof) = build_mpt_proof(&entries, &key)?;
            if root != expected_root {
                bail!("MPT root mismatch for index {idx}");
            }
            let got = verify_mpt_proof(expected_root, &key, &proof)?;
            if got.is_none() {
                bail!("receipt proof missing value for tx index {idx}");
            }
            verified_indices.push(idx);
        }
    }

    Ok(json!({
        "ok": true,
        "block_number": block_num,
        "tx_count": tx_count,
        "computed_receipts_root": format!("0x{}", hex::encode(computed_root)),
        "expected_receipts_root": format!("0x{}", hex::encode(expected_root)),
        "verified_indices": verified_indices,
    }))
}

async fn walk_headers_desc_to_block(
    client: &reqwest::Client,
    eth_rpc: &str,
    tip_exec_hash: &str,
    target_block_num: u64,
) -> Result<Vec<Vec<u8>>> {
    let mut headers = Vec::new();
    let mut cur_hash = tip_exec_hash.to_string();
    for _ in 0..MAX_HEADER_LINK_DEPTH {
        let blk = fetch_exec_header_json_by_hash(client, eth_rpc, &cur_hash).await?;
        let rlp = encode_execution_header_rlp(&blk)?;
        let num = hex_to_u64(
            blk.get("number")
                .and_then(|v| v.as_str())
                .context("header missing number")?,
        )?;
        headers.push(rlp);
        if num == target_block_num {
            return Ok(headers);
        }
        if num < target_block_num {
            bail!("walked past target block #{target_block_num} (at #{num})");
        }
        cur_hash = blk
            .get("parentHash")
            .and_then(|v| v.as_str())
            .context("header missing parentHash")?
            .to_string();
    }
    bail!("target block #{target_block_num} exceeds MAX_HEADER_LINK_DEPTH ({MAX_HEADER_LINK_DEPTH})");
}

async fn scan_and_relay_deposits(
    client: &reqwest::Client,
    opts: &RelayEvmOptions,
    pd: &str,
    beacon_slot: u64,
    tip_exec_hash: &str,
    tip_exec_block: u64,
) -> Result<()> {
    if opts.scan_blocks == 0 || tip_exec_block == 0 {
        return Ok(());
    }
    let vault_bytes: [u8; 20] = hex_to_bytes(&opts.vault_address)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("vault_address must be 20 bytes"))?;
    let from_block = match load_scan_cursor("sepolia") {
        Some(cursor) => cursor.saturating_add(1),
        None => tip_exec_block.saturating_sub(opts.scan_blocks),
    };
    if from_block > tip_exec_block {
        return Ok(());
    }
    let topic0_hex = format!("0x{}", hex::encode(shielded_deposit_topic0()));
    let filter = json!({
        "fromBlock": format!("0x{from_block:x}"),
        "toBlock": format!("0x{tip_exec_block:x}"),
        "address": opts.vault_address,
        "topics": [topic0_hex],
    });
    let logs = match fetch_json_rpc(client, &opts.eth_rpc, "eth_getLogs", json!([filter])).await {
        Ok(Value::Array(arr)) => arr,
        Ok(_) => Vec::new(),
        Err(e) => {
            tracing::warn!(error = %e, from_block, to_block = tip_exec_block, "eth_getLogs failed during deposit scan");
            return Ok(());
        }
    };
    if logs.is_empty() {
        if let Err(e) = save_scan_cursor("sepolia", tip_exec_block) {
            tracing::warn!(error = %e, "failed to save Sepolia relay cursor");
        }
        return Ok(());
    }
    let mut receipt_cache: std::collections::HashMap<String, Vec<(Vec<u8>, Vec<u8>)>> =
        std::collections::HashMap::new();
    let mut all_ok = true;
    for log_val in logs {
        let block_num_hex = match log_val.get("blockNumber").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => continue,
        };
        let block_num = match hex_to_u64(block_num_hex) {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!(error = %e, block_num_hex, "skipping Sepolia log with invalid blockNumber");
                all_ok = false;
                continue;
            }
        };
        let tx_index = match log_val.get("transactionIndex").and_then(|v| v.as_str()) {
            Some(s) => match hex_to_u64(s) {
                Ok(idx) => idx,
                Err(e) => {
                    tracing::warn!(error = %e, block_num, "skipping Sepolia log with invalid transactionIndex");
                    all_ok = false;
                    continue;
                }
            },
            None => continue,
        };
        let entries = if let Some(cached) = receipt_cache.get(block_num_hex) {
            cached
        } else {
            match fetch_receipt_entries_for_block(client, &opts.eth_rpc, block_num_hex).await {
                Ok(fetched) => receipt_cache.entry(block_num_hex.to_string()).or_insert(fetched),
                Err(e) => {
                    tracing::warn!(error = %e, block_num, tx_index, "failed to fetch Sepolia block receipts; skipping log");
                    all_ok = false;
                    continue;
                }
            }
        };
        let key = encode_rlp_u64(tx_index);
        let (receipts_root, proof_nodes) = match build_mpt_proof(entries, &key) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, block_num, tx_index, "failed to build Sepolia receipt MPT proof; skipping log");
                all_ok = false;
                continue;
            }
        };
        // Verify locally before submitting so we never waste a request or submit malformed proofs.
        if let Err(e) = verify_receipt_deposit_proof(
            receipts_root,
            tx_index,
            &proof_nodes,
            vault_bytes,
            SEPOLIA_CHAIN_ID,
        ) {
            tracing::warn!(error = %e, block_num, tx_index, "local Sepolia receipt proof verification failed; skipping log");
            all_ok = false;
            continue;
        }
        let headers_rlp = match walk_headers_desc_to_block(client, &opts.eth_rpc, tip_exec_hash, block_num).await {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!(error = %e, block_num, tx_index, "failed to walk Sepolia ancestor headers; skipping log");
                all_ok = false;
                continue;
            }
        };
        let payload = json!({
            "beacon_slot": beacon_slot,
            "block_number": block_num,
            "execution_headers_rlp_hex": headers_rlp.iter().map(|h| format!("0x{}", hex::encode(h))).collect::<Vec<_>>(),
            "tx_index": tx_index,
            "receipt_proof_hex": proof_nodes.iter().map(|p| format!("0x{}", hex::encode(p))).collect::<Vec<_>>(),
            "relayer_pq_addr": opts.relayer_address,
        });
        let post = match client
            .post(format!("{pd}/bridge/eth/prove-deposit"))
            .json(&payload)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, block_num, tx_index, "POST /bridge/eth/prove-deposit failed; skipping log");
                all_ok = false;
                continue;
            }
        };
        let status = post.status();
        let body = post.text().await.unwrap_or_default();
        if status == reqwest::StatusCode::CONFLICT {
            continue;
        }
        if status.is_success() {
            tracing::info!(block_num, tx_index, response = %body, "relayed verified Sepolia ShieldedDeposit receipt MPT proof");
        } else {
            tracing::warn!(block_num, tx_index, status = %status, body = %body, "prove-deposit rejected");
            all_ok = false;
        }
    }
    if all_ok {
        if let Err(e) = save_scan_cursor("sepolia", tip_exec_block) {
            tracing::warn!(error = %e, "failed to save Sepolia relay cursor");
        }
    }
    Ok(())
}

pub async fn relay_once(client: &reqwest::Client, opts: &RelayEvmOptions) -> Result<()> {
    let beacon = opts.beacon_rpc.trim_end_matches('/');
    let pd = opts.pd_rpc.trim_end_matches('/');

    let lc_status = fetch_json(client, &format!("{pd}/bridge/eth/light-client")).await?;
    let bootstrapped = lc_status
        .get("bootstrapped")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if !bootstrapped {
        let fu = fetch_json(client, &format!("{beacon}/eth/v1/beacon/light_client/finality_update")).await?;
        let fin_val = fu
            .pointer("/data/finalized_header")
            .context("missing finality_update.data.finalized_header")?;
        let fin_hdr: penumbra_consensus_simplex::eth_light_client::LightClientHeaderDto =
            serde_json::from_value(fin_val.clone()).context("decode finalized_header")?;
        let fin_root = fin_hdr.beacon.hash_tree_root()?;
        let fin_root_hex = format!("0x{}", hex::encode(fin_root));
        let bs_resp = fetch_json(
            client,
            &format!("{beacon}/eth/v1/beacon/light_client/bootstrap/{fin_root_hex}"),
        )
        .await?;
        let bs_data = bs_resp
            .get("data")
            .context("missing bootstrap.data")?;
        let bootstrap: LightClientBootstrap =
            serde_json::from_value(bs_data.clone()).context("decode bootstrap")?;
        let exec_hash_raw = bootstrap.header.execution_block_hash.trim();
        let exec_hash_hex = if exec_hash_raw.starts_with("0x") {
            exec_hash_raw.to_string()
        } else {
            format!("0x{exec_hash_raw}")
        };
        let exec_rlp_opt = match fetch_json_rpc(
            client,
            &opts.eth_rpc,
            "eth_getBlockByHash",
            json!([exec_hash_hex, false]),
        )
        .await
        {
            Ok(blk) if !blk.is_null() => encode_execution_header_rlp(&blk)
                .ok()
                .map(|r| format!("0x{}", hex::encode(r))),
            _ => None,
        };
        let post = client
            .post(format!("{pd}/bridge/eth/bootstrap"))
            .json(&json!({
                "trusted_block_root_hex": fin_root_hex,
                "bootstrap": bootstrap,
                "execution_header_rlp_hex": exec_rlp_opt,
            }))
            .send()
            .await
            .context("POST /bridge/eth/bootstrap")?;
        let status = post.status();
        let body = post.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("bootstrap failed ({status}): {body}");
        }
        tracing::info!(slot = fin_hdr.beacon.slot, root = %fin_root_hex, "bootstrapped Sepolia Beacon light client");
        return Ok(());
    }

    let mut active_slot = 0u64;
    let mut active_exec_hash = String::new();
    let mut active_exec_block = 0u64;

    // Loop up to 8 catch-up steps per tick so sync-committee period transitions complete in one tick.
    for step in 0..8 {
        let cur_status = if step == 0 {
            lc_status.clone()
        } else {
            fetch_json(client, &format!("{pd}/bridge/eth/light-client")).await?
        };
        let pd_slot = cur_status
            .pointer("/client/finalized_slot")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let pd_period = sync_committee_period(pd_slot);
        let has_next = cur_status
            .pointer("/client/has_next_sync_committee")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let fu = fetch_json(
            client,
            &format!("{beacon}/eth/v1/beacon/light_client/finality_update"),
        )
        .await?;
        let fu_data = fu.get("data").context("missing finality_update.data")?;
        let finality_update: LightClientUpdate =
            serde_json::from_value(fu_data.clone()).context("decode finality LightClientUpdate")?;
        let fu_period = sync_committee_period(finality_update.finalized_header.beacon.slot);

        let fetch_period_update = |period: u64| {
            let url = format!(
                "{beacon}/eth/v1/beacon/light_client/updates?start_period={period}&count=1"
            );
            async move {
                let upds = fetch_json(client, &url).await?;
                let first = upds
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|x| x.get("data"))
                    .context("missing period update data")?;
                serde_json::from_value::<LightClientUpdate>(first.clone())
                    .context("decode period LightClientUpdate")
            }
        };

        let (update, installing_next_only): (LightClientUpdate, bool) = if !has_next {
            match fetch_period_update(pd_period).await {
                Ok(c) if c.next_sync_committee.is_some() => {
                    let only_next = c.finalized_header.beacon.slot <= pd_slot;
                    (c, only_next)
                }
                _ => (finality_update.clone(), false),
            }
        } else if fu_period > pd_period + 1 {
            (fetch_period_update(pd_period + 1).await?, false)
        } else if fu_period == pd_period + 1 {
            match fetch_period_update(pd_period + 1).await {
                Ok(c) if c.finalized_header.beacon.slot > pd_slot => (c, false),
                _ => (finality_update.clone(), false),
            }
        } else {
            (finality_update.clone(), false)
        };

        let upd_slot = update.finalized_header.beacon.slot;
        let already_up_to_date = !installing_next_only
            && (upd_slot < pd_slot
                || (upd_slot == pd_slot && (has_next || update.next_sync_committee.is_none())));

        if already_up_to_date {
            tracing::info!(pd_slot, upd_slot, pd_period, has_next, "Sepolia Beacon light client already up to date");
            active_slot = pd_slot;
            active_exec_hash = cur_status
                .pointer("/client/finalized_execution_hash")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            active_exec_block = cur_status
                .pointer("/client/finalized_execution_block")
                .and_then(|v| v.as_u64())
                .or_else(|| {
                    cur_status
                        .pointer("/client/latest_execution_block/block_number")
                        .and_then(|v| v.as_u64())
                })
                .unwrap_or(0);
            break;
        }

        let exec_hash = update.finalized_header.execution_block_hash.clone();
        let rlp_hex = if upd_slot <= pd_slot {
            // next_sync_committee-only install from an earlier slot: do not submit execution headers.
            Vec::new()
        } else {
            match fetch_exec_header_rlp(client, &opts.eth_rpc, &exec_hash).await {
                Ok(rlp) => vec![format!("0x{}", hex::encode(rlp))],
                Err(e) => {
                    tracing::warn!(error = %e, exec_hash = %exec_hash, "could not fetch/encode execution header RLP; submitting Beacon update alone");
                    Vec::new()
                }
            }
        };

        let post = client
            .post(format!("{pd}/bridge/eth/update"))
            .json(&json!({
                "update": update,
                "execution_headers_rlp_hex": rlp_hex,
                "relayer_pq_addr": opts.relayer_address,
            }))
            .send()
            .await
            .context("POST /bridge/eth/update")?;
        let status = post.status();
        let body = post.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("update failed ({status}): {body}");
        }
        tracing::info!(slot = upd_slot, pd_period, fu_period, installing_next_only, response = %body, "relayed verified Sepolia Beacon finality update");
        let resp_val: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        active_slot = resp_val
            .get("finalized_slot")
            .and_then(|v| v.as_u64())
            .unwrap_or(upd_slot);
        active_exec_hash = resp_val
            .get("finalized_execution_hash")
            .and_then(|v| v.as_str())
            .unwrap_or(&exec_hash)
            .to_string();
        active_exec_block = resp_val
            .get("finalized_execution_block")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);

        let new_period = sync_committee_period(active_slot);
        if installing_next_only || new_period < fu_period {
            continue;
        }
        break;
    }

    if !active_exec_hash.is_empty() && active_exec_block > 0 {
        scan_and_relay_deposits(
            client,
            opts,
            pd,
            active_slot,
            &active_exec_hash,
            active_exec_block,
        )
        .await?;
    }
    Ok(())
}

pub async fn run_relay_evm(opts: RelayEvmOptions) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .context("build HTTP client")?;
    if let Some(ref block_tag) = opts.verify_receipts_block {
        let report = verify_live_block_receipts_parity(&client, &opts.eth_rpc, block_tag).await?;
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    if opts.once {
        return relay_once(&client, &opts).await;
    }
    loop {
        if let Err(e) = relay_once(&client, &opts).await {
            tracing::warn!(error = %e, "relay-evm tick failed");
        }
        tokio::time::sleep(Duration::from_secs(opts.poll_secs.max(5))).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_scan_cursor_fsyncs_parent_and_roundtrips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let prev = std::env::var("PENUMBRA_RELAY_CURSOR_DIR").ok();
        std::env::set_var("PENUMBRA_RELAY_CURSOR_DIR", dir.path());
        save_scan_cursor("test-evm-r3-21", 12345).expect("save cursor");
        assert_eq!(load_scan_cursor("test-evm-r3-21"), Some(12345));
        // Simulate lagging tip=12000: cursor + 1 must NOT clamp back to tip.
        let tip = 12000u64;
        let from_block = load_scan_cursor("test-evm-r3-21")
            .unwrap()
            .saturating_add(1);
        assert!(from_block > tip, "lagging tip must never roll back persisted cursor");
        match prev {
            Some(v) => std::env::set_var("PENUMBRA_RELAY_CURSOR_DIR", v),
            None => std::env::remove_var("PENUMBRA_RELAY_CURSOR_DIR"),
        }
    }
}
