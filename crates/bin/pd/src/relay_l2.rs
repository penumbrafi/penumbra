//! Standalone permissionless L2 light-client relayer (`pd relay-l2`) for:
//!  - **Base Sepolia (`84532`)**: OP Stack Fault Proofs (`AnchorStateRegistry` / `DisputeGameFactory`)
//!  - **Arbitrum Sepolia (`421614`)**: BoLD (`AssertionConfirmed` + Outbox Merkle proofs)
//!
//! Runs strictly outside validator consensus. Anchors both L2s to Penumbra's already-verified
//! Ethereum Sepolia L1 Beacon Light Client (`GET /bridge/eth/light-client`).

use std::time::Duration;

use anyhow::{bail, Context, Result};
use penumbra_consensus_simplex::eth_mpt::{
    build_mpt_proof, decode_eip1186_storage_word, encode_rlp_u64, keccak256,
    shielded_deposit_topic0, shielded_deposit_v2_topic0,
};
use penumbra_consensus_simplex::l2_light_client::{
    compute_op_output_root, dynamic_array_element_slot, parse_base_game_cwia,
    verify_arb_assertion_confirmed_receipt, verify_base_l2_update, BaseAnchorSource, BaseL2Update,
    ARB_ASSERTION_CONFIRMED_TOPIC0, ARB_SEPOLIA_ROLLUP_CORE, BASE_ASR_ANCHOR_GAME_SLOT,
    BASE_DGF_DISPUTE_GAMES_SLOT, BASE_SEPOLIA_ANCHOR_STATE_REGISTRY,
    BASE_SEPOLIA_DISPUTE_GAME_FACTORY,
};
use serde_json::{json, Value};

use crate::relay_evm::{
    encode_execution_header_rlp, fetch_json, fetch_json_rpc, fetch_receipt_entries_for_block,
    hex_to_bytes, hex_to_u64,
};

pub const DEFAULT_L2_VAULT: &str = "0x982494c173b3482821d8b2e845f044704d24fb57";

#[derive(Clone, Debug)]
pub struct RelayL2Options {
    pub eth_rpc: String,
    pub base_rpc: String,
    pub arb_rpc: String,
    pub pd_rpc: String,
    pub relayer_address: Option<String>,
    pub vault_address: String,
    pub verify_arb: bool,
    pub verify_base: bool,
    pub poll_secs: u64,
    pub once: bool,
}

impl Default for RelayL2Options {
    fn default() -> Self {
        Self {
            eth_rpc: "https://ethereum-sepolia-rpc.publicnode.com".to_string(),
            base_rpc: "https://base-sepolia-rpc.publicnode.com".to_string(),
            arb_rpc: "https://sepolia-rollup.arbitrum.io/rpc".to_string(),
            pd_rpc: "https://pq.penumbra2.rotko.net".to_string(),
            relayer_address: None,
            vault_address: DEFAULT_L2_VAULT.to_string(),
            verify_arb: false,
            verify_base: false,
            poll_secs: 60,
            once: false,
        }
    }
}

fn hex_vec_from_proof(arr: &Value) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    for item in arr.as_array().context("proof array missing")? {
        out.push(hex_to_bytes(item.as_str().context("proof node not string")?)?);
    }
    Ok(out)
}

fn hex_vec_to_json(items: &[Vec<u8>]) -> Vec<String> {
    items.iter().map(|b| format!("0x{}", hex::encode(b))).collect()
}

async fn fetch_block_header_rlp(
    client: &reqwest::Client,
    rpc_url: &str,
    tag: &str,
) -> Result<(Value, Vec<u8>)> {
    let blk = fetch_json_rpc(client, rpc_url, "eth_getBlockByNumber", json!([tag, false])).await?;
    if blk.is_null() {
        bail!("eth_getBlockByNumber({tag}) returned null");
    }
    let rlp = encode_execution_header_rlp(&blk)?;
    Ok((blk, rlp))
}

async fn fetch_block_header_rlp_by_hash(
    client: &reqwest::Client,
    rpc_url: &str,
    hash: &str,
) -> Result<(Value, Vec<u8>)> {
    let blk = fetch_json_rpc(client, rpc_url, "eth_getBlockByHash", json!([hash, false])).await?;
    if blk.is_null() {
        bail!("eth_getBlockByHash({hash}) returned null");
    }
    let rlp = encode_execution_header_rlp(&blk)?;
    Ok((blk, rlp))
}

/// Find the latest `AssertionConfirmed` event on Sepolia `RollupCore` up to `to_l1_block`,
/// querying in 500-block chunks backwards so pruned-history RPCs return recent hits cleanly.
async fn build_arb_update_payload(
    client: &reqwest::Client,
    opts: &RelayL2Options,
    to_l1_block: u64,
    lookback_l1: u64,
) -> Result<Option<Value>> {
    let rc_hex = format!("0x{}", hex::encode(ARB_SEPOLIA_ROLLUP_CORE));
    let topic0 = format!("0x{}", hex::encode(ARB_ASSERTION_CONFIRMED_TOPIC0));
    let min_l1 = to_l1_block.saturating_sub(lookback_l1);
    let mut chunk_end = to_l1_block;
    let mut found_log: Option<Value> = None;
    while chunk_end >= min_l1 {
        let chunk_start = chunk_end.saturating_sub(499).max(min_l1);
        match fetch_json_rpc(
            client,
            &opts.eth_rpc,
            "eth_getLogs",
            json!([{
                "fromBlock": format!("0x{chunk_start:x}"),
                "toBlock": format!("0x{chunk_end:x}"),
                "address": rc_hex,
                "topics": [topic0],
            }]),
        )
        .await
        {
            Ok(logs) => {
                if let Some(last) = logs.as_array().and_then(|a| a.last()).cloned() {
                    found_log = Some(last);
                    break;
                }
            }
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("4444") || msg.contains("pruned") {
                    tracing::debug!(chunk_start, chunk_end, "stopping Sepolia log scan at pruned boundary");
                    break;
                }
                return Err(e);
            }
        }
        if chunk_start == 0 || chunk_start <= min_l1 {
            break;
        }
        chunk_end = chunk_start - 1;
    }
    let Some(last_log) = found_log else {
        return Ok(None);
    };
    let l1_blk_hex = last_log
        .get("blockNumber")
        .and_then(|v| v.as_str())
        .context("AssertionConfirmed missing blockNumber")?;
    let l1_blk = hex_to_u64(l1_blk_hex)?;
    let tx_index = hex_to_u64(
        last_log
            .get("transactionIndex")
            .and_then(|v| v.as_str())
            .context("AssertionConfirmed missing transactionIndex")?,
    )?;
    let entries = fetch_receipt_entries_for_block(client, &opts.eth_rpc, l1_blk_hex).await?;
    let key = encode_rlp_u64(tx_index);
    let (l1_receipts_root, l1_receipt_proof) = build_mpt_proof(&entries, &key)?;
    let (_assertion_hash, l2_block_hash, _send_root) = verify_arb_assertion_confirmed_receipt(
        l1_receipts_root,
        tx_index,
        &l1_receipt_proof,
        ARB_SEPOLIA_ROLLUP_CORE,
    )?;
    let (_l2_blk, l2_hdr_rlp) = fetch_block_header_rlp_by_hash(
        client,
        &opts.arb_rpc,
        &format!("0x{}", hex::encode(l2_block_hash)),
    )
    .await?;
    // Walk L1 ancestors descending from `to_l1_block` down to `l1_blk` (up to MAX_HEADER_LINK_DEPTH=512).
    let mut l1_ancestors: Vec<Vec<u8>> = Vec::new();
    if l1_blk < to_l1_block && to_l1_block - l1_blk <= 512 {
        let (anchor, _) = fetch_block_header_rlp(client, &opts.eth_rpc, &format!("0x{to_l1_block:x}")).await?;
        let mut cur_parent = anchor
            .get("parentHash")
            .and_then(|v| v.as_str())
            .context("anchor missing parentHash")?
            .to_string();
        for _ in 0..512 {
            let (b, rlp) = fetch_block_header_rlp_by_hash(client, &opts.eth_rpc, &cur_parent).await?;
            let bn = hex_to_u64(b.get("number").and_then(|v| v.as_str()).context("missing num")?)?;
            l1_ancestors.push(rlp);
            if bn == l1_blk {
                break;
            }
            cur_parent = b
                .get("parentHash")
                .and_then(|v| v.as_str())
                .context("missing parentHash")?
                .to_string();
        }
    }
    Ok(Some(json!({
        "l1_block_number": l1_blk,
        "l1_anchor_block_number": to_l1_block,
        "l1_ancestor_headers_rlp_hex": hex_vec_to_json(&l1_ancestors),
        "l1_tx_index": tx_index,
        "l1_receipt_proof_hex": hex_vec_to_json(&l1_receipt_proof),
        "l2_header_rlp_hex": format!("0x{}", hex::encode(l2_hdr_rlp)),
        "relayer_pq_addr": opts.relayer_address,
    })))
}

async fn verify_arb_live(client: &reqwest::Client, opts: &RelayL2Options) -> Result<Value> {
    let latest_l1 = hex_to_u64(
        fetch_json_rpc(client, &opts.eth_rpc, "eth_blockNumber", json!([]))
            .await?
            .as_str()
            .context("missing eth_blockNumber")?,
    )?;
    let payload = build_arb_update_payload(client, opts, latest_l1, 10_000)
        .await?
        .context("no AssertionConfirmed found in last 10,000 Sepolia blocks")?;
    let l1_blk = payload["l1_block_number"].as_u64().unwrap_or(0);
    let l2_rlp = hex_to_bytes(payload["l2_header_rlp_hex"].as_str().unwrap_or("0x"))?;
    let l2_hash = keccak256(&l2_rlp);
    let l2_hdr = penumbra_consensus_simplex::eth_mpt::verify_and_decode_execution_header(
        &l2_rlp, l2_hash,
    )?;
    Ok(json!({
        "ok": true,
        "chain_id": 421614,
        "l1_block": l1_blk,
        "l2_block": l2_hdr.block_number,
        "l2_hash": format!("0x{}", hex::encode(l2_hash)),
        "l2_state_root": format!("0x{}", hex::encode(l2_hdr.state_root)),
        "l2_receipts_root": format!("0x{}", hex::encode(l2_hdr.receipts_root)),
    }))
}

async fn verify_base_live(client: &reqwest::Client, opts: &RelayL2Options) -> Result<Value> {
    let (l1_blk, l1_rlp) = fetch_block_header_rlp(client, &opts.eth_rpc, "latest").await?;
    let l1_num = hex_to_u64(l1_blk["number"].as_str().context("missing L1 num")?)?;
    let l1_state_root: [u8; 32] = hex_to_bytes(l1_blk["stateRoot"].as_str().context("missing stateRoot")?)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("stateRoot not 32 bytes"))?;
    let asr_hex = format!("0x{}", hex::encode(BASE_SEPOLIA_ANCHOR_STATE_REGISTRY));
    let slot2_hex = format!("0x{:064x}", BASE_ASR_ANCHOR_GAME_SLOT);
    let asr_proof = fetch_json_rpc(
        client,
        &opts.eth_rpc,
        "eth_getProof",
        json!([asr_hex, [slot2_hex], format!("0x{l1_num:x}")]),
    )
    .await?;
    let asr_acct_proof = hex_vec_from_proof(&asr_proof["accountProof"])?;
    let asr_slot2_proof = hex_vec_from_proof(&asr_proof["storageProof"][0]["proof"])?;
    let slot2_val_hex = asr_proof["storageProof"][0]["value"]
        .as_str()
        .context("missing ASR slot 2 value")?;
    let slot2_raw = hex_to_bytes(slot2_val_hex)?;
    if slot2_raw.len() > 32 {
        anyhow::bail!("ASR slot 2 value exceeds 32 bytes ({})", slot2_raw.len());
    }
    let mut game_proxy = [0u8; 20];
    let pad = 32usize - slot2_raw.len();
    let mut word = [0u8; 32];
    word[pad..].copy_from_slice(&slot2_raw);
    game_proxy.copy_from_slice(&word[12..32]);
    let game_hex = format!("0x{}", hex::encode(game_proxy));
    let game_proof = fetch_json_rpc(
        client,
        &opts.eth_rpc,
        "eth_getProof",
        json!([game_hex, [], format!("0x{l1_num:x}")]),
    )
    .await?;
    let game_acct_proof = hex_vec_from_proof(&game_proof["accountProof"])?;
    let game_code_hex = fetch_json_rpc(
        client,
        &opts.eth_rpc,
        "eth_getCode",
        json!([game_hex, format!("0x{l1_num:x}")]),
    )
    .await?;
    let game_code = hex_to_bytes(game_code_hex.as_str().context("missing game code")?)?;
    let (root_claim, l2_blk_num) = parse_base_game_cwia(&game_code)?;
    let (l2_blk, l2_rlp) =
        fetch_block_header_rlp(client, &opts.base_rpc, &format!("0x{l2_blk_num:x}")).await?;
    let l2_hash = keccak256(&l2_rlp);
    let _ = (l1_rlp, asr_acct_proof, asr_slot2_proof, game_acct_proof, l2_blk);
    // Note: public Base Sepolia RPCs enforce a 10,000-block eth_getProof window, so an
    // archive RPC or cached withdrawalStorageRoot is needed to run the full offline check
    // on historical resolved games; we report that honestly.
    let wd_res = fetch_json_rpc(
        client,
        &opts.base_rpc,
        "eth_getProof",
        json!(["0x4200000000000000000000000000000000000016", [], format!("0x{l2_blk_num:x}")]),
    )
    .await;
    let output_root_verified = match wd_res {
        Ok(p) => {
            if let Some(sh) = p.get("storageHash").and_then(|v| v.as_str()) {
                let wd: [u8; 32] = hex_to_bytes(sh)?.try_into().unwrap_or([0u8; 32]);
                let hdr = penumbra_consensus_simplex::eth_mpt::verify_and_decode_execution_header(
                    &l2_rlp, l2_hash,
                )?;
                let calc = compute_op_output_root(hdr.state_root, wd, hdr.block_hash);
                let upd = BaseL2Update {
                    l1_block_number: l1_num,
                    source: BaseAnchorSource::AnchorStateRegistry {
                        asr_account_proof: hex_vec_from_proof(&asr_proof["accountProof"])?,
                        asr_slot2_proof: hex_vec_from_proof(&asr_proof["storageProof"][0]["proof"])?,
                    },
                    game_account_proof: hex_vec_from_proof(&game_proof["accountProof"])?,
                    game_code: game_code.clone(),
                    l2_header_rlp: l2_rlp.clone(),
                    withdrawal_storage_root: wd,
                };
                let ok = verify_base_l2_update(
                    l1_state_root,
                    &upd,
                    BASE_SEPOLIA_ANCHOR_STATE_REGISTRY,
                    BASE_SEPOLIA_DISPUTE_GAME_FACTORY,
                )
                .is_ok();
                json!({"verified": ok, "computed": format!("0x{}", hex::encode(calc))})
            } else {
                json!({"verified": false, "reason": "missing storageHash"})
            }
        }
        Err(e) => json!({"verified": false, "reason": e.to_string()}),
    };
    let _ = (decode_eip1186_storage_word, dynamic_array_element_slot, BASE_DGF_DISPUTE_GAMES_SLOT, shielded_deposit_topic0, shielded_deposit_v2_topic0);
    Ok(json!({
        "ok": true,
        "chain_id": 84532,
        "l1_block": l1_num,
        "asr_anchor_game": game_hex,
        "l2_block": l2_blk_num,
        "root_claim": format!("0x{}", hex::encode(root_claim)),
        "l2_block_hash": format!("0x{}", hex::encode(l2_hash)),
        "output_root_check": output_root_verified,
    }))
}

async fn run_one_pass(client: &reqwest::Client, opts: &RelayL2Options) -> Result<()> {
    let pd = opts.pd_rpc.trim_end_matches('/');
    let eth_status = fetch_json(client, &format!("{pd}/bridge/eth/light-client")).await?;
    if eth_status.get("bootstrapped").and_then(|v| v.as_bool()) != Some(true) {
        tracing::info!("Sepolia L1 light client not bootstrapped yet; skipping L2 pass");
        return Ok(());
    }
    let finalized_l1 = eth_status
        .pointer("/client/finalized_execution_block")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if finalized_l1 == 0 {
        return Ok(());
    }
    // 1. Arbitrum Sepolia BoLD update
    match build_arb_update_payload(client, opts, finalized_l1, 5_000).await {
        Ok(Some(payload)) => {
            let resp = client
                .post(format!("{pd}/bridge/arb/update"))
                .json(&payload)
                .send()
                .await?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if status.is_success() {
                tracing::info!(resp = %text, "submitted Arbitrum Sepolia BoLD update");
            } else {
                tracing::warn!(%status, resp = %text, "Arbitrum update rejected");
            }
        }
        Ok(None) => tracing::debug!(finalized_l1, "no new Arbitrum AssertionConfirmed in window"),
        Err(e) => tracing::warn!(error = %e, "Arbitrum update build failed"),
    }

    // 2. Scan confirmed Arbitrum Sepolia Vault V2 deposits & prove via Outbox Merkle branch
    if let Ok(arb_status) = fetch_json(client, &format!("{pd}/bridge/arb/light-client")).await {
        let finalized_l2 = arb_status
            .get("finalized_l2_block")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        if finalized_l2 > 0 {
            let topic0 = format!("0x{}", hex::encode(shielded_deposit_v2_topic0()));
            let from_l2 = finalized_l2.saturating_sub(2_000);
            if let Ok(Value::Array(logs)) = fetch_json_rpc(
                client,
                &opts.arb_rpc,
                "eth_getLogs",
                json!([{
                    "fromBlock": format!("0x{from_l2:x}"),
                    "toBlock": format!("0x{finalized_l2:x}"),
                    "address": opts.vault_address,
                    "topics": [topic0],
                }]),
            )
            .await
            {
                // ArbSys L2ToL1Tx(address caller, address indexed destination, uint256 indexed hash, uint256 indexed position, uint256 arbBlockNum, uint256 ethBlockNum, uint256 timestamp, uint256 callvalue, bytes data)
                let l2_to_l1_topic0 = "0x3e7aafa77dbf186b7fd488006beff893744caa3c4f6f299e8a709fa2087374fc";
                for log in logs {
                    let Some(tx_hash) = log.get("transactionHash").and_then(|v| v.as_str()) else { continue };
                    let Ok(receipt) = fetch_json_rpc(client, &opts.arb_rpc, "eth_getTransactionReceipt", json!([tx_hash])).await else { continue };
                    let Some(rlogs) = receipt.get("logs").and_then(|v| v.as_array()) else { continue };
                    let Some(arb_log) = rlogs.iter().find(|rl| {
                        rl.get("address").and_then(|v| v.as_str()).is_some_and(|a| a.eq_ignore_ascii_case("0x0000000000000000000000000000000000000064"))
                            && rl.pointer("/topics/0").and_then(|v| v.as_str()).is_some_and(|t| t.eq_ignore_ascii_case(l2_to_l1_topic0))
                    }) else { continue };
                    let Some(pos_hex) = arb_log.pointer("/topics/3").and_then(|v| v.as_str()) else { continue };
                    let Ok(position) = hex_to_u64(pos_hex) else { continue };
                    let Ok(ldata) = hex_to_bytes(arb_log.get("data").and_then(|v| v.as_str()).unwrap_or("0x")) else { continue };
                    // Non-indexed ABI layout: caller(0..32), arbBlockNum(32..64), ethBlockNum(64..96), timestamp(96..128), callvalue(128..160), bytesOffset(160..192), bytesLen(192..224), bytesData(224..)
                    if ldata.len() < 224 { continue; }
                    let vault_hex_norm = opts.vault_address.trim_start_matches("0x").to_ascii_lowercase();
                    let caller_hex = hex::encode(&ldata[12..32]);
                    if caller_hex != vault_hex_norm { continue; }
                    let dest_ok = arb_log
                        .pointer("/topics/2")
                        .and_then(|v| v.as_str())
                        .is_some_and(|t| {
                            let clean = t.trim_start_matches("0x").to_ascii_lowercase();
                            clean.len() == 64 && clean[24..] == vault_hex_norm
                        });
                    if !dest_ok { continue; }
                    let bytes_offset = u64::from_be_bytes(ldata[184..192].try_into().unwrap_or([0; 8]));
                    if bytes_offset != 192 { continue; }
                    let arb_blk = u64::from_be_bytes(ldata[56..64].try_into().unwrap_or([0; 8]));
                    let l1_blk = u64::from_be_bytes(ldata[88..96].try_into().unwrap_or([0; 8]));
                    let l2_ts = u64::from_be_bytes(ldata[120..128].try_into().unwrap_or([0; 8]));
                    let payload_len = usize::try_from(u64::from_be_bytes(ldata[216..224].try_into().unwrap_or([0; 8]))).unwrap_or(0);
                    let Some(payload_end) = 224usize.checked_add(payload_len) else { continue };
                    if ldata.len() < payload_end { continue; }
                    let payload_hex = format!("0x{}", hex::encode(&ldata[224..payload_end]));
                    // Query ArbSys(0x64).sendMerkleTreeState() -> selector 0x7aeecd2a (must use from=address(0)) for exact confirmed sendCount.
                    let Ok(tree_state_res) = fetch_json_rpc(
                        client,
                        &opts.arb_rpc,
                        "eth_call",
                        json!([{"from": "0x0000000000000000000000000000000000000000", "to": "0x0000000000000000000000000000000000000064", "data": "0x7aeecd2a"}, format!("0x{finalized_l2:x}")]),
                    )
                    .await else { continue };
                    let Ok(ts_raw) = hex_to_bytes(tree_state_res.as_str().unwrap_or("0x")) else { continue };
                    // ABI layout: (uint256 size, bytes32 root, bytes32[] partials) -> size is bytes 0..32 (low u64 at 24..32).
                    if ts_raw.len() < 32 { continue; }
                    let send_count = u64::from_be_bytes(ts_raw[24..32].try_into().unwrap_or([0; 8]));
                    if send_count <= position { continue; }
                    // Call NodeInterface(0xC8).constructOutboxProof(size, leaf) -> selector 0x42696350
                    let call_data = format!("0x42696350{:064x}{:064x}", send_count, position);
                    let Ok(proof_res) = fetch_json_rpc(
                        client,
                        &opts.arb_rpc,
                        "eth_call",
                        json!([{"to": "0x00000000000000000000000000000000000000c8", "data": call_data}, format!("0x{finalized_l2:x}")]),
                    )
                    .await else { continue };
                    let Ok(proof_raw) = hex_to_bytes(proof_res.as_str().unwrap_or("0x")) else { continue };
                    // ABI decode (bytes32 send, bytes32 root, bytes32[] proof) with checked arithmetic.
                    if proof_raw.len() < 128 { continue; }
                    let Some(proof_off) = proof_raw.get(88..96).and_then(|s| s.try_into().ok()).map(u64::from_be_bytes).and_then(|v| usize::try_from(v).ok()) else { continue };
                    let Some(count_end) = proof_off.checked_add(32) else { continue };
                    if count_end > proof_raw.len() { continue; }
                    let Some(n_sibs) = proof_raw.get(proof_off + 24..count_end).and_then(|s| s.try_into().ok()).map(u64::from_be_bytes).and_then(|v| usize::try_from(v).ok()) else { continue };
                    let Some(proof_bytes_len) = n_sibs.checked_mul(32) else { continue };
                    let Some(proof_end) = count_end.checked_add(proof_bytes_len) else { continue };
                    if proof_end > proof_raw.len() { continue; }
                    let mut outbox_proof_hex = Vec::with_capacity(n_sibs);
                    for i in 0..n_sibs {
                        let s = count_end + i * 32;
                        outbox_proof_hex.push(format!("0x{}", hex::encode(&proof_raw[s..s + 32])));
                    }
                    let presp = client
                        .post(format!("{pd}/bridge/arb/prove-deposit"))
                        .json(&json!({
                            "l2_block_number": finalized_l2,
                            "outbox_l2_block": arb_blk,
                            "outbox_leaf_index": position,
                            "outbox_proof_hex": outbox_proof_hex,
                            "outbox_l1_block": l1_blk,
                            "outbox_l2_timestamp": l2_ts,
                            "outbox_payload_hex": payload_hex,
                            "relayer_pq_addr": opts.relayer_address,
                        }))
                        .send()
                        .await?;
                    let ps = presp.status();
                    let pt = presp.text().await.unwrap_or_default();
                    if ps.is_success() {
                        tracing::info!(position, resp = %pt, "Arbitrum deposit proven via Outbox Merkle");
                    } else if ps.as_u16() != 409 {
                        tracing::warn!(position, %ps, resp = %pt, "Arbitrum deposit proof rejected");
                    }
                }
            }
        }
    }

    // 3. Base Sepolia OP Stack output-root cache + resolved game submission.
    // Public Base Sepolia RPCs cap `eth_getProof` to the latest 10,000 blocks while fault-proof
    // games settle ~3.5d behind tip, so we cache `(l2_block_number -> withdrawal_storage_root)`
    // while fresh and submit `/bridge/base/update` automatically once resolved (`status == 2`).
    if let Err(e) = cache_and_relay_base_outputs(client, opts, pd, finalized_l1).await {
        tracing::debug!(error = %e, "Base output cache pass skipped");
    }
    Ok(())
}

fn base_output_cache_path() -> std::path::PathBuf {
    if let Ok(p) = std::env::var("PENUMBRA_L2_CACHE_PATH") {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            return std::path::PathBuf::from(trimmed);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return std::path::PathBuf::from(home).join(".cache/penumbra2-base-output-cache.json");
        }
    }
    std::path::PathBuf::from(".cache/penumbra2-base-output-cache.json")
}

fn atomic_write_private_json(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!(
        "json.{}.{}.tmp",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let res = (|| -> Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        #[cfg(unix)]
        {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            std::fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct BaseOutputCache {
    #[serde(default)]
    games: std::collections::BTreeMap<u64, CachedBaseGame>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone)]
struct CachedBaseGame {
    game_index: u64,
    game_proxy: String,
    l2_block_number: u64,
    withdrawal_storage_root_hex: String,
}

async fn cache_and_relay_base_outputs(
    client: &reqwest::Client,
    opts: &RelayL2Options,
    pd: &str,
    finalized_l1: u64,
) -> Result<()> {
    let cache_path = base_output_cache_path();
    let mut cache: BaseOutputCache = match std::fs::read_to_string(&cache_path) {
        Ok(s) => serde_json::from_str(&s)
            .with_context(|| format!("corrupt BaseOutputCache at {} (refusing silent reset)", cache_path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => BaseOutputCache::default(),
        Err(e) => {
            return Err(e).with_context(|| format!("read BaseOutputCache at {}", cache_path.display()));
        }
    };

    let dgf_hex = format!("0x{}", hex::encode(BASE_SEPOLIA_DISPUTE_GAME_FACTORY));
    let cnt_hex = fetch_json_rpc(
        client,
        &opts.eth_rpc,
        "eth_call",
        json!([{"to": dgf_hex, "data": "0x4d1975b4"}, format!("0x{finalized_l1:x}")]),
    )
    .await?;
    let game_count = hex_to_u64(cnt_hex.as_str().context("DGF gameCount")?)?;
    if game_count == 0 {
        return Ok(());
    }
    let latest_idx = game_count - 1;
    if !cache.games.contains_key(&latest_idx) {
        let g_call = format!("0x43200a3f{:064x}", latest_idx);
        if let Ok(raw) = fetch_json_rpc(
            client,
            &opts.eth_rpc,
            "eth_call",
            json!([{"to": dgf_hex, "data": g_call}, format!("0x{finalized_l1:x}")]),
        )
        .await
        {
            if let Ok(bytes) = hex_to_bytes(raw.as_str().unwrap_or("0x")) {
                if bytes.len() >= 96 {
                    let proxy_hex = format!("0x{}", hex::encode(&bytes[76..96]));
                    if let Ok(code_val) = fetch_json_rpc(
                        client,
                        &opts.eth_rpc,
                        "eth_getCode",
                        json!([proxy_hex, format!("0x{finalized_l1:x}")]),
                    )
                    .await
                    {
                        if let Ok(code) = hex_to_bytes(code_val.as_str().unwrap_or("0x")) {
                            if let Ok((_rc, l2_blk)) = parse_base_game_cwia(&code) {
                                // Only cache if within the public RPC's `eth_getProof` window
                                if let Ok(p) = fetch_json_rpc(
                                    client,
                                    &opts.base_rpc,
                                    "eth_getProof",
                                    json!(["0x4200000000000000000000000000000000000016", [], format!("0x{l2_blk:x}")]),
                                )
                                .await
                                {
                                    if let Some(sh) = p.get("storageHash").and_then(|v| v.as_str()) {
                                        cache.games.insert(
                                            latest_idx,
                                            CachedBaseGame {
                                                game_index: latest_idx,
                                                game_proxy: proxy_hex,
                                                l2_block_number: l2_blk,
                                                withdrawal_storage_root_hex: sh.to_string(),
                                            },
                                        );
                                        while cache.games.len() > 2048 {
                                            if let Some(&oldest) = cache.games.keys().next() {
                                                cache.games.remove(&oldest);
                                            } else {
                                                break;
                                            }
                                        }
                                        let serialized = serde_json::to_vec_pretty(&cache)
                                            .context("serialize BaseOutputCache")?;
                                        atomic_write_private_json(&cache_path, &serialized)
                                            .with_context(|| format!("write BaseOutputCache at {}", cache_path.display()))?;
                                        tracing::info!(game_index = latest_idx, l2_blk, "cached Base Sepolia withdrawalStorageRoot");
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Check cached games for resolution (`status() == 2` DEFENDER_WINS)
    for g in cache.games.values() {
        let st_hex = match fetch_json_rpc(
            client,
            &opts.eth_rpc,
            "eth_call",
            json!([{"to": g.game_proxy, "data": "0x200d2ed2"}, format!("0x{finalized_l1:x}")]),
        )
        .await
        {
            Ok(v) => v,
            Err(_) => continue,
        };
        let status = st_hex
            .as_str()
            .and_then(|s| hex_to_u64(s).ok())
            .unwrap_or(0);
        if status != 2 {
            continue;
        }
        let slot = dynamic_array_element_slot(BASE_DGF_DISPUTE_GAMES_SLOT, g.game_index);
        let slot_hex = format!("0x{}", hex::encode(slot));
        let dgf_proof = fetch_json_rpc(
            client,
            &opts.eth_rpc,
            "eth_getProof",
            json!([dgf_hex, [slot_hex], format!("0x{finalized_l1:x}")]),
        )
        .await?;
        let game_proof = fetch_json_rpc(
            client,
            &opts.eth_rpc,
            "eth_getProof",
            json!([g.game_proxy, [format!("0x{:064x}", 0u64)], format!("0x{finalized_l1:x}")]),
        )
        .await?;
        let game_code = hex_to_bytes(
            fetch_json_rpc(client, &opts.eth_rpc, "eth_getCode", json!([g.game_proxy, format!("0x{finalized_l1:x}")]))
                .await?
                .as_str()
                .context("game code")?,
        )?;
        let (_l2_blk, l2_rlp) =
            fetch_block_header_rlp(client, &opts.base_rpc, &format!("0x{:x}", g.l2_block_number)).await?;
        let wd_bytes: [u8; 32] = hex_to_bytes(&g.withdrawal_storage_root_hex)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("wd root not 32B"))?;
        let upd = BaseL2Update {
            l1_block_number: finalized_l1,
            source: BaseAnchorSource::DisputeGameFactory {
                game_index: g.game_index,
                dgf_account_proof: hex_vec_from_proof(&dgf_proof["accountProof"])?,
                dgf_slot_proof: hex_vec_from_proof(&dgf_proof["storageProof"][0]["proof"])?,
                game_status_proof: hex_vec_from_proof(&game_proof["storageProof"][0]["proof"])?,
            },
            game_account_proof: hex_vec_from_proof(&game_proof["accountProof"])?,
            game_code,
            l2_header_rlp: l2_rlp,
            withdrawal_storage_root: wd_bytes,
        };
        let resp = client
            .post(format!("{pd}/bridge/base/update"))
            .json(&json!({
                "update": upd,
                "relayer_pq_addr": opts.relayer_address,
            }))
            .send()
            .await?;
        let rs = resp.status();
        let rt = resp.text().await.unwrap_or_default();
        if rs.is_success() {
            tracing::info!(game_index = g.game_index, l2_blk = g.l2_block_number, resp = %rt, "submitted resolved Base Sepolia L2 update");
        }
    }
    Ok(())
}

pub async fn run_relay_l2(opts: RelayL2Options) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("penumbra2-relay-l2/0.1")
        .build()?;
    if opts.verify_arb {
        let out = verify_arb_live(&client, &opts).await?;
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    if opts.verify_base {
        let out = verify_base_live(&client, &opts).await?;
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    loop {
        if let Err(e) = run_one_pass(&client, &opts).await {
            tracing::warn!(error = %e, "relay-l2 pass failed");
        }
        if opts.once {
            break;
        }
        tokio::time::sleep(Duration::from_secs(opts.poll_secs.max(10))).await;
    }
    Ok(())
}
