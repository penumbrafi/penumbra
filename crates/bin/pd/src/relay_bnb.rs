//! Standalone permissionless BNB Smart Chain Testnet (Parlia + BEP-126 BLS12-381) relayer.
//!
//! Runs completely outside validator consensus (`pd relay-bnb`): validators never poll
//! external RPCs. Anyone can run this daemon with their own `penumbra2_...` address to
//! earn governance-gated Community Pool `UM` bounties for valid BEP-126 BLS12-381 finality
//! updates and Keccak-256 receipt MPT deposit proofs.

use std::time::Duration;

use anyhow::{bail, Context, Result};
use penumbra_consensus_simplex::bsc_light_client::{
    parse_bsc_header, verify_bsc_bls_attestation, BSC_TESTNET_CHAIN_ID, BSC_TESTNET_EPOCH_LENGTH,
    MAX_BSC_HEADER_LINK_DEPTH,
};
use penumbra_consensus_simplex::eth_mpt::{
    build_mpt_proof, encode_rlp_u64, shielded_deposit_topic0, verify_mpt_proof,
    verify_receipt_deposit_proof,
};
use serde_json::{json, Value};

use crate::relay_evm::{
    encode_execution_header_rlp, fetch_json, fetch_json_rpc, fetch_receipt_entries_for_block,
    hex_to_bytes, hex_to_u64, load_scan_cursor, save_scan_cursor, DEFAULT_SEPOLIA_VAULT,
};

#[derive(Clone, Debug)]
pub struct RelayBnbOptions {
    pub bsc_rpc: String,
    pub pd_rpc: String,
    pub relayer_address: Option<String>,
    pub vault_address: String,
    pub scan_blocks: u64,
    pub verify_block: Option<String>,
    pub poll_secs: u64,
    pub once: bool,
}

impl Default for RelayBnbOptions {
    fn default() -> Self {
        Self {
            bsc_rpc: "https://bsc-testnet-rpc.publicnode.com".to_string(),
            pd_rpc: "https://pq.penumbra2.rotko.net".to_string(),
            relayer_address: None,
            vault_address: DEFAULT_SEPOLIA_VAULT.to_string(),
            scan_blocks: 64,
            verify_block: None,
            poll_secs: 30,
            once: false,
        }
    }
}

async fn fetch_bsc_header_json_by_number(
    client: &reqwest::Client,
    bsc_rpc: &str,
    tag_or_num: &str,
) -> Result<Value> {
    let res = fetch_json_rpc(client, bsc_rpc, "eth_getBlockByNumber", json!([tag_or_num, false])).await?;
    if res.is_null() {
        bail!("eth_getBlockByNumber returned null for {tag_or_num}");
    }
    Ok(res)
}

async fn fetch_bsc_header_rlp_by_number(
    client: &reqwest::Client,
    bsc_rpc: &str,
    block_num: u64,
) -> Result<(Value, Vec<u8>)> {
    let blk = fetch_bsc_header_json_by_number(client, bsc_rpc, &format!("0x{block_num:x}")).await?;
    let rlp = encode_execution_header_rlp(&blk)?;
    Ok((blk, rlp))
}

async fn fetch_bsc_header_rlp_by_hash(
    client: &reqwest::Client,
    bsc_rpc: &str,
    hash: &str,
) -> Result<(Value, Vec<u8>)> {
    let blk = fetch_json_rpc(client, bsc_rpc, "eth_getBlockByHash", json!([hash, false])).await?;
    if blk.is_null() {
        bail!("eth_getBlockByHash returned null for {hash}");
    }
    let rlp = encode_execution_header_rlp(&blk)?;
    Ok((blk, rlp))
}

async fn walk_bsc_ancestors_desc(
    client: &reqwest::Client,
    bsc_rpc: &str,
    anchor_parent_hash: &str,
    target_block_num: u64,
) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut cur_hash = anchor_parent_hash.to_string();
    for _ in 0..MAX_BSC_HEADER_LINK_DEPTH {
        let (blk, rlp) = fetch_bsc_header_rlp_by_hash(client, bsc_rpc, &cur_hash).await?;
        let num = hex_to_u64(
            blk.get("number")
                .and_then(|v| v.as_str())
                .context("header missing number")?,
        )?;
        out.push(rlp);
        if num == target_block_num {
            return Ok(out);
        }
        if num < target_block_num {
            bail!("walked past target BSC block #{target_block_num} (at #{num})");
        }
        cur_hash = blk
            .get("parentHash")
            .and_then(|v| v.as_str())
            .context("header missing parentHash")?
            .to_string();
    }
    bail!(
        "target BSC block #{target_block_num} exceeds MAX_BSC_HEADER_LINK_DEPTH ({MAX_BSC_HEADER_LINK_DEPTH})"
    );
}

/// Live BSC Testnet self-test: verifies header RLP hash, epoch validator parsing,
/// BEP-126 BLS12-381 `VoteAttestation` signature (`> 2/3`), AND bit-exact `receiptsRoot` parity.
pub async fn verify_live_bsc_block(
    client: &reqwest::Client,
    bsc_rpc: &str,
    block_tag: &str,
) -> Result<Value> {
    let start_blk = fetch_bsc_header_json_by_number(client, bsc_rpc, block_tag).await?;
    let start_num = hex_to_u64(
        start_blk
            .get("number")
            .and_then(|v| v.as_str())
            .context("block missing number")?,
    )?;

    // Walk backward up to 16 blocks to find a block carrying a BEP-126 VoteAttestation.
    let mut found_att = None;
    for offset in 0..=16u64 {
        let num = start_num.saturating_sub(offset);
        let (blk, rlp) = fetch_bsc_header_rlp_by_number(client, bsc_rpc, num).await?;
        let parsed = parse_bsc_header(&rlp, BSC_TESTNET_EPOCH_LENGTH)?;
        if let Some(att) = parsed.attestation {
            found_att = Some((num, blk, parsed.header, att));
            break;
        }
    }
    let (att_block_num, _att_blk_json, _att_hdr, att) =
        found_att.context("no BEP-126 VoteAttestation found within 16 blocks")?;

    // Fetch validator set from the target block's epoch boundary.
    let ep_block_num = (att.data.target_number / BSC_TESTNET_EPOCH_LENGTH) * BSC_TESTNET_EPOCH_LENGTH;
    let (_, ep_rlp) = fetch_bsc_header_rlp_by_number(client, bsc_rpc, ep_block_num).await?;
    let ep_parsed = parse_bsc_header(&ep_rlp, BSC_TESTNET_EPOCH_LENGTH)?;
    let vals = ep_parsed
        .epoch_validators
        .context("epoch block missing validator set")?;

    // If attestation targets a block in the previous epoch boundary, fall back to source epoch if needed.
    let (participants, used_epoch_block) = match verify_bsc_bls_attestation(&vals, &att) {
        Ok(n) => (n, ep_block_num),
        Err(first_err) => {
            if ep_block_num >= BSC_TESTNET_EPOCH_LENGTH {
                let prev_ep = ep_block_num - BSC_TESTNET_EPOCH_LENGTH;
                let (_, prev_rlp) = fetch_bsc_header_rlp_by_number(client, bsc_rpc, prev_ep).await?;
                let prev_parsed = parse_bsc_header(&prev_rlp, BSC_TESTNET_EPOCH_LENGTH)?;
                let prev_vals = prev_parsed
                    .epoch_validators
                    .context("prev epoch block missing validator set")?;
                match verify_bsc_bls_attestation(&prev_vals, &att) {
                    Ok(n) => (n, prev_ep),
                    Err(_) => return Err(first_err.into()),
                }
            } else {
                return Err(first_err.into());
            }
        }
    };

    // Verify source header hash & bit-exact receiptsRoot parity.
    let (src_blk, src_rlp) =
        fetch_bsc_header_rlp_by_number(client, bsc_rpc, att.data.source_number).await?;
    let src_parsed = parse_bsc_header(&src_rlp, BSC_TESTNET_EPOCH_LENGTH)?;
    if src_parsed.header.block_hash != att.data.source_hash {
        bail!(
            "source header hash mismatch: got 0x{}, vote says 0x{}",
            hex::encode(src_parsed.header.block_hash),
            hex::encode(att.data.source_hash)
        );
    }

    let src_num_hex = src_blk
        .get("number")
        .and_then(|v| v.as_str())
        .context("src missing number")?;
    let entries = fetch_receipt_entries_for_block(client, bsc_rpc, src_num_hex).await?;
    let tx_count = entries.len();
    let expected_root = src_parsed.header.receipts_root;
    let (computed_root, _) = build_mpt_proof(&entries, &encode_rlp_u64(0))?;
    if computed_root != expected_root {
        bail!(
            "BSC receiptsRoot mismatch on block #{}: computed 0x{}, expected 0x{}",
            att.data.source_number,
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
            let (_, proof) = build_mpt_proof(&entries, &key)?;
            if verify_mpt_proof(expected_root, &key, &proof)?.is_none() {
                bail!("BSC receipt proof missing value for tx index {idx}");
            }
            verified_indices.push(idx);
        }
    }

    Ok(json!({
        "ok": true,
        "chain_id": BSC_TESTNET_CHAIN_ID,
        "attestation_block": att_block_num,
        "epoch_block": used_epoch_block,
        "source_block": att.data.source_number,
        "target_block": att.data.target_number,
        "participants": participants,
        "total_validators": vals.len(),
        "tx_count": tx_count,
        "computed_receipts_root": format!("0x{}", hex::encode(computed_root)),
        "expected_receipts_root": format!("0x{}", hex::encode(expected_root)),
        "verified_indices": verified_indices,
    }))
}

async fn scan_and_relay_bsc_deposits(
    client: &reqwest::Client,
    opts: &RelayBnbOptions,
    pd: &str,
    finalized_block: u64,
    finalized_hash_hex: &str,
) -> Result<()> {
    if opts.scan_blocks == 0 || finalized_block == 0 {
        return Ok(());
    }
    let vault_bytes: [u8; 20] = hex_to_bytes(&opts.vault_address)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("vault_address must be 20 bytes"))?;
    let from_block = match load_scan_cursor("bsc") {
        Some(cursor) => cursor.saturating_add(1),
        None => finalized_block.saturating_sub(opts.scan_blocks),
    };
    if from_block > finalized_block {
        return Ok(());
    }
    let topic0_hex = format!("0x{}", hex::encode(shielded_deposit_topic0()));
    let filter = json!({
        "fromBlock": format!("0x{from_block:x}"),
        "toBlock": format!("0x{finalized_block:x}"),
        "address": opts.vault_address,
        "topics": [topic0_hex],
    });
    let logs = match fetch_json_rpc(client, &opts.bsc_rpc, "eth_getLogs", json!([filter])).await {
        Ok(Value::Array(arr)) => arr,
        Ok(_) => Vec::new(),
        Err(e) => {
            tracing::warn!(error = %e, from_block, to_block = finalized_block, "BSC eth_getLogs failed during deposit scan");
            return Ok(());
        }
    };
    if logs.is_empty() {
        if let Err(e) = save_scan_cursor("bsc", finalized_block) {
            tracing::warn!(error = %e, "failed to save BSC relay cursor");
        }
        return Ok(());
    }
    let (anchor_blk, _) = fetch_bsc_header_rlp_by_hash(client, &opts.bsc_rpc, finalized_hash_hex).await?;
    let anchor_parent_hash = anchor_blk
        .get("parentHash")
        .and_then(|v| v.as_str())
        .context("anchor block missing parentHash")?;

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
                tracing::warn!(error = %e, block_num_hex, "skipping BSC log with invalid blockNumber");
                all_ok = false;
                continue;
            }
        };
        let tx_index = match log_val.get("transactionIndex").and_then(|v| v.as_str()) {
            Some(s) => match hex_to_u64(s) {
                Ok(idx) => idx,
                Err(e) => {
                    tracing::warn!(error = %e, block_num, "skipping BSC log with invalid transactionIndex");
                    all_ok = false;
                    continue;
                }
            },
            None => continue,
        };
        let entries = if let Some(cached) = receipt_cache.get(block_num_hex) {
            cached
        } else {
            match fetch_receipt_entries_for_block(client, &opts.bsc_rpc, block_num_hex).await {
                Ok(fetched) => receipt_cache.entry(block_num_hex.to_string()).or_insert(fetched),
                Err(e) => {
                    tracing::warn!(error = %e, block_num, tx_index, "failed to fetch BSC block receipts; skipping log");
                    all_ok = false;
                    continue;
                }
            }
        };
        let key = encode_rlp_u64(tx_index);
        let (receipts_root, proof_nodes) = match build_mpt_proof(entries, &key) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, block_num, tx_index, "failed to build BSC receipt MPT proof; skipping log");
                all_ok = false;
                continue;
            }
        };
        if let Err(e) = verify_receipt_deposit_proof(
            receipts_root,
            tx_index,
            &proof_nodes,
            vault_bytes,
            BSC_TESTNET_CHAIN_ID,
        ) {
            tracing::warn!(error = %e, block_num, tx_index, "local BSC receipt proof verification failed; skipping log");
            all_ok = false;
            continue;
        }
        let ancestors = if block_num < finalized_block {
            match walk_bsc_ancestors_desc(client, &opts.bsc_rpc, anchor_parent_hash, block_num).await {
                Ok(a) => a,
                Err(e) => {
                    tracing::warn!(error = %e, block_num, tx_index, "failed to walk BSC ancestor headers; skipping log");
                    all_ok = false;
                    continue;
                }
            }
        } else {
            Vec::new()
        };
        let payload = json!({
            "anchor_block_number": finalized_block,
            "block_number": block_num,
            "ancestor_headers_rlp_hex": ancestors.iter().map(|h| format!("0x{}", hex::encode(h))).collect::<Vec<_>>(),
            "tx_index": tx_index,
            "receipt_proof_hex": proof_nodes.iter().map(|p| format!("0x{}", hex::encode(p))).collect::<Vec<_>>(),
            "relayer_pq_addr": opts.relayer_address,
        });
        let post = match client
            .post(format!("{pd}/bridge/bsc/prove-deposit"))
            .json(&payload)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, block_num, tx_index, "POST /bridge/bsc/prove-deposit failed; skipping log");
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
            tracing::info!(block_num, tx_index, response = %body, "relayed verified BSC ShieldedDeposit receipt MPT proof");
        } else {
            tracing::warn!(block_num, tx_index, status = %status, body = %body, "BSC prove-deposit rejected");
            all_ok = false;
        }
    }
    if all_ok {
        if let Err(e) = save_scan_cursor("bsc", finalized_block) {
            tracing::warn!(error = %e, "failed to save BSC relay cursor");
        }
    }
    Ok(())
}

pub async fn relay_once(client: &reqwest::Client, opts: &RelayBnbOptions) -> Result<()> {
    let pd = opts.pd_rpc.trim_end_matches('/');
    let lc_status = fetch_json(client, &format!("{pd}/bridge/bsc/light-client")).await?;
    let bootstrapped = lc_status
        .get("bootstrapped")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let latest_blk = fetch_bsc_header_json_by_number(client, &opts.bsc_rpc, "latest").await?;
    let latest_num = hex_to_u64(
        latest_blk
            .get("number")
            .and_then(|v| v.as_str())
            .context("latest block missing number")?,
    )?;

    if !bootstrapped {
        let ep_num = (latest_num / BSC_TESTNET_EPOCH_LENGTH) * BSC_TESTNET_EPOCH_LENGTH;
        let (ep_blk, ep_rlp) = fetch_bsc_header_rlp_by_number(client, &opts.bsc_rpc, ep_num).await?;
        let ep_hash = ep_blk
            .get("hash")
            .and_then(|v| v.as_str())
            .context("epoch block missing hash")?;
        let post = client
            .post(format!("{pd}/bridge/bsc/bootstrap"))
            .json(&json!({
                "trusted_block_hash_hex": ep_hash,
                "epoch_header_rlp_hex": format!("0x{}", hex::encode(ep_rlp)),
                "epoch_length": BSC_TESTNET_EPOCH_LENGTH,
            }))
            .send()
            .await
            .context("POST /bridge/bsc/bootstrap")?;
        let status = post.status();
        let body = post.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("BSC bootstrap failed ({status}): {body}");
        }
        tracing::info!(epoch_block = ep_num, hash = %ep_hash, "bootstrapped BSC Testnet Parlia light client");
        return Ok(());
    }

    let pd_finalized = lc_status
        .pointer("/client/finalized_number")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let pd_epoch = lc_status
        .pointer("/client/current_epoch")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let has_next = lc_status
        .pointer("/client/has_next_validators")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let latest_epoch = latest_num / BSC_TESTNET_EPOCH_LENGTH;

    // Catch up epoch-by-epoch (up to 32 steps per tick) when behind, avoiding epoch-skip rejections.
    if latest_epoch > pd_epoch {
        let mut cur_epoch = pd_epoch;
        let mut cur_finalized = pd_finalized;
        let mut cur_has_next = has_next;
        let mut steps = 0usize;

        while latest_epoch > cur_epoch && steps < 32 {
            let next_ep_block = (cur_epoch + 1) * BSC_TESTNET_EPOCH_LENGTH;
            let candidate = if !cur_has_next {
                let mut found = None;
                for b in (next_ep_block + 2)..=(next_ep_block + 32).min(latest_num) {
                    let Ok((_, att_rlp)) =
                        fetch_bsc_header_rlp_by_number(client, &opts.bsc_rpc, b).await
                    else {
                        continue;
                    };
                    let Ok(parsed) = parse_bsc_header(&att_rlp, BSC_TESTNET_EPOCH_LENGTH) else {
                        continue;
                    };
                    if let Some(att) = parsed.attestation {
                        if att.data.source_number == next_ep_block
                            && att.data.target_number == next_ep_block + 1
                        {
                            let (_, src_rlp) = fetch_bsc_header_rlp_by_number(
                                client,
                                &opts.bsc_rpc,
                                next_ep_block,
                            )
                            .await?;
                            found = Some((att_rlp, src_rlp, next_ep_block));
                            break;
                        }
                    }
                }
                found
            } else {
                // `has_next` is already true: scan backwards from `next_ep_block + 200` so we pick
                // a post-BEP-341-handoff attestation inside epoch `cur_epoch + 1` (past
                // `(N / 2) * turn_length + 1`) and promote `current_epoch` in a single update.
                let mut found = None;
                let hi = (next_ep_block + 200).min(latest_num);
                for b in ((next_ep_block + 3)..=hi).rev() {
                    let Ok((_, att_rlp)) =
                        fetch_bsc_header_rlp_by_number(client, &opts.bsc_rpc, b).await
                    else {
                        continue;
                    };
                    let Ok(parsed) = parse_bsc_header(&att_rlp, BSC_TESTNET_EPOCH_LENGTH) else {
                        continue;
                    };
                    if let Some(att) = parsed.attestation {
                        if att.data.source_number / BSC_TESTNET_EPOCH_LENGTH == cur_epoch + 1
                            && att.data.target_number == att.data.source_number.saturating_add(1)
                            && att.data.source_number > cur_finalized
                        {
                            let (_, src_rlp) = fetch_bsc_header_rlp_by_number(
                                client,
                                &opts.bsc_rpc,
                                att.data.source_number,
                            )
                            .await?;
                            found = Some((att_rlp, src_rlp, att.data.source_number));
                            break;
                        }
                    }
                }
                found
            };

            let Some((att_rlp, src_rlp, src_num)) = candidate else {
                // If public RPC pruned old epoch blocks far behind tip, cleanly re-bootstrap at latest epoch.
                if latest_epoch > cur_epoch.saturating_add(100) {
                    let ep_num = latest_epoch * BSC_TESTNET_EPOCH_LENGTH;
                    let (ep_blk, ep_rlp) =
                        fetch_bsc_header_rlp_by_number(client, &opts.bsc_rpc, ep_num).await?;
                    let ep_hash = ep_blk
                        .get("hash")
                        .and_then(|v| v.as_str())
                        .context("epoch block missing hash")?;
                    let post = client
                        .post(format!("{pd}/bridge/bsc/bootstrap"))
                        .json(&json!({
                            "trusted_block_hash_hex": ep_hash,
                            "epoch_header_rlp_hex": format!("0x{}", hex::encode(ep_rlp)),
                            "epoch_length": BSC_TESTNET_EPOCH_LENGTH,
                            "force": true,
                        }))
                        .send()
                        .await
                        .context("POST /bridge/bsc/bootstrap (catch-up)")?;
                    let status = post.status();
                    let body = post.text().await.unwrap_or_default();
                    if !status.is_success() {
                        bail!("BSC catch-up bootstrap failed ({status}): {body}");
                    }
                    tracing::info!(
                        old_epoch = cur_epoch,
                        new_epoch = latest_epoch,
                        epoch_block = ep_num,
                        "re-bootstrapped stale BSC Testnet Parlia light client after RPC pruning"
                    );
                    return Ok(());
                }
                break;
            };

            let post = client
                .post(format!("{pd}/bridge/bsc/update"))
                .json(&json!({
                    "attestation_header_rlp_hex": format!("0x{}", hex::encode(att_rlp)),
                    "finalized_source_header_rlp_hex": format!("0x{}", hex::encode(src_rlp)),
                    "relayer_pq_addr": opts.relayer_address,
                }))
                .send()
                .await
                .context("POST /bridge/bsc/update")?;
            let status = post.status();
            let body = post.text().await.unwrap_or_default();
            if !status.is_success() {
                bail!("BSC epoch catch-up update failed ({status}): {body}");
            }
            tracing::info!(
                source_block = src_num,
                cur_epoch,
                has_next = cur_has_next,
                response = %body,
                "relayed BSC epoch catch-up update"
            );
            cur_finalized = src_num;
            if cur_has_next {
                cur_epoch += 1;
                cur_has_next = false;
            } else {
                cur_has_next = true;
            }
            steps += 1;
        }
        return Ok(());
    }

    // Same epoch steady-state: pick the newest valid BEP-126 attestation above `pd_finalized`.
    let candidate = {
        let mut found = None;
        let min_scan = latest_num.saturating_sub(12);
        for b in (min_scan..=latest_num).rev() {
            let Ok((_, att_rlp)) = fetch_bsc_header_rlp_by_number(client, &opts.bsc_rpc, b).await else {
                continue;
            };
            let Ok(parsed) = parse_bsc_header(&att_rlp, BSC_TESTNET_EPOCH_LENGTH) else {
                continue;
            };
            if let Some(att) = parsed.attestation {
                if att.data.target_number == att.data.source_number.saturating_add(1)
                    && att.data.source_number > pd_finalized
                    && att.data.source_number / BSC_TESTNET_EPOCH_LENGTH == pd_epoch
                {
                    let (_, src_rlp) = fetch_bsc_header_rlp_by_number(
                        client,
                        &opts.bsc_rpc,
                        att.data.source_number,
                    )
                    .await?;
                    found = Some((att_rlp, src_rlp, att.data.source_number));
                    break;
                }
            }
        }
        found
    };

    let (active_finalized, active_hash) = if let Some((att_rlp, src_rlp, src_num)) = candidate {
        let post = client
            .post(format!("{pd}/bridge/bsc/update"))
            .json(&json!({
                "attestation_header_rlp_hex": format!("0x{}", hex::encode(att_rlp)),
                "finalized_source_header_rlp_hex": format!("0x{}", hex::encode(src_rlp)),
                "relayer_pq_addr": opts.relayer_address,
            }))
            .send()
            .await
            .context("POST /bridge/bsc/update")?;
        let status = post.status();
        let body = post.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("BSC update failed ({status}): {body}");
        }
        tracing::info!(source_block = src_num, response = %body, "relayed verified BSC BEP-126 finality update");
        let resp_val: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        let fin_hash = resp_val
            .get("finalized_hash")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        (src_num, fin_hash)
    } else {
        tracing::info!(pd_finalized, latest_num, "BSC light client already up to date");
        let fin_hash = lc_status
            .pointer("/client/finalized_hash")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        (pd_finalized, fin_hash)
    };

    if active_finalized > 0 && !active_hash.is_empty() {
        scan_and_relay_bsc_deposits(client, opts, pd, active_finalized, &active_hash).await?;
    }
    Ok(())
}

pub async fn run_relay_bnb(opts: RelayBnbOptions) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .context("build HTTP client")?;
    if let Some(ref tag) = opts.verify_block {
        let report = verify_live_bsc_block(&client, &opts.bsc_rpc, tag).await?;
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    if opts.once {
        return relay_once(&client, &opts).await;
    }
    loop {
        if let Err(e) = relay_once(&client, &opts).await {
            tracing::warn!(error = %e, "relay-bnb tick failed");
        }
        tokio::time::sleep(Duration::from_secs(opts.poll_secs.max(5))).await;
    }
}
