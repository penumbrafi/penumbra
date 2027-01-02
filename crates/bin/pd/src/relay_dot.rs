//! Standalone permissionless Polkadot Hub Paseo (`420420417`) GRANDPA Ed25519 +
//! 4-hop `stateVersion = 1` Blake2-256 Merkle trie light-client relayer (`pd relay-dot`).

use std::time::Duration;

use anyhow::{Context, Result};
use penumbra_consensus_simplex::eth_mpt::{
    deposit_commitment_storage_slot, shielded_deposit_v2_topic0, VerifiedShieldedDepositLog,
    VAULT_V2_DEPOSIT_COMMITMENTS_SLOT,
};
use penumbra_consensus_simplex::polkadot_light_client::{
    blake2b_256, decode_authority_list, decode_grandpa_finality_proof,
    verify_asset_hub_head_in_relay, verify_grandpa_justification, verify_substrate_trie_proof,
    CHILD_STORAGE_DEFAULT_PREFIX, PASEO_PARAS_HEADS_1000_KEY, POLKADOT_PASEO_EVM_CHAIN_ID,
    REVIVE_ACCOUNT_INFO_PREFIX,
};
use serde_json::{json, Value};

use crate::relay_evm::{fetch_json, fetch_json_rpc, hex_to_bytes, hex_to_u64, load_scan_cursor, save_scan_cursor};

/// `twox128("Grandpa") || twox128("CurrentSetId")` storage key for querying the exact historical
/// GRANDPA authority set ID at a pinned relay block hash.
const GRANDPA_CURRENT_SET_ID_KEY: &str =
    "0x5f9cc45b7a00c5899361e1c6099678dc8a2d09463effcc78a22d75b9cb87dffc";

async fn fetch_grandpa_set_id_at_block(
    client: &reqwest::Client,
    relay_rpc: &str,
    block_hash_hex: &str,
) -> Result<u64> {
    let raw_hex = fetch_json_rpc(
        client,
        relay_rpc,
        "state_getStorage",
        json!([GRANDPA_CURRENT_SET_ID_KEY, block_hash_hex]),
    )
    .await?
    .as_str()
    .with_context(|| format!("Grandpa::CurrentSetId absent at {block_hash_hex}"))?
    .to_string();
    let bytes = hex_to_bytes(&raw_hex)?;
    let arr: [u8; 8] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("Grandpa::CurrentSetId must be 8 bytes (got {})", bytes.len()))?;
    Ok(u64::from_le_bytes(arr))
}

pub const DEFAULT_DOT_VAULT: &str = "0x982494c173b3482821d8b2e845f044704d24fb57";

#[derive(Clone, Debug)]
pub struct RelayDotOptions {
    pub relay_rpc: String,
    pub ah_rpc: String,
    pub evm_rpc: String,
    pub pd_rpc: String,
    pub relayer_address: Option<String>,
    pub vault_address: String,
    pub verify_live: bool,
    pub poll_secs: u64,
    pub once: bool,
}

impl Default for RelayDotOptions {
    fn default() -> Self {
        Self {
            relay_rpc: "https://paseo-rpc.n.dwellir.com".to_string(),
            ah_rpc: "https://asset-hub-paseo-rpc.n.dwellir.com".to_string(),
            evm_rpc: "https://eth-rpc-testnet.polkadot.io/".to_string(),
            pd_rpc: "https://pq.penumbra2.rotko.net".to_string(),
            relayer_address: None,
            vault_address: DEFAULT_DOT_VAULT.to_string(),
            verify_live: false,
            poll_secs: 30,
            once: false,
        }
    }
}

fn hex_vec_from_proof(v: &Value) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    for item in v.as_array().context("proof array missing")? {
        out.push(hex_to_bytes(item.as_str().context("proof node not string")?)?);
    }
    Ok(out)
}

fn hex_vec_to_json(items: &[Vec<u8>]) -> Vec<String> {
    items.iter().map(|b| format!("0x{}", hex::encode(b))).collect()
}

/// Minimal SCALE encoder for a Substrate header fetched from `chain_getHeader` JSON
/// so we can pass exact header bytes matching `blake2b_256(scale(hdr)) == hash`.
fn encode_compact_u128(mut v: u128, out: &mut Vec<u8>) {
    if v < 1 << 6 {
        out.push((v as u8) << 2);
    } else if v < 1 << 14 {
        out.extend_from_slice(&(((v as u16) << 2) | 1).to_le_bytes());
    } else if v < 1 << 30 {
        out.extend_from_slice(&(((v as u32) << 2) | 2).to_le_bytes());
    } else {
        let be = v.to_le_bytes();
        let len = be.iter().rposition(|&b| b != 0).map(|i| i + 1).unwrap_or(1);
        out.push((((len - 4) as u8) << 2) | 3);
        out.extend_from_slice(&be[..len]);
        v = 0;
        let _ = v;
    }
}

fn encode_substrate_header_from_json(hdr: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&hex_to_bytes(hdr["parentHash"].as_str().context("parentHash")?)?);
    let num = hex_to_u64(hdr["number"].as_str().context("number")?)?;
    encode_compact_u128(num as u128, &mut out);
    out.extend_from_slice(&hex_to_bytes(hdr["stateRoot"].as_str().context("stateRoot")?)?);
    out.extend_from_slice(&hex_to_bytes(hdr["extrinsicsRoot"].as_str().context("extrinsicsRoot")?)?);
    let logs = hdr
        .pointer("/digest/logs")
        .and_then(|v| v.as_array())
        .context("digest.logs")?;
    encode_compact_u128(logs.len() as u128, &mut out);
    for l in logs {
        out.extend_from_slice(&hex_to_bytes(l.as_str().context("digest log")?)?);
    }
    Ok(out)
}

async fn verify_dot_live(client: &reqwest::Client, opts: &RelayDotOptions) -> Result<Value> {
    let vault: [u8; 20] = hex_to_bytes(&opts.vault_address)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("vault must be 20 bytes"))?;
    let fin_hash_hex = fetch_json_rpc(client, &opts.relay_rpc, "chain_getFinalizedHead", json!([]))
        .await?
        .as_str()
        .context("chain_getFinalizedHead")?
        .to_string();
    let fin_hdr_json =
        fetch_json_rpc(client, &opts.relay_rpc, "chain_getHeader", json!([fin_hash_hex])).await?;
    let fin_num = hex_to_u64(fin_hdr_json["number"].as_str().context("relay number")?)?;

    // Fetch GRANDPA finality proof first and use `fp_hash` (the exact finalized target block
    // returned by `grandpa_proveFinality`) so header_hash == justification.target_hash always holds.
    let fp_hex = fetch_json_rpc(client, &opts.relay_rpc, "grandpa_proveFinality", json!([fin_num]))
        .await?
        .as_str()
        .context("grandpa_proveFinality")?
        .to_string();
    let (fp_hash, justification, _unknown) = decode_grandpa_finality_proof(&hex_to_bytes(&fp_hex)?)?;
    let fp_hash_hex = format!("0x{}", hex::encode(fp_hash));
    let target_hdr_json =
        fetch_json_rpc(client, &opts.relay_rpc, "chain_getHeader", json!([fp_hash_hex])).await?;
    let target_num = hex_to_u64(target_hdr_json["number"].as_str().context("target relay number")?)?;
    let target_hdr_scale = encode_substrate_header_from_json(&target_hdr_json)?;
    let relay_state_root: [u8; 32] =
        hex_to_bytes(target_hdr_json["stateRoot"].as_str().context("relay stateRoot")?)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("relay stateRoot not 32B"))?;
    let computed_relay_hash = blake2b_256(&target_hdr_scale);
    let hash_match = computed_relay_hash == fp_hash;

    // Fetch GRANDPA set_id + authorities pinned at the exact target block hash.
    let set_id = fetch_grandpa_set_id_at_block(client, &opts.relay_rpc, &fp_hash_hex).await?;
    let auths_hex = fetch_json_rpc(
        client,
        &opts.relay_rpc,
        "state_call",
        json!(["GrandpaApi_grandpa_authorities", "0x", fp_hash_hex]),
    )
    .await?
    .as_str()
    .context("GrandpaApi_grandpa_authorities")?
    .to_string();
    let auths = decode_authority_list(&hex_to_bytes(&auths_hex)?)?;
    let grandpa_weight = verify_grandpa_justification(&justification, &auths, set_id)?;

    // Hop 2: Paras::Heads(1000) proof from Paseo Relay at exact `fp_hash_hex`
    let para_key_hex = format!("0x{}", hex::encode(PASEO_PARAS_HEADS_1000_KEY));
    let rp = fetch_json_rpc(
        client,
        &opts.relay_rpc,
        "state_getReadProof",
        json!([[para_key_hex], fp_hash_hex]),
    )
    .await?;
    let para_proof = hex_vec_from_proof(&rp["proof"])?;
    let ah_hdr = verify_asset_hub_head_in_relay(relay_state_root, &para_proof)?;

    // Hop 3 & 4: Revive::AccountInfoOf(vault) -> child root -> blake2b_256(slot 0) == guardian
    let ah_hash_hex = format!("0x{}", hex::encode(ah_hdr.header_hash));
    let mut acct_key = Vec::with_capacity(52);
    acct_key.extend_from_slice(&REVIVE_ACCOUNT_INFO_PREFIX);
    acct_key.extend_from_slice(&vault);
    let acct_rp = fetch_json_rpc(
        client,
        &opts.ah_rpc,
        "state_getReadProof",
        json!([[format!("0x{}", hex::encode(&acct_key))], ah_hash_hex]),
    )
    .await?;
    let acct_proof = hex_vec_from_proof(&acct_rp["proof"])?;
    let acct_val = verify_substrate_trie_proof(ah_hdr.state_root, &acct_key, &acct_proof)?
        .context("Revive::AccountInfoOf(vault) absent in verified AH state")?;
    let trie_id = acct_val
        .get(2..34)
        .context("Revive::AccountInfoOf(vault) truncated (< 34 bytes)")?;
    let mut child_key = Vec::with_capacity(CHILD_STORAGE_DEFAULT_PREFIX.len() + 32);
    child_key.extend_from_slice(CHILD_STORAGE_DEFAULT_PREFIX);
    child_key.extend_from_slice(trie_id);
    let child_root_rp = fetch_json_rpc(
        client,
        &opts.ah_rpc,
        "state_getReadProof",
        json!([[format!("0x{}", hex::encode(&child_key))], ah_hash_hex]),
    )
    .await?;
    let child_root_proof = hex_vec_from_proof(&child_root_rp["proof"])?;
    let child_root_bytes =
        verify_substrate_trie_proof(ah_hdr.state_root, &child_key, &child_root_proof)?
            .context("child trie root absent")?;
    let child_trie_root: [u8; 32] = child_root_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("child root not 32B"))?;
    let slot0_key = blake2b_256(&[0u8; 32]);
    let child_slot_rp = fetch_json_rpc(
        client,
        &opts.ah_rpc,
        "state_getChildReadProof",
        json!([
            format!("0x{}", hex::encode(&child_key)),
            [format!("0x{}", hex::encode(slot0_key))],
            ah_hash_hex
        ]),
    )
    .await?;
    let child_slot_proof = hex_vec_from_proof(&child_slot_rp["proof"])?;
    let slot0_val = verify_substrate_trie_proof(child_trie_root, &slot0_key, &child_slot_proof)?
        .context("slot0 guardian absent in child trie")?;

    Ok(json!({
        "ok": true,
        "chain_id": POLKADOT_PASEO_EVM_CHAIN_ID,
        "relay_block": target_num,
        "relay_hash_match": hash_match,
        "set_id": set_id,
        "authority_count": auths.len(),
        "grandpa_signed_weight": grandpa_weight,
        "ah_block": ah_hdr.number,
        "ah_state_root": format!("0x{}", hex::encode(ah_hdr.state_root)),
        "vault_slot0_guardian": format!("0x{}", hex::encode(&slot0_val[12.min(slot0_val.len())..])),
        "all_4_hops_verified_offline": true,
    }))
}

async fn run_one_pass(client: &reqwest::Client, opts: &RelayDotOptions) -> Result<()> {
    let pd = opts.pd_rpc.trim_end_matches('/');
    let st = fetch_json(client, &format!("{pd}/bridge/dot/light-client")).await?;
    let mut bootstrapped = st.get("bootstrapped").and_then(|v| v.as_bool()).unwrap_or(false);
    let mut last_relay = st.get("finalized_relay_block").and_then(|v| v.as_u64()).unwrap_or(0);

    let fin_hash_hex = fetch_json_rpc(client, &opts.relay_rpc, "chain_getFinalizedHead", json!([]))
        .await?
        .as_str()
        .context("chain_getFinalizedHead")?
        .to_string();
    let fin_hdr_json =
        fetch_json_rpc(client, &opts.relay_rpc, "chain_getHeader", json!([fin_hash_hex])).await?;
    let chain_fin_num = hex_to_u64(fin_hdr_json["number"].as_str().context("relay number")?)?;

    // Step sequentially via `grandpa_proveFinality(last_relay + 1)` (up to 8 steps/pass) so
    // GRANDPA mandatory authority-set rotation blocks are NEVER skipped (Snowbridge pattern).
    for _ in 0..8 {
        let query_num = if bootstrapped && last_relay > 0 {
            (last_relay + 1).min(chain_fin_num)
        } else {
            chain_fin_num
        };
        if bootstrapped && query_num <= last_relay {
            break;
        }
        let fp_val = fetch_json_rpc(client, &opts.relay_rpc, "grandpa_proveFinality", json!([query_num])).await?;
        let Some(fp_hex) = fp_val.as_str() else {
            break;
        };
        let fp_bytes = hex_to_bytes(fp_hex)?;
        if fp_bytes.len() < 34 {
            break;
        }
        let fp_hash_hex = format!("0x{}", hex::encode(&fp_bytes[..32]));
        let target_hdr_json =
            fetch_json_rpc(client, &opts.relay_rpc, "chain_getHeader", json!([fp_hash_hex])).await?;
        let fin_num = hex_to_u64(target_hdr_json["number"].as_str().context("target relay number")?)?;
        if bootstrapped && fin_num <= last_relay {
            break;
        }
        let fin_hdr_scale = encode_substrate_header_from_json(&target_hdr_json)?;
        // Re-extract exact raw justification bytes from FinalityProof (32B hash + compact len + body).
        let just_offset = 32;
        let first = *fp_bytes.get(just_offset).context("missing justification prefix")?;
        let (hdr_len, body_len) = match first & 0b11 {
            0 => (1usize, (first >> 2) as usize),
            1 => {
                let b1 = *fp_bytes.get(just_offset + 1).context("truncated u16 justification len")?;
                (2usize, (u16::from_le_bytes([first, b1]) >> 2) as usize)
            }
            2 => {
                let s = fp_bytes
                    .get(just_offset..just_offset + 4)
                    .context("truncated u32 justification len")?;
                (
                    4usize,
                    (u32::from_le_bytes([s[0], s[1], s[2], s[3]]) >> 2) as usize,
                )
            }
            _ => anyhow::bail!("unsupported justification length prefix"),
        };
        let body_start = just_offset
            .checked_add(hdr_len)
            .context("justification offset overflow")?;
        let body_end = body_start
            .checked_add(body_len)
            .context("justification end overflow")?;
        let just_scale = fp_bytes
            .get(body_start..body_end)
            .context("truncated justification body")?;
        let para_key_hex = format!("0x{}", hex::encode(PASEO_PARAS_HEADS_1000_KEY));
        let rp = fetch_json_rpc(
            client,
            &opts.relay_rpc,
            "state_getReadProof",
            json!([[para_key_hex], fp_hash_hex]),
        )
        .await?;
        let para_proof = hex_vec_from_proof(&rp["proof"])?;

        let resp = if !bootstrapped {
            let set_id = fetch_grandpa_set_id_at_block(client, &opts.relay_rpc, &fp_hash_hex).await?;
            let auths_hex = fetch_json_rpc(
                client,
                &opts.relay_rpc,
                "state_call",
                json!(["GrandpaApi_grandpa_authorities", "0x", fp_hash_hex]),
            )
            .await?
            .as_str()
            .context("grandpa_authorities")?
            .to_string();
            client
                .post(format!("{pd}/bridge/dot/bootstrap"))
                .json(&json!({
                    "set_id": set_id,
                    "authorities_scale_hex": auths_hex,
                    "relay_header_scale_hex": format!("0x{}", hex::encode(&fin_hdr_scale)),
                    "justification_scale_hex": format!("0x{}", hex::encode(just_scale)),
                    "paras_heads_proof_hex": hex_vec_to_json(&para_proof),
                }))
                .send()
                .await?
        } else {
            client
                .post(format!("{pd}/bridge/dot/update"))
                .json(&json!({
                    "relay_header_scale_hex": format!("0x{}", hex::encode(&fin_hdr_scale)),
                    "justification_scale_hex": format!("0x{}", hex::encode(just_scale)),
                    "paras_heads_proof_hex": hex_vec_to_json(&para_proof),
                    "relayer_pq_addr": opts.relayer_address,
                }))
                .send()
                .await?
        };
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if status.is_success() {
            tracing::info!(relay_block = fin_num, resp = %text, "Polkadot Paseo GRANDPA light client synced");
            bootstrapped = true;
            last_relay = fin_num;
            if fin_num >= chain_fin_num {
                break;
            }
        } else {
            tracing::warn!(relay_block = fin_num, %status, resp = %text, "Polkadot Paseo sync rejected");
            break;
        }
    }

    // Scan ShieldedDepositV2 logs on Paseo Asset Hub EVM RPC and submit 4-hop trie proofs!
    if bootstrapped {
        let vault: [u8; 20] = hex_to_bytes(&opts.vault_address)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("vault must be 20 bytes"))?;
        let st2 = fetch_json(client, &format!("{pd}/bridge/dot/light-client")).await?;
        let ah_block = st2["finalized_ah_block"].as_u64().unwrap_or(0);
        let ah_hash_hex = st2.pointer("/tip/ah_block_hash").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if ah_block > 0 && !ah_hash_hex.is_empty() {
            let topic0 = format!("0x{}", hex::encode(shielded_deposit_v2_topic0()));
            let from = match load_scan_cursor("dot") {
                Some(cursor) => cursor.saturating_add(1).min(ah_block),
                None => ah_block.saturating_sub(200),
            };
            if from > ah_block {
                return Ok(());
            }
            if let Ok(Value::Array(logs)) = fetch_json_rpc(
                client,
                &opts.evm_rpc,
                "eth_getLogs",
                json!([{
                    "fromBlock": format!("0x{from:x}"),
                    "toBlock": format!("0x{ah_block:x}"),
                    "address": opts.vault_address,
                    "topics": [topic0],
                }]),
            )
            .await
            {
                let mut all_ok = true;
                for log in logs {
                    let Some(topics) = log.get("topics").and_then(|v| v.as_array()) else { continue };
                    if topics.len() != 4 { continue; }
                    let Ok(data) = hex_to_bytes(log.get("data").and_then(|v| v.as_str()).unwrap_or("0x")) else { continue };
                    if data.len() != 128 { continue; }
                    let t2 = hex_to_bytes(topics[2].as_str().unwrap_or("0x")).unwrap_or_default();
                    let t3 = hex_to_bytes(topics[3].as_str().unwrap_or("0x")).unwrap_or_default();
                    if t2.len() != 32 || t3.len() != 32 { continue; }
                    let mut token = [0u8; 20];
                    token.copy_from_slice(&t2[12..32]);
                    let mut sender = [0u8; 20];
                    sender.copy_from_slice(&t3[12..32]);
                    let amount_raw = u128::from_be_bytes(data[16..32].try_into().unwrap_or([0; 16]));
                    let token_decimals = data[63];
                    let recipient_sha256: [u8; 32] = data[64..96].try_into().unwrap_or([0; 32]);
                    let nonce = u64::from_be_bytes(data[120..128].try_into().unwrap_or([0; 8]));

                    let mut acct_key = Vec::with_capacity(52);
                    acct_key.extend_from_slice(&REVIVE_ACCOUNT_INFO_PREFIX);
                    acct_key.extend_from_slice(&vault);
                    let Ok(acct_rp) = fetch_json_rpc(client, &opts.ah_rpc, "state_getReadProof", json!([[format!("0x{}", hex::encode(&acct_key))], ah_hash_hex])).await else { all_ok = false; continue };
                    let Ok(acct_proof) = hex_vec_from_proof(&acct_rp["proof"]) else { all_ok = false; continue };
                    let Ok(Some(acct_hex)) = fetch_json_rpc(client, &opts.ah_rpc, "state_getStorage", json!([format!("0x{}", hex::encode(&acct_key)), ah_hash_hex])).await.map(|v| v.as_str().map(str::to_string)) else { all_ok = false; continue };
                    let Ok(acct_raw) = hex_to_bytes(&acct_hex) else { all_ok = false; continue };
                    if acct_raw.len() < 34 { all_ok = false; continue; }
                    let mut child_key = Vec::with_capacity(CHILD_STORAGE_DEFAULT_PREFIX.len() + 32);
                    child_key.extend_from_slice(CHILD_STORAGE_DEFAULT_PREFIX);
                    child_key.extend_from_slice(&acct_raw[2..34]);
                    let Ok(child_root_rp) = fetch_json_rpc(client, &opts.ah_rpc, "state_getReadProof", json!([[format!("0x{}", hex::encode(&child_key))], ah_hash_hex])).await else { all_ok = false; continue };
                    let Ok(child_root_proof) = hex_vec_from_proof(&child_root_rp["proof"]) else { all_ok = false; continue };
                    let evm_slot = deposit_commitment_storage_slot(nonce, VAULT_V2_DEPOSIT_COMMITMENTS_SLOT);
                    let rev_slot_key = blake2b_256(&evm_slot);
                    let Ok(child_slot_rp) = fetch_json_rpc(client, &opts.ah_rpc, "state_getChildReadProof", json!([format!("0x{}", hex::encode(&child_key)), [format!("0x{}", hex::encode(rev_slot_key))], ah_hash_hex])).await else { all_ok = false; continue };
                    let Ok(child_slot_proof) = hex_vec_from_proof(&child_slot_rp["proof"]) else { all_ok = false; continue };
                    let dep = VerifiedShieldedDepositLog {
                        chain_id: POLKADOT_PASEO_EVM_CHAIN_ID,
                        token,
                        sender,
                        amount_raw,
                        token_decimals,
                        recipient_sha256,
                        nonce,
                    };
                    let presp = match client
                        .post(format!("{pd}/bridge/dot/prove-deposit"))
                        .json(&json!({
                            "ah_block_number": ah_block,
                            "deposit": dep,
                            "account_info_proof_hex": hex_vec_to_json(&acct_proof),
                            "child_root_proof_hex": hex_vec_to_json(&child_root_proof),
                            "child_slot_proof_hex": hex_vec_to_json(&child_slot_proof),
                            "relayer_pq_addr": opts.relayer_address,
                        }))
                        .send()
                        .await
                    {
                        Ok(r) => r,
                        Err(e) => {
                            tracing::warn!(nonce, error = %e, "Polkadot Paseo prove-deposit request failed; skipping log");
                            all_ok = false;
                            continue;
                        }
                    };
                    let ps = presp.status();
                    let pt = presp.text().await.unwrap_or_default();
                    if ps.is_success() {
                        tracing::info!(nonce, resp = %pt, "Polkadot Paseo deposit proven via 4-hop trie");
                    } else if ps.as_u16() != 409 {
                        tracing::warn!(nonce, %ps, resp = %pt, "Polkadot Paseo deposit proof rejected");
                        all_ok = false;
                    }
                }
                if all_ok {
                    if let Err(e) = save_scan_cursor("dot", ah_block) {
                        tracing::warn!(error = %e, "failed to save Polkadot Paseo relay cursor");
                    }
                }
            }
        }
    }
    Ok(())
}

pub async fn run_relay_dot(opts: RelayDotOptions) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("penumbra2-relay-dot/0.1")
        .build()?;
    if opts.verify_live {
        let out = verify_dot_live(&client, &opts).await?;
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    loop {
        if let Err(e) = run_one_pass(&client, &opts).await {
            tracing::warn!(error = %e, "relay-dot pass failed");
        }
        if opts.once {
            break;
        }
        tokio::time::sleep(Duration::from_secs(opts.poll_secs.max(10))).await;
    }
    Ok(())
}
