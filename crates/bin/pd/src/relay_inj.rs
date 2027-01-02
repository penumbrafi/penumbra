//! Standalone permissionless Injective EVM Testnet (`injective-888`, `chain_id = 1439`)
//! CometBFT Ed25519 + ICS-23 IAVL light-client relayer (`pd relay-inj`).

use std::time::Duration;

use anyhow::{Context, Result};
use base64::Engine as _;
use penumbra_consensus_simplex::cometbft_light_client::{
    verify_cometbft_bootstrap, verify_injective_evm_storage_ics23, ProofOpJson,
    INJECTIVE_COSMOS_CHAIN_ID, INJECTIVE_EVM_CHAIN_ID,
};
use penumbra_consensus_simplex::eth_mpt::{
    deposit_commitment_storage_slot, shielded_deposit_v2_topic0, VerifiedShieldedDepositLog,
    VAULT_V2_DEPOSIT_COMMITMENTS_SLOT,
};
use serde_json::{json, Value};

use crate::relay_evm::{fetch_json, fetch_json_rpc, hex_to_bytes, hex_to_u64, load_scan_cursor, save_scan_cursor};

pub const DEFAULT_INJ_VAULT: &str = "0xe22b4d203b36729ab58686bcd648b85ded3e141b";

#[derive(Clone, Debug)]
pub struct RelayInjOptions {
    pub tm_rpc: String,
    pub evm_rpc: String,
    pub pd_rpc: String,
    pub relayer_address: Option<String>,
    pub vault_address: String,
    pub verify_live: bool,
    pub poll_secs: u64,
    pub once: bool,
}

impl Default for RelayInjOptions {
    fn default() -> Self {
        Self {
            tm_rpc: "https://testnet.sentry.tm.injective.network:443".to_string(),
            evm_rpc: "https://injectiveevm-testnet-rpc.polkachu.com".to_string(),
            pd_rpc: "https://pq.penumbra2.rotko.net".to_string(),
            relayer_address: None,
            vault_address: DEFAULT_INJ_VAULT.to_string(),
            verify_live: false,
            poll_secs: 30,
            once: false,
        }
    }
}

async fn fetch_commit_and_validators(
    client: &reqwest::Client,
    tm_rpc: &str,
    height: Option<u64>,
) -> Result<(Value, Value, u64)> {
    let base = tm_rpc.trim_end_matches('/');
    let commit_url = match height {
        Some(h) => format!("{base}/commit?height={h}"),
        None => format!("{base}/commit"),
    };
    let c_resp = fetch_json(client, &commit_url).await?;
    let sh = c_resp
        .pointer("/result/signed_header")
        .cloned()
        .context("missing result.signed_header")?;
    let h_str = sh
        .pointer("/header/height")
        .and_then(|v| v.as_str())
        .context("missing header.height")?;
    let got_h = h_str.parse::<u64>()?;
    let v_resp = fetch_json(client, &format!("{base}/validators?height={got_h}&per_page=100")).await?;
    let vals = v_resp
        .pointer("/result")
        .cloned()
        .context("missing validators result")?;
    Ok((sh, vals, got_h))
}

async fn fetch_evm_slot_proof(
    client: &reqwest::Client,
    tm_rpc: &str,
    vault: [u8; 20],
    slot: [u8; 32],
    height: Option<u64>,
) -> Result<(u64, Vec<u8>, Vec<ProofOpJson>)> {
    let base = tm_rpc.trim_end_matches('/');
    let mut key = Vec::with_capacity(53);
    key.push(0x02);
    key.extend_from_slice(&vault);
    key.extend_from_slice(&slot);
    let mut url = format!(
        "{base}/abci_query?path=%22/store/evm/key%22&data=0x{}&prove=true",
        hex::encode(&key)
    );
    if let Some(h) = height {
        url.push_str(&format!("&height={h}"));
    }
    let resp = fetch_json(client, &url).await?;
    let r = resp
        .pointer("/result/response")
        .context("missing result.response")?;
    let proof_h = r
        .get("height")
        .and_then(|v| v.as_str())
        .unwrap_or("0")
        .parse::<u64>()?;
    let val_b64 = r.get("value").and_then(|v| v.as_str()).unwrap_or("");
    let val_bytes = base64::engine::general_purpose::STANDARD
        .decode(val_b64)
        .unwrap_or_default();
    let ops_arr = r
        .pointer("/proofOps/ops")
        .and_then(|v| v.as_array())
        .context("missing proofOps.ops")?;
    let mut ops = Vec::with_capacity(ops_arr.len());
    for op in ops_arr {
        let op_type = op.get("type").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let k_b64 = op.get("key").and_then(|v| v.as_str()).unwrap_or("");
        let d_b64 = op.get("data").and_then(|v| v.as_str()).unwrap_or("");
        ops.push(ProofOpJson {
            op_type,
            key: base64::engine::general_purpose::STANDARD.decode(k_b64)?,
            data: base64::engine::general_purpose::STANDARD.decode(d_b64)?,
        });
    }
    Ok((proof_h, val_bytes, ops))
}

fn validators_json_for_tendermint(vals_result: &Value) -> Value {
    // tendermint::validator::Set deserializes directly from `{ "validators": [...], "proposer": ... }`
    // or bare array depending on version — wrap to match tendermint 0.40 `validator::Set` JSON.
    vals_result.get("validators").cloned().unwrap_or_else(|| json!([]))
}

async fn verify_inj_live(client: &reqwest::Client, opts: &RelayInjOptions) -> Result<Value> {
    let vault: [u8; 20] = hex_to_bytes(&opts.vault_address)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("vault must be 20 bytes"))?;
    // Query `/status` first and prove at `latest_h - 1` so `header[proof_h + 1].app_hash`
    // is already committed with zero tip race.
    let status_resp = fetch_json(client, &format!("{}/status", opts.tm_rpc.trim_end_matches('/'))).await?;
    let latest_h = status_resp
        .pointer("/result/sync_info/latest_block_height")
        .and_then(|v| v.as_str())
        .context("missing latest_block_height")?
        .parse::<u64>()?;
    let query_h = latest_h.saturating_sub(1);
    let (proof_h, slot0_val, ops) =
        fetch_evm_slot_proof(client, &opts.tm_rpc, vault, [0u8; 32], Some(query_h)).await?;
    // Fetch header at `proof_h + 1` because CometBFT commits block `H` state in `header[H+1].app_hash`.
    let next_h = proof_h + 1;
    let (sh_val, vals_res, got_h) =
        fetch_commit_and_validators(client, &opts.tm_rpc, Some(next_h)).await?;
    let sh: tendermint::block::signed_header::SignedHeader =
        serde_json::from_value(sh_val.clone()).context("deserialize SignedHeader")?;
    let vals_list: Vec<tendermint::validator::Info> =
        serde_json::from_value(validators_json_for_tendermint(&vals_res))
            .context("deserialize validators")?;
    let vals = tendermint::validator::Set::without_proposer(vals_list);
    verify_cometbft_bootstrap(INJECTIVE_COSMOS_CHAIN_ID, &sh, &vals)?;
    let app_hash: [u8; 32] = sh
        .header
        .app_hash
        .as_bytes()
        .try_into()
        .map_err(|_| anyhow::anyhow!("app_hash not 32 bytes"))?;
    let expected_slot0: [u8; 32] = slot0_val
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("slot0 value len {} != 32", slot0_val.len()))?;
    verify_injective_evm_storage_ics23(app_hash, vault, [0u8; 32], expected_slot0, &ops)?;
    Ok(json!({
        "ok": true,
        "chain_id": INJECTIVE_EVM_CHAIN_ID,
        "cosmos_chain_id": INJECTIVE_COSMOS_CHAIN_ID,
        "proof_height": proof_h,
        "app_hash_height": got_h,
        "app_hash": format!("0x{}", hex::encode(app_hash)),
        "slot0_guardian": format!("0x{}", hex::encode(&expected_slot0[12..32])),
        "ics23_verified": true,
        "ed25519_commit_verified": true,
    }))
}

async fn run_one_pass(client: &reqwest::Client, opts: &RelayInjOptions) -> Result<()> {
    let pd = opts.pd_rpc.trim_end_matches('/');
    let st = fetch_json(client, &format!("{pd}/bridge/inj/light-client")).await?;
    let bootstrapped = st.get("bootstrapped").and_then(|v| v.as_bool()).unwrap_or(false);
    // Use `latest - 1` so `/validators?height=h+1` (next_validators) is always available.
    let status_resp = fetch_json(client, &format!("{}/status", opts.tm_rpc.trim_end_matches('/'))).await?;
    let latest_h = status_resp
        .pointer("/result/sync_info/latest_block_height")
        .and_then(|v| v.as_str())
        .context("missing latest_block_height")?
        .parse::<u64>()?;
    let target_h = latest_h.saturating_sub(1);
    let (sh_val, vals_res, h) =
        fetch_commit_and_validators(client, &opts.tm_rpc, Some(target_h)).await?;
    let vals_list = validators_json_for_tendermint(&vals_res);
    let vals_obj = json!({ "validators": vals_list });
    let next_vals_obj = match fetch_json(
        client,
        &format!(
            "{}/validators?height={}&per_page=100",
            opts.tm_rpc.trim_end_matches('/'),
            h + 1
        ),
    )
    .await
    {
        Ok(nv) => nv.pointer("/result").map(|r| json!({ "validators": validators_json_for_tendermint(r) })),
        Err(_) => None,
    };
    let endpoint = if bootstrapped {
        "/bridge/inj/update"
    } else {
        "/bridge/inj/bootstrap"
    };
    let resp = client
        .post(format!("{pd}{endpoint}"))
        .json(&json!({
            "signed_header": sh_val,
            "validators": vals_obj,
            "next_validators": next_vals_obj,
            "relayer_pq_addr": opts.relayer_address,
        }))
        .send()
        .await?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if status.is_success() {
        tracing::info!(height = h, endpoint, resp = %text, "Injective light client synced");
    } else {
        tracing::warn!(height = h, endpoint, %status, resp = %text, "Injective sync rejected");
    }

    // Scan recent ShieldedDepositV2 events on Injective EVM RPC and prove via ICS-23 IAVL
    if bootstrapped {
        let vault: [u8; 20] = hex_to_bytes(&opts.vault_address)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("vault must be 20 bytes"))?;
        let topic0 = format!("0x{}", hex::encode(shielded_deposit_v2_topic0()));
        let latest_hex = fetch_json_rpc(client, &opts.evm_rpc, "eth_blockNumber", json!([])).await?;
        if let Some(latest) = latest_hex.as_str().and_then(|s| hex_to_u64(s).ok()) {
            let from = match load_scan_cursor("inj") {
                Some(cursor) => cursor.saturating_add(1),
                None => latest.saturating_sub(200),
            };
            if from > latest {
                return Ok(());
            }
            if let Ok(Value::Array(logs)) = fetch_json_rpc(
                client,
                &opts.evm_rpc,
                "eth_getLogs",
                json!([{
                    "fromBlock": format!("0x{from:x}"),
                    "toBlock": format!("0x{latest:x}"),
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
                    let slot = deposit_commitment_storage_slot(nonce, VAULT_V2_DEPOSIT_COMMITMENTS_SLOT);
                    let (proof_h, _, ops) = match fetch_evm_slot_proof(client, &opts.tm_rpc, vault, slot, Some(latest_h.saturating_sub(1))).await {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::warn!(nonce, error = %e, "Injective slot proof fetch failed; skipping log");
                            all_ok = false;
                            continue;
                        }
                    };
                    // Ensure pd has app_hash for proof_h + 1 (including next_validators).
                    let (sh_n, vals_n, got_n) = match fetch_commit_and_validators(client, &opts.tm_rpc, Some(proof_h + 1)).await {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::warn!(nonce, proof_h, error = %e, "Injective commit/validators fetch failed; skipping log");
                            all_ok = false;
                            continue;
                        }
                    };
                    let next_vals_n = match fetch_json(
                        client,
                        &format!(
                            "{}/validators?height={}&per_page=100",
                            opts.tm_rpc.trim_end_matches('/'),
                            got_n + 1
                        ),
                    )
                    .await
                    {
                        Ok(nv) => match nv.pointer("/result") {
                            Some(r) => json!({ "validators": validators_json_for_tendermint(r) }),
                            None => {
                                tracing::warn!(nonce, height = got_n + 1, "Injective next_validators response missing /result; skipping update");
                                all_ok = false;
                                continue;
                            }
                        },
                        Err(e) => {
                            tracing::warn!(nonce, height = got_n + 1, error = %e, "Injective next_validators fetch failed; skipping update");
                            all_ok = false;
                            continue;
                        }
                    };
                    match client
                        .post(format!("{pd}/bridge/inj/update"))
                        .json(&json!({
                            "signed_header": sh_n,
                            "validators": json!({"validators": validators_json_for_tendermint(&vals_n)}),
                            "next_validators": next_vals_n,
                            "relayer_pq_addr": opts.relayer_address,
                        }))
                        .send()
                        .await
                    {
                        Ok(ur) if ur.status().is_success() => {}
                        Ok(ur) => {
                            let us = ur.status();
                            let ut = ur.text().await.unwrap_or_default();
                            tracing::warn!(nonce, height = got_n, %us, resp = %ut, "Injective /bridge/inj/update returned non-2xx");
                            all_ok = false;
                            continue;
                        }
                        Err(e) => {
                            tracing::warn!(nonce, height = got_n, error = %e, "Injective /bridge/inj/update failed");
                            all_ok = false;
                            continue;
                        }
                    }
                    let dep = VerifiedShieldedDepositLog {
                        chain_id: INJECTIVE_EVM_CHAIN_ID,
                        token,
                        sender,
                        amount_raw,
                        token_decimals,
                        recipient_sha256,
                        nonce,
                    };
                    let presp = match client
                        .post(format!("{pd}/bridge/inj/prove-deposit"))
                        .json(&json!({
                            "proof_height": proof_h,
                            "deposit": dep,
                            "proof_ops": ops,
                            "relayer_pq_addr": opts.relayer_address,
                        }))
                        .send()
                        .await
                    {
                        Ok(r) => r,
                        Err(e) => {
                            tracing::warn!(nonce, error = %e, "Injective prove-deposit request failed; skipping log");
                            all_ok = false;
                            continue;
                        }
                    };
                    let ps = presp.status();
                    let pt = presp.text().await.unwrap_or_default();
                    if ps.is_success() {
                        tracing::info!(nonce, resp = %pt, "Injective deposit proven via ICS-23");
                    } else if ps.as_u16() != 409 {
                        tracing::warn!(nonce, %ps, resp = %pt, "Injective deposit proof rejected");
                        all_ok = false;
                    }
                }
                if all_ok {
                    if let Err(e) = save_scan_cursor("inj", latest) {
                        tracing::warn!(error = %e, "failed to save Injective relay cursor");
                    }
                }
            }
        }
    }
    Ok(())
}

pub async fn run_relay_inj(opts: RelayInjOptions) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("penumbra2-relay-inj/0.1")
        .build()?;
    if opts.verify_live {
        let out = verify_inj_live(&client, &opts).await?;
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    loop {
        if let Err(e) = run_one_pass(&client, &opts).await {
            tracing::warn!(error = %e, "relay-inj pass failed");
        }
        if opts.once {
            break;
        }
        tokio::time::sleep(Duration::from_secs(opts.poll_secs.max(10))).await;
    }
    Ok(())
}
