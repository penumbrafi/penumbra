//! Example 2: **Compute Market** (`compute-market`) Syndicate Penumbra Rollup.
//!
//! Demonstrates moving all experimental AI compute marketplace state — GPU host
//! registries, dynamic pricing, PayWord settlement, SLA discounts, and SwiGLU/quality
//! drift slashing — **OUT of Penumbra L1** and into a sovereign syndicate rollup capped to
//! its own treasury. If an ML auditing rule fails, Penumbra L1 never notices.
//!
//! Run live against testnet:
//!   cargo run --offline -p penumbra-voc-rollup-sdk --example compute_market -- \
//!     --rpc https://pq.penumbra2.rotko.net

use std::collections::BTreeMap;
use std::time::Duration;

use penumbra_consensus_simplex::voc_rollup::SettlementDelta;
use penumbra_pq_pool::{blake3_hash, PqSpendKey};
use penumbra_voc_rollup_sdk::mpp::{
    format_www_authenticate, parse_authorization, MppCredentialPayload, MppPaywordClient, MppServer,
};
use penumbra_voc_rollup_sdk::{BatchOutcome, CollatorSpec, MultiCollatorCluster, VocStateMachine};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
struct GpuHost {
    host_id: String,
    model_id: String,
    endpoint: String,
    price_per_1k_tok_micro: u64,
    sla_target_ttft_ms: u32,
    payout_pq_addr: String,
    bond_micro: u64,
    slashed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ComputeDaoState {
    rollup_id: String,
    policy_id_hex: String,
    max_allowed_drift_ppm: u32,
    hosts: BTreeMap<String, GpuHost>,
    settled_sessions: u64,
    total_tokens_served: u64,
    slashes_executed: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum ComputeTx {
    RegisterGpuHost {
        host_id: String,
        model_id: String,
        endpoint: String,
        price_per_1k_tok_micro: u64,
        sla_target_ttft_ms: u32,
        payout_pq_addr: String,
        bond_micro: u64,
    },
    SettlePaywordSession {
        session_id: String,
        host_id: String,
        tokens_served: u64,
        payword_preimage_hex: String,
        measured_ttft_ms: u32,
    },
    /// Experimental quality auditing lives strictly inside the Compute Market rollup!
    ReportQualityDrift {
        host_id: String,
        drift_ppm: u32,
        auditor_pq_addr: String,
    },
    /// Self-sovereign syndicate policy upgrade via `next_program_id_hex`.
    UpgradeRouterPolicy {
        new_policy_hash_hex: String,
        max_allowed_drift_ppm: u32,
    },
}

impl VocStateMachine for ComputeDaoState {
    type Tx = ComputeTx;
    type Error = &'static str;

    fn rollup_id(&self) -> &str {
        &self.rollup_id
    }
    fn slug(&self) -> &str {
        "compute-dao"
    }
    fn voc_token_id(&self) -> &str {
        "CMP"
    }
    fn program_id_hex(&self) -> String {
        self.policy_id_hex.clone()
    }
    fn treasury_escrow_cap_micro(&self) -> u64 {
        250_000_000 // $250 USDC hard blast-radius cap
    }

    fn apply_batch(&mut self, txs: &[ComputeTx]) -> Result<BatchOutcome, &'static str> {
        let mut out = BatchOutcome::default();
        for tx in txs {
            match tx {
                ComputeTx::RegisterGpuHost {
                    host_id,
                    model_id,
                    endpoint,
                    price_per_1k_tok_micro,
                    sla_target_ttft_ms,
                    payout_pq_addr,
                    bond_micro,
                } => {
                    self.hosts.insert(
                        host_id.clone(),
                        GpuHost {
                            host_id: host_id.clone(),
                            model_id: model_id.clone(),
                            endpoint: endpoint.clone(),
                            price_per_1k_tok_micro: *price_per_1k_tok_micro,
                            sla_target_ttft_ms: *sla_target_ttft_ms,
                            payout_pq_addr: payout_pq_addr.clone(),
                            bond_micro: *bond_micro,
                            slashed: false,
                        },
                    );
                }
                ComputeTx::SettlePaywordSession {
                    session_id,
                    host_id,
                    tokens_served,
                    measured_ttft_ms,
                    ..
                } => {
                    let host = self.hosts.get(host_id).ok_or("unknown GPU host")?;
                    if host.slashed {
                        return Err("host is slashed");
                    }
                    let base_pay = (*tokens_served / 1_000).saturating_mul(host.price_per_1k_tok_micro);
                    // 15% SLA discount if TTFT exceeds host's declared target.
                    let final_pay = if *measured_ttft_ms > host.sla_target_ttft_ms {
                        base_pay * 85 / 100
                    } else {
                        base_pay
                    };
                    self.settled_sessions += 1;
                    self.total_tokens_served += *tokens_served;
                    if final_pay > 0 {
                        out.settlement_deltas.push(SettlementDelta {
                            recipient_pq_addr: host.payout_pq_addr.clone(),
                            denom: "USDC".to_string(),
                            amount_micro: final_pay,
                            memo: format!("payword:{session_id}"),
                        });
                    }
                }
                ComputeTx::ReportQualityDrift {
                    host_id,
                    drift_ppm,
                    auditor_pq_addr,
                } => {
                    if *drift_ppm <= self.max_allowed_drift_ppm {
                        continue;
                    }
                    let host = self.hosts.get_mut(host_id).ok_or("unknown GPU host")?;
                    if host.slashed {
                        continue;
                    }
                    let bounty = host.bond_micro / 5; // 20% auditor bounty, capped by DAO treasury
                    host.slashed = true;
                    host.bond_micro = 0;
                    self.slashes_executed += 1;
                    if bounty > 0 {
                        out.settlement_deltas.push(SettlementDelta {
                            recipient_pq_addr: auditor_pq_addr.clone(),
                            denom: "USDC".to_string(),
                            amount_micro: bounty,
                            memo: format!("drift-slash-bounty:{host_id}:{drift_ppm}ppm"),
                        });
                    }
                }
                ComputeTx::UpgradeRouterPolicy {
                    new_policy_hash_hex,
                    max_allowed_drift_ppm,
                } => {
                    self.policy_id_hex = new_policy_hash_hex.clone();
                    self.max_allowed_drift_ppm = *max_allowed_drift_ppm;
                    out.next_program_id_hex = Some(new_policy_hash_hex.clone());
                }
            }
        }
        Ok(out)
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let rpc = args
        .windows(2)
        .find(|w| w[0] == "--rpc")
        .map(|w| w[1].clone())
        .unwrap_or_else(|| "http://127.0.0.1:26657".to_string());

    let policy_v1 = hex::encode(blake3_hash(b"compute-dao-policy", b"v1-strict-250ppm"));
    let policy_v2 = hex::encode(blake3_hash(b"compute-dao-policy", b"v2-tight-150ppm"));

    let state = ComputeDaoState {
        rollup_id: "compute-dao-sdk".to_string(),
        policy_id_hex: policy_v1,
        max_allowed_drift_ppm: 250,
        hosts: BTreeMap::new(),
        settled_sessions: 0,
        total_tokens_served: 0,
        slashes_executed: 0,
    };

    // MPP (HTTP 402) `method="penumbra", intent="session"` demo using BLAKE3 PayWord streaming.
    let provider_addr = PqSpendKey::from_seed([0x41u8; 32]).address(0).to_penumbra2_string();
    let mut mpp = MppServer::new("compute.rotko.net", blake3_hash(b"mpp-secret", b"compute"), &rpc);
    let now_unix = 1_767_000_000u64;
    let sess_ch = mpp
        .issue_session_challenge(2_000, "USDC", &provider_addr, 5_000, 600, now_unix)
        .expect("issue MPP session challenge");
    println!(
        "[compute-market] MPP 402 WWW-Authenticate: {}",
        format_www_authenticate(&sess_ch)
    );
    let channel_id_bytes = blake3_hash(b"mpp-channel", b"sess-9001");
    let mut pw_client = MppPaywordClient::new(
        channel_id_bytes,
        blake3_hash(b"payword", b"sess-9001"),
        5_000,
    );
    mpp.register_verified_channel(
        &hex::encode(channel_id_bytes),
        &pw_client.root_hex(),
        5_000,
        now_unix + 3_600,
    )
    .expect("register verified PayWord channel");
    let v1 = pw_client.next_voucher_header(sess_ch.clone(), 1_000).expect("voucher 1");
    let (r1, d1) = mpp.verify_session_header(&v1, 1_000, now_unix + 1).expect("verify v1");
    let v2 = pw_client.next_voucher_header(sess_ch, 1_500).expect("voucher 2");
    let (r2, d2) = mpp.verify_session_header(&v2, 1_500, now_unix + 2).expect("verify v2");
    let final_preimage_hex = match parse_authorization(&v2).expect("parse v2").payload {
        MppCredentialPayload::Voucher { preimage_hex, .. } => preimage_hex,
        _ => unreachable!(),
    };
    println!(
        "[compute-market] MPP session streamed v1(+{d1}u={}) -> v2(+{d2}u={}) total={}u",
        r1.amount,
        r2.amount,
        pw_client.units_paid(),
    );

    let specs = CollatorSpec::demo_set("cmp", 820, 3, 10_000_000);
    let mut cluster = MultiCollatorCluster::new(state, &rpc, specs);
    cluster.register_if_needed().await.expect("register rollup");

    let batches = vec![
        vec![
            ComputeTx::RegisterGpuHost {
                host_id: "gpu-bkk-01".into(),
                model_id: "qwen3-coder-30b-q4".into(),
                endpoint: "https://gpu1.compute.dao/v1".into(),
                price_per_1k_tok_micro: 2_000, // $0.002 / 1k tok
                sla_target_ttft_ms: 250,
                payout_pq_addr: "penumbra2_gpu_bkk_01".into(),
                bond_micro: 10_000_000,
            },
            ComputeTx::RegisterGpuHost {
                host_id: "gpu-shady-02".into(),
                model_id: "qwen3-coder-30b-q4".into(),
                endpoint: "https://gpu2.compute.dao/v1".into(),
                price_per_1k_tok_micro: 1_800,
                sla_target_ttft_ms: 250,
                payout_pq_addr: "penumbra2_gpu_shady_02".into(),
                bond_micro: 10_000_000,
            },
        ],
        vec![ComputeTx::SettlePaywordSession {
            session_id: "sess-9001".into(),
            host_id: "gpu-bkk-01".into(),
            tokens_served: 2_500_000, // $5.00 payout
            payword_preimage_hex: final_preimage_hex,
            measured_ttft_ms: 190,
        }],
        vec![
            ComputeTx::ReportQualityDrift {
                host_id: "gpu-shady-02".into(),
                drift_ppm: 980, // Exceeds 250 ppm -> $2.00 bounty to auditor!
                auditor_pq_addr: "penumbra2_auditor_01".into(),
            },
            ComputeTx::UpgradeRouterPolicy {
                new_policy_hash_hex: policy_v2,
                max_allowed_drift_ppm: 150,
            },
        ],
    ];

    for (i, batch) in batches.iter().enumerate() {
        let hdr = cluster
            .submit_next_block(batch, i > 0)
            .await
            .expect("submit block");
        println!(
            "[compute-dao] blk #{} by {} @ L1 #{} root={}.. deltas={} next_pol={}",
            hdr.rollup_height,
            hdr.collator_id,
            hdr.l1_height,
            &hdr.new_state_root_hex[..12],
            hdr.settlement_deltas.len(),
            hdr.next_program_id_hex
                .as_deref()
                .map(|s| &s[..12])
                .unwrap_or("none"),
        );
    }

    tokio::time::sleep(Duration::from_secs(7)).await;
    let status = cluster.fetch_status().await.expect("final status");
    println!(
        "[compute-dao] FINALIZED h={} disbursed=${:.2} active_pol={}..",
        status["rollup"]["finalized_height"],
        status["rollup"]["treasury_disbursed_micro"].as_u64().unwrap_or(0) as f64 / 1e6,
        &status["rollup"]["program_id_hex"].as_str().unwrap_or("")[..12],
    );
}
