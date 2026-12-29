//! Example 1: **Embroidery RSI Guild** (`embroidery-rsi`) VOC Sovereign Rollup.
//!
//! Business logic stays 100% inside this file — Penumbra v2 L1 only provides
//! Aura multi-sequencer ordering, PQ-WOTS+C signature verification, ZODA DA,
//! a capped VOC treasury, and finalization-gated self-sovereign upgrades.
//!
//! Run live against testnet:
//!   cargo run --offline -p penumbra-voc-rollup-sdk --example embroidery_rsi -- \
//!     --rpc https://pq.penumbra2.rotko.net

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use penumbra_consensus_simplex::voc_rollup::SettlementDelta;
use penumbra_pq_pool::{asset_id_from_denom, blake3_hash, PqNote, PqSpendKey};
use penumbra_voc_rollup_sdk::mpp::{
    build_charge_credential, format_authorization, format_payment_receipt, format_www_authenticate,
    parse_authorization, MppServer,
};
use penumbra_voc_rollup_sdk::{BatchOutcome, CollatorSpec, MultiCollatorCluster, VocStateMachine};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RsiOrder {
    order_id: String,
    svg_hash: String,
    champion_id: String,
    price_micro: u64,
    royalty_micro: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct EmbroideryRsiState {
    rollup_id: String,
    active_champion_id: String,
    active_program_id_hex: String,
    active_author_pq_addr: String,
    active_score_bps: u32,
    orders: BTreeMap<String, RsiOrder>,
    treasury_revenue_micro: u64,
    royalties_paid_micro: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum RsiTx {
    SubmitDigitizeOrder {
        order_id: String,
        svg_hash: String,
        price_micro: u64,
    },
    /// Self-sovereign RSI governance: promotes a new digitizing champion automatically
    /// iff its verified eval score beats the incumbent by >= +100 bps (+1.00%).
    PromoteChampion {
        champion_id: String,
        program_hash_hex: String,
        eval_score_bps: u32,
        author_pq_addr: String,
    },
}

impl VocStateMachine for EmbroideryRsiState {
    type Tx = RsiTx;
    type Error = &'static str;

    fn rollup_id(&self) -> &str {
        &self.rollup_id
    }
    fn slug(&self) -> &str {
        "embroidery-rsi"
    }
    fn voc_token_id(&self) -> &str {
        "STITCH"
    }
    fn program_id_hex(&self) -> String {
        self.active_program_id_hex.clone()
    }
    fn treasury_escrow_cap_micro(&self) -> u64 {
        500_000_000 // $500 USDC hard blast-radius cap
    }

    fn apply_batch(&mut self, txs: &[RsiTx]) -> Result<BatchOutcome, &'static str> {
        let mut out = BatchOutcome::default();
        for tx in txs {
            match tx {
                RsiTx::SubmitDigitizeOrder {
                    order_id,
                    svg_hash,
                    price_micro,
                } => {
                    if self.orders.contains_key(order_id) {
                        continue;
                    }
                    let royalty = price_micro / 5; // 20% royalty to active RSI champion author
                    self.orders.insert(
                        order_id.clone(),
                        RsiOrder {
                            order_id: order_id.clone(),
                            svg_hash: svg_hash.clone(),
                            champion_id: self.active_champion_id.clone(),
                            price_micro: *price_micro,
                            royalty_micro: royalty,
                        },
                    );
                    self.treasury_revenue_micro += price_micro - royalty;
                    self.royalties_paid_micro += royalty;
                    out.settlement_deltas.push(SettlementDelta {
                        recipient_pq_addr: self.active_author_pq_addr.clone(),
                        denom: "USDC".to_string(),
                        amount_micro: royalty,
                        memo: format!("rsi-royalty:{}:{order_id}", self.active_champion_id),
                    });
                }
                RsiTx::PromoteChampion {
                    champion_id,
                    program_hash_hex,
                    eval_score_bps,
                    author_pq_addr,
                } => {
                    // Self-sovereign governance rule: zero L1 voting needed!
                    if *eval_score_bps >= self.active_score_bps + 100 {
                        self.active_champion_id = champion_id.clone();
                        self.active_program_id_hex = program_hash_hex.clone();
                        self.active_score_bps = *eval_score_bps;
                        self.active_author_pq_addr = author_pq_addr.clone();
                        out.next_program_id_hex = Some(program_hash_hex.clone());
                    }
                }
            }
        }
        Ok(out)
    }
}

fn load_latest_champion_id(vault_dir: &Path) -> (String, String) {
    let mut best: Option<(u64, String)> = None;
    if let Ok(entries) = std::fs::read_dir(vault_dir.join("rsi_champions")) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let gen = name
                .strip_prefix('p')
                .and_then(|s| s.split('_').next())
                .and_then(|n| n.parse::<u64>().ok())
                .unwrap_or(0);
            if best.as_ref().map(|(g, _)| gen >= *g).unwrap_or(true) {
                best = Some((gen, name));
            }
        }
    }
    let cid = best.map(|(_, n)| n).unwrap_or_else(|| "p1424_demo".into());
    let ph = hex::encode(blake3_hash(b"stitches-rsi-program-v1", cid.as_bytes()));
    (cid, ph)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let rpc = args
        .windows(2)
        .find(|w| w[0] == "--rpc")
        .map(|w| w[1].clone())
        .unwrap_or_else(|| "http://127.0.0.1:26657".to_string());
    let (champ_id, prog_hash) = load_latest_champion_id(Path::new("/steam/rotko/stiches-vault"));
    let next_prog_hash = hex::encode(blake3_hash(
        b"stitches-rsi-program-v2",
        format!("{champ_id}-v2").as_bytes(),
    ));

    let state = EmbroideryRsiState {
        rollup_id: "embroidery-rsi-sdk".to_string(),
        active_champion_id: champ_id.clone(),
        active_program_id_hex: prog_hash,
        active_author_pq_addr: format!("penumbra2_rsi_author_{champ_id}"),
        active_score_bps: 8_400,
        orders: BTreeMap::new(),
        treasury_revenue_micro: 0,
        royalties_paid_micro: 0,
    };

    // MPP (HTTP 402) `method="penumbra", intent="charge"` demo for order ord-101 ($10 USDC).
    let recipient_addr = PqSpendKey::from_seed([0x31u8; 32]).address(0);
    let mut mpp = MppServer::new("stitches.net", blake3_hash(b"mpp-secret", b"stitches"), &rpc);
    let now_unix = 1_767_000_000u64;
    let ch = mpp
        .issue_charge_challenge(
            10_000_000,
            "USDC",
            &recipient_addr.to_penumbra2_string(),
            "ord-101",
            300,
            now_unix,
        )
        .expect("issue MPP charge challenge");
    println!(
        "[embroidery-rsi] MPP 402 WWW-Authenticate: {}",
        format_www_authenticate(&ch)
    );
    let note = PqNote::new(asset_id_from_denom("USDC"), 10_000_000, recipient_addr, [0x91u8; 32]);
    let cm_hex = hex::encode(note.commitment());
    let cred = build_charge_credential(ch, "0xtx_demo_ord_101".into(), 0, &note)
        .expect("build charge credential");
    let auth_hdr = format_authorization(&cred).expect("format Authorization");
    let parsed = parse_authorization(&auth_hdr).expect("parse Authorization");
    let receipt = mpp
        .verify_charge_note_locally(&parsed, &cm_hex, now_unix + 1)
        .expect("verify MPP charge");
    println!(
        "[embroidery-rsi] MPP 200 Payment-Receipt: {} ({} {})",
        format_payment_receipt(&receipt).expect("format receipt"),
        receipt.amount,
        receipt.currency,
    );

    let specs = CollatorSpec::demo_set("emb", 810, 3, 10_000_000);
    let mut cluster = MultiCollatorCluster::new(state, &rpc, specs);
    cluster.register_if_needed().await.expect("register rollup");

    let batches = vec![
        vec![RsiTx::SubmitDigitizeOrder {
            order_id: "ord-101".into(),
            svg_hash: hex::encode(blake3_hash(b"svg", b"crest-logo")),
            price_micro: 10_000_000, // $10 -> $2 royalty
        }],
        vec![
            RsiTx::SubmitDigitizeOrder {
                order_id: "ord-102".into(),
                svg_hash: hex::encode(blake3_hash(b"svg", b"jacket-back")),
                price_micro: 15_000_000, // $15 -> $3 royalty
            },
            // Self-sovereign RSI promotion (+250 bps beats +100 bps threshold!)
            RsiTx::PromoteChampion {
                champion_id: format!("{champ_id}-gen2"),
                program_hash_hex: next_prog_hash.clone(),
                eval_score_bps: 8_650,
                author_pq_addr: "penumbra2_rsi_author_gen2".into(),
            },
        ],
        vec![RsiTx::SubmitDigitizeOrder {
            order_id: "ord-103".into(),
            svg_hash: hex::encode(blake3_hash(b"svg", b"cap-patch")),
            price_micro: 8_000_000, // $8 -> $1.60 royalty to gen2 author
        }],
    ];

    for (i, batch) in batches.iter().enumerate() {
        let hdr = cluster
            .submit_next_block(batch, i > 0)
            .await
            .expect("submit block");
        println!(
            "[embroidery-rsi] blk #{} by {} @ L1 #{} root={}.. next_prog={}",
            hdr.rollup_height,
            hdr.collator_id,
            hdr.l1_height,
            &hdr.new_state_root_hex[..12],
            hdr.next_program_id_hex
                .as_deref()
                .map(|s| &s[..12])
                .unwrap_or("none"),
        );
    }

    // Wait for challenge_window_blocks = 6 (~5s) so self-sovereign upgrade finalizes on L1!
    tokio::time::sleep(Duration::from_secs(7)).await;
    let status = cluster.fetch_status().await.expect("final status");
    println!(
        "[embroidery-rsi] FINALIZED h={} disbursed=${:.2} active_prog={}..",
        status["rollup"]["finalized_height"],
        status["rollup"]["treasury_disbursed_micro"].as_u64().unwrap_or(0) as f64 / 1e6,
        &status["rollup"]["program_id_hex"].as_str().unwrap_or("")[..12],
    );
}
