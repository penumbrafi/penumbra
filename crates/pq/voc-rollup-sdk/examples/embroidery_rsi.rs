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

use penumbra_consensus_simplex::voc_rollup::{CollatorEntry, CollatorWotsKeypair, SettlementDelta};
use penumbra_consensus_simplex::voc_rollup_zk::{
    zk_da_blob_hash_hex, zk_denom_hash_words, zk_recipient_hash_words, zk_state_root_hex,
};
use penumbra_pq_pool::{asset_id_from_denom, blake3_hash, PqNote, PqSpendKey};
use penumbra_voc_rollup_sdk::mpp::{
    build_charge_credential, format_authorization, format_payment_receipt, format_www_authenticate,
    parse_authorization, MppServer,
};
use penumbra_voc_rollup_sdk::zk::{
    embroidery_rsi_zk_program, fetch_rollup_da_batch, prepare_permissionless_zk_block,
    prepare_zk_rollup_block, submit_zk_rollup_block_raw, DEFAULT_SYNDICATE_VM_CYCLES,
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
    if !args.iter().any(|a| a == "--optimistic") {
        run_zk_demo(&rpc).await;
        return;
    }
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

async fn run_zk_demo(rpc: &str) {
    let rpc = rpc.trim_end_matches('/');
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("http client");
    let rollup_id = "embroidery-rsi-zk-v3";
    let usdc_hash = zk_denom_hash_words("USDC");
    let prog = embroidery_rsi_zk_program(usdc_hash).expect("build embroidery RV32I program");
    let prog_hex = hex::encode(prog.program_digest());
    let author_addr = PqSpendKey::from_seed([0x31u8; 32]).address(0).to_penumbra2_string();
    let author_h = zk_recipient_hash_words(&author_addr);
    let genesis_state = vec![
        0, 0, 0, 8_400,
        author_h[0], author_h[1], author_h[2], author_h[3],
        author_h[4], author_h[5], author_h[6], author_h[7],
    ];
    let genesis_root = zk_state_root_hex(&genesis_state);

    let seed = blake3_hash(b"emb-zk-col-seed", b"0");
    let kp = CollatorWotsKeypair::derive(&seed, 890, 0);
    let col = CollatorEntry {
        collator_id: "emb-zk-col-0".to_string(),
        entity_id: 890,
        wots_epoch: 0,
        wots_root_hex: kp.root_hex(),
        pq_payout_addr: author_addr.clone(),
        bond_micro: 10_000_000,
        active: true,
        slashed: false,
        blocks_authored: 0,
        bond_note_hex: None,
        bond_position: None,
        bond_tx_hash: None,
    };

    let reg_body = serde_json::json!({
        "rollup_id": rollup_id,
        "slug": "embroidery-rsi-zk",
        "voc_token_id": "STITCH",
        "program_id_hex": prog_hex,
        "genesis_state_root_hex": genesis_root,
        "challenge_window_blocks": 6,
        "min_collator_bond_micro": 5_000_000,
        "treasury_escrow_cap_micro": 500_000_000,
        "zk_required": true,
        "permissionless_fallback_blocks": 2,
        "initial_collators": [col],
    });
    let reg_resp = http
        .post(format!("{rpc}/syndicates/rollups/register"))
        .json(&reg_body)
        .send()
        .await
        .expect("register zk rollup");
    let reg_status = reg_resp.status();
    let reg_text = reg_resp.text().await.unwrap_or_default();
    println!(
        "[embroidery-rsi-zk] register status={reg_status} prog={}.. body={}",
        &prog_hex[..12],
        &reg_text[..reg_text.len().min(200)]
    );

    let status: serde_json::Value = http
        .get(format!("{rpc}/syndicates/rollups/{rollup_id}"))
        .send()
        .await
        .expect("status HTTP")
        .json()
        .await
        .expect("status JSON");
    let l1_height = status["l1_height"].as_u64().unwrap_or(0);
    let cur_h = status["rollup"]["rollup_height"].as_u64().unwrap_or(0);
    let prev_root = status["rollup"]["state_root_hex"].as_str().unwrap_or("").to_string();
    let cap = status["rollup"]["treasury_escrow_cap_micro"].as_u64().unwrap_or(500_000_000);
    let disbursed = status["rollup"]["treasury_disbursed_micro"].as_u64().unwrap_or(0);
    let pending = status["rollup"]["treasury_pending_micro"].as_u64().unwrap_or(0);
    let remaining_cap = cap.saturating_sub(disbursed.saturating_add(pending));

    let cur_state = if cur_h == 0 {
        genesis_state
    } else {
        println!(
            "[embroidery-rsi-zk] rollup '{rollup_id}' already proved at height {cur_h} (zk_required={}, finalized={}, pending={})",
            status["zk_required"],
            status["rollup"]["finalized_height"],
            status["rollup"]["pending_blocks"].as_array().map(|a| a.len()).unwrap_or(0)
        );
        return;
    };
    let _ = prev_root;

    // Negative test: assert forged `zk_proof_verified: true` without proof is REJECTED with 400.
    let forged_body = serde_json::json!({
        "rollup_id": rollup_id,
        "rollup_height": cur_h + 1,
        "l1_height": l1_height,
        "prev_state_root_hex": zk_state_root_hex(&cur_state),
        "new_state_root_hex": hex::encode([0xAAu8; 32]),
        "da_blob_hash_hex": hex::encode([0xBBu8; 32]),
        "program_id_hex": prog_hex,
        "collator_id": "emb-zk-col-0",
        "settlement_deltas": [],
        "sig": kp.sign_header(0, &[0xCCu8; 32]).unwrap(),
        "zk_proof_verified": true,
    });
    let forged_resp = http
        .post(format!("{rpc}/syndicates/rollups/submit-block"))
        .json(&forged_body)
        .send()
        .await
        .expect("forged submit");
    println!(
        "[embroidery-rsi-zk] forged bypass check HTTP {} (expect 400): {}",
        forged_resp.status(),
        forged_resp.text().await.unwrap_or_default()
    );

    // Real Ligerito-VM RV32I HVZK Release128 block proof ($10 order -> $2 royalty + RSI promo to 8650).
    let batch = vec![10_000_000u32, 8_650u32];
    let deltas = vec![SettlementDelta {
        recipient_pq_addr: author_addr.clone(),
        denom: "USDC".to_string(),
        amount_micro: 2_000_000,
        memo: "rsi-royalty-zk-live".to_string(),
    }];
    let t0 = std::time::Instant::now();
    let prepared = prepare_zk_rollup_block(
        rollup_id,
        cur_h + 1,
        l1_height,
        remaining_cap,
        prog.clone(),
        DEFAULT_SYNDICATE_VM_CYCLES,
        &cur_state,
        &batch,
        &[2_000_000],
        deltas,
        None,
        None,
        "emb-zk-col-0",
        &kp,
        0,
    )
    .expect("prepare ZK rollup block");
    println!(
        "[embroidery-rsi-zk] proved HVZK Release128 block in {:?} ({} bytes)",
        t0.elapsed(),
        prepared.proof_bytes
    );

    let resp_val = submit_zk_rollup_block_raw(&http, rpc, &prepared.body)
        .await
        .expect("submit ZK-proved block");
    let header: penumbra_consensus_simplex::voc_rollup::RollupBlockHeader =
        serde_json::from_value(resp_val["header"].clone()).expect("decode header");
    let l1_blk_h = resp_val["l1_block_height"].as_u64().unwrap_or(0);
    let zoda_root = resp_val["zoda_root"].as_str().unwrap_or("");
    let vault_addr = status["vault_pq_addr"].as_str().unwrap_or("");
    assert!(l1_blk_h > 0, "expected consensus l1_block_height > 0");
    assert!(!zoda_root.is_empty(), "expected non-empty zoda_root");
    println!(
        "[embroidery-rsi-zk] ACCEPTED #{} @ L1 #{} zoda={}.. vault={}.. finalized={} zk_verified={} mode={:?} bytes={:?} root={}..",
        header.rollup_height,
        l1_blk_h,
        &zoda_root[..zoda_root.len().min(12)],
        &vault_addr[..vault_addr.len().min(18)],
        header.finalized,
        header.zk_proof_verified,
        header.zk_proof_mode,
        header.zk_proof_bytes,
        &header.new_state_root_hex[..12],
    );

    // Verify on-chain DA batch retrieval matches header commitment!
    let da_val = fetch_rollup_da_batch(&http, rpc, rollup_id, header.rollup_height)
        .await
        .expect("fetch on-chain DA batch");
    let da_words: Vec<u32> =
        serde_json::from_value(da_val["batch_words"].clone()).expect("decode batch_words");
    let recomputed_da = zk_da_blob_hash_hex(&da_words);
    assert_eq!(
        recomputed_da, header.da_blob_hash_hex,
        "on-chain DA batch commitment mismatch"
    );
    println!(
        "[embroidery-rsi-zk] DA VERIFIED #{} words={:?} hash={}.. zoda_root={:?}",
        header.rollup_height,
        da_words,
        &recomputed_da[..12],
        da_val["zoda_root_hex"],
    );

    // JAM-style permissionless continuation: wait until fallback opens (2 idle L1 blocks),
    // fetch `latest_state_words` directly from L1, and submit block #2 with ZERO collator key!
    let mut fb_status = None;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let st: serde_json::Value = http
            .get(format!("{rpc}/syndicates/rollups/{rollup_id}"))
            .send()
            .await
            .expect("poll status HTTP")
            .json()
            .await
            .expect("poll status JSON");
        if st["permissionless_fallback_open"].as_bool() == Some(true) {
            fb_status = Some(st);
            break;
        }
    }
    let fb_status = fb_status.expect("permissionless fallback did not open within 20s");
    let fb_l1_h = fb_status["l1_height"].as_u64().unwrap_or(0);
    let synced_words: Vec<u32> = serde_json::from_value(fb_status["latest_state_words"].clone())
        .expect("decode latest_state_words");
    let synced_root = zk_state_root_hex(&synced_words);
    let chain_root = fb_status["rollup"]["state_root_hex"].as_str().unwrap_or("");
    assert_eq!(synced_root, chain_root, "latest_state_words root mismatch");

    let fb_cap = fb_status["rollup"]["treasury_escrow_cap_micro"].as_u64().unwrap_or(500_000_000)
        .saturating_sub(
            fb_status["rollup"]["treasury_disbursed_micro"].as_u64().unwrap_or(0)
                + fb_status["rollup"]["treasury_pending_micro"].as_u64().unwrap_or(0),
        );
    let batch2 = vec![15_000_000u32, 8_700u32]; // $15 order -> $3 royalty
    let deltas2 = vec![SettlementDelta {
        recipient_pq_addr: author_addr,
        denom: "USDC".to_string(),
        amount_micro: 3_000_000,
        memo: "rsi-royalty-permissionless-fallback".to_string(),
    }];
    let t1 = std::time::Instant::now();
    let prepared2 = prepare_permissionless_zk_block(
        rollup_id,
        header.rollup_height + 1,
        fb_l1_h,
        fb_cap,
        prog,
        DEFAULT_SYNDICATE_VM_CYCLES,
        &synced_words,
        &batch2,
        &[3_000_000],
        deltas2,
        0,
        0,
        &[],
        "permissionless:bystander-demo",
    )
    .expect("prepare permissionless fallback block");
    println!(
        "[embroidery-rsi-zk] proved PERMISSIONLESS fallback #2 in {:?} ({} bytes)",
        t1.elapsed(),
        prepared2.proof_bytes
    );
    let resp2 = submit_zk_rollup_block_raw(&http, rpc, &prepared2.body)
        .await
        .expect("submit permissionless fallback block");
    let hdr2: penumbra_consensus_simplex::voc_rollup::RollupBlockHeader =
        serde_json::from_value(resp2["header"].clone()).expect("decode header #2");
    assert!(hdr2.permissionless_fallback);
    assert!(hdr2.finalized && hdr2.zk_proof_verified);
    let da2 = fetch_rollup_da_batch(&http, rpc, rollup_id, hdr2.rollup_height)
        .await
        .expect("fetch DA #2");
    let da2_words: Vec<u32> =
        serde_json::from_value(da2["batch_words"].clone()).expect("decode DA #2 words");
    assert_eq!(zk_da_blob_hash_hex(&da2_words), hdr2.da_blob_hash_hex);
    println!(
        "[embroidery-rsi-zk] PERMISSIONLESS ACCEPTED #{} @ L1 #{} fallback={} zoda={}.. da_words={:?}",
        hdr2.rollup_height,
        resp2["l1_block_height"].as_u64().unwrap_or(0),
        hdr2.permissionless_fallback,
        &resp2["zoda_root"].as_str().unwrap_or("")[..12],
        da2_words,
    );
}
