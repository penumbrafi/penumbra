//! Example 1: **Embroidery RSI Guild** (`embroidery-rsi-zk-v4`) Syndicate ZK Rollup.
//!
//! Business logic runs 100% inside the `ligerito-vm` RV32I guest program; Penumbra v2 L1
//! verifies every block's HVZK `Release128` proof inside Simplex consensus (`P2RL`), stores
//! proof-verified batch data in ZODA DA (`/da/:height`), guards funds in a keyless shielded
//! vault, and opens JAM-style permissionless continuation if bonded collators go silent.
//!
//! Run live against testnet:
//!   cargo run --offline --release -p penumbra-rollup-sdk --example embroidery_rsi -- \
//!     --rpc https://pq.penumbra2.rotko.net

use std::time::Duration;

use penumbra_consensus_simplex::syndicate_rollup::{CollatorEntry, CollatorWotsKeypair, SettlementDelta};
use penumbra_consensus_simplex::syndicate_rollup_zk::{
    zk_da_blob_hash_hex, zk_denom_hash_words, zk_recipient_hash_words, zk_state_root_hex,
};
use penumbra_pq_pool::{asset_id_from_denom, blake3_hash, PqNote, PqSpendKey};
use penumbra_rollup_sdk::mpp::{
    build_charge_credential, format_authorization, format_payment_receipt, format_www_authenticate,
    parse_authorization, MppServer,
};
use penumbra_rollup_sdk::zk::{
    embroidery_rsi_zk_program, fetch_rollup_da_batch, prepare_permissionless_zk_block,
    prepare_zk_rollup_block, submit_zk_rollup_block_raw, DEFAULT_SYNDICATE_VM_CYCLES,
};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let rpc = args
        .windows(2)
        .find(|w| w[0] == "--rpc")
        .map(|w| w[1].clone())
        .unwrap_or_else(|| "https://pq.penumbra2.rotko.net".to_string());
    let chain_id = args
        .windows(2)
        .find(|w| w[0] == "--chain-id")
        .map(|w| w[1].clone())
        .unwrap_or_else(|| "penumbra-2-testnet".to_string());
    let rpc = rpc.trim_end_matches('/');

    // MPP (HTTP 402) `method="penumbra", intent="charge"` demo for order ord-101 ($10 USDC).
    let author_addr = PqSpendKey::from_seed([0x31u8; 32]).address(0);
    let author_addr_str = author_addr.to_penumbra2_string();
    let mut mpp = MppServer::new("stitches.net", blake3_hash(b"mpp-secret", b"stitches"), rpc);
    let now_unix = 1_767_000_000u64;
    let ch = mpp
        .issue_charge_challenge(10_000_000, "USDC", &author_addr_str, "ord-101", 300, now_unix)
        .expect("issue MPP charge challenge");
    println!(
        "[embroidery-rsi-zk] MPP 402 WWW-Authenticate: {}",
        format_www_authenticate(&ch)
    );
    let nonce = [0x91u8; 32];
    let note = PqNote::new(
        asset_id_from_denom("USDC"),
        10_000_000,
        author_addr,
        penumbra_rollup_sdk::mpp::derive_mpp_charge_rseed(&ch.id, &nonce),
    );
    let cm_hex = hex::encode(note.commitment());
    let cred = penumbra_rollup_sdk::mpp::build_charge_credential_with_nonce(
        ch,
        "0xtx_demo_ord_101".into(),
        0,
        &note,
        Some(nonce),
    )
    .expect("build charge credential");
    let auth_hdr = format_authorization(&cred).expect("format Authorization");
    let parsed = parse_authorization(&auth_hdr).expect("parse Authorization");
    let receipt = mpp
        .verify_charge_note_locally(&parsed, &cm_hex, now_unix + 1)
        .expect("verify MPP charge");
    println!(
        "[embroidery-rsi-zk] MPP 200 Payment-Receipt: {} ({} {})",
        format_payment_receipt(&receipt).expect("format receipt"),
        receipt.amount,
        receipt.currency,
    );

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("http client");
    let rollup_id = "embroidery-rsi-zk-v4";
    let usdc_hash = zk_denom_hash_words("USDC");
    let prog = embroidery_rsi_zk_program(usdc_hash).expect("build embroidery RV32I program");
    let prog_hex = hex::encode(prog.program_digest());
    let author_h = zk_recipient_hash_words(&author_addr_str);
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
        pq_payout_addr: author_addr_str.clone(),
        bond_micro: 10_000_000,
        active: true,
        slashed: false,
        blocks_authored: 0,
        bond_note_hex: None,
        bond_position: None,
        bond_tx_hash: None,
        bond_locked_on_l1: false,
        used_wots_slots: [0u64; 4],
    };

    let reg_body = serde_json::json!({
        "rollup_id": rollup_id,
        "slug": "embroidery-rsi-zk",
        "share_token_id": "STITCH",
        "program_id_hex": prog_hex,
        "genesis_state_root_hex": genesis_root,
        "genesis_state_words": genesis_state,
        "min_collator_bond_micro": 5_000_000,
        "treasury_escrow_cap_micro": 500_000_000,
        "require_funded_vault": false,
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
    let cap = status["rollup"]["treasury_escrow_cap_micro"].as_u64().unwrap_or(500_000_000);
    let disbursed = status["rollup"]["treasury_disbursed_micro"].as_u64().unwrap_or(0);
    let remaining_cap = cap.saturating_sub(disbursed);

    let cur_state = if cur_h == 0 {
        genesis_state
    } else {
        println!(
            "[embroidery-rsi-zk] rollup '{rollup_id}' already proved at height {cur_h} (finalized={})",
            status["rollup"]["finalized_height"],
        );
        return;
    };

    // Negative test: forged unproved block MUST be rejected with HTTP 400.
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

    // Block #1 (bonded Aura collator, HVZK Release128: $10 order -> $2 royalty + RSI promo to 8650).
    let batch = vec![10_000_000u32, 8_650u32];
    let deltas = vec![SettlementDelta {
        recipient_pq_addr: author_addr_str.clone(),
        denom: "USDC".to_string(),
        amount_micro: 2_000_000,
        memo: "rsi-royalty-zk-live".to_string(),
        recipient_ek_hex: None,
    }];
    let t0 = std::time::Instant::now();
    let prepared = prepare_zk_rollup_block(
        &chain_id,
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
        "[embroidery-rsi-zk] proved HVZK Release128 block #1 in {:?} ({} bytes)",
        t0.elapsed(),
        prepared.proof_bytes
    );

    let resp_val = submit_zk_rollup_block_raw(&http, rpc, &prepared.body)
        .await
        .expect("submit ZK-proved block");
    let header: penumbra_consensus_simplex::syndicate_rollup::RollupBlockHeader =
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

    let da_val = fetch_rollup_da_batch(&http, rpc, rollup_id, header.rollup_height)
        .await
        .expect("fetch on-chain DA batch");
    let da_words: Vec<u32> =
        serde_json::from_value(da_val["batch_words"].clone()).expect("decode batch_words");
    let recomputed_da = zk_da_blob_hash_hex(&da_words);
    assert_eq!(recomputed_da, header.da_blob_hash_hex, "on-chain DA batch mismatch");
    println!(
        "[embroidery-rsi-zk] DA VERIFIED #{} words={:?} hash={}.. zoda_root={:?}",
        header.rollup_height,
        da_words,
        &recomputed_da[..12],
        da_val["zoda_root_hex"],
    );

    // Block #2 (JAM-style permissionless ZK fallback synced from L1 `latest_state_words`, zero key).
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

    let fb_cap = fb_status["rollup"]["treasury_escrow_cap_micro"]
        .as_u64()
        .unwrap_or(500_000_000)
        .saturating_sub(fb_status["rollup"]["treasury_disbursed_micro"].as_u64().unwrap_or(0));
    let batch2 = vec![15_000_000u32, 8_700u32];
    let deltas2 = vec![SettlementDelta {
        recipient_pq_addr: author_addr_str,
        denom: "USDC".to_string(),
        amount_micro: 3_000_000,
        memo: "rsi-royalty-permissionless-fallback".to_string(),
        recipient_ek_hex: None,
    }];
    let t1 = std::time::Instant::now();
    let prepared2 = prepare_permissionless_zk_block(
        &chain_id,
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
    let hdr2: penumbra_consensus_simplex::syndicate_rollup::RollupBlockHeader =
        serde_json::from_value(resp2["header"].clone()).expect("decode header #2");
    assert!(hdr2.permissionless_fallback && hdr2.finalized && hdr2.zk_proof_verified);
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
