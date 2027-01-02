//! Example 2: **Compute Market** (`compute-market-zk`) Syndicate ZK Rollup.
//!
//! Runs strict SLA drift slashing inside `ligerito-vm` RV32I (`compute_market_zk_program`)
//! and pairs it with MPP (`HTTP 402`) PayWord streaming sessions:
//! - Block #1: SLA passed (`measured_drift <= max_drift`) -> exact payout to GPU host.
//! - Block #2: SLA violated (`measured_drift > max_drift`) -> payout MUST be `0`.
//!
//! Run live against testnet:
//!   cargo run --offline --release -p penumbra-rollup-sdk --example compute_market -- \
//!     --rpc https://pq.penumbra2.rotko.net

use std::time::Duration;

use penumbra_consensus_simplex::syndicate_rollup::{CollatorEntry, CollatorWotsKeypair, SettlementDelta};
use penumbra_consensus_simplex::syndicate_rollup_zk::{
    zk_denom_hash_words, zk_recipient_hash_words, zk_state_root_hex,
};
use penumbra_pq_pool::{blake3_hash, PqSpendKey};
use penumbra_rollup_sdk::mpp::{format_www_authenticate, MppPaywordClient, MppServer};
use penumbra_rollup_sdk::zk::{
    compute_market_zk_program, prepare_zk_rollup_block, submit_zk_rollup_block_raw,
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

    let host_addr = PqSpendKey::from_seed([0x42u8; 32]).address(0).to_penumbra2_string();

    // MPP `method="penumbra", intent="session"` PayWord micro-billing demo.
    let mut mpp = MppServer::new("compute.rotko.net", blake3_hash(b"mpp-secret", b"compute"), rpc);
    let now_unix = 1_767_000_000u64;
    let ch_id = blake3_hash(b"payword-ch", b"sess-1");
    let mut client = MppPaywordClient::new(ch_id, blake3_hash(b"payword-seed", b"sess-1"), 100);
    let sch = mpp
        .issue_session_challenge(10_000, "USDC", &host_addr, 100, 600, now_unix)
        .expect("issue session challenge");
    println!(
        "[compute-market-zk] MPP 402 Session: {}",
        format_www_authenticate(&sch)
    );
    mpp.register_verified_channel_bound(
        &hex::encode(ch_id),
        &client.root_hex(),
        100,
        now_unix + 600,
        Some("USDC"),
        Some(10_000),
        Some(&host_addr),
        1_000,
    )
    .expect("register verified channel");
    let auth_hdr = client
        .next_voucher_header(sch, 10)
        .expect("next voucher header");
    let (receipt, delta) = mpp
        .verify_session_header(&auth_hdr, 10, now_unix + 1)
        .expect("verify session step");
    println!(
        "[compute-market-zk] MPP PayWord step verified (delta={delta}, amount={})",
        receipt.amount
    );

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("http client");
    let rollup_id = "compute-market-zk-v1";
    let usdc = zk_denom_hash_words("USDC");
    let prog = compute_market_zk_program(usdc).expect("compute market program");
    let prog_hex = hex::encode(prog.program_digest());
    let host_h = zk_recipient_hash_words(&host_addr);
    let genesis_state = vec![
        0, 0, 0, 15_000, // max_drift_ppm = 15,000
        host_h[0], host_h[1], host_h[2], host_h[3],
        host_h[4], host_h[5], host_h[6], host_h[7],
        45, // max_unit_price_micro
    ];
    let genesis_root = zk_state_root_hex(&genesis_state);

    let seed = blake3_hash(b"cmp-zk-col-seed", b"0");
    let kp = CollatorWotsKeypair::derive(&seed, 910, 0);
    let col = CollatorEntry {
        collator_id: "cmp-zk-col-0".to_string(),
        entity_id: 910,
        wots_epoch: 0,
        wots_root_hex: kp.root_hex(),
        pq_payout_addr: host_addr.clone(),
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
        "slug": "compute-market-zk",
        "share_token_id": "CMP",
        "program_id_hex": prog_hex,
        "genesis_state_root_hex": genesis_root,
        "genesis_state_words": genesis_state,
        "min_collator_bond_micro": 5_000_000,
        "treasury_escrow_cap_micro": 250_000_000,
        "require_funded_vault": false,
        "initial_collators": [col],
    });
    let _ = http
        .post(format!("{rpc}/syndicates/rollups/register"))
        .json(&reg_body)
        .send()
        .await;

    let status: serde_json::Value = http
        .get(format!("{rpc}/syndicates/rollups/{rollup_id}"))
        .send()
        .await
        .expect("status HTTP")
        .json()
        .await
        .expect("status JSON");
    if status["rollup"]["rollup_height"].as_u64().unwrap_or(0) > 0 {
        println!(
            "[compute-market-zk] rollup '{rollup_id}' already active at height {}",
            status["rollup"]["rollup_height"]
        );
        return;
    }
    let l1_h = status["l1_height"].as_u64().unwrap_or(0);

    // Block #1: SLA pass (drift 12,000 <= 15,000) -> pays 4.5 USDC.
    let blk1 = prepare_zk_rollup_block(
        &chain_id,
        rollup_id,
        1,
        l1_h,
        250_000_000,
        prog.clone(),
        256,
        &genesis_state,
        &[100_000, 4_500_000, 12_000],
        &[],
        vec![SettlementDelta {
            recipient_pq_addr: host_addr,
            denom: "USDC".to_string(),
            amount_micro: 4_500_000,
            memo: "compute-sla-ok".to_string(),
            recipient_ek_hex: None,
        }],
        None,
        None,
        "cmp-zk-col-0",
        &kp,
        0,
    )
    .expect("prepare blk #1");
    let r1 = submit_zk_rollup_block_raw(&http, rpc, &blk1.body)
        .await
        .expect("submit blk #1");
    println!(
        "[compute-market-zk] SLA PASS #1 @ L1 #{} bytes={}",
        r1["l1_block_height"], blk1.proof_bytes
    );

    // Block #2: SLA violated (drift 20,000 > 15,000) -> payout MUST be 0.
    let blk2 = prepare_zk_rollup_block(
        &chain_id,
        rollup_id,
        2,
        r1["l1_block_height"].as_u64().unwrap_or(l1_h) + 1,
        250_000_000 - 4_500_000,
        prog,
        256,
        &blk1.new_state_words,
        &[100_000, 4_500_000, 20_000],
        &[],
        vec![],
        None,
        None,
        "cmp-zk-col-0",
        &kp,
        1,
    )
    .expect("prepare blk #2");
    let r2 = submit_zk_rollup_block_raw(&http, rpc, &blk2.body)
        .await
        .expect("submit blk #2");
    println!(
        "[compute-market-zk] SLA SLASHED #2 @ L1 #{} payout=0 bytes={}",
        r2["l1_block_height"], blk2.proof_bytes
    );
}

