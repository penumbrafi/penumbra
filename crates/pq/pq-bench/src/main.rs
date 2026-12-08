use std::time::Instant;

use penumbra_consensus_simplex::{
    encode_block_da, reconstruct_and_verify, run_simplex_block_round, CustodyEpochInfo, PqPoolApp,
    SimplexValidatorNode, ValidatorIdentity, ZodaConfig,
};
use penumbra_pq_pool::{
    asset_id_from_denom, ExternalValueFlow, PqNote, PqShieldedPool, PqSpendKey, PqSwapBody,
    PqTransactionPlan, PqTxProver, SpendPlan,
};

fn main() {
    println!("==========================================================================");
    println!(" penumbra-2 Post-Quantum Stack Benchmark");
    println!(" (Ligerito v0.9.0 HVZK + 272 B BLAKE3 WOTS+C + ZODA DA + Simplex BFT)");
    println!(" WOTS+C SIMD backend: {}", ligerito_wots::active_backend_name());
    println!("==========================================================================");

    let um = asset_id_from_denom("upenumbra");
    let pzec = asset_id_from_denom("pZEC");
    let alice = PqSpendKey::from_seed([0x11u8; 32]);
    let bob = PqSpendKey::from_seed([0x22u8; 32]);

    let prover = PqTxProver::new();
    let mut pool = PqShieldedPool::new();
    pool.set_turnstile_cap(um, 100_000_000);

    // Seed 20 notes for Alice
    let mut notes = Vec::new();
    for i in 0..20u8 {
        let n = PqNote::new(um, 1000, alice.address(i as u32), [i + 1; 32]);
        let pos = pool.state_tree.insert(n.commitment());
        notes.push((n, pos));
    }
    pool.valid_anchors.insert(pool.state_tree.root());

    // 1. Benchmark 2-in, 2-out + DEX Swap + Fee unified penumbra-2 HVZK tx (5 runs)
    let mut prove_times = Vec::new();
    let mut wots_times = Vec::new();
    let mut verify_times = Vec::new();
    let mut tx_bytes_vec = Vec::new();
    let mut proof_bytes = 0usize;
    let mut wots_bytes = 0usize;

    for run in 0..5usize {
        let (n0, p0) = notes[run * 2].clone();
        let (n1, p1) = notes[run * 2 + 1].clone();
        let plan = PqTransactionPlan {
            epoch: 0,
            spends: vec![
                SpendPlan { note: n0, position: p0 },
                SpendPlan { note: n1, position: p1 },
            ],
            outputs: vec![
                PqNote::new(um, 1200, bob.address(run as u32), [0xB0 + run as u8; 32]),
                PqNote::new(um, 290, alice.address(100 + run as u32), [0xC0 + run as u8; 32]),
            ],
            swaps: vec![PqSwapBody {
                asset_1: um,
                asset_2: pzec,
                delta_1_i: 500,
                delta_2_i: 0,
                swap_commitment: [0x50 + run as u8; 32],
            }],
            external_flows: vec![ExternalValueFlow::Fee { asset_id: um, amount: 10 }],
        };
        let (tx, pm) = prover.prove_tx(&plan, &pool.state_tree, &alice).unwrap();
        let vm = penumbra_pq_pool::verify_tx_independent(&tx, &pool.valid_anchors, |_| false).unwrap();
        prove_times.push(pm.prove_ms);
        wots_times.push(pm.wots_ms);
        verify_times.push(vm.verify_ms);
        proof_bytes = pm.proof_bytes;
        wots_bytes = pm.wots_bytes;
        tx_bytes_vec.push(postcard::to_allocvec(&tx).unwrap());
    }
    let avg = |xs: &[f64]| xs.iter().sum::<f64>() / xs.len() as f64;
    let min = |xs: &[f64]| xs.iter().copied().fold(f64::INFINITY, f64::min);

    println!("\n[1] Unified penumbra-2 Tx (2 Spends + 2 Outputs + DEX Swap + Balance, 2^16 HVZK)");
    println!("    Ligerito HVZK prove : {:.2} ms min / {:.2} ms avg", min(&prove_times), avg(&prove_times));
    println!("    Per-note WOTS+C (x2): {:.3} ms avg ({} B total)", avg(&wots_times), wots_bytes);
    println!("    Independent verify  : {:.2} ms min / {:.2} ms avg", min(&verify_times), avg(&verify_times));
    println!("    Ephemeral proof size: {:.1} KB (on ZODA DA -> pruned to 0 B on L1)", proof_bytes as f64 / 1024.0);

    // 2. Benchmark 7-validator Simplex BFT + ZODA (k=3, n=7) over a 5-tx block
    let mut nodes: Vec<SimplexValidatorNode> = (0..7usize)
        .map(|i| SimplexValidatorNode::new(i, [0x30u8 + i as u8; 32], 0, 2))
        .collect();
    let ids: Vec<ValidatorIdentity> = nodes.iter().map(|n| n.public_identity()).collect();
    let custody = CustodyEpochInfo::for_validators(0, ids.iter().map(|v| v.validator_id).collect());
    let mut app = PqPoolApp::new(pool, 1);

    let t_blk = Instant::now();
    let (cert, da) = run_simplex_block_round(
        &mut app,
        &mut nodes,
        &ids,
        1,
        0,
        [0u8; 32],
        &tx_bytes_vec,
        ZodaConfig::validators_7(),
    )
    .unwrap();
    let blk_ms = t_blk.elapsed().as_secs_f64() * 1000.0;

    // ZODA encode + 3-of-7 reconstruct timing
    let da_payload = postcard::to_allocvec(&tx_bytes_vec).unwrap();
    let t_enc = Instant::now();
    let enc = encode_block_da(&da_payload, ZodaConfig::validators_7()).unwrap();
    let enc_ms = t_enc.elapsed().as_secs_f64() * 1000.0;

    let subset = vec![da.shards[1].clone(), da.shards[3].clone(), da.shards[5].clone()];
    let t_rec = Instant::now();
    let rec = reconstruct_and_verify(&enc.zoda_root, &subset).unwrap();
    let rec_ms = t_rec.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(rec.len(), da_payload.len());

    println!("\n[2] 7-Validator Commonware-Style PQ Simplex BFT + ZODA DA (5-tx block)");
    println!("    Active set / FROST  : {} validators, {}-of-{} FROST custody threshold", custody.validator_count, custody.frost_threshold, custody.validator_count);
    println!("    ZODA DA (k=3, n=7)  : {:.1} KB payload -> {:.1} KB/shard | encode {:.2} ms | 3-of-7 reconstruct {:.2} ms",
        da_payload.len() as f64 / 1024.0,
        (da.shards[0].words.len() * 4) as f64 / 1024.0,
        enc_ms,
        rec_ms
    );
    println!("    Full block round    : {:.2} ms (execute 5 HVZK txs + ZODA + 7x Notarize + 7x Finalize + Tachyon prune)", blk_ms);
    println!("    PQ Notarize quorum  : {} B (7 x 368 B), batch verify {:.3} ms", cert.notarize_wire_bytes(), cert.notarize_verify_ms);
    println!("    PQ Finalize quorum  : {} B (7 x 144 B), verify {:.3} ms", cert.finalize_wire_bytes(), cert.finalize_verify_ms);
    println!("    Tachyon pruned NFs  : {} nullifiers pruned -> active set = {}", app.last_pruned_epoch_nfs, app.pool.nullifiers.active_len());
}
