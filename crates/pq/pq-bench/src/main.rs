use std::time::Instant;

use penumbra_consensus_simplex::{
    encode_block_da, reconstruct_and_verify, run_simplex_block_round, tx_list_root,
    BlockProofBackend, BlockProofEnvelope, BlockProofKind, BlockProofStatement, BlockProofWitness,
    CustodyEpochInfo,
    LigeritoPqBatchV1Backend, PqPoolApp, SimplexValidatorNode, ValidatorIdentity, ZodaConfig,
    PQ_TX_LIST_ROOT_DOMAIN, V1_TX_LIST_ROOT_DOMAIN,
};
use penumbra_pq_pool::{
    asset_id_from_denom, ExternalValueFlow, PqNote, PqShieldedPool, PqSpendKey, PqSwapBody,
    PqTransactionPlan, PqTxProver, SpendPlan,
};

fn read_vm_hwm_mb() -> f64 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return 0.0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kb: f64 = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0.0);
            return kb / 1024.0;
        }
    }
    0.0
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn run_block_proof_bench() {
    const MAX_N: usize = 64;
    const WARMUP: usize = 1;
    const ITERS: usize = 5;
    const SIZES: [usize; 4] = [1, 4, 16, 64];

    println!("==========================================================================");
    println!(" penumbra-2 Post-Finality LigeritoPqBatchV1 Block Proof Benchmark");
    println!(" Policy: ligerito::AdmissionPolicy::Release128 (log_inv_rate=3, grind=0)");
    println!(
        " Queries: {}",
        LigeritoPqBatchV1Backend::release128_queries().expect("release128 queries")
    );
    println!(" ZODA config: ZodaConfig::validators_7() (k=3, n=7)");
    println!(" Iterations: {WARMUP} warmup + {ITERS} timed per tx_count");
    println!(" Budget assumption: est_total_ms = zoda_encode_ms + prove_ms_p95 + 250.0 + verify_ms");
    println!(" Go threshold: <= 0.75 * nullify_timeout_ms (900.0 ms @ 1200ms, 1125.0 ms @ 1500ms)");
    println!("==========================================================================");

    // Build 64 real PqTransactions using PqTxProver.
    let um = asset_id_from_denom("upenumbra");
    let alice = PqSpendKey::from_seed([0x42u8; 32]);
    let bob = PqSpendKey::from_seed([0x43u8; 32]);
    let prover = PqTxProver::new();
    let mut pool = PqShieldedPool::new();
    pool.set_turnstile_cap(um, 100_000_000);

    let mut notes = Vec::with_capacity(MAX_N);
    for i in 0..MAX_N {
        let mut rho = [0u8; 32];
        rho[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        let n = PqNote::new(um, 1000, alice.address(i as u32), rho);
        let pos = pool.state_tree.insert(n.commitment());
        notes.push((n, pos));
    }
    pool.valid_anchors.insert(pool.state_tree.root());

    print!("Generating {MAX_N} real PqTransactions via PqTxProver... ");
    let t_gen = Instant::now();
    let mut all_txs: Vec<Vec<u8>> = Vec::with_capacity(MAX_N);
    for (i, (note, pos)) in notes.into_iter().enumerate() {
        let mut out_rho = [0x80u8; 32];
        out_rho[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        let plan = PqTransactionPlan {
            epoch: 0,
            spends: vec![SpendPlan {
                note,
                position: pos,
            }],
            outputs: vec![PqNote::new(um, 990, bob.address(i as u32), out_rho)],
            swaps: vec![],
            external_flows: vec![ExternalValueFlow::Fee {
                asset_id: um,
                amount: 10,
            }],
        };
        let (tx, _) = prover.prove_tx(&plan, &pool.state_tree, &alice).unwrap();
        all_txs.push(postcard::to_allocvec(&tx).unwrap());
    }
    println!("done in {:.2} s", t_gen.elapsed().as_secs_f64());

    let backend = LigeritoPqBatchV1Backend;
    let zoda_cfg = ZodaConfig::validators_7();

    println!();
    println!(
        "| tx_count | constraints | wit_vars | payload_bytes | zoda_encode_ms | prove_ms_p50 | prove_ms_p95 | verify_ms | proof_bytes | peak_rss_mb | est_total_ms | % of 1200ms | % of 1500ms | verdict@1200 | verdict@1500 |"
    );
    println!(
        "|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|:---:|"
    );

    for &n in &SIZES {
        let pq_txs = all_txs[..n].to_vec();
        let (constraints, wit_vars) = LigeritoPqBatchV1Backend::circuit_shape(n);
        let da_payload = postcard::to_allocvec(&pq_txs).unwrap();
        let payload_bytes = da_payload.len();

        let t_zoda = Instant::now();
        let enc = encode_block_da(&da_payload, zoda_cfg).unwrap();
        let zoda_encode_ms = t_zoda.elapsed().as_secs_f64() * 1000.0;

        let stmt = BlockProofStatement {
            chain_id_hash: [0x01; 32],
            height: 100 + n as u64,
            view: 200 + n as u64,
            parent_hash: [0x11; 32],
            header_digest: [0x22; 32],
            zoda_root: enc.zoda_root,
            slot_time_ms: 1_700_000_000_000,
            prev_app_hash: [0x33; 32],
            post_app_hash: [0x44; 32],
            v1_tx_count: 0,
            pq_tx_count: n as u32,
            v1_txs_root: tx_list_root(V1_TX_LIST_ROOT_DOMAIN, 1, &[]),
            pq_txs_root: tx_list_root(PQ_TX_LIST_ROOT_DOMAIN, 2, &pq_txs),
            proof_kind: BlockProofKind::LigeritoPqBatchV1,
        };
        let witness = BlockProofWitness {
            v1_txs: Vec::new(),
            pq_txs,
        };

        // Warmup
        for _ in 0..WARMUP {
            let proof_bytes = backend.prove(&stmt, &witness).expect("warmup prove failed");
            let env = BlockProofEnvelope {
                statement: stmt.clone(),
                proof_bytes,
            };
            backend.verify(&env).expect("warmup verify failed");
        }

        // Timed runs
        let mut prove_ms_samples = Vec::with_capacity(ITERS);
        let mut verify_ms_samples = Vec::with_capacity(ITERS);
        let mut proof_bytes_len = 0usize;

        for _ in 0..ITERS {
            let tp = Instant::now();
            let proof_bytes = backend.prove(&stmt, &witness).expect("timed prove failed");
            let prove_ms = tp.elapsed().as_secs_f64() * 1000.0;
            let env = BlockProofEnvelope {
                statement: stmt.clone(),
                proof_bytes,
            };

            let tv = Instant::now();
            backend.verify(&env).expect("timed verify failed");
            let verify_ms = tv.elapsed().as_secs_f64() * 1000.0;

            prove_ms_samples.push(prove_ms);
            verify_ms_samples.push(verify_ms);
            proof_bytes_len = env.proof_bytes.len();
        }
        let proof_bytes = proof_bytes_len;

        prove_ms_samples.sort_by(|a, b| a.total_cmp(b));
        verify_ms_samples.sort_by(|a, b| a.total_cmp(b));

        let prove_ms_p50 = percentile_sorted(&prove_ms_samples, 0.50);
        let prove_ms_p95 = percentile_sorted(&prove_ms_samples, 0.95);
        let verify_ms = percentile_sorted(&verify_ms_samples, 0.50);
        let peak_rss_mb = read_vm_hwm_mb();
        let est_total_ms = zoda_encode_ms + prove_ms_p95 + 250.0 + verify_ms;
        let pct_1200 = est_total_ms / 1200.0 * 100.0;
        let pct_1500 = est_total_ms / 1500.0 * 100.0;
        let verdict_1200 = if est_total_ms <= 900.0 { "GO" } else { "NO-GO" };
        let verdict_1500 = if est_total_ms <= 1125.0 { "GO" } else { "NO-GO" };

        println!(
            "| {n} | {constraints} | {wit_vars} | {payload_bytes} | {zoda_encode_ms:.2} | {prove_ms_p50:.2} | {prove_ms_p95:.2} | {verify_ms:.2} | {proof_bytes} | {peak_rss_mb:.1} | {est_total_ms:.2} | {pct_1200:.1}% | {pct_1500:.1}% | {verdict_1200} | {verdict_1500} |"
        );
    }
}

fn main() {
    if std::env::args().any(|a| a == "--block-proof") {
        run_block_proof_bench();
        return;
    }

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
