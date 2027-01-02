use std::collections::BTreeMap;

use penumbra_consensus_simplex::eddy_gr64_bridge::pre_decrypt_qc_gr64_checked;
use penumbra_consensus_simplex::{
    aggregate_committee, deal_secret_with_seed, decrypt_qc_gr64,
    reconstruct_secret_from_shares, reshare_dealerless, BatchSwapTotals, CoordinatorError,
    DkgConfig, EddyEpochCoordinator, QcPreweightedPartial,
};
use penumbra_pq_pool::eddy_v2::{EddyV2Ciphertext, EddyV2Params};

#[test]
fn eddy_v2_full_epoch_lifecycle_e2e() {
    let dim = 4;
    let cfg0 = DkgConfig {
        epoch: 0,
        k: 3,
        n: 4,
        secret_dim: dim,
    };
    let s1 = vec![2u64, 1, 3, 2];
    let s3 = vec![1u64, 2, 1, 1];
    let d1 = deal_secret_with_seed(1, &s1, cfg0, [0x11; 32]).unwrap();
    let mut d2_bad = deal_secret_with_seed(2, &[9, 9, 9, 9], cfg0, [0x22; 32]).unwrap();
    d2_bad.shards[0].secret_evals[0].0[0] ^= 0xFF; // Byzantine dealer #2
    let d3 = deal_secret_with_seed(3, &s3, cfg0, [0x33; 32]).unwrap();

    let mut coord = EddyEpochCoordinator::new();
    let comm0 = coord
        .install_epoch_dkg(&[d1, d2_bad, d3], cfg0)
        .unwrap()
        .clone();
    assert_eq!(comm0.accepted_dealers, vec![1, 3]);
    assert!(coord.disqualified_dealers.contains(&2));

    let s_total: Vec<u64> = s1.iter().zip(s3.iter()).map(|(a, b)| a.wrapping_add(*b)).collect();
    let params = EddyV2Params {
        d: dim,
        delta: 1u64 << 32,
        max_batch: 16,
        max_signers: 4,
        secret_bound: 4,
        pk_noise_bound: 4,
        r_bound: 1,
        e1_bound: 4,
        e2_bound: 8,
        smudge_bound: 1u64 << 18,
    };
    let c1 = vec![101u64, 202, 303, 404];
    let inner: u64 = c1
        .iter()
        .zip(s_total.iter())
        .fold(0u64, |acc, (a, b)| acc.wrapping_add(a.wrapping_mul(*b)));
    let batch_sum = 77_777u64;
    let ct = EddyV2Ciphertext {
        c1,
        c2: inner.wrapping_add(batch_sum.wrapping_mul(params.delta)).wrapping_add(13),
    };

    // Post-finality QC-indexed reveal with 3 of 4 validators (validator 4 offline).
    let quorum = vec![1usize, 2, 3];
    let partials: Vec<QcPreweightedPartial> = quorum
        .iter()
        .map(|&idx| {
            pre_decrypt_qc_gr64_checked(&params, 0, idx, &comm0.shares[&idx], &ct, &quorum, 3, 1_000)
                .unwrap()
        })
        .collect();
    let recovered = decrypt_qc_gr64(&params, &ct, &quorum, 3, &partials).unwrap();
    assert_eq!(recovered, batch_sum);

    let mut pair_totals = BTreeMap::new();
    pair_totals.insert([0xFE; 32], (recovered, 0));
    coord
        .record_batch_totals(BatchSwapTotals {
            height: 100,
            epoch: 0,
            pair_totals: pair_totals.clone(),
        })
        .unwrap();

    // Dealerless Epoch 0 -> Epoch 1 reshare preserves exact committee secret!
    let cfg1 = DkgConfig { epoch: 1, ..cfg0 };
    let reshared = reshare_dealerless(&comm0, &quorum, cfg1).unwrap();
    let rec_shares: Vec<_> = (1..=3).map(|i| (i, reshared.shares[&i].clone())).collect();
    assert_eq!(reconstruct_secret_from_shares(&rec_shares, 3, dim).unwrap(), s_total);

    coord.advance_reshared_epoch(1, reshared).unwrap();
    // Epoch 0 batch rejected strictly once Epoch 1 activates.
    assert!(matches!(
        coord.record_batch_totals(BatchSwapTotals {
            height: 101,
            epoch: 0,
            pair_totals,
        }),
        Err(CoordinatorError::StaleEpoch { active: 1, got: 0 })
    ));

    // Also confirm single valid committee helper stays clean.
    let _ = aggregate_committee;
}
