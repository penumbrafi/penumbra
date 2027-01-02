//! Deterministic adversarial property & fuzz suite for `penumbra-consensus-simplex` (Z9).

use penumbra_consensus_simplex::{
    aggregate_committee, deal_secret_with_seed, evaluate_settlement_policy,
    reconstruct_secret_from_shares, replicated::select_pq_mempool_batch, reshare_dealerless,
    DkgConfig, SettlementDecision, SettlementPolicy, STAGE2_PROGRAM_UPGRADE_DELAY_BLOCKS,
};
use penumbra_pq_pool::{FeeMarket2dConfig, FeeMarket2dState};

struct SplitMix64(u64);
impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

#[test]
fn fuzz_zoda_dkg_byzantine_dealers_and_multi_epoch_reshare() {
    let cfg0 = DkgConfig {
        epoch: 0,
        k: 5,
        n: 7,
        secret_dim: 4,
    };
    let mut rng = SplitMix64(0xD160_0001);
    for round in 0..5u64 {
        let s1: Vec<u64> = (0..4).map(|_| rng.next_u64()).collect();
        let s2: Vec<u64> = (0..4).map(|_| rng.next_u64()).collect();
        let s_expected: Vec<u64> = s1.iter().zip(s2.iter()).map(|(a, b)| a.wrapping_add(*b)).collect();

        let d1 = deal_secret_with_seed(1, &s1, cfg0, [round as u8 + 1; 32]).unwrap();
        let d2 = deal_secret_with_seed(2, &s2, cfg0, [round as u8 + 20; 32]).unwrap();
        let mut bad3 = deal_secret_with_seed(3, &[1, 2, 3, 4], cfg0, [round as u8 + 40; 32]).unwrap();
        bad3.shards[0].secret_evals[0].0[0] ^= 1;
        let mut bad4 = deal_secret_with_seed(4, &[5, 6, 7, 8], cfg0, [round as u8 + 60; 32]).unwrap();
        bad4.commitment.meta_root[0] ^= 0x80;

        let comm0 = aggregate_committee(&[d1, bad3, d2, bad4], cfg0).unwrap();
        assert_eq!(comm0.accepted_dealers, vec![1, 2]);
        assert_eq!(comm0.disqualified_dealers, vec![3, 4]);

        let q: Vec<usize> = (1..=5).collect();
        let cfg1 = DkgConfig { epoch: 1, ..cfg0 };
        let comm1 = reshare_dealerless(&comm0, &q, cfg1).unwrap();
        let shares: Vec<_> = (3..=7).map(|i| (i, comm1.shares[&i].clone())).collect();
        assert_eq!(reconstruct_secret_from_shares(&shares, 5, 4).unwrap(), s_expected);
    }
}

#[test]
fn fuzz_mempool_batch_and_settlement_policy_10000_steps() {
    let mut rng = SplitMix64(0x5E77_1E00);
    let fm = FeeMarket2dState::new_enabled(FeeMarket2dConfig::mainnet_default()).unwrap();
    for _ in 0..1_000 {
        let count = (rng.next_u64() % 20) as usize;
        let mut mempool = Vec::with_capacity(count);
        for i in 0..count {
            let mut key = [0u8; 32];
            key[0] = i as u8;
            let mut blob = if rng.next_u64() % 3 == 0 {
                penumbra_consensus_simplex::syndicate_rollup::ROLLUP_CONSENSUS_TX_MAGIC.to_vec()
            } else {
                vec![0xAA; 16]
            };
            blob.push(i as u8);
            mempool.push((key, blob));
        }
        let (sel, used) = select_pq_mempool_batch(&mempool, 8, 1024, 2048, 64, Some(&fm));
        assert!(sel.len() <= 8);
        assert!(used <= 2048);
        for tx in &sel {
            assert!(tx.starts_with(&penumbra_consensus_simplex::syndicate_rollup::ROLLUP_CONSENSUS_TX_MAGIC));
        }
    }

    let policy = SettlementPolicy::OnActivity {
        min_interval_blocks: 3,
        max_idle_blocks: 30,
    };
    assert!(STAGE2_PROGRAM_UPGRADE_DELAY_BLOCKS >= 1_296_000);
    let mut last_settled = 0u64;
    for h in 1..=10_000u64 {
        let pending = if rng.next_u64() % 4 == 0 { 0 } else { (rng.next_u64() % 8) + 1 };
        let fee = rng.next_u64() % 20_000;
        let d = evaluate_settlement_policy(policy, h, last_settled, pending, fee, 1_024, 0, 2_000);
        if pending == 0 {
            assert_eq!(d, SettlementDecision::SkipNoActivity);
        } else if h.saturating_sub(last_settled) >= 30 {
            assert_eq!(d, SettlementDecision::SettleHeartbeat);
            last_settled = h;
        } else if matches!(d, SettlementDecision::SettleActivity | SettlementDecision::SettleHeartbeat) {
            last_settled = h;
        }
    }
}
