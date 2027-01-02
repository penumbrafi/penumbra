//! Deterministic adversarial property & fuzz suite for `penumbra-pq-pool` v2 primitives (Z9).

use penumbra_pq_pool::compute_auditor::{
    classify_speed_tier, compute_drift_ppm, evaluate_audit, AuditVerdict, QuantTier,
};
use penumbra_pq_pool::eddy_v2::{
    aggregate, encrypt, keygen_simulated_for_tests, EddyV2Ciphertext, EddyV2Params,
    MAX_EDDY_CT_BYTES,
};
use penumbra_pq_pool::pool::PqGovernanceConfig;
use penumbra_pq_pool::{step_axis_price, FeeMarket2dConfig, FeeMarket2dState, PqFeeTier};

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
fn fuzz_fee_market_2d_10000_blocks() {
    let mut rng = SplitMix64(0xC0FF_EE2D_0001);
    let cfg = FeeMarket2dConfig::mainnet_default();
    let mut st = FeeMarket2dState::new_enabled(cfg.clone()).unwrap();
    let mut expected_burned = 0u128;

    for h in 1..=10_000u64 {
        let used_prove = rng.next_u64() % (cfg.max_prove_slots * 5);
        let used_da = rng.next_u64() % (cfg.max_da_bytes * 5);
        let burn = rng.next_u64() % 1_000_000;
        let prev_p = st.prove_slot_price_um;
        let prev_d = st.da_kib_price_um;

        st.step_block(h, used_prove, used_da, burn);
        expected_burned = expected_burned.saturating_add(burn as u128);

        assert!(st.prove_slot_price_um >= cfg.min_prove_slot_price_um);
        assert!(st.prove_slot_price_um <= cfg.max_prove_slot_price_um);
        assert!(st.da_kib_price_um >= cfg.min_da_kib_price_um);
        assert!(st.da_kib_price_um <= cfg.max_da_kib_price_um);
        assert_eq!(st.total_fees_burned_um, expected_burned);

        let up = used_prove.min(cfg.max_prove_slots * 4);
        if up > cfg.target_prove_slots {
            assert!(st.prove_slot_price_um >= prev_p);
        } else if up < cfg.target_prove_slots {
            assert!(st.prove_slot_price_um <= prev_p);
        }

        // Axis decoupling check: varying DA never alters prove step.
        assert_eq!(
            step_axis_price(prev_p, used_prove, cfg.target_prove_slots, cfg.max_prove_slots, cfg.min_prove_slot_price_um, cfg.max_prove_slot_price_um, cfg.max_change_denom),
            st.prove_slot_price_um
        );
        let _ = prev_d;

        let lo = st.quote_fee_um(1, 4096, PqFeeTier::Low);
        let mid = st.quote_fee_um(1, 4096, PqFeeTier::Medium);
        let hi = st.quote_fee_um(1, 4096, PqFeeTier::High);
        assert!(lo <= mid && mid <= hi);
    }
}

#[test]
fn fuzz_eddy_v2_ciphertext_size_and_decode_bounds() {
    let params = EddyV2Params {
        d: 16,
        delta: 1u64 << 32,
        max_batch: 16,
        max_signers: 100,
        secret_bound: 1,
        pk_noise_bound: 4,
        r_bound: 1,
        e1_bound: 4,
        e2_bound: 8,
        smudge_bound: 1u64 << 18,
    };
    let mut rng = rand::rngs::StdRng::seed_from_u64(42);
    use rand::SeedableRng;
    let mut expected_len = None;
    for n in [7usize, 32, 100] {
        let (pk, _) = keygen_simulated_for_tests(&params, 5, n, 0, &mut rng).unwrap();
        let ct1 = encrypt(&pk, 10, &mut rng).unwrap();
        let ct2 = encrypt(&pk, 20, &mut rng).unwrap();
        let agg = aggregate(&params, &[ct1.clone(), ct2]).unwrap();
        let raw = ct1.to_bytes().unwrap();
        if let Some(el) = expected_len {
            assert_eq!(raw.len(), el, "ciphertext length must be O(1) in n");
        } else {
            expected_len = Some(raw.len());
        }
        assert!(EddyV2Ciphertext::from_bytes(&agg.to_bytes().unwrap()).is_ok());
    }
    let oversized = vec![0u8; MAX_EDDY_CT_BYTES + 1];
    assert!(EddyV2Ciphertext::from_bytes(&oversized).is_err());
}

#[test]
fn fuzz_compute_auditor_and_gov_config_invariants() {
    let mut rng = SplitMix64(0xAD17_0002);
    let cfg = PqGovernanceConfig::default();
    assert!(cfg.validate().is_ok());
    for _ in 0..1_000 {
        let drift = (rng.next_u64() % 400_000) as u32;
        let bond = rng.next_u64() % 1_000_000_000_000;
        let bps = (rng.next_u64() % 20_000) as u32;
        for tier in [QuantTier::Bf16, QuantTier::Fp8, QuantTier::Q4] {
            match evaluate_audit(tier, drift, bond, bps, &cfg) {
                AuditVerdict::Honest { drift_ppm, cap_ppm } => assert!(drift_ppm <= cap_ppm),
                AuditVerdict::SlashableDrift {
                    drift_ppm,
                    cap_ppm,
                    slashed_um,
                    auditor_bounty_um,
                    pool_recovery_um,
                } => {
                    assert!(drift_ppm > cap_ppm);
                    assert_eq!(auditor_bounty_um + pool_recovery_um, slashed_um);
                }
            }
        }
        let _ = classify_speed_tier(rng.next_u64() % 5000, rng.next_u64() % 10_000);
    }
    assert_eq!(compute_drift_ppm(&[i32::MIN], &[i32::MAX]).unwrap() > 0, true);
    assert!(compute_drift_ppm(&[], &[]).is_err());
}
