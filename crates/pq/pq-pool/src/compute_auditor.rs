use crate::pool::PqGovernanceConfig;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuantTier {
    Bf16,
    Fp8,
    Q4,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditVerdict {
    Honest {
        drift_ppm: u32,
        cap_ppm: u32,
    },
    SlashableDrift {
        drift_ppm: u32,
        cap_ppm: u32,
        slashed_um: u64,
        auditor_bounty_um: u64,
        pool_recovery_um: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpeedTier {
    Slow,
    Standard,
    Fast,
    Ultra,
}

/// Protocol drift caps per quantization tier from governance configuration.
pub fn quant_tier_cap_ppm(tier: QuantTier, cfg: &PqGovernanceConfig) -> u32 {
    match tier {
        QuantTier::Bf16 => cfg.compute_bf16_max_drift_ppm,
        QuantTier::Fp8 => cfg.compute_fp8_max_drift_ppm,
        QuantTier::Q4 => cfg.compute_q4_max_drift_ppm,
    }
}

pub fn compute_drift_ppm(
    observed_logits_q16: &[i32],
    reference_logits_q16: &[i32],
) -> Result<u32, &'static str> {
    if observed_logits_q16.is_empty() || reference_logits_q16.is_empty() {
        return Err("logits must not be empty");
    }
    if observed_logits_q16.len() != reference_logits_q16.len() {
        return Err("logits length mismatch");
    }

    let mut sum_abs_diff: u128 = 0;
    let mut max_abs_diff: u32 = 0;
    let mut max_ref_abs: u32 = 0;
    for (observed, reference) in observed_logits_q16.iter().zip(reference_logits_q16.iter()) {
        let diff = observed.abs_diff(*reference);
        sum_abs_diff += u128::from(diff);
        max_abs_diff = max_abs_diff.max(diff);
        max_ref_abs = max_ref_abs.max(reference.abs_diff(0));
    }

    let denom = u128::from(max_ref_abs.max(1));
    let mean_ppm = sum_abs_diff * 1_000_000 / (observed_logits_q16.len() as u128 * denom);
    let max_ppm = u128::from(max_abs_diff) * 1_000_000 / denom;
    Ok(u32::try_from(mean_ppm.max(max_ppm)).unwrap_or(u32::MAX))
}

pub fn evaluate_audit(
    tier: QuantTier,
    drift_ppm: u32,
    bond_um: u64,
    slash_bps: u32,
    cfg: &PqGovernanceConfig,
) -> AuditVerdict {
    let cap_ppm = quant_tier_cap_ppm(tier, cfg);
    if drift_ppm <= cap_ppm {
        return AuditVerdict::Honest { drift_ppm, cap_ppm };
    }

    let capped_slash_bps = slash_bps.min(10_000);
    let slashed_um = ((bond_um as u128 * u128::from(capped_slash_bps)) / 10_000) as u64;
    let bounty_bps = (cfg.compute_auditor_bounty_bps as u128).min(5_000);
    let auditor_bounty_um = ((slashed_um as u128 * bounty_bps) / 10_000) as u64;
    let pool_recovery_um = slashed_um - auditor_bounty_um;

    AuditVerdict::SlashableDrift {
        drift_ppm,
        cap_ppm,
        slashed_um,
        auditor_bounty_um,
        pool_recovery_um,
    }
}

pub fn classify_speed_tier(tokens: u64, elapsed_ms: u64) -> SpeedTier {
    if elapsed_ms == 0 {
        return SpeedTier::Slow;
    }
    // Integer milli-tokens-per-second matching `compute::speed_tier_from_milli_tps`.
    let milli_tps = ((tokens as u128 * 1_000_000) / elapsed_ms as u128).min(u64::MAX as u128) as u64;
    if milli_tps < crate::compute::SPEED_TIER_ECONOMY_MTPS {
        SpeedTier::Slow
    } else if milli_tps < crate::compute::SPEED_TIER_FAST_MTPS {
        SpeedTier::Standard
    } else if milli_tps < crate::compute::SPEED_TIER_TURBO_MTPS {
        SpeedTier::Fast
    } else {
        SpeedTier::Ultra
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drift_identical_is_zero_and_rejects_bad_input() {
        assert_eq!(compute_drift_ppm(&[1000, -5], &[1000, -5]), Ok(0));
        assert!(compute_drift_ppm(&[], &[]).is_err());
        assert!(compute_drift_ppm(&[1], &[1, 2]).is_err());
    }

    #[test]
    fn drift_ppm_scales_with_error() {
        // 100 / 1000 * 1_000_000 = 100_000 ppm.
        assert_eq!(compute_drift_ppm(&[1100], &[1000]), Ok(100_000));
    }

    #[test]
    fn audit_honest_and_slashable_caps_slash_bps() {
        let mut cfg = PqGovernanceConfig::default();
        assert_eq!(quant_tier_cap_ppm(QuantTier::Bf16, &cfg), cfg.compute_bf16_max_drift_ppm);
        assert_eq!(quant_tier_cap_ppm(QuantTier::Fp8, &cfg), cfg.compute_fp8_max_drift_ppm);
        assert_eq!(quant_tier_cap_ppm(QuantTier::Q4, &cfg), cfg.compute_q4_max_drift_ppm);

        assert!(matches!(
            evaluate_audit(
                QuantTier::Bf16,
                cfg.compute_bf16_max_drift_ppm,
                1_000_000,
                5_000,
                &cfg
            ),
            AuditVerdict::Honest { .. }
        ));
        cfg.compute_bf16_max_drift_ppm = 3_000;
        cfg.compute_auditor_bounty_bps = 4_000;
        if let AuditVerdict::SlashableDrift {
            cap_ppm,
            slashed_um,
            auditor_bounty_um,
            pool_recovery_um,
            ..
        } = evaluate_audit(QuantTier::Bf16, 3_001, 1_000_000, 20_000, &cfg)
        {
            assert_eq!(cap_ppm, 3_000);
            // slash_bps is capped at 10_000, so the whole bond is slashed.
            assert_eq!(slashed_um, 1_000_000);
            assert_eq!(auditor_bounty_um, 400_000);
            assert_eq!(pool_recovery_um, 600_000);
        } else {
            panic!("expected SlashableDrift");
        }
    }

    #[test]
    fn speed_tiers_by_tokens_per_second() {
        assert_eq!(classify_speed_tier(100, 10_000), SpeedTier::Slow); // 10 tps
        assert_eq!(classify_speed_tier(500, 10_000), SpeedTier::Standard); // 50 tps
        assert_eq!(classify_speed_tier(1_000, 10_000), SpeedTier::Fast); // 100 tps
        assert_eq!(classify_speed_tier(200, 1_000), SpeedTier::Ultra); // 200 tps
        assert_eq!(classify_speed_tier(1_000, 0), SpeedTier::Slow);
    }

    #[test]
    fn sparse_top1_logit_attack_not_diluted_by_vocab_size() {
        let n = 128_000;
        let reference = vec![1_000i32; n];
        let mut observed = reference.clone();
        observed[0] = 2_000; // 100% perturbation on single top-1 logit
        let drift = compute_drift_ppm(&observed, &reference).unwrap();
        assert_eq!(drift, 1_000_000);
        let cfg = PqGovernanceConfig::default();
        assert!(matches!(
            evaluate_audit(QuantTier::Q4, drift, 1_000_000, 10_000, &cfg),
            AuditVerdict::SlashableDrift { .. }
        ));
    }

    #[test]
    fn evaluate_audit_caps_bounty_bps_at_5000() {
        let mut cfg = PqGovernanceConfig::default();
        cfg.compute_auditor_bounty_bps = 9_500;
        if let AuditVerdict::SlashableDrift {
            slashed_um,
            auditor_bounty_um,
            pool_recovery_um,
            ..
        } = evaluate_audit(QuantTier::Bf16, cfg.compute_bf16_max_drift_ppm + 1, 1_000_000, 10_000, &cfg)
        {
            assert_eq!(slashed_um, 1_000_000);
            assert_eq!(auditor_bounty_um, 500_000);
            assert_eq!(pool_recovery_um, 500_000);
        } else {
            panic!("expected SlashableDrift");
        }
    }
}
