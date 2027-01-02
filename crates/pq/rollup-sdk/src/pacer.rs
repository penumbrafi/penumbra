use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeMarketSnapshot {
    pub enabled: bool,
    pub prove_slot_price_um: u64,
    pub da_kib_price_um: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SdkSettlementPolicy {
    EveryBlock,
    EveryNBlocks { interval: u64 },
    OnActivity {
        min_interval_blocks: u64,
        max_idle_blocks: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SdkSettlementDecision {
    SkipNoActivity,
    SkipIntervalWait,
    SkipFeeDeferred,
    SettleActivity,
    SettleHeartbeat,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacerAdvice {
    pub decision: SdkSettlementDecision,
    pub estimated_fee_um: u64,
    pub fee_tank_runway_blocks: Option<u64>,
    pub low_fee_tank_warning: bool,
}

pub fn estimate_submit_block_fee_um(snapshot: &FeeMarketSnapshot, da_bytes: usize) -> u64 {
    if !snapshot.enabled {
        return 0;
    }
    snapshot
        .prove_slot_price_um
        .saturating_add(
            (da_bytes as u64)
                .div_ceil(1024)
                .max(1)
                .saturating_mul(snapshot.da_kib_price_um),
        )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupSettlementPacer {
    pub policy: SdkSettlementPolicy,
    pub max_fee_per_l2_tx_um: u64,
    pub min_runway_blocks: u64,
}

impl RollupSettlementPacer {
    pub fn evaluate(
        &self,
        l1_height: u64,
        last_settled_l1_height: u64,
        pending_l2_txs: u64,
        da_bytes: usize,
        snapshot: &FeeMarketSnapshot,
        fee_tank_um: u64,
    ) -> PacerAdvice {
        let elapsed = l1_height.saturating_sub(last_settled_l1_height);
        let estimated_fee_um = estimate_submit_block_fee_um(snapshot, da_bytes);
        let fee_tank_runway_blocks = if estimated_fee_um == 0 {
            None
        } else {
            Some(fee_tank_um / estimated_fee_um)
        };
        let low_fee_tank_warning = matches!(
            fee_tank_runway_blocks,
            Some(r) if r < self.min_runway_blocks
        );

        let decision = match &self.policy {
            SdkSettlementPolicy::EveryBlock => {
                if pending_l2_txs > 0 {
                    SdkSettlementDecision::SettleActivity
                } else {
                    SdkSettlementDecision::SettleHeartbeat
                }
            }
            SdkSettlementPolicy::EveryNBlocks { interval } => {
                if *interval == 0 || elapsed >= *interval {
                    if pending_l2_txs > 0 {
                        SdkSettlementDecision::SettleActivity
                    } else {
                        SdkSettlementDecision::SettleHeartbeat
                    }
                } else {
                    SdkSettlementDecision::SkipIntervalWait
                }
            }
            SdkSettlementPolicy::OnActivity {
                min_interval_blocks,
                max_idle_blocks,
            } => {
                if pending_l2_txs == 0 {
                    SdkSettlementDecision::SkipNoActivity
                } else if elapsed >= *max_idle_blocks {
                    SdkSettlementDecision::SettleHeartbeat
                } else if elapsed < *min_interval_blocks {
                    SdkSettlementDecision::SkipIntervalWait
                } else if self.max_fee_per_l2_tx_um > 0
                    && snapshot.enabled
                    && (estimated_fee_um as u128)
                        > (self.max_fee_per_l2_tx_um as u128)
                            .saturating_mul(pending_l2_txs as u128)
                {
                    SdkSettlementDecision::SkipFeeDeferred
                } else {
                    SdkSettlementDecision::SettleActivity
                }
            }
        };

        PacerAdvice {
            decision,
            estimated_fee_um,
            fee_tank_runway_blocks,
            low_fee_tank_warning,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot() -> FeeMarketSnapshot {
        FeeMarketSnapshot {
            enabled: true,
            prove_slot_price_um: 100,
            da_kib_price_um: 10,
        }
    }

    fn pacer(policy: SdkSettlementPolicy) -> RollupSettlementPacer {
        RollupSettlementPacer {
            policy,
            max_fee_per_l2_tx_um: 0,
            min_runway_blocks: 0,
        }
    }

    #[test]
    fn fee_estimate_disabled_and_rounding() {
        let disabled = FeeMarketSnapshot {
            enabled: false,
            prove_slot_price_um: 100,
            da_kib_price_um: 10,
        };
        assert_eq!(estimate_submit_block_fee_um(&disabled, 2048), 0);
        assert_eq!(estimate_submit_block_fee_um(&snapshot(), 0), 110);
        assert_eq!(estimate_submit_block_fee_um(&snapshot(), 1), 110);
        assert_eq!(estimate_submit_block_fee_um(&snapshot(), 1024), 110);
        assert_eq!(estimate_submit_block_fee_um(&snapshot(), 1025), 120);
    }

    #[test]
    fn every_block_and_every_n_blocks() {
        let p = pacer(SdkSettlementPolicy::EveryBlock);
        assert_eq!(
            p.evaluate(10, 9, 1, 1024, &snapshot(), 0).decision,
            SdkSettlementDecision::SettleActivity
        );
        assert_eq!(
            p.evaluate(10, 9, 0, 1024, &snapshot(), 0).decision,
            SdkSettlementDecision::SettleHeartbeat
        );

        let p = pacer(SdkSettlementPolicy::EveryNBlocks { interval: 5 });
        assert_eq!(
            p.evaluate(13, 10, 1, 1024, &snapshot(), 0).decision,
            SdkSettlementDecision::SkipIntervalWait
        );
        assert_eq!(
            p.evaluate(15, 10, 1, 1024, &snapshot(), 0).decision,
            SdkSettlementDecision::SettleActivity
        );
        assert_eq!(
            p.evaluate(15, 10, 0, 1024, &snapshot(), 0).decision,
            SdkSettlementDecision::SettleHeartbeat
        );
        let p = pacer(SdkSettlementPolicy::EveryNBlocks { interval: 0 });
        assert_eq!(
            p.evaluate(11, 10, 0, 1024, &snapshot(), 0).decision,
            SdkSettlementDecision::SettleHeartbeat
        );
    }

    #[test]
    fn on_activity_rules() {
        let mut p = pacer(SdkSettlementPolicy::OnActivity {
            min_interval_blocks: 3,
            max_idle_blocks: 10,
        });
        assert_eq!(
            p.evaluate(20, 10, 0, 1024, &snapshot(), 0).decision,
            SdkSettlementDecision::SkipNoActivity
        );
        assert_eq!(
            p.evaluate(12, 10, 1, 1024, &snapshot(), 0).decision,
            SdkSettlementDecision::SkipIntervalWait
        );
        assert_eq!(
            p.evaluate(20, 10, 1, 1024, &snapshot(), 0).decision,
            SdkSettlementDecision::SettleHeartbeat
        );
        assert_eq!(
            p.evaluate(14, 10, 1, 1024, &snapshot(), 0).decision,
            SdkSettlementDecision::SettleActivity
        );

        p.max_fee_per_l2_tx_um = 50;
        assert_eq!(
            p.evaluate(14, 10, 1, 1024, &snapshot(), 0).decision,
            SdkSettlementDecision::SkipFeeDeferred
        );
        assert_eq!(
            p.evaluate(14, 10, 3, 1024, &snapshot(), 0).decision,
            SdkSettlementDecision::SettleActivity
        );
        // Heartbeat takes precedence over fee deferral at max_idle.
        assert_eq!(
            p.evaluate(20, 10, 1, 1024, &snapshot(), 0).decision,
            SdkSettlementDecision::SettleHeartbeat
        );
    }

    #[test]
    fn runway_and_low_fee_tank_warning() {
        let mut p = pacer(SdkSettlementPolicy::EveryBlock);
        p.min_runway_blocks = 5;
        let advice = p.evaluate(10, 9, 1, 1024, &snapshot(), 1000);
        assert_eq!(advice.estimated_fee_um, 110);
        assert_eq!(advice.fee_tank_runway_blocks, Some(9));
        assert!(!advice.low_fee_tank_warning);

        let advice = p.evaluate(10, 9, 1, 1024, &snapshot(), 440);
        assert_eq!(advice.fee_tank_runway_blocks, Some(4));
        assert!(advice.low_fee_tank_warning);

        let disabled = FeeMarketSnapshot {
            enabled: false,
            prove_slot_price_um: 100,
            da_kib_price_um: 10,
        };
        let advice = p.evaluate(10, 9, 1, 1024, &disabled, 440);
        assert_eq!(advice.fee_tank_runway_blocks, None);
        assert!(!advice.low_fee_tank_warning);
    }
}
