//! Epoch Lifecycle Coordinator for `eddy-v2` (Z5).
//!
//! Orchestrates:
//! - Per-epoch ZODA-VSS DKG deal aggregation & Byzantine dealer disqualification (`zoda_dkg`).
//! - Monotonic dealerless epoch resharing (`epoch -> epoch + 1`).
//! - Post-finality decrypted batch swap totals handoff into `BatchSwapTotals`.
//! - Strict stale-epoch rejection (epoch `E` reveals are rejected once epoch `E + 1` activates).

use std::collections::{BTreeMap, BTreeSet};

use penumbra_pq_pool::Hash32;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::zoda_dkg::{aggregate_committee, CommitteeKeyShares, DkgConfig, DkgDeal, DkgError};

pub const MAX_COORDINATOR_RETAINED_HEIGHTS: usize = 64;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CoordinatorError {
    #[error("epoch regression: current={current}, got={got}")]
    EpochRegression { current: u64, got: u64 },
    #[error("stale epoch rejected: active={active}, got={got}")]
    StaleEpoch { active: u64, got: u64 },
    #[error("no active committee installed")]
    NoActiveCommittee,
    #[error("DKG error: {0}")]
    Dkg(#[from] DkgError),
}

/// Decrypted uniform batch swap totals handed from `eddy-v2` post-finality reveal to DEX clearing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchSwapTotals {
    pub height: u64,
    pub epoch: u64,
    /// `pair_digest -> (total_delta_1, total_delta_2)`.
    pub pair_totals: BTreeMap<Hash32, (u64, u64)>,
}

/// State machine coordinating `eddy-v2` DKG, resharing, and batch swap totals across epochs.
#[derive(Clone, Debug, Default)]
pub struct EddyEpochCoordinator {
    pub active_epoch: u64,
    pub disqualified_dealers: BTreeSet<u32>,
    pub active_committee: Option<CommitteeKeyShares>,
    pub completed_batches: BTreeMap<u64, BatchSwapTotals>,
}

impl EddyEpochCoordinator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Run DKG aggregation for `cfg.epoch`, disqualifying any Byzantine dealers cleanly and
    /// advancing `active_epoch` monotonically.
    pub fn install_epoch_dkg(
        &mut self,
        deals: &[DkgDeal],
        cfg: DkgConfig,
    ) -> Result<&CommitteeKeyShares, CoordinatorError> {
        if self.active_committee.is_some() && cfg.epoch <= self.active_epoch {
            return Err(CoordinatorError::EpochRegression {
                current: self.active_epoch,
                got: cfg.epoch,
            });
        }
        let committee = aggregate_committee(deals, cfg)?;
        for &bad in &committee.disqualified_dealers {
            self.disqualified_dealers.insert(bad);
        }
        self.active_epoch = cfg.epoch;
        self.active_committee = Some(committee);
        Ok(self.active_committee.as_ref().expect("just set"))
    }

    /// Record a completed post-finality batch swap total, strictly rejecting stale epochs and
    /// bounding retained height history.
    pub fn record_batch_totals(&mut self, totals: BatchSwapTotals) -> Result<(), CoordinatorError> {
        if self.active_committee.is_none() {
            return Err(CoordinatorError::NoActiveCommittee);
        }
        if totals.epoch != self.active_epoch {
            return Err(CoordinatorError::StaleEpoch {
                active: self.active_epoch,
                got: totals.epoch,
            });
        }
        self.completed_batches.insert(totals.height, totals);
        while self.completed_batches.len() > MAX_COORDINATOR_RETAINED_HEIGHTS {
            if let Some(&oldest) = self.completed_batches.keys().next() {
                self.completed_batches.remove(&oldest);
            } else {
                break;
            }
        }
        Ok(())
    }

    /// Advance strictly to `next_epoch` with a validated reshared committee matching `next_epoch`.
    pub fn advance_reshared_epoch(
        &mut self,
        next_epoch: u64,
        reshared: CommitteeKeyShares,
    ) -> Result<(), CoordinatorError> {
        if next_epoch <= self.active_epoch {
            return Err(CoordinatorError::EpochRegression {
                current: self.active_epoch,
                got: next_epoch,
            });
        }
        reshared.config.validate()?;
        if reshared.config.epoch != next_epoch {
            return Err(CoordinatorError::StaleEpoch {
                active: next_epoch,
                got: reshared.config.epoch,
            });
        }
        self.active_epoch = next_epoch;
        self.active_committee = Some(reshared);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zoda_dkg::deal_secret_with_seed;

    #[test]
    fn coordinator_disqualifies_bad_dealer_and_rejects_stale_epoch() {
        let cfg = DkgConfig {
            epoch: 0,
            k: 3,
            n: 4,
            secret_dim: 2,
        };
        let d1 = deal_secret_with_seed(1, &[10, 20], cfg, [0x01; 32]).unwrap();
        let mut d2 = deal_secret_with_seed(2, &[99, 99], cfg, [0x02; 32]).unwrap();
        d2.shards[0].secret_evals[0].0[0] ^= 1; // corrupt dealer #2
        let mut coord = EddyEpochCoordinator::new();
        let comm = coord.install_epoch_dkg(&[d1, d2], cfg).unwrap();
        assert_eq!(comm.accepted_dealers, vec![1]);
        assert!(coord.disqualified_dealers.contains(&2));

        let mut pair_totals = BTreeMap::new();
        pair_totals.insert([0xAB; 32], (500, 300));
        coord
            .record_batch_totals(BatchSwapTotals {
                height: 10,
                epoch: 0,
                pair_totals: pair_totals.clone(),
            })
            .unwrap();

        let next_cfg = DkgConfig { epoch: 1, ..cfg };
        let next_d = deal_secret_with_seed(1, &[10, 20], next_cfg, [0x03; 32]).unwrap();
        let next_comm = aggregate_committee(&[next_d], next_cfg).unwrap();
        coord.advance_reshared_epoch(1, next_comm).unwrap();

        assert!(matches!(
            coord.record_batch_totals(BatchSwapTotals {
                height: 11,
                epoch: 0,
                pair_totals,
            }),
            Err(CoordinatorError::StaleEpoch { active: 1, got: 0 })
        ));
    }

    #[test]
    fn advance_reshared_epoch_validates_config_and_epoch_match() {
        let cfg = DkgConfig {
            epoch: 0,
            k: 3,
            n: 4,
            secret_dim: 2,
        };
        let d = deal_secret_with_seed(1, &[10, 20], cfg, [0x01; 32]).unwrap();
        let mut coord = EddyEpochCoordinator::new();
        coord.install_epoch_dkg(&[d], cfg).unwrap();

        // Mismatched reshared.config.epoch != next_epoch rejected cleanly.
        let wrong_ep_cfg = DkgConfig { epoch: 5, ..cfg };
        let wrong_d = deal_secret_with_seed(1, &[10, 20], wrong_ep_cfg, [0x02; 32]).unwrap();
        let wrong_comm = aggregate_committee(&[wrong_d], wrong_ep_cfg).unwrap();
        assert_eq!(
            coord.advance_reshared_epoch(1, wrong_comm),
            Err(CoordinatorError::StaleEpoch { active: 1, got: 5 })
        );
        assert_eq!(coord.active_epoch, 0);

        // Invalid reshared.config rejected cleanly.
        let mut invalid_comm = coord.active_committee.clone().unwrap();
        invalid_comm.config = DkgConfig { epoch: 1, k: 0, ..cfg };
        assert!(matches!(
            coord.advance_reshared_epoch(1, invalid_comm),
            Err(CoordinatorError::Dkg(_))
        ));
        assert_eq!(coord.active_epoch, 0);
    }
}
