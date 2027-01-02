//! Minimal 2D Dynamic EIP-1559 Fee Market (`prove_slots` × `da_kib`) for Penumbra v2.
//!
//! Two genuinely independent physical bottlenecks govern the 1500 ms Simplex nullify window:
//! 1. **Proving / verifying budget (`prove_slots`)**: active-leader Ligerito AC proving + peer verify.
//! 2. **DA bandwidth / encoding (`da_kib`)**: ZODA RS encoding + shard distribution + archival bytes.
//!
//! Each axis maintains an independent integer exponential-like controller (EIP-1559 linear-step
//! approximation over `u128` — zero floating point, 100% consensus-deterministic):
//! - Utilization above `target` raises that axis's base price (up to `max_price`).
//! - Utilization below `target` lowers that axis's base price (down to `min_price`).
//! - Priority tips are quantized to three discrete [`PqFeeTier`] buckets (`Low`, `Medium`, `High`)
//!   so wallets do not leak unique fee fingerprints.
//!
//! Disabled by default (`FeeMarket2dConfig::default().enabled == false`) so existing devnet/unit
//! tests and legacy `PqShieldedPool::state_commitment()` digests remain unchanged.

use serde::{Deserialize, Serialize};

use crate::keys::{blake3_hash, AssetId, Hash32};
use crate::tx::{ExternalValueFlow, PqPoolError, PqTransaction};

/// Privacy-preserving discrete priority-tip tiers (matching Penumbra v1 `FeeTier`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PqFeeTier {
    /// 1.0× base fee.
    #[default]
    Low,
    /// 1.1× base fee.
    Medium,
    /// 1.25× base fee.
    High,
}

impl PqFeeTier {
    /// Discrete fee multiplier in percent (`100` = `1.0×`, `110` = `1.1×`, `125` = `1.25×`).
    pub const fn multiplier_bps(self) -> u64 {
        match self {
            PqFeeTier::Low => 100,
            PqFeeTier::Medium => 110,
            PqFeeTier::High => 125,
        }
    }
}

/// Governance-adjustable configuration for the 2D dynamic fee market.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeMarket2dConfig {
    /// Activation switch. When `false`, all fee checks pass and prices remain zero.
    pub enabled: bool,
    /// Target proving slots per block (50% of default 64-tx AC window).
    pub target_prove_slots: u64,
    /// Maximum proving slots per block.
    pub max_prove_slots: u64,
    /// Target DA payload bytes per block (50% of default 8 MiB cap).
    pub target_da_bytes: u64,
    /// Maximum DA payload bytes per block.
    pub max_da_bytes: u64,
    /// Floor price per proving slot in micro-UM (`uUM`).
    pub min_prove_slot_price_um: u64,
    /// Ceiling price per proving slot in micro-UM (`uUM`).
    pub max_prove_slot_price_um: u64,
    /// Floor price per KiB of DA payload in micro-UM (`uUM`).
    pub min_da_kib_price_um: u64,
    /// Ceiling price per KiB of DA payload in micro-UM (`uUM`).
    pub max_da_kib_price_um: u64,
    /// Maximum fractional change denominator per block (`8` = ±12.5% at 2× target).
    pub max_change_denom: u64,
}

impl Default for FeeMarket2dConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            target_prove_slots: 32,
            max_prove_slots: 64,
            target_da_bytes: 4 * 1024 * 1024,
            max_da_bytes: 8 * 1024 * 1024,
            min_prove_slot_price_um: 1_000,
            max_prove_slot_price_um: 100_000_000,
            min_da_kib_price_um: 100,
            max_da_kib_price_um: 10_000_000,
            max_change_denom: 8,
        }
    }
}

impl FeeMarket2dConfig {
    /// Enabled default profile tuned to the 64-tx / 8 MiB Penumbra v2 AC window.
    pub fn mainnet_default() -> Self {
        Self {
            enabled: true,
            ..Self::default()
        }
    }

    /// Enforce hard safety bounds before activating or updating a config.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(1..=1024).contains(&self.max_prove_slots) {
            return Err("max_prove_slots must be in 1..=1024");
        }
        if self.target_prove_slots == 0 || self.target_prove_slots > self.max_prove_slots {
            return Err("target_prove_slots must be in 1..=max_prove_slots");
        }
        if !(1024..=64 * 1024 * 1024).contains(&self.max_da_bytes) {
            return Err("max_da_bytes must be in 1024..=67108864");
        }
        if self.target_da_bytes < 1024 || self.target_da_bytes > self.max_da_bytes {
            return Err("target_da_bytes must be in 1024..=max_da_bytes");
        }
        if !(4..=64).contains(&self.max_change_denom) {
            return Err("max_change_denom must be in 4..=64");
        }
        if self.min_prove_slot_price_um > self.max_prove_slot_price_um {
            return Err("min_prove_slot_price_um exceeds max_prove_slot_price_um");
        }
        if self.min_da_kib_price_um > self.max_da_kib_price_um {
            return Err("min_da_kib_price_um exceeds max_da_kib_price_um");
        }
        if self.enabled && self.min_prove_slot_price_um < 1 {
            return Err("min_prove_slot_price_um must be >= 1 when enabled");
        }
        if self.enabled && self.min_da_kib_price_um < 1 {
            return Err("min_da_kib_price_um must be >= 1 when enabled");
        }
        Ok(())
    }
}

/// Consensus-tracked 2D dynamic fee market state (persisted in Cnidarium JMT under
/// `pq_pool/fee_market_snapshot`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeMarket2dState {
    pub config: FeeMarket2dConfig,
    pub prove_slot_price_um: u64,
    pub da_kib_price_um: u64,
    pub last_block_prove_slots: u64,
    pub last_block_da_bytes: u64,
    pub total_fees_burned_um: u128,
    pub last_updated_height: u64,
    pub config_version: u64,
}

impl Default for FeeMarket2dState {
    fn default() -> Self {
        Self {
            config: FeeMarket2dConfig::default(),
            prove_slot_price_um: 0,
            da_kib_price_um: 0,
            last_block_prove_slots: 0,
            last_block_da_bytes: 0,
            total_fees_burned_um: 0,
            last_updated_height: 0,
            config_version: 0,
        }
    }
}

/// Round serialized transaction byte length up to whole KiB (minimum 1 KiB).
#[inline]
pub fn da_kib(tx_bytes: usize) -> u64 {
    (tx_bytes as u64).div_ceil(1024).max(1)
}

/// Sum all explicit `ExternalValueFlow::Fee` amounts denominated in `um_asset_id`.
pub fn pq_tx_fee_um(tx: &PqTransaction, um_asset_id: AssetId) -> u64 {
    tx.body
        .external_flows
        .iter()
        .fold(0u64, |acc, flow| match flow {
            ExternalValueFlow::Fee { asset_id, amount } if *asset_id == um_asset_id => {
                acc.saturating_add(*amount)
            }
            _ => acc,
        })
}

/// Pure integer single-axis EIP-1559 price update.
///
/// Guarantees `min_price <= next <= max_price` whenever `min_price <= max_price`,
/// monotonicity upward when `used > target`, monotonicity downward when `used < target`,
/// and burst clamping at `4 * max_cap` (protecting against compact-proposal overflow spikes).
pub fn step_axis_price(
    price: u64,
    used: u64,
    target: u64,
    max_cap: u64,
    min_price: u64,
    max_price: u64,
    denom: u64,
) -> u64 {
    if target == 0 || denom == 0 || min_price > max_price {
        return price.clamp(min_price.min(max_price), max_price);
    }
    let cur = price.clamp(min_price, max_price);
    let used_clamped = used.min(max_cap.saturating_mul(4));
    if used_clamped == target {
        return cur;
    }
    let step_div = (target as u128).saturating_mul(denom as u128);
    if used_clamped > target {
        let excess = (used_clamped - target) as u128;
        let delta = ((cur as u128).saturating_mul(excess) / step_div).max(1);
        cur.saturating_add(delta.min(u64::MAX as u128) as u64)
            .clamp(min_price, max_price)
    } else {
        let deficit = (target - used_clamped) as u128;
        let raw_delta = (cur as u128).saturating_mul(deficit) / step_div;
        let delta = if raw_delta == 0 && cur > min_price {
            1
        } else {
            raw_delta
        };
        cur.saturating_sub(delta.min(u64::MAX as u128) as u64)
            .clamp(min_price, max_price)
    }
}

impl FeeMarket2dState {
    /// Construct an enabled state initialized at the configured floor prices.
    pub fn new_enabled(mut cfg: FeeMarket2dConfig) -> Result<Self, &'static str> {
        cfg.enabled = true;
        cfg.validate()?;
        Ok(Self {
            prove_slot_price_um: cfg.min_prove_slot_price_um,
            da_kib_price_um: cfg.min_da_kib_price_um,
            config: cfg,
            last_block_prove_slots: 0,
            last_block_da_bytes: 0,
            total_fees_burned_um: 0,
            last_updated_height: 0,
            config_version: 1,
        })
    }

    /// Base fee in micro-UM (`uUM`) for `(prove_slots, tx_bytes)` before tier multiplier.
    pub fn base_fee_um(&self, prove_slots: u64, tx_bytes: usize) -> u64 {
        if !self.config.enabled {
            return 0;
        }
        prove_slots
            .saturating_mul(self.prove_slot_price_um)
            .saturating_add(da_kib(tx_bytes).saturating_mul(self.da_kib_price_um))
    }

    /// Required fee in micro-UM (`uUM`) for a discrete [`PqFeeTier`].
    pub fn quote_fee_um(&self, prove_slots: u64, tx_bytes: usize, tier: PqFeeTier) -> u64 {
        let base = self.base_fee_um(prove_slots, tx_bytes) as u128;
        base.saturating_mul(tier.multiplier_bps() as u128)
            .div_ceil(100)
            .min(u64::MAX as u128) as u64
    }

    /// Classify a paid fee into its highest satisfied [`PqFeeTier`], or `None` if below base fee.
    pub fn classify_tier(
        &self,
        paid_fee_um: u64,
        prove_slots: u64,
        tx_bytes: usize,
    ) -> Option<PqFeeTier> {
        if !self.config.enabled {
            return Some(PqFeeTier::Low);
        }
        if paid_fee_um >= self.quote_fee_um(prove_slots, tx_bytes, PqFeeTier::High) {
            Some(PqFeeTier::High)
        } else if paid_fee_um >= self.quote_fee_um(prove_slots, tx_bytes, PqFeeTier::Medium) {
            Some(PqFeeTier::Medium)
        } else if paid_fee_um >= self.quote_fee_um(prove_slots, tx_bytes, PqFeeTier::Low) {
            Some(PqFeeTier::Low)
        } else {
            None
        }
    }

    /// Validate that a transaction pays at least the current 2D base fee (`1` proving slot + DA KiB).
    pub fn check_tx_fee(
        &self,
        tx: &PqTransaction,
        tx_bytes: usize,
        um_asset_id: AssetId,
    ) -> Result<PqFeeTier, PqPoolError> {
        if !self.config.enabled {
            return Ok(PqFeeTier::Low);
        }
        let paid = pq_tx_fee_um(tx, um_asset_id);
        match self.classify_tier(paid, 1, tx_bytes) {
            Some(tier) => Ok(tier),
            None => Err(PqPoolError::InsufficientFee {
                required: self.base_fee_um(1, tx_bytes),
                paid,
            }),
        }
    }

    /// Validate and apply a governance configuration update, monotonically bumping `config_version`.
    pub fn apply_config(&mut self, cfg: FeeMarket2dConfig) -> Result<(), &'static str> {
        cfg.validate()?;
        let was_enabled = self.config.enabled;
        self.config = cfg;
        self.config_version = self.config_version.saturating_add(1);
        if self.config.enabled {
            if !was_enabled {
                self.prove_slot_price_um = self.config.min_prove_slot_price_um;
                self.da_kib_price_um = self.config.min_da_kib_price_um;
            } else {
                self.prove_slot_price_um = self
                    .prove_slot_price_um
                    .clamp(self.config.min_prove_slot_price_um, self.config.max_prove_slot_price_um);
                self.da_kib_price_um = self
                    .da_kib_price_um
                    .clamp(self.config.min_da_kib_price_um, self.config.max_da_kib_price_um);
            }
        }
        Ok(())
    }

    /// Advance both independent base-fee axes after a finalized block and accumulate burned fees.
    pub fn step_block(
        &mut self,
        height: u64,
        used_prove_slots: u64,
        used_da_bytes: u64,
        fees_burned_um: u64,
    ) {
        if !self.config.enabled {
            return;
        }
        let c = &self.config;
        self.prove_slot_price_um = step_axis_price(
            self.prove_slot_price_um,
            used_prove_slots,
            c.target_prove_slots,
            c.max_prove_slots,
            c.min_prove_slot_price_um,
            c.max_prove_slot_price_um,
            c.max_change_denom,
        );
        self.da_kib_price_um = step_axis_price(
            self.da_kib_price_um,
            used_da_bytes,
            c.target_da_bytes,
            c.max_da_bytes,
            c.min_da_kib_price_um,
            c.max_da_kib_price_um,
            c.max_change_denom,
        );
        self.last_block_prove_slots = used_prove_slots;
        self.last_block_da_bytes = used_da_bytes;
        self.total_fees_burned_um = self
            .total_fees_burned_um
            .saturating_add(fees_burned_um as u128);
        self.last_updated_height = height;
    }

    /// Deterministic state commitment folded into `PqShieldedPool::state_commitment()`.
    ///
    /// Returns `None` while untouched/disabled (`!enabled && config_version == 0`) so legacy
    /// state roots remain byte-identical.
    pub fn commitment(&self) -> Option<Hash32> {
        if !self.config.enabled && self.config_version == 0 {
            return None;
        }
        let c = &self.config;
        let mut buf = Vec::with_capacity(144);
        buf.push(u8::from(c.enabled));
        buf.extend_from_slice(&c.target_prove_slots.to_le_bytes());
        buf.extend_from_slice(&c.max_prove_slots.to_le_bytes());
        buf.extend_from_slice(&c.target_da_bytes.to_le_bytes());
        buf.extend_from_slice(&c.max_da_bytes.to_le_bytes());
        buf.extend_from_slice(&c.min_prove_slot_price_um.to_le_bytes());
        buf.extend_from_slice(&c.max_prove_slot_price_um.to_le_bytes());
        buf.extend_from_slice(&c.min_da_kib_price_um.to_le_bytes());
        buf.extend_from_slice(&c.max_da_kib_price_um.to_le_bytes());
        buf.extend_from_slice(&c.max_change_denom.to_le_bytes());
        buf.extend_from_slice(&self.prove_slot_price_um.to_le_bytes());
        buf.extend_from_slice(&self.da_kib_price_um.to_le_bytes());
        buf.extend_from_slice(&self.last_block_prove_slots.to_le_bytes());
        buf.extend_from_slice(&self.last_block_da_bytes.to_le_bytes());
        buf.extend_from_slice(&self.total_fees_burned_um.to_le_bytes());
        buf.extend_from_slice(&self.last_updated_height.to_le_bytes());
        buf.extend_from_slice(&self.config_version.to_le_bytes());
        Some(blake3_hash(b"penumbra2-fee-market-2d-v1", &buf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::asset_id_from_denom;
    use crate::r1cs_proof::R1csProof;
    use crate::tx::{PqTransaction, PqTransactionBody, SecurityProfile};

    fn dummy_tx_with_fee(um: AssetId, fee_um: u64) -> PqTransaction {
        let external_flows = if fee_um > 0 {
            vec![ExternalValueFlow::Fee {
                asset_id: um,
                amount: fee_um,
            }]
        } else {
            vec![]
        };
        PqTransaction {
            body: PqTransactionBody {
                profile: SecurityProfile::Classical100,
                anchor_root: [0u8; 32],
                epoch: 0,
                nullifiers: vec![],
                output_commitments: vec![],
                swaps: vec![],
                external_flows,
                visible_balance: vec![],
                balance_slots: 0,
                spend_auth_comms: vec![],
            },
            spend_auths: vec![],
            proof: R1csProof {
                log_size: 0,
                queries: 0,
                rounds: vec![],
                a_r: 0,
                b_r: 0,
                c_r: 0,
                eval_mask: 0,
                grind_bits: 0,
                grind_nonces: vec![],
                log_inv_rate: 3,
                pcs: vec![],
            },
            spend_auth_proof: None,
        }
    }

    #[test]
    fn disabled_default_is_zero_fee_noop_with_none_commitment() {
        let mut st = FeeMarket2dState::default();
        assert!(!st.config.enabled);
        assert_eq!(st.commitment(), None);
        assert_eq!(st.base_fee_um(1, 4096), 0);
        assert_eq!(st.quote_fee_um(1, 4096, PqFeeTier::High), 0);
        let um = asset_id_from_denom("upenumbra");
        let tx = dummy_tx_with_fee(um, 0);
        assert_eq!(st.check_tx_fee(&tx, 4096, um).unwrap(), PqFeeTier::Low);
        st.step_block(1, 64, 8 * 1024 * 1024, 999);
        assert_eq!(st.prove_slot_price_um, 0);
        assert_eq!(st.da_kib_price_um, 0);
        assert_eq!(st.total_fees_burned_um, 0);
        assert_eq!(st.last_updated_height, 0);
        assert_eq!(st.commitment(), None);
    }

    #[test]
    fn axes_are_decoupled_under_single_resource_congestion() {
        let cfg = FeeMarket2dConfig::mainnet_default();
        let mut st_prove = FeeMarket2dState::new_enabled(cfg.clone()).unwrap();
        // Saturate proving slots (64 = 2x target), keep DA exactly at target (4 MiB).
        st_prove.step_block(1, cfg.max_prove_slots, cfg.target_da_bytes, 1_000);
        assert!(st_prove.prove_slot_price_um > cfg.min_prove_slot_price_um);
        assert_eq!(st_prove.da_kib_price_um, cfg.min_da_kib_price_um);
        assert_eq!(st_prove.total_fees_burned_um, 1_000);

        let mut st_da = FeeMarket2dState::new_enabled(cfg.clone()).unwrap();
        // Keep proving slots at target (32), saturate DA (8 MiB = 2x target).
        st_da.step_block(1, cfg.target_prove_slots, cfg.max_da_bytes, 2_000);
        assert_eq!(st_da.prove_slot_price_um, cfg.min_prove_slot_price_um);
        assert!(st_da.da_kib_price_um > cfg.min_da_kib_price_um);
        assert_eq!(st_da.total_fees_burned_um, 2_000);
    }

    #[test]
    fn price_clamps_to_ceiling_and_converges_back_to_floor() {
        let cfg = FeeMarket2dConfig::mainnet_default();
        let mut st = FeeMarket2dState::new_enabled(cfg.clone()).unwrap();
        for h in 1..=200 {
            st.step_block(h, cfg.max_prove_slots, cfg.max_da_bytes, 100);
            assert!(st.prove_slot_price_um >= cfg.min_prove_slot_price_um);
            assert!(st.prove_slot_price_um <= cfg.max_prove_slot_price_um);
            assert!(st.da_kib_price_um >= cfg.min_da_kib_price_um);
            assert!(st.da_kib_price_um <= cfg.max_da_kib_price_um);
        }
        assert_eq!(st.prove_slot_price_um, cfg.max_prove_slot_price_um);
        assert_eq!(st.da_kib_price_um, cfg.max_da_kib_price_um);

        for h in 201..=500 {
            st.step_block(h, 0, 0, 0);
        }
        assert_eq!(st.prove_slot_price_um, cfg.min_prove_slot_price_um);
        assert_eq!(st.da_kib_price_um, cfg.min_da_kib_price_um);
    }

    #[test]
    fn burst_usage_is_clamped_at_four_times_max_cap() {
        let p_at_4x = step_axis_price(10_000, 256, 32, 64, 1_000, 100_000_000, 8);
        let p_at_huge = step_axis_price(10_000, 10_000, 32, 64, 1_000, 100_000_000, 8);
        assert_eq!(p_at_4x, p_at_huge);
        assert!(p_at_4x > 10_000);
    }

    #[test]
    fn tier_quotes_ordered_and_check_tx_fee_enforces_base() {
        let st = FeeMarket2dState::new_enabled(FeeMarket2dConfig::mainnet_default()).unwrap();
        let base = st.base_fee_um(1, 4096); // 1000 + 4*100 = 1400
        let low = st.quote_fee_um(1, 4096, PqFeeTier::Low);
        let med = st.quote_fee_um(1, 4096, PqFeeTier::Medium);
        let high = st.quote_fee_um(1, 4096, PqFeeTier::High);
        assert_eq!(base, 1_400);
        assert_eq!(low, 1_400);
        assert_eq!(med, 1_540);
        assert_eq!(high, 1_750);
        assert!(base <= low && low <= med && med <= high);

        assert_eq!(st.classify_tier(1_399, 1, 4096), None);
        assert_eq!(st.classify_tier(1_400, 1, 4096), Some(PqFeeTier::Low));
        assert_eq!(st.classify_tier(1_540, 1, 4096), Some(PqFeeTier::Medium));
        assert_eq!(st.classify_tier(1_750, 1, 4096), Some(PqFeeTier::High));

        let um = asset_id_from_denom("upenumbra");
        let underpaid = dummy_tx_with_fee(um, 1_399);
        assert!(matches!(
            st.check_tx_fee(&underpaid, 4096, um),
            Err(PqPoolError::InsufficientFee {
                required: 1_400,
                paid: 1_399
            })
        ));
        let ok_tx = dummy_tx_with_fee(um, 1_540);
        assert_eq!(st.check_tx_fee(&ok_tx, 4096, um).unwrap(), PqFeeTier::Medium);
    }

    #[test]
    fn config_validate_and_apply_guards_bounds() {
        let mut bad = FeeMarket2dConfig::mainnet_default();
        bad.max_change_denom = 3;
        assert!(bad.validate().is_err());

        let mut bad = FeeMarket2dConfig::mainnet_default();
        bad.target_prove_slots = bad.max_prove_slots + 1;
        assert!(bad.validate().is_err());

        let mut bad = FeeMarket2dConfig::mainnet_default();
        bad.min_prove_slot_price_um = 0;
        assert!(bad.validate().is_err());

        let mut bad = FeeMarket2dConfig::mainnet_default();
        bad.min_da_kib_price_um = bad.max_da_kib_price_um + 1;
        assert!(bad.validate().is_err());

        let mut st = FeeMarket2dState::default();
        st.apply_config(FeeMarket2dConfig::mainnet_default()).unwrap();
        assert_eq!(st.config_version, 1);
        assert_eq!(st.prove_slot_price_um, 1_000);
        assert_eq!(st.da_kib_price_um, 100);
    }

    #[test]
    fn commitment_is_deterministic_and_changes_on_step() {
        let mut st = FeeMarket2dState::new_enabled(FeeMarket2dConfig::mainnet_default()).unwrap();
        let c0 = st.commitment().expect("enabled commitment");
        let c0_again = st.commitment().expect("enabled commitment");
        assert_eq!(c0, c0_again);
        st.step_block(1, 64, 4 * 1024 * 1024, 500);
        let c1 = st.commitment().expect("stepped commitment");
        assert_ne!(c0, c1);
    }
}
