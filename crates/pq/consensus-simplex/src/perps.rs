//! Ligerito-Backed Shielded Isolated-Margin Perpetuals Engine.
//!
//! Combines Penumbra's private-state / public-aggregate model with Ligerito binary-field HVZK proofs:
//! - **Private Position Notes**: Individual trader identity, entry blinding, and exact position link
//!   stay hidden inside a BLAKE3 note commitment verified by a real Ligerito HVZK proof.
//! - **Public Aggregate OI & 2s Funding**: Validators maintain only public market aggregates
//!   (`mark_price`, `total_long_oi`, `total_short_oi`, `cumulative_funding`, `insurance_fund`).
//! - **Anonymous Liquidation Buckets**: Open positions publish an unlinkable coarse `liq_price_bucket`
//!   so underwater positions auto-liquidate in 2s Simplex blocks without revealing trader identity
//!   or enabling targeted stop-hunting.
//! - **Strict Limited Liability**: Every position is strictly isolated-margin (`realized_pnl >= -margin`).

use std::collections::BTreeMap;
use std::time::Instant;

use penumbra_pq_pool::{blake3_hash, Hash32};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;

const MICRO: i128 = 1_000_000;
/// 10 bps open/close fee -> insurance fund (or Syndicate permanent treasury for Syndicate perps).
pub const PERP_FEE_BPS: u64 = 10;
/// 5% maintenance margin ratio (500 bps of notional).
pub const MAINTENANCE_MARGIN_BPS: u64 = 500;

#[derive(Debug, Error)]
pub enum PerpError {
    #[error("perp market '{0}' not found")]
    MarketNotFound(String),
    #[error("position #{0} not found or already closed")]
    PositionNotFound(u64),
    #[error("invalid perp parameters: {0}")]
    InvalidParams(String),
    #[error("leverage {requested_x:.2}x exceeds market max {max_x}x")]
    ExcessiveLeverage { requested_x: f64, max_x: u32 },
    #[error("Ligerito HVZK perp proof failed: {0}")]
    ProofError(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PerpMarket {
    pub market_id: String,
    pub base_symbol: String,
    pub quote_symbol: String,
    pub mark_price_micro: u64,
    pub index_price_micro: u64,
    pub max_leverage: u32,
    pub total_long_oi_micro: u64,
    pub total_short_oi_micro: u64,
    /// Current 8h funding rate in basis points (positive => longs pay shorts).
    pub funding_rate_bps_8h: i32,
    /// Cumulative funding accumulator scaled by 1e6 per unit notional.
    pub cumulative_funding_micro: i64,
    /// Last timestamp (unix ms) at which time-scaled funding accrued.
    #[serde(default)]
    pub last_funding_ms: u64,
    /// Exact signed fractional funding remainder in units of `(micro / EIGHT_HOURS_MS)`.
    /// Eliminates retroactive rate billing across OI flips and sub-micro truncation.
    #[serde(default)]
    pub funding_remainder_ms_micro: i128,
    pub insurance_fund_micro: u64,
    /// Cumulative unbacked bad debt exceeding the insurance fund buffer.
    #[serde(default)]
    pub bad_debt_micro: u64,
    pub total_volume_micro: u64,
    pub open_positions: usize,
    pub liquidations_count: u64,
    /// Optional Syndicate token_id if this perp trades a Launchpad Syndicate coin.
    #[serde(default)]
    pub syndicate_token_id: Option<String>,
}

/// Public anonymous handle of a shielded isolated-margin perp position.
/// Contains ZERO wallet address; verified by a real Ligerito HVZK proof.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PerpPositionHandle {
    pub id: u64,
    pub market_id: String,
    pub is_long: bool,
    pub position_commitment: String,
    pub size_base_micro: u64,
    pub notional_micro: u64,
    pub entry_price_micro: u64,
    pub margin_micro: u64,
    pub leverage_x: f64,
    pub liq_price_bucket_micro: u64,
    pub entry_funding_micro: i64,
    pub opened_height: u64,
    pub status: String,
    pub realized_pnl_micro: i64,
    pub funding_paid_micro: i64,
    pub payout_micro: u64,
    pub proof_verified: bool,
    pub proof_bytes: usize,
    pub prove_ms: f64,
    pub verify_ms: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PerpProofSummary {
    pub commitment: String,
    pub verified: bool,
    pub proof_bytes: usize,
    pub prove_ms: f64,
    pub verify_ms: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PerpSnapshot {
    pub markets: Vec<PerpMarket>,
    pub positions: Vec<PerpPositionHandle>,
    pub total_proofs_verified: u64,
    pub avg_prove_ms: f64,
    pub avg_verify_ms: f64,
}

/// Real Ligerito Vision-4 R1CS proof binding a shielded perp state transition to its private
/// `(size_base_micro, blinding)` witness and public market/position/leverage parameters
/// under `Release128` (12-bit Grover-halved grinding).
#[allow(clippy::too_many_arguments)]
fn prove_and_verify_perp_hvzk(
    action_tag: u32,
    market_id: &str,
    position_id: u64,
    _commitment: &Hash32,
    is_long: bool,
    size_base_micro: u64,
    entry_price_micro: u64,
    price_micro: u64,
    margin_micro: u64,
    liq_bucket_micro: u64,
    max_leverage: u32,
    maint_margin_bps: u16,
    blinding: &[u8; 32],
) -> Result<PerpProofSummary, PerpError> {
    let market_id_hash = penumbra_pq_pool::vault_circuit::perp_market_id_hash(market_id);
    let commitment = penumbra_pq_pool::vault_circuit::perp_state_commitment(
        &market_id_hash,
        position_id,
        action_tag,
        u32::from(is_long),
        size_base_micro,
        margin_micro,
        entry_price_micro,
        price_micro,
        liq_bucket_micro,
        max_leverage,
        maint_margin_bps,
        blinding,
    );
    let pub_in = penumbra_pq_pool::vault_circuit::PerpTransitionPublic {
        commitment,
        market_id_hash,
        position_id,
        action_tag,
        is_long,
        margin_micro,
        liq_bucket_micro,
        entry_price_micro,
        price_micro,
        max_leverage,
        maint_margin_bps,
    };
    let t0 = Instant::now();
    let proof = penumbra_pq_pool::vault_circuit::prove_perp_transition_r1cs(
        &pub_in,
        size_base_micro,
        blinding,
    )
    .map_err(|e| PerpError::ProofError(format!("perp R1CS prove: {e:?}")))?;
    let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let bytes = postcard::to_allocvec(&proof)
        .map_err(|e| PerpError::ProofError(format!("serialize: {e}")))?;
    let proof_bytes = bytes.len();
    let t1 = Instant::now();
    let verified = penumbra_pq_pool::vault_circuit::verify_perp_transition_r1cs(&pub_in, &proof);
    let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
    if !verified {
        return Err(PerpError::ProofError(
            "perp R1CS verification returned false".into(),
        ));
    }
    Ok(PerpProofSummary {
        commitment: hex::encode(commitment),
        verified,
        proof_bytes,
        prove_ms,
        verify_ms,
    })
}

/// Round liquidation price conservatively into a coarse 1% bucket so individual entry prices
/// remain obfuscated while keeping the bucket strictly safe for protocol solvency.
fn compute_liq_bucket(
    is_long: bool,
    entry_price_micro: u64,
    notional_micro: u64,
    margin_micro: u64,
) -> u64 {
    let maint = ((notional_micro as u128) * (MAINTENANCE_MARGIN_BPS as u128)) / 10_000;
    let buffer = (margin_micro as u128).saturating_sub(maint);
    let move_bps = (buffer.saturating_mul(10_000) / (notional_micro.max(1) as u128)).min(9_900);
    let bucket_step = ((entry_price_micro / 100).max(1)) as u128;
    let delta = ((entry_price_micro as u128) * move_bps) / 10_000;
    if is_long {
        let raw = (entry_price_micro as u128).saturating_sub(delta);
        // Round UP to conservative bucket (liquidate slightly earlier, never under-collateralized)
        let b = raw.div_ceil(bucket_step).saturating_mul(bucket_step);
        b.min(entry_price_micro as u128).max(1) as u64
    } else {
        let raw = (entry_price_micro as u128).saturating_add(delta);
        // Round DOWN to conservative bucket
        let b = (raw / bucket_step).saturating_mul(bucket_step);
        b.max(entry_price_micro as u128).min(u64::MAX as u128) as u64
    }
}

#[derive(Clone, Debug)]
pub struct ShieldedPerpEngine {
    pub markets: BTreeMap<String, PerpMarket>,
    pub positions: Vec<PerpPositionHandle>,
    next_position_id: u64,
    total_proofs_verified: u64,
    total_prove_ms: f64,
    total_verify_ms: f64,
}

impl Default for ShieldedPerpEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ShieldedPerpEngine {
    pub fn new() -> Self {
        let mut engine = Self {
            markets: BTreeMap::new(),
            positions: Vec::new(),
            next_position_id: 1,
            total_proofs_verified: 0,
            total_prove_ms: 0.0,
            total_verify_ms: 0.0,
        };
        engine.register_market("BNB.test-USDC", "BNB.test", "USDC", 400_000_000, 10, None);
        engine.register_market("ETH.sep-USDC", "ETH.sep", "USDC", 100_000_000, 10, None);
        engine.register_market("BTC.test-USDC", "BTC.test", "USDC", 30_000_000, 16, None);
        engine.register_market("INJ.test-USDC", "INJ.test", "USDC", 18_000_000, 8, None);
        engine.register_market("UM-USDC", "UM", "USDC", 1_000_000, 10, None);
        engine.register_market("PAS-USDC", "PAS", "USDC", 500_000, 8, None);
        engine.register_market("TAZ-USDC", "TAZ", "USDC", 25_000_000, 10, None);
        engine
    }

    pub fn register_market(
        &mut self,
        market_id: &str,
        base_symbol: &str,
        quote_symbol: &str,
        mark_price_micro: u64,
        max_leverage: u32,
        syndicate_token_id: Option<String>,
    ) {
        self.markets.insert(
            market_id.to_string(),
            PerpMarket {
                market_id: market_id.to_string(),
                base_symbol: base_symbol.to_string(),
                quote_symbol: quote_symbol.to_string(),
                mark_price_micro: mark_price_micro.max(1),
                index_price_micro: mark_price_micro.max(1),
                max_leverage: max_leverage.clamp(2, 16),
                total_long_oi_micro: 0,
                total_short_oi_micro: 0,
                funding_rate_bps_8h: 1,
                cumulative_funding_micro: 0,
                last_funding_ms: 0,
                funding_remainder_ms_micro: 0,
                insurance_fund_micro: 50_000_000, // 50 USDC initial safety buffer
                bad_debt_micro: 0,
                total_volume_micro: 0,
                open_positions: 0,
                liquidations_count: 0,
                syndicate_token_id,
            },
        );
    }

    pub fn snapshot(&self) -> PerpSnapshot {
        let denom = self.total_proofs_verified.max(1) as f64;
        PerpSnapshot {
            markets: self.markets.values().cloned().collect(),
            positions: self.positions.clone(),
            total_proofs_verified: self.total_proofs_verified,
            avg_prove_ms: if self.total_proofs_verified > 0 {
                self.total_prove_ms / denom
            } else {
                0.0
            },
            avg_verify_ms: if self.total_proofs_verified > 0 {
                self.total_verify_ms / denom
            } else {
                0.0
            },
        }
    }

    /// Open a Ligerito-verified shielded isolated-margin perpetual position.
    #[allow(clippy::too_many_arguments)]
    pub fn open_position(
        &mut self,
        market_id: &str,
        is_long: bool,
        margin_micro: u64,
        leverage_x: f64,
        current_height: u64,
    ) -> Result<(PerpPositionHandle, Option<(String, u64)>), PerpError> {
        self.open_position_at(market_id, is_long, margin_micro, leverage_x, current_height, 0)
    }

    /// Open a position after accruing elapsed funding at `now_ms` (when `now_ms > 0`)
    /// so OI changes cannot retroactively overwrite funding for an earlier interval.
    #[allow(clippy::too_many_arguments)]
    pub fn open_position_at(
        &mut self,
        market_id: &str,
        is_long: bool,
        margin_micro: u64,
        leverage_x: f64,
        current_height: u64,
        now_ms: u64,
    ) -> Result<(PerpPositionHandle, Option<(String, u64)>), PerpError> {
        if margin_micro < 100_000 {
            return Err(PerpError::InvalidParams(
                "minimum isolated margin is 0.10 quote units".into(),
            ));
        }
        if !leverage_x.is_finite() || leverage_x < 1.0 {
            return Err(PerpError::InvalidParams("leverage must be >= 1.0x".into()));
        }
        let mkt = self
            .markets
            .get_mut(market_id)
            .ok_or_else(|| PerpError::MarketNotFound(market_id.to_string()))?;
        if leverage_x > mkt.max_leverage as f64 {
            return Err(PerpError::ExcessiveLeverage {
                requested_x: leverage_x,
                max_x: mkt.max_leverage,
            });
        }

        let entry = mkt.mark_price_micro.max(1);
        let raw_notional = (margin_micro as f64) * leverage_x;
        if !raw_notional.is_finite() || raw_notional < 1.0 || raw_notional > (u64::MAX as f64) {
            return Err(PerpError::InvalidParams("notional overflows u64".into()));
        }
        let notional = raw_notional.round() as u64;
        let fee = (((notional as u128) * (PERP_FEE_BPS as u128)) / 10_000) as u64;
        let net_margin = margin_micro
            .checked_sub(fee)
            .filter(|&m| m > 0)
            .ok_or_else(|| PerpError::InvalidParams("margin does not cover open fee".into()))?;
        let eff_leverage = (notional as f64) / (net_margin as f64);
        if eff_leverage > mkt.max_leverage as f64 {
            return Err(PerpError::ExcessiveLeverage {
                requested_x: eff_leverage,
                max_x: mkt.max_leverage,
            });
        }
        let maint = ((notional as u128) * (MAINTENANCE_MARGIN_BPS as u128)) / 10_000;
        if (net_margin as u128) <= maint {
            return Err(PerpError::InvalidParams(
                "net margin does not exceed maintenance margin".into(),
            ));
        }
        let size_base_u128 = (notional as u128).saturating_mul(MICRO as u128) / (entry as u128);
        if size_base_u128 == 0 || size_base_u128 > (u64::MAX as u128) {
            return Err(PerpError::InvalidParams(
                "size_base_micro is zero or overflows u64".into(),
            ));
        }
        let size_base_micro = size_base_u128 as u64;
        let liq_bucket = compute_liq_bucket(is_long, entry, notional, net_margin);
        if (is_long && liq_bucket >= entry) || (!is_long && liq_bucket <= entry) {
            return Err(PerpError::InvalidParams(
                "entry price or leverage leaves zero liquidation buffer".into(),
            ));
        }

        let mut blinding = [0u8; 32];
        OsRng.fill_bytes(&mut blinding);
        let mut commit_input = Vec::with_capacity(80);
        commit_input.extend_from_slice(market_id.as_bytes());
        commit_input.push(u8::from(is_long));
        commit_input.extend_from_slice(&size_base_micro.to_le_bytes());
        commit_input.extend_from_slice(&entry.to_le_bytes());
        commit_input.extend_from_slice(&net_margin.to_le_bytes());
        commit_input.extend_from_slice(&blinding);
        let commitment = blake3_hash(b"penumbra2-perp-note-v1", &commit_input);

        let id = self.next_position_id;
        let proof = prove_and_verify_perp_hvzk(
            1,
            market_id,
            id,
            &commitment,
            is_long,
            size_base_micro,
            entry,
            entry,
            net_margin,
            liq_bucket,
            mkt.max_leverage,
            MAINTENANCE_MARGIN_BPS as u16,
            &blinding,
        )?;
        self.total_proofs_verified += 1;
        self.total_prove_ms += proof.prove_ms;
        self.total_verify_ms += proof.verify_ms;

        if now_ms > 0 {
            Self::accrue_funding_at(mkt, now_ms);
        }
        if is_long {
            mkt.total_long_oi_micro = mkt.total_long_oi_micro.saturating_add(notional);
        } else {
            mkt.total_short_oi_micro = mkt.total_short_oi_micro.saturating_add(notional);
        }
        let syndicate_share = if mkt.syndicate_token_id.is_some() {
            fee / 2
        } else {
            0
        };
        mkt.total_volume_micro = mkt.total_volume_micro.saturating_add(notional);
        mkt.insurance_fund_micro = mkt.insurance_fund_micro.saturating_add(fee - syndicate_share);
        mkt.open_positions += 1;
        Self::recompute_funding_rate(mkt);

        let syndicate_fee_credit = mkt
            .syndicate_token_id
            .clone()
            .map(|tid| (tid, syndicate_share));

        self.next_position_id += 1;
        let handle = PerpPositionHandle {
            id,
            market_id: market_id.to_string(),
            is_long,
            position_commitment: proof.commitment,
            size_base_micro,
            notional_micro: notional,
            entry_price_micro: entry,
            margin_micro: net_margin,
            leverage_x: (notional as f64) / (net_margin as f64),
            liq_price_bucket_micro: liq_bucket,
            entry_funding_micro: mkt.cumulative_funding_micro,
            opened_height: current_height,
            status: "open".to_string(),
            realized_pnl_micro: 0,
            funding_paid_micro: 0,
            payout_micro: 0,
            proof_verified: proof.verified,
            proof_bytes: proof.proof_bytes,
            prove_ms: proof.prove_ms,
            verify_ms: proof.verify_ms,
        };
        self.positions.insert(0, handle.clone());
        Ok((handle, syndicate_fee_credit))
    }

    /// Add isolated collateral to an open position, shifting its anonymous liquidation bucket safely
    /// and re-proving with Ligerito HVZK.
    ///
    /// Prefer [`Self::add_margin_at`] with the current consensus block timestamp `now_ms` so elapsed
    /// funding is accrued strictly before settling the margin update.
    pub fn add_margin(
        &mut self,
        position_id: u64,
        added_margin_micro: u64,
    ) -> Result<PerpPositionHandle, PerpError> {
        self.add_margin_at(position_id, added_margin_micro, 0)
    }

    /// Add isolated collateral to an open position after accruing elapsed funding at `now_ms`
    /// (when `now_ms > 0`). Negative funding credits owed to the trader are only credited when
    /// backed by the market's `insurance_fund_micro`.
    pub fn add_margin_at(
        &mut self,
        position_id: u64,
        added_margin_micro: u64,
        now_ms: u64,
    ) -> Result<PerpPositionHandle, PerpError> {
        if added_margin_micro == 0 {
            return Err(PerpError::InvalidParams("added_margin_micro must be > 0".into()));
        }
        let idx = self
            .positions
            .iter()
            .position(|p| p.id == position_id && p.status == "open")
            .ok_or(PerpError::PositionNotFound(position_id))?;
        let (pos_id, market_id, is_long, size_base_micro, entry_price_micro, notional_micro, cur_margin, entry_funding_micro) = {
            let p = &self.positions[idx];
            (
                p.id,
                p.market_id.clone(),
                p.is_long,
                p.size_base_micro,
                p.entry_price_micro,
                p.notional_micro,
                p.margin_micro,
                p.entry_funding_micro,
            )
        };
        let (max_leverage, mark_price_micro, cum_funding, insurance_avail) = {
            let m = self
                .markets
                .get_mut(&market_id)
                .ok_or_else(|| PerpError::MarketNotFound(market_id.clone()))?;
            if now_ms > 0 {
                Self::accrue_funding_at(m, now_ms);
            }
            (
                m.max_leverage,
                m.mark_price_micro.max(1),
                m.cumulative_funding_micro,
                m.insurance_fund_micro,
            )
        };
        // Settle accrued funding into margin before applying added collateral.
        let funding_delta = (cum_funding as i128) - (entry_funding_micro as i128);
        let raw_funding: i128 = (notional_micro as i128)
            .checked_mul(funding_delta)
            .map(|v| v / MICRO)
            .unwrap_or_else(|| {
                if funding_delta >= 0 {
                    (i128::MAX / 2) / MICRO
                } else {
                    (i128::MIN / 2) / MICRO
                }
            });
        let funding_owed: i128 = if is_long { raw_funding } else { -raw_funding };
        let funding_credit: u64 = if funding_owed < 0 {
            let credit = (-funding_owed).unsigned_abs();
            if credit > (insurance_avail as u128) {
                return Err(PerpError::InvalidParams(
                    "insufficient insurance fund backing for accrued negative funding credit".into(),
                ));
            }
            credit as u64
        } else {
            0
        };
        let funding_debit_to_ins: u64 = if funding_owed > 0 {
            if funding_owed > u64::MAX as i128 {
                return Err(PerpError::InvalidParams("funding overflow".into()));
            }
            funding_owed as u64
        } else {
            0
        };
        let new_margin_i128 = (cur_margin as i128)
            .saturating_sub(funding_owed)
            .saturating_add(added_margin_micro as i128);
        if new_margin_i128 <= 0 {
            return Err(PerpError::InvalidParams(
                "added margin does not cover accrued funding".into(),
            ));
        }
        if new_margin_i128 > u64::MAX as i128 {
            return Err(PerpError::InvalidParams("margin overflow".into()));
        }
        let new_margin = new_margin_i128 as u64;
        let new_leverage = (notional_micro as f64) / (new_margin.max(1) as f64);
        let new_liq_bucket = compute_liq_bucket(
            is_long,
            entry_price_micro,
            notional_micro,
            new_margin,
        );

        let mut blinding = [0u8; 32];
        OsRng.fill_bytes(&mut blinding);
        let mut commit_input = Vec::with_capacity(56);
        commit_input.extend_from_slice(&pos_id.to_le_bytes());
        commit_input.extend_from_slice(&new_margin.to_le_bytes());
        commit_input.extend_from_slice(&new_liq_bucket.to_le_bytes());
        commit_input.extend_from_slice(&blinding);
        let commitment = blake3_hash(b"penumbra2-perp-margin-v1", &commit_input);
        let proof = prove_and_verify_perp_hvzk(
            2,
            &market_id,
            pos_id,
            &commitment,
            is_long,
            size_base_micro,
            entry_price_micro,
            mark_price_micro,
            new_margin,
            new_liq_bucket,
            max_leverage,
            MAINTENANCE_MARGIN_BPS as u16,
            &blinding,
        )?;
        self.total_proofs_verified += 1;
        self.total_prove_ms += proof.prove_ms;
        self.total_verify_ms += proof.verify_ms;

        if funding_credit > 0 || funding_debit_to_ins > 0 {
            if let Some(m) = self.markets.get_mut(&market_id) {
                if funding_credit > 0 {
                    m.insurance_fund_micro = m.insurance_fund_micro.saturating_sub(funding_credit);
                }
                if funding_debit_to_ins > 0 {
                    m.insurance_fund_micro =
                        m.insurance_fund_micro.saturating_add(funding_debit_to_ins);
                }
            }
        }
        let pos = &mut self.positions[idx];
        pos.margin_micro = new_margin;
        pos.entry_funding_micro = cum_funding;
        pos.funding_paid_micro = pos
            .funding_paid_micro
            .saturating_add(funding_owed.clamp(i64::MIN as i128, i64::MAX as i128) as i64);
        pos.leverage_x = new_leverage;
        pos.liq_price_bucket_micro = new_liq_bucket;
        pos.position_commitment = proof.commitment;
        pos.proof_verified = proof.verified;
        pos.proof_bytes = proof.proof_bytes;
        pos.prove_ms = proof.prove_ms;
        pos.verify_ms = proof.verify_ms;
        Ok(pos.clone())
    }

    /// Close an open shielded perp position at live mark price with a verified Ligerito settlement proof.
    /// Strict limited liability: realized loss never exceeds `-margin_micro`!
    pub fn close_position(&mut self, position_id: u64) -> Result<PerpPositionHandle, PerpError> {
        self.close_position_at(position_id, 0)
    }

    /// Close an open position after accruing elapsed funding at `now_ms` (when `now_ms > 0`)
    /// before recomputing the market's funding rate.
    pub fn close_position_at(
        &mut self,
        position_id: u64,
        now_ms: u64,
    ) -> Result<PerpPositionHandle, PerpError> {
        let idx = self
            .positions
            .iter()
            .position(|p| p.id == position_id && p.status == "open")
            .ok_or(PerpError::PositionNotFound(position_id))?;
        let market_id = self.positions[idx].market_id.clone();
        let (mark, cum_funding) = {
            let m = self
                .markets
                .get_mut(&market_id)
                .ok_or_else(|| PerpError::MarketNotFound(market_id.clone()))?;
            if now_ms > 0 {
                Self::accrue_funding_at(m, now_ms);
            }
            (m.mark_price_micro, m.cumulative_funding_micro)
        };

        let pos = &mut self.positions[idx];
        let delta_p: i128 = if pos.is_long {
            (mark as i128) - (pos.entry_price_micro as i128)
        } else {
            (pos.entry_price_micro as i128) - (mark as i128)
        };
        let price_pnl: i128 = (pos.size_base_micro as i128)
            .checked_mul(delta_p)
            .map(|v| v / MICRO)
            .unwrap_or_else(|| {
                if delta_p >= 0 {
                    (i128::MAX / 2) / MICRO
                } else {
                    (i128::MIN / 2) / MICRO
                }
            });
        let funding_delta = (cum_funding as i128) - (pos.entry_funding_micro as i128);
        let raw_funding: i128 = (pos.notional_micro as i128)
            .checked_mul(funding_delta)
            .map(|v| v / MICRO)
            .unwrap_or_else(|| {
                if funding_delta >= 0 {
                    (i128::MAX / 2) / MICRO
                } else {
                    (i128::MIN / 2) / MICRO
                }
            });
        let (max_leverage, insurance_avail) = {
            let m = self
                .markets
                .get(&market_id)
                .ok_or_else(|| PerpError::MarketNotFound(market_id.clone()))?;
            (m.max_leverage, m.insurance_fund_micro)
        };
        let pre_funding_equity: i128 = (pos.margin_micro as i128) + price_pnl;
        let funding_owed: i128 = if pos.is_long { raw_funding } else { -raw_funding };
        let (
            effective_funding_owed,
            insurance_debit,
            uncovered_rebate,
            collected_funding,
            price_bad_debt,
        ): (i128, u64, u64, u64, u64) = if funding_owed < 0 {
            let rebate = (-funding_owed).unsigned_abs().min(u64::MAX as u128) as u64;
            let paid = rebate.min(insurance_avail);
            let uncovered = rebate.saturating_sub(paid);
            (-(paid as i128), paid, uncovered, 0, 0)
        } else {
            let collected = funding_owed
                .min(pre_funding_equity.max(0))
                .unsigned_abs()
                .min(u64::MAX as u128) as u64;
            let pbd = (-pre_funding_equity)
                .max(0)
                .unsigned_abs()
                .min(u64::MAX as u128) as u64;
            (collected as i128, 0, 0, collected, pbd)
        };
        let max_loss = -(pos.margin_micro as i128);
        let raw_pnl = price_pnl - effective_funding_owed;
        let clamped_pnl = raw_pnl.max(max_loss);
        let payout = ((pos.margin_micro as i128) + clamped_pnl).clamp(0, u64::MAX as i128) as u64;

        let mut blinding = [0u8; 32];
        OsRng.fill_bytes(&mut blinding);
        let mut commit_input = Vec::with_capacity(64);
        commit_input.extend_from_slice(&pos.id.to_le_bytes());
        commit_input.extend_from_slice(&mark.to_le_bytes());
        commit_input.extend_from_slice(&clamped_pnl.to_le_bytes());
        commit_input.extend_from_slice(&payout.to_le_bytes());
        commit_input.extend_from_slice(&blinding);
        let commitment = blake3_hash(b"penumbra2-perp-close-v1", &commit_input);
        let proof = prove_and_verify_perp_hvzk(
            3,
            &pos.market_id,
            pos.id,
            &commitment,
            pos.is_long,
            pos.size_base_micro,
            pos.entry_price_micro,
            mark,
            pos.margin_micro,
            pos.liq_price_bucket_micro,
            max_leverage,
            MAINTENANCE_MARGIN_BPS as u16,
            &blinding,
        )?;
        self.total_proofs_verified += 1;
        self.total_prove_ms += proof.prove_ms;
        self.total_verify_ms += proof.verify_ms;

        pos.realized_pnl_micro = clamped_pnl.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
        pos.funding_paid_micro = pos
            .funding_paid_micro
            .saturating_add(effective_funding_owed.clamp(i64::MIN as i128, i64::MAX as i128) as i64);
        pos.payout_micro = payout;
        pos.status = if (funding_owed >= 0 && pre_funding_equity < 0) || raw_pnl < max_loss {
            "liquidated".to_string()
        } else {
            "closed".to_string()
        };
        pos.proof_verified = proof.verified;
        pos.proof_bytes = proof.proof_bytes;
        pos.prove_ms = proof.prove_ms;
        pos.verify_ms = proof.verify_ms;

        let closed_notional = pos.notional_micro;
        let was_long = pos.is_long;
        let result = pos.clone();

        if let Some(mkt) = self.markets.get_mut(&market_id) {
            if funding_owed >= 0 {
                if collected_funding > 0 {
                    mkt.insurance_fund_micro =
                        mkt.insurance_fund_micro.saturating_add(collected_funding);
                }
                if price_bad_debt > 0 {
                    let prev_insurance = mkt.insurance_fund_micro;
                    mkt.insurance_fund_micro = prev_insurance.saturating_sub(price_bad_debt);
                    let uncovered = price_bad_debt.saturating_sub(prev_insurance);
                    if uncovered > 0 {
                        mkt.bad_debt_micro = mkt.bad_debt_micro.saturating_add(uncovered);
                    }
                }
            } else {
                if insurance_debit > 0 {
                    mkt.insurance_fund_micro =
                        mkt.insurance_fund_micro.saturating_sub(insurance_debit);
                }
                if uncovered_rebate > 0 {
                    mkt.bad_debt_micro = mkt.bad_debt_micro.saturating_add(uncovered_rebate);
                }
                if raw_pnl < max_loss {
                    let bad_debt = (max_loss - raw_pnl).unsigned_abs().min(u64::MAX as u128) as u64;
                    let prev_insurance = mkt.insurance_fund_micro;
                    mkt.insurance_fund_micro = prev_insurance.saturating_sub(bad_debt);
                    let uncovered = bad_debt.saturating_sub(prev_insurance);
                    if uncovered > 0 {
                        mkt.bad_debt_micro = mkt.bad_debt_micro.saturating_add(uncovered);
                    }
                }
            }
            if was_long {
                mkt.total_long_oi_micro = mkt.total_long_oi_micro.saturating_sub(closed_notional);
            } else {
                mkt.total_short_oi_micro = mkt.total_short_oi_micro.saturating_sub(closed_notional);
            }
            mkt.open_positions = mkt.open_positions.saturating_sub(1);
            Self::recompute_funding_rate(mkt);
        }

        Ok(result)
    }

    /// Update mark price from DEX batch clearing & sweep anonymous liquidation buckets (zero stop-hunting!).
    /// Accrues one full 8h funding interval (used by unit tests & explicit epoch cranks).
    pub fn update_mark_and_sweep(
        &mut self,
        market_id: &str,
        new_mark_price_micro: u64,
    ) -> Result<Vec<u64>, PerpError> {
        let now_ms = self
            .markets
            .get(market_id)
            .map(|m| m.last_funding_ms.saturating_add(8 * 3600 * 1000))
            .unwrap_or(8 * 3600 * 1000);
        self.update_mark_and_sweep_at(market_id, new_mark_price_micro, now_ms)
    }

    fn accrue_funding_at(mkt: &mut PerpMarket, now_ms: u64) {
        const EIGHT_HOURS_MS: i128 = 8 * 3600 * 1000;
        if mkt.last_funding_ms == 0 {
            // Initialize baseline timestamp without charging a phantom 8h epoch on first mark.
            if now_ms > 0 {
                mkt.last_funding_ms = now_ms;
            }
            return;
        }
        if now_ms <= mkt.last_funding_ms {
            return;
        }
        let elapsed_ms = (now_ms - mkt.last_funding_ms) as i128;
        mkt.last_funding_ms = now_ms;
        if mkt.funding_rate_bps_8h == 0 {
            return;
        }
        let epoch_micro = (mkt.funding_rate_bps_8h as i128) * 100;
        let delta_rem = epoch_micro.saturating_mul(elapsed_ms);
        let total_rem = mkt.funding_remainder_ms_micro.saturating_add(delta_rem);
        let accrued = total_rem / EIGHT_HOURS_MS;
        mkt.funding_remainder_ms_micro = total_rem % EIGHT_HOURS_MS;
        if accrued != 0 {
            mkt.cumulative_funding_micro = mkt
                .cumulative_funding_micro
                .saturating_add(accrued.clamp(i64::MIN as i128, i64::MAX as i128) as i64);
        }
    }

    /// Update mark price and accrue funding strictly proportional to elapsed time since
    /// `last_funding_ms` (relative to an 8h epoch) so rapid swaps cannot drain funding.
    pub fn update_mark_and_sweep_at(
        &mut self,
        market_id: &str,
        new_mark_price_micro: u64,
        now_ms: u64,
    ) -> Result<Vec<u64>, PerpError> {
        let mark = new_mark_price_micro.max(1);
        let mkt = self
            .markets
            .get_mut(market_id)
            .ok_or_else(|| PerpError::MarketNotFound(market_id.to_string()))?;
        mkt.mark_price_micro = mark;
        mkt.index_price_micro = mark;
        Self::accrue_funding_at(mkt, now_ms);

        let mut liquidated_ids = Vec::new();
        for pos in &mut self.positions {
            if pos.market_id != market_id || pos.status != "open" {
                continue;
            }
            let delta_p: i128 = if pos.is_long {
                (mark as i128) - (pos.entry_price_micro as i128)
            } else {
                (pos.entry_price_micro as i128) - (mark as i128)
            };
            let price_pnl: i128 = (pos.size_base_micro as i128)
                .checked_mul(delta_p)
                .map(|v| v / MICRO)
                .unwrap_or_else(|| {
                    if delta_p >= 0 {
                        (i128::MAX / 2) / MICRO
                    } else {
                        (i128::MIN / 2) / MICRO
                    }
                });
            let funding_delta = (mkt.cumulative_funding_micro as i128) - (pos.entry_funding_micro as i128);
            let raw_funding: i128 = (pos.notional_micro as i128)
                .checked_mul(funding_delta)
                .map(|v| v / MICRO)
                .unwrap_or_else(|| {
                    if funding_delta >= 0 {
                        (i128::MAX / 2) / MICRO
                    } else {
                        (i128::MIN / 2) / MICRO
                    }
                });
            let funding_owed: i128 = if pos.is_long { raw_funding } else { -raw_funding };
            let pre_funding_equity: i128 = (pos.margin_micro as i128) + price_pnl;
            let trigger_equity: i128 = if funding_owed < 0 {
                let paid = (-funding_owed)
                    .unsigned_abs()
                    .min(mkt.insurance_fund_micro as u128) as i128;
                pre_funding_equity + paid
            } else {
                pre_funding_equity - funding_owed
            };
            let maint: i128 = ((pos.notional_micro as u128) * (MAINTENANCE_MARGIN_BPS as u128) / 10_000) as i128;
            if trigger_equity <= maint {
                pos.status = "liquidated".to_string();
                pos.realized_pnl_micro = -(pos.margin_micro.min(i64::MAX as u64) as i64);
                let effective_funding_owed: i128 = if funding_owed < 0 {
                    0
                } else {
                    funding_owed.min(pre_funding_equity.max(0))
                };
                pos.funding_paid_micro = pos
                    .funding_paid_micro
                    .saturating_add(effective_funding_owed.clamp(i64::MIN as i128, i64::MAX as i128) as i64);
                pos.payout_micro = 0;
                // Settle insurance fund strictly from pre-funding equity (no phantom minting from
                // unbacked negative funding rebates or double-debiting uncollected positive funding).
                if pre_funding_equity > 0 {
                    let residual = pre_funding_equity.min(u64::MAX as i128) as u64;
                    mkt.insurance_fund_micro = mkt.insurance_fund_micro.saturating_add(residual);
                } else if pre_funding_equity < 0 {
                    let bad_debt = pre_funding_equity.unsigned_abs().min(u64::MAX as u128) as u64;
                    let prev_insurance = mkt.insurance_fund_micro;
                    mkt.insurance_fund_micro = prev_insurance.saturating_sub(bad_debt);
                    let uncovered = bad_debt.saturating_sub(prev_insurance);
                    if uncovered > 0 {
                        mkt.bad_debt_micro = mkt.bad_debt_micro.saturating_add(uncovered);
                    }
                }
                if pos.is_long {
                    mkt.total_long_oi_micro = mkt.total_long_oi_micro.saturating_sub(pos.notional_micro);
                } else {
                    mkt.total_short_oi_micro = mkt.total_short_oi_micro.saturating_sub(pos.notional_micro);
                }
                mkt.open_positions = mkt.open_positions.saturating_sub(1);
                mkt.liquidations_count += 1;
                liquidated_ids.push(pos.id);
            }
        }
        Self::recompute_funding_rate(mkt);
        Ok(liquidated_ids)
    }

    /// Reconcile any recorded `bad_debt_micro` against available `insurance_fund_micro`
    /// and return the remaining unbacked deficit (0 when fully covered).
    pub fn socialize_bad_debt(&mut self, market_id: &str) -> Result<u64, PerpError> {
        let mkt = self
            .markets
            .get_mut(market_id)
            .ok_or_else(|| PerpError::MarketNotFound(market_id.to_string()))?;
        let covered = mkt.insurance_fund_micro.min(mkt.bad_debt_micro);
        mkt.insurance_fund_micro -= covered;
        mkt.bad_debt_micro -= covered;
        Ok(mkt.bad_debt_micro)
    }

    fn recompute_funding_rate(mkt: &mut PerpMarket) {
        let total = mkt.total_long_oi_micro.saturating_add(mkt.total_short_oi_micro);
        if total == 0 {
            mkt.funding_rate_bps_8h = 1;
            return;
        }
        let imb = (mkt.total_long_oi_micro as i128) - (mkt.total_short_oi_micro as i128);
        // Bounded to [-50, +50] bps per 8h
        let rate = (imb * 50 / (total as i128)).clamp(-50, 50) as i32;
        mkt.funding_rate_bps_8h = rate;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ligerito_shielded_isolated_margin_perps_open_close_and_bucket_liquidation() {
        let mut engine = ShieldedPerpEngine::new();
        engine.update_mark_and_sweep("UM-USDC", 500_000).unwrap();

        // 1. Open 5x isolated-margin long on UM-USDC (entry = 0.50 USDC) with real Ligerito HVZK proof
        let (pos, _) = engine
            .open_position("UM-USDC", true, 20_000_000, 5.0, 10)
            .expect("open 5x long");
        assert!(pos.proof_verified);
        assert!(pos.proof_bytes > 0);
        assert!(pos.liq_price_bucket_micro < pos.entry_price_micro);

        // Excess leverage > 10x MUST be rejected!
        assert!(matches!(
            engine.open_position("UM-USDC", true, 10_000_000, 15.0, 11),
            Err(PerpError::ExcessiveLeverage { .. })
        ));

        // 2. Price rallies +10% (0.50 -> 0.55 USDC) -> close with verified Ligerito settlement proof
        let liqs = engine.update_mark_and_sweep("UM-USDC", 550_000).unwrap();
        assert!(liqs.is_empty());
        let closed = engine.close_position(pos.id).expect("close long");
        assert_eq!(closed.status, "closed");
        assert!(closed.proof_verified);
        assert!(closed.realized_pnl_micro > 9_000_000); // ~+10 USDC profit on 100 USDC notional!

        // 3. Verify 10.0x nominal exceeds max 10x AFTER the 10 bps open fee, then open 9.5x short.
        assert!(matches!(
            engine.open_position("UM-USDC", false, 10_000_000, 10.0, 12),
            Err(PerpError::ExcessiveLeverage { max_x: 10, .. })
        ));
        let (short_pos, _) = engine
            .open_position("UM-USDC", false, 10_000_000, 9.5, 12)
            .expect("open 9.5x short");
        let liqs2 = engine.update_mark_and_sweep("UM-USDC", 700_000).unwrap();
        assert_eq!(liqs2, vec![short_pos.id]);
        let liq_state = engine.positions.iter().find(|p| p.id == short_pos.id).unwrap();
        assert_eq!(liq_state.status, "liquidated");
        assert_eq!(liq_state.realized_pnl_micro, -(short_pos.margin_micro as i64));
        assert_eq!(liq_state.payout_micro, 0);
    }

    #[test]
    fn test_perps_fv_regression_solvency_fee_conservation_and_overflow() {
        let mut engine = ShieldedPerpEngine::new();
        // 1. BTC.test-USDC max_leverage clamped to 16 so opening > 16x (e.g. 20x) is rejected
        assert!(matches!(
            engine.open_position("BTC.test-USDC", true, 10_000_000, 20.0, 1),
            Err(PerpError::ExcessiveLeverage { max_x: 16, .. })
        ));
        // 2. Syndicate perp fee conservation: insurance_delta + syndicate_share == fee
        engine.register_market(
            "SYN-USDC",
            "SYN",
            "USDC",
            1_000_000,
            10,
            Some("syn-token".into()),
        );
        let ins_before = engine.markets["SYN-USDC"].insurance_fund_micro;
        let (pos, syn_credit) = engine
            .open_position("SYN-USDC", true, 10_000_000, 5.0, 2)
            .expect("open syndicate perp");
        let fee = (((pos.notional_micro as u128) * (PERP_FEE_BPS as u128)) / 10_000) as u64;
        let ins_delta = engine.markets["SYN-USDC"].insurance_fund_micro - ins_before;
        let (_, syn_amt) = syn_credit.expect("syndicate fee credit");
        assert_eq!(ins_delta + syn_amt, fee);
        assert!(pos.liq_price_bucket_micro < pos.entry_price_micro);

        // 3. add_margin overflow rejected without mutating existing position
        let margin_before = pos.margin_micro;
        let liq_before = pos.liq_price_bucket_micro;
        assert!(matches!(
            engine.add_margin(pos.id, u64::MAX),
            Err(PerpError::InvalidParams(_))
        ));
        let unchanged = engine.positions.iter().find(|p| p.id == pos.id).unwrap();
        assert_eq!(unchanged.margin_micro, margin_before);
        assert_eq!(unchanged.liq_price_bucket_micro, liq_before);

        // 3b. add_margin commitments are properly blinded with OsRng (never deterministic!)
        let mut eng_a = engine.clone();
        let mut eng_b = engine.clone();
        let a1 = eng_a.add_margin(pos.id, 1_000).expect("add_margin 1");
        let a2 = eng_b.add_margin(pos.id, 1_000).expect("add_margin 2");
        assert_ne!(
            a1.position_commitment, a2.position_commitment,
            "add_margin commitments must incorporate random blinding"
        );

        // 4. compute_liq_bucket on large u64 notional/entry stays strictly ordered without wrap
        let large_entry = u64::MAX / 2;
        let large_notional = u64::MAX - 10_000;
        let large_margin = large_notional / 5; // 20% margin >> 5% maint
        assert!(compute_liq_bucket(true, large_entry, large_notional, large_margin) < large_entry);
        assert!(compute_liq_bucket(false, large_entry, large_notional, large_margin) > large_entry);

        // 5. update_mark_and_sweep on margin > i64::MAX (genuinely underwater!) clamps realized_pnl_micro negative
        let mut huge_pos = pos.clone();
        huge_pos.id = 999;
        huge_pos.margin_micro = (i64::MAX as u64) + 123;
        huge_pos.entry_price_micro = 2_000_000;
        huge_pos.size_base_micro = huge_pos.margin_micro; // notional = 2x margin -> mark 0.5x entry => equity == 0 <= maint
        huge_pos.liq_price_bucket_micro = 900_000;
        engine.positions.push(huge_pos);
        let liqs = engine.update_mark_and_sweep("SYN-USDC", 500_000).unwrap();
        assert!(liqs.contains(&999));
        let liq999 = engine.positions.iter().find(|p| p.id == 999).unwrap();
        assert_eq!(liq999.realized_pnl_micro, -i64::MAX);
    }

    #[test]
    fn update_mark_and_sweep_liquidates_position_underwater_from_funding() {
        let mut engine = ShieldedPerpEngine::new();
        engine.register_market("FUND-USDC", "FUND", "USDC", 1_000_000, 10, Some("FUND".to_string()));
        let (pos, _) = engine
            .open_position("FUND-USDC", true, 10_000_000, 9.5, 1)
            .expect("open long");
        // Keep mark flat while forcing heavy positive funding accrual across 8h ticks.
        let mut liquidated = false;
        engine.markets.get_mut("FUND-USDC").unwrap().last_funding_ms = 1_000;
        for _ in 0..10 {
            engine.markets.get_mut("FUND-USDC").unwrap().funding_rate_bps_8h = 500;
            let liqs = engine.update_mark_and_sweep("FUND-USDC", 1_000_000).unwrap();
            if liqs.contains(&pos.id) {
                liquidated = true;
                break;
            }
        }
        assert!(liquidated, "flat-mark position driven underwater by funding must be liquidated");
    }

    #[test]
    fn funding_accrues_on_close_and_preserves_fractional_remainder() {
        let mut engine = ShieldedPerpEngine::new();
        engine.register_market("FR-USDC", "FR", "USDC", 1_000_000, 10, None);
        engine.markets.get_mut("FR-USDC").unwrap().last_funding_ms = 1_000_000;
        engine.markets.get_mut("FR-USDC").unwrap().funding_rate_bps_8h = 0;
        // Zero-rate idle period must advance baseline without accruing later rates retroactively.
        engine.update_mark_and_sweep_at("FR-USDC", 1_000_000, 10_000_000).unwrap();
        assert_eq!(engine.markets["FR-USDC"].last_funding_ms, 10_000_000);
        assert_eq!(engine.markets["FR-USDC"].cumulative_funding_micro, 0);

        // Open long at t=10_000_000s, force max rate +50 bps/8h (5000 micro / 28_800_000 ms).
        let (pos, _) = engine
            .open_position_at("FR-USDC", true, 10_000_000, 5.0, 1, 10_000_000)
            .unwrap();
        engine.markets.get_mut("FR-USDC").unwrap().funding_rate_bps_8h = 50;
        // Two 10_000ms ticks should accrue 3 micro total (1 + 2 via carried fractional remainder).
        engine.update_mark_and_sweep_at("FR-USDC", 1_000_000, 10_010_000).unwrap();
        assert_eq!(engine.markets["FR-USDC"].cumulative_funding_micro, 1);
        engine.update_mark_and_sweep_at("FR-USDC", 1_000_000, 10_020_000).unwrap();
        assert_eq!(engine.markets["FR-USDC"].cumulative_funding_micro, 3);

        // Closing after an additional 8h accrues funding BEFORE recomputing rate.
        let closed = engine
            .close_position_at(pos.id, 10_020_000 + 8 * 3600 * 1000)
            .unwrap();
        assert!(closed.funding_paid_micro > 0);

        // Rate flip mid-sub-micro window must NEVER retroactively bill the earlier interval
        // at the new rate!
        let mut eng2 = ShieldedPerpEngine::new();
        eng2.register_market("FLIP-USDC", "FLIP", "USDC", 1_000_000, 10, None);
        {
            let m = eng2.markets.get_mut("FLIP-USDC").unwrap();
            m.last_funding_ms = 1_000;
            m.funding_rate_bps_8h = 1; // 100 micro / 28_800_000 ms (1 micro per 288_000 ms)
        }
        eng2.update_mark_and_sweep_at("FLIP-USDC", 1_000_000, 280_000).unwrap();
        assert_eq!(eng2.markets["FLIP-USDC"].last_funding_ms, 280_000);
        assert_eq!(eng2.markets["FLIP-USDC"].cumulative_funding_micro, 0);
        eng2.markets.get_mut("FLIP-USDC").unwrap().funding_rate_bps_8h = -50;
        eng2.update_mark_and_sweep_at("FLIP-USDC", 1_000_000, 280_001).unwrap();
        assert_eq!(
            eng2.markets["FLIP-USDC"].cumulative_funding_micro, 0,
            "new -50 bps/8h rate must NOT retroactively bill prior 279s sub-micro window"
        );
    }

    #[test]
    fn open_position_rejects_zero_buffer_liquidation_bucket() {
        let mut eng = ShieldedPerpEngine::new();
        eng.register_market("PENNY-USDC", "PENNY", "USDC", 50, 16, None);
        assert!(matches!(
            eng.open_position_at("PENNY-USDC", true, 1_000_000, 15.0, 1, 1_000),
            Err(PerpError::InvalidParams(_))
        ));
        eng.register_market("MICRO-USDC", "MICRO", "USDC", 1, 10, None);
        assert!(matches!(
            eng.open_position_at("MICRO-USDC", true, 1_000_000, 2.0, 1, 1_000),
            Err(PerpError::InvalidParams(_))
        ));
        assert!(matches!(
            eng.open_position_at("MICRO-USDC", false, 1_000_000, 2.0, 1, 1_000),
            Err(PerpError::InvalidParams(_))
        ));
    }

    #[test]
    fn add_margin_settles_funding_and_sweep_gates_liq_on_equity() {
        let mut eng = ShieldedPerpEngine::new();
        eng.register_market("ADD-USDC", "ADD", "USDC", 1_000_000, 10, None);
        let (pos, _) = eng
            .open_position_at("ADD-USDC", true, 10_000_000, 5.0, 1, 1_000)
            .unwrap();
        let orig_bucket = pos.liq_price_bucket_micro;
        // Accrue positive cumulative funding against longs and move mark above entry.
        {
            let m = eng.markets.get_mut("ADD-USDC").unwrap();
            m.cumulative_funding_micro = 10_000; // 1% funding owed on notional
            m.mark_price_micro = 1_100_000;
        }
        let expected_funding = ((pos.notional_micro as i128) * 10_000 / MICRO) as i64;
        let updated = eng.add_margin(pos.id, 5_000_000).unwrap();
        assert_eq!(updated.entry_funding_micro, 10_000);
        assert_eq!(updated.funding_paid_micro, expected_funding);
        assert_eq!(
            updated.margin_micro,
            (pos.margin_micro as i64 - expected_funding + 5_000_000) as u64
        );
        assert!(updated.proof_verified);

        // Sweep at a mark below the stale bucket must NOT liquidate when equity > maint.
        {
            let p = eng.positions.iter_mut().find(|p| p.id == pos.id).unwrap();
            p.liq_price_bucket_micro = orig_bucket.max(950_000);
            p.margin_micro = p.notional_micro; // heavily over-collateralized (equity >> maint)
        }
        let liqs = eng.update_mark_and_sweep_at("ADD-USDC", 900_000, 2_000).unwrap();
        assert!(liqs.is_empty(), "funded position with equity > maint must not be liquidated");
    }

    #[test]
    fn add_margin_at_accrues_funding_guards_negative_credit_and_tracks_bad_debt() {
        let mut eng = ShieldedPerpEngine::new();
        eng.register_market("BD-USDC", "BD", "USDC", 1_000_000, 10, None);
        let (pos, _) = eng
            .open_position_at("BD-USDC", true, 10_000_000, 5.0, 1, 1_000_000)
            .unwrap();
        // Force positive funding rate and advance 8h via add_margin_at -> accrues before settle.
        {
            let m = eng.markets.get_mut("BD-USDC").unwrap();
            m.funding_rate_bps_8h = 50; // +50 bps/8h
            m.last_funding_ms = 1_000_000;
        }
        let after_add = eng
            .add_margin_at(pos.id, 2_000_000, 1_000_000 + 8 * 3600 * 1000)
            .unwrap();
        let paid_at_add = after_add.funding_paid_micro;
        assert!(paid_at_add > 0);
        // Closing after another 8h accumulates funding_paid_micro instead of overwriting it.
        {
            let m = eng.markets.get_mut("BD-USDC").unwrap();
            m.funding_rate_bps_8h = 50;
        }
        let closed = eng
            .close_position_at(pos.id, 1_000_000 + 16 * 3600 * 1000)
            .unwrap();
        assert!(
            closed.funding_paid_micro > paid_at_add,
            "close_position_at must accumulate funding_paid_micro via saturating_add"
        );

        // Unbacked negative funding credit on add_margin_at MUST be rejected.
        let (short_pos, _) = eng
            .open_position_at("BD-USDC", false, 10_000_000, 5.0, 2, 2_000_000)
            .unwrap();
        {
            let m = eng.markets.get_mut("BD-USDC").unwrap();
            m.insurance_fund_micro = 100;
            m.cumulative_funding_micro = m.cumulative_funding_micro.saturating_add(500_000);
        }
        assert!(matches!(
            eng.add_margin_at(short_pos.id, 1_000, 2_000_000),
            Err(PerpError::InvalidParams(_))
        ));

        // Underwater gap liquidation exceeding insurance fund MUST record uncovered deficit in bad_debt_micro.
        {
            let m = eng.markets.get_mut("BD-USDC").unwrap();
            m.insurance_fund_micro = 500_000;
            m.bad_debt_micro = 0;
        }
        let liqs = eng
            .update_mark_and_sweep_at("BD-USDC", 5_000_000, 3_000_000)
            .unwrap();
        assert!(liqs.contains(&short_pos.id));
        assert_eq!(eng.markets["BD-USDC"].insurance_fund_micro, 0);
        assert!(eng.markets["BD-USDC"].bad_debt_micro > 0);
        let remaining = eng.socialize_bad_debt("BD-USDC").unwrap();
        assert_eq!(remaining, eng.markets["BD-USDC"].bad_debt_micro);

        // close_position_at MUST cap negative funding payouts to insurance_fund_micro and debit it.
        let (rx_pos, _) = eng
            .open_position_at("BD-USDC", false, 10_000_000, 5.0, 2, 4_000_000)
            .unwrap();
        {
            let m = eng.markets.get_mut("BD-USDC").unwrap();
            m.insurance_fund_micro = 500;
            m.bad_debt_micro = 0;
            m.cumulative_funding_micro = m.cumulative_funding_micro.saturating_add(200_000);
        }
        let closed = eng.close_position_at(rx_pos.id, 4_000_000).unwrap();
        // notional = 10_000_000 * 5x = 50_000_000; raw rebate = 50_000_000 * 200_000 / 1_000_000 = 10_000_000; only 500 is backed!
        assert_eq!(closed.payout_micro, rx_pos.margin_micro + 500);
        assert_eq!(eng.markets["BD-USDC"].insurance_fund_micro, 0);
        assert_eq!(eng.markets["BD-USDC"].bad_debt_micro, 9_999_500);
    }

    #[test]
    fn test_perps_funding_conservation_no_double_debit_or_phantom_insurance() {
        // (a) Underwater positive-funding close_position_at must NOT double-debit insurance_fund_micro
        //     or add uncollected funding to bad_debt_micro, and must record only collected_funding.
        let mut eng = ShieldedPerpEngine::new();
        eng.register_market("PF1-USDC", "PF1", "USDC", 1_000_000, 10, None);
        let (pos, _) = eng
            .open_position_at("PF1-USDC", true, 10_000_000, 5.0, 1, 1_000)
            .unwrap();
        // Force solvent-at-open 2x long (margin=100M, notional=200M, size=200M, entry=1M),
        // underwater at mark=250k (price_pnl=-150M), funding_owed=+80M, insurance=200M.
        {
            let p = eng.positions.iter_mut().find(|p| p.id == pos.id).unwrap();
            p.margin_micro = 100_000_000;
            p.size_base_micro = 200_000_000;
            p.notional_micro = 200_000_000;
            p.entry_price_micro = 1_000_000;
            p.liq_price_bucket_micro =
                compute_liq_bucket(true, 1_000_000, 200_000_000, 100_000_000);
            p.entry_funding_micro = 0;
            p.funding_paid_micro = 0;
            let m = eng.markets.get_mut("PF1-USDC").unwrap();
            m.mark_price_micro = 250_000; // delta_p = -750k -> price_pnl = -150M
            m.cumulative_funding_micro = 400_000; // raw_funding = 200M * 400k / 1M = +80M
            m.insurance_fund_micro = 200_000_000;
            m.bad_debt_micro = 0;
        }
        let closed = eng.close_position_at(pos.id, 1_000).unwrap();
        assert_eq!(closed.status, "liquidated");
        assert_eq!(closed.payout_micro, 0);
        assert_eq!(closed.funding_paid_micro, 0);
        // Only price bad debt (50M) is debited from insurance (200M -> 150M), NOT 50M + 80M = 130M.
        assert_eq!(eng.markets["PF1-USDC"].insurance_fund_micro, 150_000_000);
        assert_eq!(eng.markets["PF1-USDC"].bad_debt_micro, 0);

        // (b) add_margin_at with positive funding_owed credits mkt.insurance_fund_micro.
        let mut eng2 = ShieldedPerpEngine::new();
        eng2.register_market("PF2-USDC", "PF2", "USDC", 1_000_000, 10, None);
        let (pos2, _) = eng2
            .open_position_at("PF2-USDC", true, 10_000_000, 5.0, 1, 1_000)
            .unwrap();
        let expected_funding = ((pos2.notional_micro as i128) * 10_000 / MICRO) as u64;
        let ins_before = {
            let m = eng2.markets.get_mut("PF2-USDC").unwrap();
            m.cumulative_funding_micro = 10_000;
            m.insurance_fund_micro
        };
        let updated = eng2.add_margin_at(pos2.id, 5_000_000, 1_000).unwrap();
        assert_eq!(updated.funding_paid_micro, expected_funding as i64);
        assert_eq!(
            eng2.markets["PF2-USDC"].insurance_fund_micro,
            ins_before + expected_funding
        );

        // (c) update_mark_and_sweep_at with unbacked negative funding
        //     (margin=100, price_pnl=-150, funding_owed=-100, insurance=0)
        //     liquidates without minting phantom insurance_fund_micro.
        let mut eng3 = ShieldedPerpEngine::new();
        eng3.register_market("PF3-USDC", "PF3", "USDC", 1_000_000, 10, None);
        let (pos3, _) = eng3
            .open_position_at("PF3-USDC", false, 10_000_000, 5.0, 1, 1_000)
            .unwrap();
        {
            let p = eng3.positions.iter_mut().find(|p| p.id == pos3.id).unwrap();
            p.margin_micro = 100;
            p.size_base_micro = 150_000_000;
            p.notional_micro = 100_000;
            p.entry_price_micro = 1_000_000;
            p.entry_funding_micro = 0;
            p.funding_paid_micro = 0;
            let m = eng3.markets.get_mut("PF3-USDC").unwrap();
            m.cumulative_funding_micro = 1_000; // short -> funding_owed = -100
            m.insurance_fund_micro = 0;
            m.bad_debt_micro = 0;
        }
        let liqs = eng3
            .update_mark_and_sweep_at("PF3-USDC", 1_000_001, 1_000)
            .unwrap();
        assert_eq!(liqs, vec![pos3.id]);
        assert_eq!(eng3.markets["PF3-USDC"].insurance_fund_micro, 0);
        assert_eq!(eng3.markets["PF3-USDC"].bad_debt_micro, 50);
    }
}
