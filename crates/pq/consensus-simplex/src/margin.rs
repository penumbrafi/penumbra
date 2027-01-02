//! 100% Solvent Isolated Spot Margin & Per-Validator Loop-Staking Engine
//! backed by a Lending Orderbook (Bitfinex / Morpho style) + 1-Click Atomic Flash-Loop
//! with real Ligerito HVZK vault solvency proofs.
//!
//! Solvency invariants:
//! 1. Zero synthetic PnL & zero ADL: every leveraged Long or Short borrows real spot
//!    liquidity from posted `LendingOffer`s and holds real spot collateral.
//! 2. Hard liquidity bound: `sum(borrowed) <= sum(offer.available + offer.lent)` per pair.
//! 3. Lender sovereignty: each lender sets their own `min_apr_bps`, `max_leverage_x`,
//!    `term_days`, and accepted collateral asset.
//! 4. Validator Loop-Staking (`delUM_v / UM`): zero market price volatility; with
//!    Penumbra's max double-sign slash of 10% (and instant unbonding on tombstone),
//!    LTV <= 85% (~6.5x max) is mathematically immune to slashing bad debt.

use std::collections::{BTreeMap, VecDeque};
use std::time::Instant;

use ligerito::AdmissionPolicy;
use penumbra_pq_pool::blake3_hash;
use penumbra_pq_pool::r1cs_proof::R1csProof;
use penumbra_pq_pool::vault_circuit::{
    prove_vault_solvency_with_policy, vault_commitment, vault_terms_hash,
    verify_vault_solvency_with_policy, VaultSolvencyPublic, VaultSolvencyWitness,
};
use rand::rngs::OsRng;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use thiserror::Error;

const MICRO: u128 = 1_000_000;
const BPS: u128 = 10_000;
const BLOCKS_PER_YEAR: u128 = 15_768_000; // 2s blocks

#[derive(Debug, Error)]
pub enum MarginError {
    #[error("unknown market: {0}")]
    UnknownMarket(String),
    #[error("unknown lending offer #{0}")]
    UnknownOffer(u64),
    #[error("unknown margin position #{0}")]
    UnknownPosition(u64),
    #[error("position #{0} is already closed")]
    AlreadyClosed(u64),
    #[error("amount must be greater than zero")]
    ZeroAmount,
    #[error("leverage {requested:.2}x exceeds market cap {max:.1}x")]
    LeverageTooHigh { requested: f64, max: f64 },
    #[error("insufficient matching lender offers: need {needed_micro} micro {asset}, available {available_micro} at <= {max_apr_bps} bps APR and >= {leverage_x:.1}x")]
    InsufficientLenderLiquidity {
        asset: String,
        needed_micro: u64,
        available_micro: u64,
        max_apr_bps: u32,
        leverage_x: f64,
    },
    #[error("validator {0} is ineligible for loop-staking (commission cap or uptime breach)")]
    ValidatorIneligible(String),
    #[error("lending offer #{0} still has active borrowed funds; cancel idle portion only")]
    OfferInUse(u64),
    #[error("position #{0} has no active margin-call challenge")]
    NoActiveChallenge(u64),
    #[error("margin-call challenge on position #{position_id} expired at height {deadline_height} (current {current_height})")]
    ChallengeExpired {
        position_id: u64,
        deadline_height: u64,
        current_height: u64,
    },
    #[error("position #{position_id} is insolvent at mark {mark_price_micro} (liq {liq_price_micro})")]
    PositionInsolvent {
        position_id: u64,
        mark_price_micro: u64,
        liq_price_micro: u64,
    },
    #[error("unauthorized challenger '{challenger}' for position #{position_id}")]
    UnauthorizedChallenger {
        position_id: u64,
        challenger: String,
    },
    #[error("position #{0} has no active Dutch liquidation auction")]
    NoActiveAuction(u64),
    #[error("client-side Ligerito R1CS solvency proof rejected: {0}")]
    InvalidProof(String),
    #[error("Ligerito vault solvency proof failed: {0}")]
    ProofError(String),
}

/// Active descending-price Partial Dutch Auction for a challenged/breached margin vault.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DutchAuctionState {
    pub auction_id: u64,
    pub start_height: u64,
    pub duration_blocks: u64,
    pub start_discount_bps: u32,
    pub max_discount_bps: u32,
    pub debt_remaining_micro: u64,
    pub collateral_remaining_micro: u64,
    pub bids_filled: u64,
}

impl DutchAuctionState {
    pub fn current_discount_bps(&self, current_height: u64) -> u32 {
        let elapsed = current_height.saturating_sub(self.start_height);
        let dur = self.duration_blocks.max(1);
        let span = self.max_discount_bps.saturating_sub(self.start_discount_bps) as u128;
        let step = span.saturating_mul(elapsed.min(dur) as u128) / (dur as u128);
        self.start_discount_bps.saturating_add(step as u32)
    }

    pub fn is_expired(&self, current_height: u64) -> bool {
        current_height > self.start_height.saturating_add(self.duration_blocks)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuctionFillResult {
    pub auction_id: u64,
    pub position_id: u64,
    pub keeper_label: String,
    pub discount_bps: u32,
    pub repaid_debt_micro: u64,
    pub collateral_seized_micro: u64,
    pub remaining_debt_micro: u64,
    pub restored_open: bool,
    pub vault_status: String,
}

/// Active lender margin-call challenge requiring a fresh 1-bit Ligerito HVZK solvency proof.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MarginCallChallenge {
    pub challenge_id: u64,
    pub challenger_label: String,
    pub challenge_height: u64,
    pub deadline_height: u64,
    pub challenge_mark_price_micro: u64,
}

/// Lender-posted offer in the isolated Lending Orderbook.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LendingOffer {
    pub offer_id: u64,
    pub market_id: String,
    pub lender_label: String,
    /// Asset being lent (`USDC` funds Longs; `UM`/`BTC.test`/`TAZ` funds Shorts; `UM` funds Loop-Stake).
    pub lend_asset: String,
    /// Collateral asset accepted by this lender.
    pub collateral_asset: String,
    /// Idle lendable balance (micro units of `lend_asset`).
    pub available_micro: u64,
    /// Currently lent out to active vaults (micro units of `lend_asset`).
    pub lent_micro: u64,
    /// Interest already repaid to this lender (micro units of `lend_asset`).
    pub interest_earned_micro: u64,
    /// Minimum annualized rate demanded by this lender in bps (e.g. 500 = 5.00% APR).
    pub min_apr_bps: u32,
    /// Maximum leverage this lender permits borrowers to take (e.g. 3.0 -> 66.7% LTV, 6.0 -> 83.3% LTV).
    pub max_leverage_x: f64,
    /// 0 = open-term (auto-refinances on recall), >0 = fixed term in days.
    pub term_days: u32,
    pub created_height: u64,
    pub active: bool,
    #[serde(default)]
    pub cancelled: bool,
}

/// Isolated Spot Margin or Per-Validator Loop-Stake Market.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MarginMarket {
    pub market_id: String,
    pub base_symbol: String,
    pub quote_symbol: String,
    /// Spot mark price (volume-weighted winsorized TWAP) in micro-quote per 1 base.
    pub mark_price_micro: u64,
    #[serde(default)]
    pub spot_price_micro: u64,
    #[serde(default)]
    pub band_low_micro: u64,
    #[serde(default)]
    pub band_high_micro: u64,
    /// Hard depth-capped leverage ceiling (e.g. 3-5x for spot margin, 6.5x for validator loop-stake).
    pub max_leverage_x: f64,
    /// Maintenance collateral ratio in bps (e.g. 10800 = 108%, or 10500 for loop-stake).
    pub maintenance_ratio_bps: u32,
    /// Isolated per-pair reserve buffer funded by 10% of borrow interest.
    pub reserve_buffer_micro: u64,
    pub total_volume_micro: u64,
    pub open_positions: usize,
    #[serde(default)]
    pub liquidations_count: u64,
    #[serde(default)]
    pub challenges_count: u64,
    #[serde(default)]
    pub solvency_proofs_count: u64,
    #[serde(default)]
    pub auctions_started: u64,
    #[serde(default)]
    pub auction_bids_filled: u64,
    #[serde(default)]
    pub in_kind_liquidations_count: u64,
    #[serde(skip)]
    pub price_window: VecDeque<(u64, u64)>,
    #[serde(default)]
    pub block_anchor_height: u64,
    #[serde(default)]
    pub block_anchor_price_micro: u64,
    pub syndicate_token_id: Option<String>,
    /// True for `delUM_v / UM` per-validator loop-staking markets.
    pub is_loop_stake: bool,
    pub validator_name: Option<String>,
    /// Validator net staking APY in bps (e.g. 980 = 9.80%).
    pub staking_apy_bps: u32,
    /// Validator commission in bps (e.g. 500 = 5%).
    pub commission_bps: u32,
    /// Validator committed max commission cap in bps (e.g. 1000 = 10%).
    pub commission_cap_bps: u32,
    /// Validator recent uptime in bps (e.g. 9985 = 99.85%).
    pub uptime_bps: u32,
    /// Validator instant-exit `delUM_v / UM` DEX liquidity depth (micro UM).
    pub dex_exit_liquidity_micro: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MatchedLoanSlice {
    pub offer_id: u64,
    pub lender_label: String,
    pub principal_micro: u64,
    #[serde(default)]
    pub accrued_interest_micro: u64,
    /// Portion of `principal_micro` that came from previously folded accrued interest
    /// (not included in `offer.lent_micro`).
    #[serde(default)]
    pub folded_interest_micro: u64,
    pub apr_bps: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MarginVaultPosition {
    pub id: u64,
    pub market_id: String,
    pub is_long: bool,
    pub is_loop_stake: bool,
    pub owner_label: String,
    pub vault_commitment: String,
    /// Real spot collateral held inside the vault (base for Long/Loop-Stake, quote for Short).
    pub collateral_asset: String,
    pub collateral_amount_micro: u64,
    /// Real borrowed asset owed to matched lenders (quote for Long/Loop-Stake, base for Short).
    pub debt_asset: String,
    pub debt_principal_micro: u64,
    pub accrued_interest_micro: u64,
    /// Trader's initial equity posted in quote units (or UM for loop-stake).
    pub margin_micro: u64,
    /// Total spot exposure in quote units (or UM for loop-stake).
    pub notional_micro: u64,
    pub entry_price_micro: u64,
    pub leverage_x: f64,
    pub blended_apr_bps: u32,
    pub liq_price_micro: u64,
    #[serde(default)]
    pub coarse_liq_bucket_micro: u64,
    #[serde(default)]
    pub active_challenge: Option<MarginCallChallenge>,
    #[serde(default)]
    pub solvency_responses: u64,
    #[serde(default)]
    pub last_solvency_height: u64,
    #[serde(default)]
    pub terms_hash: String,
    #[serde(default)]
    pub r1cs_vault_cm: String,
    #[serde(default)]
    pub encrypted_terms_hex: Option<String>,
    #[serde(default)]
    pub auction: Option<DutchAuctionState>,
    #[serde(default)]
    pub settlement_mode: String,
    pub matched_loans: Vec<MatchedLoanSlice>,
    pub opened_height: u64,
    #[serde(default)]
    pub interest_settled_height: u64,
    pub status: String, // "open" | "closed" | "liquidated"
    pub realized_pnl_micro: i64,
    pub payout_micro: u64,
    pub proof_verified: bool,
    pub proof_bytes: usize,
    pub prove_ms: f64,
    pub verify_ms: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MarketLiquiditySummary {
    pub market_id: String,
    pub long_lend_available_micro: u64,
    pub long_best_apr_bps: Option<u32>,
    pub short_lend_available_micro: u64,
    pub short_best_apr_bps: Option<u32>,
    /// For loop-stake markets: net levered APY at 5x (`5 * staking_apy - 4 * best_borrow_apr`).
    pub est_loop_5x_apy_bps: Option<i32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MarginSnapshot {
    pub markets: Vec<MarginMarket>,
    pub liquidity: Vec<MarketLiquiditySummary>,
    pub offers: Vec<LendingOffer>,
    pub positions: Vec<MarginVaultPosition>,
    pub total_proofs_verified: u64,
    pub avg_prove_ms: f64,
    pub avg_verify_ms: f64,
}

#[derive(Clone, Debug)]
pub struct LendingMarginEngine {
    pub markets: BTreeMap<String, MarginMarket>,
    pub offers: Vec<LendingOffer>,
    pub positions: Vec<MarginVaultPosition>,
    next_offer_id: u64,
    next_position_id: u64,
    next_challenge_id: u64,
    next_auction_id: u64,
    pub total_proofs_verified: u64,
    total_prove_ms: f64,
    total_verify_ms: f64,
}

impl Default for LendingMarginEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl LendingMarginEngine {
    pub fn new() -> Self {
        let mut engine = Self {
            markets: BTreeMap::new(),
            offers: Vec::new(),
            positions: Vec::new(),
            next_offer_id: 1,
            next_position_id: 1,
            next_challenge_id: 1,
            next_auction_id: 1,
            total_proofs_verified: 0,
            total_prove_ms: 0.0,
            total_verify_ms: 0.0,
        };
        // Core isolated spot-margin pairs (max 3x leverage, zero ADL, spot-synced marks).
        engine.register_spot_market("BNB.test-USDC", "BNB.test", "USDC", 400_000_000, 3.0, None);
        engine.register_spot_market("ETH.sep-USDC", "ETH.sep", "USDC", 100_000_000, 3.0, None);
        engine.register_spot_market("BTC.test-USDC", "BTC.test", "USDC", 30_000_000, 3.0, None);
        engine.register_spot_market("INJ.test-USDC", "INJ.test", "USDC", 18_000_000, 3.0, None);
        engine.register_spot_market("UM-USDC", "UM", "USDC", 1_000_000, 3.0, None);
        engine.register_spot_market("PAS-USDC", "PAS", "USDC", 500_000, 3.0, None);
        engine.register_spot_market("TAZ-USDC", "TAZ", "USDC", 25_000_000, 3.0, None);
        engine
    }

    pub fn register_spot_market(
        &mut self,
        market_id: &str,
        base_symbol: &str,
        quote_symbol: &str,
        mark_price_micro: u64,
        max_leverage_x: f64,
        syndicate_token_id: Option<String>,
    ) {
        self.markets.insert(
            market_id.to_string(),
            MarginMarket {
                market_id: market_id.to_string(),
                base_symbol: base_symbol.to_string(),
                quote_symbol: quote_symbol.to_string(),
                mark_price_micro: mark_price_micro.max(1),
                spot_price_micro: mark_price_micro.max(1),
                band_low_micro: mark_price_micro.max(1),
                band_high_micro: mark_price_micro.max(1),
                max_leverage_x: max_leverage_x.clamp(1.0, 3.0),
                maintenance_ratio_bps: 10_800, // 108% collateral/debt
                reserve_buffer_micro: 0,
                total_volume_micro: 0,
                open_positions: 0,
                liquidations_count: 0,
                challenges_count: 0,
                solvency_proofs_count: 0,
                auctions_started: 0,
                auction_bids_filled: 0,
                in_kind_liquidations_count: 0,
                price_window: VecDeque::new(),
                block_anchor_height: 0,
                block_anchor_price_micro: mark_price_micro.max(1),
                syndicate_token_id,
                is_loop_stake: false,
                validator_name: None,
                staking_apy_bps: 0,
                commission_bps: 0,
                commission_cap_bps: 0,
                uptime_bps: 10_000,
                dex_exit_liquidity_micro: 0,
            },
        );
    }

    /// Register a Per-Validator `delUM_v / UM` Loop-Staking market.
    /// Hard solvency invariant: Penumbra max misbehavior slash = 10% (and instant unbond),
    /// so max_leverage_x <= 6.5x (<= 84.6% LTV) leaves >= 5.4% equity buffer even under max slash.
    #[allow(clippy::too_many_arguments)]
    pub fn register_validator_loop_market(
        &mut self,
        validator_slug: &str,
        validator_name: &str,
        exchange_rate_micro: u64,
        base_staking_apy_bps: u32,
        commission_bps: u32,
        commission_cap_bps: u32,
        uptime_bps: u32,
        dex_exit_liquidity_micro: u64,
    ) {
        let base_sym = format!("delUM_{validator_slug}");
        let market_id = format!("{base_sym}-UM");
        let net_apy = ((base_staking_apy_bps as u128)
            .saturating_mul(BPS.saturating_sub(commission_bps as u128))
            / BPS) as u32;
        self.markets.insert(
            market_id.clone(),
            MarginMarket {
                market_id,
                base_symbol: base_sym,
                quote_symbol: "UM".to_string(),
                mark_price_micro: exchange_rate_micro.max(1_000_000),
                spot_price_micro: exchange_rate_micro.max(1_000_000),
                band_low_micro: exchange_rate_micro.max(1_000_000),
                band_high_micro: exchange_rate_micro.max(1_000_000),
                max_leverage_x: 3.0, // capped at 3x max leverage across all markets
                maintenance_ratio_bps: 10_500,
                reserve_buffer_micro: 0,
                total_volume_micro: 0,
                open_positions: 0,
                liquidations_count: 0,
                challenges_count: 0,
                solvency_proofs_count: 0,
                auctions_started: 0,
                auction_bids_filled: 0,
                in_kind_liquidations_count: 0,
                price_window: VecDeque::new(),
                block_anchor_height: 0,
                block_anchor_price_micro: exchange_rate_micro.max(1_000_000),
                syndicate_token_id: None,
                is_loop_stake: true,
                validator_name: Some(validator_name.to_string()),
                staking_apy_bps: net_apy,
                commission_bps,
                commission_cap_bps,
                uptime_bps,
                dex_exit_liquidity_micro,
            },
        );
    }

    pub fn update_mark_price(&mut self, market_id: &str, mark_price_micro: u64) {
        if let Some(m) = self.markets.get_mut(market_id) {
            if mark_price_micro > 0 {
                m.mark_price_micro = mark_price_micro;
                m.spot_price_micro = mark_price_micro;
                m.band_low_micro = mark_price_micro;
                m.band_high_micro = mark_price_micro;
                m.block_anchor_price_micro = mark_price_micro;
                m.block_anchor_height = 0;
                m.price_window.clear();
            }
        }
    }

    /// Record a direct spot DEX fill and recompute the manipulation-cost-bounded
    /// volume-weighted winsorized TWAP over the last 20 fills.
    /// Any single print deviating >15% from prior mark with tiny volume (<5% of window)
    /// is winsorized to ±15% so a single-block thin-book wick cannot spike mark price.
    pub fn update_spot_execution(
        &mut self,
        market_id: &str,
        price_micro: u64,
        quote_vol_micro: u64,
    ) {
        self.update_spot_execution_at_height(market_id, price_micro, quote_vol_micro, 0);
    }

    pub fn update_spot_execution_at_height(
        &mut self,
        market_id: &str,
        price_micro: u64,
        quote_vol_micro: u64,
        height: u64,
    ) {
        let Some(m) = self.markets.get_mut(market_id) else {
            return;
        };
        if price_micro == 0 {
            return;
        }
        const MIN_TWAP_PRINT_QUOTE_MICRO: u64 = 10_000;
        if quote_vol_micro < MIN_TWAP_PRINT_QUOTE_MICRO {
            return;
        }
        // Snapshot a per-block mark anchor so N wash trades within the same block cannot
        // compound ±15% into 1.15^N. Never allow an unheighted (height == 0) call to
        // reset the per-block winsorization anchor after initialization, which would
        // permit 1.15^N single-block compounding.
        let effective_height = if height == 0 { m.block_anchor_height } else { height };
        if m.block_anchor_price_micro == 0
            || (effective_height != 0 && effective_height != m.block_anchor_height)
        {
            m.block_anchor_height = effective_height;
            m.block_anchor_price_micro = m.mark_price_micro.max(1);
        }
        let ref_mark = m.block_anchor_price_micro.max(1) as u128;
        let low_cap = (ref_mark.saturating_mul(85) / 100).max(1);
        let high_cap = ref_mark.saturating_mul(115) / 100;
        let w_incoming = (price_micro as u128)
            .clamp(low_cap, high_cap)
            .min(u64::MAX as u128) as u64;
        let vol = quote_vol_micro.max(1);
        m.spot_price_micro = price_micro;
        if m.price_window.len() >= 20 {
            let total_vol: u128 = m.price_window.iter().map(|&(_, v)| v as u128).sum();
            let avg_vol = total_vol / (m.price_window.len() as u128);
            if (vol as u128) < avg_vol / 100 {
                // Debit front slot volume 1:1 with incoming sub-1% print instead of merging
                // into the back slot (prevents un-winsorized blend amplification and avg_vol ratchet).
                let evict_front = if let Some(front) = m.price_window.front_mut() {
                    front.1 = front.1.saturating_sub(vol);
                    front.1 == 0
                } else {
                    false
                };
                if evict_front {
                    m.price_window.pop_front();
                    m.price_window.push_back((w_incoming, vol));
                }
            } else {
                m.price_window.push_back((w_incoming, vol));
                while m.price_window.len() > 20 {
                    m.price_window.pop_front();
                }
            }
        } else {
            m.price_window.push_back((w_incoming, vol));
        }

        let mut weighted_sum: u128 = 0;
        let mut band_lo = u64::MAX;
        let mut band_hi = 0u64;
        let mut used_vol: u128 = 0;
        for &(px, v) in &m.price_window {
            let v128 = v as u128;
            // Winsorize every print into ±15% of the block anchor mark.
            let w_px = if (px as u128) < low_cap {
                low_cap.max(1) as u64
            } else if (px as u128) > high_cap {
                high_cap.min(u64::MAX as u128) as u64
            } else {
                px
            };
            weighted_sum = weighted_sum.saturating_add((w_px as u128).saturating_mul(v128));
            used_vol = used_vol.saturating_add(v128);
            if w_px < band_lo {
                band_lo = w_px;
            }
            if w_px > band_hi {
                band_hi = w_px;
            }
        }
        if used_vol > 0 {
            m.mark_price_micro = (weighted_sum / used_vol).max(1) as u64;
            m.band_low_micro = band_lo.min(m.mark_price_micro);
            m.band_high_micro = band_hi.max(m.mark_price_micro);
        }
    }

    /// Post a real Lending Offer into the isolated market's Lending Orderbook.
    #[allow(clippy::too_many_arguments)]
    pub fn post_offer(
        &mut self,
        market_id: &str,
        lender_label: String,
        lend_asset: String,
        amount_micro: u64,
        min_apr_bps: u32,
        max_leverage_x: f64,
        term_days: u32,
        height: u64,
    ) -> Result<LendingOffer, MarginError> {
        if amount_micro == 0 {
            return Err(MarginError::ZeroAmount);
        }
        if !max_leverage_x.is_finite() || max_leverage_x < 1.0 {
            return Err(MarginError::LeverageTooHigh {
                requested: max_leverage_x,
                max: 3.0,
            });
        }
        // Minimal economic kernel: allow permissionless P2P pair creation without governance!
        if !self.markets.contains_key(market_id) {
            let valid_sym = |s: &str| {
                !s.is_empty()
                    && s.len() <= 24
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
            };
            if let Some((base, quote)) = market_id.split_once('-') {
                if valid_sym(base)
                    && valid_sym(quote)
                    && !quote.contains('-')
                    && (lend_asset.eq_ignore_ascii_case(base)
                        || lend_asset.eq_ignore_ascii_case(quote))
                {
                    self.register_spot_market(
                        market_id,
                        base,
                        quote,
                        1_000_000,
                        max_leverage_x.clamp(1.1, 3.0),
                        None,
                    );
                }
            }
        }
        let mkt = self
            .markets
            .get(market_id)
            .ok_or_else(|| MarginError::UnknownMarket(market_id.to_string()))?;
        let is_quote_lend = lend_asset.eq_ignore_ascii_case(&mkt.quote_symbol);
        let is_base_lend = lend_asset.eq_ignore_ascii_case(&mkt.base_symbol);
        if !is_quote_lend && !is_base_lend {
            return Err(MarginError::InvalidProof(format!(
                "unrecognized lend_asset '{lend_asset}' for market '{}'",
                mkt.market_id
            )));
        }
        let collateral_asset = if is_quote_lend {
            mkt.base_symbol.clone()
        } else {
            mkt.quote_symbol.clone()
        };
        if !max_leverage_x.is_finite() || max_leverage_x < 1.0 {
            return Err(MarginError::LeverageTooHigh {
                requested: max_leverage_x,
                max: mkt.max_leverage_x,
            });
        }
        let offer = LendingOffer {
            offer_id: self.next_offer_id,
            market_id: mkt.market_id.clone(),
            lender_label: if lender_label.trim().is_empty() {
                "lender".to_string()
            } else {
                lender_label.trim().to_string()
            },
            lend_asset: if is_quote_lend {
                mkt.quote_symbol.clone()
            } else {
                mkt.base_symbol.clone()
            },
            collateral_asset,
            available_micro: amount_micro,
            lent_micro: 0,
            interest_earned_micro: 0,
            min_apr_bps: min_apr_bps.min(20_000),
            max_leverage_x: max_leverage_x.clamp(1.1, mkt.max_leverage_x),
            term_days,
            created_height: height,
            active: true,
            cancelled: false,
        };
        self.next_offer_id += 1;
        self.offers.push(offer.clone());
        Ok(offer)
    }

    /// Cancel idle portion of a lending offer.
    pub fn cancel_offer(&mut self, offer_id: u64) -> Result<LendingOffer, MarginError> {
        let offer = self
            .offers
            .iter_mut()
            .find(|o| o.offer_id == offer_id)
            .ok_or(MarginError::UnknownOffer(offer_id))?;
        if offer.available_micro == 0 && offer.lent_micro > 0 {
            return Err(MarginError::OfferInUse(offer_id));
        }
        offer.available_micro = 0;
        offer.cancelled = true;
        if offer.lent_micro == 0 {
            offer.active = false;
        }
        Ok(offer.clone())
    }

    /// 1-Click Atomic Flash-Looped Spot Margin / Validator Loop-Stake Open!
    /// Sweeps cheapest qualifying lender offers (`min_apr_bps <= max_apr_bps` and
    /// `max_leverage_x >= leverage_x`), borrows real spot liquidity, executes the spot
    /// conversion at mark price, and proves vault solvency with Ligerito HVZK.
    #[allow(clippy::too_many_arguments)]
    pub fn open_margin(
        &mut self,
        market_id: &str,
        is_long: bool,
        margin_micro: u64,
        leverage_x: f64,
        max_apr_bps: u32,
        owner_label: String,
        height: u64,
    ) -> Result<(MarginVaultPosition, Option<(String, u64)>), MarginError> {
        if margin_micro == 0 {
            return Err(MarginError::ZeroAmount);
        }
        let mkt = self
            .markets
            .get(market_id)
            .ok_or_else(|| MarginError::UnknownMarket(market_id.to_string()))?
            .clone();

        if mkt.is_loop_stake {
            if !is_long {
                return Err(MarginError::LeverageTooHigh {
                    requested: leverage_x,
                    max: 1.0,
                });
            }
            if mkt.commission_bps > mkt.commission_cap_bps || mkt.uptime_bps < 9_500 {
                return Err(MarginError::ValidatorIneligible(mkt.market_id.clone()));
            }
        }

        if !leverage_x.is_finite() || leverage_x < 1.0 {
            return Err(MarginError::LeverageTooHigh {
                requested: leverage_x,
                max: mkt.max_leverage_x,
            });
        }
        let lev = leverage_x;
        if !lev.is_finite() || lev < 1.0 || lev > mkt.max_leverage_x {
            return Err(MarginError::LeverageTooHigh {
                requested: lev,
                max: mkt.max_leverage_x,
            });
        }

        // Deduct the 0.10% routing fee from margin_micro BEFORE sizing notional/collateral
        // so reserve_buffer_micro and storefront revenue are backed by real posted margin.
        let lev_bps = (lev * 10_000.0).floor() as u128;
        let gross_notional_u128 = (margin_micro as u128)
            .checked_mul(lev_bps)
            .map(|v| v / 10_000)
            .ok_or_else(|| MarginError::ProofError("notional overflow".into()))?;
        let fee_micro = ((gross_notional_u128) * 10 / BPS) as u64; // 0.10% spot swap/routing fee
        if margin_micro <= fee_micro {
            return Err(MarginError::ZeroAmount);
        }
        let net_margin_micro = margin_micro - fee_micro;
        let notional_u128 = (net_margin_micro as u128)
            .checked_mul(lev_bps)
            .map(|v| v / 10_000)
            .ok_or_else(|| MarginError::ProofError("notional overflow".into()))?;
        if notional_u128 < net_margin_micro as u128 || notional_u128 > u64::MAX as u128 {
            return Err(MarginError::ProofError("notional overflow".into()));
        }
        let notional_micro = notional_u128 as u64;
        let borrow_quote_micro = notional_micro.saturating_sub(net_margin_micro);

        // Long / Loop-Stake borrows QUOTE (e.g. USDC or UM) to buy BASE (UM/BTC.test/delUM_v).
        // Short borrows BASE (e.g. UM/BTC.test) to sell for QUOTE (USDC).
        let (debt_asset, debt_needed_micro, collateral_asset, collateral_amount_micro) = if is_long {
            let base_bought_u128 = (notional_micro as u128)
                .checked_mul(MICRO)
                .ok_or_else(|| MarginError::ProofError("collateral overflow".into()))?
                / (mkt.mark_price_micro.max(1) as u128);
            if base_bought_u128 == 0 {
                return Err(MarginError::ProofError("order notional below 1 base unit".into()));
            }
            let base_bought = u64::try_from(base_bought_u128)
                .map_err(|_| MarginError::ProofError("collateral overflow".into()))?;
            (
                mkt.quote_symbol.clone(),
                borrow_quote_micro,
                mkt.base_symbol.clone(),
                base_bought,
            )
        } else {
            // Short: user posts `margin_micro` quote; borrows `notional` worth of base and sells for quote
            let base_borrowed_u128 = (notional_micro as u128)
                .checked_mul(MICRO)
                .ok_or_else(|| MarginError::ProofError("debt overflow".into()))?
                / (mkt.mark_price_micro.max(1) as u128);
            if base_borrowed_u128 == 0 {
                return Err(MarginError::ProofError("short notional below 1 base unit".into()));
            }
            let base_borrowed = u64::try_from(base_borrowed_u128)
                .map_err(|_| MarginError::ProofError("debt overflow".into()))?;
            let total_quote_locked = net_margin_micro
                .checked_add(notional_micro)
                .ok_or_else(|| MarginError::ProofError("collateral overflow".into()))?;
            (
                mkt.base_symbol.clone(),
                base_borrowed,
                mkt.quote_symbol.clone(),
                total_quote_locked,
            )
        };

        // Match cheapest qualifying lender offers (price-time priority)
        let mut candidate_indices: Vec<usize> = self
            .offers
            .iter()
            .enumerate()
            .filter(|(_, o)| {
                o.active
                    && !o.cancelled
                    && o.market_id == mkt.market_id
                    && o.lend_asset == debt_asset
                    && o.available_micro > 0
                    && o.max_leverage_x + 0.01 >= lev
                    && o.min_apr_bps <= max_apr_bps
            })
            .map(|(i, _)| i)
            .collect();
        candidate_indices.sort_by_key(|&i| (self.offers[i].min_apr_bps, self.offers[i].offer_id));

        let total_avail: u64 = candidate_indices
            .iter()
            .map(|&i| self.offers[i].available_micro)
            .fold(0u64, u64::saturating_add);

        if debt_needed_micro > 0 && total_avail < debt_needed_micro {
            return Err(MarginError::InsufficientLenderLiquidity {
                asset: debt_asset,
                needed_micro: debt_needed_micro,
                available_micro: total_avail,
                max_apr_bps,
                leverage_x: lev,
            });
        }

        // Read-only match pass: do NOT mutate `self.offers` or `self.next_position_id` until proof succeeds.
        let mut remaining = debt_needed_micro;
        let mut match_plan: Vec<(usize, u64)> = Vec::new();
        let mut matched_loans = Vec::new();
        let mut weighted_apr_sum: u128 = 0;

        for idx in candidate_indices {
            if remaining == 0 {
                break;
            }
            let take = self.offers[idx].available_micro.min(remaining);
            if take == 0 {
                continue;
            }
            weighted_apr_sum = weighted_apr_sum
                .saturating_add((take as u128).saturating_mul(self.offers[idx].min_apr_bps as u128));
            match_plan.push((idx, take));
            matched_loans.push(MatchedLoanSlice {
                offer_id: self.offers[idx].offer_id,
                lender_label: self.offers[idx].lender_label.clone(),
                principal_micro: take,
                accrued_interest_micro: 0,
                folded_interest_micro: 0,
                apr_bps: self.offers[idx].min_apr_bps,
            });
            remaining -= take;
        }

        let blended_apr_bps = if debt_needed_micro > 0 {
            (weighted_apr_sum / (debt_needed_micro as u128)) as u32
        } else {
            0
        };

        // Liquidation price where collateral_value == maintenance_ratio * debt_value
        let maint = (mkt.maintenance_ratio_bps as f64) / 10_000.0;
        let liq_price_micro = if debt_needed_micro == 0 {
            0
        } else if is_long {
            // collateral_base * P = maint * debt_quote => P = maint * debt_quote / collateral_base
            let p = maint * (debt_needed_micro as f64) * (MICRO as f64)
                / (collateral_amount_micro.max(1) as f64);
            p.max(1.0) as u64
        } else {
            // collateral_quote = maint * debt_base * P => P = collateral_quote / (maint * debt_base)
            let p = (collateral_amount_micro as f64) * (MICRO as f64)
                / (maint * (debt_needed_micro.max(1) as f64));
            p.max(1.0) as u64
        };

        // Prove vault solvency with Ligerito HVZK BEFORE committing any state mutations.
        let pos_id = self.next_position_id;

        let mut preimage = Vec::with_capacity(96);
        preimage.extend_from_slice(b"penumbra-2:isolated-margin-vault-v1");
        preimage.extend_from_slice(mkt.market_id.as_bytes());
        preimage.extend_from_slice(&pos_id.to_le_bytes());
        preimage.extend_from_slice(&collateral_amount_micro.to_le_bytes());
        preimage.extend_from_slice(&debt_needed_micro.to_le_bytes());
        preimage.extend_from_slice(&liq_price_micro.to_le_bytes());
        preimage.extend_from_slice(&height.to_le_bytes());
        let commit_bytes = blake3_hash(b"penumbra-2:isolated-margin-vault-v1", &preimage);
        let vault_commitment = hex::encode(commit_bytes);

        let (proof_bytes, prove_ms, verify_ms) = prove_and_verify_vault_solvency(
            collateral_amount_micro,
            debt_needed_micro,
            max_apr_bps,
            mkt.maintenance_ratio_bps,
            24,
            mkt.mark_price_micro,
            0,
            is_long,
        )?;

        // Commit all mutations atomically after proof verification succeeds.
        for (idx, take) in match_plan {
            self.offers[idx].available_micro -= take;
            self.offers[idx].lent_micro = self.offers[idx].lent_micro.saturating_add(take);
        }
        self.next_position_id += 1;
        self.total_proofs_verified += 1;
        self.total_prove_ms += prove_ms;
        self.total_verify_ms += verify_ms;

        let mut syndicate_fee = None;
        if let Some(m) = self.markets.get_mut(market_id) {
            m.total_volume_micro = m.total_volume_micro.saturating_add(notional_micro);
            m.open_positions += 1;
            m.reserve_buffer_micro = m.reserve_buffer_micro.saturating_add(fee_micro / 2);
            if let Some(ref tid) = m.syndicate_token_id {
                syndicate_fee = Some((tid.clone(), fee_micro / 2));
            }
        }

        let coarse_liq_bucket_micro = compute_coarse_liq_bucket(
            is_long,
            mkt.mark_price_micro,
            liq_price_micro,
        );

        let pos = MarginVaultPosition {
            id: pos_id,
            market_id: mkt.market_id,
            is_long,
            is_loop_stake: mkt.is_loop_stake,
            owner_label: if owner_label.trim().is_empty() {
                "trader".to_string()
            } else {
                owner_label.trim().to_string()
            },
            vault_commitment: vault_commitment.clone(),
            collateral_asset,
            collateral_amount_micro,
            debt_asset,
            debt_principal_micro: debt_needed_micro,
            accrued_interest_micro: 0,
            margin_micro,
            notional_micro,
            entry_price_micro: mkt.mark_price_micro,
            leverage_x: lev,
            blended_apr_bps,
            liq_price_micro,
            coarse_liq_bucket_micro,
            active_challenge: None,
            solvency_responses: 0,
            last_solvency_height: height,
            terms_hash: hex::encode(vault_terms_hash(blended_apr_bps, mkt.maintenance_ratio_bps, 24)),
            r1cs_vault_cm: vault_commitment.clone(),
            encrypted_terms_hex: None,
            auction: None,
            settlement_mode: String::new(),
            matched_loans,
            opened_height: height,
            interest_settled_height: height,
            status: "open".to_string(),
            realized_pnl_micro: 0,
            payout_micro: 0,
            proof_verified: true,
            proof_bytes,
            prove_ms,
            verify_ms,
        };
        self.positions.insert(0, pos.clone());
        Ok((pos, syndicate_fee))
    }

    /// Add extra collateral to an open vault (lowers leverage & pushes liquidation price safer).
    pub fn add_collateral(
        &mut self,
        position_id: u64,
        added_quote_micro: u64,
    ) -> Result<MarginVaultPosition, MarginError> {
        if added_quote_micro == 0 {
            return Err(MarginError::ZeroAmount);
        }
        let pos = self
            .positions
            .iter_mut()
            .find(|p| p.id == position_id)
            .ok_or(MarginError::UnknownPosition(position_id))?;
        if pos.status != "open" {
            return Err(MarginError::AlreadyClosed(position_id));
        }
        if pos.active_challenge.is_some() {
            return Err(MarginError::InvalidProof(
                "cannot add collateral while a margin-call challenge is active".into(),
            ));
        }
        if pos.auction.is_some() {
            return Err(MarginError::InvalidProof(
                "cannot add collateral while a liquidation auction is active".into(),
            ));
        }
        let mkt = self
            .markets
            .get(&pos.market_id)
            .ok_or_else(|| MarginError::UnknownMarket(pos.market_id.clone()))?
            .clone();

        pos.margin_micro = pos.margin_micro.saturating_add(added_quote_micro);
        if pos.is_long {
            let extra_base = ((added_quote_micro as u128) * MICRO
                / (mkt.mark_price_micro.max(1) as u128)) as u64;
            pos.collateral_amount_micro = pos.collateral_amount_micro.saturating_add(extra_base);
        } else {
            pos.collateral_amount_micro = pos
                .collateral_amount_micro
                .saturating_add(added_quote_micro);
        }
        pos.leverage_x = (pos.notional_micro as f64) / (pos.margin_micro.max(1) as f64);

        let maint = (mkt.maintenance_ratio_bps as f64) / 10_000.0;
        if pos.debt_principal_micro > 0 {
            pos.liq_price_micro = if pos.is_long {
                (maint * (pos.debt_principal_micro as f64) * (MICRO as f64)
                    / (pos.collateral_amount_micro.max(1) as f64))
                    .max(1.0) as u64
            } else {
                ((pos.collateral_amount_micro as f64) * (MICRO as f64)
                    / (maint * (pos.debt_principal_micro.max(1) as f64)))
                    .max(1.0) as u64
            };
            pos.coarse_liq_bucket_micro = compute_coarse_liq_bucket(
                pos.is_long,
                pos.entry_price_micro,
                pos.liq_price_micro,
            );
        }
        // Collateral mutated -> reset Vision-4 commitment slot to BLAKE3 placeholder so stale
        // proofs are rejected and the borrower can re-bind canonically for the new collateral.
        pos.r1cs_vault_cm = pos.vault_commitment.clone();
        Ok(pos.clone())
    }

    /// Register a client-computed Vision-4 R1CS commitment `(vault_cm, terms_hash)` on an open
    /// vault (only allowed before any challenge is active, write-once once set, and rejects
    /// malformed hex instead of silently ignoring it).
    pub fn set_vault_r1cs_commitment(
        &mut self,
        position_id: u64,
        vault_cm_hex: String,
        terms_hash_hex: String,
    ) -> Result<(), MarginError> {
        let cm_trimmed = vault_cm_hex.trim();
        let th_trimmed = terms_hash_hex.trim();
        if hex::decode(cm_trimmed).map(|b| b.len() != 32).unwrap_or(true)
            || hex::decode(th_trimmed).map(|b| b.len() != 32).unwrap_or(true)
        {
            return Err(MarginError::InvalidProof(
                "r1cs_vault_cm and terms_hash must be valid 32-byte hex strings".into(),
            ));
        }
        let pos = self
            .positions
            .iter_mut()
            .find(|p| p.id == position_id)
            .ok_or(MarginError::UnknownPosition(position_id))?;
        if pos.status != "open" {
            return Err(MarginError::AlreadyClosed(position_id));
        }
        if pos.active_challenge.is_some() {
            return Err(MarginError::InvalidProof(
                "cannot add collateral while a margin-call challenge is active".into(),
            ));
        }
        if pos.auction.is_some() {
            return Err(MarginError::InvalidProof(
                "cannot add collateral while a liquidation auction is active".into(),
            ));
        }
        if pos.active_challenge.is_some() {
            return Err(MarginError::InvalidProof(
                "cannot overwrite vault commitment while a margin-call challenge is active".into(),
            ));
        }
        if cm_trimmed.eq_ignore_ascii_case(pos.vault_commitment.trim()) {
            return Err(MarginError::InvalidProof(
                "r1cs_vault_cm cannot reuse the BLAKE3 vault_commitment placeholder".into(),
            ));
        }
        let already_locked = !pos.r1cs_vault_cm.trim().is_empty()
            && !pos
                .r1cs_vault_cm
                .trim()
                .eq_ignore_ascii_case(pos.vault_commitment.trim());
        if already_locked {
            return Err(MarginError::InvalidProof(
                "vault R1CS commitment and terms_hash are immutable once committed".into(),
            ));
        }
        pos.r1cs_vault_cm = cm_trimmed.to_ascii_lowercase();
        pos.terms_hash = th_trimmed.to_ascii_lowercase();
        Ok(())
    }

    /// Compute and bind a canonical Vision-4 `(vault_cm, terms_hash)` strictly from the vault's
    /// actual locked `(collateral_amount_micro, debt_principal_micro, blended_apr_bps, maint_bps, is_long)`.
    /// If the caller supplies `expected_cm_hex` / `expected_terms_hex`, they MUST match exactly.
    pub fn set_vault_r1cs_commitment_bound(
        &mut self,
        position_id: u64,
        r_vault: [u8; 32],
        window_blocks: u32,
        expected_cm_hex: Option<&str>,
        expected_terms_hex: Option<&str>,
    ) -> Result<(String, String), MarginError> {
        let pos_idx = self
            .positions
            .iter()
            .position(|p| p.id == position_id)
            .ok_or(MarginError::UnknownPosition(position_id))?;
        let market_id = self.positions[pos_idx].market_id.clone();
        let maint_bps = self
            .markets
            .get(&market_id)
            .ok_or_else(|| MarginError::UnknownMarket(market_id.clone()))?
            .maintenance_ratio_bps;
        if window_blocks == 0 || window_blocks > u16::MAX as u32 {
            return Err(MarginError::InvalidProof(
                "window_blocks must be within 1..=65535 for vault R1CS circuit".into(),
            ));
        }
        let pos = &self.positions[pos_idx];
        if pos.blended_apr_bps > u16::MAX as u32 || maint_bps > u16::MAX as u32 {
            return Err(MarginError::InvalidProof(
                "apr_bps and maint_bps must fit in u16 for vault R1CS circuit".into(),
            ));
        }
        let wit = penumbra_pq_pool::vault_circuit::VaultSolvencyWitness {
            collateral_micro: pos.collateral_amount_micro,
            debt_principal_micro: pos.debt_principal_micro,
            apr_bps: pos.blended_apr_bps,
            maint_bps,
            window_blocks,
            r_vault,
        };
        let cm_hex = hex::encode(penumbra_pq_pool::vault_circuit::vault_commitment(
            &wit,
            pos.is_long,
        ));
        let th_hex = hex::encode(vault_terms_hash(pos.blended_apr_bps, maint_bps, window_blocks));
        if let Some(exp_cm) = expected_cm_hex.map(str::trim).filter(|s| !s.is_empty()) {
            if !exp_cm.eq_ignore_ascii_case(&cm_hex) {
                return Err(MarginError::InvalidProof(
                    "supplied r1cs_vault_cm does not bind to locked vault parameters".into(),
                ));
            }
        }
        if let Some(exp_th) = expected_terms_hex.map(str::trim).filter(|s| !s.is_empty()) {
            if !exp_th.eq_ignore_ascii_case(&th_hex) {
                return Err(MarginError::InvalidProof(
                    "supplied terms_hash does not bind to matched loan terms".into(),
                ));
            }
        }
        self.set_vault_r1cs_commitment(position_id, cm_hex.clone(), th_hex.clone())?;
        Ok((cm_hex, th_hex))
    }

    /// Attach a `P2K2`-encrypted `MarginTermsEnvelope` bound to the vault's `terms_hash`
    /// so the matched lender can decrypt bilateral terms off-chain with zero plaintext leakage.
    pub fn set_encrypted_terms(
        &mut self,
        position_id: u64,
        encrypted_terms_hex: String,
    ) -> Result<(), MarginError> {
        let pos = self
            .positions
            .iter_mut()
            .find(|p| p.id == position_id)
            .ok_or(MarginError::UnknownPosition(position_id))?;
        let trimmed = encrypted_terms_hex.trim();
        let Ok(raw) = hex::decode(trimmed) else {
            return Err(MarginError::InvalidProof(
                "encrypted_terms_hex must be valid hex".into(),
            ));
        };
        if raw.len() > 8_192 || !raw.starts_with(&penumbra_pq_pool::MLKEM768_DIVERSIFIED_ENVELOPE_MAGIC) {
            return Err(MarginError::InvalidProof(
                "encrypted_terms_hex must be a bounded P2K2 ML-KEM-768 envelope".into(),
            ));
        }
        pos.encrypted_terms_hex = Some(trimmed.to_string());
        Ok(())
    }

    /// Lender margin-call challenge pinned to live TWAP mark price `P_H`.
    /// When `lender_offer_id` is supplied, validates that the offer actually funded this vault
    /// (prevents unauthorized third-party challenge griefing).
    pub fn challenge_position_as_lender(
        &mut self,
        position_id: u64,
        challenger_label: String,
        lender_offer_id: Option<u64>,
        current_height: u64,
        window_blocks: u64,
    ) -> Result<MarginVaultPosition, MarginError> {
        let pos_idx = self
            .positions
            .iter()
            .position(|p| p.id == position_id)
            .ok_or(MarginError::UnknownPosition(position_id))?;
        if self.positions[pos_idx].status != "open" {
            return Err(MarginError::AlreadyClosed(position_id));
        }
        if self.positions[pos_idx].debt_principal_micro == 0 {
            return Err(MarginError::NoActiveChallenge(position_id));
        }
        if let Some(oid) = lender_offer_id {
            if !self.positions[pos_idx].matched_loans.iter().any(|l| l.offer_id == oid) {
                return Err(MarginError::UnauthorizedChallenger {
                    position_id,
                    challenger: format!("offer#{oid}"),
                });
            }
        } else if !self.positions[pos_idx].matched_loans.is_empty() {
            let lbl = challenger_label.trim();
            if lbl.is_empty()
                || !self.positions[pos_idx]
                    .matched_loans
                    .iter()
                    .any(|l| l.lender_label == lbl)
            {
                return Err(MarginError::UnauthorizedChallenger {
                    position_id,
                    challenger: if lbl.is_empty() {
                        "<empty>".to_string()
                    } else {
                        lbl.to_string()
                    },
                });
            }
        }
        // Idempotent while an unexpired challenge is already active (prevents spam griefing).
        if let Some(ref existing) = self.positions[pos_idx].active_challenge {
            if current_height <= existing.deadline_height {
                return Ok(self.positions[pos_idx].clone());
            }
        }
        let market_id = self.positions[pos_idx].market_id.clone();
        let mark_price_micro = self
            .markets
            .get(&market_id)
            .ok_or_else(|| MarginError::UnknownMarket(market_id.clone()))?
            .mark_price_micro;
        let window = window_blocks.clamp(30, 1_200);
        let challenge_id = self.next_challenge_id;
        self.next_challenge_id += 1;
        let ch = MarginCallChallenge {
            challenge_id,
            challenger_label: if challenger_label.trim().is_empty() {
                "lender".to_string()
            } else {
                challenger_label.trim().to_string()
            },
            challenge_height: current_height,
            deadline_height: current_height.saturating_add(window),
            challenge_mark_price_micro: mark_price_micro,
        };
        let pos = &mut self.positions[pos_idx];
        pos.active_challenge = Some(ch);
        let out = pos.clone();
        if let Some(m) = self.markets.get_mut(&market_id) {
            m.challenges_count = m.challenges_count.saturating_add(1);
        }
        Ok(out)
    }

    /// Backwards-compatible lender challenge entrypoint.
    pub fn challenge_position(
        &mut self,
        position_id: u64,
        challenger_label: String,
        current_height: u64,
        window_blocks: u64,
    ) -> Result<MarginVaultPosition, MarginError> {
        self.challenge_position_as_lender(
            position_id,
            challenger_label,
            None,
            current_height,
            window_blocks,
        )
    }

    /// Client-side Ligerito R1CS half-space solvency verification (ZERO plaintext witness!).
    /// Validators verify `<p, x> >= maint * (debt + accrued_interest)` against `(vault_cm, terms_hash)`
    /// without ever learning collateral, debt, APR, maintenance ratio, or exact liquidation price.
    pub fn respond_challenge_r1cs(
        &mut self,
        position_id: u64,
        proof: &R1csProof,
        current_height: u64,
    ) -> Result<MarginVaultPosition, MarginError> {
        let pos_idx = self
            .positions
            .iter()
            .position(|p| p.id == position_id)
            .ok_or(MarginError::UnknownPosition(position_id))?;
        if self.positions[pos_idx].status != "open" {
            return Err(MarginError::AlreadyClosed(position_id));
        }
        let ch = self.positions[pos_idx]
            .active_challenge
            .clone()
            .ok_or(MarginError::NoActiveChallenge(position_id))?;
        if current_height > ch.deadline_height {
            return Err(MarginError::ChallengeExpired {
                position_id,
                deadline_height: ch.deadline_height,
                current_height,
            });
        }
        let market_id = self.positions[pos_idx].market_id.clone();
        let mark = self
            .markets
            .get(&market_id)
            .ok_or_else(|| MarginError::UnknownMarket(market_id.clone()))?
            .mark_price_micro
            .max(1);
        let pos_snap = self.positions[pos_idx].clone();
        let vault_cm_bytes: [u8; 32] = hex::decode(pos_snap.r1cs_vault_cm.trim())
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| MarginError::InvalidProof("missing valid 32-byte r1cs_vault_cm".into()))?;
        let terms_hash_bytes: [u8; 32] = hex::decode(pos_snap.terms_hash.trim())
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| MarginError::InvalidProof("missing valid 32-byte terms_hash".into()))?;
        let interest_start = pos_snap.interest_settled_height.max(pos_snap.opened_height);
        let blocks_elapsed = current_height.saturating_sub(interest_start).max(1);
        let pub_in = VaultSolvencyPublic {
            vault_cm: vault_cm_bytes,
            terms_hash: terms_hash_bytes,
            mark_price_micro: mark,
            blocks_elapsed,
            is_long: pos_snap.is_long,
        };
        let t0 = Instant::now();
        let ok = verify_vault_solvency_with_policy(
            &pub_in,
            proof,
            ligerito::AdmissionPolicy::Release128,
        );
        let verify_ms = t0.elapsed().as_secs_f64() * 1000.0;
        if !ok {
            return Err(MarginError::InvalidProof(format!(
                "Ligerito R1CS proof failed verification for vault #{position_id} at mark {mark}"
            )));
        }
        let proof_bytes = postcard::to_allocvec(proof).map(|b| b.len()).unwrap_or(0);
        self.total_proofs_verified += 1;
        self.total_verify_ms += verify_ms;
        if let Some(m) = self.markets.get_mut(&market_id) {
            m.solvency_proofs_count = m.solvency_proofs_count.saturating_add(1);
        }
        let pos = &mut self.positions[pos_idx];
        pos.active_challenge = None;
        pos.solvency_responses = pos.solvency_responses.saturating_add(1);
        pos.last_solvency_height = current_height;
        pos.proof_verified = true;
        pos.proof_bytes = proof_bytes;
        pos.verify_ms = verify_ms;
        Ok(pos.clone())
    }

    /// Borrower response to an active margin-call challenge: proves 1-bit vault solvency at
    /// live mark price with a fresh Ligerito HVZK proof without revealing exact position size
    /// or exact liquidation price.
    pub fn respond_challenge(
        &mut self,
        position_id: u64,
        current_height: u64,
    ) -> Result<MarginVaultPosition, MarginError> {
        let pos_idx = self
            .positions
            .iter()
            .position(|p| p.id == position_id)
            .ok_or(MarginError::UnknownPosition(position_id))?;
        if self.positions[pos_idx].status != "open" {
            return Err(MarginError::AlreadyClosed(position_id));
        }
        let ch = self.positions[pos_idx]
            .active_challenge
            .clone()
            .ok_or(MarginError::NoActiveChallenge(position_id))?;
        if current_height > ch.deadline_height {
            return Err(MarginError::ChallengeExpired {
                position_id,
                deadline_height: ch.deadline_height,
                current_height,
            });
        }
        let market_id = self.positions[pos_idx].market_id.clone();
        let mkt = self
            .markets
            .get(&market_id)
            .ok_or_else(|| MarginError::UnknownMarket(market_id.clone()))?
            .clone();
        let mark = mkt.mark_price_micro.max(1);
        let pos_snap = self.positions[pos_idx].clone();

        // Recompute accrued interest from last settlement height for exact solvency check.
        let interest_start = pos_snap.interest_settled_height.max(pos_snap.opened_height);
        let blocks_elapsed = current_height
            .saturating_sub(interest_start)
            .max(1) as u128;
        let mut total_interest_u128: u128 = 0;
        for slice in &pos_snap.matched_loans {
            total_interest_u128 = total_interest_u128.saturating_add(
                (slice.principal_micro as u128)
                    .saturating_mul(slice.apr_bps as u128)
                    .saturating_mul(blocks_elapsed)
                    / (BPS.saturating_mul(BLOCKS_PER_YEAR)),
            );
        }
        let total_owed_u128 = (pos_snap.debt_principal_micro as u128).saturating_add(total_interest_u128);
        let maint_bps = mkt.maintenance_ratio_bps as u128;
        let solvent = if pos_snap.is_long {
            let col_val = (pos_snap.collateral_amount_micro as u128).saturating_mul(mark as u128) / MICRO;
            mark > pos_snap.liq_price_micro
                && col_val.saturating_mul(BPS) >= total_owed_u128.saturating_mul(maint_bps)
        } else {
            let debt_val = total_owed_u128.saturating_mul(mark as u128) / MICRO;
            mark < pos_snap.liq_price_micro
                && (pos_snap.collateral_amount_micro as u128).saturating_mul(BPS)
                    >= debt_val.saturating_mul(maint_bps)
        };
        if !solvent {
            return Err(MarginError::PositionInsolvent {
                position_id,
                mark_price_micro: mark,
                liq_price_micro: pos_snap.liq_price_micro,
            });
        }

        let _total_owed_u64 = total_owed_u128.min(u64::MAX as u128) as u64;
        let mut preimage = Vec::with_capacity(96);
        preimage.extend_from_slice(b"penumbra-2:margin-call-response-v1");
        preimage.extend_from_slice(&pos_snap.id.to_le_bytes());
        preimage.extend_from_slice(&ch.challenge_id.to_le_bytes());
        preimage.extend_from_slice(&current_height.to_le_bytes());
        preimage.extend_from_slice(&mark.to_le_bytes());
        let _commit_bytes = blake3_hash(b"penumbra-2:margin-call-response-v1", &preimage);

        let max_slice_apr = pos_snap
            .matched_loans
            .iter()
            .map(|s| s.apr_bps)
            .max()
            .unwrap_or(0);
        let (proof_bytes, prove_ms, verify_ms) = prove_and_verify_vault_solvency(
            pos_snap.collateral_amount_micro,
            pos_snap.debt_principal_micro,
            max_slice_apr,
            mkt.maintenance_ratio_bps,
            24,
            mark,
            blocks_elapsed.min(u64::MAX as u128) as u64,
            pos_snap.is_long,
        )?;

        self.total_proofs_verified += 1;
        self.total_prove_ms += prove_ms;
        self.total_verify_ms += verify_ms;
        if let Some(m) = self.markets.get_mut(&market_id) {
            m.solvency_proofs_count = m.solvency_proofs_count.saturating_add(1);
        }
        let pos = &mut self.positions[pos_idx];
        pos.active_challenge = None;
        pos.solvency_responses = pos.solvency_responses.saturating_add(1);
        pos.last_solvency_height = current_height;
        pos.proof_verified = true;
        pos.proof_bytes = proof_bytes;
        pos.prove_ms = prove_ms;
        pos.verify_ms = verify_ms;
        Ok(pos.clone())
    }

    /// Transition expired/breached open positions into a **Partial Dutch Auction** (0 -> 1200 bps
    /// over 40 blocks), and settle any expired unfilled auction **in-kind to matched lenders**
    /// (ZERO ADL, ZERO protocol bad debt).
    /// Returns positions finalized (in-kind liquidated) during this sweep.
    pub fn sweep_liquidations(
        &mut self,
        market_id: &str,
        current_height: u64,
    ) -> Vec<MarginVaultPosition> {
        let Some(mark) = self.markets.get(market_id).map(|m| m.mark_price_micro) else {
            return Vec::new();
        };
        if mark == 0 {
            return Vec::new();
        }
        // 1. Move newly breached / challenge-expired open vaults into Partial Dutch Auction.
        let to_auction: Vec<usize> = self
            .positions
            .iter()
            .enumerate()
            .filter(|(_, p)| p.status == "open" && p.market_id == market_id && p.debt_principal_micro > 0 && p.auction.is_none())
            .filter(|(_, p)| {
                let expired = p
                    .active_challenge
                    .as_ref()
                    .is_some_and(|ch| current_height > ch.deadline_height);
                let breached = p.liq_price_micro > 0
                    && ((p.is_long && mark <= p.liq_price_micro)
                        || (!p.is_long && mark >= p.liq_price_micro));
                expired || breached
            })
            .map(|(i, _)| i)
            .collect();
        for idx in to_auction {
            let aid = self.next_auction_id;
            self.next_auction_id += 1;
            let pos = &mut self.positions[idx];
            let interest_start = pos.interest_settled_height.max(pos.opened_height);
            let blocks_elapsed = current_height.saturating_sub(interest_start).max(1) as u128;
            let mut total_int = 0u128;
            for slice in &mut pos.matched_loans {
                let s_int = (slice.principal_micro as u128)
                    .saturating_mul(slice.apr_bps as u128)
                    .saturating_mul(blocks_elapsed)
                    / (BPS.saturating_mul(BLOCKS_PER_YEAR));
                let s_int_u64 = s_int.min(u64::MAX as u128) as u64;
                slice.accrued_interest_micro = slice.accrued_interest_micro.saturating_add(s_int_u64);
                total_int = total_int.saturating_add(s_int_u64 as u128);
            }
            let total_debt = pos
                .matched_loans
                .iter()
                .map(|s| (s.principal_micro as u128).saturating_add(s.accrued_interest_micro as u128))
                .sum::<u128>()
                .min(u64::MAX as u128) as u64;
            pos.accrued_interest_micro = total_int.min(u64::MAX as u128) as u64;
            pos.interest_settled_height = current_height;
            pos.active_challenge = None;
            pos.status = "auction".to_string();
            pos.auction = Some(DutchAuctionState {
                auction_id: aid,
                start_height: current_height,
                duration_blocks: 40,
                start_discount_bps: 0,
                max_discount_bps: 1_200,
                debt_remaining_micro: total_debt,
                collateral_remaining_micro: pos.collateral_amount_micro,
                bids_filled: 0,
            });
            if let Some(m) = self.markets.get_mut(market_id) {
                m.auctions_started = m.auctions_started.saturating_add(1);
            }
        }

        // 2. Settle expired unfilled auctions in-kind to matched lenders (zero ADL!).
        let expired_auction_ids: Vec<u64> = self
            .positions
            .iter()
            .filter(|p| {
                p.status == "auction"
                    && p.market_id == market_id
                    && p.auction
                        .as_ref()
                        .is_some_and(|a| a.is_expired(current_height))
            })
            .map(|p| p.id)
            .collect();
        let mut finalized = Vec::with_capacity(expired_auction_ids.len());
        for id in expired_auction_ids {
            if let Ok(mut pos) = self.close_margin_inner(id, current_height, true) {
                pos.settlement_mode = "in_kind_lender_seize".to_string();
                if let Some(slot) = self.positions.iter_mut().find(|p| p.id == id) {
                    slot.auction = None;
                    slot.settlement_mode = "in_kind_lender_seize".to_string();
                }
                if let Some(m) = self.markets.get_mut(market_id) {
                    m.in_kind_liquidations_count = m.in_kind_liquidations_count.saturating_add(1);
                }
                finalized.push(pos);
            }
        }
        finalized
    }

    /// Partial or full keeper bid on an active descending-price Dutch liquidation auction.
    /// Restores the vault to `"open"` automatically if remaining collateral >= 115% of debt
    /// (partial liquidation saves the borrower's remaining equity!).
    pub fn bid_liquidation_auction(
        &mut self,
        position_id: u64,
        keeper_label: String,
        repay_debt_micro: u64,
        current_height: u64,
    ) -> Result<(AuctionFillResult, MarginVaultPosition), MarginError> {
        if repay_debt_micro == 0 {
            return Err(MarginError::ZeroAmount);
        }
        let pos_idx = self
            .positions
            .iter()
            .position(|p| p.id == position_id)
            .ok_or(MarginError::UnknownPosition(position_id))?;
        if self.positions[pos_idx].status != "auction" {
            return Err(MarginError::NoActiveAuction(position_id));
        }
        let auction = self.positions[pos_idx]
            .auction
            .clone()
            .ok_or(MarginError::NoActiveAuction(position_id))?;
        if auction.is_expired(current_height) {
            return Err(MarginError::NoActiveAuction(position_id));
        }
        let market_id = self.positions[pos_idx].market_id.clone();
        let mkt = self
            .markets
            .get(&market_id)
            .ok_or_else(|| MarginError::UnknownMarket(market_id.clone()))?
            .clone();
        let mark = mkt.mark_price_micro.max(1) as u128;
        let disc_bps = auction.current_discount_bps(current_height);
        let eff_factor = (BPS.saturating_sub(disc_bps as u128)).max(1);
        let repay = repay_debt_micro.min(auction.debt_remaining_micro);
        let is_long = self.positions[pos_idx].is_long;

        let collateral_seized_u128 = if is_long {
            // Repay `repay` quote, seize `repay / (mark * (1 - disc))` base.
            let num = (repay as u128).saturating_mul(MICRO).saturating_mul(BPS);
            let den = mark.saturating_mul(eff_factor).max(1);
            num / den
        } else {
            // Repay `repay` base, seize `repay * mark / (1 - disc)` quote.
            let num = (repay as u128).saturating_mul(mark).saturating_mul(BPS);
            let den = MICRO.saturating_mul(eff_factor).max(1);
            num / den
        };
        let (col_seized, effective_repay) = if collateral_seized_u128
            > auction.collateral_remaining_micro as u128
        {
            let clamped = auction.collateral_remaining_micro;
            // Scale repay proportionally (ceiling) so keepers are not overcharged
            // when remaining collateral is exhausted.
            let scaled_repay = (repay as u128)
                .saturating_mul(clamped as u128)
                .saturating_add(collateral_seized_u128.saturating_sub(1))
                / collateral_seized_u128.max(1);
            (clamped, (scaled_repay as u64).min(repay))
        } else {
            (collateral_seized_u128 as u64, repay)
        };
        if col_seized == 0 || effective_repay == 0 {
            return Err(MarginError::ZeroAmount);
        }
        let repay = effective_repay;

        // Repay matched lenders pro-rata against total slice owed (principal + accrued_interest),
        // deducting accrued interest first then principal so repayments never vanish or skew.
        let total_slice_owed: u128 = self.positions[pos_idx]
            .matched_loans
            .iter()
            .map(|s| (s.principal_micro as u128).saturating_add(s.accrued_interest_micro as u128))
            .sum();
        let denom_owed = total_slice_owed.max(1);
        let loan_len = self.positions[pos_idx].matched_loans.len();
        let owed_vec: Vec<u128> = self.positions[pos_idx]
            .matched_loans
            .iter()
            .map(|s| (s.principal_micro as u128).saturating_add(s.accrued_interest_micro as u128))
            .collect();
        let mut shares: Vec<u128> = owed_vec
            .iter()
            .map(|&so| ((repay as u128).saturating_mul(so) / denom_owed).min(so))
            .collect();
        let mut rem_repay = (repay as u128).saturating_sub(shares.iter().copied().sum::<u128>());
        for i in (0..loan_len).rev() {
            if rem_repay == 0 {
                break;
            }
            let headroom = owed_vec[i].saturating_sub(shares[i]);
            let add = rem_repay.min(headroom);
            shares[i] = shares[i].saturating_add(add);
            rem_repay = rem_repay.saturating_sub(add);
        }
        for i in 0..loan_len {
            let slice_offer_id = self.positions[pos_idx].matched_loans[i].offer_id;
            let slice_principal = self.positions[pos_idx].matched_loans[i].principal_micro;
            let slice_interest = self.positions[pos_idx].matched_loans[i].accrued_interest_micro;
            let slice_folded = self.positions[pos_idx].matched_loans[i].folded_interest_micro;
            let share = shares[i];
            let share_u64 = share.min(u64::MAX as u128) as u64;
            let int_cut = share_u64.min(slice_interest);
            let after_int = share_u64.saturating_sub(int_cut);
            let folded_cut = after_int.min(slice_folded);
            let orig_prin_avail = slice_principal.saturating_sub(slice_folded);
            let orig_prin_cut = after_int.saturating_sub(folded_cut).min(orig_prin_avail);
            let prin_cut = folded_cut.saturating_add(orig_prin_cut);
            self.positions[pos_idx].matched_loans[i].accrued_interest_micro =
                slice_interest.saturating_sub(int_cut);
            self.positions[pos_idx].matched_loans[i].folded_interest_micro =
                slice_folded.saturating_sub(folded_cut);
            self.positions[pos_idx].matched_loans[i].principal_micro =
                slice_principal.saturating_sub(prin_cut);
            if let Some(offer) = self.offers.iter_mut().find(|o| o.offer_id == slice_offer_id) {
                let offer_prin_cut = orig_prin_cut.min(offer.lent_micro);
                offer.lent_micro = offer.lent_micro.saturating_sub(offer_prin_cut);
                offer.available_micro = offer.available_micro.saturating_add(share_u64);
                offer.interest_earned_micro = offer
                    .interest_earned_micro
                    .saturating_add(int_cut.saturating_add(folded_cut));
            }
        }

        let mut rem_debt = auction.debt_remaining_micro.saturating_sub(repay);
        let rem_col = auction.collateral_remaining_micro.saturating_sub(col_seized);

        // Terminal case: the (clamped/scaled) seizure exhausted all remaining
        // collateral but scaled `repay` still leaves residual debt. A zero-collateral
        // auction can never be restored or filled, so liquidate now: write down the
        // residual matched-loan debt (lenders keep what this fill already paid them;
        // unbacked residual principal is released from `offer.lent_micro`, mirroring
        // the underwater path in `close_margin_inner`). The clamp/scaling and
        // zero-seizure rejection above are unchanged.
        if rem_col == 0 && rem_debt > 0 {
            let residual: Vec<(u64, u64)> = self.positions[pos_idx]
                .matched_loans
                .iter()
                .map(|s| {
                    (
                        s.offer_id,
                        s.principal_micro.saturating_sub(s.folded_interest_micro),
                    )
                })
                .collect();
            for slice in &mut self.positions[pos_idx].matched_loans {
                slice.principal_micro = 0;
                slice.accrued_interest_micro = 0;
                slice.folded_interest_micro = 0;
            }
            // Terminal bad-debt write-down: residual principal is NOT unspent cash.
            // Never restore unbacked `orig_prin` to `offer.available_micro`; cover any
            // shortfall only pro-rata out of `mkt.reserve_buffer_micro` (mirroring
            // `close_margin_inner`).
            let total_residual: u128 = residual.iter().map(|(_, p)| *p as u128).sum();
            let reserve_avail = self
                .markets
                .get(&market_id)
                .map(|m| m.reserve_buffer_micro as u128)
                .unwrap_or(0);
            let draw_quote_u128 = if is_long {
                total_residual.min(reserve_avail)
            } else {
                let buf_in_debt = reserve_avail.saturating_mul(MICRO) / mark.max(1);
                let draw_debt = total_residual.min(buf_in_debt);
                (draw_debt.saturating_mul(mark).div_ceil(MICRO)).min(reserve_avail)
            };
            let cover_u128 = if is_long {
                draw_quote_u128
            } else {
                (draw_quote_u128.saturating_mul(MICRO) / mark.max(1)).min(total_residual)
            };
            if draw_quote_u128 > 0 {
                if let Some(mkt) = self.markets.get_mut(&market_id) {
                    mkt.reserve_buffer_micro = mkt
                        .reserve_buffer_micro
                        .saturating_sub(draw_quote_u128.min(u64::MAX as u128) as u64);
                }
            }
            let mut shares: Vec<u128> = if total_residual == 0 || cover_u128 == 0 {
                vec![0u128; residual.len()]
            } else {
                residual
                    .iter()
                    .map(|(_, p)| (cover_u128.saturating_mul(*p as u128) / total_residual).min(*p as u128))
                    .collect()
            };
            let mut rem_cov = cover_u128.saturating_sub(shares.iter().copied().sum::<u128>());
            for i in (0..shares.len()).rev() {
                if rem_cov == 0 {
                    break;
                }
                let room = (residual[i].1 as u128).saturating_sub(shares[i]);
                let add = rem_cov.min(room);
                shares[i] = shares[i].saturating_add(add);
                rem_cov = rem_cov.saturating_sub(add);
            }
            for ((offer_id, orig_prin), paid_u128) in residual.into_iter().zip(shares) {
                if let Some(offer) = self.offers.iter_mut().find(|o| o.offer_id == offer_id) {
                    offer.lent_micro = offer.lent_micro.saturating_sub(orig_prin);
                    offer.available_micro = offer
                        .available_micro
                        .saturating_add(paid_u128.min(u64::MAX as u128) as u64);
                }
            }
            rem_debt = 0;
        }

        // Check partial-liquidation health restoration threshold (115% collateral/debt).
        let healthy_after_partial = if rem_debt == 0 {
            false
        } else if is_long {
            let col_val = (rem_col as u128).saturating_mul(mark) / MICRO;
            col_val.saturating_mul(BPS) >= (rem_debt as u128).saturating_mul(11_500)
        } else {
            let debt_val = (rem_debt as u128).saturating_mul(mark) / MICRO;
            (rem_col as u128).saturating_mul(BPS) >= debt_val.saturating_mul(11_500)
        };

        let pos = &mut self.positions[pos_idx];
        pos.collateral_amount_micro = rem_col;
        pos.debt_principal_micro = rem_debt;
        let mut restored_open = false;

        if rem_debt == 0 {
            pos.status = "liquidated".to_string();
            pos.settlement_mode = "auction".to_string();
            pos.accrued_interest_micro = 0;
            pos.auction = None;
            let surplus_quote = if is_long {
                ((rem_col as u128).saturating_mul(mark) / MICRO).min(u64::MAX as u128) as u64
            } else {
                rem_col
            };
            pos.payout_micro = surplus_quote;
            let pnl = (surplus_quote as i128) - (pos.margin_micro as i128);
            pos.realized_pnl_micro = pnl.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
            if let Some(m) = self.markets.get_mut(&market_id) {
                m.open_positions = m.open_positions.saturating_sub(1);
                m.liquidations_count = m.liquidations_count.saturating_add(1);
                m.auction_bids_filled = m.auction_bids_filled.saturating_add(1);
            }
        } else if healthy_after_partial {
            // Partial liquidation succeeded — restore remaining vault to open!
            // Fold any residual slice accrued_interest_micro into principal_micro so
            // sum(slice.principal_micro) == pos.debt_principal_micro.
            restored_open = true;
            for slice in &mut pos.matched_loans {
                if slice.accrued_interest_micro > 0 {
                    slice.principal_micro =
                        slice.principal_micro.saturating_add(slice.accrued_interest_micro);
                    slice.folded_interest_micro =
                        slice.folded_interest_micro.saturating_add(slice.accrued_interest_micro);
                    slice.accrued_interest_micro = 0;
                }
            }
            pos.accrued_interest_micro = 0;
            pos.status = "open".to_string();
            pos.settlement_mode = "auction".to_string();
            pos.auction = None;
            pos.interest_settled_height = current_height;
            let maint = (mkt.maintenance_ratio_bps as f64) / 10_000.0;
            pos.liq_price_micro = if is_long {
                (maint * (rem_debt as f64) * (MICRO as f64) / (rem_col.max(1) as f64)).max(1.0) as u64
            } else {
                ((rem_col as f64) * (MICRO as f64) / (maint * (rem_debt.max(1) as f64))).max(1.0) as u64
            };
            pos.coarse_liq_bucket_micro =
                compute_coarse_liq_bucket(is_long, pos.entry_price_micro, pos.liq_price_micro);
            // Partial restore mutated collateral/debt -> allow fresh canonical R1CS binding.
            pos.r1cs_vault_cm = pos.vault_commitment.clone();
            if let Some(m) = self.markets.get_mut(&market_id) {
                m.auction_bids_filled = m.auction_bids_filled.saturating_add(1);
            }
        } else {
            let synced_debt: u128 = pos
                .matched_loans
                .iter()
                .map(|s| s.principal_micro as u128)
                .sum();
            let synced_int: u128 = pos
                .matched_loans
                .iter()
                .map(|s| s.accrued_interest_micro as u128)
                .sum();
            pos.debt_principal_micro = synced_debt.min(u64::MAX as u128) as u64;
            pos.accrued_interest_micro = synced_int.min(u64::MAX as u128) as u64;
            pos.auction = Some(DutchAuctionState {
                bids_filled: auction.bids_filled + 1,
                debt_remaining_micro: rem_debt,
                collateral_remaining_micro: rem_col,
                ..auction
            });
            if let Some(m) = self.markets.get_mut(&market_id) {
                m.auction_bids_filled = m.auction_bids_filled.saturating_add(1);
            }
        }

        let fill = AuctionFillResult {
            auction_id: auction.auction_id,
            position_id,
            keeper_label,
            discount_bps: disc_bps,
            repaid_debt_micro: repay,
            collateral_seized_micro: col_seized,
            remaining_debt_micro: rem_debt,
            restored_open,
            vault_status: pos.status.clone(),
        };
        Ok((fill, pos.clone()))
    }

    /// 1-Click Atomic Close: swaps real vault collateral back at mark price, repays every
    /// matched lender principal + exact accrued interest, feeds 10% of interest into the
    /// isolated Reserve Buffer, and returns net equity to the trader.
    pub fn close_margin(
        &mut self,
        position_id: u64,
        height: u64,
    ) -> Result<MarginVaultPosition, MarginError> {
        self.close_margin_inner(position_id, height, false)
    }

    fn close_margin_inner(
        &mut self,
        position_id: u64,
        height: u64,
        force_liquidate: bool,
    ) -> Result<MarginVaultPosition, MarginError> {
        let pos_idx = self
            .positions
            .iter()
            .position(|p| p.id == position_id)
            .ok_or(MarginError::UnknownPosition(position_id))?;
        if (!force_liquidate && self.positions[pos_idx].status != "open")
            || (force_liquidate
                && self.positions[pos_idx].status != "open"
                && self.positions[pos_idx].status != "auction")
        {
            return Err(MarginError::AlreadyClosed(position_id));
        }

        let market_id = self.positions[pos_idx].market_id.clone();
        let mkt = self
            .markets
            .get(&market_id)
            .ok_or_else(|| MarginError::UnknownMarket(market_id.clone()))?
            .clone();

        let last_h = self.positions[pos_idx]
            .interest_settled_height
            .max(self.positions[pos_idx].opened_height);
        let blocks_elapsed = if self.positions[pos_idx].status == "auction" {
            height.saturating_sub(last_h) as u128
        } else {
            height.saturating_sub(last_h).max(1) as u128
        };

        let mark = mkt.mark_price_micro.max(1) as u128;
        let loans = self.positions[pos_idx].matched_loans.clone();
        let is_long = self.positions[pos_idx].is_long;
        let collateral_amt = self.positions[pos_idx].collateral_amount_micro as u128;

        // Compute gross accrued interest across matched loans in u128, summing any previously
        // accrued slice interest (e.g. from auction entry) without double-counting or dropping it.
        let mut per_loan_interest: Vec<u128> = Vec::with_capacity(loans.len());
        let mut total_interest_u128: u128 = 0;
        let mut total_principal_u128: u128 = 0;
        for slice in &loans {
            let new_interest = (slice.principal_micro as u128)
                .saturating_mul(slice.apr_bps as u128)
                .saturating_mul(blocks_elapsed)
                / (BPS.saturating_mul(BLOCKS_PER_YEAR));
            let slice_total_int = (slice.accrued_interest_micro as u128).saturating_add(new_interest);
            per_loan_interest.push(slice_total_int);
            total_interest_u128 = total_interest_u128.saturating_add(slice_total_int);
            total_principal_u128 = total_principal_u128.saturating_add(slice.principal_micro as u128);
        }
        let total_owed_u128 = if loans.is_empty() {
            (self.positions[pos_idx].debt_principal_micro as u128)
                .saturating_add(self.positions[pos_idx].accrued_interest_micro as u128)
        } else {
            total_principal_u128.saturating_add(total_interest_u128)
        };

        // Compute real spot collateral value available in quote terms before crediting lenders.
        // When underwater, draw from the market's isolated reserve buffer ONLY up to what exists
        // and cap lender repayments pro-rata so zero unbacked debt tokens are ever minted!
        let available_from_collateral_u128: u128 = if is_long {
            collateral_amt.saturating_mul(mark) / MICRO
        } else {
            // Short holds quote collateral; debt + interest are denominated in base units.
            let debt_quote_total = total_owed_u128.saturating_mul(mark) / MICRO;
            if collateral_amt >= debt_quote_total {
                total_owed_u128
            } else {
                collateral_amt.saturating_mul(MICRO) / mark
            }
        };
        let (reserve_draw_u128, reserve_cut_total_u128, lender_pool_u128, equity_quote_u128) =
            if available_from_collateral_u128 >= total_owed_u128 {
                let mut r_cut = 0u128;
                for &i in &per_loan_interest {
                    r_cut = r_cut.saturating_add(i / 10);
                }
                let eq = if is_long {
                    available_from_collateral_u128.saturating_sub(total_owed_u128)
                } else {
                    collateral_amt.saturating_sub(total_owed_u128.saturating_mul(mark) / MICRO)
                };
                (0u128, r_cut, total_owed_u128.saturating_sub(r_cut), eq)
            } else {
                let shortfall = total_owed_u128 - available_from_collateral_u128;
                let max_buf_quote = mkt.reserve_buffer_micro as u128;
                let buf_avail_in_debt_unit = if is_long {
                    max_buf_quote
                } else {
                    max_buf_quote.saturating_mul(MICRO) / mark
                };
                let draw_debt_unit = shortfall.min(buf_avail_in_debt_unit);
                let draw_quote = if is_long {
                    draw_debt_unit
                } else {
                    (draw_debt_unit.saturating_mul(mark).div_ceil(MICRO)).min(max_buf_quote)
                };
                (
                    draw_quote,
                    0u128,
                    available_from_collateral_u128.saturating_add(draw_debt_unit),
                    0u128,
                )
            };

        // Distribute actual backed `lender_pool_u128` across matched lender offers.
        // When solvent, reserve receives 10% of accrued interest; when underwater, reserve cut
        // is 0 and every lender's claim weight includes full accrued interest with capped pro-rata
        // allocation plus reverse-order remainder redistribution (no lender ever overpaid above owed_i).
        let is_underwater = available_from_collateral_u128 < total_owed_u128;
        let claims: Vec<u128> = loans
            .iter()
            .enumerate()
            .map(|(i, slice)| {
                let lender_int = if is_underwater {
                    per_loan_interest[i]
                } else {
                    per_loan_interest[i].saturating_sub(per_loan_interest[i] / 10)
                };
                (slice.principal_micro as u128).saturating_add(lender_int)
            })
            .collect();
        let total_claims: u128 = claims.iter().copied().sum();
        let mut payouts: Vec<u128> = if !is_underwater {
            claims.clone()
        } else if total_claims == 0 || lender_pool_u128 == 0 {
            vec![0u128; loans.len()]
        } else {
            let pool_cap = lender_pool_u128.min(total_claims);
            let mut shares: Vec<u128> = claims
                .iter()
                .map(|&c| (pool_cap.saturating_mul(c) / total_claims).min(c))
                .collect();
            let mut rem = pool_cap.saturating_sub(shares.iter().copied().sum::<u128>());
            for i in (0..shares.len()).rev() {
                if rem == 0 {
                    break;
                }
                let room = claims[i].saturating_sub(shares[i]);
                let add = rem.min(room);
                shares[i] = shares[i].saturating_add(add);
                rem = rem.saturating_sub(add);
            }
            shares
        };
        let _ = &mut payouts;

        for (i, slice) in loans.iter().enumerate() {
            let paid = payouts[i];
            let orig_prin = (slice.principal_micro as u128)
                .saturating_sub(slice.folded_interest_micro as u128);
            let int_earned = paid.saturating_sub(orig_prin);

            if let Some(offer) = self.offers.iter_mut().find(|o| o.offer_id == slice.offer_id) {
                let orig_prin_u64 = orig_prin.min(u64::MAX as u128) as u64;
                offer.lent_micro = offer.lent_micro.saturating_sub(orig_prin_u64);
                offer.available_micro = offer
                    .available_micro
                    .saturating_add(paid.min(u64::MAX as u128) as u64);
                offer.interest_earned_micro = offer
                    .interest_earned_micro
                    .saturating_add(int_earned.min(u64::MAX as u128) as u64);
            }
        }

        let pos = &mut self.positions[pos_idx];
        pos.accrued_interest_micro = total_interest_u128.min(u64::MAX as u128) as u64;
        pos.active_challenge = None;
        let raw_equity_u64 = equity_quote_u128.min(u64::MAX as u128) as u64;
        let (equity_quote_micro, liq_penalty_quote_u64) = if force_liquidate && raw_equity_u64 > 0 {
            let five_pct = pos.margin_micro / 20;
            let penalty = if raw_equity_u64 < five_pct {
                raw_equity_u64
            } else {
                raw_equity_u64 / 2
            };
            (raw_equity_u64.saturating_sub(penalty), penalty)
        } else {
            (raw_equity_u64, 0u64)
        };
        let pnl_i128 = (equity_quote_micro as i128) - (pos.margin_micro as i128);
        pos.realized_pnl_micro = pnl_i128.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
        pos.payout_micro = equity_quote_micro;
        let is_liq = force_liquidate || available_from_collateral_u128 < total_owed_u128;
        pos.status = if is_liq {
            "liquidated".to_string()
        } else {
            "closed".to_string()
        };
        let closed = pos.clone();

        if let Some(m) = self.markets.get_mut(&market_id) {
            m.open_positions = m.open_positions.saturating_sub(1);
            if is_liq {
                m.liquidations_count = m.liquidations_count.saturating_add(1);
            }
            // Convert Short reserve cut from base units to quote units before crediting quote buffer!
            let reserve_cut_quote_u128 = if is_long {
                reserve_cut_total_u128
            } else {
                reserve_cut_total_u128.saturating_mul(mark) / MICRO
            };
            m.reserve_buffer_micro = m
                .reserve_buffer_micro
                .saturating_sub(reserve_draw_u128.min(u64::MAX as u128) as u64)
                .saturating_add(reserve_cut_quote_u128.min(u64::MAX as u128) as u64)
                .saturating_add(liq_penalty_quote_u64);
        }

        Ok(closed)
    }

    pub fn snapshot(&self) -> MarginSnapshot {
        let mut liquidity = Vec::with_capacity(self.markets.len());
        for m in self.markets.values() {
            let mut long_avail = 0u64;
            let mut long_best: Option<u32> = None;
            let mut short_avail = 0u64;
            let mut short_best: Option<u32> = None;

            for o in self.offers.iter().filter(|o| o.active && o.market_id == m.market_id && o.available_micro > 0) {
                if o.lend_asset == m.quote_symbol {
                    long_avail = long_avail.saturating_add(o.available_micro);
                    long_best = Some(long_best.map_or(o.min_apr_bps, |b| b.min(o.min_apr_bps)));
                } else {
                    short_avail = short_avail.saturating_add(o.available_micro);
                    short_best = Some(short_best.map_or(o.min_apr_bps, |b| b.min(o.min_apr_bps)));
                }
            }
            let est_loop_5x_apy_bps = if m.is_loop_stake {
                long_best.map(|borrow_apr| (5i32 * m.staking_apy_bps as i32) - (4i32 * borrow_apr as i32))
            } else {
                None
            };
            liquidity.push(MarketLiquiditySummary {
                market_id: m.market_id.clone(),
                long_lend_available_micro: long_avail,
                long_best_apr_bps: long_best,
                short_lend_available_micro: short_avail,
                short_best_apr_bps: short_best,
                est_loop_5x_apy_bps,
            });
        }
        let n = self.total_proofs_verified.max(1) as f64;
        MarginSnapshot {
            markets: self.markets.values().cloned().collect(),
            liquidity,
            offers: self.offers.iter().filter(|o| o.active).cloned().collect(),
            positions: self.positions.clone(),
            total_proofs_verified: self.total_proofs_verified,
            avg_prove_ms: self.total_prove_ms / n,
            avg_verify_ms: self.total_verify_ms / n,
        }
    }
}

/// Round exact liquidation price conservatively into a coarse 5% band so the vault hides
/// the exact liquidation point while protecting lenders during sharp moves.
fn compute_coarse_liq_bucket(is_long: bool, entry_price_micro: u64, liq_price_micro: u64) -> u64 {
    if liq_price_micro == 0 {
        return 0;
    }
    let step = ((entry_price_micro / 20).max(1)) as u128;
    let raw = liq_price_micro as u128;
    if is_long {
        raw.div_ceil(step).saturating_mul(step).min(entry_price_micro as u128).max(1) as u64
    } else {
        (raw / step).saturating_mul(step).max(entry_price_micro as u128).min(u64::MAX as u128) as u64
    }
}

/// Real Ligerito Vision-4 R1CS half-space vault solvency proof under `Release128`
/// (proves exact solvency inequality and commitment opening; rejects insolvent witnesses).
#[allow(clippy::too_many_arguments)]
fn prove_and_verify_vault_solvency(
    collateral_micro: u64,
    debt_principal_micro: u64,
    apr_bps: u32,
    maint_bps: u32,
    window_blocks: u32,
    mark_price_micro: u64,
    blocks_elapsed: u64,
    is_long: bool,
) -> Result<(usize, f64, f64), MarginError> {
    let mut r_vault = [0u8; 32];
    OsRng.fill_bytes(&mut r_vault);
    let wit = VaultSolvencyWitness {
        collateral_micro,
        debt_principal_micro,
        apr_bps,
        maint_bps,
        window_blocks,
        r_vault,
    };
    let pub_in = VaultSolvencyPublic {
        vault_cm: vault_commitment(&wit, is_long),
        terms_hash: vault_terms_hash(apr_bps, maint_bps, window_blocks),
        mark_price_micro,
        blocks_elapsed,
        is_long,
    };
    let t0 = Instant::now();
    let proof = prove_vault_solvency_with_policy(&pub_in, &wit, AdmissionPolicy::Release128, 12)
        .map_err(|e| MarginError::ProofError(format!("vault R1CS prove: {e:?}")))?;
    let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let bytes = postcard::to_allocvec(&proof)
        .map_err(|e| MarginError::ProofError(format!("serialize: {e}")))?;
    let t1 = Instant::now();
    let ok = verify_vault_solvency_with_policy(&pub_in, &proof, AdmissionPolicy::Release128);
    let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
    if !ok {
        return Err(MarginError::ProofError("vault R1CS solvency proof rejected".into()));
    }
    Ok((bytes.len(), prove_ms, verify_ms))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lending_orderbook_sweep_solvency_and_validator_loop_stake() {
        let mut eng = LendingMarginEngine::new();
        eng.update_mark_price("UM-USDC", 500_000);
        // Zero phantom positions on startup!
        assert!(eng.positions.is_empty());

        // Post two competing USDC offers on UM-USDC: cheap conservative (4%, max 2x) & higher-lev (8%, max 3x)
        eng.post_offer("UM-USDC", "alice_lender".into(), "USDC".into(), 100_000_000, 400, 2.0, 0, 1)
            .unwrap();
        eng.post_offer("UM-USDC", "bob_desk".into(), "USDC".into(), 500_000_000, 800, 3.0, 7, 1)
            .unwrap();

        // > 3x MUST be rejected by global 3x cap
        assert!(matches!(
            eng.open_margin("UM-USDC", true, 100_000_000, 3.5, 1000, "over".into(), 9),
            Err(MarginError::LeverageTooHigh { .. })
        ));

        // 3x Long UM ($100 margin minus $0.30 routing fee -> $99.70 net -> borrows $199.40)
        // MUST skip alice (max 2x) and match bob (8%, max 3x)
        let (pos, _) = eng
            .open_margin("UM-USDC", true, 100_000_000, 3.0, 1000, "trader1".into(), 10)
            .unwrap();
        assert!(pos.proof_verified);
        assert_eq!(pos.debt_principal_micro, 199_400_000);
        assert_eq!(pos.blended_apr_bps, 800);
        assert_eq!(pos.matched_loans.len(), 1);
        assert_eq!(pos.matched_loans[0].lender_label, "bob_desk");

        // Trying to borrow more than bob's remaining $300 ($200 * (3-1) = $400 > $300) MUST fail cleanly (110% solvent!)
        assert!(eng
            .open_margin("UM-USDC", true, 200_000_000, 3.0, 1500, "whale".into(), 11)
            .is_err());

        // Close position after price +20% ($0.50 -> $0.60): lender gets principal + interest, trader keeps spot profit!
        eng.update_mark_price("UM-USDC", 600_000);
        let closed = eng.close_margin(pos.id, 10_000).unwrap();
        assert_eq!(closed.status, "closed");
        assert!(closed.realized_pnl_micro > 55_000_000);

        // Per-validator Loop-Stake market: delUM_rotko / UM capped at 3x
        eng.register_validator_loop_market("rotko", "Rotko Networks", 1_050_000, 1_100, 500, 1_000, 9_990, 50_000_000_000);
        eng.post_offer("delUM_rotko-UM", "rotko_treasury".into(), "UM".into(), 1_000_000_000, 450, 3.0, 0, 20)
            .unwrap();
        let (loop_pos, _) = eng
            .open_margin("delUM_rotko-UM", true, 100_000_000, 3.0, 600, "staker1".into(), 21)
            .unwrap();
        assert!(loop_pos.is_loop_stake);
        // Even under Penumbra's 10% max double-sign slash (1.05 -> 0.945), liq_price is well below 0.945!
        assert!(loop_pos.liq_price_micro < 945_000);
    }

    #[test]
    fn test_post_offer_and_open_margin_reject_non_finite_or_sub1_leverage_atomically() {
        let mut eng = LendingMarginEngine::new();
        assert!(eng
            .post_offer("UM-USDC", "bad".into(), "USDC".into(), 100_000_000, 400, f64::NAN, 0, 1)
            .is_err());
        assert!(eng
            .post_offer("UM-USDC", "bad".into(), "USDC".into(), 100_000_000, 400, f64::INFINITY, 0, 1)
            .is_err());
        assert!(eng
            .post_offer("UM-USDC", "bad".into(), "USDC".into(), 100_000_000, 400, 0.5, 0, 1)
            .is_err());
        assert!(eng.offers.is_empty());

        eng.post_offer("UM-USDC", "ok".into(), "USDC".into(), 500_000_000, 500, 3.0, 0, 1)
            .unwrap();
        for bad_lev in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.5, -2.0] {
            assert!(eng
                .open_margin("UM-USDC", true, 100_000_000, bad_lev, 1000, "t".into(), 2)
                .is_err());
        }
        assert_eq!(eng.offers[0].available_micro, 500_000_000);
        assert_eq!(eng.offers[0].lent_micro, 0);
        assert!(eng.positions.is_empty());
    }

    #[test]
    fn test_margin_close_underwater_no_unbacked_mint_and_pnl_clamp() {
        let mut eng = LendingMarginEngine::new();
        eng.update_mark_price("UM-USDC", 500_000);
        eng.post_offer("UM-USDC", "lender".into(), "USDC".into(), 500_000_000, 1_000, 3.0, 0, 1)
            .unwrap();
        // Open 3x Long UM ($100 margin, $200 debt, $300 notional at $0.50 -> 600 UM collateral)
        let (pos, _) = eng
            .open_margin("UM-USDC", true, 100_000_000, 3.0, 1_500, "t".into(), 10)
            .unwrap();
        let avail_before_close = eng.offers[0].available_micro;
        let reserve_before = eng.markets["UM-USDC"].reserve_buffer_micro;

        // Crash mark price to $0.10 -> 600 UM collateral is worth only $60 < $200 debt!
        eng.update_mark_price("UM-USDC", 100_000);
        let closed = eng.close_margin(pos.id, 10_000).unwrap();
        assert_eq!(closed.status, "liquidated");
        assert_eq!(closed.payout_micro, 0);
        assert_eq!(closed.realized_pnl_micro, -(pos.margin_micro as i64));

        // Conservation check: lenders only receive real collateral (col * $0.10) + available reserve buffer!
        let real_col_val = (pos.collateral_amount_micro as u128) * 100_000u128 / 1_000_000u128;
        let lender_paid = eng.offers[0].available_micro - avail_before_close;
        let reserve_after = eng.markets["UM-USDC"].reserve_buffer_micro;
        assert_eq!(
            (lender_paid as u128) + (reserve_after as u128),
            real_col_val + (reserve_before as u128),
            "underwater close must never mint unbacked lender repayment"
        );
        assert_eq!(reserve_after, 0);

        // Large margin_micro > i64::MAX must clamp realized_pnl_micro negative without wraparound!
        let (mut huge_pos, _) = eng
            .open_margin("UM-USDC", true, 10_000_000, 1.0, 1_500, "huge".into(), 20)
            .unwrap();
        huge_pos.id = 999;
        huge_pos.margin_micro = (i64::MAX as u64) + 50;
        huge_pos.debt_principal_micro = 0;
        huge_pos.matched_loans.clear();
        huge_pos.collateral_amount_micro = 0;
        eng.positions.push(huge_pos);
        let closed_huge = eng.close_margin(999, 21).unwrap();
        assert_eq!(closed_huge.realized_pnl_micro, i64::MIN);
    }

    #[test]
    fn test_zk_margin_call_challenge_solvency_response_and_timeout_liquidation() {
        let mut eng = LendingMarginEngine::new();
        eng.update_mark_price("UM-USDC", 1_000_000);
        eng.post_offer("UM-USDC", "usdc_lender".into(), "USDC".into(), 2_000_000_000, 700, 3.0, 0, 1)
            .unwrap();
        eng.post_offer("UM-USDC", "um_lender".into(), "UM".into(), 2_000_000_000, 700, 3.0, 0, 1)
            .unwrap();

        // 1. Open 3x Long and 3x Short at $1.00
        let (long_pos, _) = eng
            .open_margin("UM-USDC", true, 100_000_000, 3.0, 1_000, "long_bob".into(), 10)
            .unwrap();
        let (short_pos, _) = eng
            .open_margin("UM-USDC", false, 100_000_000, 3.0, 1_000, "short_sue".into(), 10)
            .unwrap();
        assert!(long_pos.coarse_liq_bucket_micro >= long_pos.liq_price_micro);
        assert!(short_pos.coarse_liq_bucket_micro <= short_pos.liq_price_micro);

        // 2. Lender challenges healthy Long (min window 30 blocks) -> borrower responds with fresh Ligerito HVZK proof
        let ch = eng.challenge_position(long_pos.id, "usdc_lender".into(), 15, 20).unwrap();
        assert_eq!(ch.active_challenge.as_ref().unwrap().deadline_height, 45);
        assert_eq!(eng.markets["UM-USDC"].challenges_count, 1);

        let resp = eng.respond_challenge(long_pos.id, 18).unwrap();
        assert!(resp.active_challenge.is_none());
        assert_eq!(resp.solvency_responses, 1);
        assert_eq!(eng.markets["UM-USDC"].solvency_proofs_count, 1);

        // 3. Offline healthy Short ignores challenge past deadline (20 + 30 = 50) -> enters Dutch auction, then in-kind fallback!
        eng.challenge_position(short_pos.id, "um_lender".into(), 20, 10).unwrap();
        assert!(eng.sweep_liquidations("UM-USDC", 50).is_empty());
        assert!(eng.sweep_liquidations("UM-USDC", 51).is_empty());
        assert_eq!(eng.positions.iter().find(|p| p.id == short_pos.id).unwrap().status, "auction");
        assert_eq!(eng.markets["UM-USDC"].auctions_started, 1);

        // Auction expires unfilled at h=51+40=91 -> settles in-kind to matched lender (zero ADL!).
        let liq_timeout = eng.sweep_liquidations("UM-USDC", 92);
        assert_eq!(liq_timeout.len(), 1);
        assert_eq!(liq_timeout[0].id, short_pos.id);
        assert_eq!(liq_timeout[0].status, "liquidated");
        assert_eq!(liq_timeout[0].settlement_mode, "in_kind_lender_seize");
        assert_eq!(eng.markets["UM-USDC"].in_kind_liquidations_count, 1);
        assert_eq!(eng.markets["UM-USDC"].liquidations_count, 1);
        assert!(eng.markets["UM-USDC"].reserve_buffer_micro > 0);

        // 4. Mark crashes through Long's liq_price -> respond fails with PositionInsolvent, sweep opens auction, keeper fills!
        eng.challenge_position(long_pos.id, "usdc_lender".into(), 32, 20).unwrap();
        eng.update_mark_price("UM-USDC", 650_000);
        assert!(matches!(
            eng.respond_challenge(long_pos.id, 35),
            Err(MarginError::PositionInsolvent { .. })
        ));
        assert!(eng.sweep_liquidations("UM-USDC", 35).is_empty());
        assert_eq!(eng.positions.iter().find(|p| p.id == long_pos.id).unwrap().status, "auction");
        let (fill, after) = eng
            .bid_liquidation_auction(long_pos.id, "keeper-arb".into(), 300_000_000, 45)
            .unwrap();
        assert_eq!(fill.vault_status, "liquidated");
        assert_eq!(after.settlement_mode, "auction");
        assert_eq!(eng.markets["UM-USDC"].auction_bids_filled, 1);
        assert_eq!(eng.markets["UM-USDC"].liquidations_count, 2);

        // 5. Permissionless P2P pair creation without governance
        let custom = eng
            .post_offer("DOGE.test-USDC", "p2p".into(), "USDC".into(), 50_000_000, 1_200, 2.5, 0, 40)
            .unwrap();
        assert_eq!(custom.market_id, "DOGE.test-USDC");
    }

    #[test]
    fn test_twap_resists_single_block_wick_and_lender_auth() {
        let mut eng = LendingMarginEngine::new();
        eng.update_mark_price("UM-USDC", 1_000_000);
        // 19 normal $10k fills @ $1.00
        for _ in 0..19 {
            eng.update_spot_execution("UM-USDC", 1_000_000, 10_000_000_000);
        }
        // 1 tiny $500 wick crashing spot to $0.50 -> MUST be winsorized to $0.85!
        eng.update_spot_execution("UM-USDC", 500_000, 500_000_000);
        let m = &eng.markets["UM-USDC"];
        assert!(m.mark_price_micro > 985_000, "TWAP must shrug off thin wick: {}", m.mark_price_micro);
        assert_eq!(m.band_low_micro, 850_000);

        // Unauthorized random third party CANNOT challenge a funded vault!
        eng.post_offer("UM-USDC", "real_lender".into(), "USDC".into(), 500_000_000, 800, 3.0, 0, 1).unwrap();
        let (pos, _) = eng.open_margin("UM-USDC", true, 100_000_000, 2.5, 1_000, "bob".into(), 2).unwrap();
        assert!(matches!(
            eng.challenge_position_as_lender(pos.id, "griefer".into(), None, 5, 20),
            Err(MarginError::UnauthorizedChallenger { .. })
        ));
        assert!(eng.challenge_position_as_lender(pos.id, "real_lender".into(), Some(1), 5, 20).is_ok());
    }

    #[test]
    fn test_client_side_r1cs_respond_and_partial_auction_restore() {
        use penumbra_pq_pool::vault_circuit::{
            prove_vault_solvency_with_policy, vault_commitment, vault_terms_hash,
            VaultSolvencyPublic, VaultSolvencyWitness,
        };
        let mut eng = LendingMarginEngine::new();
        eng.update_mark_price("UM-USDC", 1_000_000);
        eng.post_offer("UM-USDC", "lender".into(), "USDC".into(), 1_000_000_000, 800, 3.0, 0, 1).unwrap();
        let (pos, _) = eng.open_margin("UM-USDC", true, 100_000_000, 3.0, 1_000, "bob".into(), 10).unwrap();

        // Client holds private blinding `r_vault` and registers only `(vault_cm, terms_hash)`!
        let wit = VaultSolvencyWitness {
            collateral_micro: pos.collateral_amount_micro,
            debt_principal_micro: pos.debt_principal_micro,
            apr_bps: 800,
            maint_bps: 10_800,
            window_blocks: 20,
            r_vault: [0x5Au8; 32],
        };
        let cm = vault_commitment(&wit, true);
        let th = vault_terms_hash(wit.apr_bps, wit.maint_bps, wit.window_blocks);
        eng.set_vault_r1cs_commitment(pos.id, hex::encode(cm), hex::encode(th)).unwrap();

        eng.challenge_position_as_lender(pos.id, "lender".into(), Some(1), 15, 20).unwrap();
        let pub_in = VaultSolvencyPublic {
            vault_cm: cm,
            terms_hash: th,
            mark_price_micro: 1_000_000,
            blocks_elapsed: 8,
            is_long: true,
        };
        let proof = prove_vault_solvency_with_policy(
            &pub_in,
            &wit,
            ligerito::AdmissionPolicy::Release128,
            12,
        )
        .expect("client R1CS prove");
        let after = eng.respond_challenge_r1cs(pos.id, &proof, 18).expect("validator R1CS verify");
        assert!(after.active_challenge.is_none());
        assert_eq!(after.solvency_responses, 1);

        // Partial Dutch auction: repay $100 of debt while healthy enough -> restores vault to "open"!
        eng.challenge_position_as_lender(pos.id, "lender".into(), Some(1), 20, 30).unwrap();
        eng.sweep_liquidations("UM-USDC", 51);
        // Expired auction bid must be rejected.
        assert!(eng.bid_liquidation_auction(pos.id, "keeper-late".into(), 10_000_000, 1_000_000).is_err());
        let (fill, restored) = eng.bid_liquidation_auction(pos.id, "keeper-fast".into(), 100_000_000, 55).unwrap();
        assert!(fill.restored_open);
        assert_eq!(restored.status, "open");
        assert!(restored.debt_principal_micro < 105_000_000);
        // Slice principal must match remaining debt principal so closing cannot double-repay the lender.
        let remaining_slice_sum: u64 = restored.matched_loans.iter().map(|s| s.principal_micro).sum();
        assert_eq!(remaining_slice_sum, restored.debt_principal_micro);
        eng.close_margin(pos.id, 56).unwrap();
        let offer_after = eng.offers.iter().find(|o| o.offer_id == 1).unwrap();
        assert_eq!(offer_after.lent_micro, 0);
        assert!(
            offer_after.available_micro <= 1_000_000_000 + 10_000,
            "lender must not receive double principal repayment: {}",
            offer_after.available_micro
        );
    }

    #[test]
    fn test_multi_loan_sequential_auction_and_large_trade_winsorization() {
        let mut eng = LendingMarginEngine::new();
        eng.update_mark_price("UM-USDC", 1_000_000);
        for _ in 0..19 {
            eng.update_spot_execution("UM-USDC", 1_000_000, 10_000_000_000);
        }
        // Single huge trade (>5% of window volume) crashing to $0.05 MUST still be winsorized to $0.85!
        eng.update_spot_execution("UM-USDC", 50_000, 50_000_000_000);
        assert_eq!(eng.markets["UM-USDC"].band_low_micro, 850_000);

        let mut eng2 = LendingMarginEngine::new();
        eng2.update_mark_price("UM-USDC", 1_000_000);
        eng2.post_offer("UM-USDC", "lender0".into(), "USDC".into(), 100_000_000, 800, 3.0, 0, 1).unwrap();
        eng2.post_offer("UM-USDC", "lender1".into(), "USDC".into(), 100_000_000, 800, 3.0, 0, 1).unwrap();
        let (pos, _) = eng2.open_margin("UM-USDC", true, 100_000_000, 3.0, 1_000, "bob".into(), 2).unwrap();
        eng2.challenge_position_as_lender(pos.id, "lender0".into(), Some(1), 5, 30).unwrap();
        eng2.sweep_liquidations("UM-USDC", 36);
        // Crash mark so partial bid does NOT restore healthy -> two sequential bids covering debt + interest.
        eng2.update_mark_price("UM-USDC", 500_000);
        let total_owed = eng2.positions[0].auction.as_ref().unwrap().debt_remaining_micro;
        let half = total_owed / 2;
        eng2.bid_liquidation_auction(pos.id, "k1".into(), half, 37).unwrap();
        eng2.bid_liquidation_auction(pos.id, "k2".into(), total_owed - half, 38).unwrap();
        // At mark $0.50, 300M collateral is worth ~$150M against $200M borrowed (underwater).
        // With zero reserve buffer, lenders receive only backed collateral proceeds — NEVER
        // unbacked phantom principal (P3-01).
        let total_avail = eng2.offers[0].available_micro + eng2.offers[1].available_micro;
        assert!(total_avail > 0 && total_avail < 200_000_000, "unexpected backed payout: {total_avail}");
        assert_eq!(eng2.offers[0].lent_micro, 0);
        assert_eq!(eng2.offers[1].lent_micro, 0);
    }

    #[test]
    fn single_block_wash_trades_capped_at_15_pct() {
        let mut eng = LendingMarginEngine::new();
        eng.update_mark_price("UM-USDC", 1_000_000);
        for _ in 0..10 {
            eng.update_spot_execution_at_height("UM-USDC", 10_000_000, 1_000_000_000, 42);
        }
        assert!(eng.markets["UM-USDC"].mark_price_micro <= 1_150_000);
    }

    #[test]
    fn partial_auction_two_lenders_preserves_conservation_and_settled_height() {
        let mut eng = LendingMarginEngine::new();
        eng.update_mark_price("UM-USDC", 1_000_000);
        eng.post_offer("UM-USDC", "lender0".into(), "USDC".into(), 100_000_000, 1_000, 3.0, 0, 1).unwrap();
        eng.post_offer("UM-USDC", "lender1".into(), "USDC".into(), 100_000_000, 1_000, 3.0, 0, 1).unwrap();
        let (pos, _) = eng.open_margin("UM-USDC", true, 100_000_000, 3.0, 1_500, "alice".into(), 2).unwrap();
        eng.challenge_position_as_lender(pos.id, "lender0".into(), Some(1), 5, 30).unwrap();
        eng.sweep_liquidations("UM-USDC", 36);
        let partial_bid = eng.positions[0].debt_principal_micro / 2;
        let (fill, restored) = eng.bid_liquidation_auction(pos.id, "keeper".into(), partial_bid, 37).unwrap();
        assert!(fill.restored_open);
        assert_eq!(restored.interest_settled_height, 37);
        let slice_sum: u64 = restored.matched_loans.iter().map(|s| s.principal_micro).sum();
        assert_eq!(slice_sum, restored.debt_principal_micro);
        eng.close_margin(pos.id, 40).unwrap();
        assert_eq!(eng.offers[0].lent_micro, 0);
        assert_eq!(eng.offers[1].lent_micro, 0);
        assert!(eng.offers[0].available_micro + eng.offers[1].available_micro >= 200_000_000);
    }

    #[test]
    fn partial_auction_unhealthy_then_expiry_and_folded_interest_lent_accounting() {
        // 1. Partial bid that remains unhealthy -> auction expiry preserves accrued interest
        //    without double counting and updates interest_settled_height on auction entry.
        let mut eng = LendingMarginEngine::new();
        eng.update_mark_price("UM-USDC", 1_000_000);
        eng.post_offer("UM-USDC", "lender".into(), "USDC".into(), 1_000_000_000, 2_000, 3.0, 0, 1).unwrap();
        let (pos, _) = eng.open_margin("UM-USDC", true, 100_000_000, 3.0, 2_500, "bob".into(), 10).unwrap();
        let debt_0 = pos.debt_principal_micro;
        // Crash mark so a tiny partial bid stays in auction.
        eng.update_mark_price("UM-USDC", 500_000);
        eng.challenge_position_as_lender(pos.id, "lender".into(), Some(1), 20, 30).unwrap();
        eng.sweep_liquidations("UM-USDC", 10_020);
        assert_eq!(eng.positions[0].interest_settled_height, 10_020);
        let tiny_bid = 1_000;
        let (fill, in_auc) = eng.bid_liquidation_auction(pos.id, "k1".into(), tiny_bid, 10_021).unwrap();
        assert!(!fill.restored_open);
        assert_eq!(in_auc.status, "auction");
        let remaining_slice_int: u64 = in_auc.matched_loans.iter().map(|s| s.accrued_interest_micro).sum();
        assert!(remaining_slice_int > 0, "unpaid auction-entry interest must persist on slice");
        // Expire auction -> in-kind lender seize.
        let settled = eng.sweep_liquidations("UM-USDC", 10_100);
        assert_eq!(settled.len(), 1);
        assert_eq!(settled[0].settlement_mode, "in_kind_lender_seize");
        let offer = eng.offers.iter().find(|o| o.offer_id == 1).unwrap();
        assert_eq!(offer.lent_micro, 0);
        assert!(offer.available_micro <= 1_000_000_000 + debt_0 / 10);

        // 2. Partial auction restore on an offer funding 2 loans never prematurely zeroes lent_micro.
        let mut eng2 = LendingMarginEngine::new();
        eng2.update_mark_price("UM-USDC", 1_000_000);
        eng2.post_offer("UM-USDC", "lender".into(), "USDC".into(), 1_000_000_000, 2_000, 3.0, 0, 1).unwrap();
        let (p1, _) = eng2.open_margin("UM-USDC", true, 100_000_000, 3.0, 2_500, "a".into(), 10).unwrap();
        let (p2, _) = eng2.open_margin("UM-USDC", true, 100_000_000, 3.0, 2_500, "b".into(), 10).unwrap();
        let p2_debt = p2.debt_principal_micro;
        eng2.challenge_position_as_lender(p1.id, "lender".into(), Some(1), 20, 30).unwrap();
        eng2.sweep_liquidations("UM-USDC", 50_020);
        // Raise mark so a tiny bid (< accrued interest) still restores "open" and folds interest.
        eng2.update_mark_price("UM-USDC", 1_500_000);
        let (fill1, restored1) = eng2.bid_liquidation_auction(p1.id, "k".into(), 1_000, 50_021).unwrap();
        assert!(fill1.restored_open);
        assert!(restored1.matched_loans[0].folded_interest_micro > 0);
        eng2.close_margin(p1.id, 50_025).unwrap();
        // p2 is STILL open -> offer.lent_micro MUST equal p2's exact principal!
        assert_eq!(eng2.offers[0].lent_micro, p2_debt);
        eng2.close_margin(p2.id, 50_030).unwrap();
        assert_eq!(eng2.offers[0].lent_micro, 0);
    }

    #[test]
    fn set_vault_r1cs_commitment_bound_rejects_mismatch_and_invalid_hex() {
        let mut eng = LendingMarginEngine::new();
        eng.update_mark_price("UM-USDC", 1_000_000);
        eng.post_offer("UM-USDC", "lender".into(), "USDC".into(), 1_000_000_000, 800, 3.0, 0, 1).unwrap();
        let (pos, _) = eng.open_margin("UM-USDC", true, 100_000_000, 3.0, 1_000, "bob".into(), 10).unwrap();
        assert!(eng.set_vault_r1cs_commitment(pos.id, "not-hex".into(), "zz".into()).is_err());
        let fake = hex::encode([0xAAu8; 32]);
        assert!(eng
            .set_vault_r1cs_commitment_bound(pos.id, [0x42u8; 32], 20, Some(&fake), None)
            .is_err());
        let (cm, th) = eng
            .set_vault_r1cs_commitment_bound(pos.id, [0x42u8; 32], 20, None, None)
            .expect("canonical bound commitment");
        assert_eq!(cm.len(), 64);
        assert_eq!(th.len(), 64);
        // Write-once immutability forbids overwriting even before any challenge is active.
        assert!(eng
            .set_vault_r1cs_commitment(pos.id, cm.clone(), th.clone())
            .is_err());
        assert!(eng
            .set_vault_r1cs_commitment_bound(pos.id, [0x43u8; 32], 24, None, None)
            .is_err());
        // Active challenge also forbids mutating commitment.
        eng.challenge_position_as_lender(pos.id, "lender".into(), Some(1), 15, 20).unwrap();
        assert!(eng.set_vault_r1cs_commitment(pos.id, cm, th).is_err());
        // window_blocks > u16::MAX rejected.
        let (pos2, _) = eng.open_margin("UM-USDC", true, 50_000_000, 2.0, 1_000, "carol".into(), 10).unwrap();
        assert!(eng
            .set_vault_r1cs_commitment_bound(pos2.id, [0x11u8; 32], u16::MAX as u32 + 1, None, None)
            .is_err());
        let (c2a, _) = eng
            .set_vault_r1cs_commitment_bound(pos2.id, [0x11u8; 32], 24, None, None)
            .unwrap();
        // add_collateral unlocks placeholder so borrower can re-bind canonically once.
        eng.add_collateral(pos2.id, 10_000_000).unwrap();
        let (c2b, _) = eng
            .set_vault_r1cs_commitment_bound(pos2.id, [0x12u8; 32], 24, None, None)
            .unwrap();
        assert_ne!(c2a, c2b);
        assert!(eng
            .set_vault_r1cs_commitment_bound(pos2.id, [0x13u8; 32], 24, None, None)
            .is_err());

        // add_collateral MUST reject while an active challenge is open (prevents commitment deadlock).
        eng.challenge_position_as_lender(pos2.id, "lender".into(), Some(1), 15, 20)
            .unwrap();
        assert!(eng.add_collateral(pos2.id, 10_000_000).is_err());
    }

    #[test]
    fn test_underwater_multi_lender_close_uses_full_interest_weights_and_caps_payouts() {
        let mut eng = LendingMarginEngine::new();
        eng.markets.get_mut("UM-USDC").unwrap().reserve_buffer_micro = 0;
        let o1 = eng
            .post_offer("UM-USDC", "lender-a".into(), "USDC".into(), 100_000_000, 1200, 3.0, 30, 1)
            .unwrap();
        let o2 = eng
            .post_offer("UM-USDC", "lender-b".into(), "USDC".into(), 100_000_000, 1200, 3.0, 30, 1)
            .unwrap();
        // Open $250 notional long ($100 margin + $150 debt split across o1 and o2).
        let (pos, _) = eng
            .open_margin("UM-USDC", true, 100_000_000, 2.5, 1_500, "alice".into(), 10)
            .unwrap();
        assert_eq!(pos.matched_loans.len(), 2);
        // Zero reserve_buffer_micro AFTER open_margin (which deposits half the syndicate fee).
        eng.markets.get_mut("UM-USDC").unwrap().reserve_buffer_micro = 0;
        let init_o1 = eng.offers.iter().find(|o| o.offer_id == o1.offer_id).unwrap().available_micro;
        let init_o2 = eng.offers.iter().find(|o| o.offer_id == o2.offer_id).unwrap().available_micro;
        // Let substantial interest accrue and crash mark price well underwater.
        eng.markets.get_mut("UM-USDC").unwrap().mark_price_micro = 400_000;
        let closed = eng.close_margin_inner(pos.id, 10_000, true).unwrap();
        assert_eq!(closed.status, "liquidated");
        let after_o1 = eng.offers.iter().find(|o| o.offer_id == o1.offer_id).unwrap().available_micro;
        let after_o2 = eng.offers.iter().find(|o| o.offer_id == o2.offer_id).unwrap().available_micro;
        let paid1 = after_o1.saturating_sub(init_o1) as u128;
        let paid2 = after_o2.saturating_sub(init_o2) as u128;
        let avail_from_col = (pos.collateral_amount_micro as u128) * 400_000u128 / MICRO;
        assert_eq!(paid1 + paid2, avail_from_col, "exact conservation on underwater close");
        // Both lenders matched equal-rate offers; lender-a (100M) must get strictly >= lender-b (50M)
        // and neither may receive more than their full owed amount.
        assert!(paid1 >= paid2, "first lender must not be underpaid relative to last lender");
    }

    #[test]
    fn test_challenge_blocks_empty_keeper_protocol_and_twap_resists_tiny_eviction() {
        let mut eng = LendingMarginEngine::new();
        eng.post_offer("UM-USDC", "real_lender".into(), "USDC".into(), 200_000_000, 1200, 3.0, 30, 1)
            .unwrap();
        let (pos, _) = eng
            .open_margin("UM-USDC", true, 100_000_000, 2.0, 1_500, "alice".into(), 2)
            .unwrap();
        for bad in ["", "keeper", "protocol", "griefer"] {
            assert!(
                matches!(
                    eng.challenge_position_as_lender(pos.id, bad.into(), None, 5, 30),
                    Err(MarginError::UnauthorizedChallenger { .. })
                ),
                "challenger '{bad}' must be rejected without matching lender loan"
            );
        }
        assert!(eng
            .challenge_position_as_lender(pos.id, "real_lender".into(), None, 5, 30)
            .is_ok());

        for i in 0..20 {
            eng.update_spot_execution_at_height("UM-USDC", 1_000_000, 10_000_000_000, 100 + i);
        }
        for i in 0..30 {
            eng.update_spot_execution_at_height("UM-USDC", 10_000_000, 10_000, 200 + i);
            eng.update_spot_execution_at_height("UM-USDC", 10_000_000, 1, 300 + i);
        }
        let mark = eng.markets["UM-USDC"].mark_price_micro;
        assert!(mark < 1_050_000, "tiny prints must not evict organic TWAP volume: got {mark}");

        // Exact sub-1% amplification check: a $99 wash print at $100 must NOT move the TWAP more
        // than a $101 print at $100, nor inflate avg_vol, nor store un-winsorized prices.
        let mut eng_small = LendingMarginEngine::new();
        let mut eng_big = LendingMarginEngine::new();
        for i in 0..20 {
            eng_small.update_spot_execution_at_height("UM-USDC", 1_000_000, 10_000_000_000, 10 + i);
            eng_big.update_spot_execution_at_height("UM-USDC", 1_000_000, 10_000_000_000, 10 + i);
        }
        eng_small.update_spot_execution_at_height("UM-USDC", 100_000_000, 99_000_000, 40);
        eng_big.update_spot_execution_at_height("UM-USDC", 100_000_000, 101_000_000, 40);
        assert!(
            eng_small.markets["UM-USDC"].mark_price_micro
                <= eng_big.markets["UM-USDC"].mark_price_micro,
            "sub-1% print ({}) must never move TWAP more than larger print ({})",
            eng_small.markets["UM-USDC"].mark_price_micro,
            eng_big.markets["UM-USDC"].mark_price_micro
        );
        assert!(eng_small.markets["UM-USDC"]
            .price_window
            .iter()
            .all(|&(px, _)| px <= 1_150_000));
    }

    #[test]
    fn bid_liquidation_auction_bad_debt_does_not_restore_unbacked_principal() {
        let mut eng = LendingMarginEngine::new();
        let o1 = eng
            .post_offer("UM-USDC", "lender-a".into(), "USDC".into(), 100_000_000, 1200, 3.0, 30, 1)
            .unwrap();
        let (pos, _) = eng
            .open_margin("UM-USDC", true, 50_000_000, 2.0, 1_500, "alice".into(), 2)
            .unwrap();
        assert_eq!(pos.matched_loans.len(), 1);
        let init_avail = eng
            .offers
            .iter()
            .find(|o| o.offer_id == o1.offer_id)
            .unwrap()
            .available_micro;
        let orig_prin = pos.matched_loans[0].principal_micro;

        // Zero reserve buffer so terminal bad debt has ZERO backed reserve draw.
        eng.markets.get_mut("UM-USDC").unwrap().reserve_buffer_micro = 0;

        // Force position into an active auction where collateral is completely exhausted
        // with residual unpaid debt (mark price far below debt / collateral).
        let crash_mark = 100_000u64; // 0.10 USDC
        eng.markets.get_mut("UM-USDC").unwrap().mark_price_micro = crash_mark;
        eng.sweep_liquidations("UM-USDC", 100);

        let (debt_rem, col_rem) = {
            let p = eng.positions.iter().find(|p| p.id == pos.id).unwrap();
            let a = p.auction.as_ref().unwrap();
            (a.debt_remaining_micro, a.collateral_remaining_micro)
        };
        assert!(col_rem > 0 && debt_rem > 0);
        // Check that seizing all remaining collateral at crash_mark leaves residual debt.
        let (_fill, res) = eng
            .bid_liquidation_auction(pos.id, "liq-keeper".into(), debt_rem, 101)
            .unwrap();
        assert_eq!(res.status, "liquidated");

        let offer_after = eng.offers.iter().find(|o| o.offer_id == o1.offer_id).unwrap();
        assert_eq!(offer_after.lent_micro, 0, "residual principal must be written down");
        let restored = offer_after.available_micro.saturating_sub(init_avail);
        // Only actual backed repayment (derived from collateral at discounted auction price)
        // may enter offer.available_micro — never unbacked orig_prin!
        let max_backed = ((col_rem as u128) * (crash_mark as u128) / MICRO) as u64;
        assert!(
            restored <= max_backed && restored < orig_prin,
            "unbacked principal leaked to available_micro: restored={restored}, max_backed={max_backed}, orig_prin={orig_prin}"
        );
    }
}
