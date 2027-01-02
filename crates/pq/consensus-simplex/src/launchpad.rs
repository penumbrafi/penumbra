//! Sniper-Proof TokenFactory Bonding-Curve Launchpad + Shielded Creator Governance & Keyless Treasury.
//!
//! Aligns directly with `penumbrafi/feature/token-factory`:
//! - **Fair Launch**: `MintCapability` burned (`mint_cap_burned = true`) and all bonding-curve
//!   concentrated-LP `LpNft` positions burned (`lp_nfts_burned = true`) -> immutable supply & liquidity.
//! - **Sniper-Proof Uniform Batch Clearing**: All buys/sells within a 3 s JAM slot clear at **one
//!   single uniform clearing price** — block-0 bots and human buyers get the exact same fill price,
//!   with zero mempool snooping and zero sandwiching.
//! - **Shielded Agency & Governance**: Trading fees accrue into a deterministic **Keyless Community
//!   Treasury** (`vault_id = BLAKE3("penumbra2-token-treasury-v1", token_id)` — zero private key!).
//!   Holders cast nullifier-scoped private votes to execute treasury actions (`BuybackAndBurn`,
//!   `FundNestedEscrowMilestone`, `DelegateOperatorNft`) without any founder multisig rug risk.

use std::collections::{BTreeMap, HashSet};

use penumbra_pq_pool::{asset_id_from_denom, blake3_hash, Hash32};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LaunchpadError {
    #[error("invalid token launch parameters: {0}")]
    InvalidParams(String),
    #[error("token {0} not found")]
    TokenNotFound(String),
    #[error("proposal #{0} not found")]
    ProposalNotFound(u64),
    #[error("double-vote rejected: nullifier already spent on proposal #{0}")]
    DoubleVote(u64),
    #[error("insufficient curve liquidity for requested trade")]
    InsufficientLiquidity,
    #[error("insufficient keyless treasury balance: need {needed}, have {have}")]
    InsufficientTreasury { needed: u64, have: u64 },
    #[error("proposal #{0} not approved or already executed")]
    ProposalNotExecutable(u64),
    #[error("subscription is not open for token {0}")]
    SubscriptionClosed(String),
    #[error("derivative position #{0} not found or already closed")]
    DerivativeNotFound(u64),
    #[error("insufficient isolated collateral: need >= {needed}, provided {provided}")]
    InsufficientCollateral { needed: u64, provided: u64 },
    #[error("epoch treasury spend cap exceeded: requested {requested}, remaining {remaining} of cap {cap}")]
    EpochSpendCapExceeded { requested: u64, remaining: u64, cap: u64 },
}

/// Launch charter model: classic fair-launch bonding curve OR 1602 VOC Permanent-Capital Joint-Stock Charter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CharterMode {
    #[default]
    BondingCurve,
    PermanentCapital,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VocSubscriberEntry {
    pub subscriber: String,
    pub quote_committed: u64,
    pub shares_allocated: u64,
    pub height: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DividendDeclaration {
    pub id: u64,
    pub total_quote_micro: u64,
    pub per_share_micro: u64,
    pub eligible_shares: u64,
    pub height: u64,
    pub note: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TreasuryHolding {
    pub symbol: String,
    pub name: String,
    /// Asset class: `"Crypto"`, `"Tokenized Equity"`, `"Commodity"`, or `"Fixed Income"`.
    pub asset_class: String,
    /// Quantity held scaled by 1e6 (`1_000_000 == 1.000000` units).
    pub quantity_micro: u64,
    /// Total cost basis spent from treasury in micro-quote (`1e6`).
    pub cost_basis_quote_micro: u64,
    /// Current mark price per 1.0 unit in micro-quote (`1e6`).
    pub mark_price_quote_micro: u64,
    /// Current market value in micro-quote (`quantity_micro * mark_price / 1e6`).
    pub value_quote_micro: u64,
}

/// Catalog of real-world & crypto assets a Syndicate treasury can co-own (mark prices in micro-USDC).
pub fn treasury_asset_spec(symbol: &str) -> Option<(&'static str, &'static str, &'static str, u64)> {
    match symbol.trim().to_uppercase().as_str() {
        "PBTC" | "BTC" | "BTC.TEST" | "TBTC" => Some(("BTC.test", "Bitcoin Testnet", "Crypto", 80_000_000_000)),
        "OPZEC" | "PZEC" | "ZEC" | "TAZ" => Some(("TAZ", "Zcash Testnet", "Crypto", 40_000_000)),
        "UM" => Some(("UM", "Penumbra", "Crypto", 500_000)),
        "TSPY" | "SPY" => Some(("tSPY", "S&P 500 ETF (Tokenized)", "Tokenized Equity", 585_000_000)),
        "TNVDA" | "NVDA" => Some(("tNVDA", "NVIDIA Corp. (Tokenized)", "Tokenized Equity", 138_000_000)),
        "TAAPL" | "AAPL" => Some(("tAAPL", "Apple Inc. (Tokenized)", "Tokenized Equity", 232_000_000)),
        "TTSLA" | "TSLA" => Some(("tTSLA", "Tesla Inc. (Tokenized)", "Tokenized Equity", 345_000_000)),
        "TGOLD" | "GOLD" => Some(("tGOLD", "Physical Gold oz (Tokenized)", "Commodity", 2_680_000_000)),
        "TTBILL" | "TBILL" => Some(("tTBILL", "US Treasury 3M Bill (Tokenized)", "Fixed Income", 100_000_000)),
        _ => None,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LegalEntityAttestation {
    pub jurisdiction: String,
    pub entity_name: String,
    pub file_number: String,
    pub registered_agent: String,
    pub operating_agreement_hash: String,
    pub attested_height: u64,
    #[serde(default)]
    pub formation_order_id: Option<String>,
}

fn default_voc_max_epoch_spend_bps() -> u16 {
    2_500
}

/// 1602 VOC Joint-Stock Charter state: permanent non-redeemable capital, open uniform-price IPO,
/// freely transferable shielded shares, and pro-rata dividend distributions.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VocCharterState {
    pub subscription_open: bool,
    pub issue_price_micro: u64,
    pub target_quote_micro: u64,
    pub raised_quote_micro: u64,
    /// Share of IPO proceeds permanently locked in keyless company treasury (default 7000 = 70%).
    pub permanent_treasury_bps: u16,
    /// Permanent capital invariant: treasury principal cannot be redeemed/liquidated by individual holders.
    pub non_redeemable: bool,
    /// Strict limited liability: shareholders & isolated derivative positions can lose at most their posted stake.
    pub limited_liability: bool,
    pub subscribers: Vec<VocSubscriberEntry>,
    pub dividends_paid_quote: u64,
    pub dividends: Vec<DividendDeclaration>,
    /// Hard cumulative per-epoch treasury spend cap (clamped to `<= 2500` bps = 25%).
    #[serde(default = "default_voc_max_epoch_spend_bps")]
    pub max_epoch_spend_bps: u16,
    #[serde(default)]
    pub spend_epoch: u64,
    #[serde(default)]
    pub epoch_treasury_base_quote: u64,
    #[serde(default)]
    pub epoch_treasury_spent_quote: u64,
}

/// Collateralized secondary-market derivative instruments (Amsterdam Exchange 1602-1609:
/// forwards, covered options, and isolated-margin limited-liability short selling).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DerivativeKind {
    ForwardLong,
    ForwardShort,
    CoveredCall,
    CashSecuredPut,
    ShortSale,
}

/// Isolated-margin, strictly limited-liability derivative position on a launched share.
/// Max loss is cryptographically bounded to `collateral_locked_micro` — zero cross-account debt or recourse!
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DerivativePosition {
    pub id: u64,
    pub kind: DerivativeKind,
    pub owner: String,
    pub shares: u64,
    pub strike_price_micro: u64,
    pub entry_spot_micro: u64,
    pub collateral_locked_micro: u64,
    pub treasury_fee_paid_micro: u64,
    pub liquidation_price_micro: u64,
    pub expiry_height: u64,
    pub created_height: u64,
    pub status: String,
    pub realized_pnl_micro: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CurveType {
    Linear,
    Exponential,
}

/// One constant-price concentrated LP tranche along the bonding curve (mirrors Penumbra DEX LP positions).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CurveTranche {
    pub index: u32,
    /// Price in quote units per 1 whole token (scaled by `1e6` for deterministic integer math).
    pub price_micro_quote: u64,
    /// Remaining token supply in this tranche (whole tokens).
    pub token_reserve: u64,
    /// Accumulated quote reserve paid into this tranche (micro-quote units).
    pub quote_reserve: u64,
    /// Deterministic LpNft asset ID (burned on fair launch!).
    pub lp_nft_id: Hash32,
    /// True for immutable fair-launch bonding-curve LPs; false for organic DEX market-maker LPs!
    #[serde(default = "default_true")]
    pub is_burned_curve: bool,
    /// Owner label (`"burned-curve"` or market maker address/tag).
    #[serde(default = "default_curve_owner")]
    pub owner: String,
}

fn default_true() -> bool {
    true
}

fn default_curve_owner() -> String {
    "burned-curve".to_string()
}

/// Real on-chain activity event surfaced in the live chain tape across blocks, DEX, launchpad & escrow.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChainTapeEvent {
    pub id: u64,
    pub height: u64,
    pub timestamp_sec: u64,
    pub kind: String,
    pub symbol: String,
    pub quote_asset: String,
    pub summary: String,
    pub token_id: Option<String>,
}

/// Treasury action executable ONLY by shielded holder governance vote (zero founder private key!).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GovernanceAction {
    /// Use keyless treasury quote reserve to buy tokens off the curve and permanently burn them (`ActionBurn`).
    BuybackAndBurn { quote_amount: u64 },
    /// Fund a 2-of-3 Nested-FROST Escrow milestone (e.g. hire creator/dev/AI agent, dispute-protected by Penumbra).
    FundNestedEscrowMilestone {
        recipient_label: String,
        quote_amount: u64,
    },
    /// Delegate a scoped, revocable Operator NFT over treasury spending caps to a creator or AI agent.
    DelegateOperatorNft {
        operator_label: String,
        max_spend_per_epoch: u64,
    },
    /// VOC Permanent-Capital dividend: distribute profits pro-rata to shielded shareholders while
    /// keeping the underlying enterprise capital permanently intact.
    DeclareDividend {
        quote_amount: u64,
    },
    /// Attach or update a real-world statutory legal wrapper (e.g. Delaware DAO LLC § 18-1101,
    /// Wyoming DUNA, or Marshall Islands DAO LLC) on the Syndicate's on-chain charter.
    AttachLegalWrapper {
        jurisdiction: String,
        entity_name: String,
        file_number: String,
        registered_agent: String,
    },
    /// Co-ownership allocation: convert cash from the Syndicate's programmatic treasury into
    /// Bitcoin, tokenized equities (tSPY/tNVDA/tAAPL/tTSLA), gold (tGOLD), or T-Bills (tTBILL).
    AllocateTreasuryAsset {
        asset_symbol: String,
        quote_amount: u64,
    },
}

/// Shielded token governance proposal over a coin's keyless treasury.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenProposal {
    pub id: u64,
    pub title: String,
    pub description: String,
    pub action: GovernanceAction,
    pub votes_for: u64,
    pub votes_against: u64,
    pub quorum_required: u64,
    pub executed: bool,
    pub execution_note: Option<String>,
    #[serde(default)]
    pub spent_vote_nullifiers: HashSet<Hash32>,
}

/// One queued trade inside the current 3 s JAM slot (cleared together at ONE uniform price!).
#[derive(Clone, Debug)]
pub struct BatchOrder {
    pub trader: String,
    pub is_buy: bool,
    /// For buys: quote micro-units in. For sells: whole tokens in.
    pub amount_in: u64,
}

/// One OHLCV candlestick bucket for interactive TradingView / lightweight-charts rendering.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenCandle {
    /// Unix timestamp in seconds (monotonic, compatible with `lightweight-charts` `UTCTimestamp`).
    pub time: u64,
    pub open_micro: u64,
    pub high_micro: u64,
    pub low_micro: u64,
    pub close_micro: u64,
    pub volume_quote: u64,
}

/// Uniform-price fill receipt proving every participant in the slot got the exact same price (sniper-proof!).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchFillReceipt {
    pub trader: String,
    pub is_buy: bool,
    pub amount_in: u64,
    pub amount_out: u64,
    pub fee_to_treasury: u64,
    pub uniform_clearing_price_micro: u64,
    pub slot_height: u64,
    pub timestamp_sec: u64,
}

/// Launched TokenFactory coin with immutable bonding-curve liquidity, keyless treasury, and shielded governance.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LaunchedToken {
    pub token_id: String,
    pub asset_id: String,
    pub name: String,
    pub symbol: String,
    pub quote_asset: String,
    pub curve: CurveType,
    pub total_supply: u64,
    pub circulating_supply: u64,
    pub burned_supply: u64,
    pub start_price_micro: u64,
    pub end_price_micro: u64,
    pub fee_bps: u16,
    /// Provably burned `MintCapability` (fixed supply, zero inflation rug!).
    pub mint_cap_burned: bool,
    /// Provably burned bonding-curve `LpNft`s (immutable liquidity, zero LP rug!).
    pub lp_nfts_burned: bool,
    /// Deterministic Keyless Community Treasury ID (zero private key!).
    pub treasury_vault_id: String,
    /// Accumulated quote fees in the keyless treasury (micro-quote units).
    pub treasury_quote_balance: u64,
    /// Delegated operator/AI-agent label (only granted via holder governance!).
    pub active_operator_nft: Option<String>,
    /// Current spot price along the bonding curve (micro-quote per token).
    pub spot_price_micro: u64,
    /// Fully diluted market cap in micro-quote (`total_supply * spot_price_micro`).
    pub market_cap_micro: u64,
    /// Price change percentage since launch (`(spot - start) / start * 100`).
    pub change_pct: f64,
    /// Bonding curve completion progress (`0.0` .. `100.0`).
    pub progress_pct: f64,
    /// Total volume traded in quote micro-units.
    pub volume_quote: u64,
    pub tranches: Vec<CurveTranche>,
    pub candles: Vec<TokenCandle>,
    pub proposals: Vec<TokenProposal>,
    pub recent_fills: Vec<BatchFillReceipt>,
    pub created_at_ms: u64,
    /// Charter structure (`bonding_curve` or 1602 VOC `permanent_capital`).
    #[serde(default)]
    pub charter_mode: CharterMode,
    /// Present when launched as a 1602 VOC Permanent-Capital Joint-Stock Charter.
    #[serde(default)]
    pub voc_charter: Option<VocCharterState>,
    /// Active & settled limited-liability secondary-market derivatives (forwards, options, shorts).
    #[serde(default)]
    pub derivatives: Vec<DerivativePosition>,
    /// Cumulative net revenue routed into this syndicate's keyless treasury from linked encrypted storefronts.
    #[serde(default)]
    pub storefront_revenue_quote: u64,
    /// Optional real-world statutory legal wrapper attached to this Syndicate Launchpad coin
    /// (e.g., Delaware DAO LLC under § 18-1101, Wyoming DUNA, Marshall Islands DAO LLC).
    #[serde(default)]
    pub legal_entity: Option<LegalEntityAttestation>,
    /// Co-owned multi-asset holdings inside this Syndicate's programmatic treasury (BTC.test, tNVDA, tSPY, tGOLD, etc.).
    #[serde(default)]
    pub treasury_holdings: Vec<TreasuryHolding>,
    /// Total Net Asset Value (cash `treasury_quote_balance` + sum of `treasury_holdings` market values) in micro-quote.
    #[serde(default)]
    pub total_nav_quote_micro: u64,
    /// Net Asset Value per circulating share in micro-quote (`total_nav_quote_micro / circulating_supply`).
    #[serde(default)]
    pub nav_per_share_micro: u64,
}

/// Parameters to fair-launch a new sniper-proof bonding-curve token.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenLaunchParams {
    pub name: String,
    pub symbol: String,
    pub quote_asset: String,
    pub total_supply: u64,
    pub start_price_micro: u64,
    pub end_price_micro: u64,
    pub curve: CurveType,
    pub num_positions: u32,
    pub fee_bps: u16,
    #[serde(default)]
    pub charter_mode: CharterMode,
    /// For `PermanentCapital` (VOC Charter): target IPO raise in micro-quote (defaults to 25% of supply * start_price).
    #[serde(default)]
    pub subscription_target_quote: Option<u64>,
    /// For `PermanentCapital`: share of raised capital permanently locked into treasury (default 7000 = 70%).
    #[serde(default)]
    pub permanent_treasury_bps: Option<u16>,
}

/// Pure-integer Q32.32 natural logarithm `ln(num / den)` for `num >= den > 0`.
/// Zero floating-point / `libm` dependency — bit-for-bit identical across all CPU architectures.
fn ln_ratio_q32(num: u128, den: u128) -> u128 {
    const SCALE: u128 = 1u128 << 32;
    const LN2_Q32: u128 = 2_977_044_472; // floor(ln(2) * 2^32)
    if num <= den || den == 0 {
        return 0;
    }
    let n_bits = 128 - num.leading_zeros();
    let d_bits = 128 - den.leading_zeros();
    let norm_num = if n_bits > 32 {
        num >> (n_bits - 32)
    } else {
        num << (32 - n_bits)
    };
    let norm_den = if d_bits > 32 {
        den >> (d_bits - 32)
    } else {
        den << (32 - d_bits)
    };
    let mut k_signed = (n_bits as i64) - (d_bits as i64);
    let mut r = (norm_num << 32) / norm_den;
    if r < SCALE {
        r <<= 1;
        k_signed -= 1;
    } else if r >= 2 * SCALE {
        r >>= 1;
        k_signed += 1;
    }
    let k = k_signed.max(0) as u128;
    // Hyperbolic identity for r in [1, 2): u = (r - 1) / (r + 1) in [0, 1/3),
    // ln(r) = 2 * (u + u^3/3 + u^5/5 + ... + u^13/13) — accurate to >30 bits.
    let u = ((r - SCALE) << 32) / (r + SCALE);
    let u2 = (u * u) >> 32;
    let mut p = u;
    let mut acc = u;
    for m in [3u128, 5, 7, 9, 11, 13] {
        p = (p * u2) >> 32;
        acc += p / m;
    }
    k.saturating_mul(LN2_Q32).saturating_add(acc * 2)
}

/// Pure-integer Q32.32 exponential `round(start * exp(x / 2^32))`, clamped to `[start, end]`.
fn exp_scaled_q32(start: u64, x_q32: u128, end: u64) -> u64 {
    const SCALE: u128 = 1u128 << 32;
    const LN2_Q32: u128 = 2_977_044_472;
    if end <= start || x_q32 == 0 {
        return start.max(1);
    }
    let q = x_q32 / LN2_Q32;
    let f = x_q32 % LN2_Q32; // in [0, ln(2))
    let mut term = SCALE;
    let mut sum = SCALE;
    for i in 1u128..=14 {
        term = ((term * f) >> 32) / i;
        if term == 0 {
            break;
        }
        sum += term;
    }
    let prod = (start as u128).saturating_mul(sum);
    let val = if q < 32 {
        let rshift = (32 - q) as u32;
        let half = 1u128 << (rshift - 1);
        prod.saturating_add(half) >> rshift
    } else {
        let lshift = q - 32;
        if lshift >= 64 {
            end as u128
        } else {
            prod.checked_shl(lshift as u32).unwrap_or(end as u128)
        }
    };
    val.clamp(start as u128, end as u128) as u64
}

/// Deterministic integer bonding-curve tranche price (zero `f64` / `libm` calls).
pub fn deterministic_tranche_price(
    curve: CurveType,
    start_price_micro: u64,
    end_price_micro: u64,
    idx: u32,
    num_pos: u32,
) -> u64 {
    if num_pos <= 1 || idx == 0 || end_price_micro <= start_price_micro {
        return start_price_micro.max(1);
    }
    if idx >= num_pos - 1 {
        return end_price_micro.max(1);
    }
    let d = (num_pos - 1) as u128;
    let start = start_price_micro as u128;
    let end = end_price_micro as u128;
    match curve {
        CurveType::Linear => {
            let span = end - start;
            let p = start + (span * (idx as u128) + d / 2) / d;
            p.clamp(start, end).max(1) as u64
        }
        CurveType::Exponential => {
            let ln_ratio = ln_ratio_q32(end, start);
            let x = (ln_ratio.saturating_mul(idx as u128)) / d;
            exp_scaled_q32(start_price_micro, x, end_price_micro).max(1)
        }
    }
}

/// In-memory TokenFactory Launchpad & Shielded Governance state machine.
#[derive(Clone, Debug, Default)]
pub struct TokenLaunchpad {
    pub tokens: BTreeMap<String, LaunchedToken>,
    next_proposal_id: u64,
    next_derivative_id: u64,
    next_dividend_id: u64,
}

impl TokenLaunchpad {
    pub fn new() -> Self {
        Self {
            tokens: BTreeMap::new(),
            next_proposal_id: 1,
            next_derivative_id: 1,
            next_dividend_id: 1,
        }
    }

    /// 1-click Fair Launch: creates the token, commits 100% of supply across `num_positions`
    /// concentrated-LP curve tranches, burns `MintCapability` + all `LpNft`s, and initializes
    /// its deterministic Keyless Community Treasury.
    pub fn launch_token(
        &mut self,
        params: TokenLaunchParams,
        now_ms: u64,
    ) -> Result<LaunchedToken, LaunchpadError> {
        let sym = params.symbol.trim().to_uppercase();
        let name = params.name.trim().to_string();
        if sym.is_empty() || sym.len() > 16 || name.is_empty() {
            return Err(LaunchpadError::InvalidParams(
                "name and symbol (1-16 chars) required".into(),
            ));
        }
        if params.total_supply < 100 {
            return Err(LaunchpadError::InvalidParams("total_supply must be >= 100".into()));
        }
        if params.start_price_micro == 0 || params.end_price_micro < params.start_price_micro {
            return Err(LaunchpadError::InvalidParams(
                "end_price must be >= start_price > 0".into(),
            ));
        }
        if params.fee_bps > 1_000 {
            return Err(LaunchpadError::InvalidParams("fee_bps must be <= 1000 (10%)".into()));
        }
        if self
            .tokens
            .values()
            .any(|t| t.symbol.eq_ignore_ascii_case(&sym))
        {
            return Err(LaunchpadError::InvalidParams(format!(
                "token symbol '{sym}' is already registered"
            )));
        }
        let num_pos = params.num_positions.clamp(4, 64);

        let token_id_bytes = blake3_hash(
            b"penumbra2-token-factory-id-v1",
            format!("{sym}:{name}:{now_ms}:{}", self.tokens.len()).as_bytes(),
        );
        let token_id = hex::encode(token_id_bytes);
        let asset_id = hex::encode(asset_id_from_denom(&format!("tf/{token_id}/{sym}")));
        let treasury_vault_id = hex::encode(blake3_hash(
            b"penumbra2-token-treasury-v1",
            &token_id_bytes,
        ));

        let per_tranche = params.total_supply / (num_pos as u64);
        let mut remainder = params.total_supply % (num_pos as u64);
        let mut tranches = Vec::with_capacity(num_pos as usize);

        let mut prev_price: u64 = 1;
        for idx in 0..num_pos {
            let raw_price = deterministic_tranche_price(
                params.curve,
                params.start_price_micro,
                params.end_price_micro,
                idx,
                num_pos,
            );
            let price = raw_price.max(prev_price);
            prev_price = price;
            let extra = if remainder > 0 {
                remainder -= 1;
                1
            } else {
                0
            };
            let lp_nft_id = blake3_hash(
                b"penumbra2-burned-lpnft-v1",
                format!("{token_id}:{idx}:{price}").as_bytes(),
            );
            tranches.push(CurveTranche {
                index: idx,
                price_micro_quote: price,
                token_reserve: per_tranche + extra,
                quote_reserve: 0,
                lp_nft_id,
                is_burned_curve: true,
                owner: "burned-curve".to_string(),
            });
        }

        let start_sec = (now_ms / 1000).max(1_700_000_000);
        let initial_candle = TokenCandle {
            time: start_sec,
            open_micro: params.start_price_micro,
            high_micro: params.start_price_micro,
            low_micro: params.start_price_micro,
            close_micro: params.start_price_micro,
            volume_quote: 0,
        };
        let voc_charter = if params.charter_mode == CharterMode::PermanentCapital {
            let treasury_bps = params.permanent_treasury_bps.unwrap_or(7_000).clamp(5_000, 9_000);
            let default_target = (params.total_supply / 4).saturating_mul(params.start_price_micro).max(1_000_000);
            Some(VocCharterState {
                subscription_open: true,
                issue_price_micro: params.start_price_micro,
                target_quote_micro: params.subscription_target_quote.unwrap_or(default_target).max(1),
                raised_quote_micro: 0,
                permanent_treasury_bps: treasury_bps,
                non_redeemable: true,
                limited_liability: true,
                subscribers: Vec::new(),
                dividends_paid_quote: 0,
                dividends: Vec::new(),
                max_epoch_spend_bps: 2_500,
                spend_epoch: 0,
                epoch_treasury_base_quote: 0,
                epoch_treasury_spent_quote: 0,
            })
        } else {
            None
        };
        let token = LaunchedToken {
            token_id: token_id.clone(),
            asset_id,
            name,
            symbol: sym,
            quote_asset: params.quote_asset,
            curve: params.curve,
            total_supply: params.total_supply,
            circulating_supply: 0,
            burned_supply: 0,
            start_price_micro: params.start_price_micro,
            end_price_micro: params.end_price_micro,
            fee_bps: params.fee_bps,
            mint_cap_burned: true,
            lp_nfts_burned: true,
            treasury_vault_id,
            treasury_quote_balance: 0,
            active_operator_nft: None,
            spot_price_micro: params.start_price_micro,
            market_cap_micro: params.total_supply.saturating_mul(params.start_price_micro),
            change_pct: 0.0,
            progress_pct: 0.0,
            volume_quote: 0,
            tranches,
            candles: vec![initial_candle],
            proposals: Vec::new(),
            recent_fills: Vec::new(),
            created_at_ms: now_ms,
            charter_mode: params.charter_mode,
            voc_charter,
            derivatives: Vec::new(),
            storefront_revenue_quote: 0,
            legal_entity: None,
            treasury_holdings: Vec::new(),
            total_nav_quote_micro: 0,
            nav_per_share_micro: 0,
        };
        self.tokens.insert(token_id, token.clone());
        Ok(token)
    }

    /// Execute a **sniper-proof uniform-price slot batch** of buys (or sells) against a token's
    /// bonding curve. EVERY buyer in the same slot receives the **exact same uniform clearing price**!
    pub fn execute_uniform_slot_batch(
        &mut self,
        token_id: &str,
        orders: &[BatchOrder],
        slot_height: u64,
    ) -> Result<Vec<BatchFillReceipt>, LaunchpadError> {
        let now_sec = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1_700_000_000);
        self.execute_uniform_slot_batch_at(token_id, orders, slot_height, now_sec)
    }

    /// Execute a uniform-price slot batch at an explicit candle timestamp (seconds).
    pub fn execute_uniform_slot_batch_at(
        &mut self,
        token_id: &str,
        orders: &[BatchOrder],
        slot_height: u64,
        timestamp_sec: u64,
    ) -> Result<Vec<BatchFillReceipt>, LaunchpadError> {
        let mut working = self
            .tokens
            .get(token_id)
            .ok_or_else(|| LaunchpadError::TokenNotFound(token_id.to_string()))?
            .clone();
        if working.charter_mode == CharterMode::PermanentCapital
            && working.voc_charter.as_ref().map(|v| v.subscription_open) == Some(true)
        {
            return Err(LaunchpadError::InvalidParams(
                "secondary batch trading is locked while permanent-capital IPO is open".into(),
            ));
        }
        let token = &mut working;

        let prev_spot = token.spot_price_micro;
        let mut slot_volume_quote: u64 = 0;
        let mut slot_high = prev_spot;
        let mut slot_low = prev_spot;
        let mut receipts = Vec::with_capacity(orders.len());

        // 1. Aggregate all buys in the slot -> sweep tranches once -> split output pro-rata (ZERO sniper edge!)
        let buys: Vec<&BatchOrder> = orders.iter().filter(|o| o.is_buy && o.amount_in > 0).collect();
        let sells: Vec<&BatchOrder> = orders
            .iter()
            .filter(|o| !o.is_buy && o.amount_in > 0)
            .collect();
        if buys.is_empty() && sells.is_empty() {
            return Err(LaunchpadError::InvalidParams(
                "at least one non-zero buy or sell order required".into(),
            ));
        }
        if !buys.is_empty() {
            let mut net_per_buyer = Vec::with_capacity(buys.len());
            let mut total_net_quote: u128 = 0;
            let mut fees = Vec::with_capacity(buys.len());
            for b in &buys {
                let fee = ((b.amount_in as u128) * (token.fee_bps as u128) / 10_000) as u64;
                let net = b.amount_in.saturating_sub(fee);
                total_net_quote += net as u128;
                net_per_buyer.push(net);
                fees.push(fee);
            }

            let mut remaining_quote = total_net_quote;
            let mut total_tokens_out: u128 = 0;
            let mut swept: Vec<(usize, u64)> = Vec::new();
            for (idx, tr) in token.tranches.iter_mut().enumerate() {
                if remaining_quote == 0 || tr.token_reserve == 0 {
                    continue;
                }
                let max_affordable = remaining_quote / (tr.price_micro_quote as u128);
                if max_affordable == 0 {
                    break;
                }
                let take = max_affordable.min(tr.token_reserve as u128) as u64;
                let cost = (take as u128) * (tr.price_micro_quote as u128);
                let cost_u64 = cost.min(u64::MAX as u128) as u64;
                tr.token_reserve -= take;
                tr.quote_reserve = tr.quote_reserve.saturating_add(cost_u64);
                remaining_quote -= cost;
                total_tokens_out += take as u128;
                swept.push((idx, take));
            }
            if total_tokens_out == 0 {
                return Err(LaunchpadError::InsufficientLiquidity);
            }
            // Distribute pro-rata preserving exact equal-buyer symmetry; unwind any
            // integer-division dust LIFO across swept tranches capped at each tranche's
            // own `take` so no token ever crosses price tiers or orphans quote reserves.
            let allocations: Vec<u64> = net_per_buyer
                .iter()
                .map(|&net| ((net as u128) * total_tokens_out / total_net_quote) as u64)
                .collect();
            let allocated_sum: u128 = allocations.iter().map(|&a| a as u128).sum();
            if allocated_sum == 0 {
                // Full dust unwind: restore exact tranche reserves without touching candles/fills.
                for (idx, take) in swept.into_iter().rev() {
                    let tr = &mut token.tranches[idx];
                    tr.token_reserve = tr.token_reserve.saturating_add(take);
                    let refund = (take as u128)
                        .saturating_mul(tr.price_micro_quote as u128)
                        .min(tr.quote_reserve as u128) as u64;
                    tr.quote_reserve = tr.quote_reserve.saturating_sub(refund);
                }
                return Err(LaunchpadError::InsufficientLiquidity);
            }
            let mut dust = total_tokens_out.saturating_sub(allocated_sum) as u64;
            if dust > 0 {
                for (idx, take) in swept.iter_mut().rev() {
                    if dust == 0 {
                        break;
                    }
                    let back = dust.min(*take);
                    let tr = &mut token.tranches[*idx];
                    tr.token_reserve = tr.token_reserve.saturating_add(back);
                    let refund = (back as u128)
                        .saturating_mul(tr.price_micro_quote as u128)
                        .min(tr.quote_reserve as u128) as u64;
                    tr.quote_reserve = tr.quote_reserve.saturating_sub(refund);
                    remaining_quote = remaining_quote.saturating_add(refund as u128);
                    *take -= back;
                    dust -= back;
                }
            }
            for &(idx, kept) in &swept {
                if kept > 0 {
                    let p = token.tranches[idx].price_micro_quote;
                    slot_high = slot_high.max(p);
                    slot_low = slot_low.min(p);
                }
            }
            let spent_net_quote = total_net_quote.saturating_sub(remaining_quote);
            let uniform_price = (spent_net_quote / allocated_sum).max(1) as u64;
            slot_high = slot_high.max(uniform_price);
            slot_low = slot_low.min(uniform_price);

            for (((b, &buyer_tokens), &net), &raw_fee) in buys
                .iter()
                .zip(allocations.iter())
                .zip(net_per_buyer.iter())
                .zip(fees.iter())
            {
                // Scale fee and filled quote proportionally whenever unspent quote remains
                // (curve exhaustion OR indivisible tranche boundary).
                let filled_ratio_fee = if spent_net_quote < total_net_quote && total_net_quote > 0 {
                    ((raw_fee as u128) * spent_net_quote / total_net_quote) as u64
                } else {
                    raw_fee
                };
                let filled_quote = if spent_net_quote < total_net_quote && total_net_quote > 0 {
                    ((net as u128) * spent_net_quote / total_net_quote) as u64 + filled_ratio_fee
                } else {
                    b.amount_in
                };
                token.treasury_quote_balance =
                    token.treasury_quote_balance.saturating_add(filled_ratio_fee);
                token.volume_quote = token.volume_quote.saturating_add(filled_quote);
                slot_volume_quote = slot_volume_quote.saturating_add(filled_quote);
                let rec = BatchFillReceipt {
                    trader: b.trader.clone(),
                    is_buy: true,
                    amount_in: filled_quote,
                    amount_out: buyer_tokens,
                    fee_to_treasury: filled_ratio_fee,
                    uniform_clearing_price_micro: uniform_price,
                    slot_height,
                    timestamp_sec,
                };
                token.recent_fills.insert(0, rec.clone());
                receipts.push(rec);
            }
            token.circulating_supply = token
                .circulating_supply
                .saturating_add(allocated_sum as u64);
        }

        // 2. Aggregate all sells in the slot -> sweep descending filled tranches -> pro-rata quote payout!
        if !sells.is_empty() {
            if token.circulating_supply == 0 {
                return Err(LaunchpadError::InsufficientLiquidity);
            }
            let total_tokens_in: u128 = sells.iter().map(|s| s.amount_in as u128).sum();
            let capped_sell_tokens = total_tokens_in.min(token.circulating_supply as u128);
            let mut rem_tokens = capped_sell_tokens;
            let mut total_gross_quote: u128 = 0;

            for tr in token.tranches.iter_mut().rev() {
                if rem_tokens == 0 || tr.quote_reserve == 0 {
                    continue;
                }
                let max_refundable_tokens = (tr.quote_reserve as u128) / (tr.price_micro_quote as u128);
                if max_refundable_tokens == 0 {
                    continue;
                }
                let give_back = rem_tokens.min(max_refundable_tokens) as u64;
                let payout = (give_back as u128) * (tr.price_micro_quote as u128);
                let payout_u64 = payout.min(u64::MAX as u128) as u64;
                tr.token_reserve = tr.token_reserve.saturating_add(give_back);
                tr.quote_reserve = tr.quote_reserve.saturating_sub(payout_u64);
                rem_tokens -= give_back as u128;
                total_gross_quote += payout;
                slot_high = slot_high.max(tr.price_micro_quote);
                slot_low = slot_low.min(tr.price_micro_quote);
            }
            let sold_tokens = capped_sell_tokens - rem_tokens;
            if sold_tokens == 0 {
                return Err(LaunchpadError::InsufficientLiquidity);
            }
            let uniform_price = (total_gross_quote / sold_tokens).max(1) as u64;
            slot_high = slot_high.max(uniform_price);
            slot_low = slot_low.min(uniform_price);
            for s in &sells {
                let filled_amount_in = if sold_tokens < total_tokens_in {
                    (((s.amount_in as u128) * sold_tokens) / total_tokens_in)
                        .min(u64::MAX as u128) as u64
                } else {
                    s.amount_in
                };
                let gross = if sold_tokens < total_tokens_in {
                    if filled_amount_in == 0 {
                        0
                    } else {
                        (((filled_amount_in as u128) * total_gross_quote) / sold_tokens)
                            .min(u64::MAX as u128) as u64
                    }
                } else {
                    (((s.amount_in as u128) * total_gross_quote) / total_tokens_in)
                        .min(u64::MAX as u128) as u64
                };
                let fee = ((gross as u128) * (token.fee_bps as u128) / 10_000) as u64;
                let net_out = gross.saturating_sub(fee);
                token.treasury_quote_balance = token.treasury_quote_balance.saturating_add(fee);
                token.volume_quote = token.volume_quote.saturating_add(gross);
                slot_volume_quote = slot_volume_quote.saturating_add(gross);
                let rec = BatchFillReceipt {
                    trader: s.trader.clone(),
                    is_buy: false,
                    amount_in: filled_amount_in,
                    amount_out: net_out,
                    fee_to_treasury: fee,
                    uniform_clearing_price_micro: uniform_price,
                    slot_height,
                    timestamp_sec,
                };
                token.recent_fills.insert(0, rec.clone());
                receipts.push(rec);
            }
            token.circulating_supply = token.circulating_supply.saturating_sub(sold_tokens as u64);
        }

        // Update spot price (anchored to burned curve / deep asks), market cap, % change, progress, and OHLCV candle!
        token.spot_price_micro = Self::recompute_anchored_spot_price(token, token.end_price_micro);
        token.market_cap_micro = token.total_supply.saturating_mul(token.spot_price_micro);
        token.change_pct = if token.start_price_micro > 0 {
            ((token.spot_price_micro as f64 - token.start_price_micro as f64)
                / (token.start_price_micro as f64))
                * 100.0
        } else {
            0.0
        };
        token.progress_pct = if token.total_supply > 0 {
            ((token.circulating_supply.saturating_add(token.burned_supply) as f64
                / token.total_supply as f64)
                * 100.0)
                .clamp(0.0, 100.0)
        } else {
            0.0
        };

        let close_p = token.spot_price_micro;
        slot_high = slot_high.max(close_p);
        slot_low = slot_low.min(close_p);
        // Ensure strictly monotonic candle timestamps for lightweight-charts!
        let last_time = token.candles.last().map(|c| c.time).unwrap_or(0);
        if let Some(last) = token.candles.last_mut().filter(|c| timestamp_sec <= c.time + 2) {
            last.high_micro = last.high_micro.max(slot_high);
            last.low_micro = last.low_micro.min(slot_low);
            last.close_micro = close_p;
            last.volume_quote = last.volume_quote.saturating_add(slot_volume_quote);
        } else {
            let candle_time = timestamp_sec.max(last_time + 3);
            token.candles.push(TokenCandle {
                time: candle_time,
                open_micro: prev_spot,
                high_micro: slot_high,
                low_micro: slot_low,
                close_micro: close_p,
                volume_quote: slot_volume_quote,
            });
            if token.candles.len() > 240 {
                token.candles.remove(0);
            }
        }
        token.recent_fills.truncate(30);
        *self
            .tokens
            .get_mut(token_id)
            .ok_or_else(|| LaunchpadError::TokenNotFound(token_id.to_string()))? = working;
        Ok(receipts)
    }

    /// Anchor spot price to burned-curve depth whenever available (or sufficiently deep asks)
    /// so a tiny 1-token MM ask at price 1 cannot manipulate `spot_price_micro` for derivatives.
    fn recompute_anchored_spot_price_from_tranches(
        tranches: &[CurveTranche],
        total_supply: u64,
        fallback_spot: u64,
    ) -> u64 {
        let min_spot_depth = (total_supply / 100).max(1);
        tranches
            .iter()
            .find(|t| t.is_burned_curve && t.token_reserve > 0)
            .or_else(|| tranches.iter().find(|t| t.token_reserve >= min_spot_depth))
            .map(|t| t.price_micro_quote)
            .unwrap_or(fallback_spot)
    }

    fn recompute_anchored_spot_price(token: &LaunchedToken, fallback_spot: u64) -> u64 {
        Self::recompute_anchored_spot_price_from_tranches(
            &token.tranches,
            token.total_supply,
            fallback_spot,
        )
    }

    /// Add an organic concentrated DEX Market-Maker LP position directly onto a launched token's
    /// unified orderbook (sorted by price alongside the burned bonding-curve LPs!).
    ///
    /// Anyone can market-make on Penumbra from block 0 — providing tighter bids (quote_reserve)
    /// and/or tighter asks (token_reserve) that execute in the exact same 3 s batch auction!
    #[allow(clippy::too_many_arguments)]
    pub fn add_market_maker_lp(
        &mut self,
        token_id: &str,
        owner: String,
        price_micro_quote: u64,
        token_reserve: u64,
        quote_reserve: u64,
    ) -> Result<CurveTranche, LaunchpadError> {
        if price_micro_quote == 0 || (token_reserve == 0 && quote_reserve == 0) {
            return Err(LaunchpadError::InvalidParams(
                "price > 0 and at least one of token_reserve or quote_reserve > 0 required".into(),
            ));
        }
        let token = self
            .tokens
            .get_mut(token_id)
            .ok_or_else(|| LaunchpadError::TokenNotFound(token_id.to_string()))?;
        if token.charter_mode == CharterMode::PermanentCapital
            && token.voc_charter.as_ref().map(|v| v.subscription_open) == Some(true)
        {
            return Err(LaunchpadError::InvalidParams(
                "cannot add market-maker LP while permanent-capital IPO is open".into(),
            ));
        }
        if token_reserve > 0 {
            let highest_bid = token
                .tranches
                .iter()
                .filter(|t| t.quote_reserve > 0)
                .map(|t| t.price_micro_quote)
                .max()
                .unwrap_or(0);
            if price_micro_quote <= highest_bid {
                return Err(LaunchpadError::InvalidParams(
                    "market-maker ask crosses existing bid price".into(),
                ));
            }
        }
        if quote_reserve > 0 {
            if let Some(lowest_ask) = token
                .tranches
                .iter()
                .filter(|t| t.token_reserve > 0)
                .map(|t| t.price_micro_quote)
                .min()
            {
                if price_micro_quote > lowest_ask {
                    return Err(LaunchpadError::InvalidParams(
                        "market-maker bid crosses existing ask price".into(),
                    ));
                }
            }
        }
        let next_idx = token
            .tranches
            .iter()
            .map(|t| t.index)
            .max()
            .unwrap_or(0)
            + 1;
        let lp_nft_id = blake3_hash(
            b"penumbra2-mm-lpnft-v1",
            format!("{token_id}:{owner}:{next_idx}:{price_micro_quote}").as_bytes(),
        );
        let pos = CurveTranche {
            index: next_idx,
            price_micro_quote,
            token_reserve,
            quote_reserve,
            lp_nft_id,
            is_burned_curve: false,
            owner,
        };
        token.tranches.push(pos.clone());
        // Keep unified DEX orderbook sorted by ascending price so batch swaps always sweep best price first!
        token.tranches.sort_by_key(|t| (t.price_micro_quote, t.index));
        // Anchor spot price to burned-curve depth whenever available (or sufficiently deep asks)
        // so a tiny 1-token MM ask at price 1 cannot crash spot_price_micro for derivatives.
        token.spot_price_micro =
            Self::recompute_anchored_spot_price(token, token.spot_price_micro);
        token.market_cap_micro = token.total_supply.saturating_mul(token.spot_price_micro);
        Ok(pos)
    }

    /// Submit a shielded governance proposal over a launched token's Keyless Community Treasury.
    pub fn create_proposal(
        &mut self,
        token_id: &str,
        title: String,
        description: String,
        action: GovernanceAction,
    ) -> Result<TokenProposal, LaunchpadError> {
        let token = self
            .tokens
            .get_mut(token_id)
            .ok_or_else(|| LaunchpadError::TokenNotFound(token_id.to_string()))?;
        let id = self.next_proposal_id;
        self.next_proposal_id += 1;
        // Require >= 20% of circulating supply (or >= 100 voting tokens on fresh launches)
        let quorum = (token.circulating_supply / 5).max(100);
        let prop = TokenProposal {
            id,
            title,
            description,
            action,
            votes_for: 0,
            votes_against: 0,
            quorum_required: quorum,
            executed: false,
            execution_note: None,
            spent_vote_nullifiers: HashSet::new(),
        };
        token.proposals.push(prop.clone());
        Ok(prop)
    }

    /// Cast a nullifier-scoped private holder vote (prevents double-voting without revealing voter identity!).
    pub fn cast_shielded_vote(
        &mut self,
        token_id: &str,
        proposal_id: u64,
        vote_nullifier: Hash32,
        voting_power: u64,
        support: bool,
    ) -> Result<TokenProposal, LaunchpadError> {
        if voting_power == 0 {
            return Err(LaunchpadError::InvalidParams(
                "voting_power must be > 0".into(),
            ));
        }
        let token = self
            .tokens
            .get_mut(token_id)
            .ok_or_else(|| LaunchpadError::TokenNotFound(token_id.to_string()))?;
        let prop = token
            .proposals
            .iter_mut()
            .find(|p| p.id == proposal_id)
            .ok_or(LaunchpadError::ProposalNotFound(proposal_id))?;
        if prop.executed {
            return Err(LaunchpadError::ProposalNotExecutable(proposal_id));
        }
        let next_total = prop
            .votes_for
            .checked_add(prop.votes_against)
            .and_then(|s| s.checked_add(voting_power))
            .ok_or_else(|| LaunchpadError::InvalidParams("vote tally overflow".into()))?;
        if next_total > token.circulating_supply {
            return Err(LaunchpadError::InvalidParams(
                "total votes exceed circulating supply".into(),
            ));
        }
        if !prop.spent_vote_nullifiers.insert(vote_nullifier) {
            return Err(LaunchpadError::DoubleVote(proposal_id));
        }
        if support {
            prop.votes_for = prop.votes_for.saturating_add(voting_power);
        } else {
            prop.votes_against = prop.votes_against.saturating_add(voting_power);
        }
        Ok(prop.clone())
    }

    /// Advance a Permanent Capital charter to a strictly newer spend epoch, resetting the
    /// cumulative epoch spend counter and snapshotting the new epoch treasury base.
    pub fn advance_voc_epoch(
        &mut self,
        token_id: &str,
        new_epoch: u64,
    ) -> Result<(), LaunchpadError> {
        let token = self
            .tokens
            .get_mut(token_id)
            .ok_or_else(|| LaunchpadError::TokenNotFound(token_id.to_string()))?;
        let voc = token
            .voc_charter
            .as_mut()
            .ok_or_else(|| LaunchpadError::InvalidParams("token is not a PermanentCapital charter".into()))?;
        if new_epoch <= voc.spend_epoch {
            return Err(LaunchpadError::InvalidParams(
                "new_epoch must be strictly greater than current spend_epoch".into(),
            ));
        }
        voc.spend_epoch = new_epoch;
        voc.epoch_treasury_spent_quote = 0;
        voc.epoch_treasury_base_quote = token.treasury_quote_balance;
        Ok(())
    }

    /// Check (without mutating `epoch_treasury_spent_quote`) that `spend_quote` fits inside the
    /// remaining cumulative `<= 25%` per-epoch spend cap for a Permanent Capital charter.
    fn ensure_voc_epoch_spend_available(
        token: &mut LaunchedToken,
        spend_quote: u64,
    ) -> Result<(), LaunchpadError> {
        if token.charter_mode != CharterMode::PermanentCapital {
            return Ok(());
        }
        if let Some(ref mut voc) = token.voc_charter {
            if voc.epoch_treasury_base_quote == 0 && voc.epoch_treasury_spent_quote == 0 {
                voc.epoch_treasury_base_quote = token.treasury_quote_balance;
            }
            let bps = (voc.max_epoch_spend_bps as u128).min(2_500);
            let cap = ((voc.epoch_treasury_base_quote as u128) * bps / 10_000) as u64;
            let remaining = cap.saturating_sub(voc.epoch_treasury_spent_quote);
            if spend_quote > remaining {
                return Err(LaunchpadError::EpochSpendCapExceeded {
                    requested: spend_quote,
                    remaining,
                    cap,
                });
            }
        }
        Ok(())
    }

    fn record_voc_epoch_spend(token: &mut LaunchedToken, spend_quote: u64) {
        if token.charter_mode != CharterMode::PermanentCapital {
            return;
        }
        if let Some(ref mut voc) = token.voc_charter {
            voc.epoch_treasury_spent_quote = voc.epoch_treasury_spent_quote.saturating_add(spend_quote);
        }
    }

    fn check_and_record_voc_epoch_spend(
        token: &mut LaunchedToken,
        spend_quote: u64,
    ) -> Result<(), LaunchpadError> {
        Self::ensure_voc_epoch_spend_available(token, spend_quote)?;
        Self::record_voc_epoch_spend(token, spend_quote);
        Ok(())
    }

    /// Execute a passed shielded governance proposal directly from the token's keyless treasury!
    pub fn execute_proposal(
        &mut self,
        token_id: &str,
        proposal_id: u64,
    ) -> Result<TokenProposal, LaunchpadError> {
        let token = self
            .tokens
            .get_mut(token_id)
            .ok_or_else(|| LaunchpadError::TokenNotFound(token_id.to_string()))?;
        let idx = token
            .proposals
            .iter()
            .position(|p| p.id == proposal_id)
            .ok_or(LaunchpadError::ProposalNotFound(proposal_id))?;
        let (executed, votes_for, votes_against, quorum, action) = {
            let p = &token.proposals[idx];
            (
                p.executed,
                p.votes_for,
                p.votes_against,
                p.quorum_required,
                p.action.clone(),
            )
        };
        let live_quorum = quorum.max((token.circulating_supply / 5).max(100));
        if executed || votes_for < live_quorum || votes_for <= votes_against {
            return Err(LaunchpadError::ProposalNotExecutable(proposal_id));
        }

        let note = match action {
            GovernanceAction::BuybackAndBurn { quote_amount } => {
                if quote_amount == 0 {
                    return Err(LaunchpadError::InvalidParams(
                        "quote_amount must be > 0".into(),
                    ));
                }
                if token.treasury_quote_balance < quote_amount {
                    return Err(LaunchpadError::InsufficientTreasury {
                        needed: quote_amount,
                        have: token.treasury_quote_balance,
                    });
                }
                Self::ensure_voc_epoch_spend_available(token, quote_amount)?;
                let mut rem = quote_amount as u128;
                let mut burned: u64 = 0;
                for tr in &mut token.tranches {
                    if rem == 0 || tr.token_reserve == 0 {
                        continue;
                    }
                    let max_aff = rem / (tr.price_micro_quote.max(1) as u128);
                    if max_aff == 0 {
                        continue;
                    }
                    let take = max_aff.min(tr.token_reserve as u128) as u64;
                    let cost = (take as u128) * (tr.price_micro_quote.max(1) as u128);
                    tr.token_reserve -= take;
                    tr.quote_reserve =
                        tr.quote_reserve.saturating_add(cost.min(u64::MAX as u128) as u64);
                    rem -= cost;
                    burned = burned.saturating_add(take);
                }
                if burned == 0 {
                    return Err(LaunchpadError::InsufficientLiquidity);
                }
                let spent_quote = quote_amount.saturating_sub(rem.min(quote_amount as u128) as u64);
                Self::record_voc_epoch_spend(token, spent_quote);
                token.treasury_quote_balance -= spent_quote;
                token.burned_supply = token.burned_supply.saturating_add(burned);
                token.spot_price_micro =
                    Self::recompute_anchored_spot_price(token, token.end_price_micro);
                token.market_cap_micro = token.total_supply.saturating_mul(token.spot_price_micro);
                if token.total_supply > 0 {
                    token.progress_pct = ((token
                        .circulating_supply
                        .saturating_add(token.burned_supply)
                        as f64
                        / token.total_supply as f64)
                        * 100.0)
                        .clamp(0.0, 100.0);
                }
                Self::recompute_nav(token);
                format!(
                    "ActionBurn executed: bought back & permanently burned {burned} {} using {spent_quote} micro-{} from keyless treasury",
                    token.symbol, token.quote_asset
                )
            }
            GovernanceAction::FundNestedEscrowMilestone {
                recipient_label,
                quote_amount,
            } => {
                if quote_amount == 0 {
                    return Err(LaunchpadError::InvalidParams(
                        "quote_amount must be > 0".into(),
                    ));
                }
                if token.treasury_quote_balance < quote_amount {
                    return Err(LaunchpadError::InsufficientTreasury {
                        needed: quote_amount,
                        have: token.treasury_quote_balance,
                    });
                }
                Self::check_and_record_voc_epoch_spend(token, quote_amount)?;
                token.treasury_quote_balance -= quote_amount;
                Self::recompute_nav(token);
                format!(
                    "Funded 2-of-3 Nested Escrow milestone for '{recipient_label}' with {quote_amount} micro-{} (Seat 3 = Penumbra validators)",
                    token.quote_asset
                )
            }
            GovernanceAction::DelegateOperatorNft {
                operator_label,
                max_spend_per_epoch,
            } => {
                token.active_operator_nft = Some(format!(
                    "{operator_label} (cap {max_spend_per_epoch}/epoch)"
                ));
                format!(
                    "Minted revocable Treasury Operator NFT to '{operator_label}' capped at {max_spend_per_epoch} micro-{}/epoch",
                    token.quote_asset
                )
            }
            GovernanceAction::DeclareDividend { quote_amount } => {
                if quote_amount == 0 {
                    return Err(LaunchpadError::InvalidParams(
                        "quote_amount must be > 0".into(),
                    ));
                }
                if token.circulating_supply == 0 {
                    return Err(LaunchpadError::InvalidParams(
                        "no circulating shares eligible for dividend".into(),
                    ));
                }
                if token.treasury_quote_balance < quote_amount {
                    return Err(LaunchpadError::InsufficientTreasury {
                        needed: quote_amount,
                        have: token.treasury_quote_balance,
                    });
                }
                let eligible = token.circulating_supply;
                let per_share = quote_amount / eligible;
                if per_share == 0 {
                    return Err(LaunchpadError::InvalidParams(
                        "dividend quote_amount too small for 1 micro-unit per share".into(),
                    ));
                }
                let actual_distributed = per_share.saturating_mul(eligible);
                Self::check_and_record_voc_epoch_spend(token, actual_distributed)?;
                token.treasury_quote_balance -= actual_distributed;
                let div_id = self.next_dividend_id;
                self.next_dividend_id += 1;
                if let Some(ref mut voc) = token.voc_charter {
                    voc.dividends_paid_quote =
                        voc.dividends_paid_quote.saturating_add(actual_distributed);
                    voc.dividends.insert(
                        0,
                        DividendDeclaration {
                            id: div_id,
                            total_quote_micro: actual_distributed,
                            per_share_micro: per_share,
                            eligible_shares: eligible,
                            height: 0,
                            note: format!(
                                "Dividend #{div_id}: {actual_distributed} micro-{} distributed ({per_share}/share), principal capital permanently retained",
                                token.quote_asset
                            ),
                        },
                    );
                }
                Self::recompute_nav(token);
                format!(
                    "Declared dividend #{div_id}: distributed {actual_distributed} micro-{} across {eligible} transferable shares ({per_share} micro-{}/share)",
                    token.quote_asset, token.quote_asset
                )
            }
            GovernanceAction::AttachLegalWrapper {
                jurisdiction,
                entity_name,
                file_number,
                registered_agent,
            } => {
                let oa_hash = hex::encode(blake3_hash(
                    b"penumbra2-syndicate-legal-oa-v1",
                    format!("{}:{jurisdiction}:{entity_name}:{file_number}:{registered_agent}", token.token_id)
                        .as_bytes(),
                ));
                token.legal_entity = Some(LegalEntityAttestation {
                    jurisdiction: jurisdiction.clone(),
                    entity_name: entity_name.clone(),
                    file_number: file_number.clone(),
                    registered_agent: registered_agent.clone(),
                    operating_agreement_hash: oa_hash,
                    attested_height: 0,
                    formation_order_id: None,
                });
                format!(
                    "Attached legal wrapper: {entity_name} ({jurisdiction}, File #{file_number}, Agent: {registered_agent})"
                )
            }
            GovernanceAction::AllocateTreasuryAsset {
                asset_symbol,
                quote_amount,
            } => {
                if quote_amount == 0 {
                    return Err(LaunchpadError::InvalidParams(
                        "quote_amount must be > 0".into(),
                    ));
                }
                let Some((canon_sym, asset_name, asset_class, mark_price)) =
                    treasury_asset_spec(&asset_symbol)
                else {
                    return Err(LaunchpadError::InvalidParams(format!(
                        "unsupported treasury asset '{asset_symbol}'"
                    )));
                };
                if token.treasury_quote_balance < quote_amount {
                    return Err(LaunchpadError::InsufficientTreasury {
                        needed: quote_amount,
                        have: token.treasury_quote_balance,
                    });
                }
                let qty_u128 = (quote_amount as u128).saturating_mul(1_000_000)
                    / (mark_price.max(1) as u128);
                if qty_u128 == 0 || qty_u128 > (u64::MAX as u128) {
                    return Err(LaunchpadError::InvalidParams(
                        "quote_amount too small for 1 micro-unit of treasury asset".into(),
                    ));
                }
                let qty_micro = qty_u128 as u64;
                Self::check_and_record_voc_epoch_spend(token, quote_amount)?;
                token.treasury_quote_balance -= quote_amount;
                let added_val = ((qty_micro as u128).saturating_mul(mark_price as u128) / 1_000_000)
                    .min(u64::MAX as u128) as u64;
                if let Some(existing) = token
                    .treasury_holdings
                    .iter_mut()
                    .find(|h| h.symbol == canon_sym)
                {
                    existing.quantity_micro = existing.quantity_micro.saturating_add(qty_micro);
                    existing.cost_basis_quote_micro =
                        existing.cost_basis_quote_micro.saturating_add(quote_amount);
                    existing.mark_price_quote_micro = mark_price;
                    existing.value_quote_micro = ((existing.quantity_micro as u128)
                        .saturating_mul(mark_price as u128)
                        / 1_000_000)
                        .min(u64::MAX as u128) as u64;
                } else {
                    token.treasury_holdings.push(TreasuryHolding {
                        symbol: canon_sym.to_string(),
                        name: asset_name.to_string(),
                        asset_class: asset_class.to_string(),
                        quantity_micro: qty_micro,
                        cost_basis_quote_micro: quote_amount,
                        mark_price_quote_micro: mark_price,
                        value_quote_micro: added_val,
                    });
                }
                Self::recompute_nav(token);
                format!(
                    "Acquired {:.6} {} ({asset_name}) for {:.2} {} inside permanent treasury",
                    qty_micro as f64 / 1_000_000.0,
                    canon_sym,
                    quote_amount as f64 / 1_000_000.0,
                    token.quote_asset
                )
            }
        };

        let prop = &mut token.proposals[idx];
        prop.executed = true;
        prop.execution_note = Some(note);
        Ok(prop.clone())
    }

    /// 1602 VOC Open Subscription: anyone subscribes quote capital at the uniform issue price
    /// for freely transferable shielded shares. Proceeds split into Permanent Capital Treasury +
    /// burned secondary-market liquidity once finalized (or auto-finalized on hitting target).
    pub fn subscribe_voc_ipo(
        &mut self,
        token_id: &str,
        subscriber: String,
        quote_amount: u64,
        height: u64,
    ) -> Result<VocSubscriberEntry, LaunchpadError> {
        if quote_amount == 0 {
            return Err(LaunchpadError::InvalidParams("subscription quote_amount must be > 0".into()));
        }
        let token = self
            .tokens
            .get_mut(token_id)
            .ok_or_else(|| LaunchpadError::TokenNotFound(token_id.to_string()))?;
        let voc = token
            .voc_charter
            .as_mut()
            .ok_or_else(|| LaunchpadError::SubscriptionClosed(token_id.to_string()))?;
        if !voc.subscription_open {
            return Err(LaunchpadError::SubscriptionClosed(token_id.to_string()));
        }
        let price = voc.issue_price_micro.max(1);
        let shares = quote_amount / price;
        if shares == 0 {
            return Err(LaunchpadError::InvalidParams(
                "quote_amount too small for 1 share at issue price".into(),
            ));
        }
        let max_avail: u64 = token
            .tranches
            .iter()
            .filter(|t| t.is_burned_curve)
            .map(|t| t.token_reserve)
            .fold(0u64, |acc, r| acc.saturating_add(r));
        let alloc_shares = shares.min(max_avail);
        if alloc_shares == 0 {
            return Err(LaunchpadError::InsufficientLiquidity);
        }
        let actual_quote = alloc_shares.saturating_mul(price);
        // Allocate shares strictly from burned curve tranches so secondary-market supply stays exact
        let mut remaining = alloc_shares;
        for tr in token.tranches.iter_mut().filter(|t| t.is_burned_curve) {
            if remaining == 0 {
                break;
            }
            let take = tr.token_reserve.min(remaining);
            tr.token_reserve -= take;
            remaining -= take;
        }
        if remaining > 0 {
            return Err(LaunchpadError::InsufficientLiquidity);
        }
        token.circulating_supply = token.circulating_supply.saturating_add(alloc_shares);
        voc.raised_quote_micro = voc.raised_quote_micro.saturating_add(actual_quote);

        // Immediately split raised capital: permanent keyless treasury vs burned continuous secondary liquidity
        let to_treasury =
            ((actual_quote as u128) * (voc.permanent_treasury_bps as u128) / 10_000) as u64;
        let to_liquidity = actual_quote.saturating_sub(to_treasury);
        token.treasury_quote_balance = token.treasury_quote_balance.saturating_add(to_treasury);
        if let Some(first_tr) = token.tranches.iter_mut().find(|t| t.is_burned_curve) {
            first_tr.quote_reserve = first_tr.quote_reserve.saturating_add(to_liquidity);
        }
        token.spot_price_micro = Self::recompute_anchored_spot_price_from_tranches(
            &token.tranches,
            token.total_supply,
            token.end_price_micro,
        );
        token.market_cap_micro = token.total_supply.saturating_mul(token.spot_price_micro);
        token.volume_quote = token.volume_quote.saturating_add(actual_quote);
        token.progress_pct = ((voc.raised_quote_micro as f64 / voc.target_quote_micro.max(1) as f64) * 100.0).min(100.0);

        let entry = VocSubscriberEntry {
            subscriber: if subscriber.trim().is_empty() {
                "shielded-subscriber".to_string()
            } else {
                subscriber.trim().to_string()
            },
            quote_committed: actual_quote,
            shares_allocated: alloc_shares,
            height,
        };
        voc.subscribers.insert(0, entry.clone());
        if voc.raised_quote_micro >= voc.target_quote_micro {
            voc.subscription_open = false;
        }
        Self::recompute_nav(token);
        Ok(entry)
    }

    /// Close the 1602 subscription window early so continuous secondary trading & derivatives lead.
    pub fn finalize_voc_subscription(
        &mut self,
        token_id: &str,
    ) -> Result<VocCharterState, LaunchpadError> {
        let token = self
            .tokens
            .get_mut(token_id)
            .ok_or_else(|| LaunchpadError::TokenNotFound(token_id.to_string()))?;
        let voc = token
            .voc_charter
            .as_mut()
            .ok_or_else(|| LaunchpadError::SubscriptionClosed(token_id.to_string()))?;
        voc.subscription_open = false;
        Ok(voc.clone())
    }

    /// Open a strictly limited-liability, isolated-margin derivative position on the continuous secondary
    /// market (Forwards, Covered Calls, Cash-Secured Puts, or 1609 Isolated-Margin Short Sales).
    ///
    /// - Max loss is strictly capped at `collateral_locked_micro` (zero cross-account recourse!).
    /// - Short-selling borrow fees (50 bps) flow straight into the company's permanent keyless treasury!
    #[allow(clippy::too_many_arguments)]
    pub fn open_derivative(
        &mut self,
        token_id: &str,
        kind: DerivativeKind,
        owner: String,
        shares: u64,
        strike_price_micro: u64,
        collateral_micro: u64,
        duration_blocks: u64,
        current_height: u64,
    ) -> Result<DerivativePosition, LaunchpadError> {
        if shares == 0 {
            return Err(LaunchpadError::InvalidParams("shares must be > 0".into()));
        }
        let token = self
            .tokens
            .get_mut(token_id)
            .ok_or_else(|| LaunchpadError::TokenNotFound(token_id.to_string()))?;
        let spot = token.spot_price_micro.max(1);
        let strike = if strike_price_micro == 0 {
            spot
        } else {
            strike_price_micro
        };
        // Anchor notional to `spot.max(strike)` uniformly across all derivative kinds
        // so low caller-chosen strikes cannot evade collateral minimums or the 50 bps fee.
        let notional_u128 = (shares as u128) * (spot.max(strike) as u128);
        if notional_u128 > u64::MAX as u128 {
            return Err(LaunchpadError::InvalidParams("derivative notional overflows u64".into()));
        }

        // Enforce strict isolated collateral minimums (zero under-collateralized systemic insolvency!)
        let min_collateral_u128 = match kind {
            // 150% isolated initial margin on short sales (1609 Bear Raid, limited liability!)
            DerivativeKind::ShortSale => notional_u128 * 3 / 2,
            // 100% fully cash-secured put / covered call
            DerivativeKind::CashSecuredPut | DerivativeKind::CoveredCall => notional_u128,
            // 50% isolated margin on forwards
            DerivativeKind::ForwardLong | DerivativeKind::ForwardShort => (notional_u128 / 2).max(1),
        }
        .max(1);
        if min_collateral_u128 > u64::MAX as u128 {
            return Err(LaunchpadError::InvalidParams(
                "required isolated collateral overflows u64".into(),
            ));
        }
        let min_collateral = min_collateral_u128 as u64;

        if collateral_micro < min_collateral {
            return Err(LaunchpadError::InsufficientCollateral {
                needed: min_collateral,
                provided: collateral_micro,
            });
        }

        // 50 bps borrow / exchange fee flows directly into the company's Permanent Keyless Treasury!
        let treasury_fee = ((notional_u128 * 50) / 10_000) as u64;
        let locked_collateral = collateral_micro
            .checked_sub(treasury_fee)
            .filter(|&v| v > 0)
            .ok_or(LaunchpadError::InsufficientCollateral {
                needed: treasury_fee.saturating_add(1),
                provided: collateral_micro,
            })?;
        token.treasury_quote_balance = token.treasury_quote_balance.saturating_add(treasury_fee);

        // Exact isolated liquidation price where loss == locked_collateral (anchored to entry_spot_micro
        // to match `settle_derivative`!).
        let per_share_margin = locked_collateral / shares;
        let liquidation_price_micro = match kind {
            DerivativeKind::ShortSale | DerivativeKind::ForwardShort => {
                spot.saturating_add(per_share_margin)
            }
            DerivativeKind::ForwardLong => spot.saturating_sub(per_share_margin),
            DerivativeKind::CoveredCall | DerivativeKind::CashSecuredPut => 0,
        };

        let id = self.next_derivative_id;
        self.next_derivative_id += 1;
        let pos = DerivativePosition {
            id,
            kind,
            owner: if owner.trim().is_empty() {
                "shielded-trader".to_string()
            } else {
                owner.trim().to_string()
            },
            shares,
            strike_price_micro: strike,
            entry_spot_micro: spot,
            collateral_locked_micro: locked_collateral,
            treasury_fee_paid_micro: treasury_fee,
            liquidation_price_micro,
            expiry_height: current_height.saturating_add(duration_blocks.max(10)),
            created_height: current_height,
            status: "open".to_string(),
            realized_pnl_micro: 0,
        };
        token.derivatives.insert(0, pos.clone());
        Ok(pos)
    }

    /// Settle / exercise / close an isolated-margin derivative against the live continuous spot price.
    /// Limited liability guarantee: realized loss is strictly clamped at `-collateral_locked_micro`!
    pub fn settle_derivative(
        &mut self,
        token_id: &str,
        position_id: u64,
    ) -> Result<DerivativePosition, LaunchpadError> {
        let token = self
            .tokens
            .get_mut(token_id)
            .ok_or_else(|| LaunchpadError::TokenNotFound(token_id.to_string()))?;
        let spot = token.spot_price_micro as i128;
        let pos = token
            .derivatives
            .iter_mut()
            .find(|p| p.id == position_id && p.status == "open")
            .ok_or(LaunchpadError::DerivativeNotFound(position_id))?;

        let shares = pos.shares as i128;
        let strike = pos.strike_price_micro as i128;
        let max_loss = -(pos.collateral_locked_micro as i128);

        // Enforce market-consistent settlement: prevent unilateral arbitrary-strike option free-money.
        let raw_pnl: i128 = match pos.kind {
            DerivativeKind::ForwardLong => shares * (spot - pos.entry_spot_micro as i128),
            DerivativeKind::ForwardShort | DerivativeKind::ShortSale => {
                shares * (pos.entry_spot_micro as i128 - spot)
            }
            DerivativeKind::CoveredCall => {
                let effective_strike = strike.max(pos.entry_spot_micro as i128);
                shares * (spot - effective_strike).max(0)
            }
            DerivativeKind::CashSecuredPut => {
                let effective_strike = strike.min(pos.entry_spot_micro as i128);
                shares * (effective_strike - spot).max(0)
            }
        };
        // Limited liability invariant: losses NEVER exceed posted isolated collateral!
        let clamped_pnl = raw_pnl.max(max_loss);
        pos.realized_pnl_micro = clamped_pnl.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
        pos.status = if clamped_pnl <= max_loss && raw_pnl < max_loss {
            "liquidated".to_string()
        } else if matches!(pos.kind, DerivativeKind::CoveredCall | DerivativeKind::CashSecuredPut) {
            "exercised".to_string()
        } else {
            "settled".to_string()
        };
        Ok(pos.clone())
    }

    /// Credit net settled storefront sales proceeds directly into a syndicate's permanent keyless treasury.
    pub fn credit_storefront_revenue(
        &mut self,
        token_id: &str,
        net_quote_micro: u64,
    ) -> Option<(String, String)> {
        let token = self.tokens.get_mut(token_id)?;
        token.treasury_quote_balance = token.treasury_quote_balance.saturating_add(net_quote_micro);
        token.storefront_revenue_quote = token.storefront_revenue_quote.saturating_add(net_quote_micro);
        Self::recompute_nav(token);
        Some((token.symbol.clone(), token.quote_asset.clone()))
    }

    /// Record a real-world statutory legal entity wrapper (e.g. Delaware DAO LLC § 18-1101)
    /// directly onto a Launchpad Syndicate coin's on-chain charter.
    #[allow(clippy::too_many_arguments)]
    pub fn attest_legal_entity(
        &mut self,
        token_id: &str,
        jurisdiction: String,
        entity_name: String,
        file_number: String,
        registered_agent: String,
        formation_order_id: Option<String>,
        height: u64,
    ) -> Result<LaunchedToken, LaunchpadError> {
        let j = jurisdiction.trim().to_string();
        let e = entity_name.trim().to_string();
        let f = file_number.trim().to_string();
        let a = registered_agent.trim().to_string();
        if j.is_empty() || e.is_empty() || f.is_empty() || a.is_empty() {
            return Err(LaunchpadError::InvalidParams(
                "jurisdiction, entity_name, file_number, and registered_agent are required".into(),
            ));
        }
        let token = self
            .tokens
            .get_mut(token_id)
            .ok_or_else(|| LaunchpadError::TokenNotFound(token_id.to_string()))?;
        let oa_hash = hex::encode(blake3_hash(
            b"penumbra2-syndicate-legal-oa-v1",
            format!("{token_id}:{j}:{e}:{f}:{a}").as_bytes(),
        ));
        token.legal_entity = Some(LegalEntityAttestation {
            jurisdiction: j,
            entity_name: e,
            file_number: f,
            registered_agent: a,
            operating_agreement_hash: oa_hash,
            attested_height: height,
            formation_order_id,
        });
        Self::recompute_nav(token);
        Ok(token.clone())
    }

    pub fn recompute_nav(token: &mut LaunchedToken) {
        let holdings_val: u64 = token
            .treasury_holdings
            .iter()
            .map(|h| h.value_quote_micro)
            .fold(0u64, |acc, v| acc.saturating_add(v));
        token.total_nav_quote_micro = token.treasury_quote_balance.saturating_add(holdings_val);
        token.nav_per_share_micro = if token.circulating_supply > 0 {
            token.total_nav_quote_micro / token.circulating_supply
        } else {
            0
        };
    }

    /// Recompute NAV across all tokens (call before serving snapshots).
    pub fn refresh_all_navs(&mut self) {
        for tok in self.tokens.values_mut() {
            Self::recompute_nav(tok);
        }
    }

    /// Directly allocate cash from a Syndicate's programmatic treasury into a co-owned hard asset
    /// or tokenized equity (`BTC.test`, `tSPY`, `tNVDA`, `tAAPL`, `tTSLA`, `tGOLD`, `tTBILL`, `TAZ`, `UM`).
    pub fn allocate_treasury_asset(
        &mut self,
        token_id: &str,
        asset_symbol: &str,
        quote_amount: u64,
    ) -> Result<LaunchedToken, LaunchpadError> {
        if quote_amount == 0 {
            return Err(LaunchpadError::InvalidParams("quote_amount must be > 0".into()));
        }
        let Some((canon_sym, asset_name, asset_class, mark_price)) =
            treasury_asset_spec(asset_symbol)
        else {
            return Err(LaunchpadError::InvalidParams(format!(
                "unsupported treasury asset '{asset_symbol}' (supported: BTC.test, TAZ, UM, tSPY, tNVDA, tAAPL, tTSLA, tGOLD, tTBILL)"
            )));
        };
        let token = self
            .tokens
            .get_mut(token_id)
            .ok_or_else(|| LaunchpadError::TokenNotFound(token_id.to_string()))?;
        if token.treasury_quote_balance < quote_amount {
            return Err(LaunchpadError::InsufficientTreasury {
                needed: quote_amount,
                have: token.treasury_quote_balance,
            });
        }
        let qty_u128 = (quote_amount as u128).saturating_mul(1_000_000)
            / (mark_price.max(1) as u128);
        if qty_u128 == 0 || qty_u128 > (u64::MAX as u128) {
            return Err(LaunchpadError::InvalidParams(
                "quote_amount too small for 1 micro-unit of treasury asset".into(),
            ));
        }
        let qty_micro = qty_u128 as u64;
        Self::check_and_record_voc_epoch_spend(token, quote_amount)?;
        token.treasury_quote_balance -= quote_amount;
        let added_val = ((qty_micro as u128).saturating_mul(mark_price as u128) / 1_000_000)
            .min(u64::MAX as u128) as u64;
        if let Some(existing) = token
            .treasury_holdings
            .iter_mut()
            .find(|h| h.symbol == canon_sym)
        {
            existing.quantity_micro = existing.quantity_micro.saturating_add(qty_micro);
            existing.cost_basis_quote_micro =
                existing.cost_basis_quote_micro.saturating_add(quote_amount);
            existing.mark_price_quote_micro = mark_price;
            existing.value_quote_micro = ((existing.quantity_micro as u128)
                .saturating_mul(mark_price as u128)
                / 1_000_000)
                .min(u64::MAX as u128) as u64;
        } else {
            token.treasury_holdings.push(TreasuryHolding {
                symbol: canon_sym.to_string(),
                name: asset_name.to_string(),
                asset_class: asset_class.to_string(),
                quantity_micro: qty_micro,
                cost_basis_quote_micro: quote_amount,
                mark_price_quote_micro: mark_price,
                value_quote_micro: added_val,
            });
        }
        Self::recompute_nav(token);
        Ok(token.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sniper_proof_uniform_batch_launchpad_and_shielded_agency() {
        let mut lp = TokenLaunchpad::new();
        let tok = lp
            .launch_token(
                TokenLaunchParams {
                    name: "ZK Poker DAO".into(),
                    symbol: "ZPOKER".into(),
                    quote_asset: "TAZ".into(),
                    total_supply: 1_000_000,
                    start_price_micro: 100,   // 0.0001 TAZ
                    end_price_micro: 1_000,   // 0.001 TAZ
                    curve: CurveType::Exponential,
                    num_positions: 20,
                    fee_bps: 100, // 1% into keyless community treasury
                    charter_mode: CharterMode::BondingCurve,
                    subscription_target_quote: None,
                    permanent_treasury_bps: None,
                },
                1_700_000_000_000,
            )
            .unwrap();
        assert!(tok.mint_cap_burned);
        assert!(tok.lp_nfts_burned);
        assert_eq!(tok.tranches.len(), 20);

        // Slot 1: Sniper bot submits FIRST, human Alice submits SECOND in the same 3s JAM slot!
        // Because of uniform batch clearing, BOTH get the EXACT SAME clearing price per token!
        let fills = lp
            .execute_uniform_slot_batch(
                &tok.token_id,
                &[
                    BatchOrder {
                        trader: "mev_sniper_bot".into(),
                        is_buy: true,
                        amount_in: 10_000_000,
                    },
                    BatchOrder {
                        trader: "human_alice".into(),
                        is_buy: true,
                        amount_in: 10_000_000,
                    },
                ],
                1,
            )
            .unwrap();
        assert_eq!(fills.len(), 2);
        assert_eq!(
            fills[0].uniform_clearing_price_micro,
            fills[1].uniform_clearing_price_micro
        );
        assert_eq!(fills[0].amount_out, fills[1].amount_out);

        // Proportional ~1% fee from both buys (199,998 micro-TAZ after indivisible tranche dust) flowed into the keyless treasury!
        let t_state = &lp.tokens[&tok.token_id];
        assert_eq!(t_state.treasury_quote_balance, 199_998);
        assert_eq!(
            t_state.treasury_quote_balance,
            fills[0].fee_to_treasury + fills[1].fee_to_treasury
        );

        // Shielded holder governance: propose BuybackAndBurn using 100,000 micro-TAZ from keyless treasury
        let prop = lp
            .create_proposal(
                &tok.token_id,
                "Buyback & Burn #1".into(),
                "Burn ZPOKER from protocol trading fees".into(),
                GovernanceAction::BuybackAndBurn {
                    quote_amount: 100_000,
                },
            )
            .unwrap();
        let nf1 = blake3_hash(b"vote-nf", b"alice-prop-1");
        lp.cast_shielded_vote(&tok.token_id, prop.id, nf1, 50_000, true)
            .unwrap();
        // Double-voting with same nullifier MUST be rejected!
        assert!(matches!(
            lp.cast_shielded_vote(&tok.token_id, prop.id, nf1, 50_000, true),
            Err(LaunchpadError::DoubleVote(_))
        ));
        let exec = lp.execute_proposal(&tok.token_id, prop.id).unwrap();
        assert!(exec.executed);
        assert!(lp.tokens[&tok.token_id].burned_supply > 0);
        assert_eq!(lp.tokens[&tok.token_id].treasury_quote_balance, 100_062);
    }

    #[test]
    fn test_voc_1602_permanent_capital_ipo_dividends_and_limited_liability_derivatives() {
        let mut lp = TokenLaunchpad::new();
        // 1. Launch a 1602 VOC Permanent-Capital Charter
        let voc = lp
            .launch_token(
                TokenLaunchParams {
                    name: "East Indies Shielded Co.".into(),
                    symbol: "VOC".into(),
                    quote_asset: "USDC".into(),
                    total_supply: 1_000_000,
                    start_price_micro: 1_000, // 0.001 USDC/share
                    end_price_micro: 5_000,   // 0.005 USDC/share
                    curve: CurveType::Exponential,
                    num_positions: 20,
                    fee_bps: 50,
                    charter_mode: CharterMode::PermanentCapital,
                    subscription_target_quote: Some(200_000_000), // 200 USDC target
                    permanent_treasury_bps: Some(7_000),          // 70% permanent treasury, 30% burned secondary LP
                },
                1_700_000_000_000,
            )
            .unwrap();
        assert_eq!(voc.charter_mode, CharterMode::PermanentCapital);
        let charter = voc.voc_charter.as_ref().unwrap();
        assert!(charter.subscription_open);
        assert!(charter.non_redeemable);
        assert!(charter.limited_liability);
        assert_eq!(charter.permanent_treasury_bps, 7_000);

        // 2. Open Subscription (1602 IPO): Amsterdam merchant & Delft guild subscribe
        let sub1 = lp
            .subscribe_voc_ipo(&voc.token_id, "amsterdam_merchant".into(), 120_000_000, 1)
            .unwrap();
        assert_eq!(sub1.shares_allocated, 120_000);
        let sub2 = lp
            .subscribe_voc_ipo(&voc.token_id, "delft_guild".into(), 80_000_000, 2)
            .unwrap();
        assert_eq!(sub2.shares_allocated, 80_000);

        // Reaching target automatically closes subscription; permanent treasury has 70% (140M) & LP has 30% (60M)
        let st = &lp.tokens[&voc.token_id];
        assert!(!st.voc_charter.as_ref().unwrap().subscription_open);
        assert_eq!(st.treasury_quote_balance, 140_000_000);
        assert_eq!(st.tranches[0].quote_reserve, 60_000_000);
        assert!(matches!(
            lp.subscribe_voc_ipo(&voc.token_id, "latecomer".into(), 10_000_000, 3),
            Err(LaunchpadError::SubscriptionClosed(_))
        ));

        // 3. Governance-Declared Dividend: distributes profit from treasury while keeping principal capital permanent
        let div_prop = lp
            .create_proposal(
                &voc.token_id,
                "Q1 Spice Voyage Dividend".into(),
                "Distribute 20 USDC profit to shareholders while keeping permanent treasury intact".into(),
                GovernanceAction::DeclareDividend {
                    quote_amount: 20_000_000,
                },
            )
            .unwrap();
        let nf = blake3_hash(b"voc-vote", b"merchant-1");
        lp.cast_shielded_vote(&voc.token_id, div_prop.id, nf, 120_000, true)
            .unwrap();
        let exec = lp.execute_proposal(&voc.token_id, div_prop.id).unwrap();
        assert!(exec.executed);
        let st = &lp.tokens[&voc.token_id];
        assert_eq!(st.treasury_quote_balance, 120_000_000);
        assert_eq!(st.voc_charter.as_ref().unwrap().dividends_paid_quote, 20_000_000);
        assert_eq!(st.voc_charter.as_ref().unwrap().dividends[0].per_share_micro, 100);

        // 4. 1609 Isaac Le Maire Bear Raid (Isolated-Margin Short Sale) + Covered Call
        let spot_before = st.spot_price_micro;
        // Under-collateralized short MUST be rejected (< 150% isolated margin)
        assert!(matches!(
            lp.open_derivative(
                &voc.token_id,
                DerivativeKind::ShortSale,
                "le_maire".into(),
                10_000,
                spot_before,
                10_000 * spot_before, // only 100%, needs 150%
                100,
                10,
            ),
            Err(LaunchpadError::InsufficientCollateral { .. })
        ));
        let treasury_before_short = lp.tokens[&voc.token_id].treasury_quote_balance;
        let short_collateral = 10_000 * spot_before * 3 / 2; // 150% isolated collateral
        let short_pos = lp
            .open_derivative(
                &voc.token_id,
                DerivativeKind::ShortSale,
                "le_maire_1609".into(),
                10_000,
                spot_before,
                short_collateral,
                200,
                10,
            )
            .unwrap();
        assert!(short_pos.treasury_fee_paid_micro > 0);
        assert_eq!(
            lp.tokens[&voc.token_id].treasury_quote_balance,
            treasury_before_short + short_pos.treasury_fee_paid_micro
        );

        // Huge rally pushes spot way above short liquidation price -> Limited Liability caps loss at -collateral_locked!
        lp.tokens.get_mut(&voc.token_id).unwrap().spot_price_micro = spot_before * 10;
        let settled_short = lp.settle_derivative(&voc.token_id, short_pos.id).unwrap();
        assert_eq!(settled_short.status, "liquidated");
        assert_eq!(
            settled_short.realized_pnl_micro,
            -(short_pos.collateral_locked_micro as i64)
        );
    }

    #[test]
    fn test_launchpad_fv_regression_dust_nav_supply_atomicity_and_short_collateral() {
        let mut lp = TokenLaunchpad::new();
        let tok = lp
            .launch_token(
                TokenLaunchParams {
                    name: "FV Test Syndicate".into(),
                    symbol: "FVSYN".into(),
                    quote_asset: "USDC".into(),
                    total_supply: 10_000,
                    start_price_micro: 1_000,
                    end_price_micro: 5_000,
                    curve: CurveType::Linear,
                    num_positions: 10,
                    fee_bps: 100,
                    charter_mode: CharterMode::PermanentCapital,
                    subscription_target_quote: Some(10_000_000),
                    permanent_treasury_bps: Some(7_000),
                },
                1_700_000_000_000,
            )
            .unwrap();

        // 0. Secondary batch trading MUST be blocked while permanent-capital IPO is open.
        assert!(matches!(
            lp.execute_uniform_slot_batch_at(
                &tok.token_id,
                &[BatchOrder { trader: "alice".into(), is_buy: true, amount_in: 600 }],
                1,
                1_700_000_005,
            ),
            Err(LaunchpadError::InvalidParams(_))
        ));

        // 1. Atomic mixed buy+sell slot rollback on a live BondingCurve token:
        let bc_tok = lp
            .launch_token(
                TokenLaunchParams {
                    name: "RollbackCurve".into(),
                    symbol: "RBC".into(),
                    quote_asset: "USDC".into(),
                    total_supply: 1_000_000,
                    start_price_micro: 1_000,
                    end_price_micro: 10_000,
                    curve: CurveType::Linear,
                    num_positions: 10,
                    fee_bps: 100,
                    charter_mode: CharterMode::BondingCurve,
                    subscription_target_quote: None,
                    permanent_treasury_bps: None,
                },
                1_700_000_000_000,
            )
            .unwrap();
        let before_circ = lp.tokens[&bc_tok.token_id].circulating_supply;
        let before_treas = lp.tokens[&bc_tok.token_id].treasury_quote_balance;
        let before_vol = lp.tokens[&bc_tok.token_id].volume_quote;
        let before_fills = lp.tokens[&bc_tok.token_id].recent_fills.len();
        assert!(matches!(
            lp.execute_uniform_slot_batch_at(
                &bc_tok.token_id,
                &[
                    BatchOrder { trader: "alice".into(), is_buy: true, amount_in: 600 },
                    BatchOrder { trader: "carol".into(), is_buy: true, amount_in: 600 },
                    BatchOrder { trader: "bob".into(), is_buy: false, amount_in: 100 },
                ],
                1,
                1_700_000_005,
            ),
            Err(LaunchpadError::InsufficientLiquidity)
        ));
        assert_eq!(lp.tokens[&bc_tok.token_id].circulating_supply, before_circ);
        assert_eq!(lp.tokens[&bc_tok.token_id].treasury_quote_balance, before_treas);
        assert_eq!(lp.tokens[&bc_tok.token_id].volume_quote, before_vol);
        assert_eq!(lp.tokens[&bc_tok.token_id].recent_fills.len(), before_fills);

        // 1b. A 1-token MM ask at price 1 must NOT crash spot_price_micro!
        let prev_spot = lp.tokens[&bc_tok.token_id].spot_price_micro;
        lp.add_market_maker_lp(&bc_tok.token_id, "mm".into(), 1, 1, 0).unwrap();
        assert_eq!(lp.tokens[&bc_tok.token_id].spot_price_micro, prev_spot);

        // 2. Fund treasury via IPO subscription, then verify dust & zero allocations are rejected
        lp.subscribe_voc_ipo(&tok.token_id, "seed".into(), 1_000_000, 1).unwrap();
        assert!(matches!(
            lp.allocate_treasury_asset(&tok.token_id, "BTC.test", 1),
            Err(LaunchpadError::InvalidParams(_))
        ));
        let p_zero = lp
            .create_proposal(
                &tok.token_id,
                "Zero alloc".into(),
                "must fail".into(),
                GovernanceAction::AllocateTreasuryAsset {
                    asset_symbol: "BTC.test".into(),
                    quote_amount: 0,
                },
            )
            .unwrap();
        lp.cast_shielded_vote(&tok.token_id, p_zero.id, [1u8; 32], 500, true).unwrap();
        assert!(matches!(
            lp.execute_proposal(&tok.token_id, p_zero.id),
            Err(LaunchpadError::InvalidParams(_))
        ));

        // 3. BuybackAndBurn conserves sum(tranche.token_reserve) + circulating + burned == total_supply
        let p_burn = lp
            .create_proposal(
                &tok.token_id,
                "Burn".into(),
                "burn from tranches".into(),
                GovernanceAction::BuybackAndBurn { quote_amount: 100_000 },
            )
            .unwrap();
        lp.cast_shielded_vote(&tok.token_id, p_burn.id, [2u8; 32], 500, true).unwrap();
        lp.execute_proposal(&tok.token_id, p_burn.id).unwrap();
        let st = &lp.tokens[&tok.token_id];
        let reserve_sum: u64 = st.tranches.iter().map(|t| t.token_reserve).sum();
        assert_eq!(reserve_sum + st.circulating_supply + st.burned_supply, st.total_supply);

        // subscribe_voc_ipo cannot allocate burned supply
        let sub_rem = lp
            .subscribe_voc_ipo(&tok.token_id, "whale".into(), 100_000_000, 2)
            .unwrap();
        assert_eq!(sub_rem.shares_allocated, reserve_sum);
        let st2 = &lp.tokens[&tok.token_id];
        let reserve_sum2: u64 = st2.tranches.iter().map(|t| t.token_reserve).sum();
        assert_eq!(reserve_sum2, 0);
        assert_eq!(st2.circulating_supply + st2.burned_supply, st2.total_supply);

        // 4. Short sale with inflated strike (1000 * spot) is rejected instead of minting phantom fee
        let spot = st2.spot_price_micro;
        let treas_before = st2.treasury_quote_balance;
        assert!(matches!(
            lp.open_derivative(
                &tok.token_id,
                DerivativeKind::ShortSale,
                "attacker".into(),
                100,
                spot * 1_000,
                100 * spot * 2,
                100,
                5,
            ),
            Err(LaunchpadError::InsufficientCollateral { .. })
        ));
        assert_eq!(lp.tokens[&tok.token_id].treasury_quote_balance, treas_before);
    }

    #[test]
    fn test_adversarial_voc_epoch_cap_splitting_dividend_dust_and_vote_inflation() {
        let mut lp = TokenLaunchpad::new();
        let tok = lp
            .launch_token(
                TokenLaunchParams {
                    name: "Hardened VOC".into(),
                    symbol: "HVOC".into(),
                    quote_asset: "USDC".into(),
                    total_supply: 1_000_000,
                    start_price_micro: 1_000,
                    end_price_micro: 5_000,
                    curve: CurveType::Linear,
                    num_positions: 10,
                    fee_bps: 50,
                    charter_mode: CharterMode::PermanentCapital,
                    subscription_target_quote: Some(100_000_000),
                    permanent_treasury_bps: Some(8_000), // 80M treasury, 20M LP
                },
                1_700_000_000_000,
            )
            .unwrap();
        lp.subscribe_voc_ipo(&tok.token_id, "anchor".into(), 100_000_000, 1)
            .unwrap();
        let base_treasury = lp.tokens[&tok.token_id].treasury_quote_balance;
        assert_eq!(base_treasury, 80_000_000);
        let cap_25 = base_treasury * 2_500 / 10_000; // 20_000_000

        // 5. Vote inflation above circulating supply (100_000) MUST fail closed!
        let p_over = lp
            .create_proposal(
                &tok.token_id,
                "Over 25%".into(),
                "exceeds epoch cap".into(),
                GovernanceAction::FundNestedEscrowMilestone {
                    recipient_label: "attacker".into(),
                    quote_amount: cap_25 + 1,
                },
            )
            .unwrap();
        assert!(matches!(
            lp.cast_shielded_vote(&tok.token_id, p_over.id, [9u8; 32], 100_001, true),
            Err(LaunchpadError::InvalidParams(_))
        ));

        // 1. Single proposal requesting > 25% MUST fail with EpochSpendCapExceeded.
        lp.cast_shielded_vote(&tok.token_id, p_over.id, [1u8; 32], 60_000, true)
            .unwrap();
        assert!(matches!(
            lp.execute_proposal(&tok.token_id, p_over.id),
            Err(LaunchpadError::EpochSpendCapExceeded { .. })
        ));
        assert_eq!(lp.tokens[&tok.token_id].treasury_quote_balance, base_treasury);

        // 2. Multi-proposal splitting attack: 15% + 10% = 25% allowed, extra 1 micro-unit BLOCKED!
        let p15 = lp
            .create_proposal(
                &tok.token_id,
                "Split 15%".into(),
                "first slice".into(),
                GovernanceAction::FundNestedEscrowMilestone {
                    recipient_label: "slice1".into(),
                    quote_amount: 12_000_000,
                },
            )
            .unwrap();
        lp.cast_shielded_vote(&tok.token_id, p15.id, [2u8; 32], 60_000, true)
            .unwrap();
        lp.execute_proposal(&tok.token_id, p15.id).unwrap();

        let p10 = lp
            .create_proposal(
                &tok.token_id,
                "Split 10%".into(),
                "second slice".into(),
                GovernanceAction::FundNestedEscrowMilestone {
                    recipient_label: "slice2".into(),
                    quote_amount: 8_000_000,
                },
            )
            .unwrap();
        lp.cast_shielded_vote(&tok.token_id, p10.id, [3u8; 32], 60_000, true)
            .unwrap();
        lp.execute_proposal(&tok.token_id, p10.id).unwrap();

        let p1 = lp
            .create_proposal(
                &tok.token_id,
                "Extra 1".into(),
                "must fail same epoch".into(),
                GovernanceAction::FundNestedEscrowMilestone {
                    recipient_label: "slice3".into(),
                    quote_amount: 1,
                },
            )
            .unwrap();
        lp.cast_shielded_vote(&tok.token_id, p1.id, [4u8; 32], 60_000, true)
            .unwrap();
        assert!(matches!(
            lp.execute_proposal(&tok.token_id, p1.id),
            Err(LaunchpadError::EpochSpendCapExceeded {
                requested: 1,
                remaining: 0,
                cap: 20_000_000,
            })
        ));
        assert_eq!(lp.tokens[&tok.token_id].treasury_quote_balance, 60_000_000); // exact 75% survives!

        // 3. Advancing to epoch 1 opens a fresh 25% cap on the remaining 60M (15M);
        //    non-monotonic advance_voc_epoch(1) fails closed.
        lp.advance_voc_epoch(&tok.token_id, 1).unwrap();
        assert!(matches!(
            lp.advance_voc_epoch(&tok.token_id, 1),
            Err(LaunchpadError::InvalidParams(_))
        ));

        // 4. Dividend dust protection: per_share == 0 rejected; non-divisible remainder stays in treasury!
        let eligible = lp.tokens[&tok.token_id].circulating_supply; // 100_000
        let p_tiny_div = lp
            .create_proposal(
                &tok.token_id,
                "Tiny div".into(),
                "per_share == 0".into(),
                GovernanceAction::DeclareDividend {
                    quote_amount: eligible - 1,
                },
            )
            .unwrap();
        lp.cast_shielded_vote(&tok.token_id, p_tiny_div.id, [5u8; 32], 60_000, true)
            .unwrap();
        assert!(matches!(
            lp.execute_proposal(&tok.token_id, p_tiny_div.id),
            Err(LaunchpadError::InvalidParams(_))
        ));

        let dust = 777u64;
        let div_req = eligible * 3 + dust; // 300_777 -> distributes exact 300_000, preserves 777!
        let p_div = lp
            .create_proposal(
                &tok.token_id,
                "Exact div".into(),
                "no dust loss".into(),
                GovernanceAction::DeclareDividend {
                    quote_amount: div_req,
                },
            )
            .unwrap();
        lp.cast_shielded_vote(&tok.token_id, p_div.id, [6u8; 32], 60_000, true)
            .unwrap();
        lp.execute_proposal(&tok.token_id, p_div.id).unwrap();
        let st = &lp.tokens[&tok.token_id];
        assert_eq!(st.treasury_quote_balance, 60_000_000 - eligible * 3);
        assert_eq!(st.voc_charter.as_ref().unwrap().dividends_paid_quote, eligible * 3);
        assert_eq!(st.voc_charter.as_ref().unwrap().dividends[0].total_quote_micro, eligible * 3);
    }

    #[test]
    fn test_deterministic_integer_bonding_curve_monotonic_and_exact_endpoints() {
        for curve in [CurveType::Linear, CurveType::Exponential] {
            for (start, end) in [(100u64, 1_000u64), (1_000, 1_000_000_000), (1, 10_000_000)] {
                for num_pos in [4u32, 20, 64] {
                    let mut prev = 0u64;
                    for idx in 0..num_pos {
                        let p = deterministic_tranche_price(curve, start, end, idx, num_pos);
                        assert!(p >= prev, "non-monotonic price at idx={idx}: {p} < {prev}");
                        assert!(p >= start && p <= end, "out of bounds at idx={idx}: {p}");
                        if idx == 0 {
                            assert_eq!(p, start);
                        }
                        if idx == num_pos - 1 {
                            assert_eq!(p, end);
                        }
                        prev = p;
                    }
                }
            }
        }
    }

    #[test]
    fn multi_tranche_dust_unwind_preserves_tier_prices_and_rejects_zero_alloc() {
        let mut lp = TokenLaunchpad::new();
        let tok = lp
            .launch_token(
                TokenLaunchParams {
                    name: "DustTest".into(),
                    symbol: "DUST".into(),
                    quote_asset: "USDC".into(),
                    total_supply: 100,
                    start_price_micro: 10,
                    end_price_micro: 100,
                    curve: CurveType::Linear,
                    num_positions: 2,
                    fee_bps: 0,
                    charter_mode: CharterMode::BondingCurve,
                    subscription_target_quote: None,
                    permanent_treasury_bps: None,
                },
                1_700_000_000_000,
            )
            .unwrap();
        {
            let t = lp.tokens.get_mut(&tok.token_id).unwrap();
            t.tranches[0].price_micro_quote = 10;
            t.tranches[0].token_reserve = 5;
            t.tranches[0].quote_reserve = 0;
            t.tranches[1].price_micro_quote = 100;
            t.tranches[1].token_reserve = 1;
            t.tranches[1].quote_reserve = 0;
            t.total_supply = 6;
            t.spot_price_micro = 10;
        }

        // 7 equal buyers * 22 = 154 -> takes 5@10 + 1@100 = 6 tokens -> allocated_sum = 0.
        // Must reject cleanly without mutating tranche reserves or slot candles.
        let seven_buys: Vec<BatchOrder> = (0..7)
            .map(|i| BatchOrder {
                trader: format!("b{i}"),
                is_buy: true,
                amount_in: 22,
            })
            .collect();
        assert!(matches!(
            lp.execute_uniform_slot_batch(&tok.token_id, &seven_buys, 1),
            Err(LaunchpadError::InsufficientLiquidity)
        ));
        {
            let t = &lp.tokens[&tok.token_id];
            assert_eq!(t.tranches[0].token_reserve, 5);
            assert_eq!(t.tranches[0].quote_reserve, 0);
            assert_eq!(t.tranches[1].token_reserve, 1);
            assert_eq!(t.tranches[1].quote_reserve, 0);
            assert_eq!(t.circulating_supply, 0);
        }

        // 4 equal buyers * 38 = 152 -> takes 5@10 + 1@100 = 6 tokens -> each gets 1 (sum=4, dust=2).
        // LIFO unwind puts 1 back in tranche 1 (@100) and 1 back in tranche 0 (@10).
        let four_buys: Vec<BatchOrder> = (0..4)
            .map(|i| BatchOrder {
                trader: format!("b{i}"),
                is_buy: true,
                amount_in: 38,
            })
            .collect();
        lp.execute_uniform_slot_batch(&tok.token_id, &four_buys, 2)
            .unwrap();
        let t = &lp.tokens[&tok.token_id];
        assert_eq!(t.circulating_supply, 4);
        assert_eq!(t.tranches[0].token_reserve, 1);
        assert_eq!(t.tranches[0].quote_reserve, 40);
        assert_eq!(t.tranches[1].token_reserve, 1);
        assert_eq!(t.tranches[1].quote_reserve, 0);
    }

    #[test]
    fn derivative_notional_blocks_low_strike_bypass_and_mm_lp_blocked_during_open_ipo() {
        let mut lp = TokenLaunchpad::new();
        let tok = lp
            .launch_token(
                TokenLaunchParams {
                    name: "SecTest".into(),
                    symbol: "SECT".into(),
                    quote_asset: "USDC".into(),
                    total_supply: 1_000_000,
                    start_price_micro: 1_000_000,
                    end_price_micro: 2_000_000,
                    curve: CurveType::Linear,
                    num_positions: 4,
                    fee_bps: 0,
                    charter_mode: CharterMode::PermanentCapital,
                    subscription_target_quote: Some(50_000_000),
                    permanent_treasury_bps: Some(5_000),
                },
                1_700_000_000_000,
            )
            .unwrap();
        // Low-strike ForwardLong must still enforce spot-based 50% collateral minimum.
        assert!(matches!(
            lp.open_derivative(&tok.token_id, DerivativeKind::ForwardLong, "tr".into(), 100, 1, 500, 100, 1),
            Err(LaunchpadError::InsufficientCollateral { needed, .. }) if needed >= 50_000_000
        ));
        let pos = lp
            .open_derivative(&tok.token_id, DerivativeKind::ForwardLong, "tr".into(), 100, 1, 60_000_000, 100, 1)
            .unwrap();
        assert!(pos.treasury_fee_paid_micro >= 500_000, "50 bps fee must use spot notional");
        assert!(pos.liquidation_price_micro < tok.spot_price_micro && pos.liquidation_price_micro > 0);
        // Market-maker LP insertion must be rejected while permanent-capital IPO is open.
        assert!(matches!(
            lp.add_market_maker_lp(&tok.token_id, "mm".into(), 1, 100_000, 0),
            Err(LaunchpadError::InvalidParams(_))
        ));
    }

    #[test]
    fn mm_lp_rejects_bid_above_lowest_ask() {
        let mut lp = TokenLaunchpad::new();
        let tok = lp
            .launch_token(
                TokenLaunchParams {
                    name: "BidCross".into(),
                    symbol: "BXC".into(),
                    quote_asset: "USDC".into(),
                    total_supply: 1_000_000,
                    start_price_micro: 1_000_000,
                    end_price_micro: 2_000_000,
                    curve: CurveType::Linear,
                    num_positions: 4,
                    fee_bps: 0,
                    charter_mode: CharterMode::BondingCurve,
                    subscription_target_quote: None,
                    permanent_treasury_bps: None,
                },
                1_700_000_000_000,
            )
            .unwrap();
        let lowest_ask = lp.tokens[&tok.token_id]
            .tranches
            .iter()
            .filter(|t| t.token_reserve > 0)
            .map(|t| t.price_micro_quote)
            .min()
            .unwrap();
        assert!(matches!(
            lp.add_market_maker_lp(&tok.token_id, "mm".into(), lowest_ask + 1, 0, 10_000_000),
            Err(LaunchpadError::InvalidParams(_))
        ));
        assert!(lp
            .add_market_maker_lp(&tok.token_id, "mm".into(), lowest_ask, 0, 10_000_000)
            .is_ok());
    }

    #[test]
    fn partial_sell_batch_records_actual_filled_amount_in() {
        let mut lp = TokenLaunchpad::new();
        let tok = lp
            .launch_token(
                TokenLaunchParams {
                    name: "PartSell".into(),
                    symbol: "PSL".into(),
                    quote_asset: "USDC".into(),
                    total_supply: 1_000,
                    start_price_micro: 100,
                    end_price_micro: 200,
                    curve: CurveType::Linear,
                    num_positions: 2,
                    fee_bps: 0,
                    charter_mode: CharterMode::BondingCurve,
                    subscription_target_quote: None,
                    permanent_treasury_bps: None,
                },
                1_700_000_000_000,
            )
            .unwrap();
        // Buy 50 tokens first so circulating_supply == 50.
        lp.execute_uniform_slot_batch(
            &tok.token_id,
            &[BatchOrder {
                trader: "buyer".into(),
                is_buy: true,
                amount_in: 50 * 200,
            }],
            1,
        )
        .unwrap();
        let circ_before = lp.tokens[&tok.token_id].circulating_supply;
        assert!(circ_before > 0);
        // Submit two sells totaling more than circulating_supply so sell fill is partial.
        let s1 = circ_before;
        let s2 = circ_before;
        let receipts = lp
            .execute_uniform_slot_batch(
                &tok.token_id,
                &[
                    BatchOrder {
                        trader: "s1".into(),
                        is_buy: false,
                        amount_in: s1,
                    },
                    BatchOrder {
                        trader: "s2".into(),
                        is_buy: false,
                        amount_in: s2,
                    },
                ],
                2,
            )
            .unwrap();
        let sold_tokens = circ_before - lp.tokens[&tok.token_id].circulating_supply;
        let filled_sum: u64 = receipts.iter().map(|r| r.amount_in).sum();
        assert!(filled_sum <= sold_tokens, "filled_sum={filled_sum} > sold_tokens={sold_tokens}");
        for r in &receipts {
            assert!(
                r.amount_in < s1,
                "partial sell receipt must record filled qty, got {}",
                r.amount_in
            );
        }
    }

    #[test]
    fn anchored_spot_buy_receipt_tiny_partial_sell_and_ask_at_bid_rejected() {
        let mut lp = TokenLaunchpad::new();
        let tok = lp
            .launch_token(
                TokenLaunchParams {
                    name: "Anchor".into(),
                    symbol: "ANC".into(),
                    quote_asset: "USDC".into(),
                    total_supply: 1_000,
                    start_price_micro: 100,
                    end_price_micro: 500,
                    curve: CurveType::Linear,
                    num_positions: 2,
                    fee_bps: 100,
                    charter_mode: CharterMode::BondingCurve,
                    subscription_target_quote: None,
                    permanent_treasury_bps: None,
                },
                1_700_000_000_000,
            )
            .unwrap();
        // Add a 1-token MM ask at price 1 (below curve start price 100).
        lp.add_market_maker_lp(&tok.token_id, "mm".into(), 1, 1, 0)
            .unwrap();
        // Batch execution MUST keep spot anchored to burned curve, not the 1-token MM ask!
        lp.execute_uniform_slot_batch(
            &tok.token_id,
            &[BatchOrder {
                trader: "buyer".into(),
                is_buy: true,
                amount_in: 500,
            }],
            1,
        )
        .unwrap();
        assert!(
            lp.tokens[&tok.token_id].spot_price_micro >= 100,
            "1-token MM ask must not crash spot price after batch execution"
        );
        // Over-buying past curve exhaustion MUST record filled_quote (<= b.amount_in) in receipt.
        let huge_buy = 1_000_000_000u64;
        let buy_recs = lp
            .execute_uniform_slot_batch(
                &tok.token_id,
                &[BatchOrder {
                    trader: "whale".into(),
                    is_buy: true,
                    amount_in: huge_buy,
                }],
                2,
            )
            .unwrap();
        assert!(
            buy_recs[0].amount_in < huge_buy,
            "buy receipt must record actual filled_quote, got {}",
            buy_recs[0].amount_in
        );
        // MM ask at or below highest_bid MUST be rejected (check before huge sell drains quote_reserve).
        let highest_bid = lp.tokens[&tok.token_id]
            .tranches
            .iter()
            .filter(|t| t.quote_reserve > 0)
            .map(|t| t.price_micro_quote)
            .max()
            .unwrap();
        assert!(matches!(
            lp.add_market_maker_lp(&tok.token_id, "mm2".into(), highest_bid, 10, 0),
            Err(LaunchpadError::InvalidParams(_))
        ));
        // Tiny partial sell alongside huge sell must never emit amount_in == 0 with amount_out > 0.
        let sell_recs = lp
            .execute_uniform_slot_batch(
                &tok.token_id,
                &[
                    BatchOrder {
                        trader: "tiny".into(),
                        is_buy: false,
                        amount_in: 1,
                    },
                    BatchOrder {
                        trader: "huge".into(),
                        is_buy: false,
                        amount_in: u64::MAX / 4,
                    },
                ],
                3,
            )
            .unwrap();
        for r in &sell_recs {
            if r.amount_in == 0 {
                assert_eq!(r.amount_out, 0, "zero filled sell must pay zero amount_out");
            }
        }
    }
}
