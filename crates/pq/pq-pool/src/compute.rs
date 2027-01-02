//! Compute credits: tokenized AI tokens on penumbra-2.
//!
//! A provider registers by bonding UM and receives a provider NFT. Holding that NFT is the
//! provider's authority: every provider action spends the current NFT (`seq`) and mints the next
//! one (`seq + 1`), so the transaction's ordinary spend authorization proves ownership.
//!
//! Each SKU is (provider, open-source model, price). Its credit asset `compute_<sku>` is fungible:
//! one credit buys `ai_tokens_per_credit` tokens of that model from that provider.
//!
//! - **Fully backed, no speculation.** Credits mint on demand at the SKU's fixed UM price; the UM
//!   stays in the pool. Any holder can refund credits for the same UM at any time, so the market
//!   price is pinned to the mint price from both sides. Repricing = a new SKU (a new asset).
//! - **Printed at the pace they can be consumed.** Outstanding credits of a SKU never exceed
//!   `capacity_per_epoch * BACKLOG_EPOCHS`; consumption burns credits and frees room to mint.
//! - **Consumption via hash-chain (PayWord) channels.** The buyer locks credits behind
//!   `root = H^n(seed)` and reveals `H^(n-k)(seed)` off-chain after each served unit. The provider
//!   settles once with the deepest preimage and is paid `k * price` from the backing; the buyer
//!   closes the channel for the rest (or for everything if the provider did not settle before
//!   expiry). Each side risks at most one unit. Hash-only: post-quantum, no signatures.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::keys::{asset_id_from_denom, blake3_hash};
use crate::{AssetId, Hash32};

/// Outstanding credits of a SKU are capped at this many epochs of its declared capacity.
pub const BACKLOG_EPOCHS: u64 = 4;
/// Minimum provider bond (1,000 UM in base units).
pub const MIN_PROVIDER_BOND_UM: u64 = 1_000 * 1_000_000;
/// Blocks a provider's bond stays locked after exit (~7 days at 2 s slots).
pub const PROVIDER_EXIT_DELAY_BLOCKS: u64 = 302_400;
/// UM burned to publish a model (10 UM).
pub const MODEL_PUBLISH_FEE_UM: u64 = 10 * 1_000_000;
/// Longest hash chain (credits) a channel may lock; bounds settlement verification work.
pub const MAX_CHANNEL_CREDITS: u64 = 100_000;
/// Maximum aggregate PayWord hash steps allowed across all `ComputeChannelSettle` flows in a tx.
pub const MAX_TX_PAYWORD_STEPS: u64 = 25_000;
/// Maximum duration (in blocks) of a PayWord compute channel (~30 days at 2 s slots).
pub const MAX_CHANNEL_DURATION: u64 = 1_296_000;
/// Penumbra-2 Simplex consensus slot duration in milliseconds (2.0 s).
pub const SIMPLEX_SLOT_MS: u64 = 2_000;
/// Maximum number of finalized slot hashes retained in memory for `ComputeSpeedAttest` (~2.2 h at 2 s slots).
pub const MAX_SPEED_SLOT_HISTORY: usize = 4_096;
/// Maximum slot span (`end_slot - start_slot`) accepted by `ComputeSpeedAttest`.
pub const MAX_SPEED_WINDOW_SLOTS: u64 = 1_024;
/// Fraction of a ZODA-slashed provider bond paid to the auditor (20%; remaining 80% goes to `RouterPool` LPs).
pub const AUDITOR_BOUNTY_BPS: u64 = 2_000;
/// Denom of fungible ERC-4626 LP share asset for the `RouterPool` vault.
pub const ROUTER_LP_SHARE_DENOM: &str = "compute_router_lp_share";
/// ERC-4626 virtual offset (`V = 1_000_000` uUM / shares) preventing share-inflation & rounding-drain attacks.
pub const ROUTER_POOL_VIRTUAL_SHARES: u128 = 1_000_000;
pub const ROUTER_POOL_VIRTUAL_ASSETS: u128 = 1_000_000;

/// Compute exact ERC-4626 shares minted for `amount_um` with virtual offset `V`.
pub fn router_pool_calc_deposit_shares(pool: &RouterPoolState, amount_um: u64) -> Result<u64, ComputeError> {
    let num = (amount_um as u128)
        .checked_mul((pool.total_lp_shares as u128).checked_add(ROUTER_POOL_VIRTUAL_SHARES).ok_or(bad("router pool share math overflow"))?)
        .ok_or(bad("router pool share math overflow"))?;
    let den = (pool.lp_equity_um as u128)
        .checked_add(ROUTER_POOL_VIRTUAL_ASSETS)
        .ok_or(bad("router pool equity math overflow"))?;
    u64::try_from(num / den).map_err(|_| bad("router pool shares overflow u64"))
}

/// Compute exact ERC-4626 `UM` withdrawn for `shares_burned` with virtual offset `V`.
pub fn router_pool_calc_withdraw_um(pool: &RouterPoolState, shares_burned: u64) -> Result<u64, ComputeError> {
    let num = (shares_burned as u128)
        .checked_mul((pool.lp_equity_um as u128).checked_add(ROUTER_POOL_VIRTUAL_ASSETS).ok_or(bad("router pool withdraw math overflow"))?)
        .ok_or(bad("router pool withdraw math overflow"))?;
    let den = (pool.total_lp_shares as u128)
        .checked_add(ROUTER_POOL_VIRTUAL_SHARES)
        .ok_or(bad("router pool withdraw math overflow"))?;
    u64::try_from(num / den).map_err(|_| bad("router pool withdraw overflow u64"))
}

pub fn router_lp_share_asset_id() -> AssetId {
    asset_id_from_denom(ROUTER_LP_SHARE_DENOM)
}

/// Maximum allowed relative L2 drift in parts-per-million (`1e6 = 1.0`) for each precision tier.
/// Rank: `3 = bf16`, `2 = fp8`, `1 = q4`.
pub fn precision_tier_max_drift_ppm(tier: u8) -> Option<u32> {
    match tier {
        3 => Some(15_000),  // bf16: 0.015
        2 => Some(90_000),  // fp8:  0.090
        1 => Some(250_000), // q4:   0.250
        _ => None,
    }
}

/// Shared throughput tier thresholds in milli-tokens per second (`3=turbo`, `2=fast`, `1=economy`).
pub const SPEED_TIER_ECONOMY_MTPS: u64 = 20_000;
pub const SPEED_TIER_FAST_MTPS: u64 = 60_000;
pub const SPEED_TIER_TURBO_MTPS: u64 = 150_000;
/// Maximum allowed auditor bounty share of slashed bond (`5_000 bps = 50%`).
pub const MAX_AUDITOR_BOUNTY_BPS: u64 = 5_000;

/// Objective on-chain throughput tier badge from sustained milli-tok/s (`3=turbo >=150`, `2=fast >=60`, `1=economy >=20`).
pub fn speed_tier_from_milli_tps(milli_tps: u64) -> u8 {
    if milli_tps >= SPEED_TIER_TURBO_MTPS {
        3
    } else if milli_tps >= SPEED_TIER_FAST_MTPS {
        2
    } else if milli_tps >= SPEED_TIER_ECONOMY_MTPS {
        1
    } else {
        0
    }
}

/// Deterministic Simplex-slot VRF prompt seed matching `modgrad-router::speed::SpeedChallenge::derive`.
pub fn speed_vrf_prompt_seed(
    start_slot: u64,
    start_block_hash: &Hash32,
    model_id: &Hash32,
    tokens_generated: u32,
) -> Hash32 {
    let mut buf = Vec::with_capacity(8 + 32 + 32 + 4);
    buf.extend_from_slice(&start_slot.to_le_bytes());
    buf.extend_from_slice(start_block_hash);
    buf.extend_from_slice(model_id);
    buf.extend_from_slice(&tokens_generated.to_le_bytes());
    blake3_hash(b"penumbra2-speed-vrf-v1", &buf)
}

/// Integer PropAMM utilization pricing curve (`base_price_um * (1 + slope_bps * util / 10_000)`).
pub fn propamm_effective_price_um(
    base_price_um: u64,
    slope_bps: u64,
    capacity_tps: u64,
    active_inflight: u64,
) -> u64 {
    let util_bps = if capacity_tps == 0 {
        10_000u128
    } else {
        ((active_inflight as u128).saturating_mul(10_000) / capacity_tps as u128).min(10_000)
    };
    let mult_bps = 10_000u128.saturating_add((slope_bps as u128).saturating_mul(util_bps) / 10_000u128);
    ((base_price_um as u128).saturating_mul(mult_bps) / 10_000u128).min(u64::MAX as u128) as u64
}

/// Dynamic PropAMM quote and SLA parameters published by a bonded compute provider.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropAmmQuoteRecord {
    pub model_id: Hash32,
    pub precision_tier: u8,
    pub base_price_um: u64,
    pub slope_bps: u64,
    pub capacity_tps: u64,
    pub sla_target_ttft_ms: u32,
    pub sla_target_tps: u32,
    pub sla_penalty_bps: u32,
}

/// On-chain ERC-4626 liquidity vault backing the OpenRouter-style PropAMM compute router.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouterPoolState {
    pub pool_cash_um: u64,
    pub lp_equity_um: u64,
    pub total_lp_shares: u64,
    pub total_slashed_um: u64,
    /// Slashed provider bond recovery permanently burned when `total_lp_shares == 0`,
    /// preventing both zero-LP slash-immunity DoS and orphaned-recovery theft by the next depositor.
    #[serde(default)]
    pub total_burned_slash_um: u64,
}

const CHAIN_DOMAIN: &[u8] = b"penumbra2-compute-payword-v1";

pub fn provider_id_from_nonce(nonce: &[u8; 32]) -> Hash32 {
    blake3_hash(b"penumbra2-compute-provider-id", nonce)
}

/// Asset id of a provider's authority NFT at sequence `seq`.
pub fn provider_nft_asset_id(provider_id: &Hash32, seq: u64) -> AssetId {
    asset_id_from_denom(&format!("computeprovider_{}_{seq}", hex::encode(provider_id)))
}

/// Asset id of the ticket that claims an exited provider's bond.
pub fn provider_exit_ticket_asset_id(provider_id: &Hash32) -> AssetId {
    asset_id_from_denom(&format!("computeproviderexit_{}", hex::encode(provider_id)))
}

pub fn sku_id(provider_id: &Hash32, nonce: &[u8; 32]) -> Hash32 {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(provider_id);
    buf.extend_from_slice(nonce);
    blake3_hash(b"penumbra2-compute-sku-id", &buf)
}

/// Raw denom of a SKU's credit asset.
pub fn credit_denom(sku_id: &Hash32) -> String {
    format!("compute_{}", hex::encode(sku_id))
}

pub fn credit_asset_id(sku_id: &Hash32) -> AssetId {
    asset_id_from_denom(&credit_denom(sku_id))
}

pub fn channel_id_from_nonce(nonce: &[u8; 32]) -> Hash32 {
    blake3_hash(b"penumbra2-compute-channel-id", nonce)
}

pub fn channel_nft_asset_id(channel_id: &Hash32) -> AssetId {
    asset_id_from_denom(&format!("computechannel_{}", hex::encode(channel_id)))
}

/// One PayWord step.
pub fn chain_step(x: &Hash32) -> Hash32 {
    blake3_hash(CHAIN_DOMAIN, x)
}

/// `H^n(x)`.
pub fn chain_hash(x: &Hash32, n: u64) -> Hash32 {
    let mut h = *x;
    for _ in 0..n {
        h = chain_step(&h);
    }
    h
}

/// The buyer's chain for a channel of `credits` units: `chain[i] = H^i(seed)`, root = `chain[credits]`.
/// Paying for `k` units reveals `chain[credits - k]`.
pub fn payword_token(seed: &Hash32, credits: u64, units_paid: u64) -> Hash32 {
    chain_hash(seed, credits - units_paid)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeProvider {
    pub provider_id: Hash32,
    /// Sequence of the provider NFT currently outstanding.
    pub nft_seq: u64,
    pub bond_um: u64,
    pub skus: Vec<Hash32>,
    pub exited: bool,
    /// Where the provider serves requests (OpenAI-compatible, with PayWord headers).
    pub endpoint: Option<String>,
    // ---- objective track record, for clients to weigh as they see fit ----
    pub registered_height: u64,
    /// Units and UM paid to this provider through settled channels.
    pub settled_units: u64,
    pub settled_um: u128,
    pub channels_settled: u64,
    /// Channels that expired without the provider settling them (buyer took everything back).
    pub channels_expired: u64,
    pub exit_height: Option<u64>,
    pub bond_claimed: bool,
    #[serde(default)]
    pub slashed: bool,
    #[serde(default)]
    pub propamm_quote: Option<PropAmmQuoteRecord>,
    #[serde(default)]
    pub verified_milli_tps: u64,
    #[serde(default)]
    pub verified_speed_tier: u8,
    #[serde(default)]
    pub last_speed_slot: u64,
    #[serde(default)]
    pub last_zoda_root: Option<Hash32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeSku {
    pub sku_id: Hash32,
    pub provider_id: Hash32,
    /// Content hash of the open-source model (weights manifest) this SKU serves.
    pub model_id: Hash32,
    pub ai_tokens_per_credit: u64,
    /// UM base units per credit.
    pub price_um: u64,
    pub capacity_per_epoch: u64,
    /// Credits in circulation, including credits locked in open channels.
    pub outstanding: u64,
    /// UM held as backing: always `outstanding * price_um`.
    pub backing_um: u128,
}

impl ComputeSku {
    pub fn mint_cap(&self) -> u64 {
        self.capacity_per_epoch.saturating_mul(BACKLOG_EPOCHS)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeChannel {
    pub channel_id: Hash32,
    pub sku_id: Hash32,
    pub credits: u64,
    pub hash_root: Hash32,
    pub expiry_height: u64,
    /// Units the provider settled (`None` until settlement).
    pub settled_units: Option<u64>,
}

/// A model in the hub registry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelRecord {
    pub model_id: Hash32,
    pub name: String,
    pub license: String,
    pub format: String,
    pub total_bytes: u64,
    pub parent_model_id: Option<Hash32>,
    pub published_height: u64,
}

fn text_ok(s: &str, max: usize, extra: &str) -> bool {
    !s.is_empty() && s.len() <= max && s.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

/// The compute market's consensus state. Kept next to (not inside) the pool's persisted layout.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeMarket {
    /// Current block height, set by the block driver before applying a block's transactions.
    pub height: u64,
    pub providers: BTreeMap<Hash32, ComputeProvider>,
    pub skus: BTreeMap<Hash32, ComputeSku>,
    pub channels: BTreeMap<Hash32, ComputeChannel>,
    pub closed_channels: BTreeSet<Hash32>,
    /// Hub registry of open-source models, by model id.
    pub models: BTreeMap<Hash32, ModelRecord>,
    /// ERC-4626 PropAMM `RouterPool` vault accounting.
    #[serde(default)]
    pub router_pool: RouterPoolState,
    /// ZODA roots already penalized via `ComputeZodaSlash` (prevents duplicate slashing per root).
    #[serde(default)]
    pub slashed_zoda_roots: BTreeSet<Hash32>,
    /// All PayWord `hash_root` values ever used by open or closed channels (prevents post-close replay).
    #[serde(default)]
    pub used_hash_roots: BTreeSet<Hash32>,
    /// Ephemeral consensus-hook authorization map for `ComputeZodaSlash`:
    /// `(provider_id, zoda_root) -> (declared_tier, measured_drift_ppm, slash_bps)`.
    /// Pinning `slash_bps` prevents self-slash griefing (`slash_bps = 1` escape hatch).
    /// `#[serde(skip)]` preserves positional postcard compatibility with existing snapshots.
    #[serde(skip)]
    pub authorized_zoda_slashes: BTreeMap<(Hash32, Hash32), (u8, u32, u64)>,
    /// Ephemeral consensus-hook map of finalized Simplex slot block hashes: `start_slot -> block_hash`.
    #[serde(skip)]
    pub authorized_slot_hashes: BTreeMap<u64, Hash32>,
    /// Ephemeral consensus-hook set of ZODA-verified speed challenge traces:
    /// `(provider_id, zoda_root, prompt_seed)`.
    #[serde(skip)]
    pub authorized_speed_zoda_roots: BTreeSet<(Hash32, Hash32, Hash32)>,
    /// Optional governance-tuned override for `AUDITOR_BOUNTY_BPS` (`0..=5_000`).
    #[serde(skip)]
    pub gov_auditor_bounty_bps: Option<u64>,
    /// Optional governance-tuned override for `MIN_PROVIDER_BOND_UM` (`>= 100_000_000`).
    #[serde(skip)]
    pub gov_min_provider_bond_um: Option<u64>,
    /// Optional governance-tuned overrides for `(bf16, fp8, q4)` max drift ppm.
    #[serde(skip)]
    pub gov_drift_ppm: Option<(u32, u32, u32)>,
}

impl ComputeMarket {
    pub fn effective_auditor_bounty_bps(&self) -> u64 {
        self.gov_auditor_bounty_bps
            .unwrap_or(AUDITOR_BOUNTY_BPS)
            .min(MAX_AUDITOR_BOUNTY_BPS)
    }

    /// Decode `ComputeMarket` strictly rejecting trailing bytes, falling back to the legacy
    /// layout (without `used_hash_roots`) so existing snapshots migrate cleanly.
    pub fn from_postcard_compat(bytes: &[u8]) -> Result<Self, postcard::Error> {
        if let Ok(v2) = crate::postcard_from_bytes_exact::<Self>(bytes) {
            return Ok(v2);
        }
        #[derive(Deserialize)]
        struct ComputeMarketV1 {
            height: u64,
            providers: BTreeMap<Hash32, ComputeProvider>,
            skus: BTreeMap<Hash32, ComputeSku>,
            channels: BTreeMap<Hash32, ComputeChannel>,
            closed_channels: BTreeSet<Hash32>,
            models: BTreeMap<Hash32, ModelRecord>,
            router_pool: RouterPoolState,
            slashed_zoda_roots: BTreeSet<Hash32>,
        }
        let v1 = crate::postcard_from_bytes_exact::<ComputeMarketV1>(bytes)?;
        let used_hash_roots = v1.channels.values().map(|c| c.hash_root).collect();
        Ok(Self {
            height: v1.height,
            providers: v1.providers,
            skus: v1.skus,
            channels: v1.channels,
            closed_channels: v1.closed_channels,
            models: v1.models,
            router_pool: v1.router_pool,
            slashed_zoda_roots: v1.slashed_zoda_roots,
            used_hash_roots,
            authorized_zoda_slashes: BTreeMap::new(),
            authorized_slot_hashes: BTreeMap::new(),
            authorized_speed_zoda_roots: BTreeSet::new(),
            gov_auditor_bounty_bps: None,
            gov_min_provider_bond_um: None,
            gov_drift_ppm: None,
        })
    }

    pub fn effective_min_provider_bond_um(&self) -> u64 {
        self.gov_min_provider_bond_um.unwrap_or(MIN_PROVIDER_BOND_UM)
    }

    pub fn effective_tier_max_drift_ppm(&self, tier: u8) -> Option<u32> {
        if let Some((bf16, fp8, q4)) = self.gov_drift_ppm {
            match tier {
                3 => Some(bf16),
                2 => Some(fp8),
                1 => Some(q4),
                _ => None,
            }
        } else {
            precision_tier_max_drift_ppm(tier)
        }
    }

    /// Authorize a consensus-verified ZODA fraud slash (consumed atomically on apply).
    /// Consensus/governance pins exact `slash_bps` in `1..=10_000` so the offender cannot
    /// front-run with `slash_bps = 1`. Out-of-range `slash_bps` fails closed (ignored).
    pub fn authorize_zoda_slash(
        &mut self,
        provider_id: Hash32,
        zoda_root: Hash32,
        declared_tier: u8,
        measured_drift_ppm: u32,
        slash_bps: u64,
    ) {
        if !(1..=10_000).contains(&slash_bps) {
            return;
        }
        self.authorized_zoda_slashes
            .insert((provider_id, zoda_root), (declared_tier, measured_drift_ppm, slash_bps));
    }

    /// Record a finalized Simplex slot block hash so `ComputeSpeedAttest` cannot forge `start_block_hash`.
    /// Prunes the oldest entries to keep memory bounded by `MAX_SPEED_SLOT_HISTORY`.
    pub fn authorize_slot_hash(&mut self, slot: u64, block_hash: Hash32) {
        self.authorized_slot_hashes.insert(slot, block_hash);
        while self.authorized_slot_hashes.len() > MAX_SPEED_SLOT_HISTORY {
            self.authorized_slot_hashes.pop_first();
        }
    }

    /// Authorize a ZODA-audited speed challenge trace (consumed atomically on apply).
    pub fn authorize_speed_zoda_root(
        &mut self,
        provider_id: Hash32,
        zoda_root: Hash32,
        prompt_seed: Hash32,
    ) {
        self.authorized_speed_zoda_roots
            .insert((provider_id, zoda_root, prompt_seed));
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ComputeError {
    #[error("compute: {0}")]
    Invalid(&'static str),
}

fn bad(msg: &'static str) -> ComputeError {
    ComputeError::Invalid(msg)
}

/// UM amount for `credits` at `price_um`, refusing overflow past u64 (note amounts are u64).
impl ComputeMarket {
    /// Commitment to the whole market (BTree-ordered, so deterministic). `None` while empty, so
    /// chains without compute activity keep their existing pool state root.
    pub fn commitment(&self) -> Option<Hash32> {
        if self.providers.is_empty()
            && self.channels.is_empty()
            && self.closed_channels.is_empty()
            && self.models.is_empty()
            && self.router_pool.total_lp_shares == 0
            && self.router_pool.pool_cash_um == 0
            && self.router_pool.total_burned_slash_um == 0
            && self.slashed_zoda_roots.is_empty()
            && self.used_hash_roots.is_empty()
        {
            return None;
        }
        // Borrowed serialization view matching `ComputeMarket`'s exact field order with `height = 0`
        // (bit-for-bit identical postcard bytes with zero deep cloning per block).
        #[derive(Serialize)]
        struct ComputeMarketCommitmentView<'a> {
            height: u64,
            providers: &'a BTreeMap<Hash32, ComputeProvider>,
            skus: &'a BTreeMap<Hash32, ComputeSku>,
            channels: &'a BTreeMap<Hash32, ComputeChannel>,
            closed_channels: &'a BTreeSet<Hash32>,
            models: &'a BTreeMap<Hash32, ModelRecord>,
            router_pool: &'a RouterPoolState,
            slashed_zoda_roots: &'a BTreeSet<Hash32>,
            used_hash_roots: &'a BTreeSet<Hash32>,
        }
        let view = ComputeMarketCommitmentView {
            height: 0,
            providers: &self.providers,
            skus: &self.skus,
            channels: &self.channels,
            closed_channels: &self.closed_channels,
            models: &self.models,
            router_pool: &self.router_pool,
            slashed_zoda_roots: &self.slashed_zoda_roots,
            used_hash_roots: &self.used_hash_roots,
        };
        postcard::to_allocvec(&view)
            .ok()
            .map(|bytes| blake3_hash(b"penumbra2-compute-market-v1", &bytes))
    }

    /// Legacy pre-upgrade commitment formula (omits `used_hash_roots`) so nodes
    /// upgrading from pre-audit snapshots can verify existing `pq_pool/state_root` values
    /// before rolling forward to the v2 commitment on the next block.
    pub fn legacy_commitment_v1(&self) -> Option<Hash32> {
        if self.providers.is_empty()
            && self.channels.is_empty()
            && self.closed_channels.is_empty()
            && self.models.is_empty()
            && self.router_pool.total_lp_shares == 0
            && self.router_pool.pool_cash_um == 0
            && self.router_pool.total_burned_slash_um == 0
            && self.slashed_zoda_roots.is_empty()
        {
            return None;
        }
        #[derive(Serialize)]
        struct ComputeMarketCommitmentViewV1<'a> {
            height: u64,
            providers: &'a BTreeMap<Hash32, ComputeProvider>,
            skus: &'a BTreeMap<Hash32, ComputeSku>,
            channels: &'a BTreeMap<Hash32, ComputeChannel>,
            closed_channels: &'a BTreeSet<Hash32>,
            models: &'a BTreeMap<Hash32, ModelRecord>,
            router_pool: &'a RouterPoolState,
            slashed_zoda_roots: &'a BTreeSet<Hash32>,
        }
        let view = ComputeMarketCommitmentViewV1 {
            height: 0,
            providers: &self.providers,
            skus: &self.skus,
            channels: &self.channels,
            closed_channels: &self.closed_channels,
            models: &self.models,
            router_pool: &self.router_pool,
            slashed_zoda_roots: &self.slashed_zoda_roots,
        };
        postcard::to_allocvec(&view)
            .ok()
            .map(|bytes| blake3_hash(b"penumbra2-compute-market-v1", &bytes))
    }
}

pub fn credits_value_um(credits: u64, price_um: u64) -> Option<u64> {
    credits.checked_mul(price_um)
}

impl ComputeMarket {
    fn provider_authority(&self, provider_id: &Hash32, nft_in: &AssetId, nft_out: &AssetId) -> Result<&ComputeProvider, ComputeError> {
        let p = self.providers.get(provider_id).ok_or(bad("unknown provider"))?;
        if p.exited {
            return Err(bad("provider exited"));
        }
        if p.slashed {
            return Err(bad("provider slashed"));
        }
        let next_seq = p.nft_seq.checked_add(1).ok_or(bad("provider NFT sequence overflow"))?;
        if *nft_in != provider_nft_asset_id(provider_id, p.nft_seq)
            || *nft_out != provider_nft_asset_id(provider_id, next_seq)
        {
            return Err(bad("provider NFT is not the current one"));
        }
        Ok(p)
    }

    /// Check one compute flow against state (plus earlier flows of the same block, already applied
    /// to `self` by the caller's scratch copy). Does not mutate.
    pub fn check(&self, flow: &crate::ExternalValueFlow, um: &AssetId) -> Result<(), ComputeError> {
        use crate::ExternalValueFlow as F;
        match flow {
            F::ComputeProviderRegister { provider_id, um_asset_id, bond_um, provider_nft_id } => {
                if um_asset_id != um {
                    return Err(bad("bond must be UM"));
                }
                if self.providers.contains_key(provider_id) {
                    return Err(bad("provider id already registered"));
                }
                if *bond_um < self.effective_min_provider_bond_um() {
                    return Err(bad("bond below minimum"));
                }
                if *provider_nft_id != provider_nft_asset_id(provider_id, 0) {
                    return Err(bad("provider NFT id mismatch"));
                }
            }
            F::ComputeSkuRegister {
                provider_id,
                provider_nft_in,
                provider_nft_out,
                sku_id,
                model_id,
                credit_asset_id: credit,
                ai_tokens_per_credit,
                price_um,
                capacity_per_epoch,
            } => {
                self.provider_authority(provider_id, provider_nft_in, provider_nft_out)?;
                if self.skus.contains_key(sku_id) {
                    return Err(bad("sku id already registered"));
                }
                if !self.models.contains_key(model_id) {
                    return Err(bad("model is not in the hub registry"));
                }
                if *credit != credit_asset_id(sku_id) {
                    return Err(bad("credit asset id mismatch"));
                }
                if *ai_tokens_per_credit == 0 || *price_um == 0 || *capacity_per_epoch == 0 {
                    return Err(bad("sku terms must be positive"));
                }
                // the whole backlog must be representable as one u64 UM amount
                let cap = capacity_per_epoch
                    .checked_mul(BACKLOG_EPOCHS)
                    .ok_or(bad("price * capacity overflows"))?;
                if credits_value_um(cap, *price_um).is_none() {
                    return Err(bad("price * capacity overflows"));
                }
            }
            F::ComputeCreditMint { sku_id, um_asset_id, credit_asset_id: credit, credits, um_paid } => {
                let s = self.skus.get(sku_id).ok_or(bad("unknown sku"))?;
                if self.providers.get(&s.provider_id).map_or(true, |p| p.exited || p.slashed) {
                    return Err(bad("provider exited or slashed"));
                }
                if um_asset_id != um || *credit != credit_asset_id(sku_id) {
                    return Err(bad("asset mismatch"));
                }
                if *credits == 0 || credits_value_um(*credits, s.price_um) != Some(*um_paid) {
                    return Err(bad("um_paid must equal credits * price"));
                }
                if s.outstanding.checked_add(*credits).map_or(true, |o| o > s.mint_cap()) {
                    return Err(bad("sku capacity backlog full"));
                }
            }
            F::ComputeCreditRefund { sku_id, credit_asset_id: credit, um_asset_id, credits, um_out } => {
                let s = self.skus.get(sku_id).ok_or(bad("unknown sku"))?;
                if um_asset_id != um || *credit != credit_asset_id(sku_id) {
                    return Err(bad("asset mismatch"));
                }
                if *credits == 0 || credits_value_um(*credits, s.price_um) != Some(*um_out) {
                    return Err(bad("um_out must equal credits * price"));
                }
                if *credits > s.outstanding || (*um_out as u128) > s.backing_um {
                    return Err(bad("refund exceeds outstanding"));
                }
            }
            F::ComputeChannelOpen { channel_id, sku_id, credit_asset_id: credit, credits, hash_root, expiry_height, channel_nft_id, .. } => {
                let s = self.skus.get(sku_id).ok_or(bad("unknown sku or asset mismatch"))?;
                if *credit != credit_asset_id(sku_id) {
                    return Err(bad("unknown sku or asset mismatch"));
                }
                if self.providers.get(&s.provider_id).map_or(true, |p| p.exited || p.slashed) {
                    return Err(bad("provider exited or slashed"));
                }
                if self.channels.contains_key(channel_id) || self.closed_channels.contains(channel_id) {
                    return Err(bad("channel id already used"));
                }
                if self.used_hash_roots.contains(hash_root)
                    || self.channels.values().any(|c| c.hash_root == *hash_root)
                {
                    return Err(bad("channel hash_root already in use"));
                }
                if *channel_nft_id != channel_nft_asset_id(channel_id) {
                    return Err(bad("channel NFT id mismatch"));
                }
                if *credits == 0 || *credits > MAX_CHANNEL_CREDITS {
                    return Err(bad("channel credits out of range"));
                }
                if *expiry_height <= self.height {
                    return Err(bad("channel expiry in the past"));
                }
                if *expiry_height > self.height.saturating_add(MAX_CHANNEL_DURATION) {
                    return Err(bad("channel expiry too far in future"));
                }
            }
            F::ComputeChannelSettle {
                channel_id,
                provider_id,
                provider_nft_in,
                provider_nft_out,
                preimage,
                units,
                um_asset_id,
                um_out,
            } => {
                self.provider_authority(provider_id, provider_nft_in, provider_nft_out)?;
                let c = self.channels.get(channel_id).ok_or(bad("unknown channel"))?;
                let s = self.skus.get(&c.sku_id).ok_or(bad("unknown sku"))?;
                if s.provider_id != *provider_id {
                    return Err(bad("channel belongs to another provider"));
                }
                if c.settled_units.is_some() {
                    return Err(bad("channel already settled"));
                }
                if self.height > c.expiry_height {
                    return Err(bad("channel expired"));
                }
                if *units == 0 || *units > c.credits {
                    return Err(bad("units out of range"));
                }
                if chain_hash(preimage, *units) != c.hash_root {
                    return Err(bad("preimage does not pay for these units"));
                }
                if um_asset_id != um || credits_value_um(*units, s.price_um) != Some(*um_out) {
                    return Err(bad("um_out must equal units * price"));
                }
                if *units > s.outstanding || (*um_out as u128) > s.backing_um {
                    return Err(bad("settlement exceeds sku outstanding/backing"));
                }
            }
            F::ComputeChannelClose { channel_id, channel_nft_id, credit_asset_id: credit, credits_back } => {
                let c = self.channels.get(channel_id).ok_or(bad("unknown or closed channel"))?;
                if *channel_nft_id != channel_nft_asset_id(channel_id) || *credit != credit_asset_id(&c.sku_id) {
                    return Err(bad("asset mismatch"));
                }
                let back = match c.settled_units {
                    Some(u) => c.credits - u,
                    None if self.height > c.expiry_height => c.credits,
                    None => return Err(bad("channel open: wait for settlement or expiry")),
                };
                if *credits_back != back {
                    return Err(bad("credits_back must equal the unsettled credits"));
                }
            }
            F::ComputeProviderExit { provider_id, provider_nft_in, exit_ticket_id } => {
                let p = self.providers.get(provider_id).ok_or(bad("unknown provider"))?;
                if p.exited || *provider_nft_in != provider_nft_asset_id(provider_id, p.nft_seq) {
                    return Err(bad("provider NFT is not the current one"));
                }
                if p.bond_um == 0 {
                    return Err(bad("no remaining bond to exit"));
                }
                if *exit_ticket_id != provider_exit_ticket_asset_id(provider_id) {
                    return Err(bad("exit ticket id mismatch"));
                }
                // Un-hostage fix (H1): allow a provider to exit once no unexpired open channels remain,
                // even if unrefunded credits remain outstanding. `s.backing_um` permanently stays locked
                // for `ComputeCreditRefund` independently of the provider's bond, while `p.exited = true`
                // immediately blocks new `ComputeCreditMint` and `ComputeChannelOpen` flows.
                let has_unexpired_channel = self.channels.values().any(|c| {
                    self.skus
                        .get(&c.sku_id)
                        .is_some_and(|s| s.provider_id == *provider_id)
                        && c.settled_units.is_none()
                        && self.height <= c.expiry_height
                });
                if has_unexpired_channel {
                    return Err(bad("unexpired open channels still active"));
                }
            }
            F::ComputeProviderClaimBond { provider_id, exit_ticket_id, um_asset_id, bond_um } => {
                let p = self.providers.get(provider_id).ok_or(bad("unknown provider"))?;
                let exit = p.exit_height.ok_or(bad("provider has not exited"))?;
                if p.bond_claimed {
                    return Err(bad("bond already claimed"));
                }
                if p.bond_um == 0 {
                    return Err(bad("no remaining bond to claim"));
                }
                if self.height < exit.saturating_add(PROVIDER_EXIT_DELAY_BLOCKS) {
                    return Err(bad("bond still locked: exit delay not over"));
                }
                if *exit_ticket_id != provider_exit_ticket_asset_id(provider_id) || um_asset_id != um || *bond_um != p.bond_um {
                    return Err(bad("bond claim mismatch"));
                }
            }
            F::ComputeModelPublish { model_id, name, license, format, total_bytes, parent_model_id, um_asset_id, fee_um } => {
                if self.models.contains_key(model_id) {
                    return Err(bad("model already published"));
                }
                if !text_ok(name, 96, "-_./: ()") || !text_ok(license, 32, "-.+") || !text_ok(format, 16, "-_.") {
                    return Err(bad("name, license or format malformed"));
                }
                if *total_bytes == 0 {
                    return Err(bad("model has no bytes"));
                }
                if *parent_model_id != [0u8; 32] && !self.models.contains_key(parent_model_id) {
                    return Err(bad("parent model is not registered"));
                }
                if um_asset_id != um || *fee_um < MODEL_PUBLISH_FEE_UM {
                    return Err(bad("publish fee too low"));
                }
            }
            F::ComputeProviderEndpoint { provider_id, provider_nft_in, provider_nft_out, endpoint } => {
                self.provider_authority(provider_id, provider_nft_in, provider_nft_out)?;
                let ok_scheme = endpoint.starts_with("https://") || endpoint.starts_with("http://");
                if !ok_scheme || endpoint.len() > 200 || !endpoint.chars().all(|c| c.is_ascii_graphic()) {
                    return Err(bad("endpoint must be an http(s) URL of at most 200 printable chars"));
                }
            }
            F::ComputeRouterPoolDeposit { um_asset_id, lp_share_asset_id, amount_um, shares_minted } => {
                if um_asset_id != um || *lp_share_asset_id != router_lp_share_asset_id() {
                    return Err(bad("router pool deposit asset mismatch"));
                }
                if *amount_um == 0 || *shares_minted == 0 {
                    return Err(bad("router pool deposit amount and shares must be positive"));
                }
                let expected = router_pool_calc_deposit_shares(&self.router_pool, *amount_um)?;
                if expected == 0 || *shares_minted != expected {
                    return Err(bad("router pool shares_minted mismatch"));
                }
                self.router_pool.pool_cash_um.checked_add(*amount_um).ok_or(bad("router pool cash overflow"))?;
                self.router_pool.lp_equity_um.checked_add(*amount_um).ok_or(bad("router pool equity overflow"))?;
                self.router_pool.total_lp_shares.checked_add(*shares_minted).ok_or(bad("router pool shares overflow"))?;
            }
            F::ComputeRouterPoolWithdraw { lp_share_asset_id, um_asset_id, shares_burned, um_out } => {
                if um_asset_id != um || *lp_share_asset_id != router_lp_share_asset_id() {
                    return Err(bad("router pool withdraw asset mismatch"));
                }
                if *shares_burned == 0 || *shares_burned > self.router_pool.total_lp_shares || *um_out == 0 {
                    return Err(bad("router pool withdraw amount invalid"));
                }
                let expected = router_pool_calc_withdraw_um(&self.router_pool, *shares_burned)?;
                if *um_out != expected || *um_out > self.router_pool.pool_cash_um || *um_out > self.router_pool.lp_equity_um {
                    return Err(bad("router pool um_out mismatch or insufficient liquidity"));
                }
            }
            F::ComputePropAmmQuoteUpdate {
                provider_id,
                provider_nft_in,
                provider_nft_out,
                model_id,
                precision_tier,
                base_price_um,
                capacity_tps,
                sla_penalty_bps,
                ..
            } => {
                self.provider_authority(provider_id, provider_nft_in, provider_nft_out)?;
                if !self.models.contains_key(model_id) {
                    return Err(bad("model is not in the hub registry"));
                }
                if precision_tier_max_drift_ppm(*precision_tier).is_none() {
                    return Err(bad("invalid precision tier"));
                }
                if *base_price_um == 0 || *capacity_tps == 0 || *sla_penalty_bps > 10_000 {
                    return Err(bad("invalid PropAMM quote parameters"));
                }
            }
            F::ComputeZodaSlash {
                provider_id,
                zoda_root,
                declared_tier,
                measured_drift_ppm,
                max_allowed_ppm,
                slash_bps,
                um_asset_id,
                auditor_bounty_um,
                pool_recovery_um,
                ..
            } => {
                if um_asset_id != um {
                    return Err(bad("slash payout must be UM"));
                }
                let p = self.providers.get(provider_id).ok_or(bad("unknown provider"))?;
                if p.bond_claimed || p.bond_um == 0 {
                    return Err(bad("provider bond already claimed or depleted"));
                }
                if *zoda_root == [0u8; 32] || self.slashed_zoda_roots.contains(zoda_root) {
                    return Err(bad("invalid or already-slashed zoda_root"));
                }
                if self.authorized_zoda_slashes.get(&(*provider_id, *zoda_root))
                    != Some(&(*declared_tier, *measured_drift_ppm, *slash_bps))
                {
                    return Err(bad("unauthorized ZODA slash: missing consensus audit attestation"));
                }
                let expected_max = self.effective_tier_max_drift_ppm(*declared_tier).ok_or(bad("invalid precision tier"))?;
                if *max_allowed_ppm != expected_max || *measured_drift_ppm <= *max_allowed_ppm {
                    return Err(bad("measured ZODA drift does not exceed tier threshold"));
                }
                if *slash_bps == 0 || *slash_bps > 10_000 {
                    return Err(bad("slash_bps out of range"));
                }
                let slashed = ((p.bond_um as u128 * *slash_bps as u128) / 10_000u128) as u64;
                let bounty = ((slashed as u128 * self.effective_auditor_bounty_bps() as u128) / 10_000u128) as u64;
                let recovery = slashed.saturating_sub(bounty);
                if slashed == 0 || *auditor_bounty_um != bounty || *pool_recovery_um != recovery {
                    return Err(bad("ZODA slash split mismatch"));
                }
                if self.router_pool.total_lp_shares > 0 {
                    self.router_pool.pool_cash_um.checked_add(recovery).ok_or(bad("router pool cash overflow"))?;
                    self.router_pool.lp_equity_um.checked_add(recovery).ok_or(bad("router pool equity overflow"))?;
                } else {
                    self.router_pool
                        .total_burned_slash_um
                        .checked_add(recovery)
                        .ok_or(bad("router pool burned slash overflow"))?;
                }
            }
            F::ComputeSpeedAttest {
                provider_id,
                provider_nft_in,
                provider_nft_out,
                model_id,
                start_slot,
                start_block_hash,
                end_slot,
                tokens_generated,
                prompt_seed,
                batch_session_id,
                zoda_root,
            } => {
                let p = self.provider_authority(provider_id, provider_nft_in, provider_nft_out)?;
                let last_slot = p.last_speed_slot;
                if !self.models.contains_key(model_id) {
                    return Err(bad("model is not in the hub registry"));
                }
                if *end_slot <= *start_slot || *tokens_generated == 0 || *zoda_root == [0u8; 32] {
                    return Err(bad("invalid speed attestation interval, tokens, or zoda_root"));
                }
                if end_slot.saturating_sub(*start_slot) > MAX_SPEED_WINDOW_SLOTS {
                    return Err(bad("speed attestation window exceeds MAX_SPEED_WINDOW_SLOTS"));
                }
                if self.slashed_zoda_roots.contains(zoda_root) {
                    return Err(bad("zoda_root was already slashed"));
                }
                if *end_slot > self.height {
                    return Err(bad("speed attestation end_slot is in the future"));
                }
                if *start_slot < last_slot {
                    return Err(bad("speed attestation start_slot regressed before last_speed_slot"));
                }
                if self.authorized_slot_hashes.get(start_slot) != Some(start_block_hash) {
                    return Err(bad("speed start_block_hash not authorized by consensus slot history"));
                }
                let expected_seed = speed_vrf_prompt_seed(*start_slot, start_block_hash, model_id, *tokens_generated);
                if *prompt_seed != expected_seed {
                    return Err(bad("speed prompt_seed does not match Simplex VRF challenge"));
                }
                if *batch_session_id != *prompt_seed {
                    return Err(bad("speed ZODA trace session_id does not match prompt_seed"));
                }
                if !self
                    .authorized_speed_zoda_roots
                    .contains(&(*provider_id, *zoda_root, *prompt_seed))
                {
                    return Err(bad("unauthorized speed attestation: ZODA trace not audited"));
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Apply one already-checked compute flow.
    pub fn apply(&mut self, flow: &crate::ExternalValueFlow) {
        use crate::ExternalValueFlow as F;
        match flow {
            F::ComputeProviderRegister { provider_id, bond_um, .. } => {
                self.providers.insert(
                    *provider_id,
                    ComputeProvider {
                        provider_id: *provider_id,
                        nft_seq: 0,
                        bond_um: *bond_um,
                        skus: Vec::new(),
                        exited: false,
                        endpoint: None,
                        registered_height: self.height,
                        settled_units: 0,
                        settled_um: 0,
                        channels_settled: 0,
                        channels_expired: 0,
                        exit_height: None,
                        bond_claimed: false,
                        slashed: false,
                        propamm_quote: None,
                        verified_milli_tps: 0,
                        verified_speed_tier: 0,
                        last_speed_slot: 0,
                        last_zoda_root: None,
                    },
                );
            }
            F::ComputeSkuRegister { provider_id, sku_id, model_id, ai_tokens_per_credit, price_um, capacity_per_epoch, .. } => {
                if let Some(p) = self.providers.get_mut(provider_id) {
                    p.nft_seq = p.nft_seq.saturating_add(1);
                    p.skus.push(*sku_id);
                }
                self.skus.insert(
                    *sku_id,
                    ComputeSku {
                        sku_id: *sku_id,
                        provider_id: *provider_id,
                        model_id: *model_id,
                        ai_tokens_per_credit: *ai_tokens_per_credit,
                        price_um: *price_um,
                        capacity_per_epoch: *capacity_per_epoch,
                        outstanding: 0,
                        backing_um: 0,
                    },
                );
            }
            F::ComputeCreditMint { sku_id, credits, um_paid, .. } => {
                if let Some(s) = self.skus.get_mut(sku_id) {
                    s.outstanding += credits;
                    s.backing_um += *um_paid as u128;
                }
            }
            F::ComputeCreditRefund { sku_id, credits, um_out, .. } => {
                if let Some(s) = self.skus.get_mut(sku_id) {
                    s.outstanding -= credits;
                    s.backing_um -= *um_out as u128;
                }
            }
            F::ComputeChannelOpen { channel_id, sku_id, credits, hash_root, expiry_height, .. } => {
                self.used_hash_roots.insert(*hash_root);
                self.channels.insert(
                    *channel_id,
                    ComputeChannel {
                        channel_id: *channel_id,
                        sku_id: *sku_id,
                        credits: *credits,
                        hash_root: *hash_root,
                        expiry_height: *expiry_height,
                        settled_units: None,
                    },
                );
            }
            F::ComputeChannelSettle { channel_id, provider_id, units, um_out, .. } => {
                if let Some(p) = self.providers.get_mut(provider_id) {
                    p.nft_seq = p.nft_seq.saturating_add(1);
                    p.settled_units = p.settled_units.saturating_add(*units);
                    p.settled_um = p.settled_um.saturating_add(*um_out as u128);
                    p.channels_settled = p.channels_settled.saturating_add(1);
                }
                if let Some(c) = self.channels.get_mut(channel_id) {
                    c.settled_units = Some(*units);
                    if let Some(s) = self.skus.get_mut(&c.sku_id) {
                        s.outstanding -= units;
                        s.backing_um -= *um_out as u128;
                    }
                }
            }
            F::ComputeChannelClose { channel_id, .. } => {
                if let Some(c) = self.channels.remove(channel_id) {
                    self.used_hash_roots.insert(c.hash_root);
                    if c.settled_units.is_none() {
                        let provider = self.skus.get(&c.sku_id).map(|s| s.provider_id);
                        if let Some(p) = provider.and_then(|id| self.providers.get_mut(&id)) {
                            p.channels_expired = p.channels_expired.saturating_add(1);
                        }
                    }
                }
                self.closed_channels.insert(*channel_id);
            }
            F::ComputeProviderExit { provider_id, .. } => {
                let h = self.height;
                if let Some(p) = self.providers.get_mut(provider_id) {
                    p.exited = true;
                    p.exit_height = Some(h);
                }
            }
            F::ComputeProviderClaimBond { provider_id, .. } => {
                if let Some(p) = self.providers.get_mut(provider_id) {
                    p.bond_claimed = true;
                    p.bond_um = 0;
                }
            }
            F::ComputeProviderEndpoint { provider_id, endpoint, .. } => {
                if let Some(p) = self.providers.get_mut(provider_id) {
                    p.nft_seq = p.nft_seq.saturating_add(1);
                    p.endpoint = Some(endpoint.clone());
                }
            }
            F::ComputeModelPublish { model_id, name, license, format, total_bytes, parent_model_id, .. } => {
                self.models.insert(
                    *model_id,
                    ModelRecord {
                        model_id: *model_id,
                        name: name.clone(),
                        license: license.clone(),
                        format: format.clone(),
                        total_bytes: *total_bytes,
                        parent_model_id: (*parent_model_id != [0u8; 32]).then_some(*parent_model_id),
                        published_height: self.height,
                    },
                );
            }
            F::ComputeRouterPoolDeposit { amount_um, shares_minted, .. } => {
                self.router_pool.pool_cash_um += *amount_um;
                self.router_pool.lp_equity_um += *amount_um;
                self.router_pool.total_lp_shares += *shares_minted;
            }
            F::ComputeRouterPoolWithdraw { shares_burned, um_out, .. } => {
                self.router_pool.pool_cash_um -= *um_out;
                self.router_pool.lp_equity_um -= *um_out;
                self.router_pool.total_lp_shares -= *shares_burned;
            }
            F::ComputePropAmmQuoteUpdate {
                provider_id,
                model_id,
                precision_tier,
                base_price_um,
                slope_bps,
                capacity_tps,
                sla_target_ttft_ms,
                sla_target_tps,
                sla_penalty_bps,
                ..
            } => {
                if let Some(p) = self.providers.get_mut(provider_id) {
                    p.nft_seq = p.nft_seq.saturating_add(1);
                    p.propamm_quote = Some(PropAmmQuoteRecord {
                        model_id: *model_id,
                        precision_tier: *precision_tier,
                        base_price_um: *base_price_um,
                        slope_bps: *slope_bps,
                        capacity_tps: *capacity_tps,
                        sla_target_ttft_ms: *sla_target_ttft_ms,
                        sla_target_tps: *sla_target_tps,
                        sla_penalty_bps: *sla_penalty_bps,
                    });
                }
            }
            F::ComputeZodaSlash {
                provider_id,
                zoda_root,
                auditor_bounty_um,
                pool_recovery_um,
                ..
            } => {
                let slashed = auditor_bounty_um.saturating_add(*pool_recovery_um);
                if let Some(p) = self.providers.get_mut(provider_id) {
                    p.bond_um = p.bond_um.saturating_sub(slashed);
                    p.slashed = true;
                }
                if self.router_pool.total_lp_shares > 0 {
                    self.router_pool.pool_cash_um += *pool_recovery_um;
                    self.router_pool.lp_equity_um += *pool_recovery_um;
                } else {
                    self.router_pool.total_burned_slash_um += *pool_recovery_um;
                }
                self.router_pool.total_slashed_um = self.router_pool.total_slashed_um.saturating_add(slashed);
                self.slashed_zoda_roots.insert(*zoda_root);
                self.authorized_zoda_slashes.remove(&(*provider_id, *zoda_root));
            }
            F::ComputeSpeedAttest {
                provider_id,
                start_slot,
                end_slot,
                tokens_generated,
                prompt_seed,
                zoda_root,
                ..
            } => {
                let elapsed_ms: u128 =
                    (end_slot.saturating_sub(*start_slot) as u128) * (SIMPLEX_SLOT_MS as u128);
                let milli_tps = if elapsed_ms == 0 {
                    0
                } else {
                    (((*tokens_generated as u128) * 1_000_000) / elapsed_ms).min(u64::MAX as u128) as u64
                };
                if let Some(p) = self.providers.get_mut(provider_id) {
                    p.nft_seq = p.nft_seq.saturating_add(1);
                    p.verified_milli_tps = milli_tps;
                    p.verified_speed_tier = speed_tier_from_milli_tps(milli_tps);
                    p.last_speed_slot = *end_slot;
                    p.last_zoda_root = Some(*zoda_root);
                }
                self.authorized_speed_zoda_roots
                    .remove(&(*provider_id, *zoda_root, *prompt_seed));
            }
            _ => {}
        }
    }
}

/// Public value deltas of a compute flow as `(asset, amount, inflow)` items: `inflow` values enter
/// shielded notes, the others leave them. `None` for non-compute flows.
pub fn compute_flow_items(flow: &crate::ExternalValueFlow) -> Option<Vec<(AssetId, u64, bool)>> {
    use crate::ExternalValueFlow as F;
    Some(match flow {
        F::ComputeProviderRegister { um_asset_id, bond_um, provider_nft_id, .. } => {
            vec![(*um_asset_id, *bond_um, false), (*provider_nft_id, 1, true)]
        }
        F::ComputeSkuRegister { provider_nft_in, provider_nft_out, .. } => {
            vec![(*provider_nft_in, 1, false), (*provider_nft_out, 1, true)]
        }
        F::ComputeCreditMint { um_asset_id, credit_asset_id, credits, um_paid, .. } => {
            vec![(*um_asset_id, *um_paid, false), (*credit_asset_id, *credits, true)]
        }
        F::ComputeCreditRefund { credit_asset_id, um_asset_id, credits, um_out, .. } => {
            vec![(*credit_asset_id, *credits, false), (*um_asset_id, *um_out, true)]
        }
        F::ComputeChannelOpen { credit_asset_id, credits, channel_nft_id, .. } => {
            vec![(*credit_asset_id, *credits, false), (*channel_nft_id, 1, true)]
        }
        F::ComputeChannelSettle { provider_nft_in, provider_nft_out, um_asset_id, um_out, .. } => {
            vec![(*provider_nft_in, 1, false), (*provider_nft_out, 1, true), (*um_asset_id, *um_out, true)]
        }
        F::ComputeChannelClose { channel_nft_id, credit_asset_id, credits_back, .. } => {
            let mut v = vec![(*channel_nft_id, 1, false)];
            if *credits_back > 0 {
                v.push((*credit_asset_id, *credits_back, true));
            }
            v
        }
        F::ComputeProviderExit { provider_nft_in, exit_ticket_id, .. } => {
            vec![(*provider_nft_in, 1, false), (*exit_ticket_id, 1, true)]
        }
        F::ComputeProviderClaimBond { exit_ticket_id, um_asset_id, bond_um, .. } => {
            vec![(*exit_ticket_id, 1, false), (*um_asset_id, *bond_um, true)]
        }
        F::ComputeModelPublish { um_asset_id, fee_um, .. } => vec![(*um_asset_id, *fee_um, false)],
        F::ComputeProviderEndpoint { provider_nft_in, provider_nft_out, .. } => {
            vec![(*provider_nft_in, 1, false), (*provider_nft_out, 1, true)]
        }
        F::ComputeRouterPoolDeposit { um_asset_id, lp_share_asset_id, amount_um, shares_minted } => {
            vec![(*um_asset_id, *amount_um, false), (*lp_share_asset_id, *shares_minted, true)]
        }
        F::ComputeRouterPoolWithdraw { lp_share_asset_id, um_asset_id, shares_burned, um_out } => {
            vec![(*lp_share_asset_id, *shares_burned, false), (*um_asset_id, *um_out, true)]
        }
        F::ComputePropAmmQuoteUpdate { provider_nft_in, provider_nft_out, .. }
        | F::ComputeSpeedAttest { provider_nft_in, provider_nft_out, .. } => {
            vec![(*provider_nft_in, 1, false), (*provider_nft_out, 1, true)]
        }
        F::ComputeZodaSlash { um_asset_id, auditor_bounty_um, .. } => {
            if *auditor_bounty_um > 0 {
                vec![(*um_asset_id, *auditor_bounty_um, true)]
            } else {
                vec![]
            }
        }
        _ => return None,
    })
}

/// Static (stateless) sanity of a compute flow, used by the balance check.
pub fn compute_flow_static_ok(flow: &crate::ExternalValueFlow) -> bool {
    use crate::ExternalValueFlow as F;
    match flow {
        F::ComputeSkuRegister { provider_nft_in, provider_nft_out, .. }
        | F::ComputeChannelSettle { provider_nft_in, provider_nft_out, .. }
        | F::ComputeProviderEndpoint { provider_nft_in, provider_nft_out, .. }
        | F::ComputePropAmmQuoteUpdate { provider_nft_in, provider_nft_out, .. }
        | F::ComputeSpeedAttest { provider_nft_in, provider_nft_out, .. } => provider_nft_in != provider_nft_out,
        F::ComputeCreditMint { um_asset_id, credit_asset_id, .. }
        | F::ComputeCreditRefund { um_asset_id, credit_asset_id, .. } => um_asset_id != credit_asset_id,
        F::ComputeRouterPoolDeposit { um_asset_id, lp_share_asset_id, .. }
        | F::ComputeRouterPoolWithdraw { um_asset_id, lp_share_asset_id, .. } => um_asset_id != lp_share_asset_id,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::TxApplyPolicy;
    use crate::{ExternalValueFlow as F, PqNote, PqShieldedPool, PqSpendKey, PqTransactionPlan, PqTxProver, SpendPlan};

    struct Net {
        pool: PqShieldedPool,
        prover: PqTxProver,
        nonce: u8,
    }

    impl Net {
        fn new() -> Self {
            Self { pool: PqShieldedPool::new(), prover: PqTxProver::new(), nonce: 0 }
        }
        fn note(&mut self, asset: AssetId, amount: u64, who: &PqSpendKey) -> PqNote {
            self.nonce += 1;
            PqNote::new(asset, amount, who.address(0), [self.nonce; 32])
        }
        /// Prove and apply; returns the outputs with their tree positions.
        fn tx(&mut self, who: &PqSpendKey, spends: Vec<(PqNote, u64)>, outputs: Vec<PqNote>, flows: Vec<F>) -> Result<Vec<(PqNote, u64)>, String> {
            let first = self.pool.state_tree.len() as u64;
            let plan = PqTransactionPlan {
                epoch: 0,
                spends: spends.into_iter().map(|(note, position)| SpendPlan { note, position }).collect(),
                outputs: outputs.clone(),
                swaps: vec![],
                external_flows: flows,
            };
            let (tx, _) = self.prover.prove_tx(&plan, &self.pool.state_tree, who).map_err(|e| format!("prove: {e}"))?;
            self.pool.apply_tx_with_policy(&tx, TxApplyPolicy::mainnet()).map_err(|e| format!("apply: {e}"))?;
            Ok(outputs.into_iter().enumerate().map(|(i, n)| (n, first + i as u64)).collect())
        }
        /// Prove and apply under `TxApplyPolicy::devnet()` (for experimental compute flows).
        fn tx_devnet(&mut self, who: &PqSpendKey, spends: Vec<(PqNote, u64)>, outputs: Vec<PqNote>, flows: Vec<F>) -> Result<Vec<(PqNote, u64)>, String> {
            let first = self.pool.state_tree.len() as u64;
            let plan = PqTransactionPlan {
                epoch: 0,
                spends: spends.into_iter().map(|(note, position)| SpendPlan { note, position }).collect(),
                outputs: outputs.clone(),
                swaps: vec![],
                external_flows: flows,
            };
            let (tx, _) = self.prover.prove_tx(&plan, &self.pool.state_tree, who).map_err(|e| format!("prove: {e}"))?;
            self.pool.apply_tx_with_policy(&tx, TxApplyPolicy::devnet()).map_err(|e| format!("apply: {e}"))?;
            Ok(outputs.into_iter().enumerate().map(|(i, n)| (n, first + i as u64)).collect())
        }
        fn fund(&mut self, who: &PqSpendKey, asset: AssetId, amount: u64) -> (PqNote, u64) {
            let n = self.note(asset, amount, who);
            self.nonce += 1;
            let nf = [self.nonce; 32];
            let first = self.pool.state_tree.len() as u64;
            let plan = PqTransactionPlan {
                epoch: 0,
                spends: vec![],
                outputs: vec![n.clone()],
                swaps: vec![],
                external_flows: vec![F::PoolMigrateIn { asset_id: asset, amount, penumbra1_nullifier: nf }],
            };
            let (tx, _) = self.prover.prove_tx(&plan, &self.pool.state_tree, who).unwrap();
            self.pool.apply_tx_with_policy(&tx, TxApplyPolicy::test_fixtures()).unwrap();
            (n, first)
        }
    }

    #[test]
    fn compute_credit_lifecycle_and_attacks() {
        let um = asset_id_from_denom("upenumbra");
        let provider = PqSpendKey::from_seed([0x51; 32]);
        let buyer = PqSpendKey::from_seed([0x52; 32]);
        let mallory = PqSpendKey::from_seed([0x53; 32]);
        let mut net = Net::new();

        // provider: register with a bond and one SKU in ONE tx (nft seq 0 -> 1)
        let bond = MIN_PROVIDER_BOND_UM;
        let funds = net.fund(&provider, um, bond + MODEL_PUBLISH_FEE_UM);
        let pid = provider_id_from_nonce(&[7; 32]);
        let sid = sku_id(&pid, &[8; 32]);
        let model = blake3_hash(b"model", b"llama-3.1-70b weights manifest");
        let price = 2_000; // UM base units per credit
        let nft0 = provider_nft_asset_id(&pid, 0);
        let nft1 = provider_nft_asset_id(&pid, 1);
        let nft_note = net.note(nft1, 1, &provider);
        let out = net
            .tx(
                &provider,
                vec![funds],
                vec![nft_note],
                vec![
                    F::ComputeModelPublish {
                        model_id: model,
                        name: "Llama-3.1-70B-Instruct".into(),
                        license: "llama3.1".into(),
                        format: "safetensors".into(),
                        total_bytes: 141_000_000_000,
                        parent_model_id: [0; 32],
                        um_asset_id: um,
                        fee_um: MODEL_PUBLISH_FEE_UM,
                    },
                    F::ComputeProviderRegister { provider_id: pid, um_asset_id: um, bond_um: bond, provider_nft_id: nft0 },
                    F::ComputeSkuRegister {
                        provider_id: pid,
                        provider_nft_in: nft0,
                        provider_nft_out: nft1,
                        sku_id: sid,
                        model_id: model,
                        credit_asset_id: credit_asset_id(&sid),
                        ai_tokens_per_credit: 1_000,
                        price_um: price,
                        capacity_per_epoch: 250,
                    },
                ],
            )
            .unwrap();
        let mut provider_nft = out[0].clone();
        let credit = credit_asset_id(&sid);

        // buyer mints 600 credits for 1.2M UM base units
        let funds = net.fund(&buyer, um, 3_000_000);
        let cr = net.note(credit, 600, &buyer);
        let change = net.note(um, 3_000_000 - 600 * price, &buyer);
        let mint = |credits: u64, um_paid: u64| F::ComputeCreditMint { sku_id: sid, um_asset_id: um, credit_asset_id: credit, credits, um_paid };
        let out = net.tx(&buyer, vec![funds], vec![cr, change], vec![mint(600, 600 * price)]).unwrap();
        let (credits_note, um_change) = (out[0].clone(), out[1].clone());
        assert_eq!(net.pool.compute.skus[&sid].outstanding, 600);
        assert_eq!(net.pool.compute.skus[&sid].backing_um, 600 * price as u128);

        // attack: underpay
        let n = net.note(credit, 10, &buyer);
        let c = net.note(um, um_change.0.amount - 10 * price + 1, &buyer);
        assert!(net.tx(&buyer, vec![um_change.clone()], vec![n, c], vec![mint(10, 10 * price - 1)]).is_err());
        // attack: mint past the capacity backlog (cap 250 * 4 = 1000; 600 out, 401 more)
        let n = net.note(credit, 401, &buyer);
        let c = net.note(um, um_change.0.amount - 401 * price, &buyer);
        let e = net.tx(&buyer, vec![um_change.clone()], vec![n, c], vec![mint(401, 401 * price)]).unwrap_err();
        assert!(e.contains("backlog"), "{e}");

        // buyer opens a 500-credit channel, keeps 100 credits
        let seed = blake3_hash(b"buyer seed", b"channel 1");
        let cid = channel_id_from_nonce(&[9; 32]);
        net.pool.compute.height = 10;
        let chan_nft = net.note(channel_nft_asset_id(&cid), 1, &buyer);
        let keep = net.note(credit, 100, &buyer);
        let out = net
            .tx(
                &buyer,
                vec![credits_note],
                vec![chan_nft, keep],
                vec![F::ComputeChannelOpen {
                    channel_id: cid,
                    sku_id: sid,
                    credit_asset_id: credit,
                    credits: 500,
                    hash_root: chain_hash(&seed, 500),
                    expiry_height: 100,
                    channel_nft_id: channel_nft_asset_id(&cid),
                }],
            )
            .unwrap();
        let (chan_note, kept) = (out[0].clone(), out[1].clone());

        // 120 units served: buyer revealed H^(500-120)(seed)
        let token = payword_token(&seed, 500, 120);
        let settle = |nft_in: AssetId, nft_out: AssetId, preimage: Hash32, units: u64| F::ComputeChannelSettle {
            channel_id: cid,
            provider_id: pid,
            provider_nft_in: nft_in,
            provider_nft_out: nft_out,
            preimage,
            units,
            um_asset_id: um,
            um_out: units * price,
        };
        let nft2 = provider_nft_asset_id(&pid, 2);
        // attack: mallory settles without the provider NFT (cannot spend it)
        let fake = net.note(nft2, 1, &mallory);
        let pay = net.note(um, 120 * price, &mallory);
        assert!(net.tx(&mallory, vec![], vec![fake, pay], vec![settle(nft1, nft2, token, 120)]).is_err());
        // attack: provider claims more units than the preimage pays for
        let n = net.note(nft2, 1, &provider);
        let pay = net.note(um, 121 * price, &provider);
        let e = net.tx(&provider, vec![provider_nft.clone()], vec![n, pay], vec![settle(nft1, nft2, token, 121)]).unwrap_err();
        assert!(e.contains("preimage"), "{e}");
        // attack: buyer closes before settlement or expiry
        let back = net.note(credit, 500, &buyer);
        let close = |back: u64| F::ComputeChannelClose { channel_id: cid, channel_nft_id: channel_nft_asset_id(&cid), credit_asset_id: credit, credits_back: back };
        assert!(net.tx(&buyer, vec![chan_note.clone()], vec![back], vec![close(500)]).is_err());

        // provider settles 120 units
        let n = net.note(nft2, 1, &provider);
        let pay = net.note(um, 120 * price, &provider);
        let out = net.tx(&provider, vec![provider_nft], vec![n, pay], vec![settle(nft1, nft2, token, 120)]).unwrap();
        provider_nft = out[0].clone();
        assert_eq!(net.pool.compute.skus[&sid].outstanding, 480);
        assert_eq!(net.pool.compute.skus[&sid].backing_um, 480 * price as u128);
        // attack: settle twice
        let nft3 = provider_nft_asset_id(&pid, 3);
        let n = net.note(nft3, 1, &provider);
        let pay = net.note(um, 120 * price, &provider);
        assert!(net.tx(&provider, vec![provider_nft.clone()], vec![n, pay], vec![settle(nft2, nft3, token, 120)]).is_err());

        // buyer closes for the 380 unsettled credits (claiming more fails)
        let greedy = net.note(credit, 381, &buyer);
        assert!(net.tx(&buyer, vec![chan_note.clone()], vec![greedy], vec![close(381)]).is_err());
        let back = net.note(credit, 380, &buyer);
        let out = net.tx(&buyer, vec![chan_note], vec![back], vec![close(380)]).unwrap();
        let back = out[0].clone();

        // track record: one channel settled for 120 units
        let p = &net.pool.compute.providers[&pid];
        assert_eq!((p.channels_settled, p.settled_units, p.settled_um, p.channels_expired), (1, 120, 120 * price as u128, 0));

        // Wave 3 H1: provider CAN exit even with unrefunded credits outstanding (no permanent
        // bond hostage!), because `backing_um` stays locked independently for `ComputeCreditRefund`.
        let ticket = provider_exit_ticket_asset_id(&pid);
        let exit = F::ComputeProviderExit { provider_id: pid, provider_nft_in: nft2, exit_ticket_id: ticket };
        let ticket_note = net.note(ticket, 1, &provider);
        let out = net.tx(&provider, vec![provider_nft], vec![ticket_note], vec![exit]).unwrap();
        let ticket_note = out[0].clone();
        assert!(net.pool.compute.providers[&pid].exited);

        // buyer can STILL refund all 480 credits at the mint price even after provider exited!
        let refund = |credits: u64| F::ComputeCreditRefund { sku_id: sid, credit_asset_id: credit, um_asset_id: um, credits, um_out: credits * price };
        let um_back = net.note(um, 480 * price, &buyer);
        net.tx(&buyer, vec![back, kept], vec![um_back], vec![refund(480)]).unwrap();
        assert_eq!(net.pool.compute.skus[&sid].outstanding, 0);
        assert_eq!(net.pool.compute.skus[&sid].backing_um, 0);

        // bond stays locked for the exit delay
        let claim = F::ComputeProviderClaimBond { provider_id: pid, exit_ticket_id: ticket, um_asset_id: um, bond_um: bond };
        let bond_note = net.note(um, bond, &provider);
        net.pool.compute.height += PROVIDER_EXIT_DELAY_BLOCKS - 1;
        let e = net.tx(&provider, vec![ticket_note.clone()], vec![bond_note.clone()], vec![claim.clone()]).unwrap_err();
        assert!(e.contains("exit delay"), "{e}");
        net.pool.compute.height += 1;
        net.tx(&provider, vec![ticket_note], vec![bond_note], vec![claim]).unwrap();
        assert!(net.pool.compute.providers[&pid].bond_claimed);
    }

    #[test]
    fn unsettled_channel_refunds_everything_after_expiry() {
        let mut m = ComputeMarket::default();
        let sid = [1; 32];
        let cid = [2; 32];
        m.channels.insert(cid, ComputeChannel { channel_id: cid, sku_id: sid, credits: 50, hash_root: [0; 32], expiry_height: 20, settled_units: None });
        let close = F::ComputeChannelClose { channel_id: cid, channel_nft_id: channel_nft_asset_id(&cid), credit_asset_id: credit_asset_id(&sid), credits_back: 50 };
        let um = asset_id_from_denom("upenumbra");
        m.height = 20;
        assert!(m.check(&close, &um).is_err());
        m.height = 21;
        assert!(m.check(&close, &um).is_ok());
    }

    #[test]
    fn compute_fv_regression_overflow_backing_and_exited_provider() {
        let um = asset_id_from_denom("upenumbra");
        let pid = [0x10; 32];
        let sid = [0x20; 32];
        let mid = [0x30; 32];
        let cid = [0x40; 32];
        let mut m = ComputeMarket::default();
        m.models.insert(
            mid,
            ModelRecord {
                model_id: mid,
                name: "m".into(),
                license: "mit".into(),
                format: "gguf".into(),
                total_bytes: 1,
                parent_model_id: None,
                published_height: 0,
            },
        );
        m.providers.insert(
            pid,
            ComputeProvider {
                provider_id: pid,
                nft_seq: u64::MAX,
                bond_um: MIN_PROVIDER_BOND_UM,
                skus: vec![sid],
                exited: false,
                endpoint: None,
                registered_height: 0,
                settled_units: 0,
                settled_um: 0,
                channels_settled: 0,
                channels_expired: 0,
                exit_height: None,
                bond_claimed: false,
                slashed: false,
                propamm_quote: None,
                verified_milli_tps: 0,
                verified_speed_tier: 0,
                last_speed_slot: 0,
                last_zoda_root: None,
            },
        );
        // 1. provider_authority at nft_seq == u64::MAX returns Err instead of panicking
        let ep_flow = F::ComputeProviderEndpoint {
            provider_id: pid,
            provider_nft_in: provider_nft_asset_id(&pid, u64::MAX),
            provider_nft_out: provider_nft_asset_id(&pid, 0),
            endpoint: "https://example.com".into(),
        };
        assert!(m.check(&ep_flow, &um).is_err());

        // 2. ComputeSkuRegister rejects capacity_per_epoch = u64::MAX, price_um = 1
        m.providers.get_mut(&pid).unwrap().nft_seq = 0;
        let sku_flow = F::ComputeSkuRegister {
            provider_id: pid,
            provider_nft_in: provider_nft_asset_id(&pid, 0),
            provider_nft_out: provider_nft_asset_id(&pid, 1),
            sku_id: sid,
            model_id: mid,
            credit_asset_id: credit_asset_id(&sid),
            ai_tokens_per_credit: 1,
            price_um: 1,
            capacity_per_epoch: u64::MAX,
        };
        assert!(m.check(&sku_flow, &um).is_err());

        // 3. ComputeChannelSettle rejects units > s.outstanding
        m.skus.insert(
            sid,
            ComputeSku {
                sku_id: sid,
                provider_id: pid,
                model_id: mid,
                ai_tokens_per_credit: 1,
                price_um: 10,
                capacity_per_epoch: 100,
                outstanding: 5,
                backing_um: 50,
            },
        );
        let seed = [0x55; 32];
        m.channels.insert(
            cid,
            ComputeChannel {
                channel_id: cid,
                sku_id: sid,
                credits: 10,
                hash_root: chain_hash(&seed, 10),
                expiry_height: 100,
                settled_units: None,
            },
        );
        let settle = F::ComputeChannelSettle {
            channel_id: cid,
            provider_id: pid,
            provider_nft_in: provider_nft_asset_id(&pid, 0),
            provider_nft_out: provider_nft_asset_id(&pid, 1),
            preimage: payword_token(&seed, 10, 6),
            units: 6,
            um_asset_id: um,
            um_out: 60,
        };
        assert!(m.check(&settle, &um).is_err());

        // 4. ComputeChannelOpen against exited provider is rejected
        m.providers.get_mut(&pid).unwrap().exited = true;
        let open = F::ComputeChannelOpen {
            channel_id: [0x41; 32],
            sku_id: sid,
            credit_asset_id: credit_asset_id(&sid),
            credits: 1,
            hash_root: [0; 32],
            expiry_height: 100,
            channel_nft_id: channel_nft_asset_id(&[0x41; 32]),
        };
        assert!(m.check(&open, &um).is_err());
    }

    #[test]
    fn router_pool_propamm_speed_attest_and_zoda_slash_e2e() {
        let mut net = Net::new();
        let um = asset_id_from_denom("upenumbra");
        let lp_share = router_lp_share_asset_id();
        let lp = PqSpendKey::from_seed([0x11; 32]);
        let prov = PqSpendKey::from_seed([0x22; 32]);
        let auditor = PqSpendKey::from_seed([0x33; 32]);

        let lp_um = net.note(um, 10_000_000_000, &lp);
        let lp_pos = net.pool.state_tree.try_insert(lp_um.commitment()).unwrap();
        let prov_um = net.note(um, 2_000_000_000, &prov);
        let prov_pos = net.pool.state_tree.try_insert(prov_um.commitment()).unwrap();
        let root = net.pool.state_tree.root();
        net.pool.valid_anchors.insert(root);

        // 1. LP deposits 10,000 UM into RouterPool and receives shares via virtual-offset ERC-4626.
        let lp_note = net.note(lp_share, 10_000_000_000, &lp);
        let lp_out = net
            .tx_devnet(
                &lp,
                vec![(lp_um, lp_pos)],
                vec![lp_note.clone()],
                vec![F::ComputeRouterPoolDeposit {
                    um_asset_id: um,
                    lp_share_asset_id: lp_share,
                    amount_um: 10_000_000_000,
                    shares_minted: 10_000_000_000,
                }],
            )
            .expect("lp deposit");
        let lp_share_pos = lp_out[0].1;
        assert_eq!(net.pool.compute.router_pool.pool_cash_um, 10_000_000_000);
        assert_eq!(net.pool.compute.router_pool.lp_equity_um, 10_000_000_000);

        // 2. Publish model + register provider with 1,000 UM bond.
        let mid = blake3_hash(b"penumbra2-model-id", b"Qwen/Qwen3-8B");
        let pid = provider_id_from_nonce(&[0x44; 32]);
        let nft0 = provider_nft_asset_id(&pid, 0);
        let nft1 = provider_nft_asset_id(&pid, 1);
        let nft2 = provider_nft_asset_id(&pid, 2);
        let nft3 = provider_nft_asset_id(&pid, 3);
        let bond = MIN_PROVIDER_BOND_UM;
        let prov_change = net.note(um, 2_000_000_000 - bond - MODEL_PUBLISH_FEE_UM, &prov);
        let n0 = net.note(nft0, 1, &prov);
        let reg_out = net
            .tx(
                &prov,
                vec![(prov_um, prov_pos)],
                vec![prov_change, n0.clone()],
                vec![
                    F::ComputeModelPublish {
                        model_id: mid,
                        name: "Qwen/Qwen3-8B".into(),
                        license: "Apache-2.0".into(),
                        format: "bf16".into(),
                        total_bytes: 16_000_000_000,
                        parent_model_id: [0; 32],
                        um_asset_id: um,
                        fee_um: MODEL_PUBLISH_FEE_UM,
                    },
                    F::ComputeProviderRegister {
                        provider_id: pid,
                        um_asset_id: um,
                        bond_um: bond,
                        provider_nft_id: nft0,
                    },
                ],
            )
            .expect("publish+register");
        let n0_pos = reg_out[1].1;

        // 3. Provider sets dynamic PropAMM quote (bf16 = tier 3).
        let n1 = net.note(nft1, 1, &prov);
        let q_out = net
            .tx_devnet(
                &prov,
                vec![(n0, n0_pos)],
                vec![n1.clone()],
                vec![F::ComputePropAmmQuoteUpdate {
                    provider_id: pid,
                    provider_nft_in: nft0,
                    provider_nft_out: nft1,
                    model_id: mid,
                    precision_tier: 3,
                    base_price_um: 1_000,
                    slope_bps: 10_000,
                    capacity_tps: 100,
                    sla_target_ttft_ms: 200,
                    sla_target_tps: 50,
                    sla_penalty_bps: 2_000,
                }],
            )
            .expect("quote update");
        let n1_pos = q_out[0].1;
        assert_eq!(propamm_effective_price_um(1_000, 10_000, 100, 50), 1_500);

        // 4. Valid Simplex-slot Proof-of-Throughput earns Turbo badge (512 tok / 3 slots = 85.333 tok/s).
        let bh = [0xAA; 32];
        let seed = speed_vrf_prompt_seed(1000, &bh, &mid, 512);
        let zroot = [0xBB; 32];
        let n2 = net.note(nft2, 1, &prov);

        // Adversarial 4a: future end_slot (height=0 < 1003) MUST fail closed!
        net.pool.compute.authorize_slot_hash(1000, bh);
        net.pool.compute.authorize_speed_zoda_root(pid, zroot, seed);
        assert!(net
            .tx_devnet(
                &prov,
                vec![(n1.clone(), n1_pos)],
                vec![n2.clone()],
                vec![F::ComputeSpeedAttest {
                    provider_id: pid,
                    provider_nft_in: nft1,
                    provider_nft_out: nft2,
                    model_id: mid,
                    start_slot: 1000,
                    start_block_hash: bh,
                    end_slot: 1003,
                    tokens_generated: 512,
                    prompt_seed: seed,
                    batch_session_id: seed,
                    zoda_root: zroot,
                }],
            )
            .is_err());

        // Adversarial 4b: wrong start_block_hash MUST fail closed!
        net.pool.compute.height = 1005;
        let bad_bh = [0xAB; 32];
        let bad_seed = speed_vrf_prompt_seed(1000, &bad_bh, &mid, 512);
        assert!(net
            .tx_devnet(
                &prov,
                vec![(n1.clone(), n1_pos)],
                vec![n2.clone()],
                vec![F::ComputeSpeedAttest {
                    provider_id: pid,
                    provider_nft_in: nft1,
                    provider_nft_out: nft2,
                    model_id: mid,
                    start_slot: 1000,
                    start_block_hash: bad_bh,
                    end_slot: 1003,
                    tokens_generated: 512,
                    prompt_seed: bad_seed,
                    batch_session_id: bad_seed,
                    zoda_root: zroot,
                }],
            )
            .is_err());

        // Adversarial 4c: un-authorized ZODA root MUST fail closed!
        let unauth_zroot = [0xDD; 32];
        assert!(net
            .tx_devnet(
                &prov,
                vec![(n1.clone(), n1_pos)],
                vec![n2.clone()],
                vec![F::ComputeSpeedAttest {
                    provider_id: pid,
                    provider_nft_in: nft1,
                    provider_nft_out: nft2,
                    model_id: mid,
                    start_slot: 1000,
                    start_block_hash: bh,
                    end_slot: 1003,
                    tokens_generated: 512,
                    prompt_seed: seed,
                    batch_session_id: seed,
                    zoda_root: unauth_zroot,
                }],
            )
            .is_err());

        // Legitimate consensus-authorized speed attestation succeeds and consumes auth.
        let s_out = net
            .tx_devnet(
                &prov,
                vec![(n1, n1_pos)],
                vec![n2.clone()],
                vec![F::ComputeSpeedAttest {
                    provider_id: pid,
                    provider_nft_in: nft1,
                    provider_nft_out: nft2,
                    model_id: mid,
                    start_slot: 1000,
                    start_block_hash: bh,
                    end_slot: 1003,
                    tokens_generated: 512,
                    prompt_seed: seed,
                    batch_session_id: seed,
                    zoda_root: zroot,
                }],
            )
            .expect("speed attest");
        let n2_pos = s_out[0].1;
        assert_eq!(net.pool.compute.providers[&pid].verified_speed_tier, 2); // Fast (>=60, <150 tok/s)

        // 5. Replay attack (mismatched batch_session_id) MUST fail closed!
        let n3_bad = net.note(nft3, 1, &prov);
        assert!(net
            .tx_devnet(
                &prov,
                vec![(n2.clone(), n2_pos)],
                vec![n3_bad],
                vec![F::ComputeSpeedAttest {
                    provider_id: pid,
                    provider_nft_in: nft2,
                    provider_nft_out: nft3,
                    model_id: mid,
                    start_slot: 1000,
                    start_block_hash: bh,
                    end_slot: 1001,
                    tokens_generated: 512,
                    prompt_seed: seed,
                    batch_session_id: [0x99; 32],
                    zoda_root: [0xCC; 32],
                }],
            )
            .is_err());

        // 6. Adversarial ZODA slash WITHOUT consensus authorization MUST fail closed!
        let bounty = bond * AUDITOR_BOUNTY_BPS / 10_000;
        let recovery = bond - bounty;
        let aud_note = net.note(um, bounty, &auditor);
        assert!(net
            .tx_devnet(
                &auditor,
                vec![],
                vec![aud_note.clone()],
                vec![F::ComputeZodaSlash {
                    provider_id: pid,
                    zoda_root: zroot,
                    challenged_layer: 2,
                    declared_tier: 3,
                    measured_drift_ppm: 210_000,
                    max_allowed_ppm: 15_000,
                    slash_bps: 10_000,
                    um_asset_id: um,
                    auditor_bounty_um: bounty,
                    pool_recovery_um: recovery,
                }],
            )
            .is_err());

        // Adversarial: same-tx RouterPoolDeposit + ZodaSlash sandwich MUST fail closed!
        net.pool.compute.authorize_zoda_slash(pid, zroot, 3, 210_000, 10_000);
        let sw_um = net.note(um, 1_000_000, &auditor);
        let sw_pos = net.pool.state_tree.try_insert(sw_um.commitment()).unwrap();
        let sw_root = net.pool.state_tree.root();
        net.pool.valid_anchors.insert(sw_root);
        let sw_shares = router_pool_calc_deposit_shares(&net.pool.compute.router_pool, 1_000_000).unwrap();
        let sw_share_note = net.note(lp_share, sw_shares, &auditor);
        assert!(net
            .tx_devnet(
                &auditor,
                vec![(sw_um.clone(), sw_pos)],
                vec![sw_share_note.clone(), aud_note.clone()],
                vec![
                    F::ComputeRouterPoolDeposit {
                        um_asset_id: um,
                        lp_share_asset_id: lp_share,
                        amount_um: 1_000_000,
                        shares_minted: sw_shares,
                    },
                    F::ComputeZodaSlash {
                        provider_id: pid,
                        zoda_root: zroot,
                        challenged_layer: 2,
                        declared_tier: 3,
                        measured_drift_ppm: 210_000,
                        max_allowed_ppm: 15_000,
                        slash_bps: 10_000,
                        um_asset_id: um,
                        auditor_bounty_um: bounty,
                        pool_recovery_um: recovery,
                    },
                ],
            )
            .is_err());

        // Adversarial: TxApplyPolicy::mainnet() MUST reject experimental RouterPoolDeposit and
        // unauthorized ComputeZodaSlash while `enable_compute_router == false`!
        let mainnet_dep_plan = PqTransactionPlan {
            epoch: 0,
            spends: vec![SpendPlan { note: sw_um.clone(), position: sw_pos }],
            swaps: vec![],
            outputs: vec![sw_share_note.clone()],
            external_flows: vec![F::ComputeRouterPoolDeposit {
                um_asset_id: um,
                lp_share_asset_id: lp_share,
                amount_um: 1_000_000,
                shares_minted: sw_shares,
            }],
        };
        let (mainnet_dep_tx, _) = net.prover.prove_tx(&mainnet_dep_plan, &net.pool.state_tree, &auditor).unwrap();
        assert!(net.pool.apply_tx_with_policy(&mainnet_dep_tx, TxApplyPolicy::mainnet()).is_err());

        let mainnet_unauth_slash_plan = PqTransactionPlan {
            epoch: 0,
            spends: vec![],
            swaps: vec![],
            outputs: vec![aud_note.clone()],
            external_flows: vec![F::ComputeZodaSlash {
                provider_id: pid,
                zoda_root: [0xFE; 32],
                challenged_layer: 2,
                declared_tier: 3,
                measured_drift_ppm: 210_000,
                max_allowed_ppm: 15_000,
                slash_bps: 10_000,
                um_asset_id: um,
                auditor_bounty_um: bounty,
                pool_recovery_um: recovery,
            }],
        };
        let (mainnet_unauth_tx, _) = net.prover.prove_tx(&mainnet_unauth_slash_plan, &net.pool.state_tree, &auditor).unwrap();
        assert!(net.pool.apply_tx_with_policy(&mainnet_unauth_tx, TxApplyPolicy::mainnet()).is_err());

        // Legitimate consensus-authorized ZODA fraud slash succeeds and consumes auth.
        net.tx_devnet(
            &auditor,
            vec![],
            vec![aud_note],
            vec![F::ComputeZodaSlash {
                provider_id: pid,
                zoda_root: zroot,
                challenged_layer: 2,
                declared_tier: 3,
                measured_drift_ppm: 210_000,
                max_allowed_ppm: 15_000,
                slash_bps: 10_000,
                um_asset_id: um,
                auditor_bounty_um: bounty,
                pool_recovery_um: recovery,
            }],
        )
        .expect("zoda slash");
        assert!(net.pool.compute.providers[&pid].slashed);
        assert_eq!(net.pool.compute.providers[&pid].bond_um, 0);
        assert_eq!(net.pool.compute.router_pool.lp_equity_um, 10_000_000_000 + recovery);
        assert!(net.pool.compute.authorized_zoda_slashes.is_empty());

        // 7. LP withdraws all shares under ERC-4626 virtual offset and collects principal + ~80% slash recovery!
        let um_out = router_pool_calc_withdraw_um(&net.pool.compute.router_pool, 10_000_000_000).unwrap();
        assert!(um_out > 10_000_000_000 && um_out <= net.pool.compute.router_pool.lp_equity_um);
        let lp_exit = net.note(um, um_out, &lp);
        net.tx_devnet(
            &lp,
            vec![(lp_note, lp_share_pos)],
            vec![lp_exit],
            vec![F::ComputeRouterPoolWithdraw {
                lp_share_asset_id: lp_share,
                um_asset_id: um,
                shares_burned: 10_000_000_000,
                um_out,
            }],
        )
        .expect("lp withdraw with slash recovery");
        assert_eq!(
            net.pool.compute.router_pool.pool_cash_um,
            net.pool.compute.router_pool.lp_equity_um
        );
        assert_eq!(net.pool.compute.router_pool.total_lp_shares, 0);
        assert!(net.pool.compute.router_pool.lp_equity_um < ROUTER_POOL_VIRTUAL_ASSETS as u64);
    }

    #[test]
    fn governance_feature_flags_isolation_and_emergency_pause_exit() {
        use crate::pool::PqGovernanceConfig;

        let mut net = Net::new();
        let um = asset_id_from_denom("upenumbra");
        let lp_share = router_lp_share_asset_id();
        let lp = PqSpendKey::from_seed([0x51; 32]);
        let prov = PqSpendKey::from_seed([0x52; 32]);
        let auditor = PqSpendKey::from_seed([0x53; 32]);

        let lp_um = net.note(um, 5_000_000_000, &lp);
        let lp_pos = net.pool.state_tree.try_insert(lp_um.commitment()).unwrap();
        let prov_um = net.note(um, 2_000_000_000, &prov);
        let prov_pos = net.pool.state_tree.try_insert(prov_um.commitment()).unwrap();
        let root = net.pool.state_tree.root();
        net.pool.valid_anchors.insert(root);

        // 1. Default mainnet: ComputeRouterPoolDeposit MUST fail closed before governance vote.
        let lp_note = net.note(lp_share, 5_000_000_000, &lp);
        assert!(net
            .tx(
                &lp,
                vec![(lp_um.clone(), lp_pos)],
                vec![lp_note.clone()],
                vec![F::ComputeRouterPoolDeposit {
                    um_asset_id: um,
                    lp_share_asset_id: lp_share,
                    amount_um: 5_000_000_000,
                    shares_minted: 5_000_000_000,
                }],
            )
            .is_err());

        // 2. Out-of-bounds governance configs MUST be rejected.
        let mut bad_bounty = PqGovernanceConfig::default();
        bad_bounty.compute_auditor_bounty_bps = 6_000;
        assert!(net.pool.gov_registry.apply_governance_config(bad_bounty).is_err());
        let mut bad_order = PqGovernanceConfig::default();
        bad_order.compute_bf16_max_drift_ppm = 50_000;
        bad_order.compute_fp8_max_drift_ppm = 40_000;
        assert!(net.pool.gov_registry.apply_governance_config(bad_order).is_err());

        // 3. Governance enables ONLY `enable_compute_router` and tunes bounty to 30% (3_000 bps).
        let mut cfg = PqGovernanceConfig::default();
        cfg.enable_compute_router = true;
        cfg.compute_auditor_bounty_bps = 3_000;
        net.pool.gov_registry.apply_governance_config(cfg).expect("valid gov config");
        assert_eq!(net.pool.gov_registry.config.config_version, 1);

        // Deposit now succeeds strictly under TxApplyPolicy::mainnet()!
        let lp_out = net
            .tx(
                &lp,
                vec![(lp_um, lp_pos)],
                vec![lp_note.clone()],
                vec![F::ComputeRouterPoolDeposit {
                    um_asset_id: um,
                    lp_share_asset_id: lp_share,
                    amount_um: 5_000_000_000,
                    shares_minted: 5_000_000_000,
                }],
            )
            .expect("mainnet deposit enabled by gov");
        let lp_share_pos = lp_out[0].1;

        // Module isolation: `EscrowOpen` remains REJECTED on mainnet!
        let esc_um = net.note(um, 1_000, &lp);
        let esc_pos = net.pool.state_tree.try_insert(esc_um.commitment()).unwrap();
        let esc_root = net.pool.state_tree.root();
        net.pool.valid_anchors.insert(esc_root);
        let esc_nft = crate::keys::escrow_nft_asset_id(&[0x77; 32]);
        let esc_note = net.note(esc_nft, 1, &lp);
        assert!(net
            .tx(
                &lp,
                vec![(esc_um, esc_pos)],
                vec![esc_note],
                vec![F::EscrowOpen {
                    escrow_id: [0x77; 32],
                    asset_id: um,
                    amount: 1_000,
                    party_a_pk: [0x03; 32],
                    party_b_pk: [0x04; 32],
                    program_id: [0x01; 32],
                    initial_state_hash: [0x02; 32],
                    deadline_height: 100,
                    escrow_nft_id: esc_nft,
                }],
            )
            .is_err());

        // Governance-tuned 30% bounty applies to ZODA slash on mainnet!
        let pid = provider_id_from_nonce(&[0x66; 32]);
        let nft0 = provider_nft_asset_id(&pid, 0);
        let bond = MIN_PROVIDER_BOND_UM;
        let prov_change = net.note(um, 2_000_000_000 - bond, &prov);
        let n0 = net.note(nft0, 1, &prov);
        net.tx(
            &prov,
            vec![(prov_um, prov_pos)],
            vec![prov_change, n0],
            vec![F::ComputeProviderRegister {
                provider_id: pid,
                um_asset_id: um,
                bond_um: bond,
                provider_nft_id: nft0,
            }],
        )
        .expect("register provider");

        let zroot = [0x88; 32];
        net.pool.compute.authorize_zoda_slash(pid, zroot, 3, 210_000, 10_000);
        let bounty = bond * 3_000 / 10_000; // 30% governed bounty!
        let recovery = bond - bounty;        // 70% to LP vault
        let aud_note = net.note(um, bounty, &auditor);
        net.tx(
            &auditor,
            vec![],
            vec![aud_note],
            vec![F::ComputeZodaSlash {
                provider_id: pid,
                zoda_root: zroot,
                challenged_layer: 1,
                declared_tier: 3,
                measured_drift_ppm: 210_000,
                max_allowed_ppm: 15_000,
                slash_bps: 10_000,
                um_asset_id: um,
                auditor_bounty_um: bounty,
                pool_recovery_um: recovery,
            }],
        )
        .expect("mainnet slash with 30% governed bounty");
        assert_eq!(net.pool.compute.router_pool.lp_equity_um, 5_000_000_000 + recovery);

        // 4. Emergency pause (`enable_compute_router = false`):
        //    New deposits halt immediately on mainnet, existing LP can ALWAYS withdraw!
        let mut pause_cfg = net.pool.gov_registry.config.clone();
        pause_cfg.enable_compute_router = false;
        net.pool.gov_registry.apply_governance_config(pause_cfg).expect("emergency pause");

        let blocked_um = net.note(um, 1_000_000, &lp);
        let blocked_pos = net.pool.state_tree.try_insert(blocked_um.commitment()).unwrap();
        let blocked_root = net.pool.state_tree.root();
        net.pool.valid_anchors.insert(blocked_root);
        let blocked_sh = router_pool_calc_deposit_shares(&net.pool.compute.router_pool, 1_000_000).unwrap();
        let blocked_note = net.note(lp_share, blocked_sh, &lp);
        assert!(net
            .tx(
                &lp,
                vec![(blocked_um, blocked_pos)],
                vec![blocked_note],
                vec![F::ComputeRouterPoolDeposit {
                    um_asset_id: um,
                    lp_share_asset_id: lp_share,
                    amount_um: 1_000_000,
                    shares_minted: blocked_sh,
                }],
            )
            .is_err());

        // Un-hostage LP exit succeeds on mainnet even while paused!
        let um_out = router_pool_calc_withdraw_um(&net.pool.compute.router_pool, 5_000_000_000).unwrap();
        let lp_exit = net.note(um, um_out, &lp);
        net.tx(
            &lp,
            vec![(lp_note, lp_share_pos)],
            vec![lp_exit],
            vec![F::ComputeRouterPoolWithdraw {
                lp_share_asset_id: lp_share,
                um_asset_id: um,
                shares_burned: 5_000_000_000,
                um_out,
            }],
        )
        .expect("un-hostage mainnet withdraw during emergency pause");
        assert!(um_out > 5_000_000_000);
        assert_eq!(net.pool.compute.router_pool.total_lp_shares, 0);
    }

    #[test]
    fn token_factory_governance_flag_bounds_and_isolation() {
        use crate::pool::PqGovernanceConfig;

        let mut net = Net::new();
        let before = net.pool.gov_registry.commitment();
        assert!(before.is_none());

        // Reject excessive per-epoch treasury spend (> 25%) and low anti-spam creation fee (< 10 UM).
        let mut bad_spend = PqGovernanceConfig::default();
        bad_spend.token_factory_max_epoch_spend_bps = 2_501;
        assert!(net.pool.gov_registry.apply_governance_config(bad_spend).is_err());

        let mut bad_zero_spend = PqGovernanceConfig::default();
        bad_zero_spend.token_factory_max_epoch_spend_bps = 0;
        assert!(net.pool.gov_registry.apply_governance_config(bad_zero_spend).is_err());

        let mut bad_fee = PqGovernanceConfig::default();
        bad_fee.token_factory_create_fee_um = 9_999_999;
        assert!(net.pool.gov_registry.apply_governance_config(bad_fee).is_err());

        // Valid activation updates commitment and leaves unrelated modules strictly disabled.
        let mut good = PqGovernanceConfig::default();
        good.enable_token_factory = true;
        good.token_factory_create_fee_um = 25_000_000;
        good.token_factory_max_epoch_spend_bps = 1_500; // 15%
        net.pool.gov_registry.apply_governance_config(good).expect("valid token factory gov config");
        assert!(net.pool.gov_registry.commitment().is_some());
        assert!(!net.pool.gov_registry.config.enable_compute_router);
        assert!(!net.pool.gov_registry.config.enable_escrow);
        assert!(!net.pool.gov_registry.config.enable_lending_margin);
    }

    #[test]
    fn adversarial_zoda_self_slash_zero_lp_dos_speed_and_vote_snapshot_regressions() {
        use crate::{GovVoteWitness, PqPoolError};

        let mut net = Net::new();
        let um = crate::keys::asset_id_from_denom("upenumbra");
        let lp_share = router_lp_share_asset_id();
        let prov = PqSpendKey::from_seed([0x41; 32]);
        let auditor = PqSpendKey::from_seed([0x42; 32]);
        let lp = PqSpendKey::from_seed([0x43; 32]);

        // 0. Publish model and register provider (1,000 UM bond) with ZERO LPs in RouterPool.
        let model_id = [0x91; 32];
        let fee_in = net.fund(&prov, um, MODEL_PUBLISH_FEE_UM);
        net.tx_devnet(
            &prov,
            vec![fee_in],
            vec![],
            vec![F::ComputeModelPublish {
                model_id,
                name: "audit-model".into(),
                license: "apache-2.0".into(),
                format: "bf16".into(),
                total_bytes: 1_000_000,
                parent_model_id: [0u8; 32],
                um_asset_id: um,
                fee_um: MODEL_PUBLISH_FEE_UM,
            }],
        )
        .expect("publish model");

        let pid = provider_id_from_nonce(&[0x51; 32]);
        let nft0 = provider_nft_asset_id(&pid, 0);
        let bond = MIN_PROVIDER_BOND_UM;
        let bond_in = net.fund(&prov, um, bond);
        let nft0_note = net.note(nft0, 1, &prov);
        let (nft0_out, nft0_pos) = net
            .tx_devnet(
                &prov,
                vec![bond_in],
                vec![nft0_note],
                vec![F::ComputeProviderRegister {
                    provider_id: pid,
                    um_asset_id: um,
                    bond_um: bond,
                    provider_nft_id: nft0,
                }],
            )
            .expect("register provider")
            .pop()
            .unwrap();

        // 1. Self-slash griefing: consensus pins slash_bps = 10_000 (100%).
        //    Cheater attempting slash_bps = 1 (0.01%) MUST be rejected!
        let zroot = [0x77; 32];
        net.pool.compute.authorize_zoda_slash(pid, zroot, 3, 210_000, 10_000);
        // Out-of-range slash_bps = 0 is ignored (fails closed).
        let zroot_bad = [0x78; 32];
        net.pool.compute.authorize_zoda_slash(pid, zroot_bad, 3, 210_000, 0);
        assert!(!net.pool.compute.authorized_zoda_slashes.contains_key(&(pid, zroot_bad)));

        let tiny_slashed = (bond as u128 * 1 / 10_000) as u64;
        let tiny_bounty = (tiny_slashed as u128 * AUDITOR_BOUNTY_BPS as u128 / 10_000) as u64;
        let tiny_recovery = tiny_slashed - tiny_bounty;
        let tiny_note = net.note(um, tiny_bounty, &prov);
        assert!(net
            .tx_devnet(
                &prov,
                vec![],
                vec![tiny_note],
                vec![F::ComputeZodaSlash {
                    provider_id: pid,
                    zoda_root: zroot,
                    challenged_layer: 0,
                    declared_tier: 3,
                    measured_drift_ppm: 210_000,
                    max_allowed_ppm: 15_000,
                    slash_bps: 1,
                    um_asset_id: um,
                    auditor_bounty_um: tiny_bounty,
                    pool_recovery_um: tiny_recovery,
                }],
            )
            .is_err());

        // 2. Zero-LP slash-immunity DoS: with total_lp_shares == 0, full 100% slash STILL succeeds,
        //    burns pool_recovery_um into total_burned_slash_um, keeps lp_equity_um == 0!
        assert_eq!(net.pool.compute.router_pool.total_lp_shares, 0);
        let bounty = (bond as u128 * AUDITOR_BOUNTY_BPS as u128 / 10_000) as u64;
        let recovery = bond - bounty;
        let aud_note = net.note(um, bounty, &auditor);
        net.tx_devnet(
            &auditor,
            vec![],
            vec![aud_note],
            vec![F::ComputeZodaSlash {
                provider_id: pid,
                zoda_root: zroot,
                challenged_layer: 0,
                declared_tier: 3,
                measured_drift_ppm: 210_000,
                max_allowed_ppm: 15_000,
                slash_bps: 10_000,
                um_asset_id: um,
                auditor_bounty_um: bounty,
                pool_recovery_um: recovery,
            }],
        )
        .expect("zero-LP slash must still execute and burn recovery");
        assert_eq!(net.pool.compute.providers[&pid].bond_um, 0);
        assert!(net.pool.compute.providers[&pid].slashed);
        assert_eq!(net.pool.compute.router_pool.lp_equity_um, 0);
        assert_eq!(net.pool.compute.router_pool.pool_cash_um, 0);
        assert_eq!(net.pool.compute.router_pool.total_burned_slash_um, recovery);

        // Next LP depositor gets exact 1:1 shares and cannot steal burned slash recovery!
        let lp_amt = 10_000_000u64;
        let lp_in = net.fund(&lp, um, lp_amt);
        let sh = router_pool_calc_deposit_shares(&net.pool.compute.router_pool, lp_amt).unwrap();
        assert_eq!(sh, lp_amt);
        let sh_note = net.note(lp_share, sh, &lp);
        let (sh_out, sh_pos) = net
            .tx_devnet(
                &lp,
                vec![lp_in],
                vec![sh_note],
                vec![F::ComputeRouterPoolDeposit {
                    um_asset_id: um,
                    lp_share_asset_id: lp_share,
                    amount_um: lp_amt,
                    shares_minted: sh,
                }],
            )
            .expect("post-burn LP deposit")
            .pop()
            .unwrap();
        let w_out = router_pool_calc_withdraw_um(&net.pool.compute.router_pool, sh).unwrap();
        assert_eq!(w_out, lp_amt);
        let w_note = net.note(um, w_out, &lp);
        net.tx_devnet(
            &lp,
            vec![(sh_out, sh_pos)],
            vec![w_note],
            vec![F::ComputeRouterPoolWithdraw {
                lp_share_asset_id: lp_share,
                um_asset_id: um,
                shares_burned: sh,
                um_out: w_out,
            }],
        )
        .expect("LP withdraw gets only own deposit");

        // 3. 100%-slashed provider (bond_um == 0) cannot mint a dead exit ticket!
        let exit_ticket = provider_exit_ticket_asset_id(&pid);
        let exit_note = net.note(exit_ticket, 1, &prov);
        assert!(net
            .tx_devnet(
                &prov,
                vec![(nft0_out, nft0_pos)],
                vec![exit_note],
                vec![F::ComputeProviderExit {
                    provider_id: pid,
                    provider_nft_in: nft0,
                    exit_ticket_id: exit_ticket,
                }],
            )
            .is_err());

        // 4. ComputeSpeedAttest must reject a zoda_root already in slashed_zoda_roots!
        let pid2 = provider_id_from_nonce(&[0x52; 32]);
        let p2_nft0 = provider_nft_asset_id(&pid2, 0);
        let p2_nft1 = provider_nft_asset_id(&pid2, 1);
        let p2_bond_in = net.fund(&prov, um, bond);
        let p2_nft0_note = net.note(p2_nft0, 1, &prov);
        let (p2_n0_out, p2_n0_pos) = net
            .tx_devnet(
                &prov,
                vec![p2_bond_in],
                vec![p2_nft0_note],
                vec![F::ComputeProviderRegister {
                    provider_id: pid2,
                    um_asset_id: um,
                    bond_um: bond,
                    provider_nft_id: p2_nft0,
                }],
            )
            .expect("register provider 2")
            .pop()
            .unwrap();
        let start_slot = 100u64;
        let end_slot = 103u64;
        let slot_hash = [0xAA; 32];
        let prompt_seed = speed_vrf_prompt_seed(start_slot, &slot_hash, &model_id, 512);
        net.pool.compute.height = 105;
        net.pool.compute.authorize_slot_hash(start_slot, slot_hash);
        net.pool.compute.authorize_speed_zoda_root(pid2, zroot, prompt_seed);
        let p2_n1_note = net.note(p2_nft1, 1, &prov);
        assert!(net
            .tx_devnet(
                &prov,
                vec![(p2_n0_out, p2_n0_pos)],
                vec![p2_n1_note],
                vec![F::ComputeSpeedAttest {
                    provider_id: pid2,
                    provider_nft_in: p2_nft0,
                    provider_nft_out: p2_nft1,
                    model_id,
                    start_slot,
                    start_block_hash: slot_hash,
                    end_slot,
                    tokens_generated: 512,
                    prompt_seed,
                    batch_session_id: prompt_seed,
                    zoda_root: zroot,
                }],
            )
            .is_err());

        // 5. Governance vote snapshot fail-closed checks:
        //    (a) start_height == 0 rejected
        assert!(matches!(
            net.pool.register_gov_proposal(900, 0, 10, None),
            Err(PqPoolError::ConstraintUnsatisfied(_))
        ));

        let val_id = [0x33; 32];
        let del_asset = crate::delegation_asset_id(&val_id);
        let (dn_missing, pos_missing) = net.fund(&lp, del_asset, 100);
        let (dn_equal, pos_equal) = net.fund(&lp, del_asset, 200);
        net.pool.advance_block_height(110).expect("advance height");
        let snap = net.pool.register_gov_proposal(901, 110, 120, None).expect("register prop 901");
        let w_missing = net.pool.state_tree.witness(pos_missing).unwrap();
        let w_equal = net.pool.state_tree.witness(pos_equal).unwrap();

        // (b) tampered/mismatched snapshot_nf_root -> fail closed!
        let nf_missing = lp.derive_nullifier(0, &dn_missing.commitment());
        let nm_missing = net
            .pool
            .snapshot_nf_witness(901, &nf_missing)
            .expect("unspent at prop 901");
        let mut fake_imt = crate::tree::IndexedNullifierTree::new();
        fake_imt.insert([0x44u8; 32]);
        let fake_nm = fake_imt
            .non_membership_witness(&nf_missing)
            .expect("unspent in fake imt");
        let (vote_wrong_root, _) = net
            .prover
            .prove_tx_with_votes(
                &PqTransactionPlan {
                    epoch: 0,
                    spends: vec![],
                    outputs: vec![],
                    swaps: vec![],
                    external_flows: vec![F::GovernanceDelegatorVote {
                        proposal_id: 901,
                        vote_choice: 1,
                        validator_id: val_id,
                        voting_power: 100,
                        snapshot_anchor: snap.snapshot_anchor,
                        snapshot_nf_root: fake_imt.root(),
                        vote_nullifier: lp.derive_gov_vote_nullifier(901, &dn_missing.commitment()),
                    }],
                },
                net.pool.state_tree.root(),
                &[],
                &[GovVoteWitness {
                    proposal_id: 901,
                    vote_choice: 1,
                    validator_id: val_id,
                    delegation_note: dn_missing,
                    path: w_missing,
                    nm_witness: fake_nm,
                }],
                &lp,
            )
            .expect("prove wrong-root vote");
        assert!(matches!(
            net.pool.apply_tx_with_policy(&vote_wrong_root, TxApplyPolicy::devnet()),
            Err(PqPoolError::ConstraintUnsatisfied(_))
        ));

        // (c) nullifier inserted into snapshot IMT at exact start_height -> cannot produce witness!
        let nf_equal = lp.derive_nullifier(0, &dn_equal.commitment());
        let _ = nm_missing;
        net.pool.spent_canonical_nullifiers.insert(nf_equal);
        net.pool.spent_nf_tree.insert(nf_equal);
        let snap902 = net
            .pool
            .register_gov_proposal(902, 110, 120, None)
            .expect("register prop 902");
        assert!(net.pool.snapshot_nf_witness(902, &nf_equal).is_none());
        let _ = (snap902, w_equal);
    }

    #[test]
    fn consensus_audit_multi_slash_pause_slot_pruning_zero_copy_and_syndicate_orphan() {
        use crate::pool::PqGovernanceConfig;
        use crate::PqPoolError;

        let mut net = Net::new();
        let um = crate::keys::asset_id_from_denom("upenumbra");
        let prov = PqSpendKey::from_seed([0x61; 32]);
        let aud = PqSpendKey::from_seed([0x62; 32]);
        let user = PqSpendKey::from_seed([0x63; 32]);

        // Enable compute router on mainnet via governance config.
        let mut cfg = PqGovernanceConfig::default();
        cfg.enable_compute_router = true;
        cfg.enable_syndicates = true;
        net.pool.gov_registry.apply_governance_config(cfg).expect("enable modules");

        // Publish model & register provider with 1,000 UM bond on mainnet.
        let model_id = [0xA1; 32];
        let fee_in = net.fund(&prov, um, MODEL_PUBLISH_FEE_UM);
        net.tx(
            &prov,
            vec![fee_in],
            vec![],
            vec![F::ComputeModelPublish {
                model_id,
                name: "cons-audit-model".into(),
                license: "apache-2.0".into(),
                format: "bf16".into(),
                total_bytes: 1_000_000,
                parent_model_id: [0u8; 32],
                um_asset_id: um,
                fee_um: MODEL_PUBLISH_FEE_UM,
            }],
        )
        .expect("publish model");

        let pid = provider_id_from_nonce(&[0x71; 32]);
        let nft0 = provider_nft_asset_id(&pid, 0);
        let nft1 = provider_nft_asset_id(&pid, 1);
        let bond = MIN_PROVIDER_BOND_UM; // 1,000 UM
        let bond_in = net.fund(&prov, um, bond);
        let n0 = net.note(nft0, 1, &prov);
        let (n0_out, n0_pos) = net
            .tx(
                &prov,
                vec![bond_in],
                vec![n0],
                vec![F::ComputeProviderRegister {
                    provider_id: pid,
                    um_asset_id: um,
                    bond_um: bond,
                    provider_nft_id: nft0,
                }],
            )
            .expect("register provider")
            .pop()
            .unwrap();

        // 1. Multi-offense slashing: first fraud slashes 30% (300 UM -> 700 UM left) and revokes authority.
        let z1 = [0x11; 32];
        net.pool.compute.authorize_zoda_slash(pid, z1, 3, 210_000, 3_000);
        let s1 = (bond as u128 * 3_000 / 10_000) as u64;
        let b1 = (s1 as u128 * AUDITOR_BOUNTY_BPS as u128 / 10_000) as u64;
        let r1 = s1 - b1;
        let a1 = net.note(um, b1, &aud);
        net.tx(
            &aud,
            vec![],
            vec![a1],
            vec![F::ComputeZodaSlash {
                provider_id: pid,
                zoda_root: z1,
                challenged_layer: 0,
                declared_tier: 3,
                measured_drift_ppm: 210_000,
                max_allowed_ppm: 15_000,
                slash_bps: 3_000,
                um_asset_id: um,
                auditor_bounty_um: b1,
                pool_recovery_um: r1,
            }],
        )
        .expect("first 30% slash");
        let rem1 = bond - s1;
        assert_eq!(net.pool.compute.providers[&pid].bond_um, rem1);
        assert!(net.pool.compute.providers[&pid].slashed);

        // Slashed provider immediately loses authority (`ComputeProviderEndpoint` rejected).
        let n1 = net.note(nft1, 1, &prov);
        assert!(net
            .tx(
                &prov,
                vec![(n0_out, n0_pos)],
                vec![n1],
                vec![F::ComputeProviderEndpoint {
                    provider_id: pid,
                    provider_nft_in: nft0,
                    provider_nft_out: nft1,
                    endpoint: "https://evil.example".into(),
                }],
            )
            .is_err());

        // Replaying z1 MUST fail.
        let dup_note = net.note(um, b1, &aud);
        assert!(net
            .tx(
                &aud,
                vec![],
                vec![dup_note],
                vec![F::ComputeZodaSlash {
                    provider_id: pid,
                    zoda_root: z1,
                    challenged_layer: 0,
                    declared_tier: 3,
                    measured_drift_ppm: 210_000,
                    max_allowed_ppm: 15_000,
                    slash_bps: 3_000,
                    um_asset_id: um,
                    auditor_bounty_um: b1,
                    pool_recovery_um: r1,
                }],
            )
            .is_err());

        // 2. Emergency pause (`enable_compute_router = false`) MUST STILL allow consensus-authorized slash!
        let mut paused = net.pool.gov_registry.config.clone();
        paused.enable_compute_router = false;
        net.pool.gov_registry.apply_governance_config(paused).expect("pause router");

        // Unauthorized slash during pause fails closed.
        let z_unauth = [0x99; 32];
        let s2 = (rem1 as u128 * 5_000 / 10_000) as u64;
        let b2 = (s2 as u128 * AUDITOR_BOUNTY_BPS as u128 / 10_000) as u64;
        let r2 = s2 - b2;
        let a_unauth = net.note(um, b2, &aud);
        assert!(net
            .tx(
                &aud,
                vec![],
                vec![a_unauth],
                vec![F::ComputeZodaSlash {
                    provider_id: pid,
                    zoda_root: z_unauth,
                    challenged_layer: 1,
                    declared_tier: 3,
                    measured_drift_ppm: 250_000,
                    max_allowed_ppm: 15_000,
                    slash_bps: 5_000,
                    um_asset_id: um,
                    auditor_bounty_um: b2,
                    pool_recovery_um: r2,
                }],
            )
            .is_err());

        // Second independent fraud z2 (50% of remaining 700 UM = 350 UM) SUCCEEDS even while paused!
        let z2 = [0x22; 32];
        net.pool.compute.authorize_zoda_slash(pid, z2, 3, 250_000, 5_000);
        let a2 = net.note(um, b2, &aud);
        net.tx(
            &aud,
            vec![],
            vec![a2],
            vec![F::ComputeZodaSlash {
                provider_id: pid,
                zoda_root: z2,
                challenged_layer: 1,
                declared_tier: 3,
                measured_drift_ppm: 250_000,
                max_allowed_ppm: 15_000,
                slash_bps: 5_000,
                um_asset_id: um,
                auditor_bounty_um: b2,
                pool_recovery_um: r2,
            }],
        )
        .expect("second independent slash during emergency pause must succeed");
        assert_eq!(net.pool.compute.providers[&pid].bond_um, rem1 - s2);

        // 3. Zero-copy ComputeMarket::commitment() matches clone-with-height-0 byte-for-byte!
        net.pool.advance_block_height(42).expect("advance to 42");
        assert_eq!(net.pool.gov_registry.current_height, 42);
        assert_eq!(net.pool.compute.height, 42);
        assert!(matches!(
            net.pool.advance_block_height(41),
            Err(PqPoolError::ConstraintUnsatisfied(_))
        ));
        let mut cloned = net.pool.compute.clone();
        cloned.height = 0;
        let expected_commit = blake3_hash(
            b"penumbra2-compute-market-v1",
            &postcard::to_allocvec(&cloned).expect("serialize cloned"),
        );
        assert_eq!(net.pool.compute.commitment(), Some(expected_commit));

        // 4. authorized_slot_hashes pruning keeps len <= MAX_SPEED_SLOT_HISTORY,
        //    and ComputeSpeedAttest rejects end_slot - start_slot > MAX_SPEED_WINDOW_SLOTS.
        for s in 0..(MAX_SPEED_SLOT_HISTORY as u64 + 100) {
            net.pool.compute.authorize_slot_hash(s, [s as u8; 32]);
        }
        assert_eq!(net.pool.compute.authorized_slot_hashes.len(), MAX_SPEED_SLOT_HISTORY);
        assert!(!net.pool.compute.authorized_slot_hashes.contains_key(&0));

        let pid2 = provider_id_from_nonce(&[0x72; 32]);
        let p2_n0_id = provider_nft_asset_id(&pid2, 0);
        let p2_n1_id = provider_nft_asset_id(&pid2, 1);
        let p2_bond = net.fund(&prov, um, bond);
        let p2_n0 = net.note(p2_n0_id, 1, &prov);
        let (p2_n0_out, p2_n0_pos) = net
            .tx(
                &prov,
                vec![p2_bond],
                vec![p2_n0],
                vec![F::ComputeProviderRegister {
                    provider_id: pid2,
                    um_asset_id: um,
                    bond_um: bond,
                    provider_nft_id: p2_n0_id,
                }],
            )
            .expect("register p2")
            .pop()
            .unwrap();
        let start_slot = 4_000u64;
        let end_slot = start_slot + MAX_SPEED_WINDOW_SLOTS + 1;
        let slot_hash = [0xAB; 32];
        let seed = speed_vrf_prompt_seed(start_slot, &slot_hash, &model_id, 100);
        net.pool.advance_block_height(end_slot + 10).expect("advance height");
        net.pool.compute.authorize_slot_hash(start_slot, slot_hash);
        net.pool.compute.authorize_speed_zoda_root(pid2, [0xCC; 32], seed);
        let p2_n1 = net.note(p2_n1_id, 1, &prov);
        assert!(net
            .tx_devnet(
                &prov,
                vec![(p2_n0_out, p2_n0_pos)],
                vec![p2_n1],
                vec![F::ComputeSpeedAttest {
                    provider_id: pid2,
                    provider_nft_in: p2_n0_id,
                    provider_nft_out: p2_n1_id,
                    model_id,
                    start_slot,
                    start_block_hash: slot_hash,
                    end_slot,
                    tokens_generated: 100,
                    prompt_seed: seed,
                    batch_session_id: seed,
                    zoda_root: [0xCC; 32],
                }],
            )
            .is_err());

        // 5. Full-state restart commitment check: omitting gov_registry MUST mismatch;
        //    attaching compute + da_pins + gov_registry BEFORE state_commitment() matches!
        let committed_root = net.pool.state_commitment();
        let pool_bytes = postcard::to_allocvec(&net.pool).unwrap();
        let compute_bytes = postcard::to_allocvec(&net.pool.compute).unwrap();
        let da_bytes = postcard::to_allocvec(&net.pool.da_pins).unwrap();
        let gov_bytes = postcard::to_allocvec(&net.pool.gov_registry).unwrap();

        let mut incomplete = PqShieldedPool::from_postcard_compat(&pool_bytes).unwrap();
        incomplete.compute = postcard::from_bytes(&compute_bytes).unwrap();
        assert_ne!(incomplete.state_commitment(), committed_root);

        incomplete.da_pins = postcard::from_bytes(&da_bytes).unwrap();
        incomplete.gov_registry = postcard::from_bytes(&gov_bytes).unwrap();
        assert_eq!(incomplete.state_commitment(), committed_root);

        // 6. Syndicate full-share partial-quote redeem & orphaned-treasury subscribe hijack MUST fail!
        let tok_hash = [0x88; 32];
        let share_id = crate::keys::syndicate_share_asset_id(&tok_hash);
        let q_in = net.fund(&user, um, 1_000);
        let s_out = net.note(share_id, 1_000, &user);
        let (sh_note, sh_pos) = net
            .tx(
                &user,
                vec![q_in],
                vec![s_out],
                vec![F::SyndicateSubscribe {
                    token_id_hash: tok_hash,
                    quote_asset_id: um,
                    quote_amount: 1_000,
                    share_asset_id: share_id,
                    share_amount: 1_000,
                }],
            )
            .expect("initial syndicate subscribe")
            .pop()
            .unwrap();

        // Attempt to burn ALL 1,000 shares for only 999 UM (leaving 1 UM orphaned) -> MUST fail!
        let q_short = net.note(um, 999, &user);
        assert!(net
            .tx(
                &user,
                vec![(sh_note, sh_pos)],
                vec![q_short],
                vec![F::SyndicateRedeem {
                    token_id_hash: tok_hash,
                    share_asset_id: share_id,
                    share_amount: 1_000,
                    quote_asset_id: um,
                    quote_amount: 999,
                }],
            )
            .is_err());

        // Attempt to subscribe over a pre-existing orphaned treasury (cur_s == 0, cur_q > 0) -> MUST fail!
        let orphan_tok = [0x89; 32];
        let orphan_share = crate::keys::syndicate_share_asset_id(&orphan_tok);
        net.pool.syndicate_treasuries.insert((orphan_tok, um), 500_000);
        let hijack_in = net.fund(&user, um, 1);
        let hijack_out = net.note(orphan_share, 1_000_000, &user);
        assert!(net
            .tx(
                &user,
                vec![hijack_in],
                vec![hijack_out],
                vec![F::SyndicateSubscribe {
                    token_id_hash: orphan_tok,
                    quote_asset_id: um,
                    quote_amount: 1,
                    share_asset_id: orphan_share,
                    share_amount: 1_000_000,
                }],
            )
            .is_err());
    }

    #[test]
    fn duplicate_channel_hash_root_rejected() {
        let mut m = ComputeMarket { height: 1, ..Default::default() };
        let um = crate::keys::asset_id_from_denom("upenumbra");
        let pid = [1u8; 32];
        let sid = [2u8; 32];
        let seed = [3u8; 32];
        let root = chain_hash(&seed, 100);
        m.providers.insert(pid, ComputeProvider {
            provider_id: pid,
            nft_seq: 0,
            bond_um: MIN_PROVIDER_BOND_UM,
            skus: vec![sid],
            exited: false,
            endpoint: None,
            registered_height: 1,
            settled_units: 0,
            settled_um: 0,
            channels_settled: 0,
            channels_expired: 0,
            exit_height: None,
            bond_claimed: false,
            slashed: false,
            propamm_quote: None,
            verified_milli_tps: 0,
            verified_speed_tier: 0,
            last_speed_slot: 0,
            last_zoda_root: None,
        });
        m.skus.insert(sid, ComputeSku {
            sku_id: sid,
            provider_id: pid,
            model_id: [9u8; 32],
            ai_tokens_per_credit: 1,
            price_um: 1,
            capacity_per_epoch: 100,
            outstanding: 0,
            backing_um: 0,
        });
        let cid1 = [0xA1; 32];
        let cid2 = [0xA2; 32];
        let open1 = F::ComputeChannelOpen {
            channel_id: cid1,
            sku_id: sid,
            credit_asset_id: credit_asset_id(&sid),
            credits: 10,
            hash_root: root,
            expiry_height: 20,
            channel_nft_id: channel_nft_asset_id(&cid1),
        };
        assert!(m.check(&open1, &um).is_ok());
        m.apply(&open1);
        let open2_dup_root = F::ComputeChannelOpen {
            channel_id: cid2,
            sku_id: sid,
            credit_asset_id: credit_asset_id(&sid),
            credits: 10,
            hash_root: root,
            expiry_height: 20,
            channel_nft_id: channel_nft_asset_id(&cid2),
        };
        assert!(m.check(&open2_dup_root, &um).is_err());
        // Closing cid1 MUST NOT allow replaying its hash_root in a new channel.
        let close1 = F::ComputeChannelClose {
            channel_id: cid1,
            channel_nft_id: channel_nft_asset_id(&cid1),
            credit_asset_id: credit_asset_id(&sid),
            credits_back: 10,
        };
        m.apply(&close1);
        assert!(m.used_hash_roots.contains(&root));
        assert!(m.check(&open2_dup_root, &um).is_err());
    }

    #[test]
    fn speed_tiers_and_bounty_cap_match_auditor_spec() {
        assert_eq!(speed_tier_from_milli_tps(19_999), 0);
        assert_eq!(speed_tier_from_milli_tps(20_000), 1);
        assert_eq!(speed_tier_from_milli_tps(59_999), 1);
        assert_eq!(speed_tier_from_milli_tps(60_000), 2);
        assert_eq!(speed_tier_from_milli_tps(149_999), 2);
        assert_eq!(speed_tier_from_milli_tps(150_000), 3);

        let mut m = ComputeMarket::default();
        m.gov_auditor_bounty_bps = Some(9_500);
        assert_eq!(m.effective_auditor_bounty_bps(), MAX_AUDITOR_BOUNTY_BPS);
    }
}
