//! Stake-weighted validator-set FROST escrow custody (`pZEC` Orchard Pallas & `pBTC` Taproot BIP-340/341)
//! powered by `frostito` (hardened Feldman VSS DKG with Komlo-Goldberg PoK + dealerless key-preserving
//! resharing) and ZF `frost-secp256k1-tr` (audited RFC 9591 + BIP-340/341 Taproot signing).
//!
//! Supports both equal-weight (`t-of-n`, e.g. `5-of-7`) and **stake-weighted multi-share FROST**
//! (e.g. `67-of-100` or `134-of-200` virtual shares apportioned proportionally to Penumbra bonded stake
//! via deterministic Hamilton / largest-remainder apportionment). When validator stake shifts across
//! epochs, `frostito::reshare` dealerlessly rebalances virtual shares while keeping the **exact same
//! Zcash Orchard and Bitcoin Taproot L1 escrow addresses** forever!

use std::collections::{BTreeMap, BTreeSet};

use frost_secp256k1_tr::keys::Tweak as _;
use frostito::compute_lagrange_coefficients;
use frostito::curve::pallas::SpendAuthPoint as PallasSpendAuth;
use frostito::curve::{CurvePoint, CurveScalar};
use frostito::dkg::{Aggregator as DkgAggregator, Dealer as DkgDealer, DkgState};
use frostito::reshare::{Aggregator as ReshareAggregator, Dealer as ReshareDealer};
use penumbra_pq_pool::Hash32;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize as _;

use crate::quantum_recovery::{
    derive_orchard_qr_keys, sample_distributed_orchard_sk, split_pallas_ask_feldman,
    Bip341PqTapLeaf, Gf32ShamirVault, OrchardQrMetadata,
};
use crate::zoda::ZodaVssCommitment;
use crate::zoda_mpc::{share_secret_words, MpcShare, ZodaMpcConfig};

#[derive(Debug, Error)]
pub enum CustodyError {
    #[error("frostito error: {0}")]
    Frostito(String),
    #[error("ZF frost-secp256k1-tr error: {0}")]
    ZfFrost(String),
    #[error("invalid stake allocation: {0}")]
    InvalidAllocation(String),
    #[error("insufficient signers/shares: need {needed}, got {got}")]
    InsufficientSigners { needed: usize, got: usize },
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("group key changed during reshare!")]
    GroupKeyMismatch,
    #[error("vault was not initialized with a Quantum Recovery preimage commitment")]
    NotQuantumRecoverable,
    #[error("quantum recovery failed: {0}")]
    QuantumRecoveryFailed(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CustodyChain {
    /// Zcash Orchard spend-auth FROST over `Pallas` (`SpendAuthPoint`, RedPallas `Zcash_RedPallasH`).
    ZcashOrchard,
    /// Bitcoin Taproot BIP-340/341 FROST over `secp256k1` (`frost-secp256k1-tr`, RFC 9591).
    BitcoinTaproot,
}

impl CustodyChain {
    pub fn tag(self) -> &'static str {
        match self {
            Self::ZcashOrchard => "zcash-orchard",
            Self::BitcoinTaproot => "bitcoin-taproot",
        }
    }
}

/// Deterministic stake-weighted virtual Shamir share allocation across physical validators.
///
/// Example: `total_shares = 100`, `threshold = 67` (`> 2/3` supermajority).
/// A validator with 25% bonded stake holds 25 virtual share indices; a validator with 2% stake
/// holds 2 indices. Any coalition with `>= 67%` stake holds `>= 67` shares and can sign; any
/// coalition with `< 67%` stake holds `<= 66` shares and is information-theoretically unable to sign.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StakeWeightedAllocation {
    pub total_shares: u32,
    pub threshold: u32,
    pub validator_stakes: BTreeMap<usize, u64>,
    pub validator_shares: BTreeMap<usize, Vec<u32>>,
    pub share_owner: BTreeMap<u32, usize>,
}

impl StakeWeightedAllocation {
    /// Compute the strict `> 2/3` BFT supermajority threshold without `u32` overflow.
    pub fn bft_threshold(total_shares: u32) -> Result<u32, CustodyError> {
        if total_shares == 0 {
            return Err(CustodyError::InvalidAllocation(
                "total_shares must be > 0".into(),
            ));
        }
        Ok((((total_shares as u64) * 2) / 3 + 1) as u32)
    }

    /// Apportion `total_shares` (e.g. `100` for `67-of-100`, `200` for `134-of-200`) across validators
    /// proportionally to their bonded stake using deterministic Hamilton (largest-remainder) apportionment.
    ///
    /// Threshold defaults to `(2 * total_shares) / 3 + 1` (strict `> 2/3` BFT supermajority).
    pub fn from_stakes(stakes: &[(usize, u64)], total_shares: u32) -> Result<Self, CustodyError> {
        let threshold = Self::bft_threshold(total_shares)?;
        Self::from_stakes_with_threshold(stakes, total_shares, threshold)
    }

    /// Verify internal invariants: valid threshold bounds and exact bijection between `1..=total_shares`
    /// and `(validator_shares, share_owner)`.
    pub fn validate(&self) -> Result<(), CustodyError> {
        if self.total_shares == 0 || self.threshold == 0 || self.threshold > self.total_shares {
            return Err(CustodyError::InvalidAllocation(format!(
                "invalid threshold {}/{}",
                self.threshold, self.total_shares
            )));
        }
        let mut seen = BTreeSet::new();
        for (&val_id, indices) in &self.validator_shares {
            for &idx in indices {
                if idx == 0 || idx > self.total_shares || !seen.insert(idx) {
                    return Err(CustodyError::InvalidAllocation(format!(
                        "invalid or duplicate share index {idx} for validator {val_id}"
                    )));
                }
                if self.share_owner.get(&idx) != Some(&val_id) {
                    return Err(CustodyError::InvalidAllocation(format!(
                        "share_owner mismatch for share index {idx}"
                    )));
                }
            }
        }
        if seen.len() != self.total_shares as usize
            || self.share_owner.len() != self.total_shares as usize
        {
            return Err(CustodyError::InvalidAllocation(format!(
                "incomplete share mapping: got {} shares and {} owners, expected {}",
                seen.len(),
                self.share_owner.len(),
                self.total_shares
            )));
        }
        Ok(())
    }

    /// Apportion `total_shares` proportionally to stake with an explicit threshold `t`.
    pub fn from_stakes_with_threshold(
        stakes: &[(usize, u64)],
        total_shares: u32,
        threshold: u32,
    ) -> Result<Self, CustodyError> {
        if total_shares == 0 || threshold == 0 || threshold > total_shares {
            return Err(CustodyError::InvalidAllocation(format!(
                "invalid threshold {threshold}/{total_shares}"
            )));
        }

        let mut stake_map = BTreeMap::new();
        for &(val_id, stake) in stakes {
            if stake > 0 {
                let entry = stake_map.entry(val_id).or_insert(0u64);
                *entry = entry.checked_add(stake).ok_or_else(|| {
                    CustodyError::InvalidAllocation(format!("stake overflow for validator {val_id}"))
                })?;
            }
        }
        let total_stake: u128 = stake_map.values().map(|&s| s as u128).sum();
        if total_stake == 0 {
            return Err(CustodyError::InvalidAllocation(
                "total bonded stake must be > 0".into(),
            ));
        }

        // Hamilton / Largest-Remainder apportionment (100% deterministic across all validators).
        let mut counts: BTreeMap<usize, u32> = BTreeMap::new();
        let mut remainders: Vec<(u128, usize)> = Vec::with_capacity(stake_map.len());
        let mut assigned: u32 = 0;

        for (&val_id, &stake) in &stake_map {
            let num = (stake as u128) * (total_shares as u128);
            let floor = (num / total_stake) as u32;
            let rem = num % total_stake;
            counts.insert(val_id, floor);
            assigned += floor;
            remainders.push((rem, val_id));
        }

        // Sort descending by remainder, then ascending by val_id for strict determinism.
        remainders.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let remaining = total_shares - assigned;
        for &(_, val_id) in remainders.iter().take(remaining as usize) {
            if let Some(c) = counts.get_mut(&val_id) {
                *c += 1;
            }
        }

        // Assign contiguous 1-indexed Shamir share indices to each validator.
        let mut validator_shares: BTreeMap<usize, Vec<u32>> = BTreeMap::new();
        let mut share_owner: BTreeMap<u32, usize> = BTreeMap::new();
        let mut next_idx: u32 = 1;
        for (val_id, count) in counts {
            if count == 0 {
                continue;
            }
            let mut indices = Vec::with_capacity(count as usize);
            for _ in 0..count {
                indices.push(next_idx);
                share_owner.insert(next_idx, val_id);
                next_idx += 1;
            }
            validator_shares.insert(val_id, indices);
        }

        if next_idx - 1 != total_shares {
            return Err(CustodyError::InvalidAllocation(format!(
                "apportionment mismatch: assigned {} != {}",
                next_idx - 1,
                total_shares
            )));
        }

        Ok(Self {
            total_shares,
            threshold,
            validator_stakes: stake_map,
            validator_shares,
            share_owner,
        })
    }

    /// Equal-weight allocation (1 share per validator, indices `1..=num_validators`, e.g. `5-of-7`).
    pub fn equal_weight(num_validators: u32, threshold: u32) -> Result<Self, CustodyError> {
        let stakes: Vec<(usize, u64)> = (1..=num_validators as usize).map(|v| (v, 1)).collect();
        Self::from_stakes_with_threshold(&stakes, num_validators, threshold)
    }

    /// All physical validator IDs that hold at least 1 virtual share.
    pub fn active_validators(&self) -> Vec<usize> {
        self.validator_shares.keys().copied().collect()
    }

    /// Collect all deduplicated, sorted Shamir virtual share indices controlled by `validators`.
    pub fn share_indices_for_validators(&self, validators: &[usize]) -> Vec<u32> {
        let mut set = BTreeSet::new();
        for v in validators {
            if let Some(indices) = self.validator_shares.get(v) {
                for &idx in indices {
                    set.insert(idx);
                }
            }
        }
        set.into_iter().collect()
    }

    /// Total bonded stake controlled by `validators`.
    pub fn stake_for_validators(&self, validators: &[usize]) -> u64 {
        let unique: BTreeSet<usize> = validators.iter().copied().collect();
        unique
            .into_iter()
            .filter_map(|v| self.validator_stakes.get(&v).copied())
            .fold(0u64, |acc, s| acc.saturating_add(s))
    }

    pub fn total_stake(&self) -> u64 {
        self.validator_stakes
            .values()
            .copied()
            .fold(0u64, |acc, s| acc.saturating_add(s))
    }
}

/// Verified threshold signature artifact produced by `pd custody-signer`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrostCustodySignature {
    pub chain: CustodyChain,
    pub epoch: u64,
    pub threshold: u32,
    pub num_validators: u32,
    pub signers: Vec<u32>,
    pub group_key_bytes: Vec<u8>,
    pub signature_bytes: Vec<u8>,
    pub verified: bool,
}

// ============================================================================
// 1. Zcash Orchard (pZEC) — Stake-Weighted frostito DKG + Reshare + RedPallas Sign
// ============================================================================

type PallasP = PallasSpendAuth;
type PallasS = <PallasSpendAuth as CurvePoint>::Scalar;

/// Live Zcash Orchard (`pZEC`) validator escrow committee over `Pallas` `SpendAuthPoint`.
/// Supports both equal-weight (`5-of-7`) and stake-weighted (`67-of-100`) virtual shares
/// with dealerless key-preserving epoch resharing via `frostito::reshare`.
pub struct ZcashFrostCommittee {
    pub epoch: u64,
    pub threshold: u32,
    pub num_validators: u32,
    pub allocation: StakeWeightedAllocation,
    pub group_key: PallasP,
    shares: BTreeMap<u32, PallasS>,
    /// Optional ZIP-32 / Orchard §4.2.3 Quantum Recovery metadata (`ak, nk, rivk, sk_commitment, qr_commitment`).
    pub qr_metadata: Option<OrchardQrMetadata>,
    /// Optional stake-weighted `GF(2^32)` Shamir vault holding the 32-byte `sk` recovery preimage.
    qr_vault: Option<Gf32ShamirVault>,
}

fn redpallas_challenge(r: &PallasP, pk: &PallasP, msg: &[u8]) -> PallasS {
    let mut h = blake2b_simd::Params::new()
        .hash_length(64)
        .personal(b"Zcash_RedPallasH")
        .to_state();
    h.update(r.compress().as_ref());
    h.update(pk.compress().as_ref());
    h.update(msg);
    let out = h.finalize();
    let mut wide = [0u8; 64];
    wide.copy_from_slice(out.as_bytes());
    PallasS::from_bytes_wide(&wide)
}

fn parallel_map_shares<T: Send, F>(total_shares: u32, f: F) -> Result<BTreeMap<u32, T>, CustodyError>
where
    F: Fn(u32) -> Result<T, CustodyError> + Sync,
{
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(total_shares.max(1) as usize);
    if workers <= 1 || total_shares <= 8 {
        let mut out = BTreeMap::new();
        for j in 1..=total_shares {
            out.insert(j, f(j)?);
        }
        return Ok(out);
    }
    let indices: Vec<u32> = (1..=total_shares).collect();
    let chunk_size = indices.len().div_ceil(workers);
    let results: Vec<Result<Vec<(u32, T)>, CustodyError>> = std::thread::scope(|s| {
        let mut handles = Vec::new();
        for chunk in indices.chunks(chunk_size) {
            let f_ref = &f;
            handles.push(s.spawn(move || {
                let mut local = Vec::with_capacity(chunk.len());
                for &j in chunk {
                    local.push((j, f_ref(j)?));
                }
                Ok(local)
            }));
        }
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .map_err(|_| CustodyError::Frostito("parallel share worker panicked".into()))?
            })
            .collect()
    });
    let mut out = BTreeMap::new();
    for part in results {
        for (j, val) in part? {
            out.insert(j, val);
        }
    }
    Ok(out)
}

impl ZcashFrostCommittee {
    /// Run a full hardened `frostito` Feldman VSS DKG (with Komlo-Goldberg PoK verification)
    /// for equal-weight `t-of-n` validators (e.g. `5-of-7` at devnet launch).
    pub fn run_dkg(epoch: u64, threshold: u32, num_validators: u32) -> Result<Self, CustodyError> {
        let alloc = StakeWeightedAllocation::equal_weight(num_validators, threshold)?;
        Self::run_stake_weighted_dkg(epoch, alloc)
    }

    /// Run a **stake-weighted** `frostito` Feldman VSS DKG across arbitrary virtual shares (e.g. `67-of-100`).
    ///
    /// Only **1 polynomial dealer per physical validator** is needed — each validator deals a
    /// degree-`(threshold - 1)` polynomial and evaluates it at all `1..=total_shares` virtual indices.
    pub fn run_stake_weighted_dkg(
        epoch: u64,
        allocation: StakeWeightedAllocation,
    ) -> Result<Self, CustodyError> {
        allocation.validate()?;
        let mut rng = OsRng;
        let threshold = allocation.threshold;
        let total_shares = allocation.total_shares;
        let num_dealers = allocation.active_validators().len() as u32;
        if num_dealers == 0 {
            return Err(CustodyError::InvalidAllocation("no active validators".into()));
        }

        let mut state = DkgState::<PallasP>::new(epoch, threshold, num_dealers);
        let mut dealers = BTreeMap::new();
        let mut commitments = BTreeMap::new();

        for i in 1..=num_dealers {
            let dealer = DkgDealer::<PallasP>::new(i, threshold, &mut rng)
                .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            let r1 = dealer.round1_package(epoch, &mut rng);
            state
                .submit_commitment(r1)
                .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            commitments.insert(i, dealer.commitment().clone());
            dealers.insert(i, dealer);
        }

        let group_key = state
            .derive_group_key()
            .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
        let shares = parallel_map_shares(total_shares, |j| {
            let mut agg = DkgAggregator::<PallasP>::all_dealers(j, num_dealers)
                .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            for i in 1..=num_dealers {
                let sub = dealers[&i]
                    .generate_subshare(j)
                    .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
                agg.add_subshare(sub, &commitments[&i])
                    .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            }
            agg.finalize()
                .map_err(|e| CustodyError::Frostito(format!("{e:?}")))
        })?;

        Ok(Self {
            epoch,
            threshold,
            num_validators: total_shares,
            allocation,
            group_key,
            shares,
            qr_metadata: None,
            qr_vault: None,
        })
    }

    /// Run a **Quantum-Recoverable** stake-weighted Zcash Orchard DKG (`67-of-100`):
    /// - Derives canonical Orchard `(ask, ak, nk, rivk)` from a distributively-generated 32-byte
    ///   master preimage `sk` via exact Zcash `BLAKE2b-512("Zcash_ExpandSeed", sk || domain)`.
    /// - Splits `sk` across `1..=total_shares` over `GF(2^32)` (`Gf32ShamirVault`) for Q-day
    ///   STARK recovery, AND splits `ask` into Feldman-verified Pallas FROST shares for normal
    ///   RedPallas signing.
    /// - Both layers reshare dealerlessly across epoch stake shifts while preserving the exact
    ///   same Zcash Orchard vault address (`ak`) and `qr_commitment` forever!
    pub fn run_quantum_recoverable_dkg(
        epoch: u64,
        allocation: StakeWeightedAllocation,
    ) -> Result<Self, CustodyError> {
        let num_dealers = allocation.active_validators().len();
        if num_dealers == 0 {
            return Err(CustodyError::InvalidAllocation("no active validators".into()));
        }
        let (sk, _, _, _) = sample_distributed_orchard_sk(num_dealers);
        Self::from_orchard_sk(epoch, allocation, sk)
    }

    /// Deterministically reconstruct a Quantum-Recoverable stake-weighted Zcash Orchard
    /// `67-of-100` committee from a persisted 32-byte Orchard `sk` so the committee's
    /// Zcash Unified Address (`u1...` / `utest1...`) remains permanent across restarts.
    pub fn from_orchard_sk(
        epoch: u64,
        allocation: StakeWeightedAllocation,
        mut sk: [u8; 32],
    ) -> Result<Self, CustodyError> {
        if let Err(e) = allocation.validate() {
            sk.zeroize();
            return Err(e);
        }
        if allocation.active_validators().is_empty() {
            sk.zeroize();
            return Err(CustodyError::InvalidAllocation("no active validators".into()));
        }
        let (mut ask, ak, meta) = match derive_orchard_qr_keys(&sk) {
            Some(v) => v,
            None => {
                sk.zeroize();
                return Err(CustodyError::InvalidAllocation(
                    "invalid Orchard spending key sk".into(),
                ));
            }
        };
        let qr_vault = Gf32ShamirVault::split_secret(epoch, &sk, &allocation);
        sk.zeroize();
        let qr_vault = qr_vault?;
        let shares = split_pallas_ask_feldman(&ask, &ak, &allocation);
        ask = PallasS::zero();
        let _ = ask;
        let shares = shares?;

        Ok(Self {
            epoch,
            threshold: allocation.threshold,
            num_validators: allocation.total_shares,
            allocation,
            group_key: ak,
            shares,
            qr_metadata: Some(meta),
            qr_vault: Some(qr_vault),
        })
    }

    pub fn is_quantum_recoverable(&self) -> bool {
        self.qr_metadata.is_some() && self.qr_vault.is_some()
    }

    /// Execute a Q-day **Post-Quantum Recovery** for this Zcash Orchard vault using a `>= threshold`
    /// Dealerless key-preserving equal-weight reshare via `frostito::reshare` (e.g. `5-of-7 -> 6-of-11`).
    pub fn reshare(&self, new_epoch: u64, new_t: u32, new_n: u32) -> Result<Self, CustodyError> {
        let new_alloc = StakeWeightedAllocation::equal_weight(new_n, new_t)?;
        let dealer_shares: Vec<u32> = (1..=self.threshold).collect();
        self.reshare_from_share_set(new_epoch, new_alloc, &dealer_shares)
    }

    /// Dealerless key-preserving **stake-weighted epoch reshare**: rebalances virtual shares to
    /// `new_allocation` using a `>= threshold` coalition of current-epoch validators (`dealer_validators`),
    /// preserving the **exact same Zcash Orchard escrow group public key**!
    pub fn reshare_stake_weighted(
        &self,
        new_epoch: u64,
        new_allocation: StakeWeightedAllocation,
        dealer_validators: &[usize],
    ) -> Result<Self, CustodyError> {
        let dealer_shares = self.allocation.share_indices_for_validators(dealer_validators);
        if dealer_shares.len() < self.threshold as usize {
            return Err(CustodyError::InsufficientSigners {
                needed: self.threshold as usize,
                got: dealer_shares.len(),
            });
        }
        self.reshare_from_share_set(
            new_epoch,
            new_allocation,
            &dealer_shares[..self.threshold as usize],
        )
    }

    fn reshare_from_share_set(
        &self,
        new_epoch: u64,
        new_allocation: StakeWeightedAllocation,
        dealer_set: &[u32],
    ) -> Result<Self, CustodyError> {
        if new_epoch <= self.epoch {
            return Err(CustodyError::InvalidAllocation(format!(
                "reshare epoch {new_epoch} must exceed current epoch {}",
                self.epoch
            )));
        }
        new_allocation.validate()?;
        let unique_dealers: Vec<u32> = dealer_set
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if unique_dealers.len() < self.threshold as usize {
            return Err(CustodyError::InsufficientSigners {
                needed: self.threshold as usize,
                got: unique_dealers.len(),
            });
        }
        let dealer_set = &unique_dealers[..self.threshold as usize];
        let mut rng = OsRng;
        let new_t = new_allocation.threshold;
        let new_n = new_allocation.total_shares;
        let mut dealers = BTreeMap::new();
        for &i in dealer_set {
            let share = self.shares.get(&i).ok_or_else(|| {
                CustodyError::InvalidAllocation(format!("unknown Zcash dealer share index {i}"))
            })?;
            let d = ReshareDealer::<PallasP>::new(i, share.clone(), new_t, &mut rng)
                .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            dealers.insert(i, d);
        }

        let new_shares = parallel_map_shares(new_n, |j| {
            let mut agg = ReshareAggregator::<PallasP>::new(j, dealer_set)
                .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            for dealer in dealers.values() {
                let sub = dealer
                    .generate_subshare(j)
                    .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
                let ok = agg
                    .add_subshare(sub, dealer.commitment().clone())
                    .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
                if !ok {
                    return Err(CustodyError::Frostito("invalid reshare subshare".into()));
                }
            }
            let (share, _poly) = agg
                .finalize(&self.group_key)
                .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            Ok(share)
        })?;

        // Verify reconstructed group key matches invariant
        let subset: Vec<u32> = (1..=new_t).collect();
        let lambdas = compute_lagrange_coefficients::<PallasS>(&subset)
            .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
        let mut check_pk = PallasP::identity();
        for (&idx, lam) in subset.iter().zip(lambdas.iter()) {
            let term = PallasP::generator().mul_scalar(&new_shares[&idx].mul(lam));
            check_pk = check_pk.add(&term);
        }
        if check_pk != self.group_key {
            return Err(CustodyError::GroupKeyMismatch);
        }

        // If this vault is Quantum-Recoverable, dealerlessly reshare the GF(2^32) recovery shares
        // alongside the Pallas FROST shares (WITHOUT reconstructing sk!).
        let new_qr_vault = match &self.qr_vault {
            Some(v) => Some(v.reshare_dealerless(new_epoch, &new_allocation, dealer_set)?),
            None => None,
        };

        Ok(Self {
            epoch: new_epoch,
            threshold: new_t,
            num_validators: new_n,
            allocation: new_allocation,
            group_key: self.group_key.clone(),
            shares: new_shares,
            qr_metadata: self.qr_metadata.clone(),
            qr_vault: new_qr_vault,
        })
    }

    pub fn group_key_bytes(&self) -> Vec<u8> {
        self.group_key.compress().as_ref().to_vec()
    }

    /// Sign a Zcash Orchard withdrawal using a coalition of **physical validators** (resolving their
    /// stake-weighted virtual shares and failing closed if their combined weight is `< threshold`).
    pub fn sign_withdrawal_by_validators(
        &self,
        validator_ids: &[usize],
        sighash: &[u8],
    ) -> Result<FrostCustodySignature, CustodyError> {
        let share_indices = self.allocation.share_indices_for_validators(validator_ids);
        self.sign_withdrawal(&share_indices, sighash)
    }

    /// Execute a `t-of-n` threshold RedPallas SpendAuth Schnorr signing round and verify `s·G == R + c·Y`.
    pub fn sign_withdrawal(
        &self,
        signers: &[u32],
        sighash: &[u8],
    ) -> Result<FrostCustodySignature, CustodyError> {
        let mut unique_set = BTreeSet::new();
        for &idx in signers {
            if !self.shares.contains_key(&idx) {
                return Err(CustodyError::InvalidAllocation(format!(
                    "unknown Zcash share index {idx}"
                )));
            }
            unique_set.insert(idx);
        }
        let unique: Vec<u32> = unique_set.into_iter().collect();
        if unique.len() < self.threshold as usize {
            return Err(CustodyError::InsufficientSigners {
                needed: self.threshold as usize,
                got: unique.len(),
            });
        }
        let active = &unique[..self.threshold as usize];
        let mut rng = OsRng;
        let lambdas = compute_lagrange_coefficients::<PallasS>(active)
            .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;

        // Round 1: per-signer nonces & commitments
        let mut nonces = Vec::with_capacity(active.len());
        let mut r_agg = PallasP::identity();
        for _ in active {
            let k = PallasS::random(&mut rng);
            let r_i = PallasP::generator().mul_scalar(&k);
            r_agg = r_agg.add(&r_i);
            nonces.push(k);
        }

        // Round 2: RedPallas challenge & partial signature shares (zeroize nonces immediately after use)
        let c = redpallas_challenge(&r_agg, &self.group_key, sighash);
        let mut s_agg = PallasS::zero();
        for ((&idx, lam), k_i) in active.iter().zip(lambdas.iter()).zip(nonces.iter_mut()) {
            let x_i = self.shares.get(&idx).ok_or_else(|| {
                CustodyError::InvalidAllocation(format!("missing Zcash share index {idx}"))
            })?;
            // s_i = k_i + c * lambda_i * x_i
            let s_i = k_i.add(&c.mul(&lam.mul(x_i)));
            *k_i = PallasS::zero();
            s_agg = s_agg.add(&s_i);
        }
        nonces.clear();

        // Independent Schnorr verification: s·G == R + c·Y
        let lhs = PallasP::generator().mul_scalar(&s_agg);
        let rhs = r_agg.add(&self.group_key.mul_scalar(&c));
        let verified = lhs == rhs;
        if !verified {
            return Err(CustodyError::InvalidSignature);
        }

        let mut sig_bytes = Vec::with_capacity(64);
        sig_bytes.extend_from_slice(r_agg.compress().as_ref());
        sig_bytes.extend_from_slice(&s_agg.to_bytes());

        Ok(FrostCustodySignature {
            chain: CustodyChain::ZcashOrchard,
            epoch: self.epoch,
            threshold: self.threshold,
            num_validators: self.num_validators,
            signers: active.to_vec(),
            group_key_bytes: self.group_key_bytes(),
            signature_bytes: sig_bytes,
            verified,
        })
    }
}

// ============================================================================
// 2. Bitcoin Taproot (pBTC) — Stake-Weighted frostito DKG/Reshare + ZF frost-secp256k1-tr BIP-340/341!
// ============================================================================

type SecpP = frost_core::Element<frost_secp256k1_tr::Secp256K1Sha256TR>;
type SecpS = frost_core::Scalar<frost_secp256k1_tr::Secp256K1Sha256TR>;

/// Live Bitcoin Taproot (`pBTC`) validator escrow committee combining:
/// - `frostito::dkg` & dealerless key-preserving `frostito::reshare` over `secp256k1`
///   for stake-weighted multi-share committees (e.g. `67-of-100`, exact same Taproot `bc1p...`
///   address preserved across every epoch stake shift!), and
/// - audited ZF `frost-secp256k1-tr` (RFC 9591 + BIP-340/341 Taproot tweak) for signing!
pub struct BitcoinTaprootCommittee {
    pub epoch: u64,
    pub threshold: u32,
    pub num_validators: u32,
    pub allocation: StakeWeightedAllocation,
    pub group_key: SecpP,
    shares: BTreeMap<u32, SecpS>,
    pub pubkeys: frost_secp256k1_tr::keys::PublicKeyPackage,
    key_packages: BTreeMap<u32, frost_secp256k1_tr::keys::KeyPackage>,
    /// Optional BIP-341 Tapscript PQ recovery leaf committed inside the Taproot tweak!
    pub pq_tapleaf: Option<Bip341PqTapLeaf>,
    /// Optional stake-weighted `GF(2^32)` Shamir vault holding the 32-byte PQ recovery preimage `sk`.
    qr_vault: Option<Gf32ShamirVault>,
}

impl BitcoinTaprootCommittee {
    fn build_zf_packages(
        threshold: u32,
        group_key: &SecpP,
        shares: &BTreeMap<u32, SecpS>,
    ) -> Result<
        (
            frost_secp256k1_tr::keys::PublicKeyPackage,
            BTreeMap<u32, frost_secp256k1_tr::keys::KeyPackage>,
        ),
        CustodyError,
    > {
        use frost_secp256k1_tr as tr;
        let min_signers = u16::try_from(threshold)
            .map_err(|_| CustodyError::InvalidAllocation("threshold > u16::MAX".into()))?;
        let vk = tr::VerifyingKey::deserialize(&group_key.compress())
            .map_err(|e| CustodyError::ZfFrost(format!("verifying key: {e:?}")))?;

        let mut verifying_shares = BTreeMap::new();
        let mut key_packages = BTreeMap::new();
        for (&idx, scalar) in shares {
            let id_u16 = u16::try_from(idx)
                .map_err(|_| CustodyError::InvalidAllocation("share index > u16::MAX".into()))?;
            let id = tr::Identifier::try_from(id_u16)
                .map_err(|e| CustodyError::ZfFrost(format!("id {idx}: {e:?}")))?;
            let ss = tr::keys::SigningShare::deserialize(&scalar.to_bytes())
                .map_err(|e| CustodyError::ZfFrost(format!("signing share {idx}: {e:?}")))?;
            let vs_point = <SecpP as CurvePoint>::generator().mul_scalar(scalar);
            let vs = tr::keys::VerifyingShare::deserialize(&vs_point.compress())
                .map_err(|e| CustodyError::ZfFrost(format!("verifying share {idx}: {e:?}")))?;
            verifying_shares.insert(id, vs);
            let kp = tr::keys::KeyPackage::new(id, ss, vs, vk, min_signers);
            key_packages.insert(idx, kp);
        }

        let pubkeys = tr::keys::PublicKeyPackage::new(verifying_shares, vk, Some(min_signers));
        Ok((pubkeys, key_packages))
    }

    /// Run a full hardened `frostito` DKG for equal-weight `t-of-n` Bitcoin Taproot escrow.
    pub fn run_dkg(epoch: u64, threshold: u32, num_validators: u32) -> Result<Self, CustodyError> {
        let alloc = StakeWeightedAllocation::equal_weight(num_validators, threshold)?;
        Self::run_stake_weighted_dkg(epoch, alloc)
    }

    /// Run a **stake-weighted** `frostito` Feldman VSS DKG over `secp256k1` (e.g. `67-of-100` virtual
    /// shares), wrapped into audited ZF `frost-secp256k1-tr` BIP-340/341 signing packages.
    pub fn run_stake_weighted_dkg(
        epoch: u64,
        allocation: StakeWeightedAllocation,
    ) -> Result<Self, CustodyError> {
        allocation.validate()?;
        let mut rng = OsRng;
        let threshold = allocation.threshold;
        let total_shares = allocation.total_shares;
        let num_dealers = allocation.active_validators().len() as u32;
        if num_dealers == 0 {
            return Err(CustodyError::InvalidAllocation("no active validators".into()));
        }

        let mut state = DkgState::<SecpP>::new(epoch, threshold, num_dealers);
        let mut dealers = BTreeMap::new();
        let mut commitments = BTreeMap::new();

        for i in 1..=num_dealers {
            let dealer = DkgDealer::<SecpP>::new(i, threshold, &mut rng)
                .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            let r1 = dealer.round1_package(epoch, &mut rng);
            state
                .submit_commitment(r1)
                .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            commitments.insert(i, dealer.commitment().clone());
            dealers.insert(i, dealer);
        }

        let group_key = state
            .derive_group_key()
            .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
        let shares = parallel_map_shares(total_shares, |j| {
            let mut agg = DkgAggregator::<SecpP>::all_dealers(j, num_dealers)
                .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            for i in 1..=num_dealers {
                let sub = dealers[&i]
                    .generate_subshare(j)
                    .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
                agg.add_subshare(sub, &commitments[&i])
                    .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            }
            agg.finalize()
                .map_err(|e| CustodyError::Frostito(format!("{e:?}")))
        })?;

        let (pubkeys, key_packages) = Self::build_zf_packages(threshold, &group_key, &shares)?;
        Ok(Self {
            epoch,
            threshold,
            num_validators: total_shares,
            allocation,
            group_key,
            shares,
            pubkeys,
            key_packages,
            pq_tapleaf: None,
            qr_vault: None,
        })
    }

    /// Run a **Quantum-Recoverable** stake-weighted Bitcoin Taproot DKG (`67-of-100`):
    /// - Runs hardened `frostito` DKG for the internal `secp256k1` group key.
    /// - Generates a distributed 32-byte PQ recovery preimage `sk` split across `GF(2^32)` shares
    ///   (`Gf32ShamirVault`) and commits a real **BIP-341 TapLeaf** (`validator_pq_root || sk_commitment`)
    ///   into the Taproot tweak `tweak(Some(&merkle_root))`!
    /// - Normal withdrawals stay 100% invisible **key-path** 64-byte Schnorr signatures; Q-day
    ///   recovery reveals the pre-committed TapLeaf + Ligerito `Qrom128` HVZK proof!
    pub fn run_quantum_recoverable_dkg(
        epoch: u64,
        allocation: StakeWeightedAllocation,
        validator_pq_root: Hash32,
    ) -> Result<Self, CustodyError> {
        let mut comm = Self::run_stake_weighted_dkg(epoch, allocation.clone())?;
        let contributors = allocation.active_validators().len().max(1);
        let mut rng = OsRng;
        let mut sk = [0u8; 32];
        for _ in 0..contributors {
            let mut part = [0u8; 32];
            rng.fill_bytes(&mut part);
            for i in 0..32 {
                sk[i] ^= part[i];
            }
        }
        let qr_vault = Gf32ShamirVault::split_secret(epoch, &sk, &allocation)?;
        let tapleaf = Bip341PqTapLeaf::new(&validator_pq_root, &qr_vault.sk_commitment);
        comm.pq_tapleaf = Some(tapleaf);
        comm.qr_vault = Some(qr_vault);
        Ok(comm)
    }

    pub fn is_quantum_recoverable(&self) -> bool {
        self.pq_tapleaf.is_some() && self.qr_vault.is_some()
    }

    fn taproot_merkle_root(&self) -> Option<&[u8]> {
        self.pq_tapleaf
            .as_ref()
            .map(|l| l.tapleaf_merkle_root.as_slice())
    }

    /// Dealerless key-preserving **stake-weighted epoch reshare** for Bitcoin Taproot (`pBTC`):
    /// rebalances virtual shares to `new_allocation` using `dealer_validators` (`>= threshold` shares),
    /// keeping the **EXACT same Taproot internal key & BIP-341 P2TR `scriptPubKey` (`5120...`)**!
    pub fn reshare_stake_weighted(
        &self,
        new_epoch: u64,
        new_allocation: StakeWeightedAllocation,
        dealer_validators: &[usize],
    ) -> Result<Self, CustodyError> {
        if new_epoch <= self.epoch {
            return Err(CustodyError::InvalidAllocation(format!(
                "reshare epoch {new_epoch} must exceed current epoch {}",
                self.epoch
            )));
        }
        new_allocation.validate()?;
        let dealer_shares = self.allocation.share_indices_for_validators(dealer_validators);
        let unique_dealers: Vec<u32> = dealer_shares
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if unique_dealers.len() < self.threshold as usize {
            return Err(CustodyError::InsufficientSigners {
                needed: self.threshold as usize,
                got: unique_dealers.len(),
            });
        }
        let dealer_set = &unique_dealers[..self.threshold as usize];
        let mut rng = OsRng;
        let new_t = new_allocation.threshold;
        let new_n = new_allocation.total_shares;

        let mut dealers = BTreeMap::new();
        for &i in dealer_set {
            let share = *self.shares.get(&i).ok_or_else(|| {
                CustodyError::InvalidAllocation(format!("unknown Bitcoin dealer share index {i}"))
            })?;
            let d = ReshareDealer::<SecpP>::new(i, share, new_t, &mut rng)
                .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            dealers.insert(i, d);
        }

        let new_shares = parallel_map_shares(new_n, |j| {
            let mut agg = ReshareAggregator::<SecpP>::new(j, dealer_set)
                .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            for dealer in dealers.values() {
                let sub = dealer
                    .generate_subshare(j)
                    .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
                let ok = agg
                    .add_subshare(sub, dealer.commitment().clone())
                    .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
                if !ok {
                    return Err(CustodyError::Frostito("invalid secp256k1 reshare subshare".into()));
                }
            }
            let (share, _poly) = agg
                .finalize(&self.group_key)
                .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            Ok(share)
        })?;

        let subset: Vec<u32> = (1..=new_t).collect();
        let lambdas = compute_lagrange_coefficients::<SecpS>(&subset)
            .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
        let mut check_pk = <SecpP as CurvePoint>::identity();
        for (&idx, lam) in subset.iter().zip(lambdas.iter()) {
            let term = <SecpP as CurvePoint>::generator().mul_scalar(&new_shares[&idx].mul(lam));
            check_pk = check_pk.add(&term);
        }
        if check_pk != self.group_key {
            return Err(CustodyError::GroupKeyMismatch);
        }

        let (pubkeys, key_packages) = Self::build_zf_packages(new_t, &self.group_key, &new_shares)?;
        let new_qr_vault = match &self.qr_vault {
            Some(v) => Some(v.reshare_dealerless(new_epoch, &new_allocation, dealer_set)?),
            None => None,
        };
        Ok(Self {
            epoch: new_epoch,
            threshold: new_t,
            num_validators: new_n,
            allocation: new_allocation,
            group_key: self.group_key,
            shares: new_shares,
            pubkeys,
            key_packages,
            pq_tapleaf: self.pq_tapleaf.clone(),
            qr_vault: new_qr_vault,
        })
    }

    /// 33-byte SEC1 compressed internal group public key (invariant across epoch reshares).
    pub fn group_key_bytes(&self) -> Vec<u8> {
        self.pubkeys
            .verifying_key()
            .serialize()
            .unwrap_or_default()
    }

    /// Real Bitcoin Mainnet BIP-341 Taproot key-path `scriptPubKey` hex (`5120<32B x-only tweaked output key>`).
    /// Stays 100% identical across stake-weighted epoch reshares and plugs straight into
    /// `pd custody-signer verify-bitcoin --p2tr-spk <hex>`.
    pub fn taproot_p2tr_script_pubkey_hex(&self) -> String {
        let tweaked_pk = self
            .pubkeys
            .clone()
            .tweak(self.taproot_merkle_root())
            .verifying_key()
            .serialize()
            .unwrap_or_default();
        if tweaked_pk.len() == 33 {
            format!("5120{}", hex::encode(&tweaked_pk[1..33]))
        } else {
            String::new()
        }
    }

    /// Sign a Bitcoin Taproot withdrawal using a coalition of **physical validators** (resolving their
    /// stake-weighted virtual shares and failing closed if their combined weight is `< threshold`).
    pub fn sign_withdrawal_by_validators(
        &self,
        validator_ids: &[usize],
        sighash: &[u8],
    ) -> Result<FrostCustodySignature, CustodyError> {
        let share_indices = self.allocation.share_indices_for_validators(validator_ids);
        self.sign_withdrawal(&share_indices, sighash)
    }

    /// Execute an audited RFC 9591 + BIP-340/341 Taproot key-path FROST signing round
    /// (`round1 -> round2::sign_with_tweak -> aggregate_with_tweak -> verify`).
    pub fn sign_withdrawal(
        &self,
        signers: &[u32],
        sighash: &[u8],
    ) -> Result<FrostCustodySignature, CustodyError> {
        use frost_secp256k1_tr as tr;
        let mut unique_set = BTreeSet::new();
        for &idx in signers {
            if !self.key_packages.contains_key(&idx) {
                return Err(CustodyError::InvalidAllocation(format!(
                    "unknown Bitcoin share index {idx}"
                )));
            }
            unique_set.insert(idx);
        }
        let unique: Vec<u32> = unique_set.into_iter().collect();
        if unique.len() < self.threshold as usize {
            return Err(CustodyError::InsufficientSigners {
                needed: self.threshold as usize,
                got: unique.len(),
            });
        }
        let active = &unique[..self.threshold as usize];
        let mut rng = OsRng;
        let mut nonces = BTreeMap::new();
        let mut commitments = BTreeMap::new();

        for &idx in active {
            let kp = self.key_packages.get(&idx).ok_or_else(|| {
                CustodyError::InvalidAllocation(format!("missing Bitcoin key package {idx}"))
            })?;
            let id = *kp.identifier();
            let (n, c) = tr::round1::commit(kp.signing_share(), &mut rng);
            nonces.insert(id, n);
            commitments.insert(id, c);
        }

        let merkle_root = self.taproot_merkle_root();
        let signing_package = tr::SigningPackage::new(commitments, sighash);
        let mut sig_shares = BTreeMap::new();
        for &idx in active {
            let kp = self.key_packages.get(&idx).ok_or_else(|| {
                CustodyError::InvalidAllocation(format!("missing Bitcoin key package {idx}"))
            })?;
            let id = *kp.identifier();
            let share = tr::round2::sign_with_tweak(&signing_package, &nonces[&id], kp, merkle_root)
                .map_err(|e| CustodyError::ZfFrost(format!("{e:?}")))?;
            sig_shares.insert(id, share);
        }

        let group_sig =
            tr::aggregate_with_tweak(&signing_package, &sig_shares, &self.pubkeys, merkle_root)
                .map_err(|e| CustodyError::ZfFrost(format!("{e:?}")))?;
        let tweaked_pubkeys = self.pubkeys.clone().tweak(merkle_root);
        tweaked_pubkeys
            .verifying_key()
            .verify(sighash, &group_sig)
            .map_err(|_| CustodyError::InvalidSignature)?;

        let sig_bytes = group_sig
            .serialize()
            .map_err(|e| CustodyError::ZfFrost(format!("{e:?}")))?;

        Ok(FrostCustodySignature {
            chain: CustodyChain::BitcoinTaproot,
            epoch: self.epoch,
            threshold: self.threshold,
            num_validators: self.num_validators,
            signers: active.to_vec(),
            group_key_bytes: self.group_key_bytes(),
            signature_bytes: sig_bytes,
            verified: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_custody_fv_regression_bft_threshold_validate_and_reshare_epoch() {
        // 1. bft_threshold avoids u32 overflow at u32::MAX and rejects 0
        assert!(StakeWeightedAllocation::bft_threshold(0).is_err());
        assert_eq!(StakeWeightedAllocation::bft_threshold(100).unwrap(), 67);
        assert_eq!(
            StakeWeightedAllocation::bft_threshold(u32::MAX).unwrap(),
            2_863_311_531
        );

        // 2. Crafted invalid allocation (threshold == 0 or duplicate share) rejected by validate & DKG
        let mut bad = StakeWeightedAllocation::equal_weight(3, 2).unwrap();
        bad.threshold = 0;
        assert!(bad.validate().is_err());
        assert!(ZcashFrostCommittee::run_stake_weighted_dkg(1, bad.clone()).is_err());
        assert!(BitcoinTaprootCommittee::run_stake_weighted_dkg(1, bad).is_err());

        let mut dup = StakeWeightedAllocation::equal_weight(3, 2).unwrap();
        dup.validator_shares.insert(2, vec![1]);
        assert!(dup.validate().is_err());

        // 3. Non-QR Zcash & Bitcoin reshare reject new_epoch <= self.epoch
        let zec = ZcashFrostCommittee::run_dkg(5, 2, 3).unwrap();
        assert!(zec.reshare(5, 2, 3).is_err());
        assert!(zec.reshare(4, 2, 3).is_err());

        let alloc3 = StakeWeightedAllocation::equal_weight(3, 2).unwrap();
        let btc = BitcoinTaprootCommittee::run_stake_weighted_dkg(5, alloc3.clone()).unwrap();
        assert!(btc.reshare_stake_weighted(5, alloc3.clone(), &[1, 2]).is_err());
        assert!(btc.reshare_stake_weighted(4, alloc3, &[1, 2]).is_err());
    }

    #[test]
    fn test_distributed_redpallas_frost_2round_and_zoda_vss_recovery() {
        use crate::zoda_mpc::{open_verified, reshare_mpc_shares};

        let sk = [0x42u8; 32];
        // Security: reject ZODA-VSS t+1 < frost_threshold (prevents <2/3 recovery bypass!)
        assert!(split_orchard_sk_for_operators(sk, 4, 3, Some(1)).is_err());
        let split = split_orchard_sk_for_operators(sk, 4, 3, None).expect("split");
        assert_eq!(split.operator_shares.len(), 4);
        assert!(split.zoda_vss_commitment.is_none());

        let sighash = b"penumbra2-orchard-tx-sighash-test-v1";
        let active = &split.operator_shares[..3]; // 3-of-4 quorum

        // Round 1: independent single-use nonce commitments
        let mut secrets = Vec::new();
        let mut commits = Vec::new();
        for op in active {
            let (sec, com) = frost_pallas_round1_commit(op.share_index);
            secrets.push(sec);
            commits.push(com);
        }

        // Round 2: independent partial signatures
        let mut partials = Vec::new();
        for (op, sec) in active.iter().zip(secrets.into_iter()) {
            let z_i = frost_pallas_round2_sign(
                op.share_index,
                &op.pallas_share_bytes,
                sec,
                &split.ak_bytes,
                sighash,
                &commits,
                3,
                4,
            )
            .expect("round2 sign");
            assert!(frost_pallas_verify_partial(
                op.share_index,
                &op.pallas_vk_bytes,
                &split.ak_bytes,
                sighash,
                &commits,
                &z_i
            )
            .expect("verify partial"));
            partials.push((op.share_index, op.pallas_vk_bytes, z_i));
        }

        // Identifiable abort: tampering with 1 partial fails aggregation cleanly
        let mut bad_partials = partials.clone();
        bad_partials[1].2[0] ^= 0xff;
        assert!(frost_pallas_aggregate(&split.ak_bytes, sighash, &commits, &bad_partials).is_err());

        // Valid aggregation produces a 64-byte RedPallas signature verifying under Orchard ak
        let sig64 = frost_pallas_aggregate(&split.ak_bytes, sighash, &commits, &partials)
            .expect("aggregate");
        assert!(redpallas_verify_sig(&split.ak_bytes, sighash, &sig64));
        assert!(!redpallas_verify_sig(&split.ak_bytes, b"wrong-msg", &sig64));
        // Identity-point forgery MUST be rejected!
        assert!(!redpallas_verify_sig(&[0u8; 32], sighash, &[0u8; 64]));
        assert!(!redpallas_verify_sig(&split.ak_bytes, sighash, &[0u8; 64]));

        // Standalone ZODA-VSS GF(2^32) post-quantum recovery shares reshare + recover sk even with 1 Byzantine share
        let cfg = ZodaMpcConfig { n: 4, t: 1 };
        let mut sk_words = [0u32; 8];
        for (i, ch) in sk.chunks_exact(4).enumerate() {
            sk_words[i] = u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]);
        }
        let (_, initial_shares) = crate::zoda_mpc::share_secret_words(&sk_words, cfg).expect("share");
        let reshared = reshare_mpc_shares(&initial_shares, cfg, cfg).expect("reshare");
        let mut corrupted = reshared;
        corrupted[3].words[0] ^= 0xdead_beef;
        let recovered_words = open_verified(&corrupted, cfg).expect("berlekamp-welch recover");
        let mut recovered_sk = [0u8; 32];
        for (i, w) in recovered_words.iter().enumerate() {
            recovered_sk[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        assert_eq!(recovered_sk, sk);
    }
}

// ============================================================================
// 3. Distributed 2-Round RedPallas FROST + ZODA-VSS GF(2^32) Operator Primitives
// ============================================================================

/// Per-operator isolated cryptographic share bundle produced by keygen / DKG.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorCryptoShare {
    /// 1-indexed Shamir evaluation index (`1..=n`).
    pub share_index: u32,
    /// Operator's Pallas FROST signing share scalar (`s_i`).
    pub pallas_share_bytes: [u8; 32],
    /// Operator's public Pallas verifying share point (`Y_i = [s_i]·G`).
    pub pallas_vk_bytes: [u8; 32],
    /// Optional `GF(2^32)` ZODA-VSS share of the 32-byte Orchard `sk` preimage (for Q-day recovery).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zoda_gf32_share: Option<MpcShare>,
}

/// Output of splitting a Zcash Orchard spending key `sk` across `n` isolated operator shares.
#[derive(Clone, Debug)]
pub struct OrchardThresholdSplit {
    pub ak_bytes: [u8; 32],
    pub qr_metadata: OrchardQrMetadata,
    pub zoda_vss_commitment: Option<ZodaVssCommitment>,
    pub operator_shares: Vec<OperatorCryptoShare>,
}

/// Split an Orchard `sk` into `n` 1-indexed Pallas FROST shares (`threshold = frost_threshold`)
/// plus optional ZODA-VSS `GF(2^32)` recovery shares (`n >= 3*t + 1`), then zeroize `sk`.
pub fn split_orchard_sk_for_operators(
    mut sk: [u8; 32],
    n: usize,
    frost_threshold: u32,
    zoda_t: Option<usize>,
) -> Result<OrchardThresholdSplit, CustodyError> {
    if n == 0 || n > u32::MAX as usize {
        sk.zeroize();
        return Err(CustodyError::InvalidAllocation("invalid operator count".into()));
    }
    let alloc = match StakeWeightedAllocation::equal_weight(n as u32, frost_threshold) {
        Ok(a) => a,
        Err(e) => {
            sk.zeroize();
            return Err(e);
        }
    };
    let (ask, ak, qr_metadata) = match derive_orchard_qr_keys(&sk) {
        Some(v) => v,
        None => {
            sk.zeroize();
            return Err(CustodyError::InvalidAllocation(
                "invalid Orchard spending key sk".into(),
            ));
        }
    };
    let pallas_shares = match split_pallas_ask_feldman(&ask, &ak, &alloc) {
        Ok(s) => s,
        Err(e) => {
            sk.zeroize();
            return Err(e);
        }
    };

    let (zoda_vss_commitment, zoda_shares) = match zoda_t {
        Some(t) => {
            // Security invariant: NEVER split the live Orchard `sk` at a lower Shamir threshold
            // than `frost_threshold` (otherwise `t + 1` operators bypass `frost_threshold`-of-`n`!).
            if t.saturating_add(1) < frost_threshold as usize {
                sk.zeroize();
                return Err(CustodyError::InvalidAllocation(format!(
                    "ZODA-VSS recovery threshold t+1 ({}) must be >= frost_threshold ({frost_threshold})",
                    t.saturating_add(1)
                )));
            }
            let cfg = ZodaMpcConfig { n, t };
            let mut words = [0u32; 8];
            for (i, chunk) in sk.chunks_exact(4).enumerate() {
                words[i] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            }
            let (comm, shares) = match share_secret_words(&words, cfg) {
                Ok(v) => v,
                Err(e) => {
                    words.zeroize();
                    sk.zeroize();
                    return Err(CustodyError::QuantumRecoveryFailed(e.to_string()));
                }
            };
            words.zeroize();
            (Some(comm), Some(shares))
        }
        None => (None, None),
    };
    sk.zeroize();

    let ak_arr: [u8; 32] = ak
        .compress()
        .as_ref()
        .try_into()
        .map_err(|_| CustodyError::InvalidAllocation("ak compress length".into()))?;

    let mut operator_shares = Vec::with_capacity(n);
    for i in 0..n {
        let share_index = (i + 1) as u32;
        let s_i = pallas_shares.get(&share_index).ok_or_else(|| {
            CustodyError::InvalidAllocation(format!("missing Pallas share {share_index}"))
        })?;
        let y_i = PallasP::generator().mul_scalar(s_i);
        let y_arr: [u8; 32] = y_i
            .compress()
            .as_ref()
            .try_into()
            .map_err(|_| CustodyError::InvalidAllocation("vk compress length".into()))?;
        let zoda_gf32_share = zoda_shares.as_ref().map(|zs| zs[i].clone());
        operator_shares.push(OperatorCryptoShare {
            share_index,
            pallas_share_bytes: s_i.to_bytes(),
            pallas_vk_bytes: y_arr,
            zoda_gf32_share,
        });
    }

    Ok(OrchardThresholdSplit {
        ak_bytes: ak_arr,
        qr_metadata,
        zoda_vss_commitment,
        operator_shares,
    })
}

/// Non-`Clone`, zeroizing-on-`Drop` single-use FROST Round 1 secret nonces `(d, e)`.
pub struct FrostRound1Secret {
    d: [u8; 32],
    e: [u8; 32],
}

impl Drop for FrostRound1Secret {
    fn drop(&mut self) {
        self.d.zeroize();
        self.e.zeroize();
    }
}

/// Public RFC 9591 Round 1 nonce commitment `(D_i = [d_i]·G, E_i = [e_i]·G)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrostRound1Commitment {
    pub share_index: u32,
    pub d_pub: [u8; 32],
    pub e_pub: [u8; 32],
}

/// Generate a fresh single-use RFC 9591 Round 1 nonce pair and public commitment for `share_index`.
pub fn frost_pallas_round1_commit(share_index: u32) -> (FrostRound1Secret, FrostRound1Commitment) {
    let mut rng = OsRng;
    let d_s = PallasS::random(&mut rng);
    let e_s = PallasS::random(&mut rng);
    let d_p = PallasP::generator().mul_scalar(&d_s);
    let e_p = PallasP::generator().mul_scalar(&e_s);
    let mut d_pub = [0u8; 32];
    let mut e_pub = [0u8; 32];
    d_pub.copy_from_slice(d_p.compress().as_ref());
    e_pub.copy_from_slice(e_p.compress().as_ref());
    (
        FrostRound1Secret {
            d: d_s.to_bytes(),
            e: e_s.to_bytes(),
        },
        FrostRound1Commitment {
            share_index,
            d_pub,
            e_pub,
        },
    )
}

fn frost_pallas_binding_factors(
    ak_bytes: &[u8; 32],
    sighash: &[u8],
    sorted_commitments: &[FrostRound1Commitment],
) -> Result<(Vec<PallasS>, PallasP), CustodyError> {
    let mut encoded = Vec::with_capacity(sorted_commitments.len() * 68);
    for c in sorted_commitments {
        encoded.extend_from_slice(&c.share_index.to_le_bytes());
        encoded.extend_from_slice(&c.d_pub);
        encoded.extend_from_slice(&c.e_pub);
    }
    let mut rhos = Vec::with_capacity(sorted_commitments.len());
    let mut r_agg = PallasP::identity();
    for c in sorted_commitments {
        let mut h = blake2b_simd::Params::new()
            .hash_length(64)
            .personal(b"P2_FROST_P_Bind_")
            .to_state();
        h.update(ak_bytes);
        h.update(&(sighash.len() as u64).to_le_bytes());
        h.update(sighash);
        h.update(&encoded);
        h.update(&c.share_index.to_le_bytes());
        let out = h.finalize();
        let mut wide = [0u8; 64];
        wide.copy_from_slice(out.as_bytes());
        let rho = PallasS::from_bytes_wide(&wide);
        let d_pt = PallasP::decompress(&c.d_pub)
            .filter(|p| *p != PallasP::identity())
            .ok_or_else(|| CustodyError::InvalidAllocation("invalid Round 1 D point".into()))?;
        let e_pt = PallasP::decompress(&c.e_pub)
            .filter(|p| *p != PallasP::identity())
            .ok_or_else(|| CustodyError::InvalidAllocation("invalid Round 1 E point".into()))?;
        let r_i = d_pt.add(&e_pt.mul_scalar(&rho));
        r_agg = r_agg.add(&r_i);
        rhos.push(rho);
    }
    if r_agg == PallasP::identity() {
        return Err(CustodyError::InvalidSignature);
    }
    Ok((rhos, r_agg))
}

fn sort_and_validate_commitments(
    commitments: &[FrostRound1Commitment],
) -> Result<Vec<FrostRound1Commitment>, CustodyError> {
    if commitments.is_empty() {
        return Err(CustodyError::InsufficientSigners { needed: 1, got: 0 });
    }
    let mut sorted = commitments.to_vec();
    sorted.sort_by_key(|c| c.share_index);
    for c in &sorted {
        if c.share_index == 0 || c.d_pub == [0u8; 32] || c.e_pub == [0u8; 32] {
            return Err(CustodyError::InvalidAllocation(
                "invalid Round 1 commitment index or identity point".into(),
            ));
        }
    }
    for w in sorted.windows(2) {
        if w[0].share_index == w[1].share_index {
            return Err(CustodyError::InvalidAllocation(format!(
                "duplicate Round 1 commitment for share_index {}",
                w[0].share_index
            )));
        }
    }
    Ok(sorted)
}

/// RFC 9591 Round 2: consume `r1_secret` by value (strictly single-use) and compute the
/// operator's RedPallas FROST partial signature `z_i = d_i + ρ_i·e_i + c·λ_i·s_i`.
pub fn frost_pallas_round2_sign(
    share_index: u32,
    pallas_share_bytes: &[u8; 32],
    r1_secret: FrostRound1Secret,
    ak_bytes: &[u8; 32],
    sighash: &[u8],
    commitments: &[FrostRound1Commitment],
    min_signers: usize,
    max_signers: u32,
) -> Result<[u8; 32], CustodyError> {
    let sorted = sort_and_validate_commitments(commitments)?;
    if min_signers == 0 || sorted.len() < min_signers {
        return Err(CustodyError::InsufficientSigners {
            needed: min_signers.max(1),
            got: sorted.len(),
        });
    }
    if max_signers > 0 && sorted.iter().any(|c| c.share_index > max_signers) {
        return Err(CustodyError::InvalidAllocation(
            "commitment share_index exceeds committee size".into(),
        ));
    }
    let pos = sorted
        .iter()
        .position(|c| c.share_index == share_index)
        .ok_or_else(|| {
            CustodyError::InvalidAllocation(format!(
                "own share_index {share_index} missing from commitment set"
            ))
        })?;
    let d_s = PallasS::from_canonical_bytes(&r1_secret.d)
        .ok_or_else(|| CustodyError::InvalidAllocation("invalid Round 1 d scalar".into()))?;
    let e_s = PallasS::from_canonical_bytes(&r1_secret.e)
        .ok_or_else(|| CustodyError::InvalidAllocation("invalid Round 1 e scalar".into()))?;
    let s_i = PallasS::from_canonical_bytes(pallas_share_bytes)
        .ok_or_else(|| CustodyError::InvalidAllocation("invalid Pallas share scalar".into()))?;

    // Verify our secret nonces match our committed points in the signing package.
    let my_d_pub = PallasP::generator().mul_scalar(&d_s);
    let my_e_pub = PallasP::generator().mul_scalar(&e_s);
    if my_d_pub.compress().as_ref() != sorted[pos].d_pub
        || my_e_pub.compress().as_ref() != sorted[pos].e_pub
    {
        return Err(CustodyError::InvalidSignature);
    }

    let ak_pt = PallasP::decompress(ak_bytes)
        .filter(|p| *p != PallasP::identity())
        .ok_or_else(|| CustodyError::InvalidAllocation("invalid Orchard ak bytes".into()))?;
    let (rhos, r_agg) = frost_pallas_binding_factors(ak_bytes, sighash, &sorted)?;
    let c = redpallas_challenge(&r_agg, &ak_pt, sighash);
    let indices: Vec<u32> = sorted.iter().map(|cm| cm.share_index).collect();
    let lambdas = compute_lagrange_coefficients::<PallasS>(&indices)
        .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;

    let z_i = d_s.add(&rhos[pos].mul(&e_s)).add(&c.mul(&lambdas[pos].mul(&s_i)));
    Ok(z_i.to_bytes())
}

/// Independently verify one operator's Round 2 RedPallas partial signature against their pinned
/// verifying key share `Y_i`: `[z_i]·G == D_i + [ρ_i]·E_i + [c·λ_i]·Y_i`.
pub fn frost_pallas_verify_partial(
    share_index: u32,
    pallas_vk_bytes: &[u8; 32],
    ak_bytes: &[u8; 32],
    sighash: &[u8],
    commitments: &[FrostRound1Commitment],
    z_i_bytes: &[u8; 32],
) -> Result<bool, CustodyError> {
    let sorted = sort_and_validate_commitments(commitments)?;
    let Some(pos) = sorted.iter().position(|c| c.share_index == share_index) else {
        return Ok(false);
    };
    let Some(z_i) = PallasS::from_canonical_bytes(z_i_bytes) else {
        return Ok(false);
    };
    let Some(y_i) = PallasP::decompress(pallas_vk_bytes).filter(|p| *p != PallasP::identity())
    else {
        return Ok(false);
    };
    let Some(ak_pt) = PallasP::decompress(ak_bytes).filter(|p| *p != PallasP::identity()) else {
        return Ok(false);
    };
    let (rhos, r_agg) = frost_pallas_binding_factors(ak_bytes, sighash, &sorted)?;
    let d_pt = PallasP::decompress(&sorted[pos].d_pub)
        .ok_or_else(|| CustodyError::InvalidAllocation("invalid Round 1 D point".into()))?;
    let e_pt = PallasP::decompress(&sorted[pos].e_pub)
        .ok_or_else(|| CustodyError::InvalidAllocation("invalid Round 1 E point".into()))?;
    let r_i = d_pt.add(&e_pt.mul_scalar(&rhos[pos]));
    let c = redpallas_challenge(&r_agg, &ak_pt, sighash);
    let indices: Vec<u32> = sorted.iter().map(|cm| cm.share_index).collect();
    let lambdas = compute_lagrange_coefficients::<PallasS>(&indices)
        .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;

    let lhs = PallasP::generator().mul_scalar(&z_i);
    let rhs = r_i.add(&y_i.mul_scalar(&c.mul(&lambdas[pos])));
    Ok(lhs == rhs)
}

/// Verify EVERY partial signature (identifiable abort on any tampered share), aggregate into a
/// standard 64-byte RedPallas signature `R || z`, and verify `[z]·G == R + [c]·ak`.
///
/// Each item in `partials` is `(share_index, pallas_vk_bytes, z_i_bytes)`.
pub fn frost_pallas_aggregate(
    ak_bytes: &[u8; 32],
    sighash: &[u8],
    commitments: &[FrostRound1Commitment],
    partials: &[(u32, [u8; 32], [u8; 32])],
) -> Result<[u8; 64], CustodyError> {
    let sorted = sort_and_validate_commitments(commitments)?;
    if partials.len() != sorted.len() {
        return Err(CustodyError::InsufficientSigners {
            needed: sorted.len(),
            got: partials.len(),
        });
    }
    let mut z_agg = PallasS::zero();
    let mut seen = BTreeSet::new();
    for &(idx, ref vk_bytes, ref z_bytes) in partials {
        if !seen.insert(idx) {
            return Err(CustodyError::InvalidAllocation(format!(
                "duplicate partial signature for share_index {idx}"
            )));
        }
        let ok = frost_pallas_verify_partial(idx, vk_bytes, ak_bytes, sighash, &sorted, z_bytes)?;
        if !ok {
            return Err(CustodyError::InvalidSignature);
        }
        let z_i = PallasS::from_canonical_bytes(z_bytes).ok_or(CustodyError::InvalidSignature)?;
        z_agg = z_agg.add(&z_i);
    }
    let (_, r_agg) = frost_pallas_binding_factors(ak_bytes, sighash, &sorted)?;
    let mut sig64 = [0u8; 64];
    sig64[..32].copy_from_slice(r_agg.compress().as_ref());
    sig64[32..].copy_from_slice(&z_agg.to_bytes());
    if !redpallas_verify_sig(ak_bytes, sighash, &sig64) {
        return Err(CustodyError::InvalidSignature);
    }
    Ok(sig64)
}

/// Independently verify a 64-byte RedPallas signature `R || z` under Orchard verifying key `ak`.
pub fn redpallas_verify_sig(ak_bytes: &[u8; 32], sighash: &[u8], sig64: &[u8; 64]) -> bool {
    if ak_bytes == &[0u8; 32] || sig64[..32] == [0u8; 32] {
        return false;
    }
    let Some(ak_pt) = PallasP::decompress(ak_bytes).filter(|p| *p != PallasP::identity()) else {
        return false;
    };
    let Some(r_pt) = PallasP::decompress(&sig64[..32]).filter(|p| *p != PallasP::identity()) else {
        return false;
    };
    let z_arr: [u8; 32] = match sig64[32..].try_into() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let Some(z_s) = PallasS::from_canonical_bytes(&z_arr) else {
        return false;
    };
    let c = redpallas_challenge(&r_pt, &ak_pt, sighash);
    let lhs = PallasP::generator().mul_scalar(&z_s);
    let rhs = r_pt.add(&ak_pt.mul_scalar(&c));
    lhs == rhs
}
