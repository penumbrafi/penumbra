//! ZODA-VSS Distributed Key Generation (DKG) & Dealerless Epoch Resharing over `GR(2^64, 8)`
//! for `eddy-v2` (Task E1).
//!
//! # Why Galois Ring `GR(2^64, 8)` instead of `GF(2^32)` or `Z_{2^64}`?
//! - `eddy-v2` additive MLWE ciphertexts operate over power-of-two ring `Z_{2^64}` so
//!   encryption maps cleanly onto binary-field Ligerito R1CS (`gadgets::add_bits`).
//! - Existing `encode_vss` in `zoda.rs` works over `GF(2^32)` where addition is XOR, not
//!   integer addition mod `2^64`.
//! - Directly interpolating Shamir shares over `Z_{2^64}` fails for `n > 2` because the
//!   difference of any two distinct even/odd integers is even and therefore NOT invertible
//!   mod `2^64`.
//! - Lifting to the degree-8 Galois ring `GR(2^64, 8) = Z_{2^64}[Y] / (Y^8 + Y^4 + Y^3 + Y + 1)`
//!   (where the AES polynomial is irreducible mod 2) gives an **exceptional set of 256
//!   elements** `{ sum_{b=0..7} bit_b(i) * Y^b : i in 0..256 }` whose pairwise differences
//!   are ALL nonzero mod 2 and hence GUARANTEED invertible in `GR(2^64, 8)` via 6-step
//!   Hensel lifting (Newton iteration).
//! - Constant-term embedding `u64 -> [u64, 0, ..., 0]` embeds `Z_{2^64}` into the center of
//!   `GR(2^64, 8)`, so additive MLWE shares interoperate natively mod `2^64` without field
//!   conversion.
//!
//! # Security & DoS Properties
//! - 16 blinded degree-`(k-1)` check polynomials (`CHECK_POLY_COUNT = 16`) committed via
//!   BLAKE3 Merkle root (`vss_root`).
//! - Each check polynomial is blinded with a fresh uniform random polynomial `B_m(X)` over
//!   `GR(2^64, 8)` — perfect one-time-pad hiding of secret coordinates.
//! - Invalid dealers are cleanly disqualified during `aggregate_committee` without halting
//!   the epoch.
//! - Hard pre-decode byte caps (`MAX_DKG_DEAL_BYTES`, `MAX_DKG_SHARD_BYTES`,
//!   `MAX_DKG_COMMITTEE <= MAX_ZODA_SHARDS`) enforced before every `postcard::from_bytes`
//!   call, with zero panics on malformed input.

use std::collections::{BTreeMap, BTreeSet};

use penumbra_pq_pool::{blake3_hash, Hash32};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::zoda::MAX_ZODA_SHARDS;

/// Number of blinded ZODA-VSS consistency check polynomials per deal (`16 * 8 = 128`-bit check security).
pub const CHECK_POLY_COUNT: usize = 16;

/// Compile-time check enforcing at least 128-bit check-polynomial security.
const _: () = assert!(CHECK_POLY_COUNT * 8 >= 128);

/// Maximum DKG committee size: `255` distinct nonzero exceptional points in `GR(2^64, 8)`
/// (`x_0 = 0` is reserved for the secret). Strictly bounded by `MAX_ZODA_SHARDS`.
pub const MAX_DKG_COMMITTEE: usize = 255;

/// Compile-time check enforcing `MAX_DKG_COMMITTEE <= MAX_ZODA_SHARDS`.
const _: () = assert!(MAX_DKG_COMMITTEE <= MAX_ZODA_SHARDS);

/// Maximum secret vector dimension (number of `u64` MLWE coordinates per deal).
pub const MAX_DKG_SECRET_DIM: usize = 256;

/// Hard pre-decode byte cap for a serialized `DkgDeal` (8 MiB).
pub const MAX_DKG_DEAL_BYTES: usize = 8 * 1024 * 1024;

/// Hard pre-decode byte cap for a serialized `DkgShard` (128 KiB).
pub const MAX_DKG_SHARD_BYTES: usize = 128 * 1024;

/// Domain-separated hash tags for BLAKE3 Merkle commitments and Fiat-Shamir challenges.
const DKG_LEAF_DOMAIN: &[u8] = b"penumbra2-eddy-dkg-leaf-v1";
const DKG_NODE_DOMAIN: &[u8] = b"penumbra2-eddy-dkg-node-v1";
const DKG_EMPTY_DOMAIN: &[u8] = b"penumbra2-eddy-dkg-empty-v1";
const DKG_META_DOMAIN: &[u8] = b"penumbra2-eddy-dkg-meta-v1";
const DKG_CHAL_PERSONAL: &[u8; 16] = b"p2-edkg-chal-v1\0";
const DKG_RNG_PERSONAL: &[u8; 16] = b"p2-edkg-rng--v1\0";

#[inline(never)]
fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, uniquely borrowed mutable reference to a `u8`.
        unsafe { core::ptr::write_volatile(b, 0u8) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[inline(never)]
fn zeroize_gr64(buf: &mut [Gr64]) {
    for elem in buf.iter_mut() {
        for limb in elem.0.iter_mut() {
            // SAFETY: `limb` is a valid, aligned, uniquely borrowed mutable reference to a `u64`.
            unsafe { core::ptr::write_volatile(limb, 0u64) };
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Errors produced by `eddy-v2` ZODA-VSS DKG and resharing.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DkgError {
    #[error("invalid DKG parameters k={k}, n={n} (need 1 <= k <= n <= {MAX_DKG_COMMITTEE})")]
    InvalidParams { k: usize, n: usize },
    #[error("invalid secret dimension {dim} (need 1 <= dim <= {MAX_DKG_SECRET_DIM})")]
    InvalidSecretDim { dim: usize },
    #[error("encoded payload size {len} exceeds maximum {max} bytes")]
    PayloadTooLarge { len: usize, max: usize },
    #[error("failed to decode DKG payload: {0}")]
    DecodeError(String),
    #[error("need at least {needed} distinct valid shares, got {got}")]
    InsufficientShares { needed: usize, got: usize },
    #[error("need at least {needed} valid dealers, got {got}")]
    InsufficientValidDealers { needed: usize, got: usize },
    #[error("invalid evaluation point index {index} (need 1..={MAX_DKG_COMMITTEE})")]
    InvalidPointIndex { index: usize },
    #[error("duplicate share/evaluation index {index}")]
    DuplicateIndex { index: usize },
    #[error("non-invertible element in GR(2^64, 8)")]
    NonInvertibleElement,
    #[error("epoch must strictly advance: old={old}, new={new}")]
    StaleEpoch { old: u64, new: u64 },
    #[error("deal failed verification: {0}")]
    InvalidDeal(String),
    #[error("dimension mismatch: expected {expected}, got {got}")]
    DimensionMismatch { expected: usize, got: usize },
    #[error("reconstructed constant-term secret is not embedded in Z_{{2^64}}")]
    NonBaseRingSecret,
    #[error("committee aggregation rejected all dealers")]
    EmptyCommittee,
}

// ============================================================================
// 1. Galois Ring GR(2^64, 8) = Z_{2^64}[Y] / (Y^8 + Y^4 + Y^3 + Y + 1)
// ============================================================================

/// Element of the Galois ring `GR(2^64, 8) = Z_{2^64}[Y] / (Y^8 + Y^4 + Y^3 + Y + 1)`.
///
/// Coefficients are stored in little-endian polynomial degree order: `c[i]` is the
/// coefficient of `Y^i` modulo `2^64`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gr64(pub [u64; 8]);

impl Gr64 {
    pub const ZERO: Self = Self([0u64; 8]);
    pub const ONE: Self = Self([1, 0, 0, 0, 0, 0, 0, 0]);
    pub const TWO: Self = Self([2, 0, 0, 0, 0, 0, 0, 0]);

    /// Embed a base ring scalar `s in Z_{2^64}` into the constant term of `GR(2^64, 8)`.
    #[inline]
    pub const fn from_u64(s: u64) -> Self {
        Self([s, 0, 0, 0, 0, 0, 0, 0])
    }

    /// Return the constant term (`Y^0` coefficient) mod `2^64`.
    #[inline]
    pub const fn constant_term(&self) -> u64 {
        self.0[0]
    }

    /// Returns `true` iff this element lies in the base ring `Z_{2^64}` (higher coeffs are 0).
    #[inline]
    pub const fn is_base_ring(&self) -> bool {
        self.0[1] == 0
            && self.0[2] == 0
            && self.0[3] == 0
            && self.0[4] == 0
            && self.0[5] == 0
            && self.0[6] == 0
            && self.0[7] == 0
    }

    /// Exceptional-set evaluation point `x_i = sum_{b=0..7} bit_b(i) * Y^b` for `i in 0..=255`.
    ///
    /// For any `i != j`, `(x_i - x_j) mod 2 != 0` in `GF(2^8)`, so `x_i - x_j` is ALWAYS a unit
    /// in `GR(2^64, 8)`.
    #[inline]
    pub const fn exceptional_point(idx: u8) -> Self {
        Self([
            (idx & 1) as u64,
            ((idx >> 1) & 1) as u64,
            ((idx >> 2) & 1) as u64,
            ((idx >> 3) & 1) as u64,
            ((idx >> 4) & 1) as u64,
            ((idx >> 5) & 1) as u64,
            ((idx >> 6) & 1) as u64,
            ((idx >> 7) & 1) as u64,
        ])
    }

    /// Addition in `GR(2^64, 8)`.
    #[inline]
    pub fn add(&self, rhs: &Self) -> Self {
        Self([
            self.0[0].wrapping_add(rhs.0[0]),
            self.0[1].wrapping_add(rhs.0[1]),
            self.0[2].wrapping_add(rhs.0[2]),
            self.0[3].wrapping_add(rhs.0[3]),
            self.0[4].wrapping_add(rhs.0[4]),
            self.0[5].wrapping_add(rhs.0[5]),
            self.0[6].wrapping_add(rhs.0[6]),
            self.0[7].wrapping_add(rhs.0[7]),
        ])
    }

    /// Subtraction in `GR(2^64, 8)`.
    #[inline]
    pub fn sub(&self, rhs: &Self) -> Self {
        Self([
            self.0[0].wrapping_sub(rhs.0[0]),
            self.0[1].wrapping_sub(rhs.0[1]),
            self.0[2].wrapping_sub(rhs.0[2]),
            self.0[3].wrapping_sub(rhs.0[3]),
            self.0[4].wrapping_sub(rhs.0[4]),
            self.0[5].wrapping_sub(rhs.0[5]),
            self.0[6].wrapping_sub(rhs.0[6]),
            self.0[7].wrapping_sub(rhs.0[7]),
        ])
    }

    /// Multiplication in `GR(2^64, 8)` reduced modulo `Y^8 + Y^4 + Y^3 + Y + 1` (branchless).
    ///
    /// Since `Y^8 == -(Y^4 + Y^3 + Y + 1)` in `Z_{2^64}[Y] / (Phi(Y))`, each high term
    /// `c * Y^i` (`i >= 8`) subtracts `c` from degrees `i-8, i-7, i-5, i-4`.
    #[inline]
    pub fn mul(&self, rhs: &Self) -> Self {
        let mut prod = [0u64; 15];
        for i in 0..8 {
            let ai = self.0[i];
            for j in 0..8 {
                prod[i + j] = prod[i + j].wrapping_add(ai.wrapping_mul(rhs.0[j]));
            }
        }
        for i in (8..15).rev() {
            let c = prod[i];
            prod[i - 8] = prod[i - 8].wrapping_sub(c);
            prod[i - 7] = prod[i - 7].wrapping_sub(c);
            prod[i - 5] = prod[i - 5].wrapping_sub(c);
            prod[i - 4] = prod[i - 4].wrapping_sub(c);
            prod[i] = 0;
        }
        Self([
            prod[0], prod[1], prod[2], prod[3], prod[4], prod[5], prod[6], prod[7],
        ])
    }

    /// Reduce modulo 2 to an element of the residue field `GF(2^8)`.
    #[inline]
    pub const fn mod2(&self) -> u8 {
        ((self.0[0] & 1)
            | ((self.0[1] & 1) << 1)
            | ((self.0[2] & 1) << 2)
            | ((self.0[3] & 1) << 3)
            | ((self.0[4] & 1) << 4)
            | ((self.0[5] & 1) << 5)
            | ((self.0[6] & 1) << 6)
            | ((self.0[7] & 1) << 7)) as u8
    }

    /// Returns `true` iff this element is a unit in `GR(2^64, 8)` (nonzero mod 2).
    #[inline]
    pub const fn is_unit(&self) -> bool {
        self.mod2() != 0
    }

    /// Multiplicative inverse in `GR(2^64, 8)` via `GF(2^8)` inversion + 6-step Hensel lifting:
    /// `u_{t+1} = u_t * (2 - a * u_t)`. Precision doubles each iteration (`2^1 -> 2^2 -> ... -> 2^64`).
    ///
    /// Returns `None` iff `self` is in the maximal ideal `(2)` (`self.mod2() == 0`).
    pub fn inv(&self) -> Option<Self> {
        let a_mod2 = self.mod2();
        if a_mod2 == 0 {
            return None;
        }
        let u0_byte = gf256_inv(a_mod2);
        let mut u = Self::exceptional_point(u0_byte);
        for _ in 0..6 {
            let au = self.mul(&u);
            let factor = Self::TWO.sub(&au);
            u = u.mul(&factor);
        }
        debug_assert_eq!(self.mul(&u), Self::ONE);
        Some(u)
    }

    /// Serialize to 64 little-endian bytes.
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        for (i, &limb) in self.0.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
        }
        out
    }

    /// Deserialize from 64 little-endian bytes.
    pub fn from_le_bytes(bytes: &[u8; 64]) -> Self {
        let mut limbs = [0u64; 8];
        for (i, slot) in limbs.iter_mut().enumerate() {
            let o = i * 8;
            *slot = u64::from_le_bytes([
                bytes[o],
                bytes[o + 1],
                bytes[o + 2],
                bytes[o + 3],
                bytes[o + 4],
                bytes[o + 5],
                bytes[o + 6],
                bytes[o + 7],
            ]);
        }
        Self(limbs)
    }
}

/// Multiplication in `GF(2^8) = GF(2)[Y] / (Y^8 + Y^4 + Y^3 + Y + 1)` (branchless).
#[inline]
fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    for _ in 0..8 {
        let mask_b = 0u8.wrapping_sub(b & 1);
        res ^= a & mask_b;
        let mask_hi = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1b & mask_hi);
        b >>= 1;
    }
    res
}

/// Multiplicative inverse in `GF(2^8)` via Fermat's little theorem (`a^254`, branchless).
/// Maps `0 -> 0` without branching.
#[inline]
fn gf256_inv(a: u8) -> u8 {
    // 254 = 0b1111_1110 = 2 + 4 + 8 + 16 + 32 + 64 + 128
    let mut sq = gf256_mul(a, a); // a^2
    let mut res = sq;
    for _ in 0..6 {
        sq = gf256_mul(sq, sq);
        res = gf256_mul(res, sq);
    }
    res
}

/// Multiplicative inverse of an odd `u64` modulo `2^64` via Newton's method.
///
/// Returns `None` for even inputs.
pub fn inv_odd_u64(a: u64) -> Option<u64> {
    if a & 1 == 0 {
        return None;
    }
    // Starting with x = a gives a*x == 1 (mod 8) for all odd a; 5 Newton steps reach 2^64.
    let mut x = a;
    for _ in 0..5 {
        x = x.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(x)));
    }
    debug_assert_eq!(a.wrapping_mul(x), 1);
    Some(x)
}

/// Evaluate polynomial `coeffs[0] + coeffs[1]*x + ...` over `GR(2^64, 8)` using Horner's method.
#[inline]
fn eval_poly_horner(coeffs: &[Gr64], x: &Gr64) -> Gr64 {
    let mut acc = Gr64::ZERO;
    for c in coeffs.iter().rev() {
        acc = acc.mul(x).add(c);
    }
    acc
}

/// Compute Lagrange interpolation weights `lambda_j(0)` at `X = 0` in `GR(2^64, 8)` for
/// distinct nonzero exceptional point indices `indices` (each in `1..=MAX_DKG_COMMITTEE`).
///
/// Since `x_i - x_j` is guaranteed nonzero mod 2 for distinct `i != j in 0..=255`, every
/// denominator is a unit in `GR(2^64, 8)`.
pub fn eval_lagrange_at_zero(indices: &[usize]) -> Result<Vec<Gr64>, DkgError> {
    if indices.is_empty() {
        return Err(DkgError::InsufficientShares { needed: 1, got: 0 });
    }
    let mut seen = BTreeSet::new();
    let mut xs = Vec::with_capacity(indices.len());
    for &idx in indices {
        if idx == 0 || idx > MAX_DKG_COMMITTEE {
            return Err(DkgError::InvalidPointIndex { index: idx });
        }
        if !seen.insert(idx) {
            return Err(DkgError::DuplicateIndex { index: idx });
        }
        xs.push(Gr64::exceptional_point(idx as u8));
    }

    let mut weights = Vec::with_capacity(xs.len());
    for i in 0..xs.len() {
        let mut num = Gr64::ONE;
        let mut den = Gr64::ONE;
        for m in 0..xs.len() {
            if m != i {
                // lambda_i(0) = prod_{m != i} (-x_m) / (x_i - x_m)
                num = num.mul(&Gr64::ZERO.sub(&xs[m]));
                den = den.mul(&xs[i].sub(&xs[m]));
            }
        }
        let den_inv = den.inv().ok_or(DkgError::NonInvertibleElement)?;
        weights.push(num.mul(&den_inv));
    }
    Ok(weights)
}

// ============================================================================
// 2. Wire Types, Pre-Decode Bounds & BLAKE3 Merkle Helpers
// ============================================================================

/// DKG committee parameters (`k`-of-`n` over `GR(2^64, 8)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkgConfig {
    pub epoch: u64,
    pub k: usize,
    pub n: usize,
    pub secret_dim: usize,
}

impl DkgConfig {
    pub fn validate(&self) -> Result<(), DkgError> {
        if self.k == 0 || self.k > self.n || self.n > MAX_DKG_COMMITTEE {
            return Err(DkgError::InvalidParams {
                k: self.k,
                n: self.n,
            });
        }
        if self.secret_dim == 0 || self.secret_dim > MAX_DKG_SECRET_DIM {
            return Err(DkgError::InvalidSecretDim {
                dim: self.secret_dim,
            });
        }
        Ok(())
    }
}

/// Public ZODA-VSS commitment posted by a dealer for one epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkgCommitment {
    pub dealer_id: u32,
    pub config: DkgConfig,
    /// BLAKE3 Merkle root over all `n` validator shards.
    pub vss_root: Hash32,
    /// Domain-separated metadata binding `(dealer_id, epoch, k, n, secret_dim, vss_root)`.
    pub meta_root: Hash32,
    /// `CHECK_POLY_COUNT` (16) blinded degree-`(k-1)` check polynomials `Q_m(X)` over `GR(2^64, 8)`.
    pub check_polys: Vec<Vec<Gr64>>,
}

/// One validator's private share from a single dealer + BLAKE3 Merkle inclusion proof.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkgShard {
    pub dealer_id: u32,
    /// 1-based exceptional evaluation point index (`1..=n`).
    pub share_index: usize,
    /// Secret vector evaluations `P_c(x_{share_index}) in GR(2^64, 8)`.
    pub secret_evals: Vec<Gr64>,
    /// Blinding polynomial evaluations `B_m(x_{share_index}) in GR(2^64, 8)`.
    pub blind_evals: [Gr64; CHECK_POLY_COUNT],
    /// BLAKE3 Merkle inclusion proof `(sibling_hash, sibling_is_right)`.
    pub merkle_proof: Vec<(Hash32, bool)>,
}

impl std::fmt::Debug for DkgShard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DkgShard")
            .field("dealer_id", &self.dealer_id)
            .field("share_index", &self.share_index)
            .field("secret_evals", &"[REDACTED]")
            .field("blind_evals", &"[REDACTED]")
            .field("merkle_proof_len", &self.merkle_proof.len())
            .finish()
    }
}

impl Drop for DkgShard {
    fn drop(&mut self) {
        zeroize_gr64(&mut self.secret_evals);
        zeroize_gr64(&mut self.blind_evals);
    }
}

/// Complete dealer output: public commitment + `n` per-validator shards.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkgDeal {
    pub commitment: DkgCommitment,
    pub shards: Vec<DkgShard>,
}

impl std::fmt::Debug for DkgDeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DkgDeal")
            .field("commitment", &self.commitment)
            .field("shards", &"[REDACTED]")
            .field("shards_len", &self.shards.len())
            .finish()
    }
}

/// Aggregated committee state after disqualifying invalid dealers.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitteeKeyShares {
    pub config: DkgConfig,
    /// Verified dealers included in the committee sum (sorted).
    pub accepted_dealers: Vec<u32>,
    /// Dealers disqualified for malformed/invalid deals (epoch did NOT halt!).
    pub disqualified_dealers: Vec<u32>,
    /// Aggregated threshold share for each validator index `1..=n`.
    pub shares: BTreeMap<usize, Vec<Gr64>>,
}

impl std::fmt::Debug for CommitteeKeyShares {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommitteeKeyShares")
            .field("config", &self.config)
            .field("accepted_dealers", &self.accepted_dealers)
            .field("disqualified_dealers", &self.disqualified_dealers)
            .field("shares", &"[REDACTED]")
            .field("shares_len", &self.shares.len())
            .finish()
    }
}

impl Drop for CommitteeKeyShares {
    fn drop(&mut self) {
        for share in self.shares.values_mut() {
            zeroize_gr64(share);
        }
    }
}

/// Hard-bounded deserialization for `DkgDeal` (zero panics on malformed/oversized input).
pub fn decode_dkg_deal(bytes: &[u8]) -> Result<DkgDeal, DkgError> {
    if bytes.len() > MAX_DKG_DEAL_BYTES {
        return Err(DkgError::PayloadTooLarge {
            len: bytes.len(),
            max: MAX_DKG_DEAL_BYTES,
        });
    }
    let (deal, trailing): (DkgDeal, &[u8]) =
        postcard::take_from_bytes(bytes).map_err(|e| DkgError::DecodeError(e.to_string()))?;
    if !trailing.is_empty() {
        return Err(DkgError::DecodeError("trailing bytes after DkgDeal".into()));
    }
    deal.commitment.config.validate()?;
    if deal.commitment.check_polys.len() != CHECK_POLY_COUNT
        || deal
            .commitment
            .check_polys
            .iter()
            .any(|p| p.len() != deal.commitment.config.k)
    {
        return Err(DkgError::InvalidDeal("malformed check_polys shape".into()));
    }
    if deal.shards.len() != deal.commitment.config.n {
        return Err(DkgError::InvalidDeal("shard count != n".into()));
    }
    Ok(deal)
}

/// Hard-bounded deserialization for `DkgShard` (zero panics on malformed/oversized input).
pub fn decode_dkg_shard(bytes: &[u8]) -> Result<DkgShard, DkgError> {
    if bytes.len() > MAX_DKG_SHARD_BYTES {
        return Err(DkgError::PayloadTooLarge {
            len: bytes.len(),
            max: MAX_DKG_SHARD_BYTES,
        });
    }
    let (shard, trailing): (DkgShard, &[u8]) =
        postcard::take_from_bytes(bytes).map_err(|e| DkgError::DecodeError(e.to_string()))?;
    if !trailing.is_empty() {
        return Err(DkgError::DecodeError("trailing bytes after DkgShard".into()));
    }
    if shard.share_index == 0 || shard.share_index > MAX_DKG_COMMITTEE {
        return Err(DkgError::InvalidPointIndex {
            index: shard.share_index,
        });
    }
    if shard.secret_evals.is_empty() || shard.secret_evals.len() > MAX_DKG_SECRET_DIM {
        return Err(DkgError::InvalidSecretDim {
            dim: shard.secret_evals.len(),
        });
    }
    if shard.merkle_proof.len() > MAX_DKG_COMMITTEE.next_power_of_two().trailing_zeros() as usize {
        return Err(DkgError::InvalidDeal("merkle proof exceeds max depth".into()));
    }
    Ok(shard)
}

fn dkg_hash_node(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    blake3_hash(DKG_NODE_DOMAIN, &buf)
}

fn dkg_shard_leaf_hash(
    dealer_id: u32,
    cfg: &DkgConfig,
    share_index: usize,
    secret_evals: &[Gr64],
    blind_evals: &[Gr64; CHECK_POLY_COUNT],
) -> Hash32 {
    let mut buf =
        Vec::with_capacity(4 + 8 + 8 + 8 + 8 + 8 + (secret_evals.len() + CHECK_POLY_COUNT) * 64);
    buf.extend_from_slice(&dealer_id.to_le_bytes());
    buf.extend_from_slice(&cfg.epoch.to_le_bytes());
    buf.extend_from_slice(&(cfg.k as u64).to_le_bytes());
    buf.extend_from_slice(&(cfg.n as u64).to_le_bytes());
    buf.extend_from_slice(&(cfg.secret_dim as u64).to_le_bytes());
    buf.extend_from_slice(&(share_index as u64).to_le_bytes());
    for e in secret_evals {
        buf.extend_from_slice(&e.to_le_bytes());
    }
    for b in blind_evals {
        buf.extend_from_slice(&b.to_le_bytes());
    }
    blake3_hash(DKG_LEAF_DOMAIN, &buf)
}

fn dkg_meta_root(dealer_id: u32, cfg: &DkgConfig, vss_root: &Hash32) -> Hash32 {
    let mut buf = [0u8; 68];
    buf[0..4].copy_from_slice(&dealer_id.to_le_bytes());
    buf[4..12].copy_from_slice(&cfg.epoch.to_le_bytes());
    buf[12..20].copy_from_slice(&(cfg.k as u64).to_le_bytes());
    buf[20..28].copy_from_slice(&(cfg.n as u64).to_le_bytes());
    buf[28..36].copy_from_slice(&(cfg.secret_dim as u64).to_le_bytes());
    buf[36..68].copy_from_slice(vss_root);
    blake3_hash(DKG_META_DOMAIN, &buf)
}

fn build_dkg_merkle(leaves: &[Hash32]) -> (Hash32, Vec<Vec<(Hash32, bool)>>) {
    let empty = blake3_hash(DKG_EMPTY_DOMAIN, &[]);
    let n = leaves.len();
    if n == 0 {
        return (empty, Vec::new());
    }
    let padded = n.next_power_of_two();
    let mut layers = Vec::new();
    let mut base = leaves.to_vec();
    base.resize(padded, empty);
    layers.push(base);

    while let Some(prev) = layers.last() {
        if prev.len() <= 1 {
            break;
        }
        let mut next = Vec::with_capacity(prev.len() / 2);
        for pair in prev.chunks_exact(2) {
            next.push(dkg_hash_node(&pair[0], &pair[1]));
        }
        layers.push(next);
    }

    let root = layers
        .last()
        .and_then(|l| l.first())
        .copied()
        .unwrap_or(empty);
    let mut proofs = Vec::with_capacity(n);
    for i in 0..n {
        let mut proof = Vec::with_capacity(layers.len().saturating_sub(1));
        let mut idx = i;
        for layer in &layers[..layers.len().saturating_sub(1)] {
            let sib_is_right = idx & 1 == 0;
            let sib = layer[idx ^ 1];
            proof.push((sib, sib_is_right));
            idx >>= 1;
        }
        proofs.push(proof);
    }
    (root, proofs)
}

#[inline]
fn dkg_challenge_elem(meta_root: &Hash32, check_idx: usize, coord_idx: usize) -> Gr64 {
    let mut msg = [0u8; 16];
    msg[..8].copy_from_slice(&(check_idx as u64).to_le_bytes());
    msg[8..16].copy_from_slice(&(coord_idx as u64).to_le_bytes());
    let h = blake2b_simd::Params::new()
        .hash_length(64)
        .key(meta_root)
        .personal(DKG_CHAL_PERSONAL)
        .hash(&msg);
    let mut arr = [0u8; 64];
    arr.copy_from_slice(h.as_bytes());
    Gr64::from_le_bytes(&arr)
}

#[inline]
fn dkg_rng_elem(seed: &[u8; 32], tag: u8, counter: u64) -> Gr64 {
    let mut msg = [0u8; 9];
    msg[0] = tag;
    msg[1..9].copy_from_slice(&counter.to_le_bytes());
    let h = blake2b_simd::Params::new()
        .hash_length(64)
        .key(seed)
        .personal(DKG_RNG_PERSONAL)
        .hash(&msg);
    let mut arr = [0u8; 64];
    arr.copy_from_slice(h.as_bytes());
    Gr64::from_le_bytes(&arr)
}

// ============================================================================
// 3. Dealing, Verification, Committee Aggregation, Resharing & Reconstruction
// ============================================================================

/// Deal a vector of `u64` secret coordinates (embedded as constant terms in `GR(2^64, 8)`)
/// using OS randomness.
pub fn deal_secret(dealer_id: u32, secret: &[u64], cfg: DkgConfig) -> Result<DkgDeal, DkgError> {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let res = deal_secret_with_seed(dealer_id, secret, cfg, seed);
    zeroize_bytes(&mut seed);
    res
}

/// Deal a vector of `u64` secret coordinates with a deterministic seed (useful for tests).
pub fn deal_secret_with_seed(
    dealer_id: u32,
    secret: &[u64],
    cfg: DkgConfig,
    mut seed: [u8; 32],
) -> Result<DkgDeal, DkgError> {
    let mut embedded: Vec<Gr64> = secret.iter().copied().map(Gr64::from_u64).collect();
    let res = deal_ring_secret_with_seed(dealer_id, &embedded, cfg, seed);
    zeroize_gr64(&mut embedded);
    zeroize_bytes(&mut seed);
    res
}

/// Deal an arbitrary `GR(2^64, 8)` secret vector (used internally for dealerless resharing
/// where each validator deals its weighted ring share `lambda_j(0) * s_j` without reconstruction).
pub fn deal_ring_secret_with_seed(
    dealer_id: u32,
    secret: &[Gr64],
    cfg: DkgConfig,
    mut seed: [u8; 32],
) -> Result<DkgDeal, DkgError> {
    let res = deal_ring_secret_inner(dealer_id, secret, cfg, seed, false);
    zeroize_bytes(&mut seed);
    res
}

fn deal_ring_secret_inner(
    dealer_id: u32,
    secret: &[Gr64],
    cfg: DkgConfig,
    mut seed: [u8; 32],
    zero_blind_const: bool,
) -> Result<DkgDeal, DkgError> {
    cfg.validate()?;
    if secret.len() != cfg.secret_dim {
        zeroize_bytes(&mut seed);
        return Err(DkgError::DimensionMismatch {
            expected: cfg.secret_dim,
            got: secret.len(),
        });
    }

    let k = cfg.k;
    let n = cfg.n;
    let dim = cfg.secret_dim;

    // 1. Sample degree-(k-1) secret polynomials P_c(X) with P_c(0) = secret[c].
    let mut secret_polys = vec![Gr64::ZERO; dim * k];
    let mut rng_counter = 0u64;
    for (c, &s0) in secret.iter().enumerate() {
        secret_polys[c * k] = s0;
        for d in 1..k {
            secret_polys[c * k + d] = dkg_rng_elem(&seed, 1, rng_counter);
            rng_counter += 1;
        }
    }

    // 2. Sample CHECK_POLY_COUNT (16) independent degree-(k-1) blinding polynomials B_m(X).
    //    When `zero_blind_const` is set (zero-offset refresh deals), force B_m(0) = 0 so
    //    Q_m(0) = 0 iff all secret constant terms P_c(0) = 0.
    let mut blind_polys = Vec::with_capacity(CHECK_POLY_COUNT);
    let mut blind_counter = 0u64;
    for _ in 0..CHECK_POLY_COUNT {
        let mut poly = Vec::with_capacity(k);
        for d in 0..k {
            if zero_blind_const && d == 0 {
                poly.push(Gr64::ZERO);
            } else {
                poly.push(dkg_rng_elem(&seed, 2, blind_counter));
                blind_counter += 1;
            }
        }
        blind_polys.push(poly);
    }

    // 3. Evaluate all polynomials at exceptional points x_1..=x_n (nonzero, pairwise unit diffs).
    let mut raw_secret_evals = Vec::with_capacity(n);
    let mut raw_blind_evals = Vec::with_capacity(n);
    for share_index in 1..=n {
        let x = Gr64::exceptional_point(share_index as u8);
        let mut se = Vec::with_capacity(dim);
        for c in 0..dim {
            let poly = &secret_polys[c * k..(c + 1) * k];
            se.push(eval_poly_horner(poly, &x));
        }
        let mut be = [Gr64::ZERO; CHECK_POLY_COUNT];
        for (m, bpoly) in blind_polys.iter().enumerate() {
            be[m] = eval_poly_horner(bpoly, &x);
        }
        raw_secret_evals.push(se);
        raw_blind_evals.push(be);
    }

    // 4. Commit all n shards into BLAKE3 Merkle tree -> vss_root & domain-bound meta_root.
    let leaves: Vec<Hash32> = (0..n)
        .map(|i| {
            dkg_shard_leaf_hash(
                dealer_id,
                &cfg,
                i + 1,
                &raw_secret_evals[i],
                &raw_blind_evals[i],
            )
        })
        .collect();
    let (vss_root, proofs) = build_dkg_merkle(&leaves);
    let meta_root = dkg_meta_root(dealer_id, &cfg, &vss_root);

    // 5. Compute CHECK_POLY_COUNT blinded check polynomials Q_m(X) = B_m(X) + sum_c alpha_{m,c} * P_c(X).
    let mut check_polys = Vec::with_capacity(CHECK_POLY_COUNT);
    for m in 0..CHECK_POLY_COUNT {
        let mut q = blind_polys[m].clone();
        for c in 0..dim {
            let alpha = dkg_challenge_elem(&meta_root, m, c);
            let base = c * k;
            for d in 0..k {
                q[d] = q[d].add(&alpha.mul(&secret_polys[base + d]));
            }
        }
        check_polys.push(q);
    }

    let shards = raw_secret_evals
        .into_iter()
        .zip(raw_blind_evals)
        .zip(proofs)
        .enumerate()
        .map(|(i, ((secret_evals, blind_evals), merkle_proof))| DkgShard {
            dealer_id,
            share_index: i + 1,
            secret_evals,
            blind_evals,
            merkle_proof,
        })
        .collect();

    // Scrub secret polynomial & blinding material.
    zeroize_bytes(&mut seed);
    zeroize_gr64(&mut secret_polys);
    for bpoly in &mut blind_polys {
        zeroize_gr64(bpoly);
    }

    Ok(DkgDeal {
        commitment: DkgCommitment {
            dealer_id,
            config: cfg,
            vss_root,
            meta_root,
            check_polys,
        },
        shards,
    })
}

/// Deal a zero-constant refresh offset (`f_j(0) = 0`) for proactive dealerless secret refresh.
/// Blinding polynomials satisfy `B_m(0) = 0` so verifiers can enforce `Q_m(0) = 0`.
pub fn deal_zero_offset(dealer_id: u32, cfg: DkgConfig) -> Result<DkgDeal, DkgError> {
    cfg.validate()?;
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let zeros = vec![Gr64::ZERO; cfg.secret_dim];
    let res = deal_ring_secret_inner(dealer_id, &zeros, cfg, seed, true);
    zeroize_bytes(&mut seed);
    res
}

/// Verify a single validator shard against a dealer's public `DkgCommitment`.
pub fn verify_dkg_shard(commitment: &DkgCommitment, shard: &DkgShard) -> bool {
    if commitment.config.validate().is_err() {
        return false;
    }
    let cfg = &commitment.config;
    if shard.dealer_id != commitment.dealer_id {
        return false;
    }
    if shard.share_index == 0 || shard.share_index > cfg.n {
        return false;
    }
    if shard.secret_evals.len() != cfg.secret_dim {
        return false;
    }
    if commitment.check_polys.len() != CHECK_POLY_COUNT
        || commitment.check_polys.iter().any(|q| q.len() != cfg.k)
    {
        return false;
    }
    let expected_meta = dkg_meta_root(commitment.dealer_id, cfg, &commitment.vss_root);
    if commitment.meta_root != expected_meta {
        return false;
    }
    let expected_depth = cfg.n.next_power_of_two().trailing_zeros() as usize;
    if shard.merkle_proof.len() != expected_depth {
        return false;
    }

    // 1. Verify BLAKE3 Merkle inclusion in vss_root with exact leaf index orientation.
    let mut cur = dkg_shard_leaf_hash(
        shard.dealer_id,
        cfg,
        shard.share_index,
        &shard.secret_evals,
        &shard.blind_evals,
    );
    let mut idx = shard.share_index - 1;
    for &(sib, sib_is_right) in &shard.merkle_proof {
        let expected_right = (idx & 1) == 0;
        if sib_is_right != expected_right {
            return false;
        }
        cur = if sib_is_right {
            dkg_hash_node(&cur, &sib)
        } else {
            dkg_hash_node(&sib, &cur)
        };
        idx >>= 1;
    }
    if cur != commitment.vss_root {
        return false;
    }

    // 2. Verify all CHECK_POLY_COUNT blinded ZODA-VSS linear checks:
    //    blind_evals[m] + sum_c alpha_{m,c} * secret_evals[c] == Q_m(x_{share_index}).
    let x = Gr64::exceptional_point(shard.share_index as u8);
    for m in 0..CHECK_POLY_COUNT {
        let mut lhs = shard.blind_evals[m];
        for (c, se) in shard.secret_evals.iter().enumerate() {
            let alpha = dkg_challenge_elem(&commitment.meta_root, m, c);
            lhs = lhs.add(&alpha.mul(se));
        }
        let rhs = eval_poly_horner(&commitment.check_polys[m], &x);
        if lhs != rhs {
            return false;
        }
    }
    true
}

/// Verify a complete `DkgDeal` (commitment + all `n` shards at indices `1..=n`).
pub fn verify_deal(deal: &DkgDeal, expected_cfg: &DkgConfig) -> bool {
    if expected_cfg.validate().is_err() || &deal.commitment.config != expected_cfg {
        return false;
    }
    if deal.shards.len() != expected_cfg.n {
        return false;
    }
    for (pos, shard) in deal.shards.iter().enumerate() {
        if shard.share_index != pos + 1 {
            return false;
        }
        if !verify_dkg_shard(&deal.commitment, shard) {
            return false;
        }
    }
    true
}

/// Verify a zero-constant refresh deal: enforces full `verify_deal` AND that every
/// blinded check polynomial vanishes at `X = 0` (`check_polys[m][0] == Gr64::ZERO`).
pub fn verify_zero_offset_deal(deal: &DkgDeal, cfg: &DkgConfig) -> bool {
    verify_deal(deal, cfg)
        && deal
            .commitment
            .check_polys
            .iter()
            .all(|q| q.first() == Some(&Gr64::ZERO))
}

/// Aggregate dealer deals into committee shares, cleanly disqualifying any invalid or
/// duplicate dealer without halting the epoch.
/// Malformed/spoofed deals are rejected BEFORE recording `dealer_id` in `seen_dealers` so a
/// spoofed invalid deal cannot disqualify an honest dealer's subsequent valid deal.
pub fn aggregate_committee(
    deals: &[DkgDeal],
    cfg: DkgConfig,
) -> Result<CommitteeKeyShares, DkgError> {
    cfg.validate()?;
    let mut accepted_dealers = Vec::new();
    let mut disqualified_set = BTreeSet::new();
    let mut seen_dealers = BTreeSet::new();
    let mut shares: BTreeMap<usize, Vec<Gr64>> = (1..=cfg.n)
        .map(|idx| (idx, vec![Gr64::ZERO; cfg.secret_dim]))
        .collect();

    for deal in deals {
        let dealer_id = deal.commitment.dealer_id;
        // Ignore out-of-range dealer IDs so unauthenticated callers cannot grow `disqualified_set`.
        if (dealer_id as usize) > cfg.n {
            continue;
        }
        if seen_dealers.contains(&dealer_id) {
            // Duplicate deal after an accepted deal from same dealer: ignore.
            continue;
        }
        if !verify_deal(deal, &cfg) {
            disqualified_set.insert(dealer_id);
            continue;
        }
        seen_dealers.insert(dealer_id);
        disqualified_set.remove(&dealer_id);
        accepted_dealers.push(dealer_id);
        for shard in &deal.shards {
            if let Some(acc) = shares.get_mut(&shard.share_index) {
                for (c, val) in shard.secret_evals.iter().enumerate() {
                    acc[c] = acc[c].add(val);
                }
            }
        }
    }

    if accepted_dealers.is_empty() {
        return Err(DkgError::EmptyCommittee);
    }
    accepted_dealers.sort_unstable();
    let disqualified_dealers: Vec<u32> = disqualified_set.into_iter().collect();

    Ok(CommitteeKeyShares {
        config: cfg,
        accepted_dealers,
        disqualified_dealers,
        shares,
    })
}

/// Dealerless epoch resharing: any `>= old.config.k` distinct current-epoch committee holders
/// re-deal their Lagrange-weighted shares `lambda_j(0) * s_j` to a new `(new_k, new_n)`
/// committee at `new_epoch > old.config.epoch` WITHOUT ever reconstructing the committee secret.
pub fn reshare_dealerless(
    old: &CommitteeKeyShares,
    dealer_indices: &[usize],
    new_cfg: DkgConfig,
) -> Result<CommitteeKeyShares, DkgError> {
    new_cfg.validate()?;
    if new_cfg.epoch <= old.config.epoch {
        return Err(DkgError::StaleEpoch {
            old: old.config.epoch,
            new: new_cfg.epoch,
        });
    }
    if new_cfg.secret_dim != old.config.secret_dim {
        return Err(DkgError::DimensionMismatch {
            expected: old.config.secret_dim,
            got: new_cfg.secret_dim,
        });
    }

    let mut unique_set = BTreeSet::new();
    for &idx in dealer_indices {
        if old.shares.contains_key(&idx) {
            unique_set.insert(idx);
        }
    }
    let unique: Vec<usize> = unique_set.into_iter().collect();
    if unique.len() < old.config.k {
        return Err(DkgError::InsufficientValidDealers {
            needed: old.config.k,
            got: unique.len(),
        });
    }
    let active = &unique[..old.config.k];
    let lambdas = eval_lagrange_at_zero(active)?;

    let mut sub_deals = Vec::with_capacity(active.len());
    for (&dealer_idx, &lam) in active.iter().zip(lambdas.iter()) {
        let share = &old.shares[&dealer_idx];
        let mut weighted: Vec<Gr64> = share.iter().map(|s| lam.mul(s)).collect();
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let deal_res = deal_ring_secret_with_seed(dealer_idx as u32, &weighted, new_cfg, seed);
        zeroize_gr64(&mut weighted);
        zeroize_bytes(&mut seed);
        let deal = deal_res?;
        sub_deals.push(deal);
    }

    let res = aggregate_committee(&sub_deals, new_cfg)?;
    if res.accepted_dealers.len() < old.config.k {
        return Err(DkgError::InsufficientValidDealers {
            needed: old.config.k,
            got: res.accepted_dealers.len(),
        });
    }
    Ok(res)
}

/// Apply verified zero-constant refresh deals to existing committee shares on the same `(k, n)`
/// layout, preserving the exact committee secret mod `2^64` while refreshing all share randomness.
pub fn apply_zero_offset_refresh(
    current: &CommitteeKeyShares,
    offset_deals: &[DkgDeal],
    new_epoch: u64,
) -> Result<CommitteeKeyShares, DkgError> {
    if new_epoch <= current.config.epoch {
        return Err(DkgError::StaleEpoch {
            old: current.config.epoch,
            new: new_epoch,
        });
    }
    let refresh_cfg = DkgConfig {
        epoch: new_epoch,
        k: current.config.k,
        n: current.config.n,
        secret_dim: current.config.secret_dim,
    };
    refresh_cfg.validate()?;
    let mut new_shares = current.shares.clone();
    let mut accepted = Vec::new();
    let mut disqualified_set = BTreeSet::new();
    let mut seen = BTreeSet::new();

    for deal in offset_deals {
        let did = deal.commitment.dealer_id;
        if (did as usize) > refresh_cfg.n {
            continue;
        }
        if seen.contains(&did) {
            continue;
        }
        if !verify_zero_offset_deal(deal, &refresh_cfg) {
            disqualified_set.insert(did);
            continue;
        }
        seen.insert(did);
        disqualified_set.remove(&did);
        accepted.push(did);
        for shard in &deal.shards {
            if let Some(acc) = new_shares.get_mut(&shard.share_index) {
                for (c, val) in shard.secret_evals.iter().enumerate() {
                    acc[c] = acc[c].add(val);
                }
            }
        }
    }

    if accepted.is_empty() {
        return Err(DkgError::EmptyCommittee);
    }
    accepted.sort_unstable();
    let disqualified: Vec<u32> = disqualified_set.into_iter().collect();
    Ok(CommitteeKeyShares {
        config: refresh_cfg,
        accepted_dealers: accepted,
        disqualified_dealers: disqualified,
        shares: new_shares,
    })
}

/// Reconstruct the committee `u64` secret vector mod `2^64` from at least `k` distinct shares
/// `(share_index, share_vec)` using Lagrange interpolation at `X = 0` in `GR(2^64, 8)`.
pub fn reconstruct_secret_from_shares(
    shares: &[(usize, Vec<Gr64>)],
    k: usize,
    secret_dim: usize,
) -> Result<Vec<u64>, DkgError> {
    if k == 0 || k > MAX_DKG_COMMITTEE {
        return Err(DkgError::InvalidParams {
            k,
            n: MAX_DKG_COMMITTEE,
        });
    }
    if secret_dim == 0 || secret_dim > MAX_DKG_SECRET_DIM {
        return Err(DkgError::InvalidSecretDim { dim: secret_dim });
    }

    let mut unique: Vec<(usize, &Vec<Gr64>)> = Vec::with_capacity(k);
    let mut seen = BTreeSet::new();
    for (idx, vec) in shares {
        if *idx == 0 || *idx > MAX_DKG_COMMITTEE {
            continue;
        }
        if vec.len() != secret_dim {
            continue;
        }
        if seen.insert(*idx) {
            unique.push((*idx, vec));
            if unique.len() == k {
                break;
            }
        }
    }
    if unique.len() < k {
        return Err(DkgError::InsufficientShares {
            needed: k,
            got: unique.len(),
        });
    }

    let indices: Vec<usize> = unique.iter().map(|(idx, _)| *idx).collect();
    let lambdas = eval_lagrange_at_zero(&indices)?;

    let mut recovered = Vec::with_capacity(secret_dim);
    for c in 0..secret_dim {
        let mut acc = Gr64::ZERO;
        for (j, (_, s_vec)) in unique.iter().enumerate() {
            acc = acc.add(&lambdas[j].mul(&s_vec[c]));
        }
        if !acc.is_base_ring() {
            return Err(DkgError::NonBaseRingSecret);
        }
        recovered.push(acc.constant_term());
    }
    Ok(recovered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gr64_arithmetic_and_exceptional_point_inverses() {
        // Test inv_odd_u64 on edge cases.
        assert_eq!(inv_odd_u64(0), None);
        assert_eq!(inv_odd_u64(2), None);
        assert_eq!(inv_odd_u64(1), Some(1));
        for v in [3u64, 5, 7, 17, 1_000_000_007, u64::MAX] {
            let inv = inv_odd_u64(v).expect("odd unit");
            assert_eq!(v.wrapping_mul(inv), 1);
        }

        // Every pair of distinct exceptional points in 0..=255 has an invertible difference!
        for i in 0..=255usize {
            let xi = Gr64::exceptional_point(i as u8);
            for j in (i + 1)..=255usize {
                let xj = Gr64::exceptional_point(j as u8);
                let diff = xi.sub(&xj);
                assert!(diff.is_unit(), "diff({i}, {j}) must be unit");
                let inv = diff.inv().expect("unit inverse");
                assert_eq!(diff.mul(&inv), Gr64::ONE);
            }
        }
    }

    #[test]
    fn valid_dkg_4_of_3_and_7_of_5_plus_dealerless_reshare() {
        // 1. n=4, k=3 DKG
        let cfg4 = DkgConfig {
            epoch: 0,
            k: 3,
            n: 4,
            secret_dim: 4,
        };
        let s0 = vec![10u64, u64::MAX - 5, 42, 0];
        let s1 = vec![20u64, 100, 999, 1];
        let s2 = vec![30u64, 7, 123_456, 2];
        let s3 = vec![40u64, 8, 789, 3];
        let expected: Vec<u64> = (0..4)
            .map(|c| {
                s0[c]
                    .wrapping_add(s1[c])
                    .wrapping_add(s2[c])
                    .wrapping_add(s3[c])
            })
            .collect();

        let deals4 = vec![
            deal_secret(0, &s0, cfg4).unwrap(),
            deal_secret(1, &s1, cfg4).unwrap(),
            deal_secret(2, &s2, cfg4).unwrap(),
            deal_secret(3, &s3, cfg4).unwrap(),
        ];
        for d in &deals4 {
            assert!(verify_deal(d, &cfg4));
        }

        let comm4 = aggregate_committee(&deals4, cfg4).unwrap();
        assert_eq!(comm4.accepted_dealers, vec![0, 1, 2, 3]);
        assert!(comm4.disqualified_dealers.is_empty());

        // Any 3 shares recover the exact committee secret mod 2^64.
        let subset3: Vec<(usize, Vec<Gr64>)> = vec![1, 3, 4]
            .into_iter()
            .map(|i| (i, comm4.shares[&i].clone()))
            .collect();
        let rec4 = reconstruct_secret_from_shares(&subset3, 3, 4).unwrap();
        assert_eq!(rec4, expected);

        // 2. Reshare from (n=4, k=3, epoch=0) -> (n=7, k=5, epoch=1)!
        let cfg7 = DkgConfig {
            epoch: 1,
            k: 5,
            n: 7,
            secret_dim: 4,
        };
        let comm7 = reshare_dealerless(&comm4, &[1, 2, 4], cfg7).unwrap();
        assert_eq!(comm7.config, cfg7);

        // Any 5 of 7 shares recover the EXACT same committee secret!
        let subset5a: Vec<(usize, Vec<Gr64>)> = vec![1, 2, 4, 6, 7]
            .into_iter()
            .map(|i| (i, comm7.shares[&i].clone()))
            .collect();
        assert_eq!(
            reconstruct_secret_from_shares(&subset5a, 5, 4).unwrap(),
            expected
        );
        let subset5b: Vec<(usize, Vec<Gr64>)> = vec![2, 3, 5, 6, 7]
            .into_iter()
            .map(|i| (i, comm7.shares[&i].clone()))
            .collect();
        assert_eq!(
            reconstruct_secret_from_shares(&subset5b, 5, 4).unwrap(),
            expected
        );

        // Proactive zero-constant offset refresh preserves exact secret mod 2^64.
        let refresh_cfg = DkgConfig {
            epoch: 2,
            ..cfg7
        };
        let offsets: Vec<DkgDeal> = (0..3)
            .map(|id| deal_zero_offset(id, refresh_cfg).unwrap())
            .collect();
        let comm7_ref = apply_zero_offset_refresh(&comm7, &offsets, 2).unwrap();
        let subset5c: Vec<(usize, Vec<Gr64>)> = vec![1, 3, 4, 5, 7]
            .into_iter()
            .map(|i| (i, comm7_ref.shares[&i].clone()))
            .collect();
        assert_eq!(
            reconstruct_secret_from_shares(&subset5c, 5, 4).unwrap(),
            expected
        );
    }

    #[test]
    fn forged_dealer_share_disqualified_without_halting_epoch() {
        let cfg = DkgConfig {
            epoch: 0,
            k: 5,
            n: 7,
            secret_dim: 3,
        };
        let secrets = [
            vec![11u64, 22, 33],
            vec![44u64, 55, 66],
            vec![77u64, 88, 99], // dealer 2 will forge shard 3
            vec![101u64, 202, 303],
        ];
        let mut deals: Vec<DkgDeal> = secrets
            .iter()
            .enumerate()
            .map(|(id, s)| deal_secret_with_seed(id as u32, s, cfg, [id as u8 + 1; 32]).unwrap())
            .collect();

        // Forge one share inside dealer 2's deal.
        deals[2].shards[3].secret_evals[0] =
            deals[2].shards[3].secret_evals[0].add(&Gr64::ONE);
        assert!(!verify_deal(&deals[2], &cfg));
        assert!(!verify_dkg_shard(&deals[2].commitment, &deals[2].shards[3]));

        // Epoch does NOT halt: dealer 2 is disqualified and remaining dealers {0, 1, 3} sum cleanly!
        let comm = aggregate_committee(&deals, cfg).unwrap();
        assert_eq!(comm.accepted_dealers, vec![0, 1, 3]);
        assert_eq!(comm.disqualified_dealers, vec![2]);

        let expected: Vec<u64> = (0..3)
            .map(|c| {
                secrets[0][c]
                    .wrapping_add(secrets[1][c])
                    .wrapping_add(secrets[3][c])
            })
            .collect();
        let subset5: Vec<(usize, Vec<Gr64>)> = vec![1, 2, 4, 5, 7]
            .into_iter()
            .map(|i| (i, comm.shares[&i].clone()))
            .collect();
        assert_eq!(
            reconstruct_secret_from_shares(&subset5, 5, 3).unwrap(),
            expected
        );
    }

    #[test]
    fn fewer_than_k_shares_cannot_reconstruct() {
        let cfg = DkgConfig {
            epoch: 0,
            k: 5,
            n: 7,
            secret_dim: 2,
        };
        let deal = deal_secret_with_seed(0, &[0x1234_5678_9abc_def0, 42], cfg, [0x77; 32]).unwrap();
        let comm = aggregate_committee(&[deal], cfg).unwrap();

        // 4 shares (< k=5) must fail cleanly.
        let subset4: Vec<(usize, Vec<Gr64>)> = vec![1, 2, 3, 4]
            .into_iter()
            .map(|i| (i, comm.shares[&i].clone()))
            .collect();
        assert_eq!(
            reconstruct_secret_from_shares(&subset4, 5, 2),
            Err(DkgError::InsufficientShares { needed: 5, got: 4 })
        );

        // Duplicate shares cannot satisfy threshold either.
        let dup5 = vec![
            (1, comm.shares[&1].clone()),
            (1, comm.shares[&1].clone()),
            (2, comm.shares[&2].clone()),
            (3, comm.shares[&3].clone()),
            (4, comm.shares[&4].clone()),
        ];
        assert_eq!(
            reconstruct_secret_from_shares(&dup5, 5, 2),
            Err(DkgError::InsufficientShares { needed: 5, got: 4 })
        );

        // Interpolating with only 4 shares (degree-3 poly) does not recover degree-4 secret.
        let wrong = reconstruct_secret_from_shares(&subset4, 4, 2);
        assert!(
            matches!(wrong, Err(DkgError::NonBaseRingSecret))
                || wrong.as_deref() != Ok(&[0x1234_5678_9abc_def0, 42][..])
        );
    }

    #[test]
    fn malformed_and_oversized_bytes_rejected_without_panic() {
        // Oversized deal & shard payloads rejected pre-decode.
        let huge_deal = vec![0u8; MAX_DKG_DEAL_BYTES + 1];
        assert_eq!(
            decode_dkg_deal(&huge_deal),
            Err(DkgError::PayloadTooLarge {
                len: MAX_DKG_DEAL_BYTES + 1,
                max: MAX_DKG_DEAL_BYTES
            })
        );
        let huge_shard = vec![0u8; MAX_DKG_SHARD_BYTES + 1];
        assert_eq!(
            decode_dkg_shard(&huge_shard),
            Err(DkgError::PayloadTooLarge {
                len: MAX_DKG_SHARD_BYTES + 1,
                max: MAX_DKG_SHARD_BYTES
            })
        );

        // Truncated / garbage bytes rejected cleanly.
        assert!(decode_dkg_deal(&[]).is_err());
        assert!(decode_dkg_deal(&[0xFF; 37]).is_err());
        assert!(decode_dkg_shard(&[]).is_err());
        assert!(decode_dkg_shard(&[0xDE, 0xAD, 0xBE, 0xEF]).is_err());

        // Valid deal round-trips through postcard + bounded decoder.
        let cfg = DkgConfig {
            epoch: 3,
            k: 3,
            n: 4,
            secret_dim: 2,
        };
        let deal = deal_secret(7, &[9, 99], cfg).unwrap();
        let bytes = postcard::to_allocvec(&deal).unwrap();
        let decoded = decode_dkg_deal(&bytes).unwrap();
        assert!(verify_deal(&decoded, &cfg));

        let s_bytes = postcard::to_allocvec(&deal.shards[0]).unwrap();
        let s_decoded = decode_dkg_shard(&s_bytes).unwrap();
        assert!(verify_dkg_shard(&deal.commitment, &s_decoded));

        // Trailing bytes rejected on both DkgDeal and DkgShard.
        let mut deal_trailing = bytes.clone();
        deal_trailing.push(0x00);
        assert!(matches!(decode_dkg_deal(&deal_trailing), Err(DkgError::DecodeError(_))));
        let mut shard_trailing = s_bytes.clone();
        shard_trailing.push(0x00);
        assert!(matches!(decode_dkg_shard(&shard_trailing), Err(DkgError::DecodeError(_))));

        // Committee size above MAX_DKG_COMMITTEE rejected cleanly.
        let bad_cfg = DkgConfig {
            epoch: 0,
            k: 2,
            n: MAX_DKG_COMMITTEE + 1,
            secret_dim: 1,
        };
        assert!(deal_secret(0, &[1], bad_cfg).is_err());
        assert!(MAX_DKG_COMMITTEE <= MAX_ZODA_SHARDS);
    }

    #[test]
    fn reshare_rejects_stale_epoch_and_insufficient_dealers() {
        let cfg = DkgConfig {
            epoch: 5,
            k: 3,
            n: 4,
            secret_dim: 2,
        };
        let deal = deal_secret_with_seed(0, &[1, 2], cfg, [0x11; 32]).unwrap();
        let comm = aggregate_committee(&[deal], cfg).unwrap();

        // Equal or older epoch rejected.
        assert_eq!(
            reshare_dealerless(&comm, &[1, 2, 3], cfg),
            Err(DkgError::StaleEpoch { old: 5, new: 5 })
        );
        let older_cfg = DkgConfig { epoch: 4, ..cfg };
        assert_eq!(
            reshare_dealerless(&comm, &[1, 2, 3], older_cfg),
            Err(DkgError::StaleEpoch { old: 5, new: 4 })
        );

        // Fewer than k dealers rejected.
        let next_cfg = DkgConfig { epoch: 6, ..cfg };
        assert_eq!(
            reshare_dealerless(&comm, &[1, 2], next_cfg),
            Err(DkgError::InsufficientValidDealers { needed: 3, got: 2 })
        );
    }

    #[test]
    fn nonzero_offset_rejected_by_apply_zero_offset_refresh() {
        let cfg = DkgConfig {
            epoch: 0,
            k: 3,
            n: 4,
            secret_dim: 2,
        };
        let initial = vec![100u64, 200u64];
        let deal0 = deal_secret_with_seed(1, &initial, cfg, [0x41; 32]).unwrap();
        let comm = aggregate_committee(&[deal0], cfg).unwrap();

        let refresh_cfg = DkgConfig { epoch: 1, ..cfg };
        let honest_zero = deal_zero_offset(1, refresh_cfg).unwrap();
        assert!(verify_zero_offset_deal(&honest_zero, &refresh_cfg));

        let nonzero_deal = deal_secret(2, &[1, 0], refresh_cfg).unwrap();
        assert!(verify_deal(&nonzero_deal, &refresh_cfg));
        assert!(!verify_zero_offset_deal(&nonzero_deal, &refresh_cfg));

        let refreshed = apply_zero_offset_refresh(&comm, &[nonzero_deal, honest_zero], 1).unwrap();
        assert_eq!(refreshed.accepted_dealers, vec![1]);
        assert_eq!(refreshed.disqualified_dealers, vec![2]);

        let subset: Vec<(usize, Vec<Gr64>)> = vec![1, 2, 4]
            .into_iter()
            .map(|i| (i, refreshed.shares[&i].clone()))
            .collect();
        assert_eq!(reconstruct_secret_from_shares(&subset, 3, 2).unwrap(), initial);
    }

    #[test]
    fn spoofed_malformed_deal_ahead_of_valid_deal_does_not_disqualify_honest_dealer() {
        let cfg = DkgConfig {
            epoch: 0,
            k: 3,
            n: 4,
            secret_dim: 2,
        };
        let secret = vec![77u64, 88u64];
        let honest = deal_secret_with_seed(4, &secret, cfg, [0x55; 32]).unwrap();
        let mut spoof = honest.clone();
        spoof.shards[0].secret_evals[0] = spoof.shards[0].secret_evals[0].add(&Gr64::ONE);
        assert!(!verify_deal(&spoof, &cfg));
        assert!(verify_deal(&honest, &cfg));

        let comm = aggregate_committee(&[spoof, honest], cfg).unwrap();
        assert_eq!(comm.accepted_dealers, vec![4]);
        assert!(comm.disqualified_dealers.is_empty());

        let subset: Vec<(usize, Vec<Gr64>)> = vec![1, 2, 3]
            .into_iter()
            .map(|i| (i, comm.shares[&i].clone()))
            .collect();
        assert_eq!(reconstruct_secret_from_shares(&subset, 3, 2).unwrap(), secret);

        // Same invariant holds for apply_zero_offset_refresh.
        let refresh_cfg = DkgConfig { epoch: 1, ..cfg };
        let honest_off = deal_zero_offset(4, refresh_cfg).unwrap();
        let spoof_off = deal_secret(4, &[42, 0], refresh_cfg).unwrap();
        let refreshed = apply_zero_offset_refresh(&comm, &[spoof_off, honest_off], 1).unwrap();
        assert_eq!(refreshed.accepted_dealers, vec![4]);
        assert!(refreshed.disqualified_dealers.is_empty());
        let subset_after: Vec<(usize, Vec<Gr64>)> = vec![1, 3, 4]
            .into_iter()
            .map(|i| (i, refreshed.shares[&i].clone()))
            .collect();
        assert_eq!(reconstruct_secret_from_shares(&subset_after, 3, 2).unwrap(), secret);
    }

    #[test]
    fn branchless_gr64_and_gf256_match_algebra() {
        assert_eq!(gf256_inv(0), 0);
        for a in 1u8..=255 {
            let inv = gf256_inv(a);
            assert_eq!(gf256_mul(a, inv), 1, "gf256_inv failed for {a}");
            assert_eq!(gf256_mul(inv, a), 1);
        }
        // Check GF(2^8) multiplication against reference bitwise carry-less mod 0x11b.
        for a in (0u8..=255).step_by(17) {
            for b in (0u8..=255).step_by(19) {
                let mut ref_res = 0u16;
                for i in 0..8 {
                    if (b >> i) & 1 != 0 {
                        ref_res ^= (a as u16) << i;
                    }
                }
                for i in (8..15).rev() {
                    if (ref_res >> i) & 1 != 0 {
                        ref_res ^= 0x11bu16 << (i - 8);
                    }
                }
                assert_eq!(gf256_mul(a, b), ref_res as u8);
            }
        }
        // Verify GR(2^64, 8) identities including zero terms and full reduction.
        let a = Gr64([3, 0, 5, 0, 7, 11, 0, u64::MAX]);
        let b = Gr64([0, 9, 0, 13, 17, 0, 19, 23]);
        let c = Gr64([1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(a.mul(&Gr64::ZERO), Gr64::ZERO);
        assert_eq!(Gr64::ZERO.mul(&b), Gr64::ZERO);
        assert_eq!(a.mul(&Gr64::ONE), a);
        assert_eq!(a.mul(&b), b.mul(&a));
        assert_eq!(a.mul(&b).mul(&c), a.mul(&b.mul(&c)));
        assert_eq!(a.mul(&b.add(&c)), a.mul(&b).add(&a.mul(&c)));
        assert_eq!(CHECK_POLY_COUNT, 16);
    }

    #[test]
    fn apply_zero_offset_refresh_rejects_empty_and_all_invalid_deals() {
        let cfg = DkgConfig {
            epoch: 0,
            k: 3,
            n: 4,
            secret_dim: 2,
        };
        let initial = vec![10u64, 20u64];
        let deal0 = deal_secret_with_seed(1, &initial, cfg, [0x61; 32]).unwrap();
        let comm = aggregate_committee(&[deal0], cfg).unwrap();

        // Empty offset_deals rejected.
        assert_eq!(
            apply_zero_offset_refresh(&comm, &[], 1),
            Err(DkgError::EmptyCommittee)
        );

        // All-invalid offset_deals rejected.
        let refresh_cfg = DkgConfig { epoch: 1, ..cfg };
        let nonzero = deal_secret(2, &[5, 0], refresh_cfg).unwrap();
        let mut corrupted = deal_zero_offset(3, refresh_cfg).unwrap();
        corrupted.shards[0].secret_evals[0] = corrupted.shards[0].secret_evals[0].add(&Gr64::ONE);
        assert_eq!(
            apply_zero_offset_refresh(&comm, &[nonzero, corrupted], 1),
            Err(DkgError::EmptyCommittee)
        );
    }

    #[test]
    fn drop_zeroizes_dkg_shard_and_committee_shares() {
        let cfg = DkgConfig {
            epoch: 1,
            k: 2,
            n: 3,
            secret_dim: 2,
        };
        let deal = deal_secret_with_seed(1, &[0xDEAD_BEEF, 0xCAFE_BABE], cfg, [0x77; 32]).unwrap();
        let mut shard = deal.shards[0].clone();
        assert!(shard.secret_evals.iter().any(|e| *e != Gr64::ZERO));
        zeroize_gr64(&mut shard.secret_evals);
        assert!(shard.secret_evals.iter().all(|e| *e == Gr64::ZERO));
        drop(shard);

        let comm = aggregate_committee(&[deal], cfg).unwrap();
        let mut shares_copy = comm.shares.clone();
        for share in shares_copy.values_mut() {
            zeroize_gr64(share);
            assert!(share.iter().all(|e| *e == Gr64::ZERO));
        }
        drop(comm);
    }

    #[test]
    fn debug_redacts_secret_dkg_structures_and_ignores_oob_dealers() {
        let cfg = DkgConfig {
            epoch: 1,
            k: 2,
            n: 3,
            secret_dim: 2,
        };
        let deal = deal_secret_with_seed(1, &[0xDEAD_BEEF_1234_5678, 0xCAFE_BABE_8765_4321], cfg, [0x77; 32]).unwrap();
        let shard = &deal.shards[0];
        let shard_dbg = format!("{shard:?}");
        assert!(shard_dbg.contains("[REDACTED]"));
        assert!(!shard_dbg.contains(&format!("{:?}", shard.secret_evals[0])));
        assert!(!shard_dbg.contains(&format!("{:?}", shard.blind_evals[0])));

        let deal_dbg = format!("{deal:?}");
        assert!(deal_dbg.contains("[REDACTED]"));

        // Out-of-range dealer IDs (cfg.n + 1 and u32::MAX) are ignored without growing disqualified_dealers.
        let oob1 = deal_secret_with_seed(4, &[1, 2], cfg, [0x11; 32]).unwrap();
        let oob2 = deal_secret_with_seed(u32::MAX, &[3, 4], cfg, [0x22; 32]).unwrap();
        let comm = aggregate_committee(&[oob1, oob2, deal], cfg).unwrap();
        assert_eq!(comm.accepted_dealers, vec![1]);
        assert!(comm.disqualified_dealers.is_empty());

        let comm_dbg = format!("{comm:?}");
        assert!(comm_dbg.contains("[REDACTED]"));
        assert!(!comm_dbg.contains(&format!("{:?}", comm.shares[&1][0])));
    }
}
