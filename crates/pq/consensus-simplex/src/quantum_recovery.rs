//! Post-Quantum Recovery Layer for Penumbra's Stake-Weighted FROST Escrow Vaults
//! (`pZEC` Zcash Orchard ZIP-32 / §4.2.3 & `pBTC` Bitcoin Taproot BIP-341 TapLeaf).
//!
//! # Why standard FROST alone is NOT Quantum-Recoverable
//! In Zcash's Quantum Recoverability (QR) design, recovering frozen Orchard notes on Q-day
//! requires a **post-quantum STARK proof of knowledge of a 32-byte hash preimage `sk`** such
//! that `ask = BLAKE2b_Expand(sk, 0x06) mod q_Pallas` and `ak = [ask]·G`. A standard Feldman
//! VSS / FROST DKG samples `ask = Σ f_i(0)` directly in `Fq`, so no hash preimage `sk` exists.
//!
//! # Dual-Layer Quantum-Recoverable Architecture
//! 1. **Zcash Orchard (`pZEC`)**:
//!    - A 32-byte master preimage `sk` is derived distributively across active validators and
//!      split via **stake-weighted `GF(2^32)` Shamir secret sharing** (`Gf32ShamirVault`,
//!      e.g. `67-of-100` using `ligerito-binary-fields::BinaryElem32`).
//!    - Exact Zcash Orchard `BLAKE2b-512("Zcash_ExpandSeed", sk || domain)` derives `(ask, ak, nk, rivk)`
//!      with canonical `ỹ == 0` sign normalization, and `ask` is split into `67-of-100` Pallas
//!      FROST shares (verifiable via Feldman VSS).
//!    - On every epoch stake shift, **both** the Pallas FROST shares (`frostito::reshare`) **and**
//!      the `GF(2^32)` recovery shares (`Gf32ShamirVault::reshare_dealerless`) reshare cleanly
//!      WITHOUT reconstructing `sk` — keeping the exact same Orchard vault address forever!
//!    - On Q-day (after Zcash freezes classical RedPallas spends), any `>= 67%` stake-weighted
//!      coalition reconstructs `sk` from its `GF(2^32)` shares, verifies `[orchard_expand_ask(sk)]·G == ak`,
//!      and emits a **Ligerito `Qrom128` (220-query) HVZK post-quantum recovery proof**.
//!
//! 2. **Bitcoin Taproot (`pBTC`)**:
//!    - Commits a real **BIP-341 `TapLeaf`** (`SHA256_tagged("TapLeaf", 0xc0 || varint || script)`)
//!      binding Penumbra's PQ validator recovery root + `sk_commitment` into the Taproot tweak
//!      `tweak(Some(&merkle_root))`.
//!    - Pre-Q-day: normal withdrawals use the invisible 64-byte **key-path** FROST Schnorr signature.
//!    - On Q-day (BIP-360 / P2QRH soft-fork recovery): validators reveal the pre-committed TapLeaf
//!      script & produce a **Ligerito `Qrom128` HVZK recovery proof** backed by `>= 67%` `GF(2^32)` shares.

use std::collections::{BTreeMap, BTreeSet};

use aws_lc_rs::digest::{digest as sha256_digest, SHA256};
use frostito::curve::pallas::SpendAuthPoint as PallasP;
use frostito::curve::{CurvePoint, CurveScalar};
use ligerito_binary_fields::{BinaryElem32, BinaryFieldElement};
use penumbra_pq_pool::{blake3_hash, Hash32};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::custody::{CustodyError, StakeWeightedAllocation};
use crate::zoda::{
    encode_vss, verify_vss_shard, ZodaConfig, ZodaVssCommitment, ZodaVssShard, ZODA_VSS_CHECKS,
};

type PallasS = <PallasP as CurvePoint>::Scalar;

/// Number of 32-bit `GF(2^32)` words in a 32-byte quantum recovery preimage `sk`.
const SK_WORDS: usize = 8;

#[inline(never)]
fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, uniquely borrowed mutable reference to a `u8`.
        unsafe {
            std::ptr::write_volatile(b, 0u8);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[inline(never)]
fn zeroize_gf32_elems(elems: &mut [BinaryElem32]) {
    for w in elems.iter_mut() {
        // SAFETY: `BinaryElem32` is `Copy`/POD; volatile write prevents dead-store elimination.
        unsafe {
            std::ptr::write_volatile(w, BinaryElem32::zero());
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Verifiable `ZodaVssCommitment`-bound dealer contribution for `GF(2^32)` epoch resharing.
#[derive(Clone, Debug)]
pub struct Gf32ReshareDeal {
    pub dealer_index: u32,
    pub commitment: ZodaVssCommitment,
    pub shards: Vec<ZodaVssShard>,
}

/// Verify that a dealer's resharing deal satisfies the exact `(expected_t, expected_n)` degree
/// bound (`degree <= expected_t - 1`), 32-byte secret size, and every receiver shard passes
/// `verify_vss_shard` against `deal.commitment`.
pub fn verify_reshare_deal(deal: &Gf32ReshareDeal, expected_t: u32, expected_n: u32) -> bool {
    let t = expected_t as usize;
    let n = expected_n as usize;
    if t == 0 || t > n || deal.commitment.k != t || deal.commitment.n != n {
        return false;
    }
    if deal.commitment.secret_len != 32 || deal.commitment.check_polys.len() != ZODA_VSS_CHECKS {
        return false;
    }
    if deal.commitment.check_polys.iter().any(|p| p.len() != t) {
        return false;
    }
    if deal.shards.len() != n {
        return false;
    }
    for (j, shard) in deal.shards.iter().enumerate() {
        if shard.index != j || shard.secret_words.len() != SK_WORDS {
            return false;
        }
        if !verify_vss_shard(&deal.commitment, shard) {
            return false;
        }
    }
    true
}

// ============================================================================
// 1. Stake-Weighted GF(2^32) Shamir Secret Sharing + Dealerless Epoch Reshare
// ============================================================================

#[inline]
fn gf32_point(index: u32) -> BinaryElem32 {
    BinaryElem32::from(index)
}

/// Evaluate polynomial `coeffs[0] + coeffs[1]*x + ...` at `x` over `GF(2^32)` using Horner's method.
fn gf32_eval_poly(coeffs: &[BinaryElem32], x: BinaryElem32) -> BinaryElem32 {
    let mut acc = BinaryElem32::zero();
    for c in coeffs.iter().rev() {
        acc = acc.mul(&x).add(c);
    }
    acc
}

/// Compute Lagrange interpolation weights `λ_i(0)` at `X = 0` over `GF(2^32)` for distinct non-zero indices.
///
/// In characteristic 2 (`GF(2^32)`), subtraction equals addition (`0 - x_m == x_m` and `x_i - x_m == x_i + x_m`).
fn gf32_lagrange_at_zero(indices: &[u32]) -> Result<Vec<BinaryElem32>, CustodyError> {
    if indices.is_empty() {
        return Err(CustodyError::InvalidAllocation(
            "empty GF(2^32) interpolation set".into(),
        ));
    }
    let xs: Vec<BinaryElem32> = indices.iter().map(|&i| gf32_point(i)).collect();
    let mut weights = Vec::with_capacity(xs.len());
    for i in 0..xs.len() {
        if indices[i] == 0 {
            return Err(CustodyError::InvalidAllocation(
                "GF(2^32) share index 0 is reserved for secret".into(),
            ));
        }
        let mut num = BinaryElem32::one();
        let mut den = BinaryElem32::one();
        for m in 0..xs.len() {
            if m != i {
                if indices[i] == indices[m] {
                    return Err(CustodyError::InvalidAllocation(
                        "duplicate GF(2^32) share index".into(),
                    ));
                }
                num = num.mul(&xs[m]);
                den = den.mul(&xs[i].add(&xs[m]));
            }
        }
        weights.push(num.mul(&den.inv()));
    }
    Ok(weights)
}

fn sk_to_gf32_words(sk: &[u8; 32]) -> [BinaryElem32; SK_WORDS] {
    let mut out = [BinaryElem32::zero(); SK_WORDS];
    for (w, chunk) in sk.chunks_exact(4).enumerate() {
        out[w] = BinaryElem32::from(u32::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3],
        ]));
    }
    out
}

fn gf32_words_to_sk(words: &[BinaryElem32; SK_WORDS]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (w, elem) in words.iter().enumerate() {
        let bytes = elem.poly().value().to_le_bytes();
        out[w * 4..w * 4 + 4].copy_from_slice(&bytes);
    }
    out
}

fn hash_sk_commitment(sk: &[u8; 32]) -> Hash32 {
    blake3_hash(b"penumbra2-qr-sk-commit-v1", sk)
}

fn hash_gf32_share(epoch: u64, holder_index: u32, words: &[BinaryElem32; SK_WORDS]) -> Hash32 {
    let mut buf = [0u8; 44];
    buf[..8].copy_from_slice(&epoch.to_le_bytes());
    buf[8..12].copy_from_slice(&holder_index.to_le_bytes());
    let mut sk_bytes = gf32_words_to_sk(words);
    buf[12..44].copy_from_slice(&sk_bytes);
    let digest = blake3_hash(b"penumbra2-qr-gf32-share-v1", &buf);
    zeroize_bytes(&mut sk_bytes);
    zeroize_bytes(&mut buf);
    digest
}

/// Stake-weighted `GF(2^32)` Shamir secret-sharing vault holding the 32-byte PQ recovery preimage `sk`.
///
/// Supports dealerless epoch resharing across arbitrary validator stake shifts WITHOUT ever
/// materializing `sk`, and integrity-checks every individual share before Q-day reconstruction.
/// `Debug` is redacted and all share material is zeroized on `Drop`.
#[derive(Clone)]
pub struct Gf32ShamirVault {
    pub epoch: u64,
    pub threshold: u32,
    pub total_shares: u32,
    /// Public 256-bit BLAKE3 commitment to `sk` (128-bit post-quantum Grover security).
    pub sk_commitment: Hash32,
    shares: BTreeMap<u32, [BinaryElem32; SK_WORDS]>,
    share_digests: BTreeMap<u32, Hash32>,
}

impl std::fmt::Debug for Gf32ShamirVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gf32ShamirVault")
            .field("epoch", &self.epoch)
            .field("threshold", &self.threshold)
            .field("total_shares", &self.total_shares)
            .field("sk_commitment", &self.sk_commitment)
            .field("share_count", &self.shares.len())
            .field("shares", &"[REDACTED]")
            .finish()
    }
}

impl Drop for Gf32ShamirVault {
    fn drop(&mut self) {
        for words in self.shares.values_mut() {
            zeroize_gf32_elems(words);
        }
    }
}

impl Gf32ShamirVault {
    /// Split a 32-byte master preimage `sk` into `total_shares` virtual shares over `GF(2^32)`
    /// with reconstruction threshold `threshold` (e.g. `67-of-100`).
    pub fn split_secret(
        epoch: u64,
        sk: &[u8; 32],
        allocation: &StakeWeightedAllocation,
    ) -> Result<Self, CustodyError> {
        let t = allocation.threshold;
        let n = allocation.total_shares;
        if t == 0 || t > n {
            return Err(CustodyError::InvalidAllocation(format!(
                "invalid GF(2^32) threshold {t}/{n}"
            )));
        }
        let mut secret_words = sk_to_gf32_words(sk);
        let mut rng = OsRng;

        // Build 8 random degree-(t - 1) polynomials with constant terms = sk[0..8]
        let mut polys: Vec<Vec<BinaryElem32>> = Vec::with_capacity(SK_WORDS);
        for &c0 in &secret_words {
            let mut poly = Vec::with_capacity(t as usize);
            poly.push(c0);
            for _ in 1..t {
                poly.push(BinaryElem32::from(rng.next_u32()));
            }
            polys.push(poly);
        }
        zeroize_gf32_elems(&mut secret_words);

        let mut shares = BTreeMap::new();
        let mut share_digests = BTreeMap::new();
        for j in 1..=n {
            let x = gf32_point(j);
            let mut words = [BinaryElem32::zero(); SK_WORDS];
            for (w, poly) in polys.iter().enumerate() {
                words[w] = gf32_eval_poly(poly, x);
            }
            let d = hash_gf32_share(epoch, j, &words);
            shares.insert(j, words);
            share_digests.insert(j, d);
        }
        for poly in &mut polys {
            zeroize_gf32_elems(poly);
        }

        Ok(Self {
            epoch,
            threshold: t,
            total_shares: n,
            sk_commitment: hash_sk_commitment(sk),
            shares,
            share_digests,
        })
    }

    /// Dealerless stake-weighted epoch reshare over `GF(2^32)`:
    /// Any `>= threshold` coalition of current-epoch shares deals fresh degree-`(new_t - 1)`
    /// `ZodaVssCommitment`-bound polynomials over `GF(2^32)` to `1..=new_n` WITHOUT ever
    /// reconstructing `sk`, verifying every receiver sub-share against its dealer's commitment.
    pub fn reshare_dealerless(
        &self,
        new_epoch: u64,
        new_allocation: &StakeWeightedAllocation,
        dealer_shares: &[u32],
    ) -> Result<Self, CustodyError> {
        let new_t = new_allocation.threshold;
        let new_n = new_allocation.total_shares;
        if new_epoch <= self.epoch {
            return Err(CustodyError::InvalidAllocation(
                "reshare epoch must strictly advance".into(),
            ));
        }
        if new_t == 0 || new_t > new_n {
            return Err(CustodyError::InvalidAllocation(format!(
                "invalid GF(2^32) reshare threshold {new_t}/{new_n}"
            )));
        }
        let mut unique_set = BTreeSet::new();
        let mut complaints = Vec::new();
        for &idx in dealer_shares {
            if !self.shares.contains_key(&idx) {
                complaints.push(idx);
                continue;
            }
            unique_set.insert(idx);
        }
        if !complaints.is_empty() {
            return Err(CustodyError::InvalidAllocation(format!(
                "unknown GF(2^32) dealer share indices: complaints={complaints:?}"
            )));
        }
        let unique: Vec<u32> = unique_set.into_iter().collect();
        if unique.len() < self.threshold as usize {
            return Err(CustodyError::InsufficientSigners {
                needed: self.threshold as usize,
                got: unique.len(),
            });
        }
        let active = &unique[..self.threshold as usize];

        // Verify all active dealer shares against stored integrity digests and emit an explicit
        // complaint list if any dealer presents an unverifiable or corrupted share.
        let mut bad_dealers = Vec::new();
        for &idx in active {
            let words = &self.shares[&idx];
            if hash_gf32_share(self.epoch, idx, words) != self.share_digests[&idx] {
                bad_dealers.push(idx);
            }
        }
        if !bad_dealers.is_empty() {
            return Err(CustodyError::QuantumRecoveryFailed(format!(
                "corrupted GF(2^32) dealer shares rejected: complaints={bad_dealers:?}"
            )));
        }

        // Each dealer i produces a ZodaVssCommitment-bound degree-(new_t - 1) deal for its
        // unscaled prior-epoch share s_i (g_i(0) == s_i), evaluated at x = 1..=new_n.
        // Lagrange weights λ_i(0) are applied aggregator-side inside `aggregate_verified_reshare_deals`.
        let vss_cfg = ZodaConfig {
            k: new_t as usize,
            n: new_n as usize,
        };
        vss_cfg
            .validate()
            .map_err(|e| CustodyError::InvalidAllocation(format!("invalid ZODA-VSS config: {e}")))?;

        let mut deals = Vec::with_capacity(active.len());
        for &dealer_idx in active {
            let dealer_words = &self.shares[&dealer_idx];
            let dealer_secret = Zeroizing::new(gf32_words_to_sk(dealer_words));
            let deal = encode_vss(&*dealer_secret, vss_cfg).map_err(|e| {
                CustodyError::QuantumRecoveryFailed(format!(
                    "ZODA-VSS reshare deal failed for dealer {dealer_idx}: {e}"
                ))
            })?;
            deals.push(Gf32ReshareDeal {
                dealer_index: dealer_idx,
                commitment: deal.commitment,
                shards: deal.shards,
            });
        }

        self.aggregate_verified_reshare_deals(new_epoch, new_allocation, active, &deals)
    }

    /// Verify every dealer's `ZodaVssCommitment`-bound resharing deal (degree bound `k == new_t`,
    /// shard Merkle proof, and 4 Fiat-Shamir RS consistency checks) and aggregate receiver
    /// sub-shares without reconstructing `sk`.
    pub fn aggregate_verified_reshare_deals(
        &self,
        new_epoch: u64,
        new_allocation: &StakeWeightedAllocation,
        active_dealers: &[u32],
        deals: &[Gf32ReshareDeal],
    ) -> Result<Self, CustodyError> {
        let new_t = new_allocation.threshold;
        let new_n = new_allocation.total_shares;
        if new_epoch <= self.epoch {
            return Err(CustodyError::InvalidAllocation(
                "reshare epoch must strictly advance".into(),
            ));
        }
        if new_t == 0 || new_t > new_n {
            return Err(CustodyError::InvalidAllocation(format!(
                "invalid GF(2^32) reshare threshold {new_t}/{new_n}"
            )));
        }
        let mut expected_dealers = BTreeSet::new();
        for &d in active_dealers {
            expected_dealers.insert(d);
        }
        if expected_dealers.len() < self.threshold as usize {
            return Err(CustodyError::InsufficientSigners {
                needed: self.threshold as usize,
                got: expected_dealers.len(),
            });
        }
        if expected_dealers.len() > self.threshold as usize {
            return Err(CustodyError::InvalidAllocation(
                "reshare requires exact threshold-sized dealer set".into(),
            ));
        }
        for &d in &expected_dealers {
            if !self.share_digests.contains_key(&d) {
                return Err(CustodyError::InvalidAllocation(format!(
                    "unknown GF(2^32) dealer share index {d}"
                )));
            }
        }
        let active_sorted: Vec<u32> = expected_dealers.iter().copied().collect();
        let lambdas = gf32_lagrange_at_zero(&active_sorted)?;
        let lambda_by_dealer: BTreeMap<u32, BinaryElem32> = active_sorted
            .iter()
            .copied()
            .zip(lambdas.into_iter())
            .collect();
        let interp_pts: Vec<u32> = (1..=new_t).collect();
        let zero_weights = gf32_lagrange_at_zero(&interp_pts)?;

        let mut seen_dealers = BTreeSet::new();
        let mut complaints = Vec::new();
        for deal in deals {
            if !expected_dealers.contains(&deal.dealer_index)
                || !seen_dealers.insert(deal.dealer_index)
                || !verify_reshare_deal(deal, new_t, new_n)
            {
                complaints.push(deal.dealer_index);
                continue;
            }
            // Verify g_i(0) matches the dealer's committed prior-epoch share digest.
            let mut const_words = [BinaryElem32::zero(); SK_WORDS];
            for (s_idx, &zw) in zero_weights.iter().enumerate() {
                let shard = &deal.shards[s_idx];
                for w in 0..SK_WORDS {
                    const_words[w] =
                        const_words[w].add(&zw.mul(&BinaryElem32::from(shard.secret_words[w])));
                }
            }
            let actual_digest = hash_gf32_share(self.epoch, deal.dealer_index, &const_words);
            zeroize_gf32_elems(&mut const_words);
            if self.share_digests.get(&deal.dealer_index) != Some(&actual_digest) {
                complaints.push(deal.dealer_index);
            }
        }
        for &d in &expected_dealers {
            if !seen_dealers.contains(&d) {
                complaints.push(d);
            }
        }
        if !complaints.is_empty() {
            return Err(CustodyError::QuantumRecoveryFailed(format!(
                "GF(2^32) reshare ZODA-VSS verification failed: complaints={complaints:?}"
            )));
        }

        let mut new_shares: BTreeMap<u32, [BinaryElem32; SK_WORDS]> = (1..=new_n)
            .map(|j| (j, [BinaryElem32::zero(); SK_WORDS]))
            .collect();

        for deal in deals {
            let lam = lambda_by_dealer[&deal.dealer_index];
            for j in 1..=new_n {
                let shard = &deal.shards[(j - 1) as usize];
                if let Some(acc) = new_shares.get_mut(&j) {
                    for w in 0..SK_WORDS {
                        acc[w] = acc[w].add(&lam.mul(&BinaryElem32::from(shard.secret_words[w])));
                    }
                }
            }
        }

        let mut new_digests = BTreeMap::new();
        for (&j, words) in &new_shares {
            new_digests.insert(j, hash_gf32_share(new_epoch, j, words));
        }

        Ok(Self {
            epoch: new_epoch,
            threshold: new_t,
            total_shares: new_n,
            sk_commitment: self.sk_commitment,
            shares: new_shares,
            share_digests: new_digests,
        })
    }

    /// Reconstruct the 32-byte PQ recovery preimage `sk` from `>= threshold` distinct verified shares.
    pub fn reconstruct_from_shares(
        &self,
        share_indices: &[u32],
    ) -> Result<Zeroizing<[u8; 32]>, CustodyError> {
        let mut unique_set = BTreeSet::new();
        for &idx in share_indices {
            if !self.shares.contains_key(&idx) {
                return Err(CustodyError::InvalidAllocation(format!(
                    "unknown GF(2^32) recovery share index {idx}"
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
        let lambdas = gf32_lagrange_at_zero(active)?;

        let mut recovered = [BinaryElem32::zero(); SK_WORDS];
        for (&idx, &lam) in active.iter().zip(lambdas.iter()) {
            let words = &self.shares[&idx];
            if hash_gf32_share(self.epoch, idx, words) != self.share_digests[&idx] {
                zeroize_gf32_elems(&mut recovered);
                return Err(CustodyError::QuantumRecoveryFailed(format!(
                    "tampered GF(2^32) recovery share {idx}"
                )));
            }
            for w in 0..SK_WORDS {
                recovered[w] = recovered[w].add(&lam.mul(&words[w]));
            }
        }

        let sk = Zeroizing::new(gf32_words_to_sk(&recovered));
        zeroize_gf32_elems(&mut recovered);
        if hash_sk_commitment(&sk) != self.sk_commitment {
            return Err(CustodyError::QuantumRecoveryFailed(
                "reconstructed preimage does not match sk_commitment".into(),
            ));
        }
        Ok(sk)
    }
}

// ============================================================================
// 2. Zcash Orchard ZIP-32 / §4.2.3 PRF_expand Key Derivation (`sk -> ask, ak, nk, rivk`)
// ============================================================================

/// Zcash Orchard `PRF_expand(sk, domain)` via BLAKE2b-512 with official `"Zcash_ExpandSeed"` personalization.
pub fn orchard_prf_expand(sk: &[u8; 32], domain: u8) -> [u8; 64] {
    let mut h = blake2b_simd::Params::new()
        .hash_length(64)
        .personal(b"Zcash_ExpandSeed")
        .to_state();
    h.update(sk);
    h.update(&[domain]);
    let out = h.finalize();
    let mut wide = [0u8; 64];
    wide.copy_from_slice(out.as_bytes());
    wide
}

/// Zcash Orchard Full Viewing Key & Quantum Recovery metadata derived from a 32-byte `sk`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrchardQrMetadata {
    /// 32-byte compressed Pallas spend-validating key `ak = [ask]·G` (canonical `ỹ == 0`).
    pub ak_bytes: Hash32,
    /// 32-byte nullifier deriving key digest `nk = PRF_expand(sk, 0x07)`.
    pub nk_bytes: Hash32,
    /// 32-byte incoming viewing key randomness `rivk = PRF_expand(sk, 0x08)`.
    pub rivk_bytes: Hash32,
    /// 32-byte BLAKE3 commitment to `sk` (128-bit PQ security).
    pub sk_commitment: Hash32,
    /// Canonical quantum-recovery vault commitment binding `(ak || nk || rivk || sk_commitment)`.
    pub qr_commitment: Hash32,
}

/// Derive canonical Zcash Orchard `(ask, ak, OrchardQrMetadata)` from a 32-byte `sk`
/// following Zcash Protocol Spec §4.2.3 (`ask != 0` and canonical `ỹ == 0` normalization on `ak`).
pub fn derive_orchard_qr_keys(sk: &[u8; 32]) -> Option<(PallasS, PallasP, OrchardQrMetadata)> {
    let ask_wide = zeroize::Zeroizing::new(orchard_prf_expand(sk, 0x06));
    let mut ask = PallasS::from_bytes_wide(&ask_wide);
    if ask == PallasS::zero() {
        return None;
    }
    let mut ak = PallasP::generator().mul_scalar(&ask);
    // Zcash Orchard §4.2.3: if compressed ak has sign bit ỹ == 1, negate ask so ak has ỹ == 0.
    let ak_comp = ak.compress();
    if ak_comp.as_ref().get(31).copied().unwrap_or(0) & 0x80 != 0 {
        ask = ask.neg();
        ak = PallasP::generator().mul_scalar(&ask);
    }
    let ak_bytes: Hash32 = ak.compress().as_ref().try_into().ok()?;

    let nk_wide = zeroize::Zeroizing::new(orchard_prf_expand(sk, 0x07));
    let rivk_wide = zeroize::Zeroizing::new(orchard_prf_expand(sk, 0x08));
    // Zcash Protocol Spec §4.2.3:
    // - nk = ToBase(PRF_expand(sk, 0x07))  (reduce 512-bit LE mod Pallas base field p_P)
    // - rivk = ToScalar(PRF_expand(sk, 0x08)) (reduce 512-bit LE mod Pallas scalar field q_P)
    let nk_bytes = reduce_le64_mod_pallas_base(&nk_wide);
    let rivk_bytes = PallasS::from_bytes_wide(&rivk_wide).to_bytes();
    let sk_commitment = hash_sk_commitment(sk);

    let mut commit_buf = [0u8; 128];
    commit_buf[0..32].copy_from_slice(&ak_bytes);
    commit_buf[32..64].copy_from_slice(&nk_bytes);
    commit_buf[64..96].copy_from_slice(&rivk_bytes);
    commit_buf[96..128].copy_from_slice(&sk_commitment);
    let qr_commitment = blake3_hash(b"penumbra2-zcash-qr-vault-v1", &commit_buf);

    Some((
        ask,
        ak,
        OrchardQrMetadata {
            ak_bytes,
            nk_bytes,
            rivk_bytes,
            sk_commitment,
            qr_commitment,
        },
    ))
}

/// Generate a distributed 32-byte `sk` via XOR of `num_contributors` independent OS-CSPRNG shares
/// that yields a valid canonical Orchard keypair (`ask != 0`).
///
/// NOTE: Single-process devnet/test-only ceremony helper. Production mainnet ceremonies must
/// execute multi-party MPC/DKG across independent validator processes with verifiable commitments.
pub fn sample_distributed_orchard_sk(
    num_contributors: usize,
) -> (zeroize::Zeroizing<[u8; 32]>, PallasS, PallasP, OrchardQrMetadata) {
    let contributors = num_contributors.max(1);
    let mut rng = OsRng;
    loop {
        let mut sk = zeroize::Zeroizing::new([0u8; 32]);
        for _ in 0..contributors {
            let mut part = zeroize::Zeroizing::new([0u8; 32]);
            rng.fill_bytes(&mut *part);
            for i in 0..32 {
                sk[i] ^= part[i];
            }
        }
        if let Some((ask, ak, meta)) = derive_orchard_qr_keys(&sk) {
            return (sk, ask, ak, meta);
        }
    }
}

/// Split an Orchard scalar `ask` into `1..=total_shares` Feldman-verified Pallas FROST shares
/// of threshold `t` (with constant term `f(0) = ask` and group key `Y = [ask]·G`).
pub fn split_pallas_ask_feldman(
    ask: &PallasS,
    ak: &PallasP,
    allocation: &StakeWeightedAllocation,
) -> Result<BTreeMap<u32, PallasS>, CustodyError> {
    let t = allocation.threshold;
    let n = allocation.total_shares;
    let mut rng = OsRng;
    let mut coeffs = Vec::with_capacity(t as usize);
    coeffs.push(ask.clone());
    for _ in 1..t {
        coeffs.push(PallasS::random(&mut rng));
    }
    let commitments: Vec<PallasP> = coeffs
        .iter()
        .map(|c| PallasP::generator().mul_scalar(c))
        .collect();
    if &commitments[0] != ak {
        for c in &mut coeffs {
            CurveScalar::zeroize(c);
        }
        return Err(CustodyError::GroupKeyMismatch);
    }

    let mut shares = BTreeMap::new();
    for j in 1..=n {
        let x = PallasS::from_u32(j);
        let mut val = PallasS::zero();
        let mut pow = PallasS::one();
        let mut expected_pub = PallasP::identity();
        for (c, c_pt) in coeffs.iter().zip(commitments.iter()) {
            val = val.add(&c.mul(&pow));
            expected_pub = expected_pub.add(&c_pt.mul_scalar(&pow));
            pow = pow.mul(&x);
        }
        // Feldman VSS check: [share_j]·G == Σ C_k · j^k
        if PallasP::generator().mul_scalar(&val) != expected_pub {
            CurveScalar::zeroize(&mut val);
            for c in &mut coeffs {
                CurveScalar::zeroize(c);
            }
            for s in shares.values_mut() {
                CurveScalar::zeroize(s);
            }
            return Err(CustodyError::Frostito(format!(
                "Feldman VSS verification failed for Pallas share {j}"
            )));
        }
        shares.insert(j, val);
    }
    for c in &mut coeffs {
        CurveScalar::zeroize(c);
    }
    Ok(shares)
}

// ============================================================================
// 3. Bitcoin Taproot BIP-341 Tapscript PQ Recovery Leaf (`pBTC`)
// ============================================================================

/// Exact BIP-341 tagged hash: `SHA256(SHA256(tag) || SHA256(tag) || msg)`.
pub fn bip341_tagged_hash(tag: &[u8], msg: &[u8]) -> Hash32 {
    let tag_hash = sha256_digest(&SHA256, tag);
    let mut buf = Vec::with_capacity(64 + msg.len());
    buf.extend_from_slice(tag_hash.as_ref());
    buf.extend_from_slice(tag_hash.as_ref());
    buf.extend_from_slice(msg);
    let out = sha256_digest(&SHA256, &buf);
    let mut arr = [0u8; 32];
    arr.copy_from_slice(out.as_ref());
    arr
}

/// Reduce a 64-byte little-endian integer modulo the Pallas base field modulus
/// `p_P = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001`.
fn reduce_le64_mod_pallas_base(wide: &[u8; 64]) -> [u8; 32] {
    const P: [u64; 4] = [
        0x992d_30ed_0000_0001,
        0x2246_98fc_094c_f91b,
        0x0000_0000_0000_0000,
        0x4000_0000_0000_0000,
    ];
    let mut r = [0u64; 4];
    for byte_idx in (0..64).rev() {
        let b = wide[byte_idx];
        for bit_idx in (0..8).rev() {
            let mut carry = ((b >> bit_idx) & 1) as u64;
            for limb in r.iter_mut() {
                let next_carry = *limb >> 63;
                *limb = (*limb << 1) | carry;
                carry = next_carry;
            }
            let ge = carry > 0
                || r[3] > P[3]
                || (r[3] == P[3]
                    && (r[2] > P[2]
                        || (r[2] == P[2] && (r[1] > P[1] || (r[1] == P[1] && r[0] >= P[0])))));
            if ge {
                let mut borrow = 0u64;
                for i in 0..4 {
                    let (d1, b1) = r[i].overflowing_sub(P[i]);
                    let (d2, b2) = d1.overflowing_sub(borrow);
                    r[i] = d2;
                    borrow = (b1 as u64) + (b2 as u64);
                }
            }
        }
    }
    let mut out = [0u8; 32];
    for (i, limb) in r.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    out
}

/// Real BIP-341 TapLeaf committing a Penumbra PQ recovery root inside the Bitcoin Taproot tweak.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bip341PqTapLeaf {
    /// 32-byte PQ recovery policy root `BLAKE3(validator_pq_root || sk_commitment)`.
    pub pq_recovery_root: Hash32,
    /// Exact BIP-342 Tapscript bytes (`OP_FALSE OP_RETURN OP_PUSHBYTES_32 <pq_recovery_root>`),
    /// consensus-unspendable pre-Q-day (never `OP_NOP1` or `OP_SUCCESSx` which are anyone-can-spend!).
    pub script_bytes: Vec<u8>,
    /// Exact BIP-341 `TapLeaf` hash (`merkle_root` passed to `tweak(Some(&merkle_root))`).
    pub tapleaf_merkle_root: Hash32,
    /// `sk_commitment` of the accompanying `GF(2^32)` threshold recovery preimage.
    pub sk_commitment: Hash32,
}

impl Bip341PqTapLeaf {
    /// Construct a deterministic BIP-341 TapLeaf commitment from Penumbra's validator PQ epoch root
    /// and the vault's `GF(2^32)` `sk_commitment`.
    pub fn new(validator_pq_root: &Hash32, sk_commitment: &Hash32) -> Self {
        let mut root_in = [0u8; 64];
        root_in[..32].copy_from_slice(validator_pq_root);
        root_in[32..64].copy_from_slice(sk_commitment);
        let pq_recovery_root = blake3_hash(b"penumbra2-btc-pq-tapleaf-v1", &root_in);

        // Tapscript: OP_FALSE (0x00) || OP_RETURN (0x6a) || OP_PUSHBYTES_32 (0x20) || pq_recovery_root (32B)
        // Provably unspendable under Bitcoin consensus rules (no anyone-can-spend script-path drain!)
        // while still committing the exact PQ recovery root into the BIP-341 TapTree tweak.
        let mut script_bytes = Vec::with_capacity(35);
        script_bytes.push(0x00);
        script_bytes.push(0x6a);
        script_bytes.push(0x20);
        script_bytes.extend_from_slice(&pq_recovery_root);

        // BIP-341 TapLeaf: leaf_version (0xc0) || compact_size(script_len) || script
        let mut leaf_msg = Vec::with_capacity(2 + script_bytes.len());
        leaf_msg.push(0xc0);
        leaf_msg.push(script_bytes.len() as u8);
        leaf_msg.extend_from_slice(&script_bytes);
        let tapleaf_merkle_root = bip341_tagged_hash(b"TapLeaf", &leaf_msg);

        Self {
            pq_recovery_root,
            script_bytes,
            tapleaf_merkle_root,
            sk_commitment: *sk_commitment,
        }
    }

    /// Independently re-verify that `tapleaf_merkle_root` is the exact BIP-341 TapLeaf hash of `script_bytes`.
    pub fn verify_leaf_hash(&self) -> bool {
        if self.script_bytes.len() != 35
            || self.script_bytes[0] != 0x00
            || self.script_bytes[1] != 0x6a
            || self.script_bytes[2] != 0x20
            || self.script_bytes[3..35] != self.pq_recovery_root
        {
            return false;
        }
        let mut leaf_msg = Vec::with_capacity(2 + self.script_bytes.len());
        leaf_msg.push(0xc0);
        leaf_msg.push(self.script_bytes.len() as u8);
        leaf_msg.extend_from_slice(&self.script_bytes);
        bip341_tagged_hash(b"TapLeaf", &leaf_msg) == self.tapleaf_merkle_root
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custody::StakeWeightedAllocation;

    #[test]
    fn reshare_dealerless_rejects_stale_epoch_and_invalid_threshold() {
        let mk_alloc = |threshold: u32, total_shares: u32| StakeWeightedAllocation {
            total_shares,
            threshold,
            validator_stakes: BTreeMap::new(),
            validator_shares: BTreeMap::new(),
            share_owner: BTreeMap::new(),
        };
        let alloc_ok = mk_alloc(2, 3);
        let sk = [0x5Au8; 32];
        let vault = Gf32ShamirVault::split_secret(5, &sk, &alloc_ok).expect("split");

        // Stale or equal epoch MUST fail.
        assert!(vault.reshare_dealerless(5, &alloc_ok, &[1, 2]).is_err());
        assert!(vault.reshare_dealerless(4, &alloc_ok, &[1, 2]).is_err());

        // Zero threshold MUST fail.
        let alloc_zero = mk_alloc(0, 3);
        assert!(vault.reshare_dealerless(6, &alloc_zero, &[1, 2]).is_err());

        // Threshold > total_shares MUST fail.
        let alloc_over = mk_alloc(4, 3);
        assert!(vault.reshare_dealerless(6, &alloc_over, &[1, 2]).is_err());

        // Valid strictly advancing reshare MUST preserve exact secret.
        let alloc_next = mk_alloc(2, 4);
        let next = vault.reshare_dealerless(6, &alloc_next, &[1, 3]).expect("reshare");
        assert_eq!(next.epoch, 6);
        assert_eq!(*next.reconstruct_from_shares(&[2, 4]).expect("reconstruct"), sk);
        // BIP-341 TapLeaf MUST be consensus-unspendable OP_FALSE OP_RETURN (never OP_NOP1/OP_SUCCESS)!
        let leaf = Bip341PqTapLeaf::new(&[0x11; 32], &[0x22; 32]);
        assert_eq!(&leaf.script_bytes[..3], &[0x00, 0x6a, 0x20]);
        assert!(leaf.verify_leaf_hash());
    }

    #[test]
    fn p4_r3_03_reshare_rejects_corrupted_and_high_degree_dealer_polynomials() {
        let mk_alloc = |threshold: u32, total_shares: u32| StakeWeightedAllocation {
            total_shares,
            threshold,
            validator_stakes: BTreeMap::new(),
            validator_shares: BTreeMap::new(),
            share_owner: BTreeMap::new(),
        };
        let alloc = mk_alloc(2, 3);
        let alloc_next = mk_alloc(2, 4);
        let sk = [0xA5u8; 32];
        let vault = Gf32ShamirVault::split_secret(1, &sk, &alloc).expect("split");

        // Build valid ZODA-VSS deals for dealers 1 and 2 using their actual unscaled prior-epoch shares.
        let cfg = ZodaConfig { k: 2, n: 4 };
        let s1 = gf32_words_to_sk(&vault.shares[&1]);
        let s2 = gf32_words_to_sk(&vault.shares[&2]);
        let d1 = encode_vss(&s1, cfg).expect("d1");
        let d2 = encode_vss(&s2, cfg).expect("d2");
        let deals_ok = vec![
            Gf32ReshareDeal {
                dealer_index: 1,
                commitment: d1.commitment.clone(),
                shards: d1.shards.clone(),
            },
            Gf32ReshareDeal {
                dealer_index: 2,
                commitment: d2.commitment.clone(),
                shards: d2.shards.clone(),
            },
        ];
        // Honest reshare must succeed and reconstruct the exact original sk.
        let next_vault = vault
            .aggregate_verified_reshare_deals(2, &alloc_next, &[1, 2], &deals_ok)
            .expect("honest reshare");
        assert_eq!(
            *next_vault.reconstruct_from_shares(&[1, 3]).expect("reconstruct"),
            sk
        );

        // 1. Corrupted dealer sub-share MUST be rejected and recorded in complaints.
        let mut deals_bad_shard = deals_ok.clone();
        deals_bad_shard[1].shards[0].secret_words[0] ^= 1;
        let err = vault
            .aggregate_verified_reshare_deals(2, &alloc_next, &[1, 2], &deals_bad_shard)
            .unwrap_err();
        assert!(
            err.to_string().contains("complaints=[2]"),
            "unexpected error: {err}"
        );

        // 2. High-degree dealer polynomial (k = new_t + 1 = 3 instead of 2) MUST be rejected.
        let hi_deal = encode_vss(&s2, ZodaConfig { k: 3, n: 4 }).expect("hi");
        let mut deals_hi_deg = deals_ok.clone();
        deals_hi_deg[1] = Gf32ReshareDeal {
            dealer_index: 2,
            commitment: hi_deal.commitment,
            shards: hi_deal.shards,
        };
        let err = vault
            .aggregate_verified_reshare_deals(2, &alloc_next, &[1, 2], &deals_hi_deg)
            .unwrap_err();
        assert!(
            err.to_string().contains("complaints=[2]"),
            "unexpected error: {err}"
        );

        // 3. Valid ZODA-VSS deal with forged constant term g_2(0) != s_2 MUST be rejected with complaints=[2].
        let mut forged_s2 = s2;
        forged_s2[0] ^= 0xFF;
        let forged_deal = encode_vss(&forged_s2, cfg).expect("forged");
        let mut deals_forged_const = deals_ok.clone();
        deals_forged_const[1] = Gf32ReshareDeal {
            dealer_index: 2,
            commitment: forged_deal.commitment,
            shards: forged_deal.shards,
        };
        let err = vault
            .aggregate_verified_reshare_deals(2, &alloc_next, &[1, 2], &deals_forged_const)
            .unwrap_err();
        assert!(
            err.to_string().contains("complaints=[2]"),
            "unexpected error: {err}"
        );

        // 4. Over-threshold dealer set (len > self.threshold) MUST be rejected with InvalidAllocation.
        let s3 = gf32_words_to_sk(&vault.shares[&3]);
        let d3 = encode_vss(&s3, cfg).expect("d3");
        let mut deals_over = deals_ok.clone();
        deals_over.push(Gf32ReshareDeal {
            dealer_index: 3,
            commitment: d3.commitment,
            shards: d3.shards,
        });
        assert!(matches!(
            vault.aggregate_verified_reshare_deals(2, &alloc_next, &[1, 2, 3], &deals_over),
            Err(CustodyError::InvalidAllocation(_))
        ));

        // 5. Unknown dealer ID MUST be rejected with InvalidAllocation.
        assert!(matches!(
            vault.aggregate_verified_reshare_deals(2, &alloc_next, &[1, 99], &deals_ok),
            Err(CustodyError::InvalidAllocation(_))
        ));
    }
}
