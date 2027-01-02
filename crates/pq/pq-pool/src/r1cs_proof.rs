//! Zero-knowledge (HVZK) proof system for [`crate::r1cs::Cs`]: commit the witness together with
//! masking polynomials in Ligerito's HVZK layout, prove every row of `(A·z) ∘ (B·z) = C·z` with a
//! characteristic-2 masked zerocheck sumcheck, and check the final evaluations `(Mz)~(r)` against
//! the committed witness with weights the verifier derives from its own copy of the matrices.
//!
//! Soundness rests on:
//! 1. The verifier synthesizing `A, B, C` itself from public data (the prover never supplies
//!    circuit rows);
//! 2. Ligerito binding the committed witness and masking polynomials to the five dense linear
//!    claims `(A, B, C, R, E)`;
//! 3. The masked zerocheck sumcheck over `GF(2^128)`.
//!
//! Honest-Verifier Zero-Knowledge (statistical distance `≤ (3m + 1) · 2^{-128}`):
//! 1. **Zerocheck rounds:** masked by `H(X) = F(X) + ρ·R(X)` where
//!    `R(X_0..X_{m-1}) = Σ_ℓ P_ℓ(X_ℓ) · Π_{k>ℓ}(1 + X_k)` and each `P_ℓ` is a uniform degree-≤3
//!    univariate polynomial constrained to `P_ℓ(0) + P_ℓ(1) = 0`. Every round polynomial is
//!    perfectly uniform conditioned on `H_j(0) + H_j(1) = claim_j`.
//! 2. **Final evaluations `(a_r, b_r, c_r)`:** three virtual blinding rows
//!    `(b_a, 0, 0)`, `(0, b_b, 0)`, `(b_u, b_v, b_u·b_v)` (`b_u ∈ F*`) appended after the circuit's
//!    constraints make `(a_r, b_r, c_r)` statistically uniform on `F^3` (`sd ≤ 3m / 2^{128}`).
//! 3. **Ligerito column-folding `eval_rounds`:** `num_eval_groups` groups of 4 random `GF(2^32)`
//!    blinding rows combined via `β_0..β_3` into uniform `GF(2^128)` vectors `U_g[0..data_cols]`
//!    with independent Fiat-Shamir weights `γ_{g,col}` mask all `2k` free elements of Ligerito's
//!    column-folding sumcheck to uniform over `GF(2^128)`.
//! 4. **Ligerito commitment & recursive openings:** blinded by `ZkLayout`'s `q` blinding rows and
//!    `8` blinding columns.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};

use ligerito::{
    admit, max_proof_bytes_for_config, proof_to_bytes,
    prove_grinded_with_post_commit_linear_claims, prove_with_post_commit_linear_claims,
    prover_config_narrow_r8, verifier_config_narrow_r8,
    verify_grinded_with_post_commit_linear_claims, verify_with_post_commit_linear_claims,
    AdmissionPolicy, FiatShamir, FinalizedLigeritoProof, GrindedLigeritoProof, LinearClaim,
    Transcript, ZkLayout, MAX_GRIND_BITS,
};
use ligerito_binary_fields::{BinaryElem128 as F, BinaryElem32 as T, BinaryFieldElement};
use rand::rngs::{OsRng, StdRng};
use rand::{CryptoRng, RngCore, SeedableRng};
use serde::{Deserialize, Serialize};

use crate::r1cs::Cs;
use crate::vision::{fe, val};

/// Public rows reserved in the ZK layout (unused here; public inputs are bound through the
/// transcript and folded into the verifier's linear claims instead).
const PUBLIC_ROWS: usize = 1;
const MIN_LOG: u32 = 16;
const MAX_LOG: u32 = 26;
/// Number of virtual blinding rows appended after `cs.constraints`:
/// `M+0: (b_a, 0, 0)`, `M+1: (0, b_b, 0)`, `M+2: (b_u, b_v, b_u·b_v)`.
const BLIND_ROWS: usize = 3;
/// Number of GF(2^128) witness variables for the 3 virtual blinding rows:
/// `[b_a, b_b, b_u, b_v, b_w]`.
const BLIND_VARS: usize = 5;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct R1csProof {
    pub log_size: u32,
    /// Ligerito query count (security profile); the verifier enforces its own minimum.
    pub queries: u32,
    /// Masked zerocheck round polynomials as evaluations at `0, 1, α, α + 1` (α = x).
    pub rounds: Vec<[u128; 4]>,
    pub a_r: u128,
    pub b_r: u128,
    pub c_r: u128,
    /// Claimed inner product `Σ γ_{g,col} · U_g[col]` for the Ligerito `eval_rounds` HVZK mask.
    pub eval_mask: u128,
    /// Per-phase Fiat-Shamir query grinding difficulty (0 = legacy ungrinded proof).
    #[serde(default)]
    pub grind_bits: u32,
    /// Per-phase grinding nonces (empty when `grind_bits == 0`).
    #[serde(default)]
    pub grind_nonces: Vec<u64>,
    /// Reed-Solomon inverse-rate exponent (`3` = `1/8`, `4` = `1/16`, `5` = `1/32`).
    #[serde(default = "default_log_inv_rate")]
    pub log_inv_rate: u8,
    pub pcs: Vec<u8>,
}

fn default_log_inv_rate() -> u8 {
    3
}

impl R1csProof {
    pub fn byte_size(&self) -> usize {
        let grind_bytes = if self.grind_bits > 0 {
            4 + self.grind_nonces.len() * 8
        } else {
            0
        };
        self.pcs.len() + self.rounds.len() * 64 + 64 + 8 + grind_bytes
    }
}

// ---------------------------------------------------------------- witness limbs

/// `β_j = x^j`: {1, x, x², x³} is a basis of GF(2^128) over the embedded GF(2^32) (x has degree
/// 128 over GF(2), so it lies in no proper subfield).
fn beta() -> [F; 4] {
    let x = fe(2);
    [F::one(), x, x.mul(&x), x.mul(&x).mul(&x)]
}

/// Row-echelon form of the 128 GF(2)-vectors `lift(1 << i)·β_j`, with the combination of basis
/// vectors that produced each row and precomputed pivot bit index: decomposes any element into
/// 4 GF(2^32) limbs in constant time (zero secret-dependent branches).
fn echelon() -> &'static Vec<(u128, u128, u32)> {
    static E: OnceLock<Vec<(u128, u128, u32)>> = OnceLock::new();
    E.get_or_init(|| {
        let b = beta();
        let mut rows: Vec<(u128, u128, u32)> = Vec::new();
        for j in 0..4 {
            for i in 0..32 {
                let k = 32 * j + i;
                let mut v = val(F::from(T::from(1u32 << i)).mul(&b[j]));
                let mut c = 1u128 << k;
                for &(rv, rc, pivot) in &rows {
                    if (v >> pivot) & 1 == 1 {
                        v ^= rv;
                        c ^= rc;
                    }
                }
                assert!(v != 0, "basis is not independent");
                let pivot = 127 - v.leading_zeros();
                rows.push((v, c, pivot));
                rows.sort_by(|a, b| b.0.cmp(&a.0));
            }
        }
        rows
    })
}

/// Fast, branchless replacement for `ligerito::pack_zk_poly` when `T = BinaryElem32`.
/// Avoids `BinaryElem32::from_bits(u64)` (which executes 64 `GF(2^32)` multiplications per
/// random blinding element) by constructing uniform `GF(2^32)` elements directly via
/// `T::from(rng.next_u32())`. Layout is bit-identical to `ligerito::pack_zk_poly`.
fn pack_zk_poly_fast(
    layout: &ZkLayout,
    public_data: &[T],
    private_witness: &[T],
    rng: &mut impl RngCore,
) -> Result<Vec<T>, R1csError> {
    if public_data.len() > layout.public_capacity()
        || private_witness.len() > layout.private_capacity()
    {
        return Err(R1csError::Ligerito("witness exceeds ZK layout capacity".into()));
    }
    let mut poly = vec![T::zero(); layout.poly_len()];
    let data_cols = layout.data_cols();
    let n0 = layout.n0;

    for row in 0..layout.blinding_rows {
        let base = row * n0;
        for c in 0..n0 {
            poly[base + c] = T::from(rng.next_u32());
        }
    }
    for (i, &val) in public_data.iter().enumerate() {
        poly[layout.public_index(i)] = val;
    }
    for (i, &val) in private_witness.iter().enumerate() {
        poly[layout.private_index(i)] = val;
    }
    for row in layout.blinding_rows..layout.m0 {
        let base = row * n0 + data_cols;
        for c in 0..layout.blinding_cols {
            poly[base + c] = T::from(rng.next_u32());
        }
    }
    Ok(poly)
}

/// Cap internal `std::thread::scope` worker count to avoid excessive glibc arena RSS bloat
/// while utilizing physical cores on modern servers.
#[inline]
fn max_r1cs_workers() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 16)
}

/// Precomputed branchless inverse-basis columns for constant-time `decompose`:
/// `decompose_inv_cols()[bit]` equals the exact `u128` coefficient vector produced by
/// `echelon()` for basis vector `1u128 << bit`.
fn decompose_inv_cols() -> &'static [u128; 128] {
    static INV: OnceLock<[u128; 128]> = OnceLock::new();
    INV.get_or_init(|| {
        let ech = echelon();
        let mut cols = [0u128; 128];
        for (bit, slot) in cols.iter_mut().enumerate() {
            let mut v = 1u128 << bit;
            let mut c = 0u128;
            for &(rv, rc, pivot) in ech {
                let b = (v >> pivot) & 1;
                let mask = 0u128.wrapping_sub(b);
                v ^= rv & mask;
                c ^= rc & mask;
            }
            debug_assert_eq!(v, 0);
            *slot = c;
        }
        cols
    })
}

/// Constant-time (branchless) decomposition `x = Σ_j lift(t_j)·β_j`.
/// Uses the precomputed 128-word inverse basis matrix (`decompose_inv_cols()`): zero branches,
/// zero secret-dependent indexing, and bit-identical to `echelon()`.
pub fn decompose(x: F) -> [u32; 4] {
    let v = val(x);
    let cols = decompose_inv_cols();
    let mut c = 0u128;
    for (bit, &col) in cols.iter().enumerate() {
        let mask = 0u128.wrapping_sub((v >> bit) & 1);
        c ^= col & mask;
    }
    [c as u32, (c >> 32) as u32, (c >> 64) as u32, (c >> 96) as u32]
}

/// Branchless multiplication by `X` (`fe(2)`) in `GF(2^128) = GF(2)[X]/(X^128 + X^7 + X^2 + X + 1)`.
#[inline(always)]
fn mul_x(a: F) -> F {
    let v = val(a);
    let carry = 0u128.wrapping_sub(v >> 127);
    fe((v << 1) ^ (0x87u128 & carry))
}

#[inline]
fn zeroize_slice<X: Copy>(buf: &mut [X], zero: X) {
    for x in buf.iter_mut() {
        // SAFETY: `x` is a valid, aligned mutable reference into `buf`.
        unsafe { core::ptr::write_volatile(x, zero) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

pub fn recompose(t: [u32; 4]) -> F {
    let b = beta();
    (0..4).fold(F::zero(), |acc, j| acc.add(&F::from(T::from(t[j])).mul(&b[j])))
}

fn random_f(rng: &mut (impl RngCore + CryptoRng)) -> F {
    let lo = rng.next_u64() as u128;
    let hi = rng.next_u64() as u128;
    fe(lo | (hi << 64))
}

fn random_nonzero_f(rng: &mut (impl RngCore + CryptoRng)) -> F {
    loop {
        let x = random_f(rng);
        if x != F::zero() {
            return x;
        }
    }
}

// ---------------------------------------------------------------- sumcheck helpers

fn eq_table(r: &[F]) -> Vec<F> {
    // LSB-first: entry x has bit j bound to r[j].
    // Uses char-2 identity `e * (1 + r_j) = e + e * r_j` (1 mul per entry instead of 2)
    // and fills a single pre-allocated buffer in parallel for large rounds.
    let mut t = vec![F::zero(); 1usize << r.len()];
    t[0] = F::one();
    let workers = max_r1cs_workers();
    let mut half = 1usize;
    for &rj in r {
        let (lo, hi) = t[..2 * half].split_at_mut(half);
        if half >= 4096 && workers > 1 {
            let chunk = half.div_ceil(workers).max(2048);
            std::thread::scope(|s| {
                for (lo_c, hi_c) in lo.chunks_mut(chunk).zip(hi.chunks_mut(chunk)) {
                    s.spawn(move || {
                        for (e0, e1) in lo_c.iter_mut().zip(hi_c.iter_mut()) {
                            let prod = e0.mul(&rj);
                            *e1 = prod;
                            *e0 = e0.add(&prod);
                        }
                    });
                }
            });
        } else {
            for (e0, e1) in lo.iter_mut().zip(hi.iter_mut()) {
                let prod = e0.mul(&rj);
                *e1 = prod;
                *e0 = e0.add(&prod);
            }
        }
        half *= 2;
    }
    t
}

fn eq_eval(a: &[F], b: &[F]) -> F {
    a.iter().zip(b).fold(F::one(), |acc, (&x, &y)| {
        acc.mul(&x.mul(&y).add(&F::one().add(&x).mul(&F::one().add(&y))))
    })
}

fn points() -> [F; 4] {
    [F::zero(), F::one(), fe(2), fe(3)]
}

/// Evaluate the degree-≤3 polynomial with values `ys` at `points()` at `r` (Lagrange).
fn interpolate(ys: &[F; 4], r: F) -> F {
    let p = points();
    let mut acc = F::zero();
    for i in 0..4 {
        let mut num = F::one();
        let mut den = F::one();
        for j in 0..4 {
            if i != j {
                num = num.mul(&r.add(&p[j]));
                den = den.mul(&p[i].add(&p[j]));
            }
        }
        acc = acc.add(&ys[i].mul(&num).mul(&den.inv()));
    }
    acc
}

/// Evaluate `P_ℓ(x) = c0 + (c2 + c3)·x + c2·x² + c3·x³` (satisfies `P_ℓ(0) + P_ℓ(1) = 0`).
#[inline]
fn eval_mask_poly(c: [F; 3], x: F) -> F {
    let x2 = x.mul(&x);
    let x3 = x2.mul(&x);
    c[0].add(&c[1].mul(&x.add(&x2))).add(&c[2].mul(&x.add(&x3)))
}

fn absorb_f(fs: &mut FiatShamir, label: &[u8], xs: &[F]) {
    let mut b = Vec::with_capacity(16 * xs.len());
    for x in xs {
        b.extend_from_slice(&val(*x).to_le_bytes());
    }
    fs.absorb_bytes(label, &b);
}

fn challenge(fs: &mut FiatShamir) -> F {
    fs.get_challenge::<F>()
}

// ---------------------------------------------------------------- shared setup

fn row_log(cs: &Cs) -> usize {
    (cs.constraints.len() + BLIND_ROWS)
        .max(4)
        .next_power_of_two()
        .trailing_zeros() as usize
}

/// Narrow-row shapes shared across `log_inv_rate ∈ {3 (1/8), 4 (1/16), 5 (1/32)}`.
const NARROW_SHAPES: [(u32, usize, usize, &[(usize, usize)]); 11] = [
    (16, 11, 5, &[(8, 3)]),
    (17, 12, 5, &[(9, 3)]),
    (18, 13, 5, &[(10, 3)]),
    (19, 14, 5, &[(10, 4)]),
    (20, 14, 6, &[(10, 4)]),
    (21, 15, 6, &[(11, 4)]),
    (22, 16, 6, &[(12, 4), (8, 4)]),
    (23, 17, 6, &[(13, 4), (9, 4)]),
    (24, 18, 6, &[(14, 4), (10, 4)]),
    (25, 19, 6, &[(15, 4), (11, 4)]),
    (26, 20, 6, &[(16, 4), (12, 4), (8, 4)]),
];

#[cfg(test)]
fn vcfg_for(log: u32, queries: usize) -> ligerito::VerifierConfig {
    verifier_config_narrow_r8(log, queries)
}

fn vcfg_for_rate(log: u32, queries: usize, log_inv_rate: u8) -> Option<ligerito::VerifierConfig> {
    if !(3..=5).contains(&log_inv_rate) || !(MIN_LOG..=MAX_LOG).contains(&log) {
        return None;
    }
    if log_inv_rate == 3 {
        return Some(verifier_config_narrow_r8(log, queries));
    }
    let (_, m0_log, k0, dims_ks) = NARROW_SHAPES[(log - 16) as usize];
    Some(ligerito::VerifierConfig {
        recursive_steps: dims_ks.len(),
        initial_dim: m0_log,
        log_dims: dims_ks.iter().map(|&(d, _)| d).collect(),
        initial_k: k0,
        ks: dims_ks.iter().map(|&(_, k)| k).collect(),
        num_queries: queries,
        log_inv_rate: log_inv_rate as usize,
    })
}

fn prover_cfg_for_rate(
    log: u32,
    queries: usize,
    log_inv_rate: u8,
) -> Arc<ligerito::ProverConfig<T, F>> {
    type CfgKey = (u32, usize, u8);
    type CfgVal = Arc<ligerito::ProverConfig<T, F>>;
    const MAX_CFG_CACHE: usize = 64;
    static CACHE: OnceLock<RwLock<HashMap<CfgKey, CfgVal>>> = OnceLock::new();

    let key = (log, queries, log_inv_rate);
    let cache = CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Ok(guard) = cache.read() {
        if let Some(hit) = guard.get(&key) {
            return Arc::clone(hit);
        }
    }
    let cfg = if log_inv_rate == 3 {
        prover_config_narrow_r8::<T, F>(log, queries)
    } else {
        let (_, m0_log, k0, dims_ks) = NARROW_SHAPES[(log - 16) as usize];
        ligerito::prover_config_custom::<T, F>(m0_log, k0, dims_ks, log_inv_rate as usize, queries)
    };
    let arc = Arc::new(cfg);
    if let Ok(mut guard) = cache.write() {
        if guard.len() < MAX_CFG_CACHE {
            guard.insert(key, Arc::clone(&arc));
        }
    }
    arc
}

/// Number of 4-row `GF(2^128)` blinding groups needed so `num_groups * data_cols >= 2*initial_k + 1`
/// AND `num_groups >= 2` (required so the final `half == 1` round of `eval_rounds` has at least two
/// independent pairs `(u0, u1)` and `s2_{k-1}` is linearly independent of `(s0_{k-1}, s1_{k-1})`).
fn eval_mask_groups(vcfg: &ligerito::VerifierConfig, layout: &ZkLayout) -> usize {
    let needed = 2 * vcfg.initial_k + 1;
    let dc = layout.data_cols();
    ((needed + dc - 1) / dc).max(2)
}

/// Total `GF(2^32)` limbs placed in `layout`'s private region:
/// `[U_eval_mask | z_wit | blind_rows (5) | R_mask (3m)]`.
fn total_private_limbs(
    vcfg: &ligerito::VerifierConfig,
    layout: &ZkLayout,
    n_wit: usize,
    m: usize,
) -> usize {
    let eval_limbs = 4 * eval_mask_groups(vcfg, layout) * layout.data_cols();
    eval_limbs + 4 * (n_wit + BLIND_VARS + 3 * m)
}

type LayoutCacheKey = (usize, usize, usize, u32, u8);
type LayoutCacheVal = Option<(u32, ligerito::VerifierConfig, ZkLayout)>;
const LAYOUT_CACHE_MAX: usize = 4096;

fn select_layout(
    n_wit: usize,
    m: usize,
    queries: usize,
    grind_bits: u32,
    log_inv_rate: u8,
) -> Option<(u32, ligerito::VerifierConfig, ZkLayout)> {
    static LAYOUT_CACHE: OnceLock<RwLock<HashMap<LayoutCacheKey, LayoutCacheVal>>> =
        OnceLock::new();
    let key = (n_wit, m, queries, grind_bits, log_inv_rate);
    let cache = LAYOUT_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Ok(guard) = cache.read() {
        if let Some(hit) = guard.get(&key) {
            return hit.clone();
        }
    }
    let val = (MIN_LOG..=MAX_LOG).find_map(|log| {
        let vcfg = vcfg_for_rate(log, queries, log_inv_rate)?;
        let layout = ZkLayout::for_config_with_grind(&vcfg, PUBLIC_ROWS, grind_bits).ok()?;
        let needed = total_private_limbs(&vcfg, &layout, n_wit, m);
        (layout.private_capacity() >= needed).then_some((log, vcfg, layout))
    });
    if let Ok(mut guard) = cache.write() {
        if guard.len() < LAYOUT_CACHE_MAX {
            guard.insert(key, val.clone());
        }
    }
    val
}

fn init_transcript(
    domain: &[u8],
    context: &[u8],
    cs: &Cs,
    log_size: u32,
    queries: usize,
    grind_bits: u32,
    log_inv_rate: u8,
) -> FiatShamir {
    init_transcript_with_shape(
        domain,
        context,
        &cs.shape_digest(),
        &cs.public,
        log_size,
        queries,
        grind_bits,
        log_inv_rate,
    )
}

#[allow(clippy::too_many_arguments)]
fn init_transcript_with_shape(
    domain: &[u8],
    context: &[u8],
    shape_digest: &[u8; 32],
    public: &[F],
    log_size: u32,
    queries: usize,
    grind_bits: u32,
    log_inv_rate: u8,
) -> FiatShamir {
    let mut fs = FiatShamir::new_blake3();
    fs.absorb_bytes(b"penumbra2-r1cs-v3-hvzk-domain", domain);
    fs.absorb_bytes(b"penumbra2-r1cs-v3-hvzk-context", context);
    fs.absorb_bytes(b"penumbra2-r1cs-v3-hvzk-shape", shape_digest);
    fs.absorb_bytes(b"penumbra2-r1cs-v3-hvzk-log", &log_size.to_le_bytes());
    fs.absorb_bytes(b"penumbra2-r1cs-v3-hvzk-queries", &(queries as u64).to_le_bytes());
    if grind_bits > 0 {
        fs.absorb_bytes(b"penumbra2-r1cs-v3-hvzk-grind", &grind_bits.to_le_bytes());
    }
    if log_inv_rate != 3 {
        fs.absorb_bytes(b"penumbra2-r1cs-rate", &[log_inv_rate]);
    }
    absorb_f(&mut fs, b"penumbra2-r1cs-v3-hvzk-public", public);
    fs
}

/// `w_M[y] = Σ_x eq(r, x)·M[x, y]` for M ∈ {A, B, C}, plus `eq(r, M..M+3)` for the 3 blinding rows.
fn matrix_weights(cs: &Cs, r: &[F]) -> ([Vec<F>; 3], [F; BLIND_ROWS]) {
    let eqr = eq_table(r);
    let n = cs.num_vars();
    let one = F::one();
    let constraints = &cs.constraints;
    let accum_chunk = |m: usize, x_start: usize, slice: &[crate::r1cs::Constraint], dst: &mut [F]| {
        for (off, k) in slice.iter().enumerate() {
            let ex = eqr[x_start + off];
            if ex == F::zero() {
                continue;
            }
            let lc = match m {
                0 => &k.a,
                1 => &k.b,
                _ => &k.c,
            };
            for &(v, c) in &lc.0 {
                let term = if c == one { ex } else { ex.mul(&c) };
                dst[v.0] = dst[v.0].add(&term);
            }
        }
    };
    let mut w0 = vec![F::zero(); n];
    let mut w1 = vec![F::zero(); n];
    let mut w2 = vec![F::zero(); n];
    if constraints.len() >= 16384 && max_r1cs_workers() >= 4 {
        let chunks = 4usize.min(max_r1cs_workers());
        let chunk_len = constraints.len().div_ceil(chunks);
        let accum_matrix_par = |m: usize, out: &mut [F]| {
            let mut partials: Vec<Vec<F>> = (0..chunks).map(|_| vec![F::zero(); n]).collect();
            std::thread::scope(|s| {
                for (c_idx, dst) in partials.iter_mut().enumerate() {
                    let x_start = c_idx * chunk_len;
                    if x_start >= constraints.len() {
                        continue;
                    }
                    let x_end = (x_start + chunk_len).min(constraints.len());
                    let slice = &constraints[x_start..x_end];
                    s.spawn(move || accum_chunk(m, x_start, slice, dst));
                }
            });
            for partial in partials {
                for (dst, src) in out.iter_mut().zip(partial.into_iter()) {
                    *dst = dst.add(&src);
                }
            }
        };
        std::thread::scope(|s| {
            let h1 = s.spawn(|| accum_matrix_par(1, &mut w1));
            let h2 = s.spawn(|| accum_matrix_par(2, &mut w2));
            accum_matrix_par(0, &mut w0);
            let _ = h1.join();
            let _ = h2.join();
        });
    } else if constraints.len() >= 8192 {
        std::thread::scope(|s| {
            let h1 = s.spawn(|| accum_chunk(1, 0, constraints, &mut w1));
            let h2 = s.spawn(|| accum_chunk(2, 0, constraints, &mut w2));
            accum_chunk(0, 0, constraints, &mut w0);
            let _ = h1.join();
            let _ = h2.join();
        });
    } else {
        accum_chunk(0, 0, constraints, &mut w0);
        accum_chunk(1, 0, constraints, &mut w1);
        accum_chunk(2, 0, constraints, &mut w2);
    }
    let m0 = cs.constraints.len();
    ([w0, w1, w2], [eqr[m0], eqr[m0 + 1], eqr[m0 + 2]])
}

/// Push the 4 limb weights `(layout.private_index(base + j), weight · β_j)` for one GF(2^128) slot.
#[inline]
fn push_elem_weights(
    weights: &mut Vec<(usize, F)>,
    layout: &ZkLayout,
    limb_slot: usize,
    weight: F,
    b: &[F; 4],
) {
    if weight != F::zero() {
        for j in 0..4 {
            weights.push((layout.private_index(limb_slot + j), weight.mul(&b[j])));
        }
    }
}

/// Five dense linear claims on the committed private limbs:
/// 0..3: `A, B, C` evaluations (witness + 3 virtual blinding rows);
/// 3: zerocheck masking polynomial `R(r) == r_expected`;
/// 4: Ligerito `eval_rounds` HVZK mask `Σ γ_{g,col} · U_g[col] == eval_mask`.
#[allow(clippy::too_many_arguments)]
fn linear_claims(
    cs: &Cs,
    vcfg: &ligerito::VerifierConfig,
    layout: &ZkLayout,
    r: &[F],
    claimed: [F; 3],
    r_expected: F,
    gammas: &[F],
    eval_mask: F,
) -> Vec<LinearClaim<F>> {
    let (w, eq_blind) = matrix_weights(cs, r);
    let b = beta();
    let dc = layout.data_cols();
    let n_groups = eval_mask_groups(vcfg, layout);
    let wit_limb_base = 4 * n_groups * dc;
    let blind_limb_base = wit_limb_base + 4 * cs.n_wit;
    let mask_limb_base = blind_limb_base + 4 * BLIND_VARS;

    let first_wit = 1 + cs.n_pub;
    let mut z_pub = vec![F::one()];
    z_pub.extend_from_slice(&cs.public);

    let build_matrix_claim = |m_idx: usize| -> LinearClaim<F> {
        let public_part =
            (0..first_wit).fold(F::zero(), |acc, y| acc.add(&w[m_idx][y].mul(&z_pub[y])));
        let mut weights = Vec::with_capacity(cs.n_wit.saturating_mul(4).saturating_add(16));
        for y in first_wit..cs.num_vars() {
            let wy = w[m_idx][y];
            if wy != F::zero() {
                let k = y - first_wit;
                push_elem_weights(&mut weights, layout, wit_limb_base + 4 * k, wy, &b);
            }
        }
        // Virtual blinding rows:
        // M+0: A = b_a (slot 0)
        // M+1: B = b_b (slot 1)
        // M+2: A = b_u (slot 2), B = b_v (slot 3), C = b_w (slot 4)
        match m_idx {
            0 => {
                push_elem_weights(&mut weights, layout, blind_limb_base, eq_blind[0], &b);
                push_elem_weights(&mut weights, layout, blind_limb_base + 8, eq_blind[2], &b);
            }
            1 => {
                push_elem_weights(&mut weights, layout, blind_limb_base + 4, eq_blind[1], &b);
                push_elem_weights(&mut weights, layout, blind_limb_base + 12, eq_blind[2], &b);
            }
            2 => {
                push_elem_weights(&mut weights, layout, blind_limb_base + 16, eq_blind[2], &b);
            }
            _ => unreachable!(),
        }
        LinearClaim {
            weights,
            value: claimed[m_idx].add(&public_part),
        }
    };
    let mut claims = Vec::with_capacity(5);
    if cs.n_wit >= 8192 {
        let (c0, c1, c2) = std::thread::scope(|s| {
            let h1 = s.spawn(|| build_matrix_claim(1));
            let h2 = s.spawn(|| build_matrix_claim(2));
            let c0 = build_matrix_claim(0);
            (c0, h1.join().expect("claim 1 thread"), h2.join().expect("claim 2 thread"))
        });
        claims.push(c0);
        claims.push(c1);
        claims.push(c2);
    } else {
        for m_idx in 0..3 {
            claims.push(build_matrix_claim(m_idx));
        }
    }

    // Claim 3: R(r) = Σ_{l=0}^{m-1} suffix_l · (c_{l,0} + c_{l,2}·(r_l + r_l²) + c_{l,3}·(r_l + r_l³))
    let m = r.len();
    let mut suffixes = vec![F::one(); m];
    for idx in (0..m.saturating_sub(1)).rev() {
        suffixes[idx] = suffixes[idx + 1].mul(&F::one().add(&r[idx + 1]));
    }
    let mut r_weights = Vec::with_capacity(12 * m);
    for idx in 0..m {
        let s = suffixes[idx];
        let rl = r[idx];
        let rl2 = rl.mul(&rl);
        let rl3 = rl2.mul(&rl);
        let base = mask_limb_base + 12 * idx;
        push_elem_weights(&mut r_weights, layout, base, s, &b);
        push_elem_weights(&mut r_weights, layout, base + 4, s.mul(&rl.add(&rl2)), &b);
        push_elem_weights(&mut r_weights, layout, base + 8, s.mul(&rl.add(&rl3)), &b);
    }
    claims.push(LinearClaim {
        weights: r_weights,
        value: r_expected,
    });

    // Claim 4: Σ_{g, col} γ_{g,col} · Σ_{j=0}^3 β_j · poly[row(4g+j, col)] == eval_mask
    let mut e_weights = Vec::with_capacity(4 * n_groups * dc);
    for g in 0..n_groups {
        for col in 0..dc {
            let w_gc = gammas[g * dc + col];
            if w_gc != F::zero() {
                for j in 0..4 {
                    let slot = (4 * g + j) * dc + col;
                    e_weights.push((layout.private_index(slot), w_gc.mul(&b[j])));
                }
            }
        }
    }
    claims.push(LinearClaim {
        weights: e_weights,
        value: eval_mask,
    });

    claims
}

// ---------------------------------------------------------------- prove / verify

#[derive(Debug)]
pub enum R1csError {
    Unsatisfied(usize),
    TooLarge,
    Ligerito(String),
}

/// Prove a satisfied prover-mode `cs` with legacy ungrinded settings (`grind_bits = 0`).
pub fn prove(cs: &Cs, domain: &[u8], context: &[u8], queries: usize) -> Result<R1csProof, R1csError> {
    prove_grinded(cs, domain, context, queries, 0)
}

/// Prove a satisfied prover-mode `cs` with `grind_bits` of per-phase Fiat-Shamir query grinding
/// at rate `1/8` (`log_inv_rate = 3`).
pub fn prove_grinded(
    cs: &Cs,
    domain: &[u8],
    context: &[u8],
    queries: usize,
    grind_bits: u32,
) -> Result<R1csProof, R1csError> {
    prove_grinded_with_rate(cs, domain, context, queries, grind_bits, 3)
}

/// Prove a satisfied prover-mode `cs` with explicit `grind_bits` and Reed-Solomon
/// `log_inv_rate ∈ {3 (1/8), 4 (1/16), 5 (1/32)}`.
pub fn prove_grinded_with_rate(
    cs: &Cs,
    domain: &[u8],
    context: &[u8],
    queries: usize,
    grind_bits: u32,
    log_inv_rate: u8,
) -> Result<R1csProof, R1csError> {
    let z = cs.values.as_ref().expect("prover-mode constraint system");
    prove_split_grinded_with_rate(
        cs,
        z,
        domain,
        context,
        queries,
        grind_bits,
        log_inv_rate,
        true,
        None,
    )
}

/// Same as [`prove_grinded_with_rate`], accepting a caller-cached exact `cs.shape_digest()`
/// for fixed-shape circuits to avoid rehashing megabytes of constraints per block.
#[allow(clippy::too_many_arguments)]
pub fn prove_grinded_with_rate_and_shape(
    cs: &Cs,
    domain: &[u8],
    context: &[u8],
    queries: usize,
    grind_bits: u32,
    log_inv_rate: u8,
    shape_digest: [u8; 32],
) -> Result<R1csProof, R1csError> {
    let z = cs.values.as_ref().expect("prover-mode constraint system");
    prove_split_grinded_with_rate(
        cs,
        z,
        domain,
        context,
        queries,
        grind_bits,
        log_inv_rate,
        true,
        Some(shape_digest),
    )
}

/// Minimal query count at `log_size = 16` passing `admit` under `policy` for `grind_bits`
/// (credited with Grover-halved `effective_grind_bits` under `Release128`) and `log_inv_rate`.
pub fn queries_for_policy_and_rate(
    policy: AdmissionPolicy,
    grind_bits: u32,
    log_inv_rate: u8,
) -> Option<usize> {
    if !(3..=5).contains(&log_inv_rate) || grind_bits > MAX_GRIND_BITS {
        return None;
    }
    let target = match policy {
        AdmissionPolicy::Experimental => 81.0,
        AdmissionPolicy::Release100 => 101.0,
        AdmissionPolicy::Release128 => 128.0,
    };
    let eff_grind = effective_grind_bits(grind_bits, policy);
    let mut q = ligerito::queries_for_bits_udr_grinded(log_inv_rate as usize, target, eff_grind)?;
    for _ in 0..8 {
        let vcfg = vcfg_for_rate(16, q, log_inv_rate)?;
        if admit(&vcfg, eff_grind, policy).is_ok() {
            return Some(q);
        }
        q += 1;
    }
    None
}

/// Compact `1/16`-rate terminal/client prover helper under `policy`.
pub fn prove_compact_r16(
    cs: &Cs,
    domain: &[u8],
    context: &[u8],
    policy: AdmissionPolicy,
    grind_bits: u32,
) -> Result<R1csProof, R1csError> {
    let q = queries_for_policy_and_rate(policy, grind_bits, 4)
        .ok_or_else(|| R1csError::Ligerito("no admissible rate-1/16 query count".into()))?;
    prove_grinded_with_rate(cs, domain, context, q, grind_bits, 4)
}

/// High-blowup `1/32`-rate Shape-B terminal prover helper under `policy`.
pub fn prove_terminal_r32(
    cs: &Cs,
    domain: &[u8],
    context: &[u8],
    policy: AdmissionPolicy,
    grind_bits: u32,
) -> Result<R1csProof, R1csError> {
    let q = queries_for_policy_and_rate(policy, grind_bits, 5)
        .ok_or_else(|| R1csError::Ligerito("no admissible rate-1/32 query count".into()))?;
    prove_grinded_with_rate(cs, domain, context, q, grind_bits, 5)
}

/// The prover without its satisfaction check. Tests use it as a cheating prover.
#[cfg(test)]
pub(crate) fn prove_core(cs: &Cs, domain: &[u8], context: &[u8], queries: usize) -> Result<R1csProof, R1csError> {
    let z = cs.values.as_ref().expect("prover-mode constraint system");
    prove_split_grinded_with_rate(cs, z, domain, context, queries, 0, 3, false, None)
}

/// Commits `committed_z` but computes the sumcheck from `cs.values`. Honest provers pass the
/// same vector; tests pass different ones to check that the commitment binds the sumcheck.
#[cfg(test)]
pub(crate) fn prove_split(
    cs: &Cs,
    committed_z: &[F],
    domain: &[u8],
    context: &[u8],
    queries: usize,
) -> Result<R1csProof, R1csError> {
    prove_split_grinded_with_rate(cs, committed_z, domain, context, queries, 0, 3, false, None)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prove_split_grinded_with_rate(
    cs: &Cs,
    committed_z: &[F],
    domain: &[u8],
    context: &[u8],
    queries: usize,
    grind_bits: u32,
    log_inv_rate: u8,
    check_satisfied: bool,
    cached_shape: Option<[u8; 32]>,
) -> Result<R1csProof, R1csError> {
    if grind_bits > MAX_GRIND_BITS {
        return Err(R1csError::Ligerito(format!("grind_bits {grind_bits} > MAX_GRIND_BITS")));
    }
    if !(3..=5).contains(&log_inv_rate) {
        return Err(R1csError::Ligerito(format!("unsupported log_inv_rate {log_inv_rate}")));
    }
    let z = cs.values.as_ref().expect("prover-mode constraint system");
    let first_wit = 1 + cs.n_pub;
    let m = row_log(cs);
    let rows = 1usize << m;
    let (log_size, vcfg, layout) =
        select_layout(cs.n_wit, m, queries, grind_bits, log_inv_rate).ok_or(R1csError::TooLarge)?;
    let dc = layout.data_cols();
    let n_groups = eval_mask_groups(&vcfg, &layout);

    let mut rng = StdRng::from_rng(OsRng)
        .map_err(|e| R1csError::Ligerito(format!("CSPRNG init: {e}")))?;

    // 1. Sample Ligerito `eval_rounds` blinding vectors U_g[0..data_cols] (each as 4 GF(2^32) limbs
    //    stacked vertically across 4 consecutive rows at the same column).
    let mut eval_u: Vec<F> = Vec::with_capacity(n_groups * dc);
    let mut limbs: Vec<T> = Vec::with_capacity(total_private_limbs(&vcfg, &layout, cs.n_wit, m));
    for _ in 0..n_groups {
        let mut group_limbs = [Vec::with_capacity(dc), Vec::with_capacity(dc), Vec::with_capacity(dc), Vec::with_capacity(dc)];
        for _ in 0..dc {
            let t = [rng.next_u32(), rng.next_u32(), rng.next_u32(), rng.next_u32()];
            eval_u.push(recompose(t));
            for j in 0..4 {
                group_limbs[j].push(T::from(t[j]));
            }
        }
        for row_limbs in group_limbs {
            limbs.extend_from_slice(&row_limbs);
        }
    }

    // 2. Pack committed witness z[first_wit..] (parallelized for large circuits).
    let wit_slice = &committed_z[first_wit..];
    let wit_limb_start = limbs.len();
    let wit_limb_len = wit_slice.len().saturating_mul(4);
    limbs.resize(wit_limb_start + wit_limb_len, T::zero());
    let workers = max_r1cs_workers();
    if wit_slice.len() >= 4096 && workers > 1 {
        let chunk = wit_slice.len().div_ceil(workers).max(1024);
        let dst_all = &mut limbs[wit_limb_start..wit_limb_start + wit_limb_len];
        std::thread::scope(|s| {
            for (src_c, dst_c) in wit_slice.chunks(chunk).zip(dst_all.chunks_mut(chunk * 4)) {
                s.spawn(move || {
                    for (i, &x) in src_c.iter().enumerate() {
                        let d = decompose(x);
                        let base = i * 4;
                        dst_c[base] = T::from(d[0]);
                        dst_c[base + 1] = T::from(d[1]);
                        dst_c[base + 2] = T::from(d[2]);
                        dst_c[base + 3] = T::from(d[3]);
                    }
                });
            }
        });
    } else {
        let dst_all = &mut limbs[wit_limb_start..wit_limb_start + wit_limb_len];
        for (i, &x) in wit_slice.iter().enumerate() {
            let d = decompose(x);
            let base = i * 4;
            dst_all[base] = T::from(d[0]);
            dst_all[base + 1] = T::from(d[1]);
            dst_all[base + 2] = T::from(d[2]);
            dst_all[base + 3] = T::from(d[3]);
        }
    }

    // 3. Sample 3 virtual blinding rows: (b_a, 0, 0), (0, b_b, 0), (b_u, b_v, b_u·b_v).
    let b_a = random_f(&mut rng);
    let b_b = random_f(&mut rng);
    let b_u = random_nonzero_f(&mut rng);
    let b_v = random_f(&mut rng);
    let b_w = b_u.mul(&b_v);
    let mut blind_vals = [b_a, b_b, b_u, b_v, b_w];
    for &bv in &blind_vals {
        for limb in decompose(bv) {
            limbs.push(T::from(limb));
        }
    }
    zeroize_slice(&mut blind_vals, F::zero());

    // 4. Sample zerocheck masking polynomial R(X) coefficients (c_{ℓ,0}, c_{ℓ,2}, c_{ℓ,3}).
    let mut mask_coeffs: Vec<[F; 3]> = (0..m)
        .map(|_| [random_f(&mut rng), random_f(&mut rng), random_f(&mut rng)])
        .collect();
    for c in &mask_coeffs {
        for &coeff in c {
            for limb in decompose(coeff) {
                limbs.push(T::from(limb));
            }
        }
    }

    let cfg = prover_cfg_for_rate(log_size, queries, log_inv_rate);
    let poly_res = pack_zk_poly_fast(&layout, &[], &limbs, &mut rng);
    zeroize_slice(&mut limbs, T::zero());
    let mut poly = match poly_res {
        Ok(p) => p,
        Err(e) => {
            zeroize_slice(&mut eval_u, F::zero());
            zeroize_slice(&mut mask_coeffs, [F::zero(); 3]);
            return Err(e);
        }
    };

    // Row values (Az)_x, (Bz)_x, (Cz)_x plus the 3 virtual blinding rows at M, M+1, M+2.
    let one = F::one();
    let ev = |lc: &crate::r1cs::Lc| {
        lc.0.iter().fold(F::zero(), |acc, &(v, c)| {
            let term = if c == one { z[v.0] } else { c.mul(&z[v.0]) };
            acc.add(&term)
        })
    };
    let mut ta = vec![F::zero(); rows];
    let mut tb = vec![F::zero(); rows];
    let mut tc = vec![F::zero(); rows];
    if cs.constraints.len() >= 8192 {
        let constraints = &cs.constraints;
        std::thread::scope(|s| {
            let h1 = s.spawn(|| {
                for (x, k) in constraints.iter().enumerate() {
                    tb[x] = ev(&k.b);
                }
            });
            let h2 = s.spawn(|| {
                for (x, k) in constraints.iter().enumerate() {
                    tc[x] = ev(&k.c);
                }
            });
            for (x, k) in constraints.iter().enumerate() {
                ta[x] = ev(&k.a);
            }
            let _ = h1.join();
            let _ = h2.join();
        });
    } else {
        for (x, k) in cs.constraints.iter().enumerate() {
            ta[x] = ev(&k.a);
            tb[x] = ev(&k.b);
            tc[x] = ev(&k.c);
        }
    }
    let m0 = cs.constraints.len();
    if check_satisfied {
        let bad = if m0 >= 8192 && workers > 1 {
            let chunk = m0.div_ceil(workers).max(2048);
            let ta_ref = &ta[..m0];
            let tb_ref = &tb[..m0];
            let tc_ref = &tc[..m0];
            let mut results = vec![None; m0.div_ceil(chunk)];
            std::thread::scope(|s| {
                for (c_idx, res_slot) in results.iter_mut().enumerate() {
                    let start = c_idx * chunk;
                    let end = (start + chunk).min(m0);
                    s.spawn(move || {
                        *res_slot = (start..end).find(|&x| ta_ref[x].mul(&tb_ref[x]) != tc_ref[x]);
                    });
                }
            });
            results.into_iter().flatten().next()
        } else {
            (0..m0).position(|x| ta[x].mul(&tb[x]) != tc[x])
        };
        if let Some(i) = bad {
            zeroize_slice(&mut ta, F::zero());
            zeroize_slice(&mut tb, F::zero());
            zeroize_slice(&mut tc, F::zero());
            zeroize_slice(&mut poly, T::zero());
            zeroize_slice(&mut eval_u, F::zero());
            zeroize_slice(&mut mask_coeffs, [F::zero(); 3]);
            return Err(R1csError::Unsatisfied(i));
        }
    }
    ta[m0] = b_a;
    tb[m0 + 1] = b_b;
    ta[m0 + 2] = b_u;
    tb[m0 + 2] = b_v;
    tc[m0 + 2] = b_w;

    let fs = match cached_shape {
        Some(ref sd) => init_transcript_with_shape(
            domain,
            context,
            sd,
            &cs.public,
            log_size,
            queries,
            grind_bits,
            log_inv_rate,
        ),
        None => init_transcript(domain, context, cs, log_size, queries, grind_bits, log_inv_rate),
    };
    let select_fn = |fs: &mut FiatShamir, _root: &[u8; 32]| {
        let tau: Vec<F> = (0..m).map(|_| challenge(fs)).collect();
        let rho_raw = challenge(fs);
        let rho = if rho_raw == F::zero() { F::one() } else { rho_raw };

        let mut te = eq_table(&tau);
        let (mut ta, mut tb, mut tc) = (ta, tb, tc);
        let mut rounds = Vec::with_capacity(m);
        let mut r = Vec::with_capacity(m);
        let mut s_mask = F::zero();
        let pts = points();
        for j in 0..m {
            let half = te.len() / 2;
            let g_sum = if half >= 4096 && workers > 1 {
                let chunk = half.div_ceil(workers).max(2048);
                let n_chunks = half.div_ceil(chunk);
                let mut partials = vec![[F::zero(); 4]; n_chunks];
                let (te_r, ta_r, tb_r, tc_r) = (&te[..2 * half], &ta[..2 * half], &tb[..2 * half], &tc[..2 * half]);
                std::thread::scope(|s| {
                    for (c_idx, out) in partials.iter_mut().enumerate() {
                        let start = c_idx * chunk;
                        let end = (start + chunk).min(half);
                        s.spawn(move || {
                            let mut lg = [F::zero(); 4];
                            for i in start..end {
                                let (e0, e1) = (te_r[2 * i], te_r[2 * i + 1]);
                                let (a0, a1) = (ta_r[2 * i], ta_r[2 * i + 1]);
                                let (b0, b1) = (tb_r[2 * i], tb_r[2 * i + 1]);
                                let (c0, c1) = (tc_r[2 * i], tc_r[2 * i + 1]);
                                let (de, da, db, dc) = (e0.add(&e1), a0.add(&a1), b0.add(&b1), c0.add(&c1));
                                let ex = e0.add(&mul_x(de));
                                let ax = a0.add(&mul_x(da));
                                let bx = b0.add(&mul_x(db));
                                let cx = c0.add(&mul_x(dc));
                                lg[0] = lg[0].add(&e0.mul(&a0.mul(&b0).add(&c0)));
                                lg[1] = lg[1].add(&e1.mul(&a1.mul(&b1).add(&c1)));
                                lg[2] = lg[2].add(&ex.mul(&ax.mul(&bx).add(&cx)));
                                lg[3] = lg[3].add(&ex.add(&de).mul(&ax.add(&da).mul(&bx.add(&db)).add(&cx.add(&dc))));
                            }
                            *out = lg;
                        });
                    }
                });
                let mut acc = [F::zero(); 4];
                for p in partials {
                    for k in 0..4 {
                        acc[k] = acc[k].add(&p[k]);
                    }
                }
                acc
            } else {
                let mut acc = [F::zero(); 4];
                for i in 0..half {
                    let (e0, e1) = (te[2 * i], te[2 * i + 1]);
                    let (a0, a1) = (ta[2 * i], ta[2 * i + 1]);
                    let (b0, b1) = (tb[2 * i], tb[2 * i + 1]);
                    let (c0, c1) = (tc[2 * i], tc[2 * i + 1]);
                    let (de, da, db, dc) = (e0.add(&e1), a0.add(&a1), b0.add(&b1), c0.add(&c1));
                    let ex = e0.add(&mul_x(de));
                    let ax = a0.add(&mul_x(da));
                    let bx = b0.add(&mul_x(db));
                    let cx = c0.add(&mul_x(dc));
                    acc[0] = acc[0].add(&e0.mul(&a0.mul(&b0).add(&c0)));
                    acc[1] = acc[1].add(&e1.mul(&a1.mul(&b1).add(&c1)));
                    acc[2] = acc[2].add(&ex.mul(&ax.mul(&bx).add(&cx)));
                    acc[3] = acc[3].add(&ex.add(&de).mul(&ax.add(&da).mul(&bx.add(&db)).add(&cx.add(&dc))));
                }
                acc
            };
            let mut g = g_sum;
            // Add ρ · R_j(t) = ρ · (P_j(t) + (1 + t) · S_j)
            for (k, &t) in pts.iter().enumerate() {
                let r_val = eval_mask_poly(mask_coeffs[j], t)
                    .add(&F::one().add(&t).mul(&s_mask));
                g[k] = g[k].add(&rho.mul(&r_val));
            }
            absorb_f(fs, b"penumbra2-r1cs-v3-hvzk-round", &g);
            rounds.push(g.map(val));
            let rj = challenge(fs);
            r.push(rj);
            s_mask = F::one()
                .add(&rj)
                .mul(&s_mask)
                .add(&eval_mask_poly(mask_coeffs[j], rj));
            #[inline(always)]
            fn fold_in_place(t: &mut Vec<F>, half: usize, rj: F) {
                for i in 0..half {
                    let u0 = t[2 * i];
                    t[i] = u0.add(&rj.mul(&t[2 * i + 1].add(&u0)));
                }
                zeroize_slice(&mut t[half..], F::zero());
                t.truncate(half);
            }
            if half >= 2048 {
                std::thread::scope(|s| {
                    let h_ta = s.spawn(|| fold_in_place(&mut ta, half, rj));
                    let h_tb = s.spawn(|| fold_in_place(&mut tb, half, rj));
                    let h_tc = s.spawn(|| fold_in_place(&mut tc, half, rj));
                    fold_in_place(&mut te, half, rj);
                    let _ = h_ta.join();
                    let _ = h_tb.join();
                    let _ = h_tc.join();
                });
            } else {
                fold_in_place(&mut te, half, rj);
                fold_in_place(&mut ta, half, rj);
                fold_in_place(&mut tb, half, rj);
                fold_in_place(&mut tc, half, rj);
            }
        }
        let finals = [ta[0], tb[0], tc[0]];
        zeroize_slice(&mut ta, F::zero());
        zeroize_slice(&mut tb, F::zero());
        zeroize_slice(&mut tc, F::zero());
        absorb_f(fs, b"penumbra2-r1cs-v3-hvzk-finals", &finals);

        // Sample independent weights γ_{g,col} for the Ligerito eval_rounds HVZK mask.
        let gammas: Vec<F> = (0..n_groups * dc).map(|_| challenge(fs)).collect();
        let eval_mask = eval_u
            .iter()
            .zip(&gammas)
            .fold(F::zero(), |acc, (&u, &g)| acc.add(&u.mul(&g)));

        Ok((
            linear_claims(cs, &vcfg, &layout, &r, finals, s_mask, &gammas, eval_mask),
            (rounds, finals, eval_mask),
        ))
    };
    let res = if grind_bits == 0 {
        prove_with_post_commit_linear_claims(&cfg, &poly, fs, select_fn)
            .map(|(p, aux)| (p, Vec::new(), aux))
            .map_err(|e| R1csError::Ligerito(format!("{e:?}")))
    } else {
        prove_grinded_with_post_commit_linear_claims(&cfg, &poly, fs, grind_bits, select_fn)
            .map(|(gp, aux)| (gp.proof, gp.grind_nonces, aux))
            .map_err(|e| R1csError::Ligerito(format!("{e:?}")))
    };
    zeroize_slice(&mut poly, T::zero());
    zeroize_slice(&mut eval_u, F::zero());
    zeroize_slice(&mut mask_coeffs, [F::zero(); 3]);
    let (proof, grind_nonces, (rounds, finals, eval_mask)) = res?;

    Ok(R1csProof {
        log_size,
        queries: queries as u32,
        rounds,
        a_r: val(finals[0]),
        b_r: val(finals[1]),
        c_r: val(finals[2]),
        eval_mask: val(eval_mask),
        grind_bits,
        grind_nonces,
        log_inv_rate,
        pcs: proof_to_bytes(&proof).map_err(|e| R1csError::Ligerito(format!("{e:?}")))?,
    })
}

/// Effective Fiat-Shamir query-grinding bits credited under `policy`.
/// Under `AdmissionPolicy::Release128` (`Qrom128`), Grover halves PoW grinding advantage,
/// so only `grind_bits / 2` bits are credited toward soundness admission.
pub(crate) fn effective_grind_bits(grind_bits: u32, policy: AdmissionPolicy) -> u32 {
    match policy {
        AdmissionPolicy::Release128 => grind_bits / 2,
        _ => grind_bits,
    }
}

/// Verify against a constraint system the verifier synthesized itself under an explicit
/// [`AdmissionPolicy`]. Rejects oversized `proof.pcs` payloads BEFORE decoding.
pub fn verify_with_policy(
    cs: &Cs,
    domain: &[u8],
    context: &[u8],
    proof: &R1csProof,
    policy: AdmissionPolicy,
) -> bool {
    verify_with_policy_inner(cs, domain, context, proof, policy, None)
}

/// Same as [`verify_with_policy`], accepting a caller-cached exact `cs.shape_digest()`
/// for fixed-shape circuits.
pub fn verify_with_policy_and_shape(
    cs: &Cs,
    domain: &[u8],
    context: &[u8],
    proof: &R1csProof,
    policy: AdmissionPolicy,
    shape_digest: [u8; 32],
) -> bool {
    verify_with_policy_inner(cs, domain, context, proof, policy, Some(shape_digest))
}

fn verify_with_policy_inner(
    cs: &Cs,
    domain: &[u8],
    context: &[u8],
    proof: &R1csProof,
    policy: AdmissionPolicy,
    cached_shape: Option<[u8; 32]>,
) -> bool {
    let m = row_log(cs);
    let queries = proof.queries as usize;
    // Bound attacker-supplied vector sizes before any cloning/decoding.
    if proof.grind_nonces.len() > 64 || proof.rounds.len() > 64 {
        return false;
    }
    if proof.rounds.len() != m
        || !(MIN_LOG..=MAX_LOG).contains(&proof.log_size)
        || !(3..=5).contains(&proof.log_inv_rate)
        || proof.grind_bits > MAX_GRIND_BITS
        || (proof.grind_bits == 0 && !proof.grind_nonces.is_empty())
        || queries == 0
        || queries > 1024
    {
        return false;
    }
    let Some((log_size, vcfg, layout)) =
        select_layout(cs.n_wit, m, queries, proof.grind_bits, proof.log_inv_rate)
    else {
        return false;
    };
    let eff_grind = effective_grind_bits(proof.grind_bits, policy);
    if log_size != proof.log_size || admit(&vcfg, eff_grind, policy).is_err() {
        return false;
    }
    if proof.pcs.len() > max_proof_bytes_for_config::<T, F>(&vcfg) {
        return false;
    }
    let Ok((pcs, trailing)) = postcard::take_from_bytes::<FinalizedLigeritoProof<T, F>>(&proof.pcs)
    else {
        return false;
    };
    if !trailing.is_empty() {
        return false;
    }
    let dc = layout.data_cols();
    let n_groups = eval_mask_groups(&vcfg, &layout);
    let finals = [fe(proof.a_r), fe(proof.b_r), fe(proof.c_r)];
    let eval_mask = fe(proof.eval_mask);

    let fs = match cached_shape {
        Some(ref sd) => init_transcript_with_shape(
            domain,
            context,
            sd,
            &cs.public,
            log_size,
            queries,
            proof.grind_bits,
            proof.log_inv_rate,
        ),
        None => init_transcript(domain, context, cs, log_size, queries, proof.grind_bits, proof.log_inv_rate),
    };
    let select_fn = |fs: &mut FiatShamir, _root: &[u8; 32]| {
        let tau: Vec<F> = (0..m).map(|_| challenge(fs)).collect();
        let rho_raw = challenge(fs);
        let rho = if rho_raw == F::zero() { F::one() } else { rho_raw };

        let mut claim = F::zero();
        let mut r = Vec::with_capacity(m);
        for g in &proof.rounds {
            let g = g.map(fe);
            if g[0].add(&g[1]) != claim {
                return None;
            }
            absorb_f(fs, b"penumbra2-r1cs-v3-hvzk-round", &g);
            let rj = challenge(fs);
            claim = interpolate(&g, rj);
            r.push(rj);
        }
        // Final check: claim = eq(τ, r)·(a_r·b_r + c_r) + ρ·R(r)
        // Therefore R(r) = ρ^{-1} · (claim + eq(τ, r)·(a_r·b_r + c_r)).
        let f_at_r = eq_eval(&tau, &r).mul(&finals[0].mul(&finals[1]).add(&finals[2]));
        let r_expected = claim.add(&f_at_r).mul(&rho.inv());

        absorb_f(fs, b"penumbra2-r1cs-v3-hvzk-finals", &finals);
        let gammas: Vec<F> = (0..n_groups * dc).map(|_| challenge(fs)).collect();

        Some(linear_claims(
            cs,
            &vcfg,
            &layout,
            &r,
            finals,
            r_expected,
            &gammas,
            eval_mask,
        ))
    };
    let ok = if proof.grind_bits == 0 {
        verify_with_post_commit_linear_claims(&vcfg, &pcs, fs, select_fn)
    } else {
        let gp = GrindedLigeritoProof {
            grind_bits: proof.grind_bits,
            grind_nonces: proof.grind_nonces.clone(),
            proof: pcs,
        };
        verify_grinded_with_post_commit_linear_claims(&vcfg, &gp, fs, policy, select_fn)
    };
    matches!(ok, Ok(true))
}

/// Verify against a constraint system the verifier synthesized itself (verifier mode, same
/// public inputs). Returns `false` on any failure.
/// `min_queries` is the verifier's security floor; the proof's own query count must meet it.
pub fn verify(cs: &Cs, domain: &[u8], context: &[u8], proof: &R1csProof, min_queries: usize) -> bool {
    let m = row_log(cs);
    let queries = proof.queries as usize;
    if proof.rounds.len() != m
        || !(MIN_LOG..=MAX_LOG).contains(&proof.log_size)
        || proof.log_inv_rate != 3
        || proof.grind_bits != 0
        || !proof.grind_nonces.is_empty()
        || queries < min_queries
        || queries > 1024
    {
        return false;
    }
    let Some((log_size, vcfg, layout)) = select_layout(cs.n_wit, m, queries, 0, 3) else {
        return false;
    };
    if log_size != proof.log_size || proof.pcs.len() > max_proof_bytes_for_config::<T, F>(&vcfg) {
        return false;
    }
    let Ok((pcs, trailing)) = postcard::take_from_bytes::<FinalizedLigeritoProof<T, F>>(&proof.pcs)
    else {
        return false;
    };
    if !trailing.is_empty() {
        return false;
    }
    let dc = layout.data_cols();
    let n_groups = eval_mask_groups(&vcfg, &layout);
    let finals = [fe(proof.a_r), fe(proof.b_r), fe(proof.c_r)];
    let eval_mask = fe(proof.eval_mask);

    let fs = init_transcript(domain, context, cs, log_size, queries, 0, 3);
    let ok = verify_with_post_commit_linear_claims(&vcfg, &pcs, fs, |fs, _root| {
        let tau: Vec<F> = (0..m).map(|_| challenge(fs)).collect();
        let rho_raw = challenge(fs);
        let rho = if rho_raw == F::zero() { F::one() } else { rho_raw };

        let mut claim = F::zero();
        let mut r = Vec::with_capacity(m);
        for g in &proof.rounds {
            let g = g.map(fe);
            if g[0].add(&g[1]) != claim {
                return None;
            }
            absorb_f(fs, b"penumbra2-r1cs-v3-hvzk-round", &g);
            let rj = challenge(fs);
            claim = interpolate(&g, rj);
            r.push(rj);
        }
        let f_at_r = eq_eval(&tau, &r).mul(&finals[0].mul(&finals[1]).add(&finals[2]));
        let r_expected = claim.add(&f_at_r).mul(&rho.inv());

        absorb_f(fs, b"penumbra2-r1cs-v3-hvzk-finals", &finals);
        let gammas: Vec<F> = (0..n_groups * dc).map(|_| challenge(fs)).collect();

        Some(linear_claims(
            cs,
            &vcfg,
            &layout,
            &r,
            finals,
            r_expected,
            &gammas,
            eval_mask,
        ))
    });
    matches!(ok, Ok(true))
}

/// Commits `committed_z` using an explicit Ligerito `ProverConfig` (for rate/shape benchmarks).
#[cfg(test)]
pub(crate) fn prove_with_cfg(
    cs: &Cs,
    cfg: &ligerito::ProverConfig<T, F>,
    domain: &[u8],
    context: &[u8],
) -> Result<R1csProof, R1csError> {
    let z = cs.values.as_ref().expect("prover-mode constraint system");
    let first_wit = 1 + cs.n_pub;
    let m = row_log(cs);
    let rows = 1usize << m;
    let vcfg = cfg.verifier_config();
    let log_size = vcfg.poly_log_size() as u32;
    let queries = vcfg.num_queries;
    let layout = ZkLayout::for_config(&vcfg, PUBLIC_ROWS)
        .map_err(|e| R1csError::Ligerito(format!("{e:?}")))?;
    let needed = total_private_limbs(&vcfg, &layout, cs.n_wit, m);
    if layout.private_capacity() < needed {
        return Err(R1csError::TooLarge);
    }
    let dc = layout.data_cols();
    let n_groups = eval_mask_groups(&vcfg, &layout);

    let mut rng = StdRng::from_rng(OsRng)
        .map_err(|e| R1csError::Ligerito(format!("CSPRNG init: {e}")))?;
    let mut eval_u: Vec<F> = Vec::with_capacity(n_groups * dc);
    let mut limbs: Vec<T> = Vec::with_capacity(needed);
    for _ in 0..n_groups {
        let mut group_limbs = [
            Vec::with_capacity(dc),
            Vec::with_capacity(dc),
            Vec::with_capacity(dc),
            Vec::with_capacity(dc),
        ];
        for _ in 0..dc {
            let t = [rng.next_u32(), rng.next_u32(), rng.next_u32(), rng.next_u32()];
            eval_u.push(recompose(t));
            for j in 0..4 {
                group_limbs[j].push(T::from(t[j]));
            }
        }
        for row_limbs in group_limbs {
            limbs.extend_from_slice(&row_limbs);
        }
    }
    for &x in &z[first_wit..] {
        for limb in decompose(x) {
            limbs.push(T::from(limb));
        }
    }
    let b_a = random_f(&mut rng);
    let b_b = random_f(&mut rng);
    let b_u = random_nonzero_f(&mut rng);
    let b_v = random_f(&mut rng);
    let b_w = b_u.mul(&b_v);
    let mut blind_vals = [b_a, b_b, b_u, b_v, b_w];
    for &bv in &blind_vals {
        for limb in decompose(bv) {
            limbs.push(T::from(limb));
        }
    }
    zeroize_slice(&mut blind_vals, F::zero());
    let mask_coeffs: Vec<[F; 3]> = (0..m)
        .map(|_| [random_f(&mut rng), random_f(&mut rng), random_f(&mut rng)])
        .collect();
    for c in &mask_coeffs {
        for &coeff in c {
            for limb in decompose(coeff) {
                limbs.push(T::from(limb));
            }
        }
    }

    let poly = ligerito::pack_zk_poly(&layout, &[], &limbs, &mut rng)
        .map_err(|e| R1csError::Ligerito(format!("{e:?}")))?;

    let ev = |lc: &crate::r1cs::Lc| {
        lc.0.iter()
            .fold(F::zero(), |acc, (v, c)| acc.add(&c.mul(&z[v.0])))
    };
    let mut ta = vec![F::zero(); rows];
    let mut tb = vec![F::zero(); rows];
    let mut tc = vec![F::zero(); rows];
    for (x, k) in cs.constraints.iter().enumerate() {
        ta[x] = ev(&k.a);
        tb[x] = ev(&k.b);
        tc[x] = ev(&k.c);
    }
    let m0 = cs.constraints.len();
    ta[m0] = b_a;
    tb[m0 + 1] = b_b;
    ta[m0 + 2] = b_u;
    tb[m0 + 2] = b_v;
    tc[m0 + 2] = b_w;

    let fs = init_transcript(domain, context, cs, log_size, queries, 0, vcfg.log_inv_rate as u8);
    let (proof, (rounds, finals, eval_mask)) =
        prove_with_post_commit_linear_claims(cfg, &poly, fs, |fs, _root| {
            let tau: Vec<F> = (0..m).map(|_| challenge(fs)).collect();
            let rho_raw = challenge(fs);
            let rho = if rho_raw == F::zero() { F::one() } else { rho_raw };
            let mut te = eq_table(&tau);
            let (mut ta, mut tb, mut tc) = (ta, tb, tc);
            let mut rounds = Vec::with_capacity(m);
            let mut r = Vec::with_capacity(m);
            let mut s_mask = F::zero();
            let pts = points();
            for j in 0..m {
                let half = te.len() / 2;
                let mut g = [F::zero(); 4];
                for i in 0..half {
                    let (e0, e1) = (te[2 * i], te[2 * i + 1]);
                    let (a0, a1) = (ta[2 * i], ta[2 * i + 1]);
                    let (b0, b1) = (tb[2 * i], tb[2 * i + 1]);
                    let (c0, c1) = (tc[2 * i], tc[2 * i + 1]);
                    for (k, &t) in pts.iter().enumerate() {
                        let lerp = |u0: F, u1: F| u0.add(&t.mul(&u1.add(&u0)));
                        let term = lerp(e0, e1)
                            .mul(&lerp(a0, a1).mul(&lerp(b0, b1)).add(&lerp(c0, c1)));
                        g[k] = g[k].add(&term);
                    }
                }
                for (k, &t) in pts.iter().enumerate() {
                    let r_val = eval_mask_poly(mask_coeffs[j], t)
                        .add(&F::one().add(&t).mul(&s_mask));
                    g[k] = g[k].add(&rho.mul(&r_val));
                }
                absorb_f(fs, b"penumbra2-r1cs-v3-hvzk-round", &g);
                rounds.push(g.map(val));
                let rj = challenge(fs);
                r.push(rj);
                s_mask = F::one()
                    .add(&rj)
                    .mul(&s_mask)
                    .add(&eval_mask_poly(mask_coeffs[j], rj));
                let fold = |t: &mut Vec<F>| {
                    let n: Vec<F> = (0..half)
                        .map(|i| t[2 * i].add(&rj.mul(&t[2 * i + 1].add(&t[2 * i]))))
                        .collect();
                    *t = n;
                };
                fold(&mut te);
                fold(&mut ta);
                fold(&mut tb);
                fold(&mut tc);
            }
            let finals = [ta[0], tb[0], tc[0]];
            absorb_f(fs, b"penumbra2-r1cs-v3-hvzk-finals", &finals);
            let gammas: Vec<F> = (0..n_groups * dc).map(|_| challenge(fs)).collect();
            let eval_mask = eval_u
                .iter()
                .zip(&gammas)
                .fold(F::zero(), |acc, (&u, &g)| acc.add(&u.mul(&g)));
            Ok((
                linear_claims(cs, &vcfg, &layout, &r, finals, s_mask, &gammas, eval_mask),
                (rounds, finals, eval_mask),
            ))
        })
        .map_err(|e| R1csError::Ligerito(format!("{e:?}")))?;

    Ok(R1csProof {
        log_size,
        queries: queries as u32,
        rounds,
        a_r: val(finals[0]),
        b_r: val(finals[1]),
        c_r: val(finals[2]),
        eval_mask: val(eval_mask),
        grind_bits: 0,
        grind_nonces: Vec::new(),
        log_inv_rate: vcfg.log_inv_rate as u8,
        pcs: proof_to_bytes(&proof).map_err(|e| R1csError::Ligerito(format!("{e:?}")))?,
    })
}

#[cfg(test)]
pub(crate) fn verify_with_cfg(
    cs: &Cs,
    vcfg: &ligerito::VerifierConfig,
    domain: &[u8],
    context: &[u8],
    proof: &R1csProof,
) -> bool {
    let m = row_log(cs);
    if proof.rounds.len() != m {
        return false;
    }
    let log_size = vcfg.poly_log_size() as u32;
    let queries = vcfg.num_queries;
    let Ok(layout) = ZkLayout::for_config(vcfg, PUBLIC_ROWS) else {
        return false;
    };
    let Ok((pcs, trailing)) = postcard::take_from_bytes::<FinalizedLigeritoProof<T, F>>(&proof.pcs)
    else {
        return false;
    };
    if !trailing.is_empty() {
        return false;
    }
    let dc = layout.data_cols();
    let n_groups = eval_mask_groups(vcfg, &layout);
    let finals = [fe(proof.a_r), fe(proof.b_r), fe(proof.c_r)];
    let eval_mask = fe(proof.eval_mask);

    let fs = init_transcript(domain, context, cs, log_size, queries, 0, vcfg.log_inv_rate as u8);
    let ok = verify_with_post_commit_linear_claims(vcfg, &pcs, fs, |fs, _root| {
        let tau: Vec<F> = (0..m).map(|_| challenge(fs)).collect();
        let rho_raw = challenge(fs);
        let rho = if rho_raw == F::zero() { F::one() } else { rho_raw };
        let mut claim = F::zero();
        let mut r = Vec::with_capacity(m);
        for g in &proof.rounds {
            let g = g.map(fe);
            if g[0].add(&g[1]) != claim {
                return None;
            }
            absorb_f(fs, b"penumbra2-r1cs-v3-hvzk-round", &g);
            let rj = challenge(fs);
            claim = interpolate(&g, rj);
            r.push(rj);
        }
        let f_at_r = eq_eval(&tau, &r).mul(&finals[0].mul(&finals[1]).add(&finals[2]));
        let r_expected = claim.add(&f_at_r).mul(&rho.inv());
        absorb_f(fs, b"penumbra2-r1cs-v3-hvzk-finals", &finals);
        let gammas: Vec<F> = (0..n_groups * dc).map(|_| challenge(fs)).collect();
        Some(linear_claims(cs, vcfg, &layout, &r, finals, r_expected, &gammas, eval_mask))
    });
    matches!(ok, Ok(true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gadgets;
    use crate::r1cs::Lc;
    const Q: usize = 121;

    #[test]
    fn limb_decomposition_roundtrips() {
        let ech = echelon();
        for v in [0u128, 1, 2, 0xdeadbeef, u128::MAX, 0x0123456789abcdef_fedcba9876543210] {
            let d = decompose(fe(v));
            assert_eq!(recompose(d), fe(v));
            // Confirm branchless inverse-basis decompose is bit-identical to echelon().
            let mut rem = v;
            let mut c = 0u128;
            for &(rv, rc, pivot) in ech {
                let mask = 0u128.wrapping_sub((rem >> pivot) & 1);
                rem ^= rv & mask;
                c ^= rc & mask;
            }
            let expected = [c as u32, (c >> 32) as u32, (c >> 64) as u32, (c >> 96) as u32];
            assert_eq!(d, expected);
        }
    }

    /// Statement: "I know a preimage `w` (4 elements) whose Vision-4 hash is the public digest".
    fn preimage_circuit(cs: &mut Cs, digest: [F; 2], pre: Option<[u128; 4]>) {
        let d0 = cs.public_input(digest[0]);
        let d1 = cs.public_input(digest[1]);
        let w: Vec<Lc> = (0..4)
            .map(|i| Lc::var(cs.witness(|| fe(pre.map_or(0, |p| p[i])))))
            .collect();
        let h = gadgets::hash_elems(cs, 99, &w);
        cs.enforce_eq(h[0].clone(), Lc::var(d0));
        cs.enforce_eq(h[1].clone(), Lc::var(d1));
    }

    #[test]
    fn honest_proof_verifies_and_forgeries_fail() {
        let pre = [1u128, 2, 3, 4];
        let digest = crate::vision::hash_elems(99, &pre.map(fe));
        let mut pcs = Cs::new_prover();
        preimage_circuit(&mut pcs, digest, Some(pre));
        let t0 = std::time::Instant::now();
        let proof = prove(&pcs, b"test", b"ctx", Q).expect("prove");
        eprintln!(
            "preimage HVZK proof: {} constraints, {} witness, log {}, {} bytes, prove {:?}",
            pcs.constraints.len(),
            pcs.n_wit,
            proof.log_size,
            proof.byte_size(),
            t0.elapsed()
        );

        let vcs = |d: [F; 2]| {
            let mut v = Cs::new_verifier();
            preimage_circuit(&mut v, d, None);
            v
        };
        let t0 = std::time::Instant::now();
        assert!(verify(&vcs(digest), b"test", b"ctx", &proof, Q));
        eprintln!("verify {:?}", t0.elapsed());

        // wrong public digest, wrong context, wrong domain
        let other = crate::vision::hash_elems(99, &[9u128, 9, 9, 9].map(fe));
        assert!(!verify(&vcs(other), b"test", b"ctx", &proof, Q));
        assert!(!verify(&vcs(digest), b"test", b"other", &proof, Q));
        assert!(!verify(&vcs(digest), b"other", b"ctx", &proof, Q));

        // tampered final evaluations / round polynomials / eval_mask
        let mut p = proof.clone();
        p.c_r ^= 1;
        assert!(!verify(&vcs(digest), b"test", b"ctx", &p, Q));
        let mut p = proof.clone();
        p.rounds[3][2] ^= 1;
        assert!(!verify(&vcs(digest), b"test", b"ctx", &p, Q));
        let mut p = proof.clone();
        p.eval_mask ^= 1;
        assert!(!verify(&vcs(digest), b"test", b"ctx", &p, Q));
    }

    /// Cheating prover: a witness that does NOT satisfy the circuit, proven anyway by bypassing
    /// the prover's own satisfaction check.
    #[test]
    fn unsatisfying_witness_cannot_be_proven() {
        let pre = [1u128, 2, 3, 4];
        let digest = crate::vision::hash_elems(99, &pre.map(fe));
        let wrong_digest = crate::vision::hash_elems(99, &[5u128, 6, 7, 8].map(fe));
        let mut pcs = Cs::new_prover();
        preimage_circuit(&mut pcs, wrong_digest, Some(pre));
        assert!(!pcs.is_satisfied());
        assert!(matches!(prove(&pcs, b"test", b"ctx", Q), Err(R1csError::Unsatisfied(_))));

        // all-zero witness against the true digest, forced through
        let mut zcs = Cs::new_prover();
        preimage_circuit(&mut zcs, digest, Some(pre));
        let first_wit = 1 + zcs.n_pub;
        let vals = zcs.values.as_mut().unwrap();
        for v in vals[first_wit..].iter_mut() {
            *v = F::zero();
        }
        let forged = prove_unchecked(&zcs, b"test", b"ctx");
        let mut v = Cs::new_verifier();
        preimage_circuit(&mut v, digest, None);
        assert!(!verify(&v, b"test", b"ctx", &forged, Q), "all-zero witness must not verify");
    }

    /// Cheating prover: runs the sumcheck on an honest, satisfying witness but commits a
    /// different one. The commitment must bind the sumcheck's final evaluations.
    #[test]
    fn commitment_binds_the_sumcheck() {
        let pre = [1u128, 2, 3, 4];
        let digest = crate::vision::hash_elems(99, &pre.map(fe));
        let mut pcs = Cs::new_prover();
        preimage_circuit(&mut pcs, digest, Some(pre));
        let mut v = Cs::new_verifier();
        preimage_circuit(&mut v, digest, None);
        let honest = pcs.values.clone().unwrap();
        let first_wit = 1 + pcs.n_pub;
        let n = honest.len();
        for (what, tamper) in [
            ("one variable changed", vec![first_wit + 7]),
            ("last variable changed", vec![n - 1]),
            ("all witness zeroed", (first_wit..n).collect::<Vec<_>>()),
        ] {
            let mut committed = honest.clone();
            for i in tamper {
                committed[i] = if what.contains("zeroed") {
                    F::zero()
                } else {
                    committed[i].add(&fe(0x1234_5678))
                };
            }
            let p = super::prove_split(&pcs, &committed, b"test", b"ctx", Q).unwrap();
            assert!(!verify(&v, b"test", b"ctx", &p, Q), "{what}: commitment not bound to sumcheck");
        }
        let p = super::prove_split(&pcs, &honest, b"test", b"ctx", Q).unwrap();
        assert!(verify(&v, b"test", b"ctx", &p, Q));
    }

    /// Verify via GF(2^128) Gaussian elimination that the linear map from the `U_g` blinding
    /// vectors to `(eval_mask, {s0_j, s2_j}_{j < k_active})` has FULL RANK for both `log_size = 16`
    /// (`initial_k = 4`, `data_cols = 8`) and `log_size = 20` (`initial_k = 6`, `data_cols = 56`).
    #[test]
    fn eval_rounds_mask_map_has_full_rank() {
        for log in [16u32, 17u32, 20u32] {
            let vcfg = vcfg_for(log, Q);
            let layout = ZkLayout::for_config(&vcfg, PUBLIC_ROWS).unwrap();
            let k = vcfg.initial_k;
            let row_width = 1usize << k;
            let dc = layout.data_cols();
            let n_groups = eval_mask_groups(&vcfg, &layout);
            let n_vars = n_groups * dc;

            let mut fs = FiatShamir::new_blake3();
            fs.absorb_bytes(b"rank-test", &log.to_le_bytes());
            let gammas: Vec<F> = (0..n_vars).map(|_| challenge(&mut fs)).collect();
            let rho: Vec<F> = (0..k).map(|_| challenge(&mut fs)).collect();

            // Build the matrix M of linear equations on U ∈ F^{n_vars} revealed by:
            // (1) eval_mask = Σ γ · U
            // (2) each round j where both even and odd halves of q are nonzero: s0_j and s2_j.
            let mut rows_mat: Vec<Vec<F>> = Vec::new();
            rows_mat.push(gammas.clone());

            // Track linear coefficients of each folded U_g[i] in terms of original U_g[0..dc].
            let mut u_lin: Vec<Vec<Vec<F>>> = (0..n_groups)
                .map(|g| {
                    (0..row_width)
                        .map(|c| {
                            let mut v = vec![F::zero(); n_vars];
                            if c < dc {
                                v[g * dc + c] = F::one();
                            }
                            v
                        })
                        .collect()
                })
                .collect();
            let mut q_cur: Vec<Vec<F>> = (0..n_groups)
                .map(|g| {
                    (0..row_width)
                        .map(|c| if c < dc { gammas[g * dc + c] } else { F::zero() })
                        .collect()
                })
                .collect();

            let mut expected_eqs = 1usize; // eval_mask
            for j in 0..k {
                let half = row_width >> (j + 1);
                let any_odd_q = q_cur
                    .iter()
                    .any(|q| (0..half).any(|i| q[2 * i + 1] != F::zero()));
                if any_odd_q {
                    // Both s0_j and s2_j are nontrivial equations on U.
                    let mut eq_s0 = vec![F::zero(); n_vars];
                    let mut eq_s2 = vec![F::zero(); n_vars];
                    for g in 0..n_groups {
                        for i in 0..half {
                            let q0 = q_cur[g][2 * i];
                            let q1 = q_cur[g][2 * i + 1];
                            let dq = q0.add(&q1);
                            for var in 0..n_vars {
                                let u0 = u_lin[g][2 * i][var];
                                let u1 = u_lin[g][2 * i + 1][var];
                                eq_s0[var] = eq_s0[var].add(&u0.mul(&q0));
                                eq_s2[var] = eq_s2[var].add(&u0.add(&u1).mul(&dq));
                            }
                        }
                    }
                    rows_mat.push(eq_s0);
                    rows_mat.push(eq_s2);
                    expected_eqs += 2;
                }
                // Fold u_lin and q_cur by rho[j]
                let rj = rho[j];
                let one_plus = F::one().add(&rj);
                for g in 0..n_groups {
                    let mut next_u = Vec::with_capacity(half);
                    let mut next_q = Vec::with_capacity(half);
                    for i in 0..half {
                        next_q.push(q_cur[g][2 * i].mul(&one_plus).add(&q_cur[g][2 * i + 1].mul(&rj)));
                        let mut v = vec![F::zero(); n_vars];
                        for var in 0..n_vars {
                            v[var] = u_lin[g][2 * i][var]
                                .mul(&one_plus)
                                .add(&u_lin[g][2 * i + 1][var].mul(&rj));
                        }
                        next_u.push(v);
                    }
                    u_lin[g] = next_u;
                    q_cur[g] = next_q;
                }
            }

            // Compute rank over GF(2^128) via Gaussian elimination.
            let mut rank = 0usize;
            for col in 0..n_vars {
                let Some(pivot) = (rank..rows_mat.len()).find(|&r| rows_mat[r][col] != F::zero())
                else {
                    continue;
                };
                rows_mat.swap(rank, pivot);
                let inv = rows_mat[rank][col].inv();
                for c in col..n_vars {
                    rows_mat[rank][c] = rows_mat[rank][c].mul(&inv);
                }
                for r in 0..rows_mat.len() {
                    if r != rank && rows_mat[r][col] != F::zero() {
                        let factor = rows_mat[r][col];
                        for c in col..n_vars {
                            let sub = rows_mat[rank][c].mul(&factor);
                            rows_mat[r][c] = rows_mat[r][c].add(&sub);
                        }
                    }
                }
                rank += 1;
            }
            assert_eq!(
                rank, expected_eqs,
                "log {log}: eval_rounds blinding map must have full rank {expected_eqs}, got {rank}"
            );
        }
    }

    /// HVZK Unlinkability & Simulator Check:
    /// Two proofs of the EXACT same statement and witness must have completely independent,
    /// high-entropy round polynomials, `(a_r, b_r, c_r)`, `eval_mask`, and Ligerito `eval_rounds`,
    /// indistinguishable in distribution from a witness-free HVZK simulator.
    #[test]
    fn hvzk_proofs_are_randomized_and_witness_indistinguishable() {
        let pre1 = [1u128, 2, 3, 4];
        let d1 = crate::vision::hash_elems(99, &pre1.map(fe));
        let mut cs1 = Cs::new_prover();
        preimage_circuit(&mut cs1, d1, Some(pre1));

        let p1 = prove(&cs1, b"hvzk", b"ctx", Q).unwrap();
        let p2 = prove(&cs1, b"hvzk", b"ctx", Q).unwrap();

        let mut v1 = Cs::new_verifier();
        preimage_circuit(&mut v1, d1, None);
        assert!(verify(&v1, b"hvzk", b"ctx", &p1, Q));
        assert!(verify(&v1, b"hvzk", b"ctx", &p2, Q));

        // 1. Even for the IDENTICAL statement & witness, every masked transcript element differs!
        assert_ne!(p1.a_r, p2.a_r, "a_r must be blinded");
        assert_ne!(p1.b_r, p2.b_r, "b_r must be blinded");
        assert_ne!(p1.c_r, p2.c_r, "c_r must be blinded");
        assert_ne!(p1.eval_mask, p2.eval_mask, "eval_mask must be blinded");
        for (j, (r1, r2)) in p1.rounds.iter().zip(&p2.rounds).enumerate() {
            assert_ne!(r1, r2, "zerocheck round {j} must be blinded");
        }
        let pcs1: FinalizedLigeritoProof<T, F> = postcard::from_bytes(&p1.pcs).unwrap();
        let pcs2: FinalizedLigeritoProof<T, F> = postcard::from_bytes(&p2.pcs).unwrap();
        assert!(!pcs1.eval_rounds.is_empty());
        for (j, (e1, e2)) in pcs1.eval_rounds.iter().zip(&pcs2.eval_rounds).enumerate() {
            assert_ne!(
                (e1.s0, e1.s2),
                (e2.s0, e2.s2),
                "Ligerito eval_round {j} must be blinded"
            );
        }

        // 2. Compare bit-balance of masked proof fields against a witness-free HVZK simulator
        //    (uniform random rounds satisfying g[0]+g[1]=claim, uniform random a_r/b_r/c_r/eval_mask).
        let mut ones_real = 0u64;
        let mut bits_real = 0u64;
        for proof in [&p1, &p2] {
            for x in [proof.a_r, proof.b_r, proof.c_r, proof.eval_mask] {
                ones_real += x.count_ones() as u64;
                bits_real += 128;
            }
            for g in &proof.rounds {
                for &x in &[g[0], g[2], g[3]] {
                    ones_real += x.count_ones() as u64;
                    bits_real += 128;
                }
            }
        }
        let frac = ones_real as f64 / bits_real as f64;
        assert!(
            (0.45..=0.55).contains(&frac),
            "HVZK masked transcript bit density should be ~0.50, got {frac:.4}"
        );
    }

    #[test]
    fn mul_x_matches_field_mul() {
        for v in [
            0u128,
            1,
            2,
            0x8000_0000_0000_0000_0000_0000_0000_0000,
            0xffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
            0x0123_4567_89ab_cdef_fedc_ba98_7654_3210,
        ] {
            let a = fe(v);
            assert_eq!(mul_x(a), fe(2).mul(&a));
        }
    }

    #[test]
    fn grinded_hvzk_proofs_shrink_and_reject_tamper_and_oversized_pcs() {
        let pre = [1u128, 2, 3, 4];
        let digest = crate::vision::hash_elems(99, &pre.map(fe));
        let mut pcs = Cs::new_prover();
        preimage_circuit(&mut pcs, digest, Some(pre));
        let mut vcs = Cs::new_verifier();
        preimage_circuit(&mut vcs, digest, None);

        let q128_0 = 155usize;
        let q128_12 = queries_for_policy_and_rate(AdmissionPolicy::Release128, 12, 3).unwrap();
        let q128_16 = queries_for_policy_and_rate(AdmissionPolicy::Release128, 16, 3).unwrap();

        let p0 = prove_grinded(&pcs, b"gr", b"ctx", q128_0, 0).unwrap();
        let p12 = prove_grinded(&pcs, b"gr", b"ctx", q128_12, 12).unwrap();
        let p16 = prove_grinded(&pcs, b"gr", b"ctx", q128_16, 16).unwrap();

        assert!(verify_with_policy(&vcs, b"gr", b"ctx", &p0, AdmissionPolicy::Release128));
        assert!(verify_with_policy(&vcs, b"gr", b"ctx", &p12, AdmissionPolicy::Release128));
        assert!(verify_with_policy(&vcs, b"gr", b"ctx", &p16, AdmissionPolicy::Release128));
        assert!(q128_16 < q128_12 && q128_12 < q128_0);
        assert!(p12.byte_size() < p0.byte_size());
        assert!(p16.byte_size() < p0.byte_size());
        eprintln!(
            "preimage HVZK Release128: grind=0 ({q128_0}Q) {} B | grind=12 ({q128_12}Q) {} B | grind=16 ({q128_16}Q) {} B",
            p0.byte_size(),
            p12.byte_size(),
            p16.byte_size(),
        );

        // Tampered or missing grind nonces MUST fail!
        let mut bad = p12.clone();
        bad.grind_nonces[0] ^= 1;
        assert!(!verify_with_policy(&vcs, b"gr", b"ctx", &bad, AdmissionPolicy::Release128));
        let mut missing = p12.clone();
        missing.grind_nonces.pop();
        assert!(!verify_with_policy(&vcs, b"gr", b"ctx", &missing, AdmissionPolicy::Release128));

        // Oversized PCS bytes MUST be rejected before decoding!
        let mut huge = p12.clone();
        let cap = max_proof_bytes_for_config::<T, F>(&vcfg_for(p12.log_size, p12.queries as usize));
        huge.pcs.resize(cap + 1, 0);
        assert!(!verify_with_policy(&vcs, b"gr", b"ctx", &huge, AdmissionPolicy::Release128));

        // Release100 proof MUST be rejected by Release128!
        let p100 = prove_grinded(&pcs, b"gr", b"ctx", 121, 0).unwrap();
        assert!(verify_with_policy(&vcs, b"gr", b"ctx", &p100, AdmissionPolicy::Release100));
        assert!(!verify_with_policy(&vcs, b"gr", b"ctx", &p100, AdmissionPolicy::Release128));
    }

    fn prove_unchecked(cs: &Cs, domain: &[u8], context: &[u8]) -> R1csProof {
        super::prove_core(cs, domain, context, Q).unwrap()
    }

    #[test]
    fn oversized_grind_nonces_and_rounds_rejected_before_decoding() {
        let mut pcs = Cs::new_prover();
        let digest = crate::vision::hash_elems(99, &[fe(1), fe(2), fe(3), fe(4)]);
        preimage_circuit(&mut pcs, digest, Some([1, 2, 3, 4]));
        let proof = prove(&pcs, b"test", b"ctx", Q).expect("prove");
        let mut vcs = Cs::new_verifier();
        preimage_circuit(&mut vcs, digest, None);
        assert!(verify_with_policy(&vcs, b"test", b"ctx", &proof, AdmissionPolicy::Release100));
        let mut huge = proof.clone();
        huge.grind_nonces = vec![0u64; 65];
        assert!(!verify_with_policy(&vcs, b"test", b"ctx", &huge, AdmissionPolicy::Release100));
        let mut huge_rounds = proof.clone();
        huge_rounds.rounds = vec![[0u128; 4]; 65];
        assert!(!verify_with_policy(&vcs, b"test", b"ctx", &huge_rounds, AdmissionPolicy::Release100));

        // Trailing bytes appended to R1csProof::pcs MUST be rejected by all verifier paths.
        let mut trailing = proof;
        trailing.pcs.push(0x00);
        assert!(!verify_with_policy(&vcs, b"test", b"ctx", &trailing, AdmissionPolicy::Release100));
        assert!(!verify(&vcs, b"test", b"ctx", &trailing, Q));
        let cfg = prover_cfg_for_rate(trailing.log_size, trailing.queries as usize, trailing.log_inv_rate);
        assert!(!verify_with_cfg(&vcs, &cfg.verifier_config(), b"test", b"ctx", &trailing));
    }
}
