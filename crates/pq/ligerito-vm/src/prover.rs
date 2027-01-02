//! Two-commit Ligerito prover and verifier for the RV32I binary-field zkVM.
//!
//! Supports two modes:
//! - [`ZkMode::Fast`]: sound succinct proof (no zero-knowledge blinding overhead).
//! - [`ZkMode::Hvzk`]: Honest-Verifier Zero-Knowledge proof over `GF(2^128)` using:
//!   1. Telescoping characteristic-2 zerocheck mask `R(X) = Σ_ℓ P_ℓ(X_ℓ) Π_{k>ℓ} (1 + X_k)`.
//!   2. Three independent virtual blinding rows `(b_a, 0, 0), (0, b_b, 0), (b_u, b_v, b_u·b_v)`
//!      inside `cm_1` AND three independent virtual blinding rows inside `cm_2`, masking both
//!      split evaluation triples `(a1, b1, c1)` and `(a2, b2, c2)` to uniform on `F^3`.
//!   3. `eval_rounds` column-folding blinding groups (`U_g`) on both `cm_1` and `cm_2`.
//!   4. Ligerito's `ZkLayout` blinding rows/columns.
//!
//! Security note:
//! - Both `cm_1` and `cm_2` use `ligerito`'s `GrindedLigeritoProof` verified under the caller's
//!   [`AdmissionPolicy`].
//! - Unaudited engineering code; do not deploy for high-value production custody without an
//!   external cryptographic audit.

use std::sync::OnceLock;

use ligerito::{
    admit, prove_grinded_with_post_commit_linear_claims, prover_config_custom,
    prover_config_narrow_r8, queries_for_bits_udr_grinded, verifier_config_narrow_r8,
    verify_grinded_with_post_commit_linear_claims, AdmissionPolicy, FiatShamir,
    GrindedLigeritoProof, LinearClaim, ProverConfig, Transcript, VerifierConfig, ZkLayout,
    MAX_GRIND_BITS,
};
use ligerito_binary_fields::{BinaryElem128 as F, BinaryElem32 as T, BinaryFieldElement};
use rand::rngs::OsRng;
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::arith::{synthesize_phase1, synthesize_phase2};
use crate::cs::{fe, val, Cs};
use crate::isa::{execute, ExecutionTrace, Program, Statement, VmError};

const PUBLIC_ROWS: usize = 1;
const MIN_LOG: u32 = 16;
const MAX_LOG: u32 = 26;
/// 3 virtual blinding rows for `cm_1` (at `M..M+3`) and 3 for `cm_2` (at `M+3..M+6`).
const BLIND_ROWS_PER_CM: usize = 3;
/// 5 GF(2^128) vars per commitment: `[b_a, b_b, b_u, b_v, b_w]`.
const BLIND_VARS_PER_CM: usize = 5;
const LOG_INV_RATE: usize = 3; // narrow_r8

/// Zero-knowledge mode selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ZkMode {
    /// Sound succinct proof without HVZK blinding layers.
    Fast,
    /// Full HVZK proof (masked zerocheck, split blinding rows, `eval_rounds` masks, `ZkLayout`).
    Hvzk,
}

/// Complete 2-commit RV32I zkVM proof over `ligerito`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VmProof {
    pub mode: ZkMode,
    pub log1: u32,
    pub log2: u32,
    pub queries: u32,
    pub grind_bits: u32,
    /// Zerocheck round polynomials as evaluations at `[0, 1, x, x+1]`.
    pub rounds: Vec<[u128; 4]>,
    pub finals_1: [u128; 3],
    pub finals_2: [u128; 3],
    pub eval_mask_1: u128,
    pub eval_mask_2: u128,
    pub pcs1: GrindedLigeritoProof<T, F>,
    pub pcs2: GrindedLigeritoProof<T, F>,
}

impl VmProof {
    pub fn approx_byte_size(&self) -> usize {
        32 + self.rounds.len() * 64 + 128 + self.pcs1.size_of() + self.pcs2.size_of()
    }
}

// ---------------------------------------------------------------- limb decomposition

/// `{1, x, x², x³}` basis of `GF(2^128)` over embedded `GF(2^32)`.
fn beta() -> [F; 4] {
    let x = fe(2);
    [F::one(), x, x.mul(&x), x.mul(&x).mul(&x)]
}

/// Precomputed row-echelon table for constant-time decomposition into 4 `GF(2^32)` limbs.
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

/// Constant-time (branchless) decomposition `x = Σ_j lift(t_j)·β_j`.
fn decompose(x: F) -> [u32; 4] {
    let mut v = val(x);
    let mut c = 0u128;
    for &(rv, rc, pivot) in echelon() {
        let bit = (v >> pivot) & 1;
        let mask = 0u128.wrapping_sub(bit);
        v ^= rv & mask;
        c ^= rc & mask;
    }
    debug_assert_eq!(v, 0);
    [c as u32, (c >> 32) as u32, (c >> 64) as u32, (c >> 96) as u32]
}

fn recompose(t: [u32; 4]) -> F {
    let b = beta();
    (0..4).fold(F::zero(), |acc, j| {
        acc.add(&F::from(T::from(t[j])).mul(&b[j]))
    })
}

#[inline]
fn zeroize_slice<X: Copy>(buf: &mut [X], zero: X) {
    for x in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(x, zero) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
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
    let mut t = vec![F::one()];
    for &rj in r {
        let one_minus = F::one().add(&rj);
        let mut n = Vec::with_capacity(t.len() * 2);
        for &e in &t {
            n.push(e.mul(&one_minus));
        }
        for &e in &t {
            n.push(e.mul(&rj));
        }
        t = n;
    }
    t
}

fn eq_eval(a: &[F], b: &[F]) -> F {
    a.iter().zip(b).fold(F::one(), |acc, (&x, &y)| {
        acc.mul(&x.mul(&y).add(&F::one().add(&x).mul(&F::one().add(&y))))
    })
}

#[inline]
fn points() -> [F; 4] {
    [F::zero(), F::one(), fe(2), fe(3)]
}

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

#[inline]
fn eval_mask_poly(c: [F; 3], x: F) -> F {
    let x2 = x.mul(&x);
    let x3 = x2.mul(&x);
    c[0].add(&c[1].mul(&x.add(&x2)))
        .add(&c[2].mul(&x.add(&x3)))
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

// ---------------------------------------------------------------- layout & sizing

fn row_log(num_constraints: usize, mode: ZkMode) -> usize {
    let extra = match mode {
        ZkMode::Fast => 0,
        ZkMode::Hvzk => 2 * BLIND_ROWS_PER_CM,
    };
    (num_constraints + extra)
        .max(4)
        .next_power_of_two()
        .trailing_zeros() as usize
}

fn eval_mask_groups(vcfg: &VerifierConfig, layout: &ZkLayout) -> usize {
    let needed = 2 * vcfg.initial_k + 1;
    let dc = layout.data_cols();
    ((needed + dc - 1) / dc).max(2)
}

/// Apply Grover's quadratic speedup to Fiat-Shamir query grinding under `Release128`:
/// `grind_bits` classical bits of PoW contribute `grind_bits / 2` quantum query-soundness bits.
#[inline]
fn effective_grind_bits(policy: AdmissionPolicy, grind_bits: u32) -> u32 {
    match policy {
        AdmissionPolicy::Release128 => grind_bits / 2,
        AdmissionPolicy::Release100 | AdmissionPolicy::Experimental => grind_bits,
    }
}

fn select_queries(policy: AdmissionPolicy, grind_bits: u32) -> Result<usize, VmError> {
    if grind_bits > MAX_GRIND_BITS {
        return Err(VmError::PcsError(format!(
            "grind_bits {grind_bits} exceeds MAX_GRIND_BITS ({MAX_GRIND_BITS})"
        )));
    }
    let eff_grind = effective_grind_bits(policy, grind_bits);
    let target = match policy {
        AdmissionPolicy::Release128 => 128.0,
        AdmissionPolicy::Release100 => 101.0,
        AdmissionPolicy::Experimental => 80.0,
    };
    let mut q = queries_for_bits_udr_grinded(LOG_INV_RATE, target, eff_grind)
        .ok_or_else(|| VmError::PcsError("invalid query parameters".into()))?;
    // Ensure admission holds at MIN_LOG (and bump by 1 if boundary rounding misses).
    for _ in 0..8 {
        let vcfg = vm_verifier_config(MIN_LOG, q);
        if admit(&vcfg, eff_grind, policy).is_ok() {
            return Ok(q);
        }
        q += 1;
    }
    Ok(q)
}

fn vm_verifier_config(log: u32, queries: usize) -> VerifierConfig {
    match log {
        ..=20 => verifier_config_narrow_r8(log, queries),
        21 => VerifierConfig {
            recursive_steps: 1,
            initial_dim: 14,
            log_dims: vec![10],
            initial_k: 7,
            ks: vec![4],
            num_queries: queries,
            log_inv_rate: LOG_INV_RATE,
        },
        22..=26 => VerifierConfig {
            recursive_steps: 1,
            initial_dim: 13,
            log_dims: vec![9],
            initial_k: (log as usize) - 13,
            ks: vec![4],
            num_queries: queries,
            log_inv_rate: LOG_INV_RATE,
        },
        _ => verifier_config_narrow_r8(log, queries),
    }
}

fn vm_prover_config(log: u32, queries: usize) -> ProverConfig<T, F> {
    match log {
        ..=20 => prover_config_narrow_r8::<T, F>(log, queries),
        21 => prover_config_custom::<T, F>(14, 7, &[(10, 4)], LOG_INV_RATE, queries),
        22..=26 => prover_config_custom::<T, F>(
            13,
            (log as usize) - 13,
            &[(9, 4)],
            LOG_INV_RATE,
            queries,
        ),
        _ => prover_config_narrow_r8::<T, F>(log, queries),
    }
}

struct CmLayout {
    log: u32,
    vcfg: VerifierConfig,
    zk: Option<ZkLayout>,
    eval_groups: usize,
    wit_limb_base: usize,
    blind_limb_base: usize,
    mask_limb_base: usize,
}

fn select_cm_layout(
    n_wit: usize,
    mask_polys: usize,
    queries: usize,
    mode: ZkMode,
    grind_bits: u32,
) -> Result<CmLayout, VmError> {
    match mode {
        ZkMode::Fast => {
            let needed = 4 * n_wit.max(1);
            let log = (MIN_LOG..=MAX_LOG)
                .find(|&l| (1usize << l) >= needed)
                .ok_or_else(|| VmError::PcsError("Fast witness exceeds MAX_LOG".into()))?;
            let vcfg = vm_verifier_config(log, queries);
            Ok(CmLayout {
                log,
                vcfg,
                zk: None,
                eval_groups: 0,
                wit_limb_base: 0,
                blind_limb_base: 0,
                mask_limb_base: 0,
            })
        }
        ZkMode::Hvzk => {
            for log in MIN_LOG..=MAX_LOG {
                let vcfg = vm_verifier_config(log, queries);
                let Ok(zk) = ZkLayout::for_config_with_grind(&vcfg, PUBLIC_ROWS, grind_bits) else {
                    continue;
                };
                let dc = zk.data_cols();
                let eg = eval_mask_groups(&vcfg, &zk);
                let eval_limbs = 4 * eg * dc;
                let wit_limbs = 4 * n_wit;
                let blind_limbs = 4 * BLIND_VARS_PER_CM;
                let mask_limbs = 12 * mask_polys;
                if zk.private_capacity() >= eval_limbs + wit_limbs + blind_limbs + mask_limbs {
                    return Ok(CmLayout {
                        log,
                        vcfg,
                        zk: Some(zk),
                        eval_groups: eg,
                        wit_limb_base: eval_limbs,
                        blind_limb_base: eval_limbs + wit_limbs,
                        mask_limb_base: eval_limbs + wit_limbs + blind_limbs,
                    });
                }
            }
            Err(VmError::PcsError("HVZK witness exceeds MAX_LOG".into()))
        }
    }
}

#[inline]
fn slot_idx(cm: &CmLayout, limb_slot: usize) -> usize {
    match &cm.zk {
        Some(zk) => zk.private_index(limb_slot),
        None => limb_slot,
    }
}

#[inline]
fn push_elem_weights(
    weights: &mut Vec<(usize, F)>,
    cm: &CmLayout,
    limb_slot: usize,
    weight: F,
    b: &[F; 4],
) {
    if weight != F::zero() {
        for j in 0..4 {
            weights.push((slot_idx(cm, limb_slot + j), weight.mul(&b[j])));
        }
    }
}

fn init_transcript(
    stmt: &Statement,
    mode: ZkMode,
    log1: u32,
    log2: u32,
    queries: usize,
    grind_bits: u32,
    m: usize,
) -> FiatShamir {
    let mut fs = FiatShamir::new_blake3();
    let tag: &[u8] = match mode {
        ZkMode::Fast => b"ligerito-vm-rv32i-v1-fast",
        ZkMode::Hvzk => b"ligerito-vm-rv32i-v1-hvzk",
    };
    fs.absorb_bytes(b"ligerito-vm-domain", tag);
    fs.absorb_bytes(b"ligerito-vm-stmt", &stmt.transcript_digest());
    fs.absorb_bytes(b"ligerito-vm-log1", &log1.to_le_bytes());
    fs.absorb_bytes(b"ligerito-vm-log2", &log2.to_le_bytes());
    fs.absorb_bytes(b"ligerito-vm-queries", &(queries as u64).to_le_bytes());
    fs.absorb_bytes(b"ligerito-vm-grind", &grind_bits.to_le_bytes());
    fs.absorb_bytes(b"ligerito-vm-rowlog", &(m as u64).to_le_bytes());
    fs
}

/// Compute `(w_A, w_B, w_C)` over all variables `0..num_vars` plus `eq(r, M..M+6)` for HVZK.
fn matrix_weights(cs: &Cs, r: &[F], hvzk: bool) -> ([Vec<F>; 3], [F; 6]) {
    let eqr = eq_table(r);
    let n = cs.num_vars();
    let mut w = [vec![F::zero(); n], vec![F::zero(); n], vec![F::zero(); n]];
    for (x, k) in cs.constraints.iter().enumerate() {
        for (m, lc) in [&k.a, &k.b, &k.c].into_iter().enumerate() {
            for &(v, c) in &lc.0 {
                w[m][v] = w[m][v].add(&eqr[x].mul(&c));
            }
        }
    }
    let m0 = cs.constraints.len();
    let eq_b = if hvzk {
        [
            eqr[m0],
            eqr[m0 + 1],
            eqr[m0 + 2],
            eqr[m0 + 3],
            eqr[m0 + 4],
            eqr[m0 + 5],
        ]
    } else {
        [F::zero(); 6]
    };
    (w, eq_b)
}

fn build_cm_claims(
    w: &[Vec<F>; 3],
    var_start: usize,
    var_end: usize,
    eq_b: [F; 3],
    cm: &CmLayout,
    claimed: [F; 3],
    r_and_mask: Option<(&[F], F)>,
    gammas_and_eval: Option<(&[F], F)>,
) -> Vec<LinearClaim<F>> {
    let b = beta();
    let mut claims = Vec::with_capacity(5);
    for m_idx in 0..3 {
        let mut weights = Vec::new();
        for y in var_start..var_end {
            if w[m_idx][y] != F::zero() {
                let k = y - var_start;
                push_elem_weights(&mut weights, cm, cm.wit_limb_base + 4 * k, w[m_idx][y], &b);
            }
        }
        if cm.zk.is_some() {
            match m_idx {
                0 => {
                    push_elem_weights(&mut weights, cm, cm.blind_limb_base, eq_b[0], &b);
                    push_elem_weights(&mut weights, cm, cm.blind_limb_base + 8, eq_b[2], &b);
                }
                1 => {
                    push_elem_weights(&mut weights, cm, cm.blind_limb_base + 4, eq_b[1], &b);
                    push_elem_weights(&mut weights, cm, cm.blind_limb_base + 12, eq_b[2], &b);
                }
                2 => {
                    push_elem_weights(&mut weights, cm, cm.blind_limb_base + 16, eq_b[2], &b);
                }
                _ => unreachable!(),
            }
        }
        claims.push(LinearClaim {
            weights,
            value: claimed[m_idx],
        });
    }

    if let Some((r, r_expected)) = r_and_mask {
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
            let base = cm.mask_limb_base + 12 * idx;
            push_elem_weights(&mut r_weights, cm, base, s, &b);
            push_elem_weights(&mut r_weights, cm, base + 4, s.mul(&rl.add(&rl2)), &b);
            push_elem_weights(&mut r_weights, cm, base + 8, s.mul(&rl.add(&rl3)), &b);
        }
        claims.push(LinearClaim {
            weights: r_weights,
            value: r_expected,
        });
    }

    if let (Some(zk), Some((gammas, eval_mask))) = (&cm.zk, gammas_and_eval) {
        let dc = zk.data_cols();
        let mut e_weights = Vec::with_capacity(4 * cm.eval_groups * dc);
        for g in 0..cm.eval_groups {
            for col in 0..dc {
                let w_gc = gammas[g * dc + col];
                if w_gc != F::zero() {
                    for j in 0..4 {
                        let slot = (4 * g + j) * dc + col;
                        e_weights.push((zk.private_index(slot), w_gc.mul(&b[j])));
                    }
                }
            }
        }
        claims.push(LinearClaim {
            weights: e_weights,
            value: eval_mask,
        });
    }

    claims
}

/// Sample `eval_u`, pack `wit`, `blind` (5 vars), and optional `mask_coeffs` (`3*m` vars).
fn pack_witness(
    cm: &CmLayout,
    wit: &[F],
    mask_polys: usize,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(Vec<T>, Vec<F>, [F; 5], Vec<[F; 3]>), VmError> {
    match &cm.zk {
        None => {
            let mut poly = vec![T::zero(); 1usize << cm.log];
            for (k, &x) in wit.iter().enumerate() {
                let limbs = decompose(x);
                for j in 0..4 {
                    poly[4 * k + j] = T::from(limbs[j]);
                }
            }
            Ok((poly, Vec::new(), [F::zero(); 5], Vec::new()))
        }
        Some(zk) => {
            let dc = zk.data_cols();
            let mut eval_u = Vec::with_capacity(cm.eval_groups * dc);
            let mut limbs = Vec::with_capacity(
                4 * cm.eval_groups * dc
                    + 4 * (wit.len() + BLIND_VARS_PER_CM + 3 * mask_polys),
            );
            for _ in 0..cm.eval_groups {
                let mut rows = [
                    Vec::with_capacity(dc),
                    Vec::with_capacity(dc),
                    Vec::with_capacity(dc),
                    Vec::with_capacity(dc),
                ];
                for _ in 0..dc {
                    let t = [rng.next_u32(), rng.next_u32(), rng.next_u32(), rng.next_u32()];
                    eval_u.push(recompose(t));
                    for j in 0..4 {
                        rows[j].push(T::from(t[j]));
                    }
                }
                for row in rows {
                    limbs.extend_from_slice(&row);
                }
            }
            for &x in wit {
                for l in decompose(x) {
                    limbs.push(T::from(l));
                }
            }
            let b_a = random_f(rng);
            let b_b = random_f(rng);
            let b_u = random_nonzero_f(rng);
            let b_v = random_f(rng);
            let b_w = b_u.mul(&b_v);
            let blind = [b_a, b_b, b_u, b_v, b_w];
            for &bv in &blind {
                for l in decompose(bv) {
                    limbs.push(T::from(l));
                }
            }
            let mut mask_coeffs: Vec<[F; 3]> = (0..mask_polys)
                .map(|_| [random_f(rng), random_f(rng), random_f(rng)])
                .collect();
            for c in &mask_coeffs {
                for &coeff in c {
                    for l in decompose(coeff) {
                        limbs.push(T::from(l));
                    }
                }
            }
            let poly_res = ligerito::pack_zk_poly(zk, &[], &limbs, rng)
                .map_err(|e| VmError::PcsError(format!("pack_zk_poly failed: {e:?}")));
            zeroize_slice(&mut limbs, T::zero());
            let poly = match poly_res {
                Ok(p) => p,
                Err(e) => {
                    zeroize_slice(&mut eval_u, F::zero());
                    zeroize_slice(&mut mask_coeffs, [F::zero(); 3]);
                    return Err(e);
                }
            };
            Ok((poly, eval_u, blind, mask_coeffs))
        }
    }
}

/// Compute `(n1, n2, num_constraints)` deterministically from `(program, stmt)` with dummy witness.
fn shape_for_stmt(program: &Program, stmt: &Statement) -> Result<(usize, usize, usize), VmError> {
    let mut cs = Cs::new(false);
    let io = synthesize_phase1(&mut cs, program, stmt, None)?;
    let n1 = cs.num_vars() - 1;
    synthesize_phase2(&mut cs, &io, stmt, fe(2), fe(3), fe(5));
    let n2 = cs.phase2_vars();
    Ok((n1, n2, cs.constraints.len()))
}

// ---------------------------------------------------------------- public prove / verify

/// Execute `program` on `(stmt, private_advice)`, check R1CS satisfaction, and generate a
/// 2-commit [`VmProof`] in `mode` meeting `policy` with `grind_bits` of query grinding.
pub fn prove_vm(
    program: &Program,
    stmt: &Statement,
    private_advice: &[u32],
    mode: ZkMode,
    policy: AdmissionPolicy,
    grind_bits: u32,
) -> Result<VmProof, VmError> {
    let trace = execute(program, stmt, private_advice)?;
    prove_vm_from_trace(program, stmt, &trace, mode, policy, grind_bits, true)
}

/// Proving entry point accepting a caller-supplied [`ExecutionTrace`].
/// When `check_sat` is `false`, skips the satisfaction check so tests can simulate cheating provers.
pub(crate) fn prove_vm_from_trace(
    program: &Program,
    stmt: &Statement,
    trace: &ExecutionTrace,
    mode: ZkMode,
    policy: AdmissionPolicy,
    grind_bits: u32,
    check_sat: bool,
) -> Result<VmProof, VmError> {
    prove_vm_with_tamper(
        program,
        stmt,
        trace,
        mode,
        policy,
        grind_bits,
        check_sat,
        |_| {},
    )
}

/// Proving entry point allowing tests to mutate the Phase 1 constraint assignment before committing
/// (simulating an adversarial prover trying to forge a carry bit, ROM word, RAM read, or PC jump).
#[allow(clippy::too_many_arguments)]
pub(crate) fn prove_vm_with_tamper<Tamp>(
    program: &Program,
    stmt: &Statement,
    trace: &ExecutionTrace,
    mode: ZkMode,
    policy: AdmissionPolicy,
    grind_bits: u32,
    check_sat: bool,
    tamper_phase1: Tamp,
) -> Result<VmProof, VmError>
where
    Tamp: FnOnce(&mut Cs),
{
    let (n1_shape, n2_shape, num_c) = shape_for_stmt(program, stmt)?;
    let m = row_log(num_c, mode);
    let rows = 1usize << m;
    let queries = select_queries(policy, grind_bits)?;
    let mask_polys = if mode == ZkMode::Hvzk { m } else { 0 };
    let eff_grind = effective_grind_bits(policy, grind_bits);
    let cm1 = select_cm_layout(n1_shape, mask_polys, queries, mode, grind_bits)?;
    let cm2 = select_cm_layout(n2_shape, 0, queries, mode, grind_bits)?;
    admit(&cm1.vcfg, eff_grind, policy)
        .map_err(|e| VmError::PcsError(format!("cm1 rejected by admission policy: {e:?}")))?;
    admit(&cm2.vcfg, eff_grind, policy)
        .map_err(|e| VmError::PcsError(format!("cm2 rejected by admission policy: {e:?}")))?;
    let hvzk = mode == ZkMode::Hvzk;

    let mut cs = Cs::new(true);
    let io = synthesize_phase1(&mut cs, program, stmt, Some(trace))?;
    tamper_phase1(&mut cs);
    let n1 = cs.num_vars() - 1;
    assert_eq!(n1, n1_shape);

    let mut rng = OsRng;
    let (mut poly1, mut eval_u1, blind1, mut mask_coeffs) =
        pack_witness(&cm1, &cs.values[1..=n1], mask_polys, &mut rng)?;
    let cfg1 = vm_prover_config(cm1.log, queries);
    let cfg2 = vm_prover_config(cm2.log, queries);

    let fs1 = init_transcript(stmt, mode, cm1.log, cm2.log, queries, grind_bits, m);
    let res = prove_grinded_with_post_commit_linear_claims(
        &cfg1,
        &poly1,
        fs1,
        grind_bits,
        |fs1, _root1| {
            let alpha = challenge(fs1);
            let beta_c = challenge(fs1);
            let gamma = challenge(fs1);

            synthesize_phase2(&mut cs, &io, stmt, alpha, beta_c, gamma);
            if check_sat {
                if let Err(idx) = cs.check_satisfied() {
                    return Err(ligerito::LigeritoError::InvalidConfig(format!(
                        "constraint {idx} unsatisfied"
                    )));
                }
            }
            let n2 = cs.phase2_vars();
            assert_eq!(n2, n2_shape);
            let w2 = &cs.values[1 + n1..];

            let (mut poly2, mut eval_u2, blind2, _) =
                pack_witness(&cm2, w2, 0, &mut rng).map_err(|e| {
                    ligerito::LigeritoError::InvalidConfig(format!("pack_witness cm2: {e}"))
                })?;

            // Build row evaluation tables `(Az)_x, (Bz)_x, (Cz)_x` + split blinding rows.
            let mut ta = vec![F::zero(); rows];
            let mut tb = vec![F::zero(); rows];
            let mut tc = vec![F::zero(); rows];
            for (x, k) in cs.constraints.iter().enumerate() {
                ta[x] = k.a.eval(&cs.values);
                tb[x] = k.b.eval(&cs.values);
                tc[x] = k.c.eval(&cs.values);
            }
            if hvzk {
                let m0 = cs.constraints.len();
                // cm_1 virtual blinding rows at M..M+3
                ta[m0] = blind1[0];
                tb[m0 + 1] = blind1[1];
                ta[m0 + 2] = blind1[2];
                tb[m0 + 2] = blind1[3];
                tc[m0 + 2] = blind1[4];
                // cm_2 virtual blinding rows at M+3..M+6
                ta[m0 + 3] = blind2[0];
                tb[m0 + 4] = blind2[1];
                ta[m0 + 5] = blind2[2];
                tb[m0 + 5] = blind2[3];
                tc[m0 + 5] = blind2[4];
            }

            let mut fs2 = fs1.clone();
            fs2.absorb_bytes(b"ligerito-vm-phase2-cm2", &[]);
            let res2 = prove_grinded_with_post_commit_linear_claims(
                &cfg2,
                &poly2,
                fs2,
                grind_bits,
                |fs2, root2| {
                    fs2.absorb_bytes(b"ligerito-vm-root2", root2);
                    let tau: Vec<F> = (0..m).map(|_| challenge(fs2)).collect();
                    let rho = if hvzk {
                        let rr = challenge(fs2);
                        if rr == F::zero() {
                            F::one()
                        } else {
                            rr
                        }
                    } else {
                        F::zero()
                    };

                    let mut te = eq_table(&tau);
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
                        if hvzk {
                            for (k, &t) in pts.iter().enumerate() {
                                let r_val = eval_mask_poly(mask_coeffs[j], t)
                                    .add(&F::one().add(&t).mul(&s_mask));
                                g[k] = g[k].add(&rho.mul(&r_val));
                            }
                        }
                        absorb_f(fs2, b"ligerito-vm-round", &g);
                        rounds.push(g.map(val));
                        let rj = challenge(fs2);
                        r.push(rj);
                        if hvzk {
                            s_mask = F::one()
                                .add(&rj)
                                .mul(&s_mask)
                                .add(&eval_mask_poly(mask_coeffs[j], rj));
                        }
                        let fold = |buf: &mut Vec<F>| {
                            for i in 0..half {
                                let u0 = buf[2 * i];
                                buf[i] = u0.add(&rj.mul(&buf[2 * i + 1].add(&u0)));
                            }
                            zeroize_slice(&mut buf[half..], F::zero());
                            buf.truncate(half);
                        };
                        fold(&mut te);
                        fold(&mut ta);
                        fold(&mut tb);
                        fold(&mut tc);
                    }
                    zeroize_slice(&mut ta, F::zero());
                    zeroize_slice(&mut tb, F::zero());
                    zeroize_slice(&mut tc, F::zero());

                    let (w, eq_b) = matrix_weights(&cs, &r, hvzk);
                    let eval_slice = |m_idx: usize, start: usize, end: usize, eq_bl: [F; 3], bl: [F; 5]| {
                        let mut acc = F::zero();
                        for y in start..end {
                            acc = acc.add(&w[m_idx][y].mul(&cs.values[y]));
                        }
                        if hvzk {
                            match m_idx {
                                0 => acc = acc.add(&eq_bl[0].mul(&bl[0])).add(&eq_bl[2].mul(&bl[2])),
                                1 => acc = acc.add(&eq_bl[1].mul(&bl[1])).add(&eq_bl[2].mul(&bl[3])),
                                2 => acc = acc.add(&eq_bl[2].mul(&bl[4])),
                                _ => unreachable!(),
                            }
                        }
                        acc
                    };
                    let eq_b1 = [eq_b[0], eq_b[1], eq_b[2]];
                    let eq_b2 = [eq_b[3], eq_b[4], eq_b[5]];
                    let finals_1 = [
                        eval_slice(0, 1, 1 + n1, eq_b1, blind1),
                        eval_slice(1, 1, 1 + n1, eq_b1, blind1),
                        eval_slice(2, 1, 1 + n1, eq_b1, blind1),
                    ];
                    let finals_2 = [
                        eval_slice(0, 1 + n1, 1 + n1 + n2, eq_b2, blind2),
                        eval_slice(1, 1 + n1, 1 + n1 + n2, eq_b2, blind2),
                        eval_slice(2, 1 + n1, 1 + n1 + n2, eq_b2, blind2),
                    ];
                    absorb_f(fs2, b"ligerito-vm-finals1", &finals_1);
                    absorb_f(fs2, b"ligerito-vm-finals2", &finals_2);

                    let (g2_opt, eval_mask_2) = if let Some(zk) = &cm2.zk {
                        let gammas: Vec<F> =
                            (0..cm2.eval_groups * zk.data_cols()).map(|_| challenge(fs2)).collect();
                        let em = eval_u2
                            .iter()
                            .zip(&gammas)
                            .fold(F::zero(), |acc, (&u, &g)| acc.add(&u.mul(&g)));
                        (Some((gammas, em)), em)
                    } else {
                        (None, F::zero())
                    };
                    let claims2 = build_cm_claims(
                        &w,
                        1 + n1,
                        1 + n1 + n2,
                        eq_b2,
                        &cm2,
                        finals_2,
                        None,
                        g2_opt.as_ref().map(|(g, em)| (g.as_slice(), *em)),
                    );
                    Ok((
                        claims2,
                        (rounds, finals_1, finals_2, r, s_mask, eval_mask_2, *root2, w, eq_b1),
                    ))
                },
            );
            zeroize_slice(&mut poly2, T::zero());
            zeroize_slice(&mut eval_u2, F::zero());
            let (pcs2, inner_aux) = res2?;

            let (rounds, finals_1, finals_2, r, s_mask, eval_mask_2, root2, w, eq_b1) = inner_aux;
            fs1.absorb_bytes(b"ligerito-vm-root2-bind", &root2);
            for g in &rounds {
                absorb_f(fs1, b"ligerito-vm-round-bind", &g.map(fe));
            }
            absorb_f(fs1, b"ligerito-vm-finals1-bind", &finals_1);
            absorb_f(fs1, b"ligerito-vm-finals2-bind", &finals_2);

            let (g1_opt, eval_mask_1) = if let Some(zk) = &cm1.zk {
                let gammas: Vec<F> =
                    (0..cm1.eval_groups * zk.data_cols()).map(|_| challenge(fs1)).collect();
                let em = eval_u1
                    .iter()
                    .zip(&gammas)
                    .fold(F::zero(), |acc, (&u, &g)| acc.add(&u.mul(&g)));
                (Some((gammas, em)), em)
            } else {
                (None, F::zero())
            };
            let claims1 = build_cm_claims(
                &w,
                1,
                1 + n1,
                eq_b1,
                &cm1,
                finals_1,
                hvzk.then_some((r.as_slice(), s_mask)),
                g1_opt.as_ref().map(|(g, em)| (g.as_slice(), *em)),
            );
            Ok((
                claims1,
                (pcs2, rounds, finals_1, finals_2, eval_mask_1, eval_mask_2),
            ))
        },
    )
    .map_err(|e| VmError::PcsError(format!("{e:?}")));

    zeroize_slice(&mut poly1, T::zero());
    zeroize_slice(&mut eval_u1, F::zero());
    zeroize_slice(&mut mask_coeffs, [F::zero(); 3]);
    cs.zeroize();

    let (pcs1, (pcs2, rounds, finals_1, finals_2, eval_mask_1, eval_mask_2)) = res?;
    Ok(VmProof {
        mode,
        log1: cm1.log,
        log2: cm2.log,
        queries: queries as u32,
        grind_bits,
        rounds,
        finals_1: finals_1.map(val),
        finals_2: finals_2.map(val),
        eval_mask_1: val(eval_mask_1),
        eval_mask_2: val(eval_mask_2),
        pcs1,
        pcs2,
    })
}

/// Verify a [`VmProof`] against `(program, stmt)` under the caller's [`AdmissionPolicy`].
/// Returns `Ok(true)` iff all constraints, offline memory checks, zerocheck sumcheck rounds,
/// both Ligerito commitments, and admission-policy bounds pass.
pub fn verify_vm(
    program: &Program,
    stmt: &Statement,
    proof: &VmProof,
    policy: AdmissionPolicy,
) -> Result<bool, VmError> {
    stmt.validate(program)?;
    let queries = proof.queries as usize;
    if proof.grind_bits > MAX_GRIND_BITS
        || proof.pcs1.grind_bits != proof.grind_bits
        || proof.pcs2.grind_bits != proof.grind_bits
        || queries == 0
        || queries > 1024
    {
        return Ok(false);
    }
    let (n1_shape, n2_shape, num_c) = shape_for_stmt(program, stmt)?;
    let m = row_log(num_c, proof.mode);
    if proof.rounds.len() != m {
        return Ok(false);
    }
    let hvzk = proof.mode == ZkMode::Hvzk;
    let mask_polys = if hvzk { m } else { 0 };
    let eff_grind = effective_grind_bits(policy, proof.grind_bits);
    let Ok(cm1) = select_cm_layout(n1_shape, mask_polys, queries, proof.mode, proof.grind_bits)
    else {
        return Ok(false);
    };
    let Ok(cm2) = select_cm_layout(n2_shape, 0, queries, proof.mode, proof.grind_bits) else {
        return Ok(false);
    };
    if cm1.log != proof.log1 || cm2.log != proof.log2 {
        return Ok(false);
    }
    if admit(&cm1.vcfg, eff_grind, policy).is_err()
        || admit(&cm2.vcfg, eff_grind, policy).is_err()
    {
        return Ok(false);
    }

    let mut cs = Cs::new(false);
    let io = synthesize_phase1(&mut cs, program, stmt, None)?;
    let n1 = cs.num_vars() - 1;
    let finals_1 = proof.finals_1.map(fe);
    let finals_2 = proof.finals_2.map(fe);
    let eval_mask_1 = fe(proof.eval_mask_1);
    let eval_mask_2 = fe(proof.eval_mask_2);

    let fs1 = init_transcript(
        stmt,
        proof.mode,
        cm1.log,
        cm2.log,
        queries,
        proof.grind_bits,
        m,
    );

    let ok = verify_grinded_with_post_commit_linear_claims(
        &cm1.vcfg,
        &proof.pcs1,
        fs1,
        policy,
        |fs1, _root1| {
            let alpha = challenge(fs1);
            let beta_c = challenge(fs1);
            let gamma = challenge(fs1);
            synthesize_phase2(&mut cs, &io, stmt, alpha, beta_c, gamma);
            let n2 = cs.phase2_vars();

            let mut fs2 = fs1.clone();
            fs2.absorb_bytes(b"ligerito-vm-phase2-cm2", &[]);
            let mut captured: Option<([u8; 32], Vec<F>, F, [Vec<F>; 3], [F; 3])> = None;
            let inner_ok = verify_grinded_with_post_commit_linear_claims(
                &cm2.vcfg,
                &proof.pcs2,
                fs2,
                policy,
                |fs2, root2| {
                    fs2.absorb_bytes(b"ligerito-vm-root2", root2);
                    let tau: Vec<F> = (0..m).map(|_| challenge(fs2)).collect();
                    let rho = if hvzk {
                        let rr = challenge(fs2);
                        if rr == F::zero() {
                            F::one()
                        } else {
                            rr
                        }
                    } else {
                        F::zero()
                    };

                    let mut claim = F::zero();
                    let mut r = Vec::with_capacity(m);
                    for g_raw in &proof.rounds {
                        let g = g_raw.map(fe);
                        if g[0].add(&g[1]) != claim {
                            return None;
                        }
                        absorb_f(fs2, b"ligerito-vm-round", &g);
                        let rj = challenge(fs2);
                        claim = interpolate(&g, rj);
                        r.push(rj);
                    }

                    let (w, eq_b) = matrix_weights(&cs, &r, hvzk);
                    // Constant column (variable 0 = ONE) is known directly to the verifier.
                    let a_total = w[0][0].add(&finals_1[0]).add(&finals_2[0]);
                    let b_total = w[1][0].add(&finals_1[1]).add(&finals_2[1]);
                    let c_total = w[2][0].add(&finals_1[2]).add(&finals_2[2]);
                    let f_at_r = eq_eval(&tau, &r).mul(&a_total.mul(&b_total).add(&c_total));
                    let r_expected = if hvzk {
                        claim.add(&f_at_r).mul(&rho.inv())
                    } else {
                        if f_at_r != claim {
                            return None;
                        }
                        F::zero()
                    };

                    absorb_f(fs2, b"ligerito-vm-finals1", &finals_1);
                    absorb_f(fs2, b"ligerito-vm-finals2", &finals_2);

                    let g2_opt = cm2.zk.as_ref().map(|zk| {
                        let gammas: Vec<F> =
                            (0..cm2.eval_groups * zk.data_cols()).map(|_| challenge(fs2)).collect();
                        (gammas, eval_mask_2)
                    });
                    let eq_b1 = [eq_b[0], eq_b[1], eq_b[2]];
                    let eq_b2 = [eq_b[3], eq_b[4], eq_b[5]];
                    let claims2 = build_cm_claims(
                        &w,
                        1 + n1,
                        1 + n1 + n2,
                        eq_b2,
                        &cm2,
                        finals_2,
                        None,
                        g2_opt.as_ref().map(|(g, em)| (g.as_slice(), *em)),
                    );
                    captured = Some((*root2, r, r_expected, w, eq_b1));
                    Some(claims2)
                },
            );
            if !matches!(inner_ok, Ok(true)) {
                return None;
            }
            let (root2, r, r_expected, w, eq_b1) = captured?;

            fs1.absorb_bytes(b"ligerito-vm-root2-bind", &root2);
            for g in &proof.rounds {
                absorb_f(fs1, b"ligerito-vm-round-bind", &g.map(fe));
            }
            absorb_f(fs1, b"ligerito-vm-finals1-bind", &finals_1);
            absorb_f(fs1, b"ligerito-vm-finals2-bind", &finals_2);

            let g1_opt = cm1.zk.as_ref().map(|zk| {
                let gammas: Vec<F> =
                    (0..cm1.eval_groups * zk.data_cols()).map(|_| challenge(fs1)).collect();
                (gammas, eval_mask_1)
            });
            Some(build_cm_claims(
                &w,
                1,
                1 + n1,
                eq_b1,
                &cm1,
                finals_1,
                hvzk.then_some((r.as_slice(), r_expected)),
                g1_opt.as_ref().map(|(g, em)| (g.as_slice(), *em)),
            ))
        },
    );
    Ok(matches!(ok, Ok(true)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release128_admission_and_zk_layout_all_logs() {
        let q = select_queries(AdmissionPolicy::Release128, 12).unwrap();
        let eff_grind = effective_grind_bits(AdmissionPolicy::Release128, 12);
        assert_eq!(eff_grind, 6);
        for log in MIN_LOG..=MAX_LOG {
            let vcfg = vm_verifier_config(log, q);
            assert!(vcfg.is_shape_valid(), "shape invalid for log={log}");
            assert!(
                admit(&vcfg, eff_grind, AdmissionPolicy::Release128).is_ok(),
                "Release128 Grover-halved admission failed for log={log}"
            );
            assert!(
                ZkLayout::for_config_with_grind(&vcfg, PUBLIC_ROWS, eff_grind).is_ok(),
                "ZkLayout failed for log={log} with eff_grind"
            );
            assert!(
                ZkLayout::for_config_with_grind(&vcfg, PUBLIC_ROWS, 12).is_ok(),
                "ZkLayout failed for log={log} with raw grind_bits=12"
            );
        }
        // select_cm_layout uses raw grind_bits (not Grover-halved eff_grind).
        let cm = select_cm_layout(1024, 16, q, ZkMode::Hvzk, 12).expect("cm layout");
        let expected_zk =
            ZkLayout::for_config_with_grind(&cm.vcfg, PUBLIC_ROWS, 12).expect("raw zk layout");
        assert_eq!(cm.zk.as_ref().unwrap().private_capacity(), expected_zk.private_capacity());
        assert_eq!(cm.zk.as_ref().unwrap().data_cols(), expected_zk.data_cols());
    }
}
