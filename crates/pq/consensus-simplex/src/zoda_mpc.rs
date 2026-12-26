//! ZODA-VSS `GF(2^32)` Threshold MPC Engine (Algebraic Kernel).
//!
//! Honest-supermajority (`n >= 3t + 1`) threshold MPC over `BinaryElem32` (`GF(2^32)`)
//! Shamir shares produced by `encode_vss` (evaluation points `x_i = index + 1`, matching `zoda.rs`).
//!
//! **Security properties (internal review; not yet externally audited):**
//! 1. **Deterministic `O(n^3)` Berlekamp–Welch Reed-Solomon decoding** over `GF(2^32)` — guaranteed
//!    recovery for up to `t` Byzantine corrupted shares at any committee size `n >= 3t + 1`.
//! 2. **Zero-secret-reconstruction masked ZODA-VSS resharing** —
//!    verifies consistency exclusively on one-time-padded sub-shares using `F_coin` challenges;
//!    `reshare_mpc_shares` never decodes private shares or reconstructs the secret in RAM.
//! 3. **Distributed coin flip `F_coin` + 5-check 160-bit Beaver triple sacrifice** —
//!    never hashes private triple shares; guarantees output delivery via discarded-triple
//!    identifiable abort & cheater exclusion.
//! 4. **Batched 16-round `SPN7` (`x^7` + 8×8 Cauchy MDS) permutation** over `GF(2^32)` for
//!    low-round vectorized MPC hashing with zero Frobenius reshares.
//! 5. **Publicly verifiable 256-bit tweaked `WOTS-SPN7` threshold signatures** —
//!    64 message nibbles + 3 checksum nibbles (`67` chains), `F_coin` 256-bit salt, per-(epoch,
//!    pk_seed, chain, step) tweaks, atomic single-batch opening, and non-`Clone`
//!    `MpcWotsOneTimeKey` with wipe-before-open consumption guard.
//!
//! **Scope note:** This module is the pure algebraic/protocol kernel operating on share slices;
//! multi-host asynchronous RPC round orchestration across `pd custody-node` daemons is tracked
//! separately.

use std::collections::{BTreeMap, BTreeSet};

use ligerito_binary_fields::{BinaryElem32, BinaryFieldElement};
use penumbra_pq_pool::{blake3_hash, Hash32};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize as _;

use crate::zoda::{encode_vss, verify_vss_shard, ZodaConfig, ZodaVssCommitment};

/// State width of `SPN7` permutation (8 `GF(2^32)` words = 256 bits).
pub const SPN7_STATE_WORDS: usize = 8;

/// Number of full rounds for `SPN7` (`x^7` + 8×8 Cauchy MDS over `GF(2^32)`).
pub const SPN7_ROUNDS: usize = 16;

/// Number of independent Beaver check triples sacrificed per batch (`5 * 32 = 160`-bit raw
/// soundness, retaining `> 128`-bit soundness after a union bound over 60k+ batched triples).
pub const BEAVER_SACRIFICE_CHECKS: usize = 5;

/// Winternitz parameter `W = 16` (4-bit digits) for full 256-bit tweaked `WOTS-SPN7` signatures.
/// 32-byte digest = 64 nibbles; max checksum = `64 * 15 = 960 < 4096 = 16^3` (3 checksum nibbles).
pub const WOTS_MSG_CHAINS: usize = 64;
pub const WOTS_CSUM_CHAINS: usize = 3;
pub const WOTS_TOTAL_CHAINS: usize = WOTS_MSG_CHAINS + WOTS_CSUM_CHAINS;
pub const WOTS_W: u8 = 16;

#[derive(Debug, Error)]
pub enum ZodaMpcError {
    #[error("invalid ZODA-MPC config (n={n}, t={t}): requires t >= 1 and n >= 3*t + 1")]
    InvalidConfig { n: usize, t: usize },
    #[error("insufficient shares: need {needed}, got {got}")]
    InsufficientShares { needed: usize, got: usize },
    #[error("byzantine inconsistency: fewer than {needed} shares agree on a degree-{degree} polynomial")]
    InconsistentShares { needed: usize, degree: usize },
    #[error("share dimension mismatch: expected {expected}, got {got}")]
    DimensionMismatch { expected: usize, got: usize },
    #[error("party index mismatch: expected {expected}, got {got}")]
    PartyMismatch { expected: usize, got: usize },
    #[error("duplicate or out-of-range party index {0}")]
    InvalidPartyIndex(usize),
    #[error("beaver triple sacrifice requires exactly {expected} check batches, got {got}")]
    InvalidSacrificeCount { expected: usize, got: usize },
    #[error("invalid WOTS key chain count: expected {expected}, got {got}")]
    InvalidWotsChains { expected: usize, got: usize },
    #[error("WOTS one-time key (epoch={epoch}, key_index={key_index}) has already been consumed")]
    WotsKeyAlreadyConsumed { epoch: u64, key_index: u64 },
    #[error("identified Byzantine triple dealer(s): {0:?}")]
    CheatingDealersIdentified(Vec<usize>),
    #[error("ZODA-VSS error: {0}")]
    Zoda(String),
}

/// Honest-supermajority ZODA-VSS MPC committee parameters (`n >= 3t + 1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZodaMpcConfig {
    pub n: usize,
    pub t: usize,
}

impl ZodaMpcConfig {
    pub fn validate(&self) -> Result<(), ZodaMpcError> {
        if self.t == 0 || self.n < 3 * self.t + 1 {
            return Err(ZodaMpcError::InvalidConfig {
                n: self.n,
                t: self.t,
            });
        }
        Ok(())
    }

    /// Degree-`t` polynomial reconstruction threshold (`k = t + 1`).
    pub fn threshold_k(&self) -> usize {
        self.t + 1
    }

    /// Minimum matching shares required to decode/open robustly against `t` corruptions.
    pub fn robust_open_quorum(&self) -> usize {
        2 * self.t + 1
    }
}

/// One party's secret share vector over `GF(2^32)` (evaluated at `x = party_index + 1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MpcShare {
    pub party_index: usize,
    pub words: Vec<u32>,
}

/// Precomputed Beaver multiplication triple share `[a], [b], [c = a * b]` over `GF(2^32)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaverTripleShare {
    pub party_index: usize,
    pub a: Vec<u32>,
    pub b: Vec<u32>,
    pub c: Vec<u32>,
}

#[inline]
fn party_x(party_index: usize) -> BinaryElem32 {
    BinaryElem32::from((party_index + 1) as u32)
}

fn lagrange_weights_at(pts: &[BinaryElem32], target: BinaryElem32) -> Vec<BinaryElem32> {
    let k = pts.len();
    let mut w = Vec::with_capacity(k);
    for i in 0..k {
        let mut num = BinaryElem32::one();
        let mut den = BinaryElem32::one();
        for j in 0..k {
            if i != j {
                num = num.mul(&target.add(&pts[j]));
                den = den.mul(&pts[i].add(&pts[j]));
            }
        }
        w.push(num.mul(&den.inv()));
    }
    w
}

/// Evaluate polynomial given in ascending coefficient order `[c_0, c_1, ..., c_d]` at `x`.
fn eval_poly_coeffs(coeffs: &[BinaryElem32], x: BinaryElem32) -> BinaryElem32 {
    let mut acc = BinaryElem32::zero();
    for c in coeffs.iter().rev() {
        acc = acc.mul(&x).add(c);
    }
    acc
}

/// Convert Lagrange interpolation through `(pts, vals)` into ascending polynomial coefficients.
fn interpolate_coeffs(pts: &[BinaryElem32], vals: &[BinaryElem32]) -> Vec<BinaryElem32> {
    let k = pts.len();
    let mut coeffs = vec![BinaryElem32::zero(); k];
    for i in 0..k {
        // Build basis polynomial prod_{j != i} (x + pts[j]) and denominator prod_{j != i} (pts[i] + pts[j]).
        let mut basis = vec![BinaryElem32::zero(); k];
        basis[0] = BinaryElem32::one();
        let mut deg = 0usize;
        let mut den = BinaryElem32::one();
        for j in 0..k {
            if i == j {
                continue;
            }
            let pj = pts[j];
            den = den.mul(&pts[i].add(&pj));
            for d in (0..=deg).rev() {
                let cur = basis[d];
                basis[d + 1] = basis[d + 1].add(&cur);
                basis[d] = cur.mul(&pj);
            }
            deg += 1;
        }
        let scale = vals[i].mul(&den.inv());
        for d in 0..k {
            coeffs[d] = coeffs[d].add(&basis[d].mul(&scale));
        }
    }
    coeffs
}

fn poly_trim(p: &mut Vec<BinaryElem32>) {
    while p.len() > 1 && p.last() == Some(&BinaryElem32::zero()) {
        p.pop();
    }
}

/// Exact polynomial division `num / den` over `GF(2^32)`. Returns `None` if remainder is nonzero.
fn poly_div_exact(num: &[BinaryElem32], den: &[BinaryElem32]) -> Option<Vec<BinaryElem32>> {
    let mut rem = num.to_vec();
    let mut d = den.to_vec();
    poly_trim(&mut rem);
    poly_trim(&mut d);
    let d_deg = d.len() - 1;
    if d[d_deg] == BinaryElem32::zero() {
        return None;
    }
    let lead_inv = d[d_deg].inv();
    if rem.len() < d.len() {
        return if rem.iter().all(|c| *c == BinaryElem32::zero()) {
            Some(vec![BinaryElem32::zero()])
        } else {
            None
        };
    }
    let q_len = rem.len() - d_deg;
    let mut quot = vec![BinaryElem32::zero(); q_len];
    for shift in (0..q_len).rev() {
        let coeff = rem[shift + d_deg].mul(&lead_inv);
        quot[shift] = coeff;
        if coeff != BinaryElem32::zero() {
            for j in 0..=d_deg {
                let term = coeff.mul(&d[j]);
                rem[shift + j] = rem[shift + j].add(&term);
            }
        }
    }
    if rem.iter().any(|c| *c != BinaryElem32::zero()) {
        None
    } else {
        poly_trim(&mut quot);
        Some(quot)
    }
}

/// Solve `A * x = b` over `GF(2^32)` via Gaussian elimination with partial pivoting.
/// Returns `Some(x)` if a consistent solution exists (setting free variables to 0).
fn solve_linear_gf32(
    mut a: Vec<Vec<BinaryElem32>>,
    mut b: Vec<BinaryElem32>,
    n_vars: usize,
) -> Option<Vec<BinaryElem32>> {
    let m = a.len();
    let mut pivot_col_for_row: Vec<Option<usize>> = Vec::with_capacity(m);
    let mut row = 0usize;
    for col in 0..n_vars {
        if row >= m {
            break;
        }
        let mut piv = None;
        for r in row..m {
            if a[r][col] != BinaryElem32::zero() {
                piv = Some(r);
                break;
            }
        }
        let Some(p_row) = piv else {
            continue;
        };
        if p_row != row {
            a.swap(p_row, row);
            b.swap(p_row, row);
        }
        let inv = a[row][col].inv();
        for c in col..n_vars {
            a[row][c] = a[row][c].mul(&inv);
        }
        b[row] = b[row].mul(&inv);
        for r in 0..m {
            if r == row || a[r][col] == BinaryElem32::zero() {
                continue;
            }
            let factor = a[r][col];
            for c in col..n_vars {
                let term = factor.mul(&a[row][c]);
                a[r][c] = a[r][c].add(&term);
            }
            let b_term = factor.mul(&b[row]);
            b[r] = b[r].add(&b_term);
        }
        pivot_col_for_row.push(Some(col));
        row += 1;
    }
    // Check consistency on remaining rows.
    for r in row..m {
        if b[r] != BinaryElem32::zero() {
            return None;
        }
    }
    let mut x = vec![BinaryElem32::zero(); n_vars];
    for (r, pcol) in pivot_col_for_row.iter().enumerate() {
        if let Some(col) = *pcol {
            x[col] = b[r];
        }
    }
    Some(x)
}

/// Deterministic `O(n^3)` Berlekamp–Welch Reed-Solomon decoder over `GF(2^32)`.
///
/// Given `m` distinct evaluation points `pts` and observed values `vals`, recovers the unique
/// degree-`<= degree` polynomial `P(x)` matching at least `quorum` points whenever at most
/// `max_errors` points are corrupted.
pub fn berlekamp_welch_decode(
    pts: &[BinaryElem32],
    vals: &[BinaryElem32],
    degree: usize,
    max_errors: usize,
    quorum: usize,
) -> Option<Vec<BinaryElem32>> {
    let m = pts.len();
    if m != vals.len() || m < degree + 1 || m < quorum {
        return None;
    }

    // Fast path: interpolate the first (degree + 1) points directly (O(m * degree)).
    let fast_coeffs = interpolate_coeffs(&pts[..=degree], &vals[..=degree]);
    let fast_agree = pts
        .iter()
        .zip(vals.iter())
        .filter(|(&x, &y)| eval_poly_coeffs(&fast_coeffs, x) == y)
        .count();
    if fast_agree >= quorum {
        return Some(fast_coeffs);
    }

    // Iterate error locator degree `e` from 1 up to `max_errors` so exact-error case has full rank.
    for e in 1..=max_errors {
        let q_len = degree + e + 1;
        let n_vars = q_len + e; // q_0..q_{d+e}, e_0..e_{e-1} (monic: e_e = 1)
        if m < n_vars {
            break;
        }
        let mut mat: Vec<Vec<BinaryElem32>> = Vec::with_capacity(m);
        let mut rhs: Vec<BinaryElem32> = Vec::with_capacity(m);
        for i in 0..m {
            let x = pts[i];
            let y = vals[i];
            let mut row = vec![BinaryElem32::zero(); n_vars];
            let mut xp = BinaryElem32::one();
            for j in 0..q_len {
                row[j] = xp;
                xp = xp.mul(&x);
            }
            let mut yxp = y;
            for k in 0..e {
                row[q_len + k] = yxp;
                yxp = yxp.mul(&x);
            }
            // In GF(2^32): Q(x_i) + y_i * sum_{k<e} e_k x_i^k = y_i * x_i^e
            mat.push(row);
            rhs.push(yxp);
        }
        let Some(sol) = solve_linear_gf32(mat, rhs, n_vars) else {
            continue;
        };
        let q_poly = &sol[..q_len];
        let mut e_poly = Vec::with_capacity(e + 1);
        e_poly.extend_from_slice(&sol[q_len..]);
        e_poly.push(BinaryElem32::one()); // monic leading term
        let Some(mut p_coeffs) = poly_div_exact(q_poly, &e_poly) else {
            continue;
        };
        poly_trim(&mut p_coeffs);
        if p_coeffs.len() > degree + 1 {
            continue;
        }
        let agree = pts
            .iter()
            .zip(vals.iter())
            .filter(|(&x, &y)| eval_poly_coeffs(&p_coeffs, x) == y)
            .count();
        if agree >= quorum {
            p_coeffs.resize(degree + 1, BinaryElem32::zero());
            return Some(p_coeffs);
        }
    }
    None
}

fn words_to_le_bytes(words: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(words.len() * 4);
    for &w in words {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out
}

/// Share a `GF(2^32)` word vector across `cfg.n` parties with degree `cfg.t` using `ZODA-VSS`.
pub fn share_secret_words(
    words: &[u32],
    cfg: ZodaMpcConfig,
) -> Result<(ZodaVssCommitment, Vec<MpcShare>), ZodaMpcError> {
    cfg.validate()?;
    if words.is_empty() {
        return Err(ZodaMpcError::DimensionMismatch {
            expected: 1,
            got: 0,
        });
    }
    let bytes = words_to_le_bytes(words);
    let deal = encode_vss(
        &bytes,
        ZodaConfig {
            k: cfg.threshold_k(),
            n: cfg.n,
        },
    )
    .map_err(|e| ZodaMpcError::Zoda(e.to_string()))?;

    let mut shares = Vec::with_capacity(cfg.n);
    for shard in &deal.shards {
        if !verify_vss_shard(&deal.commitment, shard) {
            return Err(ZodaMpcError::Zoda("dealer produced invalid VSS shard".into()));
        }
        shares.push(MpcShare {
            party_index: shard.index,
            words: shard.secret_words.clone(),
        });
    }
    Ok((deal.commitment, shares))
}

/// 0-round local addition (XOR) of two `GF(2^32)` secret shares held by the same party.
pub fn add_shares(a: &MpcShare, b: &MpcShare) -> Result<MpcShare, ZodaMpcError> {
    if a.party_index != b.party_index {
        return Err(ZodaMpcError::PartyMismatch {
            expected: a.party_index,
            got: b.party_index,
        });
    }
    if a.words.len() != b.words.len() {
        return Err(ZodaMpcError::DimensionMismatch {
            expected: a.words.len(),
            got: b.words.len(),
        });
    }
    let words = a
        .words
        .iter()
        .zip(b.words.iter())
        .map(|(&x, &y)| x ^ y)
        .collect();
    Ok(MpcShare {
        party_index: a.party_index,
        words,
    })
}

/// 0-round local addition (XOR) of a public constant vector to a party's share.
pub fn add_public_const(a: &MpcShare, c: &[u32]) -> Result<MpcShare, ZodaMpcError> {
    if a.words.len() != c.len() {
        return Err(ZodaMpcError::DimensionMismatch {
            expected: a.words.len(),
            got: c.len(),
        });
    }
    let words = a.words.iter().zip(c.iter()).map(|(&x, &y)| x ^ y).collect();
    Ok(MpcShare {
        party_index: a.party_index,
        words,
    })
}

/// 0-round local multiplication of a share vector by a public `GF(2^32)` scalar.
pub fn scale_share(a: &MpcShare, alpha: BinaryElem32) -> MpcShare {
    let words = a
        .words
        .iter()
        .map(|&w| BinaryElem32::from(w).mul(&alpha).poly().value())
        .collect();
    MpcShare {
        party_index: a.party_index,
        words,
    }
}

fn dedup_shares<'a>(
    shares: &'a [MpcShare],
    cfg: ZodaMpcConfig,
) -> Result<(usize, Vec<&'a MpcShare>), ZodaMpcError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(shares.len());
    let mut width: Option<usize> = None;
    for s in shares {
        if s.party_index >= cfg.n {
            return Err(ZodaMpcError::InvalidPartyIndex(s.party_index));
        }
        if !seen.insert(s.party_index) {
            return Err(ZodaMpcError::InvalidPartyIndex(s.party_index));
        }
        match width {
            None => width = Some(s.words.len()),
            Some(w) if w != s.words.len() => {
                return Err(ZodaMpcError::DimensionMismatch {
                    expected: w,
                    got: s.words.len(),
                });
            }
            Some(_) => {}
        }
        out.push(s);
    }
    Ok((width.unwrap_or(0), out))
}

/// Robustly open degree-`t` `GF(2^32)` shares at standard points `x_i = i + 1`
/// using a precomputed Lagrange fast-path matrix with deterministic `O(n^3)` Berlekamp–Welch
/// Reed-Solomon decoding fallback (tolerates up to `t` Byzantine corruptions).
pub fn open_verified(shares: &[MpcShare], cfg: ZodaMpcConfig) -> Result<Vec<u32>, ZodaMpcError> {
    cfg.validate()?;
    let (width, unique) = dedup_shares(shares, cfg)?;
    let quorum = cfg.robust_open_quorum();
    if unique.len() < quorum {
        return Err(ZodaMpcError::InsufficientShares {
            needed: quorum,
            got: unique.len(),
        });
    }
    let pts: Vec<BinaryElem32> = unique.iter().map(|s| party_x(s.party_index)).collect();
    let max_errors = (unique.len() - (cfg.t + 1)) / 2;
    let k = cfg.t + 1;
    let w0 = lagrange_weights_at(&pts[..k], BinaryElem32::zero());
    let eval_weights: Vec<Vec<BinaryElem32>> = pts[k..]
        .iter()
        .map(|&p| lagrange_weights_at(&pts[..k], p))
        .collect();
    let mut vals: Vec<BinaryElem32> = Vec::with_capacity(unique.len());
    let mut out = Vec::with_capacity(width);
    for w in 0..width {
        vals.clear();
        for s in &unique {
            vals.push(BinaryElem32::from(s.words[w]));
        }
        // Fast path: precomputed Lagrange matrix check against `pts[k..]` with zero allocations.
        let mut agree = k;
        for (idx, ew) in eval_weights.iter().enumerate() {
            let mut pred = BinaryElem32::zero();
            for j in 0..k {
                pred = pred.add(&ew[j].mul(&vals[j]));
            }
            if pred == vals[k + idx] {
                agree += 1;
            }
        }
        if agree >= quorum {
            let mut secret = BinaryElem32::zero();
            for j in 0..k {
                secret = secret.add(&w0[j].mul(&vals[j]));
            }
            out.push(secret.poly().value());
            continue;
        }
        let coeffs = berlekamp_welch_decode(&pts, &vals, cfg.t, max_errors, quorum).ok_or(
            ZodaMpcError::InconsistentShares {
                needed: quorum,
                degree: cfg.t,
            },
        )?;
        out.push(coeffs[0].poly().value());
    }
    Ok(out)
}

/// Zero-secret-reconstruction masked ZODA-VSS key-preserving resharing from committee `old_cfg`
/// to `new_cfg`.
///
/// **Privacy invariant:** Never calls `berlekamp_welch_decode` on `old_shares` and never
/// reconstructs the underlying secret. Each party sub-shares its own share and `5` independent
/// uniform mask sharings into `new_cfg`; only after all sub-sharings are fixed are `5` nonzero
/// challenges `γ_c` sampled from `F_coin` and the **one-time-padded** values `γ_c · s_i + r_{c,i}`
/// opened and decoded with Berlekamp–Welch.
pub fn reshare_mpc_shares(
    old_shares: &[MpcShare],
    old_cfg: ZodaMpcConfig,
    new_cfg: ZodaMpcConfig,
) -> Result<Vec<MpcShare>, ZodaMpcError> {
    old_cfg.validate()?;
    new_cfg.validate()?;
    let (width, unique) = dedup_shares(old_shares, old_cfg)?;
    let quorum = old_cfg.robust_open_quorum();
    if unique.len() < quorum {
        return Err(ZodaMpcError::InsufficientShares {
            needed: quorum,
            got: unique.len(),
        });
    }

    // 1. Each old-committee party locally deals sub-shares of its private share into `new_cfg`.
    let mut q_subshares: Vec<Vec<MpcShare>> = Vec::with_capacity(unique.len());
    for s in &unique {
        let (_, sub) = share_secret_words(&s.words, new_cfg)?;
        q_subshares.push(sub);
    }

    // 2. Deal `BEAVER_SACRIFICE_CHECKS` independent uniform degree-`old_cfg.t` masks,
    //    and have each old-committee party locally sub-share its mask share into `new_cfg`.
    let mut r_subshares: Vec<Vec<Vec<MpcShare>>> = Vec::with_capacity(BEAVER_SACRIFICE_CHECKS);
    for _ in 0..BEAVER_SACRIFICE_CHECKS {
        let mask_shares = deal_random_shared_words(width, old_cfg)?;
        let mut per_party = Vec::with_capacity(unique.len());
        for s in &unique {
            let (_, r_sub) = share_secret_words(&mask_shares[s.party_index].words, new_cfg)?;
            per_party.push(r_sub);
        }
        r_subshares.push(per_party);
    }

    // 3. Sample unpredictable nonzero challenges AFTER all sub-sharings are fixed (F_coin).
    let gammas = mpc_coin_flip_gf32(BEAVER_SACRIFICE_CHECKS, new_cfg)?;

    // 4. Open and Berlekamp–Welch verify ONLY the one-time-padded public values `γ_c * s_i + r_{c,i}`.
    let mut honest_flags = vec![true; unique.len()];
    for (c, &gamma) in gammas.iter().enumerate() {
        let mut cand_pos: Vec<usize> = Vec::new();
        let mut cand_pts: Vec<BinaryElem32> = Vec::new();
        let mut opened_vals: Vec<Vec<u32>> = Vec::new();

        for (pos, s) in unique.iter().enumerate() {
            if !honest_flags[pos] {
                continue;
            }
            let masked_sub: Vec<MpcShare> = q_subshares[pos]
                .iter()
                .zip(r_subshares[c][pos].iter())
                .map(|(qs, rs)| {
                    let scaled = scale_share(qs, gamma);
                    let words: Vec<u32> = scaled
                        .words
                        .iter()
                        .zip(rs.words.iter())
                        .map(|(&a, &b)| a ^ b)
                        .collect();
                    MpcShare {
                        party_index: qs.party_index,
                        words,
                    }
                })
                .collect();
            match open_verified(&masked_sub, new_cfg) {
                Ok(u) => {
                    cand_pos.push(pos);
                    cand_pts.push(party_x(s.party_index));
                    opened_vals.push(u);
                }
                Err(_) => {
                    honest_flags[pos] = false;
                }
            }
        }

        if cand_pts.len() < quorum {
            return Err(ZodaMpcError::InconsistentShares {
                needed: quorum,
                degree: old_cfg.t,
            });
        }
        let max_errors = (cand_pts.len() - (old_cfg.t + 1)) / 2;
        for w in 0..width {
            let vals: Vec<BinaryElem32> = opened_vals
                .iter()
                .map(|v| BinaryElem32::from(v[w]))
                .collect();
            let coeffs = berlekamp_welch_decode(&cand_pts, &vals, old_cfg.t, max_errors, quorum)
                .ok_or(ZodaMpcError::InconsistentShares {
                    needed: quorum,
                    degree: old_cfg.t,
                })?;
            for (k, &x) in cand_pts.iter().enumerate() {
                if eval_poly_coeffs(&coeffs, x) != vals[k] {
                    honest_flags[cand_pos[k]] = false;
                }
            }
        }
    }

    let honest_positions: Vec<usize> = (0..unique.len()).filter(|&p| honest_flags[p]).collect();
    if honest_positions.len() < quorum {
        return Err(ZodaMpcError::InconsistentShares {
            needed: quorum,
            degree: old_cfg.t,
        });
    }
    let active = &honest_positions[..old_cfg.threshold_k()];
    let active_pts: Vec<BinaryElem32> = active
        .iter()
        .map(|&pos| party_x(unique[pos].party_index))
        .collect();
    let weights = lagrange_weights_at(&active_pts, BinaryElem32::zero());

    let mut new_accum: Vec<Vec<u32>> = vec![vec![0u32; width]; new_cfg.n];
    for (&pos, &w_j) in active.iter().zip(weights.iter()) {
        for sub in &q_subshares[pos] {
            let scaled = scale_share(sub, w_j);
            for (dst, &sv) in new_accum[sub.party_index]
                .iter_mut()
                .zip(scaled.words.iter())
            {
                *dst ^= sv;
            }
        }
    }
    Ok(new_accum
        .into_iter()
        .enumerate()
        .map(|(party_index, words)| MpcShare { party_index, words })
        .collect())
}

/// Traced output of a single unchecked Beaver triple generation pass (supports identifiable
/// abort on **discarded** triples that failed the sacrifice check).
#[derive(Clone, Debug)]
struct UncheckedTripleBatch {
    shares: Vec<BeaverTripleShare>,
    a_shares: Vec<MpcShare>,
    b_shares: Vec<MpcShare>,
    deg2t_subshares: BTreeMap<usize, Vec<MpcShare>>,
}

/// Re-randomize & reduce a degree-`2t` sharing back to degree-`t` (BGW/DN degree reduction),
/// skipping any previously excluded Byzantine dealers and recording each active dealer's
/// sub-sharing so a failed (discarded) triple can pinpoint cheating dealers deterministically.
fn degree_reduce_2t_to_t_with_trace(
    deg2t_shares: &[MpcShare],
    cfg: ZodaMpcConfig,
    excluded: &BTreeSet<usize>,
) -> Result<(Vec<MpcShare>, BTreeMap<usize, Vec<MpcShare>>), ZodaMpcError> {
    let (width, unique) = dedup_shares(deg2t_shares, cfg)?;
    let eligible: Vec<&MpcShare> = unique
        .into_iter()
        .filter(|s| !excluded.contains(&s.party_index))
        .collect();
    let k2 = 2 * cfg.t + 1;
    if eligible.len() < k2 {
        return Err(ZodaMpcError::InsufficientShares {
            needed: k2,
            got: eligible.len(),
        });
    }
    let active = &eligible[..k2];
    let pts: Vec<BinaryElem32> = active.iter().map(|s| party_x(s.party_index)).collect();
    let weights = lagrange_weights_at(&pts, BinaryElem32::zero());

    let mut out: Vec<Vec<u32>> = vec![vec![0u32; width]; cfg.n];
    let mut subshares_by_dealer: BTreeMap<usize, Vec<MpcShare>> = BTreeMap::new();
    for (s, w_j) in active.iter().zip(weights.iter()) {
        let (_, sub) = share_secret_words(&s.words, cfg)?;
        for ss in &sub {
            let scaled = scale_share(ss, *w_j);
            for (dst, &sv) in out[ss.party_index].iter_mut().zip(scaled.words.iter()) {
                *dst ^= sv;
            }
        }
        subshares_by_dealer.insert(s.party_index, sub);
    }
    let reduced = out
        .into_iter()
        .enumerate()
        .map(|(party_index, words)| MpcShare { party_index, words })
        .collect();
    Ok((reduced, subshares_by_dealer))
}

fn deal_random_shared_words(width: usize, cfg: ZodaMpcConfig) -> Result<Vec<MpcShare>, ZodaMpcError> {
    let mut rng = rand::rngs::OsRng;
    let mut accum: Vec<Vec<u32>> = vec![vec![0u32; width]; cfg.n];
    // Sum of (t + 1) independent uniform ZODA-VSS deals: secret unknown to any t colluders.
    for _ in 0..cfg.threshold_k() {
        let r: Vec<u32> = (0..width).map(|_| rng.next_u32()).collect();
        let (_, shares) = share_secret_words(&r, cfg)?;
        for s in shares {
            for (dst, &sv) in accum[s.party_index].iter_mut().zip(s.words.iter()) {
                *dst ^= sv;
            }
        }
    }
    Ok(accum
        .into_iter()
        .enumerate()
        .map(|(party_index, words)| MpcShare { party_index, words })
        .collect())
}

/// Distributed coin flip `F_coin` over `GF(2^32) \ {0}`.
///
/// Deals uniform random shared elements from `t + 1` independent dealers and opens them via
/// Berlekamp–Welch, resampling any zero element so every returned challenge is strictly uniform
/// in `GF(2^32) \ {0}` and unpredictable to any rushing adversary controlling `<= t` parties.
pub fn mpc_coin_flip_gf32(
    count: usize,
    cfg: ZodaMpcConfig,
) -> Result<Vec<BinaryElem32>, ZodaMpcError> {
    cfg.validate()?;
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        let need = count - out.len();
        let shared = deal_random_shared_words(need, cfg)?;
        let opened = open_verified(&shared, cfg)?;
        for w in opened {
            if w != 0 {
                out.push(BinaryElem32::from(w));
            }
        }
    }
    Ok(out)
}

/// Distributed 256-bit uniform coin flip (`F_coin`) for WOTS+ random salts.
pub fn mpc_coin_flip_bytes_32(cfg: ZodaMpcConfig) -> Result<[u8; 32], ZodaMpcError> {
    cfg.validate()?;
    let shared = deal_random_shared_words(8, cfg)?;
    let opened = open_verified(&shared, cfg)?;
    let mut out = [0u8; 32];
    for (i, &w) in opened.iter().take(8).enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    Ok(out)
}

fn generate_beaver_triples_traced(
    width: usize,
    cfg: ZodaMpcConfig,
    excluded: &BTreeSet<usize>,
) -> Result<UncheckedTripleBatch, ZodaMpcError> {
    cfg.validate()?;
    let a_shares = deal_random_shared_words(width, cfg)?;
    let b_shares = deal_random_shared_words(width, cfg)?;
    let mut deg2t = Vec::with_capacity(cfg.n);
    for (sa, sb) in a_shares.iter().zip(b_shares.iter()) {
        let words: Vec<u32> = sa
            .words
            .iter()
            .zip(sb.words.iter())
            .map(|(&x, &y)| {
                BinaryElem32::from(x)
                    .mul(&BinaryElem32::from(y))
                    .poly()
                    .value()
            })
            .collect();
        deg2t.push(MpcShare {
            party_index: sa.party_index,
            words,
        });
    }
    let (c_shares, deg2t_subshares) = degree_reduce_2t_to_t_with_trace(&deg2t, cfg, excluded)?;
    let mut shares = Vec::with_capacity(cfg.n);
    for ((sa, sb), sc) in a_shares.iter().zip(b_shares.iter()).zip(c_shares.into_iter()) {
        shares.push(BeaverTripleShare {
            party_index: sa.party_index,
            a: sa.words.clone(),
            b: sb.words.clone(),
            c: sc.words,
        });
    }
    Ok(UncheckedTripleBatch {
        shares,
        a_shares,
        b_shares,
        deg2t_subshares,
    })
}

#[cfg(test)]
fn generate_beaver_triples_unchecked(
    width: usize,
    cfg: ZodaMpcConfig,
) -> Result<Vec<BeaverTripleShare>, ZodaMpcError> {
    let excluded = BTreeSet::new();
    Ok(generate_beaver_triples_traced(width, cfg, &excluded)?.shares)
}

/// Identifiable-abort cheater detection on a **discarded** Beaver triple batch that failed the
/// sacrifice check. Because a failed triple is immediately thrown away and never mixed
/// with any secret input, opening its degree-`t` polynomials `A(x)` and `B(x)` leaks zero bits
/// of any protocol secret while deterministically catching every dealer `i` whose sub-shared
/// `deg2t` value differs from `A(x_i) * B(x_i)`.
pub fn identify_cheating_triple_dealers(
    a_shares: &[MpcShare],
    b_shares: &[MpcShare],
    deg2t_subshares: &BTreeMap<usize, Vec<MpcShare>>,
    cfg: ZodaMpcConfig,
) -> Result<Vec<usize>, ZodaMpcError> {
    cfg.validate()?;
    let (width, a_unique) = dedup_shares(a_shares, cfg)?;
    let (b_width, b_unique) = dedup_shares(b_shares, cfg)?;
    if width != b_width {
        return Err(ZodaMpcError::DimensionMismatch {
            expected: width,
            got: b_width,
        });
    }
    let quorum = cfg.robust_open_quorum();
    if a_unique.len() < quorum || b_unique.len() < quorum {
        return Err(ZodaMpcError::InsufficientShares {
            needed: quorum,
            got: a_unique.len().min(b_unique.len()),
        });
    }
    let a_pts: Vec<BinaryElem32> = a_unique.iter().map(|s| party_x(s.party_index)).collect();
    let b_pts: Vec<BinaryElem32> = b_unique.iter().map(|s| party_x(s.party_index)).collect();
    let a_max_err = (a_unique.len() - (cfg.t + 1)) / 2;
    let b_max_err = (b_unique.len() - (cfg.t + 1)) / 2;

    let mut a_polys = Vec::with_capacity(width);
    let mut b_polys = Vec::with_capacity(width);
    for w in 0..width {
        let a_vals: Vec<BinaryElem32> = a_unique.iter().map(|s| BinaryElem32::from(s.words[w])).collect();
        let b_vals: Vec<BinaryElem32> = b_unique.iter().map(|s| BinaryElem32::from(s.words[w])).collect();
        let pa = berlekamp_welch_decode(&a_pts, &a_vals, cfg.t, a_max_err, quorum).ok_or(
            ZodaMpcError::InconsistentShares {
                needed: quorum,
                degree: cfg.t,
            },
        )?;
        let pb = berlekamp_welch_decode(&b_pts, &b_vals, cfg.t, b_max_err, quorum).ok_or(
            ZodaMpcError::InconsistentShares {
                needed: quorum,
                degree: cfg.t,
            },
        )?;
        a_polys.push(pa);
        b_polys.push(pb);
    }

    let mut cheaters = Vec::new();
    for (&dealer_idx, sub) in deg2t_subshares {
        let opened = match open_verified(sub, cfg) {
            Ok(v) => v,
            Err(_) => {
                cheaters.push(dealer_idx);
                continue;
            }
        };
        if opened.len() != width {
            cheaters.push(dealer_idx);
            continue;
        }
        let x = party_x(dealer_idx);
        let mut honest = true;
        for w in 0..width {
            let expected = eval_poly_coeffs(&a_polys[w], x)
                .mul(&eval_poly_coeffs(&b_polys[w], x))
                .poly()
                .value();
            if opened[w] != expected {
                honest = false;
                break;
            }
        }
        if !honest {
            cheaters.push(dealer_idx);
        }
    }
    Ok(cheaters)
}

/// 160-bit malicious Beaver triple sacrifice verification using **5 independent check triples**
/// and unpredictable **distributed coin-flip (`F_coin`)** challenges `α_0..α_4 ∈ GF(2^32) \ {0}`
/// sampled AFTER all triples are fixed (never hashes private share bytes).
pub fn verify_beaver_triples_sacrifice_128(
    primary: &[BeaverTripleShare],
    checks: &[Vec<BeaverTripleShare>],
    cfg: ZodaMpcConfig,
) -> Result<(), ZodaMpcError> {
    cfg.validate()?;
    if checks.len() != BEAVER_SACRIFICE_CHECKS {
        return Err(ZodaMpcError::InvalidSacrificeCount {
            expected: BEAVER_SACRIFICE_CHECKS,
            got: checks.len(),
        });
    }
    // Sample unpredictable nonzero challenges via F_coin (no private-share hashing!).
    let alphas = mpc_coin_flip_gf32(BEAVER_SACRIFICE_CHECKS, cfg)?;

    let mut p_map: BTreeMap<usize, &BeaverTripleShare> = BTreeMap::new();
    for tr in primary {
        p_map.insert(tr.party_index, tr);
    }
    let quorum = cfg.robust_open_quorum();

    for (k, check) in checks.iter().enumerate() {
        let mut c_map: BTreeMap<usize, &BeaverTripleShare> = BTreeMap::new();
        for tr in check {
            c_map.insert(tr.party_index, tr);
        }
        let mut common = Vec::new();
        let mut width: Option<usize> = None;
        for (&idx, p) in &p_map {
            let Some(chk) = c_map.get(&idx) else {
                continue;
            };
            if p.a.len() != p.b.len()
                || p.a.len() != p.c.len()
                || chk.a.len() != p.a.len()
                || chk.b.len() != p.a.len()
                || chk.c.len() != p.a.len()
            {
                return Err(ZodaMpcError::DimensionMismatch {
                    expected: p.a.len(),
                    got: chk.a.len(),
                });
            }
            if let Some(expected_w) = width {
                if p.a.len() != expected_w {
                    return Err(ZodaMpcError::DimensionMismatch {
                        expected: expected_w,
                        got: p.a.len(),
                    });
                }
            } else {
                width = Some(p.a.len());
            }
            common.push((idx, *p, *chk));
        }
        if common.len() < quorum {
            return Err(ZodaMpcError::InsufficientShares {
                needed: quorum,
                got: common.len(),
            });
        }
        let w = width.unwrap_or(0);
        let alpha = alphas[k];

        let mut rho_shares = Vec::with_capacity(common.len());
        let mut tau_shares = Vec::with_capacity(common.len());
        for &(idx, p, chk) in &common {
            let mut rho_w = Vec::with_capacity(w);
            let mut tau_w = Vec::with_capacity(w);
            for j in 0..w {
                rho_w.push(
                    alpha
                        .mul(&BinaryElem32::from(p.a[j]))
                        .add(&BinaryElem32::from(chk.a[j]))
                        .poly()
                        .value(),
                );
                tau_w.push(p.b[j] ^ chk.b[j]);
            }
            rho_shares.push(MpcShare {
                party_index: idx,
                words: rho_w,
            });
            tau_shares.push(MpcShare {
                party_index: idx,
                words: tau_w,
            });
        }
        let rho_open = open_verified(&rho_shares, cfg)?;
        let tau_open = open_verified(&tau_shares, cfg)?;

        let mut sigma_shares = Vec::with_capacity(common.len());
        for &(idx, p, chk) in &common {
            let mut sigma_w = Vec::with_capacity(w);
            for j in 0..w {
                let r = BinaryElem32::from(rho_open[j]);
                let t = BinaryElem32::from(tau_open[j]);
                let s = alpha
                    .mul(&BinaryElem32::from(p.c[j]))
                    .add(&BinaryElem32::from(chk.c[j]))
                    .add(&r.mul(&BinaryElem32::from(chk.b[j])))
                    .add(&t.mul(&BinaryElem32::from(chk.a[j])))
                    .add(&r.mul(&t))
                    .poly()
                    .value();
                sigma_w.push(s);
            }
            sigma_shares.push(MpcShare {
                party_index: idx,
                words: sigma_w,
            });
        }
        let sigma_open = open_verified(&sigma_shares, cfg)?;
        if sigma_open.iter().any(|&v| v != 0) {
            return Err(ZodaMpcError::InconsistentShares {
                needed: quorum,
                degree: cfg.t,
            });
        }
    }
    Ok(())
}

/// Dealerlessly generate `width` maliciously verified Beaver multiplication triples
/// verified with 5 independent `F_coin` sacrifice checks (160-bit raw soundness).
///
/// On sacrifice failure, discards the entire triple batch, runs identifiable abort to pinpoint
/// any Byzantine dealers in `deg2t_subshares`, excludes them, and retries (up to `cfg.t + 1`
/// attempts) — guaranteeing output delivery against up to `t` Byzantine dealers.
pub fn generate_beaver_triples(
    width: usize,
    cfg: ZodaMpcConfig,
) -> Result<Vec<BeaverTripleShare>, ZodaMpcError> {
    cfg.validate()?;
    let mut excluded: BTreeSet<usize> = BTreeSet::new();
    for _ in 0..=cfg.t {
        let primary = generate_beaver_triples_traced(width, cfg, &excluded)?;
        let mut checks = Vec::with_capacity(BEAVER_SACRIFICE_CHECKS);
        for _ in 0..BEAVER_SACRIFICE_CHECKS {
            checks.push(generate_beaver_triples_traced(width, cfg, &excluded)?);
        }
        let check_shares: Vec<Vec<BeaverTripleShare>> =
            checks.iter().map(|b| b.shares.clone()).collect();
        match verify_beaver_triples_sacrifice_128(&primary.shares, &check_shares, cfg) {
            Ok(()) => return Ok(primary.shares),
            Err(ZodaMpcError::InconsistentShares { .. }) => {
                // Sacrifice failed: triples are DISCARDED immediately — safe to pinpoint cheaters.
                let mut found = false;
                for batch in std::iter::once(&primary).chain(checks.iter()) {
                    if let Ok(bad) = identify_cheating_triple_dealers(
                        &batch.a_shares,
                        &batch.b_shares,
                        &batch.deg2t_subshares,
                        cfg,
                    ) {
                        for idx in bad {
                            if excluded.insert(idx) {
                                found = true;
                            }
                        }
                    }
                }
                if !found || excluded.len() > cfg.t {
                    return Err(ZodaMpcError::InconsistentShares {
                        needed: cfg.robust_open_quorum(),
                        degree: cfg.t,
                    });
                }
            }
            Err(e) => return Err(e),
        }
    }
    Err(ZodaMpcError::InconsistentShares {
        needed: cfg.robust_open_quorum(),
        degree: cfg.t,
    })
}

/// Cursor over a single pre-generated, 5-check-sacrificed batch of Beaver triples so an entire
/// multi-round circuit pays the sacrifice & `F_coin` overhead **once**.
struct TripleCursor {
    pool: Vec<BeaverTripleShare>,
    offset: usize,
    total_width: usize,
}

impl Drop for TripleCursor {
    fn drop(&mut self) {
        for tr in &mut self.pool {
            tr.a.zeroize();
            tr.b.zeroize();
            tr.c.zeroize();
        }
        self.pool.clear();
    }
}

impl TripleCursor {
    fn new(total_width: usize, cfg: ZodaMpcConfig) -> Result<Self, ZodaMpcError> {
        let pool = generate_beaver_triples(total_width, cfg)?;
        Ok(Self {
            pool,
            offset: 0,
            total_width,
        })
    }

    fn take_mul(
        &mut self,
        x: &[MpcShare],
        y: &[MpcShare],
        width: usize,
        cfg: ZodaMpcConfig,
    ) -> Result<Vec<MpcShare>, ZodaMpcError> {
        let end = self.offset + width;
        if end > self.total_width {
            return Err(ZodaMpcError::DimensionMismatch {
                expected: end,
                got: self.total_width,
            });
        }
        let start = self.offset;
        self.offset = end;

        let mut x_map: BTreeMap<usize, &MpcShare> = BTreeMap::new();
        let mut y_map: BTreeMap<usize, &MpcShare> = BTreeMap::new();
        let mut t_map: BTreeMap<usize, &BeaverTripleShare> = BTreeMap::new();
        for s in x {
            x_map.insert(s.party_index, s);
        }
        for s in y {
            y_map.insert(s.party_index, s);
        }
        for tr in &self.pool {
            t_map.insert(tr.party_index, tr);
        }

        let mut d_shares = Vec::new();
        let mut e_shares = Vec::new();
        let mut common_indices = Vec::new();
        for (&idx, sx) in &x_map {
            let (Some(sy), Some(tr)) = (y_map.get(&idx), t_map.get(&idx)) else {
                continue;
            };
            if sx.words.len() != width || sy.words.len() != width {
                return Err(ZodaMpcError::DimensionMismatch {
                    expected: width,
                    got: sx.words.len().min(sy.words.len()),
                });
            }
            d_shares.push(MpcShare {
                party_index: idx,
                words: sx
                    .words
                    .iter()
                    .zip(tr.a[start..end].iter())
                    .map(|(&xv, &av)| xv ^ av)
                    .collect(),
            });
            e_shares.push(MpcShare {
                party_index: idx,
                words: sy
                    .words
                    .iter()
                    .zip(tr.b[start..end].iter())
                    .map(|(&yv, &bv)| yv ^ bv)
                    .collect(),
            });
            common_indices.push(idx);
        }

        let d_open = open_verified(&d_shares, cfg)?;
        let e_open = open_verified(&e_shares, cfg)?;

        let mut out = Vec::with_capacity(common_indices.len());
        for idx in common_indices {
            let tr = t_map[&idx];
            let mut z_words = Vec::with_capacity(width);
            for w in 0..width {
                let d = BinaryElem32::from(d_open[w]);
                let e = BinaryElem32::from(e_open[w]);
                let c = BinaryElem32::from(tr.c[start + w]);
                let b = BinaryElem32::from(tr.b[start + w]);
                let a = BinaryElem32::from(tr.a[start + w]);
                let z = c.add(&d.mul(&b)).add(&e.mul(&a)).add(&d.mul(&e));
                z_words.push(z.poly().value());
            }
            out.push(MpcShare {
                party_index: idx,
                words: z_words,
            });
        }
        Ok(out)
    }
}

/// 1-round Beaver multiplication `[z] = [x * y]` over `GF(2^32)` with Berlekamp–Welch openings.
pub fn mpc_mul_beaver(
    x: &[MpcShare],
    y: &[MpcShare],
    triples: &[BeaverTripleShare],
    cfg: ZodaMpcConfig,
) -> Result<Vec<MpcShare>, ZodaMpcError> {
    cfg.validate()?;
    let mut x_map: BTreeMap<usize, &MpcShare> = BTreeMap::new();
    let mut y_map: BTreeMap<usize, &MpcShare> = BTreeMap::new();
    let mut t_map: BTreeMap<usize, &BeaverTripleShare> = BTreeMap::new();
    for s in x {
        x_map.insert(s.party_index, s);
    }
    for s in y {
        y_map.insert(s.party_index, s);
    }
    for tr in triples {
        t_map.insert(tr.party_index, tr);
    }

    let mut d_shares = Vec::new();
    let mut e_shares = Vec::new();
    let mut common_indices = Vec::new();
    for (&idx, sx) in &x_map {
        let (Some(sy), Some(tr)) = (y_map.get(&idx), t_map.get(&idx)) else {
            continue;
        };
        if sx.words.len() != sy.words.len() || sx.words.len() != tr.a.len() {
            return Err(ZodaMpcError::DimensionMismatch {
                expected: sx.words.len(),
                got: tr.a.len(),
            });
        }
        d_shares.push(MpcShare {
            party_index: idx,
            words: sx
                .words
                .iter()
                .zip(tr.a.iter())
                .map(|(&xv, &av)| xv ^ av)
                .collect(),
        });
        e_shares.push(MpcShare {
            party_index: idx,
            words: sy
                .words
                .iter()
                .zip(tr.b.iter())
                .map(|(&yv, &bv)| yv ^ bv)
                .collect(),
        });
        common_indices.push(idx);
    }

    let d_open = open_verified(&d_shares, cfg)?;
    let e_open = open_verified(&e_shares, cfg)?;

    let mut out = Vec::with_capacity(common_indices.len());
    for idx in common_indices {
        let tr = t_map[&idx];
        let mut z_words = Vec::with_capacity(d_open.len());
        for w in 0..d_open.len() {
            let d = BinaryElem32::from(d_open[w]);
            let e = BinaryElem32::from(e_open[w]);
            let c = BinaryElem32::from(tr.c[w]);
            let b = BinaryElem32::from(tr.b[w]);
            let a = BinaryElem32::from(tr.a[w]);
            let z = c.add(&d.mul(&b)).add(&e.mul(&a)).add(&d.mul(&e));
            z_words.push(z.poly().value());
        }
        out.push(MpcShare {
            party_index: idx,
            words: z_words,
        });
    }
    Ok(out)
}

// ============================================================================
// Batched 16-Round `SPN7` (`x^7` + 8×8 Cauchy MDS) over `GF(2^32)`
// ============================================================================

/// Invertible `8 x 8` Cauchy MDS matrix over `GF(2^32)`.
fn spn7_mds_matrix() -> [[BinaryElem32; SPN7_STATE_WORDS]; SPN7_STATE_WORDS] {
    let mut m = [[BinaryElem32::zero(); SPN7_STATE_WORDS]; SPN7_STATE_WORDS];
    for (i, row) in m.iter_mut().enumerate() {
        let xi = BinaryElem32::from(0x1000u32 + i as u32);
        for (j, cell) in row.iter_mut().enumerate() {
            let yj = BinaryElem32::from(0x2000u32 + j as u32);
            *cell = xi.add(&yj).inv();
        }
    }
    m
}

fn hash32_to_words(h: &Hash32) -> [u32; SPN7_STATE_WORDS] {
    let mut out = [0u32; SPN7_STATE_WORDS];
    for (i, c) in h.chunks_exact(4).enumerate() {
        out[i] = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    out
}

fn words_to_hash32(w: &[u32]) -> Hash32 {
    let mut out = [0u8; 32];
    for (i, &val) in w.iter().take(SPN7_STATE_WORDS).enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&val.to_le_bytes());
    }
    out
}

fn spn7_round_const(round: usize, word: usize) -> u32 {
    let mut pre = [0u8; 16];
    pre[..8].copy_from_slice(&(round as u64).to_le_bytes());
    pre[8..16].copy_from_slice(&(word as u64).to_le_bytes());
    let h = blake3_hash(b"penumbra2-spn7-gf32-rc-v1", &pre);
    u32::from_le_bytes([h[0], h[1], h[2], h[3]])
}

/// Plaintext `SPN7` permutation over `GF(2^32)` (`16` full rounds of `x ↦ x^7` bijection +
/// `8 × 8` Cauchy MDS + round constants). `gcd(7, 2^{32} - 1) = 1`, so `x^7` is bijective!
pub fn spn7_gf32_perm(input: &[u32; SPN7_STATE_WORDS]) -> [u32; SPN7_STATE_WORDS] {
    let mds = spn7_mds_matrix();
    let mut state: [BinaryElem32; SPN7_STATE_WORDS] = input.map(BinaryElem32::from);
    for r in 0..SPN7_ROUNDS {
        for s in &mut state {
            let s2 = s.mul(s);
            let s3 = s2.mul(s);
            let s4 = s2.mul(&s2);
            *s = s4.mul(&s3);
        }
        let mut next = [BinaryElem32::zero(); SPN7_STATE_WORDS];
        for i in 0..SPN7_STATE_WORDS {
            let mut acc = BinaryElem32::from(spn7_round_const(r, i));
            for j in 0..SPN7_STATE_WORDS {
                acc = acc.add(&mds[i][j].mul(&state[j]));
            }
            next[i] = acc;
        }
        state = next;
    }
    state.map(|e| e.poly().value())
}

/// Davies–Meyer compression hash `H(x) = spn7_perm(x) ^ x` over `GF(2^32)`.
pub fn spn7_gf32_hash(input: &Hash32) -> Hash32 {
    let x = hash32_to_words(input);
    let p = spn7_gf32_perm(&x);
    let mut out = [0u32; SPN7_STATE_WORDS];
    for i in 0..SPN7_STATE_WORDS {
        out[i] = p[i] ^ x[i];
    }
    words_to_hash32(&out)
}

/// Internal batched MPC evaluation of `num_states` parallel `spn7_gf32_hash` calls using a
/// single pre-sacrificed `TripleCursor` (zero Frobenius reshares, zero openings!).
fn mpc_spn7_gf32_hash_batch_pooled(
    batch_shares: &[MpcShare],
    num_states: usize,
    cfg: ZodaMpcConfig,
    pool: &mut TripleCursor,
) -> Result<Vec<MpcShare>, ZodaMpcError> {
    let total_words = num_states * SPN7_STATE_WORDS;
    let mds = spn7_mds_matrix();
    let mut state = batch_shares.to_vec();
    state.sort_by_key(|s| s.party_index);
    for r in 0..SPN7_ROUNDS {
        // 4 batched Beaver muls per round (`s^2`, `s^3`, `s^4`, `s^7`) — zero reshares!
        let s2 = pool.take_mul(&state, &state, total_words, cfg)?;
        let s3 = pool.take_mul(&s2, &state, total_words, cfg)?;
        let s4 = pool.take_mul(&s2, &s2, total_words, cfg)?;
        let s7 = pool.take_mul(&s4, &s3, total_words, cfg)?;

        let mut next = Vec::with_capacity(s7.len());
        for ps in &s7 {
            if ps.words.len() != total_words {
                return Err(ZodaMpcError::DimensionMismatch {
                    expected: total_words,
                    got: ps.words.len(),
                });
            }
            let mut words = Vec::with_capacity(total_words);
            for st in 0..num_states {
                let base = st * SPN7_STATE_WORDS;
                for i in 0..SPN7_STATE_WORDS {
                    let mut acc = BinaryElem32::from(spn7_round_const(r, i));
                    for j in 0..SPN7_STATE_WORDS {
                        acc = acc.add(&mds[i][j].mul(&BinaryElem32::from(ps.words[base + j])));
                    }
                    words.push(acc.poly().value());
                }
            }
            next.push(MpcShare {
                party_index: ps.party_index,
                words,
            });
        }
        state = next;
    }
    // Davies–Meyer feed-forward: perm(x) ^ x.
    state
        .iter()
        .zip(batch_shares.iter())
        .map(|(ps, xs)| add_shares(ps, xs))
        .collect()
}

/// Publicly batched MPC evaluation of `num_states` parallel `spn7_gf32_hash` calls
/// (runs a single 5-check `F_coin` Beaver sacrifice for the entire batch!).
pub fn mpc_spn7_gf32_hash_batch(
    batch_shares: &[MpcShare],
    num_states: usize,
    cfg: ZodaMpcConfig,
) -> Result<Vec<MpcShare>, ZodaMpcError> {
    cfg.validate()?;
    if num_states == 0 {
        return Err(ZodaMpcError::DimensionMismatch {
            expected: 1,
            got: 0,
        });
    }
    let total_words = num_states * SPN7_STATE_WORDS;
    let mut pool = TripleCursor::new(SPN7_ROUNDS * 4 * total_words, cfg)?;
    mpc_spn7_gf32_hash_batch_pooled(batch_shares, num_states, cfg, &mut pool)
}

// ============================================================================
// Publicly Verifiable 256-bit Tweaked `WOTS-SPN7` in MPC
// ============================================================================

/// Non-`Clone` one-time MPC `WOTS-SPN7` signing key wrapper with wipe-before-open consumption
/// guard. Intentionally forbids cloning so a keypair can never be silently reused across
/// two messages.
#[derive(Debug)]
pub struct MpcWotsOneTimeKey {
    pub epoch: u64,
    pub key_index: u64,
    pub pk_seed: Hash32,
    sk_chain_shares: Vec<Vec<MpcShare>>,
    consumed: bool,
}

impl MpcWotsOneTimeKey {
    pub fn new(
        epoch: u64,
        key_index: u64,
        pk_seed: Hash32,
        sk_chain_shares: Vec<Vec<MpcShare>>,
    ) -> Result<Self, ZodaMpcError> {
        if sk_chain_shares.len() != WOTS_TOTAL_CHAINS {
            return Err(ZodaMpcError::InvalidWotsChains {
                expected: WOTS_TOTAL_CHAINS,
                got: sk_chain_shares.len(),
            });
        }
        Ok(Self {
            epoch,
            key_index,
            pk_seed,
            sk_chain_shares,
            consumed: false,
        })
    }

    /// Returns `true` once `mpc_wots_sign` has burned & zeroized this one-time key.
    pub fn is_consumed(&self) -> bool {
        self.consumed
    }

    fn burn_and_zeroize(&mut self) {
        self.consumed = true;
        for chain in &mut self.sk_chain_shares {
            for share in chain {
                share.words.zeroize();
            }
        }
        self.sk_chain_shares.clear();
    }
}

impl Drop for MpcWotsOneTimeKey {
    fn drop(&mut self) {
        self.burn_and_zeroize();
    }
}

/// Public key for a 256-bit tweaked `WOTS-SPN7` threshold identity (indistinguishable from 1-of-1!).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MpcWotsPublicKey {
    pub epoch: u64,
    pub key_index: u64,
    pub pk_seed: Hash32,
    pub root: Hash32,
}

/// Constant-size publicly verifiable 1-of-1 `WOTS-SPN7` signature (67 × 32 B chains + 256-bit
/// `F_coin` salt). Zero signer bitmask, zero `|S|` leak, verifiable using ONLY `MpcWotsPublicKey`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MpcWotsSignature {
    pub epoch: u64,
    pub key_index: u64,
    pub salt: [u8; 32],
    pub chains: Vec<Hash32>,
}

/// Public per-(epoch, pk_seed, chain_idx, step_idx) tweak XORed before every WOTS+ chain step
/// (RFC 8391 / FIPS 205 multi-target resistance — costs 0 Beaver muls and 0 rounds in MPC!).
fn wots_chain_tweak(
    epoch: u64,
    pk_seed: &Hash32,
    chain_idx: usize,
    step_idx: u8,
) -> [u32; SPN7_STATE_WORDS] {
    let mut buf = [0u8; 49];
    buf[..8].copy_from_slice(&epoch.to_le_bytes());
    buf[8..40].copy_from_slice(pk_seed);
    buf[40..48].copy_from_slice(&(chain_idx as u64).to_le_bytes());
    buf[48] = step_idx;
    let h = blake3_hash(b"penumbra2-mpc-wots-tweak-v2", &buf);
    hash32_to_words(&h)
}

/// Full 256-bit digest -> 64 message nibbles + 3 checksum nibbles (`67` chains at `W = 16`).
fn wots_message_digits(
    epoch: u64,
    key_index: u64,
    pk_seed: &Hash32,
    salt: &[u8; 32],
    msg: &[u8],
) -> [u8; WOTS_TOTAL_CHAINS] {
    let mut buf = Vec::with_capacity(80 + msg.len());
    buf.extend_from_slice(&epoch.to_le_bytes());
    buf.extend_from_slice(&key_index.to_le_bytes());
    buf.extend_from_slice(pk_seed);
    buf.extend_from_slice(salt);
    buf.extend_from_slice(msg);
    let h = blake3_hash(b"penumbra2-mpc-wots-msg-v2", &buf);
    let mut digits = [0u8; WOTS_TOTAL_CHAINS];
    let mut csum: u16 = 0;
    for i in 0..32 {
        let lo = h[i] & 0x0f;
        let hi = (h[i] >> 4) & 0x0f;
        digits[i * 2] = lo;
        digits[i * 2 + 1] = hi;
        csum += (WOTS_W - 1 - lo) as u16;
        csum += (WOTS_W - 1 - hi) as u16;
    }
    digits[WOTS_MSG_CHAINS] = (csum & 0x0f) as u8;
    digits[WOTS_MSG_CHAINS + 1] = ((csum >> 4) & 0x0f) as u8;
    digits[WOTS_MSG_CHAINS + 2] = ((csum >> 8) & 0x0f) as u8;
    digits
}

fn wots_pk_root_from_endpoints(
    epoch: u64,
    key_index: u64,
    pk_seed: &Hash32,
    endpoints: &[Hash32],
) -> Hash32 {
    let mut buf = Vec::with_capacity(48 + endpoints.len() * 32);
    buf.extend_from_slice(&epoch.to_le_bytes());
    buf.extend_from_slice(&key_index.to_le_bytes());
    buf.extend_from_slice(pk_seed);
    for ep in endpoints {
        buf.extend_from_slice(ep);
    }
    blake3_hash(b"penumbra2-mpc-wots-pk-root-v2", &buf)
}

fn pack_chain_shares(chains: &[Vec<MpcShare>], indices: &[usize], cfg: ZodaMpcConfig) -> Result<Vec<MpcShare>, ZodaMpcError> {
    let mut party_maps: Vec<BTreeMap<usize, &MpcShare>> = Vec::with_capacity(indices.len());
    for &idx in indices {
        let mut m = BTreeMap::new();
        for s in &chains[idx] {
            m.insert(s.party_index, s);
        }
        party_maps.push(m);
    }
    let mut packed = Vec::with_capacity(cfg.n);
    for party_idx in 0..cfg.n {
        let mut words = Vec::with_capacity(indices.len() * SPN7_STATE_WORDS);
        let mut present = true;
        for m in &party_maps {
            if let Some(s) = m.get(&party_idx) {
                if s.words.len() != SPN7_STATE_WORDS {
                    return Err(ZodaMpcError::DimensionMismatch {
                        expected: SPN7_STATE_WORDS,
                        got: s.words.len(),
                    });
                }
                words.extend_from_slice(&s.words);
            } else {
                present = false;
                break;
            }
        }
        if present {
            packed.push(MpcShare {
                party_index: party_idx,
                words,
            });
        }
    }
    Ok(packed)
}

fn unpack_chain_shares(packed: &[MpcShare], num_chains: usize) -> Vec<Vec<MpcShare>> {
    let mut out = vec![Vec::with_capacity(packed.len()); num_chains];
    for ps in packed {
        for c in 0..num_chains {
            let base = c * SPN7_STATE_WORDS;
            out[c].push(MpcShare {
                party_index: ps.party_index,
                words: ps.words[base..base + SPN7_STATE_WORDS].to_vec(),
            });
        }
    }
    out
}

fn xor_chain_tweaks(
    packed: &[MpcShare],
    indices: &[usize],
    epoch: u64,
    pk_seed: &Hash32,
    step: u8,
) -> Result<Vec<MpcShare>, ZodaMpcError> {
    let mut tweak_vec = Vec::with_capacity(indices.len() * SPN7_STATE_WORDS);
    for &idx in indices {
        tweak_vec.extend_from_slice(&wots_chain_tweak(epoch, pk_seed, idx, step));
    }
    packed
        .iter()
        .map(|s| add_public_const(s, &tweak_vec))
        .collect()
}

/// Derive a 256-bit tweaked `WOTS-SPN7` public key in MPC from `MpcWotsOneTimeKey`: evaluates all
/// 67 chains in parallel across 15 batched steps and performs **ONE single atomic opening** at the
/// end!
pub fn mpc_wots_keygen(
    key: &MpcWotsOneTimeKey,
    cfg: ZodaMpcConfig,
) -> Result<MpcWotsPublicKey, ZodaMpcError> {
    cfg.validate()?;
    if key.consumed || key.sk_chain_shares.len() != WOTS_TOTAL_CHAINS {
        return Err(ZodaMpcError::WotsKeyAlreadyConsumed {
            epoch: key.epoch,
            key_index: key.key_index,
        });
    }
    let all_indices: Vec<usize> = (0..WOTS_TOTAL_CHAINS).collect();
    let mut cur_packed = pack_chain_shares(&key.sk_chain_shares, &all_indices, cfg)?;

    let total_words = WOTS_TOTAL_CHAINS * SPN7_STATE_WORDS;
    for step in 0..(WOTS_W - 1) {
        let mut pool = TripleCursor::new(SPN7_ROUNDS * 4 * total_words, cfg)?;
        let tweaked = xor_chain_tweaks(&cur_packed, &all_indices, key.epoch, &key.pk_seed, step)?;
        cur_packed =
            mpc_spn7_gf32_hash_batch_pooled(&tweaked, WOTS_TOTAL_CHAINS, cfg, &mut pool)?;
    }

    // ONE single atomic opening over all 67 × 8 = 536 endpoint words.
    let opened = open_verified(&cur_packed, cfg)?;
    let mut endpoints = Vec::with_capacity(WOTS_TOTAL_CHAINS);
    for c in 0..WOTS_TOTAL_CHAINS {
        let base = c * SPN7_STATE_WORDS;
        endpoints.push(words_to_hash32(&opened[base..base + SPN7_STATE_WORDS]));
    }
    Ok(MpcWotsPublicKey {
        epoch: key.epoch,
        key_index: key.key_index,
        pk_seed: key.pk_seed,
        root: wots_pk_root_from_endpoints(key.epoch, key.key_index, &key.pk_seed, &endpoints),
    })
}

/// Sign `msg` inside `ZODA-VSS` MPC to produce a publicly verifiable constant-size 256-bit tweaked
/// `WOTS-SPN7` signature:
///
/// 1. Enforces strict one-time consumption (`key.consumed`).
/// 2. Samples a 256-bit random salt via `F_coin` (no coordinator grinding).
/// 3. Computes ALL 67 chain outputs in batched secret-shared form (zero openings during the loop).
/// 4. **Burns & zeroizes `key` BEFORE opening** (eliminates selective-abort replay!).
/// 5. Opens ALL 67 chains in **ONE single atomic `open_verified`** batch.
pub fn mpc_wots_sign(
    key: &mut MpcWotsOneTimeKey,
    msg: &[u8],
    cfg: ZodaMpcConfig,
) -> Result<MpcWotsSignature, ZodaMpcError> {
    cfg.validate()?;
    if key.consumed || key.sk_chain_shares.len() != WOTS_TOTAL_CHAINS {
        return Err(ZodaMpcError::WotsKeyAlreadyConsumed {
            epoch: key.epoch,
            key_index: key.key_index,
        });
    }

    let epoch = key.epoch;
    let key_index = key.key_index;
    let pk_seed = key.pk_seed;
    let salt = mpc_coin_flip_bytes_32(cfg)?;
    let digits = wots_message_digits(epoch, key_index, &pk_seed, &salt, msg);

    let mut cur_chains: Vec<Vec<MpcShare>> = key.sk_chain_shares.clone();
    for step in 0..(WOTS_W - 1) {
        let active: Vec<usize> = (0..WOTS_TOTAL_CHAINS)
            .filter(|&i| digits[i] > step)
            .collect();
        if active.is_empty() {
            continue;
        }
        let mut pool =
            TripleCursor::new(active.len() * SPN7_STATE_WORDS * SPN7_ROUNDS * 4, cfg)?;
        let packed = pack_chain_shares(&cur_chains, &active, cfg)?;
        let tweaked = xor_chain_tweaks(&packed, &active, epoch, &pk_seed, step)?;
        let next_packed =
            mpc_spn7_gf32_hash_batch_pooled(&tweaked, active.len(), cfg, &mut pool)?;
        let updated = unpack_chain_shares(&next_packed, active.len());
        for (pos, &chain_idx) in active.iter().enumerate() {
            cur_chains[chain_idx] = updated[pos].clone();
        }
    }

    // Pack all 67 final chain shares BEFORE burning & opening.
    let all_indices: Vec<usize> = (0..WOTS_TOTAL_CHAINS).collect();
    let mut final_packed = pack_chain_shares(&cur_chains, &all_indices, cfg)?;

    // Burn & wipe one-time key BEFORE opening any single chain!
    key.burn_and_zeroize();

    // ONE single atomic opening over all 67 × 8 = 536 words.
    let opened = open_verified(&final_packed, cfg)?;
    for chain in &mut cur_chains {
        for share in chain {
            share.words.zeroize();
        }
    }
    cur_chains.clear();
    for share in &mut final_packed {
        share.words.zeroize();
    }
    final_packed.clear();
    let mut chains = Vec::with_capacity(WOTS_TOTAL_CHAINS);
    for c in 0..WOTS_TOTAL_CHAINS {
        let base = c * SPN7_STATE_WORDS;
        chains.push(words_to_hash32(&opened[base..base + SPN7_STATE_WORDS]));
    }

    Ok(MpcWotsSignature {
        epoch,
        key_index,
        salt,
        chains,
    })
}

/// Public zero-secret verifier for a 256-bit tweaked `WOTS-SPN7` `MpcWotsSignature`.
pub fn verify_mpc_wots_sig(pk: &MpcWotsPublicKey, msg: &[u8], sig: &MpcWotsSignature) -> bool {
    if sig.epoch != pk.epoch
        || sig.key_index != pk.key_index
        || sig.chains.len() != WOTS_TOTAL_CHAINS
    {
        return false;
    }
    let digits = wots_message_digits(pk.epoch, pk.key_index, &pk.pk_seed, &sig.salt, msg);
    let mut endpoints = Vec::with_capacity(WOTS_TOTAL_CHAINS);
    for i in 0..WOTS_TOTAL_CHAINS {
        let mut cur = sig.chains[i];
        for step in digits[i]..(WOTS_W - 1) {
            let tweak = wots_chain_tweak(pk.epoch, &pk.pk_seed, i, step);
            let mut words = hash32_to_words(&cur);
            for w in 0..SPN7_STATE_WORDS {
                words[w] ^= tweak[w];
            }
            cur = spn7_gf32_hash(&words_to_hash32(&words));
        }
        endpoints.push(cur);
    }
    wots_pk_root_from_endpoints(pk.epoch, pk.key_index, &pk.pk_seed, &endpoints) == pk.root
}

/// Canonical BLAKE3 Merkle root over sorted `(signer_index, bonsai_pk)` custody manifest entries.
pub fn compute_custody_manifest_root(entries: &[(usize, [u8; 40])]) -> Hash32 {
    let mut sorted = entries.to_vec();
    sorted.sort_by_key(|(idx, _)| *idx);
    if sorted.is_empty() {
        return blake3_hash(b"penumbra2-custody-manifest-empty-v1", &[]);
    }
    let mut level: Vec<Hash32> = sorted
        .iter()
        .map(|(idx, pk)| {
            let mut buf = [0u8; 48];
            buf[..8].copy_from_slice(&(*idx as u64).to_le_bytes());
            buf[8..48].copy_from_slice(pk);
            blake3_hash(b"penumbra2-custody-manifest-leaf-v1", &buf)
        })
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&pair[0]);
            if pair.len() == 2 {
                buf[32..64].copy_from_slice(&pair[1]);
            } else {
                buf[32..64].copy_from_slice(&pair[0]);
            }
            next.push(blake3_hash(b"penumbra2-custody-manifest-node-v1", &buf));
        }
        level = next;
    }
    level[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zoda_mpc_config_bft_bounds() {
        assert!(ZodaMpcConfig { n: 4, t: 0 }.validate().is_err());
        assert!(ZodaMpcConfig { n: 3, t: 1 }.validate().is_err());
        assert!(ZodaMpcConfig { n: 6, t: 2 }.validate().is_err());
        assert!(ZodaMpcConfig { n: 4, t: 1 }.validate().is_ok());
        assert!(ZodaMpcConfig { n: 7, t: 2 }.validate().is_ok());
    }

    #[test]
    fn test_berlekamp_welch_large_committee_with_party0_byzantine() {
        let cfg = ZodaMpcConfig { n: 31, t: 10 };
        let secret = vec![0xdead_beefu32, 0x1234_5678, 0x0bad_f00d];
        let (_, mut shares) = share_secret_words(&secret, cfg).unwrap();

        // Corrupt ALL first t = 10 parties (0..10) — defeats naive DFS immediately!
        for i in 0..10 {
            shares[i].words[0] ^= 0xaaaa_0000 ^ (i as u32);
            shares[i].words[1] ^= 0x5555_0000 ^ (i as u32);
            shares[i].words[2] ^= 0xffff_0000 ^ (i as u32);
        }
        assert_eq!(open_verified(&shares, cfg).unwrap(), secret);

        let reshared = reshare_mpc_shares(&shares, cfg, cfg).unwrap();
        assert_eq!(open_verified(&reshared, cfg).unwrap(), secret);

        // Corrupt t + 1 = 11 parties -> must fail closed!
        shares[10].words[0] ^= 0x1;
        assert!(matches!(
            open_verified(&shares, cfg),
            Err(ZodaMpcError::InconsistentShares { .. })
        ));
    }

    #[test]
    fn test_beaver_sacrifice_128_rejects_corrupted_triple() {
        let cfg = ZodaMpcConfig { n: 7, t: 2 };
        let mut primary = generate_beaver_triples_unchecked(2, cfg).unwrap();
        let checks: Vec<Vec<BeaverTripleShare>> = (0..BEAVER_SACRIFICE_CHECKS)
            .map(|_| generate_beaver_triples_unchecked(2, cfg).unwrap())
            .collect();
        assert!(verify_beaver_triples_sacrifice_128(&primary, &checks, cfg).is_ok());

        // Reject wrong check count.
        assert!(verify_beaver_triples_sacrifice_128(
            &primary,
            &checks[..BEAVER_SACRIFICE_CHECKS - 1],
            cfg
        )
        .is_err());

        // Shift c consistently across all parties -> sacrifice must reject.
        for s in &mut primary {
            s.c[0] ^= 1;
        }
        assert!(matches!(
            verify_beaver_triples_sacrifice_128(&primary, &checks, cfg),
            Err(ZodaMpcError::InconsistentShares { .. })
        ));
    }

    #[test]
    fn test_masked_reshare_rejects_byzantine_subshare_without_reconstructing_secret() {
        let cfg = ZodaMpcConfig { n: 31, t: 10 };
        let secret = vec![0xcafe_babeu32, 0x9876_5432, 0x1357_2468];
        let (_, mut shares) = share_secret_words(&secret, cfg).unwrap();

        // Corrupt ALL first t = 10 parties (0..10): masked reshare must still recover cleanly
        // without ever decoding `shares` directly!
        for i in 0..10 {
            shares[i].words[0] ^= 0x1111_0000 ^ (i as u32);
            shares[i].words[1] ^= 0x2222_0000 ^ (i as u32);
            shares[i].words[2] ^= 0x3333_0000 ^ (i as u32);
        }
        let reshared = reshare_mpc_shares(&shares, cfg, cfg).unwrap();
        assert_eq!(open_verified(&reshared, cfg).unwrap(), secret);

        // Corrupt t + 1 = 11 parties -> masked reshare must fail closed!
        shares[10].words[0] ^= 0x1;
        assert!(matches!(
            reshare_mpc_shares(&shares, cfg, cfg),
            Err(ZodaMpcError::InconsistentShares { .. })
        ));
    }

    #[test]
    fn test_beaver_triple_identifiable_abort_excludes_byzantine_dealer_and_recovers() {
        let cfg = ZodaMpcConfig { n: 7, t: 2 };
        let a_shares = deal_random_shared_words(2, cfg).unwrap();
        let b_shares = deal_random_shared_words(2, cfg).unwrap();
        let mut deg2t = Vec::with_capacity(cfg.n);
        for (sa, sb) in a_shares.iter().zip(b_shares.iter()) {
            let mut words: Vec<u32> = sa
                .words
                .iter()
                .zip(sb.words.iter())
                .map(|(&x, &y)| {
                    BinaryElem32::from(x)
                        .mul(&BinaryElem32::from(y))
                        .poly()
                        .value()
                })
                .collect();
            // Dealer 0 injects a Byzantine error into its degree-2t share.
            if sa.party_index == 0 {
                words[0] ^= 0xdead_0001;
            }
            deg2t.push(MpcShare {
                party_index: sa.party_index,
                words,
            });
        }
        let mut excluded = BTreeSet::new();
        let (bad_c, bad_subs) = degree_reduce_2t_to_t_with_trace(&deg2t, cfg, &excluded).unwrap();
        let bad_primary: Vec<BeaverTripleShare> = a_shares
            .iter()
            .zip(b_shares.iter())
            .zip(bad_c.into_iter())
            .map(|((sa, sb), sc)| BeaverTripleShare {
                party_index: sa.party_index,
                a: sa.words.clone(),
                b: sb.words.clone(),
                c: sc.words,
            })
            .collect();
        let checks: Vec<Vec<BeaverTripleShare>> = (0..BEAVER_SACRIFICE_CHECKS)
            .map(|_| generate_beaver_triples_unchecked(2, cfg).unwrap())
            .collect();
        // 5-check F_coin sacrifice must reject the corrupted triple.
        assert!(matches!(
            verify_beaver_triples_sacrifice_128(&bad_primary, &checks, cfg),
            Err(ZodaMpcError::InconsistentShares { .. })
        ));

        // Discarded-triple identifiable abort must pinpoint dealer 0 with ZERO false positives.
        let cheaters = identify_cheating_triple_dealers(&a_shares, &b_shares, &bad_subs, cfg).unwrap();
        assert_eq!(cheaters, vec![0]);

        // Excluding dealer 0 recovers cleanly and passes 5-check F_coin sacrifice!
        excluded.insert(0);
        let (good_c, _) = degree_reduce_2t_to_t_with_trace(&deg2t, cfg, &excluded).unwrap();
        let good_primary: Vec<BeaverTripleShare> = a_shares
            .iter()
            .zip(b_shares.iter())
            .zip(good_c.into_iter())
            .map(|((sa, sb), sc)| BeaverTripleShare {
                party_index: sa.party_index,
                a: sa.words.clone(),
                b: sb.words.clone(),
                c: sc.words,
            })
            .collect();
        assert!(verify_beaver_triples_sacrifice_128(&good_primary, &checks, cfg).is_ok());
    }

    #[test]
    fn test_spn7_batched_mpc_matches_plaintext_including_zero() {
        let cfg = ZodaMpcConfig { n: 4, t: 1 };
        let inputs: [Hash32; 4] = [
            [0u8; 32],
            [1u8; 32],
            blake3_hash(b"spn7-test-vec-2", b"hello"),
            [0xffu8; 32],
        ];
        let mut flat_words = Vec::with_capacity(inputs.len() * SPN7_STATE_WORDS);
        for inp in &inputs {
            flat_words.extend_from_slice(&hash32_to_words(inp));
        }
        let (_, shares) = share_secret_words(&flat_words, cfg).unwrap();
        let out_shares = mpc_spn7_gf32_hash_batch(&shares, inputs.len(), cfg).unwrap();
        let opened = open_verified(&out_shares, cfg).unwrap();
        for (i, inp) in inputs.iter().enumerate() {
            let base = i * SPN7_STATE_WORDS;
            let got = words_to_hash32(&opened[base..base + SPN7_STATE_WORDS]);
            assert_eq!(got, spn7_gf32_hash(inp));
        }
    }

    #[test]
    fn test_mpc_wots_publicly_verifiable_1of1_signature_and_forgery_rejection() {
        let cfg = ZodaMpcConfig { n: 4, t: 1 };
        let epoch = 7u64;
        let key_index = 42u64;
        let pk_seed = blake3_hash(b"test-wots-pk-seed", b"epoch-7");

        // Build 67 deterministic secret-shared chain seeds (full 256-bit digest + 3 checksum).
        let mut sk_chain_shares = Vec::with_capacity(WOTS_TOTAL_CHAINS);
        for i in 0..WOTS_TOTAL_CHAINS {
            let seed = blake3_hash(b"test-wots-chain-seed", &(i as u64).to_le_bytes());
            let words = hash32_to_words(&seed);
            let (_, shares) = share_secret_words(&words, cfg).unwrap();
            sk_chain_shares.push(shares);
        }

        // Plaintext reference public key root.
        let mut plain_eps = Vec::with_capacity(WOTS_TOTAL_CHAINS);
        for i in 0..WOTS_TOTAL_CHAINS {
            let mut cur = blake3_hash(b"test-wots-chain-seed", &(i as u64).to_le_bytes());
            for step in 0..(WOTS_W - 1) {
                let tweak = wots_chain_tweak(epoch, &pk_seed, i, step);
                let mut words = hash32_to_words(&cur);
                for w in 0..SPN7_STATE_WORDS {
                    words[w] ^= tweak[w];
                }
                cur = spn7_gf32_hash(&words_to_hash32(&words));
            }
            plain_eps.push(cur);
        }
        let pk_plain = MpcWotsPublicKey {
            epoch,
            key_index,
            pk_seed,
            root: wots_pk_root_from_endpoints(epoch, key_index, &pk_seed, &plain_eps),
        };

        let mut ot_key =
            MpcWotsOneTimeKey::new(epoch, key_index, pk_seed, sk_chain_shares).unwrap();
        assert!(!ot_key.is_consumed());

        // MPC keygen must match plaintext tweaked SPN7 root bit-for-bit!
        let pk_mpc = mpc_wots_keygen(&ot_key, cfg).unwrap();
        assert_eq!(pk_mpc, pk_plain);

        // Sign a message inside MPC (F_coin 256-bit salt, zero openings during loop, burn-before-open!).
        let msg = b"penumbra2-mpc-wots-spn7-withdrawal-1";
        let sig = mpc_wots_sign(&mut ot_key, msg, cfg).unwrap();
        assert_eq!(sig.chains.len(), WOTS_TOTAL_CHAINS);
        assert!(ot_key.is_consumed());

        // Second signing attempt on the same one-time key MUST fail closed!
        assert!(matches!(
            mpc_wots_sign(&mut ot_key, b"second-message", cfg),
            Err(ZodaMpcError::WotsKeyAlreadyConsumed { .. })
        ));

        // Publicly verify with ZERO secret knowledge!
        assert!(verify_mpc_wots_sig(&pk_mpc, msg, &sig));

        // Tampered message, salt, chain, key_index, or epoch must fail verification.
        assert!(!verify_mpc_wots_sig(&pk_mpc, b"tampered-msg", &sig));
        let mut bad_salt = sig.clone();
        bad_salt.salt[0] ^= 1;
        assert!(!verify_mpc_wots_sig(&pk_mpc, msg, &bad_salt));
        let mut bad_chain = sig.clone();
        bad_chain.chains[0][0] ^= 1;
        assert!(!verify_mpc_wots_sig(&pk_mpc, msg, &bad_chain));
        let mut bad_idx = sig.clone();
        bad_idx.key_index ^= 1;
        assert!(!verify_mpc_wots_sig(&pk_mpc, msg, &bad_idx));
        let mut bad_epoch = sig.clone();
        bad_epoch.epoch ^= 1;
        assert!(!verify_mpc_wots_sig(&pk_mpc, msg, &bad_epoch));
    }
}
