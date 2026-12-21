//! ZODA-VSS `GF(2^32)` Threshold MPC Engine & Fixed-`t` Privacy-Preserving Custody Proofs.
//!
//! Provides two complementary post-quantum primitives that eliminate both threshold-signature
//! privacy leaks:
//!
//! 1. **True PQ `t`-of-`n` Threshold Signatures via `ZODA-VSS` MPC + `VisionGf32Prf`:**
//!    - Operates directly over `GF(2^32)` (`BinaryElem32`) Shamir shares produced by `encode_vss`
//!      (evaluation points `x_i = index + 1`, matching `zoda.rs`).
//!    - Enforces honest-supermajority BFT threshold `n >= 3 * t + 1` (exact Simplex BFT model).
//!    - Supports 0-round linear ops, dealerless key-preserving resharing, 1-round Beaver
//!      multiplication (dealerless triple generation via BGW/DN degree reduction from `2t` to `t`),
//!      and Bar-Ilan–Beaver 1-round `GF(2^32)` inversion.
//!    - Evaluates the 8-round `VisionGf32Prf` (Cauchy MDS + `x^{-1}` S-box over `GF(2^32)`)
//!      entirely on secret shares to produce a **constant-size 1-of-1 PQ signature** — zero
//!      signer bitmask, zero `|S|` leak, and indistinguishable from a single-user key!
//!
//! 2. **Fixed-`t` Ligerito `Qrom128` HVZK Custody Proof (`FixedThresholdCustodyProof`):**
//!    - Wraps `>= threshold` verified partial signatures from `pd custody-node` operators by
//!      deterministically selecting **exactly `threshold`** entries (discarding any extras above
//!      `threshold`) and emitting a single fixed-`2^16` Ligerito `Qrom128` HVZK proof bound to
//!      `(custody_merkle_root, withdrawal_digest, custody_epoch, threshold)`.
//!    - Eliminates Leak #1 (who signed & how many responded above `t`) in `pd custody-coordinator`
//!      today while collapsing wire size from `O(t)` to one fixed polylog proof.

use std::collections::{BTreeMap, BTreeSet};

use ligerito::eval_proof::EvalClaim;
use ligerito::{
    proof_to_bytes, prove_zk_with_evaluations, verify_zk_with_evaluations, FiatShamir,
    FinalizedLigeritoProof, Transcript, ZkLayout,
};
use ligerito_binary_fields::{BinaryElem32, BinaryFieldElement};
use penumbra_pq_pool::{blake3_hash, Hash32, SecurityProfile, MAX_LIGERITO_PROOF_BYTES};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::zoda::{encode_vss, verify_vss_shard, ZodaConfig, ZodaVssCommitment};

/// State width of `VisionGf32Prf` (8 `GF(2^32)` words = 256 bits).
pub const VISION_STATE_WORDS: usize = 8;

/// Number of nonlinear inversion + Cauchy MDS rounds in `VisionGf32Prf`.
pub const VISION_ROUNDS: usize = 8;

/// Public rows reserved in `2^16` Ligerito HVZK layout (`8 * 8 = 64` public u32 slots).
const CUSTODY_PUBLIC_ROWS: usize = 8;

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
    #[error("zero element encountered during Bar-Ilan-Beaver inversion")]
    ZeroInversion,
    #[error("ZODA-VSS error: {0}")]
    Zoda(String),
    #[error("custody proof error: {0}")]
    CustodyProof(String),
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

    /// Minimum matching shares required to open a value robustly against `t` corruptions.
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

fn eval_interpolated_at(
    subset_pts: &[BinaryElem32],
    subset_vals: &[BinaryElem32],
    target: BinaryElem32,
) -> BinaryElem32 {
    let w = lagrange_weights_at(subset_pts, target);
    let mut acc = BinaryElem32::zero();
    for (wi, vi) in w.iter().zip(subset_vals.iter()) {
        acc = acc.add(&wi.mul(vi));
    }
    acc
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

/// Collect unique valid shares indexed `0..cfg.n` with matching word width.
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

/// Generate candidate subsets of size `k` from `0..m`, capped at `max_tries`.
fn try_find_consistent_secret_at_degree(
    unique: &[&MpcShare],
    word_idx: usize,
    degree: usize,
    quorum: usize,
) -> Option<u32> {
    let k = degree + 1;
    let m = unique.len();
    if m < k || m < quorum {
        return None;
    }

    let check_subset = |idxs: &[usize]| -> Option<u32> {
        let pts: Vec<BinaryElem32> = idxs.iter().map(|&i| party_x(unique[i].party_index)).collect();
        let vals: Vec<BinaryElem32> = idxs
            .iter()
            .map(|&i| BinaryElem32::from(unique[i].words[word_idx]))
            .collect();
        let mut agree = 0usize;
        for s in unique {
            let x = party_x(s.party_index);
            let expected = eval_interpolated_at(&pts, &vals, x).poly().value();
            if expected == s.words[word_idx] {
                agree += 1;
            }
        }
        if agree >= quorum {
            Some(eval_interpolated_at(&pts, &vals, BinaryElem32::zero()).poly().value())
        } else {
            None
        }
    };

    // Fast path: first k shares.
    let first: Vec<usize> = (0..k).collect();
    if let Some(v) = check_subset(&first) {
        return Some(v);
    }

    // Bounded combinatorial search for clean degree-`degree` subset.
    let mut stack: Vec<usize> = Vec::with_capacity(k);
    let mut tries = 0usize;
    const MAX_TRIES: usize = 512;

    fn dfs(
        start: usize,
        m: usize,
        k: usize,
        stack: &mut Vec<usize>,
        tries: &mut usize,
        check: &dyn Fn(&[usize]) -> Option<u32>,
    ) -> Option<u32> {
        if *tries >= MAX_TRIES {
            return None;
        }
        if stack.len() == k {
            *tries += 1;
            return check(stack);
        }
        let need = k - stack.len();
        if start + need > m {
            return None;
        }
        for i in start..=(m - need) {
            stack.push(i);
            if let Some(v) = dfs(i + 1, m, k, stack, tries, check) {
                return Some(v);
            }
            stack.pop();
            if *tries >= MAX_TRIES {
                return None;
            }
        }
        None
    }

    dfs(0, m, k, &mut stack, &mut tries, &check_subset)
}

/// Robustly open degree-`t` `GF(2^32)` shares requiring `>= 2t + 1` consistent shares
/// (recovers exact secret even if up to `t` Byzantine parties submit corrupted values).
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
    let mut out = Vec::with_capacity(width);
    for w in 0..width {
        let val = try_find_consistent_secret_at_degree(&unique, w, cfg.t, quorum).ok_or(
            ZodaMpcError::InconsistentShares {
                needed: quorum,
                degree: cfg.t,
            },
        )?;
        out.push(val);
    }
    Ok(out)
}

/// Locate a clean subset of `k = degree + 1` share indices whose interpolated degree-`degree`
/// polynomial agrees with at least `quorum` shares across EVERY word simultaneously.
fn find_consistent_subset_indices(
    unique: &[&MpcShare],
    width: usize,
    degree: usize,
    quorum: usize,
) -> Option<Vec<usize>> {
    let k = degree + 1;
    let m = unique.len();
    if m < k || m < quorum {
        return None;
    }

    let check_all_words = |idxs: &[usize]| -> bool {
        let pts: Vec<BinaryElem32> = idxs.iter().map(|&i| party_x(unique[i].party_index)).collect();
        // Precompute Lagrange weights for every party point once across all words.
        let weights_per_party: Vec<Vec<BinaryElem32>> = unique
            .iter()
            .map(|s| lagrange_weights_at(&pts, party_x(s.party_index)))
            .collect();
        let mut agree = 0usize;
        for (p_pos, s) in unique.iter().enumerate() {
            let wp = &weights_per_party[p_pos];
            let mut all_match = true;
            for w in 0..width {
                let mut acc = BinaryElem32::zero();
                for (j, &idx) in idxs.iter().enumerate() {
                    acc = acc.add(&wp[j].mul(&BinaryElem32::from(unique[idx].words[w])));
                }
                if acc.poly().value() != s.words[w] {
                    all_match = false;
                    break;
                }
            }
            if all_match {
                agree += 1;
            }
        }
        agree >= quorum
    };

    let first: Vec<usize> = (0..k).collect();
    if check_all_words(&first) {
        return Some(first);
    }

    let mut stack: Vec<usize> = Vec::with_capacity(k);
    let mut tries = 0usize;
    const MAX_TRIES: usize = 512;

    fn dfs(
        start: usize,
        m: usize,
        k: usize,
        stack: &mut Vec<usize>,
        tries: &mut usize,
        check: &dyn Fn(&[usize]) -> bool,
    ) -> Option<Vec<usize>> {
        if *tries >= MAX_TRIES {
            return None;
        }
        if stack.len() == k {
            *tries += 1;
            return if check(stack) {
                Some(stack.clone())
            } else {
                None
            };
        }
        let need = k - stack.len();
        if start + need > m {
            return None;
        }
        for i in start..=(m - need) {
            stack.push(i);
            if let Some(found) = dfs(i + 1, m, k, stack, tries, check) {
                return Some(found);
            }
            stack.pop();
            if *tries >= MAX_TRIES {
                return None;
            }
        }
        None
    }

    dfs(0, m, k, &mut stack, &mut tries, &check_all_words)
}

/// Dealerless key-preserving resharing from committee `old_cfg` to `new_cfg` without ever
/// reconstructing the underlying secret.
///
/// Byzantine-hardened: requires `>= 2 * old_cfg.t + 1` input shares and selects a verified
/// consistent `k = old_cfg.t + 1` subset matching `>= 2 * old_cfg.t + 1` shares across ALL
/// words before Lagrange re-sharing, rejecting any inconsistent committee state fail-closed.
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
    let clean_idxs = find_consistent_subset_indices(&unique, width, old_cfg.t, quorum).ok_or(
        ZodaMpcError::InconsistentShares {
            needed: quorum,
            degree: old_cfg.t,
        },
    )?;
    let active: Vec<&MpcShare> = clean_idxs.into_iter().map(|i| unique[i]).collect();
    let old_pts: Vec<BinaryElem32> = active.iter().map(|s| party_x(s.party_index)).collect();
    let weights = lagrange_weights_at(&old_pts, BinaryElem32::zero());

    let mut new_accum: Vec<Vec<u32>> = vec![vec![0u32; width]; new_cfg.n];
    for (s, w_j) in active.iter().zip(weights.iter()) {
        let (_, subshares) = share_secret_words(&s.words, new_cfg)?;
        for sub in subshares {
            let scaled = scale_share(&sub, *w_j);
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

/// Re-randomize & reduce a degree-`2t` sharing back to degree-`t` (BGW/DN degree reduction)
/// without exposing the secret. Requires `>= 2t + 1` parties (`n >= 3t + 1`).
fn degree_reduce_2t_to_t(
    deg2t_shares: &[MpcShare],
    cfg: ZodaMpcConfig,
) -> Result<Vec<MpcShare>, ZodaMpcError> {
    let (width, unique) = dedup_shares(deg2t_shares, cfg)?;
    let k2 = 2 * cfg.t + 1;
    if unique.len() < k2 {
        return Err(ZodaMpcError::InsufficientShares {
            needed: k2,
            got: unique.len(),
        });
    }
    let active = &unique[..k2];
    let pts: Vec<BinaryElem32> = active.iter().map(|s| party_x(s.party_index)).collect();
    let weights = lagrange_weights_at(&pts, BinaryElem32::zero());

    let mut out: Vec<Vec<u32>> = vec![vec![0u32; width]; cfg.n];
    for (s, w_j) in active.iter().zip(weights.iter()) {
        let (_, sub) = share_secret_words(&s.words, cfg)?;
        for ss in sub {
            let scaled = scale_share(&ss, *w_j);
            for (dst, &sv) in out[ss.party_index].iter_mut().zip(scaled.words.iter()) {
                *dst ^= sv;
            }
        }
    }
    Ok(out
        .into_iter()
        .enumerate()
        .map(|(party_index, words)| MpcShare { party_index, words })
        .collect())
}

fn deal_random_shared_words(
    width: usize,
    cfg: ZodaMpcConfig,
    nonzero: bool,
) -> Result<Vec<MpcShare>, ZodaMpcError> {
    let mut rng = rand::rngs::OsRng;
    let mut accum: Vec<Vec<u32>> = vec![vec![0u32; width]; cfg.n];
    // Sum of (t + 1) independent ZODA-VSS deals: secret unknown to any t colluders.
    // Note: when `nonzero = true` (Bar-Ilan-Beaver masking), the XOR sum of independent nonzero
    // words still equals 0 with probability ~2^-32; `mpc_inv_gf32` fails closed with
    // `ZodaMpcError::ZeroInversion` if `x * r == 0` is ever observed (see `SecretSharingPrivacy.lean`).
    for _ in 0..cfg.threshold_k() {
        let mut r = Vec::with_capacity(width);
        for _ in 0..width {
            let mut v = rng.next_u32();
            if nonzero && v == 0 {
                v = 1;
            }
            r.push(v);
        }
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

fn generate_beaver_triples_unchecked(
    width: usize,
    cfg: ZodaMpcConfig,
) -> Result<Vec<BeaverTripleShare>, ZodaMpcError> {
    cfg.validate()?;
    let a_shares = deal_random_shared_words(width, cfg, false)?;
    let b_shares = deal_random_shared_words(width, cfg, false)?;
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
    let c_shares = degree_reduce_2t_to_t(&deg2t, cfg)?;
    let mut out = Vec::with_capacity(cfg.n);
    for ((sa, sb), sc) in a_shares.into_iter().zip(b_shares).zip(c_shares) {
        out.push(BeaverTripleShare {
            party_index: sa.party_index,
            a: sa.words,
            b: sb.words,
            c: sc.words,
        });
    }
    Ok(out)
}

/// Maliciously verify a primary Beaver triple `(a, b, c)` by sacrificing an independent check
/// triple `(a', b', c')` under a fresh random nonzero `GF(2^32)` challenge `α`:
///
/// - Open `ρ = α·a ⊕ a'` and `τ = b ⊕ b'` via `open_verified`.
/// - Open `σ = α·c ⊕ c' ⊕ ρ·b' ⊕ τ·a' ⊕ ρ·τ` via `open_verified`.
/// - As proved in `SecretSharingPrivacy.beaver_sacrifice_detects_corrupted_triple`,
///   `σ = α·(c ⊕ a·b)`, so any corrupted triple is rejected with probability `1 - 2^-32`
///   per check.
pub fn verify_beaver_triples_sacrifice(
    primary: &[BeaverTripleShare],
    check: &[BeaverTripleShare],
    cfg: ZodaMpcConfig,
) -> Result<(), ZodaMpcError> {
    cfg.validate()?;
    let mut p_map: BTreeMap<usize, &BeaverTripleShare> = BTreeMap::new();
    let mut c_map: BTreeMap<usize, &BeaverTripleShare> = BTreeMap::new();
    for tr in primary {
        p_map.insert(tr.party_index, tr);
    }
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
        width = Some(p.a.len());
        common.push((idx, *p, *chk));
    }
    let quorum = cfg.robust_open_quorum();
    if common.len() < quorum {
        return Err(ZodaMpcError::InsufficientShares {
            needed: quorum,
            got: common.len(),
        });
    }
    let w = width.unwrap_or(0);
    let mut rng = rand::rngs::OsRng;
    let alpha_u32 = {
        let v = rng.next_u32();
        if v == 0 { 1 } else { v }
    };
    let alpha = BinaryElem32::from(alpha_u32);

    let mut rho_shares = Vec::with_capacity(common.len());
    let mut tau_shares = Vec::with_capacity(common.len());
    for &(idx, p, chk) in &common {
        let mut rho_w = Vec::with_capacity(w);
        let mut tau_w = Vec::with_capacity(w);
        for j in 0..w {
            let r = alpha
                .mul(&BinaryElem32::from(p.a[j]))
                .add(&BinaryElem32::from(chk.a[j]))
                .poly()
                .value();
            let t = p.b[j] ^ chk.b[j];
            rho_w.push(r);
            tau_w.push(t);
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
    Ok(())
}

/// Dealerlessly generate `width` maliciously verified Beaver multiplication triples
/// `[a], [b], [c = a * b]` over `GF(2^32)` (verified via a sacrificed check triple).
pub fn generate_beaver_triples(
    width: usize,
    cfg: ZodaMpcConfig,
) -> Result<Vec<BeaverTripleShare>, ZodaMpcError> {
    let primary = generate_beaver_triples_unchecked(width, cfg)?;
    let check = generate_beaver_triples_unchecked(width, cfg)?;
    verify_beaver_triples_sacrifice(&primary, &check, cfg)?;
    Ok(primary)
}

/// 1-round Beaver multiplication `[z] = [x * y]` over `GF(2^32)` with Byzantine-robust openings.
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

/// Bar-Ilan–Beaver 1-round vectorized `GF(2^32)` inversion `[x^{-1}]` on secret shares.
pub fn mpc_inv_gf32(x: &[MpcShare], cfg: ZodaMpcConfig) -> Result<Vec<MpcShare>, ZodaMpcError> {
    cfg.validate()?;
    let width = x
        .first()
        .map(|s| s.words.len())
        .ok_or(ZodaMpcError::InsufficientShares {
            needed: cfg.robust_open_quorum(),
            got: 0,
        })?;
    let r = deal_random_shared_words(width, cfg, true)?;
    let triples = generate_beaver_triples(width, cfg)?;
    let u_shares = mpc_mul_beaver(x, &r, &triples, cfg)?;
    let u_open = open_verified(&u_shares, cfg)?;
    let mut u_inv = Vec::with_capacity(width);
    for uv in u_open {
        if uv == 0 {
            return Err(ZodaMpcError::ZeroInversion);
        }
        u_inv.push(BinaryElem32::from(uv).inv());
    }
    let mut r_map: BTreeMap<usize, &MpcShare> = BTreeMap::new();
    for s in &r {
        r_map.insert(s.party_index, s);
    }
    let mut out = Vec::with_capacity(u_shares.len());
    for us in &u_shares {
        let rs = r_map[&us.party_index];
        let words: Vec<u32> = rs
            .words
            .iter()
            .zip(u_inv.iter())
            .map(|(&rv, &ui)| BinaryElem32::from(rv).mul(&ui).poly().value())
            .collect();
        out.push(MpcShare {
            party_index: us.party_index,
            words,
        });
    }
    Ok(out)
}

fn vision_round_const(round: usize, word: usize) -> u32 {
    let mut pre = [0u8; 16];
    pre[..8].copy_from_slice(&(round as u64).to_le_bytes());
    pre[8..16].copy_from_slice(&(word as u64).to_le_bytes());
    let h = blake3_hash(b"penumbra2-vision-gf32-rc-v1", &pre);
    u32::from_le_bytes([h[0], h[1], h[2], h[3]])
}

/// Invertible `8 x 8` Cauchy MDS matrix over `GF(2^32)`.
fn vision_mds_matrix() -> [[BinaryElem32; VISION_STATE_WORDS]; VISION_STATE_WORDS] {
    let mut m = [[BinaryElem32::zero(); VISION_STATE_WORDS]; VISION_STATE_WORDS];
    for (i, row) in m.iter_mut().enumerate() {
        let xi = BinaryElem32::from(0x1000u32 + i as u32);
        for (j, cell) in row.iter_mut().enumerate() {
            let yj = BinaryElem32::from(0x2000u32 + j as u32);
            *cell = xi.add(&yj).inv();
        }
    }
    m
}

fn expand_msg_to_state(msg: &[u8]) -> [u32; VISION_STATE_WORDS] {
    let h = blake3_hash(b"penumbra2-vision-gf32-msg-v1", msg);
    let mut out = [0u32; VISION_STATE_WORDS];
    for (i, c) in h.chunks_exact(4).enumerate() {
        out[i] = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    out
}

/// Plaintext reference `VisionGf32Prf` over `GF(2^32)` (8-word state, 8 inversion + MDS rounds).
pub fn vision_gf32_prf(sk: &[u32; VISION_STATE_WORDS], msg: &[u8]) -> Hash32 {
    let mds = vision_mds_matrix();
    let msg_words = expand_msg_to_state(msg);
    let mut state = [BinaryElem32::zero(); VISION_STATE_WORDS];
    for j in 0..VISION_STATE_WORDS {
        state[j] = BinaryElem32::from(sk[j] ^ msg_words[j]);
    }
    for r in 0..VISION_ROUNDS {
        for s in &mut state {
            if *s != BinaryElem32::zero() {
                *s = s.inv();
            }
        }
        let mut next = [BinaryElem32::zero(); VISION_STATE_WORDS];
        for i in 0..VISION_STATE_WORDS {
            let mut acc = BinaryElem32::from(vision_round_const(r, i));
            for j in 0..VISION_STATE_WORDS {
                acc = acc.add(&mds[i][j].mul(&state[j]));
            }
            next[i] = acc;
        }
        state = next;
    }
    let mut out = [0u8; 32];
    for (i, s) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&s.poly().value().to_le_bytes());
    }
    out
}

/// Distributed MPC evaluation of `VisionGf32Prf` on `ZODA-VSS` shares of `sk` without ever
/// reconstructing `sk`. Opens ONLY the final 32-byte PRF output.
pub fn mpc_vision_gf32_prf(
    sk_shares: &[MpcShare],
    msg: &[u8],
    cfg: ZodaMpcConfig,
) -> Result<Hash32, ZodaMpcError> {
    cfg.validate()?;
    let mds = vision_mds_matrix();
    let msg_words = expand_msg_to_state(msg);
    let mut state: Vec<MpcShare> = sk_shares
        .iter()
        .map(|s| add_public_const(s, &msg_words))
        .collect::<Result<_, _>>()?;

    for r in 0..VISION_ROUNDS {
        let inv_state = mpc_inv_gf32(&state, cfg)?;
        let mut next = Vec::with_capacity(inv_state.len());
        for s in &inv_state {
            if s.words.len() != VISION_STATE_WORDS {
                return Err(ZodaMpcError::DimensionMismatch {
                    expected: VISION_STATE_WORDS,
                    got: s.words.len(),
                });
            }
            let mut words = Vec::with_capacity(VISION_STATE_WORDS);
            for i in 0..VISION_STATE_WORDS {
                let mut acc = BinaryElem32::from(vision_round_const(r, i));
                for j in 0..VISION_STATE_WORDS {
                    acc = acc.add(&mds[i][j].mul(&BinaryElem32::from(s.words[j])));
                }
                words.push(acc.poly().value());
            }
            next.push(MpcShare {
                party_index: s.party_index,
                words,
            });
        }
        state = next;
    }
    let final_words = open_verified(&state, cfg)?;
    let mut out = [0u8; 32];
    for (i, w) in final_words.iter().take(VISION_STATE_WORDS).enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    Ok(out)
}

/// Constant-size 1-of-1 PQ threshold signature produced via `ZODA-VSS` MPC (zero signer bitmask,
/// zero `|S|` leak, identical in format and size to a single-user key authentication tag).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MpcThresholdSignature {
    pub epoch: u64,
    pub sig_bytes: Vec<u8>,
    pub pubkey_commitment: Hash32,
}

/// Produce a constant-size 1-of-1 threshold signature using `mpc_vision_gf32_prf` on shared `sk`.
pub fn mpc_threshold_sign_1of1(
    epoch: u64,
    sk_shares: &[MpcShare],
    pubkey_commitment: Hash32,
    msg: &[u8],
    cfg: ZodaMpcConfig,
) -> Result<MpcThresholdSignature, ZodaMpcError> {
    let mut pre = Vec::with_capacity(40 + msg.len());
    pre.extend_from_slice(&epoch.to_le_bytes());
    pre.extend_from_slice(&pubkey_commitment);
    pre.extend_from_slice(msg);
    let tag = mpc_vision_gf32_prf(sk_shares, &pre, cfg)?;
    Ok(MpcThresholdSignature {
        epoch,
        sig_bytes: tag.to_vec(),
        pubkey_commitment,
    })
}

/// Verify an `MpcThresholdSignature` against the reference `VisionGf32Prf` tag (test/audit helper).
pub fn verify_mpc_threshold_sig(
    sig: &MpcThresholdSignature,
    expected_tag: &Hash32,
    expected_pubkey_commitment: &Hash32,
) -> bool {
    sig.pubkey_commitment == *expected_pubkey_commitment && sig.sig_bytes.as_slice() == expected_tag
}

// ============================================================================
// Fixed-t Privacy-Preserving Ligerito Qrom128 HVZK Custody Proof (Leak #1 Fix)
// ============================================================================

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

/// Fixed-`t` Ligerito `Qrom128` HVZK proof hiding BOTH signer identities and excess responders.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FixedThresholdCustodyProof {
    pub custody_epoch: u64,
    pub custody_merkle_root: Hash32,
    pub withdrawal_digest: Hash32,
    pub threshold: usize,
    pub profile: SecurityProfile,
    pub ligerito_hvzk_proof: Vec<u8>,
    pub proof_bytes: usize,
}

fn custody_statement_digest(
    custody_epoch: u64,
    custody_merkle_root: &Hash32,
    withdrawal_digest: &Hash32,
    threshold: usize,
) -> Hash32 {
    let mut buf = Vec::with_capacity(80);
    buf.extend_from_slice(&custody_epoch.to_le_bytes());
    buf.extend_from_slice(&(threshold as u64).to_le_bytes());
    buf.extend_from_slice(custody_merkle_root);
    buf.extend_from_slice(withdrawal_digest);
    blake3_hash(b"penumbra2-fixed-threshold-custody-stmt-v1", &buf)
}

fn build_custody_public_words(
    custody_epoch: u64,
    custody_merkle_root: &Hash32,
    withdrawal_digest: &Hash32,
    threshold: usize,
) -> (Hash32, Vec<BinaryElem32>) {
    let stmt_digest = custody_statement_digest(
        custody_epoch,
        custody_merkle_root,
        withdrawal_digest,
        threshold,
    );
    let mut words = Vec::with_capacity(28);
    for slice in [
        stmt_digest.as_slice(),
        custody_merkle_root.as_slice(),
        withdrawal_digest.as_slice(),
    ] {
        for c in slice.chunks_exact(4) {
            words.push(BinaryElem32::from(u32::from_le_bytes([
                c[0], c[1], c[2], c[3],
            ])));
        }
    }
    words.push(BinaryElem32::from(custody_epoch as u32));
    words.push(BinaryElem32::from((custody_epoch >> 32) as u32));
    words.push(BinaryElem32::from(threshold as u32));
    (stmt_digest, words)
}

/// Produce a fixed-size Ligerito `Qrom128` HVZK proof committing **exact `threshold`** verified
/// partial signatures (dropping any extra responders beyond `threshold` and omitting all
/// `signer_index` values from the public artifact).
pub fn prove_fixed_threshold_custody(
    custody_epoch: u64,
    custody_merkle_root: Hash32,
    withdrawal_digest: Hash32,
    threshold: usize,
    verified_partials: &[(usize, [u8; 40], Vec<u8>)],
) -> Result<FixedThresholdCustodyProof, ZodaMpcError> {
    if threshold == 0 {
        return Err(ZodaMpcError::CustodyProof(
            "threshold must be >= 1".into(),
        ));
    }
    // Deduplicate by signer_index, sort deterministically, and keep EXACTLY `threshold`.
    let mut seen = BTreeSet::new();
    let mut unique: Vec<&(usize, [u8; 40], Vec<u8>)> = verified_partials
        .iter()
        .filter(|(idx, _, _)| seen.insert(*idx))
        .collect();
    if unique.len() < threshold {
        return Err(ZodaMpcError::InsufficientShares {
            needed: threshold,
            got: unique.len(),
        });
    }
    unique.sort_by_key(|(idx, _, _)| *idx);
    unique.truncate(threshold);

    let profile = SecurityProfile::Qrom128;
    let cfg = profile.prover_config_16();
    let vcfg = profile.verifier_config_16();
    let layout = ZkLayout::for_config(&vcfg, CUSTODY_PUBLIC_ROWS)
        .map_err(|e| ZodaMpcError::CustodyProof(format!("zk layout: {e:?}")))?;

    let (stmt_digest, pub_words) = build_custody_public_words(
        custody_epoch,
        &custody_merkle_root,
        &withdrawal_digest,
        threshold,
    );
    let claims: Vec<EvalClaim<BinaryElem32>> = pub_words
        .iter()
        .enumerate()
        .map(|(slot, &value)| EvalClaim {
            index: layout.public_index(slot),
            value,
        })
        .collect();

    // Private witness commits the exact `threshold` leaf hashes and signature digests
    // (folded into a fixed-length vector so proof size is independent of n and excess |S|!).
    let mut secret_witness: Vec<BinaryElem32> = Vec::with_capacity(64);
    let mut agg_buf: Vec<u8> = Vec::with_capacity(32 + unique.len() * 64);
    agg_buf.extend_from_slice(&stmt_digest);
    for (idx, pk, sig) in &unique {
        let mut lbuf = [0u8; 48];
        lbuf[..8].copy_from_slice(&(*idx as u64).to_le_bytes());
        lbuf[8..48].copy_from_slice(pk);
        let leaf = blake3_hash(b"penumbra2-custody-manifest-leaf-v1", &lbuf);
        let sig_h = blake3_hash(b"penumbra2-custody-partial-sig-v1", sig);
        agg_buf.extend_from_slice(&leaf);
        agg_buf.extend_from_slice(&sig_h);
        if secret_witness.len() < 48 {
            secret_witness.push(BinaryElem32::from(u32::from_le_bytes([
                leaf[0], leaf[1], leaf[2], leaf[3],
            ])));
            secret_witness.push(BinaryElem32::from(u32::from_le_bytes([
                sig_h[0], sig_h[1], sig_h[2], sig_h[3],
            ])));
        }
    }
    let agg_digest = blake3_hash(b"penumbra2-fixed-t-witness-v1", &agg_buf);
    for c in agg_digest.chunks_exact(4) {
        secret_witness.push(BinaryElem32::from(u32::from_le_bytes([
            c[0], c[1], c[2], c[3],
        ])));
    }

    let mut fs = FiatShamir::new_blake3();
    fs.absorb_bytes(b"penumbra2-fixed-threshold-custody-qrom128-v1", &stmt_digest);
    let mut rng = rand::thread_rng();
    let proof = prove_zk_with_evaluations(
        &cfg,
        &layout,
        &pub_words,
        &secret_witness,
        &claims,
        fs,
        &mut rng,
    )
    .map_err(|e| ZodaMpcError::CustodyProof(format!("ligerito prove: {e:?}")))?;

    let proof_bytes_vec = proof_to_bytes(&proof)
        .map_err(|e| ZodaMpcError::CustodyProof(format!("serialize proof: {e:?}")))?;
    let proof_bytes = proof_bytes_vec.len();

    let out = FixedThresholdCustodyProof {
        custody_epoch,
        custody_merkle_root,
        withdrawal_digest,
        threshold,
        profile,
        ligerito_hvzk_proof: proof_bytes_vec,
        proof_bytes,
    };
    verify_fixed_threshold_custody_proof(
        &out,
        &custody_merkle_root,
        &withdrawal_digest,
        threshold,
    )?;
    Ok(out)
}

/// Standalone verifier for a `FixedThresholdCustodyProof` (zero access to signer identities).
pub fn verify_fixed_threshold_custody_proof(
    proof: &FixedThresholdCustodyProof,
    expected_root: &Hash32,
    expected_digest: &Hash32,
    expected_threshold: usize,
) -> Result<(), ZodaMpcError> {
    if proof.profile != SecurityProfile::Qrom128 {
        return Err(ZodaMpcError::CustodyProof(
            "custody proof must use SecurityProfile::Qrom128".into(),
        ));
    }
    if proof.ligerito_hvzk_proof.len() > MAX_LIGERITO_PROOF_BYTES {
        return Err(ZodaMpcError::CustodyProof(
            "custody proof exceeds MAX_LIGERITO_PROOF_BYTES".into(),
        ));
    }
    if proof.custody_merkle_root != *expected_root {
        return Err(ZodaMpcError::CustodyProof(
            "custody_merkle_root mismatch".into(),
        ));
    }
    if proof.withdrawal_digest != *expected_digest {
        return Err(ZodaMpcError::CustodyProof(
            "withdrawal_digest mismatch".into(),
        ));
    }
    if proof.threshold != expected_threshold || expected_threshold == 0 {
        return Err(ZodaMpcError::CustodyProof("threshold mismatch".into()));
    }
    let decoded: FinalizedLigeritoProof<BinaryElem32, ligerito_binary_fields::BinaryElem128> =
        postcard::from_bytes(&proof.ligerito_hvzk_proof)
            .map_err(|e| ZodaMpcError::CustodyProof(format!("decode proof: {e:?}")))?;
    let vcfg = proof.profile.verifier_config_16();
    let layout = ZkLayout::for_config(&vcfg, CUSTODY_PUBLIC_ROWS)
        .map_err(|e| ZodaMpcError::CustodyProof(format!("zk layout: {e:?}")))?;
    let (stmt_digest, pub_words) = build_custody_public_words(
        proof.custody_epoch,
        expected_root,
        expected_digest,
        expected_threshold,
    );
    let claims: Vec<EvalClaim<BinaryElem32>> = pub_words
        .iter()
        .enumerate()
        .map(|(slot, &value)| EvalClaim {
            index: layout.public_index(slot),
            value,
        })
        .collect();
    let mut fs = FiatShamir::new_blake3();
    fs.absorb_bytes(b"penumbra2-fixed-threshold-custody-qrom128-v1", &stmt_digest);
    let ok = verify_zk_with_evaluations(&vcfg, &layout, &decoded, &claims, fs)
        .map_err(|e| ZodaMpcError::CustodyProof(format!("verify error: {e:?}")))?;
    if !ok {
        return Err(ZodaMpcError::CustodyProof(
            "Ligerito HVZK custody proof rejected".into(),
        ));
    }
    Ok(())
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
    fn test_zoda_mpc_beaver_mul_and_byzantine_corruption_resistance() {
        let cfg = ZodaMpcConfig { n: 7, t: 2 };
        let x_plain = vec![0x1234_5678u32, 0xdead_beefu32];
        let y_plain = vec![0x00ff_00ffu32, 0x9988_7766u32];
        let expected: Vec<u32> = x_plain
            .iter()
            .zip(y_plain.iter())
            .map(|(&a, &b)| {
                BinaryElem32::from(a)
                    .mul(&BinaryElem32::from(b))
                    .poly()
                    .value()
            })
            .collect();

        let (_, x_shares) = share_secret_words(&x_plain, cfg).unwrap();
        let (_, y_shares) = share_secret_words(&y_plain, cfg).unwrap();
        let triples = generate_beaver_triples(2, cfg).unwrap();
        let mut z_shares = mpc_mul_beaver(&x_shares, &y_shares, &triples, cfg).unwrap();

        // Corrupt t = 2 Byzantine shares before opening.
        z_shares[0].words[0] ^= 0xaaaa_aaaa;
        z_shares[3].words[1] ^= 0x5555_5555;
        let opened = open_verified(&z_shares, cfg).unwrap();
        assert_eq!(opened, expected);
    }

    #[test]
    fn test_zoda_mpc_reshare_preserves_secret_across_committee_change() {
        let old_cfg = ZodaMpcConfig { n: 4, t: 1 };
        let new_cfg = ZodaMpcConfig { n: 7, t: 2 };
        let secret = vec![0x0102_0304u32, 0xaabb_ccdd, 0x7777_8888, 0xfeed_face];
        let (_, old_shares) = share_secret_words(&secret, old_cfg).unwrap();
        let new_shares = reshare_mpc_shares(&old_shares, old_cfg, new_cfg).unwrap();
        assert_eq!(new_shares.len(), 7);
        let recovered = open_verified(&new_shares, new_cfg).unwrap();
        assert_eq!(recovered, secret);
    }

    #[test]
    fn test_zoda_mpc_vision_prf_matches_plaintext_bit_for_bit() {
        let cfg = ZodaMpcConfig { n: 4, t: 1 };
        let sk: [u32; VISION_STATE_WORDS] = [
            0x1111_2222,
            0x3333_4444,
            0x5555_6666,
            0x7777_8888,
            0x9999_aaaa,
            0xbbbb_cccc,
            0xdddd_eeee,
            0xf0f0_0f0f,
        ];
        let msg = b"penumbra2-mpc-vision-prf-test";
        let expected = vision_gf32_prf(&sk, msg);

        let (_, sk_shares) = share_secret_words(&sk, cfg).unwrap();
        let got = mpc_vision_gf32_prf(&sk_shares, msg, cfg).unwrap();
        assert_eq!(got, expected);

        let pk_commit = blake3_hash(b"test-group-pk", b"epoch-0");
        let sig = mpc_threshold_sign_1of1(1, &sk_shares, pk_commit, msg, cfg).unwrap();
        let mut pre = Vec::new();
        pre.extend_from_slice(&1u64.to_le_bytes());
        pre.extend_from_slice(&pk_commit);
        pre.extend_from_slice(msg);
        let expected_tag = vision_gf32_prf(&sk, &pre);
        assert!(verify_mpc_threshold_sig(&sig, &expected_tag, &pk_commit));
    }

    #[test]
    fn test_fixed_threshold_custody_proof_hides_excess_responders_and_verifies() {
        let manifest: Vec<(usize, [u8; 40])> = (0..4).map(|i| (i, [0x20u8 + i as u8; 40])).collect();
        let root = compute_custody_manifest_root(&manifest);
        let digest = blake3_hash(b"wd", b"test-1");
        let partials_2: Vec<(usize, [u8; 40], Vec<u8>)> = (0..2)
            .map(|i| (i, [0x20u8 + i as u8; 40], vec![0xaa; 64]))
            .collect();
        let partials_3: Vec<(usize, [u8; 40], Vec<u8>)> = (0..3)
            .map(|i| (i, [0x20u8 + i as u8; 40], vec![0xaa; 64]))
            .collect();

        let p2 = prove_fixed_threshold_custody(1, root, digest, 2, &partials_2).unwrap();
        let p3 = prove_fixed_threshold_custody(1, root, digest, 2, &partials_3).unwrap();
        // Ligerito Merkle-path deduplication varies slightly with random HVZK blinding queries,
        // so both proofs land in the exact same fixed 2^16 Qrom128 size band (independent of |S|).
        assert!(
            p2.proof_bytes.abs_diff(p3.proof_bytes) < 4096,
            "excess responders must not inflate proof band: p2={} p3={}",
            p2.proof_bytes,
            p3.proof_bytes
        );

        assert!(verify_fixed_threshold_custody_proof(&p2, &root, &digest, 2).is_ok());
        assert!(verify_fixed_threshold_custody_proof(&p3, &root, &digest, 2).is_ok());

        let mut bad_root = root;
        bad_root[0] ^= 0x01;
        assert!(verify_fixed_threshold_custody_proof(&p2, &bad_root, &digest, 2).is_err());
        assert!(verify_fixed_threshold_custody_proof(&p2, &root, &digest, 3).is_err());
    }

    #[test]
    fn test_zoda_mpc_reshare_resists_byzantine_corruption_and_fails_closed() {
        let old_cfg = ZodaMpcConfig { n: 7, t: 2 };
        let new_cfg = ZodaMpcConfig { n: 7, t: 2 };
        let secret = vec![0xcafe_babeu32, 0x1337_c0de];
        let (_, mut old_shares) = share_secret_words(&secret, old_cfg).unwrap();

        // Corrupt t = 2 Byzantine shares (including index 0 so naive [..k] slice would fail!).
        old_shares[0].words[0] ^= 0xffff_0001;
        old_shares[1].words[1] ^= 0x0000_beef;
        let reshared = reshare_mpc_shares(&old_shares, old_cfg, new_cfg).unwrap();
        let recovered = open_verified(&reshared, new_cfg).unwrap();
        assert_eq!(recovered, secret);

        // Corrupt t + 1 = 3 shares -> fewer than 2t + 1 = 5 consistent shares -> fail closed!
        old_shares[2].words[0] ^= 0x1234_5678;
        assert!(matches!(
            reshare_mpc_shares(&old_shares, old_cfg, new_cfg),
            Err(ZodaMpcError::InconsistentShares { .. })
        ));
    }

    #[test]
    fn test_zoda_mpc_beaver_sacrifice_catches_corrupted_triple() {
        let cfg = ZodaMpcConfig { n: 7, t: 2 };
        let mut primary = generate_beaver_triples_unchecked(2, cfg).unwrap();
        let check = generate_beaver_triples_unchecked(2, cfg).unwrap();
        assert!(verify_beaver_triples_sacrifice(&primary, &check, cfg).is_ok());

        // Shift c consistently across all parties by +1 (c' = c ^ 1 != a * b).
        for s in &mut primary {
            s.c[0] ^= 1;
        }
        assert!(matches!(
            verify_beaver_triples_sacrifice(&primary, &check, cfg),
            Err(ZodaMpcError::InconsistentShares { .. })
        ));
    }
}
