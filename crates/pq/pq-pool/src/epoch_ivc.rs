//! Vision-4 R1CS circuit for Tachyon cross-epoch nullifier non-membership & anchor-chain continuity.
//!
//! Proves across `k` consecutive sealed epochs (`epoch_0 .. epoch_{k-1}`):
//! 1. **Epoch chain continuity:**
//!    `chain_{j+1} = Vision4(D_NF_CHAIN, [chain_j[0], chain_j[1], fe(epoch_j), root_j[0], root_j[1], fe(leaf_count_j)])`,
//!    binding `start_chain_root` to `end_chain_root`.
//! 2. **Sorted-tree non-membership of `nf` in every epoch `j`:**
//!    - If `is_empty_j = 1`: `leaf_count_j == 0` and `root_j == Vision4(D_NF_EPOCH_EMPTY, [])`.
//!    - If `is_empty_j = 0`: witnesses predecessor `(lo, pos_lo)` and/or successor `(hi, pos_hi)`
//!      with boolean presence flags `(has_lo, has_hi)`:
//!      - `has_lo = 1` ⇒ `lo` is included in `root_j` at `pos_lo` and `lo < nf` (exact 256-bit order).
//!      - `has_hi = 1` ⇒ `hi` is included in `root_j` at `pos_hi` and `nf < hi` (exact 256-bit order).
//!      - `has_lo = 1 ∧ has_hi = 1` ⇒ `pos_hi == pos_lo + 1` (strict adjacency — no element between).
//!      - `has_lo = 0` ⇒ `pos_hi == 0` (`nf` is strictly below the smallest leaf).
//!      - `has_hi = 0` ⇒ `pos_lo == leaf_count_j - 1` (`nf` is strictly above the largest leaf).
//!      - `has_lo + has_hi ≥ 1` (at least one boundary leaf is proven).
//!
//! Designed for two-shape proving under `AdmissionPolicy::Release128`:
//! - Fast inner proof: [`prove_epoch_nm_inner`] (`narrow_r8`, `grind = 12`).
//! - Compact terminal proof: [`prove_epoch_nm_terminal`] (`narrow_r16`, `grind = 16`).

use ligerito::AdmissionPolicy;
use ligerito_binary_fields::{BinaryElem128 as F, BinaryFieldElement};

use crate::gadgets::{self, add_bits, alloc_bits, DigestLc};
use crate::r1cs::{Cs, Lc, Var, ONE};
use crate::r1cs_proof::{self, R1csError, R1csProof};
use crate::vision::{self, fe, val, Digest};

/// Domain separator for an empty sealed Tachyon epoch nullifier tree root.
pub const D_NF_EPOCH_EMPTY: u128 = 0x7032_6e66_656d_7000_0000_0000_0000_000a;
/// Domain separator for chaining sealed Tachyon epoch roots.
pub const D_NF_CHAIN: u128 = 0x7032_6e66_6368_6100_0000_0000_0000_000b;
/// Domain separator for the R1CS proof transcript.
pub const EPOCH_IVC_STATEMENT: &[u8] = b"penumbra2-tachyon-epoch-nm-v1";

/// Default Vision-4 Merkle tree depth for a single sealed epoch (up to 65,536 nullifiers).
pub const EPOCH_TREE_DEPTH: usize = 16;

/// Canonical empty epoch tree root.
pub fn empty_epoch_root() -> Digest {
    vision::hash_elems(D_NF_EPOCH_EMPTY, &[])
}

/// Canonical Vision-4 epoch chain step.
pub fn chain_step(
    prev_chain: Digest,
    epoch: u64,
    epoch_root: Digest,
    leaf_count: u64,
) -> Digest {
    vision::hash_elems(
        D_NF_CHAIN,
        &[
            prev_chain[0],
            prev_chain[1],
            fe(epoch as u128),
            epoch_root[0],
            epoch_root[1],
            fe(leaf_count as u128),
        ],
    )
}

/// Strict unsigned 256-bit comparison of two Vision-4 digests `(d[0] = low 128b, d[1] = high 128b)`.
pub fn digest_lt_256(a: Digest, b: Digest) -> bool {
    let (a_lo, a_hi) = (val(a[0]), val(a[1]));
    let (b_lo, b_hi) = (val(b[0]), val(b[1]));
    (a_hi, a_lo) < (b_hi, b_lo)
}

/// Build a fixed-depth Vision-4 Merkle tree over `sorted_leaves` (zero-padded with `[0, 0]`).
/// Returns `(root, layers)` where `layers[0]` holds `1 << depth` leaves and `layers[depth][0]` is `root`.
pub fn build_sorted_epoch_tree(sorted_leaves: &[Digest], depth: usize) -> (Digest, Vec<Vec<Digest>>) {
    assert!(sorted_leaves.len() <= (1usize << depth), "epoch leaves exceed tree capacity");
    for w in sorted_leaves.windows(2) {
        assert!(digest_lt_256(w[0], w[1]), "epoch leaves must be strictly sorted");
    }
    if sorted_leaves.is_empty() {
        return (empty_epoch_root(), Vec::new());
    }
    let size = 1usize << depth;
    let mut cur = vec![[F::zero(), F::zero()]; size];
    cur[..sorted_leaves.len()].copy_from_slice(sorted_leaves);
    let mut layers = Vec::with_capacity(depth + 1);
    layers.push(cur);
    for _ in 0..depth {
        let prev = layers.last().unwrap();
        let mut next = Vec::with_capacity(prev.len() / 2);
        for pair in prev.chunks_exact(2) {
            next.push(vision::compress(pair[0], pair[1]));
        }
        layers.push(next);
    }
    let root = layers[depth][0];
    (root, layers)
}

/// Extract Merkle sibling hashes from `layers` for leaf index `pos`.
pub fn merkle_opening(layers: &[Vec<Digest>], pos: usize) -> Vec<Digest> {
    let depth = layers.len() - 1;
    (0..depth).map(|lvl| layers[lvl][(pos >> lvl) ^ 1]).collect()
}

/// Non-membership witness for `nf` in one sealed epoch.
#[derive(Clone, Debug)]
pub struct EpochNonMembershipWitness {
    pub epoch: u64,
    pub epoch_root: Digest,
    pub leaf_count: u64,
    pub is_empty: bool,
    pub has_lo: bool,
    pub lo_leaf: Digest,
    pub pos_lo: u64,
    pub sib_lo: Vec<Digest>,
    pub has_hi: bool,
    pub hi_leaf: Digest,
    pub pos_hi: u64,
    pub sib_hi: Vec<Digest>,
}

impl EpochNonMembershipWitness {
    /// Construct an honest non-membership witness for `nf` against strictly sorted `sorted_leaves`.
    /// Returns `None` if `nf` is already present in `sorted_leaves`.
    pub fn build(epoch: u64, sorted_leaves: &[Digest], nf: Digest, depth: usize) -> Option<Self> {
        let zero = [F::zero(), F::zero()];
        if sorted_leaves.is_empty() {
            return Some(Self {
                epoch,
                epoch_root: empty_epoch_root(),
                leaf_count: 0,
                is_empty: true,
                has_lo: false,
                lo_leaf: zero,
                pos_lo: 0,
                sib_lo: vec![zero; depth],
                has_hi: false,
                hi_leaf: zero,
                pos_hi: 0,
                sib_hi: vec![zero; depth],
            });
        }
        let idx = sorted_leaves.partition_point(|&leaf| digest_lt_256(leaf, nf));
        if idx < sorted_leaves.len() && sorted_leaves[idx] == nf {
            return None; // Already spent!
        }
        let (epoch_root, layers) = build_sorted_epoch_tree(sorted_leaves, depth);
        let (has_lo, lo_leaf, pos_lo, sib_lo) = if idx > 0 {
            let p = idx - 1;
            (true, sorted_leaves[p], p as u64, merkle_opening(&layers, p))
        } else {
            (false, zero, 0, vec![zero; depth])
        };
        let (has_hi, hi_leaf, pos_hi, sib_hi) = if idx < sorted_leaves.len() {
            let p = idx;
            (true, sorted_leaves[p], p as u64, merkle_opening(&layers, p))
        } else {
            (false, zero, 0, vec![zero; depth])
        };
        Some(Self {
            epoch,
            epoch_root,
            leaf_count: sorted_leaves.len() as u64,
            is_empty: false,
            has_lo,
            lo_leaf,
            pos_lo,
            sib_lo,
            has_hi,
            hi_leaf,
            pos_hi,
            sib_hi,
        })
    }
}

/// Public statement of the Tachyon epoch-chain non-membership proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochChainPublic {
    pub tree_depth: usize,
    pub num_epochs: usize,
    pub start_chain_root: Digest,
    pub end_chain_root: Digest,
    pub nullifier: Digest,
}

fn witness_digest(cs: &mut Cs, v: Option<Digest>) -> DigestLc {
    let a = cs.witness(|| v.map_or(F::zero(), |d| d[0]));
    let b = cs.witness(|| v.map_or(F::zero(), |d| d[1]));
    [Lc::var(a), Lc::var(b)]
}

fn public_digest(cs: &mut Cs, d: Digest) -> [Var; 2] {
    [cs.public_input(d[0]), cs.public_input(d[1])]
}

/// Decompose a 256-bit digest `(d[0], d[1])` into 256 little-endian boolean bits and enforce
/// exact bit-packing equality with `d[0]` and `d[1]`.
fn digest_to_bits(cs: &mut Cs, d: &DigestLc, value: Option<Digest>) -> Vec<Lc> {
    let (lo_val, hi_val) = value.map_or((0u128, 0u128), |x| (val(x[0]), val(x[1])));
    let (mut lo_bits, lo_packed) = alloc_bits(cs, lo_val, 128);
    let (hi_bits, hi_packed) = alloc_bits(cs, hi_val, 128);
    cs.enforce_eq(lo_packed, d[0].clone());
    cs.enforce_eq(hi_packed, d[1].clone());
    lo_bits.extend(hi_bits);
    lo_bits
}

/// Enforce `cond ⇒ (a < b)` as unsigned 256-bit integers.
/// Uses exact identity: `a < b ⟺ b + (2^256 - 1 - a) ≥ 2^256`, i.e., ripple-carry sum
/// `b_bits + (1 ⊕ a_bits)` has carry-out bit `1`.
fn enforce_cond_lt_256(cs: &mut Cs, cond: &Lc, a_bits: &[Lc], b_bits: &[Lc]) {
    assert_eq!(a_bits.len(), 256);
    assert_eq!(b_bits.len(), 256);
    let not_a: Vec<Lc> = a_bits.iter().map(|bit| bit.clone().add(&Lc::constant(F::one()))).collect();
    let sum = add_bits(cs, b_bits, &not_a);
    let carry_out = sum[256].clone();
    // cond · (carry_out + 1) = 0  ==> when cond = 1, carry_out must be 1.
    cs.enforce(cond.clone(), carry_out.add(&Lc::constant(F::one())), Lc::zero());
}

/// Verify a `depth`-level Vision-4 Merkle inclusion path from `leaf` at bit-vector `pos_bits`.
fn merkle_root_from_bits(
    cs: &mut Cs,
    leaf: &DigestLc,
    pos_bits: &[Lc],
    siblings: Option<&[Digest]>,
) -> DigestLc {
    let mut cur = leaf.clone();
    for (lvl, p_bit) in pos_bits.iter().enumerate() {
        let sib = witness_digest(cs, siblings.map(|s| s[lvl]));
        let mut l: DigestLc = Default::default();
        let mut r: DigestLc = Default::default();
        for e in 0..2 {
            let diff = cur[e].clone().add(&sib[e]);
            let pd = cs.mul(p_bit, &diff);
            l[e] = cur[e].clone().add_term(pd, F::one());
            r[e] = diff.add(&l[e]);
        }
        cur = gadgets::compress(cs, &l, &r);
    }
    cur
}

/// Enforce `cond ⇒ (a == b)` for field linear combinations.
#[inline]
fn enforce_cond_eq(cs: &mut Cs, cond: &Lc, a: &Lc, b: &Lc) {
    cs.enforce(cond.clone(), a.clone().add(b), Lc::zero());
}

/// Synthesize the Tachyon epoch-chain non-membership circuit.
/// Prover passes `witnesses = Some(&[...])`; verifier passes `None`.
pub fn synthesize_epoch_chain(
    cs: &mut Cs,
    public: &EpochChainPublic,
    witnesses: Option<&[EpochNonMembershipWitness]>,
) {
    let depth = public.tree_depth;
    if !(1..=32).contains(&depth) {
        cs.enforce_eq(Lc::constant(F::one()), Lc::zero());
        return;
    }

    let start_pub = public_digest(cs, public.start_chain_root);
    let end_pub = public_digest(cs, public.end_chain_root);
    let nf_pub = public_digest(cs, public.nullifier);

    let nf_lc = [Lc::var(nf_pub[0]), Lc::var(nf_pub[1])];
    let nf_bits = digest_to_bits(cs, &nf_lc, Some(public.nullifier));
    let empty_root = empty_epoch_root();

    let mut chain_cur = [Lc::var(start_pub[0]), Lc::var(start_pub[1])];

    for j in 0..public.num_epochs {
        let w = witnesses.map(|ws| &ws[j]);
        let epoch_v = cs.witness(|| w.map_or(F::zero(), |x| fe(x.epoch as u128)));
        let epoch_root = witness_digest(cs, w.map(|x| x.epoch_root));
        let (count_bits, count_packed) =
            alloc_bits(cs, w.map_or(0u128, |x| x.leaf_count as u128), depth + 1);

        let is_empty = cs.witness(|| w.map_or(F::zero(), |x| if x.is_empty { F::one() } else { F::zero() }));
        cs.enforce_bit(is_empty);
        let is_nonempty = Lc::var(ONE).add_term(is_empty, F::one());

        // Empty branch: count == 0 && epoch_root == empty_epoch_root()
        enforce_cond_eq(cs, &Lc::var(is_empty), &count_packed, &Lc::zero());
        enforce_cond_eq(cs, &Lc::var(is_empty), &epoch_root[0], &Lc::constant(empty_root[0]));
        enforce_cond_eq(cs, &Lc::var(is_empty), &epoch_root[1], &Lc::constant(empty_root[1]));

        // Presence flags for predecessor and successor boundary leaves.
        let has_lo = cs.witness(|| w.map_or(F::zero(), |x| if x.has_lo { F::one() } else { F::zero() }));
        cs.enforce_bit(has_lo);
        let has_hi = cs.witness(|| w.map_or(F::zero(), |x| if x.has_hi { F::one() } else { F::zero() }));
        cs.enforce_bit(has_hi);

        // If nonempty, at least one of (has_lo, has_hi) must be 1:
        // (1 - has_lo) * (1 - has_hi) * is_nonempty == 0
        let not_lo = Lc::var(ONE).add_term(has_lo, F::one());
        let not_hi = Lc::var(ONE).add_term(has_hi, F::one());
        let neither = cs.mul(&not_lo, &not_hi);
        cs.enforce(is_nonempty.clone(), Lc::var(neither), Lc::zero());

        // Predecessor leaf: lo < nf, included in epoch_root at pos_lo.
        let lo_leaf = witness_digest(cs, w.map(|x| x.lo_leaf));
        let lo_bits = digest_to_bits(cs, &lo_leaf, w.map(|x| x.lo_leaf));
        let (pos_lo_bits, _pos_lo_packed) =
            alloc_bits(cs, w.map_or(0u128, |x| x.pos_lo as u128), depth);
        let lo_root = merkle_root_from_bits(cs, &lo_leaf, &pos_lo_bits, w.map(|x| x.sib_lo.as_slice()));
        enforce_cond_eq(cs, &Lc::var(has_lo), &lo_root[0], &epoch_root[0]);
        enforce_cond_eq(cs, &Lc::var(has_lo), &lo_root[1], &epoch_root[1]);
        enforce_cond_lt_256(cs, &Lc::var(has_lo), &lo_bits, &nf_bits);

        // Successor leaf: nf < hi, included in epoch_root at pos_hi.
        let hi_leaf = witness_digest(cs, w.map(|x| x.hi_leaf));
        let hi_bits = digest_to_bits(cs, &hi_leaf, w.map(|x| x.hi_leaf));
        let (pos_hi_bits, _pos_hi_packed) =
            alloc_bits(cs, w.map_or(0u128, |x| x.pos_hi as u128), depth);
        let hi_root = merkle_root_from_bits(cs, &hi_leaf, &pos_hi_bits, w.map(|x| x.sib_hi.as_slice()));
        enforce_cond_eq(cs, &Lc::var(has_hi), &hi_root[0], &epoch_root[0]);
        enforce_cond_eq(cs, &Lc::var(has_hi), &hi_root[1], &epoch_root[1]);
        enforce_cond_lt_256(cs, &Lc::var(has_hi), &nf_bits, &hi_bits);

        // Both present => exact adjacency: pos_hi == pos_lo + 1 (as integer bit-vector).
        let both = cs.mul(&Lc::var(has_lo), &Lc::var(has_hi));
        let mut one_vec = vec![Lc::zero(); depth];
        one_vec[0] = Lc::constant(F::one());
        let pos_lo_plus_1 = add_bits(cs, &pos_lo_bits, &one_vec);
        enforce_cond_eq(cs, &Lc::var(both), &pos_lo_plus_1[depth], &Lc::zero());
        for bit_i in 0..depth {
            enforce_cond_eq(cs, &Lc::var(both), &pos_hi_bits[bit_i], &pos_lo_plus_1[bit_i]);
        }

        // Nonempty && !has_lo => pos_hi == 0 (nf strictly below minimum leaf).
        let below_min = cs.mul(&is_nonempty, &not_lo);
        for bit_i in 0..depth {
            enforce_cond_eq(cs, &Lc::var(below_min), &pos_hi_bits[bit_i], &Lc::zero());
        }

        // Nonempty && !has_hi => pos_lo + 1 == leaf_count (nf strictly above maximum leaf).
        let above_max = cs.mul(&is_nonempty, &not_hi);
        for bit_i in 0..(depth + 1) {
            enforce_cond_eq(cs, &Lc::var(above_max), &pos_lo_plus_1[bit_i], &count_bits[bit_i]);
        }

        // Advance Vision-4 epoch chain root.
        chain_cur = gadgets::hash_elems(
            cs,
            D_NF_CHAIN,
            &[
                chain_cur[0].clone(),
                chain_cur[1].clone(),
                Lc::var(epoch_v),
                epoch_root[0].clone(),
                epoch_root[1].clone(),
                count_packed,
            ],
        );
    }

    cs.enforce_eq(chain_cur[0].clone(), Lc::var(end_pub[0]));
    cs.enforce_eq(chain_cur[1].clone(), Lc::var(end_pub[1]));
}

/// Fast inner proof (`narrow_r8`, `grind = 12`, `AdmissionPolicy::Release128`).
pub fn prove_epoch_nm_inner(
    public: &EpochChainPublic,
    witnesses: &[EpochNonMembershipWitness],
    context: &[u8],
) -> Result<R1csProof, R1csError> {
    let mut cs = Cs::new_prover();
    synthesize_epoch_chain(&mut cs, public, Some(witnesses));
    let q = r1cs_proof::queries_for_policy_and_rate(AdmissionPolicy::Release128, 12, 3)
        .ok_or_else(|| R1csError::Ligerito("no admissible rate-1/8 query count".into()))?;
    r1cs_proof::prove_grinded_with_rate(&cs, EPOCH_IVC_STATEMENT, context, q, 12, 3)
}

/// Compact terminal proof (`narrow_r16`, `grind = 16`, `AdmissionPolicy::Release128`).
pub fn prove_epoch_nm_terminal(
    public: &EpochChainPublic,
    witnesses: &[EpochNonMembershipWitness],
    context: &[u8],
) -> Result<R1csProof, R1csError> {
    let mut cs = Cs::new_prover();
    synthesize_epoch_chain(&mut cs, public, Some(witnesses));
    r1cs_proof::prove_compact_r16(
        &cs,
        EPOCH_IVC_STATEMENT,
        context,
        AdmissionPolicy::Release128,
        16,
    )
}

/// Verify an epoch-chain non-membership proof under `policy`.
pub fn verify_epoch_nm(
    public: &EpochChainPublic,
    context: &[u8],
    proof: &R1csProof,
    policy: AdmissionPolicy,
) -> bool {
    if !(1..=32).contains(&public.tree_depth) {
        return false;
    }
    let mut cs = Cs::new_verifier();
    synthesize_epoch_chain(&mut cs, public, None);
    r1cs_proof::verify_with_policy(&cs, EPOCH_IVC_STATEMENT, context, proof, policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn d(lo: u128, hi: u128) -> Digest {
        [fe(lo), fe(hi)]
    }

    fn make_chain(
        depth: usize,
        epochs: Vec<(u64, Vec<Digest>)>,
        nf: Digest,
    ) -> (EpochChainPublic, Vec<EpochNonMembershipWitness>) {
        let start = d(0x1111, 0x2222);
        let mut cur = start;
        let mut witnesses = Vec::new();
        for (ep, leaves) in epochs {
            let w = EpochNonMembershipWitness::build(ep, &leaves, nf, depth)
                .expect("nf should be absent");
            cur = chain_step(cur, ep, w.epoch_root, w.leaf_count);
            witnesses.push(w);
        }
        let pub_in = EpochChainPublic {
            tree_depth: depth,
            num_epochs: witnesses.len(),
            start_chain_root: start,
            end_chain_root: cur,
            nullifier: nf,
        };
        (pub_in, witnesses)
    }

    #[test]
    fn test_epoch_nm_all_positions_and_two_shape_release128() {
        let nf = d(100, 0);
        // Covers all 4 cases in one chain: middle (lo < nf < hi), empty, below min, above max.
        let epochs = vec![
            (1, vec![d(10, 0), d(50, 0), d(150, 0), d(200, 0)]), // middle: 50 < 100 < 150
            (2, vec![]),                                         // empty
            (3, vec![d(120, 0), d(130, 0)]),                     // below min: 100 < 120
            (4, vec![d(1, 0), d(2, 0), d(99, 0)]),               // above max: 99 < 100
        ];
        let (pub_in, witnesses) = make_chain(4, epochs, nf);

        // Two-shape proving under Release128: inner (r8 g12) & terminal (r16 g16)
        let t0 = Instant::now();
        let inner = prove_epoch_nm_inner(&pub_in, &witnesses, b"ctx").expect("prove inner");
        let inner_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let tv = Instant::now();
        assert!(verify_epoch_nm(&pub_in, b"ctx", &inner, AdmissionPolicy::Release128));
        let inner_vms = tv.elapsed().as_secs_f64() * 1000.0;

        let t1 = Instant::now();
        let term = prove_epoch_nm_terminal(&pub_in, &witnesses, b"ctx").expect("prove term");
        let term_ms = t1.elapsed().as_secs_f64() * 1000.0;
        let tv1 = Instant::now();
        assert!(verify_epoch_nm(&pub_in, b"ctx", &term, AdmissionPolicy::Release128));
        let term_vms = tv1.elapsed().as_secs_f64() * 1000.0;

        println!(
            "epoch_ivc (4 epochs, depth=4, Release128):\n  inner    r8  g12 Q={} size={} B prove={inner_ms:.1}ms verify={inner_vms:.1}ms\n  terminal r16 g16 Q={} size={} B prove={term_ms:.1}ms verify={term_vms:.1}ms",
            inner.queries,
            inner.byte_size(),
            term.queries,
            term.byte_size(),
        );

        // Tampered end_chain_root must fail.
        let mut bad_end = pub_in.clone();
        bad_end.end_chain_root[0] = bad_end.end_chain_root[0].add(&F::one());
        assert!(!verify_epoch_nm(&bad_end, b"ctx", &inner, AdmissionPolicy::Release128));

        // Tampered nullifier must fail.
        let mut bad_nf = pub_in.clone();
        bad_nf.nullifier = d(101, 0);
        assert!(!verify_epoch_nm(&bad_nf, b"ctx", &term, AdmissionPolicy::Release128));

        // Cross-context replay must fail.
        assert!(!verify_epoch_nm(&pub_in, b"other", &inner, AdmissionPolicy::Release128));
    }

    #[test]
    fn test_epoch_nm_rejects_spent_and_forged_boundaries() {
        let leaves = vec![d(10, 0), d(50, 0), d(150, 0), d(200, 0)];
        // Spent nullifier cannot build witness.
        assert!(EpochNonMembershipWitness::build(1, &leaves, d(50, 0), 4).is_none());

        let nf = d(100, 0);
        let (pub_in, mut ws) = make_chain(4, vec![(1, leaves.clone())], nf);

        // Forgery 1: non-adjacent leaves (pos_lo = 0, pos_hi = 2 skipping 50!)
        let (root, layers) = build_sorted_epoch_tree(&leaves, 4);
        let mut non_adj = ws[0].clone();
        non_adj.epoch_root = root;
        non_adj.lo_leaf = leaves[0];
        non_adj.pos_lo = 0;
        non_adj.sib_lo = merkle_opening(&layers, 0);
        non_adj.hi_leaf = leaves[2];
        non_adj.pos_hi = 2;
        non_adj.sib_hi = merkle_opening(&layers, 2);
        let mut cs = Cs::new_prover();
        synthesize_epoch_chain(&mut cs, &pub_in, Some(&[non_adj]));
        assert!(cs.first_unsatisfied(cs.values.as_ref().unwrap()).is_some());

        // Forgery 2: claim below_min (has_lo = false) when pos_hi != 0
        let mut bad_min = ws[0].clone();
        bad_min.has_lo = false;
        let mut cs2 = Cs::new_prover();
        synthesize_epoch_chain(&mut cs2, &pub_in, Some(&[bad_min]));
        assert!(cs2.first_unsatisfied(cs2.values.as_ref().unwrap()).is_some());

        // Forgery 3: claim above_max (has_hi = false) when pos_lo != leaf_count - 1
        let mut bad_max = ws[0].clone();
        bad_max.has_hi = false;
        let mut cs3 = Cs::new_prover();
        synthesize_epoch_chain(&mut cs3, &pub_in, Some(&[bad_max]));
        assert!(cs3.first_unsatisfied(cs3.values.as_ref().unwrap()).is_some());

        // Forgery 4: nf == lo_leaf
        let eq_lo = ws[0].clone();
        let mut pub_eq = pub_in.clone();
        pub_eq.nullifier = eq_lo.lo_leaf;
        let mut cs4 = Cs::new_prover();
        synthesize_epoch_chain(&mut cs4, &pub_eq, Some(&[eq_lo]));
        assert!(cs4.first_unsatisfied(cs4.values.as_ref().unwrap()).is_some());

        // Forgery 5: Release100 proof rejected under Release128
        let mut cs5 = Cs::new_prover();
        synthesize_epoch_chain(&mut cs5, &pub_in, Some(&ws.drain(..).collect::<Vec<_>>()));
        let q100 = r1cs_proof::queries_for_policy_and_rate(AdmissionPolicy::Release100, 12, 4).unwrap();
        let p100 = r1cs_proof::prove_grinded_with_rate(&cs5, EPOCH_IVC_STATEMENT, b"ctx", q100, 12, 4)
            .expect("prove r100");
        assert!(verify_epoch_nm(&pub_in, b"ctx", &p100, AdmissionPolicy::Release100));
        assert!(!verify_epoch_nm(&pub_in, b"ctx", &p100, AdmissionPolicy::Release128));
    }

    #[test]
    fn test_invalid_tree_depth_fails_closed_without_panic() {
        let dummy_proof = R1csProof {
            log_size: 16,
            queries: 1,
            rounds: vec![],
            a_r: 0,
            b_r: 0,
            c_r: 0,
            eval_mask: 0,
            grind_bits: 0,
            grind_nonces: vec![],
            log_inv_rate: 3,
            pcs: vec![],
        };
        for bad_depth in [0usize, 33usize] {
            let pub_bad = EpochChainPublic {
                tree_depth: bad_depth,
                num_epochs: 1,
                start_chain_root: d(1, 2),
                end_chain_root: d(3, 4),
                nullifier: d(5, 6),
            };
            assert!(!verify_epoch_nm(
                &pub_bad,
                b"ctx",
                &dummy_proof,
                AdmissionPolicy::Release128
            ));
            let mut cs = Cs::new_verifier();
            synthesize_epoch_chain(&mut cs, &pub_bad, None);
            assert!(cs.first_unsatisfied(&[F::one()]).is_some());
        }
    }
}
