//! Binary-field BLAKE3 state commitment tree (`pq-tct`), Tachyon epoch-bounded nullifier
//! accumulator, and prunable DEX `BatchSwapOutputData` accumulator.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::keys::{blake3_hash, AssetId, Hash32, NoteCommitment, Nullifier};

/// Fixed depth of the `penumbra-2` state commitment tree (`2^32` = 4.29B notes per tree).
pub const TREE_DEPTH: usize = 32;

/// Domain tag for Vision-4 indexed nullifier Merkle tree (IMT) interval leaves.
pub const D_NF_IMT: u128 = 0x7032_6e66_696d_0000_0000_0000_0000_000b;

/// Maximum leaf capacity of `PqStateTree` (`2^TREE_DEPTH`).
pub const MAX_TREE_LEAVES: u64 = 1u64 << TREE_DEPTH;

#[inline]
fn hash_pair(left: &Hash32, right: &Hash32) -> Hash32 {
    // v2: Vision-4 MMO compression, recomputed in-circuit
    crate::vision::compress_bytes(left, right)
}

fn empty_hashes() -> Vec<Hash32> {
    let mut h = vec![[0u8; 32]; TREE_DEPTH + 1];
    h[0] = crate::vision::digest_to_bytes(crate::tx_circuit::empty_leaf());
    for lvl in 1..=TREE_DEPTH {
        h[lvl] = hash_pair(&h[lvl - 1], &h[lvl - 1]);
    }
    h
}

/// Merkle authentication path for a note in `PqStateTree`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerklePath {
    pub position: u64,
    pub siblings: Vec<Hash32>,
}

impl MerklePath {
    pub fn verify(&self, leaf: &Hash32, expected_root: &Hash32) -> bool {
        if self.siblings.len() != TREE_DEPTH || self.position >= MAX_TREE_LEAVES {
            return false;
        }
        let mut cur = *leaf;
        let mut idx = self.position;
        for sib in &self.siblings {
            cur = if idx & 1 == 0 {
                hash_pair(&cur, sib)
            } else {
                hash_pair(sib, &cur)
            };
            idx >>= 1;
        }
        &cur == expected_root
    }
}

/// Sparse append-only 24-level BLAKE3 Merkle tree (`pq-tct`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqStateTree {
    leaves: Vec<NoteCommitment>,
    zeros: Vec<Hash32>,
    /// Level -> (node_index -> hash) sparse cache for O(depth) inserts & witnesses.
    nodes: Vec<BTreeMap<u64, Hash32>>,
}

impl Default for PqStateTree {
    fn default() -> Self {
        Self::new()
    }
}

impl PqStateTree {
    pub fn new() -> Self {
        Self {
            leaves: Vec::new(),
            zeros: empty_hashes(),
            nodes: (0..=TREE_DEPTH).map(|_| BTreeMap::new()).collect(),
        }
    }

    pub fn len(&self) -> u64 {
        self.leaves.len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    pub fn root(&self) -> Hash32 {
        self.nodes[TREE_DEPTH]
            .get(&0)
            .copied()
            .unwrap_or(self.zeros[TREE_DEPTH])
    }

    pub fn try_insert(&mut self, cm: NoteCommitment) -> Option<u64> {
        let pos = self.leaves.len() as u64;
        if pos >= MAX_TREE_LEAVES {
            return None;
        }
        self.leaves.push(cm);
        let mut idx = pos;
        let mut cur = cm;
        self.nodes[0].insert(idx, cur);
        for lvl in 0..TREE_DEPTH {
            let sib_idx = idx ^ 1;
            let sib = self.nodes[lvl]
                .get(&sib_idx)
                .copied()
                .unwrap_or(self.zeros[lvl]);
            cur = if idx & 1 == 0 {
                hash_pair(&cur, &sib)
            } else {
                hash_pair(&sib, &cur)
            };
            idx >>= 1;
            self.nodes[lvl + 1].insert(idx, cur);
        }
        Some(pos)
    }

    pub fn insert(&mut self, cm: NoteCommitment) -> u64 {
        self.try_insert(cm).expect("PqStateTree capacity (2^32) exceeded")
    }

    /// Append a leaf to `self.leaves` and `self.nodes[0]` without recomputing upper levels.
    /// Call [`Self::recompute_range`] once after pushing a block's leaves to hash only unique
    /// dirty parents (and parallelize across cores).
    pub fn push_leaf_deferred(&mut self, cm: NoteCommitment) -> Option<u64> {
        let pos = self.leaves.len() as u64;
        if pos >= MAX_TREE_LEAVES {
            return None;
        }
        self.leaves.push(cm);
        self.nodes[0].insert(pos, cm);
        Some(pos)
    }

    /// Recompute only the unique dirty internal nodes covering leaf indices `[start_pos, len - 1]`.
    pub fn recompute_range(&mut self, start_pos: u64) {
        let len = self.leaves.len() as u64;
        if start_pos >= len {
            return;
        }
        let end_pos = len - 1;
        for lvl in 0..TREE_DEPTH {
            let p_start = start_pos >> (lvl + 1);
            let p_end = end_pos >> (lvl + 1);
            let count = (p_end - p_start + 1) as usize;
            let mut pairs: Vec<(u64, Hash32, Hash32)> = Vec::with_capacity(count);
            for p in p_start..=p_end {
                let left = self.nodes[lvl]
                    .get(&(p * 2))
                    .copied()
                    .unwrap_or(self.zeros[lvl]);
                let right = self.nodes[lvl]
                    .get(&(p * 2 + 1))
                    .copied()
                    .unwrap_or(self.zeros[lvl]);
                pairs.push((p, left, right));
            }
            let hashed: Vec<(u64, Hash32)> = {
                #[cfg(not(target_arch = "wasm32"))]
                {
                    if pairs.len() >= 16 {
                        let n_workers = std::thread::available_parallelism()
                            .map(|n| n.get())
                            .unwrap_or(4)
                            .min(pairs.len() / 4)
                            .max(1);
                        if n_workers > 1 {
                            let chunk_size = (pairs.len() + n_workers - 1) / n_workers;
                            let mut out = Vec::with_capacity(pairs.len());
                            std::thread::scope(|s| {
                                let handles: Vec<_> = pairs
                                    .chunks(chunk_size)
                                    .map(|chunk| {
                                        s.spawn(move || {
                                            chunk
                                                .iter()
                                                .map(|&(p, l, r)| (p, hash_pair(&l, &r)))
                                                .collect::<Vec<_>>()
                                        })
                                    })
                                    .collect();
                                for h in handles {
                                    out.extend(h.join().expect("PqStateTree hash worker panicked"));
                                }
                            });
                            out
                        } else {
                            pairs.iter().map(|&(p, l, r)| (p, hash_pair(&l, &r))).collect()
                        }
                    } else {
                        pairs.iter().map(|&(p, l, r)| (p, hash_pair(&l, &r))).collect()
                    }
                }
                #[cfg(target_arch = "wasm32")]
                {
                    pairs.iter().map(|&(p, l, r)| (p, hash_pair(&l, &r))).collect()
                }
            };
            for (p, h) in hashed {
                self.nodes[lvl + 1].insert(p, h);
            }
        }
    }

    /// Insert a batch of leaf commitments, hashing each dirty internal node only once.
    /// Returns the position of the first inserted leaf, or `None` if capacity would be exceeded.
    pub fn try_insert_batch(&mut self, cms: &[NoteCommitment]) -> Option<u64> {
        if (self.leaves.len() as u64)
            .checked_add(cms.len() as u64)
            .map_or(true, |n| n > MAX_TREE_LEAVES)
        {
            return None;
        }
        let first_pos = self.leaves.len() as u64;
        for &cm in cms {
            self.push_leaf_deferred(cm)?;
        }
        self.recompute_range(first_pos);
        Some(first_pos)
    }

    pub fn snapshot_edge_hashes(&self) -> (u64, Vec<Hash32>) {
        let len = self.leaves.len() as u64;
        let mut edge = Vec::with_capacity(TREE_DEPTH);
        for lvl in 0..TREE_DEPTH {
            if len == 0 {
                edge.push(self.zeros[lvl]);
            } else {
                let idx = (len - 1) >> lvl;
                edge.push(
                    self.nodes[lvl]
                        .get(&idx)
                        .copied()
                        .unwrap_or(self.zeros[lvl]),
                );
            }
        }
        (len, edge)
    }

    pub fn witness_at_snapshot(
        &self,
        pos: u64,
        snap_len: u64,
        edge_hashes: &[Hash32],
    ) -> Option<MerklePath> {
        if snap_len == 0
            || pos >= snap_len
            || snap_len > self.leaves.len() as u64
            || edge_hashes.len() != TREE_DEPTH
        {
            return None;
        }
        let mut siblings = Vec::with_capacity(TREE_DEPTH);
        for lvl in 0..TREE_DEPTH {
            let sib_idx = (pos >> lvl) ^ 1;
            let edge_idx = (snap_len - 1) >> lvl;
            let sib = if sib_idx < edge_idx {
                self.nodes[lvl]
                    .get(&sib_idx)
                    .copied()
                    .unwrap_or(self.zeros[lvl])
            } else if sib_idx > edge_idx {
                self.zeros[lvl]
            } else {
                edge_hashes[lvl]
            };
            siblings.push(sib);
        }
        Some(MerklePath {
            position: pos,
            siblings,
        })
    }

    pub fn witness(&self, pos: u64) -> Option<MerklePath> {
        if pos >= self.leaves.len() as u64 {
            return None;
        }
        let mut siblings = Vec::with_capacity(TREE_DEPTH);
        let mut idx = pos;
        for lvl in 0..TREE_DEPTH {
            let sib_idx = idx ^ 1;
            let sib = self.nodes[lvl]
                .get(&sib_idx)
                .copied()
                .unwrap_or(self.zeros[lvl]);
            siblings.push(sib);
            idx >>= 1;
        }
        Some(MerklePath {
            position: pos,
            siblings,
        })
    }
}

/// Tachyon-style epoch-bounded nullifier accumulator:
/// - Hot validator state keeps ONLY the active epoch's nullifiers + a 32-byte rolling
///   accumulator root committing all pruned historical epochs!
/// - At `seal_epoch()`, raw nullifiers from the finished epoch are sorted, folded into a
///   compact epoch root, chained into `historical_accumulator_root`, and PRUNED from RAM.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TachyonNullifierAccumulator {
    pub current_epoch: u64,
    active_nullifiers: BTreeSet<Nullifier>,
    /// Rolling 32-byte anchor chain over all pruned epoch nullifier roots.
    pub historical_accumulator_root: Hash32,
    pub total_pruned_nullifiers: u64,
    pub sealed_epoch_roots: Vec<(u64, Hash32, u64)>,
}

impl TachyonNullifierAccumulator {
    pub fn new() -> Self {
        Self {
            current_epoch: 0,
            active_nullifiers: BTreeSet::new(),
            historical_accumulator_root: blake3_hash(b"penumbra2-nf-genesis", &[]),
            total_pruned_nullifiers: 0,
            sealed_epoch_roots: Vec::new(),
        }
    }

    pub fn active_len(&self) -> usize {
        self.active_nullifiers.len()
    }

    pub fn contains_active(&self, nf: &Nullifier) -> bool {
        self.active_nullifiers.contains(nf)
    }

    pub fn insert(&mut self, nf: Nullifier) -> bool {
        self.active_nullifiers.insert(nf)
    }

    /// Seal the active epoch: compute the sorted Merkle root over its nullifiers, chain it into
    /// `historical_accumulator_root`, and PRUNE the active nullifier table!
    /// Returns `(sealed_epoch, epoch_nf_root, pruned_count, sorted_nullifiers_for_zoda_da)`.
    pub fn seal_and_prune_epoch(&mut self) -> (u64, Hash32, u64, Vec<Nullifier>) {
        let sorted: Vec<Nullifier> = std::mem::take(&mut self.active_nullifiers)
            .into_iter()
            .collect();
        let count = sorted.len() as u64;
        let epoch_root = merkle_root_slice(&sorted, b"penumbra2-nf-epoch-empty");

        let mut chain = Vec::with_capacity(72);
        chain.extend_from_slice(&self.historical_accumulator_root);
        chain.extend_from_slice(&self.current_epoch.to_le_bytes());
        chain.extend_from_slice(&epoch_root);
        self.historical_accumulator_root = blake3_hash(b"penumbra2-nf-anchor-chain", &chain);

        let sealed_epoch = self.current_epoch;
        self.total_pruned_nullifiers += count;
        self.sealed_epoch_roots.push((sealed_epoch, epoch_root, count));
        self.current_epoch += 1;
        (sealed_epoch, epoch_root, count, sorted)
    }
}

/// Compact DEX batch swap clearing output committed into the prunable `BatchSwapOutputAccumulator`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchSwapOutputData {
    pub height: u64,
    pub asset_1: AssetId,
    pub asset_2: AssetId,
    pub delta_1: u64,
    pub delta_2: u64,
    pub lambda_1: u64,
    pub lambda_2: u64,
}

impl BatchSwapOutputData {
    pub fn digest(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(104);
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(&self.asset_1);
        buf.extend_from_slice(&self.asset_2);
        buf.extend_from_slice(&self.delta_1.to_le_bytes());
        buf.extend_from_slice(&self.delta_2.to_le_bytes());
        buf.extend_from_slice(&self.lambda_1.to_le_bytes());
        buf.extend_from_slice(&self.lambda_2.to_le_bytes());
        blake3_hash(b"penumbra2-bsod", &buf)
    }
}

/// Prunable accumulator over historical DEX `BatchSwapOutputData` records.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BatchSwapOutputAccumulator {
    tree: PqStateTree,
    pub pruned_records: u64,
}

impl BatchSwapOutputAccumulator {
    pub fn new() -> Self {
        Self {
            tree: PqStateTree::new(),
            pruned_records: 0,
        }
    }

    pub fn record(&mut self, bsod: &BatchSwapOutputData) -> u64 {
        self.tree.insert(bsod.digest())
    }

    pub fn root(&self) -> Hash32 {
        self.tree.root()
    }

    pub fn witness(&self, pos: u64) -> Option<MerklePath> {
        self.tree.witness(pos)
    }

    pub fn len(&self) -> u64 {
        self.tree.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tree.len() == 0
    }
}

/// Compute a second-preimage-resistant Merkle root over `items`.
///
/// Unlike Bitcoin's CVE-2012-2459 odd-leaf duplication (where `[A, B, C]` and `[A, B, C, C]`
/// collide), an odd trailing node is promoted directly to the next level and the exact item
/// count is committed into the final domain-separated root.
pub fn merkle_root_slice(items: &[Hash32], empty_domain: &[u8]) -> Hash32 {
    if items.is_empty() {
        return blake3_hash(empty_domain, &[]);
    }
    let mut layer = items.to_vec();
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            if pair.len() == 2 {
                next.push(hash_pair(&pair[0], &pair[1]));
            } else {
                next.push(pair[0]);
            }
        }
        layer = next;
    }
    let mut final_buf = [0u8; 40];
    final_buf[..8].copy_from_slice(&(items.len() as u64).to_le_bytes());
    final_buf[8..40].copy_from_slice(&layer[0]);
    blake3_hash(b"penumbra2-merkle-root-v2", &final_buf)
}

/// Exact-length inclusion proof against `merkle_root_slice` (matches odd-node promotion bit-for-bit).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SortedEpochInclusionProof {
    pub index: u64,
    pub leaf: Nullifier,
    /// `(sibling_hash, sibling_is_right)` for each level where a sibling existed (odd promoted nodes have no step).
    pub steps: Vec<(Hash32, bool)>,
}

/// Tachyon cross-epoch non-membership proof proving `target_nf` is strictly ABSENT from a pruned
/// epoch's sorted nullifier Merkle tree committed by `(epoch_root, count)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SortedEpochNonMembershipProof {
    EmptyEpoch,
    BelowMin {
        min_proof: SortedEpochInclusionProof,
    },
    AboveMax {
        max_proof: SortedEpochInclusionProof,
    },
    BetweenAdjacent {
        left_proof: SortedEpochInclusionProof,
        right_proof: SortedEpochInclusionProof,
    },
}

/// Generate a sorted-epoch inclusion proof for `sorted[index]` matching `merkle_root_slice`.
pub fn prove_sorted_inclusion(sorted: &[Hash32], index: usize) -> Option<SortedEpochInclusionProof> {
    if index >= sorted.len() {
        return None;
    }
    let leaf = sorted[index];
    let mut layer = sorted.to_vec();
    let mut idx = index;
    let mut steps = Vec::new();
    while layer.len() > 1 {
        if idx & 1 == 0 {
            if idx + 1 < layer.len() {
                steps.push((layer[idx + 1], true));
            }
        } else {
            steps.push((layer[idx - 1], false));
        }
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            if pair.len() == 2 {
                next.push(hash_pair(&pair[0], &pair[1]));
            } else {
                next.push(pair[0]);
            }
        }
        layer = next;
        idx >>= 1;
    }
    Some(SortedEpochInclusionProof {
        index: index as u64,
        leaf,
        steps,
    })
}

/// Verify a `SortedEpochInclusionProof` against `(epoch_root, count)` in O(log count) time.
pub fn verify_sorted_inclusion(
    epoch_root: &Hash32,
    count: u64,
    proof: &SortedEpochInclusionProof,
) -> bool {
    if count == 0 || proof.index >= count {
        return false;
    }
    let mut cur = proof.leaf;
    let mut idx = proof.index;
    let mut len = count;
    let mut step_iter = proof.steps.iter();
    while len > 1 {
        if idx & 1 == 0 {
            if idx + 1 < len {
                let Some(&(sib, sib_is_right)) = step_iter.next() else {
                    return false;
                };
                if !sib_is_right {
                    return false;
                }
                cur = hash_pair(&cur, &sib);
            }
        } else {
            let Some(&(sib, sib_is_right)) = step_iter.next() else {
                return false;
            };
            if sib_is_right {
                return false;
            }
            cur = hash_pair(&sib, &cur);
        }
        len = len.div_ceil(2);
        idx >>= 1;
    }
    if step_iter.next().is_some() {
        return false;
    }
    let mut final_buf = [0u8; 40];
    final_buf[..8].copy_from_slice(&count.to_le_bytes());
    final_buf[8..40].copy_from_slice(&cur);
    &blake3_hash(b"penumbra2-merkle-root-v2", &final_buf) == epoch_root
}

/// Construct a Tachyon non-membership proof for `target_nf` given a sealed epoch's sorted nullifiers.
/// Returns `None` if `target_nf` IS present in `sorted` (impossible to forge non-membership!).
pub fn prove_epoch_non_membership(
    sorted: &[Nullifier],
    target_nf: &Nullifier,
) -> Option<SortedEpochNonMembershipProof> {
    if sorted.is_empty() {
        return Some(SortedEpochNonMembershipProof::EmptyEpoch);
    }
    match sorted.binary_search(target_nf) {
        Ok(_) => None, // Already spent in this pruned epoch!
        Err(0) => Some(SortedEpochNonMembershipProof::BelowMin {
            min_proof: prove_sorted_inclusion(sorted, 0)?,
        }),
        Err(pos) if pos == sorted.len() => Some(SortedEpochNonMembershipProof::AboveMax {
            max_proof: prove_sorted_inclusion(sorted, sorted.len() - 1)?,
        }),
        Err(pos) => Some(SortedEpochNonMembershipProof::BetweenAdjacent {
            left_proof: prove_sorted_inclusion(sorted, pos - 1)?,
            right_proof: prove_sorted_inclusion(sorted, pos)?,
        }),
    }
}

/// Verify in O(log count) using ONLY the 32-byte pruned `epoch_root` that `target_nf` was NOT spent.
pub fn verify_epoch_non_membership(
    epoch_root: &Hash32,
    count: u64,
    target_nf: &Nullifier,
    proof: &SortedEpochNonMembershipProof,
) -> bool {
    match proof {
        SortedEpochNonMembershipProof::EmptyEpoch => {
            count == 0 && epoch_root == &blake3_hash(b"penumbra2-nf-epoch-empty", &[])
        }
        SortedEpochNonMembershipProof::BelowMin { min_proof } => {
            min_proof.index == 0
                && target_nf < &min_proof.leaf
                && verify_sorted_inclusion(epoch_root, count, min_proof)
        }
        SortedEpochNonMembershipProof::AboveMax { max_proof } => {
            count > 0
                && max_proof.index == count - 1
                && target_nf > &max_proof.leaf
                && verify_sorted_inclusion(epoch_root, count, max_proof)
        }
        SortedEpochNonMembershipProof::BetweenAdjacent {
            left_proof,
            right_proof,
        } => {
            left_proof.index.checked_add(1) == Some(right_proof.index)
                && &left_proof.leaf < target_nf
                && target_nf < &right_proof.leaf
                && verify_sorted_inclusion(epoch_root, count, left_proof)
                && verify_sorted_inclusion(epoch_root, count, right_proof)
        }
    }
}

/// Unsigned 256-bit key matching `Digest = [lo, hi]` (little-endian 16-byte limbs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct U256Key(u128, u128);

impl U256Key {
    #[inline]
    fn from_bytes(h: &Hash32) -> Self {
        let lo = u128::from_le_bytes(h[..16].try_into().expect("16 bytes"));
        let hi = u128::from_le_bytes(h[16..].try_into().expect("16 bytes"));
        Self(hi, lo)
    }
}

/// Top 12 bits (`0..4096`) of a nullifier in canonical `U256Key` order, used for
/// bucketed non-membership witness fetches that never send the full `spend_nf` to an RPC.
#[inline]
pub fn nf_prefix12(nf: &Nullifier) -> u16 {
    let hi = u128::from_le_bytes(nf[16..].try_into().expect("16 bytes"));
    (hi >> 116) as u16
}

/// Canonical unsigned 256-bit comparison matching `Digest = [lo, hi]` inside `tx_circuit`.
pub fn digest_u256_cmp(a: &Hash32, b: &Hash32) -> std::cmp::Ordering {
    U256Key::from_bytes(a).cmp(&U256Key::from_bytes(b))
}

/// Vision-4 hash of an indexed nullifier Merkle tree interval leaf `(val, next_val)`.
pub fn imt_leaf_hash(val: &Hash32, next_val: &Hash32) -> Hash32 {
    let v = crate::vision::digest_from_bytes(val);
    let n = crate::vision::digest_from_bytes(next_val);
    crate::vision::digest_to_bytes(crate::vision::hash_elems(
        D_NF_IMT,
        &[v[0], v[1], n[0], n[1]],
    ))
}

/// Non-membership witness proving `low_val < nf < next_val` inside an `IndexedNullifierTree`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NullifierNonMembershipWitness {
    pub low_val: Hash32,
    pub next_val: Hash32,
    pub position: u64,
    pub siblings: Vec<Hash32>,
}

impl NullifierNonMembershipWitness {
    pub fn verify(&self, nf: &Nullifier, root: &Hash32) -> bool {
        if self.siblings.len() != TREE_DEPTH || self.position >= MAX_TREE_LEAVES {
            return false;
        }
        if digest_u256_cmp(&self.low_val, nf) != std::cmp::Ordering::Less
            || digest_u256_cmp(nf, &self.next_val) != std::cmp::Ordering::Less
        {
            return false;
        }
        let leaf = imt_leaf_hash(&self.low_val, &self.next_val);
        let path = MerklePath {
            position: self.position,
            siblings: self.siblings.clone(),
        };
        path.verify(&leaf, root)
    }
}

/// Depth-32 Vision-4 indexed nullifier Merkle tree (sorted linked-list interval leaves)
/// enabling unlinkable ZK non-membership proofs for governance/LQT/company voting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexedNullifierTree {
    tree: PqStateTree,
    /// `U256Key(val) -> (leaf_position, next_val)`.
    entries: BTreeMap<U256Key, (u64, Hash32)>,
}

impl Default for IndexedNullifierTree {
    fn default() -> Self {
        Self::new()
    }
}

impl IndexedNullifierTree {
    pub fn new() -> Self {
        let mut tree = PqStateTree::new();
        let min_val = [0x00u8; 32];
        let max_val = [0xFFu8; 32];
        let leaf0 = imt_leaf_hash(&min_val, &max_val);
        let pos = tree.insert(leaf0);
        debug_assert_eq!(pos, 0);
        let mut entries = BTreeMap::new();
        entries.insert(U256Key::from_bytes(&min_val), (0, max_val));
        Self { tree, entries }
    }

    pub fn root(&self) -> Hash32 {
        self.tree.root()
    }

    /// Number of leaves in the underlying tree (includes sentinel leaf at index 0).
    pub fn len(&self) -> u64 {
        self.tree.len()
    }

    /// Returns `true` iff no non-sentinel nullifiers have been inserted.
    pub fn is_empty(&self) -> bool {
        self.entries.len() <= 1
    }

    fn update_leaf(&mut self, pos: u64, new_hash: Hash32) {
        let mut idx = pos;
        let mut cur = new_hash;
        self.tree.nodes[0].insert(idx, cur);
        for lvl in 0..TREE_DEPTH {
            let sib_idx = idx ^ 1;
            let sib = self.tree.nodes[lvl]
                .get(&sib_idx)
                .copied()
                .unwrap_or(self.tree.zeros[lvl]);
            cur = if idx & 1 == 0 {
                hash_pair(&cur, &sib)
            } else {
                hash_pair(&sib, &cur)
            };
            idx >>= 1;
            self.tree.nodes[lvl + 1].insert(idx, cur);
        }
    }

    /// Insert a spent nullifier into the indexed tree. Returns `false` if already present
    /// or equal to sentinel endpoints (`0x00..00` or `0xFF..FF`).
    pub fn insert(&mut self, nf: Nullifier) -> bool {
        if nf == [0x00u8; 32] || nf == [0xFFu8; 32] {
            return false;
        }
        let key = U256Key::from_bytes(&nf);
        if self.entries.contains_key(&key) {
            return false;
        }
        let Some((&low_key, &(low_pos, old_next))) = self.entries.range(..key).next_back() else {
            return false;
        };
        let low_val_bytes = {
            let mut b = [0u8; 32];
            b[..16].copy_from_slice(&low_key.1.to_le_bytes());
            b[16..].copy_from_slice(&low_key.0.to_le_bytes());
            b
        };
        let new_pos = match self.tree.try_insert(imt_leaf_hash(&nf, &old_next)) {
            Some(p) => p,
            None => return false,
        };
        // Rewrite predecessor leaf: (low_val, old_next) -> (low_val, nf)
        self.update_leaf(low_pos, imt_leaf_hash(&low_val_bytes, &nf));
        self.entries.insert(low_key, (low_pos, nf));
        self.entries.insert(key, (new_pos, old_next));
        true
    }

    /// Construct a non-membership witness proving `nf` is NOT in this tree snapshot.
    pub fn non_membership_witness(&self, nf: &Nullifier) -> Option<NullifierNonMembershipWitness> {
        if *nf == [0x00u8; 32] || *nf == [0xFFu8; 32] {
            return None;
        }
        let key = U256Key::from_bytes(nf);
        if self.entries.contains_key(&key) {
            return None;
        }
        let (&low_key, &(low_pos, next_val)) = self.entries.range(..key).next_back()?;
        let mut low_val = [0u8; 32];
        low_val[..16].copy_from_slice(&low_key.1.to_le_bytes());
        low_val[16..].copy_from_slice(&low_key.0.to_le_bytes());
        let path = self.tree.witness(low_pos)?;
        Some(NullifierNonMembershipWitness {
            low_val,
            next_val,
            position: path.position,
            siblings: path.siblings,
        })
    }

    /// Return every interval witness whose `[low_val, next_val)` range can cover a nullifier
    /// with the given 12-bit top prefix (`0..4096`), so clients select the exact witness locally
    /// without ever sending their `spend_nf` to the RPC server.
    pub fn non_membership_bucket_12bit(&self, prefix12: u16) -> Vec<NullifierNonMembershipWitness> {
        if prefix12 >= 4096 {
            return Vec::new();
        }
        let start_key = U256Key((prefix12 as u128) << 116, 0);
        let end_key = if prefix12 == 0x0FFF {
            U256Key(u128::MAX, u128::MAX)
        } else {
            U256Key(((prefix12 as u128) + 1) << 116, 0)
        };
        let mut out = Vec::new();
        let to_witness = |&low_key: &U256Key, &(low_pos, next_val): &(u64, Hash32)| {
            let mut low_val = [0u8; 32];
            low_val[..16].copy_from_slice(&low_key.1.to_le_bytes());
            low_val[16..].copy_from_slice(&low_key.0.to_le_bytes());
            let path = self.tree.witness(low_pos)?;
            Some(NullifierNonMembershipWitness {
                low_val,
                next_val,
                position: path.position,
                siblings: path.siblings,
            })
        };
        if let Some((k, v)) = self.entries.range(..start_key).next_back() {
            if let Some(w) = to_witness(k, v) {
                out.push(w);
            }
        }
        for (k, v) in self.entries.range(start_key..end_key) {
            if let Some(w) = to_witness(k, v) {
                out.push(w);
            }
        }
        out
    }

    /// Rebuild an indexed tree deterministically from a spent-nullifier set using bit-exact
    /// bulk bottom-up parallel hashing (matching sequential `insert()` order & root exactly).
    pub fn from_spent_set(set: &BTreeSet<Nullifier>) -> Self {
        let min_val = [0x00u8; 32];
        let max_val = [0xFFu8; 32];
        let mut by_key: BTreeMap<U256Key, (u64, Hash32)> = BTreeMap::new();
        by_key.insert(U256Key::from_bytes(&min_val), (0, min_val));
        let mut next_pos = 1u64;
        for &nf in set {
            if nf == min_val || nf == max_val {
                continue;
            }
            let key = U256Key::from_bytes(&nf);
            if !by_key.contains_key(&key) {
                by_key.insert(key, (next_pos, nf));
                next_pos += 1;
            }
        }
        let sorted: Vec<(U256Key, u64, Hash32)> = by_key
            .into_iter()
            .map(|(k, (pos, val))| (k, pos, val))
            .collect();
        let n_leaves = sorted.len();
        let mut entries: BTreeMap<U256Key, (u64, Hash32)> = BTreeMap::new();
        let mut leaf_specs: Vec<(usize, Hash32, Hash32)> = Vec::with_capacity(n_leaves);
        for i in 0..n_leaves {
            let (key, pos, val) = sorted[i];
            let next_val = if i + 1 < n_leaves {
                sorted[i + 1].2
            } else {
                max_val
            };
            entries.insert(key, (pos, next_val));
            leaf_specs.push((pos as usize, val, next_val));
        }

        // Compute interval leaf hashes in parallel with std::thread::scope (zero extra deps).
        let hashed_leaves: Vec<(usize, Hash32)> = {
            #[cfg(not(target_arch = "wasm32"))]
            {
                if leaf_specs.len() >= 64 {
                    let n_workers = std::thread::available_parallelism()
                        .map(|n| n.get())
                        .unwrap_or(4)
                        .min(leaf_specs.len() / 16)
                        .max(1);
                    if n_workers > 1 {
                        let chunk_size = (leaf_specs.len() + n_workers - 1) / n_workers;
                        let mut out = Vec::with_capacity(leaf_specs.len());
                        std::thread::scope(|s| {
                            let handles: Vec<_> = leaf_specs
                                .chunks(chunk_size)
                                .map(|chunk| {
                                    s.spawn(move || {
                                        chunk
                                            .iter()
                                            .map(|&(pos, v, nv)| (pos, imt_leaf_hash(&v, &nv)))
                                            .collect::<Vec<_>>()
                                    })
                                })
                                .collect();
                            for h in handles {
                                out.extend(h.join().expect("IMT leaf hash worker panicked"));
                            }
                        });
                        out
                    } else {
                        leaf_specs
                            .iter()
                            .map(|&(pos, v, nv)| (pos, imt_leaf_hash(&v, &nv)))
                            .collect()
                    }
                } else {
                    leaf_specs
                        .iter()
                        .map(|&(pos, v, nv)| (pos, imt_leaf_hash(&v, &nv)))
                        .collect()
                }
            }
            #[cfg(target_arch = "wasm32")]
            {
                leaf_specs
                    .iter()
                    .map(|&(pos, v, nv)| (pos, imt_leaf_hash(&v, &nv)))
                    .collect()
            }
        };

        let mut leaves = vec![[0u8; 32]; n_leaves];
        for (pos, h) in hashed_leaves {
            leaves[pos] = h;
        }
        let mut tree = PqStateTree::new();
        let _ = tree.try_insert_batch(&leaves);
        Self { tree, entries }
    }

    /// Return all inserted non-sentinel nullifiers sorted by their exact leaf insertion position.
    pub fn ordered_nullifiers(&self) -> Vec<Nullifier> {
        let mut items: Vec<(u64, Nullifier)> = self
            .entries
            .iter()
            .filter_map(|(k, &(pos, _))| {
                if pos == 0 {
                    return None;
                }
                let mut nf = [0u8; 32];
                nf[..16].copy_from_slice(&k.1.to_le_bytes());
                nf[16..].copy_from_slice(&k.0.to_le_bytes());
                Some((pos, nf))
            })
            .collect();
        items.sort_by_key(|&(pos, _)| pos);
        items.into_iter().map(|(_, nf)| nf).collect()
    }

    /// Rebuild an `IndexedNullifierTree` preserving exact insertion positions (reproducing
    /// a bit-for-bit identical Merkle root even for arbitrary insertion orders).
    pub fn from_ordered_nullifiers(nfs: &[Nullifier]) -> Self {
        let min_val = [0x00u8; 32];
        let max_val = [0xFFu8; 32];
        let mut by_key: BTreeMap<U256Key, (u64, Hash32)> = BTreeMap::new();
        by_key.insert(U256Key::from_bytes(&min_val), (0, min_val));
        let mut next_pos = 1u64;
        for &nf in nfs {
            if nf == min_val || nf == max_val {
                continue;
            }
            let key = U256Key::from_bytes(&nf);
            if !by_key.contains_key(&key) {
                by_key.insert(key, (next_pos, nf));
                next_pos += 1;
            }
        }
        let sorted: Vec<(U256Key, u64, Hash32)> = by_key
            .into_iter()
            .map(|(k, (pos, val))| (k, pos, val))
            .collect();
        let n_leaves = sorted.len();
        let mut entries: BTreeMap<U256Key, (u64, Hash32)> = BTreeMap::new();
        let mut leaf_specs: Vec<(usize, Hash32, Hash32)> = Vec::with_capacity(n_leaves);
        for i in 0..n_leaves {
            let (key, pos, val) = sorted[i];
            let next_val = if i + 1 < n_leaves {
                sorted[i + 1].2
            } else {
                max_val
            };
            entries.insert(key, (pos, next_val));
            leaf_specs.push((pos as usize, val, next_val));
        }
        let hashed_leaves: Vec<(usize, Hash32)> = {
            #[cfg(not(target_arch = "wasm32"))]
            {
                if leaf_specs.len() >= 64 {
                    let n_workers = std::thread::available_parallelism()
                        .map(|n| n.get())
                        .unwrap_or(4)
                        .min(leaf_specs.len() / 16)
                        .max(1);
                    if n_workers > 1 {
                        let chunk_size = (leaf_specs.len() + n_workers - 1) / n_workers;
                        let mut out = Vec::with_capacity(leaf_specs.len());
                        std::thread::scope(|s| {
                            let handles: Vec<_> = leaf_specs
                                .chunks(chunk_size)
                                .map(|chunk| {
                                    s.spawn(move || {
                                        chunk
                                            .iter()
                                            .map(|&(pos, v, nv)| (pos, imt_leaf_hash(&v, &nv)))
                                            .collect::<Vec<_>>()
                                    })
                                })
                                .collect();
                            for h in handles {
                                out.extend(h.join().expect("IMT leaf hash worker panicked"));
                            }
                        });
                        out
                    } else {
                        leaf_specs
                            .iter()
                            .map(|&(pos, v, nv)| (pos, imt_leaf_hash(&v, &nv)))
                            .collect()
                    }
                } else {
                    leaf_specs
                        .iter()
                        .map(|&(pos, v, nv)| (pos, imt_leaf_hash(&v, &nv)))
                        .collect()
                }
            }
            #[cfg(target_arch = "wasm32")]
            {
                leaf_specs
                    .iter()
                    .map(|&(pos, v, nv)| (pos, imt_leaf_hash(&v, &nv)))
                    .collect()
            }
        };
        let mut leaves = vec![[0u8; 32]; n_leaves];
        for (pos, h) in hashed_leaves {
            leaves[pos] = h;
        }
        let mut tree = PqStateTree::new();
        let _ = tree.try_insert_batch(&leaves);
        Self { tree, entries }
    }
}

#[cfg(test)]
mod non_membership_tests {
    use super::*;

    #[test]
    fn test_indexed_nullifier_tree_non_membership_roundtrip() {
        let mut imt = IndexedNullifierTree::new();
        let nf_a = [0x10u8; 32];
        let nf_b = [0x50u8; 32];
        assert!(imt.insert(nf_b));
        assert!(imt.insert(nf_a));
        assert!(!imt.insert(nf_a));
        let root = imt.root();

        for unspent in [[0x01u8; 32], [0x30u8; 32], [0x90u8; 32]] {
            let w = imt.non_membership_witness(&unspent).expect("unspent");
            assert!(w.verify(&unspent, &root));
        }
        assert!(imt.non_membership_witness(&nf_a).is_none());
        assert!(imt.non_membership_witness(&nf_b).is_none());
        assert!(imt.non_membership_witness(&[0x00u8; 32]).is_none());
        assert!(imt.non_membership_witness(&[0xFFu8; 32]).is_none());
    }

    #[test]
    fn test_tachyon_cross_epoch_non_membership_rejects_spent_accepts_unspent() {
        let mut acc = TachyonNullifierAccumulator::new();
        let nf_a = [0x10u8; 32];
        let nf_b = [0x50u8; 32];
        let nf_c = [0x90u8; 32];
        acc.insert(nf_c);
        acc.insert(nf_a);
        acc.insert(nf_b);

        let (_ep, root, count, sorted) = acc.seal_and_prune_epoch();
        assert_eq!(acc.active_len(), 0);
        assert_eq!(count, 3);

        // Unspent below min, between adjacent, and above max ALL verify against the 32 B root!
        for unspent in [[0x05u8; 32], [0x30u8; 32], [0x70u8; 32], [0xFFu8; 32]] {
            let proof = prove_epoch_non_membership(&sorted, &unspent).expect("unspent proof");
            assert!(verify_epoch_non_membership(&root, count, &unspent, &proof));
        }

        // Spent nullifier CANNOT prove non-membership!
        assert!(prove_epoch_non_membership(&sorted, &nf_b).is_none());

        // Forged non-membership proof (passing adjacent leaves around nf_b for nf_b) MUST fail!
        let fake = SortedEpochNonMembershipProof::BetweenAdjacent {
            left_proof: prove_sorted_inclusion(&sorted, 0).expect("left"),
            right_proof: prove_sorted_inclusion(&sorted, 2).expect("right"),
        };
        assert!(!verify_epoch_non_membership(&root, count, &nf_b, &fake));
    }

    #[test]
    fn test_from_spent_set_matches_sequential_insert_exact() {
        let mut set = BTreeSet::new();
        set.insert([0x00u8; 32]);
        set.insert([0xFFu8; 32]);
        for i in 1u64..=200 {
            set.insert(blake3_hash(b"imt-bulk-test", &i.to_le_bytes()));
        }
        let mut seq = IndexedNullifierTree::new();
        for &nf in &set {
            let _ = seq.insert(nf);
        }
        let bulk = IndexedNullifierTree::from_spent_set(&set);
        assert_eq!(bulk.root(), seq.root(), "bulk IMT root must match sequential insert exactly");
        assert_eq!(bulk.entries, seq.entries);

        for probe in 1000u64..1020 {
            let unspent = blake3_hash(b"imt-bulk-probe", &probe.to_le_bytes());
            assert_eq!(
                bulk.non_membership_witness(&unspent),
                seq.non_membership_witness(&unspent),
            );
        }
    }

    #[test]
    fn test_witness_at_snapshot_and_ordered_nullifiers_roundtrip() {
        let mut tree = PqStateTree::new();
        let mut leaves = Vec::new();
        for i in 0u64..17 {
            let cm = blake3_hash(b"snap-leaf", &i.to_le_bytes());
            leaves.push(cm);
            tree.insert(cm);
        }
        let snap_root = tree.root();
        let (snap_len, edge_hashes) = tree.snapshot_edge_hashes();
        assert_eq!(snap_len, 17);

        // Append 50 more leaves after the snapshot.
        for i in 17u64..67 {
            tree.insert(blake3_hash(b"snap-leaf", &i.to_le_bytes()));
        }
        assert_ne!(tree.root(), snap_root);

        for pos in 0..snap_len {
            let path = tree
                .witness_at_snapshot(pos, snap_len, &edge_hashes)
                .expect("historical witness must exist");
            assert!(path.verify(&leaves[pos as usize], &snap_root));
        }
        assert!(tree.witness_at_snapshot(snap_len, snap_len, &edge_hashes).is_none());
        assert!(tree.witness_at_snapshot(66, snap_len, &edge_hashes).is_none());

        // Non-sorted insertion order round-trips identically via ordered_nullifiers.
        let mut imt = IndexedNullifierTree::new();
        for i in [55u64, 3, 99, 12, 40, 1, 77] {
            let nf = blake3_hash(b"ordered-nf", &i.to_le_bytes());
            assert!(imt.insert(nf));
        }
        let ordered = imt.ordered_nullifiers();
        let rebuilt = IndexedNullifierTree::from_ordered_nullifiers(&ordered);
        assert_eq!(rebuilt.root(), imt.root());
        assert_eq!(rebuilt.entries, imt.entries);
    }

    #[test]
    fn test_non_membership_bucket_12bit_exhaustive_and_excludes_spent() {
        let mut imt = IndexedNullifierTree::new();
        let mut spent = Vec::new();
        for i in 1u64..=500 {
            let nf = blake3_hash(b"bucket-spent", &i.to_le_bytes());
            assert!(imt.insert(nf));
            spent.push(nf);
        }
        let root = imt.root();

        // Every unspent probe (including exact bucket edge boundaries) finds a valid witness.
        let mut probes: Vec<Nullifier> = (1000u64..1050)
            .map(|i| blake3_hash(b"bucket-probe", &i.to_le_bytes()))
            .collect();
        let mut edge_lo = [0u8; 32];
        edge_lo[16..].copy_from_slice(&(42u128 << 116).to_le_bytes());
        let mut edge_hi = [0u8; 32];
        edge_hi[16..].copy_from_slice(&(((43u128 << 116) - 1)).to_le_bytes());
        probes.push(edge_lo);
        probes.push(edge_hi);

        for probe in &probes {
            let bucket = imt.non_membership_bucket_12bit(nf_prefix12(probe));
            assert!(
                bucket.iter().any(|w| w.verify(probe, &root)),
                "bucket missing valid witness for unspent probe"
            );
        }
        // No spent nullifier can ever verify against any witness in its bucket!
        for nf in spent.iter().take(50) {
            let bucket = imt.non_membership_bucket_12bit(nf_prefix12(nf));
            assert!(bucket.iter().all(|w| !w.verify(nf, &root)));
        }
    }
}
