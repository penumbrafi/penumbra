//! Pure-Rust QMDB-style append-only authenticated KV store (`commonware-storage::qmdb::current`
//! model) backed by a sequential log, BLAKE3 Merkle Mountain Range (MMR), active-location bitmap,
//! and rolling ZODA DA shard retention — zero RocksDB, zero JMT pointer-chasing.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use penumbra_pq_pool::{blake3_hash, Hash32};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::zoda::ZodaShard;

#[derive(Debug, Error)]
pub enum QmdbError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Codec(String),
    #[error("corrupted QMDB log record at offset {0}")]
    CorruptedRecord(usize),
    #[error("QMDB log entered corrupted state after failed rollback")]
    CorruptedLog,
}

/// Append-only operation logged to `ops.qmdb` and committed into the BLAKE3 MMR.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QmdbOp {
    Put { key: Vec<u8>, value: Vec<u8> },
    Delete { key: Vec<u8> },
}

impl QmdbOp {
    fn leaf_hash(&self, location: u64) -> Result<Hash32, QmdbError> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&location.to_le_bytes());
        let encoded =
            postcard::to_allocvec(self).map_err(|e| QmdbError::Codec(format!("{e:?}")))?;
        payload.extend_from_slice(&encoded);
        Ok(blake3_hash(b"penumbra2-qmdb-mmr-leaf-v1", &payload))
    }
}

fn mmr_hash_parent(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    blake3_hash(b"penumbra2-qmdb-mmr-node-v1", &buf)
}

/// Compact BLAKE3 Merkle Mountain Range with full level storage for O(log N) IBC v2 inclusion proofs.
#[derive(Clone, Debug, Default)]
struct Blake3Mmr {
    peaks: Vec<Option<Hash32>>,
    /// `levels[0]` holds leaf hashes, `levels[h]` holds level-`h` internal nodes.
    levels: Vec<Vec<Hash32>>,
    leaf_count: u64,
}

impl Blake3Mmr {
    fn push(&mut self, leaf: Hash32) {
        let mut cur = leaf;
        let mut h = 0usize;
        loop {
            if h == self.levels.len() {
                self.levels.push(Vec::new());
            }
            self.levels[h].push(cur);

            if h == self.peaks.len() {
                self.peaks.push(Some(cur));
                break;
            }
            if let Some(left) = self.peaks[h].take() {
                cur = mmr_hash_parent(&left, &cur);
                h += 1;
            } else {
                self.peaks[h] = Some(cur);
                break;
            }
        }
        self.leaf_count += 1;
    }

    fn non_empty_peaks(&self) -> Vec<(u8, Hash32)> {
        let mut out = Vec::new();
        for (h, peak) in self.peaks.iter().enumerate() {
            if let Some(p) = peak {
                out.push((h as u8, *p));
            }
        }
        out
    }

    fn root(&self) -> Hash32 {
        bag_mmr_peaks(self.leaf_count, &self.non_empty_peaks())
    }

    /// Generate an O(log N) Merkle branch proving `location` belongs to its exact MMR mountain peak.
    fn prove_leaf(&self, location: u64) -> Option<(u8, Vec<Hash32>, Vec<(u8, Hash32)>)> {
        if location >= self.leaf_count {
            return None;
        }
        // Peaks are ordered tallest -> shortest in leaf-offset order.
        let mut peaks_desc: Vec<(u8, Hash32)> = self.non_empty_peaks();
        peaks_desc.sort_by(|a, b| b.0.cmp(&a.0));

        let mut start = 0u64;
        let mut target_h = None;
        for (h, _) in &peaks_desc {
            let size = 1u64 << (*h as u32);
            if location < start + size {
                target_h = Some(*h);
                break;
            }
            start += size;
        }
        let peak_h = target_h?;
        let mut siblings = Vec::with_capacity(peak_h as usize);
        let mut idx = location as usize;
        for lvl in 0..(peak_h as usize) {
            let sib_idx = idx ^ 1;
            let sib = *self.levels.get(lvl)?.get(sib_idx)?;
            siblings.push(sib);
            idx >>= 1;
        }
        Some((peak_h, siblings, self.non_empty_peaks()))
    }
}

fn bag_mmr_peaks(leaf_count: u64, peaks_asc: &[(u8, Hash32)]) -> Hash32 {
    let mut bag = Vec::new();
    bag.extend_from_slice(&leaf_count.to_le_bytes());
    for (h, p) in peaks_asc {
        bag.push(*h);
        bag.extend_from_slice(p);
    }
    blake3_hash(b"penumbra2-qmdb-mmr-bag-v1", &bag)
}

/// Compact BLAKE3 MMR + active-bitmap inclusion proof replacing legacy ICS-23 JMT proofs for IBC v2 EVM light clients.
///
/// Proves BOTH:
/// 1. `QmdbOp::Put { key, value }` is committed at `location` in the BLAKE3 MMR, AND
/// 2. bit `location` is currently `1` (live/not deleted or overwritten!) inside `ActiveBitmap`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QmdbInclusionProof {
    pub location: u64,
    pub leaf_count: u64,
    pub peak_height: u8,
    pub siblings: Vec<Hash32>,
    /// All non-empty MMR peaks in ascending height order (`<= 64` entries).
    pub peaks_asc: Vec<(u8, Hash32)>,
    pub bitmap_root: Hash32,
    /// Exact 64-bit active-bitmap word containing bit `location % 64` (proves key is still LIVE!).
    pub bitmap_word: u64,
    pub bitmap_word_count: u64,
    pub bitmap_active_count: u64,
    pub bitmap_siblings: Vec<Hash32>,
}

fn bitmap_leaf_hash(word_idx: u64, word: u64) -> Hash32 {
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&word_idx.to_le_bytes());
    buf[8..16].copy_from_slice(&word.to_le_bytes());
    blake3_hash(b"penumbra2-qmdb-bm-leaf-v1", &buf)
}

fn bitmap_node_hash(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    blake3_hash(b"penumbra2-qmdb-bm-node-v1", &buf)
}

fn bitmap_empty_leaf() -> Hash32 {
    blake3_hash(b"penumbra2-qmdb-bm-empty-v1", &[])
}

fn bitmap_root_from_merkle(active_count: u64, word_count: u64, tree_root: &Hash32) -> Hash32 {
    let mut buf = [0u8; 48];
    buf[..8].copy_from_slice(&active_count.to_le_bytes());
    buf[8..16].copy_from_slice(&word_count.to_le_bytes());
    buf[16..48].copy_from_slice(tree_root);
    blake3_hash(b"penumbra2-qmdb-bitmap-v2", &buf)
}

/// Standalone zero-trust verifier for a `QmdbInclusionProof` against an authenticated `qmdb_root`.
pub fn verify_qmdb_inclusion(
    expected_qmdb_root: &Hash32,
    key: &[u8],
    value: &[u8],
    proof: &QmdbInclusionProof,
) -> bool {
    if proof.location >= proof.leaf_count
        || proof.peak_height >= 63
        || proof.siblings.len() != proof.peak_height as usize
        || proof.peaks_asc.len() > 63
    {
        return false;
    }
    // 1. Verify active-bitmap membership: bit `location` MUST be 1 (kills stale/deleted key forgery!)
    if proof.bitmap_word_count == 0 || proof.bitmap_word_count > (1u64 << 58) {
        return false;
    }
    let word_idx = proof.location / 64;
    let bit_idx = (proof.location % 64) as u32;
    if word_idx >= proof.bitmap_word_count || ((proof.bitmap_word >> bit_idx) & 1) == 0 {
        return false;
    }
    let Some(padded_words) = proof.bitmap_word_count.checked_next_power_of_two() else {
        return false;
    };
    let expected_bm_depth = padded_words.trailing_zeros() as usize;
    if proof.bitmap_siblings.len() != expected_bm_depth {
        return false;
    }
    let mut bm_cur = bitmap_leaf_hash(word_idx, proof.bitmap_word);
    let mut bm_idx = word_idx;
    for sib in &proof.bitmap_siblings {
        bm_cur = if bm_idx & 1 == 0 {
            bitmap_node_hash(&bm_cur, sib)
        } else {
            bitmap_node_hash(sib, &bm_cur)
        };
        bm_idx >>= 1;
    }
    if bitmap_root_from_merkle(proof.bitmap_active_count, proof.bitmap_word_count, &bm_cur)
        != proof.bitmap_root
    {
        return false;
    }

    // 2. Check peaks_asc strictly ascending & their sizes sum to leaf_count.
    let mut prev_h: Option<u8> = None;
    let mut total_leaves = 0u64;
    for &(h, _) in &proof.peaks_asc {
        if h >= 63 {
            return false;
        }
        if let Some(p) = prev_h {
            if h <= p {
                return false;
            }
        }
        prev_h = Some(h);
        total_leaves = total_leaves.saturating_add(1u64 << (h as u32));
    }
    if total_leaves != proof.leaf_count {
        return false;
    }

    // 3. Verify `location` actually lies in the mountain of height `peak_height`.
    let mut peaks_desc = proof.peaks_asc.clone();
    peaks_desc.sort_by(|a, b| b.0.cmp(&a.0));
    let mut start = 0u64;
    let mut expected_peak = None;
    for (h, p) in &peaks_desc {
        let size = 1u64 << (*h as u32);
        if proof.location < start + size {
            if *h == proof.peak_height {
                expected_peak = Some(*p);
            }
            break;
        }
        start += size;
    }
    let Some(expected_peak) = expected_peak else {
        return false;
    };

    // 4. Fold leaf hash up to the mountain peak.
    let Ok(mut cur) = (QmdbOp::Put {
        key: key.to_vec(),
        value: value.to_vec(),
    })
    .leaf_hash(proof.location) else {
        return false;
    };
    let mut idx = proof.location;
    for sib in &proof.siblings {
        cur = if idx & 1 == 0 {
            mmr_hash_parent(&cur, sib)
        } else {
            mmr_hash_parent(sib, &cur)
        };
        idx >>= 1;
    }
    if cur != expected_peak {
        return false;
    }

    // 5. Verify full QMDB root (`mmr_root || bitmap_root || leaf_count`).
    let mmr_root = bag_mmr_peaks(proof.leaf_count, &proof.peaks_asc);
    let mut buf = Vec::with_capacity(72);
    buf.extend_from_slice(&mmr_root);
    buf.extend_from_slice(&proof.bitmap_root);
    buf.extend_from_slice(&proof.leaf_count.to_le_bytes());
    blake3_hash(b"penumbra2-qmdb-root-v1", &buf) == *expected_qmdb_root
}

/// Active-location bitmap committing which append-only log locations are currently live.
#[derive(Clone, Debug, Default)]
struct ActiveBitmap {
    words: Vec<u64>,
    active_count: u64,
}

impl ActiveBitmap {
    fn set(&mut self, loc: u64) {
        let w = (loc / 64) as usize;
        let b = (loc % 64) as u32;
        if w >= self.words.len() {
            self.words.resize(w + 1, 0);
        }
        let mask = 1u64 << b;
        if self.words[w] & mask == 0 {
            self.words[w] |= mask;
            self.active_count += 1;
        }
    }

    fn clear(&mut self, loc: u64) {
        let w = (loc / 64) as usize;
        let b = (loc % 64) as u32;
        if w < self.words.len() {
            let mask = 1u64 << b;
            if self.words[w] & mask != 0 {
                self.words[w] &= !mask;
                self.active_count = self.active_count.saturating_sub(1);
            }
        }
    }

    fn build_layers(&self) -> Vec<Vec<Hash32>> {
        if self.words.is_empty() {
            return vec![vec![bitmap_empty_leaf()]];
        }
        let padded = self.words.len().next_power_of_two();
        let mut base = Vec::with_capacity(padded);
        for (i, &w) in self.words.iter().enumerate() {
            base.push(bitmap_leaf_hash(i as u64, w));
        }
        base.resize(padded, bitmap_empty_leaf());
        let mut layers = vec![base];
        while let Some(prev) = layers.last() {
            if prev.len() <= 1 {
                break;
            }
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.chunks_exact(2) {
                next.push(bitmap_node_hash(&pair[0], &pair[1]));
            }
            layers.push(next);
        }
        layers
    }

    fn root(&self) -> Hash32 {
        let layers = self.build_layers();
        let tree_root = layers
            .last()
            .and_then(|l| l.first())
            .copied()
            .unwrap_or_else(bitmap_empty_leaf);
        bitmap_root_from_merkle(self.active_count, self.words.len() as u64, &tree_root)
    }

    fn prove_active_bit(&self, loc: u64) -> Option<(u64, u64, u64, Vec<Hash32>)> {
        let w = (loc / 64) as usize;
        let b = (loc % 64) as u32;
        let word = *self.words.get(w)?;
        if ((word >> b) & 1) == 0 {
            return None;
        }
        let layers = self.build_layers();
        let mut siblings = Vec::with_capacity(layers.len().saturating_sub(1));
        let mut idx = w;
        for layer in &layers[..layers.len().saturating_sub(1)] {
            siblings.push(*layer.get(idx ^ 1)?);
            idx >>= 1;
        }
        Some((word, self.words.len() as u64, self.active_count, siblings))
    }
}

/// Persistent QMDB-style append-only authenticated KV store + bounded ZODA shard store.
pub struct QmdbStore {
    dir: PathBuf,
    log_path: PathBuf,
    shards_dir: PathBuf,
    log_file: File,
    /// In-memory key -> (active log location, value) index.
    index: HashMap<Vec<u8>, (u64, Vec<u8>)>,
    mmr: Blake3Mmr,
    bitmap: ActiveBitmap,
    next_loc: u64,
    total_log_bytes: u64,
    /// Set to `true` if a failed write/sync could not be cleanly rolled back via `set_len`/`seek`/`sync_data`.
    corrupted: bool,
}

/// Sentinel header (`u32::MAX`) distinguishing atomic batch frames from legacy single-op records.
const QMDB_BATCH_MAGIC: u32 = u32::MAX;

impl QmdbStore {
    /// Open or create a persistent QMDB directory, replaying `ops.qmdb` cleanly on restart.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, QmdbError> {
        let dir = dir.as_ref().to_path_buf();
        let shards_dir = dir.join("zoda_shards");
        fs::create_dir_all(&shards_dir)?;
        let log_path = dir.join("ops.qmdb");

        let mut index: HashMap<Vec<u8>, (u64, Vec<u8>)> = HashMap::new();
        let mut mmr = Blake3Mmr::default();
        let mut bitmap = ActiveBitmap::default();
        let mut next_loc = 0u64;
        let mut total_log_bytes = 0u64;

        let mut valid_offset = 0u64;
        if log_path.exists() {
            let raw = fs::read(&log_path)?;
            let mut offset = 0usize;
            while offset < raw.len() {
                // Zero-filled extended tail from a power-loss write before data blocks flushed;
                // truncate cleanly back to `offset` instead of bricking restart.
                if raw[offset..].iter().all(|&b| b == 0) {
                    break;
                }
                // Out-of-order torn tail header (<= 16 MiB remaining): zeroed single-op header
                // or partial batch header with zeroed len+checksum followed by non-zero payload.
                if raw.len() - offset <= 16 * 1024 * 1024 {
                    if offset + 36 <= raw.len() && raw[offset..offset + 36].iter().all(|&b| b == 0) {
                        break;
                    }
                    if offset + 40 <= raw.len()
                        && u32::from_le_bytes([
                            raw[offset],
                            raw[offset + 1],
                            raw[offset + 2],
                            raw[offset + 3],
                        ]) == QMDB_BATCH_MAGIC
                        && raw[offset + 4..offset + 40].iter().all(|&b| b == 0)
                    {
                        break;
                    }
                }
                if offset + 36 > raw.len() {
                    // Truncated tail record from an interrupted write; truncate cleanly.
                    break;
                }
                let len_or_magic = u32::from_le_bytes([
                    raw[offset],
                    raw[offset + 1],
                    raw[offset + 2],
                    raw[offset + 3],
                ]);
                if len_or_magic == QMDB_BATCH_MAGIC {
                    // Atomic batch frame: [u32::MAX:4][payload_len:4][blake3:32][postcard(Vec<QmdbOp>)].
                    if offset + 40 > raw.len() {
                        break;
                    }
                    let payload_len = u32::from_le_bytes([
                        raw[offset + 4],
                        raw[offset + 5],
                        raw[offset + 6],
                        raw[offset + 7],
                    ]) as usize;
                    let mut expected_hash = [0u8; 32];
                    expected_hash.copy_from_slice(&raw[offset + 8..offset + 40]);
                    let start = offset + 40;
                    let end = start.saturating_add(payload_len);
                    if end > raw.len() {
                        // Incomplete torn batch tail; truncate the entire batch atomically.
                        break;
                    }
                    let payload = &raw[start..end];
                    if blake3_hash(b"penumbra2-qmdb-batch-v1", payload) != expected_hash {
                        if end == raw.len() {
                            break;
                        }
                        return Err(QmdbError::CorruptedRecord(offset));
                    }
                    let ops: Vec<QmdbOp> = penumbra_pq_pool::postcard_from_bytes_exact(payload)
                        .map_err(|e| QmdbError::Codec(format!("{e:?}")))?;
                    for op in ops {
                        Self::apply_in_mem(&mut index, &mut mmr, &mut bitmap, &mut next_loc, op)?;
                    }
                    offset = end;
                    continue;
                }
                let len = len_or_magic as usize;
                let mut expected_hash = [0u8; 32];
                expected_hash.copy_from_slice(&raw[offset + 4..offset + 36]);
                let start = offset + 36;
                let end = start.saturating_add(len);
                if end > raw.len() {
                    break;
                }
                let payload = &raw[start..end];
                if blake3_hash(b"penumbra2-qmdb-rec-v1", payload) != expected_hash {
                    // Only treat a bad tail record as torn; middle corruption is still fatal.
                    if end == raw.len() {
                        break;
                    }
                    return Err(QmdbError::CorruptedRecord(offset));
                }
                let op: QmdbOp = penumbra_pq_pool::postcard_from_bytes_exact(payload)
                    .map_err(|e| QmdbError::Codec(format!("{e:?}")))?;
                Self::apply_in_mem(&mut index, &mut mmr, &mut bitmap, &mut next_loc, op)?;
                offset = end;
            }
            valid_offset = offset as u64;
            if valid_offset < raw.len() as u64 {
                let f = OpenOptions::new().write(true).open(&log_path)?;
                f.set_len(valid_offset)?;
                f.sync_data()?;
            }
            total_log_bytes = valid_offset;
        }
        let _ = valid_offset;

        let mut log_opts = OpenOptions::new();
        log_opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            log_opts.mode(0o600);
        }
        let log_file = log_opts.open(&log_path)?;

        Ok(Self {
            dir,
            log_path,
            shards_dir,
            log_file,
            index,
            mmr,
            bitmap,
            next_loc,
            total_log_bytes,
            corrupted: false,
        })
    }

    fn apply_in_mem(
        index: &mut HashMap<Vec<u8>, (u64, Vec<u8>)>,
        mmr: &mut Blake3Mmr,
        bitmap: &mut ActiveBitmap,
        next_loc: &mut u64,
        op: QmdbOp,
    ) -> Result<(), QmdbError> {
        let loc = *next_loc;
        let leaf = op.leaf_hash(loc)?;
        mmr.push(leaf);
        match op {
            QmdbOp::Put { key, value } => {
                if let Some((old_loc, _)) = index.insert(key, (loc, value)) {
                    bitmap.clear(old_loc);
                }
                bitmap.set(loc);
            }
            QmdbOp::Delete { key } => {
                if let Some((old_loc, _)) = index.remove(&key) {
                    bitmap.clear(old_loc);
                }
            }
        }
        *next_loc += 1;
        Ok(())
    }

    fn append_op(&mut self, op: QmdbOp) -> Result<(), QmdbError> {
        if self.corrupted {
            return Err(QmdbError::CorruptedLog);
        }
        let payload =
            postcard::to_allocvec(&op).map_err(|e| QmdbError::Codec(format!("{e:?}")))?;
        let checksum = blake3_hash(b"penumbra2-qmdb-rec-v1", &payload);
        let len_u32 = u32::try_from(payload.len())
            .ok()
            .filter(|&n| n != QMDB_BATCH_MAGIC)
            .ok_or_else(|| QmdbError::Codec("QMDB record exceeds valid single-op length".into()))?;
        let mut frame = Vec::with_capacity(36 + payload.len());
        frame.extend_from_slice(&len_u32.to_le_bytes());
        frame.extend_from_slice(&checksum);
        frame.extend_from_slice(&payload);
        let prev_len = self.total_log_bytes;
        if let Err(e) = self.log_file.write_all(&frame) {
            use std::io::Seek as _;
            let rb = self
                .log_file
                .set_len(prev_len)
                .and_then(|_| self.log_file.seek(std::io::SeekFrom::End(0)))
                .and_then(|_| self.log_file.sync_data());
            if rb.is_err() {
                self.corrupted = true;
                tracing::error!(error = %e, "QMDB append_op rollback failed; log poisoned as CorruptedLog");
                return Err(QmdbError::CorruptedLog);
            }
            return Err(e.into());
        }
        self.total_log_bytes += frame.len() as u64;
        if let Err(e) = Self::apply_in_mem(
            &mut self.index,
            &mut self.mmr,
            &mut self.bitmap,
            &mut self.next_loc,
            op,
        ) {
            self.corrupted = true;
            tracing::error!(error = %e, "QMDB append_op apply_in_mem failed after write; log poisoned as CorruptedLog");
            return Err(QmdbError::CorruptedLog);
        }
        Ok(())
    }

    /// O(1) sequential append update.
    pub fn put(&mut self, key: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> Result<(), QmdbError> {
        self.append_op(QmdbOp::Put {
            key: key.into(),
            value: value.into(),
        })
    }

    /// O(1) sequential append delete (marks prior log location inactive in the bitmap).
    pub fn delete(&mut self, key: impl Into<Vec<u8>>) -> Result<(), QmdbError> {
        self.append_op(QmdbOp::Delete { key: key.into() })
    }

    /// Returns true if an earlier write/sync rollback failed and the log is poisoned.
    pub fn is_corrupted(&self) -> bool {
        self.corrupted
    }

    /// O(1) in-memory lookup of current live value.
    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.index.get(key).map(|(_, v)| v.as_slice())
    }

    /// Generate a compact BLAKE3 MMR + active-bitmap inclusion proof for an active key (for IBC v2 EVM light clients).
    pub fn prove_inclusion(&self, key: &[u8]) -> Option<QmdbInclusionProof> {
        let &(loc, _) = self.index.get(key)?;
        let (peak_height, siblings, peaks_asc) = self.mmr.prove_leaf(loc)?;
        let (bitmap_word, bitmap_word_count, bitmap_active_count, bitmap_siblings) =
            self.bitmap.prove_active_bit(loc)?;
        Some(QmdbInclusionProof {
            location: loc,
            leaf_count: self.next_loc,
            peak_height,
            siblings,
            peaks_asc,
            bitmap_root: self.bitmap.root(),
            bitmap_word,
            bitmap_word_count,
            bitmap_active_count,
            bitmap_siblings,
        })
    }

    /// Atomically encode, append, flush, and fsync a batch of operations to `ops.qmdb`.
    /// On any write or sync failure, the log file is truncated back to its prior length
    /// BEFORE mutating any in-memory index, MMR, or bitmap state.
    pub fn commit_batch(&mut self, ops: &[QmdbOp]) -> Result<Hash32, QmdbError> {
        if self.corrupted {
            return Err(QmdbError::CorruptedLog);
        }
        if ops.is_empty() {
            return self.commit();
        }
        let payload =
            postcard::to_allocvec(ops).map_err(|e| QmdbError::Codec(format!("{e:?}")))?;
        let payload_len = u32::try_from(payload.len())
            .map_err(|_| QmdbError::Codec("QMDB batch exceeds u32 length".into()))?;
        let checksum = blake3_hash(b"penumbra2-qmdb-batch-v1", &payload);
        let mut batch_buf = Vec::with_capacity(40 + payload.len());
        batch_buf.extend_from_slice(&QMDB_BATCH_MAGIC.to_le_bytes());
        batch_buf.extend_from_slice(&payload_len.to_le_bytes());
        batch_buf.extend_from_slice(&checksum);
        batch_buf.extend_from_slice(&payload);
        let prev_len = self.total_log_bytes;
        let io_res = self
            .log_file
            .write_all(&batch_buf)
            .and_then(|_| self.log_file.flush())
            .and_then(|_| self.log_file.sync_data());
        if let Err(e) = io_res {
            use std::io::Seek as _;
            let rb = self
                .log_file
                .set_len(prev_len)
                .and_then(|_| self.log_file.seek(std::io::SeekFrom::End(0)))
                .and_then(|_| self.log_file.sync_data());
            if rb.is_err() {
                self.corrupted = true;
                tracing::error!(error = %e, "QMDB commit_batch rollback failed; log poisoned as CorruptedLog");
                return Err(QmdbError::CorruptedLog);
            }
            return Err(e.into());
        }
        self.total_log_bytes = self.total_log_bytes.saturating_add(batch_buf.len() as u64);
        for op in ops {
            if let Err(e) = Self::apply_in_mem(
                &mut self.index,
                &mut self.mmr,
                &mut self.bitmap,
                &mut self.next_loc,
                op.clone(),
            ) {
                self.corrupted = true;
                tracing::error!(error = %e, "QMDB commit_batch apply_in_mem failed after sync; log poisoned as CorruptedLog");
                return Err(QmdbError::CorruptedLog);
            }
        }
        Ok(self.root())
    }

    /// Flush appended operations to disk and return the authenticated QMDB root (`mmr || bitmap`).
    pub fn commit(&mut self) -> Result<Hash32, QmdbError> {
        if self.corrupted {
            return Err(QmdbError::CorruptedLog);
        }
        self.log_file.flush()?;
        self.log_file.sync_data()?;
        Ok(self.root())
    }

    /// Authenticated QMDB root committing both the BLAKE3 MMR peaks and the active-location bitmap.
    pub fn root(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(72);
        buf.extend_from_slice(&self.mmr.root());
        buf.extend_from_slice(&self.bitmap.root());
        buf.extend_from_slice(&self.next_loc.to_le_bytes());
        blake3_hash(b"penumbra2-qmdb-root-v1", &buf)
    }

    pub fn active_keys(&self) -> usize {
        self.index.len()
    }

    pub fn total_ops(&self) -> u64 {
        self.next_loc
    }

    pub fn log_bytes(&self) -> u64 {
        self.total_log_bytes
    }

    /// Compact/prune all superseded & deleted log entries into a fresh sequential log file,
    /// keeping validator disk usage strictly bounded!
    pub fn prune_inactive(&mut self) -> Result<u64, QmdbError> {
        if self.corrupted {
            return Err(QmdbError::CorruptedLog);
        }
        let mut live: Vec<(Vec<u8>, Vec<u8>)> = self
            .index
            .iter()
            .map(|(k, (_, v))| (k.clone(), v.clone()))
            .collect();
        live.sort_by(|a, b| a.0.cmp(&b.0));

        static COMPACT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = COMPACT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp_path = self
            .dir
            .join(format!("ops.qmdb.compact.{}.{}", std::process::id(), seq));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut tmp_file = opts.open(&tmp_path)?;
        let mut new_index = HashMap::with_capacity(live.len());
        let mut new_mmr = Blake3Mmr::default();
        let mut new_bitmap = ActiveBitmap::default();
        let mut new_loc = 0u64;
        let mut new_bytes = 0u64;

        let write_res: Result<(), QmdbError> = (|| {
            for (k, v) in live {
                let op = QmdbOp::Put { key: k, value: v };
                let payload =
                    postcard::to_allocvec(&op).map_err(|e| QmdbError::Codec(format!("{e:?}")))?;
                let checksum = blake3_hash(b"penumbra2-qmdb-rec-v1", &payload);
                let len = u32::try_from(payload.len())
                    .ok()
                    .filter(|&n| n != QMDB_BATCH_MAGIC)
                    .ok_or_else(|| {
                        QmdbError::Codec("QMDB record exceeds valid single-op length".into())
                    })?
                    .to_le_bytes();
                let mut frame = Vec::with_capacity(36 + payload.len());
                frame.extend_from_slice(&len);
                frame.extend_from_slice(&checksum);
                frame.extend_from_slice(&payload);
                tmp_file.write_all(&frame)?;
                new_bytes += frame.len() as u64;
                Self::apply_in_mem(
                    &mut new_index,
                    &mut new_mmr,
                    &mut new_bitmap,
                    &mut new_loc,
                    op,
                )?;
            }
            tmp_file.sync_all()?;
            Ok(())
        })();
        drop(tmp_file);
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }

        // Open the compacted file in append mode BEFORE rename so a transient open failure
        // (e.g., EMFILE) never leaves `self.log_file` pointing at an unlinked inode.
        let reopened = match OpenOptions::new().append(true).open(&tmp_path) {
            Ok(f) => f,
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(e.into());
            }
        };
        let dir_path = if self.dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            self.dir.as_path()
        };
        #[cfg(unix)]
        let dir_f = match File::open(dir_path) {
            Ok(f) => f,
            Err(e) => {
                drop(reopened);
                let _ = fs::remove_file(&tmp_path);
                return Err(e.into());
            }
        };
        if let Err(e) = fs::rename(&tmp_path, &self.log_path) {
            drop(reopened);
            let _ = fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        self.log_file = reopened;
        let reclaimed = self.total_log_bytes.saturating_sub(new_bytes);
        self.index = new_index;
        self.mmr = new_mmr;
        self.bitmap = new_bitmap;
        self.next_loc = new_loc;
        self.total_log_bytes = new_bytes;
        #[cfg(unix)]
        {
            if let Err(e) = dir_f.sync_all() {
                self.corrupted = true;
                return Err(e.into());
            }
        }
        #[cfg(not(unix))]
        {
            if let Ok(dir_f) = File::open(dir_path) {
                let _ = dir_f.sync_all();
            }
        }
        Ok(reclaimed)
    }

    /// Persist this validator's verified ZODA shard for `height` and prune shards older than
    /// the rolling DA retention window (`max_retained_shards`).
    pub fn save_zoda_shard(
        &self,
        height: u64,
        shard: &ZodaShard,
        max_retained_shards: usize,
    ) -> Result<(), QmdbError> {
        let bytes =
            postcard::to_allocvec(shard).map_err(|e| QmdbError::Codec(format!("{e:?}")))?;
        let path = self.shards_dir.join(format!("{height:012}.shard"));
        static SHARD_SAVE_SEQ: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        let seq = SHARD_SAVE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp_path = self.shards_dir.join(format!(
            "{height:012}.shard.tmp.{}.{}",
            std::process::id(),
            seq
        ));
        {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path)?;
            if let Err(e) = f.write_all(&bytes).and_then(|_| f.sync_all()) {
                drop(f);
                let _ = fs::remove_file(&tmp_path);
                return Err(e.into());
            }
        }
        let shards_dir_path = if self.shards_dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            self.shards_dir.as_path()
        };
        #[cfg(unix)]
        let dir_f = match File::open(shards_dir_path) {
            Ok(f) => f,
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(e.into());
            }
        };
        if let Err(e) = fs::rename(&tmp_path, &path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        #[cfg(unix)]
        {
            dir_f.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            if let Ok(dir_f) = File::open(shards_dir_path) {
                let _ = dir_f.sync_all();
            }
        }
        if max_retained_shards > 0 && height > max_retained_shards as u64 {
            let cutoff = height - max_retained_shards as u64;
            if let Ok(entries) = fs::read_dir(&self.shards_dir) {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str() {
                        if let Some(stem) = name.strip_suffix(".shard") {
                            if let Ok(h) = stem.parse::<u64>() {
                                if h <= cutoff {
                                    let _ = fs::remove_file(entry.path());
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub fn load_zoda_shard(&self, height: u64) -> Result<Option<ZodaShard>, QmdbError> {
        let path = self.shards_dir.join(format!("{height:012}.shard"));
        if !path.exists() {
            return Ok(None);
        }
        let mut raw = Vec::new();
        File::open(path)?.read_to_end(&mut raw)?;
        let shard: ZodaShard = match penumbra_pq_pool::postcard_from_bytes_exact(&raw) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(height, error = ?e, "ignoring undecodable or legacy ZODA shard");
                return Ok(None);
            }
        };
        Ok(Some(shard))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zoda::{encode_block_da, ZodaConfig};

    #[test]
    fn test_qmdb_persist_restart_prune_and_zoda_retention() {
        let tmp = std::env::temp_dir().join(format!(
            "penumbra2-qmdb-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&tmp);

        let root_before_restart;
        {
            let mut db = QmdbStore::open(&tmp).expect("open qmdb");
            for i in 0..50u32 {
                db.put(b"hot_key".to_vec(), format!("val-{i}").into_bytes())
                    .expect("put");
            }
            db.put(b"keep_key".to_vec(), b"stable-value".to_vec())
                .expect("put");
            db.put(b"temp_key".to_vec(), b"ephemeral".to_vec())
                .expect("put");
            db.delete(b"temp_key".to_vec()).expect("delete");
            root_before_restart = db.commit().expect("commit");
            assert_eq!(db.active_keys(), 2);
            assert_eq!(db.total_ops(), 53);

            // Verify rolling ZODA retention keeps only last 3 shards
            let da = encode_block_da(b"sample-zoda-da-block", ZodaConfig::validators_7())
                .expect("zoda");
            for h in 1..=6u64 {
                db.save_zoda_shard(h, &da.shards[0], 3).expect("save shard");
            }
            assert!(db.load_zoda_shard(1).expect("load1").is_none());
            assert!(db.load_zoda_shard(3).expect("load3").is_none());
            assert!(db.load_zoda_shard(4).expect("load4").is_some());
            assert!(db.load_zoda_shard(6).expect("load6").is_some());
        }

        // Crash/restart recovery: reopen and check bit-identical QMDB root & live values!
        {
            let mut db = QmdbStore::open(&tmp).expect("reopen qmdb");
            assert_eq!(db.root(), root_before_restart);
            assert_eq!(db.get(b"hot_key"), Some(b"val-49".as_slice()));
            assert_eq!(db.get(b"keep_key"), Some(b"stable-value".as_slice()));
            assert_eq!(db.get(b"temp_key"), None);

            // Compact inactive entries -> log shrinks substantially while live state stays intact!
            let proof_before = db.prove_inclusion(b"keep_key").expect("prove keep_key");
            assert!(verify_qmdb_inclusion(
                &root_before_restart,
                b"keep_key",
                b"stable-value",
                &proof_before
            ));
            assert!(
                !verify_qmdb_inclusion(
                    &root_before_restart,
                    b"keep_key",
                    b"tampered-val",
                    &proof_before
                ),
                "tampered value MUST fail QMDB MMR inclusion proof"
            );

            let bytes_before = db.log_bytes();
            let reclaimed = db.prune_inactive().expect("prune");
            assert!(reclaimed > 0);
            assert!(db.log_bytes() < bytes_before / 5);
            assert_eq!(db.active_keys(), 2);
            assert_eq!(db.get(b"hot_key"), Some(b"val-49".as_slice()));
            assert_eq!(db.get(b"keep_key"), Some(b"stable-value".as_slice()));
            let root_after_prune = db.root();
            let proof_after = db.prove_inclusion(b"hot_key").expect("prove hot_key after prune");
            assert!(verify_qmdb_inclusion(
                &root_after_prune,
                b"hot_key",
                b"val-49",
                &proof_after
            ));
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_qmdb_commit_batch_atomic_and_persists() {
        let tmp = std::env::temp_dir().join(format!(
            "penumbra2-qmdb-batch-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&tmp);
        let root = {
            let mut db = QmdbStore::open(&tmp).expect("open qmdb");
            let r = db
                .commit_batch(&[
                    QmdbOp::Put {
                        key: b"k1".to_vec(),
                        value: b"v1".to_vec(),
                    },
                    QmdbOp::Put {
                        key: b"k2".to_vec(),
                        value: b"v2".to_vec(),
                    },
                    QmdbOp::Delete {
                        key: b"k1".to_vec(),
                    },
                ])
                .expect("commit_batch");
            assert_eq!(db.get(b"k1"), None);
            assert_eq!(db.get(b"k2"), Some(b"v2".as_slice()));
            let p = db.prove_inclusion(b"k2").expect("proof");
            assert!(verify_qmdb_inclusion(&r, b"k2", b"v2", &p));
            r
        };
        let db2 = QmdbStore::open(&tmp).expect("reopen");
        assert_eq!(db2.root(), root);
        assert_eq!(db2.get(b"k1"), None);
        assert_eq!(db2.get(b"k2"), Some(b"v2".as_slice()));
        let len_after_batch1 = db2.log_bytes();
        drop(db2);

        // Append a second framed batch, then truncate mid-frame to simulate a torn write.
        // Reopening must drop the ENTIRE second batch atomically, preserving `root` and MMR layout.
        let batch2 = [
            QmdbOp::Put {
                key: b"consumed".to_vec(),
                value: b"11155111:1".to_vec(),
            },
            QmdbOp::Put {
                key: b"packet".to_vec(),
                value: b"payload".to_vec(),
            },
        ];
        let mut db_clean = QmdbStore::open(&tmp).expect("reopen clean");
        let clean_root2 = db_clean.commit_batch(&batch2).expect("commit batch2");
        let len_after_batch2 = db_clean.log_bytes();
        drop(db_clean);

        let log_path = tmp.join("ops.qmdb");
        let torn_len = len_after_batch1 + (len_after_batch2 - len_after_batch1) / 2;
        assert!(torn_len > len_after_batch1 && torn_len < len_after_batch2);
        OpenOptions::new()
            .write(true)
            .open(&log_path)
            .unwrap()
            .set_len(torn_len)
            .unwrap();

        let mut db_recovered = QmdbStore::open(&tmp).expect("reopen torn");
        assert_eq!(db_recovered.root(), root, "torn batch must truncate atomically");
        assert_eq!(db_recovered.get(b"consumed"), None);
        assert_eq!(db_recovered.get(b"packet"), None);
        let replayed_root2 = db_recovered.commit_batch(&batch2).expect("replay batch2");
        assert_eq!(replayed_root2, clean_root2, "replayed batch must match clean root exactly");
        let len_after_replay = db_recovered.log_bytes();
        drop(db_recovered);

        // Append 64 zero bytes simulating an extended zero-filled tail after power loss.
        {
            let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
            f.write_all(&[0u8; 64]).unwrap();
            f.sync_data().unwrap();
        }
        let db_zero_recovered = QmdbStore::open(&tmp).expect("reopen zero-filled tail");
        assert_eq!(
            db_zero_recovered.root(),
            clean_root2,
            "zero-filled torn tail must truncate cleanly without bricking"
        );
        assert_eq!(db_zero_recovered.log_bytes(), len_after_replay);
        drop(db_zero_recovered);

        // Out-of-order torn single-op header: 36 zero bytes followed by non-zero payload bytes.
        {
            let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
            f.write_all(&[0u8; 36]).unwrap();
            f.write_all(b"reordered-payload").unwrap();
            f.sync_data().unwrap();
        }
        let db_oo_single = QmdbStore::open(&tmp).expect("reopen ooo single-op tail");
        assert_eq!(db_oo_single.root(), clean_root2);
        assert_eq!(db_oo_single.log_bytes(), len_after_replay);
        drop(db_oo_single);

        // Out-of-order torn batch header: QMDB_BATCH_MAGIC + 36 zero bytes + non-zero payload bytes.
        {
            let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
            f.write_all(&QMDB_BATCH_MAGIC.to_le_bytes()).unwrap();
            f.write_all(&[0u8; 36]).unwrap();
            f.write_all(b"reordered-batch").unwrap();
            f.sync_data().unwrap();
        }
        let db_oo_batch = QmdbStore::open(&tmp).expect("reopen ooo batch tail");
        assert_eq!(db_oo_batch.root(), clean_root2);
        assert_eq!(db_oo_batch.log_bytes(), len_after_replay);
        let _ = fs::remove_dir_all(&tmp);
    }
}
