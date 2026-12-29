//! Polkadot-Style Multi-Sequencer VOC Sovereign Rollup Layer (`voc_rollup`).
//!
//! Keeps Penumbra v2 L1 minimal and oracle-free while letting any Permanent Company (VOC)
//! — such as `stitches-rsi` (RSI embroidery digitizing guild) or a Compute DAO — run its own
//! sovereign rollup with:
//! 1. **Bonded multi-sequencer collator set** signed with pure-BLAKE3 XMSS-lite
//!    (`ligerito-wots` WOTS+C, depth-8 Merkle tree = 256 slots/epoch, 528 B/sig, 100% PQ).
//! 2. **Polkadot Aura slot rotation + async-backing fallback**: primary collator is
//!    `active[l1_height % k]`; fallback `active[(l1_height + 1) % k]` is allowed if
//!    `l1_height > last_l1_height + 1`.
//! 3. **Objective equivocation slashing**: two distinct validly-signed headers for the same
//!    `(rollup_height, collator_id)` slash the collator immediately and disable it.
//! 4. **Optimistic challenge rollback + optional Ligerito validity proof instant finality**.
//! 5. **Hard blast-radius cap**: `disbursed + pending + deltas <= treasury_escrow_cap_micro`.
//!    No rollup bug can ever mint unbacked `UM`, touch another VOC's treasury, or halt L1.

use std::collections::BTreeMap;
use std::path::Path;

use ligerito_wots::{Domain, WotsKeyPair, WotsPublicKey, WotsSignature, SIGNATURE_BYTES};
use penumbra_pq_pool::blake3_hash;
use serde::{Deserialize, Serialize};

pub const COLLATOR_TREE_DEPTH: usize = 8;
pub const COLLATOR_EPOCH_SLOTS: usize = 1 << COLLATOR_TREE_DEPTH; // 256
pub const MAX_VOC_ROLLUPS: usize = 256;
pub const MAX_RECENT_FINALIZED_BLOCKS: usize = 64;
pub const MAX_SETTLEMENT_DELTAS_PER_BLOCK: usize = 64;

pub fn collator_domain(entity_id: u32, epoch: u64, slot_idx: u32) -> Domain {
    let mut eid = [0u8; 16];
    eid[0..4].copy_from_slice(&entity_id.to_le_bytes());
    eid[4..12].copy_from_slice(&epoch.to_le_bytes());
    Domain::new(eid, slot_idx as u64)
}

fn wots_leaf_hash(pk: &[u8; 16]) -> [u8; 32] {
    blake3_hash(b"penumbra2-voc-collator-leaf-v1", pk)
}

fn wots_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    blake3_hash(b"penumbra2-voc-collator-node-v1", &buf)
}

/// Depth-8 XMSS-lite collator signature (16 B pk + 272 B WOTS+C sig + 8×32 B Merkle path).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollatorBlockSig {
    pub slot_idx: u32,
    pub wots_pk_hex: String,
    pub wots_sig_hex: String,
    pub merkle_siblings_hex: Vec<String>,
}

/// Ephemeral/epoch XMSS-lite keypair over 256 `ligerito-wots` WOTS+C one-time keys.
pub struct CollatorWotsKeypair {
    pub entity_id: u32,
    pub epoch: u64,
    keys: Vec<WotsKeyPair>,
    levels: Vec<Vec<[u8; 32]>>,
}

impl CollatorWotsKeypair {
    pub fn derive(seed: &[u8; 32], entity_id: u32, epoch: u64) -> Self {
        let mut keys = Vec::with_capacity(COLLATOR_EPOCH_SLOTS);
        let mut leaves = Vec::with_capacity(COLLATOR_EPOCH_SLOTS);
        for slot in 0..COLLATOR_EPOCH_SLOTS as u32 {
            let kp = WotsKeyPair::derive(seed, collator_domain(entity_id, epoch, slot));
            leaves.push(wots_leaf_hash(&kp.pk.0));
            keys.push(kp);
        }
        let mut levels = Vec::with_capacity(COLLATOR_TREE_DEPTH + 1);
        levels.push(leaves);
        for _ in 0..COLLATOR_TREE_DEPTH {
            let prev = levels.last().expect("non-empty level");
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.chunks_exact(2) {
                next.push(wots_node_hash(&pair[0], &pair[1]));
            }
            levels.push(next);
        }
        Self {
            entity_id,
            epoch,
            keys,
            levels,
        }
    }

    pub fn root(&self) -> [u8; 32] {
        self.levels.last().expect("root level")[0]
    }

    pub fn root_hex(&self) -> String {
        hex::encode(self.root())
    }

    pub fn sign_header(&self, slot_idx: u32, header_hash: &[u8; 32]) -> Result<CollatorBlockSig, VocRollupError> {
        let idx = slot_idx as usize;
        if idx >= COLLATOR_EPOCH_SLOTS {
            return Err(VocRollupError::Invalid("slot_idx out of epoch tree range"));
        }
        let kp = &self.keys[idx];
        let sig = kp.sign(header_hash);
        let mut siblings = Vec::with_capacity(COLLATOR_TREE_DEPTH);
        let mut pos = idx;
        for lvl in 0..COLLATOR_TREE_DEPTH {
            let sib_pos = pos ^ 1;
            siblings.push(hex::encode(self.levels[lvl][sib_pos]));
            pos /= 2;
        }
        Ok(CollatorBlockSig {
            slot_idx,
            wots_pk_hex: hex::encode(kp.pk.0),
            wots_sig_hex: hex::encode(sig.to_bytes()),
            merkle_siblings_hex: siblings,
        })
    }
}

/// Verify a collator's XMSS-lite WOTS+C signature against `(entity_id, epoch, expected_root)`.
pub fn verify_collator_sig(
    entity_id: u32,
    epoch: u64,
    expected_root_hex: &str,
    header_hash: &[u8; 32],
    sig: &CollatorBlockSig,
) -> bool {
    if (sig.slot_idx as usize) >= COLLATOR_EPOCH_SLOTS
        || sig.merkle_siblings_hex.len() != COLLATOR_TREE_DEPTH
    {
        return false;
    }
    let Ok(exp_root_vec) = hex::decode(expected_root_hex.trim()) else {
        return false;
    };
    let Ok(exp_root): Result<[u8; 32], _> = exp_root_vec.try_into() else {
        return false;
    };
    let Ok(pk_vec) = hex::decode(sig.wots_pk_hex.trim()) else {
        return false;
    };
    let Ok(pk): Result<[u8; 16], _> = pk_vec.try_into() else {
        return false;
    };
    let Ok(sig_vec) = hex::decode(sig.wots_sig_hex.trim()) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; SIGNATURE_BYTES], _> = sig_vec.try_into() else {
        return false;
    };

    // 1. Verify depth-8 Merkle inclusion of WOTS public key in collator's epoch root.
    let mut cur = wots_leaf_hash(&pk);
    let mut pos = sig.slot_idx as usize;
    for sib_hex in &sig.merkle_siblings_hex {
        let Ok(sib_vec) = hex::decode(sib_hex.trim()) else {
            return false;
        };
        let Ok(sib): Result<[u8; 32], _> = sib_vec.try_into() else {
            return false;
        };
        cur = if pos & 1 == 0 {
            wots_node_hash(&cur, &sib)
        } else {
            wots_node_hash(&sib, &cur)
        };
        pos /= 2;
    }
    if cur != exp_root {
        return false;
    }

    // 2. Verify WOTS+C one-time signature over `header_hash`.
    let wots_sig = WotsSignature::from_bytes(&sig_arr);
    ligerito_wots::verify_one(
        &WotsPublicKey(pk),
        &collator_domain(entity_id, epoch, sig.slot_idx),
        header_hash,
        &wots_sig,
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementDelta {
    pub recipient_pq_addr: String,
    pub denom: String,
    pub amount_micro: u64,
    #[serde(default)]
    pub memo: String,
}

/// Deterministic 32-byte rollup header commitment signed by the active Aura collator.
/// Binds optional self-sovereign governance outputs (`next_program_id_hex`, `next_collators`)
/// so L1 never runs VOC governance — transitions apply strictly upon block finalization.
#[allow(clippy::too_many_arguments)]
pub fn compute_rollup_header_hash(
    rollup_id: &str,
    rollup_height: u64,
    l1_height: u64,
    prev_state_root_hex: &str,
    new_state_root_hex: &str,
    da_blob_hash_hex: &str,
    program_id_hex: &str,
    collator_id: &str,
    settlement_deltas: &[SettlementDelta],
    next_program_id_hex: Option<&str>,
    next_collators: Option<&[CollatorEntry]>,
) -> [u8; 32] {
    let mut pre = Vec::with_capacity(320 + settlement_deltas.len() * 96);
    pre.extend_from_slice(rollup_id.trim().as_bytes());
    pre.push(0);
    pre.extend_from_slice(&rollup_height.to_le_bytes());
    pre.extend_from_slice(&l1_height.to_le_bytes());
    pre.extend_from_slice(prev_state_root_hex.trim().to_ascii_lowercase().as_bytes());
    pre.push(0);
    pre.extend_from_slice(new_state_root_hex.trim().to_ascii_lowercase().as_bytes());
    pre.push(0);
    pre.extend_from_slice(da_blob_hash_hex.trim().to_ascii_lowercase().as_bytes());
    pre.push(0);
    pre.extend_from_slice(program_id_hex.trim().to_ascii_lowercase().as_bytes());
    pre.push(0);
    pre.extend_from_slice(collator_id.trim().as_bytes());
    pre.push(0);
    pre.extend_from_slice(&(settlement_deltas.len() as u64).to_le_bytes());
    for d in settlement_deltas {
        pre.extend_from_slice(d.recipient_pq_addr.trim().as_bytes());
        pre.push(0);
        pre.extend_from_slice(d.denom.trim().as_bytes());
        pre.push(0);
        pre.extend_from_slice(&d.amount_micro.to_le_bytes());
        pre.extend_from_slice(d.memo.as_bytes());
        pre.push(0);
    }
    match next_program_id_hex {
        Some(p) => {
            pre.push(1);
            pre.extend_from_slice(p.trim().to_ascii_lowercase().as_bytes());
            pre.push(0);
        }
        None => pre.push(0),
    }
    match next_collators {
        Some(cols) => {
            pre.push(1);
            pre.extend_from_slice(&(cols.len() as u64).to_le_bytes());
            for c in cols {
                pre.extend_from_slice(c.collator_id.trim().as_bytes());
                pre.push(0);
                pre.extend_from_slice(&c.entity_id.to_le_bytes());
                pre.extend_from_slice(&c.wots_epoch.to_le_bytes());
                pre.extend_from_slice(c.wots_root_hex.trim().to_ascii_lowercase().as_bytes());
                pre.push(0);
                pre.extend_from_slice(&c.bond_micro.to_le_bytes());
            }
        }
        None => pre.push(0),
    }
    blake3_hash(b"penumbra2-voc-rollup-header-v1", &pre)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollatorEntry {
    pub collator_id: String,
    pub entity_id: u32,
    pub wots_epoch: u64,
    pub wots_root_hex: String,
    pub pq_payout_addr: String,
    pub bond_micro: u64,
    pub active: bool,
    pub slashed: bool,
    pub blocks_authored: u64,
    #[serde(default)]
    pub bond_note_hex: Option<String>,
    #[serde(default)]
    pub bond_position: Option<u64>,
    #[serde(default)]
    pub bond_tx_hash: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupBlockHeader {
    pub rollup_id: String,
    pub rollup_height: u64,
    pub l1_height: u64,
    pub prev_state_root_hex: String,
    pub new_state_root_hex: String,
    pub da_blob_hash_hex: String,
    pub program_id_hex: String,
    pub collator_id: String,
    pub settlement_deltas: Vec<SettlementDelta>,
    pub header_hash_hex: String,
    pub sig: CollatorBlockSig,
    pub zk_proof_verified: bool,
    #[serde(default)]
    pub zk_proof_mode: Option<String>,
    #[serde(default)]
    pub zk_proof_bytes: Option<usize>,
    #[serde(default)]
    pub next_program_id_hex: Option<String>,
    #[serde(default)]
    pub next_collators: Option<Vec<CollatorEntry>>,
    pub finalize_at_l1_height: u64,
    pub challenged: bool,
    pub finalized: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivocationSlashRecord {
    pub rollup_height: u64,
    pub collator_id: String,
    pub first_header_hash_hex: String,
    pub second_header_hash_hex: String,
    pub slashed_bond_micro: u64,
    pub l1_height: u64,
    #[serde(default)]
    pub slash_tx_hash: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupChallengeRecord {
    pub rollup_height: u64,
    pub challenger_id: String,
    pub slashed_collator_id: String,
    pub disputed_state_root_hex: String,
    pub expected_state_root_hex: String,
    pub evidence_hex: String,
    pub rolled_back_blocks: usize,
    pub l1_height: u64,
    #[serde(default)]
    pub slash_tx_hash: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VocRollupRecord {
    pub rollup_id: String,
    pub slug: String,
    pub voc_token_id: String,
    pub program_id_hex: String,
    pub genesis_state_root_hex: String,
    pub state_root_hex: String,
    pub finalized_state_root_hex: String,
    pub rollup_height: u64,
    pub finalized_height: u64,
    pub last_l1_height: u64,
    pub challenge_window_blocks: u64,
    pub min_collator_bond_micro: u64,
    pub treasury_escrow_cap_micro: u64,
    pub treasury_disbursed_micro: u64,
    pub treasury_pending_micro: u64,
    #[serde(default)]
    pub treasury_pq_addr: String,
    #[serde(default)]
    pub zk_required: bool,
    pub collators: Vec<CollatorEntry>,
    pub pending_blocks: Vec<RollupBlockHeader>,
    pub finalized_blocks: Vec<RollupBlockHeader>,
    pub equivocation_slashes: Vec<EquivocationSlashRecord>,
    pub challenges: Vec<RollupChallengeRecord>,
    #[serde(default)]
    pub authored_headers_by_height: BTreeMap<String, String>,
}

impl VocRollupRecord {
    pub fn remaining_cap_micro(&self) -> u64 {
        let committed = self
            .treasury_disbursed_micro
            .saturating_add(self.treasury_pending_micro);
        self.treasury_escrow_cap_micro.saturating_sub(committed)
    }

    pub fn active_collators(&self) -> Vec<&CollatorEntry> {
        self.collators.iter().filter(|c| c.active && !c.slashed).collect()
    }

    /// Polkadot Aura primary slot leader + fallback leader (when primary missed a slot).
    pub fn expected_collators(&self, l1_height: u64) -> (Option<String>, Option<String>) {
        let active = self.active_collators();
        if active.is_empty() {
            return (None, None);
        }
        let k = active.len();
        let primary = active[(l1_height as usize) % k].collator_id.clone();
        let fallback = if k > 1 && l1_height > self.last_l1_height.saturating_add(1) {
            Some(active[((l1_height as usize) + 1) % k].collator_id.clone())
        } else {
            None
        };
        (Some(primary), fallback)
    }

    fn header_key(rollup_height: u64, collator_id: &str) -> String {
        format!("{rollup_height}:{collator_id}")
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VocRollupStore {
    #[serde(default)]
    pub rollups: BTreeMap<String, VocRollupRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VocRollupError {
    #[error("invalid rollup request: {0}")]
    Invalid(&'static str),
    #[error("rollup capacity ({MAX_VOC_ROLLUPS}) reached")]
    CapacityReached,
    #[error("rollup '{0}' already exists")]
    AlreadyExists(String),
    #[error("rollup '{0}' not found")]
    NotFound(String),
    #[error("collator '{0}' not found or inactive")]
    UnknownCollator(String),
    #[error("collator '{0}' already registered")]
    DuplicateCollator(String),
    #[error("collator bond {got} below minimum {min}")]
    InsufficientBond { got: u64, min: u64 },
    #[error("invalid collator PQ WOTS+C Merkle signature")]
    InvalidSignature,
    #[error("wrong Aura slot leader at L1 height {l1_height}: got '{got}', expected primary '{primary}' (fallback: {fallback:?})")]
    WrongSlotLeader {
        l1_height: u64,
        got: String,
        primary: String,
        fallback: Option<String>,
    },
    #[error("height mismatch: expected {expected}, got {got}")]
    BadHeight { expected: u64, got: u64 },
    #[error("prev_state_root mismatch: expected {expected}, got {got}")]
    BadPrevRoot { expected: String, got: String },
    #[error("program_id mismatch: expected {expected}, got {got}")]
    BadProgramId { expected: String, got: String },
    #[error("equivocation detected: collator '{collator_id}' slashed ({slashed_bond_micro} micro) for double-signing rollup height {rollup_height}")]
    EquivocationSlashed {
        collator_id: String,
        rollup_height: u64,
        slashed_bond_micro: u64,
    },
    #[error("blast-radius cap exceeded: requested {requested} exceeds remaining VOC treasury escrow {available}")]
    BlastRadiusExceeded { requested: u64, available: u64 },
    #[error("pending block at rollup height {0} not found or already finalized")]
    PendingBlockNotFound(u64),
    #[error("challenge window closed for rollup height {0}")]
    ChallengeWindowClosed(u64),
    #[error("collator '{0}' still has unfinalized pending blocks; wait for finalization before unbonding")]
    PendingBlocksUnfinalized(String),
    #[error("collator '{0}' has been slashed and cannot unbond")]
    AlreadySlashed(String),
}

pub struct RegisterRollupInput {
    pub rollup_id: String,
    pub slug: String,
    pub voc_token_id: String,
    pub program_id_hex: String,
    pub genesis_state_root_hex: String,
    pub challenge_window_blocks: u64,
    pub min_collator_bond_micro: u64,
    pub treasury_escrow_cap_micro: u64,
    pub treasury_pq_addr: String,
    pub zk_required: bool,
    pub initial_collators: Vec<CollatorEntry>,
    pub l1_height: u64,
}

pub struct SubmitRollupBlockInput {
    pub rollup_id: String,
    pub rollup_height: u64,
    pub l1_height: u64,
    pub prev_state_root_hex: String,
    pub new_state_root_hex: String,
    pub da_blob_hash_hex: String,
    pub program_id_hex: String,
    pub collator_id: String,
    pub settlement_deltas: Vec<SettlementDelta>,
    pub sig: CollatorBlockSig,
    pub zk_proof_verified: bool,
    pub zk_proof_mode: Option<String>,
    pub zk_proof_bytes: Option<usize>,
    pub next_program_id_hex: Option<String>,
    pub next_collators: Option<Vec<CollatorEntry>>,
}

fn normalize_collator_set(
    cols: Vec<CollatorEntry>,
    min_bond: u64,
) -> Result<Vec<CollatorEntry>, VocRollupError> {
    if cols.is_empty() {
        return Err(VocRollupError::Invalid("collator set must be non-empty"));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(cols.len());
    for mut c in cols {
        if c.collator_id.trim().is_empty() || !is_hex32(&c.wots_root_hex) {
            return Err(VocRollupError::Invalid("invalid collator entry"));
        }
        if !seen.insert(c.collator_id.clone()) {
            return Err(VocRollupError::DuplicateCollator(c.collator_id));
        }
        if c.bond_micro < min_bond {
            return Err(VocRollupError::InsufficientBond {
                got: c.bond_micro,
                min: min_bond,
            });
        }
        c.active = true;
        c.slashed = false;
        c.wots_root_hex = c.wots_root_hex.trim().to_ascii_lowercase();
        out.push(c);
    }
    Ok(out)
}

fn apply_sovereign_governance_outputs(rec: &mut VocRollupRecord, blk: &RollupBlockHeader) {
    if let Some(ref next_prog) = blk.next_program_id_hex {
        rec.program_id_hex = next_prog.trim().to_ascii_lowercase();
    }
    if let Some(ref next_cols) = blk.next_collators {
        let prev_bonds: BTreeMap<String, (Option<String>, Option<u64>, Option<String>)> = rec
            .collators
            .iter()
            .map(|c| {
                (
                    c.collator_id.clone(),
                    (
                        c.bond_note_hex.clone(),
                        c.bond_position,
                        c.bond_tx_hash.clone(),
                    ),
                )
            })
            .collect();
        rec.collators = next_cols
            .iter()
            .cloned()
            .map(|mut c| {
                c.active = true;
                c.slashed = false;
                c.wots_root_hex = c.wots_root_hex.trim().to_ascii_lowercase();
                if let Some((prev_note, prev_pos, prev_tx)) = prev_bonds.get(&c.collator_id) {
                    if c.bond_note_hex.is_none() {
                        c.bond_note_hex = prev_note.clone();
                    }
                    if c.bond_position.is_none() {
                        c.bond_position = *prev_pos;
                    }
                    if c.bond_tx_hash.is_none() {
                        c.bond_tx_hash = prev_tx.clone();
                    }
                }
                c
            })
            .collect();
    }
}

fn is_hex32(s: &str) -> bool {
    hex::decode(s.trim()).map(|b| b.len() == 32).unwrap_or(false)
}

fn sum_deltas(deltas: &[SettlementDelta]) -> Result<u64, VocRollupError> {
    if deltas.len() > MAX_SETTLEMENT_DELTAS_PER_BLOCK {
        return Err(VocRollupError::Invalid("too many settlement deltas in block"));
    }
    let mut sum = 0u64;
    for d in deltas {
        sum = sum
            .checked_add(d.amount_micro)
            .ok_or(VocRollupError::Invalid("settlement delta overflow"))?;
    }
    Ok(sum)
}

impl VocRollupStore {
    pub fn load_or_init(path: &Path) -> Self {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn register_rollup(
        &mut self,
        input: RegisterRollupInput,
    ) -> Result<VocRollupRecord, VocRollupError> {
        let id = input.rollup_id.trim().to_string();
        if id.is_empty() || id.len() > 64 {
            return Err(VocRollupError::Invalid("rollup_id must be 1..=64 chars"));
        }
        if self.rollups.contains_key(&id) {
            return Err(VocRollupError::AlreadyExists(id));
        }
        if self.rollups.len() >= MAX_VOC_ROLLUPS {
            return Err(VocRollupError::CapacityReached);
        }
        if input.voc_token_id.trim().is_empty() {
            return Err(VocRollupError::Invalid("voc_token_id is required"));
        }
        if !is_hex32(&input.program_id_hex) || !is_hex32(&input.genesis_state_root_hex) {
            return Err(VocRollupError::Invalid(
                "program_id_hex and genesis_state_root_hex must be 32-byte hex",
            ));
        }
        if input.initial_collators.is_empty() {
            return Err(VocRollupError::Invalid("at least one initial collator required"));
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut cols = Vec::with_capacity(input.initial_collators.len());
        for mut c in input.initial_collators {
            if c.collator_id.trim().is_empty() || !is_hex32(&c.wots_root_hex) {
                return Err(VocRollupError::Invalid("invalid collator entry"));
            }
            if !seen.insert(c.collator_id.clone()) {
                return Err(VocRollupError::DuplicateCollator(c.collator_id));
            }
            if c.bond_micro < input.min_collator_bond_micro {
                return Err(VocRollupError::InsufficientBond {
                    got: c.bond_micro,
                    min: input.min_collator_bond_micro,
                });
            }
            c.active = true;
            c.slashed = false;
            c.blocks_authored = 0;
            c.wots_root_hex = c.wots_root_hex.trim().to_ascii_lowercase();
            cols.push(c);
        }
        let gen = input.genesis_state_root_hex.trim().to_ascii_lowercase();
        let rec = VocRollupRecord {
            rollup_id: id.clone(),
            slug: input.slug.trim().to_string(),
            voc_token_id: input.voc_token_id.trim().to_string(),
            program_id_hex: input.program_id_hex.trim().to_ascii_lowercase(),
            genesis_state_root_hex: gen.clone(),
            state_root_hex: gen.clone(),
            finalized_state_root_hex: gen,
            rollup_height: 0,
            finalized_height: 0,
            last_l1_height: input.l1_height,
            challenge_window_blocks: input.challenge_window_blocks,
            min_collator_bond_micro: input.min_collator_bond_micro,
            treasury_escrow_cap_micro: input.treasury_escrow_cap_micro,
            treasury_disbursed_micro: 0,
            treasury_pending_micro: 0,
            treasury_pq_addr: input.treasury_pq_addr.trim().to_string(),
            zk_required: input.zk_required,
            collators: cols,
            pending_blocks: Vec::new(),
            finalized_blocks: Vec::new(),
            equivocation_slashes: Vec::new(),
            challenges: Vec::new(),
            authored_headers_by_height: BTreeMap::new(),
        };
        self.rollups.insert(id, rec.clone());
        Ok(rec)
    }

    pub fn add_collator(
        &mut self,
        rollup_id: &str,
        mut collator: CollatorEntry,
    ) -> Result<VocRollupRecord, VocRollupError> {
        let rec = self
            .rollups
            .get_mut(rollup_id.trim())
            .ok_or_else(|| VocRollupError::NotFound(rollup_id.to_string()))?;
        if collator.collator_id.trim().is_empty() || !is_hex32(&collator.wots_root_hex) {
            return Err(VocRollupError::Invalid("invalid collator entry"));
        }
        if rec
            .collators
            .iter()
            .any(|c| c.collator_id == collator.collator_id)
        {
            return Err(VocRollupError::DuplicateCollator(collator.collator_id));
        }
        if collator.bond_micro < rec.min_collator_bond_micro {
            return Err(VocRollupError::InsufficientBond {
                got: collator.bond_micro,
                min: rec.min_collator_bond_micro,
            });
        }
        collator.active = true;
        collator.slashed = false;
        collator.blocks_authored = 0;
        collator.wots_root_hex = collator.wots_root_hex.trim().to_ascii_lowercase();
        rec.collators.push(collator);
        Ok(rec.clone())
    }

    pub fn submit_block(
        &mut self,
        input: SubmitRollupBlockInput,
    ) -> Result<RollupBlockHeader, VocRollupError> {
        let rec = self
            .rollups
            .get_mut(input.rollup_id.trim())
            .ok_or_else(|| VocRollupError::NotFound(input.rollup_id.clone()))?;
        if !is_hex32(&input.prev_state_root_hex)
            || !is_hex32(&input.new_state_root_hex)
            || !is_hex32(&input.da_blob_hash_hex)
            || !is_hex32(&input.program_id_hex)
        {
            return Err(VocRollupError::Invalid("state roots, da_blob_hash, and program_id must be 32-byte hex"));
        }
        let col_idx = rec
            .collators
            .iter()
            .position(|c| c.collator_id == input.collator_id && c.active && !c.slashed)
            .ok_or_else(|| VocRollupError::UnknownCollator(input.collator_id.clone()))?;
        let col_entity = rec.collators[col_idx].entity_id;
        let col_epoch = rec.collators[col_idx].wots_epoch;
        let col_root = rec.collators[col_idx].wots_root_hex.clone();

        let header_hash = compute_rollup_header_hash(
            &rec.rollup_id,
            input.rollup_height,
            input.l1_height,
            &input.prev_state_root_hex,
            &input.new_state_root_hex,
            &input.da_blob_hash_hex,
            &input.program_id_hex,
            &input.collator_id,
            &input.settlement_deltas,
            input.next_program_id_hex.as_deref(),
            input.next_collators.as_deref(),
        );
        let header_hash_hex = hex::encode(header_hash);

        if !verify_collator_sig(col_entity, col_epoch, &col_root, &header_hash, &input.sig) {
            return Err(VocRollupError::InvalidSignature);
        }

        // Objective equivocation check: double-signing the same (rollup_height, collator_id)
        // with a different header hash slashes the collator immediately!
        let hk = VocRollupRecord::header_key(input.rollup_height, &input.collator_id);
        if let Some(prev_hash) = rec.authored_headers_by_height.get(&hk).cloned() {
            if prev_hash != header_hash_hex {
                let slashed_bond = rec.collators[col_idx].bond_micro;
                rec.collators[col_idx].slashed = true;
                rec.collators[col_idx].active = false;
                rec.collators[col_idx].bond_micro = 0;
                rec.treasury_escrow_cap_micro =
                    rec.treasury_escrow_cap_micro.saturating_add(slashed_bond);
                rec.equivocation_slashes.push(EquivocationSlashRecord {
                    rollup_height: input.rollup_height,
                    collator_id: input.collator_id.clone(),
                    first_header_hash_hex: prev_hash,
                    second_header_hash_hex: header_hash_hex,
                    slashed_bond_micro: slashed_bond,
                    l1_height: input.l1_height,
                    slash_tx_hash: None,
                });
                return Err(VocRollupError::EquivocationSlashed {
                    collator_id: input.collator_id,
                    rollup_height: input.rollup_height,
                    slashed_bond_micro: slashed_bond,
                });
            }
        }

        // Enforce Aura slot leader (primary or fallback after missed L1 slot).
        let (primary_opt, fallback_opt) = rec.expected_collators(input.l1_height);
        let primary = primary_opt.unwrap_or_default();
        let authorized = input.collator_id == primary
            || fallback_opt.as_deref() == Some(input.collator_id.as_str());
        if !authorized {
            return Err(VocRollupError::WrongSlotLeader {
                l1_height: input.l1_height,
                got: input.collator_id,
                primary,
                fallback: fallback_opt,
            });
        }

        let expected_h = rec.rollup_height + 1;
        if input.rollup_height != expected_h {
            return Err(VocRollupError::BadHeight {
                expected: expected_h,
                got: input.rollup_height,
            });
        }
        let prev_norm = input.prev_state_root_hex.trim().to_ascii_lowercase();
        if prev_norm != rec.state_root_hex {
            return Err(VocRollupError::BadPrevRoot {
                expected: rec.state_root_hex.clone(),
                got: prev_norm,
            });
        }
        let prog_norm = input.program_id_hex.trim().to_ascii_lowercase();
        if prog_norm != rec.program_id_hex {
            return Err(VocRollupError::BadProgramId {
                expected: rec.program_id_hex.clone(),
                got: prog_norm,
            });
        }

        let next_prog_norm = match input.next_program_id_hex {
            Some(ref p) => {
                if !is_hex32(p) {
                    return Err(VocRollupError::Invalid(
                        "next_program_id_hex must be 32-byte hex",
                    ));
                }
                Some(p.trim().to_ascii_lowercase())
            }
            None => None,
        };
        let next_cols_norm = match input.next_collators {
            Some(cols) => Some(normalize_collator_set(cols, rec.min_collator_bond_micro)?),
            None => None,
        };

        if rec.zk_required && !input.zk_proof_verified {
            return Err(VocRollupError::Invalid(
                "rollup requires a verified Ligerito-VM ZK proof for every block",
            ));
        }

        let delta_sum = sum_deltas(&input.settlement_deltas)?;
        let available = rec.remaining_cap_micro();
        if delta_sum > available {
            return Err(VocRollupError::BlastRadiusExceeded {
                requested: delta_sum,
                available,
            });
        }

        let instant_final = (input.zk_proof_verified || rec.challenge_window_blocks == 0)
            && rec.pending_blocks.is_empty();
        let new_norm = input.new_state_root_hex.trim().to_ascii_lowercase();
        let header = RollupBlockHeader {
            rollup_id: rec.rollup_id.clone(),
            rollup_height: input.rollup_height,
            l1_height: input.l1_height,
            prev_state_root_hex: prev_norm,
            new_state_root_hex: new_norm.clone(),
            da_blob_hash_hex: input.da_blob_hash_hex.trim().to_ascii_lowercase(),
            program_id_hex: prog_norm,
            collator_id: input.collator_id,
            settlement_deltas: input.settlement_deltas,
            header_hash_hex: header_hash_hex.clone(),
            sig: input.sig,
            zk_proof_verified: input.zk_proof_verified,
            zk_proof_mode: input.zk_proof_mode,
            zk_proof_bytes: input.zk_proof_bytes,
            next_program_id_hex: next_prog_norm,
            next_collators: next_cols_norm,
            finalize_at_l1_height: if instant_final {
                input.l1_height
            } else {
                input.l1_height.saturating_add(rec.challenge_window_blocks)
            },
            challenged: false,
            finalized: instant_final,
        };

        rec.authored_headers_by_height.insert(hk, header_hash_hex);
        rec.collators[col_idx].blocks_authored += 1;
        rec.rollup_height = input.rollup_height;
        rec.state_root_hex = new_norm.clone();
        rec.last_l1_height = rec.last_l1_height.max(input.l1_height);

        if instant_final {
            rec.treasury_disbursed_micro = rec.treasury_disbursed_micro.saturating_add(delta_sum);
            rec.finalized_height = input.rollup_height;
            rec.finalized_state_root_hex = new_norm;
            apply_sovereign_governance_outputs(rec, &header);
            rec.finalized_blocks.push(header.clone());
            if rec.finalized_blocks.len() > MAX_RECENT_FINALIZED_BLOCKS {
                let drop_n = rec.finalized_blocks.len() - MAX_RECENT_FINALIZED_BLOCKS;
                rec.finalized_blocks.drain(0..drop_n);
            }
        } else {
            rec.treasury_pending_micro = rec.treasury_pending_micro.saturating_add(delta_sum);
            rec.pending_blocks.push(header.clone());
        }
        Ok(header)
    }

    pub fn finalize_due_blocks(&mut self, current_l1_height: u64) -> usize {
        let mut finalized_cnt = 0usize;
        for rec in self.rollups.values_mut() {
            let mut still_pending = Vec::new();
            let pending = std::mem::take(&mut rec.pending_blocks);
            for mut blk in pending {
                if !blk.challenged && current_l1_height >= blk.finalize_at_l1_height {
                    let delta_sum: u64 = blk.settlement_deltas.iter().map(|d| d.amount_micro).sum();
                    rec.treasury_pending_micro = rec.treasury_pending_micro.saturating_sub(delta_sum);
                    rec.treasury_disbursed_micro = rec.treasury_disbursed_micro.saturating_add(delta_sum);
                    blk.finalized = true;
                    rec.finalized_height = rec.finalized_height.max(blk.rollup_height);
                    rec.finalized_state_root_hex = blk.new_state_root_hex.clone();
                    apply_sovereign_governance_outputs(rec, &blk);
                    rec.finalized_blocks.push(blk);
                    finalized_cnt += 1;
                } else {
                    still_pending.push(blk);
                }
            }
            rec.pending_blocks = still_pending;
            if rec.finalized_blocks.len() > MAX_RECENT_FINALIZED_BLOCKS {
                let drop_n = rec.finalized_blocks.len() - MAX_RECENT_FINALIZED_BLOCKS;
                rec.finalized_blocks.drain(0..drop_n);
            }
        }
        finalized_cnt
    }

    pub fn challenge_block(
        &mut self,
        rollup_id: &str,
        rollup_height: u64,
        challenger_id: &str,
        expected_state_root_hex: &str,
        evidence_hex: &str,
        current_l1_height: u64,
    ) -> Result<RollupChallengeRecord, VocRollupError> {
        let rec = self
            .rollups
            .get_mut(rollup_id.trim())
            .ok_or_else(|| VocRollupError::NotFound(rollup_id.to_string()))?;
        if !is_hex32(expected_state_root_hex) {
            return Err(VocRollupError::Invalid("expected_state_root_hex must be 32-byte hex"));
        }
        let Some(pos) = rec
            .pending_blocks
            .iter()
            .position(|b| b.rollup_height == rollup_height)
        else {
            return Err(VocRollupError::PendingBlockNotFound(rollup_height));
        };
        if current_l1_height >= rec.pending_blocks[pos].finalize_at_l1_height {
            return Err(VocRollupError::ChallengeWindowClosed(rollup_height));
        }
        let exp_norm = expected_state_root_hex.trim().to_ascii_lowercase();
        if exp_norm == rec.pending_blocks[pos].new_state_root_hex {
            return Err(VocRollupError::Invalid("challenge matches disputed state root"));
        }
        let bad_author = rec.pending_blocks[pos].collator_id.clone();
        let bad_root = rec.pending_blocks[pos].new_state_root_hex.clone();

        // Roll back disputed block and any optimistic suffix built atop it.
        let dropped: Vec<RollupBlockHeader> = rec.pending_blocks.drain(pos..).collect();
        let released: u64 = dropped
            .iter()
            .flat_map(|b| b.settlement_deltas.iter())
            .map(|d| d.amount_micro)
            .sum();
        rec.treasury_pending_micro = rec.treasury_pending_micro.saturating_sub(released);
        rec.rollup_height = rec.pending_blocks.last().map(|b| b.rollup_height).unwrap_or(rec.finalized_height);
        rec.state_root_hex = rec
            .pending_blocks
            .last()
            .map(|b| b.new_state_root_hex.clone())
            .unwrap_or_else(|| rec.finalized_state_root_hex.clone());

        if let Some(c) = rec.collators.iter_mut().find(|c| c.collator_id == bad_author) {
            let slashed_bond = c.bond_micro;
            c.slashed = true;
            c.active = false;
            c.bond_micro = 0;
            rec.treasury_escrow_cap_micro =
                rec.treasury_escrow_cap_micro.saturating_add(slashed_bond);
        }

        let chal = RollupChallengeRecord {
            rollup_height,
            challenger_id: challenger_id.trim().to_string(),
            slashed_collator_id: bad_author,
            disputed_state_root_hex: bad_root,
            expected_state_root_hex: exp_norm,
            evidence_hex: evidence_hex.trim().to_string(),
            rolled_back_blocks: dropped.len(),
            l1_height: current_l1_height,
            slash_tx_hash: None,
        };
        rec.challenges.push(chal.clone());
        Ok(chal)
    }

    /// Gracefully unbond an active, unslashed collator once none of its blocks remain pending.
    /// Returns the pre-clear `CollatorEntry` so `pd` can refund any locked `UM` escrow note.
    pub fn unbond_collator(
        &mut self,
        rollup_id: &str,
        collator_id: &str,
    ) -> Result<CollatorEntry, VocRollupError> {
        let rec = self
            .rollups
            .get_mut(rollup_id.trim())
            .ok_or_else(|| VocRollupError::NotFound(rollup_id.to_string()))?;
        let active_cnt = rec.active_collators().len();
        let idx = rec
            .collators
            .iter()
            .position(|c| c.collator_id == collator_id.trim())
            .ok_or_else(|| VocRollupError::UnknownCollator(collator_id.to_string()))?;
        if rec.collators[idx].slashed {
            return Err(VocRollupError::AlreadySlashed(collator_id.to_string()));
        }
        if !rec.collators[idx].active {
            return Err(VocRollupError::UnknownCollator(collator_id.to_string()));
        }
        if active_cnt <= 1 {
            return Err(VocRollupError::Invalid("cannot unbond last active collator"));
        }
        if rec
            .pending_blocks
            .iter()
            .any(|b| b.collator_id == collator_id.trim())
        {
            return Err(VocRollupError::PendingBlocksUnfinalized(
                collator_id.to_string(),
            ));
        }
        let snapshot = rec.collators[idx].clone();
        rec.collators[idx].active = false;
        rec.collators[idx].bond_micro = 0;
        rec.collators[idx].bond_note_hex = None;
        rec.collators[idx].bond_position = None;
        Ok(snapshot)
    }

    /// Extract a slashed collator's locked `UM` escrow note exactly once so it can be swept
    /// on-chain (prevents double-refund or double-slash).
    pub fn take_slashed_bond_escrow(
        &mut self,
        rollup_id: &str,
        collator_id: &str,
    ) -> Option<(String, u64, String)> {
        let rec = self.rollups.get_mut(rollup_id.trim())?;
        let col = rec
            .collators
            .iter_mut()
            .find(|c| c.collator_id == collator_id.trim() && c.slashed)?;
        let note_hex = col.bond_note_hex.take()?;
        let pos = col.bond_position.take()?;
        Some((note_hex, pos, rec.treasury_pq_addr.clone()))
    }

    pub fn set_last_equivocation_slash_tx(&mut self, rollup_id: &str, tx_hash: String) {
        if let Some(rec) = self.rollups.get_mut(rollup_id.trim()) {
            if let Some(last) = rec.equivocation_slashes.last_mut() {
                last.slash_tx_hash = Some(tx_hash);
            }
        }
    }

    pub fn set_last_challenge_slash_tx(&mut self, rollup_id: &str, tx_hash: String) {
        if let Some(rec) = self.rollups.get_mut(rollup_id.trim()) {
            if let Some(last) = rec.challenges.last_mut() {
                last.slash_tx_hash = Some(tx_hash);
            }
        }
    }

    pub fn upgrade_program(
        &mut self,
        rollup_id: &str,
        new_program_id_hex: &str,
    ) -> Result<VocRollupRecord, VocRollupError> {
        let rec = self
            .rollups
            .get_mut(rollup_id.trim())
            .ok_or_else(|| VocRollupError::NotFound(rollup_id.to_string()))?;
        if !is_hex32(new_program_id_hex) {
            return Err(VocRollupError::Invalid("new_program_id_hex must be 32-byte hex"));
        }
        rec.program_id_hex = new_program_id_hex.trim().to_ascii_lowercase();
        Ok(rec.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_collator(id: &str, seed_byte: u8, entity_id: u32, bond: u64) -> (CollatorEntry, CollatorWotsKeypair) {
        let kp = CollatorWotsKeypair::derive(&[seed_byte; 32], entity_id, 0);
        let entry = CollatorEntry {
            collator_id: id.to_string(),
            entity_id,
            wots_epoch: 0,
            wots_root_hex: kp.root_hex(),
            pq_payout_addr: format!("penumbra2_{id}"),
            bond_micro: bond,
            active: true,
            slashed: false,
            blocks_authored: 0,
            bond_note_hex: None,
            bond_position: None,
            bond_tx_hash: None,
        };
        (entry, kp)
    }

    fn sign_input(
        rollup_id: &str,
        h: u64,
        l1_h: u64,
        prev: &str,
        next: &str,
        da: &str,
        prog: &str,
        col_id: &str,
        deltas: Vec<SettlementDelta>,
        kp: &CollatorWotsKeypair,
        slot: u32,
        zk: bool,
    ) -> SubmitRollupBlockInput {
        sign_input_gov(rollup_id, h, l1_h, prev, next, da, prog, col_id, deltas, kp, slot, zk, None, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_input_gov(
        rollup_id: &str,
        h: u64,
        l1_h: u64,
        prev: &str,
        next: &str,
        da: &str,
        prog: &str,
        col_id: &str,
        deltas: Vec<SettlementDelta>,
        kp: &CollatorWotsKeypair,
        slot: u32,
        zk: bool,
        next_program_id_hex: Option<String>,
        next_collators: Option<Vec<CollatorEntry>>,
    ) -> SubmitRollupBlockInput {
        let hh = compute_rollup_header_hash(
            rollup_id,
            h,
            l1_h,
            prev,
            next,
            da,
            prog,
            col_id,
            &deltas,
            next_program_id_hex.as_deref(),
            next_collators.as_deref(),
        );
        let sig = kp.sign_header(slot, &hh).unwrap();
        SubmitRollupBlockInput {
            rollup_id: rollup_id.to_string(),
            rollup_height: h,
            l1_height: l1_h,
            prev_state_root_hex: prev.to_string(),
            new_state_root_hex: next.to_string(),
            da_blob_hash_hex: da.to_string(),
            program_id_hex: prog.to_string(),
            collator_id: col_id.to_string(),
            settlement_deltas: deltas,
            sig,
            zk_proof_verified: zk,
            zk_proof_mode: zk.then(|| "test-verified".to_string()),
            zk_proof_bytes: zk.then_some(12345),
            next_program_id_hex,
            next_collators,
        }
    }

    #[test]
    fn aura_rotation_fallback_and_pq_wots_sig_verification() {
        let (c0, kp0) = mk_collator("col-0", 0x10, 1, 10_000_000);
        let (c1, kp1) = mk_collator("col-1", 0x11, 2, 10_000_000);
        let (c2, kp2) = mk_collator("col-2", 0x12, 3, 10_000_000);
        let prog = hex::encode([0xAAu8; 32]);
        let gen = hex::encode([0x00u8; 32]);
        let s1 = hex::encode([0x01u8; 32]);
        let s2 = hex::encode([0x02u8; 32]);
        let da = hex::encode([0xDDu8; 32]);

        let mut store = VocRollupStore::default();
        store
            .register_rollup(RegisterRollupInput {
                rollup_id: "stitches-rsi".into(),
                slug: "stitches".into(),
                voc_token_id: "STITCH".into(),
                program_id_hex: prog.clone(),
                genesis_state_root_hex: gen.clone(),
                challenge_window_blocks: 5,
                min_collator_bond_micro: 5_000_000,
                treasury_escrow_cap_micro: 100_000_000,
                treasury_pq_addr: "penumbra2_treasury".into(),
                zk_required: false,
                initial_collators: vec![c0, c1, c2],
                l1_height: 99,
            })
            .unwrap();

        // L1 height 100 -> 100 % 3 == 1 (col-1 primary). col-0 MUST be rejected.
        let wrong = sign_input("stitches-rsi", 1, 100, &gen, &s1, &da, &prog, "col-0", vec![], &kp0, 0, false);
        assert!(matches!(store.submit_block(wrong), Err(VocRollupError::WrongSlotLeader { .. })));

        // Valid block 1 authored by col-1 at l1_height 100
        let ok1 = sign_input("stitches-rsi", 1, 100, &gen, &s1, &da, &prog, "col-1", vec![], &kp1, 0, false);
        store.submit_block(ok1).unwrap();

        // Forged WOTS signature rejected
        let mut forged = sign_input("stitches-rsi", 2, 101, &s1, &s2, &da, &prog, "col-2", vec![], &kp2, 1, false);
        forged.new_state_root_hex = hex::encode([0x99u8; 32]);
        assert!(matches!(store.submit_block(forged), Err(VocRollupError::InvalidSignature)));

        // Fallback allowed after missed L1 slot: at l1_height 103 (> 100 + 1), primary=col-1, fallback=col-2
        let fb = sign_input("stitches-rsi", 2, 103, &s1, &s2, &da, &prog, "col-2", vec![], &kp2, 1, false);
        store.submit_block(fb).unwrap();

        assert_eq!(store.finalize_due_blocks(108), 2);
        assert_eq!(store.rollups["stitches-rsi"].finalized_height, 2);
    }

    #[test]
    fn equivocation_slashes_collator_and_blast_radius_caps_treasury() {
        let (c0, kp0) = mk_collator("col-0", 0x20, 10, 10_000_000);
        let (c1, kp1) = mk_collator("col-1", 0x21, 11, 10_000_000);
        let prog = hex::encode([0xBBu8; 32]);
        let gen = hex::encode([0x00u8; 32]);
        let s1 = hex::encode([0x01u8; 32]);
        let s1_alt = hex::encode([0x02u8; 32]);
        let da = hex::encode([0xEEu8; 32]);

        let mut store = VocRollupStore::default();
        store
            .register_rollup(RegisterRollupInput {
                rollup_id: "compute-dao".into(),
                slug: "compute".into(),
                voc_token_id: "CMP".into(),
                program_id_hex: prog.clone(),
                genesis_state_root_hex: gen.clone(),
                challenge_window_blocks: 10,
                min_collator_bond_micro: 5_000_000,
                treasury_escrow_cap_micro: 50_000_000,
                treasury_pq_addr: "penumbra2_treasury".into(),
                zk_required: false,
                initial_collators: vec![c0, c1],
                l1_height: 99,
            })
            .unwrap();

        // Blast-radius exceeded (60M > 50M cap) rejected before committing
        let too_big = vec![SettlementDelta {
            recipient_pq_addr: "penumbra2_user".into(),
            denom: "USDC".into(),
            amount_micro: 60_000_000,
            memo: "drain".into(),
        }];
        let bad_cap = sign_input("compute-dao", 1, 100, &gen, &s1, &da, &prog, "col-0", too_big, &kp0, 0, true);
        assert!(matches!(store.submit_block(bad_cap), Err(VocRollupError::BlastRadiusExceeded { .. })));

        // Submit valid block 1 by col-0
        let ok = sign_input("compute-dao", 1, 100, &gen, &s1, &da, &prog, "col-0", vec![], &kp0, 0, false);
        store.submit_block(ok).unwrap();

        // Double-sign height 1 with different state root -> objective equivocation slash!
        let eqv = sign_input("compute-dao", 1, 100, &gen, &s1_alt, &da, &prog, "col-0", vec![], &kp0, 1, false);
        assert!(matches!(store.submit_block(eqv), Err(VocRollupError::EquivocationSlashed { .. })));
        assert!(store.rollups["compute-dao"].collators[0].slashed);
        assert_eq!(store.rollups["compute-dao"].treasury_escrow_cap_micro, 60_000_000);

        // Remaining active collator col-1 can still advance cleanly.
        // Because block 1 was optimistic (unfinalized), block 2 cannot leapfrog it silently.
        let ok2 = sign_input("compute-dao", 2, 101, &s1, &s1_alt, &da, &prog, "col-1", vec![], &kp1, 0, true);
        store.submit_block(ok2).unwrap();
        assert_eq!(store.rollups["compute-dao"].finalized_height, 0);
        assert_eq!(store.finalize_due_blocks(111), 2);
        assert_eq!(store.rollups["compute-dao"].finalized_height, 2);
    }

    #[test]
    fn optimistic_challenge_rolls_back_and_program_upgrade_works() {
        let (c0, kp0) = mk_collator("col-0", 0x30, 20, 10_000_000);
        let prog_v1 = hex::encode([0x11u8; 32]);
        let prog_v2 = hex::encode([0x22u8; 32]);
        let gen = hex::encode([0x00u8; 32]);
        let bad_s1 = hex::encode([0xF1u8; 32]);
        let good_s1 = hex::encode([0xA1u8; 32]);
        let da = hex::encode([0xCCu8; 32]);

        let mut store = VocRollupStore::default();
        store
            .register_rollup(RegisterRollupInput {
                rollup_id: "rsi-guild".into(),
                slug: "rsi".into(),
                voc_token_id: "RSI".into(),
                program_id_hex: prog_v1.clone(),
                genesis_state_root_hex: gen.clone(),
                challenge_window_blocks: 10,
                min_collator_bond_micro: 5_000_000,
                treasury_escrow_cap_micro: 50_000_000,
                treasury_pq_addr: "penumbra2_treasury".into(),
                zk_required: false,
                initial_collators: vec![c0],
                l1_height: 99,
            })
            .unwrap();

        let deltas = vec![SettlementDelta {
            recipient_pq_addr: "penumbra2_bad".into(),
            denom: "USDC".into(),
            amount_micro: 12_000_000,
            memo: "fraud".into(),
        }];
        let bad = sign_input("rsi-guild", 1, 100, &gen, &bad_s1, &da, &prog_v1, "col-0", deltas, &kp0, 0, false);
        store.submit_block(bad).unwrap();
        assert_eq!(store.rollups["rsi-guild"].treasury_pending_micro, 12_000_000);

        let chal = store
            .challenge_block("rsi-guild", 1, "watcher-1", &good_s1, "deadbeef", 105)
            .unwrap();
        assert_eq!(chal.rolled_back_blocks, 1);
        assert_eq!(store.rollups["rsi-guild"].rollup_height, 0);
        assert_eq!(store.rollups["rsi-guild"].state_root_hex, gen);
        assert_eq!(store.rollups["rsi-guild"].treasury_pending_micro, 0);
        assert!(store.rollups["rsi-guild"].collators[0].slashed);

        // RSI champion program upgrade
        store.upgrade_program("rsi-guild", &prog_v2).unwrap();
        assert_eq!(store.rollups["rsi-guild"].program_id_hex, prog_v2);
    }

    #[test]
    fn sovereign_governance_outputs_activate_only_on_finalization_and_rollback_on_challenge() {
        let (c0, kp0) = mk_collator("col-0", 0x40, 30, 10_000_000);
        let (c1, kp1) = mk_collator("col-1", 0x41, 31, 10_000_000);
        let (c2, _kp2) = mk_collator("col-2", 0x42, 32, 10_000_000);
        let prog_v1 = hex::encode([0x11u8; 32]);
        let prog_v2 = hex::encode([0x99u8; 32]);
        let gen = hex::encode([0x00u8; 32]);
        let s1 = hex::encode([0x01u8; 32]);
        let s2 = hex::encode([0x02u8; 32]);
        let da = hex::encode([0x55u8; 32]);

        let mut store = VocRollupStore::default();
        store
            .register_rollup(RegisterRollupInput {
                rollup_id: "sov-rsi".into(),
                slug: "sov".into(),
                voc_token_id: "STITCH".into(),
                program_id_hex: prog_v1.clone(),
                genesis_state_root_hex: gen.clone(),
                challenge_window_blocks: 5,
                min_collator_bond_micro: 5_000_000,
                treasury_escrow_cap_micro: 100_000_000,
                treasury_pq_addr: "penumbra2_treasury".into(),
                zk_required: false,
                initial_collators: vec![c0.clone(), c1.clone()],
                l1_height: 99,
            })
            .unwrap();

        // Block 1 proposes self-sovereign upgrade to prog_v2 + rotated collator set [c1, c2]
        // At L1 height 100, 100 % 2 == 0 -> col-0 is primary.
        let gov_blk = sign_input_gov(
            "sov-rsi",
            1,
            100,
            &gen,
            &s1,
            &da,
            &prog_v1,
            "col-0",
            vec![],
            &kp0,
            0,
            false,
            Some(prog_v2.clone()),
            Some(vec![c1.clone(), c2.clone()]),
        );
        store.submit_block(gov_blk).unwrap();

        // MUST NOT activate while block 1 is still pending!
        assert_eq!(store.rollups["sov-rsi"].program_id_hex, prog_v1);
        assert_eq!(store.rollups["sov-rsi"].collators.len(), 2);
        assert_eq!(store.rollups["sov-rsi"].collators[0].collator_id, "col-0");

        // Challenging pending block 1 discards proposed governance transition cleanly.
        store
            .challenge_block("sov-rsi", 1, "watcher", &s2, "bad-gov", 102)
            .unwrap();
        assert_eq!(store.rollups["sov-rsi"].program_id_hex, prog_v1);
        assert_eq!(store.rollups["sov-rsi"].collators[0].collator_id, "col-0");
        assert!(store.rollups["sov-rsi"].collators[0].slashed);

        // Only col-1 remains active; submit valid governance transition and finalize past window.
        let ok_gov = sign_input_gov(
            "sov-rsi",
            1,
            103,
            &gen,
            &s2,
            &da,
            &prog_v1,
            "col-1",
            vec![],
            &kp1,
            0,
            false,
            Some(prog_v2.clone()),
            Some(vec![c1, c2]),
        );
        store.submit_block(ok_gov).unwrap();
        // Still inactive before finalize_at_l1_height (108)
        assert_eq!(store.rollups["sov-rsi"].program_id_hex, prog_v1);

        // Finalize at L1 height 108 -> BOTH program_id and collator set rotate automatically!
        assert_eq!(store.finalize_due_blocks(108), 1);
        assert_eq!(store.rollups["sov-rsi"].program_id_hex, prog_v2);
        let ids: Vec<&str> = store.rollups["sov-rsi"]
            .collators
            .iter()
            .map(|c| c.collator_id.as_str())
            .collect();
        assert_eq!(ids, vec!["col-1", "col-2"]);
    }

    #[test]
    fn collator_unbond_blocked_while_pending_and_allowed_after_finalization() {
        let (mut c0, kp0) = mk_collator("col-0", 0x50, 40, 10_000_000);
        c0.bond_note_hex = Some("deadbeef".into());
        c0.bond_position = Some(42);
        let (c1, _kp1) = mk_collator("col-1", 0x51, 41, 10_000_000);
        let prog = hex::encode([0x11u8; 32]);
        let gen = hex::encode([0x00u8; 32]);
        let s1 = hex::encode([0x01u8; 32]);
        let da = hex::encode([0x22u8; 32]);

        let mut store = VocRollupStore::default();
        store
            .register_rollup(RegisterRollupInput {
                rollup_id: "unbond-test".into(),
                slug: "unbond".into(),
                voc_token_id: "UB".into(),
                program_id_hex: prog.clone(),
                genesis_state_root_hex: gen.clone(),
                challenge_window_blocks: 5,
                min_collator_bond_micro: 5_000_000,
                treasury_escrow_cap_micro: 100_000_000,
                treasury_pq_addr: "penumbra2_treasury".into(),
                zk_required: false,
                initial_collators: vec![c0, c1],
                l1_height: 99,
            })
            .unwrap();

        // L1 height 100 -> 100 % 2 == 0 -> col-0 authors pending block #1
        let b1 = sign_input("unbond-test", 1, 100, &gen, &s1, &da, &prog, "col-0", vec![], &kp0, 0, false);
        store.submit_block(b1).unwrap();

        // Unbonding while block #1 is still pending MUST fail!
        assert!(matches!(
            store.unbond_collator("unbond-test", "col-0"),
            Err(VocRollupError::PendingBlocksUnfinalized(_))
        ));

        // After finalization, col-0 unbonds cleanly and returns locked bond escrow info.
        assert_eq!(store.finalize_due_blocks(105), 1);
        let refunded = store.unbond_collator("unbond-test", "col-0").unwrap();
        assert_eq!(refunded.bond_position, Some(42));
        assert_eq!(refunded.bond_note_hex.as_deref(), Some("deadbeef"));

        // Cannot unbond the last remaining active collator.
        assert!(matches!(
            store.unbond_collator("unbond-test", "col-1"),
            Err(VocRollupError::Invalid(_))
        ));
    }

    #[test]
    fn empty_voc_token_id_rejected_and_rotation_preserves_escrowed_bond() {
        let (c0, kp0) = mk_collator("col-0", 0x60, 50, 10_000_000);
        let (mut c1, _kp1) = mk_collator("col-1", 0x61, 51, 10_000_000);
        c1.bond_note_hex = Some("cafebabe".into());
        c1.bond_position = Some(77);
        c1.bond_tx_hash = Some("0xtx77".into());
        let (c2, _kp2) = mk_collator("col-2", 0x62, 52, 10_000_000);
        let prog = hex::encode([0x11u8; 32]);
        let gen = hex::encode([0x00u8; 32]);
        let s1 = hex::encode([0x01u8; 32]);
        let da = hex::encode([0x22u8; 32]);

        let mut store = VocRollupStore::default();
        let bad = store.register_rollup(RegisterRollupInput {
            rollup_id: "no-voc".into(),
            slug: "no-voc".into(),
            voc_token_id: "   ".into(),
            program_id_hex: prog.clone(),
            genesis_state_root_hex: gen.clone(),
            challenge_window_blocks: 5,
            min_collator_bond_micro: 5_000_000,
            treasury_escrow_cap_micro: 100_000_000,
            treasury_pq_addr: "penumbra2_treasury".into(),
            zk_required: false,
            initial_collators: vec![c0.clone()],
            l1_height: 99,
        });
        assert!(matches!(bad, Err(VocRollupError::Invalid("voc_token_id is required"))));

        store
            .register_rollup(RegisterRollupInput {
                rollup_id: "bond-keep".into(),
                slug: "bond-keep".into(),
                voc_token_id: "STITCH".into(),
                program_id_hex: prog.clone(),
                genesis_state_root_hex: gen.clone(),
                challenge_window_blocks: 5,
                min_collator_bond_micro: 5_000_000,
                treasury_escrow_cap_micro: 100_000_000,
                treasury_pq_addr: "penumbra2_treasury".into(),
                zk_required: false,
                initial_collators: vec![c0, c1.clone()],
                l1_height: 99,
            })
            .unwrap();

        // Next collator entry for col-1 omits bond metadata -> must be preserved on finalization.
        let mut c1_next = c1;
        c1_next.bond_note_hex = None;
        c1_next.bond_position = None;
        c1_next.bond_tx_hash = None;

        let blk = sign_input_gov(
            "bond-keep",
            1,
            100,
            &gen,
            &s1,
            &da,
            &prog,
            "col-0",
            vec![],
            &kp0,
            0,
            false,
            None,
            Some(vec![c1_next, c2]),
        );
        store.submit_block(blk).unwrap();
        assert_eq!(store.finalize_due_blocks(105), 1);

        let kept = store.rollups["bond-keep"]
            .collators
            .iter()
            .find(|c| c.collator_id == "col-1")
            .unwrap();
        assert_eq!(kept.bond_note_hex.as_deref(), Some("cafebabe"));
        assert_eq!(kept.bond_position, Some(77));
        assert_eq!(kept.bond_tx_hash.as_deref(), Some("0xtx77"));
    }

    #[test]
    fn zk_required_rejects_unproved_and_finalizes_verified_instantly() {
        let (c0, kp0) = mk_collator("col-0", 0x70, 70, 10_000_000);
        let prog = hex::encode([0xAAu8; 32]);
        let gen = hex::encode([0x00u8; 32]);
        let s1 = hex::encode([0x01u8; 32]);
        let da = hex::encode([0xDDu8; 32]);

        let mut store = VocRollupStore::default();
        store
            .register_rollup(RegisterRollupInput {
                rollup_id: "zk-only".into(),
                slug: "zk-only".into(),
                voc_token_id: "ZK".into(),
                program_id_hex: prog.clone(),
                genesis_state_root_hex: gen.clone(),
                challenge_window_blocks: 6,
                min_collator_bond_micro: 5_000_000,
                treasury_escrow_cap_micro: 100_000_000,
                treasury_pq_addr: "penumbra2_treasury".into(),
                zk_required: true,
                initial_collators: vec![c0],
                l1_height: 99,
            })
            .unwrap();

        let unproved = sign_input("zk-only", 1, 100, &gen, &s1, &da, &prog, "col-0", vec![], &kp0, 0, false);
        assert!(matches!(
            store.submit_block(unproved),
            Err(VocRollupError::Invalid("rollup requires a verified Ligerito-VM ZK proof for every block"))
        ));

        let proved = sign_input("zk-only", 1, 100, &gen, &s1, &da, &prog, "col-0", vec![], &kp0, 0, true);
        let hdr = store.submit_block(proved).unwrap();
        assert!(hdr.finalized);
        assert!(hdr.zk_proof_verified);
        assert!(store.rollups["zk-only"].pending_blocks.is_empty());
        assert_eq!(store.rollups["zk-only"].finalized_height, 1);
    }
}
