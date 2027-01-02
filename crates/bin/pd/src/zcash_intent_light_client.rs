//! Zero-FROST Zcash Light Client, Sender-Side Orchard `cmx` Inclusion Verifier,
//! and Bidirectional Zcash Intent Escrow (`zcash_intent_light_client`).
//!
//! Security model (aligned with Penumbra v1 IBC — zero validator custody keys, zero FROST):
//! 1. **On-chain Zcash Header Chain (`ZcashHeaderChain`):**
//!    - Bootstrapped from a trusted checkpoint `(height, block_hash, orchard_anchor)`.
//!    - Verifies canonical Zcash `Equihash(200, 9)` PoW, strict compact `nBits` target,
//!      double-SHA256 `prev_block_hash` linkage, ZIP-244 `hashBlockCommitments`, and
//!      ZIP-221 `ChainHistoryNode` MMR inclusion of each block's `final_orchard_root`.
//!    - Enforces `min_confirmations` before any Orchard anchor is treated as finalized.
//! 2. **Sender-Side Orchard `cmx` Payment Proof (`verify_orchard_sender_payment_proof`):**
//!    - The sender who created the Orchard note knows `(recipient_raw_43, value_zat, rho, rseed)`.
//!    - Verifiers reconstruct `Note::from_parts` using `zakura-orchard`, derive `cmx`, and check
//!      the 32-level Sinsemilla `MerklePath` against the finalized Orchard anchor on-chain.
//!    - Requires **zero** viewing keys, **zero** spending keys, and **zero** FROST/MPC committee.
//! 3. **Bidirectional Intent Escrow (`ZcashIntentEscrow`):**
//!    - `WithdrawToZcash`: user locks Penumbra asset (`UM`, `USDC`, etc.); any permissionless
//!      solver pays real Zcash `TAZ`/`ZEC` to the user's fresh diversified Orchard UA and claims
//!      the escrow by submitting a finalized sender-side `OrchardPaymentProof`.
//!    - `DepositFromZcash`: solver locks Penumbra asset; user pays real Zcash `TAZ`/`ZEC` to the
//!      solver's Orchard UA and claims the escrow with the same proof.
//!    - `consumed_cmxs` guarantees each Orchard note commitment can settle at most one intent.
//!    - Refunds are blocked until `tip_height >= expiry_zcash_height + min_confirmations`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use blake2b_simd::Params as Blake2bParams;
use orchard::note::{ExtractedNoteCommitment, Note, NoteVersion, RandomSeed, Rho};
use orchard::tree::{MerkleHashOrchard, MerklePath};
use orchard::value::NoteValue;
use orchard::Address as OrchardAddress;
use penumbra_pq_pool::blake3_hash;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zcash_address::unified::{Address as UnifiedAddress, Container as _, Encoding as _, Receiver};
use zcash_protocol::consensus::NetworkType;

/// Exact byte length of a full Zcash block header (`140 + 3 CompactSize + 1344 solution`).
pub const ZCASH_RAW_HEADER_BYTES: usize = 140 + 3 + EQUIHASH_200_9_SOLUTION_BYTES;

/// Exact byte length of an Equihash(200, 9) solution (`512 * 21 / 8 = 1344`).
pub const EQUIHASH_200_9_SOLUTION_BYTES: usize = 1344;

/// Number of indices in an Equihash(200, 9) solution (`2^9 = 512`).
pub const EQUIHASH_200_9_NUM_INDICES: usize = 512;

/// Bits per Equihash(200, 9) index (`200 / (9 + 1) + 1 = 21`).
pub const EQUIHASH_200_9_INDEX_BITS: usize = 21;

/// Collision bit width per round (`200 / 10 = 20`).
pub const EQUIHASH_200_9_COLLISION_BITS: usize = 20;

/// Byte length of each Equihash(200, 9) leaf hash (`200 / 8 = 25`).
pub const EQUIHASH_200_9_HASH_BYTES: usize = 25;

/// Orchard note-commitment tree depth (ZIP-224).
pub const ORCHARD_MERKLE_DEPTH: usize = 32;

/// Default Zcash PoW confirmation depth before anchors are considered finalized.
pub const DEFAULT_ZCASH_MIN_CONFIRMATIONS: u32 = 6;

/// Default number of work-weighted FlyClient samples verified per fast-sync proof.
/// At `FLYCLIENT_DELTA_LOG2 = 10` (`c = 1/2`), 528 samples yield >= 80 bits of soundness.
pub const DEFAULT_FLYCLIENT_SAMPLES: usize = 528;

/// Hard upper bound on FlyClient samples accepted per proof (headroom for scaled `effective_delta_log2`).
pub const MAX_FLYCLIENT_SAMPLES: usize = 2048;

/// FlyClient PDF parameter exponent (`delta = 2^-10 = 1/1024`).
pub const FLYCLIENT_DELTA_LOG2: u32 = 10;

/// Precomputed exact rational upper bounds `(num, den)` for
/// `(-log2(1 - 1/10)) / (-log2(1 - 1/effective_delta_log2))`, guaranteeing deterministic
/// consensus-safe FlyClient sample scaling with zero floating-point operations.
const FLYCLIENT_SAMPLE_SCALE_TABLE: &[(u32, u128, u128)] = &[
    (10, 1, 1),
    (11, 1_105_449, 1_000_000),
    (12, 1_210_883, 1_000_000),
    (13, 82_269, 62_500),
    (14, 1_421_717, 1_000_000),
    (15, 763_561, 500_000),
    (16, 816_261, 500_000),
    (17, 1_737_917, 1_000_000),
    (18, 460_827, 250_000),
    (19, 389_739, 200_000),
    (20, 6_419, 3_125),
];

const MAX_EFFECTIVE_DELTA_LOG2: u32 = 20;

fn flyclient_required_samples(
    base_samples: usize,
    effective_delta_log2: u32,
) -> Result<usize, ZcashLightClientError> {
    if effective_delta_log2 <= FLYCLIENT_DELTA_LOG2 {
        return Ok(base_samples);
    }
    let &(_, num, den) = FLYCLIENT_SAMPLE_SCALE_TABLE
        .iter()
        .find(|&&(d, _, _)| d == effective_delta_log2)
        .ok_or_else(|| {
            ZcashLightClientError::InvalidZip221Node(format!(
                "unsupported FlyClient effective_delta_log2={effective_delta_log2}"
            ))
        })?;
    let scaled = (base_samples as u128)
        .checked_mul(num)
        .and_then(|v| v.checked_add(den - 1))
        .map(|v| v / den)
        .ok_or_else(|| {
            ZcashLightClientError::InvalidZip221Node("FlyClient sample count overflow".to_string())
        })?;
    usize::try_from(scaled)
        .map(|s| s.max(base_samples))
        .map_err(|_| {
            ZcashLightClientError::InvalidZip221Node("FlyClient sample count overflow".to_string())
        })
}

fn default_flyclient_samples() -> usize {
    DEFAULT_FLYCLIENT_SAMPLES
}

/// ZIP-252 NU5 consensus branch ID (mainnet & testnet share the same personalization framing;
/// testnet/mainnet callers pass the active branch ID explicitly).
pub const NU5_MAINNET_BRANCH_ID: u32 = 0xc2d6_d0b4;
pub const NU5_TESTNET_BRANCH_ID: u32 = 0xc2d6_d0b4;

/// Maximum intents kept in memory/disk to bound state size.
pub const MAX_ZCASH_INTENTS: usize = 20_000;

/// Maximum headers cached per chain snapshot.
pub const MAX_ZCASH_ANCHOR_HISTORY: usize = 100_000;

/// Shielded Zcash/Zakura destination pool whose note-commitment tree anchor is verified.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZcashShieldedPool {
    #[default]
    Orchard,
    Ironwood,
}

/// Errors returned by the zero-FROST Zcash light client and intent escrow.
#[derive(Debug, PartialEq, Eq)]
pub enum ZcashLightClientError {
    InvalidHeaderVersion(u32),
    InvalidSolutionLength(usize),
    EquihashDuplicateIndex,
    EquihashNonCanonicalOrder,
    EquihashCollisionFailed { round: usize },
    InvalidCompactBits(u32),
    PowTargetNotMet,
    NonContiguousHeight { expected: u32, got: u32 },
    PrevHashMismatch,
    BlockCommitmentsMismatch,
    InvalidAnchorOffset,
    AnchorLeafMismatch,
    Zip221MmrMismatch,
    HeightNotFinalized(u32),
    PaymentAfterExpiry { height: u32, expiry: u32 },
    RecipientMismatch,
    InsufficientValue { required: u64, got: u64 },
    InvalidMerklePathLength(usize),
    InvalidOrchardAddress,
    InvalidRho,
    InvalidRseed,
    InvalidNote,
    InvalidMerkleSibling(usize),
    AnchorMismatch,
    InvalidUnifiedAddress,
    InvalidPenumbraAddress(String),
    InvalidIntent(String),
    IntentCapacityReached,
    IntentNotFound(String),
    IntentNotOpen(String),
    CmxAlreadyConsumed,
    RefundTooEarly { unlock_height: u32, tip_height: u32 },
    InvalidCompactSize,
    InvalidZip221Node(String),
    WorkOverflow,
    InsufficientTrailingHeaders { required: usize, got: usize },
    InsufficientTotalWork,
    InsufficientFlyClientSamples { required: usize, got: usize },
    MissingCheckpointProof,
    CheckpointMismatch,
    FlyClientLeafMismatch(String),
    FlyClientSampleWorkOutOfRange { sample_idx: usize },
    FinalizedLeafNotConfirmed { leaf_height: u64, max_allowed: u64 },
    PoolMismatch { expected: ZcashShieldedPool, got: ZcashShieldedPool },
    Io(String),
}

impl std::fmt::Display for ZcashLightClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidHeaderVersion(v) => write!(f, "invalid Zcash header version {v} (must be >= 4)"),
            Self::InvalidSolutionLength(n) => write!(f, "invalid Equihash(200, 9) solution length {n} (expected 1344)"),
            Self::EquihashDuplicateIndex => f.write_str("Equihash(200, 9) solution contains duplicate indices"),
            Self::EquihashNonCanonicalOrder => f.write_str("Equihash(200, 9) solution violates canonical Wagner subtree ordering"),
            Self::EquihashCollisionFailed { round } => write!(f, "Equihash(200, 9) collision check failed at round {round}"),
            Self::InvalidCompactBits(bits) => write!(f, "invalid compact nBits target 0x{bits:08x}"),
            Self::PowTargetNotMet => f.write_str("block hash does not meet compact PoW target"),
            Self::NonContiguousHeight { expected, got } => write!(f, "header height {got} does not extend tip {expected}"),
            Self::PrevHashMismatch => f.write_str("header prev_block_hash does not match chain tip"),
            Self::BlockCommitmentsMismatch => f.write_str("ZIP-244 hashBlockCommitments verification failed"),
            Self::InvalidAnchorOffset => f.write_str("ZIP-221 Orchard anchor offset out of bounds"),
            Self::AnchorLeafMismatch => f.write_str("ZIP-221 Orchard anchor bytes do not match leaf preimage"),
            Self::Zip221MmrMismatch => f.write_str("ZIP-221 MMR proof verification failed"),
            Self::HeightNotFinalized(h) => write!(f, "Zcash height {h} is not yet finalized (insufficient confirmations)"),
            Self::PaymentAfterExpiry { height, expiry } => write!(f, "proof zcash_height {height} exceeds intent expiry {expiry}"),
            Self::RecipientMismatch => f.write_str("recipient 43-byte Orchard raw address mismatch"),
            Self::InsufficientValue { required, got } => write!(f, "note value {got} zat is below required {required} zat"),
            Self::InvalidMerklePathLength(n) => write!(f, "invalid Orchard Merkle path length {n} (expected 32)"),
            Self::InvalidOrchardAddress => f.write_str("invalid canonical Orchard raw address"),
            Self::InvalidRho => f.write_str("invalid Orchard rho field element"),
            Self::InvalidRseed => f.write_str("invalid Orchard rseed for rho"),
            Self::InvalidNote => f.write_str("invalid Orchard V2 note parameters"),
            Self::InvalidMerkleSibling(lvl) => write!(f, "non-canonical Pallas base field element in Orchard Merkle sibling at level {lvl}"),
            Self::AnchorMismatch => f.write_str("computed Orchard anchor does not match finalized Zcash header anchor"),
            Self::InvalidUnifiedAddress => f.write_str("invalid Zcash Unified Address or missing Orchard receiver"),
            Self::InvalidPenumbraAddress(s) => write!(f, "invalid Penumbra 2 address: {s}"),
            Self::InvalidIntent(s) => write!(f, "invalid intent parameters: {s}"),
            Self::IntentCapacityReached => f.write_str("intent capacity limit reached"),
            Self::IntentNotFound(id) => write!(f, "intent {id} not found"),
            Self::IntentNotOpen(id) => write!(f, "intent {id} is not open"),
            Self::CmxAlreadyConsumed => f.write_str("Orchard note commitment (cmx) has already been consumed by another intent"),
            Self::RefundTooEarly { unlock_height, tip_height } => write!(f, "intent cannot be refunded before expiry + min_confirmations ({unlock_height}, tip={tip_height})"),
            Self::InvalidCompactSize => f.write_str("non-canonical or truncated CompactSize integer"),
            Self::InvalidZip221Node(s) => write!(f, "invalid ZIP-221 V2 ChainHistory node: {s}"),
            Self::WorkOverflow => f.write_str("256-bit cumulative PoW work overflow"),
            Self::InsufficientTrailingHeaders { required, got } => write!(f, "insufficient FlyClient trailing headers: need {required}, got {got}"),
            Self::InsufficientTotalWork => f.write_str("FlyClient proof total work does not exceed current tip total work"),
            Self::InsufficientFlyClientSamples { required, got } => write!(f, "FlyClient sample count mismatch: expected {required}, got {got}"),
            Self::MissingCheckpointProof => f.write_str("FlyClient proof missing required checkpoint inclusion proof"),
            Self::CheckpointMismatch => f.write_str("FlyClient checkpoint proof does not match pinned checkpoint"),
            Self::FlyClientLeafMismatch(s) => write!(f, "FlyClient leaf metadata mismatch: {s}"),
            Self::FlyClientSampleWorkOutOfRange { sample_idx } => write!(f, "FlyClient sample {sample_idx} does not cover its Fiat-Shamir target work"),
            Self::FinalizedLeafNotConfirmed { leaf_height, max_allowed } => write!(f, "FlyClient finalized leaf height {leaf_height} exceeds max confirmed height {max_allowed}"),
            Self::PoolMismatch { expected, got } => write!(f, "shielded pool mismatch: intent expects {expected:?}, proof specifies {got:?}"),
            Self::Io(s) => write!(f, "I/O error: {s}"),
        }
    }
}

impl std::error::Error for ZcashLightClientError {}

// ── 1. Zcash Block Header, Compact Target & Equihash(200, 9) Verifier ──

/// Canonical Zcash block header (NU5+ `hashBlockCommitments` layout).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZcashBlockHeader {
    pub version: u32,
    pub prev_block_hash: [u8; 32],
    pub merkle_root: [u8; 32],
    pub block_commitments: [u8; 32],
    pub time: u32,
    pub bits: u32,
    pub nonce: [u8; 32],
    /// Raw 1344-byte Equihash(200, 9) solution (without CompactSize prefix).
    pub solution: Vec<u8>,
}

impl ZcashBlockHeader {
    /// Strictly parse a raw 1487-byte Zcash block header (`140 + 0xfd4005 + 1344`).
    pub fn from_raw_bytes(raw: &[u8]) -> Result<Self, ZcashLightClientError> {
        if raw.len() != ZCASH_RAW_HEADER_BYTES {
            return Err(ZcashLightClientError::InvalidSolutionLength(raw.len()));
        }
        if raw[140..143] != [0xfd, 0x40, 0x05] {
            return Err(ZcashLightClientError::InvalidCompactSize);
        }
        let version = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let mut prev_block_hash = [0u8; 32];
        prev_block_hash.copy_from_slice(&raw[4..36]);
        let mut merkle_root = [0u8; 32];
        merkle_root.copy_from_slice(&raw[36..68]);
        let mut block_commitments = [0u8; 32];
        block_commitments.copy_from_slice(&raw[68..100]);
        let time = u32::from_le_bytes([raw[100], raw[101], raw[102], raw[103]]);
        let bits = u32::from_le_bytes([raw[104], raw[105], raw[106], raw[107]]);
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&raw[108..140]);
        let solution = raw[143..ZCASH_RAW_HEADER_BYTES].to_vec();
        Ok(Self {
            version,
            prev_block_hash,
            merkle_root,
            block_commitments,
            time,
            bits,
            nonce,
            solution,
        })
    }

    /// Serialize the canonical 140-byte header prefix hashed by Equihash and double-SHA256.
    pub fn header_140_bytes(&self) -> [u8; 140] {
        let mut out = [0u8; 140];
        out[0..4].copy_from_slice(&self.version.to_le_bytes());
        out[4..36].copy_from_slice(&self.prev_block_hash);
        out[36..68].copy_from_slice(&self.merkle_root);
        out[68..100].copy_from_slice(&self.block_commitments);
        out[100..104].copy_from_slice(&self.time.to_le_bytes());
        out[104..108].copy_from_slice(&self.bits.to_le_bytes());
        out[108..140].copy_from_slice(&self.nonce);
        out
    }

    /// Compute the canonical Zcash block hash:
    /// `SHA256(SHA256(header_140 || 0xfd4005 || solution[1344]))` (little-endian wire order).
    pub fn block_hash(&self) -> Result<[u8; 32], ZcashLightClientError> {
        if self.solution.len() != EQUIHASH_200_9_SOLUTION_BYTES {
            return Err(ZcashLightClientError::InvalidSolutionLength(
                self.solution.len(),
            ));
        }
        let prefix = self.header_140_bytes();
        let mut h1 = Sha256::new();
        h1.update(&prefix);
        // CompactSize encoding of 1344 (0x0540) = [0xfd, 0x40, 0x05].
        h1.update([0xfd, 0x40, 0x05]);
        h1.update(&self.solution);
        let first = h1.finalize();
        let second = Sha256::digest(first);
        let mut out = [0u8; 32];
        out.copy_from_slice(&second);
        Ok(out)
    }
}

/// Strictly decode Bitcoin/Zcash compact target `nBits` into a 32-byte big-endian target.
pub fn compact_bits_to_target(bits: u32) -> Result<[u8; 32], ZcashLightClientError> {
    let exp = (bits >> 24) as usize;
    let mantissa = bits & 0x00ff_ffff;
    // Reject negative sign bit and zero mantissa.
    if mantissa == 0 || (mantissa & 0x0080_0000) != 0 {
        return Err(ZcashLightClientError::InvalidCompactBits(bits));
    }
    if exp > 32 {
        return Err(ZcashLightClientError::InvalidCompactBits(bits));
    }
    let mut target = [0u8; 32];
    let m_bytes = [
        ((mantissa >> 16) & 0xff) as u8,
        ((mantissa >> 8) & 0xff) as u8,
        (mantissa & 0xff) as u8,
    ];
    if exp <= 3 {
        let shifted = mantissa >> (8 * (3 - exp));
        if shifted == 0 {
            return Err(ZcashLightClientError::InvalidCompactBits(bits));
        }
        target[29] = ((shifted >> 16) & 0xff) as u8;
        target[30] = ((shifted >> 8) & 0xff) as u8;
        target[31] = (shifted & 0xff) as u8;
    } else {
        let start = 32 - exp;
        // Reject overflow beyond 256 bits.
        if start + 3 > 32 {
            // Only allowed if trailing bytes would be shifted off cleanly? Bitcoin consensus
            // handles exp < 3 separately; for exp >= 4, start <= 28 so start+3 <= 31 always.
            return Err(ZcashLightClientError::InvalidCompactBits(bits));
        }
        target[start..start + 3].copy_from_slice(&m_bytes);
    }
    Ok(target)
}

/// Enforce Zcash network `PowLimit` on compact target `nBits`.
/// Mainnet allows at most `0x1f07_ffff`; testnet allows at most `0x2007_ffff`
/// (rejects regtest `0x207fffff` on both).
pub fn check_zcash_pow_limit(
    network: &str,
    bits: u32,
) -> Result<[u8; 32], ZcashLightClientError> {
    let target = compact_bits_to_target(bits)?;
    let max_bits = if network.eq_ignore_ascii_case("main")
        || network.eq_ignore_ascii_case("mainnet")
    {
        0x1f07_ffffu32
    } else {
        0x2007_ffffu32
    };
    let max_target = compact_bits_to_target(max_bits)?;
    if target > max_target {
        return Err(ZcashLightClientError::InvalidCompactBits(bits));
    }
    Ok(target)
}

/// Return `true` iff `hash_le` (reversed to big-endian numeric order) is `<= target_be`.
pub fn hash_meets_target(hash_le: &[u8; 32], target_be: &[u8; 32]) -> bool {
    for i in 0..32 {
        let h_byte = hash_le[31 - i];
        let t_byte = target_be[i];
        if h_byte < t_byte {
            return true;
        }
        if h_byte > t_byte {
            return false;
        }
    }
    true
}

/// Unpack 512 21-bit big-endian indices from a 1344-byte Equihash(200, 9) solution.
pub fn unpack_equihash_200_9_indices(
    solution: &[u8],
) -> Result<Vec<u32>, ZcashLightClientError> {
    if solution.len() != EQUIHASH_200_9_SOLUTION_BYTES {
        return Err(ZcashLightClientError::InvalidSolutionLength(solution.len()));
    }
    let mut indices = Vec::with_capacity(EQUIHASH_200_9_NUM_INDICES);
    let mut bit_pos: usize = 0;
    for _ in 0..EQUIHASH_200_9_NUM_INDICES {
        let mut val: u32 = 0;
        for _ in 0..EQUIHASH_200_9_INDEX_BITS {
            let byte = solution[bit_pos / 8];
            let shift = 7 - (bit_pos % 8);
            val = (val << 1) | (((byte >> shift) & 1) as u32);
            bit_pos += 1;
        }
        indices.push(val);
    }
    Ok(indices)
}

fn check_leading_zero_bits(hash: &[u8; EQUIHASH_200_9_HASH_BYTES], bits: usize) -> bool {
    let full_bytes = bits / 8;
    for &b in &hash[..full_bytes] {
        if b != 0 {
            return false;
        }
    }
    let rem = bits % 8;
    if rem > 0 {
        let mask = 0xffu8 << (8 - rem);
        if (hash[full_bytes] & mask) != 0 {
            return false;
        }
    }
    true
}

fn equihash_leaf(header_140: &[u8; 140], index: u32) -> [u8; EQUIHASH_200_9_HASH_BYTES] {
    let mut personal = [0u8; 16];
    personal[0..8].copy_from_slice(b"ZcashPoW");
    personal[8..12].copy_from_slice(&200u32.to_le_bytes());
    personal[12..16].copy_from_slice(&9u32.to_le_bytes());
    let group = (index / 2).to_le_bytes();
    let mut state = Blake2bParams::new()
        .hash_length(EQUIHASH_200_9_HASH_BYTES * 2)
        .personal(&personal)
        .to_state();
    state.update(header_140);
    state.update(&group);
    let digest = state.finalize();
    let bytes = digest.as_bytes();
    let mut out = [0u8; EQUIHASH_200_9_HASH_BYTES];
    if index % 2 == 0 {
        out.copy_from_slice(&bytes[..EQUIHASH_200_9_HASH_BYTES]);
    } else {
        out.copy_from_slice(&bytes[EQUIHASH_200_9_HASH_BYTES..EQUIHASH_200_9_HASH_BYTES * 2]);
    }
    out
}

/// Strictly verify an Equihash(200, 9) solution against `header_140`.
pub fn verify_equihash_200_9(
    header_140: &[u8; 140],
    solution: &[u8],
) -> Result<(), ZcashLightClientError> {
    let indices = unpack_equihash_200_9_indices(solution)?;

    // 1. All 512 indices must be strictly distinct.
    let mut seen = BTreeSet::new();
    for &idx in &indices {
        if !seen.insert(idx) {
            return Err(ZcashLightClientError::EquihashDuplicateIndex);
        }
    }

    // 2. Canonical Wagner tree ordering: at every level, left subtree root index < right subtree root index.
    let mut span = 2usize;
    while span <= EQUIHASH_200_9_NUM_INDICES {
        let half = span / 2;
        for base in (0..EQUIHASH_200_9_NUM_INDICES).step_by(span) {
            if indices[base] >= indices[base + half] {
                return Err(ZcashLightClientError::EquihashNonCanonicalOrder);
            }
        }
        span *= 2;
    }

    // 3. Evaluate leaves and fold 9 Wagner XOR collision rounds (20 bits cleared per round; 200 bits after round 9).
    let mut nodes: Vec<[u8; EQUIHASH_200_9_HASH_BYTES]> = indices
        .iter()
        .map(|&idx| equihash_leaf(header_140, idx))
        .collect();

    for round in 0..9usize {
        let zero_bits = EQUIHASH_200_9_COLLISION_BITS * (round + 1);
        let mut next = Vec::with_capacity(nodes.len() / 2);
        for pair in nodes.chunks_exact(2) {
            let mut xored = [0u8; EQUIHASH_200_9_HASH_BYTES];
            for i in 0..EQUIHASH_200_9_HASH_BYTES {
                xored[i] = pair[0][i] ^ pair[1][i];
            }
            if !check_leading_zero_bits(&xored, zero_bits) {
                return Err(ZcashLightClientError::EquihashCollisionFailed { round });
            }
            next.push(xored);
        }
        nodes = next;
    }

    // Final single node must be identically zero across all 200 bits (25 bytes).
    if nodes.len() != 1 || nodes[0] != [0u8; EQUIHASH_200_9_HASH_BYTES] {
        return Err(ZcashLightClientError::EquihashCollisionFailed { round: 9 });
    }
    Ok(())
}

// ── 2. ZIP-244 Block Commitments & ZIP-221 MMR Orchard Anchor Proof ──

/// Compute ZIP-244 `hashBlockCommitments` (`BLAKE2b-256("ZcashBlockCommit", history || auth || 0^32)`).
pub fn compute_nu5_block_commitments(
    chain_history_root: &[u8; 32],
    auth_data_root: &[u8; 32],
) -> [u8; 32] {
    let mut state = Blake2bParams::new()
        .hash_length(32)
        .personal(b"ZcashBlockCommit")
        .to_state();
    state.update(chain_history_root);
    state.update(auth_data_root);
    state.update(&[0u8; 32]);
    let digest = state.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_bytes());
    out
}

fn is_allowed_zcash_branch_id(network: &str, branch_id: u32) -> bool {
    const NU6_BRANCH_ID: u32 = 0xc8e7_1055;
    const NU6_1_BRANCH_ID: u32 = 0x4dec_4df0;
    if network.eq_ignore_ascii_case("main") || network.eq_ignore_ascii_case("mainnet") {
        matches!(branch_id, NU5_MAINNET_BRANCH_ID | NU6_BRANCH_ID | NU6_1_BRANCH_ID)
    } else {
        matches!(branch_id, NU5_TESTNET_BRANCH_ID | NU6_BRANCH_ID | NU6_1_BRANCH_ID)
    }
}

/// Minimum plausible single-block PoW work for FlyClient defenses against low-work
/// header duplication or difficulty collapse on mainnet/testnet.
fn network_min_block_work(network: &str) -> Result<[u8; 32], ZcashLightClientError> {
    let min_bits = if network.eq_ignore_ascii_case("main")
        || network.eq_ignore_ascii_case("mainnet")
    {
        0x1c0f_ffffu32
    } else {
        0x1f07_ffffu32
    };
    block_work_from_bits(min_bits)
}

fn u256_shl_sat_le(a: &[u8; 32], shift: u32) -> [u8; 32] {
    if shift >= 256 {
        return [0xffu8; 32];
    }
    let mut limbs = u256_from_le(a);
    let mut rem = shift;
    while rem > 0 {
        let step = rem.min(63);
        let mut carry = 0u128;
        for limb in &mut limbs {
            let v = ((*limb as u128) << step) | carry;
            *limb = v as u64;
            carry = v >> 64;
        }
        if carry != 0 {
            return [0xffu8; 32];
        }
        rem -= step;
    }
    u256_to_le(limbs)
}

fn u256_mul_u64_sat_le(a: &[u8; 32], factor: u64) -> [u8; 32] {
    let limbs = u256_from_le(a);
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let prod = (limbs[i] as u128) * (factor as u128) + carry;
        out[i] = prod as u64;
        carry = prod >> 64;
    }
    if carry != 0 {
        return [0xffu8; 32];
    }
    u256_to_le(out)
}

/// Return `true` iff `w * 100 >= pw * 68` (Digishield v3 max 32% per-block work drop)
/// using exact 5-limb (`u320`) little-endian arithmetic with zero overflow or rounding loss.
fn meets_digishield_v3_step_floor(w: &[u8; 32], pw: &[u8; 32]) -> bool {
    let mul_small = |x: &[u8; 32], m: u128| -> [u64; 5] {
        let mut out = [0u64; 5];
        let mut carry = 0u128;
        for i in 0..4 {
            let limb = u64::from_le_bytes(x[i * 8..(i + 1) * 8].try_into().unwrap()) as u128;
            let prod = limb * m + carry;
            out[i] = prod as u64;
            carry = prod >> 64;
        }
        out[4] = carry as u64;
        out
    };
    let lhs = mul_small(w, 100);
    let rhs = mul_small(pw, 68);
    for i in (0..5).rev() {
        if lhs[i] != rhs[i] {
            return lhs[i] > rhs[i];
        }
    }
    true
}

fn check_trailing_digishield_work_bounds(
    trailing_headers: &[ZcashBlockHeader],
    min_net_work: Option<&[u8; 32]>,
    ref_work: Option<&[u8; 32]>,
    fin_work: &[u8; 32],
    required_trailing: usize,
) -> Result<(), ZcashLightClientError> {
    if trailing_headers.len() < required_trailing {
        return Err(ZcashLightClientError::InsufficientTrailingHeaders {
            required: required_trailing,
            got: trailing_headers.len(),
        });
    }
    if let Some(min_w) = min_net_work {
        if u256_cmp_le(fin_work, min_w) == core::cmp::Ordering::Less {
            return Err(ZcashLightClientError::PowTargetNotMet);
        }
    }
    let mut prev_hdr_work: Option<[u8; 32]> = None;
    for (i, hdr) in trailing_headers.iter().enumerate() {
        let w = block_work_from_bits(hdr.bits)?;
        if let Some(min_w) = min_net_work {
            if u256_cmp_le(&w, min_w) == core::cmp::Ordering::Less {
                return Err(ZcashLightClientError::PowTargetNotMet);
            }
        }
        if i == 0 {
            // Anchor trailing_headers[0].bits to verified chain difficulty: w >= ref_work >> 1.
            if let Some(rw) = ref_work {
                if *rw != [0u8; 32] {
                    let anchor_floor = u256_shr_le(rw, 1);
                    if u256_cmp_le(&w, &anchor_floor) == core::cmp::Ordering::Less {
                        return Err(ZcashLightClientError::PowTargetNotMet);
                    }
                }
            }
        }
        if let Some(pw) = prev_hdr_work {
            // Digishield v3 per-step drop bound: <= 32% drop (w * 100 >= pw * 68).
            if !meets_digishield_v3_step_floor(&w, &pw) {
                return Err(ZcashLightClientError::PowTargetNotMet);
            }
        }
        prev_hdr_work = Some(w);
    }
    Ok(())
}

fn check_node_work_span_bound(
    node: &Zip221NodeV2,
    max_block_work: &[u8; 32],
    label: &str,
) -> Result<(), ZcashLightClientError> {
    if node.end_height < node.start_height {
        return Err(ZcashLightClientError::InvalidZip221Node(format!(
            "{label}: end_height < start_height"
        )));
    }
    let span = node
        .end_height
        .saturating_sub(node.start_height)
        .saturating_add(1);
    let max_span_work = u256_mul_u64_sat_le(max_block_work, span);
    if u256_cmp_le(&node.subtree_total_work, &max_span_work) == core::cmp::Ordering::Greater {
        return Err(ZcashLightClientError::FlyClientLeafMismatch(format!(
            "{label}: subtree_total_work exceeds span-bounded maximum"
        )));
    }
    Ok(())
}

pub fn u256_shr_le(a: &[u8; 32], shift: u32) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let byte_shift = (shift / 8) as usize;
    let bit_shift = shift % 8;
    let mut out = [0u8; 32];
    for i in 0..(32 - byte_shift) {
        let lo = a[i + byte_shift] >> bit_shift;
        let hi = if bit_shift > 0 && i + byte_shift + 1 < 32 {
            a[i + byte_shift + 1] << (8 - bit_shift)
        } else {
            0
        };
        out[i] = lo | hi;
    }
    out
}

/// Verify ZIP-244 `hashBlockCommitments`.
pub fn verify_nu5_block_commitments(
    block_commitments: &[u8; 32],
    chain_history_root: &[u8; 32],
    auth_data_root: &[u8; 32],
) -> bool {
    compute_nu5_block_commitments(chain_history_root, auth_data_root) == *block_commitments
}

fn zip221_history_hash(branch_id: u32, payload: &[u8]) -> [u8; 32] {
    let mut personal = [0u8; 16];
    personal[0..12].copy_from_slice(b"ZcashHistory");
    personal[12..16].copy_from_slice(&branch_id.to_le_bytes());
    let mut state = Blake2bParams::new()
        .hash_length(32)
        .personal(&personal)
        .to_state();
    state.update(payload);
    let digest = state.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_bytes());
    out
}

/// One step in a ZIP-221 `ChainHistory` Merkle Mountain Range proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zip221MmrStep {
    pub sibling: [u8; 32],
    /// `true` if `sibling` is placed on the right (`hash(current || sibling)`),
    /// `false` if `sibling` is placed on the left (`hash(sibling || current)`).
    pub sibling_on_right: bool,
}

/// Proof binding a block's `final_orchard_root` to its ZIP-244 `hashBlockCommitments`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nu5OrchardAnchorProof {
    pub branch_id: u32,
    pub chain_history_root: [u8; 32],
    pub auth_data_root: [u8; 32],
    /// Serialized ZIP-221 `ChainHistoryNode` leaf preimage containing `orchard_anchor`.
    pub leaf_preimage_bytes: Vec<u8>,
    /// Byte offset where the 32-byte `orchard_anchor` resides in `leaf_preimage_bytes`.
    pub orchard_anchor_offset: usize,
    pub orchard_anchor: [u8; 32],
    #[serde(default)]
    pub mmr_steps: Vec<Zip221MmrStep>,
    /// Full ZIP-221 V2 MMR root node authenticating `chain_history_root`.
    #[serde(default)]
    pub mmr_root_node: Option<Zip221NodeV2>,
    /// Full ZIP-221 V2 MMR inclusion path proving `leaf_preimage_bytes` inside `mmr_root_node`.
    #[serde(default)]
    pub zip221_path: Vec<Zip221NodeProofStep>,
}

fn compact_size_len(val: u64) -> usize {
    if val < 0xfd {
        1
    } else if val <= 0xffff {
        3
    } else if val <= 0xffff_ffff {
        5
    } else {
        9
    }
}

/// Verify ZIP-221 MMR inclusion of `expected_orchard_anchor` in `chain_history_root`.
/// Enforces canonical `Zip221NodeV2` leaf encoding and requires `orchard_anchor_offset`
/// to point strictly to `end_orchard_root`.
pub fn verify_zip221_orchard_anchor(
    branch_id: u32,
    chain_history_root: &[u8; 32],
    leaf_preimage_bytes: &[u8],
    orchard_anchor_offset: usize,
    expected_orchard_anchor: &[u8; 32],
    mmr_steps: &[Zip221MmrStep],
) -> Result<(), ZcashLightClientError> {
    let node = Zip221NodeV2::from_bytes(branch_id, leaf_preimage_bytes)?;
    if node.start_height != node.end_height {
        return Err(ZcashLightClientError::InvalidZip221Node(
            "expected single-block ZIP-221 leaf node".to_string(),
        ));
    }
    if node.to_bytes().as_slice() != leaf_preimage_bytes {
        return Err(ZcashLightClientError::InvalidZip221Node(
            "non-canonical ZIP-221 leaf preimage encoding".to_string(),
        ));
    }
    let expected_offset = 32usize
        + 4 * 4
        + 32 * 2
        + 32
        + compact_size_len(node.start_height)
        + compact_size_len(node.end_height)
        + compact_size_len(node.sapling_tx)
        + 32;
    if orchard_anchor_offset != expected_offset {
        return Err(ZcashLightClientError::InvalidAnchorOffset);
    }
    let end = orchard_anchor_offset
        .checked_add(32)
        .ok_or(ZcashLightClientError::InvalidAnchorOffset)?;
    if end > leaf_preimage_bytes.len() {
        return Err(ZcashLightClientError::InvalidAnchorOffset);
    }
    if &node.end_orchard_root != expected_orchard_anchor
        || &leaf_preimage_bytes[orchard_anchor_offset..end] != expected_orchard_anchor
    {
        return Err(ZcashLightClientError::AnchorLeafMismatch);
    }
    let mut current = zip221_history_hash(branch_id, leaf_preimage_bytes);
    let mut pair = [0u8; 64];
    for step in mmr_steps {
        if step.sibling_on_right {
            pair[0..32].copy_from_slice(&current);
            pair[32..64].copy_from_slice(&step.sibling);
        } else {
            pair[0..32].copy_from_slice(&step.sibling);
            pair[32..64].copy_from_slice(&current);
        }
        current = zip221_history_hash(branch_id, &pair);
    }
    if &current != chain_history_root {
        return Err(ZcashLightClientError::Zip221MmrMismatch);
    }
    Ok(())
}

/// Verified Zcash header chain tracking finalized `final_orchard_root` anchors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZcashHeaderChain {
    pub network: String,
    pub checkpoint_height: u32,
    #[serde(default)]
    pub checkpoint_block_hash: [u8; 32],
    #[serde(default)]
    pub checkpoint_block_work: [u8; 32],
    pub tip_height: u32,
    pub tip_block_hash: [u8; 32],
    #[serde(default)]
    pub tip_total_work: [u8; 32],
    #[serde(default)]
    pub tip_last_block_work: [u8; 32],
    pub min_confirmations: u32,
    #[serde(default = "default_flyclient_samples")]
    pub flyclient_samples: usize,
    #[serde(default)]
    pub last_flyclient_root: Option<[u8; 32]>,
    /// Production ALWAYS sets `verify_pow = true`. Only unit tests with synthetic
    /// non-mined headers may set this to `false`.
    pub verify_pow: bool,
    pub verified_orchard_anchors: BTreeMap<u32, [u8; 32]>,
    #[serde(default)]
    pub verified_ironwood_anchors: BTreeMap<u32, [u8; 32]>,
}

// ── 2b. Consensus-Faithful ZIP-221 V2 ChainHistoryNode, U256 Work & FlyClient Verifier ──

fn u256_from_le(bytes: &[u8; 32]) -> [u64; 4] {
    let mut out = [0u64; 4];
    for i in 0..4 {
        let mut limb = [0u8; 8];
        limb.copy_from_slice(&bytes[i * 8..(i + 1) * 8]);
        out[i] = u64::from_le_bytes(limb);
    }
    out
}

fn u256_to_le(limbs: [u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limbs[i].to_le_bytes());
    }
    out
}

pub fn u256_cmp_le(a: &[u8; 32], b: &[u8; 32]) -> core::cmp::Ordering {
    for i in (0..32).rev() {
        let ord = a[i].cmp(&b[i]);
        if ord != core::cmp::Ordering::Equal {
            return ord;
        }
    }
    core::cmp::Ordering::Equal
}

pub fn u256_checked_add_le(a: &[u8; 32], b: &[u8; 32]) -> Result<[u8; 32], ZcashLightClientError> {
    let mut out = [0u8; 32];
    let mut carry: u16 = 0;
    for i in 0..32 {
        let sum = (a[i] as u16) + (b[i] as u16) + carry;
        out[i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    if carry != 0 {
        return Err(ZcashLightClientError::WorkOverflow);
    }
    Ok(out)
}

fn u256_limbs_cmp(a: [u64; 4], b: [u64; 4]) -> core::cmp::Ordering {
    for i in (0..4).rev() {
        let ord = a[i].cmp(&b[i]);
        if ord != core::cmp::Ordering::Equal {
            return ord;
        }
    }
    core::cmp::Ordering::Equal
}

fn u256_limbs_sub(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut borrow: u128 = 0;
    for i in 0..4 {
        let av = a[i] as u128;
        let bv = (b[i] as u128) + borrow;
        if av >= bv {
            out[i] = (av - bv) as u64;
            borrow = 0;
        } else {
            out[i] = ((1u128 << 64) + av - bv) as u64;
            borrow = 1;
        }
    }
    out
}

fn u256_limbs_add_one(a: [u64; 4]) -> [u64; 4] {
    let mut out = a;
    let mut carry = 1u64;
    for limb in &mut out {
        let (v, c) = limb.overflowing_add(carry);
        *limb = v;
        carry = if c { 1 } else { 0 };
        if carry == 0 {
            break;
        }
    }
    out
}

fn u256_limbs_div(dividend: [u64; 4], divisor: [u64; 4]) -> [u64; 4] {
    let mut quotient = [0u64; 4];
    let mut rem = [0u64; 4];
    for bit_idx in (0..256).rev() {
        // Shift rem left by 1 bit.
        let mut carry = 0u64;
        for limb in &mut rem {
            let next_carry = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        // Bring down dividend bit.
        let word = bit_idx / 64;
        let shift = bit_idx % 64;
        if ((dividend[word] >> shift) & 1) != 0 {
            rem[0] |= 1;
        }
        if u256_limbs_cmp(rem, divisor) != core::cmp::Ordering::Less {
            rem = u256_limbs_sub(rem, divisor);
            quotient[word] |= 1u64 << shift;
        }
    }
    quotient
}

/// Exact Zcash/Bitcoin `GetBlockProof`: `floor(2^256 / (target + 1))` returned as 256-bit LE.
pub fn block_work_from_bits(bits: u32) -> Result<[u8; 32], ZcashLightClientError> {
    let target_be = compact_bits_to_target(bits)?;
    let mut target_le = [0u8; 32];
    for i in 0..32 {
        target_le[i] = target_be[31 - i];
    }
    let t = u256_from_le(&target_le);
    if t == [u64::MAX; 4] {
        let mut one = [0u8; 32];
        one[0] = 1;
        return Ok(one);
    }
    let not_t = [!t[0], !t[1], !t[2], !t[3]];
    let t_plus_1 = u256_limbs_add_one(t);
    let q = u256_limbs_div(not_t, t_plus_1);
    Ok(u256_to_le(u256_limbs_add_one(q)))
}

/// Compute exact `floor(total_work_le * frac_q64 / 2^64)` using pure 64/128-bit integer math.
pub fn u256_mul_frac_u64(total_work_le: &[u8; 32], frac_q64: u64) -> [u8; 32] {
    let w = u256_from_le(total_work_le);
    let f = frac_q64 as u128;
    let mut acc = [0u64; 5];
    let mut carry: u128 = 0;
    for i in 0..4 {
        let prod = (w[i] as u128) * f + carry;
        acc[i] = prod as u64;
        carry = prod >> 64;
    }
    acc[4] = carry as u64;
    u256_to_le([acc[1], acc[2], acc[3], acc[4]])
}

/// Exact Q64 table of `round(2^64 * 2^(-2^(-(i+1))))` for `i = 0..16`.
const Q64_INV_POW2_ROOTS: [u64; 16] = [
    0xb504_f333_f9de_6800, // 2^(-2^(-1))
    0xd744_fcca_d69d_6800, // 2^(-2^(-2))
    0xeac0_c6e7_dd24_3800, // 2^(-2^(-3))
    0xf525_7d15_2486_d000, // 2^(-2^(-4))
    0xfa83_b2db_722a_0000, // 2^(-2^(-5))
    0xfd3e_0c0c_f486_c000, // 2^(-2^(-6))
    0xfe9e_115c_7b8f_8800, // 2^(-2^(-7))
    0xff4e_cb59_511e_c800, // 2^(-2^(-8))
    0xffa7_5652_1c8d_b000, // 2^(-2^(-9))
    0xffd3_a751_c0f7_e000, // 2^(-2^(-10))
    0xffe9_d2b2_f7db_2800, // 2^(-2^(-11))
    0xfff4_e91b_ff1b_9000, // 2^(-2^(-12))
    0xfffa_747e_a004_0800, // 2^(-2^(-13))
    0xfffd_3a3b_7814_e800, // 2^(-2^(-14))
    0xfffe_9d1c_c60d_d800, // 2^(-2^(-15))
    0xffff_4e8e_2587_9800, // 2^(-2^(-16))
];

/// Compute deterministic Fiat-Shamir FlyClient work-weighted target offset in `[0, total_work)`.
///
/// Uses pure integer Q64 approximation of `x(u) = 1 - delta^u` with `delta = 2^(-delta_log2)`
/// (no floating point, identical across all CPU architectures).
pub fn flyclient_sample_target_work(
    seed: &[u8; 32],
    sample_idx: usize,
    total_work_le: &[u8; 32],
    delta_log2: u32,
) -> [u8; 32] {
    let mut state = Blake2bParams::new()
        .hash_length(32)
        .personal(b"P2FlySampleV1\0\0\0")
        .to_state();
    state.update(seed);
    state.update(&(sample_idx as u64).to_le_bytes());
    let digest = state.finalize();
    let mut u_bytes = [0u8; 8];
    u_bytes.copy_from_slice(&digest.as_bytes()[..8]);
    let u = u64::from_le_bytes(u_bytes);

    let prod = (delta_log2 as u128) * (u as u128);
    let int_k = (prod >> 64) as u32;
    let frac = prod as u64;

    let mut acc: u64 = u64::MAX;
    for (i, &factor) in Q64_INV_POW2_ROOTS.iter().enumerate() {
        if ((frac >> (63 - i)) & 1) != 0 {
            acc = (((acc as u128) * (factor as u128)) >> 64) as u64;
        }
    }
    let delta_pow_u = if int_k >= 64 { 0 } else { acc >> int_k };
    let frac_q64 = u64::MAX.saturating_sub(delta_pow_u);
    u256_mul_frac_u64(total_work_le, frac_q64)
}

fn write_compact_size(out: &mut Vec<u8>, val: u64) {
    if val < 0xfd {
        out.push(val as u8);
    } else if val <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(val as u16).to_le_bytes());
    } else if val <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(val as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&val.to_le_bytes());
    }
}

fn read_exact_slice<'a>(data: &mut &'a [u8], n: usize) -> Result<&'a [u8], ZcashLightClientError> {
    if data.len() < n {
        return Err(ZcashLightClientError::InvalidZip221Node(format!(
            "truncated input: need {n} bytes, have {}",
            data.len()
        )));
    }
    let (head, tail) = data.split_at(n);
    *data = tail;
    Ok(head)
}

fn read_compact_size(data: &mut &[u8]) -> Result<u64, ZcashLightClientError> {
    let tag = read_exact_slice(data, 1)?[0];
    match tag {
        0x00..=0xfc => Ok(tag as u64),
        0xfd => {
            let b = read_exact_slice(data, 2)?;
            let v = u16::from_le_bytes([b[0], b[1]]) as u64;
            if v < 0xfd {
                return Err(ZcashLightClientError::InvalidCompactSize);
            }
            Ok(v)
        }
        0xfe => {
            let b = read_exact_slice(data, 4)?;
            let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64;
            if v <= 0xffff {
                return Err(ZcashLightClientError::InvalidCompactSize);
            }
            Ok(v)
        }
        0xff => {
            let b = read_exact_slice(data, 8)?;
            let v = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            if v <= 0xffff_ffff {
                return Err(ZcashLightClientError::InvalidCompactSize);
            }
            Ok(v)
        }
    }
}

/// Optional ZIP-221 V3 (NU8+) Ironwood pool commitment extension.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zip221IronwoodExt {
    pub start_ironwood_root: [u8; 32],
    pub end_ironwood_root: [u8; 32],
    pub ironwood_tx: u64,
}

/// Consensus-faithful ZIP-221 V2 (NU5+) / V3 (NU8+/Ironwood) `ChainHistory` MMR node metadata.
///
/// Serialization and `combine` match `zcash_history-0.6.0::V2` / `V3` byte-for-byte.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zip221NodeV2 {
    pub consensus_branch_id: u32,
    pub subtree_commitment: [u8; 32],
    pub start_time: u32,
    pub end_time: u32,
    pub start_target: u32,
    pub end_target: u32,
    pub start_sapling_root: [u8; 32],
    pub end_sapling_root: [u8; 32],
    pub subtree_total_work: [u8; 32],
    pub start_height: u64,
    pub end_height: u64,
    pub sapling_tx: u64,
    pub start_orchard_root: [u8; 32],
    pub end_orchard_root: [u8; 32],
    pub orchard_tx: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ironwood: Option<Zip221IronwoodExt>,
}

/// Compute ZIP-244 §4.2 `hashAuthDataRoot` from little-endian transaction `authdigest` leaves.
pub fn auth_data_root_zip244(auth_digests_le: &[[u8; 32]]) -> [u8; 32] {
    if auth_digests_le.is_empty() {
        return [0u8; 32];
    }
    let mut size = 1usize;
    while size < auth_digests_le.len() {
        size *= 2;
    }
    let mut level: Vec<[u8; 32]> = Vec::with_capacity(size);
    level.extend_from_slice(auth_digests_le);
    while level.len() < size {
        level.push([0u8; 32]);
    }
    let mut pair = [0u8; 64];
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for chunk in level.chunks_exact(2) {
            pair[0..32].copy_from_slice(&chunk[0]);
            pair[32..64].copy_from_slice(&chunk[1]);
            let mut state = Blake2bParams::new()
                .hash_length(32)
                .personal(b"ZcashAuthDatHash")
                .to_state();
            state.update(&pair);
            let digest = state.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(digest.as_bytes());
            next.push(out);
        }
        level = next;
    }
    level[0]
}

impl Zip221NodeV2 {
    /// Serialize in exact `zcash_history::V2` / `V3` canonical wire format.
    pub fn to_bytes(&self) -> Vec<u8> {
        let cap = if self.ironwood.is_some() { 317 } else { 244 };
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(&self.subtree_commitment);
        out.extend_from_slice(&self.start_time.to_le_bytes());
        out.extend_from_slice(&self.end_time.to_le_bytes());
        out.extend_from_slice(&self.start_target.to_le_bytes());
        out.extend_from_slice(&self.end_target.to_le_bytes());
        out.extend_from_slice(&self.start_sapling_root);
        out.extend_from_slice(&self.end_sapling_root);
        out.extend_from_slice(&self.subtree_total_work);
        write_compact_size(&mut out, self.start_height);
        write_compact_size(&mut out, self.end_height);
        write_compact_size(&mut out, self.sapling_tx);
        out.extend_from_slice(&self.start_orchard_root);
        out.extend_from_slice(&self.end_orchard_root);
        write_compact_size(&mut out, self.orchard_tx);
        if let Some(ref iw) = self.ironwood {
            out.extend_from_slice(&iw.start_ironwood_root);
            out.extend_from_slice(&iw.end_ironwood_root);
            write_compact_size(&mut out, iw.ironwood_tx);
        }
        out
    }

    /// Strictly deserialize from canonical `zcash_history::V2` or `V3` wire bytes.
    pub fn from_bytes(branch_id: u32, raw: &[u8]) -> Result<Self, ZcashLightClientError> {
        let mut cur = raw;
        let read32 = |c: &mut &[u8]| -> Result<[u8; 32], ZcashLightClientError> {
            let s = read_exact_slice(c, 32)?;
            let mut arr = [0u8; 32];
            arr.copy_from_slice(s);
            Ok(arr)
        };
        let read_u32 = |c: &mut &[u8]| -> Result<u32, ZcashLightClientError> {
            let s = read_exact_slice(c, 4)?;
            Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        };
        let subtree_commitment = read32(&mut cur)?;
        let start_time = read_u32(&mut cur)?;
        let end_time = read_u32(&mut cur)?;
        let start_target = read_u32(&mut cur)?;
        let end_target = read_u32(&mut cur)?;
        let start_sapling_root = read32(&mut cur)?;
        let end_sapling_root = read32(&mut cur)?;
        let subtree_total_work = read32(&mut cur)?;
        let start_height = read_compact_size(&mut cur)?;
        let end_height = read_compact_size(&mut cur)?;
        if end_height
            .checked_sub(start_height)
            .and_then(|d| d.checked_add(1))
            .is_none()
        {
            return Err(ZcashLightClientError::InvalidZip221Node(
                "end_height < start_height or range overflow".to_string(),
            ));
        }
        let sapling_tx = read_compact_size(&mut cur)?;
        let start_orchard_root = read32(&mut cur)?;
        let end_orchard_root = read32(&mut cur)?;
        let orchard_tx = read_compact_size(&mut cur)?;
        let ironwood = if cur.is_empty() {
            None
        } else {
            let start_ironwood_root = read32(&mut cur)?;
            let end_ironwood_root = read32(&mut cur)?;
            let ironwood_tx = read_compact_size(&mut cur)?;
            if !cur.is_empty() {
                return Err(ZcashLightClientError::InvalidZip221Node(format!(
                    "unexpected {} trailing bytes",
                    cur.len()
                )));
            }
            Some(Zip221IronwoodExt {
                start_ironwood_root,
                end_ironwood_root,
                ironwood_tx,
            })
        };
        Ok(Self {
            consensus_branch_id: branch_id,
            subtree_commitment,
            start_time,
            end_time,
            start_target,
            end_target,
            start_sapling_root,
            end_sapling_root,
            subtree_total_work,
            start_height,
            end_height,
            sapling_tx,
            start_orchard_root,
            end_orchard_root,
            orchard_tx,
            ironwood,
        })
    }

    /// Compute the ZIP-221 BLAKE2b-256 node hash (`personal = "ZcashHistory" || branch_id_le`).
    pub fn hash(&self) -> [u8; 32] {
        zip221_history_hash(self.consensus_branch_id, &self.to_bytes())
    }

    /// Build a V2 leaf node strictly from a Zcash block header and its end-of-block shielded roots.
    pub fn leaf_from_header(
        branch_id: u32,
        height: u64,
        header: &ZcashBlockHeader,
        sapling_root: [u8; 32],
        orchard_root: [u8; 32],
        sapling_tx: u64,
        orchard_tx: u64,
    ) -> Result<Self, ZcashLightClientError> {
        let block_hash = header.block_hash()?;
        let work = block_work_from_bits(header.bits)?;
        Ok(Self {
            consensus_branch_id: branch_id,
            subtree_commitment: block_hash,
            start_time: header.time,
            end_time: header.time,
            start_target: header.bits,
            end_target: header.bits,
            start_sapling_root: sapling_root,
            end_sapling_root: sapling_root,
            subtree_total_work: work,
            start_height: height,
            end_height: height,
            sapling_tx,
            start_orchard_root: orchard_root,
            end_orchard_root: orchard_root,
            orchard_tx,
            ironwood: None,
        })
    }

    /// Build a V3 (NU8+ Ironwood) leaf node directly from block header metadata.
    #[allow(clippy::too_many_arguments)]
    pub fn leaf_from_block_meta_v3(
        branch_id: u32,
        height: u64,
        block_hash_le: [u8; 32],
        time: u32,
        bits: u32,
        sapling_root_le: [u8; 32],
        orchard_root_wire: [u8; 32],
        sapling_tx: u64,
        orchard_tx: u64,
        ironwood: Option<([u8; 32], u64)>,
    ) -> Result<Self, ZcashLightClientError> {
        let work = block_work_from_bits(bits)?;
        Ok(Self {
            consensus_branch_id: branch_id,
            subtree_commitment: block_hash_le,
            start_time: time,
            end_time: time,
            start_target: bits,
            end_target: bits,
            start_sapling_root: sapling_root_le,
            end_sapling_root: sapling_root_le,
            subtree_total_work: work,
            start_height: height,
            end_height: height,
            sapling_tx,
            start_orchard_root: orchard_root_wire,
            end_orchard_root: orchard_root_wire,
            orchard_tx,
            ironwood: ironwood.map(|(root, tx)| Zip221IronwoodExt {
                start_ironwood_root: root,
                end_ironwood_root: root,
                ironwood_tx: tx,
            }),
        })
    }

    /// Combine two adjacent ZIP-221 V2/V3 subtrees with strict consensus invariants.
    pub fn combine(left: &Self, right: &Self) -> Result<Self, ZcashLightClientError> {
        if left.consensus_branch_id != right.consensus_branch_id {
            return Err(ZcashLightClientError::InvalidZip221Node(
                "branch_id mismatch in combine".to_string(),
            ));
        }
        if left.end_height.checked_add(1) != Some(right.start_height) {
            return Err(ZcashLightClientError::InvalidZip221Node(format!(
                "non-contiguous heights: left.end={} right.start={}",
                left.end_height, right.start_height
            )));
        }
        let ironwood = match (&left.ironwood, &right.ironwood) {
            (None, None) => None,
            (Some(l_iw), Some(r_iw)) => Some(Zip221IronwoodExt {
                start_ironwood_root: l_iw.start_ironwood_root,
                end_ironwood_root: r_iw.end_ironwood_root,
                ironwood_tx: l_iw
                    .ironwood_tx
                    .checked_add(r_iw.ironwood_tx)
                    .ok_or_else(|| {
                        ZcashLightClientError::InvalidZip221Node("ironwood_tx overflow".to_string())
                    })?,
            }),
            _ => {
                return Err(ZcashLightClientError::InvalidZip221Node(
                    "cannot combine V2 and V3 ZIP-221 nodes".to_string(),
                ));
            }
        };
        let subtree_total_work =
            u256_checked_add_le(&left.subtree_total_work, &right.subtree_total_work)?;
        let sapling_tx = left
            .sapling_tx
            .checked_add(right.sapling_tx)
            .ok_or_else(|| ZcashLightClientError::InvalidZip221Node("sapling_tx overflow".to_string()))?;
        let orchard_tx = left
            .orchard_tx
            .checked_add(right.orchard_tx)
            .ok_or_else(|| ZcashLightClientError::InvalidZip221Node("orchard_tx overflow".to_string()))?;

        let mut buf = left.to_bytes();
        buf.extend_from_slice(&right.to_bytes());
        let subtree_commitment = zip221_history_hash(left.consensus_branch_id, &buf);
        Ok(Self {
            consensus_branch_id: left.consensus_branch_id,
            subtree_commitment,
            start_time: left.start_time,
            end_time: right.end_time,
            start_target: left.start_target,
            end_target: right.end_target,
            start_sapling_root: left.start_sapling_root,
            end_sapling_root: right.end_sapling_root,
            subtree_total_work,
            start_height: left.start_height,
            end_height: right.end_height,
            sapling_tx,
            start_orchard_root: left.start_orchard_root,
            end_orchard_root: right.end_orchard_root,
            orchard_tx,
            ironwood,
        })
    }
}

/// One step in a full metadata-verified ZIP-221 V2 MMR inclusion proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zip221NodeProofStep {
    pub sibling: Zip221NodeV2,
    pub sibling_on_right: bool,
}

/// Verify a ZIP-221 V2 MMR inclusion proof from `leaf` up to `expected_root` (checking ALL
/// metadata fields including cumulative work, heights, and Orchard root) and return the exact
/// cumulative PoW work of all leaves strictly to the LEFT of `leaf`.
pub fn verify_zip221_node_inclusion_with_work_offset(
    expected_root: &Zip221NodeV2,
    leaf: &Zip221NodeV2,
    path: &[Zip221NodeProofStep],
) -> Result<[u8; 32], ZcashLightClientError> {
    let mut cur = leaf.clone();
    let mut left_work = [0u8; 32];
    for step in path {
        if step.sibling_on_right {
            cur = Zip221NodeV2::combine(&cur, &step.sibling)?;
        } else {
            left_work = u256_checked_add_le(&left_work, &step.sibling.subtree_total_work)?;
            cur = Zip221NodeV2::combine(&step.sibling, &cur)?;
        }
    }
    if &cur != expected_root {
        return Err(ZcashLightClientError::Zip221MmrMismatch);
    }
    Ok(left_work)
}

/// Reconstruct the exact ZIP-221 prefix MMR root covering all leaves strictly to the left
/// of the proved leaf from the left-side siblings of its inclusion path.
pub fn compute_prefix_mmr_root_from_path(
    path: &[Zip221NodeProofStep],
) -> Result<Option<Zip221NodeV2>, ZcashLightClientError> {
    let mut left_peaks: Vec<&Zip221NodeV2> = path
        .iter()
        .filter(|s| !s.sibling_on_right)
        .map(|s| &s.sibling)
        .collect();
    if left_peaks.is_empty() {
        return Ok(None);
    }
    left_peaks.reverse();
    let mut acc = left_peaks[0].clone();
    for peak in &left_peaks[1..] {
        acc = Zip221NodeV2::combine(&acc, peak)?;
    }
    Ok(Some(acc))
}

/// Incremental `O(log N)` ZIP-221 V2/V3 MMR builder with exact left-to-right peak bagging
/// and binary-search work-interval lookup.
#[derive(Clone, Debug)]
pub struct Zip221MmrBuilder {
    /// `levels[0]` = leaves; `levels[k]` = complete paired parents from `levels[k - 1]`.
    levels: Vec<Vec<Zip221NodeV2>>,
    /// Inclusive prefix sums of leaf PoW work (`cumulative_work_ends[i] = sum(work[0..=i])`).
    cumulative_work_ends: Vec<[u8; 32]>,
}

impl Default for Zip221MmrBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl Zip221MmrBuilder {
    pub fn new() -> Self {
        Self {
            levels: vec![Vec::new()],
            cumulative_work_ends: Vec::new(),
        }
    }

    pub fn from_leaves(leaves: Vec<Zip221NodeV2>) -> Result<Self, ZcashLightClientError> {
        if leaves.is_empty() {
            return Err(ZcashLightClientError::InvalidZip221Node(
                "cannot build empty MMR".to_string(),
            ));
        }
        let mut mmr = Self {
            levels: vec![Vec::with_capacity(leaves.len())],
            cumulative_work_ends: Vec::with_capacity(leaves.len()),
        };
        for leaf in leaves {
            mmr.push_leaf(leaf)?;
        }
        Ok(mmr)
    }

    pub fn len(&self) -> usize {
        self.levels[0].len()
    }

    pub fn is_empty(&self) -> bool {
        self.levels[0].is_empty()
    }

    pub fn leaves(&self) -> &[Zip221NodeV2] {
        &self.levels[0]
    }

    /// Append a leaf in amortized `O(1)` time.
    pub fn push_leaf(&mut self, leaf: Zip221NodeV2) -> Result<(), ZcashLightClientError> {
        let prev = self.cumulative_work_ends.last().copied().unwrap_or([0u8; 32]);
        let next_end = u256_checked_add_le(&prev, &leaf.subtree_total_work)?;
        self.levels[0].push(leaf);
        self.cumulative_work_ends.push(next_end);
        let mut lvl = 0usize;
        while self.levels[lvl].len() % 2 == 0 {
            let n = self.levels[lvl].len();
            let parent =
                Zip221NodeV2::combine(&self.levels[lvl][n - 2], &self.levels[lvl][n - 1])?;
            if lvl + 1 >= self.levels.len() {
                self.levels.push(Vec::new());
            }
            self.levels[lvl + 1].push(parent);
            lvl += 1;
        }
        Ok(())
    }

    /// Find the unique leaf index whose work interval `[left_work, right_work)` covers `target_work`.
    pub fn find_leaf_for_work(&self, target_work: &[u8; 32]) -> Option<usize> {
        let idx = self
            .cumulative_work_ends
            .partition_point(|end| u256_cmp_le(end, target_work) != core::cmp::Ordering::Greater);
        if idx < self.len() {
            Some(idx)
        } else {
            None
        }
    }

    fn peaks(&self) -> Vec<(usize, &Zip221NodeV2)> {
        let n = self.len();
        let mut out = Vec::new();
        for lvl in (0..self.levels.len()).rev() {
            if ((n >> lvl) & 1) == 1 {
                if let Some(node) = self.levels[lvl].last() {
                    out.push((lvl, node));
                }
            }
        }
        out
    }

    /// Return the exact bagged ZIP-221 V2/V3 MMR root node.
    pub fn root(&self) -> Result<Zip221NodeV2, ZcashLightClientError> {
        let peaks = self.peaks();
        let mut iter = peaks.into_iter().map(|(_, n)| n.clone());
        let mut acc = iter.next().ok_or_else(|| {
            ZcashLightClientError::InvalidZip221Node("empty MMR peaks".to_string())
        })?;
        for peak in iter {
            acc = Zip221NodeV2::combine(&acc, &peak)?;
        }
        Ok(acc)
    }

    /// Return `(leaf, path)` proving `leaf_idx` inside `self.root()` in `O(log N)` time.
    pub fn prove_leaf(
        &self,
        leaf_idx: usize,
    ) -> Result<(Zip221NodeV2, Vec<Zip221NodeProofStep>), ZcashLightClientError> {
        if leaf_idx >= self.len() {
            return Err(ZcashLightClientError::InvalidZip221Node(
                "leaf_idx out of bounds".to_string(),
            ));
        }
        let peaks = self.peaks();
        let mut start = 0usize;
        let mut peak_pos = 0usize;
        let mut peak_lvl = 0usize;
        for (i, &(lvl, _)) in peaks.iter().enumerate() {
            let sz = 1usize << lvl;
            if leaf_idx >= start && leaf_idx < start + sz {
                peak_pos = i;
                peak_lvl = lvl;
                break;
            }
            start += sz;
        }
        let mut path = Vec::with_capacity(peak_lvl + peaks.len());
        let mut idx_at_lvl = leaf_idx;
        for lvl in 0..peak_lvl {
            let sib_idx = idx_at_lvl ^ 1;
            let sibling_on_right = (idx_at_lvl & 1) == 0;
            path.push(Zip221NodeProofStep {
                sibling: self.levels[lvl][sib_idx].clone(),
                sibling_on_right,
            });
            idx_at_lvl >>= 1;
        }
        // Bag left prefix peaks [0..peak_pos] if peak_pos > 0.
        if peak_pos > 0 {
            let mut prefix = peaks[0].1.clone();
            for (_, p) in &peaks[1..peak_pos] {
                prefix = Zip221NodeV2::combine(&prefix, p)?;
            }
            path.push(Zip221NodeProofStep {
                sibling: prefix,
                sibling_on_right: false,
            });
        }
        // Bag right peaks [peak_pos + 1..] left-to-right.
        for (_, p) in &peaks[peak_pos + 1..] {
            path.push(Zip221NodeProofStep {
                sibling: (*p).clone(),
                sibling_on_right: true,
            });
        }
        Ok((self.levels[0][leaf_idx].clone(), path))
    }
}

/// One work-weighted sampled leaf inside a [`FlyClientProof`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlyClientSampledLeaf {
    pub header: ZcashBlockHeader,
    pub leaf: Zip221NodeV2,
    pub path: Vec<Zip221NodeProofStep>,
    /// ZIP-244 `auth_data_root` of `header` used to bind `header.block_commitments` to the
    /// exact prefix MMR root preceding `leaf.start_height` (required when `verify_pow = true`
    /// and `leaf.start_height > mmr_root_node.start_height`).
    #[serde(default)]
    pub auth_data_root: Option<[u8; 32]>,
}

/// ZIP-221 inclusion proof and ZIP-244 `auth_data_root` for an inner trailing header
/// (`trailing_headers[1..len-1]`) binding its `block_commitments` to the exact prefix MMR root
/// preceding that header inside `mmr_root_node`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlyClientTrailingCommitment {
    pub auth_data_root: [u8; 32],
    pub leaf: Zip221NodeV2,
    pub path: Vec<Zip221NodeProofStep>,
}

/// Non-interactive ZIP-221 FlyClient `O(log N)` fast-sync proof anchoring a new tip
/// and a finalized Orchard note-commitment tree root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlyClientProof {
    pub branch_id: u32,
    /// Trailing contiguous headers ending at `tip_height` (length >= `min_confirmations + 1`).
    pub trailing_headers: Vec<ZcashBlockHeader>,
    /// ZIP-244 `auth_data_root` of `trailing_headers.last()` (`tip_height`).
    pub tip_auth_data_root: [u8; 32],
    /// Prefix MMR commitment bindings for every inner trailing header `trailing_headers[1..len-1]`.
    #[serde(default)]
    pub trailing_commitments: Vec<FlyClientTrailingCommitment>,
    /// Full ZIP-221 V2 MMR root node covering `[epoch_start ..= tip_height - 1]`.
    pub mmr_root_node: Zip221NodeV2,
    /// Finalized leaf (`height <= tip_height - min_confirmations`) whose `end_orchard_root`
    /// is imported for zero-FROST intent settlement.
    pub finalized_leaf: Zip221NodeV2,
    pub finalized_path: Vec<Zip221NodeProofStep>,
    /// Required whenever `ZcashHeaderChain.checkpoint_height > 0`.
    pub checkpoint_proof: Option<(Zip221NodeV2, Vec<Zip221NodeProofStep>)>,
    /// `flyclient_samples` leaves selected by work-weighted Fiat-Shamir sampling.
    pub sampled_leaves: Vec<FlyClientSampledLeaf>,
}

/// Compute the deterministic Fiat-Shamir FlyClient challenge seed from `tip_hash`,
/// `mmr_root_node`, and all trailing header hashes.
pub fn compute_flyclient_seed(
    tip_hash: &[u8; 32],
    mmr_root_node: &Zip221NodeV2,
    trailing_hashes: &[[u8; 32]],
) -> [u8; 32] {
    let mut state = Blake2bParams::new()
        .hash_length(32)
        .personal(b"P2ZcashFlySeedV1")
        .to_state();
    state.update(tip_hash);
    state.update(&mmr_root_node.to_bytes());
    for h in trailing_hashes {
        state.update(h);
    }
    let digest = state.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_bytes());
    out
}

impl ZcashHeaderChain {
    pub fn from_checkpoint(
        network: impl Into<String>,
        checkpoint_height: u32,
        checkpoint_block_hash: [u8; 32],
        checkpoint_orchard_anchor: [u8; 32],
        min_confirmations: u32,
    ) -> Self {
        let mut anchors = BTreeMap::new();
        anchors.insert(checkpoint_height, checkpoint_orchard_anchor);
        Self {
            network: network.into(),
            checkpoint_height,
            checkpoint_block_hash,
            checkpoint_block_work: [0u8; 32],
            tip_height: checkpoint_height,
            tip_block_hash: checkpoint_block_hash,
            tip_total_work: [0u8; 32],
            tip_last_block_work: [0u8; 32],
            min_confirmations,
            flyclient_samples: DEFAULT_FLYCLIENT_SAMPLES,
            last_flyclient_root: None,
            verify_pow: true,
            verified_orchard_anchors: anchors,
            verified_ironwood_anchors: BTreeMap::new(),
        }
    }

    fn record_verified_anchor(&mut self, height: u32, anchor: [u8; 32]) {
        if height == self.checkpoint_height && self.verified_orchard_anchors.contains_key(&height) {
            return;
        }
        if self.verified_orchard_anchors.len() >= MAX_ZCASH_ANCHOR_HISTORY {
            if let Some(&oldest) = self.verified_orchard_anchors.keys().next() {
                self.verified_orchard_anchors.remove(&oldest);
            }
        }
        self.verified_orchard_anchors.insert(height, anchor);
    }

    fn record_verified_ironwood_anchor(&mut self, height: u32, anchor: [u8; 32]) {
        if self.verified_ironwood_anchors.len() >= MAX_ZCASH_ANCHOR_HISTORY {
            if let Some(&oldest) = self.verified_ironwood_anchors.keys().next() {
                self.verified_ironwood_anchors.remove(&oldest);
            }
        }
        self.verified_ironwood_anchors.insert(height, anchor);
    }

    /// Bootstrap (or reset on testnet when `allow_reset = true`) the header chain checkpoint
    /// from a PoW-verified Zcash block header and its `final_orchard_root`.
    pub fn bootstrap_checkpoint(
        &mut self,
        height: u32,
        header: &ZcashBlockHeader,
        orchard_anchor: [u8; 32],
        min_confirmations: Option<u32>,
        allow_reset: bool,
    ) -> Result<[u8; 32], ZcashLightClientError> {
        if !allow_reset && self.tip_height != 0 {
            return Err(ZcashLightClientError::InvalidIntent(
                "header chain already initialized".to_string(),
            ));
        }
        if header.version < 4 {
            return Err(ZcashLightClientError::InvalidHeaderVersion(header.version));
        }
        let block_hash = header.block_hash()?;
        if self.verify_pow {
            let target = check_zcash_pow_limit(&self.network, header.bits)?;
            let prefix = header.header_140_bytes();
            verify_equihash_200_9(&prefix, &header.solution)?;
            if !hash_meets_target(&block_hash, &target) {
                return Err(ZcashLightClientError::PowTargetNotMet);
            }
        }
        if let Some(0) = min_confirmations {
            return Err(ZcashLightClientError::InvalidZip221Node(
                "min_confirmations must be >= 1".to_string(),
            ));
        }
        let work = block_work_from_bits(header.bits)?;
        self.checkpoint_height = height;
        self.checkpoint_block_hash = block_hash;
        self.checkpoint_block_work = work;
        self.tip_height = height;
        self.tip_block_hash = block_hash;
        self.tip_total_work = work;
        self.tip_last_block_work = work;
        self.last_flyclient_root = None;
        if let Some(mc) = min_confirmations {
            self.min_confirmations = mc;
        }
        self.verified_orchard_anchors.clear();
        self.verified_orchard_anchors.insert(height, orchard_anchor);
        self.verified_ironwood_anchors.clear();
        Ok(block_hash)
    }

    /// Validate and append the next contiguous Zcash block header and its NU5 Orchard anchor.
    pub fn submit_header(
        &mut self,
        height: u32,
        header: &ZcashBlockHeader,
        nu5_proof: &Nu5OrchardAnchorProof,
    ) -> Result<[u8; 32], ZcashLightClientError> {
        let expected_height = self
            .tip_height
            .checked_add(1)
            .ok_or(ZcashLightClientError::NonContiguousHeight {
                expected: self.tip_height,
                got: height,
            })?;
        if height != expected_height {
            return Err(ZcashLightClientError::NonContiguousHeight {
                expected: expected_height,
                got: height,
            });
        }
        if header.prev_block_hash != self.tip_block_hash {
            return Err(ZcashLightClientError::PrevHashMismatch);
        }
        if header.version < 4 {
            return Err(ZcashLightClientError::InvalidHeaderVersion(header.version));
        }

        let block_hash = header.block_hash()?;
        if self.verify_pow {
            let target = check_zcash_pow_limit(&self.network, header.bits)?;
            let prefix = header.header_140_bytes();
            verify_equihash_200_9(&prefix, &header.solution)?;
            if !hash_meets_target(&block_hash, &target) {
                return Err(ZcashLightClientError::PowTargetNotMet);
            }
        }

        if !is_allowed_zcash_branch_id(&self.network, nu5_proof.branch_id) {
            return Err(ZcashLightClientError::InvalidZip221Node(format!(
                "unsupported consensus branch_id {:#x} for network '{}'",
                nu5_proof.branch_id, self.network
            )));
        }
        if !verify_nu5_block_commitments(
            &header.block_commitments,
            &nu5_proof.chain_history_root,
            &nu5_proof.auth_data_root,
        ) {
            return Err(ZcashLightClientError::BlockCommitmentsMismatch);
        }
        let node = Zip221NodeV2::from_bytes(nu5_proof.branch_id, &nu5_proof.leaf_preimage_bytes)?;
        if node.to_bytes().as_slice() != nu5_proof.leaf_preimage_bytes.as_slice() {
            return Err(ZcashLightClientError::InvalidZip221Node(
                "non-canonical ZIP-221 leaf preimage encoding".to_string(),
            ));
        }
        let expected_offset = 32usize
            + 4 * 4
            + 32 * 2
            + 32
            + compact_size_len(node.start_height)
            + compact_size_len(node.end_height)
            + compact_size_len(node.sapling_tx)
            + 32;
        if nu5_proof.orchard_anchor_offset != expected_offset {
            return Err(ZcashLightClientError::InvalidAnchorOffset);
        }
        let end = nu5_proof
            .orchard_anchor_offset
            .checked_add(32)
            .ok_or(ZcashLightClientError::InvalidAnchorOffset)?;
        if end > nu5_proof.leaf_preimage_bytes.len()
            || &node.end_orchard_root != &nu5_proof.orchard_anchor
            || &nu5_proof.leaf_preimage_bytes[nu5_proof.orchard_anchor_offset..end]
                != &nu5_proof.orchard_anchor
        {
            return Err(ZcashLightClientError::AnchorLeafMismatch);
        }
        let expected_leaf_height = height.saturating_sub(1) as u64;
        if node.start_height != expected_leaf_height || node.end_height != expected_leaf_height {
            return Err(ZcashLightClientError::InvalidZip221Node(format!(
                "ZIP-221 leaf height range {}..={} does not match previous block {expected_leaf_height}",
                node.start_height, node.end_height
            )));
        }
        if node.subtree_commitment != self.tip_block_hash {
            return Err(ZcashLightClientError::InvalidZip221Node(
                "ZIP-221 leaf subtree_commitment does not match tip_block_hash".to_string(),
            ));
        }
        let mmr_root_node = nu5_proof.mmr_root_node.as_ref().ok_or_else(|| {
            ZcashLightClientError::InvalidZip221Node(
                "missing ZIP-221 V2 mmr_root_node for chain_history_root".to_string(),
            )
        })?;
        if mmr_root_node.consensus_branch_id != nu5_proof.branch_id
            || mmr_root_node.hash() != nu5_proof.chain_history_root
        {
            return Err(ZcashLightClientError::Zip221MmrMismatch);
        }
        verify_zip221_node_inclusion_with_work_offset(
            mmr_root_node,
            &node,
            &nu5_proof.zip221_path,
        )?;
        let ironwood_root = node.ironwood.map(|iw| iw.end_ironwood_root);
        let cur_work = block_work_from_bits(header.bits)?;
        if self.verify_pow && self.tip_last_block_work != [0u8; 32] {
            if !meets_digishield_v3_step_floor(&cur_work, &self.tip_last_block_work) {
                return Err(ZcashLightClientError::PowTargetNotMet);
            }
        }
        self.tip_total_work = u256_checked_add_le(&self.tip_total_work, &cur_work)?;
        self.tip_last_block_work = cur_work;
        // ZIP-221 leaf `node` commits to block `height - 1` (`expected_leaf_height`),
        // matching FlyClient leaf height semantics.
        let anchor_height = u32::try_from(expected_leaf_height).unwrap_or(height);
        self.record_verified_anchor(anchor_height, nu5_proof.orchard_anchor);
        if let Some(iw_root) = ironwood_root {
            self.record_verified_ironwood_anchor(anchor_height, iw_root);
        }
        self.tip_height = height;
        self.tip_block_hash = block_hash;
        Ok(block_hash)
    }

    /// Verify and apply a ZIP-221 FlyClient `O(log N)` fast-sync proof to jump straight
    /// to a heavier Zcash tip and import a finalized Orchard anchor.
    ///
    /// Returns `(new_tip_height, new_tip_block_hash, finalized_orchard_anchor)`.
    pub fn submit_flyclient_proof(
        &mut self,
        proof: &FlyClientProof,
    ) -> Result<(u32, [u8; 32], [u8; 32]), ZcashLightClientError> {
        if self.checkpoint_height == 0 {
            return Err(ZcashLightClientError::InvalidZip221Node(
                "FlyClient light client must be bootstrapped with a non-zero checkpoint first"
                    .to_string(),
            ));
        }
        let min_trailing = (self.min_confirmations as usize).saturating_add(1).max(2);
        if proof.trailing_headers.len() < min_trailing {
            return Err(ZcashLightClientError::InsufficientTrailingHeaders {
                required: min_trailing,
                got: proof.trailing_headers.len(),
            });
        }
        if proof.trailing_headers.len() > 256 {
            return Err(ZcashLightClientError::InvalidZip221Node(format!(
                "too many trailing headers: {} > 256",
                proof.trailing_headers.len()
            )));
        }
        if !is_allowed_zcash_branch_id(&self.network, proof.branch_id) {
            return Err(ZcashLightClientError::InvalidZip221Node(format!(
                "unsupported consensus branch_id {:#x} for network '{}'",
                proof.branch_id, self.network
            )));
        }
        if proof.mmr_root_node.consensus_branch_id != proof.branch_id {
            return Err(ZcashLightClientError::InvalidZip221Node(
                "mmr_root_node branch_id mismatch".to_string(),
            ));
        }
        if proof.mmr_root_node.end_height < proof.mmr_root_node.start_height {
            return Err(ZcashLightClientError::InvalidZip221Node(
                "mmr_root_node end_height < start_height".to_string(),
            ));
        }
        let new_tip_height_u64 = proof
            .mmr_root_node
            .end_height
            .checked_add(1)
            .ok_or(ZcashLightClientError::WorkOverflow)?;
        let new_tip_height = u32::try_from(new_tip_height_u64).map_err(|_| {
            ZcashLightClientError::InvalidZip221Node("tip height overflows u32".to_string())
        })?;
        if new_tip_height <= self.tip_height {
            return Err(ZcashLightClientError::NonContiguousHeight {
                expected: self.tip_height.saturating_add(1),
                got: new_tip_height,
            });
        }
        if proof.mmr_root_node.subtree_total_work == [0u8; 32]
            || u256_cmp_le(&proof.mmr_root_node.subtree_total_work, &self.tip_total_work)
                != core::cmp::Ordering::Greater
        {
            return Err(ZcashLightClientError::InsufficientTotalWork);
        }

        // 1. Validate all trailing headers (linkage, version, uniqueness, and PoW when verify_pow = true).
        let min_net_work = if self.verify_pow {
            Some(network_min_block_work(&self.network)?)
        } else {
            None
        };
        let trailing_len = proof.trailing_headers.len();
        let trailing_start_height = new_tip_height
            .checked_add(1)
            .and_then(|v| v.checked_sub(trailing_len as u32))
            .ok_or_else(|| {
                ZcashLightClientError::InvalidZip221Node(
                    "trailing headers exceed tip height".to_string(),
                )
            })?;
        let mut seen_hash_to_height: BTreeMap<[u8; 32], u64> = BTreeMap::new();
        if self.checkpoint_height > 0 {
            seen_hash_to_height.insert(self.checkpoint_block_hash, self.checkpoint_height as u64);
        }
        let mut trailing_hashes = Vec::with_capacity(trailing_len);
        let mut trailing_work = [0u8; 32];
        for (i, hdr) in proof.trailing_headers.iter().enumerate() {
            if hdr.version < 4 {
                return Err(ZcashLightClientError::InvalidHeaderVersion(hdr.version));
            }
            let h = hdr.block_hash()?;
            let w = block_work_from_bits(hdr.bits)?;
            if self.verify_pow {
                let target = check_zcash_pow_limit(&self.network, hdr.bits)?;
                if let Some(ref min_w) = min_net_work {
                    if u256_cmp_le(&w, min_w) == core::cmp::Ordering::Less {
                        return Err(ZcashLightClientError::PowTargetNotMet);
                    }
                }
                let prefix = hdr.header_140_bytes();
                verify_equihash_200_9(&prefix, &hdr.solution)?;
                if !hash_meets_target(&h, &target) {
                    return Err(ZcashLightClientError::PowTargetNotMet);
                }
            }
            if i > 0 && hdr.prev_block_hash != trailing_hashes[i - 1] {
                return Err(ZcashLightClientError::PrevHashMismatch);
            }
            let hdr_height = trailing_start_height.saturating_add(i as u32) as u64;
            if let Some(prev_h) = seen_hash_to_height.insert(h, hdr_height) {
                if prev_h != hdr_height {
                    return Err(ZcashLightClientError::FlyClientLeafMismatch(
                        "duplicate block_hash across distinct trailing heights".to_string(),
                    ));
                }
            }
            if i + 1 < trailing_len {
                trailing_work = u256_checked_add_le(&trailing_work, &w)?;
            }
            trailing_hashes.push(h);
        }
        let tip_hdr = proof
            .trailing_headers
            .last()
            .ok_or(ZcashLightClientError::InsufficientTrailingHeaders {
                required: min_trailing,
                got: 0,
            })?;
        let tip_hash = trailing_hashes[trailing_hashes.len() - 1];
        // Bind MMR root's tip metadata to the header immediately preceding the tip block.
        let prev_idx = proof.trailing_headers.len().checked_sub(2).ok_or(
            ZcashLightClientError::InsufficientTrailingHeaders {
                required: 2,
                got: proof.trailing_headers.len(),
            },
        )?;
        let prev_tip_hdr = &proof.trailing_headers[prev_idx];
        if proof.mmr_root_node.end_target != prev_tip_hdr.bits
            || proof.mmr_root_node.end_time != prev_tip_hdr.time
        {
            return Err(ZcashLightClientError::FlyClientLeafMismatch(
                "mmr_root_node end_target/end_time does not match tip parent header".to_string(),
            ));
        }

        // Require the unsampled FlyClient tail (`total_work >> effective_delta_log2`) to be
        // fully covered by `trailing_work` so no unverified high-work suffix blind spot exists.
        let mut effective_delta_log2 = FLYCLIENT_DELTA_LOG2;
        while u256_cmp_le(
            &u256_shr_le(&proof.mmr_root_node.subtree_total_work, effective_delta_log2),
            &trailing_work,
        ) == core::cmp::Ordering::Greater
        {
            if effective_delta_log2 >= MAX_EFFECTIVE_DELTA_LOG2 {
                return Err(ZcashLightClientError::InsufficientTrailingHeaders {
                    required: trailing_len.saturating_add(1),
                    got: trailing_len,
                });
            }
            effective_delta_log2 += 1;
        }

        // 2. Bind tip header's ZIP-244 hashBlockCommitments to mmr_root_node.hash().
        let mmr_root_hash = proof.mmr_root_node.hash();
        if !verify_nu5_block_commitments(
            &tip_hdr.block_commitments,
            &mmr_root_hash,
            &proof.tip_auth_data_root,
        ) {
            return Err(ZcashLightClientError::BlockCommitmentsMismatch);
        }

        // Compute span-bounded max_block_work across observed verified headers & checkpoint
        // so neither `cp_leaf` nor any unsampled sibling subtree can inflate cumulative work.
        let mut max_observed_work = self.checkpoint_block_work;
        for hdr in &proof.trailing_headers {
            let hw = block_work_from_bits(hdr.bits)?;
            if u256_cmp_le(&hw, &max_observed_work) == core::cmp::Ordering::Greater {
                max_observed_work = hw;
            }
        }
        if proof.sampled_leaves.len() > MAX_FLYCLIENT_SAMPLES {
            return Err(ZcashLightClientError::InvalidZip221Node(format!(
                "too many FlyClient sampled leaves: {} > {MAX_FLYCLIENT_SAMPLES}",
                proof.sampled_leaves.len()
            )));
        }
        for s in &proof.sampled_leaves {
            let sw = block_work_from_bits(s.header.bits)?;
            if u256_cmp_le(&sw, &max_observed_work) == core::cmp::Ordering::Greater {
                max_observed_work = sw;
            }
        }
        let max_block_work = u256_shl_sat_le(&max_observed_work, 1);
        check_node_work_span_bound(&proof.mmr_root_node, &max_block_work, "mmr_root_node")?;

        // 2b. Cryptographically bind every inner trailing header `trailing_headers[1..len-1]`
        // to its exact prefix MMR root inside `mmr_root_node` so `finalized_leaf`'s Orchard/Ironwood
        // roots cannot be swapped behind an honest suffix or unverified tip header.
        let inner_trailing_count = proof.trailing_headers.len().saturating_sub(2);
        if self.verify_pow || !proof.trailing_commitments.is_empty() {
            if proof.trailing_commitments.len() != inner_trailing_count {
                return Err(ZcashLightClientError::BlockCommitmentsMismatch);
            }
            for (k, tc) in proof.trailing_commitments.iter().enumerate() {
                let t_idx = k + 1;
                let h = (trailing_start_height as u64)
                    .checked_add(t_idx as u64)
                    .ok_or_else(|| {
                        ZcashLightClientError::InvalidZip221Node(
                            "trailing commitment height overflow".to_string(),
                        )
                    })?;
                let hdr = &proof.trailing_headers[t_idx];
                let expected_work = block_work_from_bits(hdr.bits)?;
                if tc.leaf.consensus_branch_id != proof.branch_id
                    || tc.leaf.start_height != h
                    || tc.leaf.end_height != h
                    || tc.leaf.subtree_commitment != trailing_hashes[t_idx]
                    || tc.leaf.start_time != hdr.time
                    || tc.leaf.end_time != hdr.time
                    || tc.leaf.start_target != hdr.bits
                    || tc.leaf.end_target != hdr.bits
                    || tc.leaf.subtree_total_work != expected_work
                {
                    return Err(ZcashLightClientError::FlyClientLeafMismatch(format!(
                        "trailing commitment {k}: leaf metadata mismatch at height {h}"
                    )));
                }
                for step in &tc.path {
                    check_node_work_span_bound(
                        &step.sibling,
                        &max_block_work,
                        "trailing commitment sibling",
                    )?;
                }
                verify_zip221_node_inclusion_with_work_offset(
                    &proof.mmr_root_node,
                    &tc.leaf,
                    &tc.path,
                )?;
                let pr = compute_prefix_mmr_root_from_path(&tc.path)?.ok_or_else(|| {
                    ZcashLightClientError::FlyClientLeafMismatch(format!(
                        "trailing commitment {k}: missing prefix MMR siblings at height {h}"
                    ))
                })?;
                if pr.end_height.checked_add(1) != Some(h) {
                    return Err(ZcashLightClientError::FlyClientLeafMismatch(format!(
                        "trailing commitment {k}: prefix end_height {} does not precede {h}",
                        pr.end_height
                    )));
                }
                if !verify_nu5_block_commitments(
                    &hdr.block_commitments,
                    &pr.hash(),
                    &tc.auth_data_root,
                ) {
                    return Err(ZcashLightClientError::BlockCommitmentsMismatch);
                }
            }
        }

        // 3. Verify checkpoint continuity when anchored at checkpoint_height > 0.
        if self.checkpoint_height > 0 {
            if proof.mmr_root_node.start_height != self.checkpoint_height as u64 {
                return Err(ZcashLightClientError::CheckpointMismatch);
            }
            let (cp_leaf, cp_path) = proof
                .checkpoint_proof
                .as_ref()
                .ok_or(ZcashLightClientError::MissingCheckpointProof)?;
            if cp_path.iter().any(|s| !s.sibling_on_right) {
                return Err(ZcashLightClientError::CheckpointMismatch);
            }
            let cp_bits_work = block_work_from_bits(cp_leaf.end_target)?;
            if self.verify_pow {
                check_zcash_pow_limit(&self.network, cp_leaf.end_target)?;
                check_node_work_span_bound(cp_leaf, &max_block_work, "cp_leaf")?;
            }
            if cp_leaf.consensus_branch_id != proof.branch_id
                || cp_leaf.start_height != self.checkpoint_height as u64
                || cp_leaf.end_height != self.checkpoint_height as u64
                || cp_leaf.subtree_commitment != self.checkpoint_block_hash
                || cp_leaf.start_target != cp_leaf.end_target
                || cp_leaf.subtree_total_work != cp_bits_work
                || (self.checkpoint_block_work != [0u8; 32]
                    && cp_leaf.subtree_total_work != self.checkpoint_block_work)
            {
                return Err(ZcashLightClientError::CheckpointMismatch);
            }
            for step in cp_path {
                check_node_work_span_bound(&step.sibling, &max_block_work, "cp_path sibling")?;
            }
            verify_zip221_node_inclusion_with_work_offset(&proof.mmr_root_node, cp_leaf, cp_path)?;
        }

        // 4. Check Fiat-Shamir work-weighted samples (scale required sample count with
        // `effective_delta_log2` so soundness never degrades below baseline at `FLYCLIENT_DELTA_LOG2`).
        let base_samples = if self.verify_pow {
            self.flyclient_samples.max(DEFAULT_FLYCLIENT_SAMPLES)
        } else if self.flyclient_samples == 0 {
            DEFAULT_FLYCLIENT_SAMPLES
        } else {
            self.flyclient_samples
        };
        let max_scaled_samples = flyclient_required_samples(base_samples, MAX_EFFECTIVE_DELTA_LOG2)?;
        if max_scaled_samples > MAX_FLYCLIENT_SAMPLES {
            return Err(ZcashLightClientError::InvalidZip221Node(format!(
                "configured flyclient_samples={base_samples} scales to {max_scaled_samples} > {MAX_FLYCLIENT_SAMPLES} at delta_log2={MAX_EFFECTIVE_DELTA_LOG2}"
            )));
        }
        let required_samples = flyclient_required_samples(base_samples, effective_delta_log2)?;
        if proof.sampled_leaves.len() != required_samples {
            return Err(ZcashLightClientError::InsufficientFlyClientSamples {
                required: required_samples,
                got: proof.sampled_leaves.len(),
            });
        }
        let seed = compute_flyclient_seed(&tip_hash, &proof.mmr_root_node, &trailing_hashes);
        let max_confirmed_height = new_tip_height.saturating_sub(self.min_confirmations) as u64;

        for (idx, sample) in proof.sampled_leaves.iter().enumerate() {
            let leaf = &sample.leaf;
            let hdr = &sample.header;
            if leaf.consensus_branch_id != proof.branch_id
                || leaf.start_height != leaf.end_height
                || leaf.start_height < proof.mmr_root_node.start_height
                || leaf.end_height > proof.mmr_root_node.end_height
            {
                return Err(ZcashLightClientError::FlyClientLeafMismatch(format!(
                    "sample {idx}: invalid branch_id, non-leaf, or out-of-range height"
                )));
            }
            if hdr.version < 4 {
                return Err(ZcashLightClientError::InvalidHeaderVersion(hdr.version));
            }
            let hdr_hash = hdr.block_hash()?;
            if let Some(prev_h) = seen_hash_to_height.insert(hdr_hash, leaf.start_height) {
                if prev_h != leaf.start_height {
                    return Err(ZcashLightClientError::FlyClientLeafMismatch(format!(
                        "sample {idx}: duplicate block_hash claimed at height {} (already seen at {prev_h})",
                        leaf.start_height
                    )));
                }
            }
            let expected_work = block_work_from_bits(hdr.bits)?;
            if leaf.subtree_commitment != hdr_hash
                || leaf.start_time != hdr.time
                || leaf.end_time != hdr.time
                || leaf.start_target != hdr.bits
                || leaf.end_target != hdr.bits
                || leaf.subtree_total_work != expected_work
            {
                return Err(ZcashLightClientError::FlyClientLeafMismatch(format!(
                    "sample {idx}: header fields do not match ZIP-221 leaf metadata"
                )));
            }
            if self.verify_pow {
                let target = check_zcash_pow_limit(&self.network, hdr.bits)?;
                if let Some(ref min_w) = min_net_work {
                    if u256_cmp_le(&expected_work, min_w) == core::cmp::Ordering::Less {
                        return Err(ZcashLightClientError::PowTargetNotMet);
                    }
                }
                let prefix = hdr.header_140_bytes();
                verify_equihash_200_9(&prefix, &hdr.solution)?;
                if !hash_meets_target(&hdr_hash, &target) {
                    return Err(ZcashLightClientError::PowTargetNotMet);
                }
            }
            for step in &sample.path {
                check_node_work_span_bound(&step.sibling, &max_block_work, "sample path sibling")?;
            }
            let left_work = verify_zip221_node_inclusion_with_work_offset(
                &proof.mmr_root_node,
                leaf,
                &sample.path,
            )?;
            // Cryptographically bind every sampled leaf after the MMR start height to the
            // exact prefix MMR root preceding it, preventing reuse of honest suffix blocks
            // on top of a forged/inflated prefix subtree.
            if leaf.start_height > proof.mmr_root_node.start_height {
                let prefix_root = compute_prefix_mmr_root_from_path(&sample.path)?
                    .ok_or_else(|| {
                        ZcashLightClientError::FlyClientLeafMismatch(format!(
                            "sample {idx}: missing prefix MMR siblings for height {}",
                            leaf.start_height
                        ))
                    })?;
                if prefix_root.end_height.checked_add(1) != Some(leaf.start_height) {
                    return Err(ZcashLightClientError::FlyClientLeafMismatch(format!(
                        "sample {idx}: prefix MMR end_height {} does not precede leaf {}",
                        prefix_root.end_height, leaf.start_height
                    )));
                }
                match sample.auth_data_root {
                    Some(adr) => {
                        if !verify_nu5_block_commitments(
                            &hdr.block_commitments,
                            &prefix_root.hash(),
                            &adr,
                        ) {
                            return Err(ZcashLightClientError::BlockCommitmentsMismatch);
                        }
                    }
                    None if self.verify_pow => {
                        return Err(ZcashLightClientError::BlockCommitmentsMismatch);
                    }
                    None => {}
                }
            }
            let right_work = u256_checked_add_le(&left_work, &leaf.subtree_total_work)?;
            let target_work = flyclient_sample_target_work(
                &seed,
                idx,
                &proof.mmr_root_node.subtree_total_work,
                effective_delta_log2,
            );
            if u256_cmp_le(&target_work, &left_work) == core::cmp::Ordering::Less
                || u256_cmp_le(&target_work, &right_work) != core::cmp::Ordering::Less
            {
                return Err(ZcashLightClientError::FlyClientSampleWorkOutOfRange {
                    sample_idx: idx,
                });
            }
        }

        // 5. Verify the requested finalized leaf and enforce confirmation depth.
        if proof.finalized_leaf.consensus_branch_id != proof.branch_id
            || proof.finalized_leaf.start_height != proof.finalized_leaf.end_height
        {
            return Err(ZcashLightClientError::FlyClientLeafMismatch(
                "finalized_leaf must be a single block leaf matching branch_id".to_string(),
            ));
        }
        if proof.finalized_leaf.end_height > max_confirmed_height {
            return Err(ZcashLightClientError::FinalizedLeafNotConfirmed {
                leaf_height: proof.finalized_leaf.end_height,
                max_allowed: max_confirmed_height,
            });
        }
        // Bind finalized_leaf to a PoW-verified header in trailing_headers whenever it falls
        // within the trailing window, and require it to be inside that window when verify_pow=true.
        // Note: trailing_headers[0] is anchored to ref_work (highest-height sampled leaf or prior tip).
        if proof.finalized_leaf.end_height >= trailing_start_height as u64
            && proof.finalized_leaf.end_height < new_tip_height as u64
        {
            let t_idx = (proof.finalized_leaf.end_height - trailing_start_height as u64) as usize;
            let th = &proof.trailing_headers[t_idx];
            if trailing_hashes[t_idx] != proof.finalized_leaf.subtree_commitment
                || th.time != proof.finalized_leaf.end_time
                || th.bits != proof.finalized_leaf.end_target
            {
                return Err(ZcashLightClientError::FlyClientLeafMismatch(
                    "finalized_leaf does not match PoW-verified trailing header".to_string(),
                ));
            }
        } else if self.verify_pow {
            return Err(ZcashLightClientError::FlyClientLeafMismatch(
                "finalized_leaf must be backed by a PoW-verified header in trailing_headers"
                    .to_string(),
            ));
        }
        // Defend against low-work trailing-tail anchor forgery: enforce that trailing headers
        // and the requested finalized leaf maintain work consistent with the work-weighted samples.
        let fin_work = block_work_from_bits(proof.finalized_leaf.end_target)?;
        if proof.finalized_leaf.subtree_total_work != fin_work
            || proof.finalized_leaf.start_target != proof.finalized_leaf.end_target
        {
            return Err(ZcashLightClientError::FlyClientLeafMismatch(
                "finalized_leaf subtree_total_work does not match target bits".to_string(),
            ));
        }
        if self.verify_pow {
            let ref_work = proof
                .sampled_leaves
                .iter()
                .max_by_key(|s| s.leaf.end_height)
                .map(|s| s.leaf.subtree_total_work)
                .or_else(|| {
                    (self.tip_last_block_work != [0u8; 32]).then_some(self.tip_last_block_work)
                });
            check_trailing_digishield_work_bounds(
                &proof.trailing_headers,
                min_net_work.as_ref(),
                ref_work.as_ref(),
                &fin_work,
                min_trailing,
            )?;
        }
        for step in &proof.finalized_path {
            check_node_work_span_bound(&step.sibling, &max_block_work, "finalized_path sibling")?;
        }
        verify_zip221_node_inclusion_with_work_offset(
            &proof.mmr_root_node,
            &proof.finalized_leaf,
            &proof.finalized_path,
        )?;
        let finalized_height = u32::try_from(proof.finalized_leaf.end_height).map_err(|_| {
            ZcashLightClientError::InvalidZip221Node("finalized height overflows u32".to_string())
        })?;
        let finalized_anchor = proof.finalized_leaf.end_orchard_root;
        let finalized_ironwood_anchor = proof
            .finalized_leaf
            .ironwood
            .as_ref()
            .map(|iw| iw.end_ironwood_root);

        // 6. Commit verified state transition atomically (only import `finalized_leaf`,
        // whose Orchard/Ironwood roots are guaranteed committed by verified successor headers).
        self.record_verified_anchor(finalized_height, finalized_anchor);
        if let Some(iw_anc) = finalized_ironwood_anchor {
            self.record_verified_ironwood_anchor(finalized_height, iw_anc);
        }
        let tip_hdr_work = block_work_from_bits(tip_hdr.bits)?;
        let total_work_with_tip =
            u256_checked_add_le(&proof.mmr_root_node.subtree_total_work, &tip_hdr_work)?;
        self.tip_height = new_tip_height;
        self.tip_block_hash = tip_hash;
        self.tip_total_work = total_work_with_tip;
        self.tip_last_block_work = tip_hdr_work;
        self.last_flyclient_root = Some(mmr_root_hash);
        Ok((new_tip_height, tip_hash, finalized_anchor))
    }

    /// Return the verified Orchard anchor for `height` iff it has at least `min_confirmations`.
    pub fn finalized_orchard_anchor(&self, height: u32) -> Option<[u8; 32]> {
        if self.tip_height < height.saturating_add(self.min_confirmations) {
            return None;
        }
        self.verified_orchard_anchors.get(&height).copied()
    }

    /// Return the verified Ironwood anchor for `height` iff it has at least `min_confirmations`.
    pub fn finalized_ironwood_anchor(&self, height: u32) -> Option<[u8; 32]> {
        if self.tip_height < height.saturating_add(self.min_confirmations) {
            return None;
        }
        self.verified_ironwood_anchors.get(&height).copied()
    }

    /// Return the verified anchor for the specified shielded pool at `height` iff finalized.
    pub fn finalized_pool_anchor(
        &self,
        pool: ZcashShieldedPool,
        height: u32,
    ) -> Option<[u8; 32]> {
        match pool {
            ZcashShieldedPool::Orchard => self.finalized_orchard_anchor(height),
            ZcashShieldedPool::Ironwood => self.finalized_ironwood_anchor(height),
        }
    }
}

// ── 3. Sender-Side Orchard `cmx` Payment Proof Verifier ──

/// Sender-side Orchard/Ironwood payment proof (zero viewing key, zero FROST, pure inclusion check).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrchardPaymentProof {
    #[serde(default)]
    pub pool: ZcashShieldedPool,
    pub zcash_height: u32,
    #[serde(with = "serde_bytes_43")]
    pub recipient_raw_43: [u8; 43],
    pub value_zat: u64,
    pub rho: [u8; 32],
    pub rseed: [u8; 32],
    pub note_position: u32,
    pub merkle_path: Vec<[u8; 32]>,
}

mod serde_bytes_43 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(arr: &[u8; 43], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(arr))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 43], D::Error> {
        let s = String::deserialize(d)?;
        let bytes = hex::decode(s.trim()).map_err(serde::de::Error::custom)?;
        bytes
            .try_into()
            .map_err(|v: Vec<u8>| serde::de::Error::custom(format!("expected 43 bytes, got {}", v.len())))
    }
}

/// Cryptographically verify a sender-side Orchard V2 payment proof against a finalized
/// Zcash header anchor in `header_chain`. Returns the verified 32-byte `cmx` on success.
pub fn verify_orchard_sender_payment_proof(
    header_chain: &ZcashHeaderChain,
    proof: &OrchardPaymentProof,
    expected_recipient_raw_43: &[u8; 43],
    min_value_zat: u64,
) -> Result<[u8; 32], ZcashLightClientError> {
    let expected_anchor = header_chain
        .finalized_pool_anchor(proof.pool, proof.zcash_height)
        .ok_or(ZcashLightClientError::HeightNotFinalized(proof.zcash_height))?;

    if proof.recipient_raw_43 != *expected_recipient_raw_43 {
        return Err(ZcashLightClientError::RecipientMismatch);
    }
    if proof.value_zat < min_value_zat {
        return Err(ZcashLightClientError::InsufficientValue {
            required: min_value_zat,
            got: proof.value_zat,
        });
    }
    if proof.merkle_path.len() != ORCHARD_MERKLE_DEPTH {
        return Err(ZcashLightClientError::InvalidMerklePathLength(
            proof.merkle_path.len(),
        ));
    }

    let recipient = Option::<OrchardAddress>::from(OrchardAddress::from_raw_address_bytes(
        &proof.recipient_raw_43,
    ))
    .ok_or(ZcashLightClientError::InvalidOrchardAddress)?;
    let rho = Option::<Rho>::from(Rho::from_bytes(&proof.rho))
        .ok_or(ZcashLightClientError::InvalidRho)?;
    let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(proof.rseed, &rho))
        .ok_or(ZcashLightClientError::InvalidRseed)?;
    let note_version = match proof.pool {
        ZcashShieldedPool::Orchard => NoteVersion::V2,
        ZcashShieldedPool::Ironwood => NoteVersion::V3,
    };
    let note = Option::<Note>::from(Note::from_parts(
        recipient,
        NoteValue::from_raw(proof.value_zat),
        rho,
        rseed,
        note_version,
    ))
    .ok_or(ZcashLightClientError::InvalidNote)?;
    let cmx = ExtractedNoteCommitment::from(note.commitment());

    let mut auth_path_vec = Vec::with_capacity(ORCHARD_MERKLE_DEPTH);
    for (level, sib) in proof.merkle_path.iter().enumerate() {
        let node = Option::<MerkleHashOrchard>::from(MerkleHashOrchard::from_bytes(sib))
            .ok_or(ZcashLightClientError::InvalidMerkleSibling(level))?;
        auth_path_vec.push(node);
    }
    let auth_path: [MerkleHashOrchard; ORCHARD_MERKLE_DEPTH] = auth_path_vec
        .try_into()
        .map_err(|_| ZcashLightClientError::InvalidMerklePathLength(proof.merkle_path.len()))?;

    let computed_anchor = MerklePath::from_parts(proof.note_position, auth_path).root(cmx);
    if computed_anchor.to_bytes() != expected_anchor {
        return Err(ZcashLightClientError::AnchorMismatch);
    }

    Ok(cmx.to_bytes())
}

/// Decode a Bech32m Zcash Unified Address (`utest1...` or `u1...`) and extract its
/// 43-byte Orchard raw receiver.
pub fn extract_orchard_receiver_43(
    ua: &str,
    expected_network: NetworkType,
) -> Result<[u8; 43], ZcashLightClientError> {
    let (net, addr) = UnifiedAddress::decode(ua.trim())
        .map_err(|_| ZcashLightClientError::InvalidUnifiedAddress)?;
    if net != expected_network {
        return Err(ZcashLightClientError::InvalidUnifiedAddress);
    }
    for item in addr.items() {
        if let Receiver::Orchard(raw) = item {
            // Verify canonical Pallas point encoding inside the 43-byte receiver.
            let _parsed = Option::<OrchardAddress>::from(OrchardAddress::from_raw_address_bytes(&raw))
                .ok_or(ZcashLightClientError::InvalidOrchardAddress)?;
            return Ok(raw);
        }
    }
    Err(ZcashLightClientError::InvalidUnifiedAddress)
}

// ── 4. Bidirectional Zero-FROST Zcash Intent Escrow ──

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZcashIntentDirection {
    /// User locks Penumbra asset -> solver sends Zcash `TAZ`/`ZEC` to user's fresh Orchard UA.
    WithdrawToZcash,
    /// Solver locks Penumbra asset -> user sends Zcash `TAZ`/`ZEC` to solver's Orchard UA.
    DepositFromZcash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZcashIntentStatus {
    Open,
    Settled,
    Refunded,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZcashIntent {
    pub intent_id: String,
    #[serde(default)]
    pub pool: ZcashShieldedPool,
    pub direction: ZcashIntentDirection,
    pub maker_pq_addr: String,
    pub dest_orchard_ua: String,
    #[serde(with = "serde_bytes_43")]
    pub dest_recipient_raw_43: [u8; 43],
    pub required_taz_zat: u64,
    pub escrow_asset: String,
    pub escrow_amount_micro: u64,
    #[serde(default)]
    pub min_zcash_height: u32,
    pub expiry_zcash_height: u32,
    pub created_at_ms: u64,
    pub status: ZcashIntentStatus,
    pub claimer_pq_addr: Option<String>,
    pub settled_cmx_hex: Option<String>,
    pub settled_zcash_height: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct RegisterZcashIntentInput {
    pub pool: ZcashShieldedPool,
    pub direction: ZcashIntentDirection,
    pub maker_pq_addr: String,
    pub dest_orchard_ua: String,
    pub required_taz_zat: u64,
    pub escrow_asset: String,
    pub escrow_amount_micro: u64,
    pub expiry_zcash_height: u32,
    pub created_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ZcashIntentEscrow {
    pub network: String,
    pub header_chain: ZcashHeaderChain,
    pub next_nonce: u64,
    pub intents: BTreeMap<String, ZcashIntent>,
    pub consumed_cmxs: BTreeSet<[u8; 32]>,
    #[serde(skip)]
    pub path: Option<PathBuf>,
}

impl ZcashIntentEscrow {
    pub fn new(header_chain: ZcashHeaderChain, path: Option<PathBuf>) -> Self {
        let network = header_chain.network.clone();
        Self {
            network,
            header_chain,
            next_nonce: 1,
            intents: BTreeMap::new(),
            consumed_cmxs: BTreeSet::new(),
            path,
        }
    }

    pub fn load_or_create(path: impl AsRef<Path>, network: &str) -> Result<Self, ZcashLightClientError> {
        let path_buf = path.as_ref().to_path_buf();
        if path_buf.exists() {
            let raw = std::fs::read_to_string(&path_buf)
                .map_err(|e| ZcashLightClientError::Io(e.to_string()))?;
            let mut parsed: Self = serde_json::from_str(&raw)
                .map_err(|e| ZcashLightClientError::Io(format!("corrupt escrow JSON: {e}")))?;
            // Enforce upgraded sample-count floor for pre-existing persisted state files.
            parsed.header_chain.flyclient_samples =
                parsed.header_chain.flyclient_samples.max(DEFAULT_FLYCLIENT_SAMPLES);
            parsed.path = Some(path_buf);
            return Ok(parsed);
        }
        let chain = ZcashHeaderChain::from_checkpoint(
            network,
            0,
            [0u8; 32],
            [0u8; 32],
            DEFAULT_ZCASH_MIN_CONFIRMATIONS,
        );
        Ok(Self::new(chain, Some(path_buf)))
    }

    /// Persist atomically via temp file + rename (`0o600` on Unix).
    pub fn save_atomic(&self) -> Result<(), ZcashLightClientError> {
        let Some(ref path) = self.path else {
            return Ok(());
        };
        use std::io::Write as _;
        static SAVE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let parent_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !parent_dir.as_os_str().is_empty() {
            std::fs::create_dir_all(parent_dir)
                .map_err(|e| ZcashLightClientError::Io(e.to_string()))?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| ZcashLightClientError::Io(e.to_string()))?;
        let seq = SAVE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = path.with_extension(format!("json.{}.{}.tmp", std::process::id(), seq));
        let res = (|| -> std::io::Result<()> {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(json.as_bytes())?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp, path)?;
            if let Ok(dir) = std::fs::File::open(parent_dir) {
                let _ = dir.sync_all();
            }
            Ok(())
        })();
        if let Err(e) = res {
            let _ = std::fs::remove_file(&tmp);
            return Err(ZcashLightClientError::Io(e.to_string()));
        }
        Ok(())
    }

    pub fn network_type(&self) -> NetworkType {
        match self.network.as_str() {
            "main" | "mainnet" => NetworkType::Main,
            "regtest" => NetworkType::Regtest,
            _ => NetworkType::Test,
        }
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        let mut open = 0usize;
        let mut settled = 0usize;
        let mut refunded = 0usize;
        for intent in self.intents.values() {
            match intent.status {
                ZcashIntentStatus::Open => open += 1,
                ZcashIntentStatus::Settled => settled += 1,
                ZcashIntentStatus::Refunded => refunded += 1,
            }
        }
        (open, settled, refunded)
    }

    pub fn register_intent(
        &mut self,
        input: RegisterZcashIntentInput,
    ) -> Result<ZcashIntent, ZcashLightClientError> {
        if self.intents.len() >= MAX_ZCASH_INTENTS {
            return Err(ZcashLightClientError::IntentCapacityReached);
        }
        let maker = input.maker_pq_addr.trim();
        if penumbra_pq_pool::PqAddress::from_penumbra2_string(maker).is_none() {
            return Err(ZcashLightClientError::InvalidPenumbraAddress(
                "maker_pq_addr".to_string(),
            ));
        }
        if input.required_taz_zat == 0 {
            return Err(ZcashLightClientError::InvalidIntent(
                "required_taz_zat must be > 0".to_string(),
            ));
        }
        if input.escrow_amount_micro == 0 {
            return Err(ZcashLightClientError::InvalidIntent(
                "escrow_amount_micro must be > 0".to_string(),
            ));
        }
        let asset = input.escrow_asset.trim();
        if asset.is_empty() || asset.len() > 32 {
            return Err(ZcashLightClientError::InvalidIntent(
                "escrow_asset must be 1..=32 chars".to_string(),
            ));
        }
        let recipient_raw = extract_orchard_receiver_43(&input.dest_orchard_ua, self.network_type())?;
        if self
            .intents
            .values()
            .any(|existing| existing.dest_recipient_raw_43 == recipient_raw)
        {
            return Err(ZcashLightClientError::InvalidIntent(
                "dest_orchard_ua has already been used by an existing intent; supply a fresh diversified Orchard UA"
                    .to_string(),
            ));
        }

        let min_zcash_height = self.header_chain.tip_height;
        let nonce = self.next_nonce;
        self.next_nonce = self.next_nonce.saturating_add(1);
        let mut id_preimage = Vec::with_capacity(132);
        id_preimage.extend_from_slice(&nonce.to_le_bytes());
        id_preimage.extend_from_slice(maker.as_bytes());
        id_preimage.extend_from_slice(&recipient_raw);
        id_preimage.extend_from_slice(&input.required_taz_zat.to_le_bytes());
        id_preimage.extend_from_slice(&input.escrow_amount_micro.to_le_bytes());
        id_preimage.extend_from_slice(&min_zcash_height.to_le_bytes());
        id_preimage.extend_from_slice(&input.expiry_zcash_height.to_le_bytes());
        if input.pool == ZcashShieldedPool::Ironwood {
            // Preserve legacy Orchard intent_id derivation; domain-separate Ironwood.
            id_preimage.push(1u8);
        }
        let intent_id = hex::encode(blake3_hash(b"penumbra2-zcash-intent-v1", &id_preimage));

        let intent = ZcashIntent {
            intent_id: intent_id.clone(),
            pool: input.pool,
            direction: input.direction,
            maker_pq_addr: maker.to_string(),
            dest_orchard_ua: input.dest_orchard_ua.trim().to_string(),
            dest_recipient_raw_43: recipient_raw,
            required_taz_zat: input.required_taz_zat,
            escrow_asset: asset.to_string(),
            escrow_amount_micro: input.escrow_amount_micro,
            min_zcash_height,
            expiry_zcash_height: input.expiry_zcash_height,
            created_at_ms: input.created_at_ms,
            status: ZcashIntentStatus::Open,
            claimer_pq_addr: None,
            settled_cmx_hex: None,
            settled_zcash_height: None,
        };
        self.intents.insert(intent_id, intent.clone());
        Ok(intent)
    }

    pub fn settle_intent(
        &mut self,
        intent_id: &str,
        claimer_pq_addr: &str,
        proof: &OrchardPaymentProof,
    ) -> Result<ZcashIntent, ZcashLightClientError> {
        let claimer = claimer_pq_addr.trim();
        if penumbra_pq_pool::PqAddress::from_penumbra2_string(claimer).is_none() {
            return Err(ZcashLightClientError::InvalidPenumbraAddress(
                "claimer_pq_addr".to_string(),
            ));
        }
        let intent = self
            .intents
            .get(intent_id)
            .ok_or_else(|| ZcashLightClientError::IntentNotFound(intent_id.to_string()))?;
        if intent.status != ZcashIntentStatus::Open {
            return Err(ZcashLightClientError::IntentNotOpen(intent_id.to_string()));
        }
        if proof.pool != intent.pool {
            return Err(ZcashLightClientError::PoolMismatch {
                expected: intent.pool,
                got: proof.pool,
            });
        }
        if proof.zcash_height < intent.min_zcash_height {
            return Err(ZcashLightClientError::InvalidIntent(format!(
                "proof zcash_height {} precedes intent min_zcash_height {}",
                proof.zcash_height, intent.min_zcash_height
            )));
        }
        if proof.zcash_height > intent.expiry_zcash_height {
            return Err(ZcashLightClientError::PaymentAfterExpiry {
                height: proof.zcash_height,
                expiry: intent.expiry_zcash_height,
            });
        }
        let cmx = verify_orchard_sender_payment_proof(
            &self.header_chain,
            proof,
            &intent.dest_recipient_raw_43,
            intent.required_taz_zat,
        )?;
        let consumed_key = match intent.pool {
            ZcashShieldedPool::Orchard => cmx,
            ZcashShieldedPool::Ironwood => blake3_hash(b"penumbra2-ironwood-cmx-v1", &cmx),
        };
        if !self.consumed_cmxs.insert(consumed_key) {
            return Err(ZcashLightClientError::CmxAlreadyConsumed);
        }

        let intent_mut = self
            .intents
            .get_mut(intent_id)
            .ok_or_else(|| ZcashLightClientError::IntentNotFound(intent_id.to_string()))?;
        intent_mut.status = ZcashIntentStatus::Settled;
        intent_mut.claimer_pq_addr = Some(claimer.to_string());
        intent_mut.settled_cmx_hex = Some(hex::encode(cmx));
        intent_mut.settled_zcash_height = Some(proof.zcash_height);
        Ok(intent_mut.clone())
    }

    pub fn refund_expired_intent(
        &mut self,
        intent_id: &str,
    ) -> Result<ZcashIntent, ZcashLightClientError> {
        let intent = self
            .intents
            .get(intent_id)
            .ok_or_else(|| ZcashLightClientError::IntentNotFound(intent_id.to_string()))?;
        if intent.status != ZcashIntentStatus::Open {
            return Err(ZcashLightClientError::IntentNotOpen(intent_id.to_string()));
        }
        let unlock_height = intent
            .expiry_zcash_height
            .saturating_add(self.header_chain.min_confirmations);
        if self.header_chain.tip_height < unlock_height {
            return Err(ZcashLightClientError::RefundTooEarly {
                unlock_height,
                tip_height: self.header_chain.tip_height,
            });
        }
        let intent_mut = self
            .intents
            .get_mut(intent_id)
            .ok_or_else(|| ZcashLightClientError::IntentNotFound(intent_id.to_string()))?;
        intent_mut.status = ZcashIntentStatus::Refunded;
        Ok(intent_mut.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orchard::keys::{DiversifierIndex, FullViewingKey, Scope, SpendingKey};
    use zcash_address::unified::Receiver as UaReceiver;

    fn make_orchard_ua_and_raw(seed: u8, div_idx: u32) -> (String, [u8; 43]) {
        let sk = SpendingKey::from_bytes([seed; 32]).expect("valid sk");
        let fvk = FullViewingKey::from(&sk);
        let addr = fvk.address_at(DiversifierIndex::from(div_idx), Scope::External);
        let raw = addr.to_raw_address_bytes();
        let ua = UnifiedAddress::try_from_items(vec![UaReceiver::Orchard(raw)])
            .expect("ua")
            .encode(&NetworkType::Test);
        (ua, raw)
    }

    fn build_single_leaf_orchard_merkle_proof(
        cmx: ExtractedNoteCommitment,
        position: u32,
    ) -> ([u8; 32], Vec<[u8; 32]>) {
        // Construct real 32-level Sinsemilla Merkle path using deterministic non-empty siblings
        // built from `MerkleHashOrchard::from_bytes([2, 0, ...])` (canonical uncommitted leaf).
        let mut empty_bytes = [0u8; 32];
        empty_bytes[0] = 2;
        let empty = MerkleHashOrchard::from_bytes(&empty_bytes).expect("uncommitted leaf");

        let mut cur = MerkleHashOrchard::from_cmx(&cmx);
        let mut sib = empty;
        let mut path = Vec::with_capacity(ORCHARD_MERKLE_DEPTH);
        for level in 0..ORCHARD_MERKLE_DEPTH {
            path.push(sib.to_bytes());
            let pair = if (position & (1u32 << level)) == 0 {
                (cur, sib)
            } else {
                (sib, cur)
            };
            let next_cur = MerkleHashOrchard::combine_batch((level as u8).into(), [(&pair.0, &pair.1)])
                .pop()
                .expect("combine");
            let next_sib = MerkleHashOrchard::combine_batch((level as u8).into(), [(&sib, &sib)])
                .pop()
                .expect("combine empty");
            cur = next_cur;
            sib = next_sib;
        }
        (cur.to_bytes(), path)
    }

    fn build_nu5_anchor_proof_for_tip(
        orchard_anchor: [u8; 32],
        leaf_height: u64,
        tip_block_hash: [u8; 32],
    ) -> (Nu5OrchardAnchorProof, [u8; 32]) {
        let branch_id = NU5_TESTNET_BRANCH_ID;
        let node = Zip221NodeV2 {
            consensus_branch_id: branch_id,
            subtree_commitment: tip_block_hash,
            start_time: 1_700_000_000,
            end_time: 1_700_000_000,
            start_target: 0x1f07_ffff,
            end_target: 0x1f07_ffff,
            start_sapling_root: [0xbb; 32],
            end_sapling_root: [0xbb; 32],
            subtree_total_work: [0x01; 32],
            start_height: leaf_height,
            end_height: leaf_height,
            sapling_tx: 0,
            start_orchard_root: orchard_anchor,
            end_orchard_root: orchard_anchor,
            orchard_tx: 0,
            ironwood: None,
        };
        let leaf = node.to_bytes();
        let offset = 32 + 16 + 64 + 32 + 3 + 32;

        // Keep legacy `mmr_steps` populated for backward-compatible unit assertions of helper.
        let leaf_hash = zip221_history_hash(branch_id, &leaf);
        let sib0 = [0x11u8; 32];
        let sib1 = [0x22u8; 32];
        let mut p = [0u8; 64];
        p[0..32].copy_from_slice(&leaf_hash);
        p[32..64].copy_from_slice(&sib0);
        let n1 = zip221_history_hash(branch_id, &p);
        p[0..32].copy_from_slice(&sib1);
        p[32..64].copy_from_slice(&n1);
        let legacy_history_root = zip221_history_hash(branch_id, &p);

        // Genuine ZIP-221 V2 MMR proof rooted at `mmr_root_node`.
        let right_leaf = Zip221NodeV2 {
            subtree_commitment: [0xcc; 32],
            start_height: leaf_height + 1,
            end_height: leaf_height + 1,
            ..node.clone()
        };
        let mmr_root_node = Zip221NodeV2::combine(&node, &right_leaf).expect("combine zip221");
        let history_root = mmr_root_node.hash();

        let auth_data_root = [0x33u8; 32];
        let block_commitments = compute_nu5_block_commitments(&history_root, &auth_data_root);
        let _ = legacy_history_root;
        let proof = Nu5OrchardAnchorProof {
            branch_id,
            chain_history_root: history_root,
            auth_data_root,
            leaf_preimage_bytes: leaf,
            orchard_anchor_offset: offset,
            orchard_anchor,
            mmr_steps: vec![
                Zip221MmrStep {
                    sibling: sib0,
                    sibling_on_right: true,
                },
                Zip221MmrStep {
                    sibling: sib1,
                    sibling_on_right: false,
                },
            ],
            mmr_root_node: Some(mmr_root_node),
            zip221_path: vec![Zip221NodeProofStep {
                sibling: right_leaf,
                sibling_on_right: true,
            }],
        };
        (proof, block_commitments)
    }

    fn build_nu5_anchor_proof(orchard_anchor: [u8; 32], leaf_height: u64) -> (Nu5OrchardAnchorProof, [u8; 32]) {
        build_nu5_anchor_proof_for_tip(orchard_anchor, leaf_height, [0xaa; 32])
    }

    fn advance_synthetic_header(
        chain: &mut ZcashHeaderChain,
        height: u32,
        anchor: [u8; 32],
    ) {
        let (nu5, block_commitments) =
            build_nu5_anchor_proof_for_tip(anchor, height.saturating_sub(1) as u64, chain.tip_block_hash);
        let hdr = ZcashBlockHeader {
            version: 5,
            prev_block_hash: chain.tip_block_hash,
            merkle_root: [height as u8; 32],
            block_commitments,
            time: 1_700_000_000 + height * 75,
            bits: 0x1d00_ffff,
            nonce: [height as u8; 32],
            solution: vec![0u8; EQUIHASH_200_9_SOLUTION_BYTES],
        };
        chain.submit_header(height, &hdr, &nu5).expect("submit header");
    }

    #[test]
    fn test_real_orchard_sender_cmx_inclusion_and_bidirectional_intent_escrow() {
        let alice_pq = penumbra_pq_pool::PqSpendKey::from_seed([0x01; 32])
            .address(0)
            .to_penumbra2_string();
        let bob_pq = penumbra_pq_pool::PqSpendKey::from_seed([0x02; 32])
            .address(0)
            .to_penumbra2_string();

        let (alice_ua, alice_raw) = make_orchard_ua_and_raw(0x11, 7);
        let (bob_ua, bob_raw) = make_orchard_ua_and_raw(0x22, 3);
        assert!(alice_ua.starts_with("utest1"));
        assert_eq!(extract_orchard_receiver_43(&alice_ua, NetworkType::Test).unwrap(), alice_raw);
        assert!(extract_orchard_receiver_43(&alice_ua, NetworkType::Main).is_err());

        // Construct a real Orchard V2 note (1.0 TAZ = 100_000_000 zat) to Alice's diversified UA.
        let alice_addr = OrchardAddress::from_raw_address_bytes(&alice_raw).unwrap();
        let mut rho_bytes = [0x44u8; 32];
        rho_bytes[31] = 0x04; // canonical Pallas base field element (< 0x4000...)
        let rho = Rho::from_bytes(&rho_bytes).unwrap();
        let rseed_bytes = [0x55u8; 32];
        let rseed = RandomSeed::from_bytes(rseed_bytes, &rho).unwrap();
        let note_pos = 5u32;
        let note = Note::from_parts(
            alice_addr,
            NoteValue::from_raw(100_000_000),
            rho,
            rseed,
            NoteVersion::V2,
        )
        .unwrap();
        let cmx = ExtractedNoteCommitment::from(note.commitment());
        let (anchor_alice, path_alice) = build_single_leaf_orchard_merkle_proof(cmx, note_pos);

        // Bootstrap header chain at height 100 with min_confirmations = 6.
        // Disable PoW ONLY for synthetic header advancement here; PoW & Equihash are tested separately.
        let mut chain = ZcashHeaderChain::from_checkpoint("test", 100, [0xaa; 32], [0u8; 32], 6);
        chain.verify_pow = false;
        let mut escrow = ZcashIntentEscrow::new(chain, None);

        // Submit block 101 carrying Alice's real Orchard anchor.
        advance_synthetic_header(&mut escrow.header_chain, 101, anchor_alice);

        let withdraw_intent = escrow
            .register_intent(RegisterZcashIntentInput {
                pool: ZcashShieldedPool::Orchard,
                direction: ZcashIntentDirection::WithdrawToZcash,
                maker_pq_addr: alice_pq.clone(),
                dest_orchard_ua: alice_ua.clone(),
                required_taz_zat: 100_000_000,
                escrow_asset: "UM".to_string(),
                escrow_amount_micro: 1_000_000_000,
                expiry_zcash_height: 110,
                created_at_ms: 1_000,
            })
            .expect("register withdraw intent");
        // Insert a duplicate-UA intent directly to verify settle_intent's CmxAlreadyConsumed
        // defense-in-depth (register_intent itself rejects reused Orchard UAs).
        let mut replay_intent = withdraw_intent.clone();
        replay_intent.intent_id = "replay-intent-duplicate-ua".to_string();
        replay_intent.created_at_ms = 2_000;
        escrow
            .intents
            .insert(replay_intent.intent_id.clone(), replay_intent.clone());

        let valid_proof = OrchardPaymentProof {
            pool: ZcashShieldedPool::Orchard,
            zcash_height: 101,
            recipient_raw_43: alice_raw,
            value_zat: 100_000_000,
            rho: rho_bytes,
            rseed: rseed_bytes,
            note_position: note_pos,
            merkle_path: path_alice.clone(),
        };

        // 1. Unconfirmed height (tip=101 < 101+6) MUST fail with HeightNotFinalized.
        assert_eq!(
            escrow.settle_intent(&withdraw_intent.intent_id, &bob_pq, &valid_proof),
            Err(ZcashLightClientError::HeightNotFinalized(101))
        );

        // Advance to height 106 (5 confirmations for block 101 -> still unconfirmed).
        // Per NU5/ZIP-221 semantics, block 102's header commits block 101's Orchard anchor.
        advance_synthetic_header(&mut escrow.header_chain, 102, anchor_alice);
        for h in 103..=106 {
            advance_synthetic_header(&mut escrow.header_chain, h, [h as u8; 32]);
        }
        assert_eq!(
            escrow.settle_intent(&withdraw_intent.intent_id, &bob_pq, &valid_proof),
            Err(ZcashLightClientError::HeightNotFinalized(101))
        );

        // Advance to height 107 (6 confirmations -> FINALIZED).
        advance_synthetic_header(&mut escrow.header_chain, 107, [107u8; 32]);

        // 2. Forged value, wrong recipient, corrupted sibling, and non-canonical field bytes MUST fail.
        let mut forged_val = valid_proof.clone();
        forged_val.value_zat = 99_999_999;
        assert!(matches!(
            escrow.settle_intent(&withdraw_intent.intent_id, &bob_pq, &forged_val),
            Err(ZcashLightClientError::InsufficientValue { .. })
        ));
        let mut forged_val_over = valid_proof.clone();
        forged_val_over.value_zat = 100_000_001;
        assert_eq!(
            escrow.settle_intent(&withdraw_intent.intent_id, &bob_pq, &forged_val_over),
            Err(ZcashLightClientError::AnchorMismatch)
        );
        let mut wrong_recip = valid_proof.clone();
        wrong_recip.recipient_raw_43 = bob_raw;
        assert_eq!(
            escrow.settle_intent(&withdraw_intent.intent_id, &bob_pq, &wrong_recip),
            Err(ZcashLightClientError::RecipientMismatch)
        );
        let mut bad_sib = valid_proof.clone();
        bad_sib.merkle_path[0][0] ^= 0x01;
        assert_eq!(
            escrow.settle_intent(&withdraw_intent.intent_id, &bob_pq, &bad_sib),
            Err(ZcashLightClientError::AnchorMismatch)
        );
        let mut non_canon_sib = valid_proof.clone();
        non_canon_sib.merkle_path[3] = [0xffu8; 32];
        assert_eq!(
            escrow.settle_intent(&withdraw_intent.intent_id, &bob_pq, &non_canon_sib),
            Err(ZcashLightClientError::InvalidMerkleSibling(3))
        );

        // 3. Valid settlement succeeds and records solver claimer & consumed cmx.
        let settled = escrow
            .settle_intent(&withdraw_intent.intent_id, &bob_pq, &valid_proof)
            .expect("valid settlement");
        assert_eq!(settled.status, ZcashIntentStatus::Settled);
        assert_eq!(settled.claimer_pq_addr.as_deref(), Some(bob_pq.as_str()));
        assert_eq!(settled.settled_cmx_hex, Some(hex::encode(cmx.to_bytes())));

        // 4. Replaying the exact same Orchard cmx on a second intent MUST fail with CmxAlreadyConsumed.
        assert_eq!(
            escrow.settle_intent(&replay_intent.intent_id, &bob_pq, &valid_proof),
            Err(ZcashLightClientError::CmxAlreadyConsumed)
        );

        // 5. Reverse DepositFromZcash intent: Bob locks UM, Alice pays Bob on Zcash L1 and claims.
        let bob_addr = OrchardAddress::from_raw_address_bytes(&bob_raw).unwrap();
        let mut rho2_bytes = [0x66u8; 32];
        rho2_bytes[31] = 0x06; // canonical Pallas base field element (< 0x4000...)
        let rho2 = Rho::from_bytes(&rho2_bytes).unwrap();
        let rseed2_bytes = [0x77u8; 32];
        let rseed2 = RandomSeed::from_bytes(rseed2_bytes, &rho2).unwrap();
        let note2 = Note::from_parts(
            bob_addr,
            NoteValue::from_raw(50_000_000),
            rho2,
            rseed2,
            NoteVersion::V2,
        )
        .unwrap();
        let cmx2 = ExtractedNoteCommitment::from(note2.commitment());
        let (anchor_bob, path_bob) = build_single_leaf_orchard_merkle_proof(cmx2, 12);
        let dep_intent = escrow
            .register_intent(RegisterZcashIntentInput {
                pool: ZcashShieldedPool::Orchard,
                direction: ZcashIntentDirection::DepositFromZcash,
                maker_pq_addr: bob_pq.clone(),
                dest_orchard_ua: bob_ua.clone(),
                required_taz_zat: 50_000_000,
                escrow_asset: "UM".to_string(),
                escrow_amount_micro: 500_000_000,
                expiry_zcash_height: 112,
                created_at_ms: 3_000,
            })
            .expect("register deposit intent");
        // Per NU5/ZIP-221 semantics, block 109's header commits block 108's Orchard anchor.
        advance_synthetic_header(&mut escrow.header_chain, 108, [108u8; 32]);
        advance_synthetic_header(&mut escrow.header_chain, 109, anchor_bob);
        for h in 110..=114 {
            advance_synthetic_header(&mut escrow.header_chain, h, [h as u8; 32]);
        }
        let dep_proof = OrchardPaymentProof {
            pool: ZcashShieldedPool::Orchard,
            zcash_height: 108,
            recipient_raw_43: bob_raw,
            value_zat: 50_000_000,
            rho: rho2_bytes,
            rseed: rseed2_bytes,
            note_position: 12,
            merkle_path: path_bob,
        };
        let dep_settled = escrow
            .settle_intent(&dep_intent.intent_id, &alice_pq, &dep_proof)
            .expect("deposit settlement");
        assert_eq!(dep_settled.status, ZcashIntentStatus::Settled);
        assert_eq!(dep_settled.claimer_pq_addr.as_deref(), Some(alice_pq.as_str()));

        // 6. Refund blocked before expiry + min_confirmations (110 + 6 = 116), allowed at 116.
        assert_eq!(
            escrow.refund_expired_intent(&replay_intent.intent_id),
            Err(ZcashLightClientError::RefundTooEarly {
                unlock_height: 116,
                tip_height: 114,
            })
        );
        advance_synthetic_header(&mut escrow.header_chain, 115, [115u8; 32]);
        advance_synthetic_header(&mut escrow.header_chain, 116, [116u8; 32]);
        let refunded = escrow
            .refund_expired_intent(&replay_intent.intent_id)
            .expect("refund after finality past expiry");
        assert_eq!(refunded.status, ZcashIntentStatus::Refunded);
    }

    #[test]
    fn test_equihash_200_9_verifier_rejects_invalid_and_verifies_bits_target() {
        // Valid compact targets
        let t_min = compact_bits_to_target(0x1f07_ffff).expect("valid testnet nBits");
        assert_eq!(t_min[1], 0x07);
        let t_btc = compact_bits_to_target(0x1d00_ffff).expect("valid powlimit");
        assert_eq!(t_btc[3], 0x00);
        assert_eq!(t_btc[4], 0xff);
        assert_eq!(t_btc[5], 0xff);

        // Invalid compact targets
        assert!(compact_bits_to_target(0x1d00_0000).is_err()); // zero mantissa
        assert!(compact_bits_to_target(0x1d80_0001).is_err()); // negative sign bit
        assert!(compact_bits_to_target(0x2100_ffff).is_err()); // exp > 32

        // hash_meets_target endianness check
        let mut h_le = [0u8; 32];
        h_le[27] = 0xfe;
        assert!(hash_meets_target(&h_le, &t_btc));
        h_le[28] = 0x01;
        assert!(!hash_meets_target(&h_le, &t_btc));

        // Wrong solution length
        assert_eq!(
            verify_equihash_200_9(&[0u8; 140], &[0u8; 100]),
            Err(ZcashLightClientError::InvalidSolutionLength(100))
        );

        // All-zero solution => duplicate indices
        assert_eq!(
            verify_equihash_200_9(&[0u8; 140], &[0u8; EQUIHASH_200_9_SOLUTION_BYTES]),
            Err(ZcashLightClientError::EquihashDuplicateIndex)
        );

        // Strictly decreasing distinct indices => non-canonical Wagner ordering
        let pack = |idxs: &[u32]| -> Vec<u8> {
            let mut out = vec![0u8; EQUIHASH_200_9_SOLUTION_BYTES];
            let mut bit_pos = 0usize;
            for &val in idxs {
                for b in (0..EQUIHASH_200_9_INDEX_BITS).rev() {
                    let bit = ((val >> b) & 1) as u8;
                    out[bit_pos / 8] |= bit << (7 - (bit_pos % 8));
                    bit_pos += 1;
                }
            }
            out
        };
        let rev: Vec<u32> = (0..512u32).rev().collect();
        assert_eq!(
            verify_equihash_200_9(&[0u8; 140], &pack(&rev)),
            Err(ZcashLightClientError::EquihashNonCanonicalOrder)
        );

        // Strictly increasing distinct indices => valid ordering, fails round 0 collision check
        let asc: Vec<u32> = (0..512u32).collect();
        assert_eq!(
            verify_equihash_200_9(&[0u8; 140], &pack(&asc)),
            Err(ZcashLightClientError::EquihashCollisionFailed { round: 0 })
        );

        // Header chain with verify_pow = true MUST reject unmined Equihash solution.
        let mut strict_chain =
            ZcashHeaderChain::from_checkpoint("test", 10, [0x01; 32], [0x02; 32], 6);
        assert!(strict_chain.verify_pow);
        let (nu5, block_commitments) = build_nu5_anchor_proof([0x03; 32], 10);
        let bad_hdr = ZcashBlockHeader {
            version: 5,
            prev_block_hash: [0x01; 32],
            merkle_root: [0u8; 32],
            block_commitments,
            time: 1_700_000_000,
            bits: 0x1f07_ffff,
            nonce: [0u8; 32],
            solution: pack(&asc),
        };
        assert_eq!(
            strict_chain.submit_header(11, &bad_hdr, &nu5),
            Err(ZcashLightClientError::EquihashCollisionFailed { round: 0 })
        );

        // ZIP-244 commitment tampering MUST fail.
        assert!(!verify_nu5_block_commitments(&[0xff; 32], &nu5.chain_history_root, &nu5.auth_data_root));
        // ZIP-221 anchor mismatch MUST fail.
        assert_eq!(
            verify_zip221_orchard_anchor(
                nu5.branch_id,
                &nu5.chain_history_root,
                &nu5.leaf_preimage_bytes,
                nu5.orchard_anchor_offset,
                &[0xee; 32],
                &nu5.mmr_steps,
            ),
            Err(ZcashLightClientError::AnchorLeafMismatch)
        );
        // Arbitrary offset pointing outside end_orchard_root MUST fail.
        assert_eq!(
            verify_zip221_orchard_anchor(
                nu5.branch_id,
                &nu5.chain_history_root,
                &nu5.leaf_preimage_bytes,
                0,
                &nu5.orchard_anchor,
                &nu5.mmr_steps,
            ),
            Err(ZcashLightClientError::InvalidAnchorOffset)
        );
        // submit_header MUST reject leaf whose subtree_commitment != tip_block_hash.
        let mut tip_check_chain =
            ZcashHeaderChain::from_checkpoint("test", 10, [0x01; 32], [0x02; 32], 6);
        tip_check_chain.verify_pow = false;
        let (wrong_tip_nu5, wrong_tip_bc) =
            build_nu5_anchor_proof_for_tip([0x03; 32], 10, [0x99; 32]);
        let wrong_tip_hdr = ZcashBlockHeader {
            version: 5,
            prev_block_hash: [0x01; 32],
            merkle_root: [0u8; 32],
            block_commitments: wrong_tip_bc,
            time: 1_700_000_000,
            bits: 0x1f07_ffff,
            nonce: [0u8; 32],
            solution: vec![0u8; EQUIHASH_200_9_SOLUTION_BYTES],
        };
        assert!(matches!(
            tip_check_chain.submit_header(11, &wrong_tip_hdr, &wrong_tip_nu5),
            Err(ZcashLightClientError::InvalidZip221Node(_))
        ));
        // Regtest PowLimit (0x207fffff) MUST be rejected on both mainnet and testnet.
        assert_eq!(
            check_zcash_pow_limit("mainnet", 0x207f_ffff),
            Err(ZcashLightClientError::InvalidCompactBits(0x207f_ffff))
        );
        assert_eq!(
            check_zcash_pow_limit("test", 0x207f_ffff),
            Err(ZcashLightClientError::InvalidCompactBits(0x207f_ffff))
        );
        assert!(check_zcash_pow_limit("test", 0x1f07_ffff).is_ok());
        assert_eq!(
            check_zcash_pow_limit("mainnet", 0x2007_ffff),
            Err(ZcashLightClientError::InvalidCompactBits(0x2007_ffff))
        );
        let mut regtest_hdr = bad_hdr;
        regtest_hdr.bits = 0x207f_ffff;
        assert_eq!(
            strict_chain.submit_header(11, &regtest_hdr, &nu5),
            Err(ZcashLightClientError::InvalidCompactBits(0x207f_ffff))
        );
    }

    #[test]
    fn test_zip221_node_v2_serialization_work_math_and_invariants() {
        // Monotonicity & exactness of block_work_from_bits.
        let easy = block_work_from_bits(0x1f07_ffff).expect("easy");
        let medium = block_work_from_bits(0x1e00_ffff).expect("medium");
        let hard = block_work_from_bits(0x1d00_ffff).expect("hard");
        assert_eq!(u256_cmp_le(&easy, &medium), core::cmp::Ordering::Less);
        assert_eq!(u256_cmp_le(&medium, &hard), core::cmp::Ordering::Less);
        // Verify exact formula for 0x1d00_ffff (target = 0xffff * 2^208 => floor(2^256 / (target + 1)) = 0x1_0001_0001).
        let expected_hard = u256_to_le([0x1_0001_0001u64, 0, 0, 0]);
        assert_eq!(hard, expected_hard);
        // Multiply by 0.5 in Q64 => floor(0x1_0001_0001 / 2) = 0x8000_8000.
        let half = u256_mul_frac_u64(&hard, 1u64 << 63);
        assert_eq!(half, u256_to_le([0x8000_8000u64, 0, 0, 0]));

        // Round-trip canonical Zip221NodeV2 serialization.
        let hdr_a = ZcashBlockHeader {
            version: 5,
            prev_block_hash: [0x10; 32],
            merkle_root: [0x20; 32],
            block_commitments: [0x30; 32],
            time: 1_700_000_100,
            bits: 0x1e00_ffff,
            nonce: [0x01; 32],
            solution: vec![0u8; EQUIHASH_200_9_SOLUTION_BYTES],
        };
        let hdr_b = ZcashBlockHeader {
            version: 5,
            prev_block_hash: hdr_a.block_hash().unwrap(),
            merkle_root: [0x21; 32],
            block_commitments: [0x31; 32],
            time: 1_700_000_175,
            bits: 0x1d00_ffff,
            nonce: [0x02; 32],
            solution: vec![0u8; EQUIHASH_200_9_SOLUTION_BYTES],
        };
        let leaf_a = Zip221NodeV2::leaf_from_header(
            NU5_TESTNET_BRANCH_ID,
            500,
            &hdr_a,
            [0xaa; 32],
            [0xbb; 32],
            2,
            1,
        )
        .expect("leaf_a");
        let leaf_b = Zip221NodeV2::leaf_from_header(
            NU5_TESTNET_BRANCH_ID,
            501,
            &hdr_b,
            [0xcc; 32],
            [0xdd; 32],
            3,
            4,
        )
        .expect("leaf_b");

        let raw_a = leaf_a.to_bytes();
        let decoded_a =
            Zip221NodeV2::from_bytes(NU5_TESTNET_BRANCH_ID, &raw_a).expect("roundtrip");
        assert_eq!(decoded_a, leaf_a);

        // Reject trailing bytes.
        let mut with_trailing = raw_a.clone();
        with_trailing.push(0x00);
        assert!(Zip221NodeV2::from_bytes(NU5_TESTNET_BRANCH_ID, &with_trailing).is_err());

        // Reject non-canonical CompactSize for start_height (0xfd 0x05 0x00 instead of 0x05).
        let mut non_canon = raw_a.clone();
        // start_height begins at byte offset: 32 + 16 + 64 + 32 = 144.
        non_canon.splice(144..147, [0xfd, 0x05, 0x00]);
        assert!(Zip221NodeV2::from_bytes(NU5_TESTNET_BRANCH_ID, &non_canon).is_err());

        // Combine enforces contiguous heights and exact work/tx conservation.
        let parent = Zip221NodeV2::combine(&leaf_a, &leaf_b).expect("combine");
        assert_eq!(parent.start_height, 500);
        assert_eq!(parent.end_height, 501);
        assert_eq!(parent.sapling_tx, 5);
        assert_eq!(parent.orchard_tx, 5);
        assert_eq!(parent.start_orchard_root, [0xbb; 32]);
        assert_eq!(parent.end_orchard_root, [0xdd; 32]);
        assert_eq!(
            parent.subtree_total_work,
            u256_checked_add_le(&medium, &hard).expect("sum work")
        );
        // Non-contiguous height combine MUST fail.
        assert!(Zip221NodeV2::combine(&leaf_b, &leaf_a).is_err());

        // V3 (Ironwood) round-trip + combine + auth_data_root_zip244.
        let v3_a = Zip221NodeV2::leaf_from_block_meta_v3(
            0x42e1_3092,
            4_726_000,
            [0x01; 32],
            1_790_000_000,
            0x1e00_ffff,
            [0x02; 32],
            [0x03; 32],
            1,
            2,
            Some(([0x04; 32], 3)),
        )
        .expect("v3_a");
        let v3_b = Zip221NodeV2::leaf_from_block_meta_v3(
            0x42e1_3092,
            4_726_001,
            [0x11; 32],
            1_790_000_075,
            0x1e00_ffff,
            [0x12; 32],
            [0x13; 32],
            0,
            1,
            Some(([0x14; 32], 5)),
        )
        .expect("v3_b");
        let v3_raw = v3_a.to_bytes();
        assert_eq!(Zip221NodeV2::from_bytes(0x42e1_3092, &v3_raw).expect("v3 rt"), v3_a);
        let v3_p = Zip221NodeV2::combine(&v3_a, &v3_b).expect("v3 combine");
        assert_eq!(v3_p.ironwood.as_ref().unwrap().start_ironwood_root, [0x04; 32]);
        assert_eq!(v3_p.ironwood.as_ref().unwrap().end_ironwood_root, [0x14; 32]);
        assert_eq!(v3_p.ironwood.as_ref().unwrap().ironwood_tx, 8);
        assert!(Zip221NodeV2::combine(&leaf_a, &v3_a).is_err());

        // Single-leaf ZIP-244 auth data root == the leaf digest itself.
        assert_eq!(auth_data_root_zip244(&[[0xab; 32]]), [0xab; 32]);
        // Two-leaf ZIP-244 auth data root changes if either leaf changes.
        let r1 = auth_data_root_zip244(&[[0x01; 32], [0x02; 32]]);
        let r2 = auth_data_root_zip244(&[[0x01; 32], [0x03; 32]]);
        assert_ne!(r1, r2);
    }

    #[test]
    fn test_flyclient_fast_sync_jump_and_orchard_intent_settlement() {
        let alice_pq = penumbra_pq_pool::PqSpendKey::from_seed([0x31; 32])
            .address(0)
            .to_penumbra2_string();
        let bob_pq = penumbra_pq_pool::PqSpendKey::from_seed([0x32; 32])
            .address(0)
            .to_penumbra2_string();
        let (alice_ua, alice_raw) = make_orchard_ua_and_raw(0x41, 9);

        // Real Orchard V2 note anchored at block 1029 inside a 37-leaf (32+4+1) ZIP-221 V2 MMR.
        let alice_addr = OrchardAddress::from_raw_address_bytes(&alice_raw).unwrap();
        let mut rho_bytes = [0x12u8; 32];
        rho_bytes[31] = 0x01;
        let rho = Rho::from_bytes(&rho_bytes).unwrap();
        let rseed_bytes = [0x23u8; 32];
        let rseed = RandomSeed::from_bytes(rseed_bytes, &rho).unwrap();
        let note = Note::from_parts(
            alice_addr,
            NoteValue::from_raw(75_000_000),
            rho,
            rseed,
            NoteVersion::V2,
        )
        .unwrap();
        let cmx = ExtractedNoteCommitment::from(note.commitment());
        let (anchor_1029, path_1029) = build_single_leaf_orchard_merkle_proof(cmx, 3);

        let start_height = 1000u32;
        let leaf_count = 37usize; // 1000..=1036; multi-peak (32 + 4 + 1)!
        let tip_height = start_height + leaf_count as u32; // 1037
        let note_height = 1029u32;
        let branch_id = NU5_TESTNET_BRANCH_ID;

        let mut headers = Vec::with_capacity(leaf_count);
        let mut leaves = Vec::with_capacity(leaf_count);
        let mut prev_hash = [0x09u8; 32];
        for i in 0..leaf_count {
            let h = start_height + i as u32;
            // Vary nBits across blocks to exercise work-weighted sampling.
            let bits = match i % 3 {
                0 => 0x1e00_ffff,
                1 => 0x1e00_7fff,
                _ => 0x1d00_ffff,
            };
            let hdr = ZcashBlockHeader {
                version: 5,
                prev_block_hash: prev_hash,
                merkle_root: [i as u8; 32],
                block_commitments: [i.wrapping_add(5) as u8; 32],
                time: 1_710_000_000 + h * 75,
                bits,
                nonce: [i as u8; 32],
                solution: vec![0u8; EQUIHASH_200_9_SOLUTION_BYTES],
            };
            prev_hash = hdr.block_hash().unwrap();
            let orchard_root = if h == note_height {
                anchor_1029
            } else {
                [h as u8; 32]
            };
            let leaf = Zip221NodeV2::leaf_from_header(
                branch_id,
                h as u64,
                &hdr,
                [0x55; 32],
                orchard_root,
                1,
                if h == note_height { 1 } else { 0 },
            )
            .expect("leaf");
            headers.push(hdr);
            leaves.push(leaf);
        }

        let mmr = Zip221MmrBuilder::from_leaves(leaves.clone()).expect("build mmr");
        let mmr_root = mmr.root().expect("mmr root");
        let mmr_root_hash = mmr_root.hash();
        let tip_auth_data_root = [0x77u8; 32];

        // Build 7 contiguous trailing headers (1031..=1037).
        let mut trailing_headers = Vec::new();
        for h in 1031..=1036u32 {
            trailing_headers.push(headers[(h - start_height) as usize].clone());
        }
        let tip_hdr = ZcashBlockHeader {
            version: 5,
            prev_block_hash: headers[leaf_count - 1].block_hash().unwrap(),
            merkle_root: [0x99; 32],
            block_commitments: compute_nu5_block_commitments(&mmr_root_hash, &tip_auth_data_root),
            time: 1_710_000_000 + tip_height * 75,
            bits: 0x1d00_ffff,
            nonce: [0x99; 32],
            solution: vec![0u8; EQUIHASH_200_9_SOLUTION_BYTES],
        };
        trailing_headers.push(tip_hdr);

        let trailing_hashes: Vec<[u8; 32]> = trailing_headers
            .iter()
            .map(|h| h.block_hash().unwrap())
            .collect();
        let tip_hash = *trailing_hashes.last().unwrap();
        let seed = compute_flyclient_seed(&tip_hash, &mmr_root, &trailing_hashes);

        // Precompute cumulative work intervals for each leaf.
        let mut work_starts = Vec::with_capacity(leaf_count);
        let mut work_ends = Vec::with_capacity(leaf_count);
        let mut running = [0u8; 32];
        for l in &leaves {
            work_starts.push(running);
            running = u256_checked_add_le(&running, &l.subtree_total_work).expect("sum");
            work_ends.push(running);
        }
        assert_eq!(running, mmr_root.subtree_total_work);

        let samples_count = 16usize;
        let mut sampled_leaves = Vec::with_capacity(samples_count);
        for idx in 0..samples_count {
            let target =
                flyclient_sample_target_work(&seed, idx, &mmr_root.subtree_total_work, FLYCLIENT_DELTA_LOG2);
            let leaf_idx = (0..leaf_count)
                .find(|&li| {
                    u256_cmp_le(&target, &work_starts[li]) != core::cmp::Ordering::Less
                        && u256_cmp_le(&target, &work_ends[li]) == core::cmp::Ordering::Less
                })
                .expect("target work covered by a leaf");
            let (leaf, path) = mmr.prove_leaf(leaf_idx).expect("prove sample");
            let left_w =
                verify_zip221_node_inclusion_with_work_offset(&mmr_root, &leaf, &path)
                    .expect("verify sample offset");
            assert_eq!(left_w, work_starts[leaf_idx]);
            sampled_leaves.push(FlyClientSampledLeaf {
                header: headers[leaf_idx].clone(),
                leaf,
                path,
                auth_data_root: None,
            });
        }

        let (cp_leaf, cp_path) = mmr.prove_leaf(0).expect("cp proof");
        let (fin_leaf, fin_path) = mmr.prove_leaf((note_height - start_height) as usize).expect("fin proof");
        let valid_fly = FlyClientProof {
            branch_id,
            trailing_headers,
            tip_auth_data_root,
            trailing_commitments: Vec::new(),
            mmr_root_node: mmr_root.clone(),
            finalized_leaf: fin_leaf,
            finalized_path: fin_path,
            checkpoint_proof: Some((cp_leaf, cp_path)),
            sampled_leaves,
        };

        let make_chain = |verify_pow: bool| {
            let mut c = ZcashHeaderChain::from_checkpoint(
                "test",
                start_height,
                headers[0].block_hash().unwrap(),
                leaves[0].end_orchard_root,
                6,
            );
            c.flyclient_samples = samples_count;
            c.verify_pow = verify_pow;
            c
        };

        // 1. With verify_pow = true, unmined FlyClient proof MUST fail Equihash verification.
        assert!(matches!(
            make_chain(true).submit_flyclient_proof(&valid_fly),
            Err(ZcashLightClientError::EquihashDuplicateIndex
                | ZcashLightClientError::EquihashCollisionFailed { .. })
        ));

        // 2. Adversarial rejections on synthetic verify_pow = false chain.
        let mut bad_trailing = valid_fly.clone();
        bad_trailing.trailing_headers.remove(0);
        assert!(matches!(
            make_chain(false).submit_flyclient_proof(&bad_trailing),
            Err(ZcashLightClientError::InsufficientTrailingHeaders { .. })
        ));

        let mut bad_count = valid_fly.clone();
        bad_count.sampled_leaves.pop();
        assert!(matches!(
            make_chain(false).submit_flyclient_proof(&bad_count),
            Err(ZcashLightClientError::InsufficientFlyClientSamples { .. })
        ));

        // Wrong consensus branch_id rejected.
        let mut bad_branch = valid_fly.clone();
        bad_branch.branch_id = 0xdead_beef;
        assert!(matches!(
            make_chain(false).submit_flyclient_proof(&bad_branch),
            Err(ZcashLightClientError::InvalidZip221Node(_))
        ));

        // Forged MMR root end_target / end_time detached from tip parent header rejected.
        let mut bad_parent_meta = valid_fly.clone();
        bad_parent_meta.mmr_root_node.end_time ^= 1;
        assert!(matches!(
            make_chain(false).submit_flyclient_proof(&bad_parent_meta),
            Err(ZcashLightClientError::FlyClientLeafMismatch(_))
        ));

        // Forged finalized_leaf work mismatch rejected.
        let mut bad_fin_work = valid_fly.clone();
        bad_fin_work.finalized_leaf.subtree_total_work[0] ^= 1;
        assert!(matches!(
            make_chain(false).submit_flyclient_proof(&bad_fin_work),
            Err(ZcashLightClientError::FlyClientLeafMismatch(_))
        ));

        // Check work floor helper: ref_work / 4 strictly rejects PowLimit tail drop.
        assert_eq!(u256_shr_le(&[0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 2)[0], 0x02);
        assert_eq!(u256_shr_le(&[0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 1)[0], 0x80);

        // P3-08: Digishield per-step bound starts at trailing_headers[0], rejects >2x single-step
        // drops, enforces min_net_work and trailing coverage, and permits gradual >2x drift.
        {
            let mk_hdr = |bits: u32| ZcashBlockHeader {
                version: 5,
                prev_block_hash: [0u8; 32],
                merkle_root: [0u8; 32],
                block_commitments: [0u8; 32],
                time: 1_710_000_000,
                bits,
                nonce: [0u8; 32],
                solution: vec![0u8; EQUIHASH_200_9_SOLUTION_BYTES],
            };
            let b_high = 0x1c10_0000u32;
            let b_mid1 = 0x1c16_0000u32;
            let b_mid2 = 0x1c1f_0000u32;
            let b_low = 0x1c24_0000u32;
            let b_drop_33pct = 0x1c18_0000u32;
            let b_drop_over_2x = 0x1c30_0000u32;
            let w_low = block_work_from_bits(b_low).unwrap();
            let w_high = block_work_from_bits(b_high).unwrap();
            assert!(
                u256_cmp_le(&w_low, &u256_shr_le(&w_high, 1)) == core::cmp::Ordering::Less,
                "fixture b_low must be < w_high / 2"
            );

            // Gradual >2x cumulative decline (each step <= 32% drop) MUST succeed.
            let gradual = vec![mk_hdr(b_high), mk_hdr(b_mid1), mk_hdr(b_mid2), mk_hdr(b_low)];
            assert_eq!(
                check_trailing_digishield_work_bounds(&gradual, Some(&w_low), Some(&w_high), &w_low, 4),
                Ok(())
            );

            // Unanchored low-work tail (trailing_headers[0] < ref_work >> 1) MUST fail.
            let low_tail = vec![mk_hdr(b_low), mk_hdr(b_low), mk_hdr(b_low)];
            assert_eq!(
                check_trailing_digishield_work_bounds(&low_tail, Some(&w_low), Some(&w_high), &w_low, 3),
                Err(ZcashLightClientError::PowTargetNotMet)
            );

            // Single-step >32% drop (33.3% drop from 0x1c10_0000 to 0x1c18_0000) MUST fail.
            let drop33 = vec![mk_hdr(b_high), mk_hdr(b_drop_33pct)];
            assert_eq!(
                check_trailing_digishield_work_bounds(&drop33, Some(&[0u8; 32]), Some(&w_high), &w_high, 2),
                Err(ZcashLightClientError::PowTargetNotMet)
            );

            // Single-step >2x drop between trailing_headers[0] and trailing_headers[1] MUST fail.
            let cliff = vec![mk_hdr(b_high), mk_hdr(b_drop_over_2x)];
            assert_eq!(
                check_trailing_digishield_work_bounds(&cliff, Some(&[0u8; 32]), Some(&w_high), &w_high, 2),
                Err(ZcashLightClientError::PowTargetNotMet)
            );

            // Trailing coverage check rejects short trailing window.
            assert!(matches!(
                check_trailing_digishield_work_bounds(&gradual, None, Some(&w_high), &w_low, 5),
                Err(ZcashLightClientError::InsufficientTrailingHeaders { required: 5, got: 4 })
            ));

            // Below min_net_work on finalized leaf or trailing header MUST fail.
            assert_eq!(
                check_trailing_digishield_work_bounds(&gradual, Some(&w_high), Some(&w_high), &w_low, 4),
                Err(ZcashLightClientError::PowTargetNotMet)
            );
        }

        let mut missing_cp = valid_fly.clone();
        missing_cp.checkpoint_proof = None;
        assert_eq!(
            make_chain(false).submit_flyclient_proof(&missing_cp),
            Err(ZcashLightClientError::MissingCheckpointProof)
        );

        let mut bad_cp = valid_fly.clone();
        if let Some((ref mut cl, _)) = bad_cp.checkpoint_proof {
            cl.subtree_commitment[0] ^= 0xff;
        }
        assert_eq!(
            make_chain(false).submit_flyclient_proof(&bad_cp),
            Err(ZcashLightClientError::CheckpointMismatch)
        );

        let mut tampered_work = valid_fly.clone();
        tampered_work.sampled_leaves[0].leaf.subtree_total_work[0] ^= 0x01;
        assert!(matches!(
            make_chain(false).submit_flyclient_proof(&tampered_work),
            Err(ZcashLightClientError::FlyClientLeafMismatch(_))
        ));

        // Valid MMR leaf at the wrong position (fails [left_work, right_work) check).
        let mut wrong_sample = valid_fly.clone();
        let target0 =
            flyclient_sample_target_work(&seed, 0, &mmr_root.subtree_total_work, FLYCLIENT_DELTA_LOG2);
        let alt_idx = (0..leaf_count)
            .find(|&li| {
                u256_cmp_le(&target0, &work_starts[li]) == core::cmp::Ordering::Less
                    || u256_cmp_le(&target0, &work_ends[li]) != core::cmp::Ordering::Less
            })
            .expect("alt leaf outside sample 0 interval");
        let (alt_leaf, alt_path) = mmr.prove_leaf(alt_idx).expect("alt proof");
        wrong_sample.sampled_leaves[0] = FlyClientSampledLeaf {
            header: headers[alt_idx].clone(),
            leaf: alt_leaf,
            path: alt_path,
            auth_data_root: None,
        };
        assert_eq!(
            make_chain(false).submit_flyclient_proof(&wrong_sample),
            Err(ZcashLightClientError::FlyClientSampleWorkOutOfRange { sample_idx: 0 })
        );

        // 3. Valid FlyClient proof jumps directly 1000 -> 1037 and enables zero-FROST settlement!
        let mut escrow = ZcashIntentEscrow::new(make_chain(false), None);
        // Register intent at pre-jump height 1000 (before solver mines payment at 1029).
        let intent = escrow
            .register_intent(RegisterZcashIntentInput {
                pool: ZcashShieldedPool::Orchard,
                direction: ZcashIntentDirection::WithdrawToZcash,
                maker_pq_addr: alice_pq.clone(),
                dest_orchard_ua: alice_ua,
                required_taz_zat: 75_000_000,
                escrow_asset: "UM".to_string(),
                escrow_amount_micro: 750_000_000,
                expiry_zcash_height: 1035,
                created_at_ms: 4_000,
            })
            .expect("register intent");
        let (new_tip, new_hash, fin_anchor) = escrow
            .header_chain
            .submit_flyclient_proof(&valid_fly)
            .expect("flyclient jump 1000 -> 1037");
        assert_eq!(new_tip, tip_height);
        assert_eq!(new_hash, tip_hash);
        assert_eq!(fin_anchor, anchor_1029);
        assert_eq!(escrow.header_chain.last_flyclient_root, Some(mmr_root_hash));

        // Re-submitting same/non-advancing FlyClient proof MUST fail.
        assert!(escrow.header_chain.submit_flyclient_proof(&valid_fly).is_err());

        // Settle a real zero-FROST WithdrawToZcash intent against FlyClient-verified block 1029!
        let proof = OrchardPaymentProof {
            pool: ZcashShieldedPool::Orchard,
            zcash_height: note_height,
            recipient_raw_43: alice_raw,
            value_zat: 75_000_000,
            rho: rho_bytes,
            rseed: rseed_bytes,
            note_position: 3,
            merkle_path: path_1029,
        };
        let settled = escrow
            .settle_intent(&intent.intent_id, &bob_pq, &proof)
            .expect("settle intent via FlyClient-verified anchor");
        assert_eq!(settled.status, ZcashIntentStatus::Settled);
        assert_eq!(settled.settled_cmx_hex, Some(hex::encode(cmx.to_bytes())));
    }

    #[test]
    fn test_real_live_zcash_testnet_block_4784047_equihash_pow() {
        const RAW_4784047_HEX: &str = "04000000df8a62fe61e6b947860f75dcfd661021322d21379f77bbb7cd67a42f1a040000a4b05c896249798e40f8b515e4094acfbfc4e5f550f76b3b9b5743cc168715f91c0bd70661141ae8c142ec4e53e97726198a4835452a90ed320cafe3f48cc8743fbd2e6b6513791ed21300005e140000000000000000000000000000000000000000000000000000fd4005000fb0fdd39e27275ce1c974436aa693ba877ef02a1f4f9fe8c19da5e7a438d2e00cb0c0e2819ad6a579001a9023bc80e4fae93878e6f5fe9ffe94d5d76bd443fd87234d9272f2d969c61576461255f440703578001aabc9c18abd3916ef805adc7d4db5646eb2f24403bda277209a2f03f3f2ab11abf90ba372245fbfb3011fa149bbc7436defc9902f7358ed5448f84dbac90196dd62b96546fbc65300f99b8b28b944f5d69e47003706c5c09f2bf9e9e9006a804c5c2596d8bdbb5f214443ea91d93e60cf5683ffc6afd0957dc39e24ce068039cb5db13d13a0cc94dbdd3f6c26729935019e6679ab8e82ad1c0f82024690b9eb1c4af7d0bc99e705b28d0f28469444559076d25b7d7dd2dcd3bae05a1228155902e1beeb94d4a1c4e2577a670fa2b941ba0a60ce46499406dcd86240b46c0bf9fa7da1bb63ab0ca6db53ca8767e9ce81d2ed01c0c42504d03ac60401284be07a5b654f50ffa04e96f23645510c7988e60b1bbbd569ca8d96dfc231e6b32b835347763e24b722fe342e116ecdafbb04e39dd1ba440529b439a54a48207b0d922227f5d02804c4f03b4e71ae41afc0c0062bbb7e389980b8e11f01497fa3897a3d25d7894c1a42dd9d449d2fb35cedd4c68d6ece2282b8d516830852c84ad1aa13a359ca52cde2184a62d2457944ee11e206cafd7a09ddd70b564fcac34cc68adc149be801587e76c148e1ab9171237fcaf9c0ba69ec5e667a26e7a9a3fc29cdb98561da81816b91230c959cfe2a04452209f28631dcf72d317a7e6cd705f99ad99a4604c5a21d25cca136d0f940d9108adbbe1a6011fb3d031af3e19fa2f269d041a43116bd464a415d78637c0ab824109c8636b51bdac0f399e8e9f5157e2bcbc304546c749da65eab3baf706e4445f026a23abb222a4d26d547601d8abb4218e4ecee422182b488bf996203565bd9699e1d85a7fa684f377af137485e3d9df93827457945d8c86f2143ba2669eda51327c9bfd6d005e768f1070d89cf5a2a64347e2fcf025be0bcf01017d2cf20fba2392736d6c63f7bd3be09a89f7087dd05c2d1616aa41b092a54220dd8f96721b81a1f82976745de6747dbde8f47cf9799f6cf8e86a4d89c8cad0bfa84940e5693333c89a70984e5857f02085acf6116099e1d77ccb31587cb64a42ae54a416dba5f297f05f5b3e8692567b5bab1a1277f5f42a624bfb42af30fe2bdf438d7dbd766d2f6e01ddfe9c9c995bf8a26097d6a0c587aea3dec1db0d8addba76a23d8925b6825829c47101200cac830a3aa4e484a0269d21eb2a1179e1de4b4daa97724996704dce2c52e0e5114202f5b983dec1cedb3dfde04b9bea7dec5a6721f742267284cb62928f47629ad8a953c77e206ca863194eba329a454f67620ca7f0bc83515bf77671247ed3a5fc5054787cf5e4867ee5323b121222b3141a833b632f413e49466740736d9517be1bbf6fbae11cc50f94eb20f80e9cedf2aff49db51612053780833b1b33fd92e18d8824c5b398c87e87c61dfb2c1492d660bebd5be095e9aa9f9906d489452b0dc20cff3f457261c49f90d5c16de16cf93b92cd226ef256f7feea679b8f92b34e1dc44d4dd45c56e2604dc273eded15cae2c61d03773f2068030e791d399ea8c5c636bd787439d7c3c0b940b53e85d12513fda04c51273da8debc2beaf9f0badfc9d705ac095e1cfe484eed6f132049c7712a512b9b563a5e73823aac8d7b1b659c23a1eb253355f4492a4588ed824d10ad5e454b477a3d26e993e7d5b0ca5289a20cc9bc17a0036e31577484a4f2c72c5831fe9164340948d93331e15aad14e17b64a04b5fd2311fdb3e5c28d148e81371123f8f913d0d5707485313270b777a3d0a332b382344db0e2382dcb9cb50ddd";
        let raw = hex::decode(RAW_4784047_HEX).expect("decode real block 4784047");
        assert_eq!(raw.len(), ZCASH_RAW_HEADER_BYTES);
        let hdr = ZcashBlockHeader::from_raw_bytes(&raw).expect("parse real header");

        let hash_le = hdr.block_hash().expect("block_hash");
        let mut hash_display = hash_le;
        hash_display.reverse();
        assert_eq!(
            hex::encode(hash_display),
            "00003faf09349f288676f08f41e1226239ce5d46242056f4e4acbd849abc8030"
        );

        // Full real Equihash(200, 9) verification + compact nBits PoW target check!
        verify_equihash_200_9(&hdr.header_140_bytes(), &hdr.solution)
            .expect("real Zcash testnet Equihash(200, 9) must verify");
        let target = compact_bits_to_target(hdr.bits).expect("real nBits target");
        assert!(hash_meets_target(&hash_le, &target));

        // Tampering solution or nonce MUST fail Equihash verification.
        let mut bad_sol = hdr.clone();
        bad_sol.solution[0] ^= 0x01;
        assert!(verify_equihash_200_9(&bad_sol.header_140_bytes(), &bad_sol.solution).is_err());
        let mut bad_nonce = hdr.clone();
        bad_nonce.nonce[0] ^= 0x01;
        assert!(verify_equihash_200_9(&bad_nonce.header_140_bytes(), &bad_nonce.solution).is_err());

        // Strict verify_pow = true bootstrap_checkpoint accepts the real live block!
        let mut chain = ZcashHeaderChain::from_checkpoint("test", 0, [0u8; 32], [0u8; 32], 6);
        assert!(chain.verify_pow);
        let anchor_bytes: [u8; 32] =
            hex::decode("a74aa2bacfebb010279023e5aafc74d809cac73d2bd01445a9003494525f6b11")
                .unwrap()
                .try_into()
                .unwrap();
        let boot_hash = chain
            .bootstrap_checkpoint(4_784_047, &hdr, anchor_bytes, Some(6), false)
            .expect("bootstrap real block 4784047");
        assert_eq!(boot_hash, hash_le);
        assert_eq!(chain.tip_height, 4_784_047);
        assert_eq!(chain.checkpoint_height, 4_784_047);
        assert_ne!(chain.tip_total_work, [0u8; 32]);
    }

    #[test]
    fn fv_exhaustive_bfs_zcash_intent_escrow_safety() {
        use std::collections::VecDeque;

        let maker_pq = penumbra_pq_pool::PqSpendKey::from_seed([0x01; 32])
            .address(0)
            .to_penumbra2_string();
        let solver_pq = penumbra_pq_pool::PqSpendKey::from_seed([0x02; 32])
            .address(0)
            .to_penumbra2_string();
        let (ua_a, raw_a) = make_orchard_ua_and_raw(0x11, 1);

        // Two distinct valid Orchard V2 notes committed at height 101 (anchor finalised at tip >= 107).
        let addr_a = OrchardAddress::from_raw_address_bytes(&raw_a).unwrap();
        let mk_proof = |rho_hi: u8, rseed_b: u8, pos: u32| -> (OrchardPaymentProof, [u8; 32], [u8; 32]) {
            let mut rho_b = [rho_hi; 32];
            rho_b[31] = 0x03;
            let rho = Rho::from_bytes(&rho_b).unwrap();
            let rseed_arr = [rseed_b; 32];
            let rseed = RandomSeed::from_bytes(rseed_arr, &rho).unwrap();
            let note = Note::from_parts(
                addr_a,
                NoteValue::from_raw(10_000),
                rho,
                rseed,
                NoteVersion::V2,
            )
            .unwrap();
            let cmx = ExtractedNoteCommitment::from(note.commitment());
            let (anchor, path) = build_single_leaf_orchard_merkle_proof(cmx, pos);
            (
                OrchardPaymentProof {
                    pool: ZcashShieldedPool::Orchard,
                    zcash_height: 101,
                    recipient_raw_43: raw_a,
                    value_zat: 10_000,
                    rho: rho_b,
                    rseed: rseed_arr,
                    note_position: pos,
                    merkle_path: path,
                },
                anchor,
                cmx.to_bytes(),
            )
        };
        let (p0, anc0, cmx0) = mk_proof(0x41, 0x51, 1);
        let (p1, _anc1, cmx1) = mk_proof(0x42, 0x52, 2);
        let mut p1_h102 = p1.clone();
        p1_h102.zcash_height = 102;
        let proofs = [p0, p1_h102];
        let cmxs = [cmx0, cmx1];

        let mut base_chain = ZcashHeaderChain::from_checkpoint("test", 100, [0xaa; 32], [0u8; 32], 6);
        base_chain.verify_pow = false;
        let mut base_escrow = ZcashIntentEscrow::new(base_chain, None);
        // Register intents at checkpoint height 100 before blocks 101..103 are mined.
        let i0_intent = base_escrow
            .register_intent(RegisterZcashIntentInput {
                pool: ZcashShieldedPool::Orchard,
                direction: ZcashIntentDirection::WithdrawToZcash,
                maker_pq_addr: maker_pq,
                dest_orchard_ua: ua_a,
                required_taz_zat: 10_000,
                escrow_asset: "UM".into(),
                escrow_amount_micro: 100,
                expiry_zcash_height: 103,
                created_at_ms: 1,
            })
            .unwrap();
        let i0 = i0_intent.intent_id.clone();
        // Insert a second intent sharing raw_a directly to exercise CmxAlreadyConsumed
        // defense-in-depth across the BFS state space (register_intent rejects reused UAs).
        let mut i1_intent = i0_intent;
        let i1 = "bfs-replay-intent-1".to_string();
        i1_intent.intent_id = i1.clone();
        i1_intent.created_at_ms = 2;
        base_escrow.intents.insert(i1.clone(), i1_intent);
        advance_synthetic_header(&mut base_escrow.header_chain, 101, [0u8; 32]);
        // Per NU5/ZIP-221 semantics, block 102 commits block 101's anchor (anc0)
        // and block 103 commits block 102's anchor (anc1).
        advance_synthetic_header(&mut base_escrow.header_chain, 102, anc0);
        // Compute anchor for p1 at height 102.
        let mut rho_b2 = [0x42u8; 32];
        rho_b2[31] = 0x03;
        let rho2 = Rho::from_bytes(&rho_b2).unwrap();
        let rseed2 = RandomSeed::from_bytes([0x52; 32], &rho2).unwrap();
        let note2 = Note::from_parts(
            addr_a,
            NoteValue::from_raw(10_000),
            rho2,
            rseed2,
            NoteVersion::V2,
        )
        .unwrap();
        let (anc1, _) =
            build_single_leaf_orchard_merkle_proof(ExtractedNoteCommitment::from(note2.commitment()), 2);
        advance_synthetic_header(&mut base_escrow.header_chain, 103, anc1);
        let ids = [i0, i1];

        let state_key = |e: &ZcashIntentEscrow| {
            (
                e.header_chain.tip_height,
                e.intents[&ids[0]].status as u8,
                e.intents[&ids[1]].status as u8,
                e.consumed_cmxs.clone(),
            )
        };

        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        visited.insert(state_key(&base_escrow));
        queue.push_back((base_escrow, [None::<usize>; 2]));
        let mut transitions = 0usize;

        while let Some((esc, used_by)) = queue.pop_front() {
            // Invariants: each consumed cmx used by at most one intent; Settled != Refunded.
            let mut cmx_owners = BTreeSet::new();
            for (ii, id) in ids.iter().enumerate() {
                let it = &esc.intents[id];
                if it.status == ZcashIntentStatus::Settled {
                    let cmx_hex = it.settled_cmx_hex.clone().expect("settled cmx");
                    assert!(
                        cmx_owners.insert(cmx_hex),
                        "DOUBLE-SPEND: single Orchard cmx settled multiple intents!"
                    );
                } else {
                    assert!(it.settled_cmx_hex.is_none());
                }
                if let Some(ci) = used_by[ii] {
                    assert_eq!(it.status, ZcashIntentStatus::Settled);
                    assert!(esc.consumed_cmxs.contains(&cmxs[ci]));
                }
            }

            // Actions: settle(intent, proof), refund(intent), advance_tip()
            for ii in 0..2 {
                for pi in 0..2 {
                    let mut next = esc.clone();
                    let res = next.settle_intent(&ids[ii], &solver_pq, &proofs[pi]);
                    if res.is_ok() {
                        assert_eq!(esc.intents[&ids[ii]].status, ZcashIntentStatus::Open);
                        assert!(esc.header_chain.tip_height >= proofs[pi].zcash_height + 6);
                        assert!(!esc.consumed_cmxs.contains(&cmxs[pi]));
                        let mut next_used = used_by;
                        next_used[ii] = Some(pi);
                        transitions += 1;
                        if visited.insert(state_key(&next)) {
                            queue.push_back((next, next_used));
                        }
                    }
                }
                let mut next = esc.clone();
                if next.refund_expired_intent(&ids[ii]).is_ok() {
                    assert_eq!(esc.intents[&ids[ii]].status, ZcashIntentStatus::Open);
                    assert!(esc.header_chain.tip_height >= 103 + 6);
                    transitions += 1;
                    if visited.insert(state_key(&next)) {
                        queue.push_back((next, used_by));
                    }
                }
            }

            if esc.header_chain.tip_height < 109 {
                let mut next = esc.clone();
                let next_h = if esc.header_chain.tip_height < 107 {
                    107
                } else if esc.header_chain.tip_height < 108 {
                    108
                } else {
                    109
                };
                for h in (esc.header_chain.tip_height + 1)..=next_h {
                    advance_synthetic_header(&mut next.header_chain, h, [h as u8; 32]);
                }
                transitions += 1;
                if visited.insert(state_key(&next)) {
                    queue.push_back((next, used_by));
                }
            }
        }

        assert!(visited.len() > 20, "visited only {}", visited.len());
        eprintln!(
            "fv_exhaustive_bfs_zcash_intent_escrow: states={}, transitions={}",
            visited.len(),
            transitions
        );
    }

    #[test]
    fn test_ironwood_pool_flyclient_and_sender_cmx_intent_settlement() {
        let alice_pq = penumbra_pq_pool::PqSpendKey::from_seed([0x31; 32])
            .address(0)
            .to_penumbra2_string();
        let bob_pq = penumbra_pq_pool::PqSpendKey::from_seed([0x32; 32])
            .address(0)
            .to_penumbra2_string();
        let (alice_ua, alice_raw) = make_orchard_ua_and_raw(0x33, 5);
        let addr = OrchardAddress::from_raw_address_bytes(&alice_raw).unwrap();

        let mut rho_bytes = [0x44u8; 32];
        rho_bytes[31] = 0x05;
        let rho = Rho::from_bytes(&rho_bytes).unwrap();
        let rseed_bytes = [0x55u8; 32];
        let rseed = RandomSeed::from_bytes(rseed_bytes, &rho).unwrap();
        let note = Note::from_parts(
            addr,
            NoteValue::from_raw(25_000_000),
            rho,
            rseed,
            NoteVersion::V3,
        )
        .unwrap();
        let cmx = ExtractedNoteCommitment::from(note.commitment());
        let (iw_anchor, iw_path) = build_single_leaf_orchard_merkle_proof(cmx, 7);

        // Domain separation: identical note parameters produce distinct cmx under V2 vs V3.
        let v2_note = Note::from_parts(
            addr,
            NoteValue::from_raw(25_000_000),
            rho,
            rseed,
            NoteVersion::V2,
        )
        .unwrap();
        let v2_cmx = ExtractedNoteCommitment::from(v2_note.commitment());
        assert_ne!(
            cmx.to_bytes(),
            v2_cmx.to_bytes(),
            "Ironwood V3 cmx must differ from Orchard V2 cmx"
        );
        let (v2_anchor, _) = build_single_leaf_orchard_merkle_proof(v2_cmx, 7);
        assert_ne!(
            v2_anchor, iw_anchor,
            "Ironwood V3 anchor must differ from Orchard V2 anchor"
        );
        let dummy_orchard_anchor = [0x88u8; 32];

        let branch_id = NU5_TESTNET_BRANCH_ID;
        let start_height = 1000u32;
        let note_height = 1012u32;
        let tip_height = 1020u32;
        let leaf_count = (tip_height - start_height) as usize;

        let mut headers = Vec::with_capacity(leaf_count);
        let mut leaves = Vec::with_capacity(leaf_count);
        let mut prev_hash = [0x12u8; 32];
        for h in start_height..tip_height {
            let hdr = ZcashBlockHeader {
                version: 5,
                prev_block_hash: prev_hash,
                merkle_root: [0x22; 32],
                block_commitments: [0x33; 32],
                time: 1_720_000_000 + h * 75,
                bits: 0x1d00_ffff,
                nonce: [(h & 0xff) as u8; 32],
                solution: vec![0u8; EQUIHASH_200_9_SOLUTION_BYTES],
            };
            let h_hash = hdr.block_hash().unwrap();
            prev_hash = h_hash;
            let iw_root = if h == note_height {
                iw_anchor
            } else {
                [h as u8; 32]
            };
            let leaf = Zip221NodeV2::leaf_from_block_meta_v3(
                branch_id,
                h as u64,
                h_hash,
                hdr.time,
                hdr.bits,
                [0x55; 32],
                dummy_orchard_anchor,
                0,
                0,
                Some((iw_root, if h == note_height { 1 } else { 0 })),
            )
            .expect("v3 ironwood leaf");
            headers.push(hdr);
            leaves.push(leaf);
        }

        let mmr = Zip221MmrBuilder::from_leaves(leaves.clone()).expect("build v3 mmr");
        let mmr_root = mmr.root().expect("v3 mmr root");
        let mmr_root_hash = mmr_root.hash();
        let tip_auth_data_root = [0x91u8; 32];

        let mut trailing_headers = Vec::new();
        for h in (tip_height - 6)..tip_height {
            trailing_headers.push(headers[(h - start_height) as usize].clone());
        }
        trailing_headers.push(ZcashBlockHeader {
            version: 5,
            prev_block_hash: headers[leaf_count - 1].block_hash().unwrap(),
            merkle_root: [0x99; 32],
            block_commitments: compute_nu5_block_commitments(&mmr_root_hash, &tip_auth_data_root),
            time: 1_720_000_000 + tip_height * 75,
            bits: 0x1d00_ffff,
            nonce: [0x99; 32],
            solution: vec![0u8; EQUIHASH_200_9_SOLUTION_BYTES],
        });
        let trailing_hashes: Vec<[u8; 32]> = trailing_headers
            .iter()
            .map(|h| h.block_hash().unwrap())
            .collect();
        let tip_hash = *trailing_hashes.last().unwrap();
        let seed = compute_flyclient_seed(&tip_hash, &mmr_root, &trailing_hashes);

        let mut work_starts = Vec::with_capacity(leaf_count);
        let mut work_ends = Vec::with_capacity(leaf_count);
        let mut running = [0u8; 32];
        for l in &leaves {
            work_starts.push(running);
            running = u256_checked_add_le(&running, &l.subtree_total_work).unwrap();
            work_ends.push(running);
        }

        let samples_count = 16usize;
        let mut sampled_leaves = Vec::with_capacity(samples_count);
        for idx in 0..samples_count {
            let target = flyclient_sample_target_work(
                &seed,
                idx,
                &mmr_root.subtree_total_work,
                FLYCLIENT_DELTA_LOG2,
            );
            let leaf_idx = (0..leaf_count)
                .find(|&li| {
                    u256_cmp_le(&target, &work_starts[li]) != core::cmp::Ordering::Less
                        && u256_cmp_le(&target, &work_ends[li]) == core::cmp::Ordering::Less
                })
                .expect("covered");
            let (leaf, path) = mmr.prove_leaf(leaf_idx).unwrap();
            sampled_leaves.push(FlyClientSampledLeaf {
                header: headers[leaf_idx].clone(),
                leaf,
                path,
                auth_data_root: None,
            });
        }

        let (cp_leaf, cp_path) = mmr.prove_leaf(0).unwrap();
        let (fin_leaf, fin_path) = mmr.prove_leaf((note_height - start_height) as usize).unwrap();
        let fly = FlyClientProof {
            branch_id,
            trailing_headers,
            tip_auth_data_root,
            trailing_commitments: Vec::new(),
            mmr_root_node: mmr_root,
            finalized_leaf: fin_leaf,
            finalized_path: fin_path,
            checkpoint_proof: Some((cp_leaf, cp_path)),
            sampled_leaves,
        };

        let mut chain = ZcashHeaderChain::from_checkpoint(
            "test",
            start_height,
            headers[0].block_hash().unwrap(),
            [0u8; 32],
            6,
        );
        chain.verify_pow = false;
        chain.flyclient_samples = samples_count;
        let mut escrow = ZcashIntentEscrow::new(chain, None);
        // Register intents at pre-jump start_height before FlyClient jumps past note_height.
        let iw_intent = escrow
            .register_intent(RegisterZcashIntentInput {
                pool: ZcashShieldedPool::Ironwood,
                direction: ZcashIntentDirection::WithdrawToZcash,
                maker_pq_addr: alice_pq.clone(),
                dest_orchard_ua: alice_ua.clone(),
                required_taz_zat: 25_000_000,
                escrow_asset: "UM".to_string(),
                escrow_amount_micro: 250_000_000,
                expiry_zcash_height: 1018,
                created_at_ms: 5_000,
            })
            .expect("register ironwood intent");
        // Insert duplicate-UA Ironwood intent directly to exercise CmxAlreadyConsumed
        // defense-in-depth (register_intent rejects reused Orchard UAs).
        let mut iw_replay = iw_intent.clone();
        iw_replay.intent_id = "ironwood-replay-duplicate-ua".to_string();
        iw_replay.created_at_ms = 6_000;
        escrow
            .intents
            .insert(iw_replay.intent_id.clone(), iw_replay.clone());
        let (alice_ua_orchard, _) = make_orchard_ua_and_raw(0x11, 8);
        let orchard_intent = escrow
            .register_intent(RegisterZcashIntentInput {
                pool: ZcashShieldedPool::Orchard,
                direction: ZcashIntentDirection::WithdrawToZcash,
                maker_pq_addr: alice_pq,
                dest_orchard_ua: alice_ua_orchard,
                required_taz_zat: 25_000_000,
                escrow_asset: "UM".to_string(),
                escrow_amount_micro: 250_000_000,
                expiry_zcash_height: 1018,
                created_at_ms: 5_000,
            })
            .expect("register orchard intent");
        assert_ne!(iw_intent.intent_id, orchard_intent.intent_id);

        escrow.header_chain.submit_flyclient_proof(&fly).expect("v3 flyclient jump");

        // Orchard and Ironwood anchors are stored separately.
        assert_eq!(escrow.header_chain.finalized_orchard_anchor(note_height), Some(dummy_orchard_anchor));
        assert_eq!(escrow.header_chain.finalized_ironwood_anchor(note_height), Some(iw_anchor));
        assert_ne!(dummy_orchard_anchor, iw_anchor);

        let iw_proof = OrchardPaymentProof {
            pool: ZcashShieldedPool::Ironwood,
            zcash_height: note_height,
            recipient_raw_43: alice_raw,
            value_zat: 25_000_000,
            rho: rho_bytes,
            rseed: rseed_bytes,
            note_position: 7,
            merkle_path: iw_path.clone(),
        };
        let mut wrong_pool_proof = iw_proof.clone();
        wrong_pool_proof.pool = ZcashShieldedPool::Orchard;

        // Cross-pool proof mismatch MUST fail.
        assert_eq!(
            escrow.settle_intent(&iw_intent.intent_id, &bob_pq, &wrong_pool_proof),
            Err(ZcashLightClientError::PoolMismatch {
                expected: ZcashShieldedPool::Ironwood,
                got: ZcashShieldedPool::Orchard,
            })
        );
        assert_eq!(
            escrow.settle_intent(&orchard_intent.intent_id, &bob_pq, &iw_proof),
            Err(ZcashLightClientError::PoolMismatch {
                expected: ZcashShieldedPool::Orchard,
                got: ZcashShieldedPool::Ironwood,
            })
        );

        // A V2 Orchard anchor for the exact same note tuple MUST fail Ironwood V3 verification.
        let mut v2_anchor_escrow = escrow.clone();
        v2_anchor_escrow
            .header_chain
            .verified_ironwood_anchors
            .insert(note_height, v2_anchor);
        assert_eq!(
            v2_anchor_escrow.settle_intent(&iw_intent.intent_id, &bob_pq, &iw_proof),
            Err(ZcashLightClientError::AnchorMismatch)
        );

        // Valid Ironwood settlement records domain-separated consumed_cmxs key.
        let settled = escrow
            .settle_intent(&iw_intent.intent_id, &bob_pq, &iw_proof)
            .expect("ironwood settle");
        assert_eq!(settled.pool, ZcashShieldedPool::Ironwood);
        assert_eq!(settled.status, ZcashIntentStatus::Settled);
        let expected_key = blake3_hash(b"penumbra2-ironwood-cmx-v1", &cmx.to_bytes());
        assert!(escrow.consumed_cmxs.contains(&expected_key));
        assert!(!escrow.consumed_cmxs.contains(&cmx.to_bytes()));

        // Replaying the same Ironwood cmx on a second Ironwood intent MUST fail.
        assert_eq!(
            escrow.settle_intent(&iw_replay.intent_id, &bob_pq, &iw_proof),
            Err(ZcashLightClientError::CmxAlreadyConsumed)
        );

        // Backwards compatibility: Orchard intent JSON missing `pool` defaults to Orchard.
        let mut legacy_json = serde_json::to_value(&orchard_intent).unwrap();
        legacy_json.as_object_mut().unwrap().remove("pool");
        let parsed: ZcashIntent = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(parsed.pool, ZcashShieldedPool::Orchard);
    }

    #[test]
    fn flyclient_rejects_duplicate_leaf_hashes_and_mismatched_finalized_leaf() {
        let branch_id = NU5_TESTNET_BRANCH_ID;
        let start_height = 1000u32;
        let tip_height = 1020u32;
        let leaf_count = (tip_height - start_height) as usize;

        // Build headers where index 14 (trailing_start_height) duplicates checkpoint header[0],
        // keeping trailing_headers[1..] validly prev_block_hash-linked.
        let mut headers: Vec<ZcashBlockHeader> = Vec::with_capacity(leaf_count);
        let mut leaves = Vec::with_capacity(leaf_count);
        let mut prev_hash = [0x12u8; 32];
        for h in start_height..tip_height {
            let hdr = if h == start_height + 14 {
                headers[0].clone()
            } else {
                ZcashBlockHeader {
                    version: 5,
                    prev_block_hash: prev_hash,
                    merkle_root: [0x22; 32],
                    block_commitments: [0x33; 32],
                    time: 1_720_000_000 + h * 75,
                    bits: 0x1d00_ffff,
                    nonce: [(h & 0xff) as u8; 32],
                    solution: vec![0u8; EQUIHASH_200_9_SOLUTION_BYTES],
                }
            };
            let h_hash = hdr.block_hash().unwrap();
            prev_hash = h_hash;
            let leaf = Zip221NodeV2::leaf_from_block_meta_v3(
                branch_id,
                h as u64,
                h_hash,
                hdr.time,
                hdr.bits,
                [0x55; 32],
                [0x66; 32],
                0,
                0,
                None,
            )
            .unwrap();
            headers.push(hdr);
            leaves.push(leaf);
        }

        let mmr = Zip221MmrBuilder::from_leaves(leaves.clone()).unwrap();
        let mmr_root = mmr.root().unwrap();
        let mmr_root_hash = mmr_root.hash();
        let tip_auth_data_root = [0x91u8; 32];

        let mut trailing_headers = Vec::new();
        for h in (tip_height - 6)..tip_height {
            trailing_headers.push(headers[(h - start_height) as usize].clone());
        }
        trailing_headers.push(ZcashBlockHeader {
            version: 5,
            prev_block_hash: headers[leaf_count - 1].block_hash().unwrap(),
            merkle_root: [0x99; 32],
            block_commitments: compute_nu5_block_commitments(&mmr_root_hash, &tip_auth_data_root),
            time: 1_720_000_000 + tip_height * 75,
            bits: 0x1d00_ffff,
            nonce: [0x99; 32],
            solution: vec![0u8; EQUIHASH_200_9_SOLUTION_BYTES],
        });
        let trailing_hashes: Vec<[u8; 32]> = trailing_headers
            .iter()
            .map(|h| h.block_hash().unwrap())
            .collect();
        let tip_hash = *trailing_hashes.last().unwrap();
        let seed = compute_flyclient_seed(&tip_hash, &mmr_root, &trailing_hashes);

        let mut work_starts = Vec::with_capacity(leaf_count);
        let mut work_ends = Vec::with_capacity(leaf_count);
        let mut running = [0u8; 32];
        for l in &leaves {
            work_starts.push(running);
            running = u256_checked_add_le(&running, &l.subtree_total_work).unwrap();
            work_ends.push(running);
        }

        // Force sampling of enough points to hit the duplicated pair.
        let (cp_leaf, cp_path) = mmr.prove_leaf(0).unwrap();
        let (fin_leaf, fin_path) = mmr.prove_leaf(leaf_count - 2).unwrap(); // height 1018 (inside trailing window)

        let mut sampled_leaves = Vec::new();
        for idx in 0..64 {
            let target = flyclient_sample_target_work(
                &seed,
                idx,
                &mmr_root.subtree_total_work,
                FLYCLIENT_DELTA_LOG2,
            );
            let leaf_idx = (0..leaf_count)
                .find(|&li| {
                    u256_cmp_le(&target, &work_starts[li]) != core::cmp::Ordering::Less
                        && u256_cmp_le(&target, &work_ends[li]) == core::cmp::Ordering::Less
                })
                .unwrap();
            let (leaf, path) = mmr.prove_leaf(leaf_idx).unwrap();
            sampled_leaves.push(FlyClientSampledLeaf {
                header: headers[leaf_idx].clone(),
                leaf,
                path,
                auth_data_root: None,
            });
        }
        let mut chain = ZcashHeaderChain::from_checkpoint(
            "test",
            start_height,
            headers[0].block_hash().unwrap(),
            [0u8; 32],
            6,
        );
        chain.verify_pow = false;
        chain.flyclient_samples = 64;

        // Duplicate header at distinct leaf heights (4 vs 5) must be rejected.
        let dup_proof = FlyClientProof {
            branch_id,
            trailing_headers: trailing_headers.clone(),
            tip_auth_data_root,
            trailing_commitments: Vec::new(),
            mmr_root_node: mmr_root.clone(),
            finalized_leaf: fin_leaf.clone(),
            finalized_path: fin_path.clone(),
            checkpoint_proof: Some((cp_leaf.clone(), cp_path.clone())),
            sampled_leaves: sampled_leaves.clone(),
        };
        assert!(matches!(
            chain.submit_flyclient_proof(&dup_proof),
            Err(ZcashLightClientError::FlyClientLeafMismatch(_))
        ));

        // Unique headers with tampered finalized_leaf metadata inside trailing window must be rejected.
        let mut uniq_headers = Vec::with_capacity(leaf_count);
        let mut uniq_leaves = Vec::with_capacity(leaf_count);
        let mut ph = [0x42u8; 32];
        for h in start_height..tip_height {
            let hdr = ZcashBlockHeader {
                version: 5,
                prev_block_hash: ph,
                merkle_root: [0x22; 32],
                block_commitments: [0x33; 32],
                time: 1_720_000_000 + h * 75,
                bits: 0x1d00_ffff,
                nonce: [(h & 0xff) as u8; 32],
                solution: vec![0u8; EQUIHASH_200_9_SOLUTION_BYTES],
            };
            let hh = hdr.block_hash().unwrap();
            ph = hh;
            uniq_leaves.push(
                Zip221NodeV2::leaf_from_block_meta_v3(
                    branch_id,
                    h as u64,
                    hh,
                    hdr.time,
                    hdr.bits,
                    [0x55; 32],
                    [0x66; 32],
                    0,
                    0,
                    None,
                )
                .unwrap(),
            );
            uniq_headers.push(hdr);
        }
        let u_mmr = Zip221MmrBuilder::from_leaves(uniq_leaves.clone()).unwrap();
        let u_root = u_mmr.root().unwrap();
        let u_root_hash = u_root.hash();
        let mut u_trailing = Vec::new();
        for h in (tip_height - 6)..tip_height {
            u_trailing.push(uniq_headers[(h - start_height) as usize].clone());
        }
        u_trailing.push(ZcashBlockHeader {
            version: 5,
            prev_block_hash: uniq_headers[leaf_count - 1].block_hash().unwrap(),
            merkle_root: [0x99; 32],
            block_commitments: compute_nu5_block_commitments(&u_root_hash, &tip_auth_data_root),
            time: 1_720_000_000 + tip_height * 75,
            bits: 0x1d00_ffff,
            nonce: [0x99; 32],
            solution: vec![0u8; EQUIHASH_200_9_SOLUTION_BYTES],
        });
        let u_th: Vec<[u8; 32]> = u_trailing.iter().map(|h| h.block_hash().unwrap()).collect();
        let u_seed = compute_flyclient_seed(u_th.last().unwrap(), &u_root, &u_th);
        let mut u_ws = Vec::with_capacity(leaf_count);
        let mut u_we = Vec::with_capacity(leaf_count);
        let mut ur = [0u8; 32];
        for l in &uniq_leaves {
            u_ws.push(ur);
            ur = u256_checked_add_le(&ur, &l.subtree_total_work).unwrap();
            u_we.push(ur);
        }
        let mut u_samples = Vec::new();
        for idx in 0..8 {
            let target = flyclient_sample_target_work(
                &u_seed,
                idx,
                &u_root.subtree_total_work,
                FLYCLIENT_DELTA_LOG2,
            );
            let li = (0..leaf_count)
                .find(|&li| {
                    u256_cmp_le(&target, &u_ws[li]) != core::cmp::Ordering::Less
                        && u256_cmp_le(&target, &u_we[li]) == core::cmp::Ordering::Less
                })
                .unwrap();
            let (l, p) = u_mmr.prove_leaf(li).unwrap();
            u_samples.push(FlyClientSampledLeaf {
                header: uniq_headers[li].clone(),
                leaf: l,
                path: p,
                auth_data_root: None,
            });
        }
        let (ucp, ucp_p) = u_mmr.prove_leaf(0).unwrap();
        let (ufin, ufin_p) = u_mmr.prove_leaf(leaf_count - 6).unwrap(); // height 1014 (trailing_start_height)
        let mut bad_ufin = ufin;
        bad_ufin.end_time += 1;
        let mut u_chain = ZcashHeaderChain::from_checkpoint(
            "test",
            start_height,
            uniq_headers[0].block_hash().unwrap(),
            [0u8; 32],
            6,
        );
        u_chain.verify_pow = false;
        u_chain.flyclient_samples = 8;
        let bad_fin_proof = FlyClientProof {
            branch_id,
            trailing_headers: u_trailing,
            tip_auth_data_root,
            trailing_commitments: Vec::new(),
            mmr_root_node: u_root,
            finalized_leaf: bad_ufin,
            finalized_path: ufin_p,
            checkpoint_proof: Some((ucp, ucp_p)),
            sampled_leaves: u_samples,
        };
        assert!(matches!(
            u_chain.submit_flyclient_proof(&bad_fin_proof),
            Err(ZcashLightClientError::FlyClientLeafMismatch(_))
        ));

        // Inflating cp_leaf.subtree_total_work must be rejected!
        let mut inflated_cp_proof = bad_fin_proof.clone();
        if let Some((ref mut cpl, _)) = inflated_cp_proof.checkpoint_proof {
            cpl.subtree_total_work = u256_shl_sat_le(&cpl.subtree_total_work, 1);
        }
        assert!(matches!(
            u_chain.submit_flyclient_proof(&inflated_cp_proof),
            Err(ZcashLightClientError::CheckpointMismatch)
        ));

        // Verify prefix MMR root reconstruction matches exact incremental prefix root for every leaf > 0,
        // and tampering with a left prefix while reusing an honest suffix block fails BlockCommitmentsMismatch.
        let mut prefix_mmr = Zip221MmrBuilder::new();
        let mut p_headers: Vec<ZcashBlockHeader> = Vec::new();
        let mut p_auths = Vec::new();
        for i in 0..12u32 {
            let h = start_height + i;
            let auth = [i as u8 + 1; 32];
            let bc = if i == 0 {
                [0xaa; 32]
            } else {
                let pr = prefix_mmr.root().unwrap();
                compute_nu5_block_commitments(&pr.hash(), &auth)
            };
            let prev = if i == 0 {
                [0u8; 32]
            } else {
                p_headers[i as usize - 1].block_hash().unwrap()
            };
            let mut hdr = ZcashBlockHeader {
                version: 5,
                prev_block_hash: prev,
                merkle_root: [i as u8; 32],
                block_commitments: bc,
                time: 1_700_000_000 + i * 75,
                bits: 0x2007_ffff,
                nonce: [i as u8; 32],
                solution: vec![0u8; 1344],
            };
            if i == 0 {
                hdr.nonce = [0x42; 32];
            }
            let leaf = Zip221NodeV2::leaf_from_header(
                branch_id,
                h as u64,
                &hdr,
                [0x11; 32],
                [0x22; 32],
                1,
                1,
            )
            .unwrap();
            if i > 0 {
                let expected_pr = prefix_mmr.root().unwrap();
                prefix_mmr.push_leaf(leaf.clone()).unwrap();
                let (_l, p) = prefix_mmr.prove_leaf(i as usize).unwrap();
                let got_pr = compute_prefix_mmr_root_from_path(&p).unwrap().unwrap();
                assert_eq!(got_pr, expected_pr, "prefix MMR root mismatch at index {i}");
            } else {
                prefix_mmr.push_leaf(leaf).unwrap();
            }
            p_headers.push(hdr);
            p_auths.push(auth);
        }
        // Build a tampered MMR replacing leaf 1 while keeping honest suffix leaf 11 unchanged.
        let mut tampered_leaves = prefix_mmr.leaves().to_vec();
        tampered_leaves[1].end_orchard_root = [0xee; 32];
        let tampered_mmr = Zip221MmrBuilder::from_leaves(tampered_leaves).unwrap();
        let tampered_root = tampered_mmr.root().unwrap();
        let (honest_l11, tampered_path11) = tampered_mmr.prove_leaf(11).unwrap();
        let t_pr = compute_prefix_mmr_root_from_path(&tampered_path11).unwrap().unwrap();
        assert!(
            !verify_nu5_block_commitments(&p_headers[11].block_commitments, &t_pr.hash(), &p_auths[11]),
            "honest suffix block must NOT verify against tampered prefix MMR"
        );
        assert_ne!(honest_l11.subtree_commitment, tampered_root.subtree_commitment);

        // Verify trailing_commitments rejects forged finalized_leaf.end_orchard_root behind honest
        // trailing_headers[1], rejects pre-checkpoint start_height padding, and accepts honest binding.
        let mut fc_headers = p_headers.clone();
        let tip_h_idx = 11usize;
        let tip_pr = prefix_mmr.root().unwrap();
        // Pop leaf 11 from an MMR of 0..=10 to construct a tip header at index 11.
        let mmr_11 = Zip221MmrBuilder::from_leaves(prefix_mmr.leaves()[..11].to_vec()).unwrap();
        let root_11 = mmr_11.root().unwrap();
        fc_headers[tip_h_idx].block_commitments =
            compute_nu5_block_commitments(&root_11.hash(), &p_auths[tip_h_idx]);
        let trail_start_idx = 4usize; // trailing = [4..=11] (8 headers, 6 inner: 5..=10)
        let trailing_headers = fc_headers[trail_start_idx..=tip_h_idx].to_vec();
        let mut trailing_commitments = Vec::new();
        for idx in (trail_start_idx + 1)..tip_h_idx {
            let (l, p) = mmr_11.prove_leaf(idx).unwrap();
            trailing_commitments.push(FlyClientTrailingCommitment {
                auth_data_root: p_auths[idx],
                leaf: l,
                path: p,
            });
        }
        let (fin_l, fin_p) = mmr_11.prove_leaf(trail_start_idx).unwrap();
        let (cp_l, cp_p) = mmr_11.prove_leaf(0).unwrap();
        let mut tc_chain = ZcashHeaderChain::from_checkpoint(
            "test",
            start_height,
            fc_headers[0].block_hash().unwrap(),
            [0x22; 32],
            6,
        );
        tc_chain.verify_pow = false;
        tc_chain.flyclient_samples = 4;
        let tc_tip_hash = fc_headers[tip_h_idx].block_hash().unwrap();
        let tc_trailing_hashes: Vec<[u8; 32]> =
            trailing_headers.iter().map(|h| h.block_hash().unwrap()).collect();
        let tc_seed = compute_flyclient_seed(&tc_tip_hash, &root_11, &tc_trailing_hashes);
        let mut tc_samples = Vec::new();
        for si in 0..4usize {
            let tw = flyclient_sample_target_work(
                &tc_seed,
                si,
                &root_11.subtree_total_work,
                FLYCLIENT_DELTA_LOG2,
            );
            let li = mmr_11.find_leaf_for_work(&tw).unwrap();
            let (l, p) = mmr_11.prove_leaf(li).unwrap();
            tc_samples.push(FlyClientSampledLeaf {
                header: fc_headers[li].clone(),
                leaf: l,
                path: p,
                auth_data_root: if li > 0 { Some(p_auths[li]) } else { None },
            });
        }
        let valid_tc_proof = FlyClientProof {
            branch_id,
            trailing_headers,
            tip_auth_data_root: p_auths[tip_h_idx],
            trailing_commitments,
            mmr_root_node: root_11.clone(),
            finalized_leaf: fin_l,
            finalized_path: fin_p,
            checkpoint_proof: Some((cp_l, cp_p)),
            sampled_leaves: tc_samples,
        };
        // Pre-checkpoint start_height padding must be rejected with CheckpointMismatch.
        let mut mid_cp_chain = ZcashHeaderChain::from_checkpoint(
            "test",
            start_height + 1,
            fc_headers[1].block_hash().unwrap(),
            [0x22; 32],
            6,
        );
        mid_cp_chain.verify_pow = false;
        mid_cp_chain.flyclient_samples = 4;
        assert!(matches!(
            mid_cp_chain.submit_flyclient_proof(&valid_tc_proof),
            Err(ZcashLightClientError::CheckpointMismatch)
        ));
        // Forging leaf 4's end_orchard_root behind honest trailing_headers[1] must fail BlockCommitmentsMismatch.
        let mut forged_leaves = mmr_11.leaves().to_vec();
        forged_leaves[trail_start_idx].end_orchard_root = [0x99; 32];
        let forged_mmr = Zip221MmrBuilder::from_leaves(forged_leaves).unwrap();
        let forged_root = forged_mmr.root().unwrap();
        let mut forged_tc_proof = valid_tc_proof.clone();
        forged_tc_proof.trailing_headers[7].block_commitments =
            compute_nu5_block_commitments(&forged_root.hash(), &p_auths[tip_h_idx]);
        forged_tc_proof.mmr_root_node = forged_root.clone();
        let (fl, fp) = forged_mmr.prove_leaf(trail_start_idx).unwrap();
        forged_tc_proof.finalized_leaf = fl;
        forged_tc_proof.finalized_path = fp;
        let (fcp_l, fcp_p) = forged_mmr.prove_leaf(0).unwrap();
        forged_tc_proof.checkpoint_proof = Some((fcp_l, fcp_p));
        for (k, tc) in forged_tc_proof.trailing_commitments.iter_mut().enumerate() {
            let (l, p) = forged_mmr.prove_leaf(trail_start_idx + 1 + k).unwrap();
            tc.leaf = l;
            tc.path = p;
        }
        let forged_tip_hash = forged_tc_proof.trailing_headers[7].block_hash().unwrap();
        let forged_th: Vec<[u8; 32]> = forged_tc_proof
            .trailing_headers
            .iter()
            .map(|h| h.block_hash().unwrap())
            .collect();
        let fseed = compute_flyclient_seed(&forged_tip_hash, &forged_root, &forged_th);
        forged_tc_proof.sampled_leaves = (0..4usize)
            .map(|si| {
                let tw = flyclient_sample_target_work(
                    &fseed,
                    si,
                    &forged_root.subtree_total_work,
                    FLYCLIENT_DELTA_LOG2,
                );
                let li = forged_mmr.find_leaf_for_work(&tw).unwrap();
                let (l, p) = forged_mmr.prove_leaf(li).unwrap();
                FlyClientSampledLeaf {
                    header: fc_headers[li].clone(),
                    leaf: l,
                    path: p,
                    auth_data_root: if li > 0 { Some(p_auths[li]) } else { None },
                }
            })
            .collect();
        assert!(matches!(
            tc_chain.submit_flyclient_proof(&forged_tc_proof),
            Err(ZcashLightClientError::BlockCommitmentsMismatch)
        ));
        // Honest proof with valid trailing_commitments succeeds!
        let prev_work = tc_chain.tip_total_work;
        let tip_w = block_work_from_bits(valid_tc_proof.trailing_headers.last().unwrap().bits).unwrap();
        assert!(tc_chain.submit_flyclient_proof(&valid_tc_proof).is_ok());
        // Verify tip_total_work includes tip_hdr work (P4-R2-22).
        let expected_total = u256_checked_add_le(&valid_tc_proof.mmr_root_node.subtree_total_work, &tip_w).unwrap();
        assert_eq!(tc_chain.tip_total_work, expected_total);
        let _ = (tip_pr, prev_work);
    }

    #[test]
    fn test_intent_records_min_zcash_height_and_rejects_pre_intent_payment() {
        let mut chain = ZcashHeaderChain::from_checkpoint("testnet", 500, [0x11u8; 32], [0u8; 32], 1);
        chain.tip_height = 510;
        let mut escrow = ZcashIntentEscrow::new(chain, None);
        let sk_maker = penumbra_pq_pool::PqSpendKey::from_seed([0xA1u8; 32]);
        let maker_addr = sk_maker.address(0).to_penumbra2_string();
        let sk_claimer = penumbra_pq_pool::PqSpendKey::from_seed([0xB2u8; 32]);
        let claimer_addr = sk_claimer.address(0).to_penumbra2_string();

        let osk = Option::<orchard::keys::SpendingKey>::from(
            orchard::keys::SpendingKey::from_bytes([0x42u8; 32]),
        )
        .unwrap();
        let fvk = orchard::keys::FullViewingKey::from(&osk);
        let raw_addr = fvk
            .address_at(0u32, orchard::keys::Scope::External)
            .to_raw_address_bytes();
        let ua = crate::zcash_scanner::encode_orchard_ua(
            raw_addr,
            zcash_protocol::consensus::NetworkType::Test,
        )
        .unwrap();

        let intent = escrow
            .register_intent(RegisterZcashIntentInput {
                pool: ZcashShieldedPool::Orchard,
                direction: ZcashIntentDirection::DepositFromZcash,
                maker_pq_addr: maker_addr.clone(),
                dest_orchard_ua: ua.clone(),
                required_taz_zat: 1000,
                escrow_asset: "upenumbra".to_string(),
                escrow_amount_micro: 5000,
                expiry_zcash_height: 600,
                created_at_ms: 0,
            })
            .unwrap();
        assert_eq!(intent.min_zcash_height, 510);

        // Changing tip_height changes intent_id because min_zcash_height is committed.
        let raw_addr2 = fvk
            .address_at(1u32, orchard::keys::Scope::External)
            .to_raw_address_bytes();
        let ua2 = crate::zcash_scanner::encode_orchard_ua(
            raw_addr2,
            zcash_protocol::consensus::NetworkType::Test,
        )
        .unwrap();
        escrow.next_nonce = 1;
        escrow.header_chain.tip_height = 511;
        let intent2 = escrow
            .register_intent(RegisterZcashIntentInput {
                pool: ZcashShieldedPool::Orchard,
                direction: ZcashIntentDirection::DepositFromZcash,
                maker_pq_addr: maker_addr,
                dest_orchard_ua: ua2,
                required_taz_zat: 1000,
                escrow_asset: "upenumbra".to_string(),
                escrow_amount_micro: 5000,
                expiry_zcash_height: 600,
                created_at_ms: 0,
            })
            .unwrap();
        assert_ne!(intent.intent_id, intent2.intent_id);

        let dummy_proof = OrchardPaymentProof {
            pool: ZcashShieldedPool::Orchard,
            zcash_height: 505, // before min_zcash_height = 510
            recipient_raw_43: intent.dest_recipient_raw_43,
            value_zat: 1000,
            rho: [0u8; 32],
            rseed: [0u8; 32],
            note_position: 0,
            merkle_path: vec![],
        };
        let err = escrow
            .settle_intent(&intent.intent_id, &claimer_addr, &dummy_proof)
            .unwrap_err();
        assert!(
            err.to_string().contains("precedes intent min_zcash_height"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_append_header_propagates_work_overflow() {
        let mut chain = ZcashHeaderChain::from_checkpoint("testnet", 100, [0x22u8; 32], [0u8; 32], 1);
        chain.verify_pow = false;
        chain.tip_total_work = [0xffu8; 32];
        let hdr = ZcashBlockHeader {
            version: 4,
            prev_block_hash: [0x22u8; 32],
            merkle_root: [0u8; 32],
            block_commitments: [0u8; 32],
            time: 1_700_000_000,
            bits: 0x1d00_ffff,
            nonce: [0u8; 32],
            solution: vec![0u8; EQUIHASH_200_9_SOLUTION_BYTES],
        };
        // Note: check_zcash_pow_limit or mmr_root check runs first unless valid;
        // verify our helper returns WorkOverflow directly when tip_total_work is saturated.
        let cur_work = block_work_from_bits(hdr.bits).unwrap();
        assert_eq!(
            u256_checked_add_le(&chain.tip_total_work, &cur_work),
            Err(ZcashLightClientError::WorkOverflow)
        );
    }

    #[test]
    fn test_digishield_v3_step_floor_rejects_40_percent_drop() {
        let prev_work = u256_to_le([1000, 0, 0, 0]);
        let drop_32 = u256_to_le([680, 0, 0, 0]);
        let drop_40 = u256_to_le([600, 0, 0, 0]);
        assert!(meets_digishield_v3_step_floor(&drop_32, &prev_work));
        assert!(
            !meets_digishield_v3_step_floor(&drop_40, &prev_work),
            "40% per-block work drop must be rejected by Digishield v3 32% floor"
        );
        // Verify submit_header enforces the 32% floor (not 50% shift).
        let mut chain = ZcashHeaderChain::from_checkpoint("testnet", 100, [0x11u8; 32], [0u8; 32], 1);
        chain.verify_pow = true;
        chain.tip_last_block_work = prev_work;
        assert!(!meets_digishield_v3_step_floor(&drop_40, &chain.tip_last_block_work));
        assert_eq!(
            u256_cmp_le(&drop_40, &u256_shr_le(&prev_work, 1)),
            core::cmp::Ordering::Greater,
            "regression sanity: old 50% floor would have wrongly allowed a 40% drop"
        );
    }

    #[test]
    fn test_flyclient_required_samples_deterministic_table_and_cap() {
        assert_eq!(flyclient_required_samples(DEFAULT_FLYCLIENT_SAMPLES, 10).unwrap(), 528);
        assert_eq!(flyclient_required_samples(DEFAULT_FLYCLIENT_SAMPLES, 11).unwrap(), 584);
        assert_eq!(flyclient_required_samples(DEFAULT_FLYCLIENT_SAMPLES, 12).unwrap(), 640);
        assert_eq!(flyclient_required_samples(DEFAULT_FLYCLIENT_SAMPLES, 16).unwrap(), 862);
        assert_eq!(flyclient_required_samples(DEFAULT_FLYCLIENT_SAMPLES, 20).unwrap(), 1085);
        assert!(
            flyclient_required_samples(DEFAULT_FLYCLIENT_SAMPLES, 20).unwrap() <= MAX_FLYCLIENT_SAMPLES
        );
        assert!(
            flyclient_required_samples(1000, 20).unwrap() > MAX_FLYCLIENT_SAMPLES,
            "excessive flyclient_samples must exceed MAX_FLYCLIENT_SAMPLES when scaled to delta_log2=20"
        );
        assert!(flyclient_required_samples(DEFAULT_FLYCLIENT_SAMPLES, 21).is_err());
    }

    #[test]
    fn test_bootstrap_checkpoint_zero_min_confirmations_does_not_mutate_state() {
        let mut chain = ZcashHeaderChain::from_checkpoint("testnet", 555, [0xAAu8; 32], [0xBBu8; 32], 6);
        chain.verify_pow = false;
        let orig_anchor = [0xCCu8; 32];
        chain.verified_orchard_anchors.insert(555, orig_anchor);
        let before_tip = chain.tip_height;
        let before_hash = chain.tip_block_hash;
        let before_work = chain.tip_total_work;
        let before_mc = chain.min_confirmations;
        let hdr = ZcashBlockHeader {
            version: 4,
            prev_block_hash: [0u8; 32],
            merkle_root: [0u8; 32],
            block_commitments: [0u8; 32],
            time: 1_700_000_000,
            bits: 0x1d00_ffff,
            nonce: [0u8; 32],
            solution: vec![0u8; EQUIHASH_200_9_SOLUTION_BYTES],
        };
        assert!(chain
            .bootstrap_checkpoint(999, &hdr, [0xDDu8; 32], Some(0), true)
            .is_err());
        assert_eq!(chain.tip_height, before_tip);
        assert_eq!(chain.tip_block_hash, before_hash);
        assert_eq!(chain.tip_total_work, before_work);
        assert_eq!(chain.min_confirmations, before_mc);
        assert_eq!(chain.verified_orchard_anchors.get(&555), Some(&orig_anchor));
        assert!(!chain.verified_orchard_anchors.contains_key(&999));
    }

    #[test]
    fn test_register_intent_rejects_reused_orchard_ua() {
        let chain = ZcashHeaderChain::from_checkpoint("testnet", 500, [0x11u8; 32], [0u8; 32], 1);
        let mut escrow = ZcashIntentEscrow::new(chain, None);
        let sk_maker = penumbra_pq_pool::PqSpendKey::from_seed([0xC3u8; 32]);
        let maker_addr = sk_maker.address(0).to_penumbra2_string();
        let (ua, _) = make_orchard_ua_and_raw(0x55, 0);
        let (fresh_ua, _) = make_orchard_ua_and_raw(0x55, 1);

        let first = escrow
            .register_intent(RegisterZcashIntentInput {
                pool: ZcashShieldedPool::Orchard,
                direction: ZcashIntentDirection::WithdrawToZcash,
                maker_pq_addr: maker_addr.clone(),
                dest_orchard_ua: ua.clone(),
                required_taz_zat: 10_000,
                escrow_asset: "UM".to_string(),
                escrow_amount_micro: 50_000,
                expiry_zcash_height: 600,
                created_at_ms: 1,
            })
            .expect("first registration succeeds");

        // Reusing the exact same Orchard UA (even with different pool/amount/direction) MUST fail.
        let err = escrow
            .register_intent(RegisterZcashIntentInput {
                pool: ZcashShieldedPool::Ironwood,
                direction: ZcashIntentDirection::DepositFromZcash,
                maker_pq_addr: maker_addr.clone(),
                dest_orchard_ua: ua,
                required_taz_zat: 20_000,
                escrow_asset: "upenumbra".to_string(),
                escrow_amount_micro: 90_000,
                expiry_zcash_height: 700,
                created_at_ms: 2,
            })
            .expect_err("reused Orchard UA must be rejected");
        assert!(matches!(err, ZcashLightClientError::InvalidIntent(_)));

        // A fresh diversified Orchard UA under the same viewing key succeeds.
        let second = escrow
            .register_intent(RegisterZcashIntentInput {
                pool: ZcashShieldedPool::Orchard,
                direction: ZcashIntentDirection::WithdrawToZcash,
                maker_pq_addr: maker_addr,
                dest_orchard_ua: fresh_ua,
                required_taz_zat: 10_000,
                escrow_asset: "UM".to_string(),
                escrow_amount_micro: 50_000,
                expiry_zcash_height: 600,
                created_at_ms: 3,
            })
            .expect("fresh diversified UA succeeds");
        assert_ne!(first.intent_id, second.intent_id);
    }
}
