//! Critical-path Accidental Computer (ZODA -> Ligerito) fast-path verification and epoch gating.
//!
//! This module implements the standalone cryptographic binding layer for Issue #52:
//! - Binds a verified `ZodaShard` (`meta_root`, `check_polys_digest`, `zoda_root`) into a
//!   [`ZodaTranscriptBinding`], closing the codeword-A vs codeword-B double-commitment gap.
//! - Proves and verifies a compact Vision-4 R1CS binding statement under
//!   [`ligerito::AdmissionPolicy::Release128`] (`log_inv_rate = 3`, `grind_bits = 0`) with
//!   ZERO full-block re-encoding on the validator fast path.
//! - Enforces deterministic epoch-boundary activation ([`AccidentalComputerEpochConfig`],
//!   defaulting to `activation_epoch: None`) and graceful timeout/oversize fallback to compact
//!   proposals ([`decide_propose_mode`]).
//!
//! Runtime activation remains strictly disabled (`activation_epoch: None`) until PR #51's
//! `--release` benchmark Go/No-Go gate clears. See `docs/design/accidental-computer-soundness.md`
//! for the full soundness reduction and the path to a full shared-codeword Ligerito opening proof.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};

use ligerito::AdmissionPolicy;
use ligerito_binary_fields::BinaryElem128;
use penumbra_pq_pool::gadgets;
use penumbra_pq_pool::r1cs::{Cs, Lc};
use penumbra_pq_pool::r1cs_proof::{self, R1csProof};
use penumbra_pq_pool::vision::{self, fe};
use penumbra_pq_pool::{blake3_hash, Hash32};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::block_proof::{tx_list_root, PQ_TX_LIST_ROOT_DOMAIN};
use crate::block_proof_prover::{
    compute_native_batch_from_init, extract_witness_row, finish_batch_circuit,
    synthesize_pq_batch_rows, TxBatchWitnessRow,
};
use crate::replicated::MAX_BLOCK_PQ_TXS;
use crate::simplex::SimplexBlockHeader;
use crate::zoda::{
    verify_shard_for_config, zoda_da_root, zoda_meta_root, ZodaConfig, ZodaShard,
    MAX_ZODA_PAYLOAD_BYTES, MAX_ZODA_SHARDS, ZODA_CHECK_POLY_COUNT,
};

/// Explicit post-state validity level distinguishing provisional header-bound commitments
/// (`ac_pending_post_app_hash`) from full in-circuit zkVM execution proofs.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AcPostStateMode {
    #[default]
    ProvisionalCommitment = 0,
    FullExecutionProof = 1,
}

/// Enforce that an Accidental Computer proof's post-state validity mode meets or exceeds
/// what the caller/light client requires (prevents silent downgrade to provisional commitments).
pub fn verify_ac_post_state_mode(
    actual: AcPostStateMode,
    required: AcPostStateMode,
) -> Result<(), AccidentalComputerError> {
    if actual < required {
        return Err(AccidentalComputerError::PostStateModeDowngrade { actual, required });
    }
    Ok(())
}

/// Hard pre-decode size cap for serialized [`AccidentalComputerProof`] payloads (1 MiB).
pub const MAX_ACCIDENTAL_COMPUTER_PROOF_BYTES: usize = 1_048_576;

/// Fiat-Shamir domain separation tag for Accidental Computer R1CS proofs.
pub const ACCIDENTAL_COMPUTER_DOMAIN: &[u8] = b"penumbra2-accidental-computer-v1";

/// Reed-Solomon inverse-rate exponent (`3` = rate `1/8`) for `Release128` proofs.
pub const ACCIDENTAL_COMPUTER_LOG_INV_RATE: u8 = 3;

/// Per-phase Fiat-Shamir query grinding difficulty (`0` = ungrinded `Release128`).
pub const ACCIDENTAL_COMPUTER_GRIND_BITS: u32 = 0;

/// Vision-4 domain separator for linking `(meta_root, check_polys_digest, zoda_root)`.
const AC_ZODA_LINK_VISION_DOMAIN: u128 = 0x5045_4e32_4143_5a4c_0000_0000_0000_0001;

/// Vision-4 domain separator for linking the block statement, ZODA binding, state roots,
/// state diff root, and `zoda_link` into `codeword_digest`.
const AC_CODEWORD_VISION_DOMAIN: u128 = 0x5045_4e32_4143_4357_0000_0000_0000_0002;

/// Domain tag for committing authenticated state-diff sidecars inside Accidental Computer proofs.
pub const ACCIDENTAL_COMPUTER_STATE_DIFF_DOMAIN: &[u8] = b"penumbra2-ac-state-diff-v1";

/// Compute the canonical commitment over an optional authenticated state-diff sidecar.
/// Empty slices commit to `[0u8; 32]`; non-empty slices commit via domain-separated BLAKE3.
pub fn state_diff_root(state_diff_bytes: &[u8]) -> Hash32 {
    if state_diff_bytes.is_empty() {
        [0u8; 32]
    } else {
        blake3_hash(ACCIDENTAL_COMPUTER_STATE_DIFF_DOMAIN, state_diff_bytes)
    }
}

/// Verify an optional authenticated state-diff sidecar against `expected_root`.
///
/// If `Some(bytes)` is supplied, its [`state_diff_root`] MUST match `expected_root`.
/// If `None`, the caller falls back to `k`-shard ZODA reconstruction for next-leader continuity.
pub fn verify_state_diff_sidecar(
    expected_root: &Hash32,
    sidecar: Option<&[u8]>,
) -> Result<(), AccidentalComputerError> {
    if let Some(bytes) = sidecar {
        if state_diff_root(bytes) != *expected_root {
            return Err(AccidentalComputerError::StateDiffRootMismatch);
        }
    }
    Ok(())
}

/// Errors returned by Accidental Computer binding, decoding, proving, or fast-path verification.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AccidentalComputerError {
    #[error("accidental computer proof length {len} exceeds maximum {max} bytes")]
    ProofTooLarge { len: usize, max: usize },
    #[error("failed to decode accidental computer proof: {0}")]
    DecodeFailed(String),
    #[error("invalid ZODA shard parameters for transcript binding")]
    InvalidShardParams,
    #[error("ZODA root mismatch against recomputed meta_root and check_polys")]
    ZodaRootMismatch,
    #[error("ZODA shard verification failed for expected validator config")]
    ShardVerificationFailed,
    #[error(
        "DA payload length mismatch: shard original_len={shard_original_len}, header da_payload_bytes={header_da_payload_bytes}"
    )]
    DaPayloadLengthMismatch {
        shard_original_len: usize,
        header_da_payload_bytes: u64,
    },
    #[error("ZODA transcript binding in proof does not match verified shard")]
    ZodaBindingMismatch,
    #[error("header height {header} does not match proof height {proof}")]
    HeaderHeightMismatch { header: u64, proof: u64 },
    #[error("header view {header} does not match proof view {proof}")]
    HeaderViewMismatch { header: u64, proof: u64 },
    #[error("header digest does not match proof statement header_digest")]
    HeaderDigestMismatch,
    #[error("header zoda_root does not match proof statement zoda_root")]
    HeaderZodaRootMismatch,
    #[error("proof statement chain_id_hash does not match expected chain_id_hash")]
    ChainIdMismatch,
    #[error("parent_hash mismatch against expected parent hash")]
    ParentHashMismatch,
    #[error("proof prev_app_hash does not match expected pre-execution app hash")]
    PrevAppHashMismatch,
    #[error("header app_state_root does not match expected pre-execution app hash")]
    HeaderAppStateRootMismatch,
    #[error("slot_time_ms mismatch: expected {expected}, got {got}")]
    SlotTimeMismatch { expected: u64, got: u64 },
    #[error("header tx_count {header} does not match proof statement tx_count {proof}")]
    TxCountMismatch { header: u32, proof: u32 },
    #[error("expected pq_tx_count {expected} does not match proof pq_tx_count {got}")]
    PqTxCountMismatch { expected: u32, got: u32 },
    #[error("proof pq_txs_root does not match expected pq_txs_root")]
    PqTxsRootMismatch,
    #[error("proof batch_vision_root does not match expected batch_vision_root")]
    BatchVisionRootMismatch,
    #[error("proof total_fees {got} does not match expected total_fees {expected}")]
    TotalFeesMismatch { expected: u64, got: u64 },
    #[error("no admissible Release128 query count for Accidental Computer parameters")]
    NoAdmissibleParams,
    #[error("failed to prove accidental computer circuit: {0}")]
    ProveFailed(String),
    #[error("proof R1CS parameters do not satisfy Release128 policy profile")]
    InvalidProofParameters,
    #[error("AC post-state mode downgrade rejected: actual={actual:?}, required={required:?}")]
    PostStateModeDowngrade {
        actual: AcPostStateMode,
        required: AcPostStateMode,
    },
    #[error("AC post-state mode {mode:?} is rejected until an in-circuit execution proof exists")]
    UnsupportedPostStateMode { mode: AcPostStateMode },
    #[error("accidental computer R1CS proof verification failed under Release128")]
    ProofVerificationFailed,
    #[error("authenticated state-diff sidecar digest does not match proof state_diff_root")]
    StateDiffRootMismatch,
    #[error("PQ transaction count {count} exceeds MAX_BLOCK_PQ_TXS ({max})")]
    TooManyPqTxs { count: usize, max: usize },
    #[error("invalid PQ transaction witness in Accidental Computer batch: {0}")]
    InvalidPqTxWitness(String),
}

/// Deterministic epoch-boundary activation configuration for Accidental Computer mode.
///
/// Must be agreed upon identically by all validators via chain/epoch configuration — NEVER via
/// per-node environment flags that could split the validator set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccidentalComputerEpochConfig {
    /// Epoch at which Accidental Computer mode activates (`None` = disabled).
    pub activation_epoch: Option<u64>,
    /// Maximum wall-clock milliseconds a leader may spend proving before falling back to a
    /// compact proposal (kept strictly below `nullify_timeout_ms` to avoid spurious view changes).
    pub prove_budget_ms: u64,
    /// Maximum number of PQ transactions in a block eligible for Accidental Computer proving.
    pub max_pq_txs: usize,
}

impl Default for AccidentalComputerEpochConfig {
    fn default() -> Self {
        Self {
            activation_epoch: None,
            prove_budget_ms: 800,
            max_pq_txs: 64,
        }
    }
}

impl AccidentalComputerEpochConfig {
    /// Returns `true` iff Accidental Computer mode is active at `epoch`.
    pub fn is_active_at_epoch(&self, epoch: u64) -> bool {
        matches!(self.activation_epoch, Some(act) if epoch >= act)
    }

    /// Returns `true` iff a block at `epoch` with `pq_tx_count` PQ transactions should attempt
    /// Accidental Computer proving.
    pub fn should_prove_block(&self, epoch: u64, pq_tx_count: usize) -> bool {
        self.is_active_at_epoch(epoch) && pq_tx_count <= self.max_pq_txs
    }
}

/// Leader proposal mode selection after checking epoch activation, block size, and prove budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProposeFallbackOutcome {
    /// Proceed with an Accidental Computer proposal.
    UseAccidentalComputer,
    /// Fall back cleanly to a compact (Issue 1) proposal without risking slot nullification.
    FallbackCompact { reason: &'static str },
}

/// Decide whether the slot leader uses Accidental Computer mode or falls back to a compact
/// proposal given the epoch config, current epoch, PQ tx count, and elapsed proving time.
pub fn decide_propose_mode(
    cfg: &AccidentalComputerEpochConfig,
    epoch: u64,
    pq_tx_count: usize,
    elapsed_ms: u64,
) -> ProposeFallbackOutcome {
    if !cfg.is_active_at_epoch(epoch) {
        return ProposeFallbackOutcome::FallbackCompact {
            reason: "accidental_computer_inactive_for_epoch",
        };
    }
    if pq_tx_count > cfg.max_pq_txs {
        return ProposeFallbackOutcome::FallbackCompact {
            reason: "block_pq_tx_count_exceeds_limit",
        };
    }
    if elapsed_ms >= cfg.prove_budget_ms {
        return ProposeFallbackOutcome::FallbackCompact {
            reason: "prove_budget_exceeded",
        };
    }
    ProposeFallbackOutcome::UseAccidentalComputer
}

/// Deterministic digest over a ZODA shard's `check_polys` matrix.
fn compute_check_polys_digest(check_polys: &[Vec<u32>]) -> Hash32 {
    let mut buf = Vec::with_capacity(
        4 + check_polys
            .iter()
            .map(|p| 4usize.saturating_add(p.len().saturating_mul(4)))
            .sum::<usize>(),
    );
    buf.extend_from_slice(&(check_polys.len() as u32).to_le_bytes());
    for poly in check_polys {
        buf.extend_from_slice(&(poly.len() as u32).to_le_bytes());
        for &w in poly {
            buf.extend_from_slice(&w.to_le_bytes());
        }
    }
    blake3_hash(b"penumbra2-zoda-check-polys-v1", &buf)
}

/// Canonical commitment binding a ZODA shard's DA codeword parameters and RS check polynomials
/// into the Accidental Computer proof statement and Fiat-Shamir transcript.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZodaTranscriptBinding {
    pub k: usize,
    pub n: usize,
    pub original_len: usize,
    pub merkle_root: Hash32,
    pub meta_root: Hash32,
    pub check_polys_digest: Hash32,
    pub zoda_root: Hash32,
}

impl ZodaTranscriptBinding {
    /// Derive and verify a [`ZodaTranscriptBinding`] directly from a [`ZodaShard`] and
    /// expected `zoda_root` using the canonical `zoda_meta_root` and `zoda_da_root` functions.
    pub fn from_shard(shard: &ZodaShard, zoda_root: Hash32) -> Result<Self, AccidentalComputerError> {
        if shard.k == 0
            || shard.k > shard.n
            || shard.n > MAX_ZODA_SHARDS
            || shard.original_len > MAX_ZODA_PAYLOAD_BYTES
            || shard.check_polys.len() != ZODA_CHECK_POLY_COUNT
            || shard.check_polys.iter().any(|p| p.len() != shard.k)
        {
            return Err(AccidentalComputerError::InvalidShardParams);
        }

        let check_polys_digest = compute_check_polys_digest(&shard.check_polys);
        let meta_root = zoda_meta_root(shard.k, shard.n, shard.original_len, &shard.merkle_root);
        if zoda_da_root(&meta_root, &shard.check_polys) != zoda_root {
            return Err(AccidentalComputerError::ZodaRootMismatch);
        }

        Ok(Self {
            k: shard.k,
            n: shard.n,
            original_len: shard.original_len,
            merkle_root: shard.merkle_root,
            meta_root,
            check_polys_digest,
            zoda_root,
        })
    }

    /// Domain-separated BLAKE3 digest over all binding fields.
    pub fn binding_digest(&self) -> Hash32 {
        let mut buf = [0u8; 24 + 32 * 4];
        buf[0..8].copy_from_slice(&(self.k as u64).to_le_bytes());
        buf[8..16].copy_from_slice(&(self.n as u64).to_le_bytes());
        buf[16..24].copy_from_slice(&(self.original_len as u64).to_le_bytes());
        buf[24..56].copy_from_slice(&self.merkle_root);
        buf[56..88].copy_from_slice(&self.meta_root);
        buf[88..120].copy_from_slice(&self.check_polys_digest);
        buf[120..152].copy_from_slice(&self.zoda_root);
        blake3_hash(b"penumbra2-ac-zoda-binding-v1", &buf)
    }
}

/// Standalone compact statement bound by an Accidental Computer proof.
///
/// Mirrors the exact consensus binding fields so this module compiles standalone on `a70205a39`
/// and maps directly from PR #51's `BlockProofStatement` when stacked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccidentalComputerStatement {
    pub chain_id_hash: Hash32,
    pub height: u64,
    pub view: u64,
    pub parent_hash: Hash32,
    pub header_digest: Hash32,
    pub zoda_root: Hash32,
    pub slot_time_ms: u64,
    pub prev_app_hash: Hash32,
    pub post_app_hash: Hash32,
    pub tx_count: u32,
    pub state_diff_root: Hash32,
    /// Number of PQ transactions covered by the unified `LigeritoPqBatchV1` batch constraints.
    pub pq_tx_count: u32,
    /// Order-sensitive `tx_list_root(PQ_TX_LIST_ROOT_DOMAIN, 2, pq_txs)`.
    pub pq_txs_root: Hash32,
    /// Vision-4 batch chain commitment produced by folding every PQ tx slot `0..pq_tx_count`.
    pub batch_vision_root: [u128; 2],
    /// Exact sum of PQ transaction fees verified by the 72-bit ripple-carry accumulator.
    pub total_fees: u64,
    /// Post-state validity level bound directly into `statement_digest()` and R1CS public inputs.
    pub post_state_mode: AcPostStateMode,
}

impl AccidentalComputerStatement {
    /// Domain-separated BLAKE3 digest over all statement fields (including PQ batch commitments
    /// and `post_state_mode`).
    pub fn statement_digest(&self) -> Hash32 {
        let mut full = Vec::with_capacity(32 * 8 + 8 * 4 + 4 * 2 + 32 + 1);
        for h in [
            &self.chain_id_hash,
            &self.parent_hash,
            &self.header_digest,
            &self.zoda_root,
            &self.prev_app_hash,
            &self.post_app_hash,
            &self.state_diff_root,
            &self.pq_txs_root,
        ] {
            full.extend_from_slice(h);
        }
        full.extend_from_slice(&self.height.to_le_bytes());
        full.extend_from_slice(&self.view.to_le_bytes());
        full.extend_from_slice(&self.slot_time_ms.to_le_bytes());
        full.extend_from_slice(&self.tx_count.to_le_bytes());
        full.extend_from_slice(&self.pq_tx_count.to_le_bytes());
        full.extend_from_slice(&self.batch_vision_root[0].to_le_bytes());
        full.extend_from_slice(&self.batch_vision_root[1].to_le_bytes());
        full.extend_from_slice(&self.total_fees.to_le_bytes());
        full.push(self.post_state_mode as u8);
        blake3_hash(b"penumbra2-ac-statement-v3", &full)
    }

    /// 96-byte Fiat-Shamir context committing `(statement_digest, binding_digest, state_diff_root)`.
    fn fiat_shamir_context(&self, zoda_binding: &ZodaTranscriptBinding) -> [u8; 96] {
        let mut ctx = [0u8; 96];
        ctx[0..32].copy_from_slice(&self.statement_digest());
        ctx[32..64].copy_from_slice(&zoda_binding.binding_digest());
        ctx[64..96].copy_from_slice(&self.state_diff_root);
        ctx
    }
}

/// Wire payload carrying an Accidental Computer binding statement, ZODA transcript binding,
/// and Ligerito `Release128` R1CS proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccidentalComputerProof {
    pub statement: AccidentalComputerStatement,
    pub zoda_binding: ZodaTranscriptBinding,
    pub r1cs_proof: R1csProof,
}

impl AccidentalComputerProof {
    /// Serialize the proof, enforcing [`MAX_ACCIDENTAL_COMPUTER_PROOF_BYTES`].
    pub fn to_bytes_bounded(&self) -> Result<Vec<u8>, AccidentalComputerError> {
        let raw = postcard::to_allocvec(self)
            .map_err(|e| AccidentalComputerError::DecodeFailed(e.to_string()))?;
        if raw.len() > MAX_ACCIDENTAL_COMPUTER_PROOF_BYTES {
            return Err(AccidentalComputerError::ProofTooLarge {
                len: raw.len(),
                max: MAX_ACCIDENTAL_COMPUTER_PROOF_BYTES,
            });
        }
        Ok(raw)
    }

    /// Decode untrusted proof bytes with a hard pre-decode size cap before calling
    /// `postcard::from_bytes`. Never panics on malformed or adversarial inputs.
    pub fn from_bytes_bounded(raw: &[u8]) -> Result<Self, AccidentalComputerError> {
        if raw.len() > MAX_ACCIDENTAL_COMPUTER_PROOF_BYTES {
            return Err(AccidentalComputerError::ProofTooLarge {
                len: raw.len(),
                max: MAX_ACCIDENTAL_COMPUTER_PROOF_BYTES,
            });
        }
        let proof: Self = penumbra_pq_pool::postcard_from_bytes_exact(raw)
            .map_err(|e| AccidentalComputerError::DecodeFailed(e.to_string()))?;
        if proof.r1cs_proof.pcs.len() > MAX_ACCIDENTAL_COMPUTER_PROOF_BYTES {
            return Err(AccidentalComputerError::ProofTooLarge {
                len: proof.r1cs_proof.pcs.len(),
                max: MAX_ACCIDENTAL_COMPUTER_PROOF_BYTES,
            });
        }
        Ok(proof)
    }
}

/// Minimum Ligerito query count admissible under `AdmissionPolicy::Release128`
/// (`log_inv_rate = 3`, `grind_bits = 0`).
pub fn accidental_computer_queries() -> Result<usize, AccidentalComputerError> {
    r1cs_proof::queries_for_policy_and_rate(
        AdmissionPolicy::Release128,
        ACCIDENTAL_COMPUTER_GRIND_BITS,
        ACCIDENTAL_COMPUTER_LOG_INV_RATE,
    )
    .ok_or(AccidentalComputerError::NoAdmissibleParams)
}

fn ac_batch_init_elems(stmt: &AccidentalComputerStatement) -> [BinaryElem128; 10] {
    // Uses non-circular pre-batch commitments so `batch_vision_root` can itself be bound inside
    // `statement_digest()` without any hash cycle.
    let pqr = vision::digest_from_bytes(&stmt.pq_txs_root);
    let zr = vision::digest_from_bytes(&stmt.zoda_root);
    let prev = vision::digest_from_bytes(&stmt.prev_app_hash);
    let post = vision::digest_from_bytes(&stmt.post_app_hash);
    let diff = vision::digest_from_bytes(&stmt.state_diff_root);
    [
        pqr[0], pqr[1], zr[0], zr[1], prev[0], prev[1], post[0], post[1], diff[0], diff[1],
    ]
}

/// Recompute the expected `(pq_txs_root, batch_vision_root, total_fees)` from a statement and
/// the resolved PQ transaction bodies so validators verify actual transaction contents rather
/// than trusting self-reported proof fields.
pub fn compute_ac_expected_pq_batch(
    statement: &AccidentalComputerStatement,
    pq_txs: &[Vec<u8>],
) -> Result<(Hash32, [u128; 2], u64), AccidentalComputerError> {
    if pq_txs.len() > MAX_BLOCK_PQ_TXS {
        return Err(AccidentalComputerError::TooManyPqTxs {
            count: pq_txs.len(),
            max: MAX_BLOCK_PQ_TXS,
        });
    }
    let mut rows = Vec::with_capacity(pq_txs.len());
    for tx_bytes in pq_txs {
        rows.push(
            extract_witness_row(tx_bytes)
                .map_err(|e| AccidentalComputerError::InvalidPqTxWitness(e.to_string()))?,
        );
    }
    let pq_txs_root = tx_list_root(PQ_TX_LIST_ROOT_DOMAIN, 2, pq_txs);
    let mut stmt_with_root = statement.clone();
    stmt_with_root.pq_txs_root = pq_txs_root;
    let init_vals = ac_batch_init_elems(&stmt_with_root);
    let (batch_vision_root, total_fees) = compute_native_batch_from_init(&init_vals, &rows)
        .map_err(|e| AccidentalComputerError::InvalidPqTxWitness(e.to_string()))?;
    Ok((pq_txs_root, batch_vision_root, total_fees))
}

fn ac_pub_values(
    stmt: &AccidentalComputerStatement,
    zoda_binding: &ZodaTranscriptBinding,
) -> [BinaryElem128; 23] {
    let sd = vision::digest_from_bytes(&stmt.statement_digest());
    let bd = vision::digest_from_bytes(&zoda_binding.binding_digest());
    let zr = vision::digest_from_bytes(&stmt.zoda_root);
    let prev = vision::digest_from_bytes(&stmt.prev_app_hash);
    let post = vision::digest_from_bytes(&stmt.post_app_hash);
    let diff = vision::digest_from_bytes(&stmt.state_diff_root);
    let pqr = vision::digest_from_bytes(&stmt.pq_txs_root);
    let meta = vision::digest_from_bytes(&zoda_binding.meta_root);
    let chk = vision::digest_from_bytes(&zoda_binding.check_polys_digest);
    [
        sd[0],
        sd[1],
        bd[0],
        bd[1],
        zr[0],
        zr[1],
        prev[0],
        prev[1],
        post[0],
        post[1],
        diff[0],
        diff[1],
        pqr[0],
        pqr[1],
        fe(stmt.pq_tx_count as u128),
        fe(stmt.batch_vision_root[0]),
        fe(stmt.batch_vision_root[1]),
        fe(stmt.total_fees as u128),
        meta[0],
        meta[1],
        chk[0],
        chk[1],
        fe(stmt.post_state_mode as u128),
    ]
}

/// Synthesize the unified Accidental Computer + `LigeritoPqBatchV1` prefix circuit.
///
/// Critical invariant: ALL 23 public inputs are allocated strictly before any witness variable.
fn synthesize_ac_unified_prefix(
    cs: &mut Cs,
    pub_vals: [BinaryElem128; 23],
    pq_tx_count: usize,
    rows: Option<&[TxBatchWitnessRow]>,
) -> (Vec<Lc>, Lc) {
    let pubs: [Lc; 23] = core::array::from_fn(|i| Lc::var(cs.public_input(pub_vals[i])));
    // Bind public inputs directly to ProvisionalCommitment mode (0) and the exact witness row count.
    cs.enforce_eq(pubs[22].clone(), Lc::zero());
    cs.enforce_eq(pubs[14].clone(), Lc::constant(fe(pq_tx_count as u128)));

    // 1. ZODA transcript binding + codeword_digest constraints.
    let zoda_link_lc = gadgets::hash_elems(
        cs,
        AC_ZODA_LINK_VISION_DOMAIN,
        &[
            pubs[18].clone(),
            pubs[19].clone(),
            pubs[20].clone(),
            pubs[21].clone(),
            pubs[4].clone(),
            pubs[5].clone(),
        ],
    );
    let _codeword_lc = gadgets::hash_elems(
        cs,
        AC_CODEWORD_VISION_DOMAIN,
        &[
            pubs[0].clone(),
            pubs[1].clone(),
            pubs[2].clone(),
            pubs[3].clone(),
            pubs[6].clone(),
            pubs[7].clone(),
            pubs[8].clone(),
            pubs[9].clone(),
            pubs[10].clone(),
            pubs[11].clone(),
            zoda_link_lc[0].clone(),
            zoda_link_lc[1].clone(),
            pubs[22].clone(),
        ],
    );

    // 2. Unified `LigeritoPqBatchV1` Vision-4 + 65-bit balance + 72-bit fee-sum constraints.
    let init_elems: [Lc; 10] = [
        pubs[12].clone(), // pq_txs_root[0]
        pubs[13].clone(), // pq_txs_root[1]
        pubs[4].clone(),  // zoda_root[0]
        pubs[5].clone(),  // zoda_root[1]
        pubs[6].clone(),  // prev_app_hash[0]
        pubs[7].clone(),  // prev_app_hash[1]
        pubs[8].clone(),  // post_app_hash[0]
        pubs[9].clone(),  // post_app_hash[1]
        pubs[10].clone(), // state_diff_root[0]
        pubs[11].clone(), // state_diff_root[1]
    ];
    let (acc, fee_sum_bits) = synthesize_pq_batch_rows(cs, &init_elems, pq_tx_count, rows);
    cs.enforce_eq(acc[0].clone(), pubs[15].clone());
    cs.enforce_eq(acc[1].clone(), pubs[16].clone());

    (fee_sum_bits, pubs[17].clone())
}

fn cached_ac_verifier_cs_and_shape(
    pq_count: usize,
    pub_vals: [BinaryElem128; 23],
    total_fees: u64,
) -> (Cs, [u8; 32]) {
    type Skeleton = (Cs, Vec<Lc>, Lc);
    static SKEL_CACHE: OnceLock<RwLock<HashMap<usize, Arc<Skeleton>>>> = OnceLock::new();
    static SHAPE_CACHE: OnceLock<RwLock<HashMap<(usize, u64), [u8; 32]>>> = OnceLock::new();
    let skel_cache = SKEL_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    let skel = if let Some(hit) = skel_cache.read().ok().and_then(|g| g.get(&pq_count).cloned()) {
        hit
    } else {
        let mut skel_cs = Cs::new_verifier();
        let (fee_bits, fee_pub) =
            synthesize_ac_unified_prefix(&mut skel_cs, [fe(0); 23], pq_count, None);
        let built = Arc::new((skel_cs, fee_bits, fee_pub));
        if let Ok(mut g) = skel_cache.write() {
            if g.len() <= MAX_BLOCK_PQ_TXS {
                g.insert(pq_count, built.clone());
            }
        }
        built
    };
    let mut vcs = skel.0.clone();
    assert_eq!(vcs.public.len(), 23);
    vcs.public.copy_from_slice(&pub_vals);
    finish_batch_circuit(&mut vcs, &skel.1, skel.2.clone(), total_fees);

    let shape_cache = SHAPE_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    let shape = if let Some(sd) = shape_cache
        .read()
        .ok()
        .and_then(|g| g.get(&(pq_count, total_fees)).copied())
    {
        sd
    } else {
        let sd = vcs.shape_digest();
        if let Ok(mut g) = shape_cache.write() {
            if g.len() < 1024 {
                g.insert((pq_count, total_fees), sd);
            }
        }
        sd
    };
    (vcs, shape)
}

fn cached_ac_prover_shape(pq_count: usize, total_fees: u64, cs: &Cs) -> [u8; 32] {
    static SHAPE_CACHE: OnceLock<RwLock<HashMap<(usize, u64), [u8; 32]>>> = OnceLock::new();
    let shape_cache = SHAPE_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Some(sd) = shape_cache
        .read()
        .ok()
        .and_then(|g| g.get(&(pq_count, total_fees)).copied())
    {
        return sd;
    }
    let sd = cs.shape_digest();
    if let Ok(mut g) = shape_cache.write() {
        if g.len() < 1024 {
            g.insert((pq_count, total_fees), sd);
        }
    }
    sd
}

/// Prove a unified Accidental Computer + `LigeritoPqBatchV1` proof covering both
/// `zoda_binding` and every PQ transaction in `pq_txs` under `AdmissionPolicy::Release128`.
pub fn prove_accidental_computer_with_pq_txs(
    mut statement: AccidentalComputerStatement,
    zoda_binding: ZodaTranscriptBinding,
    pq_txs: &[Vec<u8>],
) -> Result<AccidentalComputerProof, AccidentalComputerError> {
    if statement.zoda_root != zoda_binding.zoda_root {
        return Err(AccidentalComputerError::ZodaRootMismatch);
    }
    if zoda_binding.k == 0
        || zoda_binding.k > zoda_binding.n
        || zoda_binding.n > MAX_ZODA_SHARDS
        || zoda_binding.original_len > MAX_ZODA_PAYLOAD_BYTES
    {
        return Err(AccidentalComputerError::InvalidShardParams);
    }
    if pq_txs.len() > MAX_BLOCK_PQ_TXS {
        return Err(AccidentalComputerError::TooManyPqTxs {
            count: pq_txs.len(),
            max: MAX_BLOCK_PQ_TXS,
        });
    }

    let mut rows = Vec::with_capacity(pq_txs.len());
    for tx_bytes in pq_txs {
        rows.push(
            extract_witness_row(tx_bytes)
                .map_err(|e| AccidentalComputerError::InvalidPqTxWitness(e.to_string()))?,
        );
    }

    statement.pq_tx_count = pq_txs.len() as u32;
    statement.pq_txs_root = tx_list_root(PQ_TX_LIST_ROOT_DOMAIN, 2, pq_txs);
    let init_vals = ac_batch_init_elems(&statement);
    let (batch_vision_root, total_fees) = compute_native_batch_from_init(&init_vals, &rows)
        .map_err(|e| AccidentalComputerError::InvalidPqTxWitness(e.to_string()))?;
    statement.batch_vision_root = batch_vision_root;
    statement.total_fees = total_fees;
    // Current prover emits a provisional header-bound post-state commitment rather than a
    // full in-circuit zkVM execution proof.
    statement.post_state_mode = AcPostStateMode::ProvisionalCommitment;

    let pub_vals = ac_pub_values(&statement, &zoda_binding);
    let queries = accidental_computer_queries()?;
    let mut cs = Cs::new_prover();
    let (fee_bits, fee_pub) =
        synthesize_ac_unified_prefix(&mut cs, pub_vals, pq_txs.len(), Some(&rows));
    finish_batch_circuit(&mut cs, &fee_bits, fee_pub, total_fees);

    let shape = cached_ac_prover_shape(pq_txs.len(), total_fees, &cs);
    let ctx = statement.fiat_shamir_context(&zoda_binding);
    let r1cs_proof = r1cs_proof::prove_grinded_with_rate_and_shape(
        &cs,
        ACCIDENTAL_COMPUTER_DOMAIN,
        &ctx,
        queries,
        ACCIDENTAL_COMPUTER_GRIND_BITS,
        ACCIDENTAL_COMPUTER_LOG_INV_RATE,
        shape,
    )
    .map_err(|e| AccidentalComputerError::ProveFailed(format!("{e:?}")))?;

    Ok(AccidentalComputerProof {
        statement,
        zoda_binding,
        r1cs_proof,
    })
}

/// Prove an [`AccidentalComputerProof`] for a block with zero PQ transactions (wrapper around
/// [`prove_accidental_computer_with_pq_txs`]).
pub fn prove_accidental_computer(
    statement: AccidentalComputerStatement,
    zoda_binding: ZodaTranscriptBinding,
) -> Result<AccidentalComputerProof, AccidentalComputerError> {
    prove_accidental_computer_with_pq_txs(statement, zoda_binding, &[])
}

/// Verify an [`AccidentalComputerProof`] strictly under `ligerito::AdmissionPolicy::Release128`
/// (`log_inv_rate = 3`, `grind_bits = 0`).
pub fn verify_accidental_computer(
    proof: &AccidentalComputerProof,
) -> Result<(), AccidentalComputerError> {
    if proof.statement.post_state_mode != AcPostStateMode::ProvisionalCommitment {
        return Err(AccidentalComputerError::UnsupportedPostStateMode {
            mode: proof.statement.post_state_mode,
        });
    }
    if proof.statement.zoda_root != proof.zoda_binding.zoda_root {
        return Err(AccidentalComputerError::ZodaRootMismatch);
    }
    if proof.zoda_binding.k == 0
        || proof.zoda_binding.k > proof.zoda_binding.n
        || proof.zoda_binding.n > MAX_ZODA_SHARDS
        || proof.zoda_binding.original_len > MAX_ZODA_PAYLOAD_BYTES
    {
        return Err(AccidentalComputerError::InvalidShardParams);
    }
    let pq_count = proof.statement.pq_tx_count as usize;
    if pq_count > MAX_BLOCK_PQ_TXS {
        return Err(AccidentalComputerError::TooManyPqTxs {
            count: pq_count,
            max: MAX_BLOCK_PQ_TXS,
        });
    }

    let min_queries = accidental_computer_queries()?;
    if proof.r1cs_proof.log_inv_rate != ACCIDENTAL_COMPUTER_LOG_INV_RATE
        || proof.r1cs_proof.grind_bits != ACCIDENTAL_COMPUTER_GRIND_BITS
        || !proof.r1cs_proof.grind_nonces.is_empty()
        || (proof.r1cs_proof.queries as usize) < min_queries
    {
        return Err(AccidentalComputerError::InvalidProofParameters);
    }

    let pub_vals = ac_pub_values(&proof.statement, &proof.zoda_binding);
    let (cs, shape) =
        cached_ac_verifier_cs_and_shape(pq_count, pub_vals, proof.statement.total_fees);

    let ctx = proof.statement.fiat_shamir_context(&proof.zoda_binding);
    let ok = r1cs_proof::verify_with_policy_and_shape(
        &cs,
        ACCIDENTAL_COMPUTER_DOMAIN,
        &ctx,
        &proof.r1cs_proof,
        AdmissionPolicy::Release128,
        shape,
    );
    if !ok {
        return Err(AccidentalComputerError::ProofVerificationFailed);
    }
    Ok(())
}

/// Fast-path validator verification for an Accidental Computer block proposal.
///
/// Performs **zero full-block re-encoding**: verifies only the validator's single ZODA shard,
/// binds it to `proof.zoda_binding` (closing the codeword-A vs codeword-B gap), validates all
/// consensus header/state/time bindings, and verifies the `Release128` R1CS proof.
///
/// Validates `expected_chain_id_hash` against `proof.statement.chain_id_hash` to block
/// cross-chain proof replay (`P2-04`).
///
/// Returns `proof.statement.post_app_hash` on success.
#[allow(clippy::too_many_arguments)]
pub fn verify_accidental_computer_fast_path(
    expected_chain_id_hash: Hash32,
    header: &SimplexBlockHeader,
    shard: &ZodaShard,
    expected_cfg: ZodaConfig,
    proof: &AccidentalComputerProof,
    expected_prev_app_hash: Hash32,
    expected_parent_hash: Hash32,
    expected_slot_time_ms: u64,
    expected_pq_tx_count: u32,
    expected_pq_txs_root: Hash32,
    expected_batch_vision_root: [u128; 2],
    expected_total_fees: u64,
    required_post_state_mode: AcPostStateMode,
) -> Result<Hash32, AccidentalComputerError> {
    verify_ac_post_state_mode(proof.statement.post_state_mode, required_post_state_mode)?;
    if proof.statement.chain_id_hash != expected_chain_id_hash {
        return Err(AccidentalComputerError::ChainIdMismatch);
    }
    if shard.original_len as u64 != header.da_payload_bytes {
        return Err(AccidentalComputerError::DaPayloadLengthMismatch {
            shard_original_len: shard.original_len,
            header_da_payload_bytes: header.da_payload_bytes,
        });
    }
    if !verify_shard_for_config(&header.zoda_root, shard, expected_cfg) {
        return Err(AccidentalComputerError::ShardVerificationFailed);
    }

    let binding = ZodaTranscriptBinding::from_shard(shard, header.zoda_root)?;
    if binding != proof.zoda_binding {
        return Err(AccidentalComputerError::ZodaBindingMismatch);
    }

    if header.height != proof.statement.height {
        return Err(AccidentalComputerError::HeaderHeightMismatch {
            header: header.height,
            proof: proof.statement.height,
        });
    }
    if header.view != proof.statement.view {
        return Err(AccidentalComputerError::HeaderViewMismatch {
            header: header.view,
            proof: proof.statement.view,
        });
    }
    if header.digest_for_chain(&expected_chain_id_hash) != proof.statement.header_digest {
        return Err(AccidentalComputerError::HeaderDigestMismatch);
    }
    if header.zoda_root != proof.statement.zoda_root {
        return Err(AccidentalComputerError::HeaderZodaRootMismatch);
    }
    if header.parent_hash != expected_parent_hash
        || proof.statement.parent_hash != expected_parent_hash
    {
        return Err(AccidentalComputerError::ParentHashMismatch);
    }
    if proof.statement.prev_app_hash != expected_prev_app_hash {
        return Err(AccidentalComputerError::PrevAppHashMismatch);
    }
    if header.app_state_root != expected_prev_app_hash {
        return Err(AccidentalComputerError::HeaderAppStateRootMismatch);
    }
    if proof.statement.slot_time_ms != expected_slot_time_ms {
        return Err(AccidentalComputerError::SlotTimeMismatch {
            expected: expected_slot_time_ms,
            got: proof.statement.slot_time_ms,
        });
    }
    if proof.statement.tx_count != header.tx_count {
        return Err(AccidentalComputerError::TxCountMismatch {
            header: header.tx_count,
            proof: proof.statement.tx_count,
        });
    }
    if proof.statement.pq_tx_count != expected_pq_tx_count {
        return Err(AccidentalComputerError::PqTxCountMismatch {
            expected: expected_pq_tx_count,
            got: proof.statement.pq_tx_count,
        });
    }
    if proof.statement.pq_txs_root != expected_pq_txs_root {
        return Err(AccidentalComputerError::PqTxsRootMismatch);
    }
    if proof.statement.batch_vision_root != expected_batch_vision_root {
        return Err(AccidentalComputerError::BatchVisionRootMismatch);
    }
    if proof.statement.total_fees != expected_total_fees {
        return Err(AccidentalComputerError::TotalFeesMismatch {
            expected: expected_total_fees,
            got: proof.statement.total_fees,
        });
    }

    verify_accidental_computer(proof)?;
    Ok(proof.statement.post_app_hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zoda::encode_block_da;

    fn make_header_and_statement(
        payload: &[u8],
        cfg: ZodaConfig,
        chain_id_hash: Hash32,
        height: u64,
        view: u64,
        parent_hash: Hash32,
        prev_app_hash: Hash32,
        post_app_hash: Hash32,
        slot_time_ms: u64,
        tx_count: u32,
        state_diff_root: Hash32,
    ) -> (
        crate::zoda::ZodaEncodedBlock,
        SimplexBlockHeader,
        ZodaTranscriptBinding,
        AccidentalComputerStatement,
    ) {
        let encoded = encode_block_da(payload, cfg).expect("encode ZODA block");
        let header = SimplexBlockHeader {
            height,
            view,
            parent_hash,
            app_state_root: prev_app_hash,
            zoda_root: encoded.zoda_root,
            da_payload_bytes: payload.len() as u64,
            tx_count,
        };
        let binding = ZodaTranscriptBinding::from_shard(&encoded.shards[0], encoded.zoda_root)
            .expect("derive ZodaTranscriptBinding");
        let stmt = AccidentalComputerStatement {
            chain_id_hash,
            height,
            view,
            parent_hash,
            header_digest: header.digest_for_chain(&chain_id_hash),
            zoda_root: encoded.zoda_root,
            slot_time_ms,
            prev_app_hash,
            post_app_hash,
            tx_count,
            state_diff_root,
            pq_tx_count: 0,
            pq_txs_root: tx_list_root(PQ_TX_LIST_ROOT_DOMAIN, 2, &[]),
            batch_vision_root: [0, 0],
            total_fees: 0,
            post_state_mode: AcPostStateMode::ProvisionalCommitment,
        };
        (encoded, header, binding, stmt)
    }

    #[test]
    fn test_adversarial_mismatched_codeword_rejected() {
        let cfg = ZodaConfig { k: 2, n: 4 };
        let chain_id = blake3_hash(b"test-chain", b"ac-mismatch");
        let parent = [0x11u8; 32];
        let prev_app = [0x22u8; 32];
        let post_app = [0x33u8; 32];
        let diff_root = [0x44u8; 32];
        let slot_ms = 2_000;

        // Encode two distinct codewords A and B.
        let payload_a = vec![0xAAu8; 256];
        let payload_b = vec![0xBBu8; 256];
        let (enc_a, hdr_a, _bind_a, _stmt_a) = make_header_and_statement(
            &payload_a, cfg, chain_id, 10, 10, parent, prev_app, post_app, slot_ms, 2, diff_root,
        );
        let (_enc_b, _hdr_b, bind_b, stmt_b) = make_header_and_statement(
            &payload_b, cfg, chain_id, 10, 10, parent, prev_app, post_app, slot_ms, 2, diff_root,
        );
        assert_ne!(enc_a.zoda_root, bind_b.zoda_root);

        // Produce a valid Release128 proof for codeword B.
        let proof_b = prove_accidental_computer(stmt_b, bind_b).expect("prove codeword B");
        verify_accidental_computer(&proof_b).expect("proof B standalone valid");

        // Pair valid proof B with valid shard from codeword A -> MUST be rejected!
        let err = verify_accidental_computer_fast_path(
            chain_id,
            &hdr_a,
            &enc_a.shards[0],
            cfg,
            &proof_b,
            prev_app,
            parent,
            slot_ms,
            proof_b.statement.pq_tx_count,
            proof_b.statement.pq_txs_root,
            proof_b.statement.batch_vision_root,
            proof_b.statement.total_fees,
            AcPostStateMode::ProvisionalCommitment,
        )
        .expect_err("codeword A shard paired with proof B must fail");
        assert_eq!(err, AccidentalComputerError::ZodaBindingMismatch);
    }

    #[test]
    fn test_adversarial_replay_height_and_state_mismatch_rejected() {
        let cfg = ZodaConfig { k: 2, n: 4 };
        let chain_id = blake3_hash(b"test-chain", b"ac-replay");
        let parent = [0x10u8; 32];
        let prev_app = [0x20u8; 32];
        let post_app = [0x30u8; 32];
        let diff_root = [0x40u8; 32];
        let slot_ms = 4_000;
        let payload = vec![0x5Au8; 192];

        let (enc, hdr, bind, stmt) = make_header_and_statement(
            &payload, cfg, chain_id, 5, 7, parent, prev_app, post_app, slot_ms, 3, diff_root,
        );
        let proof = prove_accidental_computer(stmt, bind).expect("prove valid block");

        // Baseline valid fast-path check passes.
        let got_post = verify_accidental_computer_fast_path(
            chain_id,
            &hdr,
            &enc.shards[1],
            cfg,
            &proof,
            prev_app,
            parent,
            slot_ms,
            proof.statement.pq_tx_count,
            proof.statement.pq_txs_root,
            proof.statement.batch_vision_root,
            proof.statement.total_fees,
            AcPostStateMode::ProvisionalCommitment,
        )
        .expect("baseline fast-path verification must succeed");
        assert_eq!(got_post, post_app);

        // -1. Provisional proof rejected when FullExecutionProof is required.
        assert_eq!(
            verify_accidental_computer_fast_path(
                chain_id,
                &hdr,
                &enc.shards[1],
                cfg,
                &proof,
                prev_app,
                parent,
                slot_ms,
                proof.statement.pq_tx_count,
                proof.statement.pq_txs_root,
                proof.statement.batch_vision_root,
                proof.statement.total_fees,
                AcPostStateMode::FullExecutionProof,
            ),
            Err(AccidentalComputerError::PostStateModeDowngrade {
                actual: AcPostStateMode::ProvisionalCommitment,
                required: AcPostStateMode::FullExecutionProof,
            })
        );

        // 0. Wrong chain_id_hash rejected.
        assert_eq!(
            verify_accidental_computer_fast_path(
                [0xAAu8; 32],
                &hdr,
                &enc.shards[1],
                cfg,
                &proof,
                prev_app,
                parent,
                slot_ms,
                proof.statement.pq_tx_count,
                proof.statement.pq_txs_root,
                proof.statement.batch_vision_root,
                proof.statement.total_fees,
                AcPostStateMode::ProvisionalCommitment,
            ),
            Err(AccidentalComputerError::ChainIdMismatch)
        );

        // 1. Wrong height (header mutated -> height mismatch).
        let mut wrong_height_hdr = hdr.clone();
        wrong_height_hdr.height = 6;
        assert_eq!(
            verify_accidental_computer_fast_path(
                chain_id,
                &wrong_height_hdr,
                &enc.shards[1],
                cfg,
                &proof,
                prev_app,
                parent,
                slot_ms,
                proof.statement.pq_tx_count,
                proof.statement.pq_txs_root,
                proof.statement.batch_vision_root,
                proof.statement.total_fees,
                AcPostStateMode::ProvisionalCommitment,
            ),
            Err(AccidentalComputerError::HeaderHeightMismatch {
                header: 6,
                proof: 5
            })
        );

        // 2. Wrong prev_app_hash.
        assert_eq!(
            verify_accidental_computer_fast_path(
                chain_id,
                &hdr,
                &enc.shards[1],
                cfg,
                &proof,
                [0xFFu8; 32],
                parent,
                slot_ms,
                proof.statement.pq_tx_count,
                proof.statement.pq_txs_root,
                proof.statement.batch_vision_root,
                proof.statement.total_fees,
                AcPostStateMode::ProvisionalCommitment,
            ),
            Err(AccidentalComputerError::PrevAppHashMismatch)
        );

        // 3. Tampered post_app_hash after prove -> passes header field equality checks, then
        //    rejected by Release128 R1CS verification.
        let mut tampered_post = proof.clone();
        tampered_post.statement.post_app_hash[0] ^= 0x01;
        assert_eq!(
            verify_accidental_computer_fast_path(
                chain_id,
                &hdr,
                &enc.shards[1],
                cfg,
                &tampered_post,
                prev_app,
                parent,
                slot_ms,
                proof.statement.pq_tx_count,
                proof.statement.pq_txs_root,
                proof.statement.batch_vision_root,
                proof.statement.total_fees,
                AcPostStateMode::ProvisionalCommitment,
            ),
            Err(AccidentalComputerError::ProofVerificationFailed)
        );
        assert_eq!(
            verify_accidental_computer(&tampered_post),
            Err(AccidentalComputerError::ProofVerificationFailed)
        );

        // 4. Wrong parent_hash.
        assert_eq!(
            verify_accidental_computer_fast_path(
                chain_id,
                &hdr,
                &enc.shards[1],
                cfg,
                &proof,
                prev_app,
                [0xEEu8; 32],
                slot_ms,
                proof.statement.pq_tx_count,
                proof.statement.pq_txs_root,
                proof.statement.batch_vision_root,
                proof.statement.total_fees,
                AcPostStateMode::ProvisionalCommitment,
            ),
            Err(AccidentalComputerError::ParentHashMismatch)
        );

        // 5. Wrong slot_time_ms.
        assert_eq!(
            verify_accidental_computer_fast_path(
                chain_id,
                &hdr,
                &enc.shards[1],
                cfg,
                &proof,
                prev_app,
                parent,
                slot_ms + 2_000,
                proof.statement.pq_tx_count,
                proof.statement.pq_txs_root,
                proof.statement.batch_vision_root,
                proof.statement.total_fees,
                AcPostStateMode::ProvisionalCommitment,
            ),
            Err(AccidentalComputerError::SlotTimeMismatch {
                expected: slot_ms + 2_000,
                got: slot_ms,
            })
        );

        // 6. Mismatched pq_tx_count / pq_txs_root / batch_vision_root / total_fees rejected!
        assert_eq!(
            verify_accidental_computer_fast_path(
                chain_id,
                &hdr,
                &enc.shards[1],
                cfg,
                &proof,
                prev_app,
                parent,
                slot_ms,
                proof.statement.pq_tx_count + 1,
                proof.statement.pq_txs_root,
                proof.statement.batch_vision_root,
                proof.statement.total_fees,
                AcPostStateMode::ProvisionalCommitment,
            ),
            Err(AccidentalComputerError::PqTxCountMismatch {
                expected: proof.statement.pq_tx_count + 1,
                got: proof.statement.pq_tx_count,
            })
        );
        let mut bad_root = proof.statement.pq_txs_root;
        bad_root[0] ^= 0xFF;
        assert_eq!(
            verify_accidental_computer_fast_path(
                chain_id,
                &hdr,
                &enc.shards[1],
                cfg,
                &proof,
                prev_app,
                parent,
                slot_ms,
                proof.statement.pq_tx_count,
                bad_root,
                proof.statement.batch_vision_root,
                proof.statement.total_fees,
                AcPostStateMode::ProvisionalCommitment,
            ),
            Err(AccidentalComputerError::PqTxsRootMismatch)
        );
        let mut bad_bvr = proof.statement.batch_vision_root;
        bad_bvr[0] ^= 1;
        assert_eq!(
            verify_accidental_computer_fast_path(
                chain_id,
                &hdr,
                &enc.shards[1],
                cfg,
                &proof,
                prev_app,
                parent,
                slot_ms,
                proof.statement.pq_tx_count,
                proof.statement.pq_txs_root,
                bad_bvr,
                proof.statement.total_fees,
                AcPostStateMode::ProvisionalCommitment,
            ),
            Err(AccidentalComputerError::BatchVisionRootMismatch)
        );
        assert_eq!(
            verify_accidental_computer_fast_path(
                chain_id,
                &hdr,
                &enc.shards[1],
                cfg,
                &proof,
                prev_app,
                parent,
                slot_ms,
                proof.statement.pq_tx_count,
                proof.statement.pq_txs_root,
                proof.statement.batch_vision_root,
                proof.statement.total_fees + 1,
                AcPostStateMode::ProvisionalCommitment,
            ),
            Err(AccidentalComputerError::TotalFeesMismatch {
                expected: proof.statement.total_fees + 1,
                got: proof.statement.total_fees,
            })
        );
    }

    #[test]
    fn test_epoch_boundary_activation_and_timeout_fallback() {
        // Default config MUST be disabled (activation_epoch: None).
        let default_cfg = AccidentalComputerEpochConfig::default();
        assert_eq!(default_cfg.activation_epoch, None);
        for ep in [0u64, 1, 3, 100] {
            assert!(!default_cfg.is_active_at_epoch(ep));
            assert!(!default_cfg.should_prove_block(ep, 1));
            assert!(matches!(
                decide_propose_mode(&default_cfg, ep, 1, 0),
                ProposeFallbackOutcome::FallbackCompact { .. }
            ));
        }

        // Scheduled activation at epoch 3.
        let cfg = AccidentalComputerEpochConfig {
            activation_epoch: Some(3),
            prove_budget_ms: 800,
            max_pq_txs: 16,
        };
        for ep in 0..3 {
            assert!(!cfg.is_active_at_epoch(ep));
            assert!(!cfg.should_prove_block(ep, 4));
            assert_eq!(
                decide_propose_mode(&cfg, ep, 4, 100),
                ProposeFallbackOutcome::FallbackCompact {
                    reason: "accidental_computer_inactive_for_epoch",
                }
            );
        }
        for ep in 3..=6 {
            assert!(cfg.is_active_at_epoch(ep));
            assert!(cfg.should_prove_block(ep, 16));
            assert!(!cfg.should_prove_block(ep, 17));
            assert_eq!(
                decide_propose_mode(&cfg, ep, 16, 799),
                ProposeFallbackOutcome::UseAccidentalComputer
            );
            assert_eq!(
                decide_propose_mode(&cfg, ep, 17, 100),
                ProposeFallbackOutcome::FallbackCompact {
                    reason: "block_pq_tx_count_exceeds_limit",
                }
            );
            assert_eq!(
                decide_propose_mode(&cfg, ep, 8, 800),
                ProposeFallbackOutcome::FallbackCompact {
                    reason: "prove_budget_exceeded",
                }
            );
        }
    }

    #[test]
    fn test_4_node_epoch_handoff_and_ingress_budget() {
        let cfg = ZodaConfig { k: 3, n: 4 };
        let chain_id = blake3_hash(b"test-chain", b"ac-4node-handoff");
        let slot_ms: u64 = 2_000;
        let nullify_timeout_ms: u64 = 1_500;
        let epoch_cfg = AccidentalComputerEpochConfig {
            activation_epoch: Some(1),
            prove_budget_ms: 800,
            max_pq_txs: 32,
        };
        assert!(epoch_cfg.prove_budget_ms < nullify_timeout_ms);
        assert!(nullify_timeout_ms < slot_ms);

        let blocks_per_epoch = 2u64;
        let mut parent_hash = [0x01u8; 32];
        let mut prev_app_hash = [0x02u8; 32];
        let mut nullifications = 0u64;

        // Large synthetic DA block (2 MiB) so shard + Release128 proof ingress is strictly
        // smaller than broadcasting the full block payload to every validator.
        let base_payload_len = 2 * 1024 * 1024usize;
        let mut total_full_broadcast_ingress = 0usize;
        let mut total_ac_ingress = 0usize;
        let mut ac_blocks = 0usize;

        for height in 1u64..=4 {
            let epoch = (height - 1) / blocks_per_epoch; // h=1,2 -> ep 0; h=3,4 -> ep 1
            let leader = ((height - 1) as usize) % cfg.n;
            let current_slot_time_ms = height * slot_ms;
            let tx_count = 4u32;
            let next_app_hash = blake3_hash(
                b"test-post-state",
                &[prev_app_hash.as_slice(), &height.to_le_bytes()].concat(),
            );
            let state_diff_root = blake3_hash(
                b"test-state-diff",
                &[prev_app_hash.as_slice(), next_app_hash.as_slice()].concat(),
            );

            let mut payload = vec![(height as u8).wrapping_mul(0x37); base_payload_len];
            payload[0..8].copy_from_slice(&height.to_le_bytes());

            let mode = decide_propose_mode(&epoch_cfg, epoch, tx_count as usize, 150);
            match mode {
                ProposeFallbackOutcome::FallbackCompact { .. } => {
                    assert_eq!(epoch, 0, "only pre-activation epoch should use compact fallback");
                    // Simulate compact full-block broadcast path for comparison.
                    parent_hash = blake3_hash(b"compact-header", &height.to_le_bytes());
                    prev_app_hash = next_app_hash;
                }
                ProposeFallbackOutcome::UseAccidentalComputer => {
                    assert_eq!(epoch, 1, "post-activation epoch must use Accidental Computer");
                    let (enc, hdr, bind, stmt) = make_header_and_statement(
                        &payload,
                        cfg,
                        chain_id,
                        height,
                        height,
                        parent_hash,
                        prev_app_hash,
                        next_app_hash,
                        current_slot_time_ms,
                        tx_count,
                        state_diff_root,
                    );
                    let proof = prove_accidental_computer(stmt, bind).expect("prove epoch-1 block");
                    let proof_bytes = proof.to_bytes_bounded().expect("bounded serialize proof");
                    assert!(proof_bytes.len() <= MAX_ACCIDENTAL_COMPUTER_PROOF_BYTES);

                    let mut verified_post_hashes = Vec::with_capacity(cfg.n);
                    for val_idx in 0..cfg.n {
                        if val_idx == leader {
                            continue;
                        }
                        let shard = &enc.shards[val_idx];
                        let shard_wire_bytes = postcard::to_allocvec(shard)
                            .expect("serialize shard")
                            .len();
                        let hdr_wire_bytes = postcard::to_allocvec(&hdr)
                            .expect("serialize header")
                            .len();
                        total_full_broadcast_ingress += payload.len() + hdr_wire_bytes;
                        total_ac_ingress += shard_wire_bytes + proof_bytes.len() + hdr_wire_bytes;

                        let decoded_proof = AccidentalComputerProof::from_bytes_bounded(&proof_bytes)
                            .expect("decode bounded proof");
                        match verify_accidental_computer_fast_path(
                            chain_id,
                            &hdr,
                            shard,
                            cfg,
                            &decoded_proof,
                            prev_app_hash,
                            parent_hash,
                            current_slot_time_ms,
                            decoded_proof.statement.pq_tx_count,
                            decoded_proof.statement.pq_txs_root,
                            decoded_proof.statement.batch_vision_root,
                            decoded_proof.statement.total_fees,
                            AcPostStateMode::ProvisionalCommitment,
                        ) {
                            Ok(post) => verified_post_hashes.push(post),
                            Err(_) => nullifications += 1,
                        }
                    }

                    // All non-leader validators agree identically on post_app_hash for next leader.
                    assert_eq!(verified_post_hashes.len(), cfg.n - 1);
                    for post in &verified_post_hashes {
                        assert_eq!(*post, next_app_hash);
                    }

                    parent_hash = hdr.digest_for_chain(&chain_id);
                    prev_app_hash = verified_post_hashes[0];
                    ac_blocks += 1;
                    eprintln!(
                        "[ac-ingress] height={height} leader={leader} payload={}B proof={}B avg_ac_ingress={}B avg_full_ingress={}B",
                        payload.len(),
                        proof_bytes.len(),
                        total_ac_ingress / ((cfg.n - 1) * ac_blocks),
                        total_full_broadcast_ingress / ((cfg.n - 1) * ac_blocks),
                    );
                }
            }
        }

        assert_eq!(nullifications, 0, "expected zero unintended nullifications");
        assert_eq!(ac_blocks, 2, "expected 2 Accidental Computer blocks in epoch 1");
        assert!(
            total_ac_ingress < total_full_broadcast_ingress,
            "AC ingress ({total_ac_ingress} B) must be strictly smaller than full-block broadcast ({total_full_broadcast_ingress} B)"
        );
    }

    #[test]
    fn test_oversized_and_malformed_proof_rejected_without_panic() {
        // 1. Oversized buffer rejected BEFORE postcard::from_bytes.
        let oversized = vec![0x42u8; MAX_ACCIDENTAL_COMPUTER_PROOF_BYTES + 1];
        assert_eq!(
            AccidentalComputerProof::from_bytes_bounded(&oversized),
            Err(AccidentalComputerError::ProofTooLarge {
                len: MAX_ACCIDENTAL_COMPUTER_PROOF_BYTES + 1,
                max: MAX_ACCIDENTAL_COMPUTER_PROOF_BYTES,
            })
        );

        // 2. Empty and garbage payloads fail cleanly without panic.
        assert!(matches!(
            AccidentalComputerProof::from_bytes_bounded(&[]),
            Err(AccidentalComputerError::DecodeFailed(_))
        ));
        assert!(matches!(
            AccidentalComputerProof::from_bytes_bounded(&[0xFF; 128]),
            Err(AccidentalComputerError::DecodeFailed(_))
        ));
        assert!(matches!(
            AccidentalComputerProof::from_bytes_bounded(&[0x00, 0xFF, 0xFF, 0xFF, 0x7F]),
            Err(AccidentalComputerError::DecodeFailed(_))
        ));

        // 3. Truncated valid-length prefix fails cleanly without panic.
        let mut trunc = vec![0x01u8; 64];
        trunc[0] = 0xAA;
        assert!(matches!(
            AccidentalComputerProof::from_bytes_bounded(&trunc),
            Err(AccidentalComputerError::DecodeFailed(_))
        ));
    }

    #[test]
    fn test_unified_ac_proof_with_real_pq_txs_and_mutation_rejection() {
        use penumbra_pq_pool::{
            asset_id_from_denom, ExternalValueFlow, PqNote, PqShieldedPool, PqSpendKey,
            PqTransactionPlan, PqTxProver, SpendPlan,
        };

        let um = asset_id_from_denom("upenumbra");
        let alice = PqSpendKey::from_seed([0x5au8; 32]);
        let prover = PqTxProver::new();
        let mut pool = PqShieldedPool::new();
        pool.set_turnstile_cap(um, 10_000_000);
        let note = PqNote::new(um, 1000, alice.address(0), [0x5bu8; 32]);
        let pos = pool.state_tree.insert(note.commitment());
        pool.valid_anchors.insert(pool.state_tree.root());
        let plan = PqTransactionPlan {
            epoch: 0,
            spends: vec![SpendPlan {
                note,
                position: pos,
            }],
            outputs: vec![PqNote::new(um, 990, alice.address(1), [0x5cu8; 32])],
            swaps: vec![],
            external_flows: vec![ExternalValueFlow::Fee {
                asset_id: um,
                amount: 10,
            }],
        };
        let (tx, _) = prover
            .prove_tx(&plan, &pool.state_tree, &alice)
            .expect("prove real PqTransaction");
        let tx_bytes = postcard::to_allocvec(&tx).expect("encode PqTransaction");

        let cfg = ZodaConfig::validators_7();
        let chain_id = blake3_hash(b"ac-unified-chain", b"v2");
        let (enc, hdr, bind, stmt) = make_header_and_statement(
            &tx_bytes,
            cfg,
            chain_id,
            5,
            9,
            [0x11; 32],
            [0x22; 32],
            [0x33; 32],
            1_700_000_005_000,
            1,
            [0x44; 32],
        );

        let proof = prove_accidental_computer_with_pq_txs(stmt, bind, &[tx_bytes.clone()])
            .expect("prove unified AC + LigeritoPqBatchV1");
        assert_eq!(proof.statement.pq_tx_count, 1);
        assert_eq!(proof.statement.total_fees, 10);
        assert_eq!(
            proof.statement.pq_txs_root,
            tx_list_root(PQ_TX_LIST_ROOT_DOMAIN, 2, &[tx_bytes])
        );

        // Cold and warm verifier cache paths both pass.
        assert_eq!(
            verify_accidental_computer_fast_path(
                chain_id,
                &hdr,
                &enc.shards[0],
                cfg,
                &proof,
                [0x22; 32],
                [0x11; 32],
                1_700_000_005_000,
                proof.statement.pq_tx_count,
                proof.statement.pq_txs_root,
                proof.statement.batch_vision_root,
                proof.statement.total_fees,
                AcPostStateMode::ProvisionalCommitment,
            ),
            Ok([0x33; 32])
        );
        assert!(verify_accidental_computer(&proof).is_ok());

        // Mutating any batch field MUST fail Release128 verification.
        let mut bad_fee = proof.clone();
        bad_fee.statement.total_fees ^= 1;
        assert!(verify_accidental_computer(&bad_fee).is_err());

        let mut bad_root = proof.clone();
        bad_root.statement.batch_vision_root[0] ^= 1;
        assert!(verify_accidental_computer(&bad_root).is_err());

        let mut bad_txs_root = proof.clone();
        bad_txs_root.statement.pq_txs_root[0] ^= 1;
        assert!(verify_accidental_computer(&bad_txs_root).is_err());

        let mut bad_cnt = proof.clone();
        bad_cnt.statement.pq_tx_count = 2;
        assert!(verify_accidental_computer(&bad_cnt).is_err());

        // Malformed PQ tx witness MUST fail cleanly at prove time.
        let err = prove_accidental_computer_with_pq_txs(
            proof.statement.clone(),
            proof.zoda_binding.clone(),
            &[vec![0xDE, 0xAD, 0xBE, 0xEF]],
        );
        assert!(matches!(err, Err(AccidentalComputerError::InvalidPqTxWitness(_))));
    }

    #[test]
    fn test_ac_post_state_mode_downgrade_and_adversarial_replay_rejection() {
        assert!(verify_ac_post_state_mode(
            AcPostStateMode::ProvisionalCommitment,
            AcPostStateMode::ProvisionalCommitment
        )
        .is_ok());
        assert!(verify_ac_post_state_mode(
            AcPostStateMode::FullExecutionProof,
            AcPostStateMode::ProvisionalCommitment
        )
        .is_ok());
        assert!(verify_ac_post_state_mode(
            AcPostStateMode::FullExecutionProof,
            AcPostStateMode::FullExecutionProof
        )
        .is_ok());
        assert_eq!(
            verify_ac_post_state_mode(
                AcPostStateMode::ProvisionalCommitment,
                AcPostStateMode::FullExecutionProof
            ),
            Err(AccidentalComputerError::PostStateModeDowngrade {
                actual: AcPostStateMode::ProvisionalCommitment,
                required: AcPostStateMode::FullExecutionProof,
            })
        );

        // Oversized proof bytes rejected before decode.
        let oversized = vec![0u8; MAX_ACCIDENTAL_COMPUTER_PROOF_BYTES + 1];
        assert!(matches!(
            AccidentalComputerProof::from_bytes_bounded(&oversized),
            Err(AccidentalComputerError::ProofTooLarge { .. })
        ));
    }

    #[test]
    fn test_ac_post_state_mode_flip_on_wire_rejected() {
        let cfg = ZodaConfig { k: 2, n: 4 };
        let chain_id = blake3_hash(b"test-chain", b"ac-mode-flip");
        let parent = [0x12u8; 32];
        let prev_app = [0x23u8; 32];
        let post_app = [0x34u8; 32];
        let diff_root = [0x45u8; 32];
        let slot_ms = 6_000;
        let payload = vec![0x77u8; 192];

        let (enc, hdr, bind, stmt) = make_header_and_statement(
            &payload, cfg, chain_id, 1, 1, parent, prev_app, post_app, slot_ms, 1, diff_root,
        );
        let proof = prove_accidental_computer(stmt, bind).expect("prove valid proof");
        assert!(verify_accidental_computer(&proof).is_ok());

        let mut flipped_stmt = proof.statement.clone();
        flipped_stmt.post_state_mode = AcPostStateMode::FullExecutionProof;
        assert_ne!(
            proof.statement.statement_digest(),
            flipped_stmt.statement_digest(),
            "statement_digest must bind post_state_mode"
        );

        let mut raw = proof.to_bytes_bounded().expect("serialize valid proof");
        let mut flipped = proof.clone();
        flipped.statement.post_state_mode = AcPostStateMode::FullExecutionProof;
        let flipped_ref = flipped.to_bytes_bounded().expect("serialize flipped proof");
        assert_eq!(raw.len(), flipped_ref.len());
        let diffs: Vec<usize> = raw
            .iter()
            .zip(flipped_ref.iter())
            .enumerate()
            .filter_map(|(i, (a, b))| (a != b).then_some(i))
            .collect();
        assert_eq!(diffs.len(), 1, "expected exactly one post_state_mode byte difference");
        let idx = diffs[0];
        assert_eq!(raw[idx], 0x00);
        assert_eq!(flipped_ref[idx], 0x01);
        raw[idx] = 0x01;

        let decoded = AccidentalComputerProof::from_bytes_bounded(&raw)
            .expect("decode proof with flipped post_state_mode byte");
        assert_eq!(
            decoded.statement.post_state_mode,
            AcPostStateMode::FullExecutionProof
        );
        assert!(
            verify_accidental_computer(&decoded).is_err(),
            "flipped post_state_mode 0->1 MUST be rejected by verify_accidental_computer"
        );
        assert!(
            verify_accidental_computer_fast_path(
                chain_id,
                &hdr,
                &enc.shards[0],
                cfg,
                &decoded,
                prev_app,
                parent,
                slot_ms,
                decoded.statement.pq_tx_count,
                decoded.statement.pq_txs_root,
                decoded.statement.batch_vision_root,
                decoded.statement.total_fees,
                AcPostStateMode::ProvisionalCommitment,
            )
            .is_err(),
            "flipped post_state_mode 0->1 MUST be rejected by verify_accidental_computer_fast_path"
        );
        assert!(
            verify_accidental_computer_fast_path(
                chain_id,
                &hdr,
                &enc.shards[0],
                cfg,
                &decoded,
                prev_app,
                parent,
                slot_ms,
                decoded.statement.pq_tx_count,
                decoded.statement.pq_txs_root,
                decoded.statement.batch_vision_root,
                decoded.statement.total_fees,
                AcPostStateMode::FullExecutionProof,
            )
            .is_err(),
            "flipped post_state_mode 0->1 MUST be rejected even when FullExecutionProof is requested"
        );
    }
}
