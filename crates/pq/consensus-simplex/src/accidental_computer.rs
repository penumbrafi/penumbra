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

use ligerito::AdmissionPolicy;
use penumbra_pq_pool::gadgets;
use penumbra_pq_pool::r1cs::{Cs, Lc};
use penumbra_pq_pool::r1cs_proof::{self, R1csProof};
use penumbra_pq_pool::vision;
use penumbra_pq_pool::{blake3_hash, Hash32};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::simplex::SimplexBlockHeader;
use crate::zoda::{
    verify_shard_for_config, zoda_da_root, zoda_meta_root, ZodaConfig, ZodaShard,
    MAX_ZODA_PAYLOAD_BYTES, MAX_ZODA_SHARDS, ZODA_CHECK_POLY_COUNT,
};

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
    #[error("no admissible Release128 query count for Accidental Computer parameters")]
    NoAdmissibleParams,
    #[error("failed to prove accidental computer circuit: {0}")]
    ProveFailed(String),
    #[error("proof R1CS parameters do not satisfy Release128 policy profile")]
    InvalidProofParameters,
    #[error("accidental computer R1CS proof verification failed under Release128")]
    ProofVerificationFailed,
    #[error("authenticated state-diff sidecar digest does not match proof state_diff_root")]
    StateDiffRootMismatch,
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
}

impl AccidentalComputerStatement {
    /// Domain-separated BLAKE3 digest over all statement fields.
    pub fn statement_digest(&self) -> Hash32 {
        let mut buf = [0u8; 32 * 6 + 8 * 3 + 4];
        let mut off = 0usize;
        for h in [
            &self.chain_id_hash,
            &self.parent_hash,
            &self.header_digest,
            &self.zoda_root,
            &self.prev_app_hash,
            &self.post_app_hash,
        ] {
            buf[off..off + 32].copy_from_slice(h);
            off += 32;
        }
        buf[off..off + 8].copy_from_slice(&self.height.to_le_bytes());
        off += 8;
        buf[off..off + 8].copy_from_slice(&self.view.to_le_bytes());
        off += 8;
        buf[off..off + 8].copy_from_slice(&self.slot_time_ms.to_le_bytes());
        off += 8;
        buf[off..off + 4].copy_from_slice(&self.tx_count.to_le_bytes());
        off += 4;
        // Hash state_diff_root alongside the fixed header fields via a second slice to keep
        // the buffer layout explicit and unambiguous.
        debug_assert_eq!(off, buf.len());
        let mut full = Vec::with_capacity(buf.len() + 32);
        full.extend_from_slice(&buf);
        full.extend_from_slice(&self.state_diff_root);
        blake3_hash(b"penumbra2-ac-statement-v1", &full)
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
        let proof: Self = postcard::from_bytes(raw)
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

/// Synthesize the Accidental Computer Vision-4 binding R1CS circuit.
///
/// Invariant: ALL `cs.public_input(...)` calls are executed strictly BEFORE any `cs.witness(...)`
/// allocation (including witness allocations inside `gadgets::hash_elems`).
fn synthesize_accidental_computer_cs(
    cs: &mut Cs,
    stmt: &AccidentalComputerStatement,
    zoda_binding: &ZodaTranscriptBinding,
) {
    let stmt_d = vision::digest_from_bytes(&stmt.statement_digest());
    let bind_d = vision::digest_from_bytes(&zoda_binding.binding_digest());
    let zoda_r = vision::digest_from_bytes(&stmt.zoda_root);
    let prev_h = vision::digest_from_bytes(&stmt.prev_app_hash);
    let post_h = vision::digest_from_bytes(&stmt.post_app_hash);
    let diff_r = vision::digest_from_bytes(&stmt.state_diff_root);

    // 1. Allocate ALL 12 public inputs (6 Vision-4 digests) before any witness variable.
    let stmt_d_pub = [cs.public_input(stmt_d[0]), cs.public_input(stmt_d[1])];
    let bind_d_pub = [cs.public_input(bind_d[0]), cs.public_input(bind_d[1])];
    let zoda_r_pub = [cs.public_input(zoda_r[0]), cs.public_input(zoda_r[1])];
    let prev_pub = [cs.public_input(prev_h[0]), cs.public_input(prev_h[1])];
    let post_pub = [cs.public_input(post_h[0]), cs.public_input(post_h[1])];
    let diff_pub = [cs.public_input(diff_r[0]), cs.public_input(diff_r[1])];

    // 2. Compute witness values (used only in prover mode).
    let meta_d = vision::digest_from_bytes(&zoda_binding.meta_root);
    let check_d = vision::digest_from_bytes(&zoda_binding.check_polys_digest);
    let zoda_link_val = vision::hash_elems(
        AC_ZODA_LINK_VISION_DOMAIN,
        &[meta_d[0], meta_d[1], check_d[0], check_d[1], zoda_r[0], zoda_r[1]],
    );
    let codeword_digest_val = vision::hash_elems(
        AC_CODEWORD_VISION_DOMAIN,
        &[
            stmt_d[0],
            stmt_d[1],
            bind_d[0],
            bind_d[1],
            prev_h[0],
            prev_h[1],
            post_h[0],
            post_h[1],
            diff_r[0],
            diff_r[1],
            zoda_link_val[0],
            zoda_link_val[1],
        ],
    );

    // 3. Allocate witness variables strictly after all public inputs.
    let meta_wit = [cs.witness(|| meta_d[0]), cs.witness(|| meta_d[1])];
    let check_wit = [cs.witness(|| check_d[0]), cs.witness(|| check_d[1])];
    let codeword_wit = [
        cs.witness(|| codeword_digest_val[0]),
        cs.witness(|| codeword_digest_val[1]),
    ];

    // 4. Enforce witness equality for meta_root and check_polys_digest against zoda_binding.
    cs.enforce_eq(Lc::var(meta_wit[0]), Lc::constant(meta_d[0]));
    cs.enforce_eq(Lc::var(meta_wit[1]), Lc::constant(meta_d[1]));
    cs.enforce_eq(Lc::var(check_wit[0]), Lc::constant(check_d[0]));
    cs.enforce_eq(Lc::var(check_wit[1]), Lc::constant(check_d[1]));

    // 5. Prove Vision-4 binding from (meta_root, check_polys_digest, zoda_root) -> zoda_link,
    //    and from (stmt_digest, zoda_binding_digest, prev_app_hash, post_app_hash,
    //    state_diff_root, zoda_link) -> codeword_digest.
    let zoda_link_lc = gadgets::hash_elems(
        cs,
        AC_ZODA_LINK_VISION_DOMAIN,
        &[
            Lc::var(meta_wit[0]),
            Lc::var(meta_wit[1]),
            Lc::var(check_wit[0]),
            Lc::var(check_wit[1]),
            Lc::var(zoda_r_pub[0]),
            Lc::var(zoda_r_pub[1]),
        ],
    );
    let codeword_lc = gadgets::hash_elems(
        cs,
        AC_CODEWORD_VISION_DOMAIN,
        &[
            Lc::var(stmt_d_pub[0]),
            Lc::var(stmt_d_pub[1]),
            Lc::var(bind_d_pub[0]),
            Lc::var(bind_d_pub[1]),
            Lc::var(prev_pub[0]),
            Lc::var(prev_pub[1]),
            Lc::var(post_pub[0]),
            Lc::var(post_pub[1]),
            Lc::var(diff_pub[0]),
            Lc::var(diff_pub[1]),
            zoda_link_lc[0].clone(),
            zoda_link_lc[1].clone(),
        ],
    );
    cs.enforce_eq(Lc::var(codeword_wit[0]), codeword_lc[0].clone());
    cs.enforce_eq(Lc::var(codeword_wit[1]), codeword_lc[1].clone());
}

/// Prove an [`AccidentalComputerProof`] strictly under `ligerito::AdmissionPolicy::Release128`
/// (`log_inv_rate = 3`, `grind_bits = 0`).
pub fn prove_accidental_computer(
    statement: AccidentalComputerStatement,
    zoda_binding: ZodaTranscriptBinding,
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

    let queries = accidental_computer_queries()?;
    let mut cs = Cs::new_prover();
    synthesize_accidental_computer_cs(&mut cs, &statement, &zoda_binding);
    debug_assert!(cs.is_satisfied(), "accidental computer CS must be satisfied");

    let ctx = statement.fiat_shamir_context(&zoda_binding);
    let r1cs_proof = r1cs_proof::prove_grinded_with_rate(
        &cs,
        ACCIDENTAL_COMPUTER_DOMAIN,
        &ctx,
        queries,
        ACCIDENTAL_COMPUTER_GRIND_BITS,
        ACCIDENTAL_COMPUTER_LOG_INV_RATE,
    )
    .map_err(|e| AccidentalComputerError::ProveFailed(format!("{e:?}")))?;

    Ok(AccidentalComputerProof {
        statement,
        zoda_binding,
        r1cs_proof,
    })
}

/// Verify an [`AccidentalComputerProof`] strictly under `ligerito::AdmissionPolicy::Release128`
/// (`log_inv_rate = 3`, `grind_bits = 0`).
pub fn verify_accidental_computer(
    proof: &AccidentalComputerProof,
) -> Result<(), AccidentalComputerError> {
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

    let min_queries = accidental_computer_queries()?;
    if proof.r1cs_proof.log_inv_rate != ACCIDENTAL_COMPUTER_LOG_INV_RATE
        || proof.r1cs_proof.grind_bits != ACCIDENTAL_COMPUTER_GRIND_BITS
        || !proof.r1cs_proof.grind_nonces.is_empty()
        || (proof.r1cs_proof.queries as usize) < min_queries
    {
        return Err(AccidentalComputerError::InvalidProofParameters);
    }

    let mut cs = Cs::new_verifier();
    synthesize_accidental_computer_cs(&mut cs, &proof.statement, &proof.zoda_binding);

    let ctx = proof.statement.fiat_shamir_context(&proof.zoda_binding);
    let ok = r1cs_proof::verify_with_policy(
        &cs,
        ACCIDENTAL_COMPUTER_DOMAIN,
        &ctx,
        &proof.r1cs_proof,
        AdmissionPolicy::Release128,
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
/// Note for `replicated.rs` callers: also check `proof.statement.chain_id_hash` against the
/// node's configured chain ID hash before accepting a proposal.
///
/// Returns `proof.statement.post_app_hash` on success.
#[allow(clippy::too_many_arguments)]
pub fn verify_accidental_computer_fast_path(
    header: &SimplexBlockHeader,
    shard: &ZodaShard,
    expected_cfg: ZodaConfig,
    proof: &AccidentalComputerProof,
    expected_prev_app_hash: Hash32,
    expected_parent_hash: Hash32,
    expected_slot_time_ms: u64,
) -> Result<Hash32, AccidentalComputerError> {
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
    if header.digest() != proof.statement.header_digest {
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
            header_digest: header.digest(),
            zoda_root: encoded.zoda_root,
            slot_time_ms,
            prev_app_hash,
            post_app_hash,
            tx_count,
            state_diff_root,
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
            &hdr_a,
            &enc_a.shards[0],
            cfg,
            &proof_b,
            prev_app,
            parent,
            slot_ms,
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
            &hdr,
            &enc.shards[1],
            cfg,
            &proof,
            prev_app,
            parent,
            slot_ms,
        )
        .expect("baseline fast-path verification must succeed");
        assert_eq!(got_post, post_app);

        // 1. Wrong height (header mutated -> height mismatch).
        let mut wrong_height_hdr = hdr.clone();
        wrong_height_hdr.height = 6;
        assert_eq!(
            verify_accidental_computer_fast_path(
                &wrong_height_hdr,
                &enc.shards[1],
                cfg,
                &proof,
                prev_app,
                parent,
                slot_ms,
            ),
            Err(AccidentalComputerError::HeaderHeightMismatch {
                header: 6,
                proof: 5
            })
        );

        // 2. Wrong prev_app_hash.
        assert_eq!(
            verify_accidental_computer_fast_path(
                &hdr,
                &enc.shards[1],
                cfg,
                &proof,
                [0xFFu8; 32],
                parent,
                slot_ms,
            ),
            Err(AccidentalComputerError::PrevAppHashMismatch)
        );

        // 3. Tampered post_app_hash after prove -> passes header field equality checks, then
        //    rejected by Release128 R1CS verification.
        let mut tampered_post = proof.clone();
        tampered_post.statement.post_app_hash[0] ^= 0x01;
        assert_eq!(
            verify_accidental_computer_fast_path(
                &hdr,
                &enc.shards[1],
                cfg,
                &tampered_post,
                prev_app,
                parent,
                slot_ms,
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
                &hdr,
                &enc.shards[1],
                cfg,
                &proof,
                prev_app,
                [0xEEu8; 32],
                slot_ms,
            ),
            Err(AccidentalComputerError::ParentHashMismatch)
        );

        // 5. Wrong slot_time_ms.
        assert_eq!(
            verify_accidental_computer_fast_path(
                &hdr,
                &enc.shards[1],
                cfg,
                &proof,
                prev_app,
                parent,
                slot_ms + 2_000,
            ),
            Err(AccidentalComputerError::SlotTimeMismatch {
                expected: slot_ms + 2_000,
                got: slot_ms,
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
                            &hdr,
                            shard,
                            cfg,
                            &decoded_proof,
                            prev_app_hash,
                            parent_hash,
                            current_slot_time_ms,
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

                    parent_hash = hdr.digest();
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
}
