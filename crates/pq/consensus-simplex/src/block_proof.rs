//! Versioned block-proof sidecar types unifying `prev_app_hash` / `post_app_hash` semantics
//! without modifying the wire-frozen `SimplexBlockHeader` (`penumbra2-simplex-header-v1`).
//!
//! In `replicated.rs` (`pd simplex-start`), `SimplexBlockHeader.app_state_root` commits the
//! pre-execution `prev_app_hash` (post-state of block `height - 1`). Once post-finality
//! execution finishes and resolves `commit_ack`, [`BlockProofStatement`] binds both
//! `prev_app_hash` and `post_app_hash` together with the header digest, ZODA root,
//! `slot_time_ms`, ordered tx-list commitments, and [`BlockProofKind`].

use penumbra_pq_pool::{blake3_hash, Hash32};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::replicated::{tx_dedup_key, ArchivedReplicatedBlock};

/// Hard cap on raw proof bytes carried inside a [`BlockProofEnvelope`] (1 MiB).
pub const MAX_BLOCK_PROOF_BYTES: usize = 1_048_576;

/// Hard pre-decode size cap on a postcard-serialized [`BlockProofEnvelope`].
const MAX_BLOCK_PROOF_ENVELOPE_BYTES: usize = MAX_BLOCK_PROOF_BYTES + 4096;

/// Domain separation tag for [`BlockProofStatement::statement_digest`].
pub const BLOCK_PROOF_STATEMENT_DOMAIN: &[u8] = b"penumbra2-block-proof-stmt-v1";

/// Domain separation tag for v1 transaction list commitments.
pub const V1_TX_LIST_ROOT_DOMAIN: &[u8] = b"penumbra2-v1-tx-list-root-v1";

/// Domain separation tag for `penumbra-2` PQ transaction list commitments.
pub const PQ_TX_LIST_ROOT_DOMAIN: &[u8] = b"penumbra2-pq-tx-list-root-v1";

/// Versioned block-proof kind tag carried inside [`BlockProofStatement`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockProofKind {
    None = 0,
    LigeritoPqBatchV1 = 1,
    LigeritoFullBlockV1 = 2,
}

/// Canonical, header-frozen sidecar statement binding a finalized block's pre- and post-execution
/// state roots, ZODA DA commitment, timestamp, and ordered transaction list roots.
///
/// Field order MUST stay strictly synchronized with
/// `penumbra_pq_bridge_verifier::consensus::BlockProofStatement`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockProofStatement {
    pub chain_id_hash: Hash32,
    pub height: u64,
    pub view: u64,
    pub parent_hash: Hash32,
    pub header_digest: Hash32,
    pub zoda_root: Hash32,
    pub slot_time_ms: u64,
    pub prev_app_hash: Hash32,
    pub post_app_hash: Hash32,
    pub v1_tx_count: u32,
    pub pq_tx_count: u32,
    pub v1_txs_root: Hash32,
    pub pq_txs_root: Hash32,
    pub proof_kind: BlockProofKind,
}

impl BlockProofStatement {
    /// Compute the canonical domain-separated BLAKE3 digest over the postcard-encoded statement.
    pub fn statement_digest(&self) -> Hash32 {
        let bytes = postcard::to_allocvec(self).expect("serialize block proof statement");
        blake3_hash(BLOCK_PROOF_STATEMENT_DOMAIN, &bytes)
    }

    /// Construct a [`BlockProofStatement`] from an [`ArchivedReplicatedBlock`] and its
    /// post-execution `post_app_hash` returned via `commit_ack`.
    pub fn from_archived_replicated(
        chain_id_hash: Hash32,
        blk: &ArchivedReplicatedBlock,
        post_app_hash: Hash32,
        proof_kind: BlockProofKind,
    ) -> Self {
        let v1_tx_count = u32::try_from(blk.v1_txs.len()).unwrap_or(u32::MAX);
        let pq_tx_count = u32::try_from(blk.pq_txs.len()).unwrap_or(u32::MAX);
        Self {
            chain_id_hash,
            height: blk.header.height,
            view: blk.header.view,
            parent_hash: blk.header.parent_hash,
            header_digest: blk.header.digest_for_chain(&chain_id_hash),
            zoda_root: blk.header.zoda_root,
            slot_time_ms: blk.slot_time_ms,
            prev_app_hash: blk.header.app_state_root,
            post_app_hash,
            v1_tx_count,
            pq_tx_count,
            v1_txs_root: tx_list_root(V1_TX_LIST_ROOT_DOMAIN, 1, &blk.v1_txs),
            pq_txs_root: tx_list_root(PQ_TX_LIST_ROOT_DOMAIN, 2, &blk.pq_txs),
            proof_kind,
        }
    }
}

/// Compute a length-prefixed, order-sensitive BLAKE3 commitment over a list of transactions.
///
/// Encodes `txs.len() as u64` followed by `(tx.len() as u64, tx_dedup_key(kind, tx))` for each
/// item so `[]`, `[b""]`, `[a, b]`, and `[b, a]` all produce distinct digests.
pub fn tx_list_root(domain: &[u8], kind: u8, txs: &[Vec<u8>]) -> Hash32 {
    let cap = 8usize.saturating_add(txs.len().saturating_mul(8 + 32));
    let mut buf = Vec::with_capacity(cap);
    buf.extend_from_slice(&(txs.len() as u64).to_le_bytes());
    for tx in txs {
        buf.extend_from_slice(&(tx.len() as u64).to_le_bytes());
        buf.extend_from_slice(&tx_dedup_key(kind, tx));
    }
    blake3_hash(domain, &buf)
}

/// Errors produced when encoding, decoding, proving, or verifying a block-proof sidecar.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum BlockProofError {
    #[error("block proof envelope exceeds maximum allowed size ({got} > {max} bytes)")]
    EnvelopeTooLarge { max: usize, got: usize },
    #[error("block proof bytes exceed maximum allowed size ({got} > {max} bytes)")]
    ProofTooLarge { max: usize, got: usize },
    #[error("block proof codec error: {0}")]
    Codec(String),
    #[error("non-empty proof_bytes provided for BlockProofKind::None")]
    UnexpectedProofBytesForNone,
    #[error("unsupported block proof kind: {0:?}")]
    UnsupportedProofKind(BlockProofKind),
    #[error("block proof generation failed: {0}")]
    ProvingFailed(String),
    #[error("block proof verification failed: {0}")]
    VerificationFailed(String),
}

/// Versioned sidecar envelope bundling a [`BlockProofStatement`] with its raw proof bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockProofEnvelope {
    pub statement: BlockProofStatement,
    pub proof_bytes: Vec<u8>,
}

impl BlockProofEnvelope {
    /// Enforce post-decode size bounds on `proof_bytes`.
    pub fn validate_bounds(&self) -> Result<(), BlockProofError> {
        if self.proof_bytes.len() > MAX_BLOCK_PROOF_BYTES {
            return Err(BlockProofError::ProofTooLarge {
                max: MAX_BLOCK_PROOF_BYTES,
                got: self.proof_bytes.len(),
            });
        }
        Ok(())
    }

    /// Decode a [`BlockProofEnvelope`] enforcing hard pre-decode and post-decode size caps.
    pub fn from_bytes_bounded(raw: &[u8]) -> Result<Self, BlockProofError> {
        if raw.len() > MAX_BLOCK_PROOF_ENVELOPE_BYTES {
            return Err(BlockProofError::EnvelopeTooLarge {
                max: MAX_BLOCK_PROOF_ENVELOPE_BYTES,
                got: raw.len(),
            });
        }
        let env: Self = penumbra_pq_pool::postcard_from_bytes_exact(raw)
            .map_err(|e| BlockProofError::Codec(format!("{e:?}")))?;
        env.validate_bounds()?;
        Ok(env)
    }
}

/// Private witness payload supplied to a [`BlockProofBackend`] when generating a block proof.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockProofWitness {
    pub v1_txs: Vec<Vec<u8>>,
    pub pq_txs: Vec<Vec<u8>>,
}

/// Pluggable proving/verifying backend for versioned block-proof sidecars.
pub trait BlockProofBackend: Send + Sync {
    fn prove(
        &self,
        stmt: &BlockProofStatement,
        witness: &BlockProofWitness,
    ) -> Result<Vec<u8>, BlockProofError>;

    fn verify(&self, env: &BlockProofEnvelope) -> Result<(), BlockProofError>;
}

/// Placeholder backend supporting only [`BlockProofKind::None`] with empty `proof_bytes`.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopBlockProofBackend;

impl BlockProofBackend for NoopBlockProofBackend {
    fn prove(
        &self,
        stmt: &BlockProofStatement,
        _witness: &BlockProofWitness,
    ) -> Result<Vec<u8>, BlockProofError> {
        match stmt.proof_kind {
            BlockProofKind::None => Ok(Vec::new()),
            other => Err(BlockProofError::UnsupportedProofKind(other)),
        }
    }

    fn verify(&self, env: &BlockProofEnvelope) -> Result<(), BlockProofError> {
        env.validate_bounds()?;
        match env.statement.proof_kind {
            BlockProofKind::None => {
                if env.proof_bytes.is_empty() {
                    Ok(())
                } else {
                    Err(BlockProofError::UnexpectedProofBytesForNone)
                }
            }
            other => Err(BlockProofError::UnsupportedProofKind(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simplex::SimplexBlockHeader;

    fn sample_statement(kind: BlockProofKind) -> BlockProofStatement {
        BlockProofStatement {
            chain_id_hash: [0x11; 32],
            height: 42,
            view: 43,
            parent_hash: [0x22; 32],
            header_digest: [0x33; 32],
            zoda_root: [0x44; 32],
            slot_time_ms: 1_700_000_000_123,
            prev_app_hash: [0x55; 32],
            post_app_hash: [0x66; 32],
            v1_tx_count: 1,
            pq_tx_count: 2,
            v1_txs_root: [0x77; 32],
            pq_txs_root: [0x88; 32],
            proof_kind: kind,
        }
    }

    #[test]
    fn tx_list_root_is_domain_and_order_sensitive() {
        let a = b"tx-alpha".to_vec();
        let b = b"tx-beta".to_vec();
        let r_empty = tx_list_root(V1_TX_LIST_ROOT_DOMAIN, 1, &[]);
        let r_one_empty = tx_list_root(V1_TX_LIST_ROOT_DOMAIN, 1, &[Vec::new()]);
        let r_ab = tx_list_root(V1_TX_LIST_ROOT_DOMAIN, 1, &[a.clone(), b.clone()]);
        let r_ba = tx_list_root(V1_TX_LIST_ROOT_DOMAIN, 1, &[b.clone(), a.clone()]);
        let r_pq_ab = tx_list_root(PQ_TX_LIST_ROOT_DOMAIN, 2, &[a, b]);
        assert_ne!(r_empty, r_one_empty);
        assert_ne!(r_empty, r_ab);
        assert_ne!(r_ab, r_ba);
        assert_ne!(r_ab, r_pq_ab);
    }

    #[test]
    fn from_archived_replicated_binds_prev_and_post_app_hashes() {
        let hdr = SimplexBlockHeader {
            height: 7,
            view: 9,
            parent_hash: [0x01; 32],
            app_state_root: [0xAA; 32], // prev_app_hash in replicated mode
            zoda_root: [0x02; 32],
            da_payload_bytes: 128,
            tx_count: 3,
        };
        let blk = ArchivedReplicatedBlock {
            header: hdr.clone(),
            slot_time_ms: 1_700_000_001_000,
            v1_txs: vec![b"v1-a".to_vec()],
            pq_txs: vec![b"pq-a".to_vec(), b"pq-b".to_vec()],
            notarize_votes: Vec::new(),
            finalize_votes: Vec::new(),
            faults: Vec::new(),
        };
        let post = [0xBB; 32];
        let stmt = BlockProofStatement::from_archived_replicated(
            [0xCC; 32],
            &blk,
            post,
            BlockProofKind::LigeritoPqBatchV1,
        );
        assert_eq!(stmt.prev_app_hash, [0xAA; 32]);
        assert_eq!(stmt.post_app_hash, [0xBB; 32]);
        assert_eq!(stmt.header_digest, hdr.digest_for_chain(&[0xCC; 32]));
        assert_eq!(stmt.v1_tx_count, 1);
        assert_eq!(stmt.pq_tx_count, 2);
        assert_eq!(
            stmt.v1_txs_root,
            tx_list_root(V1_TX_LIST_ROOT_DOMAIN, 1, &blk.v1_txs)
        );
        assert_eq!(
            stmt.pq_txs_root,
            tx_list_root(PQ_TX_LIST_ROOT_DOMAIN, 2, &blk.pq_txs)
        );
    }

    #[test]
    fn envelope_bounds_and_noop_backend() {
        let backend = NoopBlockProofBackend;
        let stmt = sample_statement(BlockProofKind::None);
        let proof = backend
            .prove(&stmt, &BlockProofWitness::default())
            .expect("noop prove");
        assert!(proof.is_empty());

        let env = BlockProofEnvelope {
            statement: stmt.clone(),
            proof_bytes: proof,
        };
        backend.verify(&env).expect("noop verify");

        let raw = postcard::to_allocvec(&env).expect("encode env");
        let decoded = BlockProofEnvelope::from_bytes_bounded(&raw).expect("decode bounded");
        assert_eq!(decoded, env);

        let bad_env = BlockProofEnvelope {
            statement: stmt,
            proof_bytes: vec![1],
        };
        assert_eq!(
            backend.verify(&bad_env),
            Err(BlockProofError::UnexpectedProofBytesForNone)
        );

        let oversized_raw = vec![0u8; MAX_BLOCK_PROOF_BYTES + 4096 + 1];
        assert!(matches!(
            BlockProofEnvelope::from_bytes_bounded(&oversized_raw),
            Err(BlockProofError::EnvelopeTooLarge { .. })
        ));

        let oversized_proof = BlockProofEnvelope {
            statement: sample_statement(BlockProofKind::LigeritoPqBatchV1),
            proof_bytes: vec![0u8; MAX_BLOCK_PROOF_BYTES + 1],
        };
        assert!(matches!(
            oversized_proof.validate_bounds(),
            Err(BlockProofError::ProofTooLarge { .. })
        ));
    }
}
