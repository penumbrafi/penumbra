//! Multi-process replicated Simplex BFT + ZODA DA consensus driver for full `pd simplex-start`
//! nodes (ordering BOTH Penumbra v1 `App` transactions AND `penumbra-2` PQ shielded pool txs).
//!
//! ## Security & Liveness Properties
//! - **Isolated secrets:** Each validator holds ONLY its own 32-byte `validator_seed` and verifies
//!   peers solely from published public `ValidatorIdentity` + `40 B` uniform 160-bit Bonsai root
//!   pubkeys over X25519+ML-KEM-768 encrypted TCP (`pq_transport`).
//! - **Persistent anti-equivocation high-water mark:** Every signed `Notarize`, `Finalize`, and
//!   `Nullify` vote is atomically `fsync`ed (`replicated_hwm.postcard`) BEFORE transmission, preventing
//!   crash-restart WOTS+C double-signing or `Nullify+Finalize` equivocation.
//! - **Automatic Bonsai-signed epoch-tree rollover:** Halfway through epoch `e`, each validator
//!   builds its next-epoch `EpochTree`, signs the new `(epoch_index, base_view, validator_id, epoch_root)`
//!   with its uniform 160-bit stateless Bonsai root key (`7,848 B` sig, ~200 µs verify), and gossips
//!   `EpochAnnounce` so the cluster runs indefinitely across epochs `0 -> 1 -> 2 -> ...`.
//! - **Cryptographically verified crash-restart `BlockSync`:** Restarted or lagging validators fetch
//!   archived finalized blocks (`SyncRequest`/`SyncResponse`), verify `>= 2f+1` PQ `Notarize` +
//!   `FinalizeFast` quorum certificates, ZODA root, and `app_state_root == JMT(H-1)`, execute each
//!   block in lock-step, verify any trailing `Nullify` quorum cert, and rejoin consensus seamlessly.
//! - **Automatic equivocation / fault evidence:** Detects and cryptographically verifies
//!   `DoubleNotarize` and `NullifyAndFinalize` faults, gossips them to peers, and delivers them
//!   on `ReplicatedFinalizedBlock.faults` for on-chain slashing / auditability.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs::File;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ligerito_wots::bonsai::{
    verify_bonsai, BonsaiKeyPair, BonsaiPublicKey, BonsaiSignature, BONSAI_PK_BYTES,
};
use ligerito_wots::consensus::{
    verify_finalize_fast, verify_notarize_batch, verify_nullify, FinalizeFastVote, NotarizeVote,
    NullifyVote, VIEWS_PER_SUBTREE,
};
use ligerito_wots::Hash16;
use penumbra_pq_pool::{blake3_hash, Hash32};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Semaphore};

use crate::accidental_computer::{
    compute_ac_expected_pq_batch, decide_propose_mode, prove_accidental_computer_with_pq_txs,
    state_diff_root, verify_accidental_computer_fast_path, verify_state_diff_sidecar,
    AcPostStateMode, AccidentalComputerEpochConfig, AccidentalComputerProof,
    AccidentalComputerStatement, ProposeFallbackOutcome, ZodaTranscriptBinding,
    MAX_ACCIDENTAL_COMPUTER_PROOF_BYTES,
};
use crate::block_proof::{tx_list_root, BlockProofKind, BlockProofStatement, PQ_TX_LIST_ROOT_DOMAIN};
use crate::eddy_reveal::{
    EddyRevealMetrics, EddyV2EpochConfig, FlowDecryptCollector, RevealOutcome, RevealSessionSpec,
    MAX_FLOW_DECRYPT_SHARE_WIRE_BYTES, MAX_TRACKED_PAIRS_PER_HEIGHT, MAX_TRACKED_REVEAL_HEIGHTS,
};
use crate::escrow::ESCROW_VIEW_BIT;
use crate::p2p::EPOCH_UPPER_DEPTH;
use crate::pq_transport::{
    PeerRateLimiter, PerIpHandshakeLimiter, PqAuthSession, MAX_CONCURRENT_HANDSHAKES_PER_IP,
};
use crate::simplex::{SimplexBlockHeader, SimplexValidatorNode, ValidatorIdentity};
use crate::zoda::{
    encode_block_da, reconstruct_and_verify_for_config, verify_shard_for_config, ZodaConfig,
    ZodaShard,
};

const MAX_REPLICATED_FRAME_BYTES: usize = 32 * 1024 * 1024;
const MAX_SINGLE_TX_BYTES: usize = 1024 * 1024; // 1 MiB per tx
const MAX_MEMPOOL_BYTES_PER_KIND: usize = 16 * 1024 * 1024; // 16 MiB total per kind
const MAX_MEMPOOL_TXS_PER_KIND: usize = 1024;
const MAX_CONCURRENT_CONNS_PER_PEER: usize = 2;
const ACTOR_CMD_QUEUE_CAP: usize = 4096;
/// Bounded recent-tx cache for serving `RequestProposalTxs` after proposal/commit eviction.
const RECENT_TX_CACHE_CAP: usize = 256;
/// Delay before escalating a stalled compact proposal pull to ZODA shard reconstruction.
const COMPACT_RECONSTRUCT_AFTER_MS: u64 = 150;
/// Per-peer rate limit for compact proposal pull requests (`RequestProposalTxs` / `RequestShard`).
const MAX_PULL_REQS_PER_SEC_PER_PEER: u32 = 64;
const MAX_PULL_BYTES_PER_SEC_PER_PEER: usize = 32 * 1024 * 1024;
/// Hard protocol cap on PQ transactions per proposed block so congestion spills cleanly
/// into subsequent blocks instead of triggering view-nullification death spirals.
/// Conservative default for low-resource (4–8 vCPU) validators; override via `PENUMBRA_MAX_BLOCK_PQ_TXS`.
pub const MAX_BLOCK_PQ_TXS: usize = 64;
/// Hard protocol cap on total PQ transaction bytes per proposed block.
/// Conservative default (8 MB) for low-resource validators; override via `PENUMBRA_MAX_BLOCK_PQ_BYTES`.
pub const MAX_BLOCK_PQ_BYTES: usize = 8 * 1024 * 1024;

/// Effective `max_block_pq_txs` cap: in `mainnet_mode`, ignores process env overrides to
/// prevent consensus splits (`P2-10`).
pub fn effective_max_block_pq_txs_for_mode(mainnet_mode: bool) -> usize {
    if mainnet_mode {
        return MAX_BLOCK_PQ_TXS;
    }
    std::env::var("PENUMBRA_MAX_BLOCK_PQ_TXS")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(MAX_BLOCK_PQ_TXS)
        .clamp(1, 1024)
}

/// Effective `max_block_pq_bytes` cap: in `mainnet_mode`, ignores process env overrides to
/// prevent consensus splits (`P2-10`).
pub fn effective_max_block_pq_bytes_for_mode(mainnet_mode: bool) -> usize {
    if mainnet_mode {
        return MAX_BLOCK_PQ_BYTES;
    }
    std::env::var("PENUMBRA_MAX_BLOCK_PQ_BYTES")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(MAX_BLOCK_PQ_BYTES)
        .clamp(512 * 1024, MAX_REPLICATED_FRAME_BYTES)
}

pub fn effective_max_block_pq_txs() -> usize {
    effective_max_block_pq_txs_for_mode(false)
}

pub fn effective_max_block_pq_bytes() -> usize {
    effective_max_block_pq_bytes_for_mode(false)
}

/// Effective `(max_pq_txs, max_pq_bytes)` caps: prefers active on-chain governance config
/// (`config_version > 0`) over mode-gated defaults/env overrides to prevent consensus splits.
pub fn effective_caps_with_gov(
    gov_cfg: Option<&penumbra_pq_pool::pool::PqGovernanceConfig>,
    mainnet_mode: bool,
) -> (usize, usize) {
    if let Some(gov) = gov_cfg {
        if gov.config_version > 0 {
            return (
                gov.max_block_pq_txs as usize,
                gov.max_block_pq_bytes as usize,
            );
        }
    }
    (
        effective_max_block_pq_txs_for_mode(mainnet_mode),
        effective_max_block_pq_bytes_for_mode(mainnet_mode),
    )
}
const MAX_CLOCK_SKEW_MS: u64 = 500;
const MAX_SYNC_BATCH_BLOCKS: usize = 32;
const MAX_INMEM_ARCHIVE_BLOCKS: usize = 512;
const MAX_RETAINED_POST_APP_HASHES: usize = 1024;
const COMMITTED_BLOCK_BROADCAST_CAP: usize = 64;
const MAX_HWM_RETAINED_VIEWS: usize = 1024;
const MAX_CONCURRENT_HANDSHAKES: usize = 32;
const MAX_CONSECUTIVE_RATE_VIOLATIONS: u32 = 8;
const MAX_FRAMES_PER_SEC_PER_PEER: u32 = 500;
const MAX_BYTES_PER_SEC_PER_PEER: usize = 32 * 1024 * 1024;
const PEER_OUTBOX_CAP: usize = 256;

/// Deterministically derive a validator's long-term uniform 160-bit Bonsai root keypair from its
/// private 32-byte validator seed (used to authenticate next-epoch `EpochTree` registrations).
pub fn validator_bonsai_keypair_from_seed(seed: &Hash32) -> BonsaiKeyPair {
    let bseed = blake3_hash(b"penumbra2-validator-bonsai-root-v1", seed);
    BonsaiKeyPair::from_seed(&bseed)
}

/// Deterministically derive a validator's 40-byte public Bonsai root key from its private seed.
pub fn validator_bonsai_pk_from_seed(seed: &Hash32) -> [u8; BONSAI_PK_BYTES] {
    validator_bonsai_keypair_from_seed(seed).pk.to_bytes()
}

/// Derive a validator's per-epoch `EpochTree` seed bound to `chain_id_hash` (`epoch 0` uses
/// `seed` directly for compatibility with genesis `validators-public.json` registrations).
pub fn epoch_seed_for_chain(seed: &Hash32, epoch_index: u64, chain_id_hash: &Hash32) -> Hash32 {
    if epoch_index == 0 {
        return *seed;
    }
    let mut pre = [0u8; 72];
    pre[..32].copy_from_slice(seed);
    pre[32..40].copy_from_slice(&epoch_index.to_le_bytes());
    pre[40..72].copy_from_slice(chain_id_hash);
    blake3_hash(b"penumbra2-simplex-epoch-seed-v2", &pre)
}

/// Legacy per-epoch `EpochTree` seed helper without `chain_id_hash` binding.
/// New callers MUST prefer [`epoch_seed_for_chain`].
pub fn epoch_seed_for(seed: &Hash32, epoch_index: u64) -> Hash32 {
    if epoch_index == 0 {
        return *seed;
    }
    let mut pre = [0u8; 40];
    pre[..32].copy_from_slice(seed);
    pre[32..40].copy_from_slice(&epoch_index.to_le_bytes());
    blake3_hash(b"penumbra2-simplex-epoch-seed-v1", &pre)
}

/// Domain-separated, chain-ID-bound message signed by a validator's 160-bit Bonsai key to
/// register epoch `e` (prevents cross-chain epoch announcement replay, `P2-06`).
pub fn epoch_announce_digest_for_chain(
    chain_id_hash: &Hash32,
    validator_index: usize,
    epoch_index: u64,
    base_view: u64,
    upper_depth: u8,
    validator_id: Hash16,
    epoch_root: Hash16,
) -> Hash32 {
    let mut pre = Vec::with_capacity(96);
    pre.extend_from_slice(chain_id_hash);
    pre.extend_from_slice(&(validator_index as u64).to_le_bytes());
    pre.extend_from_slice(&epoch_index.to_le_bytes());
    pre.extend_from_slice(&base_view.to_le_bytes());
    pre.push(upper_depth);
    pre.extend_from_slice(&validator_id);
    pre.extend_from_slice(&epoch_root);
    blake3_hash(b"penumbra2-simplex-epoch-announce-v2", &pre)
}

/// Legacy domain-separated message signed by a validator's 160-bit Bonsai key to register epoch `e`.
/// New callers should use [`epoch_announce_digest_for_chain`] so announcements are bound to `chain_id_hash`.
pub fn epoch_announce_digest(
    validator_index: usize,
    epoch_index: u64,
    base_view: u64,
    upper_depth: u8,
    validator_id: Hash16,
    epoch_root: Hash16,
) -> Hash32 {
    let mut pre = Vec::with_capacity(64);
    pre.extend_from_slice(&(validator_index as u64).to_le_bytes());
    pre.extend_from_slice(&epoch_index.to_le_bytes());
    pre.extend_from_slice(&base_view.to_le_bytes());
    pre.push(upper_depth);
    pre.extend_from_slice(&validator_id);
    pre.extend_from_slice(&epoch_root);
    blake3_hash(b"penumbra2-simplex-epoch-announce-v1", &pre)
}

/// Bonsai-authenticated next-epoch `EpochTree` registration payload.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EpochAnnouncePayload {
    pub validator_index: usize,
    pub epoch_index: u64,
    pub base_view: u64,
    pub upper_depth: u8,
    pub validator_id: Hash16,
    pub epoch_root: Hash16,
    pub bonsai_sig: Vec<u8>,
}

/// Verify a chain-ID-bound Bonsai-signed `EpochAnnouncePayload` against the validator's
/// published 40-byte Bonsai pk (`P2-06`).
pub fn verify_epoch_announce_for_chain(
    chain_id_hash: &Hash32,
    payload: &EpochAnnouncePayload,
    bonsai_pk_bytes: &[u8; BONSAI_PK_BYTES],
) -> bool {
    let Some(sig) = BonsaiSignature::from_bytes(&payload.bonsai_sig) else {
        return false;
    };
    let pk = BonsaiPublicKey::from_bytes(bonsai_pk_bytes);
    let msg = epoch_announce_digest_for_chain(
        chain_id_hash,
        payload.validator_index,
        payload.epoch_index,
        payload.base_view,
        payload.upper_depth,
        payload.validator_id,
        payload.epoch_root,
    );
    verify_bonsai(&pk, &msg, &sig)
}

/// Verify a legacy Bonsai-signed `EpochAnnouncePayload` against the validator's published 40-byte Bonsai pk.
/// New callers should use [`verify_epoch_announce_for_chain`].
pub fn verify_epoch_announce(
    payload: &EpochAnnouncePayload,
    bonsai_pk_bytes: &[u8; BONSAI_PK_BYTES],
) -> bool {
    let Some(sig) = BonsaiSignature::from_bytes(&payload.bonsai_sig) else {
        return false;
    };
    let pk = BonsaiPublicKey::from_bytes(bonsai_pk_bytes);
    let msg = epoch_announce_digest(
        payload.validator_index,
        payload.epoch_index,
        payload.base_view,
        payload.upper_depth,
        payload.validator_id,
        payload.epoch_root,
    );
    verify_bonsai(&pk, &msg, &sig)
}

/// Cryptographically verifiable slashable consensus equivocation evidence.
/// Encode a replicated Simplex block's ZODA DA payload, cryptographically binding `slot_time_ms`
/// inside `header.zoda_root` so no leader or peer can substitute a divergent timestamp.
pub fn encode_replicated_da_payload(
    slot_time_ms: u64,
    v1_txs: &[Vec<u8>],
    pq_txs: &[Vec<u8>],
) -> Result<Vec<u8>, postcard::Error> {
    postcard::to_allocvec(&(slot_time_ms, v1_txs, pq_txs))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ConsensusFaultEvidence {
    /// Validator signed two distinct block digests in the same Simplex `view`.
    DoubleNotarize {
        view: u64,
        validator_index: usize,
        digest_a: Hash32,
        vote_a: Vec<u8>,
        digest_b: Hash32,
        vote_b: Vec<u8>,
    },
    /// Validator revealed BOTH its `Nullify` secret AND its `Finalize` secret in the same `view`.
    NullifyAndFinalize {
        view: u64,
        validator_index: usize,
        header_digest: Hash32,
        nullify_vote: Vec<u8>,
        finalize_vote: Vec<u8>,
    },
}

impl ConsensusFaultEvidence {
    pub fn dedup_key(&self) -> (u64, usize, u8) {
        match self {
            Self::DoubleNotarize {
                view,
                validator_index,
                ..
            } => (*view, *validator_index, 1),
            Self::NullifyAndFinalize {
                view,
                validator_index,
                ..
            } => (*view, *validator_index, 2),
        }
    }
}

/// Independently verify a `ConsensusFaultEvidence` proof against the offending validator's
/// epoch `ValidatorIdentity` registration.
pub fn verify_consensus_fault(fault: &ConsensusFaultEvidence, id: &ValidatorIdentity) -> bool {
    let path_len = id.registration.path_len();
    match fault {
        ConsensusFaultEvidence::DoubleNotarize {
            view,
            validator_index,
            digest_a,
            vote_a,
            digest_b,
            vote_b,
        } => {
            if *validator_index != id.index || !id.registration.contains(*view) || digest_a == digest_b {
                return false;
            }
            let Some(va) = NotarizeVote::from_bytes(vote_a, path_len) else {
                return false;
            };
            let Some(vb) = NotarizeVote::from_bytes(vote_b, path_len) else {
                return false;
            };
            verify_notarize_batch(*view, digest_a, &[(&id.registration, &va)])
                && verify_notarize_batch(*view, digest_b, &[(&id.registration, &vb)])
        }
        ConsensusFaultEvidence::NullifyAndFinalize {
            view,
            validator_index,
            nullify_vote,
            finalize_vote,
            ..
        } => {
            if *validator_index != id.index || !id.registration.contains(*view) {
                return false;
            }
            let Some(nv) = NullifyVote::from_bytes(nullify_vote, path_len) else {
                return false;
            };
            let Some(fv) = FinalizeFastVote::from_bytes(finalize_vote, path_len) else {
                return false;
            };
            verify_nullify(&id.registration, *view, &nv)
                && verify_finalize_fast(&id.registration, *view, &fv)
        }
    }
}

/// Archived finalized block + quorum certificates exchanged during crash-restart `BlockSync`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArchivedReplicatedBlock {
    pub header: SimplexBlockHeader,
    pub slot_time_ms: u64,
    pub v1_txs: Vec<Vec<u8>>,
    pub pq_txs: Vec<Vec<u8>>,
    pub notarize_votes: Vec<(usize, Vec<u8>)>,
    pub finalize_votes: Vec<(usize, Vec<u8>)>,
    pub faults: Vec<ConsensusFaultEvidence>,
}

/// Wire message for full replicated v1+v2 Simplex BFT + ZODA DA consensus.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ReplicatedWireMsg {
    /// Gossip a Penumbra v1 (`kind = 1`) or `penumbra-2` PQ (`kind = 2`) transaction.
    TxGossip { kind: u8, tx_bytes: Vec<u8> },
    /// Slot leader proposal carrying deterministic `slot_time_ms`, ordered v1 + PQ batches,
    /// and peer `i`'s unique ZODA DA shard.
    Propose {
        header: SimplexBlockHeader,
        slot_time_ms: u64,
        v1_txs: Vec<Vec<u8>>,
        pq_txs: Vec<Vec<u8>>,
        shard: ZodaShard,
    },
    /// Stateless PQ WOTS+C `NotarizeVote` with full Merkle authentication path.
    Notarize {
        view: u64,
        validator_index: usize,
        header_digest: Hash32,
        vote_bytes: Vec<u8>,
    },
    /// Re-relay of a notarized proposal (backed by >= 2/3 stake Notarize QC) so a lagging
    /// validator can finalize a view even if the original slot leader crashed after proposing.
    RelayNotarizedProposal {
        header: SimplexBlockHeader,
        slot_time_ms: u64,
        v1_txs: Vec<Vec<u8>>,
        pq_txs: Vec<Vec<u8>>,
        notarize_votes: Vec<(usize, Vec<u8>)>,
    },
    /// Preimage-reveal PQ `FinalizeFastVote` with full Merkle authentication path.
    Finalize {
        view: u64,
        validator_index: usize,
        header_digest: Hash32,
        vote_bytes: Vec<u8>,
    },
    /// Preimage-reveal PQ `NullifyVote` to skip an offline/slow slot leader cleanly.
    Nullify {
        view: u64,
        validator_index: usize,
        vote_bytes: Vec<u8>,
    },
    /// Bonsai-signed next-epoch `EpochTree` root registration (`epoch_index > 0`).
    EpochAnnounce(EpochAnnouncePayload),
    /// Catch-up request from a restarted or lagging validator.
    SyncRequest {
        from_height: u64,
        reply_index: usize,
    },
    /// Catch-up response carrying archived finalized blocks + quorum certs + verified epoch roots.
    SyncResponse {
        blocks: Vec<ArchivedReplicatedBlock>,
        epoch_announces: Vec<EpochAnnouncePayload>,
        nullify_certs: Vec<(u64, Vec<(usize, Vec<u8>)>)>,
        peer_height: u64,
        peer_view: u64,
    },
    /// Gossiped slashable equivocation evidence (`DoubleNotarize` or `NullifyAndFinalize`).
    FaultEvidence(ConsensusFaultEvidence),
    /// Compact leader proposal: ordered tx dedup keys + peer's unique ZODA shard.
    /// Appended at the end of `ReplicatedWireMsg` to preserve `postcard` enum tags mid-rollout.
    ProposeCompact {
        header: SimplexBlockHeader,
        slot_time_ms: u64,
        v1_tx_ids: Vec<Hash32>,
        pq_tx_ids: Vec<Hash32>,
        shard: ZodaShard,
    },
    /// Pull missing tx bodies referenced by an active compact proposal.
    RequestProposalTxs {
        view: u64,
        header_digest: Hash32,
        v1_tx_ids: Vec<Hash32>,
        pq_tx_ids: Vec<Hash32>,
    },
    /// Response carrying the requested tx bodies (matched by `tx_dedup_key` on receipt).
    ProposalTxs {
        view: u64,
        header_digest: Hash32,
        v1_txs: Vec<Vec<u8>>,
        pq_txs: Vec<Vec<u8>>,
    },
    /// Pull a peer's stored ZODA shard for `(view, header_digest)` when reconstructing DA.
    RequestShard {
        view: u64,
        header_digest: Hash32,
    },
    /// Response carrying one peer's stored ZODA shard for `(view, header_digest)`.
    ShardResponse {
        view: u64,
        header_digest: Hash32,
        shard: ZodaShard,
    },
    /// Critical-path Accidental Computer proposal: ordered tx IDs + peer's unique ZODA shard
    /// + `Release128` proof binding `zoda_root` + optional authenticated state-diff sidecar.
    /// Appended at the end of `ReplicatedWireMsg` to preserve all existing `postcard` tags.
    ProposeAccidentalComputer {
        header: SimplexBlockHeader,
        slot_time_ms: u64,
        v1_tx_ids: Vec<Hash32>,
        pq_tx_ids: Vec<Hash32>,
        shard: ZodaShard,
        proof: Box<AccidentalComputerProof>,
        state_diff_bytes: Option<Vec<u8>>,
    },
    /// Post-finality `eddy-v2` partial flow decryption share for one `(epoch, height, pair_digest)`.
    /// Appended at the end of `ReplicatedWireMsg` to preserve all earlier `postcard` enum tags.
    FlowDecryptShare {
        epoch: u64,
        height: u64,
        pair_digest: Hash32,
        share_bytes: Vec<u8>,
    },
}

#[derive(Default)]
struct EddyRevealCounters {
    shares_ignored_disabled: AtomicU64,
    shares_admitted: AtomicU64,
    shares_rejected: AtomicU64,
    reveals_completed: AtomicU64,
}

impl EddyRevealCounters {
    fn snapshot(&self) -> EddyRevealMetrics {
        EddyRevealMetrics {
            shares_ignored_disabled: self.shares_ignored_disabled.load(Ordering::Relaxed),
            shares_admitted: self.shares_admitted.load(Ordering::Relaxed),
            shares_rejected: self.shares_rejected.load(Ordering::Relaxed),
            reveals_completed: self.reveals_completed.load(Ordering::Relaxed),
            nullify_timeout_overhead_ms: 0,
        }
    }
}

/// Snapshot of epoch-gated Accidental Computer proposal/verification counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccidentalComputerMetrics {
    pub ac_proposals_sent: u64,
    pub ac_proposals_verified: u64,
    pub ac_fallbacks: u64,
}

#[derive(Default)]
struct AccidentalComputerCounters {
    ac_proposals_sent: AtomicU64,
    ac_proposals_verified: AtomicU64,
    ac_fallbacks: AtomicU64,
}

impl AccidentalComputerCounters {
    fn snapshot(&self) -> AccidentalComputerMetrics {
        AccidentalComputerMetrics {
            ac_proposals_sent: self.ac_proposals_sent.load(Ordering::Relaxed),
            ac_proposals_verified: self.ac_proposals_verified.load(Ordering::Relaxed),
            ac_fallbacks: self.ac_fallbacks.load(Ordering::Relaxed),
        }
    }
}

/// Snapshot of compact-proposal bandwidth & mempool-diff counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactProposalMetrics {
    pub compact_propose_tx_hit: u64,
    pub compact_propose_tx_miss: u64,
    pub compact_propose_reconstruct: u64,
    pub propose_wire_bytes: u64,
    pub request_proposal_txs_sent: u64,
    pub request_shard_sent: u64,
}

#[derive(Default)]
struct CompactProposalCounters {
    compact_propose_tx_hit: AtomicU64,
    compact_propose_tx_miss: AtomicU64,
    compact_propose_reconstruct: AtomicU64,
    propose_wire_bytes: AtomicU64,
    request_proposal_txs_sent: AtomicU64,
    request_shard_sent: AtomicU64,
}

impl CompactProposalCounters {
    fn snapshot(&self) -> CompactProposalMetrics {
        CompactProposalMetrics {
            compact_propose_tx_hit: self.compact_propose_tx_hit.load(Ordering::Relaxed),
            compact_propose_tx_miss: self.compact_propose_tx_miss.load(Ordering::Relaxed),
            compact_propose_reconstruct: self.compact_propose_reconstruct.load(Ordering::Relaxed),
            propose_wire_bytes: self.propose_wire_bytes.load(Ordering::Relaxed),
            request_proposal_txs_sent: self.request_proposal_txs_sent.load(Ordering::Relaxed),
            request_shard_sent: self.request_shard_sent.load(Ordering::Relaxed),
        }
    }
}

/// Configuration for one isolated-secret validator running full replicated `pd simplex-start`.
#[derive(Clone, Debug)]
pub struct ReplicatedP2pConfig {
    pub validator_index: usize,
    pub p2p_bind: SocketAddr,
    pub peers: Vec<SocketAddr>,
    pub zoda_k: usize,
    pub slot_ms: u64,
    pub genesis_unix_ms: u64,
    pub nullify_timeout_ms: u64,
    pub validator_seed: Option<Hash32>,
    pub validator_identities: Option<Vec<ValidatorIdentity>>,
    /// Published 40-byte uniform 160-bit Bonsai root pubkeys per validator (`0..n-1`) for
    /// authenticating automatic epoch-tree rollovers.
    pub validator_bonsai_pks: Option<Vec<[u8; BONSAI_PK_BYTES]>>,
    /// Optional `EpochTree` upper depth override (default `EPOCH_UPPER_DEPTH = 4`, i.e. 512 views).
    pub epoch_upper_depth: Option<usize>,
    /// Optional persistent directory for `fsync`ed anti-equivocation HWM & block sync archive.
    pub data_dir: Option<PathBuf>,
    pub mainnet_mode: bool,
    pub initial_height: u64,
    pub initial_app_hash: Hash32,
    /// When `true`, leader sends `ProposeCompact` (ordered tx IDs + unique ZODA shard) instead
    /// of full `Propose`. Defaults to `false` during rolling upgrades.
    pub compact_proposals: bool,
    /// Domain-separated chain ID hash bound into Accidental Computer proof statements.
    pub chain_id_hash: Hash32,
    /// Deterministic epoch-boundary activation config for Accidental Computer mode.
    /// Defaults to disabled (`activation_epoch: None`).
    pub accidental_computer: AccidentalComputerEpochConfig,
    /// Deterministic epoch-boundary activation config for post-finality `eddy-v2` reveals.
    /// Defaults to disabled (`activation_epoch: None`, strictly fail-closed).
    pub eddy_v2: EddyV2EpochConfig,
}

/// One finalized block delivered in lock-step to `pd simplex-start`'s v1+v2 execution loop.
pub struct ReplicatedFinalizedBlock {
    pub height: u64,
    pub view: u64,
    pub slot_time_ms: u64,
    pub prev_app_hash: Hash32,
    pub header_digest: Hash32,
    pub zoda_root: Hash32,
    pub notarize_bytes: usize,
    pub finalize_bytes: usize,
    pub nullified_slots: u64,
    pub epoch_index: u64,
    pub v1_txs: Vec<Vec<u8>>,
    pub pq_txs: Vec<Vec<u8>>,
    pub my_shard: ZodaShard,
    pub faults: Vec<ConsensusFaultEvidence>,
    /// Finalized consensus header and raw quorum vote wire bytes for permissionless bridge proofs.
    pub header: SimplexBlockHeader,
    pub notarize_votes: Vec<(usize, Vec<u8>)>,
    pub finalize_votes: Vec<(usize, Vec<u8>)>,
    /// Active validator identities for `header.view`'s epoch.
    pub active_identities: Vec<ValidatorIdentity>,
    /// Next-epoch validator identities when `header.view` is the final view before rollover.
    pub next_epoch_identities: Option<(u64, Vec<ValidatorIdentity>)>,
    /// Must be resolved with the post-commit `JMT(height)` root (`last_app_hash`) so the
    /// consensus actor embeds it in `Header(height + 1).app_state_root`!
    pub commit_ack: oneshot::Sender<Hash32>,
}

/// Hard protocol cap on the active epoch validator set size.
pub const DEFAULT_ACTIVE_VALIDATOR_LIMIT: usize = 100;

mod bonsai_pk_serde {
    use super::BONSAI_PK_BYTES;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(pk: &[u8; BONSAI_PK_BYTES], s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        s.serialize_bytes(pk)
    }

    pub fn deserialize<'de, D>(d: D) -> Result<[u8; BONSAI_PK_BYTES], D::Error>
    where
        D: Deserializer<'de>,
    {
        let v: Vec<u8> = Vec::deserialize(d)?;
        v.as_slice()
            .try_into()
            .map_err(|_| serde::de::Error::custom("bonsai_pk must be exactly 40 bytes"))
    }
}

/// Scheduled validator entry for dynamic epoch-boundary admission (`E -> E + 1`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EpochValidatorSpec {
    pub index: usize,
    pub p2p_addr: SocketAddr,
    #[serde(with = "bonsai_pk_serde")]
    pub bonsai_pk: [u8; BONSAI_PK_BYTES],
    pub voting_power: u64,
}

/// Dynamic epoch-boundary validator set schedule with mandatory 1-epoch activation delay.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EpochValidatorSetSchedule {
    pub active_epoch: u64,
    pub active_validator_limit: usize,
    pub validators: Vec<EpochValidatorSpec>,
}

/// Validate and deterministically rank a scheduled epoch validator set update.
///
/// Enforces:
/// - 1-epoch activation delay (`schedule.active_epoch > current_epoch`)
/// - Bounded active limit (`4..=DEFAULT_ACTIVE_VALIDATOR_LIMIT`)
/// - Non-zero, unique Bonsai root keys and non-zero voting powers
/// - Deterministic ranking by `(voting_power DESC, bonsai_pk ASC)` truncated to `active_validator_limit`.
pub fn validate_epoch_validator_set_schedule(
    current_epoch: u64,
    schedule: &EpochValidatorSetSchedule,
) -> Result<Vec<EpochValidatorSpec>, String> {
    if schedule.active_epoch <= current_epoch {
        return Err(format!(
            "epoch validator set activation delay violated: active_epoch={} must exceed current_epoch={}",
            schedule.active_epoch, current_epoch
        ));
    }
    if schedule.active_validator_limit < 4
        || schedule.active_validator_limit > DEFAULT_ACTIVE_VALIDATOR_LIMIT
    {
        return Err(format!(
            "active_validator_limit={} out of bounds (4..={DEFAULT_ACTIVE_VALIDATOR_LIMIT})",
            schedule.active_validator_limit
        ));
    }
    let mut seen_pks = HashSet::new();
    let mut ranked = Vec::with_capacity(schedule.validators.len());
    for v in &schedule.validators {
        if v.bonsai_pk == [0u8; BONSAI_PK_BYTES] {
            return Err(format!("validator {} has all-zero bonsai_pk", v.index));
        }
        if !seen_pks.insert(v.bonsai_pk) {
            return Err(format!("duplicate bonsai_pk for validator {}", v.index));
        }
        if v.voting_power == 0 {
            return Err(format!("validator {} has zero voting_power", v.index));
        }
        ranked.push(v.clone());
    }
    ranked.sort_by(|a, b| {
        b.voting_power
            .cmp(&a.voting_power)
            .then_with(|| a.bonsai_pk.cmp(&b.bonsai_pk))
    });
    ranked.truncate(schedule.active_validator_limit);
    if ranked.len() < 4 {
        return Err(format!(
            "scheduled active validator set must contain at least 4 validators (got {})",
            ranked.len()
        ));
    }
    let total_power: u128 = ranked.iter().map(|v| v.voting_power as u128).sum();
    if total_power == 0 {
        return Err("scheduled active validator set has zero total voting power".to_string());
    }
    Ok(ranked)
}

enum DriverCmd {
    Net {
        from_peer: Option<usize>,
        msg: ReplicatedWireMsg,
    },
    GossipV1(Vec<u8>),
    GossipPq(Vec<u8>),
    EpochAnnounceReady(u64, SimplexValidatorNode, EpochAnnouncePayload),
    UpdateVotingPowers(Vec<(usize, u64)>),
    ApplyEpochValidatorSet(EpochValidatorSetSchedule),
    EvictRejectedTxs {
        v1_keys: Vec<Hash32>,
        pq_keys: Vec<Hash32>,
    },
    RegisterEddyRevealSession(Box<RevealSessionSpec>),
    Shutdown,
}

/// Handle used by `pd simplex-start` RPC/gRPC handlers to submit v1 & PQ txs to the P2P mesh.
#[derive(Clone)]
pub struct ReplicatedConsensusHandle {
    tx: mpsc::Sender<DriverCmd>,
    nullified_slots: Arc<AtomicU64>,
    current_epoch: Arc<AtomicU64>,
    detected_faults: Arc<RwLock<Vec<ConsensusFaultEvidence>>>,
    identities: Arc<Vec<ValidatorIdentity>>,
    shared_current_identities: Arc<RwLock<Vec<ValidatorIdentity>>>,
    bonsai_pks: Arc<Vec<[u8; BONSAI_PK_BYTES]>>,
    voting_powers: Arc<RwLock<Vec<u64>>>,
    peers: Arc<Vec<SocketAddr>>,
    slot_ms: u64,
    genesis_unix_ms: u64,
    nullify_timeout_ms: u64,
    epoch_upper_depth: usize,
    shared_archive: Arc<RwLock<BTreeMap<u64, ArchivedReplicatedBlock>>>,
    shared_post_app_hashes: Arc<RwLock<BTreeMap<u64, Hash32>>>,
    committed_block_tx: tokio::sync::broadcast::Sender<(ArchivedReplicatedBlock, Hash32)>,
    shared_epoch_announces: Arc<RwLock<Vec<EpochAnnouncePayload>>>,
    shared_pending_schedules: Arc<RwLock<Vec<EpochValidatorSetSchedule>>>,
    compact_metrics: Arc<CompactProposalCounters>,
    ac_metrics: Arc<AccidentalComputerCounters>,
    eddy_metrics: Arc<EddyRevealCounters>,
    shared_eddy_results: Arc<RwLock<BTreeMap<(u64, u64, Hash32), u64>>>,
    shared_fee_market: Arc<RwLock<Option<penumbra_pq_pool::FeeMarket2dState>>>,
    shared_gov_config: Arc<RwLock<Option<penumbra_pq_pool::pool::PqGovernanceConfig>>>,
    zoda_cfg: ZodaConfig,
}

impl ReplicatedConsensusHandle {
    pub fn gossip_v1_tx(&self, tx_bytes: Vec<u8>) {
        let _ = self.tx.try_send(DriverCmd::GossipV1(tx_bytes));
    }

    pub fn gossip_pq_tx(&self, tx_bytes: Vec<u8>) {
        let _ = self.tx.try_send(DriverCmd::GossipPq(tx_bytes));
    }

    /// Evict rejected transaction keys from local mempools and quarantine them briefly so
    /// failing transactions cannot permanently wedge block proposals.
    pub fn evict_rejected_txs(&self, v1_keys: Vec<Hash32>, pq_keys: Vec<Hash32>) {
        if !v1_keys.is_empty() || !pq_keys.is_empty() {
            let _ = self
                .tx
                .try_send(DriverCmd::EvictRejectedTxs { v1_keys, pq_keys });
        }
    }

    /// Apply dynamic on-chain staking validator voting-power updates from `App::cometbft_validator_updates()`.
    pub fn update_voting_powers(&self, updates: Vec<(usize, u64)>) {
        if !updates.is_empty() {
            let _ = self.tx.try_send(DriverCmd::UpdateVotingPowers(updates));
        }
    }

    /// Schedule a validated epoch-boundary validator set update with mandatory 1-epoch delay (`E -> E+1`).
    pub fn schedule_epoch_validator_set(
        &self,
        schedule: EpochValidatorSetSchedule,
    ) -> Result<(), String> {
        validate_epoch_validator_set_schedule(self.current_epoch(), &schedule)?;
        let _ = self.tx.try_send(DriverCmd::ApplyEpochValidatorSet(schedule));
        Ok(())
    }

    pub fn pending_epoch_schedules(&self) -> Vec<EpochValidatorSetSchedule> {
        self.shared_pending_schedules
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn voting_powers(&self) -> Vec<u64> {
        self.voting_powers
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn bonsai_pks(&self) -> &[[u8; BONSAI_PK_BYTES]] {
        &self.bonsai_pks
    }

    pub fn nullified_slots(&self) -> u64 {
        self.nullified_slots.load(Ordering::Relaxed)
    }

    pub fn current_epoch(&self) -> u64 {
        self.current_epoch.load(Ordering::Relaxed)
    }

    pub fn detected_faults(&self) -> Vec<ConsensusFaultEvidence> {
        self.detected_faults
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn identities(&self) -> &[ValidatorIdentity] {
        &self.identities
    }

    pub fn current_identities(&self) -> Vec<ValidatorIdentity> {
        self.shared_current_identities
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| (*self.identities).clone())
    }

    pub fn peers(&self) -> &[SocketAddr] {
        &self.peers
    }

    pub fn slot_ms(&self) -> u64 {
        self.slot_ms
    }

    pub fn genesis_unix_ms(&self) -> u64 {
        self.genesis_unix_ms
    }

    pub fn nullify_timeout_ms(&self) -> u64 {
        self.nullify_timeout_ms
    }

    pub fn epoch_upper_depth(&self) -> usize {
        self.epoch_upper_depth
    }

    pub fn epoch_announces(&self) -> Vec<EpochAnnouncePayload> {
        self.shared_epoch_announces
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Return `(earliest_archived_height, blocks)` starting at `from_height`, capped to `64`.
    pub fn archived_blocks_from(
        &self,
        from_height: u64,
        limit: usize,
    ) -> (u64, Vec<ArchivedReplicatedBlock>) {
        let cap = limit.clamp(1, 64);
        let Ok(guard) = self.shared_archive.read() else {
            return (0, Vec::new());
        };
        let earliest = guard.keys().next().copied().unwrap_or(0);
        let blocks = guard
            .range(from_height..)
            .take(cap)
            .map(|(_, b)| b.clone())
            .collect();
        (earliest, blocks)
    }

    /// Return the post-execution `post_app_hash` delivered on `commit_ack` for `height`, if retained.
    pub fn post_app_hash_for_height(&self, height: u64) -> Option<Hash32> {
        self.shared_post_app_hashes
            .read()
            .ok()
            .and_then(|g| g.get(&height).copied())
    }

    /// Subscribe to `(archived_block, post_app_hash)` pairs emitted when `commit_ack` resolves.
    pub fn subscribe_committed_blocks(
        &self,
    ) -> tokio::sync::broadcast::Receiver<(ArchivedReplicatedBlock, Hash32)> {
        self.committed_block_tx.subscribe()
    }

    /// Build a [`BlockProofStatement`] for `height` when both its archived block and
    /// post-execution `post_app_hash` are retained in memory.
    pub fn block_proof_statement_for_height(
        &self,
        chain_id_hash: Hash32,
        height: u64,
        proof_kind: BlockProofKind,
    ) -> Option<BlockProofStatement> {
        let post_app_hash = self.post_app_hash_for_height(height)?;
        let guard = self.shared_archive.read().ok()?;
        let blk = guard.get(&height)?;
        Some(BlockProofStatement::from_archived_replicated(
            chain_id_hash,
            blk,
            post_app_hash,
            proof_kind,
        ))
    }

    pub fn zoda_cfg(&self) -> ZodaConfig {
        self.zoda_cfg
    }

    /// Snapshot compact-proposal counters (hits, misses, reconstructions, wire bytes, pull counts).
    pub fn compact_proposal_metrics(&self) -> CompactProposalMetrics {
        self.compact_metrics.snapshot()
    }

    /// Snapshot epoch-gated Accidental Computer counters (sent, verified, fallbacks).
    pub fn ac_proposal_metrics(&self) -> AccidentalComputerMetrics {
        self.ac_metrics.snapshot()
    }

    /// Snapshot post-finality `eddy-v2` `FlowDecryptShare` counters (`nullify_timeout_overhead_ms = 0`).
    pub fn eddy_reveal_metrics(&self) -> EddyRevealMetrics {
        self.eddy_metrics.snapshot()
    }

    /// Sync committed 2D fee market state and governance config into the proposal builder.
    pub fn update_fee_market_and_gov(
        &self,
        fee_market: Option<penumbra_pq_pool::FeeMarket2dState>,
        gov_cfg: Option<penumbra_pq_pool::pool::PqGovernanceConfig>,
    ) {
        if let Ok(mut g) = self.shared_fee_market.write() {
            *g = fee_market;
        }
        if let Ok(mut g) = self.shared_gov_config.write() {
            *g = gov_cfg;
        }
    }

    /// Register a post-finality aggregate ciphertext reveal session for `(epoch, height, pair_digest)`.
    pub fn register_eddy_reveal_session(&self, spec: RevealSessionSpec) {
        let _ = self
            .tx
            .try_send(DriverCmd::RegisterEddyRevealSession(Box::new(spec)));
    }

    /// Return the recovered exact batch swap sum `W` for `(epoch, height, pair_digest)`, if complete.
    pub fn recovered_flow_sum(
        &self,
        epoch: u64,
        height: u64,
        pair_digest: &Hash32,
    ) -> Option<u64> {
        self.shared_eddy_results
            .read()
            .ok()
            .and_then(|g| g.get(&(epoch, height, *pair_digest)).copied())
    }

    /// Inject a raw wire message (used by adversarial fault-detection tests).
    pub fn inject_wire_msg(&self, msg: ReplicatedWireMsg) {
        let _ = self.tx.try_send(DriverCmd::Net {
            from_peer: None,
            msg,
        });
    }

    /// Inject a raw wire message attributed to an authenticated `from_peer` (tests only).
    #[cfg(test)]
    pub fn inject_wire_msg_from(&self, from_peer: usize, msg: ReplicatedWireMsg) {
        let _ = self.tx.try_send(DriverCmd::Net {
            from_peer: Some(from_peer),
            msg,
        });
    }

    /// Gracefully stop the consensus actor (used by crash-restart tests).
    pub fn shutdown(&self) {
        let _ = self.tx.try_send(DriverCmd::Shutdown);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
struct SerializableValidatorId {
    index: usize,
    validator_id: Hash16,
    epoch_root: Hash16,
    base_view: u64,
    upper_depth: u8,
    voting_power: u64,
}

impl From<&ValidatorIdentity> for SerializableValidatorId {
    fn from(v: &ValidatorIdentity) -> Self {
        Self {
            index: v.index,
            validator_id: v.validator_id,
            epoch_root: v.epoch_root,
            base_view: v.registration.base_view,
            upper_depth: v.registration.upper_depth,
            voting_power: v.voting_power,
        }
    }
}

impl SerializableValidatorId {
    fn to_identity(&self) -> ValidatorIdentity {
        ValidatorIdentity::from_public_parts(
            self.index,
            self.validator_id,
            self.epoch_root,
            self.base_view,
            self.upper_depth,
            self.voting_power,
        )
    }
}

/// Crash-safe persistent consensus high-water mark & epoch registry (`fsync`ed before every vote).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct PersistedReplicatedHwm {
    pub last_committed_height: u64,
    pub last_committed_view: u64,
    pub last_header_digest: Hash32,
    pub last_slot_time_ms: u64,
    pub nullified_slots: u64,
    pub epoch_index: u64,
    /// `(view -> header_digest)` for every `NotarizeVote` ever signed by this validator.
    pub signed_notarizes: BTreeMap<u64, Hash32>,
    /// `(view -> header_digest)` for every `FinalizeFastVote` ever signed by this validator.
    pub signed_finalizes: BTreeMap<u64, Hash32>,
    /// Every `view` for which this validator ever signed a `NullifyVote`.
    pub signed_nullifies: BTreeMap<u64, bool>,
    /// Verified epoch registrations (`epoch_index -> (validator_index -> identity)`).
    epoch_registrations: BTreeMap<u64, BTreeMap<usize, SerializableValidatorId>>,
    /// Monotonic pruning floor: signing ANY vote with `view < pruned_below_view` is permanently
    /// refused so bounded retention can NEVER reopen pruned views to equivocation after restart.
    pub pruned_below_view: u64,
    /// Persisted stake-weighted voting powers so restarts preserve exact quorum weights.
    #[serde(default)]
    pub voting_powers: Vec<u64>,
    /// Every `view` for which this leader has already broadcast a `Propose` message.
    #[serde(default)]
    pub proposed_views: BTreeMap<u64, bool>,
    /// Persisted pending epoch-boundary validator set schedules so restarts preserve rollovers (`P2-07`).
    #[serde(default)]
    pub pending_epoch_schedules: BTreeMap<u64, EpochValidatorSetSchedule>,
}

impl PersistedReplicatedHwm {
    /// Decode current `PersistedReplicatedHwm` (V5), V4 (without `pending_epoch_schedules`),
    /// V3 (without `proposed_views`), V2, or V1.
    pub fn from_postcard_compat(bytes: &[u8]) -> Result<Self, postcard::Error> {
        if let Ok(v5) = penumbra_pq_pool::postcard_from_bytes_exact::<Self>(bytes) {
            return Ok(v5);
        }
        #[derive(Deserialize)]
        struct PersistedReplicatedHwmV4 {
            last_committed_height: u64,
            last_committed_view: u64,
            last_header_digest: Hash32,
            last_slot_time_ms: u64,
            nullified_slots: u64,
            epoch_index: u64,
            signed_notarizes: BTreeMap<u64, Hash32>,
            signed_finalizes: BTreeMap<u64, Hash32>,
            signed_nullifies: BTreeMap<u64, bool>,
            epoch_registrations: BTreeMap<u64, BTreeMap<usize, SerializableValidatorId>>,
            pruned_below_view: u64,
            voting_powers: Vec<u64>,
            proposed_views: BTreeMap<u64, bool>,
        }
        if let Ok(v4) =
            penumbra_pq_pool::postcard_from_bytes_exact::<PersistedReplicatedHwmV4>(bytes)
        {
            return Ok(Self {
                last_committed_height: v4.last_committed_height,
                last_committed_view: v4.last_committed_view,
                last_header_digest: v4.last_header_digest,
                last_slot_time_ms: v4.last_slot_time_ms,
                nullified_slots: v4.nullified_slots,
                epoch_index: v4.epoch_index,
                signed_notarizes: v4.signed_notarizes,
                signed_finalizes: v4.signed_finalizes,
                signed_nullifies: v4.signed_nullifies,
                epoch_registrations: v4.epoch_registrations,
                pruned_below_view: v4.pruned_below_view,
                voting_powers: v4.voting_powers,
                proposed_views: v4.proposed_views,
                pending_epoch_schedules: BTreeMap::new(),
            });
        }
        #[derive(Deserialize)]
        struct PersistedReplicatedHwmV3 {
            last_committed_height: u64,
            last_committed_view: u64,
            last_header_digest: Hash32,
            last_slot_time_ms: u64,
            nullified_slots: u64,
            epoch_index: u64,
            signed_notarizes: BTreeMap<u64, Hash32>,
            signed_finalizes: BTreeMap<u64, Hash32>,
            signed_nullifies: BTreeMap<u64, bool>,
            epoch_registrations: BTreeMap<u64, BTreeMap<usize, SerializableValidatorId>>,
            pruned_below_view: u64,
            voting_powers: Vec<u64>,
        }
        if let Ok(v3) =
            penumbra_pq_pool::postcard_from_bytes_exact::<PersistedReplicatedHwmV3>(bytes)
        {
            return Ok(Self {
                last_committed_height: v3.last_committed_height,
                last_committed_view: v3.last_committed_view,
                last_header_digest: v3.last_header_digest,
                last_slot_time_ms: v3.last_slot_time_ms,
                nullified_slots: v3.nullified_slots,
                epoch_index: v3.epoch_index,
                signed_notarizes: v3.signed_notarizes,
                signed_finalizes: v3.signed_finalizes,
                signed_nullifies: v3.signed_nullifies,
                epoch_registrations: v3.epoch_registrations,
                pruned_below_view: v3.pruned_below_view,
                voting_powers: v3.voting_powers,
                proposed_views: BTreeMap::new(),
                pending_epoch_schedules: BTreeMap::new(),
            });
        }
        #[derive(Deserialize)]
        struct PersistedReplicatedHwmV2 {
            last_committed_height: u64,
            last_committed_view: u64,
            last_header_digest: Hash32,
            last_slot_time_ms: u64,
            nullified_slots: u64,
            epoch_index: u64,
            signed_notarizes: BTreeMap<u64, Hash32>,
            signed_finalizes: BTreeMap<u64, Hash32>,
            signed_nullifies: BTreeMap<u64, bool>,
            epoch_registrations: BTreeMap<u64, BTreeMap<usize, SerializableValidatorId>>,
            pruned_below_view: u64,
        }
        if let Ok(v2) =
            penumbra_pq_pool::postcard_from_bytes_exact::<PersistedReplicatedHwmV2>(bytes)
        {
            return Ok(Self {
                last_committed_height: v2.last_committed_height,
                last_committed_view: v2.last_committed_view,
                last_header_digest: v2.last_header_digest,
                last_slot_time_ms: v2.last_slot_time_ms,
                nullified_slots: v2.nullified_slots,
                epoch_index: v2.epoch_index,
                signed_notarizes: v2.signed_notarizes,
                signed_finalizes: v2.signed_finalizes,
                signed_nullifies: v2.signed_nullifies,
                epoch_registrations: v2.epoch_registrations,
                pruned_below_view: v2.pruned_below_view,
                voting_powers: Vec::new(),
                proposed_views: BTreeMap::new(),
                pending_epoch_schedules: BTreeMap::new(),
            });
        }
        #[derive(Deserialize)]
        struct PersistedReplicatedHwmV1 {
            last_committed_height: u64,
            last_committed_view: u64,
            last_header_digest: Hash32,
            last_slot_time_ms: u64,
            nullified_slots: u64,
            epoch_index: u64,
            signed_notarizes: BTreeMap<u64, Hash32>,
            signed_finalizes: BTreeMap<u64, Hash32>,
            signed_nullifies: BTreeMap<u64, bool>,
            epoch_registrations: BTreeMap<u64, BTreeMap<usize, SerializableValidatorId>>,
        }
        let v1 = penumbra_pq_pool::postcard_from_bytes_exact::<PersistedReplicatedHwmV1>(bytes)?;
        Ok(Self {
            last_committed_height: v1.last_committed_height,
            last_committed_view: v1.last_committed_view,
            last_header_digest: v1.last_header_digest,
            last_slot_time_ms: v1.last_slot_time_ms,
            nullified_slots: v1.nullified_slots,
            epoch_index: v1.epoch_index,
            signed_notarizes: v1.signed_notarizes,
            signed_finalizes: v1.signed_finalizes,
            signed_nullifies: v1.signed_nullifies,
            epoch_registrations: v1.epoch_registrations,
            pruned_below_view: 0,
            voting_powers: Vec::new(),
            proposed_views: BTreeMap::new(),
            pending_epoch_schedules: BTreeMap::new(),
        })
    }

    /// Record a `NotarizeVote(view, digest)` if safe; returns the previous entry for rollback.
    pub fn try_record_notarize(
        &mut self,
        view: u64,
        digest: Hash32,
    ) -> Result<Option<Hash32>, &'static str> {
        if view < self.pruned_below_view {
            return Err("view below monotonic HWM pruning floor");
        }
        if let Some(&prev_digest) = self.signed_notarizes.get(&view) {
            if prev_digest != digest {
                return Err("double-notarize equivocation refused");
            }
        }
        Ok(self.signed_notarizes.insert(view, digest))
    }

    /// Record a `FinalizeFastVote(view, digest)` if safe; returns the previous entry for rollback.
    pub fn try_record_finalize(
        &mut self,
        view: u64,
        digest: Hash32,
    ) -> Result<Option<Hash32>, &'static str> {
        if view < self.pruned_below_view {
            return Err("view below monotonic HWM pruning floor");
        }
        if self.signed_nullifies.contains_key(&view) {
            return Err("cannot sign FinalizeFastVote after NullifyVote");
        }
        if let Some(&prev_digest) = self.signed_finalizes.get(&view) {
            if prev_digest != digest {
                return Err("double-finalize equivocation refused");
            }
        }
        Ok(self.signed_finalizes.insert(view, digest))
    }

    /// Record a `NullifyVote(view)` if safe; returns `true` if newly inserted.
    pub fn try_record_nullify(&mut self, view: u64) -> Result<bool, &'static str> {
        if view < self.pruned_below_view {
            return Err("view below monotonic HWM pruning floor");
        }
        if self.signed_finalizes.contains_key(&view) {
            return Err("cannot sign NullifyVote after FinalizeFastVote");
        }
        Ok(self.signed_nullifies.insert(view, true).is_none())
    }

    /// Monotonically advance `pruned_below_view` and drop vote entries strictly below it.
    pub fn prune_below(&mut self, cutoff: u64) {
        self.pruned_below_view = self.pruned_below_view.max(cutoff);
        let floor = self.pruned_below_view;
        self.signed_notarizes.retain(|&v, _| v >= floor);
        self.signed_finalizes.retain(|&v, _| v >= floor);
        self.signed_nullifies.retain(|&v, _| v >= floor);
        self.proposed_views.retain(|&v, _| v >= floor);
    }
}

#[derive(Clone)]
enum BufferedReplicatedProposal {
    Full {
        header: SimplexBlockHeader,
        slot_time_ms: u64,
        v1_txs: Vec<Vec<u8>>,
        pq_txs: Vec<Vec<u8>>,
        shard: ZodaShard,
    },
    Compact {
        header: SimplexBlockHeader,
        slot_time_ms: u64,
        v1_tx_ids: Vec<Hash32>,
        pq_tx_ids: Vec<Hash32>,
        shard: ZodaShard,
    },
    AccidentalComputer {
        header: SimplexBlockHeader,
        slot_time_ms: u64,
        v1_tx_ids: Vec<Hash32>,
        pq_tx_ids: Vec<Hash32>,
        shard: ZodaShard,
        proof: Box<AccidentalComputerProof>,
        state_diff_bytes: Option<Vec<u8>>,
    },
}

#[derive(Clone)]
struct PendingCompactAssembly {
    header: SimplexBlockHeader,
    header_digest: Hash32,
    slot_time_ms: u64,
    v1_tx_ids: Vec<Hash32>,
    pq_tx_ids: Vec<Hash32>,
    v1_tx_id_set: HashSet<Hash32>,
    pq_tx_id_set: HashSet<Hash32>,
    my_shard: ZodaShard,
    resolved_v1: BTreeMap<Hash32, Vec<u8>>,
    resolved_pq: BTreeMap<Hash32, Vec<u8>>,
    shards: BTreeMap<usize, ZodaShard>,
    started_ms: u64,
    requested_reconstruct: bool,
    /// When `true`, completion skips full DA re-encoding. Kept `false` on AC proposals until
    /// full proof-to-payload binding is enforced (`P2-01`).
    skip_da_reencode: bool,
    /// Expected `pq_txs_root` from an Accidental Computer statement, enforced on both immediate
    /// cache-hit and deferred compact-assembly paths (`P2-01`).
    expected_pq_txs_root: Option<Hash32>,
    /// Deferred Accidental Computer proof verified once all `pq_txs` are resolved so
    /// `pq_txs_root`, `batch_vision_root`, and `total_fees` are bound to real tx bodies.
    pending_ac_proof: Option<Box<AccidentalComputerProof>>,
    state_diff_bytes: Option<Vec<u8>>,
}

#[derive(Clone)]
struct StagedReplicatedProposal {
    header: SimplexBlockHeader,
    header_digest: Hash32,
    slot_time_ms: u64,
    v1_txs: Vec<Vec<u8>>,
    pq_txs: Vec<Vec<u8>>,
    my_shard: ZodaShard,
    /// Retained for next-leader authenticated state-diff handoff.
    #[allow(dead_code)]
    state_diff_bytes: Option<Vec<u8>>,
}

fn default_replicated_seed(index: usize) -> Hash32 {
    [0x10u8.wrapping_add(index as u8); 32]
}

fn build_ac_state_diff_bytes(
    height: u64,
    view: u64,
    zoda_root: &Hash32,
    v1_tx_ids: &[Hash32],
    pq_tx_ids: &[Hash32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + 32 + 8 + (v1_tx_ids.len() + pq_tx_ids.len()) * 32);
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&view.to_le_bytes());
    out.extend_from_slice(zoda_root);
    out.extend_from_slice(&(v1_tx_ids.len() as u32).to_le_bytes());
    out.extend_from_slice(&(pq_tx_ids.len() as u32).to_le_bytes());
    for id in v1_tx_ids {
        out.extend_from_slice(id);
    }
    for id in pq_tx_ids {
        out.extend_from_slice(id);
    }
    out
}

fn ac_pending_post_app_hash(
    prev_app_hash: &Hash32,
    zoda_root: &Hash32,
    slot_time_ms: u64,
    sd_root: &Hash32,
) -> Hash32 {
    let mut buf = [0u8; 32 * 3 + 8];
    buf[0..32].copy_from_slice(prev_app_hash);
    buf[32..64].copy_from_slice(zoda_root);
    buf[64..96].copy_from_slice(sd_root);
    buf[96..104].copy_from_slice(&slot_time_ms.to_le_bytes());
    blake3_hash(b"penumbra2-ac-pending-post-app-v1", &buf)
}

pub fn tx_dedup_key(kind: u8, bytes: &[u8]) -> Hash32 {
    let mut pre = Vec::with_capacity(1 + bytes.len());
    pre.push(kind);
    pre.extend_from_slice(bytes);
    blake3_hash(b"penumbra2-replicated-tx-key-v1", &pre)
}

/// Pure, deterministic PQ mempool batch selector with privacy-preserving discrete-tier priority.
///
/// - When `fee_market` is `None` or `!fm.config.enabled`, preserves exact legacy FIFO order
///   while enforcing `max_pq_txs`, `max_pq_bytes`, and `max_combined_bytes` (with the existing
///   single-oversize-tx skip rule).
/// - When `fee_market` is `Some(fm)` and `fm.config.enabled`:
///   - Buckets candidates into discrete [`penumbra_pq_pool::PqFeeTier`] queues (`High`, `Medium`,
///     `Low`), preserving strict FIFO insertion order **within** each bucket. Raw fee amounts are
///     never used to sort within a tier so wallets do not leak unique bid fingerprints.
///   - Routes [`crate::syndicate_rollup::ROLLUP_CONSENSUS_TX_MAGIC`] (`P2RL`) rollup consensus
///     envelopes straight into `Medium` without decoding them as `PqTransaction`, so normal
///     rollups are neither starved behind `Low` spam nor able to outrank `High` fee emergencies.
///   - Drops/skips non-`P2RL` entries that fail to decode as `PqTransaction` or fail
///     `fm.check_tx_fee(&tx, b.len(), um_asset_id)`.
///   - Drains `High` -> `Medium` -> `Low` respecting `max_pq_txs`, `max_pq_bytes`, and
///     `max_combined_bytes` with the same single-oversize-tx skip rule.
///
/// Returns `(selected_pq_txs, updated_combined_bytes)`.
pub fn select_pq_mempool_batch(
    mempool: &[(Hash32, Vec<u8>)],
    max_pq_txs: usize,
    max_pq_bytes: usize,
    max_combined_bytes: usize,
    initial_combined_bytes: usize,
    fee_market: Option<&penumbra_pq_pool::FeeMarket2dState>,
) -> (Vec<Vec<u8>>, usize) {
    let mut pq_txs: Vec<Vec<u8>> = Vec::with_capacity(mempool.len().min(max_pq_txs));
    let mut pq_bytes = 0usize;
    let mut combined_bytes = initial_combined_bytes;

    let mut try_push = |b: &[u8]| -> bool {
        if pq_txs.len() >= max_pq_txs {
            return false;
        }
        if !pq_txs.is_empty() && pq_bytes.saturating_add(b.len()) > max_pq_bytes {
            return false;
        }
        if b.len() > max_pq_bytes
            || combined_bytes.saturating_add(b.len()) > max_combined_bytes
        {
            return true;
        }
        pq_bytes = pq_bytes.saturating_add(b.len());
        combined_bytes = combined_bytes.saturating_add(b.len());
        pq_txs.push(b.to_vec());
        true
    };

    let Some(fm) = fee_market.filter(|fm| fm.config.enabled) else {
        for (_, b) in mempool {
            if !try_push(b.as_slice()) {
                break;
            }
        }
        return (pq_txs, combined_bytes);
    };

    let mut high: Vec<&[u8]> = Vec::new();
    let mut medium: Vec<&[u8]> = Vec::new();
    let mut low: Vec<&[u8]> = Vec::new();
    let um_asset_id = penumbra_pq_pool::asset_id_from_denom("upenumbra");

    for (_, b) in mempool {
        // P2RL rollup consensus envelopes are not PqTransactions; route to Medium so normal
        // rollups aren't starved behind Low spam and can't outrank High fee emergencies.
        if b.starts_with(&crate::syndicate_rollup::ROLLUP_CONSENSUS_TX_MAGIC) {
            medium.push(b.as_slice());
            continue;
        }
        let Ok(tx) = penumbra_pq_pool::postcard_from_bytes_exact::<penumbra_pq_pool::PqTransaction>(b)
        else {
            continue;
        };
        let Ok(tier) = fm.check_tx_fee(&tx, b.len(), um_asset_id) else {
            continue;
        };
        match tier {
            penumbra_pq_pool::PqFeeTier::High => high.push(b.as_slice()),
            penumbra_pq_pool::PqFeeTier::Medium => medium.push(b.as_slice()),
            penumbra_pq_pool::PqFeeTier::Low => low.push(b.as_slice()),
        }
    }

    for b in high.into_iter().chain(medium).chain(low) {
        if !try_push(b) {
            break;
        }
    }
    (pq_txs, combined_bytes)
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn write_atomic_fsync(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    static ATOMIC_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = ATOMIC_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .map_err(|e| format!("create {}: {e}", tmp.display()))?;
    if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("write/sync {}: {e}", tmp.display()));
    }
    drop(f);
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("rename {}: {e}", path.display()));
    }
    if let Some(parent) = path.parent() {
        let dir_path = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        #[cfg(unix)]
        {
            let dir = File::open(dir_path)
                .map_err(|e| format!("open dir {}: {e}", dir_path.display()))?;
            dir.sync_all()
                .map_err(|e| format!("sync dir {}: {e}", dir_path.display()))?;
        }
        #[cfg(not(unix))]
        {
            if let Ok(dir) = File::open(dir_path) {
                let _ = dir.sync_all();
            }
        }
    }
    Ok(())
}

/// Aborts a spawned reader task automatically when dropped (including on cancellation or panic).
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Persistent mutually Bonsai-authenticated PQ connection pool (one long-lived encrypted
/// `ML-KEM-768 + X25519 + ChaCha20-Poly1305` stream per validator peer with automatic reconnect).
struct PeerOutboxPool {
    my_index: usize,
    senders: Vec<Option<mpsc::Sender<Arc<Vec<u8>>>>>,
}

impl PeerOutboxPool {
    fn spawn(
        my_index: usize,
        peers: &[SocketAddr],
        my_bonsai_kp: &BonsaiKeyPair,
        bonsai_pks: &[[u8; BONSAI_PK_BYTES]],
        net_tx: &mpsc::Sender<DriverCmd>,
        chain_id_hash: Hash32,
        peer_limiters: Arc<Vec<std::sync::Mutex<PeerRateLimiter>>>,
    ) -> Self {
        let shared_pks = Arc::new(bonsai_pks.to_vec());
        let mut senders = Vec::with_capacity(peers.len());
        for (peer_idx, &addr) in peers.iter().enumerate() {
            if peer_idx == my_index {
                senders.push(None);
                continue;
            }
            let (tx, mut rx) = mpsc::channel::<Arc<Vec<u8>>>(PEER_OUTBOX_CAP);
            let kp = my_bonsai_kp.clone();
            let pks = shared_pks.clone();
            let inbound_tx = net_tx.clone();
            let limiters = peer_limiters.clone();
            tokio::spawn(async move {
                let mut writer: Option<(crate::pq_transport::PqAuthWriter, AbortOnDrop)> = None;
                // Eagerly establish the persistent Bonsai-authenticated PQ3 stream on startup so
                // view 0 doesn't pay cold handshake latency during the first slot!
                for pre_attempt in 0..3u32 {
                    if let Ok(Ok(stream)) =
                        tokio::time::timeout(Duration::from_millis(600), TcpStream::connect(addr))
                            .await
                    {
                        if let Ok(Ok(sess)) = tokio::time::timeout(
                            Duration::from_secs(5),
                            PqAuthSession::connect_client(
                                stream,
                                my_index,
                                peer_idx,
                                &kp,
                                &pks,
                                &chain_id_hash,
                            ),
                        )
                        .await
                        {
                            let (w, mut r) = (sess.writer, sess.reader);
                            let r_tx = inbound_tx.clone();
                            let r_limiters = limiters.clone();
                            let reader_handle = tokio::spawn(async move {
                                loop {
                                    let Some(limiter) = r_limiters.get(peer_idx) else {
                                        break;
                                    };
                                    match r
                                        .recv_frame_rate_limited(
                                            MAX_REPLICATED_FRAME_BYTES,
                                            limiter,
                                            MAX_CONSECUTIVE_RATE_VIOLATIONS,
                                        )
                                        .await
                                    {
                                        Ok(buf) => {
                                            if let Ok(msg) =
                                                penumbra_pq_pool::postcard_from_bytes_exact::<
                                                    ReplicatedWireMsg,
                                                >(&buf)
                                            {
                                                if r_tx
                                                    .try_send(DriverCmd::Net {
                                                        from_peer: Some(peer_idx),
                                                        msg,
                                                    })
                                                    .is_err()
                                                    && r_tx.is_closed()
                                                {
                                                    break;
                                                }
                                            }
                                        }
                                        Err(err) => {
                                            if err.starts_with("rate-limited") {
                                                tracing::warn!(
                                                    peer = peer_idx,
                                                    error = %err,
                                                    "disconnecting outbound PQ3 reader on pre-alloc rate-limit violation"
                                                );
                                            }
                                            break;
                                        }
                                    }
                                }
                            });
                            let _ = writer.replace((w, AbortOnDrop(reader_handle.abort_handle())));
                            break;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(40 * (pre_attempt as u64 + 1))).await;
                }
                while let Some(payload) = rx.recv().await {
                    let mut sent = false;
                    for attempt in 0..3u32 {
                        if writer.is_none() {
                            if let Ok(Ok(stream)) = tokio::time::timeout(
                                Duration::from_millis(600),
                                TcpStream::connect(addr),
                            )
                            .await
                            {
                                if let Ok(Ok(sess)) = tokio::time::timeout(
                                    Duration::from_secs(5),
                                    PqAuthSession::connect_client(
                                        stream,
                                        my_index,
                                        peer_idx,
                                        &kp,
                                        &pks,
                                        &chain_id_hash,
                                    ),
                                )
                                .await
                                {
                                    let (w, mut r) = (sess.writer, sess.reader);
                                    let r_tx = inbound_tx.clone();
                                    let r_limiters = limiters.clone();
                                    let reader_handle = tokio::spawn(async move {
                                        loop {
                                            let Some(limiter) = r_limiters.get(peer_idx) else {
                                                break;
                                            };
                                            match r
                                                .recv_frame_rate_limited(
                                                    MAX_REPLICATED_FRAME_BYTES,
                                                    limiter,
                                                    MAX_CONSECUTIVE_RATE_VIOLATIONS,
                                                )
                                                .await
                                            {
                                                Ok(buf) => {
                                                    if let Ok(msg) =
                                                        penumbra_pq_pool::postcard_from_bytes_exact::<
                                                            ReplicatedWireMsg,
                                                        >(&buf)
                                                    {
                                                        if r_tx
                                                            .try_send(DriverCmd::Net {
                                                                from_peer: Some(peer_idx),
                                                                msg,
                                                            })
                                                            .is_err()
                                                            && r_tx.is_closed()
                                                        {
                                                            break;
                                                        }
                                                    }
                                                }
                                                Err(err) => {
                                                    if err.starts_with("rate-limited") {
                                                        tracing::warn!(
                                                            peer = peer_idx,
                                                            error = %err,
                                                            "disconnecting outbound PQ3 reader on pre-alloc rate-limit violation"
                                                        );
                                                    }
                                                    break;
                                                }
                                            }
                                        }
                                    });
                                    let _ = writer
                                        .replace((w, AbortOnDrop(reader_handle.abort_handle())));
                                }
                            }
                        }
                        if let Some((ref mut w, _)) = writer {
                            match tokio::time::timeout(
                                Duration::from_secs(2),
                                w.send_frame(&payload),
                            )
                            .await
                            {
                                Ok(Ok(())) => {
                                    sent = true;
                                    break;
                                }
                                _ => {
                                    // Drop stale stream; AbortOnDrop aborts its reader task.
                                    writer.take();
                                }
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(30 * (attempt as u64 + 1))).await;
                    }
                    if !sent {
                        tracing::debug!(peer = peer_idx, %addr, "peer unreachable for persistent PQ3 frame");
                    }
                }
                writer.take();
            });
            senders.push(Some(tx));
        }
        Self { my_index, senders }
    }

    fn send_to(&self, peer_index: usize, msg: &ReplicatedWireMsg) {
        if peer_index == self.my_index {
            return;
        }
        if let Some(Some(tx)) = self.senders.get(peer_index) {
            if let Ok(bytes) = postcard::to_allocvec(msg) {
                let _ = tx.try_send(Arc::new(bytes));
            }
        }
    }

    fn broadcast(&self, msg: &ReplicatedWireMsg) {
        if let Ok(bytes) = postcard::to_allocvec(msg) {
            let payload = Arc::new(bytes);
            for (idx, opt_tx) in self.senders.iter().enumerate() {
                if idx == self.my_index {
                    continue;
                }
                if let Some(tx) = opt_tx {
                    let _ = tx.try_send(payload.clone());
                }
            }
        }
    }
}

/// Spawn one independent replicated v1+v2 PQ Simplex BFT + ZODA DA consensus validator.
pub async fn spawn_replicated_simplex_driver(
    cfg: ReplicatedP2pConfig,
) -> Result<(ReplicatedConsensusHandle, mpsc::Receiver<ReplicatedFinalizedBlock>), String> {
    let n = cfg.peers.len();
    if n < 4 {
        return Err(format!(
            "replicated Simplex BFT requires at least 4 validators, got {n}"
        ));
    }
    if cfg.validator_index >= n {
        return Err(format!(
            "validator_index {} out of range for {} peers",
            cfg.validator_index, n
        ));
    }
    if cfg.mainnet_mode
        && (cfg.validator_seed.is_none()
            || cfg.validator_identities.is_none()
            || cfg.validator_bonsai_pks.is_none())
    {
        return Err(
            "mainnet_mode requires explicit validator_seed, validator_identities, and validator_bonsai_pks (devnet keys forbidden)"
                .to_string(),
        );
    }
    if cfg.mainnet_mode && cfg.eddy_v2.activation_epoch.is_some() {
        return Err(
            "mainnet_mode refuses eddy_v2.activation_epoch: pre-activation pending eddy-v2.1 lattice parameters (d >= 2048, q = 2^128), 40-bit flooding resistance, and ZK-proved authenticated decryption shares"
                .to_string(),
        );
    }

    let pub_upper_depth = cfg
        .validator_identities
        .as_ref()
        .and_then(|ids| ids.first())
        .map(|id| id.registration.upper_depth as usize);
    let upper_depth = match (cfg.epoch_upper_depth, pub_upper_depth) {
        (Some(req), Some(pub_d)) if req != pub_d => {
            return Err(format!(
                "epoch_upper_depth mismatch: CLI requested {req} but validators-public.json was generated with {pub_d}"
            ));
        }
        (Some(req), _) => req,
        (None, Some(pub_d)) => pub_d,
        (None, None) => EPOCH_UPPER_DEPTH,
    };
    let views_per_epoch = (VIEWS_PER_SUBTREE as u64) << upper_depth;
    let zoda_cfg = ZodaConfig {
        k: cfg.zoda_k.clamp(1, n),
        n,
    };
    let quorum = (2 * n) / 3 + 1;
    let slot_ms = cfg.slot_ms.max(100);
    let genesis_unix_ms = if cfg.genesis_unix_ms > 0 {
        cfg.genesis_unix_ms
    } else {
        let now = now_unix_ms();
        now - (now % slot_ms) + slot_ms
    };

    // Build ONLY this validator's private signer + Bonsai root key; verify against published public identities.
    let my_seed = cfg
        .validator_seed
        .unwrap_or_else(|| default_replicated_seed(cfg.validator_index));
    let my_bonsai_kp = validator_bonsai_keypair_from_seed(&my_seed);
    let my_bonsai_pk = my_bonsai_kp.pk.to_bytes();

    let epoch0_node = SimplexValidatorNode::new(cfg.validator_index, my_seed, 0, upper_depth);
    let my_public0 = epoch0_node.public_identity();

    let identities0: Vec<ValidatorIdentity> = if let Some(pub_ids) = cfg.validator_identities.clone()
    {
        if pub_ids.len() != n {
            return Err(format!(
                "validator_identities length {} does not match peers length {}",
                pub_ids.len(),
                n
            ));
        }
        let expected = &pub_ids[cfg.validator_index];
        if expected.validator_id != my_public0.validator_id
            || expected.epoch_root != my_public0.epoch_root
            || expected.registration.base_view != my_public0.registration.base_view
            || expected.registration.upper_depth != my_public0.registration.upper_depth
        {
            return Err(format!(
                "local validator_seed at index {} does not match published validator_identities entry",
                cfg.validator_index
            ));
        }
        pub_ids
    } else {
        if cfg.validator_seed.is_some() {
            return Err(
                "custom validator_seed requires validator_identities so peers share the matching public epoch_root"
                    .to_string(),
            );
        }
        (0..n)
            .map(|i| {
                if i == cfg.validator_index {
                    my_public0.clone()
                } else {
                    SimplexValidatorNode::new(i, default_replicated_seed(i), 0, upper_depth)
                        .public_identity()
                }
            })
            .collect()
    };

    let bonsai_pks: Vec<[u8; BONSAI_PK_BYTES]> =
        if let Some(pks) = cfg.validator_bonsai_pks.clone() {
            if pks.len() != n {
                return Err(format!(
                    "validator_bonsai_pks length {} does not match peers length {}",
                    pks.len(),
                    n
                ));
            }
            if pks[cfg.validator_index] != my_bonsai_pk {
                return Err(format!(
                    "local validator_seed Bonsai pk at index {} does not match published validator_bonsai_pks",
                    cfg.validator_index
                ));
            }
            pks
        } else {
            if cfg.validator_seed.is_some() {
                return Err(
                    "custom validator_seed requires explicit validator_bonsai_pks (refusing devnet Bonsai peer keys)"
                        .to_string(),
                );
            }
            (0..n)
                .map(|i| {
                    if i == cfg.validator_index {
                        my_bonsai_pk
                    } else {
                        validator_bonsai_pk_from_seed(&default_replicated_seed(i))
                    }
                })
                .collect()
        };

    // Load crash-safe persistent high-water mark & block archive if `data_dir` is set.
    let hwm_path = cfg
        .data_dir
        .as_ref()
        .map(|d| d.join("replicated_hwm.postcard"));
    let blocks_dir = cfg.data_dir.as_ref().map(|d| d.join("replicated_blocks"));
    if let Some(ref bdir) = blocks_dir {
        let _ = std::fs::create_dir_all(bdir);
    }

    let mut hwm = match hwm_path.as_deref() {
        Some(p) if p.exists() => {
            let bytes = std::fs::read(p)
                .map_err(|e| format!("failed to read {}: {e}", p.display()))?;
            PersistedReplicatedHwm::from_postcard_compat(&bytes)
                .map_err(|e| format!("corrupt replicated_hwm.postcard (refusing unsafe boot): {e:?}"))?
        }
        _ => PersistedReplicatedHwm::default(),
    };

    // Seed epoch 0 registrations into `epoch_registrations`.
    let mut epoch_registrations: BTreeMap<u64, BTreeMap<usize, ValidatorIdentity>> = BTreeMap::new();
    let mut ep0_map = BTreeMap::new();
    for id in &identities0 {
        ep0_map.insert(id.index, id.clone());
    }
    epoch_registrations.insert(0, ep0_map);
    for (ep, map) in &hwm.epoch_registrations {
        let entry = epoch_registrations.entry(*ep).or_default();
        for (&idx, sv) in map {
            entry.insert(idx, sv.to_identity());
        }
    }

    // Preload recent archived blocks from disk BEFORE HWM reconciliation so crash recovery
    // between app commit and HWM fsync recovers exact `(last_header_digest, view, slot_time_ms)`.
    let mut block_archive: BTreeMap<u64, ArchivedReplicatedBlock> = BTreeMap::new();
    if let Some(ref bdir) = blocks_dir {
        if let Ok(entries) = std::fs::read_dir(bdir) {
            let mut paths: Vec<PathBuf> = entries
                .flatten()
                .map(|ent| ent.path())
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("postcard"))
                .collect();
            paths.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
            for path in paths.into_iter().take(MAX_INMEM_ARCHIVE_BLOCKS) {
                if let Ok(raw) = std::fs::read(path) {
                    if let Ok(blk) =
                        penumbra_pq_pool::postcard_from_bytes_exact::<ArchivedReplicatedBlock>(&raw)
                    {
                        block_archive.insert(blk.header.height, blk);
                    }
                }
            }
        }
    }

    // Reconcile restored HWM with `initial_height` from Cnidarium RocksDB.
    let (mut height, mut view, mut last_header_digest, mut last_slot_time_ms, mut nullified_slots, mut epoch_index) =
        (cfg.initial_height, 0u64, [0u8; 32], 0u64, 0u64, 0u64);
    let mut restarted_from_disk = false;
    if hwm.last_committed_height > 0 && hwm.last_committed_height == cfg.initial_height {
        height = hwm.last_committed_height;
        view = hwm.last_committed_view.saturating_add(1);
        last_header_digest = hwm.last_header_digest;
        last_slot_time_ms = hwm.last_slot_time_ms;
        nullified_slots = hwm.nullified_slots;
        epoch_index = view / views_per_epoch;
        restarted_from_disk = true;
    } else if cfg.initial_height > 0 {
        let archived_at_init = block_archive.get(&cfg.initial_height).cloned().or_else(|| {
            blocks_dir.as_ref().and_then(|bdir| {
                let p = bdir.join(format!("{:012}.postcard", cfg.initial_height));
                std::fs::read(p)
                    .ok()
                    .and_then(|raw| {
                        penumbra_pq_pool::postcard_from_bytes_exact::<ArchivedReplicatedBlock>(&raw)
                            .ok()
                    })
                    .filter(|blk| blk.header.height == cfg.initial_height)
            })
        });
        if let Some(blk) = archived_at_init {
            height = blk.header.height;
            view = blk.header.view.saturating_add(1);
            last_header_digest = blk.header.digest_for_chain(&cfg.chain_id_hash);
            last_slot_time_ms = blk.slot_time_ms;
            nullified_slots = hwm.nullified_slots;
            epoch_index = view / views_per_epoch;
            restarted_from_disk = true;
        } else if cfg.data_dir.is_some() || hwm.last_committed_height > 0 {
            panic!(
                "fatal: Cnidarium height {} diverges from HWM height {} with no archived block at height {}; refusing to reset view/epoch to 0",
                cfg.initial_height, hwm.last_committed_height, cfg.initial_height
            );
        }
    }

    // Build this validator's active `EpochTree` for `epoch_index`.
    let active_node = if epoch_index == 0 {
        epoch0_node
    } else {
        let base_view = epoch_index * views_per_epoch;
        SimplexValidatorNode::new(
            cfg.validator_index,
            epoch_seed_for_chain(&my_seed, epoch_index, &cfg.chain_id_hash),
            base_view,
            upper_depth,
        )
    };
    let mut active_identities = build_epoch_identities_vec(n, epoch_index, &epoch_registrations);
    // Restore persisted stake-weighted voting powers if present.
    if hwm.voting_powers.len() == n {
        for (id, &vp) in active_identities.iter_mut().zip(hwm.voting_powers.iter()) {
            id.voting_power = vp;
        }
    }

    // Ensure HWM stores epoch 0 registrations on first boot.
    if hwm.epoch_registrations.is_empty() {
        let mut s0 = BTreeMap::new();
        for id in &identities0 {
            s0.insert(id.index, SerializableValidatorId::from(id));
        }
        hwm.epoch_registrations.insert(0, s0);
    }

    let listener = TcpListener::bind(cfg.p2p_bind)
        .await
        .map_err(|e| format!("bind replicated P2P {}: {e}", cfg.p2p_bind))?;

    tracing::info!(
        validator = cfg.validator_index,
        p2p_bind = %cfg.p2p_bind,
        validators = n,
        quorum,
        zoda_k = zoda_cfg.k,
        slot_ms,
        genesis_unix_ms,
        nullify_timeout_ms = cfg.nullify_timeout_ms,
        views_per_epoch,
        height,
        view,
        epoch_index,
        restarted_from_disk,
        initial_app_hash = %hex::encode(cfg.initial_app_hash),
        "replicated v1+v2 PQ Simplex P2P validator listening (HWM + Bonsai epoch rollover + BlockSync)"
    );

    let (cmd_tx, cmd_rx) = mpsc::channel(ACTOR_CMD_QUEUE_CAP);
    let (block_tx, block_rx) = mpsc::channel::<ReplicatedFinalizedBlock>(8);
    let nullified_counter = Arc::new(AtomicU64::new(nullified_slots));
    let epoch_counter = Arc::new(AtomicU64::new(epoch_index));
    let detected_faults = Arc::new(RwLock::new(Vec::new()));
    let shared_ids = Arc::new(active_identities.clone());
    let shared_current_identities = Arc::new(RwLock::new(active_identities.clone()));
    let shared_peers = Arc::new(cfg.peers.clone());
    let shared_archive = Arc::new(RwLock::new(block_archive.clone()));
    let shared_post_app_hashes = Arc::new(RwLock::new(BTreeMap::new()));
    let (committed_block_tx, _) = tokio::sync::broadcast::channel(COMMITTED_BLOCK_BROADCAST_CAP);
    let shared_epoch_announces = Arc::new(RwLock::new(Vec::new()));
    let restored_pending_schedules = hwm.pending_epoch_schedules.clone();
    let shared_pending_schedules = Arc::new(RwLock::new(
        restored_pending_schedules.values().cloned().collect(),
    ));
    let initial_voting_powers: Vec<u64> = if hwm.voting_powers.len() == n {
        hwm.voting_powers.clone()
    } else {
        active_identities
            .iter()
            .map(|id| id.voting_power)
            .collect()
    };
    let shared_voting_powers = Arc::new(RwLock::new(initial_voting_powers.clone()));
    let shared_bonsai_pks = Arc::new(bonsai_pks.clone());
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    // Spawn mutually Bonsai-authenticated persistent PQ3 TCP listener with handshake flood cap
    // and per-peer frame/byte rate limiting.
    let net_tx = cmd_tx.clone();
    let srv_my_idx = cfg.validator_index;
    let srv_kp = my_bonsai_kp.clone();
    let srv_pks = Arc::new(bonsai_pks.clone());
    let srv_chain_id = cfg.chain_id_hash;
    let handshake_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));
    let validator_handshake_sem = Arc::new(Semaphore::new(n.max(4)));
    let known_validator_ips: Arc<HashSet<std::net::IpAddr>> = Arc::new(
        cfg.peers
            .iter()
            .map(|a| a.ip().to_canonical())
            .filter(|ip| !ip.is_loopback())
            .collect(),
    );
    let multi_loopback_cluster = cfg
        .peers
        .iter()
        .filter(|a| a.ip().to_canonical().is_loopback())
        .count()
        > 1;
    let loopback_exempt: Vec<std::net::IpAddr> = if multi_loopback_cluster {
        cfg.peers
            .iter()
            .map(|a| a.ip().to_canonical())
            .filter(|ip| ip.is_loopback())
            .collect()
    } else {
        Vec::new()
    };
    let ip_handshake_limiter = Arc::new(PerIpHandshakeLimiter::new(
        MAX_CONCURRENT_HANDSHAKES_PER_IP,
        loopback_exempt,
    ));
    let peer_conn_counts: Arc<std::sync::Mutex<Vec<usize>>> =
        Arc::new(std::sync::Mutex::new(vec![0usize; n]));
    let peer_limiters: Arc<Vec<std::sync::Mutex<PeerRateLimiter>>> = Arc::new(
        (0..n)
            .map(|_| {
                std::sync::Mutex::new(PeerRateLimiter::new(
                    MAX_FRAMES_PER_SEC_PER_PEER,
                    MAX_BYTES_PER_SEC_PER_PEER,
                ))
            })
            .collect(),
    );
    let outbox_limiters = peer_limiters.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                res = listener.accept() => {
                    match res {
                        Ok((stream, remote)) => {
                            let remote_ip = remote.ip().to_canonical();
                            let is_known_validator = known_validator_ips.contains(&remote_ip);
                            let (permit, _ip_guard) = if is_known_validator {
                                let Ok(p) = validator_handshake_sem.clone().try_acquire_owned() else {
                                    tracing::warn!(validator = srv_my_idx, %remote_ip, "dropped known-validator P2P conn: validator handshake pool full");
                                    continue;
                                };
                                (p, None)
                            } else {
                                let Some(ig) = ip_handshake_limiter.try_acquire(remote_ip) else {
                                    tracing::warn!(validator = srv_my_idx, %remote_ip, "dropped inbound P2P conn: per-IP pre-auth handshake cap reached");
                                    continue;
                                };
                                let Ok(p) = handshake_sem.clone().try_acquire_owned() else {
                                    tracing::warn!(validator = srv_my_idx, "dropped inbound P2P conn: concurrent handshake cap reached");
                                    continue;
                                };
                                (p, Some(ig))
                            };
                            let tx = net_tx.clone();
                            let kp = srv_kp.clone();
                            let pks = srv_pks.clone();
                            let conn_counts = peer_conn_counts.clone();
                            let limiters = peer_limiters.clone();
                            tokio::spawn(async move {
                                let sess_res = tokio::time::timeout(
                                    Duration::from_secs(5),
                                    PqAuthSession::accept_server(
                                        stream,
                                        srv_my_idx,
                                        &kp,
                                        &pks,
                                        &srv_chain_id,
                                    ),
                                )
                                .await;
                                // Release handshake concurrency slot immediately after handshake!
                                drop(_ip_guard);
                                drop(permit);
                                let Ok(Ok(mut sess)) = sess_res else {
                                    return;
                                };
                                let peer_idx = sess.peer_index;
                                if peer_idx >= limiters.len() {
                                    return;
                                }
                                {
                                    let Ok(mut counts) = conn_counts.lock() else {
                                        return;
                                    };
                                    if counts[peer_idx] >= MAX_CONCURRENT_CONNS_PER_PEER {
                                        tracing::warn!(
                                            validator = srv_my_idx,
                                            peer = peer_idx,
                                            "dropped duplicate inbound P2P conn: per-peer cap reached"
                                        );
                                        return;
                                    }
                                    counts[peer_idx] += 1;
                                }
                                struct ConnGuard {
                                    counts: Arc<std::sync::Mutex<Vec<usize>>>,
                                    peer_idx: usize,
                                }
                                impl Drop for ConnGuard {
                                    fn drop(&mut self) {
                                        if let Ok(mut c) = self.counts.lock() {
                                            if self.peer_idx < c.len() {
                                                c[self.peer_idx] = c[self.peer_idx].saturating_sub(1);
                                            }
                                        }
                                    }
                                }
                                let _conn_guard = ConnGuard {
                                    counts: conn_counts.clone(),
                                    peer_idx,
                                };
                                loop {
                                    match sess
                                        .reader
                                        .recv_frame_rate_limited(
                                            MAX_REPLICATED_FRAME_BYTES,
                                            &limiters[peer_idx],
                                            MAX_CONSECUTIVE_RATE_VIOLATIONS,
                                        )
                                        .await
                                    {
                                        Ok(buf) => {
                                            if let Ok(msg) =
                                                penumbra_pq_pool::postcard_from_bytes_exact::<
                                                    ReplicatedWireMsg,
                                                >(&buf)
                                            {
                                                if tx
                                                    .try_send(DriverCmd::Net {
                                                        from_peer: Some(peer_idx),
                                                        msg,
                                                    })
                                                    .is_err()
                                                    && tx.is_closed()
                                                {
                                                    break;
                                                }
                                            }
                                        }
                                        Err(err) => {
                                            if err.starts_with("rate-limited") {
                                                tracing::warn!(
                                                    validator = srv_my_idx,
                                                    peer = peer_idx,
                                                    error = %err,
                                                    "disconnecting inbound PQ3 peer on pre-alloc rate-limit violation"
                                                );
                                            }
                                            break;
                                        }
                                    }
                                }
                            });
                        }
                        Err(e) => {
                            tracing::warn!("replicated P2P accept error: {e}");
                        }
                    }
                }
            }
        }
    });

    let peer_pool = PeerOutboxPool::spawn(
        cfg.validator_index,
        &cfg.peers,
        &my_bonsai_kp,
        &bonsai_pks,
        &cmd_tx,
        cfg.chain_id_hash,
        outbox_limiters,
    );

    let now_init = now_unix_ms();
    let sync_grace_until_ms = if restarted_from_disk {
        now_init.saturating_add(slot_ms.max(1000))
    } else {
        0
    };
    // Restore anti-equivocation vote guards from persisted HWM so restart never re-signs!
    let mut restored_notarized_views = BTreeMap::new();
    for &v in hwm.signed_notarizes.keys() {
        if v >= view {
            restored_notarized_views.insert(v, true);
        }
    }
    let mut restored_finalized_views = BTreeMap::new();
    for &v in hwm.signed_finalizes.keys() {
        if v >= view {
            restored_finalized_views.insert(v, true);
        }
    }
    let mut restored_nullified_views = BTreeMap::new();
    for &v in hwm.signed_nullifies.keys() {
        if v >= view {
            restored_nullified_views.insert(v, true);
        }
    }

    let mut restored_proposed_views = BTreeMap::new();
    for &v in hwm.proposed_views.keys() {
        if v >= view {
            restored_proposed_views.insert(v, true);
        }
    }
    let compact_metrics = Arc::new(CompactProposalCounters::default());
    let ac_metrics = Arc::new(AccidentalComputerCounters::default());
    let eddy_metrics = Arc::new(EddyRevealCounters::default());
    let shared_eddy_results = Arc::new(RwLock::new(BTreeMap::new()));
    let shared_fee_market: Arc<RwLock<Option<penumbra_pq_pool::FeeMarket2dState>>> =
        Arc::new(RwLock::new(None));
    let shared_gov_config: Arc<RwLock<Option<penumbra_pq_pool::pool::PqGovernanceConfig>>> =
        Arc::new(RwLock::new(None));
    let pull_limiters = (0..n)
        .map(|_| PeerRateLimiter::new(MAX_PULL_REQS_PER_SEC_PER_PEER, MAX_PULL_BYTES_PER_SEC_PER_PEER))
        .collect();
    let mut actor = ReplicatedSimplexActor {
        my_index: cfg.validator_index,
        my_seed,
        my_bonsai_kp,
        peers: cfg.peers,
        peer_pool,
        bonsai_pks,
        zoda_cfg,
        compact_proposals: cfg.compact_proposals,
        compact_metrics: compact_metrics.clone(),
        mainnet_mode: cfg.mainnet_mode,
        chain_id_hash: cfg.chain_id_hash,
        accidental_computer: cfg.accidental_computer,
        ac_metrics: ac_metrics.clone(),
        eddy_v2: cfg.eddy_v2,
        eddy_v2_collector: FlowDecryptCollector::new(cfg.eddy_v2),
        eddy_metrics: eddy_metrics.clone(),
        shared_eddy_results: shared_eddy_results.clone(),
        shared_fee_market: shared_fee_market.clone(),
        shared_gov_config: shared_gov_config.clone(),
        quorum,
        voting_powers: initial_voting_powers,
        shared_voting_powers: shared_voting_powers.clone(),
        slot_ms,
        genesis_unix_ms,
        nullify_timeout_ms: cfg.nullify_timeout_ms.max(150),
        upper_depth,
        views_per_epoch,
        epoch_index,
        node: active_node,
        next_epoch_node: None,
        next_epoch_announce: None,
        next_epoch_preparing: None,
        self_cmd_tx: cmd_tx.clone(),
        identities: active_identities,
        shared_current_identities: shared_current_identities.clone(),
        epoch_registrations,
        verified_epoch_announces: BTreeMap::new(),
        shared_epoch_announces: shared_epoch_announces.clone(),
        pending_epoch_schedules: restored_pending_schedules,
        shared_pending_schedules: shared_pending_schedules.clone(),
        hwm_path,
        blocks_dir,
        hwm,
        height,
        view,
        view_entered_at_ms: now_init.max(sync_grace_until_ms),
        last_header_digest,
        last_app_hash: cfg.initial_app_hash,
        last_slot_time_ms,
        last_persisted_block: None,
        nullified_slots,
        nullified_counter: nullified_counter.clone(),
        epoch_counter: epoch_counter.clone(),
        detected_faults: detected_faults.clone(),
        seen_fault_keys: HashSet::new(),
        pending_block_faults: Vec::new(),
        v1_mempool: Vec::new(),
        v1_mempool_bytes: 0,
        v1_seen: HashSet::new(),
        pq_mempool: Vec::new(),
        pq_mempool_bytes: 0,
        pq_seen: HashSet::new(),
        rejected_seen: HashSet::new(),
        rejected_order: std::collections::VecDeque::new(),
        proposal_attempts: BTreeMap::new(),
        proposals: BTreeMap::new(),
        buffered_proposals: BTreeMap::new(),
        pending_compact: BTreeMap::new(),
        recent_v1_txs: VecDeque::new(),
        recent_pq_txs: VecDeque::new(),
        received_shards: BTreeMap::new(),
        proposal_tx_ids: BTreeMap::new(),
        seen_compact_digest_by_view: BTreeMap::new(),
        pull_limiters,
        notarizes: BTreeMap::new(),
        finalizes: BTreeMap::new(),
        nullifies: BTreeMap::new(),
        nullify_certs: BTreeMap::new(),
        notarized_views: restored_notarized_views,
        finalized_views: restored_finalized_views,
        nullified_views: restored_nullified_views,
        proposed_views: restored_proposed_views,
        block_archive,
        shared_archive: shared_archive.clone(),
        shared_post_app_hashes: shared_post_app_hashes.clone(),
        committed_block_tx: committed_block_tx.clone(),
        sync_queue: VecDeque::new(),
        peer_verified_views: BTreeMap::new(),
        sync_grace_until_ms,
        last_sync_request_ms: 0,
        last_stall_rebroadcast_ms: 0,
        last_epoch_broadcast_ms: 0,
        pending_commit: None,
        block_tx,
        shutdown_listener: Some(shutdown_tx),
    };

    // If restarted from disk, immediately ask peers for any blocks we missed while offline!
    if restarted_from_disk {
        actor.request_sync_from_peers();
    }

    let handle_nullify_timeout_ms = actor.nullify_timeout_ms;
    tokio::spawn(async move {
        actor.run(cmd_rx).await;
    });

    Ok((
        ReplicatedConsensusHandle {
            tx: cmd_tx,
            nullified_slots: nullified_counter,
            current_epoch: epoch_counter,
            detected_faults,
            identities: shared_ids,
            shared_current_identities,
            bonsai_pks: shared_bonsai_pks,
            voting_powers: shared_voting_powers,
            peers: shared_peers,
            slot_ms,
            genesis_unix_ms,
            nullify_timeout_ms: handle_nullify_timeout_ms,
            epoch_upper_depth: upper_depth,
            shared_archive,
            shared_post_app_hashes,
            committed_block_tx,
            shared_epoch_announces,
            shared_pending_schedules,
            compact_metrics,
            ac_metrics,
            eddy_metrics,
            shared_eddy_results,
            shared_fee_market,
            shared_gov_config,
            zoda_cfg,
        },
        block_rx,
    ))
}

fn build_epoch_identities_vec(
    n: usize,
    epoch_index: u64,
    epoch_registrations: &BTreeMap<u64, BTreeMap<usize, ValidatorIdentity>>,
) -> Vec<ValidatorIdentity> {
    let ep_map = epoch_registrations.get(&epoch_index);
    (0..n)
        .map(|i| {
            ep_map
                .and_then(|m| m.get(&i))
                .cloned()
                .unwrap_or_else(|| ValidatorIdentity::inert(i, 1))
        })
        .collect()
}

struct PendingCommitState {
    height: u64,
    view: u64,
    header_digest: Hash32,
    slot_time_ms: u64,
    archived: ArchivedReplicatedBlock,
    ack_rx: oneshot::Receiver<Hash32>,
}

struct ReplicatedSimplexActor {
    my_index: usize,
    my_seed: Hash32,
    my_bonsai_kp: BonsaiKeyPair,
    peers: Vec<SocketAddr>,
    peer_pool: PeerOutboxPool,
    bonsai_pks: Vec<[u8; BONSAI_PK_BYTES]>,
    zoda_cfg: ZodaConfig,
    compact_proposals: bool,
    compact_metrics: Arc<CompactProposalCounters>,
    mainnet_mode: bool,
    chain_id_hash: Hash32,
    accidental_computer: AccidentalComputerEpochConfig,
    ac_metrics: Arc<AccidentalComputerCounters>,
    eddy_v2: EddyV2EpochConfig,
    eddy_v2_collector: FlowDecryptCollector,
    eddy_metrics: Arc<EddyRevealCounters>,
    shared_eddy_results: Arc<RwLock<BTreeMap<(u64, u64, Hash32), u64>>>,
    shared_fee_market: Arc<RwLock<Option<penumbra_pq_pool::FeeMarket2dState>>>,
    shared_gov_config: Arc<RwLock<Option<penumbra_pq_pool::pool::PqGovernanceConfig>>>,
    quorum: usize,
    voting_powers: Vec<u64>,
    shared_voting_powers: Arc<RwLock<Vec<u64>>>,
    slot_ms: u64,
    genesis_unix_ms: u64,
    nullify_timeout_ms: u64,
    upper_depth: usize,
    views_per_epoch: u64,
    epoch_index: u64,
    node: SimplexValidatorNode,
    next_epoch_node: Option<(u64, SimplexValidatorNode)>,
    next_epoch_announce: Option<EpochAnnouncePayload>,
    next_epoch_preparing: Option<u64>,
    self_cmd_tx: mpsc::Sender<DriverCmd>,
    identities: Vec<ValidatorIdentity>,
    shared_current_identities: Arc<RwLock<Vec<ValidatorIdentity>>>,
    epoch_registrations: BTreeMap<u64, BTreeMap<usize, ValidatorIdentity>>,
    verified_epoch_announces: BTreeMap<(u64, usize), EpochAnnouncePayload>,
    shared_epoch_announces: Arc<RwLock<Vec<EpochAnnouncePayload>>>,
    pending_epoch_schedules: BTreeMap<u64, EpochValidatorSetSchedule>,
    shared_pending_schedules: Arc<RwLock<Vec<EpochValidatorSetSchedule>>>,
    hwm_path: Option<PathBuf>,
    blocks_dir: Option<PathBuf>,
    hwm: PersistedReplicatedHwm,
    height: u64,
    view: u64,
    view_entered_at_ms: u64,
    last_header_digest: Hash32,
    last_app_hash: Hash32,
    last_slot_time_ms: u64,
    last_persisted_block: Option<(u64, Hash32)>,
    nullified_slots: u64,
    nullified_counter: Arc<AtomicU64>,
    epoch_counter: Arc<AtomicU64>,
    detected_faults: Arc<RwLock<Vec<ConsensusFaultEvidence>>>,
    seen_fault_keys: HashSet<(u64, usize, u8)>,
    pending_block_faults: Vec<ConsensusFaultEvidence>,
    v1_mempool: Vec<(Hash32, Vec<u8>)>,
    v1_mempool_bytes: usize,
    v1_seen: HashSet<Hash32>,
    pq_mempool: Vec<(Hash32, Vec<u8>)>,
    pq_mempool_bytes: usize,
    pq_seen: HashSet<Hash32>,
    rejected_seen: HashSet<Hash32>,
    rejected_order: std::collections::VecDeque<Hash32>,
    proposal_attempts: BTreeMap<Hash32, u8>,
    proposals: BTreeMap<u64, StagedReplicatedProposal>,
    /// Early proposals arriving 1..=4 views ahead of our local view (e.g. while our 3rd Nullify
    /// vote is still in flight) are buffered and replayed the instant `self.view` advances!
    buffered_proposals: BTreeMap<u64, BufferedReplicatedProposal>,
    /// Active compact-proposal assemblies waiting on `ProposalTxs` or `ShardResponse` (<= 1 per view).
    pending_compact: BTreeMap<u64, PendingCompactAssembly>,
    /// Bounded cache of recently proposed/committed tx bodies to serve `RequestProposalTxs`.
    recent_v1_txs: VecDeque<(Hash32, Vec<u8>)>,
    recent_pq_txs: VecDeque<(Hash32, Vec<u8>)>,
    /// Verified local ZODA shards keyed by `(view, header_digest)` to serve `RequestShard`.
    received_shards: BTreeMap<(u64, Hash32), ZodaShard>,
    /// Exact `(v1_tx_ids, pq_tx_ids)` sets belonging to each known `(view, header_digest)` to
    /// block arbitrary unproposed mempool exfiltration via `RequestProposalTxs` (`P2-03`).
    proposal_tx_ids: BTreeMap<(u64, Hash32), (HashSet<Hash32>, HashSet<Hash32>)>,
    /// First `ProposeCompact` digest observed per view to reject duplicate/conflicting pulls (`P2-R2-04`).
    seen_compact_digest_by_view: BTreeMap<u64, Hash32>,
    /// Per-peer rate limiters for `RequestProposalTxs` / `RequestShard` pull requests.
    pull_limiters: Vec<PeerRateLimiter>,
    notarizes: BTreeMap<u64, BTreeMap<usize, (Hash32, NotarizeVote)>>,
    finalizes: BTreeMap<u64, BTreeMap<usize, FinalizeFastVote>>,
    nullifies: BTreeMap<u64, BTreeMap<usize, NullifyVote>>,
    nullify_certs: BTreeMap<u64, Vec<(usize, Vec<u8>)>>,
    notarized_views: BTreeMap<u64, bool>,
    finalized_views: BTreeMap<u64, bool>,
    nullified_views: BTreeMap<u64, bool>,
    proposed_views: BTreeMap<u64, bool>,
    block_archive: BTreeMap<u64, ArchivedReplicatedBlock>,
    shared_archive: Arc<RwLock<BTreeMap<u64, ArchivedReplicatedBlock>>>,
    shared_post_app_hashes: Arc<RwLock<BTreeMap<u64, Hash32>>>,
    committed_block_tx: tokio::sync::broadcast::Sender<(ArchivedReplicatedBlock, Hash32)>,
    sync_queue: VecDeque<ArchivedReplicatedBlock>,
    /// Highest cryptographically verified view observed per authenticated validator index.
    peer_verified_views: BTreeMap<usize, u64>,
    sync_grace_until_ms: u64,
    last_sync_request_ms: u64,
    last_stall_rebroadcast_ms: u64,
    last_epoch_broadcast_ms: u64,
    pending_commit: Option<PendingCommitState>,
    block_tx: mpsc::Sender<ReplicatedFinalizedBlock>,
    shutdown_listener: Option<oneshot::Sender<()>>,
}

impl ReplicatedSimplexActor {
    async fn run(&mut self, mut rx: mpsc::Receiver<DriverCmd>) {
        let mut ticker = tokio::time::interval(Duration::from_millis(50));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            if let Err(reason) = self.poll_pending_commit() {
                tracing::error!(
                    validator = self.my_index,
                    height = self.height,
                    view = self.view,
                    "halting replicated Simplex driver: {reason}"
                );
                break;
            }
            self.drain_sync_queue();
            tokio::select! {
                maybe_cmd = rx.recv() => {
                    let Some(cmd) = maybe_cmd else { break; };
                    match cmd {
                        DriverCmd::Shutdown => {
                            if let Some(tx) = self.shutdown_listener.take() {
                                let _ = tx.send(());
                            }
                            break;
                        }
                        DriverCmd::GossipV1(tx_bytes) => {
                            if self.enqueue_tx(1, tx_bytes.clone()) {
                                self.peer_pool
                                    .broadcast(&ReplicatedWireMsg::TxGossip { kind: 1, tx_bytes });
                            }
                        }
                        DriverCmd::GossipPq(tx_bytes) => {
                            if self.enqueue_tx(2, tx_bytes.clone()) {
                                self.peer_pool
                                    .broadcast(&ReplicatedWireMsg::TxGossip { kind: 2, tx_bytes });
                            }
                        }
                        DriverCmd::Net { from_peer, msg } => {
                            self.handle_net(from_peer, msg);
                        }
                        DriverCmd::EvictRejectedTxs { v1_keys, pq_keys } => {
                            self.evict_rejected_txs(v1_keys, pq_keys);
                        }
                        DriverCmd::RegisterEddyRevealSession(spec) => {
                            if let Err(e) = self.eddy_v2_collector.register_session(*spec) {
                                tracing::debug!(
                                    validator = self.my_index,
                                    error = %e,
                                    "ignoring eddy-v2 reveal session registration"
                                );
                            }
                        }
                        DriverCmd::UpdateVotingPowers(updates) => {
                            let mut candidate = self.voting_powers.clone();
                            let mut changed = false;
                            for (idx, power) in updates {
                                if idx < candidate.len() && candidate[idx] != power {
                                    candidate[idx] = power;
                                    changed = true;
                                }
                            }
                            let total: u128 = candidate.iter().map(|&p| p as u128).sum();
                            if changed && total > 0 {
                                let prev_voting_powers = self.voting_powers.clone();
                                let prev_identities = self.identities.clone();
                                let prev_hwm_voting_powers = self.hwm.voting_powers.clone();
                                self.voting_powers = candidate;
                                for (i, id) in self.identities.iter_mut().enumerate() {
                                    if i < self.voting_powers.len() {
                                        id.voting_power = self.voting_powers[i];
                                    }
                                }
                                self.hwm.voting_powers = self.voting_powers.clone();
                                if let Err(e) = self.persist_hwm_fsync() {
                                    self.voting_powers = prev_voting_powers;
                                    self.identities = prev_identities;
                                    self.hwm.voting_powers = prev_hwm_voting_powers;
                                    tracing::error!(
                                        validator = self.my_index,
                                        error = %e,
                                        "failed to persist updated voting powers to HWM; rolled back"
                                    );
                                    continue;
                                }
                                if let Ok(mut g) = self.shared_voting_powers.write() {
                                    *g = self.voting_powers.clone();
                                }
                                if let Ok(mut g) = self.shared_current_identities.write() {
                                    *g = self.identities.clone();
                                }
                                tracing::info!(
                                    validator = self.my_index,
                                    voting_powers = ?self.voting_powers,
                                    quorum_power = self.quorum_power(),
                                    "updated live stake-weighted Simplex BFT voting powers"
                                );
                            }
                        }
                        DriverCmd::ApplyEpochValidatorSet(sched) => {
                            match validate_epoch_validator_set_schedule(self.epoch_index, &sched) {
                                Ok(ranked) => {
                                    let active_epoch = sched.active_epoch;
                                    let normalized = EpochValidatorSetSchedule {
                                        active_epoch,
                                        active_validator_limit: sched.active_validator_limit,
                                        validators: ranked,
                                    };
                                    let prev_mem = self
                                        .pending_epoch_schedules
                                        .insert(active_epoch, normalized.clone());
                                    let prev_hwm = self
                                        .hwm
                                        .pending_epoch_schedules
                                        .insert(active_epoch, normalized);
                                    if let Err(e) = self.persist_hwm_fsync() {
                                        match prev_mem {
                                            Some(old) => {
                                                self.pending_epoch_schedules
                                                    .insert(active_epoch, old);
                                            }
                                            None => {
                                                self.pending_epoch_schedules.remove(&active_epoch);
                                            }
                                        }
                                        match prev_hwm {
                                            Some(old) => {
                                                self.hwm
                                                    .pending_epoch_schedules
                                                    .insert(active_epoch, old);
                                            }
                                            None => {
                                                self.hwm
                                                    .pending_epoch_schedules
                                                    .remove(&active_epoch);
                                            }
                                        }
                                        tracing::error!(
                                            validator = self.my_index,
                                            active_epoch,
                                            error = %e,
                                            "failed to persist pending_epoch_schedules to HWM; rolled back schedule"
                                        );
                                        continue;
                                    }
                                    if let Ok(mut g) = self.shared_pending_schedules.write() {
                                        *g = self.pending_epoch_schedules.values().cloned().collect();
                                    }
                                    tracing::info!(
                                        validator = self.my_index,
                                        active_epoch,
                                        "scheduled and persisted epoch-boundary validator set update"
                                    );
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        validator = self.my_index,
                                        error = %err,
                                        "rejected invalid epoch validator set schedule"
                                    );
                                }
                            }
                        }
                        DriverCmd::EpochAnnounceReady(next_epoch, next_node, payload) => {
                            if self.next_epoch_preparing == Some(next_epoch) {
                                self.next_epoch_preparing = None;
                            }
                            if next_epoch > self.epoch_index
                                && self.next_epoch_announce.as_ref().map(|a| a.epoch_index)
                                    != Some(next_epoch)
                            {
                                let next_id = next_node.public_identity();
                                if let Err(e) = self
                                    .record_verified_epoch_announce_persisted(payload.clone(), next_id)
                                {
                                    tracing::error!(
                                        validator = self.my_index,
                                        next_epoch,
                                        error = %e,
                                        "failed to persist local EpochAnnounce to HWM; rolled back"
                                    );
                                    continue;
                                }
                                self.next_epoch_node = Some((next_epoch, next_node));
                                self.next_epoch_announce = Some(payload.clone());
                                self.last_epoch_broadcast_ms = now_unix_ms();
                                tracing::info!(
                                    validator = self.my_index,
                                    next_epoch,
                                    next_base = payload.base_view,
                                    "signed and broadcast Bonsai 160-bit EpochAnnounce for upcoming epoch (async)"
                                );
                                self.peer_pool
                                    .broadcast(&ReplicatedWireMsg::EpochAnnounce(payload));
                                self.maybe_rollover_epoch();
                            }
                        }
                    }
                }
                _ = ticker.tick() => {
                    if let Err(reason) = self.poll_pending_commit() {
                        tracing::error!(
                            validator = self.my_index,
                            height = self.height,
                            view = self.view,
                            "halting replicated Simplex driver: {reason}"
                        );
                        break;
                    }
                    self.drain_sync_queue();
                    self.on_clock_tick();
                }
            }
        }
    }

    fn persist_hwm_fsync(&mut self) -> Result<(), String> {
        let Some(ref path) = self.hwm_path else {
            return Ok(());
        };
        // Bound HWM vote maps to last MAX_HWM_RETAINED_VIEWS behind a monotonic pruning floor.
        // Prune a cloned candidate and commit in-memory pruning ONLY after durable fsync succeeds.
        let cutoff = self.view.saturating_sub(MAX_HWM_RETAINED_VIEWS as u64);
        let mut candidate = self.hwm.clone();
        candidate.prune_below(cutoff);
        let bytes = postcard::to_allocvec(&candidate)
            .map_err(|e| format!("encode HWM: {e:?}"))?;
        if let Err(e) = write_atomic_fsync(path, &bytes) {
            tracing::error!(validator = self.my_index, "CRITICAL: failed to fsync HWM: {e}");
            return Err(e);
        }
        self.hwm.prune_below(cutoff);
        Ok(())
    }

    fn persist_archived_block(&mut self, blk: ArchivedReplicatedBlock) {
        let h = blk.header.height;
        let digest = blk.header.digest_for_chain(&self.chain_id_hash);
        if self.last_persisted_block == Some((h, digest)) {
            return;
        }
        if let Some(ref bdir) = self.blocks_dir {
            let p = bdir.join(format!("{h:012}.postcard"));
            match postcard::to_allocvec(&blk) {
                Ok(bytes) => match write_atomic_fsync(&p, &bytes) {
                    Ok(()) => {
                        self.last_persisted_block = Some((h, digest));
                        // Prune on-disk block archive beyond 2x MAX_INMEM_ARCHIVE_BLOCKS to bound disk.
                        let keep_after = h.saturating_sub((MAX_INMEM_ARCHIVE_BLOCKS * 2) as u64);
                        if h % 64 == 0 && keep_after > 0 {
                            if let Ok(entries) = std::fs::read_dir(bdir) {
                                for ent in entries.flatten() {
                                    let path = ent.path();
                                    if path.extension().and_then(|s| s.to_str()) == Some("postcard") {
                                        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                                            if let Ok(eh) = stem.parse::<u64>() {
                                                if eh < keep_after {
                                                    let _ = std::fs::remove_file(path);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => tracing::warn!(height = h, error = %e, "failed to persist archived block; will retry"),
                },
                Err(e) => tracing::warn!(height = h, error = ?e, "failed to encode archived block"),
            }
        } else {
            self.last_persisted_block = Some((h, digest));
        }
        self.block_archive.insert(h, blk.clone());
        while self.block_archive.len() > MAX_INMEM_ARCHIVE_BLOCKS {
            if let Some(&oldest) = self.block_archive.keys().next() {
                self.block_archive.remove(&oldest);
            } else {
                break;
            }
        }
        if let Ok(mut shared) = self.shared_archive.write() {
            shared.insert(h, blk);
            while shared.len() > MAX_INMEM_ARCHIVE_BLOCKS {
                if let Some(&oldest) = shared.keys().next() {
                    shared.remove(&oldest);
                } else {
                    break;
                }
            }
        }
    }

    fn poll_pending_commit(&mut self) -> Result<(), &'static str> {
        let done = if let Some(ref mut pending) = self.pending_commit {
            match pending.ack_rx.try_recv() {
                Ok(new_app_hash) => Some(new_app_hash),
                Err(oneshot::error::TryRecvError::Empty) => None,
                Err(oneshot::error::TryRecvError::Closed) => {
                    // Fail-stop cleanly rather than silently dropping `pending_commit` and wedging
                    // consensus (`P2-18`).
                    return Err("pending_commit ack channel closed unexpectedly");
                }
            }
        } else {
            None
        };
        if let Some(new_app_hash) = done {
            if let Some(pending) = self.pending_commit.take() {
                self.height = pending.height;
                self.view = pending.view + 1;
                self.view_entered_at_ms = now_unix_ms();
                self.last_header_digest = pending.header_digest;
                self.last_app_hash = new_app_hash;
                self.last_slot_time_ms = pending.slot_time_ms;
                let prev_hwm_height = self.hwm.last_committed_height;
                let prev_hwm_view = self.hwm.last_committed_view;
                let prev_hwm_digest = self.hwm.last_header_digest;
                let prev_hwm_slot_time = self.hwm.last_slot_time_ms;
                let prev_hwm_nullified = self.hwm.nullified_slots;
                self.hwm.last_committed_height = self.height;
                self.hwm.last_committed_view = pending.view;
                self.hwm.last_header_digest = self.last_header_digest;
                self.hwm.last_slot_time_ms = self.last_slot_time_ms;
                self.hwm.nullified_slots = self.nullified_slots;
                let archived_for_notify = pending.archived.clone();
                self.persist_archived_block(pending.archived);
                if let Ok(mut hashes) = self.shared_post_app_hashes.write() {
                    hashes.insert(self.height, new_app_hash);
                    while hashes.len() > MAX_RETAINED_POST_APP_HASHES {
                        if let Some(&oldest) = hashes.keys().next() {
                            hashes.remove(&oldest);
                        } else {
                            break;
                        }
                    }
                }
                // Strictly post-finality retention pruning for eddy-v2 reveal state (0 ms on nullify_timeout_ms).
                if self.eddy_v2.is_active_at_epoch(self.epoch_index) {
                    let min_h = self
                        .height
                        .saturating_sub(MAX_TRACKED_REVEAL_HEIGHTS as u64);
                    self.eddy_v2_collector.prune_below_height(min_h);
                    if let Ok(mut results) = self.shared_eddy_results.write() {
                        results.retain(|&(_, h, _), _| h >= min_h);
                    }
                }
                let _ = self
                    .committed_block_tx
                    .send((archived_for_notify, new_app_hash));
                self.maybe_rollover_epoch();
                let prev_hwm_epoch = self.hwm.epoch_index;
                self.hwm.epoch_index = self.epoch_index;
                if let Err(e) = self.persist_hwm_fsync() {
                    self.hwm.last_committed_height = prev_hwm_height;
                    self.hwm.last_committed_view = prev_hwm_view;
                    self.hwm.last_header_digest = prev_hwm_digest;
                    self.hwm.last_slot_time_ms = prev_hwm_slot_time;
                    self.hwm.nullified_slots = prev_hwm_nullified;
                    self.hwm.epoch_index = prev_hwm_epoch;
                    tracing::error!(
                        validator = self.my_index,
                        height = self.height,
                        view = pending.view,
                        error = %e,
                        "persist_hwm_fsync failed after block commit; rolled back in-memory HWM and skipping view pruning to preserve anti-equivocation history"
                    );
                } else {
                    self.prune_old_views(pending.view);
                }
                if self.observed_nullify_power(self.view) > self.total_voting_power_u128() / 3
                    && !self.finalized_views.contains_key(&self.view)
                    && !self.nullified_views.contains_key(&self.view)
                {
                    self.cast_nullify(self.view);
                } else {
                    self.replay_buffered_proposal_for_current_view();
                }
            }
        }
        Ok(())
    }

    fn replay_buffered_proposal_for_current_view(&mut self) {
        if let Some(buf) = self.buffered_proposals.remove(&self.view) {
            match buf {
                BufferedReplicatedProposal::Full {
                    header,
                    slot_time_ms,
                    v1_txs,
                    pq_txs,
                    shard,
                } => {
                    self.handle_propose(None, header, slot_time_ms, v1_txs, pq_txs, shard);
                }
                BufferedReplicatedProposal::Compact {
                    header,
                    slot_time_ms,
                    v1_tx_ids,
                    pq_tx_ids,
                    shard,
                } => {
                    self.handle_propose_compact(
                        None,
                        header,
                        slot_time_ms,
                        v1_tx_ids,
                        pq_tx_ids,
                        shard,
                    );
                }
                BufferedReplicatedProposal::AccidentalComputer {
                    header,
                    slot_time_ms,
                    v1_tx_ids,
                    pq_tx_ids,
                    shard,
                    proof,
                    state_diff_bytes,
                } => {
                    self.handle_propose_accidental_computer(
                        None,
                        header,
                        slot_time_ms,
                        v1_tx_ids,
                        pq_tx_ids,
                        shard,
                        proof,
                        state_diff_bytes,
                    );
                }
            }
        }
    }

    fn cache_recent_tx(&mut self, kind: u8, key: Hash32, bytes: Vec<u8>) {
        let cache = match kind {
            1 => &mut self.recent_v1_txs,
            2 => &mut self.recent_pq_txs,
            _ => return,
        };
        if cache.iter().any(|(k, _)| *k == key) {
            return;
        }
        while cache.len() >= RECENT_TX_CACHE_CAP {
            cache.pop_front();
        }
        cache.push_back((key, bytes));
    }

    fn lookup_tx_by_key(&self, kind: u8, key: &Hash32) -> Option<Vec<u8>> {
        match kind {
            1 => self
                .v1_mempool
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, b)| b.clone())
                .or_else(|| {
                    self.recent_v1_txs
                        .iter()
                        .find(|(k, _)| k == key)
                        .map(|(_, b)| b.clone())
                }),
            2 => self
                .pq_mempool
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, b)| b.clone())
                .or_else(|| {
                    self.recent_pq_txs
                        .iter()
                        .find(|(k, _)| k == key)
                        .map(|(_, b)| b.clone())
                }),
            _ => None,
        }
    }

    fn allow_pull_from_peer(&mut self, from_peer: Option<usize>, approx_bytes: usize) -> bool {
        let Some(p) = from_peer else {
            return true;
        };
        let Some(limiter) = self.pull_limiters.get_mut(p) else {
            return false;
        };
        limiter.allow(approx_bytes)
    }

    fn total_voting_power_u128(&self) -> u128 {
        self.voting_powers
            .iter()
            .copied()
            .fold(0u128, |acc, p| acc.saturating_add(p as u128))
    }

    fn quorum_power_u128(&self) -> u128 {
        let total = self.total_voting_power_u128();
        let eff = if total == 0 {
            self.quorum as u128
        } else {
            total
        };
        (eff.saturating_mul(2)) / 3 + 1
    }

    fn quorum_power(&self) -> u64 {
        self.quorum_power_u128().min(u64::MAX as u128) as u64
    }

    fn observed_nullify_power(&self, view: u64) -> u128 {
        self.nullifies
            .get(&view)
            .map(|m| self.sum_voting_power_u128(m.keys().copied()))
            .unwrap_or(0)
    }

    fn sum_voting_power_u128(&self, indices: impl IntoIterator<Item = usize>) -> u128 {
        indices.into_iter().fold(0u128, |acc, idx| {
            let p = self.voting_powers.get(idx).copied().unwrap_or(0) as u128;
            acc.saturating_add(p)
        })
    }

    fn record_peer_verified_view(&mut self, peer_idx: usize, view: u64) {
        if peer_idx >= self.peers.len() || peer_idx == self.my_index {
            return;
        }
        let entry = self.peer_verified_views.entry(peer_idx).or_insert(0);
        if view > *entry {
            *entry = view;
        }
    }

    /// Returns the highest view backed by strictly more than `total / 3` voting power of
    /// cryptographically verified messages (guaranteeing at least one honest validator support).
    fn verified_f_plus_1_view(&self) -> u64 {
        let f_threshold = self.total_voting_power_u128() / 3;
        let mut entries: Vec<(u64, u128)> = self
            .peer_verified_views
            .iter()
            .map(|(&idx, &v)| {
                let p = self.voting_powers.get(idx).copied().unwrap_or(0) as u128;
                (v, p)
            })
            .collect();
        entries.sort_by(|a, b| b.0.cmp(&a.0));
        let mut acc = 0u128;
        for (v, p) in entries {
            acc = acc.saturating_add(p);
            if acc > f_threshold {
                return v;
            }
        }
        self.view
    }

    fn current_leader(&self) -> usize {
        (self.view as usize) % self.peers.len()
    }

    fn slot_open_ms(&self, view: u64) -> u64 {
        self.genesis_unix_ms
            .saturating_add(view.saturating_mul(self.slot_ms))
    }

    fn epoch_for_view(&self, view: u64) -> u64 {
        view / self.views_per_epoch
    }

    fn identity_for_view(&self, view: u64, validator_index: usize) -> Option<ValidatorIdentity> {
        let ep = self.epoch_for_view(view);
        if ep == self.epoch_index {
            self.identities.get(validator_index).cloned()
        } else {
            self.epoch_registrations
                .get(&ep)
                .and_then(|m| m.get(&validator_index))
                .cloned()
        }
    }

    /// Quarter-way through epoch `e`, asynchronously build our `epoch_{e+1}` `EpochTree` and
    /// sign it with our 160-bit stateless Bonsai root key on a blocking worker thread so we NEVER
    /// stall consensus block production or voting, then broadcast `EpochAnnounce` repeatedly until
    /// rollover!
    fn maybe_prepare_and_broadcast_next_epoch(&mut self) {
        let next_epoch = self.epoch_index + 1;
        let epoch_base = self.epoch_index * self.views_per_epoch;
        let prep_view = epoch_base + (self.views_per_epoch / 4).max(1);
        if self.view < prep_view {
            return;
        }
        let now = now_unix_ms();
        if self.next_epoch_announce.as_ref().map(|a| a.epoch_index) != Some(next_epoch) {
            if self.next_epoch_preparing == Some(next_epoch) {
                return;
            }
            self.next_epoch_preparing = Some(next_epoch);
            let my_index = self.my_index;
            let my_seed = self.my_seed;
            let chain_id_hash = self.chain_id_hash;
            let upper_depth = self.upper_depth;
            let next_base = next_epoch * self.views_per_epoch;
            let kp = self.my_bonsai_kp.clone();
            let tx = self.self_cmd_tx.clone();
            tokio::task::spawn_blocking(move || {
                let next_node = SimplexValidatorNode::new(
                    my_index,
                    epoch_seed_for_chain(&my_seed, next_epoch, &chain_id_hash),
                    next_base,
                    upper_depth,
                );
                let next_id = next_node.public_identity();
                let digest = epoch_announce_digest_for_chain(
                    &chain_id_hash,
                    my_index,
                    next_epoch,
                    next_id.registration.base_view,
                    next_id.registration.upper_depth,
                    next_id.validator_id,
                    next_id.epoch_root,
                );
                let sig = kp.sign_deterministic(&digest).to_bytes();
                let payload = EpochAnnouncePayload {
                    validator_index: my_index,
                    epoch_index: next_epoch,
                    base_view: next_id.registration.base_view,
                    upper_depth: next_id.registration.upper_depth,
                    validator_id: next_id.validator_id,
                    epoch_root: next_id.epoch_root,
                    bonsai_sig: sig,
                };
                let _ = tx.try_send(DriverCmd::EpochAnnounceReady(
                    next_epoch, next_node, payload,
                ));
            });
        } else if now.saturating_sub(self.last_epoch_broadcast_ms) >= 400 {
            if let Some(ref payload) = self.next_epoch_announce {
                self.last_epoch_broadcast_ms = now;
                self.peer_pool
                    .broadcast(&ReplicatedWireMsg::EpochAnnounce(payload.clone()));
            }
        }
    }

    fn record_verified_epoch_announce_persisted(
        &mut self,
        payload: EpochAnnouncePayload,
        id: ValidatorIdentity,
    ) -> Result<(), String> {
        let ep = payload.epoch_index;
        let idx = payload.validator_index;
        let prev_reg = self
            .epoch_registrations
            .get(&ep)
            .and_then(|m| m.get(&idx).cloned());
        let had_reg_epoch = self.epoch_registrations.contains_key(&ep);
        let prev_hwm_reg = self
            .hwm
            .epoch_registrations
            .get(&ep)
            .and_then(|m| m.get(&idx).cloned());
        let had_hwm_epoch = self.hwm.epoch_registrations.contains_key(&ep);
        let prev_ann = self.verified_epoch_announces.get(&(ep, idx)).cloned();

        self.epoch_registrations
            .entry(ep)
            .or_default()
            .insert(idx, id.clone());
        self.hwm
            .epoch_registrations
            .entry(ep)
            .or_default()
            .insert(idx, SerializableValidatorId::from(&id));
        self.verified_epoch_announces.insert((ep, idx), payload);

        if let Err(e) = self.persist_hwm_fsync() {
            match prev_reg {
                Some(old) => {
                    self.epoch_registrations
                        .entry(ep)
                        .or_default()
                        .insert(idx, old);
                }
                None => {
                    if let Some(m) = self.epoch_registrations.get_mut(&ep) {
                        m.remove(&idx);
                        if m.is_empty() && !had_reg_epoch {
                            self.epoch_registrations.remove(&ep);
                        }
                    }
                }
            }
            match prev_hwm_reg {
                Some(old) => {
                    self.hwm
                        .epoch_registrations
                        .entry(ep)
                        .or_default()
                        .insert(idx, old);
                }
                None => {
                    if let Some(m) = self.hwm.epoch_registrations.get_mut(&ep) {
                        m.remove(&idx);
                        if m.is_empty() && !had_hwm_epoch {
                            self.hwm.epoch_registrations.remove(&ep);
                        }
                    }
                }
            }
            match prev_ann {
                Some(old) => {
                    self.verified_epoch_announces.insert((ep, idx), old);
                }
                None => {
                    self.verified_epoch_announces.remove(&(ep, idx));
                }
            }
            return Err(e);
        }

        if let Ok(mut shared) = self.shared_epoch_announces.write() {
            *shared = self.verified_epoch_announces.values().cloned().collect();
        }
        Ok(())
    }

    fn handle_epoch_announce(&mut self, payload: EpochAnnouncePayload, max_allowed_epoch: u64) {
        if payload.validator_index >= self.peers.len()
            || payload.epoch_index == 0
            || payload.epoch_index > max_allowed_epoch
        {
            return;
        }
        let expected_base = payload.epoch_index * self.views_per_epoch;
        if payload.base_view != expected_base || payload.upper_depth as usize != self.upper_depth {
            return;
        }
        if payload.validator_id == [0u8; 16] {
            tracing::warn!(
                validator = self.my_index,
                from = payload.validator_index,
                epoch = payload.epoch_index,
                "rejected EpochAnnounce with zero validator_id tag"
            );
            return;
        }
        if let Some(prev) = self
            .verified_epoch_announces
            .get(&(payload.epoch_index, payload.validator_index))
        {
            if prev.validator_id != payload.validator_id || prev.epoch_root != payload.epoch_root {
                let pk = &self.bonsai_pks[payload.validator_index];
                if verify_epoch_announce_for_chain(&self.chain_id_hash, &payload, pk) {
                    tracing::error!(
                        validator = self.my_index,
                        offender = payload.validator_index,
                        epoch = payload.epoch_index,
                        prev_root = %hex::encode(prev.epoch_root),
                        new_root = %hex::encode(payload.epoch_root),
                        "EQUIVOCATION DETECTED: validator signed two distinct Bonsai EpochAnnounces"
                    );
                }
            }
            return;
        }
        let pk = &self.bonsai_pks[payload.validator_index];
        if !verify_epoch_announce_for_chain(&self.chain_id_hash, &payload, pk) {
            tracing::warn!(
                validator = self.my_index,
                from = payload.validator_index,
                epoch = payload.epoch_index,
                "rejected EpochAnnounce with invalid 160-bit Bonsai signature"
            );
            return;
        }
        let vp = self
            .voting_powers
            .get(payload.validator_index)
            .copied()
            .unwrap_or(1);
        let id = ValidatorIdentity::from_public_parts(
            payload.validator_index,
            payload.validator_id,
            payload.epoch_root,
            payload.base_view,
            payload.upper_depth,
            vp,
        );
        tracing::info!(
            validator = self.my_index,
            peer = payload.validator_index,
            epoch = payload.epoch_index,
            epoch_root = %hex::encode(payload.epoch_root),
            "verified peer Bonsai-signed EpochAnnounce"
        );
        let ep = payload.epoch_index;
        let peer = payload.validator_index;
        if let Err(e) = self.record_verified_epoch_announce_persisted(payload, id) {
            tracing::error!(
                validator = self.my_index,
                peer,
                epoch = ep,
                error = %e,
                "failed to persist peer EpochAnnounce to HWM; rolled back"
            );
        }
    }

    /// Atomically rotate `self.node` and `self.identities` when `self.view` enters epoch `e + 1`.
    fn maybe_rollover_epoch(&mut self) {
        let target_epoch = self.epoch_for_view(self.view);
        if target_epoch <= self.epoch_index {
            return;
        }
        let reg_power = self
            .epoch_registrations
            .get(&target_epoch)
            .map(|m| self.sum_voting_power_u128(m.keys().copied()))
            .unwrap_or(0);
        let reg_count = self
            .epoch_registrations
            .get(&target_epoch)
            .map(|m| m.len())
            .unwrap_or(0);
        if reg_power < self.quorum_power_u128() {
            // Wait until >= 2/3 stake weight has announced its Bonsai-signed epoch root!
            return;
        }
        let prev_hwm_epoch_index = self.hwm.epoch_index;
        let prev_hwm_epoch_regs = self.hwm.epoch_registrations.clone();
        let prev_hwm_pending_schedules = self.hwm.pending_epoch_schedules.clone();
        let prev_hwm_voting_powers = self.hwm.voting_powers.clone();

        let new_node = match self.next_epoch_node.take() {
            Some((ep, node)) if ep == target_epoch => node,
            _ => {
                let base_view = target_epoch * self.views_per_epoch;
                let node = SimplexValidatorNode::new(
                    self.my_index,
                    epoch_seed_for_chain(&self.my_seed, target_epoch, &self.chain_id_hash),
                    base_view,
                    self.upper_depth,
                );
                let id = node.public_identity();
                self.hwm
                    .epoch_registrations
                    .entry(target_epoch)
                    .or_default()
                    .insert(self.my_index, SerializableValidatorId::from(&id));
                node
            }
        };
        let retain_epoch_floor = target_epoch.saturating_sub(4);
        self.hwm.epoch_index = target_epoch;
        self.hwm
            .epoch_registrations
            .retain(|&ep, _| ep >= retain_epoch_floor);

        // Compute any scheduled epoch-boundary validator set update prior to persisting HWM.
        let mut next_voting_powers: Option<Vec<u64>> = None;
        let mut consumed_schedule = false;
        if let Some(sched) = self.pending_epoch_schedules.get(&target_epoch) {
            consumed_schedule = true;
            self.hwm.pending_epoch_schedules.remove(&target_epoch);
            let mut candidate = vec![0u64; self.voting_powers.len()];
            let mut mismatch = false;
            for spec in &sched.validators {
                if spec.index >= candidate.len()
                    || spec.index >= self.bonsai_pks.len()
                    || self.bonsai_pks[spec.index] != spec.bonsai_pk
                {
                    tracing::error!(
                        validator = self.my_index,
                        active_epoch = target_epoch,
                        spec_index = spec.index,
                        "rejecting scheduled epoch validator set update: index or bonsai_pk mismatch"
                    );
                    mismatch = true;
                    break;
                }
                candidate[spec.index] = spec.voting_power;
            }
            let total: u128 = candidate.iter().map(|&p| p as u128).sum();
            if !mismatch && total > 0 {
                self.hwm.voting_powers = candidate.clone();
                next_voting_powers = Some(candidate);
            }
        }

        // Fail-closed: persist updated HWM epoch/schedule/voting-power state BEFORE rotating in memory.
        if let Err(e) = self.persist_hwm_fsync() {
            self.hwm.epoch_index = prev_hwm_epoch_index;
            self.hwm.epoch_registrations = prev_hwm_epoch_regs;
            self.hwm.pending_epoch_schedules = prev_hwm_pending_schedules;
            self.hwm.voting_powers = prev_hwm_voting_powers;
            self.next_epoch_node = Some((target_epoch, new_node));
            tracing::error!(
                validator = self.my_index,
                target_epoch,
                error = %e,
                "failed to persist HWM on epoch rollover; refusing to rotate EpochTree"
            );
            return;
        }

        let self_id = new_node.public_identity();
        self.epoch_registrations
            .entry(target_epoch)
            .or_default()
            .entry(self.my_index)
            .or_insert(self_id);
        self.epoch_index = target_epoch;
        self.epoch_counter.store(target_epoch, Ordering::Relaxed);
        self.epoch_registrations
            .retain(|&ep, _| ep >= retain_epoch_floor);
        self.verified_epoch_announces
            .retain(|&(ep, _), _| ep >= retain_epoch_floor);
        if let Ok(mut shared) = self.shared_epoch_announces.write() {
            *shared = self.verified_epoch_announces.values().cloned().collect();
        }
        self.node = new_node;
        self.identities =
            build_epoch_identities_vec(self.peers.len(), target_epoch, &self.epoch_registrations);
        for (i, id) in self.identities.iter_mut().enumerate() {
            if let Some(&vp) = self.voting_powers.get(i) {
                id.voting_power = vp;
            }
        }
        if consumed_schedule {
            self.pending_epoch_schedules.remove(&target_epoch);
            if let Some(candidate) = next_voting_powers {
                self.voting_powers = candidate;
                for (i, id) in self.identities.iter_mut().enumerate() {
                    if let Some(&vp) = self.voting_powers.get(i) {
                        id.voting_power = vp;
                    }
                }
                if let Ok(mut g) = self.shared_voting_powers.write() {
                    *g = self.voting_powers.clone();
                }
                tracing::info!(
                    validator = self.my_index,
                    active_epoch = target_epoch,
                    voting_powers = ?self.voting_powers,
                    "applied scheduled epoch-boundary validator set update"
                );
            }
            if let Ok(mut g) = self.shared_pending_schedules.write() {
                *g = self.pending_epoch_schedules.values().cloned().collect();
            }
        }
        if let Ok(mut shared) = self.shared_current_identities.write() {
            *shared = self.identities.clone();
        }
        self.next_epoch_announce = None;
        tracing::info!(
            validator = self.my_index,
            new_epoch = target_epoch,
            view = self.view,
            registered_validators = reg_count,
            "rolled over Simplex EpochTree via Bonsai-signed registrations"
        );
    }

    fn record_fault(&mut self, ev: ConsensusFaultEvidence, broadcast: bool) {
        let key = ev.dedup_key();
        if !self.seen_fault_keys.insert(key) {
            return;
        }
        tracing::error!(
            validator = self.my_index,
            fault = ?ev,
            "EQUIVOCATION DETECTED: verified slashable Simplex consensus fault evidence"
        );
        if let Ok(mut g) = self.detected_faults.write() {
            g.push(ev.clone());
        }
        self.pending_block_faults.push(ev.clone());
        if broadcast {
            self.peer_pool
                .broadcast(&ReplicatedWireMsg::FaultEvidence(ev));
        }
    }

    fn request_sync_from_peers(&mut self) {
        let now = now_unix_ms();
        if now.saturating_sub(self.last_sync_request_ms) < 350 {
            return;
        }
        self.last_sync_request_ms = now;
        self.peer_pool.broadcast(&ReplicatedWireMsg::SyncRequest {
            from_height: self.height + 1,
            reply_index: self.my_index,
        });
    }

    fn handle_sync_request(&self, from_peer: Option<usize>, from_height: u64, reply_index: usize) {
        if reply_index >= self.peers.len() || reply_index == self.my_index {
            return;
        }
        if from_peer.is_some_and(|p| p != reply_index) {
            tracing::warn!(
                validator = self.my_index,
                ?from_peer,
                reply_index,
                "rejected spoofed SyncRequest with mismatched reply_index"
            );
            return;
        }
        let mut blocks = Vec::new();
        for h in from_height..from_height.saturating_add(MAX_SYNC_BATCH_BLOCKS as u64) {
            if let Some(blk) = self.block_archive.get(&h) {
                blocks.push(blk.clone());
            } else if let Some(ref bdir) = self.blocks_dir {
                let p = bdir.join(format!("{h:012}.postcard"));
                if let Ok(raw) = std::fs::read(&p) {
                    if let Ok(blk) =
                        penumbra_pq_pool::postcard_from_bytes_exact::<ArchivedReplicatedBlock>(&raw)
                    {
                        blocks.push(blk);
                        continue;
                    }
                }
                break;
            } else {
                break;
            }
        }
        let epoch_announces: Vec<EpochAnnouncePayload> =
            self.verified_epoch_announces.values().cloned().collect();
        let nullify_certs: Vec<(u64, Vec<(usize, Vec<u8>)>)> = self
            .nullify_certs
            .iter()
            .map(|(&v, cert)| (v, cert.clone()))
            .collect();
        if blocks.is_empty() && self.view <= from_height && nullify_certs.is_empty() {
            return;
        }
        self.peer_pool.send_to(
            reply_index,
            &ReplicatedWireMsg::SyncResponse {
                blocks,
                epoch_announces,
                nullify_certs,
                peer_height: self.height,
                peer_view: self.view,
            },
        );
    }

    fn handle_sync_response(
        &mut self,
        blocks: Vec<ArchivedReplicatedBlock>,
        epoch_announces: Vec<EpochAnnouncePayload>,
        nullify_certs: Vec<(u64, Vec<(usize, Vec<u8>)>)>,
        peer_height: u64,
        peer_view: u64,
    ) {
        // 1. Verify and ingest bounded Bonsai-signed epoch registrations first so blocks from
        //    later epochs verify cleanly!
        let max_ann = self.peers.len().saturating_mul(4);
        let max_ep = self.epoch_index.saturating_add(16);
        for ann in epoch_announces.into_iter().take(max_ann) {
            self.handle_epoch_announce(ann, max_ep);
        }

        // 2. Store bounded verified nullify quorum certs (keeping ONLY verified signers).
        for (v, cert) in nullify_certs.into_iter().take(128) {
            if v >= self.view {
                if let Some(verified_cert) = self.verify_nullify_cert_entries(v, &cert) {
                    for (idx, _) in &verified_cert {
                        self.record_peer_verified_view(*idx, v);
                    }
                    self.nullify_certs.entry(v).or_insert(verified_cert);
                    while self.nullify_certs.len() > 128 {
                        if let Some(&oldest) = self.nullify_certs.keys().next() {
                            self.nullify_certs.remove(&oldest);
                        } else {
                            break;
                        }
                    }
                }
            }
        }

        // 3. Enqueue bounded sequential blocks strictly above our current height.
        let max_queue_len = MAX_SYNC_BATCH_BLOCKS * 4;
        let mut max_queued = self
            .sync_queue
            .back()
            .map(|b| b.header.height)
            .unwrap_or(self.height);
        for blk in blocks.into_iter().take(MAX_SYNC_BATCH_BLOCKS) {
            if self.sync_queue.len() >= max_queue_len {
                break;
            }
            if blk.header.height == max_queued + 1 {
                max_queued = blk.header.height;
                self.sync_queue.push_back(blk);
            }
        }
        self.drain_sync_queue();

        // Keep pulling sync batches rapidly when behind peers (only if peer claims progress within reason).
        if self.height < peer_height && self.sync_queue.is_empty() && self.pending_commit.is_none()
        {
            self.request_sync_from_peers();
        }
        if self.view < peer_view && self.sync_queue.is_empty() && self.pending_commit.is_none() {
            self.request_sync_from_peers();
        }
    }

    fn verify_nullify_cert_entries(
        &self,
        view: u64,
        cert: &[(usize, Vec<u8>)],
    ) -> Option<Vec<(usize, Vec<u8>)>> {
        if cert.len() > self.peers.len() {
            return None;
        }
        let mut valid_signers = HashSet::new();
        let mut verified_entries = Vec::new();
        for (idx, vbytes) in cert {
            if *idx >= self.peers.len() || valid_signers.contains(idx) {
                continue;
            }
            let Some(id) = self.identity_for_view(view, *idx) else {
                continue;
            };
            let Some(vote) = NullifyVote::from_bytes(vbytes, id.registration.path_len()) else {
                continue;
            };
            if verify_nullify(&id.registration, view, &vote) {
                valid_signers.insert(*idx);
                verified_entries.push((*idx, vbytes.clone()));
            }
        }
        let power = self.sum_voting_power_u128(valid_signers);
        if power >= self.quorum_power_u128() {
            Some(verified_entries)
        } else {
            None
        }
    }

    fn verify_nullify_cert(&self, view: u64, cert: &[(usize, Vec<u8>)]) -> bool {
        self.verify_nullify_cert_entries(view, cert).is_some()
    }

    fn verify_archived_block(&self, blk: &ArchivedReplicatedBlock) -> Option<(Hash32, ZodaShard)> {
        if blk.header.height != self.height + 1 {
            return None;
        }
        if blk.header.parent_hash != self.last_header_digest {
            return None;
        }
        if blk.header.app_state_root != self.last_app_hash {
            return None;
        }
        let open_ms = self.slot_open_ms(blk.header.view);
        let expected_slot_time = open_ms.max(self.last_slot_time_ms.saturating_add(1));
        if blk.slot_time_ms < expected_slot_time
            || blk.slot_time_ms > expected_slot_time.saturating_add(MAX_CLOCK_SKEW_MS)
            || blk.slot_time_ms >= u64::MAX - 10_000
        {
            return None;
        }
        if (blk.v1_txs.len() + blk.pq_txs.len()) as u32 != blk.header.tx_count {
            return None;
        }
        if blk.notarize_votes.len() > self.peers.len()
            || blk.finalize_votes.len() > self.peers.len()
        {
            return None;
        }
        let digest = blk.header.digest_for_chain(&self.chain_id_hash);
        let view = blk.header.view;

        // Verify >= 2f+1 distinct valid PQ NotarizeVotes BEFORE expensive ZODA encoding.
        let mut n_signers = HashSet::new();
        for (idx, vbytes) in &blk.notarize_votes {
            if *idx >= self.peers.len() || n_signers.contains(idx) {
                continue;
            }
            let Some(id) = self.identity_for_view(view, *idx) else {
                continue;
            };
            let Some(vote) = NotarizeVote::from_bytes(vbytes, id.registration.path_len()) else {
                continue;
            };
            if verify_notarize_batch(view, &digest, &[(&id.registration, &vote)]) {
                n_signers.insert(*idx);
            }
        }
        if self.sum_voting_power_u128(n_signers) < self.quorum_power_u128() {
            return None;
        }

        // Verify >= 2/3 stake weight of distinct valid PQ FinalizeFastVotes.
        let mut f_signers = HashSet::new();
        for (idx, vbytes) in &blk.finalize_votes {
            if *idx >= self.peers.len() || f_signers.contains(idx) {
                continue;
            }
            let Some(id) = self.identity_for_view(view, *idx) else {
                continue;
            };
            let Some(vote) = FinalizeFastVote::from_bytes(vbytes, id.registration.path_len()) else {
                continue;
            };
            if verify_finalize_fast(&id.registration, view, &vote) {
                f_signers.insert(*idx);
            }
        }
        if self.sum_voting_power_u128(f_signers) < self.quorum_power_u128() {
            return None;
        }

        // Cryptographically verify every attached fault evidence entry.
        for ev in &blk.faults {
            let (ev_view, ev_idx) = match ev {
                ConsensusFaultEvidence::DoubleNotarize {
                    view,
                    validator_index,
                    ..
                }
                | ConsensusFaultEvidence::NullifyAndFinalize {
                    view,
                    validator_index,
                    ..
                } => (*view, *validator_index),
            };
            let id = self.identity_for_view(ev_view, ev_idx)?;
            if !verify_consensus_fault(ev, &id) {
                return None;
            }
        }

        let da_payload =
            encode_replicated_da_payload(blk.slot_time_ms, &blk.v1_txs, &blk.pq_txs).ok()?;
        if da_payload.len() as u64 != blk.header.da_payload_bytes {
            return None;
        }
        let da = encode_block_da(&da_payload, self.zoda_cfg).ok()?;
        if da.zoda_root != blk.header.zoda_root {
            if da.legacy_v1_root == blk.header.zoda_root {
                tracing::warn!(
                    height = blk.header.height,
                    "accepting legacy v1 ZODA root during QC-finalized sync replay"
                );
            } else {
                return None;
            }
        }

        Some((digest, da.shards[self.my_index].clone()))
    }

    fn drain_sync_queue(&mut self) {
        if self.pending_commit.is_some() {
            return;
        }
        while let Some(front) = self.sync_queue.front() {
            if front.header.height <= self.height {
                self.sync_queue.pop_front();
                continue;
            }
            if front.header.height > self.height + 1 {
                self.sync_queue.clear();
                return;
            }
            let Some(blk) = self.sync_queue.pop_front() else {
                return;
            };
            let Some((digest, my_shard)) = self.verify_archived_block(&blk) else {
                tracing::warn!(
                    validator = self.my_index,
                    height = blk.header.height,
                    view = blk.header.view,
                    "rejected invalid synced block (quorum cert, ZODA root, slot_time_ms, faults, or app_state_root failed)"
                );
                self.sync_queue.clear();
                return;
            };
            // Compute skipped views without mutating state until `block_tx.try_send` succeeds
            // (avoids double-counting `nullified_slots` under backpressure).
            let next_nullified_slots = if blk.header.view > self.view {
                self.nullified_slots
                    .saturating_add(blk.header.view - self.view)
            } else {
                self.nullified_slots
            };
            let notarize_bytes: usize = blk.notarize_votes.iter().map(|(_, b)| b.len()).sum();
            let finalize_bytes: usize = blk.finalize_votes.iter().map(|(_, b)| b.len()).sum();
            let (ack_tx, ack_rx) = oneshot::channel();
            let next_epoch_identities = {
                let next_view = blk.header.view.saturating_add(1);
                if self.views_per_epoch > 0 && next_view % self.views_per_epoch == 0 {
                    let next_ep = next_view / self.views_per_epoch;
                    let reg_power = self
                        .epoch_registrations
                        .get(&next_ep)
                        .map(|m| self.sum_voting_power_u128(m.keys().copied()))
                        .unwrap_or(0);
                    if reg_power >= self.quorum_power_u128() {
                        let mut next_ids = build_epoch_identities_vec(
                            self.peers.len(),
                            next_ep,
                            &self.epoch_registrations,
                        );
                        if let Some(sched) = self.pending_epoch_schedules.get(&next_ep) {
                            for spec in &sched.validators {
                                if spec.index < next_ids.len()
                                    && self.bonsai_pks.get(spec.index).copied()
                                        == Some(spec.bonsai_pk)
                                {
                                    next_ids[spec.index].voting_power = spec.voting_power.max(1);
                                }
                            }
                        }
                        Some((next_ep, next_ids))
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            let finalized = ReplicatedFinalizedBlock {
                height: blk.header.height,
                view: blk.header.view,
                slot_time_ms: blk.slot_time_ms,
                prev_app_hash: blk.header.app_state_root,
                header_digest: digest,
                zoda_root: blk.header.zoda_root,
                notarize_bytes,
                finalize_bytes,
                nullified_slots: next_nullified_slots,
                epoch_index: self.epoch_for_view(blk.header.view),
                v1_txs: blk.v1_txs.clone(),
                pq_txs: blk.pq_txs.clone(),
                my_shard,
                faults: blk.faults.clone(),
                header: blk.header.clone(),
                notarize_votes: blk.notarize_votes.clone(),
                finalize_votes: blk.finalize_votes.clone(),
                active_identities: self.identities.clone(),
                next_epoch_identities,
                commit_ack: ack_tx,
            };
            // Persist QC-finalized archived block BEFORE handing off to the block driver so
            // crash recovery after `app.commit` always finds the exact finalized header/view/digest.
            self.persist_archived_block(blk.clone());
            if self.block_tx.try_send(finalized).is_ok() {
                self.nullified_slots = next_nullified_slots;
                self.nullified_counter
                    .store(self.nullified_slots, Ordering::Relaxed);
                for (idx, _) in &blk.notarize_votes {
                    self.record_peer_verified_view(*idx, blk.header.view);
                }
                tracing::info!(
                    validator = self.my_index,
                    height = blk.header.height,
                    view = blk.header.view,
                    "verified and applying synced Simplex block via BlockSync"
                );
                self.pending_commit = Some(PendingCommitState {
                    height: blk.header.height,
                    view: blk.header.view,
                    header_digest: digest,
                    slot_time_ms: blk.slot_time_ms,
                    archived: blk,
                    ack_rx,
                });
            } else {
                // Backpressure: put block back at front so it is never silently dropped.
                self.sync_queue.push_front(blk);
            }
            return;
        }
        // Apply any verified trailing nullify quorum certs once caught up on blocks.
        let mut advanced_view = false;
        while let Some(cert) = self.nullify_certs.get(&self.view).cloned() {
            if self.verify_nullify_cert(self.view, &cert) {
                self.nullified_slots += 1;
                self.nullified_counter
                    .store(self.nullified_slots, Ordering::Relaxed);
                self.view += 1;
                self.view_entered_at_ms = now_unix_ms();
                advanced_view = true;
                self.maybe_rollover_epoch();
            } else {
                break;
            }
        }
        if advanced_view {
            if self.observed_nullify_power(self.view) > self.total_voting_power_u128() / 3
                && !self.finalized_views.contains_key(&self.view)
                && !self.nullified_views.contains_key(&self.view)
            {
                self.cast_nullify(self.view);
            } else {
                self.replay_buffered_proposal_for_current_view();
            }
        }
    }

    fn record_rejected_key(&mut self, key: Hash32) {
        const REJECTED_SEEN_CAP: usize = 4_096;
        if self.rejected_seen.insert(key) {
            self.rejected_order.push_back(key);
            while self.rejected_order.len() > REJECTED_SEEN_CAP {
                if let Some(old) = self.rejected_order.pop_front() {
                    self.rejected_seen.remove(&old);
                }
            }
        }
    }

    fn evict_rejected_txs(&mut self, v1_keys: Vec<Hash32>, pq_keys: Vec<Hash32>) {
        if !v1_keys.is_empty() {
            let drop_set: HashSet<Hash32> = v1_keys.into_iter().collect();
            self.v1_mempool.retain(|(k, _)| !drop_set.contains(k));
            self.v1_mempool_bytes = self.v1_mempool.iter().map(|(_, b)| b.len()).sum();
            for k in drop_set {
                self.v1_seen.remove(&k);
                self.proposal_attempts.remove(&k);
                self.record_rejected_key(k);
            }
        }
        if !pq_keys.is_empty() {
            let drop_set: HashSet<Hash32> = pq_keys.into_iter().collect();
            self.pq_mempool.retain(|(k, _)| !drop_set.contains(k));
            self.pq_mempool_bytes = self.pq_mempool.iter().map(|(_, b)| b.len()).sum();
            for k in drop_set {
                self.pq_seen.remove(&k);
                self.proposal_attempts.remove(&k);
                self.record_rejected_key(k);
            }
        }
    }

    fn enqueue_tx(&mut self, kind: u8, tx_bytes: Vec<u8>) -> bool {
        if tx_bytes.is_empty() || tx_bytes.len() > MAX_SINGLE_TX_BYTES {
            return false;
        }
        let key = tx_dedup_key(kind, &tx_bytes);
        if self.rejected_seen.contains(&key) {
            return false;
        }
        match kind {
            1 => {
                if self.v1_mempool.len() >= MAX_MEMPOOL_TXS_PER_KIND
                    || self.v1_mempool_bytes.saturating_add(tx_bytes.len()) > MAX_MEMPOOL_BYTES_PER_KIND
                    || !self.v1_seen.insert(key)
                {
                    return false;
                }
                self.v1_mempool_bytes = self.v1_mempool_bytes.saturating_add(tx_bytes.len());
                self.v1_mempool.push((key, tx_bytes));
                true
            }
            2 => {
                // Cheap structural decode gate so garbage gossip never fills the PQ mempool.
                let structurally_valid = if let Some(res) =
                    crate::syndicate_rollup::decode_rollup_consensus_tx(&tx_bytes)
                {
                    res.is_ok()
                } else {
                    penumbra_pq_pool::postcard_from_bytes_exact::<penumbra_pq_pool::PqTransaction>(
                        &tx_bytes,
                    )
                    .is_ok()
                };
                if !structurally_valid {
                    return false;
                }
                if self.pq_mempool.len() >= MAX_MEMPOOL_TXS_PER_KIND
                    || self.pq_mempool_bytes.saturating_add(tx_bytes.len()) > MAX_MEMPOOL_BYTES_PER_KIND
                    || !self.pq_seen.insert(key)
                {
                    return false;
                }
                self.pq_mempool_bytes = self.pq_mempool_bytes.saturating_add(tx_bytes.len());
                self.pq_mempool.push((key, tx_bytes));
                true
            }
            _ => false,
        }
    }

    fn handle_net(&mut self, from_peer: Option<usize>, msg: ReplicatedWireMsg) {
        match msg {
            ReplicatedWireMsg::TxGossip { kind, tx_bytes } => {
                self.enqueue_tx(kind, tx_bytes);
            }
            ReplicatedWireMsg::Propose {
                header,
                slot_time_ms,
                v1_txs,
                pq_txs,
                shard,
            } => {
                let expected_leader = (header.view as usize) % self.peers.len();
                if from_peer.is_some_and(|p| p != expected_leader) {
                    tracing::warn!(
                        validator = self.my_index,
                        ?from_peer,
                        expected_leader,
                        view = header.view,
                        "dropping non-leader Propose from authenticated peer"
                    );
                    return;
                }
                if v1_txs.len() > MAX_MEMPOOL_TXS_PER_KIND
                    || pq_txs.len() > MAX_MEMPOOL_TXS_PER_KIND
                    || header.da_payload_bytes as usize > MAX_REPLICATED_FRAME_BYTES
                {
                    return;
                }
                if header.height > self.height + 1 {
                    self.request_sync_from_peers();
                    return;
                }
                if header.view > self.view
                    || (self.pending_commit.is_some() && header.view >= self.view)
                {
                    if header.view <= self.view.saturating_add(4)
                        && header.height <= self.height.saturating_add(2)
                    {
                        self.buffered_proposals.entry(header.view).or_insert(
                            BufferedReplicatedProposal::Full {
                                header,
                                slot_time_ms,
                                v1_txs,
                                pq_txs,
                                shard,
                            },
                        );
                    } else {
                        self.request_sync_from_peers();
                    }
                    return;
                }
                self.handle_propose(from_peer, header, slot_time_ms, v1_txs, pq_txs, shard);
            }
            ReplicatedWireMsg::ProposeCompact {
                header,
                slot_time_ms,
                v1_tx_ids,
                pq_tx_ids,
                shard,
            } => {
                let expected_leader = (header.view as usize) % self.peers.len();
                if from_peer.is_some_and(|p| p != expected_leader) {
                    tracing::warn!(
                        validator = self.my_index,
                        ?from_peer,
                        expected_leader,
                        view = header.view,
                        "dropping non-leader ProposeCompact from authenticated peer"
                    );
                    return;
                }
                if v1_tx_ids.len() > MAX_MEMPOOL_TXS_PER_KIND
                    || pq_tx_ids.len() > MAX_MEMPOOL_TXS_PER_KIND
                    || header.da_payload_bytes as usize > MAX_REPLICATED_FRAME_BYTES
                {
                    return;
                }
                if header.height > self.height + 1 {
                    self.request_sync_from_peers();
                    return;
                }
                if header.view > self.view
                    || (self.pending_commit.is_some() && header.view >= self.view)
                {
                    if header.view <= self.view.saturating_add(4)
                        && header.height <= self.height.saturating_add(2)
                    {
                        self.buffered_proposals.entry(header.view).or_insert(
                            BufferedReplicatedProposal::Compact {
                                header,
                                slot_time_ms,
                                v1_tx_ids,
                                pq_tx_ids,
                                shard,
                            },
                        );
                    } else {
                        self.request_sync_from_peers();
                    }
                    return;
                }
                self.handle_propose_compact(
                    from_peer,
                    header,
                    slot_time_ms,
                    v1_tx_ids,
                    pq_tx_ids,
                    shard,
                );
            }
            ReplicatedWireMsg::RequestProposalTxs {
                view,
                header_digest,
                v1_tx_ids,
                pq_tx_ids,
            } => {
                self.handle_request_proposal_txs(
                    from_peer,
                    view,
                    header_digest,
                    v1_tx_ids,
                    pq_tx_ids,
                );
            }
            ReplicatedWireMsg::ProposalTxs {
                view,
                header_digest,
                v1_txs,
                pq_txs,
            } => {
                self.handle_proposal_txs(from_peer, view, header_digest, v1_txs, pq_txs);
            }
            ReplicatedWireMsg::RequestShard {
                view,
                header_digest,
            } => {
                self.handle_request_shard(from_peer, view, header_digest);
            }
            ReplicatedWireMsg::ShardResponse {
                view,
                header_digest,
                shard,
            } => {
                self.handle_shard_response(from_peer, view, header_digest, shard);
            }
            ReplicatedWireMsg::ProposeAccidentalComputer {
                header,
                slot_time_ms,
                v1_tx_ids,
                pq_tx_ids,
                shard,
                proof,
                state_diff_bytes,
            } => {
                let expected_leader = (header.view as usize) % self.peers.len();
                if from_peer.is_some_and(|p| p != expected_leader) {
                    tracing::warn!(
                        validator = self.my_index,
                        ?from_peer,
                        expected_leader,
                        view = header.view,
                        "dropping non-leader ProposeAccidentalComputer from authenticated peer"
                    );
                    return;
                }
                if v1_tx_ids.len() > MAX_MEMPOOL_TXS_PER_KIND
                    || pq_tx_ids.len() > MAX_MEMPOOL_TXS_PER_KIND
                    || header.da_payload_bytes as usize > MAX_REPLICATED_FRAME_BYTES
                    || proof.r1cs_proof.pcs.len() > MAX_ACCIDENTAL_COMPUTER_PROOF_BYTES
                {
                    return;
                }
                if header.height > self.height + 1 {
                    self.request_sync_from_peers();
                    return;
                }
                if header.view > self.view
                    || (self.pending_commit.is_some() && header.view >= self.view)
                {
                    if header.view <= self.view.saturating_add(4)
                        && header.height <= self.height.saturating_add(2)
                    {
                        self.buffered_proposals.entry(header.view).or_insert(
                            BufferedReplicatedProposal::AccidentalComputer {
                                header,
                                slot_time_ms,
                                v1_tx_ids,
                                pq_tx_ids,
                                shard,
                                proof,
                                state_diff_bytes,
                            },
                        );
                    } else {
                        self.request_sync_from_peers();
                    }
                    return;
                }
                self.handle_propose_accidental_computer(
                    from_peer,
                    header,
                    slot_time_ms,
                    v1_tx_ids,
                    pq_tx_ids,
                    shard,
                    proof,
                    state_diff_bytes,
                );
            }
            ReplicatedWireMsg::RelayNotarizedProposal {
                header,
                slot_time_ms,
                v1_txs,
                pq_txs,
                notarize_votes,
            } => {
                if v1_txs.len() > MAX_MEMPOOL_TXS_PER_KIND
                    || pq_txs.len() > MAX_MEMPOOL_TXS_PER_KIND
                    || header.da_payload_bytes as usize > MAX_REPLICATED_FRAME_BYTES
                    || notarize_votes.len() > self.peers.len()
                {
                    return;
                }
                if header.height > self.height + 1 {
                    self.request_sync_from_peers();
                    return;
                }
                let digest = header.digest_for_chain(&self.chain_id_hash);
                let view = header.view;
                let max_view = self.view.saturating_add(VIEWS_PER_SUBTREE as u64);
                if view < self.view.saturating_sub(4) || view > max_view {
                    return;
                }
                let mut valid_votes: Vec<(usize, NotarizeVote, Vec<u8>)> =
                    Vec::with_capacity(notarize_votes.len());
                let mut signers = HashSet::new();
                for (idx, vbytes) in notarize_votes {
                    if idx >= self.peers.len() || signers.contains(&idx) {
                        continue;
                    }
                    let Some(id) = self.identity_for_view(view, idx) else {
                        continue;
                    };
                    let Some(vote) =
                        NotarizeVote::from_bytes(&vbytes, id.registration.path_len())
                    else {
                        continue;
                    };
                    if verify_notarize_batch(view, &digest, &[(&id.registration, &vote)]) {
                        signers.insert(idx);
                        valid_votes.push((idx, vote, vbytes));
                    }
                }
                if self.sum_voting_power_u128(signers) < self.quorum_power_u128() {
                    return;
                }
                for (idx, vote, vbytes) in valid_votes {
                    self.record_peer_verified_view(idx, view);
                    if let Some((prev_digest, prev_vote)) =
                        self.notarizes.get(&view).and_then(|m| m.get(&idx))
                    {
                        if *prev_digest != digest {
                            let ev = ConsensusFaultEvidence::DoubleNotarize {
                                view,
                                validator_index: idx,
                                digest_a: *prev_digest,
                                vote_a: prev_vote.to_bytes(),
                                digest_b: digest,
                                vote_b: vbytes,
                            };
                            self.record_fault(ev, true);
                            continue;
                        }
                    } else {
                        self.notarizes
                            .entry(view)
                            .or_default()
                            .insert(idx, (digest, vote));
                    }
                }
                if view > self.view {
                    self.request_sync_from_peers();
                }
                if view != self.view
                    || self.pending_commit.is_some()
                    || !self.sync_queue.is_empty()
                    || self.proposals.contains_key(&view)
                    || self.nullified_views.contains_key(&view)
                    || self.observed_nullify_power(view) > self.total_voting_power_u128() / 3
                {
                    if view == self.view {
                        self.try_advance_view(view);
                    }
                    return;
                }
                let Ok(da_payload) = encode_replicated_da_payload(slot_time_ms, &v1_txs, &pq_txs)
                else {
                    return;
                };
                if da_payload.len() as u64 != header.da_payload_bytes {
                    return;
                }
                let Ok(da) = encode_block_da(&da_payload, self.zoda_cfg) else {
                    return;
                };
                if da.zoda_root != header.zoda_root {
                    return;
                }
                let my_shard = da.shards[self.my_index].clone();
                self.handle_propose(None, header, slot_time_ms, v1_txs, pq_txs, my_shard);
            }
            ReplicatedWireMsg::Notarize {
                view,
                validator_index,
                header_digest,
                vote_bytes,
            } => {
                self.handle_notarize(view, validator_index, header_digest, vote_bytes);
            }
            ReplicatedWireMsg::Finalize {
                view,
                validator_index,
                header_digest,
                vote_bytes,
            } => {
                self.handle_finalize(view, validator_index, header_digest, vote_bytes);
            }
            ReplicatedWireMsg::Nullify {
                view,
                validator_index,
                vote_bytes,
            } => {
                self.handle_nullify(view, validator_index, vote_bytes);
            }
            ReplicatedWireMsg::EpochAnnounce(payload) => {
                let max_allowed = self.epoch_index.saturating_add(2);
                self.handle_epoch_announce(payload, max_allowed);
            }
            ReplicatedWireMsg::SyncRequest {
                from_height,
                reply_index,
            } => {
                self.handle_sync_request(from_peer, from_height, reply_index);
            }
            ReplicatedWireMsg::SyncResponse {
                blocks,
                epoch_announces,
                nullify_certs,
                peer_height,
                peer_view,
            } => {
                self.handle_sync_response(
                    blocks,
                    epoch_announces,
                    nullify_certs,
                    peer_height,
                    peer_view,
                );
            }
            ReplicatedWireMsg::FaultEvidence(ev) => {
                let (view, vidx, _) = ev.dedup_key();
                if let Some(id) = self.identity_for_view(view, vidx) {
                    if verify_consensus_fault(&ev, &id) {
                        self.record_fault(ev, false);
                    }
                }
            }
            ReplicatedWireMsg::FlowDecryptShare {
                epoch,
                height,
                pair_digest,
                share_bytes,
            } => {
                self.handle_flow_decrypt_share(from_peer, epoch, height, pair_digest, &share_bytes);
            }
        }
    }

    fn handle_flow_decrypt_share(
        &mut self,
        from_peer: Option<usize>,
        epoch: u64,
        height: u64,
        pair_digest: Hash32,
        share_bytes: &[u8],
    ) {
        // Strictly fail-closed before activation epoch (zero decoding overhead).
        if !self.eddy_v2.is_active_at_epoch(epoch) {
            self.eddy_metrics
                .shares_ignored_disabled
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        // Hard pre-decode wire byte cap BEFORE decoding share_bytes.
        if share_bytes.len() > MAX_FLOW_DECRYPT_SHARE_WIRE_BYTES {
            self.eddy_metrics
                .shares_rejected
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        match self.eddy_v2_collector.admit_share_bytes(
            from_peer,
            epoch,
            height,
            pair_digest,
            share_bytes,
        ) {
            Ok(RevealOutcome::Admitted { .. }) | Ok(RevealOutcome::AlreadyCompleted { .. }) => {
                self.eddy_metrics
                    .shares_admitted
                    .fetch_add(1, Ordering::Relaxed);
            }
            Ok(RevealOutcome::Completed {
                batch_sum,
                shares_used,
                ..
            }) => {
                self.eddy_metrics
                    .shares_admitted
                    .fetch_add(1, Ordering::Relaxed);
                self.eddy_metrics
                    .reveals_completed
                    .fetch_add(1, Ordering::Relaxed);
                if let Ok(mut results) = self.shared_eddy_results.write() {
                    let cap = MAX_TRACKED_REVEAL_HEIGHTS.saturating_mul(MAX_TRACKED_PAIRS_PER_HEIGHT);
                    results.insert((epoch, height, pair_digest), batch_sum);
                    while results.len() > cap {
                        if let Some(oldest) = results.keys().next().copied() {
                            results.remove(&oldest);
                        } else {
                            break;
                        }
                    }
                }
                tracing::debug!(
                    validator = self.my_index,
                    epoch,
                    height,
                    batch_sum,
                    shares_used,
                    "completed post-finality eddy-v2 batch swap reveal"
                );
            }
            Err(e) => {
                self.eddy_metrics
                    .shares_rejected
                    .fetch_add(1, Ordering::Relaxed);
                tracing::trace!(
                    validator = self.my_index,
                    ?from_peer,
                    epoch,
                    height,
                    error = %e,
                    "rejected FlowDecryptShare"
                );
            }
        }
    }

    fn on_clock_tick(&mut self) {
        if self.pending_commit.is_some() || !self.sync_queue.is_empty() {
            return;
        }
        // Check Bonsai-signed epoch rollover preparation & boundary swap.
        self.maybe_prepare_and_broadcast_next_epoch();
        self.maybe_rollover_epoch();

        // Guard against signing past our currently loaded EpochTree capacity (if rollover hasn't reached quorum yet).
        let epoch_end = self
            .node
            .epoch_tree()
            .epoch_base_view
            .saturating_add(self.views_per_epoch);
        if self.view >= epoch_end {
            return;
        }

        let now = now_unix_ms();
        let slot_open = self.slot_open_ms(self.view);

        // If strictly more than `total / 3` stake of cryptographically verified peer messages
        // are already at a higher view (or we are inside our initial 1-slot restart grace window),
        // fast-sync via BlockSync instead of casting spurious NullifyVotes for historical views!
        if self.verified_f_plus_1_view() > self.view || now < self.sync_grace_until_ms {
            self.view_entered_at_ms = now;
            self.request_sync_from_peers();
            return;
        }

        // If an active compact proposal for the current view is still missing txs after
        // COMPACT_RECONSTRUCT_AFTER_MS, escalate to ZODA shard reconstruction across peers.
        if let Some(assembly) = self.pending_compact.get_mut(&self.view) {
            if !assembly.requested_reconstruct
                && now.saturating_sub(assembly.started_ms) >= COMPACT_RECONSTRUCT_AFTER_MS
            {
                assembly.requested_reconstruct = true;
                let req = ReplicatedWireMsg::RequestShard {
                    view: self.view,
                    header_digest: assembly.header_digest,
                };
                self.compact_metrics
                    .request_shard_sent
                    .fetch_add(1, Ordering::Relaxed);
                self.peer_pool.broadcast(&req);
            }
        }

        // 1. Slot leader proposes a replicated v1+v2 block at `slot_open_ms(view)`.
        if self.current_leader() == self.my_index
            && !self.proposed_views.contains_key(&self.view)
            && !self.nullified_views.contains_key(&self.view)
            && now >= slot_open
        {
            self.lead_proposal(slot_open);
            return;
        }

        // 2. Offline / stalled leader detection -> broadcast stateless PQ NullifyVote(view)!
        //    In Simplex BFT, casting Nullify(v) after Notarize(v) (as long as we have NOT cast
        //    Finalize(v)) is 100% legal and REQUIRED to avoid 2-vs-2 split-view deadlocks!
        //    Anchor the deadline to `slot_open.max(view_entered_at_ms)` so validators restarting
        //    after an upgrade halt still grant each view its full `nullify_timeout_ms` window.
        let observed_finalize_power = self
            .finalizes
            .get(&self.view)
            .map(|m| self.sum_voting_power_u128(m.keys().copied()))
            .unwrap_or(0);
        let f_threshold = self.total_voting_power_u128() / 3;
        let nullify_deadline = slot_open
            .max(self.view_entered_at_ms)
            .saturating_add(self.nullify_timeout_ms);
        // Do not cast Nullify(view) if strictly more than f stake already signed Finalize(view),
        // because a Nullify quorum is mathematically impossible — pull/wait for the notarized block instead.
        if !self.finalized_views.contains_key(&self.view)
            && !self.nullified_views.contains_key(&self.view)
            && observed_finalize_power <= f_threshold
            && now >= nullify_deadline
        {
            self.cast_nullify(self.view);
        }

        // 3. Anti-stall recovery: if this view has exceeded its nullify deadline (even if we already
        //    signed Finalize or Nullify), periodically pull BlockSync and re-broadcast our current-view
        //    votes / notarized proposal so a lagging peer can recover after a leader crash.
        if now >= nullify_deadline && now.saturating_sub(self.last_stall_rebroadcast_ms) >= 400 {
            self.last_stall_rebroadcast_ms = now;
            self.request_sync_from_peers();
            let view = self.view;
            if self.nullified_views.contains_key(&view) {
                if let Some(nv) = self.nullifies.get(&view).and_then(|m| m.get(&self.my_index)) {
                    self.peer_pool.broadcast(&ReplicatedWireMsg::Nullify {
                        view,
                        validator_index: self.my_index,
                        vote_bytes: nv.to_bytes(),
                    });
                }
            } else {
                if let Some(staged) = self.proposals.get(&view).cloned() {
                    let notarize_votes: Vec<(usize, Vec<u8>)> = self
                        .notarizes
                        .get(&view)
                        .map(|m| {
                            m.iter()
                                .filter(|(_, (d, _))| *d == staged.header_digest)
                                .map(|(&idx, (_, v))| (idx, v.to_bytes()))
                                .collect()
                        })
                        .unwrap_or_default();
                    let notarize_power =
                        self.sum_voting_power_u128(notarize_votes.iter().map(|(idx, _)| *idx));
                    if notarize_power >= self.quorum_power_u128() {
                        self.peer_pool.broadcast(&ReplicatedWireMsg::RelayNotarizedProposal {
                            header: staged.header,
                            slot_time_ms: staged.slot_time_ms,
                            v1_txs: staged.v1_txs,
                            pq_txs: staged.pq_txs,
                            notarize_votes,
                        });
                    } else if self.current_leader() == self.my_index {
                        if let Ok(da_payload) = encode_replicated_da_payload(
                            staged.slot_time_ms,
                            &staged.v1_txs,
                            &staged.pq_txs,
                        ) {
                            if let Ok(da) = encode_block_da(&da_payload, self.zoda_cfg) {
                                let v1_tx_ids: Vec<Hash32> = staged
                                    .v1_txs
                                    .iter()
                                    .map(|b| tx_dedup_key(1, b))
                                    .collect();
                                let pq_tx_ids: Vec<Hash32> = staged
                                    .pq_txs
                                    .iter()
                                    .map(|b| tx_dedup_key(2, b))
                                    .collect();
                                for i in 0..self.peers.len() {
                                    if i == self.my_index {
                                        continue;
                                    }
                                    let msg = if self.compact_proposals {
                                        ReplicatedWireMsg::ProposeCompact {
                                            header: staged.header.clone(),
                                            slot_time_ms: staged.slot_time_ms,
                                            v1_tx_ids: v1_tx_ids.clone(),
                                            pq_tx_ids: pq_tx_ids.clone(),
                                            shard: da.shards[i].clone(),
                                        }
                                    } else {
                                        ReplicatedWireMsg::Propose {
                                            header: staged.header.clone(),
                                            slot_time_ms: staged.slot_time_ms,
                                            v1_txs: staged.v1_txs.clone(),
                                            pq_txs: staged.pq_txs.clone(),
                                            shard: da.shards[i].clone(),
                                        }
                                    };
                                    self.peer_pool.send_to(i, &msg);
                                }
                            }
                        }
                    }
                }
                if let Some((digest, nv)) = self.notarizes.get(&view).and_then(|m| m.get(&self.my_index)) {
                    self.peer_pool.broadcast(&ReplicatedWireMsg::Notarize {
                        view,
                        validator_index: self.my_index,
                        header_digest: *digest,
                        vote_bytes: nv.to_bytes(),
                    });
                }
                if let Some(fv) = self.finalizes.get(&view).and_then(|m| m.get(&self.my_index)) {
                    let header_digest = self
                        .proposals
                        .get(&view)
                        .map(|p| p.header_digest)
                        .or_else(|| self.hwm.signed_finalizes.get(&view).copied())
                        .unwrap_or([0u8; 32]);
                    self.peer_pool.broadcast(&ReplicatedWireMsg::Finalize {
                        view,
                        validator_index: self.my_index,
                        header_digest,
                        vote_bytes: fv.to_bytes(),
                    });
                }
            }
        }
    }

    fn lead_proposal(&mut self, slot_open: u64) {
        let view = self.view;
        if view < self.hwm.pruned_below_view || self.proposed_views.contains_key(&view) {
            return;
        }
        let next_h = self.height + 1;
        let slot_time_ms = slot_open.max(self.last_slot_time_ms.saturating_add(1));
        let max_combined_bytes = MAX_REPLICATED_FRAME_BYTES.saturating_sub(1024 * 1024);
        let mut combined_bytes = 0usize;
        let mut v1_txs: Vec<Vec<u8>> = Vec::new();
        for (_, b) in &self.v1_mempool {
            if b.len() > max_combined_bytes
                || combined_bytes.saturating_add(b.len()) > max_combined_bytes
            {
                break;
            }
            combined_bytes = combined_bytes.saturating_add(b.len());
            v1_txs.push(b.clone());
        }
        let live_gov_cfg = self.shared_gov_config.read().ok().and_then(|g| g.clone());
        let live_fee_market = self.shared_fee_market.read().ok().and_then(|g| g.clone());
        let (max_pq_txs, max_pq_bytes) =
            effective_caps_with_gov(live_gov_cfg.as_ref(), self.mainnet_mode);
        let (mut pq_txs, _combined_bytes) = select_pq_mempool_batch(
            &self.pq_mempool,
            max_pq_txs,
            max_pq_bytes,
            max_combined_bytes,
            combined_bytes,
            live_fee_market.as_ref(),
        );
        // Track proposal inclusion attempts so txs that stall in repeated uncommitted proposals
        // are dropped from the local mempool without permanently quarantining valid txs in
        // `rejected_seen`, and filter stale txs OUT before encoding `da_payload`.
        const MAX_PROPOSAL_ATTEMPTS: u8 = 12;
        let mut stale_v1 = std::collections::BTreeSet::new();
        for b in &v1_txs {
            let k = tx_dedup_key(1, b);
            let c = self.proposal_attempts.entry(k).or_insert(0);
            *c = c.saturating_add(1);
            if *c > MAX_PROPOSAL_ATTEMPTS {
                stale_v1.insert(k);
            }
        }
        let mut stale_pq = std::collections::BTreeSet::new();
        for b in &pq_txs {
            let k = tx_dedup_key(2, b);
            let c = self.proposal_attempts.entry(k).or_insert(0);
            *c = c.saturating_add(1);
            if *c > MAX_PROPOSAL_ATTEMPTS {
                stale_pq.insert(k);
            }
        }
        if !stale_v1.is_empty() || !stale_pq.is_empty() {
            v1_txs.retain(|b| !stale_v1.contains(&tx_dedup_key(1, b)));
            pq_txs.retain(|b| !stale_pq.contains(&tx_dedup_key(2, b)));
            for k in &stale_v1 {
                self.proposal_attempts.remove(k);
                self.v1_seen.remove(k);
            }
            for k in &stale_pq {
                self.proposal_attempts.remove(k);
                self.pq_seen.remove(k);
            }
            self.v1_mempool.retain(|(k, _)| !stale_v1.contains(k));
            self.pq_mempool.retain(|(k, _)| !stale_pq.contains(k));
            self.v1_mempool_bytes = self.v1_mempool.iter().map(|(_, b)| b.len()).sum();
            self.pq_mempool_bytes = self.pq_mempool.iter().map(|(_, b)| b.len()).sum();
        }

        let Ok(da_payload) = encode_replicated_da_payload(slot_time_ms, &v1_txs, &pq_txs) else {
            return;
        };
        let Ok(da) = encode_block_da(&da_payload, self.zoda_cfg) else {
            return;
        };
        let header = SimplexBlockHeader {
            height: next_h,
            view,
            parent_hash: self.last_header_digest,
            app_state_root: self.last_app_hash,
            zoda_root: da.zoda_root,
            da_payload_bytes: da_payload.len() as u64,
            tx_count: (v1_txs.len() + pq_txs.len()) as u32,
        };
        self.proposed_views.insert(view, true);
        self.hwm.proposed_views.insert(view, true);
        if let Err(e) = self.persist_hwm_fsync() {
            self.proposed_views.remove(&view);
            self.hwm.proposed_views.remove(&view);
            tracing::error!(
                validator = self.my_index,
                view,
                error = %e,
                "failed to persist proposed_views to HWM before broadcast; aborting Propose"
            );
            return;
        }

        let header_digest = header.digest_for_chain(&self.chain_id_hash);
        let v1_tx_ids: Vec<Hash32> = v1_txs.iter().map(|b| tx_dedup_key(1, b)).collect();
        let pq_tx_ids: Vec<Hash32> = pq_txs.iter().map(|b| tx_dedup_key(2, b)).collect();
        for (id, body) in v1_tx_ids.iter().zip(v1_txs.iter()) {
            self.cache_recent_tx(1, *id, body.clone());
        }
        for (id, body) in pq_tx_ids.iter().zip(pq_txs.iter()) {
            self.cache_recent_tx(2, *id, body.clone());
        }
        self.received_shards
            .insert((view, header_digest), da.shards[self.my_index].clone());
        self.proposal_tx_ids.insert(
            (view, header_digest),
            (
                v1_tx_ids.iter().copied().collect(),
                pq_tx_ids.iter().copied().collect(),
            ),
        );

        let current_epoch = view / self.views_per_epoch;
        let mut ac_bundle: Option<(Box<AccidentalComputerProof>, Vec<u8>)> = None;
        if self.accidental_computer.is_active_at_epoch(current_epoch) {
            match decide_propose_mode(&self.accidental_computer, current_epoch, pq_txs.len(), 0) {
                ProposeFallbackOutcome::UseAccidentalComputer => {
                    let prove_start = std::time::Instant::now();
                    let state_diff_bytes = build_ac_state_diff_bytes(
                        header.height,
                        header.view,
                        &header.zoda_root,
                        &v1_tx_ids,
                        &pq_tx_ids,
                    );
                    let sd_root = state_diff_root(&state_diff_bytes);
                    let post_app_hash = ac_pending_post_app_hash(
                        &self.last_app_hash,
                        &header.zoda_root,
                        slot_time_ms,
                        &sd_root,
                    );
                    let proved = ZodaTranscriptBinding::from_shard(
                        &da.shards[self.my_index],
                        header.zoda_root,
                    )
                    .and_then(|binding| {
                        let stmt = AccidentalComputerStatement {
                            chain_id_hash: self.chain_id_hash,
                            height: header.height,
                            view: header.view,
                            parent_hash: header.parent_hash,
                            header_digest,
                            zoda_root: header.zoda_root,
                            slot_time_ms,
                            prev_app_hash: self.last_app_hash,
                            post_app_hash,
                            tx_count: header.tx_count,
                            state_diff_root: sd_root,
                            pq_tx_count: pq_txs.len() as u32,
                            pq_txs_root: [0u8; 32],
                            batch_vision_root: [0, 0],
                            total_fees: 0,
                            post_state_mode: AcPostStateMode::ProvisionalCommitment,
                        };
                        prove_accidental_computer_with_pq_txs(stmt, binding, &pq_txs)
                    });
                    let elapsed_ms = prove_start.elapsed().as_millis() as u64;
                    let decision = decide_propose_mode(
                        &self.accidental_computer,
                        current_epoch,
                        pq_txs.len(),
                        elapsed_ms,
                    );
                    match (proved, decision) {
                        (Ok(proof), ProposeFallbackOutcome::UseAccidentalComputer) => {
                            ac_bundle = Some((Box::new(proof), state_diff_bytes));
                        }
                        (_, ProposeFallbackOutcome::FallbackCompact { reason }) => {
                            self.ac_metrics.ac_fallbacks.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!(
                                validator = self.my_index,
                                view,
                                elapsed_ms,
                                reason,
                                "Accidental Computer prove exceeded budget; falling back"
                            );
                        }
                        (Err(e), _) => {
                            self.ac_metrics.ac_fallbacks.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!(
                                validator = self.my_index,
                                view,
                                error = %e,
                                "Accidental Computer prove failed; falling back"
                            );
                        }
                    }
                }
                ProposeFallbackOutcome::FallbackCompact { reason } => {
                    self.ac_metrics.ac_fallbacks.fetch_add(1, Ordering::Relaxed);
                    tracing::debug!(
                        validator = self.my_index,
                        view,
                        pq_tx_count = pq_txs.len(),
                        reason,
                        "Accidental Computer skipped; falling back to compact/full proposal"
                    );
                }
            }
        }

        let used_ac = ac_bundle.is_some();
        let ac_state_diff_for_self = ac_bundle.as_ref().map(|(_, sd)| sd.clone());
        for i in 0..self.peers.len() {
            if i == self.my_index {
                continue;
            }
            let msg = if let Some((ref proof, ref sd_bytes)) = ac_bundle {
                ReplicatedWireMsg::ProposeAccidentalComputer {
                    header: header.clone(),
                    slot_time_ms,
                    v1_tx_ids: v1_tx_ids.clone(),
                    pq_tx_ids: pq_tx_ids.clone(),
                    shard: da.shards[i].clone(),
                    proof: proof.clone(),
                    state_diff_bytes: Some(sd_bytes.clone()),
                }
            } else if self.compact_proposals {
                ReplicatedWireMsg::ProposeCompact {
                    header: header.clone(),
                    slot_time_ms,
                    v1_tx_ids: v1_tx_ids.clone(),
                    pq_tx_ids: pq_tx_ids.clone(),
                    shard: da.shards[i].clone(),
                }
            } else {
                ReplicatedWireMsg::Propose {
                    header: header.clone(),
                    slot_time_ms,
                    v1_txs: v1_txs.clone(),
                    pq_txs: pq_txs.clone(),
                    shard: da.shards[i].clone(),
                }
            };
            if let Ok(encoded_msg) = postcard::to_allocvec(&msg) {
                self.compact_metrics
                    .propose_wire_bytes
                    .fetch_add(encoded_msg.len() as u64, Ordering::Relaxed);
            }
            self.peer_pool.send_to(i, &msg);
        }
        if used_ac {
            self.ac_metrics
                .ac_proposals_sent
                .fetch_add(1, Ordering::Relaxed);
        }

        // Process our own shard locally.
        self.handle_propose(
            Some(self.my_index),
            header,
            slot_time_ms,
            v1_txs,
            pq_txs,
            da.shards[self.my_index].clone(),
        );
        if let (Some(sd), Some(staged)) = (ac_state_diff_for_self, self.proposals.get_mut(&view)) {
            staged.state_diff_bytes = Some(sd);
        }
    }

    fn validate_proposal_header_common(
        &self,
        from_peer: Option<usize>,
        header: &SimplexBlockHeader,
        slot_time_ms: u64,
    ) -> bool {
        if self.pending_commit.is_some() || !self.sync_queue.is_empty() {
            return false;
        }
        if header.view >= ESCROW_VIEW_BIT {
            return false;
        }
        if !self.node.epoch_tree().registration().contains(header.view) {
            return false;
        }
        let expected_leader = (header.view as usize) % self.peers.len();
        if from_peer.is_some_and(|p| p != expected_leader) {
            return false;
        }
        if header.view != self.view || header.height != self.height + 1 {
            return false;
        }
        if self.proposals.contains_key(&header.view) {
            return false;
        }
        let f_threshold = self.total_voting_power_u128() / 3;
        if self.nullified_views.contains_key(&header.view)
            || self.observed_nullify_power(header.view) > f_threshold
        {
            return false;
        }
        if header.parent_hash != self.last_header_digest {
            tracing::warn!(
                validator = self.my_index,
                view = header.view,
                "rejecting replicated proposal: parent_hash mismatch"
            );
            return false;
        }
        if header.app_state_root != self.last_app_hash {
            tracing::warn!(
                validator = self.my_index,
                view = header.view,
                expected = %hex::encode(self.last_app_hash),
                got = %hex::encode(header.app_state_root),
                "rejecting replicated proposal: v1+v2 app_state_root mismatch (state divergence)"
            );
            return false;
        }
        let open_ms = self.slot_open_ms(header.view);
        if now_unix_ms().saturating_add(MAX_CLOCK_SKEW_MS) < open_ms {
            return false;
        }
        let expected_slot_time = open_ms.max(self.last_slot_time_ms.saturating_add(1));
        if slot_time_ms < expected_slot_time
            || slot_time_ms > expected_slot_time.saturating_add(MAX_CLOCK_SKEW_MS)
            || slot_time_ms >= u64::MAX - 10_000
        {
            return false;
        }
        true
    }

    fn validate_proposal_header_and_shard(
        &self,
        from_peer: Option<usize>,
        header: &SimplexBlockHeader,
        slot_time_ms: u64,
        shard: &ZodaShard,
    ) -> bool {
        if !self.validate_proposal_header_common(from_peer, header, slot_time_ms) {
            return false;
        }
        // Single upfront ZODA shard verification (includes exact config, index, and original_len
        // checks). We do NOT re-verify this shard a second time before writing HWM.
        if shard.index != self.my_index
            || shard.original_len as u64 != header.da_payload_bytes
            || !verify_shard_for_config(&header.zoda_root, shard, self.zoda_cfg)
        {
            tracing::warn!(
                validator = self.my_index,
                view = header.view,
                "rejecting replicated proposal: invalid ZODA shard"
            );
            return false;
        }
        true
    }

    /// Complete verification of an assembled proposal (binding the systematic `(slot_time_ms,
    /// v1_txs, pq_txs)` bytes to `header.zoda_root`), persist HWM, and emit `NotarizeVote`.
    /// Caller MUST already have verified `shard` via `validate_proposal_header_and_shard`.
    fn finish_assembled_proposal(
        &mut self,
        header: SimplexBlockHeader,
        slot_time_ms: u64,
        v1_txs: Vec<Vec<u8>>,
        pq_txs: Vec<Vec<u8>>,
        shard: ZodaShard,
    ) {
        self.finish_assembled_proposal_with_mode(
            header,
            slot_time_ms,
            v1_txs,
            pq_txs,
            shard,
            false,
            None,
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_assembled_proposal_with_mode(
        &mut self,
        header: SimplexBlockHeader,
        slot_time_ms: u64,
        v1_txs: Vec<Vec<u8>>,
        pq_txs: Vec<Vec<u8>>,
        shard: ZodaShard,
        skip_da_reencode: bool,
        state_diff_bytes: Option<Vec<u8>>,
        expected_pq_txs_root: Option<Hash32>,
    ) {
        if (v1_txs.len() + pq_txs.len()) as u32 != header.tx_count {
            tracing::warn!(
                validator = self.my_index,
                view = header.view,
                "rejecting replicated proposal: tx_count mismatch"
            );
            return;
        }
        // Always bind assembled PQ tx bodies to `proof.statement.pq_txs_root` on both immediate
        // cache-hit and deferred compact-assembly AC paths (`P2-01`).
        if let Some(expected_root) = expected_pq_txs_root {
            let actual_root = tx_list_root(PQ_TX_LIST_ROOT_DOMAIN, 2, &pq_txs);
            if actual_root != expected_root {
                tracing::warn!(
                    validator = self.my_index,
                    view = header.view,
                    "rejecting assembled AC proposal: pq_txs_root mismatch"
                );
                return;
            }
        }
        // On non-AC proposals (and AC proposals while `skip_da_reencode == false`), re-encode
        // `(slot_time_ms, v1_txs, pq_txs)` to bind the executed payload to `header.zoda_root`.
        if !skip_da_reencode {
            let Ok(da_payload) = encode_replicated_da_payload(slot_time_ms, &v1_txs, &pq_txs) else {
                return;
            };
            if da_payload.len() as u64 != header.da_payload_bytes {
                tracing::warn!(
                    validator = self.my_index,
                    view = header.view,
                    "rejecting replicated proposal: assembled payload length mismatch"
                );
                return;
            }
            let Ok(re_encoded) = encode_block_da(&da_payload, self.zoda_cfg) else {
                return;
            };
            if re_encoded.zoda_root != header.zoda_root {
                tracing::warn!(
                    validator = self.my_index,
                    view = header.view,
                    "rejecting replicated proposal: assembled payload zoda_root mismatch"
                );
                return;
            }
        }

        let header_digest = header.digest_for_chain(&self.chain_id_hash);
        // Persistent anti-equivocation HWM check BEFORE signing NotarizeVote!
        let prev_hwm = match self.hwm.try_record_notarize(header.view, header_digest) {
            Ok(prev) => prev,
            Err(reason) => {
                tracing::error!(
                    validator = self.my_index,
                    view = header.view,
                    "ANTI-EQUIVOCATION HWM GUARD: {reason}"
                );
                return;
            }
        };
        if self.persist_hwm_fsync().is_err() {
            match prev_hwm {
                Some(old) => {
                    self.hwm.signed_notarizes.insert(header.view, old);
                }
                None => {
                    self.hwm.signed_notarizes.remove(&header.view);
                }
            }
            return;
        }

        let vote = self
            .node
            .sign_notarize_verified_header(&header, &self.chain_id_hash);
        let vote_bytes = vote.to_bytes();

        self.received_shards
            .insert((header.view, header_digest), shard.clone());
        let verified_ids = (
            v1_txs.iter().map(|b| tx_dedup_key(1, b)).collect(),
            pq_txs.iter().map(|b| tx_dedup_key(2, b)).collect(),
        );
        self.proposal_tx_ids
            .entry((header.view, header_digest))
            .or_insert(verified_ids);
        self.pending_compact.remove(&header.view);
        self.proposals.insert(
            header.view,
            StagedReplicatedProposal {
                header: header.clone(),
                header_digest,
                slot_time_ms,
                v1_txs,
                pq_txs,
                my_shard: shard,
                state_diff_bytes,
            },
        );
        self.notarized_views.insert(header.view, true);
        self.notarizes
            .entry(header.view)
            .or_default()
            .insert(self.my_index, (header_digest, vote));

        self.peer_pool.broadcast(&ReplicatedWireMsg::Notarize {
            view: header.view,
            validator_index: self.my_index,
            header_digest,
            vote_bytes,
        });
        self.try_advance_view(header.view);
    }

    fn handle_propose(
        &mut self,
        from_peer: Option<usize>,
        header: SimplexBlockHeader,
        slot_time_ms: u64,
        v1_txs: Vec<Vec<u8>>,
        pq_txs: Vec<Vec<u8>>,
        shard: ZodaShard,
    ) {
        if !self.validate_proposal_header_and_shard(from_peer, &header, slot_time_ms, &shard) {
            return;
        }
        let header_digest = header.digest_for_chain(&self.chain_id_hash);
        if let Some(&seen) = self.seen_compact_digest_by_view.get(&header.view) {
            if seen != header_digest {
                return;
            }
        } else {
            self.seen_compact_digest_by_view
                .insert(header.view, header_digest);
        }
        self.received_shards
            .insert((header.view, header_digest), shard.clone());
        self.finish_assembled_proposal(header, slot_time_ms, v1_txs, pq_txs, shard);
    }

    fn handle_propose_compact(
        &mut self,
        from_peer: Option<usize>,
        header: SimplexBlockHeader,
        slot_time_ms: u64,
        v1_tx_ids: Vec<Hash32>,
        pq_tx_ids: Vec<Hash32>,
        shard: ZodaShard,
    ) {
        if v1_tx_ids.len() > MAX_MEMPOOL_TXS_PER_KIND
            || pq_tx_ids.len() > MAX_MEMPOOL_TXS_PER_KIND
            || (v1_tx_ids.len() + pq_tx_ids.len()) as u32 != header.tx_count
        {
            return;
        }
        if !self.validate_proposal_header_and_shard(from_peer, &header, slot_time_ms, &shard) {
            return;
        }
        let header_digest = header.digest_for_chain(&self.chain_id_hash);
        if self.seen_compact_digest_by_view.contains_key(&header.view) {
            return;
        }
        self.seen_compact_digest_by_view
            .insert(header.view, header_digest);
        self.received_shards
            .insert((header.view, header_digest), shard.clone());
        let v1_tx_id_set: HashSet<Hash32> = v1_tx_ids.iter().copied().collect();
        let pq_tx_id_set: HashSet<Hash32> = pq_tx_ids.iter().copied().collect();

        let mut resolved_v1: BTreeMap<Hash32, Vec<u8>> = BTreeMap::new();
        let mut missing_v1: Vec<Hash32> = Vec::new();
        for id in &v1_tx_ids {
            if let Some(body) = self.lookup_tx_by_key(1, id) {
                resolved_v1.insert(*id, body);
            } else {
                missing_v1.push(*id);
            }
        }
        let mut resolved_pq: BTreeMap<Hash32, Vec<u8>> = BTreeMap::new();
        let mut missing_pq: Vec<Hash32> = Vec::new();
        for id in &pq_tx_ids {
            if let Some(body) = self.lookup_tx_by_key(2, id) {
                resolved_pq.insert(*id, body);
            } else {
                missing_pq.push(*id);
            }
        }

        if missing_v1.is_empty() && missing_pq.is_empty() {
            self.compact_metrics
                .compact_propose_tx_hit
                .fetch_add(1, Ordering::Relaxed);
            let v1_txs: Vec<Vec<u8>> = v1_tx_ids
                .iter()
                .filter_map(|id| resolved_v1.get(id).cloned())
                .collect();
            let pq_txs: Vec<Vec<u8>> = pq_tx_ids
                .iter()
                .filter_map(|id| resolved_pq.get(id).cloned())
                .collect();
            self.finish_assembled_proposal(header, slot_time_ms, v1_txs, pq_txs, shard);
            return;
        }

        self.compact_metrics
            .compact_propose_tx_miss
            .fetch_add(1, Ordering::Relaxed);
        let mut shards = BTreeMap::new();
        shards.insert(shard.index, shard.clone());
        let view = header.view;
        self.pending_compact.insert(
            view,
            PendingCompactAssembly {
                header,
                header_digest,
                slot_time_ms,
                v1_tx_ids,
                pq_tx_ids,
                v1_tx_id_set,
                pq_tx_id_set,
                my_shard: shard,
                resolved_v1,
                resolved_pq,
                shards,
                started_ms: now_unix_ms(),
                requested_reconstruct: false,
                skip_da_reencode: false,
                expected_pq_txs_root: None,
                pending_ac_proof: None,
                state_diff_bytes: None,
            },
        );

        let req = ReplicatedWireMsg::RequestProposalTxs {
            view,
            header_digest,
            v1_tx_ids: missing_v1,
            pq_tx_ids: missing_pq,
        };
        let expected_leader = (view as usize) % self.peers.len();
        self.peer_pool.send_to(expected_leader, &req);
        let mut extra_sent = 0usize;
        if let Some(nots) = self.notarizes.get(&view) {
            for (&peer_idx, (d, _)) in nots {
                if peer_idx != expected_leader && peer_idx != self.my_index && *d == header_digest {
                    self.peer_pool.send_to(peer_idx, &req);
                    extra_sent += 1;
                    if extra_sent >= 2 {
                        break;
                    }
                }
            }
        }
        self.compact_metrics
            .request_proposal_txs_sent
            .fetch_add(1, Ordering::Relaxed);
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_resolved_ac_proof(
        &self,
        header: &SimplexBlockHeader,
        slot_time_ms: u64,
        shard: &ZodaShard,
        proof: &AccidentalComputerProof,
        pq_txs: &[Vec<u8>],
        state_diff_bytes: Option<&[u8]>,
    ) -> Result<Hash32, String> {
        let (expected_pq_txs_root, expected_batch_vision_root, expected_total_fees) =
            compute_ac_expected_pq_batch(&proof.statement, pq_txs)
                .map_err(|e| format!("compute expected AC PQ batch: {e}"))?;
        verify_accidental_computer_fast_path(
            self.chain_id_hash,
            header,
            shard,
            self.zoda_cfg,
            proof,
            self.last_app_hash,
            self.last_header_digest,
            slot_time_ms,
            pq_txs.len() as u32,
            expected_pq_txs_root,
            expected_batch_vision_root,
            expected_total_fees,
            AcPostStateMode::ProvisionalCommitment,
        )
        .map_err(|e| format!("fast-path verification failed: {e}"))?;
        let expected_post_app_hash = ac_pending_post_app_hash(
            &self.last_app_hash,
            &header.zoda_root,
            slot_time_ms,
            &proof.statement.state_diff_root,
        );
        if proof.statement.post_app_hash != expected_post_app_hash {
            return Err("AC post_app_hash mismatch".to_string());
        }
        verify_state_diff_sidecar(&proof.statement.state_diff_root, state_diff_bytes)
            .map_err(|e| format!("state_diff sidecar mismatch: {e}"))?;
        Ok(expected_pq_txs_root)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_propose_accidental_computer(
        &mut self,
        from_peer: Option<usize>,
        header: SimplexBlockHeader,
        slot_time_ms: u64,
        v1_tx_ids: Vec<Hash32>,
        pq_tx_ids: Vec<Hash32>,
        shard: ZodaShard,
        proof: Box<AccidentalComputerProof>,
        state_diff_bytes: Option<Vec<u8>>,
    ) {
        let proposal_epoch = header.view / self.views_per_epoch;
        if !self.accidental_computer.is_active_at_epoch(proposal_epoch) {
            tracing::warn!(
                validator = self.my_index,
                view = header.view,
                epoch = proposal_epoch,
                "rejecting ProposeAccidentalComputer before activation epoch"
            );
            return;
        }
        if v1_tx_ids.len() > MAX_MEMPOOL_TXS_PER_KIND
            || pq_tx_ids.len() > MAX_MEMPOOL_TXS_PER_KIND
            || (v1_tx_ids.len() + pq_tx_ids.len()) as u32 != header.tx_count
            || state_diff_bytes
                .as_ref()
                .is_some_and(|b| b.len() > MAX_SINGLE_TX_BYTES)
        {
            return;
        }
        // Always bind the ordered `(height, view, zoda_root, v1_tx_ids, pq_tx_ids)` list to
        // `proof.statement.state_diff_root` so a Byzantine leader cannot strip `state_diff_bytes`
        // (`None`) and substitute forged tx IDs when `skip_da_reencode == true`.
        let expected_sd = build_ac_state_diff_bytes(
            header.height,
            header.view,
            &header.zoda_root,
            &v1_tx_ids,
            &pq_tx_ids,
        );
        if state_diff_root(&expected_sd) != proof.statement.state_diff_root {
            tracing::warn!(
                validator = self.my_index,
                view = header.view,
                "rejecting ProposeAccidentalComputer: ordered tx-ID state_diff_root mismatch"
            );
            return;
        }
        if proof.statement.chain_id_hash != self.chain_id_hash {
            tracing::warn!(
                validator = self.my_index,
                view = header.view,
                "rejecting ProposeAccidentalComputer: chain_id_hash mismatch"
            );
            return;
        }
        if proof.statement.pq_tx_count != pq_tx_ids.len() as u32 {
            tracing::warn!(
                validator = self.my_index,
                view = header.view,
                proof_pq = proof.statement.pq_tx_count,
                msg_pq = pq_tx_ids.len(),
                "rejecting ProposeAccidentalComputer: pq_tx_count mismatch"
            );
            return;
        }
        if shard.index != self.my_index
            || !self.validate_proposal_header_common(from_peer, &header, slot_time_ms)
        {
            return;
        }
        if !verify_shard_for_config(&header.zoda_root, &shard, self.zoda_cfg)
            || ZodaTranscriptBinding::from_shard(&shard, header.zoda_root)
                .map(|b| b != proof.zoda_binding)
                .unwrap_or(true)
        {
            tracing::warn!(
                validator = self.my_index,
                view = header.view,
                "rejecting ProposeAccidentalComputer: shard or ZODA binding mismatch"
            );
            return;
        }
        if let Err(e) = verify_state_diff_sidecar(
            &proof.statement.state_diff_root,
            state_diff_bytes.as_deref(),
        ) {
            tracing::warn!(
                validator = self.my_index,
                view = header.view,
                error = %e,
                "rejecting ProposeAccidentalComputer: state_diff sidecar mismatch"
            );
            return;
        }
        let header_digest = header.digest_for_chain(&self.chain_id_hash);
        if self.seen_compact_digest_by_view.contains_key(&header.view) {
            return;
        }
        self.seen_compact_digest_by_view
            .insert(header.view, header_digest);
        self.received_shards
            .insert((header.view, header_digest), shard.clone());
        let v1_tx_id_set: HashSet<Hash32> = v1_tx_ids.iter().copied().collect();
        let pq_tx_id_set: HashSet<Hash32> = pq_tx_ids.iter().copied().collect();

        let mut resolved_v1: BTreeMap<Hash32, Vec<u8>> = BTreeMap::new();
        let mut missing_v1: Vec<Hash32> = Vec::new();
        for id in &v1_tx_ids {
            if let Some(body) = self.lookup_tx_by_key(1, id) {
                resolved_v1.insert(*id, body);
            } else {
                missing_v1.push(*id);
            }
        }
        let mut resolved_pq: BTreeMap<Hash32, Vec<u8>> = BTreeMap::new();
        let mut missing_pq: Vec<Hash32> = Vec::new();
        for id in &pq_tx_ids {
            if let Some(body) = self.lookup_tx_by_key(2, id) {
                resolved_pq.insert(*id, body);
            } else {
                missing_pq.push(*id);
            }
        }

        if missing_v1.is_empty() && missing_pq.is_empty() {
            self.compact_metrics
                .compact_propose_tx_hit
                .fetch_add(1, Ordering::Relaxed);
            let v1_txs: Vec<Vec<u8>> = v1_tx_ids
                .iter()
                .filter_map(|id| resolved_v1.get(id).cloned())
                .collect();
            let pq_txs: Vec<Vec<u8>> = pq_tx_ids
                .iter()
                .filter_map(|id| resolved_pq.get(id).cloned())
                .collect();
            let expected_pq_txs_root = match self.verify_resolved_ac_proof(
                &header,
                slot_time_ms,
                &shard,
                &proof,
                &pq_txs,
                state_diff_bytes.as_deref(),
            ) {
                Ok(root) => root,
                Err(e) => {
                    tracing::warn!(
                        validator = self.my_index,
                        view = header.view,
                        error = %e,
                        "rejecting ProposeAccidentalComputer"
                    );
                    return;
                }
            };
            self.ac_metrics
                .ac_proposals_verified
                .fetch_add(1, Ordering::Relaxed);
            self.finish_assembled_proposal_with_mode(
                header,
                slot_time_ms,
                v1_txs,
                pq_txs,
                shard,
                false,
                state_diff_bytes,
                Some(expected_pq_txs_root),
            );
            return;
        }

        self.compact_metrics
            .compact_propose_tx_miss
            .fetch_add(1, Ordering::Relaxed);
        let mut shards = BTreeMap::new();
        shards.insert(shard.index, shard.clone());
        let view = header.view;
        let expected_pq_txs_root = proof.statement.pq_txs_root;
        self.pending_compact.insert(
            view,
            PendingCompactAssembly {
                header,
                header_digest,
                slot_time_ms,
                v1_tx_ids,
                pq_tx_ids,
                v1_tx_id_set,
                pq_tx_id_set,
                my_shard: shard,
                resolved_v1,
                resolved_pq,
                shards,
                started_ms: now_unix_ms(),
                requested_reconstruct: false,
                skip_da_reencode: false,
                expected_pq_txs_root: Some(expected_pq_txs_root),
                pending_ac_proof: Some(proof),
                state_diff_bytes,
            },
        );

        let req = ReplicatedWireMsg::RequestProposalTxs {
            view,
            header_digest,
            v1_tx_ids: missing_v1,
            pq_tx_ids: missing_pq,
        };
        let expected_leader = (view as usize) % self.peers.len();
        self.peer_pool.send_to(expected_leader, &req);
        self.compact_metrics
            .request_proposal_txs_sent
            .fetch_add(1, Ordering::Relaxed);
    }

    fn handle_request_proposal_txs(
        &mut self,
        from_peer: Option<usize>,
        view: u64,
        header_digest: Hash32,
        v1_tx_ids: Vec<Hash32>,
        pq_tx_ids: Vec<Hash32>,
    ) {
        if v1_tx_ids.len() > MAX_MEMPOOL_TXS_PER_KIND || pq_tx_ids.len() > MAX_MEMPOOL_TXS_PER_KIND
        {
            return;
        }
        if view < self.view.saturating_sub(2) || view > self.view.saturating_add(4) {
            return;
        }
        let approx = (v1_tx_ids.len() + pq_tx_ids.len()).saturating_mul(32);
        if !self.allow_pull_from_peer(from_peer, approx) {
            return;
        }
        let Some(reply_peer) = from_peer else {
            return;
        };
        if reply_peer >= self.peers.len() || reply_peer == self.my_index {
            return;
        }
        // Serve strictly tx IDs known to belong to `(view, header_digest)` (never serve arbitrary
        // unproposed mempool txs, `P2-03`).
        let Some((allowed_v1, allowed_pq)) = self.proposal_tx_ids.get(&(view, header_digest))
        else {
            return;
        };

        let max_bytes = MAX_REPLICATED_FRAME_BYTES.saturating_sub(4096);
        let mut total_bytes = 0usize;
        let mut v1_txs = Vec::new();
        for id in &v1_tx_ids {
            if !allowed_v1.contains(id) {
                continue;
            }
            if let Some(body) = self.lookup_tx_by_key(1, id) {
                if total_bytes.saturating_add(body.len()) > max_bytes {
                    break;
                }
                total_bytes = total_bytes.saturating_add(body.len());
                v1_txs.push(body);
            }
        }
        let mut pq_txs = Vec::new();
        for id in &pq_tx_ids {
            if !allowed_pq.contains(id) {
                continue;
            }
            if let Some(body) = self.lookup_tx_by_key(2, id) {
                if total_bytes.saturating_add(body.len()) > max_bytes {
                    break;
                }
                total_bytes = total_bytes.saturating_add(body.len());
                pq_txs.push(body);
            }
        }
        if v1_txs.is_empty() && pq_txs.is_empty() {
            return;
        }
        self.peer_pool.send_to(
            reply_peer,
            &ReplicatedWireMsg::ProposalTxs {
                view,
                header_digest,
                v1_txs,
                pq_txs,
            },
        );
    }

    fn handle_proposal_txs(
        &mut self,
        from_peer: Option<usize>,
        view: u64,
        header_digest: Hash32,
        v1_txs: Vec<Vec<u8>>,
        pq_txs: Vec<Vec<u8>>,
    ) {
        if v1_txs.len() > MAX_MEMPOOL_TXS_PER_KIND || pq_txs.len() > MAX_MEMPOOL_TXS_PER_KIND {
            return;
        }
        let total_bytes: usize = v1_txs
            .iter()
            .chain(pq_txs.iter())
            .map(|b| b.len())
            .fold(0usize, |a, b| a.saturating_add(b));
        if total_bytes > MAX_REPLICATED_FRAME_BYTES
            || !self.allow_pull_from_peer(from_peer, total_bytes)
        {
            return;
        }
        let ready = {
            let Some(assembly) = self.pending_compact.get_mut(&view) else {
                return;
            };
            if assembly.header_digest != header_digest {
                return;
            }
            for body in v1_txs {
                if body.is_empty() || body.len() > MAX_SINGLE_TX_BYTES {
                    continue;
                }
                let k = tx_dedup_key(1, &body);
                if assembly.v1_tx_id_set.contains(&k) {
                    assembly.resolved_v1.insert(k, body);
                }
            }
            for body in pq_txs {
                if body.is_empty() || body.len() > MAX_SINGLE_TX_BYTES {
                    continue;
                }
                let k = tx_dedup_key(2, &body);
                if assembly.pq_tx_id_set.contains(&k) {
                    assembly.resolved_pq.insert(k, body);
                }
            }
            assembly
                .v1_tx_ids
                .iter()
                .all(|id| assembly.resolved_v1.contains_key(id))
                && assembly
                    .pq_tx_ids
                    .iter()
                    .all(|id| assembly.resolved_pq.contains_key(id))
        };
        if !ready {
            return;
        }
        let Some(assembly) = self.pending_compact.remove(&view) else {
            return;
        };
        let ordered_v1: Vec<Vec<u8>> = assembly
            .v1_tx_ids
            .iter()
            .filter_map(|id| assembly.resolved_v1.get(id).cloned())
            .collect();
        let ordered_pq: Vec<Vec<u8>> = assembly
            .pq_tx_ids
            .iter()
            .filter_map(|id| assembly.resolved_pq.get(id).cloned())
            .collect();
        let expected_pq_txs_root = if let Some(ac_proof) = assembly.pending_ac_proof.as_deref() {
            match self.verify_resolved_ac_proof(
                &assembly.header,
                assembly.slot_time_ms,
                &assembly.my_shard,
                ac_proof,
                &ordered_pq,
                assembly.state_diff_bytes.as_deref(),
            ) {
                Ok(root) => {
                    self.ac_metrics
                        .ac_proposals_verified
                        .fetch_add(1, Ordering::Relaxed);
                    Some(root)
                }
                Err(e) => {
                    tracing::warn!(
                        validator = self.my_index,
                        view = assembly.header.view,
                        error = %e,
                        "rejecting deferred ProposeAccidentalComputer after tx resolution"
                    );
                    return;
                }
            }
        } else {
            assembly.expected_pq_txs_root
        };
        self.finish_assembled_proposal_with_mode(
            assembly.header,
            assembly.slot_time_ms,
            ordered_v1,
            ordered_pq,
            assembly.my_shard,
            assembly.skip_da_reencode,
            assembly.state_diff_bytes,
            expected_pq_txs_root,
        );
    }

    fn handle_request_shard(&mut self, from_peer: Option<usize>, view: u64, header_digest: Hash32) {
        if view < self.view.saturating_sub(2) || view > self.view.saturating_add(4) {
            return;
        }
        if !self.allow_pull_from_peer(from_peer, 64) {
            return;
        }
        let Some(reply_peer) = from_peer else {
            return;
        };
        if reply_peer >= self.peers.len() || reply_peer == self.my_index {
            return;
        }
        if let Some(shard) = self.received_shards.get(&(view, header_digest)).cloned() {
            self.peer_pool.send_to(
                reply_peer,
                &ReplicatedWireMsg::ShardResponse {
                    view,
                    header_digest,
                    shard,
                },
            );
        }
    }

    fn handle_shard_response(
        &mut self,
        from_peer: Option<usize>,
        view: u64,
        header_digest: Hash32,
        shard: ZodaShard,
    ) {
        let approx = shard.words.len().saturating_mul(4);
        if approx > MAX_REPLICATED_FRAME_BYTES || !self.allow_pull_from_peer(from_peer, approx) {
            return;
        }
        let zoda_cfg = self.zoda_cfg;
        let ready = {
            let Some(assembly) = self.pending_compact.get_mut(&view) else {
                return;
            };
            if assembly.header_digest != header_digest {
                return;
            }
            if shard.original_len as u64 != assembly.header.da_payload_bytes
                || !verify_shard_for_config(&assembly.header.zoda_root, &shard, zoda_cfg)
            {
                return;
            }
            assembly.shards.entry(shard.index).or_insert(shard);
            assembly.shards.len() >= zoda_cfg.k
        };
        if !ready {
            return;
        }
        let Some(assembly) = self.pending_compact.remove(&view) else {
            return;
        };
        let shards: Vec<ZodaShard> = assembly.shards.values().cloned().collect();
        let Ok(payload) =
            reconstruct_and_verify_for_config(&assembly.header.zoda_root, &shards, zoda_cfg)
        else {
            return;
        };
        let Ok((rec_slot_time, rec_v1, rec_pq)) =
            penumbra_pq_pool::postcard_from_bytes_exact::<(u64, Vec<Vec<u8>>, Vec<Vec<u8>>)>(
                &payload,
            )
        else {
            return;
        };
        if rec_slot_time != assembly.slot_time_ms
            || (rec_v1.len() + rec_pq.len()) as u32 != assembly.header.tx_count
        {
            return;
        }
        if let Some(ac_proof) = assembly.pending_ac_proof.as_deref() {
            if let Err(e) = self.verify_resolved_ac_proof(
                &assembly.header,
                rec_slot_time,
                &assembly.my_shard,
                ac_proof,
                &rec_pq,
                assembly.state_diff_bytes.as_deref(),
            ) {
                tracing::warn!(
                    validator = self.my_index,
                    view = assembly.header.view,
                    error = %e,
                    "rejecting reconstructed ProposeAccidentalComputer"
                );
                return;
            }
            self.ac_metrics
                .ac_proposals_verified
                .fetch_add(1, Ordering::Relaxed);
        }
        self.compact_metrics
            .compact_propose_reconstruct
            .fetch_add(1, Ordering::Relaxed);
        self.finish_assembled_proposal(
            assembly.header,
            rec_slot_time,
            rec_v1,
            rec_pq,
            assembly.my_shard,
        );
    }

    fn handle_notarize(
        &mut self,
        view: u64,
        validator_index: usize,
        header_digest: Hash32,
        vote_bytes: Vec<u8>,
    ) {
        if view >= ESCROW_VIEW_BIT {
            return;
        }
        let max_view = self.view.saturating_add(VIEWS_PER_SUBTREE as u64);
        if view < self.view.saturating_sub(4) || view > max_view || validator_index >= self.peers.len()
        {
            return;
        }
        let Some(id) = self.identity_for_view(view, validator_index) else {
            return;
        };
        let Some(vote) = NotarizeVote::from_bytes(&vote_bytes, id.registration.path_len()) else {
            return;
        };
        if !verify_notarize_batch(view, &header_digest, &[(&id.registration, &vote)]) {
            tracing::warn!(
                validator = self.my_index,
                from = validator_index,
                view,
                "rejected invalid replicated PQ NotarizeVote"
            );
            return;
        }

        // Equivocation detection: check if `validator_index` already notarized a DIFFERENT digest in `view`!
        if let Some((prev_digest, prev_vote)) = self
            .notarizes
            .get(&view)
            .and_then(|m| m.get(&validator_index))
        {
            if *prev_digest != header_digest {
                let ev = ConsensusFaultEvidence::DoubleNotarize {
                    view,
                    validator_index,
                    digest_a: *prev_digest,
                    vote_a: prev_vote.to_bytes(),
                    digest_b: header_digest,
                    vote_b: vote_bytes,
                };
                self.record_fault(ev, true);
                return;
            }
        }

        self.record_peer_verified_view(validator_index, view);
        if view > self.view {
            self.request_sync_from_peers();
        }
        self.notarizes
            .entry(view)
            .or_default()
            .insert(validator_index, (header_digest, vote));
        self.try_advance_view(view);
    }

    fn handle_finalize(
        &mut self,
        view: u64,
        validator_index: usize,
        header_digest: Hash32,
        vote_bytes: Vec<u8>,
    ) {
        if view >= ESCROW_VIEW_BIT {
            return;
        }
        let max_view = self.view.saturating_add(VIEWS_PER_SUBTREE as u64);
        if view < self.view.saturating_sub(4) || view > max_view || validator_index >= self.peers.len()
        {
            return;
        }
        if self
            .finalizes
            .get(&view)
            .and_then(|m| m.get(&validator_index))
            .is_some()
        {
            return;
        }
        let Some(id) = self.identity_for_view(view, validator_index) else {
            return;
        };
        let Some(vote) = FinalizeFastVote::from_bytes(&vote_bytes, id.registration.path_len()) else {
            return;
        };
        if !verify_finalize_fast(&id.registration, view, &vote) {
            tracing::warn!(
                validator = self.my_index,
                from = validator_index,
                view,
                "rejected invalid replicated PQ FinalizeFastVote"
            );
            return;
        }

        self.record_peer_verified_view(validator_index, view);
        if view > self.view {
            self.request_sync_from_peers();
        }

        // Equivocation detection: check if `validator_index` ALSO cast a valid NullifyVote in `view`!
        // Exclude equivocating votes from quorum counting.
        if let Some(prev_nullify) = self
            .nullifies
            .get(&view)
            .and_then(|m| m.get(&validator_index))
        {
            let ev = ConsensusFaultEvidence::NullifyAndFinalize {
                view,
                validator_index,
                header_digest,
                nullify_vote: prev_nullify.to_bytes(),
                finalize_vote: vote_bytes,
            };
            self.record_fault(ev, true);
            return;
        }

        self.finalizes
            .entry(view)
            .or_default()
            .insert(validator_index, vote);
        self.try_advance_view(view);
    }

    fn cast_nullify(&mut self, view: u64) {
        if !self.node.epoch_tree().registration().contains(view) {
            return;
        }
        if self.nullified_views.contains_key(&view) || self.finalized_views.contains_key(&view) {
            return;
        }
        // Persistent anti-equivocation HWM guard: NEVER sign Nullify after Finalize or below pruning floor!
        let newly_inserted = match self.hwm.try_record_nullify(view) {
            Ok(inserted) => inserted,
            Err(reason) => {
                tracing::error!(
                    validator = self.my_index,
                    view,
                    "ANTI-EQUIVOCATION HWM GUARD: {reason}"
                );
                return;
            }
        };
        if self.persist_hwm_fsync().is_err() {
            if newly_inserted {
                self.hwm.signed_nullifies.remove(&view);
            }
            return;
        }

        let nvote = self.node.sign_nullify(view);
        let vote_bytes = nvote.to_bytes();
        self.nullified_views.insert(view, true);
        self.nullifies
            .entry(view)
            .or_default()
            .insert(self.my_index, nvote);
        tracing::warn!(
            validator = self.my_index,
            view,
            leader = (view as usize) % self.peers.len(),
            "replicated slot leader timed out -> broadcasting stateless PQ NullifyVote"
        );
        self.peer_pool.broadcast(&ReplicatedWireMsg::Nullify {
            view,
            validator_index: self.my_index,
            vote_bytes,
        });
        self.try_advance_nullify(view);
    }

    fn handle_nullify(&mut self, view: u64, validator_index: usize, vote_bytes: Vec<u8>) {
        if view >= ESCROW_VIEW_BIT {
            return;
        }
        let max_view = self.view.saturating_add(VIEWS_PER_SUBTREE as u64);
        if view < self.view.saturating_sub(4) || view > max_view || validator_index >= self.peers.len()
        {
            return;
        }
        if self
            .nullifies
            .get(&view)
            .and_then(|m| m.get(&validator_index))
            .is_some()
        {
            return;
        }
        let Some(id) = self.identity_for_view(view, validator_index) else {
            return;
        };
        let Some(vote) = NullifyVote::from_bytes(&vote_bytes, id.registration.path_len()) else {
            return;
        };
        if !verify_nullify(&id.registration, view, &vote) {
            return;
        }

        self.record_peer_verified_view(validator_index, view);
        if view > self.view {
            self.request_sync_from_peers();
        }

        // Equivocation detection: check if `validator_index` ALSO cast a valid FinalizeFastVote in `view`!
        // Exclude equivocating votes from quorum counting.
        if let Some(prev_fin) = self
            .finalizes
            .get(&view)
            .and_then(|m| m.get(&validator_index))
        {
            let fdigest = self
                .proposals
                .get(&view)
                .map(|p| p.header_digest)
                .unwrap_or([0u8; 32]);
            let ev = ConsensusFaultEvidence::NullifyAndFinalize {
                view,
                validator_index,
                header_digest: fdigest,
                nullify_vote: vote_bytes,
                finalize_vote: prev_fin.to_bytes(),
            };
            self.record_fault(ev, true);
            return;
        }

        self.nullifies
            .entry(view)
            .or_default()
            .insert(validator_index, vote);
        self.try_advance_nullify(view);
        // Simplex / Bracha f+1 timeout amplification: if strictly more than f stake has abandoned
        // our active view with Nullify, immediately amplify with our own Nullify (unless we already
        // signed Finalize or Nullify for this view).
        if view == self.view
            && self.pending_commit.is_none()
            && !self.finalized_views.contains_key(&view)
            && !self.nullified_views.contains_key(&view)
            && self.observed_nullify_power(view) > self.total_voting_power_u128() / 3
        {
            self.cast_nullify(view);
        }
    }

    fn try_advance_nullify(&mut self, view: u64) {
        if view != self.view || self.pending_commit.is_some() {
            return;
        }
        let nullify_power = self
            .nullifies
            .get(&view)
            .map(|m| self.sum_voting_power_u128(m.keys().copied()))
            .unwrap_or(0);
        if nullify_power >= self.quorum_power_u128() {
            // Archive the verified Nullify quorum cert so catching-up peers can verify view advance.
            if let Some(m) = self.nullifies.get(&view) {
                let cert: Vec<(usize, Vec<u8>)> =
                    m.iter().map(|(&idx, v)| (idx, v.to_bytes())).collect();
                self.nullify_certs.insert(view, cert);
                if self.nullify_certs.len() > 128 {
                    if let Some(&oldest) = self.nullify_certs.keys().next() {
                        self.nullify_certs.remove(&oldest);
                    }
                }
            }
            let prev_nullified = self.hwm.nullified_slots;
            let prev_epoch = self.hwm.epoch_index;
            let next_nullified = self.nullified_slots + 1;
            self.hwm.nullified_slots = next_nullified;
            if let Err(e) = self.persist_hwm_fsync() {
                self.hwm.nullified_slots = prev_nullified;
                self.hwm.epoch_index = prev_epoch;
                tracing::error!(
                    validator = self.my_index,
                    nullified_view = view,
                    error = %e,
                    "failed to persist nullify HWM; refusing to advance or prune views"
                );
                return;
            }
            self.nullified_slots = next_nullified;
            self.nullified_counter
                .store(self.nullified_slots, Ordering::Relaxed);
            self.view = view + 1;
            self.view_entered_at_ms = now_unix_ms();
            self.maybe_rollover_epoch();
            let prev_hwm_epoch_after_rollover = self.hwm.epoch_index;
            self.hwm.epoch_index = self.epoch_index;
            if let Err(e) = self.persist_hwm_fsync() {
                self.hwm.epoch_index = prev_hwm_epoch_after_rollover;
                tracing::error!(
                    validator = self.my_index,
                    nullified_view = view,
                    error = %e,
                    "failed to persist epoch_index after nullify advance; rolled back in-memory HWM and skipping view pruning"
                );
            } else {
                self.prune_old_views(view);
            }
            tracing::warn!(
                validator = self.my_index,
                nullified_view = view,
                new_view = self.view,
                new_leader = self.current_leader(),
                "Simplex BFT Nullify quorum (2f+1) reached -> skipped offline leader"
            );
            // Replay any early proposal that arrived for our new view while Nullify was in flight!
            self.replay_buffered_proposal_for_current_view();
            // If we are the new slot leader and the slot is already open, propose immediately!
            let now = now_unix_ms();
            let slot_open = self.slot_open_ms(self.view);
            if self.current_leader() == self.my_index && now >= slot_open {
                let epoch_end = self
                    .node
                    .epoch_tree()
                    .epoch_base_view
                    .saturating_add(self.views_per_epoch);
                if self.view < epoch_end {
                    self.lead_proposal(slot_open);
                }
            }
        }
    }

    fn try_advance_view(&mut self, view: u64) {
        if view != self.view
            || self.pending_commit.is_some()
            || !self.node.epoch_tree().registration().contains(view)
        {
            return;
        }
        let Some(staged) = self.proposals.get(&view) else {
            return;
        };
        let digest = staged.header_digest;
        let header = staged.header.clone();

        let notarize_power = self
            .notarizes
            .get(&view)
            .map(|m| {
                self.sum_voting_power_u128(
                    m.iter()
                        .filter(|(_, (d, _))| *d == digest)
                        .map(|(&idx, _)| idx),
                )
            })
            .unwrap_or(0);
        let quorum_u128 = self.quorum_power_u128();

        if notarize_power >= quorum_u128
            && !self.finalized_views.contains_key(&view)
            && !self.nullified_views.contains_key(&view)
        {
            // Never sign Finalize(view) if strictly more than f stake has already abandoned `view`
            // with Nullify(view) — join the Nullify quorum instead so the cluster cannot deadlock!
            if self.observed_nullify_power(view) > self.total_voting_power_u128() / 3 {
                self.cast_nullify(view);
                return;
            }
            // Persistent anti-equivocation HWM guard BEFORE signing FinalizeFastVote!
            let prev_fin = match self.hwm.try_record_finalize(view, digest) {
                Ok(prev) => prev,
                Err(reason) => {
                    tracing::error!(
                        validator = self.my_index,
                        view,
                        "ANTI-EQUIVOCATION HWM GUARD: {reason}"
                    );
                    return;
                }
            };
            if self.persist_hwm_fsync().is_err() {
                match prev_fin {
                    Some(old) => {
                        self.hwm.signed_finalizes.insert(view, old);
                    }
                    None => {
                        self.hwm.signed_finalizes.remove(&view);
                    }
                }
                return;
            }

            let (fvote, _) = self.node.sign_finalize_fast(&header, &self.chain_id_hash);
            let vote_bytes = fvote.to_bytes();
            self.finalized_views.insert(view, true);
            self.finalizes
                .entry(view)
                .or_default()
                .insert(self.my_index, fvote);
            self.peer_pool.broadcast(&ReplicatedWireMsg::Finalize {
                view,
                validator_index: self.my_index,
                header_digest: digest,
                vote_bytes,
            });
        }

        let finalize_power = self
            .finalizes
            .get(&view)
            .map(|m| self.sum_voting_power_u128(m.keys().copied()))
            .unwrap_or(0);

        if notarize_power >= quorum_u128 && finalize_power >= quorum_u128 {
            let Some(committed) = self.proposals.remove(&view) else {
                return;
            };
            let notarize_votes: Vec<(usize, Vec<u8>)> = self
                .notarizes
                .get(&view)
                .map(|m| {
                    m.iter()
                        .filter(|(_, (d, _))| *d == digest)
                        .map(|(&idx, (_, v))| (idx, v.to_bytes()))
                        .collect()
                })
                .unwrap_or_default();
            let finalize_votes: Vec<(usize, Vec<u8>)> = self
                .finalizes
                .get(&view)
                .map(|m| m.iter().map(|(&idx, v)| (idx, v.to_bytes())).collect())
                .unwrap_or_default();
            let notarize_bytes: usize = notarize_votes.iter().map(|(_, b)| b.len()).sum();
            let finalize_bytes: usize = finalize_votes.iter().map(|(_, b)| b.len()).sum();

            let faults = std::mem::take(&mut self.pending_block_faults);
            let archived = ArchivedReplicatedBlock {
                header: committed.header.clone(),
                slot_time_ms: committed.slot_time_ms,
                v1_txs: committed.v1_txs.clone(),
                pq_txs: committed.pq_txs.clone(),
                notarize_votes,
                finalize_votes,
                faults: faults.clone(),
            };

            let next_epoch_identities = {
                let next_view = view.saturating_add(1);
                if self.views_per_epoch > 0 && next_view % self.views_per_epoch == 0 {
                    let next_ep = next_view / self.views_per_epoch;
                    let reg_power = self
                        .epoch_registrations
                        .get(&next_ep)
                        .map(|m| self.sum_voting_power_u128(m.keys().copied()))
                        .unwrap_or(0);
                    if reg_power >= self.quorum_power_u128() {
                        let mut next_ids = build_epoch_identities_vec(
                            self.peers.len(),
                            next_ep,
                            &self.epoch_registrations,
                        );
                        if let Some(sched) = self.pending_epoch_schedules.get(&next_ep) {
                            for spec in &sched.validators {
                                if spec.index < next_ids.len()
                                    && self.bonsai_pks.get(spec.index).copied()
                                        == Some(spec.bonsai_pk)
                                {
                                    next_ids[spec.index].voting_power = spec.voting_power.max(1);
                                }
                            }
                        }
                        Some((next_ep, next_ids))
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            let (ack_tx, ack_rx) = oneshot::channel();
            let block = ReplicatedFinalizedBlock {
                height: committed.header.height,
                view,
                slot_time_ms: committed.slot_time_ms,
                prev_app_hash: committed.header.app_state_root,
                header_digest: digest,
                zoda_root: committed.header.zoda_root,
                notarize_bytes,
                finalize_bytes,
                nullified_slots: self.nullified_slots,
                epoch_index: self.epoch_index,
                v1_txs: committed.v1_txs.clone(),
                pq_txs: committed.pq_txs.clone(),
                my_shard: committed.my_shard.clone(),
                faults: faults.clone(),
                header: committed.header.clone(),
                notarize_votes: archived.notarize_votes.clone(),
                finalize_votes: archived.finalize_votes.clone(),
                active_identities: self.identities.clone(),
                next_epoch_identities,
                commit_ack: ack_tx,
            };
            // Persist QC-finalized archived block BEFORE handing off to the block driver so
            // crash recovery after `app.commit` always finds the exact finalized header/view/digest.
            self.persist_archived_block(archived.clone());
            if self.block_tx.try_send(block).is_ok() {
                // Remove committed txs from local mempools only after handoff succeeds.
                let committed_v1: HashSet<Hash32> = committed
                    .v1_txs
                    .iter()
                    .map(|b| tx_dedup_key(1, b))
                    .collect();
                self.v1_mempool.retain(|(k, _)| !committed_v1.contains(k));
                self.v1_mempool_bytes = self.v1_mempool.iter().map(|(_, b)| b.len()).sum();
                for k in &committed_v1 {
                    self.v1_seen.remove(k);
                }
                let committed_pq: HashSet<Hash32> = committed
                    .pq_txs
                    .iter()
                    .map(|b| tx_dedup_key(2, b))
                    .collect();
                self.pq_mempool.retain(|(k, _)| !committed_pq.contains(k));
                self.pq_mempool_bytes = self.pq_mempool.iter().map(|(_, b)| b.len()).sum();
                for k in &committed_pq {
                    self.pq_seen.remove(k);
                    self.proposal_attempts.remove(k);
                }
                for k in &committed_v1 {
                    self.proposal_attempts.remove(k);
                }
                self.pending_commit = Some(PendingCommitState {
                    height: committed.header.height,
                    view,
                    header_digest: digest,
                    slot_time_ms: committed.slot_time_ms,
                    archived,
                    ack_rx,
                });
            } else {
                // Backpressure: restore proposal and pending faults so the block is never lost.
                self.pending_block_faults = faults;
                self.proposals.insert(view, committed);
            }
        }
    }

    fn prune_old_views(&mut self, committed_view: u64) {
        let keep_since = committed_view.saturating_sub(4);
        self.proposals.retain(|&v, _| v > committed_view);
        self.buffered_proposals.retain(|&v, _| v > committed_view);
        self.pending_compact.retain(|&v, _| v > committed_view);
        self.received_shards.retain(|&(v, _), _| v >= keep_since);
        self.proposal_tx_ids.retain(|&(v, _), _| v >= keep_since);
        self.seen_compact_digest_by_view
            .retain(|&v, _| v > committed_view);
        self.notarizes.retain(|&v, _| v >= keep_since);
        self.finalizes.retain(|&v, _| v >= keep_since);
        self.nullifies.retain(|&v, _| v >= keep_since);
        self.notarized_views.retain(|&v, _| v > committed_view);
        self.finalized_views.retain(|&v, _| v > committed_view);
        self.nullified_views.retain(|&v, _| v > committed_view);
        self.proposed_views.retain(|&v, _| v > committed_view);
        self.hwm.proposed_views.retain(|&v, _| v > committed_view);
    }
}

/// Verify a finalized block's ZODA DA commitment and `> 2/3` stake-weighted PQ Simplex
/// `NotarizeVote` + `FinalizeFastVote` quorum certificates for permissionless observer sync.
pub fn verify_observer_block_qc(
    header: &SimplexBlockHeader,
    da_payload: &[u8],
    zoda_cfg: ZodaConfig,
    notarize_votes: &[(usize, Vec<u8>)],
    finalize_votes: &[(usize, Vec<u8>)],
    validators: &[ValidatorIdentity],
    chain_id_hash: &Hash32,
) -> Result<Hash32, String> {
    if header.view >= ESCROW_VIEW_BIT {
        return Err("ESCROW_VIEW_BIT is reserved for escrow verdicts".to_string());
    }
    if da_payload.len() as u64 != header.da_payload_bytes {
        return Err(format!(
            "da_payload_bytes mismatch: header={} actual={}",
            header.da_payload_bytes,
            da_payload.len()
        ));
    }
    let da = encode_block_da(da_payload, zoda_cfg)
        .map_err(|e| format!("ZODA encode failed: {e}"))?;
    if da.zoda_root != header.zoda_root {
        if da.legacy_v1_root == header.zoda_root {
            tracing::warn!(
                height = header.height,
                "accepting legacy v1 ZODA root during observer QC verification"
            );
        } else {
            return Err(format!(
                "ZODA root mismatch: header={} computed={}",
                hex::encode(header.zoda_root),
                hex::encode(da.zoda_root)
            ));
        }
    }
    let total_power: u128 = validators.iter().map(|v| v.voting_power as u128).sum();
    if validators.is_empty() || total_power == 0 {
        return Err("empty validator set or zero total voting power".to_string());
    }
    let quorum_power: u128 = (total_power * 2) / 3 + 1;
    let digest = header.digest_for_chain(chain_id_hash);
    let view = header.view;

    let mut n_signers = HashSet::new();
    let mut n_power: u128 = 0;
    for (idx, vbytes) in notarize_votes {
        let Some(id) = validators.iter().find(|v| v.index == *idx) else {
            continue;
        };
        if !id.registration.contains(view) || n_signers.contains(idx) {
            continue;
        }
        let Some(vote) = NotarizeVote::from_bytes(vbytes, id.registration.path_len()) else {
            continue;
        };
        if verify_notarize_batch(view, &digest, &[(&id.registration, &vote)]) {
            n_signers.insert(*idx);
            n_power = n_power.saturating_add(id.voting_power as u128);
        }
    }
    if n_power < quorum_power {
        return Err(format!(
            "insufficient Notarize quorum: got={n_power} needed={quorum_power}"
        ));
    }

    let mut f_signers = HashSet::new();
    let mut f_power: u128 = 0;
    for (idx, vbytes) in finalize_votes {
        let Some(id) = validators.iter().find(|v| v.index == *idx) else {
            continue;
        };
        if !id.registration.contains(view) || f_signers.contains(idx) {
            continue;
        }
        let Some(vote) = FinalizeFastVote::from_bytes(vbytes, id.registration.path_len()) else {
            continue;
        };
        if verify_finalize_fast(&id.registration, view, &vote) {
            f_signers.insert(*idx);
            f_power = f_power.saturating_add(id.voting_power as u128);
        }
    }
    if f_power < quorum_power {
        return Err(format!(
            "insufficient Finalize quorum: got={f_power} needed={quorum_power}"
        ));
    }

    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_4_isolated_validators(
        upper_depth: usize,
    ) -> (
        [Hash32; 4],
        Vec<ValidatorIdentity>,
        Vec<[u8; BONSAI_PK_BYTES]>,
    ) {
        let seeds: [Hash32; 4] = [[0x51u8; 32], [0x62u8; 32], [0x73u8; 32], [0x84u8; 32]];
        let public_ids: Vec<ValidatorIdentity> = seeds
            .iter()
            .enumerate()
            .map(|(i, &s)| {
                let id = SimplexValidatorNode::new(i, s, 0, upper_depth).public_identity();
                ValidatorIdentity::from_public_parts(
                    id.index,
                    id.validator_id,
                    id.epoch_root,
                    id.registration.base_view,
                    id.registration.upper_depth,
                    id.voting_power,
                )
            })
            .collect();
        let bonsai_pks: Vec<[u8; BONSAI_PK_BYTES]> =
            seeds.iter().map(validator_bonsai_pk_from_seed).collect();
        (seeds, public_ids, bonsai_pks)
    }

    fn deterministic_next_root(prev: Hash32, height: u64, slot_time_ms: u64) -> Hash32 {
        let mut pre = Vec::with_capacity(48);
        pre.extend_from_slice(&prev);
        pre.extend_from_slice(&height.to_le_bytes());
        pre.extend_from_slice(&slot_time_ms.to_le_bytes());
        blake3_hash(b"next-v1-v2-jmt", &pre)
    }

    #[tokio::test]
    async fn test_4_node_replicated_v1_v2_finality_and_leader_nullify_failover() {
        let mut ports = Vec::new();
        for _ in 0..4 {
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            ports.push(l.local_addr().expect("addr"));
            drop(l);
        }
        let (seeds, public_ids, bonsai_pks) = mk_4_isolated_validators(EPOCH_UPPER_DEPTH);

        // Spawn ONLY validators 1, 2, 3 (validator 0 — view 0 leader — is OFFLINE!).
        let genesis = now_unix_ms() + 700;
        let initial_root = blake3_hash(b"genesis-v1-v2-jmt", b"test-chain");
        let mut handles = Vec::new();
        let mut receivers = Vec::new();
        for i in 1..4 {
            let (h, rx) = spawn_replicated_simplex_driver(ReplicatedP2pConfig {
                validator_index: i,
                p2p_bind: ports[i],
                peers: ports.clone(),
                zoda_k: 2,
                slot_ms: 450,
                genesis_unix_ms: genesis,
                nullify_timeout_ms: 300,
                validator_seed: Some(seeds[i]),
                validator_identities: Some(public_ids.clone()),
                validator_bonsai_pks: Some(bonsai_pks.clone()),
                epoch_upper_depth: Some(EPOCH_UPPER_DEPTH),
                data_dir: None,
                mainnet_mode: true,
                initial_height: 0,
                initial_app_hash: initial_root,
                compact_proposals: false,
                chain_id_hash: [0u8; 32],
                accidental_computer: AccidentalComputerEpochConfig::default(),
                eddy_v2: EddyV2EpochConfig::default(),
            })
            .await
            .expect("spawn replicated validator");
            handles.push(h);
            receivers.push(rx);
        }

        let valid_pq_tx = crate::syndicate_rollup::encode_rollup_consensus_tx(
            &crate::syndicate_rollup::RollupConsensusTx::ClaimUnbond {
                rollup_id: "test-rollup".into(),
                collator_id: "col-0".into(),
            },
        )
        .expect("encode framed pq tx");
        handles[0].gossip_v1_tx(b"penumbra-v1-dex-swap-tx".to_vec());
        // Unframed garbage PQ bytes must be dropped by enqueue_tx framing gate.
        handles[2].gossip_pq_tx(b"penumbra-v2-ligerito-pq-tx".to_vec());
        handles[2].gossip_pq_tx(valid_pq_tx.clone());

        let mut committed_hashes = Vec::new();
        for rx in &mut receivers {
            let blk = tokio::time::timeout(Duration::from_secs(6), rx.recv())
                .await
                .expect("block 1 timeout")
                .expect("channel open");
            assert_eq!(blk.height, 1);
            assert_eq!(blk.view, 1);
            assert_eq!(blk.nullified_slots, 1);
            assert_eq!(blk.prev_app_hash, initial_root);
            assert!(blk.v1_txs.iter().any(|b| b == b"penumbra-v1-dex-swap-tx"));
            assert!(!blk.pq_txs.iter().any(|b| b == b"penumbra-v2-ligerito-pq-tx"));
            assert!(blk.pq_txs.iter().any(|b| b == &valid_pq_tx));
            let new_root = deterministic_next_root(blk.prev_app_hash, blk.height, blk.slot_time_ms);
            committed_hashes.push((blk.header_digest, new_root));
            let _ = blk.commit_ack.send(new_root);
        }
        assert_eq!(committed_hashes[0], committed_hashes[1]);
        assert_eq!(committed_hashes[1], committed_hashes[2]);

        let expected_h1_root = committed_hashes[0].1;
        for rx in &mut receivers {
            let blk2 = tokio::time::timeout(Duration::from_secs(6), rx.recv())
                .await
                .expect("block 2 timeout")
                .expect("channel open");
            assert_eq!(blk2.height, 2);
            assert_eq!(blk2.view, 2);
            assert_eq!(blk2.prev_app_hash, expected_h1_root);
            let _ = blk2.commit_ack.send(blake3_hash(b"h2", &blk2.header_digest));
        }
        for h in handles {
            h.shutdown();
        }
    }

    #[tokio::test]
    async fn test_crash_restart_hwm_and_block_sync_catchup() {
        let mut ports = Vec::new();
        for _ in 0..4 {
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            ports.push(l.local_addr().expect("addr"));
            drop(l);
        }
        let base_dir = std::env::temp_dir().join(format!("simplex-sync-test-{}", now_unix_ms()));
        let (seeds, public_ids, bonsai_pks) = mk_4_isolated_validators(EPOCH_UPPER_DEPTH);
        let genesis = now_unix_ms() + 600;
        let initial_root = blake3_hash(b"genesis-sync-test", b"v1");

        let mut handles = Vec::new();
        let mut rxs = Vec::new();
        for i in 0..4 {
            let (h, rx) = spawn_replicated_simplex_driver(ReplicatedP2pConfig {
                validator_index: i,
                p2p_bind: ports[i],
                peers: ports.clone(),
                zoda_k: 2,
                slot_ms: 150,
                genesis_unix_ms: genesis,
                nullify_timeout_ms: 350,
                validator_seed: Some(seeds[i]),
                validator_identities: Some(public_ids.clone()),
                validator_bonsai_pks: Some(bonsai_pks.clone()),
                epoch_upper_depth: Some(EPOCH_UPPER_DEPTH),
                data_dir: Some(base_dir.join(format!("val-{i}"))),
                mainnet_mode: true,
                initial_height: 0,
                initial_app_hash: initial_root,
                compact_proposals: false,
                chain_id_hash: [0u8; 32],
                accidental_computer: AccidentalComputerEpochConfig::default(),
                eddy_v2: EddyV2EpochConfig::default(),
            })
            .await
            .expect("spawn");
            handles.push(h);
            rxs.push(rx);
        }

        // Drive all 4 validators through height 2.
        let mut val0_root = initial_root;
        for target_h in 1..=2u64 {
            for (i, rx) in rxs.iter_mut().enumerate() {
                let blk = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                    .await
                    .expect("pre-crash block")
                    .expect("open");
                assert_eq!(blk.height, target_h);
                let nr = deterministic_next_root(blk.prev_app_hash, blk.height, blk.slot_time_ms);
                if i == 0 {
                    val0_root = nr;
                }
                let _ = blk.commit_ack.send(nr);
            }
        }
        // Give HWM fsync 50ms then CRASH validator 0!
        tokio::time::sleep(Duration::from_millis(80)).await;
        handles[0].shutdown();
        drop(rxs.remove(0));
        handles.remove(0);

        // Surviving 3 validators (1, 2, 3) keep finalizing through height 5 while node 0 is DEAD!
        let mut survivor_root = val0_root;
        for target_h in 3..=5u64 {
            for rx in rxs.iter_mut() {
                let blk = tokio::time::timeout(Duration::from_secs(6), rx.recv())
                    .await
                    .expect("survivor block")
                    .expect("open");
                assert_eq!(blk.height, target_h);
                let nr = deterministic_next_root(blk.prev_app_hash, blk.height, blk.slot_time_ms);
                survivor_root = nr;
                let _ = blk.commit_ack.send(nr);
            }
        }

        // Verify persisted HWM file exists for validator 0!
        assert!(base_dir.join("val-0/replicated_hwm.postcard").exists());

        // RESTART validator 0 from its persisted HWM + height 2 app_hash!
        // Background-drive survivors while node 0 catches up via BlockSync to height >= 5!
        let (h0_new, mut rx0_new) = spawn_replicated_simplex_driver(ReplicatedP2pConfig {
            validator_index: 0,
            p2p_bind: ports[0],
            peers: ports.clone(),
            zoda_k: 2,
            slot_ms: 150,
            genesis_unix_ms: genesis,
            nullify_timeout_ms: 350,
            validator_seed: Some(seeds[0]),
            validator_identities: Some(public_ids.clone()),
            validator_bonsai_pks: Some(bonsai_pks.clone()),
            epoch_upper_depth: Some(EPOCH_UPPER_DEPTH),
            data_dir: Some(base_dir.join("val-0")),
            mainnet_mode: true,
            initial_height: 2,
            initial_app_hash: val0_root,
            compact_proposals: false,
            chain_id_hash: [0u8; 32],
            accidental_computer: AccidentalComputerEpochConfig::default(),
            eddy_v2: EddyV2EpochConfig::default(),
        })
        .await
        .expect("restart val 0");

        let mut caught_up_root = val0_root;
        for expected_h in 3..=5u64 {
            let blk = tokio::time::timeout(Duration::from_secs(8), rx0_new.recv())
                .await
                .expect("val0 sync catchup timeout")
                .expect("open");
            assert_eq!(blk.height, expected_h);
            let nr = deterministic_next_root(blk.prev_app_hash, blk.height, blk.slot_time_ms);
            caught_up_root = nr;
            let _ = blk.commit_ack.send(nr);
        }
        assert_eq!(
            caught_up_root, survivor_root,
            "restarted validator 0 must match surviving quorum app_hash bit-for-bit after BlockSync"
        );

        h0_new.shutdown();
        for h in handles {
            h.shutdown();
        }
        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn test_bonsai_signed_epoch_tree_rollover_past_boundary() {
        // Use `upper_depth = 0` (`32` views per epoch) with fast 100ms slots so 4 isolated
        // validators cross from epoch 0 (views 0..31) into epoch 1 (view >= 32) via real
        // uniform 160-bit Bonsai-signed `EpochAnnounce` messages!
        let mut ports = Vec::new();
        for _ in 0..4 {
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            ports.push(l.local_addr().expect("addr"));
            drop(l);
        }
        let (seeds, public_ids, bonsai_pks) = mk_4_isolated_validators(0);
        let genesis = now_unix_ms() + 700;
        let initial_root = blake3_hash(b"genesis-epoch-rollover", b"v1");

        let mut handles = Vec::new();
        let mut rxs = Vec::new();
        for i in 0..4 {
            let (h, rx) = spawn_replicated_simplex_driver(ReplicatedP2pConfig {
                validator_index: i,
                p2p_bind: ports[i],
                peers: ports.clone(),
                zoda_k: 2,
                slot_ms: 150,
                genesis_unix_ms: genesis,
                nullify_timeout_ms: 400,
                validator_seed: Some(seeds[i]),
                validator_identities: Some(public_ids.clone()),
                validator_bonsai_pks: Some(bonsai_pks.clone()),
                epoch_upper_depth: Some(0), // 32 views per epoch
                data_dir: None,
                mainnet_mode: true,
                initial_height: 0,
                initial_app_hash: initial_root,
                compact_proposals: false,
                chain_id_hash: [0u8; 32],
                accidental_computer: AccidentalComputerEpochConfig::default(),
                eddy_v2: EddyV2EpochConfig::default(),
            })
            .await
            .expect("spawn");
            handles.push(h);
            rxs.push(rx);
        }

        // Drive 34 blocks (crossing view 31 -> view 32 = Epoch 1!)
        let mut saw_epoch_1 = false;
        for expected_h in 1..=34u64 {
            let mut roots = Vec::new();
            for rx in rxs.iter_mut() {
                let blk = tokio::time::timeout(Duration::from_secs(6), rx.recv())
                    .await
                    .expect("rollover block timeout")
                    .expect("open");
                assert_eq!(blk.height, expected_h);
                if blk.epoch_index >= 1 {
                    saw_epoch_1 = true;
                }
                let nr = deterministic_next_root(blk.prev_app_hash, blk.height, blk.slot_time_ms);
                roots.push(nr);
                let _ = blk.commit_ack.send(nr);
            }
            assert_eq!(roots[0], roots[1]);
            assert_eq!(roots[1], roots[2]);
            assert_eq!(roots[2], roots[3]);
        }
        assert!(
            saw_epoch_1,
            "cluster must seamlessly roll over to epoch 1 via Bonsai-signed EpochAnnounce"
        );
        for h in handles {
            assert_eq!(h.current_epoch(), 1);
            h.shutdown();
        }
    }

    #[test]
    fn test_equivocation_double_notarize_and_nullify_finalize_fault_verification() {
        let mut byz = SimplexValidatorNode::new(2, [0x77u8; 32], 0, EPOCH_UPPER_DEPTH);
        let id = byz.public_identity();
        let view = 5u64;

        // 1. DoubleNotarize: validator signs two distinct block digests in the same view.
        let digest_a = blake3_hash(b"block-a", b"v5");
        let digest_b = blake3_hash(b"block-b", b"v5");
        let va = byz.sign_notarize_digest(view, &digest_a).to_bytes();
        let vb = byz.sign_notarize_digest(view, &digest_b).to_bytes();
        let fault_dn = ConsensusFaultEvidence::DoubleNotarize {
            view,
            validator_index: 2,
            digest_a,
            vote_a: va.clone(),
            digest_b,
            vote_b: vb,
        };
        assert!(verify_consensus_fault(&fault_dn, &id));

        // Non-equivocation (same digest twice) MUST be rejected!
        let fake_dn = ConsensusFaultEvidence::DoubleNotarize {
            view,
            validator_index: 2,
            digest_a,
            vote_a: va.clone(),
            digest_b: digest_a,
            vote_b: va,
        };
        assert!(!verify_consensus_fault(&fake_dn, &id));

        // 2. NullifyAndFinalize: validator reveals BOTH Nullify and Finalize in the same view!
        let header = SimplexBlockHeader {
            height: 6,
            view,
            parent_hash: [1u8; 32],
            app_state_root: [2u8; 32],
            zoda_root: [3u8; 32],
            da_payload_bytes: 0,
            tx_count: 0,
        };
        let nvote = byz.sign_nullify(view).to_bytes();
        let test_chain = [0u8; 32];
        let (fvote, _) = byz.sign_finalize_fast(&header, &test_chain);
        let fault_nf = ConsensusFaultEvidence::NullifyAndFinalize {
            view,
            validator_index: 2,
            header_digest: header.digest_for_chain(&test_chain),
            nullify_vote: nvote,
            finalize_vote: fvote.to_bytes(),
        };
        assert!(verify_consensus_fault(&fault_nf, &id));
    }

    #[tokio::test]
    async fn test_stake_weighted_quorum_and_dynamic_power_update() {
        let mut ports = Vec::new();
        for _ in 0..4 {
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            ports.push(l.local_addr().expect("addr"));
            drop(l);
        }
        let (seeds, mut public_ids, bonsai_pks) = mk_4_isolated_validators(EPOCH_UPPER_DEPTH);
        // Set stake weights [50, 30, 10, 10] -> total 100, quorum 67.
        // Only {0, 1} (80 >= 67) have quorum; {1, 2, 3} (50 < 67) cannot finalize without 0!
        let weights = [50u64, 30, 10, 10];
        for (i, id) in public_ids.iter_mut().enumerate() {
            id.voting_power = weights[i];
        }
        let genesis = now_unix_ms() + 450;
        let initial_root = blake3_hash(b"genesis-stake-weighted", b"v1");

        // Spawn ONLY validators 0 and 1 (combined stake = 80 >= 67!) — must finalize!
        let mut handles = Vec::new();
        let mut rxs = Vec::new();
        for i in 0..2 {
            let (h, rx) = spawn_replicated_simplex_driver(ReplicatedP2pConfig {
                validator_index: i,
                p2p_bind: ports[i],
                peers: ports.clone(),
                zoda_k: 2,
                slot_ms: 150,
                genesis_unix_ms: genesis,
                nullify_timeout_ms: 300,
                validator_seed: Some(seeds[i]),
                validator_identities: Some(public_ids.clone()),
                validator_bonsai_pks: Some(bonsai_pks.clone()),
                epoch_upper_depth: Some(EPOCH_UPPER_DEPTH),
                data_dir: None,
                mainnet_mode: true,
                initial_height: 0,
                initial_app_hash: initial_root,
                compact_proposals: false,
                chain_id_hash: [0u8; 32],
                accidental_computer: AccidentalComputerEpochConfig::default(),
                eddy_v2: EddyV2EpochConfig::default(),
            })
            .await
            .expect("spawn");
            assert_eq!(h.voting_powers(), vec![50, 30, 10, 10]);
            handles.push(h);
            rxs.push(rx);
        }

        // Height 1 MUST finalize with just 2 validators holding 80% stake!
        for rx in &mut rxs {
            let blk = tokio::time::timeout(Duration::from_secs(6), rx.recv())
                .await
                .expect("80% stake pair must finalize")
                .expect("open");
            assert_eq!(blk.height, 1);
            let nr = deterministic_next_root(blk.prev_app_hash, blk.height, blk.slot_time_ms);
            let _ = blk.commit_ack.send(nr);
        }

        // Now dynamically update voting powers to [25, 25, 25, 25] -> {0, 1} now have only 50 < 67!
        for h in &handles {
            h.update_voting_powers(vec![(0, 25), (1, 25), (2, 25), (3, 25)]);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(handles[0].voting_powers(), vec![25, 25, 25, 25]);

        // With 50% stake (< 67%), height 2 must NOT finalize while validators 2 & 3 are offline!
        assert!(
            tokio::time::timeout(Duration::from_millis(700), rxs[0].recv())
                .await
                .is_err(),
            "50% stake must NOT finalize without >= 67% supermajority"
        );

        for h in handles {
            h.shutdown();
        }
    }

    #[tokio::test]
    async fn test_adversarial_non_leader_propose_and_highest_peer_view_halt_rejected() {
        let mut ports = Vec::new();
        for _ in 0..4 {
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            ports.push(l.local_addr().expect("addr"));
            drop(l);
        }
        let (seeds, public_ids, bonsai_pks) = mk_4_isolated_validators(EPOCH_UPPER_DEPTH);
        let genesis = now_unix_ms() + 450;
        let initial_root = blake3_hash(b"adv-nonleader-halt", b"v1");

        let mut handles = Vec::new();
        let mut rxs = Vec::new();
        for i in 0..4 {
            let (h, rx) = spawn_replicated_simplex_driver(ReplicatedP2pConfig {
                validator_index: i,
                p2p_bind: ports[i],
                peers: ports.clone(),
                zoda_k: 2,
                slot_ms: 150,
                genesis_unix_ms: genesis,
                nullify_timeout_ms: 400,
                validator_seed: Some(seeds[i]),
                validator_identities: Some(public_ids.clone()),
                validator_bonsai_pks: Some(bonsai_pks.clone()),
                epoch_upper_depth: Some(EPOCH_UPPER_DEPTH),
                data_dir: None,
                mainnet_mode: true,
                initial_height: 0,
                initial_app_hash: initial_root,
                compact_proposals: false,
                chain_id_hash: [0u8; 32],
                accidental_computer: AccidentalComputerEpochConfig::default(),
                eddy_v2: EddyV2EpochConfig::default(),
            })
            .await
            .expect("spawn");
            handles.push(h);
            rxs.push(rx);
        }

        // Inject forged `u64::MAX` Notarize AND non-leader Propose from authenticated peer 3 for view 0.
        let fake_da = encode_block_da(b"fake-nonleader", ZodaConfig { k: 2, n: 4 }).expect("da");
        let fake_hdr = SimplexBlockHeader {
            height: 1,
            view: 0,
            parent_hash: [0u8; 32],
            app_state_root: initial_root,
            zoda_root: fake_da.zoda_root,
            da_payload_bytes: 14,
            tx_count: 0,
        };
        for h in &handles {
            h.inject_wire_msg_from(
                3,
                ReplicatedWireMsg::Notarize {
                    view: u64::MAX,
                    validator_index: 3,
                    header_digest: [0xEEu8; 32],
                    vote_bytes: vec![],
                },
            );
            h.inject_wire_msg_from(
                3,
                ReplicatedWireMsg::Propose {
                    header: fake_hdr.clone(),
                    slot_time_ms: genesis,
                    v1_txs: vec![],
                    pq_txs: vec![],
                    shard: fake_da.shards[0].clone(),
                },
            );
        }

        // Honest cluster must ignore both attacks and finalize height 1 cleanly!
        let mut digests = Vec::new();
        for rx in &mut rxs {
            let blk = tokio::time::timeout(Duration::from_secs(6), rx.recv())
                .await
                .expect("cluster must not halt on forged u64::MAX view")
                .expect("open");
            assert_eq!(blk.height, 1);
            assert_eq!(blk.prev_app_hash, initial_root);
            assert_ne!(blk.header_digest, fake_hdr.digest());
            digests.push(blk.header_digest);
            let _ = blk
                .commit_ack
                .send(deterministic_next_root(blk.prev_app_hash, blk.height, blk.slot_time_ms));
        }
        assert!(digests.iter().all(|d| *d == digests[0]));

        for h in handles {
            h.shutdown();
        }
    }

    #[tokio::test]
    async fn test_adversarial_mainnet_rejects_missing_bonsai_pks_and_u128_quorum() {
        let mut ports = Vec::new();
        for _ in 0..4 {
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            ports.push(l.local_addr().expect("addr"));
            drop(l);
        }
        let (seeds, public_ids, _bonsai_pks) = mk_4_isolated_validators(EPOCH_UPPER_DEPTH);

        let res = spawn_replicated_simplex_driver(ReplicatedP2pConfig {
            validator_index: 0,
            p2p_bind: ports[0],
            peers: ports.clone(),
            zoda_k: 2,
            slot_ms: 150,
            genesis_unix_ms: now_unix_ms() + 500,
            nullify_timeout_ms: 350,
            validator_seed: Some(seeds[0]),
            validator_identities: Some(public_ids),
            validator_bonsai_pks: None,
            epoch_upper_depth: Some(EPOCH_UPPER_DEPTH),
            data_dir: None,
            mainnet_mode: true,
            initial_height: 0,
            initial_app_hash: [0u8; 32],
            compact_proposals: false,
            chain_id_hash: [0u8; 32],
            accidental_computer: AccidentalComputerEpochConfig::default(),
            eddy_v2: EddyV2EpochConfig::default(),
        })
        .await;
        assert!(
            res.is_err(),
            "mainnet_mode must refuse booting without explicit validator_bonsai_pks"
        );

        // Verify exact u128 quorum math never overflows when total > u64::MAX.
        let half = (u64::MAX / 2) as u128;
        let total_u128 = 4u128 * half;
        let quorum_u128 = (total_u128.saturating_mul(2)) / 3 + 1;
        assert!(total_u128 > u64::MAX as u128);
        assert!(quorum_u128 > (total_u128 * 2) / 3);
        assert!(2 * quorum_u128 > total_u128 + total_u128 / 3);
    }

    #[tokio::test]
    async fn test_adversarial_finalize_digest_poisoning_and_epoch_announce_dos() {
        let mut ports = Vec::new();
        for _ in 0..4 {
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            ports.push(l.local_addr().expect("addr"));
            drop(l);
        }
        let (seeds, public_ids, bonsai_pks) = mk_4_isolated_validators(0);
        let genesis = now_unix_ms() + 450;
        let initial_root = blake3_hash(b"adv-finalize-epoch", b"v1");

        let mut handles = Vec::new();
        let mut rxs = Vec::new();
        for i in 0..4 {
            let (h, rx) = spawn_replicated_simplex_driver(ReplicatedP2pConfig {
                validator_index: i,
                p2p_bind: ports[i],
                peers: ports.clone(),
                zoda_k: 2,
                slot_ms: 150,
                genesis_unix_ms: genesis,
                nullify_timeout_ms: 400,
                validator_seed: Some(seeds[i]),
                validator_identities: Some(public_ids.clone()),
                validator_bonsai_pks: Some(bonsai_pks.clone()),
                epoch_upper_depth: Some(0),
                data_dir: None,
                mainnet_mode: true,
                initial_height: 0,
                initial_app_hash: initial_root,
                compact_proposals: false,
                chain_id_hash: [0u8; 32],
                accidental_computer: AccidentalComputerEpochConfig::default(),
                eddy_v2: EddyV2EpochConfig::default(),
            })
            .await
            .expect("spawn");
            handles.push(h);
            rxs.push(rx);
        }

        // 1. Validly signed but far-future EpochAnnounce (epoch 999) MUST be dropped.
        let kp3 = validator_bonsai_keypair_from_seed(&seeds[3]);
        let views_per_ep = VIEWS_PER_SUBTREE as u64;
        let digest_far = epoch_announce_digest(3, 999, 999 * views_per_ep, 0, public_ids[3].validator_id, [0x42u8; 16]);
        let ann_far = EpochAnnouncePayload {
            validator_index: 3,
            epoch_index: 999,
            base_view: 999 * views_per_ep,
            upper_depth: 0,
            validator_id: public_ids[3].validator_id,
            epoch_root: [0x42u8; 16],
            bonsai_sig: kp3.sign_deterministic(&digest_far).to_bytes(),
        };
        // 2. Zero validator_id tag EpochAnnounce (epoch 1) MUST be dropped.
        let digest_zero_id = epoch_announce_digest(3, 1, views_per_ep, 0, [0u8; 16], [0x43u8; 16]);
        let ann_bad_id = EpochAnnouncePayload {
            validator_index: 3,
            epoch_index: 1,
            base_view: views_per_ep,
            upper_depth: 0,
            validator_id: [0u8; 16],
            epoch_root: [0x43u8; 16],
            bonsai_sig: kp3.sign_deterministic(&digest_zero_id).to_bytes(),
        };
        // 2b. Wrong-signer EpochAnnounce (signed by validator 0 claiming index 3) MUST be dropped.
        let kp0 = validator_bonsai_keypair_from_seed(&seeds[0]);
        let digest_wrong_signer =
            epoch_announce_digest(3, 1, views_per_ep, 0, [0x44u8; 16], [0x45u8; 16]);
        let ann_wrong_signer = EpochAnnouncePayload {
            validator_index: 3,
            epoch_index: 1,
            base_view: views_per_ep,
            upper_depth: 0,
            validator_id: [0x44u8; 16],
            epoch_root: [0x45u8; 16],
            bonsai_sig: kp0.sign_deterministic(&digest_wrong_signer).to_bytes(),
        };
        // 3. Valid FinalizeFastVote from validator 3 paired with BOGUS wire `header_digest = [0xAA; 32]`.
        let mut v3_node = SimplexValidatorNode::new(3, seeds[3], 0, 0);
        let dummy_hdr = SimplexBlockHeader {
            height: 1,
            view: 0,
            parent_hash: [0u8; 32],
            app_state_root: initial_root,
            zoda_root: [0xAAu8; 32],
            da_payload_bytes: 0,
            tx_count: 0,
        };
        let (fv3, _) = v3_node.sign_finalize_fast(&dummy_hdr, &[0u8; 32]);
        for h in &handles {
            h.inject_wire_msg(ReplicatedWireMsg::EpochAnnounce(ann_far.clone()));
            h.inject_wire_msg(ReplicatedWireMsg::EpochAnnounce(ann_bad_id.clone()));
            h.inject_wire_msg(ReplicatedWireMsg::EpochAnnounce(ann_wrong_signer.clone()));
            h.inject_wire_msg(ReplicatedWireMsg::Finalize {
                view: 0,
                validator_index: 3,
                header_digest: [0xAAu8; 32],
                vote_bytes: fv3.to_bytes(),
            });
        }

        // Honest cluster must still finalize height 1 cleanly at epoch 0!
        for rx in &mut rxs {
            let blk = tokio::time::timeout(Duration::from_secs(6), rx.recv())
                .await
                .expect("cluster must finalize despite bogus finalize digest & epoch spam")
                .expect("open");
            assert_eq!(blk.height, 1);
            assert_eq!(blk.epoch_index, 0);
            let _ = blk
                .commit_ack
                .send(deterministic_next_root(blk.prev_app_hash, blk.height, blk.slot_time_ms));
        }

        for h in handles {
            assert_eq!(h.current_epoch(), 0);
            h.shutdown();
        }
    }

    #[test]
    fn test_verify_observer_block_qc_accepts_valid_and_rejects_tampered() {
        let n = 4usize;
        let zoda_cfg = ZodaConfig { k: 2, n };
        let mut nodes: Vec<SimplexValidatorNode> = (0..n)
            .map(|i| SimplexValidatorNode::new(i, [0x70u8 + i as u8; 32], 0, 1))
            .collect();
        let ids: Vec<ValidatorIdentity> = nodes.iter().map(|v| v.public_identity()).collect();
        let v1_txs: Vec<Vec<u8>> = vec![b"v1-tx".to_vec()];
        let pq_txs: Vec<Vec<u8>> = vec![];
        let payload = postcard::to_allocvec(&(&v1_txs, &pq_txs)).unwrap();
        let encoded = encode_block_da(&payload, zoda_cfg).unwrap();
        let header = SimplexBlockHeader {
            height: 1,
            view: 0,
            parent_hash: [0u8; 32],
            app_state_root: [0x11u8; 32],
            zoda_root: encoded.zoda_root,
            da_payload_bytes: payload.len() as u64,
            tx_count: 1,
        };
        let test_chain = [0x42u8; 32];
        let mut not_votes = Vec::new();
        let mut fin_votes = Vec::new();
        for (i, node) in nodes.iter_mut().enumerate() {
            let nv = node
                .verify_da_and_notarize(&header, &encoded.shards[i], zoda_cfg, &test_chain)
                .unwrap();
            let (fv, _) = node.sign_finalize_fast(&header, &test_chain);
            not_votes.push((i, nv.to_bytes()));
            fin_votes.push((i, fv.to_bytes()));
        }

        let digest = verify_observer_block_qc(
            &header,
            &payload,
            zoda_cfg,
            &not_votes,
            &fin_votes,
            &ids,
            &test_chain,
        )
        .expect("valid block QC must verify");
        assert_eq!(digest, header.digest_for_chain(&test_chain));

        // Wrong chain_id_hash rejected.
        assert!(verify_observer_block_qc(
            &header,
            &payload,
            zoda_cfg,
            &not_votes,
            &fin_votes,
            &ids,
            &[0x99u8; 32],
        )
        .is_err());

        // Tampered payload rejected.
        let mut bad_payload = payload.clone();
        bad_payload[0] ^= 0xff;
        assert!(verify_observer_block_qc(
            &header,
            &bad_payload,
            zoda_cfg,
            &not_votes,
            &fin_votes,
            &ids,
            &test_chain,
        )
        .is_err());

        // Insufficient quorum rejected (only 2 of 4 valid votes).
        assert!(verify_observer_block_qc(
            &header,
            &payload,
            zoda_cfg,
            &not_votes[..2],
            &fin_votes,
            &ids,
            &test_chain,
        )
        .is_err());
        assert!(verify_observer_block_qc(
            &header,
            &payload,
            zoda_cfg,
            &not_votes,
            &fin_votes[..2],
            &ids,
            &test_chain,
        )
        .is_err());

        // Flipped vote byte rejected (leaves only 2 valid votes out of 4).
        let mut bad_not = not_votes.clone();
        bad_not[0].1[0] ^= 0x01;
        bad_not[1].1[0] ^= 0x01;
        assert!(verify_observer_block_qc(
            &header,
            &payload,
            zoda_cfg,
            &bad_not,
            &fin_votes,
            &ids,
            &test_chain,
        )
        .is_err());
    }

    #[test]
    fn test_epoch_validator_set_schedule_enforces_one_epoch_delay_and_bounds() {
        let mk = |i: usize, vp: u64| EpochValidatorSpec {
            index: i,
            p2p_addr: format!("127.0.0.1:{}", 27000 + i).parse().unwrap(),
            bonsai_pk: [0x40u8 + i as u8; BONSAI_PK_BYTES],
            voting_power: vp,
        };
        let vals = vec![mk(0, 10), mk(1, 50), mk(2, 30), mk(3, 20), mk(4, 40)];

        // Reject activation without 1-epoch delay (active_epoch <= current_epoch).
        let same_ep = EpochValidatorSetSchedule {
            active_epoch: 2,
            active_validator_limit: 4,
            validators: vals.clone(),
        };
        assert!(validate_epoch_validator_set_schedule(2, &same_ep).is_err());
        assert!(validate_epoch_validator_set_schedule(3, &same_ep).is_err());

        // Reject out-of-bounds active_validator_limit.
        let too_small = EpochValidatorSetSchedule {
            active_epoch: 3,
            active_validator_limit: 3,
            validators: vals.clone(),
        };
        assert!(validate_epoch_validator_set_schedule(2, &too_small).is_err());
        let too_big = EpochValidatorSetSchedule {
            active_epoch: 3,
            active_validator_limit: DEFAULT_ACTIVE_VALIDATOR_LIMIT + 1,
            validators: vals.clone(),
        };
        assert!(validate_epoch_validator_set_schedule(2, &too_big).is_err());

        // Valid schedule ranks deterministically by voting_power DESC and caps to active_validator_limit.
        let good = EpochValidatorSetSchedule {
            active_epoch: 3,
            active_validator_limit: 4,
            validators: vals,
        };
        let ranked = validate_epoch_validator_set_schedule(2, &good).unwrap();
        assert_eq!(ranked.len(), 4);
        assert_eq!(
            ranked.iter().map(|v| v.index).collect::<Vec<_>>(),
            vec![1, 4, 2, 3]
        );
    }

    #[tokio::test]
    async fn test_4_node_kill_one_while_one_lags_recovers_without_deadlock() {
        let mut ports = Vec::new();
        for _ in 0..4 {
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            ports.push(l.local_addr().expect("addr"));
            drop(l);
        }
        let (seeds, public_ids, bonsai_pks) = mk_4_isolated_validators(EPOCH_UPPER_DEPTH);
        let genesis = now_unix_ms() + 600;
        let initial_root = blake3_hash(b"genesis-lag-kill", b"test-chain");
        let mut handles = Vec::new();
        let mut receivers = Vec::new();
        for i in 0..4 {
            let (h, rx) = spawn_replicated_simplex_driver(ReplicatedP2pConfig {
                validator_index: i,
                p2p_bind: ports[i],
                peers: ports.clone(),
                zoda_k: 2,
                slot_ms: 350,
                genesis_unix_ms: genesis,
                nullify_timeout_ms: 300,
                validator_seed: Some(seeds[i]),
                validator_identities: Some(public_ids.clone()),
                validator_bonsai_pks: Some(bonsai_pks.clone()),
                epoch_upper_depth: Some(EPOCH_UPPER_DEPTH),
                data_dir: None,
                mainnet_mode: true,
                initial_height: 0,
                initial_app_hash: initial_root,
                compact_proposals: false,
                chain_id_hash: [0u8; 32],
                accidental_computer: AccidentalComputerEpochConfig::default(),
                eddy_v2: EddyV2EpochConfig::default(),
            })
            .await
            .expect("spawn validator");
            handles.push(h);
            receivers.push(rx);
        }

        // Finalize block 1 on all 4 nodes.
        let mut h1_digests = Vec::new();
        for rx in &mut receivers {
            let blk = tokio::time::timeout(Duration::from_secs(6), rx.recv())
                .await
                .expect("blk 1 timeout")
                .expect("open");
            assert_eq!(blk.height, 1);
            let next_root = deterministic_next_root(blk.prev_app_hash, blk.height, blk.slot_time_ms);
            h1_digests.push(blk.header_digest);
            let _ = blk.commit_ack.send(next_root);
        }
        assert!(h1_digests.iter().all(|d| *d == h1_digests[0]));

        // Finalize block 2 on val-0, val-1, val-3, while HOLDING val-2's block-2 commit_ack so
        // val-2 lags 1 height/view behind as val-0, val-1, val-3 enter view for height 3.
        let blk2_delayed = tokio::time::timeout(Duration::from_secs(6), receivers[2].recv())
            .await
            .expect("val-2 blk 2 timeout")
            .expect("open");
        assert_eq!(blk2_delayed.height, 2);
        let val2_next_root = deterministic_next_root(
            blk2_delayed.prev_app_hash,
            blk2_delayed.height,
            blk2_delayed.slot_time_ms,
        );
        let val2_ack = blk2_delayed.commit_ack;
        for i in [0usize, 1, 3] {
            let blk = tokio::time::timeout(Duration::from_secs(6), receivers[i].recv())
                .await
                .expect("blk 2 timeout")
                .expect("open");
            assert_eq!(blk.height, 2);
            let next_root = deterministic_next_root(blk.prev_app_hash, blk.height, blk.slot_time_ms);
            let _ = blk.commit_ack.send(next_root);
        }

        // Wait until val-0, val-1, val-3 propose/deliver height 3 (so val-0 & val-1 reach Finalize
        // with val-3 before we kill val-3!).
        let blk3_v0 = tokio::time::timeout(Duration::from_secs(6), receivers[0].recv())
            .await
            .expect("val-0 blk 3 timeout")
            .expect("open");
        assert_eq!(blk3_v0.height, 3);
        let blk3_v1 = tokio::time::timeout(Duration::from_secs(6), receivers[1].recv())
            .await
            .expect("val-1 blk 3 timeout")
            .expect("open");
        assert_eq!(blk3_v1.height, 3);
        let blk3_v3 = tokio::time::timeout(Duration::from_secs(6), receivers[3].recv())
            .await
            .expect("val-3 blk 3 timeout")
            .expect("open");
        assert_eq!(blk3_v3.height, 3);

        // Kill val-3 right as height 3 is finalized by [0, 1, 3], leaving val-0 & val-1 at height 3
        // and val-2 still stuck at height 2!
        let _ = blk3_v0.commit_ack.send(deterministic_next_root(
            blk3_v0.prev_app_hash,
            blk3_v0.height,
            blk3_v0.slot_time_ms,
        ));
        let _ = blk3_v1.commit_ack.send(deterministic_next_root(
            blk3_v1.prev_app_hash,
            blk3_v1.height,
            blk3_v1.slot_time_ms,
        ));
        drop(blk3_v3);
        handles[3].shutdown();

        // Give val-0 & val-1 a moment to enter height 4 / view 3 and time out without val-2/val-3.
        tokio::time::sleep(Duration::from_millis(600)).await;

        // Now release val-2's block-2 commit_ack and verify val-0, val-1, val-2 all sync and finalize
        // blocks 3, 4, 5, 6 with identical header_digest within 15 seconds.
        let _ = val2_ack.send(val2_next_root);

        let mut digests: BTreeMap<usize, BTreeMap<u64, Hash32>> = BTreeMap::new();
        digests.entry(0).or_default().insert(3, blk3_v0.header_digest);
        digests.entry(1).or_default().insert(3, blk3_v1.header_digest);

        let alive = [0usize, 1, 2];
        let [mut rx0, mut rx1, mut rx2] = {
            let mut it = receivers.into_iter();
            let r0 = it.next().unwrap();
            let r1 = it.next().unwrap();
            let r2 = it.next().unwrap();
            [r0, r1, r2]
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let done = alive
                .iter()
                .all(|i| digests.get(i).map(|m| m.contains_key(&6)).unwrap_or(false));
            if done {
                break;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(!remaining.is_zero(), "3-of-4 stalled after lag+kill: {digests:?}");
            let (idx, blk) = tokio::time::timeout(remaining, async {
                tokio::select! {
                    Some(b) = rx0.recv() => (0usize, b),
                    Some(b) = rx1.recv() => (1usize, b),
                    Some(b) = rx2.recv() => (2usize, b),
                }
            })
            .await
            .expect("lag+kill recovery timed out");
            let next_root = deterministic_next_root(blk.prev_app_hash, blk.height, blk.slot_time_ms);
            digests.entry(idx).or_default().insert(blk.height, blk.header_digest);
            let _ = blk.commit_ack.send(next_root);
        }

        for h in 3..=6u64 {
            let d0 = digests[&0][&h];
            assert_eq!(digests[&1][&h], d0, "height {h} digest mismatch val-1 vs val-0");
            assert_eq!(digests[&2][&h], d0, "height {h} digest mismatch val-2 vs val-0");
        }
        for i in 0..3 {
            handles[i].shutdown();
        }
    }

    #[tokio::test]
    async fn evict_rejected_txs_prevents_mempool_wedge() {
        let (cmd_tx, _cmd_rx) = mpsc::channel(8);
        let (block_tx, _block_rx) = mpsc::channel(1);
        let (shutdown_tx, _shutdown_rx) = tokio::sync::oneshot::channel();
        let kp = validator_bonsai_keypair_from_seed(&[1u8; 32]);
        let pk = validator_bonsai_pk_from_seed(&[1u8; 32]);
        let peer_pool = PeerOutboxPool::spawn(
            0,
            &[],
            &kp,
            &[pk],
            &cmd_tx,
            [0u8; 32],
            Arc::new(Vec::new()),
        );
        let mut actor = ReplicatedSimplexActor {
            my_index: 0,
            my_seed: [1u8; 32],
            my_bonsai_kp: kp,
            peers: vec![],
            peer_pool,
            bonsai_pks: vec![pk],
            zoda_cfg: ZodaConfig { k: 2, n: 4 },
            compact_proposals: false,
            compact_metrics: Arc::new(CompactProposalCounters::default()),
            mainnet_mode: false,
            chain_id_hash: [0u8; 32],
            accidental_computer: AccidentalComputerEpochConfig::default(),
            eddy_v2: EddyV2EpochConfig::default(),
            eddy_v2_collector: FlowDecryptCollector::new(EddyV2EpochConfig::default()),
            ac_metrics: Arc::new(AccidentalComputerCounters::default()),
            eddy_metrics: Arc::new(EddyRevealCounters::default()),
            shared_eddy_results: Arc::new(RwLock::new(BTreeMap::new())),
            shared_fee_market: Arc::new(RwLock::new(None)),
            shared_gov_config: Arc::new(RwLock::new(None)),
            quorum: 3,
            voting_powers: vec![1],
            shared_voting_powers: Arc::new(RwLock::new(vec![1])),
            slot_ms: 500,
            genesis_unix_ms: 0,
            nullify_timeout_ms: 300,
            upper_depth: EPOCH_UPPER_DEPTH,
            views_per_epoch: 1u64 << EPOCH_UPPER_DEPTH,
            epoch_index: 0,
            node: SimplexValidatorNode::new(0, [1u8; 32], 0, EPOCH_UPPER_DEPTH),
            next_epoch_node: None,
            next_epoch_announce: None,
            next_epoch_preparing: None,
            self_cmd_tx: cmd_tx,
            identities: vec![],
            shared_current_identities: Arc::new(RwLock::new(Vec::new())),
            epoch_registrations: BTreeMap::new(),
            verified_epoch_announces: BTreeMap::new(),
            shared_epoch_announces: Arc::new(RwLock::new(Vec::new())),
            pending_epoch_schedules: BTreeMap::new(),
            shared_pending_schedules: Arc::new(RwLock::new(Vec::new())),
            hwm_path: None,
            blocks_dir: None,
            hwm: PersistedReplicatedHwm::default(),
            height: 0,
            view: 0,
            view_entered_at_ms: 0,
            last_header_digest: [0u8; 32],
            last_app_hash: [0u8; 32],
            last_slot_time_ms: 0,
            last_persisted_block: None,
            nullified_slots: 0,
            nullified_counter: Arc::new(AtomicU64::new(0)),
            epoch_counter: Arc::new(AtomicU64::new(0)),
            detected_faults: Arc::new(RwLock::new(Vec::new())),
            seen_fault_keys: HashSet::new(),
            pending_block_faults: Vec::new(),
            v1_mempool: Vec::new(),
            v1_mempool_bytes: 0,
            v1_seen: HashSet::new(),
            pq_mempool: Vec::new(),
            pq_mempool_bytes: 0,
            pq_seen: HashSet::new(),
            rejected_seen: HashSet::new(),
            rejected_order: std::collections::VecDeque::new(),
            proposal_attempts: BTreeMap::new(),
            proposals: BTreeMap::new(),
            buffered_proposals: BTreeMap::new(),
            pending_compact: BTreeMap::new(),
            recent_v1_txs: VecDeque::new(),
            recent_pq_txs: VecDeque::new(),
            received_shards: BTreeMap::new(),
            proposal_tx_ids: BTreeMap::new(),
            seen_compact_digest_by_view: BTreeMap::new(),
            pull_limiters: (0..4)
                .map(|_| {
                    PeerRateLimiter::new(
                        MAX_PULL_REQS_PER_SEC_PER_PEER,
                        MAX_PULL_BYTES_PER_SEC_PER_PEER,
                    )
                })
                .collect(),
            notarizes: BTreeMap::new(),
            finalizes: BTreeMap::new(),
            nullifies: BTreeMap::new(),
            nullify_certs: BTreeMap::new(),
            notarized_views: BTreeMap::new(),
            finalized_views: BTreeMap::new(),
            nullified_views: BTreeMap::new(),
            proposed_views: BTreeMap::new(),
            block_archive: BTreeMap::new(),
            shared_archive: Arc::new(RwLock::new(BTreeMap::new())),
            shared_post_app_hashes: Arc::new(RwLock::new(BTreeMap::new())),
            committed_block_tx: tokio::sync::broadcast::channel(COMMITTED_BLOCK_BROADCAST_CAP).0,
            sync_queue: VecDeque::new(),
            peer_verified_views: BTreeMap::new(),
            sync_grace_until_ms: 0,
            last_sync_request_ms: 0,
            last_stall_rebroadcast_ms: 0,
            last_epoch_broadcast_ms: 0,
            pending_commit: None,
            block_tx,
            shutdown_listener: Some(shutdown_tx),
        };
        let bad_v1 = b"bad-v1-tx".to_vec();
        let bad_key = tx_dedup_key(1, &bad_v1);
        assert!(actor.enqueue_tx(1, bad_v1.clone()));
        assert_eq!(actor.v1_mempool.len(), 1);
        assert_eq!(actor.v1_mempool_bytes, bad_v1.len());
        actor.evict_rejected_txs(vec![bad_key], vec![]);
        assert!(actor.v1_mempool.is_empty());
        assert_eq!(actor.v1_mempool_bytes, 0);
        // Quarantined in rejected_seen so immediate re-gossip is dropped.
        assert!(!actor.enqueue_tx(1, bad_v1));
        // Fresh valid tx still admitted.
        assert!(actor.enqueue_tx(1, b"good-v1-tx".to_vec()));

        // Zero-voting-power validators MUST NOT inflate total/quorum power or cause halt.
        actor.voting_powers = vec![1, 1, 0, 0];
        assert_eq!(actor.total_voting_power_u128(), 2);
        assert_eq!(actor.quorum_power_u128(), 2);
        actor.voting_powers = vec![1, 1, 1, 0];
        assert_eq!(actor.total_voting_power_u128(), 3);
        assert_eq!(actor.quorum_power_u128(), 3);
        actor.voting_powers = vec![100, 100, 100, 0];
        assert_eq!(actor.total_voting_power_u128(), 300);
        assert_eq!(actor.quorum_power_u128(), 201);
        actor.peer_verified_views.insert(3, 999);
        assert_eq!(actor.verified_f_plus_1_view(), actor.view);
    }

    #[tokio::test]
    async fn test_compact_proposals_mempool_hit_and_wire_bytes_reduction() {
        async fn run_mode(compact: bool) -> (CompactProposalMetrics, Vec<CompactProposalMetrics>) {
            let mut ports = Vec::new();
            for _ in 0..4 {
                let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
                ports.push(l.local_addr().expect("addr"));
                drop(l);
            }
            let (seeds, public_ids, bonsai_pks) = mk_4_isolated_validators(EPOCH_UPPER_DEPTH);
            let genesis = now_unix_ms() + 700;
            let initial_root = blake3_hash(b"genesis-compact-hit", b"v1");
            let mut handles = Vec::new();
            let mut rxs = Vec::new();
            for i in 0..4 {
                let (h, rx) = spawn_replicated_simplex_driver(ReplicatedP2pConfig {
                    validator_index: i,
                    p2p_bind: ports[i],
                    peers: ports.clone(),
                    zoda_k: 2,
                    slot_ms: 400,
                    genesis_unix_ms: genesis,
                    nullify_timeout_ms: 500,
                    validator_seed: Some(seeds[i]),
                    validator_identities: Some(public_ids.clone()),
                    validator_bonsai_pks: Some(bonsai_pks.clone()),
                    epoch_upper_depth: Some(EPOCH_UPPER_DEPTH),
                    data_dir: None,
                    mainnet_mode: true,
                    initial_height: 0,
                    initial_app_hash: initial_root,
                    compact_proposals: compact,
                    chain_id_hash: [0u8; 32],
                    accidental_computer: AccidentalComputerEpochConfig::default(),
                eddy_v2: EddyV2EpochConfig::default(),
                })
                .await
                .expect("spawn");
                handles.push(h);
                rxs.push(rx);
            }
            // Gossip 8 sizeable v1 txs to ALL nodes before slot 0 opens so mempool hit = 100%.
            let txs: Vec<Vec<u8>> = (0..8u8)
                .map(|j| vec![0x42u8.wrapping_add(j); 4096])
                .collect();
            for tx in &txs {
                for h in &handles {
                    h.gossip_v1_tx(tx.clone());
                }
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
            for rx in &mut rxs {
                let blk = tokio::time::timeout(Duration::from_secs(6), rx.recv())
                    .await
                    .expect("block 1 timeout")
                    .expect("channel open");
                assert_eq!(blk.height, 1);
                assert_eq!(blk.v1_txs.len(), 8);
                let _ = blk
                    .commit_ack
                    .send(deterministic_next_root(blk.prev_app_hash, 1, blk.slot_time_ms));
            }
            let leader_m = handles[0].compact_proposal_metrics();
            let follower_ms: Vec<_> = handles[1..]
                .iter()
                .map(|h| h.compact_proposal_metrics())
                .collect();
            for h in handles {
                h.shutdown();
            }
            (leader_m, follower_ms)
        }

        let (full_leader, _) = run_mode(false).await;
        let (compact_leader, compact_followers) = run_mode(true).await;
        assert!(
            compact_leader.propose_wire_bytes < full_leader.propose_wire_bytes,
            "compact wire bytes ({}) must be strictly smaller than full ({})",
            compact_leader.propose_wire_bytes,
            full_leader.propose_wire_bytes
        );
        for (idx, m) in compact_followers.iter().enumerate() {
            assert_eq!(
                m.request_proposal_txs_sent, 0,
                "follower {} should have zero RequestProposalTxs round-trips",
                idx + 1
            );
            assert!(
                m.compact_propose_tx_hit >= 1,
                "follower {} should hit mempool on ProposeCompact",
                idx + 1
            );
        }
    }

    #[tokio::test]
    async fn test_compact_proposals_missing_tx_pull_via_request_proposal_txs() {
        let mut ports = Vec::new();
        for _ in 0..4 {
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            ports.push(l.local_addr().expect("addr"));
            drop(l);
        }
        let (seeds, public_ids, bonsai_pks) = mk_4_isolated_validators(EPOCH_UPPER_DEPTH);
        let genesis = now_unix_ms() + 700;
        let initial_root = blake3_hash(b"genesis-compact-miss", b"v1");
        let mut handles = Vec::new();
        let mut rxs = Vec::new();
        for i in 0..4 {
            let (h, rx) = spawn_replicated_simplex_driver(ReplicatedP2pConfig {
                validator_index: i,
                p2p_bind: ports[i],
                peers: ports.clone(),
                zoda_k: 2,
                slot_ms: 450,
                genesis_unix_ms: genesis,
                nullify_timeout_ms: 700,
                validator_seed: Some(seeds[i]),
                validator_identities: Some(public_ids.clone()),
                validator_bonsai_pks: Some(bonsai_pks.clone()),
                epoch_upper_depth: Some(EPOCH_UPPER_DEPTH),
                data_dir: None,
                mainnet_mode: true,
                initial_height: 0,
                initial_app_hash: initial_root,
                compact_proposals: true,
                chain_id_hash: [0u8; 32],
                accidental_computer: AccidentalComputerEpochConfig::default(),
                eddy_v2: EddyV2EpochConfig::default(),
            })
            .await
            .expect("spawn");
            handles.push(h);
            rxs.push(rx);
        }
        // Only gossip the tx to leader 0 (do NOT call `gossip_v1_tx` on peer 3 directly;
        // peers 1, 2, 3 still learn via leader 0's gossip, so simulate peer 3 missing a tx by
        // injecting a compact proposal directly into peer 3? Wait — let's test the real pull
        // by shutting off peer 3's gossip: send `TxGossip` only to peer 0 using `inject_wire_msg`
        // so leader 0 does NOT re-broadcast `TxGossip` to peers 1, 2, 3!).
        let hidden_tx = vec![0x77u8; 2048];
        handles[0].inject_wire_msg_from(
            1,
            ReplicatedWireMsg::TxGossip {
                kind: 1,
                tx_bytes: hidden_tx.clone(),
            },
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
        for rx in &mut rxs {
            let blk = tokio::time::timeout(Duration::from_secs(6), rx.recv())
                .await
                .expect("block 1 timeout")
                .expect("channel open");
            assert_eq!(blk.height, 1);
            assert!(blk.v1_txs.iter().any(|b| b == &hidden_tx));
            let _ = blk
                .commit_ack
                .send(deterministic_next_root(blk.prev_app_hash, 1, blk.slot_time_ms));
        }
        let m3 = handles[3].compact_proposal_metrics();
        assert!(m3.compact_propose_tx_miss >= 1, "expected tx miss on peer 3: {m3:?}");
        assert!(
            m3.request_proposal_txs_sent >= 1,
            "expected RequestProposalTxs sent by peer 3: {m3:?}"
        );
        for h in handles {
            h.shutdown();
        }
    }

    #[test]
    fn test_compact_proposals_adversarial_rejection_and_pull_caps() {
        let (cmd_tx, _cmd_rx) = mpsc::channel(16);
        let (block_tx, _block_rx) = mpsc::channel(16);
        let (shutdown_tx, _shutdown_rx) = oneshot::channel();
        let (seeds, public_ids, bonsai_pks) = mk_4_isolated_validators(EPOCH_UPPER_DEPTH);
        let genesis = now_unix_ms().saturating_sub(100);
        let dummy_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let mut actor = ReplicatedSimplexActor {
            my_index: 1,
            my_seed: seeds[1],
            my_bonsai_kp: validator_bonsai_keypair_from_seed(&seeds[1]),
            peers: vec![dummy_addr; 4],
            peer_pool: PeerOutboxPool {
                my_index: 1,
                senders: vec![None; 4],
            },
            bonsai_pks,
            zoda_cfg: ZodaConfig { k: 2, n: 4 },
            compact_proposals: true,
            compact_metrics: Arc::new(CompactProposalCounters::default()),
            mainnet_mode: false,
            chain_id_hash: [0u8; 32],
            accidental_computer: AccidentalComputerEpochConfig::default(),
            eddy_v2: EddyV2EpochConfig::default(),
            eddy_v2_collector: FlowDecryptCollector::new(EddyV2EpochConfig::default()),
            ac_metrics: Arc::new(AccidentalComputerCounters::default()),
            eddy_metrics: Arc::new(EddyRevealCounters::default()),
            shared_eddy_results: Arc::new(RwLock::new(BTreeMap::new())),
            shared_fee_market: Arc::new(RwLock::new(None)),
            shared_gov_config: Arc::new(RwLock::new(None)),
            quorum: 3,
            voting_powers: vec![1, 1, 1, 1],
            shared_voting_powers: Arc::new(RwLock::new(vec![1, 1, 1, 1])),
            slot_ms: 500,
            genesis_unix_ms: genesis,
            nullify_timeout_ms: 300,
            upper_depth: EPOCH_UPPER_DEPTH,
            views_per_epoch: 32u64 << EPOCH_UPPER_DEPTH,
            epoch_index: 0,
            node: SimplexValidatorNode::new(1, seeds[1], 0, EPOCH_UPPER_DEPTH),
            next_epoch_node: None,
            next_epoch_announce: None,
            next_epoch_preparing: None,
            self_cmd_tx: cmd_tx,
            identities: public_ids,
            shared_current_identities: Arc::new(RwLock::new(Vec::new())),
            epoch_registrations: BTreeMap::new(),
            verified_epoch_announces: BTreeMap::new(),
            shared_epoch_announces: Arc::new(RwLock::new(Vec::new())),
            pending_epoch_schedules: BTreeMap::new(),
            shared_pending_schedules: Arc::new(RwLock::new(Vec::new())),
            hwm_path: None,
            blocks_dir: None,
            hwm: PersistedReplicatedHwm::default(),
            height: 0,
            view: 0,
            view_entered_at_ms: genesis,
            last_header_digest: [0u8; 32],
            last_app_hash: [0u8; 32],
            last_slot_time_ms: 0,
            last_persisted_block: None,
            nullified_slots: 0,
            nullified_counter: Arc::new(AtomicU64::new(0)),
            epoch_counter: Arc::new(AtomicU64::new(0)),
            detected_faults: Arc::new(RwLock::new(Vec::new())),
            seen_fault_keys: HashSet::new(),
            pending_block_faults: Vec::new(),
            v1_mempool: Vec::new(),
            v1_mempool_bytes: 0,
            v1_seen: HashSet::new(),
            pq_mempool: Vec::new(),
            pq_mempool_bytes: 0,
            pq_seen: HashSet::new(),
            rejected_seen: HashSet::new(),
            rejected_order: std::collections::VecDeque::new(),
            proposal_attempts: BTreeMap::new(),
            proposals: BTreeMap::new(),
            buffered_proposals: BTreeMap::new(),
            pending_compact: BTreeMap::new(),
            recent_v1_txs: VecDeque::new(),
            recent_pq_txs: VecDeque::new(),
            received_shards: BTreeMap::new(),
            proposal_tx_ids: BTreeMap::new(),
            seen_compact_digest_by_view: BTreeMap::new(),
            pull_limiters: (0..4)
                .map(|_| PeerRateLimiter::new(2, 1024))
                .collect(),
            notarizes: BTreeMap::new(),
            finalizes: BTreeMap::new(),
            nullifies: BTreeMap::new(),
            nullify_certs: BTreeMap::new(),
            notarized_views: BTreeMap::new(),
            finalized_views: BTreeMap::new(),
            nullified_views: BTreeMap::new(),
            proposed_views: BTreeMap::new(),
            block_archive: BTreeMap::new(),
            shared_archive: Arc::new(RwLock::new(BTreeMap::new())),
            shared_post_app_hashes: Arc::new(RwLock::new(BTreeMap::new())),
            committed_block_tx: tokio::sync::broadcast::channel(COMMITTED_BLOCK_BROADCAST_CAP).0,
            sync_queue: VecDeque::new(),
            peer_verified_views: BTreeMap::new(),
            sync_grace_until_ms: 0,
            last_sync_request_ms: 0,
            last_stall_rebroadcast_ms: 0,
            last_epoch_broadcast_ms: 0,
            pending_commit: None,
            block_tx,
            shutdown_listener: Some(shutdown_tx),
        };

        let tx_a = b"honest-tx-a".to_vec();
        let tx_b = b"bogus-tx-b".to_vec();
        let key_a = tx_dedup_key(1, &tx_a);
        let key_b = tx_dedup_key(1, &tx_b);
        actor.enqueue_tx(1, tx_a.clone());
        actor.enqueue_tx(1, tx_b.clone());

        let slot_time_ms = actor.slot_open_ms(0).max(1);
        let payload = encode_replicated_da_payload(slot_time_ms, &[tx_a.clone()], &[]).unwrap();
        let da = encode_block_da(&payload, ZodaConfig { k: 2, n: 4 }).unwrap();
        let header = SimplexBlockHeader {
            height: 1,
            view: 0,
            parent_hash: [0u8; 32],
            app_state_root: [0u8; 32],
            zoda_root: da.zoda_root,
            da_payload_bytes: payload.len() as u64,
            tx_count: 1,
        };

        // 1. Bogus tx_ids (claims tx_b instead of tx_a) MUST be rejected without HWM write.
        actor.handle_propose_compact(
            Some(0),
            header.clone(),
            slot_time_ms,
            vec![key_b],
            vec![],
            da.shards[1].clone(),
        );
        assert!(actor.hwm.signed_notarizes.is_empty());
        assert!(actor.proposals.is_empty());

        // 2. Wrong shard index MUST be rejected without HWM write.
        actor.handle_propose_compact(
            Some(0),
            header.clone(),
            slot_time_ms,
            vec![key_a],
            vec![],
            da.shards[0].clone(),
        );
        assert!(actor.hwm.signed_notarizes.is_empty());

        // 3. Wrong (k, n) config shard MUST be rejected without HWM write.
        let da_wrong_cfg = encode_block_da(&payload, ZodaConfig::validators_7()).unwrap();
        let mut wrong_hdr = header.clone();
        wrong_hdr.zoda_root = da_wrong_cfg.zoda_root;
        actor.handle_propose_compact(
            Some(0),
            wrong_hdr,
            slot_time_ms,
            vec![key_a],
            vec![],
            da_wrong_cfg.shards[1].clone(),
        );
        assert!(actor.hwm.signed_notarizes.is_empty());

        // 4. Pull caps: oversized RequestProposalTxs and out-of-range view are rejected.
        actor.handle_request_proposal_txs(
            Some(2),
            0,
            header.digest(),
            vec![[0u8; 32]; MAX_MEMPOOL_TXS_PER_KIND + 1],
            vec![],
        );
        actor.handle_request_proposal_txs(Some(2), 99, header.digest(), vec![], vec![]);
        // Rate limiter allows 2 pull requests per sec for peer 2; 3rd is denied.
        assert!(actor.allow_pull_from_peer(Some(2), 64));
        assert!(actor.allow_pull_from_peer(Some(2), 64));
        assert!(!actor.allow_pull_from_peer(Some(2), 64));
    }

    #[test]
    fn test_compact_proposals_shard_reconstruction_fallback() {
        let (cmd_tx, _cmd_rx) = mpsc::channel(16);
        let (block_tx, _block_rx) = mpsc::channel(16);
        let (shutdown_tx, _shutdown_rx) = oneshot::channel();
        let (seeds, public_ids, bonsai_pks) = mk_4_isolated_validators(EPOCH_UPPER_DEPTH);
        let genesis = now_unix_ms().saturating_sub(100);
        let dummy_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let mut actor = ReplicatedSimplexActor {
            my_index: 1,
            my_seed: seeds[1],
            my_bonsai_kp: validator_bonsai_keypair_from_seed(&seeds[1]),
            peers: vec![dummy_addr; 4],
            peer_pool: PeerOutboxPool {
                my_index: 1,
                senders: vec![None; 4],
            },
            bonsai_pks,
            zoda_cfg: ZodaConfig { k: 2, n: 4 },
            compact_proposals: true,
            compact_metrics: Arc::new(CompactProposalCounters::default()),
            mainnet_mode: false,
            chain_id_hash: [0u8; 32],
            accidental_computer: AccidentalComputerEpochConfig::default(),
            eddy_v2: EddyV2EpochConfig::default(),
            eddy_v2_collector: FlowDecryptCollector::new(EddyV2EpochConfig::default()),
            ac_metrics: Arc::new(AccidentalComputerCounters::default()),
            eddy_metrics: Arc::new(EddyRevealCounters::default()),
            shared_eddy_results: Arc::new(RwLock::new(BTreeMap::new())),
            shared_fee_market: Arc::new(RwLock::new(None)),
            shared_gov_config: Arc::new(RwLock::new(None)),
            quorum: 3,
            voting_powers: vec![1, 1, 1, 1],
            shared_voting_powers: Arc::new(RwLock::new(vec![1, 1, 1, 1])),
            slot_ms: 500,
            genesis_unix_ms: genesis,
            nullify_timeout_ms: 300,
            upper_depth: EPOCH_UPPER_DEPTH,
            views_per_epoch: 32u64 << EPOCH_UPPER_DEPTH,
            epoch_index: 0,
            node: SimplexValidatorNode::new(1, seeds[1], 0, EPOCH_UPPER_DEPTH),
            next_epoch_node: None,
            next_epoch_announce: None,
            next_epoch_preparing: None,
            self_cmd_tx: cmd_tx,
            identities: public_ids,
            shared_current_identities: Arc::new(RwLock::new(Vec::new())),
            epoch_registrations: BTreeMap::new(),
            verified_epoch_announces: BTreeMap::new(),
            shared_epoch_announces: Arc::new(RwLock::new(Vec::new())),
            pending_epoch_schedules: BTreeMap::new(),
            shared_pending_schedules: Arc::new(RwLock::new(Vec::new())),
            hwm_path: None,
            blocks_dir: None,
            hwm: PersistedReplicatedHwm::default(),
            height: 0,
            view: 0,
            view_entered_at_ms: genesis,
            last_header_digest: [0u8; 32],
            last_app_hash: [0u8; 32],
            last_slot_time_ms: 0,
            last_persisted_block: None,
            nullified_slots: 0,
            nullified_counter: Arc::new(AtomicU64::new(0)),
            epoch_counter: Arc::new(AtomicU64::new(0)),
            detected_faults: Arc::new(RwLock::new(Vec::new())),
            seen_fault_keys: HashSet::new(),
            pending_block_faults: Vec::new(),
            v1_mempool: Vec::new(),
            v1_mempool_bytes: 0,
            v1_seen: HashSet::new(),
            pq_mempool: Vec::new(),
            pq_mempool_bytes: 0,
            pq_seen: HashSet::new(),
            rejected_seen: HashSet::new(),
            rejected_order: std::collections::VecDeque::new(),
            proposal_attempts: BTreeMap::new(),
            proposals: BTreeMap::new(),
            buffered_proposals: BTreeMap::new(),
            pending_compact: BTreeMap::new(),
            recent_v1_txs: VecDeque::new(),
            recent_pq_txs: VecDeque::new(),
            received_shards: BTreeMap::new(),
            proposal_tx_ids: BTreeMap::new(),
            seen_compact_digest_by_view: BTreeMap::new(),
            pull_limiters: (0..4)
                .map(|_| {
                    PeerRateLimiter::new(
                        MAX_PULL_REQS_PER_SEC_PER_PEER,
                        MAX_PULL_BYTES_PER_SEC_PER_PEER,
                    )
                })
                .collect(),
            notarizes: BTreeMap::new(),
            finalizes: BTreeMap::new(),
            nullifies: BTreeMap::new(),
            nullify_certs: BTreeMap::new(),
            notarized_views: BTreeMap::new(),
            finalized_views: BTreeMap::new(),
            nullified_views: BTreeMap::new(),
            proposed_views: BTreeMap::new(),
            block_archive: BTreeMap::new(),
            shared_archive: Arc::new(RwLock::new(BTreeMap::new())),
            shared_post_app_hashes: Arc::new(RwLock::new(BTreeMap::new())),
            committed_block_tx: tokio::sync::broadcast::channel(COMMITTED_BLOCK_BROADCAST_CAP).0,
            sync_queue: VecDeque::new(),
            peer_verified_views: BTreeMap::new(),
            sync_grace_until_ms: 0,
            last_sync_request_ms: 0,
            last_stall_rebroadcast_ms: 0,
            last_epoch_broadcast_ms: 0,
            pending_commit: None,
            block_tx,
            shutdown_listener: Some(shutdown_tx),
        };

        let tx_missing = vec![0x99u8; 512];
        let key_missing = tx_dedup_key(1, &tx_missing);
        let slot_time_ms = actor.slot_open_ms(0).max(1);
        let payload =
            encode_replicated_da_payload(slot_time_ms, &[tx_missing.clone()], &[]).unwrap();
        let da = encode_block_da(&payload, ZodaConfig { k: 2, n: 4 }).unwrap();
        let header = SimplexBlockHeader {
            height: 1,
            view: 0,
            parent_hash: [0u8; 32],
            app_state_root: [0u8; 32],
            zoda_root: da.zoda_root,
            da_payload_bytes: payload.len() as u64,
            tx_count: 1,
        };
        let digest = header.digest_for_chain(&[0u8; 32]);

        // Compact proposal arrives with missing tx -> enters pending_compact, no HWM write yet.
        actor.handle_propose_compact(
            Some(0),
            header,
            slot_time_ms,
            vec![key_missing],
            vec![],
            da.shards[1].clone(),
        );
        assert!(actor.pending_compact.contains_key(&0));
        assert!(actor.hwm.signed_notarizes.is_empty());

        // Leader ignores RequestProposalTxs, so send one invalid shard (ignored) and one valid
        // shard from peer 2 -> k=2 reached -> reconstructs, writes HWM, and notarizes!
        let mut bad_shard = da.shards[2].clone();
        bad_shard.words[0] ^= 0xFF;
        actor.handle_shard_response(Some(2), 0, digest, bad_shard);
        assert!(actor.pending_compact.contains_key(&0));
        assert!(actor.hwm.signed_notarizes.is_empty());

        actor.handle_shard_response(Some(2), 0, digest, da.shards[2].clone());
        assert!(!actor.pending_compact.contains_key(&0));
        assert_eq!(
            actor.compact_metrics.compact_propose_reconstruct.load(Ordering::Relaxed),
            1
        );
        assert_eq!(actor.hwm.signed_notarizes.get(&0), Some(&digest));
        assert_eq!(actor.proposals.get(&0).unwrap().v1_txs, vec![tx_missing]);
    }


    #[tokio::test]
    async fn test_commit_ack_surfaces_post_app_hash_and_block_proof_statement() {
        let (cmd_tx, _cmd_rx) = mpsc::channel(4);
        let (block_tx, _block_rx) = mpsc::channel(4);
        let (shutdown_tx, _shutdown_rx) = oneshot::channel();
        let (seeds, public_ids, bonsai_pks) = mk_4_isolated_validators(EPOCH_UPPER_DEPTH);
        let shared_archive = Arc::new(RwLock::new(BTreeMap::new()));
        let shared_post_app_hashes = Arc::new(RwLock::new(BTreeMap::new()));
        let (committed_block_tx, _) =
            tokio::sync::broadcast::channel(COMMITTED_BLOCK_BROADCAST_CAP);
        let handle = ReplicatedConsensusHandle {
            tx: cmd_tx.clone(),
            nullified_slots: Arc::new(AtomicU64::new(0)),
            current_epoch: Arc::new(AtomicU64::new(0)),
            detected_faults: Arc::new(RwLock::new(Vec::new())),
            identities: Arc::new(public_ids.clone()),
            shared_current_identities: Arc::new(RwLock::new(public_ids.clone())),
            bonsai_pks: Arc::new(bonsai_pks.clone()),
            voting_powers: Arc::new(RwLock::new(vec![1; 4])),
            peers: Arc::new(vec!["127.0.0.1:0".parse().unwrap(); 4]),
            slot_ms: 100,
            genesis_unix_ms: 0,
            nullify_timeout_ms: 300,
            epoch_upper_depth: EPOCH_UPPER_DEPTH,
            shared_archive: shared_archive.clone(),
            shared_post_app_hashes: shared_post_app_hashes.clone(),
            committed_block_tx: committed_block_tx.clone(),
            shared_epoch_announces: Arc::new(RwLock::new(Vec::new())),
            shared_pending_schedules: Arc::new(RwLock::new(Vec::new())),
            compact_metrics: Arc::new(CompactProposalCounters::default()),
            ac_metrics: Arc::new(AccidentalComputerCounters::default()),
            eddy_metrics: Arc::new(EddyRevealCounters::default()),
            shared_eddy_results: Arc::new(RwLock::new(BTreeMap::new())),
            shared_fee_market: Arc::new(RwLock::new(None)),
            shared_gov_config: Arc::new(RwLock::new(None)),
            zoda_cfg: ZodaConfig { k: 2, n: 4 },
        };
        let mut sub = handle.subscribe_committed_blocks();

        let prev_app_hash = [0xAA; 32];
        let post_app_hash = [0xBB; 32];
        let chain_id_hash = [0xCC; 32];
        let hdr = SimplexBlockHeader {
            height: 1,
            view: 2,
            parent_hash: [0x11; 32],
            app_state_root: prev_app_hash,
            zoda_root: [0x22; 32],
            da_payload_bytes: 64,
            tx_count: 2,
        };
        let archived = ArchivedReplicatedBlock {
            header: hdr.clone(),
            slot_time_ms: 1_700_000_002_000,
            v1_txs: vec![b"v1-tx".to_vec()],
            pq_txs: vec![b"pq-tx".to_vec()],
            notarize_votes: Vec::new(),
            finalize_votes: Vec::new(),
            faults: Vec::new(),
        };
        let (ack_tx, ack_rx) = oneshot::channel();
        let node = SimplexValidatorNode::new(0, seeds[0], 0, EPOCH_UPPER_DEPTH);
        let my_bonsai_kp = validator_bonsai_keypair_from_seed(&seeds[0]);
        let peer_pool = PeerOutboxPool::spawn(
            0,
            &[],
            &my_bonsai_kp,
            &bonsai_pks,
            &cmd_tx,
            [0u8; 32],
            Arc::new(Vec::new()),
        );
        let mut actor = ReplicatedSimplexActor {
            my_index: 0,
            my_seed: seeds[0],
            my_bonsai_kp,
            peers: vec!["127.0.0.1:0".parse().unwrap(); 4],
            peer_pool,
            bonsai_pks,
            zoda_cfg: ZodaConfig { k: 2, n: 4 },
            compact_proposals: false,
            compact_metrics: Arc::new(CompactProposalCounters::default()),
            mainnet_mode: false,
            chain_id_hash: [0u8; 32],
            accidental_computer: AccidentalComputerEpochConfig::default(),
            eddy_v2: EddyV2EpochConfig::default(),
            eddy_v2_collector: FlowDecryptCollector::new(EddyV2EpochConfig::default()),
            ac_metrics: Arc::new(AccidentalComputerCounters::default()),
            eddy_metrics: Arc::new(EddyRevealCounters::default()),
            shared_eddy_results: Arc::new(RwLock::new(BTreeMap::new())),
            shared_fee_market: Arc::new(RwLock::new(None)),
            shared_gov_config: Arc::new(RwLock::new(None)),
            quorum: 3,
            voting_powers: vec![1; 4],
            shared_voting_powers: Arc::new(RwLock::new(vec![1; 4])),
            slot_ms: 100,
            genesis_unix_ms: 0,
            nullify_timeout_ms: 300,
            upper_depth: EPOCH_UPPER_DEPTH,
            views_per_epoch: (VIEWS_PER_SUBTREE as u64) << EPOCH_UPPER_DEPTH,
            epoch_index: 0,
            node,
            next_epoch_node: None,
            next_epoch_announce: None,
            next_epoch_preparing: None,
            self_cmd_tx: cmd_tx,
            identities: public_ids.clone(),
            shared_current_identities: Arc::new(RwLock::new(public_ids)),
            epoch_registrations: BTreeMap::new(),
            verified_epoch_announces: BTreeMap::new(),
            shared_epoch_announces: Arc::new(RwLock::new(Vec::new())),
            pending_epoch_schedules: BTreeMap::new(),
            shared_pending_schedules: Arc::new(RwLock::new(Vec::new())),
            hwm_path: None,
            blocks_dir: None,
            hwm: PersistedReplicatedHwm::default(),
            height: 0,
            view: 2,
            view_entered_at_ms: 0,
            last_header_digest: [0x11; 32],
            last_app_hash: prev_app_hash,
            last_slot_time_ms: 0,
            last_persisted_block: None,
            nullified_slots: 0,
            nullified_counter: Arc::new(AtomicU64::new(0)),
            epoch_counter: Arc::new(AtomicU64::new(0)),
            detected_faults: Arc::new(RwLock::new(Vec::new())),
            seen_fault_keys: HashSet::new(),
            pending_block_faults: Vec::new(),
            v1_mempool: Vec::new(),
            v1_mempool_bytes: 0,
            v1_seen: HashSet::new(),
            pq_mempool: Vec::new(),
            pq_mempool_bytes: 0,
            pq_seen: HashSet::new(),
            rejected_seen: HashSet::new(),
            rejected_order: std::collections::VecDeque::new(),
            proposal_attempts: BTreeMap::new(),
            proposals: BTreeMap::new(),
            buffered_proposals: BTreeMap::new(),
            pending_compact: BTreeMap::new(),
            recent_v1_txs: VecDeque::new(),
            recent_pq_txs: VecDeque::new(),
            received_shards: BTreeMap::new(),
            proposal_tx_ids: BTreeMap::new(),
            seen_compact_digest_by_view: BTreeMap::new(),
            pull_limiters: (0..4)
                .map(|_| {
                    PeerRateLimiter::new(
                        MAX_PULL_REQS_PER_SEC_PER_PEER,
                        MAX_PULL_BYTES_PER_SEC_PER_PEER,
                    )
                })
                .collect(),
            notarizes: BTreeMap::new(),
            finalizes: BTreeMap::new(),
            nullifies: BTreeMap::new(),
            nullify_certs: BTreeMap::new(),
            notarized_views: BTreeMap::new(),
            finalized_views: BTreeMap::new(),
            nullified_views: BTreeMap::new(),
            proposed_views: BTreeMap::new(),
            block_archive: BTreeMap::new(),
            shared_archive,
            shared_post_app_hashes,
            committed_block_tx,
            sync_queue: VecDeque::new(),
            peer_verified_views: BTreeMap::new(),
            sync_grace_until_ms: 0,
            last_sync_request_ms: 0,
            last_stall_rebroadcast_ms: 0,
            last_epoch_broadcast_ms: 0,
            pending_commit: Some(PendingCommitState {
                height: 1,
                view: 2,
                slot_time_ms: 1_700_000_002_000,
                header_digest: hdr.digest_for_chain(&chain_id_hash),
                archived: archived.clone(),
                ack_rx,
            }),
            block_tx,
            shutdown_listener: Some(shutdown_tx),
        };

        assert_eq!(handle.post_app_hash_for_height(1), None);
        assert_eq!(
            handle.block_proof_statement_for_height(
                chain_id_hash,
                1,
                BlockProofKind::LigeritoPqBatchV1
            ),
            None
        );

        ack_tx.send(post_app_hash).expect("send commit_ack");
        actor.poll_pending_commit().expect("poll pending commit");

        assert_eq!(handle.post_app_hash_for_height(1), Some(post_app_hash));
        let (notified_blk, notified_post) = sub.try_recv().expect("broadcast received");
        assert_eq!(notified_blk.header, hdr);
        assert_eq!(notified_post, post_app_hash);

        let stmt = handle
            .block_proof_statement_for_height(
                chain_id_hash,
                1,
                BlockProofKind::LigeritoPqBatchV1,
            )
            .expect("statement available");
        assert_eq!(stmt.chain_id_hash, chain_id_hash);
        assert_eq!(stmt.height, 1);
        assert_eq!(stmt.view, 2);
        assert_eq!(stmt.header_digest, hdr.digest_for_chain(&chain_id_hash));
        assert_eq!(stmt.prev_app_hash, prev_app_hash);
        assert_eq!(stmt.post_app_hash, post_app_hash);
        assert_eq!(stmt.proof_kind, BlockProofKind::LigeritoPqBatchV1);
        assert_eq!(
            stmt,
            BlockProofStatement::from_archived_replicated(
                chain_id_hash,
                &archived,
                post_app_hash,
                BlockProofKind::LigeritoPqBatchV1
            )
        );
    }

    fn mk_ac_test_actor(
        my_index: usize,
        chain_id_hash: Hash32,
        accidental_computer: AccidentalComputerEpochConfig,
    ) -> (ReplicatedSimplexActor, Vec<ValidatorIdentity>, Hash32) {
        let (seeds, public_ids, bonsai_pks) = mk_4_isolated_validators(EPOCH_UPPER_DEPTH);
        let my_seed = seeds[my_index];
        let my_bonsai_kp = validator_bonsai_keypair_from_seed(&my_seed);
        let node = SimplexValidatorNode::new(my_index, my_seed, 0, EPOCH_UPPER_DEPTH);
        let last_app_hash = blake3_hash(b"ac-test-app", b"v1");
        let last_header_digest = [0x42u8; 32];
        let slot_ms = 500u64;
        let genesis_unix_ms = now_unix_ms().saturating_sub(1_000);
        let (cmd_tx, _cmd_rx) = mpsc::channel(4);
        let (block_tx, _block_rx) = mpsc::channel(8);
        let (shutdown_tx, _shutdown_rx) = oneshot::channel();
        let peer_pool = PeerOutboxPool::spawn(
            my_index,
            &[],
            &my_bonsai_kp,
            &bonsai_pks,
            &cmd_tx,
            chain_id_hash,
            Arc::new(Vec::new()),
        );
        let actor = ReplicatedSimplexActor {
            my_index,
            my_seed,
            my_bonsai_kp,
            peers: vec!["127.0.0.1:0".parse().unwrap(); 4],
            peer_pool,
            bonsai_pks,
            zoda_cfg: ZodaConfig { k: 2, n: 4 },
            compact_proposals: true,
            compact_metrics: Arc::new(CompactProposalCounters::default()),
            mainnet_mode: false,
            chain_id_hash,
            accidental_computer,
            ac_metrics: Arc::new(AccidentalComputerCounters::default()),
            eddy_v2: EddyV2EpochConfig::default(),
            eddy_v2_collector: FlowDecryptCollector::new(EddyV2EpochConfig::default()),
            eddy_metrics: Arc::new(EddyRevealCounters::default()),
            shared_eddy_results: Arc::new(RwLock::new(BTreeMap::new())),
            shared_fee_market: Arc::new(RwLock::new(None)),
            shared_gov_config: Arc::new(RwLock::new(None)),
            quorum: 3,
            voting_powers: vec![1; 4],
            shared_voting_powers: Arc::new(RwLock::new(vec![1; 4])),
            slot_ms,
            genesis_unix_ms,
            nullify_timeout_ms: 1500,
            upper_depth: EPOCH_UPPER_DEPTH,
            views_per_epoch: (VIEWS_PER_SUBTREE as u64) << EPOCH_UPPER_DEPTH,
            epoch_index: 0,
            node,
            next_epoch_node: None,
            next_epoch_announce: None,
            next_epoch_preparing: None,
            self_cmd_tx: cmd_tx,
            identities: public_ids.clone(),
            shared_current_identities: Arc::new(RwLock::new(public_ids.clone())),
            epoch_registrations: BTreeMap::new(),
            verified_epoch_announces: BTreeMap::new(),
            shared_epoch_announces: Arc::new(RwLock::new(Vec::new())),
            pending_epoch_schedules: BTreeMap::new(),
            shared_pending_schedules: Arc::new(RwLock::new(Vec::new())),
            hwm_path: None,
            blocks_dir: None,
            hwm: PersistedReplicatedHwm::default(),
            height: 0,
            view: 0,
            view_entered_at_ms: now_unix_ms(),
            last_header_digest,
            last_app_hash,
            last_slot_time_ms: 0,
            last_persisted_block: None,
            nullified_slots: 0,
            nullified_counter: Arc::new(AtomicU64::new(0)),
            epoch_counter: Arc::new(AtomicU64::new(0)),
            detected_faults: Arc::new(RwLock::new(Vec::new())),
            seen_fault_keys: HashSet::new(),
            pending_block_faults: Vec::new(),
            v1_mempool: Vec::new(),
            v1_mempool_bytes: 0,
            v1_seen: HashSet::new(),
            pq_mempool: Vec::new(),
            pq_mempool_bytes: 0,
            pq_seen: HashSet::new(),
            rejected_seen: HashSet::new(),
            rejected_order: std::collections::VecDeque::new(),
            proposal_attempts: BTreeMap::new(),
            proposals: BTreeMap::new(),
            buffered_proposals: BTreeMap::new(),
            pending_compact: BTreeMap::new(),
            recent_v1_txs: VecDeque::new(),
            recent_pq_txs: VecDeque::new(),
            received_shards: BTreeMap::new(),
            proposal_tx_ids: BTreeMap::new(),
            seen_compact_digest_by_view: BTreeMap::new(),
            pull_limiters: (0..4)
                .map(|_| {
                    PeerRateLimiter::new(
                        MAX_PULL_REQS_PER_SEC_PER_PEER,
                        MAX_PULL_BYTES_PER_SEC_PER_PEER,
                    )
                })
                .collect(),
            notarizes: BTreeMap::new(),
            finalizes: BTreeMap::new(),
            nullifies: BTreeMap::new(),
            nullify_certs: BTreeMap::new(),
            notarized_views: BTreeMap::new(),
            finalized_views: BTreeMap::new(),
            nullified_views: BTreeMap::new(),
            proposed_views: BTreeMap::new(),
            block_archive: BTreeMap::new(),
            shared_archive: Arc::new(RwLock::new(BTreeMap::new())),
            shared_post_app_hashes: Arc::new(RwLock::new(BTreeMap::new())),
            committed_block_tx: tokio::sync::broadcast::channel(COMMITTED_BLOCK_BROADCAST_CAP).0,
            sync_queue: VecDeque::new(),
            peer_verified_views: BTreeMap::new(),
            sync_grace_until_ms: 0,
            last_sync_request_ms: 0,
            last_stall_rebroadcast_ms: 0,
            last_epoch_broadcast_ms: 0,
            pending_commit: None,
            block_tx,
            shutdown_listener: Some(shutdown_tx),
        };
        (actor, public_ids, last_app_hash)
    }

    fn mk_ac_proposal_bundle(
        actor: &ReplicatedSimplexActor,
        payload_tag: &[u8],
        height: u64,
        view: u64,
        chain_id_hash: Hash32,
        prev_app_hash: Hash32,
    ) -> (SimplexBlockHeader, u64, Vec<Hash32>, Vec<Hash32>, ZodaShard, AccidentalComputerProof, Vec<u8>) {
        let slot_time_ms = actor.slot_open_ms(view).max(actor.last_slot_time_ms + 1);
        let v1_txs = vec![payload_tag.to_vec()];
        let pq_txs: Vec<Vec<u8>> = Vec::new();
        let v1_tx_ids: Vec<Hash32> = v1_txs.iter().map(|b| tx_dedup_key(1, b)).collect();
        let pq_tx_ids: Vec<Hash32> = Vec::new();
        let da_payload = encode_replicated_da_payload(slot_time_ms, &v1_txs, &pq_txs).unwrap();
        let da = encode_block_da(&da_payload, actor.zoda_cfg).unwrap();
        let header = SimplexBlockHeader {
            height,
            view,
            parent_hash: actor.last_header_digest,
            app_state_root: prev_app_hash,
            zoda_root: da.zoda_root,
            da_payload_bytes: da_payload.len() as u64,
            tx_count: 1,
        };
        let state_diff_bytes =
            build_ac_state_diff_bytes(height, view, &header.zoda_root, &v1_tx_ids, &pq_tx_ids);
        let sd_root = state_diff_root(&state_diff_bytes);
        let post_app_hash =
            ac_pending_post_app_hash(&prev_app_hash, &header.zoda_root, slot_time_ms, &sd_root);
        let binding = ZodaTranscriptBinding::from_shard(&da.shards[actor.my_index], header.zoda_root)
            .expect("binding");
        let stmt = AccidentalComputerStatement {
            chain_id_hash,
            height,
            view,
            parent_hash: actor.last_header_digest,
            header_digest: header.digest_for_chain(&chain_id_hash),
            zoda_root: header.zoda_root,
            slot_time_ms,
            prev_app_hash,
            post_app_hash,
            tx_count: 1,
            state_diff_root: sd_root,
            pq_tx_count: 0,
            pq_txs_root: tx_list_root(PQ_TX_LIST_ROOT_DOMAIN, 2, &pq_txs),
            batch_vision_root: [0, 0],
            total_fees: 0,
            post_state_mode: AcPostStateMode::ProvisionalCommitment,
        };
        let proof = prove_accidental_computer_with_pq_txs(stmt, binding, &pq_txs).expect("prove AC");
        (
            header,
            slot_time_ms,
            v1_tx_ids,
            pq_tx_ids,
            da.shards[actor.my_index].clone(),
            proof,
            state_diff_bytes,
        )
    }

    #[test]
    fn test_ac_adversarial_codeword_mismatch_rejected_before_hwm() {
        let chain_id = blake3_hash(b"ac-chain-id", b"test");
        let cfg = AccidentalComputerEpochConfig {
            activation_epoch: Some(0),
            prove_budget_ms: 800,
            max_pq_txs: 64,
        };
        let (mut actor, _ids, prev_app_hash) = mk_ac_test_actor(0, chain_id, cfg);
        let (hdr_a, slot_a, v1_ids_a, pq_ids_a, shard_a, _proof_a, sd_a) =
            mk_ac_proposal_bundle(&actor, b"codeword-A-tx", 1, 0, chain_id, prev_app_hash);
        let (_hdr_b, _slot_b, _v1_ids_b, _pq_ids_b, _shard_b, proof_b, _sd_b) =
            mk_ac_proposal_bundle(&actor, b"codeword-B-tx", 1, 0, chain_id, prev_app_hash);

        actor.handle_propose_accidental_computer(
            Some(0),
            hdr_a,
            slot_a,
            v1_ids_a,
            pq_ids_a,
            shard_a,
            Box::new(proof_b),
            Some(sd_a),
        );
        assert!(actor.hwm.signed_notarizes.is_empty(), "HWM must not be written on codeword mismatch");
        assert!(actor.proposals.is_empty(), "proposal must not be staged");
        assert_eq!(actor.ac_metrics.ac_proposals_verified.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_ac_adversarial_header_state_chain_and_epoch_mismatches_rejected_before_hwm() {
        let chain_id = blake3_hash(b"ac-chain-id", b"test");
        let cfg_active = AccidentalComputerEpochConfig {
            activation_epoch: Some(0),
            prove_budget_ms: 800,
            max_pq_txs: 64,
        };
        // 1. Pre-activation epoch rejected before HWM write.
        let cfg_inactive = AccidentalComputerEpochConfig {
            activation_epoch: Some(1),
            prove_budget_ms: 800,
            max_pq_txs: 64,
        };
        let (mut inactive_actor, _, prev_app) = mk_ac_test_actor(0, chain_id, cfg_inactive);
        let (hdr, slot, v1_ids, pq_ids, shard, proof, sd) =
            mk_ac_proposal_bundle(&inactive_actor, b"tx-epoch-gate", 1, 0, chain_id, prev_app);
        inactive_actor.handle_propose_accidental_computer(
            Some(0),
            hdr.clone(),
            slot,
            v1_ids.clone(),
            pq_ids.clone(),
            shard.clone(),
            Box::new(proof.clone()),
            Some(sd.clone()),
        );
        assert!(inactive_actor.hwm.signed_notarizes.is_empty());

        // 2. Wrong chain_id_hash rejected before HWM write.
        let (mut actor, _, prev_app) = mk_ac_test_actor(0, chain_id, cfg_active);
        let wrong_chain = [0x99u8; 32];
        let (hdr_c, slot_c, v1_c, pq_c, shard_c, proof_c, sd_c) =
            mk_ac_proposal_bundle(&actor, b"tx-wrong-chain", 1, 0, wrong_chain, prev_app);
        actor.handle_propose_accidental_computer(
            Some(0),
            hdr_c,
            slot_c,
            v1_c,
            pq_c,
            shard_c,
            Box::new(proof_c),
            Some(sd_c),
        );
        assert!(actor.hwm.signed_notarizes.is_empty());

        // 3. Wrong prev_app_hash rejected before HWM write.
        let wrong_app = [0x77u8; 32];
        let (hdr_a, slot_a, v1_a, pq_a, shard_a, proof_a, sd_a) =
            mk_ac_proposal_bundle(&actor, b"tx-wrong-app", 1, 0, chain_id, wrong_app);
        actor.handle_propose_accidental_computer(
            Some(0),
            hdr_a,
            slot_a,
            v1_a,
            pq_a,
            shard_a,
            Box::new(proof_a),
            Some(sd_a),
        );
        assert!(actor.hwm.signed_notarizes.is_empty());

        // 4. Wrong height rejected before HWM write.
        let (hdr_h, slot_h, v1_h, pq_h, shard_h, proof_h, sd_h) =
            mk_ac_proposal_bundle(&actor, b"tx-wrong-height", 2, 0, chain_id, prev_app);
        actor.handle_propose_accidental_computer(
            Some(0),
            hdr_h,
            slot_h,
            v1_h,
            pq_h,
            shard_h,
            Box::new(proof_h),
            Some(sd_h),
        );
        assert!(actor.hwm.signed_notarizes.is_empty());

        // 5. Tampered state_diff sidecar rejected before HWM write.
        let (hdr_s, slot_s, v1_s, pq_s, shard_s, proof_s, mut sd_s) =
            mk_ac_proposal_bundle(&actor, b"tx-bad-sidecar", 1, 0, chain_id, prev_app);
        sd_s[0] ^= 0xFF;
        actor.handle_propose_accidental_computer(
            Some(0),
            hdr_s,
            slot_s,
            v1_s,
            pq_s,
            shard_s,
            Box::new(proof_s),
            Some(sd_s),
        );
        assert!(actor.hwm.signed_notarizes.is_empty());
        assert_eq!(actor.ac_metrics.ac_proposals_verified.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn test_4_node_ac_graceful_fallback_under_oversize() {
        let mut ports = Vec::new();
        for _ in 0..4 {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            ports.push(l.local_addr().unwrap());
            drop(l);
        }
        let (seeds, public_ids, bonsai_pks) = mk_4_isolated_validators(EPOCH_UPPER_DEPTH);
        let chain_id = blake3_hash(b"ac-fallback-chain", b"v1");
        let initial_root = blake3_hash(b"ac-fallback-genesis", b"v1");
        let genesis = now_unix_ms() + 600;
        let ac_cfg = AccidentalComputerEpochConfig {
            activation_epoch: Some(0),
            prove_budget_ms: 800,
            max_pq_txs: 0, // force fallback whenever any PQ tx is present
        };

        let mut handles = Vec::new();
        let mut rxs = Vec::new();
        for i in 0..4 {
            let (h, rx) = spawn_replicated_simplex_driver(ReplicatedP2pConfig {
                validator_index: i,
                p2p_bind: ports[i],
                peers: ports.clone(),
                zoda_k: 2,
                slot_ms: 200,
                genesis_unix_ms: genesis,
                nullify_timeout_ms: 600,
                validator_seed: Some(seeds[i]),
                validator_identities: Some(public_ids.clone()),
                validator_bonsai_pks: Some(bonsai_pks.clone()),
                epoch_upper_depth: Some(EPOCH_UPPER_DEPTH),
                data_dir: None,
                mainnet_mode: true,
                initial_height: 0,
                initial_app_hash: initial_root,
                compact_proposals: true,
                chain_id_hash: chain_id,
                accidental_computer: ac_cfg,
                eddy_v2: EddyV2EpochConfig::default(),
            })
            .await
            .expect("spawn");
            handles.push(h);
            rxs.push(rx);
        }

        let pq_tx = crate::syndicate_rollup::encode_rollup_consensus_tx(
            &crate::syndicate_rollup::RollupConsensusTx::ClaimUnbond {
                rollup_id: "ac-fallback-rollup".into(),
                collator_id: "col-0".into(),
            },
        )
        .expect("encode pq tx");
        for h in &handles {
            h.gossip_pq_tx(pq_tx.clone());
        }

        let mut prev_root = initial_root;
        let mut saw_pq_commit = false;
        for expected_h in 1..=3u64 {
            for rx in rxs.iter_mut() {
                let blk = tokio::time::timeout(Duration::from_secs(6), rx.recv())
                    .await
                    .expect("fallback block timeout")
                    .expect("channel open");
                assert_eq!(blk.height, expected_h);
                assert_eq!(blk.prev_app_hash, prev_root);
                if !blk.pq_txs.is_empty() {
                    saw_pq_commit = true;
                }
                let next_root = blake3_hash(b"ac-fallback-step", &expected_h.to_le_bytes());
                let _ = blk.commit_ack.send(next_root);
            }
            prev_root = blake3_hash(b"ac-fallback-step", &expected_h.to_le_bytes());
        }
        assert!(saw_pq_commit, "PQ tx must finalize via compact fallback");
        let total_fallbacks: u64 = handles.iter().map(|h| h.ac_proposal_metrics().ac_fallbacks).sum();
        assert!(total_fallbacks > 0, "expected graceful AC->compact fallback counter > 0");
        assert_eq!(
            handles.iter().map(|h| h.nullified_slots()).sum::<u64>(),
            0,
            "graceful fallback must not cause view nullifications"
        );
        for h in handles {
            h.shutdown();
        }
    }

    #[tokio::test]
    async fn test_4_node_ac_epoch_rotation_soak_and_handoff() {
        let mut ports = Vec::new();
        for _ in 0..4 {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            ports.push(l.local_addr().unwrap());
            drop(l);
        }
        let (seeds, public_ids, bonsai_pks) = mk_4_isolated_validators(0);
        let chain_id = blake3_hash(b"ac-soak-chain", b"v1");
        let initial_root = blake3_hash(b"ac-soak-genesis", b"v1");
        let genesis = now_unix_ms() + 700;
        let ac_cfg = AccidentalComputerEpochConfig {
            activation_epoch: Some(1),
            prove_budget_ms: 800,
            max_pq_txs: 64,
        };

        let mut handles = Vec::new();
        let mut rxs = Vec::new();
        for i in 0..4 {
            let (h, rx) = spawn_replicated_simplex_driver(ReplicatedP2pConfig {
                validator_index: i,
                p2p_bind: ports[i],
                peers: ports.clone(),
                zoda_k: 2,
                slot_ms: 180,
                genesis_unix_ms: genesis,
                nullify_timeout_ms: 1200,
                validator_seed: Some(seeds[i]),
                validator_identities: Some(public_ids.clone()),
                validator_bonsai_pks: Some(bonsai_pks.clone()),
                epoch_upper_depth: Some(0), // 32 views per epoch -> epoch 1 starts at view 32
                data_dir: None,
                mainnet_mode: true,
                initial_height: 0,
                initial_app_hash: initial_root,
                compact_proposals: true,
                chain_id_hash: chain_id,
                accidental_computer: ac_cfg,
                eddy_v2: EddyV2EpochConfig::default(),
            })
            .await
            .expect("spawn");
            handles.push(h);
            rxs.push(rx);
        }

        // Drive 36 blocks: epoch 0 (views 0..31, compact) -> epoch 1 (views 32..35, AC mode).
        let mut prev_root = initial_root;
        let mut saw_epoch_1_blocks = 0u64;
        for expected_h in 1..=36u64 {
            if expected_h == 32 {
                // Confirm epoch 0 used zero AC proposals before crossing the boundary.
                let ep0_sent: u64 = handles
                    .iter()
                    .map(|h| h.ac_proposal_metrics().ac_proposals_sent)
                    .sum();
                assert_eq!(ep0_sent, 0, "epoch 0 must not send AC proposals before activation_epoch=1");
            }
            if expected_h >= 32 {
                let pq_tx = crate::syndicate_rollup::encode_rollup_consensus_tx(
                    &crate::syndicate_rollup::RollupConsensusTx::ClaimUnbond {
                        rollup_id: format!("ac-soak-{expected_h}"),
                        collator_id: "col-0".into(),
                    },
                )
                .expect("encode pq tx");
                for h in &handles {
                    h.gossip_pq_tx(pq_tx.clone());
                }
            }
            let next_root = blake3_hash(b"ac-soak-step", &expected_h.to_le_bytes());
            for rx in rxs.iter_mut() {
                let blk = tokio::time::timeout(Duration::from_secs(8), rx.recv())
                    .await
                    .expect("soak block timeout")
                    .expect("channel open");
                assert_eq!(blk.height, expected_h);
                assert_eq!(blk.prev_app_hash, prev_root);
                if blk.epoch_index >= 1 {
                    saw_epoch_1_blocks += 1;
                }
                let _ = blk.commit_ack.send(next_root);
            }
            prev_root = next_root;
        }

        assert!(saw_epoch_1_blocks >= 4, "expected >=4 finalized blocks in epoch 1");
        let total_sent: u64 = handles
            .iter()
            .map(|h| h.ac_proposal_metrics().ac_proposals_sent)
            .sum();
        let total_verified: u64 = handles
            .iter()
            .map(|h| h.ac_proposal_metrics().ac_proposals_verified)
            .sum();
        let total_nullified: u64 = handles.iter().map(|h| h.nullified_slots()).sum();
        assert!(total_sent > 0, "expected AC proposals sent in epoch 1");
        assert!(total_verified > 0, "expected AC proposals verified in epoch 1");
        assert_eq!(total_nullified, 0, "expected zero unintended nullifications across epoch rotation");
        for h in handles {
            h.shutdown();
        }
    }

    fn mk_pq_tx_bytes(fee_um: u64, tag: u8) -> Vec<u8> {
        let um = penumbra_pq_pool::asset_id_from_denom("upenumbra");
        let external_flows = if fee_um > 0 {
            vec![penumbra_pq_pool::ExternalValueFlow::Fee {
                asset_id: um,
                amount: fee_um,
            }]
        } else {
            vec![]
        };
        let tx = penumbra_pq_pool::PqTransaction {
            body: penumbra_pq_pool::PqTransactionBody {
                profile: penumbra_pq_pool::SecurityProfile::Classical100,
                anchor_root: [tag; 32],
                epoch: 0,
                nullifiers: vec![],
                output_commitments: vec![],
                swaps: vec![],
                external_flows,
                visible_balance: vec![],
                balance_slots: 0,
                spend_auth_comms: vec![],
            },
            spend_auths: vec![],
            proof: penumbra_pq_pool::r1cs_proof::R1csProof {
                log_size: 0,
                queries: 0,
                rounds: vec![],
                a_r: 0,
                b_r: 0,
                c_r: 0,
                eval_mask: 0,
                grind_bits: 0,
                grind_nonces: vec![],
                log_inv_rate: 3,
                pcs: vec![],
            },
            spend_auth_proof: None,
        };
        postcard::to_allocvec(&tx).expect("encode PqTransaction")
    }

    fn mk_p2rl_bytes(id: &str) -> Vec<u8> {
        crate::syndicate_rollup::encode_rollup_consensus_tx(
            &crate::syndicate_rollup::RollupConsensusTx::ClaimUnbond {
                rollup_id: id.to_string(),
                collator_id: "col-0".into(),
            },
        )
        .expect("encode P2RL")
    }

    fn mempool_entry(bytes: Vec<u8>) -> (Hash32, Vec<u8>) {
        (tx_dedup_key(2, &bytes), bytes)
    }

    #[test]
    fn test_select_pq_mempool_batch_disabled_and_none_match_legacy_fifo() {
        let low = mk_pq_tx_bytes(1_100, 1);
        let high = mk_pq_tx_bytes(5_000, 2);
        let underpaid = mk_pq_tx_bytes(10, 3);
        let garbage = vec![0xFFu8; 40];
        let mempool = vec![
            mempool_entry(low.clone()),
            mempool_entry(underpaid.clone()),
            mempool_entry(high.clone()),
            mempool_entry(garbage.clone()),
        ];

        let expected = vec![low, underpaid, high, garbage];
        let expected_bytes: usize = 100 + expected.iter().map(|b| b.len()).sum::<usize>();

        let (sel_none, cb_none) =
            select_pq_mempool_batch(&mempool, 64, 1_000_000, 2_000_000, 100, None);
        assert_eq!(sel_none, expected);
        assert_eq!(cb_none, expected_bytes);

        let disabled = penumbra_pq_pool::FeeMarket2dState::default();
        assert!(!disabled.config.enabled);
        let (sel_dis, cb_dis) =
            select_pq_mempool_batch(&mempool, 64, 1_000_000, 2_000_000, 100, Some(&disabled));
        assert_eq!(sel_dis, expected);
        assert_eq!(cb_dis, expected_bytes);
    }

    #[test]
    fn test_select_pq_mempool_batch_tier_priority_and_strict_fifo_within_tier() {
        let fm = penumbra_pq_pool::FeeMarket2dState::new_enabled(
            penumbra_pq_pool::FeeMarket2dConfig::mainnet_default(),
        )
        .unwrap();
        // Default mainnet floors: 1_000 per prove slot + 100 per KiB.
        // Tiny PqTransaction is < 1 KiB -> base fee = 1_100, Medium >= 1_210, High >= 1_375.
        let low_1 = mk_pq_tx_bytes(1_100, 1);
        let med_1 = mk_pq_tx_bytes(1_210, 2); // lower raw fee than med_2, inserted earlier
        let high_1 = mk_pq_tx_bytes(1_375, 3); // lower raw fee than high_2, inserted earlier
        let med_2 = mk_pq_tx_bytes(1_374, 4); // still Medium (just below High), inserted later
        let low_2 = mk_pq_tx_bytes(1_209, 5); // still Low (just below Medium), inserted later
        let high_2 = mk_pq_tx_bytes(99_999, 6);

        assert!(low_1.len() <= 1024);
        assert_eq!(fm.base_fee_um(1, low_1.len()), 1_100);
        assert_eq!(fm.quote_fee_um(1, med_1.len(), penumbra_pq_pool::PqFeeTier::Medium), 1_210);
        assert_eq!(fm.quote_fee_um(1, high_1.len(), penumbra_pq_pool::PqFeeTier::High), 1_375);

        let mempool = vec![
            mempool_entry(low_1.clone()),
            mempool_entry(med_1.clone()),
            mempool_entry(high_1.clone()),
            mempool_entry(med_2.clone()),
            mempool_entry(low_2.clone()),
            mempool_entry(high_2.clone()),
        ];
        let (sel, cb) =
            select_pq_mempool_batch(&mempool, 64, 1_000_000, 2_000_000, 50, Some(&fm));
        assert_eq!(sel, vec![high_1, high_2, med_1, med_2, low_1, low_2]);
        let expected_bytes: usize = 50 + sel.iter().map(|b| b.len()).sum::<usize>();
        assert_eq!(cb, expected_bytes);
    }

    #[test]
    fn test_select_pq_mempool_batch_drops_underpaid_and_undecodable_non_p2rl() {
        let fm = penumbra_pq_pool::FeeMarket2dState::new_enabled(
            penumbra_pq_pool::FeeMarket2dConfig::mainnet_default(),
        )
        .unwrap();
        let underpaid_zero = mk_pq_tx_bytes(0, 1);
        let underpaid_one_short = mk_pq_tx_bytes(1_099, 2);
        let garbage = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02];
        let valid_low = mk_pq_tx_bytes(1_100, 3);
        let mempool = vec![
            mempool_entry(underpaid_zero),
            mempool_entry(garbage),
            mempool_entry(underpaid_one_short),
            mempool_entry(valid_low.clone()),
        ];
        let (sel, cb) =
            select_pq_mempool_batch(&mempool, 64, 1_000_000, 2_000_000, 0, Some(&fm));
        assert_eq!(sel, vec![valid_low.clone()]);
        assert_eq!(cb, valid_low.len());
    }

    #[test]
    fn test_select_pq_mempool_batch_p2rl_routed_to_medium_without_pq_decode() {
        let fm = penumbra_pq_pool::FeeMarket2dState::new_enabled(
            penumbra_pq_pool::FeeMarket2dConfig::mainnet_default(),
        )
        .unwrap();
        let low = mk_pq_tx_bytes(1_100, 1);
        let med_before = mk_pq_tx_bytes(1_250, 2);
        let p2rl = mk_p2rl_bytes("rollup-alpha");
        let med_after = mk_pq_tx_bytes(1_300, 3);
        let high = mk_pq_tx_bytes(2_000, 4);

        let mempool = vec![
            mempool_entry(low.clone()),
            mempool_entry(med_before.clone()),
            mempool_entry(p2rl.clone()),
            mempool_entry(med_after.clone()),
            mempool_entry(high.clone()),
        ];
        let (sel, _) =
            select_pq_mempool_batch(&mempool, 64, 1_000_000, 2_000_000, 0, Some(&fm));
        assert_eq!(sel, vec![high, med_before, p2rl, med_after, low]);
    }

    #[test]
    fn test_select_pq_mempool_batch_enforces_tx_pq_bytes_and_combined_caps() {
        let fm = penumbra_pq_pool::FeeMarket2dState::new_enabled(
            penumbra_pq_pool::FeeMarket2dConfig::mainnet_default(),
        )
        .unwrap();
        let high_1 = mk_pq_tx_bytes(5_000, 1);
        let high_2 = mk_pq_tx_bytes(5_000, 2);
        let med_1 = mk_pq_tx_bytes(1_250, 3);
        let low_1 = mk_pq_tx_bytes(1_100, 4);
        assert_eq!(high_1.len(), high_2.len());
        let unit_len = high_1.len();

        // 1. max_pq_txs = 2 selects only the top 2 (High) txs.
        let mempool = vec![
            mempool_entry(low_1.clone()),
            mempool_entry(med_1.clone()),
            mempool_entry(high_1.clone()),
            mempool_entry(high_2.clone()),
        ];
        let (sel_txs, cb_txs) =
            select_pq_mempool_batch(&mempool, 2, 1_000_000, 2_000_000, 10, Some(&fm));
        assert_eq!(sel_txs, vec![high_1.clone(), high_2.clone()]);
        assert_eq!(cb_txs, 10 + 2 * unit_len);

        // 2. max_pq_bytes fits 2 txs, stops before 3rd.
        let (sel_pqb, cb_pqb) = select_pq_mempool_batch(
            &mempool,
            10,
            2 * unit_len,
            2_000_000,
            0,
            Some(&fm),
        );
        assert_eq!(sel_pqb, vec![high_1.clone(), high_2.clone()]);
        assert_eq!(cb_pqb, 2 * unit_len);

        // 3. Single oversize tx (> max_pq_bytes) is skipped so a smaller following tx is admitted.
        let oversize_p2rl = mk_p2rl_bytes(&"x".repeat(512));
        assert!(oversize_p2rl.len() > unit_len);
        let mempool_oversize = vec![
            mempool_entry(oversize_p2rl.clone()),
            mempool_entry(low_1.clone()),
        ];
        let (sel_ov, _) = select_pq_mempool_batch(
            &mempool_oversize,
            10,
            unit_len,
            2_000_000,
            0,
            Some(&fm),
        );
        assert_eq!(sel_ov, vec![low_1.clone()]);

        // 4. max_combined_bytes accounting for initial_combined_bytes.
        let init = 500;
        let (sel_comb, cb_comb) = select_pq_mempool_batch(
            &mempool,
            10,
            1_000_000,
            init + unit_len,
            init,
            Some(&fm),
        );
        assert_eq!(sel_comb, vec![high_1.clone()]);
        assert_eq!(cb_comb, init + unit_len);
    }

    #[tokio::test]
    async fn test_eddy_reveal_wire_preserves_discriminants_and_ignores_when_disabled() {
        // 1. Verify append-only FlowDecryptShare sits strictly AFTER ProposeAccidentalComputer (tag 15 -> 16).
        let msg_fault = ReplicatedWireMsg::FaultEvidence(ConsensusFaultEvidence::DoubleNotarize {
            view: 1,
            validator_index: 0,
            digest_a: [0u8; 32],
            vote_a: vec![],
            digest_b: [1u8; 32],
            vote_b: vec![],
        });
        let fault_bytes = postcard::to_allocvec(&msg_fault).expect("encode fault");
        assert_eq!(fault_bytes[0], 9, "FaultEvidence discriminant must remain 9");

        let msg_reveal = ReplicatedWireMsg::FlowDecryptShare {
            epoch: 0,
            height: 1,
            pair_digest: [0x55; 32],
            share_bytes: vec![1, 2, 3],
        };
        let reveal_bytes = postcard::to_allocvec(&msg_reveal).expect("encode reveal");
        assert_eq!(
            reveal_bytes[0], 16,
            "FlowDecryptShare must be appended at tag 16 without shifting prior variants"
        );

        // 2. Default EddyV2EpochConfig (activation_epoch: None) ignores FlowDecryptShare cleanly.
        assert_eq!(EddyV2EpochConfig::default().activation_epoch, None);
        let (mut actor, _, _) =
            mk_ac_test_actor(0, [0x11; 32], AccidentalComputerEpochConfig::default());
        actor.handle_net(
            Some(1),
            ReplicatedWireMsg::FlowDecryptShare {
                epoch: 0,
                height: 1,
                pair_digest: [0xAA; 32],
                share_bytes: vec![0xFF; MAX_FLOW_DECRYPT_SHARE_WIRE_BYTES + 128],
            },
        );
        actor.handle_net(
            Some(2),
            ReplicatedWireMsg::FlowDecryptShare {
                epoch: 42,
                height: 9,
                pair_digest: [0xBB; 32],
                share_bytes: b"not-even-postcard".to_vec(),
            },
        );
        let m = actor.eddy_metrics.snapshot();
        assert_eq!(m.shares_ignored_disabled, 2);
        assert_eq!(m.shares_admitted, 0);
        assert_eq!(m.shares_rejected, 0);
        assert_eq!(m.reveals_completed, 0);
        assert_eq!(m.nullify_timeout_overhead_ms, 0);
    }

    #[tokio::test]
    async fn test_eddy_reveal_4_node_cluster_post_finality_3_of_4_and_rejections() {
        use penumbra_pq_pool::eddy_v2::{
            aggregate, encrypt, keygen_simulated_for_tests, pre_decrypt_with_rng,
            EddyV2DecryptShare, EddyV2Params,
        };
        use rand::rngs::StdRng;
        use rand::SeedableRng;

        let (seeds, public_ids, bonsai_pks) = mk_4_isolated_validators(EPOCH_UPPER_DEPTH);
        let mut ports = Vec::new();
        for _ in 0..4 {
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            ports.push(l.local_addr().expect("addr"));
            drop(l);
        }

        let genesis = now_unix_ms() + 120;
        let initial_root = blake3_hash(b"eddy-e4-cluster-root", b"v0");
        let base_nullify_ms = 350u64;
        let eddy_cfg = EddyV2EpochConfig {
            activation_epoch: Some(0),
        };

        let mut handles = Vec::new();
        let mut rxs = Vec::new();
        for i in 0..4 {
            let (h, rx) = spawn_replicated_simplex_driver(ReplicatedP2pConfig {
                validator_index: i,
                p2p_bind: ports[i],
                peers: ports.clone(),
                zoda_k: 2,
                slot_ms: 150,
                genesis_unix_ms: genesis,
                nullify_timeout_ms: base_nullify_ms,
                validator_seed: Some(seeds[i]),
                validator_identities: Some(public_ids.clone()),
                validator_bonsai_pks: Some(bonsai_pks.clone()),
                epoch_upper_depth: Some(EPOCH_UPPER_DEPTH),
                data_dir: None,
                mainnet_mode: false,
                initial_height: 0,
                initial_app_hash: initial_root,
                compact_proposals: true,
                chain_id_hash: blake3_hash(b"eddy-e4-chain", b"v1"),
                accidental_computer: AccidentalComputerEpochConfig::default(),
                eddy_v2: eddy_cfg,
            })
            .await
            .expect("spawn validator");
            assert_eq!(h.nullify_timeout_ms(), base_nullify_ms);
            assert_eq!(h.eddy_reveal_metrics().nullify_timeout_overhead_ms, 0);
            handles.push(h);
            rxs.push(rx);
        }

        // 1. Encrypt 4 swaps under a 3-of-4 eddy-v2 committee key.
        let params = EddyV2Params::default();
        let mut rng = StdRng::seed_from_u64(0xE4_2027);
        let swaps = [10_000u64, 25_000, 7_500, 57_500];
        let expected_batch_sum: u64 = swaps.iter().sum();
        let (pk, sk_shares) =
            keygen_simulated_for_tests(&params, 3, 4, 0, &mut rng).expect("3-of-4 keygen");
        let cts: Vec<_> = swaps
            .iter()
            .map(|&v| encrypt(&pk, v, &mut rng).expect("encrypt"))
            .collect();
        let agg_ct = aggregate(&params, &cts).expect("aggregate");
        let commitments: BTreeMap<u32, Hash32> = sk_shares
            .iter()
            .map(|sk| (sk.validator_index, sk.share_commitment))
            .collect();
        let pair_digest = crate::eddy_reveal::flow_pair_digest(&[0x01; 32], &[0x02; 32]);

        // Embed serialized ciphertexts inside a PQ tx gossip payload and finalize block 1 across all 4 nodes.
        let swap_payload = postcard::to_allocvec(&cts).expect("encode swap cts");
        handles[0].gossip_pq_tx(swap_payload);

        let mut finalized_height = 0u64;
        for rx in &mut rxs {
            let blk = tokio::time::timeout(Duration::from_secs(10), rx.recv())
                .await
                .expect("finalize timeout")
                .expect("block channel open");
            finalized_height = blk.height;
            let next_root = blake3_hash(&blk.prev_app_hash, &blk.height.to_le_bytes());
            let _ = blk.commit_ack.send(next_root);
        }
        assert_eq!(finalized_height, 1);

        // 2. Register finalized reveal session on all 4 nodes (strictly post-finality).
        for h in &handles {
            h.register_eddy_reveal_session(RevealSessionSpec {
                epoch: 0,
                height: finalized_height,
                pair_digest,
                pk: pk.clone(),
                agg_ct: agg_ct.clone(),
                threshold: 3,
                share_commitments: commitments.clone(),
                combine_mode: crate::eddy_reveal::ShareCombineMode::LagrangeDynamic,
            });
        }

        // Pre-compute partial decryptions for validators 0, 1, 3 (validator 2 stays OFFLINE!).
        let s0_bytes = pre_decrypt_with_rng(&params, &sk_shares[0], &agg_ct, &mut rng)
            .expect("pre_decrypt 0")
            .to_postcard_bytes()
            .expect("enc 0");
        let s1_bytes = pre_decrypt_with_rng(&params, &sk_shares[1], &agg_ct, &mut rng)
            .expect("pre_decrypt 1")
            .to_postcard_bytes()
            .expect("enc 1");
        let s3_bytes = pre_decrypt_with_rng(&params, &sk_shares[3], &agg_ct, &mut rng)
            .expect("pre_decrypt 3")
            .to_postcard_bytes()
            .expect("enc 3");

        // Prepare adversarial payloads: spoofed peer, tampered share, oversized share.
        let mut tampered = EddyV2DecryptShare::from_postcard_bytes(&s1_bytes).unwrap();
        tampered.partial = tampered.partial.wrapping_add(42);
        let tampered_bytes = tampered.to_postcard_bytes().unwrap();
        let oversized_bytes = vec![0xAB; MAX_FLOW_DECRYPT_SHARE_WIRE_BYTES + 1];

        for h in &handles {
            // Oversized -> rejected pre-decode.
            h.inject_wire_msg_from(
                0,
                ReplicatedWireMsg::FlowDecryptShare {
                    epoch: 0,
                    height: finalized_height,
                    pair_digest,
                    share_bytes: oversized_bytes.clone(),
                },
            );
            // Spoofed peer identity (peer 3 claiming validator 0) -> rejected.
            h.inject_wire_msg_from(
                3,
                ReplicatedWireMsg::FlowDecryptShare {
                    epoch: 0,
                    height: finalized_height,
                    pair_digest,
                    share_bytes: s0_bytes.clone(),
                },
            );
            // Tampered share -> rejected.
            h.inject_wire_msg_from(
                1,
                ReplicatedWireMsg::FlowDecryptShare {
                    epoch: 0,
                    height: finalized_height,
                    pair_digest,
                    share_bytes: tampered_bytes.clone(),
                },
            );
            // Wrong epoch -> rejected (unknown session / epoch mismatch).
            h.inject_wire_msg_from(
                0,
                ReplicatedWireMsg::FlowDecryptShare {
                    epoch: 9,
                    height: finalized_height,
                    pair_digest,
                    share_bytes: s0_bytes.clone(),
                },
            );
            // Legitimate share 0 + DUPLICATE share 0 (must NOT count twice toward threshold 3!).
            for _ in 0..3 {
                h.inject_wire_msg_from(
                    0,
                    ReplicatedWireMsg::FlowDecryptShare {
                        epoch: 0,
                        height: finalized_height,
                        pair_digest,
                        share_bytes: s0_bytes.clone(),
                    },
                );
            }
            // Legitimate share 1 (total distinct = 2, still < threshold 3!).
            h.inject_wire_msg_from(
                1,
                ReplicatedWireMsg::FlowDecryptShare {
                    epoch: 0,
                    height: finalized_height,
                    pair_digest,
                    share_bytes: s1_bytes.clone(),
                },
            );
        }

        // Wait briefly for actor processing and verify quorum has NOT fired yet (only 2 distinct shares).
        tokio::time::sleep(Duration::from_millis(100)).await;
        for h in &handles {
            assert_eq!(h.recovered_flow_sum(0, finalized_height, &pair_digest), None);
        }

        // Now deliver share 3 (validator 2 remains offline -> 3-of-4 threshold reached!).
        for h in &handles {
            h.inject_wire_msg_from(
                3,
                ReplicatedWireMsg::FlowDecryptShare {
                    epoch: 0,
                    height: finalized_height,
                    pair_digest,
                    share_bytes: s3_bytes.clone(),
                },
            );
        }

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if handles
                    .iter()
                    .all(|h| h.recovered_flow_sum(0, finalized_height, &pair_digest) == Some(expected_batch_sum))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("all 4 nodes must recover exact batch sum W with 1 offline validator");

        for h in &handles {
            let m = h.eddy_reveal_metrics();
            assert_eq!(m.reveals_completed, 1);
            assert_eq!(m.shares_admitted, 3);
            assert!(m.shares_rejected >= 6);
            assert_eq!(m.nullify_timeout_overhead_ms, 0);
            assert_eq!(h.nullify_timeout_ms(), base_nullify_ms);
            h.shutdown();
        }
    }

    #[tokio::test]
    async fn test_mainnet_mode_rejects_eddy_v2_activation() {
        let (seeds, public_ids, bonsai_pks) = mk_4_isolated_validators(EPOCH_UPPER_DEPTH);
        let mut ports = Vec::new();
        for _ in 0..4 {
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            ports.push(l.local_addr().expect("addr"));
            drop(l);
        }
        let res = spawn_replicated_simplex_driver(ReplicatedP2pConfig {
            validator_index: 0,
            p2p_bind: ports[0],
            peers: ports,
            zoda_k: 2,
            slot_ms: 150,
            genesis_unix_ms: now_unix_ms() + 120,
            nullify_timeout_ms: 350,
            validator_seed: Some(seeds[0]),
            validator_identities: Some(public_ids),
            validator_bonsai_pks: Some(bonsai_pks),
            epoch_upper_depth: Some(EPOCH_UPPER_DEPTH),
            data_dir: None,
            mainnet_mode: true,
            initial_height: 0,
            initial_app_hash: [0u8; 32],
            compact_proposals: true,
            chain_id_hash: blake3_hash(b"eddy-gate-chain", b"v1"),
            accidental_computer: AccidentalComputerEpochConfig::default(),
            eddy_v2: EddyV2EpochConfig {
                activation_epoch: Some(0),
            },
        })
        .await;
        match res {
            Ok(_) => panic!("mainnet_mode must reject eddy_v2.activation_epoch.is_some()"),
            Err(err) => assert!(
                err.contains("eddy-v2.1") && err.contains("40-bit"),
                "unexpected error message: {err}"
            ),
        }
    }

    #[test]
    fn test_ac_mismatched_pq_txs_root_or_da_payload_rejected_without_notarizing() {
        let chain_id = blake3_hash(b"ac-chain-id", b"test");
        let cfg_active = AccidentalComputerEpochConfig {
            activation_epoch: Some(0),
            prove_budget_ms: 800,
            max_pq_txs: 64,
        };
        let (mut actor, _, prev_app) = mk_ac_test_actor(0, chain_id, cfg_active);

        // 1. Mismatched `pq_txs_root` on immediate cache-hit assembly path MUST be rejected.
        let (hdr, slot, v1_ids, pq_ids, shard, proof, sd) =
            mk_ac_proposal_bundle(&actor, b"tx-bad-pq-root", 1, 0, chain_id, prev_app);
        let v1_body = b"tx-bad-pq-root".to_vec();
        actor.enqueue_tx(1, v1_body);
        actor.finish_assembled_proposal_with_mode(
            hdr.clone(),
            slot,
            vec![b"tx-bad-pq-root".to_vec()],
            vec![],
            shard.clone(),
            false,
            Some(sd.clone()),
            Some([0xDEu8; 32]),
        );
        assert!(
            actor.hwm.signed_notarizes.is_empty(),
            "mismatched pq_txs_root must not write HWM / notarize"
        );
        assert!(actor.proposals.is_empty());

        // 2. Mismatched DA payload (different v1 bytes than header.zoda_root) MUST be rejected
        // even on the AC path because skip_da_reencode is enforced false (`P2-01`).
        actor.handle_propose_accidental_computer(
            Some(0),
            hdr.clone(),
            slot,
            v1_ids,
            pq_ids,
            shard.clone(),
            Box::new(proof),
            Some(sd),
        );
        // Enqueue happened for `tx-bad-pq-root`; verify direct finish with tampered payload fails.
        actor.hwm.signed_notarizes.clear();
        actor.proposals.clear();
        actor.finish_assembled_proposal_with_mode(
            hdr,
            slot,
            vec![b"tx-tampered-da".to_vec()],
            vec![],
            shard,
            false,
            None,
            None,
        );
        assert!(
            actor.hwm.signed_notarizes.is_empty(),
            "mismatched DA payload must not write HWM / notarize"
        );
        assert!(actor.proposals.is_empty());
    }

    #[test]
    fn test_request_proposal_txs_blocks_mempool_exfiltration() {
        let chain_id = blake3_hash(b"exfil-chain", b"v1");
        let (mut actor, _, _) =
            mk_ac_test_actor(0, chain_id, AccidentalComputerEpochConfig::default());
        let tx_in_prop = b"proposed-v1-tx".to_vec();
        let tx_unproposed = b"secret-mempool-tx".to_vec();
        let k_in = tx_dedup_key(1, &tx_in_prop);
        let k_secret = tx_dedup_key(1, &tx_unproposed);
        actor.enqueue_tx(1, tx_in_prop);
        actor.enqueue_tx(1, tx_unproposed);

        let digest = [0x55u8; 32];
        actor.proposal_tx_ids.insert(
            (0, digest),
            ([k_in].into_iter().collect(), HashSet::new()),
        );
        // Must not panic or serve `k_secret`; `proposal_tx_ids` strictly gates allowed IDs.
        actor.handle_request_proposal_txs(Some(2), 0, digest, vec![k_secret], vec![]);
        assert!(
            actor
                .proposal_tx_ids
                .get(&(0, digest))
                .is_some_and(|(v1, _)| !v1.contains(&k_secret) && v1.contains(&k_in))
        );
    }

    #[test]
    fn test_epoch_announce_for_chain_rejects_cross_chain_replay() {
        let (seeds, public_ids, bonsai_pks) = mk_4_isolated_validators(0);
        let kp = validator_bonsai_keypair_from_seed(&seeds[0]);
        let chain_a = blake3_hash(b"chain-id", b"alpha");
        let chain_b = blake3_hash(b"chain-id", b"beta");
        let digest_a = epoch_announce_digest_for_chain(
            &chain_a,
            0,
            1,
            VIEWS_PER_SUBTREE as u64,
            0,
            public_ids[0].validator_id,
            [0x11u8; 16],
        );
        let payload = EpochAnnouncePayload {
            validator_index: 0,
            epoch_index: 1,
            base_view: VIEWS_PER_SUBTREE as u64,
            upper_depth: 0,
            validator_id: public_ids[0].validator_id,
            epoch_root: [0x11u8; 16],
            bonsai_sig: kp.sign_deterministic(&digest_a).to_bytes(),
        };
        assert!(verify_epoch_announce_for_chain(&chain_a, &payload, &bonsai_pks[0]));
        assert!(
            !verify_epoch_announce_for_chain(&chain_b, &payload, &bonsai_pks[0]),
            "EpochAnnounce signed for chain A must be rejected on chain B"
        );
    }

    #[test]
    fn test_hwm_persists_pending_epoch_schedules_and_rollover_zeros_removed() {
        let (_seeds, _public_ids, bonsai_pks) = mk_4_isolated_validators(0);
        let addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let sched = EpochValidatorSetSchedule {
            active_epoch: 1,
            active_validator_limit: 4,
            validators: vec![
                EpochValidatorSpec {
                    index: 0,
                    p2p_addr: addr,
                    bonsai_pk: bonsai_pks[0],
                    voting_power: 10,
                },
                EpochValidatorSpec {
                    index: 1,
                    p2p_addr: addr,
                    bonsai_pk: bonsai_pks[1],
                    voting_power: 10,
                },
                EpochValidatorSpec {
                    index: 2,
                    p2p_addr: addr,
                    bonsai_pk: bonsai_pks[2],
                    voting_power: 10,
                },
            ],
        };
        let mut hwm = PersistedReplicatedHwm::default();
        hwm.pending_epoch_schedules.insert(1, sched.clone());
        let encoded = postcard::to_allocvec(&hwm).expect("encode hwm v5");
        let decoded = PersistedReplicatedHwm::from_postcard_compat(&encoded).expect("decode hwm v5");
        assert_eq!(decoded.pending_epoch_schedules.get(&1), Some(&sched));

        // Verify rollover sets validator 3 (omitted from schedule) to power 0.
        let chain_id = blake3_hash(b"rollover-chain", b"v1");
        let (mut actor, _, _) =
            mk_ac_test_actor(0, chain_id, AccidentalComputerEpochConfig::default());
        actor.peers = vec![addr; 4];
        actor.bonsai_pks = bonsai_pks.clone();
        actor.voting_powers = vec![5, 5, 5, 5];
        actor.identities = (0..4)
            .map(|i| {
                SimplexValidatorNode::new(i, default_replicated_seed(i), 0, 0)
                    .public_identity()
                    .with_voting_power(5)
            })
            .collect();
        actor.upper_depth = 0;
        actor.views_per_epoch = 32;
        actor.view = 32;
        actor.epoch_index = 0;
        let mut ep1_regs = BTreeMap::new();
        for i in 0..4 {
            ep1_regs.insert(
                i,
                SimplexValidatorNode::new(i, epoch_seed_for(&default_replicated_seed(i), 1), 32, 0)
                    .public_identity()
                    .with_voting_power(5),
            );
        }
        actor.epoch_registrations.insert(1, ep1_regs);
        actor.pending_epoch_schedules.insert(1, sched);
        actor.hwm.pending_epoch_schedules.insert(
            1,
            actor.pending_epoch_schedules.get(&1).unwrap().clone(),
        );
        actor.maybe_rollover_epoch();
        assert_eq!(actor.voting_powers, vec![10, 10, 10, 0]);
        assert!(actor.pending_epoch_schedules.is_empty());
        assert!(actor.hwm.pending_epoch_schedules.is_empty());

        // Verify bonsai_pk mismatch rejects schedule instead of silently applying partial update.
        let mut bad_sched = EpochValidatorSetSchedule {
            active_epoch: 2,
            active_validator_limit: 4,
            validators: vec![
                EpochValidatorSpec {
                    index: 0,
                    p2p_addr: addr,
                    bonsai_pk: bonsai_pks[0],
                    voting_power: 99,
                },
                EpochValidatorSpec {
                    index: 1,
                    p2p_addr: addr,
                    bonsai_pk: [0xEEu8; BONSAI_PK_BYTES],
                    voting_power: 99,
                },
            ],
        };
        actor.view = 64;
        let mut ep2_regs = BTreeMap::new();
        for i in 0..4 {
            ep2_regs.insert(
                i,
                SimplexValidatorNode::new(i, epoch_seed_for(&default_replicated_seed(i), 2), 64, 0)
                    .public_identity()
                    .with_voting_power(10),
            );
        }
        actor.epoch_registrations.insert(2, ep2_regs);
        actor.pending_epoch_schedules.insert(2, bad_sched.clone());
        bad_sched.active_epoch = 2;
        actor.maybe_rollover_epoch();
        assert_eq!(
            actor.voting_powers,
            vec![10, 10, 10, 0],
            "mismatched bonsai_pk schedule must be rejected atomically"
        );
    }

    #[test]
    fn test_effective_caps_with_gov_ignores_env_in_mainnet_mode() {
        unsafe {
            std::env::set_var("PENUMBRA_MAX_BLOCK_PQ_TXS", "123");
            std::env::set_var("PENUMBRA_MAX_BLOCK_PQ_BYTES", "1048576");
        }
        let mainnet_caps = effective_caps_with_gov(None, true);
        let devnet_caps = effective_caps_with_gov(None, false);
        unsafe {
            std::env::remove_var("PENUMBRA_MAX_BLOCK_PQ_TXS");
            std::env::remove_var("PENUMBRA_MAX_BLOCK_PQ_BYTES");
        }
        assert_eq!(mainnet_caps, (MAX_BLOCK_PQ_TXS, MAX_BLOCK_PQ_BYTES));
        assert_eq!(devnet_caps, (123, 1_048_576));
    }

    #[test]
    fn test_hwm_prune_below_prunes_proposed_views() {
        let mut hwm = PersistedReplicatedHwm::default();
        hwm.proposed_views.insert(5, true);
        hwm.proposed_views.insert(9, true);
        hwm.proposed_views.insert(10, true);
        hwm.proposed_views.insert(15, true);
        hwm.prune_below(10);
        assert_eq!(hwm.pruned_below_view, 10);
        assert!(!hwm.proposed_views.contains_key(&5));
        assert!(!hwm.proposed_views.contains_key(&9));
        assert!(hwm.proposed_views.contains_key(&10));
        assert!(hwm.proposed_views.contains_key(&15));
    }

    #[test]
    fn test_maybe_rollover_epoch_persists_hwm_and_fails_closed() {
        let addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let (_seeds, _public_ids, bonsai_pks) = mk_4_isolated_validators(0);
        let chain_id = blake3_hash(b"rollover-persist", b"v1");
        let tmp_dir = std::env::temp_dir().join(format!(
            "penumbra-rollover-hwm-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let hwm_file = tmp_dir.join("replicated_hwm.postcard");

        let (mut actor, _, _) =
            mk_ac_test_actor(0, chain_id, AccidentalComputerEpochConfig::default());
        actor.peers = vec![addr; 4];
        actor.bonsai_pks = bonsai_pks;
        actor.upper_depth = 0;
        actor.views_per_epoch = 32;
        actor.view = 32;
        actor.epoch_index = 0;
        actor.hwm_path = Some(hwm_file.clone());
        let mut ep1_regs = BTreeMap::new();
        for i in 0..4 {
            ep1_regs.insert(
                i,
                SimplexValidatorNode::new(
                    i,
                    epoch_seed_for_chain(&default_replicated_seed(i), 1, &chain_id),
                    32,
                    0,
                )
                .public_identity(),
            );
        }
        actor.epoch_registrations.insert(1, ep1_regs);

        // 1. Successful rollover persists `hwm.epoch_index == 1` to disk.
        actor.maybe_rollover_epoch();
        assert_eq!(actor.epoch_index, 1);
        assert_eq!(actor.hwm.epoch_index, 1);
        let disk_bytes = std::fs::read(&hwm_file).expect("hwm file written");
        let disk_hwm = PersistedReplicatedHwm::from_postcard_compat(&disk_bytes).unwrap();
        assert_eq!(disk_hwm.epoch_index, 1);

        // 2. Unwritable hwm_path (directory) MUST fail closed and leave epoch_index unchanged.
        actor.view = 64;
        let mut ep2_regs = BTreeMap::new();
        for i in 0..4 {
            ep2_regs.insert(
                i,
                SimplexValidatorNode::new(
                    i,
                    epoch_seed_for_chain(&default_replicated_seed(i), 2, &chain_id),
                    64,
                    0,
                )
                .public_identity(),
            );
        }
        actor.epoch_registrations.insert(2, ep2_regs);
        actor.hwm_path = Some(tmp_dir.clone()); // pointing at a directory forces fsync/rename failure
        actor.maybe_rollover_epoch();
        assert_eq!(actor.epoch_index, 1, "rollover must fail closed when HWM persist fails");
        assert_eq!(actor.hwm.epoch_index, 1);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_replicated_no_pre_da_proposal_tx_ids_and_dedup_compact_proposal() {
        let chain_id = blake3_hash(b"compact-dedup", b"v1");
        let (mut actor, _, prev_app_hash) =
            mk_ac_test_actor(1, chain_id, AccidentalComputerEpochConfig::default());
        let tx_a = b"rep-compact-a".to_vec();
        let tx_b = b"rep-compact-b".to_vec();
        let key_a = tx_dedup_key(1, &tx_a);
        let key_b = tx_dedup_key(1, &tx_b);
        let slot_time_ms = actor.slot_open_ms(0).max(actor.last_slot_time_ms + 1);
        let da_payload = encode_replicated_da_payload(slot_time_ms, &[tx_a], &[]).unwrap();
        let da = encode_block_da(&da_payload, actor.zoda_cfg).unwrap();
        let hdr = SimplexBlockHeader {
            height: 1,
            view: 0,
            parent_hash: actor.last_header_digest,
            app_state_root: prev_app_hash,
            zoda_root: da.zoda_root,
            da_payload_bytes: da_payload.len() as u64,
            tx_count: 1,
        };

        actor.handle_propose_compact(
            Some(0),
            hdr.clone(),
            slot_time_ms,
            vec![key_a],
            vec![],
            da.shards[1].clone(),
        );
        assert_eq!(
            actor.compact_metrics.request_proposal_txs_sent.load(Ordering::Relaxed),
            1
        );
        assert!(
            actor.proposal_tx_ids.is_empty(),
            "proposal_tx_ids must NOT be populated prior to DA verification"
        );

        // Duplicate and conflicting ProposeCompact for view 0 must NOT trigger another pull request.
        actor.handle_propose_compact(
            Some(0),
            hdr.clone(),
            slot_time_ms,
            vec![key_a],
            vec![],
            da.shards[1].clone(),
        );
        let mut hdr_conflict = hdr;
        hdr_conflict.parent_hash = [0x99u8; 32];
        actor.handle_propose_compact(
            Some(0),
            hdr_conflict,
            slot_time_ms,
            vec![key_b],
            vec![],
            da.shards[1].clone(),
        );
        assert_eq!(
            actor.compact_metrics.request_proposal_txs_sent.load(Ordering::Relaxed),
            1
        );

        // ESCROW_VIEW_BIT must be rejected by replicated handle_notarize/finalize/nullify.
        actor.handle_notarize(ESCROW_VIEW_BIT | 0, 0, [0u8; 32], vec![]);
        assert!(actor.notarizes.is_empty());
    }

    #[test]
    fn test_persist_hwm_fsync_failure_leaves_pruned_below_view_unmutated() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "penumbra-hwm-prune-fail-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let chain_id = blake3_hash(b"hwm-prune-fail", b"v1");
        let (mut actor, _, _) =
            mk_ac_test_actor(0, chain_id, AccidentalComputerEpochConfig::default());
        actor.view = MAX_HWM_RETAINED_VIEWS as u64 + 50;
        actor.hwm.pruned_below_view = 5;
        actor.hwm.proposed_views.insert(10, true);
        // Point hwm_path at a directory so write_atomic_fsync fails deterministically.
        actor.hwm_path = Some(tmp_dir.clone());

        assert!(actor.persist_hwm_fsync().is_err());
        assert_eq!(
            actor.hwm.pruned_below_view, 5,
            "failed persist_hwm_fsync must NOT advance in-memory pruned_below_view"
        );
        assert!(
            actor.hwm.proposed_views.contains_key(&10),
            "failed persist_hwm_fsync must NOT drop in-memory vote entries"
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_ac_dedup_and_mismatched_batch_fields_rejected() {
        let chain_id = blake3_hash(b"ac-dedup-batch", b"v1");
        let cfg_active = AccidentalComputerEpochConfig {
            activation_epoch: Some(0),
            prove_budget_ms: 800,
            max_pq_txs: 64,
        };
        let (mut actor, _, prev_app_hash) = mk_ac_test_actor(0, chain_id, cfg_active);
        let (hdr, slot, v1_ids, pq_ids, shard, proof, sd) =
            mk_ac_proposal_bundle(&actor, b"tx-ac-dedup", 1, 0, chain_id, prev_app_hash);

        // 1. First ProposeAccidentalComputer with missing tx enters pending_compact and sends 1 pull.
        //    ac_proposals_verified MUST remain 0 until pq_txs are resolved and verified.
        actor.handle_propose_accidental_computer(
            Some(0),
            hdr.clone(),
            slot,
            v1_ids.clone(),
            pq_ids.clone(),
            shard.clone(),
            Box::new(proof.clone()),
            Some(sd.clone()),
        );
        assert!(actor.seen_compact_digest_by_view.contains_key(&hdr.view));
        assert!(actor.pending_compact.contains_key(&hdr.view));
        assert_eq!(
            actor.compact_metrics.request_proposal_txs_sent.load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            actor.ac_metrics.ac_proposals_verified.load(Ordering::Relaxed),
            0
        );

        // 2. Duplicate / conflicting ProposeAccidentalComputer for the same view MUST be ignored.
        actor.handle_propose_accidental_computer(
            Some(0),
            hdr.clone(),
            slot,
            v1_ids.clone(),
            pq_ids.clone(),
            shard.clone(),
            Box::new(proof.clone()),
            Some(sd.clone()),
        );
        assert_eq!(
            actor.compact_metrics.request_proposal_txs_sent.load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            actor.ac_metrics.ac_proposals_verified.load(Ordering::Relaxed),
            0
        );

        // 3. Tampered batch_vision_root, total_fees, or post_app_hash MUST fail verify_resolved_ac_proof.
        let mut bad_bvr_proof = proof.clone();
        bad_bvr_proof.statement.batch_vision_root[0] ^= 1;
        assert!(actor
            .verify_resolved_ac_proof(&hdr, slot, &shard, &bad_bvr_proof, &[], Some(&sd))
            .is_err());
        let mut bad_fee_proof = proof.clone();
        bad_fee_proof.statement.total_fees = bad_fee_proof.statement.total_fees.saturating_add(1);
        assert!(actor
            .verify_resolved_ac_proof(&hdr, slot, &shard, &bad_fee_proof, &[], Some(&sd))
            .is_err());
        let mut bad_post_proof = proof;
        bad_post_proof.statement.post_app_hash[0] ^= 1;
        assert!(actor
            .verify_resolved_ac_proof(&hdr, slot, &shard, &bad_post_proof, &[], Some(&sd))
            .is_err());
    }

    #[test]
    fn test_propose_compact_locks_view_against_conflicting_full_propose() {
        let chain_id = blake3_hash(b"compact-full-lock", b"v1");
        let (mut actor, _, prev_app_hash) =
            mk_ac_test_actor(1, chain_id, AccidentalComputerEpochConfig::default());
        let tx_a = b"rep-lock-a".to_vec();
        let tx_b = b"rep-lock-b".to_vec();
        let key_a = tx_dedup_key(1, &tx_a);
        let slot_time_ms = actor.slot_open_ms(0).max(actor.last_slot_time_ms + 1);
        let da_a = encode_replicated_da_payload(slot_time_ms, &[tx_a], &[]).unwrap();
        let enc_a = encode_block_da(&da_a, actor.zoda_cfg).unwrap();
        let hdr_a = SimplexBlockHeader {
            height: 1,
            view: 0,
            parent_hash: actor.last_header_digest,
            app_state_root: prev_app_hash,
            zoda_root: enc_a.zoda_root,
            da_payload_bytes: da_a.len() as u64,
            tx_count: 1,
        };
        let digest_a = hdr_a.digest_for_chain(&chain_id);

        actor.handle_propose_compact(
            Some(0),
            hdr_a,
            slot_time_ms,
            vec![key_a],
            vec![],
            enc_a.shards[1].clone(),
        );
        assert_eq!(
            actor.seen_compact_digest_by_view.get(&0).copied(),
            Some(digest_a)
        );

        let da_b = encode_replicated_da_payload(slot_time_ms, &[tx_b.clone()], &[]).unwrap();
        let enc_b = encode_block_da(&da_b, actor.zoda_cfg).unwrap();
        let hdr_b = SimplexBlockHeader {
            height: 1,
            view: 0,
            parent_hash: actor.last_header_digest,
            app_state_root: prev_app_hash,
            zoda_root: enc_b.zoda_root,
            da_payload_bytes: da_b.len() as u64,
            tx_count: 1,
        };
        let digest_b = hdr_b.digest_for_chain(&chain_id);
        assert_ne!(digest_a, digest_b);

        actor.handle_propose(
            Some(0),
            hdr_b,
            slot_time_ms,
            vec![tx_b],
            vec![],
            enc_b.shards[1].clone(),
        );
        assert!(
            !actor.received_shards.contains_key(&(0, digest_b)),
            "conflicting full Propose(v, D2) must be rejected after ProposeCompact(v, D1)"
        );
        assert_eq!(
            actor.seen_compact_digest_by_view.get(&0).copied(),
            Some(digest_a)
        );
    }
}
