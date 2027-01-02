//! Real multi-process TCP P2P Commonware-style Simplex BFT + ZODA DA validator networking
//! with JAM-style deterministic slot pacing, batched mempool, `144 B` `NullifyVote` leader
//! fault recovery, and persistent pure-Rust QMDB (BLAKE3 MMR + active bitmap) storage.
//!
//! Wire messages (length-prefixed `postcard` frames over TCP):
//! - `TxGossip`: gossips client transactions to all validators' batched mempools (survives offline leaders).
//! - `Propose`: slot leader (`view % n`) snapshots the batched mempool at `slot_open_ms(view)`,
//!   ZODA-encodes the batch (`k-of-n`), and sends each validator `i` its unique shard `da.shards[i]`.
//! - `Notarize`: every validator verifies slot timing + ZODA shard + Ligerito HVZK batch +
//!   staged `app_state_root`, then broadcasts a `368 B` `ligerito-wots` `NotarizeVote`.
//! - `Finalize`: once `>= 2f + 1` valid `NotarizeVote`s arrive, each validator broadcasts a
//!   `144 B` `FinalizeFastVote`; once `>= 2f + 1` arrive, every node commits atomically to QMDB.
//! - `Nullify`: if a slot leader is offline/slow past `nullify_timeout_ms`, validators broadcast
//!   a `144 B` `NullifyVote(view)` + upper path; `>= 2f + 1` advances to `view + 1` cleanly.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ligerito_wots::consensus::{
    verify_finalize_fast, verify_notarize_batch, verify_nullify, FinalizeFastVote, NotarizeVote,
    NullifyVote, VIEWS_PER_SUBTREE,
};
use ligerito_wots::Hash16;
use penumbra_pq_pool::pool::TxApplyPolicy;
use penumbra_pq_pool::{
    asset_id_from_denom, blake3_hash, Hash32, MerklePath, PendingFrostWithdrawal, PqShieldedPool,
    PqTransaction,
};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

use crate::escrow::ESCROW_VIEW_BIT;
use crate::pq_transport::{BonsaiKeyPair, PeerRateLimiter, PqAuthSession, BONSAI_PK_BYTES};
use crate::qmdb::{QmdbOp, QmdbStore};
use crate::replicated::validator_bonsai_keypair_from_seed;
use crate::simplex::{
    ConsensusApp, CustodyEpochInfo, PqPoolApp, SimplexBlockHeader, SimplexValidatorNode,
    ValidatorIdentity,
};
use crate::zoda::{
    encode_block_da, reconstruct_and_verify_for_config, verify_shard_for_config, ZodaConfig,
    ZodaShard,
};

const MAX_MEMPOOL_TXS: usize = 1024;
const P2P_RECENT_TX_CACHE_CAP: usize = 256;
const P2P_COMPACT_RECONSTRUCT_AFTER_MS: u64 = 150;
pub const EPOCH_UPPER_DEPTH: usize = 4; // 16 subtrees * 32 views = 512 views per epoch
const MAX_CLOCK_SKEW_MS: u64 = 250;

/// Length-prefixed TCP P2P Simplex BFT + ZODA wire message.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum P2pMessage {
    /// Gossip a raw `PqTransaction` (postcard-encoded) into every validator's batched mempool.
    TxGossip { tx_bytes: Vec<u8> },
    /// Leader proposal delivering peer `i`'s unique ZODA shard + header + batched block tx payload.
    Propose {
        header: SimplexBlockHeader,
        tx_blobs: Vec<Vec<u8>>,
        shard: ZodaShard,
    },
    /// 368 B `ligerito-wots` PQ Notarize vote + upper subtree authentication path.
    Notarize {
        view: u64,
        validator_index: usize,
        header_digest: Hash32,
        vote_bytes: Vec<u8>,
        subtree_root: Hash16,
        upper_path: Vec<Hash16>,
    },
    /// 144 B preimage-reveal PQ FinalizeFast vote.
    Finalize {
        view: u64,
        validator_index: usize,
        header_digest: Hash32,
        vote_bytes: Vec<u8>,
    },
    /// 144 B preimage-reveal PQ Nullify vote to skip an offline/slow slot leader cleanly.
    Nullify {
        view: u64,
        validator_index: usize,
        vote_bytes: Vec<u8>,
        subtree_root: Hash16,
        upper_path: Vec<Hash16>,
    },
    /// Compact leader proposal: ordered tx IDs + peer's unique ZODA shard.
    /// Appended at the end of `P2pMessage` to preserve `postcard` enum tags mid-rollout.
    ProposeCompact {
        header: SimplexBlockHeader,
        tx_ids: Vec<Hash32>,
        shard: ZodaShard,
    },
    /// Pull missing tx bodies referenced by an active compact proposal.
    RequestProposalTxs {
        view: u64,
        header_digest: Hash32,
        tx_ids: Vec<Hash32>,
    },
    /// Response carrying requested tx bodies (matched by `tx_waiter_key` on receipt).
    ProposalTxs {
        view: u64,
        header_digest: Hash32,
        tx_blobs: Vec<Vec<u8>>,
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
}

/// Configuration for one independent multi-process `pd pq-node` validator.
#[derive(Clone, Debug)]
pub struct P2pNodeConfig {
    pub validator_index: usize,
    pub p2p_bind: SocketAddr,
    pub peers: Vec<SocketAddr>,
    pub zoda_k: usize,
    pub blocks_per_epoch: u64,
    /// JAM-style deterministic slot length in ms (default `3000`; `0` = instant dev/test mode).
    pub slot_ms: u64,
    /// Shared JAM genesis epoch timestamp in Unix ms (`0` = current wall clock aligned to `slot_ms`).
    pub genesis_unix_ms: u64,
    /// Time in ms past slot open (with pending txs) before casting a `144 B` `NullifyVote`.
    pub nullify_timeout_ms: u64,
    /// Optional persistent QMDB data directory (zero RocksDB; survives crash/restart).
    pub data_dir: Option<PathBuf>,
    /// Number of recent ZODA DA shards retained on disk (bounded rolling window).
    pub zoda_retain_blocks: usize,
    /// Optional deterministic validator seed override; defaults to `[0x10 + validator_index; 32]`
    /// ONLY when `mainnet_mode == false`.
    pub validator_seed: Option<Hash32>,
    /// Public identities for all `0..peers.len()` validators (zero other validators' private keys).
    /// Required when `mainnet_mode == true` or when validators use distinct private seeds.
    pub validator_identities: Option<Vec<ValidatorIdentity>>,
    /// Published 40-byte Bonsai 160-bit root pubkeys for mutual `PQ3` P2P authentication.
    /// Required when `mainnet_mode == true` or when validators use distinct private seeds.
    pub validator_bonsai_pks: Option<Vec<[u8; BONSAI_PK_BYTES]>>,
    /// Mainnet lockdown: forbids default devnet seeds, requires explicit `validator_seed` +
    /// `validator_identities` + `validator_bonsai_pks`, and enforces `SecurityProfile::Qrom128` + 10% turnstile breaker.
    pub mainnet_mode: bool,
    /// When `true`, leader sends `ProposeCompact` (ordered tx IDs + unique ZODA shard) instead
    /// of full `Propose`. Defaults to `false` during rolling upgrades.
    pub compact_proposals: bool,
    /// Domain-separated chain ID hash bound into header digests and PQ transport handshakes.
    pub chain_id_hash: Hash32,
}

/// Result returned to RPC callers once a submitted transaction finalizes across `>= 2f + 1` peers.
#[derive(Clone, Debug)]
pub struct P2pCommitInfo {
    pub height: u64,
    pub view: u64,
    pub epoch: u64,
    pub slot_time_ms: u64,
    pub block_tx_count: usize,
    pub first_output_pos: u64,
    pub output_count: usize,
    pub block_ms: f64,
    pub zoda_root: Hash32,
    pub notarize_bytes: usize,
    pub finalize_bytes: usize,
}

/// Lock-free readable snapshot served by HTTP RPC endpoints (`/status`, `/witness/:pos`, `/zoda_shard`).
#[derive(Clone, Debug)]
pub struct P2pNodeSnapshot {
    pub validator_index: usize,
    pub height: u64,
    pub view: u64,
    pub epoch: u64,
    pub slot_ms: u64,
    pub genesis_unix_ms: u64,
    pub last_block_time_ms: u64,
    pub last_block_tx_count: usize,
    pub nullified_slots: u64,
    pub mempool_len: usize,
    pub validators: usize,
    pub frost_threshold: usize,
    pub zoda_k: usize,
    pub zoda_n: usize,
    pub anchor_root: Hash32,
    pub state_root: Hash32,
    pub qmdb_root: Hash32,
    pub qmdb_log_bytes: u64,
    pub last_zoda_root: Hash32,
    pub note_count: u64,
    pub active_nullifiers: usize,
    pub pruned_nullifiers: u64,
    pub last_notarize_bytes: usize,
    pub last_finalize_bytes: usize,
    pub last_block_ms: f64,
    pub pending_withdrawals: Vec<PendingFrostWithdrawal>,
    pub last_shard: Option<ZodaShard>,
}

/// Serializable validator checkpoint stored inside QMDB (`key = "checkpoint"`).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedCheckpoint {
    app: PqPoolApp,
    height: u64,
    view: u64,
    last_header_digest: Hash32,
    last_zoda_root: Hash32,
    last_block_time_ms: u64,
    last_block_tx_count: usize,
    nullified_slots: u64,
    last_notarize_bytes: usize,
    last_finalize_bytes: usize,
}

const MAX_P2P_FRAME_BYTES: usize = 8 * 1024 * 1024;
const MAX_SINGLE_TX_BYTES: usize = 1024 * 1024;
const MAX_P2P_CONCURRENT_HANDSHAKES: usize = 32;
const MAX_P2P_CONCURRENT_CONNS_PER_PEER: usize = 2;
const MAX_P2P_CONSECUTIVE_RATE_VIOLATIONS: u32 = 8;
const MAX_P2P_FRAMES_PER_SEC_PER_PEER: u32 = 500;
const MAX_P2P_BYTES_PER_SEC_PER_PEER: usize = 32 * 1024 * 1024;
const MAX_P2P_PULL_REQS_PER_SEC_PER_PEER: u32 = 64;
const MAX_P2P_PULL_BYTES_PER_SEC_PER_PEER: usize = 32 * 1024 * 1024;
const P2P_ACTOR_QUEUE_CAP: usize = 4096;
const P2P_OUTBOX_CAP: usize = 256;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedVoteWal {
    notarized_views: BTreeMap<u64, Hash32>,
    finalized_views: BTreeMap<u64, bool>,
    nullified_views: BTreeMap<u64, bool>,
    proposed_views: BTreeMap<u64, bool>,
}

enum ActorCmd {
    Net {
        from: usize,
        msg: P2pMessage,
    },
    SubmitTx {
        tx_bytes: Vec<u8>,
        reply: oneshot::Sender<Result<P2pCommitInfo, String>>,
    },
    Witness {
        pos: u64,
        reply: oneshot::Sender<Option<MerklePath>>,
    },
}

/// Handle used by `pd pq-node`'s HTTP RPC server to interact with the live P2P Simplex actor.
#[derive(Clone)]
pub struct P2pConsensusHandle {
    tx: mpsc::Sender<ActorCmd>,
    snapshot: Arc<RwLock<P2pNodeSnapshot>>,
}

impl P2pConsensusHandle {
    pub fn snapshot(&self) -> Result<P2pNodeSnapshot, String> {
        self.snapshot
            .read()
            .map(|g| g.clone())
            .map_err(|_| "snapshot lock poisoned".to_string())
    }

    pub async fn submit_tx(&self, tx_bytes: Vec<u8>) -> Result<P2pCommitInfo, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(ActorCmd::SubmitTx {
                tx_bytes,
                reply: reply_tx,
            })
            .await
            .map_err(|_| "consensus actor stopped".to_string())?;
        tokio::time::timeout(Duration::from_secs(30), reply_rx)
            .await
            .map_err(|_| "timed out waiting for Simplex finality".to_string())?
            .map_err(|_| "consensus actor dropped waiter".to_string())?
    }

    pub async fn witness(&self, pos: u64) -> Option<MerklePath> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .tx
            .send(ActorCmd::Witness {
                pos,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return None;
        }
        reply_rx.await.ok().flatten()
    }
}

struct StagedProposal {
    header: SimplexBlockHeader,
    header_digest: Hash32,
    staged_app: PqPoolApp,
    my_shard: ZodaShard,
    /// Per-transaction `(tx_waiter_key, first_output_pos, output_count)` for batched blocks!
    tx_placements: Vec<(Hash32, u64, usize)>,
    started_at: Instant,
}

fn default_validator_seed(index: usize) -> Hash32 {
    [0x10u8.wrapping_add(index as u8); 32]
}

fn tx_waiter_key(tx_bytes: &[u8]) -> Hash32 {
    blake3_hash(b"penumbra2-p2p-tx-waiter-v1", tx_bytes)
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn spawn_peer_outboxes(
    my_index: usize,
    peers: &[SocketAddr],
    my_bonsai_kp: &Arc<BonsaiKeyPair>,
    peer_bonsai_pks: &Arc<Vec<[u8; BONSAI_PK_BYTES]>>,
    chain_id_hash: Hash32,
) -> Vec<Option<mpsc::Sender<Arc<Vec<u8>>>>> {
    let mut outboxes = Vec::with_capacity(peers.len());
    for (peer_index, &addr) in peers.iter().enumerate() {
        if peer_index == my_index {
            outboxes.push(None);
            continue;
        }
        let (tx, mut rx) = mpsc::channel::<Arc<Vec<u8>>>(P2P_OUTBOX_CAP);
        let kp = my_bonsai_kp.clone();
        let pks = peer_bonsai_pks.clone();
        tokio::spawn(async move {
            let mut writer: Option<crate::pq_transport::PqAuthWriter> = None;
            while let Some(payload) = rx.recv().await {
                let mut sent = false;
                for attempt in 0..3u32 {
                    if writer.is_none() {
                        if let Ok(Ok(stream)) =
                            tokio::time::timeout(Duration::from_millis(600), TcpStream::connect(addr)).await
                        {
                            if let Ok(Ok(sess)) = tokio::time::timeout(
                                Duration::from_secs(15),
                                PqAuthSession::connect_client(
                                    stream,
                                    my_index,
                                    peer_index,
                                    &kp,
                                    &pks,
                                    &chain_id_hash,
                                ),
                            )
                            .await
                            {
                                writer = Some(sess.writer);
                            }
                        }
                    }
                    if let Some(w) = writer.as_mut() {
                        if w.send_frame(&payload).await.is_ok() {
                            sent = true;
                            break;
                        }
                        writer = None;
                    }
                    tokio::time::sleep(Duration::from_millis(30 * (attempt as u64 + 1))).await;
                }
                if !sent {
                    tracing::debug!(%addr, peer_index, "peer unreachable for persistent PQ3 P2P frame");
                }
            }
        });
        outboxes.push(Some(tx));
    }
    outboxes
}

fn send_msg_outbox(
    outboxes: &[Option<mpsc::Sender<Arc<Vec<u8>>>>],
    peer_index: usize,
    msg: &P2pMessage,
) {
    if let Some(Some(tx)) = outboxes.get(peer_index) {
        if let Ok(bytes) = postcard::to_allocvec(msg) {
            let _ = tx.try_send(Arc::new(bytes));
        }
    }
}

fn broadcast_msg_outbox(
    outboxes: &[Option<mpsc::Sender<Arc<Vec<u8>>>>],
    msg: &P2pMessage,
) {
    if let Ok(bytes) = postcard::to_allocvec(msg) {
        let payload = Arc::new(bytes);
        for tx in outboxes.iter().flatten() {
            let _ = tx.try_send(payload.clone());
        }
    }
}

/// Spawn one independent TCP P2P Simplex BFT + ZODA + QMDB validator node.
pub async fn spawn_p2p_simplex_node(cfg: P2pNodeConfig) -> Result<P2pConsensusHandle, String> {
    let n = cfg.peers.len();
    if n < 4 {
        return Err(format!("Simplex BFT requires at least 4 validators, got {n}"));
    }
    if cfg.validator_index >= n {
        return Err(format!(
            "validator_index {} out of range for {} peers",
            cfg.validator_index, n
        ));
    }
    let zoda_cfg = ZodaConfig {
        k: cfg.zoda_k,
        n,
    };
    let quorum = (2 * n) / 3 + 1;

    let genesis_unix_ms = if cfg.genesis_unix_ms > 0 {
        cfg.genesis_unix_ms
    } else if cfg.slot_ms > 0 {
        let now = now_unix_ms();
        now - (now % cfg.slot_ms)
    } else {
        now_unix_ms()
    };

    // Build ONLY this validator's private signer; load peer public identities without ever
    // deriving or holding any other validator's private seed when `validator_identities` is set.
    if cfg.mainnet_mode && (cfg.validator_seed.is_none() || cfg.validator_identities.is_none()) {
        return Err(
            "mainnet_mode requires explicit validator_seed and validator_identities (devnet seeds forbidden)"
                .to_string(),
        );
    }
    let my_seed = cfg
        .validator_seed
        .unwrap_or_else(|| default_validator_seed(cfg.validator_index));
    let my_bonsai_kp = Arc::new(validator_bonsai_keypair_from_seed(&my_seed));
    let peer_bonsai_pks: Arc<Vec<[u8; BONSAI_PK_BYTES]>> =
        if let Some(pks) = cfg.validator_bonsai_pks.clone() {
            if pks.len() != n {
                return Err(format!(
                    "validator_bonsai_pks length {} does not match peers length {}",
                    pks.len(),
                    n
                ));
            }
            if pks[cfg.validator_index] != my_bonsai_kp.pk.to_bytes() {
                return Err(format!(
                    "local validator_seed Bonsai pk at index {} does not match validator_bonsai_pks",
                    cfg.validator_index
                ));
            }
            Arc::new(pks)
        } else if cfg.mainnet_mode || cfg.validator_seed.is_some() {
            return Err(
                "custom validator_seed / mainnet_mode requires validator_bonsai_pks for mutual PQ3 peer authentication"
                    .to_string(),
            );
        } else {
            Arc::new(
                (0..n)
                    .map(|i| validator_bonsai_keypair_from_seed(&default_validator_seed(i)).pk.to_bytes())
                    .collect(),
            )
        };
    let my_node = SimplexValidatorNode::new(cfg.validator_index, my_seed, 0, EPOCH_UPPER_DEPTH);
    let my_public = my_node.public_identity();

    let identities: Vec<ValidatorIdentity> = if let Some(pub_ids) = cfg.validator_identities.clone() {
        if pub_ids.len() != n {
            return Err(format!(
                "validator_identities length {} does not match peers length {}",
                pub_ids.len(),
                n
            ));
        }
        let expected = &pub_ids[cfg.validator_index];
        if expected.validator_id != my_public.validator_id
            || expected.epoch_root != my_public.epoch_root
            || expected.registration.base_view != my_public.registration.base_view
            || expected.registration.upper_depth != my_public.registration.upper_depth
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
                    my_public.clone()
                } else {
                    SimplexValidatorNode::new(i, default_validator_seed(i), 0, EPOCH_UPPER_DEPTH)
                        .public_identity()
                }
            })
            .collect()
    };
    let custody = CustodyEpochInfo::for_validators(
        0,
        identities.iter().map(|v| v.validator_id).collect(),
    );

    // Initialize or reload persistent QMDB store!
    let mut qmdb = match &cfg.data_dir {
        Some(dir) => Some(QmdbStore::open(dir).map_err(|e| format!("open qmdb: {e}"))?),
        None => None,
    };

    let tx_policy = if cfg.mainnet_mode {
        TxApplyPolicy::mainnet()
    } else {
        TxApplyPolicy::devnet()
    };

    let (
        app,
        height,
        view,
        last_header_digest,
        last_zoda_root,
        last_block_time_ms,
        last_block_tx_count,
        nullified_slots,
        last_notarize_bytes,
        last_finalize_bytes,
        last_shard,
    ) = if let Some(ref db) = qmdb {
        if let Some(raw_cp) = db.get(b"checkpoint") {
            let mut cp: PersistedCheckpoint =
                penumbra_pq_pool::postcard_from_bytes_exact(raw_cp)
                    .map_err(|e| format!("decode QMDB checkpoint: {e:?}"))?;
            cp.app.policy = tx_policy;
            let shard = if cp.height > 0 {
                db.load_zoda_shard(cp.height).ok().flatten()
            } else {
                None
            };
            tracing::info!(
                validator = cfg.validator_index,
                height = cp.height,
                view = cp.view,
                qmdb_root = %hex::encode(db.root()),
                qmdb_log_bytes = db.log_bytes(),
                "recovered PQ Simplex validator state from QMDB on disk"
            );
            (
                cp.app,
                cp.height,
                cp.view,
                cp.last_header_digest,
                cp.last_zoda_root,
                cp.last_block_time_ms,
                cp.last_block_tx_count,
                cp.nullified_slots,
                cp.last_notarize_bytes,
                cp.last_finalize_bytes,
                shard,
            )
        } else {
            let mut pool = PqShieldedPool::new();
            if cfg.mainnet_mode {
                pool.min_security_profile = penumbra_pq_pool::SecurityProfile::Qrom128;
                pool.turnstile_window_bps = 1000;
            }
            pool.set_turnstile_cap(asset_id_from_denom("upenumbra"), 100_000_000_000);
            pool.set_turnstile_cap(asset_id_from_denom("pZEC"), 21_000_000_000_000);
            pool.set_turnstile_cap(asset_id_from_denom("pBTC"), 21_000_000_000_000);
            (
                PqPoolApp::with_policy(pool, cfg.blocks_per_epoch, tx_policy),
                0,
                0,
                [0u8; 32],
                [0u8; 32],
                genesis_unix_ms,
                0,
                0,
                0,
                0,
                None,
            )
        }
    } else {
        let mut pool = PqShieldedPool::new();
        if cfg.mainnet_mode {
            pool.min_security_profile = penumbra_pq_pool::SecurityProfile::Qrom128;
            pool.turnstile_window_bps = 1000;
        }
        pool.set_turnstile_cap(asset_id_from_denom("upenumbra"), 100_000_000_000);
        pool.set_turnstile_cap(asset_id_from_denom("pZEC"), 21_000_000_000_000);
        pool.set_turnstile_cap(asset_id_from_denom("pBTC"), 21_000_000_000_000);
        (
            PqPoolApp::with_policy(pool, cfg.blocks_per_epoch, tx_policy),
            0,
            0,
            [0u8; 32],
            [0u8; 32],
            genesis_unix_ms,
            0,
            0,
            0,
            0,
            None,
        )
    };

    let qmdb_root = qmdb.as_mut().map(|d| d.root()).unwrap_or([0u8; 32]);
    let qmdb_log_bytes = qmdb.as_ref().map(|d| d.log_bytes()).unwrap_or(0);

    let initial_snapshot = P2pNodeSnapshot {
        validator_index: cfg.validator_index,
        height,
        view,
        epoch: app.pool.nullifiers.current_epoch,
        slot_ms: cfg.slot_ms,
        genesis_unix_ms,
        last_block_time_ms,
        last_block_tx_count,
        nullified_slots,
        mempool_len: 0,
        validators: n,
        frost_threshold: custody.frost_threshold,
        zoda_k: zoda_cfg.k,
        zoda_n: zoda_cfg.n,
        anchor_root: app.pool.state_tree.root(),
        state_root: app.pool.state_root(),
        qmdb_root,
        qmdb_log_bytes,
        last_zoda_root,
        note_count: app.pool.state_tree.len(),
        active_nullifiers: app.pool.nullifiers.active_len(),
        pruned_nullifiers: app.pool.nullifiers.total_pruned_nullifiers,
        last_notarize_bytes,
        last_finalize_bytes,
        last_block_ms: 0.0,
        pending_withdrawals: app.pool.pending_frost_withdrawals.clone(),
        last_shard: last_shard.clone(),
    };
    let snapshot = Arc::new(RwLock::new(initial_snapshot));

    let listener = TcpListener::bind(cfg.p2p_bind)
        .await
        .map_err(|e| format!("bind p2p {}: {e}", cfg.p2p_bind))?;
    tracing::info!(
        validator = cfg.validator_index,
        p2p_bind = %cfg.p2p_bind,
        validators = n,
        quorum,
        zoda_k = zoda_cfg.k,
        slot_ms = cfg.slot_ms,
        genesis_unix_ms,
        nullify_timeout_ms = cfg.nullify_timeout_ms,
        height,
        view,
        "PQ Simplex P2P validator listening (mutually Bonsai-authenticated PQ3: X25519+ML-KEM-768+ChaCha20Poly1305)"
    );

    let (cmd_tx, cmd_rx) = mpsc::channel(P2P_ACTOR_QUEUE_CAP);

    // Spawn mutually Bonsai-authenticated PQ3 TCP listener task with bounded concurrency.
    let net_tx = cmd_tx.clone();
    let srv_index = cfg.validator_index;
    let srv_kp = my_bonsai_kp.clone();
    let srv_pks = peer_bonsai_pks.clone();
    let srv_chain_id = cfg.chain_id_hash;
    let handshake_sem = Arc::new(tokio::sync::Semaphore::new(MAX_P2P_CONCURRENT_HANDSHAKES));
    let validator_handshake_sem = Arc::new(tokio::sync::Semaphore::new(n.max(4)));
    let known_validator_ips: Arc<std::collections::HashSet<std::net::IpAddr>> = Arc::new(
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
    let ip_handshake_limiter = Arc::new(crate::pq_transport::PerIpHandshakeLimiter::new(
        crate::pq_transport::MAX_CONCURRENT_HANDSHAKES_PER_IP,
        loopback_exempt,
    ));
    let peer_conn_counts: Arc<std::sync::Mutex<Vec<usize>>> =
        Arc::new(std::sync::Mutex::new(vec![0usize; n]));
    let peer_limiters: Arc<Vec<std::sync::Mutex<PeerRateLimiter>>> = Arc::new(
        (0..n)
            .map(|_| {
                std::sync::Mutex::new(PeerRateLimiter::new(
                    MAX_P2P_FRAMES_PER_SEC_PER_PEER,
                    MAX_P2P_BYTES_PER_SEC_PER_PEER,
                ))
            })
            .collect(),
    );
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, remote)) => {
                    let remote_ip = remote.ip().to_canonical();
                    let is_known_validator = known_validator_ips.contains(&remote_ip);
                    let (permit, _ip_guard) = if is_known_validator {
                        let Ok(p) = validator_handshake_sem.clone().try_acquire_owned() else {
                            continue;
                        };
                        (p, None)
                    } else {
                        let Some(ig) = ip_handshake_limiter.try_acquire(remote_ip) else {
                            continue;
                        };
                        let Ok(p) = handshake_sem.clone().try_acquire_owned() else {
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
                            Duration::from_secs(10),
                            PqAuthSession::accept_server(
                                stream,
                                srv_index,
                                &kp,
                                &pks,
                                &srv_chain_id,
                            ),
                        )
                        .await;
                        drop(_ip_guard);
                        drop(permit);
                        if let Ok(Ok(mut sess)) = sess_res {
                            let peer_idx = sess.peer_index;
                            if peer_idx >= limiters.len() {
                                return;
                            }
                            {
                                let Ok(mut counts) = conn_counts.lock() else {
                                    return;
                                };
                                if counts[peer_idx] >= MAX_P2P_CONCURRENT_CONNS_PER_PEER {
                                    tracing::warn!(
                                        validator = srv_index,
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
                                        MAX_P2P_FRAME_BYTES,
                                        &limiters[peer_idx],
                                        MAX_P2P_CONSECUTIVE_RATE_VIOLATIONS,
                                    )
                                    .await
                                {
                                    Ok(buf) => {
                                        if let Ok(msg) =
                                            penumbra_pq_pool::postcard_from_bytes_exact::<P2pMessage>(
                                                &buf,
                                            )
                                        {
                                            if tx
                                                .try_send(ActorCmd::Net {
                                                    from: peer_idx,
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
                                                validator = srv_index,
                                                peer = peer_idx,
                                                error = %err,
                                                "disconnecting P2P peer on pre-alloc rate-limit violation"
                                            );
                                        }
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!("P2P accept error: {e}");
                }
            }
        }
    });

    let peer_outboxes = spawn_peer_outboxes(
        cfg.validator_index,
        &cfg.peers,
        &my_bonsai_kp,
        &peer_bonsai_pks,
        cfg.chain_id_hash,
    );

    let total_power: u128 = identities.iter().map(|id| id.voting_power as u128).sum();
    let quorum_power: u128 = if total_power > 0 {
        (total_power * 2) / 3 + 1
    } else {
        ((2 * n) / 3 + 1) as u128
    };
    let wal_path = cfg.data_dir.as_ref().map(|d| d.join("vote_wal.postcard"));
    let restored_wal: PersistedVoteWal = match wal_path.as_ref() {
        Some(p) if p.exists() => {
            let bytes = std::fs::read(p)
                .map_err(|e| format!("read vote_wal {}: {e}", p.display()))?;
            penumbra_pq_pool::postcard_from_bytes_exact(&bytes)
                .map_err(|e| format!("decode vote_wal {}: {e:?}", p.display()))?
        }
        _ => PersistedVoteWal::default(),
    };
    let mut actor = SimplexP2pActor {
        my_index: cfg.validator_index,
        peers: cfg.peers,
        peer_outboxes,
        zoda_cfg,
        compact_proposals: cfg.compact_proposals,
        chain_id_hash: cfg.chain_id_hash,
        quorum,
        quorum_power,
        slot_ms: cfg.slot_ms,
        genesis_unix_ms,
        nullify_timeout_ms: cfg.nullify_timeout_ms.max(100),
        zoda_retain_blocks: cfg.zoda_retain_blocks.max(4),
        node: my_node,
        identities,
        app,
        qmdb,
        wal_path,
        height,
        view,
        last_header_digest,
        last_zoda_root,
        last_block_time_ms,
        last_block_tx_count,
        nullified_slots,
        last_notarize_bytes,
        last_finalize_bytes,
        last_block_ms: 0.0,
        last_shard,
        mempool: Vec::new(),
        mempool_seen: HashSet::new(),
        view_tx_pending_since_ms: None,
        proposals: BTreeMap::new(),
        buffered_proposals: BTreeMap::new(),
        pending_compact: BTreeMap::new(),
        recent_txs: VecDeque::new(),
        received_shards: BTreeMap::new(),
        proposal_tx_ids: BTreeMap::new(),
        seen_compact_digest_by_view: BTreeMap::new(),
        pull_limiters: (0..n)
            .map(|_| {
                PeerRateLimiter::new(
                    MAX_P2P_PULL_REQS_PER_SEC_PER_PEER,
                    MAX_P2P_PULL_BYTES_PER_SEC_PER_PEER,
                )
            })
            .collect(),
        notarizes: BTreeMap::new(),
        finalizes: BTreeMap::new(),
        nullifies: BTreeMap::new(),
        notarized_views: restored_wal.notarized_views.keys().map(|&v| (v, true)).collect(),
        finalized_views: restored_wal.finalized_views,
        nullified_views: restored_wal.nullified_views,
        proposed_views: restored_wal.proposed_views,
        tx_waiters: HashMap::new(),
        snapshot: snapshot.clone(),
    };
    tokio::spawn(async move {
        actor.run(cmd_rx).await;
    });

    Ok(P2pConsensusHandle {
        tx: cmd_tx,
        snapshot,
    })
}

enum BufferedP2pProposal {
    Full {
        header: SimplexBlockHeader,
        tx_blobs: Vec<Vec<u8>>,
        shard: ZodaShard,
    },
    Compact {
        header: SimplexBlockHeader,
        tx_ids: Vec<Hash32>,
        shard: ZodaShard,
    },
}

struct PendingP2pCompactAssembly {
    header: SimplexBlockHeader,
    header_digest: Hash32,
    tx_ids: Vec<Hash32>,
    tx_id_set: HashSet<Hash32>,
    my_shard: ZodaShard,
    resolved: BTreeMap<Hash32, Vec<u8>>,
    shards: BTreeMap<usize, ZodaShard>,
    started_ms: u64,
    requested_reconstruct: bool,
}

struct SimplexP2pActor {
    my_index: usize,
    peers: Vec<SocketAddr>,
    peer_outboxes: Vec<Option<mpsc::Sender<Arc<Vec<u8>>>>>,
    zoda_cfg: ZodaConfig,
    compact_proposals: bool,
    chain_id_hash: Hash32,
    #[allow(dead_code)]
    quorum: usize,
    quorum_power: u128,
    slot_ms: u64,
    genesis_unix_ms: u64,
    nullify_timeout_ms: u64,
    zoda_retain_blocks: usize,
    node: SimplexValidatorNode,
    identities: Vec<ValidatorIdentity>,
    app: PqPoolApp,
    qmdb: Option<QmdbStore>,
    wal_path: Option<PathBuf>,
    height: u64,
    view: u64,
    last_header_digest: Hash32,
    last_zoda_root: Hash32,
    last_block_time_ms: u64,
    last_block_tx_count: usize,
    nullified_slots: u64,
    last_notarize_bytes: usize,
    last_finalize_bytes: usize,
    last_block_ms: f64,
    last_shard: Option<ZodaShard>,
    /// Ordered mempool batch `(tx_key, tx_bytes)` collected across the JAM slot window.
    mempool: Vec<(Hash32, Vec<u8>)>,
    mempool_seen: HashSet<Hash32>,
    /// Wall-clock ms when the current view first had a pending tx (drives offline-leader timeout).
    view_tx_pending_since_ms: Option<u64>,
    proposals: BTreeMap<u64, StagedProposal>,
    buffered_proposals: BTreeMap<u64, BufferedP2pProposal>,
    pending_compact: BTreeMap<u64, PendingP2pCompactAssembly>,
    recent_txs: VecDeque<(Hash32, Vec<u8>)>,
    received_shards: BTreeMap<(u64, Hash32), ZodaShard>,
    /// Exact tx IDs belonging to each known `(view, header_digest)` to block mempool exfiltration (`P2-03`).
    proposal_tx_ids: BTreeMap<(u64, Hash32), HashSet<Hash32>>,
    /// First `ProposeCompact` digest observed per view to drop duplicate/conflicting pulls (`P2-R2-04`).
    seen_compact_digest_by_view: BTreeMap<u64, Hash32>,
    /// Per-peer rate limiters for `RequestProposalTxs` / `ProposalTxs` (`P2-15`).
    pull_limiters: Vec<PeerRateLimiter>,
    notarizes: BTreeMap<u64, BTreeMap<usize, (Hash32, NotarizeVote)>>,
    finalizes: BTreeMap<u64, BTreeMap<usize, FinalizeFastVote>>,
    nullifies: BTreeMap<u64, BTreeMap<usize, NullifyVote>>,
    notarized_views: BTreeMap<u64, bool>,
    finalized_views: BTreeMap<u64, bool>,
    nullified_views: BTreeMap<u64, bool>,
    proposed_views: BTreeMap<u64, bool>,
    tx_waiters: HashMap<Hash32, Vec<oneshot::Sender<Result<P2pCommitInfo, String>>>>,
    snapshot: Arc<RwLock<P2pNodeSnapshot>>,
}

impl SimplexP2pActor {
    fn persist_vote_wal(&self) -> Result<(), String> {
        let Some(ref path) = self.wal_path else {
            return Ok(());
        };
        let wal = PersistedVoteWal {
            notarized_views: self
                .notarized_views
                .keys()
                .map(|&v| (v, [0u8; 32]))
                .collect(),
            finalized_views: self.finalized_views.clone(),
            nullified_views: self.nullified_views.clone(),
            proposed_views: self.proposed_views.clone(),
        };
        let bytes = postcard::to_allocvec(&wal).map_err(|e| format!("wal encode: {e}"))?;
        crate::atomic_write_private(path, &bytes).map_err(|e| format!("wal save: {e}"))
    }

    fn sum_power<I: IntoIterator<Item = usize>>(&self, idxs: I) -> u128 {
        idxs.into_iter()
            .filter_map(|i| self.identities.get(i))
            .map(|id| id.voting_power as u128)
            .sum()
    }

    async fn run(&mut self, mut rx: mpsc::Receiver<ActorCmd>) {
        let mut ticker = tokio::time::interval(Duration::from_millis(50));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                maybe_cmd = rx.recv() => {
                    let Some(cmd) = maybe_cmd else { break; };
                    match cmd {
                        ActorCmd::Witness { pos, reply } => {
                            let _ = reply.send(self.app.pool.state_tree.witness(pos));
                        }
                        ActorCmd::SubmitTx { tx_bytes, reply } => {
                            self.handle_submit_tx(tx_bytes, reply);
                        }
                        ActorCmd::Net { from, msg } => {
                            self.handle_net(Some(from), msg);
                        }
                    }
                }
                _ = ticker.tick() => {
                    self.on_clock_tick();
                }
            }
        }
    }

    fn current_leader(&self) -> usize {
        (self.view as usize) % self.peers.len()
    }

    /// JAM-style deterministic wall-clock open timestamp for `view`.
    fn slot_open_ms(&self, view: u64) -> u64 {
        self.genesis_unix_ms.saturating_add(view.saturating_mul(self.slot_ms))
    }

    fn enqueue_mempool(&mut self, tx_bytes: Vec<u8>) -> bool {
        if self.mempool.len() >= MAX_MEMPOOL_TXS || tx_bytes.len() > MAX_P2P_FRAME_BYTES {
            return false;
        }
        let key = tx_waiter_key(&tx_bytes);
        if !self.mempool_seen.insert(key) {
            return false;
        }
        self.mempool.push((key, tx_bytes));
        if self.view_tx_pending_since_ms.is_none() {
            self.view_tx_pending_since_ms = Some(now_unix_ms());
        }
        if let Ok(mut snap) = self.snapshot.write() {
            snap.mempool_len = self.mempool.len();
        }
        true
    }

    fn handle_submit_tx(
        &mut self,
        tx_bytes: Vec<u8>,
        reply: oneshot::Sender<Result<P2pCommitInfo, String>>,
    ) {
        if penumbra_pq_pool::postcard_from_bytes_exact::<PqTransaction>(&tx_bytes).is_err() {
            let _ = reply.send(Err("invalid postcard PqTransaction".to_string()));
            return;
        }
        let key = tx_waiter_key(&tx_bytes);
        // Prune closed waiters and only register waiter if mempool accepted (or already has) tx.
        self.tx_waiters.retain(|_, v| {
            v.retain(|s| !s.is_closed());
            !v.is_empty()
        });
        let inserted = self.enqueue_mempool(tx_bytes.clone());
        if inserted || self.mempool_seen.contains(&key) {
            self.tx_waiters.entry(key).or_default().push(reply);
        } else {
            let _ = reply.send(Err("mempool full".to_string()));
            return;
        }

        if inserted {
            // Gossip to ALL peers so if the current slot leader is offline, the next leader
            // already holds the batched mempool after NullifyVote skips the dead slot!
            broadcast_msg_outbox(
                &self.peer_outboxes,
                &P2pMessage::TxGossip { tx_bytes },
            );
        }

        // In instant dev/test mode (`slot_ms == 0`), leader proposes immediately.
        if self.slot_ms == 0 {
            self.on_clock_tick();
        }
    }

    fn handle_net(&mut self, from_peer: Option<usize>, msg: P2pMessage) {
        match msg {
            P2pMessage::TxGossip { tx_bytes } => {
                if penumbra_pq_pool::postcard_from_bytes_exact::<PqTransaction>(&tx_bytes).is_ok() {
                    self.enqueue_mempool(tx_bytes);
                    if self.slot_ms == 0 {
                        self.on_clock_tick();
                    }
                }
            }
            P2pMessage::Propose {
                header,
                tx_blobs,
                shard,
            } => {
                let expected_leader = (header.view as usize) % self.peers.len();
                if from_peer.is_some_and(|p| p != expected_leader) {
                    tracing::warn!(
                        validator = self.my_index,
                        ?from_peer,
                        expected_leader,
                        view = header.view,
                        "dropping spoofed non-leader Propose"
                    );
                    return;
                }
                if header.view > self.view
                    && header.view <= self.view.saturating_add(4)
                    && header.height == self.height + 1
                {
                    self.buffered_proposals
                        .entry(header.view)
                        .or_insert(BufferedP2pProposal::Full {
                            header,
                            tx_blobs,
                            shard,
                        });
                } else {
                    self.handle_propose(from_peer, header, tx_blobs, shard);
                }
            }
            P2pMessage::ProposeCompact {
                header,
                tx_ids,
                shard,
            } => {
                let expected_leader = (header.view as usize) % self.peers.len();
                if from_peer.is_some_and(|p| p != expected_leader) {
                    return;
                }
                if tx_ids.len() > MAX_MEMPOOL_TXS
                    || header.da_payload_bytes as usize > MAX_P2P_FRAME_BYTES
                {
                    return;
                }
                if header.view > self.view
                    && header.view <= self.view.saturating_add(4)
                    && header.height == self.height + 1
                {
                    self.buffered_proposals
                        .entry(header.view)
                        .or_insert(BufferedP2pProposal::Compact {
                            header,
                            tx_ids,
                            shard,
                        });
                } else {
                    self.handle_propose_compact(from_peer, header, tx_ids, shard);
                }
            }
            P2pMessage::RequestProposalTxs {
                view,
                header_digest,
                tx_ids,
            } => {
                if tx_ids.len() > MAX_MEMPOOL_TXS
                    || view < self.view.saturating_sub(2)
                    || view > self.view.saturating_add(4)
                {
                    return;
                }
                let Some(reply_peer) = from_peer else {
                    return;
                };
                if reply_peer >= self.peers.len() || reply_peer == self.my_index {
                    return;
                }
                let approx = tx_ids.len().saturating_mul(32);
                if !self
                    .pull_limiters
                    .get_mut(reply_peer)
                    .is_some_and(|l| l.allow(approx))
                {
                    return;
                }
                // Filter strictly to tx IDs known to belong to `(view, header_digest)` (blocks
                // arbitrary unproposed mempool exfiltration, `P2-03`).
                let Some(allowed_ids) = self.proposal_tx_ids.get(&(view, header_digest)) else {
                    return;
                };
                let mut tx_blobs = Vec::new();
                let mut total_bytes = 0usize;
                for id in &tx_ids {
                    if !allowed_ids.contains(id) {
                        continue;
                    }
                    if let Some(b) = self.lookup_tx(id) {
                        if total_bytes.saturating_add(b.len()) > MAX_P2P_FRAME_BYTES - 4096 {
                            break;
                        }
                        total_bytes = total_bytes.saturating_add(b.len());
                        tx_blobs.push(b);
                    }
                }
                if !tx_blobs.is_empty() {
                    send_msg_outbox(
                        &self.peer_outboxes,
                        reply_peer,
                        &P2pMessage::ProposalTxs {
                            view,
                            header_digest,
                            tx_blobs,
                        },
                    );
                }
            }
            P2pMessage::ProposalTxs {
                view,
                header_digest,
                tx_blobs,
            } => {
                if tx_blobs.len() > MAX_MEMPOOL_TXS {
                    return;
                }
                let total_bytes: usize = tx_blobs
                    .iter()
                    .map(|b| b.len())
                    .fold(0usize, |a, b| a.saturating_add(b));
                if total_bytes > MAX_P2P_FRAME_BYTES {
                    return;
                }
                if let Some(peer) = from_peer {
                    if !self
                        .pull_limiters
                        .get_mut(peer)
                        .is_some_and(|l| l.allow(total_bytes))
                    {
                        return;
                    }
                }
                let ready = {
                    let Some(a) = self.pending_compact.get_mut(&view) else {
                        return;
                    };
                    if a.header_digest != header_digest {
                        return;
                    }
                    for b in tx_blobs {
                        if b.is_empty() || b.len() > MAX_SINGLE_TX_BYTES {
                            continue;
                        }
                        let k = tx_waiter_key(&b);
                        if a.tx_id_set.contains(&k) {
                            a.resolved.insert(k, b);
                        }
                    }
                    a.tx_ids.iter().all(|id| a.resolved.contains_key(id))
                };
                if !ready {
                    return;
                }
                if let Some(a) = self.pending_compact.remove(&view) {
                    let ordered: Vec<Vec<u8>> = a
                        .tx_ids
                        .iter()
                        .filter_map(|id| a.resolved.get(id).cloned())
                        .collect();
                    self.finish_assembled_proposal(a.header, ordered, a.my_shard, Instant::now());
                }
            }
            P2pMessage::RequestShard {
                view,
                header_digest,
            } => {
                if view < self.view.saturating_sub(2) || view > self.view.saturating_add(4) {
                    return;
                }
                let Some(reply_peer) = from_peer else {
                    return;
                };
                if let Some(shard) = self.received_shards.get(&(view, header_digest)).cloned() {
                    send_msg_outbox(
                        &self.peer_outboxes,
                        reply_peer,
                        &P2pMessage::ShardResponse {
                            view,
                            header_digest,
                            shard,
                        },
                    );
                }
            }
            P2pMessage::ShardResponse {
                view,
                header_digest,
                shard,
            } => {
                let zoda_cfg = self.zoda_cfg;
                let ready = {
                    let Some(a) = self.pending_compact.get_mut(&view) else {
                        return;
                    };
                    if a.header_digest != header_digest
                        || shard.original_len as u64 != a.header.da_payload_bytes
                        || !verify_shard_for_config(&a.header.zoda_root, &shard, zoda_cfg)
                    {
                        return;
                    }
                    a.shards.entry(shard.index).or_insert(shard);
                    a.shards.len() >= zoda_cfg.k
                };
                if !ready {
                    return;
                }
                if let Some(a) = self.pending_compact.remove(&view) {
                    let shards: Vec<ZodaShard> = a.shards.values().cloned().collect();
                    if let Ok(payload) =
                        reconstruct_and_verify_for_config(&a.header.zoda_root, &shards, zoda_cfg)
                    {
                        if let Ok(blobs) =
                            penumbra_pq_pool::postcard_from_bytes_exact::<Vec<Vec<u8>>>(&payload)
                        {
                            if blobs.len() as u32 == a.header.tx_count {
                                self.finish_assembled_proposal(
                                    a.header,
                                    blobs,
                                    a.my_shard,
                                    Instant::now(),
                                );
                            }
                        }
                    }
                }
            }
            P2pMessage::Notarize {
                view,
                validator_index,
                header_digest,
                vote_bytes,
                subtree_root,
                upper_path,
            } => {
                self.handle_notarize(
                    view,
                    validator_index,
                    header_digest,
                    vote_bytes,
                    subtree_root,
                    upper_path,
                );
            }
            P2pMessage::Finalize {
                view,
                validator_index,
                header_digest,
                vote_bytes,
            } => {
                self.handle_finalize(view, validator_index, header_digest, vote_bytes);
            }
            P2pMessage::Nullify {
                view,
                validator_index,
                vote_bytes,
                subtree_root,
                upper_path,
            } => {
                self.handle_nullify(view, validator_index, vote_bytes, subtree_root, upper_path);
            }
        }
    }

    /// Driven every 50 ms by the JAM-style deterministic slot clock:
    /// 1. If our slot is open (`now >= slot_open_ms(view)`) and we are leader with queued txs,
    ///    snapshot the entire mempool batch into ONE ZODA-encoded Simplex block!
    /// 2. If `now >= deadline(view)` with pending txs and no proposal/finality from the leader,
    ///    emit our `144 B` `NullifyVote(view)` so `>= 2f+1` peers cleanly skip the offline leader!
    fn cache_recent_tx(&mut self, key: Hash32, bytes: Vec<u8>) {
        if self.recent_txs.iter().any(|(k, _)| *k == key) {
            return;
        }
        while self.recent_txs.len() >= P2P_RECENT_TX_CACHE_CAP {
            self.recent_txs.pop_front();
        }
        self.recent_txs.push_back((key, bytes));
    }

    fn lookup_tx(&self, key: &Hash32) -> Option<Vec<u8>> {
        self.mempool
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, b)| b.clone())
            .or_else(|| {
                self.recent_txs
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, b)| b.clone())
            })
    }

    fn replay_buffered_proposal(&mut self) {
        if let Some(buf) = self.buffered_proposals.remove(&self.view) {
            match buf {
                BufferedP2pProposal::Full {
                    header,
                    tx_blobs,
                    shard,
                } => {
                    let leader = (header.view as usize) % self.peers.len();
                    self.handle_propose(Some(leader), header, tx_blobs, shard);
                }
                BufferedP2pProposal::Compact {
                    header,
                    tx_ids,
                    shard,
                } => {
                    let leader = (header.view as usize) % self.peers.len();
                    self.handle_propose_compact(Some(leader), header, tx_ids, shard);
                }
            }
        }
    }

    fn on_clock_tick(&mut self) {
        let now = now_unix_ms();
        if let Some(a) = self.pending_compact.get_mut(&self.view) {
            if !a.requested_reconstruct
                && now.saturating_sub(a.started_ms) >= P2P_COMPACT_RECONSTRUCT_AFTER_MS
            {
                a.requested_reconstruct = true;
                let digest = a.header_digest;
                broadcast_msg_outbox(
                    &self.peer_outboxes,
                    &P2pMessage::RequestShard {
                        view: self.view,
                        header_digest: digest,
                    },
                );
            }
        }
        if self.mempool.is_empty() {
            return;
        }
        let slot_open = self.slot_open_ms(self.view);

        // 1. Leader proposes the entire batched mempool once the JAM slot opens.
        if self.current_leader() == self.my_index
            && !self.proposed_views.contains_key(&self.view)
            && !self.nullified_views.contains_key(&self.view)
            && (self.slot_ms == 0 || now >= slot_open)
        {
            let batch: Vec<Vec<u8>> = self.mempool.iter().map(|(_, b)| b.clone()).collect();
            self.lead_proposal(batch);
            return;
        }

        // 2. Offline / stalled leader detection -> cast 144 B PQ NullifyVote(view)!
        //    In Simplex BFT, casting Nullify(v) after Notarize(v) (as long as we have NOT cast
        //    Finalize(v)) is legal and required to prevent 2-vs-2 split-view deadlocks.
        if !self.finalized_views.contains_key(&self.view)
            && !self.nullified_views.contains_key(&self.view)
        {
            let pending_since = self.view_tx_pending_since_ms.unwrap_or(now);
            let wait_anchor = if self.slot_ms == 0 {
                pending_since
            } else {
                slot_open.max(pending_since)
            };
            if now >= wait_anchor.saturating_add(self.nullify_timeout_ms) {
                self.cast_nullify(self.view);
            }
        }
    }

    fn cast_nullify(&mut self, view: u64) {
        // BFT safety invariant: NEVER cast NullifyVote if we already cast FinalizeFastVote for this view!
        if self.nullified_views.contains_key(&view) || self.finalized_views.contains_key(&view) {
            return;
        }
        if !self.node.epoch_tree().registration().contains(view) {
            return;
        }
        self.nullified_views.insert(view, true);
        if self.persist_vote_wal().is_err() {
            self.nullified_views.remove(&view);
            return;
        }
        let nvote = self.node.sign_nullify(view);
        let vote_bytes = nvote.to_bytes();
        let subtree_root = self.identities[self.my_index].epoch_root;
        let upper_path = self.node.upper_path_for_view(view);
        self.nullifies
            .entry(view)
            .or_default()
            .insert(self.my_index, nvote);

        tracing::warn!(
            validator = self.my_index,
            view,
            leader = (view as usize) % self.peers.len(),
            "slot leader timed out -> broadcasting stateless PQ NullifyVote"
        );
        broadcast_msg_outbox(
            &self.peer_outboxes,
            &P2pMessage::Nullify {
                view,
                validator_index: self.my_index,
                vote_bytes,
                subtree_root,
                upper_path,
            },
        );
        self.try_advance_nullify(view);
    }

    fn lead_proposal(&mut self, tx_blobs: Vec<Vec<u8>>) {
        let view = self.view;
        if self.proposed_views.contains_key(&view) || tx_blobs.is_empty() {
            return;
        }
        let next_h = self.height + 1;

        // Filter/stage valid txs into ONE batched block so one invalid tx cannot poison valid peers.
        let mut staged = self.app.clone();
        if let Err(e) = staged.begin_block(next_h, view) {
            self.fail_txs(&tx_blobs, e);
            return;
        }
        let mut valid_blobs = Vec::with_capacity(tx_blobs.len());
        let mut rejected_blobs = Vec::new();
        for blob in tx_blobs {
            let mut trial = staged.clone();
            match trial.deliver_tx(&blob) {
                Ok(()) => {
                    staged = trial;
                    valid_blobs.push(blob);
                }
                Err(e) => {
                    rejected_blobs.push((blob, e));
                }
            }
        }
        for (bad_blob, err) in rejected_blobs {
            let k = tx_waiter_key(&bad_blob);
            self.mempool.retain(|(mk, _)| *mk != k);
            self.mempool_seen.remove(&k);
            if let Some(waiters) = self.tx_waiters.remove(&k) {
                for w in waiters {
                    let _ = w.send(Err(err.clone()));
                }
            }
        }
        if valid_blobs.is_empty() {
            return;
        }
        if let Err(e) = staged.end_block(next_h) {
            self.fail_txs(&valid_blobs, e);
            return;
        }
        let app_state_root = match staged.commit() {
            Ok(r) => r,
            Err(e) => {
                self.fail_txs(&valid_blobs, e);
                return;
            }
        };

        let da_payload = match postcard::to_allocvec(&valid_blobs) {
            Ok(b) => b,
            Err(e) => {
                self.fail_txs(&valid_blobs, format!("encode da: {e:?}"));
                return;
            }
        };
        let encoded_da = match encode_block_da(&da_payload, self.zoda_cfg) {
            Ok(d) => d,
            Err(e) => {
                self.fail_txs(&valid_blobs, format!("zoda encode: {e}"));
                return;
            }
        };
        let header = SimplexBlockHeader {
            height: next_h,
            view,
            parent_hash: self.last_header_digest,
            app_state_root,
            zoda_root: encoded_da.zoda_root,
            da_payload_bytes: da_payload.len() as u64,
            tx_count: valid_blobs.len() as u32,
        };

        self.proposed_views.insert(view, true);
        if self.persist_vote_wal().is_err() {
            self.proposed_views.remove(&view);
            return;
        }

        let header_digest = header.digest_for_chain(&self.chain_id_hash);
        let tx_ids: Vec<Hash32> = valid_blobs.iter().map(|b| tx_waiter_key(b)).collect();
        for (k, b) in tx_ids.iter().zip(valid_blobs.iter()) {
            self.cache_recent_tx(*k, b.clone());
        }
        self.received_shards
            .insert((view, header_digest), encoded_da.shards[self.my_index].clone());

        for (i, &peer_addr) in self.peers.iter().enumerate() {
            if i == self.my_index {
                continue;
            }
            let msg = if self.compact_proposals {
                P2pMessage::ProposeCompact {
                    header: header.clone(),
                    tx_ids: tx_ids.clone(),
                    shard: encoded_da.shards[i].clone(),
                }
            } else {
                P2pMessage::Propose {
                    header: header.clone(),
                    tx_blobs: valid_blobs.clone(),
                    shard: encoded_da.shards[i].clone(),
                }
            };
            let _ = peer_addr;
            send_msg_outbox(&self.peer_outboxes, i, &msg);
        }

        let my_shard = encoded_da.shards[self.my_index].clone();
        self.handle_propose(Some(self.my_index), header, valid_blobs, my_shard);
    }

    fn fail_txs(&mut self, tx_blobs: &[Vec<u8>], err: String) {
        for blob in tx_blobs {
            let key = tx_waiter_key(blob);
            self.mempool.retain(|(mk, _)| *mk != key);
            self.mempool_seen.remove(&key);
            if let Some(waiters) = self.tx_waiters.remove(&key) {
                for w in waiters {
                    let _ = w.send(Err(err.clone()));
                }
            }
        }
    }

    fn validate_header_and_shard(
        &self,
        from_peer: Option<usize>,
        header: &SimplexBlockHeader,
        shard: &ZodaShard,
    ) -> bool {
        let expected_leader = (header.view as usize) % self.peers.len();
        if from_peer.is_some_and(|p| p != expected_leader) {
            return false;
        }
        if header.view >= ESCROW_VIEW_BIT {
            return false;
        }
        if !self.node.epoch_tree().registration().contains(header.view) {
            return false;
        }
        if header.view != self.view || header.height != self.height + 1 {
            return false;
        }
        if header.parent_hash != self.last_header_digest {
            tracing::warn!(
                validator = self.my_index,
                view = header.view,
                "ignoring proposal with mismatched parent_hash"
            );
            return false;
        }
        if self.proposals.contains_key(&header.view) {
            return false;
        }
        // JAM deterministic clock guard: reject proposals arriving early beyond MAX_CLOCK_SKEW_MS!
        if self.slot_ms > 0 {
            let open_ms = self.slot_open_ms(header.view);
            if now_unix_ms().saturating_add(MAX_CLOCK_SKEW_MS) < open_ms {
                tracing::warn!(
                    validator = self.my_index,
                    view = header.view,
                    "rejecting early proposal before JAM slot open"
                );
                return false;
            }
        }
        // Single upfront ZODA shard verification (includes exact config, index, and original_len).
        if shard.index != self.my_index
            || shard.original_len as u64 != header.da_payload_bytes
            || !verify_shard_for_config(&header.zoda_root, shard, self.zoda_cfg)
        {
            tracing::warn!(
                validator = self.my_index,
                view = header.view,
                "rejecting proposal: invalid ZODA DA shard"
            );
            return false;
        }
        true
    }

    fn finish_assembled_proposal(
        &mut self,
        header: SimplexBlockHeader,
        tx_blobs: Vec<Vec<u8>>,
        shard: ZodaShard,
        t0: Instant,
    ) {
        if tx_blobs.is_empty() || header.tx_count as usize != tx_blobs.len() {
            tracing::warn!(
                validator = self.my_index,
                view = header.view,
                "rejecting proposal: invalid header counts"
            );
            return;
        }

        // Verify payload matches ZODA commitment & header.da_payload_bytes.
        // (`verify_shard_for_config` checks RS consistency; re-encoding binds the systematic tx
        // bytes we execute to `header.zoda_root`.)
        let Ok(da_payload) = postcard::to_allocvec(&tx_blobs) else {
            return;
        };
        if header.da_payload_bytes as usize != da_payload.len() {
            tracing::warn!(
                validator = self.my_index,
                view = header.view,
                "rejecting proposal: da_payload_bytes mismatch"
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
                "rejecting proposal: payload zoda_root mismatch"
            );
            return;
        }

        // Deterministically stage & verify all Ligerito HVZK + WOTS+C transactions in the batch!
        let mut tx_placements = Vec::with_capacity(tx_blobs.len());
        let mut staged = self.app.clone();
        if staged.begin_block(header.height, header.view).is_err() {
            return;
        }
        for blob in &tx_blobs {
            let tx_first_pos = staged.pool.state_tree.len();
            let out_count = penumbra_pq_pool::postcard_from_bytes_exact::<PqTransaction>(blob)
                .map(|tx| tx.body.output_commitments.len())
                .unwrap_or(0);
            if staged.deliver_tx(blob).is_err() {
                tracing::warn!(
                    validator = self.my_index,
                    view = header.view,
                    "rejecting proposal: transaction verification failed"
                );
                return;
            }
            tx_placements.push((tx_waiter_key(blob), tx_first_pos, out_count));
        }
        if staged.end_block(header.height).is_err() {
            return;
        }
        let Ok(computed_root) = staged.commit() else {
            return;
        };
        if computed_root != header.app_state_root {
            tracing::warn!(
                validator = self.my_index,
                view = header.view,
                "rejecting proposal: app_state_root mismatch"
            );
            return;
        }

        // Persist vote WAL & sign NotarizeVote (shard already verified once in validate_header_and_shard).
        if self.notarized_views.contains_key(&header.view) {
            return;
        }
        self.notarized_views.insert(header.view, true);
        if self.persist_vote_wal().is_err() {
            self.notarized_views.remove(&header.view);
            return;
        }
        let vote = self
            .node
            .sign_notarize_verified_header(&header, &self.chain_id_hash);
        let header_digest = header.digest_for_chain(&self.chain_id_hash);
        let vote_bytes = vote.to_bytes();
        let subtree_root = self.identities[self.my_index].epoch_root;
        let upper_path = self.node.upper_path_for_view(header.view);

        self.received_shards
            .insert((header.view, header_digest), shard.clone());
        let tx_id_set: HashSet<Hash32> = tx_blobs.iter().map(|b| tx_waiter_key(b)).collect();
        self.proposal_tx_ids
            .entry((header.view, header_digest))
            .or_insert(tx_id_set);
        self.pending_compact.remove(&header.view);
        self.proposals.insert(
            header.view,
            StagedProposal {
                header: header.clone(),
                header_digest,
                staged_app: staged,
                my_shard: shard,
                tx_placements,
                started_at: t0,
            },
        );
        self.notarized_views.insert(header.view, true);
        self.notarizes
            .entry(header.view)
            .or_default()
            .insert(self.my_index, (header_digest, vote));

        broadcast_msg_outbox(
            &self.peer_outboxes,
            &P2pMessage::Notarize {
                view: header.view,
                validator_index: self.my_index,
                header_digest,
                vote_bytes,
                subtree_root,
                upper_path,
            },
        );

        self.try_advance_view(header.view);
    }

    fn handle_propose(
        &mut self,
        from_peer: Option<usize>,
        header: SimplexBlockHeader,
        tx_blobs: Vec<Vec<u8>>,
        shard: ZodaShard,
    ) {
        if !self.validate_header_and_shard(from_peer, &header, &shard) {
            return;
        }
        let header_digest = header.digest_for_chain(&self.chain_id_hash);
        if let Some(&seen) = self.seen_compact_digest_by_view.get(&header.view) {
            if seen != header_digest
                || !self
                    .pending_compact
                    .get(&header.view)
                    .is_some_and(|p| p.header_digest == header_digest)
            {
                return;
            }
        } else {
            self.seen_compact_digest_by_view
                .insert(header.view, header_digest);
        }
        self.received_shards
            .insert((header.view, header_digest), shard.clone());
        self.finish_assembled_proposal(header, tx_blobs, shard, Instant::now());
    }

    fn handle_propose_compact(
        &mut self,
        from_peer: Option<usize>,
        header: SimplexBlockHeader,
        tx_ids: Vec<Hash32>,
        shard: ZodaShard,
    ) {
        if tx_ids.is_empty() || tx_ids.len() as u32 != header.tx_count {
            return;
        }
        if !self.validate_header_and_shard(from_peer, &header, &shard) {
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
        let tx_id_set: HashSet<Hash32> = tx_ids.iter().copied().collect();

        let mut resolved = BTreeMap::new();
        let mut missing = Vec::new();
        for id in &tx_ids {
            if let Some(b) = self.lookup_tx(id) {
                resolved.insert(*id, b);
            } else {
                missing.push(*id);
            }
        }
        if missing.is_empty() {
            let ordered: Vec<Vec<u8>> = tx_ids
                .iter()
                .filter_map(|id| resolved.get(id).cloned())
                .collect();
            self.finish_assembled_proposal(header, ordered, shard, Instant::now());
            return;
        }
        let mut shards = BTreeMap::new();
        shards.insert(shard.index, shard.clone());
        let view = header.view;
        self.pending_compact.insert(
            view,
            PendingP2pCompactAssembly {
                header,
                header_digest,
                tx_ids,
                tx_id_set,
                my_shard: shard,
                resolved,
                shards,
                started_ms: now_unix_ms(),
                requested_reconstruct: false,
            },
        );
        let expected_leader = (view as usize) % self.peers.len();
        send_msg_outbox(
            &self.peer_outboxes,
            expected_leader,
            &P2pMessage::RequestProposalTxs {
                view,
                header_digest,
                tx_ids: missing,
            },
        );
    }

    fn handle_notarize(
        &mut self,
        view: u64,
        validator_index: usize,
        header_digest: Hash32,
        vote_bytes: Vec<u8>,
        _subtree_root: Hash16,
        _upper_path: Vec<Hash16>,
    ) {
        if view >= ESCROW_VIEW_BIT {
            return;
        }
        let max_view = self.view.saturating_add(VIEWS_PER_SUBTREE as u64);
        if view < self.view || view > max_view || validator_index >= self.identities.len() {
            return;
        }
        let v = &self.identities[validator_index];
        let Some(vote) = NotarizeVote::from_bytes(&vote_bytes, v.registration.path_len()) else {
            return;
        };
        let items = [(&v.registration, &vote)];
        if !verify_notarize_batch(view, &header_digest, &items) {
            return;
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
        _header_digest: Hash32,
        vote_bytes: Vec<u8>,
    ) {
        if view >= ESCROW_VIEW_BIT {
            return;
        }
        let max_view = self.view.saturating_add(VIEWS_PER_SUBTREE as u64);
        if view < self.view || view > max_view || validator_index >= self.identities.len() {
            return;
        }
        if self
            .finalizes
            .get(&view)
            .is_some_and(|m| m.contains_key(&validator_index))
        {
            return;
        }
        let v = &self.identities[validator_index];
        let Some(fvote) = FinalizeFastVote::from_bytes(&vote_bytes, v.registration.path_len())
        else {
            return;
        };
        if !verify_finalize_fast(&v.registration, view, &fvote) {
            return;
        }

        self.finalizes
            .entry(view)
            .or_default()
            .entry(validator_index)
            .or_insert(fvote);

        self.try_advance_view(view);
    }

    fn handle_nullify(
        &mut self,
        view: u64,
        validator_index: usize,
        vote_bytes: Vec<u8>,
        _subtree_root: Hash16,
        _upper_path: Vec<Hash16>,
    ) {
        if view >= ESCROW_VIEW_BIT {
            return;
        }
        let max_view = self.view.saturating_add(VIEWS_PER_SUBTREE as u64);
        if view < self.view || view > max_view || validator_index >= self.identities.len() {
            return;
        }
        let v = &self.identities[validator_index];
        let Some(nvote) = NullifyVote::from_bytes(&vote_bytes, v.registration.path_len()) else {
            return;
        };
        if !verify_nullify(&v.registration, view, &nvote) {
            tracing::warn!(
                validator = self.my_index,
                from = validator_index,
                view,
                "rejecting invalid stateless PQ NullifyVote"
            );
            return;
        }
        self.nullifies
            .entry(view)
            .or_default()
            .insert(validator_index, nvote);
        self.try_advance_nullify(view);
    }

    fn try_advance_nullify(&mut self, view: u64) {
        if view != self.view {
            return;
        }
        let power = self
            .nullifies
            .get(&view)
            .map(|m| self.sum_power(m.keys().copied()))
            .unwrap_or(0);
        let count = self.nullifies.get(&view).map(|m| m.len()).unwrap_or(0);
        if power >= self.quorum_power {
            let next_view = self.view + 1;
            let next_nullified = self.nullified_slots + 1;
            let cp = PersistedCheckpoint {
                app: self.app.clone(),
                height: self.height,
                view: next_view,
                last_header_digest: self.last_header_digest,
                last_zoda_root: self.last_zoda_root,
                last_block_time_ms: self.last_block_time_ms,
                last_block_tx_count: self.last_block_tx_count,
                nullified_slots: next_nullified,
                last_notarize_bytes: self.last_notarize_bytes,
                last_finalize_bytes: self.last_finalize_bytes,
            };
            if let Err(e) = self.persist_checkpoint_values(&cp, None) {
                tracing::error!(
                    validator = self.my_index,
                    nullified_view = view,
                    error = %e,
                    "failed to persist nullify checkpoint; refusing to advance or prune views"
                );
                return;
            }
            self.view = next_view;
            self.nullified_slots = next_nullified;
            self.view_tx_pending_since_ms = if self.mempool.is_empty() {
                None
            } else {
                Some(now_unix_ms())
            };
            self.prune_old_views();
            self.refresh_snapshot();
            self.replay_buffered_proposal();
            tracing::info!(
                validator = self.my_index,
                nullified_view = view,
                next_view = self.view,
                nullify_quorum = count,
                "advanced past offline leader via 2f+1 PQ NullifyVotes"
            );
            // If we are now the leader for the new view and slot is open (or instant mode), lead right away!
            self.on_clock_tick();
        }
    }

    fn prune_old_views(&mut self) {
        self.proposals.retain(|&v, _| v >= self.view);
        self.buffered_proposals.retain(|&v, _| v >= self.view);
        self.pending_compact.retain(|&v, _| v >= self.view);
        self.received_shards
            .retain(|&(v, _), _| v >= self.view.saturating_sub(4));
        self.proposal_tx_ids
            .retain(|&(v, _), _| v >= self.view.saturating_sub(4));
        self.seen_compact_digest_by_view
            .retain(|&v, _| v >= self.view);
        self.notarizes.retain(|&v, _| v >= self.view);
        self.finalizes.retain(|&v, _| v >= self.view);
        self.nullifies.retain(|&v, _| v >= self.view);
        self.notarized_views.retain(|&v, _| v >= self.view);
        self.finalized_views.retain(|&v, _| v >= self.view);
        self.nullified_views.retain(|&v, _| v >= self.view);
        self.proposed_views.retain(|&v, _| v >= self.view);
    }

    fn persist_checkpoint_values(
        &mut self,
        cp: &PersistedCheckpoint,
        new_shard: Option<(u64, &ZodaShard)>,
    ) -> Result<(), String> {
        let Some(ref mut db) = self.qmdb else {
            return Ok(());
        };
        let cp_bytes = postcard::to_allocvec(cp).map_err(|e| format!("encode checkpoint: {e:?}"))?;
        let mut ops = Vec::with_capacity(3 + cp.app.pool.pending_ibcv2_packets.len());
        ops.push(QmdbOp::Put {
            key: b"checkpoint".to_vec(),
            value: cp_bytes,
        });
        ops.push(QmdbOp::Put {
            key: b"state_root".to_vec(),
            value: cp.app.pool.state_root().to_vec(),
        });
        ops.push(QmdbOp::Put {
            key: b"zoda_root".to_vec(),
            value: cp.last_zoda_root.to_vec(),
        });
        // Commit every outbound IBC v2 EVM packet under `ibcv2/packets/<evm_chain_id>/<seq>`
        // atomically alongside the checkpoint so Ethereum / L2 / BNB light clients can verify
        // BLAKE3 MMR inclusion proofs without partial-checkpoint divergence.
        for pkt in &cp.app.pool.pending_ibcv2_packets {
            let key = pkt.qmdb_key();
            if db.get(&key).is_none() {
                let val = postcard::to_allocvec(pkt)
                    .map_err(|e| format!("encode ibcv2 packet: {e:?}"))?;
                ops.push(QmdbOp::Put { key, value: val });
            }
        }
        db.commit_batch(&ops)
            .map_err(|e| format!("QMDB commit_batch checkpoint failed: {e}"))?;
        // Automatic `db.prune_inactive()` is intentionally disabled (`P2-12`): QMDB compaction
        // must only run as an explicit offline/versioned state-root transition so live nodes
        // cannot silently diverge or drop historical proofs.
        if let Some((h, shard)) = new_shard {
            if let Err(e) = db.save_zoda_shard(h, shard, self.zoda_retain_blocks) {
                tracing::warn!(height = h, error = %e, "save_zoda_shard failed after checkpoint commit");
            }
        }
        Ok(())
    }

    fn refresh_snapshot(&self) {
        let qmdb_root = self.qmdb.as_ref().map(|d| d.root()).unwrap_or([0u8; 32]);
        let qmdb_log_bytes = self.qmdb.as_ref().map(|d| d.log_bytes()).unwrap_or(0);
        if let Ok(mut snap) = self.snapshot.write() {
            snap.height = self.height;
            snap.view = self.view;
            snap.epoch = self.app.pool.nullifiers.current_epoch;
            snap.last_block_time_ms = self.last_block_time_ms;
            snap.last_block_tx_count = self.last_block_tx_count;
            snap.nullified_slots = self.nullified_slots;
            snap.mempool_len = self.mempool.len();
            snap.anchor_root = self.app.pool.state_tree.root();
            snap.state_root = self.app.pool.state_root();
            snap.qmdb_root = qmdb_root;
            snap.qmdb_log_bytes = qmdb_log_bytes;
            snap.last_zoda_root = self.last_zoda_root;
            snap.note_count = self.app.pool.state_tree.len();
            snap.active_nullifiers = self.app.pool.nullifiers.active_len();
            snap.pruned_nullifiers = self.app.pool.nullifiers.total_pruned_nullifiers;
            snap.last_notarize_bytes = self.last_notarize_bytes;
            snap.last_finalize_bytes = self.last_finalize_bytes;
            snap.last_block_ms = self.last_block_ms;
            snap.pending_withdrawals = self.app.pool.pending_frost_withdrawals.clone();
            snap.last_shard = self.last_shard.clone();
        }
    }

    fn try_advance_view(&mut self, view: u64) {
        if view != self.view {
            return;
        }
        let Some((header, header_digest)) = self
            .proposals
            .get(&view)
            .map(|p| (p.header.clone(), p.header_digest))
        else {
            return;
        };

        // Phase 1: Check >= 2/3 stake matching NotarizeVotes -> cast 144 B FinalizeFastVote!
        // BFT safety invariant: NEVER cast FinalizeFastVote if we already cast NullifyVote for `view`!
        let notarize_power = self
            .notarizes
            .get(&view)
            .map(|m| {
                self.sum_power(
                    m.iter()
                        .filter(|(_, (d, _))| *d == header_digest)
                        .map(|(&idx, _)| idx),
                )
            })
            .unwrap_or(0);
        let notarize_count = self
            .notarizes
            .get(&view)
            .map(|m| m.values().filter(|(d, _)| *d == header_digest).count())
            .unwrap_or(0);
        if notarize_power >= self.quorum_power
            && !self.finalized_views.contains_key(&view)
            && !self.nullified_views.contains_key(&view)
            && self.node.epoch_tree().registration().contains(view)
        {
            self.finalized_views.insert(view, true);
            if self.persist_vote_wal().is_err() {
                self.finalized_views.remove(&view);
                return;
            }
            let (fast, _full) = self.node.sign_finalize_fast(&header, &self.chain_id_hash);
            let fast_bytes = fast.to_bytes();
            self.finalizes
                .entry(view)
                .or_default()
                .entry(self.my_index)
                .or_insert(fast);
            broadcast_msg_outbox(
                &self.peer_outboxes,
                &P2pMessage::Finalize {
                    view,
                    validator_index: self.my_index,
                    header_digest,
                    vote_bytes: fast_bytes,
                },
            );
        }

        // Phase 2: Require BOTH >= 2/3 stake Notarize quorum AND >= 2/3 stake Finalize quorum
        // (since FinalizeFastVote does not bind header_digest, committing without Notarize quorum
        // would allow f=1 Byzantine equivocation/fork!).
        let finalize_power = self
            .finalizes
            .get(&view)
            .map(|m| self.sum_power(m.keys().copied()))
            .unwrap_or(0);
        let finalize_count = self.finalizes.get(&view).map(|m| m.len()).unwrap_or(0);
        if notarize_power >= self.quorum_power && finalize_power >= self.quorum_power {
            if let Some(staged) = self.proposals.remove(&view) {
                let block_ms = staged.started_at.elapsed().as_secs_f64() * 1000.0;
                let slot_time_ms = self.slot_open_ms(view);
                let block_tx_count = staged.tx_placements.len();
                let next_height = staged.header.height;
                let next_view = self.view + 1;
                let path_bytes = self.identities[self.my_index].registration.path_len() * 16;
                let notarize_bytes =
                    notarize_count * (ligerito_wots::consensus::NOTARIZE_BODY_BYTES + path_bytes);
                let finalize_bytes =
                    finalize_count * (ligerito_wots::consensus::FINALIZE_FAST_BODY_BYTES + path_bytes);
                let cp = PersistedCheckpoint {
                    app: staged.staged_app.clone(),
                    height: next_height,
                    view: next_view,
                    last_header_digest: staged.header_digest,
                    last_zoda_root: staged.header.zoda_root,
                    last_block_time_ms: slot_time_ms,
                    last_block_tx_count: block_tx_count,
                    nullified_slots: self.nullified_slots,
                    last_notarize_bytes: notarize_bytes,
                    last_finalize_bytes: finalize_bytes,
                };
                if let Err(e) =
                    self.persist_checkpoint_values(&cp, Some((next_height, &staged.my_shard)))
                {
                    tracing::error!(
                        validator = self.my_index,
                        height = next_height,
                        view,
                        error = %e,
                        "failed to persist committed block checkpoint; refusing to advance or prune views"
                    );
                    self.proposals.insert(view, staged);
                    return;
                }

                self.app = staged.staged_app;
                self.height = next_height;
                self.view = next_view;
                self.last_header_digest = staged.header_digest;
                self.last_zoda_root = staged.header.zoda_root;
                self.last_block_time_ms = slot_time_ms;
                self.last_block_tx_count = block_tx_count;
                self.last_notarize_bytes = notarize_bytes;
                self.last_finalize_bytes = finalize_bytes;
                self.last_block_ms = block_ms;
                let committed_shard = staged.my_shard;
                self.last_shard = Some(committed_shard);

                // Remove committed txs from mempool; keep any newly queued txs for next slot.
                let committed_keys: HashSet<Hash32> =
                    staged.tx_placements.iter().map(|(k, _, _)| *k).collect();
                self.mempool.retain(|(k, _)| !committed_keys.contains(k));
                for k in &committed_keys {
                    self.mempool_seen.remove(k);
                }
                self.view_tx_pending_since_ms = if self.mempool.is_empty() {
                    None
                } else {
                    Some(now_unix_ms())
                };

                self.prune_old_views();
                self.refresh_snapshot();
                self.replay_buffered_proposal();

                tracing::info!(
                    validator = self.my_index,
                    height = self.height,
                    view,
                    slot_time_ms,
                    txs = block_tx_count,
                    epoch = self.app.pool.nullifiers.current_epoch,
                    notarizes = notarize_count,
                    finalizes = finalize_count,
                    block_ms,
                    "committed batched PQ Simplex + ZODA block to QMDB"
                );

                // Resolve all RPC waiters with each tx's exact output position in the batch!
                for (tx_key, first_output_pos, output_count) in staged.tx_placements {
                    let info = P2pCommitInfo {
                        height: self.height,
                        view,
                        epoch: self.app.pool.nullifiers.current_epoch,
                        slot_time_ms,
                        block_tx_count,
                        first_output_pos,
                        output_count,
                        block_ms,
                        zoda_root: self.last_zoda_root,
                        notarize_bytes: self.last_notarize_bytes,
                        finalize_bytes: self.last_finalize_bytes,
                    };
                    if let Some(waiters) = self.tx_waiters.remove(&tx_key) {
                        for w in waiters {
                            let _ = w.send(Ok(info.clone()));
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zoda::reconstruct_and_verify;
    use penumbra_pq_pool::{ExternalValueFlow, PqNote, PqSpendKey, PqTransactionPlan, PqTxProver};

    #[tokio::test]
    async fn test_7_node_tcp_p2p_simplex_zoda_consensus() {
        let mut ports = Vec::new();
        for _ in 0..7 {
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            ports.push(l.local_addr().expect("addr"));
            drop(l);
        }

        let mut handles = Vec::new();
        for i in 0..7 {
            let h = spawn_p2p_simplex_node(P2pNodeConfig {
                validator_index: i,
                p2p_bind: ports[i],
                peers: ports.clone(),
                zoda_k: 3,
                blocks_per_epoch: 4,
                slot_ms: 0,
                genesis_unix_ms: 0,
                nullify_timeout_ms: 3000,
                data_dir: None,
                zoda_retain_blocks: 16,
                validator_seed: None,
                validator_identities: None,
                validator_bonsai_pks: None,
                mainnet_mode: false,
                compact_proposals: false,
                chain_id_hash: [0x11u8; 32],
            })
            .await
            .expect("spawn p2p node");
            handles.push(h);
        }

        let um = asset_id_from_denom("upenumbra");
        let alice = PqSpendKey::from_seed([0xCCu8; 32]);
        let prover = PqTxProver::new();
        let snap0 = handles[3].snapshot().expect("snap");
        let note = PqNote::new(um, 50_000, alice.address(0), [7u8; 32]);
        let plan = PqTransactionPlan {
            epoch: 0,
            spends: vec![],
            outputs: vec![note],
            swaps: vec![],
            external_flows: vec![ExternalValueFlow::IbcV1Mint {
                channel_id: "channel-0".to_string(),
                packet_seq: 1,
                denom: "upenumbra".to_string(),
                asset_id: um,
                amount: 50_000,
                sender: "osmo1test".to_string(),
            }],
        };
        let tmp_pool = PqShieldedPool::new();
        assert_eq!(tmp_pool.state_tree.root(), snap0.anchor_root);
        let (tx, _) = prover
            .prove_tx(&plan, &tmp_pool.state_tree, &alice)
            .expect("prove");
        let tx_bytes = postcard::to_allocvec(&tx).expect("encode");

        let commit = handles[3]
            .submit_tx(tx_bytes.clone())
            .await
            .expect("P2P Simplex finality");
        assert_eq!(commit.height, 1);
        assert_eq!(commit.view, 0);

        let sync_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < sync_deadline {
            if handles
                .iter()
                .all(|h| h.snapshot().map(|s| s.height >= 1).unwrap_or(false))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let expected_state_root = handles[0].snapshot().expect("snap0").state_root;
        let expected_zoda_root = handles[0].snapshot().expect("snap0").last_zoda_root;
        for (i, h) in handles.iter().enumerate() {
            let s = h.snapshot().expect("snap");
            assert_eq!(s.height, 1, "validator {i} height");
            assert_eq!(s.state_root, expected_state_root, "validator {i} state_root");
            assert_eq!(s.last_zoda_root, expected_zoda_root, "validator {i} zoda_root");
        }

        let subset = vec![
            handles[1].snapshot().expect("s1").last_shard.expect("sh1"),
            handles[4].snapshot().expect("s4").last_shard.expect("sh4"),
            handles[6].snapshot().expect("s6").last_shard.expect("sh6"),
        ];
        let recovered = reconstruct_and_verify(&expected_zoda_root, &subset).expect("zoda recover");
        let recovered_txs: Vec<Vec<u8>> = postcard::from_bytes(&recovered).expect("decode txs");
        assert_eq!(recovered_txs, vec![tx_bytes]);
    }

    #[tokio::test]
    async fn test_jam_slot_batching_and_offline_leader_nullify() {
        // Prove BOTH txs BEFORE starting the slot clock so heavy parallel CPU load during
        // `cargo test` never shifts the slot 0/1 timing window.
        let um = asset_id_from_denom("upenumbra");
        let alice = PqSpendKey::from_seed([0xAAu8; 32]);
        let bob = PqSpendKey::from_seed([0xBBu8; 32]);
        let prover = PqTxProver::new();
        let tmp_pool = PqShieldedPool::new();

        let (tx1, _) = prover
            .prove_tx(
                &PqTransactionPlan {
                    epoch: 0,
                    spends: vec![],
                    outputs: vec![PqNote::new(um, 10_000, alice.address(0), [1u8; 32])],
                    swaps: vec![],
                    external_flows: vec![ExternalValueFlow::IbcV1Mint {
                        channel_id: "channel-0".to_string(),
                        packet_seq: 10,
                        denom: "upenumbra".to_string(),
                        asset_id: um,
                        amount: 10_000,
                        sender: "osmo1alice".to_string(),
                    }],
                },
                &tmp_pool.state_tree,
                &alice,
            )
            .expect("prove1");
        let (tx2, _) = prover
            .prove_tx(
                &PqTransactionPlan {
                    epoch: 0,
                    spends: vec![],
                    outputs: vec![PqNote::new(um, 20_000, bob.address(0), [2u8; 32])],
                    swaps: vec![],
                    external_flows: vec![ExternalValueFlow::IbcV1Mint {
                        channel_id: "channel-0".to_string(),
                        packet_seq: 11,
                        denom: "upenumbra".to_string(),
                        asset_id: um,
                        amount: 20_000,
                        sender: "osmo1bob".to_string(),
                    }],
                },
                &tmp_pool.state_tree,
                &bob,
            )
            .expect("prove2");
        let b1 = postcard::to_allocvec(&tx1).expect("enc1");
        let b2 = postcard::to_allocvec(&tx2).expect("enc2");

        // Spawn ONLY 6 of 7 validators (validator 0 — the view 0 leader — is OFFLINE!).
        let mut ports = Vec::new();
        for _ in 0..7 {
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            ports.push(l.local_addr().expect("addr"));
            drop(l);
        }
        let genesis = now_unix_ms() + 700; // slot 0 opens in 700ms
        let mut handles = Vec::new();
        for i in 1..7 {
            let h = spawn_p2p_simplex_node(P2pNodeConfig {
                validator_index: i,
                p2p_bind: ports[i],
                peers: ports.clone(),
                zoda_k: 3,
                blocks_per_epoch: 4,
                slot_ms: 500,
                genesis_unix_ms: genesis,
                nullify_timeout_ms: 300,
                data_dir: None,
                zoda_retain_blocks: 16,
                validator_seed: None,
                validator_identities: None,
                validator_bonsai_pks: None,
                mainnet_mode: false,
                compact_proposals: false,
                chain_id_hash: [0x11u8; 32],
            })
            .await
            .expect("spawn p2p node");
            handles.push(h);
        }

        // Submit TWO txs concurrently before slot 0 opens -> leader 0 is OFFLINE ->
        // 6 honest peers cast 144 B NullifyVote(0) -> skip to slot 1 -> leader 1 batches BOTH txs!
        let (r1, r2) = tokio::join!(handles[1].submit_tx(b1), handles[4].submit_tx(b2));
        let c1 = r1.expect("tx1 committed");
        let c2 = r2.expect("tx2 committed");

        // Both txs landed in ONE batched block at view=1 (skipping offline leader 0 via NullifyVote)!
        assert_eq!(c1.height, 1);
        assert_eq!(c2.height, 1);
        assert_eq!(c1.view, 1);
        assert_eq!(c2.view, 1);
        assert_eq!(c1.block_tx_count, 2);
        assert_eq!(c2.block_tx_count, 2);
        assert_eq!(c1.slot_time_ms, genesis + 500);
        assert_ne!(c1.first_output_pos, c2.first_output_pos);

        tokio::time::sleep(Duration::from_millis(80)).await;
        for h in &handles {
            let s = h.snapshot().expect("snap");
            assert_eq!(s.height, 1);
            assert_eq!(s.nullified_slots, 1);
            assert_eq!(s.last_block_tx_count, 2);
        }
    }

    #[tokio::test]
    async fn test_isolated_secret_mainnet_p2p_consensus_and_fail_closed() {
        let mut ports = Vec::new();
        for _ in 0..4 {
            let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            ports.push(l.local_addr().expect("addr"));
            drop(l);
        }

        // Fail-closed check: mainnet_mode MUST refuse default devnet seeds.
        let fail_res = spawn_p2p_simplex_node(P2pNodeConfig {
            validator_index: 0,
            p2p_bind: ports[0],
            peers: ports.clone(),
            zoda_k: 2,
            blocks_per_epoch: 4,
            slot_ms: 0,
            genesis_unix_ms: 0,
            nullify_timeout_ms: 500,
            data_dir: None,
            zoda_retain_blocks: 8,
            validator_seed: None,
            validator_identities: None,
            validator_bonsai_pks: None,
            mainnet_mode: true,
            compact_proposals: false,
            chain_id_hash: [0x22u8; 32],
        })
        .await;
        assert!(fail_res.is_err(), "mainnet_mode must fail closed without explicit seed/identities");

        // Four completely independent secret seeds; each validator ONLY receives its own seed
        // plus the shared PUBLIC ValidatorIdentity list (zero other validators' private keys).
        let seeds: [Hash32; 4] = [[0xA1u8; 32], [0xB2u8; 32], [0xC3u8; 32], [0xD4u8; 32]];
        let public_ids: Vec<ValidatorIdentity> = seeds
            .iter()
            .enumerate()
            .map(|(i, &s)| {
                let id = SimplexValidatorNode::new(i, s, 0, EPOCH_UPPER_DEPTH).public_identity();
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

        let public_bonsai_pks: Vec<[u8; BONSAI_PK_BYTES]> = seeds
            .iter()
            .map(|s| validator_bonsai_keypair_from_seed(s).pk.to_bytes())
            .collect();

        let mut handles = Vec::new();
        for i in 0..4 {
            let h = spawn_p2p_simplex_node(P2pNodeConfig {
                validator_index: i,
                p2p_bind: ports[i],
                peers: ports.clone(),
                zoda_k: 2,
                blocks_per_epoch: 4,
                slot_ms: 0,
                genesis_unix_ms: 0,
                nullify_timeout_ms: 3000,
                data_dir: None,
                zoda_retain_blocks: 8,
                validator_seed: Some(seeds[i]),
                validator_identities: Some(public_ids.clone()),
                validator_bonsai_pks: Some(public_bonsai_pks.clone()),
                mainnet_mode: true,
                compact_proposals: false,
                chain_id_hash: [0x22u8; 32],
            })
            .await
            .expect("spawn isolated-secret mainnet validator");
            handles.push(h);
        }

        // Submit a Qrom128-proved transaction valid under TxApplyPolicy::mainnet() (no privileged
        // mints!) to validator 2 and verify all 4 isolated validators finalize.
        let um = asset_id_from_denom("upenumbra");
        let alice = PqSpendKey::from_seed([0xEEu8; 32]);
        let prover = PqTxProver::with_profile(penumbra_pq_pool::SecurityProfile::Qrom128);
        let note = PqNote::new(um, 0, alice.address(0), [9u8; 32]);
        let plan = PqTransactionPlan {
            epoch: 0,
            spends: vec![],
            outputs: vec![note],
            swaps: vec![],
            external_flows: vec![],
        };
        let tmp_pool = PqShieldedPool::new();
        let (tx, _) = prover
            .prove_tx(&plan, &tmp_pool.state_tree, &alice)
            .expect("prove Qrom128 tx");
        let tx_bytes = postcard::to_allocvec(&tx).expect("encode");

        // Also assert that a privileged IbcV1Mint tx is rejected by mainnet_mode PqPoolApp!
        let bad_note = PqNote::new(um, 25_000, alice.address(0), [10u8; 32]);
        let bad_plan = PqTransactionPlan {
            epoch: 0,
            spends: vec![],
            outputs: vec![bad_note],
            swaps: vec![],
            external_flows: vec![ExternalValueFlow::IbcV1Mint {
                channel_id: "channel-0".to_string(),
                packet_seq: 99,
                denom: "upenumbra".to_string(),
                asset_id: um,
                amount: 25_000,
                sender: "osmo1mainnet".to_string(),
            }],
        };
        let (bad_tx, _) = prover
            .prove_tx(&bad_plan, &tmp_pool.state_tree, &alice)
            .expect("prove bad mint tx");
        let mut mainnet_app = PqPoolApp::new(PqShieldedPool::new(), 4);
        assert!(
            mainnet_app
                .deliver_tx(&postcard::to_allocvec(&bad_tx).expect("encode"))
                .is_err(),
            "mainnet_mode PqPoolApp must reject unauthorized public IbcV1Mint"
        );

        let commit = handles[2]
            .submit_tx(tx_bytes)
            .await
            .expect("isolated-secret mainnet P2P finality");
        assert_eq!(commit.height, 1);

        tokio::time::sleep(Duration::from_millis(80)).await;
        let expected_root = handles[0].snapshot().expect("s0").state_root;
        for (i, h) in handles.iter().enumerate() {
            let s = h.snapshot().expect("snap");
            assert_eq!(s.height, 1, "isolated validator {i} height");
            assert_eq!(s.state_root, expected_root, "isolated validator {i} state_root");
        }
    }

    #[test]
    fn test_p2p_request_proposal_txs_blocks_mempool_exfiltration_and_rate_limits() {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let peers = vec![addr, addr, addr, addr];
        let mut peer_outboxes = Vec::new();
        let mut rx_peer2 = None;
        for i in 0..4 {
            let (tx, rx) = mpsc::channel(8);
            if i == 2 {
                rx_peer2 = Some(rx);
            }
            peer_outboxes.push(Some(tx));
        }
        let mut rx_peer2 = rx_peer2.unwrap();
        let node = SimplexValidatorNode::new(0, default_validator_seed(0), 0, EPOCH_UPPER_DEPTH);
        let identities: Vec<ValidatorIdentity> = (0..4)
            .map(|i| {
                SimplexValidatorNode::new(i, default_validator_seed(i), 0, EPOCH_UPPER_DEPTH)
                    .public_identity()
            })
            .collect();
        let app = PqPoolApp::new(PqShieldedPool::new(), 4);
        let snap = Arc::new(RwLock::new(P2pNodeSnapshot {
            validator_index: 0,
            height: 0,
            view: 0,
            epoch: 0,
            slot_ms: 0,
            genesis_unix_ms: 0,
            last_block_time_ms: 0,
            last_block_tx_count: 0,
            nullified_slots: 0,
            mempool_len: 0,
            validators: 4,
            frost_threshold: 3,
            zoda_k: 2,
            zoda_n: 4,
            anchor_root: app.pool.state_tree.root(),
            state_root: app.pool.state_root(),
            qmdb_root: [0u8; 32],
            qmdb_log_bytes: 0,
            last_zoda_root: [0u8; 32],
            note_count: 0,
            active_nullifiers: 0,
            pruned_nullifiers: 0,
            last_notarize_bytes: 0,
            last_finalize_bytes: 0,
            last_block_ms: 0.0,
            pending_withdrawals: Vec::new(),
            last_shard: None,
        }));
        let mut actor = SimplexP2pActor {
            my_index: 0,
            peers,
            peer_outboxes,
            zoda_cfg: ZodaConfig { k: 2, n: 4 },
            compact_proposals: true,
            chain_id_hash: [0x33u8; 32],
            quorum: 3,
            quorum_power: 3,
            slot_ms: 0,
            genesis_unix_ms: 0,
            nullify_timeout_ms: 3000,
            zoda_retain_blocks: 8,
            node,
            identities,
            app,
            qmdb: None,
            wal_path: None,
            height: 0,
            view: 0,
            last_header_digest: [0u8; 32],
            last_zoda_root: [0u8; 32],
            last_block_time_ms: 0,
            last_block_tx_count: 0,
            nullified_slots: 0,
            last_notarize_bytes: 0,
            last_finalize_bytes: 0,
            last_block_ms: 0.0,
            last_shard: None,
            mempool: Vec::new(),
            mempool_seen: HashSet::new(),
            view_tx_pending_since_ms: None,
            proposals: BTreeMap::new(),
            buffered_proposals: BTreeMap::new(),
            pending_compact: BTreeMap::new(),
            recent_txs: VecDeque::new(),
            received_shards: BTreeMap::new(),
            proposal_tx_ids: BTreeMap::new(),
            seen_compact_digest_by_view: BTreeMap::new(),
            pull_limiters: (0..4).map(|_| PeerRateLimiter::new(2, 1024)).collect(),
            notarizes: BTreeMap::new(),
            finalizes: BTreeMap::new(),
            nullifies: BTreeMap::new(),
            notarized_views: BTreeMap::new(),
            finalized_views: BTreeMap::new(),
            nullified_views: BTreeMap::new(),
            proposed_views: BTreeMap::new(),
            tx_waiters: HashMap::new(),
            snapshot: snap,
        };

        let tx_proposed = b"proposed-tx".to_vec();
        let tx_secret = b"unproposed-mempool-tx".to_vec();
        let key_proposed = tx_waiter_key(&tx_proposed);
        let key_secret = tx_waiter_key(&tx_secret);
        actor.enqueue_mempool(tx_proposed.clone());
        actor.enqueue_mempool(tx_secret.clone());

        let hdr_digest = [0x42u8; 32];
        let mut allowed = HashSet::new();
        allowed.insert(key_proposed);
        actor.proposal_tx_ids.insert((0, hdr_digest), allowed);

        // Requesting an unproposed mempool tx MUST NOT serve it.
        actor.handle_net(
            Some(2),
            P2pMessage::RequestProposalTxs {
                view: 0,
                header_digest: hdr_digest,
                tx_ids: vec![key_secret],
            },
        );
        assert!(
            rx_peer2.try_recv().is_err(),
            "unproposed mempool tx must not be exfiltrated via RequestProposalTxs"
        );

        // Requesting the actually proposed tx succeeds once (2nd pull call used).
        actor.handle_net(
            Some(2),
            P2pMessage::RequestProposalTxs {
                view: 0,
                header_digest: hdr_digest,
                tx_ids: vec![key_proposed, key_secret],
            },
        );
        let raw = rx_peer2.try_recv().expect("expected ProposalTxs reply");
        let reply: P2pMessage = postcard::from_bytes(&raw).expect("decode reply");
        match reply {
            P2pMessage::ProposalTxs { tx_blobs, .. } => {
                assert_eq!(tx_blobs, vec![tx_proposed]);
            }
            other => panic!("unexpected reply: {other:?}"),
        }

        // 3rd request within the same second MUST be rate-limited.
        actor.handle_net(
            Some(2),
            P2pMessage::RequestProposalTxs {
                view: 0,
                header_digest: hdr_digest,
                tx_ids: vec![key_proposed],
            },
        );
        assert!(
            rx_peer2.try_recv().is_err(),
            "3rd RequestProposalTxs within window must be rate-limited"
        );
    }

    #[test]
    fn test_p2p_no_pre_da_proposal_tx_ids_and_dedup_compact_proposal() {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let peers = vec![addr, addr, addr, addr];
        let mut peer_outboxes = Vec::new();
        let mut rx_leader = None;
        for i in 0..4 {
            let (tx, rx) = mpsc::channel(8);
            if i == 0 {
                rx_leader = Some(rx);
            }
            peer_outboxes.push(Some(tx));
        }
        let mut rx_leader = rx_leader.unwrap();
        let node = SimplexValidatorNode::new(1, default_validator_seed(1), 0, EPOCH_UPPER_DEPTH);
        let identities: Vec<ValidatorIdentity> = (0..4)
            .map(|i| {
                SimplexValidatorNode::new(i, default_validator_seed(i), 0, EPOCH_UPPER_DEPTH)
                    .public_identity()
            })
            .collect();
        let app = PqPoolApp::new(PqShieldedPool::new(), 4);
        let snap = Arc::new(RwLock::new(P2pNodeSnapshot {
            validator_index: 1,
            height: 0,
            view: 0,
            epoch: 0,
            slot_ms: 0,
            genesis_unix_ms: 0,
            last_block_time_ms: 0,
            last_block_tx_count: 0,
            nullified_slots: 0,
            mempool_len: 0,
            validators: 4,
            frost_threshold: 3,
            zoda_k: 2,
            zoda_n: 4,
            anchor_root: app.pool.state_tree.root(),
            state_root: app.pool.state_root(),
            qmdb_root: [0u8; 32],
            qmdb_log_bytes: 0,
            last_zoda_root: [0u8; 32],
            note_count: 0,
            active_nullifiers: 0,
            pruned_nullifiers: 0,
            last_notarize_bytes: 0,
            last_finalize_bytes: 0,
            last_block_ms: 0.0,
            pending_withdrawals: Vec::new(),
            last_shard: None,
        }));
        let mut actor = SimplexP2pActor {
            my_index: 1,
            peers,
            peer_outboxes,
            zoda_cfg: ZodaConfig { k: 2, n: 4 },
            compact_proposals: true,
            chain_id_hash: [0x44u8; 32],
            quorum: 3,
            quorum_power: 3,
            slot_ms: 0,
            genesis_unix_ms: 0,
            nullify_timeout_ms: 3000,
            zoda_retain_blocks: 8,
            node,
            identities,
            app,
            qmdb: None,
            wal_path: None,
            height: 0,
            view: 0,
            last_header_digest: [0u8; 32],
            last_zoda_root: [0u8; 32],
            last_block_time_ms: 0,
            last_block_tx_count: 0,
            nullified_slots: 0,
            last_notarize_bytes: 0,
            last_finalize_bytes: 0,
            last_block_ms: 0.0,
            last_shard: None,
            mempool: Vec::new(),
            mempool_seen: HashSet::new(),
            view_tx_pending_since_ms: None,
            proposals: BTreeMap::new(),
            buffered_proposals: BTreeMap::new(),
            pending_compact: BTreeMap::new(),
            recent_txs: VecDeque::new(),
            received_shards: BTreeMap::new(),
            proposal_tx_ids: BTreeMap::new(),
            seen_compact_digest_by_view: BTreeMap::new(),
            pull_limiters: (0..4).map(|_| PeerRateLimiter::new(8, 4096)).collect(),
            notarizes: BTreeMap::new(),
            finalizes: BTreeMap::new(),
            nullifies: BTreeMap::new(),
            notarized_views: BTreeMap::new(),
            finalized_views: BTreeMap::new(),
            nullified_views: BTreeMap::new(),
            proposed_views: BTreeMap::new(),
            tx_waiters: HashMap::new(),
            snapshot: snap,
        };

        let tx_a = b"compact-tx-a".to_vec();
        let tx_b = b"compact-tx-b".to_vec();
        let key_a = tx_waiter_key(&tx_a);
        let key_b = tx_waiter_key(&tx_b);
        let da_payload = postcard::to_allocvec(&vec![tx_a]).unwrap();
        let da = encode_block_da(&da_payload, ZodaConfig { k: 2, n: 4 }).unwrap();
        let hdr = SimplexBlockHeader {
            height: 1,
            view: 0,
            parent_hash: [0u8; 32],
            app_state_root: [0u8; 32],
            zoda_root: da.zoda_root,
            da_payload_bytes: da_payload.len() as u64,
            tx_count: 1,
        };

        // First ProposeCompact triggers RequestProposalTxs but MUST NOT insert into proposal_tx_ids pre-DA.
        actor.handle_propose_compact(Some(0), hdr.clone(), vec![key_a], da.shards[1].clone());
        assert!(rx_leader.try_recv().is_ok(), "first compact proposal should request missing tx");
        assert!(
            actor.proposal_tx_ids.is_empty(),
            "proposal_tx_ids must NOT be populated before DA verification"
        );

        // Duplicate or conflicting ProposeCompact for same view MUST be rejected without requesting txs.
        actor.handle_propose_compact(Some(0), hdr.clone(), vec![key_a], da.shards[1].clone());
        assert!(rx_leader.try_recv().is_err(), "duplicate compact proposal must not re-request");
        let mut hdr_conflict = hdr;
        hdr_conflict.app_state_root = [9u8; 32];
        actor.handle_propose_compact(Some(0), hdr_conflict, vec![key_b], da.shards[1].clone());
        assert!(rx_leader.try_recv().is_err(), "conflicting compact proposal must not re-request");

        // ESCROW_VIEW_BIT must be rejected by handle_notarize/finalize/nullify.
        actor.handle_notarize(ESCROW_VIEW_BIT | 0, 0, [0u8; 32], vec![], [0u8; 16], vec![]);
        assert!(actor.notarizes.is_empty());
    }

    #[test]
    fn test_handle_propose_rejects_conflicting_digest_for_same_view() {
        let mut peer_outboxes = Vec::new();
        let mut _rxs = Vec::new();
        for _ in 0..4 {
            let (tx, rx) = mpsc::channel(8);
            peer_outboxes.push(Some(tx));
            _rxs.push(rx);
        }
        let peers: Vec<SocketAddr> = (0..4)
            .map(|i| SocketAddr::from(([127, 0, 0, 1], 19200 + i as u16)))
            .collect();
        let node = SimplexValidatorNode::new(1, default_validator_seed(1), 0, EPOCH_UPPER_DEPTH);
        let identities: Vec<_> = (0..4)
            .map(|i| {
                SimplexValidatorNode::new(i, default_validator_seed(i), 0, EPOCH_UPPER_DEPTH)
                    .public_identity()
            })
            .collect();
        let app = PqPoolApp::new(PqShieldedPool::new(), 4);
        let snap = Arc::new(RwLock::new(P2pNodeSnapshot {
            validator_index: 1,
            height: 0,
            view: 0,
            epoch: 0,
            slot_ms: 0,
            genesis_unix_ms: 0,
            last_block_time_ms: 0,
            last_block_tx_count: 0,
            nullified_slots: 0,
            mempool_len: 0,
            validators: 4,
            frost_threshold: 3,
            zoda_k: 2,
            zoda_n: 4,
            anchor_root: app.pool.state_tree.root(),
            state_root: app.pool.state_root(),
            qmdb_root: [0u8; 32],
            qmdb_log_bytes: 0,
            last_zoda_root: [0u8; 32],
            note_count: 0,
            active_nullifiers: 0,
            pruned_nullifiers: 0,
            last_notarize_bytes: 0,
            last_finalize_bytes: 0,
            last_block_ms: 0.0,
            pending_withdrawals: Vec::new(),
            last_shard: None,
        }));
        let mut actor = SimplexP2pActor {
            my_index: 1,
            peers,
            peer_outboxes,
            zoda_cfg: ZodaConfig { k: 2, n: 4 },
            compact_proposals: true,
            chain_id_hash: [0x55u8; 32],
            quorum: 3,
            quorum_power: 3,
            slot_ms: 0,
            genesis_unix_ms: 0,
            nullify_timeout_ms: 3000,
            zoda_retain_blocks: 8,
            node,
            identities,
            app,
            qmdb: None,
            wal_path: None,
            height: 0,
            view: 0,
            last_header_digest: [0u8; 32],
            last_zoda_root: [0u8; 32],
            last_block_time_ms: 0,
            last_block_tx_count: 0,
            nullified_slots: 0,
            last_notarize_bytes: 0,
            last_finalize_bytes: 0,
            last_block_ms: 0.0,
            last_shard: None,
            mempool: Vec::new(),
            mempool_seen: HashSet::new(),
            view_tx_pending_since_ms: None,
            proposals: BTreeMap::new(),
            buffered_proposals: BTreeMap::new(),
            pending_compact: BTreeMap::new(),
            recent_txs: VecDeque::new(),
            received_shards: BTreeMap::new(),
            proposal_tx_ids: BTreeMap::new(),
            seen_compact_digest_by_view: BTreeMap::new(),
            pull_limiters: (0..4).map(|_| PeerRateLimiter::new(8, 4096)).collect(),
            notarizes: BTreeMap::new(),
            finalizes: BTreeMap::new(),
            nullifies: BTreeMap::new(),
            notarized_views: BTreeMap::new(),
            finalized_views: BTreeMap::new(),
            nullified_views: BTreeMap::new(),
            proposed_views: BTreeMap::new(),
            tx_waiters: HashMap::new(),
            snapshot: snap,
        };

        let tx_a = b"propose-tx-a".to_vec();
        let key_a = tx_waiter_key(&tx_a);
        let da_payload = postcard::to_allocvec(&vec![tx_a.clone()]).unwrap();
        let da = encode_block_da(&da_payload, ZodaConfig { k: 2, n: 4 }).unwrap();
        let hdr_d1 = SimplexBlockHeader {
            height: 1,
            view: 0,
            parent_hash: [0u8; 32],
            app_state_root: [1u8; 32],
            zoda_root: da.zoda_root,
            da_payload_bytes: da_payload.len() as u64,
            tx_count: 1,
        };
        let mut hdr_d2 = hdr_d1.clone();
        hdr_d2.app_state_root = [2u8; 32];
        let d1 = hdr_d1.digest_for_chain(&actor.chain_id_hash);
        let d2 = hdr_d2.digest_for_chain(&actor.chain_id_hash);
        assert_ne!(d1, d2);

        // First ProposeCompact pins D1 for view 0; conflicting Propose(0, D2) must NOT insert D2.
        actor.handle_propose_compact(Some(0), hdr_d1, vec![key_a], da.shards[1].clone());
        actor.handle_propose(Some(0), hdr_d2.clone(), vec![tx_a.clone()], da.shards[1].clone());
        assert!(actor.received_shards.contains_key(&(0, d1)));
        assert!(
            !actor.received_shards.contains_key(&(0, d2)),
            "conflicting Propose(v, D2) after ProposeCompact(v, D1) must not insert D2 shard"
        );

        // Direct Propose(1, D1) followed by conflicting Propose(1, D2) must reject D2 without inserting shard.
        actor.view = 1;
        actor.height = 1;
        let mut hdr_v1_d1 = hdr_d2;
        hdr_v1_d1.view = 1;
        hdr_v1_d1.height = 2;
        hdr_v1_d1.app_state_root = [3u8; 32];
        let mut hdr_v1_d2 = hdr_v1_d1.clone();
        hdr_v1_d2.app_state_root = [4u8; 32];
        let v1_d1 = hdr_v1_d1.digest_for_chain(&actor.chain_id_hash);
        let v1_d2 = hdr_v1_d2.digest_for_chain(&actor.chain_id_hash);
        actor.handle_propose(Some(1), hdr_v1_d1, vec![tx_a.clone()], da.shards[1].clone());
        actor.handle_propose(Some(1), hdr_v1_d2, vec![tx_a], da.shards[1].clone());
        assert_eq!(actor.seen_compact_digest_by_view.get(&1), Some(&v1_d1));
        assert!(actor.received_shards.contains_key(&(1, v1_d1)));
        assert!(
            !actor.received_shards.contains_key(&(1, v1_d2)),
            "conflicting Propose(v, D2) after Propose(v, D1) must not insert D2 shard"
        );
    }
}
