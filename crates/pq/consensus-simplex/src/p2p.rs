//! Real multi-process TCP P2P Commonware-style Simplex BFT + ZODA DA validator networking.
//!
//! Each validator runs an independent `tokio` actor + TCP listener (`P2pNodeConfig`), exchanging
//! length-prefixed `postcard` frames:
//! - `TxGossip`: forwards client transactions to the current view's leader (`view % n`).
//! - `Propose`: leader ZODA-encodes the block (`k-of-n`) and sends each validator `i` its unique
//!   verified ZODA shard `da.shards[i]` + `SimplexBlockHeader` + block tx payload.
//! - `Notarize`: every validator independently verifies its ZODA shard + Ligerito HVZK txs +
//!   staged `app_state_root`, then broadcasts a `368 B` `ligerito-wots` `NotarizeVote`.
//! - `Finalize`: once `>= 2f + 1` valid `NotarizeVote`s arrive, each validator broadcasts a
//!   `144 B` `FinalizeFastVote`; once `>= 2f + 1` valid `FinalizeFastVote`s arrive, every node
//!   deterministically commits the block and exposes its ZODA shard for `k-of-n` reconstruction.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use ligerito_wots::consensus::{
    verify_finalize_fast, verify_notarize_batch, verify_upper_path, FinalizeFastVote, NotarizeVote,
    FINALIZE_FAST_BYTES, NOTARIZE_VOTE_BYTES, VIEWS_PER_SUBTREE,
};
use ligerito_wots::Hash16;
use penumbra_pq_pool::{
    asset_id_from_denom, blake3_hash, Hash32, MerklePath, PendingFrostWithdrawal, PqShieldedPool,
    PqTransaction,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

use crate::simplex::{
    ConsensusApp, CustodyEpochInfo, PqPoolApp, SimplexBlockHeader, SimplexValidatorNode,
    ValidatorIdentity,
};
use crate::zoda::{encode_block_da, verify_shard, ZodaConfig, ZodaShard};

const MAX_P2P_FRAME_BYTES: usize = 32 * 1024 * 1024;
const EPOCH_UPPER_DEPTH: usize = 4; // 16 subtrees * 32 views = 512 views per epoch

/// Length-prefixed TCP P2P Simplex BFT + ZODA wire message.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum P2pMessage {
    /// Forward a raw `PqTransaction` (postcard-encoded) to the current view's leader.
    TxGossip { tx_bytes: Vec<u8> },
    /// Leader proposal delivering peer `i`'s unique ZODA shard + header + block tx payload.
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
}

/// Configuration for one independent multi-process `pd pq-node` validator.
#[derive(Clone, Debug)]
pub struct P2pNodeConfig {
    pub validator_index: usize,
    pub p2p_bind: SocketAddr,
    pub peers: Vec<SocketAddr>,
    pub zoda_k: usize,
    pub blocks_per_epoch: u64,
    /// Optional deterministic validator seed override; defaults to `[0x10 + validator_index; 32]`.
    pub validator_seed: Option<Hash32>,
}

/// Result returned to RPC callers once a submitted transaction finalizes across `>= 2f + 1` peers.
#[derive(Clone, Debug)]
pub struct P2pCommitInfo {
    pub height: u64,
    pub view: u64,
    pub epoch: u64,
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
    pub validators: usize,
    pub frost_threshold: usize,
    pub zoda_k: usize,
    pub zoda_n: usize,
    pub anchor_root: Hash32,
    pub state_root: Hash32,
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

enum ActorCmd {
    Net(P2pMessage),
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
    tx: mpsc::UnboundedSender<ActorCmd>,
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
    tx_hashes: Vec<Hash32>,
    first_output_pos: u64,
    output_count: usize,
    started_at: Instant,
}

fn default_validator_seed(index: usize) -> Hash32 {
    [0x10u8.wrapping_add(index as u8); 32]
}

fn tx_waiter_key(tx_bytes: &[u8]) -> Hash32 {
    blake3_hash(b"penumbra2-p2p-tx-waiter-v1", tx_bytes)
}

async fn write_frame(addr: SocketAddr, payload: Arc<Vec<u8>>) {
    for attempt in 0..5u32 {
        match tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr)).await {
            Ok(Ok(mut stream)) => {
                let len = (payload.len() as u32).to_le_bytes();
                if stream.write_all(&len).await.is_ok()
                    && stream.write_all(&payload).await.is_ok()
                    && stream.flush().await.is_ok()
                {
                    return;
                }
            }
            _ => {}
        }
        tokio::time::sleep(Duration::from_millis(25 * (attempt as u64 + 1))).await;
    }
    tracing::warn!(%addr, "failed to deliver P2P Simplex frame after retries");
}

fn send_msg_async(addr: SocketAddr, msg: &P2pMessage) {
    if let Ok(bytes) = postcard::to_allocvec(msg) {
        let payload = Arc::new(bytes);
        tokio::spawn(async move {
            write_frame(addr, payload).await;
        });
    }
}

fn broadcast_msg_async(peers: &[SocketAddr], my_index: usize, msg: &P2pMessage) {
    if let Ok(bytes) = postcard::to_allocvec(msg) {
        let payload = Arc::new(bytes);
        for (i, &addr) in peers.iter().enumerate() {
            if i == my_index {
                continue;
            }
            let p = payload.clone();
            tokio::spawn(async move {
                write_frame(addr, p).await;
            });
        }
    }
}

/// Spawn one independent TCP P2P Simplex BFT + ZODA validator node.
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

    // Derive deterministic epoch validator identities (matching all peers).
    let mut identities = Vec::with_capacity(n);
    let mut my_node = None;
    for i in 0..n {
        let seed = if i == cfg.validator_index {
            cfg.validator_seed.unwrap_or_else(|| default_validator_seed(i))
        } else {
            default_validator_seed(i)
        };
        let node = SimplexValidatorNode::new(i, seed, 0, EPOCH_UPPER_DEPTH);
        identities.push(node.public_identity());
        if i == cfg.validator_index {
            my_node = Some(node);
        }
    }
    let my_node = my_node.ok_or_else(|| "missing local validator node".to_string())?;
    let custody = CustodyEpochInfo::for_validators(
        0,
        identities.iter().map(|v| v.validator_id).collect(),
    );

    let mut pool = PqShieldedPool::new();
    pool.set_turnstile_cap(asset_id_from_denom("upenumbra"), 100_000_000_000);
    pool.set_turnstile_cap(asset_id_from_denom("pZEC"), 21_000_000_000_000);
    pool.set_turnstile_cap(asset_id_from_denom("pBTC"), 21_000_000_000_000);
    let app = PqPoolApp::new(pool, cfg.blocks_per_epoch);

    let initial_snapshot = P2pNodeSnapshot {
        validator_index: cfg.validator_index,
        height: 0,
        view: 0,
        epoch: 0,
        validators: n,
        frost_threshold: custody.frost_threshold,
        zoda_k: zoda_cfg.k,
        zoda_n: zoda_cfg.n,
        anchor_root: app.pool.state_tree.root(),
        state_root: app.pool.state_root(),
        last_zoda_root: [0u8; 32],
        note_count: 0,
        active_nullifiers: 0,
        pruned_nullifiers: 0,
        last_notarize_bytes: 0,
        last_finalize_bytes: 0,
        last_block_ms: 0.0,
        pending_withdrawals: vec![],
        last_shard: None,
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
        "PQ Simplex P2P validator listening"
    );

    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();

    // Spawn TCP listener task.
    let net_tx = cmd_tx.clone();
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((mut stream, _remote)) => {
                    let tx = net_tx.clone();
                    tokio::spawn(async move {
                        let mut len_buf = [0u8; 4];
                        while stream.read_exact(&mut len_buf).await.is_ok() {
                            let len = u32::from_le_bytes(len_buf) as usize;
                            if len == 0 || len > MAX_P2P_FRAME_BYTES {
                                break;
                            }
                            let mut buf = vec![0u8; len];
                            if stream.read_exact(&mut buf).await.is_err() {
                                break;
                            }
                            if let Ok(msg) = postcard::from_bytes::<P2pMessage>(&buf) {
                                let _ = tx.send(ActorCmd::Net(msg));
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

    let mut actor = SimplexP2pActor {
        my_index: cfg.validator_index,
        peers: cfg.peers,
        zoda_cfg,
        quorum,
        node: my_node,
        identities,
        app,
        height: 0,
        view: 0,
        last_header_digest: [0u8; 32],
        last_zoda_root: [0u8; 32],
        last_notarize_bytes: 0,
        last_finalize_bytes: 0,
        last_block_ms: 0.0,
        last_shard: None,
        proposals: BTreeMap::new(),
        notarizes: BTreeMap::new(),
        finalizes: BTreeMap::new(),
        notarized_views: BTreeMap::new(),
        finalized_views: BTreeMap::new(),
        proposed_views: BTreeMap::new(),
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

struct SimplexP2pActor {
    my_index: usize,
    peers: Vec<SocketAddr>,
    zoda_cfg: ZodaConfig,
    quorum: usize,
    node: SimplexValidatorNode,
    identities: Vec<ValidatorIdentity>,
    app: PqPoolApp,
    height: u64,
    view: u64,
    last_header_digest: Hash32,
    last_zoda_root: Hash32,
    last_notarize_bytes: usize,
    last_finalize_bytes: usize,
    last_block_ms: f64,
    last_shard: Option<ZodaShard>,
    proposals: BTreeMap<u64, StagedProposal>,
    notarizes: BTreeMap<u64, BTreeMap<usize, (Hash32, NotarizeVote)>>,
    finalizes: BTreeMap<u64, BTreeMap<usize, (Hash32, FinalizeFastVote)>>,
    notarized_views: BTreeMap<u64, bool>,
    finalized_views: BTreeMap<u64, bool>,
    proposed_views: BTreeMap<u64, bool>,
    tx_waiters: HashMap<Hash32, Vec<oneshot::Sender<Result<P2pCommitInfo, String>>>>,
    snapshot: Arc<RwLock<P2pNodeSnapshot>>,
}

impl SimplexP2pActor {
    async fn run(&mut self, mut rx: mpsc::UnboundedReceiver<ActorCmd>) {
        while let Some(cmd) = rx.recv().await {
            match cmd {
                ActorCmd::Witness { pos, reply } => {
                    let _ = reply.send(self.app.pool.state_tree.witness(pos));
                }
                ActorCmd::SubmitTx { tx_bytes, reply } => {
                    self.handle_submit_tx(tx_bytes, reply);
                }
                ActorCmd::Net(msg) => {
                    self.handle_net(msg);
                }
            }
        }
    }

    fn current_leader(&self) -> usize {
        (self.view as usize) % self.peers.len()
    }

    fn handle_submit_tx(
        &mut self,
        tx_bytes: Vec<u8>,
        reply: oneshot::Sender<Result<P2pCommitInfo, String>>,
    ) {
        // Quick stateless sanity check before gossiping.
        if postcard::from_bytes::<PqTransaction>(&tx_bytes).is_err() {
            let _ = reply.send(Err("invalid postcard PqTransaction".to_string()));
            return;
        }
        let key = tx_waiter_key(&tx_bytes);
        self.tx_waiters.entry(key).or_default().push(reply);

        let leader = self.current_leader();
        if leader == self.my_index {
            self.lead_proposal(vec![tx_bytes]);
        } else {
            send_msg_async(self.peers[leader], &P2pMessage::TxGossip { tx_bytes });
        }
    }

    fn handle_net(&mut self, msg: P2pMessage) {
        match msg {
            P2pMessage::TxGossip { tx_bytes } => {
                let leader = self.current_leader();
                if leader == self.my_index {
                    self.lead_proposal(vec![tx_bytes]);
                } else {
                    send_msg_async(self.peers[leader], &P2pMessage::TxGossip { tx_bytes });
                }
            }
            P2pMessage::Propose {
                header,
                tx_blobs,
                shard,
            } => {
                self.handle_propose(header, tx_blobs, shard);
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
        }
    }

    fn lead_proposal(&mut self, tx_blobs: Vec<Vec<u8>>) {
        let view = self.view;
        if self.proposed_views.contains_key(&view) {
            return;
        }
        let next_h = self.height + 1;

        // Stage execution on a cloned app to verify txs before proposing.
        let mut staged = self.app.clone();
        if let Err(e) = staged.begin_block(next_h, view) {
            self.fail_txs(&tx_blobs, e);
            return;
        }
        for blob in &tx_blobs {
            if let Err(e) = staged.deliver_tx(blob) {
                self.fail_txs(&tx_blobs, e);
                return;
            }
        }
        if let Err(e) = staged.end_block(next_h) {
            self.fail_txs(&tx_blobs, e);
            return;
        }
        let app_state_root = match staged.commit() {
            Ok(r) => r,
            Err(e) => {
                self.fail_txs(&tx_blobs, e);
                return;
            }
        };

        let da_payload = match postcard::to_allocvec(&tx_blobs) {
            Ok(b) => b,
            Err(e) => {
                self.fail_txs(&tx_blobs, format!("encode da: {e:?}"));
                return;
            }
        };
        let encoded_da = match encode_block_da(&da_payload, self.zoda_cfg) {
            Ok(d) => d,
            Err(e) => {
                self.fail_txs(&tx_blobs, format!("zoda encode: {e}"));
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
            tx_count: tx_blobs.len() as u32,
        };

        self.proposed_views.insert(view, true);

        // Send each peer i its unique ZODA shard i + header + tx payload!
        for (i, &peer_addr) in self.peers.iter().enumerate() {
            if i == self.my_index {
                continue;
            }
            let msg = P2pMessage::Propose {
                header: header.clone(),
                tx_blobs: tx_blobs.clone(),
                shard: encoded_da.shards[i].clone(),
            };
            send_msg_async(peer_addr, &msg);
        }

        // Process our own proposal locally (ZODA-verify our own shard & cast NotarizeVote).
        let my_shard = encoded_da.shards[self.my_index].clone();
        self.handle_propose(header, tx_blobs, my_shard);
    }

    fn fail_txs(&mut self, tx_blobs: &[Vec<u8>], err: String) {
        for blob in tx_blobs {
            let key = tx_waiter_key(blob);
            if let Some(waiters) = self.tx_waiters.remove(&key) {
                for w in waiters {
                    let _ = w.send(Err(err.clone()));
                }
            }
        }
    }

    fn handle_propose(
        &mut self,
        header: SimplexBlockHeader,
        tx_blobs: Vec<Vec<u8>>,
        shard: ZodaShard,
    ) {
        if header.view != self.view || header.height != self.height + 1 {
            return;
        }
        if header.parent_hash != self.last_header_digest {
            tracing::warn!(
                validator = self.my_index,
                view = header.view,
                "ignoring proposal with mismatched parent_hash"
            );
            return;
        }
        if self.proposals.contains_key(&header.view) {
            return;
        }

        let t0 = Instant::now();

        // 1. ZODA-gated verification: verify OUR unique shard against header.zoda_root FIRST!
        if shard.index != self.my_index || !verify_shard(&header.zoda_root, &shard) {
            tracing::warn!(
                validator = self.my_index,
                view = header.view,
                "rejecting proposal: invalid ZODA DA shard"
            );
            return;
        }

        // 2. Verify payload matches ZODA commitment.
        let Ok(da_payload) = postcard::to_allocvec(&tx_blobs) else {
            return;
        };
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

        // 3. Deterministically stage & verify all Ligerito HVZK + WOTS+C transactions!
        let first_output_pos = self.app.pool.state_tree.len();
        let mut output_count = 0usize;
        let mut tx_hashes = Vec::with_capacity(tx_blobs.len());
        let mut staged = self.app.clone();
        if staged.begin_block(header.height, header.view).is_err() {
            return;
        }
        for blob in &tx_blobs {
            if let Ok(tx) = postcard::from_bytes::<PqTransaction>(blob) {
                output_count += tx.body.output_commitments.len();
            }
            if staged.deliver_tx(blob).is_err() {
                tracing::warn!(
                    validator = self.my_index,
                    view = header.view,
                    "rejecting proposal: transaction verification failed"
                );
                return;
            }
            tx_hashes.push(tx_waiter_key(blob));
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

        // 4. Sign 368 B PQ WOTS+C NotarizeVote!
        let vote = match self.node.verify_da_and_notarize(&header, &shard) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(validator = self.my_index, "notarize failed: {e}");
                return;
            }
        };
        let header_digest = header.digest();
        let base_view = (header.view / VIEWS_PER_SUBTREE as u64) * VIEWS_PER_SUBTREE as u64;
        let my_id = self.node.public_identity();
        if self.identities[self.my_index].cached_base_view != base_view {
            self.identities[self.my_index].cached_base_view = my_id.cached_base_view;
            self.identities[self.my_index].cached_subtree_root = my_id.cached_subtree_root;
        }
        let subtree_root = my_id.cached_subtree_root;
        let upper_path = self.node.upper_path_for_view(header.view);

        self.proposals.insert(
            header.view,
            StagedProposal {
                header: header.clone(),
                header_digest,
                staged_app: staged,
                my_shard: shard,
                tx_hashes,
                first_output_pos,
                output_count,
                started_at: t0,
            },
        );
        self.notarized_views.insert(header.view, true);
        self.notarizes
            .entry(header.view)
            .or_default()
            .insert(self.my_index, (header_digest, vote));

        broadcast_msg_async(
            &self.peers,
            self.my_index,
            &P2pMessage::Notarize {
                view: header.view,
                validator_index: self.my_index,
                header_digest,
                vote_bytes: vote.to_bytes().to_vec(),
                subtree_root,
                upper_path,
            },
        );

        self.try_advance_view(header.view);
    }

    fn handle_notarize(
        &mut self,
        view: u64,
        validator_index: usize,
        header_digest: Hash32,
        vote_bytes: Vec<u8>,
        subtree_root: Hash16,
        upper_path: Vec<Hash16>,
    ) {
        if view < self.view || validator_index >= self.identities.len() {
            return;
        }
        let Ok(arr): Result<[u8; NOTARIZE_VOTE_BYTES], _> = vote_bytes.try_into() else {
            return;
        };
        let vote = NotarizeVote::from_bytes(&arr);
        let base_view = (view / VIEWS_PER_SUBTREE as u64) * VIEWS_PER_SUBTREE as u64;
        let subtree_idx = view / VIEWS_PER_SUBTREE as u64;

        // Refresh cached subtree_root if peer crossed a 32-view boundary, anchored in epoch_root!
        let peer_id = &mut self.identities[validator_index];
        if peer_id.cached_base_view != base_view {
            if !verify_upper_path(
                &peer_id.validator_id,
                subtree_idx,
                &subtree_root,
                &upper_path,
                &peer_id.epoch_root,
            ) {
                tracing::warn!(
                    validator = self.my_index,
                    from = validator_index,
                    view,
                    "rejecting Notarize: invalid upper subtree Merkle path"
                );
                return;
            }
            peer_id.cached_base_view = base_view;
            peer_id.cached_subtree_root = subtree_root;
        }

        // Verify 368 B WOTS+C NotarizeVote!
        let v = &self.identities[validator_index];
        let items = [(&v.validator_id, &vote, &v.cached_subtree_root)];
        if !verify_notarize_batch(base_view, view, &header_digest, &items) {
            tracing::warn!(
                validator = self.my_index,
                from = validator_index,
                view,
                "rejecting invalid PQ NotarizeVote"
            );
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
        header_digest: Hash32,
        vote_bytes: Vec<u8>,
    ) {
        if view < self.view || validator_index >= self.identities.len() {
            return;
        }
        let Ok(arr): Result<[u8; FINALIZE_FAST_BYTES], _> = vote_bytes.try_into() else {
            return;
        };
        let fvote = FinalizeFastVote::from_bytes(&arr);
        let base_view = (view / VIEWS_PER_SUBTREE as u64) * VIEWS_PER_SUBTREE as u64;
        let v = &self.identities[validator_index];
        if v.cached_base_view != base_view {
            // Wait until Notarize updates cached_subtree_root if needed; ignore stale base_view.
            return;
        }
        if !verify_finalize_fast(&v.validator_id, base_view, view, &fvote, &v.cached_subtree_root) {
            tracing::warn!(
                validator = self.my_index,
                from = validator_index,
                view,
                "rejecting invalid 144 B PQ FinalizeFastVote"
            );
            return;
        }

        self.finalizes
            .entry(view)
            .or_default()
            .insert(validator_index, (header_digest, fvote));

        self.try_advance_view(view);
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

        // Phase 1: Check >= 2f+1 matching NotarizeVotes -> cast 144 B FinalizeFastVote!
        let notarize_count = self
            .notarizes
            .get(&view)
            .map(|m| m.values().filter(|(d, _)| *d == header_digest).count())
            .unwrap_or(0);
        if notarize_count >= self.quorum && !self.finalized_views.contains_key(&view) {
            let (fast, _full) = self.node.sign_finalize_fast(&header);
            self.finalized_views.insert(view, true);
            self.finalizes
                .entry(view)
                .or_default()
                .insert(self.my_index, (header_digest, fast));
            broadcast_msg_async(
                &self.peers,
                self.my_index,
                &P2pMessage::Finalize {
                    view,
                    validator_index: self.my_index,
                    header_digest,
                    vote_bytes: fast.to_bytes().to_vec(),
                },
            );
        }

        // Phase 2: Check >= 2f+1 matching FinalizeFastVotes -> atomic COMMIT!
        let finalize_count = self
            .finalizes
            .get(&view)
            .map(|m| m.values().filter(|(d, _)| *d == header_digest).count())
            .unwrap_or(0);
        if finalize_count >= self.quorum {
            if let Some(staged) = self.proposals.remove(&view) {
                let block_ms = staged.started_at.elapsed().as_secs_f64() * 1000.0;
                self.app = staged.staged_app;
                self.height = staged.header.height;
                self.view += 1;
                self.last_header_digest = staged.header_digest;
                self.last_zoda_root = staged.header.zoda_root;
                self.last_notarize_bytes = notarize_count * NOTARIZE_VOTE_BYTES;
                self.last_finalize_bytes = finalize_count * FINALIZE_FAST_BYTES;
                self.last_block_ms = block_ms;
                self.last_shard = Some(staged.my_shard);

                // Prune older views.
                self.notarizes.retain(|&v, _| v >= self.view);
                self.finalizes.retain(|&v, _| v >= self.view);
                self.notarized_views.retain(|&v, _| v >= self.view);
                self.finalized_views.retain(|&v, _| v >= self.view);
                self.proposed_views.retain(|&v, _| v >= self.view);

                let commit_info = P2pCommitInfo {
                    height: self.height,
                    view,
                    epoch: self.app.pool.nullifiers.current_epoch,
                    first_output_pos: staged.first_output_pos,
                    output_count: staged.output_count,
                    block_ms,
                    zoda_root: self.last_zoda_root,
                    notarize_bytes: self.last_notarize_bytes,
                    finalize_bytes: self.last_finalize_bytes,
                };

                // Refresh lock-free RPC snapshot.
                if let Ok(mut snap) = self.snapshot.write() {
                    snap.height = self.height;
                    snap.view = self.view;
                    snap.epoch = self.app.pool.nullifiers.current_epoch;
                    snap.anchor_root = self.app.pool.state_tree.root();
                    snap.state_root = self.app.pool.state_root();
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

                tracing::info!(
                    validator = self.my_index,
                    height = self.height,
                    view,
                    epoch = self.app.pool.nullifiers.current_epoch,
                    notarizes = notarize_count,
                    finalizes = finalize_count,
                    block_ms,
                    "committed PQ Simplex + ZODA block over TCP P2P"
                );

                // Resolve all RPC waiters for committed txs.
                for tx_key in staged.tx_hashes {
                    if let Some(waiters) = self.tx_waiters.remove(&tx_key) {
                        for w in waiters {
                            let _ = w.send(Ok(commit_info.clone()));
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
        // Reserve 7 free loopback ports via ephemeral bind then drop, or pick high test ports.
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
                validator_seed: None,
            })
            .await
            .expect("spawn p2p node");
            handles.push(h);
        }

        // Build a real penumbra-2 PoolMigrate transaction and submit to FOLLOWER node #3!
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
            external_flows: vec![ExternalValueFlow::PoolMigrateIn {
                asset_id: um,
                amount: 50_000,
                penumbra1_nullifier: [0x55u8; 32],
            }],
        };
        let tmp_pool = PqShieldedPool::new();
        assert_eq!(tmp_pool.state_tree.root(), snap0.anchor_root);
        let (tx, _) = prover
            .prove_tx(&plan, &tmp_pool.state_tree, &alice)
            .expect("prove");
        let tx_bytes = postcard::to_allocvec(&tx).expect("encode");

        // Submit to follower #3 -> gossips to leader #0 -> ZODA 3-of-7 Propose -> 7x Notarize -> 7x Finalize!
        let commit = handles[3]
            .submit_tx(tx_bytes.clone())
            .await
            .expect("P2P Simplex finality");
        assert_eq!(commit.height, 1);
        assert_eq!(commit.view, 0);

        // Give all 7 peers a moment to finish writing their snapshots and verify identical state_root!
        tokio::time::sleep(Duration::from_millis(100)).await;
        let expected_state_root = handles[0].snapshot().expect("snap0").state_root;
        let expected_zoda_root = handles[0].snapshot().expect("snap0").last_zoda_root;
        for (i, h) in handles.iter().enumerate() {
            let s = h.snapshot().expect("snap");
            assert_eq!(s.height, 1, "validator {i} height");
            assert_eq!(s.state_root, expected_state_root, "validator {i} state_root");
            assert_eq!(s.last_zoda_root, expected_zoda_root, "validator {i} zoda_root");
        }

        // Pull ONLY 3 non-consecutive ZODA shards from 3 DIFFERENT validator nodes (1, 4, 6)
        // and reconstruct 100% of the block tx payload!
        let subset = vec![
            handles[1].snapshot().expect("s1").last_shard.expect("sh1"),
            handles[4].snapshot().expect("s4").last_shard.expect("sh4"),
            handles[6].snapshot().expect("s6").last_shard.expect("sh6"),
        ];
        let recovered = reconstruct_and_verify(&expected_zoda_root, &subset).expect("zoda recover");
        let recovered_txs: Vec<Vec<u8>> = postcard::from_bytes(&recovered).expect("decode txs");
        assert_eq!(recovered_txs, vec![tx_bytes]);
    }
}
