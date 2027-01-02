//! In-process Commonware-style Simplex BFT + `ligerito-wots` PQ Consensus Engine + ZODA DA gating.
//!
//! Replaces Go CometBFT + `tower-abci` with a single-binary Rust driver over `ConsensusApp`,
//! using the `commonwarexyz/monorepo#6022` 2-level per-view Merkle WOTS+C consensus votes
//! (`NotarizeVote` = 368 B, `FinalizeFastVote` = 144 B, `NullifyVote` = 144 B, `Fault` = 144 B).

use std::time::Instant;

use ligerito_wots::consensus::{
    EpochRegistration, EpochSigner, EpochTree, FinalizeFastVote, FinalizeFullVote, NotarizeVote,
    NullifyFinalizeFault, NullifyVote, verify_finalize_fast, verify_notarize_batch, verify_nullify,
    verify_nullify_finalize_fault, VIEWS_PER_SUBTREE,
};
use ligerito_wots::Hash16;
use penumbra_pq_pool::pool::TxApplyPolicy;
use penumbra_pq_pool::{blake3_hash, Hash32, PqShieldedPool, PqTransaction};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::escrow::ESCROW_VIEW_BIT;
use crate::zoda::{
    encode_block_da, verify_shard_for_config, ZodaConfig, ZodaEncodedBlock, ZodaError, ZodaShard,
};

#[derive(Debug, Error)]
pub enum ConsensusError {
    #[error("ZODA DA error: {0}")]
    Zoda(#[from] ZodaError),
    #[error("validator #{0} failed ZODA shard verification before notarizing")]
    InvalidZodaShard(usize),
    #[error("invalid consensus view {0}: ESCROW_VIEW_BIT is reserved for escrow verdicts")]
    ReservedEscrowView(u64),
    #[error("insufficient quorum: need {needed}, got {got}")]
    InsufficientQuorum { needed: usize, got: usize },
    #[error("invalid PQ WOTS+C notarization quorum")]
    InvalidNotarizationQuorum,
    #[error("invalid PQ WOTS+C finalization vote from validator #{0}")]
    InvalidFinalizationVote(usize),
    #[error("application execution error: {0}")]
    AppError(String),
}

/// Application trait replacing CometBFT ABCI (`crates/core/app/src/server/consensus.rs`).
pub trait ConsensusApp {
    fn begin_block(&mut self, height: u64, view: u64) -> Result<(), String>;
    fn deliver_tx(&mut self, tx_bytes: &[u8]) -> Result<(), String>;
    fn end_block(&mut self, height: u64) -> Result<(), String>;
    fn commit(&mut self) -> Result<Hash32, String>;
}

fn default_mainnet_policy() -> TxApplyPolicy {
    TxApplyPolicy::mainnet()
}

/// In-process adapter connecting `penumbra-pq-pool` (`penumbra-2`) directly to Simplex BFT.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PqPoolApp {
    pub pool: PqShieldedPool,
    pub blocks_per_epoch: u64,
    pub last_pruned_epoch_nfs: u64,
    #[serde(skip, default = "default_mainnet_policy")]
    pub policy: TxApplyPolicy,
}

impl PqPoolApp {
    /// Construct a `PqPoolApp` defaulting to fail-closed [`TxApplyPolicy::mainnet()`].
    pub fn new(pool: PqShieldedPool, blocks_per_epoch: u64) -> Self {
        Self::with_policy(pool, blocks_per_epoch, TxApplyPolicy::mainnet())
    }

    /// Construct a `PqPoolApp` with an explicit transaction admission policy.
    pub fn with_policy(
        pool: PqShieldedPool,
        blocks_per_epoch: u64,
        policy: TxApplyPolicy,
    ) -> Self {
        Self {
            pool,
            blocks_per_epoch: blocks_per_epoch.max(1),
            last_pruned_epoch_nfs: 0,
            policy,
        }
    }
}

impl ConsensusApp for PqPoolApp {
    fn begin_block(&mut self, _height: u64, _view: u64) -> Result<(), String> {
        Ok(())
    }

    fn deliver_tx(&mut self, tx_bytes: &[u8]) -> Result<(), String> {
        let tx: PqTransaction = penumbra_pq_pool::postcard_from_bytes_exact(tx_bytes)
            .map_err(|e| format!("decode tx: {e:?}"))?;
        self.pool
            .apply_tx_with_policy(&tx, self.policy)
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    fn end_block(&mut self, height: u64) -> Result<(), String> {
        if height > 0 && height % self.blocks_per_epoch == 0 {
            let (_ep, _root, pruned, _da) = self.pool.advance_epoch();
            self.last_pruned_epoch_nfs = pruned;
        }
        Ok(())
    }

    fn commit(&mut self) -> Result<Hash32, String> {
        Ok(self.pool.state_root())
    }
}

/// Deterministic validator-set FROST custody epoch parameters derived from finalized Simplex state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyEpochInfo {
    pub epoch: u64,
    pub validator_count: usize,
    /// FROST signing threshold (`5-of-7` at n=7, `6-of-11` at n=11, generally `2f + 1`).
    pub frost_threshold: usize,
    pub validator_ids: Vec<Hash16>,
}

impl CustodyEpochInfo {
    pub fn for_validators(epoch: u64, validator_ids: Vec<Hash16>) -> Self {
        let n = validator_ids.len();
        let frost_threshold = match n {
            11 => 6, // Matches docs/design/validator-custody-bridge.md §2
            _ => (2 * n) / 3 + 1, // BFT 2f + 1 quorum (5-of-7 at n=7)
        };
        Self {
            epoch,
            validator_count: n,
            frost_threshold,
            validator_ids,
        }
    }
}

/// Compact Simplex block header (ephemeral user proofs live in ZODA DA, NOT permanently here!).
///
/// ## Wire compatibility invariant
/// Fields MUST NOT be added, removed, or reordered (`penumbra2-simplex-header-v1` postcard
/// layout is mirrored field-for-field by `#![no_std]` `penumbra-pq-bridge-verifier::SimplexHeader`).
///
/// ## Dual semantics of `app_state_root`
/// - **`p2p.rs` (`PqPoolApp`):** Post-execution state root of block `height` (execution runs
///   synchronously before proposing/signing the header).
/// - **`replicated.rs` (`pd simplex-start`):** Pre-execution `prev_app_hash` (the committed state
///   root after block `height - 1`), because Penumbra v1 + `penumbra-2` PQ execution runs
///   post-finality. Block `height`'s `post_app_hash` is returned via
///   [`crate::replicated::ReplicatedFinalizedBlock::commit_ack`] and committed inside block
///   `height + 1`'s header (`header.app_state_root`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimplexBlockHeader {
    pub height: u64,
    pub view: u64,
    pub parent_hash: Hash32,
    /// State root commitment with mode-dependent timing:
    /// - In `p2p.rs` (`PqPoolApp`): **post-execution** state root of block `height`.
    /// - In `replicated.rs` (`pd simplex-start`): **pre-execution** `prev_app_hash` (root after
    ///   block `height - 1`), because v1+v2 execution runs post-finality; block `height`'s
    ///   `post_app_hash` is delivered on `commit_ack` and committed in block `height + 1`'s header.
    pub app_state_root: Hash32,
    pub zoda_root: Hash32,
    pub da_payload_bytes: u64,
    pub tx_count: u32,
}

impl SimplexBlockHeader {
    pub fn digest(&self) -> Hash32 {
        let bytes = postcard::to_allocvec(self).expect("serialize block header");
        blake3_hash(b"penumbra2-simplex-header-v1", &bytes)
    }

    /// Chain-ID-bound header digest to prevent cross-chain header/vote replay (`P2-06`).
    pub fn digest_for_chain(&self, chain_id_hash: &Hash32) -> Hash32 {
        let bytes = postcard::to_allocvec(self).expect("serialize block header");
        let mut pre = Vec::with_capacity(32 + bytes.len());
        pre.extend_from_slice(chain_id_hash);
        pre.extend_from_slice(&bytes);
        blake3_hash(b"penumbra2-simplex-header-chain-v2", &pre)
    }
}

/// Public registry entry for one PQ validator in an epoch (`EpochRegistration` + bonded voting power).
#[derive(Clone, Debug)]
pub struct ValidatorIdentity {
    pub index: usize,
    pub validator_id: Hash16,
    pub epoch_root: Hash16,
    pub registration: EpochRegistration,
    /// Exact bonded voting power from Penumbra staking (defaults to `1` for equal-weight devnets).
    pub voting_power: u64,
}

impl ValidatorIdentity {
    pub fn with_voting_power(mut self, voting_power: u64) -> Self {
        self.voting_power = voting_power;
        self
    }

    pub fn inert(index: usize, voting_power: u64) -> Self {
        Self {
            index,
            validator_id: [0u8; 16],
            epoch_root: [0u8; 16],
            registration: EpochRegistration {
                validator_id: [0u8; 16],
                base_view: u64::MAX,
                upper_depth: 0,
                root: [0u8; 16],
            },
            voting_power,
        }
    }

    /// Construct a peer's public `ValidatorIdentity` purely from published genesis/epoch fields
    /// (zero private seed material required or held in memory).
    pub fn from_public_parts(
        index: usize,
        validator_id: Hash16,
        epoch_root: Hash16,
        base_view: u64,
        upper_depth: u8,
        voting_power: u64,
    ) -> Self {
        Self {
            index,
            validator_id,
            epoch_root,
            registration: EpochRegistration {
                validator_id,
                base_view,
                upper_depth,
                root: epoch_root,
            },
            voting_power,
        }
    }
}

/// Local signing state of one PQ Simplex validator (never shared).
pub struct SimplexValidatorNode {
    pub index: usize,
    pub validator_id: Hash16,
    pub signer: EpochSigner,
}

impl SimplexValidatorNode {
    pub fn new(index: usize, seed: Hash32, epoch_base_view: u64, upper_depth: usize) -> Self {
        let mut validator_id = [0u8; 16];
        let h = blake3_hash(b"penumbra2-validator-id", &seed);
        validator_id.copy_from_slice(&h[..16]);
        let epoch_tree = EpochTree::build_sequential(seed, validator_id, epoch_base_view, upper_depth);
        let signer = EpochSigner::new(seed, epoch_tree);
        Self {
            index,
            validator_id,
            signer,
        }
    }

    pub fn epoch_tree(&self) -> &EpochTree {
        self.signer.tree()
    }

    pub fn public_identity(&self) -> ValidatorIdentity {
        let reg = self.signer.registration();
        ValidatorIdentity {
            index: self.index,
            validator_id: self.validator_id,
            epoch_root: reg.root,
            registration: reg,
            voting_power: 1,
        }
    }

    /// Sign an arbitrary 32-byte digest at `view` using this validator's PQ WOTS+C epoch tree.
    pub fn sign_notarize_digest(&mut self, view: u64, digest: &[u8]) -> NotarizeVote {
        self.signer.sign_notarize(view, digest)
    }

    /// ZODA-gated Notarize: verifies this validator's ZODA shard against `header.zoda_root`
    /// and the validator set's `(k, n)` configuration BEFORE signing a stateless PQ `NotarizeVote`
    /// bound to `chain_id_hash`.
    pub fn verify_da_and_notarize(
        &mut self,
        header: &SimplexBlockHeader,
        my_shard: &ZodaShard,
        expected_cfg: ZodaConfig,
        chain_id_hash: &Hash32,
    ) -> Result<NotarizeVote, ConsensusError> {
        if header.view >= ESCROW_VIEW_BIT {
            return Err(ConsensusError::ReservedEscrowView(header.view));
        }
        if my_shard.index != self.index
            || my_shard.original_len as u64 != header.da_payload_bytes
            || !verify_shard_for_config(&header.zoda_root, my_shard, expected_cfg)
        {
            return Err(ConsensusError::InvalidZodaShard(self.index));
        }
        let digest = header.digest_for_chain(chain_id_hash);
        Ok(self.signer.sign_notarize(header.view, &digest))
    }

    /// Sign a stateless PQ `NotarizeVote` for a header whose ZODA shard has already been verified
    /// by the caller via `verify_shard_for_config(&header.zoda_root, shard, expected_cfg)` (avoids
    /// running the 4 Fiat-Shamir RS consistency checks twice on the hot proposal path).
    pub fn sign_notarize_verified_header(
        &mut self,
        header: &SimplexBlockHeader,
        chain_id_hash: &Hash32,
    ) -> NotarizeVote {
        assert!(
            header.view < ESCROW_VIEW_BIT,
            "ESCROW_VIEW_BIT is reserved for escrow dispute verdicts"
        );
        let digest = header.digest_for_chain(chain_id_hash);
        self.signer.sign_notarize(header.view, &digest)
    }

    /// Fast preimage-reveal Finalize vote for an explicit precomputed digest (e.g., bridge v1 interop tests).
    pub fn sign_finalize_digest(
        &mut self,
        view: u64,
        digest: &Hash32,
    ) -> (FinalizeFastVote, FinalizeFullVote) {
        let full = self.signer.sign_finalize(view, digest);
        let nullify_for_pk = self.signer.sign_nullify(view);
        let fast = full.to_fast(nullify_for_pk.k_fin);
        (fast, full)
    }

    /// Fast preimage-reveal Finalize vote (after observing 2f+1 notarizations) bound to `chain_id_hash`.
    pub fn sign_finalize_fast(
        &mut self,
        header: &SimplexBlockHeader,
        chain_id_hash: &Hash32,
    ) -> (FinalizeFastVote, FinalizeFullVote) {
        assert!(
            header.view < ESCROW_VIEW_BIT,
            "ESCROW_VIEW_BIT is reserved for escrow dispute verdicts"
        );
        let digest = header.digest_for_chain(chain_id_hash);
        let full = self.signer.sign_finalize(header.view, &digest);
        let nullify_for_pk = self.signer.sign_nullify(header.view);
        let fast = full.to_fast(nullify_for_pk.k_fin);
        (fast, full)
    }

    /// Preimage-reveal Nullify vote (on view timeout).
    pub fn sign_nullify(&mut self, view: u64) -> NullifyVote {
        self.signer.sign_nullify(view)
    }

    pub fn upper_path_for_view(&self, view: u64) -> Vec<Hash16> {
        let local_sub =
            (view.saturating_sub(self.signer.tree().epoch_base_view) / VIEWS_PER_SUBTREE as u64) as usize;
        self.signer.tree().upper_path(local_sub)
    }
}

/// Verified PQ Finality Certificate for one Simplex block (`>= 2f+1` notarizations + finalizations).
#[derive(Clone, Debug)]
pub struct SimplexFinalityCert {
    pub header: SimplexBlockHeader,
    pub notarizations: Vec<(usize, NotarizeVote)>,
    pub finalizations: Vec<(usize, FinalizeFastVote)>,
    pub notarize_verify_ms: f64,
    pub finalize_verify_ms: f64,
}

impl SimplexFinalityCert {
    pub fn notarize_wire_bytes(&self) -> usize {
        self.notarizations.iter().map(|(_, v)| v.to_bytes().len()).sum()
    }
    pub fn finalize_wire_bytes(&self) -> usize {
        self.finalizations.iter().map(|(_, v)| v.to_bytes().len()).sum()
    }
}

/// Verify a `SimplexFinalityCert` against the epoch validator registry using 16-way AVX-512 / NEON batching.
///
/// Enforces:
/// - Unique, in-bounds validator indices in both `notarizations` and `finalizations` (blocks vote stuffing).
/// - Strict `> 2/3` stake-weighted voting power quorum (reduces identically to `(2*n)/3 + 1` on equal-weight sets).
/// - Stateless `EpochRegistration` verification against each validator's registered epoch root.
pub fn verify_finality_cert(
    cert: &SimplexFinalityCert,
    validators: &[ValidatorIdentity],
    chain_id_hash: &Hash32,
) -> Result<(f64, f64), ConsensusError> {
    let view = cert.header.view;
    if view >= ESCROW_VIEW_BIT {
        return Err(ConsensusError::ReservedEscrowView(view));
    }
    let n = validators.len();
    let total_power: u128 = validators.iter().map(|v| v.voting_power as u128).sum();
    if n == 0 || total_power == 0 {
        return Err(ConsensusError::InsufficientQuorum { needed: 1, got: 0 });
    }
    let quorum_power: u128 = (total_power * 2) / 3 + 1;

    // 1. Validate uniqueness, bounds, epoch containment, and >2/3 stake quorum for NotarizeVotes
    let mut seen_not = std::collections::HashSet::with_capacity(cert.notarizations.len());
    let mut not_power: u128 = 0;
    for &(idx, _) in &cert.notarizations {
        if idx >= n || !seen_not.insert(idx) || !validators[idx].registration.contains(view) {
            return Err(ConsensusError::InvalidNotarizationQuorum);
        }
        not_power += validators[idx].voting_power as u128;
    }
    if not_power < quorum_power {
        return Err(ConsensusError::InsufficientQuorum {
            needed: quorum_power.min(usize::MAX as u128) as usize,
            got: not_power.min(usize::MAX as u128) as usize,
        });
    }

    // 2. Validate uniqueness, bounds, epoch containment, and >2/3 stake quorum for FinalizeFastVotes
    let mut seen_fin = std::collections::HashSet::with_capacity(cert.finalizations.len());
    let mut fin_power: u128 = 0;
    for &(idx, _) in &cert.finalizations {
        if idx >= n || !seen_fin.insert(idx) || !validators[idx].registration.contains(view) {
            return Err(ConsensusError::InvalidFinalizationVote(idx));
        }
        fin_power += validators[idx].voting_power as u128;
    }
    if fin_power < quorum_power {
        return Err(ConsensusError::InsufficientQuorum {
            needed: quorum_power.min(usize::MAX as u128) as usize,
            got: fin_power.min(usize::MAX as u128) as usize,
        });
    }

    let digest = cert.header.digest_for_chain(chain_id_hash);

    // 3. Batch-verify all NotarizeVotes (SIMD 16-way AVX-512 / 8-way AVX2 / 4-way NEON!)
    let t_not = Instant::now();
    let items: Vec<(&EpochRegistration, &NotarizeVote)> = cert
        .notarizations
        .iter()
        .map(|(idx, vote)| (&validators[*idx].registration, vote))
        .collect();
    if !verify_notarize_batch(view, &digest, &items) {
        return Err(ConsensusError::InvalidNotarizationQuorum);
    }
    let not_ms = t_not.elapsed().as_secs_f64() * 1000.0;

    // 4. Verify all FinalizeFastVotes (pure preimage + Merkle path check!)
    let t_fin = Instant::now();
    for (idx, fvote) in &cert.finalizations {
        if !verify_finalize_fast(&validators[*idx].registration, view, fvote) {
            return Err(ConsensusError::InvalidFinalizationVote(*idx));
        }
    }
    let fin_ms = t_fin.elapsed().as_secs_f64() * 1000.0;
    Ok((not_ms, fin_ms))
}

/// Construct a slashable equivocation proof if a Byzantine validator emitted BOTH
/// `NullifyVote` and `FinalizeFastVote` for the same view!
pub fn detect_equivocation(
    validator: &ValidatorIdentity,
    view: u64,
    nullify: &NullifyVote,
    finalize: &FinalizeFastVote,
) -> Option<NullifyFinalizeFault> {
    if !verify_nullify(&validator.registration, view, nullify)
        || !verify_finalize_fast(&validator.registration, view, finalize)
    {
        return None;
    }
    let fault = NullifyFinalizeFault {
        secret_n: nullify.secret_n,
        secret_f: finalize.secret_f,
        k_fin: finalize.k_fin,
        path: finalize.path.clone(),
    };
    verify_nullify_finalize_fault(&validator.registration, view, &fault).then_some(fault)
}

/// Complete single-view Simplex block round (propose -> ZODA encode -> execute -> ZODA-gated
/// Notarize -> Finalize) driving any `ConsensusApp` in-process using legacy v1 `header.digest()`
/// solely for `#![no_std]` `penumbra-pq-bridge-verifier` v1 wire compatibility.
/// New callers MUST prefer [`run_simplex_block_round_for_chain`].
pub fn run_simplex_block_round<A: ConsensusApp>(
    app: &mut A,
    nodes: &mut [SimplexValidatorNode],
    identities: &[ValidatorIdentity],
    height: u64,
    view: u64,
    parent_hash: Hash32,
    tx_blobs: &[Vec<u8>],
    zoda_cfg: ZodaConfig,
) -> Result<(SimplexFinalityCert, ZodaEncodedBlock), ConsensusError> {
    if view >= ESCROW_VIEW_BIT {
        return Err(ConsensusError::ReservedEscrowView(view));
    }
    // 1. Execute block against ConsensusApp in-process (zero ABCI socket overhead!)
    app.begin_block(height, view).map_err(ConsensusError::AppError)?;
    for blob in tx_blobs {
        app.deliver_tx(blob).map_err(ConsensusError::AppError)?;
    }
    app.end_block(height).map_err(ConsensusError::AppError)?;
    let app_state_root = app.commit().map_err(ConsensusError::AppError)?;

    // 2. ZODA-encode ephemeral DA payload (transactions + user Ligerito proofs)
    let da_payload = postcard::to_allocvec(tx_blobs)
        .map_err(|e| ConsensusError::AppError(format!("serialize da: {e:?}")))?;
    let encoded_da = encode_block_da(&da_payload, zoda_cfg)?;

    let header = SimplexBlockHeader {
        height,
        view,
        parent_hash,
        app_state_root,
        zoda_root: encoded_da.zoda_root,
        da_payload_bytes: da_payload.len() as u64,
        tx_count: tx_blobs.len() as u32,
    };

    // 3. Every validator verifies its ZODA shard BEFORE casting a PQ NotarizeVote!
    if nodes.len() != identities.len() || nodes.len() > encoded_da.shards.len() {
        return Err(ConsensusError::AppError(format!(
            "validator/shard count mismatch: nodes={}, identities={}, shards={}",
            nodes.len(),
            identities.len(),
            encoded_da.shards.len()
        )));
    }
    let digest = header.digest();
    let mut notarizations = Vec::with_capacity(nodes.len());
    for (i, node) in nodes.iter_mut().enumerate() {
        if encoded_da.shards[i].index != node.index
            || encoded_da.shards[i].original_len as u64 != header.da_payload_bytes
            || !verify_shard_for_config(&header.zoda_root, &encoded_da.shards[i], zoda_cfg)
        {
            return Err(ConsensusError::InvalidZodaShard(node.index));
        }
        notarizations.push((i, node.signer.sign_notarize(header.view, &digest)));
    }

    // 4. Every validator emits a 144 B FinalizeFastVote
    let mut finalizations = Vec::with_capacity(nodes.len());
    for (i, node) in nodes.iter_mut().enumerate() {
        let full = node.signer.sign_finalize(header.view, &digest);
        let nullify_for_pk = node.signer.sign_nullify(header.view);
        finalizations.push((i, full.to_fast(nullify_for_pk.k_fin)));
    }

    let t_not = Instant::now();
    let items: Vec<(&EpochRegistration, &NotarizeVote)> = notarizations
        .iter()
        .map(|(idx, vote)| (&identities[*idx].registration, vote))
        .collect();
    if !verify_notarize_batch(view, &digest, &items) {
        return Err(ConsensusError::InvalidNotarizationQuorum);
    }
    let not_ms = t_not.elapsed().as_secs_f64() * 1000.0;
    let t_fin = Instant::now();
    for (idx, fvote) in &finalizations {
        if !verify_finalize_fast(&identities[*idx].registration, view, fvote) {
            return Err(ConsensusError::InvalidFinalizationVote(*idx));
        }
    }
    let fin_ms = t_fin.elapsed().as_secs_f64() * 1000.0;

    Ok((
        SimplexFinalityCert {
            header,
            notarizations,
            finalizations,
            notarize_verify_ms: not_ms,
            finalize_verify_ms: fin_ms,
        },
        encoded_da,
    ))
}

/// Complete single-view Simplex block round bound explicitly to `chain_id_hash`.
#[allow(clippy::too_many_arguments)]
pub fn run_simplex_block_round_for_chain<A: ConsensusApp>(
    app: &mut A,
    nodes: &mut [SimplexValidatorNode],
    identities: &[ValidatorIdentity],
    chain_id_hash: &Hash32,
    height: u64,
    view: u64,
    parent_hash: Hash32,
    tx_blobs: &[Vec<u8>],
    zoda_cfg: ZodaConfig,
) -> Result<(SimplexFinalityCert, ZodaEncodedBlock), ConsensusError> {
    if view >= ESCROW_VIEW_BIT {
        return Err(ConsensusError::ReservedEscrowView(view));
    }
    app.begin_block(height, view).map_err(ConsensusError::AppError)?;
    for blob in tx_blobs {
        app.deliver_tx(blob).map_err(ConsensusError::AppError)?;
    }
    app.end_block(height).map_err(ConsensusError::AppError)?;
    let app_state_root = app.commit().map_err(ConsensusError::AppError)?;

    let da_payload = postcard::to_allocvec(tx_blobs)
        .map_err(|e| ConsensusError::AppError(format!("serialize da: {e:?}")))?;
    let encoded_da = encode_block_da(&da_payload, zoda_cfg)?;

    let header = SimplexBlockHeader {
        height,
        view,
        parent_hash,
        app_state_root,
        zoda_root: encoded_da.zoda_root,
        da_payload_bytes: da_payload.len() as u64,
        tx_count: tx_blobs.len() as u32,
    };

    if nodes.len() != identities.len() || nodes.len() > encoded_da.shards.len() {
        return Err(ConsensusError::AppError(format!(
            "validator/shard count mismatch: nodes={}, identities={}, shards={}",
            nodes.len(),
            identities.len(),
            encoded_da.shards.len()
        )));
    }
    let mut notarizations = Vec::with_capacity(nodes.len());
    for (i, node) in nodes.iter_mut().enumerate() {
        let vote =
            node.verify_da_and_notarize(&header, &encoded_da.shards[i], zoda_cfg, chain_id_hash)?;
        notarizations.push((i, vote));
    }

    let mut finalizations = Vec::with_capacity(nodes.len());
    for (i, node) in nodes.iter_mut().enumerate() {
        let (fast, _full) = node.sign_finalize_fast(&header, chain_id_hash);
        finalizations.push((i, fast));
    }

    let mut cert = SimplexFinalityCert {
        header,
        notarizations,
        finalizations,
        notarize_verify_ms: 0.0,
        finalize_verify_ms: 0.0,
    };
    let (not_ms, fin_ms) = verify_finality_cert(&cert, identities, chain_id_hash)?;
    cert.notarize_verify_ms = not_ms;
    cert.finalize_verify_ms = fin_ms;

    Ok((cert, encoded_da))
}

#[cfg(test)]
mod tests {
    use super::*;
    use penumbra_pq_pool::{asset_id_from_denom, ExternalValueFlow, PqTransaction};

    #[test]
    fn test_pq_pool_app_defaults_to_mainnet_policy_and_rejects_undelegate_claim() {
        let mut pool = PqShieldedPool::new();
        pool.gov_registry.config.enable_staking_governance = false;
        let um = asset_id_from_denom("upenumbra");
        let validator_id = [0x11u8; 32];
        let unb_asset = penumbra_pq_pool::unbonding_asset_id(&validator_id, 0);
        let alice = penumbra_pq_pool::PqSpendKey::from_seed([0x77u8; 32]);
        let unb_note = penumbra_pq_pool::PqNote::new(unb_asset, 10, alice.address(0), [1u8; 32]);
        let pos = pool.state_tree.insert(unb_note.commitment());
        pool.valid_anchors.insert(pool.state_tree.root());
        let mut app = PqPoolApp::new(pool, 4);
        assert_eq!(app.policy, TxApplyPolicy::mainnet());
        assert!(!app.policy.allow_experimental_defi_flows);

        let prover = penumbra_pq_pool::PqTxProver::with_profile(
            penumbra_pq_pool::SecurityProfile::Qrom128,
        );
        let plan = penumbra_pq_pool::PqTransactionPlan {
            epoch: 0,
            spends: vec![penumbra_pq_pool::SpendPlan {
                note: unb_note,
                position: pos,
            }],
            outputs: vec![penumbra_pq_pool::PqNote::new(
                um,
                10,
                alice.address(1),
                [2u8; 32],
            )],
            swaps: vec![],
            external_flows: vec![ExternalValueFlow::StakeUndelegateClaim {
                validator_id,
                unbonding_asset_id: unb_asset,
                unbonding_amount: 10,
                um_asset_id: um,
                penalty_bps: 0,
                claimed_um: 10,
            }],
        };
        let (tx, _) = prover
            .prove_tx(&plan, &app.pool.state_tree, &alice)
            .expect("prove claim");
        let raw = postcard::to_allocvec(&tx).expect("encode");
        let err = app
            .deliver_tx(&raw)
            .expect_err("mainnet default PqPoolApp::new must reject StakeUndelegateClaim");
        assert!(
            err.contains("privileged mint flow rejected"),
            "unexpected error for StakeUndelegateClaim under mainnet policy: {err}"
        );
        assert!(postcard::from_bytes::<PqTransaction>(&raw).is_ok());
    }

    #[test]
    fn test_simplex_chain_id_binding_and_escrow_view_bit_rejection() {
        let mut nodes: Vec<SimplexValidatorNode> = (0..4)
            .map(|i| SimplexValidatorNode::new(i, [0x20u8 + i as u8; 32], 0, 2))
            .collect();
        let ids: Vec<ValidatorIdentity> = nodes.iter().map(|n| n.public_identity()).collect();
        let chain_a = blake3_hash(b"chain-id", b"penumbra-chain-A");
        let chain_b = blake3_hash(b"chain-id", b"penumbra-chain-B");
        let cfg = ZodaConfig { k: 2, n: 4 };
        let da = encode_block_da(b"chain-bind-payload", cfg).unwrap();
        let hdr = SimplexBlockHeader {
            height: 1,
            view: 0,
            parent_hash: [0u8; 32],
            app_state_root: [1u8; 32],
            zoda_root: da.zoda_root,
            da_payload_bytes: 18,
            tx_count: 1,
        };
        let notarizations: Vec<(usize, NotarizeVote)> = (0..4)
            .map(|i| {
                (
                    i,
                    nodes[i]
                        .verify_da_and_notarize(&hdr, &da.shards[i], cfg, &chain_a)
                        .unwrap(),
                )
            })
            .collect();
        let finalizations: Vec<(usize, FinalizeFastVote)> = (0..4)
            .map(|i| (i, nodes[i].sign_finalize_fast(&hdr, &chain_a).0))
            .collect();
        let cert = SimplexFinalityCert {
            header: hdr.clone(),
            notarizations,
            finalizations,
            notarize_verify_ms: 0.0,
            finalize_verify_ms: 0.0,
        };
        assert!(verify_finality_cert(&cert, &ids, &chain_a).is_ok());
        assert!(matches!(
            verify_finality_cert(&cert, &ids, &chain_b),
            Err(ConsensusError::InvalidNotarizationQuorum)
        ));

        // Views carrying ESCROW_VIEW_BIT MUST be rejected by consensus verify_da_and_notarize & verify_finality_cert.
        let mut escrow_hdr = hdr;
        escrow_hdr.view = ESCROW_VIEW_BIT | 1;
        assert!(matches!(
            nodes[0].verify_da_and_notarize(&escrow_hdr, &da.shards[0], cfg, &chain_a),
            Err(ConsensusError::ReservedEscrowView(_))
        ));
        let mut escrow_cert = cert;
        escrow_cert.header.view = ESCROW_VIEW_BIT | 1;
        assert!(matches!(
            verify_finality_cert(&escrow_cert, &ids, &chain_a),
            Err(ConsensusError::ReservedEscrowView(_))
        ));
    }
}
