//! `penumbra-2` coexisting shielded pool state machine:
//! - Maintains `PqStateTree` (`pq-tct`), `TachyonNullifierAccumulator`, and `BatchSwapOutputAccumulator`
//! - Enforces `PoolMigrate` turnstile caps against frozen `penumbra-1`
//! - Records `pZEC`/`pBTC` validator FROST custody withdrawal orders bound to finalized blocks

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::keys::{blake3_hash, AssetId, Hash32, Nullifier};
use crate::tree::{
    BatchSwapOutputAccumulator, BatchSwapOutputData, PqStateTree, TachyonNullifierAccumulator,
    MAX_TREE_LEAVES,
};
use crate::tx::{
    verify_tx_independent_with_min_profile, ExternalValueFlow, PqPoolError, PqTransaction,
    SecurityProfile, TxVerifyMetrics,
};

/// Maximum historical anchor roots retained in memory to prevent unbounded anchor growth.
pub const MAX_VALID_ANCHORS: usize = 256;

/// `EscrowZkSettle` is enabled ONLY for verdicts backed by a verified Vision-4 R1CS
/// execution proof (`VerifiedZkVmVerdict::sound_r1cs_verified == true`) from a
/// consensus-registered R1CS zkVM escrow verifier. Legacy or unverified verdicts
/// (opening prover-chosen words with no circuit constraints) are unconditionally rejected.
pub const ESCROW_ZK_SETTLE_ENABLED: bool = true;

/// Finalized withdrawal instruction queued for the validator set's `pd custody-signer` FROST session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingFrostWithdrawal {
    pub chain_tag: String,
    pub asset_id: AssetId,
    pub amount: u64,
    pub destination_addr_hash: Hash32,
    pub tx_effect_hash: Hash32,
}

/// Outbound IBC v2 EVM packet committed into QMDB (`ibcv2/packets/{evm_chain_id}/{sequence}`)
/// for trustless BLAKE3 MMR inclusion verification on Ethereum / Base / Arbitrum / BNB Chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingIbcV2Packet {
    pub sequence: u64,
    pub evm_chain_id: u64,
    pub token_contract: [u8; 20],
    pub asset_id: AssetId,
    pub amount: u64,
    pub recipient_evm_addr: [u8; 20],
    pub tx_effect_hash: Hash32,
}

impl PendingIbcV2Packet {
    pub fn qmdb_key(&self) -> Vec<u8> {
        format!("ibcv2/packets/{}/{}", self.evm_chain_id, self.sequence).into_bytes()
    }
}

/// Outbound ICS-20 IBC v1 packet emitted directly from `penumbra-2` PQ notes
/// so existing channels (`channel-0`, `channel-2`, ...) and `hermes` relay without v1 Groth16.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingIbcV1Packet {
    pub channel_id: String,
    pub sequence: u64,
    pub denom: String,
    pub asset_id: AssetId,
    pub amount: u64,
    pub destination_address: String,
    pub return_address: String,
    #[serde(default)]
    pub timeout_revision_number: u64,
    pub timeout_height: u64,
    pub timeout_timestamp: u64,
    #[serde(default)]
    pub memo: String,
    pub tx_effect_hash: Hash32,
}

#[derive(Serialize)]
struct Ics20PacketJson<'a> {
    denom: &'a str,
    amount: String,
    sender: &'a str,
    receiver: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    memo: &'a str,
}

impl PendingIbcV1Packet {
    /// Standard ICS-20 IBC v1 packet commitment path in Cnidarium / ICS-23 store.
    pub fn commitment_key(&self) -> Vec<u8> {
        format!("commitments/ports/transfer/channels/{}/sequences/{}", self.channel_id, self.sequence)
            .into_bytes()
    }

    /// Standard ICS-20 JSON packet payload matching `ibc-go` exact field ordering & `omitempty` memo.
    pub fn ics20_json_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&Ics20PacketJson {
            denom: &self.denom,
            amount: self.amount.to_string(),
            sender: &self.return_address,
            receiver: &self.destination_address,
            memo: &self.memo,
        })
        .unwrap_or_default()
    }

    /// Standard ICS-04 / `ibc-go` SHA-256 packet commitment:
    /// `SHA256(timeout_ts_be || timeout_rev_be || timeout_height_be || SHA256(ics20_json_bytes))`
    pub fn ics20_commitment_hash(&self) -> Hash32 {
        let data_hash = Sha256::digest(self.ics20_json_bytes());
        let mut h = Sha256::new();
        h.update(self.timeout_timestamp.to_be_bytes());
        h.update(self.timeout_revision_number.to_be_bytes());
        h.update(self.timeout_height.to_be_bytes());
        h.update(data_hash);
        let digest = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }
}

/// Live private governance tally for a proposal in `penumbra-2`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovTally {
    pub yes: u128,
    pub no: u128,
    pub abstain: u128,
}

/// Active Dutch auction record in `penumbra-2`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DutchAuctionRecord {
    pub auction_id: Hash32,
    pub input_asset: AssetId,
    pub output_asset: AssetId,
    pub input_amount: u64,
    pub min_output: u64,
    pub max_output: u64,
    pub start_height: u64,
    pub end_height: u64,
}

/// Active real shielded escrow locked inside `penumbra-2`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedEscrowRecord {
    pub escrow_id: Hash32,
    pub asset_id: AssetId,
    pub amount: u64,
    pub party_a_pk: Hash32,
    pub party_b_pk: Hash32,
    pub program_id: Hash32,
    pub initial_state_hash: Hash32,
    pub deadline_height: u64,
    pub escrow_nft_id: AssetId,
}

/// Cryptographically verified PolkaVM + Ligerito zkVM execution verdict authorizing
/// deterministic `EscrowZkSettle` payout with zero counterparty cooperation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedZkVmVerdict {
    pub escrow_id: Hash32,
    pub program_id: Hash32,
    pub initial_state_hash: Hash32,
    pub execution_trace_hash: Hash32,
    pub verdict_proof_hash: Hash32,
    pub party_a_payout: u64,
    pub party_b_payout: u64,
    /// Must be `true` iff the verdict was produced by verifying a sound R1CS execution proof.
    /// Defaults to `false` for legacy payloads.
    #[serde(default)]
    pub sound_r1cs_verified: bool,
}

/// Active real shielded P2P lending offer locked inside `penumbra-2`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedLoanOfferRecord {
    pub offer_id: Hash32,
    pub asset_id: AssetId,
    pub principal_locked: u64,
    pub principal_borrowed: u64,
    pub apr_bps: u32,
    pub max_leverage_bps: u32,
    pub loan_offer_nft_id: AssetId,
}

impl ShieldedLoanOfferRecord {
    pub fn available(&self) -> u64 {
        self.principal_locked.saturating_sub(self.principal_borrowed)
    }
}

/// Active real shielded isolated margin position backed by real collateral + lender reserve.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedMarginPositionRecord {
    pub position_id: Hash32,
    pub offer_id: Hash32,
    pub collateral_asset_id: AssetId,
    pub collateral_amount: u64,
    pub borrow_asset_id: AssetId,
    pub borrow_amount: u64,
    pub position_nft_id: AssetId,
}

/// An active ZODA DA pin backed by a locked 100% refundable UM deposit and a shielded `PinReceipt` NFT.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaPinRecord {
    pub blob_hash: Hash32,
    pub bucket: crate::tx::DaPinBucket,
    pub deposit_uum: u64,
    pub receipt_nft_id: AssetId,
    pub pinned_epoch: u64,
    #[serde(default)]
    pub zoda_root: Option<Hash32>,
}

/// Active ZODA DA pin registry (persisted atomically alongside `PqShieldedPool` in Cnidarium JMT
/// `pq_pool/da_pins_snapshot`, preserving backwards compatibility with existing pool snapshots).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaPinRegistry {
    pub active: BTreeMap<Hash32, DaPinRecord>,
    pub total_locked_deposit_uum: u64,
}

impl DaPinRegistry {
    /// Deterministic commitment over all active DA pins and locked UM deposits.
    /// Returns `None` when empty to preserve backwards compatibility with existing `pq_pool/state_root`
    /// hashes (matching `ComputeMarket::commitment()`).
    pub fn commitment(&self) -> Option<Hash32> {
        if self.active.is_empty() && self.total_locked_deposit_uum == 0 {
            return None;
        }
        let mut buf = Vec::with_capacity(16 + self.active.len() * 80);
        buf.extend_from_slice(&self.total_locked_deposit_uum.to_le_bytes());
        buf.extend_from_slice(&(self.active.len() as u64).to_le_bytes());
        for (id, rec) in &self.active {
            buf.extend_from_slice(id);
            buf.extend_from_slice(&rec.blob_hash);
            buf.push(rec.bucket.tag());
            buf.extend_from_slice(&rec.deposit_uum.to_le_bytes());
            buf.extend_from_slice(&rec.receipt_nft_id);
            buf.extend_from_slice(&rec.pinned_epoch.to_le_bytes());
            match rec.zoda_root {
                Some(r) => {
                    buf.push(1);
                    buf.extend_from_slice(&r);
                }
                None => buf.push(0),
            }
        }
        Some(crate::keys::blake3_hash(b"penumbra2-da-pins-root-v2", &buf))
    }

    /// Legacy pre-upgrade commitment formula (`penumbra2-da-pins-root-v1`) so nodes upgrading
    /// from earlier snapshots can verify existing `pq_pool/state_root` values before rolling
    /// forward to v2 on the next block.
    pub fn legacy_commitment_v1(&self) -> Option<Hash32> {
        if self.active.is_empty() && self.total_locked_deposit_uum == 0 {
            return None;
        }
        let mut buf = Vec::with_capacity(16 + self.active.len() * 80);
        buf.extend_from_slice(&self.total_locked_deposit_uum.to_le_bytes());
        buf.extend_from_slice(&(self.active.len() as u64).to_le_bytes());
        for (id, rec) in &self.active {
            buf.extend_from_slice(id);
            buf.extend_from_slice(&rec.blob_hash);
            buf.extend_from_slice(&rec.deposit_uum.to_le_bytes());
        }
        Some(crate::keys::blake3_hash(b"penumbra2-da-pins-root-v1", &buf))
    }
}

/// Snapshot metadata for a protocol or Permanent Company (VOC) governance proposal.
/// Enforces Penumbra v1 `DelegatorVoteProof` soundness: voting notes MUST exist in
/// `snapshot_anchor` (blocking post-start transfer-and-revote) and MUST NOT have been spent
/// prior to `start_height`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovProposalSnapshot {
    pub proposal_id: u64,
    pub snapshot_anchor: Hash32,
    /// Snapshot root of `IndexedNullifierTree` at proposal creation (proves unspent-before-start in ZK).
    #[serde(default)]
    pub snapshot_nf_root: Hash32,
    pub start_height: u64,
    pub end_height: u64,
    /// `None` for protocol governance (delegation tokens); `Some(share_asset_id)` for company votes.
    pub eligible_asset: Option<AssetId>,
}

fn default_max_block_pq_txs() -> u32 {
    64
}

fn default_max_block_pq_bytes() -> u64 {
    8 * 1024 * 1024
}

/// Governance-controlled per-module activation flags and bounded compute risk parameters.
/// All module flags default to `false` for a minimal, fail-closed mainnet launch surface.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqGovernanceConfig {
    pub enable_staking_governance: bool,
    pub enable_dex_auctions: bool,
    pub enable_escrow: bool,
    pub enable_lending_margin: bool,
    pub enable_syndicates: bool,
    pub enable_compute_router: bool,
    pub enable_token_factory: bool,
    pub compute_auditor_bounty_bps: u64,
    pub compute_min_provider_bond_um: u64,
    pub compute_bf16_max_drift_ppm: u32,
    pub compute_fp8_max_drift_ppm: u32,
    pub compute_q4_max_drift_ppm: u32,
    pub token_factory_create_fee_um: u64,
    pub token_factory_max_epoch_spend_bps: u64,
    #[serde(default = "default_max_block_pq_txs")]
    pub max_block_pq_txs: u32,
    #[serde(default = "default_max_block_pq_bytes")]
    pub max_block_pq_bytes: u64,
    #[serde(default)]
    pub ac_activation_epoch: Option<u64>,
    #[serde(default)]
    pub fee_market_2d_enabled: bool,
    pub config_version: u64,
}

impl Default for PqGovernanceConfig {
    fn default() -> Self {
        Self {
            enable_staking_governance: false,
            enable_dex_auctions: false,
            enable_escrow: false,
            enable_lending_margin: false,
            enable_syndicates: false,
            enable_compute_router: false,
            enable_token_factory: false,
            compute_auditor_bounty_bps: crate::compute::AUDITOR_BOUNTY_BPS,
            compute_min_provider_bond_um: crate::compute::MIN_PROVIDER_BOND_UM,
            compute_bf16_max_drift_ppm: 15_000,
            compute_fp8_max_drift_ppm: 90_000,
            compute_q4_max_drift_ppm: 250_000,
            token_factory_create_fee_um: 10_000_000,
            token_factory_max_epoch_spend_bps: 2_500,
            max_block_pq_txs: default_max_block_pq_txs(),
            max_block_pq_bytes: default_max_block_pq_bytes(),
            ac_activation_epoch: None,
            fee_market_2d_enabled: false,
            config_version: 0,
        }
    }
}

impl PqGovernanceConfig {
    /// Enforce hard protocol safety bounds and strict tier drift ordering (`bf16 < fp8 < q4`).
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.compute_auditor_bounty_bps > 5_000 {
            return Err("compute_auditor_bounty_bps exceeds 50% cap");
        }
        if self.compute_min_provider_bond_um < 100_000_000 {
            return Err("compute_min_provider_bond_um below 100 UM floor");
        }
        if !(1_000..=50_000).contains(&self.compute_bf16_max_drift_ppm) {
            return Err("compute_bf16_max_drift_ppm out of bounds");
        }
        if !(10_000..=150_000).contains(&self.compute_fp8_max_drift_ppm) {
            return Err("compute_fp8_max_drift_ppm out of bounds");
        }
        if !(50_000..=400_000).contains(&self.compute_q4_max_drift_ppm) {
            return Err("compute_q4_max_drift_ppm out of bounds");
        }
        if !(self.compute_bf16_max_drift_ppm < self.compute_fp8_max_drift_ppm
            && self.compute_fp8_max_drift_ppm < self.compute_q4_max_drift_ppm)
        {
            return Err("compute drift limits must satisfy bf16 < fp8 < q4");
        }
        if self.token_factory_create_fee_um < 10_000_000 {
            return Err("token_factory_create_fee_um below 10 UM anti-spam floor");
        }
        if self.token_factory_max_epoch_spend_bps == 0
            || self.token_factory_max_drift_guard()
        {
            return Err("token_factory_max_epoch_spend_bps must be in 1..=2500");
        }
        if !(16..=512).contains(&self.max_block_pq_txs) {
            return Err("max_block_pq_txs must be in 16..=512");
        }
        if !(1_048_576..=33_554_432).contains(&self.max_block_pq_bytes) {
            return Err("max_block_pq_bytes must be in 1 MiB..=32 MiB");
        }
        Ok(())
    }

    #[inline]
    fn token_factory_max_drift_guard(&self) -> bool {
        self.token_factory_max_epoch_spend_bps > 2_500
    }
}

/// Consensus-tracked governance & LQT snapshot registry (persisted atomically in Cnidarium JMT
/// under `pq_pool/gov_registry_snapshot` with `#[serde(skip)]` on `PqShieldedPool`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovProposalRegistry {
    pub proposals: BTreeMap<u64, GovProposalSnapshot>,
    /// `epoch_index -> (snapshot_anchor, snapshot_nf_root, start_height)`.
    pub lqt_epoch_anchors: BTreeMap<u64, (Hash32, Hash32, u64)>,
    /// Canonical spend nullifier -> block height at which it was spent.
    pub spent_nullifier_heights: BTreeMap<Nullifier, u64>,
    pub current_height: u64,
    /// Per-module governance activation flags and bounded compute risk parameters.
    #[serde(default)]
    pub config: PqGovernanceConfig,
    /// Snapshot `IndexedNullifierTree` states keyed by `proposal_id` (or `LQT_SCOPE_BASE ^ epoch`)
    /// so wallets can obtain unlinkable non-membership witnesses.
    #[serde(skip)]
    pub snapshot_nf_trees: BTreeMap<u64, crate::tree::IndexedNullifierTree>,
    /// Historical `PqStateTree` edge metadata `(leaf_count, edge_hashes)` keyed by vote scope.
    #[serde(skip)]
    pub snapshot_tree_meta: BTreeMap<u64, (u64, Vec<Hash32>)>,
}

impl GovProposalRegistry {
    /// Validate and activate a governance config update, monotonically bumping `config_version`.
    pub fn apply_governance_config(
        &mut self,
        mut next: PqGovernanceConfig,
    ) -> Result<(), &'static str> {
        next.validate()?;
        next.config_version = self.config.config_version.saturating_add(1);
        self.config = next;
        Ok(())
    }

    /// Deterministic commitment over registered snapshots and spent heights.
    /// Returns `None` when empty to preserve backwards compatibility with existing `pq_pool/state_root`.
    pub fn commitment(&self) -> Option<Hash32> {
        if self.proposals.is_empty()
            && self.lqt_epoch_anchors.is_empty()
            && self.spent_nullifier_heights.is_empty()
            && self.config.config_version == 0
        {
            return None;
        }
        let mut buf = Vec::new();
        buf.extend_from_slice(&(self.proposals.len() as u64).to_le_bytes());
        for (id, p) in &self.proposals {
            buf.extend_from_slice(&id.to_le_bytes());
            buf.extend_from_slice(&p.snapshot_anchor);
            buf.extend_from_slice(&p.snapshot_nf_root);
            buf.extend_from_slice(&p.start_height.to_le_bytes());
            buf.extend_from_slice(&p.end_height.to_le_bytes());
            if let Some(a) = p.eligible_asset {
                buf.push(1);
                buf.extend_from_slice(&a);
            } else {
                buf.push(0);
            }
        }
        buf.extend_from_slice(&(self.lqt_epoch_anchors.len() as u64).to_le_bytes());
        for (ep, (anchor, nf_root, h)) in &self.lqt_epoch_anchors {
            buf.extend_from_slice(&ep.to_le_bytes());
            buf.extend_from_slice(anchor);
            buf.extend_from_slice(nf_root);
            buf.extend_from_slice(&h.to_le_bytes());
        }
        buf.extend_from_slice(&(self.spent_nullifier_heights.len() as u64).to_le_bytes());
        for (nf, h) in &self.spent_nullifier_heights {
            buf.extend_from_slice(nf);
            buf.extend_from_slice(&h.to_le_bytes());
        }
        if self.config.config_version > 0 {
            let c = &self.config;
            buf.push(c.enable_staking_governance as u8);
            buf.push(c.enable_dex_auctions as u8);
            buf.push(c.enable_escrow as u8);
            buf.push(c.enable_lending_margin as u8);
            buf.push(c.enable_syndicates as u8);
            buf.push(c.enable_compute_router as u8);
            buf.push(c.enable_token_factory as u8);
            buf.extend_from_slice(&c.compute_auditor_bounty_bps.to_le_bytes());
            buf.extend_from_slice(&c.compute_min_provider_bond_um.to_le_bytes());
            buf.extend_from_slice(&c.compute_bf16_max_drift_ppm.to_le_bytes());
            buf.extend_from_slice(&c.compute_fp8_max_drift_ppm.to_le_bytes());
            buf.extend_from_slice(&c.compute_q4_max_drift_ppm.to_le_bytes());
            buf.extend_from_slice(&c.token_factory_create_fee_um.to_le_bytes());
            buf.extend_from_slice(&c.token_factory_max_epoch_spend_bps.to_le_bytes());
            buf.extend_from_slice(&c.max_block_pq_txs.to_le_bytes());
            buf.extend_from_slice(&c.max_block_pq_bytes.to_le_bytes());
            match c.ac_activation_epoch {
                Some(ep) => {
                    buf.push(1);
                    buf.extend_from_slice(&ep.to_le_bytes());
                }
                None => buf.push(0),
            }
            buf.push(c.fee_market_2d_enabled as u8);
            buf.extend_from_slice(&c.config_version.to_le_bytes());
        }
        Some(crate::keys::blake3_hash(b"penumbra2-gov-registry-root-v1", &buf))
    }

    /// Deserialize `GovProposalRegistry` from postcard bytes, accepting both the current layout
    /// and the pre-upgrade v1 `PqGovernanceConfig` layout while rejecting trailing bytes.
    pub fn from_postcard_compat(bytes: &[u8]) -> Result<Self, postcard::Error> {
        match crate::postcard_from_bytes_exact::<Self>(bytes) {
            Ok(reg) => Ok(reg),
            Err(current_err) => {
                #[derive(Deserialize)]
                struct PqGovernanceConfigV1 {
                    enable_staking_governance: bool,
                    enable_dex_auctions: bool,
                    enable_escrow: bool,
                    enable_lending_margin: bool,
                    enable_syndicates: bool,
                    enable_compute_router: bool,
                    enable_token_factory: bool,
                    compute_auditor_bounty_bps: u64,
                    compute_min_provider_bond_um: u64,
                    compute_bf16_max_drift_ppm: u32,
                    compute_fp8_max_drift_ppm: u32,
                    compute_q4_max_drift_ppm: u32,
                    token_factory_create_fee_um: u64,
                    token_factory_max_epoch_spend_bps: u64,
                    config_version: u64,
                }
                #[derive(Deserialize)]
                struct GovProposalRegistryV1 {
                    proposals: BTreeMap<u64, GovProposalSnapshot>,
                    lqt_epoch_anchors: BTreeMap<u64, (Hash32, Hash32, u64)>,
                    spent_nullifier_heights: BTreeMap<Nullifier, u64>,
                    current_height: u64,
                    config: PqGovernanceConfigV1,
                }
                let v1 = crate::postcard_from_bytes_exact::<GovProposalRegistryV1>(bytes)
                    .map_err(|_| current_err)?;
                Ok(Self {
                    proposals: v1.proposals,
                    lqt_epoch_anchors: v1.lqt_epoch_anchors,
                    spent_nullifier_heights: v1.spent_nullifier_heights,
                    current_height: v1.current_height,
                    config: PqGovernanceConfig {
                        enable_staking_governance: v1.config.enable_staking_governance,
                        enable_dex_auctions: v1.config.enable_dex_auctions,
                        enable_escrow: v1.config.enable_escrow,
                        enable_lending_margin: v1.config.enable_lending_margin,
                        enable_syndicates: v1.config.enable_syndicates,
                        enable_compute_router: v1.config.enable_compute_router,
                        enable_token_factory: v1.config.enable_token_factory,
                        compute_auditor_bounty_bps: v1.config.compute_auditor_bounty_bps,
                        compute_min_provider_bond_um: v1.config.compute_min_provider_bond_um,
                        compute_bf16_max_drift_ppm: v1.config.compute_bf16_max_drift_ppm,
                        compute_fp8_max_drift_ppm: v1.config.compute_fp8_max_drift_ppm,
                        compute_q4_max_drift_ppm: v1.config.compute_q4_max_drift_ppm,
                        token_factory_create_fee_um: v1.config.token_factory_create_fee_um,
                        token_factory_max_epoch_spend_bps: v1
                            .config
                            .token_factory_max_epoch_spend_bps,
                        max_block_pq_txs: default_max_block_pq_txs(),
                        max_block_pq_bytes: default_max_block_pq_bytes(),
                        ac_activation_epoch: None,
                        fee_market_2d_enabled: false,
                        config_version: v1.config.config_version,
                    },
                    snapshot_nf_trees: BTreeMap::new(),
                    snapshot_tree_meta: BTreeMap::new(),
                })
            }
        }
    }

    /// Legacy pre-upgrade commitment formula (omits `snapshot_nf_root` and the 4 v2 config
    /// fields) so nodes upgrading from earlier snapshots can verify existing `pq_pool/state_root`
    /// values before rolling forward to the v2 commitment on the next block.
    pub fn legacy_commitment_v1(&self) -> Option<Hash32> {
        if self.proposals.is_empty()
            && self.lqt_epoch_anchors.is_empty()
            && self.spent_nullifier_heights.is_empty()
            && self.config.config_version == 0
        {
            return None;
        }
        let mut buf = Vec::new();
        buf.extend_from_slice(&(self.proposals.len() as u64).to_le_bytes());
        for (id, p) in &self.proposals {
            buf.extend_from_slice(&id.to_le_bytes());
            buf.extend_from_slice(&p.snapshot_anchor);
            buf.extend_from_slice(&p.start_height.to_le_bytes());
            buf.extend_from_slice(&p.end_height.to_le_bytes());
            if let Some(a) = p.eligible_asset {
                buf.push(1);
                buf.extend_from_slice(&a);
            } else {
                buf.push(0);
            }
        }
        buf.extend_from_slice(&(self.lqt_epoch_anchors.len() as u64).to_le_bytes());
        for (ep, (anchor, nf_root, h)) in &self.lqt_epoch_anchors {
            buf.extend_from_slice(&ep.to_le_bytes());
            buf.extend_from_slice(anchor);
            buf.extend_from_slice(nf_root);
            buf.extend_from_slice(&h.to_le_bytes());
        }
        buf.extend_from_slice(&(self.spent_nullifier_heights.len() as u64).to_le_bytes());
        for (nf, h) in &self.spent_nullifier_heights {
            buf.extend_from_slice(nf);
            buf.extend_from_slice(&h.to_le_bytes());
        }
        if self.config.config_version > 0 {
            let c = &self.config;
            buf.push(c.enable_staking_governance as u8);
            buf.push(c.enable_dex_auctions as u8);
            buf.push(c.enable_escrow as u8);
            buf.push(c.enable_lending_margin as u8);
            buf.push(c.enable_syndicates as u8);
            buf.push(c.enable_compute_router as u8);
            buf.push(c.enable_token_factory as u8);
            buf.extend_from_slice(&c.compute_auditor_bounty_bps.to_le_bytes());
            buf.extend_from_slice(&c.compute_min_provider_bond_um.to_le_bytes());
            buf.extend_from_slice(&c.compute_bf16_max_drift_ppm.to_le_bytes());
            buf.extend_from_slice(&c.compute_fp8_max_drift_ppm.to_le_bytes());
            buf.extend_from_slice(&c.compute_q4_max_drift_ppm.to_le_bytes());
            buf.extend_from_slice(&c.token_factory_create_fee_um.to_le_bytes());
            buf.extend_from_slice(&c.token_factory_max_epoch_spend_bps.to_le_bytes());
            buf.extend_from_slice(&c.config_version.to_le_bytes());
        }
        Some(crate::keys::blake3_hash(b"penumbra2-gov-registry-root-v1", &buf))
    }
}

/// Live `penumbra-2` post-quantum shielded pool state.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PqShieldedPool {
    pub state_tree: PqStateTree,
    pub nullifiers: TachyonNullifierAccumulator,
    pub swap_outputs: BatchSwapOutputAccumulator,
    pub valid_anchors: BTreeSet<Hash32>,
    /// Publicly audited per-asset `penumbra-1 -> penumbra-2` turnstile caps (prevents silent
    /// `penumbra-1` discrete-log inflation from overflowing into `penumbra-2`).
    pub turnstile_caps: BTreeMap<AssetId, u64>,
    pub turnstile_migrated: BTreeMap<AssetId, u64>,
    pub penumbra1_spent_nfs: BTreeSet<Hash32>,
    /// Replay-protection set for inbound FROST custody deposits `(chain_tag, source_txid)`.
    #[serde(default)]
    pub frost_received_deposits: BTreeSet<(String, Hash32)>,
    pub pending_frost_withdrawals: Vec<PendingFrostWithdrawal>,
    /// Replay-protection set for inbound IBC v2 EVM deposits `(evm_chain_id, packet_seq)`.
    pub ibcv2_received_packets: BTreeSet<(u64, u64)>,
    /// Outbound IBC v2 EVM withdrawal packets (committed into QMDB for MMR inclusion proofs).
    pub pending_ibcv2_packets: Vec<PendingIbcV2Packet>,
    pub next_ibcv2_sequence: u64,
    /// Replay-protection set for claimed DEX swap commitments.
    #[serde(default)]
    pub claimed_swaps: BTreeSet<Hash32>,
    /// Closed & withdrawn DEX LP position IDs (prevents double close/withdraw).
    #[serde(default)]
    pub closed_positions: BTreeSet<Hash32>,
    #[serde(default)]
    pub withdrawn_positions: BTreeSet<Hash32>,
    /// Proposal-scoped nullifiers & tallies for private zero-knowledge governance voting.
    #[serde(default)]
    pub used_vote_nullifiers: BTreeSet<Hash32>,
    #[serde(default)]
    pub gov_tallies: BTreeMap<u64, GovTally>,
    /// Net delegated voting power tracked per validator.
    #[serde(default)]
    pub delegated_by_validator: BTreeMap<Hash32, u128>,
    /// Active & withdrawn Dutch auctions.
    #[serde(default)]
    pub active_auctions: BTreeMap<Hash32, DutchAuctionRecord>,
    #[serde(default)]
    pub withdrawn_auctions: BTreeSet<Hash32>,
    /// Active & settled real shielded escrows (backed by real spent PQ notes!).
    #[serde(default)]
    pub active_escrows: BTreeMap<Hash32, ShieldedEscrowRecord>,
    #[serde(default)]
    pub settled_escrows: BTreeSet<Hash32>,
    /// Verified PolkaVM + Ligerito zkVM execution verdicts registered ONLY after proof verification.
    #[serde(default)]
    pub verified_zkvm_verdicts: BTreeMap<Hash32, VerifiedZkVmVerdict>,
    /// Active & cancelled real shielded P2P lending offers (100% funded by real spent PQ notes!).
    #[serde(default)]
    pub active_loan_offers: BTreeMap<Hash32, ShieldedLoanOfferRecord>,
    #[serde(default)]
    pub cancelled_loan_offers: BTreeSet<Hash32>,
    /// Active & closed real shielded isolated margin positions.
    #[serde(default)]
    pub active_margin_positions: BTreeMap<Hash32, ShieldedMarginPositionRecord>,
    #[serde(default)]
    pub closed_margin_positions: BTreeSet<Hash32>,
    /// Real keyless on-chain Syndicate treasury reserves `(token_id_hash, quote_asset_id) -> balance`.
    #[serde(default)]
    pub syndicate_treasuries: BTreeMap<(Hash32, AssetId), u128>,
    /// Real total shielded Syndicate shares minted per `token_id_hash`.
    #[serde(default)]
    pub syndicate_shares_minted: BTreeMap<Hash32, u128>,
    /// Native ICS-20 IBC v1 support directly inside the PQ shielded pool (zero v1 Groth16 needed!).
    #[serde(default)]
    pub ibcv1_received_packets: BTreeSet<(String, u64)>,
    #[serde(default)]
    pub ibcv1_refunded_packets: BTreeSet<(String, u64)>,
    #[serde(default)]
    pub pending_ibcv1_packets: Vec<PendingIbcV1Packet>,
    #[serde(default)]
    pub next_ibcv1_sequence: BTreeMap<String, u64>,
    /// Rapid-governance kill switch: freezes legacy `penumbra-1` Groth16 `PoolMigrateIn` while
    /// keeping `penumbra-2` PQ pool & IBC v1 transfers 100% live!
    #[serde(default)]
    pub legacy_v1_frozen: bool,
    /// Automatic per-epoch turnstile velocity cap in basis points of `turnstile_caps[asset]`
    /// (0 = disabled; e.g. 1000 = 10% per epoch auto-pauses turnstile against silent Groth16 drain!).
    #[serde(default)]
    pub turnstile_window_bps: u32,
    #[serde(default)]
    pub turnstile_window_migrated: BTreeMap<AssetId, u64>,
    #[serde(default)]
    pub turnstile_breaker_tripped: bool,
    /// Permanent canonical nullifier set (NOT pruned on Tachyon epoch rollover!) preventing
    /// cross-epoch double-spends until full recursive cross-epoch non-membership proofs are active.
    #[serde(default)]
    pub spent_canonical_nullifiers: BTreeSet<Nullifier>,
    /// FIFO sliding window of valid anchor roots (bounded to `MAX_VALID_ANCHORS`).
    #[serde(default)]
    pub anchor_history: VecDeque<Hash32>,
    /// Minimum required Ligerito soundness profile (`Classical100` on devnet, `Qrom128` on mainnet).
    #[serde(default)]
    pub min_security_profile: SecurityProfile,
    /// Compute-credit market (`compute.rs`). Not in this postcard layout: pd persists it in its own
    /// file, so adding it does not break decoding of existing pool state.
    #[serde(skip)]
    pub compute: crate::compute::ComputeMarket,
    /// Shielded `PinReceipt` ZODA DA pin registry (persisted atomically in Cnidarium JMT under
    /// `pq_pool/da_pins_snapshot` so existing `PqShieldedPool` postcard decoding stays compatible).
    #[serde(skip)]
    pub da_pins: DaPinRegistry,
    /// Ephemeral consensus-hook authorization map for `ExternalValueFlow::RelayerReward`
    /// (`proof_hash -> exact authorized uUM bounty`). `#[serde(skip)]` preserves positional
    /// postcard compatibility with existing `pq_pool_state.postcard` snapshots.
    #[serde(skip)]
    pub authorized_relayer_proofs: BTreeMap<Hash32, u64>,
    /// Governance & LQT proposal snapshot registry for v1-parity shielded voting soundness.
    #[serde(skip)]
    pub gov_registry: GovProposalRegistry,
    /// Depth-32 Vision-4 indexed nullifier Merkle tree backing unlinkable snapshot voting.
    #[serde(skip)]
    pub spent_nf_tree: crate::tree::IndexedNullifierTree,
    /// Consensus-tracked 2D dynamic fee market (`prove_slots` × `da_kib`).
    #[serde(skip)]
    pub fee_market: crate::fee_market::FeeMarket2dState,
    /// Set of recorded DEX batch swap commitments authorized for `DexSwapClaim`
    /// when `TxApplyPolicy::require_recorded_swap_output` is enabled.
    #[serde(default)]
    pub recorded_swap_commitments: BTreeSet<Hash32>,
    /// Exact insertion order of spent canonical nullifiers so `spent_nf_tree` can be
    /// reconstructed with a bit-for-bit identical root after snapshot restore.
    #[serde(default)]
    pub spent_nf_order: Vec<Nullifier>,
}

impl Default for PqShieldedPool {
    fn default() -> Self {
        Self::new()
    }
}

/// Consensus execution policy governing public `PqTransaction` admission into `PqShieldedPool`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxApplyPolicy {
    /// Whether public transactions may carry privileged mint external flows (`PoolMigrateIn`,
    /// `FrostBridgeMint`, `IbcV1Mint`, `IbcV1TimeoutRefund`, `IbcV2EvmMint`).
    /// MUST be `false` on mainnet `/submit_tx` (mints enter strictly via consensus hooks!).
    pub allow_privileged_mints: bool,
    /// Minimum epochs that must elapse between `StakeUndelegate` (`start_epoch`) and `StakeUndelegateClaim`.
    pub min_unbonding_epochs: u64,
    /// Require `DexSwapClaim` to match a recorded `BatchSwapOutputData` height/pair on-chain.
    pub require_recorded_swap_output: bool,
    /// Whether public transactions may carry `PoolMigrateIn`. `false` on every real network:
    /// migration value enters only through the consensus mint queued by a penumbra-1
    /// `Ics20Withdrawal` on `PQ_MIGRATION_CHANNEL`, whose spends penumbra-1 has verified. A public
    /// `PoolMigrateIn` proves nothing about penumbra-1 funds. Only test fixtures enable it.
    pub allow_public_migration: bool,
    /// Minimum required Ligerito security profile enforced by this policy.
    pub min_security_profile: SecurityProfile,
    /// Whether public transactions may carry unverified DEX / LP-reserve / auction-output mint
    /// claims (`DexSwapClaim`, non-zero `DexPositionWithdraw`, non-zero `output_amount` in
    /// `DutchAuctionWithdraw`). MUST be `false` on mainnet until in-pool execution binding lands.
    pub allow_unverified_dex_claims: bool,
    /// Whether public transactions may carry unaudited/experimental DeFi flows (lending, margin,
    /// syndicate, staking undelegate claim, governance/LQT vote, escrow, LP/auction open/close).
    /// MUST be `false` on mainnet until full consensus-state binding & audits are complete.
    pub allow_experimental_defi_flows: bool,
}

impl TxApplyPolicy {
    /// Fail-closed Penumbra Mainnet admission policy.
    pub const fn mainnet() -> Self {
        Self {
            allow_privileged_mints: false,
            min_unbonding_epochs: 2,
            require_recorded_swap_output: true,
            allow_public_migration: false,
            min_security_profile: SecurityProfile::Qrom128,
            allow_unverified_dex_claims: false,
            allow_experimental_defi_flows: false,
        }
    }

    /// Permissive devnet/testnet admission policy (keeps existing tests & faucet/migrate UX intact).
    pub const fn devnet() -> Self {
        Self {
            allow_privileged_mints: true,
            min_unbonding_epochs: 0,
            require_recorded_swap_output: false,
            allow_public_migration: false,
            min_security_profile: SecurityProfile::Classical100,
            allow_unverified_dex_claims: true,
            allow_experimental_defi_flows: true,
        }
    }

    /// Devnet policy that also accepts public `PoolMigrateIn`, for funding wallets in tests only.
    pub const fn test_fixtures() -> Self {
        Self {
            allow_privileged_mints: true,
            min_unbonding_epochs: 0,
            require_recorded_swap_output: false,
            allow_public_migration: true,
            min_security_profile: SecurityProfile::Classical100,
            allow_unverified_dex_claims: true,
            allow_experimental_defi_flows: true,
        }
    }
}

/// Exact overflow-free 256-bit unsigned product `(hi, lo)` of `a * b`.
fn mul_u128_wide(a: u128, b: u128) -> (u128, u128) {
    const MASK64: u128 = u64::MAX as u128;
    let al = a & MASK64;
    let ah = a >> 64;
    let bl = b & MASK64;
    let bh = b >> 64;
    let p0 = al * bl;
    let p1 = al * bh;
    let p2 = ah * bl;
    let p3 = ah * bh;
    let mid = (p0 >> 64) + (p1 & MASK64) + (p2 & MASK64);
    let lo = (p0 & MASK64) | (mid << 64);
    let hi = p3 + (p1 >> 64) + (p2 >> 64) + (mid >> 64);
    (hi, lo)
}

/// Exact overflow-free check `a * b <= c * d` over `u128`.
pub(crate) fn mul_le_mul_u128(a: u128, b: u128, c: u128, d: u128) -> bool {
    mul_u128_wide(a, b) <= mul_u128_wide(c, d)
}

/// Returns `true` iff `tx` contains any privileged mint flow that must ONLY be created by
/// consensus-verified hooks on mainnet (never by arbitrary untrusted `/submit_tx` callers).
/// The note `pd`'s block driver mints for a queued penumbra-1 → penumbra-2 transfer (IBC mint or
/// migration). Its `rseed` is public so the recipient can rebuild the note. Single source of truth
/// for the driver, `pq-wasm` and tests.
pub fn ibc_mint_note(
    channel: &str,
    seq: u64,
    is_refund: bool,
    denom: &str,
    amount: u64,
    receiver: crate::keys::PqAddress,
) -> crate::keys::PqNote {
    let rseed = crate::keys::blake3_hash(
        b"penumbra2-ibc-mint-rseed",
        format!("{channel}:{seq}:{is_refund}:{amount}").as_bytes(),
    );
    crate::keys::PqNote::new(crate::keys::asset_id_from_denom(denom), amount, receiver, rseed)
}

/// The note minted for penumbra-1 migration `seq` (raw v1 base denom is the v2 asset name).
pub fn migration_note(seq: u64, denom: &str, amount: u64, receiver: crate::keys::PqAddress) -> crate::keys::PqNote {
    ibc_mint_note(PQ_MIGRATION_CHANNEL, seq, false, denom, amount, receiver)
}

/// Must equal `penumbra_sdk_shielded_pool::component::transfer::PQ_MIGRATION_CHANNEL`.
pub const PQ_MIGRATION_CHANNEL: &str = "channel-18446744073709551615";

pub fn tx_contains_privileged_mint(tx: &PqTransaction) -> bool {
    tx.body.external_flows.iter().any(|f| {
        matches!(
            f,
            ExternalValueFlow::PoolMigrateIn { .. }
                | ExternalValueFlow::FrostBridgeMint { .. }
                | ExternalValueFlow::IbcV1Mint { .. }
                | ExternalValueFlow::IbcV1TimeoutRefund { .. }
                | ExternalValueFlow::IbcV2EvmMint { .. }
                | ExternalValueFlow::RelayerReward { .. }
        )
    })
}

impl PqShieldedPool {
    pub fn new() -> Self {
        let state_tree = PqStateTree::new();
        let root = state_tree.root();
        let mut valid_anchors = BTreeSet::new();
        valid_anchors.insert(root);
        let mut anchor_history = VecDeque::with_capacity(MAX_VALID_ANCHORS);
        anchor_history.push_back(root);
        Self {
            state_tree,
            nullifiers: TachyonNullifierAccumulator::new(),
            swap_outputs: BatchSwapOutputAccumulator::new(),
            valid_anchors,
            turnstile_caps: BTreeMap::new(),
            turnstile_migrated: BTreeMap::new(),
            penumbra1_spent_nfs: BTreeSet::new(),
            frost_received_deposits: BTreeSet::new(),
            pending_frost_withdrawals: Vec::new(),
            ibcv2_received_packets: BTreeSet::new(),
            pending_ibcv2_packets: Vec::new(),
            next_ibcv2_sequence: 0,
            claimed_swaps: BTreeSet::new(),
            closed_positions: BTreeSet::new(),
            withdrawn_positions: BTreeSet::new(),
            used_vote_nullifiers: BTreeSet::new(),
            gov_tallies: BTreeMap::new(),
            delegated_by_validator: BTreeMap::new(),
            active_auctions: BTreeMap::new(),
            withdrawn_auctions: BTreeSet::new(),
            active_escrows: BTreeMap::new(),
            settled_escrows: BTreeSet::new(),
            verified_zkvm_verdicts: BTreeMap::new(),
            active_loan_offers: BTreeMap::new(),
            cancelled_loan_offers: BTreeSet::new(),
            active_margin_positions: BTreeMap::new(),
            closed_margin_positions: BTreeSet::new(),
            syndicate_treasuries: BTreeMap::new(),
            syndicate_shares_minted: BTreeMap::new(),
            ibcv1_received_packets: BTreeSet::new(),
            ibcv1_refunded_packets: BTreeSet::new(),
            pending_ibcv1_packets: Vec::new(),
            next_ibcv1_sequence: BTreeMap::new(),
            legacy_v1_frozen: false,
            turnstile_window_bps: 0,
            turnstile_window_migrated: BTreeMap::new(),
            turnstile_breaker_tripped: false,
            spent_canonical_nullifiers: BTreeSet::new(),
            anchor_history,
            min_security_profile: SecurityProfile::Classical100,
            compute: Default::default(),
            da_pins: Default::default(),
            authorized_relayer_proofs: Default::default(),
            gov_registry: Default::default(),
            spent_nf_tree: crate::tree::IndexedNullifierTree::new(),
            fee_market: crate::fee_market::FeeMarket2dState::default(),
            recorded_swap_commitments: BTreeSet::new(),
            spent_nf_order: Vec::new(),
        }
    }

    /// Ensure `spent_nf_tree` matches `spent_canonical_nullifiers` (e.g. after postcard restore).
    pub fn ensure_spent_nf_tree_synced(&mut self) {
        let expected_len = self.spent_canonical_nullifiers.len() as u64 + 1;
        if self.spent_nf_tree.len() != expected_len {
            if !self.spent_nf_order.is_empty() {
                let mut tree = crate::tree::IndexedNullifierTree::from_ordered_nullifiers(
                    &self.spent_nf_order,
                );
                if tree.len() != expected_len {
                    for &nf in &self.spent_canonical_nullifiers {
                        let _ = tree.insert(nf);
                    }
                }
                self.spent_nf_tree = tree;
            } else {
                self.spent_nf_tree = crate::tree::IndexedNullifierTree::from_spent_set(
                    &self.spent_canonical_nullifiers,
                );
            }
        }
    }

    /// Obtain the snapshot non-membership witness for `spend_nf` at `scope`
    /// (`proposal_id`, `COMPANY_VOTE_SCOPE_BASE ^ proposal_id`, or `LQT_SCOPE_BASE ^ epoch`).
    pub fn snapshot_nf_witness(
        &self,
        scope: u64,
        spend_nf: &Nullifier,
    ) -> Option<crate::tree::NullifierNonMembershipWitness> {
        self.gov_registry
            .snapshot_nf_trees
            .get(&scope)
            .and_then(|t| t.non_membership_witness(spend_nf))
    }

    /// Obtain all IMT interval witnesses covering `prefix12` at `scope` (for privacy-preserving
    /// bucketed non-membership selection without sending `spend_nf` to the RPC server).
    pub fn snapshot_nf_bucket_12bit(
        &self,
        scope: u64,
        prefix12: u16,
    ) -> Option<Vec<crate::tree::NullifierNonMembershipWitness>> {
        self.gov_registry
            .snapshot_nf_trees
            .get(&scope)
            .map(|t| t.non_membership_bucket_12bit(prefix12))
    }

    /// Obtain the historical note commitment Merkle path at `position` as of `scope`'s snapshot.
    pub fn snapshot_note_witness(
        &self,
        scope: u64,
        position: u64,
    ) -> Option<crate::tree::MerklePath> {
        let (snap_len, edge_hashes) = self.gov_registry.snapshot_tree_meta.get(&scope)?;
        self.state_tree
            .witness_at_snapshot(position, *snap_len, edge_hashes)
    }

    /// Authorize a consensus-verified relayer bounty proof so the next `apply_tx_with_policy`
    /// may admit the matching `ExternalValueFlow::RelayerReward` (consumed atomically on apply).
    pub fn authorize_relayer_proof(&mut self, proof_hash: Hash32, amount_um: u64) {
        if proof_hash != [0u8; 32] && amount_um > 0 {
            self.authorized_relayer_proofs.insert(proof_hash, amount_um);
        }
    }

    pub fn set_min_security_profile(&mut self, profile: SecurityProfile) {
        self.min_security_profile = profile;
    }

    fn record_anchor(&mut self, root: Hash32) {
        if self.valid_anchors.insert(root) {
            self.anchor_history.push_back(root);
            while self.anchor_history.len() > MAX_VALID_ANCHORS {
                if let Some(oldest) = self.anchor_history.pop_front() {
                    self.valid_anchors.remove(&oldest);
                }
            }
        }
    }

    pub fn set_turnstile_cap(&mut self, asset_id: AssetId, max_supply: u64) {
        self.turnstile_caps.insert(asset_id, max_supply);
    }

    /// Configure the per-epoch velocity circuit breaker in bps of `turnstile_caps[asset]` (e.g. 1000 = 10%).
    pub fn set_turnstile_window_bps(&mut self, bps: u32) {
        self.turnstile_window_bps = bps.min(10_000);
    }

    /// Governance recovery hook after verifying an anomalous turnstile velocity spike.
    pub fn reset_turnstile_breaker(&mut self) {
        self.turnstile_breaker_tripped = false;
        self.turnstile_window_migrated.clear();
    }

    /// Rapid-governance kill switch for the legacy `penumbra-1` Groth16 pool.
    pub fn set_legacy_v1_frozen(&mut self, frozen: bool) {
        self.legacy_v1_frozen = frozen;
    }

    /// Deserialize `PqShieldedPool` from postcard bytes, falling back seamlessly to older
    /// snapshot layouts so live testnet notes are never lost across upgrades.
    pub fn from_postcard_compat(bytes: &[u8]) -> Option<Self> {
        if let Ok(v7) = crate::postcard_from_bytes_exact::<Self>(bytes) {
            return Some(v7);
        }
        #[derive(Deserialize)]
        struct PqShieldedPoolV6 {
            state_tree: PqStateTree,
            nullifiers: TachyonNullifierAccumulator,
            swap_outputs: BatchSwapOutputAccumulator,
            valid_anchors: BTreeSet<Hash32>,
            turnstile_caps: BTreeMap<AssetId, u64>,
            turnstile_migrated: BTreeMap<AssetId, u64>,
            penumbra1_spent_nfs: BTreeSet<Hash32>,
            frost_received_deposits: BTreeSet<(String, Hash32)>,
            pending_frost_withdrawals: Vec<PendingFrostWithdrawal>,
            ibcv2_received_packets: BTreeSet<(u64, u64)>,
            pending_ibcv2_packets: Vec<PendingIbcV2Packet>,
            next_ibcv2_sequence: u64,
            claimed_swaps: BTreeSet<Hash32>,
            closed_positions: BTreeSet<Hash32>,
            withdrawn_positions: BTreeSet<Hash32>,
            used_vote_nullifiers: BTreeSet<Hash32>,
            gov_tallies: BTreeMap<u64, GovTally>,
            delegated_by_validator: BTreeMap<Hash32, u128>,
            active_auctions: BTreeMap<Hash32, DutchAuctionRecord>,
            withdrawn_auctions: BTreeSet<Hash32>,
            active_escrows: BTreeMap<Hash32, ShieldedEscrowRecord>,
            settled_escrows: BTreeSet<Hash32>,
            verified_zkvm_verdicts: BTreeMap<Hash32, VerifiedZkVmVerdict>,
            active_loan_offers: BTreeMap<Hash32, ShieldedLoanOfferRecord>,
            cancelled_loan_offers: BTreeSet<Hash32>,
            active_margin_positions: BTreeMap<Hash32, ShieldedMarginPositionRecord>,
            closed_margin_positions: BTreeSet<Hash32>,
            syndicate_treasuries: BTreeMap<(Hash32, AssetId), u128>,
            syndicate_shares_minted: BTreeMap<Hash32, u128>,
            ibcv1_received_packets: BTreeSet<(String, u64)>,
            ibcv1_refunded_packets: BTreeSet<(String, u64)>,
            pending_ibcv1_packets: Vec<PendingIbcV1Packet>,
            next_ibcv1_sequence: BTreeMap<String, u64>,
            legacy_v1_frozen: bool,
            turnstile_window_bps: u32,
            turnstile_window_migrated: BTreeMap<AssetId, u64>,
            turnstile_breaker_tripped: bool,
            spent_canonical_nullifiers: BTreeSet<Nullifier>,
            anchor_history: VecDeque<Hash32>,
            min_security_profile: SecurityProfile,
        }
        if let Ok(v6) = crate::postcard_from_bytes_exact::<PqShieldedPoolV6>(bytes) {
            return Some(Self {
                state_tree: v6.state_tree,
                nullifiers: v6.nullifiers,
                swap_outputs: v6.swap_outputs,
                valid_anchors: v6.valid_anchors,
                turnstile_caps: v6.turnstile_caps,
                turnstile_migrated: v6.turnstile_migrated,
                penumbra1_spent_nfs: v6.penumbra1_spent_nfs,
                frost_received_deposits: v6.frost_received_deposits,
                pending_frost_withdrawals: v6.pending_frost_withdrawals,
                ibcv2_received_packets: v6.ibcv2_received_packets,
                pending_ibcv2_packets: v6.pending_ibcv2_packets,
                next_ibcv2_sequence: v6.next_ibcv2_sequence,
                claimed_swaps: v6.claimed_swaps,
                closed_positions: v6.closed_positions,
                withdrawn_positions: v6.withdrawn_positions,
                used_vote_nullifiers: v6.used_vote_nullifiers,
                gov_tallies: v6.gov_tallies,
                delegated_by_validator: v6.delegated_by_validator,
                active_auctions: v6.active_auctions,
                withdrawn_auctions: v6.withdrawn_auctions,
                active_escrows: v6.active_escrows,
                settled_escrows: v6.settled_escrows,
                verified_zkvm_verdicts: v6.verified_zkvm_verdicts,
                active_loan_offers: v6.active_loan_offers,
                cancelled_loan_offers: v6.cancelled_loan_offers,
                active_margin_positions: v6.active_margin_positions,
                closed_margin_positions: v6.closed_margin_positions,
                syndicate_treasuries: v6.syndicate_treasuries,
                syndicate_shares_minted: v6.syndicate_shares_minted,
                ibcv1_received_packets: v6.ibcv1_received_packets,
                ibcv1_refunded_packets: v6.ibcv1_refunded_packets,
                pending_ibcv1_packets: v6.pending_ibcv1_packets,
                next_ibcv1_sequence: v6.next_ibcv1_sequence,
                legacy_v1_frozen: v6.legacy_v1_frozen,
                turnstile_window_bps: v6.turnstile_window_bps,
                turnstile_window_migrated: v6.turnstile_window_migrated,
                turnstile_breaker_tripped: v6.turnstile_breaker_tripped,
                spent_canonical_nullifiers: v6.spent_canonical_nullifiers,
                anchor_history: v6.anchor_history,
                min_security_profile: v6.min_security_profile,
                compute: Default::default(),
                da_pins: Default::default(),
                authorized_relayer_proofs: Default::default(),
                gov_registry: Default::default(),
                spent_nf_tree: crate::tree::IndexedNullifierTree::new(),
                fee_market: crate::fee_market::FeeMarket2dState::default(),
                recorded_swap_commitments: BTreeSet::new(),
                spent_nf_order: Vec::new(),
            });
        }
        #[derive(Deserialize)]
        struct PqShieldedPoolV5 {
            state_tree: PqStateTree,
            nullifiers: TachyonNullifierAccumulator,
            swap_outputs: BatchSwapOutputAccumulator,
            valid_anchors: BTreeSet<Hash32>,
            turnstile_caps: BTreeMap<AssetId, u64>,
            turnstile_migrated: BTreeMap<AssetId, u64>,
            penumbra1_spent_nfs: BTreeSet<Hash32>,
            frost_received_deposits: BTreeSet<(String, Hash32)>,
            pending_frost_withdrawals: Vec<PendingFrostWithdrawal>,
            ibcv2_received_packets: BTreeSet<(u64, u64)>,
            pending_ibcv2_packets: Vec<PendingIbcV2Packet>,
            next_ibcv2_sequence: u64,
            claimed_swaps: BTreeSet<Hash32>,
            closed_positions: BTreeSet<Hash32>,
            withdrawn_positions: BTreeSet<Hash32>,
            used_vote_nullifiers: BTreeSet<Hash32>,
            gov_tallies: BTreeMap<u64, GovTally>,
            delegated_by_validator: BTreeMap<Hash32, u128>,
            active_auctions: BTreeMap<Hash32, DutchAuctionRecord>,
            withdrawn_auctions: BTreeSet<Hash32>,
            active_escrows: BTreeMap<Hash32, ShieldedEscrowRecord>,
            settled_escrows: BTreeSet<Hash32>,
            verified_zkvm_verdicts: BTreeMap<Hash32, VerifiedZkVmVerdict>,
            ibcv1_received_packets: BTreeSet<(String, u64)>,
            ibcv1_refunded_packets: BTreeSet<(String, u64)>,
            pending_ibcv1_packets: Vec<PendingIbcV1Packet>,
            next_ibcv1_sequence: BTreeMap<String, u64>,
            legacy_v1_frozen: bool,
            turnstile_window_bps: u32,
            turnstile_window_migrated: BTreeMap<AssetId, u64>,
            turnstile_breaker_tripped: bool,
            spent_canonical_nullifiers: BTreeSet<Nullifier>,
            anchor_history: VecDeque<Hash32>,
            min_security_profile: SecurityProfile,
        }
        if let Ok(v5) = crate::postcard_from_bytes_exact::<PqShieldedPoolV5>(bytes) {
            return Some(Self {
                state_tree: v5.state_tree,
                nullifiers: v5.nullifiers,
                swap_outputs: v5.swap_outputs,
                valid_anchors: v5.valid_anchors,
                turnstile_caps: v5.turnstile_caps,
                turnstile_migrated: v5.turnstile_migrated,
                penumbra1_spent_nfs: v5.penumbra1_spent_nfs,
                frost_received_deposits: v5.frost_received_deposits,
                pending_frost_withdrawals: v5.pending_frost_withdrawals,
                ibcv2_received_packets: v5.ibcv2_received_packets,
                pending_ibcv2_packets: v5.pending_ibcv2_packets,
                next_ibcv2_sequence: v5.next_ibcv2_sequence,
                claimed_swaps: v5.claimed_swaps,
                closed_positions: v5.closed_positions,
                withdrawn_positions: v5.withdrawn_positions,
                used_vote_nullifiers: v5.used_vote_nullifiers,
                gov_tallies: v5.gov_tallies,
                delegated_by_validator: v5.delegated_by_validator,
                active_auctions: v5.active_auctions,
                withdrawn_auctions: v5.withdrawn_auctions,
                active_escrows: v5.active_escrows,
                settled_escrows: v5.settled_escrows,
                verified_zkvm_verdicts: v5.verified_zkvm_verdicts,
                active_loan_offers: BTreeMap::new(),
                cancelled_loan_offers: BTreeSet::new(),
                active_margin_positions: BTreeMap::new(),
                closed_margin_positions: BTreeSet::new(),
                syndicate_treasuries: BTreeMap::new(),
                syndicate_shares_minted: BTreeMap::new(),
                ibcv1_received_packets: v5.ibcv1_received_packets,
                ibcv1_refunded_packets: v5.ibcv1_refunded_packets,
                pending_ibcv1_packets: v5.pending_ibcv1_packets,
                next_ibcv1_sequence: v5.next_ibcv1_sequence,
                legacy_v1_frozen: v5.legacy_v1_frozen,
                turnstile_window_bps: v5.turnstile_window_bps,
                turnstile_window_migrated: v5.turnstile_window_migrated,
                turnstile_breaker_tripped: v5.turnstile_breaker_tripped,
                spent_canonical_nullifiers: v5.spent_canonical_nullifiers,
                anchor_history: v5.anchor_history,
                min_security_profile: v5.min_security_profile,
                compute: Default::default(),
            da_pins: Default::default(),
            authorized_relayer_proofs: Default::default(),
            gov_registry: Default::default(),
            spent_nf_tree: crate::tree::IndexedNullifierTree::new(),
            fee_market: crate::fee_market::FeeMarket2dState::default(),
            recorded_swap_commitments: BTreeSet::new(),
            spent_nf_order: Vec::new(),
            });
        }
        #[derive(Deserialize)]
        struct PqShieldedPoolV4 {
            state_tree: PqStateTree,
            nullifiers: TachyonNullifierAccumulator,
            swap_outputs: BatchSwapOutputAccumulator,
            valid_anchors: BTreeSet<Hash32>,
            turnstile_caps: BTreeMap<AssetId, u64>,
            turnstile_migrated: BTreeMap<AssetId, u64>,
            penumbra1_spent_nfs: BTreeSet<Hash32>,
            frost_received_deposits: BTreeSet<(String, Hash32)>,
            pending_frost_withdrawals: Vec<PendingFrostWithdrawal>,
            ibcv2_received_packets: BTreeSet<(u64, u64)>,
            pending_ibcv2_packets: Vec<PendingIbcV2Packet>,
            next_ibcv2_sequence: u64,
            claimed_swaps: BTreeSet<Hash32>,
            closed_positions: BTreeSet<Hash32>,
            withdrawn_positions: BTreeSet<Hash32>,
            used_vote_nullifiers: BTreeSet<Hash32>,
            gov_tallies: BTreeMap<u64, GovTally>,
            delegated_by_validator: BTreeMap<Hash32, u128>,
            active_auctions: BTreeMap<Hash32, DutchAuctionRecord>,
            withdrawn_auctions: BTreeSet<Hash32>,
            ibcv1_received_packets: BTreeSet<(String, u64)>,
            ibcv1_refunded_packets: BTreeSet<(String, u64)>,
            pending_ibcv1_packets: Vec<PendingIbcV1Packet>,
            next_ibcv1_sequence: BTreeMap<String, u64>,
            legacy_v1_frozen: bool,
            turnstile_window_bps: u32,
            turnstile_window_migrated: BTreeMap<AssetId, u64>,
            turnstile_breaker_tripped: bool,
            spent_canonical_nullifiers: BTreeSet<Nullifier>,
            anchor_history: VecDeque<Hash32>,
            min_security_profile: SecurityProfile,
        }
        if let Ok(v4) = crate::postcard_from_bytes_exact::<PqShieldedPoolV4>(bytes) {
            return Some(Self {
                state_tree: v4.state_tree,
                nullifiers: v4.nullifiers,
                swap_outputs: v4.swap_outputs,
                valid_anchors: v4.valid_anchors,
                turnstile_caps: v4.turnstile_caps,
                turnstile_migrated: v4.turnstile_migrated,
                penumbra1_spent_nfs: v4.penumbra1_spent_nfs,
                frost_received_deposits: v4.frost_received_deposits,
                pending_frost_withdrawals: v4.pending_frost_withdrawals,
                ibcv2_received_packets: v4.ibcv2_received_packets,
                pending_ibcv2_packets: v4.pending_ibcv2_packets,
                next_ibcv2_sequence: v4.next_ibcv2_sequence,
                claimed_swaps: v4.claimed_swaps,
                closed_positions: v4.closed_positions,
                withdrawn_positions: v4.withdrawn_positions,
                used_vote_nullifiers: v4.used_vote_nullifiers,
                gov_tallies: v4.gov_tallies,
                delegated_by_validator: v4.delegated_by_validator,
                active_auctions: v4.active_auctions,
                withdrawn_auctions: v4.withdrawn_auctions,
                active_escrows: BTreeMap::new(),
                settled_escrows: BTreeSet::new(),
                verified_zkvm_verdicts: BTreeMap::new(),
                active_loan_offers: BTreeMap::new(),
                cancelled_loan_offers: BTreeSet::new(),
                active_margin_positions: BTreeMap::new(),
                closed_margin_positions: BTreeSet::new(),
                syndicate_treasuries: BTreeMap::new(),
                syndicate_shares_minted: BTreeMap::new(),
                ibcv1_received_packets: v4.ibcv1_received_packets,
                ibcv1_refunded_packets: v4.ibcv1_refunded_packets,
                pending_ibcv1_packets: v4.pending_ibcv1_packets,
                next_ibcv1_sequence: v4.next_ibcv1_sequence,
                legacy_v1_frozen: v4.legacy_v1_frozen,
                turnstile_window_bps: v4.turnstile_window_bps,
                turnstile_window_migrated: v4.turnstile_window_migrated,
                turnstile_breaker_tripped: v4.turnstile_breaker_tripped,
                spent_canonical_nullifiers: v4.spent_canonical_nullifiers,
                anchor_history: v4.anchor_history,
                min_security_profile: v4.min_security_profile,
                compute: Default::default(),
            da_pins: Default::default(),
            authorized_relayer_proofs: Default::default(),
            gov_registry: Default::default(),
            spent_nf_tree: crate::tree::IndexedNullifierTree::new(),
            fee_market: crate::fee_market::FeeMarket2dState::default(),
            recorded_swap_commitments: BTreeSet::new(),
            spent_nf_order: Vec::new(),
            });
        }
        #[derive(Deserialize)]
        struct PqShieldedPoolV3 {
            state_tree: PqStateTree,
            nullifiers: TachyonNullifierAccumulator,
            swap_outputs: BatchSwapOutputAccumulator,
            valid_anchors: BTreeSet<Hash32>,
            turnstile_caps: BTreeMap<AssetId, u64>,
            turnstile_migrated: BTreeMap<AssetId, u64>,
            penumbra1_spent_nfs: BTreeSet<Hash32>,
            frost_received_deposits: BTreeSet<(String, Hash32)>,
            pending_frost_withdrawals: Vec<PendingFrostWithdrawal>,
            ibcv2_received_packets: BTreeSet<(u64, u64)>,
            pending_ibcv2_packets: Vec<PendingIbcV2Packet>,
            next_ibcv2_sequence: u64,
            claimed_swaps: BTreeSet<Hash32>,
            closed_positions: BTreeSet<Hash32>,
            withdrawn_positions: BTreeSet<Hash32>,
            used_vote_nullifiers: BTreeSet<Hash32>,
            gov_tallies: BTreeMap<u64, GovTally>,
            delegated_by_validator: BTreeMap<Hash32, u128>,
            active_auctions: BTreeMap<Hash32, DutchAuctionRecord>,
            withdrawn_auctions: BTreeSet<Hash32>,
            ibcv1_received_packets: BTreeSet<(String, u64)>,
            ibcv1_refunded_packets: BTreeSet<(String, u64)>,
            pending_ibcv1_packets: Vec<PendingIbcV1Packet>,
            next_ibcv1_sequence: BTreeMap<String, u64>,
            legacy_v1_frozen: bool,
        }
        if let Ok(v3) = crate::postcard_from_bytes_exact::<PqShieldedPoolV3>(bytes) {
            return Some(Self {
                state_tree: v3.state_tree,
                nullifiers: v3.nullifiers,
                swap_outputs: v3.swap_outputs,
                valid_anchors: v3.valid_anchors,
                turnstile_caps: v3.turnstile_caps,
                turnstile_migrated: v3.turnstile_migrated,
                penumbra1_spent_nfs: v3.penumbra1_spent_nfs,
                frost_received_deposits: v3.frost_received_deposits,
                pending_frost_withdrawals: v3.pending_frost_withdrawals,
                ibcv2_received_packets: v3.ibcv2_received_packets,
                pending_ibcv2_packets: v3.pending_ibcv2_packets,
                next_ibcv2_sequence: v3.next_ibcv2_sequence,
                claimed_swaps: v3.claimed_swaps,
                closed_positions: v3.closed_positions,
                withdrawn_positions: v3.withdrawn_positions,
                used_vote_nullifiers: v3.used_vote_nullifiers,
                gov_tallies: v3.gov_tallies,
                delegated_by_validator: v3.delegated_by_validator,
                active_auctions: v3.active_auctions,
                withdrawn_auctions: v3.withdrawn_auctions,
                active_escrows: BTreeMap::new(),
                settled_escrows: BTreeSet::new(),
                verified_zkvm_verdicts: BTreeMap::new(),
                active_loan_offers: BTreeMap::new(),
                cancelled_loan_offers: BTreeSet::new(),
                active_margin_positions: BTreeMap::new(),
                closed_margin_positions: BTreeSet::new(),
                syndicate_treasuries: BTreeMap::new(),
                syndicate_shares_minted: BTreeMap::new(),
                ibcv1_received_packets: v3.ibcv1_received_packets,
                ibcv1_refunded_packets: v3.ibcv1_refunded_packets,
                pending_ibcv1_packets: v3.pending_ibcv1_packets,
                next_ibcv1_sequence: v3.next_ibcv1_sequence,
                legacy_v1_frozen: v3.legacy_v1_frozen,
                turnstile_window_bps: 0,
                turnstile_window_migrated: BTreeMap::new(),
                turnstile_breaker_tripped: false,
                spent_canonical_nullifiers: BTreeSet::new(),
                anchor_history: VecDeque::new(),
                min_security_profile: SecurityProfile::Classical100,
                compute: Default::default(),
            da_pins: Default::default(),
            authorized_relayer_proofs: Default::default(),
            gov_registry: Default::default(),
            spent_nf_tree: crate::tree::IndexedNullifierTree::new(),
            fee_market: crate::fee_market::FeeMarket2dState::default(),
            recorded_swap_commitments: BTreeSet::new(),
            spent_nf_order: Vec::new(),
            });
        }
        #[derive(Deserialize)]
        struct PqShieldedPoolV2 {
            state_tree: PqStateTree,
            nullifiers: TachyonNullifierAccumulator,
            swap_outputs: BatchSwapOutputAccumulator,
            valid_anchors: BTreeSet<Hash32>,
            turnstile_caps: BTreeMap<AssetId, u64>,
            turnstile_migrated: BTreeMap<AssetId, u64>,
            penumbra1_spent_nfs: BTreeSet<Hash32>,
            frost_received_deposits: BTreeSet<(String, Hash32)>,
            pending_frost_withdrawals: Vec<PendingFrostWithdrawal>,
            ibcv2_received_packets: BTreeSet<(u64, u64)>,
            pending_ibcv2_packets: Vec<PendingIbcV2Packet>,
            next_ibcv2_sequence: u64,
            claimed_swaps: BTreeSet<Hash32>,
            closed_positions: BTreeSet<Hash32>,
            withdrawn_positions: BTreeSet<Hash32>,
            used_vote_nullifiers: BTreeSet<Hash32>,
            gov_tallies: BTreeMap<u64, GovTally>,
            delegated_by_validator: BTreeMap<Hash32, u128>,
            active_auctions: BTreeMap<Hash32, DutchAuctionRecord>,
            withdrawn_auctions: BTreeSet<Hash32>,
        }
        if let Ok(v2) = crate::postcard_from_bytes_exact::<PqShieldedPoolV2>(bytes) {
            return Some(Self {
                state_tree: v2.state_tree,
                nullifiers: v2.nullifiers,
                swap_outputs: v2.swap_outputs,
                valid_anchors: v2.valid_anchors,
                turnstile_caps: v2.turnstile_caps,
                turnstile_migrated: v2.turnstile_migrated,
                penumbra1_spent_nfs: v2.penumbra1_spent_nfs,
                frost_received_deposits: v2.frost_received_deposits,
                pending_frost_withdrawals: v2.pending_frost_withdrawals,
                ibcv2_received_packets: v2.ibcv2_received_packets,
                pending_ibcv2_packets: v2.pending_ibcv2_packets,
                next_ibcv2_sequence: v2.next_ibcv2_sequence,
                claimed_swaps: v2.claimed_swaps,
                closed_positions: v2.closed_positions,
                withdrawn_positions: v2.withdrawn_positions,
                used_vote_nullifiers: v2.used_vote_nullifiers,
                gov_tallies: v2.gov_tallies,
                delegated_by_validator: v2.delegated_by_validator,
                active_auctions: v2.active_auctions,
                withdrawn_auctions: v2.withdrawn_auctions,
                active_escrows: BTreeMap::new(),
                settled_escrows: BTreeSet::new(),
                verified_zkvm_verdicts: BTreeMap::new(),
                active_loan_offers: BTreeMap::new(),
                cancelled_loan_offers: BTreeSet::new(),
                active_margin_positions: BTreeMap::new(),
                closed_margin_positions: BTreeSet::new(),
                syndicate_treasuries: BTreeMap::new(),
                syndicate_shares_minted: BTreeMap::new(),
                ibcv1_received_packets: BTreeSet::new(),
                ibcv1_refunded_packets: BTreeSet::new(),
                pending_ibcv1_packets: Vec::new(),
                next_ibcv1_sequence: BTreeMap::new(),
                legacy_v1_frozen: false,
                turnstile_window_bps: 0,
                turnstile_window_migrated: BTreeMap::new(),
                turnstile_breaker_tripped: false,
                spent_canonical_nullifiers: BTreeSet::new(),
                anchor_history: VecDeque::new(),
                min_security_profile: SecurityProfile::Classical100,
                compute: Default::default(),
            da_pins: Default::default(),
            authorized_relayer_proofs: Default::default(),
            gov_registry: Default::default(),
            spent_nf_tree: crate::tree::IndexedNullifierTree::new(),
            fee_market: crate::fee_market::FeeMarket2dState::default(),
            recorded_swap_commitments: BTreeSet::new(),
            spent_nf_order: Vec::new(),
            });
        }
        #[derive(Deserialize)]
        struct PqShieldedPoolV1 {
            state_tree: PqStateTree,
            nullifiers: TachyonNullifierAccumulator,
            swap_outputs: BatchSwapOutputAccumulator,
            valid_anchors: BTreeSet<Hash32>,
            turnstile_caps: BTreeMap<AssetId, u64>,
            turnstile_migrated: BTreeMap<AssetId, u64>,
            penumbra1_spent_nfs: BTreeSet<Hash32>,
            frost_received_deposits: BTreeSet<(String, Hash32)>,
            pending_frost_withdrawals: Vec<PendingFrostWithdrawal>,
            ibcv2_received_packets: BTreeSet<(u64, u64)>,
            pending_ibcv2_packets: Vec<PendingIbcV2Packet>,
            next_ibcv2_sequence: u64,
        }
        crate::postcard_from_bytes_exact::<PqShieldedPoolV1>(bytes)
            .ok()
            .map(|v1| Self {
                state_tree: v1.state_tree,
                nullifiers: v1.nullifiers,
                swap_outputs: v1.swap_outputs,
                valid_anchors: v1.valid_anchors,
                turnstile_caps: v1.turnstile_caps,
                turnstile_migrated: v1.turnstile_migrated,
                penumbra1_spent_nfs: v1.penumbra1_spent_nfs,
                frost_received_deposits: v1.frost_received_deposits,
                pending_frost_withdrawals: v1.pending_frost_withdrawals,
                ibcv2_received_packets: v1.ibcv2_received_packets,
                pending_ibcv2_packets: v1.pending_ibcv2_packets,
                next_ibcv2_sequence: v1.next_ibcv2_sequence,
                claimed_swaps: BTreeSet::new(),
                closed_positions: BTreeSet::new(),
                withdrawn_positions: BTreeSet::new(),
                used_vote_nullifiers: BTreeSet::new(),
                gov_tallies: BTreeMap::new(),
                delegated_by_validator: BTreeMap::new(),
                active_auctions: BTreeMap::new(),
                withdrawn_auctions: BTreeSet::new(),
                active_escrows: BTreeMap::new(),
                settled_escrows: BTreeSet::new(),
                verified_zkvm_verdicts: BTreeMap::new(),
                active_loan_offers: BTreeMap::new(),
                cancelled_loan_offers: BTreeSet::new(),
                active_margin_positions: BTreeMap::new(),
                closed_margin_positions: BTreeSet::new(),
                syndicate_treasuries: BTreeMap::new(),
                syndicate_shares_minted: BTreeMap::new(),
                ibcv1_received_packets: BTreeSet::new(),
                ibcv1_refunded_packets: BTreeSet::new(),
                pending_ibcv1_packets: Vec::new(),
                next_ibcv1_sequence: BTreeMap::new(),
                legacy_v1_frozen: false,
                turnstile_window_bps: 0,
                turnstile_window_migrated: BTreeMap::new(),
                turnstile_breaker_tripped: false,
                spent_canonical_nullifiers: BTreeSet::new(),
                anchor_history: VecDeque::new(),
                min_security_profile: SecurityProfile::Classical100,
                compute: Default::default(),
            da_pins: Default::default(),
            authorized_relayer_proofs: Default::default(),
            gov_registry: Default::default(),
            spent_nf_tree: crate::tree::IndexedNullifierTree::new(),
            fee_market: crate::fee_market::FeeMarket2dState::default(),
            recorded_swap_commitments: BTreeSet::new(),
            spent_nf_order: Vec::new(),
            })
    }

    fn recorded_swap_commitments_digest(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(8 + self.recorded_swap_commitments.len() * 32);
        buf.extend_from_slice(&(self.recorded_swap_commitments.len() as u64).to_le_bytes());
        for c in &self.recorded_swap_commitments {
            buf.extend_from_slice(c);
        }
        crate::keys::blake3_hash(b"penumbra2-recorded-swap-commitments-v1", &buf)
    }

    /// Canonical 32-byte cryptographic state root of the entire `PqShieldedPool`
    /// committed atomically inside Cnidarium's JMT (`pq_pool/state_root`) every block so
    /// `Header.app_hash` authenticates the PQ shielded pool!
    pub fn state_commitment(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(200);
        buf.extend_from_slice(&self.state_tree.root());
        buf.extend_from_slice(&self.state_tree.len().to_le_bytes());
        buf.extend_from_slice(&self.nullifiers.current_epoch.to_le_bytes());
        buf.extend_from_slice(&self.nullifiers.historical_accumulator_root);
        buf.extend_from_slice(&(self.spent_canonical_nullifiers.len() as u64).to_le_bytes());
        buf.extend_from_slice(&(self.active_escrows.len() as u64).to_le_bytes());
        buf.extend_from_slice(&(self.active_loan_offers.len() as u64).to_le_bytes());
        buf.extend_from_slice(&(self.active_margin_positions.len() as u64).to_le_bytes());
        buf.extend_from_slice(&(self.syndicate_treasuries.len() as u64).to_le_bytes());
        buf.push(u8::from(self.legacy_v1_frozen));
        buf.push(u8::from(self.turnstile_breaker_tripped));
        buf.extend_from_slice(&self.recorded_swap_commitments_digest());
        for opt in [
            self.compute.commitment(),
            self.da_pins.commitment(),
            self.gov_registry.commitment(),
            self.fee_market.commitment(),
        ] {
            match opt {
                Some(c) => {
                    buf.push(1u8);
                    buf.extend_from_slice(&c);
                }
                None => buf.push(0u8),
            }
        }
        crate::keys::blake3_hash(b"penumbra2-pq-pool-state-root-v1", &buf)
    }

    /// Legacy pre-upgrade `pq_pool/state_root` formula (omits `recorded_swap_commitments_digest`,
    /// option tags, and `fee_market`, and uses `legacy_commitment_v1` for sub-registries).
    pub fn legacy_state_commitment_v1(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&self.state_tree.root());
        buf.extend_from_slice(&self.state_tree.len().to_le_bytes());
        buf.extend_from_slice(&self.nullifiers.current_epoch.to_le_bytes());
        buf.extend_from_slice(&self.nullifiers.historical_accumulator_root);
        buf.extend_from_slice(&(self.spent_canonical_nullifiers.len() as u64).to_le_bytes());
        buf.extend_from_slice(&(self.active_escrows.len() as u64).to_le_bytes());
        buf.extend_from_slice(&(self.active_loan_offers.len() as u64).to_le_bytes());
        buf.extend_from_slice(&(self.active_margin_positions.len() as u64).to_le_bytes());
        buf.extend_from_slice(&(self.syndicate_treasuries.len() as u64).to_le_bytes());
        buf.push(u8::from(self.legacy_v1_frozen));
        buf.push(u8::from(self.turnstile_breaker_tripped));
        if let Some(c) = self.compute.legacy_commitment_v1() {
            buf.extend_from_slice(&c);
        }
        if let Some(c) = self.da_pins.legacy_commitment_v1() {
            buf.extend_from_slice(&c);
        }
        if let Some(c) = self.gov_registry.legacy_commitment_v1() {
            buf.extend_from_slice(&c);
        }
        crate::keys::blake3_hash(b"penumbra2-pq-pool-state-root-v1", &buf)
    }

    /// Update the consensus block height tracked for governance voting windows, spend heights,
    /// and the compute market simultaneously so the two views can never drift apart.
    pub fn set_block_height(&mut self, height: u64) {
        self.gov_registry.current_height = height;
        self.compute.height = height;
    }

    /// Check that `tx` satisfies the active 2D dynamic fee market (`prove_slots` × `da_kib`).
    /// Always returns `Ok(PqFeeTier::Low)` while the fee market is disabled.
    pub fn check_tx_fee_2d(
        &self,
        tx: &PqTransaction,
        tx_bytes: usize,
    ) -> Result<crate::fee_market::PqFeeTier, PqPoolError> {
        self.fee_market
            .check_tx_fee(tx, tx_bytes, crate::keys::asset_id_from_denom("upenumbra"))
    }

    /// Advance the 2D dynamic fee market after a finalized block and accumulate burned fees.
    pub fn step_fee_market_block(
        &mut self,
        height: u64,
        used_prove_slots: u64,
        used_da_bytes: u64,
        fees_burned_um: u64,
    ) {
        self.fee_market
            .step_block(height, used_prove_slots, used_da_bytes, fees_burned_um);
    }

    /// Monotonically advance the consensus block height, rejecting any regression.
    pub fn advance_block_height(&mut self, height: u64) -> Result<(), PqPoolError> {
        if height < self.gov_registry.current_height || height < self.compute.height {
            return Err(PqPoolError::ConstraintUnsatisfied(
                "block height regression".into(),
            ));
        }
        self.set_block_height(height);
        Ok(())
    }

    /// Register a protocol or Permanent Company (VOC) governance proposal anchored at the current
    /// `state_tree.root()`, preventing post-start transfer-and-revote and pre-spent note voting.
    pub fn register_gov_proposal(
        &mut self,
        proposal_id: u64,
        start_height: u64,
        end_height: u64,
        eligible_asset: Option<AssetId>,
    ) -> Result<GovProposalSnapshot, PqPoolError> {
        if start_height == 0 || end_height < start_height {
            return Err(PqPoolError::ConstraintUnsatisfied(
                "proposal start_height must be > 0 and <= end_height".into(),
            ));
        }
        if self.gov_registry.proposals.contains_key(&proposal_id) {
            return Err(PqPoolError::NullifierAlreadySpent);
        }
        self.ensure_spent_nf_tree_synced();
        let snap = GovProposalSnapshot {
            proposal_id,
            snapshot_anchor: self.state_tree.root(),
            snapshot_nf_root: self.spent_nf_tree.root(),
            start_height,
            end_height,
            eligible_asset,
        };
        self.gov_registry.proposals.insert(proposal_id, snap.clone());
        self.gov_registry
            .snapshot_nf_trees
            .insert(proposal_id, self.spent_nf_tree.clone());
        self.gov_registry
            .snapshot_tree_meta
            .insert(proposal_id, self.state_tree.snapshot_edge_hashes());
        Ok(snap)
    }

    /// Register an LQT epoch snapshot anchor and indexed nullifier root at `start_height`.
    pub fn register_lqt_epoch_snapshot(&mut self, epoch_index: u64, start_height: u64) -> Hash32 {
        self.ensure_spent_nf_tree_synced();
        let anchor = self.state_tree.root();
        let nf_root = self.spent_nf_tree.root();
        let scope = crate::tx::LQT_SCOPE_BASE ^ epoch_index;
        let entry = self
            .gov_registry
            .lqt_epoch_anchors
            .entry(epoch_index)
            .or_insert((anchor, nf_root, start_height));
        self.gov_registry
            .snapshot_nf_trees
            .entry(scope)
            .or_insert_with(|| self.spent_nf_tree.clone());
        self.gov_registry
            .snapshot_tree_meta
            .entry(scope)
            .or_insert_with(|| self.state_tree.snapshot_edge_hashes());
        entry.0
    }

    /// Verify and apply a `penumbra-2` transaction atomically under default devnet policy.
    #[deprecated(note = "use apply_tx_with_policy with explicit TxApplyPolicy")]
    pub fn apply_tx(&mut self, tx: &PqTransaction) -> Result<TxVerifyMetrics, PqPoolError> {
        self.apply_tx_with_policy(tx, TxApplyPolicy::devnet())
    }

    fn check_tx_policy(&self, tx: &PqTransaction, policy: TxApplyPolicy) -> Result<(), PqPoolError> {
        if tx.body.profile < policy.min_security_profile {
            return Err(PqPoolError::SecurityProfileTooLow);
        }
        if !policy.allow_privileged_mints && tx_contains_privileged_mint(tx) {
            return Err(PqPoolError::UnauthorizedPrivilegedMint);
        }
        // The migration channel is written only by consensus (v1 burn -> queued mint). A public
        // flow naming it could squat a (channel, seq) slot and make the real mint fail after the
        // user already burned on penumbra-1.
        if tx.body.external_flows.iter().any(|f| match f {
            ExternalValueFlow::IbcV1Mint { channel_id, .. }
            | ExternalValueFlow::IbcV1TimeoutRefund { channel_id, .. }
            | ExternalValueFlow::IbcV1Withdrawal { channel_id, .. } => channel_id == PQ_MIGRATION_CHANNEL,
            _ => false,
        }) {
            return Err(PqPoolError::ConstraintUnsatisfied(
                "the penumbra-2 migration channel is reserved for consensus mints".into(),
            ));
        }
        if !policy.allow_public_migration
            && tx.body.external_flows.iter().any(|f| matches!(f, ExternalValueFlow::PoolMigrateIn { .. }))
        {
            return Err(PqPoolError::ConstraintUnsatisfied(
                "PoolMigrateIn is consensus-only: migrate by burning on penumbra-1 with an Ics20Withdrawal \
                 on the penumbra-2 migration channel"
                    .into(),
            ));
        }
        // Enforce Tachyon active-epoch binding so spends from pruned epochs can NEVER replay!
        if tx.body.epoch != self.nullifiers.current_epoch {
            return Err(PqPoolError::InvalidEpoch {
                expected: self.nullifiers.current_epoch,
                got: tx.body.epoch,
            });
        }
        for flow in &tx.body.external_flows {
            match flow {
                ExternalValueFlow::StakeUndelegate { start_epoch, .. } => {
                    if *start_epoch != self.nullifiers.current_epoch {
                        return Err(PqPoolError::InvalidEpoch {
                            expected: self.nullifiers.current_epoch,
                            got: *start_epoch,
                        });
                    }
                }
                ExternalValueFlow::StakeUndelegateClaim { .. }
                | ExternalValueFlow::GovernanceDelegatorVote { .. }
                | ExternalValueFlow::LqtVote { .. }
                    if !(policy.allow_experimental_defi_flows
                        || self.gov_registry.config.enable_staking_governance) =>
                {
                    return Err(PqPoolError::UnauthorizedPrivilegedMint);
                }
                ExternalValueFlow::CompanyProposalVote { .. }
                    if !(policy.allow_experimental_defi_flows
                        || self.gov_registry.config.enable_token_factory) =>
                {
                    return Err(PqPoolError::UnauthorizedPrivilegedMint);
                }
                ExternalValueFlow::EscrowZkSettle { .. }
                | ExternalValueFlow::EscrowOpen { .. }
                | ExternalValueFlow::EscrowRelease { .. }
                    if !(policy.allow_experimental_defi_flows
                        || self.gov_registry.config.enable_escrow) =>
                {
                    return Err(PqPoolError::UnauthorizedPrivilegedMint);
                }
                ExternalValueFlow::LoanOfferOpen { .. }
                | ExternalValueFlow::LoanOfferCancel { .. }
                | ExternalValueFlow::MarginPositionOpen { .. }
                | ExternalValueFlow::MarginPositionClose { .. }
                    if !(policy.allow_experimental_defi_flows
                        || self.gov_registry.config.enable_lending_margin) =>
                {
                    return Err(PqPoolError::UnauthorizedPrivilegedMint);
                }
                ExternalValueFlow::SyndicateSubscribe { .. }
                | ExternalValueFlow::SyndicateRedeem { .. }
                    if !(policy.allow_experimental_defi_flows
                        || self.gov_registry.config.enable_syndicates
                        || self.gov_registry.config.enable_token_factory) =>
                {
                    return Err(PqPoolError::UnauthorizedPrivilegedMint);
                }
                ExternalValueFlow::DexPositionOpen { .. }
                | ExternalValueFlow::DexPositionClose { .. }
                | ExternalValueFlow::DutchAuctionSchedule { .. }
                | ExternalValueFlow::DutchAuctionWithdraw { .. }
                    if !(policy.allow_experimental_defi_flows
                        || self.gov_registry.config.enable_dex_auctions) =>
                {
                    return Err(PqPoolError::UnauthorizedPrivilegedMint);
                }
                ExternalValueFlow::DexSwapClaim { .. } if !policy.allow_unverified_dex_claims => {
                    return Err(PqPoolError::UnauthorizedPrivilegedMint);
                }
                ExternalValueFlow::DexPositionWithdraw { r1, r2, .. }
                    if !policy.allow_unverified_dex_claims && (*r1 > 0 || *r2 > 0) =>
                {
                    return Err(PqPoolError::UnauthorizedPrivilegedMint);
                }
                ExternalValueFlow::DutchAuctionWithdraw { output_amount, .. }
                    if !policy.allow_unverified_dex_claims && *output_amount > 0 =>
                {
                    return Err(PqPoolError::UnauthorizedPrivilegedMint);
                }
                _ => {}
            }
        }
        if policy.require_recorded_swap_output {
            for flow in &tx.body.external_flows {
                if let ExternalValueFlow::DexSwapClaim {
                    swap_commitment, ..
                } = flow
                {
                    if *swap_commitment == [0u8; 32]
                        || !self.recorded_swap_commitments.contains(swap_commitment)
                    {
                        return Err(PqPoolError::UnknownSwapOutput);
                    }
                }
            }
        }
        Ok(())
    }

    /// Verify and apply a `penumbra-2` transaction atomically under explicit `TxApplyPolicy`
    /// (`TxApplyPolicy::mainnet()` rejects all public privileged mints, enforces unbonding maturity,
    /// and checks recorded DEX batch swap outputs).
    pub fn apply_tx_with_policy(
        &mut self,
        tx: &PqTransaction,
        policy: TxApplyPolicy,
    ) -> Result<TxVerifyMetrics, PqPoolError> {
        self.check_tx_policy(tx, policy)?;
        let metrics = verify_tx_independent_with_min_profile(
            tx,
            &self.valid_anchors,
            self.min_security_profile,
            |nf| self.nullifiers.contains_active(nf) || self.spent_canonical_nullifiers.contains(nf),
        )?;
        self.apply_tx_commit(tx, policy, metrics, false)
    }

    /// Commit a transaction whose cryptographic proof (`verify_tx_independent_with_min_profile`)
    /// was already verified in parallel against a snapshot of `(valid_anchors, min_security_profile)`.
    ///
    /// Re-checks `min_security_profile`, `valid_anchors`, and within-tx + cross-tx nullifier
    /// uniqueness sequentially before mutating any pool state.
    pub fn apply_tx_preverified(
        &mut self,
        tx: &PqTransaction,
        policy: TxApplyPolicy,
        metrics: TxVerifyMetrics,
    ) -> Result<TxVerifyMetrics, PqPoolError> {
        if tx.body.profile < self.min_security_profile {
            return Err(PqPoolError::SecurityProfileTooLow);
        }
        if !self.valid_anchors.contains(&tx.body.anchor_root) {
            return Err(PqPoolError::UnknownAnchor);
        }
        let mut seen_nfs: BTreeSet<Hash32> = BTreeSet::new();
        for nf in &tx.body.nullifiers {
            if !seen_nfs.insert(*nf)
                || self.nullifiers.contains_active(nf)
                || self.spent_canonical_nullifiers.contains(nf)
            {
                return Err(PqPoolError::NullifierAlreadySpent);
            }
        }
        self.apply_tx_commit(tx, policy, metrics, false)
    }

    /// Commit a preverified transaction while deferring `state_tree` internal-node hashing and
    /// `record_anchor` until [`Self::flush_deferred_state_tree`] is called once per block.
    pub fn apply_tx_preverified_deferred(
        &mut self,
        tx: &PqTransaction,
        policy: TxApplyPolicy,
        metrics: TxVerifyMetrics,
    ) -> Result<TxVerifyMetrics, PqPoolError> {
        if tx.body.profile < self.min_security_profile {
            return Err(PqPoolError::SecurityProfileTooLow);
        }
        if !self.valid_anchors.contains(&tx.body.anchor_root) {
            return Err(PqPoolError::UnknownAnchor);
        }
        let mut seen_nfs: BTreeSet<Hash32> = BTreeSet::new();
        for nf in &tx.body.nullifiers {
            if !seen_nfs.insert(*nf)
                || self.nullifiers.contains_active(nf)
                || self.spent_canonical_nullifiers.contains(nf)
            {
                return Err(PqPoolError::NullifierAlreadySpent);
            }
        }
        self.apply_tx_commit(tx, policy, metrics, true)
    }

    /// Recompute deferred `state_tree` internal nodes starting from `start_pos` and record
    /// the resulting end-of-block anchor root once (avoiding intra-block anchor eviction).
    pub fn flush_deferred_state_tree(&mut self, start_pos: u64) {
        self.state_tree.recompute_range(start_pos);
        self.record_anchor(self.state_tree.root());
    }

    fn apply_tx_commit(
        &mut self,
        tx: &PqTransaction,
        policy: TxApplyPolicy,
        metrics: TxVerifyMetrics,
        defer_tree: bool,
    ) -> Result<TxVerifyMetrics, PqPoolError> {
        self.check_tx_policy(tx, policy)?;
        // Enforce StakeUndelegateClaim maturity strictly AFTER ZK proof verification (blocks
        // pre-proof O(epoch) hash-scan DoS while preserving unbonding delay invariants).
        if policy.allow_experimental_defi_flows
            || self.gov_registry.config.enable_staking_governance
        {
            for flow in &tx.body.external_flows {
                if let ExternalValueFlow::StakeUndelegateClaim {
                    validator_id,
                    unbonding_asset_id,
                    ..
                } = flow
                {
                    let cur = self.nullifiers.current_epoch;
                    let max_mature = cur.checked_sub(policy.min_unbonding_epochs);
                    let is_mature = match max_mature {
                        None => false,
                        Some(m) => (0..=m).any(|e| {
                            crate::keys::unbonding_asset_id(validator_id, e) == *unbonding_asset_id
                        }),
                    };
                    if !is_mature {
                        return Err(PqPoolError::UnbondingNotMature {
                            start_epoch: cur,
                            current_epoch: cur,
                            required_delay: policy.min_unbonding_epochs,
                        });
                    }
                }
            }
        }
        // Guard state commitment tree capacity before mutating anything.
        if self
            .state_tree
            .len()
            .saturating_add(tx.body.output_commitments.len() as u64)
            > MAX_TREE_LEAVES
        {
            return Err(PqPoolError::TreeFull);
        }

        // Atomic pre-commit validation across ALL flows (blocks cross-tx AND within-tx replay/cap bypass!)
        let mut seen_p1_nfs: BTreeSet<Hash32> = BTreeSet::new();
        let mut seen_frost_deposits: BTreeSet<(String, Hash32)> = BTreeSet::new();
        let mut seen_ibcv2_packets: BTreeSet<(u64, u64)> = BTreeSet::new();
        let mut seen_ibcv1_packets: BTreeSet<(String, u64)> = BTreeSet::new();
        let mut seen_ibcv1_refunds: BTreeSet<(String, u64)> = BTreeSet::new();
        let mut seen_claimed_swaps: BTreeSet<Hash32> = BTreeSet::new();
        let mut seen_closed_pos: BTreeSet<Hash32> = BTreeSet::new();
        let mut seen_withdrawn_pos: BTreeSet<Hash32> = BTreeSet::new();
        let mut seen_vote_nfs: BTreeSet<Hash32> = BTreeSet::new();
        let mut seen_scheduled_auctions: BTreeSet<Hash32> = BTreeSet::new();
        let mut seen_withdrawn_auctions: BTreeSet<Hash32> = BTreeSet::new();
        let mut seen_opened_escrows: BTreeSet<Hash32> = BTreeSet::new();
        let mut seen_settled_escrows: BTreeSet<Hash32> = BTreeSet::new();
        let mut seen_da_pins: BTreeSet<Hash32> = BTreeSet::new();
        let mut seen_da_unpins: BTreeSet<Hash32> = BTreeSet::new();
        let mut seen_relayer_proofs: BTreeSet<Hash32> = BTreeSet::new();
        let mut seen_opened_loans: BTreeSet<Hash32> = BTreeSet::new();
        let mut seen_cancelled_loans: BTreeSet<Hash32> = BTreeSet::new();
        let mut seen_opened_margin: BTreeSet<Hash32> = BTreeSet::new();
        let mut seen_closed_margin: BTreeSet<Hash32> = BTreeSet::new();
        let mut batch_offer_borrows: BTreeMap<Hash32, u64> = BTreeMap::new();
        let mut batch_syn_sub_quote: BTreeMap<(Hash32, AssetId), u128> = BTreeMap::new();
        let mut batch_syn_sub_shares: BTreeMap<Hash32, u128> = BTreeMap::new();
        let mut batch_syn_quote_asset: BTreeMap<Hash32, AssetId> = BTreeMap::new();
        let mut seen_syn_sub_tokens: BTreeSet<Hash32> = BTreeSet::new();
        let mut batch_syn_redeem_quote: BTreeMap<(Hash32, AssetId), u128> = BTreeMap::new();
        let mut batch_syn_redeem_shares: BTreeMap<Hash32, u128> = BTreeMap::new();
        let mut seen_syn_redeem_tokens: BTreeSet<Hash32> = BTreeSet::new();
        let mut batch_migrated: BTreeMap<AssetId, u128> = BTreeMap::new();

        for flow in &tx.body.external_flows {
            match flow {
                ExternalValueFlow::PoolMigrateIn {
                    asset_id,
                    amount,
                    penumbra1_nullifier,
                } => {
                    if self.legacy_v1_frozen {
                        return Err(PqPoolError::LegacyPoolFrozen);
                    }
                    if self.turnstile_breaker_tripped {
                        return Err(PqPoolError::TurnstileBreakerTripped);
                    }
                    if self.penumbra1_spent_nfs.contains(penumbra1_nullifier)
                        || !seen_p1_nfs.insert(*penumbra1_nullifier)
                    {
                        return Err(PqPoolError::NullifierAlreadySpent);
                    }
                    let acc = batch_migrated.entry(*asset_id).or_default();
                    *acc = acc.saturating_add(*amount as u128);
                    // Fail-closed whenever turnstile caps are configured: unlisted assets are rejected!
                    let cap_opt = if self.turnstile_caps.is_empty() {
                        None
                    } else {
                        Some(
                            *self
                                .turnstile_caps
                                .get(asset_id)
                                .ok_or(PqPoolError::TurnstileCapExceeded)?,
                        )
                    };
                    if let Some(cap) = cap_opt {
                        let cur = self.turnstile_migrated.get(asset_id).copied().unwrap_or(0) as u128;
                        if cur.saturating_add(*acc) > cap as u128 {
                            return Err(PqPoolError::TurnstileCapExceeded);
                        }
                        if self.turnstile_window_bps > 0 {
                            let max_window =
                                ((cap as u128).saturating_mul(self.turnstile_window_bps as u128) / 10_000).max(1);
                            let win_cur = self
                                .turnstile_window_migrated
                                .get(asset_id)
                                .copied()
                                .unwrap_or(0) as u128;
                            if win_cur.saturating_add(*acc) > max_window {
                                // Atomic rejection: never mutate pool state on a rejected tx!
                                return Err(PqPoolError::TurnstileBreakerTripped);
                            }
                        }
                    }
                }
                ExternalValueFlow::FrostBridgeMint {
                    chain_tag,
                    source_txid,
                    amount,
                    ..
                } => {
                    if *amount == 0 {
                        return Err(PqPoolError::ZeroAmountFlow);
                    }
                    let key = (chain_tag.clone(), *source_txid);
                    if self.frost_received_deposits.contains(&key)
                        || !seen_frost_deposits.insert(key)
                    {
                        return Err(PqPoolError::DuplicateBridgeDeposit);
                    }
                }
                ExternalValueFlow::IbcV2EvmMint {
                    evm_chain_id,
                    packet_seq,
                    amount,
                    ..
                } => {
                    if *amount == 0 {
                        return Err(PqPoolError::ZeroAmountFlow);
                    }
                    // Reserve bit 63 for RelayerReward replay-key domain separation.
                    if (*evm_chain_id & (1u64 << 63)) != 0 {
                        return Err(PqPoolError::ConstraintUnsatisfied(
                            "evm_chain_id bit 63 is reserved".into(),
                        ));
                    }
                    let key = (*evm_chain_id, *packet_seq);
                    if self.ibcv2_received_packets.contains(&key)
                        || !seen_ibcv2_packets.insert(key)
                    {
                        return Err(PqPoolError::NullifierAlreadySpent);
                    }
                }
                ExternalValueFlow::IbcV1Mint {
                    channel_id,
                    packet_seq,
                    ..
                } => {
                    let key = (channel_id.clone(), *packet_seq);
                    if self.ibcv1_received_packets.contains(&key)
                        || !seen_ibcv1_packets.insert(key)
                    {
                        return Err(PqPoolError::DuplicateIbcPacket);
                    }
                }
                ExternalValueFlow::IbcV1TimeoutRefund {
                    channel_id,
                    packet_seq,
                    asset_id,
                    amount,
                } => {
                    let key = (channel_id.clone(), *packet_seq);
                    if self.ibcv1_refunded_packets.contains(&key)
                        || !seen_ibcv1_refunds.insert(key)
                    {
                        return Err(PqPoolError::DuplicateIbcPacket);
                    }
                    let matches_outbound = self.pending_ibcv1_packets.iter().any(|p| {
                        p.channel_id == *channel_id
                            && p.sequence == *packet_seq
                            && p.asset_id == *asset_id
                            && p.amount == *amount
                    });
                    if !matches_outbound {
                        return Err(PqPoolError::UnknownIbcPacket);
                    }
                }
                ExternalValueFlow::DexSwapClaim { swap_commitment, .. } => {
                    if self.claimed_swaps.contains(swap_commitment)
                        || !seen_claimed_swaps.insert(*swap_commitment)
                    {
                        return Err(PqPoolError::NullifierAlreadySpent);
                    }
                }
                ExternalValueFlow::DexPositionClose { position_id, .. } => {
                    if self.closed_positions.contains(position_id)
                        || !seen_closed_pos.insert(*position_id)
                    {
                        return Err(PqPoolError::NullifierAlreadySpent);
                    }
                }
                ExternalValueFlow::DexPositionWithdraw { position_id, .. } => {
                    if self.withdrawn_positions.contains(position_id)
                        || !seen_withdrawn_pos.insert(*position_id)
                    {
                        return Err(PqPoolError::NullifierAlreadySpent);
                    }
                    if !self.closed_positions.contains(position_id) {
                        return Err(PqPoolError::ConstraintUnsatisfied(
                            "position must be closed before withdrawal".into(),
                        ));
                    }
                }
                ExternalValueFlow::GovernanceDelegatorVote {
                    proposal_id,
                    snapshot_anchor,
                    snapshot_nf_root,
                    vote_nullifier,
                    ..
                } => {
                    let prop = self
                        .gov_registry
                        .proposals
                        .get(proposal_id)
                        .ok_or_else(|| {
                            PqPoolError::ConstraintUnsatisfied(
                                "unregistered governance proposal".into(),
                            )
                        })?;
                    if self.gov_registry.current_height < prop.start_height
                        || self.gov_registry.current_height > prop.end_height
                    {
                        return Err(PqPoolError::ConstraintUnsatisfied(
                            "proposal voting window is not active".into(),
                        ));
                    }
                    if *snapshot_anchor != prop.snapshot_anchor {
                        return Err(PqPoolError::UnknownAnchor);
                    }
                    if *snapshot_nf_root != prop.snapshot_nf_root {
                        return Err(PqPoolError::ConstraintUnsatisfied(
                            "snapshot_nf_root mismatch for governance proposal".into(),
                        ));
                    }
                    if self.used_vote_nullifiers.contains(vote_nullifier)
                        || !seen_vote_nfs.insert(*vote_nullifier)
                    {
                        return Err(PqPoolError::NullifierAlreadySpent);
                    }
                }
                ExternalValueFlow::CompanyProposalVote {
                    proposal_id,
                    share_asset_id,
                    snapshot_anchor,
                    snapshot_nf_root,
                    vote_nullifier,
                    ..
                } => {
                    let scope = crate::tx::COMPANY_VOTE_SCOPE_BASE ^ *proposal_id;
                    let prop = self.gov_registry.proposals.get(&scope).ok_or_else(|| {
                        PqPoolError::ConstraintUnsatisfied("unregistered company proposal".into())
                    })?;
                    if self.gov_registry.current_height < prop.start_height
                        || self.gov_registry.current_height > prop.end_height
                    {
                        return Err(PqPoolError::ConstraintUnsatisfied(
                            "company proposal voting window is not active".into(),
                        ));
                    }
                    if prop.eligible_asset != Some(*share_asset_id) {
                        return Err(PqPoolError::ConstraintUnsatisfied(
                            "company vote share_asset_id mismatch".into(),
                        ));
                    }
                    if *snapshot_anchor != prop.snapshot_anchor {
                        return Err(PqPoolError::UnknownAnchor);
                    }
                    if *snapshot_nf_root != prop.snapshot_nf_root {
                        return Err(PqPoolError::ConstraintUnsatisfied(
                            "snapshot_nf_root mismatch for company proposal".into(),
                        ));
                    }
                    if self.used_vote_nullifiers.contains(vote_nullifier)
                        || !seen_vote_nfs.insert(*vote_nullifier)
                    {
                        return Err(PqPoolError::NullifierAlreadySpent);
                    }
                }
                ExternalValueFlow::LqtVote {
                    epoch_index,
                    snapshot_anchor,
                    snapshot_nf_root,
                    vote_nullifier,
                    ..
                } => {
                    let &(expected_anchor, expected_nf_root, _start_h) = self
                        .gov_registry
                        .lqt_epoch_anchors
                        .get(epoch_index)
                        .ok_or_else(|| {
                            PqPoolError::ConstraintUnsatisfied(
                                "unregistered LQT epoch snapshot".into(),
                            )
                        })?;
                    if *snapshot_anchor != expected_anchor {
                        return Err(PqPoolError::UnknownAnchor);
                    }
                    if *snapshot_nf_root != expected_nf_root {
                        return Err(PqPoolError::ConstraintUnsatisfied(
                            "snapshot_nf_root mismatch for LQT epoch".into(),
                        ));
                    }
                    if self.used_vote_nullifiers.contains(vote_nullifier)
                        || !seen_vote_nfs.insert(*vote_nullifier)
                    {
                        return Err(PqPoolError::NullifierAlreadySpent);
                    }
                }
                ExternalValueFlow::DutchAuctionSchedule { auction_id, .. } => {
                    if self.active_auctions.contains_key(auction_id)
                        || self.withdrawn_auctions.contains(auction_id)
                        || !seen_scheduled_auctions.insert(*auction_id)
                    {
                        return Err(PqPoolError::NullifierAlreadySpent);
                    }
                }
                ExternalValueFlow::DutchAuctionWithdraw {
                    auction_id,
                    output_asset,
                    output_amount,
                    refunded_input_asset,
                    refunded_input_amount,
                    ..
                } => {
                    if self.withdrawn_auctions.contains(auction_id)
                        || !seen_withdrawn_auctions.insert(*auction_id)
                    {
                        return Err(PqPoolError::NullifierAlreadySpent);
                    }
                    let rec = self.active_auctions.get(auction_id).ok_or_else(|| {
                        PqPoolError::ConstraintUnsatisfied("unknown active auction_id".into())
                    })?;
                    if *output_asset != rec.output_asset
                        || *refunded_input_asset != rec.input_asset
                        || *refunded_input_amount > rec.input_amount
                        || *output_amount > rec.max_output
                    {
                        return Err(PqPoolError::BalanceMismatch);
                    }
                }
                ExternalValueFlow::EscrowOpen { escrow_id, .. } => {
                    if self.active_escrows.contains_key(escrow_id)
                        || self.settled_escrows.contains(escrow_id)
                        || !seen_opened_escrows.insert(*escrow_id)
                    {
                        return Err(PqPoolError::NullifierAlreadySpent);
                    }
                }
                ExternalValueFlow::DaPin { blob_hash, .. } => {
                    if self.da_pins.active.contains_key(blob_hash)
                        || !seen_da_pins.insert(*blob_hash)
                    {
                        return Err(PqPoolError::ConstraintUnsatisfied(
                            "duplicate active ZODA DA pin for blob_hash".into(),
                        ));
                    }
                }
                ExternalValueFlow::DaUnpin {
                    blob_hash,
                    bucket,
                    receipt_nft_id,
                    ..
                } => {
                    if !seen_da_unpins.insert(*blob_hash) {
                        return Err(PqPoolError::NullifierAlreadySpent);
                    }
                    let rec = self.da_pins.active.get(blob_hash).ok_or_else(|| {
                        PqPoolError::ConstraintUnsatisfied("unknown active ZODA DA pin".into())
                    })?;
                    if rec.bucket != *bucket || rec.receipt_nft_id != *receipt_nft_id {
                        return Err(PqPoolError::ConstraintUnsatisfied(
                            "DaUnpin bucket or receipt_nft_id mismatch".into(),
                        ));
                    }
                }
                ExternalValueFlow::RelayerReward {
                    evm_chain_id,
                    slot_or_seq,
                    proof_hash,
                    um_asset_id,
                    amount_um,
                } => {
                    let expected_um = crate::keys::asset_id_from_denom("upenumbra");
                    if *um_asset_id != expected_um || *amount_um == 0 || *proof_hash == [0u8; 32] {
                        return Err(PqPoolError::ConstraintUnsatisfied(
                            "invalid RelayerReward flow".into(),
                        ));
                    }
                    if !seen_relayer_proofs.insert(*proof_hash) {
                        return Err(PqPoolError::NullifierAlreadySpent);
                    }
                    match self.authorized_relayer_proofs.get(proof_hash) {
                        Some(&auth_amt) if auth_amt == *amount_um => {}
                        _ => {
                            return Err(PqPoolError::ConstraintUnsatisfied(
                                "unauthorized RelayerReward proof_hash or amount".into(),
                            ));
                        }
                    }
                    let replay_key = (*evm_chain_id | (1u64 << 63), *slot_or_seq);
                    if self.ibcv2_received_packets.contains(&replay_key)
                        || !seen_ibcv2_packets.insert(replay_key)
                    {
                        return Err(PqPoolError::NullifierAlreadySpent);
                    }
                }
                ExternalValueFlow::EscrowRelease {
                    escrow_id,
                    escrow_nft_id,
                    asset_id,
                    party_a_payout,
                    party_b_payout,
                } => {
                    if self.settled_escrows.contains(escrow_id)
                        || !seen_settled_escrows.insert(*escrow_id)
                    {
                        return Err(PqPoolError::NullifierAlreadySpent);
                    }
                    let rec = self.active_escrows.get(escrow_id).ok_or_else(|| {
                        PqPoolError::ConstraintUnsatisfied("unknown active escrow_id".into())
                    })?;
                    let total = party_a_payout
                        .checked_add(*party_b_payout)
                        .ok_or(PqPoolError::BalanceMismatch)?;
                    if rec.asset_id != *asset_id
                        || rec.escrow_nft_id != *escrow_nft_id
                        || total != rec.amount
                    {
                        return Err(PqPoolError::BalanceMismatch);
                    }
                }
                ExternalValueFlow::EscrowZkSettle {
                    escrow_id,
                    asset_id,
                    program_id,
                    initial_state_hash,
                    execution_trace_hash,
                    verdict_proof_hash,
                    party_a_payout,
                    party_b_payout,
                } => {
                    if !ESCROW_ZK_SETTLE_ENABLED {
                        return Err(PqPoolError::ConstraintUnsatisfied(
                            "EscrowZkSettle is disabled: its proof does not bind the payout to a \
                             program execution (see ESCROW_ZK_SETTLE_ENABLED)"
                                .into(),
                        ));
                    }
                    if self.settled_escrows.contains(escrow_id)
                        || !seen_settled_escrows.insert(*escrow_id)
                    {
                        return Err(PqPoolError::NullifierAlreadySpent);
                    }
                    let rec = self.active_escrows.get(escrow_id).ok_or_else(|| {
                        PqPoolError::ConstraintUnsatisfied("unknown active escrow_id".into())
                    })?;
                    let total = party_a_payout
                        .checked_add(*party_b_payout)
                        .ok_or(PqPoolError::BalanceMismatch)?;
                    if rec.asset_id != *asset_id
                        || rec.program_id != *program_id
                        || rec.initial_state_hash != *initial_state_hash
                        || total != rec.amount
                    {
                        return Err(PqPoolError::BalanceMismatch);
                    }
                    let verdict = self.verified_zkvm_verdicts.get(escrow_id).ok_or_else(|| {
                        PqPoolError::ConstraintUnsatisfied(
                            "missing verified PolkaVM + Ligerito zkVM proof for escrow".into(),
                        )
                    })?;
                    if !verdict.sound_r1cs_verified {
                        return Err(PqPoolError::ConstraintUnsatisfied(
                            "EscrowZkSettle requires a verified sound R1CS execution proof".into(),
                        ));
                    }
                    if verdict.program_id != *program_id
                        || verdict.initial_state_hash != *initial_state_hash
                        || verdict.execution_trace_hash != *execution_trace_hash
                        || verdict.verdict_proof_hash != *verdict_proof_hash
                        || verdict.party_a_payout != *party_a_payout
                        || verdict.party_b_payout != *party_b_payout
                    {
                        return Err(PqPoolError::ConstraintUnsatisfied(
                            "EscrowZkSettle payout or hashes do not match verified zkVM proof"
                                .into(),
                        ));
                    }
                }
                ExternalValueFlow::LoanOfferOpen { offer_id, .. } => {
                    if self.active_loan_offers.contains_key(offer_id)
                        || self.cancelled_loan_offers.contains(offer_id)
                        || !seen_opened_loans.insert(*offer_id)
                    {
                        return Err(PqPoolError::NullifierAlreadySpent);
                    }
                }
                ExternalValueFlow::LoanOfferCancel {
                    offer_id,
                    loan_offer_nft_id,
                    asset_id,
                    refund_amount,
                } => {
                    if self.cancelled_loan_offers.contains(offer_id)
                        || !seen_cancelled_loans.insert(*offer_id)
                    {
                        return Err(PqPoolError::NullifierAlreadySpent);
                    }
                    let rec = self.active_loan_offers.get(offer_id).ok_or_else(|| {
                        PqPoolError::ConstraintUnsatisfied("unknown active loan offer_id".into())
                    })?;
                    if rec.principal_borrowed > 0 {
                        return Err(PqPoolError::ConstraintUnsatisfied(
                            "cannot cancel loan offer while principal is actively borrowed".into(),
                        ));
                    }
                    if rec.asset_id != *asset_id
                        || rec.loan_offer_nft_id != *loan_offer_nft_id
                        || *refund_amount != rec.principal_locked
                    {
                        return Err(PqPoolError::BalanceMismatch);
                    }
                }
                ExternalValueFlow::MarginPositionOpen {
                    position_id,
                    offer_id,
                    borrow_asset_id,
                    borrow_amount,
                    ..
                } => {
                    if self.active_margin_positions.contains_key(position_id)
                        || self.closed_margin_positions.contains(position_id)
                        || !seen_opened_margin.insert(*position_id)
                    {
                        return Err(PqPoolError::NullifierAlreadySpent);
                    }
                    let offer = self.active_loan_offers.get(offer_id).ok_or_else(|| {
                        PqPoolError::ConstraintUnsatisfied("unknown active loan offer_id".into())
                    })?;
                    if offer.asset_id != *borrow_asset_id {
                        return Err(PqPoolError::BalanceMismatch);
                    }
                    let acc = batch_offer_borrows.entry(*offer_id).or_default();
                    let next = acc
                        .checked_add(*borrow_amount)
                        .ok_or(PqPoolError::BalanceMismatch)?;
                    if next > offer.available() {
                        return Err(PqPoolError::ConstraintUnsatisfied(
                            "insufficient available lender principal for margin borrow".into(),
                        ));
                    }
                    *acc = next;
                }
                ExternalValueFlow::MarginPositionClose {
                    position_id,
                    position_nft_id,
                    payout_asset_id,
                    payout_amount,
                } => {
                    if self.closed_margin_positions.contains(position_id)
                        || !seen_closed_margin.insert(*position_id)
                    {
                        return Err(PqPoolError::NullifierAlreadySpent);
                    }
                    let rec = self
                        .active_margin_positions
                        .get(position_id)
                        .ok_or_else(|| {
                            PqPoolError::ConstraintUnsatisfied(
                                "unknown active margin position_id".into(),
                            )
                        })?;
                    if rec.position_nft_id != *position_nft_id
                        || rec.collateral_asset_id != *payout_asset_id
                        || *payout_amount > rec.collateral_amount
                    {
                        return Err(PqPoolError::BalanceMismatch);
                    }
                }
                ExternalValueFlow::SyndicateSubscribe {
                    token_id_hash,
                    quote_asset_id,
                    quote_amount,
                    share_amount,
                    ..
                } => {
                    seen_syn_sub_tokens.insert(*token_id_hash);
                    // Enforce a single canonical quote asset per syndicate across both persisted
                    // treasury balances and same-transaction batches (prevents junk-asset dilution).
                    if self.syndicate_treasuries.iter().any(|((t, qa), bal)| {
                        *t == *token_id_hash && *qa != *quote_asset_id && *bal > 0
                    }) {
                        return Err(PqPoolError::BalanceMismatch);
                    }
                    if let Some(&prev_qa) = batch_syn_quote_asset.get(token_id_hash) {
                        if prev_qa != *quote_asset_id {
                            return Err(PqPoolError::BalanceMismatch);
                        }
                    } else {
                        batch_syn_quote_asset.insert(*token_id_hash, *quote_asset_id);
                    }
                    let key = (*token_id_hash, *quote_asset_id);
                    let cur_q = self.syndicate_treasuries.get(&key).copied().unwrap_or(0);
                    let cur_s = self
                        .syndicate_shares_minted
                        .get(token_id_hash)
                        .copied()
                        .unwrap_or(0);
                    let sub_q = batch_syn_sub_quote.entry(key).or_default();
                    let next_q = sub_q
                        .checked_add(*quote_amount as u128)
                        .ok_or(PqPoolError::BalanceMismatch)?;
                    let sub_s = batch_syn_sub_shares.entry(*token_id_hash).or_default();
                    let next_s = sub_s
                        .checked_add(*share_amount as u128)
                        .ok_or(PqPoolError::BalanceMismatch)?;
                    if cur_s > 0 {
                        // Prevent multi-asset junk collateral dilution and sub-NAV share dilution.
                        if cur_q == 0 || !mul_le_mul_u128(next_s, cur_q, next_q, cur_s) {
                            return Err(PqPoolError::BalanceMismatch);
                        }
                    } else if cur_q > 0 {
                        // Refuse re-initializing shares over an orphaned non-zero treasury balance.
                        return Err(PqPoolError::BalanceMismatch);
                    }
                    *sub_q = next_q;
                    *sub_s = next_s;
                }
                ExternalValueFlow::SyndicateRedeem {
                    token_id_hash,
                    share_amount,
                    quote_asset_id,
                    quote_amount,
                    ..
                } => {
                    seen_syn_redeem_tokens.insert(*token_id_hash);
                    if let Some(&prev_qa) = batch_syn_quote_asset.get(token_id_hash) {
                        if prev_qa != *quote_asset_id {
                            return Err(PqPoolError::BalanceMismatch);
                        }
                    } else {
                        batch_syn_quote_asset.insert(*token_id_hash, *quote_asset_id);
                    }
                    let key = (*token_id_hash, *quote_asset_id);
                    let cur_q = self.syndicate_treasuries.get(&key).copied().unwrap_or(0);
                    let req_q = batch_syn_redeem_quote.entry(key).or_default();
                    let next_q = req_q
                        .checked_add(*quote_amount as u128)
                        .ok_or(PqPoolError::BalanceMismatch)?;
                    if next_q > cur_q {
                        return Err(PqPoolError::BalanceMismatch);
                    }
                    let cur_s = self
                        .syndicate_shares_minted
                        .get(token_id_hash)
                        .copied()
                        .unwrap_or(0);
                    let req_s = batch_syn_redeem_shares.entry(*token_id_hash).or_default();
                    let next_s = req_s
                        .checked_add(*share_amount as u128)
                        .ok_or(PqPoolError::BalanceMismatch)?;
                    if next_s > cur_s {
                        return Err(PqPoolError::BalanceMismatch);
                    }
                    // Strict pro-rata NAV bound: `next_q / cur_q <= next_s / cur_s`.
                    if cur_s == 0 || cur_q == 0 || !mul_le_mul_u128(next_q, cur_s, next_s, cur_q) {
                        return Err(PqPoolError::BalanceMismatch);
                    }
                    // Burning 100% of shares must redeem 100% of remaining quote treasury,
                    // preventing orphaned non-zero treasuries (`cur_s == 0 && cur_q > 0`).
                    if next_s == cur_s && next_q != cur_q {
                        return Err(PqPoolError::BalanceMismatch);
                    }
                    *req_q = next_q;
                    *req_s = next_s;
                }
                _ => {}
            }
        }
        // Prevent same-tx loan cancellation + borrowing on the same offer_id.
        for offer_id in &seen_cancelled_loans {
            if batch_offer_borrows.contains_key(offer_id) {
                return Err(PqPoolError::ConstraintUnsatisfied(
                    "cannot cancel and borrow from the same loan offer in one transaction".into(),
                ));
            }
        }
        // Prevent same-tx subscribe + redeem arbitrage on the same syndicate token.
        if seen_syn_sub_tokens
            .iter()
            .any(|t| seen_syn_redeem_tokens.contains(t))
        {
            return Err(PqPoolError::BalanceMismatch);
        }
        // compute flows: checked in order against a scratch copy, so one tx can e.g. register a
        // provider and its first SKU; committed below together with the rest of the tx
        let mut compute_next: Option<crate::compute::ComputeMarket> = None;
        if tx.body.external_flows.iter().any(|f| crate::compute::compute_flow_items(f).is_some()) {
            let um = crate::keys::asset_id_from_denom("upenumbra");
            let mut scratch = self.compute.clone();
            let gov_cfg = &self.gov_registry.config;
            scratch.gov_auditor_bounty_bps = Some(gov_cfg.compute_auditor_bounty_bps);
            scratch.gov_min_provider_bond_um = Some(gov_cfg.compute_min_provider_bond_um);
            scratch.gov_drift_ppm = Some((
                gov_cfg.compute_bf16_max_drift_ppm,
                gov_cfg.compute_fp8_max_drift_ppm,
                gov_cfg.compute_q4_max_drift_ppm,
            ));
            let router_enabled = policy.allow_experimental_defi_flows || gov_cfg.enable_compute_router;
            let mut total_payword_steps: u64 = 0;
            let mut seen_router_deposit = false;
            let mut seen_router_withdraw = false;
            let mut seen_zoda_slash = false;
            for flow in &tx.body.external_flows {
                match flow {
                    ExternalValueFlow::ComputeRouterPoolDeposit { .. } => {
                        if !router_enabled {
                            return Err(PqPoolError::ComputeRejected(
                                "ComputeRouterPoolDeposit disabled by governance".into(),
                            ));
                        }
                        seen_router_deposit = true;
                    }
                    ExternalValueFlow::ComputeRouterPoolWithdraw { .. } => {
                        // Un-hostage emergency pause: existing LPs can always exit while shares exist.
                        if !router_enabled && scratch.router_pool.total_lp_shares == 0 {
                            return Err(PqPoolError::ComputeRejected(
                                "ComputeRouterPoolWithdraw disabled by governance".into(),
                            ));
                        }
                        seen_router_withdraw = true;
                    }
                    ExternalValueFlow::ComputePropAmmQuoteUpdate { .. }
                    | ExternalValueFlow::ComputeSpeedAttest { .. } => {
                        if !router_enabled {
                            return Err(PqPoolError::ComputeRejected(
                                "experimental compute flow disabled by governance".into(),
                            ));
                        }
                    }
                    ExternalValueFlow::ComputeZodaSlash { provider_id, zoda_root, .. } => {
                        // Consensus-authorized fraud slashing remains active even during emergency
                        // pause so offending providers cannot escape slashing via the 7-day exit delay.
                        if !router_enabled
                            && !scratch
                                .authorized_zoda_slashes
                                .contains_key(&(*provider_id, *zoda_root))
                        {
                            return Err(PqPoolError::ComputeRejected(
                                "ComputeZodaSlash disabled by governance".into(),
                            ));
                        }
                        seen_zoda_slash = true;
                    }
                    ExternalValueFlow::ComputeChannelSettle { units, .. } => {
                        total_payword_steps = total_payword_steps.saturating_add(*units);
                        if total_payword_steps > crate::compute::MAX_TX_PAYWORD_STEPS {
                            return Err(PqPoolError::ComputeRejected(
                                "aggregate PayWord hash steps exceed per-tx limit".into(),
                            ));
                        }
                    }
                    _ => {}
                }
                if seen_router_deposit && (seen_router_withdraw || seen_zoda_slash) {
                    return Err(PqPoolError::ComputeRejected(
                        "same-tx RouterPool deposit cannot be combined with withdraw or ZODA slash".into(),
                    ));
                }
                if crate::compute::compute_flow_items(flow).is_some() {
                    scratch
                        .check(flow, &um)
                        .map_err(|e| PqPoolError::ComputeRejected(e.to_string()))?;
                    scratch.apply(flow);
                }
            }
            compute_next = Some(scratch);
        }

        // Fail closed before mutating nullifiers or state if note tree cannot fit outputs.
        let out_count = tx.body.output_commitments.len() as u64;
        if self
            .state_tree
            .len()
            .checked_add(out_count)
            .map_or(true, |end| end > crate::tree::MAX_TREE_LEAVES)
        {
            return Err(PqPoolError::TreeFull);
        }

        // Commit nullifiers (both active epoch accumulator AND permanent canonical set), notes, etc.
        let effect_hash = tx.body.effect_hash();
        if let Some(next) = compute_next {
            self.compute = next;
        }
        if !tx.body.nullifiers.is_empty() {
            self.ensure_spent_nf_tree_synced();
        }
        for &nf in &tx.body.nullifiers {
            self.nullifiers.insert(nf);
            self.spent_canonical_nullifiers.insert(nf);
            if self.spent_nf_tree.insert(nf) {
                self.spent_nf_order.push(nf);
            }
            self.gov_registry
                .spent_nullifier_heights
                .insert(nf, self.gov_registry.current_height);
        }
        for &cm in &tx.body.output_commitments {
            let inserted = if defer_tree {
                self.state_tree.push_leaf_deferred(cm)
            } else {
                self.state_tree.try_insert(cm)
            };
            if inserted.is_none() {
                return Err(PqPoolError::TreeFull);
            }
        }
        for flow in &tx.body.external_flows {
            match flow {
                ExternalValueFlow::PoolMigrateIn {
                    asset_id,
                    amount,
                    penumbra1_nullifier,
                } => {
                    self.penumbra1_spent_nfs.insert(*penumbra1_nullifier);
                    let entry = self.turnstile_migrated.entry(*asset_id).or_default();
                    *entry = entry.saturating_add(*amount);
                    let win_entry = self.turnstile_window_migrated.entry(*asset_id).or_default();
                    *win_entry = win_entry.saturating_add(*amount);
                    // Trip circuit breaker only when ACCEPTED cumulative migrations hit the window threshold
                    if self.turnstile_window_bps > 0 {
                        if let Some(&cap) = self.turnstile_caps.get(asset_id) {
                            let max_window =
                                ((cap as u128).saturating_mul(self.turnstile_window_bps as u128) / 10_000).max(1);
                            if (*win_entry as u128) >= max_window {
                                self.turnstile_breaker_tripped = true;
                            }
                        }
                    }
                }
                ExternalValueFlow::FrostBridgeMint {
                    chain_tag,
                    source_txid,
                    ..
                } => {
                    self.frost_received_deposits
                        .insert((chain_tag.clone(), *source_txid));
                }
                ExternalValueFlow::FrostBridgeBurn {
                    chain_tag,
                    asset_id,
                    amount,
                    destination_addr_hash,
                } => {
                    self.pending_frost_withdrawals.push(PendingFrostWithdrawal {
                        chain_tag: chain_tag.clone(),
                        asset_id: *asset_id,
                        amount: *amount,
                        destination_addr_hash: *destination_addr_hash,
                        tx_effect_hash: effect_hash,
                    });
                }
                ExternalValueFlow::IbcV2EvmMint {
                    evm_chain_id,
                    packet_seq,
                    ..
                } => {
                    self.ibcv2_received_packets.insert((*evm_chain_id, *packet_seq));
                }
                ExternalValueFlow::IbcV2EvmBurn {
                    evm_chain_id,
                    token_contract,
                    asset_id,
                    amount,
                    recipient_evm_addr,
                } => {
                    let sequence = self.next_ibcv2_sequence;
                    self.next_ibcv2_sequence = self.next_ibcv2_sequence.saturating_add(1);
                    self.pending_ibcv2_packets.push(PendingIbcV2Packet {
                        sequence,
                        evm_chain_id: *evm_chain_id,
                        token_contract: *token_contract,
                        asset_id: *asset_id,
                        amount: *amount,
                        recipient_evm_addr: *recipient_evm_addr,
                        tx_effect_hash: effect_hash,
                    });
                }
                ExternalValueFlow::IbcV1Mint {
                    channel_id,
                    packet_seq,
                    ..
                } => {
                    self.ibcv1_received_packets
                        .insert((channel_id.clone(), *packet_seq));
                }
                ExternalValueFlow::IbcV1Withdrawal {
                    channel_id,
                    denom,
                    asset_id,
                    amount,
                    destination_address,
                    return_address,
                    timeout_revision_number,
                    timeout_height,
                    timeout_timestamp,
                    memo,
                } => {
                    let seq_entry = self
                        .next_ibcv1_sequence
                        .entry(channel_id.clone())
                        .or_insert(1);
                    let sequence = *seq_entry;
                    *seq_entry = seq_entry.saturating_add(1);
                    self.pending_ibcv1_packets.push(PendingIbcV1Packet {
                        channel_id: channel_id.clone(),
                        sequence,
                        denom: denom.clone(),
                        asset_id: *asset_id,
                        amount: *amount,
                        destination_address: destination_address.clone(),
                        return_address: return_address.clone(),
                        timeout_revision_number: *timeout_revision_number,
                        timeout_height: *timeout_height,
                        timeout_timestamp: *timeout_timestamp,
                        memo: memo.clone(),
                        tx_effect_hash: effect_hash,
                    });
                }
                ExternalValueFlow::IbcV1TimeoutRefund {
                    channel_id,
                    packet_seq,
                    ..
                } => {
                    self.ibcv1_refunded_packets
                        .insert((channel_id.clone(), *packet_seq));
                    self.pending_ibcv1_packets
                        .retain(|p| !(p.channel_id == *channel_id && p.sequence == *packet_seq));
                }
                ExternalValueFlow::DexSwapClaim { swap_commitment, .. } => {
                    self.claimed_swaps.insert(*swap_commitment);
                }
                ExternalValueFlow::DexPositionClose { position_id, .. } => {
                    self.closed_positions.insert(*position_id);
                }
                ExternalValueFlow::DexPositionWithdraw { position_id, .. } => {
                    self.withdrawn_positions.insert(*position_id);
                }
                ExternalValueFlow::StakeDelegate {
                    validator_id,
                    delegation_amount,
                    ..
                } => {
                    let entry = self
                        .delegated_by_validator
                        .entry(*validator_id)
                        .or_default();
                    *entry = entry.saturating_add(*delegation_amount as u128);
                }
                ExternalValueFlow::StakeUndelegate {
                    validator_id,
                    delegation_amount,
                    ..
                } => {
                    let entry = self
                        .delegated_by_validator
                        .entry(*validator_id)
                        .or_default();
                    *entry = entry.saturating_sub(*delegation_amount as u128);
                }
                ExternalValueFlow::GovernanceDelegatorVote {
                    proposal_id,
                    vote_choice,
                    voting_power,
                    vote_nullifier,
                    ..
                } => {
                    self.used_vote_nullifiers.insert(*vote_nullifier);
                    let tally = self.gov_tallies.entry(*proposal_id).or_default();
                    match *vote_choice {
                        0 => tally.abstain = tally.abstain.saturating_add(*voting_power as u128),
                        1 => tally.yes = tally.yes.saturating_add(*voting_power as u128),
                        2 => tally.no = tally.no.saturating_add(*voting_power as u128),
                        _ => {}
                    }
                }
                ExternalValueFlow::CompanyProposalVote {
                    proposal_id,
                    vote_choice,
                    voting_power,
                    vote_nullifier,
                    ..
                } => {
                    self.used_vote_nullifiers.insert(*vote_nullifier);
                    let scope = crate::tx::COMPANY_VOTE_SCOPE_BASE ^ *proposal_id;
                    let tally = self.gov_tallies.entry(scope).or_default();
                    match *vote_choice {
                        0 => tally.abstain = tally.abstain.saturating_add(*voting_power as u128),
                        1 => tally.yes = tally.yes.saturating_add(*voting_power as u128),
                        2 => tally.no = tally.no.saturating_add(*voting_power as u128),
                        _ => {}
                    }
                }
                ExternalValueFlow::LqtVote { vote_nullifier, .. } => {
                    self.used_vote_nullifiers.insert(*vote_nullifier);
                }
                ExternalValueFlow::DutchAuctionSchedule {
                    auction_id,
                    input_asset,
                    output_asset,
                    input_amount,
                    min_output,
                    max_output,
                    start_height,
                    end_height,
                    ..
                } => {
                    self.active_auctions.insert(
                        *auction_id,
                        DutchAuctionRecord {
                            auction_id: *auction_id,
                            input_asset: *input_asset,
                            output_asset: *output_asset,
                            input_amount: *input_amount,
                            min_output: *min_output,
                            max_output: *max_output,
                            start_height: *start_height,
                            end_height: *end_height,
                        },
                    );
                }
                ExternalValueFlow::DutchAuctionWithdraw { auction_id, .. } => {
                    self.active_auctions.remove(auction_id);
                    self.withdrawn_auctions.insert(*auction_id);
                }
                ExternalValueFlow::EscrowOpen {
                    escrow_id,
                    asset_id,
                    amount,
                    party_a_pk,
                    party_b_pk,
                    program_id,
                    initial_state_hash,
                    deadline_height,
                    escrow_nft_id,
                } => {
                    self.active_escrows.insert(
                        *escrow_id,
                        ShieldedEscrowRecord {
                            escrow_id: *escrow_id,
                            asset_id: *asset_id,
                            amount: *amount,
                            party_a_pk: *party_a_pk,
                            party_b_pk: *party_b_pk,
                            program_id: *program_id,
                            initial_state_hash: *initial_state_hash,
                            deadline_height: *deadline_height,
                            escrow_nft_id: *escrow_nft_id,
                        },
                    );
                }
                ExternalValueFlow::EscrowRelease { escrow_id, .. } => {
                    self.active_escrows.remove(escrow_id);
                    self.settled_escrows.insert(*escrow_id);
                }
                ExternalValueFlow::EscrowZkSettle { escrow_id, .. } => {
                    self.active_escrows.remove(escrow_id);
                    self.verified_zkvm_verdicts.remove(escrow_id);
                    self.settled_escrows.insert(*escrow_id);
                }
                ExternalValueFlow::DaPin {
                    blob_hash,
                    bucket,
                    receipt_nft_id,
                    ..
                } => {
                    let deposit_uum = bucket.deposit_uum();
                    self.da_pins.active.insert(
                        *blob_hash,
                        DaPinRecord {
                            blob_hash: *blob_hash,
                            bucket: *bucket,
                            deposit_uum,
                            receipt_nft_id: *receipt_nft_id,
                            pinned_epoch: self.nullifiers.current_epoch,
                            zoda_root: None,
                        },
                    );
                    self.da_pins.total_locked_deposit_uum = self
                        .da_pins
                        .total_locked_deposit_uum
                        .saturating_add(deposit_uum);
                }
                ExternalValueFlow::DaUnpin { blob_hash, .. } => {
                    if let Some(rec) = self.da_pins.active.remove(blob_hash) {
                        self.da_pins.total_locked_deposit_uum = self
                            .da_pins
                            .total_locked_deposit_uum
                            .saturating_sub(rec.deposit_uum);
                    }
                }
                ExternalValueFlow::RelayerReward {
                    evm_chain_id,
                    slot_or_seq,
                    proof_hash,
                    ..
                } => {
                    self.authorized_relayer_proofs.remove(proof_hash);
                    self.ibcv2_received_packets
                        .insert((*evm_chain_id | (1u64 << 63), *slot_or_seq));
                }
                ExternalValueFlow::LoanOfferOpen {
                    offer_id,
                    asset_id,
                    amount,
                    apr_bps,
                    max_leverage_bps,
                    loan_offer_nft_id,
                } => {
                    self.active_loan_offers.insert(
                        *offer_id,
                        ShieldedLoanOfferRecord {
                            offer_id: *offer_id,
                            asset_id: *asset_id,
                            principal_locked: *amount,
                            principal_borrowed: 0,
                            apr_bps: *apr_bps,
                            max_leverage_bps: *max_leverage_bps,
                            loan_offer_nft_id: *loan_offer_nft_id,
                        },
                    );
                }
                ExternalValueFlow::LoanOfferCancel { offer_id, .. } => {
                    self.active_loan_offers.remove(offer_id);
                    self.cancelled_loan_offers.insert(*offer_id);
                }
                ExternalValueFlow::MarginPositionOpen {
                    position_id,
                    offer_id,
                    collateral_asset_id,
                    collateral_amount,
                    borrow_asset_id,
                    borrow_amount,
                    position_nft_id,
                } => {
                    if let Some(offer) = self.active_loan_offers.get_mut(offer_id) {
                        offer.principal_borrowed =
                            offer.principal_borrowed.saturating_add(*borrow_amount);
                    }
                    self.active_margin_positions.insert(
                        *position_id,
                        ShieldedMarginPositionRecord {
                            position_id: *position_id,
                            offer_id: *offer_id,
                            collateral_asset_id: *collateral_asset_id,
                            collateral_amount: *collateral_amount,
                            borrow_asset_id: *borrow_asset_id,
                            borrow_amount: *borrow_amount,
                            position_nft_id: *position_nft_id,
                        },
                    );
                }
                ExternalValueFlow::MarginPositionClose { position_id, .. } => {
                    if let Some(rec) = self.active_margin_positions.remove(position_id) {
                        if let Some(offer) = self.active_loan_offers.get_mut(&rec.offer_id) {
                            offer.principal_borrowed =
                                offer.principal_borrowed.saturating_sub(rec.borrow_amount);
                        }
                    }
                    self.closed_margin_positions.insert(*position_id);
                }
                ExternalValueFlow::SyndicateSubscribe {
                    token_id_hash,
                    quote_asset_id,
                    quote_amount,
                    share_amount,
                    ..
                } => {
                    let e = self
                        .syndicate_treasuries
                        .entry((*token_id_hash, *quote_asset_id))
                        .or_default();
                    *e = e.saturating_add(*quote_amount as u128);
                    let s = self
                        .syndicate_shares_minted
                        .entry(*token_id_hash)
                        .or_default();
                    *s = s.saturating_add(*share_amount as u128);
                }
                ExternalValueFlow::SyndicateRedeem {
                    token_id_hash,
                    share_amount,
                    quote_asset_id,
                    quote_amount,
                    ..
                } => {
                    if let Some(e) = self
                        .syndicate_treasuries
                        .get_mut(&(*token_id_hash, *quote_asset_id))
                    {
                        *e = e.saturating_sub(*quote_amount as u128);
                    }
                    if let Some(s) = self.syndicate_shares_minted.get_mut(token_id_hash) {
                        *s = s.saturating_sub(*share_amount as u128);
                    }
                }
                _ => {}
            }
        }
        if !defer_tree {
            self.record_anchor(self.state_tree.root());
        }
        Ok(metrics)
    }

    /// Register a cryptographically verified PolkaVM + Ligerito zkVM verdict for an active escrow.
    /// Must ONLY be called after `verify_zkvm_escrow_proof` succeeds!
    pub fn register_verified_zkvm_verdict(&mut self, verdict: VerifiedZkVmVerdict) {
        self.verified_zkvm_verdicts
            .insert(verdict.escrow_id, verdict);
    }

    /// Direct consensus-authorized mint of an inbound IBC v1 note drained from Cnidarium
    /// (`pq_pool/ibc_v1_mints/recv/...` or `refund/...`), returning the inserted leaf position.
    /// Consensus mint for a `penumbra-1 → penumbra-2` migration queued by the v1 shielded pool
    /// (`Ics20Withdrawal` on the migration channel); `seq` is the v1 migration sequence number.
    pub fn consensus_mint_migration(&mut self, seq: u64, note_commitment: Hash32) -> Result<u64, PqPoolError> {
        self.consensus_mint_ibc_note(PQ_MIGRATION_CHANNEL, seq, note_commitment, false)
    }

    pub fn consensus_mint_ibc_note(
        &mut self,
        channel_id: &str,
        packet_seq: u64,
        note_commitment: Hash32,
        is_refund: bool,
    ) -> Result<u64, PqPoolError> {
        let key = (channel_id.to_string(), packet_seq);
        if is_refund {
            if self.ibcv1_refunded_packets.contains(&key) {
                return Err(PqPoolError::DuplicateIbcPacket);
            }
        } else if self.ibcv1_received_packets.contains(&key) {
            return Err(PqPoolError::DuplicateIbcPacket);
        }
        let pos = self
            .state_tree
            .try_insert(note_commitment)
            .ok_or(PqPoolError::TreeFull)?;
        if is_refund {
            self.ibcv1_refunded_packets.insert(key);
        } else {
            self.ibcv1_received_packets.insert(key);
        }
        self.record_anchor(self.state_tree.root());
        Ok(pos)
    }

    /// Insert a consensus-verified L1 bridge deposit note commitment (e.g. Zcash Orchard -> opZEC)
    /// into the PQ shielded pool Merkle tree and record the new anchor root.
    pub fn insert_bridge_note_commitment(
        &mut self,
        note_commitment: Hash32,
    ) -> Result<u64, PqPoolError> {
        let pos = self
            .state_tree
            .try_insert(note_commitment)
            .ok_or(PqPoolError::TreeFull)?;
        self.record_anchor(self.state_tree.root());
        Ok(pos)
    }

    /// Append a consensus-verified note commitment into the state tree without recomputing
    /// intermediate internal nodes or recording an anchor root. Callers must pair this with
    /// `flush_deferred_state_tree` at end-of-block so the single canonical root is recorded.
    pub fn insert_bridge_note_commitment_deferred(
        &mut self,
        note_commitment: Hash32,
    ) -> Result<u64, PqPoolError> {
        self.state_tree
            .push_leaf_deferred(note_commitment)
            .ok_or(PqPoolError::TreeFull)
    }

    pub fn record_batch_swap_output(&mut self, bsod: &BatchSwapOutputData) -> u64 {
        self.recorded_swap_commitments.insert(bsod.digest());
        self.swap_outputs.record(bsod)
    }

    /// Record a settled DEX swap commitment eligible for `DexSwapClaim` under
    /// `TxApplyPolicy::require_recorded_swap_output`.
    pub fn record_swap_commitment(&mut self, swap_commitment: Hash32) {
        if swap_commitment != [0u8; 32] {
            self.recorded_swap_commitments.insert(swap_commitment);
        }
    }

    /// Tachyon epoch transition: seal and prune active nullifiers into a 32-byte accumulator root.
    pub fn advance_epoch(&mut self) -> (u64, Hash32, u64, Vec<Nullifier>) {
        self.turnstile_window_migrated.clear();
        self.nullifiers.seal_and_prune_epoch()
    }

    /// Compute the 32-byte combined state root of `penumbra-2` (for Simplex consensus headers).
    pub fn state_root(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(176);
        buf.extend_from_slice(&self.state_tree.root());
        buf.extend_from_slice(&self.nullifiers.historical_accumulator_root);
        buf.extend_from_slice(&self.swap_outputs.root());
        buf.extend_from_slice(&self.nullifiers.current_epoch.to_le_bytes());
        buf.extend_from_slice(&self.recorded_swap_commitments_digest());
        for opt in [
            self.compute.commitment(),
            self.da_pins.commitment(),
            self.gov_registry.commitment(),
            self.fee_market.commitment(),
        ] {
            match opt {
                Some(c) => {
                    buf.push(1u8);
                    buf.extend_from_slice(&c);
                }
                None => buf.push(0u8),
            }
        }
        blake3_hash(b"penumbra2-pool-state-root", &buf)
    }

    /// Consensus-triggered in-block liquidation of an underwater active margin position.
    /// Releases the lender's borrowed principal back to `available()` without requiring the
    /// borrower's `MarginPosNFT`, and marks `position_id` in `closed_margin_positions` so the
    /// borrower's stale NFT can never double-close later.
    pub fn liquidate_margin_position(
        &mut self,
        position_id: &Hash32,
    ) -> Option<ShieldedMarginPositionRecord> {
        let rec = self.active_margin_positions.remove(position_id)?;
        if let Some(offer) = self.active_loan_offers.get_mut(&rec.offer_id) {
            offer.principal_borrowed = offer.principal_borrowed.saturating_sub(rec.borrow_amount);
        }
        self.closed_margin_positions.insert(*position_id);
        Some(rec)
    }

    /// Partial or full Dutch-auction debt repayment against an active on-chain margin position.
    /// Releases `repaid_borrow` back to the lender's `available()` balance; when remaining debt
    /// hits zero, removes the position and marks it closed so stale NFTs cannot double-close.
    /// Returns remaining borrowed principal.
    pub fn settle_margin_auction_fill(
        &mut self,
        position_id: &Hash32,
        repaid_borrow: u64,
    ) -> Option<u64> {
        let rec = self.active_margin_positions.get_mut(position_id)?;
        let applied = repaid_borrow.min(rec.borrow_amount);
        rec.borrow_amount = rec.borrow_amount.saturating_sub(applied);
        if let Some(offer) = self.active_loan_offers.get_mut(&rec.offer_id) {
            offer.principal_borrowed = offer.principal_borrowed.saturating_sub(applied);
        }
        let rem = rec.borrow_amount;
        if rem == 0 {
            self.active_margin_positions.remove(position_id);
            self.closed_margin_positions.insert(*position_id);
        }
        Some(rem)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{asset_id_from_denom, unbonding_asset_id, PqNote, PqSpendKey};
    use crate::tx::{PqTransactionPlan, PqTxProver, SpendPlan};

    #[test]
    fn test_gov_runtime_caps_defaults_and_legacy_commitment() {
        let reg = GovProposalRegistry::default();
        assert_eq!(reg.config.config_version, 0);
        assert_eq!(reg.config.max_block_pq_txs, 64);
        assert_eq!(reg.config.max_block_pq_bytes, 8 * 1024 * 1024);
        assert_eq!(reg.config.ac_activation_epoch, None);
        assert!(!reg.config.fee_market_2d_enabled);
        assert!(reg.config.validate().is_ok());
        assert_eq!(reg.commitment(), None);

        // Legacy serialized JSON without the 4 new runtime fields must deserialize to defaults.
        let mut val = serde_json::to_value(&reg.config).expect("serialize config");
        let obj = val.as_object_mut().expect("json object");
        obj.remove("max_block_pq_txs");
        obj.remove("max_block_pq_bytes");
        obj.remove("ac_activation_epoch");
        obj.remove("fee_market_2d_enabled");
        let decoded: PqGovernanceConfig =
            serde_json::from_value(val).expect("legacy deserialize");
        assert_eq!(decoded, PqGovernanceConfig::default());
    }

    #[test]
    fn test_gov_runtime_caps_validation_bounds() {
        let mut reg = GovProposalRegistry::default();

        for bad_txs in [15u32, 513u32] {
            let mut cfg = reg.config.clone();
            cfg.max_block_pq_txs = bad_txs;
            assert!(cfg.validate().is_err(), "expected {bad_txs} to fail validate");
            assert!(reg.apply_governance_config(cfg).is_err());
            assert_eq!(reg.config.config_version, 0);
        }

        for bad_bytes in [1_048_575u64, 33_554_433u64] {
            let mut cfg = reg.config.clone();
            cfg.max_block_pq_bytes = bad_bytes;
            assert!(cfg.validate().is_err(), "expected {bad_bytes} to fail validate");
            assert!(reg.apply_governance_config(cfg).is_err());
            assert_eq!(reg.config.config_version, 0);
        }

        for ok_txs in [16u32, 512u32] {
            let mut cfg = PqGovernanceConfig::default();
            cfg.max_block_pq_txs = ok_txs;
            assert!(cfg.validate().is_ok(), "expected {ok_txs} to pass validate");
        }
        for ok_bytes in [1_048_576u64, 33_554_432u64] {
            let mut cfg = PqGovernanceConfig::default();
            cfg.max_block_pq_bytes = ok_bytes;
            assert!(cfg.validate().is_ok(), "expected {ok_bytes} to pass validate");
        }
    }

    #[test]
    fn test_gov_runtime_caps_apply_bumps_version_and_changes_commitment() {
        let mut reg = GovProposalRegistry::default();
        assert_eq!(reg.commitment(), None);

        // Apply baseline config: version 0 -> 1, commitment becomes Some.
        reg.apply_governance_config(PqGovernanceConfig::default())
            .expect("apply baseline");
        assert_eq!(reg.config.config_version, 1);
        let c1 = reg.commitment().expect("commitment present at v1");

        // Change max_block_pq_txs: version 1 -> 2, commitment changes.
        let mut cfg2 = reg.config.clone();
        cfg2.max_block_pq_txs = 128;
        reg.apply_governance_config(cfg2).expect("apply max_block_pq_txs");
        assert_eq!(reg.config.config_version, 2);
        let c2 = reg.commitment().expect("commitment present at v2");
        assert_ne!(c2, c1);

        // Change max_block_pq_bytes: version 2 -> 3, commitment changes.
        let mut cfg3 = reg.config.clone();
        cfg3.max_block_pq_bytes = 16 * 1024 * 1024;
        reg.apply_governance_config(cfg3).expect("apply max_block_pq_bytes");
        assert_eq!(reg.config.config_version, 3);
        let c3 = reg.commitment().expect("commitment present at v3");
        assert_ne!(c3, c2);

        // Change ac_activation_epoch: version 3 -> 4, commitment changes.
        let mut cfg4 = reg.config.clone();
        cfg4.ac_activation_epoch = Some(42);
        reg.apply_governance_config(cfg4).expect("apply ac_activation_epoch");
        assert_eq!(reg.config.config_version, 4);
        let c4 = reg.commitment().expect("commitment present at v4");
        assert_ne!(c4, c3);

        // Change fee_market_2d_enabled: version 4 -> 5, commitment changes.
        let mut cfg5 = reg.config.clone();
        cfg5.fee_market_2d_enabled = true;
        reg.apply_governance_config(cfg5).expect("apply fee_market_2d_enabled");
        assert_eq!(reg.config.config_version, 5);
        let c5 = reg.commitment().expect("commitment present at v5");
        assert_ne!(c5, c4);
    }

    #[test]
    fn test_mainnet_rejects_stake_undelegate_claim() {
        let um = asset_id_from_denom("upenumbra");
        let validator = blake3_hash(b"test-val", b"mainnet-val");
        let unb_asset = unbonding_asset_id(&validator, 0);
        let alice = PqSpendKey::from_seed([0xA5u8; 32]);
        let mut pool = PqShieldedPool::new();
        let prover = PqTxProver::with_profile(SecurityProfile::Qrom128);

        let unb_note = PqNote::new(unb_asset, 1_000, alice.address(0), [0x11u8; 32]);
        let pos = pool.state_tree.insert(unb_note.commitment());
        pool.record_anchor(pool.state_tree.root());
        pool.advance_epoch();
        pool.advance_epoch();

        let (claim_tx, _) = prover
            .prove_tx(
                &PqTransactionPlan {
                    epoch: 2,
                    spends: vec![SpendPlan {
                        note: unb_note,
                        position: pos,
                    }],
                    outputs: vec![PqNote::new(um, 1_000, alice.address(0), [0x12u8; 32])],
                    swaps: vec![],
                    external_flows: vec![ExternalValueFlow::StakeUndelegateClaim {
                        validator_id: validator,
                        unbonding_asset_id: unb_asset,
                        um_asset_id: um,
                        unbonding_amount: 1_000,
                        penalty_bps: 0,
                        claimed_um: 1_000,
                    }],
                },
                &pool.state_tree,
                &alice,
            )
            .unwrap();
        assert!(matches!(
            pool.apply_tx_with_policy(&claim_tx, TxApplyPolicy::mainnet()),
            Err(PqPoolError::UnauthorizedPrivilegedMint)
        ));
    }

    #[test]
    fn test_registry_commitments_bind_all_security_fields() {
        // GovProposalRegistry::commitment must bind snapshot_nf_root.
        let mut reg = GovProposalRegistry::default();
        reg.proposals.insert(
            1,
            GovProposalSnapshot {
                proposal_id: 1,
                snapshot_anchor: [0x11; 32],
                snapshot_nf_root: [0x22; 32],
                start_height: 10,
                end_height: 20,
                eligible_asset: None,
            },
        );
        let base_gov = reg.commitment().expect("gov commitment");
        reg.proposals.get_mut(&1).unwrap().snapshot_nf_root = [0x33; 32];
        assert_ne!(reg.commitment().expect("gov commitment updated"), base_gov);

        // DaPinRegistry::commitment must bind bucket, receipt_nft_id, pinned_epoch, zoda_root.
        let mut pins = DaPinRegistry::default();
        let rec = DaPinRecord {
            blob_hash: [0xAA; 32],
            bucket: crate::tx::DaPinBucket::Small4Kb,
            deposit_uum: 1_000_000,
            receipt_nft_id: [0xBB; 32],
            pinned_epoch: 1,
            zoda_root: None,
        };
        pins.active.insert([0x01; 32], rec);
        pins.total_locked_deposit_uum = 1_000_000;
        let c0 = pins.commitment().expect("pin commitment");

        pins.active.get_mut(&[0x01; 32]).unwrap().bucket = crate::tx::DaPinBucket::Medium64Kb;
        let c1 = pins.commitment().expect("bucket changed");
        assert_ne!(c1, c0);

        pins.active.get_mut(&[0x01; 32]).unwrap().receipt_nft_id = [0xCC; 32];
        let c2 = pins.commitment().expect("receipt changed");
        assert_ne!(c2, c1);

        pins.active.get_mut(&[0x01; 32]).unwrap().pinned_epoch = 2;
        let c3 = pins.commitment().expect("epoch changed");
        assert_ne!(c3, c2);

        pins.active.get_mut(&[0x01; 32]).unwrap().zoda_root = Some([0xDD; 32]);
        let c4 = pins.commitment().expect("zoda_root changed");
        assert_ne!(c4, c3);
    }

    #[test]
    fn test_require_recorded_swap_output_checks_membership() {
        let um = asset_id_from_denom("upenumbra");
        let usdc = asset_id_from_denom("USDC");
        let alice = PqSpendKey::from_seed([0xB7u8; 32]);
        let mut pool = PqShieldedPool::new();
        let prover = PqTxProver::with_profile(SecurityProfile::Qrom128);

        // Record an unrelated BSOD so swap_outputs is non-empty!
        let bsod = BatchSwapOutputData {
            height: 1,
            asset_1: um,
            asset_2: usdc,
            delta_1: 100,
            delta_2: 0,
            lambda_1: 0,
            lambda_2: 100,
        };
        pool.record_batch_swap_output(&bsod);
        assert!(!pool.swap_outputs.is_empty());

        let unknown_cm = [0x55; 32];
        let (claim_tx, _) = prover
            .prove_tx(
                &PqTransactionPlan {
                    epoch: 0,
                    spends: vec![],
                    outputs: vec![PqNote::new(usdc, 50, alice.address(0), [0x21; 32])],
                    swaps: vec![],
                    external_flows: vec![ExternalValueFlow::DexSwapClaim {
                        swap_commitment: unknown_cm,
                        asset_1: um,
                        asset_2: usdc,
                        lambda_1_i: 0,
                        lambda_2_i: 50,
                    }],
                },
                &pool.state_tree,
                &alice,
            )
            .unwrap();

        let policy = TxApplyPolicy {
            allow_privileged_mints: false,
            min_unbonding_epochs: 0,
            require_recorded_swap_output: true,
            allow_public_migration: false,
            min_security_profile: SecurityProfile::Qrom128,
            allow_unverified_dex_claims: true,
            allow_experimental_defi_flows: false,
        };
        assert!(matches!(
            pool.apply_tx_with_policy(&claim_tx, policy),
            Err(PqPoolError::UnknownSwapOutput)
        ));

        pool.record_swap_commitment(unknown_cm);
        assert!(pool.apply_tx_with_policy(&claim_tx, policy).is_ok());
    }

    #[test]
    fn recorded_swap_commitments_persist_and_commit_in_both_roots() {
        let mut pool = PqShieldedPool::new();
        let sc0 = pool.state_commitment();
        let sr0 = pool.state_root();
        let cm = [0x42u8; 32];
        pool.record_swap_commitment(cm);
        let sc1 = pool.state_commitment();
        let sr1 = pool.state_root();
        assert_ne!(sc0, sc1);
        assert_ne!(sr0, sr1);

        let bytes = postcard::to_allocvec(&pool).expect("serialize pool");
        let restored = PqShieldedPool::from_postcard_compat(&bytes).expect("restore pool");
        assert!(restored.recorded_swap_commitments.contains(&cm));
        assert_eq!(restored.state_commitment(), sc1);
        assert_eq!(restored.state_root(), sr1);
    }

    #[test]
    fn spent_nf_order_persists_exact_tree_root_and_resyncs_on_mismatch() {
        let mut pool = PqShieldedPool::new();
        // Deliberately non-sorted insertion order!
        let nf_hi = [0xB0u8; 32];
        let nf_lo = [0x10u8; 32];
        let nf_mid = [0x50u8; 32];
        for nf in [nf_hi, nf_lo, nf_mid] {
            pool.spent_canonical_nullifiers.insert(nf);
            if pool.spent_nf_tree.insert(nf) {
                pool.spent_nf_order.push(nf);
            }
        }
        let expected_root = pool.spent_nf_tree.root();
        let sorted_root =
            crate::tree::IndexedNullifierTree::from_spent_set(&pool.spent_canonical_nullifiers)
                .root();
        assert_ne!(expected_root, sorted_root);

        let bytes = postcard::to_allocvec(&pool).expect("serialize pool");
        let mut restored = PqShieldedPool::from_postcard_compat(&bytes).expect("restore pool");
        // Simulate partial/desynced skipped tree after restore (e.g. only 1 leaf instead of 4).
        assert_eq!(restored.spent_nf_tree.len(), 1);
        restored.ensure_spent_nf_tree_synced();
        assert_eq!(restored.spent_nf_tree.len(), 4);
        assert_eq!(restored.spent_nf_tree.root(), expected_root);

        // Also trigger rebuild when tree len is non-empty yet short (e.g. missing 1 entry).
        restored.spent_nf_tree = crate::tree::IndexedNullifierTree::new();
        restored.spent_nf_tree.insert(nf_hi);
        assert_eq!(restored.spent_nf_tree.len(), 2);
        restored.ensure_spent_nf_tree_synced();
        assert_eq!(restored.spent_nf_tree.len(), 4);
        assert_eq!(restored.spent_nf_tree.root(), expected_root);
    }

    #[test]
    fn pool_rejects_zero_amount_bridge_mints() {
        let mut pool = PqShieldedPool::new();
        let asset = crate::keys::asset_id_from_denom("pzec");
        let policy = TxApplyPolicy::test_fixtures();
        let anchor = pool.state_tree.root();

        let mk_tx = |flow: ExternalValueFlow| PqTransaction {
            body: crate::tx::PqTransactionBody {
                profile: crate::tx::SecurityProfile::Classical100,
                anchor_root: anchor,
                epoch: 0,
                nullifiers: vec![],
                output_commitments: vec![],
                swaps: vec![],
                external_flows: vec![flow],
                visible_balance: vec![],
                balance_slots: 0,
                spend_auth_comms: vec![],
            },
            spend_auths: vec![],
            proof: crate::r1cs_proof::R1csProof {
                log_size: 16,
                queries: 121,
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

        let metrics = TxVerifyMetrics {
            verify_ms: 0.0,
            ligerito_ok: true,
            r1cs_ok: true,
            wots_ok: true,
            balance_ok: true,
        };

        let frost_zero = mk_tx(ExternalValueFlow::FrostBridgeMint {
            chain_tag: "zcash-orchard".into(),
            asset_id: asset,
            amount: 0,
            source_txid: [0x11; 32],
        });
        assert!(matches!(
            pool.apply_tx_preverified_deferred(&frost_zero, policy, metrics.clone()),
            Err(PqPoolError::ZeroAmountFlow)
        ));

        let ibc_zero = mk_tx(ExternalValueFlow::IbcV2EvmMint {
            evm_chain_id: 1,
            token_contract: [0u8; 20],
            asset_id: asset,
            amount: 0,
            packet_seq: 1,
            evm_state_proof_hash: [0x22; 32],
        });
        assert!(matches!(
            pool.apply_tx_preverified_deferred(&ibc_zero, policy, metrics),
            Err(PqPoolError::ZeroAmountFlow)
        ));
    }

    #[test]
    fn gov_registry_postcard_compat_and_legacy_state_commitment_v1() {
        #[derive(Serialize)]
        struct PqGovernanceConfigV1 {
            enable_staking_governance: bool,
            enable_dex_auctions: bool,
            enable_escrow: bool,
            enable_lending_margin: bool,
            enable_syndicates: bool,
            enable_compute_router: bool,
            enable_token_factory: bool,
            compute_auditor_bounty_bps: u64,
            compute_min_provider_bond_um: u64,
            compute_bf16_max_drift_ppm: u32,
            compute_fp8_max_drift_ppm: u32,
            compute_q4_max_drift_ppm: u32,
            token_factory_create_fee_um: u64,
            token_factory_max_epoch_spend_bps: u64,
            config_version: u64,
        }
        #[derive(Serialize)]
        struct GovProposalRegistryV1 {
            proposals: BTreeMap<u64, GovProposalSnapshot>,
            lqt_epoch_anchors: BTreeMap<u64, (Hash32, Hash32, u64)>,
            spent_nullifier_heights: BTreeMap<Nullifier, u64>,
            current_height: u64,
            config: PqGovernanceConfigV1,
        }

        let mut proposals = BTreeMap::new();
        proposals.insert(
            7,
            GovProposalSnapshot {
                proposal_id: 7,
                snapshot_anchor: [0x11; 32],
                snapshot_nf_root: [0x22; 32],
                start_height: 100,
                end_height: 200,
                eligible_asset: Some([0x33; 32]),
            },
        );
        let legacy = GovProposalRegistryV1 {
            proposals,
            lqt_epoch_anchors: BTreeMap::new(),
            spent_nullifier_heights: BTreeMap::new(),
            current_height: 42270,
            config: PqGovernanceConfigV1 {
                enable_staking_governance: true,
                enable_dex_auctions: true,
                enable_escrow: false,
                enable_lending_margin: false,
                enable_syndicates: true,
                enable_compute_router: false,
                enable_token_factory: true,
                compute_auditor_bounty_bps: crate::compute::AUDITOR_BOUNTY_BPS,
                compute_min_provider_bond_um: crate::compute::MIN_PROVIDER_BOND_UM,
                compute_bf16_max_drift_ppm: 15_000,
                compute_fp8_max_drift_ppm: 90_000,
                compute_q4_max_drift_ppm: 250_000,
                token_factory_create_fee_um: 10_000_000,
                token_factory_max_epoch_spend_bps: 2_500,
                config_version: 3,
            },
        };
        let legacy_bytes = postcard::to_allocvec(&legacy).expect("encode legacy gov registry");
        let decoded = GovProposalRegistry::from_postcard_compat(&legacy_bytes)
            .expect("decode legacy v1 gov registry");
        assert_eq!(decoded.current_height, 42270);
        assert_eq!(decoded.config.config_version, 3);
        assert_eq!(decoded.config.max_block_pq_txs, default_max_block_pq_txs());
        assert_eq!(decoded.config.max_block_pq_bytes, default_max_block_pq_bytes());
        assert_eq!(decoded.config.ac_activation_epoch, None);
        assert!(!decoded.config.fee_market_2d_enabled);

        // Current v2 payload also round-trips cleanly.
        let mut current = decoded.clone();
        current.config.max_block_pq_txs = 128;
        current.config.fee_market_2d_enabled = true;
        let current_bytes = postcard::to_allocvec(&current).expect("encode current gov registry");
        let decoded_v2 = GovProposalRegistry::from_postcard_compat(&current_bytes)
            .expect("decode current v2 gov registry");
        assert_eq!(decoded_v2, current);

        // Trailing garbage bytes must be rejected for both v1 and v2.
        let mut bad_v1 = legacy_bytes.clone();
        bad_v1.push(0xAA);
        assert!(GovProposalRegistry::from_postcard_compat(&bad_v1).is_err());
        let mut bad_v2 = current_bytes.clone();
        bad_v2.push(0xBB);
        assert!(GovProposalRegistry::from_postcard_compat(&bad_v2).is_err());

        // Legacy v1 state_commitment matches the exact pre-upgrade formula and differs from v2.
        let mut pool = PqShieldedPool::new();
        pool.gov_registry = decoded;
        let v1_root = pool.legacy_state_commitment_v1();
        let v2_root = pool.state_commitment();
        assert_ne!(v1_root, v2_root);

        let mut expected_buf = Vec::new();
        expected_buf.extend_from_slice(&pool.state_tree.root());
        expected_buf.extend_from_slice(&pool.state_tree.len().to_le_bytes());
        expected_buf.extend_from_slice(&pool.nullifiers.current_epoch.to_le_bytes());
        expected_buf.extend_from_slice(&pool.nullifiers.historical_accumulator_root);
        expected_buf.extend_from_slice(&(pool.spent_canonical_nullifiers.len() as u64).to_le_bytes());
        expected_buf.extend_from_slice(&(pool.active_escrows.len() as u64).to_le_bytes());
        expected_buf.extend_from_slice(&(pool.active_loan_offers.len() as u64).to_le_bytes());
        expected_buf.extend_from_slice(&(pool.active_margin_positions.len() as u64).to_le_bytes());
        expected_buf.extend_from_slice(&(pool.syndicate_treasuries.len() as u64).to_le_bytes());
        expected_buf.push(u8::from(pool.legacy_v1_frozen));
        expected_buf.push(u8::from(pool.turnstile_breaker_tripped));
        if let Some(c) = pool.gov_registry.legacy_commitment_v1() {
            expected_buf.extend_from_slice(&c);
        }
        let expected_v1 =
            crate::keys::blake3_hash(b"penumbra2-pq-pool-state-root-v1", &expected_buf);
        assert_eq!(v1_root, expected_v1);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::mul_le_mul_u128;
    use crate::tx::DaPinBucket;

    #[kani::proof]
    fn prove_mul_le_mul_u128_monotonic_and_sound() {
        let a: u128 = kani::any();
        let b: u128 = kani::any();
        let c: u128 = kani::any();
        let d: u128 = kani::any();
        if a <= c && b <= d {
            kani::assert(mul_le_mul_u128(a, b, c, d), "monotonicity violated");
        }
        // Reflexivity & commutativity
        kani::assert(mul_le_mul_u128(a, b, b, a), "commutativity violated");
        kani::assert(mul_le_mul_u128(a, b, a, b), "reflexivity violated");
    }

    #[kani::proof]
    fn prove_da_pin_bucket_injective_and_positive() {
        let buckets = [
            DaPinBucket::Small4Kb,
            DaPinBucket::Medium64Kb,
            DaPinBucket::Large1Mb,
        ];
        for i in 0..buckets.len() {
            kani::assert(buckets[i].deposit_uum() > 0, "deposit must be positive");
            for j in (i + 1)..buckets.len() {
                kani::assert(buckets[i].tag() != buckets[j].tag(), "bucket tags must be distinct");
                kani::assert(
                    buckets[i].deposit_uum() < buckets[j].deposit_uum(),
                    "bucket deposits must be strictly ordered",
                );
            }
        }
    }
}
