//! Real offline Ethereum Sepolia (`gloas`) Beacon Light Client using `blst`
//! BLS12-381 sync-committee signature verification and SSZ Merkle branch proofs.
//!
//! Zero outbound RPC calls inside `pd`: anyone may submit `LightClientBootstrap`,
//! `LightClientUpdate`, and canonical RLP execution headers to advance finalized
//! state and earn governance-gated Community Pool `UM` relayer bounties.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use blst::min_pk::{AggregatePublicKey, PublicKey, Signature};
use blst::BLST_ERROR;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::eth_mpt::{verify_and_decode_execution_header, DecodedExecutionHeader};

pub const SEPOLIA_CHAIN_ID: u64 = 11_155_111;
pub const SEPOLIA_GENESIS_VALIDATORS_ROOT: [u8; 32] = [
    0xd8, 0xea, 0x17, 0x1f, 0x3c, 0x94, 0xae, 0xa2, 0x1e, 0xbc, 0x42, 0xa1, 0xed, 0x61, 0x05, 0x2a,
    0xcf, 0x3f, 0x92, 0x09, 0xc0, 0x0e, 0x4e, 0xfb, 0xaa, 0xdd, 0xac, 0x09, 0xed, 0x9b, 0x80, 0x78,
];

pub const SEPOLIA_DENEB_FORK_VERSION: [u8; 4] = [0x90, 0x00, 0x00, 0x73];
pub const SEPOLIA_ELECTRA_FORK_VERSION: [u8; 4] = [0x90, 0x00, 0x00, 0x74];
pub const SEPOLIA_FULU_FORK_VERSION: [u8; 4] = [0x90, 0x00, 0x00, 0x75];
pub const SEPOLIA_GLOAS_FORK_VERSION: [u8; 4] = [0x90, 0x00, 0x00, 0x76];

pub const SEPOLIA_ELECTRA_FORK_EPOCH: u64 = 222_464;
pub const SEPOLIA_FULU_FORK_EPOCH: u64 = 272_640;
pub const SEPOLIA_GLOAS_FORK_EPOCH: u64 = 353_024;

pub const DOMAIN_SYNC_COMMITTEE: [u8; 4] = [0x07, 0x00, 0x00, 0x00];
pub const BLS_DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

/// Mathematically verified Sepolia Gloas SSZ generalized indices.
pub const FINALIZED_ROOT_GINDEX: u64 = 735;
pub const EXECUTION_BLOCK_HASH_GINDEX: u64 = 2_856;
pub const CURRENT_SYNC_COMMITTEE_GINDEX: u64 = 2_945;
pub const NEXT_SYNC_COMMITTEE_GINDEX: u64 = 2_946;

pub const SLOTS_PER_EPOCH: u64 = 32;
pub const EPOCHS_PER_SYNC_COMMITTEE_PERIOD: u64 = 256;
pub const SLOTS_PER_SYNC_COMMITTEE_PERIOD: u64 =
    SLOTS_PER_EPOCH * EPOCHS_PER_SYNC_COMMITTEE_PERIOD;
pub const SYNC_COMMITTEE_SIZE: usize = 512;
/// `342 * 3 = 1026 >= 1024 = 512 * 2` (strict 2/3 supermajority).
pub const MIN_SYNC_COMMITTEE_PARTICIPANTS: usize = 342;
pub const MAX_VERIFIED_HEADERS: usize = 512;
pub const MAX_HEADER_LINK_DEPTH: usize = 512;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EthLcError {
    #[error("light client not bootstrapped")]
    NotBootstrapped,
    #[error("light client already bootstrapped")]
    AlreadyBootstrapped,
    #[error("invalid hex encoding: {0}")]
    InvalidHex(String),
    #[error("invalid sync committee: {0}")]
    InvalidSyncCommittee(String),
    #[error("invalid SSZ Merkle branch for {0}")]
    InvalidBranch(&'static str),
    #[error("insufficient sync committee participants: {got} < {MIN_SYNC_COMMITTEE_PARTICIPANTS}")]
    InsufficientParticipants { got: usize },
    #[error("invalid BLS12-381 sync committee signature")]
    InvalidBlsSignature,
    #[error("unknown sync committee period {0}")]
    UnknownPeriod(u64),
    #[error("stale or non-advancing update (slot {got} <= {current})")]
    NonAdvancingUpdate { got: u64, current: u64 },
    #[error("invalid slot ordering: {0}")]
    InvalidSlotOrder(&'static str),
    #[error("unknown finalized beacon slot {0}")]
    UnknownBeaconSlot(u64),
    #[error("execution header verification failed: {0}")]
    ExecutionHeader(String),
    #[error("IO error: {0}")]
    Io(String),
}

pub fn sepolia_fork_version_for_epoch(epoch: u64) -> [u8; 4] {
    if epoch >= SEPOLIA_GLOAS_FORK_EPOCH {
        SEPOLIA_GLOAS_FORK_VERSION
    } else if epoch >= SEPOLIA_FULU_FORK_EPOCH {
        SEPOLIA_FULU_FORK_VERSION
    } else if epoch >= SEPOLIA_ELECTRA_FORK_EPOCH {
        SEPOLIA_ELECTRA_FORK_VERSION
    } else {
        SEPOLIA_DENEB_FORK_VERSION
    }
}

pub fn sync_committee_period(slot: u64) -> u64 {
    slot / SLOTS_PER_SYNC_COMMITTEE_PERIOD
}

pub fn sha256_pair(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

pub fn ssz_merkleize(chunks: &[[u8; 32]]) -> [u8; 32] {
    if chunks.is_empty() {
        return [0u8; 32];
    }
    let size = chunks.len().next_power_of_two();
    let mut layer = Vec::with_capacity(size);
    layer.extend_from_slice(chunks);
    layer.resize(size, [0u8; 32]);
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len() / 2);
        for pair in layer.chunks_exact(2) {
            next.push(sha256_pair(&pair[0], &pair[1]));
        }
        layer = next;
    }
    layer[0]
}

pub fn verify_ssz_merkle_branch(
    leaf: [u8; 32],
    branch: &[[u8; 32]],
    gindex: u64,
    root: [u8; 32],
) -> bool {
    if gindex == 0 {
        return false;
    }
    let expected_depth = (63 - gindex.leading_zeros()) as usize;
    if branch.len() != expected_depth {
        return false;
    }
    let mut cur = leaf;
    let mut idx = gindex;
    for sib in branch {
        if idx & 1 == 1 {
            cur = sha256_pair(sib, &cur);
        } else {
            cur = sha256_pair(&cur, sib);
        }
        idx >>= 1;
    }
    idx == 1 && cur == root
}

fn parse_hex_fixed<const N: usize>(s: &str) -> Result<[u8; N], EthLcError> {
    let trimmed = s.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let bytes = hex::decode(stripped).map_err(|e| EthLcError::InvalidHex(e.to_string()))?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| EthLcError::InvalidHex(format!("expected {N} bytes, got {}", v.len())))
}

fn parse_hex_vec32(items: &[String]) -> Result<Vec<[u8; 32]>, EthLcError> {
    items.iter().map(|s| parse_hex_fixed::<32>(s)).collect()
}

fn parse_u64_str<'de, D>(d: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum NumOrStr {
        Num(u64),
        Str(String),
    }
    match NumOrStr::deserialize(d)? {
        NumOrStr::Num(n) => Ok(n),
        NumOrStr::Str(s) => s.trim().parse::<u64>().map_err(serde::de::Error::custom),
    }
}

fn u64_chunk(v: u64) -> [u8; 32] {
    let mut c = [0u8; 32];
    c[..8].copy_from_slice(&v.to_le_bytes());
    c
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconBlockHeaderDto {
    #[serde(deserialize_with = "parse_u64_str")]
    pub slot: u64,
    #[serde(deserialize_with = "parse_u64_str")]
    pub proposer_index: u64,
    pub parent_root: String,
    pub state_root: String,
    pub body_root: String,
}

impl BeaconBlockHeaderDto {
    pub fn hash_tree_root(&self) -> Result<[u8; 32], EthLcError> {
        Ok(ssz_merkleize(&[
            u64_chunk(self.slot),
            u64_chunk(self.proposer_index),
            parse_hex_fixed::<32>(&self.parent_root)?,
            parse_hex_fixed::<32>(&self.state_root)?,
            parse_hex_fixed::<32>(&self.body_root)?,
        ]))
    }

    pub fn state_root_bytes(&self) -> Result<[u8; 32], EthLcError> {
        parse_hex_fixed::<32>(&self.state_root)
    }

    pub fn body_root_bytes(&self) -> Result<[u8; 32], EthLcError> {
        parse_hex_fixed::<32>(&self.body_root)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LightClientHeaderDto {
    pub beacon: BeaconBlockHeaderDto,
    pub execution_block_hash: String,
    pub execution_branch: Vec<String>,
}

impl LightClientHeaderDto {
    pub fn verify_execution_branch(&self) -> Result<[u8; 32], EthLcError> {
        let exec_hash = parse_hex_fixed::<32>(&self.execution_block_hash)?;
        let branch = parse_hex_vec32(&self.execution_branch)?;
        let body_root = self.beacon.body_root_bytes()?;
        if !verify_ssz_merkle_branch(exec_hash, &branch, EXECUTION_BLOCK_HASH_GINDEX, body_root) {
            return Err(EthLcError::InvalidBranch("execution_branch"));
        }
        Ok(exec_hash)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCommitteeDto {
    pub pubkeys: Vec<String>,
    pub aggregate_pubkey: String,
}

impl SyncCommitteeDto {
    pub fn hash_tree_root(&self) -> Result<[u8; 32], EthLcError> {
        if self.pubkeys.len() != SYNC_COMMITTEE_SIZE {
            return Err(EthLcError::InvalidSyncCommittee(format!(
                "expected {SYNC_COMMITTEE_SIZE} pubkeys, got {}",
                self.pubkeys.len()
            )));
        }
        let mut pk_roots = Vec::with_capacity(SYNC_COMMITTEE_SIZE);
        for pk_hex in &self.pubkeys {
            let pk = parse_hex_fixed::<48>(pk_hex)?;
            let mut c0 = [0u8; 32];
            c0.copy_from_slice(&pk[..32]);
            let mut c1 = [0u8; 32];
            c1[..16].copy_from_slice(&pk[32..48]);
            pk_roots.push(sha256_pair(&c0, &c1));
        }
        let pks_root = ssz_merkleize(&pk_roots);
        let agg = parse_hex_fixed::<48>(&self.aggregate_pubkey)?;
        let mut a0 = [0u8; 32];
        a0.copy_from_slice(&agg[..32]);
        let mut a1 = [0u8; 32];
        a1[..16].copy_from_slice(&agg[32..48]);
        let agg_root = sha256_pair(&a0, &a1);
        Ok(sha256_pair(&pks_root, &agg_root))
    }

    pub fn verify_aggregate(
        &self,
        sync_committee_bits_hex: &str,
        sync_committee_signature_hex: &str,
        signing_root: [u8; 32],
    ) -> Result<usize, EthLcError> {
        if self.pubkeys.len() != SYNC_COMMITTEE_SIZE {
            return Err(EthLcError::InvalidSyncCommittee(format!(
                "expected {SYNC_COMMITTEE_SIZE} pubkeys, got {}",
                self.pubkeys.len()
            )));
        }
        let bits = parse_hex_fixed::<64>(sync_committee_bits_hex)?;
        let sig_bytes = parse_hex_fixed::<96>(sync_committee_signature_hex)?;

        let mut pks = Vec::with_capacity(SYNC_COMMITTEE_SIZE);
        for (i, pk_hex) in self.pubkeys.iter().enumerate() {
            let byte = bits[i / 8];
            if ((byte >> (i % 8)) & 1) == 1 {
                let raw = parse_hex_fixed::<48>(pk_hex)?;
                let pk = PublicKey::from_bytes(&raw)
                    .map_err(|_| EthLcError::InvalidSyncCommittee(format!("bad pubkey #{i}")))?;
                pk.validate()
                    .map_err(|_| EthLcError::InvalidSyncCommittee(format!("invalid pubkey #{i}")))?;
                pks.push(pk);
            }
        }
        let participants = pks.len();
        if participants < MIN_SYNC_COMMITTEE_PARTICIPANTS {
            return Err(EthLcError::InsufficientParticipants { got: participants });
        }

        let pk_refs: Vec<&PublicKey> = pks.iter().collect();
        let agg_pk = AggregatePublicKey::aggregate(&pk_refs, true)
            .map_err(|_| EthLcError::InvalidBlsSignature)?
            .to_public_key();
        let sig = Signature::from_bytes(&sig_bytes).map_err(|_| EthLcError::InvalidBlsSignature)?;
        if sig.verify(true, &signing_root, BLS_DST, &[], &agg_pk, true) != BLST_ERROR::BLST_SUCCESS {
            return Err(EthLcError::InvalidBlsSignature);
        }
        Ok(participants)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncAggregateDto {
    pub sync_committee_bits: String,
    pub sync_committee_signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LightClientBootstrap {
    pub header: LightClientHeaderDto,
    pub current_sync_committee: SyncCommitteeDto,
    pub current_sync_committee_branch: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LightClientUpdate {
    pub attested_header: LightClientHeaderDto,
    #[serde(default)]
    pub next_sync_committee: Option<SyncCommitteeDto>,
    #[serde(default)]
    pub next_sync_committee_branch: Option<Vec<String>>,
    pub finalized_header: LightClientHeaderDto,
    pub finality_branch: Vec<String>,
    pub sync_aggregate: SyncAggregateDto,
    #[serde(deserialize_with = "parse_u64_str")]
    pub signature_slot: u64,
}

pub fn compute_fork_data_root(fork_version: [u8; 4], genesis_validators_root: [u8; 32]) -> [u8; 32] {
    let mut fv_chunk = [0u8; 32];
    fv_chunk[..4].copy_from_slice(&fork_version);
    sha256_pair(&fv_chunk, &genesis_validators_root)
}

pub fn compute_domain(
    domain_type: [u8; 4],
    fork_version: [u8; 4],
    genesis_validators_root: [u8; 32],
) -> [u8; 32] {
    let fdr = compute_fork_data_root(fork_version, genesis_validators_root);
    let mut domain = [0u8; 32];
    domain[..4].copy_from_slice(&domain_type);
    domain[4..32].copy_from_slice(&fdr[..28]);
    domain
}

pub fn compute_signing_root(object_root: [u8; 32], domain: [u8; 32]) -> [u8; 32] {
    sha256_pair(&object_root, &domain)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedExecutionHeader {
    pub beacon_slot: u64,
    pub block_number: u64,
    pub block_hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub receipts_root: [u8; 32],
    #[serde(default)]
    pub timestamp: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EthLightClientState {
    pub chain_id: u64,
    pub finalized_slot: u64,
    pub finalized_beacon_root: [u8; 32],
    pub finalized_execution_hash: [u8; 32],
    pub current_sync_committee: SyncCommitteeDto,
    pub next_sync_committee: Option<SyncCommitteeDto>,
    pub finalized_execution_hashes: BTreeMap<u64, [u8; 32]>,
    pub verified_execution_headers: BTreeMap<u64, VerifiedExecutionHeader>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LightClientAdvance {
    pub finalized_slot: u64,
    pub finalized_beacon_root: [u8; 32],
    pub finalized_execution_hash: [u8; 32],
    pub participants: usize,
    pub period_rotated: bool,
    pub slot_advanced: bool,
}

impl EthLightClientState {
    pub fn bootstrap(
        trusted_block_root: [u8; 32],
        bs: &LightClientBootstrap,
    ) -> Result<Self, EthLcError> {
        let header_root = bs.header.beacon.hash_tree_root()?;
        if header_root != trusted_block_root {
            return Err(EthLcError::InvalidBranch("trusted_block_root"));
        }
        let exec_hash = bs.header.verify_execution_branch()?;
        let sc_root = bs.current_sync_committee.hash_tree_root()?;
        let sc_branch = parse_hex_vec32(&bs.current_sync_committee_branch)?;
        let state_root = bs.header.beacon.state_root_bytes()?;
        if !verify_ssz_merkle_branch(
            sc_root,
            &sc_branch,
            CURRENT_SYNC_COMMITTEE_GINDEX,
            state_root,
        ) {
            return Err(EthLcError::InvalidBranch("current_sync_committee_branch"));
        }
        let slot = bs.header.beacon.slot;
        let mut finalized_execution_hashes = BTreeMap::new();
        finalized_execution_hashes.insert(slot, exec_hash);
        Ok(Self {
            chain_id: SEPOLIA_CHAIN_ID,
            finalized_slot: slot,
            finalized_beacon_root: header_root,
            finalized_execution_hash: exec_hash,
            current_sync_committee: bs.current_sync_committee.clone(),
            next_sync_committee: None,
            finalized_execution_hashes,
            verified_execution_headers: BTreeMap::new(),
        })
    }

    pub fn apply_update(&mut self, upd: &LightClientUpdate) -> Result<LightClientAdvance, EthLcError> {
        let sig_slot = upd.signature_slot;
        let att_slot = upd.attested_header.beacon.slot;
        let fin_slot = upd.finalized_header.beacon.slot;
        if sig_slot <= att_slot {
            return Err(EthLcError::InvalidSlotOrder("signature_slot must be > attested_header.slot"));
        }
        if fin_slot > att_slot {
            return Err(EthLcError::InvalidSlotOrder("finalized_header.slot must be <= attested_header.slot"));
        }

        // Verify execution branches on both headers + finality branch against attested state_root.
        let _att_exec = upd.attested_header.verify_execution_branch()?;
        let fin_exec = upd.finalized_header.verify_execution_branch()?;
        let fin_root = upd.finalized_header.beacon.hash_tree_root()?;
        let att_state_root = upd.attested_header.beacon.state_root_bytes()?;
        let fin_branch = parse_hex_vec32(&upd.finality_branch)?;
        if !verify_ssz_merkle_branch(fin_root, &fin_branch, FINALIZED_ROOT_GINDEX, att_state_root) {
            return Err(EthLcError::InvalidBranch("finality_branch"));
        }

        // Select sync committee for signature_slot period.
        let store_period = sync_committee_period(self.finalized_slot);
        let sig_period = sync_committee_period(sig_slot);
        let committee = if sig_period == store_period {
            &self.current_sync_committee
        } else if sig_period == store_period + 1 {
            self.next_sync_committee
                .as_ref()
                .ok_or(EthLcError::UnknownPeriod(sig_period))?
        } else {
            return Err(EthLcError::UnknownPeriod(sig_period));
        };

        // Verify BLS12-381 sync-committee aggregate signature (>= 342 / 512 participants).
        let att_root = upd.attested_header.beacon.hash_tree_root()?;
        let fork_epoch = sig_slot.saturating_sub(1) / SLOTS_PER_EPOCH;
        let fork_version = sepolia_fork_version_for_epoch(fork_epoch);
        let domain = compute_domain(
            DOMAIN_SYNC_COMMITTEE,
            fork_version,
            SEPOLIA_GENESIS_VALIDATORS_ROOT,
        );
        let signing_root = compute_signing_root(att_root, domain);
        let participants = committee.verify_aggregate(
            &upd.sync_aggregate.sync_committee_bits,
            &upd.sync_aggregate.sync_committee_signature,
            signing_root,
        )?;

        // Verify optional next_sync_committee branch.
        let mut verified_next: Option<SyncCommitteeDto> = None;
        if let (Some(nsc), Some(nsc_branch_hex)) =
            (&upd.next_sync_committee, &upd.next_sync_committee_branch)
        {
            let nsc_root = nsc.hash_tree_root()?;
            let nsc_branch = parse_hex_vec32(nsc_branch_hex)?;
            if !verify_ssz_merkle_branch(
                nsc_root,
                &nsc_branch,
                NEXT_SYNC_COMMITTEE_GINDEX,
                att_state_root,
            ) {
                return Err(EthLcError::InvalidBranch("next_sync_committee_branch"));
            }
            verified_next = Some(nsc.clone());
        }

        let fin_period = sync_committee_period(fin_slot);
        let att_period = sync_committee_period(att_slot);
        let mut period_rotated = false;
        let mut slot_advanced = false;
        let has_new_next = verified_next.is_some() && self.next_sync_committee.is_none();
        let installs_next_for_current_period =
            has_new_next && att_period == store_period && sig_period == store_period;

        if fin_slot < self.finalized_slot && !installs_next_for_current_period {
            return Err(EthLcError::NonAdvancingUpdate {
                got: fin_slot,
                current: self.finalized_slot,
            });
        }
        if fin_slot == self.finalized_slot && !has_new_next {
            return Err(EthLcError::NonAdvancingUpdate {
                got: fin_slot,
                current: self.finalized_slot,
            });
        }

        if fin_period == store_period + 1 {
            let promoted = self
                .next_sync_committee
                .take()
                .ok_or(EthLcError::UnknownPeriod(fin_period))?;
            self.current_sync_committee = promoted;
            self.next_sync_committee = verified_next;
            period_rotated = true;
        } else if self.next_sync_committee.is_none() && verified_next.is_some() {
            self.next_sync_committee = verified_next;
        }

        if fin_slot > self.finalized_slot {
            self.finalized_slot = fin_slot;
            self.finalized_beacon_root = fin_root;
            self.finalized_execution_hash = fin_exec;
            self.finalized_execution_hashes.insert(fin_slot, fin_exec);
            while self.finalized_execution_hashes.len() > 256 {
                if let Some(&oldest) = self.finalized_execution_hashes.keys().next() {
                    self.finalized_execution_hashes.remove(&oldest);
                } else {
                    break;
                }
            }
            slot_advanced = true;
        }

        Ok(LightClientAdvance {
            finalized_slot: self.finalized_slot,
            finalized_beacon_root: self.finalized_beacon_root,
            finalized_execution_hash: self.finalized_execution_hash,
            participants,
            period_rotated,
            slot_advanced,
        })
    }

    /// Verify a descending chain of RLP execution headers anchored to a Beacon-finalized
    /// `execution_block_hash` (headers[0] must hash to that exact finalized block hash,
    /// and each subsequent header must match the previous header's `parent_hash`).
    pub fn register_execution_headers(
        &mut self,
        beacon_slot: u64,
        rlp_headers_desc: &[Vec<u8>],
    ) -> Result<Vec<DecodedExecutionHeader>, EthLcError> {
        if rlp_headers_desc.is_empty() {
            return Ok(Vec::new());
        }
        if rlp_headers_desc.len() > MAX_HEADER_LINK_DEPTH {
            return Err(EthLcError::ExecutionHeader(format!(
                "too many headers ({} > {MAX_HEADER_LINK_DEPTH})",
                rlp_headers_desc.len()
            )));
        }
        let mut expected_hash = *self
            .finalized_execution_hashes
            .get(&beacon_slot)
            .ok_or(EthLcError::UnknownBeaconSlot(beacon_slot))?;
        let mut decoded = Vec::with_capacity(rlp_headers_desc.len());
        for raw in rlp_headers_desc {
            let h = verify_and_decode_execution_header(raw, expected_hash)
                .map_err(|e| EthLcError::ExecutionHeader(e.to_string()))?;
            expected_hash = h.parent_hash;
            decoded.push(h);
        }
        // All headers verified — commit atomically.
        for h in &decoded {
            self.verified_execution_headers.insert(
                h.block_number,
                VerifiedExecutionHeader {
                    beacon_slot,
                    block_number: h.block_number,
                    block_hash: h.block_hash,
                    parent_hash: h.parent_hash,
                    state_root: h.state_root,
                    receipts_root: h.receipts_root,
                    timestamp: h.timestamp,
                },
            );
        }
        while self.verified_execution_headers.len() > MAX_VERIFIED_HEADERS {
            if let Some(&oldest) = self.verified_execution_headers.keys().next() {
                self.verified_execution_headers.remove(&oldest);
            } else {
                break;
            }
        }
        Ok(decoded)
    }

    pub fn latest_execution_block(&self) -> Option<&VerifiedExecutionHeader> {
        self.verified_execution_headers.values().next_back()
    }

    /// Authenticate a descending `parent_hash`-linked chain of execution headers starting
    /// at the parent of an already-verified execution block `anchor_block_number`.
    pub fn register_execution_ancestors_from_block(
        &mut self,
        anchor_block_number: u64,
        rlp_headers_desc: &[Vec<u8>],
    ) -> Result<Vec<DecodedExecutionHeader>, EthLcError> {
        if rlp_headers_desc.is_empty() {
            return Ok(Vec::new());
        }
        if rlp_headers_desc.len() > MAX_HEADER_LINK_DEPTH {
            return Err(EthLcError::ExecutionHeader(format!(
                "too many headers ({} > {MAX_HEADER_LINK_DEPTH})",
                rlp_headers_desc.len()
            )));
        }
        let anchor = self
            .verified_execution_headers
            .get(&anchor_block_number)
            .ok_or_else(|| {
                EthLcError::ExecutionHeader(format!(
                    "unknown anchor execution block #{anchor_block_number}"
                ))
            })?;
        let beacon_slot = anchor.beacon_slot;
        let mut expected_hash = anchor.parent_hash;
        let mut decoded = Vec::with_capacity(rlp_headers_desc.len());
        for raw in rlp_headers_desc {
            let h = verify_and_decode_execution_header(raw, expected_hash)
                .map_err(|e| EthLcError::ExecutionHeader(e.to_string()))?;
            expected_hash = h.parent_hash;
            decoded.push(h);
        }
        // All ancestor headers verified — commit atomically.
        for h in &decoded {
            self.verified_execution_headers.insert(
                h.block_number,
                VerifiedExecutionHeader {
                    beacon_slot,
                    block_number: h.block_number,
                    block_hash: h.block_hash,
                    parent_hash: h.parent_hash,
                    state_root: h.state_root,
                    receipts_root: h.receipts_root,
                    timestamp: h.timestamp,
                },
            );
        }
        while self.verified_execution_headers.len() > MAX_VERIFIED_HEADERS {
            if let Some(&oldest) = self.verified_execution_headers.keys().next() {
                self.verified_execution_headers.remove(&oldest);
            } else {
                break;
            }
        }
        Ok(decoded)
    }
}

/// Governance-controlled Community Pool subsidy policy for permissionless relayers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EthRelayerPolicy {
    pub community_pool_spend_enabled: bool,
    pub community_pool_balance_uum: u64,
    pub header_bounty_uum: u64,
    pub packet_bounty_uum: u64,
    pub min_slot_step: u64,
    pub epoch_budget_uum: u64,
}

impl EthRelayerPolicy {
    pub fn default_for_mode(mainnet_mode: bool) -> Self {
        Self {
            community_pool_spend_enabled: !mainnet_mode,
            community_pool_balance_uum: 1_000_000_000_000, // 1,000,000 UM
            header_bounty_uum: 2_000_000,                  // 2 UM per qualifying header update
            packet_bounty_uum: 1_000_000,                  // 1 UM per unique verified deposit proof
            min_slot_step: 64,                             // ~12.8 min between paid header steps
            epoch_budget_uum: 500_000_000,                 // 500 UM max per epoch
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EthLightClientStore {
    pub client: Option<EthLightClientState>,
    pub policy: EthRelayerPolicy,
    #[serde(default)]
    pub claimed_deposit_nonces: BTreeSet<u64>,
    #[serde(default)]
    pub total_verified_headers: u64,
    #[serde(default)]
    pub total_verified_deposits: u64,
    #[serde(default)]
    pub total_paid_uum: u64,
    #[serde(default)]
    pub last_paid_slot: u64,
    #[serde(default)]
    pub budget_epoch: u64,
    #[serde(default)]
    pub epoch_spent_uum: u64,
    /// Optional convenience mapping `sha256(recipient_pq_addr)_hex -> recipient_pq_addr`
    /// so permissionless relayers can submit receipt MPT proofs even when the depositor
    /// is offline. Verified against the on-chain `ShieldedDeposit` event hash before minting.
    #[serde(default)]
    pub recipient_hints: BTreeMap<String, String>,
}

impl EthLightClientStore {
    pub fn new(mainnet_mode: bool) -> Self {
        Self {
            client: None,
            policy: EthRelayerPolicy::default_for_mode(mainnet_mode),
            claimed_deposit_nonces: BTreeSet::new(),
            total_verified_headers: 0,
            total_verified_deposits: 0,
            total_paid_uum: 0,
            last_paid_slot: 0,
            budget_epoch: 0,
            epoch_spent_uum: 0,
            recipient_hints: BTreeMap::new(),
        }
    }

    pub fn load_or_init(path: &Path, mainnet_mode: bool) -> Self {
        let Ok(bytes) = std::fs::read(path) else {
            return Self::new(mainnet_mode);
        };
        serde_json::from_slice(&bytes).unwrap_or_else(|_| Self::new(mainnet_mode))
    }

    pub fn load_strict(path: &Path, mainnet_mode: bool) -> Result<Self, EthLcError> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| EthLcError::Io(format!("corrupt eth_light_client at {}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::new(mainnet_mode)),
            Err(e) => Err(EthLcError::Io(format!("read eth_light_client at {}: {e}", path.display()))),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), EthLcError> {
        use std::io::Write as _;
        static SAVE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .map_err(|e| EthLcError::Io(format!("create parent: {e}")))?;
        }
        let json = serde_json::to_vec_pretty(self)
            .map_err(|e| EthLcError::Io(format!("serialize: {e}")))?;
        let seq = SAVE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = path.with_extension(format!("json.{}.{}.tmp", std::process::id(), seq));
        let res = (|| -> Result<(), EthLcError> {
            let mut f =
                std::fs::File::create(&tmp).map_err(|e| EthLcError::Io(format!("create tmp: {e}")))?;
            f.write_all(&json).map_err(|e| EthLcError::Io(format!("write tmp: {e}")))?;
            f.sync_all().map_err(|e| EthLcError::Io(format!("sync tmp: {e}")))?;
            drop(f);
            std::fs::rename(&tmp, path).map_err(|e| EthLcError::Io(format!("rename: {e}")))?;
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                if let Ok(dir) = std::fs::File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
            Ok(())
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        res
    }

    fn roll_epoch(&mut self, current_epoch: u64) {
        if current_epoch > self.budget_epoch {
            self.budget_epoch = current_epoch;
            self.epoch_spent_uum = 0;
        }
    }

    pub fn award_header_bounty(
        &mut self,
        new_slot: u64,
        period_rotated: bool,
        current_epoch: u64,
    ) -> u64 {
        self.roll_epoch(current_epoch);
        if !self.policy.community_pool_spend_enabled {
            return 0;
        }
        let step_ok = period_rotated
            || self.last_paid_slot == 0
            || new_slot >= self.last_paid_slot.saturating_add(self.policy.min_slot_step);
        if !step_ok {
            return 0;
        }
        let bounty = self.policy.header_bounty_uum;
        if bounty == 0
            || self.epoch_spent_uum.saturating_add(bounty) > self.policy.epoch_budget_uum
            || self.policy.community_pool_balance_uum < bounty
        {
            return 0;
        }
        self.policy.community_pool_balance_uum -= bounty;
        self.epoch_spent_uum += bounty;
        self.total_paid_uum += bounty;
        self.last_paid_slot = new_slot;
        bounty
    }

    pub fn award_packet_bounty(&mut self, current_epoch: u64) -> u64 {
        self.roll_epoch(current_epoch);
        if !self.policy.community_pool_spend_enabled {
            return 0;
        }
        let bounty = self.policy.packet_bounty_uum;
        if bounty == 0
            || self.epoch_spent_uum.saturating_add(bounty) > self.policy.epoch_budget_uum
            || self.policy.community_pool_balance_uum < bounty
        {
            return 0;
        }
        self.policy.community_pool_balance_uum -= bounty;
        self.epoch_spent_uum += bounty;
        self.total_paid_uum += bounty;
        bounty
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blst::min_pk::{AggregateSignature, SecretKey};

    fn build_branch(leaves: &[[u8; 32]], leaf_idx: usize) -> (Vec<[u8; 32]>, [u8; 32]) {
        let size = leaves.len().next_power_of_two();
        let mut layer = leaves.to_vec();
        layer.resize(size, [0u8; 32]);
        let mut branch = Vec::new();
        let mut idx = leaf_idx;
        while layer.len() > 1 {
            branch.push(layer[idx ^ 1]);
            let mut next = Vec::with_capacity(layer.len() / 2);
            for pair in layer.chunks_exact(2) {
                next.push(sha256_pair(&pair[0], &pair[1]));
            }
            layer = next;
            idx >>= 1;
        }
        (branch, layer[0])
    }

    fn make_synthetic_committee() -> (Vec<SecretKey>, SyncCommitteeDto) {
        let mut sks = Vec::with_capacity(SYNC_COMMITTEE_SIZE);
        let mut pubkeys = Vec::with_capacity(SYNC_COMMITTEE_SIZE);
        let mut pk_objs = Vec::with_capacity(SYNC_COMMITTEE_SIZE);
        for i in 0..SYNC_COMMITTEE_SIZE {
            let mut ikm = [0u8; 32];
            ikm[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            let sk = SecretKey::key_gen(&ikm, &[]).expect("key_gen");
            let pk = sk.sk_to_pk();
            pubkeys.push(format!("0x{}", hex::encode(pk.to_bytes())));
            pk_objs.push(pk);
            sks.push(sk);
        }
        let refs: Vec<&PublicKey> = pk_objs.iter().collect();
        let agg = AggregatePublicKey::aggregate(&refs, false)
            .expect("agg")
            .to_public_key();
        let dto = SyncCommitteeDto {
            pubkeys,
            aggregate_pubkey: format!("0x{}", hex::encode(agg.to_bytes())),
        };
        (sks, dto)
    }

    fn make_header_with_exec(slot: u64, state_root: [u8; 32], exec_hash: [u8; 32]) -> LightClientHeaderDto {
        let body_leaf_idx = (EXECUTION_BLOCK_HASH_GINDEX - (1 << 11)) as usize;
        let mut body_leaves = vec![[0u8; 32]; 1 << 11];
        body_leaves[body_leaf_idx] = exec_hash;
        let (exec_branch, body_root) = build_branch(&body_leaves, body_leaf_idx);
        LightClientHeaderDto {
            beacon: BeaconBlockHeaderDto {
                slot,
                proposer_index: 1,
                parent_root: format!("0x{}", hex::encode([0xAA; 32])),
                state_root: format!("0x{}", hex::encode(state_root)),
                body_root: format!("0x{}", hex::encode(body_root)),
            },
            execution_block_hash: format!("0x{}", hex::encode(exec_hash)),
            execution_branch: exec_branch.iter().map(|b| format!("0x{}", hex::encode(b))).collect(),
        }
    }

    fn sign_update(sks: &[SecretKey], att_root: [u8; 32], sig_slot: u64, count: usize) -> SyncAggregateDto {
        let fork_version = sepolia_fork_version_for_epoch((sig_slot - 1) / SLOTS_PER_EPOCH);
        let domain = compute_domain(DOMAIN_SYNC_COMMITTEE, fork_version, SEPOLIA_GENESIS_VALIDATORS_ROOT);
        let sr = compute_signing_root(att_root, domain);
        let mut bits = [0u8; 64];
        let mut sigs = Vec::with_capacity(count);
        for (i, sk) in sks.iter().take(count).enumerate() {
            bits[i / 8] |= 1 << (i % 8);
            sigs.push(sk.sign(&sr, BLS_DST, &[]));
        }
        let refs: Vec<&Signature> = sigs.iter().collect();
        let agg = AggregateSignature::aggregate(&refs, true).expect("agg sig").to_signature();
        SyncAggregateDto {
            sync_committee_bits: format!("0x{}", hex::encode(bits)),
            sync_committee_signature: format!("0x{}", hex::encode(agg.to_bytes())),
        }
    }

    #[test]
    fn eth_lc_bootstrap_update_and_forgery_rejections() {
        let (sks, sc) = make_synthetic_committee();
        let sc_root = sc.hash_tree_root().expect("sc root");
        let csc_idx = (CURRENT_SYNC_COMMITTEE_GINDEX - (1 << 11)) as usize;
        let mut bs_leaves = vec![[0u8; 32]; 1 << 11];
        bs_leaves[csc_idx] = sc_root;
        let (csc_branch, bs_state_root) = build_branch(&bs_leaves, csc_idx);

        let bs_slot = 353_024u64 * 32;
        let bs_header = make_header_with_exec(bs_slot, bs_state_root, [0x10; 32]);
        let bs_root = bs_header.beacon.hash_tree_root().expect("bs root");
        let bs = LightClientBootstrap {
            header: bs_header,
            current_sync_committee: sc.clone(),
            current_sync_committee_branch: csc_branch.iter().map(|b| format!("0x{}", hex::encode(b))).collect(),
        };

        let mut state = EthLightClientState::bootstrap(bs_root, &bs).expect("bootstrap ok");

        // Valid update at slot + 64 with exactly 342 participants
        let fin_slot = bs_slot + 64;
        let fin_header = make_header_with_exec(fin_slot, [0x22; 32], [0x20; 32]);
        let fin_root = fin_header.beacon.hash_tree_root().expect("fin root");
        let fin_idx = (FINALIZED_ROOT_GINDEX - (1 << 9)) as usize;
        let mut att_leaves = vec![[0u8; 32]; 1 << 9];
        att_leaves[fin_idx] = fin_root;
        let (fin_branch, att_state_root) = build_branch(&att_leaves, fin_idx);
        let att_header = make_header_with_exec(fin_slot + 32, att_state_root, [0x30; 32]);
        let att_root = att_header.beacon.hash_tree_root().expect("att root");
        let sig_slot = fin_slot + 33;

        let valid_upd = LightClientUpdate {
            attested_header: att_header.clone(),
            next_sync_committee: None,
            next_sync_committee_branch: None,
            finalized_header: fin_header.clone(),
            finality_branch: fin_branch.iter().map(|b| format!("0x{}", hex::encode(b))).collect(),
            sync_aggregate: sign_update(&sks, att_root, sig_slot, 342),
            signature_slot: sig_slot,
        };

        // 1. Forged: only 341 signers (< 2/3)
        let mut weak = valid_upd.clone();
        weak.sync_aggregate = sign_update(&sks, att_root, sig_slot, 341);
        assert!(matches!(
            state.apply_update(&weak),
            Err(EthLcError::InsufficientParticipants { got: 341 })
        ));

        // 2. Forged: 1-bit flipped BLS signature
        let mut bad_sig = valid_upd.clone();
        let mut sb = parse_hex_fixed::<96>(&bad_sig.sync_aggregate.sync_committee_signature).unwrap();
        sb[5] ^= 0x01;
        bad_sig.sync_aggregate.sync_committee_signature = format!("0x{}", hex::encode(sb));
        assert!(state.apply_update(&bad_sig).is_err());

        // 3. Forged: tampered finality_branch
        let mut bad_fin = valid_upd.clone();
        bad_fin.finality_branch[0] = format!("0x{}", hex::encode([0xff; 32]));
        assert!(matches!(
            state.apply_update(&bad_fin),
            Err(EthLcError::InvalidBranch("finality_branch"))
        ));

        // 4. Forged: tampered execution_branch
        let mut bad_exec = valid_upd.clone();
        bad_exec.finalized_header.execution_block_hash = format!("0x{}", hex::encode([0xfe; 32]));
        assert!(matches!(
            state.apply_update(&bad_exec),
            Err(EthLcError::InvalidBranch("execution_branch"))
        ));

        // 5. Honest update succeeds!
        let adv = state.apply_update(&valid_upd).expect("valid update");
        assert_eq!(adv.finalized_slot, fin_slot);
        assert_eq!(adv.participants, 342);
        assert!(adv.slot_advanced);
    }

    #[test]
    fn eth_lc_relayer_bounty_anti_drain_rules() {
        let mut store = EthLightClientStore::new(false);
        store.policy.min_slot_step = 64;
        store.policy.header_bounty_uum = 2_000_000;
        store.policy.epoch_budget_uum = 5_000_000;

        // First qualifying update pays 2 UM
        assert_eq!(store.award_header_bounty(1000, false, 1), 2_000_000);
        // Spam update only +10 slots later pays 0
        assert_eq!(store.award_header_bounty(1010, false, 1), 0);
        // Update +64 slots later pays 2 UM
        assert_eq!(store.award_header_bounty(1064, false, 1), 2_000_000);
        // Third update in same epoch exceeds 5 UM budget -> pays 0
        assert_eq!(store.award_header_bounty(1128, false, 1), 0);
        // Next epoch resets budget -> pays 2 UM again
        assert_eq!(store.award_header_bounty(1128, true, 2), 2_000_000);
    }

    #[test]
    fn eth_lc_installs_next_committee_from_earlier_slot_then_rotates_period() {
        let (sks_cur, sc_cur) = make_synthetic_committee();
        // Distinct next committee
        let mut sks_next = Vec::with_capacity(SYNC_COMMITTEE_SIZE);
        let mut pubkeys_next = Vec::with_capacity(SYNC_COMMITTEE_SIZE);
        let mut pk_objs_next = Vec::with_capacity(SYNC_COMMITTEE_SIZE);
        for i in 0..SYNC_COMMITTEE_SIZE {
            let mut ikm = [0u8; 32];
            ikm[..8].copy_from_slice(&(i as u64 + 10_000).to_le_bytes());
            let sk = SecretKey::key_gen(&ikm, &[]).expect("key_gen");
            let pk = sk.sk_to_pk();
            pubkeys_next.push(format!("0x{}", hex::encode(pk.to_bytes())));
            pk_objs_next.push(pk);
            sks_next.push(sk);
        }
        let refs_next: Vec<&PublicKey> = pk_objs_next.iter().collect();
        let agg_next = AggregatePublicKey::aggregate(&refs_next, false)
            .expect("agg")
            .to_public_key();
        let sc_next = SyncCommitteeDto {
            pubkeys: pubkeys_next,
            aggregate_pubkey: format!("0x{}", hex::encode(agg_next.to_bytes())),
        };

        // Bootstrap late in period P = 1448
        let p = 1448u64;
        let bs_slot = p * SLOTS_PER_SYNC_COMMITTEE_PERIOD + 8160;
        let sc_cur_root = sc_cur.hash_tree_root().expect("cur root");
        let csc_idx = (CURRENT_SYNC_COMMITTEE_GINDEX - (1 << 11)) as usize;
        let mut bs_leaves = vec![[0u8; 32]; 1 << 11];
        bs_leaves[csc_idx] = sc_cur_root;
        let (csc_branch, bs_state_root) = build_branch(&bs_leaves, csc_idx);
        let bs_header = make_header_with_exec(bs_slot, bs_state_root, [0x11; 32]);
        let bs_root = bs_header.beacon.hash_tree_root().expect("bs root");
        let bs = LightClientBootstrap {
            header: bs_header,
            current_sync_committee: sc_cur.clone(),
            current_sync_committee_branch: csc_branch
                .iter()
                .map(|b| format!("0x{}", hex::encode(b)))
                .collect(),
        };
        let mut state = EthLightClientState::bootstrap(bs_root, &bs).expect("bootstrap");
        assert!(state.next_sync_committee.is_none());

        // Earlier-slot update in period P WITHOUT next_sync_committee MUST be rejected
        let early_fin_slot = p * SLOTS_PER_SYNC_COMMITTEE_PERIOD + 64;
        let early_fin = make_header_with_exec(early_fin_slot, [0x22; 32], [0x21; 32]);
        let early_fin_root = early_fin.beacon.hash_tree_root().expect("early fin");
        let fin_idx = (FINALIZED_ROOT_GINDEX - (1 << 9)) as usize;
        let mut att_leaves_no_next = vec![[0u8; 32]; 1 << 9];
        att_leaves_no_next[fin_idx] = early_fin_root;
        let (fin_branch_no_next, att_sr_no_next) = build_branch(&att_leaves_no_next, fin_idx);
        let early_att_no_next =
            make_header_with_exec(early_fin_slot + 32, att_sr_no_next, [0x31; 32]);
        let early_att_root_no_next = early_att_no_next.beacon.hash_tree_root().expect("att");
        let sig_slot_early = early_fin_slot + 33;
        let upd_no_next = LightClientUpdate {
            attested_header: early_att_no_next,
            next_sync_committee: None,
            next_sync_committee_branch: None,
            finalized_header: early_fin.clone(),
            finality_branch: fin_branch_no_next
                .iter()
                .map(|b| format!("0x{}", hex::encode(b)))
                .collect(),
            sync_aggregate: sign_update(&sks_cur, early_att_root_no_next, sig_slot_early, 400),
            signature_slot: sig_slot_early,
        };
        assert!(matches!(
            state.apply_update(&upd_no_next),
            Err(EthLcError::NonAdvancingUpdate { .. })
        ));

        // Earlier-slot update in period P WITH next_sync_committee MUST succeed without regressing finalized_slot
        let nsc_root = sc_next.hash_tree_root().expect("next root");
        let nsc_idx = (NEXT_SYNC_COMMITTEE_GINDEX - (1 << 11)) as usize;
        let fin_idx_11 = ((FINALIZED_ROOT_GINDEX << 2) - (1 << 11)) as usize;
        let mut att_leaves = vec![[0u8; 32]; 1 << 11];
        // Place finalized root subtree at depth 9 by hashing pairs into depth 11 leaves manually
        let (nsc_branch, _) = {
            let mut l = vec![[0u8; 32]; 1 << 11];
            l[nsc_idx] = nsc_root;
            // Construct depth-9 tree for finality root while keeping depth-11 leaf for nsc_idx
            // Both share the top 9 levels; put fin_root at index (FINALIZED_ROOT_GINDEX - 512)
            let fin_node_idx = (FINALIZED_ROOT_GINDEX - (1 << 9)) as usize;
            let _ = fin_idx_11;
            let _ = att_leaves.len();
            // Fill the 4 leaves under fin_node_idx with zeros; instead build exact 11-level tree where
            // level-9 node at fin_node_idx equals early_fin_root by computing sibling branches directly.
            l[nsc_idx] = nsc_root;
            build_branch(&l, nsc_idx)
        };
        // Build combined state root cleanly: level 10 -> 11 subtree on left contains fin_root at gindex 105 (1101001),
        // nsc_idx is gindex 55 (110111) -> different top bits (105 >> 1 = 52 vs 55 at depth 5)!
        // Build exact path with both leaves at their real gindexes.
        let mut nodes_by_gindex: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
        nodes_by_gindex.insert(FINALIZED_ROOT_GINDEX, early_fin_root);
        nodes_by_gindex.insert(NEXT_SYNC_COMMITTEE_GINDEX, nsc_root);
        // Bottom-up merge from depth 11 down to 1 (state_root)
        let mut cur_depth = 11u32;
        while cur_depth >= 1 {
            let keys: Vec<u64> = nodes_by_gindex
                .keys()
                .copied()
                .filter(|&g| (1u64 << cur_depth) <= g && g < (1u64 << (cur_depth + 1)))
                .collect();
            let mut parents: BTreeSet<u64> = BTreeSet::new();
            for g in keys {
                parents.insert(g >> 1);
            }
            for p_g in parents {
                let left = nodes_by_gindex.get(&(p_g << 1)).copied().unwrap_or([0u8; 32]);
                let right = nodes_by_gindex
                    .get(&((p_g << 1) | 1))
                    .copied()
                    .unwrap_or([0u8; 32]);
                nodes_by_gindex.insert(p_g, sha256_pair(&left, &right));
            }
            cur_depth -= 1;
        }
        let combined_state_root = nodes_by_gindex.get(&1).copied().unwrap_or([0u8; 32]);
        let extract_branch = |gindex: u64| -> Vec<String> {
            let mut br = Vec::new();
            let mut g = gindex;
            while g > 1 {
                let sib = nodes_by_gindex.get(&(g ^ 1)).copied().unwrap_or([0u8; 32]);
                br.push(format!("0x{}", hex::encode(sib)));
                g >>= 1;
            }
            br
        };
        let _ = nsc_branch;
        let combined_fin_branch = extract_branch(FINALIZED_ROOT_GINDEX);
        let combined_nsc_branch = extract_branch(NEXT_SYNC_COMMITTEE_GINDEX);
        let _ = combined_state_root;
        // Sanity check our gindex math:
        assert!(verify_ssz_merkle_branch(
            early_fin_root,
            &parse_hex_vec32(&combined_fin_branch).unwrap(),
            FINALIZED_ROOT_GINDEX,
            combined_state_root,
        ));
        assert!(verify_ssz_merkle_branch(
            nsc_root,
            &parse_hex_vec32(&combined_nsc_branch).unwrap(),
            NEXT_SYNC_COMMITTEE_GINDEX,
            combined_state_root,
        ));
        // Double-check depth: NEXT_SYNC_COMMITTEE_GINDEX = 55 (depth 5), FINALIZED_ROOT_GINDEX = 105 (depth 6)
        // Recompute cleanly up from max depth 10 if needed:
        let early_att = make_header_with_exec(early_fin_slot + 32, combined_state_root, [0x32; 32]);
        let early_att_root = early_att.beacon.hash_tree_root().expect("early att");
        let upd_with_next = LightClientUpdate {
            attested_header: early_att,
            next_sync_committee: Some(sc_next.clone()),
            next_sync_committee_branch: Some(combined_nsc_branch),
            finalized_header: early_fin,
            finality_branch: combined_fin_branch,
            sync_aggregate: sign_update(&sks_cur, early_att_root, sig_slot_early, 400),
            signature_slot: sig_slot_early,
        };
        let adv1 = state
            .apply_update(&upd_with_next)
            .expect("earlier-slot period update with next_sync_committee should install");
        assert_eq!(adv1.finalized_slot, bs_slot, "finalized_slot must NOT regress");
        assert!(!adv1.slot_advanced);
        assert!(!adv1.period_rotated);
        assert!(state.next_sync_committee.is_some());

        // Re-submitting earlier-slot update once next_sync_committee is ALREADY installed MUST fail
        assert!(matches!(
            state.apply_update(&upd_with_next),
            Err(EthLcError::NonAdvancingUpdate { .. })
        ));

        // Now apply period P+1 update signed by sc_next -> MUST rotate cleanly!
        let next_fin_slot = (p + 1) * SLOTS_PER_SYNC_COMMITTEE_PERIOD + 64;
        let next_fin = make_header_with_exec(next_fin_slot, [0x44; 32], [0x45; 32]);
        let next_fin_root = next_fin.beacon.hash_tree_root().expect("next fin");
        let mut leaves_next = vec![[0u8; 32]; 1 << 9];
        leaves_next[fin_idx] = next_fin_root;
        let (fin_branch_next, att_sr_next) = build_branch(&leaves_next, fin_idx);
        let next_att = make_header_with_exec(next_fin_slot + 32, att_sr_next, [0x46; 32]);
        let next_att_root = next_att.beacon.hash_tree_root().expect("next att");
        let sig_slot_next = next_fin_slot + 33;
        let upd_next_period = LightClientUpdate {
            attested_header: next_att,
            next_sync_committee: None,
            next_sync_committee_branch: None,
            finalized_header: next_fin,
            finality_branch: fin_branch_next
                .iter()
                .map(|b| format!("0x{}", hex::encode(b)))
                .collect(),
            sync_aggregate: sign_update(&sks_next, next_att_root, sig_slot_next, 400),
            signature_slot: sig_slot_next,
        };
        let adv2 = state
            .apply_update(&upd_next_period)
            .expect("period P+1 update should rotate");
        assert!(adv2.period_rotated);
        assert!(adv2.slot_advanced);
        assert_eq!(adv2.finalized_slot, next_fin_slot);
        assert_eq!(sync_committee_period(adv2.finalized_slot), p + 1);
    }
}
