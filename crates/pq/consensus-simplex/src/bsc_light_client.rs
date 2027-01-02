//! Offline BNB Smart Chain (Parlia + BEP-126 Fast Finality) BLS12-381 Light Client.
//!
//! Zero external RPC calls inside validator consensus: anyone can submit RLP-encoded
//! BSC execution headers carrying a BEP-126 `VoteAttestation` signed by `> 2/3` of the
//! active epoch validator set's BLS12-381 keys. Once verified, execution headers
//! (`receiptsRoot` / `stateRoot`) are cached and used to verify `eth_mpt` receipt proofs
//! for `ShieldedDeposit` events on `BSC_TESTNET_CHAIN_ID` (97).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use blst::min_pk::{PublicKey, Signature};
use blst::BLST_ERROR;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::eth_light_client::EthRelayerPolicy;
use crate::eth_mpt::{
    decode_rlp, encode_rlp_bytes, encode_rlp_list, encode_rlp_u64, keccak256, parse_be_u64,
    verify_and_decode_execution_header, DecodedExecutionHeader, EthMptError,
};

pub const BSC_TESTNET_CHAIN_ID: u64 = 97;
/// BSC Testnet Maxwell epoch length (verified live: epoch #149910000 has 9 validators, turn_length=8).
pub const BSC_TESTNET_EPOCH_LENGTH: u64 = 1000;
/// Standard Ethereum / BSC BLS12-381 G2 Proof-of-Possession domain separation tag.
pub const BSC_BLS_DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
/// Maximum descending `parent_hash` header chain accepted in one update / proof call.
pub const MAX_BSC_HEADER_LINK_DEPTH: usize = 64;
/// Maximum verified headers retained in memory.
pub const MAX_CACHED_BSC_HEADERS: usize = 512;

#[derive(Debug, Error)]
pub enum BscLcError {
    #[error("RLP/MPT error: {0}")]
    Mpt(#[from] EthMptError),
    #[error("invalid epoch_length {0}")]
    InvalidEpochLength(u64),
    #[error("block #{block_number} is not aligned to epoch_length {epoch_length}")]
    NotEpochBlock { block_number: u64, epoch_length: u64 },
    #[error("malformed BSC extraData: {0}")]
    MalformedExtraData(String),
    #[error("malformed BSC VoteAttestation: {0}")]
    MalformedAttestation(String),
    #[error("missing VoteAttestation in header #{0}")]
    MissingAttestation(u64),
    #[error("invalid BLS12-381 validator pubkey: {0}")]
    InvalidPubkey(String),
    #[error("invalid BLS12-381 aggregate signature")]
    InvalidSignature,
    #[error("vote_address_set references out-of-range validator bit")]
    ValidatorBitOutOfRange,
    #[error("insufficient BLS12-381 quorum: got {got}/{total}, need > 2/3")]
    InsufficientQuorum { got: usize, total: usize },
    #[error("non-contiguous VoteData: source={source_num}, target={target_num}")]
    NonContiguousVote { source_num: u64, target_num: u64 },
    #[error("non-advancing finality update: source={got} <= current={current}")]
    NonAdvancingUpdate { got: u64, current: u64 },
    #[error("source header mismatch against VoteData")]
    SourceHeaderMismatch,
    #[error("epoch skip rejected: got epoch {got}, current epoch {current}")]
    EpochSkipped { got: u64, current: u64 },
    #[error("unknown anchor block #{0}")]
    UnknownAnchorBlock(u64),
    #[error("ancestor header link mismatch at index {0}")]
    HeaderLinkMismatch(usize),
    #[error("ancestor chain depth {0} exceeds MAX_BSC_HEADER_LINK_DEPTH ({MAX_BSC_HEADER_LINK_DEPTH})")]
    HeaderChainTooDeep(usize),
    #[error("I/O error: {0}")]
    Io(String),
}

mod hex_vec {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Vec<u8>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("0x{}", hex::encode(bytes)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let raw = String::deserialize(d)?;
        let stripped = raw
            .trim()
            .strip_prefix("0x")
            .or_else(|| raw.trim().strip_prefix("0X"))
            .unwrap_or(raw.trim());
        hex::decode(stripped).map_err(serde::de::Error::custom)
    }
}

/// One BSC Parlia epoch validator entry parsed from `extraData` (`20B addr || 48B BLS12-381 pk`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BscValidator {
    pub address: [u8; 20],
    #[serde(with = "hex_vec")]
    pub bls_pubkey: Vec<u8>,
}

/// BEP-126 `VoteData` committed inside every BSC `VoteAttestation`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BscVoteData {
    pub source_number: u64,
    pub source_hash: [u8; 32],
    pub target_number: u64,
    pub target_hash: [u8; 32],
}

impl BscVoteData {
    /// Canonical RLP+Keccak256 signing hash signed by BSC validators with BLS12-381 `min_pk`.
    pub fn signing_hash(&self) -> [u8; 32] {
        let rlp = encode_rlp_list(&[
            encode_rlp_u64(self.source_number),
            encode_rlp_bytes(&self.source_hash),
            encode_rlp_u64(self.target_number),
            encode_rlp_bytes(&self.target_hash),
        ]);
        keccak256(&rlp)
    }
}

/// Decoded BEP-126 `VoteAttestation` embedded in BSC header `extraData`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BscVoteAttestation {
    pub vote_address_set: u64,
    #[serde(with = "hex_vec")]
    pub agg_signature: Vec<u8>,
    pub data: BscVoteData,
}

/// Decoded BSC Parlia execution header plus optional epoch validator list and BEP-126 attestation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedBscHeader {
    pub header: DecodedExecutionHeader,
    pub epoch_validators: Option<Vec<BscValidator>>,
    pub turn_length: Option<u8>,
    pub attestation: Option<BscVoteAttestation>,
}

fn to_32(bytes: &[u8], field: &str) -> Result<[u8; 32], BscLcError> {
    bytes
        .try_into()
        .map_err(|_| BscLcError::MalformedAttestation(format!("{field} must be 32 bytes")))
}

/// Encode a `BscVoteAttestation` to canonical RLP (used by unit tests and tooling).
pub fn encode_vote_attestation(att: &BscVoteAttestation) -> Vec<u8> {
    let data_rlp = encode_rlp_list(&[
        encode_rlp_u64(att.data.source_number),
        encode_rlp_bytes(&att.data.source_hash),
        encode_rlp_u64(att.data.target_number),
        encode_rlp_bytes(&att.data.target_hash),
    ]);
    encode_rlp_list(&[
        encode_rlp_u64(att.vote_address_set),
        encode_rlp_bytes(&att.agg_signature),
        data_rlp,
        encode_rlp_bytes(&[]),
    ])
}

/// Decode a BEP-126 `VoteAttestation` RLP payload.
pub fn decode_vote_attestation(rlp: &[u8]) -> Result<BscVoteAttestation, BscLcError> {
    let item = decode_rlp(rlp).map_err(|e| BscLcError::MalformedAttestation(e.to_string()))?;
    let fields = item
        .as_list()
        .map_err(|e| BscLcError::MalformedAttestation(e.to_string()))?;
    if fields.len() < 3 {
        return Err(BscLcError::MalformedAttestation(format!(
            "expected >= 3 fields, got {}",
            fields.len()
        )));
    }
    let vote_set_bytes = fields[0]
        .as_bytes()
        .map_err(|e| BscLcError::MalformedAttestation(e.to_string()))?;
    let vote_address_set =
        parse_be_u64(vote_set_bytes).map_err(|e| BscLcError::MalformedAttestation(e.to_string()))?;
    let agg_sig = fields[1]
        .as_bytes()
        .map_err(|e| BscLcError::MalformedAttestation(e.to_string()))?;
    if agg_sig.len() != 96 {
        return Err(BscLcError::MalformedAttestation(format!(
            "agg_signature must be 96 bytes, got {}",
            agg_sig.len()
        )));
    }
    let data_fields = fields[2]
        .as_list()
        .map_err(|e| BscLcError::MalformedAttestation(e.to_string()))?;
    if data_fields.len() < 4 {
        return Err(BscLcError::MalformedAttestation(format!(
            "VoteData expected 4 fields, got {}",
            data_fields.len()
        )));
    }
    let source_number = parse_be_u64(
        data_fields[0]
            .as_bytes()
            .map_err(|e| BscLcError::MalformedAttestation(e.to_string()))?,
    )?;
    let source_hash = to_32(
        data_fields[1]
            .as_bytes()
            .map_err(|e| BscLcError::MalformedAttestation(e.to_string()))?,
        "source_hash",
    )?;
    let target_number = parse_be_u64(
        data_fields[2]
            .as_bytes()
            .map_err(|e| BscLcError::MalformedAttestation(e.to_string()))?,
    )?;
    let target_hash = to_32(
        data_fields[3]
            .as_bytes()
            .map_err(|e| BscLcError::MalformedAttestation(e.to_string()))?,
        "target_hash",
    )?;
    Ok(BscVoteAttestation {
        vote_address_set,
        agg_signature: agg_sig.to_vec(),
        data: BscVoteData {
            source_number,
            source_hash,
            target_number,
            target_hash,
        },
    })
}

/// Strictly parse a raw RLP-encoded BSC Parlia execution header, verifying `keccak256(rlp)`
/// and extracting epoch validator BLS12-381 pubkeys and optional BEP-126 `VoteAttestation`.
pub fn parse_bsc_header(rlp_header: &[u8], epoch_length: u64) -> Result<ParsedBscHeader, BscLcError> {
    if epoch_length == 0 {
        return Err(BscLcError::InvalidEpochLength(0));
    }
    let block_hash = keccak256(rlp_header);
    let header = verify_and_decode_execution_header(rlp_header, block_hash)?;
    let item = decode_rlp(rlp_header)?;
    let fields = item.as_list()?;
    let extra_data = fields[12].as_bytes()?;
    if extra_data.len() < 32 + 65 {
        return Err(BscLcError::MalformedExtraData(format!(
            "length {} < 97",
            extra_data.len()
        )));
    }
    let body = &extra_data[32..extra_data.len() - 65];

    if header.block_number % epoch_length == 0 {
        if body.is_empty() {
            return Err(BscLcError::MalformedExtraData(
                "epoch block missing validator count".into(),
            ));
        }
        let n = body[0] as usize;
        if n == 0 || n > 64 {
            return Err(BscLcError::MalformedExtraData(format!(
                "invalid epoch validator count {n}"
            )));
        }
        let vals_end = 1 + n * 68;
        if body.len() < vals_end + 1 {
            return Err(BscLcError::MalformedExtraData(format!(
                "epoch block body length {} < {}",
                body.len(),
                vals_end + 1
            )));
        }
        let mut validators = Vec::with_capacity(n);
        let mut seen_addrs = std::collections::BTreeSet::new();
        let mut seen_pks = std::collections::BTreeSet::new();
        for i in 0..n {
            let off = 1 + i * 68;
            let mut address = [0u8; 20];
            address.copy_from_slice(&body[off..off + 20]);
            let bls_pubkey = body[off + 20..off + 68].to_vec();
            if !seen_addrs.insert(address) || !seen_pks.insert(bls_pubkey.clone()) {
                return Err(BscLcError::MalformedExtraData(format!(
                    "duplicate validator entry at index {i}"
                )));
            }
            validators.push(BscValidator {
                address,
                bls_pubkey,
            });
        }
        let turn_length = body[vals_end];
        let trailing = &body[vals_end + 1..];
        let attestation = if trailing.is_empty() {
            None
        } else {
            Some(decode_vote_attestation(trailing)?)
        };
        Ok(ParsedBscHeader {
            header,
            epoch_validators: Some(validators),
            turn_length: Some(turn_length),
            attestation,
        })
    } else {
        let attestation = if body.is_empty() {
            None
        } else {
            Some(decode_vote_attestation(body)?)
        };
        Ok(ParsedBscHeader {
            header,
            epoch_validators: None,
            turn_length: None,
            attestation,
        })
    }
}

/// Verify a BEP-126 `VoteAttestation` BLS12-381 `min_pk` aggregate signature against
/// the given BSC validator set, enforcing strictly `> 2/3` participation.
pub fn verify_bsc_bls_attestation(
    validators: &[BscValidator],
    att: &BscVoteAttestation,
) -> Result<usize, BscLcError> {
    if validators.is_empty() || validators.len() > 64 {
        return Err(BscLcError::MalformedExtraData(format!(
            "validator set length {} invalid",
            validators.len()
        )));
    }
    if validators.len() < 64 && (att.vote_address_set >> validators.len()) != 0 {
        return Err(BscLcError::ValidatorBitOutOfRange);
    }
    if att.agg_signature.len() != 96 {
        return Err(BscLcError::InvalidSignature);
    }

    let mut seen_pks = std::collections::BTreeSet::new();
    let mut pks = Vec::with_capacity(validators.len());
    for (i, v) in validators.iter().enumerate() {
        if !seen_pks.insert(v.bls_pubkey.as_slice()) {
            return Err(BscLcError::InvalidPubkey(format!(
                "duplicate bls_pubkey at validator {i}"
            )));
        }
        if ((att.vote_address_set >> i) & 1) == 1 {
            let pk = PublicKey::from_bytes(&v.bls_pubkey)
                .map_err(|e| BscLcError::InvalidPubkey(format!("validator {i}: {e:?}")))?;
            pk.validate().map_err(|e| {
                BscLcError::InvalidPubkey(format!(
                    "validator {i} subgroup/infinity check failed: {e:?}"
                ))
            })?;
            pks.push(pk);
        }
    }
    if pks.len() * 3 <= validators.len() * 2 {
        return Err(BscLcError::InsufficientQuorum {
            got: pks.len(),
            total: validators.len(),
        });
    }
    let sig = Signature::from_bytes(&att.agg_signature).map_err(|_| BscLcError::InvalidSignature)?;
    let pk_refs: Vec<&PublicKey> = pks.iter().collect();
    let msg = att.data.signing_hash();
    let err = sig.fast_aggregate_verify(true, &msg, BSC_BLS_DST, &pk_refs);
    if err != BLST_ERROR::BLST_SUCCESS {
        return Err(BscLcError::InvalidSignature);
    }
    Ok(pks.len())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BscLightClientAdvance {
    pub finalized_number: u64,
    pub finalized_hash: [u8; 32],
    pub finalized_receipts_root: [u8; 32],
    pub participants: usize,
    pub total_validators: usize,
    pub epoch_rotated: bool,
}

fn default_turn_length() -> u64 {
    1
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BscLightClientState {
    pub chain_id: u64,
    pub epoch_length: u64,
    pub current_epoch: u64,
    pub current_validators: Vec<BscValidator>,
    #[serde(default)]
    pub next_validators: Option<(u64, Vec<BscValidator>)>,
    #[serde(default = "default_turn_length")]
    pub turn_length: u64,
    #[serde(default)]
    pub next_turn_length: Option<u64>,
    pub finalized_number: u64,
    pub finalized_hash: [u8; 32],
    pub finalized_receipts_root: [u8; 32],
    #[serde(default)]
    pub verified_headers: BTreeMap<u64, DecodedExecutionHeader>,
}

impl BscLightClientState {
    pub fn bootstrap(
        epoch_header_rlp: &[u8],
        expected_epoch_hash: [u8; 32],
        epoch_length: u64,
    ) -> Result<Self, BscLcError> {
        if epoch_length == 0 {
            return Err(BscLcError::InvalidEpochLength(0));
        }
        let parsed = parse_bsc_header(epoch_header_rlp, epoch_length)?;
        if parsed.header.block_hash != expected_epoch_hash {
            return Err(BscLcError::SourceHeaderMismatch);
        }
        if parsed.header.block_number % epoch_length != 0 {
            return Err(BscLcError::NotEpochBlock {
                block_number: parsed.header.block_number,
                epoch_length,
            });
        }
        let validators = parsed.epoch_validators.ok_or_else(|| {
            BscLcError::MalformedExtraData("epoch block missing validators".into())
        })?;
        if validators.is_empty() {
            return Err(BscLcError::MalformedExtraData("empty validator set".into()));
        }
        let current_epoch = parsed.header.block_number / epoch_length;
        let finalized_number = parsed.header.block_number;
        let finalized_hash = parsed.header.block_hash;
        let finalized_receipts_root = parsed.header.receipts_root;
        let mut verified_headers = BTreeMap::new();
        verified_headers.insert(finalized_number, parsed.header);
        Ok(Self {
            chain_id: BSC_TESTNET_CHAIN_ID,
            epoch_length,
            current_epoch,
            current_validators: validators,
            next_validators: None,
            turn_length: parsed.turn_length.unwrap_or(1).max(1) as u64,
            next_turn_length: None,
            finalized_number,
            finalized_hash,
            finalized_receipts_root,
            verified_headers,
        })
    }

    fn trim_headers(&mut self) {
        while self.verified_headers.len() > MAX_CACHED_BSC_HEADERS {
            if let Some(&oldest) = self.verified_headers.keys().next() {
                self.verified_headers.remove(&oldest);
            } else {
                break;
            }
        }
    }

    fn decode_desc_chain(
        mut expected_hash: [u8; 32],
        start_block_number: u64,
        ancestor_headers_desc: &[Vec<u8>],
    ) -> Result<Vec<DecodedExecutionHeader>, BscLcError> {
        if ancestor_headers_desc.len() > MAX_BSC_HEADER_LINK_DEPTH {
            return Err(BscLcError::HeaderChainTooDeep(ancestor_headers_desc.len()));
        }
        let mut expected_number = start_block_number;
        let mut decoded_all = Vec::with_capacity(ancestor_headers_desc.len());
        for (idx, raw) in ancestor_headers_desc.iter().enumerate() {
            let decoded = verify_and_decode_execution_header(raw, expected_hash)
                .map_err(|_| BscLcError::HeaderLinkMismatch(idx))?;
            if decoded.block_number != expected_number {
                return Err(BscLcError::HeaderLinkMismatch(idx));
            }
            expected_hash = decoded.parent_hash;
            if idx + 1 < ancestor_headers_desc.len() {
                expected_number = expected_number
                    .checked_sub(1)
                    .ok_or(BscLcError::HeaderLinkMismatch(idx))?;
            }
            decoded_all.push(decoded);
        }
        Ok(decoded_all)
    }

    fn cache_desc_chain(
        &mut self,
        expected_hash: [u8; 32],
        start_block_number: u64,
        ancestor_headers_desc: &[Vec<u8>],
    ) -> Result<(), BscLcError> {
        let decoded_all =
            Self::decode_desc_chain(expected_hash, start_block_number, ancestor_headers_desc)?;
        for decoded in decoded_all {
            self.verified_headers.insert(decoded.block_number, decoded);
        }
        self.trim_headers();
        Ok(())
    }

    /// Register descending ancestor headers anchored to an already-verified block's `parent_hash`.
    pub fn register_ancestor_headers(
        &mut self,
        anchor_block_number: u64,
        ancestor_headers_desc: &[Vec<u8>],
    ) -> Result<(), BscLcError> {
        if ancestor_headers_desc.is_empty() {
            return Ok(());
        }
        let anchor = self
            .verified_headers
            .get(&anchor_block_number)
            .ok_or(BscLcError::UnknownAnchorBlock(anchor_block_number))?;
        let expected_hash = anchor.parent_hash;
        let start_num = anchor_block_number
            .checked_sub(1)
            .ok_or(BscLcError::HeaderLinkMismatch(0))?;
        self.cache_desc_chain(expected_hash, start_num, ancestor_headers_desc)
    }

    /// Verify a BEP-126 finality update carried inside `attestation_header_rlp` attesting
    /// to `finalized_source_header_rlp`, enforcing strict epoch sequencing and `> 2/3` BLS12-381 quorum.
    pub fn apply_finality_update(
        &mut self,
        attestation_header_rlp: &[u8],
        finalized_source_header_rlp: &[u8],
        ancestor_headers_desc: &[Vec<u8>],
    ) -> Result<BscLightClientAdvance, BscLcError> {
        let att_hdr = parse_bsc_header(attestation_header_rlp, self.epoch_length)?;
        let att = att_hdr
            .attestation
            .ok_or(BscLcError::MissingAttestation(att_hdr.header.block_number))?;
        let expected_target = att
            .data
            .source_number
            .checked_add(1)
            .ok_or(BscLcError::NonContiguousVote {
                source_num: att.data.source_number,
                target_num: att.data.target_number,
            })?;
        if att.data.target_number != expected_target {
            return Err(BscLcError::NonContiguousVote {
                source_num: att.data.source_number,
                target_num: att.data.target_number,
            });
        }
        if att.data.source_number <= self.finalized_number {
            return Err(BscLcError::NonAdvancingUpdate {
                got: att.data.source_number,
                current: self.finalized_number,
            });
        }

        let src_hdr = parse_bsc_header(finalized_source_header_rlp, self.epoch_length)?;
        if src_hdr.header.block_hash != att.data.source_hash
            || src_hdr.header.block_number != att.data.source_number
        {
            return Err(BscLcError::SourceHeaderMismatch);
        }

        let src_epoch = src_hdr.header.block_number / self.epoch_length;
        if src_epoch > self.current_epoch.saturating_add(1) {
            return Err(BscLcError::EpochSkipped {
                got: src_epoch,
                current: self.current_epoch,
            });
        }

        // Validate BLS quorum strictly against ALREADY-TRUSTED validator sets
        // (`self.current_validators` before handoff, or previously authenticated
        // `self.next_validators`). NEVER verify BLS attestations against unauthenticated
        // caller-supplied `ancestor_headers_desc`.
        let expected_next_ep = self.current_epoch.saturating_add(1);
        let handoff_block = expected_next_ep
            .saturating_mul(self.epoch_length)
            .saturating_add(
                ((self.current_validators.len() as u64) / 2)
                    .saturating_mul(self.turn_length.max(1))
                    .saturating_add(1),
            );
        let past_next_handoff = att.data.source_number >= handoff_block;
        let trusted_next = self
            .next_validators
            .as_ref()
            .filter(|(ep, _)| *ep == expected_next_ep);

        let (participants, total_validators, promoted_next) = if past_next_handoff {
            let (next_ep, ref next_vals) = trusted_next.ok_or(BscLcError::EpochSkipped {
                got: expected_next_ep,
                current: self.current_epoch,
            })?;
            let n = verify_bsc_bls_attestation(next_vals, &att)?;
            let total = next_vals.len();
            (n, total, Some((*next_ep, next_vals.clone())))
        } else {
            match verify_bsc_bls_attestation(&self.current_validators, &att) {
                Ok(n) => (n, self.current_validators.len(), None),
                Err(cur_err) => {
                    if let Some((next_ep, ref next_vals)) = trusted_next {
                        if att.data.target_number / self.epoch_length >= *next_ep {
                            let n = verify_bsc_bls_attestation(next_vals, &att)?;
                            let total = next_vals.len();
                            (n, total, Some((*next_ep, next_vals.clone())))
                        } else {
                            return Err(cur_err);
                        }
                    } else {
                        return Err(cur_err);
                    }
                }
            }
        };

        // Decode contiguous descending ancestor chain AFTER BLS verification succeeds.
        let decoded_ancestors = if !ancestor_headers_desc.is_empty() {
            let start_num = src_hdr
                .header
                .block_number
                .checked_sub(1)
                .ok_or(BscLcError::HeaderLinkMismatch(0))?;
            Self::decode_desc_chain(src_hdr.header.parent_hash, start_num, ancestor_headers_desc)?
        } else {
            Vec::new()
        };

        // Only recover `next_validators` from `ancestor_headers_desc` when `self.current_validators`
        // authenticated `att` (`promoted_next.is_none()`) and the epoch boundary is strictly `current_epoch + 1`.
        let ancestor_next_validators: Option<(u64, Vec<BscValidator>, Option<u64>)> =
            if promoted_next.is_none()
                && src_hdr.header.block_number % self.epoch_length != 0
                && !ancestor_headers_desc.is_empty()
            {
                let mut best: Option<(u64, Vec<BscValidator>, Option<u64>)> = None;
                for (raw, decoded) in ancestor_headers_desc.iter().zip(decoded_ancestors.iter()) {
                    if decoded.block_number % self.epoch_length == 0 {
                        let ep = decoded.block_number / self.epoch_length;
                        if ep == expected_next_ep {
                            if let Ok(parsed) = parse_bsc_header(raw, self.epoch_length) {
                                if let Some(vals) = parsed.epoch_validators {
                                    if !vals.is_empty()
                                        && best.as_ref().is_none_or(|(b_ep, _, _)| ep > *b_ep)
                                    {
                                        best = Some((
                                            ep,
                                            vals,
                                            parsed.turn_length.map(|t| (t as u64).max(1)),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
                best
            } else {
                None
            };

        // Reject advancing past the epoch boundary into `expected_next_ep` without having
        // authenticated `next_validators` (either previously cached or recovered from the
        // contiguous ancestor chain), which would otherwise wedge finality at `handoff_block - 1`.
        if promoted_next.is_none()
            && src_epoch == expected_next_ep
            && src_hdr.header.block_number % self.epoch_length != 0
            && trusted_next.is_none()
            && ancestor_next_validators.is_none()
        {
            return Err(BscLcError::EpochSkipped {
                got: expected_next_ep,
                current: self.current_epoch,
            });
        }

        // All fallible checks passed — commit state transition atomically.
        let mut epoch_rotated = false;
        if let Some((next_ep, next_vals)) = promoted_next {
            self.current_validators = next_vals;
            self.current_epoch = next_ep;
            self.next_validators = None;
            self.turn_length = self.next_turn_length.take().unwrap_or(self.turn_length).max(1);
            epoch_rotated = true;
        }
        if src_hdr.header.block_number % self.epoch_length == 0 {
            if let Some(next_vals) = src_hdr.epoch_validators {
                if src_epoch > self.current_epoch && !next_vals.is_empty() {
                    self.next_validators = Some((src_epoch, next_vals));
                    self.next_turn_length = src_hdr.turn_length.map(|t| (t as u64).max(1));
                }
            }
        } else if let Some((anc_ep, anc_vals, anc_turn_len)) = ancestor_next_validators {
            if anc_ep > self.current_epoch
                && self.next_validators.as_ref().is_none_or(|(cur_ep, _)| anc_ep > *cur_ep)
            {
                self.next_validators = Some((anc_ep, anc_vals));
                self.next_turn_length = anc_turn_len;
            }
        }

        self.finalized_number = src_hdr.header.block_number;
        self.finalized_hash = src_hdr.header.block_hash;
        self.finalized_receipts_root = src_hdr.header.receipts_root;
        self.verified_headers
            .insert(src_hdr.header.block_number, src_hdr.header);
        for decoded in decoded_ancestors {
            self.verified_headers.insert(decoded.block_number, decoded);
        }
        self.trim_headers();

        Ok(BscLightClientAdvance {
            finalized_number: self.finalized_number,
            finalized_hash: self.finalized_hash,
            finalized_receipts_root: self.finalized_receipts_root,
            participants,
            total_validators,
            epoch_rotated,
        })
    }

    pub fn summary_json(&self) -> serde_json::Value {
        serde_json::json!({
            "chain_id": self.chain_id,
            "epoch_length": self.epoch_length,
            "current_epoch": self.current_epoch,
            "validator_count": self.current_validators.len(),
            "has_next_validators": self.next_validators.is_some(),
            "finalized_number": self.finalized_number,
            "finalized_hash": format!("0x{}", hex::encode(self.finalized_hash)),
            "finalized_receipts_root": format!("0x{}", hex::encode(self.finalized_receipts_root)),
            "verified_headers_count": self.verified_headers.len(),
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BscLightClientStore {
    pub client: Option<BscLightClientState>,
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
    pub last_paid_block: u64,
    #[serde(default)]
    pub budget_epoch: u64,
    #[serde(default)]
    pub epoch_spent_uum: u64,
    #[serde(default)]
    pub recipient_hints: BTreeMap<String, String>,
}

impl BscLightClientStore {
    pub fn new(mainnet_mode: bool) -> Self {
        let mut policy = EthRelayerPolicy::default_for_mode(mainnet_mode);
        policy.min_slot_step = 200;
        Self {
            client: None,
            policy,
            claimed_deposit_nonces: BTreeSet::new(),
            total_verified_headers: 0,
            total_verified_deposits: 0,
            total_paid_uum: 0,
            last_paid_block: 0,
            budget_epoch: 0,
            epoch_spent_uum: 0,
            recipient_hints: BTreeMap::new(),
        }
    }

    #[cfg(test)]
    pub fn load_or_init(path: &Path, mainnet_mode: bool) -> Self {
        let Ok(bytes) = std::fs::read(path) else {
            return Self::new(mainnet_mode);
        };
        serde_json::from_slice(&bytes).unwrap_or_else(|_| Self::new(mainnet_mode))
    }

    pub fn load_strict(path: &Path, mainnet_mode: bool) -> Result<Self, BscLcError> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| BscLcError::Io(format!("corrupt bsc_light_client at {}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::new(mainnet_mode)),
            Err(e) => Err(BscLcError::Io(format!("read bsc_light_client at {}: {e}", path.display()))),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), BscLcError> {
        use std::io::Write as _;
        static SAVE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| BscLcError::Io(format!("mkdir {}: {e}", parent.display())))?;
            }
        }
        let json = serde_json::to_vec_pretty(self)
            .map_err(|e| BscLcError::Io(format!("serialize: {e}")))?;
        let seq = SAVE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = path.with_extension(format!("json.{}.{}.tmp", std::process::id(), seq));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp)
            .map_err(|e| BscLcError::Io(format!("create tmp: {e}")))?;
        if let Err(e) = f.write_all(&json).and_then(|_| f.sync_all()) {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(BscLcError::Io(format!("write/sync tmp: {e}")));
        }
        drop(f);
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(BscLcError::Io(format!("rename: {e}")));
        }
        if let Some(parent) = path.parent() {
            let dir_path = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            #[cfg(unix)]
            {
                let dir = std::fs::File::open(dir_path)
                    .map_err(|e| BscLcError::Io(format!("open dir {}: {e}", dir_path.display())))?;
                dir.sync_all()
                    .map_err(|e| BscLcError::Io(format!("sync dir {}: {e}", dir_path.display())))?;
            }
            #[cfg(not(unix))]
            {
                if let Ok(dir) = std::fs::File::open(dir_path) {
                    let _ = dir.sync_all();
                }
            }
        }
        Ok(())
    }

    fn roll_epoch(&mut self, current_epoch: u64) {
        if current_epoch > self.budget_epoch {
            self.budget_epoch = current_epoch;
            self.epoch_spent_uum = 0;
        }
    }

    pub fn award_header_bounty(
        &mut self,
        new_block: u64,
        epoch_rotated: bool,
        current_epoch: u64,
    ) -> u64 {
        self.roll_epoch(current_epoch);
        if !self.policy.community_pool_spend_enabled {
            return 0;
        }
        let step_ok = epoch_rotated
            || self.last_paid_block == 0
            || new_block >= self.last_paid_block.saturating_add(self.policy.min_slot_step);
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
        self.last_paid_block = new_block;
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

    fn make_vals(seed_offset: u64, n: usize) -> (Vec<SecretKey>, Vec<BscValidator>) {
        let mut sks = Vec::with_capacity(n);
        let mut vals = Vec::with_capacity(n);
        for i in 0..n {
            let mut ikm = [0u8; 32];
            ikm[..8].copy_from_slice(&(seed_offset + i as u64 + 1).to_le_bytes());
            let sk = SecretKey::key_gen(&ikm, &[]).expect("key_gen");
            let pk = sk.sk_to_pk();
            vals.push(BscValidator {
                address: [i as u8 + 1; 20],
                bls_pubkey: pk.to_bytes().to_vec(),
            });
            sks.push(sk);
        }
        (sks, vals)
    }

    fn build_bsc_header(
        block_number: u64,
        parent_hash: [u8; 32],
        receipts_root: [u8; 32],
        epoch_vals: Option<&[BscValidator]>,
        attestation: Option<&BscVoteAttestation>,
    ) -> (Vec<u8>, [u8; 32]) {
        let mut extra = vec![0u8; 32]; // vanity
        if let Some(vals) = epoch_vals {
            extra.push(vals.len() as u8);
            for v in vals {
                extra.extend_from_slice(&v.address);
                extra.extend_from_slice(&v.bls_pubkey);
            }
            extra.push(8); // turn_length
        }
        if let Some(att) = attestation {
            extra.extend_from_slice(&encode_vote_attestation(att));
        }
        extra.extend_from_slice(&[0u8; 65]); // seal

        let mut fields = Vec::with_capacity(15);
        for i in 0..15 {
            let f = match i {
                0 => encode_rlp_bytes(&parent_hash),
                3 => encode_rlp_bytes(&[0x33; 32]),
                5 => encode_rlp_bytes(&receipts_root),
                8 => encode_rlp_u64(block_number),
                11 => encode_rlp_u64(1_700_000_000),
                12 => encode_rlp_bytes(&extra),
                _ => encode_rlp_bytes(&[0u8; 32]),
            };
            fields.push(f);
        }
        let rlp = encode_rlp_list(&fields);
        let h = keccak256(&rlp);
        (rlp, h)
    }

    fn sign_att(
        sks: &[SecretKey],
        signers: &[usize],
        source_number: u64,
        source_hash: [u8; 32],
        target_number: u64,
        target_hash: [u8; 32],
    ) -> BscVoteAttestation {
        let data = BscVoteData {
            source_number,
            source_hash,
            target_number,
            target_hash,
        };
        let msg = data.signing_hash();
        let mut mask = 0u64;
        let mut sigs = Vec::with_capacity(signers.len());
        for &i in signers {
            mask |= 1u64 << i;
            sigs.push(sks[i].sign(&msg, BSC_BLS_DST, &[]));
        }
        let sig_refs: Vec<&Signature> = sigs.iter().collect();
        let agg = AggregateSignature::aggregate(&sig_refs, true)
            .expect("agg")
            .to_signature();
        BscVoteAttestation {
            vote_address_set: mask,
            agg_signature: agg.to_bytes().to_vec(),
            data,
        }
    }

    #[test]
    fn bsc_lc_bootstrap_finality_epoch_rotation_and_forgery_rejections() {
        let (sks1, vals1) = make_vals(0, 9);
        let (sks2, vals2) = make_vals(100, 9);

        let (ep1000_rlp, ep1000_hash) =
            build_bsc_header(1000, [0x01; 32], [0xAA; 32], Some(&vals1), None);
        let mut st = BscLightClientState::bootstrap(&ep1000_rlp, ep1000_hash, 1000)
            .expect("bootstrap ok");
        assert_eq!(st.current_epoch, 1);
        assert_eq!(st.current_validators.len(), 9);

        // 1. Valid finality update for block 1005 with 7/9 (> 2/3) signatures.
        let (b1005_rlp, b1005_hash) = build_bsc_header(1005, [0x05; 32], [0xBB; 32], None, None);
        let att_ok = sign_att(&sks1, &[0, 1, 2, 3, 4, 5, 6], 1005, b1005_hash, 1006, [0x06; 32]);
        let (b1007_rlp, _) = build_bsc_header(1007, [0x06; 32], [0xCC; 32], None, Some(&att_ok));
        let adv = st
            .apply_finality_update(&b1007_rlp, &b1005_rlp, &[])
            .expect("7/9 finality ok");
        assert_eq!(adv.finalized_number, 1005);
        assert_eq!(adv.participants, 7);
        assert!(!adv.epoch_rotated);

        // 2. Reject 6/9 (exactly 2/3, not strictly > 2/3).
        let (b1008_rlp, b1008_hash) = build_bsc_header(1008, b1005_hash, [0xDD; 32], None, None);
        let att_low = sign_att(&sks1, &[0, 1, 2, 3, 4, 5], 1008, b1008_hash, 1009, [0x09; 32]);
        let (b1010_rlp, _) = build_bsc_header(1010, [0x09; 32], [0xEE; 32], None, Some(&att_low));
        assert!(matches!(
            st.apply_finality_update(&b1010_rlp, &b1008_rlp, &[]),
            Err(BscLcError::InsufficientQuorum { got: 6, total: 9 })
        ));

        // 3. Reject 1-bit tampered BLS signature.
        let mut att_bad = sign_att(&sks1, &[0, 1, 2, 3, 4, 5, 6], 1008, b1008_hash, 1009, [0x09; 32]);
        att_bad.agg_signature[5] ^= 0x01;
        let (b1010_bad, _) = build_bsc_header(1010, [0x09; 32], [0xEE; 32], None, Some(&att_bad));
        assert!(matches!(
            st.apply_finality_update(&b1010_bad, &b1008_rlp, &[]),
            Err(BscLcError::InvalidSignature)
        ));

        // 4. Reject mismatched source header.
        let att_mm = sign_att(&sks1, &[0, 1, 2, 3, 4, 5, 6], 1008, b1008_hash, 1009, [0x09; 32]);
        let (b1010_mm, _) = build_bsc_header(1010, [0x09; 32], [0xEE; 32], None, Some(&att_mm));
        assert!(matches!(
            st.apply_finality_update(&b1010_mm, &b1005_rlp, &[]),
            Err(BscLcError::SourceHeaderMismatch)
        ));

        // 5. Reject skipping epoch 2 straight to epoch 3 (block 3000).
        let (b3000_rlp, b3000_hash) =
            build_bsc_header(3000, [0x30; 32], [0x31; 32], Some(&vals2), None);
        let att_skip = sign_att(&sks1, &[0, 1, 2, 3, 4, 5, 6], 3000, b3000_hash, 3001, [0x32; 32]);
        let (b3002_rlp, _) = build_bsc_header(3002, [0x32; 32], [0x33; 32], None, Some(&att_skip));
        assert!(matches!(
            st.apply_finality_update(&b3002_rlp, &b3000_rlp, &[]),
            Err(BscLcError::EpochSkipped { got: 3, current: 1 })
        ));

        // 6. Finalize epoch block 2000 (signed by vals1, carrying new vals2).
        let (b2000_rlp, b2000_hash) =
            build_bsc_header(2000, [0x20; 32], [0x21; 32], Some(&vals2), None);
        let att_ep2 = sign_att(&sks1, &[0, 1, 2, 3, 4, 5, 6], 2000, b2000_hash, 2001, [0x22; 32]);
        let (b2002_rlp, _) = build_bsc_header(2002, [0x22; 32], [0x23; 32], None, Some(&att_ep2));
        let adv2 = st
            .apply_finality_update(&b2002_rlp, &b2000_rlp, &[])
            .expect("epoch 2000 ok");
        assert!(!adv2.epoch_rotated);
        assert!(st.next_validators.is_some());

        // 7. Block 2050 signed by vals2 rotates current_validators -> vals2.
        let (b2050_rlp, b2050_hash) = build_bsc_header(2050, [0x50; 32], [0x51; 32], None, None);
        let att_v2 = sign_att(&sks2, &[0, 1, 2, 3, 4, 5, 6], 2050, b2050_hash, 2051, [0x52; 32]);
        let (b2052_rlp, _) = build_bsc_header(2052, [0x52; 32], [0x53; 32], None, Some(&att_v2));
        let adv3 = st
            .apply_finality_update(&b2052_rlp, &b2050_rlp, &[])
            .expect("rotation ok");
        assert!(adv3.epoch_rotated);
        assert_eq!(st.current_epoch, 2);
        assert!(st.next_validators.is_none());
    }

    #[test]
    fn bsc_lc_bounty_anti_drain_rules() {
        let mut store = BscLightClientStore::new(false);
        assert_eq!(store.award_header_bounty(149_910_000, false, 1), 2_000_000);
        // Too close (< min_slot_step 200)
        assert_eq!(store.award_header_bounty(149_910_050, false, 1), 0);
        // Step >= 200 allowed
        assert_eq!(store.award_header_bounty(149_910_200, false, 1), 2_000_000);
        // Epoch budget enforcement
        store.policy.epoch_budget_uum = 4_500_000;
        assert_eq!(store.award_packet_bounty(1), 0);
        // Roll epoch resets budget
        assert_eq!(store.award_packet_bounty(2), 1_000_000);
        // Disabled spend returns 0
        store.policy.community_pool_spend_enabled = false;
        assert_eq!(store.award_header_bounty(149_911_000, true, 2), 0);
    }

    #[test]
    fn bsc_lc_recovers_skipped_epoch_boundary_from_ancestors() {
        let (sks0, vals0) = make_vals(0, 9);
        let (sks1, vals1) = make_vals(100, 9);
        let (ep1000_rlp, ep1000_hash) =
            build_bsc_header(1000, [0x01; 32], [0xAA; 32], Some(&vals0), None);
        let mut st = BscLightClientState::bootstrap(&ep1000_rlp, ep1000_hash, 1000)
            .expect("bootstrap ok");

        // Epoch boundary block 2000 carries vals1, followed by block 2001 whose source update skips 2000.
        let (b2000_rlp, b2000_hash) =
            build_bsc_header(2000, [0x20; 32], [0x21; 32], Some(&vals1), None);
        let (b2001_rlp, b2001_hash) = build_bsc_header(2001, b2000_hash, [0x22; 32], None, None);
        let att_2001 = sign_att(&sks0, &[0, 1, 2, 3, 4, 5, 6], 2001, b2001_hash, 2002, [0x23; 32]);
        let (b2002_rlp, _) = build_bsc_header(2002, b2001_hash, [0x24; 32], None, Some(&att_2001));

        let adv = st
            .apply_finality_update(&b2002_rlp, &b2001_rlp, &[b2000_rlp])
            .expect("should recover epoch boundary from authenticated ancestors");
        assert!(!adv.epoch_rotated);
        assert_eq!(st.next_validators.as_ref().map(|(e, _)| *e), Some(2));

        // Subsequent update signed by vals1 rotates cleanly to epoch 2!
        let (b2010_rlp, b2010_hash) = build_bsc_header(2010, [0x30; 32], [0x31; 32], None, None);
        let att_2010 = sign_att(&sks1, &[0, 1, 2, 3, 4, 5, 6], 2010, b2010_hash, 2011, [0x32; 32]);
        let (b2012_rlp, _) = build_bsc_header(2012, [0x32; 32], [0x33; 32], None, Some(&att_2010));
        let adv2 = st
            .apply_finality_update(&b2012_rlp, &b2010_rlp, &[])
            .expect("rotation to recovered epoch 2 succeeds");
        assert!(adv2.epoch_rotated);
        assert_eq!(st.current_epoch, 2);
    }

    #[test]
    fn bsc_lc_rejects_unauthenticated_ancestor_validator_takeover() {
        let (_sks0, vals0) = make_vals(0, 9);
        let (evil_sks, evil_vals) = make_vals(200, 1);
        let (ep1000_rlp, ep1000_hash) =
            build_bsc_header(1000, [0x01; 32], [0xAA; 32], Some(&vals0), None);
        let mut st = BscLightClientState::bootstrap(&ep1000_rlp, ep1000_hash, 1000)
            .expect("bootstrap ok");

        // Attacker crafts fake epoch 2000 embedding evil_vals + descendant signed by evil_vals.
        let (b2000_rlp, b2000_hash) =
            build_bsc_header(2000, [0x20; 32], [0x21; 32], Some(&evil_vals), None);
        let (b2001_rlp, b2001_hash) = build_bsc_header(2001, b2000_hash, [0x22; 32], None, None);
        let evil_att_pre = sign_att(&evil_sks, &[0], 2001, b2001_hash, 2002, [0x23; 32]);
        let (b2002_rlp, _) = build_bsc_header(2002, b2001_hash, [0x24; 32], None, Some(&evil_att_pre));
        assert!(
            st.apply_finality_update(&b2002_rlp, &b2001_rlp, &[b2000_rlp.clone()])
                .is_err(),
            "pre-handoff fake ancestor validator takeover MUST be rejected"
        );
        assert_eq!(st.current_epoch, 1);
        assert!(st.next_validators.is_none());

        // Past handoff (2005 >= 2000 + 9/2 + 1 = 2005) with fabricated ancestor chain MUST also fail.
        let mut anc = vec![b2000_rlp];
        let mut prev_h = b2000_hash;
        for num in 2001u64..=2004 {
            let (raw, h) = build_bsc_header(num, prev_h, [0x44; 32], None, None);
            anc.push(raw);
            prev_h = h;
        }
        anc.reverse();
        let (b2005_rlp, b2005_hash) = build_bsc_header(2005, prev_h, [0x99; 32], None, None);
        let evil_att_post = sign_att(&evil_sks, &[0], 2005, b2005_hash, 2006, [0x98; 32]);
        let (b2006_rlp, _) = build_bsc_header(2006, b2005_hash, [0x97; 32], None, Some(&evil_att_post));
        assert!(
            st.apply_finality_update(&b2006_rlp, &b2005_rlp, &anc).is_err(),
            "post-handoff fake ancestor validator takeover MUST be rejected"
        );
        assert_eq!(st.current_epoch, 1);
        assert_eq!(st.finalized_number, 1000);
    }

    #[test]
    fn bsc_lc_rejects_epoch_boundary_cross_without_next_validators() {
        let (sks0, vals0) = make_vals(0, 9);
        let (ep1000_rlp, ep1000_hash) =
            build_bsc_header(1000, [0x01; 32], [0xAA; 32], Some(&vals0), None);
        let mut st = BscLightClientState::bootstrap(&ep1000_rlp, ep1000_hash, 1000)
            .expect("bootstrap ok");

        // Block 2004 is handoff_block - 1 for 9 validators (handoff = 2005). Crossing epoch 2
        // with empty ancestors and no cached next_validators must fail so finality cannot wedge.
        let (b2004_rlp, b2004_hash) = build_bsc_header(2004, [0x50; 32], [0x51; 32], None, None);
        let att_2004 = sign_att(&sks0, &[0, 1, 2, 3, 4, 5, 6], 2004, b2004_hash, 2005, [0x52; 32]);
        let (b2005_rlp, _) = build_bsc_header(2005, b2004_hash, [0x53; 32], None, Some(&att_2004));
        assert!(matches!(
            st.apply_finality_update(&b2005_rlp, &b2004_rlp, &[]),
            Err(BscLcError::EpochSkipped { got: 2, current: 1 })
        ));
        assert_eq!(st.finalized_number, 1000);
        assert!(st.next_validators.is_none());
    }

    #[test]
    fn bsc_lc_bep341_turn_length_8_handoff_window() {
        let (sks1, vals1) = make_vals(0, 9);
        let (sks2, vals2) = make_vals(100, 9);
        // Epoch block 1000 uses turn_length = 8 (9 validators -> handoff at 2000 + (9/2)*8 + 1 = 2033).
        let (ep1000_rlp, ep1000_hash) =
            build_bsc_header(1000, [0x01; 32], [0xAA; 32], Some(&vals1), None);
        let mut st = BscLightClientState::bootstrap(&ep1000_rlp, ep1000_hash, 1000)
            .expect("bootstrap ok");
        assert_eq!(st.turn_length, 8);

        // Cache epoch 2 next_validators from epoch block 2000 signed by vals1.
        let (b2000_rlp, b2000_hash) =
            build_bsc_header(2000, [0x20; 32], [0x21; 32], Some(&vals2), None);
        let att_ep2 = sign_att(&sks1, &[0, 1, 2, 3, 4, 5, 6], 2000, b2000_hash, 2001, [0x22; 32]);
        let (b2002_rlp, _) = build_bsc_header(2002, [0x22; 32], [0x23; 32], None, Some(&att_ep2));
        let adv_ep = st
            .apply_finality_update(&b2002_rlp, &b2000_rlp, &[])
            .expect("epoch 2000 ok");
        assert!(!adv_ep.epoch_rotated);
        assert_eq!(st.next_turn_length, Some(8));

        // Pre-handoff block 2006 (< 2033) signed by current_validators (vals1) MUST succeed without rotating.
        let (b2006_rlp, b2006_hash) = build_bsc_header(2006, [0x30; 32], [0x31; 32], None, None);
        let att_2006 = sign_att(&sks1, &[0, 1, 2, 3, 4, 5, 6], 2006, b2006_hash, 2007, [0x32; 32]);
        let (b2008_rlp, _) = build_bsc_header(2008, [0x32; 32], [0x33; 32], None, Some(&att_2006));
        let adv_pre = st
            .apply_finality_update(&b2008_rlp, &b2006_rlp, &[])
            .expect("pre-handoff block signed by current_validators must succeed");
        assert!(!adv_pre.epoch_rotated);
        assert_eq!(st.current_epoch, 1);

        // Post-handoff block 2040 (>= 2033) signed by stale vals1 MUST be rejected.
        let (b2040_rlp, b2040_hash) = build_bsc_header(2040, [0x40; 32], [0x41; 32], None, None);
        let att_2040_old = sign_att(&sks1, &[0, 1, 2, 3, 4, 5, 6], 2040, b2040_hash, 2041, [0x42; 32]);
        let (b2042_old_rlp, _) =
            build_bsc_header(2042, [0x42; 32], [0x43; 32], None, Some(&att_2040_old));
        assert!(matches!(
            st.apply_finality_update(&b2042_old_rlp, &b2040_rlp, &[]),
            Err(BscLcError::InvalidSignature)
        ));

        // Post-handoff block 2040 signed by next_validators (vals2) rotates epoch and turn_length cleanly.
        let att_2040_new = sign_att(&sks2, &[0, 1, 2, 3, 4, 5, 6], 2040, b2040_hash, 2041, [0x42; 32]);
        let (b2042_new_rlp, _) =
            build_bsc_header(2042, [0x42; 32], [0x43; 32], None, Some(&att_2040_new));
        let adv_post = st
            .apply_finality_update(&b2042_new_rlp, &b2040_rlp, &[])
            .expect("post-handoff block signed by next_validators must rotate");
        assert!(adv_post.epoch_rotated);
        assert_eq!(st.current_epoch, 2);
        assert_eq!(st.turn_length, 8);
        assert!(st.next_turn_length.is_none());
    }
}
