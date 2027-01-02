//! Offline Polkadot GRANDPA Ed25519 + `stateVersion = 1` Blake2-256 Merkle Trie Light Client
//! for **Polkadot Hub Paseo (`420420417`)** (`Asset Hub Paseo`, `para_id = 1000`).
//!
//! Zero external RPC calls inside validator consensus. Full 4-hop offline verification chain:
//!   1. **Relay GRANDPA Finality**: Ed25519 precommit signatures (`> 2/3` authority weight)
//!      over SCALE `(1u8, target_hash, target_number, round, set_id)` + `votes_ancestries` links
//!      -> authenticated Paseo Relay header `state_root`.
//!   2. **Parachain Head Inclusion**: Blake2-256 Substrate trie proof of `Paras::Heads(1000)`
//!      against `relay_state_root` -> SCALE `HeadData` -> Asset Hub Paseo `Header.state_root`.
//!   3. **Vault Child Trie Root**: Blake2-256 Substrate trie proofs against `ah_state_root` of
//!      `Revive::AccountInfoOf(vault)` (extracts `trie_id`) AND `:child_storage:default:<trie_id>`
//!      (extracts `child_trie_root`).
//!   4. **Deposit Commitment Slot**: Blake2-256 Substrate child trie proof against `child_trie_root`
//!      of `blake2b_256(deposit_commitment_storage_slot(nonce, 4))` == `compute_deposit_commitment(...)`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use aws_lc_rs::signature::{UnparsedPublicKey, ED25519};
use blake2b_simd::Params as Blake2bParams;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::eth_light_client::EthRelayerPolicy;
use crate::eth_mpt::{
    compute_deposit_commitment, deposit_commitment_storage_slot, VerifiedShieldedDepositLog,
    VAULT_V2_DEPOSIT_COMMITMENTS_SLOT,
};

pub const POLKADOT_PASEO_EVM_CHAIN_ID: u64 = 420_420_417;
pub const PASEO_ASSET_HUB_PARA_ID: u32 = 1000;
/// Verified live on Paseo Relay: `twox128("Paras") || twox128("Heads") || twox64_concat(1000u32 LE)`.
pub const PASEO_PARAS_HEADS_1000_KEY: [u8; 44] = [
    0xcd, 0x71, 0x0b, 0x30, 0xbd, 0x2e, 0xab, 0x03, 0x52, 0xdd, 0xcc, 0x26, 0x41, 0x7a, 0xa1, 0x94,
    0x1b, 0x3c, 0x25, 0x2f, 0xcb, 0x29, 0xd8, 0x8e, 0xff, 0x4f, 0x3d, 0xe5, 0xde, 0x44, 0x76, 0xc3,
    0xb6, 0xff, 0x6f, 0x7d, 0x46, 0x7b, 0x87, 0xa9, 0xe8, 0x03, 0x00, 0x00,
];
/// Verified live on Asset Hub Paseo: `twox128("Revive") || twox128("AccountInfoOf")`.
pub const REVIVE_ACCOUNT_INFO_PREFIX: [u8; 32] = [
    0x73, 0x5f, 0x04, 0x0a, 0x5d, 0x49, 0x0f, 0x11, 0x07, 0xad, 0x9c, 0x56, 0xf5, 0xca, 0x00, 0xd2,
    0xae, 0x37, 0xff, 0x05, 0x91, 0xfd, 0xbb, 0xcd, 0x9c, 0x24, 0x06, 0xdf, 0x71, 0x47, 0xa9, 0xdc,
];
pub const CHILD_STORAGE_DEFAULT_PREFIX: &[u8] = b":child_storage:default:";
pub const MAX_CACHED_DOT_HEADERS: usize = 512;

#[derive(Debug, Error)]
pub enum PolkadotLcError {
    #[error("SCALE decode error: {0}")]
    Scale(String),
    #[error("GRANDPA justification header hash mismatch")]
    TargetHashMismatch,
    #[error("GRANDPA duplicate authority signature")]
    DuplicateAuthority,
    #[error("GRANDPA precommit target does not descend from finalized block")]
    InvalidAncestry,
    #[error("GRANDPA insufficient Ed25519 quorum: signed={signed}, total={total}")]
    InsufficientQuorum { signed: u128, total: u128 },
    #[error("GRANDPA authority set empty")]
    EmptyAuthoritySet,
    #[error("GRANDPA pending authority change already scheduled")]
    PendingAuthorityChangeExists,
    #[error("Substrate trie proof error: {0}")]
    Trie(String),
    #[error("missing Asset Hub verified header #{0}")]
    UnknownAssetHubBlock(u64),
    #[error("non-advancing Asset Hub block #{got} <= #{current}")]
    NonAdvancingUpdate { got: u64, current: u64 },
    #[error("Revive AccountInfoOf does not contain Contract trie_id")]
    NotContractAccount,
    #[error("deposit commitment mismatch in child trie")]
    DepositCommitmentMismatch,
    #[error("I/O error: {0}")]
    Io(String),
}

pub fn blake2b_256(data: &[u8]) -> [u8; 32] {
    let h = Blake2bParams::new().hash_length(32).hash(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(h.as_bytes());
    out
}

/// Minimal zero-panic SCALE cursor.
struct ScaleCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ScaleCursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], PolkadotLcError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| PolkadotLcError::Scale("overflow".into()))?;
        if end > self.buf.len() {
            return Err(PolkadotLcError::Scale(format!(
                "unexpected EOF (need {n}, have {})",
                self.buf.len() - self.pos
            )));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, PolkadotLcError> {
        Ok(self.take(1)?[0])
    }

    fn u32_le(&mut self) -> Result<u32, PolkadotLcError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64_le(&mut self) -> Result<u64, PolkadotLcError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes(b.try_into().map_err(|_| PolkadotLcError::Scale("u64".into()))?))
    }

    fn h256(&mut self) -> Result<[u8; 32], PolkadotLcError> {
        self.take(32)?
            .try_into()
            .map_err(|_| PolkadotLcError::Scale("h256".into()))
    }

    fn compact_u128(&mut self) -> Result<u128, PolkadotLcError> {
        let first = self.u8()?;
        match first & 0b11 {
            0 => Ok((first >> 2) as u128),
            1 => {
                let b1 = self.u8()?;
                Ok((u16::from_le_bytes([first, b1]) >> 2) as u128)
            }
            2 => {
                let b = self.take(3)?;
                Ok((u32::from_le_bytes([first, b[0], b[1], b[2]]) >> 2) as u128)
            }
            _ => {
                let len = ((first >> 2) + 4) as usize;
                if len > 16 {
                    return Err(PolkadotLcError::Scale("compact > u128".into()));
                }
                let mut arr = [0u8; 16];
                arr[..len].copy_from_slice(self.take(len)?);
                Ok(u128::from_le_bytes(arr))
            }
        }
    }

    fn compact_usize(&mut self) -> Result<usize, PolkadotLcError> {
        let v = self.compact_u128()?;
        usize::try_from(v).map_err(|_| PolkadotLcError::Scale("compact overflows usize".into()))
    }

    fn vec_u8(&mut self) -> Result<Vec<u8>, PolkadotLcError> {
        let len = self.compact_usize()?;
        Ok(self.take(len)?.to_vec())
    }
}

/// Upper bounds protecting Polkadot SCALE decoders against unauthenticated OOM allocation bombs.
pub const MAX_GRANDPA_AUTHORITIES: usize = 4_096;
pub const MAX_GRANDPA_PRECOMMITS: usize = 4_096;
pub const MAX_GRANDPA_ANCESTRY_HEADERS: usize = 1_024;
pub const MAX_GRANDPA_UNKNOWN_HEADERS: usize = 1_024;

/// Decoded Substrate block header (both Relay and Parachain use identical SCALE layout).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubstrateHeader {
    pub parent_hash: [u8; 32],
    pub number: u32,
    pub state_root: [u8; 32],
    pub extrinsics_root: [u8; 32],
    pub header_hash: [u8; 32],
    /// GRANDPA `FRNK` `ScheduledChange`/`ForcedChange`: `(next_authorities, delay_blocks)`.
    pub scheduled_authority_change: Option<(Vec<([u8; 32], u64)>, u32)>,
    /// For GRANDPA `ForcedChange` (tag `2`), holds `median_last_finalized` so `effective_block`
    /// is computed as `median_last_finalized + delay` rather than `header.number + delay`.
    #[serde(default)]
    pub forced_change_median: Option<u32>,
}

fn decode_header_from_cursor(c: &mut ScaleCursor<'_>) -> Result<SubstrateHeader, PolkadotLcError> {
    let start = c.pos;
    let parent_hash = c.h256()?;
    let number = u32::try_from(c.compact_u128()?)
        .map_err(|_| PolkadotLcError::Scale("block number > u32".into()))?;
    let state_root = c.h256()?;
    let extrinsics_root = c.h256()?;
    let digest_len = c.compact_usize()?;
    let mut scheduled_change: Option<(Vec<([u8; 32], u64)>, u32)> = None;
    let mut forced_change_median: Option<u32> = None;
    for _ in 0..digest_len {
        let tag = c.u8()?;
        match tag {
            // Consensus(ConsensusEngineId([u8; 4]), Vec<u8>)
            4 => {
                let engine = c.take(4)?;
                let data = c.vec_u8()?;
                // GRANDPA engine = b"FRNK"
                if engine == b"FRNK" {
                    if data.first() == Some(&1u8) {
                        if scheduled_change.is_some() {
                            return Err(PolkadotLcError::Scale(
                                "duplicate FRNK authority-change digest in header".into(),
                            ));
                        }
                        // ScheduledChange { next_authorities, delay }
                        let parsed = decode_grandpa_scheduled_change(&data[1..])?;
                        scheduled_change = Some(parsed);
                        forced_change_median = None;
                    } else if data.first() == Some(&2u8) {
                        if data.len() <= 5 {
                            return Err(PolkadotLcError::Scale(
                                "truncated FRNK ForcedChange digest".into(),
                            ));
                        }
                        if scheduled_change.is_some() {
                            return Err(PolkadotLcError::Scale(
                                "duplicate FRNK authority-change digest in header".into(),
                            ));
                        }
                        // ForcedChange(median_last_finalized: u32, ScheduledChange)
                        let median = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
                        let parsed = decode_grandpa_scheduled_change(&data[5..])?;
                        scheduled_change = Some(parsed);
                        forced_change_median = Some(median);
                    }
                }
            }
            // PreRuntime(4B, Vec<u8>) or Seal(4B, Vec<u8>)
            5 | 6 => {
                let _engine = c.take(4)?;
                let _data = c.vec_u8()?;
            }
            // RuntimeEnvironmentUpdated
            8 => {}
            _ => {
                // Other digest variants (e.g. Other = 0) carry Vec<u8>
                let _data = c.vec_u8()?;
            }
        }
    }
    let header_hash = blake2b_256(&c.buf[start..c.pos]);
    Ok(SubstrateHeader {
        parent_hash,
        number,
        state_root,
        extrinsics_root,
        header_hash,
        scheduled_authority_change: scheduled_change,
        forced_change_median,
    })
}

pub fn decode_substrate_header(bytes: &[u8]) -> Result<SubstrateHeader, PolkadotLcError> {
    let mut c = ScaleCursor::new(bytes);
    let hdr = decode_header_from_cursor(&mut c)?;
    if c.pos != bytes.len() {
        return Err(PolkadotLcError::Scale(format!(
            "trailing bytes in header ({})",
            bytes.len() - c.pos
        )));
    }
    Ok(hdr)
}

fn checked_scale_count(
    c: &ScaleCursor<'_>,
    count: usize,
    max_allowed: usize,
    min_item_bytes: usize,
    label: &str,
) -> Result<(), PolkadotLcError> {
    if count > max_allowed {
        return Err(PolkadotLcError::Scale(format!(
            "{label} count {count} exceeds max {max_allowed}"
        )));
    }
    let rem = c.buf.len().saturating_sub(c.pos);
    let max_by_len = rem / min_item_bytes.max(1);
    if count > max_by_len {
        return Err(PolkadotLcError::Scale(format!(
            "{label} count {count} exceeds remaining buffer capacity {max_by_len}"
        )));
    }
    Ok(())
}

fn decode_grandpa_scheduled_change(
    bytes: &[u8],
) -> Result<(Vec<([u8; 32], u64)>, u32), PolkadotLcError> {
    let mut c = ScaleCursor::new(bytes);
    let count = c.compact_usize()?;
    checked_scale_count(&c, count, MAX_GRANDPA_AUTHORITIES, 40, "ScheduledChange")?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let pk = c.h256()?;
        let weight = c.u64_le()?;
        out.push((pk, weight));
    }
    let delay = c.u32_le()?;
    if c.pos != bytes.len() {
        return Err(PolkadotLcError::Scale(format!(
            "trailing bytes in ScheduledChange ({})",
            bytes.len() - c.pos
        )));
    }
    Ok((out, delay))
}

/// Decode SCALE-encoded `GrandpaApi_grandpa_authorities` response: `Vec<([u8; 32], u64)>`.
pub fn decode_authority_list(bytes: &[u8]) -> Result<Vec<([u8; 32], u64)>, PolkadotLcError> {
    let mut c = ScaleCursor::new(bytes);
    let count = c.compact_usize()?;
    if count == 0 {
        return Err(PolkadotLcError::EmptyAuthoritySet);
    }
    checked_scale_count(&c, count, MAX_GRANDPA_AUTHORITIES, 40, "authority_list")?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let pk = c.h256()?;
        let weight = c.u64_le()?;
        out.push((pk, weight));
    }
    if c.pos != bytes.len() {
        return Err(PolkadotLcError::Scale(format!(
            "trailing bytes in authority_list ({})",
            bytes.len() - c.pos
        )));
    }
    Ok(out)
}

#[derive(Clone, Debug)]
pub struct GrandpaSignedPrecommit {
    pub target_hash: [u8; 32],
    pub target_number: u32,
    pub signature: [u8; 64],
    pub id: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct GrandpaJustification {
    pub round: u64,
    pub target_hash: [u8; 32],
    pub target_number: u32,
    pub precommits: Vec<GrandpaSignedPrecommit>,
    pub votes_ancestries: Vec<SubstrateHeader>,
}

/// Decode SCALE-encoded `GrandpaJustification` returned by `grandpa_proveFinality` (after stripping
/// the leading `Option`/`FinalityProof` wrapper if using `grandpa_proveFinality`).
pub fn decode_grandpa_justification(bytes: &[u8]) -> Result<GrandpaJustification, PolkadotLcError> {
    let mut c = ScaleCursor::new(bytes);
    let round = c.u64_le()?;
    let target_hash = c.h256()?;
    let target_number = c.u32_le()?;
    let precommit_count = c.compact_usize()?;
    checked_scale_count(&c, precommit_count, MAX_GRANDPA_PRECOMMITS, 132, "precommits")?;
    let mut precommits = Vec::with_capacity(precommit_count);
    for _ in 0..precommit_count {
        let pc_hash = c.h256()?;
        let pc_num = c.u32_le()?;
        let sig_bytes = c.take(64)?;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(sig_bytes);
        let id = c.h256()?;
        precommits.push(GrandpaSignedPrecommit {
            target_hash: pc_hash,
            target_number: pc_num,
            signature,
            id,
        });
    }
    let anc_count = c.compact_usize()?;
    checked_scale_count(&c, anc_count, MAX_GRANDPA_ANCESTRY_HEADERS, 98, "votes_ancestries")?;
    let mut votes_ancestries = Vec::with_capacity(anc_count);
    for _ in 0..anc_count {
        votes_ancestries.push(decode_header_from_cursor(&mut c)?);
    }
    if c.pos != c.buf.len() {
        return Err(PolkadotLcError::Scale(
            "trailing bytes in GrandpaJustification".into(),
        ));
    }
    Ok(GrandpaJustification {
        round,
        target_hash,
        target_number,
        precommits,
        votes_ancestries,
    })
}

/// Decode Substrate `grandpa_proveFinality` RPC output (`FinalityProof { block, justification, unknown_headers }`).
pub fn decode_grandpa_finality_proof(
    bytes: &[u8],
) -> Result<([u8; 32], GrandpaJustification, Vec<SubstrateHeader>), PolkadotLcError> {
    let mut c = ScaleCursor::new(bytes);
    let block_hash = c.h256()?;
    let just_bytes = c.vec_u8()?;
    let justification = decode_grandpa_justification(&just_bytes)?;
    let hdr_count = c.compact_usize()?;
    checked_scale_count(&c, hdr_count, MAX_GRANDPA_UNKNOWN_HEADERS, 98, "unknown_headers")?;
    let mut unknown_headers = Vec::with_capacity(hdr_count);
    for _ in 0..hdr_count {
        unknown_headers.push(decode_header_from_cursor(&mut c)?);
    }
    if c.pos != bytes.len() {
        return Err(PolkadotLcError::Scale(format!(
            "trailing bytes in FinalityProof ({})",
            bytes.len() - c.pos
        )));
    }
    Ok((block_hash, justification, unknown_headers))
}

/// Verify a GRANDPA Ed25519 justification strictly offline against `authorities` and `set_id`.
pub fn verify_grandpa_justification(
    justification: &GrandpaJustification,
    authorities: &[([u8; 32], u64)],
    set_id: u64,
) -> Result<u128, PolkadotLcError> {
    if authorities.is_empty() {
        return Err(PolkadotLcError::EmptyAuthoritySet);
    }
    let mut weight_map: HashMap<[u8; 32], u64> = HashMap::with_capacity(authorities.len());
    let mut total_weight: u128 = 0;
    for &(pk, w) in authorities {
        if weight_map.insert(pk, w).is_some() {
            return Err(PolkadotLcError::DuplicateAuthority);
        }
        total_weight = total_weight.saturating_add(w as u128);
    }
    if total_weight == 0 {
        return Err(PolkadotLcError::EmptyAuthoritySet);
    }

    // Build ancestry parent & number maps so any precommit on a descendant of `target_hash` verifies.
    let mut parent_map: HashMap<[u8; 32], ([u8; 32], u32)> =
        HashMap::with_capacity(justification.votes_ancestries.len());
    for h in &justification.votes_ancestries {
        parent_map.insert(h.header_hash, (h.parent_hash, h.number));
    }

    let is_descendant = |start: [u8; 32], start_num: u32| -> bool {
        if start == justification.target_hash {
            return start_num == justification.target_number;
        }
        match parent_map.get(&start) {
            Some(&(_, n)) if n == start_num => {}
            _ => return false,
        }
        let mut cur = start;
        for _ in 0..=parent_map.len() {
            if cur == justification.target_hash {
                return true;
            }
            match parent_map.get(&cur) {
                Some(&(p, _)) => cur = p,
                None => return false,
            }
        }
        false
    };

    let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut signed_weight: u128 = 0;

    for pc in &justification.precommits {
        let Some(&w) = weight_map.get(&pc.id) else {
            continue;
        };
        if !seen.insert(pc.id) {
            return Err(PolkadotLcError::DuplicateAuthority);
        }
        if !is_descendant(pc.target_hash, pc.target_number) {
            return Err(PolkadotLcError::InvalidAncestry);
        }
        // SCALE((Message::Precommit = 1u8, target_hash, target_number: u32, round: u64, set_id: u64))
        let mut msg = Vec::with_capacity(1 + 32 + 4 + 8 + 8);
        msg.push(1u8);
        msg.extend_from_slice(&pc.target_hash);
        msg.extend_from_slice(&pc.target_number.to_le_bytes());
        msg.extend_from_slice(&justification.round.to_le_bytes());
        msg.extend_from_slice(&set_id.to_le_bytes());

        let ok = UnparsedPublicKey::new(&ED25519, &pc.id)
            .verify(&msg, &pc.signature)
            .is_ok();
        if !ok {
            continue;
        }
        signed_weight = signed_weight.saturating_add(w as u128);
    }

    if signed_weight.saturating_mul(3) <= total_weight.saturating_mul(2) {
        return Err(PolkadotLcError::InsufficientQuorum {
            signed: signed_weight,
            total: total_weight,
        });
    }
    Ok(signed_weight)
}

fn bytes_to_nibbles(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(b >> 4);
        out.push(b & 0x0f);
    }
    out
}

fn read_partial_key<'a>(c: &mut ScaleCursor<'a>, first_byte: u8, prefix_bits: u8) -> Result<Vec<u8>, PolkadotLcError> {
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut len = (first_byte & mask) as usize;
    if len == mask as usize {
        loop {
            let b = c.u8()?;
            len = len.checked_add(b as usize).ok_or_else(|| PolkadotLcError::Trie("partial len overflow".into()))?;
            if b < 255 {
                break;
            }
        }
    }
    let byte_len = len
        .checked_add(1)
        .ok_or_else(|| PolkadotLcError::Trie("partial byte len overflow".into()))?
        / 2;
    let raw = c.take(byte_len)?;
    let mut nibbles = Vec::with_capacity(len);
    if len % 2 == 1 {
        nibbles.push(raw[0] & 0x0f);
        for &b in &raw[1..] {
            nibbles.push(b >> 4);
            nibbles.push(b & 0x0f);
        }
    } else {
        for &b in raw {
            nibbles.push(b >> 4);
            nibbles.push(b & 0x0f);
        }
    }
    Ok(nibbles)
}

/// Offline Polkadot/Substrate `stateVersion = 1` (and V0-compatible) Blake2-256 Merkle trie proof verifier.
/// Returns `Ok(Some(value))` for inclusion, `Ok(None)` for valid non-inclusion, and `Err` on tampering.
pub fn verify_substrate_trie_proof(
    root: [u8; 32],
    key: &[u8],
    proof_nodes: &[Vec<u8>],
) -> Result<Option<Vec<u8>>, PolkadotLcError> {
    let mut db: HashMap<[u8; 32], &[u8]> = HashMap::with_capacity(proof_nodes.len());
    for node in proof_nodes {
        db.insert(blake2b_256(node), node.as_slice());
    }
    let key_nibbles = bytes_to_nibbles(key);
    let mut pos = 0usize;
    let mut cur_node: &[u8] = *db
        .get(&root)
        .ok_or_else(|| PolkadotLcError::Trie("root node missing from proof".into()))?;

    const MAX_TRIE_DEPTH: usize = 128;
    let mut depth = 0usize;
    loop {
        depth += 1;
        if depth > MAX_TRIE_DEPTH {
            return Err(PolkadotLcError::Trie("max trie depth exceeded".into()));
        }
        let mut c = ScaleCursor::new(cur_node);
        let hdr = c.u8()?;

        // Decode Substrate trie V0/V1 header byte.
        // 0b00_000000 = Empty
        // 0b01_xxxxxx = Leaf (inline value)
        // 0b001_xxxxx = Leaf (hashed value, V1)
        // 0b10_xxxxxx = Branch (no value)
        // 0b11_xxxxxx = Branch (inline value)
        // 0b0001_xxxx = Branch (hashed value, V1)
        if hdr == 0x00 {
            return Ok(None);
        } else if (hdr & 0b1100_0000) == 0b0100_0000 {
            // Leaf with inline value (6-bit partial key length prefix)
            let partial = read_partial_key(&mut c, hdr, 6)?;
            if key_nibbles[pos..] != partial[..] {
                return Ok(None);
            }
            return Ok(Some(c.vec_u8()?));
        } else if (hdr & 0b1110_0000) == 0b0010_0000 {
            // V1 Leaf with hashed value (5-bit partial key length prefix)
            let partial = read_partial_key(&mut c, hdr, 5)?;
            if key_nibbles[pos..] != partial[..] {
                return Ok(None);
            }
            let vh = c.h256()?;
            let val = db
                .get(&vh)
                .ok_or_else(|| PolkadotLcError::Trie("hashed leaf value missing from proof".into()))?;
            return Ok(Some(val.to_vec()));
        } else if (hdr & 0b1000_0000) == 0b1000_0000 || (hdr & 0b1111_0000) == 0b0001_0000 {
            let (has_val, hashed_val, prefix_bits) = if (hdr & 0b1111_0000) == 0b0001_0000 {
                (true, true, 4u8)
            } else if (hdr & 0b1100_0000) == 0b1100_0000 {
                (true, false, 6u8)
            } else {
                (false, false, 6u8)
            };
            let partial = read_partial_key(&mut c, hdr, prefix_bits)?;
            if !key_nibbles[pos..].starts_with(&partial) {
                return Ok(None);
            }
            pos += partial.len();
            let bitmap_bytes = c.take(2)?;
            let bitmap = u16::from_le_bytes([bitmap_bytes[0], bitmap_bytes[1]]);

            let node_val = if has_val {
                if hashed_val {
                    let vh = c.h256()?;
                    Some(
                        db.get(&vh)
                            .ok_or_else(|| {
                                PolkadotLcError::Trie("hashed branch value missing from proof".into())
                            })?
                            .to_vec(),
                    )
                } else {
                    Some(c.vec_u8()?)
                }
            } else {
                None
            };

            if pos == key_nibbles.len() {
                return Ok(node_val);
            }
            let nibble = key_nibbles[pos] as usize;
            if (bitmap & (1u16 << nibble)) == 0 {
                return Ok(None);
            }
            pos += 1;
            let mut target_child: Option<&[u8]> = None;
            for idx in 0..16 {
                if (bitmap & (1u16 << idx)) == 0 {
                    continue;
                }
                let child_ref = c.vec_u8()?;
                if idx == nibble {
                    if child_ref.len() == 32 {
                        let mut ch = [0u8; 32];
                        ch.copy_from_slice(&child_ref);
                        target_child = Some(
                            db.get(&ch)
                                .ok_or_else(|| {
                                    PolkadotLcError::Trie("child node missing from proof".into())
                                })?,
                        );
                    } else {
                        // Inline child node MUST be strictly < 32 bytes (and non-empty).
                        if child_ref.is_empty() || child_ref.len() >= 32 {
                            return Err(PolkadotLcError::Trie(
                                "invalid inline child node length".into(),
                            ));
                        }
                        let inline_start = c.pos - child_ref.len();
                        target_child = Some(&c.buf[inline_start..c.pos]);
                    }
                }
            }
            cur_node = target_child
                .ok_or_else(|| PolkadotLcError::Trie("branch child missing".into()))?;
        } else {
            return Err(PolkadotLcError::Trie(format!(
                "unsupported Substrate trie header 0x{hdr:02x}"
            )));
        }
    }
}

/// Extract Asset Hub Paseo `SubstrateHeader` from `Paras::Heads(1000)` inside Paseo Relay's `state_root`.
pub fn verify_asset_hub_head_in_relay(
    relay_state_root: [u8; 32],
    paras_heads_proof: &[Vec<u8>],
) -> Result<SubstrateHeader, PolkadotLcError> {
    let val = verify_substrate_trie_proof(
        relay_state_root,
        &PASEO_PARAS_HEADS_1000_KEY,
        paras_heads_proof,
    )?
    .ok_or_else(|| PolkadotLcError::Trie("Paras::Heads(1000) absent".into()))?;
    // `HeadData` is SCALE `Vec<u8>` wrapping the parachain header bytes.
    let mut c = ScaleCursor::new(&val);
    let inner = c.vec_u8()?;
    decode_substrate_header(&inner)
}

/// Full offline Asset Hub Paseo `pallet-revive` deposit commitment verification:
///   `ah_state_root` -> `Revive::AccountInfoOf(vault)` -> `trie_id`
///   -> `:child_storage:default:<trie_id>` -> `child_trie_root`
///   -> `blake2b_256(deposit_commitment_storage_slot(nonce, 4))` == `compute_deposit_commitment(...)`.
pub fn verify_paseo_deposit_trie_proof(
    ah_state_root: [u8; 32],
    vault: [u8; 20],
    deposit: &VerifiedShieldedDepositLog,
    account_info_proof: &[Vec<u8>],
    child_root_proof: &[Vec<u8>],
    child_slot_proof: &[Vec<u8>],
) -> Result<[u8; 32], PolkadotLcError> {
    let mut acct_key = Vec::with_capacity(52);
    acct_key.extend_from_slice(&REVIVE_ACCOUNT_INFO_PREFIX);
    acct_key.extend_from_slice(&vault);
    let acct_bytes = verify_substrate_trie_proof(ah_state_root, &acct_key, account_info_proof)?
        .ok_or(PolkadotLcError::NotContractAccount)?;
    // Verified live on Paseo Asset Hub: `AccountType::Contract` = 0x00, `BoundedVec` len 32 = 0x80, then 32-byte trie_id.
    if acct_bytes.len() < 34 || acct_bytes[0] != 0x00 || acct_bytes[1] != 0x80 {
        return Err(PolkadotLcError::NotContractAccount);
    }
    let trie_id = &acct_bytes[2..34];

    let mut child_key = Vec::with_capacity(CHILD_STORAGE_DEFAULT_PREFIX.len() + 32);
    child_key.extend_from_slice(CHILD_STORAGE_DEFAULT_PREFIX);
    child_key.extend_from_slice(trie_id);
    let child_root_bytes = verify_substrate_trie_proof(ah_state_root, &child_key, child_root_proof)?
        .ok_or_else(|| PolkadotLcError::Trie("child trie root absent".into()))?;
    let child_trie_root: [u8; 32] = child_root_bytes
        .try_into()
        .map_err(|_| PolkadotLcError::Trie("child trie root not 32 bytes".into()))?;

    let evm_slot = deposit_commitment_storage_slot(deposit.nonce, VAULT_V2_DEPOSIT_COMMITMENTS_SLOT);
    let rev_slot_key = blake2b_256(&evm_slot);
    let raw_val = verify_substrate_trie_proof(child_trie_root, &rev_slot_key, child_slot_proof)?
        .ok_or(PolkadotLcError::DepositCommitmentMismatch)?;
    if deposit.chain_id != POLKADOT_PASEO_EVM_CHAIN_ID {
        return Err(PolkadotLcError::DepositCommitmentMismatch);
    }
    let want_commit = compute_deposit_commitment(
        deposit.chain_id,
        deposit.token,
        deposit.sender,
        deposit.amount_raw,
        deposit.token_decimals,
        deposit.recipient_sha256,
        deposit.nonce,
    );
    if raw_val.as_slice() != want_commit.as_slice() {
        return Err(PolkadotLcError::DepositCommitmentMismatch);
    }
    Ok(want_commit)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedAssetHubHeader {
    pub ah_block_number: u64,
    pub ah_block_hash: [u8; 32],
    pub ah_state_root: [u8; 32],
    pub relay_block_number: u64,
    pub relay_block_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingAuthorityChange {
    pub effective_block: u64,
    pub authorities: Vec<(String, u64)>,
}

/// Persisted Polkadot Hub Paseo GRANDPA light-client store (`dot_light_client.json`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolkadotLightClientStore {
    pub evm_chain_id: u64,
    #[serde(default)]
    pub bootstrapped: bool,
    #[serde(default)]
    pub set_id: u64,
    #[serde(default)]
    pub authorities: Vec<(String, u64)>,
    #[serde(default)]
    pub pending_change: Option<PendingAuthorityChange>,
    #[serde(default)]
    pub finalized_relay_block: u64,
    #[serde(default)]
    pub finalized_ah_block: u64,
    #[serde(default)]
    pub verified_ah_headers: BTreeMap<u64, VerifiedAssetHubHeader>,
    #[serde(default)]
    pub claimed_deposit_nonces: BTreeSet<u64>,
    #[serde(default)]
    pub recipient_hints: BTreeMap<String, String>,
    #[serde(default = "default_policy")]
    pub policy: EthRelayerPolicy,
    #[serde(default)]
    pub total_verified_headers: u64,
    #[serde(default)]
    pub total_verified_deposits: u64,
    #[serde(default)]
    pub last_paid_block: u64,
    #[serde(default)]
    pub current_budget_epoch: u64,
    #[serde(default)]
    pub epoch_spent_uum: u64,
    #[serde(default)]
    pub total_paid_uum: u64,
}

fn default_policy() -> EthRelayerPolicy {
    EthRelayerPolicy::default_for_mode(false)
}

impl Default for PolkadotLightClientStore {
    fn default() -> Self {
        let mut policy = EthRelayerPolicy::default_for_mode(false);
        policy.min_slot_step = 50;
        Self {
            evm_chain_id: POLKADOT_PASEO_EVM_CHAIN_ID,
            bootstrapped: false,
            set_id: 0,
            authorities: Vec::new(),
            pending_change: None,
            finalized_relay_block: 0,
            finalized_ah_block: 0,
            verified_ah_headers: BTreeMap::new(),
            claimed_deposit_nonces: BTreeSet::new(),
            recipient_hints: BTreeMap::new(),
            policy,
            total_verified_headers: 0,
            total_verified_deposits: 0,
            last_paid_block: 0,
            current_budget_epoch: 0,
            epoch_spent_uum: 0,
            total_paid_uum: 0,
        }
    }
}

impl PolkadotLightClientStore {
    #[cfg(test)]
    pub fn load_or_default(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn load_strict(path: &Path) -> Result<Self, PolkadotLcError> {
        match std::fs::read_to_string(path) {
            Ok(s) => serde_json::from_str(&s)
                .map_err(|e| PolkadotLcError::Io(format!("corrupt dot_light_client at {}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(PolkadotLcError::Io(format!("read dot_light_client at {}: {e}", path.display()))),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), PolkadotLcError> {
        let json =
            serde_json::to_vec_pretty(self).map_err(|e| PolkadotLcError::Io(e.to_string()))?;
        crate::atomic_write_private(path, &json).map_err(|e| PolkadotLcError::Io(e.to_string()))
    }

    pub fn decoded_authorities(&self) -> Result<Vec<([u8; 32], u64)>, PolkadotLcError> {
        decode_hex_authorities(&self.authorities)
    }

    pub fn set_authorities(&mut self, set_id: u64, auths: &[([u8; 32], u64)]) {
        self.set_id = set_id;
        self.authorities = auths
            .iter()
            .map(|(pk, w)| (format!("0x{}", hex::encode(pk)), *w))
            .collect();
    }

    pub fn apply_verified_header(
        &mut self,
        relay_hdr: &SubstrateHeader,
        justification: &GrandpaJustification,
        paras_heads_proof: &[Vec<u8>],
        is_bootstrap: bool,
    ) -> Result<VerifiedAssetHubHeader, PolkadotLcError> {
        if relay_hdr.header_hash != justification.target_hash
            || relay_hdr.number != justification.target_number
        {
            return Err(PolkadotLcError::TargetHashMismatch);
        }
        let relay_num = relay_hdr.number as u64;
        if !is_bootstrap && relay_num <= self.finalized_relay_block {
            return Err(PolkadotLcError::NonAdvancingUpdate {
                got: relay_num,
                current: self.finalized_relay_block,
            });
        }
        // Enforce Snowbridge / GRANDPA authority-set rotation semantics atomically:
        // compute the authority set to verify against WITHOUT mutating `self` until every
        // fallible verification & decode succeeds (so rejected headers never corrupt state).
        let (verify_set_id, verify_auths, rotated_before_verify) = match self.pending_change {
            Some(ref pending) if !is_bootstrap && relay_num > pending.effective_block => (
                self.set_id.saturating_add(1),
                decode_hex_authorities(&pending.authorities)?,
                true,
            ),
            _ => (self.set_id, self.decoded_authorities()?, false),
        };
        verify_grandpa_justification(justification, &verify_auths, verify_set_id)?;
        let ah_hdr = verify_asset_hub_head_in_relay(relay_hdr.state_root, paras_heads_proof)?;
        let delayed_rotation_auths = if !rotated_before_verify {
            match self.pending_change {
                Some(ref pending) if relay_num >= pending.effective_block => {
                    Some(decode_hex_authorities(&pending.authorities)?)
                }
                _ => None,
            }
        } else {
            None
        };

        if let Some((ref next_auths, _)) = relay_hdr.scheduled_authority_change {
            validate_grandpa_authority_set(next_auths)?;
            let pending_clears = rotated_before_verify || delayed_rotation_auths.is_some();
            if self.pending_change.is_some()
                && !pending_clears
                && relay_hdr.forced_change_median.is_none()
            {
                return Err(PolkadotLcError::PendingAuthorityChangeExists);
            }
        }

        // All fallible checks passed — commit state transition atomically.
        if rotated_before_verify {
            self.set_authorities(verify_set_id, &verify_auths);
            self.pending_change = None;
        } else if let Some(next_auths) = delayed_rotation_auths {
            self.set_authorities(self.set_id.saturating_add(1), &next_auths);
            self.pending_change = None;
        }
        if let Some((ref next_auths, delay)) = relay_hdr.scheduled_authority_change {
            let base_block = relay_hdr
                .forced_change_median
                .map(|m| m as u64)
                .unwrap_or(relay_num);
            let effective_block = base_block.saturating_add(delay as u64);
            if effective_block <= relay_num {
                self.set_authorities(self.set_id.saturating_add(1), next_auths);
                self.pending_change = None;
            } else {
                self.pending_change = Some(PendingAuthorityChange {
                    effective_block,
                    authorities: next_auths
                        .iter()
                        .map(|(pk, w)| (format!("0x{}", hex::encode(pk)), *w))
                        .collect(),
                });
            }
        }
        let verified = VerifiedAssetHubHeader {
            ah_block_number: ah_hdr.number as u64,
            ah_block_hash: ah_hdr.header_hash,
            ah_state_root: ah_hdr.state_root,
            relay_block_number: relay_hdr.number as u64,
            relay_block_hash: relay_hdr.header_hash,
        };
        self.bootstrapped = true;
        self.finalized_relay_block = verified.relay_block_number;
        if verified.ah_block_number > self.finalized_ah_block {
            self.finalized_ah_block = verified.ah_block_number;
        }
        self.verified_ah_headers
            .insert(verified.ah_block_number, verified.clone());
        while self.verified_ah_headers.len() > MAX_CACHED_DOT_HEADERS {
            if let Some(&oldest) = self.verified_ah_headers.keys().next() {
                self.verified_ah_headers.remove(&oldest);
            }
        }
        self.total_verified_headers = self.total_verified_headers.saturating_add(1);
        Ok(verified)
    }

    pub fn maybe_pay_header_bounty(&mut self, epoch: u64, relay_block: u64) -> u64 {
        if !self.policy.community_pool_spend_enabled {
            return 0;
        }
        if epoch < self.current_budget_epoch {
            return 0;
        }
        if epoch > self.current_budget_epoch {
            self.current_budget_epoch = epoch;
            self.epoch_spent_uum = 0;
        }
        if relay_block < self.last_paid_block.saturating_add(self.policy.min_slot_step) {
            return 0;
        }
        let bounty = self.policy.header_bounty_uum;
        if bounty == 0
            || self.epoch_spent_uum.saturating_add(bounty) > self.policy.epoch_budget_uum
            || self.policy.community_pool_balance_uum < bounty
        {
            return 0;
        }
        self.last_paid_block = relay_block;
        self.epoch_spent_uum = self.epoch_spent_uum.saturating_add(bounty);
        self.total_paid_uum = self.total_paid_uum.saturating_add(bounty);
        self.policy.community_pool_balance_uum -= bounty;
        bounty
    }

    pub fn maybe_pay_packet_bounty(&mut self, epoch: u64) -> u64 {
        if !self.policy.community_pool_spend_enabled {
            return 0;
        }
        if epoch < self.current_budget_epoch {
            return 0;
        }
        if epoch > self.current_budget_epoch {
            self.current_budget_epoch = epoch;
            self.epoch_spent_uum = 0;
        }
        let bounty = self.policy.packet_bounty_uum;
        if bounty == 0
            || self.epoch_spent_uum.saturating_add(bounty) > self.policy.epoch_budget_uum
            || self.policy.community_pool_balance_uum < bounty
        {
            return 0;
        }
        self.epoch_spent_uum = self.epoch_spent_uum.saturating_add(bounty);
        self.total_paid_uum = self.total_paid_uum.saturating_add(bounty);
        self.policy.community_pool_balance_uum -= bounty;
        bounty
    }
}

fn validate_grandpa_authority_set(auths: &[([u8; 32], u64)]) -> Result<u128, PolkadotLcError> {
    if auths.is_empty() {
        return Err(PolkadotLcError::EmptyAuthoritySet);
    }
    let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut total_weight: u128 = 0;
    for &(pk, w) in auths {
        if !seen.insert(pk) {
            return Err(PolkadotLcError::DuplicateAuthority);
        }
        total_weight = total_weight
            .checked_add(w as u128)
            .ok_or_else(|| PolkadotLcError::Scale("authority set total weight overflow".into()))?;
    }
    if total_weight == 0 {
        return Err(PolkadotLcError::EmptyAuthoritySet);
    }
    Ok(total_weight)
}

fn decode_hex_authorities(items: &[(String, u64)]) -> Result<Vec<([u8; 32], u64)>, PolkadotLcError> {
    let mut out = Vec::with_capacity(items.len());
    for (hex_pk, w) in items {
        let s = hex_pk.strip_prefix("0x").unwrap_or(hex_pk);
        let b = hex::decode(s).map_err(|e| PolkadotLcError::Scale(e.to_string()))?;
        let pk: [u8; 32] = b.try_into().map_err(|_| PolkadotLcError::Scale("pk len".into()))?;
        out.push((pk, *w));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn grandpa_ed25519_quorum_and_forgery_rejections() {
        let rng = SystemRandom::new();
        let kps: Vec<Ed25519KeyPair> = (0..3)
            .map(|_| {
                let doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
                Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap()
            })
            .collect();
        let auths: Vec<([u8; 32], u64)> = kps
            .iter()
            .map(|kp| {
                let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
                (pk, 10)
            })
            .collect();
        let target_hash = [0x42; 32];
        let target_number = 2_500_000u32;
        let round = 7u64;
        let set_id = 695u64;

        let sign_pc = |kp: &Ed25519KeyPair| -> GrandpaSignedPrecommit {
            let mut msg = Vec::new();
            msg.push(1u8);
            msg.extend_from_slice(&target_hash);
            msg.extend_from_slice(&target_number.to_le_bytes());
            msg.extend_from_slice(&round.to_le_bytes());
            msg.extend_from_slice(&set_id.to_le_bytes());
            let sig: [u8; 64] = kp.sign(&msg).as_ref().try_into().unwrap();
            let id: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
            GrandpaSignedPrecommit {
                target_hash,
                target_number,
                signature: sig,
                id,
            }
        };

        // 2/3 (20/30) is NOT strictly > 2/3 -> rejected!
        let j_eq = GrandpaJustification {
            round,
            target_hash,
            target_number,
            precommits: vec![sign_pc(&kps[0]), sign_pc(&kps[1])],
            votes_ancestries: vec![],
        };
        assert!(matches!(
            verify_grandpa_justification(&j_eq, &auths, set_id),
            Err(PolkadotLcError::InsufficientQuorum { signed: 20, total: 30 })
        ));

        // 3/3 (30/30) passes!
        let j_ok = GrandpaJustification {
            round,
            target_hash,
            target_number,
            precommits: vec![sign_pc(&kps[0]), sign_pc(&kps[1]), sign_pc(&kps[2])],
            votes_ancestries: vec![],
        };
        assert_eq!(verify_grandpa_justification(&j_ok, &auths, set_id).unwrap(), 30);

        // 1-byte flipped Ed25519 sig drops weight to 20/30 -> rejected!
        let mut j_bad = j_ok.clone();
        j_bad.precommits[0].signature[0] ^= 1;
        assert!(matches!(
            verify_grandpa_justification(&j_bad, &auths, set_id),
            Err(PolkadotLcError::InsufficientQuorum { signed: 20, total: 30 })
        ));

        // Duplicate authority rejected!
        let mut j_dup = j_ok;
        j_dup.precommits[2] = j_dup.precommits[0].clone();
        assert!(matches!(
            verify_grandpa_justification(&j_dup, &auths, set_id),
            Err(PolkadotLcError::DuplicateAuthority)
        ));
    }

    #[test]
    fn substrate_trie_leaf_inline_verifies_and_rejects_tamper() {
        let key = b"ab";
        let nibbles = bytes_to_nibbles(key);
        let val = b"hello-polkadot".to_vec();
        // Leaf inline header = 0b01_000000 | 4 = 0x44, partial = [0x61, 0x62], compact len = 14<<2 = 56
        assert_eq!(nibbles, vec![6, 1, 6, 2]);
        let mut node = vec![0x40 | 4, 0x61, 0x62, (val.len() as u8) << 2];
        node.extend_from_slice(&val);
        let root = blake2b_256(&node);
        assert_eq!(
            verify_substrate_trie_proof(root, key, &[node.clone()]).unwrap(),
            Some(val)
        );
        assert_eq!(
            verify_substrate_trie_proof(root, b"ac", &[node.clone()]).unwrap(),
            None
        );
        let mut bad = node;
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(verify_substrate_trie_proof(root, key, &[bad]).is_err());
    }

    #[test]
    fn grandpa_delayed_scheduled_change_rotates_at_effective_block() {
        let rng = SystemRandom::new();
        let make_kp = || {
            let doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
            Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap()
        };
        let kp_old = make_kp();
        let kp_new = make_kp();
        let pk_old: [u8; 32] = kp_old.public_key().as_ref().try_into().unwrap();
        let pk_new: [u8; 32] = kp_new.public_key().as_ref().try_into().unwrap();

        let sign_j = |kp: &Ed25519KeyPair, pk: [u8; 32], num: u32, set_id: u64, hash: [u8; 32]| {
            let mut msg = Vec::new();
            msg.push(1u8);
            msg.extend_from_slice(&hash);
            msg.extend_from_slice(&num.to_le_bytes());
            msg.extend_from_slice(&1u64.to_le_bytes());
            msg.extend_from_slice(&set_id.to_le_bytes());
            let sig: [u8; 64] = kp.sign(&msg).as_ref().try_into().unwrap();
            GrandpaJustification {
                round: 1,
                target_hash: hash,
                target_number: num,
                precommits: vec![GrandpaSignedPrecommit {
                    target_hash: hash,
                    target_number: num,
                    signature: sig,
                    id: pk,
                }],
                votes_ancestries: vec![],
            }
        };

        let mut store = PolkadotLightClientStore::default();
        store.set_authorities(10, &[(pk_old, 1)]);
        // Block 100 emits ScheduledChange(delay = 10) -> effective_block = 110
        let h100 = SubstrateHeader {
            parent_hash: [0u8; 32],
            number: 100,
            state_root: [0x11; 32],
            extrinsics_root: [0u8; 32],
            header_hash: [0xAA; 32],
            scheduled_authority_change: Some((vec![(pk_new, 1)], 10)),
            forced_change_median: None,
        };
        let j100 = sign_j(&kp_old, pk_old, 100, 10, [0xAA; 32]);
        // Direct justification verification passes for old set, and simulating state rotation directly:
        assert!(verify_grandpa_justification(&j100, &store.decoded_authorities().unwrap(), 10).is_ok());
        store.pending_change = Some(PendingAuthorityChange {
            effective_block: 110,
            authorities: vec![(format!("0x{}", hex::encode(pk_new)), 1)],
        });
        // Block 105 (< 110): still OLD set (set_id 10); NEW key MUST fail under set_id 10!
        let j105_old = sign_j(&kp_old, pk_old, 105, 10, [0xBB; 32]);
        let j105_new = sign_j(&kp_new, pk_new, 105, 11, [0xBB; 32]);
        assert!(verify_grandpa_justification(&j105_old, &store.decoded_authorities().unwrap(), 10).is_ok());
        assert!(verify_grandpa_justification(&j105_new, &store.decoded_authorities().unwrap(), 10).is_err());
        // Simulate rotation after block 110 -> set_id 11 with pk_new; old key MUST fail!
        let next_auths = decode_hex_authorities(&store.pending_change.take().unwrap().authorities).unwrap();
        store.set_authorities(11, &next_auths);
        let j111_old = sign_j(&kp_old, pk_old, 111, 10, [0xCC; 32]);
        let j111_new = sign_j(&kp_new, pk_new, 111, 11, [0xCC; 32]);
        assert!(verify_grandpa_justification(&j111_old, &store.decoded_authorities().unwrap(), store.set_id).is_err());
        assert!(verify_grandpa_justification(&j111_new, &store.decoded_authorities().unwrap(), store.set_id).is_ok());
        let _ = h100;
    }

    #[test]
    fn polkadot_lc_rejects_empty_scheduled_change_without_mutating_state() {
        let kp_old = Ed25519KeyPair::from_seed_unchecked(&[0x11; 32]).unwrap();
        let pk_old: [u8; 32] = kp_old.public_key().as_ref().try_into().unwrap();
        let kp_new = Ed25519KeyPair::from_seed_unchecked(&[0x22; 32]).unwrap();
        let pk_new: [u8; 32] = kp_new.public_key().as_ref().try_into().unwrap();

        let mut store = PolkadotLightClientStore::default();
        store.set_authorities(5, &[(pk_old, 1)]);
        store.finalized_relay_block = 100;
        store.pending_change = Some(PendingAuthorityChange {
            effective_block: 110,
            authorities: vec![(format!("0x{}", hex::encode(pk_new)), 1)],
        });

        let encode_compact = |v: u64| -> Vec<u8> {
            if v < 64 {
                vec![(v as u8) << 2]
            } else if v < (1 << 14) {
                (((v as u16) << 2) | 1).to_le_bytes().to_vec()
            } else {
                (((v as u32) << 2) | 2).to_le_bytes().to_vec()
            }
        };

        // Build minimal Asset Hub parachain header and wrap it inside a single-leaf Substrate trie proof.
        let mut ah_hdr = Vec::new();
        ah_hdr.extend_from_slice(&[0u8; 32]); // parent_hash
        ah_hdr.extend_from_slice(&encode_compact(50)); // number
        ah_hdr.extend_from_slice(&[0x44; 32]); // state_root
        ah_hdr.extend_from_slice(&[0u8; 32]); // extrinsics_root
        ah_hdr.extend_from_slice(&encode_compact(0)); // 0 digests

        let mut head_data = encode_compact(ah_hdr.len() as u64);
        head_data.extend_from_slice(&ah_hdr);

        let key_nibbles = bytes_to_nibbles(&PASEO_PARAS_HEADS_1000_KEY);
        assert!(key_nibbles.len() < 256);
        let mut leaf_node = Vec::new();
        let partial_len = key_nibbles.len();
        if partial_len < 63 {
            leaf_node.push(0x40 | (partial_len as u8));
        } else {
            leaf_node.push(0x40 | 63);
            leaf_node.push((partial_len - 63) as u8);
        }
        for pair in key_nibbles.chunks(2) {
            let b = (pair[0] << 4) | pair.get(1).copied().unwrap_or(0);
            leaf_node.push(b);
        }
        leaf_node.extend_from_slice(&encode_compact(head_data.len() as u64));
        leaf_node.extend_from_slice(&head_data);
        let state_root = blake2b_256(&leaf_node);

        // Relay header at block 111 (> effective_block 110) with an empty FRNK ScheduledChange.
        let mut digest_bytes = Vec::new();
        digest_bytes.extend_from_slice(&encode_compact(1)); // 1 digest item
        digest_bytes.push(4u8); // Consensus engine item
        digest_bytes.extend_from_slice(b"FRNK");
        let mut frnk = vec![1u8]; // ScheduledChange tag
        frnk.extend_from_slice(&encode_compact(0)); // 0 authorities
        frnk.extend_from_slice(&0u32.to_le_bytes()); // delay 0
        digest_bytes.extend_from_slice(&encode_compact(frnk.len() as u64));
        digest_bytes.extend_from_slice(&frnk);

        let mut hdr_raw = Vec::new();
        hdr_raw.extend_from_slice(&[0u8; 32]); // parent_hash
        hdr_raw.extend_from_slice(&encode_compact(111)); // number > effective_block 110
        hdr_raw.extend_from_slice(&state_root);
        hdr_raw.extend_from_slice(&[0u8; 32]); // extrinsics_root
        hdr_raw.extend_from_slice(&digest_bytes);
        let parsed = decode_substrate_header(&hdr_raw).expect("decode header");
        assert_eq!(parsed.scheduled_authority_change, Some((vec![], 0)));

        let mut msg = Vec::new();
        msg.push(1u8);
        msg.extend_from_slice(&parsed.header_hash);
        msg.extend_from_slice(&parsed.number.to_le_bytes());
        msg.extend_from_slice(&1u64.to_le_bytes());
        msg.extend_from_slice(&6u64.to_le_bytes());
        let sig: [u8; 64] = kp_new.sign(&msg).as_ref().try_into().unwrap();
        let just = GrandpaJustification {
            round: 1,
            target_hash: parsed.header_hash,
            target_number: parsed.number,
            precommits: vec![GrandpaSignedPrecommit {
                target_hash: parsed.header_hash,
                target_number: parsed.number,
                signature: sig,
                id: pk_new,
            }],
            votes_ancestries: vec![],
        };
        let err = store.apply_verified_header(&parsed, &just, &[leaf_node], false);
        assert!(matches!(err, Err(PolkadotLcError::EmptyAuthoritySet)));
        assert_eq!(store.set_id, 5);
        assert_eq!(store.authorities[0].0, format!("0x{}", hex::encode(pk_old)));
        assert!(store.pending_change.is_some());
    }

    #[test]
    fn polkadot_scale_rejects_oom_capacity_bombs() {
        // 49-byte GrandpaJustification claiming 2^30 precommits must return Err, never SIGABRT.
        let mut bomb = Vec::new();
        bomb.extend_from_slice(&1u64.to_le_bytes()); // round
        bomb.extend_from_slice(&[0u8; 32]); // target_hash
        bomb.extend_from_slice(&100u32.to_le_bytes()); // target_number
        // 5-byte SCALE BigInt compact encoding for 2^30 (0x4000_0000).
        let huge_compact = [0x03u8, 0x00, 0x00, 0x00, 0x40];
        bomb.extend_from_slice(&huge_compact);
        assert!(matches!(decode_grandpa_justification(&bomb), Err(PolkadotLcError::Scale(_))));

        // Authority list claiming 2^30 entries.
        assert!(matches!(decode_authority_list(&huge_compact), Err(PolkadotLcError::Scale(_))));

        // FinalityProof claiming 2^30 unknown_headers.
        let mut fp = Vec::new();
        fp.extend_from_slice(&[0u8; 32]); // block_hash
        fp.push(0u8); // empty just_bytes vec (fails justification first, so build minimal valid just)
        assert!(matches!(decode_grandpa_finality_proof(&fp), Err(PolkadotLcError::Scale(_))));
        let mut fp2 = Vec::new();
        fp2.extend_from_slice(&[0u8; 32]);
        let mut valid_empty_just = Vec::new();
        valid_empty_just.extend_from_slice(&1u64.to_le_bytes());
        valid_empty_just.extend_from_slice(&[0u8; 32]);
        valid_empty_just.extend_from_slice(&1u32.to_le_bytes());
        valid_empty_just.push(0u8); // 0 precommits
        valid_empty_just.push(0u8); // 0 ancestries
        fp2.push((valid_empty_just.len() as u8) << 2);
        fp2.extend_from_slice(&valid_empty_just);
        fp2.extend_from_slice(&huge_compact);
        assert!(matches!(decode_grandpa_finality_proof(&fp2), Err(PolkadotLcError::Scale(_))));
    }

    #[test]
    fn polkadot_forced_change_uses_median_last_finalized() {
        let kp_old = Ed25519KeyPair::from_seed_unchecked(&[0x11; 32]).unwrap();
        let pk_old: [u8; 32] = kp_old.public_key().as_ref().try_into().unwrap();
        let kp_new = Ed25519KeyPair::from_seed_unchecked(&[0x22; 32]).unwrap();
        let pk_new: [u8; 32] = kp_new.public_key().as_ref().try_into().unwrap();

        let encode_compact = |v: u64| -> Vec<u8> {
            if v < 64 {
                vec![(v as u8) << 2]
            } else if v < (1 << 14) {
                (((v as u16) << 2) | 1).to_le_bytes().to_vec()
            } else {
                (((v as u32) << 2) | 2).to_le_bytes().to_vec()
            }
        };

        let mut ah_hdr = Vec::new();
        ah_hdr.extend_from_slice(&[0u8; 32]);
        ah_hdr.extend_from_slice(&encode_compact(50));
        ah_hdr.extend_from_slice(&[0x44; 32]);
        ah_hdr.extend_from_slice(&[0u8; 32]);
        ah_hdr.extend_from_slice(&encode_compact(0));
        let mut head_data = encode_compact(ah_hdr.len() as u64);
        head_data.extend_from_slice(&ah_hdr);
        let key_nibbles = bytes_to_nibbles(&PASEO_PARAS_HEADS_1000_KEY);
        let mut leaf_node = Vec::new();
        let partial_len = key_nibbles.len();
        leaf_node.push(0x40 | 63);
        leaf_node.push((partial_len - 63) as u8);
        for pair in key_nibbles.chunks(2) {
            leaf_node.push((pair[0] << 4) | pair.get(1).copied().unwrap_or(0));
        }
        leaf_node.extend_from_slice(&encode_compact(head_data.len() as u64));
        leaf_node.extend_from_slice(&head_data);
        let state_root = blake2b_256(&leaf_node);

        // ForcedChange(median_last_finalized=90, auths=[pk_new], delay=20) on block 100
        // => effective_block = 90 + 20 = 110 (NOT 100 + 20 = 120).
        let mut frnk = vec![2u8]; // ForcedChange tag
        frnk.extend_from_slice(&90u32.to_le_bytes());
        frnk.extend_from_slice(&encode_compact(1));
        frnk.extend_from_slice(&pk_new);
        frnk.extend_from_slice(&1u64.to_le_bytes());
        frnk.extend_from_slice(&20u32.to_le_bytes());
        let mut digest = encode_compact(1);
        digest.push(4u8);
        digest.extend_from_slice(b"FRNK");
        digest.extend_from_slice(&encode_compact(frnk.len() as u64));
        digest.extend_from_slice(&frnk);
        let mut hdr_raw = Vec::new();
        hdr_raw.extend_from_slice(&[0u8; 32]);
        hdr_raw.extend_from_slice(&encode_compact(100));
        hdr_raw.extend_from_slice(&state_root);
        hdr_raw.extend_from_slice(&[0u8; 32]);
        hdr_raw.extend_from_slice(&digest);
        let parsed = decode_substrate_header(&hdr_raw).expect("decode forced change header");
        assert_eq!(parsed.forced_change_median, Some(90));

        let mut store = PolkadotLightClientStore::default();
        store.set_authorities(7, &[(pk_old, 1)]);
        let mut msg = vec![1u8];
        msg.extend_from_slice(&parsed.header_hash);
        msg.extend_from_slice(&parsed.number.to_le_bytes());
        msg.extend_from_slice(&1u64.to_le_bytes());
        msg.extend_from_slice(&7u64.to_le_bytes());
        let sig: [u8; 64] = kp_old.sign(&msg).as_ref().try_into().unwrap();
        let just = GrandpaJustification {
            round: 1,
            target_hash: parsed.header_hash,
            target_number: parsed.number,
            precommits: vec![GrandpaSignedPrecommit {
                target_hash: parsed.header_hash,
                target_number: parsed.number,
                signature: sig,
                id: pk_old,
            }],
            votes_ancestries: vec![],
        };
        store.apply_verified_header(&parsed, &just, &[leaf_node], true).expect("apply forced change");
        assert_eq!(store.pending_change.as_ref().unwrap().effective_block, 110);
    }

    #[test]
    fn rejects_second_scheduled_change_inline_ge32_max_depth_and_dup_authority() {
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};

        // 1. Duplicate pk in verify_grandpa_justification authorities must be rejected.
        let kp = Ed25519KeyPair::from_seed_unchecked(&[0x31u8; 32]).unwrap();
        let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        let just_empty = GrandpaJustification {
            round: 1,
            target_hash: [0u8; 32],
            target_number: 1,
            precommits: vec![],
            votes_ancestries: vec![],
        };
        assert!(matches!(
            verify_grandpa_justification(&just_empty, &[(pk, 1), (pk, 1)], 1),
            Err(PolkadotLcError::DuplicateAuthority)
        ));

        fn encode_compact(n: u64) -> Vec<u8> {
            if n < 64 {
                vec![(n as u8) << 2]
            } else if n < (1 << 14) {
                (((n as u16) << 2) | 1).to_le_bytes().to_vec()
            } else if n < (1 << 30) {
                (((n as u32) << 2) | 2).to_le_bytes().to_vec()
            } else {
                let b = n.to_le_bytes();
                let mut len = 8usize;
                while len > 4 && b[len - 1] == 0 {
                    len -= 1;
                }
                let mut out = vec![(((len - 4) as u8) << 2) | 3];
                out.extend_from_slice(&b[..len]);
                out
            }
        }

        // 2. Branch node with inline child length 33 (> 32) must be rejected.
        let mut branch_bad = vec![0b1000_0000u8]; // branch, no val, partial len 0
        branch_bad.extend_from_slice(&1u16.to_le_bytes()); // nibble 0 present
        let fake_inline = vec![0x40u8; 33]; // >= 32 bytes, != 32 bytes
        branch_bad.extend_from_slice(&encode_compact(fake_inline.len() as u64));
        branch_bad.extend_from_slice(&fake_inline);
        let root_bad = blake2b_256(&branch_bad);
        assert!(matches!(
            verify_substrate_trie_proof(root_bad, &[0x00u8; 4], &[branch_bad]),
            Err(PolkadotLcError::Trie(_))
        ));

        // 3. Branch chain exceeding MAX_TRIE_DEPTH must return Err (no unbounded loop).
        let key_zero = vec![0u8; 80];
        let mut nodes: Vec<Vec<u8>> = Vec::new();
        let mut next_hash = blake2b_256(&[0x00u8]);
        nodes.push(vec![0x00u8]);
        for _ in 0..135 {
            let mut b = vec![0b1000_0000u8];
            b.extend_from_slice(&1u16.to_le_bytes());
            b.extend_from_slice(&encode_compact(32));
            b.extend_from_slice(&next_hash);
            next_hash = blake2b_256(&b);
            nodes.push(b);
        }
        assert!(matches!(
            verify_substrate_trie_proof(next_hash, &key_zero, &nodes),
            Err(PolkadotLcError::Trie(_))
        ));

        // 4. Second non-forced ScheduledChange while pending_change.is_some() must be rejected.
        let mut store = PolkadotLightClientStore::default();
        store.set_authorities(1, &[(pk, 1)]);
        store.pending_change = Some(PendingAuthorityChange {
            effective_block: 200,
            authorities: vec![(format!("0x{}", hex::encode(pk)), 1)],
        });
        let key_nibbles = bytes_to_nibbles(&PASEO_PARAS_HEADS_1000_KEY);
        let mut ah_raw = Vec::new();
        ah_raw.extend_from_slice(&[0u8; 32]);
        ah_raw.extend_from_slice(&encode_compact(1));
        ah_raw.extend_from_slice(&[0u8; 32]);
        ah_raw.extend_from_slice(&[0u8; 32]);
        ah_raw.extend_from_slice(&encode_compact(0));
        let mut head_data = encode_compact(ah_raw.len() as u64);
        head_data.extend_from_slice(&ah_raw);
        let mut leaf_node = Vec::new();
        leaf_node.push(0x40 | 63);
        leaf_node.push((key_nibbles.len() - 63) as u8);
        for pair in key_nibbles.chunks(2) {
            leaf_node.push((pair[0] << 4) | pair.get(1).copied().unwrap_or(0));
        }
        leaf_node.extend_from_slice(&encode_compact(head_data.len() as u64));
        leaf_node.extend_from_slice(&head_data);
        let state_root = blake2b_256(&leaf_node);

        let mut frnk = vec![1u8]; // non-forced ScheduledChange
        frnk.extend_from_slice(&encode_compact(1));
        frnk.extend_from_slice(&pk);
        frnk.extend_from_slice(&1u64.to_le_bytes());
        frnk.extend_from_slice(&50u32.to_le_bytes());
        let mut digest = encode_compact(1);
        digest.push(4u8);
        digest.extend_from_slice(b"FRNK");
        digest.extend_from_slice(&encode_compact(frnk.len() as u64));
        digest.extend_from_slice(&frnk);
        let mut hdr_raw = Vec::new();
        hdr_raw.extend_from_slice(&[0u8; 32]);
        hdr_raw.extend_from_slice(&encode_compact(100));
        hdr_raw.extend_from_slice(&state_root);
        hdr_raw.extend_from_slice(&[0u8; 32]);
        hdr_raw.extend_from_slice(&digest);
        let parsed = decode_substrate_header(&hdr_raw).unwrap();
        let mut msg = vec![1u8];
        msg.extend_from_slice(&parsed.header_hash);
        msg.extend_from_slice(&parsed.number.to_le_bytes());
        msg.extend_from_slice(&1u64.to_le_bytes());
        msg.extend_from_slice(&1u64.to_le_bytes());
        let sig: [u8; 64] = kp.sign(&msg).as_ref().try_into().unwrap();
        let just = GrandpaJustification {
            round: 1,
            target_hash: parsed.header_hash,
            target_number: parsed.number,
            precommits: vec![GrandpaSignedPrecommit {
                target_hash: parsed.header_hash,
                target_number: parsed.number,
                signature: sig,
                id: pk,
            }],
            votes_ancestries: vec![],
        };
        assert!(matches!(
            store.apply_verified_header(&parsed, &just, &[leaf_node], false),
            Err(PolkadotLcError::PendingAuthorityChangeExists)
        ));
    }

    #[test]
    fn rejects_duplicate_frnk_trailing_bytes_bad_auths_and_stale_budget_epoch() {
        fn encode_compact(n: u64) -> Vec<u8> {
            if n < 64 {
                vec![(n as u8) << 2]
            } else if n < (1 << 14) {
                (((n as u16) << 2) | 1).to_le_bytes().to_vec()
            } else if n < (1 << 30) {
                (((n as u32) << 2) | 2).to_le_bytes().to_vec()
            } else {
                let b = n.to_le_bytes();
                let mut len = 8usize;
                while len > 4 && b[len - 1] == 0 {
                    len -= 1;
                }
                let mut out = Vec::with_capacity(1 + len);
                out.push((((len - 4) as u8) << 2) | 3);
                out.extend_from_slice(&b[..len]);
                out
            }
        }
        // 1. Trailing bytes rejected by decode_authority_list and decode_grandpa_finality_proof
        let mut auths = Vec::new();
        auths.extend_from_slice(&encode_compact(1));
        auths.extend_from_slice(&[7u8; 32]);
        auths.extend_from_slice(&1u64.to_le_bytes());
        auths.push(0xff); // trailing byte
        assert!(decode_authority_list(&auths).is_err());

        // 2. Duplicate/zero-weight authority set rejected by validate_grandpa_authority_set
        assert!(validate_grandpa_authority_set(&[([1u8; 32], 10), ([1u8; 32], 5)]).is_err());
        assert!(validate_grandpa_authority_set(&[([1u8; 32], 0)]).is_err());
        assert!(validate_grandpa_authority_set(&[([1u8; 32], u64::MAX), ([2u8; 32], 1)]).is_ok());

        // 3. Malformed FRNK digest and duplicate FRNK digest fail closed (no silent skip)
        let mut bad_frnk_digest = Vec::new();
        bad_frnk_digest.extend_from_slice(&encode_compact(1));
        bad_frnk_digest.push(4u8);
        bad_frnk_digest.extend_from_slice(b"FRNK");
        let bad_frnk = vec![1u8, 1u8, 0xaa]; // truncated ScheduledChange
        bad_frnk_digest.extend_from_slice(&encode_compact(bad_frnk.len() as u64));
        bad_frnk_digest.extend_from_slice(&bad_frnk);
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&[0u8; 32]);
        hdr.extend_from_slice(&encode_compact(10));
        hdr.extend_from_slice(&[0u8; 32]);
        hdr.extend_from_slice(&[0u8; 32]);
        hdr.extend_from_slice(&bad_frnk_digest);
        assert!(decode_substrate_header(&hdr).is_err());

        let mut dup_frnk_digest = Vec::new();
        dup_frnk_digest.extend_from_slice(&encode_compact(2));
        for _ in 0..2 {
            dup_frnk_digest.push(4u8);
            dup_frnk_digest.extend_from_slice(b"FRNK");
            let mut frnk = vec![1u8];
            frnk.extend_from_slice(&encode_compact(1));
            frnk.extend_from_slice(&[2u8; 32]);
            frnk.extend_from_slice(&1u64.to_le_bytes());
            frnk.extend_from_slice(&5u32.to_le_bytes());
            dup_frnk_digest.extend_from_slice(&encode_compact(frnk.len() as u64));
            dup_frnk_digest.extend_from_slice(&frnk);
        }
        let mut hdr2 = Vec::new();
        hdr2.extend_from_slice(&[0u8; 32]);
        hdr2.extend_from_slice(&encode_compact(10));
        hdr2.extend_from_slice(&[0u8; 32]);
        hdr2.extend_from_slice(&[0u8; 32]);
        hdr2.extend_from_slice(&dup_frnk_digest);
        assert!(decode_substrate_header(&hdr2).is_err());

        // 4. Stale budget epoch (< current_budget_epoch) MUST return 0 without resetting spend
        let mut store = PolkadotLightClientStore::default();
        store.policy.community_pool_spend_enabled = true;
        store.policy.community_pool_balance_uum = 10_000_000;
        store.policy.epoch_budget_uum = 1_000_000;
        store.policy.packet_bounty_uum = 100;
        store.policy.header_bounty_uum = 100;
        store.current_budget_epoch = 5;
        store.epoch_spent_uum = 500;
        assert_eq!(store.maybe_pay_packet_bounty(4), 0);
        assert_eq!(store.maybe_pay_header_bounty(4, 1_000), 0);
        assert_eq!(store.current_budget_epoch, 5);
        assert_eq!(store.epoch_spent_uum, 500);
    }
}
