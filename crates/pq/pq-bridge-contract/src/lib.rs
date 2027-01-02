//! Shared `#![no_std]` bridge vault state machine and stateless bytes-in/bytes-out ABI
//! wrapping [`penumbra_pq_bridge_verifier`] for **Arbitrum Stylus (WASM)** and
//! **Polkadot Asset Hub (PolkaVM / `pallet-revive`)**.
//!
//! Security model (zero custody committee):
//! - Outbound packets (`ibcv2/packets/<chain_id>/<seq>`) are authenticated solely by `> 2/3`
//!   stake-weighted PQ Simplex finality + QMDB BLAKE3 MMR inclusion proofs.
//! - Epoch validator-set rotations (`consensus/epochs/<epoch + 1>`) are chained directly from
//!   the **current** finalized PQ Simplex validator set + QMDB inclusion proof of the next epoch's
//!   `Vec<ValidatorEntry>`. No external `custody_operators` committee or threshold key exists.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::vec::Vec;

use ligerito_wots::consensus::{
    verify_finalize_fast, verify_notarize_batch, EpochRegistration, FinalizeFastVote,
    NotarizeVote,
};
use penumbra_pq_bridge_verifier::{
    blake3_hash, verify_bridge_packet_against_app_root, verify_bridge_packet_bytes,
    verify_qmdb_inclusion, BridgePacketProof, Hash32, QmdbInclusionProof, SimplexHeader,
    ValidatorEntry, VerifyError,
};
use serde::{Deserialize, Serialize};

/// Prefix for canonical Penumbra outbound IBC v2 packet keys.
const IBCV2_PACKET_PREFIX: &str = "ibcv2/packets/";

/// Prefix for canonical Penumbra PQ Simplex epoch validator-set keys in QMDB.
const EPOCH_VALIDATOR_SET_PREFIX: &str = "consensus/epochs/";

/// Errors returned by [`BridgeVaultState`] transitions and ABI entrypoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContractError {
    Paused,
    ChainIdMismatch,
    InvalidPacketKey,
    AlreadyProcessed,
    InvalidEpoch,
    InvalidEpochKey,
    EmptyValidatorSet,
    Verifier(VerifyError),
    CodecError,
}

impl From<VerifyError> for ContractError {
    fn from(err: VerifyError) -> Self {
        Self::Verifier(err)
    }
}

impl core::fmt::Display for ContractError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Paused => f.write_str("bridge vault is paused"),
            Self::ChainIdMismatch => f.write_str("packet target chain_id does not match vault"),
            Self::InvalidPacketKey => f.write_str("malformed ibcv2/packets/<chain>/<seq> key"),
            Self::AlreadyProcessed => f.write_str("outbound packet already settled"),
            Self::InvalidEpoch => f.write_str("epoch rotation must advance by exactly 1"),
            Self::InvalidEpochKey => f.write_str("malformed consensus/epochs/<epoch> key"),
            Self::EmptyValidatorSet => f.write_str("new validator set is empty or has zero stake"),
            Self::Verifier(e) => core::fmt::Display::fmt(e, f),
            Self::CodecError => f.write_str("postcard encoding/decoding failed"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ContractError {}

/// Persistent contract state stored in Stylus / PolkaVM contract storage.
///
/// Pure PQ light-client state: zero custody operators, zero threshold keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeVaultState {
    pub chain_id: u64,
    pub chain_id_hash: [u8; 32],
    pub epoch: u64,
    pub validators: Vec<ValidatorEntry>,
    pub processed_packets: BTreeSet<Hash32>,
    pub paused: bool,
}

/// Verified outbound packet returned upon successful settlement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettledPacket {
    pub chain_id: u64,
    pub sequence: u64,
    pub height: u64,
    pub packet_id: Hash32,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

/// Parse `ibcv2/packets/<chain_id>/<seq>` strictly in `#![no_std]`.
pub fn parse_packet_key(key: &[u8]) -> Result<(u64, u64), ContractError> {
    let s = core::str::from_utf8(key).map_err(|_| ContractError::InvalidPacketKey)?;
    let rest = s
        .strip_prefix(IBCV2_PACKET_PREFIX)
        .ok_or(ContractError::InvalidPacketKey)?;
    let (chain_str, seq_str) = rest.split_once('/').ok_or(ContractError::InvalidPacketKey)?;
    if chain_str.is_empty() || seq_str.is_empty() || seq_str.contains('/') {
        return Err(ContractError::InvalidPacketKey);
    }
    let chain_id = chain_str
        .parse::<u64>()
        .map_err(|_| ContractError::InvalidPacketKey)?;
    let sequence = seq_str
        .parse::<u64>()
        .map_err(|_| ContractError::InvalidPacketKey)?;
    if !chain_id.to_string_check(chain_str) || !sequence.to_string_check(seq_str) {
        return Err(ContractError::InvalidPacketKey);
    }
    Ok((chain_id, sequence))
}

/// Canonical QMDB key storing the serialized `Vec<ValidatorEntry>` for `epoch`.
pub fn epoch_validator_set_key(epoch: u64) -> Vec<u8> {
    format!("{EPOCH_VALIDATOR_SET_PREFIX}{epoch}").into_bytes()
}

/// Parse `consensus/epochs/<epoch>` strictly in `#![no_std]`.
pub fn parse_epoch_key(key: &[u8]) -> Result<u64, ContractError> {
    let s = core::str::from_utf8(key).map_err(|_| ContractError::InvalidEpochKey)?;
    let epoch_str = s
        .strip_prefix(EPOCH_VALIDATOR_SET_PREFIX)
        .ok_or(ContractError::InvalidEpochKey)?;
    if epoch_str.is_empty() || epoch_str.contains('/') {
        return Err(ContractError::InvalidEpochKey);
    }
    let epoch = epoch_str
        .parse::<u64>()
        .map_err(|_| ContractError::InvalidEpochKey)?;
    // Reject non-canonical leading zeroes such as "02".
    if epoch.to_string_check(epoch_str) {
        Ok(epoch)
    } else {
        Err(ContractError::InvalidEpochKey)
    }
}

trait CanonicalU64 {
    fn to_string_check(self, raw: &str) -> bool;
}

impl CanonicalU64 for u64 {
    #[inline]
    fn to_string_check(self, raw: &str) -> bool {
        let mut buf = [0u8; 20];
        let mut n = self;
        let mut pos = buf.len();
        if n == 0 {
            return raw == "0";
        }
        while n > 0 {
            pos -= 1;
            buf[pos] = b'0' + (n % 10) as u8;
            n /= 10;
        }
        raw.as_bytes() == &buf[pos..]
    }
}

/// Compute the strict per-sequence replay-protection ID (`chain_id`, `sequence`).
///
/// Keying strictly on `(chain_id, sequence)` guarantees at most ONE settlement per
/// sequence even if an upstream packet value were ever modified.
pub fn packet_replay_id(chain_id: u64, sequence: u64) -> Hash32 {
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&chain_id.to_le_bytes());
    buf[8..16].copy_from_slice(&sequence.to_le_bytes());
    blake3_hash(b"penumbra2-bridge-seq-v1", &buf)
}

/// Deserialize a postcard value while rejecting any trailing unconsumed bytes.
pub fn postcard_from_bytes_exact<'a, T: Deserialize<'a>>(
    bytes: &'a [u8],
) -> Result<T, postcard::Error> {
    let (val, rest) = postcard::take_from_bytes(bytes)?;
    if !rest.is_empty() {
        return Err(postcard::Error::DeserializeBadEncoding);
    }
    Ok(val)
}

fn validate_next_validators(value: &[u8]) -> Result<Vec<ValidatorEntry>, ContractError> {
    let new_validators: Vec<ValidatorEntry> =
        postcard_from_bytes_exact(value).map_err(|_| ContractError::CodecError)?;
    if new_validators.is_empty() {
        return Err(ContractError::EmptyValidatorSet);
    }
    let mut seen_ids: BTreeSet<[u8; 16]> = BTreeSet::new();
    let mut total_stake: u128 = 0;
    for v in &new_validators {
        if v.voting_power == 0 {
            return Err(ContractError::EmptyValidatorSet);
        }
        if !seen_ids.insert(v.validator_id) {
            return Err(ContractError::Verifier(VerifyError::DuplicateSigner));
        }
        total_stake = total_stake
            .checked_add(v.voting_power as u128)
            .ok_or(ContractError::EmptyValidatorSet)?;
    }
    if total_stake == 0 {
        return Err(ContractError::EmptyValidatorSet);
    }
    Ok(new_validators)
}

impl BridgeVaultState {
    /// Verify a `BridgePacketProof`, check chain ID and replay protection, and record settlement.
    pub fn settle_outbound_packet(&mut self, payload: &[u8]) -> Result<SettledPacket, ContractError> {
        if self.paused {
            return Err(ContractError::Paused);
        }
        let (header, key, value) =
            verify_bridge_packet_bytes(payload, &self.validators, &self.chain_id_hash)?;
        let (chain_id, sequence) = parse_packet_key(&key)?;
        if chain_id != self.chain_id {
            return Err(ContractError::ChainIdMismatch);
        }
        let packet_id = packet_replay_id(chain_id, sequence);
        if !self.processed_packets.insert(packet_id) {
            return Err(ContractError::AlreadyProcessed);
        }
        Ok(SettledPacket {
            chain_id,
            sequence,
            height: header.height,
            packet_id,
            key,
            value,
        })
    }

    fn apply_verified_epoch_rotation(
        &mut self,
        key: &[u8],
        value: &[u8],
        expected_epoch: u64,
    ) -> Result<u64, ContractError> {
        let new_epoch = parse_epoch_key(key)?;
        if new_epoch != expected_epoch {
            return Err(ContractError::InvalidEpoch);
        }
        let new_validators = validate_next_validators(value)?;
        self.epoch = new_epoch;
        self.validators = new_validators;
        Ok(self.epoch)
    }

    /// Rotate the validator set to `epoch + 1` using a chained PQ Simplex finality + QMDB
    /// inclusion proof for `consensus/epochs/<epoch + 1>` authenticated by the current validators.
    pub fn rotate_validator_set(
        &mut self,
        packet: &BridgePacketProof,
    ) -> Result<u64, ContractError> {
        if self.paused {
            return Err(ContractError::Paused);
        }
        let expected_epoch = self
            .epoch
            .checked_add(1)
            .ok_or(ContractError::InvalidEpoch)?;
        let (_header, key, value) = verify_bridge_packet_against_app_root(
            packet,
            &self.validators,
            &self.chain_id_hash,
        )?;
        self.apply_verified_epoch_rotation(&key, &value, expected_epoch)
    }

    /// Bytes-oriented entrypoint for chained PQ light-client epoch rotation.
    pub fn rotate_validator_set_bytes(&mut self, payload: &[u8]) -> Result<u64, ContractError> {
        if self.paused {
            return Err(ContractError::Paused);
        }
        let expected_epoch = self
            .epoch
            .checked_add(1)
            .ok_or(ContractError::InvalidEpoch)?;
        let (_header, key, value) =
            verify_bridge_packet_bytes(payload, &self.validators, &self.chain_id_hash)?;
        self.apply_verified_epoch_rotation(&key, &value, expected_epoch)
    }
}

/// Stateless bytes-in / bytes-out ABI entrypoint for settling an outbound packet
/// (Arbitrum Stylus WASM / Polkadot Asset Hub PolkaVM).
pub fn call_settle_packet_bytes(
    state_bytes: &[u8],
    payload: &[u8],
) -> Result<(Vec<u8>, SettledPacket), ContractError> {
    let mut state: BridgeVaultState =
        postcard_from_bytes_exact(state_bytes).map_err(|_| ContractError::CodecError)?;
    let settled = state.settle_outbound_packet(payload)?;
    let next_state = postcard::to_allocvec(&state).map_err(|_| ContractError::CodecError)?;
    Ok((next_state, settled))
}

/// One chunk of validator votes submitted during multi-tx chunked header finalization
/// (enables 100+ validator sets to settle across N PolkaVM / Stylus calls within block gas caps).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoteChunk {
    pub header: SimplexHeader,
    pub notarizations: Vec<(u32, Vec<u8>)>,
    pub finalizations: Vec<(u32, Vec<u8>)>,
}

/// Persistent per-header quorum accumulator for multi-tx chunked finality verification.
///
/// Bound strictly to `epoch` so votes from epoch `E` can never be mixed with epoch `E + 1`
/// validator sets, nor can a finalized header from an old epoch settle packets or rotate epochs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingHeaderAcc {
    pub epoch: u64,
    pub header: SimplexHeader,
    pub seen_not: BTreeSet<u32>,
    pub not_power: u128,
    pub seen_fin: BTreeSet<u32>,
    pub fin_power: u128,
    pub finalized: bool,
}

/// QMDB MMR inclusion proof arguments paired with an already-finalized header (`0x06` / `0x07`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QmdbPacketArgs {
    pub qmdb_proof: QmdbInclusionProof,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

/// Verify an outbound packet WITHOUT mutating `state.processed_packets` (for O(1) per-slot
/// replay tracking in PolkaVM / Stylus contract storage), returning the verified `app_state_root`
/// (`qmdb_root`) in a single decode pass.
pub fn verify_packet_stateless_with_root(
    state: &BridgeVaultState,
    payload: &[u8],
) -> Result<(SettledPacket, Hash32), ContractError> {
    if state.paused {
        return Err(ContractError::Paused);
    }
    let (header, key, value) =
        verify_bridge_packet_bytes(payload, &state.validators, &state.chain_id_hash)?;
    let (chain_id, sequence) = parse_packet_key(&key)?;
    if chain_id != state.chain_id {
        return Err(ContractError::ChainIdMismatch);
    }
    let packet_id = packet_replay_id(chain_id, sequence);
    let root = header.app_state_root;
    Ok((
        SettledPacket {
            chain_id,
            sequence,
            height: header.height,
            packet_id,
            key,
            value,
        },
        root,
    ))
}

/// Verify an outbound packet WITHOUT mutating `state.processed_packets` (for O(1) per-slot
/// replay tracking in PolkaVM / Stylus contract storage).
pub fn verify_packet_stateless(
    state: &BridgeVaultState,
    payload: &[u8],
) -> Result<SettledPacket, ContractError> {
    verify_packet_stateless_with_root(state, payload).map(|(settled, _)| settled)
}

/// Verify a single [`VoteChunk`] and merge its stake weight into `acc` (rejecting duplicates
/// across chunks, epoch mismatches, header mismatches, out-of-range views, and invalid WOTS+C /
/// finalize proofs).
pub fn verify_and_accumulate_chunk(
    acc: Option<PendingHeaderAcc>,
    chunk: &VoteChunk,
    epoch: u64,
    validators: &[ValidatorEntry],
    chain_id_hash: &[u8; 32],
) -> Result<PendingHeaderAcc, ContractError> {
    if validators.is_empty() {
        return Err(ContractError::Verifier(VerifyError::EmptyValidatorSet));
    }
    let mut seen_ids: BTreeSet<[u8; 16]> = BTreeSet::new();
    let mut total_power: u128 = 0;
    for v in validators {
        if !seen_ids.insert(v.validator_id) {
            return Err(ContractError::Verifier(VerifyError::DuplicateSigner));
        }
        total_power = total_power
            .checked_add(v.voting_power as u128)
            .ok_or(ContractError::Verifier(VerifyError::InsufficientQuorum))?;
    }
    if total_power == 0 {
        return Err(ContractError::Verifier(VerifyError::EmptyValidatorSet));
    }
    let quorum_power: u128 = (total_power * 2) / 3 + 1;

    let mut state = match acc {
        Some(existing) => {
            if existing.epoch != epoch {
                return Err(ContractError::InvalidEpoch);
            }
            if existing.header != chunk.header {
                return Err(ContractError::Verifier(VerifyError::RootMismatch));
            }
            existing
        }
        None => PendingHeaderAcc {
            epoch,
            header: chunk.header.clone(),
            seen_not: BTreeSet::new(),
            not_power: 0,
            seen_fin: BTreeSet::new(),
            fin_power: 0,
            finalized: false,
        },
    };

    let view = state.header.view;
    if view >= (1u64 << 62) {
        return Err(ContractError::Verifier(VerifyError::ViewOutOfEpoch));
    }
    let regs: Vec<EpochRegistration> = validators.iter().map(|v| v.registration()).collect();

    if !chunk.notarizations.is_empty() {
        if chunk.notarizations.len() > validators.len() {
            return Err(ContractError::Verifier(VerifyError::ValidatorOutOfBounds));
        }
        let mut parsed_not: Vec<(usize, NotarizeVote)> =
            Vec::with_capacity(chunk.notarizations.len());
        for (idx_u32, raw) in &chunk.notarizations {
            let idx = *idx_u32 as usize;
            if idx >= validators.len() {
                return Err(ContractError::Verifier(VerifyError::ValidatorOutOfBounds));
            }
            if !state.seen_not.insert(*idx_u32) {
                return Err(ContractError::Verifier(VerifyError::DuplicateSigner));
            }
            let reg = &regs[idx];
            if !reg.contains(view) {
                return Err(ContractError::Verifier(VerifyError::ViewOutOfEpoch));
            }
            let vote = NotarizeVote::from_bytes(raw, reg.path_len())
                .ok_or(ContractError::Verifier(VerifyError::InvalidVoteBytes))?;
            parsed_not.push((idx, vote));
        }
        let digest = state.header.digest_for_chain(chain_id_hash)?;
        let items: Vec<(&EpochRegistration, &NotarizeVote)> = parsed_not
            .iter()
            .map(|(idx, vote)| (&regs[*idx], vote))
            .collect();
        if !verify_notarize_batch(view, &digest, &items) {
            return Err(ContractError::Verifier(
                VerifyError::InvalidNotarizeSignature,
            ));
        }
        for (idx, _) in &parsed_not {
            state.not_power = state
                .not_power
                .checked_add(validators[*idx].voting_power as u128)
                .ok_or(ContractError::Verifier(VerifyError::InsufficientQuorum))?;
        }
    }

    if !chunk.finalizations.is_empty() {
        if chunk.finalizations.len() > validators.len() {
            return Err(ContractError::Verifier(VerifyError::ValidatorOutOfBounds));
        }
        for (idx_u32, raw) in &chunk.finalizations {
            let idx = *idx_u32 as usize;
            if idx >= validators.len() {
                return Err(ContractError::Verifier(VerifyError::ValidatorOutOfBounds));
            }
            if !state.seen_fin.insert(*idx_u32) {
                return Err(ContractError::Verifier(VerifyError::DuplicateSigner));
            }
            let reg = &regs[idx];
            if !reg.contains(view) {
                return Err(ContractError::Verifier(VerifyError::ViewOutOfEpoch));
            }
            let fvote = FinalizeFastVote::from_bytes(raw, reg.path_len())
                .ok_or(ContractError::Verifier(VerifyError::InvalidVoteBytes))?;
            if !verify_finalize_fast(reg, view, &fvote) {
                return Err(ContractError::Verifier(
                    VerifyError::InvalidFinalizeSignature,
                ));
            }
            state.fin_power = state
                .fin_power
                .checked_add(validators[idx].voting_power as u128)
                .ok_or(ContractError::Verifier(VerifyError::InsufficientQuorum))?;
        }
    }

    state.finalized = state.not_power >= quorum_power && state.fin_power >= quorum_power;
    Ok(state)
}

/// Settle an outbound packet against an already-finalized [`PendingHeaderAcc`] (caller enforces
/// O(1) per-slot replay protection using `SettledPacket.packet_id`).
pub fn settle_from_finalized_header(
    state: &BridgeVaultState,
    acc: &PendingHeaderAcc,
    args: &QmdbPacketArgs,
) -> Result<SettledPacket, ContractError> {
    if state.paused {
        return Err(ContractError::Paused);
    }
    if acc.epoch != state.epoch {
        return Err(ContractError::InvalidEpoch);
    }
    if !acc.finalized {
        return Err(ContractError::Verifier(VerifyError::InsufficientQuorum));
    }
    verify_qmdb_inclusion(
        &acc.header.app_state_root,
        &args.key,
        &args.value,
        &args.qmdb_proof,
    )?;
    let (chain_id, sequence) = parse_packet_key(&args.key)?;
    if chain_id != state.chain_id {
        return Err(ContractError::ChainIdMismatch);
    }
    let packet_id = packet_replay_id(chain_id, sequence);
    Ok(SettledPacket {
        chain_id,
        sequence,
        height: acc.header.height,
        packet_id,
        key: args.key.clone(),
        value: args.value.clone(),
    })
}

/// Rotate the validator set to `state.epoch + 1` using an already-finalized [`PendingHeaderAcc`]
/// and a QMDB inclusion proof for `consensus/epochs/<epoch + 1>`.
pub fn rotate_from_finalized_header(
    state: &mut BridgeVaultState,
    acc: &PendingHeaderAcc,
    args: &QmdbPacketArgs,
) -> Result<u64, ContractError> {
    if state.paused {
        return Err(ContractError::Paused);
    }
    if acc.epoch != state.epoch {
        return Err(ContractError::InvalidEpoch);
    }
    if !acc.finalized {
        return Err(ContractError::Verifier(VerifyError::InsufficientQuorum));
    }
    let expected_epoch = state
        .epoch
        .checked_add(1)
        .ok_or(ContractError::InvalidEpoch)?;
    verify_qmdb_inclusion(
        &acc.header.app_state_root,
        &args.key,
        &args.value,
        &args.qmdb_proof,
    )?;
    state.apply_verified_epoch_rotation(&args.key, &args.value, expected_epoch)
}

/// Stateless bytes-in / bytes-out ABI entrypoint for rotating the epoch validator set
/// via chained PQ Simplex finality + QMDB proof (Arbitrum Stylus WASM / Polkadot Asset Hub PolkaVM).
pub fn call_rotate_epoch_bytes(
    state_bytes: &[u8],
    rotation_bytes: &[u8],
) -> Result<(Vec<u8>, u64), ContractError> {
    let mut state: BridgeVaultState =
        postcard_from_bytes_exact(state_bytes).map_err(|_| ContractError::CodecError)?;
    let new_epoch = state.rotate_validator_set_bytes(rotation_bytes)?;
    let next_state = postcard::to_allocvec(&state).map_err(|_| ContractError::CodecError)?;
    Ok((next_state, new_epoch))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_next_validators_rejects_duplicate_validator_id() {
        let v = ValidatorEntry {
            validator_id: [0x42u8; 16],
            base_view: 0,
            upper_depth: 4,
            epoch_root: [0x11u8; 16],
            voting_power: 100,
        };
        let bytes = postcard::to_allocvec(&alloc::vec![v, v]).unwrap();
        assert_eq!(
            validate_next_validators(&bytes),
            Err(ContractError::Verifier(VerifyError::DuplicateSigner))
        );
    }

    #[test]
    fn p4_r3_19_verify_and_accumulate_chunk_rejects_duplicate_validator_id() {
        let v = ValidatorEntry {
            validator_id: [0x42u8; 16],
            base_view: 0,
            upper_depth: 4,
            epoch_root: [0x11u8; 16],
            voting_power: 100,
        };
        let chunk = VoteChunk {
            header: SimplexHeader {
                height: 1,
                view: 0,
                parent_hash: [0u8; 32],
                app_state_root: [0u8; 32],
                zoda_root: [0u8; 32],
                da_payload_bytes: 0,
                tx_count: 0,
            },
            notarizations: alloc::vec![],
            finalizations: alloc::vec![],
        };
        assert_eq!(
            verify_and_accumulate_chunk(None, &chunk, 0, &[v, v], &[0xAA; 32]),
            Err(ContractError::Verifier(VerifyError::DuplicateSigner))
        );
    }
}
