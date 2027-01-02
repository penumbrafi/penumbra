//! Offline L2 Light Clients anchored to the Ethereum Sepolia L1 Beacon Light Client:
//!
//! 1. **Base Sepolia (`84532`, OP Stack Fault Proofs):**
//!    - Verifies `AnchorStateRegistry.anchorGame` (slot 2) OR a resolved `DisputeGameFactory`
//!      game (`_disputeGames[game_index]` at slot 104, `status == 2 DEFENDER_WINS`) via EIP-1186
//!      account+storage proofs against a verified Sepolia L1 `state_root`.
//!    - Verifies the CWIA clone bytecode against `account.code_hash`, extracts `(rootClaim, l2BlockNumber)`,
//!      and checks `keccak256(0x00*32 || l2_state_root || withdrawal_storage_root || l2_block_hash) == rootClaim`.
//!    - Verifies deposits via either `depositCommitments[nonce]` EIP-1186 storage proof against
//!      `l2_state_root` OR receipt MPT proof against `l2_receipts_root`.
//!
//! 2. **Arbitrum Sepolia (`421614`, BoLD):**
//!    - Verifies an `AssertionConfirmed(bytes32 indexed assertionHash, bytes32 blockHash, bytes32 sendRoot)`
//!      event emitted by `ARB_SEPOLIA_ROLLUP_CORE` inside a finalized Sepolia L1 receipt MPT proof
//!      (optionally linked by a short descending `parent_hash` L1 header chain to a verified Sepolia L1 block).
//!    - Verifies the Arbitrum L2 execution header RLP matches `blockHash`, caching `(l2_state_root, l2_receipts_root, send_root)`.
//!    - Verifies deposits via **either** an Arbitrum Outbox binary Keccak Merkle proof against `send_root`
//!      (requiring zero archive RPC!) **or** EIP-1186 `depositCommitments[nonce]` storage proof / receipt MPT proof.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::eth_light_client::EthRelayerPolicy;
use crate::eth_mpt::{
    decode_eip1186_storage_word, decode_rlp, keccak256, verify_account_storage_proof,
    verify_and_decode_execution_header, verify_mpt_proof, EthMptError,
};

pub const BASE_SEPOLIA_CHAIN_ID: u64 = 84_532;
pub const ARB_SEPOLIA_CHAIN_ID: u64 = 421_614;

/// Verified live on Sepolia (2026-12-25): `AnchorStateRegistry` v3.7.0 proxy for Base Sepolia.
pub const BASE_SEPOLIA_ANCHOR_STATE_REGISTRY: [u8; 20] = [
    0x2f, 0xf5, 0xcc, 0x82, 0xdb, 0xf3, 0x33, 0xea, 0x30, 0xd8,
    0xee, 0x46, 0x21, 0x78, 0xab, 0x17, 0x07, 0x31, 0x53, 0x55,
];
pub const BASE_ASR_ANCHOR_GAME_SLOT: u64 = 2;

/// Verified live on Sepolia (2026-12-25): `DisputeGameFactory` proxy for Base Sepolia.
pub const BASE_SEPOLIA_DISPUTE_GAME_FACTORY: [u8; 20] = [
    0xd6, 0xe6, 0xdb, 0xf4, 0xf7, 0xea, 0x0a, 0xc4, 0x12, 0xfd,
    0x8b, 0x65, 0xed, 0x29, 0x7e, 0x64, 0xbb, 0x7a, 0x06, 0xe1,
];
/// Verified live: `DGF._disputeGames` dynamic array length `0x81f7` (= 33271) lives at slot 104.
pub const BASE_DGF_DISPUTE_GAMES_SLOT: u64 = 104;
/// OP Stack CWIA clone `FaultDisputeGame` immutable args byte offsets (verified live on `0xd53c5578...`).
pub const BASE_GAME_CODE_ROOT_CLAIM_OFF: usize = 118;
pub const BASE_GAME_CODE_L2_BLOCK_OFF: usize = 182;

/// Verified live on Sepolia (2026-12-25): Arbitrum Sepolia BoLD `RollupCore` proxy.
pub const ARB_SEPOLIA_ROLLUP_CORE: [u8; 20] = [
    0x04, 0x2b, 0x2e, 0x6c, 0x5e, 0x99, 0xd4, 0xc5, 0x21, 0xbd,
    0x49, 0xbe, 0xed, 0x5e, 0x99, 0x65, 0x1d, 0x9b, 0x0c, 0xf4,
];
/// Verified live on Sepolia (2026-12-25):
/// `AssertionConfirmed(bytes32 indexed assertionHash, bytes32 blockHash, bytes32 sendRoot)`.
pub const ARB_ASSERTION_CONFIRMED_TOPIC0: [u8; 32] = [
    0xfc, 0x42, 0x82, 0x9b, 0x29, 0xc2, 0x59, 0xa7, 0x37, 0x0a, 0xb5, 0x6c, 0x8f, 0x69, 0xfc, 0xe2,
    0x3b, 0x5f, 0x35, 0x1a, 0x9c, 0xe1, 0x51, 0xda, 0x45, 0x32, 0x81, 0x99, 0x3e, 0xc0, 0x09, 0x0c,
];

pub const MAX_CACHED_L2_HEADERS: usize = 512;
pub const MAX_L1_ANCESTOR_DEPTH: usize = 128;

#[derive(Debug, Error)]
pub enum L2LcError {
    #[error("RLP/MPT error: {0}")]
    Mpt(#[from] EthMptError),
    #[error("unknown verified Sepolia L1 block #{0}")]
    UnknownL1Block(u64),
    #[error("L1 ancestor link mismatch at index {0}")]
    L1AncestorMismatch(usize),
    #[error("L1 ancestor chain too deep ({0} > {MAX_L1_ANCESTOR_DEPTH})")]
    L1AncestorTooDeep(usize),
    #[error("missing anchor/game storage slot proof value")]
    MissingAnchorSlot,
    #[error("game proxy not found or invalid account RLP")]
    MissingGameAccount,
    #[error("game bytecode hash does not match account code_hash")]
    GameCodeHashMismatch,
    #[error("game bytecode too short for CWIA immutable args ({0} bytes)")]
    GameCodeTooShort(usize),
    #[error("dispute game is not resolved DEFENDER_WINS (status={0}, expected 2)")]
    GameNotDefenderWins(u8),
    #[error("L2 block number mismatch: header={got}, anchor={expected}")]
    L2BlockNumberMismatch { got: u64, expected: u64 },
    #[error("Base OP Stack outputRoot mismatch")]
    OutputRootMismatch,
    #[error("Arbitrum AssertionConfirmed event not found in L1 receipt")]
    MissingAssertionConfirmedLog,
    #[error("Arbitrum Outbox Merkle proof invalid")]
    InvalidOutboxProof,
    #[error("Arbitrum Outbox message l2Sender mismatch")]
    OutboxSenderMismatch,
    #[error("Arbitrum Outbox message payload malformed: {0}")]
    MalformedOutboxPayload(String),
    #[error("L2 block #{0} not yet verified")]
    UnknownL2Block(u64),
    #[error("non-advancing L2 update: block #{got} <= finalized #{current}")]
    NonAdvancingUpdate { got: u64, current: u64 },
    #[error("I/O error: {0}")]
    Io(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedBaseHeader {
    pub l2_block_number: u64,
    pub l2_block_hash: [u8; 32],
    pub l2_state_root: [u8; 32],
    pub l2_receipts_root: [u8; 32],
    pub output_root: [u8; 32],
    pub l1_block_number: u64,
    pub game_proxy: [u8; 20],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedArbHeader {
    pub l2_block_number: u64,
    pub l2_block_hash: [u8; 32],
    pub l2_state_root: [u8; 32],
    pub l2_receipts_root: [u8; 32],
    pub send_root: [u8; 32],
    pub assertion_hash: [u8; 32],
    pub l1_block_number: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum BaseAnchorSource {
    /// Proves `AnchorStateRegistry.anchorGame` (slot 2).
    AnchorStateRegistry {
        asr_account_proof: Vec<Vec<u8>>,
        asr_slot2_proof: Vec<Vec<u8>>,
    },
    /// Proves a resolved `DisputeGameFactory._disputeGames[game_index]` with `status == 2`.
    DisputeGameFactory {
        game_index: u64,
        dgf_account_proof: Vec<Vec<u8>>,
        dgf_slot_proof: Vec<Vec<u8>>,
        game_status_proof: Vec<Vec<u8>>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BaseL2Update {
    pub l1_block_number: u64,
    pub source: BaseAnchorSource,
    pub game_account_proof: Vec<Vec<u8>>,
    pub game_code: Vec<u8>,
    pub l2_header_rlp: Vec<u8>,
    pub withdrawal_storage_root: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArbL2Update {
    /// L1 block containing the `AssertionConfirmed` receipt.
    pub l1_block_number: u64,
    /// Optional already-verified Sepolia L1 block to walk backwards from via `parent_hash`.
    pub l1_anchor_block_number: Option<u64>,
    /// Descending RLP-encoded L1 headers `[anchor, anchor-1, ..., l1_block_number]`.
    pub l1_ancestor_headers_rlp: Vec<Vec<u8>>,
    pub l1_tx_index: u64,
    pub l1_receipt_proof: Vec<Vec<u8>>,
    pub l2_header_rlp: Vec<u8>,
}

/// Extract `codeHash` (field 3) from an EIP-1186 account MPT proof against `state_root`.
fn verify_account_code_hash(
    state_root: [u8; 32],
    address: [u8; 20],
    account_proof: &[Vec<u8>],
) -> Result<[u8; 32], L2LcError> {
    let addr_key = keccak256(&address);
    let Some(acct_rlp) = verify_mpt_proof(state_root, &addr_key, account_proof)? else {
        return Err(L2LcError::MissingGameAccount);
    };
    let item = decode_rlp(&acct_rlp)?;
    let fields = item.as_list()?;
    if fields.len() != 4 {
        return Err(L2LcError::MissingGameAccount);
    }
    let ch = fields[3].as_bytes()?;
    ch.try_into().map_err(|_| L2LcError::MissingGameAccount)
}

/// Compute OP Stack v0 outputRoot: `keccak256(0x00*32 || stateRoot || withdrawalStorageRoot || blockHash)`.
pub fn compute_op_output_root(
    l2_state_root: [u8; 32],
    withdrawal_storage_root: [u8; 32],
    l2_block_hash: [u8; 32],
) -> [u8; 32] {
    let mut preimage = [0u8; 128];
    preimage[32..64].copy_from_slice(&l2_state_root);
    preimage[64..96].copy_from_slice(&withdrawal_storage_root);
    preimage[96..128].copy_from_slice(&l2_block_hash);
    keccak256(&preimage)
}

/// Compute Solidity dynamic array element slot `keccak256(abi.encode(array_slot)) + index`.
pub fn dynamic_array_element_slot(array_slot: u64, index: u64) -> [u8; 32] {
    let mut slot_bytes = [0u8; 32];
    slot_bytes[24..32].copy_from_slice(&array_slot.to_be_bytes());
    let base = keccak256(&slot_bytes);
    // Add `index` to 256-bit big-endian `base`.
    let mut out = base;
    let mut carry = index as u128;
    for i in (0..32).rev() {
        let sum = (out[i] as u128) + (carry & 0xff);
        out[i] = (sum & 0xff) as u8;
        carry = (carry >> 8) + (sum >> 8);
        if carry == 0 {
            break;
        }
    }
    out
}

/// Extract `(rootClaim, l2BlockNumber)` from an OP Stack CWIA `FaultDisputeGame` clone bytecode.
pub fn parse_base_game_cwia(code: &[u8]) -> Result<([u8; 32], u64), L2LcError> {
    if code.len() < BASE_GAME_CODE_L2_BLOCK_OFF + 32 {
        return Err(L2LcError::GameCodeTooShort(code.len()));
    }
    let mut root_claim = [0u8; 32];
    root_claim.copy_from_slice(&code[BASE_GAME_CODE_ROOT_CLAIM_OFF..BASE_GAME_CODE_ROOT_CLAIM_OFF + 32]);
    let blk_word = &code[BASE_GAME_CODE_L2_BLOCK_OFF..BASE_GAME_CODE_L2_BLOCK_OFF + 32];
    if blk_word[..24].iter().any(|&b| b != 0) {
        return Err(L2LcError::GameCodeTooShort(code.len()));
    }
    let mut num_buf = [0u8; 8];
    num_buf.copy_from_slice(&blk_word[24..32]);
    Ok((root_claim, u64::from_be_bytes(num_buf)))
}

/// Base Sepolia OP Stack `DISPUTE_GAME_FINALITY_DELAY_SECONDS` airgap before accepting
/// resolved `FaultDisputeGame` entries from `DisputeGameFactory`.
pub const BASE_SEPOLIA_DGF_FINALITY_DELAY_SECS: u64 = 12;

/// Verify a Base Sepolia OP Stack update purely offline against a verified Sepolia L1 `state_root`.
#[deprecated(
    note = "passes (0, 0) for L1 timestamp and DGF finality delay; use verify_base_l2_update_with_l1_timestamp instead"
)]
pub fn verify_base_l2_update(
    l1_state_root: [u8; 32],
    update: &BaseL2Update,
    asr_address: [u8; 20],
    dgf_address: [u8; 20],
) -> Result<VerifiedBaseHeader, L2LcError> {
    verify_base_l2_update_with_l1_timestamp(
        l1_state_root,
        0,
        0,
        update,
        asr_address,
        dgf_address,
    )
}

/// Verify a Base OP Stack update against a verified L1 `state_root` and `l1_timestamp`,
/// enforcing `l1_timestamp >= resolved_at + min_dgf_finality_delay_secs` for DGF-sourced games.
pub fn verify_base_l2_update_with_l1_timestamp(
    l1_state_root: [u8; 32],
    l1_timestamp: u64,
    min_dgf_finality_delay_secs: u64,
    update: &BaseL2Update,
    asr_address: [u8; 20],
    dgf_address: [u8; 20],
) -> Result<VerifiedBaseHeader, L2LcError> {
    let game_proxy: [u8; 20] = match &update.source {
        BaseAnchorSource::AnchorStateRegistry {
            asr_account_proof,
            asr_slot2_proof,
        } => {
            let mut slot = [0u8; 32];
            slot[24..32].copy_from_slice(&BASE_ASR_ANCHOR_GAME_SLOT.to_be_bytes());
            let raw = verify_account_storage_proof(
                l1_state_root,
                asr_address,
                slot,
                asr_account_proof,
                asr_slot2_proof,
            )?
            .ok_or(L2LcError::MissingAnchorSlot)?;
            let word = decode_eip1186_storage_word(&raw)?;
            // Reject non-zero GameType (upper 32 bits of OP Stack GameId) — only CANNON (0) is allowed.
            if word[0..4] != [0u8; 4] {
                return Err(L2LcError::MissingAnchorSlot);
            }
            let mut addr = [0u8; 20];
            addr.copy_from_slice(&word[12..32]);
            addr
        }
        BaseAnchorSource::DisputeGameFactory {
            game_index,
            dgf_account_proof,
            dgf_slot_proof,
            game_status_proof,
        } => {
            let slot = dynamic_array_element_slot(BASE_DGF_DISPUTE_GAMES_SLOT, *game_index);
            let raw = verify_account_storage_proof(
                l1_state_root,
                dgf_address,
                slot,
                dgf_account_proof,
                dgf_slot_proof,
            )?
            .ok_or(L2LcError::MissingAnchorSlot)?;
            let word = decode_eip1186_storage_word(&raw)?;
            // Reject non-zero GameType (upper 32 bits of OP Stack GameId) — only CANNON (0) is allowed.
            if word[0..4] != [0u8; 4] {
                return Err(L2LcError::MissingAnchorSlot);
            }
            let mut addr = [0u8; 20];
            addr.copy_from_slice(&word[12..32]);

            // OP Stack FaultDisputeGame slot 0 packs right-to-left:
            //   bytes 24..32: createdAt (uint64)
            //   bytes 16..24: resolvedAt (uint64)
            //   byte  15:     status (uint8, 2 = DEFENDER_WINS)
            //   byte  14:     initialized (bool, 1 = true)
            //   bytes 0..14:  must be zero
            let status_raw = verify_account_storage_proof(
                l1_state_root,
                addr,
                [0u8; 32],
                &update.game_account_proof,
                game_status_proof,
            )?
            .ok_or(L2LcError::GameNotDefenderWins(0))?;
            let status_word = decode_eip1186_storage_word(&status_raw)?;
            let initialized = status_word[14];
            let status = status_word[15];
            let created_at = u64::from_be_bytes(status_word[24..32].try_into().unwrap());
            let resolved_at = u64::from_be_bytes(status_word[16..24].try_into().unwrap());
            if status_word[0..14] != [0u8; 14]
                || initialized != 1
                || status != 2
                || created_at == 0
                || resolved_at < created_at
            {
                return Err(L2LcError::GameNotDefenderWins(status));
            }
            if min_dgf_finality_delay_secs > 0
                && (l1_timestamp == 0
                    || l1_timestamp < resolved_at.saturating_add(min_dgf_finality_delay_secs))
            {
                return Err(L2LcError::GameNotDefenderWins(status));
            }
            addr
        }
    };

    // Authenticate CWIA bytecode against account.code_hash in the L1 state trie.
    let code_hash =
        verify_account_code_hash(l1_state_root, game_proxy, &update.game_account_proof)?;
    if keccak256(&update.game_code) != code_hash {
        return Err(L2LcError::GameCodeHashMismatch);
    }
    let (root_claim, expected_l2_blk) = parse_base_game_cwia(&update.game_code)?;

    // Decode & verify L2 header hash + OP Stack outputRoot.
    let l2_hdr_hash = keccak256(&update.l2_header_rlp);
    let l2_hdr = verify_and_decode_execution_header(&update.l2_header_rlp, l2_hdr_hash)?;
    if l2_hdr.block_number != expected_l2_blk {
        return Err(L2LcError::L2BlockNumberMismatch {
            got: l2_hdr.block_number,
            expected: expected_l2_blk,
        });
    }
    let calc_output =
        compute_op_output_root(l2_hdr.state_root, update.withdrawal_storage_root, l2_hdr.block_hash);
    if calc_output != root_claim {
        return Err(L2LcError::OutputRootMismatch);
    }

    Ok(VerifiedBaseHeader {
        l2_block_number: l2_hdr.block_number,
        l2_block_hash: l2_hdr.block_hash,
        l2_state_root: l2_hdr.state_root,
        l2_receipts_root: l2_hdr.receipts_root,
        output_root: calc_output,
        l1_block_number: update.l1_block_number,
        game_proxy,
    })
}

/// Extract `(assertion_hash, l2_block_hash, send_root)` from a verified Sepolia L1 receipt MPT proof
/// containing an `AssertionConfirmed` log emitted by `rollup_core`.
pub fn verify_arb_assertion_confirmed_receipt(
    l1_receipts_root: [u8; 32],
    l1_tx_index: u64,
    l1_receipt_proof: &[Vec<u8>],
    rollup_core: [u8; 20],
) -> Result<([u8; 32], [u8; 32], [u8; 32]), L2LcError> {
    let key = crate::eth_mpt::encode_rlp_u64(l1_tx_index);
    let Some(raw_receipt) = verify_mpt_proof(l1_receipts_root, &key, l1_receipt_proof)? else {
        return Err(L2LcError::Mpt(EthMptError::InvalidProof(
            "L1 receipt missing in trie".into(),
        )));
    };
    let rlp_body = match raw_receipt.first() {
        Some(&t) if (0x01..=0x7f).contains(&t) => &raw_receipt[1..],
        _ => &raw_receipt[..],
    };
    let receipt_item = decode_rlp(rlp_body)?;
    let fields = receipt_item.as_list()?;
    if fields.len() != 4 {
        return Err(L2LcError::Mpt(EthMptError::MalformedReceipt(
            "expected 4 fields".into(),
        )));
    }
    if fields[0].as_bytes()? != [1u8] {
        return Err(L2LcError::Mpt(EthMptError::ReceiptReverted));
    }
    for log_item in fields[3].as_list()? {
        let log_fields = log_item.as_list()?;
        if log_fields.len() != 3 {
            continue;
        }
        if log_fields[0].as_bytes()? != rollup_core {
            continue;
        }
        let topics = log_fields[1].as_list()?;
        if topics.len() != 2 {
            continue;
        }
        if topics[0].as_bytes()? != ARB_ASSERTION_CONFIRMED_TOPIC0 {
            continue;
        }
        let t1 = topics[1].as_bytes()?;
        let data = log_fields[2].as_bytes()?;
        if t1.len() != 32 || data.len() != 64 {
            continue;
        }
        let mut assertion_hash = [0u8; 32];
        assertion_hash.copy_from_slice(t1);
        let mut l2_block_hash = [0u8; 32];
        l2_block_hash.copy_from_slice(&data[0..32]);
        let mut send_root = [0u8; 32];
        send_root.copy_from_slice(&data[32..64]);
        return Ok((assertion_hash, l2_block_hash, send_root));
    }
    Err(L2LcError::MissingAssertionConfirmedLog)
}

/// Arbitrum Nitro `Outbox.calculateItemHash` for an `L2ToL1Tx` leaf inside `sendRoot`.
/// `keccak256(abi.encodePacked(l2Sender, to, l2Block, l1Block, l2Timestamp, value, data))`.
pub fn arb_outbox_leaf_hash(
    l2_sender: [u8; 20],
    l1_dest: [u8; 20],
    l2_block: u64,
    l1_block: u64,
    l2_timestamp: u64,
    value_wei: u128,
    payload: &[u8],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(20 + 20 + 32 * 4 + payload.len());
    preimage.extend_from_slice(&l2_sender);
    preimage.extend_from_slice(&l1_dest);
    let mut w = [0u8; 32];
    w[24..32].copy_from_slice(&l2_block.to_be_bytes());
    preimage.extend_from_slice(&w);
    w = [0u8; 32];
    w[24..32].copy_from_slice(&l1_block.to_be_bytes());
    preimage.extend_from_slice(&w);
    w = [0u8; 32];
    w[24..32].copy_from_slice(&l2_timestamp.to_be_bytes());
    preimage.extend_from_slice(&w);
    w = [0u8; 32];
    w[16..32].copy_from_slice(&value_wei.to_be_bytes());
    preimage.extend_from_slice(&w);
    preimage.extend_from_slice(payload);
    keccak256(&preimage)
}

/// Verify Arbitrum Outbox binary Keccak Merkle branch (`proof` ordered bottom-up) against `send_root`.
pub fn verify_arb_outbox_merkle_proof(
    send_root: [u8; 32],
    leaf_index: u64,
    leaf_hash: [u8; 32],
    proof: &[[u8; 32]],
) -> Result<(), L2LcError> {
    if proof.len() > 64 {
        return Err(L2LcError::InvalidOutboxProof);
    }
    let mut cur = leaf_hash;
    let mut idx = leaf_index;
    for sibling in proof {
        let mut pair = [0u8; 64];
        if (idx & 1) == 0 {
            pair[0..32].copy_from_slice(&cur);
            pair[32..64].copy_from_slice(sibling);
        } else {
            pair[0..32].copy_from_slice(sibling);
            pair[32..64].copy_from_slice(&cur);
        }
        cur = keccak256(&pair);
        idx >>= 1;
    }
    if idx != 0 || cur != send_root {
        return Err(L2LcError::InvalidOutboxProof);
    }
    Ok(())
}

/// Decode `PenumbraV2BridgeVaultV2`'s 7-word ABI-encoded Arbitrum Outbox deposit payload:
/// `abi.encode(chainId, token, sender, amount, uint256(decimals), recipientPqAddr, nonce)`.
pub fn decode_vault_v2_deposit_payload(
    payload: &[u8],
    expected_chain_id: u64,
) -> Result<crate::eth_mpt::VerifiedShieldedDepositLog, L2LcError> {
    if payload.len() != 7 * 32 {
        return Err(L2LcError::MalformedOutboxPayload(format!(
            "expected 224 bytes, got {}",
            payload.len()
        )));
    }
    if payload[..24].iter().any(|&b| b != 0)
        || payload[32..44].iter().any(|&b| b != 0)
        || payload[64..76].iter().any(|&b| b != 0)
        || payload[96..112].iter().any(|&b| b != 0)
        || payload[128..159].iter().any(|&b| b != 0)
        || payload[192..216].iter().any(|&b| b != 0)
    {
        return Err(L2LcError::MalformedOutboxPayload(
            "non-canonical ABI word padding".into(),
        ));
    }
    let mut cid = [0u8; 8];
    cid.copy_from_slice(&payload[24..32]);
    let chain_id = u64::from_be_bytes(cid);
    if chain_id != expected_chain_id {
        return Err(L2LcError::MalformedOutboxPayload(format!(
            "chain_id mismatch: got {chain_id}, expected {expected_chain_id}"
        )));
    }
    let mut token = [0u8; 20];
    token.copy_from_slice(&payload[32 + 12..64]);
    let mut sender = [0u8; 20];
    sender.copy_from_slice(&payload[64 + 12..96]);
    let mut amt = [0u8; 16];
    amt.copy_from_slice(&payload[96 + 16..128]);
    let amount_raw = u128::from_be_bytes(amt);
    let token_decimals = payload[159];
    if amount_raw == 0 || token_decimals > 18 {
        return Err(L2LcError::MalformedOutboxPayload(
            "invalid amount or decimals".into(),
        ));
    }
    let mut recipient_sha256 = [0u8; 32];
    recipient_sha256.copy_from_slice(&payload[160..192]);
    let mut nonce_buf = [0u8; 8];
    nonce_buf.copy_from_slice(&payload[216..224]);
    let nonce = u64::from_be_bytes(nonce_buf);
    Ok(crate::eth_mpt::VerifiedShieldedDepositLog {
        chain_id,
        token,
        sender,
        amount_raw,
        token_decimals,
        recipient_sha256,
        nonce,
    })
}

/// Persisted Base Sepolia L2 Light Client store (`base_light_client.json`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BaseLightClientStore {
    #[serde(default)]
    pub finalized_block_number: u64,
    #[serde(default)]
    pub verified_headers: BTreeMap<u64, VerifiedBaseHeader>,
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

impl Default for BaseLightClientStore {
    fn default() -> Self {
        let mut policy = EthRelayerPolicy::default_for_mode(false);
        policy.min_slot_step = 1800; // ~1h of 2s Base blocks
        Self {
            finalized_block_number: 0,
            verified_headers: BTreeMap::new(),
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

impl BaseLightClientStore {
    #[cfg(test)]
    pub fn load_or_default(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn load_strict(path: &Path) -> Result<Self, L2LcError> {
        match std::fs::read_to_string(path) {
            Ok(s) => serde_json::from_str(&s)
                .map_err(|e| L2LcError::Io(format!("corrupt base_light_client at {}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(L2LcError::Io(format!("read base_light_client at {}: {e}", path.display()))),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), L2LcError> {
        let json = serde_json::to_vec_pretty(self).map_err(|e| L2LcError::Io(e.to_string()))?;
        crate::atomic_write_private(path, &json).map_err(|e| L2LcError::Io(e.to_string()))
    }

    pub fn record_header(&mut self, hdr: VerifiedBaseHeader) {
        if hdr.l2_block_number > self.finalized_block_number {
            self.finalized_block_number = hdr.l2_block_number;
        }
        self.verified_headers.insert(hdr.l2_block_number, hdr);
        while self.verified_headers.len() > MAX_CACHED_L2_HEADERS {
            if let Some(&oldest) = self.verified_headers.keys().next() {
                self.verified_headers.remove(&oldest);
            }
        }
        self.total_verified_headers = self.total_verified_headers.saturating_add(1);
    }

    pub fn maybe_pay_header_bounty(&mut self, epoch: u64, block_number: u64) -> u64 {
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
        if block_number < self.last_paid_block.saturating_add(self.policy.min_slot_step) {
            return 0;
        }
        let bounty = self.policy.header_bounty_uum;
        if bounty == 0
            || self.epoch_spent_uum.saturating_add(bounty) > self.policy.epoch_budget_uum
            || self.policy.community_pool_balance_uum < bounty
        {
            return 0;
        }
        self.last_paid_block = block_number;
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

/// Persisted Arbitrum Sepolia BoLD L2 Light Client store (`arb_light_client.json`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArbLightClientStore {
    #[serde(default)]
    pub finalized_block_number: u64,
    #[serde(default)]
    pub verified_headers: BTreeMap<u64, VerifiedArbHeader>,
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

impl Default for ArbLightClientStore {
    fn default() -> Self {
        let mut policy = EthRelayerPolicy::default_for_mode(false);
        policy.min_slot_step = 1000;
        Self {
            finalized_block_number: 0,
            verified_headers: BTreeMap::new(),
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

impl ArbLightClientStore {
    #[cfg(test)]
    pub fn load_or_default(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn load_strict(path: &Path) -> Result<Self, L2LcError> {
        match std::fs::read_to_string(path) {
            Ok(s) => serde_json::from_str(&s)
                .map_err(|e| L2LcError::Io(format!("corrupt arb_light_client at {}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(L2LcError::Io(format!("read arb_light_client at {}: {e}", path.display()))),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), L2LcError> {
        let json = serde_json::to_vec_pretty(self).map_err(|e| L2LcError::Io(e.to_string()))?;
        crate::atomic_write_private(path, &json).map_err(|e| L2LcError::Io(e.to_string()))
    }

    pub fn record_header(&mut self, hdr: VerifiedArbHeader) {
        if hdr.l2_block_number > self.finalized_block_number {
            self.finalized_block_number = hdr.l2_block_number;
        }
        self.verified_headers.insert(hdr.l2_block_number, hdr);
        while self.verified_headers.len() > MAX_CACHED_L2_HEADERS {
            if let Some(&oldest) = self.verified_headers.keys().next() {
                self.verified_headers.remove(&oldest);
            }
        }
        self.total_verified_headers = self.total_verified_headers.saturating_add(1);
    }

    pub fn maybe_pay_header_bounty(&mut self, epoch: u64, block_number: u64) -> u64 {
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
        if block_number < self.last_paid_block.saturating_add(self.policy.min_slot_step) {
            return 0;
        }
        let bounty = self.policy.header_bounty_uum;
        if bounty == 0
            || self.epoch_spent_uum.saturating_add(bounty) > self.policy.epoch_budget_uum
            || self.policy.community_pool_balance_uum < bounty
        {
            return 0;
        }
        self.last_paid_block = block_number;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eth_mpt::{build_mpt_proof, encode_rlp_bytes, encode_rlp_list, encode_rlp_u64};

    fn mk_header_rlp(parent: [u8; 32], state_root: [u8; 32], receipts_root: [u8; 32], number: u64) -> Vec<u8> {
        let mut fields = Vec::new();
        for i in 0..15 {
            fields.push(match i {
                0 => encode_rlp_bytes(&parent),
                3 => encode_rlp_bytes(&state_root),
                5 => encode_rlp_bytes(&receipts_root),
                8 => encode_rlp_u64(number),
                11 => encode_rlp_u64(1_700_000_000),
                _ => encode_rlp_bytes(&[0u8; 32]),
            });
        }
        encode_rlp_list(&fields)
    }

    #[test]
    fn base_op_stack_asr_and_dgf_verify_and_reject_forgeries() {
        let l2_state = [0x33; 32];
        let l2_receipts = [0x44; 32];
        let wd_root = [0x55; 32];
        let l2_num = 74_087_063u64;
        let l2_hdr_rlp = mk_header_rlp([0x11; 32], l2_state, l2_receipts, l2_num);
        let l2_hash = keccak256(&l2_hdr_rlp);
        let output_root = compute_op_output_root(l2_state, wd_root, l2_hash);

        let mut game_code = vec![0u8; BASE_GAME_CODE_L2_BLOCK_OFF + 32];
        game_code[BASE_GAME_CODE_ROOT_CLAIM_OFF..BASE_GAME_CODE_ROOT_CLAIM_OFF + 32]
            .copy_from_slice(&output_root);
        game_code[BASE_GAME_CODE_L2_BLOCK_OFF + 24..BASE_GAME_CODE_L2_BLOCK_OFF + 32]
            .copy_from_slice(&l2_num.to_be_bytes());
        let game_code_hash = keccak256(&game_code);
        let game_proxy = [0xAB; 20];

        // Build game proxy storage trie with packed Solidity slot 0:
        // initialized = 1 at byte 14, status = 2 (DEFENDER_WINS) at byte 15,
        // resolvedAt at bytes 16..24, createdAt at bytes 24..32.
        let mut slot0_word = [0u8; 32];
        slot0_word[14] = 1;
        slot0_word[15] = 2;
        slot0_word[16..24].copy_from_slice(&1_735_003_600u64.to_be_bytes());
        slot0_word[24..32].copy_from_slice(&1_735_000_000u64.to_be_bytes());
        let (game_storage_root, game_status_proof) = build_mpt_proof(
            &[(keccak256(&[0u8; 32]).to_vec(), encode_rlp_bytes(&slot0_word[14..32]))],
            &keccak256(&[0u8; 32]),
        )
        .unwrap();
        let game_acct_rlp = encode_rlp_list(&[
            encode_rlp_u64(1),
            encode_rlp_u64(0),
            encode_rlp_bytes(&game_storage_root),
            encode_rlp_bytes(&game_code_hash),
        ]);

        // Build ASR storage trie with slot 2 = game_proxy
        let mut slot2 = [0u8; 32];
        slot2[31] = 2;
        let mut proxy_word = [0u8; 32];
        proxy_word[12..32].copy_from_slice(&game_proxy);
        let (asr_storage_root, asr_slot2_proof) = build_mpt_proof(
            &[(keccak256(&slot2).to_vec(), encode_rlp_bytes(&proxy_word[12..32]))],
            &keccak256(&slot2),
        )
        .unwrap();
        let asr_acct_rlp = encode_rlp_list(&[
            encode_rlp_u64(1),
            encode_rlp_u64(0),
            encode_rlp_bytes(&asr_storage_root),
            encode_rlp_bytes(&[0xEE; 32]),
        ]);

        // Build DGF storage trie with slot(104)[5] = game_proxy
        let dgf_elem_slot = dynamic_array_element_slot(BASE_DGF_DISPUTE_GAMES_SLOT, 5);
        let (dgf_storage_root, dgf_slot_proof) = build_mpt_proof(
            &[(keccak256(&dgf_elem_slot).to_vec(), encode_rlp_bytes(&proxy_word[12..32]))],
            &keccak256(&dgf_elem_slot),
        )
        .unwrap();
        let dgf_acct_rlp = encode_rlp_list(&[
            encode_rlp_u64(1),
            encode_rlp_u64(0),
            encode_rlp_bytes(&dgf_storage_root),
            encode_rlp_bytes(&[0xDD; 32]),
        ]);

        let state_entries = vec![
            (keccak256(&BASE_SEPOLIA_ANCHOR_STATE_REGISTRY).to_vec(), asr_acct_rlp),
            (keccak256(&BASE_SEPOLIA_DISPUTE_GAME_FACTORY).to_vec(), dgf_acct_rlp),
            (keccak256(&game_proxy).to_vec(), game_acct_rlp),
        ];
        let (l1_state_root, asr_acct_proof) =
            build_mpt_proof(&state_entries, &keccak256(&BASE_SEPOLIA_ANCHOR_STATE_REGISTRY)).unwrap();
        let (_, dgf_acct_proof) =
            build_mpt_proof(&state_entries, &keccak256(&BASE_SEPOLIA_DISPUTE_GAME_FACTORY)).unwrap();
        let (_, game_acct_proof) = build_mpt_proof(&state_entries, &keccak256(&game_proxy)).unwrap();

        // Path A (ASR) succeeds
        let upd_asr = BaseL2Update {
            l1_block_number: 12_400_000,
            source: BaseAnchorSource::AnchorStateRegistry {
                asr_account_proof: asr_acct_proof,
                asr_slot2_proof,
            },
            game_account_proof: game_acct_proof.clone(),
            game_code: game_code.clone(),
            l2_header_rlp: l2_hdr_rlp.clone(),
            withdrawal_storage_root: wd_root,
        };
        let verified = verify_base_l2_update(
            l1_state_root,
            &upd_asr,
            BASE_SEPOLIA_ANCHOR_STATE_REGISTRY,
            BASE_SEPOLIA_DISPUTE_GAME_FACTORY,
        )
        .expect("ASR proof must pass");
        assert_eq!(verified.l2_block_number, l2_num);
        assert_eq!(verified.output_root, output_root);

        // Path B (DGF resolved game) succeeds
        let upd_dgf = BaseL2Update {
            l1_block_number: 12_400_000,
            source: BaseAnchorSource::DisputeGameFactory {
                game_index: 5,
                dgf_account_proof: dgf_acct_proof,
                dgf_slot_proof,
                game_status_proof,
            },
            game_account_proof: game_acct_proof,
            game_code: game_code.clone(),
            l2_header_rlp: l2_hdr_rlp,
            withdrawal_storage_root: wd_root,
        };
        assert!(verify_base_l2_update(
            l1_state_root,
            &upd_dgf,
            BASE_SEPOLIA_ANCHOR_STATE_REGISTRY,
            BASE_SEPOLIA_DISPUTE_GAME_FACTORY,
        )
        .is_ok());

        // Premature DGF resolution before finality delay expires MUST be rejected.
        // Test fixture sets resolvedAt = 1_735_003_600.
        assert!(matches!(
            verify_base_l2_update_with_l1_timestamp(
                l1_state_root,
                1_735_003_611,
                BASE_SEPOLIA_DGF_FINALITY_DELAY_SECS,
                &upd_dgf,
                BASE_SEPOLIA_ANCHOR_STATE_REGISTRY,
                BASE_SEPOLIA_DISPUTE_GAME_FACTORY,
            ),
            Err(L2LcError::GameNotDefenderWins(2))
        ));
        assert!(verify_base_l2_update_with_l1_timestamp(
            l1_state_root,
            1_735_003_612,
            BASE_SEPOLIA_DGF_FINALITY_DELAY_SECS,
            &upd_dgf,
            BASE_SEPOLIA_ANCHOR_STATE_REGISTRY,
            BASE_SEPOLIA_DISPUTE_GAME_FACTORY,
        )
        .is_ok());

        // Tampered withdrawal_storage_root rejected
        let mut bad = upd_asr.clone();
        bad.withdrawal_storage_root[0] ^= 1;
        assert!(matches!(
            verify_base_l2_update(
                l1_state_root,
                &bad,
                BASE_SEPOLIA_ANCHOR_STATE_REGISTRY,
                BASE_SEPOLIA_DISPUTE_GAME_FACTORY
            ),
            Err(L2LcError::OutputRootMismatch)
        ));

        // Tampered game bytecode rejected
        let mut bad_code = upd_asr;
        bad_code.game_code[0] ^= 0xff;
        assert!(matches!(
            verify_base_l2_update(
                l1_state_root,
                &bad_code,
                BASE_SEPOLIA_ANCHOR_STATE_REGISTRY,
                BASE_SEPOLIA_DISPUTE_GAME_FACTORY
            ),
            Err(L2LcError::GameCodeHashMismatch)
        ));

        // Legacy mispacked slot 0 (status_word[31] == 2, status_word[15] == 0) MUST be rejected!
        let (bad_game_storage_root, bad_game_status_proof) = build_mpt_proof(
            &[(keccak256(&[0u8; 32]).to_vec(), encode_rlp_u64(2))],
            &keccak256(&[0u8; 32]),
        )
        .unwrap();
        let bad_game_acct_rlp = encode_rlp_list(&[
            encode_rlp_u64(1),
            encode_rlp_u64(0),
            encode_rlp_bytes(&bad_game_storage_root),
            encode_rlp_bytes(&game_code_hash),
        ]);
        let mut slot2_b = [0u8; 32];
        slot2_b[31] = 2;
        let mut proxy_word_b = [0u8; 32];
        proxy_word_b[12..32].copy_from_slice(&game_proxy);
        let dgf_elem_slot_b = dynamic_array_element_slot(BASE_DGF_DISPUTE_GAMES_SLOT, 5);
        let (dgf_storage_root_b, dgf_slot_proof_b) = build_mpt_proof(
            &[(keccak256(&dgf_elem_slot_b).to_vec(), encode_rlp_bytes(&proxy_word_b[12..32]))],
            &keccak256(&dgf_elem_slot_b),
        )
        .unwrap();
        let dgf_acct_rlp_b = encode_rlp_list(&[
            encode_rlp_u64(1),
            encode_rlp_u64(0),
            encode_rlp_bytes(&dgf_storage_root_b),
            encode_rlp_bytes(&[0xDD; 32]),
        ]);
        let bad_state_entries = vec![
            (keccak256(&BASE_SEPOLIA_DISPUTE_GAME_FACTORY).to_vec(), dgf_acct_rlp_b),
            (keccak256(&game_proxy).to_vec(), bad_game_acct_rlp),
        ];
        let (bad_l1_root, bad_dgf_acct_proof) =
            build_mpt_proof(&bad_state_entries, &keccak256(&BASE_SEPOLIA_DISPUTE_GAME_FACTORY)).unwrap();
        let (_, bad_game_acct_proof) =
            build_mpt_proof(&bad_state_entries, &keccak256(&game_proxy)).unwrap();
        let bad_dgf = BaseL2Update {
            l1_block_number: 12_400_000,
            source: BaseAnchorSource::DisputeGameFactory {
                game_index: 5,
                dgf_account_proof: bad_dgf_acct_proof,
                dgf_slot_proof: dgf_slot_proof_b,
                game_status_proof: bad_game_status_proof,
            },
            game_account_proof: bad_game_acct_proof,
            game_code,
            l2_header_rlp: upd_dgf.l2_header_rlp,
            withdrawal_storage_root: wd_root,
        };
        assert!(matches!(
            verify_base_l2_update(
                bad_l1_root,
                &bad_dgf,
                BASE_SEPOLIA_ANCHOR_STATE_REGISTRY,
                BASE_SEPOLIA_DISPUTE_GAME_FACTORY
            ),
            Err(L2LcError::GameNotDefenderWins(0))
        ));

        // Uninitialized slot 0 (byte 14 == 0, even with status == 2) MUST be rejected!
        let mut uninit_slot0 = slot0_word;
        uninit_slot0[14] = 0;
        let (uninit_gsr, uninit_proof) = build_mpt_proof(
            &[(keccak256(&[0u8; 32]).to_vec(), encode_rlp_bytes(&uninit_slot0[15..32]))],
            &keccak256(&[0u8; 32]),
        )
        .unwrap();
        let uninit_acct_rlp = encode_rlp_list(&[
            encode_rlp_u64(1),
            encode_rlp_u64(0),
            encode_rlp_bytes(&uninit_gsr),
            encode_rlp_bytes(&game_code_hash),
        ]);
        let (uninit_dgf_sr, uninit_dgf_sp) = build_mpt_proof(
            &[(keccak256(&dgf_elem_slot_b).to_vec(), encode_rlp_bytes(&proxy_word_b[12..32]))],
            &keccak256(&dgf_elem_slot_b),
        )
        .unwrap();
        let uninit_dgf_rlp = encode_rlp_list(&[
            encode_rlp_u64(1),
            encode_rlp_u64(0),
            encode_rlp_bytes(&uninit_dgf_sr),
            encode_rlp_bytes(&[0xDD; 32]),
        ]);
        let uninit_entries = vec![
            (keccak256(&BASE_SEPOLIA_DISPUTE_GAME_FACTORY).to_vec(), uninit_dgf_rlp),
            (keccak256(&game_proxy).to_vec(), uninit_acct_rlp),
        ];
        let (uninit_l1_root, uninit_dgf_ap) =
            build_mpt_proof(&uninit_entries, &keccak256(&BASE_SEPOLIA_DISPUTE_GAME_FACTORY)).unwrap();
        let (_, uninit_game_ap) =
            build_mpt_proof(&uninit_entries, &keccak256(&game_proxy)).unwrap();
        let uninit_dgf = BaseL2Update {
            l1_block_number: 12_400_000,
            source: BaseAnchorSource::DisputeGameFactory {
                game_index: 5,
                dgf_account_proof: uninit_dgf_ap,
                dgf_slot_proof: uninit_dgf_sp,
                game_status_proof: uninit_proof,
            },
            game_account_proof: uninit_game_ap,
            game_code: bad_dgf.game_code,
            l2_header_rlp: bad_dgf.l2_header_rlp,
            withdrawal_storage_root: wd_root,
        };
        assert!(matches!(
            verify_base_l2_update(
                uninit_l1_root,
                &uninit_dgf,
                BASE_SEPOLIA_ANCHOR_STATE_REGISTRY,
                BASE_SEPOLIA_DISPUTE_GAME_FACTORY
            ),
            Err(L2LcError::GameNotDefenderWins(2))
        ));
    }

    #[test]
    fn arb_assertion_confirmed_and_outbox_merkle_verify_and_reject_forgeries() {
        let assertion_hash = [0xAA; 32];
        let l2_block_hash = [0xBB; 32];
        let vault = [0x98; 20];
        let sender = [0x11; 20];
        let recip = [0x22; 32];
        let mut payload = vec![0u8; 7 * 32];
        payload[24..32].copy_from_slice(&ARB_SEPOLIA_CHAIN_ID.to_be_bytes());
        payload[64 + 12..96].copy_from_slice(&sender);
        payload[96 + 16..128].copy_from_slice(&1_000_000_000_000_000u128.to_be_bytes());
        payload[159] = 18;
        payload[160..192].copy_from_slice(&recip);
        payload[216..224].copy_from_slice(&7u64.to_be_bytes());

        let leaf0 = arb_outbox_leaf_hash(vault, vault, 100, 12_000, 1_700_000_000, 0, &payload);
        let leaf1 = [0x77; 32];
        let mut pair = [0u8; 64];
        pair[..32].copy_from_slice(&leaf0);
        pair[32..].copy_from_slice(&leaf1);
        let send_root = keccak256(&pair);

        // Verify Outbox Merkle proof
        assert!(verify_arb_outbox_merkle_proof(send_root, 0, leaf0, &[leaf1]).is_ok());
        // Wrong leaf index rejected
        assert!(verify_arb_outbox_merkle_proof(send_root, 1, leaf0, &[leaf1]).is_err());
        // Tampered sibling rejected
        let mut bad_sib = leaf1;
        bad_sib[0] ^= 1;
        assert!(verify_arb_outbox_merkle_proof(send_root, 0, leaf0, &[bad_sib]).is_err());

        // Decode Vault V2 payload
        let decoded = decode_vault_v2_deposit_payload(&payload, ARB_SEPOLIA_CHAIN_ID).unwrap();
        assert_eq!(decoded.amount_raw, 1_000_000_000_000_000);
        assert_eq!(decoded.token_decimals, 18);
        assert_eq!(decoded.nonce, 7);
        assert_eq!(decoded.recipient_sha256, recip);

        // Verify L1 AssertionConfirmed receipt MPT proof
        let mut data = [0u8; 64];
        data[..32].copy_from_slice(&l2_block_hash);
        data[32..].copy_from_slice(&send_root);
        let log = encode_rlp_list(&[
            encode_rlp_bytes(&ARB_SEPOLIA_ROLLUP_CORE),
            encode_rlp_list(&[
                encode_rlp_bytes(&ARB_ASSERTION_CONFIRMED_TOPIC0),
                encode_rlp_bytes(&assertion_hash),
            ]),
            encode_rlp_bytes(&data),
        ]);
        let receipt = encode_rlp_list(&[
            encode_rlp_u64(1),
            encode_rlp_u64(50_000),
            encode_rlp_bytes(&[0u8; 256]),
            encode_rlp_list(&[log]),
        ]);
        let (receipts_root, proof) =
            build_mpt_proof(&[(encode_rlp_u64(0), receipt)], &encode_rlp_u64(0)).unwrap();
        let (got_ah, got_bh, got_sr) = verify_arb_assertion_confirmed_receipt(
            receipts_root,
            0,
            &proof,
            ARB_SEPOLIA_ROLLUP_CORE,
        )
        .unwrap();
        assert_eq!(got_ah, assertion_hash);
        assert_eq!(got_bh, l2_block_hash);
        assert_eq!(got_sr, send_root);

        // Wrong RollupCore rejected
        assert!(matches!(
            verify_arb_assertion_confirmed_receipt(receipts_root, 0, &proof, [0x99; 20]),
            Err(L2LcError::MissingAssertionConfirmedLog)
        ));
    }

    #[test]
    fn rejects_non_zero_abi_addr_padding_and_stale_budget_epoch() {
        let mut payload = [0u8; 7 * 32];
        payload[24..32].copy_from_slice(&421614u64.to_be_bytes());
        payload[96 + 16..128].copy_from_slice(&1_000u128.to_be_bytes());
        payload[159] = 6;
        // Dirty token padding byte in [32..44]
        payload[35] = 0x01;
        assert!(decode_vault_v2_deposit_payload(&payload, 421614).is_err());
        payload[35] = 0x00;
        // Dirty sender padding byte in [64..76]
        payload[70] = 0x02;
        assert!(decode_vault_v2_deposit_payload(&payload, 421614).is_err());
        payload[70] = 0x00;
        assert!(decode_vault_v2_deposit_payload(&payload, 421614).is_ok());

        // Stale budget epoch (< current_budget_epoch) MUST return 0 on both stores
        let mut base = BaseLightClientStore::default();
        base.policy.community_pool_spend_enabled = true;
        base.policy.community_pool_balance_uum = 10_000_000;
        base.policy.epoch_budget_uum = 1_000_000;
        base.policy.header_bounty_uum = 100;
        base.policy.packet_bounty_uum = 100;
        base.current_budget_epoch = 3;
        base.epoch_spent_uum = 200;
        assert_eq!(base.maybe_pay_header_bounty(2, 10_000), 0);
        assert_eq!(base.maybe_pay_packet_bounty(2), 0);
        assert_eq!(base.current_budget_epoch, 3);
        assert_eq!(base.epoch_spent_uum, 200);

        let mut arb = ArbLightClientStore::default();
        arb.policy.community_pool_spend_enabled = true;
        arb.policy.community_pool_balance_uum = 10_000_000;
        arb.policy.epoch_budget_uum = 1_000_000;
        arb.policy.header_bounty_uum = 100;
        arb.policy.packet_bounty_uum = 100;
        arb.current_budget_epoch = 3;
        arb.epoch_spent_uum = 200;
        assert_eq!(arb.maybe_pay_header_bounty(2, 10_000), 0);
        assert_eq!(arb.maybe_pay_packet_bounty(2), 0);
        assert_eq!(arb.current_budget_epoch, 3);
        assert_eq!(arb.epoch_spent_uum, 200);
    }
}
