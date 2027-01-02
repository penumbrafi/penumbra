//! Strict Ethereum RLP codec, Execution Block Header decoder, and Keccak-256
//! Hexary Merkle-Patricia Trie (MPT) verifier for offline bridge proofs.
//!
//! Zero outbound RPC calls, zero panics on untrusted input, fails closed on any
//! non-canonical RLP encoding, hash mismatch, or reverted receipt.

use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use thiserror::Error;

/// `keccak256(rlp([]))` = `keccak256([0x80])` — root of an empty Ethereum MPT.
pub const KECCAK_EMPTY_RLP: [u8; 32] = [
    0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e,
    0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21,
];

/// `keccak256("ShieldedDeposit(uint256,address,address,uint256,bytes32,uint64)")`
/// matching `PenumbraV2BridgeVault.sol` and `PenumbraV2BridgeVaultV2.sol`.
pub fn shielded_deposit_topic0() -> [u8; 32] {
    keccak256(b"ShieldedDeposit(uint256,address,address,uint256,bytes32,uint64)")
}

/// `keccak256("ShieldedDepositV2(uint256,address,address,uint256,uint8,bytes32,uint64)")`
/// matching `PenumbraV2BridgeVaultV2.sol`.
pub fn shielded_deposit_v2_topic0() -> [u8; 32] {
    keccak256(b"ShieldedDepositV2(uint256,address,address,uint256,uint8,bytes32,uint64)")
}

/// Exact Solidity storage slot for `mapping(uint64 => bytes32) public depositCommitments;`
/// in `PenumbraV2BridgeVaultV2.sol` (verified via `solc --storage-layout`).
pub const VAULT_V2_DEPOSIT_COMMITMENTS_SLOT: u64 = 4;

/// Compute Solidity's `keccak256(abi.encode(chainId, token, sender, amount, uint256(decimals), recipientPqAddr, nonce))`
/// stored inside `PenumbraV2BridgeVaultV2.depositCommitments[nonce]`.
pub fn compute_deposit_commitment(
    chain_id: u64,
    token: [u8; 20],
    sender: [u8; 20],
    amount_raw: u128,
    token_decimals: u8,
    recipient_sha256: [u8; 32],
    nonce: u64,
) -> [u8; 32] {
    let mut buf = [0u8; 7 * 32];
    buf[24..32].copy_from_slice(&chain_id.to_be_bytes());
    buf[32 + 12..64].copy_from_slice(&token);
    buf[64 + 12..96].copy_from_slice(&sender);
    buf[96 + 16..128].copy_from_slice(&amount_raw.to_be_bytes());
    buf[128 + 31] = token_decimals;
    buf[160..192].copy_from_slice(&recipient_sha256);
    buf[192 + 24..224].copy_from_slice(&nonce.to_be_bytes());
    keccak256(&buf)
}

/// Compute Solidity's mapping storage slot `keccak256(abi.encode(nonce, mapping_slot))`.
pub fn deposit_commitment_storage_slot(nonce: u64, mapping_slot: u64) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[24..32].copy_from_slice(&nonce.to_be_bytes());
    buf[56..64].copy_from_slice(&mapping_slot.to_be_bytes());
    keccak256(&buf)
}

/// Decode a storage value from an EIP-1186 MPT proof (RLP-encoded big-endian bytes, zero-stripped)
/// into a canonical 32-byte word.
pub fn decode_eip1186_storage_word(raw_rlp: &[u8]) -> Result<[u8; 32], EthMptError> {
    let item = decode_rlp(raw_rlp)?;
    let bytes = item.as_bytes()?;
    if bytes.len() > 32 {
        return Err(EthMptError::InvalidProof("storage word exceeds 32 bytes".into()));
    }
    if bytes.first() == Some(&0) {
        return Err(EthMptError::InvalidProof(
            "non-canonical leading zero in storage word".into(),
        ));
    }
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(bytes);
    Ok(out)
}

/// Verify an EIP-1186 account + storage proof confirming
/// `vault.depositCommitments[deposit.nonce] == compute_deposit_commitment(deposit)`.
pub fn verify_deposit_storage_proof(
    state_root: [u8; 32],
    vault: [u8; 20],
    mapping_slot: u64,
    deposit: &VerifiedShieldedDepositLog,
    account_proof: &[Vec<u8>],
    storage_proof: &[Vec<u8>],
) -> Result<[u8; 32], EthMptError> {
    if deposit.amount_raw == 0 {
        return Err(EthMptError::MissingDepositLog("zero deposit amount".into()));
    }
    if deposit.token_decimals > 18 {
        return Err(EthMptError::MissingDepositLog("token_decimals > 18".into()));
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
    let slot = deposit_commitment_storage_slot(deposit.nonce, mapping_slot);
    let Some(raw_val) =
        verify_account_storage_proof(state_root, vault, slot, account_proof, storage_proof)?
    else {
        return Err(EthMptError::MissingDepositLog(format!(
            "depositCommitments[{}] is empty",
            deposit.nonce
        )));
    };
    let got_commit = decode_eip1186_storage_word(&raw_val)?;
    if got_commit != want_commit {
        return Err(EthMptError::MissingDepositLog(
            "depositCommitments value mismatch".into(),
        ));
    }
    Ok(want_commit)
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EthMptError {
    #[error("RLP decoding failed: {0}")]
    InvalidRlp(String),
    #[error("execution header hash mismatch")]
    HeaderHashMismatch,
    #[error("execution header missing required fields")]
    MalformedHeader,
    #[error("MPT proof verification failed: {0}")]
    InvalidProof(String),
    #[error("account RLP malformed: {0}")]
    MalformedAccount(String),
    #[error("receipt RLP malformed: {0}")]
    MalformedReceipt(String),
    #[error("transaction reverted (status != 1)")]
    ReceiptReverted,
    #[error("receipt missing matching ShieldedDeposit event log: {0}")]
    MissingDepositLog(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RlpItem {
    Bytes(Vec<u8>),
    List(Vec<RlpItem>),
}

impl RlpItem {
    pub fn as_bytes(&self) -> Result<&[u8], EthMptError> {
        match self {
            RlpItem::Bytes(b) => Ok(b),
            RlpItem::List(_) => Err(EthMptError::InvalidRlp("expected bytes, got list".into())),
        }
    }

    pub fn as_list(&self) -> Result<&[RlpItem], EthMptError> {
        match self {
            RlpItem::List(items) => Ok(items),
            RlpItem::Bytes(_) => Err(EthMptError::InvalidRlp("expected list, got bytes".into())),
        }
    }
}

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(data);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

const MAX_RLP_DEPTH: usize = 32;

/// Strictly decode a single canonical RLP item (rejects non-canonical prefixes,
/// leading-zero lengths, truncated buffers, trailing bytes, and excessive nesting depth).
pub fn decode_rlp(bytes: &[u8]) -> Result<RlpItem, EthMptError> {
    let (item, rest) = decode_rlp_prefix(bytes, 0)?;
    if !rest.is_empty() {
        return Err(EthMptError::InvalidRlp(format!(
            "trailing bytes ({})",
            rest.len()
        )));
    }
    Ok(item)
}

fn decode_rlp_prefix(bytes: &[u8], depth: usize) -> Result<(RlpItem, &[u8]), EthMptError> {
    if depth > MAX_RLP_DEPTH {
        return Err(EthMptError::InvalidRlp("RLP nesting depth exceeded".into()));
    }
    let &prefix = bytes
        .first()
        .ok_or_else(|| EthMptError::InvalidRlp("unexpected EOF".into()))?;
    match prefix {
        0x00..=0x7f => Ok((RlpItem::Bytes(vec![prefix]), &bytes[1..])),
        0x80..=0xb7 => {
            let len = (prefix - 0x80) as usize;
            if bytes.len() < 1 + len {
                return Err(EthMptError::InvalidRlp("truncated short bytes".into()));
            }
            let payload = &bytes[1..1 + len];
            if len == 1 && payload[0] < 0x80 {
                return Err(EthMptError::InvalidRlp(
                    "non-canonical single-byte encoding".into(),
                ));
            }
            Ok((RlpItem::Bytes(payload.to_vec()), &bytes[1 + len..]))
        }
        0xb8..=0xbf => {
            let len_of_len = (prefix - 0xb7) as usize;
            if bytes.len() < 1 + len_of_len {
                return Err(EthMptError::InvalidRlp("truncated bytes len".into()));
            }
            let len = parse_be_usize_canonical(&bytes[1..1 + len_of_len])?;
            if len < 56 {
                return Err(EthMptError::InvalidRlp(
                    "non-canonical long bytes length".into(),
                ));
            }
            let start = 1 + len_of_len;
            let end = start
                .checked_add(len)
                .ok_or_else(|| EthMptError::InvalidRlp("bytes length overflow".into()))?;
            if bytes.len() < end {
                return Err(EthMptError::InvalidRlp("truncated long bytes".into()));
            }
            Ok((RlpItem::Bytes(bytes[start..end].to_vec()), &bytes[end..]))
        }
        0xc0..=0xf7 => {
            let len = (prefix - 0xc0) as usize;
            if bytes.len() < 1 + len {
                return Err(EthMptError::InvalidRlp("truncated short list".into()));
            }
            let items = decode_rlp_list_body(&bytes[1..1 + len], depth + 1)?;
            Ok((RlpItem::List(items), &bytes[1 + len..]))
        }
        0xf8..=0xff => {
            let len_of_len = (prefix - 0xf7) as usize;
            if bytes.len() < 1 + len_of_len {
                return Err(EthMptError::InvalidRlp("truncated list len".into()));
            }
            let len = parse_be_usize_canonical(&bytes[1..1 + len_of_len])?;
            if len < 56 {
                return Err(EthMptError::InvalidRlp(
                    "non-canonical long list length".into(),
                ));
            }
            let start = 1 + len_of_len;
            let end = start
                .checked_add(len)
                .ok_or_else(|| EthMptError::InvalidRlp("list length overflow".into()))?;
            if bytes.len() < end {
                return Err(EthMptError::InvalidRlp("truncated long list".into()));
            }
            let items = decode_rlp_list_body(&bytes[start..end], depth + 1)?;
            Ok((RlpItem::List(items), &bytes[end..]))
        }
    }
}

fn decode_rlp_list_body(mut body: &[u8], depth: usize) -> Result<Vec<RlpItem>, EthMptError> {
    let mut items = Vec::new();
    while !body.is_empty() {
        let (item, rest) = decode_rlp_prefix(body, depth)?;
        items.push(item);
        body = rest;
    }
    Ok(items)
}

fn parse_be_usize_canonical(bytes: &[u8]) -> Result<usize, EthMptError> {
    if bytes.is_empty() || bytes[0] == 0 {
        return Err(EthMptError::InvalidRlp("non-canonical length prefix".into()));
    }
    if bytes.len() > core::mem::size_of::<usize>() {
        return Err(EthMptError::InvalidRlp("length overflows usize".into()));
    }
    let mut val = 0usize;
    for &b in bytes {
        val = (val << 8) | (b as usize);
    }
    Ok(val)
}

pub(crate) fn parse_be_u64(bytes: &[u8]) -> Result<u64, EthMptError> {
    if bytes.len() > 8 {
        return Err(EthMptError::InvalidRlp("integer overflows u64".into()));
    }
    if bytes.len() > 1 && bytes[0] == 0 {
        return Err(EthMptError::InvalidRlp(
            "non-canonical integer leading zero".into(),
        ));
    }
    let mut val = 0u64;
    for &b in bytes {
        val = (val << 8) | (b as u64);
    }
    Ok(val)
}

fn encode_len(len: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let be = len.to_be_bytes();
    let first = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    buf.extend_from_slice(&be[first..]);
    buf
}

pub fn encode_rlp_bytes(data: &[u8]) -> Vec<u8> {
    if data.len() == 1 && data[0] < 0x80 {
        return vec![data[0]];
    }
    if data.len() <= 55 {
        let mut out = Vec::with_capacity(1 + data.len());
        out.push(0x80 + data.len() as u8);
        out.extend_from_slice(data);
        out
    } else {
        let len_bytes = encode_len(data.len());
        let mut out = Vec::with_capacity(1 + len_bytes.len() + data.len());
        out.push(0xb7 + len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
        out.extend_from_slice(data);
        out
    }
}

pub fn encode_rlp_list(encoded_items: &[Vec<u8>]) -> Vec<u8> {
    let payload_len: usize = encoded_items.iter().map(|i| i.len()).sum();
    if payload_len <= 55 {
        let mut out = Vec::with_capacity(1 + payload_len);
        out.push(0xc0 + payload_len as u8);
        for item in encoded_items {
            out.extend_from_slice(item);
        }
        out
    } else {
        let len_bytes = encode_len(payload_len);
        let mut out = Vec::with_capacity(1 + len_bytes.len() + payload_len);
        out.push(0xf7 + len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
        for item in encoded_items {
            out.extend_from_slice(item);
        }
        out
    }
}

pub fn encode_rlp_u64(v: u64) -> Vec<u8> {
    if v == 0 {
        return vec![0x80];
    }
    let be = v.to_be_bytes();
    let first = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    encode_rlp_bytes(&be[first..])
}

pub fn encode_rlp_u128(v: u128) -> Vec<u8> {
    if v == 0 {
        return vec![0x80];
    }
    let be = v.to_be_bytes();
    let first = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    encode_rlp_bytes(&be[first..])
}

/// Verified Ethereum execution block header fields extracted from canonical RLP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedExecutionHeader {
    pub block_hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub receipts_root: [u8; 32],
    pub block_number: u64,
    #[serde(default)]
    pub timestamp: u64,
}

fn to_32(bytes: &[u8], field: &str) -> Result<[u8; 32], EthMptError> {
    bytes
        .try_into()
        .map_err(|_| EthMptError::InvalidRlp(format!("{field} must be 32 bytes")))
}

/// Verify `keccak256(rlp_header) == expected_block_hash` and extract canonical roots.
pub fn verify_and_decode_execution_header(
    rlp_header: &[u8],
    expected_block_hash: [u8; 32],
) -> Result<DecodedExecutionHeader, EthMptError> {
    let got_hash = keccak256(rlp_header);
    if got_hash != expected_block_hash {
        return Err(EthMptError::HeaderHashMismatch);
    }
    let item = decode_rlp(rlp_header)?;
    let fields = item.as_list()?;
    if fields.len() < 15 {
        return Err(EthMptError::MalformedHeader);
    }
    let parent_hash = to_32(fields[0].as_bytes()?, "parentHash")?;
    let state_root = to_32(fields[3].as_bytes()?, "stateRoot")?;
    let receipts_root = to_32(fields[5].as_bytes()?, "receiptsRoot")?;
    let block_number = parse_be_u64(fields[8].as_bytes()?)?;
    let timestamp = parse_be_u64(fields[11].as_bytes()?)?;

    Ok(DecodedExecutionHeader {
        block_hash: got_hash,
        parent_hash,
        state_root,
        receipts_root,
        block_number,
        timestamp,
    })
}

fn bytes_to_nibbles(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(b >> 4);
        out.push(b & 0x0f);
    }
    out
}

/// Decode Ethereum Hex-Prefix (compact) path encoding: returns `(nibbles, is_leaf)`.
fn decode_hp(encoded: &[u8]) -> Result<(Vec<u8>, bool), EthMptError> {
    if encoded.is_empty() {
        return Err(EthMptError::InvalidProof("empty HP path".into()));
    }
    let flag = encoded[0] >> 4;
    let mut nibbles = Vec::with_capacity(encoded.len() * 2);
    match flag {
        0 => {
            if (encoded[0] & 0x0f) != 0 {
                return Err(EthMptError::InvalidProof("non-zero even ext pad".into()));
            }
            for &b in &encoded[1..] {
                nibbles.push(b >> 4);
                nibbles.push(b & 0x0f);
            }
            Ok((nibbles, false))
        }
        1 => {
            nibbles.push(encoded[0] & 0x0f);
            for &b in &encoded[1..] {
                nibbles.push(b >> 4);
                nibbles.push(b & 0x0f);
            }
            Ok((nibbles, false))
        }
        2 => {
            if (encoded[0] & 0x0f) != 0 {
                return Err(EthMptError::InvalidProof("non-zero even leaf pad".into()));
            }
            for &b in &encoded[1..] {
                nibbles.push(b >> 4);
                nibbles.push(b & 0x0f);
            }
            Ok((nibbles, true))
        }
        3 => {
            nibbles.push(encoded[0] & 0x0f);
            for &b in &encoded[1..] {
                nibbles.push(b >> 4);
                nibbles.push(b & 0x0f);
            }
            Ok((nibbles, true))
        }
        _ => Err(EthMptError::InvalidProof(format!("invalid HP flag {flag}"))),
    }
}

fn encode_hp(nibbles: &[u8], is_leaf: bool) -> Vec<u8> {
    let odd = nibbles.len() % 2 == 1;
    let flag = (if is_leaf { 2u8 } else { 0u8 }) | (if odd { 1u8 } else { 0u8 });
    let mut out = Vec::with_capacity(1 + nibbles.len() / 2);
    let mut i = 0;
    if odd {
        out.push((flag << 4) | nibbles[0]);
        i = 1;
    } else {
        out.push(flag << 4);
    }
    while i < nibbles.len() {
        out.push((nibbles[i] << 4) | nibbles[i + 1]);
        i += 2;
    }
    out
}

/// Verify an Ethereum Hexary Merkle-Patricia Trie proof for `key` against `root`.
/// Returns `Ok(Some(value))` for inclusion, `Ok(None)` for valid non-inclusion,
/// and `Err(...)` for any malformed or tampered proof.
pub fn verify_mpt_proof(
    root: [u8; 32],
    key: &[u8],
    proof_nodes: &[Vec<u8>],
) -> Result<Option<Vec<u8>>, EthMptError> {
    if root == KECCAK_EMPTY_RLP {
        return Ok(None);
    }
    if proof_nodes.is_empty() {
        return Err(EthMptError::InvalidProof("empty proof for non-empty root".into()));
    }

    let key_nibbles = bytes_to_nibbles(key);
    let mut pos = 0usize;
    let mut expected_hash: Option<[u8; 32]> = Some(root);
    let mut embedded_node: Option<RlpItem> = None;

    let mut node_idx = 0usize;
    let mut steps = 0usize;
    loop {
        steps += 1;
        if steps > 128 {
            return Err(EthMptError::InvalidProof("MPT depth limit exceeded".into()));
        }
        let node = if let Some(emb) = embedded_node.take() {
            emb
        } else {
            let raw = proof_nodes
                .get(node_idx)
                .ok_or_else(|| EthMptError::InvalidProof("proof truncated".into()))?;
            node_idx += 1;
            let want = expected_hash
                .take()
                .ok_or_else(|| EthMptError::InvalidProof("missing expected hash".into()))?;
            if keccak256(raw) != want {
                return Err(EthMptError::InvalidProof(format!(
                    "node #{node_idx} hash mismatch"
                )));
            }
            decode_rlp(raw)?
        };

        let items = node.as_list()?;
        match items.len() {
            17 => {
                if pos == key_nibbles.len() {
                    let val = items[16].as_bytes()?;
                    return Ok(if val.is_empty() {
                        None
                    } else {
                        Some(val.to_vec())
                    });
                }
                let branch = key_nibbles[pos] as usize;
                pos += 1;
                match &items[branch] {
                    RlpItem::Bytes(b) if b.is_empty() => return Ok(None),
                    RlpItem::Bytes(b) if b.len() == 32 => {
                        let mut h = [0u8; 32];
                        h.copy_from_slice(b);
                        expected_hash = Some(h);
                    }
                    RlpItem::List(_) => {
                        embedded_node = Some(items[branch].clone());
                    }
                    _ => {
                        return Err(EthMptError::InvalidProof(
                            "malformed branch child reference".into(),
                        ));
                    }
                }
            }
            2 => {
                let (path, is_leaf) = decode_hp(items[0].as_bytes()?)?;
                let remaining = &key_nibbles[pos..];
                if is_leaf {
                    if path == remaining {
                        return Ok(Some(items[1].as_bytes()?.to_vec()));
                    } else {
                        return Ok(None);
                    }
                } else {
                    if path.is_empty() {
                        return Err(EthMptError::InvalidProof("empty extension path".into()));
                    }
                    if !remaining.starts_with(&path) {
                        return Ok(None);
                    }
                    pos += path.len();
                    match &items[1] {
                        RlpItem::Bytes(b) if b.len() == 32 => {
                            let mut h = [0u8; 32];
                            h.copy_from_slice(b);
                            expected_hash = Some(h);
                        }
                        RlpItem::List(_) => {
                            embedded_node = Some(items[1].clone());
                        }
                        _ => {
                            return Err(EthMptError::InvalidProof(
                                "malformed extension child reference".into(),
                            ));
                        }
                    }
                }
            }
            other => {
                return Err(EthMptError::InvalidProof(format!(
                    "unexpected MPT node length {other}"
                )));
            }
        }
    }
}

/// Verify an EIP-1186 Ethereum account + storage slot proof against `state_root`.
pub fn verify_account_storage_proof(
    state_root: [u8; 32],
    address: [u8; 20],
    slot: [u8; 32],
    account_proof: &[Vec<u8>],
    storage_proof: &[Vec<u8>],
) -> Result<Option<Vec<u8>>, EthMptError> {
    let addr_key = keccak256(&address);
    let Some(acct_rlp) = verify_mpt_proof(state_root, &addr_key, account_proof)? else {
        return Ok(None);
    };
    let acct_item = decode_rlp(&acct_rlp)?;
    let fields = acct_item.as_list()?;
    if fields.len() != 4 {
        return Err(EthMptError::MalformedAccount("expected 4 fields".into()));
    }
    let storage_root_bytes = fields[2].as_bytes()?;
    let storage_root: [u8; 32] = storage_root_bytes
        .try_into()
        .map_err(|_| EthMptError::MalformedAccount("storageHash must be 32 bytes".into()))?;
    let slot_key = keccak256(&slot);
    verify_mpt_proof(storage_root, &slot_key, storage_proof)
}

/// Decoded `ShieldedDeposit` / `ShieldedDepositV2` event verified directly from an Ethereum
/// receipt MPT proof or EIP-1186 `depositCommitments[nonce]` storage proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedShieldedDepositLog {
    pub chain_id: u64,
    pub token: [u8; 20],
    pub sender: [u8; 20],
    pub amount_raw: u128,
    #[serde(default = "default_token_decimals")]
    pub token_decimals: u8,
    pub recipient_sha256: [u8; 32],
    pub nonce: u64,
}

fn default_token_decimals() -> u8 {
    18
}

/// Verify an Ethereum receipt MPT inclusion proof against `receipts_root` and extract
/// a valid, non-reverted `ShieldedDepositV2` (preferred) or legacy `ShieldedDeposit` log
/// emitted by `expected_vault`.
pub fn verify_receipt_deposit_proof(
    receipts_root: [u8; 32],
    tx_index: u64,
    receipt_proof: &[Vec<u8>],
    expected_vault: [u8; 20],
    expected_chain_id: u64,
) -> Result<VerifiedShieldedDepositLog, EthMptError> {
    let key = encode_rlp_u64(tx_index);
    let Some(raw_receipt) = verify_mpt_proof(receipts_root, &key, receipt_proof)? else {
        return Err(EthMptError::InvalidProof("receipt not found in trie".into()));
    };
    // EIP-2718 typed receipts prefix a single type byte in 0x01..=0x7f before the RLP list.
    let rlp_body = match raw_receipt.first() {
        Some(&t) if (0x01..=0x7f).contains(&t) => &raw_receipt[1..],
        _ => &raw_receipt[..],
    };
    let receipt_item = decode_rlp(rlp_body)?;
    let fields = receipt_item.as_list()?;
    if fields.len() != 4 {
        return Err(EthMptError::MalformedReceipt("expected 4 receipt fields".into()));
    }
    let status = fields[0].as_bytes()?;
    if status != [1u8] {
        return Err(EthMptError::ReceiptReverted);
    }
    let logs = fields[3].as_list()?;
    let want_v2 = shielded_deposit_v2_topic0();

    for log_item in logs {
        let log_fields = log_item.as_list()?;
        if log_fields.len() != 3 {
            continue;
        }
        let addr = log_fields[0].as_bytes()?;
        if addr != expected_vault {
            continue;
        }
        let topics = log_fields[1].as_list()?;
        if topics.len() != 4 {
            continue;
        }
        // Strictly require ShieldedDepositV2 (explicit uint8 token_decimals); reject legacy V1 logs.
        if topics[0].as_bytes()? != want_v2 {
            continue;
        }
        let t1 = topics[1].as_bytes()?;
        let t2 = topics[2].as_bytes()?;
        let t3 = topics[3].as_bytes()?;
        if t1.len() != 32 || t2.len() != 32 || t3.len() != 32 {
            continue;
        }
        if t1[..24].iter().any(|&b| b != 0)
            || t2[..12].iter().any(|&b| b != 0)
            || t3[..12].iter().any(|&b| b != 0)
        {
            continue;
        }
        let mut cid_buf = [0u8; 8];
        cid_buf.copy_from_slice(&t1[24..32]);
        let chain_id = u64::from_be_bytes(cid_buf);
        if chain_id != expected_chain_id {
            continue;
        }
        let mut token = [0u8; 20];
        token.copy_from_slice(&t2[12..32]);
        let mut sender = [0u8; 20];
        sender.copy_from_slice(&t3[12..32]);

        let data = log_fields[2].as_bytes()?;
        // (uint256 amount, uint8 decimals, bytes32 recipientPqAddr, uint64 nonce) = 4 * 32 = 128 bytes
        if data.len() != 128 {
            continue;
        }
        if data[..16].iter().any(|&b| b != 0)
            || data[32..63].iter().any(|&b| b != 0)
            || data[96..120].iter().any(|&b| b != 0)
        {
            continue;
        }
        let mut amt_buf = [0u8; 16];
        amt_buf.copy_from_slice(&data[16..32]);
        let amount_raw = u128::from_be_bytes(amt_buf);
        let token_decimals = data[63];
        if amount_raw == 0 || token_decimals > 18 {
            continue;
        }
        let mut recipient_sha256 = [0u8; 32];
        recipient_sha256.copy_from_slice(&data[64..96]);
        let mut nonce_buf = [0u8; 8];
        nonce_buf.copy_from_slice(&data[120..128]);
        let nonce = u64::from_be_bytes(nonce_buf);
        return Ok(VerifiedShieldedDepositLog {
            chain_id,
            token,
            sender,
            amount_raw,
            token_decimals,
            recipient_sha256,
            nonce,
        });
    }

    Err(EthMptError::MissingDepositLog(format!(
        "vault=0x{} chain_id={expected_chain_id}",
        hex::encode(expected_vault)
    )))
}

/// Build an exact Ethereum Hexary MPT over `entries` and return `(root, proof_nodes)`
/// for `target_key`. Used by `pd relay-evm` (to build receipt proofs from block receipts)
/// and by unit tests.
pub fn build_mpt_proof(
    entries: &[(Vec<u8>, Vec<u8>)],
    target_key: &[u8],
) -> Result<([u8; 32], Vec<Vec<u8>>), EthMptError> {
    if entries.is_empty() {
        return Ok((KECCAK_EMPTY_RLP, Vec::new()));
    }
    let nibble_entries: Vec<(Vec<u8>, Vec<u8>)> = entries
        .iter()
        .map(|(k, v)| (bytes_to_nibbles(k), v.clone()))
        .collect();
    let target_nibbles = bytes_to_nibbles(target_key);
    let mut proof = Vec::new();
    let root_ref = build_trie_node(&nibble_entries, Some(&target_nibbles), &mut proof, true);
    let root = match root_ref {
        TrieRef::Empty => KECCAK_EMPTY_RLP,
        TrieRef::Hash(h) => h,
        TrieRef::Embedded(raw) => keccak256(&raw),
    };
    Ok((root, proof))
}

enum TrieRef {
    Empty,
    Embedded(Vec<u8>),
    Hash([u8; 32]),
}

fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

fn wrap_node_ref(raw_rlp: Vec<u8>, is_root: bool, record_proof: bool, proof: &mut Vec<Vec<u8>>) -> TrieRef {
    if is_root || raw_rlp.len() >= 32 {
        let h = keccak256(&raw_rlp);
        if record_proof {
            proof.push(raw_rlp);
        }
        TrieRef::Hash(h)
    } else {
        TrieRef::Embedded(raw_rlp)
    }
}

fn encode_ref_item(r: TrieRef) -> Vec<u8> {
    match r {
        TrieRef::Empty => vec![0x80],
        TrieRef::Embedded(raw) => raw,
        TrieRef::Hash(h) => encode_rlp_bytes(&h),
    }
}

fn build_trie_node(
    entries: &[(Vec<u8>, Vec<u8>)],
    target: Option<&[u8]>,
    proof: &mut Vec<Vec<u8>>,
    is_root: bool,
) -> TrieRef {
    if entries.is_empty() {
        return TrieRef::Empty;
    }
    if entries.len() == 1 {
        let (path, val) = &entries[0];
        let encoded = encode_rlp_list(&[encode_rlp_bytes(&encode_hp(path, true)), encode_rlp_bytes(val)]);
        return wrap_node_ref(encoded, is_root, target.is_some(), proof);
    }
    let mut prefix_len = entries[0].0.len();
    for (k, _) in &entries[1..] {
        prefix_len = prefix_len.min(common_prefix_len(&entries[0].0, k));
    }
    if prefix_len > 0 {
        let prefix = &entries[0].0[..prefix_len];
        let sub_entries: Vec<(Vec<u8>, Vec<u8>)> = entries
            .iter()
            .map(|(k, v)| (k[prefix_len..].to_vec(), v.clone()))
            .collect();
        let child_target = target.and_then(|t| t.strip_prefix(prefix));
        let mut child_proof = Vec::new();
        let child_ref = build_trie_node(&sub_entries, child_target, &mut child_proof, false);
        let encoded = encode_rlp_list(&[
            encode_rlp_bytes(&encode_hp(prefix, false)),
            encode_ref_item(child_ref),
        ]);
        let r = wrap_node_ref(encoded, is_root, target.is_some(), proof);
        proof.extend(child_proof);
        return r;
    }

    // Branch node (16 nibble slots + optional value slot)
    let mut buckets: [Vec<(Vec<u8>, Vec<u8>)>; 16] = Default::default();
    let mut value_slot = Vec::new();
    for (k, v) in entries {
        if k.is_empty() {
            value_slot = v.clone();
        } else {
            buckets[k[0] as usize].push((k[1..].to_vec(), v.clone()));
        }
    }
    let mut items = Vec::with_capacity(17);
    let mut child_proof = Vec::new();
    for n in 0..16 {
        let child_target = target.and_then(|t| {
            if !t.is_empty() && t[0] as usize == n {
                Some(&t[1..])
            } else {
                None
            }
        });
        let r = build_trie_node(&buckets[n], child_target, &mut child_proof, false);
        items.push(encode_ref_item(r));
    }
    items.push(encode_rlp_bytes(&value_slot));
    let encoded = encode_rlp_list(&items);
    let r = wrap_node_ref(encoded, is_root, target.is_some(), proof);
    proof.extend(child_proof);
    r
}

fn parse_hex_field_bytes(s: &str) -> Result<Vec<u8>, EthMptError> {
    let t = s.trim();
    let stripped = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    if stripped.is_empty() {
        return Ok(Vec::new());
    }
    hex::decode(stripped).map_err(|e| EthMptError::InvalidRlp(format!("invalid hex '{t}': {e}")))
}

fn parse_hex_field_u64(s: &str) -> Result<u64, EthMptError> {
    let t = s.trim();
    let stripped = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    if stripped.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(stripped, 16)
        .map_err(|e| EthMptError::InvalidRlp(format!("invalid hex u64 '{t}': {e}")))
}

/// Canonical EIP-2718 receipt bytes from an Ethereum JSON-RPC receipt object
/// (`eth_getBlockReceipts` / `eth_getTransactionReceipt`):
/// `[status_or_state_root, cumulativeGasUsed, logsBloom, logs]` prefixed with the
/// EIP-2718 transaction type byte (`0x01`..=`0x04`) for typed transactions.
pub fn encode_receipt_from_rpc_json(
    status_hex: Option<&str>,
    root_hex: Option<&str>,
    cumulative_gas_used_hex: &str,
    logs_bloom_hex: &str,
    logs: &[(Vec<u8>, Vec<[u8; 32]>, Vec<u8>)],
    tx_type_hex: Option<&str>,
) -> Result<Vec<u8>, EthMptError> {
    let status_or_root = if let Some(st) = status_hex {
        let code = parse_hex_field_u64(st)?;
        if code > 1 {
            return Err(EthMptError::InvalidRlp(format!("invalid receipt status {code}")));
        }
        encode_rlp_u64(code)
    } else if let Some(root) = root_hex {
        let bytes = parse_hex_field_bytes(root)?;
        if bytes.len() != 32 {
            return Err(EthMptError::InvalidRlp("receipt root must be 32 bytes".into()));
        }
        encode_rlp_bytes(&bytes)
    } else {
        return Err(EthMptError::InvalidRlp(
            "receipt missing both status and root".into(),
        ));
    };

    let cum_gas = encode_rlp_u64(parse_hex_field_u64(cumulative_gas_used_hex)?);
    let bloom = parse_hex_field_bytes(logs_bloom_hex)?;
    if bloom.len() != 256 {
        return Err(EthMptError::InvalidRlp(format!(
            "logsBloom must be 256 bytes, got {}",
            bloom.len()
        )));
    }
    let mut encoded_logs = Vec::with_capacity(logs.len());
    for (addr, topics, data) in logs {
        if addr.len() != 20 {
            return Err(EthMptError::InvalidRlp(format!(
                "log address must be 20 bytes, got {}",
                addr.len()
            )));
        }
        let encoded_topics: Vec<Vec<u8>> = topics.iter().map(|t| encode_rlp_bytes(t)).collect();
        encoded_logs.push(encode_rlp_list(&[
            encode_rlp_bytes(addr),
            encode_rlp_list(&encoded_topics),
            encode_rlp_bytes(data),
        ]));
    }
    let payload = encode_rlp_list(&[
        status_or_root,
        cum_gas,
        encode_rlp_bytes(&bloom),
        encode_rlp_list(&encoded_logs),
    ]);

    let tx_type = match tx_type_hex {
        Some(t) if !t.trim().is_empty() => parse_hex_field_u64(t)?,
        _ => 0,
    };
    if (1..=4).contains(&tx_type) {
        let mut out = Vec::with_capacity(1 + payload.len());
        out.push(tx_type as u8);
        out.extend_from_slice(&payload);
        Ok(out)
    } else {
        Ok(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_receipt_v1(status: u8, vault: [u8; 20], chain_id: u64, amount_raw: u128, recip: [u8; 32], nonce: u64, typed: Option<u8>) -> Vec<u8> {
        let mut t1 = [0u8; 32];
        t1[24..32].copy_from_slice(&chain_id.to_be_bytes());
        let mut t2 = [0u8; 32];
        t2[12..32].copy_from_slice(&[0x11; 20]);
        let mut t3 = [0u8; 32];
        t3[12..32].copy_from_slice(&[0x22; 20]);
        let topics = encode_rlp_list(&[
            encode_rlp_bytes(&shielded_deposit_topic0()),
            encode_rlp_bytes(&t1),
            encode_rlp_bytes(&t2),
            encode_rlp_bytes(&t3),
        ]);
        let mut data = [0u8; 96];
        data[16..32].copy_from_slice(&amount_raw.to_be_bytes());
        data[32..64].copy_from_slice(&recip);
        data[88..96].copy_from_slice(&nonce.to_be_bytes());
        let log = encode_rlp_list(&[
            encode_rlp_bytes(&vault),
            topics,
            encode_rlp_bytes(&data),
        ]);
        let receipt_rlp = encode_rlp_list(&[
            encode_rlp_u64(status as u64),
            encode_rlp_u64(21_000),
            encode_rlp_bytes(&[0u8; 256]),
            encode_rlp_list(&[log]),
        ]);
        if let Some(t) = typed {
            let mut out = Vec::with_capacity(1 + receipt_rlp.len());
            out.push(t);
            out.extend_from_slice(&receipt_rlp);
            out
        } else {
            receipt_rlp
        }
    }

    fn mk_receipt(status: u8, vault: [u8; 20], chain_id: u64, amount_raw: u128, decimals: u8, recip: [u8; 32], nonce: u64, typed: Option<u8>) -> Vec<u8> {
        let mut t1 = [0u8; 32];
        t1[24..32].copy_from_slice(&chain_id.to_be_bytes());
        let mut t2 = [0u8; 32];
        t2[12..32].copy_from_slice(&[0x11; 20]);
        let mut t3 = [0u8; 32];
        t3[12..32].copy_from_slice(&[0x22; 20]);
        let topics = encode_rlp_list(&[
            encode_rlp_bytes(&shielded_deposit_v2_topic0()),
            encode_rlp_bytes(&t1),
            encode_rlp_bytes(&t2),
            encode_rlp_bytes(&t3),
        ]);
        let mut data = [0u8; 128];
        data[16..32].copy_from_slice(&amount_raw.to_be_bytes());
        data[63] = decimals;
        data[64..96].copy_from_slice(&recip);
        data[120..128].copy_from_slice(&nonce.to_be_bytes());
        let log = encode_rlp_list(&[
            encode_rlp_bytes(&vault),
            topics,
            encode_rlp_bytes(&data),
        ]);
        let receipt_rlp = encode_rlp_list(&[
            encode_rlp_u64(status as u64),
            encode_rlp_u64(21_000),
            encode_rlp_bytes(&[0u8; 256]),
            encode_rlp_list(&[log]),
        ]);
        if let Some(t) = typed {
            let mut out = Vec::with_capacity(1 + receipt_rlp.len());
            out.push(t);
            out.extend_from_slice(&receipt_rlp);
            out
        } else {
            receipt_rlp
        }
    }

    #[test]
    fn eth_mpt_receipt_deposit_proof_verifies_and_rejects_forgeries() {
        let vault = [0xAB; 20];
        let recip = [0xCD; 32];
        let chain_id = 11_155_111u64;
        let entries = vec![
            (encode_rlp_u64(0), mk_receipt(1, [0x01; 20], chain_id, 10, 18, recip, 1, None)),
            (encode_rlp_u64(1), mk_receipt(1, vault, chain_id, 50_000_000_000_000_000, 18, recip, 42, Some(0x02))),
            (encode_rlp_u64(2), mk_receipt(0, vault, chain_id, 99, 18, recip, 43, Some(0x02))),
            (encode_rlp_u64(3), mk_receipt_v1(1, vault, chain_id, 50_000_000_000_000_000, recip, 44, Some(0x02))),
        ];

        let (root, proof1) = build_mpt_proof(&entries, &encode_rlp_u64(1)).expect("build proof");
        let log = verify_receipt_deposit_proof(root, 1, &proof1, vault, chain_id).expect("verify ok");
        assert_eq!(log.chain_id, chain_id);
        assert_eq!(log.amount_raw, 50_000_000_000_000_000);
        assert_eq!(log.token_decimals, 18);
        assert_eq!(log.recipient_sha256, recip);
        assert_eq!(log.nonce, 42);

        // Legacy V1 ShieldedDeposit logs MUST be rejected.
        let (_, proof3) = build_mpt_proof(&entries, &encode_rlp_u64(3)).expect("build proof 3");
        assert!(matches!(
            verify_receipt_deposit_proof(root, 3, &proof3, vault, chain_id),
            Err(EthMptError::MissingDepositLog(_))
        ));

        // Wrong vault rejected
        assert!(verify_receipt_deposit_proof(root, 1, &proof1, [0x99; 20], chain_id).is_err());
        // Wrong chain_id rejected
        assert!(verify_receipt_deposit_proof(root, 1, &proof1, vault, 1).is_err());

        // Tampered proof node rejected
        let mut tampered = proof1.clone();
        let last = tampered.len() - 1;
        tampered[last][0] ^= 0x01;
        assert!(verify_receipt_deposit_proof(root, 1, &tampered, vault, chain_id).is_err());

        // Reverted tx (status = 0) rejected
        let (_, proof2) = build_mpt_proof(&entries, &encode_rlp_u64(2)).expect("build proof 2");
        assert!(matches!(
            verify_receipt_deposit_proof(root, 2, &proof2, vault, chain_id),
            Err(EthMptError::ReceiptReverted)
        ));
    }

    #[test]
    fn eth_mpt_account_storage_proof_verifies_and_rejects_tampering() {
        let addr = [0x42; 20];
        let slot = [0x77; 32];
        let slot_val = encode_rlp_u64(123_456);
        let (storage_root, storage_proof) =
            build_mpt_proof(&[(keccak256(&slot).to_vec(), slot_val.clone())], &keccak256(&slot))
                .expect("storage trie");
        let acct_rlp = encode_rlp_list(&[
            encode_rlp_u64(5),
            encode_rlp_u128(1_000),
            encode_rlp_bytes(&storage_root),
            encode_rlp_bytes(&[0xEE; 32]),
        ]);
        let (state_root, acct_proof) =
            build_mpt_proof(&[(keccak256(&addr).to_vec(), acct_rlp)], &keccak256(&addr))
                .expect("state trie");

        let got = verify_account_storage_proof(state_root, addr, slot, &acct_proof, &storage_proof)
            .expect("verify storage");
        assert_eq!(got, Some(slot_val));

        let mut bad_storage = storage_proof.clone();
        bad_storage[0][0] ^= 0xff;
        assert!(
            verify_account_storage_proof(state_root, addr, slot, &acct_proof, &bad_storage).is_err()
        );
    }

    #[test]
    fn eth_mpt_execution_header_verifies_hash_and_rejects_mismatch() {
        let parent = [0x11; 32];
        let state_root = [0x22; 32];
        let receipts_root = [0x33; 32];
        let mut fields = Vec::new();
        for i in 0..15 {
            let f = match i {
                0 => encode_rlp_bytes(&parent),
                3 => encode_rlp_bytes(&state_root),
                5 => encode_rlp_bytes(&receipts_root),
                8 => encode_rlp_u64(12_387_658),
                11 => encode_rlp_u64(1_700_000_000),
                _ => encode_rlp_bytes(&[0u8; 32]),
            };
            fields.push(f);
        }
        let rlp = encode_rlp_list(&fields);
        let h = keccak256(&rlp);
        let decoded = verify_and_decode_execution_header(&rlp, h).expect("header ok");
        assert_eq!(decoded.parent_hash, parent);
        assert_eq!(decoded.state_root, state_root);
        assert_eq!(decoded.receipts_root, receipts_root);
        assert_eq!(decoded.block_number, 12_387_658);

        let mut bad = h;
        bad[0] ^= 1;
        assert!(matches!(
            verify_and_decode_execution_header(&rlp, bad),
            Err(EthMptError::HeaderHashMismatch)
        ));
    }

    #[test]
    fn eth_mpt_encode_receipt_from_rpc_json_roundtrips_with_verifier() {
        let vault = [0xAB; 20];
        let sender = [0x11; 20];
        let token = [0x22; 20];
        let recip = [0xCD; 32];
        let chain_id = 11_155_111u64;
        let amount_raw = 250_000_000_000_000_000u128;
        let nonce = 77u64;

        let mut t1 = [0u8; 32];
        t1[24..32].copy_from_slice(&chain_id.to_be_bytes());
        let mut t2 = [0u8; 32];
        t2[12..32].copy_from_slice(&token);
        let mut t3 = [0u8; 32];
        t3[12..32].copy_from_slice(&sender);
        let mut data = [0u8; 128];
        data[16..32].copy_from_slice(&amount_raw.to_be_bytes());
        data[63] = 18;
        data[64..96].copy_from_slice(&recip);
        data[120..128].copy_from_slice(&nonce.to_be_bytes());

        let bloom_hex = format!("0x{}", "00".repeat(256));
        let receipt_ok = encode_receipt_from_rpc_json(
            Some("0x1"),
            None,
            "0x5208",
            &bloom_hex,
            &[(vault.to_vec(), vec![shielded_deposit_v2_topic0(), t1, t2, t3], data.to_vec())],
            Some("0x2"),
        )
        .expect("encode typed 0x2 receipt");
        assert_eq!(receipt_ok[0], 0x02);

        let receipt_reverted = encode_receipt_from_rpc_json(
            Some("0x0"),
            None,
            "0x5208",
            &bloom_hex,
            &[],
            None,
        )
        .expect("encode legacy reverted receipt");
        assert_eq!(receipt_reverted[0], 0xf9); // list prefix, no EIP-2718 byte
        assert_eq!(receipt_reverted[3], 0x80); // status 0 encoded as empty byte string (RLP 0)

        let entries = vec![
            (encode_rlp_u64(0), receipt_reverted),
            (encode_rlp_u64(1), receipt_ok),
        ];
        let (root, proof1) = build_mpt_proof(&entries, &encode_rlp_u64(1)).expect("build proof");
        let log = verify_receipt_deposit_proof(root, 1, &proof1, vault, chain_id).expect("verify");
        assert_eq!(log.chain_id, chain_id);
        assert_eq!(log.token, token);
        assert_eq!(log.amount_raw, amount_raw);
        assert_eq!(log.recipient_sha256, recip);
        assert_eq!(log.nonce, nonce);
    }

    #[test]
    fn rejects_deeply_nested_canonical_long_list_rlp() {
        let mut payload = vec![0x80u8; 60];
        for _ in 0..200 {
            let len = payload.len();
            let len_bytes = (len as u16).to_be_bytes();
            let mut next = Vec::with_capacity(3 + len);
            next.push(0xf9);
            next.extend_from_slice(&len_bytes);
            next.extend_from_slice(&payload);
            payload = next;
        }
        let err = decode_rlp(&payload).expect_err("deep nesting must be rejected");
        assert!(matches!(err, EthMptError::InvalidRlp(_)));
    }

    #[test]
    fn decode_eip1186_storage_word_rejects_leading_zero() {
        let non_canon = encode_rlp_bytes(&[0x00, 0x01]);
        assert!(matches!(
            decode_eip1186_storage_word(&non_canon),
            Err(EthMptError::InvalidProof(_))
        ));
        let zero_word = encode_rlp_bytes(&[]);
        assert_eq!(decode_eip1186_storage_word(&zero_word).unwrap(), [0u8; 32]);
        let canon = encode_rlp_bytes(&[0x01, 0x02]);
        let mut expected = [0u8; 32];
        expected[30..32].copy_from_slice(&[0x01, 0x02]);
        assert_eq!(decode_eip1186_storage_word(&canon).unwrap(), expected);
    }
}
