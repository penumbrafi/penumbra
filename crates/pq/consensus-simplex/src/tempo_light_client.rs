//! Offline Commonware Simplex BLS12-381 `MinSig` Light Client for **Tempo**
//! (`CHAIN_ID_TEMPO_MODERATO = 42431`, `CHAIN_ID_TEMPO_MAINNET = 4217`).
//!
//! Because Tempo uses Commonware's threshold Simplex consensus with DKG resharing across
//! epochs, its 96-byte BLS12-381 `MinSig` network public key stays constant. Verifying
//! deterministic sub-second finality for a Tempo block requires **only 134 bytes** and two
//! BLS12-381 pairing checks (~1.5 ms via `blst::min_sig`) — zero validator-set tracking and
//! zero Ethereum Beacon sync committees:
//!
//! ```text
//! cert = varint(epoch) || varint(view) || varint(parent_view) || digest(32B)
//!        || vote_sig_g1(48B) || seed_sig_g1(48B)
//! ```
//!
//! Once finalized, `TempoHeader` RLP (`[general_gas_limit, shared_gas_limit,
//! timestamp_millis_part, inner_eth_header, consensus_context?]`) binds `state_root` and
//! `receipts_root` to `digest`, enabling:
//! 1. **Native TIP-20 `TransferWithMemo` receipt MPT proofs** (zero wrapper contract needed).
//! 2. **`PenumbraV2BridgeVaultV2` EIP-1186 storage proofs** via `eth_mpt::verify_deposit_storage_proof`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use blst::min_sig::{PublicKey, Signature};
use blst::BLST_ERROR;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::eth_mpt::{self, RlpItem};
use crate::evm_bridge::CHAIN_ID_TEMPO_MODERATO;

/// Published Tempo Moderato testnet (`chain_id = 42431`) Commonware BLS12-381 `MinSig` identity.
pub const TEMPO_MODERATO_FROM_EPOCH: u64 = 1747;
pub const TEMPO_MODERATO_IDENTITY_HEX: &str = "967ae1a6d3ddbe5cb0fe5e6fc58e74249787b4a277619b549fed6609d04660540dd2449cd7174def35e40f544e5ad72d15d064191a205ed6e0c49619c68f975108b614d0d51def9a8416a10a07c4193bea0cbbc4252ec1b33f21095a5d7aa590";

/// Published Tempo Mainnet (`chain_id = 4217`) Commonware BLS12-381 `MinSig` identity.
pub const TEMPO_MAINNET_FROM_EPOCH: u64 = 2042;
pub const TEMPO_MAINNET_IDENTITY_HEX: &str = "8627d33753b0d90a8eae75363d6b393ab9204076545b3af6caf831903e4bedde4374f1106551b481fb5ea35e59d51c92165c963881c718216e3e4570a307c08885af55c274f19488f709afe021ca3d9e567138ab097860d9146e895407bea182";

/// Tempo consensus base namespace (`tempoxyz/tempo/crates/consensus/src/config.rs`).
pub const TEMPO_CONSENSUS_NAMESPACE: &[u8] = b"TEMPO";

/// Commonware `G1_MESSAGE` DST for BLS12-381 `MinSig` (signatures in G1, pubkeys in G2).
pub const COMMONWARE_G1_MESSAGE_DST: &[u8] = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_";

pub const MAX_CACHED_TEMPO_HEADERS: usize = 512;

#[derive(Debug, Error)]
pub enum TempoLcError {
    #[error("malformed varint in Commonware certificate")]
    BadVarint,
    #[error("certificate truncated or has trailing bytes")]
    BadCertificateLength,
    #[error("invalid BLS12-381 MinSig public key: {0}")]
    BadPublicKey(String),
    #[error("invalid BLS12-381 MinSig signature: {0}")]
    BadSignature(String),
    #[error("Commonware finalize vote signature verification failed")]
    InvalidVoteSignature,
    #[error("Commonware round seed signature verification failed")]
    InvalidSeedSignature,
    #[error("certificate epoch {got} precedes trusted identity epoch {min}")]
    EpochBeforeIdentity { got: u64, min: u64 },
    #[error("invalid Tempo header RLP: {0}")]
    BadHeaderRlp(String),
    #[error("Tempo header hash mismatch: cert={expected}, header={got}")]
    HeaderDigestMismatch { expected: String, got: String },
    #[error("MPT receipt proof failed: {0}")]
    MptProof(String),
    #[error("receipt missing or reverted (status != 1)")]
    ReceiptReverted,
    #[error("TIP-20 TransferWithMemo log not found for expected token/recipient")]
    MissingTransferWithMemoLog,
    #[error("I/O error: {0}")]
    Io(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedTempoFinalization {
    pub epoch: u64,
    pub view: u64,
    pub parent_view: u64,
    pub digest: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TempoVerifiedHeader {
    pub block_number: u64,
    pub block_hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub receipts_root: [u8; 32],
    pub timestamp: u64,
    pub epoch: u64,
    pub view: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedTip20Transfer {
    pub token: [u8; 20],
    pub from: [u8; 20],
    pub to: [u8; 20],
    pub amount_raw: u128,
    pub memo: [u8; 32],
}

/// `keccak256("TransferWithMemo(address,address,uint256,bytes32)")`
pub fn tip20_transfer_with_memo_topic0() -> [u8; 32] {
    eth_mpt::keccak256(b"TransferWithMemo(address,address,uint256,bytes32)")
}

/// Decode a canonical unsigned LEB128 varint matching `commonware-codec`.
pub fn read_varint_u64(buf: &[u8], cursor: &mut usize) -> Result<u64, TempoLcError> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let Some(&byte) = buf.get(*cursor) else {
            return Err(TempoLcError::BadVarint);
        };
        *cursor += 1;
        let low = (byte & 0x7f) as u64;
        if shift == 63 && low > 1 {
            return Err(TempoLcError::BadVarint);
        }
        val |= low << shift;
        if byte & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
    }
    Err(TempoLcError::BadVarint)
}

fn write_varint_usize(mut v: usize, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

/// Commonware `union_unique(namespace, msg)` = `varint(namespace.len()) || namespace || msg`.
pub fn union_unique(namespace: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + namespace.len() + msg.len());
    write_varint_usize(namespace.len(), &mut out);
    out.extend_from_slice(namespace);
    out.extend_from_slice(msg);
    out
}

/// Parse and cryptographically verify a Commonware Simplex BLS12-381 `MinSig` VRF finalization
/// certificate against the chain's constant 96-byte G2 network identity.
pub fn parse_and_verify_tempo_finalization(
    cert_bytes: &[u8],
    identity_g2: &[u8; 96],
    base_namespace: &[u8],
) -> Result<VerifiedTempoFinalization, TempoLcError> {
    let mut cur = 0usize;
    let epoch = read_varint_u64(cert_bytes, &mut cur)?;
    let view = read_varint_u64(cert_bytes, &mut cur)?;
    let round_end = cur;
    let parent_view = read_varint_u64(cert_bytes, &mut cur)?;
    if cur + 32 + 48 + 48 != cert_bytes.len() {
        return Err(TempoLcError::BadCertificateLength);
    }
    let digest_start = cur;
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&cert_bytes[digest_start..digest_start + 32]);
    let proposal_end = digest_start + 32;
    let vote_sig_bytes = &cert_bytes[proposal_end..proposal_end + 48];
    let seed_sig_bytes = &cert_bytes[proposal_end + 48..proposal_end + 96];

    let round_bytes = &cert_bytes[0..round_end];
    let proposal_bytes = &cert_bytes[0..proposal_end];

    let pk = PublicKey::from_bytes(identity_g2)
        .map_err(|e| TempoLcError::BadPublicKey(format!("{e:?}")))?;
    let vote_sig = Signature::from_bytes(vote_sig_bytes)
        .map_err(|e| TempoLcError::BadSignature(format!("vote: {e:?}")))?;
    let seed_sig = Signature::from_bytes(seed_sig_bytes)
        .map_err(|e| TempoLcError::BadSignature(format!("seed: {e:?}")))?;

    let mut finalize_ns = base_namespace.to_vec();
    finalize_ns.extend_from_slice(b"_FINALIZE");
    let finalize_msg = union_unique(&finalize_ns, proposal_bytes);
    if vote_sig.verify(true, &finalize_msg, COMMONWARE_G1_MESSAGE_DST, &[], &pk, true)
        != BLST_ERROR::BLST_SUCCESS
    {
        return Err(TempoLcError::InvalidVoteSignature);
    }

    let mut seed_ns = base_namespace.to_vec();
    seed_ns.extend_from_slice(b"_SEED");
    let seed_msg = union_unique(&seed_ns, round_bytes);
    if seed_sig.verify(true, &seed_msg, COMMONWARE_G1_MESSAGE_DST, &[], &pk, true)
        != BLST_ERROR::BLST_SUCCESS
    {
        return Err(TempoLcError::InvalidSeedSignature);
    }

    Ok(VerifiedTempoFinalization {
        epoch,
        view,
        parent_view,
        digest,
    })
}

fn rlp_to_bytes32(item: &RlpItem, field: &str) -> Result<[u8; 32], TempoLcError> {
    let b = item
        .as_bytes()
        .map_err(|e| TempoLcError::BadHeaderRlp(format!("{field}: {e}")))?;
    if b.len() != 32 {
        return Err(TempoLcError::BadHeaderRlp(format!(
            "{field} expected 32 bytes, got {}",
            b.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(b);
    Ok(out)
}

fn rlp_to_u64(item: &RlpItem, field: &str) -> Result<u64, TempoLcError> {
    let b = item
        .as_bytes()
        .map_err(|e| TempoLcError::BadHeaderRlp(format!("{field}: {e}")))?;
    if b.len() > 8 {
        return Err(TempoLcError::BadHeaderRlp(format!("{field} overflows u64")));
    }
    let mut out = 0u64;
    for &byte in b {
        out = (out << 8) | (byte as u64);
    }
    Ok(out)
}

fn rlp_to_u128(item: &RlpItem) -> Result<u128, TempoLcError> {
    let b = item
        .as_bytes()
        .map_err(|e| TempoLcError::MptProof(e.to_string()))?;
    if b.len() > 32 {
        return Err(TempoLcError::MptProof("uint256 word > 32 bytes".into()));
    }
    let slice = if b.len() > 16 {
        if b[..b.len() - 16].iter().any(|&x| x != 0) {
            return Err(TempoLcError::MptProof("TIP-20 amount overflows u128".into()));
        }
        &b[b.len() - 16..]
    } else {
        b
    };
    let mut val = 0u128;
    for &byte in slice {
        val = (val << 8) | (byte as u128);
    }
    Ok(val)
}

/// Decode a Tempo RLP header:
/// `rlp([general_gas_limit, shared_gas_limit, timestamp_millis_part, inner_eth_header, consensus_context?])`
pub fn decode_tempo_header_rlp(
    header_rlp: &[u8],
    epoch: u64,
    view: u64,
) -> Result<TempoVerifiedHeader, TempoLcError> {
    let block_hash = eth_mpt::keccak256(header_rlp);
    let outer = eth_mpt::decode_rlp(header_rlp)
        .map_err(|e| TempoLcError::BadHeaderRlp(e.to_string()))?;
    let items = outer
        .as_list()
        .map_err(|e| TempoLcError::BadHeaderRlp(e.to_string()))?;
    if items.len() != 4 && items.len() != 5 {
        return Err(TempoLcError::BadHeaderRlp(format!(
            "expected 4 or 5 outer TempoHeader fields, got {}",
            items.len()
        )));
    }
    let inner = items[3]
        .as_list()
        .map_err(|e| TempoLcError::BadHeaderRlp(format!("inner header: {e}")))?;
    if inner.len() < 12 {
        return Err(TempoLcError::BadHeaderRlp(format!(
            "inner eth header too short: {} fields",
            inner.len()
        )));
    }
    let parent_hash = rlp_to_bytes32(&inner[0], "parentHash")?;
    let state_root = rlp_to_bytes32(&inner[3], "stateRoot")?;
    let receipts_root = rlp_to_bytes32(&inner[5], "receiptsRoot")?;
    let block_number = rlp_to_u64(&inner[8], "number")?;
    let timestamp = rlp_to_u64(&inner[11], "timestamp")?;
    Ok(TempoVerifiedHeader {
        block_number,
        block_hash,
        parent_hash,
        state_root,
        receipts_root,
        timestamp,
        epoch,
        view,
    })
}

/// Verify a native TIP-20 `TransferWithMemo(address,address,uint256,bytes32)` event directly
/// inside Tempo's `receiptsRoot` MPT — zero wrapper contract needed.
pub fn verify_tempo_tip20_transfer_receipt_proof(
    receipts_root: [u8; 32],
    tx_index: u64,
    proof_nodes: &[Vec<u8>],
    expected_token: [u8; 20],
    expected_to: [u8; 20],
) -> Result<VerifiedTip20Transfer, TempoLcError> {
    let key = eth_mpt::encode_rlp_u64(tx_index);
    let raw_receipt = eth_mpt::verify_mpt_proof(receipts_root, &key, proof_nodes)
        .map_err(|e| TempoLcError::MptProof(e.to_string()))?
        .ok_or_else(|| TempoLcError::MptProof("receipt not found in MPT".into()))?;
    // Strip optional EIP-2718 typed transaction receipt prefix byte (< 0xc0).
    let rlp_slice = if let Some(&first) = raw_receipt.first() {
        if first < 0xc0 {
            &raw_receipt[1..]
        } else {
            &raw_receipt[..]
        }
    } else {
        return Err(TempoLcError::MptProof("empty receipt bytes".into()));
    };
    let receipt_item =
        eth_mpt::decode_rlp(rlp_slice).map_err(|e| TempoLcError::MptProof(e.to_string()))?;
    let fields = receipt_item
        .as_list()
        .map_err(|e| TempoLcError::MptProof(e.to_string()))?;
    if fields.len() < 4 {
        return Err(TempoLcError::MptProof("receipt has fewer than 4 fields".into()));
    }
    let status = rlp_to_u64(&fields[0], "receipt.status")?;
    if status != 1 {
        return Err(TempoLcError::ReceiptReverted);
    }
    let logs = fields[3]
        .as_list()
        .map_err(|e| TempoLcError::MptProof(format!("receipt.logs: {e}")))?;
    let want_topic0 = tip20_transfer_with_memo_topic0();

    for log_item in logs {
        let Ok(log_fields) = log_item.as_list() else {
            continue;
        };
        if log_fields.len() < 3 {
            continue;
        }
        let Ok(addr) = log_fields[0].as_bytes() else {
            continue;
        };
        if addr.len() != 20 || addr != expected_token {
            continue;
        }
        let Ok(topics) = log_fields[1].as_list() else {
            continue;
        };
        if topics.len() < 4 {
            continue;
        }
        let (Ok(t0), Ok(t1), Ok(t2), Ok(t3)) = (
            topics[0].as_bytes(),
            topics[1].as_bytes(),
            topics[2].as_bytes(),
            topics[3].as_bytes(),
        ) else {
            continue;
        };
        if t0.len() != 32 || t1.len() != 32 || t2.len() != 32 || t3.len() != 32 {
            continue;
        }
        if t0 != want_topic0 || &t2[12..32] != expected_to {
            continue;
        }
        let data = log_fields[2]
            .as_bytes()
            .map_err(|e| TempoLcError::MptProof(format!("log.data: {e}")))?;
        let amount_raw = if data.len() == 32 {
            if data[..16].iter().any(|&x| x != 0) {
                return Err(TempoLcError::MptProof("TIP-20 amount overflows u128".into()));
            }
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&data[16..32]);
            u128::from_be_bytes(arr)
        } else {
            rlp_to_u128(&log_fields[2])?
        };
        if amount_raw == 0 {
            continue;
        }
        let mut from = [0u8; 20];
        from.copy_from_slice(&t1[12..32]);
        let mut memo = [0u8; 32];
        memo.copy_from_slice(t3);
        return Ok(VerifiedTip20Transfer {
            token: expected_token,
            from,
            to: expected_to,
            amount_raw,
            memo,
        });
    }
    Err(TempoLcError::MissingTransferWithMemoLog)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TempoLightClientStore {
    pub chain_id: u64,
    pub network_identity_hex: String,
    pub from_epoch: u64,
    pub latest_epoch: u64,
    pub latest_view: u64,
    pub finalized_block_number: u64,
    pub verified_headers: BTreeMap<u64, TempoVerifiedHeader>,
    pub claimed_deposits: BTreeSet<String>,
    pub recipient_hints: BTreeMap<String, String>,
    pub total_verified_headers: u64,
    pub total_verified_deposits: u64,
}

impl TempoLightClientStore {
    pub fn default_moderato() -> Self {
        Self {
            chain_id: CHAIN_ID_TEMPO_MODERATO,
            network_identity_hex: TEMPO_MODERATO_IDENTITY_HEX.to_string(),
            from_epoch: TEMPO_MODERATO_FROM_EPOCH,
            latest_epoch: 0,
            latest_view: 0,
            finalized_block_number: 0,
            verified_headers: BTreeMap::new(),
            claimed_deposits: BTreeSet::new(),
            recipient_hints: BTreeMap::new(),
            total_verified_headers: 0,
            total_verified_deposits: 0,
        }
    }

    pub fn load_or_init_moderato(path: &Path) -> Self {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return Self::default_moderato();
        };
        serde_json::from_str(&raw).unwrap_or_else(|_| Self::default_moderato())
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn identity_bytes(&self) -> Result<[u8; 96], TempoLcError> {
        let raw = hex::decode(self.network_identity_hex.trim().trim_start_matches("0x"))
            .map_err(|e| TempoLcError::BadPublicKey(e.to_string()))?;
        raw.try_into()
            .map_err(|_| TempoLcError::BadPublicKey("expected 96-byte G2 MinSig identity".into()))
    }

    pub fn verify_and_store_header(
        &mut self,
        cert_bytes: &[u8],
        header_rlp: &[u8],
    ) -> Result<TempoVerifiedHeader, TempoLcError> {
        let id_bytes = self.identity_bytes()?;
        let cert = parse_and_verify_tempo_finalization(
            cert_bytes,
            &id_bytes,
            TEMPO_CONSENSUS_NAMESPACE,
        )?;
        if cert.epoch < self.from_epoch {
            return Err(TempoLcError::EpochBeforeIdentity {
                got: cert.epoch,
                min: self.from_epoch,
            });
        }
        let hdr = decode_tempo_header_rlp(header_rlp, cert.epoch, cert.view)?;
        if hdr.block_hash != cert.digest {
            return Err(TempoLcError::HeaderDigestMismatch {
                expected: hex::encode(cert.digest),
                got: hex::encode(hdr.block_hash),
            });
        }
        if (hdr.epoch, hdr.view) > (self.latest_epoch, self.latest_view) {
            self.latest_epoch = hdr.epoch;
            self.latest_view = hdr.view;
        }
        if hdr.block_number > self.finalized_block_number {
            self.finalized_block_number = hdr.block_number;
        }
        self.verified_headers.insert(hdr.block_number, hdr.clone());
        self.total_verified_headers = self.total_verified_headers.saturating_add(1);
        while self.verified_headers.len() > MAX_CACHED_TEMPO_HEADERS {
            if let Some(&oldest) = self.verified_headers.keys().next() {
                self.verified_headers.remove(&oldest);
            } else {
                break;
            }
        }
        Ok(hdr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exact 134-byte live finalization certificate pulled from `https://rpc.moderato.tempo.xyz`
    /// (`consensus_getLatest` at block `0x30f1b88`, epoch 2376, view 137, parentView 136).
    const LIVE_MODERATO_CERT_HEX: &str = "c812890188019c4deff39caf1cfdb39a12651e04f61bed678e489c93e618f1a7da211500e20b83867c7caff69e305c2412ffd69f3c6a51ef7fe00f8adb426e73453d97091e349d3183147fa8b853357c828ff685d787930983ce29bedb5dd013801396062878f093b22b5b5db4f0fa310398b2bc32bc91cbf7a5993b3996d8630c73a6950711";

    #[test]
    fn verifies_real_live_tempo_moderato_commonware_certificate() {
        let cert = hex::decode(LIVE_MODERATO_CERT_HEX).unwrap();
        let id: [u8; 96] = hex::decode(TEMPO_MODERATO_IDENTITY_HEX)
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(cert.len(), 134);

        let verified =
            parse_and_verify_tempo_finalization(&cert, &id, TEMPO_CONSENSUS_NAMESPACE).unwrap();
        assert_eq!(verified.epoch, 2376);
        assert_eq!(verified.view, 137);
        assert_eq!(verified.parent_view, 136);
        assert_eq!(
            hex::encode(verified.digest),
            "9c4deff39caf1cfdb39a12651e04f61bed678e489c93e618f1a7da211500e20b"
        );

        // Flipping 1 bit in digest, vote_sig, or seed_sig MUST fail!
        let mut bad_digest = cert.clone();
        bad_digest[10] ^= 0x01;
        assert!(parse_and_verify_tempo_finalization(&bad_digest, &id, TEMPO_CONSENSUS_NAMESPACE).is_err());

        let mut bad_vote = cert.clone();
        bad_vote[45] ^= 0x01;
        assert!(parse_and_verify_tempo_finalization(&bad_vote, &id, TEMPO_CONSENSUS_NAMESPACE).is_err());

        let mut bad_seed = cert.clone();
        bad_seed[100] ^= 0x01;
        assert!(parse_and_verify_tempo_finalization(&bad_seed, &id, TEMPO_CONSENSUS_NAMESPACE).is_err());
    }

    #[test]
    fn decodes_tempo_header_rlp_and_rejects_digest_mismatch() {
        let parent = [0x11u8; 32];
        let state = [0x22u8; 32];
        let receipts = [0x33u8; 32];
        let inner_fields = vec![
            eth_mpt::encode_rlp_bytes(&parent),
            eth_mpt::encode_rlp_bytes(&[0u8; 32]),
            eth_mpt::encode_rlp_bytes(&[0u8; 20]),
            eth_mpt::encode_rlp_bytes(&state),
            eth_mpt::encode_rlp_bytes(&[0u8; 32]),
            eth_mpt::encode_rlp_bytes(&receipts),
            eth_mpt::encode_rlp_bytes(&[0u8; 256]),
            eth_mpt::encode_rlp_u64(0),
            eth_mpt::encode_rlp_u64(51_321_000),
            eth_mpt::encode_rlp_u64(500_000_000),
            eth_mpt::encode_rlp_u64(1_000_000),
            eth_mpt::encode_rlp_u64(1_767_000_000),
        ];
        let inner = eth_mpt::encode_rlp_list(&inner_fields);
        let outer = eth_mpt::encode_rlp_list(&[
            eth_mpt::encode_rlp_u64(30_000_000),
            eth_mpt::encode_rlp_u64(0),
            eth_mpt::encode_rlp_u64(269),
            inner,
        ]);
        let hdr = decode_tempo_header_rlp(&outer, 2376, 137).unwrap();
        assert_eq!(hdr.block_number, 51_321_000);
        assert_eq!(hdr.parent_hash, parent);
        assert_eq!(hdr.state_root, state);
        assert_eq!(hdr.receipts_root, receipts);
        assert_eq!(hdr.block_hash, eth_mpt::keccak256(&outer));

        // Live cert digest != synthetic header hash -> store rejects cleanly
        let mut store = TempoLightClientStore::default_moderato();
        let cert = hex::decode(LIVE_MODERATO_CERT_HEX).unwrap();
        assert!(matches!(
            store.verify_and_store_header(&cert, &outer),
            Err(TempoLcError::HeaderDigestMismatch { .. })
        ));
    }

    #[test]
    fn verifies_tip20_transfer_with_memo_receipt_mpt_proof() {
        let token = [0x20u8; 20];
        let from = [0xAAu8; 20];
        let to = [0xBBu8; 20];
        let memo = [0xCCu8; 32];
        let amount_raw = 25_000_000u128; // 25.00 pathUSD (6 decimals)

        let mut t1 = [0u8; 32];
        t1[12..32].copy_from_slice(&from);
        let mut t2 = [0u8; 32];
        t2[12..32].copy_from_slice(&to);
        let mut data = [0u8; 32];
        data[16..32].copy_from_slice(&amount_raw.to_be_bytes());

        let topics = eth_mpt::encode_rlp_list(&[
            eth_mpt::encode_rlp_bytes(&tip20_transfer_with_memo_topic0()),
            eth_mpt::encode_rlp_bytes(&t1),
            eth_mpt::encode_rlp_bytes(&t2),
            eth_mpt::encode_rlp_bytes(&memo),
        ]);
        let log_rlp = eth_mpt::encode_rlp_list(&[
            eth_mpt::encode_rlp_bytes(&token),
            topics,
            eth_mpt::encode_rlp_bytes(&data),
        ]);
        let logs = eth_mpt::encode_rlp_list(&[log_rlp]);
        let mut receipt = vec![0x02u8]; // EIP-2718 typed receipt prefix
        receipt.extend_from_slice(&eth_mpt::encode_rlp_list(&[
            eth_mpt::encode_rlp_u64(1),
            eth_mpt::encode_rlp_u64(50_000),
            eth_mpt::encode_rlp_bytes(&[0u8; 256]),
            logs,
        ]));

        let key = eth_mpt::encode_rlp_u64(0);
        let (root, proof) = eth_mpt::build_mpt_proof(&[(key.clone(), receipt)], &key).unwrap();
        let parsed =
            verify_tempo_tip20_transfer_receipt_proof(root, 0, &proof, token, to).unwrap();
        assert_eq!(parsed.token, token);
        assert_eq!(parsed.from, from);
        assert_eq!(parsed.to, to);
        assert_eq!(parsed.amount_raw, amount_raw);
        assert_eq!(parsed.memo, memo);

        // Wrong recipient MUST fail
        assert!(matches!(
            verify_tempo_tip20_transfer_receipt_proof(root, 0, &proof, token, [0x99u8; 20]),
            Err(TempoLcError::MissingTransferWithMemoLog)
        ));
    }
}
