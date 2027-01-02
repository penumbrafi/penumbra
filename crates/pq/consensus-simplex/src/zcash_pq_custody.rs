//! Stake-Weighted Zcash NU8 / Zakura v7 Post-Quantum Bonsai (`ZPQ-B2SB-160`) Custody.
//!
//! Implements **ZIP 273** (Post-Quantum Transparent Protocol), **ZIP 274** (Bonsai `ZPQ-B2SB-160`
//! stateless hash-based signatures), and **ZIP 316 Rev 2** (`tu`/`tutest`/`turegtest` PQ addresses)
//! directly replacing interactive discrete-log RedPallas FROST + DKG for Zcash L1 vaults:
//! - **Zero FROST, zero DKG, zero nonce-reuse risk:** Each validator holds an independent
//!   40-byte `ZPQ-B2SB-160` Bonsai public key (`7,812 B` raw signature with implicit
//!   `SIGHASH_ALL`, signing context `b"ZcashT"`, and `BLAKE2b-256` personalized
//!   `b"ZcashIP273Script"` script commitment).
//! - **Exact stake-weighted quorum in-script:** Validator stakes are normalized to integer basis
//!   points summing to `10_000` (Hamilton largest-remainder apportionment) and enforced directly
//!   by the committed Zcash v7 PQ script using `OP_CHECKPQSIG`, `OP_IF`/`OP_ENDIF`,
//!   `OP_TOALTSTACK`/`OP_FROMALTSTACK`, `OP_ADD`, and `OP_GREATERTHANOREQUAL`.
//! - **Multi-shard scaling (`>15` / `>20` validators):** Active sets larger than a single vault's
//!   standard sigop limit are deterministically snake-drafted across disjoint stake-balanced shards.
//! - **1-round stateless signing & epoch rotation:** Rotating stakes or validator keys requires
//!   zero resharing ceremony — the epoch `e` weighted quorum simply signs a sweep tx moving the
//!   vault `PqOutput` to the epoch `e + 1` commitment.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use bech32::{FromBase32 as _, ToBase32 as _, Variant};
use penumbra_pq_pool::blake3_hash;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use thiserror::Error;
use zeroize::{Zeroize as _, Zeroizing};
use zpq_blake2_160::{KeyMode, SigningKey};

/// ZIP 273 PQ commitment format byte (`0`).
pub const ZCASH_PQ_FORMAT_0: u8 = 0;
/// ZIP 274 Bonsai (`ZPQ-B2SB-160`) scheme byte (`1`).
pub const ZCASH_PQ_SCHEME_BONSAI: u8 = 1;
/// ZIP 316 Rev 2 PQ receiver typecode (`0x04`).
pub const ZIP316_PQ_TYPECODE: u8 = 0x04;
/// ZIP 316 Rev 2 PQ receiver length (`1` scheme byte + `32` commitment bytes).
pub const ZIP316_PQ_RECEIVER_LEN: usize = 33;
/// ZIP 316 padding length (HRP zero-padded to 16 bytes).
const ZIP316_HRP_PAD_LEN: usize = 16;
/// Maximum accepted ZIP 316 PQ address length in characters.
pub const MAX_PQ_ADDRESS_LEN: usize = 256;

/// ZIP 273 / Zakura v7 PQ script opcodes.
pub const OP_0: u8 = 0x00;
pub const OP_PUSHDATA1: u8 = 0x4c;
pub const OP_PUSHDATA2: u8 = 0x4d;
pub const OP_1NEGATE: u8 = 0x4f;
pub const OP_1: u8 = 0x51;
pub const OP_16: u8 = 0x60;
pub const OP_IF: u8 = 0x63;
pub const OP_ENDIF: u8 = 0x68;
pub const OP_TOALTSTACK: u8 = 0x6b;
pub const OP_FROMALTSTACK: u8 = 0x6c;
pub const OP_ADD: u8 = 0x93;
pub const OP_NUMEQUAL: u8 = 0x9c;
pub const OP_GREATERTHANOREQUAL: u8 = 0xa2;
/// Refused legacy signature opcodes inside v7 PQ scripts (`0xac..=0xaf`).
pub const OP_CHECKSIG: u8 = 0xac;
pub const OP_CHECKMULTISIGVERIFY: u8 = 0xaf;
/// ZIP 273 post-quantum signature checking opcodes.
pub const OP_CHECKPQSIG: u8 = 0xba;
pub const OP_CHECKPQSIGVERIFY: u8 = 0xbb;
pub const OP_CHECKPQSIGADD: u8 = 0xbc;

/// ZIP 273 format 0 `BLAKE2b-256` script commitment personalization (Zakura v1.9.3).
pub const ZCASH_PQ_COMMITMENT_PERSONALIZATION: &[u8; 16] = b"ZcashIP273Script";
/// ZIP 273 fixed 6-byte ASCII signing context across all networks/schemes.
pub const ZCASH_PQ_SIGNING_CONTEXT: &[u8] = b"ZcashT";
/// Implicit `SIGHASH_ALL` type accepted by Zakura v7 PQ sighash variant 0.
pub const SIGHASH_ALL_BYTE: u8 = 0x01;

/// Compute the ZIP 273 / Zakura v1.9.3 format 0 script commitment:
/// `BLAKE2b-256(personal = b"ZcashIP273Script", body)`.
pub fn zcash_pq_script_commitment(body: &[u8]) -> [u8; 32] {
    let digest = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(ZCASH_PQ_COMMITMENT_PERSONALIZATION)
        .hash(body);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_bytes());
    out
}

/// Conservative standard P2SH/PQ sigop bound for default shard sizing.
pub const MAX_STANDARD_PQ_SIGOPS: usize = 15;
/// Zakura v7 standard PQ signature-check cap (`a_pq_input_with_twenty_checks_is_standard`).
pub const MAX_STANDARD_PQ_CHECKS: usize = 20;
/// Consensus maximum non-push opcodes per PQ script body.
pub const MAX_CONSENSUS_PQ_OPS: usize = 201;
/// Consensus maximum PQ script body size in bytes.
pub const MAX_PQ_BODY_BYTES: usize = 10_000;
/// Consensus maximum single PQ input push argument size in bytes (one raw Bonsai signature).
pub const MAX_PQ_ARGUMENT_BYTES: usize = 7_812;
/// Consensus maximum serialized PQ spending input script size in bytes (`170 KiB`).
pub const MAX_PQ_INPUT_SCRIPT_BYTES: usize = 170 * 1024;

/// Serialized `ZPQ-B2SB-160` public key size (`40` bytes).
pub const ZPQ_BONSAI_PK_BYTES: usize = zpq_blake2_160::PUBLIC_KEY_BYTES;
/// Raw `ZPQ-B2SB-160` signature size (`7,812` bytes; implicit `SIGHASH_ALL`, no trailing byte).
pub const ZPQ_BONSAI_SIG_BYTES: usize = zpq_blake2_160::SIGNATURE_BYTES;
/// Encoded v7 `PqOutput` size (`8` value + `1` format + `1` scheme + `32` commitment = `42` bytes).
pub const PQ_OUTPUT_BYTES: usize = 42;

/// Normalized basis points per vault (`100.00%`).
pub const TOTAL_WEIGHT_BPS: u32 = 10_000;
/// Default strict `> 2/3` BFT supermajority threshold in basis points (`66.67%`).
pub const DEFAULT_QUORUM_THRESHOLD_BPS: u32 = 6_667;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ZcashPqCustodyError {
    #[error("invalid Zcash PQ network '{0}' (expected mainnet, testnet, or regtest)")]
    InvalidNetwork(String),
    #[error("invalid ZIP-316 PQ address: {0}")]
    InvalidAddress(String),
    #[error("invalid validator set: {0}")]
    InvalidValidatorSet(String),
    #[error("invalid threshold_bps {0} (must be in 1..=10000)")]
    InvalidThreshold(u32),
    #[error("invalid shard size {0} (must be in 1..={MAX_STANDARD_PQ_CHECKS})")]
    InvalidShardSize(usize),
    #[error("unsupported sighash type 0x{0:02x} (only SIGHASH_ALL 0x01 is allowed)")]
    UnsupportedSighashType(u8),
    #[error("signing failed: {0}")]
    SigningFailed(String),
    #[error("invalid signature for validator {validator_index}")]
    InvalidSignature { validator_index: usize },
    #[error("insufficient weighted quorum: signed {signed_bps} bps < threshold {threshold_bps} bps")]
    InsufficientWeight { signed_bps: u32, threshold_bps: u32 },
    #[error("push data length {0} exceeds script limit")]
    PushTooLarge(usize),
    #[error("script body size {0} exceeds MAX_PQ_BODY_BYTES ({MAX_PQ_BODY_BYTES})")]
    BodyTooLarge(usize),
    #[error("script verification failed: {0}")]
    ScriptFailed(String),
    #[error("epoch rotation mismatch: {0}")]
    RotationMismatch(String),
}

/// Target Zcash network for ZIP-316 Rev 2 `tu` PQ addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ZcashPqNetwork {
    Mainnet,
    Testnet,
    Regtest,
}

impl ZcashPqNetwork {
    pub fn parse_str(s: &str) -> Result<Self, ZcashPqCustodyError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "main" | "mainnet" => Ok(Self::Mainnet),
            "test" | "testnet" => Ok(Self::Testnet),
            "regtest" => Ok(Self::Regtest),
            other => Err(ZcashPqCustodyError::InvalidNetwork(other.to_string())),
        }
    }

    pub const fn hrp(self) -> &'static str {
        match self {
            Self::Mainnet => "tu",
            Self::Testnet => "tutest",
            Self::Regtest => "turegtest",
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Regtest => "regtest",
        }
    }

    fn from_hrp(hrp: &str) -> Option<Self> {
        match hrp {
            "tu" => Some(Self::Mainnet),
            "tutest" => Some(Self::Testnet),
            "turegtest" => Some(Self::Regtest),
            _ => None,
        }
    }
}

/// Encode a 32-byte Bonsai (`ZPQ-B2SB-160`) script commitment as a canonical lowercase
/// ZIP-316 Revision 2 `tu` / `tutest` / `turegtest` PQ address.
pub fn encode_pq_address(
    network: ZcashPqNetwork,
    commitment: &[u8; 32],
) -> Result<String, ZcashPqCustodyError> {
    let hrp = network.hrp();
    let mut raw = [0u8; 2 + ZIP316_PQ_RECEIVER_LEN + ZIP316_HRP_PAD_LEN];
    raw[0] = ZIP316_PQ_TYPECODE;
    raw[1] = ZIP316_PQ_RECEIVER_LEN as u8;
    raw[2] = ZCASH_PQ_SCHEME_BONSAI;
    raw[3..35].copy_from_slice(commitment);
    // ZIP 316 trailing 16-byte HRP padding: ASCII HRP bytes followed by zero bytes.
    raw[35..35 + hrp.len()].copy_from_slice(hrp.as_bytes());
    f4jumble::f4jumble_mut(&mut raw)
        .map_err(|e| ZcashPqCustodyError::InvalidAddress(format!("f4jumble failed: {e:?}")))?;
    bech32::encode(hrp, raw.to_base32(), Variant::Bech32m)
        .map_err(|e| ZcashPqCustodyError::InvalidAddress(format!("bech32m encode failed: {e}")))
}

/// Decode and strictly validate a canonical ZIP-316 Revision 2 bare PQ address holding a single
/// Bonsai (`scheme = 0x01`) receiver.
pub fn decode_pq_address(addr: &str) -> Result<(ZcashPqNetwork, [u8; 32]), ZcashPqCustodyError> {
    if addr.is_empty() || addr.len() > MAX_PQ_ADDRESS_LEN {
        return Err(ZcashPqCustodyError::InvalidAddress(format!(
            "length {} outside 1..={MAX_PQ_ADDRESS_LEN}",
            addr.len()
        )));
    }
    let (hrp, data, variant) = bech32::decode(addr)
        .map_err(|e| ZcashPqCustodyError::InvalidAddress(format!("bech32 decode failed: {e}")))?;
    if variant != Variant::Bech32m {
        return Err(ZcashPqCustodyError::InvalidAddress(
            "expected Bech32m variant".into(),
        ));
    }
    let network = ZcashPqNetwork::from_hrp(&hrp)
        .ok_or_else(|| ZcashPqCustodyError::InvalidAddress(format!("unknown HRP '{hrp}'")))?;
    let mut raw = Vec::<u8>::from_base32(&data)
        .map_err(|e| ZcashPqCustodyError::InvalidAddress(format!("base32 decode failed: {e}")))?;
    let expected_len = 2 + ZIP316_PQ_RECEIVER_LEN + ZIP316_HRP_PAD_LEN;
    if raw.len() != expected_len {
        return Err(ZcashPqCustodyError::InvalidAddress(format!(
            "unexpected payload length {} (expected {expected_len})",
            raw.len()
        )));
    }
    f4jumble::f4jumble_inv_mut(&mut raw)
        .map_err(|e| ZcashPqCustodyError::InvalidAddress(format!("f4jumble_inv failed: {e:?}")))?;
    let mut expected_pad = [0u8; ZIP316_HRP_PAD_LEN];
    expected_pad[..hrp.len()].copy_from_slice(hrp.as_bytes());
    if raw[35..51] != expected_pad {
        return Err(ZcashPqCustodyError::InvalidAddress(
            "invalid ZIP-316 HRP padding".into(),
        ));
    }
    if raw[0] != ZIP316_PQ_TYPECODE || raw[1] != ZIP316_PQ_RECEIVER_LEN as u8 {
        return Err(ZcashPqCustodyError::InvalidAddress(format!(
            "unexpected TLV header (0x{:02x}, {})",
            raw[0], raw[1]
        )));
    }
    if raw[2] != ZCASH_PQ_SCHEME_BONSAI {
        return Err(ZcashPqCustodyError::InvalidAddress(format!(
            "unsupported PQ scheme 0x{:02x}",
            raw[2]
        )));
    }
    let mut commitment = [0u8; 32];
    commitment.copy_from_slice(&raw[3..35]);
    Ok((network, commitment))
}

/// Key lifetime profile for `ZPQ-B2SB-160`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ZpqKeyMode {
    /// Regular signer (512 one-time keys prepared in the top tree; fast keygen).
    Regular,
    /// Custody signer (65,536 one-time keys prepared in the top tree; long lifetime).
    Custody,
}

impl From<ZpqKeyMode> for KeyMode {
    fn from(mode: ZpqKeyMode) -> Self {
        match mode {
            ZpqKeyMode::Regular => Self::Regular,
            ZpqKeyMode::Custody => Self::Custody,
        }
    }
}

fn domain_blake3(context: &[u8], data: &[u8]) -> [u8; 32] {
    blake3_hash(context, data)
}

/// Stateless validator signer holding a `ZPQ-B2SB-160` Bonsai key.
pub struct BonsaiValidatorSigner {
    sk: SigningKey,
    pk: [u8; ZPQ_BONSAI_PK_BYTES],
}

impl BonsaiValidatorSigner {
    /// Deterministically derive a `ZPQ-B2SB-160` keypair from a 32-byte validator seed,
    /// zeroizing all temporary secret buffers before returning.
    pub fn from_seed(seed: &[u8; 32], mode: ZpqKeyMode) -> Self {
        let mut s1 = Zeroizing::new(domain_blake3(b"penumbra2-zcash-zpq-b2sb-secret-v1", seed));
        let mut s2 = Zeroizing::new(domain_blake3(b"penumbra2-zcash-zpq-b2sb-secret2-v1", seed));
        let mut p1 = Zeroizing::new(domain_blake3(b"penumbra2-zcash-zpq-b2sb-pkseed-v1", seed));
        let mut secret = [0u8; 40];
        secret[..32].copy_from_slice(&*s1);
        secret[32..40].copy_from_slice(&s2[..8]);
        let mut pk_seed = [0u8; 20];
        pk_seed.copy_from_slice(&p1[..20]);

        let sk = SigningKey::from_seed(mode.into(), &mut secret, pk_seed);
        // Defensive wipe in case upstream did not zero every byte.
        secret.zeroize();
        s1.zeroize();
        s2.zeroize();
        p1.zeroize();
        let pk = sk.public_key();
        Self { sk, pk }
    }

    pub fn public_key(&self) -> [u8; ZPQ_BONSAI_PK_BYTES] {
        self.pk
    }

    /// Sign a 32-byte Zcash v7 PQ transaction sighash under context `b"ZcashT"`, returning the
    /// exact raw `7,812`-byte signature (Zakura v1.9.3 implicit `SIGHASH_ALL`, no trailing byte).
    pub fn sign_sighash(
        &self,
        sighash: &[u8; 32],
        sighash_type: u8,
    ) -> Result<Vec<u8>, ZcashPqCustodyError> {
        if sighash_type != SIGHASH_ALL_BYTE {
            return Err(ZcashPqCustodyError::UnsupportedSighashType(sighash_type));
        }
        let sig = self
            .sk
            .sign(sighash, ZCASH_PQ_SIGNING_CONTEXT)
            .map_err(|e| ZcashPqCustodyError::SigningFailed(e.to_string()))?;
        Ok(sig.to_vec())
    }
}

/// Verify a raw `7,812`-byte `ZPQ-B2SB-160` signature (implicit `SIGHASH_ALL`, no trailing
/// sighash-type byte) against a 40-byte public key and 32-byte v7 sighash under `b"ZcashT"`.
pub fn verify_zpq_sig_arg(
    pk: &[u8; ZPQ_BONSAI_PK_BYTES],
    sighash: &[u8; 32],
    sig_bytes: &[u8],
) -> bool {
    if sig_bytes.len() != ZPQ_BONSAI_SIG_BYTES {
        return false;
    }
    let Ok(sig_arr): Result<&[u8; ZPQ_BONSAI_SIG_BYTES], _> = sig_bytes.try_into() else {
        return false;
    };
    zpq_blake2_160::verify(pk, sighash, ZCASH_PQ_SIGNING_CONTEXT, sig_arr)
}

/// Encode `data` with the shortest canonical Bitcoin/Zcash Script push opcode.
pub fn encode_minimal_push(data: &[u8]) -> Result<Vec<u8>, ZcashPqCustodyError> {
    let mut out = Vec::with_capacity(data.len() + 3);
    match data {
        [] => out.push(OP_0),
        [b] if (1..=16).contains(b) => out.push(0x50 + b),
        [0x81] => out.push(OP_1NEGATE),
        bytes if bytes.len() <= 0x4b => {
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
        bytes if bytes.len() <= 0xff => {
            out.push(OP_PUSHDATA1);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
        bytes if bytes.len() <= 0xffff => {
            out.push(OP_PUSHDATA2);
            out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(bytes);
        }
        bytes => return Err(ZcashPqCustodyError::PushTooLarge(bytes.len())),
    }
    Ok(out)
}

/// Encode a signed integer as minimal `CScriptNum` bytes pushed via minimal opcode.
pub fn encode_script_num(n: i64) -> Vec<u8> {
    if n == 0 {
        return vec![OP_0];
    }
    if (1..=16).contains(&n) {
        return vec![0x50 + n as u8];
    }
    if n == -1 {
        return vec![OP_1NEGATE];
    }
    let neg = n < 0;
    let mut abs = n.unsigned_abs();
    let mut bytes = Vec::with_capacity(9);
    while abs > 0 {
        bytes.push((abs & 0xff) as u8);
        abs >>= 8;
    }
    if let Some(last) = bytes.last_mut() {
        if *last & 0x80 != 0 {
            bytes.push(if neg { 0x80 } else { 0x00 });
        } else if neg {
            *last |= 0x80;
        }
    }
    encode_minimal_push(&bytes).unwrap_or_else(|_| vec![OP_0])
}

fn decode_script_num(bytes: &[u8]) -> Result<i64, ZcashPqCustodyError> {
    if bytes.is_empty() {
        return Ok(0);
    }
    if bytes.len() > 4 {
        return Err(ZcashPqCustodyError::ScriptFailed(format!(
            "script number overflow ({} bytes)",
            bytes.len()
        )));
    }
    // Check minimal encoding (same rule as Bitcoin/Zcash CScriptNum).
    let last = bytes[bytes.len() - 1];
    if last & 0x7f == 0 && (bytes.len() <= 1 || bytes[bytes.len() - 2] & 0x80 == 0) {
        return Err(ZcashPqCustodyError::ScriptFailed(
            "non-minimal script number encoding".into(),
        ));
    }
    let mut result: i64 = 0;
    for (i, &b) in bytes.iter().enumerate() {
        result |= (b as i64) << (8 * i);
    }
    if last & 0x80 != 0 {
        let sign_mask = 0x80i64 << (8 * (bytes.len() - 1));
        return Ok(-(result & !sign_mask));
    }
    Ok(result)
}

fn encode_script_num_bytes_minimal(n: i64) -> Vec<u8> {
    if n == 0 {
        return Vec::new();
    }
    let neg = n < 0;
    let mut abs = n.unsigned_abs();
    let mut bytes = Vec::with_capacity(9);
    while abs > 0 {
        bytes.push((abs & 0xff) as u8);
        abs >>= 8;
    }
    if let Some(last) = bytes.last_mut() {
        if *last & 0x80 != 0 {
            bytes.push(if neg { 0x80 } else { 0x00 });
        } else if neg {
            *last |= 0x80;
        }
    }
    bytes
}

fn cast_to_bool(bytes: &[u8]) -> bool {
    for (i, &b) in bytes.iter().enumerate() {
        if b != 0 {
            // Negative zero (0x80 in the MSB byte only) is false.
            if i == bytes.len() - 1 && b == 0x80 {
                return false;
            }
            return true;
        }
    }
    false
}

/// Public validator descriptor for a stake-weighted Bonsai vault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqValidatorKey {
    pub validator_index: usize,
    pub stake: u64,
    #[serde(with = "pk40_hex_serde")]
    pub bonsai_pk: [u8; ZPQ_BONSAI_PK_BYTES],
}

/// Deterministic normalized member entry inside a [`WeightedBonsaiVault`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeightedBonsaiMember {
    pub validator_index: usize,
    pub stake: u64,
    pub weight_bps: u32,
    #[serde(with = "pk40_hex_serde")]
    pub bonsai_pk: [u8; ZPQ_BONSAI_PK_BYTES],
}

mod pk40_hex_serde {
    use super::ZPQ_BONSAI_PK_BYTES;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(pk: &[u8; ZPQ_BONSAI_PK_BYTES], s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        s.serialize_str(&hex::encode(pk))
    }

    pub fn deserialize<'de, D>(d: D) -> Result<[u8; ZPQ_BONSAI_PK_BYTES], D::Error>
    where
        D: Deserializer<'de>,
    {
        let h = String::deserialize(d)?;
        let raw = hex::decode(h.trim()).map_err(serde::de::Error::custom)?;
        raw.as_slice()
            .try_into()
            .map_err(|_| serde::de::Error::custom("bonsai_pk must be exactly 40 bytes"))
    }
}

/// Assembled Zcash v7 PQ input unlock script ready for broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssembledPqSpend {
    pub unlock_script: Vec<u8>,
    pub signed_weight_bps: u32,
    pub signer_count: usize,
}

/// Result of verifying a Zcash v7 weighted PQ script spend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPqSpend {
    pub sigop_count: usize,
    pub op_count: usize,
    pub body_len: usize,
    pub verified_signatures: usize,
    pub script_commitment: [u8; 32],
}

/// Deterministically normalize positive stakes into integer basis points summing to
/// `TOTAL_WEIGHT_BPS = 10_000` using Hamilton (largest-remainder) apportionment, guaranteeing
/// every validator receives at least `1` bps whenever `stakes.len() <= 10_000`.
fn apportion_weights_bps(stakes: &[u64]) -> Result<Vec<u32>, ZcashPqCustodyError> {
    let n = stakes.len();
    if n == 0 || n > TOTAL_WEIGHT_BPS as usize {
        return Err(ZcashPqCustodyError::InvalidValidatorSet(format!(
            "cannot apportion {n} validators into {TOTAL_WEIGHT_BPS} bps"
        )));
    }
    let total_stake: u128 = stakes.iter().map(|&s| s as u128).sum();
    if total_stake == 0 {
        return Err(ZcashPqCustodyError::InvalidValidatorSet(
            "total stake must be > 0".into(),
        ));
    }
    let mut base = Vec::with_capacity(n);
    let mut rems: Vec<(usize, u128)> = Vec::with_capacity(n);
    let mut sum: u32 = 0;
    for (i, &stake) in stakes.iter().enumerate() {
        if stake == 0 {
            return Err(ZcashPqCustodyError::InvalidValidatorSet(format!(
                "validator at sorted slot {i} has zero stake"
            )));
        }
        let numer = (stake as u128) * (TOTAL_WEIGHT_BPS as u128);
        let q = (numer / total_stake) as u32;
        let r = numer % total_stake;
        base.push(q);
        rems.push((i, r));
        sum = sum.saturating_add(q);
    }
    let leftover = TOTAL_WEIGHT_BPS.saturating_sub(sum) as usize;
    // Tie-break deterministically by earlier sorted slot index (higher stake, lower validator_index).
    rems.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    for &(idx, _) in rems.iter().take(leftover) {
        base[idx] = base[idx].saturating_add(1);
    }
    // Guarantee every active validator holds >= 1 bps (stealing from the largest weight if needed).
    for i in 0..n {
        if base[i] == 0 {
            let Some((donor_idx, _)) = base
                .iter()
                .enumerate()
                .filter(|(_, &w)| w > 1)
                .max_by_key(|&(idx, &w)| (w, Reverse(idx)))
            else {
                return Err(ZcashPqCustodyError::InvalidValidatorSet(
                    "unable to guarantee >= 1 bps per validator".into(),
                ));
            };
            base[donor_idx] -= 1;
            base[i] = 1;
        }
    }
    debug_assert_eq!(base.iter().sum::<u32>(), TOTAL_WEIGHT_BPS);
    Ok(base)
}

/// Exact stake-weighted Zcash NU8 / Zakura v7 Bonsai (`ZPQ-B2SB-160`) vault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeightedBonsaiVault {
    pub epoch: u64,
    pub shard_index: u32,
    pub total_shards: u32,
    pub network: ZcashPqNetwork,
    pub threshold_bps: u32,
    pub members: Vec<WeightedBonsaiMember>,
    pub script_body: Vec<u8>,
    pub script_commitment: [u8; 32],
    pub pq_address: String,
    pub sigop_count: usize,
    pub op_count: usize,
}

impl WeightedBonsaiVault {
    /// Construct a deterministic stake-weighted Bonsai vault locking funds to the exact
    /// ZIP-273 script:
    ///
    /// ```text
    /// OP_0 OP_TOALTSTACK
    /// <pk_1> OP_CHECKPQSIG OP_IF OP_FROMALTSTACK <w_1> OP_ADD OP_TOALTSTACK OP_ENDIF
    /// ...
    /// <pk_m> OP_CHECKPQSIG OP_IF OP_FROMALTSTACK <w_m> OP_ADD OP_TOALTSTACK OP_ENDIF
    /// OP_FROMALTSTACK <threshold_bps> OP_GREATERTHANOREQUAL
    /// ```
    pub fn from_validators(
        epoch: u64,
        shard_index: u32,
        total_shards: u32,
        network: ZcashPqNetwork,
        validators: &[PqValidatorKey],
        threshold_bps: Option<u32>,
    ) -> Result<Self, ZcashPqCustodyError> {
        if total_shards == 0 || shard_index >= total_shards {
            return Err(ZcashPqCustodyError::InvalidShardSize(shard_index as usize));
        }
        if validators.is_empty() {
            return Err(ZcashPqCustodyError::InvalidValidatorSet(
                "validator set cannot be empty".into(),
            ));
        }
        if validators.len() > MAX_STANDARD_PQ_CHECKS {
            return Err(ZcashPqCustodyError::InvalidShardSize(validators.len()));
        }
        let threshold_bps = threshold_bps.unwrap_or(DEFAULT_QUORUM_THRESHOLD_BPS);
        if threshold_bps == 0 || threshold_bps > TOTAL_WEIGHT_BPS {
            return Err(ZcashPqCustodyError::InvalidThreshold(threshold_bps));
        }

        let mut seen_idx = BTreeSet::new();
        let mut seen_pk = BTreeSet::new();
        for v in validators {
            if v.stake == 0 {
                return Err(ZcashPqCustodyError::InvalidValidatorSet(format!(
                    "validator {} has zero stake",
                    v.validator_index
                )));
            }
            if v.bonsai_pk == [0u8; ZPQ_BONSAI_PK_BYTES] {
                return Err(ZcashPqCustodyError::InvalidValidatorSet(format!(
                    "validator {} has all-zero bonsai_pk",
                    v.validator_index
                )));
            }
            if !seen_idx.insert(v.validator_index) {
                return Err(ZcashPqCustodyError::InvalidValidatorSet(format!(
                    "duplicate validator_index {}",
                    v.validator_index
                )));
            }
            if !seen_pk.insert(v.bonsai_pk) {
                return Err(ZcashPqCustodyError::InvalidValidatorSet(format!(
                    "duplicate bonsai_pk for validator {}",
                    v.validator_index
                )));
            }
        }

        let mut sorted = validators.to_vec();
        sorted.sort_by(|a, b| {
            b.stake
                .cmp(&a.stake)
                .then_with(|| a.validator_index.cmp(&b.validator_index))
                .then_with(|| a.bonsai_pk.cmp(&b.bonsai_pk))
        });

        let stakes: Vec<u64> = sorted.iter().map(|v| v.stake).collect();
        let weights = apportion_weights_bps(&stakes)?;

        let mut members = Vec::with_capacity(sorted.len());
        let mut body = Vec::with_capacity(sorted.len() * 54 + 12);
        let mut op_count = 0usize;

        body.push(OP_0);
        body.push(OP_TOALTSTACK);
        op_count += 1;

        for (v, weight_bps) in sorted.into_iter().zip(weights.into_iter()) {
            let pk_push = encode_minimal_push(&v.bonsai_pk)?;
            body.extend_from_slice(&pk_push);
            body.push(OP_CHECKPQSIG);
            body.push(OP_IF);
            body.push(OP_FROMALTSTACK);
            body.extend_from_slice(&encode_script_num(i64::from(weight_bps)));
            body.push(OP_ADD);
            body.push(OP_TOALTSTACK);
            body.push(OP_ENDIF);
            op_count += 6; // CHECKPQSIG, IF, FROMALTSTACK, ADD, TOALTSTACK, ENDIF

            members.push(WeightedBonsaiMember {
                validator_index: v.validator_index,
                stake: v.stake,
                weight_bps,
                bonsai_pk: v.bonsai_pk,
            });
        }

        body.push(OP_FROMALTSTACK);
        body.extend_from_slice(&encode_script_num(i64::from(threshold_bps)));
        body.push(OP_GREATERTHANOREQUAL);
        op_count += 2;

        if body.len() > MAX_PQ_BODY_BYTES {
            return Err(ZcashPqCustodyError::BodyTooLarge(body.len()));
        }
        if op_count > MAX_CONSENSUS_PQ_OPS {
            return Err(ZcashPqCustodyError::ScriptFailed(format!(
                "op_count {op_count} exceeds MAX_CONSENSUS_PQ_OPS ({MAX_CONSENSUS_PQ_OPS})"
            )));
        }

        let script_commitment = zcash_pq_script_commitment(&body);
        let pq_address = encode_pq_address(network, &script_commitment)?;
        let sigop_count = members.len();

        Ok(Self {
            epoch,
            shard_index,
            total_shards,
            network,
            threshold_bps,
            members,
            script_body: body,
            script_commitment,
            pq_address,
            sigop_count,
            op_count,
        })
    }

    /// Encode a 42-byte v7 `PqOutput`: `value_zats[8 LE] || format=0 || scheme=1 || commitment[32]`.
    pub fn pq_output_bytes(&self, value_zats: u64) -> [u8; PQ_OUTPUT_BYTES] {
        let mut out = [0u8; PQ_OUTPUT_BYTES];
        out[..8].copy_from_slice(&value_zats.to_le_bytes());
        out[8] = ZCASH_PQ_FORMAT_0;
        out[9] = ZCASH_PQ_SCHEME_BONSAI;
        out[10..42].copy_from_slice(&self.script_commitment);
        out
    }

    /// Total basis-point weight of a set of validator indices belonging to this vault.
    pub fn weight_of_validators(&self, indices: &BTreeSet<usize>) -> u32 {
        self.members
            .iter()
            .filter(|m| indices.contains(&m.validator_index))
            .fold(0u32, |acc, m| acc.saturating_add(m.weight_bps))
    }

    /// Assemble a canonical Zcash v7 PQ `unlock_script` from collected per-validator raw
    /// `7,812`-byte signatures (implicit `SIGHASH_ALL`). Verifies every provided signature before
    /// assembly and places missing signers as 1-byte `OP_0` slots in reverse member order so
    /// member 0 sits on top of the stack.
    pub fn assemble_unlock_script(
        &self,
        sighash: &[u8; 32],
        sigs_by_validator: &BTreeMap<usize, Vec<u8>>,
    ) -> Result<AssembledPqSpend, ZcashPqCustodyError> {
        let mut signed_weight_bps = 0u32;
        let mut signer_count = 0usize;
        let mut verified_slots: Vec<Option<&[u8]>> = Vec::with_capacity(self.members.len());

        for m in &self.members {
            if let Some(sig) = sigs_by_validator.get(&m.validator_index) {
                if !verify_zpq_sig_arg(&m.bonsai_pk, sighash, sig) {
                    return Err(ZcashPqCustodyError::InvalidSignature {
                        validator_index: m.validator_index,
                    });
                }
                signed_weight_bps = signed_weight_bps.saturating_add(m.weight_bps);
                signer_count += 1;
                verified_slots.push(Some(sig.as_slice()));
            } else {
                verified_slots.push(None);
            }
        }

        if signed_weight_bps < self.threshold_bps {
            return Err(ZcashPqCustodyError::InsufficientWeight {
                signed_bps: signed_weight_bps,
                threshold_bps: self.threshold_bps,
            });
        }

        let mut unlock = Vec::with_capacity(
            signer_count * (ZPQ_BONSAI_SIG_BYTES + 3) + self.script_body.len() + 4,
        );
        // Push bottom-to-top: last member first, member 0 last (top of stack).
        for slot in verified_slots.into_iter().rev() {
            match slot {
                Some(sig) => unlock.extend_from_slice(&encode_minimal_push(sig)?),
                None => unlock.push(OP_0),
            }
        }
        // Final push reveals the committed script body.
        unlock.extend_from_slice(&encode_minimal_push(&self.script_body)?);

        Ok(AssembledPqSpend {
            unlock_script: unlock,
            signed_weight_bps,
            signer_count,
        })
    }

    /// Independently parse and execute a Zcash v7 PQ `unlock_script` against `self.script_commitment`
    /// and `sighash`, enforcing minimal pushes, zero refused legacy opcodes, sigop/opcode budgets,
    /// and real `ZPQ-B2SB-160` Bonsai signature verification.
    pub fn verify_weighted_pq_spend(
        &self,
        sighash: &[u8; 32],
        unlock_script: &[u8],
    ) -> Result<VerifiedPqSpend, ZcashPqCustodyError> {
        if unlock_script.len() > MAX_PQ_INPUT_SCRIPT_BYTES {
            return Err(ZcashPqCustodyError::ScriptFailed(format!(
                "unlock_script length {} exceeds MAX_PQ_INPUT_SCRIPT_BYTES ({MAX_PQ_INPUT_SCRIPT_BYTES})",
                unlock_script.len()
            )));
        }
        let mut stack = parse_push_only_script(unlock_script)?;
        let body = stack
            .pop()
            .ok_or_else(|| ZcashPqCustodyError::ScriptFailed("empty unlock_script".into()))?;
        if body.len() > MAX_PQ_BODY_BYTES {
            return Err(ZcashPqCustodyError::BodyTooLarge(body.len()));
        }
        for (idx, item) in stack.iter().enumerate() {
            if item.len() > MAX_PQ_ARGUMENT_BYTES {
                return Err(ZcashPqCustodyError::ScriptFailed(format!(
                    "argument {idx} length {} exceeds MAX_PQ_ARGUMENT_BYTES ({MAX_PQ_ARGUMENT_BYTES})",
                    item.len()
                )));
            }
        }
        let body_hash = zcash_pq_script_commitment(&body);
        if !bool::from(body_hash.as_slice().ct_eq(&self.script_commitment)) {
            return Err(ZcashPqCustodyError::ScriptFailed(
                "revealed script body BLAKE2b-256 commitment does not match PqOutput commitment"
                    .into(),
            ));
        }

        let (sigop_count, op_count, verified_signatures) =
            eval_pq_script_body(&body, &mut stack, sighash, unlock_script.len())?;

        if verified_signatures.saturating_mul(ZPQ_BONSAI_SIG_BYTES) > unlock_script.len() {
            return Err(ZcashPqCustodyError::ScriptFailed(format!(
                "PQ CheckBudget exceeded: {verified_signatures} * {ZPQ_BONSAI_SIG_BYTES} > {}",
                unlock_script.len()
            )));
        }

        if stack.len() != 1 {
            return Err(ZcashPqCustodyError::ScriptFailed(format!(
                "expected 1 stack element after execution, got {}",
                stack.len()
            )));
        }
        if !cast_to_bool(&stack[0]) {
            return Err(ZcashPqCustodyError::ScriptFailed(
                "script evaluated to false (quorum threshold not met)".into(),
            ));
        }

        Ok(VerifiedPqSpend {
            sigop_count,
            op_count,
            body_len: body.len(),
            verified_signatures,
            script_commitment: self.script_commitment,
        })
    }
}

/// Disjoint stake-balanced multi-shard vault set scaling past the 15-sigop standard relay limit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardedWeightedBonsaiCustody {
    pub epoch: u64,
    pub network: ZcashPqNetwork,
    pub max_validators_per_shard: usize,
    pub shards: Vec<WeightedBonsaiVault>,
}

impl ShardedWeightedBonsaiCustody {
    /// Partition `validators` deterministically into balanced shards of at most
    /// `max_validators_per_shard` (`1..=20`, recommended `15`). Zero validator overlap across shards.
    pub fn from_validators(
        epoch: u64,
        network: ZcashPqNetwork,
        validators: &[PqValidatorKey],
        max_validators_per_shard: usize,
        threshold_bps: Option<u32>,
    ) -> Result<Self, ZcashPqCustodyError> {
        if validators.is_empty() {
            return Err(ZcashPqCustodyError::InvalidValidatorSet(
                "validator set cannot be empty".into(),
            ));
        }
        if max_validators_per_shard == 0 || max_validators_per_shard > MAX_STANDARD_PQ_CHECKS {
            return Err(ZcashPqCustodyError::InvalidShardSize(
                max_validators_per_shard,
            ));
        }

        let mut sorted = validators.to_vec();
        sorted.sort_by(|a, b| {
            b.stake
                .cmp(&a.stake)
                .then_with(|| a.validator_index.cmp(&b.validator_index))
                .then_with(|| a.bonsai_pk.cmp(&b.bonsai_pk))
        });

        let num_shards = (sorted.len() + max_validators_per_shard - 1) / max_validators_per_shard;
        let mut buckets: Vec<Vec<PqValidatorKey>> = vec![Vec::new(); num_shards];
        // Snake-draft apportionment balances stake across shards deterministically.
        for (pos, v) in sorted.into_iter().enumerate() {
            let round = pos / num_shards;
            let offset = pos % num_shards;
            let shard_idx = if round % 2 == 0 {
                offset
            } else {
                num_shards - 1 - offset
            };
            buckets[shard_idx].push(v);
        }

        let mut shards = Vec::with_capacity(num_shards);
        for (shard_idx, bucket) in buckets.into_iter().enumerate() {
            shards.push(WeightedBonsaiVault::from_validators(
                epoch,
                shard_idx as u32,
                num_shards as u32,
                network,
                &bucket,
                threshold_bps,
            )?);
        }

        Ok(Self {
            epoch,
            network,
            max_validators_per_shard,
            shards,
        })
    }
}

/// Deterministic epoch-to-epoch vault sweep plan (zero DKG, zero key resharing).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochRotationPlan {
    pub network: ZcashPqNetwork,
    pub from_epoch: u64,
    pub to_epoch: u64,
    pub shard_index: u32,
    pub total_shards: u32,
    pub from_commitment: [u8; 32],
    pub to_commitment: [u8; 32],
    pub from_address: String,
    pub to_address: String,
}

impl EpochRotationPlan {
    pub fn new(
        old_vault: &WeightedBonsaiVault,
        new_vault: &WeightedBonsaiVault,
    ) -> Result<Self, ZcashPqCustodyError> {
        if old_vault.network != new_vault.network {
            return Err(ZcashPqCustodyError::RotationMismatch(
                "cannot rotate across different Zcash networks".into(),
            ));
        }
        if old_vault.shard_index != new_vault.shard_index {
            return Err(ZcashPqCustodyError::RotationMismatch(format!(
                "shard index mismatch: old={} vs new={}",
                old_vault.shard_index, new_vault.shard_index
            )));
        }
        if old_vault.total_shards != new_vault.total_shards {
            return Err(ZcashPqCustodyError::RotationMismatch(format!(
                "total shards mismatch: old={} vs new={}",
                old_vault.total_shards, new_vault.total_shards
            )));
        }
        if old_vault.script_commitment == new_vault.script_commitment {
            return Err(ZcashPqCustodyError::RotationMismatch(
                "new vault script commitment must differ from old vault".into(),
            ));
        }
        if new_vault.epoch <= old_vault.epoch {
            return Err(ZcashPqCustodyError::RotationMismatch(format!(
                "new epoch {} must be > old epoch {}",
                new_vault.epoch, old_vault.epoch
            )));
        }
        Ok(Self {
            network: old_vault.network,
            from_epoch: old_vault.epoch,
            to_epoch: new_vault.epoch,
            shard_index: old_vault.shard_index,
            total_shards: old_vault.total_shards,
            from_commitment: old_vault.script_commitment,
            to_commitment: new_vault.script_commitment,
            from_address: old_vault.pq_address.clone(),
            to_address: new_vault.pq_address.clone(),
        })
    }

    /// Canonical domain-separated sighash binding this rotation plan's network, shard topology,
    /// epochs, and source/destination vault commitments.
    pub fn canonical_sighash(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(89);
        let net_tag: u8 = match self.network {
            ZcashPqNetwork::Mainnet => 0,
            ZcashPqNetwork::Testnet => 1,
            ZcashPqNetwork::Regtest => 2,
        };
        buf.push(net_tag);
        buf.extend_from_slice(&self.from_epoch.to_le_bytes());
        buf.extend_from_slice(&self.to_epoch.to_le_bytes());
        buf.extend_from_slice(&self.shard_index.to_le_bytes());
        buf.extend_from_slice(&self.total_shards.to_le_bytes());
        buf.extend_from_slice(&self.from_commitment);
        buf.extend_from_slice(&self.to_commitment);
        blake3_hash(b"penumbra2-zcash-pq-epoch-sweep-v2", &buf)
    }
}

/// Compute the canonical rotation sweep sighash binding `old_vault` and `new_vault`.
pub fn epoch_rotation_sighash(
    old_vault: &WeightedBonsaiVault,
    new_vault: &WeightedBonsaiVault,
) -> Result<[u8; 32], ZcashPqCustodyError> {
    Ok(EpochRotationPlan::new(old_vault, new_vault)?.canonical_sighash())
}

/// Verify an epoch-rotation sweep spend authorized by `old_vault`'s weighted Bonsai quorum.
pub fn verify_epoch_sweep(
    old_vault: &WeightedBonsaiVault,
    new_vault: &WeightedBonsaiVault,
    sweep_sighash: &[u8; 32],
    unlock_script: &[u8],
) -> Result<(EpochRotationPlan, VerifiedPqSpend), ZcashPqCustodyError> {
    let plan = EpochRotationPlan::new(old_vault, new_vault)?;
    if *sweep_sighash != plan.canonical_sighash() {
        return Err(ZcashPqCustodyError::RotationMismatch(
            "sweep sighash does not bind old_vault and new_vault script commitments".into(),
        ));
    }
    let verified = old_vault.verify_weighted_pq_spend(sweep_sighash, unlock_script)?;
    Ok((plan, verified))
}

fn read_push_minimal(script: &[u8], pc: &mut usize) -> Result<Vec<u8>, ZcashPqCustodyError> {
    let op = *script
        .get(*pc)
        .ok_or_else(|| ZcashPqCustodyError::ScriptFailed("unexpected end of script".into()))?;
    *pc += 1;
    match op {
        OP_0 => Ok(Vec::new()),
        OP_1NEGATE => Ok(vec![0x81]),
        OP_1..=OP_16 => Ok(vec![op - 0x50]),
        len @ 0x01..=0x4b => {
            let n = len as usize;
            let end = pc
                .checked_add(n)
                .ok_or_else(|| ZcashPqCustodyError::ScriptFailed("push length overflow".into()))?;
            let slice = script.get(*pc..end).ok_or_else(|| {
                ZcashPqCustodyError::ScriptFailed("truncated direct push".into())
            })?;
            // Minimal push rule: 1-byte values 1..=16 or 0x81 must use OP_1..=OP_16 / OP_1NEGATE.
            if n == 1 && ((1..=16).contains(&slice[0]) || slice[0] == 0x81) {
                return Err(ZcashPqCustodyError::ScriptFailed(
                    "non-minimal 1-byte push".into(),
                ));
            }
            *pc = end;
            Ok(slice.to_vec())
        }
        OP_PUSHDATA1 => {
            let len = *script.get(*pc).ok_or_else(|| {
                ZcashPqCustodyError::ScriptFailed("truncated OP_PUSHDATA1 len".into())
            })? as usize;
            *pc += 1;
            if len <= 0x4b {
                return Err(ZcashPqCustodyError::ScriptFailed(
                    "non-minimal OP_PUSHDATA1".into(),
                ));
            }
            let end = pc
                .checked_add(len)
                .ok_or_else(|| ZcashPqCustodyError::ScriptFailed("push length overflow".into()))?;
            let slice = script.get(*pc..end).ok_or_else(|| {
                ZcashPqCustodyError::ScriptFailed("truncated OP_PUSHDATA1 data".into())
            })?;
            *pc = end;
            Ok(slice.to_vec())
        }
        OP_PUSHDATA2 => {
            let hdr = script.get(*pc..*pc + 2).ok_or_else(|| {
                ZcashPqCustodyError::ScriptFailed("truncated OP_PUSHDATA2 len".into())
            })?;
            *pc += 2;
            let len = u16::from_le_bytes([hdr[0], hdr[1]]) as usize;
            if len <= 0xff {
                return Err(ZcashPqCustodyError::ScriptFailed(
                    "non-minimal OP_PUSHDATA2".into(),
                ));
            }
            let end = pc
                .checked_add(len)
                .ok_or_else(|| ZcashPqCustodyError::ScriptFailed("push length overflow".into()))?;
            let slice = script.get(*pc..end).ok_or_else(|| {
                ZcashPqCustodyError::ScriptFailed("truncated OP_PUSHDATA2 data".into())
            })?;
            *pc = end;
            Ok(slice.to_vec())
        }
        other => Err(ZcashPqCustodyError::ScriptFailed(format!(
            "non-push opcode 0x{other:02x} in unlock_script"
        ))),
    }
}

fn parse_push_only_script(unlock_script: &[u8]) -> Result<Vec<Vec<u8>>, ZcashPqCustodyError> {
    let mut stack = Vec::new();
    let mut pc = 0usize;
    while pc < unlock_script.len() {
        stack.push(read_push_minimal(unlock_script, &mut pc)?);
        if stack.len() > 1_000 {
            return Err(ZcashPqCustodyError::ScriptFailed(
                "unlock_script exceeds 1000 pushes".into(),
            ));
        }
    }
    Ok(stack)
}

fn eval_pq_script_body(
    body: &[u8],
    stack: &mut Vec<Vec<u8>>,
    sighash: &[u8; 32],
    unlock_script_len: usize,
) -> Result<(usize, usize, usize), ZcashPqCustodyError> {
    let max_checks_by_budget = (unlock_script_len / ZPQ_BONSAI_SIG_BYTES).min(MAX_STANDARD_PQ_CHECKS);
    let mut altstack: Vec<Vec<u8>> = Vec::new();
    let mut cond_stack: Vec<bool> = Vec::new();
    let mut pc = 0usize;
    let mut op_count = 0usize;
    let mut sigop_count = 0usize;
    let mut verified_signatures = 0usize;

    while pc < body.len() {
        let op = body[pc];
        let executing = cond_stack.iter().all(|&b| b);

        // Push opcodes do not count toward MAX_CONSENSUS_PQ_OPS.
        if op == OP_0 || op == OP_1NEGATE || (OP_1..=OP_16).contains(&op)
            || (0x01..=0x4b).contains(&op)
            || op == OP_PUSHDATA1
            || op == OP_PUSHDATA2
        {
            let val = read_push_minimal(body, &mut pc)?;
            if executing {
                stack.push(val);
            }
            continue;
        }

        pc += 1;
        op_count += 1;
        if op_count > MAX_CONSENSUS_PQ_OPS {
            return Err(ZcashPqCustodyError::ScriptFailed(format!(
                "op_count exceeds MAX_CONSENSUS_PQ_OPS ({MAX_CONSENSUS_PQ_OPS})"
            )));
        }

        // Legacy signature opcodes, 160-bit hashes, and disallowed copy opcodes are refused
        // everywhere in a PQ script, even inside unexecuted branches (Zakura v1.9.3 / ZIP 273).
        if (OP_CHECKSIG..=OP_CHECKMULTISIGVERIFY).contains(&op) {
            return Err(ZcashPqCustodyError::ScriptFailed(format!(
                "refused legacy signature opcode 0x{op:02x} in PQ script"
            )));
        }
        if matches!(op, 0xa6 | 0xa7 | 0xa9) {
            return Err(ZcashPqCustodyError::ScriptFailed(format!(
                "refused 160-bit hash opcode 0x{op:02x} in PQ script"
            )));
        }
        if matches!(op, 0x6e | 0x6f | 0x78 | 0x70 | 0x79 | 0x7d) {
            return Err(ZcashPqCustodyError::ScriptFailed(format!(
                "refused copy opcode 0x{op:02x} in PQ script"
            )));
        }

        match op {
            OP_IF => {
                if executing {
                    let top = stack.pop().ok_or_else(|| {
                        ZcashPqCustodyError::ScriptFailed("OP_IF stack underflow".into())
                    })?;
                    // Zakura v1.9.3 MINIMALIF: OP_IF accepts only [] or [0x01].
                    if !matches!(top.as_slice(), [] | [0x01]) {
                        return Err(ZcashPqCustodyError::ScriptFailed(
                            "non-minimal OP_IF argument (MINIMALIF)".into(),
                        ));
                    }
                    cond_stack.push(top.as_slice() == [0x01]);
                } else {
                    cond_stack.push(false);
                }
            }
            OP_ENDIF => {
                if cond_stack.pop().is_none() {
                    return Err(ZcashPqCustodyError::ScriptFailed("unbalanced OP_ENDIF".into()));
                }
            }
            OP_TOALTSTACK if executing => {
                let top = stack.pop().ok_or_else(|| {
                    ZcashPqCustodyError::ScriptFailed("OP_TOALTSTACK underflow".into())
                })?;
                altstack.push(top);
            }
            OP_FROMALTSTACK if executing => {
                let top = altstack.pop().ok_or_else(|| {
                    ZcashPqCustodyError::ScriptFailed("OP_FROMALTSTACK underflow".into())
                })?;
                stack.push(top);
            }
            OP_ADD if executing => {
                let b = stack
                    .pop()
                    .ok_or_else(|| ZcashPqCustodyError::ScriptFailed("OP_ADD underflow".into()))?;
                let a = stack
                    .pop()
                    .ok_or_else(|| ZcashPqCustodyError::ScriptFailed("OP_ADD underflow".into()))?;
                let sum = decode_script_num(&a)?
                    .checked_add(decode_script_num(&b)?)
                    .ok_or_else(|| ZcashPqCustodyError::ScriptFailed("OP_ADD overflow".into()))?;
                stack.push(encode_script_num_bytes_minimal(sum));
            }
            OP_NUMEQUAL if executing => {
                let b = stack.pop().ok_or_else(|| {
                    ZcashPqCustodyError::ScriptFailed("OP_NUMEQUAL underflow".into())
                })?;
                let a = stack.pop().ok_or_else(|| {
                    ZcashPqCustodyError::ScriptFailed("OP_NUMEQUAL underflow".into())
                })?;
                let eq = decode_script_num(&a)? == decode_script_num(&b)?;
                stack.push(if eq { vec![1] } else { Vec::new() });
            }
            OP_GREATERTHANOREQUAL if executing => {
                let b = stack.pop().ok_or_else(|| {
                    ZcashPqCustodyError::ScriptFailed("OP_GREATERTHANOREQUAL underflow".into())
                })?;
                let a = stack.pop().ok_or_else(|| {
                    ZcashPqCustodyError::ScriptFailed("OP_GREATERTHANOREQUAL underflow".into())
                })?;
                let ge = decode_script_num(&a)? >= decode_script_num(&b)?;
                stack.push(if ge { vec![1] } else { Vec::new() });
            }
            OP_CHECKPQSIG | OP_CHECKPQSIGVERIFY if executing => {
                sigop_count += 1;
                if sigop_count > MAX_STANDARD_PQ_CHECKS {
                    return Err(ZcashPqCustodyError::ScriptFailed(format!(
                        "sigop_count {sigop_count} exceeds {MAX_STANDARD_PQ_CHECKS}"
                    )));
                }
                let pk_bytes = stack.pop().ok_or_else(|| {
                    ZcashPqCustodyError::ScriptFailed("OP_CHECKPQSIG missing pubkey".into())
                })?;
                let sig_bytes = stack.pop().ok_or_else(|| {
                    ZcashPqCustodyError::ScriptFailed("OP_CHECKPQSIG missing signature".into())
                })?;
                let ok = if sig_bytes.is_empty() {
                    false
                } else {
                    let pk_arr: [u8; ZPQ_BONSAI_PK_BYTES] = pk_bytes.as_slice().try_into().map_err(
                        |_| ZcashPqCustodyError::ScriptFailed("invalid 40-byte Bonsai pk".into()),
                    )?;
                    if verified_signatures >= max_checks_by_budget {
                        return Err(ZcashPqCustodyError::ScriptFailed(
                            "PQ CheckBudget exceeded before OP_CHECKPQSIG verification".into(),
                        ));
                    }
                    let valid = verify_zpq_sig_arg(&pk_arr, sighash, &sig_bytes);
                    if !valid {
                        return Err(ZcashPqCustodyError::ScriptFailed(
                            "non-empty OP_CHECKPQSIG signature failed verification".into(),
                        ));
                    }
                    verified_signatures += 1;
                    true
                };
                if op == OP_CHECKPQSIGVERIFY {
                    if !ok {
                        return Err(ZcashPqCustodyError::ScriptFailed(
                            "OP_CHECKPQSIGVERIFY failed".into(),
                        ));
                    }
                } else {
                    stack.push(if ok { vec![1] } else { Vec::new() });
                }
            }
            OP_CHECKPQSIGADD if executing => {
                sigop_count += 1;
                if sigop_count > MAX_STANDARD_PQ_CHECKS {
                    return Err(ZcashPqCustodyError::ScriptFailed(format!(
                        "sigop_count {sigop_count} exceeds {MAX_STANDARD_PQ_CHECKS}"
                    )));
                }
                let pk_bytes = stack.pop().ok_or_else(|| {
                    ZcashPqCustodyError::ScriptFailed("OP_CHECKPQSIGADD missing pubkey".into())
                })?;
                let n_bytes = stack.pop().ok_or_else(|| {
                    ZcashPqCustodyError::ScriptFailed("OP_CHECKPQSIGADD missing counter".into())
                })?;
                let sig_bytes = stack.pop().ok_or_else(|| {
                    ZcashPqCustodyError::ScriptFailed("OP_CHECKPQSIGADD missing sig".into())
                })?;
                let n = decode_script_num(&n_bytes)?;
                if sig_bytes.is_empty() {
                    stack.push(encode_script_num_bytes_minimal(n));
                } else {
                    let pk_arr: [u8; ZPQ_BONSAI_PK_BYTES] = pk_bytes.as_slice().try_into().map_err(
                        |_| ZcashPqCustodyError::ScriptFailed("invalid 40-byte Bonsai pk".into()),
                    )?;
                    if verified_signatures >= max_checks_by_budget {
                        return Err(ZcashPqCustodyError::ScriptFailed(
                            "PQ CheckBudget exceeded before OP_CHECKPQSIGADD verification".into(),
                        ));
                    }
                    if !verify_zpq_sig_arg(&pk_arr, sighash, &sig_bytes) {
                        return Err(ZcashPqCustodyError::ScriptFailed(
                            "non-empty OP_CHECKPQSIGADD signature failed verification".into(),
                        ));
                    }
                    verified_signatures += 1;
                    stack.push(encode_script_num_bytes_minimal(n + 1));
                }
            }
            _ if !executing => {}
            other => {
                return Err(ZcashPqCustodyError::ScriptFailed(format!(
                    "unsupported opcode 0x{other:02x} in weighted PQ script"
                )));
            }
        }

        if stack.len().saturating_add(altstack.len()) > 1_000 {
            return Err(ZcashPqCustodyError::ScriptFailed(
                "combined stack depth exceeds 1000".into(),
            ));
        }
    }

    if !cond_stack.is_empty() {
        return Err(ZcashPqCustodyError::ScriptFailed("unclosed OP_IF".into()));
    }
    Ok((sigop_count, op_count, verified_signatures))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_signer(seed_byte: u8) -> BonsaiValidatorSigner {
        BonsaiValidatorSigner::from_seed(&[seed_byte; 32], ZpqKeyMode::Regular)
    }

    #[test]
    fn official_zakura_zpq_blake2_160_vector_verifies() {
        let pk: [u8; ZPQ_BONSAI_PK_BYTES] =
            include_bytes!("../../zpq-blake2-160/vectors/pk.bin")[..].try_into().unwrap();
        let msg = include_bytes!("../../zpq-blake2-160/vectors/130.msg");
        let sig: [u8; ZPQ_BONSAI_SIG_BYTES] =
            include_bytes!("../../zpq-blake2-160/vectors/130.sig")[..].try_into().unwrap();
        assert!(zpq_blake2_160::verify(&pk, msg, b"", &sig));
    }

    #[test]
    fn zip316_pq_address_matches_all_zakura_vectors() {
        let zero = [0u8; 32];
        let seq: [u8; 32] = (0x20u8..=0x3f).collect::<Vec<_>>().try_into().unwrap();

        let vectors = [
            (
                ZcashPqNetwork::Mainnet,
                &zero,
                "tu1jkjhp9mzx0r5t78qpljzgr3s20uyhzdhnthx9mq9xh872zk30fds4tne43ftp89ac3z5cw2yxllvq27pnv7q9kax",
            ),
            (
                ZcashPqNetwork::Testnet,
                &zero,
                "tutest199edqd0q0786fezs2gwwlq5f454jg9cvufydyragzvfppq4qvmtz8063vezrc23g6xmv76mrj85u3pwgwcju8arl",
            ),
            (
                ZcashPqNetwork::Regtest,
                &zero,
                "turegtest13eze2anze3pvcsz2ck90h5j9kglaymsea54vfq336zr7zzmfdwxk64k96hz7m5u5ya3ez4yryg07k86uqgrfkxgf",
            ),
            (
                ZcashPqNetwork::Mainnet,
                &seq,
                "tu1yweadkt6xp0s309relwhm44njehv35xdy64edhdmt9kwezxzyl3ecd6xnr3tapsgwqfv8u3j4dserc6h8ctuvh58",
            ),
            (
                ZcashPqNetwork::Testnet,
                &seq,
                "tutest1t608s4t9qzr0a06wdfgs0z98fn6d25xts7m43dw0dur6h8npwtxjgttq5kaz9rjhsmw5mm39v5x3mtvqpu703tfx",
            ),
            (
                ZcashPqNetwork::Regtest,
                &seq,
                "turegtest1mhglswmzvy6tezcwhg9ka3gtk4wpz4d2fhncx0fyw0jyg5qcn4ex66te43g332hutsrayxuglaxlg46ry5uyjr6z",
            ),
        ];

        for (net, commit, expected) in vectors {
            let encoded = encode_pq_address(net, commit).unwrap();
            assert_eq!(encoded, expected, "mismatch for {net:?}");
            let (dec_net, dec_commit) = decode_pq_address(&encoded).unwrap();
            assert_eq!(dec_net, net);
            assert_eq!(&dec_commit, commit);
        }

        // Reject malformed addresses.
        assert!(decode_pq_address("").is_err());
        assert!(decode_pq_address("u1invalid").is_err());
        assert!(decode_pq_address(&"a".repeat(257)).is_err());
    }

    #[test]
    fn stake_weighted_bonsai_enforces_exact_weight_quorum_and_rejects_low_stake_majority() {
        let signers: Vec<BonsaiValidatorSigner> = (1u8..=5).map(test_signer).collect();
        let stakes = [45u64, 25, 10, 10, 10];
        let validators: Vec<PqValidatorKey> = signers
            .iter()
            .zip(stakes.iter())
            .enumerate()
            .map(|(i, (s, &stake))| PqValidatorKey {
                validator_index: i,
                stake,
                bonsai_pk: s.public_key(),
            })
            .collect();

        let vault =
            WeightedBonsaiVault::from_validators(1, 0, 1, ZcashPqNetwork::Testnet, &validators, None)
                .unwrap();
        assert_eq!(vault.threshold_bps, 6_667);
        assert_eq!(vault.sigop_count, 5);
        assert!(vault.pq_address.starts_with("tutest1"));

        let out_bytes = vault.pq_output_bytes(50_000_000);
        assert_eq!(out_bytes[8], ZCASH_PQ_FORMAT_0);
        assert_eq!(out_bytes[9], ZCASH_PQ_SCHEME_BONSAI);
        assert_eq!(&out_bytes[10..42], &vault.script_commitment);

        let sighash = [0x42u8; 32];
        // 4/5 low-stake validators (25 + 10 + 10 + 10 = 55% < 66.67%) must fail.
        let mut low_sigs = BTreeMap::new();
        for idx in 1..5 {
            low_sigs.insert(idx, signers[idx].sign_sighash(&sighash, SIGHASH_ALL_BYTE).unwrap());
        }
        assert!(matches!(
            vault.assemble_unlock_script(&sighash, &low_sigs),
            Err(ZcashPqCustodyError::InsufficientWeight {
                signed_bps: 5_500,
                threshold_bps: 6_667
            })
        ));

        // 2/5 high-stake validators (45 + 25 = 70% >= 66.67%) must succeed and verify in-script.
        let mut high_sigs = BTreeMap::new();
        high_sigs.insert(0, signers[0].sign_sighash(&sighash, SIGHASH_ALL_BYTE).unwrap());
        high_sigs.insert(1, signers[1].sign_sighash(&sighash, SIGHASH_ALL_BYTE).unwrap());
        let assembled = vault.assemble_unlock_script(&sighash, &high_sigs).unwrap();
        assert_eq!(assembled.signed_weight_bps, 7_000);
        assert_eq!(assembled.signer_count, 2);

        let verified = vault
            .verify_weighted_pq_spend(&sighash, &assembled.unlock_script)
            .unwrap();
        assert_eq!(verified.sigop_count, 5);
        assert_eq!(verified.verified_signatures, 2);

        // Wrong sighash must fail.
        assert!(vault
            .verify_weighted_pq_spend(&[0x43u8; 32], &assembled.unlock_script)
            .is_err());

        // Corrupted signature byte must fail.
        let mut bad_sigs = high_sigs.clone();
        bad_sigs.get_mut(&0).unwrap()[100] ^= 0xff;
        assert!(matches!(
            vault.assemble_unlock_script(&sighash, &bad_sigs),
            Err(ZcashPqCustodyError::InvalidSignature { validator_index: 0 })
        ));

        // Wrong key signature must fail.
        let outsider = test_signer(99);
        let mut outsider_sigs = high_sigs;
        outsider_sigs.insert(0, outsider.sign_sighash(&sighash, SIGHASH_ALL_BYTE).unwrap());
        assert!(matches!(
            vault.assemble_unlock_script(&sighash, &outsider_sigs),
            Err(ZcashPqCustodyError::InvalidSignature { validator_index: 0 })
        ));

        // Manually crafted unlock script with only 55% weight must fail script evaluator.
        let mut low_unlock = Vec::new();
        for idx in (0..5).rev() {
            if let Some(sig) = low_sigs.get(&idx) {
                low_unlock.extend_from_slice(&encode_minimal_push(sig).unwrap());
            } else {
                low_unlock.push(OP_0);
            }
        }
        low_unlock.extend_from_slice(&encode_minimal_push(&vault.script_body).unwrap());
        assert!(vault.verify_weighted_pq_spend(&sighash, &low_unlock).is_err());
    }

    #[test]
    fn sharded_60_validator_weighted_custody_zero_overlap_and_standard_sigops() {
        let signers: Vec<BonsaiValidatorSigner> = (0u8..60).map(|i| test_signer(i + 1)).collect();
        let validators: Vec<PqValidatorKey> = signers
            .iter()
            .enumerate()
            .map(|(i, s)| PqValidatorKey {
                validator_index: i,
                stake: 100 + (i as u64) * 17,
                bonsai_pk: s.public_key(),
            })
            .collect();

        let sharded = ShardedWeightedBonsaiCustody::from_validators(
            7,
            ZcashPqNetwork::Mainnet,
            &validators,
            MAX_STANDARD_PQ_SIGOPS,
            None,
        )
        .unwrap();
        assert_eq!(sharded.shards.len(), 4);

        let mut seen = BTreeSet::new();
        let sighash = [0x77u8; 32];
        for shard in &sharded.shards {
            assert!(shard.sigop_count <= MAX_STANDARD_PQ_SIGOPS);
            assert!(shard.op_count <= MAX_CONSENSUS_PQ_OPS);
            assert!(shard.pq_address.starts_with("tu1"));
            for m in &shard.members {
                assert!(seen.insert(m.validator_index), "duplicate validator across shards");
            }
            // Collect enough top-weight members to exceed 66.67%.
            let mut sigs = BTreeMap::new();
            let mut weight = 0u32;
            for m in &shard.members {
                sigs.insert(
                    m.validator_index,
                    signers[m.validator_index]
                        .sign_sighash(&sighash, SIGHASH_ALL_BYTE)
                        .unwrap(),
                );
                weight += m.weight_bps;
                if weight >= shard.threshold_bps {
                    break;
                }
            }
            let assembled = shard.assemble_unlock_script(&sighash, &sigs).unwrap();
            let verified = shard
                .verify_weighted_pq_spend(&sighash, &assembled.unlock_script)
                .unwrap();
            assert_eq!(verified.sigop_count, shard.members.len());
        }
        assert_eq!(seen.len(), 60);
    }

    #[test]
    fn epoch_rotation_weighted_sweep_without_dkg() {
        let s: Vec<BonsaiValidatorSigner> = (1u8..=4).map(test_signer).collect();
        let e0_vals = vec![
            PqValidatorKey { validator_index: 0, stake: 50, bonsai_pk: s[0].public_key() },
            PqValidatorKey { validator_index: 1, stake: 30, bonsai_pk: s[1].public_key() },
            PqValidatorKey { validator_index: 2, stake: 20, bonsai_pk: s[2].public_key() },
        ];
        let e1_vals = vec![
            PqValidatorKey { validator_index: 0, stake: 40, bonsai_pk: s[0].public_key() },
            PqValidatorKey { validator_index: 1, stake: 20, bonsai_pk: s[1].public_key() },
            PqValidatorKey { validator_index: 3, stake: 40, bonsai_pk: s[3].public_key() },
        ];
        let v0 = WeightedBonsaiVault::from_validators(0, 0, 1, ZcashPqNetwork::Regtest, &e0_vals, None).unwrap();
        let v1 = WeightedBonsaiVault::from_validators(1, 0, 1, ZcashPqNetwork::Regtest, &e1_vals, None).unwrap();
        assert_ne!(v0.script_commitment, v1.script_commitment);

        let sweep_hash = epoch_rotation_sighash(&v0, &v1).unwrap();
        let mut sweep_sigs = BTreeMap::new();
        sweep_sigs.insert(0, s[0].sign_sighash(&sweep_hash, SIGHASH_ALL_BYTE).unwrap());
        sweep_sigs.insert(1, s[1].sign_sighash(&sweep_hash, SIGHASH_ALL_BYTE).unwrap());
        let sweep_spend = v0.assemble_unlock_script(&sweep_hash, &sweep_sigs).unwrap();

        let (plan, verified) = verify_epoch_sweep(&v0, &v1, &sweep_hash, &sweep_spend.unlock_script).unwrap();
        assert_eq!(plan.from_epoch, 0);
        assert_eq!(plan.to_epoch, 1);
        assert_eq!(verified.verified_signatures, 2);

        // Regression (P3-17): mismatched shard_index, total_shards, identical commitment,
        // or unbound sweep_sighash must be rejected.
        let v1_other_shard = WeightedBonsaiVault::from_validators(1, 1, 2, ZcashPqNetwork::Regtest, &e1_vals, None).unwrap();
        assert!(EpochRotationPlan::new(&v0, &v1_other_shard).is_err());
        let v1_other_total = WeightedBonsaiVault::from_validators(1, 0, 2, ZcashPqNetwork::Regtest, &e1_vals, None).unwrap();
        assert!(EpochRotationPlan::new(&v0, &v1_other_total).is_err());
        let v1_same_commit = WeightedBonsaiVault::from_validators(1, 0, 1, ZcashPqNetwork::Regtest, &e0_vals, None).unwrap();
        assert!(EpochRotationPlan::new(&v0, &v1_same_commit).is_err());
        let bad_hash = [0x99u8; 32];
        let mut bad_sigs = BTreeMap::new();
        bad_sigs.insert(0, s[0].sign_sighash(&bad_hash, SIGHASH_ALL_BYTE).unwrap());
        bad_sigs.insert(1, s[1].sign_sighash(&bad_hash, SIGHASH_ALL_BYTE).unwrap());
        let bad_spend = v0.assemble_unlock_script(&bad_hash, &bad_sigs).unwrap();
        assert!(matches!(
            verify_epoch_sweep(&v0, &v1, &bad_hash, &bad_spend.unlock_script),
            Err(ZcashPqCustodyError::RotationMismatch(_))
        ));

        // Epoch-0 unlock script must be rejected when replayed against epoch-1 commitment.
        assert!(v1.verify_weighted_pq_spend(&sweep_hash, &sweep_spend.unlock_script).is_err());

        // Epoch-1 spend succeeds with new validator 3 (40%) + validator 0 (40%) = 80%.
        let spend1_hash = [0xaau8; 32];
        let mut sigs1 = BTreeMap::new();
        sigs1.insert(0, s[0].sign_sighash(&spend1_hash, SIGHASH_ALL_BYTE).unwrap());
        sigs1.insert(3, s[3].sign_sighash(&spend1_hash, SIGHASH_ALL_BYTE).unwrap());
        let spend1 = v1.assemble_unlock_script(&spend1_hash, &sigs1).unwrap();
        assert!(v1.verify_weighted_pq_spend(&spend1_hash, &spend1.unlock_script).is_ok());
    }

    #[test]
    fn zakura_v1_9_3_commitment_raw_sig_and_script_rules_enforced() {
        use sha2::{Digest as _, Sha256};

        let s = test_signer(7);
        let sighash = [0x55u8; 32];
        let raw_sig = s.sign_sighash(&sighash, SIGHASH_ALL_BYTE).unwrap();
        assert_eq!(raw_sig.len(), ZPQ_BONSAI_SIG_BYTES);
        assert!(verify_zpq_sig_arg(&s.public_key(), &sighash, &raw_sig));

        // Legacy 7,813-byte signature with trailing 0x01 must be rejected.
        let mut sig_with_byte = raw_sig.clone();
        sig_with_byte.push(SIGHASH_ALL_BYTE);
        assert!(!verify_zpq_sig_arg(&s.public_key(), &sighash, &sig_with_byte));

        let v = WeightedBonsaiVault::from_validators(
            1,
            0,
            1,
            ZcashPqNetwork::Regtest,
            &[PqValidatorKey {
                validator_index: 0,
                stake: 100,
                bonsai_pk: s.public_key(),
            }],
            None,
        )
        .unwrap();

        // Commitment MUST be personalized BLAKE2b-256("ZcashIP273Script"), not SHA-256.
        let expected_b2 = blake2b_simd::Params::new()
            .hash_length(32)
            .personal(b"ZcashIP273Script")
            .hash(&v.script_body);
        assert_eq!(v.script_commitment.as_slice(), expected_b2.as_bytes());
        assert_ne!(
            v.script_commitment.as_slice(),
            Sha256::digest(&v.script_body).as_slice()
        );

        // Oversized input script (> 170 KiB) must be rejected.
        let huge = vec![OP_0; MAX_PQ_INPUT_SCRIPT_BYTES + 1];
        assert!(v.verify_weighted_pq_spend(&sighash, &huge).is_err());

        // Oversized argument push (> 7,812 bytes) must be rejected.
        let mut big_arg = encode_minimal_push(&vec![0xab; MAX_PQ_ARGUMENT_BYTES + 1]).unwrap();
        big_arg.extend_from_slice(&encode_minimal_push(&v.script_body).unwrap());
        assert!(v.verify_weighted_pq_spend(&sighash, &big_arg).is_err());

        // MINIMALIF: OP_IF with [0x02] or [0x00] must be rejected even if truthy/falsy.
        let mk_custom_vault = |body: Vec<u8>| {
            let mut c = v.clone();
            c.script_commitment = zcash_pq_script_commitment(&body);
            c.script_body = body;
            c
        };
        let if_vault = mk_custom_vault(vec![OP_IF, OP_1, OP_ENDIF]);
        let mut unlock_bad_if = encode_minimal_push(&[0x02]).unwrap();
        unlock_bad_if.extend_from_slice(&encode_minimal_push(&if_vault.script_body).unwrap());
        assert!(if_vault
            .verify_weighted_pq_spend(&sighash, &unlock_bad_if)
            .is_err());
        let mut unlock_bad_if0 = encode_minimal_push(&[0x00]).unwrap();
        unlock_bad_if0.extend_from_slice(&encode_minimal_push(&if_vault.script_body).unwrap());
        assert!(if_vault
            .verify_weighted_pq_spend(&sighash, &unlock_bad_if0)
            .is_err());
        let mut unlock_ok_if = vec![OP_1];
        unlock_ok_if.extend_from_slice(&encode_minimal_push(&if_vault.script_body).unwrap());
        assert!(if_vault
            .verify_weighted_pq_spend(&sighash, &unlock_ok_if)
            .is_ok());

        // Refused 160-bit hashes (0xa6, 0xa7, 0xa9) and copy opcodes (0x6e, 0x6f, 0x78, 0x70, 0x79, 0x7d)
        // must be rejected even inside an unexecuted OP_IF branch.
        for bad_op in [0xa6u8, 0xa7, 0xa9, 0x6e, 0x6f, 0x78, 0x70, 0x79, 0x7d] {
            let bad_vault = mk_custom_vault(vec![OP_0, OP_IF, bad_op, OP_ENDIF, OP_1]);
            let unlock = encode_minimal_push(&bad_vault.script_body).unwrap();
            let err = bad_vault
                .verify_weighted_pq_spend(&sighash, &unlock)
                .expect_err("refused opcode must fail even in skipped branch");
            assert!(
                err.to_string().contains(&format!("0x{bad_op:02x}")),
                "unexpected error for opcode 0x{bad_op:02x}: {err}"
            );
        }
    }

    #[test]
    fn vault_rejects_invalid_shard_bounds_and_rotation_binds_network_and_total_shards() {
        let vals = vec![PqValidatorKey {
            validator_index: 0,
            stake: 100,
            bonsai_pk: [0x11u8; ZPQ_BONSAI_PK_BYTES],
        }];
        assert!(WeightedBonsaiVault::from_validators(
            0,
            0,
            0,
            ZcashPqNetwork::Testnet,
            &vals,
            None
        )
        .is_err());
        assert!(WeightedBonsaiVault::from_validators(
            0,
            2,
            2,
            ZcashPqNetwork::Testnet,
            &vals,
            None
        )
        .is_err());

        let base = EpochRotationPlan {
            network: ZcashPqNetwork::Testnet,
            from_epoch: 1,
            to_epoch: 2,
            shard_index: 0,
            total_shards: 2,
            from_commitment: [1u8; 32],
            to_commitment: [2u8; 32],
            from_address: "a".into(),
            to_address: "b".into(),
        };
        let mut diff_net = base.clone();
        diff_net.network = ZcashPqNetwork::Mainnet;
        assert_ne!(base.canonical_sighash(), diff_net.canonical_sighash());
        let mut diff_total = base.clone();
        diff_total.total_shards = 3;
        assert_ne!(base.canonical_sighash(), diff_total.canonical_sighash());
    }
}
