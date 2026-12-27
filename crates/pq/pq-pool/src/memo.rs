//! Fee-tiered post-quantum encrypted DA memos for `penumbra-2`.
//!
//! Memos ride in the ZODA DA payload (never in validator consensus state) and are padded to
//! fixed-size buckets (`0 B` / `512 B` / `2048 B`) so message length never leaks:
//! - `DaMemoTier::None` (0 B, 0 extra fee): Tachyon out-of-band / DEX swaps / high-frequency trading.
//! - `DaMemoTier::Standard512` (512 B padded, 500 uUM DA fee): standard shielded transfer memo.
//! - `DaMemoTier::Extended2048` (2048 B padded, 2000 uUM DA fee): rich receipts / invoices.
//!
//! Uses pure BLAKE3-CTR + Encrypt-then-MAC (256-bit post-quantum symmetric security, 100% WASM safe).

use ml_kem::{
    kem::{Decapsulate as _, KeyExport as _},
    B32, Ciphertext, DecapsulationKey768, EncapsulationKey768, MlKem768, Seed as MlKemSeed,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::keys::{blake3_hash, Hash32};

pub const MEMO_BUCKET_STANDARD: usize = 512;
pub const MEMO_BUCKET_EXTENDED: usize = 2048;
/// FIPS 203 ML-KEM-768 encapsulation key size (bytes).
pub const MLKEM768_EK_BYTES: usize = 1184;
/// FIPS 203 ML-KEM-768 ciphertext size (bytes).
pub const MLKEM768_CT_BYTES: usize = 1088;
/// Envelope prefix distinguishing legacy static-`ivk` ML-KEM-768 encrypted memos from symmetric memos.
pub const MLKEM768_ENVELOPE_MAGIC: [u8; 4] = *b"P2KM";
/// Envelope prefix for v2 diversified, `ek`-bound ML-KEM-768 encrypted memos.
pub const MLKEM768_DIVERSIFIED_ENVELOPE_MAGIC: [u8; 4] = *b"P2K2";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MemoError {
    #[error("memo plaintext ({got} bytes) exceeds tier capacity ({max} bytes)")]
    PlaintextTooLarge { got: usize, max: usize },
    #[error("cannot encrypt a memo with DaMemoTier::None")]
    TierIsNone,
    #[error("ciphertext length ({got}) does not match tier bucket ({expected})")]
    InvalidBucketSize { got: usize, expected: usize },
    #[error("memo authentication failed (wrong key, AAD, or tampered ciphertext)")]
    AuthFailed,
    #[error("corrupted padded memo length header")]
    CorruptedPadding,
    #[error("invalid FIPS 203 ML-KEM-768 encapsulation key")]
    InvalidEncapsulationKey,
    #[error("invalid ML-KEM-768 ciphertext length ({got}, expected {MLKEM768_CT_BYTES})")]
    InvalidKemCiphertext { got: usize },
    #[error("memo envelope serialization failed")]
    CodecError,
}

/// Fixed-size DA memo fee tiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DaMemoTier {
    /// No DA memo (0 bytes on DA, 0 extra fee — out-of-band / Tachyon mode).
    None,
    /// Fixed 512-byte encrypted memo bucket (up to 510 plaintext bytes).
    Standard512,
    /// Fixed 2048-byte encrypted memo bucket (up to 2046 plaintext bytes).
    Extended2048,
}

impl DaMemoTier {
    pub const fn bucket_bytes(self) -> usize {
        match self {
            Self::None => 0,
            Self::Standard512 => MEMO_BUCKET_STANDARD,
            Self::Extended2048 => MEMO_BUCKET_EXTENDED,
        }
    }

    pub const fn max_plaintext_bytes(self) -> usize {
        match self {
            Self::None => 0,
            Self::Standard512 => MEMO_BUCKET_STANDARD - 2,
            Self::Extended2048 => MEMO_BUCKET_EXTENDED - 2,
        }
    }

    /// Deterministic extra DA fee in micro-UM (`uUM`) paid for DA storage & archive retention.
    pub const fn da_fee_micro_um(self) -> u64 {
        match self {
            Self::None => 0,
            Self::Standard512 => 500,
            Self::Extended2048 => 2_000,
        }
    }

    /// Pick the smallest tier that fits `plaintext_len`.
    pub fn fit(plaintext_len: usize) -> Result<Self, MemoError> {
        if plaintext_len == 0 {
            Ok(Self::None)
        } else if plaintext_len <= Self::Standard512.max_plaintext_bytes() {
            Ok(Self::Standard512)
        } else if plaintext_len <= Self::Extended2048.max_plaintext_bytes() {
            Ok(Self::Extended2048)
        } else {
            Err(MemoError::PlaintextTooLarge {
                got: plaintext_len,
                max: Self::Extended2048.max_plaintext_bytes(),
            })
        }
    }
}

/// Fixed-bucket post-quantum encrypted DA memo (`Encrypt-then-MAC` over BLAKE3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqEncryptedMemo {
    pub tier: DaMemoTier,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
    pub tag: Hash32,
}

fn derive_subkey(key: &[u8; 32], domain: &[u8]) -> [u8; 32] {
    blake3_hash(domain, key)
}

fn xor_keystream(key: &[u8; 32], nonce: &[u8; 24], data: &mut [u8]) {
    let k_enc = derive_subkey(key, b"penumbra2-pq-memo-kenc-v1");
    let mut block_input = [0u8; 64];
    block_input[..32].copy_from_slice(&k_enc);
    block_input[32..56].copy_from_slice(nonce);
    for (idx, chunk) in data.chunks_mut(32).enumerate() {
        block_input[56..64].copy_from_slice(&(idx as u64).to_le_bytes());
        let ks = blake3_hash(b"penumbra2-pq-memo-ks-v1", &block_input);
        for (b, k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= *k;
        }
    }
}

fn compute_mac(
    key: &[u8; 32],
    nonce: &[u8; 24],
    tier: DaMemoTier,
    aad: &[u8],
    ciphertext: &[u8],
) -> Hash32 {
    let k_mac = derive_subkey(key, b"penumbra2-pq-memo-kmac-v1");
    let mut buf = Vec::with_capacity(64 + aad.len() + ciphertext.len());
    buf.extend_from_slice(&k_mac);
    buf.extend_from_slice(nonce);
    buf.extend_from_slice(&(tier.bucket_bytes() as u32).to_le_bytes());
    buf.extend_from_slice(&(aad.len() as u32).to_le_bytes());
    buf.extend_from_slice(aad);
    buf.extend_from_slice(ciphertext);
    blake3_hash(b"penumbra2-pq-memo-mac-v1", &buf)
}

#[inline(never)]
fn ct_eq_32(a: &Hash32, b: &Hash32) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= core::hint::black_box(a[i] ^ b[i]);
    }
    core::hint::black_box(diff) == 0
}

impl PqEncryptedMemo {
    /// Encrypt `plaintext` into a fixed-size `tier` bucket bound to `aad` (e.g. `tx_effect_hash`).
    pub fn encrypt(
        key: &[u8; 32],
        tier: DaMemoTier,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Self, MemoError> {
        let mut nonce = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        Self::encrypt_with_nonce(key, nonce, tier, plaintext, aad)
    }

    pub(crate) fn encrypt_with_nonce(
        key: &[u8; 32],
        nonce: [u8; 24],
        tier: DaMemoTier,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Self, MemoError> {
        if tier == DaMemoTier::None {
            return Err(MemoError::TierIsNone);
        }
        let max = tier.max_plaintext_bytes();
        if plaintext.len() > max {
            return Err(MemoError::PlaintextTooLarge {
                got: plaintext.len(),
                max,
            });
        }
        let mut buf = vec![0u8; tier.bucket_bytes()];
        let len_u16 = plaintext.len() as u16;
        buf[..2].copy_from_slice(&len_u16.to_le_bytes());
        buf[2..2 + plaintext.len()].copy_from_slice(plaintext);

        xor_keystream(key, &nonce, &mut buf);
        let tag = compute_mac(key, &nonce, tier, aad, &buf);
        Ok(Self {
            tier,
            nonce,
            ciphertext: buf,
            tag,
        })
    }

    /// Authenticate (constant-time) and decrypt this fixed-bucket memo.
    pub fn decrypt(&self, key: &[u8; 32], aad: &[u8]) -> Result<Vec<u8>, MemoError> {
        let expected_len = self.tier.bucket_bytes();
        if expected_len == 0 || self.ciphertext.len() != expected_len {
            return Err(MemoError::InvalidBucketSize {
                got: self.ciphertext.len(),
                expected: expected_len,
            });
        }
        let expected_tag = compute_mac(key, &self.nonce, self.tier, aad, &self.ciphertext);
        if !ct_eq_32(&self.tag, &expected_tag) {
            return Err(MemoError::AuthFailed);
        }
        let mut plain = self.ciphertext.clone();
        xor_keystream(key, &self.nonce, &mut plain);
        let msg_len = u16::from_le_bytes([plain[0], plain[1]]) as usize;
        if msg_len > self.tier.max_plaintext_bytes() {
            return Err(MemoError::CorruptedPadding);
        }
        Ok(plain[2..2 + msg_len].to_vec())
    }
}

/// Derive a deterministic FIPS 203 ML-KEM-768 decapsulation seed (`d || z`) from a wallet `ivk`
/// so a `PqFullViewingKey` can decapsulate third-party memos without holding `ask`.
fn derive_mlkem768_seed(ivk: &[u8; 32]) -> MlKemSeed {
    let mut d = blake3_hash(b"penumbra2-mlkem768-d-v1", ivk);
    let mut z = blake3_hash(b"penumbra2-mlkem768-z-v1", ivk);
    let mut raw = [0u8; 64];
    raw[..32].copy_from_slice(&d);
    raw[32..].copy_from_slice(&z);
    for b in d.iter_mut().chain(z.iter_mut()) {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    let seed = MlKemSeed::from(raw);
    for b in raw.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    seed
}

fn derive_mlkem768_seed_diversified(ivk: &[u8; 32], diversifier: &[u8; 16]) -> MlKemSeed {
    let mut input = [0u8; 48];
    input[..32].copy_from_slice(ivk);
    input[32..].copy_from_slice(diversifier);
    let mut d = blake3_hash(b"penumbra2-mlkem768-div-d-v2", &input);
    let mut z = blake3_hash(b"penumbra2-mlkem768-div-z-v2", &input);
    let mut raw = [0u8; 64];
    raw[..32].copy_from_slice(&d);
    raw[32..].copy_from_slice(&z);
    for b in input.iter_mut().chain(d.iter_mut()).chain(z.iter_mut()) {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    let seed = MlKemSeed::from(raw);
    for b in raw.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    seed
}

/// Derive a diversified 1184-byte FIPS 203 ML-KEM-768 memo encapsulation key bound to `(ivk, diversifier)`
/// so distinct diversified payment addresses do not share a single linkable `ek`.
pub fn mlkem768_encapsulation_key_from_ivk_diversified(
    ivk: &[u8; 32],
    diversifier: &[u8; 16],
) -> [u8; MLKEM768_EK_BYTES] {
    let seed = derive_mlkem768_seed_diversified(ivk, diversifier);
    let dk = DecapsulationKey768::from_seed(seed);
    let ek_bytes = dk.encapsulation_key().to_bytes();
    let mut out = [0u8; MLKEM768_EK_BYTES];
    out.copy_from_slice(ek_bytes.as_slice());
    out
}

fn derive_kem_memo_key_v2(shared_secret: &[u8], kem_ct: &[u8], ek_hash: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(shared_secret.len() + kem_ct.len() + ek_hash.len());
    buf.extend_from_slice(shared_secret);
    buf.extend_from_slice(kem_ct);
    buf.extend_from_slice(ek_hash);
    let key = blake3_hash(b"penumbra2-mlkem768-memo-key-v2", &buf);
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    key
}

fn bind_aad_with_kem_ct_and_ek(aad: &[u8], kem_ct: &[u8], ek_hash: &[u8; 32]) -> Vec<u8> {
    let mut bound = Vec::with_capacity(aad.len() + kem_ct.len() + ek_hash.len());
    bound.extend_from_slice(aad);
    bound.extend_from_slice(kem_ct);
    bound.extend_from_slice(ek_hash);
    bound
}

/// Derive the recipient's public 1184-byte FIPS 203 ML-KEM-768 memo encapsulation key from `ivk`.
///
/// Deprecated for address unlinkability: prefer [`mlkem768_encapsulation_key_from_ivk_diversified`].
pub fn mlkem768_encapsulation_key_from_ivk(ivk: &[u8; 32]) -> [u8; MLKEM768_EK_BYTES] {
    let seed = derive_mlkem768_seed(ivk);
    let dk = DecapsulationKey768::from_seed(seed);
    let ek_bytes = dk.encapsulation_key().to_bytes();
    let mut out = [0u8; MLKEM768_EK_BYTES];
    out.copy_from_slice(ek_bytes.as_slice());
    out
}

fn derive_kem_memo_key(shared_secret: &[u8], kem_ct: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(shared_secret.len() + kem_ct.len());
    buf.extend_from_slice(shared_secret);
    buf.extend_from_slice(kem_ct);
    let key = blake3_hash(b"penumbra2-mlkem768-memo-key-v1", &buf);
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    key
}

fn bind_aad_with_kem_ct(aad: &[u8], kem_ct: &[u8]) -> Vec<u8> {
    let mut bound = Vec::with_capacity(aad.len() + kem_ct.len());
    bound.extend_from_slice(aad);
    bound.extend_from_slice(kem_ct);
    bound
}

/// Third-party post-quantum encrypted DA memo using FIPS 203 **ML-KEM-768** key encapsulation
/// combined with BLAKE3-CTR + Encrypt-then-MAC fixed-bucket memo encryption.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqKemEncryptedMemo {
    pub kem_ciphertext: Vec<u8>,
    pub memo: PqEncryptedMemo,
}

impl PqKemEncryptedMemo {
    /// Encapsulate a fresh symmetric key to `recipient_ek` (1184-byte FIPS 203 ML-KEM-768 key)
    /// and encrypt `plaintext` into a fixed-size `tier` bucket bound to `aad || kem_ciphertext`.
    pub fn encrypt_to_ek(
        recipient_ek: &[u8; MLKEM768_EK_BYTES],
        tier: DaMemoTier,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Self, MemoError> {
        let ek_arr = ml_kem::Key::<EncapsulationKey768>::try_from(recipient_ek.as_slice())
            .map_err(|_| MemoError::InvalidEncapsulationKey)?;
        let ek = EncapsulationKey768::new(&ek_arr).map_err(|_| MemoError::InvalidEncapsulationKey)?;
        let mut m_raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut m_raw);
        let m = B32::from(m_raw);
        let (ct, ss) = ek.encapsulate_deterministic(&m);
        for b in m_raw.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);

        let ct_slice = ct.as_slice();
        let mut sym_key = derive_kem_memo_key(ss.as_slice(), ct_slice);
        let bound_aad = bind_aad_with_kem_ct(aad, ct_slice);
        let memo_res = PqEncryptedMemo::encrypt(&sym_key, tier, plaintext, &bound_aad);
        for b in sym_key.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        let memo = memo_res?;
        Ok(Self {
            kem_ciphertext: ct_slice.to_vec(),
            memo,
        })
    }

    /// Decapsulate using the recipient wallet's viewing key (`ivk`) and decrypt + authenticate.
    pub fn decrypt_with_ivk(&self, ivk: &[u8; 32], aad: &[u8]) -> Result<Vec<u8>, MemoError> {
        if self.kem_ciphertext.len() != MLKEM768_CT_BYTES {
            return Err(MemoError::InvalidKemCiphertext {
                got: self.kem_ciphertext.len(),
            });
        }
        let ct = Ciphertext::<MlKem768>::try_from(self.kem_ciphertext.as_slice())
            .map_err(|_| MemoError::InvalidKemCiphertext {
                got: self.kem_ciphertext.len(),
            })?;
        let seed = derive_mlkem768_seed(ivk);
        let dk = DecapsulationKey768::from_seed(seed);
        let ss = dk.decapsulate(&ct);
        let mut sym_key = derive_kem_memo_key(ss.as_slice(), &self.kem_ciphertext);
        let bound_aad = bind_aad_with_kem_ct(aad, &self.kem_ciphertext);
        let plain = self.memo.decrypt(&sym_key, &bound_aad);
        for b in sym_key.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        plain
    }

    /// Encode with magic prefix `P2KM` for unambiguous wire detection alongside legacy memos.
    pub fn to_envelope_bytes(&self) -> Result<Vec<u8>, MemoError> {
        let body = postcard::to_allocvec(self).map_err(|_| MemoError::CodecError)?;
        let mut out = Vec::with_capacity(MLKEM768_ENVELOPE_MAGIC.len() + body.len());
        out.extend_from_slice(&MLKEM768_ENVELOPE_MAGIC);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Encapsulate a fresh symmetric key to a diversified `recipient_ek`, binding `H(recipient_ek)`
    /// into both the KDF and AEAD AAD (`P2K2` envelope) for contributory key binding and
    /// diversified address unlinkability.
    pub fn encrypt_to_ek_v2(
        recipient_ek: &[u8; MLKEM768_EK_BYTES],
        tier: DaMemoTier,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Self, MemoError> {
        let ek_arr = ml_kem::Key::<EncapsulationKey768>::try_from(recipient_ek.as_slice())
            .map_err(|_| MemoError::InvalidEncapsulationKey)?;
        let ek = EncapsulationKey768::new(&ek_arr).map_err(|_| MemoError::InvalidEncapsulationKey)?;
        let ek_hash = blake3_hash(b"penumbra2-mlkem768-ek-hash-v2", recipient_ek);
        let mut m_raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut m_raw);
        let m = B32::from(m_raw);
        let (ct, ss) = ek.encapsulate_deterministic(&m);
        for b in m_raw.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);

        let ct_slice = ct.as_slice();
        let mut sym_key = derive_kem_memo_key_v2(ss.as_slice(), ct_slice, &ek_hash);
        let bound_aad = bind_aad_with_kem_ct_and_ek(aad, ct_slice, &ek_hash);
        let memo_res = PqEncryptedMemo::encrypt(&sym_key, tier, plaintext, &bound_aad);
        for b in sym_key.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        let memo = memo_res?;
        Ok(Self {
            kem_ciphertext: ct_slice.to_vec(),
            memo,
        })
    }

    /// Decapsulate a v2 (`P2K2`) diversified, `ek`-bound memo using `(ivk, diversifier)`.
    pub fn decrypt_with_ivk_diversified(
        &self,
        ivk: &[u8; 32],
        diversifier: &[u8; 16],
        aad: &[u8],
    ) -> Result<Vec<u8>, MemoError> {
        if self.kem_ciphertext.len() != MLKEM768_CT_BYTES {
            return Err(MemoError::InvalidKemCiphertext {
                got: self.kem_ciphertext.len(),
            });
        }
        let ct = Ciphertext::<MlKem768>::try_from(self.kem_ciphertext.as_slice())
            .map_err(|_| MemoError::InvalidKemCiphertext {
                got: self.kem_ciphertext.len(),
            })?;
        let seed = derive_mlkem768_seed_diversified(ivk, diversifier);
        let dk = DecapsulationKey768::from_seed(seed);
        let ek_bytes = dk.encapsulation_key().to_bytes();
        let ek_hash = blake3_hash(b"penumbra2-mlkem768-ek-hash-v2", ek_bytes.as_slice());
        let ss = dk.decapsulate(&ct);
        let mut sym_key = derive_kem_memo_key_v2(ss.as_slice(), &self.kem_ciphertext, &ek_hash);
        let bound_aad = bind_aad_with_kem_ct_and_ek(aad, &self.kem_ciphertext, &ek_hash);
        let plain = self.memo.decrypt(&sym_key, &bound_aad);
        for b in sym_key.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        plain
    }

    /// Encode with magic prefix `P2K2` for v2 diversified, `ek`-bound memos.
    pub fn to_v2_envelope_bytes(&self) -> Result<Vec<u8>, MemoError> {
        let body = postcard::to_allocvec(self).map_err(|_| MemoError::CodecError)?;
        let mut out = Vec::with_capacity(MLKEM768_DIVERSIFIED_ENVELOPE_MAGIC.len() + body.len());
        out.extend_from_slice(&MLKEM768_DIVERSIFIED_ENVELOPE_MAGIC);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Decode if and only if `raw` begins with `MLKEM768_DIVERSIFIED_ENVELOPE_MAGIC` (`P2K2`).
    pub fn from_v2_envelope_bytes(raw: &[u8]) -> Option<Result<Self, MemoError>> {
        let rest = raw.strip_prefix(&MLKEM768_DIVERSIFIED_ENVELOPE_MAGIC)?;
        Some(postcard::from_bytes(rest).map_err(|_| MemoError::CodecError))
    }

    /// Decode if and only if `raw` begins with `MLKEM768_ENVELOPE_MAGIC` (`P2KM`).
    pub fn from_envelope_bytes(raw: &[u8]) -> Option<Result<Self, MemoError>> {
        let rest = raw.strip_prefix(&MLKEM768_ENVELOPE_MAGIC)?;
        Some(postcard::from_bytes(rest).map_err(|_| MemoError::CodecError))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mlkem768_third_party_memo_roundtrip_and_attacks() {
        let alice_ivk = [0x11u8; 32];
        let bob_ivk = [0x22u8; 32];
        let bob_ek = mlkem768_encapsulation_key_from_ivk(&bob_ivk);
        assert_eq!(bob_ek.len(), MLKEM768_EK_BYTES);
        // Deterministic derivation from ivk
        assert_eq!(bob_ek, mlkem768_encapsulation_key_from_ivk(&bob_ivk));
        assert_ne!(bob_ek, mlkem768_encapsulation_key_from_ivk(&alice_ivk));

        let aad = b"note-commitment-32b";
        let msg = b"private third-party shielded payment via FIPS 203 ML-KEM-768";
        let env = PqKemEncryptedMemo::encrypt_to_ek(&bob_ek, DaMemoTier::Standard512, msg, aad)
            .expect("encrypt_to_ek");
        assert_eq!(env.kem_ciphertext.len(), MLKEM768_CT_BYTES);
        assert_eq!(env.memo.ciphertext.len(), MEMO_BUCKET_STANDARD);

        let wire = env.to_envelope_bytes().expect("encode");
        assert!(wire.starts_with(&MLKEM768_ENVELOPE_MAGIC));
        let decoded = PqKemEncryptedMemo::from_envelope_bytes(&wire)
            .expect("magic present")
            .expect("decode");
        assert_eq!(decoded.decrypt_with_ivk(&bob_ivk, aad).expect("dec"), msg);

        // Extended 2048 B bucket round-trip
        let big = vec![b'z'; 1500];
        let env_ext =
            PqKemEncryptedMemo::encrypt_to_ek(&bob_ek, DaMemoTier::Extended2048, &big, aad)
                .expect("ext");
        assert_eq!(env_ext.memo.ciphertext.len(), MEMO_BUCKET_EXTENDED);
        assert_eq!(env_ext.decrypt_with_ivk(&bob_ivk, aad).expect("dec ext"), big);

        // Wrong ivk (Alice tries to read Bob's memo) -> AuthFailed (implicit rejection!)
        assert_eq!(
            decoded.decrypt_with_ivk(&alice_ivk, aad),
            Err(MemoError::AuthFailed)
        );
        // Tampered KEM ciphertext -> AuthFailed
        let mut bad_ct = decoded.clone();
        bad_ct.kem_ciphertext[7] ^= 0x01;
        assert_eq!(
            bad_ct.decrypt_with_ivk(&bob_ivk, aad),
            Err(MemoError::AuthFailed)
        );
        // Wrong AAD -> AuthFailed
        assert_eq!(
            decoded.decrypt_with_ivk(&bob_ivk, b"different-cm"),
            Err(MemoError::AuthFailed)
        );
        // Non-canonical encapsulation key (all 0xff >= q=3329) -> InvalidEncapsulationKey
        assert_eq!(
            PqKemEncryptedMemo::encrypt_to_ek(&[0xffu8; MLKEM768_EK_BYTES], DaMemoTier::Standard512, msg, aad),
            Err(MemoError::InvalidEncapsulationKey)
        );
        // PqSpendKey and PqFullViewingKey expose identical ML-KEM-768 encapsulation key
        let sk = crate::keys::PqSpendKey::from_seed([0x33u8; 32]);
        assert_eq!(
            sk.memo_encapsulation_key(),
            sk.full_viewing_key().memo_encapsulation_key()
        );
    }

    #[test]
    fn test_mlkem768_v2_diversified_ek_bound_memos() {
        let ivk = [0x42u8; 32];
        let d1 = [0x01u8; 16];
        let d2 = [0x02u8; 16];
        let aad = b"tx-effect-hash-v2";
        let msg = b"diversified unlinkable memo";

        let ek1 = mlkem768_encapsulation_key_from_ivk_diversified(&ivk, &d1);
        let ek2 = mlkem768_encapsulation_key_from_ivk_diversified(&ivk, &d2);
        assert_ne!(ek1, ek2, "distinct diversifiers must produce distinct eks");
        assert_ne!(ek1, mlkem768_encapsulation_key_from_ivk(&ivk));

        let env = PqKemEncryptedMemo::encrypt_to_ek_v2(&ek1, DaMemoTier::Standard512, msg, aad)
            .expect("encrypt_to_ek_v2");
        let wire = env.to_v2_envelope_bytes().expect("encode v2");
        assert!(wire.starts_with(&MLKEM768_DIVERSIFIED_ENVELOPE_MAGIC));
        assert!(PqKemEncryptedMemo::from_envelope_bytes(&wire).is_none());
        let decoded = PqKemEncryptedMemo::from_v2_envelope_bytes(&wire)
            .expect("magic present")
            .expect("decode v2");

        assert_eq!(
            decoded
                .decrypt_with_ivk_diversified(&ivk, &d1, aad)
                .expect("decrypt v2"),
            msg
        );
        // Wrong diversifier fails closed (implicit rejection + ek_hash AAD/KDF mismatch)
        assert_eq!(
            decoded.decrypt_with_ivk_diversified(&ivk, &d2, aad),
            Err(MemoError::AuthFailed)
        );
        // Legacy P2KM decrypt cannot open P2K2
        assert_eq!(
            decoded.decrypt_with_ivk(&ivk, aad),
            Err(MemoError::AuthFailed)
        );
    }

    #[test]
    fn test_fee_tiered_pq_memo_padding_and_auth() {
        let key = [0x5Au8; 32];
        let aad = b"tx-effect-hash-01";

        let short = PqEncryptedMemo::encrypt(&key, DaMemoTier::Standard512, b"hi", aad).expect("enc");
        let med = PqEncryptedMemo::encrypt(
            &key,
            DaMemoTier::Standard512,
            b"Invoice #442: 45 USDC for GPU prover pass",
            aad,
        )
        .expect("enc");

        // Exact same ciphertext size (512 B) regardless of plaintext length!
        assert_eq!(short.ciphertext.len(), 512);
        assert_eq!(med.ciphertext.len(), 512);
        assert_eq!(DaMemoTier::Standard512.da_fee_micro_um(), 500);
        assert_eq!(DaMemoTier::Extended2048.da_fee_micro_um(), 2_000);

        assert_eq!(short.decrypt(&key, aad).expect("dec"), b"hi");
        assert_eq!(
            med.decrypt(&key, aad).expect("dec"),
            b"Invoice #442: 45 USDC for GPU prover pass"
        );

        // Wrong key, wrong AAD, or 1-bit tamper MUST fail authentication!
        assert_eq!(short.decrypt(&[0x00u8; 32], aad), Err(MemoError::AuthFailed));
        assert_eq!(short.decrypt(&key, b"other-tx"), Err(MemoError::AuthFailed));
        let mut tampered = short.clone();
        tampered.ciphertext[10] ^= 0x01;
        assert_eq!(tampered.decrypt(&key, aad), Err(MemoError::AuthFailed));

        // Oversized plaintext for Standard512 rejected cleanly; fits Extended2048!
        let big = vec![b'x'; 1200];
        assert!(PqEncryptedMemo::encrypt(&key, DaMemoTier::Standard512, &big, aad).is_err());
        let ext = PqEncryptedMemo::encrypt(&key, DaMemoTier::Extended2048, &big, aad).expect("ext");
        assert_eq!(ext.ciphertext.len(), 2048);
        assert_eq!(ext.decrypt(&key, aad).expect("dec ext"), big);
    }
}
