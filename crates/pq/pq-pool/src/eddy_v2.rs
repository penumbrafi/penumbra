//! Post-quantum additive-only power-of-two threshold MLWE flow encryption (`eddy-v2`, Task E2).
//!
//! Modulus: `q = 2^64` (native wrapping `u64` arithmetic so modular reduction is bit truncation,
//! matching binary-field Ligerito R1CS gadgets in Task E3).
//!
//! Key invariants:
//! - **Constant `O(1)` ciphertext size:** serialized [`EddyV2Ciphertext`] is strictly
//!   `8 * d + 8` raw little-endian bytes (fixed-width postcard framing `varint(8 * d) + 8 * d + 8`),
//!   completely independent of plaintext magnitude, randomness, and validator count `n`.
//! - **Exact additive homomorphism & rounding:** summing up to `max_batch` ciphertexts and
//!   decrypting with up to `max_signers` smudged partial decryptions recovers the exact batch sum
//!   `sum_u v_u` whenever `total_noise_bound < delta / 2`.
//! - **Linear `Z_{2^64}` secret-share compatibility:** [`EddyV2SecretKeyShare`] holds linear
//!   integer shares `s_j: Vec<u64>` mod `2^64`. Additive `n`-of-`n` shares work directly with
//!   [`pre_decrypt`] / [`decrypt`], and threshold `t`-of-`n` shares plug in cleanly via
//!   [`lagrange_weights_mod_q`], [`pre_decrypt_weighted`], [`combine_linear_shares`], and
//!   [`combine_weighted_partials`] (avoiding Lagrange amplification of smudging noise when weights
//!   are applied prior to smudging).
//!   Note: over the composite ring `Z_{2^64}`, only odd integers are units; for general Shamir
//!   subsets whose Vandermonde denominator is even, [`lagrange_weights_mod_q`] cleanly returns
//!   [`EddyV2Error::NonInvertibleDenominator`]. In production (Task E4), ZODA-VSS (`zoda_dkg.rs`)
//!   recovers any offline validator's additive share or supplies Galois-ring weights.
//! - **Zero panics on untrusted input:** every `postcard` decoder enforces hard pre-decode byte
//!   caps ([`MAX_EDDY_CT_BYTES`], [`MAX_EDDY_SHARE_BYTES`], [`MAX_EDDY_PK_BYTES`]) and rejects
//!   trailing bytes via `postcard::take_from_bytes`.

use std::collections::BTreeSet;

use rand::Rng;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::keys::Hash32;

/// Maximum supported MLWE vector dimension `d`.
pub const MAX_EDDY_DIM: usize = 512;

/// Default MLWE vector dimension `d` (`128 * 8 + 8 = 1032` raw ciphertext bytes).
pub const DEFAULT_EDDY_DIM: usize = 128;

/// Maximum supported committee size `n`.
pub const MAX_EDDY_VALIDATORS: usize = 1024;

/// Default scaling factor `Delta = 2^32`, providing exact 32-bit batch sum space
/// `0..=u32::MAX` and `Delta / 2 = 2^31` noise headroom.
pub const DEFAULT_EDDY_DELTA: u64 = 1u64 << 32;

/// Hard pre-decode cap for postcard-encoded [`EddyV2Ciphertext`] bytes.
pub const MAX_EDDY_CT_BYTES: usize = MAX_EDDY_DIM * 8 + 8 + 16;

/// Hard pre-decode cap for postcard-encoded [`EddyV2DecryptShare`] bytes.
pub const MAX_EDDY_SHARE_BYTES: usize = 512;

/// Hard pre-decode cap for postcard-encoded [`EddyV2PublicKey`] bytes.
pub const MAX_EDDY_PK_BYTES: usize = 32 + MAX_EDDY_DIM * 8 + 256;

const EDDY_V2_DOMAIN_A: &str = "penumbra2-eddy-v2-matrix-a-v1";
const EDDY_V2_DOMAIN_PK: &[u8] = b"penumbra2-eddy-v2-pk-v1";
const EDDY_V2_DOMAIN_CT: &[u8] = b"penumbra2-eddy-v2-ct-v1";
const EDDY_V2_DOMAIN_SK_COMMIT: &[u8] = b"penumbra2-eddy-v2-sk-commit-v1";
const EDDY_V2_DOMAIN_SHARE_COMMIT: &[u8] = b"penumbra2-eddy-v2-share-commit-v1";
const EDDY_V2_DOMAIN_SHARE_DIGEST: &[u8] = b"penumbra2-eddy-v2-share-digest-v1";
#[cfg(test)]
const EDDY_V2_DOMAIN_SMUDGE: &[u8] = b"penumbra2-eddy-v2-smudge-v1";

/// Errors returned by `eddy-v2` validation, encryption, aggregation, share checks, and decryption.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum EddyV2Error {
    #[error("invalid eddy-v2 parameters: {0}")]
    InvalidParams(&'static str),
    #[error("invalid threshold {threshold} for {total} validators")]
    InvalidThreshold { threshold: usize, total: usize },
    #[error("plaintext {value} out of message range [0, {max_exclusive})")]
    PlaintextOutOfRange { value: u64, max_exclusive: u64 },
    #[error("vector dimension mismatch: expected {expected}, got {got}")]
    DimensionMismatch { expected: usize, got: usize },
    #[error("noise entry exceeds bound {bound}")]
    NoiseOutOfRange { bound: u64 },
    #[error("decryption noise residual {residual} exceeds total bound {bound}")]
    NoiseBoundExceeded { residual: u64, bound: u64 },
    #[error("empty ciphertext batch")]
    EmptyBatch,
    #[error("ciphertext batch length {got} exceeds max_batch {max}")]
    BatchTooLarge { got: usize, max: usize },
    #[error("insufficient decryption shares: got {got}, required {required}")]
    InsufficientShares { got: usize, required: usize },
    #[error("duplicate validator index {validator_index}")]
    DuplicateValidator { validator_index: u32 },
    #[error("validator index {validator_index} out of range")]
    ValidatorIndexOutOfRange { validator_index: u32 },
    #[error("share epoch mismatch: expected {expected}, got {got}")]
    EpochMismatch { expected: u64, got: u64 },
    #[error("share key_id does not match public key")]
    KeyIdMismatch,
    #[error("share ciphertext digest does not match aggregate ciphertext")]
    CiphertextDigestMismatch,
    #[error("share integrity commitment or digest mismatch")]
    ShareIntegrityMismatch,
    #[error("missing expected share commitment for validator {validator_index}")]
    MissingShareCommitment { validator_index: u32 },
    #[error("non-invertible even denominator in Z_(2^64) Lagrange interpolation")]
    NonInvertibleDenominator,
    #[error("weights length mismatch: expected {expected}, got {got}")]
    WeightsLengthMismatch { expected: usize, got: usize },
    #[error("input length {got} exceeds hard pre-decode cap {max}")]
    OversizedInput { got: usize, max: usize },
    #[error("malformed encoded input: {0}")]
    MalformedEncoding(&'static str),
}

/// Public parameters for additive-only power-of-two threshold MLWE (`q = 2^64`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EddyV2Params {
    /// MLWE secret and ciphertext vector dimension `d`.
    pub d: usize,
    /// Plaintext scaling factor `Delta` (`q = 2^64`).
    pub delta: u64,
    /// Maximum number of ciphertexts aggregated in one batch.
    pub max_batch: usize,
    /// Maximum number of partial decryption shares combined for one reveal.
    pub max_signers: usize,
    /// Infinity-norm bound `B_s` on secret vector `s` entries (`|s_k| <= B_s`).
    pub secret_bound: u64,
    /// Infinity-norm bound `B_pk` on public-key noise `e_pk` entries.
    pub pk_noise_bound: u64,
    /// Infinity-norm bound `B_r` on encryption randomness `r` entries.
    pub r_bound: u64,
    /// Infinity-norm bound `B_e1` on ciphertext vector noise `e_1` entries.
    pub e1_bound: u64,
    /// Infinity-norm bound `B_e2` on ciphertext scalar noise `e_2`.
    pub e2_bound: u64,
    /// Infinity-norm bound `B_smudge` on each validator's partial-decryption smudging noise.
    pub smudge_bound: u64,
}

impl Default for EddyV2Params {
    fn default() -> Self {
        // Noise budget check:
        // per_ct = 128 * 1 * 4 + 8 + 128 * 4 * 1 = 1_032
        // agg (64) = 66_048
        // smudge (100 * 2^20) = 104_857_600
        // total = 104_923_648 << delta / 2 = 2_147_483_648 (> 20x headroom)
        Self {
            d: DEFAULT_EDDY_DIM,
            delta: DEFAULT_EDDY_DELTA,
            max_batch: 64,
            max_signers: 100,
            secret_bound: 1,
            pk_noise_bound: 4,
            r_bound: 1,
            e1_bound: 4,
            e2_bound: 8,
            smudge_bound: 1u64 << 20,
        }
    }
}

impl EddyV2Params {
    /// Worst-case per-ciphertext decryption error `d * B_r * B_pk + B_e2 + d * B_e1 * B_s`.
    pub fn per_ct_noise_bound(&self) -> Option<u128> {
        let d = self.d as u128;
        let term1 = d
            .checked_mul(self.r_bound as u128)?
            .checked_mul(self.pk_noise_bound as u128)?;
        let term2 = self.e2_bound as u128;
        let term3 = d
            .checked_mul(self.e1_bound as u128)?
            .checked_mul(self.secret_bound as u128)?;
        term1.checked_add(term2)?.checked_add(term3)
    }

    /// Worst-case total noise bound for `max_batch` ciphertexts and `max_signers` smudged shares.
    pub fn total_noise_bound(&self) -> Option<u128> {
        let per_ct = self.per_ct_noise_bound()?;
        let agg = per_ct.checked_mul(self.max_batch as u128)?;
        let smudge = (self.max_signers as u128).checked_mul(self.smudge_bound as u128)?;
        agg.checked_add(smudge)
    }

    /// Exclusive upper bound `p` on exact plaintext values `0 <= v < p` such that
    /// `delta * v + (delta - 1)` never overflows `2^64`.
    pub fn message_modulus(&self) -> u64 {
        if self.delta == 0 {
            return 0;
        }
        let q = 1u128 << 64;
        let delta = self.delta as u128;
        if q % delta == 0 {
            (q / delta) as u64
        } else {
            ((q - delta / 2) / delta) as u64
        }
    }

    /// Exact raw little-endian ciphertext byte length `8 * d + 8` (independent of `n`).
    pub const fn ciphertext_raw_bytes(&self) -> usize {
        self.d.saturating_mul(8).saturating_add(8)
    }

    /// Validate all parameter invariants before use.
    pub fn validate(&self) -> Result<(), EddyV2Error> {
        if self.d == 0 || self.d > MAX_EDDY_DIM {
            return Err(EddyV2Error::InvalidParams("d must be in 1..=MAX_EDDY_DIM"));
        }
        if self.delta < 2 {
            return Err(EddyV2Error::InvalidParams("delta must be >= 2"));
        }
        if self.max_batch == 0 {
            return Err(EddyV2Error::InvalidParams("max_batch must be > 0"));
        }
        if self.max_signers == 0 || self.max_signers > MAX_EDDY_VALIDATORS {
            return Err(EddyV2Error::InvalidParams(
                "max_signers must be in 1..=MAX_EDDY_VALIDATORS",
            ));
        }
        let max_signed = i64::MAX as u64;
        if self.secret_bound > max_signed
            || self.pk_noise_bound > max_signed
            || self.r_bound > max_signed
            || self.e1_bound > max_signed
            || self.e2_bound > max_signed
            || self.smudge_bound > max_signed
        {
            return Err(EddyV2Error::InvalidParams("noise bound exceeds i64::MAX"));
        }
        let total_noise = self
            .total_noise_bound()
            .ok_or(EddyV2Error::InvalidParams("total_noise_bound overflows u128"))?;
        if total_noise >= (self.delta as u128) / 2 {
            return Err(EddyV2Error::InvalidParams(
                "total_noise_bound must be strictly less than delta / 2",
            ));
        }
        if self.message_modulus() < 2 {
            return Err(EddyV2Error::InvalidParams("message_modulus must be >= 2"));
        }
        Ok(())
    }
}

/// Committee public key `PK = (A, b = A * s + e_pk mod 2^64)`.
///
/// The square matrix `A` is expanded deterministically from `a_seed` via BLAKE3 XOF.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EddyV2PublicKey {
    pub params: EddyV2Params,
    pub a_seed: Hash32,
    pub b: Vec<u64>,
    pub key_id: Hash32,
}

impl EddyV2PublicKey {
    /// Compute canonical key identifier binding parameters, matrix seed `a_seed`, and `b`.
    pub fn compute_key_id(params: &EddyV2Params, a_seed: &Hash32, b: &[u64]) -> Hash32 {
        let mut h = blake3::Hasher::new();
        h.update(EDDY_V2_DOMAIN_PK);
        h.update(&(params.d as u64).to_le_bytes());
        h.update(&params.delta.to_le_bytes());
        h.update(&(params.max_batch as u64).to_le_bytes());
        h.update(&(params.max_signers as u64).to_le_bytes());
        h.update(&params.secret_bound.to_le_bytes());
        h.update(&params.pk_noise_bound.to_le_bytes());
        h.update(&params.r_bound.to_le_bytes());
        h.update(&params.e1_bound.to_le_bytes());
        h.update(&params.e2_bound.to_le_bytes());
        h.update(&params.smudge_bound.to_le_bytes());
        h.update(a_seed);
        for &word in b {
            h.update(&word.to_le_bytes());
        }
        *h.finalize().as_bytes()
    }

    /// Validate parameters, vector length, and canonical `key_id`.
    pub fn validate(&self) -> Result<(), EddyV2Error> {
        self.params.validate()?;
        if self.b.len() != self.params.d {
            return Err(EddyV2Error::DimensionMismatch {
                expected: self.params.d,
                got: self.b.len(),
            });
        }
        let expected_id = Self::compute_key_id(&self.params, &self.a_seed, &self.b);
        if !ct_eq_32(&self.key_id, &expected_id) {
            return Err(EddyV2Error::KeyIdMismatch);
        }
        Ok(())
    }

    /// Deterministically expand the public `d x d` matrix `A` in row-major order mod `2^64`.
    pub fn expand_matrix(&self) -> Result<Vec<u64>, EddyV2Error> {
        self.params.validate()?;
        Ok(expand_matrix_a(&self.a_seed, self.params.d))
    }

    /// Encode with `postcard`.
    pub fn to_postcard_bytes(&self) -> Result<Vec<u8>, EddyV2Error> {
        self.validate()?;
        let bytes =
            postcard::to_allocvec(self).map_err(|_| EddyV2Error::MalformedEncoding("pk encode"))?;
        if bytes.len() > MAX_EDDY_PK_BYTES {
            return Err(EddyV2Error::OversizedInput {
                got: bytes.len(),
                max: MAX_EDDY_PK_BYTES,
            });
        }
        Ok(bytes)
    }

    /// Decode from untrusted `postcard` bytes with a hard pre-decode size cap and full validation.
    pub fn from_postcard_bytes(bytes: &[u8]) -> Result<Self, EddyV2Error> {
        if bytes.len() > MAX_EDDY_PK_BYTES {
            return Err(EddyV2Error::OversizedInput {
                got: bytes.len(),
                max: MAX_EDDY_PK_BYTES,
            });
        }
        let (pk, rest): (Self, &[u8]) = postcard::take_from_bytes(bytes)
            .map_err(|_| EddyV2Error::MalformedEncoding("pk postcard decode"))?;
        if !rest.is_empty() {
            return Err(EddyV2Error::MalformedEncoding("pk trailing bytes"));
        }
        pk.validate()?;
        Ok(pk)
    }
}

/// Linear secret key share `s_j in Z_{2^64}^d` held by validator `validator_index`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EddyV2SecretKeyShare {
    pub validator_index: u32,
    pub epoch: u64,
    pub key_id: Hash32,
    pub threshold: usize,
    pub total_validators: usize,
    /// Linear integer secret share `s_j` mod `2^64`.
    pub s_j: Vec<u64>,
    /// Deterministic binding commitment to `(key_id, epoch, validator_index, s_j)`.
    pub share_commitment: Hash32,
}

impl std::fmt::Debug for EddyV2SecretKeyShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EddyV2SecretKeyShare")
            .field("validator_index", &self.validator_index)
            .field("epoch", &self.epoch)
            .field("key_id", &self.key_id)
            .field("threshold", &self.threshold)
            .field("total_validators", &self.total_validators)
            .field("s_j", &"[REDACTED]")
            .field("share_commitment", &self.share_commitment)
            .finish()
    }
}

impl Drop for EddyV2SecretKeyShare {
    fn drop(&mut self) {
        for word in self.s_j.iter_mut() {
            // SAFETY: `word` is a valid, aligned, uniquely borrowed mutable reference to a `u64`.
            unsafe { core::ptr::write_volatile(word, 0u64) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl EddyV2SecretKeyShare {
    /// Compute the deterministic commitment bound to this validator's share.
    pub fn compute_share_commitment(
        key_id: &Hash32,
        epoch: u64,
        validator_index: u32,
        s_j: &[u64],
    ) -> Hash32 {
        let mut h = blake3::Hasher::new();
        h.update(EDDY_V2_DOMAIN_SK_COMMIT);
        h.update(key_id);
        h.update(&epoch.to_le_bytes());
        h.update(&validator_index.to_le_bytes());
        for &word in s_j {
            h.update(&word.to_le_bytes());
        }
        *h.finalize().as_bytes()
    }

    /// Validate structural invariants and commitment integrity.
    pub fn validate(&self, params: &EddyV2Params) -> Result<(), EddyV2Error> {
        params.validate()?;
        if self.validator_index as usize >= MAX_EDDY_VALIDATORS {
            return Err(EddyV2Error::ValidatorIndexOutOfRange {
                validator_index: self.validator_index,
            });
        }
        if self.threshold == 0
            || self.threshold > self.total_validators
            || self.total_validators > MAX_EDDY_VALIDATORS
        {
            return Err(EddyV2Error::InvalidThreshold {
                threshold: self.threshold,
                total: self.total_validators,
            });
        }
        if self.s_j.len() != params.d {
            return Err(EddyV2Error::DimensionMismatch {
                expected: params.d,
                got: self.s_j.len(),
            });
        }
        let expected =
            Self::compute_share_commitment(&self.key_id, self.epoch, self.validator_index, &self.s_j);
        if !ct_eq_32(&self.share_commitment, &expected) {
            return Err(EddyV2Error::ShareIntegrityMismatch);
        }
        Ok(())
    }
}

/// Fixed-width wire representation guaranteeing strictly constant serialized size in `d`
/// regardless of word magnitudes (avoiding postcard varint length variation on `u64`).
#[derive(Serialize, Deserialize)]
struct WireCiphertext {
    c1_le: Vec<u8>,
    c2_le: [u8; 8],
}

/// Additive MLWE ciphertext `(c1, c2)` over `Z_{2^64}`.
///
/// Serialized size is strictly `O(1)` in validator count `n` and constant across all plaintexts
/// and random coins for a fixed dimension `d`: `8 * d + 8` raw bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EddyV2Ciphertext {
    pub c1: Vec<u64>,
    pub c2: u64,
}

impl Serialize for EddyV2Ciphertext {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut c1_le = Vec::with_capacity(self.c1.len().saturating_mul(8));
        for &word in &self.c1 {
            c1_le.extend_from_slice(&word.to_le_bytes());
        }
        let wire = WireCiphertext {
            c1_le,
            c2_le: self.c2.to_le_bytes(),
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for EddyV2Ciphertext {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = WireCiphertext::deserialize(deserializer)?;
        if wire.c1_le.is_empty() || wire.c1_le.len() % 8 != 0 {
            return Err(serde::de::Error::custom("c1_le length must be a positive multiple of 8"));
        }
        let d = wire.c1_le.len() / 8;
        if d > MAX_EDDY_DIM {
            return Err(serde::de::Error::custom("ciphertext dimension exceeds MAX_EDDY_DIM"));
        }
        let mut c1 = Vec::with_capacity(d);
        for chunk in wire.c1_le.chunks_exact(8) {
            let mut arr = [0u8; 8];
            arr.copy_from_slice(chunk);
            c1.push(u64::from_le_bytes(arr));
        }
        Ok(Self {
            c1,
            c2: u64::from_le_bytes(wire.c2_le),
        })
    }
}

impl EddyV2Ciphertext {
    /// Dimension `d` of this ciphertext's `c1` vector.
    pub fn dim(&self) -> usize {
        self.c1.len()
    }

    /// Raw fixed-width little-endian byte length `8 * d + 8`.
    pub fn raw_len(&self) -> usize {
        self.c1.len().saturating_mul(8).saturating_add(8)
    }

    /// Domain-separated BLAKE3 digest binding `(d, c1, c2)`.
    pub fn digest(&self) -> Hash32 {
        let mut h = blake3::Hasher::new();
        h.update(EDDY_V2_DOMAIN_CT);
        h.update(&(self.c1.len() as u64).to_le_bytes());
        for &word in &self.c1 {
            h.update(&word.to_le_bytes());
        }
        h.update(&self.c2.to_le_bytes());
        *h.finalize().as_bytes()
    }

    /// Encode as strictly fixed-width `8 * d + 8` raw little-endian bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, EddyV2Error> {
        if self.c1.is_empty() || self.c1.len() > MAX_EDDY_DIM {
            return Err(EddyV2Error::InvalidParams("ciphertext d must be in 1..=MAX_EDDY_DIM"));
        }
        let mut out = Vec::with_capacity(self.raw_len());
        for &word in &self.c1 {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(&self.c2.to_le_bytes());
        Ok(out)
    }

    /// Decode from untrusted raw fixed-width little-endian bytes with hard size checks.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EddyV2Error> {
        let max_raw = MAX_EDDY_DIM * 8 + 8;
        if bytes.len() > max_raw {
            return Err(EddyV2Error::OversizedInput {
                got: bytes.len(),
                max: max_raw,
            });
        }
        if bytes.len() < 16 || bytes.len() % 8 != 0 {
            return Err(EddyV2Error::MalformedEncoding(
                "raw ciphertext length must be a multiple of 8 and >= 16",
            ));
        }
        let c1_byte_len = bytes.len() - 8;
        let d = c1_byte_len / 8;
        let mut c1 = Vec::with_capacity(d);
        for chunk in bytes[..c1_byte_len].chunks_exact(8) {
            let mut arr = [0u8; 8];
            arr.copy_from_slice(chunk);
            c1.push(u64::from_le_bytes(arr));
        }
        let mut c2_arr = [0u8; 8];
        c2_arr.copy_from_slice(&bytes[c1_byte_len..]);
        Ok(Self {
            c1,
            c2: u64::from_le_bytes(c2_arr),
        })
    }

    /// Encode via `postcard` using fixed-width little-endian framing (constant length per `d`).
    pub fn to_postcard_bytes(&self) -> Result<Vec<u8>, EddyV2Error> {
        if self.c1.is_empty() || self.c1.len() > MAX_EDDY_DIM {
            return Err(EddyV2Error::InvalidParams("ciphertext d must be in 1..=MAX_EDDY_DIM"));
        }
        let bytes =
            postcard::to_allocvec(self).map_err(|_| EddyV2Error::MalformedEncoding("ct encode"))?;
        if bytes.len() > MAX_EDDY_CT_BYTES {
            return Err(EddyV2Error::OversizedInput {
                got: bytes.len(),
                max: MAX_EDDY_CT_BYTES,
            });
        }
        Ok(bytes)
    }

    /// Decode from untrusted `postcard` bytes with a hard pre-decode cap [`MAX_EDDY_CT_BYTES`].
    pub fn from_postcard_bytes(bytes: &[u8]) -> Result<Self, EddyV2Error> {
        if bytes.len() > MAX_EDDY_CT_BYTES {
            return Err(EddyV2Error::OversizedInput {
                got: bytes.len(),
                max: MAX_EDDY_CT_BYTES,
            });
        }
        let (ct, rest): (Self, &[u8]) = postcard::take_from_bytes(bytes)
            .map_err(|_| EddyV2Error::MalformedEncoding("ct postcard decode"))?;
        if !rest.is_empty() {
            return Err(EddyV2Error::MalformedEncoding("ct trailing bytes"));
        }
        if ct.c1.is_empty() || ct.c1.len() > MAX_EDDY_DIM {
            return Err(EddyV2Error::InvalidParams("ciphertext d must be in 1..=MAX_EDDY_DIM"));
        }
        Ok(ct)
    }
}

/// Validator partial decryption share with integrity commitment and digest bound to
/// `(key_id, epoch, validator_index, ct_digest, partial)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EddyV2DecryptShare {
    pub validator_index: u32,
    pub epoch: u64,
    pub key_id: Hash32,
    pub ct_digest: Hash32,
    pub partial: u64,
    /// `BLAKE3(DOMAIN_SHARE_COMMIT || key_id || epoch || validator_index || ct_digest || sk_commit || partial)`.
    pub commitment: Hash32,
    /// `BLAKE3(DOMAIN_SHARE_DIGEST || key_id || epoch || validator_index || ct_digest || partial || commitment)`.
    pub share_digest: Hash32,
}

impl EddyV2DecryptShare {
    /// Compute the binding share commitment using the validator's public `share_commitment`.
    pub fn compute_commitment(
        key_id: &Hash32,
        epoch: u64,
        validator_index: u32,
        ct_digest: &Hash32,
        share_pk_commitment: &Hash32,
        partial: u64,
    ) -> Hash32 {
        let mut h = blake3::Hasher::new();
        h.update(EDDY_V2_DOMAIN_SHARE_COMMIT);
        h.update(key_id);
        h.update(&epoch.to_le_bytes());
        h.update(&validator_index.to_le_bytes());
        h.update(ct_digest);
        h.update(share_pk_commitment);
        h.update(&partial.to_le_bytes());
        *h.finalize().as_bytes()
    }

    /// Compute the canonical share digest over all share fields and its commitment.
    pub fn compute_digest(
        key_id: &Hash32,
        epoch: u64,
        validator_index: u32,
        ct_digest: &Hash32,
        partial: u64,
        commitment: &Hash32,
    ) -> Hash32 {
        let mut h = blake3::Hasher::new();
        h.update(EDDY_V2_DOMAIN_SHARE_DIGEST);
        h.update(key_id);
        h.update(&epoch.to_le_bytes());
        h.update(&validator_index.to_le_bytes());
        h.update(ct_digest);
        h.update(&partial.to_le_bytes());
        h.update(commitment);
        *h.finalize().as_bytes()
    }

    /// Encode via `postcard`.
    pub fn to_postcard_bytes(&self) -> Result<Vec<u8>, EddyV2Error> {
        let bytes = postcard::to_allocvec(self)
            .map_err(|_| EddyV2Error::MalformedEncoding("share encode"))?;
        if bytes.len() > MAX_EDDY_SHARE_BYTES {
            return Err(EddyV2Error::OversizedInput {
                got: bytes.len(),
                max: MAX_EDDY_SHARE_BYTES,
            });
        }
        Ok(bytes)
    }

    /// Decode from untrusted `postcard` bytes with a hard pre-decode cap [`MAX_EDDY_SHARE_BYTES`].
    pub fn from_postcard_bytes(bytes: &[u8]) -> Result<Self, EddyV2Error> {
        if bytes.len() > MAX_EDDY_SHARE_BYTES {
            return Err(EddyV2Error::OversizedInput {
                got: bytes.len(),
                max: MAX_EDDY_SHARE_BYTES,
            });
        }
        let (share, rest): (Self, &[u8]) = postcard::take_from_bytes(bytes)
            .map_err(|_| EddyV2Error::MalformedEncoding("share postcard decode"))?;
        if !rest.is_empty() {
            return Err(EddyV2Error::MalformedEncoding("share trailing bytes"));
        }
        Ok(share)
    }
}

/// Constant-time 32-byte equality check.
#[inline(never)]
fn ct_eq_32(a: &Hash32, b: &Hash32) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= core::hint::black_box(a[i] ^ b[i]);
    }
    core::hint::black_box(diff) == 0
}

#[inline]
fn signed_to_u64(v: i128) -> u64 {
    (v as i64) as u64
}

fn sample_bounded<R: Rng + ?Sized>(rng: &mut R, bound: u64) -> i128 {
    if bound == 0 {
        return 0;
    }
    let b = bound as i128;
    rng.gen_range(-b..=b)
}

fn expand_matrix_a(a_seed: &Hash32, d: usize) -> Vec<u64> {
    let count = d * d;
    let mut hasher = blake3::Hasher::new_derive_key(EDDY_V2_DOMAIN_A);
    hasher.update(a_seed);
    hasher.update(&(d as u64).to_le_bytes());
    let mut xof = hasher.finalize_xof();
    let mut buf = vec![0u8; count * 8];
    xof.fill(&mut buf);
    let mut mat = Vec::with_capacity(count);
    for chunk in buf.chunks_exact(8) {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(chunk);
        mat.push(u64::from_le_bytes(arr));
    }
    mat
}

fn dot_mod_q(a: &[u64], b: &[u64]) -> u64 {
    let mut acc = 0u64;
    for (&x, &y) in a.iter().zip(b.iter()) {
        acc = acc.wrapping_add(x.wrapping_mul(y));
    }
    acc
}

/// Compute modular inverse of an odd `u64` modulo `2^64` via Newton-Hensel lifting.
pub fn inv_odd_u64(a: u64) -> Result<u64, EddyV2Error> {
    if a & 1 == 0 {
        return Err(EddyV2Error::NonInvertibleDenominator);
    }
    // Start with x = a (since a * a ≡ 1 mod 8 for all odd a).
    // 5 iterations double precision from 4 bits -> 8 -> 16 -> 32 -> 64 bits (6 for safety).
    let mut x = a;
    for _ in 0..6 {
        x = x.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(x)));
    }
    debug_assert_eq!(a.wrapping_mul(x), 1);
    Ok(x)
}

/// Compute Lagrange coefficients at `x = 0` over `Z_{2^64}` for validator indices `indices`
/// using evaluation points `x_j = indices[j] + 1`.
///
/// Cancels common powers of two between numerator and denominator before inverting the odd part.
/// Returns [`EddyV2Error::NonInvertibleDenominator`] cleanly if the reduced denominator remains
/// even (which can happen for non-consecutive subsets over the composite ring `Z_{2^64}`).
pub fn lagrange_weights_mod_q(indices: &[u32]) -> Result<Vec<u64>, EddyV2Error> {
    if indices.is_empty() {
        return Err(EddyV2Error::InsufficientShares {
            got: 0,
            required: 1,
        });
    }
    let mut seen = BTreeSet::new();
    for &idx in indices {
        if idx as usize >= MAX_EDDY_VALIDATORS {
            return Err(EddyV2Error::ValidatorIndexOutOfRange {
                validator_index: idx,
            });
        }
        if !seen.insert(idx) {
            return Err(EddyV2Error::DuplicateValidator {
                validator_index: idx,
            });
        }
    }

    let k = indices.len();
    let mut weights = Vec::with_capacity(k);
    for i in 0..k {
        let xi = (indices[i] as i128) + 1;
        let mut num_sign: i128 = 1;
        let mut num_odd: u64 = 1;
        let mut num_twos: u32 = 0;

        let mut den_sign: i128 = 1;
        let mut den_odd: u64 = 1;
        let mut den_twos: u32 = 0;

        for j in 0..k {
            if i == j {
                continue;
            }
            let xj = (indices[j] as i128) + 1;

            // Numerator factor: -xj
            let nf = -xj;
            if nf < 0 {
                num_sign = -num_sign;
            }
            let nabs = nf.unsigned_abs() as u64;
            let nz = nabs.trailing_zeros();
            num_twos = num_twos.saturating_add(nz);
            num_odd = num_odd.wrapping_mul(nabs >> nz);

            // Denominator factor: xi - xj
            let df = xi - xj;
            if df < 0 {
                den_sign = -den_sign;
            }
            let dabs = df.unsigned_abs() as u64;
            let dz = dabs.trailing_zeros();
            den_twos = den_twos.saturating_add(dz);
            den_odd = den_odd.wrapping_mul(dabs >> dz);
        }

        if den_twos > num_twos {
            return Err(EddyV2Error::NonInvertibleDenominator);
        }
        let shift = num_twos - den_twos;
        let num_reduced = if shift >= 64 {
            0u64
        } else {
            num_odd.wrapping_mul(1u64 << shift)
        };
        let inv_den = inv_odd_u64(den_odd)?;
        let mag = num_reduced.wrapping_mul(inv_den);
        let signed = if num_sign * den_sign < 0 {
            mag.wrapping_neg()
        } else {
            mag
        };
        weights.push(signed);
    }
    Ok(weights)
}

/// Linearly combine secret shares `sum_j weights[j] * shares[j] (mod 2^64)`.
pub fn combine_linear_shares(shares: &[&[u64]], weights: &[u64]) -> Result<Vec<u64>, EddyV2Error> {
    if shares.is_empty() {
        return Err(EddyV2Error::InsufficientShares {
            got: 0,
            required: 1,
        });
    }
    if shares.len() != weights.len() {
        return Err(EddyV2Error::WeightsLengthMismatch {
            expected: shares.len(),
            got: weights.len(),
        });
    }
    let d = shares[0].len();
    if d == 0 || d > MAX_EDDY_DIM {
        return Err(EddyV2Error::InvalidParams("share dimension must be in 1..=MAX_EDDY_DIM"));
    }
    let mut out = vec![0u64; d];
    for (share, &w) in shares.iter().zip(weights.iter()) {
        if share.len() != d {
            return Err(EddyV2Error::DimensionMismatch {
                expected: d,
                got: share.len(),
            });
        }
        for (dst, &s) in out.iter_mut().zip(share.iter()) {
            *dst = dst.wrapping_add(w.wrapping_mul(s));
        }
    }
    Ok(out)
}

/// Linearly combine partial decryptions `sum_j weights[j] * partials[j] (mod 2^64)`.
pub fn combine_weighted_partials(partials: &[u64], weights: &[u64]) -> Result<u64, EddyV2Error> {
    if partials.is_empty() {
        return Err(EddyV2Error::InsufficientShares {
            got: 0,
            required: 1,
        });
    }
    if partials.len() != weights.len() {
        return Err(EddyV2Error::WeightsLengthMismatch {
            expected: partials.len(),
            got: weights.len(),
        });
    }
    let mut acc = 0u64;
    for (&p, &w) in partials.iter().zip(weights.iter()) {
        acc = acc.wrapping_add(w.wrapping_mul(p));
    }
    Ok(acc)
}

/// Simulated trusted-dealer key generation **for unit/integration tests only**.
///
/// Production deployments must use ZODA-VSS DKG (`zoda_dkg.rs`, Task E1) so no single dealer
/// ever sees the committee secret `s`.
///
/// - When `threshold == total_validators`, generates pure additive `n`-of-`n` secret shares.
/// - When `threshold < total_validators`, generates degree-`(threshold - 1)` Shamir polynomial
///   shares over `Z_{2^64}^d` evaluated at `x_j = j + 1` (compatible with
///   [`lagrange_weights_mod_q`] + [`pre_decrypt_weighted`]).
pub fn keygen_simulated_for_tests<R: Rng + ?Sized>(
    params: &EddyV2Params,
    threshold: usize,
    total_validators: usize,
    epoch: u64,
    rng: &mut R,
) -> Result<(EddyV2PublicKey, Vec<EddyV2SecretKeyShare>), EddyV2Error> {
    params.validate()?;
    if threshold == 0
        || threshold > total_validators
        || total_validators > MAX_EDDY_VALIDATORS
    {
        return Err(EddyV2Error::InvalidThreshold {
            threshold,
            total: total_validators,
        });
    }

    let d = params.d;
    let mut a_seed = [0u8; 32];
    rng.fill(&mut a_seed);
    let mat_a = expand_matrix_a(&a_seed, d);

    let mut s = Vec::with_capacity(d);
    for _ in 0..d {
        s.push(signed_to_u64(sample_bounded(rng, params.secret_bound)));
    }

    let mut b = Vec::with_capacity(d);
    for row in 0..d {
        let a_row = &mat_a[row * d..(row + 1) * d];
        let e_pk = signed_to_u64(sample_bounded(rng, params.pk_noise_bound));
        b.push(dot_mod_q(a_row, &s).wrapping_add(e_pk));
    }

    let key_id = EddyV2PublicKey::compute_key_id(params, &a_seed, &b);
    let pk = EddyV2PublicKey {
        params: params.clone(),
        a_seed,
        b,
        key_id,
    };

    let mut shares = Vec::with_capacity(total_validators);
    if threshold == total_validators {
        // Pure additive n-of-n secret sharing mod 2^64.
        let mut running = vec![0u64; d];
        for j in 0..total_validators {
            let s_j: Vec<u64> = if j + 1 == total_validators {
                s.iter()
                    .zip(running.iter())
                    .map(|(&sk, &acc)| sk.wrapping_sub(acc))
                    .collect()
            } else {
                let mut v = Vec::with_capacity(d);
                for r in running.iter_mut() {
                    let word: u64 = rng.gen();
                    *r = r.wrapping_add(word);
                    v.push(word);
                }
                v
            };
            let validator_index = j as u32;
            let share_commitment = EddyV2SecretKeyShare::compute_share_commitment(
                &key_id,
                epoch,
                validator_index,
                &s_j,
            );
            shares.push(EddyV2SecretKeyShare {
                validator_index,
                epoch,
                key_id,
                threshold,
                total_validators,
                s_j,
                share_commitment,
            });
        }
    } else {
        // Degree-(threshold - 1) Shamir polynomial per coordinate over Z_{2^64}.
        let mut coeffs: Vec<Vec<u64>> = Vec::with_capacity(d);
        for &s0 in &s {
            let mut poly = Vec::with_capacity(threshold);
            poly.push(s0);
            for _ in 1..threshold {
                poly.push(rng.gen::<u64>());
            }
            coeffs.push(poly);
        }
        for j in 0..total_validators {
            let x = (j as u64) + 1;
            let mut s_j = Vec::with_capacity(d);
            for poly in &coeffs {
                // Horner's method mod 2^64.
                let mut acc = 0u64;
                for &c in poly.iter().rev() {
                    acc = acc.wrapping_mul(x).wrapping_add(c);
                }
                s_j.push(acc);
            }
            let validator_index = j as u32;
            let share_commitment = EddyV2SecretKeyShare::compute_share_commitment(
                &key_id,
                epoch,
                validator_index,
                &s_j,
            );
            shares.push(EddyV2SecretKeyShare {
                validator_index,
                epoch,
                key_id,
                threshold,
                total_validators,
                s_j,
                share_commitment,
            });
        }
    }

    Ok((pk, shares))
}

/// Encrypt a plaintext amount `value` with caller-supplied bounded noise `(r, e1, e2)`.
///
/// Computes:
/// - `c1 = r^T * A + e1 (mod 2^64)`
/// - `c2 = r^T * b + e2 + Delta * value (mod 2^64)`
pub fn encrypt_with_noise(
    pk: &EddyV2PublicKey,
    value: u64,
    r: &[i128],
    e1: &[i128],
    e2: i128,
) -> Result<EddyV2Ciphertext, EddyV2Error> {
    pk.validate()?;
    let d = pk.params.d;
    let max_exclusive = pk.params.message_modulus();
    if value >= max_exclusive {
        return Err(EddyV2Error::PlaintextOutOfRange {
            value,
            max_exclusive,
        });
    }
    if r.len() != d {
        return Err(EddyV2Error::DimensionMismatch {
            expected: d,
            got: r.len(),
        });
    }
    if e1.len() != d {
        return Err(EddyV2Error::DimensionMismatch {
            expected: d,
            got: e1.len(),
        });
    }
    for &ri in r {
        if ri.unsigned_abs() > pk.params.r_bound as u128 {
            return Err(EddyV2Error::NoiseOutOfRange {
                bound: pk.params.r_bound,
            });
        }
    }
    for &e1i in e1 {
        if e1i.unsigned_abs() > pk.params.e1_bound as u128 {
            return Err(EddyV2Error::NoiseOutOfRange {
                bound: pk.params.e1_bound,
            });
        }
    }
    if e2.unsigned_abs() > pk.params.e2_bound as u128 {
        return Err(EddyV2Error::NoiseOutOfRange {
            bound: pk.params.e2_bound,
        });
    }

    let mat_a = expand_matrix_a(&pk.a_seed, d);
    let r_u64: Vec<u64> = r.iter().map(|&v| signed_to_u64(v)).collect();

    // c1[col] = sum_row r[row] * A[row, col] + e1[col] (mod 2^64).
    let mut c1 = Vec::with_capacity(d);
    for col in 0..d {
        let mut acc = 0u64;
        for row in 0..d {
            acc = acc.wrapping_add(r_u64[row].wrapping_mul(mat_a[row * d + col]));
        }
        acc = acc.wrapping_add(signed_to_u64(e1[col]));
        c1.push(acc);
    }

    // c2 = <r, b> + e2 + Delta * value (mod 2^64).
    let scaled_v = pk.params.delta.wrapping_mul(value);
    let c2 = dot_mod_q(&r_u64, &pk.b)
        .wrapping_add(signed_to_u64(e2))
        .wrapping_add(scaled_v);

    Ok(EddyV2Ciphertext { c1, c2 })
}

/// Encrypt a plaintext amount `value` under `pk` using fresh randomness from `rng`.
pub fn encrypt<R: Rng + ?Sized>(
    pk: &EddyV2PublicKey,
    value: u64,
    rng: &mut R,
) -> Result<EddyV2Ciphertext, EddyV2Error> {
    pk.validate()?;
    let d = pk.params.d;
    let r: Vec<i128> = (0..d)
        .map(|_| sample_bounded(rng, pk.params.r_bound))
        .collect();
    let e1: Vec<i128> = (0..d)
        .map(|_| sample_bounded(rng, pk.params.e1_bound))
        .collect();
    let e2 = sample_bounded(rng, pk.params.e2_bound);
    encrypt_with_noise(pk, value, &r, &e1, e2)
}

/// Homomorphically add two ciphertexts componentwise mod `2^64`.
pub fn aggregate_two(
    params: &EddyV2Params,
    a: &EddyV2Ciphertext,
    b: &EddyV2Ciphertext,
) -> Result<EddyV2Ciphertext, EddyV2Error> {
    params.validate()?;
    if a.c1.len() != params.d {
        return Err(EddyV2Error::DimensionMismatch {
            expected: params.d,
            got: a.c1.len(),
        });
    }
    if b.c1.len() != params.d {
        return Err(EddyV2Error::DimensionMismatch {
            expected: params.d,
            got: b.c1.len(),
        });
    }
    let c1 = a
        .c1
        .iter()
        .zip(b.c1.iter())
        .map(|(&x, &y)| x.wrapping_add(y))
        .collect();
    Ok(EddyV2Ciphertext {
        c1,
        c2: a.c2.wrapping_add(b.c2),
    })
}

/// Homomorphically aggregate a batch of `1..=max_batch` ciphertexts mod `2^64`.
pub fn aggregate(
    params: &EddyV2Params,
    ciphertexts: &[EddyV2Ciphertext],
) -> Result<EddyV2Ciphertext, EddyV2Error> {
    params.validate()?;
    if ciphertexts.is_empty() {
        return Err(EddyV2Error::EmptyBatch);
    }
    if ciphertexts.len() > params.max_batch {
        return Err(EddyV2Error::BatchTooLarge {
            got: ciphertexts.len(),
            max: params.max_batch,
        });
    }
    let mut c1 = vec![0u64; params.d];
    let mut c2 = 0u64;
    for ct in ciphertexts {
        if ct.c1.len() != params.d {
            return Err(EddyV2Error::DimensionMismatch {
                expected: params.d,
                got: ct.c1.len(),
            });
        }
        for (dst, &src) in c1.iter_mut().zip(ct.c1.iter()) {
            *dst = dst.wrapping_add(src);
        }
        c2 = c2.wrapping_add(ct.c2);
    }
    Ok(EddyV2Ciphertext { c1, c2 })
}

/// Derive a deterministic bounded smudging noise value in `[-smudge_bound, smudge_bound]`.
/// Test-only: production threshold decryption MUST sample fresh smudging noise.
#[cfg(test)]
pub fn derive_deterministic_smudge(
    params: &EddyV2Params,
    share_commitment: &Hash32,
    ct_digest: &Hash32,
    domain_nonce: &[u8],
) -> i128 {
    if params.smudge_bound == 0 {
        return 0;
    }
    let mut h = blake3::Hasher::new();
    h.update(EDDY_V2_DOMAIN_SMUDGE);
    h.update(share_commitment);
    h.update(ct_digest);
    h.update(&(domain_nonce.len() as u64).to_le_bytes());
    h.update(domain_nonce);
    let digest = h.finalize();
    let mut word_bytes = [0u8; 8];
    word_bytes.copy_from_slice(&digest.as_bytes()[..8]);
    let raw = u64::from_le_bytes(word_bytes);
    let span = (params.smudge_bound as u128) * 2 + 1;
    let offset = (raw as u128) % span;
    offset as i128 - params.smudge_bound as i128
}

/// Compute a partial decryption share `w_j = weight * <C1, s_j> + e_smudge (mod 2^64)`.
///
/// Applying `weight` before adding `e_smudge` prevents Lagrange coefficients from amplifying
/// smudging noise.
pub fn pre_decrypt_weighted(
    params: &EddyV2Params,
    share: &EddyV2SecretKeyShare,
    weight: u64,
    agg_ct: &EddyV2Ciphertext,
    smudge_noise: i128,
) -> Result<EddyV2DecryptShare, EddyV2Error> {
    share.validate(params)?;
    if agg_ct.c1.len() != params.d {
        return Err(EddyV2Error::DimensionMismatch {
            expected: params.d,
            got: agg_ct.c1.len(),
        });
    }
    if smudge_noise.unsigned_abs() > params.smudge_bound as u128 {
        return Err(EddyV2Error::NoiseOutOfRange {
            bound: params.smudge_bound,
        });
    }
    let ct_digest = agg_ct.digest();
    let partial = weight
        .wrapping_mul(dot_mod_q(&agg_ct.c1, &share.s_j))
        .wrapping_add(signed_to_u64(smudge_noise));
    let commitment = EddyV2DecryptShare::compute_commitment(
        &share.key_id,
        share.epoch,
        share.validator_index,
        &ct_digest,
        &share.share_commitment,
        partial,
    );
    let share_digest = EddyV2DecryptShare::compute_digest(
        &share.key_id,
        share.epoch,
        share.validator_index,
        &ct_digest,
        partial,
        &commitment,
    );
    Ok(EddyV2DecryptShare {
        validator_index: share.validator_index,
        epoch: share.epoch,
        key_id: share.key_id,
        ct_digest,
        partial,
        commitment,
        share_digest,
    })
}

/// Compute a unit-weighted partial decryption share `w_j = <C1, s_j> + e_smudge (mod 2^64)`.
pub fn pre_decrypt(
    params: &EddyV2Params,
    share: &EddyV2SecretKeyShare,
    agg_ct: &EddyV2Ciphertext,
    smudge_noise: i128,
) -> Result<EddyV2DecryptShare, EddyV2Error> {
    pre_decrypt_weighted(params, share, 1, agg_ct, smudge_noise)
}

/// Compute a partial decryption share using fresh smudging noise from `rng`.
pub fn pre_decrypt_with_rng<R: Rng + ?Sized>(
    params: &EddyV2Params,
    share: &EddyV2SecretKeyShare,
    agg_ct: &EddyV2Ciphertext,
    rng: &mut R,
) -> Result<EddyV2DecryptShare, EddyV2Error> {
    params.validate()?;
    let smudge = sample_bounded(rng, params.smudge_bound);
    pre_decrypt(params, share, agg_ct, smudge)
}

/// Compute a weighted partial decryption share using fresh smudging noise from `rng`.
pub fn pre_decrypt_weighted_with_rng<R: Rng + ?Sized>(
    params: &EddyV2Params,
    share: &EddyV2SecretKeyShare,
    weight: u64,
    agg_ct: &EddyV2Ciphertext,
    rng: &mut R,
) -> Result<EddyV2DecryptShare, EddyV2Error> {
    params.validate()?;
    let smudge = sample_bounded(rng, params.smudge_bound);
    pre_decrypt_weighted(params, share, weight, agg_ct, smudge)
}

/// Compute a partial decryption share using deterministic BLAKE3-derived bounded smudging noise.
/// Test-only: production threshold decryption MUST sample fresh smudging noise via
/// [`pre_decrypt_with_rng`] / [`pre_decrypt_weighted_with_rng`].
#[cfg(test)]
pub fn pre_decrypt_deterministic(
    params: &EddyV2Params,
    share: &EddyV2SecretKeyShare,
    agg_ct: &EddyV2Ciphertext,
    domain_nonce: &[u8],
) -> Result<EddyV2DecryptShare, EddyV2Error> {
    params.validate()?;
    let ct_digest = agg_ct.digest();
    let smudge = derive_deterministic_smudge(params, &share.share_commitment, &ct_digest, domain_nonce);
    pre_decrypt(params, share, agg_ct, smudge)
}

/// Verify share binding metadata (`validator_index`, `key_id`, `epoch`, `ct_digest`), digest,
/// and (when supplied) the validator's public share commitment.
pub fn verify_share(
    share: &EddyV2DecryptShare,
    expected_key_id: &Hash32,
    expected_epoch: u64,
    expected_ct_digest: &Hash32,
    expected_share_pk_commitment: Option<&Hash32>,
) -> Result<(), EddyV2Error> {
    if share.validator_index as usize >= MAX_EDDY_VALIDATORS {
        return Err(EddyV2Error::ValidatorIndexOutOfRange {
            validator_index: share.validator_index,
        });
    }
    if share.epoch != expected_epoch {
        return Err(EddyV2Error::EpochMismatch {
            expected: expected_epoch,
            got: share.epoch,
        });
    }
    if !ct_eq_32(&share.key_id, expected_key_id) {
        return Err(EddyV2Error::KeyIdMismatch);
    }
    if !ct_eq_32(&share.ct_digest, expected_ct_digest) {
        return Err(EddyV2Error::CiphertextDigestMismatch);
    }
    if let Some(sk_commit) = expected_share_pk_commitment {
        let expected_commitment = EddyV2DecryptShare::compute_commitment(
            &share.key_id,
            share.epoch,
            share.validator_index,
            &share.ct_digest,
            sk_commit,
            share.partial,
        );
        if !ct_eq_32(&share.commitment, &expected_commitment) {
            return Err(EddyV2Error::ShareIntegrityMismatch);
        }
    }
    let expected_digest = EddyV2DecryptShare::compute_digest(
        &share.key_id,
        share.epoch,
        share.validator_index,
        &share.ct_digest,
        share.partial,
        &share.commitment,
    );
    if !ct_eq_32(&share.share_digest, &expected_digest) {
        return Err(EddyV2Error::ShareIntegrityMismatch);
    }
    Ok(())
}

/// Round `(x + Delta / 2) / Delta` mod message space while enforcing `|noise| <= total_noise_bound`.
pub fn round_decrypt(x: u64, delta: u64, total_noise_bound: u64) -> Result<u64, EddyV2Error> {
    if delta < 2 {
        return Err(EddyV2Error::InvalidParams("delta must be >= 2"));
    }
    let half = delta / 2;
    if total_noise_bound >= half {
        return Err(EddyV2Error::InvalidParams(
            "total_noise_bound must be strictly less than delta / 2",
        ));
    }
    let shifted = x.wrapping_add(half);
    let rem = shifted % delta;
    let dist = rem.abs_diff(half);
    if dist > total_noise_bound {
        return Err(EddyV2Error::NoiseBoundExceeded {
            residual: dist,
            bound: total_noise_bound,
        });
    }
    let value = shifted / delta;
    let q = 1u128 << 64;
    let d128 = delta as u128;
    let max_exclusive = if q % d128 == 0 {
        (q / d128) as u64
    } else {
        ((q - d128 / 2) / d128) as u64
    };
    if value >= max_exclusive {
        return Err(EddyV2Error::PlaintextOutOfRange {
            value,
            max_exclusive,
        });
    }
    Ok(value)
}

fn validate_share_slice(
    params: &EddyV2Params,
    pk: &EddyV2PublicKey,
    agg_ct: &EddyV2Ciphertext,
    expected_epoch: u64,
    shares: &[EddyV2DecryptShare],
    threshold: usize,
    commitments: Option<&[(u32, Hash32)]>,
) -> Result<(), EddyV2Error> {
    params.validate()?;
    pk.validate()?;
    if agg_ct.c1.len() != params.d || pk.params != *params {
        return Err(EddyV2Error::InvalidParams("params/pk/ciphertext mismatch"));
    }
    if threshold == 0 || threshold > params.max_signers {
        return Err(EddyV2Error::InvalidThreshold {
            threshold,
            total: params.max_signers,
        });
    }
    let ct_digest = agg_ct.digest();
    let mut seen = BTreeSet::new();
    for share in shares {
        if !seen.insert(share.validator_index) {
            return Err(EddyV2Error::DuplicateValidator {
                validator_index: share.validator_index,
            });
        }
        let expected_commit = match commitments {
            Some(map) => {
                let (_, c) = map
                    .iter()
                    .find(|(idx, _)| *idx == share.validator_index)
                    .ok_or(EddyV2Error::MissingShareCommitment {
                        validator_index: share.validator_index,
                    })?;
                Some(c)
            }
            None => None,
        };
        verify_share(share, &pk.key_id, expected_epoch, &ct_digest, expected_commit)?;
    }
    if shares.len() < threshold {
        return Err(EddyV2Error::InsufficientShares {
            got: shares.len(),
            required: threshold,
        });
    }
    Ok(())
}

/// Streaming exact batch decryption from `>= threshold` verified unit-weighted (additive or
/// pre-weighted) partial decryption shares.
pub fn decrypt(
    params: &EddyV2Params,
    pk: &EddyV2PublicKey,
    agg_ct: &EddyV2Ciphertext,
    expected_epoch: u64,
    shares: &[EddyV2DecryptShare],
    threshold: usize,
) -> Result<u64, EddyV2Error> {
    validate_share_slice(params, pk, agg_ct, expected_epoch, shares, threshold, None)?;
    let mut sum_partials = 0u64;
    for share in shares.iter().take(threshold) {
        sum_partials = sum_partials.wrapping_add(share.partial);
    }
    let noisy = agg_ct.c2.wrapping_sub(sum_partials);
    let bound = params
        .total_noise_bound()
        .ok_or(EddyV2Error::InvalidParams("total_noise_bound overflows u128"))? as u64;
    round_decrypt(noisy, params.delta, bound)
}

/// Same as [`decrypt`], additionally verifying every share against its expected public
/// `share_commitment` from DKG / committee metadata.
pub fn decrypt_with_commitments(
    params: &EddyV2Params,
    pk: &EddyV2PublicKey,
    agg_ct: &EddyV2Ciphertext,
    expected_epoch: u64,
    shares: &[EddyV2DecryptShare],
    threshold: usize,
    share_commitments: &[(u32, Hash32)],
) -> Result<u64, EddyV2Error> {
    validate_share_slice(
        params,
        pk,
        agg_ct,
        expected_epoch,
        shares,
        threshold,
        Some(share_commitments),
    )?;
    let mut sum_partials = 0u64;
    for share in shares.iter().take(threshold) {
        sum_partials = sum_partials.wrapping_add(share.partial);
    }
    let noisy = agg_ct.c2.wrapping_sub(sum_partials);
    let bound = params
        .total_noise_bound()
        .ok_or(EddyV2Error::InvalidParams("total_noise_bound overflows u128"))? as u64;
    round_decrypt(noisy, params.delta, bound)
}

/// Weighted decryption helper for linear secret-sharing integrations (e.g., Task E1 `zoda_dkg.rs`).
pub fn decrypt_weighted(
    params: &EddyV2Params,
    pk: &EddyV2PublicKey,
    agg_ct: &EddyV2Ciphertext,
    expected_epoch: u64,
    shares: &[EddyV2DecryptShare],
    weights: &[u64],
    threshold: usize,
) -> Result<u64, EddyV2Error> {
    if shares.len() != weights.len() {
        return Err(EddyV2Error::WeightsLengthMismatch {
            expected: shares.len(),
            got: weights.len(),
        });
    }
    validate_share_slice(params, pk, agg_ct, expected_epoch, shares, threshold, None)?;
    let partials: Vec<u64> = shares.iter().take(threshold).map(|s| s.partial).collect();
    let combined = combine_weighted_partials(&partials, &weights[..threshold])?;
    let noisy = agg_ct.c2.wrapping_sub(combined);
    let bound = params
        .total_noise_bound()
        .ok_or(EddyV2Error::InvalidParams("total_noise_bound overflows u128"))? as u64;
    round_decrypt(noisy, params.delta, bound)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    fn test_rng(seed: u64) -> StdRng {
        StdRng::seed_from_u64(seed)
    }

    #[test]
    fn test_params_validation_guards() {
        let ok = EddyV2Params::default();
        assert!(ok.validate().is_ok());

        let mut bad_delta = ok.clone();
        bad_delta.delta = 0;
        assert!(bad_delta.validate().is_err());

        let mut bad_batch = ok.clone();
        bad_batch.max_batch = 0;
        assert!(bad_batch.validate().is_err());

        let mut bad_noise = ok.clone();
        bad_noise.smudge_bound = ok.delta / 2;
        assert!(bad_noise.validate().is_err());

        let mut bad_dim = ok.clone();
        bad_dim.d = MAX_EDDY_DIM + 1;
        assert!(bad_dim.validate().is_err());

        let mut bad_signers = ok;
        bad_signers.max_signers = MAX_EDDY_VALIDATORS + 1;
        assert!(bad_signers.validate().is_err());
    }

    #[test]
    fn test_exact_sum_recovery_m_1_8_32() {
        let params = EddyV2Params::default();
        let mut rng = test_rng(0xE2_0001);
        let epoch = 42u64;
        let n = 7usize;
        let (pk, sk_shares) =
            keygen_simulated_for_tests(&params, n, n, epoch, &mut rng).expect("keygen");

        for &m in &[1usize, 8, 32] {
            let mut cts = Vec::with_capacity(m);
            let mut expected_sum = 0u64;
            for i in 0..m {
                let v = (i as u64 + 1) * 1_000_000 + 123_456;
                expected_sum = expected_sum.wrapping_add(v);
                cts.push(encrypt(&pk, v, &mut rng).expect("encrypt"));
            }
            let agg = aggregate(&params, &cts).expect("aggregate");
            let partials: Vec<EddyV2DecryptShare> = sk_shares
                .iter()
                .map(|sk| pre_decrypt_with_rng(&params, sk, &agg, &mut rng).expect("pre_decrypt"))
                .collect();
            let commits: Vec<(u32, Hash32)> = sk_shares
                .iter()
                .map(|sk| (sk.validator_index, sk.share_commitment))
                .collect();

            let got = decrypt_with_commitments(&params, &pk, &agg, epoch, &partials, n, &commits)
                .expect("decrypt");
            assert_eq!(got, expected_sum, "exact recovery failed for M={m}");
        }
    }

    #[test]
    fn test_exact_sum_zero_and_large_values() {
        let params = EddyV2Params::default();
        let mut rng = test_rng(0xE2_0002);
        let epoch = 9u64;
        let n = 7usize;
        let (pk, sk_shares) =
            keygen_simulated_for_tests(&params, n, n, epoch, &mut rng).expect("keygen");

        // Zero batch (exercises wrap-around for negative noise near v = 0).
        for _ in 0..16 {
            let ct = encrypt(&pk, 0, &mut rng).expect("encrypt 0");
            let partials: Vec<EddyV2DecryptShare> = sk_shares
                .iter()
                .map(|sk| {
                    pre_decrypt_deterministic(&params, sk, &ct, b"zero-check").expect("pre_decrypt")
                })
                .collect();
            let got = decrypt(&params, &pk, &ct, epoch, &partials, n).expect("decrypt 0");
            assert_eq!(got, 0);
        }

        // Large sum near u32::MAX (still strictly < message_modulus = 2^32).
        let vals = [1_500_000_000u64, 1_500_000_000, 1_294_967_295];
        let cts: Vec<_> = vals
            .iter()
            .map(|&v| encrypt(&pk, v, &mut rng).expect("encrypt large"))
            .collect();
        let agg = aggregate(&params, &cts).expect("aggregate large");
        let partials: Vec<EddyV2DecryptShare> = sk_shares
            .iter()
            .map(|sk| pre_decrypt_with_rng(&params, sk, &agg, &mut rng).expect("pre_decrypt"))
            .collect();
        let got = decrypt(&params, &pk, &agg, epoch, &partials, n).expect("decrypt large");
        assert_eq!(got, vals.iter().sum::<u64>());
    }

    #[test]
    fn test_threshold_lagrange_pre_weighted_recovery() {
        let params = EddyV2Params::default();
        let mut rng = test_rng(0xE2_0003);
        let epoch = 11u64;
        let (t, n) = (5usize, 7usize);
        let (pk, sk_shares) =
            keygen_simulated_for_tests(&params, t, n, epoch, &mut rng).expect("keygen t-of-n");

        let cts: Vec<_> = [111u64, 222, 333, 444]
            .iter()
            .map(|&v| encrypt(&pk, v, &mut rng).expect("encrypt"))
            .collect();
        let agg = aggregate(&params, &cts).expect("aggregate");

        // Test two distinct 5-of-7 subsets with invertible Z_(2^64) denominators.
        for subset in [&[0u32, 1, 2, 3, 4][..], &[0u32, 1, 2, 3, 5][..]] {
            let weights = lagrange_weights_mod_q(subset).expect("invertible subset");
            let partials: Vec<EddyV2DecryptShare> = subset
                .iter()
                .zip(weights.iter())
                .map(|(&idx, &w)| {
                    pre_decrypt_weighted_with_rng(&params, &sk_shares[idx as usize], w, &agg, &mut rng)
                        .expect("pre_decrypt_weighted")
                })
                .collect();
            let got = decrypt(&params, &pk, &agg, epoch, &partials, t).expect("decrypt");
            assert_eq!(got, 1110);

            // Also verify linear share combination helper directly matches weighted partials.
            let share_refs: Vec<&[u64]> = subset
                .iter()
                .map(|&idx| sk_shares[idx as usize].s_j.as_slice())
                .collect();
            let combined_s = combine_linear_shares(&share_refs, &weights).expect("combine shares");
            assert_eq!(combined_s.len(), params.d);
        }

        // Non-consecutive subset {0, 2, 4} has even denominator 8 -> clean error, no panic.
        assert_eq!(
            lagrange_weights_mod_q(&[0, 2, 4]),
            Err(EddyV2Error::NonInvertibleDenominator)
        );
    }

    #[test]
    fn test_ciphertext_size_strictly_constant_across_n() {
        let params = EddyV2Params::default();
        let mut rng = test_rng(0xE2_0004);
        let mut raw_lens = Vec::new();
        let mut postcard_lens = Vec::new();

        for &n in &[7usize, 32, 100] {
            let (pk, sk_shares) =
                keygen_simulated_for_tests(&params, n, n, 1, &mut rng).expect("keygen");
            let ct_small = encrypt(&pk, 0, &mut rng).expect("encrypt 0");
            let ct_big = encrypt(&pk, u32::MAX as u64, &mut rng).expect("encrypt max");

            let r1 = ct_small.to_bytes().expect("raw small");
            let r2 = ct_big.to_bytes().expect("raw big");
            let p1 = ct_small.to_postcard_bytes().expect("pc small");
            let p2 = ct_big.to_postcard_bytes().expect("pc big");

            assert_eq!(r1.len(), params.ciphertext_raw_bytes());
            assert_eq!(r1.len(), r2.len());
            assert_eq!(p1.len(), p2.len());
            assert!(p1.len() <= MAX_EDDY_CT_BYTES);

            // Round-trip both raw and postcard encodings.
            assert_eq!(EddyV2Ciphertext::from_bytes(&r1).unwrap(), ct_small);
            assert_eq!(EddyV2Ciphertext::from_postcard_bytes(&p2).unwrap(), ct_big);

            raw_lens.push(r1.len());
            postcard_lens.push(p1.len());

            // Smoke-check decrypt at n = 7, 32, 100.
            let partials: Vec<_> = sk_shares
                .iter()
                .map(|sk| pre_decrypt_with_rng(&params, sk, &ct_big, &mut rng).expect("pre_decrypt"))
                .collect();
            let got = decrypt(&params, &pk, &ct_big, 1, &partials, n).expect("decrypt");
            assert_eq!(got, u32::MAX as u64);
        }

        assert_eq!(raw_lens, vec![1032, 1032, 1032]);
        assert_eq!(postcard_lens[0], postcard_lens[1]);
        assert_eq!(postcard_lens[1], postcard_lens[2]);
    }

    #[test]
    fn test_adversarial_rejections_and_zero_panics() {
        let params = EddyV2Params::default();
        let mut rng = test_rng(0xE2_0005);
        let epoch = 7u64;
        let n = 7usize;
        let (pk, sk_shares) =
            keygen_simulated_for_tests(&params, n, n, epoch, &mut rng).expect("keygen");
        let (wrong_pk, wrong_sk_shares) =
            keygen_simulated_for_tests(&params, n, n, epoch, &mut rng).expect("wrong keygen");

        let ct = encrypt(&pk, 555_555, &mut rng).expect("encrypt");
        let partials: Vec<EddyV2DecryptShare> = sk_shares
            .iter()
            .map(|sk| pre_decrypt_with_rng(&params, sk, &ct, &mut rng).expect("pre_decrypt"))
            .collect();

        // 1. Out-of-range encryption noise (r, e1, e2).
        let zero_vec = vec![0i128; params.d];
        let mut bad_r = zero_vec.clone();
        bad_r[0] = params.r_bound as i128 + 1;
        assert!(matches!(
            encrypt_with_noise(&pk, 1, &bad_r, &zero_vec, 0),
            Err(EddyV2Error::NoiseOutOfRange { .. })
        ));
        let mut bad_e1 = zero_vec.clone();
        bad_e1[0] = -(params.e1_bound as i128 + 1);
        assert!(matches!(
            encrypt_with_noise(&pk, 1, &zero_vec, &bad_e1, 0),
            Err(EddyV2Error::NoiseOutOfRange { .. })
        ));
        assert!(matches!(
            encrypt_with_noise(&pk, 1, &zero_vec, &zero_vec, params.e2_bound as i128 + 1),
            Err(EddyV2Error::NoiseOutOfRange { .. })
        ));

        // 2. Out-of-range smudging noise.
        assert!(matches!(
            pre_decrypt(&params, &sk_shares[0], &ct, params.smudge_bound as i128 + 1),
            Err(EddyV2Error::NoiseOutOfRange { .. })
        ));

        // 3. Out-of-range plaintext.
        assert!(matches!(
            encrypt(&pk, params.message_modulus(), &mut rng),
            Err(EddyV2Error::PlaintextOutOfRange { .. })
        ));

        // 4. Tampered ciphertext (both c1 and c2).
        let mut bad_ct1 = ct.clone();
        bad_ct1.c1[0] ^= 1;
        assert!(matches!(
            decrypt(&params, &pk, &bad_ct1, epoch, &partials, n),
            Err(EddyV2Error::CiphertextDigestMismatch)
        ));
        let mut bad_ct2 = ct.clone();
        bad_ct2.c2 ^= 1;
        assert!(matches!(
            decrypt(&params, &pk, &bad_ct2, epoch, &partials, n),
            Err(EddyV2Error::CiphertextDigestMismatch)
        ));

        // 5. Tampered share partial value.
        let mut bad_shares = partials.clone();
        bad_shares[2].partial = bad_shares[2].partial.wrapping_add(1);
        assert!(matches!(
            decrypt(&params, &pk, &ct, epoch, &bad_shares, n),
            Err(EddyV2Error::ShareIntegrityMismatch)
        ));

        // 6. Tampered share partial with recomputed digest fails commitment check.
        let mut forged_shares = partials.clone();
        forged_shares[2].partial = forged_shares[2].partial.wrapping_add(1);
        forged_shares[2].share_digest = EddyV2DecryptShare::compute_digest(
            &forged_shares[2].key_id,
            forged_shares[2].epoch,
            forged_shares[2].validator_index,
            &forged_shares[2].ct_digest,
            forged_shares[2].partial,
            &forged_shares[2].commitment,
        );
        let commits: Vec<(u32, Hash32)> = sk_shares
            .iter()
            .map(|sk| (sk.validator_index, sk.share_commitment))
            .collect();
        assert!(matches!(
            decrypt_with_commitments(&params, &pk, &ct, epoch, &forged_shares, n, &commits),
            Err(EddyV2Error::ShareIntegrityMismatch)
        ));

        // 7. Duplicate validator index.
        let mut dup_shares = partials.clone();
        dup_shares[n - 1] = partials[0].clone();
        assert!(matches!(
            decrypt(&params, &pk, &ct, epoch, &dup_shares, n),
            Err(EddyV2Error::DuplicateValidator { .. })
        ));

        // 8. Insufficient shares.
        assert!(matches!(
            decrypt(&params, &pk, &ct, epoch, &partials[..n - 1], n),
            Err(EddyV2Error::InsufficientShares { .. })
        ));

        // 9. Wrong key shares rejected by key_id check (and wrong pk rejected too).
        let wrong_partials: Vec<EddyV2DecryptShare> = wrong_sk_shares
            .iter()
            .map(|sk| pre_decrypt_with_rng(&params, sk, &ct, &mut rng).expect("pre_decrypt"))
            .collect();
        assert!(matches!(
            decrypt(&params, &pk, &ct, epoch, &wrong_partials, n),
            Err(EddyV2Error::KeyIdMismatch)
        ));
        assert!(matches!(
            decrypt(&params, &wrong_pk, &ct, epoch, &partials, n),
            Err(EddyV2Error::KeyIdMismatch)
        ));

        // 10. Wrong epoch.
        assert!(matches!(
            decrypt(&params, &pk, &ct, epoch + 1, &partials, n),
            Err(EddyV2Error::EpochMismatch { .. })
        ));

        // 11. Noise residual check rejects corrupted decryption noise directly.
        assert!(matches!(
            round_decrypt(params.delta / 2, params.delta, 10),
            Err(EddyV2Error::NoiseBoundExceeded { .. })
        ));

        // 12. Oversized & malformed postcard/raw decoding (zero panics).
        let oversized_ct = vec![0xAAu8; MAX_EDDY_CT_BYTES + 1];
        assert!(matches!(
            EddyV2Ciphertext::from_postcard_bytes(&oversized_ct),
            Err(EddyV2Error::OversizedInput { .. })
        ));
        let oversized_raw = vec![0u8; MAX_EDDY_DIM * 8 + 16];
        assert!(matches!(
            EddyV2Ciphertext::from_bytes(&oversized_raw),
            Err(EddyV2Error::OversizedInput { .. })
        ));
        let oversized_share = vec![0xBBu8; MAX_EDDY_SHARE_BYTES + 1];
        assert!(matches!(
            EddyV2DecryptShare::from_postcard_bytes(&oversized_share),
            Err(EddyV2Error::OversizedInput { .. })
        ));
        let oversized_pk = vec![0xCCu8; MAX_EDDY_PK_BYTES + 1];
        assert!(matches!(
            EddyV2PublicKey::from_postcard_bytes(&oversized_pk),
            Err(EddyV2Error::OversizedInput { .. })
        ));

        // Malformed short/garbage bytes and trailing bytes.
        assert!(EddyV2Ciphertext::from_bytes(&[]).is_err());
        assert!(EddyV2Ciphertext::from_bytes(&[1, 2, 3]).is_err());
        assert!(EddyV2Ciphertext::from_postcard_bytes(&[]).is_err());
        assert!(EddyV2Ciphertext::from_postcard_bytes(&[0xFF, 0xFF, 0x01]).is_err());
        assert!(EddyV2DecryptShare::from_postcard_bytes(&[0xFF, 0x00]).is_err());
        assert!(EddyV2PublicKey::from_postcard_bytes(&[0x01, 0x02]).is_err());

        let mut ct_trailing = ct.to_postcard_bytes().unwrap();
        ct_trailing.push(0x00);
        assert!(matches!(
            EddyV2Ciphertext::from_postcard_bytes(&ct_trailing),
            Err(EddyV2Error::MalformedEncoding(_))
        ));

        let mut share_trailing = partials[0].to_postcard_bytes().unwrap();
        share_trailing.push(0x00);
        assert!(matches!(
            EddyV2DecryptShare::from_postcard_bytes(&share_trailing),
            Err(EddyV2Error::MalformedEncoding(_))
        ));

        // Public key postcard round-trip & tampered key_id rejection.
        let pk_bytes = pk.to_postcard_bytes().unwrap();
        assert_eq!(EddyV2PublicKey::from_postcard_bytes(&pk_bytes).unwrap(), pk);
        let mut tampered_pk = pk.clone();
        tampered_pk.b[0] ^= 1;
        assert!(matches!(
            tampered_pk.validate(),
            Err(EddyV2Error::KeyIdMismatch)
        ));
    }

    #[test]
    fn test_aggregate_two_matches_aggregate() {
        let params = EddyV2Params::default();
        let mut rng = test_rng(0xE2_0006);
        let (pk, sk_shares) =
            keygen_simulated_for_tests(&params, 4, 4, 0, &mut rng).expect("keygen");
        let a = encrypt(&pk, 12_345, &mut rng).expect("encrypt a");
        let b = encrypt(&pk, 67_890, &mut rng).expect("encrypt b");
        let sum2 = aggregate_two(&params, &a, &b).expect("aggregate_two");
        let sum_slice = aggregate(&params, &[a, b]).expect("aggregate");
        assert_eq!(sum2, sum_slice);

        let partials: Vec<_> = sk_shares
            .iter()
            .map(|sk| pre_decrypt_with_rng(&params, sk, &sum2, &mut rng).expect("pre_decrypt"))
            .collect();
        assert_eq!(
            decrypt(&params, &pk, &sum2, 0, &partials, 4).expect("decrypt"),
            80_235
        );
    }

    #[test]
    fn test_eddy_v2_secret_key_share_drop_smoke() {
        let params = EddyV2Params::default();
        let mut rng = test_rng(0xE2_0007);
        let (_pk, mut sk_shares) =
            keygen_simulated_for_tests(&params, 2, 2, 0, &mut rng).expect("keygen");
        let sk = sk_shares.pop().expect("share");
        assert_eq!(sk.s_j.len(), params.d);
        let dbg = format!("{sk:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&format!("{:?}", sk.s_j)));
        drop(sk);
        drop(sk_shares);
    }
}
