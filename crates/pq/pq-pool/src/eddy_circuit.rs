//! Decoupled binary-field (`GF(2^128)`) Ligerito R1CS companion proof for `eddy-v2`
//! additive MLWE ciphertext validity (Task E3).
//!
//! Mirrors the decoupled `spend_auth_proof` pattern from [`crate::tx_circuit`]:
//! the proof verifies strictly under [`AdmissionPolicy::Release128`] (`SecurityProfile::Qrom128`)
//! without modifying the main shielded transaction circuit.
//!
//! Invariants enforced in-circuit:
//! 1. **Public inputs strictly before witnesses:** every `cs.public_input(...)` call happens
//!    before any `cs.witness(...)` call so prover and verifier synthesize the exact same
//!    variable layout and `cs.shape_digest()`.
//! 2. **Statement digest binding:** binds `(epoch, pk_digest, ct_digest, swap_note_comm, tx_effect_hash)`
//!    both as R1CS public inputs / Vision-4 statement digest and inside the Fiat-Shamir context.
//! 3. **Short signed noise range bounds:** represents each signed entry `e in [-B, B]` as a
//!    shifted non-negative integer `u = e + B in [0, 2B]` using bit decomposition
//!    (`cs.enforce_bit`) plus exact unsigned slack enforcement when `2B + 1` is not a power of two.
//! 4. **Swap-note value commitment binding:** encrypted integer amount `v` (bit-decomposed and
//!    range-checked to `0 <= v < params.message_modulus()`) matches the Vision-4 swap-note
//!    commitment `swap_note_comm = Vision4(D_EDDY_SWAP_NOTE_CM, [v, r_note[0], r_note[1]])`.
//! 5. **Modular `2^64` linear ciphertext consistency:**
//!    - `c1[col] = sum_row r[row] * A[row, col] + e1[col] mod 2^64`
//!    - `c2 = <r, b> + e2 + delta * v mod 2^64`
//!    using binary-field full/half adders and [`gadgets::add_bits`] truncated to 64 bits.

use std::collections::VecDeque;

use ligerito::AdmissionPolicy;
use ligerito_binary_fields::{BinaryElem128 as F, BinaryFieldElement};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::eddy_v2::{EddyV2Ciphertext, EddyV2Error, EddyV2Params, EddyV2PublicKey};
use crate::gadgets::{add_bits, alloc_bits, const_bits, enforce_bits_eq, hash_elems, DigestLc};
use crate::keys::Hash32;
use crate::r1cs::{Cs, Lc, Var, ONE};
use crate::r1cs_proof::{self, R1csError, R1csProof};
use crate::tx::{SecurityProfile, DEFAULT_GRIND_BITS};
use crate::vision::{self, fe, Digest};

/// Unique Vision-4 domain tag for `eddy-v2` swap-note commitments.
pub const D_EDDY_SWAP_NOTE_CM: u128 = 0x7032_6564_6479_5f63_6d00_0000_0000_0001;

/// Unique Vision-4 domain tag for `eddy-v2` companion-circuit statement digests.
pub const D_EDDY_STMT_DIGEST: u128 = 0x7032_6564_6479_5f73_7400_0000_0000_0002;

/// Transcript domain label for the decoupled `eddy-v2` ciphertext companion proof.
pub const EDDY_CIRCUIT_STATEMENT: &[u8] = b"penumbra2-eddy-v2-ct-r1cs-v1";

/// Default per-phase Fiat-Shamir grinding difficulty (Grover-halved under `Release128`).
pub const EDDY_DEFAULT_GRIND_BITS: u32 = DEFAULT_GRIND_BITS;

/// Errors returned by `eddy-v2` ciphertext proof generation and validation.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum EddyCircuitError {
    #[error("eddy-v2 parameter or key validation failed: {0}")]
    Eddy(#[from] EddyV2Error),
    #[error("public key digest mismatch")]
    PkDigestMismatch,
    #[error("ciphertext digest mismatch")]
    CtDigestMismatch,
    #[error("swap note commitment does not match witness (value, r_note)")]
    SwapNoteCommMismatch,
    #[error("plaintext {value} out of message range [0, {max_exclusive})")]
    PlaintextOutOfRange { value: u64, max_exclusive: u64 },
    #[error("noise entry exceeds bound {bound}")]
    NoiseOutOfRange { bound: u64 },
    #[error("vector dimension mismatch: expected {expected}, got {got}")]
    DimensionMismatch { expected: usize, got: usize },
    #[error("R1CS proving failed: {0}")]
    ProvingFailed(String),
}

impl From<R1csError> for EddyCircuitError {
    fn from(err: R1csError) -> Self {
        Self::ProvingFailed(format!("{err:?}"))
    }
}

/// Public statement for the decoupled `eddy-v2` ciphertext validity proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EddyCiphertextStatement {
    /// Committee epoch binding the public key and ciphertext.
    pub epoch: u64,
    /// MLWE parameters (`d`, `delta`, noise bounds).
    pub params: EddyV2Params,
    /// Public matrix seed `a_seed` expanded via BLAKE3 XOF into `A in Z_{2^64}^{d x d}`.
    pub a_seed: Hash32,
    /// Public vector `b = A * s + e_pk mod 2^64`.
    pub b: Vec<u64>,
    /// Canonical `EddyV2PublicKey::key_id` binding `(params, a_seed, b)`.
    pub pk_digest: Hash32,
    /// Ciphertext `(c1, c2)` over `Z_{2^64}`.
    pub ciphertext: EddyV2Ciphertext,
    /// Canonical `EddyV2Ciphertext::digest()` binding `(d, c1, c2)`.
    pub ct_digest: Hash32,
    /// Vision-4 commitment to `(value, r_note)`.
    pub swap_note_comm: Hash32,
    /// Parent transaction effect hash binding this companion proof to the transaction.
    pub tx_effect_hash: Hash32,
}

impl EddyCiphertextStatement {
    /// Build a canonical statement from a validated public key, ciphertext, commitment, and tx hash.
    pub fn new(
        epoch: u64,
        pk: &EddyV2PublicKey,
        ciphertext: EddyV2Ciphertext,
        swap_note_comm: Hash32,
        tx_effect_hash: Hash32,
    ) -> Result<Self, EddyCircuitError> {
        pk.validate()?;
        if ciphertext.c1.len() != pk.params.d {
            return Err(EddyCircuitError::DimensionMismatch {
                expected: pk.params.d,
                got: ciphertext.c1.len(),
            });
        }
        let ct_digest = ciphertext.digest();
        Ok(Self {
            epoch,
            params: pk.params.clone(),
            a_seed: pk.a_seed,
            b: pk.b.clone(),
            pk_digest: pk.key_id,
            ciphertext,
            ct_digest,
            swap_note_comm,
            tx_effect_hash,
        })
    }

    /// Validate parameters, vector lengths, `pk_digest`, and `ct_digest`.
    pub fn validate(&self) -> Result<(), EddyCircuitError> {
        self.params.validate()?;
        if self.b.len() != self.params.d {
            return Err(EddyCircuitError::DimensionMismatch {
                expected: self.params.d,
                got: self.b.len(),
            });
        }
        if self.ciphertext.c1.len() != self.params.d {
            return Err(EddyCircuitError::DimensionMismatch {
                expected: self.params.d,
                got: self.ciphertext.c1.len(),
            });
        }
        let expected_pk = EddyV2PublicKey::compute_key_id(&self.params, &self.a_seed, &self.b);
        if !ct_eq_32(&self.pk_digest, &expected_pk) {
            return Err(EddyCircuitError::PkDigestMismatch);
        }
        let expected_ct = self.ciphertext.digest();
        if !ct_eq_32(&self.ct_digest, &expected_ct) {
            return Err(EddyCircuitError::CtDigestMismatch);
        }
        Ok(())
    }

    /// Compute the Vision-4 statement digest binding
    /// `(epoch, pk_digest, ct_digest, swap_note_comm, tx_effect_hash)`.
    pub fn statement_digest(&self) -> Hash32 {
        compute_statement_digest(
            self.epoch,
            &self.pk_digest,
            &self.ct_digest,
            &self.swap_note_comm,
            &self.tx_effect_hash,
        )
    }

    /// Canonical fixed-width / length-prefixed transcript context binding every public field.
    pub fn context_bytes(&self) -> Vec<u8> {
        let stmt_digest = self.statement_digest();
        let mut out = Vec::with_capacity(280 + self.b.len() * 16);
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.pk_digest);
        out.extend_from_slice(&self.ct_digest);
        out.extend_from_slice(&self.swap_note_comm);
        out.extend_from_slice(&self.tx_effect_hash);
        out.extend_from_slice(&stmt_digest);
        out.extend_from_slice(&(self.params.d as u64).to_le_bytes());
        out.extend_from_slice(&self.params.delta.to_le_bytes());
        out.extend_from_slice(&(self.params.max_batch as u64).to_le_bytes());
        out.extend_from_slice(&(self.params.max_signers as u64).to_le_bytes());
        out.extend_from_slice(&self.params.secret_bound.to_le_bytes());
        out.extend_from_slice(&self.params.pk_noise_bound.to_le_bytes());
        out.extend_from_slice(&self.params.r_bound.to_le_bytes());
        out.extend_from_slice(&self.params.e1_bound.to_le_bytes());
        out.extend_from_slice(&self.params.e2_bound.to_le_bytes());
        out.extend_from_slice(&self.params.smudge_bound.to_le_bytes());
        out.extend_from_slice(&self.a_seed);
        out.extend_from_slice(&(self.b.len() as u64).to_le_bytes());
        for &word in &self.b {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(&(self.ciphertext.c1.len() as u64).to_le_bytes());
        for &word in &self.ciphertext.c1 {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(&self.ciphertext.c2.to_le_bytes());
        out
    }

    /// Deterministically expand the public `d x d` matrix `A` in row-major order mod `2^64`.
    fn expand_matrix(&self) -> Result<Vec<u64>, EddyCircuitError> {
        let pk = EddyV2PublicKey {
            params: self.params.clone(),
            a_seed: self.a_seed,
            b: self.b.clone(),
            key_id: self.pk_digest,
        };
        Ok(pk.expand_matrix()?)
    }
}

/// Private witness held strictly by the swap sender.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EddyCiphertextWitness {
    /// Plaintext swap amount `v` encrypted in `(c1, c2)`.
    pub value: u64,
    /// Vision-4 blinding factor used in `swap_note_comm`.
    pub r_note: Hash32,
    /// Short MLWE encryption randomness vector `r in [-r_bound, r_bound]^d`.
    pub r: Vec<i128>,
    /// Short MLWE vector error `e1 in [-e1_bound, e1_bound]^d`.
    pub e1: Vec<i128>,
    /// Short MLWE scalar error `e2 in [-e2_bound, e2_bound]`.
    pub e2: i128,
}

impl EddyCiphertextWitness {
    /// Validate witness dimensions, message range, and noise infinity-norm bounds.
    pub fn validate(&self, stmt: &EddyCiphertextStatement) -> Result<(), EddyCircuitError> {
        let d = stmt.params.d;
        let max_exclusive = stmt.params.message_modulus();
        if self.value >= max_exclusive {
            return Err(EddyCircuitError::PlaintextOutOfRange {
                value: self.value,
                max_exclusive,
            });
        }
        if self.r.len() != d {
            return Err(EddyCircuitError::DimensionMismatch {
                expected: d,
                got: self.r.len(),
            });
        }
        if self.e1.len() != d {
            return Err(EddyCircuitError::DimensionMismatch {
                expected: d,
                got: self.e1.len(),
            });
        }
        for &ri in &self.r {
            if ri.unsigned_abs() > stmt.params.r_bound as u128 {
                return Err(EddyCircuitError::NoiseOutOfRange {
                    bound: stmt.params.r_bound,
                });
            }
        }
        for &e1i in &self.e1 {
            if e1i.unsigned_abs() > stmt.params.e1_bound as u128 {
                return Err(EddyCircuitError::NoiseOutOfRange {
                    bound: stmt.params.e1_bound,
                });
            }
        }
        if self.e2.unsigned_abs() > stmt.params.e2_bound as u128 {
            return Err(EddyCircuitError::NoiseOutOfRange {
                bound: stmt.params.e2_bound,
            });
        }
        let expected_cm = swap_note_commitment(self.value, &self.r_note);
        if !ct_eq_32(&stmt.swap_note_comm, &expected_cm) {
            return Err(EddyCircuitError::SwapNoteCommMismatch);
        }
        Ok(())
    }
}

/// Companion Ligerito HVZK proof attesting to the validity of an `eddy-v2` swap ciphertext.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EddyCiphertextProof {
    /// Security profile under which the proof was generated (`Qrom128` / `Release128` by default).
    pub profile: SecurityProfile,
    /// Vision-4 statement digest binding `(epoch, pk_digest, ct_digest, swap_note_comm, tx_effect_hash)`.
    pub statement_digest: Hash32,
    /// Underlying HVZK R1CS proof over `GF(2^128)`.
    pub proof: R1csProof,
}

impl EddyCiphertextProof {
    /// Serialized proof size estimate in bytes.
    pub fn byte_size(&self) -> usize {
        1 + 32 + self.proof.byte_size()
    }
}

/// Compute Vision-4 swap-note commitment `Vision4(D_EDDY_SWAP_NOTE_CM, [value, r_note[0], r_note[1]])`.
pub fn swap_note_commitment_digest(value: u64, r_note: &Hash32) -> Digest {
    let r = vision::digest_from_bytes(r_note);
    vision::hash_elems(D_EDDY_SWAP_NOTE_CM, &[fe(value as u128), r[0], r[1]])
}

/// Compute the 32-byte Vision-4 swap-note commitment.
pub fn swap_note_commitment(value: u64, r_note: &Hash32) -> Hash32 {
    vision::digest_to_bytes(swap_note_commitment_digest(value, r_note))
}

/// Compute the Vision-4 public statement digest binding
/// `(epoch, pk_digest, ct_digest, swap_note_comm, tx_effect_hash)`.
pub fn compute_statement_digest(
    epoch: u64,
    pk_digest: &Hash32,
    ct_digest: &Hash32,
    swap_note_comm: &Hash32,
    tx_effect_hash: &Hash32,
) -> Hash32 {
    let pk = vision::digest_from_bytes(pk_digest);
    let ct = vision::digest_from_bytes(ct_digest);
    let cm = vision::digest_from_bytes(swap_note_comm);
    let tx = vision::digest_from_bytes(tx_effect_hash);
    vision::digest_to_bytes(vision::hash_elems(
        D_EDDY_STMT_DIGEST,
        &[
            fe(epoch as u128),
            pk[0],
            pk[1],
            ct[0],
            ct[1],
            cm[0],
            cm[1],
            tx[0],
            tx[1],
        ],
    ))
}

#[inline]
fn ct_eq_32(a: &Hash32, b: &Hash32) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[inline]
fn bit_width_u64(max_val: u64) -> usize {
    if max_val == 0 {
        0
    } else {
        64 - max_val.leading_zeros() as usize
    }
}

fn public_digest(cs: &mut Cs, d: Digest) -> [Var; 2] {
    [cs.public_input(d[0]), cs.public_input(d[1])]
}

fn enforce_digest_eq_pub(cs: &mut Cs, a: &DigestLc, b: [Var; 2]) {
    cs.enforce_eq(a[0].clone(), Lc::var(b[0]));
    cs.enforce_eq(a[1].clone(), Lc::var(b[1]));
}

/// Add two 64-bit little-endian boolean vectors modulo `2^64` via [`gadgets::add_bits`]
/// followed by 64-bit truncation (dropping the carry-out bit at weight `2^64`).
pub fn add_bits_mod64(cs: &mut Cs, a: &[Lc], b: &[Lc]) -> Vec<Lc> {
    assert_eq!(a.len(), 64, "add_bits_mod64 requires 64-bit left operand");
    assert_eq!(b.len(), 64, "add_bits_mod64 requires 64-bit right operand");
    let mut sum = add_bits(cs, a, b);
    sum.truncate(64);
    sum
}

/// Structural check whether an `Lc` is the literal constant `0` or `1`
/// (independent of witness values, so prover and verifier follow the identical branch).
#[inline]
fn lc_const_bit(lc: &Lc) -> Option<bool> {
    if lc.0.is_empty() {
        Some(false)
    } else if lc.0.len() == 1 && lc.0[0].0 == ONE && lc.0[0].1 == F::one() {
        Some(true)
    } else {
        None
    }
}

#[inline]
fn mul_bool(cs: &mut Cs, a: &Lc, b: &Lc) -> Lc {
    match (lc_const_bit(a), lc_const_bit(b)) {
        (Some(false), _) | (_, Some(false)) => Lc::zero(),
        (Some(true), _) => b.clone(),
        (_, Some(true)) => a.clone(),
        (None, None) => Lc::var(cs.mul(a, b)),
    }
}

/// Materialize an `Lc` into a single witness variable if it grows wide, keeping R1CS sparse.
/// Branch condition depends solely on the public constraint shape.
#[inline]
fn maybe_materialize(cs: &mut Cs, lc: Lc) -> Lc {
    if lc.0.len() > 8 {
        Lc::var(cs.materialize(&lc))
    } else {
        lc
    }
}

/// Add a 64-bit constant `k` bit-by-bit into a 64-column accumulator.
fn push_const_u64(cols: &mut [VecDeque<Lc>; 64], k: u64) {
    for (j, col) in cols.iter_mut().enumerate() {
        if ((k >> j) & 1) == 1 {
            col.push_back(Lc::constant(F::one()));
        }
    }
}

/// Add the partial product `bit * k` (where `bit` is a boolean `Lc` and `k` is a public `u64`)
/// into a 64-column accumulator. Zero-bit positions contribute nothing (0 constraints).
fn push_scaled_bit_u64(cols: &mut [VecDeque<Lc>; 64], bit: &Lc, k: u64) {
    if lc_const_bit(bit) == Some(false) || k == 0 {
        return;
    }
    for (j, col) in cols.iter_mut().enumerate() {
        if ((k >> j) & 1) == 1 {
            col.push_back(bit.clone());
        }
    }
}

/// Add a variable bit vector `bits` (little-endian, len <= 64) into a 64-column accumulator.
fn push_var_bits(cols: &mut [VecDeque<Lc>; 64], bits: &[Lc]) {
    let n = bits.len().min(64);
    for (j, b) in bits.iter().take(n).enumerate() {
        if lc_const_bit(b) != Some(false) {
            cols[j].push_back(b.clone());
        }
    }
}

/// Reduce 64 columns of boolean `Lc` terms modulo `2^64` via carry-save full/half adders.
/// Carries out of bit 63 (`>= 2^64`) are discarded (exact truncation modulo `2^64`).
/// Constant `0`/`1` bits are folded deterministically (purely structural, prover == verifier).
fn reduce_mod64_columns(cs: &mut Cs, cols: &mut [VecDeque<Lc>; 64]) -> Vec<Lc> {
    let mut out = Vec::with_capacity(64);
    for j in 0..64 {
        // Fold purely structural constant 0/1 entries before emitting adder gates.
        let mut ones = 0usize;
        let mut dyn_terms = VecDeque::with_capacity(cols[j].len());
        while let Some(term) = cols[j].pop_front() {
            match lc_const_bit(&term) {
                Some(false) => {}
                Some(true) => ones += 1,
                None => dyn_terms.push_back(term),
            }
        }
        if (ones & 1) == 1 {
            dyn_terms.push_back(Lc::constant(F::one()));
        }
        if j + 1 < 64 {
            let carry_ones = ones / 2;
            for _ in 0..carry_ones {
                cols[j + 1].push_back(Lc::constant(F::one()));
            }
        }

        // Full-adder (3 -> 2) reduction matching `gadgets::add_bits`.
        while dyn_terms.len() >= 3 {
            let a = dyn_terms.pop_front().unwrap();
            let b = dyn_terms.pop_front().unwrap();
            let c = dyn_terms.pop_front().unwrap();
            let axb = a.clone().add(&b);
            let sum = maybe_materialize(cs, axb.clone().add(&c));
            dyn_terms.push_back(sum);
            if j + 1 < 64 {
                let t = mul_bool(cs, &a, &b);
                let u = mul_bool(cs, &c, &axb);
                let carry = maybe_materialize(cs, t.add(&u));
                if lc_const_bit(&carry) != Some(false) {
                    cols[j + 1].push_back(carry);
                }
            }
        }

        // Half-adder (2 -> 2) final step.
        if dyn_terms.len() == 2 {
            let a = dyn_terms.pop_front().unwrap();
            let b = dyn_terms.pop_front().unwrap();
            let sum = maybe_materialize(cs, a.clone().add(&b));
            if j + 1 < 64 {
                let carry = mul_bool(cs, &a, &b);
                if lc_const_bit(&carry) != Some(false) {
                    cols[j + 1].push_back(carry);
                }
            }
            out.push(sum);
        } else if let Some(only) = dyn_terms.pop_front() {
            out.push(only);
        } else {
            out.push(Lc::zero());
        }
    }
    out
}

/// Allocate an unsigned witness integer `value` tightly constrained to `[0, max_val]`.
/// Returns its little-endian boolean bit vector of length `bit_width_u64(max_val)`.
///
/// For `max_val == 0`, allocates one witness variable constrained equal to `0` so even a
/// cheating prover cannot smuggle a non-zero noise value.
fn alloc_bounded_u64(cs: &mut Cs, value: u64, max_val: u64) -> Vec<Lc> {
    if max_val == 0 {
        let v = cs.witness(|| if value == 0 { F::zero() } else { fe(value as u128) });
        cs.enforce_eq(Lc::var(v), Lc::zero());
        return Vec::new();
    }
    let k = bit_width_u64(max_val);
    let (bits, _) = alloc_bits(cs, value as u128, k);
    let full_mask = if k == 64 { u64::MAX } else { (1u64 << k) - 1 };
    if max_val < full_mask {
        let slack_val = max_val.saturating_sub(value);
        let (slack_bits, _) = alloc_bits(cs, slack_val as u128, k);
        let sum = add_bits(cs, &bits, &slack_bits);
        // Zero carry-out enforces exact unsigned addition over Z>=0: u + slack == max_val.
        cs.enforce_eq(sum[k].clone(), Lc::zero());
        enforce_bits_eq(cs, &sum[..k], &const_bits(max_val as u128, k));
    }
    bits
}

/// Convert a signed noise value `e` with bound `bound <= i64::MAX` to its shifted unsigned
/// representation `u = e + bound in [0, 2 * bound]`. Returns `0` if out of range when synthesizing
/// a verifier or invalid-witness constraint system.
#[inline]
fn shift_signed_noise(e: i128, bound: u64) -> u64 {
    let shifted = e.saturating_add(bound as i128);
    let max_val = (bound as u128) * 2;
    if shifted < 0 {
        0
    } else if (shifted as u128) > max_val {
        max_val as u64
    } else {
        shifted as u64
    }
}

/// Allocate a shifted signed noise witness `e in [-bound, bound]` encoded as
/// `u = e + bound in [0, 2 * bound]`.
fn alloc_signed_noise_shifted(cs: &mut Cs, e: Option<i128>, bound: u64) -> Vec<Lc> {
    let max_u = bound.saturating_mul(2);
    let u_val = e.map(|val| shift_signed_noise(val, bound)).unwrap_or(0);
    alloc_bounded_u64(cs, u_val, max_u)
}

/// Enforce `v < max_exclusive` on a little-endian 64-bit vector `v_bits`.
fn enforce_lt_u64(cs: &mut Cs, v_bits: &[Lc], value: u64, max_exclusive: u64) {
    assert_eq!(v_bits.len(), 64);
    assert!(max_exclusive >= 2);
    let max_inclusive = max_exclusive - 1;
    if max_inclusive == u64::MAX {
        return;
    }
    let k = bit_width_u64(max_inclusive);
    let full_mask = if k == 64 { u64::MAX } else { (1u64 << k) - 1 };
    // Enforce all bits at or above `k` are zero.
    for b in &v_bits[k..] {
        cs.enforce_eq(b.clone(), Lc::zero());
    }
    // If `max_inclusive` is not `2^k - 1`, enforce exact unsigned slack `v + slack == max_inclusive`.
    if max_inclusive < full_mask {
        let slack_val = max_inclusive.saturating_sub(value);
        let (slack_bits, _) = alloc_bits(cs, slack_val as u128, k);
        let sum = add_bits(cs, &v_bits[..k], &slack_bits);
        cs.enforce_eq(sum[k].clone(), Lc::zero());
        enforce_bits_eq(cs, &sum[..k], &const_bits(max_inclusive as u128, k));
    }
}

/// Synthesize the `eddy-v2` ciphertext validity companion R1CS circuit.
///
/// Works identically in prover mode (`witness = Some(...)`) and verifier mode (`witness = None`):
/// the constraint shape (`cs.shape_digest()`) depends solely on public `stmt` parameters.
///
/// All `cs.public_input(...)` variables are allocated strictly before any `cs.witness(...)` call.
pub fn synthesize_eddy_ciphertext(
    cs: &mut Cs,
    stmt: &EddyCiphertextStatement,
    witness: Option<&EddyCiphertextWitness>,
) {
    assert_eq!(
        stmt.b.len(),
        stmt.params.d,
        "statement b length must equal params.d"
    );
    assert_eq!(
        stmt.ciphertext.c1.len(),
        stmt.params.d,
        "statement c1 length must equal params.d"
    );
    let d = stmt.params.d;
    let stmt_digest_val = stmt.statement_digest();

    // ------------------------------------------------------------------
    // 1. Allocate ALL public inputs strictly BEFORE any witness variable.
    // ------------------------------------------------------------------
    let epoch_pub = cs.public_input(fe(stmt.epoch as u128));
    let pk_digest_pub = public_digest(cs, vision::digest_from_bytes(&stmt.pk_digest));
    let ct_digest_pub = public_digest(cs, vision::digest_from_bytes(&stmt.ct_digest));
    let swap_note_comm_pub = public_digest(cs, vision::digest_from_bytes(&stmt.swap_note_comm));
    let tx_effect_hash_pub = public_digest(cs, vision::digest_from_bytes(&stmt.tx_effect_hash));
    let stmt_digest_pub = public_digest(cs, vision::digest_from_bytes(&stmt_digest_val));

    // ------------------------------------------------------------------
    // 2. Witness allocation (value, note blinding, shifted short noise).
    // ------------------------------------------------------------------
    let v_val = witness.map(|w| w.value).unwrap_or(0);
    let r_note_val = witness
        .map(|w| vision::digest_from_bytes(&w.r_note))
        .unwrap_or([F::zero(), F::zero()]);

    // Bit-decompose encrypted integer amount `v` (64 bits, packed for Vision-4 commitment).
    let (v_bits, v_packed) = alloc_bits(cs, v_val as u128, 64);
    let r_note0 = Lc::var(cs.witness(|| r_note_val[0]));
    let r_note1 = Lc::var(cs.witness(|| r_note_val[1]));

    // Allocate shifted noise vectors r, e1, e2 with exact range bounds matching EddyV2Params.
    let mut r_shifted: Vec<Vec<Lc>> = Vec::with_capacity(d);
    for i in 0..d {
        let ri = witness.map(|w| w.r[i]);
        r_shifted.push(alloc_signed_noise_shifted(cs, ri, stmt.params.r_bound));
    }
    let mut e1_shifted: Vec<Vec<Lc>> = Vec::with_capacity(d);
    for i in 0..d {
        let e1i = witness.map(|w| w.e1[i]);
        e1_shifted.push(alloc_signed_noise_shifted(cs, e1i, stmt.params.e1_bound));
    }
    let e2_shifted = alloc_signed_noise_shifted(cs, witness.map(|w| w.e2), stmt.params.e2_bound);

    // ------------------------------------------------------------------
    // 3. Enforce public statement digest binding all 5 public fields.
    // ------------------------------------------------------------------
    let computed_stmt = hash_elems(
        cs,
        D_EDDY_STMT_DIGEST,
        &[
            Lc::var(epoch_pub),
            Lc::var(pk_digest_pub[0]),
            Lc::var(pk_digest_pub[1]),
            Lc::var(ct_digest_pub[0]),
            Lc::var(ct_digest_pub[1]),
            Lc::var(swap_note_comm_pub[0]),
            Lc::var(swap_note_comm_pub[1]),
            Lc::var(tx_effect_hash_pub[0]),
            Lc::var(tx_effect_hash_pub[1]),
        ],
    );
    enforce_digest_eq_pub(cs, &computed_stmt, stmt_digest_pub);

    // ------------------------------------------------------------------
    // 4. Enforce value range and Vision-4 swap-note commitment binding.
    // ------------------------------------------------------------------
    let max_exclusive = stmt.params.message_modulus();
    enforce_lt_u64(cs, &v_bits, v_val, max_exclusive);
    let cm = hash_elems(cs, D_EDDY_SWAP_NOTE_CM, &[v_packed, r_note0, r_note1]);
    enforce_digest_eq_pub(cs, &cm, swap_note_comm_pub);

    // ------------------------------------------------------------------
    // 5. Enforce modular 2^64 linear ciphertext consistency:
    //    c1[col] = sum_row (u_r[row] - B_r) * A[row, col] + (u_e1[col] - B_e1) mod 2^64
    //    c2      = sum_row (u_r[row] - B_r) * b[row]      + (u_e2 - B_e2) + delta * v mod 2^64
    // ------------------------------------------------------------------
    let mat_a = stmt
        .expand_matrix()
        .expect("statement params validated before synthesis");
    let b_r = stmt.params.r_bound;
    let b_e1 = stmt.params.e1_bound;
    let b_e2 = stmt.params.e2_bound;

    for col in 0..d {
        let mut cols: [VecDeque<Lc>; 64] = std::array::from_fn(|_| VecDeque::new());

        // Public constant offset = (-B_r * sum_row A[row, col] - B_e1) mod 2^64.
        let mut sum_a = 0u64;
        for row in 0..d {
            sum_a = sum_a.wrapping_add(mat_a[row * d + col]);
        }
        let offset = 0u64
            .wrapping_sub(b_r.wrapping_mul(sum_a))
            .wrapping_sub(b_e1);
        push_const_u64(&mut cols, offset);

        for row in 0..d {
            let a_ij = mat_a[row * d + col];
            for (t, bit) in r_shifted[row].iter().enumerate() {
                let coeff = a_ij.wrapping_mul(1u64 << t);
                push_scaled_bit_u64(&mut cols, bit, coeff);
            }
        }
        push_var_bits(&mut cols, &e1_shifted[col]);

        let c1_bits = reduce_mod64_columns(cs, &mut cols);
        enforce_bits_eq(cs, &c1_bits, &const_bits(stmt.ciphertext.c1[col] as u128, 64));
    }

    // Scalar component c2.
    let mut c2_cols: [VecDeque<Lc>; 64] = std::array::from_fn(|_| VecDeque::new());
    let mut sum_b = 0u64;
    for row in 0..d {
        sum_b = sum_b.wrapping_add(stmt.b[row]);
    }
    let offset_c2 = 0u64
        .wrapping_sub(b_r.wrapping_mul(sum_b))
        .wrapping_sub(b_e2);
    push_const_u64(&mut c2_cols, offset_c2);

    for row in 0..d {
        let b_i = stmt.b[row];
        for (t, bit) in r_shifted[row].iter().enumerate() {
            let coeff = b_i.wrapping_mul(1u64 << t);
            push_scaled_bit_u64(&mut c2_cols, bit, coeff);
        }
    }
    push_var_bits(&mut c2_cols, &e2_shifted);

    // Add delta * v mod 2^64.
    let delta = stmt.params.delta;
    for (t, bit) in v_bits.iter().enumerate() {
        let coeff = delta.wrapping_mul(1u64 << t);
        push_scaled_bit_u64(&mut c2_cols, bit, coeff);
    }

    let c2_bits = reduce_mod64_columns(cs, &mut c2_cols);
    enforce_bits_eq(cs, &c2_bits, &const_bits(stmt.ciphertext.c2 as u128, 64));
}

/// Prove ciphertext validity under the default hardened [`SecurityProfile::Qrom128`]
/// (`AdmissionPolicy::Release128`, Grover-halved `EDDY_DEFAULT_GRIND_BITS`).
pub fn prove_eddy_ciphertext(
    stmt: &EddyCiphertextStatement,
    witness: &EddyCiphertextWitness,
) -> Result<EddyCiphertextProof, EddyCircuitError> {
    prove_eddy_ciphertext_with_profile(
        stmt,
        witness,
        SecurityProfile::Qrom128,
        EDDY_DEFAULT_GRIND_BITS,
    )
}

/// Prove ciphertext validity under an explicit [`SecurityProfile`] and `grind_bits`.
pub fn prove_eddy_ciphertext_with_profile(
    stmt: &EddyCiphertextStatement,
    witness: &EddyCiphertextWitness,
    profile: SecurityProfile,
    grind_bits: u32,
) -> Result<EddyCiphertextProof, EddyCircuitError> {
    stmt.validate()?;
    witness.validate(stmt)?;
    let mut cs = Cs::new_prover();
    synthesize_eddy_ciphertext(&mut cs, stmt, Some(witness));
    let policy = profile.admission_policy();
    let q = r1cs_proof::queries_for_policy_and_rate(policy, grind_bits, 3)
        .ok_or_else(|| EddyCircuitError::ProvingFailed("no admissible rate-1/8 query count".into()))?;
    let ctx = stmt.context_bytes();
    let proof =
        r1cs_proof::prove_grinded_with_rate(&cs, EDDY_CIRCUIT_STATEMENT, &ctx, q, grind_bits, 3)?;
    Ok(EddyCiphertextProof {
        profile,
        statement_digest: stmt.statement_digest(),
        proof,
    })
}

/// Verify an `eddy-v2` ciphertext companion proof strictly under
/// [`AdmissionPolicy::Release128`] / [`SecurityProfile::Qrom128`].
pub fn verify_eddy_ciphertext(
    stmt: &EddyCiphertextStatement,
    proof: &EddyCiphertextProof,
) -> bool {
    verify_eddy_ciphertext_with_policy(stmt, proof, AdmissionPolicy::Release128)
}

/// Verify an `eddy-v2` ciphertext companion proof under an explicit [`AdmissionPolicy`].
pub fn verify_eddy_ciphertext_with_policy(
    stmt: &EddyCiphertextStatement,
    proof: &EddyCiphertextProof,
    policy: AdmissionPolicy,
) -> bool {
    if stmt.validate().is_err() {
        return false;
    }
    if policy == AdmissionPolicy::Release128 && proof.profile != SecurityProfile::Qrom128 {
        return false;
    }
    let expected_digest = stmt.statement_digest();
    if !ct_eq_32(&proof.statement_digest, &expected_digest) {
        return false;
    }
    let mut cs = Cs::new_verifier();
    synthesize_eddy_ciphertext(&mut cs, stmt, None);
    let ctx = stmt.context_bytes();
    r1cs_proof::verify_with_policy(&cs, EDDY_CIRCUIT_STATEMENT, &ctx, &proof.proof, policy)
}

#[cfg(test)]
mod tests {
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    use super::*;
    use crate::eddy_v2::{encrypt_with_noise, keygen_simulated_for_tests};

    /// Compact valid `EddyV2Params` keeping unit-test Release128 proving fast while
    /// exercising every MLWE bound, rounding headroom, and modular `2^64` gadget.
    fn test_params(d: usize) -> EddyV2Params {
        let p = EddyV2Params {
            d,
            delta: 1u64 << 32,
            max_batch: 16,
            max_signers: 16,
            secret_bound: 1,
            pk_noise_bound: 4,
            r_bound: 1,
            e1_bound: 4,
            e2_bound: 8,
            smudge_bound: 1u64 << 16,
        };
        p.validate().expect("test params valid");
        p
    }

    fn build_honest_fixture(
        seed: u64,
        d: usize,
        epoch: u64,
        value: u64,
    ) -> (EddyCiphertextStatement, EddyCiphertextWitness, EddyV2PublicKey) {
        let params = test_params(d);
        let mut rng = StdRng::seed_from_u64(seed);
        let (pk, _shares) = keygen_simulated_for_tests(&params, 4, 4, epoch, &mut rng).unwrap();
        let r: Vec<i128> = (0..d).map(|i| ((i as i128) % 3) - 1).collect();
        let e1: Vec<i128> = (0..d).map(|i| ((i as i128) % 9) - 4).collect();
        let e2: i128 = -5;
        let ct = encrypt_with_noise(&pk, value, &r, &e1, e2).unwrap();
        let r_note = [0x42u8; 32];
        let swap_note_comm = swap_note_commitment(value, &r_note);
        let tx_effect_hash = [0x99u8; 32];
        let stmt =
            EddyCiphertextStatement::new(epoch, &pk, ct, swap_note_comm, tx_effect_hash).unwrap();
        let witness = EddyCiphertextWitness {
            value,
            r_note,
            r,
            e1,
            e2,
        };
        (stmt, witness, pk)
    }

    #[test]
    fn eddy_circuit_prover_and_verifier_shape_match_and_publics_first() {
        let (stmt, witness, _pk) = build_honest_fixture(0xE301, 4, 7, 12_345);
        let mut pcs = Cs::new_prover();
        synthesize_eddy_ciphertext(&mut pcs, &stmt, Some(&witness));
        assert!(
            pcs.is_satisfied(),
            "first unsatisfied constraint: {:?}",
            pcs.first_unsatisfied(pcs.values.as_ref().unwrap())
        );

        let mut vcs = Cs::new_verifier();
        synthesize_eddy_ciphertext(&mut vcs, &stmt, None);

        assert_eq!(pcs.shape_digest(), vcs.shape_digest());
        assert_eq!(pcs.n_pub, vcs.n_pub);
        assert_eq!(pcs.n_pub, 11);
        assert_eq!(pcs.n_wit, vcs.n_wit);
        assert_eq!(pcs.constraints.len(), vcs.constraints.len());
        eprintln!(
            "eddy_circuit (d=4): n_pub={} n_wit={} constraints={}",
            pcs.n_pub,
            pcs.n_wit,
            pcs.constraints.len()
        );
    }

    #[test]
    fn eddy_circuit_add_bits_mod64_truncates_cleanly() {
        for (a, b) in [
            (0u64, 0u64),
            (u64::MAX, 1),
            (u64::MAX, u64::MAX),
            (0xDEAD_BEEF_CAFE_BABE, 0x0123_4567_89AB_CDEF),
        ] {
            let mut cs = Cs::new_prover();
            let (ab, _) = alloc_bits(&mut cs, a as u128, 64);
            let (bb, _) = alloc_bits(&mut cs, b as u128, 64);
            let sum = add_bits_mod64(&mut cs, &ab, &bb);
            assert_eq!(sum.len(), 64);
            let got = sum.iter().enumerate().fold(0u64, |acc, (i, l)| {
                acc | (((cs.eval(l) == F::one()) as u64) << i)
            });
            assert_eq!(got, a.wrapping_add(b));
            assert!(cs.is_satisfied());
        }
    }

    #[test]
    fn eddy_circuit_honest_release128_and_tamper_rejection() {
        let (stmt, witness, _pk) = build_honest_fixture(0xE302, 4, 12, 987_654);
        let t0 = std::time::Instant::now();
        let proof = prove_eddy_ciphertext(&stmt, &witness).expect("honest Release128 proof");
        let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(proof.profile, SecurityProfile::Qrom128);

        let t1 = std::time::Instant::now();
        assert!(verify_eddy_ciphertext(&stmt, &proof));
        let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
        eprintln!(
            "eddy_circuit Release128 (d=4, grind={EDDY_DEFAULT_GRIND_BITS}, Q={}): {} B, prove={prove_ms:.1}ms, verify={verify_ms:.1}ms",
            proof.proof.queries,
            proof.byte_size()
        );

        // Mutating pk_digest MUST fail verification.
        let mut bad_pk = stmt.clone();
        bad_pk.pk_digest[0] ^= 1;
        assert!(!verify_eddy_ciphertext(&bad_pk, &proof));

        // Mutating ct_digest MUST fail verification.
        let mut bad_ct = stmt.clone();
        bad_ct.ct_digest[0] ^= 1;
        assert!(!verify_eddy_ciphertext(&bad_ct, &proof));

        // Mutating swap_note_comm MUST fail verification.
        let mut bad_cm = stmt.clone();
        bad_cm.swap_note_comm[0] ^= 1;
        assert!(!verify_eddy_ciphertext(&bad_cm, &proof));

        // Mutating tx_effect_hash MUST fail verification.
        let mut bad_tx = stmt.clone();
        bad_tx.tx_effect_hash[0] ^= 1;
        assert!(!verify_eddy_ciphertext(&bad_tx, &proof));

        // Mutating epoch MUST fail verification.
        let mut bad_epoch = stmt.clone();
        bad_epoch.epoch = stmt.epoch + 1;
        assert!(!verify_eddy_ciphertext(&bad_epoch, &proof));

        // Mutating ciphertext word c2 (even with recomputed ct_digest) MUST fail verification.
        let mut bad_c2 = stmt.clone();
        bad_c2.ciphertext.c2 = bad_c2.ciphertext.c2.wrapping_add(1);
        bad_c2.ct_digest = bad_c2.ciphertext.digest();
        assert!(!verify_eddy_ciphertext(&bad_c2, &proof));

        // Mutating statement_digest on proof MUST fail verification.
        let mut bad_digest_proof = proof.clone();
        bad_digest_proof.statement_digest[0] ^= 1;
        assert!(!verify_eddy_ciphertext(&stmt, &bad_digest_proof));

        // Release100 / Classical100 proof MUST be rejected by verify_eddy_ciphertext (Release128).
        let p100 = prove_eddy_ciphertext_with_profile(
            &stmt,
            &witness,
            SecurityProfile::Classical100,
            EDDY_DEFAULT_GRIND_BITS,
        )
        .expect("classical100 proof");
        assert!(verify_eddy_ciphertext_with_policy(
            &stmt,
            &p100,
            AdmissionPolicy::Release100
        ));
        assert!(!verify_eddy_ciphertext(&stmt, &p100));
    }

    #[test]
    fn eddy_circuit_rejects_mutated_value_and_out_of_range_noise() {
        let (stmt, witness, pk) = build_honest_fixture(0xE303, 4, 3, 500);

        // 1. Mutating encrypted amount v (claiming 501 against commitment/ciphertext for 500).
        let mut bad_v_witness = witness.clone();
        bad_v_witness.value = 501;
        assert!(prove_eddy_ciphertext(&stmt, &bad_v_witness).is_err());

        // Also verify R1CS itself is UNSAT even if caller commits swap_note_comm(501) while ciphertext encrypts 500.
        let mut mismatched_stmt = stmt.clone();
        mismatched_stmt.swap_note_comm = swap_note_commitment(501, &witness.r_note);
        let mut cs_v = Cs::new_prover();
        synthesize_eddy_ciphertext(&mut cs_v, &mismatched_stmt, Some(&bad_v_witness));
        assert!(!cs_v.is_satisfied(), "mismatched v between note comm and ct must be UNSAT");

        // 2. Out-of-range randomness r.
        let mut bad_r = witness.clone();
        bad_r.r[0] = (stmt.params.r_bound as i128) + 1;
        assert!(matches!(
            prove_eddy_ciphertext(&stmt, &bad_r),
            Err(EddyCircuitError::NoiseOutOfRange { .. })
        ));
        // Direct R1CS check with exact out-of-range r_u = 2*r_bound + 1 = 3 (fits in 2 bits, fails slack bound!).
        let mut cs_r = Cs::new_prover();
        let _ = alloc_bounded_u64(&mut cs_r, 3, 2);
        assert!(!cs_r.is_satisfied(), "u = 3 must fail exact bound [0, 2]");

        // 3. Out-of-range e1 and e2.
        let mut bad_e1 = witness.clone();
        bad_e1.e1[0] = -((stmt.params.e1_bound as i128) + 1);
        assert!(matches!(
            prove_eddy_ciphertext(&stmt, &bad_e1),
            Err(EddyCircuitError::NoiseOutOfRange { .. })
        ));

        let mut bad_e2 = witness.clone();
        bad_e2.e2 = (stmt.params.e2_bound as i128) + 1;
        assert!(matches!(
            prove_eddy_ciphertext(&stmt, &bad_e2),
            Err(EddyCircuitError::NoiseOutOfRange { .. })
        ));

        // 4. Direct R1CS check with mutated e2 value against honest ciphertext.
        let mut wrong_e2_w = witness.clone();
        wrong_e2_w.e2 = witness.e2 + 1;
        let mut cs_e2 = Cs::new_prover();
        synthesize_eddy_ciphertext(&mut cs_e2, &stmt, Some(&wrong_e2_w));
        assert!(!cs_e2.is_satisfied(), "mutated e2 must violate c2 mod 2^64 constraint");

        // 5. Honest encryption with exact boundary noise values (-B and +B) satisfies R1CS.
        let d = pk.params.d;
        let b_r = pk.params.r_bound as i128;
        let b_e1 = pk.params.e1_bound as i128;
        let b_e2 = pk.params.e2_bound as i128;
        let edge_r: Vec<i128> = (0..d).map(|i| if i % 2 == 0 { -b_r } else { b_r }).collect();
        let edge_e1: Vec<i128> = (0..d).map(|i| if i % 2 == 0 { b_e1 } else { -b_e1 }).collect();
        let edge_ct = encrypt_with_noise(&pk, 42, &edge_r, &edge_e1, -b_e2).unwrap();
        let edge_r_note = [0x77u8; 32];
        let edge_stmt = EddyCiphertextStatement::new(
            9,
            &pk,
            edge_ct,
            swap_note_commitment(42, &edge_r_note),
            [0x11u8; 32],
        )
        .unwrap();
        let edge_wit = EddyCiphertextWitness {
            value: 42,
            r_note: edge_r_note,
            r: edge_r,
            e1: edge_e1,
            e2: -b_e2,
        };
        let mut cs_edge = Cs::new_prover();
        synthesize_eddy_ciphertext(&mut cs_edge, &edge_stmt, Some(&edge_wit));
        assert!(cs_edge.is_satisfied(), "exact +/-B noise boundary must satisfy R1CS");
    }

    #[test]
    fn eddy_circuit_parameterized_dimension_d8_satisfies_and_aligns() {
        let (stmt, witness, _pk) = build_honest_fixture(0xE304, 8, 21, 1_000_000);
        let mut pcs = Cs::new_prover();
        synthesize_eddy_ciphertext(&mut pcs, &stmt, Some(&witness));
        assert!(pcs.is_satisfied());
        let mut vcs = Cs::new_verifier();
        synthesize_eddy_ciphertext(&mut vcs, &stmt, None);
        assert_eq!(pcs.shape_digest(), vcs.shape_digest());
        eprintln!(
            "eddy_circuit (d=8): n_pub={} n_wit={} constraints={}",
            pcs.n_pub,
            pcs.n_wit,
            pcs.constraints.len()
        );
    }
}
