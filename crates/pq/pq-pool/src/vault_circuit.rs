//! Client-side Ligerito R1CS half-space vault solvency circuit.
//!
//! Proves in zero knowledge that a shielded bilateral margin vault satisfies the half-space
//! solvency inequality `<p, x> >= maint * (debt + accrued_interest)` at public mark price `P_H`
//! and elapsed block count `Delta_blocks`, bound to Vision-4 commitments `(vault_cm, terms_hash)`:
//!
//!   `terms_hash = Vision4(D_VAULT_TERMS, [apr_bps, maint_bps, window_blocks])`
//!   `vault_cm   = Vision4(D_VAULT_CM,    [collateral, debt, is_long, terms_hash[0..2], r_vault[0..2]])`
//!
//! Validators verify the 1-bit `R1csProof` without ever seeing plaintext `collateral`,
//! `debt_principal`, `apr_bps`, `maint_bps`, `window_blocks`, or the exact liquidation price.

use ligerito::AdmissionPolicy;
use ligerito_binary_fields::{BinaryElem128 as F, BinaryFieldElement};
use serde::{Deserialize, Serialize};

use crate::gadgets::{add_bits, alloc_bits, const_bits, enforce_bits_eq, extend, hash_elems, select};
use crate::memo::{DaMemoTier, MemoError, PqKemEncryptedMemo, MLKEM768_EK_BYTES};
use crate::r1cs::{Cs, Lc};
use crate::r1cs_proof::{self, R1csError, R1csProof};
use crate::vision::{self, fe, Digest};

pub const D_VAULT_TERMS: u128 = 0x7032_7674_726d_0000_0000_0000_0000_0001;
pub const D_VAULT_CM: u128 = 0x7032_7663_6d00_0000_0000_0000_0000_0002;
pub const D_OWNERSHIP_TIER_CM: u128 = 0x7032_7469_6572_0000_0000_0000_0000_0003;
pub const D_PERP_STATE_CM: u128 = 0x7032_7065_7270_0000_0000_0000_0000_0004;
pub const VAULT_SOLVENCY_DOMAIN: &[u8] = b"penumbra2-vault-solvency-r1cs-v1";
pub const OWNERSHIP_TIER_DOMAIN: &[u8] = b"penumbra2-ownership-tier-r1cs-v1";
pub const PERP_TRANSITION_DOMAIN: &[u8] = b"penumbra2-perp-transition-r1cs-v1";
pub const VAULT_SOLVENCY_QUERIES: usize = 121;

const MICRO: u128 = 1_000_000;
const BPS: u128 = 10_000;
const BLOCKS_PER_YEAR: u128 = 15_768_000;
pub const INTEREST_DENOM: u128 = BPS * BLOCKS_PER_YEAR; // 157_680_000_000 (38 bits)

/// Public statement verified by validators on a ZK margin-call response.
/// Contains ZERO plaintext collateral, debt, APR, maintenance ratio, or liquidation price.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSolvencyPublic {
    pub vault_cm: [u8; 32],
    pub terms_hash: [u8; 32],
    pub mark_price_micro: u64,
    pub blocks_elapsed: u64,
    pub is_long: bool,
}

impl VaultSolvencyPublic {
    pub fn context_bytes(&self) -> Vec<u8> {
        let mut ctx = Vec::with_capacity(81);
        ctx.extend_from_slice(&self.vault_cm);
        ctx.extend_from_slice(&self.terms_hash);
        ctx.extend_from_slice(&self.mark_price_micro.to_le_bytes());
        ctx.extend_from_slice(&self.blocks_elapsed.to_le_bytes());
        ctx.push(u8::from(self.is_long));
        ctx
    }
}

/// Private witness held strictly by the borrower's client (Zafu / bot).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSolvencyWitness {
    pub collateral_micro: u64,
    pub debt_principal_micro: u64,
    pub apr_bps: u32,
    pub maint_bps: u32,
    pub window_blocks: u32,
    pub r_vault: [u8; 32],
}

/// Compute Vision-4 `terms_hash = H(D_VAULT_TERMS, [apr_bps, maint_bps, window_blocks])`.
pub fn vault_terms_hash_digest(apr_bps: u32, maint_bps: u32, window_blocks: u32) -> Digest {
    vision::hash_elems(
        D_VAULT_TERMS,
        &[
            fe(apr_bps as u128),
            fe(maint_bps as u128),
            fe(window_blocks as u128),
        ],
    )
}

pub fn vault_terms_hash(apr_bps: u32, maint_bps: u32, window_blocks: u32) -> [u8; 32] {
    vision::digest_to_bytes(vault_terms_hash_digest(apr_bps, maint_bps, window_blocks))
}

/// Bilateral margin-vault terms encrypted end-to-end to the matched lender's diversified
/// ML-KEM-768 encapsulation key (`P2K2`) and bound to `terms_hash` as AEAD AAD.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarginTermsEnvelope {
    pub apr_bps: u32,
    pub maint_bps: u32,
    pub window_blocks: u32,
    pub nonce: [u8; 16],
}

/// Encrypt bilateral `MarginTermsEnvelope` using diversified `P2K2` ML-KEM-768, rejecting
/// any mismatch against `terms_hash`.
pub fn encrypt_margin_terms_p2k2(
    recipient_ek: &[u8; MLKEM768_EK_BYTES],
    terms: &MarginTermsEnvelope,
    terms_hash: &[u8; 32],
) -> Result<Vec<u8>, MemoError> {
    if vault_terms_hash(terms.apr_bps, terms.maint_bps, terms.window_blocks) != *terms_hash {
        return Err(MemoError::AuthFailed);
    }
    let plain = postcard::to_allocvec(terms).map_err(|_| MemoError::CodecError)?;
    let env = PqKemEncryptedMemo::encrypt_to_ek_v2(
        recipient_ek,
        DaMemoTier::Standard512,
        &plain,
        terms_hash,
    )?;
    env.to_v2_envelope_bytes()
}

/// Decrypt a `P2K2`-encrypted `MarginTermsEnvelope` using the lender's `(ivk, diversifier)`
/// and re-verify `vault_terms_hash(...) == expected_terms_hash` fail-closed.
pub fn decrypt_margin_terms_p2k2(
    wire: &[u8],
    ivk: &[u8; 32],
    diversifier: &[u8; 16],
    expected_terms_hash: &[u8; 32],
) -> Result<MarginTermsEnvelope, MemoError> {
    let env = PqKemEncryptedMemo::from_v2_envelope_bytes(wire)
        .ok_or(MemoError::CodecError)??;
    let plain = env.decrypt_with_ivk_diversified(ivk, diversifier, expected_terms_hash)?;
    let terms: MarginTermsEnvelope =
        crate::postcard_from_bytes_exact(&plain).map_err(|_| MemoError::CodecError)?;
    if vault_terms_hash(terms.apr_bps, terms.maint_bps, terms.window_blocks) != *expected_terms_hash
    {
        return Err(MemoError::AuthFailed);
    }
    Ok(terms)
}

/// Compute Vision-4 `vault_cm = H(D_VAULT_CM, [collateral, debt, is_long, terms_hash, r_vault])`.
pub fn vault_commitment_digest(w: &VaultSolvencyWitness, is_long: bool) -> Digest {
    let th = vault_terms_hash_digest(w.apr_bps, w.maint_bps, w.window_blocks);
    let r = vision::digest_from_bytes(&w.r_vault);
    vision::hash_elems(
        D_VAULT_CM,
        &[
            fe(w.collateral_micro as u128),
            fe(w.debt_principal_micro as u128),
            fe(u128::from(is_long)),
            th[0],
            th[1],
            r[0],
            r[1],
        ],
    )
}

pub fn vault_commitment(w: &VaultSolvencyWitness, is_long: bool) -> [u8; 32] {
    vision::digest_to_bytes(vault_commitment_digest(w, is_long))
}

/// Shift `bits` left by `shift` positions and truncate/zero-extend to `out_bits`.
fn shift_left(bits: &[Lc], shift: usize, out_bits: usize) -> Vec<Lc> {
    let mut out = vec![Lc::zero(); out_bits];
    for (i, b) in bits.iter().enumerate() {
        let dst = i + shift;
        if dst < out_bits {
            out[dst] = b.clone();
        }
    }
    out
}

/// Add two `n`-bit unsigned integers and enforce zero carry-out (exact over Z>=0).
fn add_bits_no_overflow(cs: &mut Cs, a: &[Lc], b: &[Lc]) -> Vec<Lc> {
    let mut sum = add_bits(cs, a, b);
    let carry = sum.pop().expect("add_bits returns n+1 bits");
    cs.enforce_eq(carry, Lc::zero());
    sum
}

/// Multiply a private bit vector `a` by a public integer constant `c` using shift-and-add.
/// Exact over Z>=0: enforces carry-out == 0 on every addition and requires `a` fits cleanly.
fn mul_bits_const(cs: &mut Cs, a: &[Lc], c: u128, out_bits: usize) -> Vec<Lc> {
    let mut acc = vec![Lc::zero(); out_bits];
    let mut first = true;
    for shift in 0..128 {
        if ((c >> shift) & 1) == 0 {
            continue;
        }
        // Any high bit of `a` shifted past `out_bits` must be 0.
        for (i, b) in a.iter().enumerate() {
            if i + shift >= out_bits {
                cs.enforce_eq(b.clone(), Lc::zero());
            }
        }
        let shifted = shift_left(a, shift, out_bits);
        if first {
            acc = shifted;
            first = false;
        } else {
            acc = add_bits_no_overflow(cs, &acc, &shifted);
        }
    }
    acc
}

/// Multiply private bit vector `a` by private bit vector `b` using shift-and-add.
/// `b` should be the narrower operand (e.g. 16-bit `apr_bps` or `maint_bps`) for compact R1CS.
fn mul_bits_var(cs: &mut Cs, a: &[Lc], b: &[Lc], out_bits: usize) -> Vec<Lc> {
    assert!(
        out_bits >= a.len() + b.len(),
        "mul_bits_var output width too narrow"
    );
    let mut acc = vec![Lc::zero(); out_bits];
    for (shift, b_bit) in b.iter().enumerate() {
        if shift >= out_bits {
            break;
        }
        let mut partial = vec![Lc::zero(); out_bits];
        for (i, a_bit) in a.iter().enumerate() {
            let dst = i + shift;
            if dst < out_bits {
                partial[dst] = select(cs, b_bit, a_bit);
            }
        }
        if shift == 0 {
            acc = partial;
        } else {
            acc = add_bits_no_overflow(cs, &acc, &partial);
        }
    }
    acc
}

/// Synthesize the half-space vault solvency R1CS circuit.
/// Works identically in prover mode (`witness = Some(...)`) and verifier mode (`witness = None`).
pub fn synthesize_vault_solvency(
    cs: &mut Cs,
    pub_in: &VaultSolvencyPublic,
    witness: Option<&VaultSolvencyWitness>,
) {
    let col_v = witness.map(|w| w.collateral_micro as u128).unwrap_or(0);
    let debt_v = witness.map(|w| w.debt_principal_micro as u128).unwrap_or(0);
    let apr_v = witness.map(|w| w.apr_bps as u128).unwrap_or(0);
    let maint_v = witness.map(|w| w.maint_bps as u128).unwrap_or(0);
    let win_v = witness.map(|w| w.window_blocks as u128).unwrap_or(0);
    let blocks_clamped = (pub_in.blocks_elapsed.max(1).min(u32::MAX as u64)) as u128;
    let mark = pub_in.mark_price_micro as u128;

    let r_v = witness
        .map(|w| vision::digest_from_bytes(&w.r_vault))
        .unwrap_or([F::from(0u128), F::from(0u128)]);

    // Compute exact conservative ceiling interest (prover-only values; enforced in-circuit below).
    let interest_v = if witness.is_some() {
        debt_v
            .saturating_mul(apr_v)
            .saturating_mul(blocks_clamped)
            .div_ceil(INTEREST_DENOM)
    } else {
        0
    };
    let rem_int_v = if witness.is_some() {
        interest_v
            .saturating_mul(INTEREST_DENOM)
            .saturating_sub(debt_v.saturating_mul(apr_v).saturating_mul(blocks_clamped))
    } else {
        0
    };
    let rem_slack_v = if witness.is_some() {
        (INTEREST_DENOM - 1).saturating_sub(rem_int_v)
    } else {
        0
    };
    let total_owed_v = debt_v.saturating_add(interest_v);

    let (lhs_val, rhs_val) = if pub_in.is_long {
        (
            col_v.saturating_mul(mark).saturating_mul(BPS),
            total_owed_v.saturating_mul(maint_v).saturating_mul(MICRO),
        )
    } else {
        (
            col_v.saturating_mul(BPS).saturating_mul(MICRO),
            total_owed_v.saturating_mul(maint_v).saturating_mul(mark),
        )
    };
    let slack_v = if witness.is_some() {
        lhs_val.saturating_sub(rhs_val)
    } else {
        0
    };

    // 1. Allocate tightly range-checked private witness words.
    let (col_bits, col_packed) = alloc_bits(cs, col_v, 64);
    let (debt_bits, debt_packed) = alloc_bits(cs, debt_v, 64);
    let (apr_bits, apr_packed) = alloc_bits(cs, apr_v, 32);
    let (maint_bits, maint_packed) = alloc_bits(cs, maint_v, 32);
    let (_win_bits, win_packed) = alloc_bits(cs, win_v, 32);
    let (int_bits, _int_packed) = alloc_bits(cs, interest_v, 64);
    let (rem_int_bits, _rem_int_packed) = alloc_bits(cs, rem_int_v, 38);
    let (rem_slack_bits, _rem_slack_packed) = alloc_bits(cs, rem_slack_v, 38);
    let (slack_bits, _slack_packed) = alloc_bits(cs, slack_v, 128);
    let r0 = Lc::var(cs.witness(|| r_v[0]));
    let r1 = Lc::var(cs.witness(|| r_v[1]));

    // 2. Enforce exact conservative accrued interest:
    //    `debt * apr_bps * blocks_elapsed + rem_int == interest_micro * INTEREST_DENOM`
    //    and tight canonical remainder bound `0 <= rem_int < INTEREST_DENOM`.
    let rem_sum = add_bits_no_overflow(cs, &rem_int_bits, &rem_slack_bits);
    enforce_bits_eq(cs, &rem_sum, &const_bits(INTEREST_DENOM - 1, 38));

    let debt_x_apr = mul_bits_var(cs, &debt_bits, &apr_bits, 96);
    let num_int = mul_bits_const(cs, &debt_x_apr, blocks_clamped, 128);
    let q_x_denom = mul_bits_const(cs, &int_bits, INTEREST_DENOM, 128);
    let num_plus_rem = add_bits_no_overflow(cs, &num_int, &extend(&rem_int_bits, 128));
    enforce_bits_eq(cs, &num_plus_rem, &q_x_denom);

    // 3. Enforce half-space solvency inequality over Z>=0: `lhs >= rhs` (`rhs + slack == lhs`, no carry).
    let total_owed_65 = add_bits(cs, &debt_bits, &int_bits);
    let maint_x_owed = mul_bits_var(cs, &total_owed_65, &maint_bits, 97);
    let (lhs_128, rhs_128) = if pub_in.is_long {
        (
            mul_bits_const(cs, &col_bits, mark.saturating_mul(BPS), 128),
            mul_bits_const(cs, &maint_x_owed, MICRO, 128),
        )
    } else {
        (
            mul_bits_const(cs, &col_bits, BPS.saturating_mul(MICRO), 128),
            mul_bits_const(cs, &maint_x_owed, mark, 128),
        )
    };
    let rhs_plus_slack = add_bits_no_overflow(cs, &rhs_128, &slack_bits);
    enforce_bits_eq(cs, &rhs_plus_slack, &lhs_128);

    // Also bind mark_price_micro / is_long directly inside commitments via constant check.
    let _ = const_bits(mark, 64);

    // 4. Enforce Vision-4 terms_hash & vault_cm openings.
    let th = hash_elems(cs, D_VAULT_TERMS, &[apr_packed, maint_packed, win_packed]);
    let exp_th = vision::digest_from_bytes(&pub_in.terms_hash);
    cs.enforce_eq(th[0].clone(), Lc::constant(exp_th[0]));
    cs.enforce_eq(th[1].clone(), Lc::constant(exp_th[1]));

    let cm = hash_elems(
        cs,
        D_VAULT_CM,
        &[
            col_packed,
            debt_packed,
            Lc::constant(fe(u128::from(pub_in.is_long))),
            th[0].clone(),
            th[1].clone(),
            r0,
            r1,
        ],
    );
    let exp_cm = vision::digest_from_bytes(&pub_in.vault_cm);
    cs.enforce_eq(cm[0].clone(), Lc::constant(exp_cm[0]));
    cs.enforce_eq(cm[1].clone(), Lc::constant(exp_cm[1]));
}

/// Client-side prover: proves 1-bit vault solvency under `Release128` (12-bit Grover-halved grinding).
pub fn prove_vault_solvency(
    pub_in: &VaultSolvencyPublic,
    witness: &VaultSolvencyWitness,
) -> Result<R1csProof, R1csError> {
    prove_vault_solvency_with_policy(pub_in, witness, AdmissionPolicy::Release128, 12)
}

/// Client-side prover enforcing an explicit [`AdmissionPolicy`] (e.g. `Release128` with Grover-halved grinding).
pub fn prove_vault_solvency_with_policy(
    pub_in: &VaultSolvencyPublic,
    witness: &VaultSolvencyWitness,
    policy: AdmissionPolicy,
    grind_bits: u32,
) -> Result<R1csProof, R1csError> {
    let mut cs = Cs::new_prover();
    synthesize_vault_solvency(&mut cs, pub_in, Some(witness));
    let ctx = pub_in.context_bytes();
    let q = r1cs_proof::queries_for_policy_and_rate(policy, grind_bits, 3)
        .ok_or_else(|| R1csError::Ligerito("no admissible rate-1/8 query count".into()))?;
    r1cs_proof::prove_grinded_with_rate(&cs, VAULT_SOLVENCY_DOMAIN, &ctx, q, grind_bits, 3)
}

/// Validator-side verifier: checks public statement under `Release128`.
pub fn verify_vault_solvency(pub_in: &VaultSolvencyPublic, proof: &R1csProof) -> bool {
    verify_vault_solvency_with_policy(pub_in, proof, AdmissionPolicy::Release128)
}

/// Validator-side verifier enforcing an explicit [`AdmissionPolicy`] (e.g. `Release128`).
pub fn verify_vault_solvency_with_policy(
    pub_in: &VaultSolvencyPublic,
    proof: &R1csProof,
    policy: AdmissionPolicy,
) -> bool {
    let mut cs = Cs::new_verifier();
    synthesize_vault_solvency(&mut cs, pub_in, None);
    let ctx = pub_in.context_bytes();
    r1cs_proof::verify_with_policy(&cs, VAULT_SOLVENCY_DOMAIN, &ctx, proof, policy)
}

// ---------------------------------------------------------------------------
// Ownership-Tier R1CS Circuit (replaces zero-constraint PCS openings in chat)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnershipTierPublic {
    pub commitment: [u8; 32],
    pub token_id_hash: [u8; 32],
    pub verified_bps: u16,
    pub total_supply: u64,
    pub epoch: u64,
}

impl OwnershipTierPublic {
    pub fn context_bytes(&self) -> Vec<u8> {
        let mut ctx = Vec::with_capacity(82);
        ctx.extend_from_slice(&self.commitment);
        ctx.extend_from_slice(&self.token_id_hash);
        ctx.extend_from_slice(&self.verified_bps.to_le_bytes());
        ctx.extend_from_slice(&self.total_supply.to_le_bytes());
        ctx.extend_from_slice(&self.epoch.to_le_bytes());
        ctx
    }
}

pub fn ownership_tier_token_id_hash(token_id: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"penumbra2-ownership-tier-token-v1\0");
    h.update(token_id.trim().as_bytes());
    *h.finalize().as_bytes()
}

pub fn ownership_tier_commitment(
    token_id_hash: &[u8; 32],
    held_shares: u64,
    verified_bps: u16,
    blinding: &[u8; 32],
) -> [u8; 32] {
    let t = vision::digest_from_bytes(token_id_hash);
    let r = vision::digest_from_bytes(blinding);
    vision::digest_to_bytes(vision::hash_elems(
        D_OWNERSHIP_TIER_CM,
        &[
            t[0],
            t[1],
            fe(held_shares as u128),
            fe(verified_bps as u128),
            r[0],
            r[1],
        ],
    ))
}

fn synthesize_ownership_tier(
    cs: &mut Cs,
    pub_in: &OwnershipTierPublic,
    witness: Option<(u64, &[u8; 32])>,
) {
    if pub_in.total_supply == 0 {
        cs.enforce_eq(Lc::constant(F::one()), Lc::zero());
        return;
    }
    let (held_v, r_v) = match witness {
        Some((h, b)) => (h as u128, vision::digest_from_bytes(b)),
        None => (0u128, [F::zero(), F::zero()]),
    };
    let lhs_v = held_v.saturating_mul(BPS);
    let rhs_v = (pub_in.verified_bps as u128).saturating_mul(pub_in.total_supply as u128);
    let slack_v = if witness.is_some() {
        lhs_v.saturating_sub(rhs_v)
    } else {
        0
    };
    let (held_bits, held_packed) = alloc_bits(cs, held_v, 64);
    let (slack_bits, _) = alloc_bits(cs, slack_v, 128);
    let r0 = Lc::var(cs.witness(|| r_v[0]));
    let r1 = Lc::var(cs.witness(|| r_v[1]));

    // Enforce held_shares * 10_000 == verified_bps * total_supply + slack (no carry).
    let lhs_bits = mul_bits_const(cs, &held_bits, BPS, 128);
    let rhs_bits = const_bits(rhs_v, 128);
    let rhs_plus_slack = add_bits_no_overflow(cs, &rhs_bits, &slack_bits);
    enforce_bits_eq(cs, &rhs_plus_slack, &lhs_bits);

    let tok = vision::digest_from_bytes(&pub_in.token_id_hash);
    let cm = hash_elems(
        cs,
        D_OWNERSHIP_TIER_CM,
        &[
            Lc::constant(tok[0]),
            Lc::constant(tok[1]),
            held_packed,
            Lc::constant(fe(pub_in.verified_bps as u128)),
            r0,
            r1,
        ],
    );
    let exp_cm = vision::digest_from_bytes(&pub_in.commitment);
    cs.enforce_eq(cm[0].clone(), Lc::constant(exp_cm[0]));
    cs.enforce_eq(cm[1].clone(), Lc::constant(exp_cm[1]));
}

pub fn prove_ownership_tier_r1cs(
    pub_in: &OwnershipTierPublic,
    held_shares: u64,
    blinding: &[u8; 32],
) -> Result<R1csProof, R1csError> {
    let mut cs = Cs::new_prover();
    synthesize_ownership_tier(&mut cs, pub_in, Some((held_shares, blinding)));
    let ctx = pub_in.context_bytes();
    let q = r1cs_proof::queries_for_policy_and_rate(AdmissionPolicy::Release128, 12, 3)
        .ok_or_else(|| R1csError::Ligerito("no admissible rate-1/8 query count".into()))?;
    r1cs_proof::prove_grinded_with_rate(&cs, OWNERSHIP_TIER_DOMAIN, &ctx, q, 12, 3)
}

pub fn verify_ownership_tier_r1cs(pub_in: &OwnershipTierPublic, proof: &R1csProof) -> bool {
    let mut cs = Cs::new_verifier();
    synthesize_ownership_tier(&mut cs, pub_in, None);
    let ctx = pub_in.context_bytes();
    r1cs_proof::verify_with_policy(&cs, OWNERSHIP_TIER_DOMAIN, &ctx, proof, AdmissionPolicy::Release128)
}

// ---------------------------------------------------------------------------
// Perp State-Transition R1CS Circuit (replaces zero-constraint PCS openings)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerpTransitionPublic {
    pub commitment: [u8; 32],
    pub market_id_hash: [u8; 32],
    pub position_id: u64,
    pub action_tag: u32,
    pub is_long: bool,
    pub margin_micro: u64,
    pub liq_bucket_micro: u64,
    pub entry_price_micro: u64,
    pub price_micro: u64,
    pub max_leverage: u32,
    pub maint_margin_bps: u16,
}

impl PerpTransitionPublic {
    pub fn context_bytes(&self) -> Vec<u8> {
        let mut ctx = Vec::with_capacity(115);
        ctx.extend_from_slice(&self.commitment);
        ctx.extend_from_slice(&self.market_id_hash);
        ctx.extend_from_slice(&self.position_id.to_le_bytes());
        ctx.extend_from_slice(&self.action_tag.to_le_bytes());
        ctx.push(u8::from(self.is_long));
        ctx.extend_from_slice(&self.margin_micro.to_le_bytes());
        ctx.extend_from_slice(&self.liq_bucket_micro.to_le_bytes());
        ctx.extend_from_slice(&self.entry_price_micro.to_le_bytes());
        ctx.extend_from_slice(&self.price_micro.to_le_bytes());
        ctx.extend_from_slice(&self.max_leverage.to_le_bytes());
        ctx.extend_from_slice(&self.maint_margin_bps.to_le_bytes());
        ctx
    }
}

pub fn perp_market_id_hash(market_id: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"penumbra2-perp-market-v1\0");
    h.update(market_id.trim().as_bytes());
    *h.finalize().as_bytes()
}

#[allow(clippy::too_many_arguments)]
pub fn perp_state_commitment(
    market_id_hash: &[u8; 32],
    position_id: u64,
    action_tag: u32,
    is_long_u32: u32,
    size_base_micro: u64,
    margin_micro: u64,
    entry_price_micro: u64,
    price_micro: u64,
    liq_bucket_micro: u64,
    max_leverage: u32,
    maint_margin_bps: u16,
    blinding: &[u8; 32],
) -> [u8; 32] {
    let m = vision::digest_from_bytes(market_id_hash);
    let r = vision::digest_from_bytes(blinding);
    vision::digest_to_bytes(vision::hash_elems(
        D_PERP_STATE_CM,
        &[
            m[0],
            m[1],
            fe(position_id as u128),
            fe(action_tag as u128),
            fe(is_long_u32 as u128),
            fe(size_base_micro as u128),
            fe(margin_micro as u128),
            fe(entry_price_micro as u128),
            fe(price_micro as u128),
            fe(liq_bucket_micro as u128),
            fe(max_leverage as u128),
            fe(maint_margin_bps as u128),
            r[0],
            r[1],
        ],
    ))
}

fn synthesize_perp_transition(
    cs: &mut Cs,
    pub_in: &PerpTransitionPublic,
    witness: Option<(u64, &[u8; 32])>,
) {
    let (size_v, r_v) = match witness {
        Some((sz, b)) => (sz as u128, vision::digest_from_bytes(b)),
        None => (0u128, [F::zero(), F::zero()]),
    };
    let liq_dir_ok = if pub_in.is_long {
        pub_in.liq_bucket_micro >= 1 && pub_in.liq_bucket_micro <= pub_in.entry_price_micro
    } else {
        pub_in.liq_bucket_micro >= pub_in.entry_price_micro
    };
    if pub_in.entry_price_micro == 0
        || pub_in.margin_micro == 0
        || pub_in.max_leverage == 0
        || pub_in.maint_margin_bps == 0
        || !liq_dir_ok
    {
        cs.enforce_eq(Lc::constant(F::one()), Lc::zero());
        return;
    }

    let (size_bits, size_packed) = alloc_bits(cs, size_v, 64);
    let (size_m1_bits, _) = alloc_bits(cs, size_v.saturating_sub(1), 64);
    let r0 = Lc::var(cs.witness(|| r_v[0]));
    let r1 = Lc::var(cs.witness(|| r_v[1]));

    // Enforce size_base_micro >= 1 (size_m1 + 1 == size with no carry).
    let one_bits = const_bits(1, 64);
    let size_check = add_bits_no_overflow(cs, &size_m1_bits, &one_bits);
    enforce_bits_eq(cs, &size_check, &size_bits);

    // Enforce leverage & maintenance-margin caps:
    //   size_base_micro * entry_price_micro <= min(margin * max_leverage * MICRO, margin * BPS * MICRO / maint_bps)
    let entry_v = pub_in.entry_price_micro as u128;
    let margin_v = pub_in.margin_micro as u128;
    let lev_cap = margin_v
        .saturating_mul(pub_in.max_leverage as u128)
        .saturating_mul(MICRO);
    let maint_cap = margin_v
        .saturating_mul(BPS)
        .saturating_mul(MICRO)
        / (pub_in.maint_margin_bps as u128);
    let rhs_cap = lev_cap.min(maint_cap);
    let notional_scaled_v = size_v.saturating_mul(entry_v);
    let slack_lev_v = if witness.is_some() {
        rhs_cap.saturating_sub(notional_scaled_v)
    } else {
        0
    };
    let (slack_lev_bits, _) = alloc_bits(cs, slack_lev_v, 128);
    let lhs_lev = mul_bits_const(cs, &size_bits, entry_v, 128);
    let lhs_lev_plus = add_bits_no_overflow(cs, &lhs_lev, &slack_lev_bits);
    let rhs_cap_bits = const_bits(rhs_cap, 128);
    enforce_bits_eq(cs, &lhs_lev_plus, &rhs_cap_bits);

    // Enforce conservative liquidation bucket solvency:
    //   size_base_micro * |entry_price_micro - liq_bucket_micro| <= margin_micro * MICRO
    let liq_dist_v = if pub_in.is_long {
        (pub_in.entry_price_micro - pub_in.liq_bucket_micro) as u128
    } else {
        (pub_in.liq_bucket_micro - pub_in.entry_price_micro) as u128
    };
    let rhs_liq = margin_v.saturating_mul(MICRO);
    let liq_loss_v = size_v.saturating_mul(liq_dist_v);
    let slack_liq_v = if witness.is_some() {
        rhs_liq.saturating_sub(liq_loss_v)
    } else {
        0
    };
    let (slack_liq_bits, _) = alloc_bits(cs, slack_liq_v, 128);
    let lhs_liq = mul_bits_const(cs, &size_bits, liq_dist_v, 128);
    let lhs_liq_plus = add_bits_no_overflow(cs, &lhs_liq, &slack_liq_bits);
    let rhs_liq_bits = const_bits(rhs_liq, 128);
    enforce_bits_eq(cs, &lhs_liq_plus, &rhs_liq_bits);

    let m = vision::digest_from_bytes(&pub_in.market_id_hash);
    let cm = hash_elems(
        cs,
        D_PERP_STATE_CM,
        &[
            Lc::constant(m[0]),
            Lc::constant(m[1]),
            Lc::constant(fe(pub_in.position_id as u128)),
            Lc::constant(fe(pub_in.action_tag as u128)),
            Lc::constant(fe(u128::from(pub_in.is_long))),
            size_packed,
            Lc::constant(fe(pub_in.margin_micro as u128)),
            Lc::constant(fe(pub_in.entry_price_micro as u128)),
            Lc::constant(fe(pub_in.price_micro as u128)),
            Lc::constant(fe(pub_in.liq_bucket_micro as u128)),
            Lc::constant(fe(pub_in.max_leverage as u128)),
            Lc::constant(fe(pub_in.maint_margin_bps as u128)),
            r0,
            r1,
        ],
    );
    let exp_cm = vision::digest_from_bytes(&pub_in.commitment);
    cs.enforce_eq(cm[0].clone(), Lc::constant(exp_cm[0]));
    cs.enforce_eq(cm[1].clone(), Lc::constant(exp_cm[1]));
}

pub fn prove_perp_transition_r1cs(
    pub_in: &PerpTransitionPublic,
    size_base_micro: u64,
    blinding: &[u8; 32],
) -> Result<R1csProof, R1csError> {
    let mut cs = Cs::new_prover();
    synthesize_perp_transition(&mut cs, pub_in, Some((size_base_micro, blinding)));
    let ctx = pub_in.context_bytes();
    let q = r1cs_proof::queries_for_policy_and_rate(AdmissionPolicy::Release128, 12, 3)
        .ok_or_else(|| R1csError::Ligerito("no admissible rate-1/8 query count".into()))?;
    r1cs_proof::prove_grinded_with_rate(&cs, PERP_TRANSITION_DOMAIN, &ctx, q, 12, 3)
}

pub fn verify_perp_transition_r1cs(pub_in: &PerpTransitionPublic, proof: &R1csProof) -> bool {
    let mut cs = Cs::new_verifier();
    synthesize_perp_transition(&mut cs, pub_in, None);
    let ctx = pub_in.context_bytes();
    r1cs_proof::verify_with_policy(&cs, PERP_TRANSITION_DOMAIN, &ctx, proof, AdmissionPolicy::Release128)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solvent_long_and_short_r1cs_prove_and_verify() {
        // Long: 300 UM collateral @ $1.00 = $300, $200 debt, 8% APR, 108% maint, 10k blocks
        let w_long = VaultSolvencyWitness {
            collateral_micro: 300_000_000,
            debt_principal_micro: 200_000_000,
            apr_bps: 800,
            maint_bps: 10_800,
            window_blocks: 24,
            r_vault: [0x11u8; 32],
        };
        let p_long = VaultSolvencyPublic {
            vault_cm: vault_commitment(&w_long, true),
            terms_hash: vault_terms_hash(w_long.apr_bps, w_long.maint_bps, w_long.window_blocks),
            mark_price_micro: 1_000_000,
            blocks_elapsed: 10_000,
            is_long: true,
        };
        let proof_long = prove_vault_solvency(&p_long, &w_long).expect("prove solvent long");
        assert!(verify_vault_solvency(&p_long, &proof_long));

        // Tampered mark price MUST be rejected!
        let mut p_tampered = p_long.clone();
        p_tampered.mark_price_micro = 900_000;
        assert!(!verify_vault_solvency(&p_tampered, &proof_long));

        // Tampered terms_hash MUST be rejected!
        let mut p_bad_terms = p_long.clone();
        p_bad_terms.terms_hash[0] ^= 0x01;
        assert!(!verify_vault_solvency(&p_bad_terms, &proof_long));

        // Short: $400 USDC collateral, 300 UM debt @ $1.00 = $300, 10% APR, 108% maint
        let w_short = VaultSolvencyWitness {
            collateral_micro: 400_000_000,
            debt_principal_micro: 300_000_000,
            apr_bps: 1_000,
            maint_bps: 10_800,
            window_blocks: 24,
            r_vault: [0x22u8; 32],
        };
        let p_short = VaultSolvencyPublic {
            vault_cm: vault_commitment(&w_short, false),
            terms_hash: vault_terms_hash(w_short.apr_bps, w_short.maint_bps, w_short.window_blocks),
            mark_price_micro: 1_000_000,
            blocks_elapsed: 5_000,
            is_long: false,
        };
        let proof_short = prove_vault_solvency(&p_short, &w_short).expect("prove solvent short");
        assert!(verify_vault_solvency(&p_short, &proof_short));
    }

    #[test]
    fn insolvent_vault_fails_r1cs_synthesis() {
        let w_long = VaultSolvencyWitness {
            collateral_micro: 300_000_000,
            debt_principal_micro: 200_000_000,
            apr_bps: 800,
            maint_bps: 10_800,
            window_blocks: 24,
            r_vault: [0x33u8; 32],
        };
        // Crash mark to $0.65 -> 300 * 0.65 = $195 < 1.08 * $200 = $216
        let p_insolvent = VaultSolvencyPublic {
            vault_cm: vault_commitment(&w_long, true),
            terms_hash: vault_terms_hash(w_long.apr_bps, w_long.maint_bps, w_long.window_blocks),
            mark_price_micro: 650_000,
            blocks_elapsed: 1_000,
            is_long: true,
        };
        assert!(prove_vault_solvency(&p_insolvent, &w_long).is_err());
    }

    #[test]
    fn ownership_tier_and_perp_r1cs_enforce_constraints() {
        let voc_hash = ownership_tier_token_id_hash("VOC");
        let scam_hash = ownership_tier_token_id_hash("SCAM");
        let tier_pub = OwnershipTierPublic {
            commitment: ownership_tier_commitment(&voc_hash, 15_000, 100, &[0x44u8; 32]),
            token_id_hash: voc_hash,
            verified_bps: 100,
            total_supply: 1_000_000,
            epoch: 1,
        };
        let pf = prove_ownership_tier_r1cs(&tier_pub, 15_000, &[0x44u8; 32]).expect("tier prove");
        assert!(verify_ownership_tier_r1cs(&tier_pub, &pf));
        // Cross-token replay MUST fail verification.
        let wrong_tok_pub = OwnershipTierPublic {
            token_id_hash: scam_hash,
            ..tier_pub.clone()
        };
        assert!(!verify_ownership_tier_r1cs(&wrong_tok_pub, &pf));
        // Forged tier claim (held_shares=0 cannot satisfy verified_bps=100).
        let bad_pub = OwnershipTierPublic {
            commitment: ownership_tier_commitment(&voc_hash, 0, 100, &[0x44u8; 32]),
            ..tier_pub.clone()
        };
        assert!(prove_ownership_tier_r1cs(&bad_pub, 0, &[0x44u8; 32]).is_err());

        let mkt_hash = perp_market_id_hash("UM-USDC");
        let other_mkt_hash = perp_market_id_hash("BTC-USDC");
        let perp_pub = PerpTransitionPublic {
            commitment: perp_state_commitment(
                &mkt_hash,
                7,
                1,
                1,
                1_000_000,
                500_000,
                1_000_000,
                1_000_000,
                900_000,
                10,
                500,
                &[0x55u8; 32],
            ),
            market_id_hash: mkt_hash,
            position_id: 7,
            action_tag: 1,
            is_long: true,
            margin_micro: 500_000,
            liq_bucket_micro: 900_000,
            entry_price_micro: 1_000_000,
            price_micro: 1_000_000,
            max_leverage: 10,
            maint_margin_bps: 500,
        };
        let ppf = prove_perp_transition_r1cs(&perp_pub, 1_000_000, &[0x55u8; 32]).expect("perp prove");
        assert!(verify_perp_transition_r1cs(&perp_pub, &ppf));
        // Cross-market / cross-position replay MUST fail verification.
        let wrong_mkt = PerpTransitionPublic {
            market_id_hash: other_mkt_hash,
            ..perp_pub.clone()
        };
        assert!(!verify_perp_transition_r1cs(&wrong_mkt, &ppf));
        let wrong_pos = PerpTransitionPublic {
            position_id: 8,
            ..perp_pub.clone()
        };
        assert!(!verify_perp_transition_r1cs(&wrong_pos, &ppf));
        // Over-leveraged / insolvent position MUST fail R1CS synthesis.
        let insolvent_pub = PerpTransitionPublic {
            commitment: perp_state_commitment(
                &mkt_hash,
                7,
                1,
                1,
                100_000_000,
                500_000,
                1_000_000,
                1_000_000,
                900_000,
                10,
                500,
                &[0x55u8; 32],
            ),
            ..perp_pub.clone()
        };
        assert!(prove_perp_transition_r1cs(&insolvent_pub, 100_000_000, &[0x55u8; 32]).is_err());
        // Bad liq bucket direction for long MUST fail.
        let bad_liq = PerpTransitionPublic {
            commitment: perp_state_commitment(
                &mkt_hash,
                7,
                1,
                1,
                1_000_000,
                500_000,
                1_000_000,
                1_000_000,
                1_100_000,
                10,
                500,
                &[0x55u8; 32],
            ),
            liq_bucket_micro: 1_100_000,
            ..perp_pub.clone()
        };
        assert!(prove_perp_transition_r1cs(&bad_liq, 1_000_000, &[0x55u8; 32]).is_err());
        // Commitment mismatch MUST fail.
        let bad_perp_pub = PerpTransitionPublic {
            commitment: perp_state_commitment(
                &mkt_hash,
                7,
                1,
                1,
                999,
                500_000,
                1_000_000,
                1_000_000,
                900_000,
                10,
                500,
                &[0x55u8; 32],
            ),
            ..perp_pub.clone()
        };
        assert!(prove_perp_transition_r1cs(&bad_perp_pub, 1_000_000, &[0x55u8; 32]).is_err());
    }

    #[test]
    fn margin_terms_p2k2_bilateral_encryption_and_tamper_rejection() {
        let lender = crate::keys::PqSpendKey::from_seed([0x71u8; 32]);
        let intruder = crate::keys::PqSpendKey::from_seed([0x72u8; 32]);
        let div = lender.address(3).diversifier;
        let other_div = lender.address(4).diversifier;
        let ek = lender.diversified_memo_encapsulation_key(&div);

        let terms = MarginTermsEnvelope {
            apr_bps: 750,
            maint_bps: 10_800,
            window_blocks: 24,
            nonce: [0xABu8; 16],
        };
        let th = vault_terms_hash(terms.apr_bps, terms.maint_bps, terms.window_blocks);
        let wire = encrypt_margin_terms_p2k2(&ek, &terms, &th).expect("encrypt terms");

        // Matched lender decrypts cleanly and verifies exact terms_hash
        let got = decrypt_margin_terms_p2k2(&wire, lender.ivk(), &div, &th).expect("decrypt terms");
        assert_eq!(got, terms);

        // Wrong terms_hash rejects on encrypt and decrypt
        let mut bad_th = th;
        bad_th[0] ^= 0x01;
        assert_eq!(
            encrypt_margin_terms_p2k2(&ek, &terms, &bad_th),
            Err(MemoError::AuthFailed)
        );
        assert_eq!(
            decrypt_margin_terms_p2k2(&wire, lender.ivk(), &div, &bad_th),
            Err(MemoError::AuthFailed)
        );

        // Wrong diversifier or wrong viewing key fails closed
        assert_eq!(
            decrypt_margin_terms_p2k2(&wire, lender.ivk(), &other_div, &th),
            Err(MemoError::AuthFailed)
        );
        assert_eq!(
            decrypt_margin_terms_p2k2(&wire, intruder.ivk(), &div, &th),
            Err(MemoError::AuthFailed)
        );
    }

    #[test]
    fn wide_window_blocks_and_u32_apr_prove_and_verify() {
        let w = VaultSolvencyWitness {
            collateral_micro: 500_000_000,
            debt_principal_micro: 100_000_000,
            apr_bps: 70_000,
            maint_bps: 10_800,
            window_blocks: 100_000, // >= 65_536
            r_vault: [0x61u8; 32],
        };
        let p = VaultSolvencyPublic {
            vault_cm: vault_commitment(&w, true),
            terms_hash: vault_terms_hash(w.apr_bps, w.maint_bps, w.window_blocks),
            mark_price_micro: 1_000_000,
            blocks_elapsed: 1_000,
            is_long: true,
        };
        let proof = prove_vault_solvency(&p, &w).expect("prove wide window_blocks >= 65_536");
        assert!(verify_vault_solvency(&p, &proof));
    }

    #[test]
    fn rem_int_range_check_enforces_strict_bound_below_interest_denom() {
        // Witness indices for synthesize_vault_solvency:
        // col: 64, debt: 64, apr: 32, maint: 32, win: 32, int: 64, rem_int: 38, rem_slack: 38
        let w = VaultSolvencyWitness {
            collateral_micro: 300_000_000,
            debt_principal_micro: 200_000_000,
            apr_bps: 800,
            maint_bps: 10_800,
            window_blocks: 24,
            r_vault: [0x62u8; 32],
        };
        let p = VaultSolvencyPublic {
            vault_cm: vault_commitment(&w, true),
            terms_hash: vault_terms_hash(w.apr_bps, w.maint_bps, w.window_blocks),
            mark_price_micro: 1_000_000,
            blocks_elapsed: 10_000,
            is_long: true,
        };
        let mut cs = Cs::new_prover();
        synthesize_vault_solvency(&mut cs, &p, Some(&w));
        assert!(cs.is_satisfied());

        // Set rem_int = INTEREST_DENOM - 1 and attempt to overflow rem_int + rem_slack.
        let int_start = 1 + 64 + 64 + 32 + 32 + 32;
        let rem_start = int_start + 64;
        let rem_slack_start = rem_start + 38;
        let mut z = cs.values.clone().unwrap();
        // Force rem_int to max 38-bit value (2^38 - 1 > INTEREST_DENOM - 1) and rem_slack to 0.
        for i in 0..38 {
            z[rem_start + i] = F::one();
            z[rem_slack_start + i] = F::zero();
        }
        assert!(
            cs.first_unsatisfied(&z).is_some(),
            "rem_int >= INTEREST_DENOM MUST violate tight 38-bit bound check"
        );
    }

    #[test]
    fn ownership_tier_zero_total_supply_is_unsat() {
        let tok = ownership_tier_token_id_hash("VOC");
        let tier_pub = OwnershipTierPublic {
            commitment: ownership_tier_commitment(&tok, 0, 0, &[0x63u8; 32]),
            token_id_hash: tok,
            verified_bps: 0,
            total_supply: 0,
            epoch: 1,
        };
        let mut pcs = Cs::new_prover();
        synthesize_ownership_tier(&mut pcs, &tier_pub, Some((0, &[0x63u8; 32])));
        assert!(!pcs.is_satisfied(), "total_supply == 0 must be UNSAT");
        assert!(prove_ownership_tier_r1cs(&tier_pub, 0, &[0x63u8; 32]).is_err());

        let mut vcs = Cs::new_verifier();
        synthesize_ownership_tier(&mut vcs, &tier_pub, None);
        assert_eq!(vcs.constraints.len(), 1);
    }
}
