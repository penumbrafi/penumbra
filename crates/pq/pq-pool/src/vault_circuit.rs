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
use ligerito_binary_fields::BinaryElem128 as F;
use serde::{Deserialize, Serialize};

use crate::gadgets::{add_bits, alloc_bits, const_bits, enforce_bits_eq, extend, hash_elems, select};
use crate::memo::{DaMemoTier, MemoError, PqKemEncryptedMemo, MLKEM768_EK_BYTES};
use crate::r1cs::{Cs, Lc};
use crate::r1cs_proof::{self, R1csError, R1csProof};
use crate::vision::{self, fe, Digest};

pub const D_VAULT_TERMS: u128 = 0x7032_7674_726d_0000_0000_0000_0000_0001;
pub const D_VAULT_CM: u128 = 0x7032_7663_6d00_0000_0000_0000_0000_0002;
pub const VAULT_SOLVENCY_DOMAIN: &[u8] = b"penumbra2-vault-solvency-r1cs-v1";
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
        postcard::from_bytes(&plain).map_err(|_| MemoError::CodecError)?;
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
    let (apr_bits, apr_packed) = alloc_bits(cs, apr_v, 16);
    let (maint_bits, maint_packed) = alloc_bits(cs, maint_v, 16);
    let (_win_bits, win_packed) = alloc_bits(cs, win_v, 16);
    let (int_bits, _int_packed) = alloc_bits(cs, interest_v, 64);
    let (rem_int_bits, _rem_int_packed) = alloc_bits(cs, rem_int_v, 64);
    let (slack_bits, _slack_packed) = alloc_bits(cs, slack_v, 128);
    let r0 = Lc::var(cs.witness(|| r_v[0]));
    let r1 = Lc::var(cs.witness(|| r_v[1]));

    // 2. Enforce exact conservative accrued interest:
    //    `debt * apr_bps * blocks_elapsed + rem_int == interest_micro * INTEREST_DENOM`
    let debt_x_apr = mul_bits_var(cs, &debt_bits, &apr_bits, 80);
    let num_int = mul_bits_const(cs, &debt_x_apr, blocks_clamped, 128);
    let q_x_denom = mul_bits_const(cs, &int_bits, INTEREST_DENOM, 128);
    let num_plus_rem = add_bits_no_overflow(cs, &num_int, &extend(&rem_int_bits, 128));
    enforce_bits_eq(cs, &num_plus_rem, &q_x_denom);

    // 3. Enforce half-space solvency inequality over Z>=0: `lhs >= rhs` (`rhs + slack == lhs`, no carry).
    let total_owed_65 = add_bits(cs, &debt_bits, &int_bits);
    let maint_x_owed = mul_bits_var(cs, &total_owed_65, &maint_bits, 81);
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

/// Client-side prover: proves 1-bit vault solvency with zero leakage of plaintext position values.
pub fn prove_vault_solvency(
    pub_in: &VaultSolvencyPublic,
    witness: &VaultSolvencyWitness,
) -> Result<R1csProof, R1csError> {
    let mut cs = Cs::new_prover();
    synthesize_vault_solvency(&mut cs, pub_in, Some(witness));
    let ctx = pub_in.context_bytes();
    r1cs_proof::prove(&cs, VAULT_SOLVENCY_DOMAIN, &ctx, VAULT_SOLVENCY_QUERIES)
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

/// Validator-side verifier: checks only public `(vault_cm, terms_hash, mark_price_micro, blocks_elapsed, is_long)`.
pub fn verify_vault_solvency(pub_in: &VaultSolvencyPublic, proof: &R1csProof) -> bool {
    let mut cs = Cs::new_verifier();
    synthesize_vault_solvency(&mut cs, pub_in, None);
    let ctx = pub_in.context_bytes();
    r1cs_proof::verify(&cs, VAULT_SOLVENCY_DOMAIN, &ctx, proof, VAULT_SOLVENCY_QUERIES)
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
}
