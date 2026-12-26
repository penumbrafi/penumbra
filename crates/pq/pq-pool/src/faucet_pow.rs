//! Ligerito Proof-of-Work faucet puzzle and verifier for `faucet.penumbra.fi`.
//!
//! Each round derives a deterministic `2^log_size` polynomial over `GF(2^32)` from
//! `BLAKE3("penumbra-faucet-ligerito-pow-v1", seed || recipient || round_index)` and
//! binds 8 pseudo-random point evaluations directly into a grinded Ligerito PCS
//! opening proof (`prove_grinded_with_post_commit_linear_claims`).
//!
//! Verification runs in O(1) memory & sub-millisecond CPU using `blake3::OutputReader::set_position`
//! to sample only the 8 checked polynomial elements without allocating the full polynomial.

use ligerito::{
    prove_grinded_with_post_commit_linear_claims, prover_config_narrow_r8, verifier_config_narrow_r8,
    verify_grinded_with_post_commit_linear_claims, AdmissionPolicy, FiatShamir,
    GrindedLigeritoProof, LinearClaim, Transcript, MAX_GRIND_BITS,
};
use ligerito_binary_fields::{BinaryElem128, BinaryElem32, BinaryFieldElement};

/// Default polynomial log size (`2^18 = 262,144` `GF(2^32)` elements, 1 MB).
pub const DEFAULT_POW_LOG_SIZE: u32 = 18;

/// Default per-phase Fiat-Shamir grinding bits.
pub const DEFAULT_POW_GRIND_BITS: u32 = 19;

/// Number of post-commit deterministic point evaluations checked per Ligerito PoW proof.
pub const POW_CHECK_POINTS: usize = 32;

/// Upper bound on serialized proof bytes accepted by the faucet verifier.
pub const MAX_POW_PROOF_BYTES: usize = 256 * 1024;

/// Number of Ligerito queries for the standard 100-bit security profile at `grind_bits`.
pub fn default_pow_num_queries(grind_bits: u32) -> usize {
    crate::tx::SecurityProfile::Classical100.num_queries_with_grind(grind_bits)
}

/// Domain-separated 32-byte binding digest tying a proof to `(seed, recipient, round_index)`.
pub fn pow_binding(seed: &[u8; 32], recipient: &str, round_index: u64) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"penumbra-faucet-ligerito-pow-v1");
    h.update(seed);
    h.update(recipient.as_bytes());
    h.update(&round_index.to_le_bytes());
    *h.finalize().as_bytes()
}

fn post_commit_check_indices(
    fs: &mut FiatShamir,
    n_elems: usize,
) -> [usize; POW_CHECK_POINTS] {
    debug_assert!(n_elems >= POW_CHECK_POINTS);
    let mut out = [0usize; POW_CHECK_POINTS];
    for i in 0..POW_CHECK_POINTS {
        let mut idx = (fs.get_challenge::<BinaryElem128>().poly().value() as usize) % n_elems;
        while out[..i].contains(&idx) {
            idx = (idx + 1) % n_elems;
        }
        out[i] = idx;
    }
    out
}

fn expand_poly(binding: &[u8; 32], n_elems: usize) -> Vec<BinaryElem32> {
    let mut raw = vec![0u8; n_elems * 4];
    let mut xof = blake3::Hasher::new_keyed(binding).finalize_xof();
    xof.fill(&mut raw);
    raw.chunks_exact(4)
        .map(|c| BinaryElem32::from(u32::from_le_bytes([c[0], c[1], c[2], c[3]])))
        .collect()
}

fn sample_check_values(
    binding: &[u8; 32],
    indices: &[usize; POW_CHECK_POINTS],
) -> [BinaryElem32; POW_CHECK_POINTS] {
    let mut xof = blake3::Hasher::new_keyed(binding).finalize_xof();
    let mut out = [BinaryElem32::zero(); POW_CHECK_POINTS];
    let mut buf = [0u8; 4];
    for (i, &idx) in indices.iter().enumerate() {
        xof.set_position((idx as u64) * 4);
        xof.fill(&mut buf);
        out[i] = BinaryElem32::from(u32::from_le_bytes(buf));
    }
    out
}

fn build_claim(
    fs: &mut FiatShamir,
    indices: &[usize; POW_CHECK_POINTS],
    vals: &[BinaryElem32; POW_CHECK_POINTS],
) -> LinearClaim<BinaryElem128> {
    let mut weights = Vec::with_capacity(POW_CHECK_POINTS);
    let mut value = BinaryElem128::zero();
    for (&idx, &v) in indices.iter().zip(vals.iter()) {
        let w = fs.get_challenge::<BinaryElem128>();
        value = value.add(&w.mul(&BinaryElem128::from(v)));
        weights.push((idx, w));
    }
    LinearClaim { weights, value }
}

/// Produce a serialized, grinded Ligerito PoW proof bound to `(seed, recipient, round_index)`.
pub fn prove_faucet_pow(
    seed: &[u8; 32],
    recipient: &str,
    round_index: u64,
    log_size: u32,
    num_queries: usize,
    grind_bits: u32,
) -> Result<Vec<u8>, String> {
    if !(16..=20).contains(&log_size) {
        return Err(format!("log_size {log_size} out of range (expected 16..=20)"));
    }
    if grind_bits > 20 || grind_bits > MAX_GRIND_BITS {
        return Err(format!("grind_bits {grind_bits} out of range (expected 0..=20)"));
    }
    let n_elems = 1usize << log_size;
    let binding = pow_binding(seed, recipient, round_index);
    let poly = expand_poly(&binding, n_elems);

    let cfg = prover_config_narrow_r8::<BinaryElem32, BinaryElem128>(log_size, num_queries);
    let mut fs = FiatShamir::new_blake3();
    fs.absorb_bytes(b"penumbra-faucet-pow-transcript-v1", &binding);
    let (proof, ()) = prove_grinded_with_post_commit_linear_claims(
        &cfg,
        &poly,
        fs,
        grind_bits,
        |fs, _root| {
            // Sample checked indices strictly AFTER cm_0.root is absorbed into Fiat-Shamir!
            let indices = post_commit_check_indices(fs, n_elems);
            let mut vals = [BinaryElem32::zero(); POW_CHECK_POINTS];
            for (i, &idx) in indices.iter().enumerate() {
                vals[i] = poly[idx];
            }
            Ok((vec![build_claim(fs, &indices, &vals)], ()))
        },
    )
    .map_err(|e| format!("ligerito prove failed: {e:?}"))?;

    postcard::to_allocvec(&proof).map_err(|e| format!("serialize pow proof: {e:?}"))
}

/// Verify a serialized, grinded Ligerito PoW proof bound to `(seed, recipient, round_index)`.
pub fn verify_faucet_pow(
    seed: &[u8; 32],
    recipient: &str,
    round_index: u64,
    log_size: u32,
    num_queries: usize,
    grind_bits: u32,
    proof_bytes: &[u8],
) -> Result<bool, String> {
    if proof_bytes.len() > MAX_POW_PROOF_BYTES {
        return Err(format!(
            "pow proof too large: {} > {MAX_POW_PROOF_BYTES}",
            proof_bytes.len()
        ));
    }
    if !(16..=20).contains(&log_size) {
        return Err(format!("log_size {log_size} out of range (expected 16..=20)"));
    }
    if grind_bits > 20 || grind_bits > MAX_GRIND_BITS {
        return Err(format!("grind_bits {grind_bits} out of range (expected 0..=20)"));
    }
    let (proof, rest): (GrindedLigeritoProof<BinaryElem32, BinaryElem128>, &[u8]) =
        postcard::take_from_bytes(proof_bytes).map_err(|e| format!("decode pow proof: {e:?}"))?;
    if !rest.is_empty() || proof.grind_bits != grind_bits {
        return Ok(false);
    }

    let n_elems = 1usize << log_size;
    let binding = pow_binding(seed, recipient, round_index);

    let vcfg = verifier_config_narrow_r8(log_size, num_queries);
    let mut fs = FiatShamir::new_blake3();
    fs.absorb_bytes(b"penumbra-faucet-pow-transcript-v1", &binding);
    match verify_grinded_with_post_commit_linear_claims(
        &vcfg,
        &proof,
        fs,
        AdmissionPolicy::Release100,
        |fs, _root| {
            let indices = post_commit_check_indices(fs, n_elems);
            let vals = sample_check_values(&binding, &indices);
            Some(vec![build_claim(fs, &indices, &vals)])
        },
    ) {
        Ok(ok) => Ok(ok),
        Err(_) => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prove_and_verify_roundtrip() {
        let seed = [0x42u8; 32];
        let recipient = "penumbra2_test_recipient";
        let grind_bits = 8;
        let q = default_pow_num_queries(grind_bits);
        let proof = prove_faucet_pow(&seed, recipient, 0, DEFAULT_POW_LOG_SIZE, q, grind_bits)
            .expect("prove succeeds");
        assert!(proof.len() <= MAX_POW_PROOF_BYTES);
        assert!(
            verify_faucet_pow(&seed, recipient, 0, DEFAULT_POW_LOG_SIZE, q, grind_bits, &proof)
                .expect("verify ok")
        );
    }

    #[test]
    fn wrong_recipient_or_round_rejected() {
        let seed = [0x55u8; 32];
        let grind_bits = 8;
        let q = default_pow_num_queries(grind_bits);
        let proof = prove_faucet_pow(&seed, "alice", 3, DEFAULT_POW_LOG_SIZE, q, grind_bits)
            .expect("prove succeeds");
        assert!(!verify_faucet_pow(&seed, "bob", 3, DEFAULT_POW_LOG_SIZE, q, grind_bits, &proof)
            .expect("verify returns bool"));
        assert!(!verify_faucet_pow(&seed, "alice", 4, DEFAULT_POW_LOG_SIZE, q, grind_bits, &proof)
            .expect("verify returns bool"));
    }
}
