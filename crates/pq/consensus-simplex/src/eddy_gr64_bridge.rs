//! QC-Indexed `GR(2^64, 8)` Threshold Decryption Bridge for `eddy-v2` (Z4).
//!
//! Closes the `n = 21..255` noise-amplification seam between E1 (`zoda_dkg.rs` over `GR(2^64, 8)`)
//! and E2 (`eddy_v2.rs` over `Z_{2^64}`):
//!
//! Given a finalized Simplex `FinalizeQC` signer set `S` (`|S| >= k`):
//! 1. Each signer `j in S` computes its Lagrange weight `lambda_j(S) in GR(2^64, 8)` via
//!    [`crate::zoda_dkg::eval_lagrange_at_zero`].
//! 2. Signer `j` multiplies its `GR(2^64, 8)` share vector by `lambda_j(S)` **before** projecting
//!    to the base-ring constant term `coeff0(lambda_j * s_j) in Z_{2^64}`.
//! 3. Signer `j` computes `u_j = <c1, coeff0(lambda_j * s_j)> mod 2^64`, and **only then** adds
//!    scalar smudging noise `e_smudge_j in [-B, B]` mod `2^64`.
//!
//! Because `sum_{j in S} lambda_j * s_j = s_0` in `GR(2^64, 8)` and `coeff0` is `Z_{2^64}`-linear,
//! all higher `GR(2^64, 8)` cross-terms vanish identically upon summation, leaving exact
//! `<c1, s_0> + sum_{j in S} e_smudge_j mod 2^64` with **linear** noise `|S| * B < Delta / 2`
//! and zero `O(n!)` Lagrange denominator blowup up to `n = 255` validators.

use std::collections::BTreeSet;

use penumbra_pq_pool::eddy_v2::{round_decrypt, EddyV2Ciphertext, EddyV2Error, EddyV2Params};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::zoda_dkg::{eval_lagrange_at_zero, DkgError, Gr64, MAX_DKG_COMMITTEE};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum QcBridgeError {
    #[error("quorum too small: got {got}, need at least {threshold}")]
    InsufficientQuorum { got: usize, threshold: usize },
    #[error("duplicate signer index {0} in quorum set")]
    DuplicateSigner(usize),
    #[error("signer index {0} out of valid range 1..={MAX_DKG_COMMITTEE}")]
    SignerIndexOutOfRange(usize),
    #[error("share dimension {got} does not match ciphertext dimension {expected}")]
    DimensionMismatch { got: usize, expected: usize },
    #[error("signer {0} is not present in the finalized quorum set")]
    UnexpectedSigner(usize),
    #[error("epoch mismatch: expected {expected}, got {got}")]
    EpochMismatch { expected: u64, got: u64 },
    #[error("DKG Lagrange error: {0}")]
    Dkg(#[from] DkgError),
    #[error("eddy-v2 error: {0}")]
    Eddy(#[from] EddyV2Error),
}

/// One validator's pre-weighted post-finality partial decryption over a fixed QC signer set `S`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QcPreweightedPartial {
    pub validator_index: usize,
    pub epoch: u64,
    pub value: u64,
}

/// Deterministically select a sorted fallback quorum subset of size `threshold` excluding offline
/// validators (maintains 1-round fallback without noise blowup).
pub fn select_fallback_quorum(
    all_active: &[usize],
    excluded: &BTreeSet<usize>,
    threshold: usize,
) -> Result<Vec<usize>, QcBridgeError> {
    let mut chosen: Vec<usize> = all_active
        .iter()
        .copied()
        .filter(|idx| !excluded.contains(idx))
        .collect();
    chosen.sort_unstable();
    chosen.dedup();
    if chosen.len() < threshold {
        return Err(QcBridgeError::InsufficientQuorum {
            got: chosen.len(),
            threshold,
        });
    }
    chosen.truncate(threshold);
    Ok(chosen)
}

fn validate_quorum_set(quorum: &[usize], threshold: usize) -> Result<Vec<usize>, QcBridgeError> {
    if quorum.len() < threshold || threshold == 0 {
        return Err(QcBridgeError::InsufficientQuorum {
            got: quorum.len(),
            threshold,
        });
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(quorum.len());
    for &idx in quorum {
        if idx == 0 || idx > MAX_DKG_COMMITTEE {
            return Err(QcBridgeError::SignerIndexOutOfRange(idx));
        }
        if !seen.insert(idx) {
            return Err(QcBridgeError::DuplicateSigner(idx));
        }
        out.push(idx);
    }
    out.sort_unstable();
    Ok(out)
}

/// Compute one validator's QC-indexed pre-weighted partial decryption with validated scalar
/// smudging noise (`|smudge_noise| <= params.smudge_bound`).
#[allow(clippy::too_many_arguments)]
pub fn pre_decrypt_qc_gr64_checked(
    params: &EddyV2Params,
    epoch: u64,
    validator_index: usize,
    share_gr64: &[Gr64],
    ct: &EddyV2Ciphertext,
    quorum: &[usize],
    threshold: usize,
    smudge_noise: i128,
) -> Result<QcPreweightedPartial, QcBridgeError> {
    params.validate()?;
    if ct.c1.len() != params.d {
        return Err(QcBridgeError::DimensionMismatch {
            got: ct.c1.len(),
            expected: params.d,
        });
    }
    if smudge_noise.unsigned_abs() > params.smudge_bound as u128 {
        return Err(QcBridgeError::Eddy(EddyV2Error::NoiseOutOfRange {
            bound: params.smudge_bound,
        }));
    }
    let q_sorted = validate_quorum_set(quorum, threshold)?;
    if q_sorted.len() > params.max_signers {
        return Err(QcBridgeError::Eddy(EddyV2Error::InvalidParams(
            "quorum size exceeds max_signers",
        )));
    }
    pre_decrypt_qc_gr64_inner(
        epoch,
        validator_index,
        share_gr64,
        ct,
        &q_sorted,
        smudge_noise,
    )
}

/// Compute one validator's QC-indexed pre-weighted partial decryption with scalar smudging noise.
///
/// The Lagrange weight `lambda_j(quorum)` is applied in `GR(2^64, 8)` **before** projecting
/// `constant_term()` and **before** adding `smudge_noise`, preventing any Lagrange noise blowup.
fn pre_decrypt_qc_gr64_inner(
    epoch: u64,
    validator_index: usize,
    share_gr64: &[Gr64],
    ct: &EddyV2Ciphertext,
    q_sorted: &[usize],
    smudge_noise: i128,
) -> Result<QcPreweightedPartial, QcBridgeError> {
    if smudge_noise.unsigned_abs() > i64::MAX as u128 {
        return Err(QcBridgeError::Eddy(EddyV2Error::NoiseOutOfRange {
            bound: i64::MAX as u64,
        }));
    }
    if share_gr64.len() != ct.c1.len() {
        return Err(QcBridgeError::DimensionMismatch {
            got: share_gr64.len(),
            expected: ct.c1.len(),
        });
    }
    let pos = q_sorted
        .iter()
        .position(|&x| x == validator_index)
        .ok_or(QcBridgeError::UnexpectedSigner(validator_index))?;
    let lambdas = eval_lagrange_at_zero(q_sorted)?;
    let lam = &lambdas[pos];

    let mut inner: u64 = 0;
    for (c1_i, s_i) in ct.c1.iter().zip(share_gr64.iter()) {
        let weighted_coeff0 = lam.mul(s_i).constant_term();
        inner = inner.wrapping_add(c1_i.wrapping_mul(weighted_coeff0));
    }
    let smudged = inner.wrapping_add(smudge_noise as u64);
    Ok(QcPreweightedPartial {
        validator_index,
        epoch,
        value: smudged,
    })
}

/// Combine a full set of QC-indexed pre-weighted partials bound to `expected_epoch`, validating
/// parameters and rounding via [`round_decrypt`].
pub fn decrypt_qc_gr64_for_epoch(
    params: &EddyV2Params,
    expected_epoch: u64,
    ct: &EddyV2Ciphertext,
    quorum: &[usize],
    threshold: usize,
    partials: &[QcPreweightedPartial],
) -> Result<u64, QcBridgeError> {
    for p in partials {
        if p.epoch != expected_epoch {
            return Err(QcBridgeError::EpochMismatch {
                expected: expected_epoch,
                got: p.epoch,
            });
        }
    }
    decrypt_qc_gr64(params, ct, quorum, threshold, partials)
}

/// Combine a full set of QC-indexed pre-weighted partials and round out the linear noise.
pub fn decrypt_qc_gr64(
    params: &EddyV2Params,
    ct: &EddyV2Ciphertext,
    quorum: &[usize],
    threshold: usize,
    partials: &[QcPreweightedPartial],
) -> Result<u64, QcBridgeError> {
    params.validate()?;
    if ct.c1.len() != params.d {
        return Err(QcBridgeError::DimensionMismatch {
            got: ct.c1.len(),
            expected: params.d,
        });
    }
    let q_sorted = validate_quorum_set(quorum, threshold)?;
    if q_sorted.len() > params.max_signers {
        return Err(QcBridgeError::Eddy(EddyV2Error::InvalidParams(
            "quorum size exceeds max_signers",
        )));
    }
    let expected: BTreeSet<usize> = q_sorted.iter().copied().collect();
    let mut seen = BTreeSet::new();
    let mut expected_epoch: Option<u64> = None;
    let mut sum: u64 = 0;
    for p in partials {
        match expected_epoch {
            None => expected_epoch = Some(p.epoch),
            Some(ep) if p.epoch != ep => {
                return Err(QcBridgeError::EpochMismatch {
                    expected: ep,
                    got: p.epoch,
                });
            }
            Some(_) => {}
        }
        if !expected.contains(&p.validator_index) {
            return Err(QcBridgeError::UnexpectedSigner(p.validator_index));
        }
        if !seen.insert(p.validator_index) {
            return Err(QcBridgeError::DuplicateSigner(p.validator_index));
        }
        sum = sum.wrapping_add(p.value);
    }
    if seen.len() != expected.len() {
        return Err(QcBridgeError::InsufficientQuorum {
            got: seen.len(),
            threshold: expected.len(),
        });
    }
    let diff = ct.c2.wrapping_sub(sum);
    let total_noise_bound = params
        .total_noise_bound()
        .ok_or(QcBridgeError::Eddy(EddyV2Error::InvalidParams(
            "total_noise_bound overflows u128",
        )))? as u64;
    let rounded = round_decrypt(diff, params.delta, total_noise_bound)?;
    Ok(rounded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zoda_dkg::{deal_secret_with_seed, DkgConfig};

    fn run_committee_case(n: usize, k: usize, dim: usize, batch_sum: u64) {
        let params = EddyV2Params {
            d: dim,
            delta: 1u64 << 32,
            max_batch: 64,
            max_signers: n,
            secret_bound: 1,
            pk_noise_bound: 4,
            r_bound: 1,
            e1_bound: 4,
            e2_bound: 8,
            smudge_bound: 1u64 << 18,
        };
        let s0: Vec<u64> = (0..dim).map(|i| ((i * 7 + 3) % 11) as u64).collect();
        let cfg = DkgConfig {
            epoch: 0,
            k,
            n,
            secret_dim: dim,
        };
        let deal = deal_secret_with_seed(1, &s0, cfg, [0x77; 32]).unwrap();
        let c1: Vec<u64> = (0..dim).map(|i| (i as u64).wrapping_mul(1_000_003).wrapping_add(17)).collect();
        let mut inner: u64 = 0;
        for (a, b) in c1.iter().zip(s0.iter()) {
            inner = inner.wrapping_add(a.wrapping_mul(*b));
        }
        let ct = EddyV2Ciphertext {
            c1,
            c2: inner.wrapping_add(batch_sum.wrapping_mul(params.delta)).wrapping_add(42),
        };
        let quorum: Vec<usize> = (1..=k).collect();
        let partials: Vec<QcPreweightedPartial> = quorum
            .iter()
            .map(|&idx| {
                let sh = &deal.shards[idx - 1].secret_evals;
                let smudge = if idx % 2 == 0 { 123_456i128 } else { -123_456i128 };
                pre_decrypt_qc_gr64_checked(&params, 0, idx, sh, &ct, &quorum, k, smudge).unwrap()
            })
            .collect();
        let recovered = decrypt_qc_gr64(&params, &ct, &quorum, k, &partials).unwrap();
        assert_eq!(recovered, batch_sum, "failed for n={n}, k={k}");
    }

    #[test]
    fn exact_recovery_across_7_21_64_and_100_validators() {
        run_committee_case(7, 5, 4, 1_234_567);
        run_committee_case(21, 15, 4, 9_876_543);
        run_committee_case(64, 43, 4, 555_555);
        run_committee_case(100, 67, 4, 42_000_000);
    }

    #[test]
    fn fallback_selection_duplicate_and_wrong_signer_rejection() {
        let all: Vec<usize> = (1..=7).collect();
        let mut off = BTreeSet::new();
        off.insert(2);
        off.insert(5);
        let fb = select_fallback_quorum(&all, &off, 5).unwrap();
        assert_eq!(fb, vec![1, 3, 4, 6, 7]);
        off.insert(7);
        assert!(matches!(
            select_fallback_quorum(&all, &off, 5),
            Err(QcBridgeError::InsufficientQuorum { .. })
        ));
    }

    #[test]
    fn zero_batch_with_negative_noise_rounds_to_zero() {
        let dim = 4;
        let n = 7;
        let k = 5;
        let params = EddyV2Params {
            d: dim,
            delta: 1u64 << 32,
            max_batch: 16,
            max_signers: n,
            secret_bound: 1,
            pk_noise_bound: 4,
            r_bound: 1,
            e1_bound: 4,
            e2_bound: 8,
            smudge_bound: 1u64 << 18,
        };
        let s0 = vec![2u64, 1, 0, 3];
        let cfg = DkgConfig {
            epoch: 3,
            k,
            n,
            secret_dim: dim,
        };
        let deal = deal_secret_with_seed(1, &s0, cfg, [0x99; 32]).unwrap();
        let c1 = vec![101u64, 202, 303, 404];
        let inner: u64 = c1
            .iter()
            .zip(s0.iter())
            .fold(0u64, |acc, (a, b)| acc.wrapping_add(a.wrapping_mul(*b)));
        let quorum: Vec<usize> = (1..=k).collect();

        for neg_noise in [1u64, 42u64] {
            let ct = EddyV2Ciphertext {
                c1: c1.clone(),
                c2: inner.wrapping_sub(neg_noise),
            };
            let partials: Vec<QcPreweightedPartial> = quorum
                .iter()
                .map(|&idx| {
                    pre_decrypt_qc_gr64_checked(
                        &params,
                        3,
                        idx,
                        &deal.shards[idx - 1].secret_evals,
                        &ct,
                        &quorum,
                        k,
                        0,
                    )
                    .unwrap()
                })
                .collect();
            assert_eq!(
                decrypt_qc_gr64_for_epoch(&params, 3, &ct, &quorum, k, &partials),
                Ok(0),
                "expected Ok(0) for batch_sum=0, e=-{neg_noise}"
            );
        }

        // Epoch mismatch, invalid params, and out-of-range smudge noise rejected.
        let ct0 = EddyV2Ciphertext {
            c1: c1.clone(),
            c2: inner,
        };
        let partials_ep3: Vec<QcPreweightedPartial> = quorum
            .iter()
            .map(|&idx| {
                pre_decrypt_qc_gr64_checked(
                    &params,
                    3,
                    idx,
                    &deal.shards[idx - 1].secret_evals,
                    &ct0,
                    &quorum,
                    k,
                    0,
                )
                .unwrap()
            })
            .collect();
        assert_eq!(
            decrypt_qc_gr64_for_epoch(&params, 4, &ct0, &quorum, k, &partials_ep3),
            Err(QcBridgeError::EpochMismatch {
                expected: 4,
                got: 3
            })
        );
        let mut mixed = partials_ep3.clone();
        mixed[0].epoch = 4;
        assert!(matches!(
            decrypt_qc_gr64(&params, &ct0, &quorum, k, &mixed),
            Err(QcBridgeError::EpochMismatch { .. })
        ));
        let mut bad_params = params.clone();
        bad_params.delta = 0;
        assert!(matches!(
            decrypt_qc_gr64(&bad_params, &ct0, &quorum, k, &partials_ep3),
            Err(QcBridgeError::Eddy(EddyV2Error::InvalidParams(_)))
        ));
        assert!(matches!(
            pre_decrypt_qc_gr64_checked(
                &params,
                3,
                1,
                &deal.shards[0].secret_evals,
                &ct0,
                &quorum,
                k,
                params.smudge_bound as i128 + 1,
            ),
            Err(QcBridgeError::Eddy(EddyV2Error::NoiseOutOfRange { .. }))
        ));
    }

    #[test]
    fn quorum_exceeding_max_signers_rejected() {
        let dim = 4;
        let n = 6;
        let k = 4;
        let params = EddyV2Params {
            d: dim,
            delta: 1u64 << 32,
            max_batch: 16,
            max_signers: 4,
            secret_bound: 1,
            pk_noise_bound: 4,
            r_bound: 1,
            e1_bound: 4,
            e2_bound: 8,
            smudge_bound: 1u64 << 18,
        };
        let s0 = vec![1u64, 2, 3, 4];
        let cfg = DkgConfig {
            epoch: 1,
            k,
            n,
            secret_dim: dim,
        };
        let deal = deal_secret_with_seed(1, &s0, cfg, [0x51; 32]).unwrap();
        let ct = EddyV2Ciphertext {
            c1: vec![1, 2, 3, 4],
            c2: 0,
        };
        let oversized_quorum: Vec<usize> = (1..=(params.max_signers + 1)).collect();
        assert!(matches!(
            pre_decrypt_qc_gr64_checked(
                &params,
                1,
                1,
                &deal.shards[0].secret_evals,
                &ct,
                &oversized_quorum,
                k,
                0,
            ),
            Err(QcBridgeError::Eddy(EddyV2Error::InvalidParams(_)))
        ));
        let partials: Vec<QcPreweightedPartial> = oversized_quorum
            .iter()
            .map(|&idx| QcPreweightedPartial {
                validator_index: idx,
                epoch: 1,
                value: 0,
            })
            .collect();
        assert!(matches!(
            decrypt_qc_gr64(&params, &ct, &oversized_quorum, k, &partials),
            Err(QcBridgeError::Eddy(EddyV2Error::InvalidParams(_)))
        ));
    }
}
