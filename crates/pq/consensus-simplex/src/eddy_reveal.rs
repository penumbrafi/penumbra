//! Post-finality `FlowDecryptShare` reveal collector and epoch gating for `eddy-v2` (Task E4).
//!
//! # Key Invariants
//! - **Fail-closed epoch activation:** [`EddyV2EpochConfig::default`] sets
//!   `activation_epoch: None`. Until governance schedules an epoch, all incoming
//!   `FlowDecryptShare` frames are ignored prior to decoding (`0` overhead).
//! - **Hard pre-decode wire cap:** [`MAX_FLOW_DECRYPT_SHARE_WIRE_BYTES`] is enforced BEFORE
//!   calling `EddyV2DecryptShare::from_postcard_bytes`.
//! - **Strict validator identity, commitment & duplicate rejection:** When received over an
//!   authenticated PQ3 peer stream (`from_peer = Some(idx)`), `share.validator_index` must equal
//!   `idx`. Every share is verified via [`penumbra_pq_pool::eddy_v2::verify_share`] against the
//!   registered `key_id`, `epoch`, aggregate ciphertext digest, and validator DKG
//!   `share_commitment`. Each validator index may contribute at most one share per
//!   `(epoch, height, pair_digest)` session.
//! - **Streaming `t`-of-`n` completion:** Returns the exact batch swap sum `W = sum_u v_u` the
//!   instant the `t`-th valid share arrives (supporting both dynamic Lagrange interpolation over
//!   `Z_{2^64}` and pre-weighted / additive share combinations).
//! - **Bounded retention:** Tracks at most [`MAX_TRACKED_REVEAL_HEIGHTS`] distinct finalized
//!   `(epoch, height)` pairs and [`MAX_TRACKED_PAIRS_PER_HEIGHT`] pairs per height, evicting
//!   oldest entries deterministically to prevent unbounded memory growth.
//! - **Zero consensus latency impact:** Shares are emitted and collected strictly post-finality
//!   (after `FinalizeFast` commits block order), adding `0 ms` to `nullify_timeout_ms`.

use std::collections::{BTreeMap, BTreeSet};

use penumbra_pq_pool::eddy_v2::{
    decrypt_with_commitments, verify_share, EddyV2Ciphertext, EddyV2DecryptShare, EddyV2Error,
    EddyV2Params, EddyV2PublicKey, MAX_EDDY_SHARE_BYTES,
};
use penumbra_pq_pool::{blake3_hash, Hash32};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Hard pre-decode cap on `ReplicatedWireMsg::FlowDecryptShare.share_bytes`.
pub const MAX_FLOW_DECRYPT_SHARE_WIRE_BYTES: usize = MAX_EDDY_SHARE_BYTES;

/// Maximum distinct `(epoch, height)` pairs retained simultaneously in [`FlowDecryptCollector`].
pub const MAX_TRACKED_REVEAL_HEIGHTS: usize = 64;

/// Maximum distinct trading pairs tracked per finalized `(epoch, height)`.
pub const MAX_TRACKED_PAIRS_PER_HEIGHT: usize = 64;

const FLOW_PAIR_DOMAIN: &[u8] = b"penumbra2-eddy-v2-pair-v1";

/// Compute the canonical domain-separated trading pair digest for `FlowDecryptShare`.
pub fn flow_pair_digest(asset_1: &Hash32, asset_2: &Hash32) -> Hash32 {
    let mut buf = [0u8; 64];
    if asset_1 <= asset_2 {
        buf[..32].copy_from_slice(asset_1);
        buf[32..].copy_from_slice(asset_2);
    } else {
        buf[..32].copy_from_slice(asset_2);
        buf[32..].copy_from_slice(asset_1);
    }
    blake3_hash(FLOW_PAIR_DOMAIN, &buf)
}

/// Epoch-boundary activation gate for post-finality `eddy-v2` flow decryption reveals.
///
/// Strictly fail-closed by default (`activation_epoch: None`) until governance schedules an epoch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EddyV2EpochConfig {
    /// Epoch at which `FlowDecryptShare` handling activates (`None` = disabled).
    pub activation_epoch: Option<u64>,
}

impl EddyV2EpochConfig {
    /// Returns `true` iff `eddy-v2` reveal collection is active at `epoch`.
    #[inline]
    pub const fn is_active_at_epoch(&self, epoch: u64) -> bool {
        match self.activation_epoch {
            Some(act) => epoch >= act,
            None => false,
        }
    }
}

/// Snapshot of post-finality `FlowDecryptShare` wire/collector metrics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EddyRevealMetrics {
    pub shares_ignored_disabled: u64,
    pub shares_admitted: u64,
    pub shares_rejected: u64,
    pub reveals_completed: u64,
    /// Structural invariant: post-finality reveal adds strictly `0 ms` to `nullify_timeout_ms`.
    pub nullify_timeout_overhead_ms: u64,
}

/// Combination mode for arriving valid partial decryption shares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareCombineMode {
    /// Shares were generated unit-weighted (additive `n`-of-`n`) or pre-weighted with Lagrange
    /// coefficients before smudging; combine by summing mod `2^64`.
    AdditiveOrPreWeighted,
    /// Shares were generated unit-weighted over a `t`-of-`n` Shamir polynomial over `Z_{2^64}`;
    /// dynamically compute Lagrange weights at `x = 0` for the first `t` arriving validators.
    LagrangeDynamic,
}

/// Hard cap on alternative `threshold`-sized share subsets attempted when decryption fails.
const MAX_REVEAL_SUBSET_ATTEMPTS: usize = 32;

/// Try up to `MAX_REVEAL_SUBSET_ATTEMPTS` distinct `threshold`-sized subsets from `all_shares`
/// (starting with the first `threshold` shares, then leave-one-out replacements using newly
/// arrived shares, then bounded lexicographic combinations).
fn collect_candidate_subsets(len: usize, threshold: usize, max_attempts: usize) -> Vec<Vec<usize>> {
    let mut out = Vec::new();
    if len < threshold || threshold == 0 || max_attempts == 0 {
        return out;
    }
    let first: Vec<usize> = (0..threshold).collect();
    let mut seen = BTreeSet::new();
    seen.insert(first.clone());
    out.push(first);
    if len == threshold || out.len() >= max_attempts {
        return out;
    }
    // Prioritize leave-one-out replacements using the newest extra shares first.
    for extra in (threshold..len).rev() {
        for drop_idx in 0..threshold {
            if out.len() >= max_attempts {
                return out;
            }
            let mut sub: Vec<usize> = (0..threshold).collect();
            sub[drop_idx] = extra;
            sub.sort_unstable();
            if seen.insert(sub.clone()) {
                out.push(sub);
            }
        }
    }
    // Fill remaining budget with lexicographic combinations.
    fn dfs(
        start: usize,
        len: usize,
        need: usize,
        cur: &mut Vec<usize>,
        seen: &mut BTreeSet<Vec<usize>>,
        out: &mut Vec<Vec<usize>>,
        max_attempts: usize,
    ) {
        if out.len() >= max_attempts {
            return;
        }
        if need == 0 {
            if seen.insert(cur.clone()) {
                out.push(cur.clone());
            }
            return;
        }
        if len - start < need {
            return;
        }
        for i in start..=(len - need) {
            cur.push(i);
            dfs(i + 1, len, need - 1, cur, seen, out, max_attempts);
            cur.pop();
            if out.len() >= max_attempts {
                return;
            }
        }
    }
    let mut cur = Vec::with_capacity(threshold);
    dfs(0, len, threshold, &mut cur, &mut seen, &mut out, max_attempts);
    out
}

/// Errors produced by [`FlowDecryptCollector`] while registering sessions or admitting shares.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum RevealError {
    #[error("eddy-v2 reveal is disabled at epoch {epoch}")]
    DisabledAtEpoch { epoch: u64 },
    #[error("FlowDecryptShare wire payload length {got} exceeds cap {max}")]
    OversizedShare { got: usize, max: usize },
    #[error("no reveal session registered for epoch={epoch} height={height}")]
    UnknownSession { epoch: u64, height: u64 },
    #[error("pair cap ({max}) exceeded for epoch={epoch} height={height}")]
    TooManyPairsForHeight { epoch: u64, height: u64, max: usize },
    #[error("invalid reveal threshold {threshold} for {committee_size} validators")]
    InvalidThreshold {
        threshold: usize,
        committee_size: usize,
    },
    #[error("authenticated peer {peer_index} cannot submit share for validator {validator_index}")]
    PeerIdentityMismatch {
        peer_index: usize,
        validator_index: u32,
    },
    #[error("validator {validator_index} is not in registered reveal committee")]
    UnknownValidator { validator_index: u32 },
    #[error("duplicate share from validator {validator_index}")]
    DuplicateValidator { validator_index: u32 },
    #[error("invalid share payload or crypto verification failed: {0}")]
    InvalidShare(#[from] EddyV2Error),
    #[error("failed to decrypt aggregated batch once threshold arrived: {0}")]
    DecryptFailed(EddyV2Error),
}

/// Result of admitting one `FlowDecryptShare` into [`FlowDecryptCollector`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevealOutcome {
    /// Share verified and recorded; still waiting for additional distinct validators.
    Admitted {
        validator_index: u32,
        valid_count: usize,
        threshold: usize,
    },
    /// The `threshold`-th distinct valid share just arrived and recovered the exact batch sum `W`.
    Completed {
        validator_index: u32,
        batch_sum: u64,
        shares_used: usize,
    },
    /// Session already completed earlier; share verified as distinct and non-duplicate.
    AlreadyCompleted {
        validator_index: u32,
        batch_sum: u64,
    },
}

/// Public registration descriptor for one finalized trading-pair aggregate ciphertext.
#[derive(Clone, Debug)]
pub struct RevealSessionSpec {
    pub epoch: u64,
    pub height: u64,
    pub pair_digest: Hash32,
    pub pk: EddyV2PublicKey,
    pub agg_ct: EddyV2Ciphertext,
    pub threshold: usize,
    /// Map from validator index -> public `EddyV2SecretKeyShare.share_commitment`.
    pub share_commitments: BTreeMap<u32, Hash32>,
    pub combine_mode: ShareCombineMode,
}

#[derive(Clone, Debug)]
struct RevealSession {
    epoch: u64,
    pk: EddyV2PublicKey,
    agg_ct: EddyV2Ciphertext,
    ct_digest: Hash32,
    threshold: usize,
    share_commitments: BTreeMap<u32, Hash32>,
    combine_mode: ShareCombineMode,
    /// Strictly deduplicated valid shares keyed by `validator_index`.
    shares: BTreeMap<u32, EddyV2DecryptShare>,
    /// Cached exact batch sum `W` once `threshold` valid shares have been combined.
    recovered_sum: Option<u64>,
}

/// Bounded post-finality streaming collector for `FlowDecryptShare` messages.
#[derive(Clone, Debug)]
pub struct FlowDecryptCollector {
    config: EddyV2EpochConfig,
    max_heights: usize,
    max_pairs_per_height: usize,
    sessions: BTreeMap<(u64, u64, Hash32), RevealSession>,
    /// Ordered set of active `(epoch, height)` keys for deterministic oldest-height eviction.
    tracked_heights: BTreeSet<(u64, u64)>,
}

impl FlowDecryptCollector {
    /// Create a new collector using the default bounded retention constants.
    pub fn new(config: EddyV2EpochConfig) -> Self {
        Self::with_limits(
            config,
            MAX_TRACKED_REVEAL_HEIGHTS,
            MAX_TRACKED_PAIRS_PER_HEIGHT,
        )
    }

    /// Create a new collector with explicit height/pair retention caps (used in tests).
    pub fn with_limits(
        config: EddyV2EpochConfig,
        max_heights: usize,
        max_pairs_per_height: usize,
    ) -> Self {
        Self {
            config,
            max_heights: max_heights.max(1),
            max_pairs_per_height: max_pairs_per_height.max(1),
            sessions: BTreeMap::new(),
            tracked_heights: BTreeSet::new(),
        }
    }

    /// Returns the epoch activation configuration.
    pub const fn config(&self) -> EddyV2EpochConfig {
        self.config
    }

    /// Update the epoch activation configuration.
    pub fn set_config(&mut self, config: EddyV2EpochConfig) {
        self.config = config;
    }

    /// Number of currently tracked distinct `(epoch, height)` entries.
    pub fn tracked_height_count(&self) -> usize {
        self.tracked_heights.len()
    }

    /// Number of currently tracked `(epoch, height, pair_digest)` sessions.
    pub fn tracked_session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Number of distinct valid shares currently recorded for a session.
    pub fn valid_share_count(&self, epoch: u64, height: u64, pair_digest: &Hash32) -> usize {
        self.sessions
            .get(&(epoch, height, *pair_digest))
            .map(|s| s.shares.len())
            .unwrap_or(0)
    }

    /// Returns the recovered batch swap sum `W` for a completed session, if available.
    pub fn recovered_sum(&self, epoch: u64, height: u64, pair_digest: &Hash32) -> Option<u64> {
        self.sessions
            .get(&(epoch, height, *pair_digest))
            .and_then(|s| s.recovered_sum)
    }

    /// Returns `true` iff the session exists and has reached quorum (`valid_count >= threshold`).
    pub fn is_quorum_reached(&self, epoch: u64, height: u64, pair_digest: &Hash32) -> bool {
        self.sessions
            .get(&(epoch, height, *pair_digest))
            .is_some_and(|s| s.shares.len() >= s.threshold)
    }

    /// Evict all tracked sessions with `height < min_height`.
    pub fn prune_below_height(&mut self, min_height: u64) {
        let stale_heights: Vec<(u64, u64)> = self
            .tracked_heights
            .iter()
            .copied()
            .filter(|&(_, h)| h < min_height)
            .collect();
        for (ep, h) in stale_heights {
            self.remove_height(ep, h);
        }
    }

    fn remove_height(&mut self, epoch: u64, height: u64) {
        self.tracked_heights.remove(&(epoch, height));
        self.sessions
            .retain(|&(ep, h, _), _| !(ep == epoch && h == height));
    }

    fn evict_oldest_if_needed(&mut self) {
        while self.tracked_heights.len() > self.max_heights {
            let Some(&(oldest_ep, oldest_h)) = self.tracked_heights.first() else {
                break;
            };
            self.remove_height(oldest_ep, oldest_h);
        }
    }

    /// Register a finalized `(epoch, height, pair_digest)` aggregate ciphertext for share collection.
    pub fn register_session(&mut self, spec: RevealSessionSpec) -> Result<(), RevealError> {
        if !self.config.is_active_at_epoch(spec.epoch) {
            return Err(RevealError::DisabledAtEpoch { epoch: spec.epoch });
        }
        spec.pk.validate()?;
        if spec.agg_ct.c1.len() != spec.pk.params.d {
            return Err(RevealError::InvalidShare(EddyV2Error::DimensionMismatch {
                expected: spec.pk.params.d,
                got: spec.agg_ct.c1.len(),
            }));
        }
        if spec.threshold == 0 || spec.threshold > spec.share_commitments.len() {
            return Err(RevealError::InvalidThreshold {
                threshold: spec.threshold,
                committee_size: spec.share_commitments.len(),
            });
        }

        let key = (spec.epoch, spec.height, spec.pair_digest);
        if !self.sessions.contains_key(&key) {
            let pair_count = self
                .sessions
                .keys()
                .filter(|&&(ep, h, _)| ep == spec.epoch && h == spec.height)
                .count();
            if pair_count >= self.max_pairs_per_height {
                return Err(RevealError::TooManyPairsForHeight {
                    epoch: spec.epoch,
                    height: spec.height,
                    max: self.max_pairs_per_height,
                });
            }
        }

        let ct_digest = spec.agg_ct.digest();
        self.sessions.insert(
            key,
            RevealSession {
                epoch: spec.epoch,
                pk: spec.pk,
                agg_ct: spec.agg_ct,
                ct_digest,
                threshold: spec.threshold,
                share_commitments: spec.share_commitments,
                combine_mode: spec.combine_mode,
                shares: BTreeMap::new(),
                recovered_sum: None,
            },
        );
        self.tracked_heights.insert((spec.epoch, spec.height));
        self.evict_oldest_if_needed();
        Ok(())
    }

    /// Admit one raw wire `FlowDecryptShare`, enforcing:
    /// 1. Epoch activation gating (`activation_epoch`);
    /// 2. Hard pre-decode wire byte cap (`MAX_FLOW_DECRYPT_SHARE_WIRE_BYTES`) BEFORE decoding;
    /// 3. Session existence;
    /// 4. Authenticated peer-to-validator binding (`sender_peer`);
    /// 5. Committee membership + cryptographic share verification (`eddy_v2::verify_share`);
    /// 6. Strict duplicate validator rejection;
    /// 7. Immediate streaming batch recovery when the `threshold`-th valid share arrives.
    pub fn admit_share_bytes(
        &mut self,
        sender_peer: Option<usize>,
        epoch: u64,
        height: u64,
        pair_digest: Hash32,
        share_bytes: &[u8],
    ) -> Result<RevealOutcome, RevealError> {
        // 1. Fail-closed epoch activation gate (before decoding any bytes).
        if !self.config.is_active_at_epoch(epoch) {
            return Err(RevealError::DisabledAtEpoch { epoch });
        }

        // 2. Hard pre-decode byte cap enforced BEFORE postcard decoding.
        if share_bytes.len() > MAX_FLOW_DECRYPT_SHARE_WIRE_BYTES {
            return Err(RevealError::OversizedShare {
                got: share_bytes.len(),
                max: MAX_FLOW_DECRYPT_SHARE_WIRE_BYTES,
            });
        }

        // 3. Decode bounded share bytes safely (zero panics on malformed input).
        let share = EddyV2DecryptShare::from_postcard_bytes(share_bytes)?;

        // 4. Reject if authenticated sender peer disagrees with claimed validator_index.
        if let Some(peer_index) = sender_peer {
            if peer_index != share.validator_index as usize {
                return Err(RevealError::PeerIdentityMismatch {
                    peer_index,
                    validator_index: share.validator_index,
                });
            }
        }

        // 5. Look up registered session.
        let session = self
            .sessions
            .get_mut(&(epoch, height, pair_digest))
            .ok_or(RevealError::UnknownSession { epoch, height })?;

        // 6. Strict duplicate rejection (never counts a validator twice toward threshold).
        if session.shares.contains_key(&share.validator_index) {
            return Err(RevealError::DuplicateValidator {
                validator_index: share.validator_index,
            });
        }

        // 7. Validator committee membership & commitment lookup.
        let expected_commit = session
            .share_commitments
            .get(&share.validator_index)
            .ok_or(RevealError::UnknownValidator {
                validator_index: share.validator_index,
            })?;

        // 8. Full cryptographic share verification (key_id, epoch, ct_digest, commitment, digest).
        verify_share(
            &share,
            &session.pk.key_id,
            session.epoch,
            &session.ct_digest,
            Some(expected_commit),
        )?;

        let validator_index = share.validator_index;

        // If already completed, record distinct valid share for auditability without re-decrypting.
        if let Some(batch_sum) = session.recovered_sum {
            session.shares.insert(validator_index, share);
            return Ok(RevealOutcome::AlreadyCompleted {
                validator_index,
                batch_sum,
            });
        }

        // Admit share into deduplicated map.
        session.shares.insert(validator_index, share);
        let valid_count = session.shares.len();

        if valid_count < session.threshold {
            return Ok(RevealOutcome::Admitted {
                validator_index,
                valid_count,
                threshold: session.threshold,
            });
        }

        // Threshold reached! Try the canonical first `threshold` shares first, and if decryption
        // fails (e.g. a share committed to an out-of-range noisy partial), try bounded alternative
        // `threshold`-sized subsets from `session.shares`.
        let all_shares: Vec<EddyV2DecryptShare> = session.shares.values().cloned().collect();
        let commits: Vec<(u32, Hash32)> = session
            .share_commitments
            .iter()
            .map(|(&idx, &c)| (idx, c))
            .collect();
        let candidate_indices =
            collect_candidate_subsets(all_shares.len(), session.threshold, MAX_REVEAL_SUBSET_ATTEMPTS);
        let mut recovered = None;
        let mut last_err = None;
        for idxs in candidate_indices {
            let selected: Vec<EddyV2DecryptShare> =
                idxs.into_iter().map(|i| all_shares[i].clone()).collect();
            let res = match session.combine_mode {
                ShareCombineMode::AdditiveOrPreWeighted => decrypt_with_commitments(
                    &session.pk.params,
                    &session.pk,
                    &session.agg_ct,
                    session.epoch,
                    &selected,
                    session.threshold,
                    &commits,
                ),
                ShareCombineMode::LagrangeDynamic => decrypt_lagrange_cleared(
                    &session.pk.params,
                    &session.agg_ct,
                    &selected,
                    session.threshold,
                ),
            };
            match res {
                Ok(sum) => {
                    recovered = Some(sum);
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }
        let batch_sum = match recovered {
            Some(sum) => sum,
            None => {
                return Err(RevealError::DecryptFailed(
                    last_err.unwrap_or(EddyV2Error::InsufficientShares {
                        got: valid_count,
                        required: session.threshold,
                    }),
                ));
            }
        };

        session.recovered_sum = Some(batch_sum);
        Ok(RevealOutcome::Completed {
            validator_index,
            batch_sum,
            shares_used: session.threshold,
        })
    }
}

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

fn lcm_u128(a: u128, b: u128) -> Option<u128> {
    if a == 0 || b == 0 {
        return Some(0);
    }
    let g = gcd_u128(a, b);
    (a / g).checked_mul(b)
}

/// Compute exact denominator-cleared integer Lagrange weights `(D, [c_0, ..., c_{t-1}])`
/// at `x = 0` for distinct validator indices evaluated at `x_j = validator_index + 1`,
/// such that `sum_j c_j * P(x_j) == D * P(0)` over `Z` (and hence over `Z_{2^64}`).
///
/// Clearing the small positive denominator `D` keeps smudging noise bounded instead of
/// multiplying it by a 64-bit modular inverse (such as `1/3 mod 2^64`).
fn integer_lagrange_weights_at_zero(indices: &[u32]) -> Result<(u128, Vec<i128>), EddyV2Error> {
    if indices.is_empty() {
        return Err(EddyV2Error::InsufficientShares {
            got: 0,
            required: 1,
        });
    }
    let mut fracs: Vec<(i128, u128)> = Vec::with_capacity(indices.len());
    let mut common_den: u128 = 1;

    for (i, &idx_i) in indices.iter().enumerate() {
        let xi = (idx_i as i128) + 1;
        let mut num: i128 = 1;
        let mut den: i128 = 1;
        for (j, &idx_j) in indices.iter().enumerate() {
            if i == j {
                continue;
            }
            let xj = (idx_j as i128) + 1;
            num = num
                .checked_mul(-xj)
                .ok_or(EddyV2Error::InvalidParams("lagrange numerator overflow"))?;
            den = den
                .checked_mul(xi - xj)
                .ok_or(EddyV2Error::InvalidParams("lagrange denominator overflow"))?;
            let g = gcd_u128(num.unsigned_abs(), den.unsigned_abs());
            if g > 1 {
                num /= g as i128;
                den /= g as i128;
            }
        }
        if den < 0 {
            num = -num;
            den = -den;
        }
        let den_u = den as u128;
        common_den = lcm_u128(common_den, den_u)
            .ok_or(EddyV2Error::InvalidParams("lagrange common denominator overflow"))?;
        fracs.push((num, den_u));
    }

    let mut coeffs = Vec::with_capacity(fracs.len());
    for (num, den_u) in fracs {
        let scale = (common_den / den_u) as i128;
        let c = num
            .checked_mul(scale)
            .ok_or(EddyV2Error::InvalidParams("lagrange integer coeff overflow"))?;
        coeffs.push(c);
    }
    Ok((common_den, coeffs))
}

fn decrypt_lagrange_cleared(
    params: &EddyV2Params,
    agg_ct: &EddyV2Ciphertext,
    shares: &[EddyV2DecryptShare],
    threshold: usize,
) -> Result<u64, EddyV2Error> {
    if shares.len() < threshold {
        return Err(EddyV2Error::InsufficientShares {
            got: shares.len(),
            required: threshold,
        });
    }
    let selected = &shares[..threshold];
    let indices: Vec<u32> = selected.iter().map(|s| s.validator_index).collect();
    let (common_den, coeffs) = integer_lagrange_weights_at_zero(&indices)?;

    let scaled_delta_u128 = common_den
        .checked_mul(params.delta as u128)
        .ok_or(EddyV2Error::InvalidParams("scaled delta overflows u128"))?;
    let scaled_delta = u64::try_from(scaled_delta_u128)
        .map_err(|_| EddyV2Error::InvalidParams("scaled delta exceeds u64"))?;
    let half = scaled_delta / 2;

    let per_ct = params
        .per_ct_noise_bound()
        .ok_or(EddyV2Error::InvalidParams("per_ct_noise_bound overflow"))?;
    let agg_noise = per_ct
        .checked_mul(params.max_batch as u128)
        .and_then(|v| v.checked_mul(common_den))
        .ok_or(EddyV2Error::InvalidParams("scaled agg noise overflow"))?;
    let coeff_abs_sum = coeffs
        .iter()
        .try_fold(0u128, |acc, &c| acc.checked_add(c.unsigned_abs()))
        .ok_or(EddyV2Error::InvalidParams("lagrange coeff norm overflow"))?;
    let smudge_noise = coeff_abs_sum
        .checked_mul(params.smudge_bound as u128)
        .ok_or(EddyV2Error::InvalidParams("scaled smudge noise overflow"))?;
    let noise_bound = agg_noise
        .checked_add(smudge_noise)
        .ok_or(EddyV2Error::InvalidParams("total scaled noise overflow"))?;
    if noise_bound >= (half as u128) {
        return Err(EddyV2Error::NoiseBoundExceeded {
            residual: noise_bound.min(u64::MAX as u128) as u64,
            bound: half,
        });
    }

    // D * C2 - sum_j c_j * partial_j (mod 2^64) == D * Delta * W + bounded_noise (mod 2^64).
    let d_u64 = common_den as u64;
    let mut sum_partials = 0u64;
    for (share, &c) in selected.iter().zip(coeffs.iter()) {
        let c_u64 = (c as i64) as u64;
        sum_partials = sum_partials.wrapping_add(c_u64.wrapping_mul(share.partial));
    }
    let noisy = d_u64.wrapping_mul(agg_ct.c2).wrapping_sub(sum_partials);
    let shifted = noisy.wrapping_add(half);
    let rem = shifted % scaled_delta;
    let dist = rem.abs_diff(half);
    if (dist as u128) > noise_bound {
        return Err(EddyV2Error::NoiseBoundExceeded {
            residual: dist,
            bound: noise_bound as u64,
        });
    }
    let value = shifted / scaled_delta;
    let max_exclusive =
        (((1u128 << 64) - (scaled_delta as u128 / 2)) / (scaled_delta as u128)) as u64;
    if value >= max_exclusive {
        return Err(EddyV2Error::PlaintextOutOfRange {
            value,
            max_exclusive,
        });
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use penumbra_pq_pool::eddy_v2::{
        aggregate, encrypt, keygen_simulated_for_tests, pre_decrypt_with_rng, EddyV2Params,
    };
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    fn test_pair() -> Hash32 {
        flow_pair_digest(&[0x11; 32], &[0x22; 32])
    }

    fn setup_4node_t3_fixture(
        seed: u64,
        epoch: u64,
        swap_values: &[u64],
    ) -> (
        EddyV2PublicKey,
        Vec<penumbra_pq_pool::eddy_v2::EddyV2SecretKeyShare>,
        EddyV2Ciphertext,
        BTreeMap<u32, Hash32>,
        u64,
        StdRng,
    ) {
        let params = EddyV2Params::default();
        let mut rng = StdRng::seed_from_u64(seed);
        let (pk, sk_shares) =
            keygen_simulated_for_tests(&params, 3, 4, epoch, &mut rng).expect("keygen 3-of-4");
        let cts: Vec<_> = swap_values
            .iter()
            .map(|&v| encrypt(&pk, v, &mut rng).expect("encrypt swap"))
            .collect();
        let agg_ct = aggregate(&params, &cts).expect("aggregate swaps");
        let commitments: BTreeMap<u32, Hash32> = sk_shares
            .iter()
            .map(|sk| (sk.validator_index, sk.share_commitment))
            .collect();
        let expected_sum: u64 = swap_values.iter().sum();
        (pk, sk_shares, agg_ct, commitments, expected_sum, rng)
    }

    #[test]
    fn default_config_is_fail_closed_and_ignores_shares() {
        let cfg = EddyV2EpochConfig::default();
        assert_eq!(cfg.activation_epoch, None);
        assert!(!cfg.is_active_at_epoch(0));
        assert!(!cfg.is_active_at_epoch(u64::MAX));

        let mut collector = FlowDecryptCollector::new(cfg);
        let pair = test_pair();
        assert_eq!(
            collector.admit_share_bytes(Some(0), 0, 1, pair, b"garbage"),
            Err(RevealError::DisabledAtEpoch { epoch: 0 })
        );

        let gated = EddyV2EpochConfig {
            activation_epoch: Some(5),
        };
        assert!(!gated.is_active_at_epoch(4));
        assert!(gated.is_active_at_epoch(5));
        assert!(gated.is_active_at_epoch(100));
    }

    #[test]
    fn streaming_3_of_4_recovery_with_one_offline_and_adversarial_rejections() {
        let epoch = 3u64;
        let height = 42u64;
        let pair = test_pair();
        let swaps = [12_500u64, 34_750, 9_125, 100_000];
        let (pk, sk_shares, agg_ct, commitments, expected_sum, mut rng) =
            setup_4node_t3_fixture(0xE4_0001, epoch, &swaps);

        let mut collector = FlowDecryptCollector::new(EddyV2EpochConfig {
            activation_epoch: Some(epoch),
        });
        collector
            .register_session(RevealSessionSpec {
                epoch,
                height,
                pair_digest: pair,
                pk: pk.clone(),
                agg_ct: agg_ct.clone(),
                threshold: 3,
                share_commitments: commitments,
                combine_mode: ShareCombineMode::LagrangeDynamic,
            })
            .expect("register session");

        // Pre-compute shares for validators 0, 1, 3 (validator 2 is offline!).
        let s0 = pre_decrypt_with_rng(&pk.params, &sk_shares[0], &agg_ct, &mut rng)
            .unwrap()
            .to_postcard_bytes()
            .unwrap();
        let s1 = pre_decrypt_with_rng(&pk.params, &sk_shares[1], &agg_ct, &mut rng)
            .unwrap()
            .to_postcard_bytes()
            .unwrap();
        let s3 = pre_decrypt_with_rng(&pk.params, &sk_shares[3], &agg_ct, &mut rng)
            .unwrap()
            .to_postcard_bytes()
            .unwrap();

        // 1. Oversized share rejected BEFORE decode.
        let oversized = vec![0xAAu8; MAX_FLOW_DECRYPT_SHARE_WIRE_BYTES + 1];
        assert!(matches!(
            collector.admit_share_bytes(Some(0), epoch, height, pair, &oversized),
            Err(RevealError::OversizedShare { .. })
        ));

        // 2. Malformed garbage share rejected cleanly without panic.
        assert!(collector
            .admit_share_bytes(Some(0), epoch, height, pair, &[0xFF, 0xFE, 0x01])
            .is_err());

        // 3. Wrong epoch rejected (before activation epoch).
        assert_eq!(
            collector.admit_share_bytes(Some(0), epoch - 1, height, pair, &s0),
            Err(RevealError::DisabledAtEpoch { epoch: epoch - 1 })
        );

        // 4. Spoofed peer identity (peer 1 sending validator 0's share) rejected.
        assert!(matches!(
            collector.admit_share_bytes(Some(1), epoch, height, pair, &s0),
            Err(RevealError::PeerIdentityMismatch {
                peer_index: 1,
                validator_index: 0,
            })
        ));

        // 5. Admit share 0 -> count = 1.
        assert_eq!(
            collector.admit_share_bytes(Some(0), epoch, height, pair, &s0),
            Ok(RevealOutcome::Admitted {
                validator_index: 0,
                valid_count: 1,
                threshold: 3,
            })
        );

        // 6. Duplicate share from validator 0 MUST be rejected and count stays 1!
        assert_eq!(
            collector.admit_share_bytes(Some(0), epoch, height, pair, &s0),
            Err(RevealError::DuplicateValidator { validator_index: 0 })
        );
        assert_eq!(collector.valid_share_count(epoch, height, &pair), 1);

        // 7. Tampered partial value with recomputed digest fails commitment check!
        let mut forged = EddyV2DecryptShare::from_postcard_bytes(&s1).unwrap();
        forged.partial = forged.partial.wrapping_add(999);
        forged.share_digest = EddyV2DecryptShare::compute_digest(
            &forged.key_id,
            forged.epoch,
            forged.validator_index,
            &forged.ct_digest,
            forged.partial,
            &forged.commitment,
        );
        let forged_bytes = forged.to_postcard_bytes().unwrap();
        assert!(matches!(
            collector.admit_share_bytes(Some(1), epoch, height, pair, &forged_bytes),
            Err(RevealError::InvalidShare(EddyV2Error::ShareIntegrityMismatch))
        ));
        assert_eq!(collector.valid_share_count(epoch, height, &pair), 1);

        // 8. Admit share 1 -> count = 2.
        assert_eq!(
            collector.admit_share_bytes(Some(1), epoch, height, pair, &s1),
            Ok(RevealOutcome::Admitted {
                validator_index: 1,
                valid_count: 2,
                threshold: 3,
            })
        );
        assert_eq!(collector.recovered_sum(epoch, height, &pair), None);

        // 9. Admit share 3 (validator 2 offline!) -> IMMEDIATE exact recovery!
        assert_eq!(
            collector.admit_share_bytes(Some(3), epoch, height, pair, &s3),
            Ok(RevealOutcome::Completed {
                validator_index: 3,
                batch_sum: expected_sum,
                shares_used: 3,
            })
        );
        assert_eq!(collector.recovered_sum(epoch, height, &pair), Some(expected_sum));
        assert!(collector.is_quorum_reached(epoch, height, &pair));

        // 10. Late share from validator 2 returns AlreadyCompleted with same sum; duplicate rejected.
        let s2 = pre_decrypt_with_rng(&pk.params, &sk_shares[2], &agg_ct, &mut rng)
            .unwrap()
            .to_postcard_bytes()
            .unwrap();
        assert_eq!(
            collector.admit_share_bytes(Some(2), epoch, height, pair, &s2),
            Ok(RevealOutcome::AlreadyCompleted {
                validator_index: 2,
                batch_sum: expected_sum,
            })
        );
        assert_eq!(
            collector.admit_share_bytes(Some(2), epoch, height, pair, &s2),
            Err(RevealError::DuplicateValidator { validator_index: 2 })
        );
        assert!(collector.is_quorum_reached(epoch, height, &pair));
    }

    #[test]
    fn bounded_height_eviction_prevents_unbounded_growth() {
        let epoch = 1u64;
        let pair = test_pair();
        let (pk, _sk_shares, agg_ct, commitments, _sum, _rng) =
            setup_4node_t3_fixture(0xE4_0002, epoch, &[10]);

        let mut collector = FlowDecryptCollector::with_limits(
            EddyV2EpochConfig {
                activation_epoch: Some(1),
            },
            4,
            2,
        );
        for h in 1..=10u64 {
            collector
                .register_session(RevealSessionSpec {
                    epoch,
                    height: h,
                    pair_digest: pair,
                    pk: pk.clone(),
                    agg_ct: agg_ct.clone(),
                    threshold: 3,
                    share_commitments: commitments.clone(),
                    combine_mode: ShareCombineMode::LagrangeDynamic,
                })
                .expect("register");
            assert!(collector.tracked_height_count() <= 4);
        }
        assert_eq!(collector.tracked_height_count(), 4);
        assert_eq!(collector.tracked_session_count(), 4);
        // Oldest heights 1..=6 evicted; 7..=10 retained.
        for h in 1..=6u64 {
            assert!(!collector.sessions.contains_key(&(epoch, h, pair)));
        }
        for h in 7..=10u64 {
            assert!(collector.sessions.contains_key(&(epoch, h, pair)));
        }
    }

    #[test]
    fn flow_pair_digest_is_order_independent() {
        let a = [0x01; 32];
        let b = [0xFE; 32];
        assert_eq!(flow_pair_digest(&a, &b), flow_pair_digest(&b, &a));
        assert_ne!(flow_pair_digest(&a, &b), flow_pair_digest(&a, &a));
    }

    #[test]
    fn all_four_3_of_4_subsets_recover_exact_sum_with_smudging() {
        let epoch = 7u64;
        let pair = test_pair();
        let swaps = [42u64, 1_337, 999_999];
        let (pk, sk_shares, agg_ct, commitments, expected_sum, mut rng) =
            setup_4node_t3_fixture(0xE4_0003, epoch, &swaps);

        for offline in 0..4usize {
            let mut collector = FlowDecryptCollector::new(EddyV2EpochConfig {
                activation_epoch: Some(epoch),
            });
            let height = 10 + offline as u64;
            collector
                .register_session(RevealSessionSpec {
                    epoch,
                    height,
                    pair_digest: pair,
                    pk: pk.clone(),
                    agg_ct: agg_ct.clone(),
                    threshold: 3,
                    share_commitments: commitments.clone(),
                    combine_mode: ShareCombineMode::LagrangeDynamic,
                })
                .expect("register");
            let mut completed = None;
            for v in 0..4usize {
                if v == offline {
                    continue;
                }
                let s = pre_decrypt_with_rng(&pk.params, &sk_shares[v], &agg_ct, &mut rng)
                    .unwrap()
                    .to_postcard_bytes()
                    .unwrap();
                match collector
                    .admit_share_bytes(Some(v), epoch, height, pair, &s)
                    .expect("admit")
                {
                    RevealOutcome::Completed { batch_sum, .. } => completed = Some(batch_sum),
                    RevealOutcome::Admitted { .. } => {}
                    other => panic!("unexpected outcome: {other:?}"),
                }
            }
            assert_eq!(
                completed,
                Some(expected_sum),
                "exact sum failed when validator {offline} was offline"
            );
        }
    }

    #[test]
    fn fallback_subset_recovers_when_initial_threshold_contains_poisoned_share() {
        let epoch = 9u64;
        let height = 55u64;
        let pair = test_pair();
        let swaps = [100u64, 250, 75];
        let (pk, sk_shares, agg_ct, commitments, expected_sum, mut rng) =
            setup_4node_t3_fixture(0xE4_0008, epoch, &swaps);

        let mut collector = FlowDecryptCollector::new(EddyV2EpochConfig {
            activation_epoch: Some(epoch),
        });
        collector
            .register_session(RevealSessionSpec {
                epoch,
                height,
                pair_digest: pair,
                pk: pk.clone(),
                agg_ct: agg_ct.clone(),
                threshold: 3,
                share_commitments: commitments,
                combine_mode: ShareCombineMode::LagrangeDynamic,
            })
            .expect("register");

        // Validator 0 commits to a wildly noisy partial (passes commitment verification).
        let ct_digest = agg_ct.digest();
        let bad_partial = 0x5555_5555_5555_5555u64;
        let bad_commit = EddyV2DecryptShare::compute_commitment(
            &pk.key_id,
            epoch,
            0,
            &ct_digest,
            &sk_shares[0].share_commitment,
            bad_partial,
        );
        let bad_digest = EddyV2DecryptShare::compute_digest(
            &pk.key_id,
            epoch,
            0,
            &ct_digest,
            bad_partial,
            &bad_commit,
        );
        let bad_s0 = EddyV2DecryptShare {
            validator_index: 0,
            epoch,
            key_id: pk.key_id,
            ct_digest,
            partial: bad_partial,
            commitment: bad_commit,
            share_digest: bad_digest,
        }
        .to_postcard_bytes()
        .unwrap();

        let s1 = pre_decrypt_with_rng(&pk.params, &sk_shares[1], &agg_ct, &mut rng)
            .unwrap()
            .to_postcard_bytes()
            .unwrap();
        let s2 = pre_decrypt_with_rng(&pk.params, &sk_shares[2], &agg_ct, &mut rng)
            .unwrap()
            .to_postcard_bytes()
            .unwrap();
        let s3 = pre_decrypt_with_rng(&pk.params, &sk_shares[3], &agg_ct, &mut rng)
            .unwrap()
            .to_postcard_bytes()
            .unwrap();

        assert!(matches!(
            collector.admit_share_bytes(Some(0), epoch, height, pair, &bad_s0),
            Ok(RevealOutcome::Admitted { .. })
        ));
        assert!(matches!(
            collector.admit_share_bytes(Some(1), epoch, height, pair, &s1),
            Ok(RevealOutcome::Admitted { .. })
        ));
        // Subset {0, 1, 2} fails with DecryptFailed.
        assert!(matches!(
            collector.admit_share_bytes(Some(2), epoch, height, pair, &s2),
            Err(RevealError::DecryptFailed(_))
        ));
        // When honest share 3 arrives, alternative subset {1, 2, 3} succeeds!
        assert_eq!(
            collector.admit_share_bytes(Some(3), epoch, height, pair, &s3),
            Ok(RevealOutcome::Completed {
                validator_index: 3,
                batch_sum: expected_sum,
                shares_used: 3,
            })
        );
    }

    #[test]
    fn decrypt_lagrange_cleared_rejects_out_of_range_plaintext() {
        let params = EddyV2Params::default();
        let mut rng = StdRng::seed_from_u64(0xE4_0010);
        let (pk, sk_shares) =
            keygen_simulated_for_tests(&params, 3, 4, 0, &mut rng).expect("keygen");
        // For indices [0, 1, 2], x = [1, 2, 3], common_den = 1.
        let (common_den, _coeffs) = integer_lagrange_weights_at_zero(&[0, 1, 2]).unwrap();
        let scaled_delta = common_den * (params.delta as u128);
        let max_exclusive = (((1u128 << 64) - (scaled_delta / 2)) / scaled_delta) as u64;

        // Craft zero ciphertext, then shift c2 by max_exclusive * delta so value == max_exclusive.
        let mut ct = encrypt(&pk, 0, &mut rng).expect("encrypt 0");
        ct.c2 = ct.c2.wrapping_add(max_exclusive.wrapping_mul(params.delta));
        let shares: Vec<EddyV2DecryptShare> = (0..3)
            .map(|i| pre_decrypt_with_rng(&params, &sk_shares[i], &ct, &mut rng).unwrap())
            .collect();
        assert!(matches!(
            decrypt_lagrange_cleared(&params, &ct, &shares, 3),
            Err(EddyV2Error::PlaintextOutOfRange { value, max_exclusive: me })
                if value >= me && me == max_exclusive
        ));
    }
}
