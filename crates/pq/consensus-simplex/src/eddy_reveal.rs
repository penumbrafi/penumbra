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

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use penumbra_pq_pool::eddy_v2::{
    decrypt_with_commitments, verify_share, EddyV2Ciphertext, EddyV2DecryptShare, EddyV2Error,
    EddyV2Params, EddyV2PublicKey, MAX_EDDY_SHARE_BYTES,
};
use penumbra_pq_pool::{blake3_hash, Hash32};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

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

/// Hard cap on cached failed subset keys retained per reveal session.
const MAX_FAILED_SUBSET_CACHE: usize = 1024;

/// Deterministic SplitMix64 PRNG for session-seeded fallback subset sampling.
struct SplitMix64(u64);

impl SplitMix64 {
    fn from_seed(seed: [u8; 32], salt: u64) -> Self {
        let mut s = u64::from_le_bytes(seed[0..8].try_into().unwrap())
            ^ u64::from_le_bytes(seed[8..16].try_into().unwrap()).rotate_left(17)
            ^ u64::from_le_bytes(seed[16..24].try_into().unwrap()).rotate_left(31)
            ^ u64::from_le_bytes(seed[24..32].try_into().unwrap()).rotate_left(47)
            ^ salt;
        if s == 0 {
            s = 0x9E37_79B9_7F4A_7C15;
        }
        Self(s)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Exact integer rational comparison of failure rates `a = (fail_a, trials_a)` vs
/// `b = (fail_b, trials_b)` without floating-point rounding or `u64` overflow.
/// If `trials == 0`, the rate is treated as `0`.
fn cmp_failure_rate(a: (usize, usize), b: (usize, usize)) -> std::cmp::Ordering {
    let (fa, ta) = (a.0 as u128, a.1 as u128);
    let (fb, tb) = (b.0 as u128, b.1 as u128);
    match (ta == 0, tb == 0) {
        (true, true) => std::cmp::Ordering::Equal,
        (true, false) => {
            if fb == 0 {
                std::cmp::Ordering::Equal
            } else {
                std::cmp::Ordering::Less
            }
        }
        (false, true) => {
            if fa == 0 {
                std::cmp::Ordering::Equal
            } else {
                std::cmp::Ordering::Greater
            }
        }
        (false, false) => (fa * tb).cmp(&(fb * ta)),
    }
}

/// Try up to `max_attempts` distinct uncached `threshold`-sized subsets:
/// 1. Earliest `threshold` arrived shares (canonical fast path when no share is poisoned);
/// 2. Newest `threshold` arrived shares (evades early poisoned low-index shares);
/// 3. Disjoint `threshold`-sized arrival chunks;
/// 4. Leave-one-out replacements on the earliest window (rotated by a per-collector offset
///    derived from `session_seed` and `len`), capped to `max_attempts / 4` so the remaining
///    budget is reserved for multi-drop / suspicion-weighted / seeded search;
/// 5. Suspicion-weighted multi-drop subsets (ranking by exact rational failure rate so
///    highest-suspicion shares are excluded first) followed by deterministic session-seeded
///    fallback combinations and bounded DFS.
fn collect_candidate_subsets_by_arrival(
    arrival_order: &[u32],
    threshold: usize,
    failed_subsets: &BTreeSet<Vec<u32>>,
    failure_counts: &BTreeMap<u32, usize>,
    trial_counts: &BTreeMap<u32, usize>,
    session_seed: [u8; 32],
    max_attempts: usize,
) -> Vec<(Vec<u32>, Vec<u32>)> {
    let len = arrival_order.len();
    let mut out = Vec::new();
    if len < threshold || threshold == 0 || max_attempts == 0 {
        return out;
    }
    let mut queued = BTreeSet::new();
    fn push_candidate(
        raw: Vec<u32>,
        failed_subsets: &BTreeSet<Vec<u32>>,
        queued: &mut BTreeSet<Vec<u32>>,
        out: &mut Vec<(Vec<u32>, Vec<u32>)>,
        max_attempts: usize,
    ) -> bool {
        if out.len() >= max_attempts {
            return false;
        }
        let mut key = raw.clone();
        key.sort_unstable();
        if failed_subsets.contains(&key) || !queued.insert(key.clone()) {
            return false;
        }
        out.push((raw, key));
        true
    }

    // 1. Earliest `threshold` shares (fast path).
    push_candidate(
        arrival_order[..threshold].to_vec(),
        failed_subsets,
        &mut queued,
        &mut out,
        max_attempts,
    );
    if len == threshold || out.len() >= max_attempts {
        return out;
    }

    // 2. Newest `threshold` shares (immediately bypasses poisoned shares that arrived first).
    push_candidate(
        arrival_order[(len - threshold)..len].to_vec(),
        failed_subsets,
        &mut queued,
        &mut out,
        max_attempts,
    );
    if out.len() >= max_attempts {
        return out;
    }

    // 3. Disjoint `threshold`-sized chunks from arrival order.
    let mut start = 0;
    while start + threshold <= len && out.len() < max_attempts {
        push_candidate(
            arrival_order[start..(start + threshold)].to_vec(),
            failed_subsets,
            &mut queued,
            &mut out,
            max_attempts,
        );
        start += threshold;
    }
    if out.len() >= max_attempts {
        return out;
    }

    // 4. Leave-one-out replacements using newest extra shares on the earliest window,
    //    starting from a per-collector rotated offset so no arrival position is shielded,
    //    and explicitly capped at `max_attempts / 4` so multi-drop/suspicion search keeps 3/4 budget.
    let rot = (u64::from_le_bytes(session_seed[0..8].try_into().unwrap()) as usize
        ^ len.wrapping_mul(31))
        % threshold;
    let loo_cap = (out.len() + (max_attempts / 4)).min(max_attempts);
    'loo: for extra in (threshold..len).rev() {
        for step in 0..threshold {
            if out.len() >= loo_cap {
                break 'loo;
            }
            let drop_idx = (rot + step) % threshold;
            let mut sub: Vec<u32> = arrival_order[..threshold].to_vec();
            sub[drop_idx] = arrival_order[extra];
            push_candidate(sub, failed_subsets, &mut queued, &mut out, loo_cap);
        }
    }
    if out.len() >= max_attempts {
        return out;
    }

    // 5a. Suspicion-weighted multi-drop search: rank ascending by exact rational failure rate
    //     `fail_count / trial_count` (breaking ties by preferring newer arrivals), so
    //     highest-suspicion shares sit in the tail and are excluded first.
    let mut ranked: Vec<(usize, usize, usize, u32)> = arrival_order
        .iter()
        .enumerate()
        .map(|(pos, &idx)| {
            let fails = failure_counts.get(&idx).copied().unwrap_or(0);
            let trials = trial_counts.get(&idx).copied().unwrap_or(0);
            (fails, trials, len - pos, idx)
        })
        .collect();
    ranked.sort_unstable_by(|a, b| {
        cmp_failure_rate((a.0, a.1), (b.0, b.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
    });
    let by_suspicion: Vec<u32> = ranked.into_iter().map(|(_, _, _, idx)| idx).collect();
    push_candidate(
        by_suspicion[..threshold].to_vec(),
        failed_subsets,
        &mut queued,
        &mut out,
        max_attempts,
    );

    // Multi-drop (2-swap) around the suspicion-ordered window: replace the highest-suspicion
    // pair inside `by_suspicion[..threshold]` with lower-suspicion/extra shares from the tail.
    if threshold >= 2 && len >= threshold + 2 {
        let mut drops = 0usize;
        let mut probes = 0usize;
        let max_multi = ((max_attempts - out.len()) / 2).max(1);
        let max_probes = max_attempts.saturating_mul(16);
        'multi: for d1 in (0..threshold).rev() {
            for d2 in (0..d1).rev() {
                if out.len() >= max_attempts || drops >= max_multi || probes >= max_probes {
                    break 'multi;
                }
                probes += 1;
                let e1 = by_suspicion[threshold + (drops % (len - threshold))];
                let e2 = by_suspicion[threshold + ((drops + 1) % (len - threshold))];
                if e1 == e2 {
                    continue;
                }
                let mut sub = by_suspicion[..threshold].to_vec();
                sub[d1] = e1;
                sub[d2] = e2;
                if push_candidate(sub, failed_subsets, &mut queued, &mut out, max_attempts) {
                    drops += 1;
                }
            }
        }
    }
    if out.len() >= max_attempts {
        return out;
    }

    // 5b. Deterministic session-seeded fallback combinations (partial Fisher-Yates shuffle over
    //     `arrival_order`) so arbitrary poisoned placements (e.g. inside `[n - t, t - 1]`) are
    //     escaped without exhausting budget on single-drop probes.
    let salt = ((len as u64) << 32) ^ (threshold as u64);
    let mut rng = SplitMix64::from_seed(session_seed, salt);
    let mut scratch = arrival_order.to_vec();
    let max_draws = max_attempts.saturating_mul(16);
    for _ in 0..max_draws {
        if out.len() >= max_attempts {
            break;
        }
        scratch.copy_from_slice(arrival_order);
        for i in 0..threshold {
            let j = i + (rng.next_u64() as usize % (len - i));
            scratch.swap(i, j);
        }
        push_candidate(
            scratch[..threshold].to_vec(),
            failed_subsets,
            &mut queued,
            &mut out,
            max_attempts,
        );
    }
    if out.len() >= max_attempts {
        return out;
    }

    // 5c. Fill any remaining budget with bounded DFS ordered newest-first.
    let pos_order: Vec<usize> = (0..len).rev().collect();
    let mut cur = Vec::with_capacity(threshold);
    fn dfs_collect(
        pos_order: &[usize],
        arrival_order: &[u32],
        start: usize,
        need: usize,
        cur: &mut Vec<u32>,
        failed_subsets: &BTreeSet<Vec<u32>>,
        queued: &mut BTreeSet<Vec<u32>>,
        out: &mut Vec<(Vec<u32>, Vec<u32>)>,
        max_attempts: usize,
    ) {
        if out.len() >= max_attempts {
            return;
        }
        if need == 0 {
            let mut key = cur.clone();
            key.sort_unstable();
            if !failed_subsets.contains(&key) && queued.insert(key.clone()) {
                out.push((cur.clone(), key));
            }
            return;
        }
        if pos_order.len() - start < need {
            return;
        }
        for i in start..=(pos_order.len() - need) {
            cur.push(arrival_order[pos_order[i]]);
            dfs_collect(
                pos_order,
                arrival_order,
                i + 1,
                need - 1,
                cur,
                failed_subsets,
                queued,
                out,
                max_attempts,
            );
            cur.pop();
            if out.len() >= max_attempts {
                return;
            }
        }
    }
    dfs_collect(
        &pos_order,
        arrival_order,
        0,
        threshold,
        &mut cur,
        failed_subsets,
        &mut queued,
        &mut out,
        max_attempts,
    );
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
    #[error("reveal session already registered with different ciphertext for epoch={epoch} height={height}")]
    SessionAlreadyRegistered { epoch: u64, height: u64 },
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
    height: u64,
    pair_digest: Hash32,
    pk: EddyV2PublicKey,
    agg_ct: EddyV2Ciphertext,
    ct_digest: Hash32,
    threshold: usize,
    share_commitments: BTreeMap<u32, Hash32>,
    combine_mode: ShareCombineMode,
    /// Strictly deduplicated valid shares keyed by `validator_index`.
    shares: BTreeMap<u32, EddyV2DecryptShare>,
    /// Arrival order of distinct valid `validator_index` values (decoupled from ascending index).
    arrival_order: Vec<u32>,
    /// Sorted `validator_index` subsets already proven to fail decryption in this session.
    failed_subsets: BTreeSet<Vec<u32>>,
    /// FIFO insertion order corresponding to `failed_subsets` for bounded eviction.
    failed_subsets_order: VecDeque<Vec<u32>>,
    /// Per-validator participation count in failed decryption subsets (for suspicion weighting).
    failure_counts: BTreeMap<u32, usize>,
    /// Per-validator trial participation count (paired with `failure_counts` for rational rate).
    trial_counts: BTreeMap<u32, usize>,
    /// Cached exact batch sum `W` once `threshold` valid shares have been combined.
    recovered_sum: Option<u64>,
}

impl RevealSession {
    fn record_failed_subset(&mut self, sorted_key: Vec<u32>) {
        if self.failed_subsets.contains(&sorted_key) {
            return;
        }
        for &idx in &sorted_key {
            *self.failure_counts.entry(idx).or_insert(0) += 1;
            *self.trial_counts.entry(idx).or_insert(0) += 1;
        }
        while self.failed_subsets.len() >= MAX_FAILED_SUBSET_CACHE {
            let Some(oldest) = self.failed_subsets_order.pop_front() else {
                break;
            };
            self.failed_subsets.remove(&oldest);
            for &idx in &oldest {
                if let Some(cnt) = self.failure_counts.get_mut(&idx) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        self.failure_counts.remove(&idx);
                    }
                }
                if let Some(tcnt) = self.trial_counts.get_mut(&idx) {
                    *tcnt = tcnt.saturating_sub(1);
                    if *tcnt == 0 {
                        self.trial_counts.remove(&idx);
                    }
                }
            }
        }
        self.failed_subsets.insert(sorted_key.clone());
        self.failed_subsets_order.push_back(sorted_key);
    }

    fn session_seed(&self, collector_secret: &[u8; 32]) -> Hash32 {
        let mut buf = Zeroizing::new([0u8; 112]);
        buf[0..32].copy_from_slice(collector_secret);
        buf[32..64].copy_from_slice(&self.ct_digest);
        buf[64..72].copy_from_slice(&self.epoch.to_le_bytes());
        buf[72..80].copy_from_slice(&self.height.to_le_bytes());
        buf[80..112].copy_from_slice(&self.pair_digest);
        blake3_hash(b"penumbra2-eddy-v2-reveal-seed-v2", &*buf)
    }
}

/// Bounded post-finality streaming collector for `FlowDecryptShare` messages.
#[derive(Clone)]
pub struct FlowDecryptCollector {
    config: EddyV2EpochConfig,
    collector_secret: Zeroizing<[u8; 32]>,
    max_heights: usize,
    max_pairs_per_height: usize,
    sessions: BTreeMap<(u64, u64, Hash32), RevealSession>,
    /// Ordered set of active `(epoch, height)` keys for deterministic oldest-height eviction.
    tracked_heights: BTreeSet<(u64, u64)>,
}

impl std::fmt::Debug for FlowDecryptCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlowDecryptCollector")
            .field("config", &self.config)
            .field("collector_secret", &"[REDACTED]")
            .field("max_heights", &self.max_heights)
            .field("max_pairs_per_height", &self.max_pairs_per_height)
            .field("sessions_len", &self.sessions.len())
            .field("tracked_heights_len", &self.tracked_heights.len())
            .finish()
    }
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

    #[cfg(test)]
    pub(crate) fn new_with_secret(config: EddyV2EpochConfig, secret: [u8; 32]) -> Self {
        let mut c = Self::new(config);
        c.collector_secret = Zeroizing::new(secret);
        c
    }

    /// Create a new collector with explicit height/pair retention caps (used in tests).
    pub fn with_limits(
        config: EddyV2EpochConfig,
        max_heights: usize,
        max_pairs_per_height: usize,
    ) -> Self {
        let mut collector_secret = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *collector_secret);
        Self {
            config,
            collector_secret,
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

        let ct_digest = spec.agg_ct.digest();
        let key = (spec.epoch, spec.height, spec.pair_digest);
        if let Some(existing) = self.sessions.get(&key) {
            if existing.ct_digest == ct_digest {
                return Ok(());
            }
            return Err(RevealError::SessionAlreadyRegistered {
                epoch: spec.epoch,
                height: spec.height,
            });
        }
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

        self.sessions.insert(
            key,
            RevealSession {
                epoch: spec.epoch,
                height: spec.height,
                pair_digest: spec.pair_digest,
                pk: spec.pk,
                agg_ct: spec.agg_ct,
                ct_digest,
                threshold: spec.threshold,
                share_commitments: spec.share_commitments,
                combine_mode: spec.combine_mode,
                shares: BTreeMap::new(),
                arrival_order: Vec::new(),
                failed_subsets: BTreeSet::new(),
                failed_subsets_order: VecDeque::new(),
                failure_counts: BTreeMap::new(),
                trial_counts: BTreeMap::new(),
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
            session.arrival_order.push(validator_index);
            return Ok(RevealOutcome::AlreadyCompleted {
                validator_index,
                batch_sum,
            });
        }

        // Admit share into deduplicated map and track arrival order separately.
        session.shares.insert(validator_index, share);
        session.arrival_order.push(validator_index);
        let valid_count = session.shares.len();

        if valid_count < session.threshold {
            return Ok(RevealOutcome::Admitted {
                validator_index,
                valid_count,
                threshold: session.threshold,
            });
        }

        // Threshold reached! Try uncached `threshold`-sized subsets ordered by arrival time
        // (earliest, newest, disjoint chunks, leave-one-out, bounded newest-first DFS).
        let commits: Vec<(u32, Hash32)> = session
            .share_commitments
            .iter()
            .map(|(&idx, &c)| (idx, c))
            .collect();
        let session_seed = session.session_seed(&self.collector_secret);
        let candidate_subsets = collect_candidate_subsets_by_arrival(
            &session.arrival_order,
            session.threshold,
            &session.failed_subsets,
            &session.failure_counts,
            &session.trial_counts,
            session_seed,
            MAX_REVEAL_SUBSET_ATTEMPTS,
        );
        let mut recovered = None;
        let mut last_err = None;
        for (idxs, sorted_key) in candidate_subsets {
            let selected: Vec<EddyV2DecryptShare> =
                idxs.into_iter().map(|i| session.shares[&i].clone()).collect();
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
                Err(e @ EddyV2Error::InvalidParams(_)) => {
                    // Configuration/parameter errors are not attributable to validator shares.
                    last_err = Some(e);
                }
                Err(e) => {
                    session.record_failed_subset(sorted_key);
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
    let q = 1u128 << 64;
    let d128 = scaled_delta as u128;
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
        let params = EddyV2Params {
            d: 4,
            delta: 1u64 << 32,
            max_batch: 8,
            max_signers: 4,
            secret_bound: 1,
            pk_noise_bound: 4,
            r_bound: 1,
            e1_bound: 4,
            e2_bound: 8,
            smudge_bound: 1u64 << 16,
        };
        let mut rng = StdRng::seed_from_u64(0xE4_0010);
        let (pk, sk_shares) =
            keygen_simulated_for_tests(&params, 3, 4, 0, &mut rng).expect("keygen");
        // For indices [0, 1, 3], x = [1, 2, 4], common_den = 3 so 2^64 % scaled_delta != 0.
        let (common_den, _coeffs) = integer_lagrange_weights_at_zero(&[0, 1, 3]).unwrap();
        assert_eq!(common_den, 3);
        let q = 1u128 << 64;
        let scaled_delta = common_den * (params.delta as u128);
        assert_ne!(q % scaled_delta, 0);
        let max_exclusive = ((q - (scaled_delta / 2)) / scaled_delta) as u64;

        // Craft zero ciphertext, then shift c2 by max_exclusive * delta so value == max_exclusive.
        let mut ct = encrypt(&pk, 0, &mut rng).expect("encrypt 0");
        ct.c2 = ct.c2.wrapping_add(max_exclusive.wrapping_mul(params.delta));
        let shares: Vec<EddyV2DecryptShare> = [0usize, 1, 3]
            .into_iter()
            .map(|i| pre_decrypt_with_rng(&params, &sk_shares[i], &ct, &mut rng).unwrap())
            .collect();
        assert!(matches!(
            decrypt_lagrange_cleared(&params, &ct, &shares, 3),
            Err(EddyV2Error::PlaintextOutOfRange { value, max_exclusive: me })
                if value >= me && me == max_exclusive
        ));
    }

    #[test]
    fn decrypt_lagrange_cleared_accepts_u32_max_when_common_den_is_one() {
        let params = EddyV2Params {
            d: 4,
            delta: 1u64 << 32,
            max_batch: 8,
            max_signers: 4,
            secret_bound: 1,
            pk_noise_bound: 4,
            r_bound: 1,
            e1_bound: 4,
            e2_bound: 8,
            smudge_bound: 1u64 << 16,
        };
        let mut rng = StdRng::seed_from_u64(0xE4_0011);
        let (pk, sk_shares) =
            keygen_simulated_for_tests(&params, 3, 4, 0, &mut rng).expect("keygen");
        // For indices [0, 1, 2], x = [1, 2, 3], common_den == 1.
        let (common_den, _coeffs) = integer_lagrange_weights_at_zero(&[0, 1, 2]).unwrap();
        assert_eq!(common_den, 1);
        let mut ct = encrypt(&pk, 0, &mut rng).expect("encrypt 0");
        ct.c2 = ct.c2.wrapping_add((u32::MAX as u64).wrapping_mul(params.delta));
        let shares: Vec<EddyV2DecryptShare> = (0..3)
            .map(|i| pre_decrypt_with_rng(&params, &sk_shares[i], &ct, &mut rng).unwrap())
            .collect();
        assert_eq!(
            decrypt_lagrange_cleared(&params, &ct, &shares, 3),
            Ok(u32::MAX as u64)
        );
    }

    #[test]
    fn high_threshold_recovers_with_two_poisoned_low_index_shares() {
        let epoch = 11u64;
        let height = 77u64;
        let pair = test_pair();
        let threshold = 31usize;
        let committee = 33usize;
        let params = EddyV2Params {
            d: 4,
            delta: 1u64 << 32,
            max_batch: 4,
            max_signers: committee,
            secret_bound: 1,
            pk_noise_bound: 4,
            r_bound: 1,
            e1_bound: 4,
            e2_bound: 8,
            smudge_bound: 1u64 << 14,
        };
        let mut rng = StdRng::seed_from_u64(0xE4_0012);
        // Additive/pre-weighted mode with exact additive shares avoids O(n!) Lagrange coeff blowup
        // at threshold=31 while exercising the exact same subset selection path in FlowDecryptCollector.
        let (pk, _shamir_shares) =
            keygen_simulated_for_tests(&params, threshold, committee, epoch, &mut rng)
                .expect("keygen");
        // Build additive share commitments matching the exact `secret_eval` sum of `threshold`
        // honest shares by generating additive shares of zero + honest partials via additive mode.
        let swaps = [1_234u64, 5_678u64];
        let expected_sum: u64 = swaps.iter().sum();
        let cts: Vec<_> = swaps.iter().map(|&v| encrypt(&pk, v, &mut rng).unwrap()).collect();
        let agg_ct = aggregate(&params, &cts).unwrap();
        let ct_digest = agg_ct.digest();

        // Use a valid key with 1-of-committee additive share for testing subset selection:
        // create `committee` shares where indices 2..33 each contribute an honest additive partial
        // such that any 31 honest shares sum to `c2 - delta * expected_sum`, while indices 0 & 1
        // are commitment-valid poisoned shares.
        let target_inner = agg_ct.c2.wrapping_sub(expected_sum.wrapping_mul(params.delta));
        let per_honest = target_inner / (threshold as u64);
        let rem_honest = target_inner % (threshold as u64);

        let mut commitments = BTreeMap::new();
        let mut wire_shares = Vec::with_capacity(committee);
        for idx in 0..committee {
            let sk_commit = blake3_hash(b"test-sk-commit", &idx.to_le_bytes());
            commitments.insert(idx as u32, sk_commit);
            let partial = if idx < 2 {
                // Commitment-valid wildly poisoned low-index share.
                0x5555_5555_5555_5555u64
            } else if idx == 2 {
                per_honest.wrapping_add(rem_honest)
            } else {
                per_honest
            };
            let commitment = EddyV2DecryptShare::compute_commitment(
                &pk.key_id,
                epoch,
                idx as u32,
                &ct_digest,
                &sk_commit,
                partial,
            );
            let share_digest = EddyV2DecryptShare::compute_digest(
                &pk.key_id,
                epoch,
                idx as u32,
                &ct_digest,
                partial,
                &commitment,
            );
            let bytes = EddyV2DecryptShare {
                validator_index: idx as u32,
                epoch,
                key_id: pk.key_id,
                ct_digest,
                partial,
                commitment,
                share_digest,
            }
            .to_postcard_bytes()
            .unwrap();
            wire_shares.push(bytes);
        }

        let mut collector = FlowDecryptCollector::new(EddyV2EpochConfig {
            activation_epoch: Some(epoch),
        });
        collector
            .register_session(RevealSessionSpec {
                epoch,
                height,
                pair_digest: pair,
                pk,
                agg_ct,
                threshold,
                share_commitments: commitments,
                combine_mode: ShareCombineMode::AdditiveOrPreWeighted,
            })
            .unwrap();

        // Admit the 2 poisoned low-index shares FIRST.
        for idx in 0..2 {
            assert!(matches!(
                collector.admit_share_bytes(Some(idx), epoch, height, pair, &wire_shares[idx]),
                Ok(RevealOutcome::Admitted { .. })
            ));
        }
        // Admit 28 honest shares (indices 2..30): total 30 < threshold (31).
        for idx in 2..30 {
            assert!(matches!(
                collector.admit_share_bytes(Some(idx), epoch, height, pair, &wire_shares[idx]),
                Ok(RevealOutcome::Admitted { .. })
            ));
        }
        // Shares 30 and 31 bring totals to 31 and 32: every threshold subset still contains >= 1 poisoned share.
        for idx in 30..32 {
            assert!(matches!(
                collector.admit_share_bytes(Some(idx), epoch, height, pair, &wire_shares[idx]),
                Err(RevealError::DecryptFailed(_))
            ));
        }
        // When the 31st honest share (idx 32) arrives, arrival-ordered newest subset [2..33] succeeds!
        assert_eq!(
            collector.admit_share_bytes(Some(32), epoch, height, pair, &wire_shares[32]),
            Ok(RevealOutcome::Completed {
                validator_index: 32,
                batch_sum: expected_sum,
                shares_used: threshold,
            })
        );
    }

    fn run_mid_window_two_poisoned_case(
        committee: usize,
        threshold: usize,
        poisoned: [usize; 2],
        seed: u64,
    ) {
        let epoch = 15u64;
        let height = 100u64 + committee as u64;
        let pair = test_pair();
        assert!(poisoned[0] >= committee - threshold && poisoned[0] < threshold);
        assert!(poisoned[1] >= committee - threshold && poisoned[1] < threshold);
        assert_ne!(poisoned[0], poisoned[1]);

        let params = EddyV2Params {
            d: 4,
            delta: 1u64 << 32,
            max_batch: 4,
            max_signers: committee,
            secret_bound: 1,
            pk_noise_bound: 4,
            r_bound: 1,
            e1_bound: 4,
            e2_bound: 8,
            smudge_bound: 1u64 << 14,
        };
        let mut rng = StdRng::seed_from_u64(seed);
        let (pk, _shamir_shares) =
            keygen_simulated_for_tests(&params, threshold, committee, epoch, &mut rng)
                .expect("keygen");
        let swaps = [2_000u64, 3_500u64];
        let expected_sum: u64 = swaps.iter().sum();
        let cts: Vec<_> = swaps
            .iter()
            .map(|&v| encrypt(&pk, v, &mut rng).unwrap())
            .collect();
        let mut agg_ct = aggregate(&params, &cts).unwrap();

        // Construct committee shares where every honest validator holds an equal additive share
        // summing over any `threshold` honest shares to `c2 - delta * expected_sum`.
        let raw_inner = agg_ct.c2.wrapping_sub(expected_sum.wrapping_mul(params.delta));
        let rem = raw_inner % (threshold as u64);
        if rem != 0 {
            agg_ct.c2 = agg_ct.c2.wrapping_add((threshold as u64) - rem);
        }
        let ct_digest = agg_ct.digest();
        let target_inner = agg_ct.c2.wrapping_sub(expected_sum.wrapping_mul(params.delta));
        assert_eq!(target_inner % (threshold as u64), 0);
        let per_honest = target_inner / (threshold as u64);

        let mut commitments = BTreeMap::new();
        let mut wire_shares = Vec::with_capacity(committee);
        for idx in 0..committee {
            let sk_commit = blake3_hash(b"test-mid-sk-commit", &idx.to_le_bytes());
            commitments.insert(idx as u32, sk_commit);
            let partial = if idx == poisoned[0] || idx == poisoned[1] {
                0x5555_5555_5555_5555u64
            } else {
                per_honest
            };
            let commitment = EddyV2DecryptShare::compute_commitment(
                &pk.key_id,
                epoch,
                idx as u32,
                &ct_digest,
                &sk_commit,
                partial,
            );
            let share_digest = EddyV2DecryptShare::compute_digest(
                &pk.key_id,
                epoch,
                idx as u32,
                &ct_digest,
                partial,
                &commitment,
            );
            let bytes = EddyV2DecryptShare {
                validator_index: idx as u32,
                epoch,
                key_id: pk.key_id,
                ct_digest,
                partial,
                commitment,
                share_digest,
            }
            .to_postcard_bytes()
            .unwrap();
            wire_shares.push(bytes);
        }

        let mut collector = FlowDecryptCollector::new(EddyV2EpochConfig {
            activation_epoch: Some(epoch),
        });
        collector
            .register_session(RevealSessionSpec {
                epoch,
                height,
                pair_digest: pair,
                pk,
                agg_ct,
                threshold,
                share_commitments: commitments,
                combine_mode: ShareCombineMode::AdditiveOrPreWeighted,
            })
            .unwrap();

        let mut recovered = None;
        for idx in 0..committee {
            match collector.admit_share_bytes(Some(idx), epoch, height, pair, &wire_shares[idx]) {
                Ok(RevealOutcome::Completed { batch_sum, .. }) => {
                    recovered = Some(batch_sum);
                    break;
                }
                Ok(RevealOutcome::Admitted { .. }) => {}
                Err(RevealError::DecryptFailed(_)) => {}
                other => panic!("unexpected outcome at idx {idx}: {other:?}"),
            }
        }
        assert_eq!(
            recovered,
            Some(expected_sum),
            "failed to recover n={committee}, t={threshold} with poisoned={poisoned:?}"
        );
    }

    #[test]
    fn mid_window_two_poisoned_shares_recover_for_46_31_and_64_43() {
        run_mid_window_two_poisoned_case(46, 31, [15, 25], 0xE4_0046);
        run_mid_window_two_poisoned_case(64, 43, [21, 35], 0xE4_0064);
    }

    #[test]
    fn failed_subsets_cache_evicts_fifo_past_cap() {
        let epoch = 1u64;
        let height = 2u64;
        let pair = test_pair();
        let (pk, _sk_shares, agg_ct, commitments, _sum, _rng) =
            setup_4node_t3_fixture(0xE4_0099, epoch, &[10]);
        let mut collector = FlowDecryptCollector::new(EddyV2EpochConfig {
            activation_epoch: Some(epoch),
        });
        collector
            .register_session(RevealSessionSpec {
                epoch,
                height,
                pair_digest: pair,
                pk,
                agg_ct,
                threshold: 3,
                share_commitments: commitments,
                combine_mode: ShareCombineMode::LagrangeDynamic,
            })
            .unwrap();
        let session = collector.sessions.get_mut(&(epoch, height, pair)).unwrap();

        for i in 0..(MAX_FAILED_SUBSET_CACHE + 5) {
            session.record_failed_subset(vec![i as u32]);
        }
        assert_eq!(session.failed_subsets.len(), MAX_FAILED_SUBSET_CACHE);
        assert_eq!(session.failed_subsets_order.len(), MAX_FAILED_SUBSET_CACHE);
        // First 5 entries evicted FIFO; newest MAX_FAILED_SUBSET_CACHE entries retained.
        for i in 0..5 {
            assert!(!session.failed_subsets.contains(&vec![i as u32]));
        }
        for i in 5..(MAX_FAILED_SUBSET_CACHE + 5) {
            assert!(session.failed_subsets.contains(&vec![i as u32]));
        }
        // Re-inserting an evicted entry succeeds and evicts entry 5.
        session.record_failed_subset(vec![0]);
        assert_eq!(session.failed_subsets.len(), MAX_FAILED_SUBSET_CACHE);
        assert!(session.failed_subsets.contains(&vec![0]));
        assert!(!session.failed_subsets.contains(&vec![5]));
        // Exact conservation: evicted entries have their counts decremented and removed at 0.
        assert_eq!(session.failure_counts.get(&0), Some(&1));
        assert_eq!(session.trial_counts.get(&0), Some(&1));
        assert_eq!(session.failure_counts.get(&5), None);
        assert_eq!(session.trial_counts.get(&5), None);
        assert_eq!(session.failure_counts.len(), MAX_FAILED_SUBSET_CACHE);
        assert_eq!(session.trial_counts.len(), MAX_FAILED_SUBSET_CACHE);
    }

    #[test]
    fn collector_secret_varies_probe_sequence_and_is_redacted_in_debug() {
        let epoch = 4u64;
        let height = 10u64;
        let pair = test_pair();
        let (pk, _sk, agg_ct, commitments, _sum, _rng) =
            setup_4node_t3_fixture(0xE4_00A1, epoch, &[10]);
        let cfg = EddyV2EpochConfig {
            activation_epoch: Some(epoch),
        };
        let c1 = FlowDecryptCollector::new_with_secret(cfg, [0x11; 32]);
        let c2 = FlowDecryptCollector::new_with_secret(cfg, [0x22; 32]);
        assert!(format!("{c1:?}").contains("[REDACTED]"));

        let mut c1 = c1;
        let mut c2 = c2;
        for c in [&mut c1, &mut c2] {
            c.register_session(RevealSessionSpec {
                epoch,
                height,
                pair_digest: pair,
                pk: pk.clone(),
                agg_ct: agg_ct.clone(),
                threshold: 3,
                share_commitments: commitments.clone(),
                combine_mode: ShareCombineMode::LagrangeDynamic,
            })
            .unwrap();
        }
        let s1 = c1.sessions.get(&(epoch, height, pair)).unwrap();
        let s2 = c2.sessions.get(&(epoch, height, pair)).unwrap();
        let seed1 = s1.session_seed(&c1.collector_secret);
        let seed2 = s2.session_seed(&c2.collector_secret);
        assert_ne!(seed1, seed2);

        let arrival: Vec<u32> = (0..16).collect();
        let empty_set = BTreeSet::new();
        let empty_map = BTreeMap::new();
        let p1 = collect_candidate_subsets_by_arrival(&arrival, 8, &empty_set, &empty_map, &empty_map, seed1, 32);
        let p2 = collect_candidate_subsets_by_arrival(&arrival, 8, &empty_set, &empty_map, &empty_map, seed2, 32);
        assert_ne!(p1, p2);
    }

    #[test]
    fn suspicion_ranking_uses_rational_failure_rate_and_rotates_loo_offset() {
        // Validator 0: 1 failure / 10 trials (10%), Validator 1: 1 failure / 2 trials (50%).
        let arrival: Vec<u32> = vec![0, 1, 2, 3, 4, 5];
        let mut fails = BTreeMap::new();
        let mut trials = BTreeMap::new();
        fails.insert(0, 1);
        trials.insert(0, 10);
        fails.insert(1, 1);
        trials.insert(1, 2);
        let empty_set = BTreeSet::new();

        // Mark early/newest/disjoint chunks as already failed so Step 5a runs cleanly.
        let mut failed = empty_set;
        failed.insert(vec![0, 1, 2]);
        failed.insert(vec![3, 4, 5]);
        let cands = collect_candidate_subsets_by_arrival(&arrival, 3, &failed, &fails, &trials, [0x33; 32], 32);
        // Step 5a must exclude validator 1 (50%) ahead of validator 0 (10%)!
        let pos_drop1 = cands.iter().position(|(_, k)| !k.contains(&1) && k.contains(&0));
        assert!(pos_drop1.is_some());

        // Check that Step 4 leave-one-out drop_idx rotates across different seeds (no shielding).
        let mut first_dropped = BTreeSet::new();
        for seed_byte in 0u8..32 {
            let cs = collect_candidate_subsets_by_arrival(
                &arrival,
                3,
                &failed,
                &BTreeMap::new(),
                &BTreeMap::new(),
                [seed_byte; 32],
                8,
            );
            // First candidate after skipped Steps 1-3 is the first Step 4 LOO replacement on [0,1,2].
            if let Some((_, k)) = cs.first() {
                for idx in 0..3u32 {
                    if !k.contains(&idx) {
                        first_dropped.insert(idx);
                    }
                }
            }
        }
        assert!(first_dropped.len() > 1, "LOO drop_idx should rotate across seeds, got {first_dropped:?}");
    }

    #[test]
    fn register_session_preserves_matching_and_rejects_conflicting_ct() {
        let epoch = 5u64;
        let height = 12u64;
        let pair = test_pair();
        let (pk, sk_shares, agg_ct, commitments, _sum, mut rng) =
            setup_4node_t3_fixture(0xE4_00B2, epoch, &[42]);
        let mut collector = FlowDecryptCollector::new(EddyV2EpochConfig {
            activation_epoch: Some(epoch),
        });
        let spec = RevealSessionSpec {
            epoch,
            height,
            pair_digest: pair,
            pk: pk.clone(),
            agg_ct: agg_ct.clone(),
            threshold: 3,
            share_commitments: commitments.clone(),
            combine_mode: ShareCombineMode::LagrangeDynamic,
        };
        collector.register_session(spec.clone()).unwrap();

        let s0 = pre_decrypt_with_rng(&pk.params, &sk_shares[0], &agg_ct, &mut rng)
            .unwrap()
            .to_postcard_bytes()
            .unwrap();
        assert!(matches!(
            collector.admit_share_bytes(Some(0), epoch, height, pair, &s0),
            Ok(RevealOutcome::Admitted { valid_count: 1, .. })
        ));

        // Duplicate registration with identical ciphertext preserves collected shares.
        collector.register_session(spec).unwrap();
        assert_eq!(collector.valid_share_count(epoch, height, &pair), 1);

        // Conflicting ciphertext for the same (epoch, height, pair_digest) is rejected.
        let mut other_ct = agg_ct;
        other_ct.c2 = other_ct.c2.wrapping_add(1);
        let conflict = RevealSessionSpec {
            epoch,
            height,
            pair_digest: pair,
            pk,
            agg_ct: other_ct,
            threshold: 3,
            share_commitments: commitments,
            combine_mode: ShareCombineMode::LagrangeDynamic,
        };
        assert_eq!(
            collector.register_session(conflict),
            Err(RevealError::SessionAlreadyRegistered { epoch, height })
        );
        assert_eq!(collector.valid_share_count(epoch, height, &pair), 1);
    }

    #[test]
    fn invalid_params_decrypt_error_does_not_increment_failure_counts() {
        let epoch = 6u64;
        let height = 13u64;
        let pair = test_pair();
        let (pk, sk_shares, agg_ct, commitments, _sum, mut rng) =
            setup_4node_t3_fixture(0xE4_00C3, epoch, &[7]);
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
            .unwrap();
        // Force InvalidParams("scaled delta exceeds u64") by setting delta = u64::MAX.
        collector
            .sessions
            .get_mut(&(epoch, height, pair))
            .unwrap()
            .pk
            .params
            .delta = u64::MAX;

        // Use non-contiguous indices [0, 1, 3] so common_den = 3 and 3 * u64::MAX overflows u64.
        for (pos, idx) in [0usize, 1, 3].into_iter().enumerate() {
            let wire = pre_decrypt_with_rng(&pk.params, &sk_shares[idx], &agg_ct, &mut rng)
                .unwrap()
                .to_postcard_bytes()
                .unwrap();
            let res = collector.admit_share_bytes(Some(idx), epoch, height, pair, &wire);
            if pos < 2 {
                assert!(matches!(res, Ok(RevealOutcome::Admitted { .. })));
            } else {
                assert!(
                    matches!(res, Err(RevealError::DecryptFailed(EddyV2Error::InvalidParams(_)))),
                    "unexpected result: {res:?}"
                );
            }
        }
        let session = collector.sessions.get(&(epoch, height, pair)).unwrap();
        assert!(session.failure_counts.is_empty());
        assert!(session.trial_counts.is_empty());
        assert!(session.failed_subsets.is_empty());
    }
}
