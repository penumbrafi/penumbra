//! Shielded DEX Intents & Competing JIT Solver Settlement (`intents`).
//!
//! Actor-risk minimal-kernel design:
//! - Makers lock real shielded `input_amount` of `input_denom` in a deterministic
//!   intent-escrow `PqNote` (`POST /dex/intents/submit`, verified Ligerito HVZK proof).
//! - Competing off-chain JIT solvers (`pd` bots, market makers, or VOC solver desks)
//!   front their own inventory (`fill_output_amount >= min_output_amount` of `output_denom`)
//!   directly to `maker_pq_addr` in a real Ligerito HVZK transaction (`POST /dex/intents/fill`).
//! - Only after the maker's output note is finalized does consensus release the escrowed
//!   input note to `solver_pq_addr` via a real Ligerito HVZK transaction.
//! - Expired or maker-cancelled intents refund `input_amount` back to `maker_pq_addr`
//!   (`POST /dex/intents/cancel`).
//! - Zero protocol bad debt, zero unbacked minting, zero resting LP requirement.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use penumbra_pq_pool::blake3_hash;
use serde::{Deserialize, Serialize};

pub const MAX_DEX_INTENTS: usize = 4_096;
pub const DEFAULT_INTENT_TTL_BLOCKS: u64 = 120;
pub const MAX_INTENT_TTL_BLOCKS: u64 = 600;
const RECENT_FILLS_CAP: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DexIntentStatus {
    Open,
    PendingRelease,
    Filled,
    Cancelled,
    Expired,
    Refunded,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexIntent {
    pub intent_id: String,
    pub maker_pq_addr: String,
    pub input_denom: String,
    pub output_denom: String,
    pub input_amount: u64,
    pub min_output_amount: u64,
    pub created_height: u64,
    pub expiry_height: u64,
    pub escrow_note_hex: String,
    pub escrow_position: u64,
    pub escrow_tx_hash: String,
    #[serde(default)]
    pub cancel_auth_hash_hex: Option<String>,
    #[serde(default)]
    pub maker_memo_ek_hex: Option<String>,
    #[serde(default)]
    pub solver_memo_ek_hex: Option<String>,
    #[serde(default)]
    pub release_note_hex: Option<String>,
    pub status: DexIntentStatus,
    #[serde(default)]
    pub filled_by: Option<String>,
    #[serde(default)]
    pub solver_label: Option<String>,
    #[serde(default)]
    pub fill_output_amount: Option<u64>,
    #[serde(default)]
    pub fill_tx_hash: Option<String>,
    #[serde(default)]
    pub release_tx_hash: Option<String>,
    #[serde(default)]
    pub fill_height: Option<u64>,
    #[serde(default)]
    pub improvement_bps: Option<u64>,
}

impl DexIntent {
    /// Strip sensitive notes, persistent ML-KEM encapsulation keys, and cancel auth commitments
    /// before returning an intent on any public HTTP or snapshot response.
    pub fn redact_for_public(&mut self) {
        self.escrow_note_hex.clear();
        self.release_note_hex = None;
        self.maker_memo_ek_hex = None;
        self.solver_memo_ek_hex = None;
        self.cancel_auth_hash_hex = None;
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolverLeaderboardRow {
    pub solver_label: String,
    pub solver_pq_addr: String,
    pub fills: u64,
    pub volume_input_total: u128,
    pub avg_improvement_bps: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DexIntentSnapshot {
    pub escrow_pq_addr: String,
    pub open_intents: Vec<DexIntent>,
    #[serde(default)]
    pub pending_releases: Vec<DexIntent>,
    #[serde(default)]
    pub expired_unrefunded: Vec<DexIntent>,
    pub recent_fills: Vec<DexIntent>,
    pub total_submitted: u64,
    pub total_filled: u64,
    pub total_cancelled: u64,
    pub avg_improvement_bps: u64,
    pub solvers: Vec<SolverLeaderboardRow>,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DexIntentError {
    #[error("invalid intent: {0}")]
    Invalid(&'static str),
    #[error("intent store at capacity ({MAX_DEX_INTENTS})")]
    CapacityReached,
    #[error("intent {0} already exists")]
    Duplicate(String),
    #[error("intent {0} not found")]
    NotFound(String),
    #[error("intent {0} is not open (status={1:?})")]
    NotOpen(String, DexIntentStatus),
    #[error("intent {0} has expired at height {1}")]
    Expired(String, u64),
    #[error("intent {0} is already being settled")]
    InFlight(String),
    #[error("fill output {got} is below min_output_amount {min}")]
    InsufficientOutput { got: u64, min: u64 },
    #[error("unauthorized cancel: caller does not match maker and intent has not expired")]
    UnauthorizedCancel,
    #[error("io error: {0}")]
    Io(String),
}

pub struct RegisterDexIntentInput {
    pub maker_pq_addr: String,
    pub input_denom: String,
    pub output_denom: String,
    pub input_amount: u64,
    pub min_output_amount: u64,
    pub current_height: u64,
    pub ttl_blocks: Option<u64>,
    pub nonce_hex: String,
    pub escrow_note_hex: String,
    pub escrow_position: u64,
    pub escrow_tx_hash: String,
    pub cancel_auth_hash_hex: Option<String>,
    pub maker_memo_ek_hex: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DexIntentStore {
    #[serde(default)]
    pub intents: BTreeMap<String, DexIntent>,
    #[serde(skip)]
    in_flight: BTreeSet<String>,
    #[serde(skip)]
    pending_registrations: BTreeSet<String>,
    #[serde(default)]
    pub total_submitted: u64,
    #[serde(default)]
    pub total_filled: u64,
    #[serde(default)]
    pub total_cancelled: u64,
    #[serde(default)]
    pub total_improvement_bps: u128,
}

pub fn compute_dex_intent_id(
    maker_pq_addr: &str,
    input_denom: &str,
    output_denom: &str,
    input_amount: u64,
    min_output_amount: u64,
    expiry_height: u64,
    nonce_hex: &str,
) -> String {
    let maker = maker_pq_addr.trim().as_bytes();
    let input_d = input_denom.trim().as_bytes();
    let output_d = output_denom.trim().as_bytes();
    let nonce = nonce_hex.trim().as_bytes();
    let mut preimage = Vec::with_capacity(
        maker.len() + input_d.len() + output_d.len() + nonce.len() + 4 * 4 + 24,
    );
    preimage.extend_from_slice(&(maker.len() as u32).to_le_bytes());
    preimage.extend_from_slice(maker);
    preimage.extend_from_slice(&(input_d.len() as u32).to_le_bytes());
    preimage.extend_from_slice(input_d);
    preimage.extend_from_slice(&(output_d.len() as u32).to_le_bytes());
    preimage.extend_from_slice(output_d);
    preimage.extend_from_slice(&input_amount.to_le_bytes());
    preimage.extend_from_slice(&min_output_amount.to_le_bytes());
    preimage.extend_from_slice(&expiry_height.to_le_bytes());
    preimage.extend_from_slice(&(nonce.len() as u32).to_le_bytes());
    preimage.extend_from_slice(nonce);
    hex::encode(blake3_hash(b"penumbra2-dex-intent-id-v2", &preimage))
}

impl DexIntentStore {
    #[cfg(test)]
    pub fn load_or_init(path: &Path) -> Self {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    /// Strictly load from disk; returns an empty store only when the file does not exist.
    pub fn load_strict(path: &Path) -> Result<Self, DexIntentError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            match std::fs::metadata(path) {
                Ok(meta) => {
                    let mode = meta.permissions().mode() & 0o777;
                    if (mode & 0o077) != 0 {
                        return Err(DexIntentError::Io(format!(
                            "refusing to load {} with overly permissive mode {:o}; expected 0600",
                            path.display(),
                            mode
                        )));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
                Err(e) => {
                    return Err(DexIntentError::Io(format!(
                        "stat dex_intents at {}: {e}",
                        path.display()
                    )));
                }
            }
        }
        match std::fs::read_to_string(path) {
            Ok(raw) => serde_json::from_str(&raw)
                .map_err(|e| DexIntentError::Io(format!("corrupt dex_intents at {}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(DexIntentError::Io(format!("read dex_intents at {}: {e}", path.display()))),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), DexIntentError> {
        use std::io::Write as _;
        static SAVE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let parent_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !parent_dir.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent_dir);
        }
        let seq = SAVE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = path.with_extension(format!("json.{}.{}.tmp", std::process::id(), seq));
        let bytes =
            serde_json::to_vec_pretty(self).map_err(|e| DexIntentError::Io(e.to_string()))?;
        let res = (|| -> std::io::Result<()> {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp, path)?;
            let dir_path = if parent_dir.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent_dir
            };
            #[cfg(unix)]
            {
                let dir = std::fs::File::open(dir_path)?;
                dir.sync_all()?;
            }
            #[cfg(not(unix))]
            {
                if let Ok(dir) = std::fs::File::open(dir_path) {
                    let _ = dir.sync_all();
                }
            }
            Ok(())
        })();
        if let Err(e) = res {
            let _ = std::fs::remove_file(&tmp);
            return Err(DexIntentError::Io(e.to_string()));
        }
        Ok(())
    }

    /// Prune oldest closed intents when approaching `MAX_DEX_INTENTS` so live nodes stay bounded.
    fn prune_closed_if_needed(&mut self) {
        if self.intents.len() < MAX_DEX_INTENTS {
            return;
        }
        let mut closed: Vec<(u64, String)> = self
            .intents
            .iter()
            .filter(|(_, it)| {
                matches!(
                    it.status,
                    DexIntentStatus::Filled
                        | DexIntentStatus::Cancelled
                        | DexIntentStatus::Refunded
                )
            })
            .map(|(id, it)| (it.fill_height.unwrap_or(it.created_height), id.clone()))
            .collect();
        closed.sort();
        let to_drop = (self.intents.len() + 1).saturating_sub(MAX_DEX_INTENTS);
        for (_, id) in closed.into_iter().take(to_drop) {
            self.intents.remove(&id);
        }
    }

    /// Validate intent registration invariants without mutating state (call before locking escrow on-chain).
    pub fn precheck_register_intent(&self, input: &RegisterDexIntentInput) -> Result<String, DexIntentError> {
        if input.input_amount == 0 || input.min_output_amount == 0 {
            return Err(DexIntentError::Invalid("amounts must be greater than zero"));
        }
        let in_d = input.input_denom.trim();
        let out_d = input.output_denom.trim();
        if in_d.is_empty() || out_d.is_empty() || in_d.eq_ignore_ascii_case(out_d) {
            return Err(DexIntentError::Invalid(
                "input_denom and output_denom must be non-empty and distinct",
            ));
        }
        let ttl = input.ttl_blocks.unwrap_or(DEFAULT_INTENT_TTL_BLOCKS);
        if ttl == 0 || ttl > MAX_INTENT_TTL_BLOCKS {
            return Err(DexIntentError::Invalid("ttl_blocks must be within 1..=600"));
        }
        let closed_count = self
            .intents
            .values()
            .filter(|it| {
                matches!(
                    it.status,
                    DexIntentStatus::Filled
                        | DexIntentStatus::Cancelled
                        | DexIntentStatus::Refunded
                )
            })
            .count();
        if self
            .intents
            .len()
            .saturating_sub(closed_count)
            .saturating_add(self.pending_registrations.len())
            >= MAX_DEX_INTENTS
        {
            return Err(DexIntentError::CapacityReached);
        }
        let expiry_height = input.current_height.saturating_add(ttl);
        let intent_id = compute_dex_intent_id(
            &input.maker_pq_addr,
            in_d,
            out_d,
            input.input_amount,
            input.min_output_amount,
            expiry_height,
            &input.nonce_hex,
        );
        if self.intents.contains_key(&intent_id)
            || self.pending_registrations.contains(&intent_id)
        {
            return Err(DexIntentError::Duplicate(intent_id));
        }
        Ok(intent_id)
    }

    /// Atomically reserve capacity and a fixed `(intent_id, expiry_height)` before submitting
    /// the maker's escrow transaction on-chain. Caller MUST pair with `register_intent_reserved`
    /// or `release_register_reservation`.
    pub fn reserve_register_intent(
        &mut self,
        input: &RegisterDexIntentInput,
    ) -> Result<(String, u64), DexIntentError> {
        let intent_id = self.precheck_register_intent(input)?;
        let ttl = input.ttl_blocks.unwrap_or(DEFAULT_INTENT_TTL_BLOCKS);
        let expiry_height = input.current_height.saturating_add(ttl);
        self.pending_registrations.insert(intent_id.clone());
        Ok((intent_id, expiry_height))
    }

    pub fn release_register_reservation(&mut self, intent_id: &str) {
        self.pending_registrations.remove(intent_id.trim());
    }

    /// Register a previously reserved intent using the exact `expiry_height` from
    /// `reserve_register_intent`.
    pub fn register_intent_reserved(
        &mut self,
        reserved_intent_id: &str,
        reserved_expiry_height: u64,
        input: RegisterDexIntentInput,
    ) -> Result<DexIntent, DexIntentError> {
        self.pending_registrations.remove(reserved_intent_id.trim());
        let in_d = input.input_denom.trim();
        let out_d = input.output_denom.trim();
        let intent_id = compute_dex_intent_id(
            &input.maker_pq_addr,
            in_d,
            out_d,
            input.input_amount,
            input.min_output_amount,
            reserved_expiry_height,
            &input.nonce_hex,
        );
        if intent_id != reserved_intent_id.trim() {
            return Err(DexIntentError::Invalid("reserved intent id mismatch"));
        }
        self.prune_closed_if_needed();
        if self.intents.len() >= MAX_DEX_INTENTS {
            return Err(DexIntentError::CapacityReached);
        }
        if self.intents.contains_key(&intent_id) {
            return Err(DexIntentError::Duplicate(intent_id));
        }
        let intent = DexIntent {
            intent_id: intent_id.clone(),
            maker_pq_addr: input.maker_pq_addr.trim().to_string(),
            input_denom: in_d.to_string(),
            output_denom: out_d.to_string(),
            input_amount: input.input_amount,
            min_output_amount: input.min_output_amount,
            created_height: input.current_height,
            expiry_height: reserved_expiry_height,
            escrow_note_hex: input.escrow_note_hex,
            escrow_position: input.escrow_position,
            escrow_tx_hash: input.escrow_tx_hash,
            cancel_auth_hash_hex: input.cancel_auth_hash_hex.map(|s| s.trim().to_ascii_lowercase()),
            maker_memo_ek_hex: input.maker_memo_ek_hex.map(|s| s.trim().to_ascii_lowercase()),
            solver_memo_ek_hex: None,
            release_note_hex: None,
            status: DexIntentStatus::Open,
            filled_by: None,
            solver_label: None,
            fill_output_amount: None,
            fill_tx_hash: None,
            release_tx_hash: None,
            fill_height: None,
            improvement_bps: None,
        };
        self.intents.insert(intent_id, intent.clone());
        self.total_submitted += 1;
        Ok(intent)
    }

    /// Reserve a `PendingRelease` intent for idempotent escrow release retry.
    pub fn begin_retry_release(&mut self, intent_id: &str) -> Result<DexIntent, DexIntentError> {
        let id = intent_id.trim();
        if self.in_flight.contains(id) {
            return Err(DexIntentError::InFlight(id.to_string()));
        }
        let intent = self
            .intents
            .get(id)
            .ok_or_else(|| DexIntentError::NotFound(id.to_string()))?;
        if intent.status != DexIntentStatus::PendingRelease {
            return Err(DexIntentError::NotOpen(id.to_string(), intent.status));
        }
        let cloned = intent.clone();
        self.in_flight.insert(id.to_string());
        Ok(cloned)
    }

    /// Finish a `PendingRelease` retry once the escrow release tx commits on-chain.
    pub fn complete_retry_release(
        &mut self,
        intent_id: &str,
        release_tx_hash: String,
    ) -> Result<DexIntent, DexIntentError> {
        let id = intent_id.trim();
        self.in_flight.remove(id);
        let intent = self
            .intents
            .get_mut(id)
            .ok_or_else(|| DexIntentError::NotFound(id.to_string()))?;
        if intent.status != DexIntentStatus::PendingRelease {
            return Err(DexIntentError::NotOpen(id.to_string(), intent.status));
        }
        let output_amount = intent.fill_output_amount.unwrap_or(intent.min_output_amount);
        let improvement_bps = if intent.min_output_amount > 0 {
            (((output_amount.saturating_sub(intent.min_output_amount) as u128) * 10_000)
                / (intent.min_output_amount as u128))
                .min(u64::MAX as u128) as u64
        } else {
            0
        };
        intent.status = DexIntentStatus::Filled;
        intent.release_tx_hash = Some(release_tx_hash);
        intent.improvement_bps = Some(improvement_bps);
        self.total_filled += 1;
        self.total_improvement_bps = self
            .total_improvement_bps
            .saturating_add(improvement_bps as u128);
        Ok(intent.clone())
    }

    /// Record that a solver's fill tx has committed on-chain while escrow release needs retry.
    /// Prevents cancelling or double-filling an intent whose solver already paid the maker.
    pub fn mark_pending_release(
        &mut self,
        intent_id: &str,
        filled_by: String,
        solver_label: String,
        fill_output_amount: u64,
        fill_tx_hash: String,
        fill_height: u64,
    ) -> Result<DexIntent, DexIntentError> {
        self.in_flight.remove(intent_id);
        let intent = self
            .intents
            .get_mut(intent_id)
            .ok_or_else(|| DexIntentError::NotFound(intent_id.to_string()))?;
        if intent.status != DexIntentStatus::Open {
            return Err(DexIntentError::NotOpen(intent_id.to_string(), intent.status));
        }
        intent.status = DexIntentStatus::PendingRelease;
        intent.filled_by = Some(filled_by);
        intent.solver_label = Some(solver_label);
        intent.fill_output_amount = Some(fill_output_amount);
        intent.fill_tx_hash = Some(fill_tx_hash);
        intent.fill_height = Some(fill_height);
        Ok(intent.clone())
    }

    pub fn register_intent(
        &mut self,
        input: RegisterDexIntentInput,
    ) -> Result<DexIntent, DexIntentError> {
        if input.input_amount == 0 || input.min_output_amount == 0 {
            return Err(DexIntentError::Invalid("amounts must be greater than zero"));
        }
        let in_d = input.input_denom.trim();
        let out_d = input.output_denom.trim();
        if in_d.is_empty() || out_d.is_empty() || in_d.eq_ignore_ascii_case(out_d) {
            return Err(DexIntentError::Invalid(
                "input_denom and output_denom must be non-empty and distinct",
            ));
        }
        let ttl = input.ttl_blocks.unwrap_or(DEFAULT_INTENT_TTL_BLOCKS);
        if ttl == 0 || ttl > MAX_INTENT_TTL_BLOCKS {
            return Err(DexIntentError::Invalid(
                "ttl_blocks must be within 1..=600",
            ));
        }
        self.prune_closed_if_needed();
        if self.intents.len() >= MAX_DEX_INTENTS {
            return Err(DexIntentError::CapacityReached);
        }
        let expiry_height = input.current_height.saturating_add(ttl);
        let intent_id = compute_dex_intent_id(
            &input.maker_pq_addr,
            in_d,
            out_d,
            input.input_amount,
            input.min_output_amount,
            expiry_height,
            &input.nonce_hex,
        );
        if self.intents.contains_key(&intent_id) {
            return Err(DexIntentError::Duplicate(intent_id));
        }
        let intent = DexIntent {
            intent_id: intent_id.clone(),
            maker_pq_addr: input.maker_pq_addr.trim().to_string(),
            input_denom: in_d.to_string(),
            output_denom: out_d.to_string(),
            input_amount: input.input_amount,
            min_output_amount: input.min_output_amount,
            created_height: input.current_height,
            expiry_height,
            escrow_note_hex: input.escrow_note_hex,
            escrow_position: input.escrow_position,
            escrow_tx_hash: input.escrow_tx_hash,
            cancel_auth_hash_hex: input.cancel_auth_hash_hex.map(|s| s.trim().to_ascii_lowercase()),
            maker_memo_ek_hex: input.maker_memo_ek_hex.map(|s| s.trim().to_ascii_lowercase()),
            solver_memo_ek_hex: None,
            release_note_hex: None,
            status: DexIntentStatus::Open,
            filled_by: None,
            solver_label: None,
            fill_output_amount: None,
            fill_tx_hash: None,
            release_tx_hash: None,
            fill_height: None,
            improvement_bps: None,
        };
        self.intents.insert(intent_id, intent.clone());
        self.total_submitted += 1;
        Ok(intent)
    }

    pub fn expire_stale(&mut self, current_height: u64) -> usize {
        let mut count = 0usize;
        for (id, intent) in self.intents.iter_mut() {
            if intent.status == DexIntentStatus::Open
                && current_height > intent.expiry_height
                && !self.in_flight.contains(id)
            {
                intent.status = DexIntentStatus::Expired;
                count += 1;
            }
        }
        count
    }

    pub fn validate_and_reserve_fill(
        &mut self,
        intent_id: &str,
        fill_output_amount: u64,
        current_height: u64,
    ) -> Result<DexIntent, DexIntentError> {
        let id = intent_id.trim();
        if self.in_flight.contains(id) {
            return Err(DexIntentError::InFlight(id.to_string()));
        }
        let intent = self
            .intents
            .get(id)
            .ok_or_else(|| DexIntentError::NotFound(id.to_string()))?;
        if intent.status != DexIntentStatus::Open {
            return Err(DexIntentError::NotOpen(id.to_string(), intent.status));
        }
        if current_height > intent.expiry_height {
            return Err(DexIntentError::Expired(id.to_string(), intent.expiry_height));
        }
        if fill_output_amount < intent.min_output_amount {
            return Err(DexIntentError::InsufficientOutput {
                got: fill_output_amount,
                min: intent.min_output_amount,
            });
        }
        let cloned = intent.clone();
        self.in_flight.insert(id.to_string());
        Ok(cloned)
    }

    pub fn release_reservation(&mut self, intent_id: &str) {
        self.in_flight.remove(intent_id.trim());
    }

    #[allow(clippy::too_many_arguments)]
    pub fn complete_fill(
        &mut self,
        intent_id: &str,
        solver_pq_addr: String,
        solver_label: String,
        fill_output_amount: u64,
        fill_tx_hash: String,
        release_tx_hash: String,
        fill_height: u64,
    ) -> Result<DexIntent, DexIntentError> {
        let id = intent_id.trim();
        self.in_flight.remove(id);
        let intent = self
            .intents
            .get_mut(id)
            .ok_or_else(|| DexIntentError::NotFound(id.to_string()))?;
        if intent.status != DexIntentStatus::Open {
            return Err(DexIntentError::NotOpen(id.to_string(), intent.status));
        }
        let improvement_bps = ((fill_output_amount.saturating_sub(intent.min_output_amount) as u128)
            * 10_000u128
            / (intent.min_output_amount.max(1) as u128))
            .min(u64::MAX as u128) as u64;
        intent.status = DexIntentStatus::Filled;
        intent.filled_by = Some(solver_pq_addr.trim().to_string());
        intent.solver_label = Some(if solver_label.trim().is_empty() {
            "anon-solver".to_string()
        } else {
            solver_label.trim().to_string()
        });
        intent.fill_output_amount = Some(fill_output_amount);
        intent.fill_tx_hash = Some(fill_tx_hash);
        intent.release_tx_hash = Some(release_tx_hash);
        intent.fill_height = Some(fill_height);
        intent.improvement_bps = Some(improvement_bps);

        self.total_filled += 1;
        self.total_improvement_bps = self
            .total_improvement_bps
            .saturating_add(improvement_bps as u128);
        Ok(intent.clone())
    }

    pub fn validate_and_reserve_cancel(
        &mut self,
        intent_id: &str,
        caller_pq_addr: &str,
        current_height: u64,
    ) -> Result<(DexIntent, bool), DexIntentError> {
        self.validate_and_reserve_cancel_auth(intent_id, caller_pq_addr, None, false, current_height)
    }

    /// Reserve an intent for cancellation. Strictly after `expiry_height`, anyone may trigger
    /// refund back to maker. Before expiry, require either privileged caller authority OR a
    /// preimage matching `intent.cancel_auth_hash_hex` (BLAKE3 keyed `"penumbra2-dex-intent-cancel-v1"`).
    pub fn validate_and_reserve_cancel_auth(
        &mut self,
        intent_id: &str,
        _caller_pq_addr: &str,
        cancel_preimage_hex: Option<&str>,
        caller_is_privileged: bool,
        current_height: u64,
    ) -> Result<(DexIntent, bool), DexIntentError> {
        let id = intent_id.trim();
        if self.in_flight.contains(id) {
            return Err(DexIntentError::InFlight(id.to_string()));
        }
        let intent = self
            .intents
            .get(id)
            .ok_or_else(|| DexIntentError::NotFound(id.to_string()))?;
        if intent.status != DexIntentStatus::Open && intent.status != DexIntentStatus::Expired {
            return Err(DexIntentError::NotOpen(id.to_string(), intent.status));
        }
        let expired =
            current_height > intent.expiry_height || intent.status == DexIntentStatus::Expired;
        if !expired && !caller_is_privileged {
            let authorized = match (
                intent.cancel_auth_hash_hex.as_deref(),
                cancel_preimage_hex.map(str::trim),
            ) {
                (Some(expected_hex), Some(pre_hex)) if !expected_hex.is_empty() && !pre_hex.is_empty() => {
                    if let (Ok(exp_bytes), Ok(pre_bytes)) =
                        (hex::decode(expected_hex), hex::decode(pre_hex))
                    {
                        if exp_bytes.len() == 32 && pre_bytes.len() <= 128 {
                            let got = blake3_hash(b"penumbra2-dex-intent-cancel-v1", &pre_bytes);
                            let mut diff = 0u8;
                            for (a, b) in got.iter().zip(exp_bytes.iter()) {
                                diff |= a ^ b;
                            }
                            diff == 0
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                }
                _ => false,
            };
            if !authorized {
                return Err(DexIntentError::UnauthorizedCancel);
            }
        }
        let cloned = intent.clone();
        self.in_flight.insert(id.to_string());
        Ok((cloned, expired))
    }

    pub fn set_solver_memo_ek(&mut self, intent_id: &str, ek_hex: Option<String>) {
        if let Some(intent) = self.intents.get_mut(intent_id.trim()) {
            intent.solver_memo_ek_hex = ek_hex.map(|s| s.trim().to_ascii_lowercase());
        }
    }

    pub fn set_release_note_hex(&mut self, intent_id: &str, note_hex: String) {
        if let Some(intent) = self.intents.get_mut(intent_id.trim()) {
            intent.release_note_hex = Some(note_hex);
        }
    }

    pub fn complete_cancel(
        &mut self,
        intent_id: &str,
        expired: bool,
    ) -> Result<DexIntent, DexIntentError> {
        let id = intent_id.trim();
        self.in_flight.remove(id);
        let intent = self
            .intents
            .get_mut(id)
            .ok_or_else(|| DexIntentError::NotFound(id.to_string()))?;
        intent.status = if expired {
            DexIntentStatus::Refunded
        } else {
            DexIntentStatus::Cancelled
        };
        self.total_cancelled += 1;
        Ok(intent.clone())
    }

    pub fn snapshot(&self, escrow_pq_addr: String, current_height: u64) -> DexIntentSnapshot {
        let mut open_intents = Vec::new();
        let mut pending_releases = Vec::new();
        let mut expired_unrefunded = Vec::new();
        let mut recent_fills = Vec::new();
        let mut solver_map: BTreeMap<String, (String, u64, u128, u128)> = BTreeMap::new();

        for intent in self.intents.values() {
            match intent.status {
                DexIntentStatus::Open if current_height <= intent.expiry_height => {
                    let mut redacted = intent.clone();
                    redacted.redact_for_public();
                    open_intents.push(redacted);
                }
                DexIntentStatus::PendingRelease => {
                    let mut redacted = intent.clone();
                    redacted.redact_for_public();
                    pending_releases.push(redacted);
                }
                DexIntentStatus::Expired => {
                    let mut redacted = intent.clone();
                    redacted.redact_for_public();
                    expired_unrefunded.push(redacted);
                }
                DexIntentStatus::Filled => {
                    let mut redacted = intent.clone();
                    redacted.redact_for_public();
                    recent_fills.push(redacted);
                    let label = intent
                        .solver_label
                        .clone()
                        .unwrap_or_else(|| "anon-solver".to_string());
                    let addr = intent.filled_by.clone().unwrap_or_default();
                    let imp = intent.improvement_bps.unwrap_or(0) as u128;
                    let entry = solver_map.entry(label).or_insert((addr, 0, 0, 0));
                    entry.1 += 1;
                    entry.2 = entry.2.saturating_add(intent.input_amount as u128);
                    entry.3 = entry.3.saturating_add(imp);
                }
                _ => {}
            }
        }
        open_intents.sort_by_key(|i| i.expiry_height);
        recent_fills.sort_by(|a, b| {
            b.fill_height
                .unwrap_or(0)
                .cmp(&a.fill_height.unwrap_or(0))
        });
        recent_fills.truncate(RECENT_FILLS_CAP);

        let mut solvers: Vec<SolverLeaderboardRow> = solver_map
            .into_iter()
            .map(|(solver_label, (solver_pq_addr, fills, volume_input_total, imp_sum))| {
                SolverLeaderboardRow {
                    solver_label,
                    solver_pq_addr,
                    fills,
                    volume_input_total,
                    avg_improvement_bps: (imp_sum / (fills.max(1) as u128)) as u64,
                }
            })
            .collect();
        solvers.sort_by(|a, b| {
            b.fills
                .cmp(&a.fills)
                .then_with(|| b.avg_improvement_bps.cmp(&a.avg_improvement_bps))
        });

        let avg_improvement_bps = if self.total_filled > 0 {
            (self.total_improvement_bps / (self.total_filled as u128)) as u64
        } else {
            0
        };

        DexIntentSnapshot {
            escrow_pq_addr,
            open_intents,
            pending_releases,
            expired_unrefunded,
            recent_fills,
            total_submitted: self.total_submitted,
            total_filled: self.total_filled,
            total_cancelled: self.total_cancelled,
            avg_improvement_bps,
            solvers,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_input(nonce: &str, min_out: u64, height: u64, ttl: u64) -> RegisterDexIntentInput {
        RegisterDexIntentInput {
            maker_pq_addr: "penumbra2_maker".to_string(),
            input_denom: "upenumbra".to_string(),
            output_denom: "USDC".to_string(),
            input_amount: 100_000_000,
            min_output_amount: min_out,
            current_height: height,
            ttl_blocks: Some(ttl),
            nonce_hex: nonce.to_string(),
            escrow_note_hex: "aa".to_string(),
            escrow_position: 7,
            escrow_tx_hash: "bb".to_string(),
            cancel_auth_hash_hex: None,
            maker_memo_ek_hex: None,
        }
    }

    #[test]
    fn dex_intent_lifecycle_improvement_and_double_fill_protection() {
        let mut store = DexIntentStore::default();
        let intent = store.register_intent(mk_input("n1", 99_000_000, 100, 50)).unwrap();
        assert_eq!(intent.expiry_height, 150);

        // Under-paying solver rejected strictly
        assert!(matches!(
            store.validate_and_reserve_fill(&intent.intent_id, 98_999_999, 105),
            Err(DexIntentError::InsufficientOutput { .. })
        ));

        // First solver reserves; second solver blocked with InFlight
        store
            .validate_and_reserve_fill(&intent.intent_id, 100_980_000, 105)
            .unwrap();
        assert!(matches!(
            store.validate_and_reserve_fill(&intent.intent_id, 102_000_000, 105),
            Err(DexIntentError::InFlight(_))
        ));

        // Complete fill computes exact 200 bps improvement over 99.00 USDC min
        let filled = store
            .complete_fill(
                &intent.intent_id,
                "penumbra2_solver_a".to_string(),
                "jit-solver-tight".to_string(),
                100_980_000,
                "fill_tx".to_string(),
                "rel_tx".to_string(),
                106,
            )
            .unwrap();
        assert_eq!(filled.status, DexIntentStatus::Filled);
        assert_eq!(filled.improvement_bps, Some(200));

        // Re-fill after completion rejected
        assert!(matches!(
            store.validate_and_reserve_fill(&intent.intent_id, 105_000_000, 107),
            Err(DexIntentError::NotOpen(_, DexIntentStatus::Filled))
        ));

        let snap = store.snapshot("penumbra2_escrow".to_string(), 107);
        assert_eq!(snap.open_intents.len(), 0);
        assert_eq!(snap.recent_fills.len(), 1);
        assert_eq!(snap.total_filled, 1);
        assert_eq!(snap.avg_improvement_bps, 200);
        assert_eq!(snap.solvers[0].solver_label, "jit-solver-tight");
    }

    #[test]
    fn dex_intent_cancel_and_expiry_rules() {
        let mut store = DexIntentStore::default();
        let intent = store.register_intent(mk_input("n2", 50_000_000, 100, 10)).unwrap();

        // Non-maker cannot cancel before expiry
        assert!(matches!(
            store.validate_and_reserve_cancel(&intent.intent_id, "penumbra2_other", 105),
            Err(DexIntentError::UnauthorizedCancel)
        ));
        // After expiry anyone can trigger refund back to maker
        let (_it, expired) = store
            .validate_and_reserve_cancel(&intent.intent_id, "penumbra2_other", 111)
            .unwrap();
        assert!(expired);
        let done = store.complete_cancel(&intent.intent_id, expired).unwrap();
        assert_eq!(done.status, DexIntentStatus::Refunded);
        assert_eq!(store.total_cancelled, 1);
        // Already-refunded expired intent MUST reject repeat cancel attempts.
        assert!(matches!(
            store.validate_and_reserve_cancel(&intent.intent_id, "penumbra2_other", 112),
            Err(DexIntentError::NotOpen(_, DexIntentStatus::Refunded))
        ));

        // Maker can cancel before expiry only with valid cancel preimage (or privileged auth).
        let pre = [0x42u8; 32];
        let mut inp2 = mk_input("n3", 50_000_000, 100, 10);
        inp2.cancel_auth_hash_hex = Some(hex::encode(blake3_hash(b"penumbra2-dex-intent-cancel-v1", &pre)));
        let i2 = store.register_intent(inp2).unwrap();
        assert!(matches!(
            store.validate_and_reserve_cancel_auth(&i2.intent_id, "penumbra2_maker", None, false, 101),
            Err(DexIntentError::UnauthorizedCancel)
        ));
        let (_it2, exp2) = store
            .validate_and_reserve_cancel_auth(
                &i2.intent_id,
                "penumbra2_maker",
                Some(&hex::encode(pre)),
                false,
                101,
            )
            .unwrap();
        assert!(!exp2);
        let done2 = store.complete_cancel(&i2.intent_id, exp2).unwrap();
        assert_eq!(done2.status, DexIntentStatus::Cancelled);
    }

    #[test]
    fn pending_release_survives_pruning_and_retries_cleanly() {
        let mut store = DexIntentStore::default();
        let pr_in = mk_input("pending-rel", 100_000, 1, 100);
        let pr_intent = store.register_intent(pr_in).unwrap();
        let pr_id = pr_intent.intent_id.clone();
        store
            .mark_pending_release(
                &pr_id,
                "penumbra2_solver".into(),
                "solver-1".into(),
                105_000,
                "filltx1".into(),
                5,
            )
            .unwrap();
        // Fill store to MAX_DEX_INTENTS with Filled intents so pruning runs.
        for i in 0..MAX_DEX_INTENTS {
            let inp = mk_input(&format!("n-{i}"), 1_000, 10, 100);
            let it = store.register_intent(inp).unwrap();
            store
                .intents
                .get_mut(&it.intent_id)
                .unwrap()
                .status = DexIntentStatus::Filled;
        }
        assert!(store.intents.contains_key(&pr_id), "PendingRelease must never be pruned");
        let snap = store.snapshot("escrow".into(), 20);
        assert_eq!(snap.pending_releases.len(), 1);
        assert!(snap.pending_releases[0].escrow_note_hex.is_empty());

        // Retry transitions PendingRelease -> Filled idempotently.
        let r = store.begin_retry_release(&pr_id).unwrap();
        assert_eq!(r.status, DexIntentStatus::PendingRelease);
        assert!(matches!(
            store.begin_retry_release(&pr_id),
            Err(DexIntentError::InFlight(_))
        ));
        let done = store.complete_retry_release(&pr_id, "reltx1".into()).unwrap();
        assert_eq!(done.status, DexIntentStatus::Filled);
        assert_eq!(done.release_tx_hash.as_deref(), Some("reltx1"));
        assert!(matches!(
            store.begin_retry_release(&pr_id),
            Err(DexIntentError::NotOpen(_, DexIntentStatus::Filled))
        ));
    }

    #[test]
    fn reserve_register_intent_blocks_duplicate_before_commit() {
        let mut store = DexIntentStore::default();
        let inp = mk_input("dup-res", 50_000, 100, 20);
        let (rid, exp) = store.reserve_register_intent(&inp).unwrap();
        assert_eq!(exp, 120);
        assert!(matches!(
            store.reserve_register_intent(&inp),
            Err(DexIntentError::Duplicate(_))
        ));
        let mut moved = inp;
        moved.current_height = 105; // commit height moved past reserve height
        let reg = store.register_intent_reserved(&rid, exp, moved).unwrap();
        assert_eq!(reg.intent_id, rid);
        assert_eq!(reg.expiry_height, 120);
    }

    #[test]
    fn precheck_counts_closed_slots_accurately_for_reservations() {
        let mut store = DexIntentStore::default();
        for i in 0..MAX_DEX_INTENTS {
            let it = store.register_intent(mk_input(&format!("c-{i}"), 1_000, 10, 100)).unwrap();
            if i == 0 {
                store.intents.get_mut(&it.intent_id).unwrap().status = DexIntentStatus::Filled;
            }
        }
        // Only 1 closed slot -> 1st reservation succeeds, 2nd must be rejected with CapacityReached!
        let r1 = mk_input("res-1", 1_000, 20, 100);
        let r2 = mk_input("res-2", 1_000, 20, 100);
        assert!(store.reserve_register_intent(&r1).is_ok());
        assert!(matches!(
            store.reserve_register_intent(&r2),
            Err(DexIntentError::CapacityReached)
        ));
    }

    #[test]
    fn unrefunded_expired_intent_is_never_pruned_and_cannot_double_cancel() {
        let mut store = DexIntentStore::default();
        for i in 0..MAX_DEX_INTENTS {
            let it = store.register_intent(mk_input(&format!("exp-{i}"), 1_000, 10, 5)).unwrap();
            if i == 0 {
                store.intents.get_mut(&it.intent_id).unwrap().status = DexIntentStatus::Expired;
            }
        }
        // Unrefunded Expired intent counts as active/unprunable so new registrations fail closed.
        assert!(matches!(
            store.precheck_register_intent(&mk_input("exp-new", 1_000, 20, 5)),
            Err(DexIntentError::CapacityReached)
        ));
        let exp_id = store
            .intents
            .values()
            .find(|it| it.status == DexIntentStatus::Expired)
            .unwrap()
            .intent_id
            .clone();
        let snap = store.snapshot("escrow".into(), 20);
        assert_eq!(snap.expired_unrefunded.len(), 1);
        assert!(snap.expired_unrefunded[0].escrow_note_hex.is_empty());
        let (_it, was_exp) = store.validate_and_reserve_cancel(&exp_id, "anyone", 20).unwrap();
        assert!(was_exp);
        let done = store.complete_cancel(&exp_id, was_exp).unwrap();
        assert_eq!(done.status, DexIntentStatus::Refunded);
        assert!(matches!(
            store.validate_and_reserve_cancel(&exp_id, "anyone", 21),
            Err(DexIntentError::NotOpen(_, DexIntentStatus::Refunded))
        ));
        // Now 1 closed (Refunded) slot is available!
        assert!(store.precheck_register_intent(&mk_input("exp-new", 1_000, 21, 5)).is_ok());
    }

    #[test]
    fn snapshot_redacts_memo_eks_and_cancel_auth_hash_while_preserving_internal_state() {
        let mut store = DexIntentStore::default();
        let mut inp = mk_input("redact-1", 1_000, 100, 5);
        inp.maker_memo_ek_hex = Some("aa".repeat(1184));
        inp.cancel_auth_hash_hex = Some("bb".repeat(32));
        let it = store.register_intent(inp).unwrap();
        let snap = store.snapshot("escrow".into(), 10);
        assert_eq!(snap.open_intents.len(), 1);
        let view = &snap.open_intents[0];
        assert!(view.maker_memo_ek_hex.is_none());
        assert!(view.solver_memo_ek_hex.is_none());
        assert!(view.cancel_auth_hash_hex.is_none());
        assert!(view.escrow_note_hex.is_empty());
        // Internal store retains values for cancel/release handling.
        let raw = &store.intents[&it.intent_id];
        assert!(raw.maker_memo_ek_hex.is_some());
        assert_eq!(raw.cancel_auth_hash_hex.as_deref(), Some("bb".repeat(32).as_str()));
    }

    #[test]
    fn dex_intent_id_length_prefixes_prevent_delimiter_collisions() {
        let a = compute_dex_intent_id("m\0a", "b", "c", 10, 20, 30, "n");
        let b = compute_dex_intent_id("m", "a\0b", "c", 10, 20, 30, "n");
        assert_ne!(a, b);
        let c = compute_dex_intent_id("m", "a", "b\0c", 10, 20, 30, "n");
        let d = compute_dex_intent_id("m", "a\0b", "c", 10, 20, 30, "n");
        assert_ne!(c, d);
    }
}
