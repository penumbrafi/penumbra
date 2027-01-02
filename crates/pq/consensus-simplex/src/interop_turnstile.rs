//! Single Compiler-Enforced **Interop Manhole** (`InteropTurnstile`).
//!
//! Every external bridge and light client (`eth`, `bsc`, `tempo`, `base`, `arb`, `inj`, `dot`)
//! MUST pass inbound mints through [`InteropTurnstile`] — zero bridge handler is allowed to
//! call raw pool insertion directly. Enforces 5 hard invariants:
//!
//! 1. **Single global deposit nullifier:**
//!    `nf = BLAKE3("penumbra2-interop-deposit-nf-v1", chain_id || proof_kind || canonical_id)`
//!    checked against one persisted global set (eliminates cross-handler/cross-mode replay).
//! 2. **Origin isolation:**
//!    Each `chain_id` may ONLY mint assets belonging to its exact origin allowlist.
//!    `TAZ`, `ZEC`, `opZEC`, `pZEC`, `BTC`, `BTC.test`, and foreign `erc20/{other_chain}/...`
//!    are hard-rejected. Returning `upenumbra` (`wUM`) is strictly capped to
//!    `exported_um_by_chain[chain_id]`.
//! 3. **Per-bridge supply ceiling (`max_supply_micro`):**
//!    `net_minted_micro + amount <= max_supply_micro` per `(chain_id, denom)`.
//! 4. **Rolling epoch velocity circuit breaker (`max_epoch_mint_micro`):**
//!    If a bridge light client ever suffers a 0-day, exceeding the epoch ceiling trips ONLY
//!    that `(chain_id, denom)` bucket — isolating blast radius while Penumbra keeps running.
//! 5. **Validate-all-before-mutate:**
//!    [`InteropTurnstile::validate_inbound`] is strictly read-only (`&self`), so a rejected
//!    deposit can never burn its nullifier or corrupt state.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use penumbra_pq_pool::{blake3_hash, Hash32};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::evm_bridge::{
    CHAIN_ID_ARB_SEPOLIA, CHAIN_ID_BASE_SEPOLIA, CHAIN_ID_BSC_TESTNET, CHAIN_ID_ETH_SEPOLIA,
    CHAIN_ID_INJECTIVE_TESTNET, CHAIN_ID_POLKADOT_PASEO, CHAIN_ID_TEMPO_MAINNET,
    CHAIN_ID_TEMPO_MODERATO,
};

pub const INTEROP_NF_DOMAIN: &[u8] = b"penumbra2-interop-deposit-nf-v1";
/// Default per-`(chain_id, denom)` hard supply cap (`1_000_000.000000` units).
pub const DEFAULT_BUCKET_MAX_SUPPLY_MICRO: u128 = 1_000_000_000_000;
/// Default per-`(chain_id, denom)` rolling epoch velocity cap (`100_000.000000` units / epoch).
pub const DEFAULT_BUCKET_MAX_EPOCH_MINT_MICRO: u128 = 100_000_000_000;

/// Canonical proof identifier hashed into the single global interop deposit nullifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InteropProofId {
    VaultNonce {
        vault: [u8; 20],
        nonce: u64,
    },
    Tip20ReceiptLog {
        block_number: u64,
        tx_index: u64,
        log_index: usize,
    },
}

/// Compute the canonical 32-byte global interop deposit nullifier.
pub fn compute_interop_nullifier(chain_id: u64, proof_id: &InteropProofId) -> Hash32 {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&chain_id.to_le_bytes());
    match proof_id {
        InteropProofId::VaultNonce { vault, nonce } => {
            buf.push(0x01);
            buf.extend_from_slice(vault);
            buf.extend_from_slice(&nonce.to_le_bytes());
        }
        InteropProofId::Tip20ReceiptLog {
            block_number,
            tx_index,
            log_index,
        } => {
            buf.push(0x02);
            buf.extend_from_slice(&block_number.to_le_bytes());
            buf.extend_from_slice(&tx_index.to_le_bytes());
            buf.extend_from_slice(&(*log_index as u64).to_le_bytes());
        }
    }
    blake3_hash(INTEROP_NF_DOMAIN, &buf)
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum InteropTurnstileError {
    #[error("zero inbound bridge mint amount")]
    ZeroAmount,
    #[error("bridge chain_id {0} is paused in InteropTurnstile")]
    ChainPaused(u64),
    #[error("circuit breaker tripped for bridge bucket {bucket}: {reason}")]
    BreakerTripped { bucket: String, reason: String },
    #[error("origin violation: chain_id {chain_id} is not authorized to mint denom '{denom}'")]
    OriginViolation { chain_id: u64, denom: String },
    #[error("duplicate global interop deposit nullifier: {0}")]
    DuplicateNullifier(String),
    #[error("invalid global interop deposit nullifier hex: {0}")]
    InvalidNullifier(String),
    #[error("unbacked UM return on chain_id {chain_id}: requested {requested}, exported balance {available}")]
    UnbackedUmReturn {
        chain_id: u64,
        requested: u128,
        available: u128,
    },
    #[error("supply cap exceeded for {bucket}: net={net} + {amount} > cap={cap}")]
    SupplyCapExceeded {
        bucket: String,
        net: u128,
        amount: u128,
        cap: u128,
    },
    #[error("epoch velocity cap exceeded for {bucket}: window={used} + {amount} > cap={cap}")]
    VelocityCapExceeded {
        bucket: String,
        used: u128,
        amount: u128,
        cap: u128,
    },
}

/// Strict per-chain asset origin allowlist. Prevents cross-chain contagion and unbacked minting.
pub fn validate_origin_allowlist(chain_id: u64, denom: &str) -> Result<(), InteropTurnstileError> {
    let d = denom.trim();
    // Hard-block non-EVM shielded / BTC assets on all EVM/Commonware bridges.
    if matches!(
        d,
        "TAZ" | "ZEC" | "opZEC" | "pZEC" | "BTC" | "BTC.test" | "pBTC"
    ) {
        return Err(InteropTurnstileError::OriginViolation {
            chain_id,
            denom: d.to_string(),
        });
    }
    if d == "upenumbra" {
        // Allowed only if backed by `exported_um_by_chain[chain_id]` (checked separately).
        return Ok(());
    }
    let allowed = match d {
        "ETH.sep" => chain_id == CHAIN_ID_ETH_SEPOLIA,
        "ETH.base-sep" => chain_id == CHAIN_ID_BASE_SEPOLIA,
        "ETH.arb-sep" => chain_id == CHAIN_ID_ARB_SEPOLIA,
        "BNB.test" => chain_id == CHAIN_ID_BSC_TESTNET,
        "INJ.test" => chain_id == CHAIN_ID_INJECTIVE_TESTNET,
        "PAS" => chain_id == CHAIN_ID_POLKADOT_PASEO,
        "pathUSD" => chain_id == CHAIN_ID_TEMPO_MODERATO || chain_id == CHAIN_ID_TEMPO_MAINNET,
        _ => {
            if let Some(rest) = d.strip_prefix("erc20/") {
                if let Some((cid_str, addr)) = rest.split_once('/') {
                    cid_str == chain_id.to_string()
                        && addr.starts_with("0x")
                        && addr.len() == 42
                        && addr
                            .bytes()
                            .skip(2)
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                } else {
                    false
                }
            } else {
                false
            }
        }
    };
    if !allowed {
        return Err(InteropTurnstileError::OriginViolation {
            chain_id,
            denom: d.to_string(),
        });
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeBucket {
    pub chain_id: u64,
    pub denom: String,
    pub net_minted_micro: u128,
    pub total_minted_micro: u128,
    pub max_supply_micro: u128,
    pub epoch_window_id: u64,
    pub epoch_minted_micro: u128,
    pub max_epoch_mint_micro: u128,
    pub breaker_tripped: bool,
    pub breaker_reason: Option<String>,
}

impl BridgeBucket {
    pub fn new(chain_id: u64, denom: &str, epoch_window_id: u64) -> Self {
        Self {
            chain_id,
            denom: denom.to_string(),
            net_minted_micro: 0,
            total_minted_micro: 0,
            max_supply_micro: DEFAULT_BUCKET_MAX_SUPPLY_MICRO,
            epoch_window_id,
            epoch_minted_micro: 0,
            max_epoch_mint_micro: DEFAULT_BUCKET_MAX_EPOCH_MINT_MICRO,
            breaker_tripped: false,
            breaker_reason: None,
        }
    }
}

pub fn bucket_key(chain_id: u64, denom: &str) -> String {
    format!("{chain_id}:{}", denom.trim())
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct InteropTurnstile {
    pub claimed_nullifiers: BTreeSet<String>,
    pub buckets: BTreeMap<String, BridgeBucket>,
    /// Tracks real `upenumbra` exported to each chain so returning `wUM` can never over-mint.
    pub exported_um_by_chain: BTreeMap<u64, u128>,
    pub paused_chains: BTreeSet<u64>,
    /// Outbound packet sequence numbers already recorded (compacted with `recorded_outbound_hwm`).
    #[serde(default)]
    pub recorded_outbound_seqs: BTreeSet<u64>,
    /// Contiguous high-water mark for recorded outbound sequences.
    #[serde(default)]
    pub recorded_outbound_hwm: u64,
}

impl InteropTurnstile {
    #[cfg(test)]
    pub fn load_or_init(path: &Path) -> Self {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    /// Strict loader that returns `Ok(Self::default())` ONLY when `path` does not exist.
    /// Fails closed on read/parse errors so corrupt state never resets nullifiers, caps, or pauses.
    pub fn load_strict(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(raw) => serde_json::from_str(&raw)
                .map_err(|e| format!("corrupt interop_turnstile state at {}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("read interop_turnstile state at {}: {e}", path.display())),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        use std::io::Write as _;
        static SAVE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let seq = SAVE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = path.with_extension(format!("json.{}.{}.tmp", std::process::id(), seq));
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(|e| e.to_string())?;
        if let Err(e) = f.write_all(&bytes).and_then(|_| f.sync_all()) {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(e.to_string());
        }
        drop(f);
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.to_string());
        }
        if let Some(parent) = path.parent() {
            if let Ok(dir) = std::fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    }

    /// **Strictly read-only** pre-flight manhole check.
    /// Returns the 32-byte hex global deposit nullifier if every invariant passes.
    pub fn validate_inbound(
        &self,
        chain_id: u64,
        denom: &str,
        amount_micro: u64,
        proof_id: &InteropProofId,
        current_epoch: u64,
    ) -> Result<String, InteropTurnstileError> {
        if amount_micro == 0 {
            return Err(InteropTurnstileError::ZeroAmount);
        }
        if self.paused_chains.contains(&chain_id) {
            return Err(InteropTurnstileError::ChainPaused(chain_id));
        }
        validate_origin_allowlist(chain_id, denom)?;

        let nf_hex = hex::encode(compute_interop_nullifier(chain_id, proof_id));
        if self.claimed_nullifiers.contains(&nf_hex) {
            return Err(InteropTurnstileError::DuplicateNullifier(nf_hex));
        }

        let amount = amount_micro as u128;
        let is_native_um = denom.trim() == "upenumbra";
        if is_native_um {
            let available = self.exported_um_by_chain.get(&chain_id).copied().unwrap_or(0);
            if amount > available {
                return Err(InteropTurnstileError::UnbackedUmReturn {
                    chain_id,
                    requested: amount,
                    available,
                });
            }
        }

        let key = bucket_key(chain_id, denom);
        if let Some(b) = self.buckets.get(&key) {
            if b.breaker_tripped {
                return Err(InteropTurnstileError::BreakerTripped {
                    bucket: key,
                    reason: b
                        .breaker_reason
                        .clone()
                        .unwrap_or_else(|| "manual pause".to_string()),
                });
            }
            if !is_native_um {
                let new_net = b
                    .net_minted_micro
                    .checked_add(amount)
                    .ok_or_else(|| InteropTurnstileError::SupplyCapExceeded {
                        bucket: key.clone(),
                        net: b.net_minted_micro,
                        amount,
                        cap: b.max_supply_micro,
                    })?;
                if new_net > b.max_supply_micro {
                    return Err(InteropTurnstileError::SupplyCapExceeded {
                        bucket: key,
                        net: b.net_minted_micro,
                        amount,
                        cap: b.max_supply_micro,
                    });
                }
            }
            if current_epoch < b.epoch_window_id {
                return Err(InteropTurnstileError::VelocityCapExceeded {
                    bucket: key,
                    used: b.epoch_minted_micro,
                    amount,
                    cap: b.max_epoch_mint_micro,
                });
            }
            let used = if current_epoch > b.epoch_window_id {
                0
            } else {
                b.epoch_minted_micro
            };
            let new_used = used
                .checked_add(amount)
                .ok_or_else(|| InteropTurnstileError::VelocityCapExceeded {
                    bucket: key.clone(),
                    used,
                    amount,
                    cap: b.max_epoch_mint_micro,
                })?;
            if new_used > b.max_epoch_mint_micro {
                return Err(InteropTurnstileError::VelocityCapExceeded {
                    bucket: key,
                    used,
                    amount,
                    cap: b.max_epoch_mint_micro,
                });
            }
        } else {
            if !is_native_um && amount > DEFAULT_BUCKET_MAX_SUPPLY_MICRO {
                return Err(InteropTurnstileError::SupplyCapExceeded {
                    bucket: key,
                    net: 0,
                    amount,
                    cap: DEFAULT_BUCKET_MAX_SUPPLY_MICRO,
                });
            }
            if amount > DEFAULT_BUCKET_MAX_EPOCH_MINT_MICRO {
                return Err(InteropTurnstileError::VelocityCapExceeded {
                    bucket: key,
                    used: 0,
                    amount,
                    cap: DEFAULT_BUCKET_MAX_EPOCH_MINT_MICRO,
                });
            }
        }
        Ok(nf_hex)
    }

    /// Trip the circuit breaker on **only** the offending `(chain_id, denom)` bucket.
    pub fn trip_bucket_breaker(&mut self, chain_id: u64, denom: &str, reason: impl Into<String>) {
        let key = bucket_key(chain_id, denom);
        let b = self
            .buckets
            .entry(key)
            .or_insert_with(|| BridgeBucket::new(chain_id, denom, 0));
        b.breaker_tripped = true;
        b.breaker_reason = Some(reason.into());
    }

    /// Commit an already-validated inbound bridge mint into the manhole ledger.
    pub fn commit_inbound(
        &mut self,
        chain_id: u64,
        denom: &str,
        amount_micro: u64,
        nullifier_hex: &str,
        current_epoch: u64,
    ) -> Result<(), InteropTurnstileError> {
        // Re-validate all manhole invariants inline (commit_inbound takes a hex
        // nullifier, so validate_inbound's proof_id path cannot be reused):
        // zero amount, pause, allowlist, duplicate nullifier, upenumbra backing,
        // breaker, supply cap, epoch velocity, and stale-epoch rejection.
        if amount_micro == 0 {
            return Err(InteropTurnstileError::ZeroAmount);
        }
        if self.paused_chains.contains(&chain_id) {
            return Err(InteropTurnstileError::ChainPaused(chain_id));
        }
        validate_origin_allowlist(chain_id, denom)?;
        let nf = nullifier_hex.trim().to_ascii_lowercase();
        if nf.len() != 64 || !nf.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(InteropTurnstileError::InvalidNullifier(nf));
        }
        if self.claimed_nullifiers.contains(&nf) {
            return Err(InteropTurnstileError::DuplicateNullifier(nf.clone()));
        }
        let amount = amount_micro as u128;
        let is_native_um = denom.trim() == "upenumbra";
        let key = bucket_key(chain_id, denom);
        if let Some(b) = self.buckets.get(&key) {
            if b.breaker_tripped {
                return Err(InteropTurnstileError::BreakerTripped {
                    bucket: key.clone(),
                    reason: b
                        .breaker_reason
                        .clone()
                        .unwrap_or_else(|| "manual pause".to_string()),
                });
            }
            if !is_native_um {
                let next_net = b
                    .net_minted_micro
                    .checked_add(amount)
                    .ok_or_else(|| InteropTurnstileError::SupplyCapExceeded {
                        bucket: key.clone(),
                        net: b.net_minted_micro,
                        amount,
                        cap: b.max_supply_micro,
                    })?;
                if next_net > b.max_supply_micro {
                    return Err(InteropTurnstileError::SupplyCapExceeded {
                        bucket: key.clone(),
                        net: b.net_minted_micro,
                        amount,
                        cap: b.max_supply_micro,
                    });
                }
            }
            if current_epoch < b.epoch_window_id {
                return Err(InteropTurnstileError::VelocityCapExceeded {
                    bucket: key.clone(),
                    used: b.epoch_minted_micro,
                    amount,
                    cap: b.max_epoch_mint_micro,
                });
            }
            let used = if current_epoch > b.epoch_window_id {
                0
            } else {
                b.epoch_minted_micro
            };
            let next_used =
                used.checked_add(amount)
                    .ok_or_else(|| InteropTurnstileError::VelocityCapExceeded {
                        bucket: key.clone(),
                        used,
                        amount,
                        cap: b.max_epoch_mint_micro,
                    })?;
            if next_used > b.max_epoch_mint_micro {
                return Err(InteropTurnstileError::VelocityCapExceeded {
                    bucket: key.clone(),
                    used,
                    amount,
                    cap: b.max_epoch_mint_micro,
                });
            }
        } else {
            if !is_native_um && amount > DEFAULT_BUCKET_MAX_SUPPLY_MICRO {
                return Err(InteropTurnstileError::SupplyCapExceeded {
                    bucket: key,
                    net: 0,
                    amount,
                    cap: DEFAULT_BUCKET_MAX_SUPPLY_MICRO,
                });
            }
            if amount > DEFAULT_BUCKET_MAX_EPOCH_MINT_MICRO {
                return Err(InteropTurnstileError::VelocityCapExceeded {
                    bucket: key,
                    used: 0,
                    amount,
                    cap: DEFAULT_BUCKET_MAX_EPOCH_MINT_MICRO,
                });
            }
        }
        if is_native_um {
            let entry = self.exported_um_by_chain.entry(chain_id).or_insert(0);
            if amount > *entry {
                return Err(InteropTurnstileError::UnbackedUmReturn {
                    chain_id,
                    requested: amount,
                    available: *entry,
                });
            }
            *entry -= amount;
        }
        let key = bucket_key(chain_id, denom);
        let b = self
            .buckets
            .entry(key.clone())
            .or_insert_with(|| BridgeBucket::new(chain_id, denom, current_epoch));
        let (next_epoch_window, base_epoch_minted) = if current_epoch > b.epoch_window_id {
            (current_epoch, 0)
        } else {
            (b.epoch_window_id, b.epoch_minted_micro)
        };
        let next_net = if is_native_um {
            b.net_minted_micro
        } else {
            b.net_minted_micro
                .checked_add(amount)
                .ok_or_else(|| InteropTurnstileError::SupplyCapExceeded {
                    bucket: key.clone(),
                    net: b.net_minted_micro,
                    amount,
                    cap: b.max_supply_micro,
                })?
        };
        let next_total = b
            .total_minted_micro
            .checked_add(amount)
            .ok_or_else(|| InteropTurnstileError::SupplyCapExceeded {
                bucket: key.clone(),
                net: b.total_minted_micro,
                amount,
                cap: u128::MAX,
            })?;
        let next_epoch = base_epoch_minted
            .checked_add(amount)
            .ok_or_else(|| InteropTurnstileError::VelocityCapExceeded {
                bucket: key.clone(),
                used: base_epoch_minted,
                amount,
                cap: b.max_epoch_mint_micro,
            })?;
        b.epoch_window_id = next_epoch_window;
        b.net_minted_micro = next_net;
        b.total_minted_micro = next_total;
        b.epoch_minted_micro = next_epoch;
        self.claimed_nullifiers.insert(nf);
        Ok(())
    }

    /// Record an outbound burn/export from Penumbra to `chain_id`, enforcing allowlist, pause,
    /// checked overflow on `exported_um_by_chain`, and checked underflow on bucket `net_minted_micro`.
    pub fn record_outbound_export(
        &mut self,
        chain_id: u64,
        denom: &str,
        amount_micro: u64,
    ) -> Result<(), InteropTurnstileError> {
        if amount_micro == 0 {
            return Err(InteropTurnstileError::ZeroAmount);
        }
        if self.paused_chains.contains(&chain_id) {
            return Err(InteropTurnstileError::ChainPaused(chain_id));
        }
        validate_origin_allowlist(chain_id, denom)?;
        let amount = amount_micro as u128;
        let key = bucket_key(chain_id, denom);
        let next_exported = if denom.trim() == "upenumbra" {
            let cur = self.exported_um_by_chain.get(&chain_id).copied().unwrap_or(0);
            Some(
                cur.checked_add(amount)
                    .ok_or_else(|| InteropTurnstileError::SupplyCapExceeded {
                        bucket: key.clone(),
                        net: cur,
                        amount,
                        cap: u128::MAX,
                    })?,
            )
        } else {
            None
        };
        // P4-R3-01: For native `upenumbra`, `exported_um_by_chain` tracks outbound native UM
        // while `buckets["<chain>:upenumbra"]` tracks returned wrapped UM; do not subtract
        // outbound native exports from the return bucket's `net_minted_micro`.
        let next_net = if denom.trim() == "upenumbra" {
            None
        } else if let Some(b) = self.buckets.get(&key) {
            Some(
                b.net_minted_micro
                    .checked_sub(amount)
                    .ok_or(InteropTurnstileError::UnbackedUmReturn {
                        chain_id,
                        requested: amount,
                        available: b.net_minted_micro,
                    })?,
            )
        } else {
            None
        };
        if let Some(exp) = next_exported {
            self.exported_um_by_chain.insert(chain_id, exp);
        }
        if let (Some(net), Some(b)) = (next_net, self.buckets.get_mut(&key)) {
            b.net_minted_micro = net;
        }
        Ok(())
    }

    /// Idempotent outbound export recorder keyed by global packet sequence number.
    /// Compacts contiguous sequences into `recorded_outbound_hwm` to prevent unbounded JSON growth.
    /// Returns `true` if newly applied, or `false` if `seq` was already recorded or rejected.
    pub fn record_outbound_export_idempotent(
        &mut self,
        seq: u64,
        chain_id: u64,
        denom: &str,
        amount_micro: u64,
    ) -> bool {
        if seq == 0 {
            return false;
        }
        if seq <= self.recorded_outbound_hwm || self.recorded_outbound_seqs.contains(&seq) {
            return false;
        }
        if self.record_outbound_export(chain_id, denom, amount_micro).is_err() {
            return false;
        }
        self.recorded_outbound_seqs.insert(seq);
        // Advance contiguous high-water mark to keep `recorded_outbound_seqs` O(1).
        while self
            .recorded_outbound_seqs
            .remove(&self.recorded_outbound_hwm.saturating_add(1))
        {
            self.recorded_outbound_hwm = self.recorded_outbound_hwm.saturating_add(1);
        }
        // Also compact if legacy entries below hwm exist.
        self.recorded_outbound_seqs.retain(|&s| s > self.recorded_outbound_hwm);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_duplicate_global_nullifier_across_replays() {
        let mut ts = InteropTurnstile::default();
        let pid = InteropProofId::VaultNonce {
            vault: [0x11u8; 20],
            nonce: 7,
        };
        let nf = ts
            .validate_inbound(CHAIN_ID_ETH_SEPOLIA, "ETH.sep", 1_000_000, &pid, 1)
            .unwrap();
        ts.commit_inbound(CHAIN_ID_ETH_SEPOLIA, "ETH.sep", 1_000_000, &nf, 1)
            .unwrap();
        assert!(matches!(
            ts.validate_inbound(CHAIN_ID_ETH_SEPOLIA, "ETH.sep", 1_000_000, &pid, 1),
            Err(InteropTurnstileError::DuplicateNullifier(_))
        ));
    }

    #[test]
    fn blocks_cross_origin_contagion_and_unbacked_taz_or_um_mint() {
        let mut ts = InteropTurnstile::default();
        let pid = InteropProofId::Tip20ReceiptLog {
            block_number: 100,
            tx_index: 0,
            log_index: 0,
        };
        // Tempo CANNOT mint ETH.sep, TAZ, foreign ERC-20, or unbacked UM.
        assert!(matches!(
            ts.validate_inbound(CHAIN_ID_TEMPO_MODERATO, "ETH.sep", 100, &pid, 1),
            Err(InteropTurnstileError::OriginViolation { .. })
        ));
        assert!(matches!(
            ts.validate_inbound(CHAIN_ID_TEMPO_MODERATO, "TAZ", 100, &pid, 1),
            Err(InteropTurnstileError::OriginViolation { .. })
        ));
        assert!(matches!(
            ts.validate_inbound(
                CHAIN_ID_TEMPO_MODERATO,
                "erc20/11155111/0x1c7d4b196cb0c7b01d743fbc6116a902379c7238",
                100,
                &pid,
                1,
            ),
            Err(InteropTurnstileError::OriginViolation { .. })
        ));
        assert!(matches!(
            ts.validate_inbound(CHAIN_ID_TEMPO_MODERATO, "upenumbra", 100, &pid, 1),
            Err(InteropTurnstileError::UnbackedUmReturn { .. })
        ));
        // After exporting 500 UM to Tempo, returning 500 UM succeeds and returning 1 more fails.
        ts.record_outbound_export(CHAIN_ID_TEMPO_MODERATO, "upenumbra", 500)
            .unwrap();
        let nf = ts
            .validate_inbound(CHAIN_ID_TEMPO_MODERATO, "upenumbra", 500, &pid, 1)
            .unwrap();
        ts.commit_inbound(CHAIN_ID_TEMPO_MODERATO, "upenumbra", 500, &nf, 1)
            .unwrap();
        let pid2 = InteropProofId::Tip20ReceiptLog {
            block_number: 101,
            tx_index: 0,
            log_index: 0,
        };
        assert!(matches!(
            ts.validate_inbound(CHAIN_ID_TEMPO_MODERATO, "upenumbra", 1, &pid2, 1),
            Err(InteropTurnstileError::UnbackedUmReturn { .. })
        ));
    }

    #[test]
    fn velocity_circuit_breaker_trips_only_affected_bridge_bucket() {
        let mut ts = InteropTurnstile::default();
        let key = bucket_key(CHAIN_ID_TEMPO_MODERATO, "pathUSD");
        let mut b = BridgeBucket::new(CHAIN_ID_TEMPO_MODERATO, "pathUSD", 1);
        b.max_epoch_mint_micro = 500;
        b.max_supply_micro = 5_000;
        ts.buckets.insert(key.clone(), b);

        let p1 = InteropProofId::Tip20ReceiptLog { block_number: 1, tx_index: 0, log_index: 0 };
        let nf1 = ts.validate_inbound(CHAIN_ID_TEMPO_MODERATO, "pathUSD", 400, &p1, 1).unwrap();
        ts.commit_inbound(CHAIN_ID_TEMPO_MODERATO, "pathUSD", 400, &nf1, 1).unwrap();

        let p2 = InteropProofId::Tip20ReceiptLog { block_number: 2, tx_index: 0, log_index: 0 };
        let err = ts.validate_inbound(CHAIN_ID_TEMPO_MODERATO, "pathUSD", 200, &p2, 1).unwrap_err();
        assert!(matches!(err, InteropTurnstileError::VelocityCapExceeded { .. }));
        ts.trip_bucket_breaker(CHAIN_ID_TEMPO_MODERATO, "pathUSD", err.to_string());

        // Offending bucket is frozen...
        assert!(matches!(
            ts.validate_inbound(CHAIN_ID_TEMPO_MODERATO, "pathUSD", 1, &p2, 2),
            Err(InteropTurnstileError::BreakerTripped { .. })
        ));
        // ...while Ethereum Sepolia remains completely unaffected!
        let p_eth = InteropProofId::VaultNonce { vault: [0x22u8; 20], nonce: 1 };
        assert!(ts.validate_inbound(CHAIN_ID_ETH_SEPOLIA, "ETH.sep", 1_000, &p_eth, 1).is_ok());
    }

    #[test]
    fn epoch_rollover_resets_velocity_window_while_preserving_hard_supply_cap() {
        let mut ts = InteropTurnstile::default();
        let mut b = BridgeBucket::new(CHAIN_ID_BASE_SEPOLIA, "ETH.base-sep", 1);
        b.max_epoch_mint_micro = 500;
        b.max_supply_micro = 700;
        ts.buckets.insert(bucket_key(CHAIN_ID_BASE_SEPOLIA, "ETH.base-sep"), b);

        let p1 = InteropProofId::VaultNonce { vault: [1u8; 20], nonce: 1 };
        let nf1 = ts.validate_inbound(CHAIN_ID_BASE_SEPOLIA, "ETH.base-sep", 500, &p1, 1).unwrap();
        ts.commit_inbound(CHAIN_ID_BASE_SEPOLIA, "ETH.base-sep", 500, &nf1, 1).unwrap();

        // Epoch 2 resets velocity window so +200 succeeds...
        let p2 = InteropProofId::VaultNonce { vault: [1u8; 20], nonce: 2 };
        let nf2 = ts.validate_inbound(CHAIN_ID_BASE_SEPOLIA, "ETH.base-sep", 200, &p2, 2).unwrap();
        ts.commit_inbound(CHAIN_ID_BASE_SEPOLIA, "ETH.base-sep", 200, &nf2, 2).unwrap();

        // ...but epoch 3 still enforces the hard supply cap (700)!
        let p3 = InteropProofId::VaultNonce { vault: [1u8; 20], nonce: 3 };
        assert!(matches!(
            ts.validate_inbound(CHAIN_ID_BASE_SEPOLIA, "ETH.base-sep", 1, &p3, 3),
            Err(InteropTurnstileError::SupplyCapExceeded { .. })
        ));
    }

    #[test]
    fn validate_does_not_mutate_state_on_failure() {
        let ts = InteropTurnstile::default();
        let pid = InteropProofId::VaultNonce { vault: [9u8; 20], nonce: 9 };
        let _ = ts.validate_inbound(CHAIN_ID_BSC_TESTNET, "TAZ", 100, &pid, 1);
        assert!(ts.claimed_nullifiers.is_empty());
        assert!(ts.buckets.is_empty());
    }

    #[test]
    fn commit_inbound_revalidates_paused_breaker_and_stale_epoch() {
        let mut ts = InteropTurnstile::default();
        let nf_a = "aa".repeat(32);
        let nf_b = "bb".repeat(32);
        // Paused chain rejected even with a well-formed nullifier.
        ts.paused_chains.insert(CHAIN_ID_ETH_SEPOLIA);
        assert!(matches!(
            ts.commit_inbound(CHAIN_ID_ETH_SEPOLIA, "ETH.sep", 100, &nf_a, 1),
            Err(InteropTurnstileError::ChainPaused(_))
        ));
        // Zero amount rejected.
        assert!(matches!(
            ts.commit_inbound(CHAIN_ID_TEMPO_MODERATO, "pathUSD", 0, &nf_a, 1),
            Err(InteropTurnstileError::ZeroAmount)
        ));
        // Breaker-tripped bucket rejected.
        ts.trip_bucket_breaker(CHAIN_ID_TEMPO_MODERATO, "pathUSD", "test");
        assert!(matches!(
            ts.commit_inbound(CHAIN_ID_TEMPO_MODERATO, "pathUSD", 100, &nf_a, 1),
            Err(InteropTurnstileError::BreakerTripped { .. })
        ));
        // Stale epoch (current_epoch < bucket.epoch_window_id) rejected.
        let mut ts2 = InteropTurnstile::default();
        let mut b = BridgeBucket::new(CHAIN_ID_BASE_SEPOLIA, "ETH.base-sep", 5);
        b.max_epoch_mint_micro = 500;
        b.max_supply_micro = 5_000;
        ts2.buckets.insert(bucket_key(CHAIN_ID_BASE_SEPOLIA, "ETH.base-sep"), b);
        assert!(matches!(
            ts2.commit_inbound(CHAIN_ID_BASE_SEPOLIA, "ETH.base-sep", 100, &nf_b, 4),
            Err(InteropTurnstileError::VelocityCapExceeded { .. })
        ));
        // Current epoch still succeeds on the fresh turnstile.
        assert!(ts2.commit_inbound(CHAIN_ID_BASE_SEPOLIA, "ETH.base-sep", 100, &nf_b, 5).is_ok());
    }

    #[test]
    fn validate_inbound_rejects_stale_epoch_with_velocity_cap_exceeded() {
        let mut ts = InteropTurnstile::default();
        let mut b = BridgeBucket::new(CHAIN_ID_BASE_SEPOLIA, "ETH.base-sep", 5);
        b.max_epoch_mint_micro = 500;
        b.max_supply_micro = 5_000;
        ts.buckets
            .insert(bucket_key(CHAIN_ID_BASE_SEPOLIA, "ETH.base-sep"), b);
        let pid = InteropProofId::VaultNonce {
            vault: [0x33u8; 20],
            nonce: 1,
        };
        assert!(matches!(
            ts.validate_inbound(CHAIN_ID_BASE_SEPOLIA, "ETH.base-sep", 100, &pid, 4),
            Err(InteropTurnstileError::VelocityCapExceeded { .. })
        ));
        assert!(ts
            .validate_inbound(CHAIN_ID_BASE_SEPOLIA, "ETH.base-sep", 100, &pid, 5)
            .is_ok());
    }

    #[test]
    fn commit_inbound_rejects_invalid_nullifier_hex_without_mutating_state() {
        let mut ts = InteropTurnstile::default();
        let non_hex = format!("{}zz", "a".repeat(62));
        let too_long = "a".repeat(66);
        for bad in ["", "aa", "bb", non_hex.as_str(), too_long.as_str()] {
            assert!(
                matches!(
                    ts.commit_inbound(CHAIN_ID_ETH_SEPOLIA, "ETH.sep", 100, bad, 1),
                    Err(InteropTurnstileError::InvalidNullifier(_))
                ),
                "expected InvalidNullifier for '{bad}'"
            );
        }
        assert!(ts.claimed_nullifiers.is_empty());
        assert!(ts.buckets.is_empty());
    }

    #[test]
    fn record_outbound_export_enforces_pause_allowlist_and_checked_arithmetic() {
        let mut ts = InteropTurnstile::default();
        // Unallowlisted denom rejected
        assert!(matches!(
            ts.record_outbound_export(CHAIN_ID_ETH_SEPOLIA, "BTC", 100),
            Err(InteropTurnstileError::OriginViolation { .. })
        ));
        // Paused chain rejected
        ts.paused_chains.insert(CHAIN_ID_ETH_SEPOLIA);
        assert!(matches!(
            ts.record_outbound_export(CHAIN_ID_ETH_SEPOLIA, "upenumbra", 100),
            Err(InteropTurnstileError::ChainPaused(CHAIN_ID_ETH_SEPOLIA))
        ));
        ts.paused_chains.remove(&CHAIN_ID_ETH_SEPOLIA);
        // Underflow on bucket net_minted_micro rejected
        let key = bucket_key(CHAIN_ID_ETH_SEPOLIA, "ETH.sep");
        ts.buckets.insert(key, BridgeBucket::new(CHAIN_ID_ETH_SEPOLIA, "ETH.sep", 1));
        assert!(matches!(
            ts.record_outbound_export(CHAIN_ID_ETH_SEPOLIA, "ETH.sep", 10),
            Err(InteropTurnstileError::UnbackedUmReturn { .. })
        ));
        // Overflow on exported_um_by_chain rejected
        ts.exported_um_by_chain.insert(CHAIN_ID_ETH_SEPOLIA, u128::MAX);
        assert!(matches!(
            ts.record_outbound_export(CHAIN_ID_ETH_SEPOLIA, "upenumbra", 1),
            Err(InteropTurnstileError::SupplyCapExceeded { .. })
        ));
    }

    #[test]
    fn p4_r3_01_native_upenumbra_export_return_reexport_roundtrip() {
        let mut ts = InteropTurnstile::default();
        let p1 = InteropProofId::Tip20ReceiptLog {
            block_number: 10,
            tx_index: 0,
            log_index: 0,
        };
        // Export 500 -> return 500 -> export 500 must succeed cleanly.
        ts.record_outbound_export(CHAIN_ID_TEMPO_MODERATO, "upenumbra", 500)
            .unwrap();
        let nf = ts
            .validate_inbound(CHAIN_ID_TEMPO_MODERATO, "upenumbra", 500, &p1, 1)
            .unwrap();
        ts.commit_inbound(CHAIN_ID_TEMPO_MODERATO, "upenumbra", 500, &nf, 1)
            .unwrap();
        assert_eq!(
            ts.exported_um_by_chain
                .get(&CHAIN_ID_TEMPO_MODERATO)
                .copied()
                .unwrap_or(0),
            0
        );
        ts.record_outbound_export(CHAIN_ID_TEMPO_MODERATO, "upenumbra", 500)
            .unwrap();
        assert_eq!(
            ts.exported_um_by_chain
                .get(&CHAIN_ID_TEMPO_MODERATO)
                .copied()
                .unwrap_or(0),
            500
        );
        // Native `upenumbra` returns skip `net_minted_micro` (bounded by `exported_um_by_chain`),
        // while `total_minted_micro` still records cumulative return telemetry.
        let key = bucket_key(CHAIN_ID_TEMPO_MODERATO, "upenumbra");
        assert_eq!(ts.buckets[&key].net_minted_micro, 0);
        assert_eq!(ts.buckets[&key].total_minted_micro, 500);
        // Even an asymmetric partial return (export 500 -> return 200 -> export 500) works.
        let mut ts2 = InteropTurnstile::default();
        ts2.record_outbound_export(CHAIN_ID_TEMPO_MODERATO, "upenumbra", 500)
            .unwrap();
        let nf2 = ts2
            .validate_inbound(CHAIN_ID_TEMPO_MODERATO, "upenumbra", 200, &p1, 1)
            .unwrap();
        ts2.commit_inbound(CHAIN_ID_TEMPO_MODERATO, "upenumbra", 200, &nf2, 1)
            .unwrap();
        ts2.record_outbound_export(CHAIN_ID_TEMPO_MODERATO, "upenumbra", 500)
            .unwrap();
        assert_eq!(ts2.exported_um_by_chain[&CHAIN_ID_TEMPO_MODERATO], 800);
    }

    #[test]
    fn p4_r4_03_native_upenumbra_returns_exceed_default_supply_cap_across_epochs() {
        let mut ts = InteropTurnstile::default();
        let chunk: u64 = 100_000_000_000; // equals DEFAULT_BUCKET_MAX_EPOCH_MINT_MICRO
        // Export and return 12 epochs = 1_200_000_000_000 (> DEFAULT_BUCKET_MAX_SUPPLY_MICRO).
        for epoch in 1u64..=12 {
            ts.record_outbound_export(CHAIN_ID_ETH_SEPOLIA, "upenumbra", chunk)
                .expect("export");
            let pid = InteropProofId::VaultNonce {
                vault: [0x55u8; 20],
                nonce: epoch,
            };
            let nf = ts
                .validate_inbound(CHAIN_ID_ETH_SEPOLIA, "upenumbra", chunk, &pid, epoch)
                .expect("validate return");
            ts.commit_inbound(CHAIN_ID_ETH_SEPOLIA, "upenumbra", chunk, &nf, epoch)
                .expect("commit return");
        }
        let key = bucket_key(CHAIN_ID_ETH_SEPOLIA, "upenumbra");
        assert_eq!(ts.buckets[&key].total_minted_micro, 12 * (chunk as u128));
        assert_eq!(ts.buckets[&key].net_minted_micro, 0);
        assert_eq!(ts.exported_um_by_chain[&CHAIN_ID_ETH_SEPOLIA], 0);

        // Unbacked return MUST still be rejected.
        let pid_unbacked = InteropProofId::VaultNonce {
            vault: [0x55u8; 20],
            nonce: 99,
        };
        assert!(matches!(
            ts.validate_inbound(CHAIN_ID_ETH_SEPOLIA, "upenumbra", 1, &pid_unbacked, 13),
            Err(InteropTurnstileError::UnbackedUmReturn { .. })
        ));

        // Per-epoch velocity cap MUST still be enforced on native `upenumbra` returns.
        ts.record_outbound_export(CHAIN_ID_ETH_SEPOLIA, "upenumbra", 1)
            .expect("export 1");
        assert!(matches!(
            ts.validate_inbound(CHAIN_ID_ETH_SEPOLIA, "upenumbra", 1, &pid_unbacked, 12),
            Err(InteropTurnstileError::VelocityCapExceeded { .. })
        ));
    }

    #[test]
    fn p4_r3_18_validate_inbound_rejects_u128_max_overflow() {
        let mut ts = InteropTurnstile::default();
        let key = bucket_key(CHAIN_ID_ETH_SEPOLIA, "ETH.sep");
        let mut b = BridgeBucket::new(CHAIN_ID_ETH_SEPOLIA, "ETH.sep", 1);
        b.max_supply_micro = u128::MAX;
        b.net_minted_micro = u128::MAX;
        b.max_epoch_mint_micro = u128::MAX;
        b.epoch_minted_micro = 0;
        ts.buckets.insert(key.clone(), b);

        let pid = InteropProofId::VaultNonce {
            vault: [0x44u8; 20],
            nonce: 1,
        };
        assert!(matches!(
            ts.validate_inbound(CHAIN_ID_ETH_SEPOLIA, "ETH.sep", 1, &pid, 1),
            Err(InteropTurnstileError::SupplyCapExceeded { .. })
        ));

        let b_mut = ts.buckets.get_mut(&key).unwrap();
        b_mut.net_minted_micro = 0;
        b_mut.epoch_minted_micro = u128::MAX;
        assert!(matches!(
            ts.validate_inbound(CHAIN_ID_ETH_SEPOLIA, "ETH.sep", 1, &pid, 1),
            Err(InteropTurnstileError::VelocityCapExceeded { .. })
        ));
    }
}
