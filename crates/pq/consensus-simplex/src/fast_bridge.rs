//! Trustless Permissionless Intent-Filler Fast Bridge (`fast_bridge`).
//!
//! Architecture (Across / Relay / Hyperliquid-style, ZERO validator trust):
//! 1. A depositor sends funds to `PenumbraV2BridgeVaultV2` on Ethereum Sepolia, Arbitrum Sepolia,
//!    or Base Sepolia (emitting `ShieldedDeposit` / `ShieldedDepositV2`).
//! 2. Optionally, the depositor posts a fast-bridge intent (`POST /bridge/fast/register-intent`)
//!    declaring `(chain_id, nonce, denom, gross_amount_micro, recipient_pq_addr, max_fee_bps)`.
//!    The `max_fee_bps` cap is strictly bounded by `PROTOCOL_MAX_FAST_FEE_BPS` (0.50%) and is
//!    immutable once registered for `(chain_id, nonce)`.
//! 3. Any permissionless filler running `pd fill-bridge` verifies the deposit on the source chain
//!    using its own RPC and submits a **real Ligerito HVZK `PqTransaction`** transferring
//!    `net_amount_micro = gross_amount_micro - fee_micro` from its own shielded balance to
//!    `recipient_pq_addr` (`POST /bridge/fast/fill`).
//! 4. **Zero unbacked minting:** Penumbra consensus never mints on unconfirmed L2 roots. Only the
//!    filler's real shielded funds move instantly.
//! 5. Later, when the canonical offline cryptographic light client (`eth` Beacon BLS12-381,
//!    `arb` BoLD + Outbox Merkle, `base` OP Stack fault-proof EIP-1186, etc.) proves the deposit,
//!    `resolve_canonical_settlement` redirects the canonical mint to `filler_pq_addr` **if and only
//!    if** `(denom, gross_amount_micro, recipient_sha256)` match the filled assignment verbatim.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Hard protocol ceiling on intent-filler fees (0.50% = 50 bps).
pub const PROTOCOL_MAX_FAST_FEE_BPS: u16 = 50;

/// Default fee cap requested by Veil UI (0.10% = 10 bps).
pub const DEFAULT_FAST_FEE_BPS: u16 = 10;

/// Default intent expiration window in seconds (2 hours).
pub const DEFAULT_INTENT_TTL_SECS: u64 = 7_200;

/// Maximum intent TTL in seconds (14 days, covering mainnet optimistic challenge windows).
pub const MAX_INTENT_TTL_SECS: u64 = 14 * 24 * 3_600;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentStatus {
    Open,
    Filled,
    Settled,
    Expired,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FastBridgeIntent {
    pub chain_id: u64,
    pub nonce: u64,
    pub tx_hash: String,
    pub token_hex: String,
    pub denom: String,
    pub gross_amount_micro: u64,
    pub recipient_pq_addr: String,
    pub recipient_sha256_hex: String,
    pub max_fee_bps: u16,
    pub created_at_unix: u64,
    pub expiry_unix: u64,
    pub status: IntentStatus,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FastFillAssignment {
    pub chain_id: u64,
    pub nonce: u64,
    pub denom: String,
    pub gross_amount_micro: u64,
    pub net_amount_micro: u64,
    pub fee_micro: u64,
    pub recipient_pq_addr: String,
    pub recipient_sha256: [u8; 32],
    pub filler_pq_addr: String,
    pub fill_height: u64,
    pub fill_output_position: u64,
    pub fill_tx_effect_hash_hex: String,
    pub filled_at_unix: u64,
    pub settled: bool,
    pub settled_at_height: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FastBridgeIntentView {
    pub intent: FastBridgeIntent,
    pub fill: Option<FastFillAssignment>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FastBridgeStore {
    #[serde(default)]
    pub intents: BTreeMap<String, FastBridgeIntent>,
    #[serde(default)]
    pub fills: BTreeMap<String, FastFillAssignment>,
    #[serde(skip)]
    in_flight: BTreeSet<String>,
    #[serde(default)]
    pub total_fast_fills: u64,
    #[serde(default)]
    pub total_settled_fills: u64,
    #[serde(default)]
    pub total_fast_volume_micro: u128,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FastBridgeError {
    #[error("invalid intent: {0}")]
    InvalidIntent(&'static str),
    #[error("max_fee_bps {got} exceeds protocol cap {max}")]
    FeeCapExceeded { got: u16, max: u16 },
    #[error("intent {chain_id}:{nonce} conflicts with existing registration: {reason}")]
    Conflict {
        chain_id: u64,
        nonce: u64,
        reason: &'static str,
    },
    #[error("intent {chain_id}:{nonce} not found")]
    NotFound { chain_id: u64, nonce: u64 },
    #[error("intent {chain_id}:{nonce} is not open (status={status:?})")]
    NotOpen {
        chain_id: u64,
        nonce: u64,
        status: IntentStatus,
    },
    #[error("intent {chain_id}:{nonce} has expired")]
    Expired { chain_id: u64, nonce: u64 },
    #[error("intent {chain_id}:{nonce} is already being filled")]
    InFlight { chain_id: u64, nonce: u64 },
    #[error("fill mismatch: {0}")]
    FillMismatch(&'static str),
    #[error("fill fee {fee_micro} exceeds allowed max {max_fee_micro}")]
    FillFeeTooHigh { fee_micro: u64, max_fee_micro: u64 },
    #[error("io error: {0}")]
    Io(String),
}

pub fn intent_key(chain_id: u64, nonce: u64) -> String {
    format!("{chain_id}:{nonce}")
}

pub fn sha256_recipient(recipient_pq_addr: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(recipient_pq_addr.trim().as_bytes());
    h.finalize().into()
}

pub fn max_fee_for_intent(gross_amount_micro: u64, max_fee_bps: u16) -> u64 {
    ((gross_amount_micro as u128) * (max_fee_bps as u128) / 10_000u128) as u64
}

pub struct RegisterIntentInput {
    pub chain_id: u64,
    pub nonce: u64,
    pub tx_hash: String,
    pub token_hex: String,
    pub denom: String,
    pub gross_amount_micro: u64,
    pub recipient_pq_addr: String,
    pub max_fee_bps: u16,
    pub ttl_secs: Option<u64>,
    pub now_unix: u64,
}

pub struct ReserveFillInput {
    pub chain_id: u64,
    pub nonce: u64,
    pub denom: String,
    pub gross_amount_micro: u64,
    pub net_amount_micro: u64,
    pub recipient_pq_addr: String,
    pub now_unix: u64,
}

pub struct CommitFillInput {
    pub chain_id: u64,
    pub nonce: u64,
    pub denom: String,
    pub gross_amount_micro: u64,
    pub net_amount_micro: u64,
    pub recipient_pq_addr: String,
    pub filler_pq_addr: String,
    pub fill_height: u64,
    pub fill_output_position: u64,
    pub fill_tx_effect_hash_hex: String,
    pub now_unix: u64,
}

impl FastBridgeStore {
    pub fn is_in_flight(&self, chain_id: u64, nonce: u64) -> bool {
        self.in_flight.contains(&intent_key(chain_id, nonce))
    }

    #[cfg(test)]
    pub fn load_or_init(path: &Path) -> Self {
        let Ok(bytes) = std::fs::read(path) else {
            return Self::default();
        };
        serde_json::from_slice(&bytes).unwrap_or_default()
    }

    /// Strictly load from disk; returns an empty store only when the file does not exist.
    pub fn load_strict(path: &Path) -> Result<Self, FastBridgeError> {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(FastBridgeError::Io(format!("read {}: {e}", path.display()))),
        };
        serde_json::from_slice(&bytes)
            .map_err(|e| FastBridgeError::Io(format!("decode {}: {e}", path.display())))
    }

    pub fn save(&self, path: &Path) -> Result<(), FastBridgeError> {
        let json = serde_json::to_vec_pretty(self)
            .map_err(|e| FastBridgeError::Io(format!("serialize: {e}")))?;
        crate::atomic_write_private(path, &json)
            .map_err(|e| FastBridgeError::Io(format!("save {}: {e}", path.display())))?;
        Ok(())
    }

    /// Register a fast-bridge intent for `(chain_id, nonce)`.
    ///
    /// Security invariants:
    /// - `max_fee_bps <= PROTOCOL_MAX_FAST_FEE_BPS` (0.50%).
    /// - Once registered, `recipient_sha256`, `denom`, `gross_amount_micro`, and `tx_hash` cannot
    ///   change, and `max_fee_bps` can NEVER be increased (immutable fee cap).
    pub fn register_intent(
        &mut self,
        inp: RegisterIntentInput,
    ) -> Result<FastBridgeIntent, FastBridgeError> {
        if inp.nonce == 0 {
            return Err(FastBridgeError::InvalidIntent("nonce must be > 0"));
        }
        if inp.gross_amount_micro == 0 {
            return Err(FastBridgeError::InvalidIntent(
                "gross_amount_micro must be > 0",
            ));
        }
        let tx_hash = inp.tx_hash.trim().to_ascii_lowercase();
        if tx_hash.is_empty() || !tx_hash.starts_with("0x") || tx_hash.len() != 66 {
            return Err(FastBridgeError::InvalidIntent("invalid tx_hash"));
        }
        let recipient = inp.recipient_pq_addr.trim().to_string();
        if recipient.is_empty() {
            return Err(FastBridgeError::InvalidIntent("empty recipient_pq_addr"));
        }
        let denom = inp.denom.trim().to_string();
        if denom.is_empty() {
            return Err(FastBridgeError::InvalidIntent("empty denom"));
        }
        if inp.max_fee_bps > PROTOCOL_MAX_FAST_FEE_BPS {
            return Err(FastBridgeError::FeeCapExceeded {
                got: inp.max_fee_bps,
                max: PROTOCOL_MAX_FAST_FEE_BPS,
            });
        }
        let recip_hash_hex = hex::encode(sha256_recipient(&recipient));
        let key = intent_key(inp.chain_id, inp.nonce);

        if let Some(existing) = self.intents.get(&key) {
            let same_deposit = existing.recipient_sha256_hex == recip_hash_hex
                && existing.gross_amount_micro == inp.gross_amount_micro
                && existing.denom == denom
                && existing.tx_hash == tx_hash;
            // Allow reclaiming a squatted expired Open intent for a DIFFERENT deposit, while
            // keeping `max_fee_bps` strictly immutable for the same deposit!
            if !same_deposit
                && existing.status == IntentStatus::Open
                && inp.now_unix >= existing.expiry_unix
                && !self.in_flight.contains(&key)
            {
                // Fall through and replace expired squatted Open intent.
            } else {
                if existing.recipient_sha256_hex != recip_hash_hex {
                    return Err(FastBridgeError::Conflict {
                        chain_id: inp.chain_id,
                        nonce: inp.nonce,
                        reason: "recipient_sha256 mismatch",
                    });
                }
                if existing.gross_amount_micro != inp.gross_amount_micro || existing.denom != denom {
                    return Err(FastBridgeError::Conflict {
                        chain_id: inp.chain_id,
                        nonce: inp.nonce,
                        reason: "amount or denom mismatch",
                    });
                }
                if inp.max_fee_bps > existing.max_fee_bps {
                    return Err(FastBridgeError::Conflict {
                        chain_id: inp.chain_id,
                        nonce: inp.nonce,
                        reason: "max_fee_bps cannot be increased after registration",
                    });
                }
                return Ok(existing.clone());
            }
        }
        const MAX_FAST_BRIDGE_INTENTS: usize = 50_000;
        const MAX_OPEN_INTENTS_PER_RECIPIENT: usize = 64;
        let open_for_recipient = self
            .intents
            .values()
            .filter(|it| {
                it.status == IntentStatus::Open
                    && inp.now_unix < it.expiry_unix
                    && it.recipient_sha256_hex == recip_hash_hex
            })
            .count();
        if open_for_recipient >= MAX_OPEN_INTENTS_PER_RECIPIENT {
            return Err(FastBridgeError::InvalidIntent(
                "too many open fast bridge intents for recipient",
            ));
        }
        if self.intents.len() >= MAX_FAST_BRIDGE_INTENTS {
            // Preserve active in-flight intents; only reap expired in-flight entries past grace.
            const IN_FLIGHT_EXPIRY_GRACE_SECS: u64 = 300;
            let in_flight = &self.in_flight;
            let mut reaped_in_flight = Vec::new();
            self.intents.retain(|k, it| {
                let is_expired_open =
                    it.status == IntentStatus::Open && inp.now_unix >= it.expiry_unix;
                if !is_expired_open {
                    return true;
                }
                if !in_flight.contains(k) {
                    return false;
                }
                if inp.now_unix >= it.expiry_unix.saturating_add(IN_FLIGHT_EXPIRY_GRACE_SECS) {
                    reaped_in_flight.push(k.clone());
                    return false;
                }
                true
            });
            for k in reaped_in_flight {
                self.in_flight.remove(&k);
            }
            if self.intents.len() >= MAX_FAST_BRIDGE_INTENTS {
                let oldest_open = self
                    .intents
                    .iter()
                    .filter(|(k, it)| it.status == IntentStatus::Open && !self.in_flight.contains(*k))
                    .min_by_key(|(_, it)| it.created_at_unix)
                    .map(|(k, _)| k.clone());
                if let Some(evict_key) = oldest_open {
                    self.intents.remove(&evict_key);
                } else {
                    return Err(FastBridgeError::InvalidIntent(
                        "fast bridge intent table full",
                    ));
                }
            }
        }

        let ttl = inp
            .ttl_secs
            .unwrap_or(DEFAULT_INTENT_TTL_SECS)
            .clamp(60, MAX_INTENT_TTL_SECS);
        let token_hex = if inp.token_hex.trim().is_empty() {
            "0x0000000000000000000000000000000000000000".to_string()
        } else {
            inp.token_hex.trim().to_ascii_lowercase()
        };
        let intent = FastBridgeIntent {
            chain_id: inp.chain_id,
            nonce: inp.nonce,
            tx_hash,
            token_hex,
            denom,
            gross_amount_micro: inp.gross_amount_micro,
            recipient_pq_addr: recipient,
            recipient_sha256_hex: recip_hash_hex,
            max_fee_bps: inp.max_fee_bps,
            created_at_unix: inp.now_unix,
            expiry_unix: inp.now_unix.saturating_add(ttl),
            status: IntentStatus::Open,
        };
        self.intents.insert(key, intent.clone());
        Ok(intent)
    }

    /// Atomically validate and reserve `(chain_id, nonce)` so two concurrent fillers cannot
    /// double-fill the same deposit. Call [`Self::release_reservation`] if tx submission fails.
    pub fn validate_and_reserve_fill(
        &mut self,
        inp: &ReserveFillInput,
    ) -> Result<FastBridgeIntent, FastBridgeError> {
        let key = intent_key(inp.chain_id, inp.nonce);
        if self.fills.contains_key(&key) {
            return Err(FastBridgeError::NotOpen {
                chain_id: inp.chain_id,
                nonce: inp.nonce,
                status: IntentStatus::Filled,
            });
        }
        if self.in_flight.contains(&key) {
            return Err(FastBridgeError::InFlight {
                chain_id: inp.chain_id,
                nonce: inp.nonce,
            });
        }
        let intent = self.intents.get(&key).ok_or(FastBridgeError::NotFound {
            chain_id: inp.chain_id,
            nonce: inp.nonce,
        })?;
        if intent.status != IntentStatus::Open {
            return Err(FastBridgeError::NotOpen {
                chain_id: inp.chain_id,
                nonce: inp.nonce,
                status: intent.status,
            });
        }
        if inp.now_unix >= intent.expiry_unix {
            return Err(FastBridgeError::Expired {
                chain_id: inp.chain_id,
                nonce: inp.nonce,
            });
        }
        if intent.denom != inp.denom.trim() {
            return Err(FastBridgeError::FillMismatch("denom does not match intent"));
        }
        if intent.gross_amount_micro != inp.gross_amount_micro {
            return Err(FastBridgeError::FillMismatch(
                "gross_amount_micro does not match intent",
            ));
        }
        if intent.recipient_pq_addr != inp.recipient_pq_addr.trim() {
            return Err(FastBridgeError::FillMismatch(
                "recipient_pq_addr does not match intent",
            ));
        }
        if inp.net_amount_micro == 0 || inp.net_amount_micro > inp.gross_amount_micro {
            return Err(FastBridgeError::FillMismatch(
                "net_amount_micro must be in 1..=gross_amount_micro",
            ));
        }
        let fee_micro = inp.gross_amount_micro - inp.net_amount_micro;
        let max_fee_micro = max_fee_for_intent(intent.gross_amount_micro, intent.max_fee_bps);
        if fee_micro > max_fee_micro {
            return Err(FastBridgeError::FillFeeTooHigh {
                fee_micro,
                max_fee_micro,
            });
        }
        let snapshot = intent.clone();
        self.in_flight.insert(key);
        Ok(snapshot)
    }

    pub fn release_reservation(&mut self, chain_id: u64, nonce: u64) {
        self.in_flight.remove(&intent_key(chain_id, nonce));
    }

    /// Record a finalized on-chain filler `PqTransaction` as the canonical settlement assignee.
    ///
    /// Requires the intent to have been reserved via [`Self::validate_and_reserve_fill`] and
    /// re-validates all immutable intent fields and fee bounds before committing.
    pub fn commit_fill(
        &mut self,
        inp: CommitFillInput,
    ) -> Result<FastFillAssignment, FastBridgeError> {
        let key = intent_key(inp.chain_id, inp.nonce);
        if !self.in_flight.remove(&key) {
            return Err(FastBridgeError::FillMismatch(
                "intent is not reserved in-flight",
            ));
        }
        if self.fills.contains_key(&key) {
            return Err(FastBridgeError::NotOpen {
                chain_id: inp.chain_id,
                nonce: inp.nonce,
                status: IntentStatus::Filled,
            });
        }
        let intent = self.intents.get_mut(&key).ok_or(FastBridgeError::NotFound {
            chain_id: inp.chain_id,
            nonce: inp.nonce,
        })?;
        if intent.status != IntentStatus::Open {
            return Err(FastBridgeError::NotOpen {
                chain_id: inp.chain_id,
                nonce: inp.nonce,
                status: intent.status,
            });
        }
        let denom = inp.denom.trim();
        let recipient = inp.recipient_pq_addr.trim();
        if intent.denom != denom {
            return Err(FastBridgeError::FillMismatch("denom does not match intent"));
        }
        if intent.gross_amount_micro != inp.gross_amount_micro {
            return Err(FastBridgeError::FillMismatch(
                "gross_amount_micro does not match intent",
            ));
        }
        if intent.recipient_pq_addr != recipient {
            return Err(FastBridgeError::FillMismatch(
                "recipient_pq_addr does not match intent",
            ));
        }
        if inp.net_amount_micro == 0 || inp.net_amount_micro > inp.gross_amount_micro {
            return Err(FastBridgeError::FillMismatch(
                "net_amount_micro must be in 1..=gross_amount_micro",
            ));
        }
        let fee_micro = inp.gross_amount_micro - inp.net_amount_micro;
        let max_fee_micro = max_fee_for_intent(intent.gross_amount_micro, intent.max_fee_bps);
        if fee_micro > max_fee_micro {
            return Err(FastBridgeError::FillFeeTooHigh {
                fee_micro,
                max_fee_micro,
            });
        }
        intent.status = IntentStatus::Filled;
        let recipient_sha256 = sha256_recipient(recipient);
        let assignment = FastFillAssignment {
            chain_id: inp.chain_id,
            nonce: inp.nonce,
            denom: denom.to_string(),
            gross_amount_micro: inp.gross_amount_micro,
            net_amount_micro: inp.net_amount_micro,
            fee_micro,
            recipient_pq_addr: recipient.to_string(),
            recipient_sha256,
            filler_pq_addr: inp.filler_pq_addr,
            fill_height: inp.fill_height,
            fill_output_position: inp.fill_output_position,
            fill_tx_effect_hash_hex: inp.fill_tx_effect_hash_hex,
            filled_at_unix: inp.now_unix,
            settled: false,
            settled_at_height: None,
        };
        self.fills.insert(key, assignment.clone());
        self.total_fast_fills = self.total_fast_fills.saturating_add(1);
        self.total_fast_volume_micro = self
            .total_fast_volume_micro
            .saturating_add(inp.gross_amount_micro as u128);
        Ok(assignment)
    }

    /// Resolve who should receive the canonical light-client-proven mint for `(chain_id, nonce)`.
    ///
    /// Returns `Some(filler_pq_addr)` **only** when an unsettled `FastFillAssignment` exists AND
    /// `(denom, amount_micro, recipient_sha256)` all match verbatim. Otherwise returns `None` so
    /// the original depositor receives the canonical mint.
    pub fn resolve_canonical_settlement(
        &mut self,
        chain_id: u64,
        nonce: u64,
        denom: &str,
        amount_micro: u64,
        recipient_sha256: [u8; 32],
        height: u64,
    ) -> Option<String> {
        let key = intent_key(chain_id, nonce);
        let fill = self.fills.get_mut(&key)?;
        if fill.settled {
            return None;
        }
        if fill.denom != denom
            || fill.gross_amount_micro != amount_micro
            || fill.recipient_sha256 != recipient_sha256
        {
            return None;
        }
        fill.settled = true;
        fill.settled_at_height = Some(height);
        let filler = fill.filler_pq_addr.clone();
        if let Some(intent) = self.intents.get_mut(&key) {
            intent.status = IntentStatus::Settled;
        }
        self.total_settled_fills = self.total_settled_fills.saturating_add(1);
        Some(filler)
    }

    pub fn list_intents(
        &self,
        status_filter: Option<IntentStatus>,
        chain_id_filter: Option<u64>,
        tx_hash_filter: Option<&str>,
        now_unix: u64,
    ) -> Vec<FastBridgeIntentView> {
        let tx_norm = tx_hash_filter
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        self.intents
            .iter()
            .filter_map(|(k, intent)| {
                if let Some(cid) = chain_id_filter {
                    if intent.chain_id != cid {
                        return None;
                    }
                }
                if let Some(ref th) = tx_norm {
                    if intent.tx_hash != *th {
                        return None;
                    }
                }
                let mut view_intent = intent.clone();
                if view_intent.status == IntentStatus::Open && now_unix >= view_intent.expiry_unix {
                    view_intent.status = IntentStatus::Expired;
                }
                if let Some(sf) = status_filter {
                    if view_intent.status != sf {
                        return None;
                    }
                }
                Some(FastBridgeIntentView {
                    intent: view_intent,
                    fill: self.fills.get(k).cloned(),
                })
            })
            .collect()
    }

    pub fn counts(&self, now_unix: u64) -> (usize, usize, usize, usize) {
        let (mut open, mut filled, mut settled, mut expired) = (0, 0, 0, 0);
        for intent in self.intents.values() {
            match intent.status {
                IntentStatus::Open if now_unix >= intent.expiry_unix => expired += 1,
                IntentStatus::Open => open += 1,
                IntentStatus::Filled => filled += 1,
                IntentStatus::Settled => settled += 1,
                IntentStatus::Expired => expired += 1,
            }
        }
        (open, filled, settled, expired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TX: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";
    const RECIP: &str = "penumbra2_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const FILLER: &str = "penumbra2_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn fast_bridge_register_immutable_fee_cap() {
        let mut s = FastBridgeStore::default();
        // Above protocol cap (50 bps) rejected
        let err = s
            .register_intent(RegisterIntentInput {
                chain_id: 421614,
                nonce: 1,
                tx_hash: TX.to_string(),
                token_hex: String::new(),
                denom: "ETH".to_string(),
                gross_amount_micro: 10_000,
                recipient_pq_addr: RECIP.to_string(),
                max_fee_bps: 51,
                ttl_secs: None,
                now_unix: 1000,
            })
            .unwrap_err();
        assert!(matches!(err, FastBridgeError::FeeCapExceeded { got: 51, max: 50 }));

        // Valid registration
        let it = s
            .register_intent(RegisterIntentInput {
                chain_id: 421614,
                nonce: 1,
                tx_hash: TX.to_string(),
                token_hex: String::new(),
                denom: "ETH".to_string(),
                gross_amount_micro: 10_000,
                recipient_pq_addr: RECIP.to_string(),
                max_fee_bps: 10,
                ttl_secs: None,
                now_unix: 1000,
            })
            .unwrap();
        assert_eq!(it.max_fee_bps, 10);

        // Attempting to raise fee cap fails
        let raise = s
            .register_intent(RegisterIntentInput {
                chain_id: 421614,
                nonce: 1,
                tx_hash: TX.to_string(),
                token_hex: String::new(),
                denom: "ETH".to_string(),
                gross_amount_micro: 10_000,
                recipient_pq_addr: RECIP.to_string(),
                max_fee_bps: 20,
                ttl_secs: None,
                now_unix: 1001,
            })
            .unwrap_err();
        assert!(matches!(raise, FastBridgeError::Conflict { .. }));

        // Attempting to hijack recipient fails
        let hijack = s
            .register_intent(RegisterIntentInput {
                chain_id: 421614,
                nonce: 1,
                tx_hash: TX.to_string(),
                token_hex: String::new(),
                denom: "ETH".to_string(),
                gross_amount_micro: 10_000,
                recipient_pq_addr: FILLER.to_string(),
                max_fee_bps: 10,
                ttl_secs: None,
                now_unix: 1002,
            })
            .unwrap_err();
        assert!(matches!(hijack, FastBridgeError::Conflict { .. }));
    }

    #[test]
    fn fast_bridge_greedy_filler_and_double_fill_blocked() {
        let mut s = FastBridgeStore::default();
        s.register_intent(RegisterIntentInput {
            chain_id: 421614,
            nonce: 2,
            tx_hash: TX.to_string(),
            token_hex: String::new(),
            denom: "ETH".to_string(),
            gross_amount_micro: 100_000,
            recipient_pq_addr: RECIP.to_string(),
            max_fee_bps: 10, // max fee = 100 micro
            ttl_secs: None,
            now_unix: 1000,
        })
        .unwrap();

        // Fee of 101 > 100 rejected
        let greedy = s
            .validate_and_reserve_fill(&ReserveFillInput {
                chain_id: 421614,
                nonce: 2,
                denom: "ETH".to_string(),
                gross_amount_micro: 100_000,
                net_amount_micro: 99_899,
                recipient_pq_addr: RECIP.to_string(),
                now_unix: 1005,
            })
            .unwrap_err();
        assert!(matches!(
            greedy,
            FastBridgeError::FillFeeTooHigh {
                fee_micro: 101,
                max_fee_micro: 100
            }
        ));

        // Valid reservation succeeds
        s.validate_and_reserve_fill(&ReserveFillInput {
            chain_id: 421614,
            nonce: 2,
            denom: "ETH".to_string(),
            gross_amount_micro: 100_000,
            net_amount_micro: 99_900,
            recipient_pq_addr: RECIP.to_string(),
            now_unix: 1005,
        })
        .unwrap();

        // Concurrent second filler blocked by in-flight lock
        let race = s
            .validate_and_reserve_fill(&ReserveFillInput {
                chain_id: 421614,
                nonce: 2,
                denom: "ETH".to_string(),
                gross_amount_micro: 100_000,
                net_amount_micro: 99_900,
                recipient_pq_addr: RECIP.to_string(),
                now_unix: 1005,
            })
            .unwrap_err();
        assert!(matches!(race, FastBridgeError::InFlight { .. }));

        // Release and re-reserve works cleanly
        s.release_reservation(421614, 2);
        s.validate_and_reserve_fill(&ReserveFillInput {
            chain_id: 421614,
            nonce: 2,
            denom: "ETH".to_string(),
            gross_amount_micro: 100_000,
            net_amount_micro: 99_900,
            recipient_pq_addr: RECIP.to_string(),
            now_unix: 1006,
        })
        .unwrap();
    }

    #[test]
    fn fast_bridge_canonical_settlement_redirect_and_mismatch_fallback() {
        let mut s = FastBridgeStore::default();
        s.register_intent(RegisterIntentInput {
            chain_id: 11155111,
            nonce: 7,
            tx_hash: TX.to_string(),
            token_hex: String::new(),
            denom: "ETH".to_string(),
            gross_amount_micro: 50_000,
            recipient_pq_addr: RECIP.to_string(),
            max_fee_bps: 10,
            ttl_secs: None,
            now_unix: 1000,
        })
        .unwrap();
        s.validate_and_reserve_fill(&ReserveFillInput {
            chain_id: 11155111,
            nonce: 7,
            denom: "ETH".to_string(),
            gross_amount_micro: 50_000,
            net_amount_micro: 49_950,
            recipient_pq_addr: RECIP.to_string(),
            now_unix: 1001,
        })
        .unwrap();
        s.commit_fill(CommitFillInput {
            chain_id: 11155111,
            nonce: 7,
            denom: "ETH".to_string(),
            gross_amount_micro: 50_000,
            net_amount_micro: 49_950,
            recipient_pq_addr: RECIP.to_string(),
            filler_pq_addr: FILLER.to_string(),
            fill_height: 123,
            fill_output_position: 99,
            fill_tx_effect_hash_hex: "aa".repeat(32),
            now_unix: 1002,
        })
        .unwrap();

        let h = sha256_recipient(RECIP);
        // Mismatched amount falls back to None (depositor)
        assert_eq!(
            s.resolve_canonical_settlement(11155111, 7, "ETH", 49_999, h, 200),
            None
        );
        // Mismatched denom falls back to None
        assert_eq!(
            s.resolve_canonical_settlement(11155111, 7, "USDC", 50_000, h, 200),
            None
        );
        // Exact match redirects to filler exactly once
        assert_eq!(
            s.resolve_canonical_settlement(11155111, 7, "ETH", 50_000, h, 200),
            Some(FILLER.to_string())
        );
        assert_eq!(
            s.resolve_canonical_settlement(11155111, 7, "ETH", 50_000, h, 201),
            None
        );
        assert_eq!(s.total_settled_fills, 1);
    }

    #[test]
    fn fast_bridge_commit_requires_in_flight_exact_expiry_and_per_recipient_cap() {
        let mut s = FastBridgeStore::default();
        s.register_intent(RegisterIntentInput {
            chain_id: 421614,
            nonce: 9,
            tx_hash: TX.to_string(),
            token_hex: String::new(),
            denom: "ETH".to_string(),
            gross_amount_micro: 50_000,
            recipient_pq_addr: RECIP.to_string(),
            max_fee_bps: 10,
            ttl_secs: Some(60),
            now_unix: 1000,
        })
        .unwrap();

        // Exact expiry timestamp (`now == expiry_unix == 1060`) MUST be rejected.
        assert!(matches!(
            s.validate_and_reserve_fill(&ReserveFillInput {
                chain_id: 421614,
                nonce: 9,
                denom: "ETH".to_string(),
                gross_amount_micro: 50_000,
                net_amount_micro: 49_950,
                recipient_pq_addr: RECIP.to_string(),
                now_unix: 1060,
            }),
            Err(FastBridgeError::Expired { .. })
        ));

        // Unreserved commit_fill MUST be rejected.
        assert!(matches!(
            s.commit_fill(CommitFillInput {
                chain_id: 421614,
                nonce: 9,
                denom: "ETH".to_string(),
                gross_amount_micro: 50_000,
                net_amount_micro: 49_950,
                recipient_pq_addr: RECIP.to_string(),
                filler_pq_addr: FILLER.to_string(),
                fill_height: 1,
                fill_output_position: 0,
                fill_tx_effect_hash_hex: "aa".repeat(32),
                now_unix: 1010,
            }),
            Err(FastBridgeError::FillMismatch(_))
        ));

        // Reserved commit_fill with tampered fee MUST be rejected.
        s.validate_and_reserve_fill(&ReserveFillInput {
            chain_id: 421614,
            nonce: 9,
            denom: "ETH".to_string(),
            gross_amount_micro: 50_000,
            net_amount_micro: 49_950,
            recipient_pq_addr: RECIP.to_string(),
            now_unix: 1010,
        })
        .unwrap();
        assert!(matches!(
            s.commit_fill(CommitFillInput {
                chain_id: 421614,
                nonce: 9,
                denom: "ETH".to_string(),
                gross_amount_micro: 50_000,
                net_amount_micro: 40_000,
                recipient_pq_addr: RECIP.to_string(),
                filler_pq_addr: FILLER.to_string(),
                fill_height: 1,
                fill_output_position: 0,
                fill_tx_effect_hash_hex: "aa".repeat(32),
                now_unix: 1011,
            }),
            Err(FastBridgeError::FillFeeTooHigh { .. })
        ));

        // Per-recipient Open intent cap (64) blocks flooding from one recipient.
        for n in 100u64..164 {
            s.register_intent(RegisterIntentInput {
                chain_id: 421614,
                nonce: n,
                tx_hash: TX.to_string(),
                token_hex: String::new(),
                denom: "ETH".to_string(),
                gross_amount_micro: 1_000,
                recipient_pq_addr: FILLER.to_string(),
                max_fee_bps: 10,
                ttl_secs: Some(600),
                now_unix: 1000,
            })
            .unwrap();
        }
        assert!(matches!(
            s.register_intent(RegisterIntentInput {
                chain_id: 421614,
                nonce: 164,
                tx_hash: TX.to_string(),
                token_hex: String::new(),
                denom: "ETH".to_string(),
                gross_amount_micro: 1_000,
                recipient_pq_addr: FILLER.to_string(),
                max_fee_bps: 10,
                ttl_secs: Some(600),
                now_unix: 1000,
            }),
            Err(FastBridgeError::InvalidIntent(_))
        ));
    }

    #[test]
    fn fast_bridge_retain_preserves_in_flight_and_evicts_fifo() {
        let mut s = FastBridgeStore::default();
        // 1. Insert an expired in-flight intent (within grace) and an expired in-flight past grace.
        let k_active_flight = intent_key(421614, 1);
        s.intents.insert(
            k_active_flight.clone(),
            FastBridgeIntent {
                chain_id: 421614,
                nonce: 1,
                tx_hash: TX.to_string(),
                token_hex: "0x0000000000000000000000000000000000000000".to_string(),
                denom: "ETH".to_string(),
                gross_amount_micro: 1_000,
                recipient_pq_addr: RECIP.to_string(),
                recipient_sha256_hex: hex::encode(sha256_recipient(RECIP)),
                max_fee_bps: 10,
                created_at_unix: 100,
                expiry_unix: 900, // expired at now=1000, within 300s grace
                status: IntentStatus::Open,
            },
        );
        s.in_flight.insert(k_active_flight.clone());

        let k_stale_flight = intent_key(421614, 2);
        s.intents.insert(
            k_stale_flight.clone(),
            FastBridgeIntent {
                chain_id: 421614,
                nonce: 2,
                tx_hash: TX.to_string(),
                token_hex: "0x0000000000000000000000000000000000000000".to_string(),
                denom: "ETH".to_string(),
                gross_amount_micro: 1_000,
                recipient_pq_addr: RECIP.to_string(),
                recipient_sha256_hex: hex::encode(sha256_recipient(RECIP)),
                max_fee_bps: 10,
                created_at_unix: 50,
                expiry_unix: 500, // expired at now=1000, past 300s grace
                status: IntentStatus::Open,
            },
        );
        s.in_flight.insert(k_stale_flight.clone());

        // Fill table to cap (50_000) with Filled entries so only retain runs.
        for n in 10u64..50_008 {
            s.intents.insert(
                intent_key(421614, n),
                FastBridgeIntent {
                    chain_id: 421614,
                    nonce: n,
                    tx_hash: TX.to_string(),
                    token_hex: "0x0000000000000000000000000000000000000000".to_string(),
                    denom: "ETH".to_string(),
                    gross_amount_micro: 1_000,
                    recipient_pq_addr: FILLER.to_string(),
                    recipient_sha256_hex: hex::encode(sha256_recipient(FILLER)),
                    max_fee_bps: 10,
                    created_at_unix: 200,
                    expiry_unix: 2000,
                    status: IntentStatus::Filled,
                },
            );
        }
        assert_eq!(s.intents.len(), 50_000);
        s.register_intent(RegisterIntentInput {
            chain_id: 421614,
            nonce: 90_000,
            tx_hash: TX.to_string(),
            token_hex: String::new(),
            denom: "ETH".to_string(),
            gross_amount_micro: 1_000,
            recipient_pq_addr: RECIP.to_string(),
            max_fee_bps: 10,
            ttl_secs: Some(600),
            now_unix: 1000,
        })
        .unwrap();
        assert!(
            s.intents.contains_key(&k_active_flight) && s.in_flight.contains(&k_active_flight),
            "in-flight intent within grace MUST NOT be evicted by retain"
        );
        assert!(
            !s.intents.contains_key(&k_stale_flight) && !s.in_flight.contains(&k_stale_flight),
            "stale in-flight intent past grace MUST be reaped from both maps"
        );

        // 2. Verify FIFO eviction by created_at_unix (not expiry_unix):
        //    older long-TTL intent MUST be evicted before newer short-TTL legitimate intent.
        let mut s2 = FastBridgeStore::default();
        let k_old_long_ttl = intent_key(421614, 1);
        s2.intents.insert(
            k_old_long_ttl.clone(),
            FastBridgeIntent {
                chain_id: 421614,
                nonce: 1,
                tx_hash: TX.to_string(),
                token_hex: "0x0000000000000000000000000000000000000000".to_string(),
                denom: "ETH".to_string(),
                gross_amount_micro: 1_000,
                recipient_pq_addr: FILLER.to_string(),
                recipient_sha256_hex: hex::encode(sha256_recipient(FILLER)),
                max_fee_bps: 10,
                created_at_unix: 1000,
                expiry_unix: 99_999,
                status: IntentStatus::Open,
            },
        );
        let k_new_short_ttl = intent_key(421614, 2);
        s2.intents.insert(
            k_new_short_ttl.clone(),
            FastBridgeIntent {
                chain_id: 421614,
                nonce: 2,
                tx_hash: TX.to_string(),
                token_hex: "0x0000000000000000000000000000000000000000".to_string(),
                denom: "ETH".to_string(),
                gross_amount_micro: 1_000,
                recipient_pq_addr: FILLER.to_string(),
                recipient_sha256_hex: hex::encode(sha256_recipient(FILLER)),
                max_fee_bps: 10,
                created_at_unix: 1050,
                expiry_unix: 1200,
                status: IntentStatus::Open,
            },
        );
        for n in 10u64..50_008 {
            s2.intents.insert(
                intent_key(421614, n),
                FastBridgeIntent {
                    chain_id: 421614,
                    nonce: n,
                    tx_hash: TX.to_string(),
                    token_hex: "0x0000000000000000000000000000000000000000".to_string(),
                    denom: "ETH".to_string(),
                    gross_amount_micro: 1_000,
                    recipient_pq_addr: FILLER.to_string(),
                    recipient_sha256_hex: hex::encode(sha256_recipient(FILLER)),
                    max_fee_bps: 10,
                    created_at_unix: 2000,
                    expiry_unix: 3000,
                    status: IntentStatus::Filled,
                },
            );
        }
        assert_eq!(s2.intents.len(), 50_000);
        s2.register_intent(RegisterIntentInput {
            chain_id: 421614,
            nonce: 90_001,
            tx_hash: TX.to_string(),
            token_hex: String::new(),
            denom: "ETH".to_string(),
            gross_amount_micro: 1_000,
            recipient_pq_addr: RECIP.to_string(),
            max_fee_bps: 10,
            ttl_secs: Some(600),
            now_unix: 1100,
        })
        .unwrap();
        assert!(
            !s2.intents.contains_key(&k_old_long_ttl),
            "oldest created_at_unix intent MUST be evicted first (FIFO)"
        );
        assert!(
            s2.intents.contains_key(&k_new_short_ttl),
            "newer short-TTL legitimate intent MUST NOT be evicted by long-TTL Sybil"
        );
    }
}
