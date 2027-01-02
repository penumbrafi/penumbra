//! Multi-Sequencer Syndicate ZK Rollup Layer (`syndicate_rollup`).
//!
//! Keeps Penumbra v2 L1 minimal and oracle-free while letting any Syndicate
//! — such as `stitches-rsi` (embroidery digitizing guild) or a compute market — run its own
//! sovereign ZK rollup with:
//! 1. **Bonded multi-sequencer collator set** signed with pure-BLAKE3 XMSS-lite
//!    (`ligerito-wots` WOTS+C, depth-8 Merkle tree = 256 slots/epoch, 528 B/sig, 100% PQ).
//! 2. **Polkadot Aura slot rotation + async-backing fallback**: primary collator is
//!    `active[l1_height % k]`; fallback `active[(l1_height + 1) % k]` is allowed if
//!    `l1_height > last_l1_height + 1`.
//! 3. **Objective equivocation slashing**: two distinct validly-signed headers for the same
//!    `(rollup_height, collator_id)` slash the collator immediately and disable it.
//! 4. **ZK-only instant finality**: every block requires a verified Ligerito RV32I validity proof.
//! 5. **Hard blast-radius cap**: `disbursed + pending + deltas <= treasury_escrow_cap_micro`.
//!    No rollup bug can ever mint unbacked `UM`, touch another Syndicate's treasury, or halt L1.

use std::collections::BTreeMap;
use std::path::Path;

use ligerito_wots::{Domain, WotsKeyPair, WotsPublicKey, WotsSignature, SIGNATURE_BYTES};
use penumbra_pq_pool::{blake3_hash, PqAddress};
use serde::{Deserialize, Serialize};

pub const COLLATOR_TREE_DEPTH: usize = 8;
pub const COLLATOR_EPOCH_SLOTS: usize = 1 << COLLATOR_TREE_DEPTH; // 256
pub const MAX_SYNDICATE_ROLLUPS: usize = 256;
pub const MAX_RECENT_FINALIZED_BLOCKS: usize = 64;
pub const MAX_SETTLEMENT_DELTAS_PER_BLOCK: usize = 64;
pub const MAX_COLLATORS_PER_ROLLUP: usize = 32;
pub const MAX_COLLATOR_ENTRIES_WITH_TOMBSTONES: usize = 256;
pub const MAX_ESCAPE_HATCH_DELAY_BLOCKS: u64 = 43_200;
pub const MAX_PERMISSIONLESS_FALLBACK_BLOCKS: u64 = 1_000;
pub const MAX_MEMO_BYTES: usize = 256;
pub const MAX_STR_FIELD_BYTES: usize = 64;
pub const MAX_ROLLUP_INBOX: usize = 4_096;
pub const MIN_ROLLUP_DEPOSIT_MICRO: u64 = 1_000;
pub const MAX_RETAINED_CONSUMED_INBOX: usize = 256;
pub const MAX_RETAINED_AUTHORED_HEIGHTS: usize = 1_024;
pub const MAX_AUTH_L1_HEIGHT_LAG: u64 = 2;
/// Wire prefix distinguishing Simplex-consensus rollup transactions inside `pq_txs`.
pub const ROLLUP_CONSENSUS_TX_MAGIC: [u8; 4] = *b"P2RL";
/// Default L1 block delay before an unconsumed inbox deposit can be force-exited.
pub const DEFAULT_ESCAPE_HATCH_DELAY_BLOCKS: u64 = 100;
/// Maximum recent verified DA batch word vectors retained per rollup.
pub const MAX_RECENT_DA_BATCHES: usize = 256;
/// Default L1 idle window before anyone can advance a ZK rollup permissionlessly.
pub const DEFAULT_PERMISSIONLESS_FALLBACK_BLOCKS: u64 = 16;
/// Minimum mandatory exit-window delay (30 days at 2 s slots) for Ethereum Stage-2 program upgrades.
pub const STAGE2_PROGRAM_UPGRADE_DELAY_BLOCKS: u64 = 1_296_000;

/// Queued guest program upgrade waiting for its exit-window timelock to mature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingProgramUpgrade {
    pub next_program_id_hex: String,
    pub proposed_at_l1_height: u64,
    pub activates_at_l1_height: u64,
}
/// Default minimum L1 block spacing between `OnActivity` rollup settlements (`stitches-rsi`).
pub const DEFAULT_ON_ACTIVITY_MIN_INTERVAL_BLOCKS: u64 = 3;
/// Default maximum L1 idle blocks before an `OnActivity` heartbeat overrides fee deferral (`stitches-rsi`).
pub const DEFAULT_ON_ACTIVITY_MAX_IDLE_BLOCKS: u64 = 30;

/// Pure, deterministic L1 settlement pacing policy for a Syndicate Rollup.
///
/// Decides whether an off-chain collator should settle pending L2 transactions into an L1
/// `SubmitBlock`, wait to amortize proving fees / pace blocks, or stay silent.
/// Note: kept out of `SyndicateRollupRecord` to preserve the existing snapshot serde/postcard layout.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SettlementPolicy {
    /// Settle every L1 block (activity when `pending_l2_txs > 0`, otherwise heartbeat).
    EveryBlock,
    /// Settle once at least `interval` L1 blocks have elapsed since `last_settled_l1_height`.
    EveryNBlocks { interval: u64 },
    /// Activity-gated pacing with minimum spacing, amortized fee deferral, and bounded-latency
    /// heartbeat override when `pending_l2_txs > 0`. Never emits empty blocks when idle.
    OnActivity {
        min_interval_blocks: u64,
        max_idle_blocks: u64,
    },
}

impl Default for SettlementPolicy {
    /// Default policy for `stitches-rsi`: `OnActivity { min_interval_blocks: 3, max_idle_blocks: 30 }`.
    fn default() -> Self {
        Self::OnActivity {
            min_interval_blocks: DEFAULT_ON_ACTIVITY_MIN_INTERVAL_BLOCKS,
            max_idle_blocks: DEFAULT_ON_ACTIVITY_MAX_IDLE_BLOCKS,
        }
    }
}

impl SettlementPolicy {
    /// Validate policy parameters, rejecting zero intervals and inverted idle bounds.
    pub fn validate(&self) -> Result<(), &'static str> {
        match *self {
            Self::EveryBlock => Ok(()),
            Self::EveryNBlocks { interval } => {
                if interval == 0 {
                    return Err("EveryNBlocks interval must be > 0");
                }
                Ok(())
            }
            Self::OnActivity {
                min_interval_blocks,
                max_idle_blocks,
            } => {
                if min_interval_blocks == 0 {
                    return Err("OnActivity min_interval_blocks must be > 0");
                }
                if max_idle_blocks < min_interval_blocks {
                    return Err("OnActivity max_idle_blocks must be >= min_interval_blocks");
                }
                Ok(())
            }
        }
    }
}

/// Deterministic decision returned by [`evaluate_settlement_policy`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SettlementDecision {
    /// Skip settlement because there are no pending L2 transactions (no empty L1 blocks).
    SkipNoActivity,
    /// Skip settlement because fewer than the configured interval blocks have elapsed.
    SkipIntervalWait,
    /// Skip settlement to wait for more L2 txs or lower proving fees to amortize cost.
    SkipFeeDeferred,
    /// Settle pending L2 activity now.
    SettleActivity,
    /// Settle as a heartbeat (periodic cadence or bounded-latency override during fee spikes).
    SettleHeartbeat,
}

/// Evaluate whether a Syndicate Rollup should settle at `l1_height` under `policy`.
///
/// Computes total estimated submission fee matching `debit_submit_block_fee`
/// (`FeeMarket2dState::base_fee_um(1, da_bytes)`) and `rollup-sdk/src/pacer.rs`
/// (`estimate_submit_block_fee_um`), using saturating elapsed-block arithmetic and `u128`
/// fee amortization so extreme `u64` inputs never overflow or panic (`P2-11`).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_settlement_policy(
    policy: SettlementPolicy,
    l1_height: u64,
    last_settled_l1_height: u64,
    pending_l2_txs: u64,
    current_prove_slot_price_um: u64,
    da_bytes: usize,
    da_kib_price_um: u64,
    max_fee_per_l2_tx_um: u64,
) -> SettlementDecision {
    let elapsed = l1_height.saturating_sub(last_settled_l1_height);
    let da_kib = (da_bytes as u64).div_ceil(1024).max(1);
    let estimated_fee_um =
        current_prove_slot_price_um.saturating_add(da_kib.saturating_mul(da_kib_price_um));
    match policy {
        SettlementPolicy::EveryBlock => {
            if pending_l2_txs > 0 {
                SettlementDecision::SettleActivity
            } else {
                SettlementDecision::SettleHeartbeat
            }
        }
        SettlementPolicy::EveryNBlocks { interval } => {
            if interval == 0 || elapsed >= interval {
                if pending_l2_txs > 0 {
                    SettlementDecision::SettleActivity
                } else {
                    SettlementDecision::SettleHeartbeat
                }
            } else {
                SettlementDecision::SkipIntervalWait
            }
        }
        SettlementPolicy::OnActivity {
            min_interval_blocks,
            max_idle_blocks,
        } => {
            if pending_l2_txs == 0 {
                return SettlementDecision::SkipNoActivity;
            }
            if elapsed >= max_idle_blocks {
                return SettlementDecision::SettleHeartbeat;
            }
            if elapsed < min_interval_blocks {
                return SettlementDecision::SkipIntervalWait;
            }
            if max_fee_per_l2_tx_um > 0
                && (estimated_fee_um as u128)
                    > (max_fee_per_l2_tx_um as u128).saturating_mul(pending_l2_txs as u128)
            {
                return SettlementDecision::SkipFeeDeferred;
            }
            SettlementDecision::SettleActivity
        }
    }
}

fn default_true() -> bool {
    true
}

fn push_lp(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn has_nul(s: &str) -> bool {
    s.as_bytes().contains(&0)
}

fn validate_clean_field(s: &str, max_len: usize, label: &'static str) -> Result<String, SyndicateRollupError> {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.len() > max_len || has_nul(trimmed) {
        return Err(SyndicateRollupError::Invalid(label));
    }
    Ok(trimmed.to_string())
}

/// Derive the canonical keyless shielded vault `PqAddress` for a Syndicate Rollup.
///
/// No spending key (`Vision4(ivk || d)`) preimage exists for this address; funds deposited
/// here can only be released by finalized ZK-verified L1 rollup settlement deltas or by a
/// matured censorship-resistant `ForceExit`.
pub fn rollup_vault_address(chain_id: &str, rollup_id: &str) -> PqAddress {
    let mut pre = Vec::with_capacity(chain_id.len() + rollup_id.len() + 1);
    pre.extend_from_slice(chain_id.trim().as_bytes());
    pre.push(0);
    pre.extend_from_slice(rollup_id.trim().as_bytes());
    // Domain tag is frozen so previously registered live vault addresses never drift.
    let div_h = blake3_hash(b"penumbra2-voc-rollup-vault-div-v1", &pre);
    let mut diversifier = [0u8; 16];
    diversifier.copy_from_slice(&div_h[..16]);
    let mut spend_tag = blake3_hash(b"penumbra2-voc-rollup-vault-pkd-v1", &pre);
    if spend_tag == [0u8; 32] {
        spend_tag[0] = 1;
    }
    PqAddress {
        diversifier,
        spend_tag,
    }
}


/// Derive the canonical keyless shielded bond escrow vault `PqAddress` for a Syndicate Rollup.
///
/// No spending key preimage exists for this address; locked collator share coins can only be
/// released by consensus-verified `ClaimUnbond` (after unbonding delay) or `SubmitEquivocation`.
pub fn rollup_bond_vault_address(chain_id: &str, rollup_id: &str) -> PqAddress {
    let mut pre = Vec::with_capacity(chain_id.len() + rollup_id.len() + 8);
    push_lp(&mut pre, chain_id.trim().as_bytes());
    push_lp(&mut pre, rollup_id.trim().as_bytes());
    let div_h = blake3_hash(b"penumbra2-rollup-bond-vault-div-v2", &pre);
    let mut diversifier = [0u8; 16];
    diversifier.copy_from_slice(&div_h[..16]);
    let mut spend_tag = blake3_hash(b"penumbra2-rollup-bond-vault-pkd-v2", &pre);
    if spend_tag == [0u8; 32] {
        spend_tag[0] = 1;
    }
    PqAddress {
        diversifier,
        spend_tag,
    }
}

/// Validate an optional ML-KEM-768 encapsulation key hex string (`1184` bytes = `2368` hex chars).
/// Empty/whitespace-only values normalize to `Ok(None)`.
pub fn validate_optional_mlkem_ek_hex(raw: Option<String>) -> Result<Option<String>, SyndicateRollupError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let expected_hex = penumbra_pq_pool::memo::MLKEM768_EK_BYTES * 2;
    if trimmed.len() != expected_hex {
        return Err(SyndicateRollupError::Invalid(
            "ML-KEM-768 encapsulation key must be 2368 hex chars",
        ));
    }
    let bytes = hex::decode(trimmed).map_err(|_| {
        SyndicateRollupError::Invalid("ML-KEM-768 encapsulation key must be valid hex")
    })?;
    let ek: [u8; penumbra_pq_pool::memo::MLKEM768_EK_BYTES] = bytes
        .try_into()
        .map_err(|_| SyndicateRollupError::Invalid("ML-KEM-768 encapsulation key wrong length"))?;
    if !penumbra_pq_pool::memo::PqKemEncryptedMemo::validate_mlkem768_ek(&ek) {
        return Err(SyndicateRollupError::Invalid(
            "ML-KEM-768 encapsulation key failed modulus validation",
        ));
    }
    Ok(Some(trimmed.to_ascii_lowercase()))
}

/// Bind `(chain_id, rollup_id, sender_pq_addr, memo, user_nonce, sender_ek_hex)` into a deposit
/// note's `rseed` so outer `DepositInbox` metadata cannot be swapped or front-run in the mempool.
pub fn derive_rollup_deposit_rseed(
    chain_id: &str,
    rollup_id: &str,
    sender_pq_addr: &str,
    memo: &str,
    user_nonce: &[u8; 32],
    sender_ek_hex: Option<&str>,
) -> [u8; 32] {
    let mut pre = Vec::with_capacity(
        chain_id.len() + rollup_id.len() + sender_pq_addr.len() + memo.len() + 64,
    );
    push_lp(&mut pre, chain_id.trim().as_bytes());
    push_lp(&mut pre, rollup_id.trim().as_bytes());
    push_lp(&mut pre, sender_pq_addr.trim().as_bytes());
    push_lp(&mut pre, memo.as_bytes());
    pre.extend_from_slice(user_nonce);
    match sender_ek_hex.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ek) => {
            pre.push(1);
            push_lp(&mut pre, ek.to_ascii_lowercase().as_bytes());
        }
        None => pre.push(0),
    }
    blake3_hash(b"penumbra2-rollup-deposit-rseed-v1", &pre)
}

/// Domain-separated digest signed by a collator's WOTS+C key to authorize `RequestUnbond`.
pub fn compute_unbond_auth_hash(
    chain_id: &str,
    rollup_id: &str,
    collator_id: &str,
    wots_epoch: u64,
) -> [u8; 32] {
    let mut pre = Vec::with_capacity(chain_id.len() + rollup_id.len() + collator_id.len() + 20);
    push_lp(&mut pre, chain_id.trim().as_bytes());
    push_lp(&mut pre, rollup_id.trim().as_bytes());
    push_lp(&mut pre, collator_id.trim().as_bytes());
    pre.extend_from_slice(&wots_epoch.to_le_bytes());
    blake3_hash(b"penumbra2-rollup-unbond-auth-v1", &pre)
}

/// Legacy domain constructor retained for helper compatibility; prefer [`collator_domain_for_rollup`].
pub fn collator_domain(entity_id: u32, epoch: u64, slot_idx: u32) -> Domain {
    let mut eid = [0u8; 16];
    eid[0..4].copy_from_slice(&entity_id.to_le_bytes());
    eid[4..12].copy_from_slice(&epoch.to_le_bytes());
    Domain::new(eid, slot_idx as u64)
}

/// Domain strictly bound to `(chain_id, rollup_id, entity_id, epoch, slot_idx)` preventing
/// cross-chain and cross-rollup WOTS+C key reuse and signature replay.
pub fn collator_domain_for_rollup(
    chain_id: &str,
    rollup_id: &str,
    entity_id: u32,
    epoch: u64,
    slot_idx: u32,
) -> Domain {
    let mut pre = Vec::with_capacity(chain_id.len() + rollup_id.len() + 20);
    push_lp(&mut pre, chain_id.trim().as_bytes());
    push_lp(&mut pre, rollup_id.trim().as_bytes());
    pre.extend_from_slice(&entity_id.to_le_bytes());
    pre.extend_from_slice(&epoch.to_le_bytes());
    let h = blake3_hash(b"penumbra2-rollup-collator-domain-v2", &pre);
    let mut eid = [0u8; 16];
    eid.copy_from_slice(&h[..16]);
    Domain::new(eid, slot_idx as u64)
}

fn wots_leaf_hash(pk: &[u8; 16]) -> [u8; 32] {
    blake3_hash(b"penumbra2-voc-collator-leaf-v1", pk)
}

fn wots_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    blake3_hash(b"penumbra2-voc-collator-node-v1", &buf)
}

/// Depth-8 XMSS-lite collator signature (16 B pk + 272 B WOTS+C sig + 8×32 B Merkle path).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollatorBlockSig {
    pub slot_idx: u32,
    pub wots_pk_hex: String,
    pub wots_sig_hex: String,
    pub merkle_siblings_hex: Vec<String>,
}

/// Ephemeral/epoch XMSS-lite keypair over 256 `ligerito-wots` WOTS+C one-time keys.
pub struct CollatorWotsKeypair {
    pub entity_id: u32,
    pub epoch: u64,
    keys: Vec<WotsKeyPair>,
    levels: Vec<Vec<[u8; 32]>>,
}

impl CollatorWotsKeypair {
    pub fn derive(seed: &[u8; 32], entity_id: u32, epoch: u64) -> Self {
        Self::derive_with_domain(seed, entity_id, epoch, |slot| {
            collator_domain(entity_id, epoch, slot)
        })
    }

    pub fn derive_for_rollup(
        seed: &[u8; 32],
        chain_id: &str,
        rollup_id: &str,
        entity_id: u32,
        epoch: u64,
    ) -> Self {
        Self::derive_with_domain(seed, entity_id, epoch, |slot| {
            collator_domain_for_rollup(chain_id, rollup_id, entity_id, epoch, slot)
        })
    }

    fn derive_with_domain(
        seed: &[u8; 32],
        entity_id: u32,
        epoch: u64,
        domain_fn: impl Fn(u32) -> Domain,
    ) -> Self {
        let mut keys = Vec::with_capacity(COLLATOR_EPOCH_SLOTS);
        let mut leaves = Vec::with_capacity(COLLATOR_EPOCH_SLOTS);
        for slot in 0..COLLATOR_EPOCH_SLOTS as u32 {
            let kp = WotsKeyPair::derive(seed, domain_fn(slot));
            leaves.push(wots_leaf_hash(&kp.pk.0));
            keys.push(kp);
        }
        let mut levels = Vec::with_capacity(COLLATOR_TREE_DEPTH + 1);
        levels.push(leaves);
        for _ in 0..COLLATOR_TREE_DEPTH {
            let prev = levels.last().expect("non-empty level");
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.chunks_exact(2) {
                next.push(wots_node_hash(&pair[0], &pair[1]));
            }
            levels.push(next);
        }
        Self {
            entity_id,
            epoch,
            keys,
            levels,
        }
    }

    pub fn root(&self) -> [u8; 32] {
        self.levels.last().expect("root level")[0]
    }

    pub fn root_hex(&self) -> String {
        hex::encode(self.root())
    }

    pub fn sign_header(&self, slot_idx: u32, header_hash: &[u8; 32]) -> Result<CollatorBlockSig, SyndicateRollupError> {
        let idx = slot_idx as usize;
        if idx >= COLLATOR_EPOCH_SLOTS {
            return Err(SyndicateRollupError::Invalid("slot_idx out of epoch tree range"));
        }
        let kp = &self.keys[idx];
        let sig = kp.sign(header_hash);
        let mut siblings = Vec::with_capacity(COLLATOR_TREE_DEPTH);
        let mut pos = idx;
        for lvl in 0..COLLATOR_TREE_DEPTH {
            let sib_pos = pos ^ 1;
            siblings.push(hex::encode(self.levels[lvl][sib_pos]));
            pos /= 2;
        }
        Ok(CollatorBlockSig {
            slot_idx,
            wots_pk_hex: hex::encode(kp.pk.0),
            wots_sig_hex: hex::encode(sig.to_bytes()),
            merkle_siblings_hex: siblings,
        })
    }
}

/// Verify a collator's XMSS-lite WOTS+C signature against `(chain_id, rollup_id, entity_id, epoch, expected_root)`.
pub fn verify_collator_sig_for_rollup(
    chain_id: &str,
    rollup_id: &str,
    entity_id: u32,
    epoch: u64,
    expected_root_hex: &str,
    header_hash: &[u8; 32],
    sig: &CollatorBlockSig,
) -> bool {
    verify_collator_sig_with_domain(
        expected_root_hex,
        header_hash,
        sig,
        collator_domain_for_rollup(chain_id, rollup_id, entity_id, epoch, sig.slot_idx),
    )
}

/// Verify a collator's XMSS-lite WOTS+C signature against `(entity_id, epoch, expected_root)`.
pub fn verify_collator_sig(
    entity_id: u32,
    epoch: u64,
    expected_root_hex: &str,
    header_hash: &[u8; 32],
    sig: &CollatorBlockSig,
) -> bool {
    verify_collator_sig_with_domain(
        expected_root_hex,
        header_hash,
        sig,
        collator_domain(entity_id, epoch, sig.slot_idx),
    )
}

fn verify_collator_sig_with_domain(
    expected_root_hex: &str,
    header_hash: &[u8; 32],
    sig: &CollatorBlockSig,
    domain: Domain,
) -> bool {
    if (sig.slot_idx as usize) >= COLLATOR_EPOCH_SLOTS
        || sig.merkle_siblings_hex.len() != COLLATOR_TREE_DEPTH
    {
        return false;
    }
    let Ok(exp_root_vec) = hex::decode(expected_root_hex.trim()) else {
        return false;
    };
    let Ok(exp_root): Result<[u8; 32], _> = exp_root_vec.try_into() else {
        return false;
    };
    let Ok(pk_vec) = hex::decode(sig.wots_pk_hex.trim()) else {
        return false;
    };
    let Ok(pk): Result<[u8; 16], _> = pk_vec.try_into() else {
        return false;
    };
    let Ok(sig_vec) = hex::decode(sig.wots_sig_hex.trim()) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; SIGNATURE_BYTES], _> = sig_vec.try_into() else {
        return false;
    };

    let mut cur = wots_leaf_hash(&pk);
    let mut pos = sig.slot_idx as usize;
    for sib_hex in &sig.merkle_siblings_hex {
        let Ok(sib_vec) = hex::decode(sib_hex.trim()) else {
            return false;
        };
        let Ok(sib): Result<[u8; 32], _> = sib_vec.try_into() else {
            return false;
        };
        cur = if pos & 1 == 0 {
            wots_node_hash(&cur, &sib)
        } else {
            wots_node_hash(&sib, &cur)
        };
        pos /= 2;
    }
    if cur != exp_root {
        return false;
    }

    let wots_sig = WotsSignature::from_bytes(&sig_arr);
    ligerito_wots::verify_one(&WotsPublicKey(pk), &domain, header_hash, &wots_sig)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementDelta {
    pub recipient_pq_addr: String,
    pub denom: String,
    pub amount_micro: u64,
    #[serde(default)]
    pub memo: String,
    #[serde(default)]
    pub recipient_ek_hex: Option<String>,
}

/// L1-enforced inbound deposit queued for a Syndicate Rollup (monotonic `seq`, 1-indexed).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupInboxEntry {
    pub seq: u64,
    pub sender_pq_addr: String,
    pub denom: String,
    pub amount_micro: u64,
    #[serde(default)]
    pub memo: String,
    pub deposited_l1_height: u64,
    pub deposit_tx_hash: String,
    #[serde(default)]
    pub force_exited: bool,
    #[serde(default)]
    pub sender_ek_hex: Option<String>,
}

/// Receipt recorded when L1 disburses a shielded note from the rollup's keyless vault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisbursedSettlement {
    pub delta_index: usize,
    pub recipient_pq_addr: String,
    pub denom: String,
    pub amount_micro: u64,
    pub note_position: u64,
    pub note_commitment_hex: String,
}

/// Deterministic 32-byte rollup header commitment signed by the active Aura collator.
/// Uses strict length-prefixed framing bound to `(chain_id, rollup_id)` with zero NUL delimiters,
/// and binds all governance outputs (including `pq_payout_addr`) and `consumed_inbox_seq`.
#[allow(clippy::too_many_arguments)]
pub fn compute_rollup_header_hash_v2(
    chain_id: &str,
    rollup_id: &str,
    rollup_height: u64,
    l1_height: u64,
    prev_state_root_hex: &str,
    new_state_root_hex: &str,
    da_blob_hash_hex: &str,
    program_id_hex: &str,
    collator_id: &str,
    settlement_deltas: &[SettlementDelta],
    next_program_id_hex: Option<&str>,
    next_collators: Option<&[CollatorEntry]>,
    consumed_inbox_seq: u64,
) -> [u8; 32] {
    let mut pre = Vec::with_capacity(384 + settlement_deltas.len() * 112);
    push_lp(&mut pre, chain_id.trim().as_bytes());
    push_lp(&mut pre, rollup_id.trim().as_bytes());
    pre.extend_from_slice(&rollup_height.to_le_bytes());
    pre.extend_from_slice(&l1_height.to_le_bytes());
    push_lp(&mut pre, prev_state_root_hex.trim().to_ascii_lowercase().as_bytes());
    push_lp(&mut pre, new_state_root_hex.trim().to_ascii_lowercase().as_bytes());
    push_lp(&mut pre, da_blob_hash_hex.trim().to_ascii_lowercase().as_bytes());
    push_lp(&mut pre, program_id_hex.trim().to_ascii_lowercase().as_bytes());
    push_lp(&mut pre, collator_id.trim().as_bytes());
    pre.extend_from_slice(&(settlement_deltas.len() as u64).to_le_bytes());
    for d in settlement_deltas {
        push_lp(&mut pre, d.recipient_pq_addr.trim().as_bytes());
        push_lp(&mut pre, d.denom.trim().as_bytes());
        pre.extend_from_slice(&d.amount_micro.to_le_bytes());
        push_lp(&mut pre, d.memo.as_bytes());
        match d
            .recipient_ek_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(ek) => {
                pre.push(1);
                push_lp(&mut pre, ek.to_ascii_lowercase().as_bytes());
            }
            None => pre.push(0),
        }
    }
    match next_program_id_hex {
        Some(p) => {
            pre.push(1);
            push_lp(&mut pre, p.trim().to_ascii_lowercase().as_bytes());
        }
        None => pre.push(0),
    }
    match next_collators {
        Some(cols) => {
            pre.push(1);
            pre.extend_from_slice(&(cols.len() as u64).to_le_bytes());
            for c in cols {
                push_lp(&mut pre, c.collator_id.trim().as_bytes());
                pre.extend_from_slice(&c.entity_id.to_le_bytes());
                pre.extend_from_slice(&c.wots_epoch.to_le_bytes());
                push_lp(&mut pre, c.wots_root_hex.trim().to_ascii_lowercase().as_bytes());
                push_lp(&mut pre, c.pq_payout_addr.trim().as_bytes());
                pre.extend_from_slice(&c.bond_micro.to_le_bytes());
            }
        }
        None => pre.push(0),
    }
    pre.push(1);
    pre.extend_from_slice(&consumed_inbox_seq.to_le_bytes());
    blake3_hash(b"penumbra2-syndicate-rollup-header-v2", &pre)
}

/// Compatibility wrapper calling [`compute_rollup_header_hash_v2`] with empty `chain_id`.
#[allow(clippy::too_many_arguments)]
pub fn compute_rollup_header_hash(
    rollup_id: &str,
    rollup_height: u64,
    l1_height: u64,
    prev_state_root_hex: &str,
    new_state_root_hex: &str,
    da_blob_hash_hex: &str,
    program_id_hex: &str,
    collator_id: &str,
    settlement_deltas: &[SettlementDelta],
    next_program_id_hex: Option<&str>,
    next_collators: Option<&[CollatorEntry]>,
    consumed_inbox_seq: u64,
) -> [u8; 32] {
    compute_rollup_header_hash_v2(
        "",
        rollup_id,
        rollup_height,
        l1_height,
        prev_state_root_hex,
        new_state_root_hex,
        da_blob_hash_hex,
        program_id_hex,
        collator_id,
        settlement_deltas,
        next_program_id_hex,
        next_collators,
        consumed_inbox_seq,
    )
}

/// Complete header preimage covered by `compute_rollup_header_hash_v2`.
/// Required in `SubmitEquivocation` so L1 proves both signed payloads are genuine rollup block
/// headers for the same `(chain_id, rollup_id, rollup_height, collator_id)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupSignedHeaderPreimage {
    pub rollup_height: u64,
    pub l1_height: u64,
    pub prev_state_root_hex: String,
    pub new_state_root_hex: String,
    pub da_blob_hash_hex: String,
    pub program_id_hex: String,
    pub collator_id: String,
    #[serde(default)]
    pub settlement_deltas: Vec<SettlementDelta>,
    #[serde(default)]
    pub next_program_id_hex: Option<String>,
    #[serde(default)]
    pub next_collators: Option<Vec<CollatorEntry>>,
    #[serde(default)]
    pub consumed_inbox_seq: u64,
}

impl RollupSignedHeaderPreimage {
    pub fn hash_v2(&self, chain_id: &str, rollup_id: &str) -> [u8; 32] {
        compute_rollup_header_hash_v2(
            chain_id,
            rollup_id,
            self.rollup_height,
            self.l1_height,
            &self.prev_state_root_hex,
            &self.new_state_root_hex,
            &self.da_blob_hash_hex,
            &self.program_id_hex,
            &self.collator_id,
            &self.settlement_deltas,
            self.next_program_id_hex.as_deref(),
            self.next_collators.as_deref(),
            self.consumed_inbox_seq,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingCollatorUnbond {
    pub collator_id: String,
    #[serde(default)]
    pub entity_id: u32,
    #[serde(default)]
    pub wots_epoch: u64,
    #[serde(default)]
    pub wots_root_hex: String,
    pub pq_payout_addr: String,
    pub bond_micro: u64,
    #[serde(default)]
    pub bond_locked_on_l1: bool,
    pub ready_l1_height: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollatorEntry {
    pub collator_id: String,
    pub entity_id: u32,
    pub wots_epoch: u64,
    pub wots_root_hex: String,
    pub pq_payout_addr: String,
    pub bond_micro: u64,
    pub active: bool,
    pub slashed: bool,
    pub blocks_authored: u64,
    #[serde(skip)]
    pub bond_note_hex: Option<String>,
    #[serde(default)]
    pub bond_position: Option<u64>,
    #[serde(default)]
    pub bond_tx_hash: Option<String>,
    #[serde(default)]
    pub bond_locked_on_l1: bool,
    #[serde(default)]
    pub used_wots_slots: [u64; 4],
}

impl CollatorEntry {
    pub fn is_slot_used(&self, slot_idx: u32) -> bool {
        let idx = slot_idx as usize;
        if idx >= COLLATOR_EPOCH_SLOTS {
            return true;
        }
        (self.used_wots_slots[idx / 64] & (1u64 << (idx % 64))) != 0
    }

    pub fn mark_slot_used(&mut self, slot_idx: u32) {
        let idx = slot_idx as usize;
        if idx < COLLATOR_EPOCH_SLOTS {
            self.used_wots_slots[idx / 64] |= 1u64 << (idx % 64);
        }
    }

    pub fn clear_private_bond_fields(&mut self) {
        self.bond_note_hex = None;
        self.bond_position = None;
        self.bond_tx_hash = None;
        self.bond_locked_on_l1 = false;
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupBlockHeader {
    pub rollup_id: String,
    pub rollup_height: u64,
    pub l1_height: u64,
    pub prev_state_root_hex: String,
    pub new_state_root_hex: String,
    pub da_blob_hash_hex: String,
    pub program_id_hex: String,
    pub collator_id: String,
    pub settlement_deltas: Vec<SettlementDelta>,
    pub header_hash_hex: String,
    pub sig: CollatorBlockSig,
    pub zk_proof_verified: bool,
    #[serde(default)]
    pub zk_proof_mode: Option<String>,
    #[serde(default)]
    pub zk_proof_bytes: Option<usize>,
    #[serde(default)]
    pub next_program_id_hex: Option<String>,
    #[serde(default)]
    pub next_collators: Option<Vec<CollatorEntry>>,
    #[serde(default)]
    pub consumed_inbox_seq: u64,
    #[serde(default)]
    pub permissionless_fallback: bool,
    #[serde(default)]
    pub zoda_root_hex: Option<String>,
    #[serde(default)]
    pub disbursed_settlements: Vec<DisbursedSettlement>,
    pub finalized: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivocationSlashRecord {
    pub rollup_height: u64,
    pub collator_id: String,
    pub first_header_hash_hex: String,
    pub second_header_hash_hex: String,
    pub slashed_bond_micro: u64,
    pub l1_height: u64,
    #[serde(default)]
    pub slash_tx_hash: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyndicateRollupRecord {
    pub rollup_id: String,
    pub slug: String,
    #[serde(alias = "voc_token_id")]
    pub share_token_id: String,
    pub program_id_hex: String,
    pub genesis_state_root_hex: String,
    pub state_root_hex: String,
    pub finalized_state_root_hex: String,
    pub rollup_height: u64,
    pub finalized_height: u64,
    pub last_l1_height: u64,
    pub min_collator_bond_micro: u64,
    pub treasury_escrow_cap_micro: u64,
    pub treasury_disbursed_micro: u64,
    #[serde(default)]
    pub treasury_pq_addr: String,
    #[serde(default = "default_true")]
    pub require_funded_vault: bool,
    #[serde(default)]
    pub escape_hatch_delay_blocks: u64,
    #[serde(default)]
    pub permissionless_fallback_blocks: u64,
    #[serde(default)]
    pub next_inbox_seq: u64,
    #[serde(default)]
    pub consumed_inbox_seq: u64,
    #[serde(default)]
    pub inbox: Vec<RollupInboxEntry>,
    /// Legacy summary view of settled vault balances kept for RPC compatibility.
    #[serde(default)]
    pub vault_balances_micro: BTreeMap<String, u64>,
    /// Disjoint escrow ledger strictly holding unconsumed, non-force-exited inbox deposits.
    #[serde(default)]
    pub pending_inbox_escrow_micro: BTreeMap<String, u128>,
    /// Disjoint spendable vault ledger credited strictly upon consumption of non-exited inbox entries.
    #[serde(default)]
    pub settled_vault_balances_micro: BTreeMap<String, u128>,
    #[serde(default)]
    pub da_batches: BTreeMap<u64, Vec<u32>>,
    #[serde(default)]
    pub latest_state_words: Option<Vec<u32>>,
    pub collators: Vec<CollatorEntry>,
    #[serde(default)]
    pub pending_unbonds: Vec<PendingCollatorUnbond>,
    #[serde(default)]
    pub slashed_collators: BTreeMap<String, String>,
    pub finalized_blocks: Vec<RollupBlockHeader>,
    pub equivocation_slashes: Vec<EquivocationSlashRecord>,
    #[serde(default)]
    pub authored_headers_by_height: BTreeMap<String, String>,
    /// Pinned L1 bond asset denom/id recorded at rollup creation or first bond lock so later
    /// launchpad token additions can never redirect unbond/slash payouts.
    #[serde(default)]
    pub bond_denom: Option<String>,
    #[serde(default)]
    pub bond_asset_id_hex: Option<String>,
    /// Mandatory L1 block delay before a governance-proposed `next_program_id_hex` activates.
    /// `0` keeps legacy immediate upgrade; `>= STAGE2_PROGRAM_UPGRADE_DELAY_BLOCKS` satisfies Stage-2.
    #[serde(default)]
    pub program_upgrade_delay_blocks: u64,
    /// Queued guest program upgrade awaiting timelock maturity.
    #[serde(default)]
    pub pending_program_upgrade: Option<PendingProgramUpgrade>,
    /// Dedicated L1 DA/proving fee tank in micro-UM (`uUM`), strictly disjoint from
    /// `pending_inbox_escrow_micro` and `settled_vault_balances_micro`.
    #[serde(default)]
    pub fee_tank_um: u64,
}

impl SyndicateRollupRecord {
    pub fn remaining_cap_micro(&self) -> u64 {
        self.treasury_escrow_cap_micro
            .saturating_sub(self.treasury_disbursed_micro)
    }

    pub fn active_collators(&self) -> Vec<&CollatorEntry> {
        self.collators.iter().filter(|c| c.active && !c.slashed).collect()
    }

    pub fn sync_vault_summary(&mut self) {
        self.vault_balances_micro.clear();
        for (d, &amt) in &self.settled_vault_balances_micro {
            let pend = self.pending_inbox_escrow_micro.get(d).copied().unwrap_or(0);
            let total = amt.saturating_add(pend);
            self.vault_balances_micro
                .insert(d.clone(), u64::try_from(total).unwrap_or(u64::MAX));
        }
        for (d, &pend) in &self.pending_inbox_escrow_micro {
            self.vault_balances_micro
                .entry(d.clone())
                .or_insert_with(|| u64::try_from(pend).unwrap_or(u64::MAX));
        }
    }

    pub fn migrate_legacy_balances(&mut self) {
        if self.pending_inbox_escrow_micro.is_empty()
            && self.settled_vault_balances_micro.is_empty()
            && !self.vault_balances_micro.is_empty()
        {
            let mut pending: BTreeMap<String, u128> = BTreeMap::new();
            for e in &self.inbox {
                if e.seq > self.consumed_inbox_seq && !e.force_exited {
                    *pending.entry(e.denom.clone()).or_insert(0) += e.amount_micro as u128;
                }
            }
            for (d, &tot) in &self.vault_balances_micro {
                let pend = pending.get(d).copied().unwrap_or(0).min(tot as u128);
                if pend > 0 {
                    self.pending_inbox_escrow_micro.insert(d.clone(), pend);
                }
                let settled = (tot as u128).saturating_sub(pend);
                if settled > 0 {
                    self.settled_vault_balances_micro.insert(d.clone(), settled);
                }
            }
        }
        for c in &self.collators {
            if c.slashed {
                self.slashed_collators
                    .entry(c.collator_id.clone())
                    .or_insert_with(|| c.wots_root_hex.clone());
            }
        }
        self.sync_vault_summary();
    }

    /// Aura primary slot leader + fallback leader (when primary missed a slot).
    pub fn expected_collators(&self, l1_height: u64) -> (Option<String>, Option<String>) {
        let active = self.active_collators();
        if active.is_empty() {
            return (None, None);
        }
        let k = active.len() as u64;
        let primary_idx = (l1_height % k) as usize;
        let primary = active[primary_idx].collator_id.clone();
        let fallback = if k > 1 && l1_height > self.last_l1_height.saturating_add(1) {
            let fb_idx = (((l1_height % k) + 1) % k) as usize;
            Some(active[fb_idx].collator_id.clone())
        } else {
            None
        };
        (Some(primary), fallback)
    }

    pub fn effective_escape_hatch_delay_blocks(&self) -> u64 {
        if self.escape_hatch_delay_blocks == 0 {
            DEFAULT_ESCAPE_HATCH_DELAY_BLOCKS
        } else {
            self.escape_hatch_delay_blocks
        }
    }

    pub fn effective_permissionless_fallback_blocks(&self) -> u64 {
        if self.permissionless_fallback_blocks == 0 {
            DEFAULT_PERMISSIONLESS_FALLBACK_BLOCKS
        } else {
            self.permissionless_fallback_blocks
        }
    }

    /// Oldest unconsumed, non-force-exited inbox entry that has waited past the fallback delay.
    pub fn overdue_inbox_seq(&self, current_l1_height: u64) -> Option<u64> {
        let delay = self.effective_permissionless_fallback_blocks();
        self.inbox
            .iter()
            .filter(|e| e.seq > self.consumed_inbox_seq && !e.force_exited)
            .find(|e| current_l1_height >= e.deposited_l1_height.saturating_add(delay))
            .map(|e| e.seq)
    }

    pub fn is_permissionless_fallback_open(&self, l1_height: u64) -> bool {
        let delay = self.effective_permissionless_fallback_blocks();
        l1_height >= self.last_l1_height.saturating_add(delay)
            || self.overdue_inbox_seq(l1_height).is_some()
    }

    /// Returns `true` iff this rollup satisfies Ethereum L2BEAT Stage-2 governance invariants:
    /// mandatory >= 30-day program upgrade exit window, positive `ForceExit` delay, and
    /// positive permissionless ZK fallback delay (plus mandatory `Release128` ZK proofs on every block).
    pub fn is_stage2_compliant(&self) -> bool {
        self.program_upgrade_delay_blocks >= STAGE2_PROGRAM_UPGRADE_DELAY_BLOCKS
            && self.effective_escape_hatch_delay_blocks() > 0
            && self.effective_permissionless_fallback_blocks() > 0
    }

    fn header_key(rollup_height: u64, collator_id: &str) -> String {
        format!("{rollup_height:020}:{collator_id}")
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SyndicateRollupStore {
    #[serde(default)]
    pub rollups: BTreeMap<String, SyndicateRollupRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SyndicateRollupError {
    #[error("invalid rollup request: {0}")]
    Invalid(&'static str),
    #[error("rollup capacity ({MAX_SYNDICATE_ROLLUPS}) reached")]
    CapacityReached,
    #[error("rollup '{0}' already exists")]
    AlreadyExists(String),
    #[error("rollup '{0}' not found")]
    NotFound(String),
    #[error("collator '{0}' not found or inactive")]
    UnknownCollator(String),
    #[error("collator '{0}' already registered")]
    DuplicateCollator(String),
    #[error("collator bond {got} below minimum {min}")]
    InsufficientBond { got: u64, min: u64 },
    #[error("invalid collator PQ WOTS+C Merkle signature")]
    InvalidSignature,
    #[error("wrong Aura slot leader at L1 height {l1_height}: got '{got}', expected primary '{primary}' (fallback: {fallback:?})")]
    WrongSlotLeader {
        l1_height: u64,
        got: String,
        primary: String,
        fallback: Option<String>,
    },
    #[error("height mismatch: expected {expected}, got {got}")]
    BadHeight { expected: u64, got: u64 },
    #[error("prev_state_root mismatch: expected {expected}, got {got}")]
    BadPrevRoot { expected: String, got: String },
    #[error("program_id mismatch: expected {expected}, got {got}")]
    BadProgramId { expected: String, got: String },
    #[error("equivocation detected: collator '{collator_id}' slashed ({slashed_bond_micro} micro) for double-signing rollup height {rollup_height}")]
    EquivocationSlashed {
        collator_id: String,
        rollup_height: u64,
        slashed_bond_micro: u64,
    },
    #[error("blast-radius cap exceeded: requested {requested} exceeds remaining treasury escrow {available}")]
    BlastRadiusExceeded { requested: u64, available: u64 },
    #[error("collator '{0}' has been slashed and cannot unbond")]
    AlreadySlashed(String),
    #[error("invalid consumed_inbox_seq: prev={prev}, got={got}, max={max}")]
    BadInboxSeq { prev: u64, got: u64, max: u64 },
    #[error("vault balance insufficient for denom '{denom}': requested {requested}, available {available}")]
    VaultBalanceInsufficient {
        denom: String,
        requested: u64,
        available: u64,
    },
    #[error("inbox entry seq {0} not found")]
    InboxEntryNotFound(u64),
    #[error("inbox entry seq {seq} already consumed (consumed_inbox_seq={consumed_seq})")]
    InboxAlreadyConsumed { seq: u64, consumed_seq: u64 },
    #[error("inbox entry seq {0} already force-exited")]
    InboxAlreadyForceExited(u64),
    #[error("escape hatch not mature for inbox seq {seq}: matures at L1 height {mature_at} (current {current_l1_height})")]
    EscapeHatchNotMature {
        seq: u64,
        mature_at: u64,
        current_l1_height: u64,
    },
    #[error("collator '{0}' already unbonding")]
    UnbondPending(String),
    #[error("unbond for collator '{collator_id}' not ready until L1 height {ready_l1_height} (current {current_l1_height})")]
    UnbondNotReady {
        collator_id: String,
        ready_l1_height: u64,
        current_l1_height: u64,
    },
    #[error("WOTS+C one-time slot {slot_idx} already used by collator '{collator_id}'")]
    WotsSlotReused { collator_id: String, slot_idx: u32 },
    #[error("permissionless ZK fallback not open yet: opens at L1 height {opens_at} (current {current_l1_height})")]
    PermissionlessFallbackNotOpen {
        opens_at: u64,
        current_l1_height: u64,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegisterRollupInput {
    pub rollup_id: String,
    pub slug: String,
    #[serde(alias = "voc_token_id")]
    pub share_token_id: String,
    pub program_id_hex: String,
    pub genesis_state_root_hex: String,
    pub min_collator_bond_micro: u64,
    pub treasury_escrow_cap_micro: u64,
    pub treasury_pq_addr: String,
    #[serde(default = "default_true")]
    pub require_funded_vault: bool,
    #[serde(default)]
    pub escape_hatch_delay_blocks: u64,
    #[serde(default)]
    pub permissionless_fallback_blocks: u64,
    pub initial_collators: Vec<CollatorEntry>,
    pub l1_height: u64,
    #[serde(default)]
    pub genesis_state_words: Option<Vec<u32>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubmitRollupBlockInput {
    pub rollup_id: String,
    pub rollup_height: u64,
    pub l1_height: u64,
    pub prev_state_root_hex: String,
    pub new_state_root_hex: String,
    pub da_blob_hash_hex: String,
    pub program_id_hex: String,
    pub collator_id: String,
    pub settlement_deltas: Vec<SettlementDelta>,
    pub sig: CollatorBlockSig,
    /// Wire-compatibility field only; ignored/overwritten from `VerifiedRollupZkToken`.
    #[serde(default)]
    pub zk_proof_verified: bool,
    /// Wire-compatibility field only; ignored/overwritten from `VerifiedRollupZkToken`.
    #[serde(default)]
    pub zk_proof_mode: Option<String>,
    /// Wire-compatibility field only; ignored/overwritten from `VerifiedRollupZkToken`.
    #[serde(default)]
    pub zk_proof_bytes: Option<usize>,
    pub next_program_id_hex: Option<String>,
    pub next_collators: Option<Vec<CollatorEntry>>,
    #[serde(default)]
    pub consumed_inbox_seq: u64,
    #[serde(default)]
    pub permissionless_fallback: bool,
}

/// Simplex-consensus wire envelope carried inside `pq_txs` with prefix [`ROLLUP_CONSENSUS_TX_MAGIC`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum RollupConsensusTx {
    RegisterRollup(RegisterRollupInput),
    SubmitBlock {
        input: SubmitRollupBlockInput,
        zk_proof_bytes: Option<Vec<u8>>,
    },
    DepositInbox {
        rollup_id: String,
        sender_pq_addr: String,
        denom: String,
        amount_micro: u64,
        memo: String,
        deposit_pq_tx_bytes: Vec<u8>,
        deposit_note_bytes: Vec<u8>,
        deposit_output_index: usize,
        #[serde(default)]
        user_nonce_hex: Option<String>,
        #[serde(default)]
        sender_ek_hex: Option<String>,
    },
    ForceExit {
        rollup_id: String,
        inbox_seq: u64,
    },
    AddCollator {
        rollup_id: String,
        collator: CollatorEntry,
        #[serde(default)]
        bond_pq_tx_bytes: Option<Vec<u8>>,
        #[serde(default)]
        bond_note_bytes: Option<Vec<u8>>,
        #[serde(default)]
        bond_output_index: usize,
    },
    RequestUnbond {
        rollup_id: String,
        collator_id: String,
        sig: CollatorBlockSig,
    },
    ClaimUnbond {
        rollup_id: String,
        collator_id: String,
    },
    SubmitEquivocation {
        rollup_id: String,
        rollup_height: u64,
        collator_id: String,
        header_a: RollupSignedHeaderPreimage,
        sig_a: CollatorBlockSig,
        header_b: RollupSignedHeaderPreimage,
        sig_b: CollatorBlockSig,
    },
}

pub fn encode_rollup_consensus_tx(tx: &RollupConsensusTx) -> Result<Vec<u8>, String> {
    let body = postcard::to_allocvec(tx)
        .map_err(|e| format!("encode RollupConsensusTx: {e:?}"))?;
    let mut out = Vec::with_capacity(ROLLUP_CONSENSUS_TX_MAGIC.len() + body.len());
    out.extend_from_slice(&ROLLUP_CONSENSUS_TX_MAGIC);
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn decode_rollup_consensus_tx(bytes: &[u8]) -> Option<Result<RollupConsensusTx, String>> {
    let body = bytes.strip_prefix(&ROLLUP_CONSENSUS_TX_MAGIC)?;
    Some(
        penumbra_pq_pool::postcard_from_bytes_exact::<RollupConsensusTx>(body)
            .map_err(|e| format!("decode RollupConsensusTx: {e:?}")),
    )
}

fn normalize_collator_set(
    cols: Vec<CollatorEntry>,
    min_bond: u64,
) -> Result<Vec<CollatorEntry>, SyndicateRollupError> {
    if cols.is_empty() {
        return Err(SyndicateRollupError::Invalid("collator set must be non-empty"));
    }
    if cols.len() > MAX_COLLATORS_PER_ROLLUP {
        return Err(SyndicateRollupError::Invalid("collator set exceeds maximum size"));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut seen_wots = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(cols.len());
    for mut c in cols {
        c.collator_id = validate_clean_field(&c.collator_id, MAX_STR_FIELD_BYTES, "invalid collator_id")?;
        if has_nul(&c.pq_payout_addr) || !is_hex32(&c.wots_root_hex) {
            return Err(SyndicateRollupError::Invalid("invalid collator entry"));
        }
        let wots_norm = c.wots_root_hex.trim().to_ascii_lowercase();
        if !seen.insert(c.collator_id.clone()) {
            return Err(SyndicateRollupError::DuplicateCollator(c.collator_id));
        }
        if !seen_wots.insert(wots_norm.clone()) {
            return Err(SyndicateRollupError::Invalid("duplicate collator wots_root_hex"));
        }
        if c.bond_micro < min_bond {
            return Err(SyndicateRollupError::InsufficientBond {
                got: c.bond_micro,
                min: min_bond,
            });
        }
        c.active = true;
        c.slashed = false;
        c.wots_root_hex = wots_norm;
        c.pq_payout_addr = c.pq_payout_addr.trim().to_string();
        // Never accept caller-supplied escrow metadata.
        c.clear_private_bond_fields();
        out.push(c);
    }
    Ok(out)
}

fn validate_sovereign_governance_rotation(
    rec: &SyndicateRollupRecord,
    next_cols: &[CollatorEntry],
) -> Result<(), SyndicateRollupError> {
    let prev_map: BTreeMap<&str, &CollatorEntry> = rec
        .collators
        .iter()
        .map(|c| (c.collator_id.as_str(), c))
        .collect();
    if rec.collators.len()
        + next_cols
            .iter()
            .filter(|c| !prev_map.contains_key(c.collator_id.as_str()))
            .count()
        > MAX_COLLATOR_ENTRIES_WITH_TOMBSTONES
    {
        return Err(SyndicateRollupError::Invalid(
            "collator history exceeds maximum tombstone capacity",
        ));
    }
    let mut seen_wots = std::collections::BTreeSet::new();
    for c in next_cols {
        if rec.slashed_collators.contains_key(&c.collator_id) {
            return Err(SyndicateRollupError::AlreadySlashed(c.collator_id.clone()));
        }
        let cand_wots = c.wots_root_hex.trim().to_ascii_lowercase();
        if !seen_wots.insert(cand_wots.clone()) {
            return Err(SyndicateRollupError::Invalid(
                "duplicate collator wots_root_hex in governance rotation",
            ));
        }
        if rec
            .slashed_collators
            .values()
            .any(|sr| sr.trim().to_ascii_lowercase() == cand_wots)
        {
            return Err(SyndicateRollupError::AlreadySlashed(c.collator_id.clone()));
        }
        if rec.collators.iter().any(|existing| {
            existing.collator_id != c.collator_id
                && existing.wots_root_hex.trim().to_ascii_lowercase() == cand_wots
        }) {
            return Err(SyndicateRollupError::Invalid(
                "governance rotation cannot reuse another collator's wots_root_hex",
            ));
        }
        if rec.pending_unbonds.iter().any(|u| {
            u.collator_id == c.collator_id
                || (!u.wots_root_hex.trim().is_empty()
                    && u.wots_root_hex.trim().to_ascii_lowercase() == cand_wots)
        }) {
            return Err(SyndicateRollupError::Invalid(
                "governance rotation cannot add or reactivate an unbonding collator",
            ));
        }
        if let Some(prev) = prev_map.get(c.collator_id.as_str()) {
            if prev.slashed {
                return Err(SyndicateRollupError::AlreadySlashed(c.collator_id.clone()));
            }
            if !prev.active || prev.bond_micro < rec.min_collator_bond_micro {
                return Err(SyndicateRollupError::Invalid(
                    "governance rotation cannot reactivate an inactive, unbonding, or underbonded collator",
                ));
            }
            if c.pq_payout_addr.trim() != prev.pq_payout_addr.trim() {
                return Err(SyndicateRollupError::Invalid(
                    "governance rotation cannot redirect an existing collator's pq_payout_addr",
                ));
            }
            if c.entity_id != prev.entity_id {
                return Err(SyndicateRollupError::Invalid(
                    "governance rotation cannot change an existing collator's entity_id in-place",
                ));
            }
            if c.wots_epoch != prev.wots_epoch {
                return Err(SyndicateRollupError::Invalid(
                    "governance rotation cannot change an existing collator's wots_epoch in-place",
                ));
            }
            if cand_wots != prev.wots_root_hex.trim().to_ascii_lowercase() {
                return Err(SyndicateRollupError::Invalid(
                    "governance rotation cannot replace an existing collator's wots_root_hex in-place",
                ));
            }
        } else if rec.min_collator_bond_micro > 0 {
            return Err(SyndicateRollupError::Invalid(
                "new bonded collators must join via AddCollator with an L1 bond lock",
            ));
        }
    }
    Ok(())
}

fn apply_sovereign_governance_outputs(
    rec: &mut SyndicateRollupRecord,
    blk: &RollupBlockHeader,
    authoritative_l1_height: u64,
) {
    // First activate any matured timelocked guest program upgrade.
    if let Some(ref pending) = rec.pending_program_upgrade {
        if authoritative_l1_height >= pending.activates_at_l1_height {
            rec.program_id_hex = pending.next_program_id_hex.trim().to_ascii_lowercase();
            rec.pending_program_upgrade = None;
        }
    }
    if let Some(ref next_prog) = blk.next_program_id_hex {
        let normalized = next_prog.trim().to_ascii_lowercase();
        if rec.program_upgrade_delay_blocks == 0 {
            rec.program_id_hex = normalized;
            rec.pending_program_upgrade = None;
        } else {
            rec.pending_program_upgrade = Some(PendingProgramUpgrade {
                next_program_id_hex: normalized,
                proposed_at_l1_height: authoritative_l1_height,
                activates_at_l1_height: authoritative_l1_height
                    .saturating_add(rec.program_upgrade_delay_blocks),
            });
        }
    }
    if let Some(ref next_cols) = blk.next_collators {
        let prev_map: BTreeMap<String, CollatorEntry> = rec
            .collators
            .iter()
            .cloned()
            .map(|c| (c.collator_id.clone(), c))
            .collect();
        let next_ids: std::collections::BTreeSet<&str> = next_cols
            .iter()
            .map(|c| c.collator_id.as_str())
            .collect();
        let unbond_delay = rec.effective_escape_hatch_delay_blocks();
        for (old_id, old_col) in &prev_map {
            if !next_ids.contains(old_id.as_str())
                && old_col.active
                && !old_col.slashed
                && (old_col.bond_micro > 0 || old_col.bond_locked_on_l1)
                && !rec.pending_unbonds.iter().any(|u| u.collator_id == *old_id)
            {
                rec.pending_unbonds.push(PendingCollatorUnbond {
                    collator_id: old_col.collator_id.clone(),
                    entity_id: old_col.entity_id,
                    wots_epoch: old_col.wots_epoch,
                    wots_root_hex: old_col.wots_root_hex.clone(),
                    pq_payout_addr: old_col.pq_payout_addr.clone(),
                    bond_micro: old_col.bond_micro,
                    bond_locked_on_l1: old_col.bond_locked_on_l1,
                    ready_l1_height: authoritative_l1_height.saturating_add(unbond_delay),
                });
            }
        }
        let mut updated_cols: Vec<CollatorEntry> = next_cols
            .iter()
            .cloned()
            .map(|mut c| {
                c.active = true;
                c.slashed = false;
                c.wots_root_hex = c.wots_root_hex.trim().to_ascii_lowercase();
                c.clear_private_bond_fields();
                if let Some(prev) = prev_map.get(&c.collator_id) {
                    c.pq_payout_addr = prev.pq_payout_addr.clone();
                    c.bond_note_hex = prev.bond_note_hex.clone();
                    c.bond_position = prev.bond_position;
                    c.bond_tx_hash = prev.bond_tx_hash.clone();
                    c.bond_locked_on_l1 = prev.bond_locked_on_l1;
                    c.bond_micro = prev.bond_micro;
                    if prev.wots_epoch == c.wots_epoch && prev.wots_root_hex == c.wots_root_hex {
                        c.used_wots_slots = prev.used_wots_slots;
                    } else {
                        c.used_wots_slots = [0u64; 4];
                    }
                    c.blocks_authored = prev.blocks_authored;
                } else {
                    c.used_wots_slots = [0u64; 4];
                    c.blocks_authored = 0;
                }
                c
            })
            .collect();
        // Retain dropped collators as `active = false` tombstones so their `wots_root_hex`
        // and `used_wots_slots` can never be wiped or reused after `claim_unbond`.
        for (old_id, mut old_col) in prev_map {
            if !next_ids.contains(old_id.as_str()) {
                old_col.active = false;
                old_col.bond_micro = 0;
                old_col.bond_locked_on_l1 = false;
                old_col.clear_private_bond_fields();
                updated_cols.push(old_col);
            }
        }
        rec.collators = updated_cols;
    }
}

fn is_hex32(s: &str) -> bool {
    hex::decode(s.trim()).map(|b| b.len() == 32).unwrap_or(false)
}

fn sum_deltas(deltas: &[SettlementDelta]) -> Result<u64, SyndicateRollupError> {
    if deltas.len() > MAX_SETTLEMENT_DELTAS_PER_BLOCK {
        return Err(SyndicateRollupError::Invalid("too many settlement deltas in block"));
    }
    let mut sum = 0u64;
    for d in deltas {
        sum = sum
            .checked_add(d.amount_micro)
            .ok_or(SyndicateRollupError::Invalid("settlement delta overflow"))?;
    }
    Ok(sum)
}

impl SyndicateRollupStore {
    pub fn migrate_legacy_balances(&mut self) {
        for rec in self.rollups.values_mut() {
            rec.migrate_legacy_balances();
        }
    }

    /// Decode a postcard-encoded `SyndicateRollupStore` with fallbacks for:
    /// - V2 (current 8-field `PendingCollatorUnbond`, no `bond_denom`/`bond_asset_id_hex`)
    /// - V1 (legacy 5-field `PendingCollatorUnbond`, no `bond_denom`/`bond_asset_id_hex`)
    pub fn from_postcard_compat(bytes: &[u8]) -> Result<Self, String> {
        if let Ok(store) = penumbra_pq_pool::postcard_from_bytes_exact::<Self>(bytes) {
            return Ok(store);
        }
        #[derive(Deserialize)]
        struct SyndicateRollupRecordV2 {
            rollup_id: String,
            slug: String,
            share_token_id: String,
            program_id_hex: String,
            genesis_state_root_hex: String,
            state_root_hex: String,
            finalized_state_root_hex: String,
            rollup_height: u64,
            finalized_height: u64,
            last_l1_height: u64,
            min_collator_bond_micro: u64,
            treasury_escrow_cap_micro: u64,
            treasury_disbursed_micro: u64,
            treasury_pq_addr: String,
            require_funded_vault: bool,
            escape_hatch_delay_blocks: u64,
            permissionless_fallback_blocks: u64,
            next_inbox_seq: u64,
            consumed_inbox_seq: u64,
            inbox: Vec<RollupInboxEntry>,
            vault_balances_micro: BTreeMap<String, u64>,
            pending_inbox_escrow_micro: BTreeMap<String, u128>,
            settled_vault_balances_micro: BTreeMap<String, u128>,
            da_batches: BTreeMap<u64, Vec<u32>>,
            latest_state_words: Option<Vec<u32>>,
            collators: Vec<CollatorEntry>,
            pending_unbonds: Vec<PendingCollatorUnbond>,
            slashed_collators: BTreeMap<String, String>,
            finalized_blocks: Vec<RollupBlockHeader>,
            equivocation_slashes: Vec<EquivocationSlashRecord>,
            authored_headers_by_height: BTreeMap<String, String>,
        }
        #[derive(Deserialize)]
        struct SyndicateRollupStoreV2 {
            rollups: BTreeMap<String, SyndicateRollupRecordV2>,
        }
        if let Ok(v2) =
            penumbra_pq_pool::postcard_from_bytes_exact::<SyndicateRollupStoreV2>(bytes)
        {
            let mut rollups = BTreeMap::new();
            for (k, r) in v2.rollups {
                rollups.insert(
                    k,
                    SyndicateRollupRecord {
                        rollup_id: r.rollup_id,
                        slug: r.slug,
                        share_token_id: r.share_token_id,
                        program_id_hex: r.program_id_hex,
                        genesis_state_root_hex: r.genesis_state_root_hex,
                        state_root_hex: r.state_root_hex,
                        finalized_state_root_hex: r.finalized_state_root_hex,
                        rollup_height: r.rollup_height,
                        finalized_height: r.finalized_height,
                        last_l1_height: r.last_l1_height,
                        min_collator_bond_micro: r.min_collator_bond_micro,
                        treasury_escrow_cap_micro: r.treasury_escrow_cap_micro,
                        treasury_disbursed_micro: r.treasury_disbursed_micro,
                        treasury_pq_addr: r.treasury_pq_addr,
                        require_funded_vault: r.require_funded_vault,
                        escape_hatch_delay_blocks: r.escape_hatch_delay_blocks,
                        permissionless_fallback_blocks: r.permissionless_fallback_blocks,
                        next_inbox_seq: r.next_inbox_seq,
                        consumed_inbox_seq: r.consumed_inbox_seq,
                        inbox: r.inbox,
                        vault_balances_micro: r.vault_balances_micro,
                        pending_inbox_escrow_micro: r.pending_inbox_escrow_micro,
                        settled_vault_balances_micro: r.settled_vault_balances_micro,
                        da_batches: r.da_batches,
                        latest_state_words: r.latest_state_words,
                        collators: r.collators,
                        pending_unbonds: r.pending_unbonds,
                        slashed_collators: r.slashed_collators,
                        finalized_blocks: r.finalized_blocks,
                        equivocation_slashes: r.equivocation_slashes,
                        authored_headers_by_height: r.authored_headers_by_height,
                        bond_denom: None,
                        bond_asset_id_hex: None,
                        program_upgrade_delay_blocks: 0,
                        pending_program_upgrade: None,
                        fee_tank_um: 0,
                    },
                );
            }
            let mut store = Self { rollups };
            store.migrate_legacy_balances();
            return Ok(store);
        }
        #[derive(Deserialize)]
        struct PendingCollatorUnbondV1 {
            collator_id: String,
            pq_payout_addr: String,
            bond_micro: u64,
            bond_locked_on_l1: bool,
            ready_l1_height: u64,
        }
        #[derive(Deserialize)]
        struct SyndicateRollupRecordV1 {
            rollup_id: String,
            slug: String,
            share_token_id: String,
            program_id_hex: String,
            genesis_state_root_hex: String,
            state_root_hex: String,
            finalized_state_root_hex: String,
            rollup_height: u64,
            finalized_height: u64,
            last_l1_height: u64,
            min_collator_bond_micro: u64,
            treasury_escrow_cap_micro: u64,
            treasury_disbursed_micro: u64,
            treasury_pq_addr: String,
            require_funded_vault: bool,
            escape_hatch_delay_blocks: u64,
            permissionless_fallback_blocks: u64,
            next_inbox_seq: u64,
            consumed_inbox_seq: u64,
            inbox: Vec<RollupInboxEntry>,
            vault_balances_micro: BTreeMap<String, u64>,
            pending_inbox_escrow_micro: BTreeMap<String, u128>,
            settled_vault_balances_micro: BTreeMap<String, u128>,
            da_batches: BTreeMap<u64, Vec<u32>>,
            latest_state_words: Option<Vec<u32>>,
            collators: Vec<CollatorEntry>,
            pending_unbonds: Vec<PendingCollatorUnbondV1>,
            slashed_collators: BTreeMap<String, String>,
            finalized_blocks: Vec<RollupBlockHeader>,
            equivocation_slashes: Vec<EquivocationSlashRecord>,
            authored_headers_by_height: BTreeMap<String, String>,
        }
        #[derive(Deserialize)]
        struct SyndicateRollupStoreV1 {
            rollups: BTreeMap<String, SyndicateRollupRecordV1>,
        }
        let v1: SyndicateRollupStoreV1 = penumbra_pq_pool::postcard_from_bytes_exact(bytes)
            .map_err(|e| format!("decode SyndicateRollupStore (current & V1 postcard): {e:?}"))?;
        let mut rollups = BTreeMap::new();
        for (k, r) in v1.rollups {
            let pending_unbonds = r
                .pending_unbonds
                .into_iter()
                .map(|u| PendingCollatorUnbond {
                    collator_id: u.collator_id,
                    entity_id: 0,
                    wots_epoch: 0,
                    wots_root_hex: String::new(),
                    pq_payout_addr: u.pq_payout_addr,
                    bond_micro: u.bond_micro,
                    bond_locked_on_l1: u.bond_locked_on_l1,
                    ready_l1_height: u.ready_l1_height,
                })
                .collect();
            rollups.insert(
                k,
                SyndicateRollupRecord {
                    rollup_id: r.rollup_id,
                    slug: r.slug,
                    share_token_id: r.share_token_id,
                    program_id_hex: r.program_id_hex,
                    genesis_state_root_hex: r.genesis_state_root_hex,
                    state_root_hex: r.state_root_hex,
                    finalized_state_root_hex: r.finalized_state_root_hex,
                    rollup_height: r.rollup_height,
                    finalized_height: r.finalized_height,
                    last_l1_height: r.last_l1_height,
                    min_collator_bond_micro: r.min_collator_bond_micro,
                    treasury_escrow_cap_micro: r.treasury_escrow_cap_micro,
                    treasury_disbursed_micro: r.treasury_disbursed_micro,
                    treasury_pq_addr: r.treasury_pq_addr,
                    require_funded_vault: r.require_funded_vault,
                    escape_hatch_delay_blocks: r.escape_hatch_delay_blocks,
                    permissionless_fallback_blocks: r.permissionless_fallback_blocks,
                    next_inbox_seq: r.next_inbox_seq,
                    consumed_inbox_seq: r.consumed_inbox_seq,
                    inbox: r.inbox,
                    vault_balances_micro: r.vault_balances_micro,
                    pending_inbox_escrow_micro: r.pending_inbox_escrow_micro,
                    settled_vault_balances_micro: r.settled_vault_balances_micro,
                    da_batches: r.da_batches,
                    latest_state_words: r.latest_state_words,
                    collators: r.collators,
                    pending_unbonds,
                    slashed_collators: r.slashed_collators,
                    finalized_blocks: r.finalized_blocks,
                    equivocation_slashes: r.equivocation_slashes,
                    authored_headers_by_height: r.authored_headers_by_height,
                    bond_denom: None,
                    bond_asset_id_hex: None,
                    program_upgrade_delay_blocks: 0,
                    pending_program_upgrade: None,
                    fee_tank_um: 0,
                },
            );
        }
        let mut store = Self { rollups };
        store.migrate_legacy_balances();
        Ok(store)
    }

    /// Strictly load store from disk; returns empty store only when the file does not exist.
    pub fn load_strict(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let mut store: Self = serde_json::from_str(&raw)
            .map_err(|e| format!("failed to parse {}: {e}", path.display()))?;
        store.migrate_legacy_balances();
        Ok(store)
    }

    #[cfg(test)]
    pub fn load_or_init(path: &Path) -> Self {
        match Self::load_strict(path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("warning: {e}");
                Self::default()
            }
        }
    }

    /// Crash-safe atomic write with file and parent-directory `fsync`.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        crate::atomic_write_private(path, &bytes).map_err(|e| e.to_string())
    }

    pub fn register_rollup(
        &mut self,
        input: RegisterRollupInput,
    ) -> Result<SyndicateRollupRecord, SyndicateRollupError> {
        let id = validate_clean_field(&input.rollup_id, MAX_STR_FIELD_BYTES, "rollup_id must be 1..=64 clean chars")?;
        if self.rollups.contains_key(&id) {
            return Err(SyndicateRollupError::AlreadyExists(id));
        }
        if self.rollups.len() >= MAX_SYNDICATE_ROLLUPS {
            return Err(SyndicateRollupError::CapacityReached);
        }
        let slug = if input.slug.trim().is_empty() {
            id.clone()
        } else {
            validate_clean_field(&input.slug, MAX_STR_FIELD_BYTES, "slug must be 1..=64 clean chars")?
        };
        let share_token_id = validate_clean_field(
            &input.share_token_id,
            MAX_STR_FIELD_BYTES,
            "share_token_id is required",
        )?;
        if has_nul(&input.treasury_pq_addr) || input.treasury_pq_addr.len() > 256 {
            return Err(SyndicateRollupError::Invalid("invalid treasury_pq_addr"));
        }
        if !is_hex32(&input.program_id_hex) || !is_hex32(&input.genesis_state_root_hex) {
            return Err(SyndicateRollupError::Invalid(
                "program_id_hex and genesis_state_root_hex must be 32-byte hex",
            ));
        }
        if input.escape_hatch_delay_blocks > MAX_ESCAPE_HATCH_DELAY_BLOCKS {
            return Err(SyndicateRollupError::Invalid("escape_hatch_delay_blocks exceeds maximum"));
        }
        if input.permissionless_fallback_blocks > MAX_PERMISSIONLESS_FALLBACK_BLOCKS {
            return Err(SyndicateRollupError::Invalid("permissionless_fallback_blocks exceeds maximum"));
        }
        let gen = input.genesis_state_root_hex.trim().to_ascii_lowercase();
        let initial_state_words = match input.genesis_state_words {
            Some(words) => {
                if words.len() > crate::syndicate_rollup_zk::MAX_ROLLUP_STATE_WORDS {
                    return Err(SyndicateRollupError::Invalid("genesis_state_words exceeds maximum"));
                }
                if crate::syndicate_rollup_zk::zk_state_root_hex(&words) != gen {
                    return Err(SyndicateRollupError::Invalid(
                        "genesis_state_words digest does not match genesis_state_root_hex",
                    ));
                }
                Some(words)
            }
            None => None,
        };
        if input.initial_collators.is_empty() {
            return Err(SyndicateRollupError::Invalid("at least one initial collator required"));
        }
        if input.initial_collators.len() > MAX_COLLATORS_PER_ROLLUP {
            return Err(SyndicateRollupError::Invalid("initial_collators exceeds maximum size"));
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut seen_wots = std::collections::BTreeSet::new();
        let mut cols = Vec::with_capacity(input.initial_collators.len());
        for mut c in input.initial_collators {
            c.collator_id = validate_clean_field(&c.collator_id, MAX_STR_FIELD_BYTES, "invalid collator entry")?;
            if has_nul(&c.pq_payout_addr) || !is_hex32(&c.wots_root_hex) {
                return Err(SyndicateRollupError::Invalid("invalid collator entry"));
            }
            let wots_norm = c.wots_root_hex.trim().to_ascii_lowercase();
            if !seen.insert(c.collator_id.clone()) {
                return Err(SyndicateRollupError::DuplicateCollator(c.collator_id));
            }
            if !seen_wots.insert(wots_norm.clone()) {
                return Err(SyndicateRollupError::Invalid("duplicate collator wots_root_hex"));
            }
            if c.bond_micro < input.min_collator_bond_micro {
                return Err(SyndicateRollupError::InsufficientBond {
                    got: c.bond_micro,
                    min: input.min_collator_bond_micro,
                });
            }
            // Strip any caller-supplied escrow metadata at registration.
            c.clear_private_bond_fields();
            c.used_wots_slots = [0u64; 4];
            c.active = true;
            c.slashed = false;
            c.blocks_authored = 0;
            c.wots_root_hex = wots_norm;
            c.pq_payout_addr = c.pq_payout_addr.trim().to_string();
            cols.push(c);
        }
        let rec = SyndicateRollupRecord {
            rollup_id: id.clone(),
            slug,
            share_token_id,
            program_id_hex: input.program_id_hex.trim().to_ascii_lowercase(),
            genesis_state_root_hex: gen.clone(),
            state_root_hex: gen.clone(),
            finalized_state_root_hex: gen,
            rollup_height: 0,
            finalized_height: 0,
            last_l1_height: input.l1_height,
            min_collator_bond_micro: input.min_collator_bond_micro,
            treasury_escrow_cap_micro: input.treasury_escrow_cap_micro,
            treasury_disbursed_micro: 0,
            treasury_pq_addr: input.treasury_pq_addr.trim().to_string(),
            require_funded_vault: input.require_funded_vault,
            escape_hatch_delay_blocks: if input.escape_hatch_delay_blocks == 0 {
                DEFAULT_ESCAPE_HATCH_DELAY_BLOCKS
            } else {
                input.escape_hatch_delay_blocks
            },
            permissionless_fallback_blocks: if input.permissionless_fallback_blocks == 0 {
                DEFAULT_PERMISSIONLESS_FALLBACK_BLOCKS
            } else {
                input.permissionless_fallback_blocks
            },
            next_inbox_seq: 0,
            consumed_inbox_seq: 0,
            inbox: Vec::new(),
            vault_balances_micro: BTreeMap::new(),
            pending_inbox_escrow_micro: BTreeMap::new(),
            settled_vault_balances_micro: BTreeMap::new(),
            da_batches: BTreeMap::new(),
            latest_state_words: initial_state_words,
            collators: cols,
            pending_unbonds: Vec::new(),
            slashed_collators: BTreeMap::new(),
            finalized_blocks: Vec::new(),
            equivocation_slashes: Vec::new(),
            authored_headers_by_height: BTreeMap::new(),
            bond_denom: None,
            bond_asset_id_hex: None,
            program_upgrade_delay_blocks: 0,
            pending_program_upgrade: None,
            fee_tank_um: 0,
        };
        self.rollups.insert(id, rec.clone());
        Ok(rec)
    }

    pub fn add_collator(
        &mut self,
        rollup_id: &str,
        mut collator: CollatorEntry,
    ) -> Result<SyndicateRollupRecord, SyndicateRollupError> {
        let rec = self
            .rollups
            .get_mut(rollup_id.trim())
            .ok_or_else(|| SyndicateRollupError::NotFound(rollup_id.to_string()))?;
        if rec.active_collators().len() >= MAX_COLLATORS_PER_ROLLUP {
            return Err(SyndicateRollupError::Invalid("collator set exceeds maximum size"));
        }
        if rec.collators.len() >= MAX_COLLATOR_ENTRIES_WITH_TOMBSTONES {
            return Err(SyndicateRollupError::Invalid(
                "collator history exceeds maximum tombstone capacity",
            ));
        }
        collator.collator_id = validate_clean_field(&collator.collator_id, MAX_STR_FIELD_BYTES, "invalid collator entry")?;
        if has_nul(&collator.pq_payout_addr) || !is_hex32(&collator.wots_root_hex) {
            return Err(SyndicateRollupError::Invalid("invalid collator entry"));
        }
        if rec.slashed_collators.contains_key(&collator.collator_id) {
            return Err(SyndicateRollupError::AlreadySlashed(collator.collator_id));
        }
        let cand_wots = collator.wots_root_hex.trim().to_ascii_lowercase();
        if rec
            .slashed_collators
            .values()
            .any(|sr| sr.trim().to_ascii_lowercase() == cand_wots)
        {
            return Err(SyndicateRollupError::AlreadySlashed(collator.collator_id));
        }
        if rec
            .collators
            .iter()
            .any(|c| c.collator_id == collator.collator_id)
        {
            return Err(SyndicateRollupError::DuplicateCollator(collator.collator_id));
        }
        if rec
            .collators
            .iter()
            .any(|c| c.wots_root_hex.trim().to_ascii_lowercase() == cand_wots)
        {
            return Err(SyndicateRollupError::Invalid(
                "duplicate collator wots_root_hex already registered on this rollup",
            ));
        }
        if rec.pending_unbonds.iter().any(|u| {
            u.collator_id == collator.collator_id
                || (!u.wots_root_hex.trim().is_empty()
                    && u.wots_root_hex.trim().to_ascii_lowercase() == cand_wots)
        }) {
            return Err(SyndicateRollupError::Invalid(
                "cannot add collator while an unbond for the same collator_id or wots_root_hex is pending",
            ));
        }
        if collator.bond_micro < rec.min_collator_bond_micro {
            return Err(SyndicateRollupError::InsufficientBond {
                got: collator.bond_micro,
                min: rec.min_collator_bond_micro,
            });
        }
        collator.clear_private_bond_fields();
        collator.active = true;
        collator.slashed = false;
        collator.blocks_authored = 0;
        collator.used_wots_slots = [0u64; 4];
        collator.wots_root_hex = collator.wots_root_hex.trim().to_ascii_lowercase();
        collator.pq_payout_addr = collator.pq_payout_addr.trim().to_string();
        rec.collators.push(collator);
        Ok(rec.clone())
    }

    /// Add a collator after verifying an L1 share-coin bond lock, preserving the
    /// caller-verified bond metadata on the stored entry while still clearing any
    /// untrusted fields passed inside `collator`.
    pub fn add_collator_with_bond_lock(
        &mut self,
        rollup_id: &str,
        collator: CollatorEntry,
        bond_tx_hash: Option<String>,
        bond_position: Option<u64>,
    ) -> Result<SyndicateRollupRecord, SyndicateRollupError> {
        let cid = collator.collator_id.trim().to_string();
        self.add_collator(rollup_id, collator)?;
        let rec = self
            .rollups
            .get_mut(rollup_id.trim())
            .ok_or_else(|| SyndicateRollupError::NotFound(rollup_id.to_string()))?;
        if let Some(entry) = rec.collators.iter_mut().find(|c| c.collator_id == cid) {
            entry.bond_locked_on_l1 = true;
            entry.bond_tx_hash = bond_tx_hash;
            entry.bond_position = bond_position;
        }
        Ok(rec.clone())
    }

    pub fn submit_block(
        &mut self,
        input: SubmitRollupBlockInput,
        verified_zk: Option<&crate::syndicate_rollup_zk::VerifiedRollupZkToken>,
    ) -> Result<RollupBlockHeader, SyndicateRollupError> {
        let auth_h = input.l1_height;
        self.submit_block_with_context("", auth_h, input, verified_zk)
    }

    /// Execute a rollup block transition anchored to `(chain_id, authoritative_l1_height)`.
    pub fn submit_block_with_context(
        &mut self,
        chain_id: &str,
        authoritative_l1_height: u64,
        mut input: SubmitRollupBlockInput,
        verified_zk: Option<&crate::syndicate_rollup_zk::VerifiedRollupZkToken>,
    ) -> Result<RollupBlockHeader, SyndicateRollupError> {
        let rec = self
            .rollups
            .get_mut(input.rollup_id.trim())
            .ok_or_else(|| SyndicateRollupError::NotFound(input.rollup_id.clone()))?;
        if !is_hex32(&input.prev_state_root_hex)
            || !is_hex32(&input.new_state_root_hex)
            || !is_hex32(&input.da_blob_hash_hex)
            || !is_hex32(&input.program_id_hex)
        {
            return Err(SyndicateRollupError::Invalid("state roots, da_blob_hash, and program_id must be 32-byte hex"));
        }
        if has_nul(&input.collator_id) || input.collator_id.len() > MAX_STR_FIELD_BYTES {
            return Err(SyndicateRollupError::Invalid("invalid collator_id"));
        }
        // Validate all settlement deltas up front before mutating any state.
        for d in &mut input.settlement_deltas {
            if has_nul(&d.denom)
                || d.denom.trim().is_empty()
                || d.denom.len() > MAX_STR_FIELD_BYTES
                || has_nul(&d.recipient_pq_addr)
                || has_nul(&d.memo)
                || d.memo.len() > MAX_MEMO_BYTES
            {
                return Err(SyndicateRollupError::Invalid("invalid settlement delta field"));
            }
            d.recipient_ek_hex = validate_optional_mlkem_ek_hex(d.recipient_ek_hex.take())?;
            if d.amount_micro > 0
                && !d.recipient_pq_addr.trim().is_empty()
                && !chain_id.is_empty()
                && PqAddress::from_penumbra2_string(d.recipient_pq_addr.trim()).is_none()
            {
                return Err(SyndicateRollupError::Invalid("invalid settlement recipient_pq_addr"));
            }
        }

        let effective_header_l1_height = if input.permissionless_fallback {
            authoritative_l1_height
        } else {
            if input.l1_height > authoritative_l1_height
                || input.l1_height < authoritative_l1_height.saturating_sub(MAX_AUTH_L1_HEIGHT_LAG)
                || input.l1_height < rec.last_l1_height
            {
                return Err(SyndicateRollupError::Invalid(
                    "rollup l1_height outside allowed monotonic consensus window",
                ));
            }
            input.l1_height
        };

        let header_hash = if chain_id.is_empty() {
            compute_rollup_header_hash(
                &rec.rollup_id,
                input.rollup_height,
                input.l1_height,
                &input.prev_state_root_hex,
                &input.new_state_root_hex,
                &input.da_blob_hash_hex,
                &input.program_id_hex,
                &input.collator_id,
                &input.settlement_deltas,
                input.next_program_id_hex.as_deref(),
                input.next_collators.as_deref(),
                input.consumed_inbox_seq,
            )
        } else {
            compute_rollup_header_hash_v2(
                chain_id,
                &rec.rollup_id,
                input.rollup_height,
                effective_header_l1_height,
                &input.prev_state_root_hex,
                &input.new_state_root_hex,
                &input.da_blob_hash_hex,
                &input.program_id_hex,
                &input.collator_id,
                &input.settlement_deltas,
                input.next_program_id_hex.as_deref(),
                input.next_collators.as_deref(),
                input.consumed_inbox_seq,
            )
        };
        let header_hash_hex = hex::encode(header_hash);
        let hk = SyndicateRollupRecord::header_key(input.rollup_height, &input.collator_id);

        let col_idx_opt: Option<usize> = if input.permissionless_fallback {
            if verified_zk.is_none() {
                return Err(SyndicateRollupError::Invalid(
                    "permissionless fallback requires a verified Ligerito-VM ZK proof",
                ));
            }
            if input.next_program_id_hex.is_some() || input.next_collators.is_some() {
                return Err(SyndicateRollupError::Invalid(
                    "permissionless fallback blocks cannot mutate program_id or collators",
                ));
            }
            let delay = rec.effective_permissionless_fallback_blocks();
            let idle_open = authoritative_l1_height >= rec.last_l1_height.saturating_add(delay);
            let overdue_seq = rec.overdue_inbox_seq(authoritative_l1_height);
            if !idle_open && overdue_seq.is_none() {
                let opens_at = rec.last_l1_height.saturating_add(delay);
                return Err(SyndicateRollupError::PermissionlessFallbackNotOpen {
                    opens_at,
                    current_l1_height: authoritative_l1_height,
                });
            }
            if !idle_open {
                if let Some(ov) = overdue_seq {
                    if input.consumed_inbox_seq < ov {
                        return Err(SyndicateRollupError::Invalid(
                            "overdue-inbox fallback block must consume the overdue inbox entry",
                        ));
                    }
                }
            }
            None
        } else {
            let col_idx = rec
                .collators
                .iter()
                .position(|c| c.collator_id == input.collator_id && c.active && !c.slashed)
                .ok_or_else(|| SyndicateRollupError::UnknownCollator(input.collator_id.clone()))?;
            let col_entity = rec.collators[col_idx].entity_id;
            let col_epoch = rec.collators[col_idx].wots_epoch;
            let col_root = rec.collators[col_idx].wots_root_hex.clone();
            let col_root_norm = col_root.trim().to_ascii_lowercase();
            if rec
                .slashed_collators
                .values()
                .any(|sr| sr.trim().to_ascii_lowercase() == col_root_norm)
            {
                return Err(SyndicateRollupError::AlreadySlashed(input.collator_id));
            }

            let sig_ok = if chain_id.is_empty() {
                verify_collator_sig(col_entity, col_epoch, &col_root, &header_hash, &input.sig)
            } else {
                verify_collator_sig_for_rollup(
                    chain_id,
                    &rec.rollup_id,
                    col_entity,
                    col_epoch,
                    &col_root,
                    &header_hash,
                    &input.sig,
                )
            };
            if !sig_ok {
                return Err(SyndicateRollupError::InvalidSignature);
            }

            if rec.collators[col_idx].is_slot_used(input.sig.slot_idx) {
                return Err(SyndicateRollupError::WotsSlotReused {
                    collator_id: input.collator_id,
                    slot_idx: input.sig.slot_idx,
                });
            }

            if let Some(prev_hash) = rec.authored_headers_by_height.get(&hk).cloned() {
                if prev_hash != header_hash_hex {
                    // Keep `Err` side-effect-free so L1 executes bond slashing atomically via `SubmitEquivocation`.
                    return Err(SyndicateRollupError::EquivocationSlashed {
                        collator_id: input.collator_id,
                        rollup_height: input.rollup_height,
                        slashed_bond_micro: rec.collators[col_idx].bond_micro,
                    });
                }
            }

            let (primary_opt, fallback_opt) = rec.expected_collators(effective_header_l1_height);
            let primary = primary_opt.unwrap_or_default();
            let authorized = input.collator_id == primary
                || fallback_opt.as_deref() == Some(input.collator_id.as_str());
            if !authorized {
                return Err(SyndicateRollupError::WrongSlotLeader {
                    l1_height: effective_header_l1_height,
                    got: input.collator_id,
                    primary,
                    fallback: fallback_opt,
                });
            }
            Some(col_idx)
        };

        let expected_h = rec.rollup_height + 1;
        if input.rollup_height != expected_h {
            return Err(SyndicateRollupError::BadHeight {
                expected: expected_h,
                got: input.rollup_height,
            });
        }
        let prev_norm = input.prev_state_root_hex.trim().to_ascii_lowercase();
        if prev_norm != rec.state_root_hex {
            return Err(SyndicateRollupError::BadPrevRoot {
                expected: rec.state_root_hex.clone(),
                got: prev_norm,
            });
        }
        let prog_norm = input.program_id_hex.trim().to_ascii_lowercase();
        if prog_norm != rec.program_id_hex {
            return Err(SyndicateRollupError::BadProgramId {
                expected: rec.program_id_hex.clone(),
                got: prog_norm,
            });
        }

        let next_prog_norm = match input.next_program_id_hex {
            Some(ref p) => {
                if !is_hex32(p) {
                    return Err(SyndicateRollupError::Invalid(
                        "next_program_id_hex must be 32-byte hex",
                    ));
                }
                Some(p.trim().to_ascii_lowercase())
            }
            None => None,
        };
        let zk = verified_zk.ok_or(SyndicateRollupError::Invalid(
            "rollup requires a verified Ligerito-VM ZK proof for every block",
        ))?;

        if input.consumed_inbox_seq < rec.consumed_inbox_seq
            || input.consumed_inbox_seq > rec.next_inbox_seq
        {
            return Err(SyndicateRollupError::BadInboxSeq {
                prev: rec.consumed_inbox_seq,
                got: input.consumed_inbox_seq,
                max: rec.next_inbox_seq,
            });
        }

        let inbox_slice_for_zk: Vec<RollupInboxEntry> = rec
            .inbox
            .iter()
            .filter(|e| e.seq > rec.consumed_inbox_seq && e.seq <= input.consumed_inbox_seq)
            .cloned()
            .collect();
        let zk_ctx = crate::syndicate_rollup_zk::RollupZkVerifyContext {
            chain_id,
            rollup_id: input.rollup_id.trim(),
            expected_program_id_hex: &rec.program_id_hex,
            expected_prev_state_root_hex: &rec.state_root_hex,
            new_state_root_hex: &input.new_state_root_hex,
            da_blob_hash_hex: &input.da_blob_hash_hex,
            rollup_height: input.rollup_height,
            remaining_cap_micro: rec.remaining_cap_micro(),
            settlement_deltas: &input.settlement_deltas,
            next_program_id_hex: input.next_program_id_hex.as_deref(),
            next_collators: input.next_collators.as_deref(),
            prev_consumed_inbox_seq: rec.consumed_inbox_seq,
            new_consumed_inbox_seq: input.consumed_inbox_seq,
            consumed_inbox_entries: &inbox_slice_for_zk,
        };
        zk.verify_context(&zk_ctx)
            .map_err(|_| SyndicateRollupError::Invalid("zk token context_hash mismatch"))?;

        let next_cols_norm = match input.next_collators {
            Some(cols) => {
                let norm = normalize_collator_set(cols, rec.min_collator_bond_micro)?;
                validate_sovereign_governance_rotation(rec, &norm)?;
                Some(norm)
            }
            None => None,
        };

        // Never trust wire-supplied ZK fields; populate strictly from the sealed token.
        input.zk_proof_verified = true;
        input.zk_proof_mode = Some(zk.mode.clone());
        input.zk_proof_bytes = Some(zk.proof_bytes);

        let delta_sum = sum_deltas(&input.settlement_deltas)?;
        // Compute promoted inbox funds (unconsumed && !force_exited in `(prev, new]`).
        let mut promoted: BTreeMap<String, u128> = BTreeMap::new();
        for e in &rec.inbox {
            if e.seq > rec.consumed_inbox_seq
                && e.seq <= input.consumed_inbox_seq
                && !e.force_exited
            {
                let cur = promoted.entry(e.denom.clone()).or_insert(0);
                *cur = cur
                    .checked_add(e.amount_micro as u128)
                    .ok_or(SyndicateRollupError::Invalid("inbox promotion overflow"))?;
            }
        }
        // Check per-denom solvency against settled_vault_balances_micro + newly promoted inbox funds.
        // Unconsumed pending_inbox_escrow_micro is strictly untouchable so ForceExit stays solvent.
        let mut per_denom: BTreeMap<&str, u128> = BTreeMap::new();
        for d in &input.settlement_deltas {
            if d.amount_micro == 0 {
                continue;
            }
            let entry = per_denom.entry(d.denom.trim()).or_insert(0);
            *entry = entry
                .checked_add(d.amount_micro as u128)
                .ok_or(SyndicateRollupError::Invalid("settlement delta sum overflow"))?;
        }
        // Check per-denom solvency unconditionally BEFORE mutating either map so
        // `Err(VaultBalanceInsufficient)` is strictly side-effect-free even when
        // `require_funded_vault == false`.
        for (&denom, &req) in &per_denom {
            let settled = rec.settled_vault_balances_micro.get(denom).copied().unwrap_or(0);
            let prom = promoted.get(denom).copied().unwrap_or(0);
            let avail = settled.saturating_add(prom);
            if req > avail {
                return Err(SyndicateRollupError::VaultBalanceInsufficient {
                    denom: denom.to_string(),
                    requested: u64::try_from(req).unwrap_or(u64::MAX),
                    available: u64::try_from(avail).unwrap_or(u64::MAX),
                });
            }
        }
        let available = rec.remaining_cap_micro();
        if delta_sum > available {
            return Err(SyndicateRollupError::BlastRadiusExceeded {
                requested: delta_sum,
                available,
            });
        }

        // Commit vault ledger promotion and settlement deductions atomically.
        for (denom, amt) in promoted {
            if let Some(pend) = rec.pending_inbox_escrow_micro.get_mut(&denom) {
                *pend = pend.saturating_sub(amt);
                if *pend == 0 {
                    rec.pending_inbox_escrow_micro.remove(&denom);
                }
            }
            let settled = rec.settled_vault_balances_micro.entry(denom).or_insert(0);
            *settled = settled.saturating_add(amt);
        }
        for (denom, req) in per_denom {
            if let Some(settled) = rec.settled_vault_balances_micro.get_mut(denom) {
                if *settled >= req {
                    *settled -= req;
                    if *settled == 0 {
                        rec.settled_vault_balances_micro.remove(denom);
                    }
                } else if !rec.require_funded_vault {
                    return Err(SyndicateRollupError::VaultBalanceInsufficient {
                        denom: denom.to_string(),
                        requested: u64::try_from(req).unwrap_or(u64::MAX),
                        available: u64::try_from(*settled).unwrap_or(u64::MAX),
                    });
                }
            } else if req > 0 {
                return Err(SyndicateRollupError::VaultBalanceInsufficient {
                    denom: denom.to_string(),
                    requested: u64::try_from(req).unwrap_or(u64::MAX),
                    available: 0,
                });
            }
        }
        rec.sync_vault_summary();

        let new_norm = input.new_state_root_hex.trim().to_ascii_lowercase();
        let slot_used = input.sig.slot_idx;
        let header = RollupBlockHeader {
            rollup_id: rec.rollup_id.clone(),
            rollup_height: input.rollup_height,
            l1_height: effective_header_l1_height,
            prev_state_root_hex: prev_norm,
            new_state_root_hex: new_norm.clone(),
            da_blob_hash_hex: input.da_blob_hash_hex.trim().to_ascii_lowercase(),
            program_id_hex: prog_norm,
            collator_id: input.collator_id,
            settlement_deltas: input.settlement_deltas,
            header_hash_hex: header_hash_hex.clone(),
            sig: input.sig,
            zk_proof_verified: true,
            zk_proof_mode: input.zk_proof_mode,
            zk_proof_bytes: input.zk_proof_bytes,
            next_program_id_hex: next_prog_norm,
            next_collators: next_cols_norm,
            consumed_inbox_seq: input.consumed_inbox_seq,
            permissionless_fallback: input.permissionless_fallback,
            zoda_root_hex: None,
            disbursed_settlements: Vec::new(),
            finalized: true,
        };

        if let Some(col_idx) = col_idx_opt {
            rec.authored_headers_by_height.insert(hk, header_hash_hex);
            rec.collators[col_idx].mark_slot_used(slot_used);
            rec.collators[col_idx].blocks_authored += 1;
            while rec.authored_headers_by_height.len() > MAX_RETAINED_AUTHORED_HEIGHTS {
                if let Some(oldest_k) = rec.authored_headers_by_height.keys().next().cloned() {
                    rec.authored_headers_by_height.remove(&oldest_k);
                } else {
                    break;
                }
            }
        }
        rec.rollup_height = input.rollup_height;
        rec.state_root_hex = new_norm.clone();
        rec.last_l1_height = authoritative_l1_height;
        rec.treasury_disbursed_micro = rec.treasury_disbursed_micro.saturating_add(delta_sum);
        rec.consumed_inbox_seq = rec.consumed_inbox_seq.max(input.consumed_inbox_seq);
        // Also advance past any contiguous already-force_exited entries immediately after `consumed_inbox_seq`.
        if let Some(start_idx) = rec.inbox.iter().position(|e| e.seq == rec.consumed_inbox_seq + 1) {
            for e in &rec.inbox[start_idx..] {
                if e.seq == rec.consumed_inbox_seq + 1 && e.force_exited {
                    rec.consumed_inbox_seq += 1;
                } else {
                    break;
                }
            }
        }
        // Prune consumed inbox history beyond retention window.
        let keep_from = rec.consumed_inbox_seq.saturating_sub(MAX_RETAINED_CONSUMED_INBOX as u64);
        rec.inbox.retain(|e| e.seq > keep_from);
        rec.finalized_height = input.rollup_height;
        rec.finalized_state_root_hex = new_norm;
        apply_sovereign_governance_outputs(rec, &header, authoritative_l1_height);
        rec.finalized_blocks.push(header.clone());
        if rec.finalized_blocks.len() > MAX_RECENT_FINALIZED_BLOCKS {
            let drop_n = rec.finalized_blocks.len() - MAX_RECENT_FINALIZED_BLOCKS;
            rec.finalized_blocks.drain(0..drop_n);
        }
        Ok(header)
    }

    /// Credit a rollup's dedicated L1 DA/proving fee tank (`uUM`), strictly disjoint from
    /// `pending_inbox_escrow_micro` and `settled_vault_balances_micro`.
    pub fn fund_fee_tank(
        &mut self,
        rollup_id: &str,
        amount_um: u64,
    ) -> Result<u64, SyndicateRollupError> {
        let rec = self
            .rollups
            .get_mut(rollup_id)
            .ok_or_else(|| SyndicateRollupError::NotFound(rollup_id.to_string()))?;
        rec.fee_tank_um = rec.fee_tank_um.saturating_add(amount_um);
        Ok(rec.fee_tank_um)
    }

    /// Atomically debit a `SubmitBlock`'s 2D L1 fee (`prove_slot` + `da_kib`) from the rollup's
    /// dedicated fee tank. Returns `Err` with zero state mutation when underfunded.
    /// Never touches `pending_inbox_escrow_micro` or `settled_vault_balances_micro`.
    pub fn debit_submit_block_fee(
        &mut self,
        rollup_id: &str,
        l1_da_bytes: usize,
        fee_market: &penumbra_pq_pool::FeeMarket2dState,
    ) -> Result<u64, SyndicateRollupError> {
        let rec = self
            .rollups
            .get_mut(rollup_id)
            .ok_or_else(|| SyndicateRollupError::NotFound(rollup_id.to_string()))?;
        let fee = fee_market.base_fee_um(1, l1_da_bytes);
        if fee > rec.fee_tank_um {
            return Err(SyndicateRollupError::VaultBalanceInsufficient {
                denom: "upenumbra-fee-tank".to_string(),
                requested: fee,
                available: rec.fee_tank_um,
            });
        }
        rec.fee_tank_um -= fee;
        Ok(fee)
    }

    /// Record a verified L1→Rollup deposit in the monotonic inbox and credit the disjoint
    /// `pending_inbox_escrow_micro` ledger (untouchable by settlement deltas until consumed).
    #[allow(clippy::too_many_arguments)]
    pub fn deposit_inbox(
        &mut self,
        rollup_id: &str,
        sender_pq_addr: String,
        denom: String,
        amount_micro: u64,
        memo: String,
        deposit_tx_hash: String,
        l1_height: u64,
    ) -> Result<RollupInboxEntry, SyndicateRollupError> {
        self.deposit_inbox_with_ek(
            rollup_id,
            sender_pq_addr,
            denom,
            amount_micro,
            memo,
            deposit_tx_hash,
            l1_height,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn deposit_inbox_with_ek(
        &mut self,
        rollup_id: &str,
        sender_pq_addr: String,
        denom: String,
        amount_micro: u64,
        memo: String,
        deposit_tx_hash: String,
        l1_height: u64,
        sender_ek_hex: Option<String>,
    ) -> Result<RollupInboxEntry, SyndicateRollupError> {
        if amount_micro < MIN_ROLLUP_DEPOSIT_MICRO {
            return Err(SyndicateRollupError::Invalid(
                "deposit amount_micro must be at least MIN_ROLLUP_DEPOSIT_MICRO (1000)",
            ));
        }
        let denom_clean = validate_clean_field(&denom, MAX_STR_FIELD_BYTES, "deposit denom invalid")?;
        if has_nul(&sender_pq_addr) || has_nul(&memo) || memo.len() > MAX_MEMO_BYTES {
            return Err(SyndicateRollupError::Invalid("deposit sender or memo invalid"));
        }
        let sender_ek_clean = validate_optional_mlkem_ek_hex(sender_ek_hex)?;
        let rec = self
            .rollups
            .get_mut(rollup_id.trim())
            .ok_or_else(|| SyndicateRollupError::NotFound(rollup_id.to_string()))?;
        let active_inbox = rec.inbox.iter().filter(|e| !e.force_exited).count();
        if active_inbox >= MAX_ROLLUP_INBOX || rec.inbox.len() >= MAX_ROLLUP_INBOX * 2 {
            return Err(SyndicateRollupError::Invalid("rollup inbox capacity reached"));
        }
        let seq = rec
            .next_inbox_seq
            .checked_add(1)
            .ok_or(SyndicateRollupError::Invalid("inbox sequence overflow"))?;
        let new_cap = if rec.require_funded_vault {
            Some(
                rec.treasury_escrow_cap_micro
                    .checked_add(amount_micro)
                    .ok_or(SyndicateRollupError::Invalid("treasury cap overflow"))?,
            )
        } else {
            None
        };
        let pend = rec
            .pending_inbox_escrow_micro
            .entry(denom_clean.clone())
            .or_insert(0);
        *pend = pend
            .checked_add(amount_micro as u128)
            .ok_or(SyndicateRollupError::Invalid("pending inbox escrow overflow"))?;
        if let Some(cap) = new_cap {
            rec.treasury_escrow_cap_micro = cap;
        }
        rec.next_inbox_seq = seq;
        rec.sync_vault_summary();
        let entry = RollupInboxEntry {
            seq,
            sender_pq_addr: sender_pq_addr.trim().to_string(),
            denom: denom_clean,
            amount_micro,
            memo,
            deposited_l1_height: l1_height,
            deposit_tx_hash,
            force_exited: false,
            sender_ek_hex: sender_ek_clean,
        };
        rec.inbox.push(entry.clone());
        Ok(entry)
    }

    /// Read-only validation of a censorship-resistant escape hatch exit.
    pub fn validate_force_exit(
        &self,
        rollup_id: &str,
        inbox_seq: u64,
        current_l1_height: u64,
    ) -> Result<RollupInboxEntry, SyndicateRollupError> {
        let rec = self
            .rollups
            .get(rollup_id.trim())
            .ok_or_else(|| SyndicateRollupError::NotFound(rollup_id.to_string()))?;
        let entry = rec
            .inbox
            .iter()
            .find(|e| e.seq == inbox_seq)
            .ok_or(SyndicateRollupError::InboxEntryNotFound(inbox_seq))?;
        if entry.force_exited {
            return Err(SyndicateRollupError::InboxAlreadyForceExited(inbox_seq));
        }
        if inbox_seq <= rec.consumed_inbox_seq {
            return Err(SyndicateRollupError::InboxAlreadyConsumed {
                seq: inbox_seq,
                consumed_seq: rec.consumed_inbox_seq,
            });
        }
        let delay = rec.effective_escape_hatch_delay_blocks();
        let mature_at = entry.deposited_l1_height.saturating_add(delay);
        if current_l1_height < mature_at {
            return Err(SyndicateRollupError::EscapeHatchNotMature {
                seq: inbox_seq,
                mature_at,
                current_l1_height,
            });
        }
        let avail = rec
            .pending_inbox_escrow_micro
            .get(&entry.denom)
            .copied()
            .unwrap_or(0);
        if avail < entry.amount_micro as u128 {
            return Err(SyndicateRollupError::VaultBalanceInsufficient {
                denom: entry.denom.clone(),
                requested: entry.amount_micro,
                available: u64::try_from(avail).unwrap_or(u64::MAX),
            });
        }
        Ok(entry.clone())
    }

    /// Commit a matured escape hatch exit, deducting `pending_inbox_escrow_micro` and marking `force_exited`.
    pub fn commit_force_exit(
        &mut self,
        rollup_id: &str,
        inbox_seq: u64,
        current_l1_height: u64,
    ) -> Result<RollupInboxEntry, SyndicateRollupError> {
        let validated = self.validate_force_exit(rollup_id, inbox_seq, current_l1_height)?;
        let rec = self
            .rollups
            .get_mut(rollup_id.trim())
            .ok_or_else(|| SyndicateRollupError::NotFound(rollup_id.to_string()))?;
        let pend = rec
            .pending_inbox_escrow_micro
            .get_mut(&validated.denom)
            .ok_or_else(|| SyndicateRollupError::VaultBalanceInsufficient {
                denom: validated.denom.clone(),
                requested: validated.amount_micro,
                available: 0,
            })?;
        *pend = pend.saturating_sub(validated.amount_micro as u128);
        if *pend == 0 {
            rec.pending_inbox_escrow_micro.remove(&validated.denom);
        }
        if rec.require_funded_vault {
            rec.treasury_escrow_cap_micro =
                rec.treasury_escrow_cap_micro.saturating_sub(validated.amount_micro);
        }
        rec.sync_vault_summary();
        let entry = rec
            .inbox
            .iter_mut()
            .find(|e| e.seq == inbox_seq)
            .ok_or(SyndicateRollupError::InboxEntryNotFound(inbox_seq))?;
        entry.force_exited = true;
        let out_entry = entry.clone();
        // Advance `consumed_inbox_seq` past contiguous leading force-exited entries in O(N).
        if let Some(start_idx) = rec.inbox.iter().position(|e| e.seq == rec.consumed_inbox_seq + 1) {
            for e in &rec.inbox[start_idx..] {
                if e.seq == rec.consumed_inbox_seq + 1 && e.force_exited {
                    rec.consumed_inbox_seq += 1;
                } else {
                    break;
                }
            }
        }
        let keep_from = rec.consumed_inbox_seq.saturating_sub(MAX_RETAINED_CONSUMED_INBOX as u64);
        rec.inbox.retain(|e| e.seq > keep_from);
        Ok(out_entry)
    }

    /// Store proof-verified DA batch words (bounded to [`MAX_RECENT_DA_BATCHES`]) and optional ZODA root.
    pub fn record_da_batch(
        &mut self,
        rollup_id: &str,
        rollup_height: u64,
        batch_words: Vec<u32>,
        zoda_root_hex: Option<String>,
    ) {
        let Some(rec) = self.rollups.get_mut(rollup_id.trim()) else {
            return;
        };
        rec.da_batches.insert(rollup_height, batch_words);
        while rec.da_batches.len() > MAX_RECENT_DA_BATCHES {
            if let Some(oldest) = rec.da_batches.keys().next().copied() {
                rec.da_batches.remove(&oldest);
            } else {
                break;
            }
        }
        if let Some(zr) = zoda_root_hex {
            if let Some(blk) = rec
                .finalized_blocks
                .iter_mut()
                .rev()
                .find(|b| b.rollup_height == rollup_height)
            {
                blk.zoda_root_hex = Some(zr);
            }
        }
    }

    /// Cache the latest proof-verified state words so any unbonded builder can resume from L1.
    pub fn record_verified_state_words(&mut self, rollup_id: &str, state_words: Vec<u32>) {
        if let Some(rec) = self.rollups.get_mut(rollup_id.trim()) {
            rec.latest_state_words = Some(state_words);
        }
    }

    /// Deterministic BLAKE3 commitment over all consensus-critical state across every rollup
    /// (deliberately excluding post-finality `zoda_root_hex`).
    pub fn commitment(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(8 + self.rollups.len() * 256);
        pre.extend_from_slice(&(self.rollups.len() as u64).to_le_bytes());
        for (id, rec) in &self.rollups {
            push_lp(&mut pre, id.as_bytes());
            push_lp(&mut pre, rec.share_token_id.as_bytes());
            push_lp(&mut pre, rec.bond_denom.as_deref().unwrap_or("").as_bytes());
            push_lp(&mut pre, rec.bond_asset_id_hex.as_deref().unwrap_or("").as_bytes());
            push_lp(&mut pre, rec.program_id_hex.as_bytes());
            pre.extend_from_slice(&rec.finalized_height.to_le_bytes());
            push_lp(&mut pre, rec.finalized_state_root_hex.as_bytes());
            pre.extend_from_slice(&rec.last_l1_height.to_le_bytes());
            pre.extend_from_slice(&rec.min_collator_bond_micro.to_le_bytes());
            pre.extend_from_slice(&rec.treasury_escrow_cap_micro.to_le_bytes());
            pre.extend_from_slice(&rec.treasury_disbursed_micro.to_le_bytes());
            pre.push(u8::from(rec.require_funded_vault));
            pre.extend_from_slice(&rec.escape_hatch_delay_blocks.to_le_bytes());
            pre.extend_from_slice(&rec.permissionless_fallback_blocks.to_le_bytes());
            pre.extend_from_slice(&rec.consumed_inbox_seq.to_le_bytes());
            pre.extend_from_slice(&rec.next_inbox_seq.to_le_bytes());
            pre.extend_from_slice(&(rec.pending_inbox_escrow_micro.len() as u64).to_le_bytes());
            for (d, amt) in &rec.pending_inbox_escrow_micro {
                push_lp(&mut pre, d.as_bytes());
                pre.extend_from_slice(&amt.to_le_bytes());
            }
            pre.extend_from_slice(&(rec.settled_vault_balances_micro.len() as u64).to_le_bytes());
            for (d, amt) in &rec.settled_vault_balances_micro {
                push_lp(&mut pre, d.as_bytes());
                pre.extend_from_slice(&amt.to_le_bytes());
            }
            pre.extend_from_slice(&(rec.collators.len() as u64).to_le_bytes());
            for c in &rec.collators {
                push_lp(&mut pre, c.collator_id.as_bytes());
                pre.extend_from_slice(&c.entity_id.to_le_bytes());
                pre.extend_from_slice(&c.wots_epoch.to_le_bytes());
                push_lp(&mut pre, c.wots_root_hex.as_bytes());
                push_lp(&mut pre, c.pq_payout_addr.as_bytes());
                pre.extend_from_slice(&c.bond_micro.to_le_bytes());
                pre.push(u8::from(c.active));
                pre.push(u8::from(c.slashed));
                pre.push(u8::from(c.bond_locked_on_l1));
                for &mask in &c.used_wots_slots {
                    pre.extend_from_slice(&mask.to_le_bytes());
                }
            }
            pre.extend_from_slice(&(rec.pending_unbonds.len() as u64).to_le_bytes());
            for u in &rec.pending_unbonds {
                push_lp(&mut pre, u.collator_id.as_bytes());
                pre.extend_from_slice(&u.entity_id.to_le_bytes());
                pre.extend_from_slice(&u.wots_epoch.to_le_bytes());
                push_lp(&mut pre, u.wots_root_hex.as_bytes());
                push_lp(&mut pre, u.pq_payout_addr.as_bytes());
                pre.extend_from_slice(&u.bond_micro.to_le_bytes());
                pre.push(u8::from(u.bond_locked_on_l1));
                pre.extend_from_slice(&u.ready_l1_height.to_le_bytes());
            }
            pre.extend_from_slice(&(rec.slashed_collators.len() as u64).to_le_bytes());
            for (cid, wroot) in &rec.slashed_collators {
                push_lp(&mut pre, cid.as_bytes());
                push_lp(&mut pre, wroot.as_bytes());
            }
            pre.extend_from_slice(&(rec.inbox.len() as u64).to_le_bytes());
            for e in &rec.inbox {
                pre.extend_from_slice(&e.seq.to_le_bytes());
                push_lp(&mut pre, e.sender_pq_addr.as_bytes());
                push_lp(&mut pre, e.denom.as_bytes());
                pre.extend_from_slice(&e.amount_micro.to_le_bytes());
                pre.extend_from_slice(&e.deposited_l1_height.to_le_bytes());
                pre.push(u8::from(e.force_exited));
            }
            pre.extend_from_slice(&(rec.equivocation_slashes.len() as u64).to_le_bytes());
            for s in &rec.equivocation_slashes {
                pre.extend_from_slice(&s.rollup_height.to_le_bytes());
                push_lp(&mut pre, s.collator_id.as_bytes());
                pre.extend_from_slice(&s.slashed_bond_micro.to_le_bytes());
            }
            pre.extend_from_slice(&(rec.authored_headers_by_height.len() as u64).to_le_bytes());
            for (hk, hh) in &rec.authored_headers_by_height {
                push_lp(&mut pre, hk.as_bytes());
                push_lp(&mut pre, hh.as_bytes());
            }
            match &rec.latest_state_words {
                Some(sw) => {
                    pre.push(1);
                    pre.extend_from_slice(&(sw.len() as u32).to_le_bytes());
                    for &w in sw {
                        pre.extend_from_slice(&w.to_le_bytes());
                    }
                }
                None => pre.push(0),
            }
        }
        blake3_hash(b"penumbra2-syndicate-rollups-root-v2", &pre)
    }

    /// Initiate a WOTS+C-authenticated delayed collator unbond (consensus-executed).
    pub fn request_unbond(
        &mut self,
        chain_id: &str,
        rollup_id: &str,
        collator_id: &str,
        sig: &CollatorBlockSig,
        current_l1_height: u64,
    ) -> Result<PendingCollatorUnbond, SyndicateRollupError> {
        let rec = self
            .rollups
            .get_mut(rollup_id.trim())
            .ok_or_else(|| SyndicateRollupError::NotFound(rollup_id.to_string()))?;
        let cid = collator_id.trim();
        if rec.pending_unbonds.iter().any(|u| u.collator_id == cid) {
            return Err(SyndicateRollupError::UnbondPending(cid.to_string()));
        }
        let active_cnt = rec.active_collators().len();
        let idx = rec
            .collators
            .iter()
            .position(|c| c.collator_id == cid)
            .ok_or_else(|| SyndicateRollupError::UnknownCollator(cid.to_string()))?;
        if rec.collators[idx].slashed {
            return Err(SyndicateRollupError::AlreadySlashed(cid.to_string()));
        }
        if !rec.collators[idx].active {
            return Err(SyndicateRollupError::UnknownCollator(cid.to_string()));
        }
        if active_cnt <= 1 {
            return Err(SyndicateRollupError::Invalid("cannot unbond last active collator"));
        }
        let auth_hash = compute_unbond_auth_hash(
            chain_id,
            &rec.rollup_id,
            cid,
            rec.collators[idx].wots_epoch,
        );
        if !verify_collator_sig_for_rollup(
            chain_id,
            &rec.rollup_id,
            rec.collators[idx].entity_id,
            rec.collators[idx].wots_epoch,
            &rec.collators[idx].wots_root_hex,
            &auth_hash,
            sig,
        ) {
            return Err(SyndicateRollupError::InvalidSignature);
        }
        if rec.collators[idx].is_slot_used(sig.slot_idx) {
            return Err(SyndicateRollupError::WotsSlotReused {
                collator_id: cid.to_string(),
                slot_idx: sig.slot_idx,
            });
        }
        rec.collators[idx].mark_slot_used(sig.slot_idx);
        rec.collators[idx].active = false;
        let ready_l1_height =
            current_l1_height.saturating_add(rec.effective_escape_hatch_delay_blocks());
        let pending = PendingCollatorUnbond {
            collator_id: cid.to_string(),
            entity_id: rec.collators[idx].entity_id,
            wots_epoch: rec.collators[idx].wots_epoch,
            wots_root_hex: rec.collators[idx].wots_root_hex.clone(),
            pq_payout_addr: rec.collators[idx].pq_payout_addr.clone(),
            bond_micro: rec.collators[idx].bond_micro,
            bond_locked_on_l1: rec.collators[idx].bond_locked_on_l1,
            ready_l1_height,
        };
        rec.collators[idx].bond_micro = 0;
        rec.collators[idx].bond_locked_on_l1 = false;
        rec.collators[idx].clear_private_bond_fields();
        rec.pending_unbonds.push(pending.clone());
        Ok(pending)
    }

    /// Complete a matured unbond after the unbonding delay expires (consensus-executed).
    pub fn claim_unbond(
        &mut self,
        rollup_id: &str,
        collator_id: &str,
        current_l1_height: u64,
    ) -> Result<(String, PendingCollatorUnbond), SyndicateRollupError> {
        let rec = self
            .rollups
            .get_mut(rollup_id.trim())
            .ok_or_else(|| SyndicateRollupError::NotFound(rollup_id.to_string()))?;
        let cid = collator_id.trim();
        let pos = rec
            .pending_unbonds
            .iter()
            .position(|u| u.collator_id == cid)
            .ok_or_else(|| SyndicateRollupError::UnknownCollator(cid.to_string()))?;
        if current_l1_height < rec.pending_unbonds[pos].ready_l1_height {
            return Err(SyndicateRollupError::UnbondNotReady {
                collator_id: cid.to_string(),
                ready_l1_height: rec.pending_unbonds[pos].ready_l1_height,
                current_l1_height,
            });
        }
        let share_token_id = rec.share_token_id.clone();
        let entry = rec.pending_unbonds.remove(pos);
        Ok((share_token_id, entry))
    }

    /// Process standalone objective equivocation evidence (no ZK proof or height==tip+1 required).
    /// Requires both full signed header preimages to bind the exact same `(chain_id, rollup_id,
    /// rollup_height, collator_id)` with distinct `compute_rollup_header_hash_v2` digests.
    /// Searches both active `collators` and retired `pending_unbonds` so rotated-out collators
    /// cannot escape slashing.
    /// Returns `(share_token_id, treasury_pq_addr, slashed_bond_micro, bond_locked_on_l1)`.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_equivocation(
        &mut self,
        chain_id: &str,
        rollup_id: &str,
        rollup_height: u64,
        collator_id: &str,
        header_a: &RollupSignedHeaderPreimage,
        sig_a: &CollatorBlockSig,
        header_b: &RollupSignedHeaderPreimage,
        sig_b: &CollatorBlockSig,
        current_l1_height: u64,
    ) -> Result<(String, String, u64, bool), SyndicateRollupError> {
        let cid = collator_id.trim();
        if header_a.rollup_height != rollup_height
            || header_b.rollup_height != rollup_height
            || header_a.collator_id.trim() != cid
            || header_b.collator_id.trim() != cid
        {
            return Err(SyndicateRollupError::Invalid(
                "equivocation headers must match rollup_height and collator_id",
            ));
        }
        let rec = self
            .rollups
            .get_mut(rollup_id.trim())
            .ok_or_else(|| SyndicateRollupError::NotFound(rollup_id.to_string()))?;
        let ha_arr = header_a.hash_v2(chain_id, &rec.rollup_id);
        let hb_arr = header_b.hash_v2(chain_id, &rec.rollup_id);
        if ha_arr == hb_arr {
            return Err(SyndicateRollupError::Invalid(
                "equivocation evidence requires two distinct header preimages",
            ));
        }
        let ha_norm = hex::encode(ha_arr);
        let hb_norm = hex::encode(hb_arr);

        let col_idx = rec.collators.iter().position(|c| c.collator_id == cid);
        let unbond_idx = rec.pending_unbonds.iter().position(|u| u.collator_id == cid);
        if let Some(ci) = col_idx {
            if rec.collators[ci].slashed {
                return Err(SyndicateRollupError::AlreadySlashed(cid.to_string()));
            }
        } else if unbond_idx.is_none() {
            return Err(SyndicateRollupError::UnknownCollator(cid.to_string()));
        }

        let mut matched_root: Option<String> = None;
        if let Some(ci) = col_idx {
            let ent = rec.collators[ci].entity_id;
            let ep = rec.collators[ci].wots_epoch;
            let root = &rec.collators[ci].wots_root_hex;
            let ok_a = verify_collator_sig_for_rollup(chain_id, &rec.rollup_id, ent, ep, root, &ha_arr, sig_a);
            let ok_b = verify_collator_sig_for_rollup(chain_id, &rec.rollup_id, ent, ep, root, &hb_arr, sig_b);
            if ok_a && ok_b {
                matched_root = Some(root.clone());
            }
        }
        if matched_root.is_none() {
            if let Some(ui) = unbond_idx {
                let u = &rec.pending_unbonds[ui];
                if !u.wots_root_hex.trim().is_empty() {
                    let ok_a = verify_collator_sig_for_rollup(chain_id, &rec.rollup_id, u.entity_id, u.wots_epoch, &u.wots_root_hex, &ha_arr, sig_a);
                    let ok_b = verify_collator_sig_for_rollup(chain_id, &rec.rollup_id, u.entity_id, u.wots_epoch, &u.wots_root_hex, &hb_arr, sig_b);
                    if ok_a && ok_b {
                        matched_root = Some(u.wots_root_hex.clone());
                    }
                }
            }
        }
        let Some(root) = matched_root else {
            return Err(SyndicateRollupError::InvalidSignature);
        };

        // Slash collator and cancel any pending unbond so equivocators cannot escape slashing.
        let mut slashed_bond = 0u64;
        let mut locked = false;
        if let Some(ci) = col_idx {
            slashed_bond = rec.collators[ci].bond_micro;
            locked = rec.collators[ci].bond_locked_on_l1;
            rec.collators[ci].slashed = true;
            rec.collators[ci].active = false;
            rec.collators[ci].bond_micro = 0;
            rec.collators[ci].clear_private_bond_fields();
        }
        if let Some(ui) = unbond_idx {
            let u = rec.pending_unbonds.remove(ui);
            slashed_bond = slashed_bond.saturating_add(u.bond_micro);
            locked = locked || u.bond_locked_on_l1;
        }
        rec.slashed_collators.insert(cid.to_string(), root);
        rec.equivocation_slashes.push(EquivocationSlashRecord {
            rollup_height,
            collator_id: cid.to_string(),
            first_header_hash_hex: ha_norm,
            second_header_hash_hex: hb_norm,
            slashed_bond_micro: slashed_bond,
            l1_height: current_l1_height,
            slash_tx_hash: None,
        });
        if rec.equivocation_slashes.len() > MAX_RETAINED_CONSUMED_INBOX {
            let drain = rec.equivocation_slashes.len() - MAX_RETAINED_CONSUMED_INBOX;
            rec.equivocation_slashes.drain(0..drain);
        }
        Ok((
            rec.share_token_id.clone(),
            rec.treasury_pq_addr.clone(),
            slashed_bond,
            locked,
        ))
    }

    /// Gracefully unbond an active, unslashed collator immediately (internal unit-test helper).
    /// Production node paths use `request_unbond` + `claim_unbond` through Simplex consensus.
    pub fn unbond_collator(
        &mut self,
        rollup_id: &str,
        collator_id: &str,
    ) -> Result<CollatorEntry, SyndicateRollupError> {
        let rec = self
            .rollups
            .get_mut(rollup_id.trim())
            .ok_or_else(|| SyndicateRollupError::NotFound(rollup_id.to_string()))?;
        let active_cnt = rec.active_collators().len();
        let idx = rec
            .collators
            .iter()
            .position(|c| c.collator_id == collator_id.trim())
            .ok_or_else(|| SyndicateRollupError::UnknownCollator(collator_id.to_string()))?;
        if rec.collators[idx].slashed {
            return Err(SyndicateRollupError::AlreadySlashed(collator_id.to_string()));
        }
        if !rec.collators[idx].active {
            return Err(SyndicateRollupError::UnknownCollator(collator_id.to_string()));
        }
        if active_cnt <= 1 {
            return Err(SyndicateRollupError::Invalid("cannot unbond last active collator"));
        }
        let snapshot = rec.collators[idx].clone();
        rec.collators[idx].active = false;
        rec.collators[idx].bond_micro = 0;
        rec.collators[idx].bond_locked_on_l1 = false;
        rec.collators[idx].clear_private_bond_fields();
        Ok(snapshot)
    }

    pub fn set_last_equivocation_slash_tx(&mut self, rollup_id: &str, tx_hash: String) {
        if let Some(rec) = self.rollups.get_mut(rollup_id.trim()) {
            if let Some(last) = rec.equivocation_slashes.last_mut() {
                last.slash_tx_hash = Some(tx_hash);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syndicate_rollup_zk::VerifiedRollupZkToken;

    /// Sealed test token minted for the exact `RollupZkVerifyContext` when `zk == true`.
    fn test_token_for(
        store: &SyndicateRollupStore,
        chain: &str,
        input: &SubmitRollupBlockInput,
    ) -> Option<VerifiedRollupZkToken> {
        if !input.zk_proof_verified {
            return None;
        }
        let Some(rec) = store.rollups.get(input.rollup_id.trim()) else {
            return Some(VerifiedRollupZkToken::for_test("hvzk", 1024));
        };
        let inbox_slice: Vec<RollupInboxEntry> = rec
            .inbox
            .iter()
            .filter(|e| e.seq > rec.consumed_inbox_seq && e.seq <= input.consumed_inbox_seq)
            .cloned()
            .collect();
        let ctx = crate::syndicate_rollup_zk::RollupZkVerifyContext {
            chain_id: chain,
            rollup_id: input.rollup_id.trim(),
            expected_program_id_hex: &rec.program_id_hex,
            expected_prev_state_root_hex: &rec.state_root_hex,
            new_state_root_hex: &input.new_state_root_hex,
            da_blob_hash_hex: &input.da_blob_hash_hex,
            rollup_height: input.rollup_height,
            remaining_cap_micro: rec.remaining_cap_micro(),
            settlement_deltas: &input.settlement_deltas,
            next_program_id_hex: input.next_program_id_hex.as_deref(),
            next_collators: input.next_collators.as_deref(),
            prev_consumed_inbox_seq: rec.consumed_inbox_seq,
            new_consumed_inbox_seq: input.consumed_inbox_seq,
            consumed_inbox_entries: &inbox_slice,
        };
        Some(VerifiedRollupZkToken::for_test_with_context("hvzk", 1024, &ctx))
    }

    /// Submit using a sealed test token derived from the input's wire
    /// `zk_proof_verified` flag (wire fields are ignored by the gate).
    fn sb(store: &mut SyndicateRollupStore, input: SubmitRollupBlockInput) -> Result<RollupBlockHeader, SyndicateRollupError> {
        let token = test_token_for(store, "", &input);
        store.submit_block(input, token.as_ref())
    }
    fn sbc(store: &mut SyndicateRollupStore, chain: &str, h: u64, input: SubmitRollupBlockInput) -> Result<RollupBlockHeader, SyndicateRollupError> {
        let token = test_token_for(store, chain, &input);
        store.submit_block_with_context(chain, h, input, token.as_ref())
    }

    fn mk_collator(id: &str, seed_byte: u8, entity_id: u32, bond: u64) -> (CollatorEntry, CollatorWotsKeypair) {
        let kp = CollatorWotsKeypair::derive(&[seed_byte; 32], entity_id, 0);
        let entry = CollatorEntry {
            collator_id: id.to_string(),
            entity_id,
            wots_epoch: 0,
            wots_root_hex: kp.root_hex(),
            pq_payout_addr: format!("penumbra2_{id}"),
            bond_micro: bond,
            active: true,
            slashed: false,
            blocks_authored: 0,
            bond_note_hex: None,
            bond_position: None,
            bond_tx_hash: None,
            bond_locked_on_l1: false,
            used_wots_slots: [0u64; 4],
        };
        (entry, kp)
    }

    fn sign_input(
        rollup_id: &str,
        h: u64,
        l1_h: u64,
        prev: &str,
        next: &str,
        da: &str,
        prog: &str,
        col_id: &str,
        deltas: Vec<SettlementDelta>,
        kp: &CollatorWotsKeypair,
        slot: u32,
        zk: bool,
    ) -> SubmitRollupBlockInput {
        sign_input_gov(rollup_id, h, l1_h, prev, next, da, prog, col_id, deltas, kp, slot, zk, None, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_input_gov(
        rollup_id: &str,
        h: u64,
        l1_h: u64,
        prev: &str,
        next: &str,
        da: &str,
        prog: &str,
        col_id: &str,
        deltas: Vec<SettlementDelta>,
        kp: &CollatorWotsKeypair,
        slot: u32,
        zk: bool,
        next_program_id_hex: Option<String>,
        next_collators: Option<Vec<CollatorEntry>>,
    ) -> SubmitRollupBlockInput {
        let hh = compute_rollup_header_hash(
            rollup_id,
            h,
            l1_h,
            prev,
            next,
            da,
            prog,
            col_id,
            &deltas,
            next_program_id_hex.as_deref(),
            next_collators.as_deref(),
            0,
        );
        let sig = kp.sign_header(slot, &hh).unwrap();
        SubmitRollupBlockInput {
            rollup_id: rollup_id.to_string(),
            rollup_height: h,
            l1_height: l1_h,
            prev_state_root_hex: prev.to_string(),
            new_state_root_hex: next.to_string(),
            da_blob_hash_hex: da.to_string(),
            program_id_hex: prog.to_string(),
            collator_id: col_id.to_string(),
            settlement_deltas: deltas,
            sig,
            zk_proof_verified: zk,
            zk_proof_mode: zk.then(|| "ligerito-rv32i-hvzk".to_string()),
            zk_proof_bytes: zk.then_some(250_000),
            next_program_id_hex,
            next_collators,
            consumed_inbox_seq: 0,
            permissionless_fallback: false,
        }
    }

    #[test]
    fn aura_rotation_fallback_and_pq_wots_sig_verification() {
        let (c0, kp0) = mk_collator("col-0", 0x10, 1, 10_000_000);
        let (c1, kp1) = mk_collator("col-1", 0x11, 2, 10_000_000);
        let (c2, kp2) = mk_collator("col-2", 0x12, 3, 10_000_000);
        let prog = hex::encode([0xAAu8; 32]);
        let gen = hex::encode([0x00u8; 32]);
        let s1 = hex::encode([0x01u8; 32]);
        let s2 = hex::encode([0x02u8; 32]);
        let da = hex::encode([0xDDu8; 32]);

        let mut store = SyndicateRollupStore::default();
        store
            .register_rollup(RegisterRollupInput {
                rollup_id: "stitches-rsi".into(),
                slug: "stitches".into(),
                share_token_id: "STITCH".into(),
                program_id_hex: prog.clone(),
                genesis_state_root_hex: gen.clone(),
                min_collator_bond_micro: 5_000_000,
                treasury_escrow_cap_micro: 100_000_000,
                treasury_pq_addr: "penumbra2_treasury".into(),
                require_funded_vault: false,
                escape_hatch_delay_blocks: 0,
                permissionless_fallback_blocks: 0,
                initial_collators: vec![c0, c1, c2],
                l1_height: 99,
                genesis_state_words: None,
            })
            .unwrap();

        // L1 height 100 -> 100 % 3 == 1 (col-1 primary). col-0 MUST be rejected.
        let wrong = sign_input("stitches-rsi", 1, 100, &gen, &s1, &da, &prog, "col-0", vec![], &kp0, 0, true);
        assert!(matches!(sb(&mut store, wrong), Err(SyndicateRollupError::WrongSlotLeader { .. })));

        // Valid ZK block 1 authored by col-1 at l1_height 100 -> finalized immediately!
        let ok1 = sign_input("stitches-rsi", 1, 100, &gen, &s1, &da, &prog, "col-1", vec![], &kp1, 0, true);
        assert!(sb(&mut store, ok1).unwrap().finalized);

        // Forged WOTS signature rejected
        let mut forged = sign_input("stitches-rsi", 2, 101, &s1, &s2, &da, &prog, "col-2", vec![], &kp2, 1, true);
        forged.new_state_root_hex = hex::encode([0x99u8; 32]);
        assert!(matches!(sb(&mut store, forged), Err(SyndicateRollupError::InvalidSignature)));

        // Fallback allowed after missed L1 slot: at l1_height 103 (> 100 + 1), primary=col-1, fallback=col-2
        let fb = sign_input("stitches-rsi", 2, 103, &s1, &s2, &da, &prog, "col-2", vec![], &kp2, 1, true);
        assert!(sb(&mut store, fb).unwrap().finalized);
        assert_eq!(store.rollups["stitches-rsi"].finalized_height, 2);
    }

    #[test]
    fn equivocation_slashes_collator_and_blast_radius_caps_treasury() {
        let chain = "penumbra2-testnet";
        let rid = "compute-dao";
        let kp0 = CollatorWotsKeypair::derive_for_rollup(&[0x20; 32], chain, rid, 10, 0);
        let kp1 = CollatorWotsKeypair::derive_for_rollup(&[0x21; 32], chain, rid, 11, 0);
        let c0 = CollatorEntry {
            collator_id: "col-0".into(),
            entity_id: 10,
            wots_epoch: 0,
            wots_root_hex: kp0.root_hex(),
            pq_payout_addr: "penumbra2_col-0".into(),
            bond_micro: 10_000_000,
            active: true,
            slashed: false,
            blocks_authored: 0,
            bond_note_hex: None,
            bond_position: None,
            bond_tx_hash: None,
            bond_locked_on_l1: false,
            used_wots_slots: [0u64; 4],
        };
        let c1 = CollatorEntry {
            collator_id: "col-1".into(),
            entity_id: 11,
            wots_epoch: 0,
            wots_root_hex: kp1.root_hex(),
            pq_payout_addr: "penumbra2_col-1".into(),
            bond_micro: 10_000_000,
            active: true,
            slashed: false,
            blocks_authored: 0,
            bond_note_hex: None,
            bond_position: None,
            bond_tx_hash: None,
            bond_locked_on_l1: false,
            used_wots_slots: [0u64; 4],
        };
        let prog = hex::encode([0xBBu8; 32]);
        let gen = hex::encode([0x00u8; 32]);
        let s1 = hex::encode([0x01u8; 32]);
        let s1_alt = hex::encode([0x02u8; 32]);
        let da = hex::encode([0xEEu8; 32]);

        let mut store = SyndicateRollupStore::default();
        store
            .register_rollup(RegisterRollupInput {
                rollup_id: rid.into(),
                slug: "compute".into(),
                share_token_id: "CMP".into(),
                program_id_hex: prog.clone(),
                genesis_state_root_hex: gen.clone(),
                min_collator_bond_micro: 5_000_000,
                treasury_escrow_cap_micro: 50_000_000,
                treasury_pq_addr: "penumbra2_treasury".into(),
                require_funded_vault: false,
                escape_hatch_delay_blocks: 0,
                permissionless_fallback_blocks: 0,
                initial_collators: vec![c0, c1],
                l1_height: 99,
                genesis_state_words: None,
            })
            .unwrap();

        let mk_v2 = |h: u64, l1_h: u64, prev: &str, next: &str, col_id: &str, deltas: Vec<SettlementDelta>, kp: &CollatorWotsKeypair, slot: u32| {
            let hh = compute_rollup_header_hash_v2(chain, rid, h, l1_h, prev, next, &da, &prog, col_id, &deltas, None, None, 0);
            SubmitRollupBlockInput {
                rollup_id: rid.into(),
                rollup_height: h,
                l1_height: l1_h,
                prev_state_root_hex: prev.to_string(),
                new_state_root_hex: next.to_string(),
                da_blob_hash_hex: da.clone(),
                program_id_hex: prog.clone(),
                collator_id: col_id.into(),
                settlement_deltas: deltas,
                sig: kp.sign_header(slot, &hh).unwrap(),
                zk_proof_verified: true,
                zk_proof_mode: Some("ligerito-rv32i-hvzk".into()),
                zk_proof_bytes: Some(250_000),
                next_program_id_hex: None,
                next_collators: None,
                consumed_inbox_seq: 0,
                permissionless_fallback: false,
            }
        };

        // Blast-radius exceeded (60M > 50M cap) rejected before committing
        let too_big = vec![SettlementDelta {
            recipient_pq_addr: rollup_vault_address(chain, "test-user").to_penumbra2_string(),
            denom: "USDC".into(),
            amount_micro: 60_000_000,
            memo: "drain".into(),
            recipient_ek_hex: None,
        }];
        let bad_cap = mk_v2(1, 100, &gen, &s1, "col-0", too_big, &kp0, 0);
        assert!(matches!(
            sbc(&mut store, chain, 100, bad_cap),
            Err(SyndicateRollupError::BlastRadiusExceeded { .. } | SyndicateRollupError::VaultBalanceInsufficient { .. })
        ));

        // Submit valid ZK block 1 by col-0
        let ok = mk_v2(1, 100, &gen, &s1, "col-0", vec![], &kp0, 0);
        assert!(sbc(&mut store, chain, 100, ok).unwrap().finalized);

        // Double-sign height 1 with different state root -> submit_block_with_context returns
        // side-effect-free Err(EquivocationSlashed), then explicit submit_equivocation slashes!
        // Bond is NOT added to treasury_escrow_cap_micro (share-coin bond vs vault asset cap).
        let eqv = mk_v2(1, 100, &gen, &s1_alt, "col-0", vec![], &kp0, 1);
        assert!(matches!(sbc(&mut store, chain, 100, eqv), Err(SyndicateRollupError::EquivocationSlashed { .. })));
        assert!(!store.rollups[rid].collators[0].slashed);
        let hdr_a = RollupSignedHeaderPreimage {
            rollup_height: 1,
            l1_height: 100,
            prev_state_root_hex: gen.clone(),
            new_state_root_hex: s1.clone(),
            da_blob_hash_hex: da.clone(),
            program_id_hex: prog.clone(),
            collator_id: "col-0".into(),
            settlement_deltas: vec![],
            next_program_id_hex: None,
            next_collators: None,
            consumed_inbox_seq: 0,
        };
        let mut hdr_b = hdr_a.clone();
        hdr_b.new_state_root_hex = s1_alt.clone();
        let sig_a = kp0.sign_header(0, &hdr_a.hash_v2(chain, rid)).unwrap();
        let sig_b = kp0.sign_header(1, &hdr_b.hash_v2(chain, rid)).unwrap();
        let (_, _, slashed_amt, _) = store
            .submit_equivocation(chain, rid, 1, "col-0", &hdr_a, &sig_a, &hdr_b, &sig_b, 100)
            .unwrap();
        assert_eq!(slashed_amt, 10_000_000);
        assert!(store.rollups[rid].collators[0].slashed);
        assert_eq!(store.rollups[rid].treasury_escrow_cap_micro, 50_000_000);

        // Remaining active collator col-1 advances cleanly with instant finality.
        let ok2 = mk_v2(2, 101, &s1, &s1_alt, "col-1", vec![], &kp1, 0);
        assert!(sbc(&mut store, chain, 101, ok2).unwrap().finalized);
        assert_eq!(store.rollups[rid].finalized_height, 2);
    }

    #[test]
    fn sovereign_governance_outputs_activate_immediately_on_zk_finalization() {
        let (c0, kp0) = mk_collator("col-0", 0x40, 30, 10_000_000);
        let (c1, _kp1) = mk_collator("col-1", 0x41, 31, 10_000_000);
        let (c2, _kp2) = mk_collator("col-2", 0x42, 32, 10_000_000);
        let prog_v1 = hex::encode([0x11u8; 32]);
        let prog_v2 = hex::encode([0x99u8; 32]);
        let gen = hex::encode([0x00u8; 32]);
        let s1 = hex::encode([0x01u8; 32]);
        let da = hex::encode([0x55u8; 32]);

        let mut store = SyndicateRollupStore::default();
        store
            .register_rollup(RegisterRollupInput {
                rollup_id: "sov-rsi".into(),
                slug: "sov".into(),
                share_token_id: "STITCH".into(),
                program_id_hex: prog_v1.clone(),
                genesis_state_root_hex: gen.clone(),
                min_collator_bond_micro: 0,
                treasury_escrow_cap_micro: 100_000_000,
                treasury_pq_addr: "penumbra2_treasury".into(),
                require_funded_vault: false,
                escape_hatch_delay_blocks: 0,
                permissionless_fallback_blocks: 0,
                initial_collators: vec![c0, c1.clone()],
                l1_height: 99,
                genesis_state_words: None,
            })
            .unwrap();

        let ok_gov = sign_input_gov(
            "sov-rsi",
            1,
            100,
            &gen,
            &s1,
            &da,
            &prog_v1,
            "col-0",
            vec![],
            &kp0,
            0,
            true,
            Some(prog_v2.clone()),
            Some(vec![c1, c2]),
        );
        assert!(sb(&mut store, ok_gov).unwrap().finalized);
        assert_eq!(store.rollups["sov-rsi"].program_id_hex, prog_v2);
        let active_ids: Vec<&str> = store.rollups["sov-rsi"]
            .collators
            .iter()
            .filter(|c| c.active)
            .map(|c| c.collator_id.as_str())
            .collect();
        assert_eq!(active_ids, vec!["col-1", "col-2"]);
        let col0_tombstone = store.rollups["sov-rsi"]
            .collators
            .iter()
            .find(|c| c.collator_id == "col-0")
            .expect("dropped collator retained as tombstone");
        assert!(!col0_tombstone.active);
        assert_eq!(col0_tombstone.bond_micro, 0);
        assert!(!col0_tombstone.bond_locked_on_l1);
    }

    #[test]
    fn collator_unbond_works_and_prevents_removing_last_collator() {
        let (mut c0, kp0) = mk_collator("col-0", 0x50, 40, 10_000_000);
        c0.bond_note_hex = Some("deadbeef".into());
        c0.bond_position = Some(42);
        let (c1, _kp1) = mk_collator("col-1", 0x51, 41, 10_000_000);
        let prog = hex::encode([0x11u8; 32]);
        let gen = hex::encode([0x00u8; 32]);
        let s1 = hex::encode([0x01u8; 32]);
        let da = hex::encode([0x22u8; 32]);

        let mut store = SyndicateRollupStore::default();
        store
            .register_rollup(RegisterRollupInput {
                rollup_id: "unbond-test".into(),
                slug: "unbond".into(),
                share_token_id: "UB".into(),
                program_id_hex: prog.clone(),
                genesis_state_root_hex: gen.clone(),
                min_collator_bond_micro: 5_000_000,
                treasury_escrow_cap_micro: 100_000_000,
                treasury_pq_addr: "penumbra2_treasury".into(),
                require_funded_vault: false,
                escape_hatch_delay_blocks: 0,
                permissionless_fallback_blocks: 0,
                initial_collators: vec![c0, c1],
                l1_height: 99,
                genesis_state_words: None,
            })
            .unwrap();
        // Simulate consensus-verified bond lock after registration.
        store.rollups.get_mut("unbond-test").unwrap().collators[0].bond_note_hex = Some("deadbeef".into());
        store.rollups.get_mut("unbond-test").unwrap().collators[0].bond_position = Some(42);

        let b1 = sign_input("unbond-test", 1, 100, &gen, &s1, &da, &prog, "col-0", vec![], &kp0, 0, true);
        assert!(sb(&mut store, b1).unwrap().finalized);

        let refunded = store.unbond_collator("unbond-test", "col-0").unwrap();
        assert_eq!(refunded.bond_position, Some(42));
        assert_eq!(refunded.bond_note_hex.as_deref(), Some("deadbeef"));

        // Cannot unbond the last remaining active collator.
        assert!(matches!(
            store.unbond_collator("unbond-test", "col-1"),
            Err(SyndicateRollupError::Invalid(_))
        ));
    }

    #[test]
    fn empty_share_token_id_rejected_and_rotation_preserves_escrowed_bond() {
        let (c0, kp0) = mk_collator("col-0", 0x60, 50, 10_000_000);
        let (mut c1, _kp1) = mk_collator("col-1", 0x61, 51, 10_000_000);
        c1.bond_note_hex = Some("cafebabe".into());
        c1.bond_position = Some(77);
        c1.bond_tx_hash = Some("0xtx77".into());
        let (c2, _kp2) = mk_collator("col-2", 0x62, 52, 10_000_000);
        let prog = hex::encode([0x11u8; 32]);
        let gen = hex::encode([0x00u8; 32]);
        let s1 = hex::encode([0x01u8; 32]);
        let da = hex::encode([0x22u8; 32]);

        let mut store = SyndicateRollupStore::default();
        let bad = store.register_rollup(RegisterRollupInput {
            rollup_id: "no-voc".into(),
            slug: "no-voc".into(),
            share_token_id: "   ".into(),
            program_id_hex: prog.clone(),
            genesis_state_root_hex: gen.clone(),
            min_collator_bond_micro: 5_000_000,
            treasury_escrow_cap_micro: 100_000_000,
            treasury_pq_addr: "penumbra2_treasury".into(),
            require_funded_vault: false,
            escape_hatch_delay_blocks: 0,
            permissionless_fallback_blocks: 0,
            initial_collators: vec![c0.clone()],
            l1_height: 99,
            genesis_state_words: None,
        });
        assert!(matches!(bad, Err(SyndicateRollupError::Invalid("share_token_id is required"))));

        store
            .register_rollup(RegisterRollupInput {
                rollup_id: "bond-keep".into(),
                slug: "bond-keep".into(),
                share_token_id: "STITCH".into(),
                program_id_hex: prog.clone(),
                genesis_state_root_hex: gen.clone(),
                min_collator_bond_micro: 0,
                treasury_escrow_cap_micro: 100_000_000,
                treasury_pq_addr: "penumbra2_treasury".into(),
                require_funded_vault: false,
                escape_hatch_delay_blocks: 0,
                permissionless_fallback_blocks: 0,
                initial_collators: vec![c0, c1.clone()],
                l1_height: 99,
                genesis_state_words: None,
            })
            .unwrap();
        // Simulate consensus-verified bond metadata on col-1 before governance rotation.
        {
            let col1 = &mut store.rollups.get_mut("bond-keep").unwrap().collators[1];
            col1.bond_note_hex = Some("cafebabe".into());
            col1.bond_position = Some(77);
            col1.bond_tx_hash = Some("0xtx77".into());
            col1.bond_locked_on_l1 = true;
        }

        let mut c1_next = c1;
        c1_next.bond_note_hex = None;
        c1_next.bond_position = None;
        c1_next.bond_tx_hash = None;

        let blk = sign_input_gov(
            "bond-keep",
            1,
            100,
            &gen,
            &s1,
            &da,
            &prog,
            "col-0",
            vec![],
            &kp0,
            0,
            true,
            None,
            Some(vec![c1_next, c2]),
        );
        assert!(sb(&mut store, blk).unwrap().finalized);

        let kept = store.rollups["bond-keep"]
            .collators
            .iter()
            .find(|c| c.collator_id == "col-1")
            .unwrap();
        assert_eq!(kept.bond_note_hex.as_deref(), Some("cafebabe"));
        assert_eq!(kept.bond_position, Some(77));
        assert_eq!(kept.bond_tx_hash.as_deref(), Some("0xtx77"));
    }

    #[test]
    fn zk_only_rejects_unproved_and_finalizes_verified_instantly() {
        let (c0, kp0) = mk_collator("col-0", 0x70, 70, 10_000_000);
        let prog = hex::encode([0xAAu8; 32]);
        let gen = hex::encode([0x00u8; 32]);
        let s1 = hex::encode([0x01u8; 32]);
        let da = hex::encode([0xDDu8; 32]);

        let mut store = SyndicateRollupStore::default();
        store
            .register_rollup(RegisterRollupInput {
                rollup_id: "zk-only".into(),
                slug: "zk-only".into(),
                share_token_id: "ZK".into(),
                program_id_hex: prog.clone(),
                genesis_state_root_hex: gen.clone(),
                min_collator_bond_micro: 5_000_000,
                treasury_escrow_cap_micro: 100_000_000,
                treasury_pq_addr: "penumbra2_treasury".into(),
                require_funded_vault: false,
                escape_hatch_delay_blocks: 0,
                permissionless_fallback_blocks: 0,
                initial_collators: vec![c0],
                l1_height: 99,
                genesis_state_words: None,
            })
            .unwrap();

        let unproved = sign_input("zk-only", 1, 100, &gen, &s1, &da, &prog, "col-0", vec![], &kp0, 0, false);
        assert!(matches!(
            sb(&mut store, unproved),
            Err(SyndicateRollupError::Invalid("rollup requires a verified Ligerito-VM ZK proof for every block"))
        ));

        let proved = sign_input("zk-only", 1, 100, &gen, &s1, &da, &prog, "col-0", vec![], &kp0, 0, true);
        let hdr = sb(&mut store, proved).unwrap();
        assert!(hdr.finalized);
        assert!(hdr.zk_proof_verified);
        assert_eq!(store.rollups["zk-only"].finalized_height, 1);
    }

    #[test]
    fn inbox_deposit_funded_vault_escape_hatch_and_envelope_roundtrip() {
        let (c0, kp0) = mk_collator("col-0", 0x80, 80, 10_000_000);
        let prog = hex::encode([0xAAu8; 32]);
        let gen = hex::encode([0x00u8; 32]);
        let s1 = hex::encode([0x01u8; 32]);
        let da = hex::encode([0xDDu8; 32]);

        let vault1 = rollup_vault_address("penumbra2-testnet", "vault-rollup");
        let vault2 = rollup_vault_address("penumbra2-testnet", "other-rollup");
        assert_ne!(vault1, vault2);

        let mut store = SyndicateRollupStore::default();
        store
            .register_rollup(RegisterRollupInput {
                rollup_id: "vault-rollup".into(),
                slug: "vault".into(),
                share_token_id: "VLT".into(),
                program_id_hex: prog.clone(),
                genesis_state_root_hex: gen.clone(),
                min_collator_bond_micro: 5_000_000,
                treasury_escrow_cap_micro: 0,
                treasury_pq_addr: vault1.to_penumbra2_string(),
                require_funded_vault: true,
                escape_hatch_delay_blocks: 10,
                permissionless_fallback_blocks: 0,
                initial_collators: vec![c0],
                l1_height: 99,
                genesis_state_words: None,
            })
            .unwrap();

        let e1 = store
            .deposit_inbox(
                "vault-rollup",
                "penumbra2_alice".into(),
                "USDC".into(),
                5_000,
                "dep-1".into(),
                "tx1".into(),
                100,
            )
            .unwrap();
        let e2 = store
            .deposit_inbox(
                "vault-rollup",
                "penumbra2_bob".into(),
                "USDC".into(),
                3_000,
                "dep-2".into(),
                "tx2".into(),
                101,
            )
            .unwrap();
        assert_eq!(e1.seq, 1);
        assert_eq!(e2.seq, 2);
        assert_eq!(store.rollups["vault-rollup"].vault_balances_micro["USDC"], 8_000);
        assert_eq!(store.rollups["vault-rollup"].treasury_escrow_cap_micro, 8_000);

        // Cannot consume past next_inbox_seq (2).
        let hh_bad = compute_rollup_header_hash("vault-rollup", 1, 102, &gen, &s1, &da, &prog, "col-0", &[], None, None, 3);
        let bad_seq = SubmitRollupBlockInput {
            rollup_id: "vault-rollup".into(),
            rollup_height: 1,
            l1_height: 102,
            prev_state_root_hex: gen.clone(),
            new_state_root_hex: s1.clone(),
            da_blob_hash_hex: da.clone(),
            program_id_hex: prog.clone(),
            collator_id: "col-0".into(),
            settlement_deltas: vec![],
            sig: kp0.sign_header(0, &hh_bad).unwrap(),
            zk_proof_verified: true,
            zk_proof_mode: Some("test".into()),
            zk_proof_bytes: Some(10),
            next_program_id_hex: None,
            next_collators: None,
            consumed_inbox_seq: 3,
            permissionless_fallback: false,
        };
        assert!(matches!(sb(&mut store, bad_seq), Err(SyndicateRollupError::BadInboxSeq { .. })));

        // Cannot disburse more than vault balance (9000 > 8000).
        let over_deltas = vec![SettlementDelta {
            recipient_pq_addr: "penumbra2_alice".into(),
            denom: "USDC".into(),
            amount_micro: 9_000,
            memo: "drain".into(),
            recipient_ek_hex: None,
        }];
        let hh_over = compute_rollup_header_hash("vault-rollup", 1, 102, &gen, &s1, &da, &prog, "col-0", &over_deltas, None, None, 1);
        let over_blk = SubmitRollupBlockInput {
            rollup_id: "vault-rollup".into(),
            rollup_height: 1,
            l1_height: 102,
            prev_state_root_hex: gen.clone(),
            new_state_root_hex: s1.clone(),
            da_blob_hash_hex: da.clone(),
            program_id_hex: prog.clone(),
            collator_id: "col-0".into(),
            settlement_deltas: over_deltas,
            sig: kp0.sign_header(0, &hh_over).unwrap(),
            zk_proof_verified: true,
            zk_proof_mode: Some("test".into()),
            zk_proof_bytes: Some(10),
            next_program_id_hex: None,
            next_collators: None,
            consumed_inbox_seq: 1,
            permissionless_fallback: false,
        };
        assert!(matches!(sb(&mut store, over_blk), Err(SyndicateRollupError::VaultBalanceInsufficient { .. })));

        // Cannot spend unconsumed deposit (seq 2 = 3000) before consuming it!
        let steal_unconsumed = vec![SettlementDelta {
            recipient_pq_addr: "penumbra2_alice".into(),
            denom: "USDC".into(),
            amount_micro: 6_000,
            memo: "steal-pending".into(),
            recipient_ek_hex: None,
        }];
        let hh_steal = compute_rollup_header_hash("vault-rollup", 1, 102, &gen, &s1, &da, &prog, "col-0", &steal_unconsumed, None, None, 1);
        let steal_blk = SubmitRollupBlockInput {
            rollup_id: "vault-rollup".into(),
            rollup_height: 1,
            l1_height: 102,
            prev_state_root_hex: gen.clone(),
            new_state_root_hex: s1.clone(),
            da_blob_hash_hex: da.clone(),
            program_id_hex: prog.clone(),
            collator_id: "col-0".into(),
            settlement_deltas: steal_unconsumed,
            sig: kp0.sign_header(0, &hh_steal).unwrap(),
            zk_proof_verified: true,
            zk_proof_mode: Some("test".into()),
            zk_proof_bytes: Some(10),
            next_program_id_hex: None,
            next_collators: None,
            consumed_inbox_seq: 1,
            permissionless_fallback: false,
        };
        assert!(matches!(sb(&mut store, steal_blk), Err(SyndicateRollupError::VaultBalanceInsufficient { .. })));

        // Valid block consumes seq 1 with 2000 USDC payout.
        let ok_deltas = vec![SettlementDelta {
            recipient_pq_addr: "penumbra2_alice".into(),
            denom: "USDC".into(),
            amount_micro: 2_000,
            memo: "ok".into(),
            recipient_ek_hex: None,
        }];
        let hh_ok = compute_rollup_header_hash("vault-rollup", 1, 102, &gen, &s1, &da, &prog, "col-0", &ok_deltas, None, None, 1);
        let ok_blk = SubmitRollupBlockInput {
            rollup_id: "vault-rollup".into(),
            rollup_height: 1,
            l1_height: 102,
            prev_state_root_hex: gen,
            new_state_root_hex: s1,
            da_blob_hash_hex: da.clone(),
            program_id_hex: prog.clone(),
            collator_id: "col-0".into(),
            settlement_deltas: ok_deltas,
            sig: kp0.sign_header(0, &hh_ok).unwrap(),
            zk_proof_verified: true,
            zk_proof_mode: Some("test".into()),
            zk_proof_bytes: Some(10),
            next_program_id_hex: None,
            next_collators: None,
            consumed_inbox_seq: 1,
            permissionless_fallback: false,
        };
        let hdr = sb(&mut store, ok_blk.clone()).unwrap();
        assert!(hdr.finalized);
        assert_eq!(store.rollups["vault-rollup"].consumed_inbox_seq, 1);
        assert_eq!(store.rollups["vault-rollup"].settled_vault_balances_micro["USDC"], 3_000);
        assert_eq!(store.rollups["vault-rollup"].pending_inbox_escrow_micro["USDC"], 3_000);

        // Consumed seq 1 cannot be force-exited.
        assert!(matches!(
            store.validate_force_exit("vault-rollup", 1, 200),
            Err(SyndicateRollupError::InboxAlreadyConsumed { .. })
        ));
        // Unconsumed seq 2 cannot exit before maturity (101 + 10 = 111).
        assert!(matches!(
            store.validate_force_exit("vault-rollup", 2, 110),
            Err(SyndicateRollupError::EscapeHatchNotMature { .. })
        ));
        // At L1 height 111, seq 2 force-exits cleanly leaving 3000 settled intact.
        let exited = store.commit_force_exit("vault-rollup", 2, 111).unwrap();
        assert!(exited.force_exited);
        assert_eq!(store.rollups["vault-rollup"].vault_balances_micro["USDC"], 3_000);
        assert!(store.rollups["vault-rollup"].pending_inbox_escrow_micro.is_empty());
        // Double exit rejected.
        assert!(matches!(
            store.commit_force_exit("vault-rollup", 2, 112),
            Err(SyndicateRollupError::InboxAlreadyForceExited(2))
        ));

        // Record DA batch and verify commitment is non-zero.
        store.record_da_batch("vault-rollup", 1, vec![7, 8, 9], Some("abcd".into()));
        assert_eq!(store.rollups["vault-rollup"].da_batches[&1], vec![7, 8, 9]);
        assert_eq!(store.rollups["vault-rollup"].finalized_blocks[0].zoda_root_hex.as_deref(), Some("abcd"));
        assert_ne!(store.commitment(), [0u8; 32]);

        // Envelope encode/decode roundtrip.
        let tx = RollupConsensusTx::SubmitBlock {
            input: ok_blk,
            zk_proof_bytes: Some(vec![1, 2, 3, 4]),
        };
        let enc = encode_rollup_consensus_tx(&tx).unwrap();
        assert!(enc.starts_with(&ROLLUP_CONSENSUS_TX_MAGIC));
        assert!(decode_rollup_consensus_tx(b"NOTP2RL").is_none());
        match decode_rollup_consensus_tx(&enc).unwrap().unwrap() {
            RollupConsensusTx::SubmitBlock { zk_proof_bytes, .. } => {
                assert_eq!(zk_proof_bytes, Some(vec![1, 2, 3, 4]));
            }
            _ => panic!("wrong decoded variant"),
        }
    }

    #[test]
    fn permissionless_zk_fallback_respects_delay_blocks_gov_and_advances_state() {
        let (c0, _kp0) = mk_collator("col-0", 0x90, 90, 10_000_000);
        let prog = hex::encode([0xAAu8; 32]);
        let gen = hex::encode([0x00u8; 32]);
        let s1 = hex::encode([0x01u8; 32]);
        let da = hex::encode([0xDDu8; 32]);

        let mut store = SyndicateRollupStore::default();
        store
            .register_rollup(RegisterRollupInput {
                rollup_id: "jam-zk".into(),
                slug: "jam".into(),
                share_token_id: "JAM".into(),
                program_id_hex: prog.clone(),
                genesis_state_root_hex: gen.clone(),
                min_collator_bond_micro: 5_000_000,
                treasury_escrow_cap_micro: 100_000_000,
                treasury_pq_addr: "penumbra2_treasury".into(),
                require_funded_vault: false,
                escape_hatch_delay_blocks: 10,
                permissionless_fallback_blocks: 4,
                initial_collators: vec![c0],
                l1_height: 100,
                genesis_state_words: None,
            })
            .unwrap();

        let mk_fb = |l1_h: u64, zk: bool, next_prog: Option<String>| SubmitRollupBlockInput {
            rollup_id: "jam-zk".into(),
            rollup_height: 1,
            l1_height: l1_h,
            prev_state_root_hex: gen.clone(),
            new_state_root_hex: s1.clone(),
            da_blob_hash_hex: da.clone(),
            program_id_hex: prog.clone(),
            collator_id: "permissionless:bystander".into(),
            settlement_deltas: vec![],
            sig: CollatorBlockSig::default(),
            zk_proof_verified: zk,
            zk_proof_mode: zk.then(|| "ligerito-rv32i-hvzk".into()),
            zk_proof_bytes: zk.then_some(250_000),
            next_program_id_hex: next_prog,
            next_collators: None,
            consumed_inbox_seq: 0,
            permissionless_fallback: true,
        };

        // 1. Before delay (103 < 100 + 4) -> rejected.
        assert!(matches!(
            sb(&mut store, mk_fb(103, true, None)),
            Err(SyndicateRollupError::PermissionlessFallbackNotOpen { opens_at: 104, current_l1_height: 103 })
        ));
        // 2. Without verified ZK proof -> rejected.
        assert!(matches!(
            sb(&mut store, mk_fb(104, false, None)),
            Err(SyndicateRollupError::Invalid(_))
        ));
        // 3. Attempting governance upgrade in fallback -> rejected.
        assert!(matches!(
            sb(&mut store, mk_fb(104, true, Some(hex::encode([0x77u8; 32])))),
            Err(SyndicateRollupError::Invalid(_))
        ));
        // 4. Valid ZK fallback at L1 height 104 advances state permissionlessly!
        let hdr = sb(&mut store, mk_fb(104, true, None)).unwrap();
        assert!(hdr.finalized);
        assert!(hdr.permissionless_fallback);
        assert_eq!(store.rollups["jam-zk"].finalized_height, 1);
        assert_eq!(store.rollups["jam-zk"].last_l1_height, 104);
        assert_eq!(store.rollups["jam-zk"].collators[0].blocks_authored, 0);
    }

    #[test]
    fn header_hash_v2_prevents_nul_collision_and_wots_slot_reuse_and_delayed_unbond() {
        let d_a = vec![SettlementDelta {
            recipient_pq_addr: "penumbra2_r".into(),
            denom: "USDC".into(),
            amount_micro: 1_000_000,
            memo: "pay!".into(),
            recipient_ek_hex: None,
        }];
        let d_b = vec![SettlementDelta {
            recipient_pq_addr: "penumbra2_r".into(),
            denom: "USDC\0\x40\x42\x0f".into(),
            amount_micro: 0x21796170_00000000,
            memo: String::new(),
            recipient_ek_hex: None,
        }];
        let prog = hex::encode([0xAAu8; 32]);
        let gen = hex::encode([0x00u8; 32]);
        let s1 = hex::encode([0x01u8; 32]);
        let s2 = hex::encode([0x02u8; 32]);
        let da = hex::encode([0xDDu8; 32]);
        assert_ne!(
            compute_rollup_header_hash_v2("c1", "r", 1, 10, &gen, &s1, &da, &prog, "col-0", &d_a, None, None, 0),
            compute_rollup_header_hash_v2("c1", "r", 1, 10, &gen, &s1, &da, &prog, "col-0", &d_b, None, None, 0),
        );

        let chain = "penumbra-2-test";
        let rid = "hardened-r";
        let kp0 = CollatorWotsKeypair::derive_for_rollup(&[0x31u8; 32], chain, rid, 1, 0);
        let kp1 = CollatorWotsKeypair::derive_for_rollup(&[0x32u8; 32], chain, rid, 2, 0);
        let mk = |id: &str, eid: u32, root: String| CollatorEntry {
            collator_id: id.into(),
            entity_id: eid,
            wots_epoch: 0,
            wots_root_hex: root,
            pq_payout_addr: format!("penumbra2_{id}"),
            bond_micro: 100,
            active: true,
            slashed: false,
            blocks_authored: 0,
            bond_note_hex: None,
            bond_position: None,
            bond_tx_hash: None,
            bond_locked_on_l1: true,
            used_wots_slots: [0u64; 4],
        };
        let mut store = SyndicateRollupStore::default();
        store
            .register_rollup(RegisterRollupInput {
                rollup_id: rid.into(),
                slug: rid.into(),
                share_token_id: "HRD".into(),
                program_id_hex: prog.clone(),
                genesis_state_root_hex: gen.clone(),
                min_collator_bond_micro: 100,
                treasury_escrow_cap_micro: 0,
                treasury_pq_addr: "penumbra2_treasury".into(),
                require_funded_vault: true,
                escape_hatch_delay_blocks: 10,
                permissionless_fallback_blocks: 4,
                initial_collators: vec![mk("col-0", 1, kp0.root_hex()), mk("col-1", 2, kp1.root_hex())],
                l1_height: 100,
                genesis_state_words: None,
            })
            .unwrap();
        // expected_collators must never panic on u64::MAX.
        assert!(store.rollups[rid].expected_collators(u64::MAX).0.is_some());

        // Block 1 signed with slot 0 succeeds.
        let hh1 = compute_rollup_header_hash_v2(chain, rid, 1, 100, &gen, &s1, &da, &prog, "col-0", &[], None, None, 0);
        let b1 = SubmitRollupBlockInput {
            rollup_id: rid.into(),
            rollup_height: 1,
            l1_height: 100,
            prev_state_root_hex: gen,
            new_state_root_hex: s1.clone(),
            da_blob_hash_hex: da.clone(),
            program_id_hex: prog.clone(),
            collator_id: "col-0".into(),
            settlement_deltas: vec![],
            sig: kp0.sign_header(0, &hh1).unwrap(),
            zk_proof_verified: true,
            zk_proof_mode: Some("test".into()),
            zk_proof_bytes: Some(10),
            next_program_id_hex: None,
            next_collators: None,
            consumed_inbox_seq: 0,
            permissionless_fallback: false,
        };
        assert!(sbc(&mut store, chain, 100, b1).unwrap().finalized);

        // Reusing slot 0 on block 2 MUST be rejected.
        let hh2 = compute_rollup_header_hash_v2(chain, rid, 2, 102, &s1, &s2, &da, &prog, "col-0", &[], None, None, 0);
        let b2_reuse = SubmitRollupBlockInput {
            rollup_id: rid.into(),
            rollup_height: 2,
            l1_height: 102,
            prev_state_root_hex: s1,
            new_state_root_hex: s2,
            da_blob_hash_hex: da.clone(),
            program_id_hex: prog.clone(),
            collator_id: "col-0".into(),
            settlement_deltas: vec![],
            sig: kp0.sign_header(0, &hh2).unwrap(),
            zk_proof_verified: true,
            zk_proof_mode: Some("test".into()),
            zk_proof_bytes: Some(10),
            next_program_id_hex: None,
            next_collators: None,
            consumed_inbox_seq: 0,
            permissionless_fallback: false,
        };
        assert!(matches!(
            sbc(&mut store, chain, 102, b2_reuse),
            Err(SyndicateRollupError::WotsSlotReused { .. })
        ));

        // Request delayed unbond with valid WOTS+C auth sig.
        let auth = compute_unbond_auth_hash(chain, rid, "col-0", 0);
        let bad_sig = kp1.sign_header(5, &auth).unwrap();
        assert!(matches!(
            store.request_unbond(chain, rid, "col-0", &bad_sig, 102),
            Err(SyndicateRollupError::InvalidSignature)
        ));
        let ok_sig = kp0.sign_header(5, &auth).unwrap();
        let pend = store.request_unbond(chain, rid, "col-0", &ok_sig, 102).unwrap();
        assert_eq!(pend.ready_l1_height, 112);
        assert!(matches!(
            store.claim_unbond(rid, "col-0", 111),
            Err(SyndicateRollupError::UnbondNotReady { .. })
        ));

        // Two headers at different heights MUST NOT slash an honest collator.
        let hdr_h1 = RollupSignedHeaderPreimage {
            rollup_height: 1,
            l1_height: 101,
            prev_state_root_hex: hex::encode([0x01u8; 32]),
            new_state_root_hex: hex::encode([0x02u8; 32]),
            da_blob_hash_hex: da.clone(),
            program_id_hex: prog.clone(),
            collator_id: "col-0".into(),
            settlement_deltas: vec![],
            next_program_id_hex: None,
            next_collators: None,
            consumed_inbox_seq: 0,
        };
        let mut hdr_h2 = hdr_h1.clone();
        hdr_h2.rollup_height = 2;
        let sa_h1 = kp0.sign_header(6, &hdr_h1.hash_v2(chain, rid)).unwrap();
        let sb_h2 = kp0.sign_header(7, &hdr_h2.hash_v2(chain, rid)).unwrap();
        assert!(store
            .submit_equivocation(chain, rid, 1, "col-0", &hdr_h1, &sa_h1, &hdr_h2, &sb_h2, 105)
            .is_err());

        // Standalone same-height equivocation evidence cancels pending unbond and slashes col-0!
        let mut hdr_b = hdr_h1.clone();
        hdr_b.new_state_root_hex = hex::encode([0x03u8; 32]);
        let sb_h1 = kp0.sign_header(8, &hdr_b.hash_v2(chain, rid)).unwrap();
        let (_, _, slashed, _) = store
            .submit_equivocation(chain, rid, 1, "col-0", &hdr_h1, &sa_h1, &hdr_b, &sb_h1, 105)
            .unwrap();
        assert_eq!(slashed, 100);
        assert!(store.rollups[rid].pending_unbonds.is_empty());
        assert!(store.rollups[rid].collators[0].slashed);

        // Postcard round-trip test for RollupConsensusTx (ensures no positional field shift).
        let rtx = RollupConsensusTx::SubmitEquivocation {
            rollup_id: rid.to_string(),
            rollup_height: 1,
            collator_id: "col-0".into(),
            header_a: hdr_h1.clone(),
            sig_a: sa_h1.clone(),
            header_b: hdr_b.clone(),
            sig_b: sb_h1.clone(),
        };
        let wire = encode_rollup_consensus_tx(&rtx).unwrap();
        assert!(matches!(
            decode_rollup_consensus_tx(&wire),
            Some(Ok(RollupConsensusTx::SubmitEquivocation { .. }))
        ));

        // Verify AddCollator preserves bond_locked_on_l1 and used_wots_slots through postcard!
        let col_test = CollatorEntry {
            collator_id: "col-x".into(),
            entity_id: 9,
            wots_epoch: 2,
            wots_root_hex: hex::encode([0x44u8; 32]),
            pq_payout_addr: "penumbra21x".into(),
            bond_micro: 555,
            active: true,
            slashed: false,
            blocks_authored: 3,
            bond_note_hex: None,
            bond_position: Some(42),
            bond_tx_hash: Some("0xdead".into()),
            bond_locked_on_l1: true,
            used_wots_slots: [0b1011, 0, 0, 0],
        };
        let add_wire = encode_rollup_consensus_tx(&RollupConsensusTx::AddCollator {
            rollup_id: rid.to_string(),
            collator: col_test.clone(),
            bond_pq_tx_bytes: None,
            bond_note_bytes: None,
            bond_output_index: 0,
        })
        .unwrap();
        match decode_rollup_consensus_tx(&add_wire).unwrap().unwrap() {
            RollupConsensusTx::AddCollator { collator, .. } => {
                assert_eq!(collator.bond_position, Some(42));
                assert_eq!(collator.bond_tx_hash.as_deref(), Some("0xdead"));
                assert!(collator.bond_locked_on_l1);
                assert_eq!(collator.used_wots_slots, [0b1011, 0, 0, 0]);
            }
            _ => panic!("expected AddCollator"),
        }

        // Rotated-out collator in pending_unbonds (dropped from rec.collators) CAN still be slashed.
        let kp_rot = CollatorWotsKeypair::derive_for_rollup(&[0x77u8; 32], chain, rid, 77, 0);
        store.rollups.get_mut(rid).unwrap().pending_unbonds.push(PendingCollatorUnbond {
            collator_id: "col-rot".into(),
            entity_id: 77,
            wots_epoch: 0,
            wots_root_hex: kp_rot.root_hex(),
            pq_payout_addr: "penumbra21rot".into(),
            bond_micro: 777,
            bond_locked_on_l1: true,
            ready_l1_height: 200,
        });
        let mut r_a = hdr_h1.clone();
        r_a.collator_id = "col-rot".into();
        let mut r_b = hdr_b.clone();
        r_b.collator_id = "col-rot".into();
        let rs_a = kp_rot.sign_header(0, &r_a.hash_v2(chain, rid)).unwrap();
        let rs_b = kp_rot.sign_header(1, &r_b.hash_v2(chain, rid)).unwrap();
        let (_, _, slashed_rot, locked_rot) = store
            .submit_equivocation(chain, rid, 1, "col-rot", &r_a, &rs_a, &r_b, &rs_b, 150)
            .unwrap();
        assert_eq!(slashed_rot, 777);
        assert!(locked_rot);
    }

    #[test]
    fn v1_postcard_compat_decodes_pending_unbond_without_wots_fields() {
        #[derive(Serialize)]
        struct PendingCollatorUnbondV1 {
            collator_id: String,
            pq_payout_addr: String,
            bond_micro: u64,
            bond_locked_on_l1: bool,
            ready_l1_height: u64,
        }
        #[derive(Serialize)]
        struct SyndicateRollupRecordV1 {
            rollup_id: String,
            slug: String,
            share_token_id: String,
            program_id_hex: String,
            genesis_state_root_hex: String,
            state_root_hex: String,
            finalized_state_root_hex: String,
            rollup_height: u64,
            finalized_height: u64,
            last_l1_height: u64,
            min_collator_bond_micro: u64,
            treasury_escrow_cap_micro: u64,
            treasury_disbursed_micro: u64,
            treasury_pq_addr: String,
            require_funded_vault: bool,
            escape_hatch_delay_blocks: u64,
            permissionless_fallback_blocks: u64,
            next_inbox_seq: u64,
            consumed_inbox_seq: u64,
            inbox: Vec<RollupInboxEntry>,
            vault_balances_micro: BTreeMap<String, u64>,
            pending_inbox_escrow_micro: BTreeMap<String, u128>,
            settled_vault_balances_micro: BTreeMap<String, u128>,
            da_batches: BTreeMap<u64, Vec<u32>>,
            latest_state_words: Option<Vec<u32>>,
            collators: Vec<CollatorEntry>,
            pending_unbonds: Vec<PendingCollatorUnbondV1>,
            slashed_collators: BTreeMap<String, String>,
            finalized_blocks: Vec<RollupBlockHeader>,
            equivocation_slashes: Vec<EquivocationSlashRecord>,
            authored_headers_by_height: BTreeMap<String, String>,
        }
        #[derive(Serialize)]
        struct SyndicateRollupStoreV1 {
            rollups: BTreeMap<String, SyndicateRollupRecordV1>,
        }
        let mut rollups = BTreeMap::new();
        rollups.insert(
            "legacy".to_string(),
            SyndicateRollupRecordV1 {
                rollup_id: "legacy".into(),
                slug: "legacy".into(),
                share_token_id: "LEG".into(),
                program_id_hex: hex::encode([0x11u8; 32]),
                genesis_state_root_hex: hex::encode([0x00u8; 32]),
                state_root_hex: hex::encode([0x00u8; 32]),
                finalized_state_root_hex: hex::encode([0x00u8; 32]),
                rollup_height: 0,
                finalized_height: 0,
                last_l1_height: 10,
                min_collator_bond_micro: 100,
                treasury_escrow_cap_micro: 0,
                treasury_disbursed_micro: 0,
                treasury_pq_addr: String::new(),
                require_funded_vault: true,
                escape_hatch_delay_blocks: 10,
                permissionless_fallback_blocks: 10,
                next_inbox_seq: 0,
                consumed_inbox_seq: 0,
                inbox: vec![],
                vault_balances_micro: BTreeMap::new(),
                pending_inbox_escrow_micro: BTreeMap::new(),
                settled_vault_balances_micro: BTreeMap::new(),
                da_batches: BTreeMap::new(),
                latest_state_words: None,
                collators: vec![],
                pending_unbonds: vec![PendingCollatorUnbondV1 {
                    collator_id: "col-old".into(),
                    pq_payout_addr: "penumbra2_old".into(),
                    bond_micro: 555,
                    bond_locked_on_l1: true,
                    ready_l1_height: 99,
                }],
                slashed_collators: BTreeMap::new(),
                finalized_blocks: vec![],
                equivocation_slashes: vec![],
                authored_headers_by_height: BTreeMap::new(),
            },
        );
        let raw = postcard::to_allocvec(&SyndicateRollupStoreV1 { rollups }).unwrap();
        let decoded = SyndicateRollupStore::from_postcard_compat(&raw).expect("v1 compat decode");
        let u = &decoded.rollups["legacy"].pending_unbonds[0];
        assert_eq!(u.collator_id, "col-old");
        assert_eq!(u.pq_payout_addr, "penumbra2_old");
        assert_eq!(u.bond_micro, 555);
        assert!(u.bond_locked_on_l1);
        assert_eq!(u.ready_l1_height, 99);
        assert!(decoded.rollups["legacy"].bond_denom.is_none());
    }

    #[test]
    fn submit_block_vault_insufficient_is_side_effect_free_when_unfunded_mode() {
        let (c0, kp0) = mk_collator("col-0", 0x61, 51, 1000);
        let prog = hex::encode([0x22u8; 32]);
        let gen = hex::encode([0x00u8; 32]);
        let s1 = hex::encode([0x01u8; 32]);
        let da = hex::encode([0x33u8; 32]);
        let mut store = SyndicateRollupStore::default();
        store
            .register_rollup(RegisterRollupInput {
                rollup_id: "unfunded".into(),
                slug: "unfunded".into(),
                share_token_id: "TST".into(),
                program_id_hex: prog.clone(),
                genesis_state_root_hex: gen.clone(),
                min_collator_bond_micro: 100,
                treasury_escrow_cap_micro: 1_000_000,
                treasury_pq_addr: String::new(),
                require_funded_vault: false,
                escape_hatch_delay_blocks: 10,
                permissionless_fallback_blocks: 10,
                initial_collators: vec![c0],
                l1_height: 10,
                genesis_state_words: None,
            })
            .unwrap();
        store
            .deposit_inbox("unfunded", "penumbra2_a".into(), "USDC".into(), 5_000, "m".into(), "tx1".into(), 11)
            .unwrap();
        let before_pending = store.rollups["unfunded"].pending_inbox_escrow_micro.clone();
        let before_settled = store.rollups["unfunded"].settled_vault_balances_micro.clone();
        let deltas = vec![SettlementDelta {
            recipient_pq_addr: "penumbra2_b".into(),
            denom: "USDC".into(),
            amount_micro: 9_000,
            memo: "too-much".into(),
            recipient_ek_hex: None,
        }];
        let hh = compute_rollup_header_hash("unfunded", 1, 12, &gen, &s1, &da, &prog, "col-0", &deltas, None, None, 1);
        let bad = SubmitRollupBlockInput {
            rollup_id: "unfunded".into(),
            rollup_height: 1,
            l1_height: 12,
            prev_state_root_hex: gen,
            new_state_root_hex: s1,
            da_blob_hash_hex: da,
            program_id_hex: prog,
            collator_id: "col-0".into(),
            settlement_deltas: deltas,
            sig: kp0.sign_header(0, &hh).unwrap(),
            zk_proof_verified: true,
            zk_proof_mode: Some("ligerito-rv32i-hvzk".into()),
            zk_proof_bytes: Some(250_000),
            next_program_id_hex: None,
            next_collators: None,
            consumed_inbox_seq: 1,
            permissionless_fallback: false,
        };
        let res = sbc(&mut store, "", 12, bad);
        assert!(matches!(res, Err(SyndicateRollupError::VaultBalanceInsufficient { .. })));
        assert_eq!(store.rollups["unfunded"].pending_inbox_escrow_micro, before_pending);
        assert_eq!(store.rollups["unfunded"].settled_vault_balances_micro, before_settled);
    }

    #[test]
    fn governance_rotation_rejects_unbonding_collator_and_v2_postcard_compat_decodes() {
        let chain = "test-chain";
        let kp0 = CollatorWotsKeypair::derive_for_rollup(&[0x62; 32], chain, "rot", 52, 0);
        let kp1 = CollatorWotsKeypair::derive_for_rollup(&[0x63; 32], chain, "rot", 53, 0);
        let (mut c0, _) = mk_collator("col-0", 0x62, 52, 1_000);
        c0.wots_root_hex = kp0.root_hex();
        c0.bond_locked_on_l1 = true;
        let (mut c1, _) = mk_collator("col-1", 0x63, 53, 1_000);
        c1.wots_root_hex = kp1.root_hex();
        c1.bond_locked_on_l1 = true;
        let gen = hex::encode([0x01; 32]);
        let prog = hex::encode([0x02; 32]);
        let mut store = SyndicateRollupStore::default();
        store
            .register_rollup(RegisterRollupInput {
                rollup_id: "rot".into(),
                slug: "rot".into(),
                share_token_id: "ROT".into(),
                program_id_hex: prog.clone(),
                genesis_state_root_hex: gen.clone(),
                min_collator_bond_micro: 100,
                treasury_escrow_cap_micro: 1_000_000,
                treasury_pq_addr: String::new(),
                require_funded_vault: false,
                escape_hatch_delay_blocks: 10,
                permissionless_fallback_blocks: 10,
                initial_collators: vec![c0.clone(), c1],
                l1_height: 10,
                genesis_state_words: None,
            })
            .unwrap();

        // Intermediate V2 schema (8-field PendingCollatorUnbond, no bond_denom/bond_asset_id_hex).
        #[derive(Serialize)]
        struct RecordV2<'a> {
            rollup_id: &'a str,
            slug: &'a str,
            share_token_id: &'a str,
            program_id_hex: &'a str,
            genesis_state_root_hex: &'a str,
            state_root_hex: &'a str,
            finalized_state_root_hex: &'a str,
            rollup_height: u64,
            finalized_height: u64,
            last_l1_height: u64,
            min_collator_bond_micro: u64,
            treasury_escrow_cap_micro: u64,
            treasury_disbursed_micro: u64,
            treasury_pq_addr: &'a str,
            require_funded_vault: bool,
            escape_hatch_delay_blocks: u64,
            permissionless_fallback_blocks: u64,
            next_inbox_seq: u64,
            consumed_inbox_seq: u64,
            inbox: &'a [RollupInboxEntry],
            vault_balances_micro: &'a BTreeMap<String, u64>,
            pending_inbox_escrow_micro: &'a BTreeMap<String, u128>,
            settled_vault_balances_micro: &'a BTreeMap<String, u128>,
            da_batches: &'a BTreeMap<u64, Vec<u32>>,
            latest_state_words: &'a Option<Vec<u32>>,
            collators: &'a [CollatorEntry],
            pending_unbonds: &'a [PendingCollatorUnbond],
            slashed_collators: &'a BTreeMap<String, String>,
            finalized_blocks: &'a [RollupBlockHeader],
            equivocation_slashes: &'a [EquivocationSlashRecord],
            authored_headers_by_height: &'a BTreeMap<String, String>,
        }
        #[derive(Serialize)]
        struct StoreV2<'a> {
            rollups: BTreeMap<String, RecordV2<'a>>,
        }
        let rec = &store.rollups["rot"];
        let mut m = BTreeMap::new();
        m.insert(
            "rot".to_string(),
            RecordV2 {
                rollup_id: &rec.rollup_id,
                slug: &rec.slug,
                share_token_id: &rec.share_token_id,
                program_id_hex: &rec.program_id_hex,
                genesis_state_root_hex: &rec.genesis_state_root_hex,
                state_root_hex: &rec.state_root_hex,
                finalized_state_root_hex: &rec.finalized_state_root_hex,
                rollup_height: rec.rollup_height,
                finalized_height: rec.finalized_height,
                last_l1_height: rec.last_l1_height,
                min_collator_bond_micro: rec.min_collator_bond_micro,
                treasury_escrow_cap_micro: rec.treasury_escrow_cap_micro,
                treasury_disbursed_micro: rec.treasury_disbursed_micro,
                treasury_pq_addr: &rec.treasury_pq_addr,
                require_funded_vault: rec.require_funded_vault,
                escape_hatch_delay_blocks: rec.escape_hatch_delay_blocks,
                permissionless_fallback_blocks: rec.permissionless_fallback_blocks,
                next_inbox_seq: rec.next_inbox_seq,
                consumed_inbox_seq: rec.consumed_inbox_seq,
                inbox: &rec.inbox,
                vault_balances_micro: &rec.vault_balances_micro,
                pending_inbox_escrow_micro: &rec.pending_inbox_escrow_micro,
                settled_vault_balances_micro: &rec.settled_vault_balances_micro,
                da_batches: &rec.da_batches,
                latest_state_words: &rec.latest_state_words,
                collators: &rec.collators,
                pending_unbonds: &rec.pending_unbonds,
                slashed_collators: &rec.slashed_collators,
                finalized_blocks: &rec.finalized_blocks,
                equivocation_slashes: &rec.equivocation_slashes,
                authored_headers_by_height: &rec.authored_headers_by_height,
            },
        );
        let v2_bytes = postcard::to_allocvec(&StoreV2 { rollups: m }).unwrap();
        let decoded = SyndicateRollupStore::from_postcard_compat(&v2_bytes).expect("V2 compat decode");
        assert!(decoded.rollups["rot"].bond_denom.is_none());

        // Requesting unbond clears bond_locked_on_l1 and blocks reactivation via governance rotation
        // or add_collator while pending_unbonds holds the same collator_id.
        let unbond_auth = compute_unbond_auth_hash(chain, "rot", "col-0", c0.wots_epoch);
        let usig = kp0.sign_header(0, &unbond_auth).unwrap();
        store.request_unbond(chain, "rot", "col-0", &usig, 11).unwrap();
        assert!(!store.rollups["rot"].collators[0].bond_locked_on_l1);
        assert!(validate_sovereign_governance_rotation(&store.rollups["rot"], &[c0.clone()]).is_err());
        assert!(store.add_collator("rot", c0.clone()).is_err());
        // Even with min_collator_bond_micro == 0 and collator removed from active set,
        // pending_unbonds still blocks re-adding the same collator_id via governance rotation.
        store.rollups.get_mut("rot").unwrap().min_collator_bond_micro = 0;
        store.rollups.get_mut("rot").unwrap().collators.retain(|c| c.collator_id != "col-0");
        assert!(validate_sovereign_governance_rotation(&store.rollups["rot"], &[c0.clone()]).is_err());

        // Renaming collator_id while reusing a pending-unbond or slashed wots_root_hex MUST also fail.
        let mut renamed = c0.clone();
        renamed.collator_id = "col-renamed".to_string();
        assert!(validate_sovereign_governance_rotation(&store.rollups["rot"], &[renamed.clone()]).is_err());
        // add_collator MUST also block reusing a pending-unbond or slashed wots_root_hex under a new collator_id.
        assert!(store.add_collator("rot", renamed.clone()).is_err());
        store.rollups.get_mut("rot").unwrap().pending_unbonds.clear();
        store
            .rollups
            .get_mut("rot")
            .unwrap()
            .slashed_collators
            .insert("col-0".to_string(), c0.wots_root_hex.clone());
        assert!(validate_sovereign_governance_rotation(&store.rollups["rot"], &[renamed.clone()]).is_err());
        assert!(store.add_collator("rot", renamed).is_err());
    }

    #[test]
    fn test_ek_validation_binding_and_inbox_cap() {
        let valid_ek_bytes = [0x01u8; penumbra_pq_pool::memo::MLKEM768_EK_BYTES];
        let valid_ek_hex = hex::encode(valid_ek_bytes);
        assert!(validate_optional_mlkem_ek_hex(Some(valid_ek_hex.clone())).is_ok());
        assert!(validate_optional_mlkem_ek_hex(Some("deadbeef".to_string())).is_err());
        assert!(validate_optional_mlkem_ek_hex(Some("aa".repeat(2000))).is_err());

        // derive_rollup_deposit_rseed binds sender_ek_hex.
        let r0 = derive_rollup_deposit_rseed("c1", "r1", "addr", "memo", &[7u8; 32], None);
        let r1 = derive_rollup_deposit_rseed("c1", "r1", "addr", "memo", &[7u8; 32], Some(&valid_ek_hex));
        assert_ne!(r0, r1);

        // compute_rollup_header_hash_v2 binds recipient_ek_hex.
        let gen = hex::encode([0x11u8; 32]);
        let s1 = hex::encode([0x22u8; 32]);
        let da = hex::encode([0x33u8; 32]);
        let prog = hex::encode([0x44u8; 32]);
        let d0 = vec![SettlementDelta {
            recipient_pq_addr: "addr".into(),
            denom: "UM".into(),
            amount_micro: 100,
            memo: "m".into(),
            recipient_ek_hex: None,
        }];
        let d1 = vec![SettlementDelta {
            recipient_ek_hex: Some(valid_ek_hex.clone()),
            ..d0[0].clone()
        }];
        assert_ne!(
            compute_rollup_header_hash_v2("c1", "r1", 1, 10, &gen, &s1, &da, &prog, "c0", &d0, None, None, 0),
            compute_rollup_header_hash_v2("c1", "r1", 1, 10, &gen, &s1, &da, &prog, "c0", &d1, None, None, 0)
        );

        // Malformed sender_ek_hex and inbox overflow are rejected.
        let mut store = SyndicateRollupStore::default();
        store
            .register_rollup(RegisterRollupInput {
                rollup_id: "ek-test".into(),
                slug: "ek-test".into(),
                share_token_id: "EK".into(),
                program_id_hex: prog.clone(),
                genesis_state_root_hex: gen.clone(),
                min_collator_bond_micro: 0,
                treasury_escrow_cap_micro: 0,
                treasury_pq_addr: "t".into(),
                require_funded_vault: false,
                escape_hatch_delay_blocks: 10,
                permissionless_fallback_blocks: 10,
                initial_collators: vec![CollatorEntry {
                    collator_id: "col-0".into(),
                    entity_id: 1,
                    wots_epoch: 0,
                    wots_root_hex: hex::encode([0x55u8; 32]),
                    pq_payout_addr: "t".into(),
                    bond_micro: 0,
                    active: true,
                    slashed: false,
                    blocks_authored: 0,
                    bond_note_hex: None,
                    bond_position: None,
                    bond_tx_hash: None,
                    bond_locked_on_l1: false,
                    used_wots_slots: [0u64; 4],
                }],
                l1_height: 1,
                genesis_state_words: None,
            })
            .unwrap();
        assert!(store
            .deposit_inbox_with_ek("ek-test", "addr".into(), "UM".into(), 10, "m".into(), "h".into(), 1, Some("bad".into()))
            .is_err());
        // Dust deposit below MIN_ROLLUP_DEPOSIT_MICRO rejected.
        assert!(store
            .deposit_inbox_with_ek("ek-test", "addr".into(), "UM".into(), 1, "m".into(), "h".into(), 1, None)
            .is_err());
        store.rollups.get_mut("ek-test").unwrap().inbox.reserve(MAX_ROLLUP_INBOX);
        let dummy = RollupInboxEntry {
            seq: 1,
            sender_pq_addr: "a".into(),
            denom: "UM".into(),
            amount_micro: MIN_ROLLUP_DEPOSIT_MICRO,
            memo: "".into(),
            deposited_l1_height: 1,
            deposit_tx_hash: "h".into(),
            force_exited: false,
            sender_ek_hex: None,
        };
        store.rollups.get_mut("ek-test").unwrap().inbox.resize(MAX_ROLLUP_INBOX, dummy);
        assert!(store
            .deposit_inbox_with_ek("ek-test", "addr".into(), "UM".into(), MIN_ROLLUP_DEPOSIT_MICRO, "m".into(), "h".into(), 1, None)
            .is_err());
        // Marking an entry force_exited frees active inbox capacity cleanly.
        store.rollups.get_mut("ek-test").unwrap().inbox[0].force_exited = true;
        assert!(store
            .deposit_inbox_with_ek("ek-test", "addr".into(), "UM".into(), MIN_ROLLUP_DEPOSIT_MICRO, "m".into(), "h2".into(), 2, None)
            .is_ok());
    }

    #[test]
    fn test_wots_root_uniqueness_and_force_exit_tombstone_pruning() {
        let mut store = SyndicateRollupStore::default();
        let kp0 = CollatorWotsKeypair::derive_for_rollup(&[0x61; 32], "test-chain", "uniq-test", 61, 0);
        let kp1 = CollatorWotsKeypair::derive_for_rollup(&[0x62; 32], "test-chain", "uniq-test", 62, 0);
        let (mut c0, _) = mk_collator("col-0", 0x61, 61, 10_000_000);
        c0.wots_root_hex = kp0.root_hex();
        let (mut c1, _) = mk_collator("col-1", 0x62, 62, 10_000_000);
        c1.wots_root_hex = kp1.root_hex();
        let mut c_alias = c0.clone();
        c_alias.collator_id = "col-alias".to_string();
        let prog = hex::encode([0x12u8; 32]);
        let gen = hex::encode([0x00u8; 32]);
        store
            .register_rollup(RegisterRollupInput {
                rollup_id: "uniq-test".into(),
                slug: "uniq-test".into(),
                share_token_id: "UNIQ".into(),
                program_id_hex: prog,
                genesis_state_root_hex: gen,
                min_collator_bond_micro: 1_000_000,
                treasury_escrow_cap_micro: 1_000_000,
                treasury_pq_addr: "t".into(),
                require_funded_vault: false,
                escape_hatch_delay_blocks: 5,
                permissionless_fallback_blocks: 10,
                initial_collators: vec![c0.clone(), c1],
                l1_height: 1,
                genesis_state_words: None,
            })
            .unwrap();
        // Active alias with same wots_root_hex rejected.
        assert!(store.add_collator("uniq-test", c_alias.clone()).is_err());
        // After request_unbond + claim_unbond, inactive alias with same wots_root_hex STILL rejected.
        let unbond_hash = compute_unbond_auth_hash("test-chain", "uniq-test", "col-0", c0.wots_epoch);
        let sig = kp0.sign_header(0, &unbond_hash).unwrap();
        store.request_unbond("test-chain", "uniq-test", "col-0", &sig, 2).unwrap();
        store.claim_unbond("uniq-test", "col-0", 10).unwrap();
        assert!(store.add_collator("uniq-test", c_alias.clone()).is_err());
        // Governance rotation reusing another collator's wots_root_hex rejected.
        let rec = &store.rollups["uniq-test"];
        assert!(validate_sovereign_governance_rotation(rec, &[c_alias]).is_err());

        // Self-rotation of an active collator's wots_root_hex MUST be rejected (prevents slashing evasion).
        let mut c1_rekey = store.rollups["uniq-test"].collators[0].clone();
        c1_rekey.wots_root_hex = hex::encode([0x99u8; 32]);
        assert!(validate_sovereign_governance_rotation(&store.rollups["uniq-test"], &[c1_rekey]).is_err());

        // Deposit seq 1 stays un-exited while seq 2..=300 force-exit -> NO sequence gap!
        store
            .deposit_inbox_with_ek("uniq-test", "a".into(), "UM".into(), MIN_ROLLUP_DEPOSIT_MICRO, "".into(), "d1".into(), 10, None)
            .unwrap();
        for i in 2u64..=300 {
            let e = store
                .deposit_inbox_with_ek("uniq-test", "a".into(), "UM".into(), MIN_ROLLUP_DEPOSIT_MICRO, "".into(), format!("d{i}"), 10, None)
                .unwrap();
            store.commit_force_exit("uniq-test", e.seq, 20).unwrap();
        }
        assert_eq!(store.rollups["uniq-test"].consumed_inbox_seq, 0);
        assert_eq!(store.rollups["uniq-test"].inbox.len(), 300);
        assert!(store.rollups["uniq-test"].inbox.iter().any(|e| e.seq == 1 && !e.force_exited));
        // Once seq 1 force-exits, consumed_inbox_seq advances contiguously to 300 and prunes!
        store.commit_force_exit("uniq-test", 1, 20).unwrap();
        assert_eq!(store.rollups["uniq-test"].consumed_inbox_seq, 300);
        assert_eq!(store.rollups["uniq-test"].inbox.len(), MAX_RETAINED_CONSUMED_INBOX);
    }

    #[test]
    fn add_collator_bond_lock_and_tombstone_capacity() {
        let (c0, kp0) = mk_collator("col-0", 0x91, 10, 10_000_000);
        let prog = hex::encode([0x11u8; 32]);
        let gen = hex::encode([0x00u8; 32]);
        let mut store = SyndicateRollupStore::default();
        store
            .register_rollup(RegisterRollupInput {
                rollup_id: "bond-cap".into(),
                slug: "bond-cap".into(),
                share_token_id: "BC".into(),
                program_id_hex: prog.clone(),
                genesis_state_root_hex: gen.clone(),
                min_collator_bond_micro: 5_000_000,
                treasury_escrow_cap_micro: 100_000_000,
                treasury_pq_addr: "penumbra2_treasury".into(),
                require_funded_vault: false,
                escape_hatch_delay_blocks: 0,
                permissionless_fallback_blocks: 0,
                initial_collators: vec![c0],
                l1_height: 1,
                genesis_state_words: None,
            })
            .unwrap();

        // Untrusted add_collator clears bond metadata.
        let (mut untrusted, _) = mk_collator("col-untrusted", 0x92, 11, 10_000_000);
        untrusted.bond_locked_on_l1 = true;
        untrusted.bond_tx_hash = Some("0xforged".into());
        untrusted.bond_position = Some(99);
        store.add_collator("bond-cap", untrusted).unwrap();
        let u = store.rollups["bond-cap"]
            .collators
            .iter()
            .find(|c| c.collator_id == "col-untrusted")
            .unwrap();
        assert!(!u.bond_locked_on_l1);
        assert_eq!(u.bond_tx_hash, None);
        assert_eq!(u.bond_position, None);

        // Verified add_collator_with_bond_lock preserves exact verified bond metadata.
        let (verified, _) = mk_collator("col-verified", 0x93, 12, 10_000_000);
        store
            .add_collator_with_bond_lock("bond-cap", verified, Some("abc123".into()), Some(42))
            .unwrap();
        let v = store.rollups["bond-cap"]
            .collators
            .iter()
            .find(|c| c.collator_id == "col-verified")
            .unwrap();
        assert!(v.bond_locked_on_l1);
        assert_eq!(v.bond_tx_hash.as_deref(), Some("abc123"));
        assert_eq!(v.bond_position, Some(42));

        // Cycling >32 inactive tombstones must still allow adding active collators up to the
        // separate tombstone cap, while hitting MAX_COLLATOR_ENTRIES_WITH_TOMBSTONES fails closed.
        let _ = kp0;
        let rec = store.rollups.get_mut("bond-cap").unwrap();
        while rec.collators.len() < 40 {
            let idx = rec.collators.len() as u8;
            let (mut tomb, _) = mk_collator(&format!("tomb-{idx}"), idx.wrapping_add(0x40), idx as u32, 0);
            tomb.active = false;
            tomb.bond_micro = 0;
            rec.collators.push(tomb);
        }
        let (c_after_32, _) = mk_collator("col-after-32", 0xA5, 200, 10_000_000);
        store.add_collator("bond-cap", c_after_32).expect("active count < 32 must succeed");

        let rec = store.rollups.get_mut("bond-cap").unwrap();
        while rec.collators.len() < MAX_COLLATOR_ENTRIES_WITH_TOMBSTONES {
            let idx = rec.collators.len();
            let mut root = [0u8; 32];
            root[0..8].copy_from_slice(&(idx as u64).to_le_bytes());
            root[31] = 0xEE;
            let (mut tomb, _) = mk_collator(&format!("tomb-cap-{idx}"), 0x11, 300 + idx as u32, 0);
            tomb.wots_root_hex = hex::encode(root);
            tomb.active = false;
            tomb.bond_micro = 0;
            rec.collators.push(tomb);
        }
        let (c_over, _) = mk_collator("col-over-cap", 0xB7, 999, 10_000_000);
        assert!(store.add_collator("bond-cap", c_over).is_err());
    }

    #[test]
    fn settlement_policy_validate_cases() {
        assert_eq!(
            SettlementPolicy::default(),
            SettlementPolicy::OnActivity {
                min_interval_blocks: 3,
                max_idle_blocks: 30,
            }
        );
        assert!(SettlementPolicy::default().validate().is_ok());
        assert!(SettlementPolicy::EveryBlock.validate().is_ok());
        assert!(SettlementPolicy::EveryNBlocks { interval: 1 }.validate().is_ok());
        assert!(SettlementPolicy::EveryNBlocks { interval: 0 }.validate().is_err());
        assert!(SettlementPolicy::OnActivity {
            min_interval_blocks: 0,
            max_idle_blocks: 10,
        }
        .validate()
        .is_err());
        assert!(SettlementPolicy::OnActivity {
            min_interval_blocks: 5,
            max_idle_blocks: 4,
        }
        .validate()
        .is_err());
        assert!(SettlementPolicy::OnActivity {
            min_interval_blocks: 5,
            max_idle_blocks: 5,
        }
        .validate()
        .is_ok());
    }

    #[test]
    fn settlement_policy_every_block_and_every_n_blocks() {
        assert_eq!(
            evaluate_settlement_policy(SettlementPolicy::EveryBlock, 10, 10, 0, 1_000, 0, 0, 10),
            SettlementDecision::SettleHeartbeat
        );
        assert_eq!(
            evaluate_settlement_policy(SettlementPolicy::EveryBlock, 10, 10, 3, 1_000, 0, 0, 10),
            SettlementDecision::SettleActivity
        );

        let every3 = SettlementPolicy::EveryNBlocks { interval: 3 };
        assert_eq!(
            evaluate_settlement_policy(every3, 10, 10, 5, 0, 0, 0, 0),
            SettlementDecision::SkipIntervalWait
        );
        assert_eq!(
            evaluate_settlement_policy(every3, 12, 10, 0, 0, 0, 0, 0),
            SettlementDecision::SkipIntervalWait
        );
        assert_eq!(
            evaluate_settlement_policy(every3, 13, 10, 0, 0, 0, 0, 0),
            SettlementDecision::SettleHeartbeat
        );
        assert_eq!(
            evaluate_settlement_policy(every3, 13, 10, 1, 9_999, 0, 0, 1),
            SettlementDecision::SettleActivity
        );
        // Defensive handling when interval == 0 bypasses validation.
        let every0 = SettlementPolicy::EveryNBlocks { interval: 0 };
        assert_eq!(
            evaluate_settlement_policy(every0, 10, 10, 0, 0, 0, 0, 0),
            SettlementDecision::SettleHeartbeat
        );
        assert_eq!(
            evaluate_settlement_policy(every0, 10, 10, 2, 0, 0, 0, 0),
            SettlementDecision::SettleActivity
        );
    }

    #[test]
    fn settlement_policy_on_activity_pacing_fees_and_liveness() {
        let policy = SettlementPolicy::default(); // min=3, max=30

        // Zero pending L2 txs ALWAYS skips (never emits empty L1 blocks), even past max_idle_blocks.
        assert_eq!(
            evaluate_settlement_policy(policy, 10, 10, 0, 0, 0, 0, 0),
            SettlementDecision::SkipNoActivity
        );
        assert_eq!(
            evaluate_settlement_policy(policy, 100, 10, 0, 0, 0, 0, 1_000),
            SettlementDecision::SkipNoActivity
        );
        assert_eq!(
            evaluate_settlement_policy(policy, 100, 10, 0, u64::MAX, 0, 0, 1),
            SettlementDecision::SkipNoActivity
        );

        // Min interval pacing before max_idle_blocks.
        assert_eq!(
            evaluate_settlement_policy(policy, 10, 10, 4, 100, 0, 0, 1_000),
            SettlementDecision::SkipIntervalWait
        );
        assert_eq!(
            evaluate_settlement_policy(policy, 12, 10, 4, 100, 0, 0, 1_000),
            SettlementDecision::SkipIntervalWait
        );

        // Fee-spike deferral & batch-size amortization at elapsed >= min_interval_blocks.
        // Slot price 1_000 um, max fee 250 um/tx:
        //   3 txs -> budget 750 < 1_000 -> defer
        //   4 txs -> budget 1_000 == 1_000 -> settle
        //   10 txs -> budget 2_500 >= 1_000 -> settle
        assert_eq!(
            evaluate_settlement_policy(policy, 13, 10, 3, 1_000, 0, 0, 250),
            SettlementDecision::SkipFeeDeferred
        );
        assert_eq!(
            evaluate_settlement_policy(policy, 13, 10, 4, 1_000, 0, 0, 250),
            SettlementDecision::SettleActivity
        );
        assert_eq!(
            evaluate_settlement_policy(policy, 13, 10, 10, 1_000, 0, 0, 250),
            SettlementDecision::SettleActivity
        );
        // max_fee_per_l2_tx_um == 0 disables fee deferral.
        assert_eq!(
            evaluate_settlement_policy(policy, 13, 10, 1, u64::MAX, 0, 0, 0),
            SettlementDecision::SettleActivity
        );

        // max_idle_blocks heartbeat overrides severe fee spikes for bounded liveness.
        assert_eq!(
            evaluate_settlement_policy(policy, 39, 10, 1, 1_000_000, 0, 0, 1),
            SettlementDecision::SkipFeeDeferred
        );
        assert_eq!(
            evaluate_settlement_policy(policy, 40, 10, 1, 1_000_000, 0, 0, 1),
            SettlementDecision::SettleHeartbeat
        );
        // When min_interval_blocks == max_idle_blocks, heartbeat takes precedence over interval wait.
        let tight = SettlementPolicy::OnActivity {
            min_interval_blocks: 5,
            max_idle_blocks: 5,
        };
        assert_eq!(
            evaluate_settlement_policy(tight, 15, 10, 2, 1_000, 0, 0, 1),
            SettlementDecision::SettleHeartbeat
        );
    }

    #[test]
    fn settlement_policy_da_fee_parity_with_fee_market() {
        let mut fm = penumbra_pq_pool::FeeMarket2dState::default();
        fm.config.enabled = true;
        fm.prove_slot_price_um = 1_000;
        fm.da_kib_price_um = 250;
        let da_bytes = 2_049; // ceil(2049 / 1024) = 3 KiB -> fee = 1000 + 750 = 1750
        assert_eq!(fm.base_fee_um(1, da_bytes), 1_750);

        let policy = SettlementPolicy::default();
        // With 1 tx and max_fee = 1_000: prove_slot alone fits, but prove_slot + DA (1_750) defers!
        assert_eq!(
            evaluate_settlement_policy(
                policy,
                15,
                10,
                1,
                fm.prove_slot_price_um,
                da_bytes,
                fm.da_kib_price_um,
                1_000,
            ),
            SettlementDecision::SkipFeeDeferred
        );
        // Exact budget 1_750 settles.
        assert_eq!(
            evaluate_settlement_policy(
                policy,
                15,
                10,
                1,
                fm.prove_slot_price_um,
                da_bytes,
                fm.da_kib_price_um,
                1_750,
            ),
            SettlementDecision::SettleActivity
        );
        // 0 bytes charges minimum 1 KiB (matching FeeMarket2dState::base_fee_um and pacer.rs).
        assert_eq!(fm.base_fee_um(1, 0), 1_250);
        assert_eq!(
            evaluate_settlement_policy(
                policy,
                15,
                10,
                1,
                fm.prove_slot_price_um,
                0,
                fm.da_kib_price_um,
                1_249,
            ),
            SettlementDecision::SkipFeeDeferred
        );
        assert_eq!(
            evaluate_settlement_policy(
                policy,
                15,
                10,
                1,
                fm.prove_slot_price_um,
                0,
                fm.da_kib_price_um,
                1_250,
            ),
            SettlementDecision::SettleActivity
        );
    }

    #[test]
    fn settlement_policy_overflow_free_extremes_and_serde() {
        let policy = SettlementPolicy::OnActivity {
            min_interval_blocks: 3,
            max_idle_blocks: 30,
        };

        // l1_height < last_settled_l1_height saturates elapsed to 0.
        assert_eq!(
            evaluate_settlement_policy(policy, 5, 10, 1, 100, 0, 0, 100),
            SettlementDecision::SkipIntervalWait
        );
        // u64::MAX * u64::MAX fits in u128 without overflow and covers u64::MAX slot price.
        assert_eq!(
            evaluate_settlement_policy(policy, 15, 10, u64::MAX, u64::MAX, 0, 0, u64::MAX),
            SettlementDecision::SettleActivity
        );
        // u64::MAX * 1 == u64::MAX settles exactly.
        assert_eq!(
            evaluate_settlement_policy(policy, 15, 10, 1, u64::MAX, 0, 0, u64::MAX),
            SettlementDecision::SettleActivity
        );
        // u64::MAX > (u64::MAX - 1) * 1 defers.
        assert_eq!(
            evaluate_settlement_policy(policy, 15, 10, 1, u64::MAX, 0, 0, u64::MAX - 1),
            SettlementDecision::SkipFeeDeferred
        );
        // u64::MAX elapsed hits heartbeat override.
        assert_eq!(
            evaluate_settlement_policy(policy, u64::MAX, 0, 1, u64::MAX, 0, 0, 1),
            SettlementDecision::SettleHeartbeat
        );
        // Max-idle = u64::MAX with elapsed < u64::MAX does not trigger heartbeat.
        let extreme_policy = SettlementPolicy::OnActivity {
            min_interval_blocks: 1,
            max_idle_blocks: u64::MAX,
        };
        assert_eq!(
            evaluate_settlement_policy(extreme_policy, u64::MAX - 1, 0, 1, u64::MAX, 0, 0, 1),
            SettlementDecision::SkipFeeDeferred
        );

        // Serde JSON round-trip check.
        let policy_json = serde_json::to_string(&policy).unwrap();
        assert_eq!(
            serde_json::from_str::<SettlementPolicy>(&policy_json).unwrap(),
            policy
        );
        for d in [
            SettlementDecision::SkipNoActivity,
            SettlementDecision::SkipIntervalWait,
            SettlementDecision::SkipFeeDeferred,
            SettlementDecision::SettleActivity,
            SettlementDecision::SettleHeartbeat,
        ] {
            let j = serde_json::to_string(&d).unwrap();
            assert_eq!(serde_json::from_str::<SettlementDecision>(&j).unwrap(), d);
        }
    }

    #[test]
    fn stage2_program_upgrade_timelock_and_da_fee_tank() {
        use penumbra_pq_pool::{FeeMarket2dConfig, FeeMarket2dState};

        let mut store = SyndicateRollupStore::default();
        let (col0, _kp) = mk_collator("col-0", 0x42, 1, 100);
        let prog_v1 = "aa".repeat(32);
        let prog_v2 = "bb".repeat(32);
        let genesis = "11".repeat(32);
        let mut rec = store
            .register_rollup(RegisterRollupInput {
                rollup_id: "stitches-stage2".into(),
                slug: "stitches-stage2".into(),
                share_token_id: "tok".into(),
                program_id_hex: prog_v1.clone(),
                genesis_state_root_hex: genesis.clone(),
                min_collator_bond_micro: 100,
                treasury_escrow_cap_micro: 1_000_000,
                treasury_pq_addr: "penumbra2_vault".into(),
                require_funded_vault: true,
                escape_hatch_delay_blocks: 100,
                permissionless_fallback_blocks: 16,
                initial_collators: vec![col0],
                l1_height: 10,
                genesis_state_words: None,
            })
            .unwrap();
        assert!(!rec.is_stage2_compliant());
        rec.program_upgrade_delay_blocks = STAGE2_PROGRAM_UPGRADE_DELAY_BLOCKS;
        assert!(rec.is_stage2_compliant());
        store.rollups.insert(rec.rollup_id.clone(), rec.clone());

        // Deposit inbox funds that MUST stay strictly untouched by fee tank debits.
        store
            .deposit_inbox(
                "stitches-stage2",
                "penumbra2_alice".into(),
                "upenumbra".into(),
                50_000,
                "memo".into(),
                "22".repeat(32),
                11,
            )
            .unwrap();
        let escrow_before = store.rollups["stitches-stage2"]
            .pending_inbox_escrow_micro
            .clone();

        // Schedule Stage-2 upgrade at L1 height 20 -> must NOT mutate program_id_hex immediately.
        let mut hdr = RollupBlockHeader {
            rollup_id: "stitches-stage2".into(),
            rollup_height: 1,
            l1_height: 20,
            prev_state_root_hex: genesis.clone(),
            new_state_root_hex: "33".repeat(32),
            da_blob_hash_hex: "44".repeat(32),
            program_id_hex: prog_v1.clone(),
            collator_id: "col-0".into(),
            settlement_deltas: vec![],
            header_hash_hex: "55".repeat(32),
            sig: CollatorBlockSig {
                slot_idx: 0,
                wots_pk_hex: String::new(),
                wots_sig_hex: String::new(),
                merkle_siblings_hex: vec![],
            },
            zk_proof_verified: true,
            zk_proof_mode: Some("release128".into()),
            zk_proof_bytes: Some(1),
            next_program_id_hex: Some(prog_v2.clone()),
            next_collators: None,
            consumed_inbox_seq: 0,
            permissionless_fallback: false,
            zoda_root_hex: None,
            disbursed_settlements: vec![],
            finalized: true,
        };
        apply_sovereign_governance_outputs(
            store.rollups.get_mut("stitches-stage2").unwrap(),
            &hdr,
            20,
        );
        assert_eq!(store.rollups["stitches-stage2"].program_id_hex, prog_v1);
        assert_eq!(
            store.rollups["stitches-stage2"]
                .pending_program_upgrade
                .as_ref()
                .unwrap()
                .activates_at_l1_height,
            20 + STAGE2_PROGRAM_UPGRADE_DELAY_BLOCKS
        );

        // One block before maturity: still prog_v1!
        hdr.next_program_id_hex = None;
        apply_sovereign_governance_outputs(
            store.rollups.get_mut("stitches-stage2").unwrap(),
            &hdr,
            20 + STAGE2_PROGRAM_UPGRADE_DELAY_BLOCKS - 1,
        );
        assert_eq!(store.rollups["stitches-stage2"].program_id_hex, prog_v1);

        // At maturity: activates cleanly to prog_v2!
        apply_sovereign_governance_outputs(
            store.rollups.get_mut("stitches-stage2").unwrap(),
            &hdr,
            20 + STAGE2_PROGRAM_UPGRADE_DELAY_BLOCKS,
        );
        assert_eq!(store.rollups["stitches-stage2"].program_id_hex, prog_v2);
        assert!(store.rollups["stitches-stage2"].pending_program_upgrade.is_none());

        // DA Fee tank economics: underfunded debit fails atomically; funded debit leaves escrow untouched.
        let fm = FeeMarket2dState::new_enabled(FeeMarket2dConfig::mainnet_default()).unwrap();
        let expected_fee = fm.base_fee_um(1, 65_536); // 1000 + 64 * 100 = 7400
        assert!(store
            .debit_submit_block_fee("stitches-stage2", 65_536, &fm)
            .is_err());
        assert_eq!(store.rollups["stitches-stage2"].fee_tank_um, 0);
        assert_eq!(
            store.fund_fee_tank("stitches-stage2", 10_000).unwrap(),
            10_000
        );
        assert_eq!(
            store
                .debit_submit_block_fee("stitches-stage2", 65_536, &fm)
                .unwrap(),
            expected_fee
        );
        assert_eq!(
            store.rollups["stitches-stage2"].fee_tank_um,
            10_000 - expected_fee
        );
        assert_eq!(
            store.rollups["stitches-stage2"].pending_inbox_escrow_micro,
            escrow_before
        );
    }

    #[test]
    fn zk_token_context_mismatch_rejected() {
        let mut store = SyndicateRollupStore::default();
        let (c0, kp0) = mk_collator("c0", 41, 1, 10_000_000);
        let prog = "22".repeat(32);
        let gen = "33".repeat(32);
        let new_root = "44".repeat(32);
        let da_hash = "55".repeat(32);
        store
            .register_rollup(RegisterRollupInput {
                rollup_id: "ctx-bind".into(),
                slug: "ctx-bind".into(),
                share_token_id: "tok".into(),
                program_id_hex: prog.clone(),
                genesis_state_root_hex: gen.clone(),
                min_collator_bond_micro: 1_000_000,
                treasury_escrow_cap_micro: 50_000_000,
                treasury_pq_addr: "penumbra2_vault".into(),
                require_funded_vault: false,
                escape_hatch_delay_blocks: 100,
                permissionless_fallback_blocks: 16,
                initial_collators: vec![c0],
                l1_height: 1,
                genesis_state_words: None,
            })
            .unwrap();
        let input = sign_input(
            "ctx-bind", 1, 2, &gen, &new_root, &da_hash, &prog, "c0", vec![], &kp0, 0, true,
        );

        // Token minted for chain-A MUST be rejected when submitted on empty/default chain.
        let wrong_chain_tok = test_token_for(&store, "chain-A", &input).unwrap();
        let err = store
            .submit_block_with_context("", 2, input.clone(), Some(&wrong_chain_tok))
            .unwrap_err();
        assert!(matches!(
            err,
            SyndicateRollupError::Invalid("zk token context_hash mismatch")
        ));

        // Token minted before an inbox deposit MUST be rejected if consumed_inbox_seq advances.
        let stale_tok = test_token_for(&store, "", &input).unwrap();
        store
            .deposit_inbox(
                "ctx-bind",
                "penumbra2_alice".into(),
                "upenumbra".into(),
                1_000,
                "memo".into(),
                "66".repeat(32),
                2,
            )
            .unwrap();
        let mut input2 = sign_input(
            "ctx-bind", 1, 2, &gen, &new_root, &da_hash, &prog, "c0", vec![], &kp0, 1, true,
        );
        let hh2 = compute_rollup_header_hash(
            "ctx-bind", 1, 2, &gen, &new_root, &da_hash, &prog, "c0", &[], None, None, 1,
        );
        input2.sig = kp0.sign_header(1, &hh2).unwrap();
        input2.consumed_inbox_seq = 1;
        let err2 = store
            .submit_block_with_context("", 2, input2, Some(&stale_tok))
            .unwrap_err();
        assert!(matches!(
            err2,
            SyndicateRollupError::Invalid("zk token context_hash mismatch")
        ));
    }
}
