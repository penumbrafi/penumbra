//! L1 Rollup ZK Validity Proof Verifier (`PENUMBRA_ROLLUP_VM_ABI_V2`).
//!
//! Binds a Syndicate Rollup block header's `(chain_id, rollup_id, program_id_hex,
//! prev_state_root_hex, new_state_root_hex, da_blob_hash_hex, rollup_height,
//! remaining_cap_micro, settlement_deltas, next_program_id_hex, next_collators,
//! consumed_inbox_entries)` into a deterministic `ligerito-vm` RV32I `Statement`
//! verified on L1 under `AdmissionPolicy::Release128`.
//!
//! Disjoint memory map (`PENUMBRA_ROLLUP_VM_ABI_V2`):
//! - `HEADER_BASE = 0x1000` (64 read-only `u32` words = `0x1000..0x1100`)
//! - `STATE_BASE  = 0x1100` (`prev_state_words` -> `new_state_words`, up to 128 words = `0x1100..0x1300`)
//! - `BATCH_BASE  = 0x1400` (`batch_words`, read-only, up to 256 words = `0x1400..0x1800`)
//! - `INBOX_BASE  = 0x1800` (L1-populated structured inbox entries, read-only, up to 16 entries * 22 words = `0x1800..0x1d80`)
//! - `DELTAS_BASE = 0x2000` (L1-populated structured settlement deltas, read-only, up to 64 entries * 18 words = `0x2000..0x3200`)
//! - `ADVICE_BASE = 0x4000` (`advice_words`, private witness hidden under `ZkMode::Hvzk`, up to 512 words = `0x4000..0x4800`)
//!
//! Register ABI:
//! - Initial: `x1 = HEADER_BASE`, `x2 = STATE_BASE`, `x3 = BATCH_BASE`, `x4 = ADVICE_BASE`,
//!   `x5 = INBOX_BASE`, `x6 = DELTAS_BASE`, all others `0`.
//! - Final (enforced by L1): `x0 == 0`, `x10 == 1` (accept flag),
//!   `x11 == total_delta_micro as u32`, `x12 == (total_delta_micro >> 32) as u32`,
//!   `x13 == u32::from(has_gov_update)`, `x14 == new_consumed_inbox_seq as u32`,
//!   `x15 == (new_consumed_inbox_seq >> 32) as u32`.

pub use ligerito_vm::AdmissionPolicy;
use ligerito_vm::{prove_vm, verify_vm, Instr, Program, Statement, VmProof, ZkMode};
use penumbra_pq_pool::blake3_hash;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::syndicate_rollup::{
    CollatorEntry, RollupInboxEntry, SettlementDelta, MAX_SETTLEMENT_DELTAS_PER_BLOCK,
};

/// Maximum serialized ZK proof payload accepted by L1 (1 MiB DoS cap).
pub const MAX_ROLLUP_ZK_PROOF_BYTES: usize = 1_048_576;
/// Maximum number of instructions in a registered RV32I rollup STF program.
pub const MAX_ROLLUP_PROGRAM_INSTRS: usize = 2048;
/// Maximum power-of-two execution cycles allowed per rollup block proof.
pub const MAX_ROLLUP_VM_CYCLES: usize = 4096;
/// Maximum number of 32-bit state words in a rollup block proof.
pub const MAX_ROLLUP_STATE_WORDS: usize = 128;
/// Maximum number of 32-bit DA batch words in a rollup block proof.
pub const MAX_ROLLUP_BATCH_WORDS: usize = 256;
/// Maximum number of private 32-bit advice words in a rollup block proof.
pub const MAX_ROLLUP_ADVICE_WORDS: usize = 512;

/// Maximum number of structured L1 inbox entries exposed directly in `INBOX_BASE`.
pub const MAX_STRUCTURED_INBOX_ENTRIES: usize = 16;
/// Fixed word width of each entry in `INBOX_BASE` (22 `u32` words = 88 bytes).
pub const INBOX_ENTRY_WORDS: usize = 22;
/// Fixed word width of each entry in `DELTAS_BASE` (18 `u32` words = 72 bytes).
pub const DELTA_ENTRY_WORDS: usize = 18;

/// Base address of read-only L1-constructed block header (`64` `u32` words).
pub const HEADER_BASE: u32 = 0x1000;
/// Number of `u32` words in the ABI header.
pub const HEADER_WORDS: usize = 64;
/// Base address of mutable rollup state words (`prev_state_words` -> `new_state_words`).
pub const STATE_BASE: u32 = 0x1100;
/// Base address of read-only DA batch words (`batch_words`).
pub const BATCH_BASE: u32 = 0x1400;
/// Base address of read-only structured L1 inbox entries (`INBOX_BASE`).
pub const INBOX_BASE: u32 = 0x1800;
/// Base address of read-only structured settlement deltas (`DELTAS_BASE`).
pub const DELTAS_BASE: u32 = 0x2000;
/// Base address of private advice RAM region (`advice_words`).
pub const ADVICE_BASE: u32 = 0x4000;

const _: () = {
    assert!(HEADER_BASE + (HEADER_WORDS as u32) * 4 <= STATE_BASE);
    assert!(STATE_BASE + (MAX_ROLLUP_STATE_WORDS as u32) * 4 <= BATCH_BASE);
    assert!(BATCH_BASE + (MAX_ROLLUP_BATCH_WORDS as u32) * 4 <= INBOX_BASE);
    assert!(
        INBOX_BASE
            + (MAX_STRUCTURED_INBOX_ENTRIES as u32) * (INBOX_ENTRY_WORDS as u32) * 4
            <= DELTAS_BASE
    );
    assert!(
        DELTAS_BASE
            + (MAX_SETTLEMENT_DELTAS_PER_BLOCK as u32) * (DELTA_ENTRY_WORDS as u32) * 4
            <= ADVICE_BASE
    );
};

// Header word offsets (in bytes from `HEADER_BASE`).
pub const HDR_OFF_HEIGHT_LO: i32 = 0x00;
pub const HDR_OFF_HEIGHT_HI: i32 = 0x04;
pub const HDR_OFF_DELTA_LO: i32 = 0x08;
pub const HDR_OFF_DELTA_HI: i32 = 0x0c;
pub const HDR_OFF_CAP_LO: i32 = 0x10;
pub const HDR_OFF_CAP_HI: i32 = 0x14;
pub const HDR_OFF_STATE_LEN: i32 = 0x18;
pub const HDR_OFF_BATCH_LEN: i32 = 0x1c;
pub const HDR_OFF_DELTAS_LEN: i32 = 0x20;
pub const HDR_OFF_PREV_INBOX_SEQ: i32 = 0x24;
pub const HDR_OFF_DELTAS_HASH: i32 = 0x28; // 8 words (0x28..0x48)
pub const HDR_OFF_GOV_HASH: i32 = 0x48; // 8 words (0x48..0x68)
pub const HDR_OFF_RECIP_HASH: i32 = 0x68; // 8 words (0x68..0x88)
pub const HDR_OFF_DENOM_HASH: i32 = 0x88; // 8 words (0x88..0xa8)
pub const HDR_OFF_NEW_INBOX_SEQ: i32 = 0xa8;
pub const HDR_OFF_INBOX_COUNT: i32 = 0xac;
pub const HDR_OFF_INBOX_HASH: i32 = 0xb0; // 8 words (0xb0..0xd0)
pub const HDR_OFF_PREV_INBOX_SEQ_HI: i32 = 0xd0;
pub const HDR_OFF_NEW_INBOX_SEQ_HI: i32 = 0xd4;
pub const HDR_OFF_DOMAIN_HASH: i32 = 0xd8; // 8 words (0xd8..0xf8)
pub const HDR_OFF_INBOX_WORDS_LEN: i32 = 0xf8;
pub const HDR_OFF_DELTAS_WORDS_LEN: i32 = 0xfc;

// Structured inbox entry offsets (in bytes from `INBOX_BASE + entry_idx * INBOX_ENTRY_WORDS * 4`).
pub const INBOX_OFF_SEQ_LO: i32 = 0x00;
pub const INBOX_OFF_SEQ_HI: i32 = 0x04;
pub const INBOX_OFF_EFF_AMOUNT_LO: i32 = 0x08;
pub const INBOX_OFF_EFF_AMOUNT_HI: i32 = 0x0c;
pub const INBOX_OFF_FLAGS: i32 = 0x10; // bit 0 = force_exited
pub const INBOX_OFF_DEPOSITED_HEIGHT_LO: i32 = 0x14;
pub const INBOX_OFF_DENOM_HASH: i32 = 0x18; // 8 words (0x18..0x38)
pub const INBOX_OFF_SENDER_HASH: i32 = 0x38; // 8 words (0x38..0x58)

// Structured settlement delta offsets (in bytes from `DELTAS_BASE + delta_idx * DELTA_ENTRY_WORDS * 4`).
pub const DELTA_OFF_AMOUNT_LO: i32 = 0x00;
pub const DELTA_OFF_AMOUNT_HI: i32 = 0x04;
pub const DELTA_OFF_RECIP_HASH: i32 = 0x08; // 8 words (0x08..0x28)
pub const DELTA_OFF_DENOM_HASH: i32 = 0x28; // 8 words (0x28..0x48)

fn bytes32_to_le_words(b: &[u8; 32]) -> [u32; 8] {
    let mut out = [0u32; 8];
    for i in 0..8 {
        out[i] = u32::from_le_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]]);
    }
    out
}

fn encode_words_with_len(words: &[u32]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + words.len() * 4);
    buf.extend_from_slice(&(words.len() as u32).to_le_bytes());
    for &w in words {
        buf.extend_from_slice(&w.to_le_bytes());
    }
    buf
}

/// Canonical 32-byte state commitment over `u32` state words.
pub fn zk_state_root(words: &[u32]) -> [u8; 32] {
    let buf = encode_words_with_len(words);
    blake3_hash(b"penumbra2-voc-zk-state-v1", &buf)
}

pub fn zk_state_root_hex(words: &[u32]) -> String {
    hex::encode(zk_state_root(words))
}

/// Canonical 32-byte DA blob commitment over `u32` batch words.
pub fn zk_da_blob_hash(words: &[u32]) -> [u8; 32] {
    let buf = encode_words_with_len(words);
    blake3_hash(b"penumbra2-voc-zk-da-v1", &buf)
}

pub fn zk_da_blob_hash_hex(words: &[u32]) -> String {
    hex::encode(zk_da_blob_hash(words))
}

/// Canonical 32-byte domain hash binding `(chain_id, rollup_id)` into every ZK statement.
pub fn zk_domain_hash_words(chain_id: &str, rollup_id: &str) -> [u32; 8] {
    let cb = chain_id.trim().as_bytes();
    let rb = rollup_id.trim().as_bytes();
    let mut pre = Vec::with_capacity(8 + cb.len() + rb.len());
    pre.extend_from_slice(&(cb.len() as u32).to_le_bytes());
    pre.extend_from_slice(cb);
    pre.extend_from_slice(&(rb.len() as u32).to_le_bytes());
    pre.extend_from_slice(rb);
    bytes32_to_le_words(&blake3_hash(b"penumbra2-rollup-zk-domain-v1", &pre))
}

/// Canonical 32-byte hash of a settlement recipient address as 8 LE `u32` words.
pub fn zk_recipient_hash_words(addr: &str) -> [u32; 8] {
    bytes32_to_le_words(&blake3_hash(
        b"penumbra2-voc-recipient-v1",
        addr.trim().as_bytes(),
    ))
}

/// Build structured read-only `INBOX_BASE` words for consumed L1 inbox entries.
/// Forces `eff_amount = 0` whenever `entry.force_exited == true` so guests can never double-credit
/// an already-refunded deposit.
pub fn build_inbox_words(entries: &[RollupInboxEntry]) -> Vec<u32> {
    let mut out = Vec::with_capacity(entries.len() * INBOX_ENTRY_WORDS);
    for e in entries {
        let eff_amount = if e.force_exited { 0u64 } else { e.amount_micro };
        out.push(e.seq as u32);
        out.push((e.seq >> 32) as u32);
        out.push(eff_amount as u32);
        out.push((eff_amount >> 32) as u32);
        out.push(u32::from(e.force_exited));
        out.push(e.deposited_l1_height as u32);
        out.extend_from_slice(&zk_denom_hash_words(&e.denom));
        out.extend_from_slice(&zk_recipient_hash_words(&e.sender_pq_addr));
    }
    out
}

/// Build structured read-only `DELTAS_BASE` words for all settlement deltas in the block.
pub fn build_deltas_words(deltas: &[SettlementDelta]) -> Vec<u32> {
    let mut out = Vec::with_capacity(deltas.len() * DELTA_ENTRY_WORDS);
    for d in deltas {
        out.push(d.amount_micro as u32);
        out.push((d.amount_micro >> 32) as u32);
        out.extend_from_slice(&zk_recipient_hash_words(&d.recipient_pq_addr));
        out.extend_from_slice(&zk_denom_hash_words(&d.denom));
    }
    out
}

/// Canonical 32-byte hash of a settlement asset denom as 8 LE `u32` words.
pub fn zk_denom_hash_words(denom: &str) -> [u32; 8] {
    bytes32_to_le_words(&blake3_hash(
        b"penumbra2-voc-denom-v1",
        denom.trim().as_bytes(),
    ))
}

/// Canonical length-prefixed hash of all settlement deltas as 8 LE `u32` words.
pub fn zk_deltas_hash_words(deltas: &[SettlementDelta]) -> [u32; 8] {
    let mut pre = Vec::with_capacity(8 + deltas.len() * 96);
    pre.extend_from_slice(&(deltas.len() as u64).to_le_bytes());
    for d in deltas {
        let r = d.recipient_pq_addr.trim().as_bytes();
        pre.extend_from_slice(&(r.len() as u32).to_le_bytes());
        pre.extend_from_slice(r);
        let dm = d.denom.trim().as_bytes();
        pre.extend_from_slice(&(dm.len() as u32).to_le_bytes());
        pre.extend_from_slice(dm);
        pre.extend_from_slice(&d.amount_micro.to_le_bytes());
        let mm = d.memo.as_bytes();
        pre.extend_from_slice(&(mm.len() as u32).to_le_bytes());
        pre.extend_from_slice(mm);
        match d
            .recipient_ek_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(ek) => {
                pre.push(1);
                let ek_low = ek.to_ascii_lowercase();
                let eb = ek_low.as_bytes();
                pre.extend_from_slice(&(eb.len() as u32).to_le_bytes());
                pre.extend_from_slice(eb);
            }
            None => pre.push(0),
        }
    }
    bytes32_to_le_words(&blake3_hash(b"penumbra2-voc-zk-deltas-v1", &pre))
}

/// Canonical hash of optional self-sovereign governance outputs as 8 LE `u32` words.
pub fn zk_governance_hash_words(
    next_program_id: Option<&str>,
    next_collators: Option<&[CollatorEntry]>,
) -> [u32; 8] {
    let mut pre = Vec::with_capacity(128);
    match next_program_id {
        Some(p) => {
            pre.push(1);
            let pb = p.trim().to_ascii_lowercase();
            let b = pb.as_bytes();
            pre.extend_from_slice(&(b.len() as u32).to_le_bytes());
            pre.extend_from_slice(b);
        }
        None => pre.push(0),
    }
    match next_collators {
        Some(cols) => {
            pre.push(1);
            pre.extend_from_slice(&(cols.len() as u64).to_le_bytes());
            for c in cols {
                let id = c.collator_id.trim().as_bytes();
                pre.extend_from_slice(&(id.len() as u32).to_le_bytes());
                pre.extend_from_slice(id);
                pre.extend_from_slice(&c.entity_id.to_le_bytes());
                pre.extend_from_slice(&c.wots_epoch.to_le_bytes());
                let wr = c.wots_root_hex.trim().to_ascii_lowercase();
                let wb = wr.as_bytes();
                pre.extend_from_slice(&(wb.len() as u32).to_le_bytes());
                pre.extend_from_slice(wb);
                let pa = c.pq_payout_addr.trim().as_bytes();
                pre.extend_from_slice(&(pa.len() as u32).to_le_bytes());
                pre.extend_from_slice(pa);
                pre.extend_from_slice(&c.bond_micro.to_le_bytes());
            }
        }
        None => pre.push(0),
    }
    bytes32_to_le_words(&blake3_hash(b"penumbra2-rollup-zk-gov-v2", &pre))
}

/// Canonical hash of consumed L1→Rollup inbox entries as 8 LE `u32` words.
pub fn zk_inbox_slice_hash_words(entries: &[RollupInboxEntry]) -> [u32; 8] {
    let mut pre = Vec::with_capacity(8 + entries.len() * 128);
    pre.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    for e in entries {
        pre.extend_from_slice(&e.seq.to_le_bytes());
        let s = e.sender_pq_addr.trim().as_bytes();
        pre.extend_from_slice(&(s.len() as u32).to_le_bytes());
        pre.extend_from_slice(s);
        let dm = e.denom.trim().as_bytes();
        pre.extend_from_slice(&(dm.len() as u32).to_le_bytes());
        pre.extend_from_slice(dm);
        pre.extend_from_slice(&e.amount_micro.to_le_bytes());
        let mm = e.memo.as_bytes();
        pre.extend_from_slice(&(mm.len() as u32).to_le_bytes());
        pre.extend_from_slice(mm);
        pre.push(u8::from(e.force_exited));
        match e
            .sender_ek_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(ek) => {
                pre.push(1);
                let ek_low = ek.to_ascii_lowercase();
                let eb = ek_low.as_bytes();
                pre.extend_from_slice(&(eb.len() as u32).to_le_bytes());
                pre.extend_from_slice(eb);
            }
            None => pre.push(0),
        }
    }
    bytes32_to_le_words(&blake3_hash(b"penumbra2-voc-zk-inbox-v1", &pre))
}

fn sum_settlement_deltas_checked(deltas: &[SettlementDelta]) -> Result<u64, String> {
    if deltas.len() > MAX_SETTLEMENT_DELTAS_PER_BLOCK {
        return Err("too many settlement deltas in block".to_string());
    }
    let mut total = 0u64;
    for d in deltas {
        total = total
            .checked_add(d.amount_micro)
            .ok_or_else(|| "settlement delta sum overflow".to_string())?;
    }
    Ok(total)
}

/// Deterministic ABI header words constructed independently by L1 and the rollup prover.
#[allow(clippy::too_many_arguments)]
pub fn build_header_words(
    chain_id: &str,
    rollup_id: &str,
    rollup_height: u64,
    total_delta_micro: u64,
    remaining_cap_micro: u64,
    state_len: usize,
    batch_len: usize,
    settlement_deltas: &[SettlementDelta],
    next_program_id_hex: Option<&str>,
    next_collators: Option<&[CollatorEntry]>,
    prev_consumed_inbox_seq: u64,
    new_consumed_inbox_seq: u64,
    consumed_inbox_entries: &[RollupInboxEntry],
) -> [u32; HEADER_WORDS] {
    let mut h = [0u32; HEADER_WORDS];
    h[0] = rollup_height as u32;
    h[1] = (rollup_height >> 32) as u32;
    h[2] = total_delta_micro as u32;
    h[3] = (total_delta_micro >> 32) as u32;
    h[4] = remaining_cap_micro as u32;
    h[5] = (remaining_cap_micro >> 32) as u32;
    h[6] = state_len as u32;
    h[7] = batch_len as u32;
    h[8] = settlement_deltas.len() as u32;
    h[9] = prev_consumed_inbox_seq as u32;

    let deltas_hash = zk_deltas_hash_words(settlement_deltas);
    let gov_hash = zk_governance_hash_words(next_program_id_hex, next_collators);
    let recip_hash = if settlement_deltas.len() == 1 {
        zk_recipient_hash_words(&settlement_deltas[0].recipient_pq_addr)
    } else {
        [0u32; 8]
    };
    let denom_hash = if settlement_deltas.len() == 1 {
        zk_denom_hash_words(&settlement_deltas[0].denom)
    } else {
        [0u32; 8]
    };
    let inbox_hash = zk_inbox_slice_hash_words(consumed_inbox_entries);
    let domain_hash = zk_domain_hash_words(chain_id, rollup_id);

    h[10..18].copy_from_slice(&deltas_hash);
    h[18..26].copy_from_slice(&gov_hash);
    h[26..34].copy_from_slice(&recip_hash);
    h[34..42].copy_from_slice(&denom_hash);
    h[42] = new_consumed_inbox_seq as u32;
    h[43] = consumed_inbox_entries.len() as u32;
    h[44..52].copy_from_slice(&inbox_hash);
    h[52] = (prev_consumed_inbox_seq >> 32) as u32;
    h[53] = (new_consumed_inbox_seq >> 32) as u32;
    h[54..62].copy_from_slice(&domain_hash);
    h[62] = (consumed_inbox_entries.len() * INBOX_ENTRY_WORDS) as u32;
    h[63] = (settlement_deltas.len() * DELTA_ENTRY_WORDS) as u32;
    h
}

/// Versioned envelope for a rollup block validity proof.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum RollupZkProof {
    LigeritoRv32i(LigeritoRollupProof),
}

/// Complete self-contained RV32I `ligerito-vm` proof payload for one rollup block.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LigeritoRollupProof {
    pub program: Program,
    pub num_cycles: usize,
    pub advice_words: usize,
    pub prev_state_words: Vec<u32>,
    pub new_state_words: Vec<u32>,
    pub batch_words: Vec<u32>,
    pub expected_final_regs: [u32; 32],
    pub vm_proof: VmProof,
}

/// L1-authoritative public inputs bound into the verified `ligerito-vm` statement.
#[derive(Clone, Debug)]
pub struct RollupZkVerifyContext<'a> {
    pub chain_id: &'a str,
    pub rollup_id: &'a str,
    pub expected_program_id_hex: &'a str,
    pub expected_prev_state_root_hex: &'a str,
    pub new_state_root_hex: &'a str,
    pub da_blob_hash_hex: &'a str,
    pub rollup_height: u64,
    pub remaining_cap_micro: u64,
    pub settlement_deltas: &'a [SettlementDelta],
    pub next_program_id_hex: Option<&'a str>,
    pub next_collators: Option<&'a [CollatorEntry]>,
    pub prev_consumed_inbox_seq: u64,
    pub new_consumed_inbox_seq: u64,
    pub consumed_inbox_entries: &'a [RollupInboxEntry],
}

/// Domain-separated hash committing the full [`RollupZkVerifyContext`] (including
/// `zk_inbox_slice_hash_words` over `consumed_inbox_entries`) so a [`VerifiedRollupZkToken`]
/// cannot be replayed against a different rollup block or inbox slice.
pub fn rollup_zk_context_hash(ctx: &RollupZkVerifyContext<'_>) -> [u8; 32] {
    let mut pre = Vec::with_capacity(256);
    for s in [
        ctx.chain_id.trim(),
        ctx.rollup_id.trim(),
        ctx.expected_program_id_hex.trim(),
        ctx.expected_prev_state_root_hex.trim(),
        ctx.new_state_root_hex.trim(),
        ctx.da_blob_hash_hex.trim(),
    ] {
        let low = s.to_ascii_lowercase();
        let b = low.as_bytes();
        pre.extend_from_slice(&(b.len() as u32).to_le_bytes());
        pre.extend_from_slice(b);
    }
    pre.extend_from_slice(&ctx.rollup_height.to_le_bytes());
    pre.extend_from_slice(&ctx.remaining_cap_micro.to_le_bytes());
    for w in zk_deltas_hash_words(ctx.settlement_deltas) {
        pre.extend_from_slice(&w.to_le_bytes());
    }
    for w in zk_governance_hash_words(ctx.next_program_id_hex, ctx.next_collators) {
        pre.extend_from_slice(&w.to_le_bytes());
    }
    pre.extend_from_slice(&ctx.prev_consumed_inbox_seq.to_le_bytes());
    pre.extend_from_slice(&ctx.new_consumed_inbox_seq.to_le_bytes());
    for w in zk_inbox_slice_hash_words(ctx.consumed_inbox_entries) {
        pre.extend_from_slice(&w.to_le_bytes());
    }
    blake3_hash(b"penumbra2-rollup-zk-context-v1", &pre)
}

/// Non-cloneable sealed capability token proving `verify_rollup_zk_proof` succeeded for a
/// specific [`RollupZkVerifyContext`]. Cannot be constructed outside this module in non-test
/// builds; wire-supplied `zk_proof_*` fields are never trusted, only this token.
#[derive(Debug)]
pub struct VerifiedRollupZkToken {
    pub(crate) mode: String,
    pub(crate) proof_bytes: usize,
    pub(crate) context_hash: [u8; 32],
    _sealed: (),
}

impl VerifiedRollupZkToken {
    pub fn mode(&self) -> &str {
        &self.mode
    }

    pub fn proof_bytes(&self) -> usize {
        self.proof_bytes
    }

    pub fn context_hash(&self) -> [u8; 32] {
        self.context_hash
    }

    /// Enforce that this token was produced for the exact `RollupZkVerifyContext` being committed.
    pub fn verify_context(&self, ctx: &RollupZkVerifyContext<'_>) -> Result<(), String> {
        let expected = rollup_zk_context_hash(ctx);
        if self.context_hash != expected {
            return Err("VerifiedRollupZkToken context_hash mismatch".to_string());
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn for_test(mode: impl Into<String>, proof_bytes: usize) -> Self {
        Self {
            mode: mode.into(),
            proof_bytes,
            context_hash: [0u8; 32],
            _sealed: (),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test_with_context(
        mode: impl Into<String>,
        proof_bytes: usize,
        ctx: &RollupZkVerifyContext<'_>,
    ) -> Self {
        Self {
            mode: mode.into(),
            proof_bytes,
            context_hash: rollup_zk_context_hash(ctx),
            _sealed: (),
        }
    }
}

/// Result returned when L1 cryptographically verifies a rollup block ZK proof.
#[derive(Debug)]
pub struct VerifiedRollupZk {
    pub mode: String,
    pub proof_bytes: usize,
    pub batch_words: Vec<u32>,
    pub new_state_words: Vec<u32>,
    token: VerifiedRollupZkToken,
}

impl PartialEq for VerifiedRollupZk {
    fn eq(&self, other: &Self) -> bool {
        self.mode == other.mode
            && self.proof_bytes == other.proof_bytes
            && self.batch_words == other.batch_words
            && self.new_state_words == other.new_state_words
    }
}
impl Eq for VerifiedRollupZk {}

impl VerifiedRollupZk {
    pub fn token(&self) -> &VerifiedRollupZkToken {
        &self.token
    }
}

/// Build and validate the canonical `ligerito-vm` `Statement` from L1 context + proof metadata.
#[allow(clippy::too_many_arguments)]
pub fn build_rollup_vm_statement(
    ctx: &RollupZkVerifyContext<'_>,
    program: &Program,
    num_cycles: usize,
    advice_words: usize,
    prev_state_words: &[u32],
    new_state_words: &[u32],
    batch_words: &[u32],
    expected_final_regs: [u32; 32],
) -> Result<Statement, String> {
    if program.instrs.is_empty() || program.instrs.len() > MAX_ROLLUP_PROGRAM_INSTRS {
        return Err(format!(
            "program instruction count {} out of bounds (1..={MAX_ROLLUP_PROGRAM_INSTRS})",
            program.instrs.len()
        ));
    }
    for ins in &program.instrs {
        ins.validate()
            .map_err(|e| format!("invalid program instruction: {e}"))?;
    }
    if num_cycles == 0 || !num_cycles.is_power_of_two() || num_cycles > MAX_ROLLUP_VM_CYCLES {
        return Err(format!(
            "num_cycles {num_cycles} must be power of two in 1..={MAX_ROLLUP_VM_CYCLES}"
        ));
    }
    if advice_words > MAX_ROLLUP_ADVICE_WORDS {
        return Err(format!(
            "advice_words {advice_words} exceeds max {MAX_ROLLUP_ADVICE_WORDS}"
        ));
    }
    if prev_state_words.len() > MAX_ROLLUP_STATE_WORDS {
        return Err(format!(
            "state_words {} exceeds max {MAX_ROLLUP_STATE_WORDS}",
            prev_state_words.len()
        ));
    }
    if prev_state_words.len() != new_state_words.len() {
        return Err("prev_state_words and new_state_words length mismatch".to_string());
    }
    if batch_words.len() > MAX_ROLLUP_BATCH_WORDS {
        return Err(format!(
            "batch_words {} exceeds max {MAX_ROLLUP_BATCH_WORDS}",
            batch_words.len()
        ));
    }

    let program_digest = program.program_digest();
    let program_digest_hex = hex::encode(program_digest);
    if program_digest_hex != ctx.expected_program_id_hex.trim().to_ascii_lowercase() {
        return Err(format!(
            "program_id mismatch: proof={program_digest_hex}, expected={}",
            ctx.expected_program_id_hex
        ));
    }

    let prev_root_hex = zk_state_root_hex(prev_state_words);
    if prev_root_hex != ctx.expected_prev_state_root_hex.trim().to_ascii_lowercase() {
        return Err(format!(
            "prev_state_root mismatch: proof={prev_root_hex}, expected={}",
            ctx.expected_prev_state_root_hex
        ));
    }

    let new_root_hex = zk_state_root_hex(new_state_words);
    if new_root_hex != ctx.new_state_root_hex.trim().to_ascii_lowercase() {
        return Err(format!(
            "new_state_root mismatch: proof={new_root_hex}, expected={}",
            ctx.new_state_root_hex
        ));
    }

    let da_hex = zk_da_blob_hash_hex(batch_words);
    if da_hex != ctx.da_blob_hash_hex.trim().to_ascii_lowercase() {
        return Err(format!(
            "da_blob_hash mismatch: proof={da_hex}, expected={}",
            ctx.da_blob_hash_hex
        ));
    }

    let total_delta_micro = sum_settlement_deltas_checked(ctx.settlement_deltas)?;
    if total_delta_micro > ctx.remaining_cap_micro {
        return Err(format!(
            "total_delta_micro {total_delta_micro} exceeds remaining cap {}",
            ctx.remaining_cap_micro
        ));
    }

    if ctx.new_consumed_inbox_seq < ctx.prev_consumed_inbox_seq {
        return Err(format!(
            "new_consumed_inbox_seq {} < prev_consumed_inbox_seq {}",
            ctx.new_consumed_inbox_seq, ctx.prev_consumed_inbox_seq
        ));
    }
    let expected_inbox_count = ctx.new_consumed_inbox_seq - ctx.prev_consumed_inbox_seq;
    if ctx.consumed_inbox_entries.len() as u64 != expected_inbox_count {
        return Err(format!(
            "consumed_inbox_entries len {} != expected {expected_inbox_count}",
            ctx.consumed_inbox_entries.len()
        ));
    }
    if ctx.consumed_inbox_entries.len() > MAX_STRUCTURED_INBOX_ENTRIES {
        return Err(format!(
            "consumed_inbox_entries len {} exceeds max {MAX_STRUCTURED_INBOX_ENTRIES}",
            ctx.consumed_inbox_entries.len()
        ));
    }

    let delta_lo = total_delta_micro as u32;
    let delta_hi = (total_delta_micro >> 32) as u32;
    let inbox_seq_lo = ctx.new_consumed_inbox_seq as u32;
    let inbox_seq_hi = (ctx.new_consumed_inbox_seq >> 32) as u32;
    let has_gov_update = ctx.next_program_id_hex.is_some() || ctx.next_collators.is_some();
    if expected_final_regs[0] != 0
        || expected_final_regs[10] != 1
        || expected_final_regs[11] != delta_lo
        || expected_final_regs[12] != delta_hi
        || expected_final_regs[13] != u32::from(has_gov_update)
        || expected_final_regs[14] != inbox_seq_lo
        || expected_final_regs[15] != inbox_seq_hi
    {
        return Err(
            "VM final register ABI check failed (require x0=0, x10=1, x11=delta_lo, x12=delta_hi, x13=gov_consent, x14=new_inbox_seq_lo, x15=new_inbox_seq_hi)"
                .to_string(),
        );
    }

    let header = build_header_words(
        ctx.chain_id,
        ctx.rollup_id,
        ctx.rollup_height,
        total_delta_micro,
        ctx.remaining_cap_micro,
        prev_state_words.len(),
        batch_words.len(),
        ctx.settlement_deltas,
        ctx.next_program_id_hex,
        ctx.next_collators,
        ctx.prev_consumed_inbox_seq,
        ctx.new_consumed_inbox_seq,
        ctx.consumed_inbox_entries,
    );
    let inbox_words = build_inbox_words(ctx.consumed_inbox_entries);
    let deltas_words = build_deltas_words(ctx.settlement_deltas);

    let mut initial_regs = [0u32; 32];
    initial_regs[1] = HEADER_BASE;
    initial_regs[2] = STATE_BASE;
    initial_regs[3] = BATCH_BASE;
    initial_regs[4] = ADVICE_BASE;
    initial_regs[5] = INBOX_BASE;
    initial_regs[6] = DELTAS_BASE;

    let mut init_ram = Vec::with_capacity(
        HEADER_WORDS + prev_state_words.len() + batch_words.len() + inbox_words.len() + deltas_words.len(),
    );
    let mut final_ram = Vec::with_capacity(
        HEADER_WORDS + new_state_words.len() + batch_words.len() + inbox_words.len() + deltas_words.len(),
    );
    for (i, &w) in header.iter().enumerate() {
        let addr = HEADER_BASE + (i as u32) * 4;
        init_ram.push((addr, w));
        final_ram.push((addr, w));
    }
    for (i, (&pw, &nw)) in prev_state_words.iter().zip(new_state_words.iter()).enumerate() {
        let addr = STATE_BASE + (i as u32) * 4;
        init_ram.push((addr, pw));
        final_ram.push((addr, nw));
    }
    for (i, &w) in batch_words.iter().enumerate() {
        let addr = BATCH_BASE + (i as u32) * 4;
        init_ram.push((addr, w));
        final_ram.push((addr, w));
    }
    for (i, &w) in inbox_words.iter().enumerate() {
        let addr = INBOX_BASE + (i as u32) * 4;
        init_ram.push((addr, w));
        final_ram.push((addr, w));
    }
    for (i, &w) in deltas_words.iter().enumerate() {
        let addr = DELTAS_BASE + (i as u32) * 4;
        init_ram.push((addr, w));
        final_ram.push((addr, w));
    }
    if !init_ram.windows(2).all(|w| w[0].0 < w[1].0)
        || !final_ram.windows(2).all(|w| w[0].0 < w[1].0)
    {
        return Err("rollup VM RAM regions overlap or are out of order".to_string());
    }

    let stmt = Statement {
        program_digest,
        num_cycles,
        initial_regs,
        public_initial_ram: init_ram,
        expected_final_regs,
        expected_public_final_ram: final_ram,
        advice_base_addr: ADVICE_BASE,
        advice_words,
    };
    stmt.validate(program)
        .map_err(|e| format!("invalid rollup VM statement: {e}"))?;
    Ok(stmt)
}

/// Cryptographically verify a serialized [`RollupZkProof`] against L1-authoritative block context.
pub fn verify_rollup_zk_proof(
    ctx: &RollupZkVerifyContext<'_>,
    proof_bytes: &[u8],
    policy: AdmissionPolicy,
) -> Result<VerifiedRollupZk, String> {
    if proof_bytes.is_empty() {
        return Err("empty rollup ZK proof".to_string());
    }
    if proof_bytes.len() > MAX_ROLLUP_ZK_PROOF_BYTES {
        return Err(format!(
            "rollup ZK proof exceeds max {MAX_ROLLUP_ZK_PROOF_BYTES} bytes (got {})",
            proof_bytes.len()
        ));
    }
    let decoded: RollupZkProof = penumbra_pq_pool::postcard_from_bytes_exact(proof_bytes)
        .map_err(|e| format!("failed to decode rollup ZK proof: {e:?}"))?;
    match decoded {
        RollupZkProof::LigeritoRv32i(p) => {
            let stmt = build_rollup_vm_statement(
                ctx,
                &p.program,
                p.num_cycles,
                p.advice_words,
                &p.prev_state_words,
                &p.new_state_words,
                &p.batch_words,
                p.expected_final_regs,
            )?;
            let mode_str = match p.vm_proof.mode {
                ZkMode::Fast => "ligerito-rv32i-fast",
                ZkMode::Hvzk => "ligerito-rv32i-hvzk",
            };
            let ok = verify_vm(&p.program, &stmt, &p.vm_proof, policy)
                .map_err(|e| format!("ligerito-vm verify error: {e}"))?;
            if !ok {
                return Err("ligerito-vm ZK proof verification failed".to_string());
            }
            let token = VerifiedRollupZkToken {
                mode: mode_str.to_string(),
                proof_bytes: proof_bytes.len(),
                context_hash: rollup_zk_context_hash(ctx),
                _sealed: (),
            };
            Ok(VerifiedRollupZk {
                mode: mode_str.to_string(),
                proof_bytes: proof_bytes.len(),
                batch_words: p.batch_words,
                new_state_words: p.new_state_words,
                token,
            })
        }
    }
}

/// Simulate an RV32I program under `PENUMBRA_ROLLUP_VM_ABI_V1` to capture `(new_state_words, final_regs)`.
/// This mirrors `ligerito_vm::execute` semantics strictly for prover-side statement construction;
/// soundness is always enforced by `ligerito_vm::prove_vm` and `ligerito_vm::verify_vm`.
#[allow(clippy::too_many_arguments)]
pub fn simulate_rollup_vm(
    program: &Program,
    num_cycles: usize,
    rollup_height: u64,
    remaining_cap_micro: u64,
    settlement_deltas: &[SettlementDelta],
    next_program_id_hex: Option<&str>,
    next_collators: Option<&[CollatorEntry]>,
    prev_state_words: &[u32],
    batch_words: &[u32],
    private_advice: &[u32],
) -> Result<(Vec<u32>, [u32; 32]), String> {
    simulate_rollup_vm_with_inbox(
        program,
        num_cycles,
        rollup_height,
        remaining_cap_micro,
        settlement_deltas,
        next_program_id_hex,
        next_collators,
        0,
        0,
        &[],
        prev_state_words,
        batch_words,
        private_advice,
    )
}

/// Simulate an RV32I program under `PENUMBRA_ROLLUP_VM_ABI_V1` with explicit L1 inbox inputs.
#[allow(clippy::too_many_arguments)]
pub fn simulate_rollup_vm_with_domain_and_inbox(
    chain_id: &str,
    rollup_id: &str,
    program: &Program,
    num_cycles: usize,
    rollup_height: u64,
    remaining_cap_micro: u64,
    settlement_deltas: &[SettlementDelta],
    next_program_id_hex: Option<&str>,
    next_collators: Option<&[CollatorEntry]>,
    prev_consumed_inbox_seq: u64,
    new_consumed_inbox_seq: u64,
    consumed_inbox_entries: &[RollupInboxEntry],
    prev_state_words: &[u32],
    batch_words: &[u32],
    private_advice: &[u32],
) -> Result<(Vec<u32>, [u32; 32]), String> {
    if consumed_inbox_entries.len() > MAX_STRUCTURED_INBOX_ENTRIES {
        return Err(format!(
            "consumed_inbox_entries len {} exceeds max {MAX_STRUCTURED_INBOX_ENTRIES}",
            consumed_inbox_entries.len()
        ));
    }
    let total_delta_micro = sum_settlement_deltas_checked(settlement_deltas)?;
    let header = build_header_words(
        chain_id,
        rollup_id,
        rollup_height,
        total_delta_micro,
        remaining_cap_micro,
        prev_state_words.len(),
        batch_words.len(),
        settlement_deltas,
        next_program_id_hex,
        next_collators,
        prev_consumed_inbox_seq,
        new_consumed_inbox_seq,
        consumed_inbox_entries,
    );
    let inbox_words = build_inbox_words(consumed_inbox_entries);
    let deltas_words = build_deltas_words(settlement_deltas);
    let mut regs = [0u32; 32];
    regs[1] = HEADER_BASE;
    regs[2] = STATE_BASE;
    regs[3] = BATCH_BASE;
    regs[4] = ADVICE_BASE;
    regs[5] = INBOX_BASE;
    regs[6] = DELTAS_BASE;

    let mut ram: BTreeMap<u32, u32> = BTreeMap::new();
    for (i, &w) in header.iter().enumerate() {
        ram.insert(HEADER_BASE + (i as u32) * 4, w);
    }
    for (i, &w) in prev_state_words.iter().enumerate() {
        ram.insert(STATE_BASE + (i as u32) * 4, w);
    }
    for (i, &w) in batch_words.iter().enumerate() {
        ram.insert(BATCH_BASE + (i as u32) * 4, w);
    }
    for (i, &w) in inbox_words.iter().enumerate() {
        ram.insert(INBOX_BASE + (i as u32) * 4, w);
    }
    for (i, &w) in deltas_words.iter().enumerate() {
        ram.insert(DELTAS_BASE + (i as u32) * 4, w);
    }
    for (i, &w) in private_advice.iter().enumerate() {
        ram.insert(ADVICE_BASE + (i as u32) * 4, w);
    }

    let mut pc: u32 = 0;
    let mut halted = false;
    for t in 0..num_cycles {
        let instr = if halted {
            Instr::Halt
        } else {
            let idx = (pc / 4) as usize;
            if pc & 3 != 0 || idx >= program.instrs.len() {
                return Err(format!("pc out of bounds at cycle {t}: {pc:#x}"));
            }
            program.instrs[idx]
        };
        let d = instr.decode();
        let rs1 = regs[d.rs1 as usize];
        let rs2 = regs[d.rs2 as usize];
        let imm_u = d.imm;
        let imm_s = d.imm as i32;
        let mut next_pc = pc.wrapping_add(4);
        let mut write_val = 0u32;

        match instr {
            Instr::Add { .. } => write_val = rs1.wrapping_add(rs2),
            Instr::Sub { .. } => write_val = rs1.wrapping_sub(rs2),
            Instr::Xor { .. } => write_val = rs1 ^ rs2,
            Instr::Or { .. } => write_val = rs1 | rs2,
            Instr::And { .. } => write_val = rs1 & rs2,
            Instr::Sll { .. } => write_val = rs1 << (rs2 & 31),
            Instr::Srl { .. } => write_val = rs1 >> (rs2 & 31),
            Instr::Sra { .. } => write_val = ((rs1 as i32) >> (rs2 & 31)) as u32,
            Instr::Slt { .. } => write_val = u32::from((rs1 as i32) < (rs2 as i32)),
            Instr::Sltu { .. } => write_val = u32::from(rs1 < rs2),
            Instr::Addi { .. } => write_val = rs1.wrapping_add(imm_u),
            Instr::Xori { .. } => write_val = rs1 ^ imm_u,
            Instr::Ori { .. } => write_val = rs1 | imm_u,
            Instr::Andi { .. } => write_val = rs1 & imm_u,
            Instr::Slli { .. } => write_val = rs1 << (imm_u & 31),
            Instr::Srli { .. } => write_val = rs1 >> (imm_u & 31),
            Instr::Srai { .. } => write_val = ((rs1 as i32) >> (imm_u & 31)) as u32,
            Instr::Slti { .. } => write_val = u32::from((rs1 as i32) < imm_s),
            Instr::Sltiu { .. } => write_val = u32::from(rs1 < imm_u),
            Instr::Lui { .. } => write_val = imm_u,
            Instr::Beq { .. } => {
                if rs1 == rs2 {
                    next_pc = pc.wrapping_add(imm_u);
                }
            }
            Instr::Bne { .. } => {
                if rs1 != rs2 {
                    next_pc = pc.wrapping_add(imm_u);
                }
            }
            Instr::Blt { .. } => {
                if (rs1 as i32) < (rs2 as i32) {
                    next_pc = pc.wrapping_add(imm_u);
                }
            }
            Instr::Bge { .. } => {
                if (rs1 as i32) >= (rs2 as i32) {
                    next_pc = pc.wrapping_add(imm_u);
                }
            }
            Instr::Bltu { .. } => {
                if rs1 < rs2 {
                    next_pc = pc.wrapping_add(imm_u);
                }
            }
            Instr::Bgeu { .. } => {
                if rs1 >= rs2 {
                    next_pc = pc.wrapping_add(imm_u);
                }
            }
            Instr::Jal { .. } => {
                write_val = pc.wrapping_add(4);
                next_pc = pc.wrapping_add(imm_u);
            }
            Instr::Jalr { .. } => {
                write_val = pc.wrapping_add(4);
                next_pc = rs1.wrapping_add(imm_u) & !1;
            }
            Instr::Lw { .. } => {
                let addr = rs1.wrapping_add(imm_u);
                if addr & 3 != 0 {
                    return Err(format!("unaligned Lw at cycle {t}: {addr:#x}"));
                }
                write_val = *ram
                    .get(&addr)
                    .ok_or_else(|| format!("uninitialized Lw at cycle {t}: {addr:#x}"))?;
            }
            Instr::Sw { .. } => {
                let addr = rs1.wrapping_add(imm_u);
                if addr & 3 != 0 || !ram.contains_key(&addr) {
                    return Err(format!("invalid Sw at cycle {t}: {addr:#x}"));
                }
                ram.insert(addr, rs2);
            }
            Instr::Halt => {
                halted = true;
                next_pc = pc;
            }
        }
        if instr.writes_rd() && d.rd != 0 {
            regs[d.rd as usize] = write_val;
        }
        regs[0] = 0;
        pc = next_pc;
    }
    if !halted {
        return Err(format!("program did not halt within {num_cycles} cycles"));
    }

    let mut new_state = Vec::with_capacity(prev_state_words.len());
    for i in 0..prev_state_words.len() {
        new_state.push(ram[&(STATE_BASE + (i as u32) * 4)]);
    }
    Ok((new_state, regs))
}

/// Simulate an RV32I program with explicit L1 inbox inputs (default domain for unit helpers).
#[allow(clippy::too_many_arguments)]
pub fn simulate_rollup_vm_with_inbox(
    program: &Program,
    num_cycles: usize,
    rollup_height: u64,
    remaining_cap_micro: u64,
    settlement_deltas: &[SettlementDelta],
    next_program_id_hex: Option<&str>,
    next_collators: Option<&[CollatorEntry]>,
    prev_consumed_inbox_seq: u64,
    new_consumed_inbox_seq: u64,
    consumed_inbox_entries: &[RollupInboxEntry],
    prev_state_words: &[u32],
    batch_words: &[u32],
    private_advice: &[u32],
) -> Result<(Vec<u32>, [u32; 32]), String> {
    simulate_rollup_vm_with_domain_and_inbox(
        "",
        "",
        program,
        num_cycles,
        rollup_height,
        remaining_cap_micro,
        settlement_deltas,
        next_program_id_hex,
        next_collators,
        prev_consumed_inbox_seq,
        new_consumed_inbox_seq,
        consumed_inbox_entries,
        prev_state_words,
        batch_words,
        private_advice,
    )
}

/// Prove one rollup block transition using `ligerito-vm` under `PENUMBRA_ROLLUP_VM_ABI_V1`.
/// Returns `(proof, postcard_serialized_bytes)`.
#[allow(clippy::too_many_arguments)]
pub fn prove_rollup_zk_block(
    ctx: &RollupZkVerifyContext<'_>,
    program: Program,
    num_cycles: usize,
    prev_state_words: Vec<u32>,
    new_state_words: Vec<u32>,
    batch_words: Vec<u32>,
    private_advice: &[u32],
    expected_final_regs: [u32; 32],
    mode: ZkMode,
    policy: AdmissionPolicy,
    grind_bits: u32,
) -> Result<(RollupZkProof, Vec<u8>), String> {
    let stmt = build_rollup_vm_statement(
        ctx,
        &program,
        num_cycles,
        private_advice.len(),
        &prev_state_words,
        &new_state_words,
        &batch_words,
        expected_final_regs,
    )?;
    let vm_proof = prove_vm(&program, &stmt, private_advice, mode, policy, grind_bits)
        .map_err(|e| format!("ligerito-vm prove error: {e}"))?;
    let proof = RollupZkProof::LigeritoRv32i(LigeritoRollupProof {
        program,
        num_cycles,
        advice_words: private_advice.len(),
        prev_state_words,
        new_state_words,
        batch_words,
        expected_final_regs,
        vm_proof,
    });
    let bytes =
        postcard::to_allocvec(&proof).map_err(|e| format!("encode rollup ZK proof: {e:?}"))?;
    if bytes.len() > MAX_ROLLUP_ZK_PROOF_BYTES {
        return Err(format!(
            "encoded rollup ZK proof ({} B) exceeds L1 limit ({MAX_ROLLUP_ZK_PROOF_BYTES} B)",
            bytes.len()
        ));
    }
    Ok((proof, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_counter_program() -> Program {
        // Increments state[0] by batch[0], checks total_delta_lo == batch[0], total_delta_hi == 0,
        // and sets x10 = 1, x11 = delta_lo, x12 = 0.
        Program::new(vec![
            Instr::Lw { rd: 5, rs1: 2, offset: 0 }, // state[0]
            Instr::Lw { rd: 6, rs1: 3, offset: 0 }, // batch[0]
            Instr::Lw { rd: 7, rs1: 1, offset: HDR_OFF_DELTA_LO },
            Instr::Lw { rd: 8, rs1: 1, offset: HDR_OFF_DELTA_HI },
            Instr::Bne { rs1: 6, rs2: 7, offset: 32 }, // -> fail (0x30)
            Instr::Bne { rs1: 8, rs2: 0, offset: 28 }, // -> fail (0x30)
            Instr::Add { rd: 9, rs1: 5, rs2: 6 },
            Instr::Sw { rs1: 2, rs2: 9, offset: 0 },
            Instr::Addi { rd: 10, rs1: 0, imm: 1 },
            Instr::Add { rd: 11, rs1: 7, rs2: 0 },
            Instr::Add { rd: 12, rs1: 8, rs2: 0 },
            Instr::Add { rd: 13, rs1: 0, rs2: 0 }, // no governance consent
            Instr::Halt, // 0x30
        ])
        .unwrap()
    }

    #[test]
    fn honest_hvzk_proof_verifies_and_all_forgeries_fail() {
        let prog = test_counter_program();
        let prog_hex = hex::encode(prog.program_digest());
        let prev_state = vec![10u32];
        let batch = vec![25u32];
        let deltas = vec![SettlementDelta {
            recipient_pq_addr: "penumbra21testrecipient".to_string(),
            denom: "USDC".to_string(),
            amount_micro: 25,
            memo: "test-payout".to_string(),
            recipient_ek_hex: None,
        }];
        let (new_state, final_regs) = simulate_rollup_vm_with_domain_and_inbox(
            "penumbra-2-test",
            "test-rollup",
            &prog,
            32,
            1,
            1_000,
            &deltas,
            None,
            None,
            0,
            0,
            &[],
            &prev_state,
            &batch,
            &[42u32],
        )
        .unwrap();
        assert_eq!(new_state, vec![35u32]);
        assert_eq!(final_regs[10], 1);
        assert_eq!(final_regs[11], 25);
        assert_eq!(final_regs[12], 0);

        let prev_root = zk_state_root_hex(&prev_state);
        let new_root = zk_state_root_hex(&new_state);
        let da_hash = zk_da_blob_hash_hex(&batch);

        let ctx = RollupZkVerifyContext {
            chain_id: "penumbra-2-test",
            rollup_id: "test-rollup",
            expected_program_id_hex: &prog_hex,
            expected_prev_state_root_hex: &prev_root,
            new_state_root_hex: &new_root,
            da_blob_hash_hex: &da_hash,
            rollup_height: 1,
            remaining_cap_micro: 1_000,
            settlement_deltas: &deltas,
            next_program_id_hex: None,
            next_collators: None,
            prev_consumed_inbox_seq: 0,
            new_consumed_inbox_seq: 0,
            consumed_inbox_entries: &[],
        };

        let (_, proof_bytes) = prove_rollup_zk_block(
            &ctx,
            prog,
            32,
            prev_state,
            new_state,
            batch,
            &[42u32],
            final_regs,
            ZkMode::Hvzk,
            AdmissionPolicy::Release128,
            12,
        )
        .unwrap();

        // 1. Honest proof verifies cleanly under Release128.
        let ok = verify_rollup_zk_proof(&ctx, &proof_bytes, AdmissionPolicy::Release128).unwrap();
        assert_eq!(ok.mode, "ligerito-rv32i-hvzk");
        assert!(ok.proof_bytes > 50_000);

        // 2. Tampered settlement delta amount (+1 micro) MUST be rejected.
        let mut bad_amt_deltas = deltas.clone();
        bad_amt_deltas[0].amount_micro += 1;
        let mut bad_ctx = ctx.clone();
        bad_ctx.settlement_deltas = &bad_amt_deltas;
        assert!(verify_rollup_zk_proof(&bad_ctx, &proof_bytes, AdmissionPolicy::Release128).is_err());

        // 3. Tampered settlement delta recipient MUST be rejected.
        let mut bad_recip_deltas = deltas.clone();
        bad_recip_deltas[0].recipient_pq_addr = "penumbra21attacker".to_string();
        let mut bad_ctx = ctx.clone();
        bad_ctx.settlement_deltas = &bad_recip_deltas;
        assert!(verify_rollup_zk_proof(&bad_ctx, &proof_bytes, AdmissionPolicy::Release128).is_err());

        // 4. Tampered new_state_root_hex MUST be rejected.
        let fake_root = hex::encode([0xEEu8; 32]);
        let mut bad_ctx = ctx.clone();
        bad_ctx.new_state_root_hex = &fake_root;
        assert!(verify_rollup_zk_proof(&bad_ctx, &proof_bytes, AdmissionPolicy::Release128).is_err());

        // 5. Wrong expected_program_id_hex MUST be rejected.
        let fake_prog = hex::encode([0x99u8; 32]);
        let mut bad_ctx = ctx.clone();
        bad_ctx.expected_program_id_hex = &fake_prog;
        assert!(verify_rollup_zk_proof(&bad_ctx, &proof_bytes, AdmissionPolicy::Release128).is_err());

        // 6. Corrupted vm_proof bytes MUST be rejected.
        let mut corrupted = proof_bytes.clone();
        let mid = corrupted.len() / 2;
        corrupted[mid] ^= 0xFF;
        assert!(verify_rollup_zk_proof(&ctx, &corrupted, AdmissionPolicy::Release128).is_err());

        // 7. Governance hijack attempt (smuggling next_program_id_hex without x13 == 1) MUST be rejected.
        let evil_prog = hex::encode([0x77u8; 32]);
        let mut hijack_ctx = ctx.clone();
        hijack_ctx.next_program_id_hex = Some(&evil_prog);
        assert!(verify_rollup_zk_proof(&hijack_ctx, &proof_bytes, AdmissionPolicy::Release128).is_err());

        // 8. Inbox cursor hijack attempt (advancing consumed_inbox_seq without x14 consent) MUST be rejected.
        let fake_inbox = vec![RollupInboxEntry {
            seq: 1,
            sender_pq_addr: "penumbra2_alice".into(),
            denom: "USDC".into(),
            amount_micro: 100,
            memo: "dep".into(),
            deposited_l1_height: 10,
            deposit_tx_hash: "tx1".into(),
            force_exited: false,
            sender_ek_hex: None,
        }];
        let mut bad_inbox_ctx = ctx.clone();
        bad_inbox_ctx.new_consumed_inbox_seq = 1;
        bad_inbox_ctx.consumed_inbox_entries = &fake_inbox;
        assert!(verify_rollup_zk_proof(&bad_inbox_ctx, &proof_bytes, AdmissionPolicy::Release128).is_err());

        // 9. Cross-rollup replay attempt MUST be rejected.
        let mut cross_ctx = ctx.clone();
        cross_ctx.rollup_id = "other-rollup";
        assert!(verify_rollup_zk_proof(&cross_ctx, &proof_bytes, AdmissionPolicy::Release128).is_err());

        // 10. Cross-chain replay attempt MUST be rejected.
        let mut cross_chain_ctx = ctx.clone();
        cross_chain_ctx.chain_id = "penumbra-2-mainnet";
        assert!(verify_rollup_zk_proof(&cross_chain_ctx, &proof_bytes, AdmissionPolicy::Release128).is_err());
    }

    #[test]
    fn max_state_words_128_does_not_overlap_batch_region() {
        let prog = Program::new(vec![
            Instr::Addi { rd: 10, rs1: 0, imm: 1 },
            Instr::Halt,
        ])
        .unwrap();
        let prog_hex = hex::encode(prog.program_digest());
        let state = vec![7u32; MAX_ROLLUP_STATE_WORDS];
        let batch = vec![9u32; 4];
        let state_root = zk_state_root_hex(&state);
        let da_hash = zk_da_blob_hash_hex(&batch);
        let mut final_regs = [0u32; 32];
        final_regs[1] = HEADER_BASE;
        final_regs[2] = STATE_BASE;
        final_regs[3] = BATCH_BASE;
        final_regs[4] = ADVICE_BASE;
        final_regs[5] = INBOX_BASE;
        final_regs[6] = DELTAS_BASE;
        final_regs[10] = 1;
        let ctx = RollupZkVerifyContext {
            chain_id: "penumbra-2-test",
            rollup_id: "max-state",
            expected_program_id_hex: &prog_hex,
            expected_prev_state_root_hex: &state_root,
            new_state_root_hex: &state_root,
            da_blob_hash_hex: &da_hash,
            rollup_height: 1,
            remaining_cap_micro: 0,
            settlement_deltas: &[],
            next_program_id_hex: None,
            next_collators: None,
            prev_consumed_inbox_seq: 0,
            new_consumed_inbox_seq: 0,
            consumed_inbox_entries: &[],
        };
        assert!(build_rollup_vm_statement(&ctx, &prog, 16, 0, &state, &state, &batch, final_regs).is_ok());
    }

    #[test]
    fn inbox_hash_and_x14_consent_verified_end_to_end() {
        let prog = Program::new(vec![
            Instr::Lw { rd: 5, rs1: 1, offset: HDR_OFF_NEW_INBOX_SEQ },
            Instr::Lw { rd: 6, rs1: 1, offset: HDR_OFF_INBOX_COUNT },
            Instr::Addi { rd: 7, rs1: 0, imm: 1 },
            Instr::Bne { rs1: 5, rs2: 7, offset: 24 }, // -> fail
            Instr::Bne { rs1: 6, rs2: 7, offset: 20 }, // -> fail
            Instr::Addi { rd: 10, rs1: 0, imm: 1 },
            Instr::Add { rd: 11, rs1: 0, rs2: 0 },
            Instr::Add { rd: 12, rs1: 0, rs2: 0 },
            Instr::Add { rd: 13, rs1: 0, rs2: 0 },
            Instr::Add { rd: 14, rs1: 5, rs2: 0 }, // x14 = new_consumed_inbox_seq
            Instr::Halt,
        ])
        .unwrap();
        let prog_hex = hex::encode(prog.program_digest());
        let inbox = vec![RollupInboxEntry {
            seq: 1,
            sender_pq_addr: "penumbra2_alice".into(),
            denom: "USDC".into(),
            amount_micro: 250,
            memo: "deposit".into(),
            deposited_l1_height: 50,
            deposit_tx_hash: "tx-abc".into(),
            force_exited: false,
            sender_ek_hex: None,
        }];
        let prev_state = vec![0u32];
        let batch = vec![99u32, 100u32];
        let (new_state, final_regs) = simulate_rollup_vm_with_domain_and_inbox(
            "penumbra-2-test", "test-rollup", &prog, 32, 1, 500, &[], None, None, 0, 1, &inbox, &prev_state, &batch, &[],
        )
        .unwrap();
        assert_eq!(final_regs[10], 1);
        assert_eq!(final_regs[14], 1);

        let prev_root = zk_state_root_hex(&prev_state);
        let new_root = zk_state_root_hex(&new_state);
        let da_hash = zk_da_blob_hash_hex(&batch);
        let ctx = RollupZkVerifyContext {
            chain_id: "penumbra-2-test",
            rollup_id: "test-rollup",
            expected_program_id_hex: &prog_hex,
            expected_prev_state_root_hex: &prev_root,
            new_state_root_hex: &new_root,
            da_blob_hash_hex: &da_hash,
            rollup_height: 1,
            remaining_cap_micro: 500,
            settlement_deltas: &[],
            next_program_id_hex: None,
            next_collators: None,
            prev_consumed_inbox_seq: 0,
            new_consumed_inbox_seq: 1,
            consumed_inbox_entries: &inbox,
        };
        let (_, proof_bytes) = prove_rollup_zk_block(
            &ctx, prog, 32, prev_state, new_state, batch.clone(), &[], final_regs,
            ZkMode::Hvzk, AdmissionPolicy::Release128, 12,
        )
        .unwrap();
        let ok = verify_rollup_zk_proof(&ctx, &proof_bytes, AdmissionPolicy::Release128).unwrap();
        assert_eq!(ok.batch_words, batch);

        // Tampering with inbox deposit amount breaks HDR_OFF_INBOX_HASH -> rejected!
        let mut tampered = inbox.clone();
        tampered[0].amount_micro = 9999;
        let mut bad_ctx = ctx.clone();
        bad_ctx.consumed_inbox_entries = &tampered;
        assert!(verify_rollup_zk_proof(&bad_ctx, &proof_bytes, AdmissionPolicy::Release128).is_err());

        // Injecting or mutating sender_ek_hex / recipient_ek_hex changes ZK header commitments.
        let ek_hex = hex::encode([0x11u8; penumbra_pq_pool::memo::MLKEM768_EK_BYTES]);
        let mut ek_tampered = inbox.clone();
        ek_tampered[0].sender_ek_hex = Some(ek_hex.clone());
        let mut bad_ek_ctx = ctx.clone();
        bad_ek_ctx.consumed_inbox_entries = &ek_tampered;
        assert!(verify_rollup_zk_proof(&bad_ek_ctx, &proof_bytes, AdmissionPolicy::Release128).is_err());
        let d0 = vec![SettlementDelta {
            recipient_pq_addr: "addr".into(),
            denom: "UM".into(),
            amount_micro: 100,
            memo: "m".into(),
            recipient_ek_hex: None,
        }];
        let d1 = vec![SettlementDelta {
            recipient_ek_hex: Some(ek_hex),
            ..d0[0].clone()
        }];
        assert_ne!(zk_deltas_hash_words(&d0), zk_deltas_hash_words(&d1));
    }

    #[test]
    fn verified_rollup_zk_token_binds_full_context_and_inbox() {
        let inbox = vec![RollupInboxEntry {
            seq: 1,
            sender_pq_addr: "penumbra2_alice".into(),
            denom: "USDC".into(),
            amount_micro: 250,
            memo: "deposit".into(),
            deposited_l1_height: 50,
            deposit_tx_hash: "tx-abc".into(),
            force_exited: false,
            sender_ek_hex: None,
        }];
        let ctx = RollupZkVerifyContext {
            chain_id: "penumbra-2-test",
            rollup_id: "rollup-ctx",
            expected_program_id_hex: "0000000000000000000000000000000000000000000000000000000000000001",
            expected_prev_state_root_hex: "0000000000000000000000000000000000000000000000000000000000000002",
            new_state_root_hex: "0000000000000000000000000000000000000000000000000000000000000003",
            da_blob_hash_hex: "0000000000000000000000000000000000000000000000000000000000000004",
            rollup_height: 7,
            remaining_cap_micro: 500,
            settlement_deltas: &[],
            next_program_id_hex: None,
            next_collators: None,
            prev_consumed_inbox_seq: 0,
            new_consumed_inbox_seq: 1,
            consumed_inbox_entries: &inbox,
        };
        let tok = VerifiedRollupZkToken::for_test_with_context("ligerito-rv32i-hvzk", 1234, &ctx);
        assert!(tok.verify_context(&ctx).is_ok());
        assert_eq!(tok.context_hash(), rollup_zk_context_hash(&ctx));

        // Mutating consumed_inbox_entries changes zk_inbox_slice_hash_words -> rejected!
        let mut tampered_inbox = inbox.clone();
        tampered_inbox[0].amount_micro = 251;
        let mut bad_inbox_ctx = ctx.clone();
        bad_inbox_ctx.consumed_inbox_entries = &tampered_inbox;
        assert!(tok.verify_context(&bad_inbox_ctx).is_err());

        // Mutating chain_id or rollup_height -> rejected!
        let mut bad_chain = ctx.clone();
        bad_chain.chain_id = "other-chain";
        assert!(tok.verify_context(&bad_chain).is_err());
        let mut bad_height = ctx.clone();
        bad_height.rollup_height = 8;
        assert!(tok.verify_context(&bad_height).is_err());
    }
}
