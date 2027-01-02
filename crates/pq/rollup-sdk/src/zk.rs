//! ZK-proved Syndicate Rollup support (`ligerito-vm` RV32I HVZK proofs over `PENUMBRA_ROLLUP_VM_ABI_V2`).
//!
//! Provides:
//! - A label-resolved RV32I [`Asm`] builder for writing clean sovereign rollup STFs.
//! - Three real ZK-proved Syndicate Rollup programs:
//!   - [`embroidery_rsi_zk_program`]: exact 20% royalty floor (`5 * royalty <= price < 5 * (royalty + 1)`),
//!     256-bit recipient lock, 256-bit USDC denom lock, treasury cap check, overflow guards, and
//!     automatic RSI champion score promotion (`cand_score >= active_score + 100 bps`).
//!   - [`compute_market_zk_program`]: strict SLA drift slashing (if `measured_drift > max_drift`,
//!     payout MUST be `0` and `deltas.len() == 0`; else exact payout locked to host + USDC + cap).
//!   - [`inbox_vault_zk_program`]: reads authoritative L1 inbox entries directly from `INBOX_BASE`,
//!     rejects `force_exited` entries, enforces denom & recipient match, and emits `(x14, x15)`.
//! - Client-side helpers to register rollups and submit real `LigeritoRv32i`
//!   `ZkMode::Hvzk` `AdmissionPolicy::Release128` proofs to `/syndicates/rollups/submit-block`.

use std::collections::BTreeMap;

use base64::Engine as _;
use ligerito_vm::{AdmissionPolicy, Instr, Program, ZkMode};
use penumbra_consensus_simplex::syndicate_rollup::{
    compute_rollup_header_hash_v2, CollatorEntry, CollatorWotsKeypair, RollupBlockHeader,
    RollupInboxEntry, SettlementDelta,
};
use penumbra_consensus_simplex::syndicate_rollup_zk::{
    prove_rollup_zk_block, simulate_rollup_vm_with_domain_and_inbox, zk_da_blob_hash_hex,
    zk_governance_hash_words, zk_state_root_hex, RollupZkVerifyContext, HDR_OFF_CAP_HI,
    HDR_OFF_CAP_LO, HDR_OFF_DELTAS_LEN, HDR_OFF_DELTA_HI, HDR_OFF_DELTA_LO, HDR_OFF_DENOM_HASH,
    HDR_OFF_GOV_HASH, HDR_OFF_INBOX_COUNT, HDR_OFF_NEW_INBOX_SEQ, HDR_OFF_NEW_INBOX_SEQ_HI,
    HDR_OFF_PREV_INBOX_SEQ, HDR_OFF_PREV_INBOX_SEQ_HI, HDR_OFF_RECIP_HASH, INBOX_OFF_DENOM_HASH,
    INBOX_OFF_EFF_AMOUNT_HI, INBOX_OFF_EFF_AMOUNT_LO, INBOX_OFF_FLAGS, INBOX_OFF_SENDER_HASH,
};

/// Default execution budget (power-of-two cycles) for the built-in Syndicate ZK programs.
pub const DEFAULT_SYNDICATE_VM_CYCLES: usize = 128;
/// Default Fiat-Shamir query grinding difficulty under `AdmissionPolicy::Release128`.
pub const DEFAULT_SYNDICATE_GRIND_BITS: u32 = 12;

enum Pending {
    Raw(Instr),
    Beq { rs1: u8, rs2: u8, label: &'static str },
    Bne { rs1: u8, rs2: u8, label: &'static str },
    Bltu { rs1: u8, rs2: u8, label: &'static str },
    Bgeu { rs1: u8, rs2: u8, label: &'static str },
    Jal { rd: u8, label: &'static str },
}

/// Minimal label-resolved RV32I assembler for `ligerito-vm`.
pub struct Asm {
    ops: Vec<Pending>,
    labels: BTreeMap<&'static str, usize>,
}

impl Default for Asm {
    fn default() -> Self {
        Self::new()
    }
}

impl Asm {
    pub fn new() -> Self {
        Self {
            ops: Vec::new(),
            labels: BTreeMap::new(),
        }
    }

    pub fn label(&mut self, name: &'static str) {
        let prev = self.labels.insert(name, self.ops.len());
        assert!(prev.is_none(), "duplicate label '{name}'");
    }

    pub fn emit(&mut self, ins: Instr) {
        self.ops.push(Pending::Raw(ins));
    }

    pub fn beq(&mut self, rs1: u8, rs2: u8, label: &'static str) {
        self.ops.push(Pending::Beq { rs1, rs2, label });
    }

    pub fn bne(&mut self, rs1: u8, rs2: u8, label: &'static str) {
        self.ops.push(Pending::Bne { rs1, rs2, label });
    }

    pub fn bltu(&mut self, rs1: u8, rs2: u8, label: &'static str) {
        self.ops.push(Pending::Bltu { rs1, rs2, label });
    }

    pub fn bgeu(&mut self, rs1: u8, rs2: u8, label: &'static str) {
        self.ops.push(Pending::Bgeu { rs1, rs2, label });
    }

    pub fn jal(&mut self, rd: u8, label: &'static str) {
        self.ops.push(Pending::Jal { rd, label });
    }

    pub fn finish(self) -> Result<Program, String> {
        let mut instrs = Vec::with_capacity(self.ops.len());
        for (idx, op) in self.ops.into_iter().enumerate() {
            let offset_to = |label: &'static str| -> Result<i32, String> {
                let target = *self
                    .labels
                    .get(label)
                    .ok_or_else(|| format!("undefined label '{label}'"))?;
                Ok(((target as i64) - (idx as i64)) as i32 * 4)
            };
            let ins = match op {
                Pending::Raw(i) => i,
                Pending::Beq { rs1, rs2, label } => Instr::Beq {
                    rs1,
                    rs2,
                    offset: offset_to(label)?,
                },
                Pending::Bne { rs1, rs2, label } => Instr::Bne {
                    rs1,
                    rs2,
                    offset: offset_to(label)?,
                },
                Pending::Bltu { rs1, rs2, label } => Instr::Bltu {
                    rs1,
                    rs2,
                    offset: offset_to(label)?,
                },
                Pending::Bgeu { rs1, rs2, label } => Instr::Bgeu {
                    rs1,
                    rs2,
                    offset: offset_to(label)?,
                },
                Pending::Jal { rd, label } => Instr::Jal {
                    rd,
                    offset: offset_to(label)?,
                },
            };
            instrs.push(ins);
        }
        Program::new(instrs).map_err(|e| format!("invalid program: {e}"))
    }
}

/// Sovereign RV32I program for the **Embroidery RSI Guild** ZK rollup.
///
/// State (`STATE_BASE`, 12 words):
/// `[order_count, treasury_rev, royalties_paid, active_score_bps, author_hash[0..8]]`
///
/// Batch (`BATCH_BASE`, 2 words):
/// `[order_price_micro, candidate_score_bps]`
///
/// Private advice (`ADVICE_BASE`, 1 word):
/// `[royalty]` where the guest proves `royalty = floor(price / 5)` with zero overflow.
pub fn embroidery_rsi_zk_program(denom_hash: [u32; 8]) -> Result<Program, String> {
    let mut a = Asm::new();

    // Load batch inputs and private royalty witness.
    a.emit(Instr::Lw { rd: 5, rs1: 3, offset: 0 }); // x5 = price
    a.emit(Instr::Lw { rd: 6, rs1: 3, offset: 4 }); // x6 = candidate_score_bps
    a.emit(Instr::Lw { rd: 7, rs1: 4, offset: 0 }); // x7 = royalty (private advice)

    // Ensure 5 * royalty cannot overflow u32: royalty <= 0x3333_3333.
    a.emit(Instr::Lui { rd: 13, imm: 0x3333_3333 });
    a.bltu(13, 7, "fail");

    // Prove exact floor(price / 5): 5 * royalty <= price && price - 5 * royalty < 5.
    a.emit(Instr::Slli { rd: 14, rs1: 7, shamt: 2 }); // x14 = 4 * royalty
    a.emit(Instr::Add { rd: 14, rs1: 14, rs2: 7 }); // x14 = 5 * royalty
    a.bltu(5, 14, "fail");
    a.emit(Instr::Sub { rd: 15, rs1: 5, rs2: 14 }); // x15 = remainder
    a.emit(Instr::Addi { rd: 13, rs1: 0, imm: 5 });
    a.bgeu(15, 13, "fail");

    // Verify L1 settlement delta header matches exactly 1 payout of `royalty` (hi == 0).
    a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_DELTA_HI });
    a.bne(13, 0, "fail");
    a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_DELTA_LO });
    a.bne(13, 7, "fail");
    a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_DELTAS_LEN });
    a.emit(Instr::Addi { rd: 14, rs1: 0, imm: 1 });
    a.bne(13, 14, "fail");

    // Verify remaining treasury cap >= royalty.
    a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_CAP_HI });
    a.bne(13, 0, "cap_ok");
    a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_CAP_LO });
    a.bltu(13, 7, "fail");
    a.label("cap_ok");

    // Full 256-bit recipient lock: primary_recipient_hash[0..8] == state[4..12].
    for i in 0..8i32 {
        a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_RECIP_HASH + i * 4 });
        a.emit(Instr::Lw { rd: 14, rs1: 2, offset: 0x10 + i * 4 });
        a.bne(13, 14, "fail");
    }

    // Full 256-bit settlement denom lock (e.g., USDC): primary_denom_hash[0..8] == denom_hash[0..8].
    for i in 0..8 {
        a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_DENOM_HASH + (i as i32) * 4 });
        a.emit(Instr::Lui { rd: 14, imm: denom_hash[i] as i32 });
        a.bne(13, 14, "fail");
    }

    // Full 256-bit governance lock: reject ANY unapproved next_program_id / next_collators!
    let empty_gov = zk_governance_hash_words(None, None);
    for i in 0..8 {
        a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_GOV_HASH + (i as i32) * 4 });
        a.emit(Instr::Lui { rd: 14, imm: empty_gov[i] as i32 });
        a.bne(13, 14, "fail");
    }

    // state[0] += 1 (order_count)
    a.emit(Instr::Lw { rd: 13, rs1: 2, offset: 0 });
    a.emit(Instr::Addi { rd: 13, rs1: 13, imm: 1 });
    a.emit(Instr::Sw { rs1: 2, rs2: 13, offset: 0 });

    // state[1] += (price - royalty) (overflow-checked)
    a.emit(Instr::Sub { rd: 15, rs1: 5, rs2: 7 });
    a.emit(Instr::Lw { rd: 13, rs1: 2, offset: 4 });
    a.emit(Instr::Add { rd: 14, rs1: 13, rs2: 15 });
    a.bltu(14, 13, "fail");
    a.emit(Instr::Sw { rs1: 2, rs2: 14, offset: 4 });

    // state[2] += royalty (overflow-checked)
    a.emit(Instr::Lw { rd: 13, rs1: 2, offset: 8 });
    a.emit(Instr::Add { rd: 14, rs1: 13, rs2: 7 });
    a.bltu(14, 13, "fail");
    a.emit(Instr::Sw { rs1: 2, rs2: 14, offset: 8 });

    // Promote champion score iff candidate_score_bps >= active_score_bps + 100.
    a.emit(Instr::Lw { rd: 13, rs1: 2, offset: 12 });
    a.emit(Instr::Addi { rd: 14, rs1: 13, imm: 100 });
    a.bltu(14, 13, "no_promo");
    a.bltu(6, 14, "no_promo");
    a.emit(Instr::Sw { rs1: 2, rs2: 6, offset: 12 });
    a.label("no_promo");

    // Accept ABI: x10 = 1, x11 = royalty, x12 = 0, x13 = 0 (no gov), x14 = 0, x15 = 0 (no inbox).
    a.emit(Instr::Addi { rd: 10, rs1: 0, imm: 1 });
    a.emit(Instr::Add { rd: 11, rs1: 7, rs2: 0 });
    a.emit(Instr::Add { rd: 12, rs1: 0, rs2: 0 });
    a.emit(Instr::Add { rd: 13, rs1: 0, rs2: 0 });
    a.emit(Instr::Add { rd: 14, rs1: 0, rs2: 0 });
    a.emit(Instr::Add { rd: 15, rs1: 0, rs2: 0 });
    a.emit(Instr::Halt);

    a.label("fail");
    a.emit(Instr::Add { rd: 10, rs1: 0, rs2: 0 });
    a.emit(Instr::Halt);

    a.finish()
}

/// Sovereign RV32I program for the **Compute Market** ZK rollup.
///
/// State (`STATE_BASE`, 13 words):
/// `[settled_sessions, total_units, total_payout, max_drift_ppm, host_hash[0..8], max_unit_price_micro]`
///
/// Batch (`BATCH_BASE`, 3 words):
/// `[units_served, gross_payout_micro, measured_drift_ppm]`
///
/// Enforces strict SLA drift slashing AND unit-price cap:
/// - If `measured_drift_ppm > max_drift_ppm`: `payout = 0` and `deltas.len() == 0`.
/// - Otherwise: `gross_payout_micro <= units_served * max_unit_price_micro` (exact u32/u64-safe
///   shift-and-add loop), `payout = gross_payout_micro`, `deltas.len() == 1`, locked to host & denom.
pub fn compute_market_zk_program(denom_hash: [u32; 8]) -> Result<Program, String> {
    let mut a = Asm::new();

    a.emit(Instr::Lw { rd: 5, rs1: 3, offset: 0 }); // x5 = units_served
    a.emit(Instr::Lw { rd: 6, rs1: 3, offset: 4 }); // x6 = gross_payout_micro
    a.emit(Instr::Lw { rd: 7, rs1: 3, offset: 8 }); // x7 = measured_drift_ppm
    a.emit(Instr::Lw { rd: 8, rs1: 2, offset: 12 }); // x8 = max_drift_ppm

    // Branch to SLA slash path if measured_drift_ppm > max_drift_ppm.
    a.bltu(8, 7, "slashed");

    // Verify gross_payout_micro <= units_served * max_unit_price_micro (state[12]).
    a.emit(Instr::Lw { rd: 19, rs1: 2, offset: 0x30 }); // x19 = max_unit_price_micro
    a.emit(Instr::Add { rd: 17, rs1: 0, rs2: 0 }); // x17 = acc (product lo)
    a.emit(Instr::Add { rd: 18, rs1: 5, rs2: 0 }); // x18 = shifted units_served
    a.label("mul_loop");
    a.beq(19, 0, "mul_done");
    a.emit(Instr::Andi { rd: 20, rs1: 19, imm: 1 });
    a.beq(20, 0, "mul_skip_add");
    a.emit(Instr::Add { rd: 21, rs1: 17, rs2: 18 });
    a.bltu(21, 17, "mul_ok"); // product >= 2^32 > u32::MAX >= gross_payout_micro
    a.emit(Instr::Add { rd: 17, rs1: 21, rs2: 0 });
    a.label("mul_skip_add");
    a.emit(Instr::Srli { rd: 19, rs1: 19, shamt: 1 });
    a.beq(19, 0, "mul_done");
    a.emit(Instr::Slli { rd: 21, rs1: 18, shamt: 1 });
    a.bltu(21, 18, "mul_ok"); // remaining shifted term * x19 >= 2^32 > gross_payout_micro
    a.emit(Instr::Add { rd: 18, rs1: 21, rs2: 0 });
    a.jal(0, "mul_loop");
    a.label("mul_done");
    a.bltu(17, 6, "fail");
    a.label("mul_ok");

    // SLA passed: require delta == (0, gross_payout), deltas_len == 1, cap >= gross_payout.
    a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_DELTA_HI });
    a.bne(13, 0, "fail");
    a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_DELTA_LO });
    a.bne(13, 6, "fail");
    a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_DELTAS_LEN });
    a.emit(Instr::Addi { rd: 14, rs1: 0, imm: 1 });
    a.bne(13, 14, "fail");

    a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_CAP_HI });
    a.bne(13, 0, "cap_ok");
    a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_CAP_LO });
    a.bltu(13, 6, "fail");
    a.label("cap_ok");

    // Full 256-bit host recipient lock & denom lock.
    for i in 0..8i32 {
        a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_RECIP_HASH + i * 4 });
        a.emit(Instr::Lw { rd: 14, rs1: 2, offset: 0x10 + i * 4 });
        a.bne(13, 14, "fail");
    }
    for i in 0..8 {
        a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_DENOM_HASH + (i as i32) * 4 });
        a.emit(Instr::Lui { rd: 14, imm: denom_hash[i] as i32 });
        a.bne(13, 14, "fail");
    }

    a.emit(Instr::Add { rd: 9, rs1: 6, rs2: 0 }); // x9 = payout = gross_payout
    a.jal(0, "update_state");

    // SLA failed: payout MUST be 0 and deltas_len MUST be 0.
    a.label("slashed");
    a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_DELTA_HI });
    a.bne(13, 0, "fail");
    a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_DELTA_LO });
    a.bne(13, 0, "fail");
    a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_DELTAS_LEN });
    a.bne(13, 0, "fail");
    a.emit(Instr::Add { rd: 9, rs1: 0, rs2: 0 }); // x9 = payout = 0

    a.label("update_state");
    // Full 256-bit governance lock on BOTH SLA pass and slash paths.
    let empty_gov = zk_governance_hash_words(None, None);
    for i in 0..8 {
        a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_GOV_HASH + (i as i32) * 4 });
        a.emit(Instr::Lui { rd: 14, imm: empty_gov[i] as i32 });
        a.bne(13, 14, "fail");
    }
    // state[0] += 1 (settled_sessions)
    a.emit(Instr::Lw { rd: 13, rs1: 2, offset: 0 });
    a.emit(Instr::Addi { rd: 13, rs1: 13, imm: 1 });
    a.emit(Instr::Sw { rs1: 2, rs2: 13, offset: 0 });

    // state[1] += units_served (overflow-checked)
    a.emit(Instr::Lw { rd: 13, rs1: 2, offset: 4 });
    a.emit(Instr::Add { rd: 14, rs1: 13, rs2: 5 });
    a.bltu(14, 13, "fail");
    a.emit(Instr::Sw { rs1: 2, rs2: 14, offset: 4 });

    // state[2] += payout (overflow-checked)
    a.emit(Instr::Lw { rd: 13, rs1: 2, offset: 8 });
    a.emit(Instr::Add { rd: 14, rs1: 13, rs2: 9 });
    a.bltu(14, 13, "fail");
    a.emit(Instr::Sw { rs1: 2, rs2: 14, offset: 8 });

    a.emit(Instr::Addi { rd: 10, rs1: 0, imm: 1 });
    a.emit(Instr::Add { rd: 11, rs1: 9, rs2: 0 });
    a.emit(Instr::Add { rd: 12, rs1: 0, rs2: 0 });
    a.emit(Instr::Add { rd: 13, rs1: 0, rs2: 0 });
    a.emit(Instr::Add { rd: 14, rs1: 0, rs2: 0 });
    a.emit(Instr::Add { rd: 15, rs1: 0, rs2: 0 });
    a.emit(Instr::Halt);

    a.label("fail");
    a.emit(Instr::Add { rd: 10, rs1: 0, rs2: 0 });
    a.emit(Instr::Halt);

    a.finish()
}

/// Sovereign RV32I program for a **funded-vault inbox rollup**.
///
/// Reads authoritative L1 inbox fields directly from `INBOX_BASE` (`x5`):
/// - Enforces `prev_inbox_seq_hi == 0`, `new_inbox_seq_hi == 0`, `new_seq == prev_seq + 1`, `inbox_count == 1`
/// - Rejects any `force_exited` entry (`flags != 0`)
/// - Uses L1-populated `eff_amount_lo` (never proposer-supplied `BATCH_BASE`) as deposit amount
/// - Enforces `payout <= eff_amount_lo`, `deltas_len == 1`, `delta_lo == payout`, `delta_hi == 0`, `cap >= payout`
/// - Enforces full 256-bit denom match (`INBOX_OFF_DENOM_HASH == HDR_OFF_DENOM_HASH == denom_hash`)
/// - Enforces full 256-bit recipient authorization (`HDR_OFF_RECIP_HASH == INBOX_OFF_SENDER_HASH`)
/// - Locks governance (`HDR_OFF_GOV_HASH == empty_gov`)
/// - Emits `x14 = new_inbox_seq_lo, x15 = 0`.
///
/// State (`STATE_BASE`, 3 words): `[last_inbox_seq, total_credited_lo, total_credited_hi]`
/// Batch (`BATCH_BASE`, 1 word): `[payout_amount_micro]` (or `[ignored, payout_amount_micro]` if 2 words)
pub fn inbox_vault_zk_program(denom_hash: [u32; 8]) -> Result<Program, String> {
    let mut a = Asm::new();

    // Preserve x5 (INBOX_BASE) in x16 before using scratch registers.
    a.emit(Instr::Add { rd: 16, rs1: 5, rs2: 0 });

    a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_PREV_INBOX_SEQ_HI });
    a.bne(13, 0, "fail");
    a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_NEW_INBOX_SEQ_HI });
    a.bne(13, 0, "fail");

    a.emit(Instr::Lw { rd: 17, rs1: 1, offset: HDR_OFF_PREV_INBOX_SEQ });
    a.emit(Instr::Lw { rd: 6, rs1: 1, offset: HDR_OFF_NEW_INBOX_SEQ });
    a.emit(Instr::Lw { rd: 7, rs1: 1, offset: HDR_OFF_INBOX_COUNT });
    a.emit(Instr::Addi { rd: 13, rs1: 17, imm: 1 });
    a.bne(6, 13, "fail");
    a.emit(Instr::Addi { rd: 13, rs1: 0, imm: 1 });
    a.bne(7, 13, "fail");

    // Reject force-exited inbox entries (flags != 0).
    a.emit(Instr::Lw { rd: 13, rs1: 16, offset: INBOX_OFF_FLAGS });
    a.bne(13, 0, "fail");

    // Read L1-authoritative effective deposit amount (never trust BATCH_BASE for deposit amount!).
    a.emit(Instr::Lw { rd: 13, rs1: 16, offset: INBOX_OFF_EFF_AMOUNT_HI });
    a.bne(13, 0, "fail");
    a.emit(Instr::Lw { rd: 8, rs1: 16, offset: INBOX_OFF_EFF_AMOUNT_LO });

    // Read requested payout amount from BATCH_BASE[0].
    a.emit(Instr::Lw { rd: 9, rs1: 3, offset: 0 });
    a.bltu(8, 9, "fail"); // payout <= L1 eff_amount_lo

    // Verify L1 settlement delta header: exactly 1 delta of `payout_amount_micro`.
    a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_DELTAS_LEN });
    a.emit(Instr::Addi { rd: 14, rs1: 0, imm: 1 });
    a.bne(13, 14, "fail");
    a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_DELTA_HI });
    a.bne(13, 0, "fail");
    a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_DELTA_LO });
    a.bne(13, 9, "fail");
    a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_CAP_HI });
    a.bne(13, 0, "cap_ok");
    a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_CAP_LO });
    a.bltu(13, 9, "fail");
    a.label("cap_ok");

    // Full 256-bit denom lock: header == inbox == pinned denom_hash.
    for i in 0..8 {
        let off = (i as i32) * 4;
        a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_DENOM_HASH + off });
        a.emit(Instr::Lui { rd: 14, imm: denom_hash[i] as i32 });
        a.bne(13, 14, "fail");
        a.emit(Instr::Lw { rd: 13, rs1: 16, offset: INBOX_OFF_DENOM_HASH + off });
        a.bne(13, 14, "fail");
    }

    // Full 256-bit recipient lock: settlement recipient == L1 inbox sender.
    for i in 0..8 {
        let off = (i as i32) * 4;
        a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_RECIP_HASH + off });
        a.emit(Instr::Lw { rd: 14, rs1: 16, offset: INBOX_OFF_SENDER_HASH + off });
        a.bne(13, 14, "fail");
    }

    // Full 256-bit governance lock.
    let empty_gov = zk_governance_hash_words(None, None);
    for i in 0..8 {
        a.emit(Instr::Lw { rd: 13, rs1: 1, offset: HDR_OFF_GOV_HASH + (i as i32) * 4 });
        a.emit(Instr::Lui { rd: 14, imm: empty_gov[i] as i32 });
        a.bne(13, 14, "fail");
    }

    // Update state[0] = new_inbox_seq, (state[1], state[2]) += eff_amount_lo (64-bit checked).
    a.emit(Instr::Sw { rs1: 2, rs2: 6, offset: 0 });
    a.emit(Instr::Lw { rd: 13, rs1: 2, offset: 4 });
    a.emit(Instr::Add { rd: 14, rs1: 13, rs2: 8 });
    a.emit(Instr::Sltu { rd: 15, rs1: 14, rs2: 13 }); // carry bit
    a.emit(Instr::Sw { rs1: 2, rs2: 14, offset: 4 });
    a.emit(Instr::Lw { rd: 13, rs1: 2, offset: 8 });
    a.emit(Instr::Add { rd: 14, rs1: 13, rs2: 15 });
    a.bltu(14, 13, "fail");
    a.emit(Instr::Sw { rs1: 2, rs2: 14, offset: 8 });

    // Accept ABI: x10=1, x11=payout, x12=0, x13=0, x14=new_inbox_seq_lo, x15=0.
    a.emit(Instr::Addi { rd: 10, rs1: 0, imm: 1 });
    a.emit(Instr::Add { rd: 11, rs1: 9, rs2: 0 });
    a.emit(Instr::Add { rd: 12, rs1: 0, rs2: 0 });
    a.emit(Instr::Add { rd: 13, rs1: 0, rs2: 0 });
    a.emit(Instr::Add { rd: 14, rs1: 6, rs2: 0 });
    a.emit(Instr::Add { rd: 15, rs1: 0, rs2: 0 });
    a.emit(Instr::Halt);

    a.label("fail");
    a.emit(Instr::Add { rd: 10, rs1: 0, rs2: 0 });
    a.emit(Instr::Halt);

    a.finish()
}

/// Prepared ZK-proved rollup block payload ready for HTTP submission to `/syndicates/rollups/submit-block`.
pub struct PreparedZkBlock {
    pub new_state_words: Vec<u32>,
    pub body: serde_json::Value,
    pub proof_bytes: usize,
}

/// Simulate, prove (`ZkMode::Hvzk`, `AdmissionPolicy::Release128`), WOTS+C-sign, and build the
/// JSON payload for one ZK-proved Syndicate Rollup block.
#[allow(clippy::too_many_arguments)]
pub fn prepare_zk_rollup_block(
    chain_id: &str,
    rollup_id: &str,
    rollup_height: u64,
    l1_height: u64,
    remaining_cap_micro: u64,
    program: Program,
    num_cycles: usize,
    prev_state_words: &[u32],
    batch_words: &[u32],
    private_advice: &[u32],
    settlement_deltas: Vec<SettlementDelta>,
    next_program_id_hex: Option<String>,
    next_collators: Option<Vec<CollatorEntry>>,
    collator_id: &str,
    collator_kp: &CollatorWotsKeypair,
    wots_slot: u32,
) -> Result<PreparedZkBlock, String> {
    let prog_hex = hex::encode(program.program_digest());
    let prev_root = zk_state_root_hex(prev_state_words);
    let da_hash = zk_da_blob_hash_hex(batch_words);

    let (new_state_words, final_regs) = simulate_rollup_vm_with_domain_and_inbox(
        chain_id,
        rollup_id,
        &program,
        num_cycles,
        rollup_height,
        remaining_cap_micro,
        &settlement_deltas,
        next_program_id_hex.as_deref(),
        next_collators.as_deref(),
        0,
        0,
        &[],
        prev_state_words,
        batch_words,
        private_advice,
    )?;
    if final_regs[10] != 1 {
        return Err("guest RV32I program rejected transition (x10 != 1)".to_string());
    }
    let new_root = zk_state_root_hex(&new_state_words);

    let ctx = RollupZkVerifyContext {
        chain_id,
        rollup_id,
        expected_program_id_hex: &prog_hex,
        expected_prev_state_root_hex: &prev_root,
        new_state_root_hex: &new_root,
        da_blob_hash_hex: &da_hash,
        rollup_height,
        remaining_cap_micro,
        settlement_deltas: &settlement_deltas,
        next_program_id_hex: next_program_id_hex.as_deref(),
        next_collators: next_collators.as_deref(),
        prev_consumed_inbox_seq: 0,
        new_consumed_inbox_seq: 0,
        consumed_inbox_entries: &[],
    };

    let (_, proof_bytes) = prove_rollup_zk_block(
        &ctx,
        program,
        num_cycles,
        prev_state_words.to_vec(),
        new_state_words.clone(),
        batch_words.to_vec(),
        private_advice,
        final_regs,
        ZkMode::Hvzk,
        AdmissionPolicy::Release128,
        DEFAULT_SYNDICATE_GRIND_BITS,
    )?;

    let hh = compute_rollup_header_hash_v2(
        chain_id,
        rollup_id,
        rollup_height,
        l1_height,
        &prev_root,
        &new_root,
        &da_hash,
        &prog_hex,
        collator_id,
        &settlement_deltas,
        next_program_id_hex.as_deref(),
        next_collators.as_deref(),
        0,
    );
    let sig = collator_kp
        .sign_header(wots_slot, &hh)
        .map_err(|e| e.to_string())?;
    let proof_b64 = base64::engine::general_purpose::STANDARD.encode(&proof_bytes);
    let proof_len = proof_bytes.len();

    let body = serde_json::json!({
        "rollup_id": rollup_id,
        "rollup_height": rollup_height,
        "l1_height": l1_height,
        "prev_state_root_hex": prev_root,
        "new_state_root_hex": new_root,
        "da_blob_hash_hex": da_hash,
        "program_id_hex": prog_hex,
        "collator_id": collator_id,
        "settlement_deltas": settlement_deltas,
        "sig": sig,
        "zk_proof_b64": proof_b64,
        "next_program_id_hex": next_program_id_hex,
        "next_collators": next_collators,
    });

    Ok(PreparedZkBlock {
        new_state_words,
        body,
        proof_bytes: proof_len,
    })
}

/// Simulate and prove a **JAM-style permissionless fallback** block with no collator key or sig.
///
/// Any unbonded builder who reconstructed `prev_state_words` from L1 ZODA DA can call this once
/// `permissionless_fallback_open == true` to keep a `zk_required` Syndicate Rollup live forever.
#[allow(clippy::too_many_arguments)]
pub fn prepare_permissionless_zk_block(
    chain_id: &str,
    rollup_id: &str,
    rollup_height: u64,
    l1_height: u64,
    remaining_cap_micro: u64,
    program: Program,
    num_cycles: usize,
    prev_state_words: &[u32],
    batch_words: &[u32],
    private_advice: &[u32],
    settlement_deltas: Vec<SettlementDelta>,
    prev_consumed_inbox_seq: u64,
    new_consumed_inbox_seq: u64,
    consumed_inbox_entries: &[RollupInboxEntry],
    builder_id: &str,
) -> Result<PreparedZkBlock, String> {
    let prog_hex = hex::encode(program.program_digest());
    let prev_root = zk_state_root_hex(prev_state_words);
    let da_hash = zk_da_blob_hash_hex(batch_words);

    let (new_state_words, final_regs) = simulate_rollup_vm_with_domain_and_inbox(
        chain_id,
        rollup_id,
        &program,
        num_cycles,
        rollup_height,
        remaining_cap_micro,
        &settlement_deltas,
        None,
        None,
        prev_consumed_inbox_seq,
        new_consumed_inbox_seq,
        consumed_inbox_entries,
        prev_state_words,
        batch_words,
        private_advice,
    )?;
    if final_regs[10] != 1 {
        return Err("guest RV32I program rejected transition (x10 != 1)".to_string());
    }
    let new_root = zk_state_root_hex(&new_state_words);

    let ctx = RollupZkVerifyContext {
        chain_id,
        rollup_id,
        expected_program_id_hex: &prog_hex,
        expected_prev_state_root_hex: &prev_root,
        new_state_root_hex: &new_root,
        da_blob_hash_hex: &da_hash,
        rollup_height,
        remaining_cap_micro,
        settlement_deltas: &settlement_deltas,
        next_program_id_hex: None,
        next_collators: None,
        prev_consumed_inbox_seq,
        new_consumed_inbox_seq,
        consumed_inbox_entries,
    };

    let (_, proof_bytes) = prove_rollup_zk_block(
        &ctx,
        program,
        num_cycles,
        prev_state_words.to_vec(),
        new_state_words.clone(),
        batch_words.to_vec(),
        private_advice,
        final_regs,
        ZkMode::Hvzk,
        AdmissionPolicy::Release128,
        DEFAULT_SYNDICATE_GRIND_BITS,
    )?;
    let proof_b64 = base64::engine::general_purpose::STANDARD.encode(&proof_bytes);
    let proof_len = proof_bytes.len();

    let body = serde_json::json!({
        "rollup_id": rollup_id,
        "rollup_height": rollup_height,
        "l1_height": l1_height,
        "prev_state_root_hex": prev_root,
        "new_state_root_hex": new_root,
        "da_blob_hash_hex": da_hash,
        "program_id_hex": prog_hex,
        "collator_id": builder_id,
        "settlement_deltas": settlement_deltas,
        "zk_proof_b64": proof_b64,
        "consumed_inbox_seq": new_consumed_inbox_seq,
        "permissionless_fallback": true,
    });

    Ok(PreparedZkBlock {
        new_state_words,
        body,
        proof_bytes: proof_len,
    })
}

/// Submit a pre-built ZK-proved block JSON payload to `/syndicates/rollups/submit-block`.
pub async fn submit_zk_rollup_block(
    http: &reqwest::Client,
    rpc_url: &str,
    body: &serde_json::Value,
) -> Result<RollupBlockHeader, String> {
    let val = submit_zk_rollup_block_raw(http, rpc_url, body).await?;
    serde_json::from_value(val["header"].clone()).map_err(|e| format!("header decode: {e}"))
}

/// Submit a pre-built ZK-proved block and return the full L1 response JSON
/// (including `l1_block_height`, `zoda_root`, and `header`).
pub async fn submit_zk_rollup_block_raw(
    http: &reqwest::Client,
    rpc_url: &str,
    body: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let url = format!(
        "{}/syndicates/rollups/submit-block",
        rpc_url.trim_end_matches('/')
    );
    let resp = http
        .post(&url)
        .json(body)
        .send()
        .await
        .map_err(|e| format!("submit-block HTTP: {e}"))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("submit-block body: {e}"))?;
    if !status.is_success() {
        return Err(format!("submit-block HTTP {status}: {text}"));
    }
    let val: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("submit-block JSON: {e}"))?;
    if val["ok"].as_bool() != Some(true) {
        return Err(format!("submit-block rejected: {val}"));
    }
    Ok(val)
}

/// Fetch proof-verified on-chain DA batch words stored by L1 for `(rollup_id, rollup_height)`.
pub async fn fetch_rollup_da_batch(
    http: &reqwest::Client,
    rpc_url: &str,
    rollup_id: &str,
    rollup_height: u64,
) -> Result<serde_json::Value, String> {
    let url = format!(
        "{}/syndicates/rollups/{}/da/{}",
        rpc_url.trim_end_matches('/'),
        rollup_id.trim(),
        rollup_height
    );
    let resp = http
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("fetch DA batch HTTP: {e}"))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("fetch DA batch body: {e}"))?;
    if !status.is_success() {
        return Err(format!("fetch DA batch HTTP {status}: {text}"));
    }
    serde_json::from_str(&text).map_err(|e| format!("fetch DA batch JSON: {e}"))
}

/// Deposit a shielded note into a rollup's keyless L1 vault and enqueue it in the monotonic inbox.
#[allow(clippy::too_many_arguments)]
pub async fn deposit_to_rollup_inbox(
    http: &reqwest::Client,
    rpc_url: &str,
    rollup_id: &str,
    sender_pq_addr: &str,
    denom: &str,
    amount_micro: u64,
    memo: &str,
    deposit_tx_hex: &str,
    deposit_note_hex: &str,
    deposit_output_index: usize,
) -> Result<serde_json::Value, String> {
    let url = format!(
        "{}/syndicates/rollups/deposit",
        rpc_url.trim_end_matches('/')
    );
    let body = serde_json::json!({
        "rollup_id": rollup_id,
        "sender_pq_addr": sender_pq_addr,
        "denom": denom,
        "amount_micro": amount_micro,
        "memo": memo,
        "deposit_tx_hex": deposit_tx_hex,
        "deposit_note_hex": deposit_note_hex,
        "deposit_output_index": deposit_output_index,
    });
    let resp = http
        .post(&url)
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("deposit inbox HTTP: {e}"))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("deposit inbox body: {e}"))?;
    if !status.is_success() {
        return Err(format!("deposit inbox HTTP {status}: {text}"));
    }
    serde_json::from_str(&text).map_err(|e| format!("deposit inbox JSON: {e}"))
}

/// Trigger a censorship-resistant L1 escape-hatch exit for a matured unconsumed inbox entry.
pub async fn force_exit_inbox(
    http: &reqwest::Client,
    rpc_url: &str,
    rollup_id: &str,
    inbox_seq: u64,
) -> Result<serde_json::Value, String> {
    let url = format!(
        "{}/syndicates/rollups/force-exit",
        rpc_url.trim_end_matches('/')
    );
    let body = serde_json::json!({
        "rollup_id": rollup_id,
        "inbox_seq": inbox_seq,
    });
    let resp = http
        .post(&url)
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("force-exit HTTP: {e}"))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("force-exit body: {e}"))?;
    if !status.is_success() {
        return Err(format!("force-exit HTTP {status}: {text}"));
    }
    serde_json::from_str(&text).map_err(|e| format!("force-exit JSON: {e}"))
}

/// Register a `zk_required: true` Syndicate Rollup from a compiled RV32I ELF32 binary.
#[allow(clippy::too_many_arguments)]
pub async fn register_elf_rollup(
    http: &reqwest::Client,
    rpc_url: &str,
    rollup_id: &str,
    slug: &str,
    share_token_id: &str,
    elf_bytes: &[u8],
    genesis_state_words: &[u32],
    initial_collators: Vec<CollatorEntry>,
    min_collator_bond_micro: u64,
    treasury_escrow_cap_micro: u64,
    require_funded_vault: bool,
    escape_hatch_delay_blocks: u64,
) -> Result<(Program, serde_json::Value), String> {
    let program = Program::from_elf(elf_bytes).map_err(|e| format!("ELF load failed: {e}"))?;
    let prog_hex = hex::encode(program.program_digest());
    let genesis_root = zk_state_root_hex(genesis_state_words);
    let url = format!(
        "{}/syndicates/rollups/register",
        rpc_url.trim_end_matches('/')
    );
    let body = serde_json::json!({
        "rollup_id": rollup_id,
        "slug": slug,
        "share_token_id": share_token_id,
        "program_id_hex": prog_hex,
        "genesis_state_root_hex": genesis_root,
        "min_collator_bond_micro": min_collator_bond_micro,
        "treasury_escrow_cap_micro": treasury_escrow_cap_micro,
        "require_funded_vault": require_funded_vault,
        "escape_hatch_delay_blocks": escape_hatch_delay_blocks,
        "initial_collators": initial_collators,
    });
    let resp = http
        .post(&url)
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("register elf rollup HTTP: {e}"))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("register elf rollup body: {e}"))?;
    if !status.is_success() {
        return Err(format!("register elf rollup HTTP {status}: {text}"));
    }
    let val: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("register elf rollup JSON: {e}"))?;
    Ok((program, val))
}

#[cfg(test)]
mod tests {
    use super::*;
    use penumbra_consensus_simplex::syndicate_rollup_zk::{
        verify_rollup_zk_proof, zk_denom_hash_words, zk_recipient_hash_words,
    };

    #[test]
    fn embroidery_rsi_zk_honest_promo_and_forgeries() {
        let usdc = zk_denom_hash_words("USDC");
        let author = "penumbra21rsi_author_gen1";
        let author_h = zk_recipient_hash_words(author);
        let prog = embroidery_rsi_zk_program(usdc).unwrap();
        assert!(prog.instrs.len() <= DEFAULT_SYNDICATE_VM_CYCLES);

        let prev_state = vec![
            0, 0, 0, 8_400,
            author_h[0], author_h[1], author_h[2], author_h[3],
            author_h[4], author_h[5], author_h[6], author_h[7],
        ];
        // $10.00 order ($2.00 royalty) + candidate score 8650 (+250 bps >= +100 bps -> promoted!)
        let batch = vec![10_000_000u32, 8_650u32];
        let deltas = vec![SettlementDelta {
            recipient_pq_addr: author.to_string(),
            denom: "USDC".to_string(),
            amount_micro: 2_000_000,
            memo: "rsi-royalty-zk".to_string(),
            recipient_ek_hex: None,
        }];

        let (new_state, final_regs) = simulate_rollup_vm_with_domain_and_inbox(
            "",
            "",
            &prog,
            DEFAULT_SYNDICATE_VM_CYCLES,
            1,
            500_000_000,
            &deltas,
            None,
            None,
            0,
            0,
            &[],
            &prev_state,
            &batch,
            &[2_000_000],
        )
        .unwrap();
        assert_eq!(final_regs[10], 1);
        assert_eq!(final_regs[11], 2_000_000);
        assert_eq!(new_state[0], 1); // order_count
        assert_eq!(new_state[1], 8_000_000); // treasury_rev
        assert_eq!(new_state[2], 2_000_000); // royalties_paid
        assert_eq!(new_state[3], 8_650); // promoted!

        let prog_hex = hex::encode(prog.program_digest());
        let prev_root = zk_state_root_hex(&prev_state);
        let new_root = zk_state_root_hex(&new_state);
        let da_hash = zk_da_blob_hash_hex(&batch);
        let ctx = RollupZkVerifyContext {
            chain_id: "",
            rollup_id: "",
            expected_program_id_hex: &prog_hex,
            expected_prev_state_root_hex: &prev_root,
            new_state_root_hex: &new_root,
            da_blob_hash_hex: &da_hash,
            rollup_height: 1,
            remaining_cap_micro: 500_000_000,
            settlement_deltas: &deltas,
            next_program_id_hex: None,
            next_collators: None,
            prev_consumed_inbox_seq: 0,
            new_consumed_inbox_seq: 0,
            consumed_inbox_entries: &[],
        };
        let (_, proof_bytes) = prove_rollup_zk_block(
            &ctx,
            prog.clone(),
            DEFAULT_SYNDICATE_VM_CYCLES,
            prev_state.clone(),
            new_state,
            batch.clone(),
            &[2_000_000],
            final_regs,
            ZkMode::Hvzk,
            AdmissionPolicy::Release128,
            DEFAULT_SYNDICATE_GRIND_BITS,
        )
        .unwrap();
        let verified =
            verify_rollup_zk_proof(&ctx, &proof_bytes, AdmissionPolicy::Release128).unwrap();
        assert_eq!(verified.mode, "ligerito-rv32i-hvzk");

        // Forged royalty (2_000_001 instead of 2_000_000) MUST be rejected by guest program.
        let mut bad_royalty = deltas.clone();
        bad_royalty[0].amount_micro = 2_000_001;
        let (_, bad_regs) = simulate_rollup_vm_with_domain_and_inbox(
            "",
            "",
            &prog,
            DEFAULT_SYNDICATE_VM_CYCLES,
            1,
            500_000_000,
            &bad_royalty,
            None,
            None,
            0,
            0,
            &[],
            &prev_state,
            &batch,
            &[2_000_001],
        )
        .unwrap();
        assert_eq!(bad_regs[10], 0);

        // Forged recipient address MUST be rejected by guest program.
        let mut bad_recip = deltas.clone();
        bad_recip[0].recipient_pq_addr = "penumbra21attacker".to_string();
        let (_, bad_r_regs) = simulate_rollup_vm_with_domain_and_inbox(
            "",
            "",
            &prog,
            DEFAULT_SYNDICATE_VM_CYCLES,
            1,
            500_000_000,
            &bad_recip,
            None,
            None,
            0,
            0,
            &[],
            &prev_state,
            &batch,
            &[2_000_000],
        )
        .unwrap();
        assert_eq!(bad_r_regs[10], 0);

        // Governance hijack attempt (smuggling next_program_id_hex) MUST be rejected by BOTH guest and L1!
        let evil_prog = hex::encode([0x77u8; 32]);
        let (_, bad_gov_regs) = simulate_rollup_vm_with_domain_and_inbox(
            "",
            "",
            &prog,
            DEFAULT_SYNDICATE_VM_CYCLES,
            1,
            500_000_000,
            &deltas,
            Some(&evil_prog),
            None,
            0,
            0,
            &[],
            &prev_state,
            &batch,
            &[2_000_000],
        )
        .unwrap();
        assert_eq!(bad_gov_regs[10], 0);
        let mut hijack_ctx = ctx.clone();
        hijack_ctx.next_program_id_hex = Some(&evil_prog);
        assert!(verify_rollup_zk_proof(&hijack_ctx, &proof_bytes, AdmissionPolicy::Release128).is_err());
    }

    #[test]
    fn compute_market_zk_sla_pass_drift_slash_and_forged_payout() {
        let usdc = zk_denom_hash_words("USDC");
        let host = "penumbra21gpu_host_0";
        let host_h = zk_recipient_hash_words(host);
        let prog = compute_market_zk_program(usdc).unwrap();
        assert!(prog.instrs.len() <= 256);

        let prev_state = vec![
            0, 0, 0, 15_000,
            host_h[0], host_h[1], host_h[2], host_h[3],
            host_h[4], host_h[5], host_h[6], host_h[7],
            45, // max_unit_price_micro (100_000 * 45 == 4_500_000)
        ];
        // 1. Honest SLA pass (drift 12_000 <= 15_000) -> pays gross_payout = 4_500_000.
        let batch_ok = vec![100_000u32, 4_500_000u32, 12_000u32];
        let deltas_ok = vec![SettlementDelta {
            recipient_pq_addr: host.to_string(),
            denom: "USDC".to_string(),
            amount_micro: 4_500_000,
            memo: "compute-sla-ok".to_string(),
            recipient_ek_hex: None,
        }];
        let (ns_ok, fr_ok) = simulate_rollup_vm_with_domain_and_inbox(
            "",
            "",
            &prog,
            256,
            1,
            250_000_000,
            &deltas_ok,
            None,
            None,
            0,
            0,
            &[],
            &prev_state,
            &batch_ok,
            &[],
        )
        .unwrap();
        assert_eq!(fr_ok[10], 1);
        assert_eq!(fr_ok[11], 4_500_000);
        assert_eq!(ns_ok[0], 1);
        assert_eq!(ns_ok[1], 100_000);
        assert_eq!(ns_ok[2], 4_500_000);

        // Over-billed payout (1 unit claiming 4_500_000 > 1 * 45) MUST be rejected in-guest!
        let batch_overbill = vec![1u32, 4_500_000u32, 0u32];
        let (_, fr_overbill) = simulate_rollup_vm_with_domain_and_inbox(
            "",
            "",
            &prog,
            256,
            1,
            250_000_000,
            &deltas_ok,
            None,
            None,
            0,
            0,
            &[],
            &prev_state,
            &batch_overbill,
            &[],
        )
        .unwrap();
        assert_eq!(fr_overbill[10], 0);

        let prog_hex = hex::encode(prog.program_digest());
        let pr = zk_state_root_hex(&prev_state);
        let nr = zk_state_root_hex(&ns_ok);
        let dh = zk_da_blob_hash_hex(&batch_ok);
        let ctx_ok = RollupZkVerifyContext {
            chain_id: "",
            rollup_id: "",
            expected_program_id_hex: &prog_hex,
            expected_prev_state_root_hex: &pr,
            new_state_root_hex: &nr,
            da_blob_hash_hex: &dh,
            rollup_height: 1,
            remaining_cap_micro: 250_000_000,
            settlement_deltas: &deltas_ok,
            next_program_id_hex: None,
            next_collators: None,
            prev_consumed_inbox_seq: 0,
            new_consumed_inbox_seq: 0,
            consumed_inbox_entries: &[],
        };
        let (_, proof_bytes) = prove_rollup_zk_block(
            &ctx_ok,
            prog.clone(),
            256,
            prev_state.clone(),
            ns_ok,
            batch_ok,
            &[],
            fr_ok,
            ZkMode::Hvzk,
            AdmissionPolicy::Release128,
            DEFAULT_SYNDICATE_GRIND_BITS,
        )
        .unwrap();
        assert!(verify_rollup_zk_proof(&ctx_ok, &proof_bytes, AdmissionPolicy::Release128).is_ok());

        // 2. Drift exceeded (20_000 > 15_000): 0 payout accepted.
        let batch_drift = vec![100_000u32, 4_500_000u32, 20_000u32];
        let (ns_slashed, fr_slashed) = simulate_rollup_vm_with_domain_and_inbox(
            "",
            "",
            &prog,
            256,
            1,
            250_000_000,
            &[],
            None,
            None,
            0,
            0,
            &[],
            &prev_state,
            &batch_drift,
            &[],
        )
        .unwrap();
        assert_eq!(fr_slashed[10], 1);
        assert_eq!(fr_slashed[11], 0);
        assert_eq!(ns_slashed[2], 0);

        // 3. Forged payout on drifted session MUST be rejected by guest program.
        let (_, fr_forged) = simulate_rollup_vm_with_domain_and_inbox(
            "",
            "",
            &prog,
            256,
            1,
            250_000_000,
            &deltas_ok,
            None,
            None,
            0,
            0,
            &[],
            &prev_state,
            &batch_drift,
            &[],
        )
        .unwrap();
        assert_eq!(fr_forged[10], 0);
    }

    #[test]
    fn inbox_vault_zk_program_verifies_and_blocks_forged_inbox() {
        let usdc = zk_denom_hash_words("USDC");
        let prog = inbox_vault_zk_program(usdc).unwrap();
        let inbox = vec![RollupInboxEntry {
            seq: 1,
            sender_pq_addr: "penumbra21alice".into(),
            denom: "USDC".into(),
            amount_micro: 1_000_000,
            memo: "vault-dep".into(),
            deposited_l1_height: 50,
            deposit_tx_hash: "0xdep1".into(),
            force_exited: false,
            sender_ek_hex: None,
        }];
        let prev_state = vec![0u32, 0u32, 0u32];
        let batch = vec![600_000u32];
        let deltas = vec![SettlementDelta {
            recipient_pq_addr: "penumbra21alice".into(),
            denom: "USDC".into(),
            amount_micro: 600_000,
            memo: "payout".into(),
            recipient_ek_hex: None,
        }];
        let (new_state, final_regs) = simulate_rollup_vm_with_domain_and_inbox(
            "penumbra-2-test",
            "inbox-r",
            &prog,
            256,
            1,
            1_000_000,
            &deltas,
            None,
            None,
            0,
            1,
            &inbox,
            &prev_state,
            &batch,
            &[],
        )
        .unwrap();
        assert_eq!(final_regs[10], 1);
        assert_eq!(final_regs[14], 1);
        assert_eq!(final_regs[15], 0);
        assert_eq!(new_state, vec![1, 1_000_000, 0]);

        let prog_hex = hex::encode(prog.program_digest());
        let pr = zk_state_root_hex(&prev_state);
        let nr = zk_state_root_hex(&new_state);
        let dh = zk_da_blob_hash_hex(&batch);
        let ctx = RollupZkVerifyContext {
            chain_id: "penumbra-2-test",
            rollup_id: "inbox-r",
            expected_program_id_hex: &prog_hex,
            expected_prev_state_root_hex: &pr,
            new_state_root_hex: &nr,
            da_blob_hash_hex: &dh,
            rollup_height: 1,
            remaining_cap_micro: 1_000_000,
            settlement_deltas: &deltas,
            next_program_id_hex: None,
            next_collators: None,
            prev_consumed_inbox_seq: 0,
            new_consumed_inbox_seq: 1,
            consumed_inbox_entries: &inbox,
        };
        let (_, proof_bytes) = prove_rollup_zk_block(
            &ctx,
            prog.clone(),
            256,
            prev_state.clone(),
            new_state,
            batch.clone(),
            &[],
            final_regs,
            ZkMode::Hvzk,
            AdmissionPolicy::Release128,
            DEFAULT_SYNDICATE_GRIND_BITS,
        )
        .unwrap();
        let ok = verify_rollup_zk_proof(&ctx, &proof_bytes, AdmissionPolicy::Release128).unwrap();
        assert_eq!(ok.batch_words, batch);

        // Honest re-execution against a smaller 42-micro deposit MUST reject 600_000 payout in-guest!
        let mut small_inbox = inbox.clone();
        small_inbox[0].amount_micro = 42;
        let (_, small_regs) = simulate_rollup_vm_with_domain_and_inbox(
            "penumbra-2-test",
            "inbox-r",
            &prog,
            256,
            1,
            1_000_000,
            &deltas,
            None,
            None,
            0,
            1,
            &small_inbox,
            &prev_state,
            &batch,
            &[],
        )
        .unwrap();
        assert_eq!(small_regs[10], 0);

        // Force-exited inbox entry MUST be rejected in-guest (prevents double credit)!
        let mut exited_inbox = inbox.clone();
        exited_inbox[0].force_exited = true;
        let (_, exited_regs) = simulate_rollup_vm_with_domain_and_inbox(
            "penumbra-2-test",
            "inbox-r",
            &prog,
            256,
            1,
            1_000_000,
            &deltas,
            None,
            None,
            0,
            1,
            &exited_inbox,
            &prev_state,
            &batch,
            &[],
        )
        .unwrap();
        assert_eq!(exited_regs[10], 0);

        // Redirected recipient (not inbox sender) MUST be rejected in-guest!
        let mut stolen_deltas = deltas.clone();
        stolen_deltas[0].recipient_pq_addr = "penumbra21attacker".into();
        let (_, stolen_regs) = simulate_rollup_vm_with_domain_and_inbox(
            "penumbra-2-test",
            "inbox-r",
            &prog,
            256,
            1,
            1_000_000,
            &stolen_deltas,
            None,
            None,
            0,
            1,
            &inbox,
            &prev_state,
            &batch,
            &[],
        )
        .unwrap();
        assert_eq!(stolen_regs[10], 0);
    }

    #[test]
    fn elf32_rollup_guest_executes_and_proves_under_abi_v2() {
        use ligerito_vm::{build_minimal_rv32i_elf, encode_rv32i_word, Instr};
        let guest = [
            Instr::Lw { rd: 5, rs1: 2, offset: 0 }, // state[0]
            Instr::Lw { rd: 6, rs1: 3, offset: 0 }, // batch[0]
            Instr::Add { rd: 7, rs1: 5, rs2: 6 },
            Instr::Sw { rs1: 2, rs2: 7, offset: 0 },
            Instr::Addi { rd: 10, rs1: 0, imm: 1 },
            Instr::Add { rd: 11, rs1: 0, rs2: 0 },
            Instr::Add { rd: 12, rs1: 0, rs2: 0 },
            Instr::Add { rd: 13, rs1: 0, rs2: 0 },
            Instr::Add { rd: 14, rs1: 0, rs2: 0 },
            Instr::Add { rd: 15, rs1: 0, rs2: 0 },
            Instr::Halt,
        ];
        let words: Vec<u32> = guest.iter().map(|&i| encode_rv32i_word(i).unwrap()).collect();
        let elf = build_minimal_rv32i_elf(&words);
        let prog = Program::from_elf(&elf).unwrap();
        let (ns, regs) = simulate_rollup_vm_with_domain_and_inbox(
            "", "", &prog, 32, 1, 0, &[], None, None, 0, 0, &[], &[10], &[32], &[],
        ).unwrap();
        assert_eq!(ns, vec![42]);
        assert_eq!(regs[10], 1);
    }

    #[test]
    fn prepared_zk_rollup_block_binds_chain_id_and_rejects_cross_chain() {
        use penumbra_consensus_simplex::syndicate_rollup_zk::{
            verify_rollup_zk_proof, zk_denom_hash_words, zk_recipient_hash_words,
        };
        use penumbra_pq_pool::{blake3_hash, PqSpendKey};

        let author = PqSpendKey::from_seed([0x61u8; 32])
            .address(0)
            .to_penumbra2_string();
        let usdc = zk_denom_hash_words("USDC");
        let prog = embroidery_rsi_zk_program(usdc).expect("program");
        let prog_hex = hex::encode(prog.program_digest());
        let ah = zk_recipient_hash_words(&author);
        let genesis = vec![0, 0, 0, 8_400, ah[0], ah[1], ah[2], ah[3], ah[4], ah[5], ah[6], ah[7]];
        let batch = vec![10_000_000u32, 8_650u32];
        let deltas = vec![SettlementDelta {
            recipient_pq_addr: author,
            denom: "USDC".to_string(),
            amount_micro: 2_000_000,
            memo: "cross-chain-test".to_string(),
            recipient_ek_hex: None,
        }];
        let seed = blake3_hash(b"zk-chain-bind-test", b"0");
        let kp = CollatorWotsKeypair::derive(&seed, 901, 0);

        let prepared = prepare_zk_rollup_block(
            "penumbra-2-chain-a",
            "emb-chain-test",
            1,
            10,
            50_000_000,
            prog.clone(),
            DEFAULT_SYNDICATE_VM_CYCLES,
            &genesis,
            &batch,
            &[2_000_000],
            deltas.clone(),
            None,
            None,
            "col-0",
            &kp,
            0,
        )
        .expect("prepare block for chain A");
        let proof_b64 = prepared.body["zk_proof_b64"].as_str().expect("proof b64");
        let proof_bytes = base64::engine::general_purpose::STANDARD
            .decode(proof_b64)
            .expect("decode proof");
        let prev_root = zk_state_root_hex(&genesis);
        let new_root = zk_state_root_hex(&prepared.new_state_words);
        let da_hash = zk_da_blob_hash_hex(&batch);

        let ctx_a = RollupZkVerifyContext {
            chain_id: "penumbra-2-chain-a",
            rollup_id: "emb-chain-test",
            expected_program_id_hex: &prog_hex,
            expected_prev_state_root_hex: &prev_root,
            new_state_root_hex: &new_root,
            da_blob_hash_hex: &da_hash,
            rollup_height: 1,
            remaining_cap_micro: 50_000_000,
            settlement_deltas: &deltas,
            next_program_id_hex: None,
            next_collators: None,
            prev_consumed_inbox_seq: 0,
            new_consumed_inbox_seq: 0,
            consumed_inbox_entries: &[],
        };
        assert!(verify_rollup_zk_proof(&ctx_a, &proof_bytes, AdmissionPolicy::Release128).is_ok());

        let ctx_b = RollupZkVerifyContext {
            chain_id: "penumbra-2-chain-b",
            ..ctx_a
        };
        assert!(
            verify_rollup_zk_proof(&ctx_b, &proof_bytes, AdmissionPolicy::Release128).is_err(),
            "proof bound to chain A must fail verification on chain B"
        );
    }
}
