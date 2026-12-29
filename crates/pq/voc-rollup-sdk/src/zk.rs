//! ZK-proved Syndicate Rollup support (`ligerito-vm` RV32I HVZK proofs over `PENUMBRA_ROLLUP_VM_ABI_V1`).
//!
//! Provides:
//! - A label-resolved RV32I [`Asm`] builder for writing clean sovereign rollup STFs.
//! - Two real ZK-proved Syndicate Rollup programs:
//!   - [`embroidery_rsi_zk_program`]: exact 20% royalty floor (`5 * royalty <= price < 5 * (royalty + 1)`),
//!     128-bit recipient lock, 128-bit USDC denom lock, treasury cap check, overflow guards, and
//!     automatic RSI champion score promotion (`cand_score >= active_score + 100 bps`).
//!   - [`compute_market_zk_program`]: strict SLA drift slashing (if `measured_drift > max_drift`,
//!     payout MUST be `0` and `deltas.len() == 0`; else exact payout locked to host + USDC + cap).
//! - Client-side helpers to register `zk_required: true` rollups and submit real `LigeritoRv32i`
//!   `ZkMode::Hvzk` `AdmissionPolicy::Release128` proofs to `/syndicates/rollups/submit-block`.

use std::collections::BTreeMap;

use base64::Engine as _;
use ligerito_vm::{AdmissionPolicy, Instr, Program, ZkMode};
use penumbra_consensus_simplex::voc_rollup::{
    compute_rollup_header_hash, CollatorEntry, CollatorWotsKeypair, RollupBlockHeader,
    SettlementDelta,
};
use penumbra_consensus_simplex::voc_rollup_zk::{
    prove_rollup_zk_block, simulate_rollup_vm, zk_da_blob_hash_hex, zk_governance_hash_words,
    zk_state_root_hex, RollupZkVerifyContext, HDR_OFF_CAP_HI, HDR_OFF_CAP_LO, HDR_OFF_DELTAS_LEN,
    HDR_OFF_DELTA_HI, HDR_OFF_DELTA_LO, HDR_OFF_DENOM_HASH, HDR_OFF_GOV_HASH, HDR_OFF_RECIP_HASH,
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
/// State (`STATE_BASE`, 8 words):
/// `[order_count, treasury_rev, royalties_paid, active_score_bps, author_hash[0..4]]`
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

    // Accept ABI: x10 = 1, x11 = royalty, x12 = 0, x13 = 0 (no gov transition).
    a.emit(Instr::Addi { rd: 10, rs1: 0, imm: 1 });
    a.emit(Instr::Add { rd: 11, rs1: 7, rs2: 0 });
    a.emit(Instr::Add { rd: 12, rs1: 0, rs2: 0 });
    a.emit(Instr::Add { rd: 13, rs1: 0, rs2: 0 });
    a.emit(Instr::Halt);

    a.label("fail");
    a.emit(Instr::Add { rd: 10, rs1: 0, rs2: 0 });
    a.emit(Instr::Halt);

    a.finish()
}

/// Sovereign RV32I program for the **Compute Market** ZK rollup.
///
/// State (`STATE_BASE`, 8 words):
/// `[settled_sessions, total_units, total_payout, max_drift_ppm, host_hash[0..4]]`
///
/// Batch (`BATCH_BASE`, 3 words):
/// `[units_served, gross_payout_micro, measured_drift_ppm]`
///
/// Enforces strict SLA drift slashing:
/// - If `measured_drift_ppm > max_drift_ppm`: `payout = 0` and `deltas.len() == 0`.
/// - Otherwise: `payout = gross_payout_micro`, `deltas.len() == 1`, locked to host & denom.
pub fn compute_market_zk_program(denom_hash: [u32; 8]) -> Result<Program, String> {
    let mut a = Asm::new();

    a.emit(Instr::Lw { rd: 5, rs1: 3, offset: 0 }); // x5 = units_served
    a.emit(Instr::Lw { rd: 6, rs1: 3, offset: 4 }); // x6 = gross_payout_micro
    a.emit(Instr::Lw { rd: 7, rs1: 3, offset: 8 }); // x7 = measured_drift_ppm
    a.emit(Instr::Lw { rd: 8, rs1: 2, offset: 12 }); // x8 = max_drift_ppm

    // Branch to SLA slash path if measured_drift_ppm > max_drift_ppm.
    a.bltu(8, 7, "slashed");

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

    let (new_state_words, final_regs) = simulate_rollup_vm(
        &program,
        num_cycles,
        rollup_height,
        remaining_cap_micro,
        &settlement_deltas,
        next_program_id_hex.as_deref(),
        next_collators.as_deref(),
        prev_state_words,
        batch_words,
        private_advice,
    )?;
    if final_regs[10] != 1 {
        return Err("guest RV32I program rejected transition (x10 != 1)".to_string());
    }
    let new_root = zk_state_root_hex(&new_state_words);

    let ctx = RollupZkVerifyContext {
        expected_program_id_hex: &prog_hex,
        expected_prev_state_root_hex: &prev_root,
        new_state_root_hex: &new_root,
        da_blob_hash_hex: &da_hash,
        rollup_height,
        remaining_cap_micro,
        settlement_deltas: &settlement_deltas,
        next_program_id_hex: next_program_id_hex.as_deref(),
        next_collators: next_collators.as_deref(),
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

    let hh = compute_rollup_header_hash(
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

/// Submit a pre-built ZK-proved block JSON payload to `/syndicates/rollups/submit-block`.
pub async fn submit_zk_rollup_block(
    http: &reqwest::Client,
    rpc_url: &str,
    body: &serde_json::Value,
) -> Result<RollupBlockHeader, String> {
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
    serde_json::from_value(val["header"].clone()).map_err(|e| format!("header decode: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use penumbra_consensus_simplex::voc_rollup_zk::{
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
        }];

        let (new_state, final_regs) = simulate_rollup_vm(
            &prog,
            DEFAULT_SYNDICATE_VM_CYCLES,
            1,
            500_000_000,
            &deltas,
            None,
            None,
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
            expected_program_id_hex: &prog_hex,
            expected_prev_state_root_hex: &prev_root,
            new_state_root_hex: &new_root,
            da_blob_hash_hex: &da_hash,
            rollup_height: 1,
            remaining_cap_micro: 500_000_000,
            settlement_deltas: &deltas,
            next_program_id_hex: None,
            next_collators: None,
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
        let (_, bad_regs) = simulate_rollup_vm(
            &prog,
            DEFAULT_SYNDICATE_VM_CYCLES,
            1,
            500_000_000,
            &bad_royalty,
            None,
            None,
            &prev_state,
            &batch,
            &[2_000_001],
        )
        .unwrap();
        assert_eq!(bad_regs[10], 0);

        // Forged recipient address MUST be rejected by guest program.
        let mut bad_recip = deltas.clone();
        bad_recip[0].recipient_pq_addr = "penumbra21attacker".to_string();
        let (_, bad_r_regs) = simulate_rollup_vm(
            &prog,
            DEFAULT_SYNDICATE_VM_CYCLES,
            1,
            500_000_000,
            &bad_recip,
            None,
            None,
            &prev_state,
            &batch,
            &[2_000_000],
        )
        .unwrap();
        assert_eq!(bad_r_regs[10], 0);

        // Governance hijack attempt (smuggling next_program_id_hex) MUST be rejected by BOTH guest and L1!
        let evil_prog = hex::encode([0x77u8; 32]);
        let (_, bad_gov_regs) = simulate_rollup_vm(
            &prog,
            DEFAULT_SYNDICATE_VM_CYCLES,
            1,
            500_000_000,
            &deltas,
            Some(&evil_prog),
            None,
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
        assert!(prog.instrs.len() <= DEFAULT_SYNDICATE_VM_CYCLES);

        let prev_state = vec![
            0, 0, 0, 15_000,
            host_h[0], host_h[1], host_h[2], host_h[3],
            host_h[4], host_h[5], host_h[6], host_h[7],
        ];
        // 1. Honest SLA pass (drift 12_000 <= 15_000) -> pays gross_payout = 4_500_000.
        let batch_ok = vec![100_000u32, 4_500_000u32, 12_000u32];
        let deltas_ok = vec![SettlementDelta {
            recipient_pq_addr: host.to_string(),
            denom: "USDC".to_string(),
            amount_micro: 4_500_000,
            memo: "compute-sla-ok".to_string(),
        }];
        let (ns_ok, fr_ok) = simulate_rollup_vm(
            &prog,
            DEFAULT_SYNDICATE_VM_CYCLES,
            1,
            250_000_000,
            &deltas_ok,
            None,
            None,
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

        let prog_hex = hex::encode(prog.program_digest());
        let pr = zk_state_root_hex(&prev_state);
        let nr = zk_state_root_hex(&ns_ok);
        let dh = zk_da_blob_hash_hex(&batch_ok);
        let ctx_ok = RollupZkVerifyContext {
            expected_program_id_hex: &prog_hex,
            expected_prev_state_root_hex: &pr,
            new_state_root_hex: &nr,
            da_blob_hash_hex: &dh,
            rollup_height: 1,
            remaining_cap_micro: 250_000_000,
            settlement_deltas: &deltas_ok,
            next_program_id_hex: None,
            next_collators: None,
        };
        let (_, proof_bytes) = prove_rollup_zk_block(
            &ctx_ok,
            prog.clone(),
            DEFAULT_SYNDICATE_VM_CYCLES,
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
        let (ns_slashed, fr_slashed) = simulate_rollup_vm(
            &prog,
            DEFAULT_SYNDICATE_VM_CYCLES,
            1,
            250_000_000,
            &[],
            None,
            None,
            &prev_state,
            &batch_drift,
            &[],
        )
        .unwrap();
        assert_eq!(fr_slashed[10], 1);
        assert_eq!(fr_slashed[11], 0);
        assert_eq!(ns_slashed[2], 0);

        // 3. Forged payout on drifted session MUST be rejected by guest program.
        let (_, fr_forged) = simulate_rollup_vm(
            &prog,
            DEFAULT_SYNDICATE_VM_CYCLES,
            1,
            250_000_000,
            &deltas_ok,
            None,
            None,
            &prev_state,
            &batch_drift,
            &[],
        )
        .unwrap();
        assert_eq!(fr_forged[10], 0);
    }
}
