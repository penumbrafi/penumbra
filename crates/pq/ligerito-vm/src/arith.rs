//! RV32I 1-cycle constraint synthesis (Phase 1) and multiplicative offline memory checking
//! over `GF(2^128)` (Phase 2).
//!
//! Security notes:
//! - Additive LogUp is NEVER used in characteristic 2 (`1 + 1 = 0`).
//! - Phase 2 uses multiplicative grand products over `GF(2^128)` with post-`cm_1` Fiat-Shamir
//!   challenges `(alpha, beta, gamma)` and fingerprint `h(addr, val, ts) = addr + α·val + β·ts + γ`.
//! - Every instruction fetch is bound to the verifier's ROM `program.instrs` via an exact one-hot
//!   selector tied to `pc_bits`.
//! - Register file uses 3 strictly increasing timestamps per cycle (`3t+1`, `3t+2`, `3t+3`) so
//!   self-referencing instructions like `ADD x1, x1, x1` are sound with zero special cases.

use ligerito_binary_fields::{BinaryElem128 as F, BinaryFieldElement};

use crate::cs::{fe, Cs, Lin, Var, ONE};
use crate::isa::{ExecutionTrace, Program, Statement, VmError, NUM_OPCODES};

// Opcode indices matching `isa::Instr::decode`.
const OP_ADD: usize = 0;
const OP_SUB: usize = 1;
const OP_XOR: usize = 2;
const OP_OR: usize = 3;
const OP_AND: usize = 4;
const OP_SLL: usize = 5;
const OP_SRL: usize = 6;
const OP_SRA: usize = 7;
const OP_SLT: usize = 8;
const OP_SLTU: usize = 9;
const OP_ADDI: usize = 10;
const OP_XORI: usize = 11;
const OP_ORI: usize = 12;
const OP_ANDI: usize = 13;
const OP_SLLI: usize = 14;
const OP_SRLI: usize = 15;
const OP_SRAI: usize = 16;
const OP_SLTI: usize = 17;
const OP_SLTIU: usize = 18;
const OP_LUI: usize = 19;
const OP_BEQ: usize = 20;
const OP_BNE: usize = 21;
const OP_BLT: usize = 22;
const OP_BGE: usize = 23;
const OP_BLTU: usize = 24;
const OP_BGEU: usize = 25;
const OP_JAL: usize = 26;
const OP_JALR: usize = 27;
const OP_LW: usize = 28;
const OP_SW: usize = 29;
const OP_HALT: usize = 30;

/// Per-cycle tuples exposed from Phase 1 to Phase 2 offline memory checking.
#[derive(Clone, Debug)]
pub struct CycleMemIo {
    pub cycle: usize,
    pub rs1_idx: Var,
    pub rs1_val: Var,
    pub rs1_prev_ts: Var,
    pub rs2_idx: Var,
    pub rs2_val: Var,
    pub rs2_prev_ts: Var,
    pub rd_idx: Var,
    pub rd_old_val: Var,
    pub rd_new_val: Var,
    pub rd_prev_ts: Var,
    pub mem_active: Var,
    pub mem_addr: Var,
    pub mem_old_val: Var,
    pub mem_new_val: Var,
    pub mem_prev_ts: Var,
}

/// Handles passed from [`synthesize_phase1`] into [`synthesize_phase2`].
#[derive(Clone, Debug)]
pub struct Phase1Io {
    pub cycles: Vec<CycleMemIo>,
    pub final_reg_ts: [Var; 32],
    pub advice_init: Vec<Var>,
    pub advice_final_val: Vec<Var>,
    pub advice_final_ts: Vec<Var>,
    pub pub_final_ram_ts: Vec<Var>,
}

/// Bit width sufficient to hold all register/RAM timestamps (`<= 3 * num_cycles + 3`).
pub fn ts_bit_width(num_cycles: usize) -> usize {
    let max_ts = (3usize.saturating_mul(num_cycles).saturating_add(4)) as u32;
    (max_ts.next_power_of_two().trailing_zeros() as usize).clamp(8, 32)
}

#[inline]
fn bit_of(v: u32, i: usize) -> bool {
    ((v >> i) & 1) == 1
}

/// Allocate `width` boolean variables representing `value` LSB-first.
fn alloc_bits_n(cs: &mut Cs, value: u32, width: usize) -> Vec<Var> {
    (0..width).map(|i| cs.alloc_bit(bit_of(value, i))).collect()
}

/// Pack a bit slice shifted left by `offset` bits in the `GF(2^128)` monomial basis.
fn pack_bits_shifted(bits: &[Var], offset: usize) -> Lin {
    let mut lin = Lin::zero();
    for (i, &b) in bits.iter().enumerate() {
        debug_assert!(offset + i < 128);
        lin.0.push((b, F::from(1u128 << (offset + i))));
    }
    lin
}

/// Enforce unsigned `bits < bound` via a ripple-borrow subtractor (1 constraint per bit).
fn enforce_lt_const(cs: &mut Cs, bits: &[Var], value: u32, bound: u32) {
    let mut borrow_val = false;
    let mut borrow_lin = Lin::zero();
    for (i, &a) in bits.iter().enumerate() {
        let b = bit_of(bound, i);
        let av = bit_of(value, i);
        let next_b = (!av && b) || ((!av || b) && borrow_val);
        let next_var = cs.alloc(if next_b { F::one() } else { F::zero() });
        if !b {
            // (a + 1) * borrow = next_var
            cs.constrain(
                Lin::var(a).add_const(F::one()),
                borrow_lin.clone(),
                Lin::var(next_var),
            );
        } else {
            // a * borrow = next_var + a + 1
            cs.constrain(
                Lin::var(a),
                borrow_lin.clone(),
                Lin::var(next_var).add_var(a).add_const(F::one()),
            );
        }
        borrow_val = next_b;
        borrow_lin = Lin::var(next_var);
    }
    // Require final borrow == 1 (i.e. value < bound).
    cs.enforce_eq(borrow_lin, Lin::constant(F::one()));
}

/// 32-bit ripple-carry adder/subtractor using 1 constraint per bit.
/// Returns `(sum_bits, carry_out_var)` representing `a + b_eff + c_in`.
fn ripple_add_sub(
    cs: &mut Cs,
    a_bits: &[Var; 32],
    a_val: u32,
    b_bits: &[Var; 32],
    b_val: u32,
    sub_lin: &Lin,
    is_sub: bool,
) -> ([Var; 32], Var) {
    let mut sum_bits = [0usize; 32];
    let mut c_val = is_sub;
    let mut c_lin = sub_lin.clone();
    for i in 0..32 {
        let av = bit_of(a_val, i);
        let bv = bit_of(b_val, i) ^ is_sub;
        let sv = av ^ bv ^ c_val;
        let next_c = (av && bv) || (c_val && (av ^ bv));

        let s_var = cs.alloc(if sv { F::one() } else { F::zero() });
        let b_eff = Lin::var(b_bits[i]).add(sub_lin);
        // s = a + b_eff + c
        cs.enforce_eq(Lin::var(s_var), Lin::var(a_bits[i]).add(&b_eff).add(&c_lin));

        let nc_var = cs.alloc(if next_c { F::one() } else { F::zero() });
        // MAJ(a, b_eff, c) = (a + c) * (b_eff + c) + c
        cs.constrain(
            Lin::var(a_bits[i]).add(&c_lin),
            b_eff.add(&c_lin),
            Lin::var(nc_var).add(&c_lin),
        );

        sum_bits[i] = s_var;
        c_val = next_c;
        c_lin = Lin::var(nc_var);
    }
    let c_out = match c_lin.0.as_slice() {
        &[(v, _)] => v,
        _ => unreachable!(),
    };
    (sum_bits, c_out)
}

/// Pure 32-bit ripple-carry addition `a + b` (1 constraint/bit + 1 packed var).
fn ripple_add_32(cs: &mut Cs, a_bits: &[Var; 32], a_val: u32, b_bits: &[Var; 32], b_val: u32) -> [Var; 32] {
    let mut sum_bits = [0usize; 32];
    let mut c_val = false;
    let mut c_lin = Lin::zero();
    for i in 0..32 {
        let av = bit_of(a_val, i);
        let bv = bit_of(b_val, i);
        let sv = av ^ bv ^ c_val;
        let next_c = (av && bv) || (c_val && (av ^ bv));
        let s_var = cs.alloc(if sv { F::one() } else { F::zero() });
        cs.enforce_eq(
            Lin::var(s_var),
            Lin::var(a_bits[i]).add_var(b_bits[i]).add(&c_lin),
        );
        let nc_var = cs.alloc(if next_c { F::one() } else { F::zero() });
        cs.constrain(
            Lin::var(a_bits[i]).add(&c_lin),
            Lin::var(b_bits[i]).add(&c_lin),
            Lin::var(nc_var).add(&c_lin),
        );
        sum_bits[i] = s_var;
        c_val = next_c;
        c_lin = Lin::var(nc_var);
    }
    sum_bits
}

/// Pure 32-bit ripple-carry increment by constant `4` (`pc + 4`).
fn ripple_add_const_4(cs: &mut Cs, a_bits: &[Var; 32], a_val: u32) -> [Var; 32] {
    let mut sum_bits = [0usize; 32];
    sum_bits[0] = a_bits[0];
    sum_bits[1] = a_bits[1];
    // Bit 2: a[2] + 1, carry_3 = a[2]
    let s2 = cs.alloc(if !bit_of(a_val, 2) { F::one() } else { F::zero() });
    cs.enforce_eq(Lin::var(s2), Lin::var(a_bits[2]).add_const(F::one()));
    sum_bits[2] = s2;

    let mut c_val = bit_of(a_val, 2);
    let mut c_var = a_bits[2];
    for i in 3..32 {
        let av = bit_of(a_val, i);
        let sv = av ^ c_val;
        let next_c = av && c_val;
        let s_var = cs.alloc(if sv { F::one() } else { F::zero() });
        cs.enforce_eq(Lin::var(s_var), Lin::var(a_bits[i]).add_var(c_var));
        let nc_var = cs.mul(Lin::var(a_bits[i]), Lin::var(c_var));
        sum_bits[i] = s_var;
        c_val = next_c;
        c_var = nc_var;
    }
    sum_bits
}

/// Allocate `is_zero ∈ {0, 1}` such that `is_zero == 1` iff `x == 0` (2 constraints).
fn alloc_is_zero(cs: &mut Cs, x: Var) -> Var {
    let xv = cs.values[x];
    let (is_z, inv_v) = if cs.witness_present {
        if xv == F::zero() {
            (F::one(), F::zero())
        } else {
            (F::zero(), xv.inv())
        }
    } else {
        (F::zero(), F::zero())
    };
    let is_zero = cs.alloc(is_z);
    let inv = cs.alloc(inv_v);
    // is_zero * x = 0
    cs.constrain(Lin::var(is_zero), Lin::var(x), Lin::zero());
    // x * inv = 1 + is_zero
    cs.constrain(Lin::var(x), Lin::var(inv), Lin::var(is_zero).add_const(F::one()));
    is_zero
}

/// Sum of one-hot opcode selectors (linear combination with coefficient 1 each).
#[inline]
fn op_sum(sel_op: &[Var; NUM_OPCODES], ops: &[usize]) -> Lin {
    let mut l = Lin::zero();
    for &op in ops {
        l = l.add_var(sel_op[op]);
    }
    l
}

/// Synthesize Phase 1 constraints for all `stmt.num_cycles` RV32I cycles.
pub fn synthesize_phase1(
    cs: &mut Cs,
    program: &Program,
    stmt: &Statement,
    trace: Option<&ExecutionTrace>,
) -> Result<Phase1Io, VmError> {
    if let Some(tr) = trace {
        if tr.cycles.len() != stmt.num_cycles {
            return Err(VmError::InvalidStatement(
                "trace cycle count mismatch".into(),
            ));
        }
    }
    let ts_bits = ts_bit_width(stmt.num_cycles);
    let num_prog = program.instrs.len();
    let mut prev_next_pc_var: Option<Var> = None;
    let mut cycles_io = Vec::with_capacity(stmt.num_cycles);

    // Precompute encoded program words for ROM lookup.
    let rom_pcs: Vec<F> = (0..num_prog).map(|i| fe((i as u128) * 4)).collect();
    let rom_words: Vec<F> = program.instrs.iter().map(|ins| fe(ins.encode_u128())).collect();

    for t in 0..stmt.num_cycles {
        let rec = trace.map(|tr| &tr.cycles[t]);

        // 1. PC and ROM fetch
        let pc_val = rec.map_or(0, |r| r.pc);
        let pc_bits = cs.alloc_u32_bits(pc_val);
        let pc_var = cs.alloc_packed_bits(&pc_bits);

        if let Some(p_next) = prev_next_pc_var {
            cs.enforce_eq(Lin::var(pc_var), Lin::var(p_next));
        } else {
            cs.enforce_zero(Lin::var(pc_var));
        }

        // Exact one-hot ROM selector tied to `pc_bits`.
        let pc_idx = (pc_val / 4) as usize;
        let mut sel_pc = Vec::with_capacity(num_prog);
        let mut sel_pc_sum = Lin::zero();
        let mut rom_pc_lin = Lin::zero();
        let mut rom_word_lin = Lin::zero();
        for i in 0..num_prog {
            let active = rec.is_some() && pc_idx == i;
            let s = cs.alloc_bit(active);
            sel_pc.push(s);
            sel_pc_sum = sel_pc_sum.add_var(s);
            rom_pc_lin = rom_pc_lin.add_scaled(s, rom_pcs[i]);
            rom_word_lin = rom_word_lin.add_scaled(s, rom_words[i]);
        }
        cs.enforce_eq(sel_pc_sum, Lin::constant(F::one()));
        cs.enforce_eq(Lin::var(pc_var), rom_pc_lin);
        let instr_word = cs.alloc(rec.map_or(F::zero(), |r| fe(r.instr.encode_u128())));
        cs.enforce_eq(Lin::var(instr_word), rom_word_lin);

        // 2. Decode instruction fields injectively from `instr_word`.
        let decoded = rec.map(|r| r.instr.decode());
        let op_idx = decoded.map_or(OP_HALT, |d| d.op);
        let rd_u8 = decoded.map_or(0, |d| d.rd);
        let rs1_u8 = decoded.map_or(0, |d| d.rs1);
        let rs2_u8 = decoded.map_or(0, |d| d.rs2);
        let imm_u32 = decoded.map_or(0, |d| d.imm);

        let mut sel_op = [0usize; NUM_OPCODES];
        let mut sel_op_sum = Lin::zero();
        let mut op_enc_lin = Lin::zero();
        for k in 0..NUM_OPCODES {
            let s = cs.alloc_bit(rec.is_some() && op_idx == k);
            sel_op[k] = s;
            sel_op_sum = sel_op_sum.add_var(s);
            op_enc_lin = op_enc_lin.add_scaled(s, fe(k as u128));
        }
        cs.enforce_eq(sel_op_sum, Lin::constant(F::one()));

        let rd_bits_v = alloc_bits_n(cs, rd_u8 as u32, 5);
        let rs1_bits_v = alloc_bits_n(cs, rs1_u8 as u32, 5);
        let rs2_bits_v = alloc_bits_n(cs, rs2_u8 as u32, 5);
        let imm_bits_v = cs.alloc_u32_bits(imm_u32);

        let decoded_enc = op_enc_lin
            .add(&pack_bits_shifted(&rd_bits_v, 5))
            .add(&pack_bits_shifted(&rs1_bits_v, 10))
            .add(&pack_bits_shifted(&rs2_bits_v, 15))
            .add(&pack_bits_shifted(&imm_bits_v, 20));
        cs.enforce_eq(Lin::var(instr_word), decoded_enc);

        // Final cycle MUST be Halt.
        if t + 1 == stmt.num_cycles {
            cs.enforce_eq(Lin::var(sel_op[OP_HALT]), Lin::constant(F::one()));
        }

        let rd_idx_var = cs.alloc_packed_bits(&rd_bits_v);
        let rs1_idx_var = cs.alloc_packed_bits(&rs1_bits_v);
        let rs2_idx_var = cs.alloc_packed_bits(&rs2_bits_v);
        let imm_var = cs.alloc_packed_bits(&imm_bits_v);

        // rd_is_zero = Π_{b=0}^4 (1 + rd_bits[b])
        let mut p = Lin::var(rd_bits_v[0]).add_const(F::one());
        for b in 1..5 {
            let pv = cs.mul(p, Lin::var(rd_bits_v[b]).add_const(F::one()));
            p = Lin::var(pv);
        }
        let rd_is_zero = match p.0.as_slice() {
            &[(v, _)] => v,
            _ => unreachable!(),
        };
        let rd_is_nonzero = Lin::var(rd_is_zero).add_const(F::one());

        // 3. Register operand values and timestamp monotonicity checks.
        let rs1_val_u32 = rec.map_or(0, |r| r.rs1_val);
        let rs2_val_u32 = rec.map_or(0, |r| r.rs2_val);
        let rd_old_u32 = rec.map_or(0, |r| r.rd_old_val);
        let rs1_pts_u32 = rec.map_or(0, |r| r.rs1_prev_ts);
        let rs2_pts_u32 = rec.map_or(0, |r| r.rs2_prev_ts);
        let rd_pts_u32 = rec.map_or(0, |r| r.rd_prev_ts);

        let rs1_bits = cs.alloc_u32_bits(rs1_val_u32);
        let rs2_bits = cs.alloc_u32_bits(rs2_val_u32);
        let rs1_val = cs.alloc_packed_bits(&rs1_bits);
        let rs2_val = cs.alloc_packed_bits(&rs2_bits);
        let rd_old_val = cs.alloc(fe(rd_old_u32 as u128));

        let rs1_pts_bits = alloc_bits_n(cs, rs1_pts_u32, ts_bits);
        let rs1_prev_ts = cs.alloc_packed_bits(&rs1_pts_bits);
        enforce_lt_const(cs, &rs1_pts_bits, rs1_pts_u32, (3 * t + 1) as u32);

        let rs2_pts_bits = alloc_bits_n(cs, rs2_pts_u32, ts_bits);
        let rs2_prev_ts = cs.alloc_packed_bits(&rs2_pts_bits);
        enforce_lt_const(cs, &rs2_pts_bits, rs2_pts_u32, (3 * t + 2) as u32);

        let rd_pts_bits = alloc_bits_n(cs, rd_pts_u32, ts_bits);
        let rd_prev_ts = cs.alloc_packed_bits(&rd_pts_bits);
        enforce_lt_const(cs, &rd_pts_bits, rd_pts_u32, (3 * t + 3) as u32);

        // 4. Select operand B (`imm` for I-type / Jalr / Lw / Sw, else `rs2`).
        let use_imm_lin = op_sum(
            &sel_op,
            &[
                OP_ADDI, OP_XORI, OP_ORI, OP_ANDI, OP_SLLI, OP_SRLI, OP_SRAI, OP_SLTI, OP_SLTIU,
                OP_JALR, OP_LW, OP_SW,
            ],
        );
        let use_imm_var = cs.alloc(use_imm_lin.eval(&cs.values));
        cs.enforce_eq(Lin::var(use_imm_var), use_imm_lin);
        let use_imm_b = rec.is_some()
            && matches!(
                op_idx,
                OP_ADDI
                    | OP_XORI
                    | OP_ORI
                    | OP_ANDI
                    | OP_SLLI
                    | OP_SRLI
                    | OP_SRAI
                    | OP_SLTI
                    | OP_SLTIU
                    | OP_JALR
                    | OP_LW
                    | OP_SW
            );
        let op_b_val = if use_imm_b { imm_u32 } else { rs2_val_u32 };
        let mut op_b_bits = [0usize; 32];
        for i in 0..32 {
            op_b_bits[i] = cs.select(use_imm_var, Lin::var(imm_bits_v[i]), Lin::var(rs2_bits[i]));
        }

        // 5. Shared 32-bit ripple-carry adder/subtractor.
        let is_sub_lin = op_sum(
            &sel_op,
            &[
                OP_SUB, OP_SLT, OP_SLTU, OP_SLTI, OP_SLTIU, OP_BEQ, OP_BNE, OP_BLT, OP_BGE,
                OP_BLTU, OP_BGEU,
            ],
        );
        let is_sub_b = rec.is_some()
            && matches!(
                op_idx,
                OP_SUB
                    | OP_SLT
                    | OP_SLTU
                    | OP_SLTI
                    | OP_SLTIU
                    | OP_BEQ
                    | OP_BNE
                    | OP_BLT
                    | OP_BGE
                    | OP_BLTU
                    | OP_BGEU
            );
        let (sum_bits, carry_out) =
            ripple_add_sub(cs, &rs1_bits, rs1_val_u32, &op_b_bits, op_b_val, &is_sub_lin, is_sub_b);
        let add_sub_val = cs.alloc_packed_bits(&sum_bits);

        // Exact unsigned/signed `<` and `==` flags from `rs1 - op_b`.
        let lt_unsigned_lin = Lin::var(carry_out).add_const(F::one());
        let sign_diff_lin = Lin::var(rs1_bits[31]).add_var(op_b_bits[31]);
        let sign_adj = cs.mul(sign_diff_lin, Lin::var(rs1_bits[31]).add(&lt_unsigned_lin));
        let lt_signed_lin = lt_unsigned_lin.clone().add_var(sign_adj);
        let is_eq = alloc_is_zero(cs, add_sub_val);

        // 6. Bitwise XOR, AND, OR.
        let mut xor_bits = [0usize; 32];
        let mut and_bits = [0usize; 32];
        let mut or_bits = [0usize; 32];
        for i in 0..32 {
            let x = cs.alloc(
                if bit_of(rs1_val_u32 ^ op_b_val, i) {
                    F::one()
                } else {
                    F::zero()
                },
            );
            cs.enforce_eq(Lin::var(x), Lin::var(rs1_bits[i]).add_var(op_b_bits[i]));
            let a = cs.mul(Lin::var(rs1_bits[i]), Lin::var(op_b_bits[i]));
            let o = cs.alloc(
                if bit_of(rs1_val_u32 | op_b_val, i) {
                    F::one()
                } else {
                    F::zero()
                },
            );
            cs.enforce_eq(Lin::var(o), Lin::var(x).add_var(a));
            xor_bits[i] = x;
            and_bits[i] = a;
            or_bits[i] = o;
        }
        let xor_val = cs.alloc_packed_bits(&xor_bits);
        let and_val = cs.alloc_packed_bits(&and_bits);
        let or_val = cs.alloc_packed_bits(&or_bits);

        // 7. Unified 5-stage barrel shifter (SLL, SRL, SRA, SLLI, SRLI, SRAI).
        let is_left_lin = op_sum(&sel_op, &[OP_SLL, OP_SLLI]);
        let is_left = cs.alloc(is_left_lin.eval(&cs.values));
        cs.enforce_eq(Lin::var(is_left), is_left_lin);
        let is_sra_lin = op_sum(&sel_op, &[OP_SRA, OP_SRAI]);
        let fill_bit = cs.mul(is_sra_lin, Lin::var(rs1_bits[31]));

        let mut cur = [0usize; 32];
        for i in 0..32 {
            cur[i] = cs.select(is_left, Lin::var(rs1_bits[31 - i]), Lin::var(rs1_bits[i]));
        }
        for stage in 0..5 {
            let shift = 1usize << stage;
            let sh = op_b_bits[stage];
            let mut next = [0usize; 32];
            for i in 0..32 {
                let shifted_in = if i + shift < 32 {
                    Lin::var(cur[i + shift])
                } else {
                    Lin::var(fill_bit)
                };
                next[i] = cs.select(sh, shifted_in, Lin::var(cur[i]));
            }
            cur = next;
        }
        let mut shift_bits = [0usize; 32];
        for i in 0..32 {
            shift_bits[i] = cs.select(is_left, Lin::var(cur[31 - i]), Lin::var(cur[i]));
        }
        let shift_val = cs.alloc_packed_bits(&shift_bits);

        // 8. Control flow: pc + 4, pc + imm, jalr_target = (rs1 + imm) & !1.
        let pc_p4_bits = ripple_add_const_4(cs, &pc_bits, pc_val);
        let pc_p4_val = cs.alloc_packed_bits(&pc_p4_bits);
        let pc_pimm_bits = ripple_add_32(cs, &pc_bits, pc_val, &imm_bits_v, imm_u32);
        let pc_pimm_val = cs.alloc_packed_bits(&pc_pimm_bits);
        let jalr_target = Lin::var(add_sub_val).add_var(sum_bits[0]);

        let t_beq = cs.mul(Lin::var(sel_op[OP_BEQ]), Lin::var(is_eq));
        let t_bne = cs.mul(
            Lin::var(sel_op[OP_BNE]),
            Lin::var(is_eq).add_const(F::one()),
        );
        let t_blt = cs.mul(Lin::var(sel_op[OP_BLT]), lt_signed_lin.clone());
        let t_bge = cs.mul(
            Lin::var(sel_op[OP_BGE]),
            lt_signed_lin.clone().add_const(F::one()),
        );
        let t_bltu = cs.mul(Lin::var(sel_op[OP_BLTU]), lt_unsigned_lin.clone());
        let t_bgeu = cs.mul(
            Lin::var(sel_op[OP_BGEU]),
            lt_unsigned_lin.clone().add_const(F::one()),
        );
        let take_rel = Lin::var(sel_op[OP_JAL])
            .add_var(t_beq)
            .add_var(t_bne)
            .add_var(t_blt)
            .add_var(t_bge)
            .add_var(t_bltu)
            .add_var(t_bgeu);
        let take_rel_var = cs.alloc(take_rel.eval(&cs.values));
        cs.enforce_eq(Lin::var(take_rel_var), take_rel);

        let npc_1 = cs.select(take_rel_var, Lin::var(pc_pimm_val), Lin::var(pc_p4_val));
        let npc_2 = cs.select(sel_op[OP_JALR], jalr_target, Lin::var(npc_1));
        let next_pc_var = cs.select(sel_op[OP_HALT], Lin::var(pc_var), Lin::var(npc_2));
        prev_next_pc_var = Some(next_pc_var);

        // 9. RAM access (Lw / Sw)
        let mem_active_lin = Lin::var(sel_op[OP_LW]).add_var(sel_op[OP_SW]);
        let mem_active = cs.alloc(mem_active_lin.eval(&cs.values));
        cs.enforce_eq(Lin::var(mem_active), mem_active_lin);
        let mem_inactive = Lin::var(mem_active).add_const(F::one());

        let mem_addr = cs.alloc(rec.map_or(F::zero(), |r| fe(r.mem_addr as u128)));
        let mem_old_val = cs.alloc(rec.map_or(F::zero(), |r| fe(r.mem_old_val as u128)));
        let mem_pts_u32 = rec.map_or(0, |r| r.mem_prev_ts);
        let mem_pts_bits = alloc_bits_n(cs, mem_pts_u32, ts_bits);
        let mem_prev_ts = cs.alloc_packed_bits(&mem_pts_bits);

        // Active: addr == rs1 + imm, 4-byte aligned, prev_ts < t + 1.
        cs.enforce_eq_if(Lin::var(mem_active), Lin::var(mem_addr), Lin::var(add_sub_val));
        cs.constrain(Lin::var(mem_active), Lin::var(sum_bits[0]), Lin::zero());
        cs.constrain(Lin::var(mem_active), Lin::var(sum_bits[1]), Lin::zero());
        enforce_lt_const(cs, &mem_pts_bits, mem_pts_u32, (t + 1) as u32);

        // Inactive: zero canonical fields so no garbage floats in witness.
        cs.constrain(mem_inactive.clone(), Lin::var(mem_addr), Lin::zero());
        cs.constrain(mem_inactive.clone(), Lin::var(mem_old_val), Lin::zero());
        cs.constrain(mem_inactive, Lin::var(mem_prev_ts), Lin::zero());

        let mem_new_val = cs.select(sel_op[OP_SW], Lin::var(rs2_val), Lin::var(mem_old_val));

        // 10. Dispatch rd_write_val across the 10 mutually exclusive result classes.
        let s_add = cs.mul(op_sum(&sel_op, &[OP_ADD, OP_SUB, OP_ADDI]), Lin::var(add_sub_val));
        let s_xor = cs.mul(op_sum(&sel_op, &[OP_XOR, OP_XORI]), Lin::var(xor_val));
        let s_or = cs.mul(op_sum(&sel_op, &[OP_OR, OP_ORI]), Lin::var(or_val));
        let s_and = cs.mul(op_sum(&sel_op, &[OP_AND, OP_ANDI]), Lin::var(and_val));
        let s_sh = cs.mul(
            op_sum(
                &sel_op,
                &[OP_SLL, OP_SRL, OP_SRA, OP_SLLI, OP_SRLI, OP_SRAI],
            ),
            Lin::var(shift_val),
        );
        let s_slt = cs.mul(op_sum(&sel_op, &[OP_SLT, OP_SLTI]), lt_signed_lin);
        let s_sltu = cs.mul(op_sum(&sel_op, &[OP_SLTU, OP_SLTIU]), lt_unsigned_lin);
        let s_lui = cs.mul(Lin::var(sel_op[OP_LUI]), Lin::var(imm_var));
        let s_jmp = cs.mul(op_sum(&sel_op, &[OP_JAL, OP_JALR]), Lin::var(pc_p4_val));
        let s_lw = cs.mul(Lin::var(sel_op[OP_LW]), Lin::var(mem_old_val));

        let rd_write_lin = Lin::var(s_add)
            .add_var(s_xor)
            .add_var(s_or)
            .add_var(s_and)
            .add_var(s_sh)
            .add_var(s_slt)
            .add_var(s_sltu)
            .add_var(s_lui)
            .add_var(s_jmp)
            .add_var(s_lw);

        let writes_rd_lin = op_sum(
            &sel_op,
            &[
                OP_ADD, OP_SUB, OP_XOR, OP_OR, OP_AND, OP_SLL, OP_SRL, OP_SRA, OP_SLT, OP_SLTU,
                OP_ADDI, OP_XORI, OP_ORI, OP_ANDI, OP_SLLI, OP_SRLI, OP_SRAI, OP_SLTI, OP_SLTIU,
                OP_LUI, OP_JAL, OP_JALR, OP_LW,
            ],
        );
        let do_write = cs.mul(writes_rd_lin, rd_is_nonzero);
        let rd_new_val = cs.select(do_write, rd_write_lin, Lin::var(rd_old_val));

        cycles_io.push(CycleMemIo {
            cycle: t,
            rs1_idx: rs1_idx_var,
            rs1_val,
            rs1_prev_ts,
            rs2_idx: rs2_idx_var,
            rs2_val,
            rs2_prev_ts,
            rd_idx: rd_idx_var,
            rd_old_val,
            rd_new_val,
            rd_prev_ts,
            mem_active,
            mem_addr,
            mem_old_val,
            mem_new_val,
            mem_prev_ts,
        });
    }

    // 11. Final register timestamps (`< 3*T + 1`).
    let mut final_reg_ts = [0usize; 32];
    let reg_ts_bound = (3 * stmt.num_cycles + 1) as u32;
    for r in 0..32 {
        let ts_u32 = trace.map_or(0, |tr| tr.final_reg_ts[r]);
        let bits = alloc_bits_n(cs, ts_u32, ts_bits);
        final_reg_ts[r] = cs.alloc_packed_bits(&bits);
        enforce_lt_const(cs, &bits, ts_u32, reg_ts_bound);
    }

    // 12. Private advice RAM initial & final values + timestamps.
    let ram_ts_bound = (stmt.num_cycles + 1) as u32;
    let mut advice_init = Vec::with_capacity(stmt.advice_words);
    let mut advice_final_val = Vec::with_capacity(stmt.advice_words);
    let mut advice_final_ts = Vec::with_capacity(stmt.advice_words);
    for j in 0..stmt.advice_words {
        let init_u32 = trace.map_or(0, |tr| tr.initial_advice[j]);
        let init_bits = cs.alloc_u32_bits(init_u32);
        advice_init.push(cs.alloc_packed_bits(&init_bits));

        let addr = stmt.advice_base_addr + (j as u32) * 4;
        let (fv, ft) = trace
            .and_then(|tr| tr.final_ram.get(&addr).copied())
            .unwrap_or((0, 0));
        let fv_bits = cs.alloc_u32_bits(fv);
        advice_final_val.push(cs.alloc_packed_bits(&fv_bits));
        let ft_bits = alloc_bits_n(cs, ft, ts_bits);
        advice_final_ts.push(cs.alloc_packed_bits(&ft_bits));
        enforce_lt_const(cs, &ft_bits, ft, ram_ts_bound);
    }

    // 13. Public final RAM timestamps (`< T + 1`).
    let mut pub_final_ram_ts = Vec::with_capacity(stmt.expected_public_final_ram.len());
    for &(addr, _) in &stmt.expected_public_final_ram {
        let ft = trace
            .and_then(|tr| tr.final_ram.get(&addr).map(|&(_, ts)| ts))
            .unwrap_or(0);
        let ft_bits = alloc_bits_n(cs, ft, ts_bits);
        pub_final_ram_ts.push(cs.alloc_packed_bits(&ft_bits));
        enforce_lt_const(cs, &ft_bits, ft, ram_ts_bound);
    }

    Ok(Phase1Io {
        cycles: cycles_io,
        final_reg_ts,
        advice_init,
        advice_final_val,
        advice_final_ts,
        pub_final_ram_ts,
    })
}

#[inline]
fn fingerprint_lin(
    addr: Lin,
    val: Lin,
    ts: Lin,
    alpha: F,
    beta: F,
    gamma: F,
) -> Lin {
    addr.add(&val.scale(alpha))
        .add(&ts.scale(beta))
        .add_const(gamma)
}

fn grand_product(cs: &mut Cs, factors: Vec<Lin>) -> Var {
    let Some((first, rest)) = factors.split_first() else {
        return ONE;
    };
    let mut acc = cs.alloc(first.eval(&cs.values));
    cs.enforce_eq(Lin::var(acc), first.clone());
    for f in rest {
        acc = cs.mul(Lin::var(acc), f.clone());
    }
    acc
}

/// Synthesize Phase 2 multiplicative offline memory checking grand products over `GF(2^128)`.
///
/// Must be called strictly AFTER committing `w_1` (`cm_1`) and drawing `(alpha, beta, gamma)`
/// from the Fiat-Shamir transcript.
pub fn synthesize_phase2(
    cs: &mut Cs,
    io: &Phase1Io,
    stmt: &Statement,
    alpha: F,
    beta: F,
    gamma: F,
) {
    cs.enter_phase2();

    // 1. Register file offline memory checking: ∏ WS_reg == ∏ RS_reg.
    let mut reg_ws = Vec::with_capacity(32 + 3 * io.cycles.len());
    let mut reg_rs = Vec::with_capacity(32 + 3 * io.cycles.len());

    for r in 0..32 {
        reg_ws.push(fingerprint_lin(
            Lin::constant(fe(r as u128)),
            Lin::constant(fe(stmt.initial_regs[r] as u128)),
            Lin::zero(),
            alpha,
            beta,
            gamma,
        ));
    }
    for c in &io.cycles {
        let t = c.cycle;
        reg_rs.push(fingerprint_lin(
            Lin::var(c.rs1_idx),
            Lin::var(c.rs1_val),
            Lin::var(c.rs1_prev_ts),
            alpha,
            beta,
            gamma,
        ));
        reg_ws.push(fingerprint_lin(
            Lin::var(c.rs1_idx),
            Lin::var(c.rs1_val),
            Lin::constant(fe((3 * t + 1) as u128)),
            alpha,
            beta,
            gamma,
        ));

        reg_rs.push(fingerprint_lin(
            Lin::var(c.rs2_idx),
            Lin::var(c.rs2_val),
            Lin::var(c.rs2_prev_ts),
            alpha,
            beta,
            gamma,
        ));
        reg_ws.push(fingerprint_lin(
            Lin::var(c.rs2_idx),
            Lin::var(c.rs2_val),
            Lin::constant(fe((3 * t + 2) as u128)),
            alpha,
            beta,
            gamma,
        ));

        reg_rs.push(fingerprint_lin(
            Lin::var(c.rd_idx),
            Lin::var(c.rd_old_val),
            Lin::var(c.rd_prev_ts),
            alpha,
            beta,
            gamma,
        ));
        reg_ws.push(fingerprint_lin(
            Lin::var(c.rd_idx),
            Lin::var(c.rd_new_val),
            Lin::constant(fe((3 * t + 3) as u128)),
            alpha,
            beta,
            gamma,
        ));
    }
    for r in 0..32 {
        reg_rs.push(fingerprint_lin(
            Lin::constant(fe(r as u128)),
            Lin::constant(fe(stmt.expected_final_regs[r] as u128)),
            Lin::var(io.final_reg_ts[r]),
            alpha,
            beta,
            gamma,
        ));
    }

    let ws_reg_prod = grand_product(cs, reg_ws);
    let rs_reg_prod = grand_product(cs, reg_rs);
    cs.enforce_eq(Lin::var(ws_reg_prod), Lin::var(rs_reg_prod));

    // 2. RAM offline memory checking: ∏ WS_ram == ∏ RS_ram.
    let ram_init_len = stmt.public_initial_ram.len() + stmt.advice_words;
    let mut ram_ws = Vec::with_capacity(ram_init_len + io.cycles.len());
    let mut ram_rs = Vec::with_capacity(ram_init_len + io.cycles.len());

    for &(addr, val) in &stmt.public_initial_ram {
        ram_ws.push(fingerprint_lin(
            Lin::constant(fe(addr as u128)),
            Lin::constant(fe(val as u128)),
            Lin::zero(),
            alpha,
            beta,
            gamma,
        ));
    }
    for (j, &val_var) in io.advice_init.iter().enumerate() {
        let addr = stmt.advice_base_addr + (j as u32) * 4;
        ram_ws.push(fingerprint_lin(
            Lin::constant(fe(addr as u128)),
            Lin::var(val_var),
            Lin::zero(),
            alpha,
            beta,
            gamma,
        ));
    }
    for c in &io.cycles {
        let r_h = fingerprint_lin(
            Lin::var(c.mem_addr),
            Lin::var(c.mem_old_val),
            Lin::var(c.mem_prev_ts),
            alpha,
            beta,
            gamma,
        );
        let w_h = fingerprint_lin(
            Lin::var(c.mem_addr),
            Lin::var(c.mem_new_val),
            Lin::constant(fe((c.cycle + 1) as u128)),
            alpha,
            beta,
            gamma,
        );
        let rf = cs.select(c.mem_active, r_h, Lin::constant(F::one()));
        let wf = cs.select(c.mem_active, w_h, Lin::constant(F::one()));
        ram_rs.push(Lin::var(rf));
        ram_ws.push(Lin::var(wf));
    }
    for (i, &(addr, expected)) in stmt.expected_public_final_ram.iter().enumerate() {
        ram_rs.push(fingerprint_lin(
            Lin::constant(fe(addr as u128)),
            Lin::constant(fe(expected as u128)),
            Lin::var(io.pub_final_ram_ts[i]),
            alpha,
            beta,
            gamma,
        ));
    }
    for j in 0..stmt.advice_words {
        let addr = stmt.advice_base_addr + (j as u32) * 4;
        ram_rs.push(fingerprint_lin(
            Lin::constant(fe(addr as u128)),
            Lin::var(io.advice_final_val[j]),
            Lin::var(io.advice_final_ts[j]),
            alpha,
            beta,
            gamma,
        ));
    }

    let ws_ram_prod = grand_product(cs, ram_ws);
    let rs_ram_prod = grand_product(cs, ram_rs);
    cs.enforce_eq(Lin::var(ws_ram_prod), Lin::var(rs_ram_prod));
}
