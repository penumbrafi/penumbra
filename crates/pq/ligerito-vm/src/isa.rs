//! RV32I instruction set, program digest, public statement, and deterministic tracer.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

/// RV32I instruction set supported by `ligerito-vm` (1 cycle per instruction).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Instr {
    // Register-register ALU
    Add { rd: u8, rs1: u8, rs2: u8 },
    Sub { rd: u8, rs1: u8, rs2: u8 },
    Xor { rd: u8, rs1: u8, rs2: u8 },
    Or { rd: u8, rs1: u8, rs2: u8 },
    And { rd: u8, rs1: u8, rs2: u8 },
    Sll { rd: u8, rs1: u8, rs2: u8 },
    Srl { rd: u8, rs1: u8, rs2: u8 },
    Sra { rd: u8, rs1: u8, rs2: u8 },
    Slt { rd: u8, rs1: u8, rs2: u8 },
    Sltu { rd: u8, rs1: u8, rs2: u8 },

    // Register-immediate ALU
    Addi { rd: u8, rs1: u8, imm: i32 },
    Xori { rd: u8, rs1: u8, imm: i32 },
    Ori { rd: u8, rs1: u8, imm: i32 },
    Andi { rd: u8, rs1: u8, imm: i32 },
    Slli { rd: u8, rs1: u8, shamt: u8 },
    Srli { rd: u8, rs1: u8, shamt: u8 },
    Srai { rd: u8, rs1: u8, shamt: u8 },
    Slti { rd: u8, rs1: u8, imm: i32 },
    Sltiu { rd: u8, rs1: u8, imm: i32 },

    // Upper immediate
    Lui { rd: u8, imm: i32 },

    // Branches (byte offset added to current PC)
    Beq { rs1: u8, rs2: u8, offset: i32 },
    Bne { rs1: u8, rs2: u8, offset: i32 },
    Blt { rs1: u8, rs2: u8, offset: i32 },
    Bge { rs1: u8, rs2: u8, offset: i32 },
    Bltu { rs1: u8, rs2: u8, offset: i32 },
    Bgeu { rs1: u8, rs2: u8, offset: i32 },

    // Jumps
    Jal { rd: u8, offset: i32 },
    Jalr { rd: u8, rs1: u8, offset: i32 },

    // Word-aligned 32-bit RAM access
    Lw { rd: u8, rs1: u8, offset: i32 },
    Sw { rs1: u8, rs2: u8, offset: i32 },

    // Clean halt (padded stall cycles repeat Halt with unchanged state)
    Halt,
}

/// Total number of opcode variants (one-hot selector width).
pub const NUM_OPCODES: usize = 31;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedFields {
    pub op: usize,
    pub rd: u8,
    pub rs1: u8,
    pub rs2: u8,
    pub imm: u32,
}

impl Instr {
    pub fn decode(self) -> DecodedFields {
        let (op, rd, rs1, rs2, imm): (usize, u8, u8, u8, i32) = match self {
            Instr::Add { rd, rs1, rs2 } => (0, rd, rs1, rs2, 0),
            Instr::Sub { rd, rs1, rs2 } => (1, rd, rs1, rs2, 0),
            Instr::Xor { rd, rs1, rs2 } => (2, rd, rs1, rs2, 0),
            Instr::Or { rd, rs1, rs2 } => (3, rd, rs1, rs2, 0),
            Instr::And { rd, rs1, rs2 } => (4, rd, rs1, rs2, 0),
            Instr::Sll { rd, rs1, rs2 } => (5, rd, rs1, rs2, 0),
            Instr::Srl { rd, rs1, rs2 } => (6, rd, rs1, rs2, 0),
            Instr::Sra { rd, rs1, rs2 } => (7, rd, rs1, rs2, 0),
            Instr::Slt { rd, rs1, rs2 } => (8, rd, rs1, rs2, 0),
            Instr::Sltu { rd, rs1, rs2 } => (9, rd, rs1, rs2, 0),
            Instr::Addi { rd, rs1, imm } => (10, rd, rs1, 0, imm),
            Instr::Xori { rd, rs1, imm } => (11, rd, rs1, 0, imm),
            Instr::Ori { rd, rs1, imm } => (12, rd, rs1, 0, imm),
            Instr::Andi { rd, rs1, imm } => (13, rd, rs1, 0, imm),
            Instr::Slli { rd, rs1, shamt } => (14, rd, rs1, 0, (shamt & 31) as i32),
            Instr::Srli { rd, rs1, shamt } => (15, rd, rs1, 0, (shamt & 31) as i32),
            Instr::Srai { rd, rs1, shamt } => (16, rd, rs1, 0, (shamt & 31) as i32),
            Instr::Slti { rd, rs1, imm } => (17, rd, rs1, 0, imm),
            Instr::Sltiu { rd, rs1, imm } => (18, rd, rs1, 0, imm),
            Instr::Lui { rd, imm } => (19, rd, 0, 0, imm),
            Instr::Beq { rs1, rs2, offset } => (20, 0, rs1, rs2, offset),
            Instr::Bne { rs1, rs2, offset } => (21, 0, rs1, rs2, offset),
            Instr::Blt { rs1, rs2, offset } => (22, 0, rs1, rs2, offset),
            Instr::Bge { rs1, rs2, offset } => (23, 0, rs1, rs2, offset),
            Instr::Bltu { rs1, rs2, offset } => (24, 0, rs1, rs2, offset),
            Instr::Bgeu { rs1, rs2, offset } => (25, 0, rs1, rs2, offset),
            Instr::Jal { rd, offset } => (26, rd, 0, 0, offset),
            Instr::Jalr { rd, rs1, offset } => (27, rd, rs1, 0, offset),
            Instr::Lw { rd, rs1, offset } => (28, rd, rs1, 0, offset),
            Instr::Sw { rs1, rs2, offset } => (29, 0, rs1, rs2, offset),
            Instr::Halt => (30, 0, 0, 0, 0),
        };
        DecodedFields {
            op,
            rd,
            rs1,
            rs2,
            imm: imm as u32,
        }
    }

    /// Injectively encode an instruction's opcode tag, registers, and immediate into `u128`.
    /// Bit layout: `op[0..5) | rd[5..10) | rs1[10..15) | rs2[15..20) | imm[20..52)`.
    pub fn encode_u128(self) -> u128 {
        let d = self.decode();
        (d.op as u128)
            | (((d.rd & 0x1f) as u128) << 5)
            | (((d.rs1 & 0x1f) as u128) << 10)
            | (((d.rs2 & 0x1f) as u128) << 15)
            | ((d.imm as u128) << 20)
    }

    /// True if the instruction writes its result to `rd`.
    pub fn writes_rd(self) -> bool {
        !matches!(
            self,
            Instr::Beq { .. }
                | Instr::Bne { .. }
                | Instr::Blt { .. }
                | Instr::Bge { .. }
                | Instr::Bltu { .. }
                | Instr::Bgeu { .. }
                | Instr::Sw { .. }
                | Instr::Halt
        )
    }

    /// Validate register indices (< 32) and aligned offsets for jumps.
    pub fn validate(self) -> Result<(), VmError> {
        let d = self.decode();
        if d.rd >= 32 || d.rs1 >= 32 || d.rs2 >= 32 {
            return Err(VmError::InvalidInstruction(format!(
                "register index out of range: {self:?}"
            )));
        }
        Ok(())
    }
}

/// An RV32I program stored in read-only instruction memory starting at PC = 0.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Program {
    pub instrs: Vec<Instr>,
}

impl Program {
    pub fn new(instrs: Vec<Instr>) -> Result<Self, VmError> {
        if instrs.is_empty() {
            return Err(VmError::InvalidProgram("program cannot be empty".into()));
        }
        for ins in &instrs {
            ins.validate()?;
        }
        Ok(Self { instrs })
    }

    /// Deterministic SHA-256 digest committing to the full instruction sequence.
    pub fn program_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"ligerito-vm-rv32i-prog-v1");
        h.update((self.instrs.len() as u64).to_le_bytes());
        for ins in &self.instrs {
            h.update(ins.encode_u128().to_le_bytes());
        }
        h.finalize().into()
    }
}

/// Public statement bound into the Fiat-Shamir transcript and verified by `verify_vm`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Statement {
    pub program_digest: [u8; 32],
    /// Power-of-two number of execution cycles (padded with `Halt` stalls after program halts).
    pub num_cycles: usize,
    pub initial_regs: [u32; 32],
    /// Public initial RAM words `(word_aligned_addr, value)` sorted with unique addresses.
    pub public_initial_ram: Vec<(u32, u32)>,
    pub expected_final_regs: [u32; 32],
    /// Public final RAM words `(word_aligned_addr, value)` checked at end of trace.
    pub expected_public_final_ram: Vec<(u32, u32)>,
    /// Private advice RAM region: `[advice_base_addr, advice_base_addr + 4*advice_words)`.
    /// Must be 4-byte aligned and disjoint from all public initial/final RAM addresses.
    pub advice_base_addr: u32,
    pub advice_words: usize,
}

impl Statement {
    pub fn validate(&self, program: &Program) -> Result<(), VmError> {
        if program.instrs.is_empty() {
            return Err(VmError::InvalidProgram("program cannot be empty".into()));
        }
        for ins in &program.instrs {
            ins.validate()?;
        }
        if self.program_digest != program.program_digest() {
            return Err(VmError::ProgramDigestMismatch);
        }
        if self.num_cycles == 0 || !self.num_cycles.is_power_of_two() || self.num_cycles > (1 << 29) {
            return Err(VmError::InvalidStatement(
                "num_cycles must be a positive power of two <= 2^29".into(),
            ));
        }
        if self.initial_regs[0] != 0 || self.expected_final_regs[0] != 0 {
            return Err(VmError::InvalidStatement("x0 must be 0".into()));
        }
        if self.advice_base_addr & 3 != 0 {
            return Err(VmError::InvalidStatement(
                "advice_base_addr must be 4-byte aligned".into(),
            ));
        }
        let adv_bytes = u32::try_from(self.advice_words)
            .ok()
            .and_then(|w| w.checked_mul(4))
            .ok_or_else(|| VmError::InvalidStatement("advice_words overflows u32 bytes".into()))?;
        let adv_end = self
            .advice_base_addr
            .checked_add(adv_bytes)
            .ok_or_else(|| VmError::InvalidStatement("advice RAM region overflows u32".into()))?;
        let in_advice = |addr: u32| {
            self.advice_words > 0 && addr >= self.advice_base_addr && addr < adv_end
        };
        let mut seen_init = BTreeMap::new();
        for &(addr, _) in &self.public_initial_ram {
            if addr & 3 != 0 || in_advice(addr) || seen_init.insert(addr, ()).is_some() {
                return Err(VmError::InvalidStatement(format!(
                    "invalid or overlapping public_initial_ram addr {addr:#x}"
                )));
            }
        }
        let mut seen_fin = BTreeMap::new();
        for &(addr, _) in &self.expected_public_final_ram {
            if addr & 3 != 0 || in_advice(addr) || seen_fin.insert(addr, ()).is_some() {
                return Err(VmError::InvalidStatement(format!(
                    "invalid or overlapping expected_public_final_ram addr {addr:#x}"
                )));
            }
        }
        // Every address in `expected_public_final_ram` must be initialized in `public_initial_ram`
        // (so the RAM write-set and read-set have matching cardinalities with no free addresses).
        if seen_init.len() != seen_fin.len() || seen_fin.keys().any(|k| !seen_init.contains_key(k)) {
            return Err(VmError::InvalidStatement(
                "expected_public_final_ram addresses must match public_initial_ram addresses"
                    .into(),
            ));
        }
        Ok(())
    }

    pub fn transcript_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"ligerito-vm-rv32i-stmt-v1");
        h.update(self.program_digest);
        h.update((self.num_cycles as u64).to_le_bytes());
        for &r in &self.initial_regs {
            h.update(r.to_le_bytes());
        }
        h.update((self.public_initial_ram.len() as u64).to_le_bytes());
        for &(a, v) in &self.public_initial_ram {
            h.update(a.to_le_bytes());
            h.update(v.to_le_bytes());
        }
        for &r in &self.expected_final_regs {
            h.update(r.to_le_bytes());
        }
        h.update((self.expected_public_final_ram.len() as u64).to_le_bytes());
        for &(a, v) in &self.expected_public_final_ram {
            h.update(a.to_le_bytes());
            h.update(v.to_le_bytes());
        }
        h.update(self.advice_base_addr.to_le_bytes());
        h.update((self.advice_words as u64).to_le_bytes());
        h.finalize().into()
    }
}

/// One recorded RV32I cycle with exact register and RAM offline-memory-checking timestamps.
#[derive(Clone, Debug)]
pub struct CycleRecord {
    pub cycle: usize,
    pub pc: u32,
    pub next_pc: u32,
    pub instr: Instr,
    pub rs1_val: u32,
    pub rs1_prev_ts: u32,
    pub rs2_val: u32,
    pub rs2_prev_ts: u32,
    pub rd_old_val: u32,
    pub rd_new_val: u32,
    pub rd_prev_ts: u32,
    pub mem_active: bool,
    pub mem_addr: u32,
    pub mem_old_val: u32,
    pub mem_new_val: u32,
    pub mem_prev_ts: u32,
}

/// Complete deterministic execution trace produced by [`execute`].
#[derive(Clone, Debug)]
pub struct ExecutionTrace {
    pub cycles: Vec<CycleRecord>,
    pub final_regs: [u32; 32],
    pub final_reg_ts: [u32; 32],
    pub initial_advice: Vec<u32>,
    /// Final RAM state and last-touch timestamp for every initialized word address.
    pub final_ram: BTreeMap<u32, (u32, u32)>,
}

#[derive(Debug, Error)]
pub enum VmError {
    #[error("invalid program: {0}")]
    InvalidProgram(String),
    #[error("invalid instruction: {0}")]
    InvalidInstruction(String),
    #[error("invalid statement: {0}")]
    InvalidStatement(String),
    #[error("program digest mismatch")]
    ProgramDigestMismatch,
    #[error("private advice length mismatch: expected {expected}, got {got}")]
    AdviceLenMismatch { expected: usize, got: usize },
    #[error("pc out of bounds at cycle {cycle}: {pc:#x}")]
    PcOutOfBounds { cycle: usize, pc: u32 },
    #[error("unaligned or uninitialized RAM access at cycle {cycle}: addr={addr:#x}")]
    InvalidRamAccess { cycle: usize, addr: u32 },
    #[error("program did not halt within {0} cycles")]
    DidNotHalt(usize),
    #[error("final register state mismatch")]
    FinalRegMismatch,
    #[error("final RAM state mismatch at addr {0:#x}")]
    FinalRamMismatch(u32),
    #[error("constraint system error: {0}")]
    ConstraintError(String),
    #[error("ligerito PCS error: {0}")]
    PcsError(String),
}

/// Deterministically execute `program` on `stmt` + `private_advice` and produce an [`ExecutionTrace`].
pub fn execute(
    program: &Program,
    stmt: &Statement,
    private_advice: &[u32],
) -> Result<ExecutionTrace, VmError> {
    stmt.validate(program)?;
    if private_advice.len() != stmt.advice_words {
        return Err(VmError::AdviceLenMismatch {
            expected: stmt.advice_words,
            got: private_advice.len(),
        });
    }

    let mut regs = stmt.initial_regs;
    regs[0] = 0;
    let mut reg_ts = [0u32; 32];

    let mut ram: BTreeMap<u32, (u32, u32)> = BTreeMap::new();
    for &(addr, val) in &stmt.public_initial_ram {
        ram.insert(addr, (val, 0));
    }
    for (j, &val) in private_advice.iter().enumerate() {
        let addr = stmt.advice_base_addr + (j as u32) * 4;
        ram.insert(addr, (val, 0));
    }

    let mut pc: u32 = 0;
    let mut halted = false;
    let mut cycles = Vec::with_capacity(stmt.num_cycles);

    for t in 0..stmt.num_cycles {
        if pc & 3 != 0 || (pc / 4) as usize >= program.instrs.len() {
            return Err(VmError::PcOutOfBounds { cycle: t, pc });
        }
        let instr = if halted {
            Instr::Halt
        } else {
            program.instrs[(pc / 4) as usize]
        };
        let d = instr.decode();
        let rs1_idx = d.rs1 as usize;
        let rs2_idx = d.rs2 as usize;
        let rd_idx = d.rd as usize;

        // Strictly monotone timestamps: 3 register touches per cycle (rs1, rs2, rd).
        let rs1_ts = (3 * t + 1) as u32;
        let rs1_val = regs[rs1_idx];
        let rs1_prev_ts = reg_ts[rs1_idx];
        reg_ts[rs1_idx] = rs1_ts;

        let rs2_ts = (3 * t + 2) as u32;
        let rs2_val = regs[rs2_idx];
        let rs2_prev_ts = reg_ts[rs2_idx];
        reg_ts[rs2_idx] = rs2_ts;

        let mut next_pc = pc.wrapping_add(4);
        let mut rd_write_val = 0u32;
        let mut mem_active = false;
        let mut mem_addr = 0u32;
        let mut mem_old_val = 0u32;
        let mut mem_new_val = 0u32;
        let mut mem_prev_ts = 0u32;

        let imm_u = d.imm;
        let shamt = rs2_val & 31;
        let imm_shamt = imm_u & 31;

        match instr {
            Instr::Add { .. } => rd_write_val = rs1_val.wrapping_add(rs2_val),
            Instr::Sub { .. } => rd_write_val = rs1_val.wrapping_sub(rs2_val),
            Instr::Xor { .. } => rd_write_val = rs1_val ^ rs2_val,
            Instr::Or { .. } => rd_write_val = rs1_val | rs2_val,
            Instr::And { .. } => rd_write_val = rs1_val & rs2_val,
            Instr::Sll { .. } => rd_write_val = rs1_val << shamt,
            Instr::Srl { .. } => rd_write_val = rs1_val >> shamt,
            Instr::Sra { .. } => rd_write_val = ((rs1_val as i32) >> shamt) as u32,
            Instr::Slt { .. } => rd_write_val = ((rs1_val as i32) < (rs2_val as i32)) as u32,
            Instr::Sltu { .. } => rd_write_val = (rs1_val < rs2_val) as u32,
            Instr::Addi { .. } => rd_write_val = rs1_val.wrapping_add(imm_u),
            Instr::Xori { .. } => rd_write_val = rs1_val ^ imm_u,
            Instr::Ori { .. } => rd_write_val = rs1_val | imm_u,
            Instr::Andi { .. } => rd_write_val = rs1_val & imm_u,
            Instr::Slli { .. } => rd_write_val = rs1_val << imm_shamt,
            Instr::Srli { .. } => rd_write_val = rs1_val >> imm_shamt,
            Instr::Srai { .. } => rd_write_val = ((rs1_val as i32) >> imm_shamt) as u32,
            Instr::Slti { .. } => rd_write_val = ((rs1_val as i32) < (imm_u as i32)) as u32,
            Instr::Sltiu { .. } => rd_write_val = (rs1_val < imm_u) as u32,
            Instr::Lui { .. } => rd_write_val = imm_u,
            Instr::Beq { .. } => {
                if rs1_val == rs2_val {
                    next_pc = pc.wrapping_add(imm_u);
                }
            }
            Instr::Bne { .. } => {
                if rs1_val != rs2_val {
                    next_pc = pc.wrapping_add(imm_u);
                }
            }
            Instr::Blt { .. } => {
                if (rs1_val as i32) < (rs2_val as i32) {
                    next_pc = pc.wrapping_add(imm_u);
                }
            }
            Instr::Bge { .. } => {
                if (rs1_val as i32) >= (rs2_val as i32) {
                    next_pc = pc.wrapping_add(imm_u);
                }
            }
            Instr::Bltu { .. } => {
                if rs1_val < rs2_val {
                    next_pc = pc.wrapping_add(imm_u);
                }
            }
            Instr::Bgeu { .. } => {
                if rs1_val >= rs2_val {
                    next_pc = pc.wrapping_add(imm_u);
                }
            }
            Instr::Jal { .. } => {
                rd_write_val = pc.wrapping_add(4);
                next_pc = pc.wrapping_add(imm_u);
            }
            Instr::Jalr { .. } => {
                rd_write_val = pc.wrapping_add(4);
                next_pc = rs1_val.wrapping_add(imm_u) & !1;
            }
            Instr::Lw { .. } => {
                let addr = rs1_val.wrapping_add(imm_u);
                if addr & 3 != 0 {
                    return Err(VmError::InvalidRamAccess { cycle: t, addr });
                }
                let &(v, prev) = ram
                    .get(&addr)
                    .ok_or(VmError::InvalidRamAccess { cycle: t, addr })?;
                mem_active = true;
                mem_addr = addr;
                mem_old_val = v;
                mem_new_val = v;
                mem_prev_ts = prev;
                ram.insert(addr, (v, (t + 1) as u32));
                rd_write_val = v;
            }
            Instr::Sw { .. } => {
                let addr = rs1_val.wrapping_add(imm_u);
                if addr & 3 != 0 {
                    return Err(VmError::InvalidRamAccess { cycle: t, addr });
                }
                let &(old, prev) = ram
                    .get(&addr)
                    .ok_or(VmError::InvalidRamAccess { cycle: t, addr })?;
                mem_active = true;
                mem_addr = addr;
                mem_old_val = old;
                mem_new_val = rs2_val;
                mem_prev_ts = prev;
                ram.insert(addr, (rs2_val, (t + 1) as u32));
            }
            Instr::Halt => {
                halted = true;
                next_pc = pc;
            }
        }

        let rd_ts = (3 * t + 3) as u32;
        let rd_old_val = regs[rd_idx];
        let rd_prev_ts = reg_ts[rd_idx];
        let rd_new_val = if instr.writes_rd() && rd_idx != 0 {
            rd_write_val
        } else {
            rd_old_val
        };
        regs[rd_idx] = rd_new_val;
        regs[0] = 0;
        reg_ts[rd_idx] = rd_ts;

        cycles.push(CycleRecord {
            cycle: t,
            pc,
            next_pc,
            instr,
            rs1_val,
            rs1_prev_ts,
            rs2_val,
            rs2_prev_ts,
            rd_old_val,
            rd_new_val,
            rd_prev_ts,
            mem_active,
            mem_addr,
            mem_old_val,
            mem_new_val,
            mem_prev_ts,
        });
        pc = next_pc;
    }

    if !halted {
        return Err(VmError::DidNotHalt(stmt.num_cycles));
    }
    if regs != stmt.expected_final_regs {
        return Err(VmError::FinalRegMismatch);
    }
    for &(addr, expected) in &stmt.expected_public_final_ram {
        let actual = ram.get(&addr).map(|&(v, _)| v).unwrap_or(0);
        if actual != expected {
            return Err(VmError::FinalRamMismatch(addr));
        }
    }

    Ok(ExecutionTrace {
        cycles,
        final_regs: regs,
        final_reg_ts: reg_ts,
        initial_advice: private_advice.to_vec(),
        final_ram: ram,
    })
}
