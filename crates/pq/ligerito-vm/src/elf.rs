//! Pure-Rust RV32I ELF32 loader for `ligerito-vm` (zero external dependencies).
//!
//! Supports standard little-endian RV32I ELF32 binaries (`ET_EXEC` / `EM_RISCV`),
//! decoding the executable `PT_LOAD` segment directly into [`Program`] instructions.
//! - `AUIPC` is lowered to `Instr::Lui` using the instruction's VM PC.
//! - `ECALL` and `EBREAK` lower to `Instr::Halt`.
//! - Unsupported extensions (compressed `RVC`, `M`, byte/halfword loads & stores, CSRs)
//!   fail closed with [`VmError::InvalidInstruction`].

use crate::isa::{Instr, Program, VmError};

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS32: u8 = 1;
const ELFDATA2LSB: u8 = 1;
const EM_RISCV: u16 = 243;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, VmError> {
    let bytes: [u8; 2] = buf
        .get(off..off + 2)
        .ok_or_else(|| VmError::InvalidProgram("ELF truncated reading u16".into()))?
        .try_into()
        .map_err(|_| VmError::InvalidProgram("ELF u16 slice error".into()))?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, VmError> {
    let bytes: [u8; 4] = buf
        .get(off..off + 4)
        .ok_or_else(|| VmError::InvalidProgram("ELF truncated reading u32".into()))?
        .try_into()
        .map_err(|_| VmError::InvalidProgram("ELF u32 slice error".into()))?;
    Ok(u32::from_le_bytes(bytes))
}

fn sign_extend(val: u32, bits: u32) -> i32 {
    let shift = 32 - bits;
    ((val << shift) as i32) >> shift
}

/// Decode one little-endian RV32I 32-bit instruction word at VM byte address `pc`.
pub fn decode_rv32i_word(word: u32, pc: u32) -> Result<Instr, VmError> {
    let opcode = word & 0x7f;
    let rd = ((word >> 7) & 0x1f) as u8;
    let funct3 = (word >> 12) & 0x07;
    let rs1 = ((word >> 15) & 0x1f) as u8;
    let rs2 = ((word >> 20) & 0x1f) as u8;
    let funct7 = (word >> 25) & 0x7f;

    match opcode {
        // LUI
        0x37 => Ok(Instr::Lui {
            rd,
            imm: (word & 0xffff_f000) as i32,
        }),
        // AUIPC lowered directly to full-width Lui at VM PC
        0x17 => Ok(Instr::Lui {
            rd,
            imm: pc.wrapping_add(word & 0xffff_f000) as i32,
        }),
        // JAL
        0x6f => {
            let imm = ((word >> 31) << 20)
                | (((word >> 12) & 0xff) << 12)
                | (((word >> 20) & 0x01) << 11)
                | (((word >> 21) & 0x3ff) << 1);
            Ok(Instr::Jal {
                rd,
                offset: sign_extend(imm, 21),
            })
        }
        // JALR
        0x67 => {
            if funct3 != 0 {
                return Err(VmError::InvalidInstruction(format!(
                    "unsupported JALR funct3={funct3} at pc={pc:#x}"
                )));
            }
            let imm = sign_extend(word >> 20, 12);
            Ok(Instr::Jalr { rd, rs1, offset: imm })
        }
        // Branches (B-type)
        0x63 => {
            let imm = ((word >> 31) << 12)
                | (((word >> 7) & 0x01) << 11)
                | (((word >> 25) & 0x3f) << 5)
                | (((word >> 8) & 0x0f) << 1);
            let offset = sign_extend(imm, 13);
            match funct3 {
                0 => Ok(Instr::Beq { rs1, rs2, offset }),
                1 => Ok(Instr::Bne { rs1, rs2, offset }),
                4 => Ok(Instr::Blt { rs1, rs2, offset }),
                5 => Ok(Instr::Bge { rs1, rs2, offset }),
                6 => Ok(Instr::Bltu { rs1, rs2, offset }),
                7 => Ok(Instr::Bgeu { rs1, rs2, offset }),
                _ => Err(VmError::InvalidInstruction(format!(
                    "unsupported branch funct3={funct3} at pc={pc:#x}"
                ))),
            }
        }
        // Loads (LW only)
        0x03 => {
            if funct3 != 2 {
                return Err(VmError::InvalidInstruction(format!(
                    "unsupported load funct3={funct3} (only LW supported) at pc={pc:#x}"
                )));
            }
            let offset = sign_extend(word >> 20, 12);
            Ok(Instr::Lw { rd, rs1, offset })
        }
        // Stores (SW only)
        0x23 => {
            if funct3 != 2 {
                return Err(VmError::InvalidInstruction(format!(
                    "unsupported store funct3={funct3} (only SW supported) at pc={pc:#x}"
                )));
            }
            let imm = (((word >> 25) & 0x7f) << 5) | ((word >> 7) & 0x1f);
            let offset = sign_extend(imm, 12);
            Ok(Instr::Sw { rs1, rs2, offset })
        }
        // OP-IMM (I-type)
        0x13 => {
            let imm = sign_extend(word >> 20, 12);
            let shamt = ((word >> 20) & 0x1f) as u8;
            match funct3 {
                0 => Ok(Instr::Addi { rd, rs1, imm }),
                1 if funct7 == 0x00 => Ok(Instr::Slli { rd, rs1, shamt }),
                2 => Ok(Instr::Slti { rd, rs1, imm }),
                3 => Ok(Instr::Sltiu { rd, rs1, imm }),
                4 => Ok(Instr::Xori { rd, rs1, imm }),
                5 if funct7 == 0x00 => Ok(Instr::Srli { rd, rs1, shamt }),
                5 if funct7 == 0x20 => Ok(Instr::Srai { rd, rs1, shamt }),
                6 => Ok(Instr::Ori { rd, rs1, imm }),
                7 => Ok(Instr::Andi { rd, rs1, imm }),
                _ => Err(VmError::InvalidInstruction(format!(
                    "unsupported OP-IMM funct3={funct3} funct7={funct7:#x} at pc={pc:#x}"
                ))),
            }
        }
        // OP (R-type, base RV32I only)
        0x33 => match (funct3, funct7) {
            (0, 0x00) => Ok(Instr::Add { rd, rs1, rs2 }),
            (0, 0x20) => Ok(Instr::Sub { rd, rs1, rs2 }),
            (1, 0x00) => Ok(Instr::Sll { rd, rs1, rs2 }),
            (2, 0x00) => Ok(Instr::Slt { rd, rs1, rs2 }),
            (3, 0x00) => Ok(Instr::Sltu { rd, rs1, rs2 }),
            (4, 0x00) => Ok(Instr::Xor { rd, rs1, rs2 }),
            (5, 0x00) => Ok(Instr::Srl { rd, rs1, rs2 }),
            (5, 0x20) => Ok(Instr::Sra { rd, rs1, rs2 }),
            (6, 0x00) => Ok(Instr::Or { rd, rs1, rs2 }),
            (7, 0x00) => Ok(Instr::And { rd, rs1, rs2 }),
            _ => Err(VmError::InvalidInstruction(format!(
                "unsupported OP funct3={funct3} funct7={funct7:#x} at pc={pc:#x}"
            ))),
        },
        // SYSTEM (ECALL / EBREAK -> Halt)
        0x73 => {
            if word == 0x0000_0073 || word == 0x0010_0073 {
                Ok(Instr::Halt)
            } else {
                Err(VmError::InvalidInstruction(format!(
                    "unsupported SYSTEM word={word:#010x} at pc={pc:#x}"
                )))
            }
        }
        _ => Err(VmError::InvalidInstruction(format!(
            "unsupported RV32I opcode={opcode:#04x} word={word:#010x} at pc={pc:#x}"
        ))),
    }
}

/// Encode a `ligerito-vm` [`Instr`] into a standard RV32I 32-bit LE instruction word.
/// Returns `Err` for `Instr::Lui` whose low 12 bits are non-zero or out-of-range immediates.
pub fn encode_rv32i_word(instr: Instr) -> Result<u32, VmError> {
    let encode_i = |opcode: u32, rd: u8, funct3: u32, rs1: u8, imm: i32| -> Result<u32, VmError> {
        if !(-2048..=2047).contains(&imm) {
            return Err(VmError::InvalidInstruction(format!(
                "I-type immediate {imm} out of 12-bit signed range"
            )));
        }
        let uimm = (imm as u32) & 0xfff;
        Ok((uimm << 20)
            | ((rs1 as u32 & 0x1f) << 15)
            | ((funct3 & 7) << 12)
            | ((rd as u32 & 0x1f) << 7)
            | opcode)
    };
    let encode_r = |funct7: u32, rs2: u8, rs1: u8, funct3: u32, rd: u8| -> u32 {
        ((funct7 & 0x7f) << 25)
            | ((rs2 as u32 & 0x1f) << 20)
            | ((rs1 as u32 & 0x1f) << 15)
            | ((funct3 & 7) << 12)
            | ((rd as u32 & 0x1f) << 7)
            | 0x33
    };
    let encode_b = |funct3: u32, rs1: u8, rs2: u8, offset: i32| -> Result<u32, VmError> {
        if (offset & 1) != 0 || !(-4096..=4094).contains(&offset) {
            return Err(VmError::InvalidInstruction(format!(
                "B-type offset {offset} out of range or unaligned"
            )));
        }
        let o = offset as u32;
        Ok((((o >> 12) & 1) << 31)
            | (((o >> 5) & 0x3f) << 25)
            | ((rs2 as u32 & 0x1f) << 20)
            | ((rs1 as u32 & 0x1f) << 15)
            | ((funct3 & 7) << 12)
            | (((o >> 1) & 0xf) << 8)
            | (((o >> 11) & 1) << 7)
            | 0x63)
    };

    match instr {
        Instr::Add { rd, rs1, rs2 } => Ok(encode_r(0x00, rs2, rs1, 0, rd)),
        Instr::Sub { rd, rs1, rs2 } => Ok(encode_r(0x20, rs2, rs1, 0, rd)),
        Instr::Sll { rd, rs1, rs2 } => Ok(encode_r(0x00, rs2, rs1, 1, rd)),
        Instr::Slt { rd, rs1, rs2 } => Ok(encode_r(0x00, rs2, rs1, 2, rd)),
        Instr::Sltu { rd, rs1, rs2 } => Ok(encode_r(0x00, rs2, rs1, 3, rd)),
        Instr::Xor { rd, rs1, rs2 } => Ok(encode_r(0x00, rs2, rs1, 4, rd)),
        Instr::Srl { rd, rs1, rs2 } => Ok(encode_r(0x00, rs2, rs1, 5, rd)),
        Instr::Sra { rd, rs1, rs2 } => Ok(encode_r(0x20, rs2, rs1, 5, rd)),
        Instr::Or { rd, rs1, rs2 } => Ok(encode_r(0x00, rs2, rs1, 6, rd)),
        Instr::And { rd, rs1, rs2 } => Ok(encode_r(0x00, rs2, rs1, 7, rd)),
        Instr::Addi { rd, rs1, imm } => encode_i(0x13, rd, 0, rs1, imm),
        Instr::Slti { rd, rs1, imm } => encode_i(0x13, rd, 2, rs1, imm),
        Instr::Sltiu { rd, rs1, imm } => encode_i(0x13, rd, 3, rs1, imm),
        Instr::Xori { rd, rs1, imm } => encode_i(0x13, rd, 4, rs1, imm),
        Instr::Ori { rd, rs1, imm } => encode_i(0x13, rd, 6, rs1, imm),
        Instr::Andi { rd, rs1, imm } => encode_i(0x13, rd, 7, rs1, imm),
        Instr::Slli { rd, rs1, shamt } => Ok((((shamt as u32) & 0x1f) << 20)
            | ((rs1 as u32 & 0x1f) << 15)
            | (1 << 12)
            | ((rd as u32 & 0x1f) << 7)
            | 0x13),
        Instr::Srli { rd, rs1, shamt } => Ok((((shamt as u32) & 0x1f) << 20)
            | ((rs1 as u32 & 0x1f) << 15)
            | (5 << 12)
            | ((rd as u32 & 0x1f) << 7)
            | 0x13),
        Instr::Srai { rd, rs1, shamt } => Ok((0x20 << 25)
            | (((shamt as u32) & 0x1f) << 20)
            | ((rs1 as u32 & 0x1f) << 15)
            | (5 << 12)
            | ((rd as u32 & 0x1f) << 7)
            | 0x13),
        Instr::Lui { rd, imm } => {
            if (imm as u32) & 0xfff != 0 {
                return Err(VmError::InvalidInstruction(format!(
                    "LUI immediate {imm:#x} has non-zero low 12 bits"
                )));
            }
            Ok(((imm as u32) & 0xffff_f000) | ((rd as u32 & 0x1f) << 7) | 0x37)
        }
        Instr::Beq { rs1, rs2, offset } => encode_b(0, rs1, rs2, offset),
        Instr::Bne { rs1, rs2, offset } => encode_b(1, rs1, rs2, offset),
        Instr::Blt { rs1, rs2, offset } => encode_b(4, rs1, rs2, offset),
        Instr::Bge { rs1, rs2, offset } => encode_b(5, rs1, rs2, offset),
        Instr::Bltu { rs1, rs2, offset } => encode_b(6, rs1, rs2, offset),
        Instr::Bgeu { rs1, rs2, offset } => encode_b(7, rs1, rs2, offset),
        Instr::Jal { rd, offset } => {
            if (offset & 1) != 0 || !(-1_048_576..=1_048_574).contains(&offset) {
                return Err(VmError::InvalidInstruction(format!(
                    "JAL offset {offset} out of range or unaligned"
                )));
            }
            let o = offset as u32;
            Ok((((o >> 20) & 1) << 31)
                | (((o >> 1) & 0x3ff) << 21)
                | (((o >> 11) & 1) << 20)
                | (((o >> 12) & 0xff) << 12)
                | ((rd as u32 & 0x1f) << 7)
                | 0x6f)
        }
        Instr::Jalr { rd, rs1, offset } => encode_i(0x67, rd, 0, rs1, offset),
        Instr::Lw { rd, rs1, offset } => encode_i(0x03, rd, 2, rs1, offset),
        Instr::Sw { rs1, rs2, offset } => {
            if !(-2048..=2047).contains(&offset) {
                return Err(VmError::InvalidInstruction(format!(
                    "SW offset {offset} out of 12-bit signed range"
                )));
            }
            let o = (offset as u32) & 0xfff;
            Ok((((o >> 5) & 0x7f) << 25)
                | ((rs2 as u32 & 0x1f) << 20)
                | ((rs1 as u32 & 0x1f) << 15)
                | (2 << 12)
                | ((o & 0x1f) << 7)
                | 0x23)
        }
        Instr::Halt => Ok(0x0000_0073), // ECALL
    }
}

/// Build a minimal valid little-endian RV32I ELF32 image containing `words` at `vaddr = 0`, `entry = 0`.
pub fn build_minimal_rv32i_elf(words: &[u32]) -> Vec<u8> {
    let ehdr_len = 52usize;
    let phdr_len = 32usize;
    let code_off = ehdr_len + phdr_len;
    let code_len = words.len() * 4;
    let mut out = vec![0u8; code_off + code_len];

    // ELF32 header
    out[0..4].copy_from_slice(&ELF_MAGIC);
    out[4] = ELFCLASS32;
    out[5] = ELFDATA2LSB;
    out[6] = 1; // EV_CURRENT
    out[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    out[18..20].copy_from_slice(&EM_RISCV.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
    out[24..28].copy_from_slice(&0u32.to_le_bytes()); // e_entry
    out[28..32].copy_from_slice(&(ehdr_len as u32).to_le_bytes()); // e_phoff
    out[40..42].copy_from_slice(&(ehdr_len as u16).to_le_bytes()); // e_ehsize
    out[42..44].copy_from_slice(&(phdr_len as u16).to_le_bytes()); // e_phentsize
    out[44..46].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // Program header (PT_LOAD | PF_X | PF_R)
    let ph = &mut out[ehdr_len..ehdr_len + phdr_len];
    ph[0..4].copy_from_slice(&PT_LOAD.to_le_bytes());
    ph[4..8].copy_from_slice(&(code_off as u32).to_le_bytes()); // p_offset
    ph[8..12].copy_from_slice(&0u32.to_le_bytes()); // p_vaddr
    ph[12..16].copy_from_slice(&0u32.to_le_bytes()); // p_paddr
    ph[16..20].copy_from_slice(&(code_len as u32).to_le_bytes()); // p_filesz
    ph[20..24].copy_from_slice(&(code_len as u32).to_le_bytes()); // p_memsz
    ph[24..28].copy_from_slice(&(PF_X | 4).to_le_bytes()); // p_flags (R|X)
    ph[28..32].copy_from_slice(&4u32.to_le_bytes()); // p_align

    for (i, &w) in words.iter().enumerate() {
        let off = code_off + i * 4;
        out[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

impl Program {
    /// Decode a slice of little-endian RV32I instruction words into a [`Program`].
    pub fn from_rv32i_words(words: &[u32]) -> Result<Self, VmError> {
        if words.is_empty() {
            return Err(VmError::InvalidProgram("RV32I word stream is empty".into()));
        }
        let mut instrs = Vec::with_capacity(words.len());
        for (i, &w) in words.iter().enumerate() {
            instrs.push(decode_rv32i_word(w, (i as u32).wrapping_mul(4))?);
        }
        Self::new(instrs)
    }

    /// Load a standard little-endian RV32I ELF32 binary's executable `PT_LOAD` segment.
    /// Rejects non-executable `PT_LOAD` segments before materializing RAM so `.rodata`/`.data`/`.bss`
    /// are never silently dropped or allocated.
    /// Use [`Program::from_elf_with_ram`] when the binary carries initialized data segments.
    pub fn from_elf(elf_bytes: &[u8]) -> Result<Self, VmError> {
        let (prog, _) = Self::from_elf_inner(elf_bytes, false)?;
        Ok(prog)
    }

    /// Load a standard little-endian RV32I `ET_EXEC` ELF32 binary's executable `PT_LOAD` segment
    /// plus any non-executable `PT_LOAD` data segments (4-byte aligned, zero-filling `.bss`).
    pub fn from_elf_with_ram(elf_bytes: &[u8]) -> Result<(Self, Vec<(u32, u32)>), VmError> {
        Self::from_elf_inner(elf_bytes, true)
    }

    fn from_elf_inner(elf_bytes: &[u8], allow_ram: bool) -> Result<(Self, Vec<(u32, u32)>), VmError> {
        const MAX_DATA_SEGMENTS: usize = 16;
        const MAX_TOTAL_DATA_MEMSZ: usize = 2 * 1024 * 1024;
        const MAX_EXEC_FILESZ: usize = 1_048_572; // <= RV32I 21-bit signed JAL range - 4
        const MAX_JAL_TRAMPOLINE_OFF: u32 = 1_048_574;
        if elf_bytes.len() < 52 {
            return Err(VmError::InvalidProgram("ELF32 header shorter than 52 bytes".into()));
        }
        if elf_bytes[0..4] != ELF_MAGIC {
            return Err(VmError::InvalidProgram("invalid ELF magic".into()));
        }
        if elf_bytes[4] != ELFCLASS32 {
            return Err(VmError::InvalidProgram("only ELF32 is supported (EI_CLASS != 1)".into()));
        }
        if elf_bytes[5] != ELFDATA2LSB {
            return Err(VmError::InvalidProgram("only little-endian ELF32 is supported".into()));
        }
        let e_type = read_u16_le(elf_bytes, 16)?;
        if e_type != 2 {
            return Err(VmError::InvalidProgram(format!(
                "unsupported ELF e_type={e_type} (expected 2 ET_EXEC)"
            )));
        }
        let e_machine = read_u16_le(elf_bytes, 18)?;
        if e_machine != EM_RISCV {
            return Err(VmError::InvalidProgram(format!(
                "unsupported ELF e_machine={e_machine} (expected {EM_RISCV} EM_RISCV)"
            )));
        }
        let e_entry = read_u32_le(elf_bytes, 24)?;
        let e_phoff = read_u32_le(elf_bytes, 28)? as usize;
        let e_phentsize = read_u16_le(elf_bytes, 42)? as usize;
        let e_phnum = read_u16_le(elf_bytes, 44)? as usize;
        if e_phentsize < 32 {
            return Err(VmError::InvalidProgram("ELF e_phentsize < 32".into()));
        }
        if (e_entry & 3) != 0 {
            return Err(VmError::InvalidProgram(format!(
                "ELF e_entry {e_entry:#x} is not 4-byte aligned"
            )));
        }

        let mut exec_seg: Option<(u32, usize, usize, usize)> = None;
        let mut data_segs: Vec<(u32, usize, usize, usize)> = Vec::new();
        let mut total_dmemsz: usize = 0;
        for i in 0..e_phnum {
            let off = e_phoff
                .checked_add(i.checked_mul(e_phentsize).ok_or_else(|| {
                    VmError::InvalidProgram("ELF program header offset overflow".into())
                })?)
                .ok_or_else(|| VmError::InvalidProgram("ELF program header offset overflow".into()))?;
            if off.checked_add(32).map_or(true, |end| end > elf_bytes.len()) {
                return Err(VmError::InvalidProgram("ELF program header out of bounds".into()));
            }
            let p_type = read_u32_le(elf_bytes, off)?;
            let p_offset = read_u32_le(elf_bytes, off + 4)? as usize;
            let p_vaddr = read_u32_le(elf_bytes, off + 8)?;
            let p_filesz = read_u32_le(elf_bytes, off + 16)? as usize;
            let p_memsz = read_u32_le(elf_bytes, off + 20)? as usize;
            let p_flags = read_u32_le(elf_bytes, off + 24)?;
            if p_type == PT_LOAD {
                if (p_flags & PF_X) != 0 {
                    if exec_seg.is_some() {
                        return Err(VmError::InvalidProgram(
                            "multiple executable PT_LOAD segments not supported".into(),
                        ));
                    }
                    exec_seg = Some((p_vaddr, p_offset, p_filesz, p_memsz));
                } else if p_memsz > 0 {
                    if !allow_ram {
                        return Err(VmError::InvalidProgram(
                            "ELF contains non-executable PT_LOAD data segment; use Program::from_elf_with_ram"
                                .into(),
                        ));
                    }
                    if data_segs.len() >= MAX_DATA_SEGMENTS {
                        return Err(VmError::InvalidProgram(
                            "ELF exceeds maximum non-executable PT_LOAD segment count".into(),
                        ));
                    }
                    total_dmemsz = total_dmemsz
                        .checked_add(p_memsz)
                        .filter(|&tot| tot <= MAX_TOTAL_DATA_MEMSZ)
                        .ok_or_else(|| {
                            VmError::InvalidProgram(
                                "ELF total data/BSS size exceeds 2 MiB loader limit".into(),
                            )
                        })?;
                    data_segs.push((p_vaddr, p_offset, p_filesz, p_memsz));
                }
            }
        }

        let (p_vaddr, p_offset, p_filesz, p_memsz) = exec_seg
            .ok_or_else(|| VmError::InvalidProgram("no executable PT_LOAD segment found".into()))?;
        if p_memsz != p_filesz {
            return Err(VmError::InvalidProgram(format!(
                "executable segment p_memsz ({p_memsz}) != p_filesz ({p_filesz})"
            )));
        }
        if p_filesz == 0 || (p_filesz & 3) != 0 {
            return Err(VmError::InvalidProgram(format!(
                "executable segment size {p_filesz} must be non-zero and 4-byte aligned"
            )));
        }
        let seg_end = p_offset
            .checked_add(p_filesz)
            .ok_or_else(|| VmError::InvalidProgram("ELF segment bounds overflow".into()))?;
        let seg_bytes = elf_bytes
            .get(p_offset..seg_end)
            .ok_or_else(|| VmError::InvalidProgram("ELF executable segment out of bounds".into()))?;
        let seg_vaddr_end = p_vaddr
            .checked_add(p_filesz as u32)
            .ok_or_else(|| VmError::InvalidProgram("ELF vaddr overflow".into()))?;
        if e_entry < p_vaddr || e_entry >= seg_vaddr_end {
            return Err(VmError::InvalidProgram(format!(
                "ELF e_entry {e_entry:#x} outside executable segment [{p_vaddr:#x}, {seg_vaddr_end:#x})"
            )));
        }
        if ((e_entry.wrapping_sub(p_vaddr)) & 3) != 0 {
            return Err(VmError::InvalidProgram(format!(
                "ELF e_entry {e_entry:#x} is not 4-byte aligned relative to p_vaddr {p_vaddr:#x}"
            )));
        }

        if p_filesz > MAX_EXEC_FILESZ {
            return Err(VmError::InvalidProgram(format!(
                "executable PT_LOAD p_filesz {p_filesz} exceeds cap {MAX_EXEC_FILESZ}"
            )));
        }
        let need_trampoline = e_entry > p_vaddr;
        let word_count = p_filesz / 4;
        let mut instrs = Vec::with_capacity(word_count + usize::from(need_trampoline));
        if need_trampoline {
            let entry_off = e_entry - p_vaddr;
            let jal_off = entry_off
                .checked_add(4)
                .filter(|&o| o <= MAX_JAL_TRAMPOLINE_OFF)
                .ok_or_else(|| {
                    VmError::InvalidProgram(format!(
                        "trampoline JAL offset {entry_off} exceeds RV32I 21-bit bound"
                    ))
                })?;
            instrs.push(Instr::Jal {
                rd: 0,
                offset: jal_off as i32,
            });
        }
        for (i, chunk) in seg_bytes.chunks_exact(4).enumerate() {
            let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let opcode = word & 0x7f;
            if opcode == 0x67 && (p_vaddr != 0 || need_trampoline) {
                return Err(VmError::InvalidProgram(
                    "JALR in executable segment linked at non-zero p_vaddr or with entry trampoline is unsupported".into(),
                ));
            }
            if opcode == 0x6f && (p_vaddr != 0 || need_trampoline) && ((word >> 7) & 0x1f) != 0 {
                return Err(VmError::InvalidProgram(
                    "JAL with rd != x0 is unsupported when linked at non-zero p_vaddr or with an entry trampoline".into(),
                ));
            }
            let linked_vaddr = p_vaddr.wrapping_add((i as u32).wrapping_mul(4));
            if opcode == 0x17 && (p_vaddr != 0 || need_trampoline) {
                return Err(VmError::InvalidProgram(
                    "AUIPC is unsupported when linked at non-zero p_vaddr or with an entry trampoline".into(),
                ));
            }
            instrs.push(decode_rv32i_word(word, linked_vaddr)?);
        }

        let mut ram_map = std::collections::BTreeMap::<u32, u32>::new();
        for (dvaddr, doff, dfilesz, dmemsz) in data_segs {
            if (dvaddr & 3) != 0 {
                return Err(VmError::InvalidProgram(format!(
                    "data segment vaddr {dvaddr:#x} is not 4-byte aligned"
                )));
            }
            if dfilesz > dmemsz {
                return Err(VmError::InvalidProgram(
                    "data segment p_filesz exceeds p_memsz".into(),
                ));
            }
            if dmemsz > 1024 * 1024 {
                return Err(VmError::InvalidProgram(
                    "data segment exceeds 1 MiB loader limit".into(),
                ));
            }
            let dend = doff
                .checked_add(dfilesz)
                .ok_or_else(|| VmError::InvalidProgram("ELF data segment offset overflow".into()))?;
            let dbytes = elf_bytes
                .get(doff..dend)
                .ok_or_else(|| VmError::InvalidProgram("ELF data segment out of bounds".into()))?;
            let padded_words = dmemsz.div_ceil(4);
            for w_idx in 0..padded_words {
                let addr = dvaddr
                    .checked_add((w_idx as u32).checked_mul(4).ok_or_else(|| {
                        VmError::InvalidProgram("ELF data vaddr overflow".into())
                    })?)
                    .ok_or_else(|| VmError::InvalidProgram("ELF data vaddr overflow".into()))?;
                let mut wb = [0u8; 4];
                let byte_off = w_idx * 4;
                for j in 0..4 {
                    if let Some(&b) = dbytes.get(byte_off + j) {
                        wb[j] = b;
                    }
                }
                if ram_map.insert(addr, u32::from_le_bytes(wb)).is_some() {
                    return Err(VmError::InvalidProgram(format!(
                        "overlapping data segment address {addr:#x}"
                    )));
                }
            }
        }
        let ram: Vec<(u32, u32)> = ram_map.into_iter().collect();
        Ok((Self::new(instrs)?, ram))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::isa::{execute, Statement};
    use crate::prover::{prove_vm, verify_vm, ZkMode};
    use ligerito::AdmissionPolicy;

    #[test]
    fn encode_decode_roundtrip_all_rv32i_opcodes() {
        let samples = vec![
            Instr::Add { rd: 3, rs1: 1, rs2: 2 },
            Instr::Sub { rd: 4, rs1: 5, rs2: 6 },
            Instr::Xor { rd: 7, rs1: 8, rs2: 9 },
            Instr::Or { rd: 10, rs1: 11, rs2: 12 },
            Instr::And { rd: 13, rs1: 14, rs2: 15 },
            Instr::Sll { rd: 16, rs1: 1, rs2: 2 },
            Instr::Srl { rd: 17, rs1: 1, rs2: 2 },
            Instr::Sra { rd: 18, rs1: 1, rs2: 2 },
            Instr::Slt { rd: 19, rs1: 1, rs2: 2 },
            Instr::Sltu { rd: 20, rs1: 1, rs2: 2 },
            Instr::Addi { rd: 1, rs1: 0, imm: -123 },
            Instr::Xori { rd: 2, rs1: 1, imm: 0x7f },
            Instr::Ori { rd: 3, rs1: 2, imm: 0x10 },
            Instr::Andi { rd: 4, rs1: 3, imm: 0xff },
            Instr::Slli { rd: 5, rs1: 4, shamt: 3 },
            Instr::Srli { rd: 6, rs1: 5, shamt: 2 },
            Instr::Srai { rd: 7, rs1: 6, shamt: 1 },
            Instr::Slti { rd: 8, rs1: 7, imm: -5 },
            Instr::Sltiu { rd: 9, rs1: 8, imm: 10 },
            Instr::Lui { rd: 10, imm: 0x1234_5000u32 as i32 },
            Instr::Beq { rs1: 1, rs2: 2, offset: 16 },
            Instr::Bne { rs1: 1, rs2: 2, offset: -8 },
            Instr::Blt { rs1: 1, rs2: 2, offset: 24 },
            Instr::Bge { rs1: 1, rs2: 2, offset: -12 },
            Instr::Bltu { rs1: 1, rs2: 2, offset: 32 },
            Instr::Bgeu { rs1: 1, rs2: 2, offset: -16 },
            Instr::Jal { rd: 1, offset: 44 },
            Instr::Jalr { rd: 0, rs1: 1, offset: 0 },
            Instr::Lw { rd: 5, rs1: 2, offset: 12 },
            Instr::Sw { rs1: 2, rs2: 5, offset: -4 },
            Instr::Halt,
        ];
        for (i, ins) in samples.into_iter().enumerate() {
            let word = encode_rv32i_word(ins).unwrap();
            let decoded = decode_rv32i_word(word, (i as u32) * 4).unwrap();
            assert_eq!(decoded, ins, "mismatch for instruction #{i}: {ins:?}");
        }
        // AUIPC at pc=0x20 with imm=0x0000_1000 lowers to Lui 0x1020.
        let auipc = (0x0000_1000u32) | (5 << 7) | 0x17;
        assert_eq!(
            decode_rv32i_word(auipc, 0x20).unwrap(),
            Instr::Lui { rd: 5, imm: 0x1020 }
        );
        // EBREAK also lowers to Halt.
        assert_eq!(decode_rv32i_word(0x0010_0073, 0).unwrap(), Instr::Halt);
    }

    #[test]
    fn elf_rejects_bad_headers_and_unsupported_opcodes() {
        assert!(Program::from_elf(b"not an elf").is_err());
        let mut bad_class = build_minimal_rv32i_elf(&[0x0000_0073]);
        bad_class[4] = 2; // ELFCLASS64
        assert!(Program::from_elf(&bad_class).is_err());

        let mut bad_mach = build_minimal_rv32i_elf(&[0x0000_0073]);
        bad_mach[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86_64
        assert!(Program::from_elf(&bad_mach).is_err());

        // LB (funct3=0, opcode=0x03) must be rejected.
        let lb_word = (0u32 << 20) | (1 << 15) | (0 << 12) | (2 << 7) | 0x03;
        let bad_op = build_minimal_rv32i_elf(&[lb_word, 0x0000_0073]);
        assert!(Program::from_elf(&bad_op).is_err());

        // Non-ET_EXEC must be rejected.
        let mut bad_type = build_minimal_rv32i_elf(&[0x0000_0073]);
        bad_type[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        assert!(Program::from_elf(&bad_type).is_err());
    }

    #[test]
    fn elf_loads_data_segment_and_validates_statement_bounds() {
        // Build ELF32 with 1 exec segment and 1 data segment (.rodata + .bss).
        let ehdr_len = 52usize;
        let phdr_len = 32usize;
        let code_off = ehdr_len + 2 * phdr_len;
        let code_words = [0x0000_0073u32]; // ECALL
        let data_off = code_off + 4;
        let data_bytes = [0x11u8, 0x22, 0x33, 0x44, 0x55];
        let mut out = vec![0u8; data_off + data_bytes.len()];
        out[0..4].copy_from_slice(&ELF_MAGIC);
        out[4] = ELFCLASS32;
        out[5] = ELFDATA2LSB;
        out[6] = 1;
        out[16..18].copy_from_slice(&2u16.to_le_bytes());
        out[18..20].copy_from_slice(&EM_RISCV.to_le_bytes());
        out[20..24].copy_from_slice(&1u32.to_le_bytes());
        out[28..32].copy_from_slice(&(ehdr_len as u32).to_le_bytes());
        out[40..42].copy_from_slice(&(ehdr_len as u16).to_le_bytes());
        out[42..44].copy_from_slice(&(phdr_len as u16).to_le_bytes());
        out[44..46].copy_from_slice(&2u16.to_le_bytes());
        // phdr 0: exec
        let ph0 = &mut out[ehdr_len..ehdr_len + phdr_len];
        ph0[0..4].copy_from_slice(&PT_LOAD.to_le_bytes());
        ph0[4..8].copy_from_slice(&(code_off as u32).to_le_bytes());
        ph0[16..20].copy_from_slice(&4u32.to_le_bytes());
        ph0[20..24].copy_from_slice(&4u32.to_le_bytes());
        ph0[24..28].copy_from_slice(&(PF_X | 4).to_le_bytes());
        ph0[28..32].copy_from_slice(&4u32.to_le_bytes());
        // phdr 1: data (.rodata 5B + .bss 3B => 2 words)
        let ph1 = &mut out[ehdr_len + phdr_len..ehdr_len + 2 * phdr_len];
        ph1[0..4].copy_from_slice(&PT_LOAD.to_le_bytes());
        ph1[4..8].copy_from_slice(&(data_off as u32).to_le_bytes());
        ph1[8..12].copy_from_slice(&0x3000u32.to_le_bytes());
        ph1[12..16].copy_from_slice(&0x3000u32.to_le_bytes());
        ph1[16..20].copy_from_slice(&(data_bytes.len() as u32).to_le_bytes());
        ph1[20..24].copy_from_slice(&8u32.to_le_bytes());
        ph1[24..28].copy_from_slice(&6u32.to_le_bytes()); // R|W
        ph1[28..32].copy_from_slice(&4u32.to_le_bytes());
        out[code_off..code_off + 4].copy_from_slice(&code_words[0].to_le_bytes());
        out[data_off..data_off + data_bytes.len()].copy_from_slice(&data_bytes);

        // from_elf must reject rather than silently dropping data segment.
        assert!(Program::from_elf(&out).is_err());
        let (prog, ram) = Program::from_elf_with_ram(&out).unwrap();
        assert_eq!(ram, vec![(0x3000, 0x4433_2211), (0x3004, 0x0000_0055)]);

        // Statement::validate must reject overflowing advice_words and invalid register indices.
        let mut stmt = Statement {
            program_digest: prog.program_digest(),
            num_cycles: 4,
            initial_regs: [0u32; 32],
            public_initial_ram: vec![],
            expected_final_regs: [0u32; 32],
            expected_public_final_ram: vec![],
            advice_base_addr: 0x2000,
            advice_words: 1usize << 32,
        };
        assert!(stmt.validate(&prog).is_err());
        stmt.advice_words = 1;
        let bad_prog = Program {
            instrs: vec![Instr::Add { rd: 65, rs1: 0, rs2: 3 }],
        };
        stmt.program_digest = bad_prog.program_digest();
        assert!(stmt.validate(&bad_prog).is_err());
    }

    #[test]
    fn elf_rejects_auipc_when_relocated_and_misaligned_entry() {
        let build_exec_elf = |p_vaddr: u32, e_entry: u32, words: &[u32]| -> Vec<u8> {
            let ehdr_len = 52usize;
            let phdr_len = 32usize;
            let code_off = ehdr_len + phdr_len;
            let code_bytes = words.len() * 4;
            let mut out = vec![0u8; code_off + code_bytes];
            out[0..4].copy_from_slice(b"\x7fELF");
            out[4] = 1;
            out[5] = 1;
            out[6] = 1;
            out[16..18].copy_from_slice(&2u16.to_le_bytes());
            out[18..20].copy_from_slice(&243u16.to_le_bytes());
            out[20..24].copy_from_slice(&1u32.to_le_bytes());
            out[24..28].copy_from_slice(&e_entry.to_le_bytes());
            out[28..32].copy_from_slice(&(ehdr_len as u32).to_le_bytes());
            out[40..42].copy_from_slice(&(ehdr_len as u16).to_le_bytes());
            out[42..44].copy_from_slice(&(phdr_len as u16).to_le_bytes());
            out[44..46].copy_from_slice(&1u16.to_le_bytes());
            let ph = &mut out[ehdr_len..ehdr_len + phdr_len];
            ph[0..4].copy_from_slice(&PT_LOAD.to_le_bytes());
            ph[4..8].copy_from_slice(&(code_off as u32).to_le_bytes());
            ph[8..12].copy_from_slice(&p_vaddr.to_le_bytes());
            ph[12..16].copy_from_slice(&p_vaddr.to_le_bytes());
            ph[16..20].copy_from_slice(&(code_bytes as u32).to_le_bytes());
            ph[20..24].copy_from_slice(&(code_bytes as u32).to_le_bytes());
            ph[24..28].copy_from_slice(&(PF_X | 4).to_le_bytes());
            ph[28..32].copy_from_slice(&4u32.to_le_bytes());
            for (i, w) in words.iter().enumerate() {
                out[code_off + i * 4..code_off + (i + 1) * 4].copy_from_slice(&w.to_le_bytes());
            }
            out
        };

        // AUIPC targeting outside the executable segment (data address far above 0x1000) must still be rejected.
        let auipc_x1_far = 0x5000_0000u32 | (1u32 << 7) | 0x17u32;
        let halt = encode_rv32i_word(Instr::Halt).unwrap();
        let elf_reloc_auipc = build_exec_elf(0x1000, 0x1000, &[auipc_x1_far, halt]);
        assert!(Program::from_elf(&elf_reloc_auipc).is_err());

        // AUIPC with entry trampoline (p_vaddr == 0, e_entry == 4) must also be rejected.
        let elf_trampoline_auipc = build_exec_elf(0, 4, &[halt, auipc_x1_far, halt]);
        assert!(Program::from_elf(&elf_trampoline_auipc).is_err());

        // AUIPC at p_vaddr == 0 with no trampoline remains accepted.
        let elf_ok = build_exec_elf(0, 0, &[auipc_x1_far, halt]);
        assert!(Program::from_elf(&elf_ok).is_ok());

        // Misaligned e_entry must be rejected.
        let elf_misaligned = build_exec_elf(0x1000, 0x1002, &[halt, halt]);
        assert!(Program::from_elf(&elf_misaligned).is_err());
    }

    #[test]
    fn elf_loads_and_proves_hvzk_release128() {
        // Computes x10 = ram[0x1000] + advice[0x2000], writes result to ram[0x1004], then ECALL.
        let instrs = [
            Instr::Lui { rd: 1, imm: 0x1000 },
            Instr::Lui { rd: 2, imm: 0x2000 },
            Instr::Lw { rd: 3, rs1: 1, offset: 0 },
            Instr::Lw { rd: 4, rs1: 2, offset: 0 },
            Instr::Add { rd: 10, rs1: 3, rs2: 4 },
            Instr::Sw { rs1: 1, rs2: 10, offset: 4 },
            Instr::Halt,
        ];
        let words: Vec<u32> = instrs
            .iter()
            .map(|&i| encode_rv32i_word(i).unwrap())
            .collect();
        let elf = build_minimal_rv32i_elf(&words);
        let prog = Program::from_elf(&elf).unwrap();
        assert_eq!(prog.instrs, instrs);

        let mut init_regs = [0u32; 32];
        let mut final_regs = [0u32; 32];
        final_regs[1] = 0x1000;
        final_regs[2] = 0x2000;
        final_regs[3] = 17;
        final_regs[4] = 25;
        final_regs[10] = 42;
        init_regs[0] = 0;

        let stmt = Statement {
            program_digest: prog.program_digest(),
            num_cycles: 16,
            initial_regs: init_regs,
            public_initial_ram: vec![(0x1000, 17), (0x1004, 0)],
            expected_final_regs: final_regs,
            expected_public_final_ram: vec![(0x1000, 17), (0x1004, 42)],
            advice_base_addr: 0x2000,
            advice_words: 1,
        };
        let trace = execute(&prog, &stmt, &[25]).unwrap();
        assert_eq!(trace.cycles.len(), 16);

        let proof = prove_vm(&prog, &stmt, &[25], ZkMode::Hvzk, AdmissionPolicy::Release128, 12)
            .unwrap();
        assert!(verify_vm(&prog, &stmt, &proof, AdmissionPolicy::Release128).unwrap());
    }

    #[test]
    fn rejects_excessive_bss_data_segments_without_allocating_ram() {
        let phnum: u16 = 32;
        let phoff: usize = 52;
        let text_off: usize = phoff + (phnum as usize) * 32;
        let mut elf = vec![0u8; text_off + 4];
        elf[0..4].copy_from_slice(&ELF_MAGIC);
        elf[4] = ELFCLASS32;
        elf[5] = ELFDATA2LSB;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&EM_RISCV.to_le_bytes());
        elf[24..28].copy_from_slice(&0u32.to_le_bytes()); // e_entry
        elf[28..32].copy_from_slice(&(phoff as u32).to_le_bytes());
        elf[42..44].copy_from_slice(&32u16.to_le_bytes());
        elf[44..46].copy_from_slice(&phnum.to_le_bytes());
        // PH0: 4-byte exec segment (NOP)
        let mut put_ph = |idx: usize, vaddr: u32, off: u32, filesz: u32, memsz: u32, flags: u32| {
            let p = phoff + idx * 32;
            elf[p..p + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            elf[p + 4..p + 8].copy_from_slice(&off.to_le_bytes());
            elf[p + 8..p + 12].copy_from_slice(&vaddr.to_le_bytes());
            elf[p + 12..p + 16].copy_from_slice(&vaddr.to_le_bytes());
            elf[p + 16..p + 20].copy_from_slice(&filesz.to_le_bytes());
            elf[p + 20..p + 24].copy_from_slice(&memsz.to_le_bytes());
            elf[p + 24..p + 28].copy_from_slice(&flags.to_le_bytes());
        };
        put_ph(0, 0, text_off as u32, 4, 4, PF_X);
        // PH1..PH31: 31 BSS-only 1 MiB segments (31 MiB total)
        for i in 1..(phnum as usize) {
            put_ph(i, 0x10_0000u32 * (i as u32), 0, 0, 1024 * 1024, 0x6);
        }
        elf[text_off..text_off + 4].copy_from_slice(&0x0000_0013u32.to_le_bytes());
        assert!(Program::from_elf(&elf).is_err());
        assert!(Program::from_elf_with_ram(&elf).is_err());
    }
}
