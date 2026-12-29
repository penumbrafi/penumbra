//! `ligerito-vm`: sound binary-field RV32I zkVM prover over `ligerito` with both
//! [`ZkMode::Fast`] and [`ZkMode::Hvzk`] modes.
//!
//! Architecture:
//! - Exact 1-cycle RV32I instruction semantics (31 opcodes) over `GF(2^128)`.
//! - Exact ROM selector tied to `pc_bits` and SHA-256 `program_digest`.
//! - Characteristic-2-safe multiplicative offline memory checking (grand products over `GF(2^128)`
//!   with post-`cm_1` Fiat-Shamir challenges `(α, β, γ)`).
//! - 2-commit `GrindedLigeritoProof` integration enforced by `ligerito::AdmissionPolicy`.
//!
//! Disclaimer:
//! - Unaudited engineering code. Not yet externally audited for high-value production custody.

pub mod arith;
pub mod cs;
pub mod elf;
pub mod isa;
pub mod prover;

pub use elf::{build_minimal_rv32i_elf, decode_rv32i_word, encode_rv32i_word};
pub use isa::{execute, CycleRecord, ExecutionTrace, Instr, Program, Statement, VmError};
pub use ligerito::AdmissionPolicy;
pub use prover::{prove_vm, verify_vm, VmProof, ZkMode};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arith::{synthesize_phase1, synthesize_phase2};
    use crate::cs::{fe, Cs};
    use crate::prover::{prove_vm_from_trace, prove_vm_with_tamper};
    use ligerito_binary_fields::BinaryFieldElement;
    use std::time::Instant;

    fn fib_program() -> Program {
        // Computes fib(5) = 5 in x2 (29 cycles total -> num_cycles = 32).
        Program::new(vec![
            Instr::Addi { rd: 1, rs1: 0, imm: 0 },      // 0x00: a = 0
            Instr::Addi { rd: 2, rs1: 0, imm: 1 },      // 0x04: b = 1
            Instr::Addi { rd: 3, rs1: 0, imm: 4 },      // 0x08: n = 4
            Instr::Beq { rs1: 3, rs2: 0, offset: 24 },  // 0x0c: if n==0 -> 0x24
            Instr::Add { rd: 4, rs1: 1, rs2: 2 },       // 0x10: tmp = a + b
            Instr::Add { rd: 1, rs1: 2, rs2: 0 },       // 0x14: a = b
            Instr::Add { rd: 2, rs1: 4, rs2: 0 },       // 0x18: b = tmp
            Instr::Addi { rd: 3, rs1: 3, imm: -1 },     // 0x1c: n -= 1
            Instr::Jal { rd: 0, offset: -20 },          // 0x20: -> 0x0c
            Instr::Halt,                                // 0x24
        ])
        .unwrap()
    }

    fn build_stmt_from_exec(
        program: &Program,
        num_cycles: usize,
        public_initial_ram: Vec<(u32, u32)>,
        advice_base_addr: u32,
        advice: &[u32],
    ) -> (Statement, ExecutionTrace) {
        let mut init_regs = [0u32; 32];
        let mut regs = init_regs;
        let mut ram_map: std::collections::BTreeMap<u32, u32> =
            public_initial_ram.iter().copied().collect();
        for (j, &v) in advice.iter().enumerate() {
            ram_map.insert(advice_base_addr + (j as u32) * 4, v);
        }

        // First run execute with dummy expected outputs by running a lightweight sim via placeholder stmt.
        let mut pc: u32 = 0;
        let mut halted = false;
        for _ in 0..num_cycles {
            let ins = if halted {
                Instr::Halt
            } else {
                program.instrs[(pc / 4) as usize]
            };
            let d = ins.decode();
            let rs1 = regs[d.rs1 as usize];
            let rs2 = regs[d.rs2 as usize];
            let mut npc = pc.wrapping_add(4);
            let mut wval = 0u32;
            let imm = d.imm;
            match ins {
                Instr::Add { .. } => wval = rs1.wrapping_add(rs2),
                Instr::Sub { .. } => wval = rs1.wrapping_sub(rs2),
                Instr::Xor { .. } => wval = rs1 ^ rs2,
                Instr::Or { .. } => wval = rs1 | rs2,
                Instr::And { .. } => wval = rs1 & rs2,
                Instr::Sll { .. } => wval = rs1 << (rs2 & 31),
                Instr::Srl { .. } => wval = rs1 >> (rs2 & 31),
                Instr::Sra { .. } => wval = ((rs1 as i32) >> (rs2 & 31)) as u32,
                Instr::Slt { .. } => wval = ((rs1 as i32) < (rs2 as i32)) as u32,
                Instr::Sltu { .. } => wval = (rs1 < rs2) as u32,
                Instr::Addi { .. } => wval = rs1.wrapping_add(imm),
                Instr::Xori { .. } => wval = rs1 ^ imm,
                Instr::Ori { .. } => wval = rs1 | imm,
                Instr::Andi { .. } => wval = rs1 & imm,
                Instr::Slli { .. } => wval = rs1 << (imm & 31),
                Instr::Srli { .. } => wval = rs1 >> (imm & 31),
                Instr::Srai { .. } => wval = ((rs1 as i32) >> (imm & 31)) as u32,
                Instr::Slti { .. } => wval = ((rs1 as i32) < (imm as i32)) as u32,
                Instr::Sltiu { .. } => wval = (rs1 < imm) as u32,
                Instr::Lui { .. } => wval = imm,
                Instr::Beq { .. } => {
                    if rs1 == rs2 {
                        npc = pc.wrapping_add(imm);
                    }
                }
                Instr::Bne { .. } => {
                    if rs1 != rs2 {
                        npc = pc.wrapping_add(imm);
                    }
                }
                Instr::Blt { .. } => {
                    if (rs1 as i32) < (rs2 as i32) {
                        npc = pc.wrapping_add(imm);
                    }
                }
                Instr::Bge { .. } => {
                    if (rs1 as i32) >= (rs2 as i32) {
                        npc = pc.wrapping_add(imm);
                    }
                }
                Instr::Bltu { .. } => {
                    if rs1 < rs2 {
                        npc = pc.wrapping_add(imm);
                    }
                }
                Instr::Bgeu { .. } => {
                    if rs1 >= rs2 {
                        npc = pc.wrapping_add(imm);
                    }
                }
                Instr::Jal { .. } => {
                    wval = pc.wrapping_add(4);
                    npc = pc.wrapping_add(imm);
                }
                Instr::Jalr { .. } => {
                    wval = pc.wrapping_add(4);
                    npc = rs1.wrapping_add(imm) & !1;
                }
                Instr::Lw { .. } => {
                    wval = ram_map[&rs1.wrapping_add(imm)];
                }
                Instr::Sw { .. } => {
                    ram_map.insert(rs1.wrapping_add(imm), rs2);
                }
                Instr::Halt => {
                    halted = true;
                    npc = pc;
                }
            }
            if ins.writes_rd() && d.rd != 0 {
                regs[d.rd as usize] = wval;
            }
            regs[0] = 0;
            pc = npc;
        }
        assert!(halted, "test program did not halt");
        init_regs[0] = 0;
        let expected_pub_final: Vec<(u32, u32)> = public_initial_ram
            .iter()
            .map(|&(a, _)| (a, ram_map[&a]))
            .collect();
        let stmt = Statement {
            program_digest: program.program_digest(),
            num_cycles,
            initial_regs: init_regs,
            public_initial_ram,
            expected_final_regs: regs,
            expected_public_final_ram: expected_pub_final,
            advice_base_addr,
            advice_words: advice.len(),
        };
        let trace = execute(program, &stmt, advice).unwrap();
        (stmt, trace)
    }

    #[test]
    fn test_rv32i_fibonacci_fast_and_hvzk() {
        let prog = fib_program();
        let (stmt, _trace) = build_stmt_from_exec(&prog, 32, vec![], 0x2000, &[]);
        assert_eq!(stmt.expected_final_regs[1], 3);
        assert_eq!(stmt.expected_final_regs[2], 5);
        assert_eq!(stmt.expected_final_regs[3], 0);

        let mut cs = Cs::new(true);
        let io = synthesize_phase1(&mut cs, &prog, &stmt, Some(&_trace)).unwrap();
        let n1 = cs.num_vars() - 1;
        synthesize_phase2(&mut cs, &io, &stmt, fe(0x12345), fe(0x6789a), fe(0xbcdef));
        cs.check_satisfied().expect("fib R1CS must satisfy");
        assert!(cs.no_unconstrained_witness_variables());
        println!(
            "[fib-32] n1={n1}, n2={}, constraints={}",
            cs.phase2_vars(),
            cs.constraints.len()
        );

        for mode in [ZkMode::Fast, ZkMode::Hvzk] {
            let t0 = Instant::now();
            let proof = prove_vm(
                &prog,
                &stmt,
                &[],
                mode,
                AdmissionPolicy::Release128,
                12,
            )
            .expect("prove_vm");
            let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;

            let t1 = Instant::now();
            let ok = verify_vm(&prog, &stmt, &proof, AdmissionPolicy::Release128)
                .expect("verify_vm");
            let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;

            println!(
                "[fib-32 {mode:?} Release128 grind=12] log=({},{}) Q={} prove={prove_ms:.1}ms verify={verify_ms:.1}ms size={:.1} KiB ok={ok}",
                proof.log1,
                proof.log2,
                proof.queries,
                proof.approx_byte_size() as f64 / 1024.0
            );
            assert!(ok, "fib {mode:?} proof must verify");
        }
    }

    #[test]
    fn test_rv32i_full_alu_shifts_branches_ram() {
        // Exercises all 31 opcodes in one deterministic program.
        let prog = Program::new(vec![
            Instr::Lui { rd: 1, imm: 0x1000 },          // 0x00: x1 = 0x1000
            Instr::Addi { rd: 2, rs1: 0, imm: 42 },     // 0x04: x2 = 42
            Instr::Addi { rd: 3, rs1: 0, imm: -5 },     // 0x08: x3 = -5
            Instr::Add { rd: 4, rs1: 2, rs2: 3 },       // 0x0c: x4 = 37
            Instr::Sub { rd: 5, rs1: 2, rs2: 3 },       // 0x10: x5 = 47
            Instr::Xor { rd: 6, rs1: 2, rs2: 5 },       // 0x14
            Instr::Or { rd: 7, rs1: 2, rs2: 5 },        // 0x18
            Instr::And { rd: 8, rs1: 2, rs2: 5 },       // 0x1c
            Instr::Slli { rd: 9, rs1: 2, shamt: 3 },    // 0x20: 336
            Instr::Srli { rd: 10, rs1: 9, shamt: 2 },   // 0x24: 84
            Instr::Srai { rd: 11, rs1: 3, shamt: 1 },   // 0x28: -3
            Instr::Addi { rd: 12, rs1: 0, imm: 2 },     // 0x2c
            Instr::Sll { rd: 13, rs1: 2, rs2: 12 },     // 0x30: 168
            Instr::Srl { rd: 14, rs1: 13, rs2: 12 },    // 0x34: 42
            Instr::Sra { rd: 15, rs1: 3, rs2: 12 },     // 0x38: -2
            Instr::Slt { rd: 16, rs1: 3, rs2: 2 },      // 0x3c: 1
            Instr::Sltu { rd: 17, rs1: 3, rs2: 2 },     // 0x40: 0
            Instr::Slti { rd: 18, rs1: 3, imm: 0 },     // 0x44: 1
            Instr::Sltiu { rd: 19, rs1: 2, imm: 100 },  // 0x48: 1
            Instr::Xori { rd: 20, rs1: 2, imm: 0xff },  // 0x4c
            Instr::Ori { rd: 21, rs1: 2, imm: 0x100 },  // 0x50
            Instr::Andi { rd: 22, rs1: 2, imm: 0x0f },  // 0x54
            Instr::Sw { rs1: 1, rs2: 4, offset: 0 },    // 0x58: ram[0x1000] = 37
            Instr::Lw { rd: 23, rs1: 1, offset: 0 },    // 0x5c: x23 = 37
            Instr::Beq { rs1: 23, rs2: 4, offset: 8 },  // 0x60: taken -> 0x68
            Instr::Addi { rd: 24, rs1: 0, imm: 99 },    // 0x64: skipped
            Instr::Bne { rs1: 23, rs2: 2, offset: 8 },  // 0x68: taken -> 0x70
            Instr::Addi { rd: 24, rs1: 0, imm: 99 },    // 0x6c: skipped
            Instr::Blt { rs1: 3, rs2: 2, offset: 8 },   // 0x70: taken -> 0x78
            Instr::Addi { rd: 24, rs1: 0, imm: 99 },    // 0x74: skipped
            Instr::Bge { rs1: 2, rs2: 3, offset: 8 },   // 0x78: taken -> 0x80
            Instr::Addi { rd: 24, rs1: 0, imm: 99 },    // 0x7c: skipped
            Instr::Bltu { rs1: 2, rs2: 3, offset: 8 },  // 0x80: taken -> 0x88
            Instr::Addi { rd: 24, rs1: 0, imm: 99 },    // 0x84: skipped
            Instr::Bgeu { rs1: 3, rs2: 2, offset: 8 },  // 0x88: taken -> 0x90
            Instr::Addi { rd: 24, rs1: 0, imm: 99 },    // 0x8c: skipped
            Instr::Jal { rd: 25, offset: 8 },           // 0x90: x25 = 0x94, -> 0x98
            Instr::Halt,                                // 0x94 (jump target target for Jalr)
            Instr::Addi { rd: 26, rs1: 0, imm: 0x95 },  // 0x98: low bit cleared by Jalr!
            Instr::Jalr { rd: 27, rs1: 26, offset: 0 }, // 0x9c: x27 = 0xa0, -> 0x94 Halt
        ])
        .unwrap();

        let (stmt, _tr) = build_stmt_from_exec(&prog, 64, vec![(0x1000, 0)], 0x2000, &[]);
        assert_eq!(stmt.expected_final_regs[4], 37);
        assert_eq!(stmt.expected_final_regs[5], 47);
        assert_eq!(stmt.expected_final_regs[11], (-3i32) as u32);
        assert_eq!(stmt.expected_final_regs[15], (-2i32) as u32);
        assert_eq!(stmt.expected_final_regs[16], 1);
        assert_eq!(stmt.expected_final_regs[17], 0);
        assert_eq!(stmt.expected_final_regs[23], 37);
        assert_eq!(stmt.expected_final_regs[24], 0); // all skipped branches respected!
        assert_eq!(stmt.expected_final_regs[25], 0x94);
        assert_eq!(stmt.expected_final_regs[27], 0xa0);
        assert_eq!(stmt.expected_public_final_ram, vec![(0x1000, 37)]);

        let t0 = Instant::now();
        let proof = prove_vm(&prog, &stmt, &[], ZkMode::Fast, AdmissionPolicy::Release128, 12)
            .expect("full ISA prove");
        let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let t1 = Instant::now();
        let ok = verify_vm(&prog, &stmt, &proof, AdmissionPolicy::Release128).unwrap();
        let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
        println!(
            "[full-isa-64 Fast Release128 grind=12] log=({},{}) Q={} prove={prove_ms:.1}ms verify={verify_ms:.1}ms size={:.1} KiB ok={ok}",
            proof.log1,
            proof.log2,
            proof.queries,
            proof.approx_byte_size() as f64 / 1024.0
        );
        assert!(ok);
    }

    #[test]
    fn test_rv32i_private_poker_pot_settlement_hvzk() {
        // Private advice RAM at 0x2000: [a_c1, a_c2, b_c1, b_c2] encoded as (rank << 2) | suit.
        // Public RAM at 0x1000: [pot, winner, payout_a, payout_b].
        // Computes heads-up 2-card hand score (pair bonus = 1000), selects winner,
        // and enforces chip conservation `payout_a + payout_b == pot` in RAM.
        let prog = Program::new(vec![
            Instr::Lui { rd: 1, imm: 0x1000 },           // 0x00: pub base
            Instr::Lui { rd: 2, imm: 0x2000 },           // 0x04: private advice base
            Instr::Lw { rd: 3, rs1: 1, offset: 0 },      // 0x08: x3 = pot
            // Load private hole cards
            Instr::Lw { rd: 4, rs1: 2, offset: 0 },      // 0x0c: a_c1
            Instr::Lw { rd: 5, rs1: 2, offset: 4 },      // 0x10: a_c2
            Instr::Lw { rd: 6, rs1: 2, offset: 8 },      // 0x14: b_c1
            Instr::Lw { rd: 7, rs1: 2, offset: 12 },     // 0x18: b_c2
            // Extract ranks (>> 2)
            Instr::Srli { rd: 4, rs1: 4, shamt: 2 },     // 0x1c: r_a1
            Instr::Srli { rd: 5, rs1: 5, shamt: 2 },     // 0x20: r_a2
            Instr::Srli { rd: 6, rs1: 6, shamt: 2 },     // 0x24: r_b1
            Instr::Srli { rd: 7, rs1: 7, shamt: 2 },     // 0x28: r_b2
            // Score A into x10: max*16 + min + (pair ? 1000 : 0)
            Instr::Bgeu { rs1: 4, rs2: 5, offset: 12 },  // 0x2c: if r_a1 >= r_a2 -> 0x38
            Instr::Add { rd: 8, rs1: 5, rs2: 0 },        // 0x30: hi=r_a2
            Instr::Add { rd: 9, rs1: 4, rs2: 0 },        // 0x34: lo=r_a1
            Instr::Jal { rd: 0, offset: 12 },            // 0x38? wait, fix offsets below
            Instr::Halt,
        ]);
        drop(prog);

        // Exact jump offsets (carefully verified):
        let prog = Program::new(vec![
            Instr::Lui { rd: 1, imm: 0x1000 },           // 0x00: pub base
            Instr::Lui { rd: 2, imm: 0x2000 },           // 0x04: private advice base
            Instr::Lw { rd: 3, rs1: 1, offset: 0 },      // 0x08: x3 = pot
            Instr::Lw { rd: 4, rs1: 2, offset: 0 },      // 0x0c: a_c1
            Instr::Lw { rd: 5, rs1: 2, offset: 4 },      // 0x10: a_c2
            Instr::Lw { rd: 6, rs1: 2, offset: 8 },      // 0x14: b_c1
            Instr::Lw { rd: 7, rs1: 2, offset: 12 },     // 0x18: b_c2
            Instr::Srli { rd: 4, rs1: 4, shamt: 2 },     // 0x1c: r_a1
            Instr::Srli { rd: 5, rs1: 5, shamt: 2 },     // 0x20: r_a2
            Instr::Srli { rd: 6, rs1: 6, shamt: 2 },     // 0x24: r_b1
            Instr::Srli { rd: 7, rs1: 7, shamt: 2 },     // 0x28: r_b2
            // Score A -> x10
            Instr::Bgeu { rs1: 4, rs2: 5, offset: 16 },  // 0x2c -> 0x3c if r_a1 >= r_a2
            Instr::Add { rd: 8, rs1: 5, rs2: 0 },        // 0x30: hi=r_a2
            Instr::Add { rd: 9, rs1: 4, rs2: 0 },        // 0x34: lo=r_a1
            Instr::Jal { rd: 0, offset: 12 },            // 0x38 -> 0x44
            Instr::Add { rd: 8, rs1: 4, rs2: 0 },        // 0x3c: hi=r_a1
            Instr::Add { rd: 9, rs1: 5, rs2: 0 },        // 0x40: lo=r_a2
            Instr::Slli { rd: 10, rs1: 8, shamt: 4 },    // 0x44: hi*16
            Instr::Add { rd: 10, rs1: 10, rs2: 9 },      // 0x48: + lo
            Instr::Bne { rs1: 4, rs2: 5, offset: 8 },    // 0x4c -> 0x54 if not pair
            Instr::Addi { rd: 10, rs1: 10, imm: 1000 },  // 0x50: pair bonus
            // Score B -> x11
            Instr::Bgeu { rs1: 6, rs2: 7, offset: 16 },  // 0x54 -> 0x64 if r_b1 >= r_b2
            Instr::Add { rd: 8, rs1: 7, rs2: 0 },        // 0x58
            Instr::Add { rd: 9, rs1: 6, rs2: 0 },        // 0x5c
            Instr::Jal { rd: 0, offset: 12 },            // 0x60 -> 0x6c
            Instr::Add { rd: 8, rs1: 6, rs2: 0 },        // 0x64
            Instr::Add { rd: 9, rs1: 7, rs2: 0 },        // 0x68
            Instr::Slli { rd: 11, rs1: 8, shamt: 4 },    // 0x6c
            Instr::Add { rd: 11, rs1: 11, rs2: 9 },      // 0x70
            Instr::Bne { rs1: 6, rs2: 7, offset: 8 },    // 0x74 -> 0x7c
            Instr::Addi { rd: 11, rs1: 11, imm: 1000 },  // 0x78
            // Zero scratch regs holding private cards so ONLY public outcome remains in final regs!
            Instr::Add { rd: 4, rs1: 0, rs2: 0 },        // 0x7c
            Instr::Add { rd: 5, rs1: 0, rs2: 0 },        // 0x80
            Instr::Add { rd: 6, rs1: 0, rs2: 0 },        // 0x84
            Instr::Add { rd: 7, rs1: 0, rs2: 0 },        // 0x88
            Instr::Add { rd: 8, rs1: 0, rs2: 0 },        // 0x8c
            Instr::Add { rd: 9, rs1: 0, rs2: 0 },        // 0x90
            // Compare scores -> (x12=winner, x13=payout_a, x14=payout_b)
            Instr::Bltu { rs1: 11, rs2: 10, offset: 28 }, // 0x94 -> 0xb0 (A wins)
            Instr::Bltu { rs1: 10, rs2: 11, offset: 40 }, // 0x98 -> 0xc0 (B wins)
            // Tie (split pot)
            Instr::Addi { rd: 12, rs1: 0, imm: 0 },      // 0x9c
            Instr::Srli { rd: 13, rs1: 3, shamt: 1 },    // 0xa0
            Instr::Sub { rd: 14, rs1: 3, rs2: 13 },      // 0xa4
            Instr::Jal { rd: 0, offset: 40 },            // 0xa8 -> 0xd0
            Instr::Halt,                                 // 0xac (unreachable pad)
            // A wins
            Instr::Addi { rd: 12, rs1: 0, imm: 1 },      // 0xb0
            Instr::Add { rd: 13, rs1: 3, rs2: 0 },       // 0xb4
            Instr::Addi { rd: 14, rs1: 0, imm: 0 },      // 0xb8
            Instr::Jal { rd: 0, offset: 20 },            // 0xbc -> 0xd0
            // B wins
            Instr::Addi { rd: 12, rs1: 0, imm: 2 },      // 0xc0
            Instr::Addi { rd: 13, rs1: 0, imm: 0 },      // 0xc4
            Instr::Add { rd: 14, rs1: 3, rs2: 0 },       // 0xc8
            Instr::Jal { rd: 0, offset: 4 },             // 0xcc -> 0xd0
            // Scrub score regs (do NOT leak private hand strength in expected_final_regs!)
            Instr::Add { rd: 10, rs1: 0, rs2: 0 },       // 0xd0
            Instr::Add { rd: 11, rs1: 0, rs2: 0 },       // 0xd4
            // Commit public settlement to RAM
            Instr::Sw { rs1: 1, rs2: 12, offset: 4 },    // 0xd8: winner
            Instr::Sw { rs1: 1, rs2: 13, offset: 8 },    // 0xdc: payout_a
            Instr::Sw { rs1: 1, rs2: 14, offset: 12 },   // 0xe0: payout_b
            Instr::Halt,                                 // 0xe4
        ])
        .unwrap();

        let pot = 500u32;
        // Private deal: Player A has Pocket Aces (A♠, A♥), Player B has K♦, Q♣.
        let card = |rank: u32, suit: u32| (rank << 2) | suit;
        let private_advice = [card(14, 0), card(14, 1), card(13, 2), card(12, 3)];
        let pub_init = vec![(0x1000, pot), (0x1004, 0), (0x1008, 0), (0x100c, 0)];
        let (stmt, _tr) = build_stmt_from_exec(&prog, 64, pub_init, 0x2000, &private_advice);

        // Public outcome ONLY: winner=1, payout_a=500, payout_b=0; hole cards & scores scrubbed!
        assert_eq!(stmt.expected_public_final_ram, vec![
            (0x1000, 500),
            (0x1004, 1),
            (0x1008, 500),
            (0x100c, 0),
        ]);
        assert_eq!(stmt.expected_final_regs[4..12], [0; 8]);
        assert_eq!(stmt.expected_final_regs[13] + stmt.expected_final_regs[14], pot);

        let t0 = Instant::now();
        let proof = prove_vm(
            &prog,
            &stmt,
            &private_advice,
            ZkMode::Hvzk,
            AdmissionPolicy::Release128,
            12,
        )
        .expect("poker HVZK prove");
        let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = Instant::now();
        let ok = verify_vm(&prog, &stmt, &proof, AdmissionPolicy::Release128)
            .expect("poker HVZK verify");
        let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
        println!(
            "[poker-hvzk-64 Release128 grind=12] log=({},{}) Q={} prove={prove_ms:.1}ms verify={verify_ms:.1}ms size={:.1} KiB ok={ok}",
            proof.log1,
            proof.log2,
            proof.queries,
            proof.approx_byte_size() as f64 / 1024.0
        );
        assert!(ok, "poker HVZK proof must verify");
    }

    #[test]
    fn test_no_unconstrained_witness_variables() {
        let prog = fib_program();
        let (stmt, tr) = build_stmt_from_exec(&prog, 32, vec![], 0x2000, &[]);
        let mut cs = Cs::new(true);
        let io = synthesize_phase1(&mut cs, &prog, &stmt, Some(&tr)).unwrap();
        synthesize_phase2(&mut cs, &io, &stmt, fe(7), fe(11), fe(13));
        assert!(cs.no_unconstrained_witness_variables());
    }

    // ---------------- 5 Adversarial Forgery Tests ----------------

    #[test]
    fn attack_forged_output_register() {
        let prog = fib_program();
        let (mut stmt, tr) = build_stmt_from_exec(&prog, 32, vec![], 0x2000, &[]);
        // Sanity: honest baseline proof verifies under Release128.
        let honest = prove_vm_from_trace(
            &prog,
            &stmt,
            &tr,
            ZkMode::Hvzk,
            AdmissionPolicy::Release128,
            12,
            true,
        )
        .unwrap();
        assert!(verify_vm(&prog, &stmt, &honest, AdmissionPolicy::Release128).unwrap());

        // Cheat: claim fib(5) == 999 instead of 5.
        stmt.expected_final_regs[2] = 999;
        let proof = prove_vm_from_trace(
            &prog,
            &stmt,
            &tr,
            ZkMode::Hvzk,
            AdmissionPolicy::Release128,
            12,
            false,
        )
        .unwrap();
        assert!(!verify_vm(&prog, &stmt, &proof, AdmissionPolicy::Release128).unwrap());
    }

    #[test]
    fn attack_forged_ram_read() {
        let prog = Program::new(vec![
            Instr::Lui { rd: 1, imm: 0x1000 },
            Instr::Lw { rd: 2, rs1: 1, offset: 0 },
            Instr::Halt,
        ])
        .unwrap();
        let (stmt, mut tr) = build_stmt_from_exec(&prog, 8, vec![(0x1000, 42)], 0x2000, &[]);
        let honest = prove_vm_from_trace(
            &prog,
            &stmt,
            &tr,
            ZkMode::Fast,
            AdmissionPolicy::Release128,
            12,
            true,
        )
        .unwrap();
        assert!(verify_vm(&prog, &stmt, &honest, AdmissionPolicy::Release128).unwrap());

        // Cheat: lie that Lw read 777 instead of 42.
        tr.cycles[1].mem_old_val = 777;
        tr.cycles[1].mem_new_val = 777;
        tr.cycles[1].rd_new_val = 777;
        let proof = prove_vm_from_trace(
            &prog,
            &stmt,
            &tr,
            ZkMode::Fast,
            AdmissionPolicy::Release128,
            12,
            false,
        )
        .unwrap();
        assert!(!verify_vm(&prog, &stmt, &proof, AdmissionPolicy::Release128).unwrap());
    }

    #[test]
    fn attack_forged_pc_jump() {
        let prog = fib_program();
        let (stmt, mut tr) = build_stmt_from_exec(&prog, 32, vec![], 0x2000, &[]);
        let honest = prove_vm_from_trace(
            &prog,
            &stmt,
            &tr,
            ZkMode::Fast,
            AdmissionPolicy::Release128,
            12,
            true,
        )
        .unwrap();
        assert!(verify_vm(&prog, &stmt, &honest, AdmissionPolicy::Release128).unwrap());

        // Cheat: jump directly from cycle 0 (PC=0) to Halt (PC=0x24) by forging cycle 1's PC.
        tr.cycles[0].next_pc = 0x24;
        tr.cycles[1].pc = 0x24;
        let proof = prove_vm_from_trace(
            &prog,
            &stmt,
            &tr,
            ZkMode::Fast,
            AdmissionPolicy::Release128,
            12,
            false,
        )
        .unwrap();
        assert!(!verify_vm(&prog, &stmt, &proof, AdmissionPolicy::Release128).unwrap());
    }

    #[test]
    fn attack_forged_add_carry() {
        let prog = Program::new(vec![
            Instr::Addi { rd: 1, rs1: 0, imm: 7 },
            Instr::Addi { rd: 2, rs1: 0, imm: 9 },
            Instr::Add { rd: 3, rs1: 1, rs2: 2 },
            Instr::Halt,
        ])
        .unwrap();
        let (stmt, tr) = build_stmt_from_exec(&prog, 8, vec![], 0x2000, &[]);
        let honest = prove_vm_from_trace(
            &prog,
            &stmt,
            &tr,
            ZkMode::Fast,
            AdmissionPolicy::Release128,
            12,
            true,
        )
        .unwrap();
        assert!(verify_vm(&prog, &stmt, &honest, AdmissionPolicy::Release128).unwrap());

        // Cheat: flip an internal carry/witness bit inside Phase 1 assignment before committing.
        let proof = prove_vm_with_tamper(
            &prog,
            &stmt,
            &tr,
            ZkMode::Fast,
            AdmissionPolicy::Release128,
            12,
            false,
            |cs| {
                // Corrupt a middle ALU bit variable (carry/sum in cycle 2).
                let idx = cs.num_vars() / 2;
                cs.values[idx] = cs.values[idx].add(&fe(1));
            },
        )
        .unwrap();
        assert!(!verify_vm(&prog, &stmt, &proof, AdmissionPolicy::Release128).unwrap());
    }

    #[test]
    fn attack_forged_rom_instruction() {
        let prog = fib_program();
        let (stmt, mut tr) = build_stmt_from_exec(&prog, 32, vec![], 0x2000, &[]);
        let honest = prove_vm_from_trace(
            &prog,
            &stmt,
            &tr,
            ZkMode::Fast,
            AdmissionPolicy::Release128,
            12,
            true,
        )
        .unwrap();
        assert!(verify_vm(&prog, &stmt, &honest, AdmissionPolicy::Release128).unwrap());

        // Cheat: substitute a different instruction at cycle 0 than what ROM holds.
        tr.cycles[0].instr = Instr::Addi { rd: 1, rs1: 0, imm: 123 };
        let proof = prove_vm_from_trace(
            &prog,
            &stmt,
            &tr,
            ZkMode::Fast,
            AdmissionPolicy::Release128,
            12,
            false,
        )
        .unwrap();
        assert!(!verify_vm(&prog, &stmt, &proof, AdmissionPolicy::Release128).unwrap());
    }

    #[test]
    fn attack_forged_sel_pc_odd_parity() {
        let mut cs = Cs::new(true);
        let b0 = cs.alloc_bit(true);
        let b1 = cs.alloc_bit(true);
        let b2 = cs.alloc_bit(true);
        let b3 = cs.alloc_bit(false);
        cs.enforce_one_hot(&[b0, b1, b2, b3]);
        assert!(cs.check_satisfied().is_err(), "odd-parity [1,1,1,0] must fail one-hot check");

        let prog = fib_program();
        let (stmt, tr) = build_stmt_from_exec(&prog, 32, vec![], 0x2000, &[]);
        // Cycle 0 has pc=0 (var pc_bits=32, pc_var=1, sel_pc starts right after pc_var).
        let sel_pc_base = 1 + 32 + 1;
        let proof = prove_vm_with_tamper(
            &prog,
            &stmt,
            &tr,
            ZkMode::Fast,
            AdmissionPolicy::Release128,
            12,
            false,
            |cs| {
                // Flip sel_pc[0..3] from [1,0,0,0] to [0,1,1,1] (odd parity sum=1, XOR=0).
                cs.values[sel_pc_base] = fe(0);
                cs.values[sel_pc_base + 1] = fe(1);
                cs.values[sel_pc_base + 2] = fe(1);
                cs.values[sel_pc_base + 3] = fe(1);
            },
        )
        .unwrap();
        assert!(!verify_vm(&prog, &stmt, &proof, AdmissionPolicy::Release128).unwrap());
    }

    #[test]
    fn attack_forged_sel_op_odd_parity() {
        let prog = fib_program();
        let (stmt, tr) = build_stmt_from_exec(&prog, 32, vec![], 0x2000, &[]);
        let num_prog = prog.instrs.len();
        // Cycle 0: pc_bits(32) + pc_var(1) + sel_pc(num_prog) + instr_word(1) -> sel_op[0..31].
        let sel_op_base = 1 + 32 + 1 + num_prog + 1;
        let proof = prove_vm_with_tamper(
            &prog,
            &stmt,
            &tr,
            ZkMode::Fast,
            AdmissionPolicy::Release128,
            12,
            false,
            |cs| {
                // Flip opcodes {0, 1, 28} -> odd parity sum=1.
                for idx in [0usize, 1, 28] {
                    let cur = cs.values[sel_op_base + idx];
                    cs.values[sel_op_base + idx] = cur.add(&fe(1));
                }
            },
        )
        .unwrap();
        assert!(!verify_vm(&prog, &stmt, &proof, AdmissionPolicy::Release128).unwrap());
    }
}
