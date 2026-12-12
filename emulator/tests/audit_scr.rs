//! Audit of `bitcoin-script-riscv` (on-chain RISC-V scripts) against the emulator.
//! See `BitVMX-CPU/docs/script-audit/` for the tickets (SCR-0NN).
//!
//! The EXECUTE leaves are run by the PROVER to prove its own trace step (client
//! `execution.rs`: the key comes from `get_key_from_opcode`, the prover posts the leaf).
//! The protocol is only sound if, for a given opcode and given reads, **exactly one**
//! `trace_step` (write address, write value, next pc, next micro) is accepted by **any**
//! leaf. Otherwise a lying prover makes its hash chain diverge on a step it can prove, the
//! n-ary search lands there, and the verifier has nothing left to challenge.
//!
//! Test kinds (same convention as the EMU audit):
//! * `scrNNN_demo_*`: shows a bug that is not fixed in the CPU (SCR-004 is fixed in the client).
//! * `scrNNN_*` (no prefix): asserts the fixed behaviour (SCR-001, 002, 003, 005, 006, 007).
//! * `fuzz_*` / `check_*`: regression checks that must keep passing.
//!
//! Run: `cargo test --release -p emulator --test audit_scr -- --nocapture --include-ignored`

use std::collections::HashMap;
use std::sync::OnceLock;

use bitcoin_script_riscv::riscv::{
    challenges::execute_challenge,
    instruction_mapping::{create_verification_script_mapping, get_key_from_opcode, InstructionMapping},
};
use bitvmx_cpu_definitions::{
    challenge::ChallengeType,
    constants::LAST_STEP_INIT,
    memory::{Chunk, MemoryAccessType, MemoryWitness},
    trace::{
        compute_step_hash, generate_initial_step_hash, hash_to_string, ProgramCounter, TraceRWStep,
        TraceRead, TraceStep, TraceWrite,
    },
};
use emulator::{
    ExecutionResult,
    constants::REGISTERS_BASE_ADDRESS,
    executor::{fetcher::execute_step, utils::FailConfiguration, verifier::verify_script},
    loader::program::{Program, Section},
};

const CODE: u32 = 0x1000;
const DATA: u32 = 0x4000_0000;
const DATA_SIZE: u32 = 0x200;
const AUX_1: u32 = REGISTERS_BASE_ADDRESS + 32 * 4;
const AUX_2: u32 = REGISTERS_BASE_ADDRESS + 33 * 4;

fn reg(r: u32) -> u32 {
    REGISTERS_BASE_ADDRESS + r * 4
}

// ---------------------------------------------------------------------------------------------
// Encoders
// ---------------------------------------------------------------------------------------------

fn enc_r(f7: u32, rs2: u32, rs1: u32, f3: u32, rd: u32) -> u32 {
    (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | 0x33
}
fn enc_i(imm: i32, rs1: u32, f3: u32, rd: u32, op: u32) -> u32 {
    (((imm as u32) & 0xfff) << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op
}
fn enc_shift(f7: u32, shamt: u32, rs1: u32, f3: u32, rd: u32) -> u32 {
    (f7 << 25) | ((shamt & 0x1f) << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | 0x13
}
fn enc_s(imm: i32, rs2: u32, rs1: u32, f3: u32) -> u32 {
    let imm = imm as u32;
    (((imm >> 5) & 0x7f) << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | ((imm & 0x1f) << 7) | 0x23
}
fn enc_b(imm: i32, rs2: u32, rs1: u32, f3: u32) -> u32 {
    let imm = imm as u32;
    (((imm >> 12) & 1) << 31)
        | (((imm >> 5) & 0x3f) << 25)
        | (rs2 << 20)
        | (rs1 << 15)
        | (f3 << 12)
        | (((imm >> 1) & 0xf) << 8)
        | (((imm >> 11) & 1) << 7)
        | 0x63
}
fn enc_u(imm: u32, rd: u32, op: u32) -> u32 {
    (imm & 0xffff_f000) | (rd << 7) | op
}
fn enc_j(imm: i32, rd: u32) -> u32 {
    let imm = imm as u32;
    (((imm >> 20) & 1) << 31)
        | (((imm >> 1) & 0x3ff) << 21)
        | (((imm >> 11) & 1) << 20)
        | (((imm >> 12) & 0xff) << 12)
        | (rd << 7)
        | 0x6f
}

const ECALL: u32 = 0x0000_0073;
const NOP: u32 = 0x0000_0013; // addi x0, x0, 0

// ---------------------------------------------------------------------------------------------
// Emulator / script helpers
// ---------------------------------------------------------------------------------------------

fn mapping() -> &'static Option<InstructionMapping> {
    static M: OnceLock<Option<InstructionMapping>> = OnceLock::new();
    M.get_or_init(|| Some(create_verification_script_mapping(REGISTERS_BASE_ADDRESS)))
}

fn machine(opcode: u32, regs: &[(u32, u32)], data: &[u32]) -> Program {
    let mut p = Program::new(CODE, REGISTERS_BASE_ADDRESS, 0);
    p.add_section(Section::new_with_data("code", vec![opcode.to_be(), 0], CODE, 8, true, false, true));
    let mut d: Vec<u32> = data.iter().map(|x| x.to_be()).collect();
    d.resize((DATA_SIZE / 4) as usize, 0);
    p.add_section(Section::new_with_data("data", d, DATA, DATA_SIZE, false, true, true));
    for (r, v) in regs {
        if *r != 0 {
            p.registers.set(*r, *v, 0);
        }
    }
    p
}

/// Executes one RISC-V instruction (all its micro-instructions) and returns the honest traces.
fn run_instruction(opcode: u32, regs: &[(u32, u32)], data: &[u32]) -> Vec<TraceRWStep> {
    let mut p = machine(opcode, regs, data);
    let mut traces = vec![];
    loop {
        let t = execute_step(&mut p, false, false, FailConfiguration::default())
            .unwrap_or_else(|e| panic!("emulator error {:?} for opcode 0x{:08x}", e, opcode));
        let done = t.trace_step.write_pc.get_micro() == 0;
        traces.push(t);
        if done || p.halt {
            break;
        }
        assert!(traces.len() <= 8, "too many micro steps");
    }
    traces
}

/// The leaf the honest prover uses (key from `get_key_from_opcode`), through the instruction mapping.
fn honest_leaf_accepts(t: &TraceRWStep) -> bool {
    verify_script(t, REGISTERS_BASE_ADDRESS, mapping()).is_ok()
}

/// The direct (non mapping) script for the same trace.
fn direct_script_accepts(t: &TraceRWStep) -> bool {
    verify_script(t, REGISTERS_BASE_ADDRESS, &None).is_ok()
}

/// Runs the leaf `key` (any leaf of the EXECUTE tx) against the trace, i.e. what a prover that
/// chooses that leaf gets. `verify` looks the script up by the opcode's own key, so we map that
/// key to the chosen leaf's script.
fn leaf_accepts(key: &str, t: &TraceRWStep) -> bool {
    let base = mapping().as_ref().unwrap();
    let own_key = get_key_from_opcode(t.read_pc.opcode, t.read_pc.pc.get_micro()).unwrap();
    let mut m: InstructionMapping = HashMap::new();
    m.insert(own_key, base[key].clone());
    verify_script(t, REGISTERS_BASE_ADDRESS, &Some(m)).is_ok()
}

fn step_hash(prev: &[u8; 20], step: &TraceStep) -> [u8; 20] {
    compute_step_hash(&mut blake3::Hasher::new(), prev, &step.to_bytes())
}

/// Trace of a nop-like step: no reads, no write, pc + 4.
fn nop_trace_for(t: &TraceRWStep) -> TraceRWStep {
    let pc = t.read_pc.pc.get_address();
    TraceRWStep::new(
        t.step_number,
        TraceRead::default(),
        TraceRead::default(),
        t.read_pc.clone(),
        TraceStep::new(TraceWrite::default(), ProgramCounter::new(pc + 4, 0)),
        None,
        MemoryWitness::default(),
    )
}

// ---------------------------------------------------------------------------------------------
// Differential fuzzing: emulator honest traces vs. on-chain leaves (completeness + basic soundness)
// ---------------------------------------------------------------------------------------------

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 32) as u32
    }
    fn below(&mut self, n: u32) -> u32 {
        self.next() % n
    }
    fn value(&mut self) -> u32 {
        const EDGE: [u32; 12] = [
            0, 1, 2, 0xffff_ffff, 0x8000_0000, 0x7fff_ffff, 0x8000_0001, 0xffff_fffe, 0xffff, 0x1_0000, 31, 32,
        ];
        match self.below(3) {
            0 => EDGE[self.below(EDGE.len() as u32) as usize],
            1 => self.next() >> self.below(32),
            _ => self.next(),
        }
    }
    fn reg(&mut self) -> u32 {
        // mostly non-zero, sometimes x0
        if self.below(8) == 0 { 0 } else { 1 + self.below(31) }
    }
}

#[derive(Debug, Clone, Copy)]
#[allow(dead_code)] // names are only used in failure messages
enum Kind {
    R(&'static str, u32, u32),
    IArith(&'static str, u32),
    Shift(&'static str, u32, u32),
    Upper(&'static str, u32),
    Branch(&'static str, u32),
    Jal,
    Jalr,
    Load(&'static str, u32),
    Store(&'static str, u32),
}

const KINDS: [Kind; 37] = [
    Kind::R("add", 0x00, 0), Kind::R("sub", 0x20, 0), Kind::R("sll", 0x00, 1), Kind::R("slt", 0x00, 2),
    Kind::R("sltu", 0x00, 3), Kind::R("xor", 0x00, 4), Kind::R("srl", 0x00, 5), Kind::R("sra", 0x20, 5),
    Kind::R("or", 0x00, 6), Kind::R("and", 0x00, 7), Kind::R("mul", 0x01, 0), Kind::R("mulh", 0x01, 1),
    Kind::R("mulhsu", 0x01, 2), Kind::R("mulhu", 0x01, 3), Kind::R("div", 0x01, 4), Kind::R("divu", 0x01, 5),
    Kind::R("rem", 0x01, 6), Kind::R("remu", 0x01, 7),
    Kind::IArith("addi", 0), Kind::IArith("slti", 2), Kind::IArith("sltiu", 3), Kind::IArith("xori", 4),
    Kind::IArith("ori", 6), Kind::IArith("andi", 7),
    Kind::Shift("slli", 0x00, 1), Kind::Shift("srli", 0x00, 5), Kind::Shift("srai", 0x20, 5),
    Kind::Upper("lui", 0x37), Kind::Upper("auipc", 0x17),
    Kind::Branch("beq/bne/blt/bge/bltu/bgeu", 0), Kind::Jal, Kind::Jalr,
    Kind::Load("lb/lh/lw/lbu/lhu", 0), Kind::Store("sb", 0), Kind::Store("sh", 1), Kind::Store("sw", 2),
    Kind::Load("lw", 2),
];

fn random_case(rng: &mut Lcg, kind: Kind) -> (u32, Vec<(u32, u32)>, Vec<u32>) {
    let mut regs: Vec<(u32, u32)> = (1..32).map(|r| (r, rng.value())).collect();
    let data: Vec<u32> = (0..DATA_SIZE / 4).map(|_| rng.next()).collect();
    let (rd, rs1, rs2) = (rng.reg(), rng.reg(), rng.reg());
    let opcode = match kind {
        Kind::R(_, f7, f3) => enc_r(f7, rs2, rs1, f3, rd),
        Kind::IArith(_, f3) => enc_i(rng.next() as i32 >> 20, rs1, f3, rd, 0x13),
        Kind::Shift(_, f7, f3) => enc_shift(f7, rng.below(32), rs1, f3, rd),
        Kind::Upper(_, op) => enc_u(rng.next(), rd, op),
        Kind::Branch(..) => {
            let f3 = [0, 1, 4, 5, 6, 7][rng.below(6) as usize];
            let imm = ((rng.next() as i32) >> 20) & !3; // multiple of 4, 13-bit signed
            if rng.below(3) == 0 {
                // make equal values likely
                let v = rng.value();
                regs[(rs1.max(1) - 1) as usize].1 = v;
                regs[(rs2.max(1) - 1) as usize].1 = v;
            }
            enc_b(imm, rs2, rs1, f3)
        }
        Kind::Jal => enc_j(((rng.next() as i32) >> 11) & !3, rd),
        Kind::Jalr => {
            let rs1 = 1 + rng.below(31);
            regs[(rs1 - 1) as usize].1 = rng.next() & !3;
            enc_i(((rng.next() as i32) >> 20) & !3, rs1, 0, rd, 0x67)
        }
        Kind::Load(_, f3) => {
            let rs1 = 1 + rng.below(31);
            regs[(rs1 - 1) as usize].1 = DATA + 0x80 + rng.below(0x40);
            let f3 = if f3 == 0 { [0, 1, 2, 4, 5][rng.below(5) as usize] } else { f3 };
            enc_i(rng.below(0x80) as i32 - 0x40, rs1, f3, rd, 0x03)
        }
        Kind::Store(_, f3) => {
            let rs1 = 1 + rng.below(31);
            regs[(rs1 - 1) as usize].1 = DATA + 0x80 + rng.below(0x40);
            let rs2 = if rs2 == rs1 { 0 } else { rs2 };
            enc_s(rng.below(0x80) as i32 - 0x40, rs2, rs1, f3)
        }
    };
    (opcode, regs, data)
}

fn mutations(t: &TraceRWStep) -> Vec<(&'static str, TraceRWStep)> {
    let mut v = vec![];
    let mut m = t.clone();
    m.trace_step.write_1.value ^= 1;
    v.push(("write_value^1", m));
    let mut m = t.clone();
    m.trace_step.write_1.address ^= 4;
    v.push(("write_address^4", m));
    let mut m = t.clone();
    let pc = m.trace_step.write_pc.get_address();
    m.trace_step.write_pc = ProgramCounter::new(pc ^ 4, m.trace_step.write_pc.get_micro());
    v.push(("write_pc^4", m));
    let mut m = t.clone();
    m.trace_step.write_pc = ProgramCounter::new(pc, m.trace_step.write_pc.get_micro() ^ 1);
    v.push(("write_micro^1", m));
    v
}

fn fuzz(iterations_per_kind: u32, seed: u64, check_direct: bool) {
    let mut rng = Lcg(seed);
    let mut failures = vec![];
    let mut traces_checked = 0;
    for kind in KINDS {
        for _ in 0..iterations_per_kind {
            let (opcode, regs, data) = random_case(&mut rng, kind);
            for t in run_instruction(opcode, &regs, &data) {
                traces_checked += 1;
                if !honest_leaf_accepts(&t) {
                    failures.push(format!("{:?} 0x{:08x} micro {}: honest trace REJECTED by mapping leaf: {:?}", kind, opcode, t.read_pc.pc.get_micro(), t));
                }
                if check_direct && !direct_script_accepts(&t) {
                    failures.push(format!("{:?} 0x{:08x}: honest trace REJECTED by direct script", kind, opcode));
                }
                for (name, m) in mutations(&t) {
                    if honest_leaf_accepts(&m) {
                        failures.push(format!("{:?} 0x{:08x} micro {}: mutation {} ACCEPTED", kind, opcode, t.read_pc.pc.get_micro(), name));
                    }
                }
            }
        }
    }
    println!("fuzz: {} traces checked, {} failures", traces_checked, failures.len());
    for f in &failures {
        println!("  {}", f);
    }
    assert!(failures.is_empty());
}

/// Every honest emulator trace must be accepted by the leaf the client picks, and simple
/// mutations of the hashed `trace_step` must be rejected.
#[test]
fn fuzz_honest_traces_accepted_and_mutations_rejected() {
    // AUDIT_SCR_FUZZ=<iterations per instruction kind> for a longer run
    let iterations = std::env::var("AUDIT_SCR_FUZZ").ok().and_then(|v| v.parse().ok()).unwrap_or(12);
    fuzz(iterations, 0x5eed_0001, false);
}

#[test]
fn fuzz_direct_scripts_match_mapping() {
    fuzz(2, 0x5eed_0002, true);
}

#[test]
fn check_ecall_fence_ebreak_honest_traces_accepted() {
    for (opcode, regs) in [
        (ECALL, vec![(17, 93), (10, 0)]),
        (ECALL, vec![(17, 116), (10, 7)]),
        (ECALL, vec![(17, 64), (10, 7)]),
        (0x0ff0_000f, vec![]),  // fence
        (0x0010_0073, vec![]),  // ebreak
        (NOP, vec![]),
    ] {
        let t = &run_instruction(opcode, &regs, &[])[0];
        assert!(honest_leaf_accepts(t), "0x{:08x} {:?}", opcode, regs);
    }
}

// ---------------------------------------------------------------------------------------------
// SCR-001: the `nop` leaf (and the `ecall` leaf's non-halt branch) never checks the opcode
// ---------------------------------------------------------------------------------------------

fn scr001_cases() -> Vec<(&'static str, u32, Vec<(u32, u32)>)> {
    vec![
        ("add x1, x2, x3", enc_r(0, 3, 2, 0, 1), vec![(2, 5), (3, 7)]),
        ("beq x0, x0, +64 (taken)", enc_b(64, 0, 0, 0), vec![]),
        ("bne a0, x0, +64 (taken: e.g. 'if (!ok) goto fail')", enc_b(64, 0, 10, 1), vec![(10, 1)]),
        ("jal x0, +16", enc_j(16, 0), vec![]),
        ("sw x5, 0(x6)", enc_s(0, 5, 6, 2), vec![(5, 0xdead_beef), (6, DATA)]),
        ("lui a0, 0x12345", enc_u(0x1234_5000, 10, 0x37), vec![]),
    ]
}

/// The `opcode` challenge is what protects against a faked opcode: if the prover claims a real
/// nop where the ROM has `add`, the `nop` leaf accepts the step (the opcode it sees is a nop),
/// but the verifier's `opcode` leaf wins. (Before the SCR-001 fix the prover didn't need to fake
/// the opcode: the `nop` leaf accepted the real `add`, and the `opcode` challenge couldn't win.)
#[test]
fn check_faked_opcode_caught_by_opcode_challenge() {
    let rom = |opcode: u32| Chunk { base_addr: CODE, data: vec![opcode, 0] };
    let add = enc_r(0, 3, 2, 0, 1);
    let honest = run_instruction(add, &[(2, 5), (3, 7)], &[]).remove(0);
    let mut faked = nop_trace_for(&honest);
    faked.read_pc.opcode = NOP;
    assert!(leaf_accepts("nop", &faked));
    let caught = execute_challenge(&ChallengeType::Opcode {
        prover_pc_read: faked.read_pc.clone(),
        chunk_index: 0,
        chunk: Some(rom(add)),
    });
    println!("control: prover claims opcode 0x{:08x} where the ROM has 0x{:08x}: opcode challenge wins = {}", NOP, add, caught);
    assert!(caught);
}

#[test]
fn scr001_nop_and_ecall_leaves_reject_other_opcodes() {
    for (name, opcode, regs) in scr001_cases() {
        let honest = &run_instruction(opcode, &regs, &[0; 4])[0];
        let forged = nop_trace_for(honest);
        assert!(honest_leaf_accepts(honest), "{}: honest trace rejected", name);
        assert!(!leaf_accepts("nop", &forged), "{}: nop leaf accepted", name);
        assert!(!leaf_accepts("ecall", &forged), "{}: ecall leaf accepted", name);
    }
}

/// Every encoding the emulator executes as a nop is still accepted by the `nop` leaf
/// (rd = x0 for OP-IMM, OP, LUI, AUIPC; fence; ebreak; misaligned load into x0 at micro 2).
#[test]
fn scr001_nop_leaf_accepts_every_nop_encoding() {
    let mut traces = vec![
        run_instruction(NOP, &[], &[]).remove(0),
        run_instruction(enc_i(-5, 3, 4, 0, 0x13), &[(3, 9)], &[]).remove(0), // xori x0, x3, -5
        run_instruction(enc_r(1, 2, 1, 4, 0), &[(1, 7), (2, 0)], &[]).remove(0), // div x0, x1, x2
        run_instruction(enc_u(0x1234_5000, 0, 0x37), &[], &[]).remove(0), // lui x0
        run_instruction(enc_u(0x1234_5000, 0, 0x17), &[], &[]).remove(0), // auipc x0
        run_instruction(0x0ff0_000f, &[], &[]).remove(0),                 // fence
        run_instruction(0x0010_0073, &[], &[]).remove(0),                 // ebreak
    ];
    // misaligned lw x0, 1(x5): micro 2 ends the load
    traces.push(run_instruction(enc_i(1, 5, 2, 0, 0x03), &[(5, DATA)], &[1, 2]).remove(2));
    for t in &traces {
        assert_eq!(get_key_from_opcode(t.read_pc.opcode, t.read_pc.pc.get_micro()).unwrap(), "nop");
        assert!(honest_leaf_accepts(t), "0x{:08x} micro {}", t.read_pc.opcode, t.read_pc.pc.get_micro());
    }
}

// ---------------------------------------------------------------------------------------------
// SCR-002: instruction leaves accept rd = x0 (write to x0) next to the honest nop
// ---------------------------------------------------------------------------------------------

/// (name, honest trace, forged trace that writes x0, leaf that accepts the forged trace)
fn scr002_cases() -> Vec<(&'static str, TraceRWStep, TraceRWStep, &'static str)> {
    let mut v = vec![];

    // `nop` (= addi x0, x0, 0): honest step is "no write, pc+4". The `addi` leaf also accepts
    // "write x0 := 0, pc+4". `nop` is in practically every compiled program.
    let honest = run_instruction(NOP, &[], &[]).remove(0);
    let mut forged = honest.clone();
    forged.read_1 = TraceRead::new(reg(0), 0, LAST_STEP_INIT);
    forged.trace_step.write_1 = TraceWrite::new(reg(0), 0);
    forged.mem_witness = MemoryWitness::rur();
    v.push(("nop (addi x0, x0, 0)", honest, forged, "addi"));

    // lui x0, 0x12345 -> `lui` leaf writes x0
    let honest = run_instruction(enc_u(0x1234_5000, 0, 0x37), &[], &[]).remove(0);
    let mut forged = honest.clone();
    forged.trace_step.write_1 = TraceWrite::new(reg(0), 0x1234_5000);
    forged.mem_witness = MemoryWitness::new(MemoryAccessType::Unused, MemoryAccessType::Unused, MemoryAccessType::Register);
    v.push(("lui x0, 0x12345", honest, forged, "lui"));

    // add x0, x1, x2 -> `add` leaf
    let honest = run_instruction(enc_r(0, 2, 1, 0, 0), &[(1, 3), (2, 4)], &[]).remove(0);
    let mut forged = honest.clone();
    forged.read_1 = TraceRead::new(reg(1), 3, 0);
    forged.read_2 = TraceRead::new(reg(2), 4, 0);
    forged.trace_step.write_1 = TraceWrite::new(reg(0), 7);
    forged.mem_witness = MemoryWitness::registers();
    v.push(("add x0, x1, x2", honest, forged, "add"));

    // misaligned lw x0, 1(x5): micro 2 is a nop for the emulator, the `lw_2` leaf continues to micro 3
    let traces = run_instruction(enc_i(1, 5, 2, 0, 0x03), &[(5, DATA)], &[0x1122_3344, 0x5566_7788]);
    assert_eq!(traces.len(), 3);
    let honest = traces[2].clone();
    let mut forged = honest.clone();
    forged.read_1 = TraceRead::new(AUX_1, traces[0].trace_step.write_1.value, traces[0].step_number);
    forged.read_2 = TraceRead::new(AUX_2, traces[1].trace_step.write_1.value, traces[1].step_number);
    forged.trace_step.write_1 = TraceWrite::new(AUX_1, forged.read_1.value | forged.read_2.value);
    forged.trace_step.write_pc = ProgramCounter::new(CODE, 3);
    forged.mem_witness = MemoryWitness::registers();
    v.push(("lw x0, 1(x5), micro 2", honest, forged, "lw_2"));
    v
}

#[test]
fn scr002_instruction_leaves_reject_rd0_write() {
    for (name, honest, forged, leaf) in scr002_cases() {
        assert!(honest_leaf_accepts(&honest), "{}: honest trace rejected", name);
        assert!(!leaf_accepts(leaf, &forged), "{}: `{}` leaf accepts a write to x0", name, leaf);
    }
}

// ---------------------------------------------------------------------------------------------
// SCR-003: ecall chooses halt vs. nop from an unconstrained read; a real halt can be skipped
// ---------------------------------------------------------------------------------------------

/// The `ecall` leaf's non-halt branch now reads a7 (`read_1` address = a7, memory witness
/// `register, unused, unused`), so the halt branch is taken iff the a7 the prover reads is 93,
/// and a wrong a7 value is refuted by the read challenges. Skipping a halt is rejected, with
/// no reads (`nop_trace_for`), with true reads of another register (x0), and with the real a7
/// read but the old empty witness, for any a0.
#[test]
fn scr003_ecall_leaf_rejects_skipping_a_halt() {
    for a0 in [0u32, 1] {
        let honest = &run_instruction(ECALL, &[(17, 93), (10, a0)], &[])[0];
        let no_reads = nop_trace_for(honest);
        let mut x0_reads = nop_trace_for(honest);
        x0_reads.read_1 = TraceRead::new(reg(0), 0, LAST_STEP_INIT);
        x0_reads.read_2 = TraceRead::new(reg(0), 0, LAST_STEP_INIT);
        x0_reads.mem_witness = MemoryWitness::new(MemoryAccessType::Register, MemoryAccessType::Unused, MemoryAccessType::Unused);
        let mut a7_empty_witness = nop_trace_for(honest);
        a7_empty_witness.read_1 = honest.read_1.clone();
        for (name, forged) in [("no reads", &no_reads), ("x0 reads", &x0_reads), ("a7 read, empty witness", &a7_empty_witness)] {
            assert!(!leaf_accepts("ecall", forged), "exit({}): skip with {} accepted", a0, name);
        }
        assert_eq!(honest_leaf_accepts(honest), a0 == 0, "a failing halt can't be proven (by design)");
    }
}

/// A non-halt `ecall` now reads a7, and that trace is accepted. Claiming a7 = 93 instead takes
/// the halt branch and is rejected.
#[test]
fn scr003_non_halt_ecall_reads_a7() {
    for syscall in [116u32, 64, 1234] {
        let t = &run_instruction(ECALL, &[(17, syscall), (10, 7)], &[])[0];
        assert_eq!(t.read_1.address, reg(17));
        assert_eq!(t.read_1.value, syscall);
        assert_eq!(t.mem_witness.byte(), MemoryWitness::new(MemoryAccessType::Register, MemoryAccessType::Unused, MemoryAccessType::Unused).byte());
        assert!(honest_leaf_accepts(t), "syscall {}", syscall);
        let mut lie = t.clone();
        lie.read_1.value = 93;
        assert!(!honest_leaf_accepts(&lie), "syscall {}: a7 = 93 must take the halt branch", syscall);
    }
}

// ---------------------------------------------------------------------------------------------
// SCR-005: div_check subtracts mod 2^32, so divu / remu / div / rem accept a wrapped result
// ---------------------------------------------------------------------------------------------

const RS1: u32 = 5;
const RS2: u32 = 6;
const RD: u32 = 7;

fn divu_forgery(a: u32, d: u32, rem: bool) -> (TraceRWStep, TraceRWStep) {
    let opcode = enc_r(0x01, RS2, RS1, if rem { 7 } else { 5 }, RD);
    let honest = run_instruction(opcode, &[(RS1, a), (RS2, d)], &[]).remove(0);
    // a < d, so the honest quotient is 0 and the honest remainder is a.
    // Forged: quotient 1, remainder a + 2^32 - d (the subtraction a - d*q wraps around).
    let (q, r) = (1u32, a.wrapping_sub(d));
    let mut forged = honest.clone();
    forged.trace_step.write_1.value = if rem { r } else { q };
    forged.witness = Some(if rem { q } else { r });
    (honest, forged)
}

/// `div_check` now asserts `divisor * quotient <= dividend`, so the wrapped forgery
/// (`q = 1`, `r = a - d mod 2^32`) is rejected for every `a < d`, including the divisors above
/// `2^31 + a/2` that were accepted before (and the boundary around it).
#[test]
fn scr005_divu_remu_reject_wrapped_forgery() {
    let a_max = 0x7fff_ffffu32;
    let boundary = 0x8000_0000u32 + a_max / 2;
    let mut cases = vec![(4u32, 0xffff_ffffu32), (0x7fff_ffff, 0xc000_0000), (0, 0x8000_0001), (0x1234, 0x9000_0000)];
    cases.extend([boundary - 1, boundary, boundary + 1, boundary + 2].map(|d| (a_max, d)));
    for (a, d) in cases {
        for rem in [false, true] {
            let (honest, forged) = divu_forgery(a, d, rem);
            let op = if rem { "remu" } else { "divu" };
            assert!(honest_leaf_accepts(&honest), "{}(0x{:08x}, 0x{:08x}): honest rejected", op, a, d);
            assert!(!leaf_accepts(op, &forged), "{}(0x{:08x}, 0x{:08x}): forged accepted", op, a, d);
            assert!(!direct_script_accepts(&forged), "{}(0x{:08x}, 0x{:08x}): forged accepted (direct)", op, a, d);
        }
    }
}

/// Honest divisions where `divisor * quotient == dividend` (remainder 0, the `<=` bound is tight)
/// and the largest products are still accepted.
#[test]
fn scr005_divu_remu_honest_edge_cases_accepted() {
    for (a, d) in [(0xffff_fffeu32, 0x7fff_ffffu32), (0xffff_ffff, 1), (0xffff_ffff, 0xffff_ffff), (0xffff_ffff, 0x8000_0000), (0, 0xffff_ffff), (7, 0)] {
        for f3 in [5u32, 7] {
            let t = run_instruction(enc_r(0x01, RS2, RS1, f3, RD), &[(RS1, a), (RS2, d)], &[]).remove(0);
            assert!(honest_leaf_accepts(&t), "f3={} a=0x{:08x} d=0x{:08x}", f3, a, d);
        }
    }
}

/// Wrapped forgery with the largest quotient that doesn't overflow: `q = floor((2^32 - 1) / |d|)`,
/// `r = |a| - |d| * q mod 2^32`. It passed the old `div_check` whenever
/// `|a| < |d| - 1 - ((2^32 - 1) mod |d|)`, i.e. for most divisions whose honest quotient is 0.
/// For `div`/`rem` the signs follow the RISC-V rules (q negative iff the operand signs differ,
/// r has the sign of the dividend), so only the magnitudes are wrong.
fn wrapped_forgery(f3: u32, a: u32, d: u32) -> (TraceRWStep, TraceRWStep) {
    let signed = f3 == 4 || f3 == 6;
    let rem = f3 == 6 || f3 == 7;
    let (ma, md) = if signed {
        ((a as i32).unsigned_abs(), (d as i32).unsigned_abs())
    } else {
        (a, d)
    };
    let q = u32::MAX / md;
    let r = ma.wrapping_sub(md.wrapping_mul(q));
    let a_neg = signed && (a as i32) < 0;
    let d_neg = signed && (d as i32) < 0;
    let q = if a_neg != d_neg { q.wrapping_neg() } else { q };
    let r = if a_neg { r.wrapping_neg() } else { r };
    let honest = run_instruction(enc_r(0x01, RS2, RS1, f3, RD), &[(RS1, a), (RS2, d)], &[]).remove(0);
    let mut forged = honest.clone();
    forged.trace_step.write_1.value = if rem { r } else { q };
    forged.witness = Some(if rem { q } else { r });
    assert_ne!(forged.trace_step.write_1.value, honest.trace_step.write_1.value);
    (honest, forged)
}

fn assert_wrapped_forgery_rejected(cases: &[(u32, u32)], ops: &[(&str, u32)]) {
    for &(a, d) in cases {
        for &(op, f3) in ops {
            let (honest, forged) = wrapped_forgery(f3, a, d);
            assert!(honest_leaf_accepts(&honest), "{}(0x{:08x}, 0x{:08x}): honest rejected", op, a, d);
            assert!(!leaf_accepts(op, &forged), "{}(0x{:08x}, 0x{:08x}): forged accepted", op, a, d);
            assert!(!direct_script_accepts(&forged), "{}(0x{:08x}, 0x{:08x}): forged accepted (direct)", op, a, d);
        }
    }
}

/// Small divisors (CL-36): the forgery is not limited to `d > 2^31 + a/2`.
/// E.g. `divu(0, 3)` forged as `0x55555555` with witness 1.
#[test]
fn scr005_divu_remu_reject_small_divisor_forgery() {
    let cases = [(0u32, 3u32), (1, 3), (0, 10), (100, 1000), (0x1234, 0x10001), (0, 0x8000_0001)];
    assert_wrapped_forgery_rejected(&cases, &[("divu", 5), ("remu", 7)]);
}

/// The signed `div`/`rem` run `div_check` on the magnitudes, so they had the same bug for
/// `|q| <= 2^31` (CL-36).
#[test]
fn scr005_div_rem_reject_wrapped_forgery() {
    let n = |x: i32| x as u32;
    let cases = [
        (n(0), n(3)), (n(1), n(3)), (n(100), n(1000)), (n(-1), n(3)),
        (n(1), n(-3)), (n(-1), n(-3)), (n(-100), n(1000)), (n(0), n(-10)),
    ];
    assert_wrapped_forgery_rejected(&cases, &[("div", 4), ("rem", 6)]);
}

/// The `q = 1` forgery with a large divisor can't pass the signed ops: |divisor| <= 2^31.
/// (Smaller divisors did pass; see `scr005_div_rem_reject_wrapped_forgery`.)
#[test]
fn check_signed_div_rem_reject_same_forgery() {
    for (a, d) in [(4u32, 0xffff_ffffu32), (0x7fff_ffff, 0xc000_0000), (0x1234, 0x9000_0000)] {
        for (f3, rem) in [(4u32, false), (6, true)] {
            let opcode = enc_r(0x01, RS2, RS1, f3, RD);
            let honest = run_instruction(opcode, &[(RS1, a), (RS2, d)], &[]).remove(0);
            let mut forged = honest.clone();
            let (q, r) = (1u32, a.wrapping_sub(d));
            forged.trace_step.write_1.value = if rem { r } else { q };
            forged.witness = Some(if rem { q } else { r });
            if forged.trace_step.write_1.value != honest.trace_step.write_1.value {
                assert!(!direct_script_accepts(&forged), "signed f3={} a={:#x} d={:#x}", f3, a, d);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// SCR-004 (CPU side): the step hash covers the whole micro byte; the client strips its high
// nibble before the EXECUTE leaf (see the client test `audit_scr_004_write_micro_nibble.rs`).
// ---------------------------------------------------------------------------------------------

#[test]
fn scr004_demo_micro_high_nibble_changes_hash_and_trace_hash_leaf_cannot_win() {
    let honest = &run_instruction(NOP, &[], &[])[0];
    let h0: [u8; 20] = generate_initial_step_hash().try_into().unwrap();
    let mut forged_step = honest.trace_step.clone();
    forged_step.write_pc = ProgramCounter::new(forged_step.write_pc.get_address(), 0x10);
    let honest_hash = step_hash(&h0, &honest.trace_step);
    let forged_hash = step_hash(&h0, &forged_step);
    assert_ne!(honest_hash, forged_hash);
    // the verifier cannot win the trace hash challenges against a consistent forged hash
    let trace_hash = ChallengeType::TraceHash {
        prover_step_hash: hash_to_string(&h0),
        prover_trace: forged_step.clone(),
        prover_next_hash: hash_to_string(&forged_hash),
    };
    let trace_hash_zero = ChallengeType::TraceHashZero {
        prover_trace: forged_step.clone(),
        prover_next_hash: hash_to_string(&forged_hash),
        prover_conflict_step_tk: 0,
    };
    assert!(!execute_challenge(&trace_hash));
    assert!(!execute_challenge(&trace_hash_zero));
    println!("micro 0x00 -> {}, micro 0x10 -> {}; trace_hash(_zero) leaves can't win", hash_to_string(&honest_hash), hash_to_string(&forged_hash));
}

// ---------------------------------------------------------------------------------------------
// SCR-006: the read challenge leaves must ignore unused reads (address 0, value 0), which
// would otherwise "conflict" with any step that does not write (write address 0)
// ---------------------------------------------------------------------------------------------

fn scr006_challenge() -> (ChallengeType, TraceRWStep) {
    // step 3: an honest branch (no write: write address 0)
    let branch = run_instruction(enc_b(8, 0, 0, 1), &[], &[]).remove(0); // bne x0, x0 (not taken)
    assert_eq!(branch.trace_step.write_1.address, 0);
    assert_eq!(branch.mem_witness.write(), MemoryAccessType::Unused);
    // conflict step: an honest addi, read_2 is unused (default: address 0, value 0,
    // last_step LAST_STEP_INIT since EMU-003; it was 0 before). The attack works either way:
    // the read_value leaf also accepts read_step == LAST_STEP_INIT.
    let addi = run_instruction(enc_i(5, 2, 0, 1, 0x13), &[(2, 10)], &[]).remove(0);
    assert_eq!(addi.mem_witness.read_2(), MemoryAccessType::Unused);
    assert_eq!(
        (addi.read_2.address, addi.read_2.value, addi.read_2.last_step),
        (0, 0, LAST_STEP_INIT)
    );

    let prover_hash = [0x42u8; 20]; // honest prover hash h_2 (any value)
    let next = step_hash(&prover_hash, &branch.trace_step); // honest h_3
    (
        ChallengeType::ReadValue {
            prover_read_1: addi.read_1.clone(),
            prover_read_2: addi.read_2.clone(),
            read_selector: 2,
            prover_hash: hash_to_string(&prover_hash),
            trace: branch.trace_step.clone(),
            prover_next_hash: hash_to_string(&next),
            prover_write_step_tk: 2, // -> write step 3
            prover_conflict_step_tk: 9,
            prover_mem_witness: addi.mem_witness.clone(),
        },
        addi,
    )
}

#[test]
fn scr006_read_value_rejects_unused_read() {
    let (challenge, _) = scr006_challenge();
    assert!(!execute_challenge(&challenge));
}

/// Control: the same data with a witness that marks read_2 as used wins, so the leaf rejects
/// the honest trace only because of the witness.
#[test]
fn scr006_read_value_witness_is_what_rejects() {
    let (mut challenge, addi) = scr006_challenge();
    let ChallengeType::ReadValue { prover_mem_witness, .. } = &mut challenge else { unreachable!() };
    *prover_mem_witness = MemoryWitness::new(
        addi.mem_witness.read_1(),
        MemoryAccessType::Register,
        addi.mem_witness.write(),
    );
    assert!(execute_challenge(&challenge));
}

// ---------------------------------------------------------------------------------------------
// SCR-007: minor items (1: unsupported opcodes, 2: RV64 shifts, 4: micro of single-step leaves,
// 8: `verify` panics)
// ---------------------------------------------------------------------------------------------

/// Opcodes `riscv_decode` decodes but no leaf implements: `unimp` (csrrw x0, cycle, x0, as in the
/// compliance ELFs), csrrs, `Illegal` (0x00000000), mret, wfi, fence.i.
const UNSUPPORTED: [u32; 6] = [0xc000_1073, 0x0000_2073, 0x0000_0000, 0x3020_0073, 0x1050_0073, 0x0000_100f];

/// Item 1: the leaf key lookup returns `None` for them instead of panicking.
#[test]
fn scr007_unsupported_opcodes_have_no_leaf_key() {
    for opcode in UNSUPPORTED {
        assert!(riscv_decode::decode(opcode).is_ok(), "0x{:08x} should decode", opcode);
        assert_eq!(get_key_from_opcode(opcode, 0), None, "0x{:08x}", opcode);
    }
    assert_eq!(get_key_from_opcode(0xffff_ffff, 0), None, "undecodable");
}

/// Item 8: `verify` (the emulator's `verify_on_chain` mode) returns an error for an unsupported or
/// undecodable opcode instead of panicking, with and without the instruction mapping.
#[test]
fn scr007_verify_rejects_unsupported_opcode_without_panicking() {
    let honest = &run_instruction(NOP, &[], &[])[0];
    for opcode in UNSUPPORTED.into_iter().chain([0xffff_ffff]) {
        let mut t = honest.clone();
        t.read_pc.opcode = opcode;
        let with_mapping = std::panic::catch_unwind(|| verify_script(&t, REGISTERS_BASE_ADDRESS, mapping()).is_err());
        let direct = std::panic::catch_unwind(|| verify_script(&t, REGISTERS_BASE_ADDRESS, &None).is_err());
        assert!(matches!(with_mapping, Ok(true)), "0x{:08x} with mapping: {:?}", opcode, with_mapping);
        assert!(matches!(direct, Ok(true)), "0x{:08x} direct: {:?}", opcode, direct);
    }
}

/// Item 2: an OP-IMM shift with opcode bit 25 (RV64 shamt bit 5) set is not executed: the scripts
/// can't prove it. Also with rd = x0, which used to be executed as a nop.
#[test]
fn scr007_emulator_rejects_rv64_shift_encodings() {
    for (f7, f3) in [(0x00, 1), (0x00, 5), (0x20, 5)] {
        for rd in [5, 0] {
            for shamt in [0, 3, 31] {
                let opcode = enc_shift(f7 | 1, shamt, 6, f3, rd);
                let mut p = machine(opcode, &[(6, 0x8000_0001)], &[]);
                let r = execute_step(&mut p, false, false, FailConfiguration::default());
                assert!(
                    matches!(r, Err(ExecutionResult::InstructionNotImplemented(op, _)) if op == opcode),
                    "0x{:08x}: {:?}", opcode, r
                );
                // control: the RV32 encoding (bit 25 clear) runs and is proven
                let t = &run_instruction(enc_shift(f7, shamt, 6, f3, rd), &[(6, 0x8000_0001)], &[])[0];
                assert!(honest_leaf_accepts(t), "0x{:08x}", opcode);
            }
        }
    }
}

/// Item 4: the single-step leaves now assert that the step starts at micro 0. Each honest trace
/// is accepted, and the same trace with a non-zero read micro is rejected.
#[test]
fn scr007_single_step_leaves_reject_nonzero_micro() {
    let cases: Vec<(&str, u32, Vec<(u32, u32)>)> = vec![
        ("add", enc_r(0x00, 3, 2, 0, 1), vec![(2, 5), (3, 7)]),
        ("divu", enc_r(0x01, 3, 2, 5, 1), vec![(2, 100), (3, 7)]),
        ("addi", enc_i(5, 2, 0, 1, 0x13), vec![(2, 5)]),
        ("slli", enc_shift(0x00, 3, 2, 1, 1), vec![(2, 5)]),
        ("lui", enc_u(0x1234_5000, 1, 0x37), vec![]),
        ("auipc", enc_u(0x1234_5000, 1, 0x17), vec![]),
        ("beq", enc_b(8, 3, 2, 0), vec![(2, 5), (3, 5)]),
        ("jal", enc_j(8, 1), vec![]),
        ("jalr", enc_i(4, 2, 0, 1, 0x67), vec![(2, CODE)]),
        ("ecall halt", ECALL, vec![(17, 93), (10, 0)]),
        ("ecall other", ECALL, vec![(17, 64), (10, 7)]),
    ];
    for (name, opcode, regs) in cases {
        let honest = &run_instruction(opcode, &regs, &[])[0];
        assert_eq!(honest.read_pc.pc.get_micro(), 0);
        assert!(honest_leaf_accepts(honest), "{}: honest trace rejected", name);
        for micro in [1u8, 2, 15] {
            let mut forged = honest.clone();
            forged.read_pc.pc = ProgramCounter::new(honest.read_pc.pc.get_address(), micro);
            assert!(!honest_leaf_accepts(&forged), "{}: micro {} accepted", name, micro);
        }
    }
}
