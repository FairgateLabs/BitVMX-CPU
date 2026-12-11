//! For every opcode, one of these must hold (DSP-004):
//! * the program does not load, so the dispute setup fails; or
//! * the emulator runs it and its EXECUTE leaf accepts the honest trace; or
//! * the emulator faults on it and no leaf proves a step with it.
//!
//! The sweep covers every major opcode and funct3 with the edge values of funct7.

use std::collections::{BTreeSet, HashMap};

use bitcoin_script_riscv::riscv::{
    instruction_mapping::{
        create_verification_script_mapping, get_key_from_opcode, InstructionMapping,
    },
    trace::{STraceRead, STraceStep},
};
use bitcoin_script_stack::stack::StackTracker;
use bitvmx_cpu_definitions::{
    memory::MemoryWitness,
    trace::{ProgramCounter, TraceRWStep, TraceRead, TraceStep, TraceWrite},
};
use emulator::{
    constants::REGISTERS_BASE_ADDRESS,
    executor::{fetcher::execute_step, utils::FailConfiguration, verifier::verify_script},
    loader::program::{load_elf, Program, Section},
    ExecutionResult,
};

const CODE: u32 = 0x0010_0000;
const DATA: u32 = 0x4000_0000;
const DATA_SIZE: u32 = 0x1000;
const FUNCT7: [u32; 14] = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x21, 0x28, 0x30, 0x60, 0x61, 0x7f,
];

fn machine(opcode: u32) -> Program {
    let mut p = Program::new(CODE, REGISTERS_BASE_ADDRESS, 0);
    let code = vec![opcode.to_be()];
    p.add_section(Section::new_with_data(
        "code", code, CODE, 4, true, false, true,
    ));
    let data = (0..DATA_SIZE / 4).map(|i| 0x8182_8384 ^ i).collect();
    p.add_section(Section::new_with_data(
        "data", data, DATA, DATA_SIZE, false, true, true,
    ));
    // x6 points to the middle of the data, so any 12-bit offset stays inside
    p.registers.set(6, DATA + DATA_SIZE / 2, 0);
    p.registers.set(7, 0x8000_0003, 0);
    p.registers.set(8, 5, 0);
    p
}

fn loads(opcode: u32) -> bool {
    machine(opcode).check_sections_with_invalid_opcode().is_ok()
}

/// All the micro steps of one instruction, or the fault.
fn run(opcode: u32) -> Result<Vec<TraceRWStep>, ExecutionResult> {
    run_with(opcode, FailConfiguration::default())
}

fn run_with(opcode: u32, fail: FailConfiguration) -> Result<Vec<TraceRWStep>, ExecutionResult> {
    let mut p = machine(opcode);
    let mut traces = vec![];
    loop {
        let t = execute_step(&mut p, false, false, fail.clone())?;
        let done = t.trace_step.write_pc.get_micro() == 0;
        traces.push(t);
        if done || p.halt {
            return Ok(traces);
        }
        assert!(traces.len() <= 8, "0x{opcode:08x}: too many micro steps");
    }
}

/// Runs the leaf `key` as a prover would, whatever the opcode in the trace is.
fn leaf_accepts(mapping: &InstructionMapping, key: &str, t: &TraceRWStep) -> bool {
    let (script, requires_witness) = &mapping[key];
    let mut stack = StackTracker::new();
    STraceStep::from(&mut stack, &t.trace_step);
    if *requires_witness {
        stack.number_u32(t.witness.unwrap_or(0));
    }
    STraceRead::from(&mut stack, t);
    let consumes = 11 + *requires_witness as u32;
    stack.custom(script.clone(), consumes, false, 0, key);
    stack.op_true();
    stack.run().success
}

fn nop_trace(opcode: u32) -> TraceRWStep {
    let mut t = run(0x0000_0013).unwrap().remove(0);
    t.read_pc.opcode = opcode;
    t.read_1 = TraceRead::default();
    t.read_2 = TraceRead::default();
    t.trace_step = TraceStep::new(TraceWrite::default(), ProgramCounter::new(CODE + 4, 0));
    t.mem_witness = MemoryWitness::default();
    t
}

/// The supported instructions with the same register fields as `opcode`.
fn lookalikes(opcode: u32) -> Vec<u32> {
    let mut words = BTreeSet::new();
    for major in [0x03, 0x13, 0x17, 0x23, 0x33, 0x37, 0x63, 0x67, 0x6f] {
        for f3 in 0..8 {
            for f7 in [opcode >> 25, 0x00, 0x01, 0x20] {
                words.insert((opcode & 0x01ff_8f80) | (f7 << 25) | (f3 << 12) | major);
            }
        }
    }
    words.into_iter().filter(|w| loads(*w)).collect()
}

fn sweep() -> BTreeSet<u32> {
    // ecall, ebreak, unimp, mret, sret, wfi, fence, fence.tso, fence.i, FenceI with rd
    let mut words = BTreeSet::from([
        0x0000_0073,
        0x0010_0073,
        0xc000_1073,
        0x3020_0073,
        0x1020_0073,
        0x1050_0073,
        0x0ff0_000f,
        0x8330_000f,
        0x0000_100f,
        0x0000_108f,
        0x0000_0000,
        0xffff_ffff,
    ]);
    for major in 0..128 {
        for f3 in 0..8 {
            for f7 in FUNCT7 {
                // rd is the low part of a store offset: 7 crosses a word boundary
                for rd in [0, 5, 7] {
                    for (rs1, rs2) in [(6, 7), (6, 8), (0, 0)] {
                        words.insert(
                            (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | major,
                        );
                    }
                }
            }
        }
    }
    words
}

#[test]
fn loadable_opcodes_agree_between_emulator_and_leaves() {
    let mapping = Some(create_verification_script_mapping(REGISTERS_BASE_ADDRESS));
    let leaves = mapping.as_ref().unwrap();
    let (mut rejected, mut proven, mut misaligned_jumps, mut bad_addresses) = (0, 0, 0, 0);
    let mut unimplemented = vec![];
    let mut keys = BTreeSet::new();

    for opcode in sweep() {
        if !loads(opcode) {
            rejected += 1;
            continue;
        }
        match run(opcode) {
            Ok(traces) => {
                proven += 1;
                for t in traces {
                    let micro = t.read_pc.pc.get_micro();
                    keys.insert(get_key_from_opcode(opcode, micro).unwrap());
                    let r = verify_script(&t, REGISTERS_BASE_ADDRESS, &mapping);
                    assert!(r.is_ok(), "honest 0x{opcode:08x} micro {micro}: {r:?}");
                }
            }
            Err(ExecutionResult::InstructionNotImplemented(..)) => unimplemented.push(opcode),
            // The emulator faults on a misaligned target, so the leaf must not prove the jump.
            Err(ExecutionResult::UnalignedJump(_)) => {
                misaligned_jumps += 1;
                let fail = FailConfiguration {
                    fail_memory_protection: true,
                    ..Default::default()
                };
                let t = run_with(opcode, fail).unwrap().remove(0);
                let key = get_key_from_opcode(opcode, 0).unwrap();
                assert!(!leaf_accepts(leaves, &key, &t), "{key} 0x{opcode:08x}");
            }
            // An access outside every section: the leaf can't know the sections, and the
            // addresses_sections challenge covers it.
            Err(ExecutionResult::SectionNotFound(_)) => bad_addresses += 1,
            Err(e) => panic!("0x{opcode:08x}: unexpected fault {e:?}"),
        }
    }

    // Every leaf that exists was exercised, so the sweep can't silently become empty.
    for key in leaves.keys() {
        assert!(keys.contains(key), "leaf {key} not covered by the sweep");
    }

    // The emulator faults on these: try the nop and ecall leaves, then each instruction that has
    // the same registers, with its honest trace and only the opcode replaced.
    let mut cache: HashMap<u32, Vec<TraceRWStep>> = HashMap::new();
    let mut forgeries = 0;
    for opcode in &unimplemented {
        let nop = nop_trace(*opcode);
        for key in ["nop", "ecall"] {
            assert!(
                !leaf_accepts(leaves, key, &nop),
                "{key} proves 0x{opcode:08x}"
            );
        }
        // One register choice and the funct7 values in use are enough here, and keep this fast.
        if (opcode >> 20) & 0x1f != 8 || ![0x00, 0x01, 0x20].contains(&(opcode >> 25)) {
            continue;
        }
        for word in lookalikes(*opcode) {
            let traces = cache
                .entry(word)
                .or_insert_with(|| run(word).unwrap_or_default());
            // the opcode is checked at every micro, and a forgery has to start at micro 0
            if let Some(t) = traces.first() {
                let key = get_key_from_opcode(word, 0).unwrap();
                let mut forged = t.clone();
                forged.read_pc.opcode = *opcode;
                forgeries += 1;
                assert!(
                    !leaf_accepts(leaves, &key, &forged),
                    "{key} proves 0x{opcode:08x}"
                );
            }
        }
    }
    println!(
        "rejected at load: {rejected}, proven: {proven}, misaligned jumps: {misaligned_jumps}, \
         bad addresses: {bad_addresses}, \
         unimplemented: {}, forgeries rejected: {forgeries}",
        unimplemented.len()
    );
    assert!(misaligned_jumps > 0 && rejected > 0 && !unimplemented.is_empty() && forgeries > 0);
}

/// The leaf helper must accept honest traces, or the rejections above would mean nothing.
#[test]
fn leaf_helper_accepts_honest_traces() {
    let leaves = create_verification_script_mapping(REGISTERS_BASE_ADDRESS);
    assert!(leaf_accepts(&leaves, "nop", &nop_trace(0x0000_0013)));
    // add, divu, addi, lw, sw, jal, jalr x5
    for word in [
        0x0083_02b3,
        0x0283_52b3,
        0x0083_0293,
        0x0083_2283,
        0x0083_2423,
        0x0080_02ef,
        0x0083_02e7,
    ] {
        for t in run(word).unwrap() {
            let key = get_key_from_opcode(word, t.read_pc.pc.get_micro()).unwrap();
            assert!(leaf_accepts(&leaves, &key, &t), "{key} 0x{word:08x}");
        }
    }
}

/// The same check through the real ELF loader, which the client's dispute setup also uses.
#[test]
fn elf_with_disagreeing_opcode_does_not_load() {
    let elf = std::fs::read("../docker-riscv32/riscv32/build/hello-world.elf").unwrap();
    let offset = {
        let file = elf::ElfBytes::<elf::endian::AnyEndian>::minimal_parse(&elf).unwrap();
        let address = file.ehdr.e_entry + 4;
        let section = file
            .section_headers()
            .unwrap()
            .iter()
            .find(|s| {
                s.sh_type == elf::abi::SHT_PROGBITS
                    && s.sh_addr <= address
                    && address < s.sh_addr + s.sh_size
            })
            .unwrap();
        (section.sh_offset + address - section.sh_addr) as usize
    };
    let path = std::env::temp_dir().join(format!("load_invariant_{}.elf", std::process::id()));
    let load = |opcode: u32| {
        let mut data = elf.clone();
        data[offset..offset + 4].copy_from_slice(&opcode.to_le_bytes());
        std::fs::write(&path, data).unwrap();
        load_elf(path.to_str().unwrap(), false)
    };

    // fence.i, RV64 slli/srli/srai to x0 and to x5, jalr with funct3 1 and 7, fence.tso
    for opcode in [
        0x0000_100f,
        0x0280_9013,
        0x0230_d013,
        0x4230_d013,
        0x0280_9293,
        0x0230_d293,
        0x4230_d293,
        0x0000_9067,
        0x0000_f0e7,
        0x8330_000f,
    ] {
        let error = load(opcode).map(|_| ()).expect_err("must not load");
        let expected = format!("0x{opcode:08x}");
        assert!(format!("{error:?}").contains(&expected), "{error:?}");
    }
    // nop, RV32 slli, jalr, fence, and unimp, which compilers emit in unreachable code
    for opcode in [
        0x0000_0013,
        0x0030_9013,
        0x0000_8067,
        0x0ff0_000f,
        0xc000_1073,
    ] {
        assert!(load(opcode).is_ok(), "0x{opcode:08x} must load");
    }
    std::fs::remove_file(&path).ok();
}
