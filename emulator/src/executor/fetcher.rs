use std::{cmp::Ordering, collections::HashSet};

use super::{utils::FailConfiguration, verifier::verify_script};
use crate::{executor::alignment_masks::*, loader::program::*, ExecutionResult};
use bitcoin_script_riscv::riscv::instruction_mapping::create_verification_script_mapping;
use bitvmx_cpu_definitions::{
    memory::{MemoryAccessType, MemoryWitness},
    trace::*,
};
use riscv_decode::{
    types::*,
    Instruction::{self, *},
};
use tracing::{error, info};

pub type TraceStepResult = (TraceRWStep, String);
pub type FullTrace = Vec<TraceStepResult>;

#[allow(clippy::too_many_arguments)]
pub fn execute_program(
    program: &mut Program,
    input: Vec<u8>,
    input_section_name: &str,
    little_endian: bool,
    checkpoint_path: &Option<String>,
    limit_step: Option<u64>,
    print_trace: bool,
    verify_on_chain: bool,
    use_instruction_mapping: bool,
    print_program_stdout: bool,
    debug: bool,
    no_hash: bool,
    trace_list: Option<Vec<u64>>,
    mem_dump: Option<u64>,
    fail_config: FailConfiguration,
    save_non_checkpoint_steps: bool,
) -> (ExecutionResult, FullTrace) {
    let trace_set: Option<HashSet<u64>> = trace_list.map(|vec| vec.into_iter().collect());
    // In trace-list mode (step queries) nothing is recorded after the highest requested step,
    // so the execution can stop there instead of running until halt / error / limit_step.
    let last_requested_step: Option<u64> = trace_set
        .as_ref()
        .and_then(|set| set.iter().max().copied());

    let mut traces = Vec::new();

    let load_input_result = program.load_input(input.clone(), input_section_name, little_endian);
    if load_input_result.is_err() {
        return (load_input_result.err().unwrap(), traces);
    }

    let instruction_mapping = match verify_on_chain && use_instruction_mapping {
        true => Some(create_verification_script_mapping(
            program.registers.get_base_address(),
        )),
        false => None,
    };

    let mut hasher = blake3::Hasher::new();

    let mut count = 0;

    if let Some(path) = &checkpoint_path {
        //create path if it does not exist
        std::fs::create_dir_all(path).unwrap();
        if save_non_checkpoint_steps {
            program.serialize_to_file(path);
        }
    }

    if print_trace && (trace_set.is_none() || trace_set.as_ref().unwrap().contains(&program.step)) {
        let hash_hex = hash_to_string(&program.hash);
        traces.push((TraceRWStep::default(), hash_hex.clone()));
        if debug {
            info!("{};{}", traces[0].0.to_csv(), traces[0].1);
        }
    }

    let ret: ExecutionResult = loop {
        let mut should_patch = (false, false);
        if let Some(fr) = &fail_config.fail_reads {
            should_patch = fr.patch_mem(program); // patches memory only at the right step
        }

        if let Some(fail) = fail_config.fail_pc {
            if fail == program.step {
                program.pc.next_address(); // makes pc fail by advancing twice
            }
        }

        // A step that faults has no trace, but the verifier still needs what it fetched and read
        // to challenge a prover that claims it succeeded (DSP-002). Taken before executing, as a
        // faulting instruction may already have changed a register (jalr).
        let fault_trace = trace_set
            .as_ref()
            .is_some_and(|set| set.contains(&(program.step + 1)))
            .then(|| fault_trace(program));

        let mut trace = match &fail_config.fail_execute {
            Some(fe) if fe.step == program.step + 1 => {
                program.step += 1;
                program.pc.next_address();
                Ok(fe.fake_trace.clone())
            }
            _ => execute_step(program, print_program_stdout, debug, fail_config.clone()),
        };

        let mut should_patch_write = false;
        if let Some(fw) = &fail_config.fail_write {
            should_patch_write = fw.patch_mem(program);
        }

        if trace.is_err() {
            if debug {
                info!("Result: {:?}", trace);
                info!(
                    "Returned value from main(): 0x{:08x}",
                    program.registers.get(REGISTER_A0 as u32)
                );
            }

            if debug && !input.is_empty() {
                if let Some(input_section) = program.find_section_by_name(input_section_name) {
                    for (idx, value) in input_section.data.iter().enumerate().take(10) {
                        info!(
                            "{:x}:  {:08x} ",
                            (idx * 4) + input_section.start as usize,
                            value.to_be()
                        );
                    }
                } else {
                    return (
                        ExecutionResult::SectionNotFound(input_section_name.to_string()),
                        traces,
                    );
                }
            }
        }

        if let Ok(trace) = trace.as_mut() {
            if let Some(fr) = &fail_config.fail_reads {
                fr.patch_trace_reads(trace, should_patch); // patches trace reads only at the right step
            }

            if let Some(fw) = &fail_config.fail_write {
                fw.patch_trace_write(trace, should_patch_write);
            }
        }

        if !no_hash {
            let trace_bytes = trace
                .as_ref()
                .unwrap_or(&TraceRWStep::from_step(program.step))
                .trace_step
                .to_bytes();

            program.hash = compute_step_hash(&mut hasher, &program.hash, &trace_bytes);
            if let Some(fail) = fail_config.fail_hash {
                if fail == program.step {
                    program.hash = compute_step_hash(&mut hasher, &program.hash, &trace_bytes);
                }
            }
        }

        if let Some(step) = mem_dump {
            if program.step == step {
                info!("\n========== Dumping memory at step: {} ==========", step);
                program.dump_memory();
            }
        }

        let limit_step_reached = limit_step.is_some_and(|limit_step| limit_step == program.step);

        if (print_trace || trace.is_err() || program.halt || limit_step_reached)
            && (trace_set.is_none() || trace_set.as_ref().unwrap().contains(&program.step))
        {
            let hash_hex = hash_to_string(&program.hash);
            traces.push((
                trace
                    .as_ref()
                    .ok()
                    .cloned()
                    .or(fault_trace)
                    .unwrap_or_else(|| TraceRWStep::from_step(program.step)),
                hash_hex.clone(),
            ));
            if debug {
                info!(
                    "{};{}",
                    trace.as_ref().unwrap_or(&TraceRWStep::default()).to_csv(),
                    hash_hex
                );
            }
        }

        if let Some(path) = &checkpoint_path {
            if program.step.is_multiple_of(CHECKPOINT_SIZE)
                || ((trace.is_err() || program.halt) && save_non_checkpoint_steps)
            {
                program.serialize_to_file(path);
            }
        }

        if verify_on_chain {
            if let Ok(trace) = trace.as_ref() {
                let validation_result = verify_script(
                    trace,
                    program.registers.get_base_address(),
                    &instruction_mapping,
                );
                if let Err(err) = validation_result {
                    break err;
                }
                count += 1;
            }
        }

        if let Err(err) = trace {
            break err;
        }

        if program.halt {
            break ExecutionResult::Halt(program.registers.get(REGISTER_A0 as u32), program.step);
        }

        if limit_step_reached {
            break ExecutionResult::LimitStepReached(program.step);
        }

        if last_requested_step.is_some_and(|last| program.step >= last) {
            break ExecutionResult::LimitStepReached(program.step);
        }
    };

    if debug && verify_on_chain {
        info!("Instructions verified on chain:  {}", count);
    }

    if debug {
        info!("Last hash: {}", hash_to_string(&program.hash));
    }

    (ret, traces)
}

/// The part of the next step's trace that is defined even if the step faults: the instruction and
/// the registers it reads. The write and the next pc stay default, so the step hash is unchanged.
fn fault_trace(program: &Program) -> TraceRWStep {
    let pc = program.pc.clone();
    // 0 if the instruction can't be fetched
    let opcode = program.read_instruction(pc.get_address()).unwrap_or(0);
    let micro = pc.get_micro();

    let (rs1, rs2) = match riscv_decode::decode(opcode) {
        Ok(Lb(x) | Lbu(x) | Lh(x) | Lhu(x) | Lw(x) | Jalr(x)) => (Some(x.rs1()), None),
        // micros 3 and 7 write the word assembled in aux 1
        Ok(Sb(x) | Sh(x) | Sw(x)) if matches!(micro, 3 | 7) => {
            (Some(x.rs1()), Some(AUX_REGISTER_1))
        }
        Ok(Sb(x) | Sh(x) | Sw(x)) => (Some(x.rs1()), Some(x.rs2())),
        Ok(Beq(x) | Bne(x) | Blt(x) | Bge(x) | Bltu(x) | Bgeu(x)) => (Some(x.rs1()), Some(x.rs2())),
        _ => (None, None),
    };
    let read = |register: Option<u32>| {
        register.map_or_else(TraceRead::default, |r| program.registers.to_trace_read(r))
    };

    TraceRWStep {
        read_1: read(rs1),
        read_2: read(rs2),
        read_pc: TraceReadPC::new(pc, opcode),
        ..TraceRWStep::from_step(program.step + 1)
    }
}

pub fn wrapping_add(value: u32, x: u32, mask: u8) -> u32 {
    let offset = ((x as i32) << mask) >> mask;
    let value = value as i32;
    value.wrapping_add(offset) as u32
}

pub fn wrapping_add_btype(value: u32, x: &BType) -> u32 {
    wrapping_add(value, x.imm(), 19)
}

pub fn wrapping_add_itype(value: u32, x: &IType) -> u32 {
    wrapping_add(value, x.imm(), 20)
}

pub fn wrapping_add_jtype(value: u32, x: &JType) -> u32 {
    wrapping_add(value, x.imm(), 11)
}

pub fn wrapping_add_stype(value: u32, x: &SType) -> u32 {
    wrapping_add(value, x.imm(), 20)
}

/// Decodes an opcode, rejecting the encodings that `riscv_decode` accepts but on which the emulator
/// and the EXECUTE leaves would not agree. The loader applies it to every word of the code
/// sections, so a program with one of them can't be set up (DSP-004).
pub fn decode_instruction(opcode: u32) -> Result<Instruction, ExecutionResult> {
    let instruction = riscv_decode::decode(opcode).map_err(|e| {
        ExecutionResult::InstructionNotImplemented(opcode, format!("undecodable: {:?}", e))
    })?;

    let reason = match instruction {
        // Not implemented, but it is in the major opcode class of the nop leaf.
        FenceI => "fence.i",
        // Bit 25 is shamt bit 5 in RV64. RV32 reserves it and the script decoder rejects it
        // (SCR-007 item 2).
        Slli(_) | Srli(_) | Srai(_) if opcode & (1 << 25) != 0 => "RV64 shift amount",
        // `riscv_decode` ignores funct3, but the jalr leaf requires 0.
        Jalr(_) if (opcode >> 12) & 0b111 != 0 => "jalr with funct3 != 0",
        _ => return Ok(instruction),
    };
    Err(ExecutionResult::InstructionNotImplemented(
        opcode,
        format!("{}: {:?}", reason, instruction),
    ))
}

pub fn execute_step(
    program: &mut Program,
    print_program_stdout: bool,
    debug: bool,
    fail_config: FailConfiguration,
) -> Result<TraceRWStep, ExecutionResult> {
    let pc = program.pc.clone();
    program.step += 1;

    let opcode = match fail_config.fail_opcode {
        Some(fo) if fo.step == program.step => fo.opcode,
        _ => {
            if fail_config.fail_memory_protection {
                program.read_mem(pc.get_address(), true)?
            } else {
                program.read_instruction(pc.get_address())?
            }
        }
    };

    let instruction = decode_instruction(opcode)?;

    if debug && program.step % 100000000 < 10000 {
        info!(
            "Step: {} PC: 0x{:08x}:{} Opcode: 0x{:08x} Instruction: {:?} ",
            program.step,
            pc.get_address(),
            pc.get_micro(),
            opcode,
            instruction
        );
    }

    let mut witness = None;

    let (read_1, read_2, write_1, mem_witness) = match instruction {
        Ebreak | Fence(_) => {
            program.pc.next_address();
            (
                TraceRead::default(),
                TraceRead::default(),
                TraceWrite::default(),
                MemoryWitness::default(),
            )
        }
        Ecall => op_ecall(program, print_program_stdout, debug),
        Jal(x) => op_jal(&x, program),
        Jalr(x) => op_jalr(&x, program),
        Mul(x) | Mulh(x) | Mulhsu(x) | Mulhu(x) | Div(x) | Divu(x) | Rem(x) | Remu(x) | Sub(x)
        | Xor(x) | And(x) | Or(x) | Add(x) => {
            let (ret, wit) = op_arithmetic(&instruction, &x, program);
            witness = wit;
            ret
        }
        Sll(x) | Srl(x) | Sra(x) | Slt(x) | Sltu(x) => op_shift_sl(&instruction, &x, program),
        Slli(x) | Srli(x) | Srai(x) => op_shift_imm(&instruction, &x, program),
        Slti(x) | Sltiu(x) => op_sl_imm(&instruction, &x, program),
        Sb(x) | Sh(x) | Sw(x) => op_store(&instruction, &x, program)?,
        Lbu(x) | Lb(x) | Lh(x) | Lhu(x) | Lw(x) => op_load(
            &instruction,
            &x,
            program,
            fail_config.fail_execute_only_protection,
        )?,
        Auipc(x) | Lui(x) => op_upper(&instruction, &x, program),
        Beq(x) | Bne(x) | Blt(x) | Bge(x) | Bltu(x) | Bgeu(x) => {
            op_conditional(&instruction, &x, program)
        }
        Addi(x) | Andi(x) | Ori(x) | Xori(x) => op_arithmetic_imm(&instruction, &x, program),
        _ => {
            return Err(ExecutionResult::InstructionNotImplemented(
                opcode,
                format!("{:?}", instruction),
            ));
        }
    };

    let new_pc = program.pc.get_address();
    if !fail_config.fail_memory_protection && !new_pc.is_multiple_of(4) {
        return Err(ExecutionResult::UnalignedJump(new_pc));
    }

    let trace = TraceRWStep::new(
        program.step,
        read_1,
        read_2,
        TraceReadPC::new(pc, opcode),
        TraceStep::new(write_1, program.pc.clone()),
        witness,
        mem_witness,
    );

    Ok(trace)
}

pub fn op_ecall(
    program: &mut Program,
    print_program_stdout: bool,
    debug: bool,
) -> (TraceRead, TraceRead, TraceWrite, MemoryWitness) {
    let syscall = program.registers.get(REGISTER_A7_ECALL_ARG as u32);
    let value_2 = program.registers.get(REGISTER_A0 as u32);
    let read_1 = program
        .registers
        .to_trace_read(REGISTER_A7_ECALL_ARG as u32);
    let read_2 = program.registers.to_trace_read(REGISTER_A0 as u32);

    match syscall {
        116 => {
            if print_program_stdout {
                let x = program.read_mem(0xA000_1000, false).unwrap_or(0) >> 24;
                print!("{}", x as u8 as char);
            }
            program.pc.next_address();
            //treat any syscall as a nop
            // a7 is read so the script can prove this is not a halt
            (
                read_1,
                TraceRead::default(),
                TraceWrite::default(),
                MemoryWitness::new(
                    MemoryAccessType::Register,
                    MemoryAccessType::Unused,
                    MemoryAccessType::Unused,
                ),
            )
        }
        93 => {
            //halt opcode
            if debug {
                info!("Exit code: 0x{:08x}", value_2);
                for i in 0..32 {
                    info!("Register {}: 0x{:08x}", i, program.registers.get(i));
                }
                info!("Total steps: {} 0x{:016x}", program.step, program.step);
            }

            program.halt = true;
            program
                .registers
                .set(REGISTER_A0 as u32, value_2, program.step);
            (
                read_1,
                read_2,
                program.registers.to_trace_write(REGISTER_A0 as u32),
                MemoryWitness::registers(),
            )
            //Intenttionally PC is not modified and remains in this instruction
        }
        _ => {
            error!("Unimplemented syscall: {}", syscall);
            program.pc.next_address();
            // a7 is read so the script can prove this is not a halt
            (
                read_1,
                TraceRead::default(),
                TraceWrite::default(),
                MemoryWitness::new(
                    MemoryAccessType::Register,
                    MemoryAccessType::Unused,
                    MemoryAccessType::Unused,
                ),
            )
        }
    }
}

pub fn op_conditional(
    instruction: &Instruction,
    x: &BType,
    program: &mut Program,
) -> (TraceRead, TraceRead, TraceWrite, MemoryWitness) {
    let value_1 = program.registers.get(x.rs1());
    let value_2 = program.registers.get(x.rs2());
    let read_1 = program.registers.to_trace_read(x.rs1());
    let read_2 = program.registers.to_trace_read(x.rs2());

    let conditional_dest = wrapping_add_btype(program.pc.get_address(), x);

    let condition_is_true = match instruction {
        Beq(_) => value_1 == value_2,
        Bne(_) => value_1 != value_2,
        Blt(_) => (value_1 as i32) < (value_2 as i32),
        Bge(_) => (value_1 as i32) >= (value_2 as i32),
        Bltu(_) => value_1 < value_2,
        Bgeu(_) => value_1 >= value_2,
        _ => panic!("Unreachable"),
    };

    if condition_is_true {
        program.pc.jump(conditional_dest);
    } else {
        program.pc.next_address();
    }

    (
        read_1,
        read_2,
        TraceWrite::default(),
        MemoryWitness::no_write(),
    )
}

pub fn op_jal(
    x: &JType,
    program: &mut Program,
) -> (TraceRead, TraceRead, TraceWrite, MemoryWitness) {
    let pc = program.pc.clone();
    let dest_register = x.rd();

    let (write_1, mem_witness) = if dest_register == REGISTER_ZERO as u32 {
        //used by direct jumps without return address
        (TraceWrite::default(), MemoryWitness::default())
    } else {
        //state modification
        program
            .registers
            .set(dest_register, pc.get_address() + 4, program.step);
        (
            program.registers.to_trace_write(dest_register),
            MemoryWitness::new(
                MemoryAccessType::Unused,
                MemoryAccessType::Unused,
                MemoryAccessType::Register,
            ),
        )
    };

    program.pc.jump(wrapping_add_jtype(pc.get_address(), x));

    (
        TraceRead::default(),
        TraceRead::default(),
        write_1,
        mem_witness,
    )
}

pub fn op_jalr(
    x: &IType,
    program: &mut Program,
) -> (TraceRead, TraceRead, TraceWrite, MemoryWitness) {
    let pc = program.pc.clone();
    let dest_register = x.rd();
    let src_value = program.registers.get(x.rs1());
    let read_1 = program.registers.to_trace_read(x.rs1());

    let (write_1, mem_witness) = if dest_register == REGISTER_ZERO as u32 {
        //used by rets
        (
            TraceWrite::default(),
            MemoryWitness::new(
                MemoryAccessType::Register,
                MemoryAccessType::Unused,
                MemoryAccessType::Unused,
            ),
        )
    } else {
        //state modification
        program
            .registers
            .set(dest_register, pc.get_address() + 4, program.step);
        (
            program.registers.to_trace_write(dest_register),
            MemoryWitness::rur(),
        )
    };

    program.pc.jump(wrapping_add_itype(src_value, x) & !1);

    (read_1, TraceRead::default(), write_1, mem_witness)
}

pub fn op_arithmetic(
    instruction: &Instruction,
    x: &RType,
    program: &mut Program,
) -> (
    (TraceRead, TraceRead, TraceWrite, MemoryWitness),
    Option<u32>,
) {
    if x.rd() == REGISTER_ZERO as u32 {
        program.pc.next_address();
        return (
            (
                TraceRead::default(),
                TraceRead::default(),
                TraceWrite::default(),
                MemoryWitness::default(),
            ),
            None,
        );
    }

    let read_1 = program.registers.to_trace_read(x.rs1());
    let read_2 = program.registers.to_trace_read(x.rs2());
    let value_1 = program.registers.get(x.rs1());
    let value_2 = program.registers.get(x.rs2());

    let witness = match instruction {
        Rem(_) => Some(match (value_1 as i32, value_2 as i32) {
            (_, 0) => -1_i32 as u32,
            (i32::MIN, -1) => i32::MIN as u32,
            _ => (value_1 as i32 / value_2 as i32) as u32,
        }),
        Div(_) => Some(match (value_1 as i32, value_2 as i32) {
            (_, 0) => value_1,
            (i32::MIN, -1) => 0,
            _ => (value_1 as i32 % value_2 as i32) as u32,
        }),
        Remu(_) => Some(value_1.checked_div(value_2).unwrap_or(u32::MAX)),
        Divu(_) => Some({
            if value_2 == 0 {
                value_1
            } else {
                value_1 % value_2
            }
        }),
        _ => None,
    };

    let result = match instruction {
        Mul(_) => {
            let result: u64 = (value_1 as u64) * (value_2 as u64);
            result as u32 // Low 32 bits
        }
        Mulh(_) => {
            let result: i64 = (value_1 as i32 as i64) * (value_2 as i32 as i64);
            (result >> 32) as u32 // High 32 bits
        }
        Mulhsu(_) => {
            let result: i64 = (value_1 as i32 as i64) * (value_2 as u64 as i64);
            (result >> 32) as u32 // High 32 bits
        }
        Mulhu(_) => {
            let result: u64 = (value_1 as u64) * (value_2 as u64);
            (result >> 32) as u32 // High 32 bits
        }
        Div(_) => match (value_1 as i32, value_2 as i32) {
            (_, 0) => -1_i32 as u32,
            (i32::MIN, -1) => i32::MIN as u32,
            _ => (value_1 as i32 / value_2 as i32) as u32,
        },
        Divu(_) => value_1.checked_div(value_2).unwrap_or(u32::MAX),
        Rem(_) => match (value_1 as i32, value_2 as i32) {
            (_, 0) => value_1,
            (i32::MIN, -1) => 0,
            _ => (value_1 as i32 % value_2 as i32) as u32,
        },
        Remu(_) => {
            if value_2 == 0 {
                value_1
            } else {
                value_1 % value_2
            }
        }
        Sub(_) => value_1.wrapping_sub(value_2),
        Xor(_) => value_1 ^ value_2,
        And(_) => value_1 & value_2,
        Or(_) => value_1 | value_2,
        Add(_) => value_1.wrapping_add(value_2),
        _ => panic!("Unreachable"),
    };

    program.registers.set(x.rd(), result, program.step);
    program.pc.next_address();

    (
        (
            read_1,
            read_2,
            program.registers.to_trace_write(x.rd()),
            MemoryWitness::registers(),
        ),
        witness,
    )
}

pub fn op_arithmetic_imm(
    instruction: &Instruction,
    x: &IType,
    program: &mut Program,
) -> (TraceRead, TraceRead, TraceWrite, MemoryWitness) {
    let rd = x.rd();

    // special cases

    if rd == REGISTER_ZERO as u32 {
        // nop is translated in: addi 0,0,0
        program.pc.next_address();
        return (
            TraceRead::default(),
            TraceRead::default(),
            TraceWrite::default(),
            MemoryWitness::default(),
        );
    }

    // Note, XORI rd, rs1, -1 performs a bitwise logical inversion of register rs1 (assembler pseudoinstruction NOT rd, rs).
    let read_1 = program.registers.to_trace_read(x.rs1());

    let rs1 = program.registers.get(x.rs1());
    let imm_value_signed = ((x.imm() as i32) << 20) >> 20;

    // registers.get(x.rs1());
    let result = match instruction {
        // arithmetical operations
        Addi(_) => wrapping_add_itype(rs1, x),
        // logical operations
        Andi(_) => (imm_value_signed & rs1 as i32) as u32,
        Ori(_) => (imm_value_signed | rs1 as i32) as u32,
        Xori(_) => (imm_value_signed ^ rs1 as i32) as u32,

        _ => panic!("Unreachable"),
    };

    program.registers.set(rd, result, program.step);
    program.pc.next_address();

    let write = program.registers.to_trace_write(rd);

    (read_1, TraceRead::default(), write, MemoryWitness::rur())
}

pub fn op_shift_sl(
    instruction: &Instruction,
    x: &RType,
    program: &mut Program,
) -> (TraceRead, TraceRead, TraceWrite, MemoryWitness) {
    let read_1 = program.registers.to_trace_read(x.rs1());
    let read_2 = program.registers.to_trace_read(x.rs2());
    let value_1 = program.registers.get(x.rs1());
    let value_2 = program.registers.get(x.rs2());

    if x.rd() == REGISTER_ZERO as u32 {
        program.pc.next_address();
        return (
            TraceRead::default(),
            TraceRead::default(),
            TraceWrite::default(),
            MemoryWitness::default(),
        );
    }

    let result = match instruction {
        // Shift amount held in the lower 5 bits of register rs2
        Sll(_) => value_1 << (value_2 & 0x1F),
        Srl(_) => value_1 >> (value_2 & 0x1F),
        Sra(_) => ((value_1 as i32) >> (value_2 & 0x1F)) as u32,
        Slt(_) => {
            if (value_1 as i32) < (value_2 as i32) {
                1
            } else {
                0
            }
        }
        Sltu(_) => {
            if value_1 < value_2 {
                1
            } else {
                0
            }
        }
        _ => panic!("Unreachable"),
    };

    program.registers.set(x.rd(), result, program.step);
    program.pc.next_address();

    (
        read_1,
        read_2,
        program.registers.to_trace_write(x.rd()),
        MemoryWitness::registers(),
    )
}

pub fn op_shift_imm(
    instruction: &Instruction,
    x: &ShiftType,
    program: &mut Program,
) -> (TraceRead, TraceRead, TraceWrite, MemoryWitness) {
    if x.rd() == REGISTER_ZERO as u32 {
        program.pc.next_address();
        return (
            TraceRead::default(),
            TraceRead::default(),
            TraceWrite::default(),
            MemoryWitness::default(),
        );
    }

    let read_1 = program.registers.to_trace_read(x.rs1());
    let value = program.registers.get(x.rs1());

    let result = match instruction {
        Slli(_) => value << x.shamt(),
        Srli(_) => value >> x.shamt(),
        Srai(_) => ((value as i32) >> x.shamt()) as u32,
        _ => panic!("Unreachable"),
    };

    program.registers.set(x.rd(), result, program.step);
    program.pc.next_address();

    (
        read_1,
        TraceRead::default(),
        program.registers.to_trace_write(x.rd()),
        MemoryWitness::rur(),
    )
}

pub fn op_sl_imm(
    instruction: &Instruction,
    x: &IType,
    program: &mut Program,
) -> (TraceRead, TraceRead, TraceWrite, MemoryWitness) {
    if x.rd() == REGISTER_ZERO as u32 {
        program.pc.next_address();
        return (
            TraceRead::default(),
            TraceRead::default(),
            TraceWrite::default(),
            MemoryWitness::default(),
        );
    }

    let read_1 = program.registers.to_trace_read(x.rs1());
    let value = program.registers.get(x.rs1());
    let imm = x.imm();
    let imm_extended = ((imm as i32) << 20) >> 20;

    let result = match instruction {
        Slti(_) => {
            if (value as i32) < imm_extended {
                1
            } else {
                0
            }
        }
        Sltiu(_) => {
            if value < imm_extended as u32 {
                1
            } else {
                0
            }
        }
        _ => panic!("Unreachable"),
    };

    program.registers.set(x.rd(), result, program.step);
    program.pc.next_address();

    (
        read_1,
        TraceRead::default(),
        program.registers.to_trace_write(x.rd()),
        MemoryWitness::rur(),
    )
}
pub fn get_dest_mem(registers: &Registers, x: &SType) -> (TraceRead, u32, u32) {
    let read_1 = registers.to_trace_read(x.rs1());
    let dest_mem = wrapping_add_stype(registers.get(x.rs1()), x);
    let alignment = dest_mem % 4;
    (read_1, dest_mem - alignment, alignment)
}

pub fn get_type_and_read_from_instruction(
    instruction: &Instruction,
    alignment: u32,
) -> (bool, bool, bool, u32) {
    match instruction {
        Lb(_) | Lbu(_) | Sb(_) => (false, false, true, 1),
        Lh(_) | Lhu(_) | Sh(_) => (false, true, false, if alignment == 3 { 2 } else { 1 }),
        Lw(_) => (true, false, false, if alignment == 0 { 1 } else { 2 }),
        Sw(_) => (true, false, false, if alignment == 0 { 0 } else { 2 }),
        _ => panic!("Unreachable {:?}", instruction),
    }
}

pub fn op_store(
    instruction: &Instruction,
    x: &SType,
    program: &mut Program,
) -> Result<(TraceRead, TraceRead, TraceWrite, MemoryWitness), ExecutionResult> {
    let micro = program.pc.get_micro();

    Ok(match micro {
        0 | 4 => {
            let (read_1, mut dest_mem, alignment) = get_dest_mem(&program.registers, x);
            let (word, _half, _byte, reads) =
                get_type_and_read_from_instruction(instruction, alignment);

            //only aligned word do not require reads
            //byte always require one read
            //half requires one reads if the second byte fits in the same word

            if micro == 0 && word && reads == 0 {
                let read_2 = program.registers.to_trace_read(x.rs2());
                let value = program.registers.get(x.rs2());
                program.write_mem(dest_mem, value)?;
                program.pc.next_address();

                return Ok((
                    read_1,
                    read_2,
                    TraceWrite::new(dest_mem, value),
                    MemoryWitness::new(
                        MemoryAccessType::Register,
                        MemoryAccessType::Register,
                        MemoryAccessType::Memory,
                    ),
                ));
            }

            let (mask_dst, _mask_src, _move_masked) = if micro == 0 {
                get_mask_round_1(instruction, alignment)
            } else {
                get_mask_round_2(instruction, alignment)
            };

            // micro instructions steps:
            // 0:  address = rs1 + imm
            //     value = mem[add]
            //     reg[aux_1] = value
            if micro == 4 {
                dest_mem += 4;
            }
            let value = program.read_mem(dest_mem, false)?;
            let read_2 = TraceRead::new(dest_mem, value, program.get_last_step(dest_mem));

            let masked = mask_dst & value;
            program.registers.set(AUX_REGISTER_1, masked, program.step);
            program.pc.next_micro();

            (
                read_1,
                read_2,
                program.registers.to_trace_write(AUX_REGISTER_1),
                MemoryWitness::new(
                    MemoryAccessType::Register,
                    MemoryAccessType::Memory,
                    MemoryAccessType::Register,
                ),
            )
        }
        5 | 1 => {
            //micro step
            //1:  address = rs1 + imm
            //    value = rs2[x:y] shifted
            //    reg[aux_2] = value
            let (read_1, _dest_mem, alignment) = get_dest_mem(&program.registers, x);
            let (_mask_dst, mask_src, move_masked) = if micro == 1 {
                get_mask_round_1(instruction, alignment)
            } else {
                get_mask_round_2(instruction, alignment)
            };
            let read_2 = program.registers.to_trace_read(x.rs2());

            let value = program.registers.get(x.rs2());
            let masked = mask_src & value;
            let shifted = match move_masked.cmp(&0) {
                Ordering::Less => masked >> (-move_masked * 8),
                Ordering::Greater => masked << (move_masked * 8),
                Ordering::Equal => masked,
            };

            program.registers.set(AUX_REGISTER_2, shifted, program.step);
            program.pc.next_micro();

            (
                read_1,
                read_2,
                program.registers.to_trace_write(AUX_REGISTER_2),
                MemoryWitness::registers(),
            )
        }
        6 | 2 => {
            //micro step
            //2:  reg[aux_2] = reg[aux_1] | reg[aux_2]
            let value_1 = program.registers.get(AUX_REGISTER_1);
            let value_2 = program.registers.get(AUX_REGISTER_2);
            let read_1 = program.registers.to_trace_read(AUX_REGISTER_1);
            let read_2 = program.registers.to_trace_read(AUX_REGISTER_2);
            program
                .registers
                .set(AUX_REGISTER_1, value_1 | value_2, program.step);
            program.pc.next_micro();
            let write_1 = program.registers.to_trace_write(AUX_REGISTER_1);

            (read_1, read_2, write_1, MemoryWitness::registers())
        }
        7 | 3 => {
            //micro step
            //3:  address = rs1 + imm
            //    mem[address] = reg[aux_1]
            let (read_1, mut dest_mem, alignment) = get_dest_mem(&program.registers, x);
            let (_word, _half, _byte, reads) =
                get_type_and_read_from_instruction(instruction, alignment);
            let value = program.registers.get(AUX_REGISTER_1);
            let read_2 = program.registers.to_trace_read(AUX_REGISTER_1);
            if micro == 7 {
                dest_mem += 4;
            }
            program.write_mem(dest_mem, value)?;
            let write_1 = TraceWrite::new(dest_mem, value);

            if reads == 1 || micro == 7 {
                program.pc.next_address();
            } else {
                program.pc.next_micro();
            }

            (
                read_1,
                read_2,
                write_1,
                MemoryWitness::new(
                    MemoryAccessType::Register,
                    MemoryAccessType::Register,
                    MemoryAccessType::Memory,
                ),
            )
        }
        _ => {
            panic!("Unreachable");
        }
    })
}

pub fn get_src_mem(registers: &Registers, x: &IType) -> (TraceRead, u32, u32) {
    let read_1 = registers.to_trace_read(x.rs1());
    let src_mem = wrapping_add_itype(registers.get(x.rs1()), x);
    let alignment = src_mem % 4;
    (read_1, src_mem - alignment, alignment)
}
pub fn op_load(
    instruction: &Instruction,
    x: &IType,
    program: &mut Program,
    fail_execute_only_protection: bool,
) -> Result<(TraceRead, TraceRead, TraceWrite, MemoryWitness), ExecutionResult> {
    let micro = program.pc.get_micro();

    if micro > 1 && x.rd() == REGISTER_ZERO as u32 {
        program.pc.next_address();
        return Ok((
            TraceRead::default(),
            TraceRead::default(),
            TraceWrite::default(),
            MemoryWitness::default(),
        ));
    }

    let (read_1, mut src_mem, alignment) = get_src_mem(&program.registers, x);
    let (_word, _half, _byte, reads) = get_type_and_read_from_instruction(instruction, alignment);

    Ok(match micro {
        1 | 0 => {
            // micro 0:
            //  alligned =>
            //    rd = mem[rs1 + imm]
            //  missaligned =>
            //    aux_1 = mem[rs1 + imm] & mask
            //  micro 1:
            //    aux_2 = mem[rs1 + imm + 4] & mask

            if micro == 1 {
                src_mem += 4;
            }

            let value = program.read_mem(src_mem, fail_execute_only_protection)?;
            let last_step = program.get_last_step(src_mem);
            let read_2 = TraceRead::new(src_mem, value, last_step);

            let (mask, shift) = if micro == 0 {
                get_mask_round_1_for_load(instruction, alignment)
            } else {
                get_mask_round_2_for_load(instruction, alignment)
            };
            let masked = mask & value;
            let shifted = match shift.cmp(&0) {
                Ordering::Less => masked >> (-shift * 8),
                Ordering::Greater => masked << (shift * 8),
                Ordering::Equal => masked,
            };

            let shifted = sign_extension(instruction, shifted);

            let write_1 = if reads == 1 {
                program.pc.next_address();
                if x.rd() == REGISTER_ZERO as u32 {
                    return Ok((
                        read_1,
                        read_2,
                        TraceWrite::default(),
                        MemoryWitness::new(
                            MemoryAccessType::Register,
                            MemoryAccessType::Memory,
                            MemoryAccessType::Unused,
                        ),
                    ));
                }
                program.registers.set(x.rd(), shifted, program.step);
                program.registers.to_trace_write(x.rd())
            } else {
                program.pc.next_micro();
                let dest = if micro == 0 {
                    AUX_REGISTER_1
                } else {
                    AUX_REGISTER_2
                };
                program.registers.set(dest, shifted, program.step);
                program.registers.to_trace_write(dest)
            };

            (
                read_1,
                read_2,
                write_1,
                MemoryWitness::new(
                    MemoryAccessType::Register,
                    MemoryAccessType::Memory,
                    MemoryAccessType::Register,
                ),
            )
        }
        2 => {
            // micro 2:
            // aux1 = aux1 | aux2

            let value_1 = program.registers.get(AUX_REGISTER_1);
            let value_2 = program.registers.get(AUX_REGISTER_2);
            let read_1 = program.registers.to_trace_read(AUX_REGISTER_1);
            let read_2 = program.registers.to_trace_read(AUX_REGISTER_2);
            program
                .registers
                .set(AUX_REGISTER_1, value_1 | value_2, program.step);
            program.pc.next_micro();
            let write_1 = program.registers.to_trace_write(AUX_REGISTER_1);

            (read_1, read_2, write_1, MemoryWitness::registers())
        }
        3 => {
            // micro 3:
            // rd = aux1
            let value = program.registers.get(AUX_REGISTER_1);
            let read_1 = program.registers.to_trace_read(AUX_REGISTER_1);

            program.registers.set(x.rd(), value, program.step);
            program.pc.next_address();
            let write_1 = program.registers.to_trace_write(x.rd());

            (read_1, TraceRead::default(), write_1, MemoryWitness::rur())
        }
        _ => {
            panic!("Unreachable");
        }
    })
}

pub fn op_upper(
    instruction: &Instruction,
    x: &UType,
    program: &mut Program,
) -> (TraceRead, TraceRead, TraceWrite, MemoryWitness) {
    let dest_register = x.rd();
    if dest_register == REGISTER_ZERO as u32 {
        program.pc.next_address();
        return (
            TraceRead::default(),
            TraceRead::default(),
            TraceWrite::default(),
            MemoryWitness::default(),
        );
    }

    let value = match instruction {
        Auipc(_) => program.pc.get_address().wrapping_add(x.imm()),
        Lui(_) => x.imm(),
        _ => panic!("Unreachable"),
    };

    //state modification
    program.registers.set(dest_register, value, program.step);
    program.pc.next_address();

    (
        TraceRead::default(),
        TraceRead::default(),
        program.registers.to_trace_write(dest_register),
        MemoryWitness::new(
            MemoryAccessType::Unused,
            MemoryAccessType::Unused,
            MemoryAccessType::Register,
        ),
    )
}
