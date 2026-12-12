//! DSP-002: a prover claiming success past a faulting step must be challengeable.
//! See `docs/dispute-audit/tickets/DSP-002-faulting-step-empty-trace.md`.

use bitcoin_script_riscv::riscv::challenges::execute_challenge;
use bitvmx_cpu_definitions::{challenge::ChallengeType, trace::TraceStep};
use emulator::{
    constants::REGISTERS_BASE_ADDRESS,
    decision::{challenge::*, nary_search::NArySearchType},
    executor::utils::{FailConfiguration, FailOpcode, FailReads},
    loader::program_definition::ProgramDefinition,
};

const BUILD: &str = "../docker-riscv32/riscv32/build";
const INPUT: [u8; 4] = [17, 17, 17, 17];

/// Copies hello-world with its second instruction replaced and returns the program definition.
fn faulting_program(id: &str, opcode: u32) -> String {
    let dir = format!("../temp-runs/audit-dsp-002/{id}");
    std::fs::create_dir_all(&dir).unwrap();

    let mut data = std::fs::read(format!("{BUILD}/hello-world.elf")).unwrap();
    let offset = {
        let file = elf::ElfBytes::<elf::endian::AnyEndian>::minimal_parse(&data).unwrap();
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
    data[offset..offset + 4].copy_from_slice(&opcode.to_le_bytes());

    std::fs::write(format!("{dir}/hello-world.elf"), data).unwrap();
    std::fs::copy(
        format!("{BUILD}/hello-world.yaml"),
        format!("{dir}/hello-world.yaml"),
    )
    .unwrap();
    format!("{dir}/hello-world.yaml")
}

/// The verifier's challenge against a prover that runs with `fail` and claims success.
fn challenge_for(id: &str, opcode: u32, fail: FailConfiguration) -> ChallengeType {
    let pdf = &faulting_program(id, opcode);
    let nary_def = ProgramDefinition::from_config(pdf).unwrap().nary_def();
    let prover = &format!("../temp-runs/audit-dsp-002/{id}/prover/");
    let verifier = &format!("../temp-runs/audit-dsp-002/{id}/verifier/");
    let fail = Some(fail);

    let claim = prover_execute(
        pdf,
        INPUT.to_vec(),
        prover,
        prover,
        true,
        fail.clone(),
        false,
    )
    .unwrap();
    assert!(claim.1 > 2, "the prover must run past the faulting step");
    verifier_check_execution(
        pdf,
        INPUT.to_vec(),
        verifier,
        verifier,
        claim.1,
        &claim.2,
        ForceCondition::No,
        None,
        false,
    )
    .unwrap();

    let mut decision = 0;
    for round in 1..nary_def.total_rounds() + 1 {
        let hashes = prover_get_hashes_for_round(
            pdf,
            prover,
            prover,
            round,
            decision,
            fail.clone(),
            NArySearchType::ConflictStep,
        )
        .unwrap();
        decision = verifier_choose_segment(
            pdf,
            verifier,
            verifier,
            round,
            hashes,
            None,
            NArySearchType::ConflictStep,
        )
        .unwrap();
    }

    let (trace, step_hash, next_hash, step) =
        prover_final_trace(pdf, prover, prover, decision + 1, fail)
            .unwrap()
            .as_final_trace_with_hashes_and_step()
            .unwrap();
    assert_eq!(step, 1, "the search must end before the faulting step");
    verifier_choose_challenge(
        pdf,
        verifier,
        verifier,
        trace,
        &step_hash,
        &next_hash,
        ForceChallenge::No,
        None,
        true,
    )
    .unwrap()
}

#[test]
fn dsp002_null_load_with_a_lie_about_the_base_register() {
    // lw x5, 0(x6) with x6 == 0
    let x6 = format!("{:#x}", REGISTERS_BASE_ADDRESS + 6 * 4);
    let args = vec![
        "2".to_string(),
        x6.clone(),
        "0xaa000000".to_string(),
        x6,
        u64::MAX.to_string(),
    ];
    let fail = FailConfiguration::new_fail_reads(FailReads::new(Some(&args), None));

    let challenge = challenge_for("load", 0x0003_2283, fail);
    assert!(
        matches!(challenge, ChallengeType::InitializedData { .. }),
        "{challenge:?}"
    );
    assert!(execute_challenge(&challenge));
}

#[test]
fn dsp002_unsupported_instruction_with_a_lie_about_the_opcode() {
    // unimp in memory, the prover claims addi x5, x0, 1
    let fail = FailConfiguration::new_fail_opcode(FailOpcode {
        step: 2,
        opcode: 0x0010_0293,
    });

    let challenge = challenge_for("unimp", 0xc000_1073, fail);
    assert!(
        matches!(challenge, ChallengeType::Opcode { .. }),
        "{challenge:?}"
    );
    assert!(execute_challenge(&challenge));
}

#[test]
fn dsp002_faulting_trace_keeps_the_reads_from_before_the_step() {
    // jalr x2, 2(x2) writes x2 before it faults on the unaligned target
    let pdf = faulting_program("jalr", 0x0021_0167);
    let def = ProgramDefinition::from_config(&pdf).unwrap();
    let path = "../temp-runs/audit-dsp-002/jalr/run/";
    def.get_execution_result(INPUT.to_vec(), path, path, None, true)
        .unwrap();
    let trace = def
        .get_trace_step(path, path, INPUT.to_vec(), 2, None)
        .unwrap();

    assert_eq!(trace.read_pc.opcode, 0x0021_0167);
    assert_eq!(trace.read_1.address, REGISTERS_BASE_ADDRESS + 2 * 4);
    assert_eq!(trace.read_1.value, 0xe080_0000);
    // nothing that is hashed changes
    assert_eq!(trace.trace_step.to_bytes(), TraceStep::default().to_bytes());
}
