//! DSP-001: a bogus resigned step hash at step 0 must not stop the verifier.
//! See `docs/dispute-audit/tickets/DSP-001-step-zero-resigned-hash.md`.

use bitcoin_script_riscv::riscv::challenges::execute_challenge;
use bitvmx_cpu_definitions::{
    challenge::ChallengeType, constants::LAST_STEP_INIT, memory::MemoryAccessType,
};
use emulator::{
    decision::{challenge::*, nary_search::NArySearchType},
    executor::utils::{FailConfiguration, FailReads},
    loader::program_definition::ProgramDefinition,
};

const PDF: &str = "../docker-riscv32/riscv32/build/hello-world.yaml";
const INPUT: [u8; 4] = [17, 17, 17, 17];

fn paths(id: &str) -> (String, String) {
    (
        format!("../temp-runs/audit-dsp-001/{id}/prover/"),
        format!("../temp-runs/audit-dsp-001/{id}/verifier/"),
    )
}

/// Runs the first n-ary search and returns the verifier's challenge for the prover's final trace.
fn conflict_search(prover: &str, verifier: &str, fail: Option<FailConfiguration>) -> ChallengeType {
    let nary_def = ProgramDefinition::from_config(PDF).unwrap().nary_def();
    let claim = prover_execute(
        PDF,
        INPUT.to_vec(),
        prover,
        prover,
        true,
        fail.clone(),
        false,
    )
    .unwrap();
    verifier_check_execution(
        PDF,
        INPUT.to_vec(),
        verifier,
        verifier,
        claim.1,
        &claim.2,
        ForceCondition::ValidInputWrongStepOrHash,
        None,
        false,
    )
    .unwrap();

    let mut decision = 0;
    for round in 1..nary_def.total_rounds() + 1 {
        let hashes = prover_get_hashes_for_round(
            PDF,
            prover,
            prover,
            round,
            decision,
            fail.clone(),
            NArySearchType::ConflictStep,
        )
        .unwrap();
        decision = verifier_choose_segment(
            PDF,
            verifier,
            verifier,
            round,
            hashes,
            None,
            NArySearchType::ConflictStep,
        )
        .unwrap();
    }

    let (trace, step_hash, next_hash, _) =
        prover_final_trace(PDF, prover, prover, decision + 1, fail)
            .unwrap()
            .as_final_trace_with_hashes_and_step()
            .unwrap();
    verifier_choose_challenge(
        PDF,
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

/// The prover lies about the hash of step 1, so the search ends at step 0.
fn lie_at_step_one(id: &str, resign_step: Option<u64>) {
    let (prover, verifier) = paths(id);
    let fail = Some(FailConfiguration {
        fail_hash: Some(1),
        fail_resign_hash: resign_step,
        ..Default::default()
    });
    let challenge = conflict_search(&prover, &verifier, fail);
    assert!(
        matches!(challenge, ChallengeType::TraceHashZero { .. }),
        "{challenge:?}"
    );
    assert!(execute_challenge(&challenge));
}

#[test]
fn dsp001_control_conflict_at_step_zero() {
    lie_at_step_one("control", None);
}

#[test]
fn dsp001_bogus_step_hash_at_step_zero() {
    lie_at_step_one("bogus", Some(0));
}

/// The prover claims a never written location was written at step 1, so the read-value search
/// ends at step 0.
fn lie_about_last_step(id: &str, resign_step: Option<u64>) -> ChallengeType {
    let def = ProgramDefinition::from_config(PDF).unwrap();
    let nary_def = def.nary_def();
    let (prover, verifier) = paths(id);

    let scan = format!("../temp-runs/audit-dsp-001/{id}/scan/");
    def.get_execution_result(INPUT.to_vec(), &scan, &scan, None, true)
        .unwrap();
    let (step, address, value) = (3..200u64)
        .find_map(|s| {
            let t = def
                .get_trace_step(&scan, &scan, INPUT.to_vec(), s, None)
                .unwrap();
            (t.mem_witness.read_1() != MemoryAccessType::Unused
                && t.read_1.last_step == LAST_STEP_INIT)
                .then_some((s, t.read_1.address, t.read_1.value))
        })
        .unwrap();

    let args = vec![
        step.to_string(),
        format!("{address:#x}"),
        format!("{:#x}", value.wrapping_add(4)),
        format!("{address:#x}"),
        "1".to_string(),
    ];
    let fail = FailConfiguration::new_fail_reads(FailReads::new(Some(&args), None));

    let bits = match conflict_search(&prover, &verifier, Some(fail.clone())) {
        ChallengeType::ReadValueNArySearch { bits } => bits,
        other => panic!("unexpected {other:?}"),
    };

    let read_fail = Some(FailConfiguration {
        fail_resign_hash: resign_step,
        ..fail
    });
    let mut decision = bits;
    for round in 2..nary_def.total_rounds() + 1 {
        let hashes = prover_get_hashes_for_round(
            PDF,
            &prover,
            &prover,
            round,
            decision,
            read_fail.clone(),
            NArySearchType::ReadValueChallenge,
        )
        .unwrap();
        decision = verifier_choose_segment(
            PDF,
            &verifier,
            &verifier,
            round,
            hashes,
            None,
            NArySearchType::ReadValueChallenge,
        )
        .unwrap();
    }
    let (step_hash, next_hash, write_step) = prover_get_hashes_and_step(
        PDF,
        &prover,
        NArySearchType::ReadValueChallenge,
        Some(decision),
        read_fail,
    )
    .unwrap()
    .as_hashes_with_step()
    .unwrap();
    assert_eq!(write_step, 0, "the search must end at step 0");

    verifier_choose_challenge_for_read_challenge(
        PDF,
        &verifier,
        &verifier,
        &step_hash,
        &next_hash,
        None,
        ForceChallenge::No,
        true,
    )
    .unwrap()
}

#[test]
fn dsp001_control_read_search_at_step_zero() {
    let challenge = lie_about_last_step("read-control", None);
    assert!(
        matches!(challenge, ChallengeType::ReadValue { .. }),
        "{challenge:?}"
    );
    assert!(execute_challenge(&challenge));
}

#[test]
fn dsp001_bogus_step_hash_in_read_search_at_step_zero() {
    let challenge = lie_about_last_step("read-bogus", Some(0));
    assert!(
        matches!(challenge, ChallengeType::CorrectHash { .. }),
        "{challenge:?}"
    );
    assert!(execute_challenge(&challenge));
}
