//! DSP-003: `prover_final_trace` must give the same result when the job runs again.
//! See `docs/dispute-audit/tickets/DSP-003-final-trace-not-idempotent.md`.

use emulator::{
    decision::{challenge::*, nary_search::NArySearchType},
    loader::program_definition::ProgramDefinition,
};

const PDF: &str = "../docker-riscv32/riscv32/build/hello-world.yaml";

#[test]
fn dsp003_prover_final_trace_can_run_again() {
    let input = vec![17, 17, 17, 17];
    let nary_def = ProgramDefinition::from_config(PDF).unwrap().nary_def();
    let prover = "../temp-runs/audit-dsp-003/prover/";
    // the dispatcher gives every job a fresh output directory and copies it over the input one
    // only when the job succeeds
    let first = "../temp-runs/audit-dsp-003/first/";
    let second = "../temp-runs/audit-dsp-003/second/";
    for dir in [first, second] {
        std::fs::create_dir_all(dir).unwrap();
    }

    prover_execute(PDF, input, prover, prover, true, None, false).unwrap();
    let mut decision = 0;
    for round in 1..nary_def.total_rounds() + 1 {
        prover_get_hashes_for_round(
            PDF,
            prover,
            prover,
            round,
            decision,
            None,
            NArySearchType::ConflictStep,
        )
        .unwrap();
        decision = 1;
    }

    let log = format!("{prover}/challenge_log.json");
    let committed = std::fs::read(&log).unwrap();
    let run = |output| {
        prover_final_trace(PDF, prover, output, decision + 1, None)
            .unwrap()
            .as_final_trace_with_hashes_and_step()
            .unwrap()
    };

    let result = run(first);
    assert_eq!(
        committed,
        std::fs::read(&log).unwrap(),
        "the committed log must not change before the job succeeds"
    );
    let again = run(second);
    assert_eq!(result.0.to_csv(), again.0.to_csv());
    assert_eq!(
        (result.1, result.2, result.3),
        (again.1, again.2, again.3)
    );
}
