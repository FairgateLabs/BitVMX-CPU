//! CPU–client integration P3: the CPU accepted n-ary fanouts wider than the verifier's
//! selection field. The client's `join_selection_bits` uses only the low nibble of each
//! selection byte, so with fanout 32 or more the verifier could not post selections 16 and up.
//!
//! See docs/dispute-audit/client-integration.md
//!
//! A program definition with such a fanout must fail to load, so no dispute can be set up.

use std::path::PathBuf;

use emulator::{
    decision::nary_search::{is_valid_nary, MAX_NARY_SEARCH},
    loader::program_definition::{ProgramDefinition, ProgramDefinitionError},
};

fn write_definition(nary: u8) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir: PathBuf = std::env::temp_dir().join(format!(
        "audit_int_p3_{}_{}_{}",
        nary,
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("prog.yaml").to_string_lossy().replace('\\', "/");
    std::fs::write(
        &path,
        format!(
            "elf: prog.elf\nnary_search: {nary}\nmax_steps: 1000\ninput_section_name: .input\ninputs: []\n"
        ),
    )
    .unwrap();
    path
}

#[test]
fn p3_fanout_up_to_16_loads() {
    for nary in [2u8, 4, 8, 16] {
        let def = ProgramDefinition::from_config(&write_definition(nary))
            .unwrap_or_else(|e| panic!("fanout {nary} rejected: {e}"));
        // the widest selection of a full round still fits in the low nibble
        assert!(def.nary_def().nary - 1 < 16);
    }
}

#[test]
fn p3_fanout_above_16_or_invalid_is_rejected_at_load() {
    for nary in [0u8, 1, 3, 12, 32, 64, 128] {
        match ProgramDefinition::from_config(&write_definition(nary)) {
            Err(ProgramDefinitionError::BadConfig(msg)) => assert!(msg.contains("nary_search")),
            Err(other) => panic!("fanout {nary}: unexpected error {other}"),
            Ok(_) => panic!("fanout {nary} accepted"),
        }
    }
}

#[test]
fn p3_boundary_is_16() {
    assert_eq!(MAX_NARY_SEARCH, 16);
    assert!(is_valid_nary(16));
    assert!(!is_valid_nary(32));
}
