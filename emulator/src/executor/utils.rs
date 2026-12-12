use std::str::FromStr;

use bitvmx_cpu_definitions::trace::{TraceRWStep, TraceRead};
use num_traits;

use crate::loader::program::Program;
use serde::{Deserialize, Serialize};

//use this method to determine if the address is a register or a memory address until both are consolidated
fn is_register_address(program: &Program, address: u32) -> bool {
    address >= program.registers.get_base_address()
        && address <= program.registers.get_last_register_address()
}

fn parse_value<T>(value: &str) -> T
where
    T: num_traits::Num + std::str::FromStr,
    T: std::fmt::Debug,
    <T as std::str::FromStr>::Err: std::fmt::Debug,
{
    if let Some(hex) = value.strip_prefix("0x") {
        T::from_str_radix(hex, 16).unwrap_or_else(|_| panic!("Invalid hexadecimal value"))
    } else {
        value.parse::<T>().expect("Invalid decimal value")
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FailRead {
    pub step: u64,
    pub address_original: u32,
    pub value: u32,
    pub modified_address: u32,
    pub modified_last_step: u64,
    pub init: bool, // used to prevent failing on step == 0 (FailRead::default)
}

impl FailRead {
    #[allow(clippy::ptr_arg)]
    pub fn new(args: &Vec<String>) -> Self {
        fn parse_value<T>(value: &str) -> T
        where
            T: num_traits::Num + std::str::FromStr,
            T: std::fmt::Debug,
            <T as std::str::FromStr>::Err: std::fmt::Debug,
        {
            if let Some(hex) = value.strip_prefix("0x") {
                T::from_str_radix(hex, 16).unwrap_or_else(|_| panic!("Invalid hexadecimal value"))
            } else {
                value.parse::<T>().expect("Invalid decimal value")
            }
        }

        Self {
            step: parse_value::<u64>(&args[0])
                .checked_sub(1)
                .expect("fail-read step must be >= 1"),
            address_original: parse_value::<u32>(&args[1]),
            value: parse_value::<u32>(&args[2]),
            modified_address: parse_value::<u32>(&args[3]),
            modified_last_step: parse_value::<u64>(&args[4]),
            init: true,
        }

        /*Self {
            step: args[0].parse::<u64>().expect("Invalid modified_last_step") - 1,
            address_original: args[1]
                .parse::<u32>()
                .expect("Invalid address_original value"),
            value: args[2].parse::<u32>().expect("Invalid value"),
            modified_address: args[3]
                .parse::<u32>()
                .expect("Invalid modified_address value"),
            modified_last_step: args[4].parse::<u64>().expect("Invalid modified_last_step"),
            init: true,
        }*/
    }

    pub fn patch_trace_read(&self, trace: &mut TraceRead) {
        trace.address = self.modified_address;
        trace.last_step = self.modified_last_step;
    }

    pub fn patch_mem(&self, program: &mut Program) {
        // wether the addr belongs to a section or to a register
        // todo this will be changed when we consolidate sections and registers
        if is_register_address(program, self.address_original) {
            let idx = program.registers.get_original_idx(self.address_original);
            program.registers.set(idx, self.value, program.step);
        }

        if program.find_section(self.address_original).is_ok() {
            program
                .write_mem(self.address_original, self.value)
                .unwrap();
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FailReads {
    read_1: FailRead,
    read_2: FailRead,
}

impl FailReads {
    pub fn new(
        fail_read_1_args: Option<&Vec<String>>,
        fail_read_2_args: Option<&Vec<String>>,
    ) -> Self {
        Self {
            read_1: fail_read_1_args.map_or(FailRead::default(), FailRead::new),
            read_2: fail_read_2_args.map_or(FailRead::default(), FailRead::new),
        }
    }

    pub fn patch_mem(&self, program: &mut Program) -> (bool, bool) {
        let (mut patch_1, mut patch_2) = (false, false);

        if self.read_1.init && self.read_1.step == program.step {
            self.read_1.patch_mem(program);
            patch_1 = true;
        }
        if self.read_2.init && self.read_2.step == program.step {
            self.read_2.patch_mem(program);
            patch_2 = true;
        }

        (patch_1, patch_2)
    }

    pub fn patch_trace_reads(&self, trace: &mut TraceRWStep, should_patch: (bool, bool)) {
        if self.read_1.init && should_patch.0 {
            self.read_1.patch_trace_read(&mut trace.read_1);
        }

        if self.read_2.init && should_patch.1 {
            self.read_2.patch_trace_read(&mut trace.read_2);
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FailWrite {
    pub step: u64,
    pub address_original: u32,
    pub value: u32,
    pub modified_address: u32,
    pub init: bool,
}

impl FailWrite {
    pub fn new(args: &[String]) -> Self {
        Self {
            step: parse_value::<u64>(&args[0]),
            address_original: parse_value::<u32>(&args[1]),
            value: parse_value::<u32>(&args[2]),
            modified_address: parse_value::<u32>(&args[3]),
            init: true,
        }
    }

    pub fn patch_mem(&self, program: &mut Program) -> bool {
        let mut patch = false;
        if self.init && self.step == program.step {
            patch = true;
            if is_register_address(program, self.address_original) {
                let idx = program.registers.get_original_idx(self.address_original);
                program.registers.set(idx, self.value, program.step);
            }

            if program.find_section(self.address_original).is_ok() {
                program
                    .write_mem(self.address_original, self.value)
                    .unwrap();
            }
        }
        patch
    }

    pub fn patch_trace_write(&self, trace: &mut TraceRWStep, should_patch: bool) {
        if self.init && should_patch {
            trace.trace_step.write_1.address = self.modified_address;
            trace.trace_step.write_1.value = self.value;
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FailExecute {
    pub step: u64,
    pub fake_trace: TraceRWStep,
}

impl FailExecute {
    pub fn new(args: &[String]) -> Self {
        Self {
            // same meaning as the struct field: the step whose trace is replaced
            step: parse_value::<u64>(&args[0]),
            fake_trace: TraceRWStep::from_str(&args[1]).unwrap(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FailOpcode {
    pub step: u64,
    pub opcode: u32,
}

impl FailOpcode {
    pub fn new(args: &[String]) -> Self {
        Self {
            step: parse_value(&args[0]),
            opcode: parse_value(&args[1]),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum FailSelectionBits {
    Round { round: u8, bits: u8 },
    Challenge { bits: u8 },
}

impl FailSelectionBits {
    pub fn new(round: Option<u8>, bits: u8) -> Self {
        round.map_or_else(
            || Self::Challenge { bits },
            |round| Self::Round { round, bits },
        )
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FailConfiguration {
    pub fail_hash: Option<u64>,
    pub fail_resign_hash: Option<u64>,
    pub fail_hash_until: Option<u64>,
    pub fail_execute: Option<FailExecute>,
    pub fail_reads: Option<FailReads>,
    pub fail_write: Option<FailWrite>,
    pub fail_pc: Option<u64>,
    pub fail_opcode: Option<FailOpcode>,
    pub fail_memory_protection: bool,
    pub fail_execute_only_protection: bool,
    pub fail_commitment_step: Option<u64>,
    pub fail_commitment_hash: bool,
    pub fail_selection_bits: Option<FailSelectionBits>,
    pub fail_prover_challenge_step: bool,
}

impl FailConfiguration {
    pub fn new_fail_hash(fail_hash: u64) -> Self {
        Self {
            fail_hash: Some(fail_hash),
            ..Default::default()
        }
    }
    pub fn new_fail_selection_bits(round: Option<u8>, bits: u8) -> Self {
        Self {
            fail_selection_bits: Some(FailSelectionBits::new(round, bits)),
            ..Default::default()
        }
    }
    pub fn new_fail_commitment_step(last_step: u64) -> Self {
        Self {
            fail_commitment_step: Some(last_step),
            ..Default::default()
        }
    }
    pub fn new_fail_prover_challenge_step() -> Self {
        Self {
            fail_prover_challenge_step: true,
            ..Default::default()
        }
    }
    pub fn new_fail_commitment_hash() -> Self {
        Self {
            fail_commitment_hash: true,
            ..Default::default()
        }
    }
    pub fn new_fail_resign_hash(fail_resign_hash: u64) -> Self {
        Self {
            fail_resign_hash: Some(fail_resign_hash),
            ..Default::default()
        }
    }
    pub fn new_fail_hash_until(step: u64) -> Self {
        Self {
            fail_hash_until: Some(step),
            ..Default::default()
        }
    }
    pub fn new_fail_execute(fail_execute: FailExecute) -> Self {
        Self {
            fail_execute: Some(fail_execute),
            ..Default::default()
        }
    }
    pub fn new_fail_reads(fail_reads: FailReads) -> Self {
        Self {
            fail_reads: Some(fail_reads),
            ..Default::default()
        }
    }
    pub fn new_fail_write(fail_write: FailWrite) -> Self {
        Self {
            fail_write: Some(fail_write),
            ..Default::default()
        }
    }
    pub fn new_fail_pc(fail_pc: u64) -> Self {
        Self {
            fail_pc: Some(fail_pc),
            ..Default::default()
        }
    }
    pub fn new_fail_opcode(fail_opcode: FailOpcode) -> Self {
        Self {
            fail_opcode: Some(fail_opcode),
            ..Default::default()
        }
    }
    pub fn new_fail_memory_protection() -> Self {
        Self {
            fail_memory_protection: true,
            ..Default::default()
        }
    }
    pub fn new_fail_execute_only_protection() -> Self {
        Self {
            fail_execute_only_protection: true,
            ..Default::default()
        }
    }
}

impl FromStr for FailConfiguration {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        serde_json::from_str(s).map_err(|e| e.to_string())
    }
}

impl std::fmt::Display for FailConfiguration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let serialized =
            serde_json::to_string(self).unwrap_or_else(|_| "Failed to serialize".to_string());
        write!(f, "{}", serialized)
    }
}

#[cfg(test)]
mod utils_tests {
    use super::*;
    use crate::loader::program::{Program, Section};

    #[test]
    fn test_fail_read_1_register_patch() {
        let mut program = Program::new(0x1000, 0xF000_0000, 0xE000_0000);
        let fail_read_1_args = vec![
            "10".to_string(),
            "4026531900".to_string(),
            "5".to_string(),
            "4026531900".to_string(),
            "15".to_string(),
        ];
        let fail_reads = FailReads::new(Some(&fail_read_1_args), None);
        program.step = 9;
        fail_reads.patch_mem(&mut program);
        let idx = program.registers.get_original_idx(4026531900);

        assert_eq!(program.registers.get(idx), 5);
    }

    #[test]
    fn test_fail_read_2_register_patch() {
        let mut program = Program::new(0x1000, 0xF000_0000, 0xE000_0000);
        let fail_read_2_args = vec![
            "10".to_string(),
            "4026531904".to_string(),
            "6".to_string(),
            "4026531904".to_string(),
            "20".to_string(),
        ];
        let fail_reads = FailReads::new(None, Some(&fail_read_2_args));
        program.step = 9;
        fail_reads.patch_mem(&mut program);
        let idx = program.registers.get_original_idx(4026531904);

        assert_eq!(program.registers.get(idx), 6);
    }

    #[test]
    fn test_fail_read_1_memory_patch() {
        let mut program = Program::new(0x1000, 0xF000_0000, 0xE000_0000);
        program.add_section(Section {
            name: "test_section".to_string(),
            data: vec![0; 4],
            last_step: vec![0; 4],
            start: 0x1000,
            size: 16,
            is_code: false,
            is_write: true,
            initialized: true,
            registers: false,
        });
        let fail_read_1_args = vec![
            "10".to_string(),
            "4096".to_string(),
            "10".to_string(),
            "4096".to_string(),
            "15".to_string(),
        ];
        let fail_reads = FailReads::new(Some(&fail_read_1_args), None);
        program.step = 9;
        fail_reads.patch_mem(&mut program);

        assert_eq!(program.read_mem(4096, false).unwrap(), 10);
    }

    #[test]
    fn test_fail_read_2_memory_patch() {
        let mut program = Program::new(0x1000, 0xF000_0000, 0xE000_0000);
        program.add_section(Section {
            name: "test_section".to_string(),
            data: vec![0; 4],
            last_step: vec![0; 4],
            start: 0x1000,
            size: 16,
            is_code: false,
            is_write: true,
            initialized: true,
            registers: false,
        });
        let fail_read_2_args = vec![
            "10".to_string(),
            "4100".to_string(),
            "11".to_string(),
            "4100".to_string(),
            "20".to_string(),
        ];
        let fail_reads = FailReads::new(None, Some(&fail_read_2_args));
        program.step = 9;
        fail_reads.patch_mem(&mut program);

        assert_eq!(program.read_mem(4100, false).unwrap(), 11);
    }

    #[test]
    fn test_fail_read_default_has_no_effect() {
        let mut program = Program::new(0x1000, 0xF000_0000, 0xE000_0000);
        program.add_section(Section {
            name: "test_section".to_string(),
            data: vec![0; 4],
            last_step: vec![0; 4],
            start: 0x1000,
            size: 16,
            is_code: false,
            is_write: true,
            initialized: true,
            registers: false,
        });
        let fail_reads = FailReads::new(None, None);
        program.step = 10;
        fail_reads.patch_mem(&mut program);

        assert_eq!(program.read_mem(4100, false).unwrap(), 0);
    }

    #[test]
    fn test_fail_write_register_patch() {
        let mut program = Program::new(0x1000, 0xF000_0000, 0xE000_0000);
        let fail_write_args = vec![
            "10".to_string(),
            "4026531900".to_string(),
            "5".to_string(),
            "4026531900".to_string(),
        ];
        let fail_write = FailWrite::new(&fail_write_args);
        program.step = 10;
        fail_write.patch_mem(&mut program);
        let idx = program.registers.get_original_idx(4026531900);

        assert_eq!(program.registers.get(idx), 5);
    }

    #[test]
    fn test_fail_write_memory_patch() {
        let mut program = Program::new(0x1000, 0xF000_0000, 0xE000_0000);
        program.add_section(Section {
            name: "test_section".to_string(),
            data: vec![0; 4],
            last_step: vec![0; 4],
            start: 0x1000,
            size: 16,
            is_code: false,
            is_write: true,
            initialized: true,
            registers: false,
        });
        let fail_write_args = vec![
            "10".to_string(),
            "4096".to_string(),
            "10".to_string(),
            "4096".to_string(),
        ];
        let fail_write = FailWrite::new(&fail_write_args);
        program.step = 10;
        fail_write.patch_mem(&mut program);

        assert_eq!(program.read_mem(4096, false).unwrap(), 10);
    }

    #[test]
    fn test_fail_write_default_has_no_effect() {
        let mut program = Program::new(0x1000, 0xF000_0000, 0xE000_0000);
        program.add_section(Section {
            name: "test_section".to_string(),
            data: vec![0; 4],
            last_step: vec![0; 4],
            start: 0x1000,
            size: 16,
            is_code: false,
            is_write: true,
            initialized: true,
            registers: false,
        });
        let fail_write = FailWrite::default();
        program.step = 10;
        fail_write.patch_mem(&mut program);

        assert_eq!(program.read_mem(4100, false).unwrap(), 0);
    }

    #[test]
    fn test_parse_value_invalid_hex() {
        let result = std::panic::catch_unwind(|| parse_value::<u32>("0xZZZZ"));
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_value_invalid_decimal() {
        let result = std::panic::catch_unwind(|| parse_value::<u32>("not_a_number"));
        assert!(result.is_err());
    }

    #[test]
    fn test_is_register_address_boundaries() {
        let program = Program::new(0x1000, 0xF000_0000, 0xE000_0000);
        let base = program.registers.get_base_address();
        let last = program.registers.get_last_register_address();

        assert!(is_register_address(&program, base));
        assert!(is_register_address(&program, last));
        assert!(!is_register_address(&program, base - 1));
        assert!(!is_register_address(&program, last + 1));
    }

    #[test]
    fn test_fail_read_patch_nonexistent_section() {
        let mut program = Program::new(0x1000, 0xF000_0000, 0xE000_0000);
        let fail_read_args = vec![
            "10".to_string(),
            "5000".to_string(),
            "5".to_string(),
            "5000".to_string(),
            "15".to_string(),
        ];
        let fail_read = FailRead::new(&fail_read_args);
        program.step = 9;

        // Should not panic when section doesn't exist
        fail_read.patch_mem(&mut program);
    }

    #[test]
    fn test_fail_configuration_invalid_json() {
        let result = FailConfiguration::from_str("{invalid}");
        assert!(result.is_err());
    }

    #[test]
    fn test_fail_reads_partial_patch_trace() {
        let mut trace = TraceRWStep::default();
        let fail_read_1_args = vec![
            "10".to_string(),
            "4026531900".to_string(),
            "5".to_string(),
            "4026531900".to_string(),
            "15".to_string(),
        ];
        let fail_reads = FailReads::new(Some(&fail_read_1_args), None);

        fail_reads.patch_trace_reads(&mut trace, (true, false));

        assert_eq!(trace.read_1.address, 4026531900);
        assert_eq!(trace.read_2.address, 0); // Default value
    }
}
