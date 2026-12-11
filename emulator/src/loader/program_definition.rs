use bitvmx_cpu_definitions::trace::{hash_to_string, TraceRWStep};
use config::Config;
use serde::Deserialize;
use std::cmp::min;

use thiserror::Error;
use tracing::info;

use crate::{
    decision::nary_search::{is_valid_nary, NArySearchDefinition, MAX_NARY_SEARCH},
    executor::{
        fetcher::{execute_program, FullTrace},
        utils::FailConfiguration,
    },
    EmulatorError, ExecutionResult,
};

use super::program::{load_elf, Program, CHECKPOINT_SIZE};

#[derive(Error, Debug)]
pub enum ProgramDefinitionError {
    #[error("Bad configuration: {0}")]
    BadConfig(String),
    #[error("while trying to build configuration")]
    ConfigFileError(#[from] config::ConfigError),
}

#[derive(Debug, Deserialize)]
pub struct InputDefinition {
    pub size: u64,
    pub owner: String,
}

#[derive(Debug, Deserialize)]
pub struct ProgramDefinition {
    #[serde(skip)]
    pub config_path: String,
    pub elf: String,
    pub nary_search: u8,
    pub max_steps: u64,
    pub input_section_name: String,
    pub inputs: Vec<InputDefinition>,
}

impl ProgramDefinition {
    pub fn from_config(config: &str) -> Result<Self, ProgramDefinitionError> {
        let mut program: Self = parse_config(config)?;
        program.config_path = config.to_string();
        program.validate()?;
        Ok(program)
    }

    /// Rejects a definition that a dispute could not be run with. Every user of a program
    /// definition (the emulator commands and the client's dispute setup, starting with key
    /// generation) loads it through `from_config`, so a bad one fails before anything is set up.
    pub fn validate(&self) -> Result<(), ProgramDefinitionError> {
        // The verifier's selection is signed as a byte but only its low nibble is used on
        // chain, so with a fanout above 16 it could not post selections 16 and up and would
        // lose on timeout.
        if !is_valid_nary(self.nary_search) {
            return Err(ProgramDefinitionError::BadConfig(format!(
                "nary_search must be a power of two between 2 and {}, got {}",
                MAX_NARY_SEARCH, self.nary_search
            )));
        }
        Ok(())
    }

    /// The n-ary search geometry for this program.
    ///
    /// The search space must contain every step up to and including `max_steps`, because a
    /// claim of `last_step == max_steps` is valid on-chain. `NArySearchDefinition::new` covers
    /// steps `< 2^ceil(log2(n))`, so `n = max_steps + 1` is passed: with `max_steps == 2^k`,
    /// `n = max_steps` would stop at `2^k - 1` (EMU-004). For non-power-of-two `max_steps` the
    /// geometry is identical either way.
    pub fn nary_def(&self) -> NArySearchDefinition {
        NArySearchDefinition::new(self.max_steps + 1, self.nary_search)
    }

    pub fn load_program(&self) -> Result<Program, EmulatorError> {
        //extract the path from config path and concat with elf
        let elf_path = self.config_path.split("/").collect::<Vec<&str>>();
        let elf_file = format!("{}/{}", elf_path[..elf_path.len() - 1].join("/"), self.elf);
        let program = load_elf(&elf_file, false)?;
        self.check_input_section(&program)?;
        Ok(program)
    }

    /// The input section must exist under its configured name (`merge_sections` must not
    /// have merged it into another section), be a writable NOBITS section, and hold all the
    /// declared inputs. A PROGBITS input section would keep its ELF contents in the
    /// initialized-data chunks instead of the actual input (EMU-006).
    fn check_input_section(&self, program: &Program) -> Result<(), EmulatorError> {
        let name = &self.input_section_name;
        let section = program.find_section_by_name(name).ok_or_else(|| {
            EmulatorError::CantLoadPorgram(format!("Input section {} not found", name))
        })?;
        if section.is_code || section.initialized || !section.is_write {
            return Err(EmulatorError::CantLoadPorgram(format!(
                "Input section {} must be a writable NOBITS (zero-initialized) section",
                name
            )));
        }
        let input_size: u64 = self.inputs.iter().map(|input| input.size).sum();
        if input_size > section.size as u64 {
            return Err(EmulatorError::CantLoadPorgram(format!(
                "Inputs ({} bytes) do not fit in the input section {} ({} bytes)",
                input_size, name, section.size
            )));
        }
        Ok(())
    }

    pub fn load_program_from_checkpoint(
        &self,
        checkpoint_path: &str,
        step: u64,
    ) -> Result<Program, EmulatorError> {
        let ndefs = self.nary_def();
        if step >= ndefs.max_steps {
            return Err(EmulatorError::CantLoadPorgram(format!(
                "Step {} is greater than max steps {}",
                step, ndefs.max_steps
            )));
        }

        // A checkpoint stores the state *after* its step was executed, so the trace of
        // that step cannot be produced from it. Load the last checkpoint strictly before
        // `step` (step 0 is the initial state: only its hash is meaningful).
        let checkpoint_step = (step.saturating_sub(1) / CHECKPOINT_SIZE) * CHECKPOINT_SIZE;

        if checkpoint_step == 0 {
            self.load_program()
        } else {
            Program::deserialize_from_file(checkpoint_path, checkpoint_step)
        }
    }

    pub fn execute_helper(
        &self,
        input_checkpoint_path: &str,
        output_checkpoint_path: &str,
        input_data: Vec<u8>,
        steps: Option<Vec<u64>>,
        fail_config: Option<FailConfiguration>,
        save_non_checkpoint_steps: bool,
    ) -> Result<(ExecutionResult, FullTrace), EmulatorError> {
        let checkpoint_path_str = output_checkpoint_path.to_string();
        let (mut program, checkpoint_path, output_trace) = match &steps {
            Some(steps) => (
                self.load_program_from_checkpoint(input_checkpoint_path, steps[0])?,
                None,
                true,
            ),

            None => (self.load_program()?, Some(checkpoint_path_str), false),
        };

        Ok(execute_program(
            &mut program,
            input_data,
            &self.input_section_name,
            false,
            &checkpoint_path,
            Some(self.max_steps),
            output_trace,
            false,
            false,
            false,
            false,
            false,
            steps,
            None,
            fail_config.unwrap_or_default(),
            save_non_checkpoint_steps,
        ))
    }

    pub fn get_execution_result(
        &self,
        input_data: Vec<u8>,
        input_checkpoint_path: &str,
        output_checkpoint_path: &str,
        fail_config: Option<FailConfiguration>,
        save_non_checkpoint_steps: bool,
    ) -> Result<(ExecutionResult, u64, String), EmulatorError> {
        let (result, trace) = self.execute_helper(
            input_checkpoint_path,
            output_checkpoint_path,
            input_data,
            None,
            fail_config,
            save_non_checkpoint_steps,
        )?;

        if trace.is_empty() {
            return Err(EmulatorError::CantObtainTrace);
        }

        let last_trace = trace.last().unwrap();
        let last_step = last_trace.0.step_number;
        let last_hash = last_trace.1.clone();

        Ok((result, last_step, last_hash))
    }

    // If the base is higher that the reported last step, we cap it to the last step
    // so the prover can still generate hashes.
    // After the nary search finishes, the prover can challenge this.
    #[allow(clippy::too_many_arguments)]
    pub fn get_round_hashes(
        &self,
        input_checkpoint_path: &str,
        output_checkpoint_path: &str,
        input: Vec<u8>,
        round: u8,
        base: u64,
        fail_config: Option<FailConfiguration>,
        last_step: Option<u64>,
    ) -> Result<Vec<String>, EmulatorError> {
        let base = match last_step {
            Some(last_step) => min(last_step, base),
            None => base,
        };
        let mut steps = self.nary_def().required_steps(round, base);
        info!(
            "Getting hashes for round: {} with steps: {:?}",
            round, steps
        );
        let required_hashes = steps.len();
        steps.insert(0, base); //asks base step as it should be always obtainable

        let (_result, trace) = self.execute_helper(
            input_checkpoint_path,
            output_checkpoint_path,
            input,
            Some(steps),
            fail_config.clone(),
            false,
        )?;
        // at least the base step should be present
        if trace.is_empty() {
            return Err(EmulatorError::CantObtainTrace);
        }

        // if there are actual steps skip the first one
        let skip = if trace.len() > 1 { 1 } else { 0 };

        let fail_config = &fail_config.unwrap_or_default();

        let mut ret: Vec<String> = trace
            .iter()
            .skip(skip)
            .map(|t| {
                let mut hash = t.1.clone();

                if let Some(step) = fail_config.fail_hash_until {
                    if t.0.step_number < step {
                        let mut decoded = hex::decode(hash).unwrap();
                        decoded[0] = decoded[0].wrapping_add(1);

                        let new_hash: [u8; 20] = decoded.try_into().unwrap();
                        hash = hash_to_string(&new_hash);
                    }
                }

                hash
            })
            .collect();
        let obtained_hashes = ret.len();

        assert!(obtained_hashes <= required_hashes);
        for _ in 0..required_hashes - obtained_hashes {
            ret.push(trace.last().unwrap().1.clone());
        }

        Ok(ret)
    }

    pub fn get_trace_step(
        &self,
        input_checkpoint_path: &str,
        output_checkpoint_path: &str,
        input: Vec<u8>,
        step: u64,
        fail_config: Option<FailConfiguration>,
    ) -> Result<TraceRWStep, EmulatorError> {
        let steps = vec![step];
        let (_result, trace) = self.execute_helper(
            input_checkpoint_path,
            output_checkpoint_path,
            input,
            Some(steps),
            fail_config,
            false,
        )?;
        // at least the base step should be present
        if trace.is_empty() || trace[0].0.step_number != step {
            return Err(EmulatorError::CantObtainTrace);
        }

        Ok(trace[0].0.clone())
    }
}

fn parse_config<T: for<'a> Deserialize<'a>>(config: &str) -> Result<T, ProgramDefinitionError> {
    let config = Config::builder()
        .add_source(config::File::with_name(config))
        .build()
        .map_err(ProgramDefinitionError::ConfigFileError)?;

    config
        .try_deserialize::<T>()
        .map_err(ProgramDefinitionError::ConfigFileError)
}
