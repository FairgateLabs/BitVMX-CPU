# DSP-002: A prover claiming success past a faulting step wins

* **Status:** Fixed in CPU `ab8a18a` (`claudeaudit`), as in the patch [`DSP-002.diff`](../patches/DSP-002.diff).
* **Severity:** Critical. It needs an input that makes the program fault, which the prover often
  controls.
* **Area:**
  * `emulator/src/executor/fetcher.rs`, `execute_program` (`:145`, `:173`)
  * `emulator/src/decision/challenge.rs`, `verifier_choose_challenge` (`:626-668`)

## Bug

When step N faults, the emulator records `TraceRWStep::from_step(N)` for it: pc 0, opcode 0, no
reads. The verifier compares the prover's trace of step N with this empty trace:

```rust
if trace.read_pc.pc.get_address() != my_trace.read_pc.pc.get_address() { /* ProgramCounter */ }
```

The pc "differs", so the verifier picks `program_counter` (`entry_point` at step 0). The prover's
pc is correct, so the leaf fails. The opcode and read-value checks, which would have won, come
later and are never reached.

## Attack

1. The program faults at step N on the given input.
2. The prover claims success. At step N it publishes the real pc, and lies about one register or
   about the opcode, so that the step has a valid EXECUTE leaf.
3. The verifier posts a leaf that cannot succeed. The prover wins.

`addresses_sections` only catches the fault when the prover reports the invalid address honestly.

| Faulting instruction | Prover's lie | Verifier picks | Challenge that wins |
|---|---|---|---|
| `lw x5, 0(x6)` with x6 = 0 | x6 = `0xAA000000` | `program_counter` | `initialized` |
| `unimp` | the opcode is `addi x5, x0, 1` | `program_counter` | `opcode` |

Only these two cases were run. The same should hold for any fault: out of bounds access, write to
a read-only section, read of a code section, unsupported instruction.

## Fix

The trace of a faulting step keeps what is defined before the fault: pc, opcode, and the registers
the instruction reads (`fault_trace`). It is taken before the instruction runs, because `jalr` can
change a register and then fault.

The write and the next pc stay default, so step hashes do not change. A memory read that faults is
left empty: a prover that reports the base register honestly publishes an invalid address, which
`addresses_sections` catches first.

The trace is only built for steps requested through `trace_list`, which is how the dispute reads
them.

## Tests

`emulator/tests/audit_dsp_002.rs` (committed with the fix). It patches the second instruction of
`hello-world.elf`.

| Test | Without the fix | With it |
|---|---|---|
| `dsp002_null_load_with_a_lie_about_the_base_register` | `ProgramCounter` | `InitializedData`, wins |
| `dsp002_unsupported_instruction_with_a_lie_about_the_opcode` | `ProgramCounter` | `Opcode`, wins |
| `dsp002_faulting_trace_keeps_the_reads_from_before_the_step` | fails | passes |

The verdicts come from `execute_challenge`. Checked on `ab8a18a`: the three tests pass, and
`cargo test --release -p emulator` passes. No client or end-to-end test was run.
