# Script audit: `bitcoin-script-riscv` and its use by the emulator and the client

This audit covers the on-chain RISC-V scripts in `BitVMX-CPU/bitcoin-script-riscv`: the instruction leaves, the instruction-to-leaf mapping and the challenge leaves. It also covers the code on both sides that has to agree with them:
* the emulator (`emulator/src/executor/fetcher.rs`), which produces the traces;
* the client (`rust-bitvmx-client/src/program/protocols/dispute/*`), which builds and runs the leaves.

It follows the [emulator audit](../emulator-audit/README.md); read that first for the protocol (steps, hashes, n-ary search). Tickets are in [`tickets/`](tickets/).

## 1. Crate map

| File | Responsibility |
|---|---|
| `src/riscv/instruction_mapping.rs` | `get_key_from_instruction_and_micro` (opcode + micro → leaf key), `generate_sample_instructions` (one sample opcode per key), `create_verification_script_mapping` (key → `(script, requires_witness)`). |
| `src/riscv/instructions.rs` | `execute_step` (dispatch), `op_nop`, `op_ecall`, `op_conditional`, `op_jal(r)`, `op_arithmetic(_imm)`, `op_upper`, `compare_trace_step`, `verify` / `verify_execution` (used by the emulator's `verify_on_chain` mode). |
| `src/riscv/instructions_load.rs`, `instructions_store.rs`, `memory_alignment.rs` | Loads (micro 0..3) and stores (micro 0..7), including the misaligned split. |
| `src/riscv/decoder.rs` | Opcode decoding in script (I/B/R/S/J/U types). It checks the major opcode, funct3 and funct7, and returns `rs1`/`rs2`/`rd` as byte offsets (`reg * 4`). |
| `src/riscv/operations.rs`, `script_utils.rs` | Nibble arithmetic: add/sub/logic/shift/mul/mulh/div/rem, lookup tables, comparisons, `verify_challenge_step`, n-ary helpers. |
| `src/riscv/trace.rs` | `STraceRead` / `STraceStep`: the stack layout every instruction leaf consumes. |
| `src/riscv/challenges.rs` | The verifier's challenge leaves (`trace_hash`, `program_counter`, `halt`, `opcode`, `addresses_sections`, `input`/`rom`/`initialized`/`uninitialized`, `future_read`, `read_value`, `correct_hash`, `equivocation_*`) and `execute_challenge` (the emulator's off-chain model of them). |
| client `dispute/mod.rs` `execute_script`, `get_reverse_and_strip_scripts`, `build_trace_vars` | Builds one EXECUTE leaf per mapping key (sorted by key): Winternitz check + reverse + strip + instruction script. |
| client `dispute/execution.rs:216-231` | The **prover** picks the EXECUTE leaf with `get_key_from_opcode(trace.read_pc.opcode, micro)` and posts it. |
| client `dispute/challenge.rs` | Builds the verifier's challenge leaves (`CHALLENGES`, `READ_CHALLENGES`). |

## 2. How an instruction is proven on chain

1. After the n-ary search, the prover reveals the trace of the disputed step `s+1`. The revealed values are the Winternitz-signed variables in `TRACE_VARS`.
2. The prover runs the EXECUTE leaf for its own instruction. A leaf **succeeds iff** the `trace_step` it computes from the reads equals the committed one (`compare_trace_step`), and every opcode, address and witness check passes. If the leaf succeeds, the verifier can only win with a challenge leaf (trace hash, pc, opcode, read values, ...).
3. Stack layout seen by an instruction script, after the client's reverse and strip scripts (`trace.rs`):

```
write_1_add(8) write_1_value(8) write_pc(8) write_micro(1) [witness(8)]
mem_witness(2) read_1_add(8) read_1_value(8) read_2_add(8) read_2_value(8) read_pc(8) read_micro(1) opcode(8)
```

   Each value is a sequence of nibbles, most significant first. `write_micro` and `read_micro` are one byte each when signed, but the strip script cuts them to one nibble.
4. The step hash covers only `trace_step`: `write_add(4) | write_value(4) | write_pc(4) | write_micro(1)` (`TraceStep::to_bytes`, `trace_hash_challenge`). Reads are not hashed.

### Mapping keys

| Instruction | Key | Script | Note |
|---|---|---|---|
| `beq`..`bgeu` | `beq`..`bgeu` | `op_conditional` | |
| `jal`, `jalr` | `jal`, `jalr` | `op_jal(r)` | `rd == 0` handled in the leaf (`store_if_not_zero`) |
| `lb`, `lbu` | `lb_0`, `lbu_0` | `op_load_micro_0` | `rd == 0` handled in the leaf |
| `lh`, `lhu`, `lw` | `<name>_0..3` (micro > 1 with `rd == 0` → `nop`) | `op_load_micro_0..3` | micro 1..3 only for misaligned |
| `sb` | `sb_0..3` | `op_store_micro_0..3` | |
| `sh`, `sw` | `<name>_0..7` | `op_store_micro_0..3` (micro 4..7 = second word) | |
| OP-IMM, OP (incl. M), `lui`, `auipc` | name, or `nop` if `rd == 0` | `op_arithmetic_imm`, `op_arithmetic`, `op_upper` | |
| `fence`, `ebreak` | `nop` | `op_nop` | `op_nop` accepts only these encodings (SCR-001 fix) |
| `ecall` | `ecall` | `op_ecall` | halt branch iff `read_1_value == 93`; both branches bind `read_1` to a7 (SCR-003 fix) |
| anything else | `get_key_*` **panics** | | |

## 3. Invariants the scripts must satisfy

* **Completeness:** every honest emulator trace is accepted by the leaf the client picks for it.
* **Uniqueness (soundness):** for a given opcode, `read_pc` micro and reads, **at most one** `trace_step` is accepted by **any** of the EXECUTE leaves. The prover chooses the leaf, so the opcode check of every leaf counts.
  * Every bit of the hashed `trace_step` must be fixed by the leaf.
  * Without uniqueness, a lying prover diverges on a step it can prove. The verifier's n-ary search lands on the first divergence, the prover proves that step, and nothing later is ever examined. **One non-unique step breaks every dispute.**
* **Challenge leaves:** they must not succeed against an honest trace (honest prover loses), and they must succeed against every lie the emulator's verifier detects (dishonest prover wins). This is the same as the emulator audit.

## 4. What was checked and found correct

* **Differential fuzzing** (`fuzz_honest_traces_accepted_and_mutations_rejected` in `emulator/tests/audit_scr.rs`):
  * Setup: random opcodes of every supported instruction (37 instruction kinds; `rd`/`rs1`/`rs2` including x0; edge-case and random register values; random alignments for loads and stores; all micro-steps).
  * Result: **78,040 honest traces** with 4 mutations each (`write_value ^ 1`, `write_address ^ 4`, `write_pc ^ 4`, `write_micro ^ 1`), and 0 mismatches. Every honest trace is accepted by its mapping leaf; every mutation is rejected.
  * Mapping scripts and the direct `verify_execution` agree.
  * So the arithmetic, the decoders, the alignment tables, the sign extension, mul/mulh and the signed div/rem with the witness all match the emulator for honest inputs.
* **Decoders:** the nibble layouts of I/B/S/J/U/R immediates and register fields were checked by hand against the RISC-V spec.
* **Signed div/rem:** the witness is unique. The magnitudes are bounded by 2^31, and the sign rules force the sign of any non-zero quotient and remainder.
* **Misaligned loads and stores:**
  * the masks (`create_alignment_table(_2)`) match `alignment_masks.rs`;
  * the micro sequence is enforced by the micro asserts and by the `program_counter` challenge;
  * the store micro 2 nibble-`ADD` is correct because the two aux values are disjoint by construction (see SCR-007).
* **Memory witness byte:** it is compared as a full byte in every leaf. The layout (`read_1 << 4 | read_2 << 2 | write`) matches `addresses_sections_challenge`.

## 5. Tickets

| Ticket | Summary | Who wins | Verdict | Severity |
|---|---|---|---|---|
| [SCR-001](tickets/SCR-001-nop-leaf-no-opcode-check.md) | The `nop` leaf, and the `ecall` leaf's non-halt branch, never check the opcode: **any** instruction can be proven as "no write, pc+4". | Lying prover | **Fixed** (`c2a3f28`) | Critical |
| [SCR-002](tickets/SCR-002-rd-zero-write-x0.md) | ALU, `lui`/`auipc` and `lw_2`/`lw_3` leaves accept `rd = x0`. A `nop` (`addi x0,x0,0`) can be proven both as a nop and as "write x0". | Lying prover | **Fixed** (`c2a3f28`) | Critical |
| [SCR-003](tickets/SCR-003-ecall-halt-skippable.md) | `ecall` picks halt or nop from `read_1_value`, which the nop branch never binds to a7 (the prover can report a true read of another register). A real halt (e.g. `exit(1)`) can be proven as "continue at pc+4". | Lying prover | **Fixed** (script + emulator, `c2a3f28`) | Critical |
| [SCR-004](tickets/SCR-004-write-micro-high-nibble.md) | The client strip script drops the high nibble of `prover_write_micro` without checking it. That nibble is hashed, so a prover can fork its hash chain on any step. | Lying prover | **Fixed** (client `a3d0e61`) | Critical |
| [SCR-005](tickets/SCR-005-divu-remu-wraparound.md) | `divu`/`remu`/`div`/`rem`: `div_check` subtracts mod 2^32, so a wrapped quotient is accepted whenever `|dividend| < |divisor| - 1 - ((2^32 - 1) mod |divisor|)` (e.g. `divu(0, 3) = 0x55555555`). First reported as the `q = 1` case only. | Lying prover | **Fixed** (`c2a3f28`) | Critical |
| [SCR-006](tickets/SCR-006-read-value-ignores-witness.md) | `read_value` (and the other read leaves) ignore `mem_witness`. An unused read (`0, 0, last_step 0`) "conflicts" with any step that does not write (write address 0). | Malicious verifier | **Fixed** (CPU `6736dd3`, client `ce5ea91`) | Critical |
| [SCR-007](tickets/SCR-007-minor-issues.md) | Minor: panics in `get_key_*`, RV64 shift encodings, unchecked micro/selection nibbles, halt rules, the store `ADD`, the TODOs. | | **Resolved** (CPU `ba05476`, client `51be525`; items 3, 5, 6 documented) | Low / Info |

Severity rule (same as the EMU audit): if a party can win a dispute it should lose, on input it controls, the ticket is Critical. SCR-005 was first rated High, because the `q = 1` case needs a divisor above 2^31 + dividend/2. It is Critical since the wider condition (most divisions with an honest quotient of 0 and a divisor that is not a power of two) and the signed ops were found (CL-36 follow-up).

## 6. Tests

* CPU: `emulator/tests/audit_scr.rs`
  * `fuzz_*`, `check_*`: regressions; they must keep passing.
  * `scrNNN_*`: the fixed behaviour of SCR-001, 002, 003, 005, 006 and 007. Each fails on the code before its fix. Their `scrNNN_demo_*` tests were deleted with the fixes. `scr006_read_value_witness_is_what_rejects` is a control: it passes before and after.
  * `scr004_demo_*`: shows why the client must check the micro's high nibble (the fix is in the client); it keeps passing.
* CPU unit test `test_read_challenges_reject_unused_read` (`bitcoin-script-riscv`, `challenges.rs`): every read challenge leaf wins with the read used and loses with it unused (SCR-006).

  ```
  cargo test --release -p emulator --test audit_scr -- --nocapture --include-ignored
  AUDIT_SCR_FUZZ=1500 cargo test --release -p emulator --test audit_scr -- --nocapture fuzz_honest   # long fuzz (~80 s)
  ```

* Client: `rust-bitvmx-client/tests/audit_scr_004_write_micro_nibble.rs` builds the real EXECUTE leaf of real `add-test.elf` steps with the client's own code and runs it with real Schnorr and Winternitz signatures. The same file has the SCR-007 item 7 tests (`scr007_*`, verifier selection bits). `tests/audit_scr_006_read_value_unused_read.rs` does the same for the `read_value` leaf (built with `challenge_scripts`), on an honest step with an unused read and an earlier honest step without a write.

  ```
  cargo test --release --test audit_scr_004_write_micro_nibble --test audit_scr_006_read_value_unused_read -- --nocapture
  ```

## 7. Rollout notes

* Applied: [`patches/SCR-001-002-003.diff`](patches/SCR-001-002-003.diff) and [`patches/SCR-005.diff`](patches/SCR-005.diff) were applied as is in `BitVMX-CPU`; the SCR-004 fix (diff in its ticket) in `rust-bitvmx-client`. Commits: CPU `c2a3f28`, client `a3d0e61` (both on `claudeaudit`).
* Applied: SCR-006's preferred fix (every read challenge leaf gated on `prover_mem_witness`, see its ticket) in CPU `6736dd3` and client `ce5ea91`.
* Applied: SCR-007 (see its ticket) in CPU `ba05476` and client `51be525`. Item 4 (`micro == 0` in the single-step leaves) changes the EXECUTE leaves; item 7 (selection-bit high nibble) changes the EXECUTE and challenge-step leaves. Item 2 makes the emulator stop on RV64 shift encodings.
* Protocol rule (SCR-007 item 3): a prover can only prove `halt(0)`; it must not commit any other result.

* Every applied fix changes the dispute taproot leaves. Ship them in the same coordinated version bump as EMU-011/012/013/014 and EMU-003. Existing dispute setups become incompatible.
* SCR-003 also changes the emulator trace of non-halt `ecall` steps: `read_1` becomes the a7 register read. Reads are not hashed, so hashes, checkpoints and n-ary searches don't change. Prover and verifier must still run the same emulator version.
* The SCR-001/002/003 fix keeps the mapping keys unchanged, so the client's leaf indexing does not move. The SCR-006 fix appends `prover_mem_witness` to the `input`, `initialized`, `uninitialized`, `future_read` and `read_value` leaf variables (client `challenge.rs`); leaf counts and indexing don't change.
* After the SCR-001/002/003/005 fixes: the fuzzer with `AUDIT_SCR_FUZZ=1500` (78,040 honest traces, 0 failures) and the full `emulator` suite pass. All 137 `bitcoin-script-riscv` unit tests pass (after restoring the `test_division` dividend that commit `9eae409` had turned from `100` into `00`). Re-run after the SCR-006 fix (which doesn't touch the EXECUTE leaves): 78,040 honest traces, 0 failures.
* After the SCR-006 fix: all CPU workspace tests pass (138 `bitcoin-script-riscv` unit tests), and the client's 12 read challenge end-to-end tests (`tests/independent.rs`: `challenge_{input,const_input_byte_order,initialized,uninitialized,future_read,read_value}_{prover,verifier}`, regtest) pass with the expected winner on-chain. The other end-to-end tests were not re-run.
* After the SCR-007 fix: all CPU workspace tests and the fuzzer (`AUDIT_SCR_FUZZ=1500`: 78,040 honest traces, 0 failures) pass, and the client end-to-end tests `challenge_prover_challenge_step{,2}_{prover,verifier}`, `challenge_read_value_prover` and `challenge_halt_prover` pass. The other end-to-end tests were not re-run.
