# SCR-006: The `read_value` leaf ignores the memory witness: an unused read "conflicts" with any step that doesn't write

* **Status:** Fixed (every read challenge leaf is gated on the prover's memory witness) in CPU `6736dd3` and client `ce5ea91` (`claudeaudit`). Confirmed before the fix with `execute_challenge`, the emulator's model of the leaf, on honest emulator traces.
* **Severity:** Critical. A malicious verifier wins against an honest prover in practically every program.
  * It only needs one disputed step with an unused read, such as `addi`, `jal`, `lui`, a branch or a store micro.
  * And one earlier step without a write (any branch, `j`, `ret` or `nop`).
* **Area:**
  * `bitcoin-script-riscv/src/riscv/challenges.rs:513-586` (`read_value_challenge`, before the fix).
  * Client `dispute/challenge.rs:129-145` (`READ_VALUE_CHALLENGE`): the leaf got no `prover_mem_witness`.
  * Emulator: unused reads are `TraceRead::default()` = `(address 0, value 0, last_step 0)`. Steps without a write have `TraceWrite::default()` = `(address 0, value 0)`.

## Bug

The verifier wins `read_value` if, for the selected read `(read_addr, read_value, read_step)` and the write of step `write_step` (proven by the prover's hashes):

```
(read_step == write_step && (write_addr != read_addr || write_value != read_value))
|| ((read_step == INIT || read_step < write_step) && write_addr == read_addr)
```

The intended case: the prover says it read address `A` as last written at `read_step`, but a later step `write_step` (before the conflict step) wrote `A` again.

The leaf never checks whether the selected read is a real read. For an **unused** read, the honest prover's committed values are `(0, 0, 0)`, while every step that doesn't write commits `write_addr = 0`. So for any no-write step `k` with `1 <= k <= conflict_step`:
* `read_step = 0 < k = write_step`;
* `write_addr = 0 == read_addr`;
* so the verifier wins.

The other read leaves have the same blind spot: `initialized`, `uninitialized`, `input`, `rom` and `future_read` are not gated on the witness either. Today they can't be triggered with address 0 (no section, chunk or input covers address 0, and `last_step = 0` is never a future read). They would become exploitable if a program ever had a section at address 0.

## Attack (malicious verifier, honest prover)

1. The verifier disputes the prover's (correct) claim. In the conflict n-ary search it steers to a step `s+1` with an unused read. Almost every program has one: `addi` (read_2 unused), `lui`/`auipc`/`jal` (both unused), etc.
2. The prover reveals its honest trace. Its EXECUTE leaf succeeds.
3. The verifier posts `read_value_nary_search`, then steers the second n-ary search to any earlier step `k` that doesn't write (a branch, `j`, `ret`, `nop`). The prover has to give `h_{k-1}`, `h_k`.
4. The verifier posts `read_value` with:
   * `verifier_read_selector` set to the unused read;
   * `verifier_write_* =` the honest `trace_step` of `k`, i.e. `(0, 0, pc, 0)`. Its hash matches the prover's.
5. The leaf succeeds, and the verifier wins.

## Test

The attack: the conflict step is an honest `addi x1, x2, 5`, whose read_2 is unused. The write step is an honest `bne x0, x0` (not taken, no write). Both traces come from the emulator.

Before the fix, `scr006_demo_verifier_wins_read_value_on_unused_read` (`emulator/tests/audit_scr.rs`) showed that `execute_challenge(ReadValue { read_selector: 2, .. })` returned `true` on this honest data: the verifier won. It was deleted with the fix.

| Test | Where | Kind | Before the fix | After |
|---|---|---|---|---|
| `scr006_read_value_rejects_unused_read` | `emulator/tests/audit_scr.rs` | the attack above through `execute_challenge`, with the honest witness (no longer `#[ignore]`) | **fails** | passes |
| `scr006_read_value_witness_is_what_rejects` | same | control: the same data with a witness that marks read_2 as used wins | (new) | passes |
| `test_read_challenges_reject_unused_read` | `bitcoin-script-riscv` unit test in `challenges.rs` | `input`, `rom` (const input), `initialized`, `uninitialized`, `future_read` and `read_value`: each case wins with the read used and loses with the same read unused; the other read being unused doesn't matter | **fails** | passes |
| `scr006_read_value_leaf_rejects_unused_read` | client `tests/audit_scr_006_read_value_unused_read.rs` | the real `read_value` leaf from `challenge_scripts`, with real Schnorr and Winternitz signatures, on two honest `add-test.elf` steps (step 23 has an unused read_2, step 22 doesn't write) | **fails** | passes |
| `scr006_read_value_leaf_witness_is_what_rejects` | same | control: the same leaf and data with read_2 marked as used wins | (new) | passes |

"Before the fix" means with the gate turned off: the leaf takes the witness but ignores it, which is the old leaf plus one unused variable.

## Fix (the preferred fix from the ticket)

Every read challenge leaf takes the prover's memory witness as its **last** variable and only applies to a read the witness marks as used. The witness is Winternitz-signed in the trace and every EXECUTE leaf checks it as a full byte, so the verifier can't choose it.

CPU (`6736dd3`):
* `script_utils.rs`:
  * `read_is_used(stack, table, nibble, witness)`: pushes 1 if the read's access type is not `Unused` (`mem_witness = read_1 << 4 | read_2 << 2 | write`: read_1 is nibble 0 with the lower half nibble table, read_2 is nibble 1 with the upper half nibble table, the same layout as `addresses_sections_challenge`).
  * `verify_selected_read_used(stack, witness, read_selector)`: fails unless the read picked by the selector (1 = read_1, anything else = read_2, as in `get_selected_vars`) is used.
* `challenges.rs`:
  * `initialized`, `uninitialized`, `future_read` and `read_value` call `verify_selected_read_used` before `get_selected_vars`, then drop the witness.
  * `input` and `rom` (used by the client for constant input words) have no selector: `reads_used_to_altstack` computes both flags, and each read's condition is ANDed with its flag.
  * `execute_challenge` pushes `prover_mem_witness` for these challenges.
* `definitions/src/challenge.rs`: `InputData`, `InitializedData`, `UninitializedData`, `FutureRead` and `ReadValue` carry `prover_mem_witness: MemoryWitness`.
* `emulator/src/decision/challenge.rs`: fills `prover_mem_witness` from the trace, and only picks a future read on a used read (the value conflicts already were gated on used reads).

Client (`ce5ea91`): `("prover_mem_witness", 1)` appended to `INPUT_CHALLENGE`, `INITIALIZED_CHALLENGE`, `UNINITIALIZED_CHALLENGE`, `FUTURE_READ_CHALLENGE` and `READ_VALUE_CHALLENGE`, and to the `get_challenge_leaf` patterns. The verifier already has the prover's signature of `prover_mem_witness` from the execute transaction (`addresses_sections` uses it), so the challenge transactions need nothing else. The EMU-013 input leaf test signs the witness too.

Not done: the ticket also proposed an assert that the emulator never selects an unused read. It isn't there, because tests that force a challenge can select one; the leaf now rejects it on-chain.

Not chosen: the CPU-only alternative (commit unused reads as an address that is never written, e.g. `0xFFFF_FFFC`). It changes no leaf variables, but it needs care in `op_load_micro_3` and `addresses_sections_challenge`, and keeps the "unused values are don't-care" weakness.

Validation:
* all CPU workspace tests pass (`cargo test --release --workspace`), including the 138 `bitcoin-script-riscv` unit tests and the EMU audit tests (`audit_emu_002/003/006/012` construct these challenges and now pass the witness);
* client: the EMU-013, EMU-014, SCR-004 and SCR-006 leaf tests and the dispute unit tests pass;
* client end-to-end (`tests/independent.rs`, regtest): the 12 read challenge tests pass, each with the expected winner on-chain: `challenge_{input,const_input_byte_order,initialized,uninitialized,future_read,read_value}_{prover,verifier}`.

## Risks / notes

* The fix changes the read-challenge leaves (one more Winternitz variable). Roll it out with the other leaf changes.
* Keep the invariant in mind for future leaves: **a challenge leaf over a trace field must check that the field is meaningful for that step.** For reads, use the memory witness. For writes, the write witness. `addresses_sections` already gates its section checks on the witness, but not the alignment check (harmless today; see SCR-007).
