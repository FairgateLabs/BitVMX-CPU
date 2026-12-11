# Dispute audit: verifier robustness and emulator/script agreement

Third audit set, after the [emulator audit](../emulator-audit/README.md) (EMU-001..014) and the
[script audit](../script-audit/README.md) (SCR-001..007). Read the emulator audit first for the
protocol (steps, hashes, n-ary search).

Done on 2026-12-10 against `claudeaudit`: CPU `ecea72d`, client `51be5259`.

Follow-up: [CPU–client integration review](client-integration.md) records three open findings on retry routing, input lengths, and n-ary fanout.

## State of the earlier audits

* `cargo test --release --workspace` passes in `BitVMX-CPU`.
* The client audit tests pass with the updated workspace modules: `audit_emu_013_*`,
  `audit_emu_014_*`, `audit_scr_004_*`, `audit_scr_006_*` (13 tests) and `--lib dispute` (15 tests).
* The client end-to-end tests (regtest) were not run.

## Tickets

| Ticket | Summary | Who loses | Severity | Patch |
|---|---|---|---|---|
| [DSP-001](tickets/DSP-001-step-zero-resigned-hash.md) | A bogus resigned step hash at step 0 makes the verifier panic, in both n-ary searches. | Honest verifier | Critical | **Fixed** `aed7973` ([DSP-001.diff](patches/DSP-001.diff)) |
| [DSP-002](tickets/DSP-002-faulting-step-empty-trace.md) | The verifier has an empty trace for a faulting step, picks the wrong challenge, and a prover claiming success wins. | Honest verifier | Critical | **Fixed** `ab8a18a` ([DSP-002.diff](patches/DSP-002.diff)) |
| [DSP-003](tickets/DSP-003-final-trace-not-idempotent.md) | `prover_final_trace` writes the committed log early, so a rerun of the job panics. | Honest prover | Medium | **Fixed** `421d121` ([DSP-003.diff](patches/DSP-003.diff)) |
| [DSP-004](tickets/DSP-004-nop-leaf-accepts-faulting-encodings.md) | The `nop` leaf proves `fence.i` and RV64 shifts to `x0`, which the emulator faults on. | Honest verifier | Low | **Fixed** `44c0d81` ([DSP-004.diff](patches/DSP-004.diff)) |

DSP-001 (`aed7973`), DSP-002 (`ab8a18a`), DSP-003 (`421d121`) and DSP-004 (`44c0d81`, plus the load-time check `efbfacf`) are applied. Suggested order: 001, 002, 003, 004.

## Applying the patches

From `BitVMX-CPU/`:

```
git apply docs/dispute-audit/patches/DSP-001.diff
cargo test --release -p emulator --test audit_dsp_001
```

* Each patch contains its fix and its regression test, and applies alone on `ecea72d`. All four also
  apply together.
* Tests: `emulator/tests/audit_dsp_00{1,2,3}.rs`; DSP-004 adds a unit test in
  `bitcoin-script-riscv/src/riscv/instructions.rs`.
* Each test was run with and without its fix: the bug tests fail without it and pass with it.
* With all four applied, `AUDIT_SCR_FUZZ=1500 cargo test --release --workspace` has no failures.
* No patch changes the client or an API it uses. The client tests were not run against the patched
  CPU.

## Rollout

* DSP-004 changes the `nop` EXECUTE leaf, so it changes the dispute
  taproot tree. Ship it with the other leaf changes.
* DSP-002 changes the emulator's trace of a faulting step only. Step hashes do not change.
* DSP-001 and DSP-003 change off-chain decisions only.

## Noted, not covered by a patch

Found by reading the code only.

* **A panicking emulator job is retried until the timeout.** The client moves it to `RetryPending`
  and redispatches the same job, so any deterministic panic on counterparty data loses the dispute
  (this is what makes DSP-001 fatal). The dispatcher process survives.
* **Other jobs also append to the committed log.** The dispatcher copies a job's output over the
  input directory, then records the job as complete. If it stops between the two, the rerun appends
  a second entry to the n-ary logs. Checked with DSP-003 applied: `prover_final_trace` and
  `prover_get_hashes_for_round` run again on committed state both end in the `step_mapping` panic.
  See [DSP-003](tickets/DSP-003-final-trace-not-idempotent.md#how-the-job-dispatcher-runs-the-job).

## Not reviewed in depth

Checkpoint handling and slow paths in the emulator.
