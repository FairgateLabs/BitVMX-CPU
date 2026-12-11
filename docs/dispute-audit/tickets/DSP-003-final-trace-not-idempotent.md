# DSP-003: `prover_final_trace` cannot run twice

* **Status:** Fixed in CPU `421d121` (`claudeaudit`), as in the patch [`DSP-003.diff`](../patches/DSP-003.diff).
  The dispatcher window below (a stop between the copy and `complete_job`) is still open and needs a
  closer analysis.
* **Severity:** Medium. An honest prover loses by timeout. The counterparty cannot trigger it
  directly.
* **Area:** `emulator/src/decision/challenge.rs`, `prover_final_trace` (`:288-290`)

## Bug

The dispatcher gives every job a fresh output directory, and copies it over the input directory
only when the job succeeds. `prover_final_trace` breaks this: it pushes a verifier decision and
saves it to the **input** log, before computing the trace.

```rust
nary_log.base_step = final_step;
nary_log.verifier_decisions.push(final_bits - 1);
challenge_log.save(input_checkpoint_path)?;
```

If the job then fails and is retried, or the dispatcher restarts while it runs (computing the trace
can take long), the second run pushes the decision again and panics on the length assert in
`NArySearchDefinition::step_mapping`. The prover never posts EXECUTE.

## How the job dispatcher runs the job

Read in `rust-bitvmx-job-dispatcher` `d5bc0e3` (local mode) and `rust-bitvmx-client` `51be5259`.

1. **Dispatch.** The client sends `ProverFinalTrace(pdf, execution_path, decision + 1,
   execution.json, fail_config)` (`client src/program/protocols/dispute/tx_news.rs:765`). The
   job's base directory is the dispute's `execution_path`, which holds `challenge_log.json`.
2. **Accept.** `create_new_jobs` (`dispatcher/src/lib.rs:140`) skips a `job_id` it already stores.
   Otherwise it stores the job (one transaction) and spawns it.
3. **Spawn.** `spawn_local_job` (`lib.rs:371`) calls `command()`, which calls `create_output_path`
   (`jobtypes/src/emulator_messages.rs:445`). That creates `{base}/output_{uuid}`, with a new uuid
   on every spawn, then runs:
   `emulator prover-final-trace --checkpoint-input-prover-path {base}
   --checkpoint-output-prover-path {base}/output_{uuid} --command-file execution.json`.
4. **Finish** (`process_running_jobs`, `lib.rs:193`). Exit 0 with a result of the expected type
   calls `commit_checkpoint` (`emulator_messages.rs:479`). It copies each plain file of the output
   directory over the one in `{base}`, one `fs::copy` at a time, then deletes the output directory.
   Only then does `complete_job` (`lib.rs:277`) run: one transaction that stores the result and
   deletes the job record. A non-zero exit or a bad result copies nothing, leaves the output
   directory behind, and returns an error result.
5. **Restart.** `restore_jobs` (`lib.rs:121`) spawns every job still stored when the dispatcher
   starts. Each gets a new output directory and the same input.
6. **Retry.** The client moves a job with an error result or a timeout to `RetryPending`, and
   `redispatch_due` sends the same message again. The dispatcher accepts it because `complete_job`
   removed the record.

AWS mode is not used for emulator jobs: `EmulatorJobType` has no `prepare_remote_input`, and the AWS
path never calls `commit_checkpoint`.

The contract is therefore that a job reads `{base}`, writes only its output directory, and that
`{base}` changes only at commit. Then running a job again on the same input is safe, and steps 5
and 6 rely on that. `prover_final_trace` is the only dispute job that breaks the contract
(`challenge.rs:290`, the one save to an input path).

### When a job runs again

| When | Input the rerun sees | Before the fix | With it |
|---|---|---|---|
| Job exits non-zero (an error in `get_trace_step`, killed, out of memory) and the client retries | `{base}`, already changed by the first run | panics in `step_mapping` | same result as the first run |
| Dispatcher stops while the job runs, and `restore_jobs` reruns it | the same | panics | same result |
| Dispatcher stops after `commit_checkpoint` and before `complete_job` | the committed log, which already has the decision | panics | **still panics** |
| Dispatcher stops during the copy loop | possibly a truncated `challenge_log.json` | not tested | not tested |

The third row was checked with the patch applied: `prover_final_trace` run again on its committed
output panics at `nary_search.rs:144`. A round job behaves the same way. `prover_get_hashes_for_round`
run again on committed state succeeds, but appends a second entry to `hash_rounds` and
`verifier_decisions`, and the next `prover_final_trace` panics at `:144`.

This window belongs to the dispatcher, and the emulator cannot close it alone. One fix in the
dispatcher: give each job a fixed output path (`output_{job_id}`) and write a `.committed` marker
into it before copying. On restore, a job with the marker repeats the copy and `complete_job`
instead of running again. The README lists this under "Noted, not covered by a patch".

## Fix

Save only to the output log. The step that needed the early save, `prover_get_hashes_and_step`,
is split so that it can work on the log in memory (`hashes_and_step`).

## Tests

`emulator/tests/audit_dsp_003.rs` (committed with the fix): `dsp003_prover_final_trace_can_run_again`
checks that the input log is unchanged and that a second run gives the same result. It fails without
the fix. Checked on `421d121`: it passes, and `cargo test --release -p emulator` passes. The test
does not cover the dispatcher window.
