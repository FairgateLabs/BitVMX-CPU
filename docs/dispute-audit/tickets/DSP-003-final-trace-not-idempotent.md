# DSP-003: `prover_final_trace` cannot run twice

* **Status:** Open. Patch: [`DSP-003.diff`](../patches/DSP-003.diff).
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

## Fix

Save only to the output log. The step that needed the early save, `prover_get_hashes_and_step`,
is split so that it can work on the log in memory (`hashes_and_step`).

## Tests

`emulator/tests/audit_dsp_003.rs` (in the patch): `dsp003_prover_final_trace_can_run_again` checks
that the input log is unchanged and that a second run gives the same result. It fails without the
fix.
