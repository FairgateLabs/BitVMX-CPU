# DSP-001: A bogus resigned step hash at step 0 makes the verifier panic

* **Status:** Fixed in CPU `aed7973` (`claudeaudit`), as in the patch [`DSP-001.diff`](../patches/DSP-001.diff).
* **Severity:** Critical. A lying prover wins the dispute by timeout.
* **Area:** `emulator/src/decision/challenge.rs`
  * `verifier_choose_challenge` (`:483`)
  * `verifier_choose_challenge_for_read_challenge` (`:874`)

## Bug

With its final trace the prover signs again the hash of the agreed step (`prover_step_hash_tk`, and
`prover_step_hash_tk2` in the read-value search). The verifier compares it with the hash revealed
in the n-ary rounds, and on a mismatch builds an `equivocation_resign` challenge:

```rust
let (round, index) = *mapping.get(&step).unwrap();
```

Step 0 is never revealed in a round (its hash is the fixed initial hash), so it is not in
`mapping`. `get_hashes` handles step 0 by returning the initial hash, but the code above does not,
and panics.

Nothing on chain binds the resigned value at step 0:
* the EXECUTE leaves drop `prover_step_hash_tk` without checking it;
* `trace_hash_zero` hardcodes the initial hash.

So the prover can sign any value, and still post its EXECUTE transaction.

## Attack

First search:
1. The prover commits a wrong hash for step 1. The search ends at step 0.
2. It signs garbage as `prover_step_hash_tk`.
3. The verifier job panics. The client moves it to `RetryPending` and runs the same job again, which
   panics again.
4. The verifier never sends CHALLENGE, and the prover wins by timeout.

Without step 2 the verifier wins with `trace_hash_zero`.

Read-value search (same flaw):
1. The prover claims a never written location was written at step 1, with a wrong value. The second
   search ends at step 0.
2. It signs garbage as `prover_step_hash_tk2` and the verifier panics.

Without step 2 the verifier wins with `read_value`.

## Fix

* Never build a resign challenge for step 0.
* In the read-value search that is not enough: the `read_value` leaf receives the signed value, so
  it would fail on chain. When the resigned step 0 hash differs from the initial hash, the verifier
  uses `correct_hash`: the leaf requires the signed hash to differ from the verifier's (initial)
  hash, and the verifier's trace of step 1 to hash with it to the prover's next hash.

No leaf changes.

## Tests

`emulator/tests/audit_dsp_001.rs` (committed with the fix):

| Test | Without the fix | With it |
|---|---|---|
| `dsp001_bogus_step_hash_at_step_zero` | panics | verifier wins (`TraceHashZero`) |
| `dsp001_bogus_step_hash_in_read_search_at_step_zero` | panics | verifier wins (`CorrectHash`) |
| `dsp001_control_*` (2) | pass | pass |

The verdicts come from `execute_challenge`, the emulator's model of the leaves. Checked on
`aed7973`: the two bug tests panic at `challenge.rs:483` / `:874` without the fix and pass with it;
`cargo test --release -p emulator` passes. No client or end-to-end test was run.
