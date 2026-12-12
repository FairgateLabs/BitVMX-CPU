# CPU–client integration review

Reviewed `BitVMX-CPU` at `061325f` and `rust-bitvmx-client` at `51be5259`. Paths below are relative to the named repository. P3 is fixed in CPU `3ba3e4b`. P2 is out of scope by decision. P1 is open, but the review below finds it not reachable as written.

## P1 — Replaying a search-start result changes the transaction selected

In the client's `src/program/protocols/dispute/execution.rs:285–304`, handling `ReadValueNArySearch` reads `second-nary-search-started`, sets it to `true`, then uses the *previous* value to select the transaction. The first attempt targets `CHALLENGE`. If processing stops after the flag is saved but before dispatch succeeds, the same result on retry targets `CHALLENGE_READ` with a leaf index computed for `CHALLENGE`.

**Recommendation:** Route the search-start result to `CHALLENGE` by its variant, independent of the persisted flag. Test that replay after a dispatch failure selects the same transaction and leaf.

**Review:** Not reachable as written. `process_inputs` (`src/bitvmx/steps.rs:90`) handles each inbox message inside `run_state_transaction`, which rolls back on error (`:246`). Globals live in that same store (`src/bitvmx.rs:247`), so a failed dispatch also rolls back the flag. The job is then redispatched, and its new result still selects `CHALLENGE`. A result that arrives again after a successful commit is dropped as `Duplicate` by `rejection()` (`src/bitvmx/job_handler.rs:38`). This holds only if `drp.dispatch` writes nothing outside the store, which was not checked. Keep the recommendation as hardening.

## P2 — Constant input commitments and execution can use different lengths

The client's `src/program/protocols/dispute/input_handler.rs:112–134` commits only the declared number of constant words. It rejects a short buffer but ignores trailing bytes. `unify_inputs` (`:323–324`) instead appends the entire stored buffer. The CPU's `emulator/src/loader/program.rs:211–220` checks the resulting input against section capacity, not the length of each declared input. If the section has room, an oversized constant shifts subsequent inputs in emulator memory while their challenge leaves retain the declared addresses.

**Recommendation:** Enforce exact byte lengths before building commitments or assembling emulator input. Cover a constant followed by another input, with spare ELF section capacity: an exact-size constant should pass, and an oversized one should be rejected rather than shifting the next word.

**Status: Won't fix (out of scope).** The finding is confirmed in code. The const value comes from the party's own configuration, and a wrong configuration is treated like a wrong ELF on the machine: it is not supposed to happen, and the protocol does not handle it. The other party cannot trigger it.

## P2 — The CPU accepts search fanouts wider than the client's selection field

The CPU's `emulator/src/decision/nary_search.rs:55` accepts powers of two greater than one that fit in a `u8`. The client's `join_selection_bits` in `src/program/protocols/dispute/mod.rs:83–98` requires the high nibble of each selection byte to be zero. With fanout 32, valid full-round selections 16–31 cannot meet that requirement. The checked-in client examples use fanout 8.

**Recommendation:** Reject fanouts above 16 when validating a dispute program definition, unless the on-chain representation is widened. Cover both sides of the boundary: fanout 16 should allow selection 15; fanout 32 should fail at configuration time.

**Status: Fixed in CPU `3ba3e4b`.**
* `ProgramDefinition::from_config` now calls `validate()`, which returns `BadConfig` unless `nary_search` is a power of two in `2..=16` (`MAX_NARY_SEARCH`). Every user loads the definition through `from_config`, including all emulator commands and the client: `get_program_definition` in `src/program/protocols/dispute/mod.rs:1457`, first called in setup by `generate_keys` (`:278`). So a bad fanout fails before any key or transaction is created.
* `NArySearchDefinition::new` asserts the same bound, for a definition built as a struct literal.
* Test: `emulator/tests/audit_int_p3.rs`. Fanouts 2–16 load; 0, 1, 3, 12, 32, 64 and 128 are rejected at load. It fails without the fix. Every checked-in definition uses 8.

## Verification scope

These findings come from source inspection. The six CPU n-ary unit tests passed (`cargo test --offline --release -p emulator --lib decision::nary_search::tests`). The retry scenario and client regtest were not run during this review. For the P3 fix, the full emulator suite passes.
