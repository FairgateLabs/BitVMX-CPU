# CPU–client integration review

Reviewed `BitVMX-CPU` at `061325f` and `rust-bitvmx-client` at `51be5259`. Paths below are relative to the named repository. All three findings are open; no fixes or regression tests are included.

## P1 — Replaying a search-start result changes the transaction selected

In the client's `src/program/protocols/dispute/execution.rs:285–304`, handling `ReadValueNArySearch` reads `second-nary-search-started`, sets it to `true`, then uses the *previous* value to select the transaction. The first attempt targets `CHALLENGE`. If processing stops after the flag is saved but before dispatch succeeds, the same result on retry targets `CHALLENGE_READ` with a leaf index computed for `CHALLENGE`.

**Recommendation:** Route the search-start result to `CHALLENGE` by its variant, independent of the persisted flag. Test that replay after a dispatch failure selects the same transaction and leaf.

## P2 — Constant input commitments and execution can use different lengths

The client's `src/program/protocols/dispute/input_handler.rs:112–134` commits only the declared number of constant words. It rejects a short buffer but ignores trailing bytes. `unify_inputs` (`:323–324`) instead appends the entire stored buffer. The CPU's `emulator/src/loader/program.rs:211–220` checks the resulting input against section capacity, not the length of each declared input. If the section has room, an oversized constant shifts subsequent inputs in emulator memory while their challenge leaves retain the declared addresses.

**Recommendation:** Enforce exact byte lengths before building commitments or assembling emulator input. Cover a constant followed by another input, with spare ELF section capacity: an exact-size constant should pass, and an oversized one should be rejected rather than shifting the next word.

## P2 — The CPU accepts search fanouts wider than the client's selection field

The CPU's `emulator/src/decision/nary_search.rs:55` accepts powers of two greater than one that fit in a `u8`. The client's `join_selection_bits` in `src/program/protocols/dispute/mod.rs:83–98` requires the high nibble of each selection byte to be zero. With fanout 32, valid full-round selections 16–31 cannot meet that requirement. The checked-in client examples use fanout 8.

**Recommendation:** Reject fanouts above 16 when validating a dispute program definition, unless the on-chain representation is widened. Cover both sides of the boundary: fanout 16 should allow selection 15; fanout 32 should fail at configuration time.

## Verification scope

These findings come from source inspection. The six CPU n-ary unit tests passed (`cargo test --offline --release -p emulator --lib decision::nary_search::tests`). The retry scenario and client regtest were not run during this review.
