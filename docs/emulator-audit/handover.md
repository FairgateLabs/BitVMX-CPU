# Emulator / DRP audit: handover

State as of 2026-12-10. Every EMU ticket (EMU-001 to EMU-014) is fixed or closed on the `claudeaudit` branches of `BitVMX-CPU` and `rust-bitvmx-client`. Of the script-audit findings (`docs/script-audit/`), SCR-001, 002, 003 and 005 are fixed in `BitVMX-CPU` (`c2a3f28`), SCR-004 in the client (`a3d0e61`), SCR-006 in both (CPU `6736dd3`, client `ce5ea91`) and SCR-007 in both (CPU `ba05476`, client `51be525`).

History: until 2026-10-05 the fixes only existed as diffs in the tickets and in [`patches/`](patches/). They have since been applied as the commits listed below, some with a different design from the patch (EMU-003). The diffs in `patches/` and the status column of README section 8 are therefore out of date.

## Where things are

| What | Location |
|---|---|
| Architecture / protocol reference + ticket index | `BitVMX-CPU/docs/emulator-audit/README.md` |
| Which client (`rust-bitvmx-client` `dispute/*`) checks mitigate which ticket | `BitVMX-CPU/docs/emulator-audit/client-mitigations.md` |
| Tickets (bug, evidence, tests, fix) | `BitVMX-CPU/docs/emulator-audit/tickets/EMU-001..014*.md` |
| Original proposed patches (superseded by the commits) | `BitVMX-CPU/docs/emulator-audit/patches/*.diff` |
| Emulator-side tests | `BitVMX-CPU/emulator/tests/audit_emu_0NN.rs` (EMU-010's tests are in `audit_emu_005.rs`) |
| Client-side tests | `rust-bitvmx-client/tests/audit_emu_013_input_byte_order.rs`, `audit_emu_014_challenge_leaf_starts.rs`, and the EMU-003 / EMU-013 end-to-end tests in `tests/independent.rs` |
| Branch | `claudeaudit` in both repos. Nothing is pushed: CPU is ahead of `origin/claudeaudit`, the client branch has no upstream. |

## Status

| Ticket | Severity | Status | Commits |
|---|---|---|---|
| EMU-001 checkpoint-step trace is empty | High | Fixed | CPU `fed1b97`, test `52f30ce` |
| EMU-002 registers counted as zero memory | Critical | Fixed by EMU-012 | CPU `b8e89a2` |
| EMU-003 read `last_step = 0` | High | Fixed, with a different design from `patches/EMU-003*.diff`: unused reads carry `LAST_STEP_INIT`, and the client's EXECUTE leaves reject a read `last_step` of 0, so such a trace can't be published | CPU `d01db99`, `1466601`, `c9a8627`; client `a78512e` (adds e2e `challenge_read_last_step_zero_prover`) |
| EMU-004 `last_step == max_steps` with power-of-two `max_steps` | Medium | Fixed (`nary_def(max_steps + 1)`, claim range check) | CPU `cdfd345` |
| EMU-005 padding after halt | Low | Benign; the related bug is EMU-010 | CPU `acab85d` (test header) |
| EMU-006 exact-fill input section panic, PROGBITS input | Medium | Fixed | CPU `b8e89a2` |
| EMU-007 oversized input | Low | Fixed (`InputTooLarge`) | CPU `085bb26` |
| EMU-008 no early exit in step queries | Medium (liveness) | Fixed | CPU `17ff1a6` |
| EMU-009 minor | Low | Item 1: `generate_rom_commitment` removed. Items 2-5 fixed. Item 6 refuted. | CPU `d7efa3d`, `41d370e` |
| EMU-010 read search pulled to the conflict step | High | Fixed | CPU `21ce10e`, `acab85d` |
| EMU-011 `get_chunks` `base_addr` in words | Critical | Fixed | CPU `b8e89a2` |
| EMU-012 registers as initialized data | Critical | Fixed | CPU `b8e89a2` |
| EMU-013 client input leaves, wrong byte order | Critical | Fixed in the client | client `433ba79`; CPU docs `1236b0b` |
| EMU-014 client `rom` leaves, leaf counter shift | Medium (latent) | Fixed: `rom` leaves and `ChallengeType::RomData` removed, leaf starts from `challenge_leaf_script.len()` | client `a76c67c`; CPU `28befa8` |

## Test conventions

* `#[ignore = "EMU-0NN: fails until fixed"]`: asserts the correct behaviour; un-ignored once the fix landed. `#[ignore]` with another reason (e.g. "slow") is kept on purpose.
* `demo_*` / `emu0NN_demo_*`: demonstrates the bug. Deleted or flipped when the fix landed.
* Commands:
  * CPU: `cargo test --release -p emulator --test audit_emu_0NN -- --nocapture` (from `BitVMX-CPU/`).
  * Client leaf tests: `cargo test --release --test audit_emu_013_input_byte_order --test audit_emu_014_challenge_leaf_starts` (from `rust-bitvmx-client/`; builds against the local workspace through the path overrides in the workspace `.cargo/config.toml`).
  * Client end-to-end tests (regtest bitcoind in Docker, ~2 min each, run one at a time): `cargo test --release --test independent -- --ignored --test-threads=1 byte_order`. They need `BitVMX-CPU/target/release/emulator(.exe)` built from the current tree.
* Some emulator tests write checkpoints under `%TEMP%/bitvmx-audit-emu-0NN/`.

## Rollout notes

* EMU-003, EMU-004 (power-of-two `max_steps`), EMU-006, EMU-011/012, EMU-013 and EMU-014 change the dispute taproot leaves or the committed program data.
  * They must ship together in one coordinated CPU + client release.
  * Existing dispute setups are incompatible after the change.
* EMU-003 needs both sides: the CPU change (`LAST_STEP_INIT` for unused reads) and the client change (EXECUTE leaves reject 0). With only the client change, honest EXECUTE leaves fail.
* `ChallengeType::RomData` is gone from `bitvmx-cpu-definitions`. Anything outside this workspace that deserializes `ChallengeType` no longer accepts it (nothing in the workspace produced it).

## Open items

* Ticket status lines of EMU-001 to EMU-012, README section 8's status column and section 9 (patches) still describe the pre-fix state.
* EMU-011: the external report counts about 950 code chunks for `zkverifier-new-mul.elf`, but we count 1773. Check which ELF build the report used.
* EMU-001's consequence in the client (no EXECUTE tx, because opcode 0 doesn't decode) was found by reading the code, not by running it.
* EMU-014 has no end-to-end test. The closest one would force an `initialized` challenge on a program whose `.rodata` has a multiple of 4 words (`audit_emu_014_challenge_leaf_starts.rs` builds such a copy of `add-test.elf`).
* Script audit: see `docs/script-audit/README.md`. SCR-001 to SCR-007 are fixed (CPU `c2a3f28`, `6736dd3`, `ba05476`; client `a3d0e61`, `ce5ea91`, `51be525`). SCR-007 items 3, 5 and 6 are documented, not changed in code.
