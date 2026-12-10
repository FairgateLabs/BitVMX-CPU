# EMU-013: The on-chain `input` challenge leaves compare input words in the wrong byte order

* **Status:** Fixed in the client: `rust-bitvmx-client` commit `433ba79` (branch `claudeaudit`). Before the fix, the leaf tests and the end-to-end tests below failed (the wrong participant won).
* **Severity:** Critical.
  * An honest prover loses whenever the program reads a non-palindromic input word. Real inputs (hashes, txids, proofs) are almost never palindromic.
  * A lying prover can't be refuted when its lie is the byte-swapped input word.
* **Found while:** reviewing `rust-bitvmx-client/src/program/protocols/dispute/*` for checks that mitigate the emulator findings. This resolves the open question in [EMU-007](EMU-007-load-input-oob.md) ("Endianness").
* **Area:**
  * `rust-bitvmx-client/src/program/protocols/dispute/challenge.rs:333-463`: the `"input"` leaves (prover, verifier and prover_prev words go through `input_challenge`, Const words through `rom_challenge`).
  * `bitcoin-script-riscv/src/riscv/challenges.rs:31-68` (`input_challenge`).
  * `emulator/src/loader/program.rs:203-226` (`load_input`) and `:698` (`vec_u8_to_vec_u32`).

## Bug

The same 4 input bytes `b = [b0, b1, b2, b3]` reach the input leaf in two different byte orders:

| Where | What is compared | Value for `b = 01 02 03 04` |
|---|---|---|
| Emulator: `load_input(.., little_endian = false)` then `read_mem` (every protocol path, `program_definition.rs:109`, `challenge.rs:456`) | the honest read value is `u32::from_le_bytes(b)` (RISC-V memory is little-endian: byte `i` of the input sits at `start + i`) | `0x04030201` |
| Client: the read value is Winternitz-signed as `value.to_be_bytes()` (`set_input_u32`, `execution.rs:196-201`) | nibbles of `04 03 02 01` | |
| Client: a prover, verifier or prover_prev input word is signed as the **raw input bytes** (`split_input`, `input_handler.rs:196-206`) | nibbles of `01 02 03 04` | |
| Client: a Const input word is compiled into the leaf as `u32::from_be_bytes(b)` (`challenge.rs:447-450`) | `0x01020304` | |

`input_challenge` / `rom_challenge` compare the read value nibble by nibble with the committed input. For an honest read, they compare `04 03 02 01` with `01 02 03 04`, see a difference, and **the verifier wins**.

The emulator never sees this. Its own model of the challenge (`execute_challenge`, `challenges.rs:837-853`) pushes `input_for_address = read_mem(..)` as a number, which is already the little-endian value. So every emulator and script test passes. The client tests use the palindromic input `11111111`, where the two byte orders agree.

## Attack

**Malicious verifier, honest prover:**
1. The verifier steers the conflict n-ary search to the first step that loads a non-palindromic input word. The prover has to publish that trace, with the read at `last_step = LAST_STEP_INIT`.
2. The verifier posts the `input` leaf for that address (`ForceChallenge::InputData` or a hand-built challenge).
3. The leaf script succeeds, the verifier wins and takes the funds.

This works for any DRP whose program reads its input.

**Lying prover, honest verifier:** the prover commits `read = from_be_bytes(b)` (the byte-swapped word) instead of the real value. The honest verifier's emulator detects the conflict and picks `InputData`, but the leaf script rejects it, so the lie stands.

## Fix (client only, applied in `433ba79`)

What can and can't change:
* The signed input bytes must stay raw: they are also the program input (`unify_inputs`), and for `prover_prev` they come from another protocol.
* The emulator's byte order is the correct RISC-V semantics. Changing it would change every program's result.

So the leaf converts the committed word to the little-endian read order before comparing it. In `src/program/protocols/dispute/challenge.rs` the input leaves are now built by two functions, used by `challenge_scripts` and by the tests:
* `input_word_leaf` (prover, verifier and prover_prev input words): reverse script, then `swap_input_word_script` (a 4-byte swap of `prover_program_input_j`, keeping the layout `input_challenge` expects), then `input_challenge`.
* `const_input_word_leaf` (Const input words): the word compiled into `rom_challenge` is `u32::from_le_bytes(word)` instead of `from_be_bytes`.

The leaf order and count don't change. No emulator change is needed: `InputData.input_for_address` is already the little-endian value, so the emulator's own model of the challenge stays correct.

**Alternative (not taken):** do the swap inside `bitcoin-script-riscv::input_challenge`. That also requires `execute_challenge` to push `input_for_address.swap_bytes()` (the "TODO: this should make input_wots[address]" at `challenges.rs:843`) and updating the script's input tests and fuzzers. It is more churn, for the same on-chain result.

## Tests

Both use `verifiers/add-test.elf`, which reads three words `a`, `b`, `c` from `.input` and halts with 0 when `a + b == c`. The input `ff000000 01000000 00010000` (`0xff + 1 == 0x100`) is only accepted when the words are read little-endian (the byte-swapped reading halts with 1), and none of its words is a palindrome. The old client tests used `11111111`, where both byte orders agree.

**Leaf tests,** `rust-bitvmx-client/tests/audit_emu_013_input_byte_order.rs`. They run the emulator on that input, take every initial read of an input word from the real trace (steps 16, 18 and 21), and run the real leaves with real Schnorr and Winternitz signatures.

| Test | Checks | Before the fix | After |
|---|---|---|---|
| `emu013_add_test_reads_input_words_little_endian` | the program accepts the input only read little-endian, and reads each word as `from_le_bytes` | passes | passes |
| `emu013_input_leaves_match_emulator_byte_order` | `input_word_leaf` for each read: honest read → verifier loses; byte-swapped lie and 1-bit lie → verifier wins | **fails** | passes |
| `emu013_const_input_leaves_match_emulator_byte_order` | same for `const_input_word_leaf` | **fails** | passes |

```
cargo test --release --test audit_emu_013_input_byte_order -- --nocapture
```

**End-to-end tests,** `rust-bitvmx-client/tests/independent.rs` (`#[ignore]`, regtest bitcoind in Docker, about 2 minutes each). The fail config replaces the step 16 read of input word 0 (`0xaa000000`, really `0x000000ff`) with its byte-swapped value `0xff000000`.

| Test | Program | Who lies | Expected winner | Before the fix |
|---|---|---|---|---|
| `challenge_input_byte_order_prover` | `add-test.yaml` (prover input) | the prover commits the swapped read; the verifier picks `InputData` | verifier | prover (`CHALLENGE_TO`: the leaf rejects the correct challenge) |
| `challenge_input_byte_order_verifier` | `add-test.yaml` | the prover is honest; the verifier forces `InputData` | prover (the node rejects the challenge tx, `CHALLENGE_TO`) | verifier |
| `challenge_const_input_byte_order_prover` | `add-test-with-const-pre.yaml` (words 0-1 const) | as above, on a Const word | verifier | prover |
| `challenge_const_input_byte_order_verifier` | `add-test-with-const-pre.yaml` | as above, on a Const word | prover | verifier |

```
cargo test --release --test independent -- --ignored --test-threads=1 byte_order
```

## Risks / rollout

* The input leaf scripts change, so the dispute taproot changes. Existing setups are incompatible, and both parties must upgrade together. Can ship together with EMU-011 and EMU-012.
* The client end-to-end tests with a non-palindromic input are in place (see Tests).
* Other protocols (cardinal, union) that pass DRP inputs need no change: the fix is inside the DRP leaves.
