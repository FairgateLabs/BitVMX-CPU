# EMU-014: The client's `rom` challenge leaves are dead code, and their leaf counter can shift every later challenge leaf

* **Status:** Fixed in the client: `rust-bitvmx-client` commit `a76c67c` (branch `claudeaudit`); `ChallengeType::RomData` removed from BitVMX-CPU as well. Confirmed by the test below, which fails before the fix on a program whose `.rodata` has a multiple of 4 words.
* **Severity:** Medium (latent).
  * No program in the repo triggers it today.
  * Once triggered, the honest verifier can't post the `initialized`, `uninitialized`, `future_read`, `read_value_nary_search` or `equivocation_resign` challenges, so a lying prover wins those cases.
* **Found while:** reviewing `rust-bitvmx-client/src/program/protocols/dispute/*` for checks that mitigate the emulator findings.
* **Area:**
  * `rust-bitvmx-client/src/program/protocols/dispute/challenge.rs:467-490` (`"rom"` leaves) and `:875-889` (`RomData` leaf offset);
  * the leaf-start bookkeeping at `:285-289`.

## Bug

```rust
"rom" => {
    if let Some(rodata) = program.find_section_by_name(".rodata") {
        let rodata_words = rodata.data.len() as u32;          // number of WORDS
        let base_addr = rodata.start;
        let step = 4;
        for i in (0..rodata_words).step_by(step) {            // pushes ceil(words / 4) leaves
            let address = base_addr + i;                      // i is used as a BYTE offset
            ...
            challenge_leaf_script.push(winternitz_check);
        }
        challenge_current_leaf += rodata_words / step as u32 + 1;   // counts floor(words / 4) + 1
    }
}
```

1. **The counter doesn't match the leaves pushed when `words % 4 == 0`.**
   * The loop pushes `ceil(w/4)` leaves but the counter adds `floor(w/4) + 1`. That is one too many whenever `w` is a multiple of 4.
   * `challenge_current_leaf` is only used to set `challenge_leaf_start_<name>` for the challenges that follow: `initialized`, `uninitialized`, `future_read`, `read_value_nary_search` and `equivocation_resign`. All of these then point **one leaf past** their real leaf.
   * `get_challenge_leaf` returns that index, and `get_tx_with_speedup_data(.., CHALLENGE, .., leaf)` spends `scripts[leaf]`. So the verifier signs and runs the **next** leaf's script:
     * `InitializedData` chunk `k` runs chunk `k+1`'s script; the last chunk runs the uninitialized leaf.
     * `UninitializedData` runs the `future_read` leaf, and `FutureRead` runs the `read_value_nary_search` leaf.
     * The `read_value_nary_search` start points at the first `equivocation_resign` leaf, so the second n-ary search can't start.
     * The last `equivocation_resign` index runs past the challenge leaves.
   * Every one of those challenge transactions fails, either as an invalid script or with `KeysNotFound`.
2. **Only the first quarter of `.rodata` gets a leaf**: the addresses are `base + 0, 4, 8, ...` while `i < words`. Same word/byte unit confusion as [EMU-011](EMU-011-get-chunks-base-addr-unit.md).
3. **The `RomData` leaf offset** in `get_challenge_leaf` is `address - base_addr` (bytes), but leaf `j` covers `base + 4j`.
4. **All of it is dead code**:
   * the emulator never produces `ChallengeType::RomData` (`grep RomData emulator/src` is empty);
   * `.rodata` reads are already covered by the `initialized` chunk leaves, because `get_initialized_chunks` takes every `initialized && !is_code` section, `.rodata` included.

## Reachability today

| Program (client `verifiers/` + CPU builds) | `.rodata` section | words | leaves pushed / counted | Effect |
|---|---|---|---|---|
| `add-test.elf` | `.rodata` | 5 | 2 / 2 | none |
| `hello-world.elf` | `.rodata` | 25 | 7 / 7 | none |
| `cardinal-verifier.elf`, `generic-verifier.elf`, `zkverifier-new-mul.elf` | renamed by `merge_sections` (`merge_.rodata_...`), so `find_section_by_name(".rodata")` is `None` | n/a | 0 / 0 | none (no rom leaves at all) |
| `test_input_count.elf` | none | n/a | 0 / 0 | none |

Any future program that keeps a section named exactly `.rodata` with a word count that is a multiple of 4 (about 1 in 4 layouts) triggers the shift. Nothing at setup time detects it.

## Fix (client `a76c67c`, `src/program/protocols/dispute/challenge.rs`)

1. The `"rom"` entry is removed from `CHALLENGES` (now 13 entries), together with its branch in `challenge_scripts`: the emulator never chooses it, and `initialized` already covers `.rodata`. `ChallengeType::RomData` is deleted (BitVMX-CPU `definitions`, its `execute_challenge` arm in `bitcoin-script-riscv`, and the client's `get_challenge_leaf` arm), along with the client's unused `ROM_CHALLENGE` and `RomDataNotFound`. `rom_challenge` (the script) stays: the Const input leaves use it.
2. Every `challenge_leaf_start_<name>` is now `challenge_leaf_script.len()` when the challenge starts, in both the `ConflictStep` and the `ReadValueChallenge` loops. The separate `challenge_current_leaf` counter is gone, so a leaf start can't drift from the leaves actually pushed.

```diff
-                    VariableTypes::Number(challenge_current_leaf),
+                    VariableTypes::Number(challenge_leaf_script.len() as u32),
```

Fewer leaves (no `rom`), so the dispute taproot changes. Ship with the other leaf-changing fixes (EMU-011, EMU-012, EMU-013).

## Tests

File: `rust-bitvmx-client/tests/audit_emu_014_challenge_leaf_starts.rs`. It runs the real `challenge_scripts` (on `TestProgramContextEnv`, no bitcoind) with Winternitz keys for every variable, for both n-ary search types, and checks:
* the leaf starts are consecutive and cover every leaf, with each challenge's leaf count taken from the program (input words, code chunks, initialized chunks, n-ary hashes);
* every leaf in a challenge's range signs exactly that challenge's variables.

No program in the repo has a `.rodata` with a multiple of 4 words, so the test builds a copy of `add-test.elf` with its `.rodata` section header grown from 5 to 8 words (the program only has to load, it never runs).

| Test | Before the fix | After |
|---|---|---|
| `emu014_leaf_starts_match_leaves_add_test` (5 `.rodata` words: old counter happens to be right) | passes | passes |
| `emu014_leaf_starts_match_leaves_rodata_multiple_of_4_words` (8 words) | **fails**: `initialized` starts at leaf 14, its first leaf is 13 (2 `rom` leaves pushed, 3 counted) | passes |
| `emu014_no_rom_challenge` (no `rom` in `CHALLENGES`) | **fails** | passes |

```
cargo test --release --test audit_emu_014_challenge_leaf_starts -- --nocapture
```
