# Changelog

## Unreleased

Changes on the `claudeaudit` branch since `dev` (v0.8.11).

This release fixes bugs that let a dishonest prover or verifier win a dispute, and bugs that could make an honest party lose one. Each ID links to the audit that describes the problem, the fix and its tests.

### Upgrade notes

* **Existing dispute setups are not compatible.** Several fixes change the EXECUTE and challenge leaves, and so the dispute taproot tree. Drain the open setups and create them again.
* **Upgrade the CPU and `rust-bitvmx-client` together.** Some fixes have a part in each repository (see [Client changes](#client-changes)).
* **Prover and verifier must run the same emulator version.**
* Some programs and configurations that used to load are now rejected. See [Load-time checks](#load-time-checks).

### Security fixes

#### EXECUTE leaves

See the [script audit](docs/script-audit/README.md) (SCR) and the [dispute audit](docs/dispute-audit/README.md) (DSP).

* **SCR-001:** the `nop` leaf and the non-halt branch of the `ecall` leaf did not check the opcode, so a prover could prove any instruction as a no-op. (`c2a3f28`)
* **SCR-002:** the ALU, `lui`/`auipc` and load leaves accepted `rd = x0`, so a prover could prove a write to `x0`. (`c2a3f28`)
* **SCR-003:** a prover could skip a halting `ecall`, because the leaf did not check that the value it read came from `a7`. (`c2a3f28`)
* **SCR-005:** `div`, `divu`, `rem` and `remu` accepted a wrapped quotient, such as `divu(0, 3) = 0x55555555`. (`c2a3f28`)
* **SCR-007:** single-step leaves now require micro-step 0, along with other minor hardening. (`ba05476`)
* **DSP-004:** the `nop` leaf proved `fence.i` and RV64 shifts to `x0`, which the emulator faults on. (`44c0d81`)

#### Challenge leaves and program data

See the [emulator audit](docs/emulator-audit/README.md) (EMU).

* **EMU-011:** code and data chunks were labeled with the wrong addresses, and only about 25% of each section was covered. A dishonest verifier could beat an honest prover, and a prover could lie about the code that was not covered. (`b8e89a2`)
* **EMU-002, EMU-012:** registers were published as zero-initialized memory, although `sp` does not start at zero. Their initial values are now committed as initialized data. (`b8e89a2`)
* **SCR-006:** a dishonest verifier could challenge a read that the instruction does not use, and win against an honest prover. The read challenges now check the prover's memory witness. (`6736dd3`)

#### Dispute decisions

* **DSP-001:** a bogus resigned hash at step 0 made the verifier panic and lose by timeout. (`aed7973`)
* **DSP-002:** the verifier picked a challenge it could not win when a step faulted, so a prover could claim success past the fault. (`ab8a18a`)
* **EMU-003:** a prover could report a read with `last_step = 0`, which made the verifier underflow and which no challenge could refute. (`d01db99`)
* **EMU-005, EMU-010:** in the read-value search, the verifier used hashes from after the conflict step, which let a dishonest prover win. (`21ce10e`)

### Other fixes

* **EMU-001:** the trace of a step that is a multiple of the checkpoint size came back empty. (`fed1b97`)
* **EMU-004:** a `max_steps` that is a power of two could make both parties panic. The verifier now returns an error, instead of panicking, when the claimed last step is out of range. (`cdfd345`)
* **EMU-006:** computing the uninitialized ranges panicked when the inputs exactly filled the input section. (`b8e89a2`)
* **EMU-007:** an input larger than the input section now returns `InputTooLarge` instead of panicking. (`085bb26`)
* **EMU-008:** step queries now stop at the last requested step instead of running the whole program. (`17ff1a6`)
* **EMU-009:** minor fixes to the register address range, fault injection and decode errors. (`41d370e`)
* **DSP-003:** `prover_final_trace` wrote to its committed log too early, so a retried job panicked and an honest prover could lose by timeout. (`421d121`)

### Load-time checks

A program or configuration that could make the emulator and the scripts disagree should fail at load, before a dispute is set up. These are now rejected:

* **Opcodes:** `fence.i`, shifts with an RV64 shift amount, and `jalr` with a non-zero `funct3`. Other unimplemented instructions, such as `unimp`, still load, because compilers emit them in unreachable code. (`efbfacf`)
* **N-ary search:** a `nary_search` that is not a power of two between 2 and 16. (`3ba3e4b`)
* **Input section:** one that is missing, is not a writable NOBITS section, or is too small for the declared inputs. (`b8e89a2`)
* **Entry point:** one that is unaligned or outside a code section. (`41d370e`)

### API and command-line changes

* `ChallengeType` variants for the read challenges now carry `prover_mem_witness`. (`6736dd3`)
* `get_key_from_instruction_and_micro` returns `None` for an unsupported instruction instead of panicking. (`ba05476`)
* `NArySearchDefinition::new` is no longer public. Use `ProgramDefinition::nary_def()`. (`cdfd345`)
* `--fail-execute N` now replaces step `N`. It used to be off by one. (`41d370e`)
* Removed the unused `ChallengeType::RomData` (EMU-014). (`28befa8`)
* Removed the unused `generate_rom_commitment` function and the `generate-rom-commitment` command. (`d7efa3d`)

### Client changes

These fixes are in `rust-bitvmx-client`, and are listed here because they ship with this release:

* **SCR-004:** the high nibble of the write micro-step was dropped without being checked, so a prover could fork its hash chain.
* **EMU-013:** input words were compared in the wrong byte order, so a dishonest verifier could win against an honest prover.
* **EMU-014:** removed unused `rom` leaves that could shift the index of later challenge leaves.
* The client parts of EMU-003, SCR-006 and SCR-007.

### Known issues

* If the job dispatcher stops after it saves a job's output but before it marks the job as complete, the job runs again and can panic. DSP-003 fixes one case of this, but not this one. See the [dispute audit](docs/dispute-audit/README.md#noted-not-covered-by-a-patch).

### Acknowledgements

Thanks to [@AdamISZ](https://github.com/AdamISZ), whose LLM-assisted review brought two of these issues to our attention:

* **EMU-011:** code and initialized-data chunks at the wrong addresses.
* **EMU-002 (fixed by EMU-012):** registers treated as uninitialized memory.
