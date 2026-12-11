# DSP-004: The `nop` leaf proves encodings that the emulator faults on

* **Status:** Fixed in CPU `44c0d81` (`claudeaudit`), as in the patch [`DSP-004.diff`](../patches/DSP-004.diff).
  It changes the `nop` EXECUTE leaf.
* **Severity:** Low. The program, which both parties agree on, must contain one of these words.
  Compiled programs normally do not.
* **Area:** `bitcoin-script-riscv/src/riscv/instructions.rs`, `verify_nop_opcode` (`:60`)

## Bug

The emulator returns `InstructionNotImplemented` for:
* `fence.i` (`0x0000100f`);
* `slli`, `srli` and `srai` with bit 25 set (RV64 shift amount), also when `rd = x0` (SCR-007
  item 2).

The loader accepts both. The `nop` leaf checks only the major opcode and `rd = x0` for these, so it
proves them as a nop. The prover chooses the leaf.

SCR-007 item 2 rejects the shifts in the emulator "so no step with it could be proven", which does
not hold for `rd = x0`.

## Attack

1. The program reaches one of these words. The honest execution fails there.
2. The prover continues at pc + 4 and claims success.
3. At that step it posts the `nop` leaf with the real opcode. No challenge applies.

## Fix

The `nop` leaf rejects both (`verify_not_faulting_nop`). The emulator and the tests of SCR-007
stay as they are.

This changes the `nop` EXECUTE leaf.

The other option, running both as a nop in the emulator, needs no leaf change but reverses part of
SCR-007.

## Tests

`test_nop_opcode_rejects_faulting_encodings` in `instructions.rs` (in the patch): `fence`,
`ebreak` and the valid nop encodings are accepted; `fence.i` and the three RV64 shifts are
rejected. It fails without the fix. With the fix, the full `bitcoin-script-riscv` suite (139 passed)
and the emulator suite pass.
