# SCR-005: `div_check` subtracts mod 2^32, so `divu` / `remu` / `div` / `rem` accept a wrapped result

* **Status:** Fixed (`div_check` asserts `divisor * quotient <= dividend`) in `c2a3f28` (`claudeaudit`). Confirmed before the fix against the real mapping scripts and the direct scripts.
* **Severity:** Critical (raised from High). A lying prover can prove a wrong `divu`/`remu`/`div`/`rem` result and win the dispute.
  * It needs the program to execute a division with `|dividend| < |divisor| - 1 - ((2^32 - 1) mod |divisor|)`. That holds for most divisions whose honest quotient is 0 and whose divisor is not a power of two, for example `divu(0, 3)` or `remu(100, 1000)`.
  * The first version of this ticket only described the `q = 1` case (`divisor > 2^31 + dividend / 2`) and said the signed ops were not affected. The external report CL-36 pointed at the wider condition (`n < d - 1`). We re-checked it against the real leaves: the condition above is exact, and `div`/`rem` are affected too.
  * `generic-verifier.elf` has 20 `divu` and 16 `remu` (in `mcl::ec::mulVecCore`, `mcl::bint::divSmall`, `__udivdi3`, `__umoddi3`). A `remu` with a small dividend and a non-power-of-two modulus is ordinary code. Whether an honest run reaches one was not measured.
* **Area:** `bitcoin-script-riscv/src/riscv/script_utils.rs:1117-1150` (`div_check`), used by `divu`/`remu` (`division_and_remainder`) and, after taking absolute values, by `div`/`rem`.

## Bug

`div_check(dividend, divisor, quotient, remainder)` asserts three things:
1. `remainder < divisor` (unsigned);
2. `divisor * quotient < 2^32` (the high 32 bits of the product are zero);
3. `remainder == dividend - divisor * quotient`, computed by `sub` **mod 2^32**.

Check 3 also holds when `dividend < divisor * quotient` and the subtraction wraps around. Take `q = 1` and `r = dividend - divisor + 2^32`:
* check 1 needs `dividend + 2^32 - divisor < divisor`, that is `divisor > 2^31 + dividend / 2` (this also forces `dividend < divisor`, so the honest result is `q = 0`, `r = dividend`);
* check 2 holds because `divisor < 2^32`;
* check 3 holds by construction.

So for every `(a, d)` with `d > 2^31 + a/2`, both `(q, r) = (0, a)` (honest) and `(1, a - d mod 2^32)` are accepted. The witness is prover-chosen, so this gives:
* `divu(a, d)`: the honest result `0`, or `1` with witness `a - d`;
* `remu(a, d)`: the honest result `a`, or `a - d mod 2^32` with witness `1`.

**`q = 1` is only the special case.** Any `q' >= 1` with `d * q' < 2^32` gives `r' = a - d * q' + 2^32`, and check 1 needs `r' < d`. The largest such quotient, `Q = floor((2^32 - 1) / d)`, gives the smallest `r'`. With `d * Q = 2^32 - 1 - m`, `m = (2^32 - 1) mod d`, the condition is

```
a < d - 1 - m          (m = (2^32 - 1) mod d)
```

It implies `a < d` (honest quotient 0). It never holds for a power-of-two `d` (`m = d - 1`). For `d > 2^31` it reduces to the `q = 1` case above. Examples: `d = 3` (`m = 0`): `a < 2`; `d = 10` (`m = 5`): `a < 4`; `d = 1000` (`m = 295`): `a < 704`.

**Signed `div`/`rem`.** `sign_check` takes the magnitudes and checks the signs of `q` and `r` (`q` negative iff the operand signs differ, `r` with the sign of the dividend), then runs `div_check` on the magnitudes. The `q = 1` case can't happen there, because the magnitudes are at most 2^31 (`check_signed_div_rem_reject_same_forgery`). But the general case can: with `|q| = Q <= 2^31` and the correct signs, the forgery passes, for example `div(0, 3) = 0x55555555` with witness 1, or `div(-1, 3) = -0x55555555` with witness -2.

Examples:

| Op | a | d | Honest | Also accepted (witness) |
|---|---|---|---|---|
| divu | 4 | 0xffffffff | 0 | 1 (5) |
| remu | 4 | 0xffffffff | 4 | 5 (1) |
| divu | 0x7fffffff | 0xc0000000 | 0 | 1 (0xbfffffff) |
| remu | 0x1234 | 0x90000000 | 0x1234 | 0x70001234 (1) |
| divu | 0 | 3 | 0 | 0x55555555 (1) |
| remu | 100 | 1000 | 100 | 0x18c (0x418937) |
| divu | 0x1234 | 0x10001 | 0 | 0xffff (0x1235) |
| div | -1 | 3 | 0 | -0x55555555 (-2) |
| rem | 0 | -10 | 0 | 6 (-0x19999999) |

## Test

File: `emulator/tests/audit_scr.rs`.

Before the fix, `scr005_demo_divu_remu_accept_wrong_result` showed that, for 4 `(a, d)` pairs, the honest and the forged `divu`/`remu` step were both accepted, with different hashes. `scr005_check_boundary` showed that, for `a = 0x7fffffff`, the forgery was accepted exactly when `d > 2^31 + a/2`. Both were deleted with the fix; their cases moved into `scr005_divu_remu_reject_wrapped_forgery`.

| Test | Kind | Before the fix | After |
|---|---|---|---|
| `scr005_divu_remu_reject_wrapped_forgery` | the 4 demo pairs and the 4 divisors around the boundary, `divu` and `remu`: the honest step is accepted, the forgery is rejected by the mapping leaf and by the direct script | **fails** | passes |
| `scr005_divu_remu_honest_edge_cases_accepted` | regression: `divisor * quotient == dividend` (the `<=` bound is tight), the largest products, divide by zero | passes | passes |
| `scr005_divu_remu_reject_small_divisor_forgery` | the general forgery `q = floor((2^32 - 1) / d)` for 6 `(a, d)` pairs with small and medium divisors, `divu` and `remu`, mapping leaf and direct script | **fails** | passes |
| `scr005_div_rem_reject_wrapped_forgery` | the same forgery for `div`/`rem` with the RISC-V signs, 8 `(a, d)` pairs covering every sign combination | **fails** | passes |
| `check_signed_div_rem_reject_same_forgery` | `div`/`rem` reject the `q = 1` forgery | passes | passes |

The two tests in the middle were added after the fix (CL-36 follow-up). They were checked against the old code: with the `d * q <= a` assertion removed from `div_check`, both fail on their first case (`divu(0, 3)`, `div(0, 3)`: forged accepted).

## Fix (applied from [`patches/SCR-005.diff`](../patches/SCR-005.diff))

Assert `divisor * quotient <= dividend` before the subtraction:

```diff
--- a/bitcoin-script-riscv/src/riscv/script_utils.rs
+++ b/bitcoin-script-riscv/src/riscv/script_utils.rs
@@ -1140,6 +1140,12 @@ pub fn div_check(
 
     // asserts dividend = divisor * quotient + remainder
     let div_round = stack.from_altstack_joined(8, "dividen_round");
+    // asserts divisor * quotient <= dividend, so the subtraction below can't wrap around
+    let div_round_copy = stack.copy_var(div_round);
+    let dividend_copy = stack.copy_var(dividend);
+    is_lower_than(stack, dividend_copy, div_round_copy, true);
+    stack.op_not();
+    stack.op_verify();
     let diff = sub(stack, tables, dividend, div_round);
     stack.move_var(remainder);
     is_equal_to(stack, &remainder, &diff);
```

Validation of the applied fix:
* the `scr005_*` tests pass; with the fix reverted, the three `scr005_*_reject_*` tests fail;
* the honest traces of the fuzzer pass (`AUDIT_SCR_FUZZ=1500`: 78,040 traces, 0 failures);
* `audit_emu_009` (including the div/rem witness tests `check_item6_*`) passes;
* all 137 `bitcoin-script-riscv` unit tests pass, including `test_division` (its dividend, turned from `100` into `00` by commit `9eae409`, was restored).

## Risks / notes

* This changes the `div`, `divu`, `rem` and `remu` leaves (`div_check` is shared). Roll it out with the other leaf changes.
* The EMU audit (EMU-009 item 6) concluded "div/rem witness OK". It tested honest witnesses and swapped witnesses, but not wrapped ones.
* The fix needed no change for the wider condition or the signed ops: `d * q <= a` (on the magnitudes for `div`/`rem`) rules out every wrapped quotient.
