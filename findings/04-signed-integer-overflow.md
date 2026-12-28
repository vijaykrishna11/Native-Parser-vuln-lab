# Finding 04 — Signed integer overflow in ALLOC handler

> **Planted lab bug.** This vulnerability was intentionally planted in
> `lab/vuln/npr.c` as a training target. It is not a discovery in any
> real product.

## Summary
- Bug class: signed integer overflow in allocation-size computation
- Trigger: record type `0x13` (ALLOC), payload
  `[int32 element_count][data...]` with `|element_count| > INT32_MAX/64`
- Root cause: `lab/vuln/npr.c:115` —
  `int32_t total = count * NPR_ALLOC_ELEM_SIZE;` with an
  attacker-controlled `count`, no range check, multiplication in
  signed 32-bit (overflow is undefined behaviour in C and can wrap to
  a small/negative size that later code overruns).
- Sanitizer: UBSan —
  `runtime error: signed integer overflow: -1577058304 * 64 cannot be
  represented in type 'int'` at `lab/vuln/npr.c:115`
  (minimized reproducer; top frame `handle_alloc`)
- Campaign: 1,272 of 5,083 crash inputs clustered here; first seen
  within the first 512 executions of the 2026-12-28 campaign

## Minimized reproducer
`tests/regressions/signed-integer-overflow.bin` (15 bytes):
```
4e505231 0100 0100 13 0400 000000a2
"NPR1"   v1   1 rec  ALLOC len=4  element_count=0xa2000000 (-1577058304)
```
Verified: crashes `parse_vuln` with the report above; `parse_fixed`
rejects it gracefully (exit 2, no sanitizer report).

## Impact (in a real parser of this shape)
Undersized allocation followed by a copy sized from the original
count is a heap overflow; even without that, signed-overflow UB lets
the compiler assume the overflow never happens and optimise away
downstream checks.

## Fix
`lab/fixed/npr.c` `handle_alloc`: range-check
`0 < count <= 1<<20`, then compute the size in `size_t` with
`__builtin_mul_overflow`. Class-level mitigation: validate counts at
the trust boundary, cap allocations, overflow-checked size arithmetic.

## Variant analysis
Searched `lab/vuln/npr.c` for arithmetic on input-derived values:
- `handle_text` line 39: `malloc(len + 1)` where `len` is a `uint16`
  payload length widened to `size_t` — cannot overflow.
- Framing in `npr_parse`: `off` advances by checked record lengths
  against remaining input — no overflow variant.
- No other multiplication of an input-derived count exists in the lab
  codebase.

## Regression test
`tests/run_tests.py`: `signed-integer-overflow.bin` must crash vuln
with a sanitizer report and pass clean on fixed. Part of `make test`.
