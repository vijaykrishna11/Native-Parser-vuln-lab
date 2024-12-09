# Finding 03 — Use-after-free in LIFETIME handler

> **Planted lab bug.** This vulnerability was intentionally planted in
> `lab/vuln/npr.c` as a training target. It is not a discovery in any
> real product.

## Summary
- Bug class: heap use-after-free (read)
- Trigger: record type `0x12` (LIFETIME), payload `[flags][data...]`
  with `flags & 0x01` set
- Root cause: `lab/vuln/npr.c:96-99` — on the flag-controlled path the
  buffer is `free()`d and then read (`g_sink += buf[0]`). gcc also
  flags this at compile time (`-Wuse-after-free`), which is itself a
  lesson: build warnings are a free first line of defence.
- Sanitizer: `AddressSanitizer: heap-use-after-free`, `READ of size 1`,
  summary `lab/vuln/npr.c:99 in handle_lifetime`
- Campaign: 1,094 of 5,083 crash inputs clustered here; first seen
  within the first 512 executions of the 2026-12-28 campaign

## Minimized reproducer
`tests/regressions/use-after-free.hex` (13 bytes):
```
4e505231 0100 0100 12 0200 3f 00
"NPR1"   v1   1 rec  LIFETIME len=2  flags=0x3f (bit0 set), data=00
```
Verified: crashes `parse_vuln` with the report above; `parse_fixed`
handles it cleanly (reads before freeing on every path).

## Impact (in a real parser of this shape)
The freed chunk can be reallocated and filled with attacker-influenced
data between free and use, turning the stale read into controlled
data; with a write instead of a read this class is a classic route to
code execution.

## Fix
`lab/fixed/npr.c` `handle_lifetime`: read the buffer before freeing it
on every path; the `flags` bit no longer changes use/free ordering.
Class-level mitigation: single clear owner per allocation, use-before-
free ordering that does not depend on input flags, null-after-free
where the pointer remains in scope.

## Variant analysis
Searched `lab/vuln/npr.c` for every `free()` and subsequent use:
- `handle_text` line 44, `handle_blob` line 63, `handle_index`
  line 81, `handle_alloc` line 124: free is the last operation on the
  buffer; no use after free, no double-free path.
- Error paths return without freeing only where nothing was allocated
  yet; no leak-then-reuse pattern.
No other lifetime variant exists in the lab codebase.

## Regression test
`tests/run_tests.py`: `use-after-free.hex` must crash vuln with a
sanitizer report and pass clean on fixed. Part of `make test`.
