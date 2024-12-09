# Finding 02 — Out-of-bounds read in INDEX handler

> **Planted lab bug.** This vulnerability was intentionally planted in
> `lab/vuln/npr.c` as a training target. It is not a discovery in any
> real product.

## Summary
- Bug class: out-of-bounds read (heap)
- Trigger: record type `0x11` (INDEX), payload `[index][data...]`
  with `index >= len(data)`
- Root cause: `lab/vuln/npr.c:80` — `g_sink += buf[index]` with an
  attacker-controlled `index` (0–255) and no bounds check against
  `data_len`.
- Sanitizer: UBSan object-size —
  `runtime error: load of address ... with insufficient space for an
  object of type 'uint8_t'` at `lab/vuln/npr.c:80` (gcc catches this
  access via object-size instrumentation before ASan reports it;
  top frame `handle_index`)
- Campaign: 1,372 of 5,083 crash inputs clustered here; first seen
  within the first 512 executions of the 2026-12-28 campaign

## Minimized reproducer
`tests/regressions/out-of-bounds-read.bin` (13 bytes):
```
4e505231 0100 0100 11 0200 0f 00
"NPR1"   v1   1 rec  INDEX len=2  index=15, data=00 (1 byte)
```
Reads `buf[15]` from a 1-byte allocation. Verified: crashes
`parse_vuln` with the report above; `parse_fixed` rejects it
gracefully (exit 2, no sanitizer report).

## Impact (in a real parser of this shape)
Information disclosure: bytes past the allocation (heap contents,
pointers) influence program output/behaviour; at larger offsets,
segfault / denial of service.

## Fix
`lab/fixed/npr.c` `handle_index`: reject when `index >= data_len`
before allocating/reading. Class-level mitigation: bounds-check every
input-derived index at the trust boundary, before first use.

## Variant analysis
Searched `lab/vuln/npr.c` for every indexed buffer read:
- `handle_text` line 43: loop bounded by `len`, buffer is `len + 1` — safe.
- `handle_blob` line 62 / `handle_lifetime` lines 99/101 /
  `handle_alloc` line 123: read `buf[0]` only after a non-empty check
  (lifetime's bug is *when* it reads, not *where*) — no OOB variant.
- Header/record framing reads are bounds-checked in `npr_parse`
  before dispatch.
No other unchecked-index variant exists in the lab codebase.

## Regression test
`tests/run_tests.py`: `out-of-bounds-read.bin` must crash vuln with a
sanitizer report and pass clean on fixed. Part of `make test`.
