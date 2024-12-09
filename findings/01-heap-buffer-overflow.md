# Finding 01 — Heap buffer overflow (write) in BLOB handler

> **Planted lab bug.** This vulnerability was intentionally planted in
> `lab/vuln/npr.c` as a training target. It is not a discovery in any
> real product.

## Summary
- Bug class: heap buffer overflow (write)
- Trigger: record type `0x10` (BLOB), payload `[capacity][data...]`
  with `len(data) > capacity`
- Root cause: `lab/vuln/npr.c:61` — `memcpy(buf, data, data_len)` into a
  `malloc(capacity)` buffer with no check that `data_len <= capacity`.
  Both values are attacker-controlled.
- Sanitizer: `AddressSanitizer: heap-buffer-overflow`, `WRITE of size 2`
  (minimized reproducer), top frame `memcpy` ← `handle_blob`
- Campaign: 1,345 of 5,083 crash inputs clustered here; first seen
  within the first 512 executions of the 2026-12-28 campaign
  (`campaigns/results-2026-12-28/summary.json`)

## Minimized reproducer
`tests/regressions/heap-buffer-overflow.bin` (14 bytes):
```
4e505231 0100 0100 10 0300 00 0000
"NPR1"   v1   1 rec  BLOB len=3  capacity=0, data=00 00
```
Copies 2 data bytes into a 1-byte allocation (`capacity ? capacity : 1`).
Verified: crashes `parse_vuln` with the report above; `parse_fixed`
rejects it gracefully (exit 2, no sanitizer report).

Note: larger overflows that overshoot the ASan redzone entirely are
reported by ASan as `unknown-crash` WRITE instead; the triage tool
classifies those as heap-buffer-overflow by documented heuristic
(`triage/triage.py`). The smoke campaign observed this variant.

## Impact (in a real parser of this shape)
Heap corruption with attacker-controlled length and content: adjacent
allocations and heap metadata can be overwritten, potentially leading
to controlled writes / code execution in the parsing process.

## Fix
`lab/fixed/npr.c` `handle_blob`: reject the record when
`data_len > capacity` before allocating/copying. Class-level
mitigation: never size an allocation from one input field and copy
using another without comparing them; prefer allocating from the
actual data length.

## Variant analysis
Searched `lab/vuln/npr.c` for every `memcpy` into a heap buffer:
- `handle_text` (line 41): allocates `len + 1`, copies `len` — safe.
- `handle_index` (line 76) / `handle_lifetime` (line 94): allocate
  `data_len`, copy `data_len` — safe as copies (their bugs are the
  index read and the lifetime, respectively).
- `handle_alloc` (line 122): copy length clamped to allocation size —
  safe as a copy (its bug is the size computation).
No other variant of the capacity-vs-copy-length pattern exists in the
lab codebase. In `lab/fixed/npr.c` all copies are sized consistently.

## Regression test
`tests/run_tests.py`: `heap-buffer-overflow.bin` must crash vuln with a
sanitizer report and pass clean on fixed. Part of `make test` (33/33
checks passing at time of writing).
