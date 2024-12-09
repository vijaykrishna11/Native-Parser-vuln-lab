# Native Parser Vulnerability Research Lab

End-to-end vulnerability-research practice on native C code that parses
untrusted input: threat modelling, code audit, fuzzing with sanitizers,
crash triage and minimization, root-cause analysis, variant analysis,
patching, regression tests, and continuous fuzzing in CI.

**Honest scope, up front:** the four bugs in `lab/vuln/` are *planted
training targets*, clearly labelled in the source. They are not
discoveries in any real product, and nothing here claims otherwise.
Track B (applying the same loop to a real open-source parser, with
responsible disclosure) is prepared in `audit/` but not yet executed.

## The target: NPR1 record format

A small binary format standing in for OS/platform parsers of
untrusted data (all integers little-endian):

```
Header:  "NPR1" | uint8 version=1 | uint8 reserved | uint16 record_count
Record:  uint8 type | uint16 payload_len | payload[payload_len]
```

| Type | Name | Payload | Planted bug in `lab/vuln/` |
|---|---|---|---|
| `0x01` | TEXT | raw bytes | — (safe) |
| `0x10` | BLOB | `[uint8 capacity][data...]` | heap buffer overflow: copy length never compared to capacity |
| `0x11` | INDEX | `[uint8 index][data...]` | out-of-bounds read: unchecked attacker index |
| `0x12` | LIFETIME | `[uint8 flags][data...]` | use-after-free on the flag-controlled path |
| `0x13` | ALLOC | `[int32 element_count][data...]` | signed integer overflow in allocation-size computation |

`lab/fixed/` is the same parser with every field validated: capacity
vs data length, index bounds, use-before-free ordering, count range
check + overflow-checked size arithmetic. Format spec and API:
`lab/include/npr.h`. Bug-class background: `notes/memory-bug-classes.md`.

## Build, test, fuzz

```sh
make            # build build/parse_vuln + build/parse_fixed (gcc, ASan/UBSan)
make test       # regression suite: seeds OK on both, minimized crashes
                # crash vuln / pass fixed, malformed framing rejected
make seeds      # regenerate corpus/seeds/*.bin from harness/make_seeds.py
make coverage   # gcov line coverage of lab/fixed/npr.c (seeds+regressions)

# Local fuzz campaign (Python mutational fuzzer, deterministic seed):
python3 campaigns/run_campaign.py --seconds 240 --seed 20261228 \
    --out campaigns/results-YYYY-MM-DD
python3 campaigns/minimize.py campaigns/results-YYYY-MM-DD

# Crash triage + evaluation against ground-truth labels:
python3 triage/triage.py --dir tests/regressions --evaluate triage/labels.json

# libFuzzer harness (needs clang libFuzzer/ASan runtimes; runs in CI):
make fuzz-libfuzzer
./build/fuzz_npr_fixed -dict=harness/npr.dict corpus/seeds \
    -max_total_time=60 -max_len=4096
```

Exit codes of the CLI parsers: `0` parsed OK, `2` rejected as
malformed, non-zero with a sanitizer report = crash (vuln build only).

## Measured results (2026-12-28 local campaign)

Engine: deterministic Python mutational fuzzer driving the gcc
ASan/UBSan build. libFuzzer/AFL++ were unavailable on the development
machine (clang runtimes missing, AFL++ not installed), so no local
libFuzzer/AFL++ numbers are claimed; the libFuzzer harness runs in
GitHub Actions CI against the fixed parser (60 s per push/PR, weekly
scheduled run). Full log: `campaigns/README.md`.

- **35,328 executions in 240.21 s (147.1 exec/s)**, 8 workers, seed `20261228`
- **5,083 crash inputs → 4 unique crashes** after deduplication by bug
  class + top-3 stack frames — exactly the 4 planted classes, all
  first seen within the first 512 executions
- Minimized reproducers: **13–15 bytes** each, verified to crash vuln
  (same cluster) and pass clean on fixed; kept as regression tests
- Triage tool: 4 reports → 4 clusters, classification **4/4** vs
  handler-derived ground truth (small-sample correctness check)
- `make test`: **33/33 checks pass**
- gcov line coverage of `lab/fixed/npr.c` over seeds + regressions:
  **98.98% of 98 lines**

Per-bug write-ups with root cause (file:line), sanitizer summary,
impact, fix, and variant analysis: `findings/01–04`.

## Repository layout

```
lab/          NPR1 parser: include/ (spec+API), vuln/ (planted bugs),
              fixed/ (patched), cli/ (standalone driver)
harness/      libFuzzer harness, dictionary, seed-corpus generator
corpus/       generated seed inputs (reproducible from harness/make_seeds.py)
campaigns/    local fuzz campaign runner, minimizer, dated results
findings/     one report per bug class (planted, labelled as such)
tests/        regression suite + minimized crash reproducers
triage/       ASan/UBSan report parser, clustering, classification, evaluation
audit/        Track B target-selection criteria, shortlist, threat-model template
notes/        memory bug-class background
.github/      CI: gcc build+test, clang libFuzzer on fixed parser
```

## Track B: real open-source target (next)

`audit/track-b-target-selection.md` defines the selection checklist
(untrusted-input C/C++ parser, harnessable entry point, not already
saturated by OSS-Fuzz, clear disclosure process) and evaluates three
candidates (libexif, tinyxml2, miniz — verify before use; no
vulnerability claims made). Any real bug found in Track B will be
responsibly disclosed to maintainers before any details are published
here. Only local copies of open-source code will be tested.

## Limitations

- Planted bugs in a toy format prove the *loop* (fuzz → triage →
  root-cause → variant analysis → patch → regression), not discovery
  skill against hardened real code. Track B is where that gets tested.
- Local campaign throughput (147 exec/s) is subprocess-bound; a
  coverage-guided in-process engine (libFuzzer in CI, AFL++ later)
  explores far faster and deeper.
- Triage evaluation is 4 labelled reports — enough to verify the tool
  on known classes, not a general accuracy claim.
- No reverse engineering, exploit development, or OS/kernel work yet;
  those are later phases, not claimed here.

## Resume bullet draft (verified numbers only)

- Built a native C parser vulnerability-research lab with planted
  memory-safety bug classes (heap overflow, OOB read, use-after-free,
  signed integer overflow); ran a 35,328-execution ASan/UBSan fuzz
  campaign that rediscovered all 4 classes (5,083 crash inputs → 4
  unique), minimized reproducers to 13–15 bytes, root-caused and
  variant-checked each bug, and shipped patches with regression tests
  (33/33 checks, 98.98% line coverage of the fixed parser) plus a
  libFuzzer harness running in CI.

## License

MIT (see `LICENSE`). `lab/vuln/` is intentionally vulnerable training
code — do not reuse it in production.
