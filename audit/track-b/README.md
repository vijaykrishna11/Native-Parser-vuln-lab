# Track B: Fuzzing a Real Open-Source Parser (TinyXML2)

## In plain words

Track A practised on a parser built for this lab, with traps planted on
purpose. Track B takes the same tools to a real parser that real
software uses: **TinyXML2**, a small XML parser embedded in games and
tools everywhere. One catch shaped the whole exercise — Google's
OSS-Fuzz already tests TinyXML2 around the clock, but only in one
simple way (hand it a document, see if parsing crashes). So this
harness tests the parts OSS-Fuzz does not: documents with embedded
zero bytes, whitespace-collapsing mode, converting text values to
numbers, printing the document back out and re-reading it, and copying
the whole tree. Then it threw over a million mutated documents at
those paths, watching with memory-error detectors (ASan/UBSan).

**Outcome: no crash found.** That is a real, honest result — it says
these surfaces survived 1.14 million hostile inputs, not that the
parser is proven safe. No bug is claimed, nothing was disclosed
because there was nothing to disclose, and no upstream code is
committed here.

## Target

- TinyXML2 **11.0.0**, commit `9148bdf719e997d1f474be6bcc7943881046dba1`
  (latest release at selection, 2026-12-28), zlib-style license.
- Why this target, and why libexif/miniz were passed over:
  [`TARGET_SELECTION.md`](TARGET_SELECTION.md).
- Threat model and hypotheses: [`THREAT_MODEL.md`](THREAT_MODEL.md).
- Seed provenance: [`SEED_PROVENANCE.md`](SEED_PROVENANCE.md).

## Method

- Harness: [`harness.cpp`](harness.cpp) — libFuzzer entry point plus a
  standalone batch driver. Per input it runs three document modes
  (preserve/collapse whitespace, entities on/off), traverses the tree
  calling typed getters, round-trips through `XMLPrinter` (compact and
  pretty) with re-parse, and `DeepCopy`s the tree.
- Engine: deterministic seeded Python mutational fuzzer
  ([`run_campaign.py`](run_campaign.py)), XML-aware mutations (token
  insert/delete/duplicate/splice, entity-reference extremes, quote and
  bracket flips), driving a g++ ASan+UBSan build (leak detection on).
  Not libFuzzer/AFL++ — local clang lacks the runtimes, same constraint
  as Track A; the harness is libFuzzer-ready (`xml.dict` included).
- Seeds: 13 files — 8 upstream `resources/*.xml` at the pinned commit
  plus 5 lab-written seeds in [`seeds/`](seeds/).
- Reproduce: `make track-b` (fetch pinned source, build, smoke seeds),
  then `make track-b-campaign` (15-minute campaign; crash artifacts
  land in gitignored `build/`, never in this repo untriaged).
  Track B is deliberately **not** in `make test-all`/CI: it needs
  network for the pinned fetch, and the master gate stays hermetic.

## Campaign results (2026-12-28)

| Metric | Value |
|---|---|
| Executions | **1,144,800** |
| Duration | 900.02 s (15 min), 4 workers |
| Rate | 1,272 executions/s (each execution = 3 document modes) |
| Seed | 20261229 (deterministic stream) |
| Crash inputs | **0** |
| Unique crashes | **0** |
| Timeouts | **0** |
| Sampled line coverage | `tinyxml2.cpp` **69.83%** of 1,485 lines; `tinyxml2.h` 80.17% of 701 (gcov replay of seeds + first 20,000 campaign inputs = 20,013 inputs; a sample, not whole-campaign coverage) |

A separate 60-second trial run (76,000 executions, different seed
stream) was also clean and is not counted above. Deep-nesting was
probed separately up to the harness input cap (~9,362 nested elements
in 64 KiB): no stack exhaustion observed.

Machine-readable summary: [`results-2026-12-28.json`](results-2026-12-28.json).

## What this does and does not prove

- Does prove: the harness, threat model, seed/dictionary setup, and
  campaign accounting work against a real codebase; the under-fuzzed
  surfaces named above survived 1.14M mutated inputs under ASan/UBSan
  at ~70% sampled line coverage of the parser source.
- Does not prove: TinyXML2 is vulnerability-free. Fifteen minutes of
  unguided mutation is small next to OSS-Fuzz's continuous
  coverage-guided fuzzing; inputs were capped at 8 KiB mutated from
  seeds (64 KiB harness cap), so large-input integer-overflow paths
  were audit-noted, not fuzz-tested; and only the pinned 11.0.0
  release was tested, not master.
- Next steps that would strengthen this: run the same harness under
  libFuzzer/AFL++ with coverage feedback for hours, offer the harness
  upstream / to OSS-Fuzz as added surface coverage, and repeat against
  master. Any future real finding follows the disclosure plan in
  [`THREAT_MODEL.md`](THREAT_MODEL.md) — upstream first, privately,
  nothing published here before a fix.
