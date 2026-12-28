# Fuzz Campaigns

## 2026-12-28 local campaign (`results-2026-12-28/`)

Engine: deterministic Python mutational fuzzer
(`campaigns/run_campaign.py`, RNG seed `20261228`, structure-aware +
raw byte mutations of the seed corpus) driving the gcc ASan/UBSan
build of `build/parse_vuln`, 8 parallel workers.

Why not libFuzzer/AFL++ locally: the development machine's clang
install lacked the libFuzzer/ASan runtimes (linking
`-fsanitize=fuzzer` failed) and AFL++ was not installed. The libFuzzer
harness (`harness/fuzz_npr.c`) therefore runs in GitHub Actions CI
against the fixed parser. All numbers below are from the Python
engine — no libFuzzer/AFL++ local results are claimed.

Measured results (`results-2026-12-28/summary.json`):

| Metric | Value |
|---|---|
| Duration | 240.21 s |
| Executions | 35,328 |
| Executions/sec | 147.1 |
| Crash inputs | 5,083 |
| Timeouts | 0 |
| Unique crashes (deduplicated) | 4 — exactly the 4 planted bug classes |
| First unique crashes | all 4 within the first 512 executions |

Unique clusters (deduplicated by bug class + top-3 frame functions):

| Bug class | Handler | Crash inputs |
|---|---|---|
| heap-buffer-overflow | `handle_blob` (via `memcpy`) | 1,345 |
| out-of-bounds-read | `handle_index` | 1,372 |
| signed-integer-overflow | `handle_alloc` | 1,272 |
| use-after-free | `handle_lifetime` | 1,094 |

Minimization (`campaigns/minimize.py`, delta + structure-aware shrink,
preserving the dedup key): reproducers reduced to 13–15 bytes, each
verified to still crash the vuln parser with the same cluster key and
to pass clean on the fixed parser. They live in `tests/regressions/`
and run in `make test`. Details: `results-2026-12-28/minimized.json`.

Triage (`triage/triage.py`) on the 4 minimized reports: 4 clusters,
classification accuracy 4/4 against handler-derived ground truth
(`triage/evaluation.json`). Small sample — a correctness check of the
tool on known classes, not a general accuracy claim.

Coverage: gcov line coverage of `lab/fixed/npr.c` over seed corpus +
regression inputs = 98.98% of 98 lines (`make coverage`).

Reproduce:
```sh
make all seeds
python3 campaigns/run_campaign.py --seconds 240 --seed 20261228 \
    --out campaigns/results-YYYY-MM-DD
python3 campaigns/minimize.py campaigns/results-YYYY-MM-DD
```
The input stream is deterministic for a given seed; executions
completed in a time-boxed run depend on machine speed.
