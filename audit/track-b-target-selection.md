# Track B: Real Open-Source Target Selection (preparation only)

Status: **preparation**. No real target has been fuzzed yet, and no
vulnerability claims are made about any project named here. Candidate
notes below are from general knowledge and are marked **verify before
use** — maintenance status, existing fuzz coverage, and disclosure
process must be re-checked at selection time.

## Selection criteria checklist

A target is suitable only if ALL of these hold:

- [ ] Parses untrusted input (files, network data, metadata) in C or C++
- [ ] Small enough to audit the parse path end to end (ideally < ~50k LOC
      in the parsing component)
- [ ] Actively maintained (recent commits/releases; a human will read a
      disclosure email)
- [ ] Builds cleanly with Clang on Linux with ASan/UBSan
- [ ] Has a narrow parse/decode entry point that takes a byte buffer
      (harnessable without a full application around it)
- [ ] The chosen entry point is NOT already saturated by OSS-Fuzz /
      ClusterFuzzLite coverage (check the project's OSS-Fuzz integration
      and existing `fuzz/` targets first; if saturated, choose a
      different entry point or a different target)
- [ ] Has a clear security contact or documented disclosure process
      (SECURITY.md, security@ address, or GitHub private vulnerability
      reporting)
- [ ] License permits local testing and publishing a harness/audit notes
- [ ] Testing it is legal and in scope: local copies of open-source code
      only; no third-party services, no production systems

## Candidate shortlist (verify before use)

### 1. libexif (C, EXIF metadata parser)
- Why it fits: parses untrusted image metadata — exactly the
  attacker-controlled length/offset field pattern practised in Track A;
  narrow library API; long-lived C codebase.
- Verify before use: current maintenance activity; existing OSS-Fuzz
  coverage of its entry points (it has historically been fuzzed — if
  coverage is saturated, this becomes a study target, not a discovery
  target); disclosure contact.

### 2. tinyxml2 (C++, XML parser)
- Why it fits: single-file-ish C++ parser of untrusted documents;
  simple buffer-in API (`Parse(const char*, size_t)`), easy harness;
  widely embedded, so audit skill transfers.
- Verify before use: existing fuzz targets in-repo / OSS-Fuzz status;
  whether the interesting surface (entity handling, attribute parsing)
  is already covered; disclosure process.

### 3. miniz (C, compression library)
- Why it fits: decompression of untrusted data is a classic
  memory-safety surface (length fields, dictionary references, output
  buffer management); small single-file distribution; buffer-based APIs.
- Verify before use: maintenance status of the fork/version chosen;
  existing fuzz coverage; which API surface (inflate vs zip archive
  parsing) is least covered; disclosure contact.

## Decision procedure

1. For each candidate, fill the checklist with evidence links (repo,
   OSS-Fuzz project page, SECURITY.md) — no evidence, no selection.
2. Prefer the target where an entry point is genuinely under-fuzzed;
   an accepted upstream harness is a strong outcome even with no bug.
3. Write the threat model (template in `threat-model-template.md`)
   BEFORE writing the harness.
4. Fuzz locally only. Any real bug: verify, minimize, then responsible
   disclosure to maintainers first; publish details only after a fix or
   agreed embargo. Never publish an undisclosed real-target bug here.

## What success looks like (honest versions)

- **Credible:** threat model + code-audit notes + working harness +
  campaign log with coverage and execution counts, whatever the outcome
  (including "no bug found in N executions at X% coverage").
- **Strong:** upstream accepts the harness/patch, or a real bug is
  responsibly disclosed and fixed.
- **Not acceptable:** claiming discoveries that did not happen, or
  testing anything outside local open-source copies / explicit scope.
