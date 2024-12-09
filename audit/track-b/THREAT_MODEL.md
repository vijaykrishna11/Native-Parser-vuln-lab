# Threat Model: TinyXML2 11.0.0 (Track B)

## Target
- Project / version / commit: TinyXML2 **11.0.0**, commit
  `9148bdf719e997d1f474be6bcc7943881046dba1` (2025-03-15), the latest
  release at selection time (2026-12-28). Master had later commits
  (including a "Fixes from security review" change, 2026-05-23), so any
  crash found against 11.0.0 must be re-checked against master before
  it is called a live bug.
- Component and entry points in scope: `XMLDocument::Parse(const char*,
  size_t)` in both whitespace modes and with entity processing on/off,
  plus the read-side APIs a typical consumer calls next: tree traversal,
  typed attribute/text getters, `XMLPrinter` round-trip, `DeepCopy`.
- Why this entry point: TinyXML2 is in OSS-Fuzz, but its two targets
  there only call `Parse(const char*)` (NUL-terminated) and `LoadFile()`.
  Explicit-length parsing with embedded NULs, whitespace collapsing,
  typed numeric getters, printing, and deep-copy are not exercised by
  those targets. That gap — not the already-saturated plain parse — is
  what this harness fuzzes. See `TARGET_SELECTION.md`.

## Attacker model
- Who controls the input: anyone who can supply an XML document to an
  application embedding TinyXML2 (config files, game data, IPC payloads,
  uploaded documents). TinyXML2 is embedded widely, often in processes
  that parse files from less-trusted sources.
- Privileges: whatever the embedding process has; the library itself
  makes no sandboxing claims.
- Impact ceiling: memory corruption in the embedding process (crash at
  minimum; code execution depends on the embedding application).
  Stack exhaustion via deeply nested elements is a denial-of-service
  class this model treats as in scope to observe, with the caveat that
  recursive-descent parsers commonly document depth limits as the
  caller's job.

## Trust boundaries
- Fully attacker-controlled: every input byte, including declared
  encoding, entity/character references, attribute values, nesting
  depth, and text that typed getters later convert to numbers.
- Fields trusted after partial validation (audit focus):
  - Character-reference value accumulation and UTF-32→UTF-8 conversion
    (`XMLUtil::GetCharacterRef`, `ConvertUTF32ToUTF8`, tinyxml2.cpp)
  - `StrPair` in-place text collapsing with entity expansion
    (`StrPair::ParseText` / `CollapseWhitespace`)
  - BOM/encoding detection (`XMLUtil::ReadBOM`)
  - Recursion in `XMLNode::ParseDeep` / `XMLElement::ParseDeep`
  - Numeric conversion of attribute/text values (`QueryIntText` etc.)

## Dangerous sinks (audit checklist, checked 2026-12-28)
- [x] `memcpy` with input-derived length — two sites: `StrPair::SetStr`
      (length from `strlen` of an internal string) and entity expansion
      in `ParseText` (bounded 10-byte stack buffer, length returned by
      `GetCharacterRef`). Both are hypothesis sites for fuzzing.
- [x] `malloc` sized by input-derived count — allocation goes through
      `MemPoolT` arenas and `StrPair` buffers sized from input length;
      integer-overflow there needs very large inputs, out of campaign
      scope (64 KiB harness cap), noted as a limitation.
- [x] Array indexing with input-derived index — entity table lookup is
      by string compare, not index.
- [x] Pointer arithmetic with input-derived offset — the parser is a
      hand-rolled pointer walk (`Identify`, `ParseDeep`); every advance
      is a hypothesis site.
- [x] Signed/unsigned casts on length fields — `Parse(const char*,
      size_t)` narrows internally in places (`int` line numbers, pool
      sizes); campaign inputs are small, so this is audit-noted, not
      fuzz-proven.
- [x] Recursion depth driven by nesting — `ParseDeep` recurses per
      element level; deep-nesting stack use is a hypothesis.
- [x] Use after error-path free — `MemPoolT` owns nodes; `DeepCopy`
      and printer paths are exercised for lifetime bugs.
- [x] Integer overflow in offset+length — character-reference
      accumulation (`mult * digit`) is the classic site; fixed once
      already (CVE-2024-50614/50615, fixed in 10.1.0/11.0.0), so
      variants around it are a hypothesis.

## Hypotheses to test by fuzzing
1. A character reference near `UINT32_MAX` / above `0x10FFFF` reaches
   UTF-8 conversion with an out-of-range code point (variant of
   CVE-2024-50614/50615).
2. Entity expansion inside `COLLAPSE_WHITESPACE` text handling writes
   past the collapsed buffer (write pointer overtakes read pointer).
3. Embedded NUL bytes in explicit-length `Parse` desynchronise the
   pointer walk from the length bound.
4. Typed getters on extreme numeric strings (`1e999`, 2^64 boundaries)
   hit undefined behaviour in conversion.
5. Printer round-trip of a mutated tree (odd attribute/text content)
   reads or writes out of bounds, or produces output that crashes
   re-parse.
6. `DeepCopy` of a mutated tree corrupts pool ownership (double-free /
   use-after-free on document destruction).
7. Deeply nested elements exhaust the stack in `ParseDeep`.

## Harness plan
- Entry point: `harness.cpp` — `LLVMFuzzerTestOneInput` plus a
  standalone length-prefixed batch driver (local clang lacks libFuzzer
  runtimes, same constraint as Track A).
- Seed corpus: upstream `resources/*.xml` at the pinned commit plus
  five small seeds written for this lab (`seeds/`); provenance and
  hashes in `SEED_PROVENANCE.md`.
- Dictionary: `xml.dict` for libFuzzer use; the local mutator embeds
  the same tokens.
- Sanitizers: ASan (leak detection on) + UBSan, halt on error.
- Campaign budget: ~15 minutes wall, 4 workers, deterministic seed;
  coverage sampled separately with a gcov build over regenerated
  inputs (labelled as a sample, not campaign-total coverage).

## Disclosure plan
- Security contact: no `SECURITY.md` in the repo at selection time.
  OSS-Fuzz lists the maintainer as primary contact
  (leethomason@gmail.com); GitHub private vulnerability reporting /
  security advisories are the other channel (a GHSA was used for a
  parsing fix in 11.0.0). Any real finding goes there first, privately.
- Embargo expectation: publish nothing about a real unpatched bug —
  no reproducer, no details — until upstream fixes it or agrees a
  timeline. Crash artifacts stay outside this repo until then.
- What is published here regardless: target choice, method, campaign
  statistics, and the outcome stated without exploit detail.
