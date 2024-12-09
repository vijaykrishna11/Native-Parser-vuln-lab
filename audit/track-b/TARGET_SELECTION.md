# Track B Target Selection (evidence, 2026-12-28)

## In plain words

Track A practised on a parser built for this lab, with bugs planted on
purpose. Track B points the same tools at a real, widely used open
source parser. The honest catch: the famous parsers are already fuzzed
around the clock by Google's OSS-Fuzz, so re-running the exact same
test they run would prove little. The useful move is to find a part of
a real parser that the existing fuzzing does **not** exercise, and fuzz
that. That is what was chosen here.

## Candidates checked against the criteria

Criteria are in [`../track-b-target-selection.md`](../track-b-target-selection.md).
All three shortlist candidates turned out to be in OSS-Fuzz already;
the deciding factor was therefore *which entry points remain
under-fuzzed*, plus build simplicity and disclosure channel.

| | libexif | miniz | **TinyXML2 (chosen)** |
|---|---|---|---|
| Latest release | 0.6.26 (2026-04-14, security release) | 3.1.2 | **11.0.0** (2025-03-15) |
| Maintenance | Active (commits Dec 2026) | Active (commits Nov 2026) | Active (master commits May 2026, incl. security-review fixes) |
| License | LGPL-2.1 | MIT | zlib-style (permissive) |
| Size | ~15k LOC C + makernote handlers | ~8k LOC C amalgamation | 3,029-line `tinyxml2.cpp` + 2,384-line header |
| Build here | autotools, heavier | CMake/amalgamation, easy | **single .cpp, trivial ASan/UBSan build** |
| OSS-Fuzz coverage | 2 targets: parse + dump all tags/makernotes + save + fix | Many targets (inflate, zip read/write/validate, checksum, …) via `tests/ossfuzz.sh` + CIFuzz | **2 targets only: `Parse(const char*)` and `LoadFile()`** |
| Under-fuzzed surface | Little: dump/save/makernote already covered | Little: zip + inflate both covered | **Explicit-length parse (embedded NULs), whitespace collapsing, typed getters, printer round-trip, DeepCopy — none exercised by OSS-Fuzz targets** |
| Disclosure channel | `SECURITY.md`: GitHub advisories or maintainer email — clearest of the three | No security policy found; OSS-Fuzz contact is a downstream user | No `SECURITY.md`; OSS-Fuzz primary contact is the maintainer; GHSA used previously (11.0.0 notes) |

Sources checked directly: each project's repository (tags, license
file, `SECURITY.md` presence, recent commits) and the OSS-Fuzz project
directories (`projects/libexif`, `projects/miniz`, `projects/tinyxml2`
in google/oss-fuzz, including the actual fuzzer sources).

## Decision

**TinyXML2 11.0.0** (commit `9148bdf719e997d1f474be6bcc7943881046dba1`),
fuzzed through a harness that deliberately covers the surfaces its
OSS-Fuzz targets miss. libexif had the clearest disclosure policy but
its parse/dump/save path is already saturated and its build is the
heaviest; miniz is saturated across both inflate and zip. TinyXML2's
gap is concrete and demonstrable from the fuzzer sources, its build is
one file, and a harness covering new surface is a contribution-shaped
artifact even if no bug is found.

Honest limits of this choice: plain `Parse` of ordinary documents is
heavily fuzzed upstream, so a memory bug in the core walk is unlikely
to fall to a 15-minute local campaign; the realistic outcomes are a
clean campaign with real coverage numbers, a robustness/DoS-class
observation, or — least likely — a bug in the under-fuzzed surfaces.
All three are reported as-is.
