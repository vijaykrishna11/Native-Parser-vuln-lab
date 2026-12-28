# Native Parser Vulnerability Research Lab

[![CI](https://github.com/vijaykrishna11/Native-Parser-vuln-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/vijaykrishna11/Native-Parser-vuln-lab/actions/workflows/ci.yml)
[![CodeQL](https://github.com/vijaykrishna11/Native-Parser-vuln-lab/actions/workflows/codeql.yml/badge.svg)](https://github.com/vijaykrishna11/Native-Parser-vuln-lab/actions/workflows/codeql.yml)
![checks](https://img.shields.io/badge/master%20gate-58%20checks-brightgreen)
![track-b](https://img.shields.io/badge/Track%20B-TinyXML2%2011.0.0-blue)
![licence](https://img.shields.io/badge/licence-MIT-lightgrey)

**What this is:** one complete, working example of securing a small
native C program that opens untrusted files — finding its bugs the way
an attacker would, fixing them, containing the damage if a bug slips
through, detecting attacks in logs, controlling who can reach what,
and running the whole thing through a secure development process.
It covers the main areas of the security engineering lifecycle —
offensive research, mitigation, detection and response, identity,
cloud/platform, AI security, application security/SDL, and supply
chain — with code, tests, and measured results for each.

![Animated walkthrough: an untrusted record file is fuzzed until crashes appear, crashes are triaged into four traps and patched, then the parser runs inside a sandbox service with detection alarms; below, the same loop runs on the real TinyXML2 parser](docs/assets/walkthrough.svg)

> **Interactive version:** open [`docs/walkthrough.html`](docs/walkthrough.html)
> in a browser for a clickable step-by-step tour with screenshots.

## In plain words

Imagine a **mailroom clerk** whose job is opening packages sent by
strangers. Some packages are booby-trapped: one is labelled "small box"
but contains far more than fits, one asks the clerk to read a page that
doesn't exist, one gets shredded and then read anyway. If the clerk is
careless, a trapped package can hurt them or let the sender take over
the mailroom. In software, that clerk is a **parser** — the part of a
program that opens files other people made — and this project is about
protecting one.

- **Fuzzing** = sending the clerk thousands of deliberately malformed
  packages (35,328 in our test) and watching which ones make them
  crash. Each crash points at a real weakness.
- **Sanitizers (ASan/UBSan)** = giving the clerk X-ray glasses that
  shout the exact moment a package makes them reach outside the box,
  instead of silently getting hurt.
- **Triage** = sorting 5,083 crash-causing packages into 4 distinct
  traps, shrinking each to the smallest example that still springs it
  (13–15 bytes), and writing up exactly why it works.
- **The fix** = teaching the clerk to check every label before opening
  anything, and keeping the trapped packages as permanent tests.
- **Sandbox** = making the clerk open packages alone in an isolated
  room with no keys, no phone, and a strict size limit — so even a
  successful trap harms nobody else. We proved the room holds: the
  clerk can't open the filing cabinet, can't grab a giant box, and a
  crash stays in the room.
- **Detection** = security cameras and alarms: every package opening
  is logged, and rules watch for attack patterns. Our alarms caught
  3 of 4 attack scenarios with zero false alarms on normal mail.
- **Identity / attack paths** = mapping who holds keys to which rooms.
  We showed a stranger could reach the customer records in 3 hops
  through borrowed keys, and listed 5 key-policy mistakes to fix.
- **AI security** = making sure a chatbot assistant can't be tricked
  by a note hidden in a package into handing over keys or secrets.
  Our guardrails blocked every trick in the 24-case test set.
- **SDL / supply chain** = the building's safety process: a written
  threat list, an inventory of every part used (we use zero third-party
  runtime parts), and automatic checks that no passwords were left
  lying around in the code.

## End-to-end walkaround

### The researcher journey (find → fix → contain → detect)

| Step | What happens | See it |
|---|---|---|
| 1. Fuzz | 35,328 malformed record files against the vulnerable parser under ASan/UBSan: 5,083 crash inputs, 0 timeouts. | ![Fuzz campaign measured results](docs/assets/campaign-results.png) |
| 2. Triage + patch | Crashes cluster into exactly the 4 planted bug classes, minimized to 13–15 bytes. Same reproducer: vulnerable parser crashes, fixed parser rejects cleanly. | ![Vulnerable vs fixed parser on the same reproducer](docs/assets/cli-vuln-vs-fixed.png) |
| 3. Contain | The fixed parser serves traffic only inside a seccomp + rlimits sandbox worker, behind token auth and frame/rate limits. Live demo responses below are real. | ![Parser service live demo](docs/assets/service-demo.png) |
| 4. Detect | Six windowed rules watch the JSON telemetry: 0 benign false positives, attack windows detected (Sigma/KQL config-only). | ![Detection rules measured metrics](docs/assets/detection-metrics.png) |
| 5. Real target | Track B repeats the loop on TinyXML2 11.0.0 surfaces its OSS-Fuzz targets miss: 1,144,800 executions, 0 crashes, none claimed. | ![Track B TinyXML2 campaign results](docs/assets/track-b-results.png) |
| 6. Gate | Every module re-verified by one command, and again in CI with libFuzzer + CodeQL. | ![make test-all master gate, real run](docs/assets/test-all.png) |

*Screenshots are rendered from live runs and measured result files of
this repository (real service responses, campaign/detection JSON, and a
real `make test-all` run; captured 2026-12-28).*

## Honest scope

> **The four bugs in `lab/vuln/` are planted training targets**,
> labelled in source — not discoveries in any real product. This
> project proves the *method* end-to-end (find → triage → fix →
> contain → detect); it does not claim real-world vulnerability
> discovery, Windows/kernel exploitation, or production SOC
> experience. The identity estate and AI test set are synthetic.
> KQL/Sigma/CodeQL/Semgrep files are config-only translations of
> rules measured locally. The same loop has also been run on a real
> open-source parser ("Track B", TinyXML2 11.0.0): 1,144,800
> executions, no crash found, none claimed — see
> [`audit/track-b/`](audit/track-b/).

## How it fits together

```mermaid
flowchart LR
    A[Untrusted file] --> B[TCP service<br/>auth, rate/frame limits]
    B --> C[Sandboxed worker<br/>seccomp + rlimits]
    C --> D[Fixed C parser]
    B --> E[JSON telemetry]
    E --> F[Detection rules<br/>Sigma / KQL]
    F --> G[IR runbook]
    H[Fuzzer + sanitizers] --> I[Vuln parser<br/>planted bugs]
    I --> J[Triage: 4 unique crashes]
    J --> K[Findings + patches<br/>+ regression tests]
    K --> D
    L[Identity attack-path model] --> B
    M[AI guardrails] --> B
    N[SDL: threat model, SBOM,<br/>secret scan, CI/CodeQL] --> D
```

## Security lifecycle coverage

Full version with remaining gaps: [`docs/ROLE_MAP.md`](docs/ROLE_MAP.md).

| Security area | Module | Evidence | In plain words |
|---|---|---|---|
| Offensive research / vulnerability research | [`lab/`](lab/), [`harness/`](harness/), [`campaigns/`](campaigns/), [`findings/`](findings/), [`triage/`](triage/), [`reverse-engineering/`](reverse-engineering/) | 35,328 fuzz execs, 4 unique crashes, 13–15-byte reproducers, triage 4/4 | Sending trapped packages until the clerk crashes, then explaining each trap |
| Mitigation & hardening | [`sandbox/`](sandbox/), [`differential/`](differential/), [`static-analysis/`](static-analysis/) | Containment 6/6, differential 3,000 inputs 100% agreement, variant rules precision/recall 1.0 | The isolated room, a second careful clerk to cross-check, and searching for similar traps |
| Detection engineering / SOC | [`detection/`](detection/), [`service/`](service/) telemetry | 6 rules, 0 false-positive benign windows, 3/4 attack windows detected | Cameras and alarms that catch attacks without crying wolf |
| Incident response | [`ir/`](ir/) | Runbook + tabletop exercise, gaps recorded | The written plan for "a trap just went off — now what?" |
| Identity & access | [`identity/`](identity/) | Internet→customer records in 3 hops, 5 policy findings | Mapping who holds which keys and where a stranger can walk |
| Cloud / platform security | [`service/`](service/), [`sandbox/`](sandbox/), [`crypto/`](crypto/) | 400-frame protocol fuzz, 0 crashes/hangs; TLS audit 4/4 | The front desk checks ID, limits package size/rate, and verifies certificates |
| AI security / red-teaming | [`ai-security/`](ai-security/) | 24 synthetic cases, precision/recall 1.0, false-positive rate 0.0 | Stopping a chatbot assistant from being tricked into leaking or acting |
| AppSec / SDL | [`sdl/`](sdl/), [`static-analysis/`](static-analysis/), [`.github/`](.github/) | STRIDE model, 13-requirement traceability, CodeQL/Semgrep configs | The safety checklist every change must pass before shipping |
| Security data / KQL | [`detection/`](detection/), [`identity/`](identity/) queries | KQL for auth bursts, contained crashes, identity misuse | Search queries that find attacks hiding in millions of log lines |
| Supply-chain security | [`sdl/`](sdl/) SBOM + secret scan, Dependabot | SPDX SBOM, 0 third-party runtime deps, secret scan clean | An inventory of every part used, and checking no keys were left in the code |
| Crypto / platform trust | [`crypto/`](crypto/) | Valid cert accepted; self-signed, wrong-host, expired rejected (4/4) | Checking ID badges properly — fake, wrong-name, and expired all turned away |

## Modules and verified metrics

Every number below comes from an actual run; results files live in
each module. Reproduce all of it with `make test-all`.

| Module | What it does | Verified metric | In plain words |
|---|---|---|---|
| [`lab/`](lab/) | C parser, vulnerable + fixed versions | Fixed parser 98.98% gcov line coverage (98 lines) | The clerk, before and after training |
| [`harness/`](harness/) + [`campaigns/`](campaigns/) | Fuzz harness, dictionary, seeds, campaign runner | 35,328 executions in 240.21 s (147.1/s), 5,083 crash inputs, 0 timeouts | Thousands of trapped packages, timed and counted |
| [`findings/`](findings/) + [`triage/`](triage/) | Crash clustering, minimization, per-bug reports | 4 unique crashes, reproducers 13–15 bytes, triage classification 4/4 | Sorting crashes into 4 traps with smallest examples |
| [`reverse-engineering/`](reverse-engineering/) | Stripped-binary format recovery, mitigations check | Magic/type/checksum recovered and oracle-verified; hardened build has PIE/NX/full-RELRO/canary/FORTIFY, unhardened has none | Figuring out a mystery package's format from its remains |
| [`sandbox/`](sandbox/) | seccomp + rlimits + no-new-privs worker | 6/6 checks; median ~11.6 ms/input sandboxed | The isolated room, proven to hold |
| [`differential/`](differential/) | C parser vs memory-safe Python reference | 3,000 inputs, 100% accept/reject agreement | Two clerks must agree on every package |
| [`static-analysis/`](static-analysis/) | Variant-analysis rules, CodeQL/Semgrep configs | Precision/recall 1.0 on labelled files, 0 findings on fixed code | Searching the whole building for copies of a known trap |
| [`service/`](service/) | TCP service: token auth, limits, JSON telemetry | 400 protocol-fuzz frames, 0 crashes/hangs, 6/6 checks | The front desk under a flood of weird packages |
| [`detection/`](detection/) | Windowed detection rules, Sigma/KQL | 0 benign false positives, 3/4 attack windows detected | Alarms tuned to catch attacks, not normal mail |
| [`ir/`](ir/) | Incident runbook + tabletop | Exercise completed, gaps recorded | Practising the emergency plan before a real emergency |
| [`identity/`](identity/) | Attack-path graph, least-privilege checker | 3-hop path to customer records, 5 policy findings | Key map showing how a stranger reaches the vault |
| [`ai-security/`](ai-security/) | Prompt-injection + MCP tool-permission guardrails | 24 cases, precision/recall 1.0, FPR 0.0 | The assistant refuses trick notes every time in testing |
| [`sdl/`](sdl/) | STRIDE model, traceability, SBOM, secret scan | 13 requirements traced, 0 third-party runtime deps, scan clean | Safety process and parts inventory, checked automatically |
| [`crypto/`](crypto/) | TLS certificate-validation audit | 4/4 (valid accepted; self-signed/wrong-host/expired rejected) | Badge checks that turn away fakes |
| [`audit/track-b/`](audit/track-b/) | Real-target fuzzing: TinyXML2 11.0.0 surfaces its OSS-Fuzz targets miss (explicit-length parse, whitespace modes, typed getters, printer round-trip, DeepCopy) | 1,144,800 executions / 900 s, 0 crashes, 0 timeouts; sampled coverage 69.83% of tinyxml2.cpp lines | Same trapped-package test, now on a real mailroom — it held |
| [`tests/`](tests/) | Regression + master gate | `make test` 33/33; `make test-all` 13/13 module gates, 58 counted checks | Every trap kept as a permanent test |

Fuzzing engine note: the local campaign used a deterministic Python
mutational fuzzer driving a gcc ASan/UBSan build (clang libFuzzer
runtimes are absent locally, so no local libFuzzer numbers are
claimed). The libFuzzer harness runs in CI against the fixed parser.

## Findings (planted bugs, honestly labelled)

| # | Bug class | Trigger | Fix |
|---|---|---|---|
| [01](findings/01-heap-buffer-overflow.md) | Heap buffer overflow (write) | BLOB record, data longer than declared capacity | Validate `data_len <= capacity` before `memcpy` |
| [02](findings/02-out-of-bounds-read.md) | Out-of-bounds read | INDEX record, index beyond data length | Bounds-check index against `data_len` |
| [03](findings/03-use-after-free.md) | Use-after-free (read) | LIFETIME record, flag path frees then reads | Read before freeing on every path |
| [04](findings/04-signed-integer-overflow.md) | Signed integer overflow | ALLOC record, huge element count | Range-check count before multiplying |

Each finding has root cause (file:line), sanitizer evidence, campaign
counts (1,345 / 1,372 / 1,094 / 1,272 of 5,083 crash inputs),
minimized reproducer, variant analysis, and regression test.

<details>
<summary><b>Deep dive: why the sandbox proof is believable</b></summary>

The worker installs a raw seccomp-BPF allowlist plus rlimits and
`PR_SET_NO_NEW_PRIVS` before parsing. The 6/6 checks are adversarial,
not ceremonial: valid input parses, malformed input is rejected, the
vulnerable build's crash is contained by the parent, `open()` is
blocked with EPERM, a 1 GiB allocation is blocked by `RLIMIT_AS`, and
a spinning worker is killed. Median sandboxed overhead is ~11.6
ms/input (n=100). Evidence: [`sandbox/`](sandbox/).

</details>

<details>
<summary><b>Deep dive: campaign provenance (what engine, honestly)</b></summary>

Local campaigns (lab and Track B) used a deterministic seeded Python
mutational fuzzer driving gcc/g++ ASan/UBSan builds — clang libFuzzer
runtimes are absent locally, so no local coverage-guided numbers are
claimed. The libFuzzer harness runs in CI against the fixed parser.
Seeds, dictionaries, campaign JSON, and minimized reproducers are all
in-repo: [`campaigns/`](campaigns/), [`audit/track-b/`](audit/track-b/).

</details>

## Quickstart

```sh
make test-all        # build + v1 suite + every module gate (58 checks)
make test            # v1 regression suite only (33 checks)

# Run the parser service (build the sandbox worker first)
python3 sandbox/test_sandbox.py
python3 service/server.py --port 8765 --token lab-test-token

# Short fuzz campaign against the vulnerable parser
make all
python3 campaigns/run_campaign.py --seconds 60 --out /tmp/campaign

# libFuzzer harness (needs clang with libFuzzer/ASan runtimes; runs in CI)
make fuzz-libfuzzer
./build/fuzz_npr_fixed -max_total_time=60 corpus/seeds
```

Requirements: gcc, Python 3, openssl. All binary fixtures are stored
as `.hex` text (every tracked file is valid UTF-8); materialise with
`tools/materialize_hex.py`.

## Repo structure

```text
lab/ harness/ campaigns/ findings/ triage/   offense: fuzz, triage, patch
reverse-engineering/                          stripped-binary recovery, mitigations
sandbox/ differential/ static-analysis/       mitigation & hardening
service/ detection/ ir/                       platform ops, SOC, response
identity/ ai-security/                        IAM attack paths, agent guardrails
sdl/ crypto/ audit/ docs/                     SDL, supply chain, TLS, coverage map, visual tour
tests/run_all.py                              master gate (make test-all)
.github/                                      least-privilege CI, CodeQL, Dependabot
```

Target format: header `"NPR1" | version | reserved | record_count`,
then typed length-prefixed records (TEXT/BLOB/INDEX/LIFETIME/ALLOC).
Spec: [`lab/include/npr.h`](lab/include/npr.h).

## CI status

GitHub Actions runs the full `make test-all` suite plus a 60-second
libFuzzer campaign against the fixed parser on every push/PR, and
CodeQL analysis separately (badges at top). Dependabot watches action
versions. CI permissions are least-privilege (`contents: read`).

## Limitations and roadmap

- **Track B (done, clean):** TinyXML2 11.0.0 fuzzed through
  under-covered surfaces — 1,144,800 executions, 0 crashes
  ([`audit/track-b/`](audit/track-b/)). Strengthening it means
  coverage-guided libFuzzer/AFL++ runs for hours and offering the
  harness upstream; a clean 15-minute campaign is not proof of safety.
- **Windows phase:** PE analysis, WinDbg/Ghidra on own binaries,
  Windows mitigations (ASLR/DEP/CFG) — not claimed today.
- No Rust rewrite (no toolchain locally); Python reference parser is
  the memory-safe oracle. No Azure/Sentinel/Entra tenant access, so
  KQL/Sigma/identity work is modelled and measured locally.
- Detection fixtures are one benign + one attack scenario; identity
  estate and AI dataset are synthetic and labelled as such.
