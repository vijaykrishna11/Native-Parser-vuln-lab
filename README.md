# Native Parser Vulnerability Research Lab

Flagship security project: **securing a native C parser service
end-to-end across the Microsoft security lifecycle** — offensive
vulnerability research (MORSE), systemic mitigation, detection/IR,
identity blast-radius, AI/agent guardrails, SDL and supply-chain
controls, each with code, tests actually run, and measured results.
Role-by-role mapping with honest gaps: [`docs/ROLE_MAP.md`](docs/ROLE_MAP.md).

**Honest scope, up front:** the four bugs in `lab/vuln/` are *planted
training targets*, labelled in source — not discoveries in any real
product. The identity estate and AI dataset are synthetic. KQL, Sigma,
CodeQL and Semgrep artefacts are config-only translations; the rules
they mirror are measured locally. Track B (same loop on a real
open-source parser, responsible disclosure) is prepared in `audit/`.

## Verify everything (one command)

```sh
make test-all   # v1 regression suite + every module gate
```

## Measured results (all from actual local runs, results in-repo)

**Offense (MORSE vuln research)** — `campaigns/`, `findings/`, `triage/`
- 35,328 fuzz executions in 240.21 s (147.1 exec/s, deterministic
  Python mutational fuzzer driving gcc ASan/UBSan; libFuzzer runs in
  CI — clang runtimes are absent locally, so no local libFuzzer
  numbers are claimed) → 5,083 crash inputs → **4 unique crashes**,
  exactly the 4 planted classes (heap overflow, OOB read,
  use-after-free, signed integer overflow)
- Minimized reproducers 13–15 bytes, verified crash-vuln/pass-fixed;
  triage classification 4/4; `make test` **33/33**; gcov line coverage
  of fixed parser **98.98%** of 98 lines
- Reverse engineering: stripped mystery binary's magic, record type,
  FNV-1a parameters and XOR mask recovered from objdump/readelf
  evidence and **oracle-verified** (constructed file accepted,
  corrupted checksum rejected) — `reverse-engineering/`

**Mitigation (green team)** — `sandbox/`, `differential/`, `static-analysis/`
- Seccomp-BPF allowlist + rlimits + no-new-privs worker: **6/6**
  checks (crash contained, `open()` blocked EPERM, 1 GiB alloc
  blocked, spin killed); median ~11.4 ms/input sandboxed
- Differential testing vs memory-safe Python oracle: **3,000 inputs,
  100% accept/reject agreement**, 0 mismatches
- Variant-analysis rules: precision/recall **1.0** on labelled files
  (4 planted patterns flagged, 0 findings on fixed/cli/harness)
- Binary hardening verified by readelf: PIE/NX/full-RELRO/canary/
  FORTIFY on hardened build, all absent unhardened

**Service, detection, IR** — `service/`, `detection/`, `ir/`
- TCP parser service (token auth, frame/rate/timeout/concurrency
  limits, JSON telemetry): **400-frame protocol fuzz, 0 crashes/hangs**,
  6/6 control checks incl. contained crash at service layer
- 6 detection rules on real benign/attack telemetry fixtures:
  **0 false-positive benign windows**, 3/4 attack windows detected;
  Sigma + KQL translations included (config-only)
- IR runbook + tabletop exercise with gaps recorded, not hidden

**Identity, AI security, SDL/supply chain, crypto**
- Attack-path model: internet → parser → workload identity →
  customer records (3 hops); contributor → owner escalation;
  5 least-privilege policy findings — `identity/`
- AI guardrails (prompt injection + MCP tool permissions):
  24 synthetic cases, precision/recall **1.0**, FPR **0.0** — `ai-security/`
- STRIDE model, 13-requirement traceability, SPDX-JSON SBOM
  (**0 third-party runtime dependencies**), secret scan clean — `sdl/`
- TLS validation audit: valid CA cert accepted; self-signed,
  wrong-host, expired rejected — **4/4** — `crypto/`

## The target format (NPR1)

```
Header:  "NPR1" | uint8 version=1 | uint8 reserved | uint16 record_count
Record:  uint8 type | uint16 payload_len | payload[payload_len]
```
Record types TEXT/BLOB/INDEX/LIFETIME/ALLOC; the last four carry the
planted bugs in `lab/vuln/` and validations in `lab/fixed/`.
Spec: `lab/include/npr.h`. All binary fixtures are stored as `.hex`
text (every tracked file is valid UTF-8); materialise with
`tools/materialize_hex.py`.

## Layout

```
lab/ harness/ campaigns/ findings/ triage/   offense: fuzz, triage, patch
reverse-engineering/                          stripped-binary recovery, mitigations
sandbox/ differential/ static-analysis/       mitigation & hardening
service/ detection/ ir/                       platform ops, SOC, response
identity/ ai-security/                        IAM attack paths, agent guardrails
sdl/ crypto/ audit/ docs/                     SDL, supply chain, TLS, role map
tests/run_all.py                              master gate (make test-all)
.github/                                      least-privilege CI, CodeQL, Dependabot
```

## Limitations

Planted bugs prove the loop, not discovery against hardened real
code — Track B is where that gets tested. No Windows/kernel,
Ghidra/WinDbg, Rust, or production SOC/Azure claims are made; each
module README states its own limits, and `docs/ROLE_MAP.md` lists the
remaining gap per role family.
