# Security lifecycle coverage map

One end-to-end story: **securing a native parser service across the
security lifecycle** — find bugs offensively, mitigate systemically,
detect and respond, govern identity and blast radius, secure the
AI/agent layer, and run the SDL/supply-chain process around all of it.

Honest scope: bugs in `lab/vuln/` are planted training targets, the
identity estate and AI dataset are synthetic, and several SOC tools
(KQL/Sigma/CodeQL/Semgrep) are config-only translations measured via
local equivalents. Nothing here claims real-world vulnerability
discovery, Windows/kernel exploitation, or production SOC experience.

| Security area | Module(s) | Evidence (actual run) | Remaining gap |
|---|---|---|---|
| Offensive research / vulnerability research | lab/, harness/, campaigns/, findings/, triage/, reverse-engineering/, audit/track-b/ | 35,328 fuzz execs/240.21s, 4 unique crashes = 4 planted classes, 13–15B minimized reproducers, triage 4/4, stripped-binary format+checksum recovered & oracle-verified | Track B real-target campaign clean (TinyXML2 11.0.0, 1,144,800 execs, 0 crashes — no bug claimed); no Windows/kernel/WinDbg/Ghidra; lab bugs planted |
| Mitigation & hardening | lab/fixed, sandbox/, differential/, static-analysis/, reverse-engineering/mitigations.py | seccomp+rlimits containment 6/6, differential 3,000 inputs 100% agreement, variant rules P/R 1.0 on labelled set, hardened-vs-unhardened readelf table | No Rust rewrite (no toolchain); no kernel mitigations (CFG/CET) |
| Detection engineering / SOC | detection/, service/ telemetry | 6 windowed rules on real benign/attack fixtures, 0 benign-window FPs, 3/4 attack windows detected by ≥1 rule; Sigma+KQL translations | Small fixture set; KQL/Sigma not run in Sentinel/Sigma engine |
| Incident response | ir/RUNBOOK.md | Runbook + tabletop with gaps recorded | Paper exercise only; no real incident, no paging/SOAR |
| Identity & access | identity/ | Blast radius + shortest paths (internet→customer records in 3 hops; contributor→owner), 5 policy findings | Synthetic estate; no Entra ID/Azure tenant access |
| Cloud/platform security ops | service/, sandbox/, crypto/ | Auth/rate/frame limits, 400-frame protocol fuzz 0 crashes/hangs, TLS audit 4/4 | Lab TCP service; no Azure/AKS/WAF; TLS termination in server is next step |
| AI security & AI red-teaming | ai-security/ | Injection + MCP tool-permission guardrails, 24 synthetic cases P/R/FPR = 1.0/1.0/0.0 | Pattern-based, small synthetic set; no live LLM red-team |
| Application security / SDL | sdl/, static-analysis/, .github/ | STRIDE model, 13-requirement traceability, CodeQL/Semgrep configs, least-privilege CI | CodeQL/Semgrep CI-only, not run locally |
| Security data engineering & KQL | detection/queries.kql, identity/queries.kql, telemetry schema | KQL for auth bursts, contained crashes, reject spikes, latency p95, identity misuse | No ADX/Sentinel workspace to execute against |
| Supply-chain security | sdl/sbom.py, sdl/secret_scan.py, dependabot | SPDX-JSON SBOM (0 third-party runtime deps), secret scan clean | No signing/SLSA provenance; actions pinned to major, not SHA |
| GRC / compliance awareness | sdl/ (mapping only) | SDL/SSDF-style practice mapping, requirements traceability | No audit/certification claimed or attempted |
| Crypto / platform trust | crypto/ | CA/self-signed/wrong-host/expired validation 4/4 with openssl | No HSM/TPM/attestation; lab CA only |

## How to verify everything
`make test-all` runs v1 (33 checks) plus every module gate and
regenerates the results files cited above.
