# Security requirements traceability (SDL)

| # | Requirement | Module | Test / evidence |
|---|---|---|---|
| SR-1 | Parser must never read/write OOB on any input | lab/fixed | make test 33/33; campaign regressions; differential 3000 inputs |
| SR-2 | Crashes must be contained to a disposable child | sandbox/ | sandbox/test_sandbox.py containment check |
| SR-3 | Worker syscalls allowlisted; no new privileges | sandbox/ | blocked-open self-test (EPERM) |
| SR-4 | Resource exhaustion bounded (CPU/mem/frame/rate) | sandbox/, service/ | alloc/spin self-tests; oversize + rate-limit checks |
| SR-5 | Only authenticated clients may submit frames | service/ | wrong-token check; auth-failure detection |
| SR-6 | Every request emits structured telemetry | service/, detection/ | fixtures from real runs; rule evaluation |
| SR-7 | Variant patterns hunted after each bug | static-analysis/ | precision/recall on labelled files |
| SR-8 | Binary hardening verified, not assumed | reverse-engineering/mitigations.py | readelf table hardened vs unhardened |
| SR-9 | Identity blast radius known; escalation paths flagged | identity/ | attack-path + policy findings |
| SR-10 | Agent tool use least-privilege + approval-gated | ai-security/ | guardrail evaluation 24 cases |
| SR-11 | No secrets in repo; SBOM generated | sdl/ | secret_scan clean; sbom.spdx.json |
| SR-12 | TLS validation rejects bad certs | crypto/ | local CA/self-signed/wrong-host/expired tests |
| SR-13 | CI least-privilege, fuzz gate on fixed parser | .github/workflows | permissions blocks; libFuzzer job (CI-only) |
