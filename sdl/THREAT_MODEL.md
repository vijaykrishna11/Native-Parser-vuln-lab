# STRIDE threat model: NPR1 parser service

Assets: host integrity, customer records reachable via workload
identity, telemetry integrity, service availability, auth token.
Trust boundaries: internet -> service (untrusted frames); service ->
sandboxed worker (untrusted bytes, disposable child); worker identity
-> data stores (least privilege); CI -> repo/artifacts (supply chain).

| STRIDE | Threat | Mitigation in this repo | Evidence |
|---|---|---|---|
| Spoofing | Forged client / stolen token | Constant-time token auth; auth-failure detection | service/, detection/ |
| Tampering | Malformed frames corrupting parser memory | Fixed parser validation; sandbox containment; differential oracle | lab/fixed, sandbox/, differential/ |
| Repudiation | Denied attack origin | Structured JSON telemetry per request; KQL hunt queries | service/, detection/queries.kql |
| Information disclosure | OOB read leaking memory; identity overreach to customer data | Bounds checks; blast-radius analysis; least-privilege checker | lab/fixed, identity/ |
| Denial of service | Oversize frames, slow loris, CPU/alloc exhaustion | Frame cap, timeouts, rate limit, rlimits, watchdog | service/, sandbox/ |
| Elevation of privilege | Parser bug -> host; contributor -> owner via role assignment | seccomp allowlist + no-new-privs; escalation-action policy checks | sandbox/, identity/ |

Residual risks (honest): token auth is lab-grade (no mTLS/OAuth in the
server itself); planted-bug lab does not prove the fixed parser has no
other bugs (fuzz + differential reduce, not eliminate, that risk);
single-host deployment, no WAF/edge controls modelled.
