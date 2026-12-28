# Incident response runbook: parser crash / suspected exploitation

## Detection triggers
- `parser-crash-contained` detection fires (sandbox child died), or
- auth-failure burst / oversize frames / reject spike from one source.

## First 30 minutes
1. **Contain:** rate-limit or block the source at the edge; if crashes
   repeat, take the parser service out of rotation (the sandbox means
   a crash alone is not host compromise — verify, don't assume).
2. **Preserve:** snapshot telemetry JSONL, the offending input if
   captured, worker exit codes/signals, host process list, and recent
   deploy/config changes. Hash everything (SHA-256) before analysis.
3. **Scope:** query telemetry (KQL in `detection/queries.kql`) for the
   source IP, contained verdicts, auth failures, and any successful
   parse of unusual size in the prior 24 h.
4. **Classify:** contained crash + no persistence/egress = attempted
   exploitation, service impact only. Any sign of sandbox escape
   (unexpected syscalls, child processes, outbound connections) =
   treat host as compromised: isolate, image, rebuild from known-good.

## Analysis
5. Reproduce offline: run the captured input against vuln/fixed/sandbox
   builds; triage with `triage/triage.py`; check variant patterns with
   `static-analysis/variant_rules.py`.
6. Determine bug class and whether the fixed parser is affected; if a
   new bug in fixed code: patch, add regression `.hex`, add detection
   rule, fuzz the patched build before redeploy.

## Recovery & lessons
7. Redeploy patched + hardened build; confirm CI fuzz + differential
   suites pass; watch contained/auth detections for 24 h.
8. Blameless post-incident review within 5 business days: timeline,
   detection gaps, rule tuning, SDL requirement updates
   (`sdl/requirements-traceability.md`).

## Tabletop exercise (run 2026-12-28, paper exercise)
Scenario: "contained verdicts spike from one IP at 02:00; 20 minutes
later auth failures start from a second IP."
| Time | Inject | Expected action |
|---|---|---|
| T+0 | contained-crash alert | On-call acknowledges, checks sandbox containment held |
| T+10 | repeat crashes, same source | Edge-block source, preserve telemetry + inputs |
| T+20 | auth failures, second IP | Treat as coordinated; hunt both IPs in KQL |
| T+40 | input reproduces crash on fixed build in lab | Declare incident, patch path, regression test |
| T+90 | patch ready | CI fuzz/differential gate, staged redeploy, 24 h watch |
Gaps found in exercise: no automated input capture on contained
verdicts (add quarantined-input store); no paging integration for
detections (lab only). Both recorded as follow-ups, not claimed done.
