# Detection engineering + security data analytics

Telemetry schema (one JSON object per service event): `ts`, `event`
(parse/auth_failure/oversize_frame/rate_limited/truncated_frame/
connection_timeout/...), `src`, `bytes`, `verdict`
(ok/reject/contained), `worker_rc`, `latency_ms`.

`rules.py` implements six windowed detections; `evaluate.py` measures
per-rule precision/recall on labelled 5-second windows from real
service runs (`fixtures/`, captured by `service/fuzz_service.py`).
`sigma-rules.yml` and `queries.kql` are SOC translations
(Sigma/Sentinel KQL) — config-only, not run locally. Honest limit:
fixtures are one benign + one attack scenario from this lab, so
window counts are small; this proves the pipeline, not production
detection efficacy. Results: `results/summary.json`.
