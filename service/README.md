# Parser service (cloud/platform security operations)

TCP service wrapping the sandboxed fixed parser: length-prefixed
frames, constant-time token auth, max-frame/timeout/rate/concurrency
limits, JSON telemetry per request. `fuzz_service.py` runs control
tests + a 400-frame deterministic protocol fuzz and captures labelled
benign/attack telemetry fixtures for `detection/`. TLS is handled in
`crypto/` (validation audit); terminating TLS in this lab server is a
documented next step, not claimed. Results: `results/summary.json`.
