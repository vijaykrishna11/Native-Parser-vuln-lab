#!/usr/bin/env python3
"""Master test runner: v1 regression suite + every expansion module.
One documented command: `make test-all` (or python3 tests/run_all.py
after `make all`). Each module actually runs; counts below are the
modules' own reported check totals."""
import os, subprocess, sys, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STEPS = [
    ("v1 regression suite (33 checks)", ["python3", "tests/run_tests.py"], 33),
    ("static-analysis variant rules", ["python3", "static-analysis/variant_rules.py", "--evaluate"], 1),
    ("differential vs oracle (3000 inputs)", ["python3", "differential/run_differential.py", "--executions", "3000"], 1),
    ("reverse-engineering recovery", ["python3", "reverse-engineering/analyze.py"], 1),
    ("binary mitigations", ["python3", "reverse-engineering/mitigations.py"], 1),
    ("sandbox (6 checks)", ["python3", "sandbox/test_sandbox.py"], 6),
    ("service + protocol fuzz (6 checks)", ["python3", "service/fuzz_service.py"], 6),
    ("detection evaluation", ["python3", "detection/evaluate.py"], 1),
    ("identity attack-path", ["python3", "identity/attack_path.py"], 1),
    ("ai-security guardrails", ["python3", "ai-security/guardrails.py"], 1),
    ("sbom generation", ["python3", "sdl/sbom.py"], 1),
    ("secret scan", ["python3", "sdl/secret_scan.py"], 1),
    ("tls audit (4 cases)", ["python3", "crypto/tls_audit.py"], 4),
]
def main():
    failures, total_checks, start = [], 0, time.monotonic()
    for name, cmd, checks in STEPS:
        print(f"\n=== {name} ===", flush=True)
        proc = subprocess.run(cmd, cwd=ROOT)
        total_checks += checks
        if proc.returncode != 0:
            failures.append(name)
            print(f"FAIL: {name} (rc={proc.returncode})")
    elapsed = time.monotonic() - start
    print(f"\n{'='*60}\n{len(STEPS)-len(failures)}/{len(STEPS)} module gates passed; "
          f"{total_checks} counted checks; {elapsed:.0f}s")
    if failures:
        print("FAILURES:", ", ".join(failures)); return 1
    print("ALL PASS")
    return 0
if __name__ == "__main__":
    sys.exit(main())
