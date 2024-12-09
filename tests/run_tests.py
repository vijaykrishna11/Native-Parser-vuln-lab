#!/usr/bin/env python3
"""Regression tests for the NPR1 lab parsers.

  * Every seed in corpus/seeds/ parses OK (exit 0) on BOTH parsers.
  * Every minimized crash in tests/regressions/*.hex crashes the vuln
    parser with a sanitizer report, and is handled cleanly by the fixed
    parser (exit 0 or graceful reject 2, no sanitizer report).
  * Malformed framing (bad magic, truncated header/record) is rejected
    gracefully by both parsers.

Run via `make test` (builds first) or directly after `make`.
Exit code 0 = all pass, 1 = failure.
"""
import os
import subprocess
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.hexio import read_hex_file

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VULN = os.path.join(ROOT, "build", "parse_vuln")
FIXED = os.path.join(ROOT, "build", "parse_fixed")
ENV = dict(os.environ,
           ASAN_OPTIONS="abort_on_error=1:allocator_may_return_null=1:detect_leaks=0",
           UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")

failures = []
checks = 0


def run(target: str, data: bytes):
    proc = subprocess.run([target, "-"], input=data, capture_output=True,
                          timeout=5, env=ENV)
    return proc.returncode, proc.stderr.decode("utf-8", errors="replace")


def is_sanitizer_crash(rc: int, stderr: str) -> bool:
    return rc not in (0, 2) and (
        "AddressSanitizer" in stderr or "runtime error" in stderr)


def check(name: str, condition: bool, detail: str = "") -> None:
    global checks
    checks += 1
    status = "PASS" if condition else "FAIL"
    print(f"[{status}] {name}" + (f" -- {detail}" if detail and not condition else ""))
    if not condition:
        failures.append(name)


def main() -> int:
    for target in (VULN, FIXED):
        if not os.path.exists(target):
            print(f"missing {target}; run `make` first")
            return 1

    seed_dir = os.path.join(ROOT, "corpus", "seeds")
    for name in sorted(os.listdir(seed_dir)):
        if not name.endswith(".hex"):
            continue
        data = read_hex_file(os.path.join(seed_dir, name))
        for label, target in (("vuln", VULN), ("fixed", FIXED)):
            rc, stderr = run(target, data)
            check(f"seed {name} parses OK on {label}",
                  rc == 0 and not is_sanitizer_crash(rc, stderr),
                  f"rc={rc} stderr={stderr[:200]}")

    reg_dir = os.path.join(ROOT, "tests", "regressions")
    regressions = sorted(f for f in os.listdir(reg_dir) if f.endswith(".hex"))
    check("at least one regression reproducer exists", len(regressions) > 0)
    for name in regressions:
        data = read_hex_file(os.path.join(reg_dir, name))
        rc, stderr = run(VULN, data)
        check(f"regression {name} crashes vuln with sanitizer report",
              is_sanitizer_crash(rc, stderr), f"rc={rc}")
        rc, stderr = run(FIXED, data)
        check(f"regression {name} handled cleanly by fixed",
              rc in (0, 2) and not is_sanitizer_crash(rc, stderr),
              f"rc={rc} stderr={stderr[:200]}")

    malformed = {
        "empty input": b"",
        "bad magic": b"XXXX\x01\x00\x00\x00",
        "truncated header": b"NPR1\x01",
        "record count without records": b"NPR1\x01\x00\x05\x00",
        "truncated record payload": b"NPR1\x01\x00\x01\x00\x01\x40\x00short",
    }
    for name, data in malformed.items():
        for label, target in (("vuln", VULN), ("fixed", FIXED)):
            rc, stderr = run(target, data)
            check(f"malformed ({name}) rejected gracefully by {label}",
                  rc == 2 and not is_sanitizer_crash(rc, stderr),
                  f"rc={rc} stderr={stderr[:200]}")

    print(f"\n{checks - len(failures)}/{checks} checks passed")
    if failures:
        print("FAILURES:", ", ".join(failures))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
