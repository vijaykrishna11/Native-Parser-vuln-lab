#!/usr/bin/env python3
"""Sandbox tests + overhead measurement. Builds hardened fixed-parser
worker and a vuln-parser worker (to prove crash containment), then:
valid parses, malformed rejects, vuln crash contained (parent survives,
exit 3), blocked open() fails EPERM, 1 GiB alloc fails, spin killed.
Overhead: median wall time per input, sandboxed vs plain CLI, N=100."""
import json, os, statistics, subprocess, sys, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from common.hexio import read_hex_file
BUILD = os.path.join(ROOT, "build"); os.makedirs(BUILD, exist_ok=True)
HARD = ["-O2", "-fPIE", "-pie", "-fstack-protector-all", "-D_FORTIFY_SOURCE=2",
        "-Wl,-z,relro,-z,now", "-I" + os.path.join(ROOT, "lab/include")]

def build(name, parser):
    out = os.path.join(BUILD, name)
    subprocess.run(["gcc"] + HARD + [os.path.join(ROOT, parser),
                    os.path.join(ROOT, "sandbox/worker.c"), "-o", out], check=True)
    return out

def run(binary, data=b"", args=()):
    p = subprocess.run([binary] + list(args), input=data, capture_output=True, timeout=10)
    return p.returncode, p.stdout.decode().strip()

def main():
    fixed = build("sandbox_fixed", "lab/fixed/npr.c")
    vuln = build("sandbox_vuln", "lab/vuln/npr.c")
    seed = read_hex_file(os.path.join(ROOT, "corpus/seeds/seed_multi.hex"))
    # Crash containment input: BLOB overflow corrupts heap metadata,
    # the following 60000-byte TEXT allocation then faults in the child
    # (non-ASan build; the 14-byte ASan regression lands in malloc slack
    # without a sanitizer, verified during development).
    import struct as _s
    def _rec(t, payload): return _s.pack("<BH", t, len(payload)) + payload
    crash = (b"NPR1" + _s.pack("<BBH", 1, 0, 2)
             + _rec(0x10, bytes([1]) + b"A" * 1000) + _rec(0x01, b"A" * 60000))
    checks = []
    def check(name, cond, detail=""):
        checks.append({"name": name, "pass": bool(cond), "detail": detail})
        print(f"[{'PASS' if cond else 'FAIL'}] {name} {detail if not cond else ''}")
    rc, out = run(fixed, seed);  check("valid input parses in sandbox", rc == 0 and out == "OK", f"rc={rc} {out}")
    rc, out = run(fixed, b"XXXX"); check("malformed rejected in sandbox", rc == 2, f"rc={rc} {out}")
    rc, out = run(vuln, crash);  check("vuln crash contained by parent", rc == 3 and "CONTAINED" in out, f"rc={rc} {out}")
    rc, out = run(fixed, args=("--selftest-blocked",)); check("seccomp blocks open() with EPERM", rc == 42, f"rc={rc} {out}")
    rc, out = run(fixed, args=("--selftest-alloc",));   check("RLIMIT_AS blocks 1 GiB alloc", rc == 42, f"rc={rc} {out}")
    t0 = time.monotonic(); rc, out = run(fixed, args=("--selftest-spin",))
    check("spin killed (RLIMIT_CPU/watchdog)", rc == 3 and time.monotonic() - t0 < 5, f"rc={rc} {out}")
    # Overhead vs plain fixed CLI (ASan build from make, else note).
    plain = os.path.join(BUILD, "parse_fixed")
    overhead = None
    if os.path.exists(plain):
        def median_ms(binary, n=100):
            times = []
            for _ in range(n):
                t = time.monotonic()
                subprocess.run([binary, "-"] if binary == plain else [binary],
                               input=seed, capture_output=True)
                times.append((time.monotonic() - t) * 1000)
            return statistics.median(times)
        sb, pl = median_ms(fixed), median_ms(plain)
        overhead = {"inputs": 100, "sandboxed_median_ms": round(sb, 3),
                    "plain_cli_asan_median_ms": round(pl, 3),
                    "note": "plain CLI is the ASan/UBSan build; sandbox worker is hardened non-ASan, so this bounds fork+seccomp cost, not a like-for-like parser race"}
        print("overhead:", json.dumps(overhead))
    result = {"checks": checks, "passed": sum(c["pass"] for c in checks),
              "total": len(checks), "overhead": overhead,
              "seccomp": "raw BPF allowlist installed in child (PR_SET_NO_NEW_PRIVS + SECCOMP_SET_MODE_FILTER); blocked-open self-test is the evidence it is enforced"}
    out = os.path.join(ROOT, "sandbox/results/summary.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as fh: json.dump(result, fh, indent=2)
    print(f"{result['passed']}/{result['total']} sandbox checks passed")
    return 0 if result["passed"] == result["total"] else 1

if __name__ == "__main__":
    sys.exit(main())
