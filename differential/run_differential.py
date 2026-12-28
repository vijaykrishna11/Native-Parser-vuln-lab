#!/usr/bin/env python3
"""Differential fuzzing: C fixed parser vs Python reference oracle.

Deterministic (seeded) structured + mutated inputs; every input's
accept/reject decision from build/parse_fixed must equal the oracle's.
Any mismatch is saved and triaged in the results JSON. A mismatch
would mean the C parser and the spec-oracle disagree -- exactly the
class of logic bug sanitizers cannot see.
"""
import argparse, concurrent.futures, json, os, random, struct, subprocess, sys, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common.hexio import read_hex_file
import reference_parser

ENV = dict(os.environ, ASAN_OPTIONS="abort_on_error=1:detect_leaks=0",
           UBSAN_OPTIONS="halt_on_error=1")
TYPES = [0x01, 0x10, 0x11, 0x12, 0x13, 0x7F, 0x00, 0xFF]

def gen_input(rng):
    if rng.random() < 0.5:  # structured
        recs = []
        for _ in range(rng.randint(0, 4)):
            t = rng.choice(TYPES)
            if t == 0x10: payload = bytes([rng.choice([0,1,4,8,16,255])]) + bytes(rng.randrange(256) for _ in range(rng.randint(0,20)))
            elif t == 0x11: payload = bytes([rng.choice([0,1,3,7,8,255])]) + bytes(rng.randrange(256) for _ in range(rng.randint(0,12)))
            elif t == 0x12: payload = bytes([rng.choice([0,1,3])]) + bytes(rng.randrange(256) for _ in range(rng.randint(0,10)))
            elif t == 0x13: payload = struct.pack("<i", rng.choice([0,1,2,-1,1<<20,(1<<20)+1,1<<25,2**31-1,-2**31])) + b"data"
            else: payload = bytes(rng.randrange(256) for _ in range(rng.randint(0,24)))
            recs.append(struct.pack("<BH", t, len(payload)) + payload)
        return b"NPR1" + struct.pack("<BBH", rng.choice([1,1,1,2]), 0, len(recs)) + b"".join(recs)
    seed_dir = os.path.join(ROOT, "corpus", "seeds")
    seeds = [read_hex_file(os.path.join(seed_dir, f)) for f in sorted(os.listdir(seed_dir)) if f.endswith(".hex")]
    data = bytearray(rng.choice(seeds))
    for _ in range(rng.randint(1, 6)):
        if data: data[rng.randrange(len(data))] = rng.randrange(256)
    if rng.random() < 0.2 and len(data) > 4:
        data = data[:rng.randint(0, len(data))]
    return bytes(data)

def c_decision(data):
    p = subprocess.run([os.path.join(ROOT, "build", "parse_fixed"), "-"],
                       input=data, capture_output=True, timeout=5, env=ENV)
    if p.returncode == 0: return 0
    if p.returncode == 2: return -1
    return p.returncode  # crash/other: always a mismatch

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--executions", type=int, default=3000)
    ap.add_argument("--seed", type=int, default=20261228); args = ap.parse_args()
    rng = random.Random(args.seed)
    inputs = [gen_input(rng) for _ in range(args.executions)]
    start = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        c_results = list(pool.map(c_decision, inputs))
    elapsed = time.monotonic() - start
    mismatches, accepts = [], 0
    for data, c_rc in zip(inputs, c_results):
        py_rc, _ = reference_parser.parse(data)
        accepts += (py_rc == 0)
        if c_rc != py_rc:
            mismatches.append({"input_hex": data.hex(), "c_rc": c_rc, "oracle_rc": py_rc})
    result = {"engine": "deterministic structured+mutated inputs, seed %d" % args.seed,
              "executions": args.executions, "duration_seconds": round(elapsed, 2),
              "oracle_accepts": accepts, "oracle_rejects": args.executions - accepts,
              "mismatches": mismatches,
              "agreement_rate": (args.executions - len(mismatches)) / args.executions}
    out = os.path.join(ROOT, "differential", "results", "summary.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as fh: json.dump(result, fh, indent=2)
    print(f"executions={args.executions} accepts={accepts} rejects={args.executions-accepts} "
          f"mismatches={len(mismatches)} agreement={result['agreement_rate']:.4f} in {elapsed:.1f}s")
    print("PASS differential" if not mismatches else "FAIL differential: " + json.dumps(mismatches[:3]))
    return 0 if not mismatches else 1

if __name__ == "__main__":
    sys.exit(main())
