#!/usr/bin/env python3
"""Local mutational fuzz campaign against the vuln parser.

Why not libFuzzer locally: the development machine's clang install lacks
the libFuzzer/ASan runtimes (linking -fsanitize=fuzzer fails), and AFL++
is not installed. So this campaign uses a deterministic Python
mutational fuzzer (fixed RNG seed) driving the gcc ASan/UBSan build of
the standalone target. The libFuzzer harness in harness/ runs in CI,
where clang runtimes exist. Numbers produced here are from THIS engine.

Mutations are structure-aware half the time (record type / length /
first payload bytes, interesting integer values) and raw byte mutations
the rest. Inputs are pre-generated in batches with the seeded RNG and
executed in parallel; results are processed in generation order, so the
input stream is deterministic for a given seed (the number executed in
a time-boxed run depends on machine speed).

Crash = exit code outside {0, 2} with an ASan/UBSan report on stderr.
Unique crashes are deduplicated by triage.cluster_key (bug class +
top-3 frame function names).

Usage:
  python3 campaigns/run_campaign.py --seconds 240 --seed 20261228 \
      --out campaigns/results-2026-12-28
"""
import argparse
import concurrent.futures
import json
import os
import random
import struct
import subprocess
import sys
import time
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "triage"))
sys.path.insert(0, ROOT)
from common.hexio import read_hex_file, write_hex_file
import triage  # noqa: E402

INTERESTING_BYTES = [0, 1, 2, 3, 7, 8, 15, 16, 17, 31, 32, 63, 64, 127, 128, 255]
INTERESTING_I32 = [0, 1, -1, 2, 16, 1024, 1 << 20, (1 << 25) - 1, 1 << 25,
                   1 << 29, (1 << 31) - 1, -(1 << 31), 0x41414141]
RECORD_TYPES = [0x01, 0x10, 0x11, 0x12, 0x13, 0x7F]
MAX_INPUT = 512

ENV = dict(os.environ,
           ASAN_OPTIONS="abort_on_error=1:allocator_may_return_null=1:detect_leaks=0",
           UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")


def record_offsets(data: bytes):
    """Yield (header_off, type, payload_off, payload_len) for valid framing."""
    if len(data) < 8 or data[:4] != b"NPR1":
        return
    count = struct.unpack_from("<H", data, 6)[0]
    off = 8
    for _ in range(count):
        if off + 3 > len(data):
            return
        rtype = data[off]
        plen = struct.unpack_from("<H", data, off + 1)[0]
        if off + 3 + plen > len(data):
            return
        yield off, rtype, off + 3, plen
        off += 3 + plen


def mutate(rng: random.Random, seeds) -> bytes:
    data = bytearray(rng.choice(seeds))
    for _ in range(rng.randint(1, 4)):
        strategy = rng.random()
        recs = list(record_offsets(bytes(data)))
        if strategy < 0.55 and recs:
            # Structure-aware: hit a record's type, length, or payload head.
            hoff, _rtype, poff, plen = rng.choice(recs)
            choice = rng.random()
            if choice < 0.25:
                data[hoff] = rng.choice(RECORD_TYPES)
            elif choice < 0.45 and plen >= 1:
                # First payload byte: capacity / index / flags live here.
                data[poff] = rng.choice(INTERESTING_BYTES)
            elif choice < 0.65 and plen >= 4:
                # int32 field at payload start: element_count lives here.
                struct.pack_into("<i", data, poff, rng.choice(INTERESTING_I32))
            elif choice < 0.85:
                # Perturb payload length (kept within the buffer sometimes).
                new_len = max(0, plen + rng.choice([-8, -4, -1, 1, 4, 8, 32]))
                struct.pack_into("<H", data, hoff + 1, min(new_len, 0xFFFF))
            elif plen >= 2:
                pos = poff + rng.randrange(plen)
                data[pos] = rng.choice(INTERESTING_BYTES)
        elif strategy < 0.75 and len(data) > 8:
            # Raw byte mutation, biased past the header so magic survives.
            pos = rng.randrange(8, len(data))
            data[pos] = rng.choice(INTERESTING_BYTES) if rng.random() < 0.7 \
                else rng.randrange(256)
        elif strategy < 0.85 and len(seeds) > 1:
            # Splice: graft a record from another seed.
            other = rng.choice(seeds)
            other_recs = list(record_offsets(other))
            if other_recs and recs:
                o_hoff, _t, o_poff, o_plen = rng.choice(other_recs)
                graft = other[o_hoff:o_poff + o_plen]
                hoff, _t2, poff, plen = rng.choice(recs)
                data[hoff:poff + plen] = graft
        elif strategy < 0.93 and len(data) > 12:
            # Truncate.
            data = data[:rng.randrange(8, len(data))]
        else:
            # Insert random bytes.
            pos = rng.randrange(len(data) + 1)
            data[pos:pos] = bytes(rng.randrange(256)
                                  for _ in range(rng.randint(1, 8)))
        if len(data) > MAX_INPUT:
            data = data[:MAX_INPUT]
        if len(data) < 8:
            data = bytearray(rng.choice(seeds))
    return bytes(data)


def run_one(target: str, data: bytes):
    try:
        proc = subprocess.run([target, "-"], input=data, capture_output=True,
                              timeout=2, env=ENV)
    except subprocess.TimeoutExpired:
        return ("timeout", None)
    stderr = proc.stderr.decode("utf-8", errors="replace")
    if proc.returncode not in (0, 2) and (
            "AddressSanitizer" in stderr or "runtime error" in stderr):
        return ("crash", stderr)
    return ("ok", None)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", default=os.path.join(ROOT, "build", "parse_vuln"))
    ap.add_argument("--seconds", type=float, default=240)
    ap.add_argument("--max-executions", type=int, default=200000)
    ap.add_argument("--seed", type=int, default=20261228)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    seed_dir = os.path.join(ROOT, "corpus", "seeds")
    seeds = [read_hex_file(os.path.join(seed_dir, f))
             for f in sorted(os.listdir(seed_dir)) if f.endswith(".hex")]
    rng = random.Random(args.seed)

    crash_dir = os.path.join(args.out, "crashes")
    os.makedirs(crash_dir, exist_ok=True)

    executions = crashes = timeouts = 0
    unique = {}          # cluster_key -> info dict (first occurrence kept)
    unique_counts = Counter()
    start = time.monotonic()
    deadline = start + args.seconds

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        while time.monotonic() < deadline and executions < args.max_executions:
            batch_size = min(512, args.max_executions - executions)
            batch = [mutate(rng, seeds) for _ in range(batch_size)]
            results = list(pool.map(lambda d: run_one(args.target, d), batch))
            executions += len(batch)
            for data, (status, stderr) in zip(batch, results):
                if status == "timeout":
                    timeouts += 1
                elif status == "crash":
                    crashes += 1
                    parsed = triage.parse_report(stderr)
                    key = triage.cluster_key(parsed)
                    unique_counts[key] += 1
                    if key not in unique:
                        slug = triage.cluster_hash(parsed)
                        write_hex_file(os.path.join(crash_dir, f"{slug}.hex"), data)
                        with open(os.path.join(crash_dir, f"{slug}.txt"), "w") as fh:
                            fh.write(stderr)
                        unique[key] = {
                            "cluster_hash": slug,
                            "bug_class": triage.classify_bug(parsed),
                            "top_frame": parsed["top_frame"],
                            "frames": parsed["frames"][:3],
                            "summary": parsed["summary"],
                            "first_input_size": len(data),
                            "first_seen_at_execution": executions,
                        }
            elapsed = time.monotonic() - start
            print(f"[{elapsed:6.1f}s] executions={executions} crashes={crashes} "
                  f"unique={len(unique)} timeouts={timeouts}", flush=True)

    duration = time.monotonic() - start
    summary = {
        "engine": "python-mutational (deterministic, seeded) driving gcc "
                  "ASan/UBSan build; NOT libFuzzer/AFL++ (unavailable locally)",
        "target": os.path.relpath(args.target, ROOT),
        "seed": args.seed,
        "workers": args.workers,
        "duration_seconds": round(duration, 2),
        "executions": executions,
        "executions_per_second": round(executions / duration, 1),
        "crash_inputs": crashes,
        "timeouts": timeouts,
        "unique_crashes": len(unique),
        "unique": [
            {**info, "count": unique_counts[key]}
            for key, info in sorted(unique.items())
        ],
    }
    with open(os.path.join(args.out, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
