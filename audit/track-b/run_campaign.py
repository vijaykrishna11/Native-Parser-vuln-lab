#!/usr/bin/env python3
"""Track B mutational fuzz campaign driver (TinyXML2 harness).

Same pattern as campaigns/run_campaign.py: deterministic seeded Python
mutational fuzzer driving an ASan/UBSan standalone harness, because the
local clang lacks libFuzzer runtimes. Mutations are XML-aware half the
time (token insert/delete/duplicate, entity-reference numbers, quote and
angle-bracket flips) and raw byte mutations otherwise.

Executions are batched (length-prefixed stdin, see harness.cpp) for
speed. If a batch crashes or times out, its inputs are replayed one by
one to isolate the exact input; crash artifacts go to --crash-dir,
which must stay OUT of version control until triaged and, for a real
unpatched bug, disclosed upstream first.

Usage:
  python3 audit/track-b/run_campaign.py --target build/track-b/harness \
      --seeds build/track-b/seeds --seconds 900 --workers 4 \
      --crash-dir build/track-b/crashes --out build/track-b/results.json
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import random
import re
import struct
import subprocess
import sys
import time
from collections import Counter

TOKENS = [
    b"<", b">", b"</", b"/>", b"<?xml", b"?>", b"<!--", b"-->", b"<![CDATA[",
    b"]]>", b"<!DOCTYPE", b"<!ENTITY", b"&amp;", b"&lt;", b"&#", b"&#x",
    b";", b"\"", b"'", b"=", b" ", b"\t", b"\n", b"\x00", b"\xff\xfe",
    b"\xef\xbb\xbf", b"a", b"root", b"attr", b"true", b"false", b"1e999",
    b"-0", b"99999999999999999999999999", b"0xFFFFFFFFFFFFFFFF",
    b"&#x110000;", b"&#xD800;", b"&#0;", b"&#1114112;", b"%", b"[", b"]",
    b"SYSTEM", b"file:///etc/passwd", b"xmlns", b"xml:space",
]
INTERESTING = [0, 9, 10, 13, 32, 34, 38, 39, 47, 59, 60, 61, 62, 63, 91, 93,
               127, 128, 255]
MAX_INPUT = 8192
ENV = dict(os.environ,
           ASAN_OPTIONS="abort_on_error=1:allocator_may_return_null=1:"
                        "detect_leaks=1",
           UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")


def mutate(rng, seeds):
    data = bytearray(rng.choice(seeds))
    for _ in range(rng.randint(1, 6)):
        r = rng.random()
        if r < 0.45:  # token insert / replace
            tok = rng.choice(TOKENS)
            pos = rng.randrange(len(data) + 1) if data else 0
            if rng.random() < 0.5:
                data[pos:pos] = tok
            else:
                data[pos:pos + rng.randint(1, 8)] = tok
        elif r < 0.60 and len(data) > 4:  # delete a slice
            pos = rng.randrange(len(data))
            del data[pos:pos + rng.randint(1, 32)]
        elif r < 0.72 and len(data) > 4:  # duplicate a slice (nesting/depth)
            pos = rng.randrange(len(data))
            chunk = data[pos:pos + rng.randint(1, 64)]
            at = rng.randrange(len(data) + 1)
            data[at:at] = chunk * rng.randint(1, 8)
        elif r < 0.82 and len(seeds) > 1:  # splice two seeds
            other = rng.choice(seeds)
            a = rng.randrange(len(data) + 1) if data else 0
            b = rng.randrange(len(other) + 1) if other else 0
            data = data[:a] + bytearray(other[b:])
        elif r < 0.92 and data:  # interesting byte
            data[rng.randrange(len(data))] = rng.choice(INTERESTING)
        elif data:  # truncate
            data = data[:rng.randrange(len(data) + 1)]
        if len(data) > MAX_INPUT:
            data = data[:MAX_INPUT]
        if not data:
            data = bytearray(rng.choice(seeds))
    return bytes(data)


def frame(batch):
    return b"".join(struct.pack("<I", len(d)) + d for d in batch)


def run_batch(target, batch, timeout=30):
    try:
        p = subprocess.run([target], input=frame(batch),
                           capture_output=True, timeout=timeout, env=ENV)
    except subprocess.TimeoutExpired:
        return "timeout", ""
    if p.returncode != 0:
        return "crash", p.stderr.decode("utf-8", "replace")
    m = re.search(rb"executed=(\d+)", p.stdout)
    if not m or int(m.group(1)) != len(batch):
        return "crash", "batch accounting mismatch: " + \
            p.stdout.decode("utf-8", "replace") + \
            p.stderr.decode("utf-8", "replace")
    return "ok", ""


def run_single(target, data, timeout=5):
    try:
        p = subprocess.run([target], input=frame([data]),
                           capture_output=True, timeout=timeout, env=ENV)
    except subprocess.TimeoutExpired:
        return "timeout", ""
    if p.returncode != 0:
        return "crash", p.stderr.decode("utf-8", "replace")
    return "ok", ""


def crash_key(stderr):
    m = re.search(r"SUMMARY: (?:AddressSanitizer|UndefinedBehaviorSanitizer)"
                  r": ([^\n]+)", stderr)
    summary = m.group(1).strip() if m else "unknown"
    frames = re.findall(r"#\d+ 0x[0-9a-f]+ in ([^\s(]+)", stderr)
    return summary + " @ " + " > ".join(frames[:3]), summary, frames[:5]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", required=True)
    ap.add_argument("--seeds", required=True, help="directory of seed files")
    ap.add_argument("--seconds", type=float, default=900)
    ap.add_argument("--seed", type=int, default=20261228)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--batch", type=int, default=200)
    ap.add_argument("--crash-dir", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    seeds = []
    for name in sorted(os.listdir(args.seeds)):
        path = os.path.join(args.seeds, name)
        if os.path.isfile(path):
            with open(path, "rb") as fh:
                seeds.append(fh.read()[:MAX_INPUT])
    if not seeds:
        print("no seeds", file=sys.stderr)
        return 2
    os.makedirs(args.crash_dir, exist_ok=True)
    rng = random.Random(args.seed)
    executions = crash_inputs = timeouts = batches = 0
    unique = {}
    counts = Counter()
    start = time.monotonic()
    deadline = start + args.seconds
    with concurrent.futures.ThreadPoolExecutor(
            max_workers=args.workers) as pool:
        while time.monotonic() < deadline:
            jobs = []
            for _ in range(args.workers):
                batch = [mutate(rng, seeds) for _ in range(args.batch)]
                jobs.append((batch, pool.submit(run_batch, args.target,
                                                batch)))
            for batch, fut in jobs:
                status, stderr = fut.result()
                batches += 1
                executions += len(batch)
                if status == "ok":
                    continue
                # Isolate: replay individually (crash or timeout batch).
                for data in batch:
                    s2, e2 = run_single(args.target, data)
                    if s2 == "timeout":
                        timeouts += 1
                        key = "timeout"
                        summary, frames = "timeout", []
                    elif s2 == "crash":
                        crash_inputs += 1
                        key, summary, frames = crash_key(e2)
                    else:
                        continue
                    counts[key] += 1
                    if key not in unique:
                        slug = hashlib.sha256(
                            key.encode()).hexdigest()[:16]
                        with open(os.path.join(args.crash_dir,
                                               slug + ".bin"), "wb") as fh:
                            fh.write(data)
                        with open(os.path.join(args.crash_dir,
                                               slug + ".txt"), "w") as fh:
                            fh.write(e2)
                        unique[key] = {"slug": slug, "summary": summary,
                                       "frames": frames,
                                       "input_size": len(data),
                                       "first_seen_at_execution": executions}
            elapsed = time.monotonic() - start
            print(f"[{elapsed:7.1f}s] execs={executions} "
                  f"crash_inputs={crash_inputs} unique={len(unique)} "
                  f"timeouts={timeouts}", flush=True)
    duration = time.monotonic() - start
    summary = {
        "engine": "python-mutational (deterministic, seeded, XML-aware) "
                  "driving g++ ASan/UBSan standalone harness; "
                  "NOT libFuzzer/AFL++ (unavailable locally)",
        "target_binary": args.target,
        "seed": args.seed, "workers": args.workers, "batch": args.batch,
        "seed_files": len(seeds),
        "duration_seconds": round(duration, 2),
        "executions": executions,
        "executions_per_second": round(executions / duration, 1),
        "batches": batches,
        "crash_inputs": crash_inputs,
        "timeout_inputs": timeouts,
        "unique_crashes": len(unique),
        "unique": [{"key": k, "count": counts[k], **v}
                   for k, v in unique.items()],
    }
    with open(args.out, "w") as fh:
        json.dump(summary, fh, indent=2)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
