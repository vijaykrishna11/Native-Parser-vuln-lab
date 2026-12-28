#!/usr/bin/env python3
"""Minimize unique crash inputs from a campaign and install regressions.

For each unique crash in <campaign>/crashes/*.hex, delta-minimize the
input while preserving the exact dedup key (bug class + top-3 frames)
on the vuln parser: try removing chunks (halving down to single bytes),
then zeroing bytes. The minimized input is verified to still crash the
vuln parser with the same key and to NOT crash the fixed parser
(graceful exit 0/2, no sanitizer report). Verified reproducers are
written to tests/regressions/<bug-class>.hex (one per bug class; if a
class has multiple clusters, the smallest reproducer wins) and a
minimized.json manifest is written into the campaign directory.

Ground-truth labels for triage evaluation come from the handler frame
in the crash report (which planted bug fired), independent of the
triage classifier, which only reads the sanitizer summary text.

Usage:
  python3 campaigns/minimize.py campaigns/results-2026-12-28
"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "triage"))
import triage  # noqa: E402
sys.path.insert(0, ROOT)
from common.hexio import read_hex_file, write_hex_file

ENV = dict(os.environ,
           ASAN_OPTIONS="abort_on_error=1:allocator_may_return_null=1:detect_leaks=0",
           UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")

# Which planted bug each handler contains (ground truth for evaluation).
HANDLER_TO_BUG = {
    "handle_blob": "heap-buffer-overflow",
    "handle_index": "out-of-bounds-read",
    "handle_lifetime": "use-after-free",
    "handle_alloc": "signed-integer-overflow",
}


def run(target: str, data: bytes):
    proc = subprocess.run([target, "-"], input=data, capture_output=True,
                          timeout=5, env=ENV)
    return proc.returncode, proc.stderr.decode("utf-8", errors="replace")


def crash_key(target: str, data: bytes):
    rc, stderr = run(target, data)
    if rc in (0, 2):
        return None, stderr
    if "AddressSanitizer" not in stderr and "runtime error" not in stderr:
        return None, stderr
    return triage.cluster_key(triage.parse_report(stderr)), stderr


def crashes_fixed_clean(fixed: str, data: bytes) -> bool:
    rc, stderr = run(fixed, data)
    return rc in (0, 2) and "AddressSanitizer" not in stderr \
        and "runtime error" not in stderr


def minimize(target: str, data: bytes, want_key: str) -> bytes:
    def preserves(candidate: bytes) -> bool:
        if len(candidate) < 8:
            return False
        key, _ = crash_key(target, candidate)
        return key == want_key

    # Chunk removal, halving chunk size down to 1.
    chunk = max(1, len(data) // 2)
    while chunk >= 1:
        i = 0
        while i < len(data):
            candidate = data[:i] + data[i + chunk:]
            if len(candidate) >= 8 and preserves(candidate):
                data = candidate
            else:
                i += chunk
        chunk //= 2
    # Byte zeroing (simplifies field values without changing length).
    for i in range(len(data)):
        if data[i] != 0:
            candidate = data[:i] + b"\x00" + data[i + 1:]
            if preserves(candidate):
                data = candidate
    # Structure-aware shrink: drop whole records / shrink payloads while
    # fixing up record_count and payload_len, which raw byte removal
    # cannot do without breaking the framing.
    import struct as _struct

    def parse_records(buf):
        if len(buf) < 8 or buf[:4] != b"NPR1":
            return None
        count = _struct.unpack_from("<H", buf, 6)[0]
        recs, off = [], 8
        for _ in range(count):
            if off + 3 > len(buf):
                return None
            plen = _struct.unpack_from("<H", buf, off + 1)[0]
            if off + 3 + plen > len(buf):
                return None
            recs.append((buf[off], buf[off + 3:off + 3 + plen]))
            off += 3 + plen
        return recs

    def build(recs):
        out = bytearray(b"NPR1" + _struct.pack("<BBH", 1, 0, len(recs)))
        for rtype, payload in recs:
            out += _struct.pack("<BH", rtype, len(payload)) + payload
        return bytes(out)

    recs = parse_records(data)
    if recs:
        improved = True
        while improved:
            improved = False
            for i in range(len(recs)):
                candidate = build(recs[:i] + recs[i + 1:])
                if len(candidate) >= 8 and preserves(candidate):
                    recs = recs[:i] + recs[i + 1:]
                    improved = True
                    break
            if improved:
                continue
            for i, (rtype, payload) in enumerate(recs):
                for new_len in range(len(payload) - 1, -1, -1):
                    trial = list(recs)
                    trial[i] = (rtype, payload[:new_len])
                    candidate = build(trial)
                    if preserves(candidate):
                        recs = trial
                        improved = True
                        break
                if improved:
                    break
        structured = build(recs)
        if len(structured) < len(data) and preserves(structured):
            data = structured
    return data


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    campaign = sys.argv[1]
    crash_dir = os.path.join(campaign, "crashes")
    vuln = os.path.join(ROOT, "build", "parse_vuln")
    fixed = os.path.join(ROOT, "build", "parse_fixed")
    regressions = os.path.join(ROOT, "tests", "regressions")
    os.makedirs(regressions, exist_ok=True)

    manifest = []
    labels = {}
    best_by_class = {}
    for name in sorted(os.listdir(crash_dir)):
        if not name.endswith(".hex"):
            continue
        original = read_hex_file(os.path.join(crash_dir, name))
        key, stderr = crash_key(vuln, original)
        if key is None:
            print(f"{name}: no longer crashes, skipping")
            continue
        parsed = triage.parse_report(stderr)
        handler = next((f for f in parsed["frames"] if f in HANDLER_TO_BUG), None)
        expected = HANDLER_TO_BUG.get(handler, "unknown")
        minimized = minimize(vuln, original, key)
        min_key, min_stderr = crash_key(vuln, minimized)
        fixed_clean = crashes_fixed_clean(fixed, minimized)
        entry = {
            "source_crash": name,
            "cluster_key": key,
            "handler": handler,
            "expected_bug_class": expected,
            "original_size": len(original),
            "minimized_size": len(minimized),
            "minimized_still_crashes_vuln_same_key": min_key == key,
            "minimized_clean_on_fixed": fixed_clean,
            "minimized_hex": minimized.hex(),
        }
        manifest.append(entry)
        print(f"{name}: {expected} via {handler}, "
              f"{len(original)} -> {len(minimized)} bytes, "
              f"vuln_crash={min_key == key}, fixed_clean={fixed_clean}")
        if min_key == key and fixed_clean:
            prev = best_by_class.get(expected)
            if prev is None or len(minimized) < prev[0]:
                best_by_class[expected] = (len(minimized), minimized, min_stderr)

    for bug_class, (_size, data, stderr) in sorted(best_by_class.items()):
        reg_path = os.path.join(regressions, f"{bug_class}.hex")
        write_hex_file(reg_path, data)
        report_name = f"{bug_class}.txt"
        with open(os.path.join(regressions, report_name), "w") as fh:
            fh.write(stderr)
        labels[report_name] = bug_class
        print(f"regression: tests/regressions/{bug_class}.hex ({len(data)} bytes)")

    with open(os.path.join(campaign, "minimized.json"), "w") as fh:
        json.dump(manifest, fh, indent=2)
    with open(os.path.join(ROOT, "triage", "labels.json"), "w") as fh:
        json.dump(labels, fh, indent=2, sort_keys=True)
    print(f"wrote {campaign}/minimized.json and triage/labels.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
