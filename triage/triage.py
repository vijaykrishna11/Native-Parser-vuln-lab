#!/usr/bin/env python3
"""Crash-triage tool for ASan/UBSan reports.

Parses sanitizer reports, clusters crashes by a normalized stack hash
(bug class + top frame function names, addresses stripped), and
classifies the bug class from the sanitizer summary text alone.

The classifier deliberately does NOT look at frame/function names, so it
can be evaluated against ground-truth labels derived independently
(in this lab: which planted-bug handler a minimized reproducer triggers).

Usage:
  python3 triage/triage.py <report.txt> [more reports...]
  python3 triage/triage.py --dir campaigns/results-2026-12-28/crashes
  python3 triage/triage.py --evaluate triage/labels.json --dir <crashes>

--evaluate expects a JSON file mapping report filename -> expected bug
class, and prints exact-match accuracy plus per-class precision/recall.
"""
import argparse
import hashlib
import json
import os
import re
import sys
from collections import Counter, defaultdict

ASAN_RE = re.compile(r"ERROR: AddressSanitizer: ([a-z0-9\-]+)")
ACCESS_RE = re.compile(r"\b(READ|WRITE) of size (\d+)")
UBSAN_RE = re.compile(r"runtime error: (.+)")
FRAME_RE = re.compile(r"#\d+ 0x[0-9a-f]+ in ([A-Za-z_][A-Za-z0-9_]*)")
SUMMARY_RE = re.compile(r"SUMMARY: (?:AddressSanitizer|UndefinedBehaviorSanitizer): (.+)")


def parse_report(text: str) -> dict:
    """Extract structured fields from one sanitizer report."""
    asan = ASAN_RE.search(text)
    access = ACCESS_RE.search(text)
    ubsan = UBSAN_RE.search(text)
    summary = SUMMARY_RE.search(text)
    frames = FRAME_RE.findall(text)
    return {
        "sanitizer": "address" if asan else ("undefined" if ubsan else None),
        "asan_error": asan.group(1) if asan else None,
        "access": access.group(1) if access else None,
        "access_size": int(access.group(2)) if access else None,
        "ubsan_error": ubsan.group(1).strip() if ubsan else None,
        "summary": summary.group(1).strip() if summary else None,
        "frames": frames,
        "top_frame": frames[0] if frames else None,
    }


def classify_bug(parsed: dict) -> str:
    """Classify bug class from sanitizer summary/access only (no frames)."""
    err = parsed.get("asan_error") or ""
    ub = (parsed.get("ubsan_error") or "").lower()
    if "use-after-free" in err:
        return "use-after-free"
    if "heap-buffer-overflow" in err:
        if parsed.get("access") == "WRITE":
            return "heap-buffer-overflow"
        if parsed.get("access") == "READ":
            return "out-of-bounds-read"
        return "heap-buffer-overflow"
    if "stack-buffer-overflow" in err:
        return "stack-buffer-overflow"
    if "insufficient space for an object" in ub:
        # UBSan object-size check (gcc catches some OOB accesses this way
        # before ASan does): load = OOB read, store = OOB write.
        return "out-of-bounds-write" if ub.startswith("store") \
            else "out-of-bounds-read"
    if err == "unknown-crash":
        # ASan cannot classify accesses far outside any allocation; in
        # practice a WRITE here is a heap overflow that overshot the
        # redzone. Heuristic, documented as such.
        if parsed.get("access") == "WRITE":
            return "heap-buffer-overflow"
        if parsed.get("access") == "READ":
            return "out-of-bounds-read"
        return "unknown-crash"
    if "signed integer overflow" in ub:
        return "signed-integer-overflow"
    if "unsigned integer overflow" in ub:
        return "unsigned-integer-overflow"
    if ub:
        return "undefined-behavior"
    if err:
        return err
    return "unknown"


def cluster_key(parsed: dict) -> str:
    """Normalized cluster key: bug class + top-3 frame function names."""
    bug = classify_bug(parsed)
    frames = ",".join(parsed.get("frames", [])[:3])
    return f"{bug}|{frames}"


def cluster_hash(parsed: dict) -> str:
    return hashlib.sha1(cluster_key(parsed).encode()).hexdigest()[:12]


def triage_reports(paths):
    rows = []
    for path in paths:
        with open(path, "r", errors="replace") as fh:
            parsed = parse_report(fh.read())
        parsed["file"] = os.path.basename(path)
        parsed["bug_class"] = classify_bug(parsed)
        parsed["cluster"] = cluster_hash(parsed)
        rows.append(parsed)
    return rows


def evaluate(rows, labels: dict) -> dict:
    """Exact-match accuracy + per-class precision/recall vs ground truth."""
    total = correct = 0
    tp, fp, fn = Counter(), Counter(), Counter()
    details = []
    for row in rows:
        expected = labels.get(row["file"])
        if expected is None:
            continue
        total += 1
        predicted = row["bug_class"]
        ok = predicted == expected
        correct += ok
        if ok:
            tp[expected] += 1
        else:
            fp[predicted] += 1
            fn[expected] += 1
        details.append({"file": row["file"], "expected": expected,
                        "predicted": predicted, "correct": ok})
    per_class = {}
    for cls in sorted(set(tp) | set(fp) | set(fn)):
        precision = tp[cls] / (tp[cls] + fp[cls]) if tp[cls] + fp[cls] else 0.0
        recall = tp[cls] / (tp[cls] + fn[cls]) if tp[cls] + fn[cls] else 0.0
        per_class[cls] = {"precision": round(precision, 3),
                          "recall": round(recall, 3),
                          "support": tp[cls] + fn[cls]}
    return {
        "total": total,
        "correct": correct,
        "accuracy": round(correct / total, 3) if total else None,
        "per_class": per_class,
        "details": details,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("reports", nargs="*", help="sanitizer report .txt files")
    ap.add_argument("--dir", help="directory containing report .txt files")
    ap.add_argument("--evaluate", help="JSON file: report filename -> expected bug class")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    args = ap.parse_args()

    paths = list(args.reports)
    if args.dir:
        paths += sorted(os.path.join(args.dir, f) for f in os.listdir(args.dir)
                        if f.endswith(".txt"))
    if not paths:
        ap.error("no reports given")

    rows = triage_reports(paths)
    clusters = defaultdict(list)
    for row in rows:
        clusters[row["cluster"]].append(row["file"])

    result = {"reports": rows,
              "clusters": {k: v for k, v in sorted(clusters.items())}}
    if args.evaluate:
        with open(args.evaluate) as fh:
            labels = json.load(fh)
        result["evaluation"] = evaluate(rows, labels)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for row in rows:
            print(f"{row['file']}: class={row['bug_class']} "
                  f"cluster={row['cluster']} top_frame={row['top_frame']} "
                  f"summary={row['summary']}")
        print(f"\n{len(rows)} reports -> {len(clusters)} clusters")
        if "evaluation" in result:
            ev = result["evaluation"]
            print(f"evaluation: {ev['correct']}/{ev['total']} correct "
                  f"(accuracy {ev['accuracy']})")
            for cls, m in ev["per_class"].items():
                print(f"  {cls}: precision={m['precision']} "
                      f"recall={m['recall']} support={m['support']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
