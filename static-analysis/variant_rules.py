#!/usr/bin/env python3
"""Variant-analysis rules engine for the NPR1 lab bug classes.

Lightweight, dependency-free static checks that look for the *pattern*
of each planted bug class in C source, so the same class can be hunted
across a codebase after one instance is found (variant analysis).
This is intentionally not a compiler-grade analyser: rules are
function-scoped pattern checks with explicit guard recognition, and
their precision/recall is measured on labelled files in this repo
(lab/vuln = 4 positives, lab/fixed + cli + harness = negatives).
CodeQL/Semgrep equivalents for CI live beside this file (config-only,
not run locally: neither tool is installed on the dev machine).
"""
import json, os, re, sys

RULES = []

def rule(rule_id, bug_class, description):
    def deco(fn):
        RULES.append({"id": rule_id, "bug_class": bug_class,
                      "description": description, "fn": fn})
        return fn
    return deco

def functions(src):
    """Yield (name, start_line, body) for top-level C functions (approx)."""
    for m in re.finditer(r"(?m)^(?:__attribute__\(\(noinline\)\)\s*)?(?:static\s+)?"
                         r"(?:int|void|uint16_t|int32_t|size_t)\s+(\w+)\s*\([^;]*\)\s*\{", src):
        depth, i = 1, m.end()
        while i < len(src) and depth:
            depth += {"{": 1, "}": -1}.get(src[i], 0); i += 1
        yield m.group(1), src[:m.start()].count("\n") + 1, src[m.end():i]

@rule("NPR-SA-001", "heap-buffer-overflow",
      "memcpy length not checked against destination allocation capacity")
def _blob(name, line, body):
    alloc = re.search(r"malloc\(\s*(\w+)", body)
    copy = re.search(r"memcpy\(\s*\w+,\s*\w+,\s*(\w+)\s*\)", body)
    if alloc and copy and alloc.group(1) != copy.group(1):
        guard = re.search(rf"{copy.group(1)}\s*>\s*{alloc.group(1)}|"
                          rf"{alloc.group(1)}\s*<\s*{copy.group(1)}", body)
        if not guard:
            return f"memcpy length '{copy.group(1)}' never compared to allocation size '{alloc.group(1)}'"
    return None

@rule("NPR-SA-002", "out-of-bounds-read",
      "attacker-controlled index used without bounds check")
def _index(name, line, body):
    idx = re.search(r"uint8_t\s+(\w+)\s*=\s*payload\[0\]", body)
    if idx:
        var = idx.group(1)
        use = re.search(rf"\w+\[{var}\]", body)
        guard = re.search(rf"{var}\s*>=\s*\w+|{var}\s*<\s*\w+\s*\)", body)
        if use and not guard:
            return f"index '{var}' from payload[0] used in array access with no bounds check"
    return None

@rule("NPR-SA-003", "use-after-free",
      "buffer read after free on some path in the same function")
def _uaf(name, line, body):
    for m in re.finditer(r"free\(\s*(\w+)\s*\)\s*;", body):
        var = m.group(1)
        after = body[m.end():]
        # A later read of var[...] with no intervening reassignment.
        use = re.search(rf"\b{var}\s*\[", after)
        reassign = re.search(rf"\b{var}\s*=(?!=)", after[:use.start()] if use else "")
        if use and not reassign:
            return f"'{var}' is read after free({var}) in {name}()"
    return None

@rule("NPR-SA-004", "signed-integer-overflow",
      "signed multiplication for allocation size without overflow check")
def _alloc(name, line, body):
    m = re.search(r"int32_t\s+(\w+)\s*=\s*\w+\s*\*\s*[\w]+", body)
    if m and "malloc" in body:
        if "__builtin_mul_overflow" not in body and not re.search(
                r"count\s*>\s*\w+|count\s*<=\s*0", body):
            return f"signed 32-bit size computation '{m.group(1)}' with no range/overflow check"
    return None

def scan_file(path):
    src = open(path, encoding="utf-8").read()
    # Strip comments: the planted-bug comments describe the missing
    # checks in words and must not count as guards.
    src = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), src, flags=re.S)
    src = re.sub(r"//.*", "", src)
    findings = []
    for fname, start, body in functions(src):
        for r in RULES:
            msg = r["fn"](fname, start, body)
            if msg:
                findings.append({"rule": r["id"], "bug_class": r["bug_class"],
                                 "file": path, "function": fname,
                                 "line": start, "message": msg})
    return findings

# Labelled evaluation set: (path, expected bug classes)
LABELLED = [
    ("lab/vuln/npr.c", ["heap-buffer-overflow", "out-of-bounds-read",
                        "use-after-free", "signed-integer-overflow"]),
    ("lab/fixed/npr.c", []),
    ("lab/cli/main.c", []),
    ("harness/fuzz_npr.c", []),
]

def evaluate(root):
    rows, tp, fp, fn = [], 0, 0, 0
    for rel, expected in LABELLED:
        found = scan_file(os.path.join(root, rel))
        got = sorted(f["bug_class"] for f in found)
        tp += len(set(got) & set(expected))
        fp += len(set(got) - set(expected))
        fn += len(set(expected) - set(got))
        rows.append({"file": rel, "expected": sorted(expected),
                     "found": got, "findings": found})
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    return {"labelled_files": rows, "true_positives": tp,
            "false_positives": fp, "false_negatives": fn,
            "precision": precision, "recall": recall}

def main(argv):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if "--evaluate" in argv:
        result = evaluate(root)
        out = os.path.join(root, "static-analysis", "results", "evaluation.json")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "w") as fh: json.dump(result, fh, indent=2)
        for row in result["labelled_files"]:
            print(f"{row['file']}: expected={row['expected']} found={row['found']}")
        print(f"precision={result['precision']:.3f} recall={result['recall']:.3f} "
              f"TP={result['true_positives']} FP={result['false_positives']} FN={result['false_negatives']}")
        ok = result["precision"] == 1.0 and result["recall"] == 1.0
        print("PASS static-analysis evaluation" if ok else "FAIL static-analysis evaluation")
        return 0 if ok else 1
    for path in argv[1:]:
        for f in scan_file(path):
            print(f"{f['file']}:{f['line']} {f['rule']} {f['bug_class']}: {f['message']}")
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
