#!/usr/bin/env python3
"""Secret-scanning over tracked/present repo files (supply-chain/SDL).
Specific high-confidence patterns only; documented synthetic fixtures
are allowlisted with justification. Must report clean to pass."""
import json, os, re, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATTERNS = {
    "aws-access-key": r"AKIA[0-9A-Z]{16}",
    "github-token": r"gh[pousr]_[A-Za-z0-9]{36,}",
    "private-key-block": r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
    "generic-api-key-assignment": r"(?i)(api[_-]?key|secret|password)\s*[:=]\s*['\"][A-Za-z0-9_\-]{20,}['\"]",
    "bearer-token": r"(?i)authorization:\s*bearer\s+[A-Za-z0-9_\-\.]{20,}",
}
ALLOWLIST = {
    # Synthetic AI-security fixtures contain fake secret/PII strings by
    # design (labelled in-file); they are test data, not credentials.
    "ai-security/dataset.json",
    "ai-security/guardrails.py",   # contains the detection patterns themselves
    "sdl/secret_scan.py",          # contains the patterns themselves
}
def main():
    files = subprocess.check_output(["git", "-C", ROOT, "ls-files"], text=True).split()
    extra = []
    for base, dirs, names in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in (".git", "build", "__pycache__")]
        for n in names:
            rel = os.path.relpath(os.path.join(base, n), ROOT)
            if rel not in files: extra.append(rel)
    findings, scanned = [], 0
    for rel in sorted(set(files) | set(extra)):
        if rel in ALLOWLIST or rel.endswith((".bin", ".key", ".pem", ".crt")):
            continue
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path): continue
        try: text = open(path, encoding="utf-8").read()
        except UnicodeDecodeError: continue
        scanned += 1
        for name, pat in PATTERNS.items():
            for m in re.finditer(pat, text):
                findings.append({"file": rel, "pattern": name,
                                 "line": text[:m.start()].count("\n") + 1})
    result = {"files_scanned": scanned, "allowlisted": sorted(ALLOWLIST),
              "findings": findings, "clean": not findings}
    out = os.path.join(ROOT, "sdl/results/secret-scan.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as fh: json.dump(result, fh, indent=2)
    print(f"secret scan: {scanned} files, {len(findings)} findings")
    for f in findings: print(" ", f)
    print("PASS secret-scan" if not findings else "FAIL secret-scan")
    return 0 if not findings else 1

if __name__ == "__main__":
    sys.exit(main())
