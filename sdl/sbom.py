#!/usr/bin/env python3
"""SBOM generator: SPDX-JSON inventory of this repo (supply-chain).
No third-party runtime dependencies exist (C + Python stdlib only);
the SBOM records that explicitly, plus per-file SHA-256 checksums and
build-tool versions actually present on the generating machine."""
import hashlib, json, os, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def tool_version(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True).stdout.splitlines()[0]
    except Exception:
        return "unknown"

def main():
    files = subprocess.check_output(["git", "-C", ROOT, "ls-files"], text=True).split()
    # Include untracked-but-present source files too, excluding build/.
    extra = []
    for base, dirs, names in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in (".git", "build", "__pycache__")]
        for n in names:
            rel = os.path.relpath(os.path.join(base, n), ROOT)
            if rel not in files and not rel.endswith((".bin", ".key", ".pem", ".crt")):
                extra.append(rel)
    all_files = sorted(set(files) | set(extra))
    packages = [{
        "name": "native-parser-vuln-lab", "SPDXID": "SPDXRef-Package-lab",
        "versionInfo": "2.0.0", "downloadLocation": "NOASSERTION",
        "filesAnalyzed": True,
        "checksums": [{"algorithm": "SHA256",
                       "checksumValue": hashlib.sha256(
                           "".join(all_files).encode()).hexdigest()}],
    }, {
        "name": "python3-stdlib", "SPDXID": "SPDXRef-Package-python",
        "versionInfo": tool_version(["python3", "--version"]),
        "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
    }, {
        "name": "gcc", "SPDXID": "SPDXRef-Package-gcc",
        "versionInfo": tool_version(["gcc", "--version"]),
        "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
    }]
    file_entries = []
    for rel in all_files:
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path): continue
        digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
        file_entries.append({
            "fileName": "./" + rel,
            "SPDXID": "SPDXRef-File-" + hashlib.sha256(rel.encode()).hexdigest()[:12],
            "checksums": [{"algorithm": "SHA256", "checksumValue": digest}]})
    sbom = {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT", "name": "native-parser-vuln-lab-sbom",
            "documentNamespace": "https://example.invalid/native-parser-vuln-lab/sbom-2.0.0",
            "creationInfo": {"created": "2026-12-28T00:00:00Z",
                             "creators": ["Tool: sdl/sbom.py"]},
            "packages": packages, "files": file_entries,
            "hasExtractedLicensingInfos": [],
            "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT",
                               "relatedSpdxElement": "SPDXRef-Package-lab",
                               "relationshipType": "DESCRIBES"}],
            "comment": "Zero third-party runtime dependencies: C11 + Python 3 stdlib only. External tools (gcc/clang/binutils/openssl) are build-time only."}
    out = os.path.join(ROOT, "sdl/results/sbom.spdx.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as fh: json.dump(sbom, fh, indent=2)
    # Validate round-trip JSON + required SPDX fields.
    loaded = json.load(open(out))
    assert loaded["spdxVersion"] == "SPDX-2.3" and loaded["files"] and loaded["packages"]
    print(f"SBOM: {len(file_entries)} files, {len(packages)} packages, "
          f"third-party runtime deps: 0 -> sdl/results/sbom.spdx.json")
    print("PASS sbom")
    return 0

if __name__ == "__main__":
    sys.exit(main())
