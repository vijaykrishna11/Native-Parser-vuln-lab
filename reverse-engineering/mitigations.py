#!/usr/bin/env python3
"""Binary-hardening checker via readelf: hardened vs unhardened builds
of the fixed parser CLI. Checks PIE, NX stack, RELRO/BIND_NOW, stack
canary, and FORTIFY symbols. Actual readelf output is the evidence."""
import json, os, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "reverse-engineering", "results")
SRC = [os.path.join(ROOT, "lab/fixed/npr.c"), os.path.join(ROOT, "lab/cli/main.c")]
INC = "-I" + os.path.join(ROOT, "lab/include")

def build(name, flags):
    path = os.path.join(ROOT, "build", name)
    subprocess.run(["gcc", "-O2", INC] + flags + SRC + ["-o", path], check=True)
    return path

def check(path):
    header = subprocess.run(["readelf", "-h", path], capture_output=True, text=True).stdout
    program = subprocess.run(["readelf", "-lW", path], capture_output=True, text=True).stdout
    dynamic = subprocess.run(["readelf", "-dW", path], capture_output=True, text=True).stdout
    dynsym = subprocess.run(["readelf", "--dyn-syms", "-W", path], capture_output=True, text=True).stdout
    stack = next((l for l in program.splitlines() if "GNU_STACK" in l), "")
    return {
        "pie": "Type:                              DYN" in header or "DYN (" in header,
        "nx_stack": "RWE" not in stack,
        "relro": "GNU_RELRO" in program,
        "bind_now_full_relro": "BIND_NOW" in dynamic,
        "stack_canary": "__stack_chk_fail" in dynsym,
        "fortify_chk_symbols": sorted({s for s in ("__memcpy_chk", "__fread_chk", "__printf_chk")
                                       if s in dynsym}),
    }

def main():
    os.makedirs(OUT, exist_ok=True); os.makedirs(os.path.join(ROOT, "build"), exist_ok=True)
    hardened = build("parse_fixed_hardened",
                     ["-fPIE", "-pie", "-fstack-protector-all",
                      "-D_FORTIFY_SOURCE=2", "-Wl,-z,relro,-z,now", "-Wl,-z,noexecstack"])
    unhardened = build("parse_fixed_unhardened",
                       ["-fno-PIE", "-no-pie", "-fno-stack-protector",
                        "-Wl,-z,norelro", "-Wl,-z,execstack"])
    result = {"hardened": check(hardened), "unhardened": check(unhardened),
              "tool": "readelf (binutils); checksec not installed locally"}
    with open(os.path.join(OUT, "mitigations.json"), "w") as fh:
        json.dump(result, fh, indent=2)
    keys = ["pie", "nx_stack", "relro", "bind_now_full_relro", "stack_canary"]
    print(f"{'mitigation':24} {'hardened':9} unhardened")
    for k in keys:
        print(f"{k:24} {str(result['hardened'][k]):9} {result['unhardened'][k]}")
    print("fortify symbols hardened:", result["hardened"]["fortify_chk_symbols"])
    ok = all(result["hardened"][k] for k in keys)
    print("PASS mitigations" if ok else "FAIL mitigations")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
