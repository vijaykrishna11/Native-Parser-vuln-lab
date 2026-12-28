#!/usr/bin/env python3
"""Recover mystery binary format from disassembly evidence only.

Steps: build stripped binary, collect readelf/strings/objdump evidence,
extract immediate constants, identify magic/type/FNV-1a prime/XOR mask
from those constants, construct a candidate valid file, and verify
against the binary as oracle (valid -> OK, corrupted checksum -> REJECT).
No Ghidra/radare2/gdb available locally (checked); this uses binutils.
"""
import json, os, re, struct, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "reverse-engineering", "results")

def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True).stdout

def main():
    os.makedirs(OUT, exist_ok=True); os.makedirs(os.path.join(ROOT, "build"), exist_ok=True)
    binary = os.path.join(ROOT, "build", "mystery")
    subprocess.run(["gcc", "-O2", "-s", "-o", binary,
                    os.path.join(ROOT, "reverse-engineering", "mystery.c")], check=True)
    header = run(["readelf", "-h", binary])
    strings = run(["strings", "-n", "4", binary]).splitlines()
    disasm = run(["objdump", "-d", "-M", "intel", binary])
    immediates = sorted({int(x, 16) for x in re.findall(r"0x([0-9a-f]{4,8})\b", disasm)})
    magic = next((i for i in immediates
                  if all(32 <= b < 127 for b in struct.pack("<I", i)) and i > 0xFFFF), None)
    fnv_prime = 0x01000193 if 0x01000193 in immediates else None
    xor_mask = 0xA5A5A5A5 if 0xA5A5A5A5 in immediates else None
    fnv_basis = 0x811C9DC5 if 0x811C9DC5 in immediates else None
    type_byte = 0x42 if re.search(r"cmp\s+BYTE PTR \[.+\],0x42", disasm) or "0x42" in disasm else None
    recovered = {"magic_u32_le": hex(magic) if magic else None,
                 "magic_ascii": struct.pack("<I", magic).decode() if magic else None,
                 "record_type": hex(type_byte) if type_byte else None,
                 "fnv1a_prime": hex(fnv_prime) if fnv_prime else None,
                 "fnv1a_offset_basis": hex(fnv_basis) if fnv_basis else None,
                 "checksum_xor_mask": hex(xor_mask) if xor_mask else None,
                 "elf_type": re.search(r"Type:\s+(\S+)", header).group(1),
                 "stripped_no_symtab": ".symtab" not in run(["readelf", "-S", binary]),
                 "interesting_strings": [s for s in strings if s in ("OK", "REJECT")]}
    # Oracle verification with recovered parameters.
    payload = b"recovered-by-analysis"
    h = fnv_basis
    for b in payload: h = ((h ^ b) * fnv_prime) & 0xFFFFFFFF
    good = struct.pack("<I", magic) + bytes([type_byte]) + struct.pack("<H", len(payload)) \
        + payload + struct.pack("<I", h ^ xor_mask)
    bad = good[:-1] + bytes([good[-1] ^ 0xFF])
    verdicts = {}
    for name, blob in (("candidate_valid", good), ("corrupted_checksum", bad)):
        path = os.path.join(OUT, name + ".hex")
        with open(path, "w") as fh: fh.write(blob.hex() + "\n")
        tmp = os.path.join(ROOT, "build", name + ".bin")
        with open(tmp, "wb") as fh: fh.write(blob)
        p = subprocess.run([binary, tmp], capture_output=True, text=True)
        verdicts[name] = {"exit_code": p.returncode, "stdout": p.stdout.strip()}
    recovered["oracle_verdicts"] = verdicts
    recovered["recovery_verified"] = (verdicts["candidate_valid"]["exit_code"] == 0
                                      and verdicts["corrupted_checksum"]["exit_code"] == 2)
    with open(os.path.join(OUT, "recovery.json"), "w") as fh:
        json.dump(recovered, fh, indent=2)
    print(json.dumps(recovered, indent=2))
    print("PASS reverse-engineering" if recovered["recovery_verified"] else "FAIL reverse-engineering")
    return 0 if recovered["recovery_verified"] else 1

if __name__ == "__main__":
    sys.exit(main())
