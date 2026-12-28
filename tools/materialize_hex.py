#!/usr/bin/env python3
"""Materialise .hex fixtures as binary files (for libFuzzer corpus dirs).

Usage: python3 tools/materialize_hex.py OUTDIR INDIR [INDIR...]
Writes OUTDIR/<name>.bin for every <name>.hex found in the input dirs.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.hexio import read_hex_file

def main(argv):
    if len(argv) < 3:
        print(__doc__); return 1
    out = argv[1]; os.makedirs(out, exist_ok=True); n = 0
    for d in argv[2:]:
        for name in sorted(os.listdir(d)):
            if name.endswith(".hex"):
                data = read_hex_file(os.path.join(d, name))
                with open(os.path.join(out, name[:-4] + ".bin"), "wb") as fh:
                    fh.write(data)
                n += 1
    print(f"materialised {n} fixtures into {out}")
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
