#!/usr/bin/env python3
"""Generate the seed corpus (corpus/seeds/*.bin) from source.

Seeds are small, valid NPR1 files: one per record type plus a combined
multi-record file. Every seed parses cleanly on BOTH the vuln and fixed
parsers. The fuzzer mutates these; the planted bugs are reachable by
mutating single fields (capacity, index, flags, element_count).

Run: python3 harness/make_seeds.py
"""
import os
import struct

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEED_DIR = os.path.join(ROOT, "corpus", "seeds")

TYPE_TEXT = 0x01
TYPE_BLOB = 0x10
TYPE_INDEX = 0x11
TYPE_LIFETIME = 0x12
TYPE_ALLOC = 0x13


def record(rtype: int, payload: bytes) -> bytes:
    return struct.pack("<BH", rtype, len(payload)) + payload


def npr_file(records) -> bytes:
    header = b"NPR1" + struct.pack("<BBH", 1, 0, len(records))
    return header + b"".join(records)


SEEDS = {
    # Plain text record.
    "seed_text.bin": npr_file([record(TYPE_TEXT, b"hello parser lab")]),
    # BLOB: capacity 16, 16 data bytes (exactly fits).
    "seed_blob.bin": npr_file([record(TYPE_BLOB, bytes([16]) + b"0123456789abcdef")]),
    # INDEX: index 3 into 8 data bytes (in bounds).
    "seed_index.bin": npr_file([record(TYPE_INDEX, bytes([3]) + b"ABCDEFGH")]),
    # LIFETIME: flags 0 (normal path), 8 data bytes.
    "seed_lifetime.bin": npr_file([record(TYPE_LIFETIME, bytes([0]) + b"lifetime")]),
    # ALLOC: element_count 2 (2*64 = 128-byte allocation), 4 data bytes.
    "seed_alloc.bin": npr_file([record(TYPE_ALLOC, struct.pack("<i", 2) + b"data")]),
    # All record types in one file, all valid.
    "seed_multi.bin": npr_file([
        record(TYPE_TEXT, b"multi-record seed"),
        record(TYPE_BLOB, bytes([8]) + b"blobdata"),
        record(TYPE_INDEX, bytes([0]) + b"indexdata"),
        record(TYPE_LIFETIME, bytes([0]) + b"lifedata"),
        record(TYPE_ALLOC, struct.pack("<i", 1) + b"allocdata"),
    ]),
    # Unknown record type (must be skipped) + text.
    "seed_unknown.bin": npr_file([
        record(0x7F, b"unknown-type-payload"),
        record(TYPE_TEXT, b"after unknown"),
    ]),
}


def main() -> None:
    os.makedirs(SEED_DIR, exist_ok=True)
    for name, data in sorted(SEEDS.items()):
        path = os.path.join(SEED_DIR, name)
        with open(path, "wb") as fh:
            fh.write(data)
        print(f"wrote {path} ({len(data)} bytes)")


if __name__ == "__main__":
    main()
