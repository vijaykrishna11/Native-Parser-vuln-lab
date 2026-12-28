"""Memory-safe reference implementation of the NPR1 format (oracle).

Mirrors lab/fixed/npr.c semantics exactly: same framing validation,
same per-record acceptance rules, same ignore-trailing-bytes and
skip-unknown-type behaviour. Written in Python because no Rust/Go
toolchain is available on the dev machine (checked 2026-12-28); the
point of the oracle is a memory-safe second implementation whose
accept/reject decision must agree with the C parser on every input.
Returns (rc, records) where rc is 0 (OK) or -1 (format reject),
matching NPR_OK / NPR_ERR_FORMAT.
"""
import struct

MAX_ALLOC_COUNT = 1 << 20

def parse(data: bytes):
    if len(data) < 8 or data[:4] != b"NPR1" or data[4] != 1:
        return -1, []
    count = struct.unpack_from("<H", data, 6)[0]
    off, records = 8, []
    for _ in range(count):
        if len(data) - off < 3:
            return -1, records
        rtype, plen = data[off], struct.unpack_from("<H", data, off + 1)[0]
        off += 3
        if len(data) - off < plen:
            return -1, records
        payload = data[off:off + plen]; off += plen
        rc = _handle(rtype, payload)
        records.append((rtype, plen, rc))
        if rc != 0:
            return rc, records
    return 0, records

def _handle(rtype: int, p: bytes) -> int:
    if rtype == 0x01:      # TEXT: always accepted
        return 0
    if rtype == 0x10:      # BLOB: capacity must cover data
        if len(p) < 1 or len(p) - 1 > p[0]:
            return -1
        return 0
    if rtype == 0x11:      # INDEX: index in bounds
        if len(p) < 2 or p[0] >= len(p) - 1:
            return -1
        return 0
    if rtype == 0x12:      # LIFETIME: needs >=1 data byte
        return 0 if len(p) >= 2 else -1
    if rtype == 0x13:      # ALLOC: count range-checked
        if len(p) < 4:
            return -1
        count = struct.unpack_from("<i", p, 0)[0]
        return 0 if 0 < count <= MAX_ALLOC_COUNT else -1
    return 0               # unknown type: skipped
