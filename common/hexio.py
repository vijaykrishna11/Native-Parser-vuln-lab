"""Hex-text encoding for binary fixtures.

All tracked fixtures are stored as .hex text so every tracked file is
valid UTF-8 (snapshot-push friendly) and diffs stay reviewable. Binary
forms are materialised only under build/ or /tmp at run time.
"""
import re

def encode_hex(data: bytes) -> str:
    hexs = data.hex()
    lines = [hexs[i:i+64] for i in range(0, len(hexs), 64)] or [""]
    return "\n".join(lines) + "\n"

def decode_hex(text: str) -> bytes:
    cleaned = re.sub(r"#.*", "", text)
    cleaned = re.sub(r"\s+", "", cleaned)
    if len(cleaned) % 2:
        raise ValueError("odd-length hex fixture")
    return bytes.fromhex(cleaned) if cleaned else b""

def read_hex_file(path) -> bytes:
    with open(path, "r", encoding="utf-8") as fh:
        return decode_hex(fh.read())

def write_hex_file(path, data: bytes) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(encode_hex(data))
