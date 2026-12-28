# Reverse engineering + binary mitigations (MORSE vuln research)

`mystery.c` is own-code compiled stripped (`-O2 -s`); `analyze.py`
recovers its format/checksum from readelf/strings/objdump evidence
(immediate constants), then proves recovery against the binary as an
oracle: a constructed candidate file is accepted, a corrupted-checksum
variant rejected. Source is in-repo for reproducibility, so this
demonstrates method, not blind analysis of a third-party binary.
No Ghidra/radare2/gdb/WinDbg was used (none installed locally).

`mitigations.py` compares hardened vs unhardened builds of the fixed
parser with readelf: PIE, NX, RELRO/BIND_NOW, stack canary, FORTIFY.
Results: `results/recovery.json`, `results/mitigations.json`.
