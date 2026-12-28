# Sandbox / mitigation (MORSE green-team hardening)

`worker.c` runs the parser in a forked child with rlimits (CPU, address
space, open files, file size, core dumps), `PR_SET_NO_NEW_PRIVS`, and a
raw seccomp-BPF syscall allowlist; the parent watchdogs and reports
containment. Even if a parser bug fires (proven with the vuln build),
the blast radius is one disposable child with almost no syscalls.

Tests (`test_sandbox.py`, results in `results/summary.json`): valid
parse, malformed reject, crash containment, blocked `open()` (EPERM),
blocked 1 GiB allocation, spin killed, plus measured per-input overhead.
