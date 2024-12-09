# Memory Bug Classes in This Lab

The four planted bug classes, what they are, and how they are caught.
Each maps to one record type and one findings report in `findings/`.

## Heap buffer overflow (write) — record 0x10 BLOB
Copying more bytes into a heap allocation than it can hold corrupts
adjacent heap data/metadata. Here the allocation size (`capacity`) and
the copy length are both attacker-controlled and never compared.
Caught by AddressSanitizer as `heap-buffer-overflow ... WRITE`
(or `unknown-crash` WRITE when the copy overshoots far past the redzone).
Fix class: validate length against capacity before copying; allocate
based on the data you actually have.

## Out-of-bounds read — record 0x11 INDEX
Reading `buf[index]` with an attacker-controlled index and no bounds
check leaks adjacent memory into program behaviour (here, a checksum).
Caught by UBSan object-size (`load of address ... with insufficient
space for an object`) and/or ASan `heap-buffer-overflow ... READ`.
Fix class: bounds-check every input-derived index before use.

## Use-after-free — record 0x12 LIFETIME
Reading a heap buffer after `free()` on a flag-controlled path. The
memory may be reallocated and repurposed between free and use, turning
a read into attacker-influenced data. Caught by ASan as
`heap-use-after-free`. Fix class: order use before free on every path;
single ownership; null the pointer after free where it stays in scope.

## Signed integer overflow — record 0x13 ALLOC
`count * element_size` computed in `int32` with an attacker-controlled
count overflows (undefined behaviour in C) and can wrap to a small or
negative allocation size that later code overruns. Caught by UBSan as
`signed integer overflow`. Fix class: range-check counts, compute sizes
in `size_t` with overflow-checked multiplication
(`__builtin_mul_overflow`), cap allocations.

## Why sanitizers
Silent memory corruption often does not crash on its own. ASan poisons
redzones around allocations and freed memory so the first bad access
aborts with a report naming the bug, the access, and the stack. UBSan
instruments operations with undefined behaviour (signed overflow,
object-size violations). Fuzzing without sanitizers would miss most of
these; fuzzing with them turns each bug into a reproducible crash input.
