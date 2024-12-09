# Threat Model Template (Track B target)

Copy this file per target and fill every section with evidence.
Delete guidance text as you replace it.

## Target
- Project / version / commit:
- Component and entry point(s) in scope:
- Why this entry point (existing fuzz coverage checked where?):

## Attacker model
- Who controls the input, and how does it reach the parser?
  (downloaded file, network peer, embedded metadata, ...)
- What privileges does the parsing process have?
- What is the impact ceiling if memory corruption is achieved?
  (crash only / info leak / code execution in that process context)

## Trust boundaries
- Bytes that are fully attacker-controlled:
- Fields the code trusts after partial validation (lengths, offsets,
  counts, type tags) — list each with file:line:
- Assumptions about input well-formedness, and where they are enforced:

## Dangerous sinks (audit checklist)
Search the parse path for each; record file:line and whether the size /
index / lifetime is validated before the sink:
- [ ] `memcpy` / `memmove` / `strcpy` / `strcat` with input-derived length
- [ ] `malloc` sized by input-derived count × element size (overflow?)
- [ ] Array indexing with input-derived index
- [ ] Pointer arithmetic with input-derived offset
- [ ] Casts between signed/unsigned and 32/64-bit on length fields
- [ ] Recursion depth driven by input nesting
- [ ] Use of a buffer after an error path frees it (double-free / UAF)
- [ ] Integer overflow in offset+length computations before bounds checks

## Hypotheses to test by fuzzing
Numbered, falsifiable statements, e.g. "a chunk length larger than the
remaining input reaches memcpy at file.c:NNN without a check":
1.
2.
3.

## Harness plan
- Entry point and how the harness feeds bytes:
- Seed corpus source (valid sample files, minimized):
- Dictionary tokens (magic bytes, chunk names, keywords):
- Sanitizers: ASan + UBSan; any options needed (allocator_may_return_null):
- Campaign budget and how coverage will be measured:

## Disclosure plan
- Security contact / process (link):
- Embargo expectation:
- What will be published here, and only after what event:
