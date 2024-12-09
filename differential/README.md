# Differential testing (mitigation / memory-safety oracle)

`reference_parser.py` is a memory-safe Python reimplementation of the
NPR1 spec mirroring `lab/fixed/` semantics. `run_differential.py`
feeds deterministic structured + mutated inputs to both and requires
identical accept/reject decisions — catching logic/spec bugs that
sanitizers cannot. No Rust/Go toolchain exists on the dev machine
(checked), so Python is the oracle; a Rust rewrite remains a stated
future step, not a claim. Results: `results/summary.json`.
