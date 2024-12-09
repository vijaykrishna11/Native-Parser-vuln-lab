# Static analysis / variant analysis (AppSec, MORSE green-team)

After one bug is found, variant analysis hunts the same pattern
everywhere else. `variant_rules.py` is a dependency-free rules engine
with one function-scoped rule per planted bug class, including guard
recognition (it must stay silent on the patched code).

Measured locally (`python3 static-analysis/variant_rules.py --evaluate`,
results in `results/evaluation.json`): the 4 planted patterns are
flagged in `lab/vuln/npr.c`; zero findings on `lab/fixed/npr.c`,
`lab/cli/main.c`, and `harness/fuzz_npr.c`. Precision/recall are
reported on that labelled set only — a small, in-repo sample, not a
claim about arbitrary C code.

`semgrep.yml` and `codeql/` are the CI equivalents. Neither Semgrep
nor CodeQL is installed locally, so they are **config-only / CI-only**
and labelled as not run on the dev machine.
