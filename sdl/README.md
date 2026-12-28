# SDL / AppSec / supply-chain security

STRIDE threat model, requirements traceability (requirement -> module
-> test), SPDX-JSON SBOM generation, and secret scanning — all run
locally with results in `results/`. Dependabot + hardened GitHub
Actions (least-privilege `permissions:`, pinned major action versions)
cover the CI supply chain. GRC note: this maps to SDL/SSDF-style
practices for awareness; no compliance audit or certification is
claimed. Zero third-party runtime dependencies is itself a supply-
chain control, recorded in the SBOM.
