# Book138 — OIDC Federation & Software Supply-Chain Defense Code Suite

Zero-dependency Python 3.11+ static auditing suite accompanying **OIDC Federation & Software Supply-Chain Defense Handbook** (Laabe Studio Zero-Dependency Engineering Manuals, Volume 17 · Precision Companion to **LS-67**, **LS-69**, **tool_117**, and **tool_119**).

## Modules
- `oidc_trust_auditor.py` — 20 rules (`OIDC-001`–`OIDC-020`) for AWS IAM OIDC, GCP WIF, Azure FIC, and JWT/JWKS verifier hardening.
- `lockfile_typosquat_auditor.py` — 20 rules (`LOCK-001`–`LOCK-020`) for npm `package-lock.json` and Python `requirements.txt` Damerau-Levenshtein typosquatting, Unicode homoglyphs, dependency confusion, SRI/SHA-256 digests, and lifecycle script hooks.
- `provenance_slsa_auditor.py` — 15 rules (`SLSA-001`–`SLSA-015`) for in-toto DSSE envelopes, SLSA v1.0 provenance, Sigstore Fulcio/Rekor verification, CycloneDX SBOMs, and container digest pinning.
- `oidc_supply_chain_gate_cli.py` — Unified CLI with 5 cross-layer kill-chain correlation rules (`SCCROSS-001`–`SCCROSS-005`), OASIS SARIF 2.1.0 output, and deterministic CI exit codes (`0 / 1 / 2`).
- `test_oidc_supply_chain_suite.py` — 96 automated unit tests (zero external dependencies).

## Quick Verification (Zero Bytecode)
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_oidc_supply_chain_suite.py
```
