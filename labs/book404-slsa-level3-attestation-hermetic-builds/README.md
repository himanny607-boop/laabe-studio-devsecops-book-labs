# Book 404 Companion Lab (Lab #155) — SLSA Level-3 Supply Chain Attestation & Hermetic Build Pipelines

Zero-dependency Python 3.11+ offline engineering lab for:
**SLSA Level-3 Supply Chain Attestation & Hermetic Build Pipelines in Production (2027 Edition)**

## Modules
- `slsa_l3_hermetic_policy_auditor.py` — 18 deterministic rules (`SLSA001`–`SLSA018`) + OASIS SARIF 2.1.0 export
- `slsa_provenance_hermetic_engine.py` — SLSA v1.0 Build Level 3 evaluator, hermetic lockfile digest verifier & in-toto provenance attestation builder
- `slsa_attestation_ledger_and_gate.py` — HMAC-SHA256 attestation ledger, 7-signal supply-chain drift monitor & fail-closed release gate
- `test_slsa_l3_hermetic_suite.py` — 630 offline Python `unittest` cases

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
