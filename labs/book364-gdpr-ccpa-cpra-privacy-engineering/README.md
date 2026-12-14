# Book 364 Companion Lab (Lab #135) — GDPR, CCPA & CPRA Privacy Engineering

Zero-dependency Python 3.11+ companion engineering lab for **Book 364**:
*GDPR, CCPA & CPRA Privacy Engineering: Automated DSAR & Consent Pipelines (2027 Edition)*.

## Modules
- `privacy_pipeline_policy_auditor.py` — 18 deterministic GDPR/CCPA/CPRA privacy engineering rules (`PRIV001`–`PRIV018`) with OASIS SARIF 2.1.0 export.
- `dsar_consent_and_erasure_engine.py` — Automated DSAR SLA & fan-out orchestrator, Sec-GPC & TCF v2.2 consent evaluator, and per-subject DEK cryptographic-erasure readiness planner.
- `privacy_attestation_ledger_and_gate.py` — Append-only HMAC-SHA256 DSAR/consent proof ledger, raw PII/credential leak blocker, 7-signal runtime privacy-drift breaker, and CI/CD release gate.
- `test_privacy_engineering_dsar_suite.py` — 576 offline unit tests (MIT License, pure stdlib).

## Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
