# Book 432 Companion Lab (#169): Automated Privacy Engineering (GDPR, CCPA & EU AI-Act Compliance-as-Code)

Zero-dependency Python 3.11+ engineering lab accompanying *2027 Automated Privacy Engineering Handbook: GDPR, CCPA & EU AI-Act Compliance-as-Code* (`Book432`).

## Modules
- `privacy_ai_act_policy_auditor.py` — 18-rule Automated Privacy & EU AI Act static auditor (`PRVA001`–`PRVA018`) + OASIS SARIF 2.1.0 exporter.
- `dsar_consent_ai_act_engine.py` — `DsarAndCryptoErasureEngine`, `EuAiActAndPiiLineageEvaluator`, and `ConsentAndRopaCoverageCalculator`.
- `privacy_attestation_ledger_and_gate.py` — Tamper-evident HMAC-SHA256 privacy ledger, telemetry/AI PII & secret guard, 7-signal privacy drift monitor, and fail-closed release gate.
- `test_privacy_ai_act_suite.py` — 630 offline stdlib unit tests.

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
