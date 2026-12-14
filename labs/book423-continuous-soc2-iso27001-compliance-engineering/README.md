# Book 423 Companion Lab (#164): Continuous SOC2 & ISO-27001 Compliance Engineering (Automated Evidence & Policy-as-Code)

Zero-dependency Python 3.11+ engineering lab accompanying *2027 Continuous SOC2 & ISO-27001 Compliance Engineering: Automated Evidence & Policy-as-Code* (`Book423`).

## Modules
- `compliance_policy_auditor.py` — 18-rule Continuous SOC2 Type II & ISO/IEC 27001:2022 static auditor (`COMP001`–`COMP018`) + OASIS SARIF 2.1.0 exporter.
- `evidence_mapping_sla_engine.py` — `ControlEvidenceMapper`, `AccessReviewAndOffboardingEvaluator`, and `ContinuousAuditReadinessCalculator`.
- `compliance_attestation_ledger_and_gate.py` — Tamper-evident HMAC-SHA256 compliance evidence ledger, PII/secret-leak guard, 7-signal compliance drift breaker, and fail-closed release gate.
- `test_compliance_engineering_suite.py` — 630 offline stdlib unit tests.

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
