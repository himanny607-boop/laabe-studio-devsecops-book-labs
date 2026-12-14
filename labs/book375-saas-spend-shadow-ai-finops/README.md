# Book 375 Companion Lab (Lab #140) — SaaS Spend & Shadow AI FinOps

Companion open-source MIT lab for **Book 375**: *SaaS Spend & Shadow AI FinOps: Recovering 30% of Enterprise Software Waste (2027 Edition)*.

## Modules
- `saas_shadow_ai_policy_auditor.py`: 18-rule static SaaS & Shadow AI FinOps auditor (`SFIN001`–`SFIN018`) with OASIS SARIF 2.1.0 output.
- `saas_license_and_shadow_ai_engine.py`: `SeatUtilizationReclaimer`, `ShadowAiDiscoveryClassifier`, and `SaaSSpendRecoveryCalculator` (30%+ verified software waste recovery).
- `saas_finops_attestation_ledger_and_gate.py`: Tamper-evident `SaaSFinOpsAttestationLedger`, secret scanner, 7-signal `SaaSFinOpsDriftMonitor`, and `SaaSFinOpsReleaseGate`.
- `test_saas_shadow_ai_finops_suite.py`: **625 offline Python 3.11+ unit tests** (zero third-party dependencies).

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
