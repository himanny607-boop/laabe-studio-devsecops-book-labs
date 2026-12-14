# Book 435 Companion Lab (#170): Enterprise SaaS FinOps & Identity Hygiene

Zero-dependency Python 3.11+ engineering lab accompanying *2027 Enterprise SaaS FinOps & Identity Hygiene Handbook: SSO/SCIM Governance & License Reclamation* (`Book435`).

## Modules
- `saas_finops_identity_auditor.py` — 18-rule Enterprise SaaS FinOps & SSO/SCIM Identity Hygiene static auditor (`SFID001`–`SFID018`) + OASIS SARIF 2.1.0 exporter.
- `scim_license_reclamation_engine.py` — `SaasSeatUtilizationAndReclamationEngine`, `ShadowItAndOauthRiskScorer`, and `SaasChargebackAndRenewalLedger`.
- `saas_identity_attestation_ledger_and_gate.py` — Tamper-evident HMAC-SHA256 SaaS FinOps ledger, SSO/SCIM log secret guard, 7-signal seat/identity drift monitor, and fail-closed release gate.
- `test_saas_finops_identity_suite.py` — 630 offline stdlib unit tests.

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
