# Book 400 🏆 400th Milestone Companion Lab (Lab #153) — Enterprise Third-Party Vendor Risk, SOC2 & ISO 27001 Continuous Governance

Zero-dependency Python 3.11+ offline engineering lab for:
**400th Edition: Enterprise Third-Party Vendor Risk, SOC2 & ISO 27001 Continuous Governance (2027 Edition)**

## Modules
- `tprm_soc2_iso27001_policy_auditor.py` — 18 deterministic rules (`TPRM001`–`TPRM018`) + OASIS SARIF 2.1.0 export
- `tprm_soc2_iso_governance_engine.py` — Vendor portfolio residual risk scorer, SOC 2 / ISO 27001 control mapper & exit SLA simulator
- `tprm_attestation_ledger_and_gate.py` — HMAC-SHA256 attestation ledger, 7-signal drift monitor & fail-closed release gate
- `test_tprm_soc2_iso_suite.py` — 630 offline Python `unittest` cases

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
