# Book 431 Companion Lab (#168): Cloud Network FinOps & CI/CD Speed Engineering

Zero-dependency Python 3.11+ engineering lab accompanying *2027 Cloud Network FinOps & CI/CD Speed Engineering: Eliminating Egress & Runner Waste* (`Book431`).

## Modules
- `net_cicd_finops_auditor.py` — 18-rule Cloud Network FinOps & CI/CD Speed static auditor (`NCFN001`–`NCFN018`) + OASIS SARIF 2.1.0 exporter.
- `egress_and_runner_optimizer_engine.py` — `VpcEgressAndNatOffloadOptimizer`, `CiRunnerSpeedAndCacheEvaluator`, and `NetworkAndCiChargebackLedger`.
- `net_cicd_attestation_ledger_and_gate.py` — Tamper-evident HMAC-SHA256 FinOps ledger, VPC Flow/CI log secret guard, 7-signal egress/runner drift monitor, and fail-closed release gate.
- `test_net_cicd_finops_suite.py` — 630 offline stdlib unit tests.

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
