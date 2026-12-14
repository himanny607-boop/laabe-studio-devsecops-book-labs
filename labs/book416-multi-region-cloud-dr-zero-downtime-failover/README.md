# Book 416 Companion Lab (#161): Multi-Region Cloud Disaster Recovery & Zero-Downtime Failover Engineering

Zero-dependency Python 3.11+ engineering lab accompanying *2027 Multi-Region Cloud Disaster Recovery & Zero-Downtime Failover Engineering Playbook* (`Book416`).

## Modules
- `multiregion_dr_policy_auditor.py` — 18-rule Multi-Region Cloud DR & Failover static auditor (`MCDR001`–`MCDR018`) + OASIS SARIF 2.1.0 exporter.
- `multiregion_failover_rpo_engine.py` — `RpoRtoFailoverBudgetCalculator`, `SplitBrainFencingValidator`, and `StandbyCapacityWarmthPlanner`.
- `multiregion_attestation_ledger_and_gate.py` — Tamper-evident HMAC-SHA256 failover & gameday drill ledger, secret-leak guard, 7-signal DR drift breaker, and fail-closed release gate.
- `test_multiregion_dr_suite.py` — 630 offline stdlib unit tests.

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
