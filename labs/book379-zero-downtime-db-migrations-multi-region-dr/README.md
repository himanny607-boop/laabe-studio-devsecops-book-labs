# Book 379 Companion Lab (Lab #142) — Zero-Downtime Database Migrations & Multi-Region DR Engineering

Companion open-source MIT lab for **Book 379**: *Zero-Downtime Database Migrations & Multi-Region Disaster Recovery Engineering (2027 Edition)*.

## Modules
- `db_migration_dr_policy_auditor.py`: 18-rule static DB migration & multi-region DR policy auditor (`ZDM001`–`ZDM018`) with OASIS SARIF 2.1.0 output.
- `expand_contract_and_dr_engine.py`: `ExpandContractMigrationPlanner`, `MultiRegionReplicationSimulator`, and `BackfillBatchThrottleCalculator`.
- `db_dr_attestation_ledger_and_gate.py`: Tamper-evident `DbDrAttestationLedger`, DSN/credential scanner, 7-signal `DbDrDriftMonitor`, and `DbDrReleaseGate`.
- `test_db_migration_dr_suite.py`: **625 offline Python 3.11+ unit tests** (zero third-party dependencies).

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
