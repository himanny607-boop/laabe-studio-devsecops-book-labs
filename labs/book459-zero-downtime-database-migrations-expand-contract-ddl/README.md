# Book 459 (Lab #182): 2027 Zero-Downtime Database Migrations Handbook

Companion zero-dependency Python 3.11+ engineering lab (**630 PASS**, MIT License) for **Book 459**:

- `db_migration_policy_auditor.py` — 18-rule deterministic Zero-Downtime DB Migration static auditor (`ZDMG001`–`ZDMG018`) with OASIS SARIF 2.1.0 export.
- `online_ddl_and_backfill_engine.py` — `ExpandContractDdlPlanAuditor`, `ChunkedBackfillAndLagThrottler`, and `MigrationCostAndShardMicroCentLedger` (0 micro-cent imbalance).
- `zdmg_attestation_ledger_and_gate.py` — `ZdmgAttestationLedger` (HMAC-SHA256 + `postgres://`/`mysql://`/`AKIA` redaction), `ZdmgDriftMonitor` (7 signals), and fail-closed `ZdmgReleaseGate`.
- `test_zdmg_suite.py` — 630 offline Python 3.11+ unit tests.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
