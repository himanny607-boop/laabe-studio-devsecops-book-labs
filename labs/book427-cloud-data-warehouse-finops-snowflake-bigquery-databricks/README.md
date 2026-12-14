# Book 427 Companion Lab (#166): Cloud Data Warehouse FinOps (Snowflake, BigQuery & Databricks Cost Engineering)

Zero-dependency Python 3.11+ engineering lab accompanying *2027 Cloud Data Warehouse FinOps Handbook: Snowflake, BigQuery & Databricks Cost Engineering* (`Book427`).

## Modules
- `dw_finops_policy_auditor.py` — 18-rule Multi-Cloud Data Warehouse FinOps static auditor (`DWFO001`–`DWFO018`) + OASIS SARIF 2.1.0 exporter.
- `warehouse_cost_attribution_engine.py` — `WarehouseCreditAndSlotOptimizer`, `StorageLifecycleAndPartitionGuard`, and `DataWarehouseChargebackLedger`.
- `dw_attestation_ledger_and_gate.py` — Tamper-evident HMAC-SHA256 FinOps ledger, query-log secret/PII guard, 7-signal warehouse drift monitor, and fail-closed release gate.
- `test_dw_finops_suite.py` — 630 offline stdlib unit tests.

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
