# Book 419 Companion Lab (#162): Enterprise AI FinOps & GPU Chargeback Engineering (Token Metering to Board-Level Unit Economics)

Zero-dependency Python 3.11+ engineering lab accompanying *2027 Enterprise AI FinOps & GPU Chargeback Engineering: From Token Metering to Board-Level Unit Economics* (`Book419`).

## Modules
- `finops_policy_auditor.py` — 18-rule Enterprise AI FinOps & GPU Chargeback static auditor (`FINOPS001`–`FINOPS018`) + OASIS SARIF 2.1.0 exporter.
- `finops_chargeback_unit_engine.py` — `GpuChargebackCalculator`, `ModelTierCostRouter`, and `BoardUnitEconomicsLedger`.
- `finops_attestation_ledger_and_gate.py` — Tamper-evident HMAC-SHA256 chargeback & unit-economics ledger, secret-leak guard, 7-signal FinOps drift breaker, and fail-closed release gate.
- `test_finops_chargeback_suite.py` — 630 offline stdlib unit tests.

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
