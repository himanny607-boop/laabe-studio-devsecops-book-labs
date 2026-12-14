# Book 439 Companion Lab (#172): Cloud Observability FinOps

Zero-dependency Python 3.11+ engineering lab accompanying *2027 Cloud Observability FinOps Handbook: Cutting Datadog, Log & High-Cardinality Metric Waste* (`Book439`).

## Modules
- `obs_finops_policy_auditor.py` — 18-rule Cloud Observability FinOps static auditor (`OBSF001`–`OBSF018`) + OASIS SARIF 2.1.0 exporter.
- `cardinality_and_log_finops_engine.py` — `MetricCardinalityAndSeriesPruner`, `LogVolumeAndTraceSamplingOptimizer`, and `ObsSpendChargebackAndBudgetLedger`.
- `obs_attestation_ledger_and_gate.py` — Tamper-evident HMAC-SHA256 Observability FinOps ledger, span/log secret guard, 7-signal ingest drift monitor, and fail-closed release gate.
- `test_obs_finops_suite.py` — 630 offline stdlib unit tests.

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
