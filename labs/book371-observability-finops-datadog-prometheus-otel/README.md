# Book 371 Companion Lab (Lab #138) — Observability FinOps: Slashing Datadog, Prometheus & OpenTelemetry Costs by 65%

Zero-dependency Python 3.11+ companion engineering lab for **Book 371**:
*Observability FinOps: Slashing Datadog, Prometheus & OpenTelemetry Costs by 65% (2027 Centennial Edition)*.

## Modules
- `observability_finops_policy_auditor.py` — 18 deterministic Observability FinOps rules (`OBSF001`–`OBSF018`) with OASIS SARIF 2.1.0 export.
- `cardinality_budget_and_tail_sampling_engine.py` — Series Cardinality Budget Guard & Label Culprit Detector, Deterministic Tail-Based Trace Sampler, and Datadog/Prometheus/OTel Monthly FinOps Cost Calculator.
- `observability_attestation_ledger_and_gate.py` — Append-only HMAC-SHA256 attestation ledger, raw API/app key leak blocker, 7-signal runtime drift breaker, and CI/CD FinOps release gate.
- `test_observability_finops_suite.py` — 623 offline unit tests (MIT License, pure stdlib).

## Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
