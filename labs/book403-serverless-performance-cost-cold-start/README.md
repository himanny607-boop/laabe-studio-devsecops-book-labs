# Book 403 Companion Lab (Lab #154) — Serverless Performance & Cost Engineering: Cold-Start Elimination & Memory Tuning

Zero-dependency Python 3.11+ offline engineering lab for:
**Serverless Performance & Cost Engineering: Cold-Start Elimination & Memory Tuning (2027 Edition)**

## Modules
- `serverless_perf_cost_policy_auditor.py` — 18 deterministic rules (`SPCE001`–`SPCE018`) + OASIS SARIF 2.1.0 export
- `serverless_coldstart_memory_engine.py` — Memory-to-vCPU Pareto sweet-spot optimizer, cold-start p99 latency breakdown simulator & Provisioned Concurrency cost arbitrage planner
- `serverless_attestation_ledger_and_gate.py` — HMAC-SHA256 attestation ledger, 7-signal runtime drift monitor & fail-closed release gate
- `test_serverless_perf_cost_suite.py` — 630 offline Python `unittest` cases

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
