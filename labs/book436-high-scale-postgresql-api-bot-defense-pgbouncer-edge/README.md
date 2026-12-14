# Book 436 Companion Lab (#171): High-Scale PostgreSQL & API Bot-Defense Architecture

Zero-dependency Python 3.11+ engineering lab accompanying *2027 High-Scale PostgreSQL & API Bot-Defense Architecture: PgBouncer, Replicas & Edge Shielding* (`Book436`).

## Modules
- `pg_bot_defense_auditor.py` — 18-rule High-Scale PostgreSQL & API Bot-Defense static auditor (`PGED001`–`PGED018`) + OASIS SARIF 2.1.0 exporter.
- `pgbouncer_replica_bot_engine.py` — `PgBouncerPoolAndReplicaLagOptimizer`, `ApiBotDefenseAndWafChallengeEvaluator`, and `DbAndEdgeCostAttributionLedger`.
- `pg_edge_attestation_ledger_and_gate.py` — Tamper-evident HMAC-SHA256 DB/Edge ledger, pg_stat/WAF log secret guard, 7-signal pool/replica/bot drift monitor, and fail-closed release gate.
- `test_pg_bot_defense_suite.py` — 630 offline stdlib unit tests.

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
