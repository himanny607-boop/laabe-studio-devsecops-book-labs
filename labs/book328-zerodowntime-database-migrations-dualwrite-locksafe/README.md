# Book 328 Companion Lab (Lab #117) -- 2027 Zero-Downtime Database Migrations, Dual-Write & Lock-Safe Deployments

Zero-dependency Python 3.11+ MIT-licensed database reliability engineering lab accompanying **Book 328** (*2027 Zero-Downtime Database Migrations, Dual-Write & Lock-Safe Deployments*) and commercial kit **`LS-211 ($24)`**.

## Modules Included

1. **`zerodowntime_db_migration_auditor.py`** -- 18 deterministic migration safety rules (`ZDM001`-`ZDM018`) covering bounded `lock_timeout` / `statement_timeout` guards, non-blocking `CREATE INDEX CONCURRENTLY` / MySQL `ALGORITHM=INPLACE, LOCK=NONE`, Expand-Contract destructive DDL prevention, full-table-rewrite `ALTER COLUMN TYPE` blocking, two-phase `NOT VALID` + `VALIDATE CONSTRAINT` checks & foreign keys, volatile column `DEFAULT` blocking, chunked backfill batching and replica-lag backpressure, dual-write parity checksum thresholds, N-1 backward compatibility, shadow-read p99 latency & semantic diff verification, transaction-mode connection pooler hygiene, long-running transaction lock-queue pre-flight gates, SHA-256 artifact immutability, instant feature-flag read rollback, autovacuum dead-tuple bloat & WAL disk headroom, and tamper-evident HMAC-SHA256 ledgers with native **OASIS SARIF 2.1.0** export.
2. **`locksafe_ddl_and_backfill_engine.py`** -- PostgreSQL/MySQL DDL lock-mode classifier (`classify_ddl_lock`), lock-queue amplification simulator (`simulate_lock_queue`), strict sequential `ExpandContractStateMachine` with instant bake-window read rollback, and adaptive `ChunkedBackfillController` with replica-lag/bloat throttling and resumable checkpoints.
3. **`dualwrite_parity_and_migration_ledger.py`** -- Canonical row-level SHA-256 `DualWriteParityVerifier`, shadow-read p99 latency & semantic mismatch evaluator, and tamper-evident HMAC-SHA256 `MigrationAuditLedger`.
4. **`test_zerodowntime_db_migration_lab_suite.py`** -- **386 independent offline unit tests (100% PASS)**.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Commercial Upgrade

Upgrade to **`LS-211 ($24)`** (*Zero-Downtime Database Schema Migration, Dual-Write Verify & Lock-Timeout Rollback Kit*) at https://laabe-studio.pages.dev/ for 24-rule (`ZDMG001`-`ZDMG024`) production Python + TypeScript CLI packs, interactive HTML migration workbench, CI/CD SARIF workflows, and multi-seat commercial licensing.
