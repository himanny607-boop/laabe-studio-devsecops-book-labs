# Book292 Companion Lab — 2027 Zero-Downtime Database Migrations: Expand-Contract & Rollback

Zero-dependency Python 3.11+ laboratory accompanying **Book 292** (*2027 Zero-Downtime Database Migrations: Expand-Contract & Rollback*) by **Laabe Studio**.

## Modules

1. `zdm_migration_security_auditor.py` — 18-rule static SQL DDL & migration pipeline auditor (`ZDM001`–`ZDM018`), 0–100 migration readiness scorecard (A–F + CI release gate), and OASIS SARIF 2.1.0 exporter.
2. `expand_contract_orchestrator.py` — `ExpandContractStateMachine` (strict monotonic Expand-Contract phase gates + pre-contract instant rollback + point-of-no-return guard), `LockQueueImpactAnalyzer` (PostgreSQL DDL lock-queue pileup & `lock_timeout` retry simulator), and `LiveSQLiteExpandContractHarness` (runnable stdlib `sqlite3` Expand -> Dual-Write -> Keyset Backfill -> SHA-256 Parity -> Read Cutover harness).
3. `backfill_parity_and_rollback_engine.py` — `ChunkedBackfillThrottler` (adaptive keyset-cursor backfill with replica-lag & primary CPU circuit breakers), `ShadowParityChecksumVerifier` (chunk/row SHA-256 diff & repair queue), `MigrationRollbackPlaybookEngine` (N-1/N compatibility & canary error-budget auto-rollback), and `MigrationAuditChain` (HMAC-SHA256 tamper-evident migration ledger).
4. `test_zdm_migration_lab_suite.py` — **305** independent zero-dependency `unittest` verification cases.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Upgrade

Upgrade to **`LS-185` ($29)** (*Zero-Downtime Database Migrations, Expand-Contract & Rollback Pro Kit*) for production PostgreSQL/MySQL CI plugins, automated dual-write trigger templates, and team licensing: https://laabe-studio.pages.dev/
