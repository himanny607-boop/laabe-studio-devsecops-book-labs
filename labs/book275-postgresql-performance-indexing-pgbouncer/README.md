# Book275 Companion Code Lab — 2027 PostgreSQL Performance Engineering, Indexing & PgBouncer Pooling

> **Book:** *2027 PostgreSQL Performance Engineering, Indexing & PgBouncer Pooling* (Laabe Studio / QuanTong Master Inc.)
> **Runtime:** Python 3.11+ (100% Standard Library · 0 Third-Party Dependencies · 0 Network Calls · 0 `.pyc` Artifacts)
> **Test Suite:** `265` Independent Unit Tests (`100% PASS`)
> **Turnkey Pro Upgrade:** **`LS-172 ($19)`** — *PostgreSQL Performance Engineering, Indexing & PgBouncer Pooling Pro Kit* -> https://laabe-studio.pages.dev/

## Modules Included

1. **`pg_performance_config_auditor.py`** — 18-rule deterministic static auditor (`PGP001`–`PGP018`) inspecting `postgresql.conf`, `pgbouncer.ini`, and SQL migration/query scripts for `shared_buffers`, `work_mem`, `max_connections`, NVMe `random_page_cost`, `effective_cache_size`, `autovacuum`, timeouts, WAL checkpoints, `pg_stat_statements`, non-concurrent DDL, `SELECT *`/deep `OFFSET`, non-sargable predicates, unindexed FKs, PgBouncer `session` mode, pool over-sizing, prepared statements, `scram-sha-256`/TLS, and durability flags. Exports JSON scorecards and OASIS **SARIF 2.1.0**.
2. **`pg_index_and_vacuum_engine.py`** — Equality-Before-Range B-Tree / Covering (`INCLUDE`) / Partial / GIN / BRIN index advisor, B-Tree page-depth & footprint estimator, O(N) `OFFSET` vs. O(log N) keyset cursor pagination simulator, MVCC HOT update & dead-tuple bloat model, and per-table `autovacuum` + XID wraparound runway planner.
3. **`pgbouncer_pool_and_memory_planner.py`** — OOM-safe PostgreSQL RAM budget allocator, Little's Law PgBouncer `transaction` pool sizer & backend RAM savings model, `AccessExclusiveLock` DDL queue blast-radius simulator, and P50/P95/P99 SLA + DB FinOps ROI calculator.
4. **`test_pg_performance_lab_suite.py`** — 265 zero-dependency `unittest` verification cases covering all 18 rules, SARIF 2.1.0 schema, indexing math, MVCC/XID safety, PgBouncer queueing, and FinOps gates.

## Quick Run (Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
