# Book 348 Companion Lab (Lab #127) -- Cloud Database Cost Optimization: PostgreSQL, AWS RDS & Snowflake Query FinOps (2027 Edition)

Zero-dependency Python 3.11+ MIT-licensed database FinOps engineering lab accompanying **Book 348** (*Cloud Database Cost Optimization: PostgreSQL, AWS RDS & Snowflake Query FinOps (2027 Edition)*).

## Modules Included

1. **`db_finops_policy_auditor.py`** -- 18 deterministic FinOps-as-Code rules (`DBFN001`-`DBFN018`) governing PostgreSQL dead-tuple bloat (`<=15%`), unused/duplicate indexes, autovacuum freeze safety (`<=50%` XID age), temp-file spill limits (`<=512 MB/hr`), PgBouncer/RDS Proxy pooling, AWS RDS `gp2 -> gp3` migration, CPU/IOPS rightsizing, Graviton arm64 + `>=70%` RI coverage, non-prod Multi-AZ & stale snapshot cleanup, VPC endpoint egress control, Snowflake `AUTO_SUSPEND <= 60s` + `AUTO_RESUME`, warehouse idle credit (`<=15%`) & remote spill (`<=5%`), Resource Monitor hard caps (`75%/95%/100%`), statement/queue timeouts (`<=900s`/`<=300s`), micro-partition pruning (`>=0.70`) & clustering depth (`<=4.0`), `TRANSIENT` staging tables with `<=1d` Time Travel, FinOps chargeback tags, and CI/CD query cost regression gates with native **OASIS SARIF 2.1.0** export.
2. **`postgres_rds_cost_optimizer.py`** -- Pure stdlib `PostgresPlanAndIndexAnalyzer` (EXPLAIN JSON seq-scan, disk sort, hash spill, unused & left-prefix redundant B-tree index detection, bloat reclaim estimator) and `RDSRightsizingAdvisor` (`gp2 -> gp3`, Graviton arm64, downsizing, non-prod Multi-AZ removal, and 1yr/3yr RI savings calculator).
3. **`snowflake_finops_and_budget_governor.py`** -- Pure stdlib `SnowflakeCreditEstimator` (XS-4XL credit burn, auto-suspend savings, Time Travel + Fail-safe storage TB-month model), `QueryCostBudgetGate` (CI/CD SQL budget/scan/pruning/`SELECT *`/`CROSS JOIN` gate), and `FinOpsSavingsLedger` (tamper-evident HMAC-SHA256 savings chain).
4. **`test_cloud_db_finops_lab_suite.py`** -- **502 independent offline unit tests (100% PASS)**.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
