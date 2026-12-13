# Book271 Companion Code Lab — 2027 DuckDB & Parquet Local-First Analytics & Zero-Warehouse Engineering

> **Book:** *2027 DuckDB & Parquet Local-First Analytics & Zero-Warehouse Engineering* (Laabe Studio / QuanTong Master Inc.)
> **Runtime:** Python 3.11+ (100% Standard Library · 0 Third-Party Dependencies · 0 Network Calls · 0 `.pyc` Artifacts)
> **Test Suite:** `260` Independent Unit Tests (`100% PASS`)
> **Turnkey Pro Upgrade:** **`LS-171 ($24)`** — *DuckDB & Parquet Local-First Analytics & Zero-Warehouse Engineering Pro Kit* -> https://laabe-studio.pages.dev/

## Modules Included

1. **`duckdb_parquet_config_auditor.py`** — 18-rule deterministic static auditor (`DKP001`–`DKP018`) inspecting DuckDB SQL/session settings and Parquet pipeline specs for unbounded `memory_limit`, missing `temp_directory` spill paths, multi-tenant `enable_external_access`, unsigned extensions, undersized/oversized row groups, `UNCOMPRESSED`/`GZIP` codecs, Hive partition over-fragmentation, `SELECT *`, non-sargable `WHERE` filters, `preserve_insertion_order`, unpinned `threads`, missing `httpfs` retries/metadata cache, hardcoded S3 keys, missing `union_by_name`, ZSTD level extremes, non-atomic overwrites, and unsorted Parquet exports. Exports JSON readiness scorecards and OASIS **SARIF 2.1.0**.
2. **`parquet_pruning_and_layout_engine.py`** — Columnar Parquet layout & pruning simulator computing `ZSTD`/`SNAPPY`/`GZIP` compression footprints, row-group sizing, min/max zone-map + Bloom filter row-group skipping, First-Fit Decreasing small-file compaction planning (zero data loss), and columnar projection pushdown + late materialization savings.
3. **`zero_warehouse_finops_engine.py`** — Zero-Warehouse TCO & execution planner modeling out-of-core `memory_limit` + NVMe spill budgets, Cloud Data Warehouse vs. DuckDB + S3/R2 Parquet monthly/annual ROI & payback days, idempotent incremental watermark partition rewrites, and P50/P95/P99 analytical SLA gates.
4. **`test_duckdb_parquet_lab_suite.py`** — 260 zero-dependency `unittest` verification cases covering every rule, pruning invariant, compaction guarantee, and FinOps TCO formula.

## Quick Run (Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
