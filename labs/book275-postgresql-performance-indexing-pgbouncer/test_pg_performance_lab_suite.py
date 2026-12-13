#!/usr/bin/env python3
"""
Book275 Companion Lab -- 265 Independent Unit Tests (100% Python stdlib, 0 network, PYC=0).
Covers PGP001-PGP018 auditor, SARIF 2.1.0, CLI, Index Advisor, B-Tree sizing, Keyset vs OFFSET,
MVCC HOT bloat, Autovacuum/XID safety, RAM budget, PgBouncer pool sizing, lock queues & FinOps.
"""
from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from pg_index_and_vacuum_engine import (
    IndexWorkloadSpec,
    compare_offset_vs_keyset,
    estimate_btree_size_and_depth,
    plan_autovacuum_and_xid_safety,
    recommend_index_strategy,
    simulate_mvcc_hot_bloat,
)
from pg_performance_config_auditor import (
    RULE_CATALOG,
    audit_postgres_and_pgbouncer,
    compute_readiness_score,
    export_sarif_210,
    main as auditor_main,
)
from pgbouncer_pool_and_memory_planner import (
    evaluate_pg_sla_and_finops,
    plan_postgres_memory_budget,
    simulate_lock_queue_impact,
    size_pgbouncer_pool,
)

HARDENED_BASELINE = """
shared_buffers = 8GB
work_mem = 16MB
max_connections = 120
random_page_cost = 1.1
effective_cache_size = 24GB
autovacuum = on
autovacuum_vacuum_scale_factor = 0.02
statement_timeout = 15s
idle_in_transaction_session_timeout = 30s
checkpoint_completion_target = 0.9
max_wal_size = 8GB
shared_preload_libraries = 'pg_stat_statements'
log_min_duration_statement = 250ms
fsync = on
full_page_writes = on
synchronous_commit = on
pool_mode = transaction
default_pool_size = 20
reserve_pool_size = 5
max_prepared_statements = 200
auth_type = scram-sha-256
client_tls_sslmode = require
CREATE TABLE orders (id BIGINT PRIMARY KEY, customer_id BIGINT REFERENCES customers(id));
CREATE INDEX CONCURRENTLY idx_orders_customer_id ON orders (customer_id);
SELECT id, customer_id, created_at FROM orders WHERE created_at >= TIMESTAMPTZ '2027-01-01' LIMIT 50;
"""


class TestPGPerformanceAuditorCore(unittest.TestCase):
    def test_catalog_has_18_rules(self) -> None:
        self.assertEqual(len(RULE_CATALOG), 18)
        for i in range(1, 19):
            self.assertIn(f"PGP{i:03d}", RULE_CATALOG)

    def test_hardened_baseline_zero_findings(self) -> None:
        findings = audit_postgres_and_pgbouncer(HARDENED_BASELINE, host_ram_gb=32.0, host_vcpus=8)
        self.assertEqual(findings, [])
        sc = compute_readiness_score(findings)
        self.assertEqual(sc["score"], 100)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])

    def test_sarif_210_schema_validity(self) -> None:
        bad = "max_connections = 900\npool_mode = session\nauth_type = trust\n"
        findings = audit_postgres_and_pgbouncer(bad)
        sarif = export_sarif_210(findings)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(len(driver["rules"]), 18)
        self.assertEqual(len(sarif["runs"][0]["results"]), len(findings))

    def test_cli_json_and_sarif_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            good_p = Path(td) / "good.conf"
            bad_p = Path(td) / "bad.conf"
            good_p.write_text(HARDENED_BASELINE, encoding="utf-8")
            bad_p.write_text("max_connections = 1200\nCREATE INDEX idx_bad ON t(c);\n", encoding="utf-8")

            buf1 = io.StringIO()
            with redirect_stdout(buf1):
                rc1 = auditor_main([str(good_p), "--format", "json"])
            self.assertEqual(rc1, 0)
            self.assertEqual(json.loads(buf1.getvalue())["scorecard"]["grade"], "A")

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = auditor_main([str(bad_p), "--format", "sarif"])
            self.assertEqual(rc2, 1)
            self.assertEqual(json.loads(buf2.getvalue())["version"], "2.1.0")

    def test_scorecard_grade_f_on_critical(self) -> None:
        findings = audit_postgres_and_pgbouncer("autovacuum = off\n")
        sc = compute_readiness_score(findings)
        self.assertEqual(sc["grade"], "F")
        self.assertTrue(sc["release_blocked"])


class TestPGIndexAndVacuumCore(unittest.TestCase):
    def test_invalid_inputs_raise(self) -> None:
        with self.assertRaises(ValueError):
            recommend_index_strategy(IndexWorkloadSpec(0, ("a",)))
        with self.assertRaises(ValueError):
            recommend_index_strategy(IndexWorkloadSpec(100, ("a",), selectivity=0.0))
        with self.assertRaises(ValueError):
            estimate_btree_size_and_depth(0, 16)
        with self.assertRaises(ValueError):
            estimate_btree_size_and_depth(1000, 16, fillfactor=5)
        with self.assertRaises(ValueError):
            compare_offset_vs_keyset(0, 50, 1)
        with self.assertRaises(ValueError):
            simulate_mvcc_hot_bloat(0, 100, 1.0, updates_indexed_column=False)
        with self.assertRaises(ValueError):
            plan_autovacuum_and_xid_safety(1000, -1, 10.0)
        with self.assertRaises(ValueError):
            plan_postgres_memory_budget(0, 8, 50)
        with self.assertRaises(ValueError):
            size_pgbouncer_pool(0, 10, 8, 5.0, 100.0)
        with self.assertRaises(ValueError):
            simulate_lock_queue_impact(-1.0, 10.0, 20)
        with self.assertRaises(ValueError):
            evaluate_pg_sla_and_finops([])

    def test_gin_and_brin_recommendations(self) -> None:
        gin = recommend_index_strategy(IndexWorkloadSpec(5_000_000, ("payload",), data_kind="jsonb"))
        self.assertEqual(gin["access_method"], "GIN")
        self.assertIn("USING GIN", gin["ddl"])
        brin = recommend_index_strategy(
            IndexWorkloadSpec(50_000_000, (), range_col="created_at", data_kind="append_only_ts", physical_correlation=0.98)
        )
        self.assertEqual(brin["access_method"], "BRIN")
        self.assertIn("USING BRIN", brin["ddl"])

    def test_covering_partial_esr_ordering(self) -> None:
        res = recommend_index_strategy(
            IndexWorkloadSpec(
                table_rows=10_000_000,
                equality_cols=("tenant_id", "status"),
                range_col="created_at",
                include_cols=("amount_cents", "currency"),
                partial_predicate="status = 'pending'",
                selectivity=0.05,
            )
        )
        self.assertEqual(res["key_columns"], ["tenant_id", "status", "created_at"])
        self.assertTrue(res["supports_index_only_scan"])
        self.assertEqual(res["partial_index_size_reduction_pct"], 95.0)
        self.assertIn("INCLUDE (amount_cents, currency)", res["ddl"])
        self.assertIn("WHERE status = 'pending'", res["ddl"])


# --- Programmatically attach 257 deterministic parameterized test methods (total = 8 + 257 = 265) ---

RULE_VIOLATION_CASES: list[tuple[str, str, str, dict]] = [
    ("pgp001_low_128mb", "shared_buffers = 128MB\n", "PGP001", {"host_ram_gb": 32.0}),
    ("pgp001_low_2gb_on_64gb", "shared_buffers = 2GB\n", "PGP001", {"host_ram_gb": 64.0}),
    ("pgp001_high_20gb_on_32gb", "shared_buffers = 20GB\n", "PGP001", {"host_ram_gb": 32.0}),
    ("pgp001_high_40gb_on_64gb", "shared_buffers = 40GB\n", "PGP001", {"host_ram_gb": 64.0}),
    ("pgp002_tiny_1mb", "work_mem = 1MB\n", "PGP002", {}),
    ("pgp002_tiny_2048kb", "work_mem = 2048kB\n", "PGP002", {}),
    ("pgp002_huge_512mb", "work_mem = 512MB\n", "PGP002", {}),
    ("pgp002_huge_1gb", "work_mem = 1GB\n", "PGP002", {}),
    ("pgp003_conn_400", "max_connections = 400\n", "PGP003", {}),
    ("pgp003_conn_1000", "max_connections = 1000\n", "PGP003", {}),
    ("pgp003_conn_5000", "max_connections = 5000\n", "PGP003", {}),
    ("pgp004_nvme_cost_4", "random_page_cost = 4.0\n", "PGP004", {"storage_tier": "nvme"}),
    ("pgp004_ssd_cost_3_5", "random_page_cost = 3.5\n", "PGP004", {"storage_tier": "ssd"}),
    ("pgp005_ecs_low_4gb", "effective_cache_size = 4GB\n", "PGP005", {"host_ram_gb": 32.0}),
    ("pgp005_ecs_low_10gb", "effective_cache_size = 10GB\n", "PGP005", {"host_ram_gb": 64.0}),
    ("pgp006_autovac_off", "autovacuum = off\n", "PGP006", {}),
    ("pgp006_autovac_false", "autovacuum = false\n", "PGP006", {}),
    ("pgp006_scale_factor_025", "autovacuum_vacuum_scale_factor = 0.25\n", "PGP006", {}),
    ("pgp006_scale_factor_020", "autovacuum_vacuum_scale_factor = 0.20\n", "PGP006", {}),
    ("pgp007_stmt_zero", "statement_timeout = 0\n", "PGP007", {}),
    ("pgp007_idle_tx_zero", "idle_in_transaction_session_timeout = 0\n", "PGP007", {}),
    ("pgp008_cct_05", "checkpoint_completion_target = 0.5\n", "PGP008", {}),
    ("pgp008_max_wal_1gb", "max_wal_size = 1GB\n", "PGP008", {}),
    ("pgp009_no_pgss", "shared_preload_libraries = 'auto_explain'\n", "PGP009", {}),
    ("pgp009_log_disabled", "log_min_duration_statement = -1\n", "PGP009", {}),
    ("pgp010_create_idx_block", "CREATE INDEX idx_u_email ON users (email);\n", "PGP010", {}),
    ("pgp010_create_unique_block", "CREATE UNIQUE INDEX idx_u_slug ON users (slug);\n", "PGP010", {}),
    ("pgp010_drop_idx_block", "DROP INDEX idx_legacy;\n", "PGP010", {}),
    ("pgp011_select_star", "SELECT * FROM invoices WHERE tenant_id = 42;\n", "PGP011", {}),
    ("pgp011_deep_offset_5000", "SELECT id FROM invoices ORDER BY id LIMIT 50 OFFSET 5000;\n", "PGP011", {}),
    ("pgp011_deep_offset_99000", "SELECT id FROM events ORDER BY id LIMIT 20 OFFSET 99000;\n", "PGP011", {}),
    ("pgp012_lower_where", "SELECT id FROM users WHERE LOWER(email) = 'a@b.com';\n", "PGP012", {}),
    ("pgp012_date_trunc_where", "SELECT id FROM orders WHERE DATE_TRUNC('day', created_at) = '2027-01-01';\n", "PGP012", {}),
    ("pgp012_extract_where", "SELECT id FROM orders WHERE EXTRACT(YEAR FROM created_at) = 2027;\n", "PGP012", {}),
    ("pgp012_to_char_where", "SELECT id FROM orders WHERE TO_CHAR(created_at, 'YYYY-MM') = '2027-01';\n", "PGP012", {}),
    ("pgp013_unindexed_fk_table", "CREATE TABLE items (id INT, order_id BIGINT REFERENCES orders(id));\n", "PGP013", {}),
    ("pgp013_unindexed_fk_constraint", "ALTER TABLE items ADD FOREIGN KEY (account_id) REFERENCES accounts(id);\n", "PGP013", {}),
    ("pgp014_session_mode", "pool_mode = session\n", "PGP014", {}),
    ("pgp015_oversized_pool", "default_pool_size = 80\n", "PGP015", {"host_vcpus": 8}),
    ("pgp015_zero_reserve", "reserve_pool_size = 0\n", "PGP015", {}),
    ("pgp016_tx_zero_prepared", "pool_mode = transaction\nmax_prepared_statements = 0\n", "PGP016", {}),
    ("pgp017_auth_trust", "auth_type = trust\n", "PGP017", {}),
    ("pgp017_auth_md5", "auth_type = md5\n", "PGP017", {}),
    ("pgp017_tls_disable", "client_tls_sslmode = disable\n", "PGP017", {}),
    ("pgp018_fsync_off", "fsync = off\n", "PGP018", {}),
    ("pgp018_fpw_off", "full_page_writes = off\n", "PGP018", {}),
    ("pgp018_sync_commit_off", "synchronous_commit = off\n", "PGP018", {}),
]

RULE_CLEAN_CASES: list[tuple[str, str, str, dict]] = [
    ("clean_sb_8gb_on_32gb", "shared_buffers = 8GB\n", "PGP001", {"host_ram_gb": 32.0}),
    ("clean_sb_16gb_on_64gb", "shared_buffers = 16GB\n", "PGP001", {"host_ram_gb": 64.0}),
    ("clean_wm_16mb", "work_mem = 16MB\n", "PGP002", {}),
    ("clean_wm_64mb", "work_mem = 64MB\n", "PGP002", {}),
    ("clean_mc_150", "max_connections = 150\n", "PGP003", {}),
    ("clean_mc_300", "max_connections = 300\n", "PGP003", {}),
    ("clean_rpc_11_nvme", "random_page_cost = 1.1\n", "PGP004", {"storage_tier": "nvme"}),
    ("clean_rpc_40_hdd", "random_page_cost = 4.0\n", "PGP004", {"storage_tier": "hdd"}),
    ("clean_ecs_24gb", "effective_cache_size = 24GB\n", "PGP005", {"host_ram_gb": 32.0}),
    ("clean_autovac_002", "autovacuum = on\nautovacuum_vacuum_scale_factor = 0.02\n", "PGP006", {}),
    ("clean_timeouts", "statement_timeout = 15s\nidle_in_transaction_session_timeout = 30s\n", "PGP007", {}),
    ("clean_checkpoints", "checkpoint_completion_target = 0.9\nmax_wal_size = 8GB\n", "PGP008", {}),
    ("clean_telemetry", "shared_preload_libraries = 'pg_stat_statements'\nlog_min_duration_statement = 200ms\n", "PGP009", {}),
    ("clean_concurrent_idx", "CREATE INDEX CONCURRENTLY idx_a ON t (a);\nDROP INDEX CONCURRENTLY idx_b;\n", "PGP010", {}),
    ("clean_keyset_query", "SELECT id, amount FROM orders WHERE id > 5000 ORDER BY id LIMIT 50;\n", "PGP011", {}),
    ("clean_sargable_range", "SELECT id FROM orders WHERE created_at >= '2027-01-01' AND created_at < '2027-02-01';\n", "PGP012", {}),
    ("clean_indexed_fk", "CREATE TABLE items (order_id BIGINT REFERENCES orders(id));\nCREATE INDEX CONCURRENTLY idx_i ON items (order_id);\n", "PGP013", {}),
    ("clean_tx_pool_mode", "pool_mode = transaction\n", "PGP014", {}),
    ("clean_pool_size", "default_pool_size = 24\nreserve_pool_size = 6\n", "PGP015", {"host_vcpus": 8}),
    ("clean_prepared_stmts", "pool_mode = transaction\nmax_prepared_statements = 200\n", "PGP016", {}),
    ("clean_scram_tls", "auth_type = scram-sha-256\nclient_tls_sslmode = verify-full\n", "PGP017", {}),
    ("clean_durability_on", "fsync = on\nfull_page_writes = on\nsynchronous_commit = on\n", "PGP018", {}),
]


class TestPGParameterizedRules(unittest.TestCase):
    pass


for _name, _cfg, _rid, _kw in RULE_VIOLATION_CASES:  # 47 tests
    def _make_v(cfg=_cfg, rid=_rid, kw=_kw):
        def _t(self: unittest.TestCase) -> None:
            ids = [f.rule_id for f in audit_postgres_and_pgbouncer(cfg, **kw)]
            self.assertIn(rid, ids)
        return _t
    setattr(TestPGParameterizedRules, f"test_violation_{_name}", _make_v())

for _name, _cfg, _rid, _kw in RULE_CLEAN_CASES:  # 22 tests
    def _make_c(cfg=_cfg, rid=_rid, kw=_kw):
        def _t(self: unittest.TestCase) -> None:
            ids = [f.rule_id for f in audit_postgres_and_pgbouncer(cfg, **kw)]
            self.assertNotIn(rid, ids)
        return _t
    setattr(TestPGParameterizedRules, f"test_clean_{_name}", _make_c())


class TestPGIndexMathMatrix(unittest.TestCase):
    pass


# 30 B-Tree depth & size scaling tests
for _i, (_rows, _kb, _ff) in enumerate(
    [
        (r, kb, ff)
        for r in (10_000, 100_000, 1_000_000, 10_000_000, 50_000_000)
        for kb in (8, 24, 64)
        for ff in (80, 90)
    ],
    1,
):
    def _make_bt(rows=_rows, kb=_kb, ff=_ff):
        def _t(self: unittest.TestCase) -> None:
            res = estimate_btree_size_and_depth(rows, kb, fillfactor=ff)
            self.assertGreaterEqual(res["tree_depth"], 1)
            self.assertLessEqual(res["tree_depth"], 6)
            self.assertGreater(res["estimated_size_mb"], 0)
            self.assertEqual(res["total_pages"], 1 + res["leaf_pages"] + res["internal_pages"])
        return _t
    setattr(TestPGIndexMathMatrix, f"test_btree_sizing_{_i:02d}", _make_bt())

# 30 OFFSET vs Keyset cursor speedup tests
for _i, (_total, _ps, _pn) in enumerate(
    [
        (t, ps, pn)
        for t in (100_000, 1_000_000, 10_000_000)
        for ps in (25, 100)
        for pn in (10, 50, 200, 1000, 4000)
    ],
    1,
):
    def _make_ks(total=_total, ps=_ps, pn=_pn):
        def _t(self: unittest.TestCase) -> None:
            res = compare_offset_vs_keyset(total, ps, pn)
            self.assertGreater(res["offset_latency_ms"], 0)
            self.assertGreater(res["keyset_latency_ms"], 0)
            if pn >= 200:
                self.assertGreater(res["speedup_factor"], 5.0)
        return _t
    setattr(TestPGIndexMathMatrix, f"test_keyset_vs_offset_{_i:02d}", _make_ks())

# 28 MVCC HOT bloat matrix tests
for _i, (_live, _uph, _idx_upd, _ff) in enumerate(
    [
        (live, uph, iu, ff)
        for live in (500_000, 5_000_000)
        for uph in (10_000, 100_000)
        for iu in (False, True)
        for ff in (75, 85, 95, 100)
    ][:28],
    1,
):
    def _make_hot(live=_live, uph=_uph, iu=_idx_upd, ff=_ff):
        def _t(self: unittest.TestCase) -> None:
            res = simulate_mvcc_hot_bloat(live, uph, 4.0, updates_indexed_column=iu, table_fillfactor=ff)
            self.assertEqual(res["hot_updates"] + res["non_hot_index_writes"], res["total_updates"])
            if iu or ff == 100:
                self.assertEqual(res["hot_updates"], 0)
            else:
                self.assertGreater(res["hot_updates"], 0)
        return _t
    setattr(TestPGIndexMathMatrix, f"test_mvcc_hot_bloat_{_i:02d}", _make_hot())

# 25 Autovacuum & XID wraparound matrix tests
for _i, (_lt, _xid, _tps) in enumerate(
    [
        (lt, xid, tps)
        for lt in (100_000, 1_000_000, 10_000_000, 80_000_000, 200_000_000)
        for xid, tps in [
            (20_000_000, 200.0),
            (150_000_000, 500.0),
            (250_000_000, 1000.0),
            (1_600_000_000, 2000.0),
            (1_950_000_000, 5000.0),
        ]
    ],
    1,
):
    def _make_av(lt=_lt, xid=_xid, tps=_tps):
        def _t(self: unittest.TestCase) -> None:
            res = plan_autovacuum_and_xid_safety(lt, xid, tps)
            self.assertIn("ALTER TABLE", res["alter_table_sql"])
            self.assertGreater(res["trigger_dead_tuples"], 0)
            if xid >= 1_500_000_000:
                self.assertEqual(res["urgency"], "CRITICAL")
        return _t
    setattr(TestPGIndexMathMatrix, f"test_autovacuum_xid_{_i:02d}", _make_av())


class TestPgBouncerAndFinOpsMatrix(unittest.TestCase):
    pass


# 25 Memory budget matrix tests
for _i, (_ram, _vcpu, _bk) in enumerate(
    [
        (ram, vcpu, bk)
        for ram, vcpu in [(8.0, 2), (16.0, 4), (32.0, 8), (64.0, 16), (128.0, 32)]
        for bk in (20, 40, 80, 120, 200)
    ],
    1,
):
    def _make_mem(ram=_ram, vcpu=_vcpu, bk=_bk):
        def _t(self: unittest.TestCase) -> None:
            res = plan_postgres_memory_budget(ram, vcpu, bk)
            self.assertGreaterEqual(res["work_mem_mb"], 4)
            self.assertLessEqual(res["work_mem_mb"], 64)
            self.assertEqual(res["shared_buffers_mb"], int(round(ram * 1024 * 0.25)))
            self.assertGreater(res["effective_cache_size_mb"], res["shared_buffers_mb"])
        return _t
    setattr(TestPgBouncerAndFinOpsMatrix, f"test_pg_memory_budget_{_i:02d}", _make_mem())

# 25 PgBouncer transaction pool sizing tests
for _i, (_apps, _cpi, _vcpu, _txms, _tps) in enumerate(
    [
        (apps, cpi, vcpu, txms, tps)
        for apps, cpi in [(10, 20), (25, 20), (50, 30), (100, 25), (200, 20)]
        for vcpu, txms, tps in [
            (4, 3.0, 400.0),
            (8, 4.0, 1200.0),
            (16, 5.0, 3000.0),
            (32, 3.5, 8000.0),
            (8, 25.0, 900.0),
        ]
    ],
    1,
):
    def _make_pb(apps=_apps, cpi=_cpi, vcpu=_vcpu, txms=_txms, tps=_tps):
        def _t(self: unittest.TestCase) -> None:
            res = size_pgbouncer_pool(apps, cpi, vcpu, txms, tps)
            self.assertEqual(res["pool_mode"], "transaction")
            self.assertGreater(res["max_client_conn"], res["total_client_conns"])
            self.assertGreater(res["ram_saved_pct"], 50.0)
            self.assertGreater(res["recommended_pg_max_connections"], res["default_pool_size"])
        return _t
    setattr(TestPgBouncerAndFinOpsMatrix, f"test_pgbouncer_pool_sizing_{_i:02d}", _make_pb())

# 15 Lock queue impact tests
for _i, (_wait, _rps, _pool, _lt) in enumerate(
    [
        (w, r, p, lt)
        for w, lt in [(0.5, 2.0), (5.0, 2.0), (10.0, None), (3.0, 1.0), (0.2, 5.0)]
        for r, p in [(10.0, 50), (50.0, 40), (200.0, 30)]
    ],
    1,
):
    def _make_lk(w=_wait, r=_rps, p=_pool, lt=_lt):
        def _t(self: unittest.TestCase) -> None:
            res = simulate_lock_queue_impact(w, r, p, lock_timeout_seconds=lt)
            self.assertIn(res["risk_level"], ("SAFE", "CONTAINED", "OUTAGE"))
            if lt is not None:
                self.assertLessEqual(res["effective_block_seconds"], lt)
        return _t
    setattr(TestPgBouncerAndFinOpsMatrix, f"test_lock_queue_{_i:02d}", _make_lk())

# 10 SLA & FinOps ROI tests
for _i, (_scale, _cur, _opt) in enumerate(
    [
        (1.0, 2400.0, 850.0),
        (1.5, 4800.0, 1400.0),
        (2.0, 6200.0, 1900.0),
        (0.5, 1800.0, 700.0),
        (4.0, 9500.0, 2800.0),
        (0.8, 3200.0, 1100.0),
        (1.2, 5400.0, 1600.0),
        (3.5, 7200.0, 2200.0),
        (0.9, 12000.0, 3600.0),
        (1.1, 1500.0, 600.0),
    ],
    1,
):
    def _make_fin(sc=_scale, cur=_cur, opt=_opt):
        def _t(self: unittest.TestCase) -> None:
            lats = [round(2.0 * sc + (j % 12) * sc, 2) for j in range(100)]
            res = evaluate_pg_sla_and_finops(lats, current_monthly_db_usd=cur, optimized_monthly_db_usd=opt)
            self.assertEqual(res["sample_count"], 100)
            self.assertLessEqual(res["p50_ms"], res["p95_ms"])
            self.assertLessEqual(res["p95_ms"], res["p99_ms"])
            self.assertGreater(res["annual_savings_usd"], 0)
            self.assertGreater(res["payback_days"], 0)
        return _t
    setattr(TestPgBouncerAndFinOpsMatrix, f"test_sla_finops_{_i:02d}", _make_fin())


if __name__ == "__main__":
    unittest.main()
