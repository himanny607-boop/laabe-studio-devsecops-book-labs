#!/usr/bin/env python3
"""
test_sqlbench_zeroops.py — 44 Deterministic Unit & Concurrency Tests for Book79.
Run with: python3 -B -m unittest discover -s code_samples -v
"""
from __future__ import annotations

import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from sqlbench_query_planner import (
    GatePolicy,
    analyze_query_plan,
    audit_schema_indexes,
    benchmark_query,
    compute_schema_fingerprint,
    evaluate_query_gate,
    inspect_vdbe_bytecode,
    main as planner_cli_main,
    recommend_covering_index,
    render_gate_markdown,
)
from zeroops_wal_engine import (
    MigrationDriftError,
    MigrationRunner,
    PragmaProfile,
    SchemaMigration,
    ZeroOpsSQLiteEngine,
    configure_connection,
    online_backup_verified,
)


def _seed_orders_db(conn: sqlite3.Connection, n_rows: int = 600) -> None:
    conn.executescript(
        """
        PRAGMA foreign_keys = ON;
        CREATE TABLE customers (
            customer_id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE
        ) STRICT;

        CREATE TABLE orders (
            order_id INTEGER PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            customer_id INTEGER NOT NULL REFERENCES customers(customer_id),
            status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            total_cents INTEGER NOT NULL,
            notes TEXT
        ) STRICT;
        """
    )
    tenants = ("t_alpha", "t_beta", "t_gamma")
    statuses = ("paid", "pending", "refunded")
    for cid in range(1, 31):
        t = tenants[cid % 3]
        conn.execute(
            "INSERT INTO customers (customer_id, tenant_id, email) VALUES (?, ?, ?)",
            (cid, t, f"user{cid}@example.test"),
        )
    rows = []
    for oid in range(1, n_rows + 1):
        cid = (oid % 30) + 1
        t = tenants[cid % 3]
        st = statuses[oid % 3]
        day = (oid % 28) + 1
        rows.append((oid, t, cid, st, f"2026-06-{day:02d}T12:00:00Z", 1000 + (oid * 17) % 9000, f"memo-{oid}"))
    conn.executemany(
        "INSERT INTO orders (order_id, tenant_id, customer_id, status, created_at, total_cents, notes) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    conn.commit()


class TestQueryPlanAnalyzer(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = sqlite3.connect(":memory:")
        _seed_orders_db(self.conn)

    def tearDown(self) -> None:
        self.conn.close()

    def test_01_detects_full_table_scan_without_index(self) -> None:
        rep = analyze_query_plan(
            self.conn,
            "SELECT order_id, total_cents FROM orders WHERE tenant_id = ? AND status = ?",
            ("t_alpha", "paid"),
        )
        self.assertIn("orders", rep.full_table_scans)
        self.assertFalse(rep.uses_index)
        self.assertLess(rep.score, 80)

    def test_02_detects_temp_btree_for_unindexed_order_by(self) -> None:
        rep = analyze_query_plan(
            self.conn,
            "SELECT order_id, total_cents FROM orders WHERE tenant_id = ? ORDER BY created_at DESC",
            ("t_alpha",),
        )
        self.assertTrue(any("ORDER BY" in t for t in rep.temp_btrees))
        self.assertTrue(any("Temporary B-Tree" in w for w in rep.warnings))

    def test_03_covering_index_eliminates_scan_and_temp_btree(self) -> None:
        ddl = recommend_covering_index(
            "orders",
            equality_cols=("tenant_id", "status"),
            sort_or_range_cols=("created_at",),
            payload_cols=("total_cents",),
        )
        self.conn.execute(ddl)
        rep = analyze_query_plan(
            self.conn,
            "SELECT order_id, total_cents FROM orders WHERE tenant_id = ? AND status = ? ORDER BY created_at DESC",
            ("t_alpha", "paid"),
        )
        self.assertEqual(rep.full_table_scans, ())
        self.assertEqual(rep.temp_btrees, ())
        self.assertTrue(rep.is_covering_only)
        self.assertEqual(rep.score, 100)

    def test_04_non_covering_index_triggers_table_lookup(self) -> None:
        self.conn.execute("CREATE INDEX idx_ord_ts ON orders (tenant_id, status)")
        rep = analyze_query_plan(
            self.conn,
            "SELECT order_id, notes FROM orders WHERE tenant_id = ? AND status = ?",
            ("t_alpha", "paid"),
        )
        self.assertEqual(rep.full_table_scans, ())
        self.assertEqual(rep.covering_indexes, ())
        self.assertIn("idx_ord_ts", rep.index_searches)
        self.assertFalse(rep.is_covering_only)

    def test_05_integer_primary_key_lookup_detected(self) -> None:
        rep = analyze_query_plan(self.conn, "SELECT total_cents FROM orders WHERE order_id = ?", (42,))
        self.assertEqual(rep.full_table_scans, ())
        self.assertTrue(rep.uses_index)
        self.assertTrue(len(rep.pk_lookups) >= 1)
        self.assertEqual(rep.score, 100)

    def test_06_partial_index_used_when_predicate_matches(self) -> None:
        ddl = recommend_covering_index(
            "orders",
            equality_cols=("tenant_id",),
            sort_or_range_cols=("created_at",),
            payload_cols=("total_cents",),
            where_clause="status = 'pending'",
            index_name="idx_orders_pending_cov",
        )
        self.conn.execute(ddl)
        rep = analyze_query_plan(
            self.conn,
            "SELECT order_id, total_cents FROM orders WHERE tenant_id = ? AND status = 'pending' ORDER BY created_at",
            ("t_alpha",),
        )
        self.assertIn("idx_orders_pending_cov", rep.covering_indexes)
        self.assertTrue(rep.is_covering_only)

    def test_07_partial_index_ignored_when_predicate_mismatches(self) -> None:
        self.conn.execute(
            "CREATE INDEX idx_orders_pending_only ON orders (tenant_id, created_at) WHERE status = 'pending'"
        )
        rep = analyze_query_plan(
            self.conn,
            "SELECT order_id FROM orders WHERE tenant_id = ? AND status = 'paid'",
            ("t_alpha",),
        )
        self.assertIn("orders", rep.full_table_scans)

    def test_08_expression_index_eliminates_function_scan(self) -> None:
        self.conn.execute("CREATE INDEX idx_cust_lower_email ON customers (LOWER(email))")
        rep = analyze_query_plan(
            self.conn,
            "SELECT customer_id FROM customers WHERE LOWER(email) = ?",
            ("user5@example.test",),
        )
        self.assertEqual(rep.full_table_scans, ())
        self.assertTrue(rep.is_covering_only)

    def test_09_leftmost_prefix_rule_blocks_leading_column_skip(self) -> None:
        self.conn.execute("CREATE INDEX idx_ord_t_s_c ON orders (tenant_id, status, created_at)")
        rep = analyze_query_plan(
            self.conn,
            "SELECT notes FROM orders WHERE status = ?",
            ("paid",),
        )
        self.assertIn("orders", rep.full_table_scans)

    def test_10_vdbe_bytecode_proves_covering_avoids_deferred_seek(self) -> None:
        self.conn.execute(
            "CREATE INDEX idx_ord_cov_vdbe ON orders (tenant_id, status, total_cents)"
        )
        cov_vdbe = inspect_vdbe_bytecode(
            self.conn,
            "SELECT total_cents FROM orders WHERE tenant_id = ? AND status = ?",
            ("t_alpha", "paid"),
        )
        non_cov_vdbe = inspect_vdbe_bytecode(
            self.conn,
            "SELECT notes FROM orders WHERE tenant_id = ? AND status = ?",
            ("t_alpha", "paid"),
        )
        self.assertTrue(cov_vdbe.table_lookups_avoided)
        self.assertEqual(cov_vdbe.sorter_open_count, 0)
        self.assertGreater(non_cov_vdbe.idx_rowid_count, 0)

    def test_11_vdbe_detects_sorter_open_for_unindexed_sort(self) -> None:
        vdbe = inspect_vdbe_bytecode(
            self.conn,
            "SELECT order_id, notes FROM orders ORDER BY total_cents DESC",
        )
        self.assertGreater(vdbe.sorter_open_count, 0)
        self.assertGreater(vdbe.total_opcodes, 5)

    def test_12_report_to_dict_serializable(self) -> None:
        rep = analyze_query_plan(self.conn, "SELECT order_id FROM orders WHERE order_id = 1")
        encoded = json.dumps(rep.to_dict())
        decoded = json.loads(encoded)
        self.assertEqual(decoded["score"], 100)
        self.assertIn("nodes", decoded)

    def test_13_recommend_covering_index_deduplicates_columns(self) -> None:
        ddl = recommend_covering_index(
            "orders",
            equality_cols=("tenant_id", "status"),
            sort_or_range_cols=("status", "created_at"),
            payload_cols=("tenant_id", "total_cents"),
        )
        self.assertIn("(tenant_id, status, created_at, total_cents)", ddl)

    def test_14_recommend_covering_index_rejects_empty_columns(self) -> None:
        with self.assertRaises(ValueError):
            recommend_covering_index("orders")

    def test_15_benchmark_query_returns_valid_percentiles(self) -> None:
        self.conn.execute("CREATE INDEX idx_bench_cov ON orders (tenant_id, total_cents)")
        stats = benchmark_query(
            self.conn,
            "SELECT SUM(total_cents) FROM orders WHERE tenant_id = ?",
            ("t_alpha",),
            iterations=15,
        )
        self.assertEqual(stats["iterations"], 15)
        self.assertEqual(stats["row_count"], 1)
        self.assertLessEqual(stats["min_ms"], stats["p50_ms"])
        self.assertLessEqual(stats["p50_ms"], stats["p95_ms"])
        self.assertLessEqual(stats["p95_ms"], stats["max_ms"])

    def test_16_benchmark_query_rejects_zero_iterations(self) -> None:
        with self.assertRaises(ValueError):
            benchmark_query(self.conn, "SELECT 1", iterations=0)


class TestSchemaAuditAndCIGate(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = sqlite3.connect(":memory:")
        _seed_orders_db(self.conn)

    def tearDown(self) -> None:
        self.conn.close()

    def test_17_audit_detects_unindexed_foreign_key(self) -> None:
        audit = audit_schema_indexes(self.conn)
        self.assertIn(("orders", "customer_id", "customers"), audit.unindexed_foreign_keys)
        self.assertGreaterEqual(audit.issue_count, 1)

    def test_18_audit_clears_fk_warning_once_indexed(self) -> None:
        self.conn.execute("CREATE INDEX idx_orders_customer ON orders (customer_id)")
        audit = audit_schema_indexes(self.conn)
        self.assertEqual(audit.unindexed_foreign_keys, ())

    def test_19_audit_detects_duplicate_indexes(self) -> None:
        self.conn.execute("CREATE INDEX idx_dup_a ON orders (tenant_id, status)")
        self.conn.execute("CREATE INDEX idx_dup_b ON orders (tenant_id, status)")
        audit = audit_schema_indexes(self.conn)
        self.assertEqual(len(audit.duplicate_indexes), 1)

    def test_20_audit_detects_redundant_left_prefix_index(self) -> None:
        self.conn.execute("CREATE INDEX idx_narrow ON orders (tenant_id)")
        self.conn.execute("CREATE INDEX idx_broad ON orders (tenant_id, status, created_at)")
        audit = audit_schema_indexes(self.conn)
        self.assertTrue(
            any(r == ("orders", "idx_narrow", "idx_broad") for r in audit.redundant_prefix_indexes)
        )

    def test_21_audit_preserves_unique_narrow_index_not_redundant(self) -> None:
        self.conn.execute("CREATE UNIQUE INDEX idx_cust_email_u ON customers (email)")
        self.conn.execute("CREATE INDEX idx_cust_email_tenant ON customers (email, tenant_id)")
        audit = audit_schema_indexes(self.conn)
        self.assertFalse(
            any(r[1] == "idx_cust_email_u" for r in audit.redundant_prefix_indexes)
        )

    def test_22_schema_fingerprint_changes_on_index_addition(self) -> None:
        fp1 = compute_schema_fingerprint(self.conn)
        self.conn.execute("CREATE INDEX idx_fp_test ON orders (created_at)")
        fp2 = compute_schema_fingerprint(self.conn)
        self.assertEqual(len(fp1), 64)
        self.assertNotEqual(fp1, fp2)

    def test_23_ci_gate_fails_on_full_table_scan(self) -> None:
        ev = evaluate_query_gate(
            self.conn,
            [("SELECT order_id FROM orders WHERE status = ?", ("paid",))],
            GatePolicy(max_full_scans=0, max_temp_btrees=0),
        )
        self.assertFalse(ev.passed)
        self.assertEqual(ev.exit_code, 2)
        self.assertTrue(len(ev.violations) >= 1)

    def test_24_ci_gate_passes_with_covering_indexes(self) -> None:
        self.conn.execute("CREATE INDEX idx_q1 ON orders (tenant_id, status, created_at, total_cents)")
        self.conn.execute("CREATE INDEX idx_q2 ON orders (customer_id, total_cents)")
        ev = evaluate_query_gate(
            self.conn,
            [
                ("SELECT order_id, total_cents FROM orders WHERE tenant_id = ? AND status = ? ORDER BY created_at", ("t_alpha", "paid")),
                ("SELECT SUM(total_cents) FROM orders WHERE customer_id = ?", (5,)),
            ],
            GatePolicy(max_full_scans=0, max_temp_btrees=0, min_plan_score=90),
        )
        self.assertTrue(ev.passed)
        self.assertEqual(ev.exit_code, 0)
        self.assertEqual(ev.violations, ())

    def test_25_markdown_scorecard_contains_pass_and_table(self) -> None:
        self.conn.execute("CREATE INDEX idx_md_cov ON orders (tenant_id, total_cents)")
        ev = evaluate_query_gate(
            self.conn,
            [("SELECT total_cents FROM orders WHERE tenant_id = ?", ("t_alpha",))],
        )
        md = render_gate_markdown(ev)
        self.assertIn("`PASS`", md)
        self.assertIn("| Q1 |", md)

    def test_26_cli_gate_returns_exit_code_0_and_writes_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_file = Path(td) / "cli_test.db"
            json_out = Path(td) / "report.json"
            c = sqlite3.connect(str(db_file))
            _seed_orders_db(c, n_rows=60)
            c.execute("CREATE INDEX idx_cli_cov ON orders (tenant_id, total_cents)")
            c.commit()
            c.close()

            rc = planner_cli_main([
                "--db", str(db_file),
                "--query", "SELECT total_cents FROM orders WHERE tenant_id = 't_alpha'",
                "--json-out", str(json_out),
            ])
            self.assertEqual(rc, 0)
            data = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertTrue(data["passed"])

    def test_27_cli_gate_returns_exit_code_2_on_violation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_file = Path(td) / "cli_fail.db"
            json_out = Path(td) / "fail.json"
            c = sqlite3.connect(str(db_file))
            _seed_orders_db(c, n_rows=30)
            c.commit()
            c.close()

            rc = planner_cli_main([
                "--db", str(db_file),
                "--query", "SELECT notes FROM orders WHERE status = 'paid'",
                "--json-out", str(json_out),
            ])
            self.assertEqual(rc, 2)
            data = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertFalse(data["passed"])


class TestZeroOpsWALEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "edge_app.db"
        self.engine = ZeroOpsSQLiteEngine(self.db_path)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_28_engine_initializes_wal_mode_and_pragmas(self) -> None:
        snap = self.engine.health_snapshot()
        self.assertEqual(snap.journal_mode, "WAL")
        self.assertGreater(snap.page_size, 0)

    def test_29_configure_connection_enforces_foreign_keys_and_busy_timeout(self) -> None:
        conn = sqlite3.connect(str(self.db_path))
        try:
            eff = configure_connection(conn, PragmaProfile(busy_timeout_ms=7500, foreign_keys=True))
            self.assertEqual(eff["journal_mode"], "WAL")
            self.assertEqual(eff["busy_timeout"], 7500)
            self.assertTrue(eff["foreign_keys"])
            self.assertEqual(eff["synchronous"], 1)  # NORMAL = 1
        finally:
            conn.close()

    def test_30_read_connection_blocks_writes_via_query_only(self) -> None:
        with self.engine.write_transaction() as conn:
            conn.execute("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT) STRICT")
        with self.engine.read_connection() as rconn:
            with self.assertRaises(sqlite3.OperationalError):
                rconn.execute("INSERT INTO kv (k, v) VALUES ('a', '1')")

    def test_31_write_transaction_commits_atomically(self) -> None:
        with self.engine.write_transaction() as conn:
            conn.execute("CREATE TABLE ledger (id INTEGER PRIMARY KEY, amt INTEGER) STRICT")
            conn.execute("INSERT INTO ledger (id, amt) VALUES (1, 500)")
        with self.engine.read_connection() as rconn:
            val = rconn.execute("SELECT amt FROM ledger WHERE id = 1").fetchone()["amt"]
            self.assertEqual(val, 500)

    def test_32_write_transaction_rolls_back_on_exception(self) -> None:
        with self.engine.write_transaction() as conn:
            conn.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, bal INTEGER) STRICT")
            conn.execute("INSERT INTO accounts (id, bal) VALUES (1, 100)")
        with self.assertRaises(RuntimeError):
            with self.engine.write_transaction() as conn:
                conn.execute("UPDATE accounts SET bal = 999 WHERE id = 1")
                raise RuntimeError("simulated crash")
        with self.engine.read_connection() as rconn:
            bal = rconn.execute("SELECT bal FROM accounts WHERE id = 1").fetchone()["bal"]
            self.assertEqual(bal, 100)

    def test_33_wal_concurrent_readers_and_writers_no_errors(self) -> None:
        with self.engine.write_transaction() as conn:
            conn.execute("CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT) STRICT")
            conn.execute("INSERT INTO events (payload) VALUES ('seed')")

        errors: list[Exception] = []
        reads_completed = 0
        lock = threading.Lock()

        def writer_worker(worker_id: int) -> None:
            try:
                for i in range(15):
                    with self.engine.write_transaction() as c:
                        c.execute("INSERT INTO events (payload) VALUES (?)", (f"w{worker_id}-{i}",))
            except Exception as exc:
                errors.append(exc)

        def reader_worker() -> None:
            nonlocal reads_completed
            try:
                for _ in range(25):
                    with self.engine.read_connection() as rc:
                        cnt = rc.execute("SELECT COUNT(*) FROM events").fetchone()[0]
                        if cnt >= 1:
                            with lock:
                                reads_completed += 1
            except Exception as exc:
                errors.append(exc)

        threads = [
            threading.Thread(target=writer_worker, args=(1,)),
            threading.Thread(target=writer_worker, args=(2,)),
            threading.Thread(target=reader_worker),
            threading.Thread(target=reader_worker),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        self.assertEqual(reads_completed, 50)
        with self.engine.read_connection() as rc:
            total = rc.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            self.assertEqual(total, 31)

    def test_34_checkpoint_truncate_flushes_wal_cleanly(self) -> None:
        with self.engine.write_transaction() as conn:
            conn.execute("CREATE TABLE logs (id INTEGER PRIMARY KEY, msg TEXT) STRICT")
            conn.executemany("INSERT INTO logs (msg) VALUES (?)", [(f"m-{i}",) for i in range(80)])
        res = self.engine.checkpoint("TRUNCATE")
        self.assertEqual(res.mode, "TRUNCATE")
        self.assertTrue(res.fully_checkpointed)

    def test_35_checkpoint_rejects_invalid_mode(self) -> None:
        with self.assertRaises(ValueError):
            self.engine.checkpoint("INVALID_MODE")

    def test_36_optimize_executes_without_error(self) -> None:
        with self.engine.write_transaction() as conn:
            conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, sku TEXT) STRICT")
            conn.execute("CREATE INDEX idx_items_sku ON items (sku)")
        self.engine.optimize()

    def test_37_health_snapshot_reports_freelist_after_deletes(self) -> None:
        with self.engine.write_transaction() as conn:
            conn.execute("CREATE TABLE blobs (id INTEGER PRIMARY KEY, body TEXT) STRICT")
            conn.executemany("INSERT INTO blobs (body) VALUES (?)", [("x" * 2048,) for _ in range(40)])
        with self.engine.write_transaction() as conn:
            conn.execute("DELETE FROM blobs WHERE id > 5")
        self.engine.checkpoint("TRUNCATE")
        snap = self.engine.health_snapshot()
        self.assertGreater(snap.freelist_count, 0)
        self.assertGreater(snap.freelist_ratio, 0.0)


class TestMigrationsAndOnlineBackup(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "prod_edge.db"
        self.engine = ZeroOpsSQLiteEngine(self.db_path)
        self.runner = MigrationRunner(self.engine)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_38_migrations_apply_in_order_and_update_user_version(self) -> None:
        migs = [
            SchemaMigration(2, "add_idx", "CREATE INDEX idx_u_email ON users (email);"),
            SchemaMigration(1, "init_users", "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL) STRICT;"),
        ]
        applied = self.runner.apply_all(migs)
        self.assertEqual(applied, [1, 2])
        self.assertEqual(self.runner.current_version(), 2)

    def test_39_migrations_are_idempotent_on_second_run(self) -> None:
        migs = [
            SchemaMigration(1, "init", "CREATE TABLE t1 (id INTEGER PRIMARY KEY) STRICT;"),
        ]
        self.assertEqual(self.runner.apply_all(migs), [1])
        self.assertEqual(self.runner.apply_all(migs), [])

    def test_40_migration_checksum_tampering_raises_drift_error(self) -> None:
        m1 = SchemaMigration(1, "init", "CREATE TABLE t1 (id INTEGER PRIMARY KEY) STRICT;")
        self.runner.apply_all([m1])
        tampered = SchemaMigration(1, "init", "CREATE TABLE t1 (id INTEGER PRIMARY KEY, extra TEXT) STRICT;")
        with self.assertRaises(MigrationDriftError):
            self.runner.apply_all([tampered])

    def test_41_failed_migration_rolls_back_atomically(self) -> None:
        m1 = SchemaMigration(1, "init", "CREATE TABLE ok_tbl (id INTEGER PRIMARY KEY) STRICT;")
        m2 = SchemaMigration(
            2,
            "broken",
            "CREATE TABLE half_tbl (id INTEGER PRIMARY KEY) STRICT;\nTHIS IS INVALID SQL;",
        )
        with self.assertRaises(sqlite3.OperationalError):
            self.runner.apply_all([m1, m2])
        # v1 succeeded; v2 rolled back completely including half_tbl
        self.assertEqual(self.runner.current_version(), 1)
        with self.engine.read_connection() as rc:
            tbls = {r[0] for r in rc.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            self.assertIn("ok_tbl", tbls)
            self.assertNotIn("half_tbl", tbls)

    def test_42_duplicate_migration_version_rejected(self) -> None:
        m1 = SchemaMigration(1, "a", "CREATE TABLE a (id INTEGER PRIMARY KEY) STRICT;")
        m2 = SchemaMigration(1, "b", "CREATE TABLE b (id INTEGER PRIMARY KEY) STRICT;")
        with self.assertRaises(ValueError):
            self.runner.apply_all([m1, m2])

    def test_43_online_backup_verified_integrity_and_sha256(self) -> None:
        self.runner.apply_all([
            SchemaMigration(1, "seed", "CREATE TABLE docs (id INTEGER PRIMARY KEY, title TEXT NOT NULL) STRICT;"),
        ])
        with self.engine.write_transaction() as conn:
            conn.executemany("INSERT INTO docs (title) VALUES (?)", [(f"Doc {i}",) for i in range(50)])

        backup_path = Path(self.tmpdir.name) / "backups" / "prod_edge_snap.db"
        receipt = online_backup_verified(self.db_path, backup_path)
        self.assertTrue(receipt.integrity_ok)
        self.assertTrue(receipt.quick_check_ok)
        self.assertEqual(len(receipt.sha256), 64)
        self.assertGreater(receipt.size_bytes, 0)

        # Confirm every row exists in the snapshot
        rc = sqlite3.connect(str(backup_path))
        try:
            cnt = rc.execute("SELECT COUNT(*) FROM docs").fetchone()[0]
            self.assertEqual(cnt, 50)
        finally:
            rc.close()

    def test_44_strict_table_enforces_column_types(self) -> None:
        self.runner.apply_all([
            SchemaMigration(1, "strict_tbl", "CREATE TABLE metrics (id INTEGER PRIMARY KEY, val INTEGER NOT NULL) STRICT;"),
        ])
        with self.assertRaises(sqlite3.IntegrityError):
            with self.engine.write_transaction() as conn:
                conn.execute("INSERT INTO metrics (id, val) VALUES (1, 'not_an_integer')")


if __name__ == "__main__":
    unittest.main()
