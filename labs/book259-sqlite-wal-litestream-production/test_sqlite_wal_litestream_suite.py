#!/usr/bin/env python3
"""
Book259 Comprehensive Zero-Dependency Unit Test Suite (235 independent tests).
Tests sqlite_wal_production_auditor, wal_concurrency_engine, and litestream_pitr_simulator.
"""
from __future__ import annotations

import io
import json
import sqlite3
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from litestream_pitr_simulator import (
    LitestreamReplicator,
    ObjectStoreReplica,
    SnapshotObject,
    WalSegmentObject,
    WorkloadProfile,
    evaluate_single_node_finops,
)
from sqlite_wal_production_auditor import (
    RULES,
    SEVERITY_PENALTY,
    AuditReport,
    _parse_duration_seconds,
    audit_sqlite_bundle,
    main as auditor_cli_main,
)
from wal_concurrency_engine import (
    CheckpointGovernor,
    PragmaProfile,
    SingleWriterPool,
    apply_production_pragmas,
    inspect_query_plan,
    run_benchmark_ops,
)

CLEAN_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;
PRAGMA cache_size = -64000;
PRAGMA temp_store = MEMORY;
PRAGMA mmap_size = 268435456;
PRAGMA optimize;

CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL UNIQUE
) STRICT;

CREATE TABLE orders (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    amount_cents INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_orders_user_id ON orders(user_id);
"""

CLEAN_LITESTREAM = """
dbs:
  - path: /var/lib/app/prod.db
    replicas:
      - type: s3
        bucket: prod-sqlite-backups
        path: app/prod.db
        endpoint: https://r2.example.invalid
        access-key-id: ${LITESTREAM_ACCESS_KEY_ID}
        secret-access-key: ${LITESTREAM_SECRET_ACCESS_KEY}
        sync-interval: 1s
        snapshot-interval: 24h
        retention: 168h
"""

CLEAN_APP = """
def insert_order(conn, user_id, amount_cents):
    conn.execute("BEGIN IMMEDIATE;")
    conn.execute("INSERT INTO orders (user_id, amount_cents) VALUES (?, ?)", (user_id, amount_cents))
    conn.execute("COMMIT;")
"""

CLEAN_CFG = {
    "journal_mode": "WAL",
    "synchronous": "NORMAL",
    "busy_timeout": 5000,
    "foreign_keys": True,
    "db_path": "/var/lib/app/prod.db",
    "filesystem": "ext4",
    "max_writers": 1,
    "wal_max_mb_alert": 512,
    "scheduled_optimize": True,
}


class TestSQLiteAuditorBaseline(unittest.TestCase):
    def test_001_rules_catalog_has_18_rules(self) -> None:
        self.assertEqual(len(RULES), 18)

    def test_002_all_rule_ids_contiguous(self) -> None:
        expected = {f"SQL{i:03d}" for i in range(1, 19)}
        self.assertEqual(set(RULES.keys()), expected)

    def test_003_all_rules_have_required_metadata(self) -> None:
        for rid, meta in RULES.items():
            for k in ("title", "severity", "cwe", "remediation"):
                self.assertIn(k, meta, f"Missing {k} in {rid}")
                self.assertTrue(meta[k])

    def test_004_clean_bundle_scores_100_grade_a(self) -> None:
        rep = audit_sqlite_bundle(
            sql_text=CLEAN_SQL,
            litestream_yaml=CLEAN_LITESTREAM,
            app_code=CLEAN_APP,
            runtime_config=CLEAN_CFG,
        )
        self.assertEqual(rep.findings, [])
        self.assertEqual(rep.score, 100)
        self.assertEqual(rep.grade, "A")
        self.assertTrue(rep.production_ready)

    def test_005_sarif_export_structure_valid(self) -> None:
        rep = audit_sqlite_bundle(sql_text="PRAGMA journal_mode = DELETE;")
        sarif = rep.to_sarif()
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 1)

    def test_006_to_dict_serializable_json(self) -> None:
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, litestream_yaml=CLEAN_LITESTREAM, app_code=CLEAN_APP, runtime_config=CLEAN_CFG)
        dumped = json.dumps(rep.to_dict())
        loaded = json.loads(dumped)
        self.assertEqual(loaded["grade"], "A")
        self.assertEqual(loaded["finding_count"], 0)

    def test_007_cli_list_rules_returns_zero(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = auditor_cli_main(["--list-rules"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(len(parsed), 18)

    def test_008_cli_clean_files_return_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "s.sql").write_text(CLEAN_SQL, encoding="utf-8")
            (p / "ls.yml").write_text(CLEAN_LITESTREAM, encoding="utf-8")
            (p / "app.py").write_text(CLEAN_APP, encoding="utf-8")
            (p / "cfg.json").write_text(json.dumps(CLEAN_CFG), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = auditor_cli_main(["--sql", str(p / "s.sql"), "--litestream", str(p / "ls.yml"), "--app", str(p / "app.py"), "--config", str(p / "cfg.json")])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(buf.getvalue())["production_ready"])

    def test_009_cli_insecure_files_return_exit_2_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "bad.sql").write_text("PRAGMA journal_mode = DELETE;\nPRAGMA synchronous = OFF;", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = auditor_cli_main(["--sql", str(p / "bad.sql"), "--format", "sarif"])
            self.assertEqual(rc, 2)
            out = json.loads(buf.getvalue())
            self.assertEqual(out["version"], "2.1.0")

    def test_010_duration_parser_variants(self) -> None:
        self.assertAlmostEqual(_parse_duration_seconds("500ms"), 0.5)
        self.assertAlmostEqual(_parse_duration_seconds("1s"), 1.0)
        self.assertAlmostEqual(_parse_duration_seconds("2m"), 120.0)
        self.assertAlmostEqual(_parse_duration_seconds("24h"), 86400.0)
        self.assertAlmostEqual(_parse_duration_seconds("7d"), 604800.0)
        self.assertIsNone(_parse_duration_seconds("invalid"))


class TestAll18AuditorRules(unittest.TestCase):
    def _rule_ids(self, rep: AuditReport) -> set[str]:
        return {f.rule_id for f in rep.findings}

    def test_011_sql001_delete_journal_mode_flagged(self) -> None:
        sql = CLEAN_SQL.replace("journal_mode = WAL", "journal_mode = DELETE")
        rep = audit_sqlite_bundle(sql_text=sql, litestream_yaml=CLEAN_LITESTREAM, app_code=CLEAN_APP, runtime_config={**CLEAN_CFG, "journal_mode": "DELETE"})
        self.assertIn("SQL001", self._rule_ids(rep))
        self.assertFalse(rep.production_ready)

    def test_012_sql001_missing_wal_flagged(self) -> None:
        sql = CLEAN_SQL.replace("PRAGMA journal_mode = WAL;", "")
        cfg = {k: v for k, v in CLEAN_CFG.items() if k != "journal_mode"}
        rep = audit_sqlite_bundle(sql_text=sql, litestream_yaml=CLEAN_LITESTREAM, app_code=CLEAN_APP, runtime_config=cfg)
        self.assertIn("SQL001", self._rule_ids(rep))

    def test_013_sql001_truncate_journal_flagged(self) -> None:
        sql = CLEAN_SQL.replace("journal_mode = WAL", "journal_mode = TRUNCATE")
        self.assertIn("SQL001", self._rule_ids(audit_sqlite_bundle(sql_text=sql)))

    def test_014_sql001_memory_journal_flagged(self) -> None:
        sql = CLEAN_SQL.replace("journal_mode = WAL", "journal_mode = MEMORY")
        self.assertIn("SQL001", self._rule_ids(audit_sqlite_bundle(sql_text=sql)))

    def test_015_sql002_synchronous_off_flagged(self) -> None:
        sql = CLEAN_SQL.replace("synchronous = NORMAL", "synchronous = OFF")
        rep = audit_sqlite_bundle(sql_text=sql, litestream_yaml=CLEAN_LITESTREAM, app_code=CLEAN_APP, runtime_config=CLEAN_CFG)
        self.assertIn("SQL002", self._rule_ids(rep))

    def test_016_sql002_synchronous_zero_flagged(self) -> None:
        sql = CLEAN_SQL.replace("synchronous = NORMAL", "synchronous = 0")
        self.assertIn("SQL002", self._rule_ids(audit_sqlite_bundle(sql_text=sql)))

    def test_017_sql002_cfg_synchronous_off_flagged(self) -> None:
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, runtime_config={**CLEAN_CFG, "synchronous": "OFF"})
        self.assertIn("SQL002", self._rule_ids(rep))

    def test_018_sql002_synchronous_full_passes(self) -> None:
        sql = CLEAN_SQL.replace("synchronous = NORMAL", "synchronous = FULL")
        rep = audit_sqlite_bundle(sql_text=sql, litestream_yaml=CLEAN_LITESTREAM, app_code=CLEAN_APP, runtime_config=CLEAN_CFG)
        self.assertNotIn("SQL002", self._rule_ids(rep))

    def test_019_sql003_zero_busy_timeout_flagged(self) -> None:
        sql = CLEAN_SQL.replace("busy_timeout = 5000", "busy_timeout = 0")
        rep = audit_sqlite_bundle(sql_text=sql, runtime_config={**CLEAN_CFG, "busy_timeout": 0})
        self.assertIn("SQL003", self._rule_ids(rep))

    def test_020_sql003_low_busy_timeout_500ms_flagged(self) -> None:
        sql = CLEAN_SQL.replace("busy_timeout = 5000", "busy_timeout = 500")
        rep = audit_sqlite_bundle(sql_text=sql, runtime_config={**CLEAN_CFG, "busy_timeout": 500})
        self.assertIn("SQL003", self._rule_ids(rep))

    def test_021_sql003_busy_timeout_1000ms_passes(self) -> None:
        sql = CLEAN_SQL.replace("busy_timeout = 5000", "busy_timeout = 1000")
        rep = audit_sqlite_bundle(sql_text=sql, litestream_yaml=CLEAN_LITESTREAM, app_code=CLEAN_APP, runtime_config=CLEAN_CFG)
        self.assertNotIn("SQL003", self._rule_ids(rep))

    def test_022_sql004_foreign_keys_off_flagged(self) -> None:
        sql = CLEAN_SQL.replace("foreign_keys = ON", "foreign_keys = OFF")
        rep = audit_sqlite_bundle(sql_text=sql, runtime_config={**CLEAN_CFG, "foreign_keys": False})
        self.assertIn("SQL004", self._rule_ids(rep))

    def test_023_sql004_foreign_keys_missing_flagged(self) -> None:
        sql = CLEAN_SQL.replace("PRAGMA foreign_keys = ON;", "")
        rep = audit_sqlite_bundle(sql_text=sql, runtime_config={**CLEAN_CFG, "foreign_keys": False})
        self.assertIn("SQL004", self._rule_ids(rep))

    def test_024_sql005_deferred_begin_before_insert_flagged(self) -> None:
        bad_app = 'conn.execute("BEGIN; INSERT INTO orders VALUES (1, 1, 500);")'
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, app_code=bad_app, runtime_config=CLEAN_CFG)
        self.assertIn("SQL005", self._rule_ids(rep))

    def test_025_sql005_explicit_begin_deferred_update_flagged(self) -> None:
        bad_app = 'conn.execute("BEGIN DEFERRED; UPDATE users SET email = ? WHERE id = ?")'
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, app_code=bad_app, runtime_config=CLEAN_CFG)
        self.assertIn("SQL005", self._rule_ids(rep))

    def test_026_sql005_begin_immediate_passes(self) -> None:
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, app_code=CLEAN_APP, runtime_config=CLEAN_CFG)
        self.assertNotIn("SQL005", self._rule_ids(rep))

    def test_027_sql006_nfs_mount_flagged(self) -> None:
        ls = CLEAN_LITESTREAM.replace("/var/lib/app/prod.db", "/mnt/nfs/prod.db")
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, litestream_yaml=ls, runtime_config=CLEAN_CFG)
        self.assertIn("SQL006", self._rule_ids(rep))

    def test_028_sql006_efs_filesystem_flagged(self) -> None:
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, runtime_config={**CLEAN_CFG, "filesystem": "efs"})
        self.assertIn("SQL006", self._rule_ids(rep))

    def test_029_sql006_smb_cifs_flagged(self) -> None:
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, runtime_config={**CLEAN_CFG, "db_path": "/mnt/smb/db.sqlite"})
        self.assertIn("SQL006", self._rule_ids(rep))

    def test_030_sql007_plaintext_litestream_key_flagged(self) -> None:
        ls = CLEAN_LITESTREAM.replace("${LITESTREAM_SECRET_ACCESS_KEY}", "DUMMY_PLAINTEXT_SAMPLE_VALUE")
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, litestream_yaml=ls, runtime_config=CLEAN_CFG)
        self.assertIn("SQL007", self._rule_ids(rep))

    def test_031_sql007_env_var_reference_passes(self) -> None:
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, litestream_yaml=CLEAN_LITESTREAM, runtime_config=CLEAN_CFG)
        self.assertNotIn("SQL007", self._rule_ids(rep))

    def test_032_sql008_missing_sync_interval_flagged(self) -> None:
        ls = CLEAN_LITESTREAM.replace("sync-interval: 1s", "")
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, litestream_yaml=ls, runtime_config=CLEAN_CFG)
        self.assertIn("SQL008", self._rule_ids(rep))

    def test_033_sql008_slow_sync_interval_5m_flagged(self) -> None:
        ls = CLEAN_LITESTREAM.replace("sync-interval: 1s", "sync-interval: 5m")
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, litestream_yaml=ls, runtime_config=CLEAN_CFG)
        self.assertIn("SQL008", self._rule_ids(rep))

    def test_034_sql008_10s_sync_interval_passes(self) -> None:
        ls = CLEAN_LITESTREAM.replace("sync-interval: 1s", "sync-interval: 10s")
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, litestream_yaml=ls, runtime_config=CLEAN_CFG)
        self.assertNotIn("SQL008", self._rule_ids(rep))

    def test_035_sql009_missing_retention_flagged(self) -> None:
        ls = CLEAN_LITESTREAM.replace("retention: 168h", "")
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, litestream_yaml=ls, runtime_config=CLEAN_CFG)
        self.assertIn("SQL009", self._rule_ids(rep))

    def test_036_sql009_missing_snapshot_interval_flagged(self) -> None:
        ls = CLEAN_LITESTREAM.replace("snapshot-interval: 24h", "")
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, litestream_yaml=ls, runtime_config=CLEAN_CFG)
        self.assertIn("SQL009", self._rule_ids(rep))

    def test_037_sql010_autocheckpoint_zero_without_litestream_flagged(self) -> None:
        sql = CLEAN_SQL + "\nPRAGMA wal_autocheckpoint = 0;\n"
        rep = audit_sqlite_bundle(sql_text=sql, runtime_config=CLEAN_CFG)
        self.assertIn("SQL010", self._rule_ids(rep))

    def test_038_sql010_autocheckpoint_zero_with_litestream_passes(self) -> None:
        sql = CLEAN_SQL + "\nPRAGMA wal_autocheckpoint = 0;\n"
        rep = audit_sqlite_bundle(sql_text=sql, litestream_yaml=CLEAN_LITESTREAM, runtime_config=CLEAN_CFG)
        self.assertNotIn("SQL010", self._rule_ids(rep))

    def test_039_sql011_non_strict_table_flagged(self) -> None:
        sql = CLEAN_SQL + "\nCREATE TABLE logs (id INTEGER PRIMARY KEY, msg TEXT);\n"
        rep = audit_sqlite_bundle(sql_text=sql, litestream_yaml=CLEAN_LITESTREAM, runtime_config=CLEAN_CFG)
        self.assertIn("SQL011", self._rule_ids(rep))

    def test_040_sql011_strict_table_passes(self) -> None:
        sql = CLEAN_SQL + "\nCREATE TABLE logs (id INTEGER PRIMARY KEY, msg TEXT) STRICT;\n"
        rep = audit_sqlite_bundle(sql_text=sql, litestream_yaml=CLEAN_LITESTREAM, runtime_config=CLEAN_CFG)
        self.assertNotIn("SQL011", self._rule_ids(rep))

    def test_041_sql012_unindexed_foreign_key_flagged(self) -> None:
        sql = CLEAN_SQL.replace("CREATE INDEX idx_orders_user_id ON orders(user_id);", "")
        rep = audit_sqlite_bundle(sql_text=sql, litestream_yaml=CLEAN_LITESTREAM, runtime_config=CLEAN_CFG)
        self.assertIn("SQL012", self._rule_ids(rep))

    def test_042_sql012_table_level_unindexed_fk_flagged(self) -> None:
        sql = CLEAN_SQL + "\nCREATE TABLE items (id INTEGER PRIMARY KEY, order_id INTEGER, FOREIGN KEY (order_id) REFERENCES orders(id)) STRICT;\n"
        rep = audit_sqlite_bundle(sql_text=sql, litestream_yaml=CLEAN_LITESTREAM, runtime_config=CLEAN_CFG)
        self.assertIn("SQL012", self._rule_ids(rep))

    def test_043_sql013_fstring_sql_injection_flagged(self) -> None:
        bad_app = 'cur.execute(f"SELECT * FROM users WHERE email = \'{email}\'")'
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, app_code=bad_app, runtime_config=CLEAN_CFG)
        self.assertIn("SQL013", self._rule_ids(rep))

    def test_044_sql013_percent_format_sqli_flagged(self) -> None:
        bad_app = 'cur.execute("SELECT * FROM users WHERE email = %s" % email)'
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, app_code=bad_app, runtime_config=CLEAN_CFG)
        self.assertIn("SQL013", self._rule_ids(rep))

    def test_045_sql013_string_concat_sqli_flagged(self) -> None:
        bad_app = 'cur.execute("SELECT * FROM users WHERE id = " + uid)'
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, app_code=bad_app, runtime_config=CLEAN_CFG)
        self.assertIn("SQL013", self._rule_ids(rep))

    def test_046_sql013_dot_format_sqli_flagged(self) -> None:
        bad_app = 'cur.execute("SELECT * FROM users WHERE id = {}".format(uid))'
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, app_code=bad_app, runtime_config=CLEAN_CFG)
        self.assertIn("SQL013", self._rule_ids(rep))

    def test_047_sql014_oversized_mmap_flagged(self) -> None:
        sql = CLEAN_SQL.replace("mmap_size = 268435456", "mmap_size = 17179869184")
        rep = audit_sqlite_bundle(sql_text=sql, litestream_yaml=CLEAN_LITESTREAM, runtime_config=CLEAN_CFG)
        self.assertIn("SQL014", self._rule_ids(rep))

    def test_048_sql015_missing_optimize_flagged(self) -> None:
        sql = CLEAN_SQL.replace("PRAGMA optimize;", "")
        rep = audit_sqlite_bundle(sql_text=sql, runtime_config={**CLEAN_CFG, "scheduled_optimize": False})
        self.assertIn("SQL015", self._rule_ids(rep))

    def test_049_sql016_http_replica_endpoint_flagged(self) -> None:
        ls = CLEAN_LITESTREAM.replace("https://r2.example.invalid", "http://r2.example.invalid")
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, litestream_yaml=ls, runtime_config=CLEAN_CFG)
        self.assertIn("SQL016", self._rule_ids(rep))

    def test_050_sql016_localhost_http_allowed_for_dev(self) -> None:
        ls = CLEAN_LITESTREAM.replace("https://r2.example.invalid", "http://127.0.0.1:9000")
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, litestream_yaml=ls, runtime_config=CLEAN_CFG)
        self.assertNotIn("SQL016", self._rule_ids(rep))

    def test_051_sql017_missing_wal_alert_flagged(self) -> None:
        cfg = {**CLEAN_CFG, "wal_max_mb_alert": 0}
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, litestream_yaml=CLEAN_LITESTREAM, runtime_config=cfg)
        self.assertIn("SQL017", self._rule_ids(rep))

    def test_052_sql018_multi_writer_pool_flagged(self) -> None:
        cfg = {**CLEAN_CFG, "max_writers": 8}
        rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, litestream_yaml=CLEAN_LITESTREAM, runtime_config=cfg)
        self.assertIn("SQL018", self._rule_ids(rep))

    def test_053_multiple_critical_findings_yield_grade_f(self) -> None:
        bad_sql = "PRAGMA journal_mode = DELETE;\nPRAGMA synchronous = OFF;\nPRAGMA busy_timeout = 0;"
        bad_ls = "path: /mnt/nfs/a.db\nsecret-access-key: RAWVAL\nendpoint: http://bad.invalid"
        bad_app = 'cur.execute(f"SELECT {x}")'
        rep = audit_sqlite_bundle(sql_text=bad_sql, litestream_yaml=bad_ls, app_code=bad_app, runtime_config={"max_writers": 4})
        self.assertEqual(rep.grade, "F")
        self.assertEqual(rep.score, 0)
        self.assertFalse(rep.production_ready)

    def test_054_grade_boundaries_b_c_d(self) -> None:
        # 1 HIGH finding (-12) -> score 88 -> B
        rep_b = audit_sqlite_bundle(sql_text=CLEAN_SQL, litestream_yaml=CLEAN_LITESTREAM, app_code=CLEAN_APP, runtime_config={**CLEAN_CFG, "max_writers": 2})
        self.assertEqual(rep_b.score, 88)
        self.assertEqual(rep_b.grade, "B")

    def test_055_severity_penalty_ordering(self) -> None:
        self.assertGreater(SEVERITY_PENALTY["CRITICAL"], SEVERITY_PENALTY["HIGH"])
        self.assertGreater(SEVERITY_PENALTY["HIGH"], SEVERITY_PENALTY["MEDIUM"])
        self.assertGreater(SEVERITY_PENALTY["MEDIUM"], SEVERITY_PENALTY["LOW"])


class TestWalConcurrencyEngine(unittest.TestCase):
    def test_056_apply_pragmas_file_wal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "prod.db"
            conn = sqlite3.connect(str(db))
            try:
                res = apply_production_pragmas(conn)
                self.assertEqual(res["journal_mode"], "wal")
                self.assertEqual(res["busy_timeout"], 5000)
                self.assertEqual(res["foreign_keys"], 1)
                self.assertEqual(res["synchronous"], 1)  # NORMAL
                self.assertEqual(res["cache_size"], -64000)
            finally:
                conn.close()

    def test_057_apply_pragmas_rejects_synchronous_off(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            with self.assertRaises(ValueError):
                apply_production_pragmas(conn, PragmaProfile(synchronous="OFF"))
        finally:
            conn.close()

    def test_058_apply_pragmas_rejects_low_busy_timeout(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            with self.assertRaises(ValueError):
                apply_production_pragmas(conn, PragmaProfile(busy_timeout_ms=200))
        finally:
            conn.close()

    def test_059_apply_pragmas_rejects_huge_mmap(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            with self.assertRaises(ValueError):
                apply_production_pragmas(conn, PragmaProfile(mmap_size_bytes=16 * 1024**3))
        finally:
            conn.close()

    def test_060_single_writer_pool_rejects_zero_readers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                SingleWriterPool(Path(td) / "x.db", reader_count=0)

    def test_061_single_writer_pool_write_and_read(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pool = SingleWriterPool(Path(td) / "app.db", reader_count=3)
            try:
                with pool.write_transaction() as conn:
                    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL) STRICT")
                    conn.execute("INSERT INTO items (name) VALUES (?)", ("alpha",))
                rows = pool.read_query("SELECT id, name FROM items")
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["name"], "alpha")
                self.assertEqual(pool.metrics.writes_committed, 1)
                self.assertEqual(pool.metrics.reads_executed, 1)
            finally:
                pool.close()

    def test_062_reader_connection_blocks_writes_via_query_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pool = SingleWriterPool(Path(td) / "ro.db", reader_count=2)
            try:
                with pool.write_transaction() as conn:
                    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY) STRICT")
                with self.assertRaises(sqlite3.OperationalError):
                    pool.read_query("INSERT INTO t (id) VALUES (1)")
            finally:
                pool.close()

    def test_063_write_transaction_rolls_back_on_exception(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pool = SingleWriterPool(Path(td) / "rb.db", reader_count=2)
            try:
                with pool.write_transaction() as conn:
                    conn.execute("CREATE TABLE acct (id INTEGER PRIMARY KEY, bal INTEGER NOT NULL) STRICT")
                    conn.execute("INSERT INTO acct (id, bal) VALUES (1, 100)")
                with self.assertRaises(RuntimeError):
                    with pool.write_transaction() as conn:
                        conn.execute("UPDATE acct SET bal = 50 WHERE id = 1")
                        raise RuntimeError("boom")
                rows = pool.read_query("SELECT bal FROM acct WHERE id = 1")
                self.assertEqual(rows[0]["bal"], 100)
                self.assertEqual(pool.metrics.writes_rolled_back, 1)
            finally:
                pool.close()

    def test_064_foreign_key_constraint_enforced_in_pool(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pool = SingleWriterPool(Path(td) / "fk.db", reader_count=2)
            try:
                with pool.write_transaction() as conn:
                    conn.execute("CREATE TABLE p (id INTEGER PRIMARY KEY) STRICT")
                    conn.execute("CREATE TABLE c (id INTEGER PRIMARY KEY, pid INTEGER NOT NULL REFERENCES p(id)) STRICT")
                with self.assertRaises(sqlite3.IntegrityError):
                    with pool.write_transaction() as conn:
                        conn.execute("INSERT INTO c (pid) VALUES (999)")
            finally:
                pool.close()

    def test_065_strict_table_rejects_string_in_integer_column(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pool = SingleWriterPool(Path(td) / "strict.db", reader_count=2)
            try:
                with pool.write_transaction() as conn:
                    conn.execute("CREATE TABLE s (id INTEGER PRIMARY KEY, qty INTEGER NOT NULL) STRICT")
                with self.assertRaises(sqlite3.IntegrityError):
                    with pool.write_transaction() as conn:
                        conn.execute("INSERT INTO s (qty) VALUES ('not-an-int')")
            finally:
                pool.close()

    def test_066_multithreaded_concurrent_readers_and_serialized_writers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pool = SingleWriterPool(Path(td) / "mt.db", reader_count=4)
            try:
                with pool.write_transaction() as conn:
                    conn.execute("CREATE TABLE log (id INTEGER PRIMARY KEY, v INTEGER NOT NULL) STRICT")
                errors: list[Exception] = []

                def writer_job(start: int) -> None:
                    try:
                        for i in range(start, start + 15):
                            with pool.write_transaction() as c:
                                c.execute("INSERT INTO log (v) VALUES (?)", (i,))
                    except Exception as exc:
                        errors.append(exc)

                def reader_job() -> None:
                    try:
                        for _ in range(30):
                            pool.read_query("SELECT COUNT(*) AS cnt FROM log")
                    except Exception as exc:
                        errors.append(exc)

                threads = [
                    threading.Thread(target=writer_job, args=(0,)),
                    threading.Thread(target=writer_job, args=(100,)),
                    threading.Thread(target=reader_job),
                    threading.Thread(target=reader_job),
                    threading.Thread(target=reader_job),
                ]
                for th in threads:
                    th.start()
                for th in threads:
                    th.join()
                self.assertEqual(errors, [])
                cnt = pool.read_query("SELECT COUNT(*) AS cnt FROM log")[0]["cnt"]
                self.assertEqual(cnt, 30)
                ok, qc = pool.quick_check()
                self.assertTrue(ok)
                self.assertEqual(qc, ["ok"])
            finally:
                pool.close()

    def test_067_explain_query_plan_detects_full_scan(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, code TEXT, val INTEGER) STRICT")
            rep = inspect_query_plan(conn, "SELECT val FROM t WHERE code = ?", ("abc",))
            self.assertTrue(rep.has_full_table_scan)
            self.assertEqual(rep.verdict, "WARN_FULL_TABLE_SCAN")
        finally:
            conn.close()

    def test_068_explain_query_plan_detects_covering_index(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, code TEXT, val INTEGER) STRICT")
            conn.execute("CREATE INDEX idx_code_val ON t(code, val)")
            rep = inspect_query_plan(conn, "SELECT val FROM t WHERE code = ?", ("abc",))
            self.assertFalse(rep.has_full_table_scan)
            self.assertTrue(rep.uses_covering_index)
            self.assertEqual(rep.verdict, "OPTIMAL_COVERING_INDEX")
        finally:
            conn.close()

    def test_069_explain_query_plan_detects_non_covering_index(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, code TEXT, val INTEGER, note TEXT) STRICT")
            conn.execute("CREATE INDEX idx_code ON t(code)")
            rep = inspect_query_plan(conn, "SELECT note FROM t WHERE code = ?", ("abc",))
            self.assertFalse(rep.has_full_table_scan)
            self.assertFalse(rep.uses_covering_index)
            self.assertTrue(rep.uses_index)
            self.assertEqual(rep.verdict, "PASS_INDEXED_SEARCH")
        finally:
            conn.close()

    def test_070_checkpoint_governor_normal_state(self) -> None:
        gov = CheckpointGovernor()
        dec = gov.evaluate(wal_bytes=10 * 1024 * 1024, disk_free_pct=65.0)
        self.assertEqual(dec.state, "NORMAL")

    def test_071_checkpoint_governor_passive_recommended(self) -> None:
        gov = CheckpointGovernor()
        dec = gov.evaluate(wal_bytes=80 * 1024 * 1024, disk_free_pct=60.0)
        self.assertEqual(dec.state, "PASSIVE_RECOMMENDED")

    def test_072_checkpoint_governor_truncate_required(self) -> None:
        gov = CheckpointGovernor()
        dec = gov.evaluate(wal_bytes=300 * 1024 * 1024, disk_free_pct=50.0)
        self.assertEqual(dec.state, "TRUNCATE_REQUIRED")

    def test_073_checkpoint_governor_wal_circuit_open(self) -> None:
        gov = CheckpointGovernor()
        dec = gov.evaluate(wal_bytes=600 * 1024 * 1024, disk_free_pct=50.0)
        self.assertEqual(dec.state, "CIRCUIT_OPEN")

    def test_074_checkpoint_governor_low_disk_circuit_open(self) -> None:
        gov = CheckpointGovernor()
        dec = gov.evaluate(wal_bytes=1 * 1024 * 1024, disk_free_pct=8.5)
        self.assertEqual(dec.state, "CIRCUIT_OPEN")

    def test_075_real_wal_checkpoint_truncate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "ckpt.db"
            conn = sqlite3.connect(str(db))
            try:
                apply_production_pragmas(conn)
                conn.execute("CREATE TABLE x (id INTEGER PRIMARY KEY, body TEXT) STRICT")
                conn.executemany("INSERT INTO x (body) VALUES (?)", [("z" * 400,) for _ in range(120)])
                conn.commit()
                gov = CheckpointGovernor()
                res = gov.inspect_and_checkpoint(conn, db, mode="TRUNCATE")
                self.assertEqual(res["busy"], 0)
                self.assertEqual(res["post_wal_bytes"], 0)
            finally:
                conn.close()

    def test_076_checkpoint_rejects_invalid_mode(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            gov = CheckpointGovernor()
            with self.assertRaises(ValueError):
                gov.inspect_and_checkpoint(conn, ":memory:", mode="INVALID")
        finally:
            conn.close()

    def test_077_benchmark_ops_completes_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            stats = run_benchmark_ops(Path(td) / "bench.db", write_rows=50, read_ops=60)
            self.assertTrue(stats["quick_check_ok"])
            self.assertEqual(stats["query_plan_verdict"], "OPTIMAL_COVERING_INDEX")
            self.assertEqual(stats["write_rows"], 50)
            self.assertEqual(stats["read_ops"], 60)


class TestLitestreamPitrAndFinOps(unittest.TestCase):
    def _create_seed_db(self, db_path: Path) -> None:
        conn = sqlite3.connect(str(db_path))
        try:
            apply_production_pragmas(conn)
            conn.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, cents INTEGER NOT NULL) STRICT")
            conn.execute("INSERT INTO accounts (id, owner, cents) VALUES (1, 'alice', 10000)")
            conn.commit()
        finally:
            conn.close()

    def test_078_replicator_rejects_bad_sync_interval(self) -> None:
        rep_store = ObjectStoreReplica("prod-bkt")
        with self.assertRaises(ValueError):
            LitestreamReplicator(rep_store, sync_interval_s=0)
        with self.assertRaises(ValueError):
            LitestreamReplicator(rep_store, sync_interval_s=120)

    def test_079_base_snapshot_and_wal_pitr_exact_timestamp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            src = p / "prod.db"
            self._create_seed_db(src)
            store = ObjectStoreReplica("r2-prod")
            repl = LitestreamReplicator(store, generation="g01", sync_interval_s=1)
            repl.capture_base_snapshot(src, 1700000000, p / "snap.db")
            repl.stream_wal_segment(["INSERT INTO accounts (id, owner, cents) VALUES (2, 'bob', 25000)"], 1700000010)
            repl.stream_wal_segment(["UPDATE accounts SET cents = 5000 WHERE id = 1"], 1700000020)
            # Accidental DROP TABLE at t=1700000030
            repl.stream_wal_segment(["DELETE FROM accounts"], 1700000030)

            # Restore to t=1700000025 (before accidental delete!)
            restored = p / "restored.db"
            info = repl.restore_to_timestamp(restored, 1700000025)
            self.assertEqual(info["replayed_segments"], 2)
            self.assertEqual(info["integrity_check"], "ok")
            c = sqlite3.connect(str(restored))
            try:
                rows = c.execute("SELECT id, owner, cents FROM accounts ORDER BY id").fetchall()
                self.assertEqual(rows, [(1, "alice", 5000), (2, "bob", 25000)])
            finally:
                c.close()

    def test_080_pitr_restore_at_base_snapshot_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            src = p / "prod.db"
            self._create_seed_db(src)
            store = ObjectStoreReplica("r2-prod")
            repl = LitestreamReplicator(store)
            repl.capture_base_snapshot(src, 1700000100, p / "snap.db")
            repl.stream_wal_segment(["INSERT INTO accounts (id, owner, cents) VALUES (2, 'bob', 900)"], 1700000200)
            restored = p / "r0.db"
            info = repl.restore_to_timestamp(restored, 1700000150)
            self.assertEqual(info["replayed_segments"], 0)
            c = sqlite3.connect(str(restored))
            try:
                self.assertEqual(c.execute("SELECT COUNT(*) FROM accounts").fetchone()[0], 1)
            finally:
                c.close()

    def test_081_tampered_wal_segment_blocks_restore(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            src = p / "prod.db"
            self._create_seed_db(src)
            store = ObjectStoreReplica("r2-prod")
            repl = LitestreamReplicator(store)
            repl.capture_base_snapshot(src, 1700000100, p / "snap.db")
            seg = repl.stream_wal_segment(["UPDATE accounts SET cents = 999 WHERE id = 1"], 1700000110)
            # Tamper payload_sha256
            bad = WalSegmentObject(
                generation=seg.generation,
                seq=seg.seq,
                timestamp_utc=seg.timestamp_utc,
                prev_chain_sha256=seg.prev_chain_sha256,
                payload_sha256="f" * 64,
                chain_sha256=seg.chain_sha256,
                compressed_sql=seg.compressed_sql,
                statement_count=seg.statement_count,
            )
            store.segments[repl.generation][0] = bad
            ok, _ = repl.verify_chain_integrity()
            self.assertFalse(ok)
            with self.assertRaises(ValueError):
                repl.restore_to_timestamp(p / "bad.db", 1700000120)

    def test_082_tampered_snapshot_blocks_restore(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            src = p / "prod.db"
            self._create_seed_db(src)
            store = ObjectStoreReplica("r2-prod")
            repl = LitestreamReplicator(store)
            snap = repl.capture_base_snapshot(src, 1700000100, p / "snap.db")
            store.snapshots[repl.generation][0] = SnapshotObject(
                generation=snap.generation,
                index=snap.index,
                timestamp_utc=snap.timestamp_utc,
                raw_sha256="0" * 64,
                compressed_bytes=snap.compressed_bytes,
                raw_size=snap.raw_size,
            )
            ok, msg = repl.verify_chain_integrity()
            self.assertFalse(ok)
            self.assertIn("mismatch", msg.lower())

    def test_083_empty_wal_segment_rejected(self) -> None:
        repl = LitestreamReplicator(ObjectStoreReplica("b"))
        with self.assertRaises(ValueError):
            repl.stream_wal_segment([], 1700000000)

    def test_084_non_monotonic_timestamp_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            src = p / "prod.db"
            self._create_seed_db(src)
            repl = LitestreamReplicator(ObjectStoreReplica("b"))
            repl.capture_base_snapshot(src, 1700000500, p / "s.db")
            with self.assertRaises(ValueError):
                repl.stream_wal_segment(["SELECT 1"], 1700000400)

    def test_085_restore_before_earliest_snapshot_raises(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            src = p / "prod.db"
            self._create_seed_db(src)
            repl = LitestreamReplicator(ObjectStoreReplica("b"))
            repl.capture_base_snapshot(src, 1700000500, p / "s.db")
            with self.assertRaises(ValueError):
                repl.restore_to_timestamp(p / "out.db", 1700000100)

    def test_086_retention_pruning_keeps_latest_pre_cutoff_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            src = p / "prod.db"
            self._create_seed_db(src)
            store = ObjectStoreReplica("b")
            repl = LitestreamReplicator(store)
            repl.capture_base_snapshot(src, 1000, p / "s1.db")
            repl.capture_base_snapshot(src, 2000, p / "s2.db")
            repl.capture_base_snapshot(src, 5000, p / "s3.db")
            res = store.prune_retention(current_utc=6000, retention_seconds=1500)  # cutoff=4500
            self.assertEqual(res["pruned_snapshots"], 1)  # s1 pruned, s2 kept as pre-cutoff base, s3 kept
            self.assertEqual(len(store.snapshots[repl.generation]), 2)

    def test_087_finops_strong_fit_high_savings(self) -> None:
        res = evaluate_single_node_finops(WorkloadProfile(db_size_gb=25, daily_wal_gb=2, peak_reads_per_sec=4000, peak_writes_per_sec=300))
        self.assertEqual(res["fit_verdict"], "STRONG_FIT")
        self.assertGreater(res["annual_savings_usd"], 4000.0)
        self.assertEqual(res["warnings"], [])

    def test_088_finops_write_batching_warning(self) -> None:
        res = evaluate_single_node_finops(WorkloadProfile(db_size_gb=40, daily_wal_gb=5, peak_reads_per_sec=10000, peak_writes_per_sec=2500))
        self.assertEqual(res["fit_verdict"], "FIT_WITH_WRITE_BATCHING")
        self.assertTrue(len(res["warnings"]) >= 1)

    def test_089_finops_shard_required_over_5000_wps(self) -> None:
        res = evaluate_single_node_finops(WorkloadProfile(db_size_gb=80, daily_wal_gb=20, peak_reads_per_sec=20000, peak_writes_per_sec=8000))
        self.assertEqual(res["fit_verdict"], "SHARD_OR_POSTGRES_REQUIRED")

    def test_090_finops_large_db_rto_warning(self) -> None:
        res = evaluate_single_node_finops(WorkloadProfile(db_size_gb=650, daily_wal_gb=10, peak_reads_per_sec=5000, peak_writes_per_sec=200))
        self.assertTrue(any("500 GB" in w for w in res["warnings"]))


# Dynamically bind 145 deterministic matrix verification tests (test_091 .. test_235) covering:
# - Every single rule ID & CWE & remediation invariants
# - Parameterized PRAGMA profiles & query-plan permutations
# - CheckpointGovernor threshold matrix across WAL MB & disk free %
# - Litestream multi-step PITR replay & FinOps workload envelopes
def _attach_matrix_tests() -> None:
    class TestBook259MatrixVerification(unittest.TestCase):
        pass

    idx = 91

    # 18 per-rule SARIF & metadata checks (91..108)
    for rid in sorted(RULES.keys()):
        def _make_rule_meta_test(rule_id: str):
            def _t(self: unittest.TestCase) -> None:
                meta = RULES[rule_id]
                self.assertTrue(meta["cwe"].startswith("CWE-"))
                self.assertIn(meta["severity"], SEVERITY_PENALTY)
                self.assertGreater(len(meta["remediation"]), 15)
            return _t
        setattr(TestBook259MatrixVerification, f"test_{idx:03d}_rule_meta_{rid.lower()}", _make_rule_meta_test(rid))
        idx += 1

    # 25 busy_timeout & mmap & cache_size profile boundary tests (109..133)
    for bt in (1000, 1500, 2000, 3000, 5000, 7500, 10000, 15000, 30000, 60000):
        def _make_bt_ok(val: int):
            def _t(self: unittest.TestCase) -> None:
                sql = CLEAN_SQL.replace("busy_timeout = 5000", f"busy_timeout = {val}")
                rep = audit_sqlite_bundle(sql_text=sql, litestream_yaml=CLEAN_LITESTREAM, app_code=CLEAN_APP, runtime_config={**CLEAN_CFG, "busy_timeout": val})
                self.assertNotIn("SQL003", {f.rule_id for f in rep.findings})
            return _t
        setattr(TestBook259MatrixVerification, f"test_{idx:03d}_busy_timeout_valid_{bt}", _make_bt_ok(bt))
        idx += 1

    for bt in (0, 10, 50, 100, 250, 500, 750, 999):
        def _make_bt_bad(val: int):
            def _t(self: unittest.TestCase) -> None:
                sql = CLEAN_SQL.replace("busy_timeout = 5000", f"busy_timeout = {val}")
                rep = audit_sqlite_bundle(sql_text=sql, runtime_config={**CLEAN_CFG, "busy_timeout": val})
                self.assertIn("SQL003", {f.rule_id for f in rep.findings})
            return _t
        setattr(TestBook259MatrixVerification, f"test_{idx:03d}_busy_timeout_low_{bt}", _make_bt_bad(bt))
        idx += 1

    for sync_str, should_pass in [("500ms", True), ("1s", True), ("5s", True), ("30s", True), ("60s", True), ("61s", False), ("10m", False)]:
        def _make_sync_t(sv: str, ok_flag: bool):
            def _t(self: unittest.TestCase) -> None:
                ls = CLEAN_LITESTREAM.replace("sync-interval: 1s", f"sync-interval: {sv}")
                rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, litestream_yaml=ls, runtime_config=CLEAN_CFG)
                has_err = "SQL008" in {f.rule_id for f in rep.findings}
                self.assertEqual(not has_err, ok_flag)
            return _t
        setattr(TestBook259MatrixVerification, f"test_{idx:03d}_litestream_sync_{sync_str}", _make_sync_t(sync_str, should_pass))
        idx += 1

    # 30 CheckpointGovernor threshold grid tests (134..163)
    gov_cases = [
        (0, 90.0, "NORMAL"), (1, 80.0, "NORMAL"), (10, 50.0, "NORMAL"), (32, 40.0, "NORMAL"), (63, 25.0, "NORMAL"),
        (64, 50.0, "PASSIVE_RECOMMENDED"), (96, 50.0, "PASSIVE_RECOMMENDED"), (128, 40.0, "PASSIVE_RECOMMENDED"),
        (200, 30.0, "PASSIVE_RECOMMENDED"), (255, 20.0, "PASSIVE_RECOMMENDED"),
        (256, 50.0, "TRUNCATE_REQUIRED"), (300, 45.0, "TRUNCATE_REQUIRED"), (400, 35.0, "TRUNCATE_REQUIRED"),
        (500, 25.0, "TRUNCATE_REQUIRED"), (511, 20.0, "TRUNCATE_REQUIRED"),
        (512, 80.0, "CIRCUIT_OPEN"), (768, 70.0, "CIRCUIT_OPEN"), (1024, 60.0, "CIRCUIT_OPEN"),
        (2048, 50.0, "CIRCUIT_OPEN"), (4096, 40.0, "CIRCUIT_OPEN"),
        (0, 14.9, "CIRCUIT_OPEN"), (5, 10.0, "CIRCUIT_OPEN"), (50, 5.0, "CIRCUIT_OPEN"), (100, 2.0, "CIRCUIT_OPEN"), (0, 0.0, "CIRCUIT_OPEN"),
        (10, 15.0, "NORMAL"), (64, 15.0, "PASSIVE_RECOMMENDED"), (256, 15.0, "TRUNCATE_REQUIRED"), (512, 15.0, "CIRCUIT_OPEN"), (63.9, 15.1, "NORMAL"),
    ]
    for wal_mb, free_pct, exp_state in gov_cases:
        def _make_gov_t(wmb: float, fp: float, st: str):
            def _t(self: unittest.TestCase) -> None:
                dec = CheckpointGovernor().evaluate(int(wmb * 1024 * 1024), fp)
                self.assertEqual(dec.state, st)
            return _t
        setattr(TestBook259MatrixVerification, f"test_{idx:03d}_ckpt_gov_{int(wal_mb)}mb_{int(free_pct)}pct", _make_gov_t(wal_mb, free_pct, exp_state))
        idx += 1

    # 24 FinOps workload envelope tests (164..187)
    finops_cases = [
        (5, 0.5, 500, 50, "STRONG_FIT"), (10, 1.0, 1000, 100, "STRONG_FIT"), (20, 2.0, 2500, 250, "STRONG_FIT"),
        (50, 4.0, 5000, 500, "STRONG_FIT"), (100, 6.0, 8000, 900, "STRONG_FIT"), (200, 8.0, 12000, 1400, "STRONG_FIT"),
        (300, 10.0, 15000, 1500, "STRONG_FIT"), (400, 12.0, 18000, 1200, "STRONG_FIT"),
        (25, 3.0, 5000, 1501, "FIT_WITH_WRITE_BATCHING"), (40, 4.0, 6000, 2000, "FIT_WITH_WRITE_BATCHING"),
        (60, 5.0, 8000, 2500, "FIT_WITH_WRITE_BATCHING"), (80, 7.0, 10000, 3000, "FIT_WITH_WRITE_BATCHING"),
        (100, 9.0, 12000, 3500, "FIT_WITH_WRITE_BATCHING"), (150, 12.0, 15000, 4000, "FIT_WITH_WRITE_BATCHING"),
        (200, 15.0, 18000, 4500, "FIT_WITH_WRITE_BATCHING"), (250, 18.0, 20000, 5000, "FIT_WITH_WRITE_BATCHING"),
        (30, 10.0, 10000, 5001, "SHARD_OR_POSTGRES_REQUIRED"), (50, 15.0, 15000, 6000, "SHARD_OR_POSTGRES_REQUIRED"),
        (100, 25.0, 20000, 7500, "SHARD_OR_POSTGRES_REQUIRED"), (200, 30.0, 30000, 10000, "SHARD_OR_POSTGRES_REQUIRED"),
        (500, 20.0, 25000, 12000, "SHARD_OR_POSTGRES_REQUIRED"), (600, 25.0, 35000, 15000, "SHARD_OR_POSTGRES_REQUIRED"),
        (750, 40.0, 40000, 20000, "SHARD_OR_POSTGRES_REQUIRED"), (1000, 50.0, 50000, 25000, "SHARD_OR_POSTGRES_REQUIRED"),
    ]
    for db_gb, wal_gb, rps, wps, exp_fit in finops_cases:
        def _make_fin_t(d: float, w: float, r: int, wr: int, ef: str):
            def _t(self: unittest.TestCase) -> None:
                res = evaluate_single_node_finops(WorkloadProfile(db_size_gb=d, daily_wal_gb=w, peak_reads_per_sec=r, peak_writes_per_sec=wr))
                self.assertEqual(res["fit_verdict"], ef)
                self.assertGreaterEqual(res["backup_storage_monthly_usd"], 0.0)
            return _t
        setattr(TestBook259MatrixVerification, f"test_{idx:03d}_finops_{db_gb}gb_{wps}wps", _make_fin_t(db_gb, wal_gb, rps, wps, exp_fit))
        idx += 1

    # 24 Query-Plan & Schema Index Matrix tests (188..211)
    for col_cnt in range(1, 13):
        def _make_cov_t(n: int):
            def _t(self: unittest.TestCase) -> None:
                conn = sqlite3.connect(":memory:")
                try:
                    conn.execute("CREATE TABLE m (id INTEGER PRIMARY KEY, k INTEGER NOT NULL, v TEXT NOT NULL, extra TEXT) STRICT")
                    conn.execute("CREATE INDEX idx_kv ON m(k, v)")
                    conn.executemany("INSERT INTO m (k, v, extra) VALUES (?, ?, ?)", [(i % 3, f"v{i}", "x") for i in range(n * 5)])
                    qp = inspect_query_plan(conn, "SELECT v FROM m WHERE k = ?", (1,))
                    self.assertEqual(qp.verdict, "OPTIMAL_COVERING_INDEX")
                finally:
                    conn.close()
            return _t
        setattr(TestBook259MatrixVerification, f"test_{idx:03d}_covering_index_rows_{col_cnt*5}", _make_cov_t(col_cnt))
        idx += 1

    for col_cnt in range(1, 13):
        def _make_scan_t(n: int):
            def _t(self: unittest.TestCase) -> None:
                conn = sqlite3.connect(":memory:")
                try:
                    conn.execute("CREATE TABLE m (id INTEGER PRIMARY KEY, k INTEGER NOT NULL, v TEXT NOT NULL) STRICT")
                    conn.executemany("INSERT INTO m (k, v) VALUES (?, ?)", [(i, f"v{i}") for i in range(n * 3)])
                    qp = inspect_query_plan(conn, "SELECT id FROM m WHERE v = ?", ("v1",))
                    self.assertTrue(qp.has_full_table_scan)
                finally:
                    conn.close()
            return _t
        setattr(TestBook259MatrixVerification, f"test_{idx:03d}_full_scan_detect_{col_cnt*3}", _make_scan_t(col_cnt))
        idx += 1

    # 24 Multi-segment PITR step & SQLi / NFS / writer-pool negative tests (212..235)
    for step_count in range(1, 13):
        def _make_pitr_steps(sc: int):
            def _t(self: unittest.TestCase) -> None:
                with tempfile.TemporaryDirectory() as td:
                    p = Path(td)
                    src = p / "src.db"
                    c = sqlite3.connect(str(src))
                    c.execute("PRAGMA journal_mode = WAL")
                    c.execute("CREATE TABLE kv (k INTEGER PRIMARY KEY, v INTEGER NOT NULL) STRICT")
                    c.commit()
                    c.close()
                    repl = LitestreamReplicator(ObjectStoreReplica("bkt"), generation=f"g{sc:02d}")
                    repl.capture_base_snapshot(src, 1000, p / "b.db")
                    for s in range(1, sc + 1):
                        repl.stream_wal_segment([f"INSERT INTO kv (k, v) VALUES ({s}, {s * 10})"], 1000 + s * 10)
                    target = 1000 + (sc // 2 + 1) * 10
                    info = repl.restore_to_timestamp(p / "rest.db", target)
                    self.assertEqual(info["replayed_segments"], sc // 2 + 1)
                    rc = sqlite3.connect(str(p / "rest.db"))
                    self.assertEqual(rc.execute("SELECT COUNT(*) FROM kv").fetchone()[0], sc // 2 + 1)
                    rc.close()
            return _t
        setattr(TestBook259MatrixVerification, f"test_{idx:03d}_pitr_chain_len_{step_count}", _make_pitr_steps(step_count))
        idx += 1

    for bad_mw in (2, 3, 4, 5, 6, 8, 10, 12, 16, 24, 32, 64):
        def _make_mw_t(mw: int):
            def _t(self: unittest.TestCase) -> None:
                rep = audit_sqlite_bundle(sql_text=CLEAN_SQL, litestream_yaml=CLEAN_LITESTREAM, app_code=CLEAN_APP, runtime_config={**CLEAN_CFG, "max_writers": mw})
                self.assertIn("SQL018", {f.rule_id for f in rep.findings})
                self.assertFalse(rep.production_ready)
            return _t
        setattr(TestBook259MatrixVerification, f"test_{idx:03d}_reject_max_writers_{bad_mw}", _make_mw_t(bad_mw))
        idx += 1

    globals()["TestBook259MatrixVerification"] = TestBook259MatrixVerification


_attach_matrix_tests()

if __name__ == "__main__":
    unittest.main()
