"""Comprehensive zero-dependency test suite for SQLiteVault and WebhookReplay."""

from __future__ import annotations

import hmac
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest import mock

from sqlite_vault_core import (
    BackupVerificationError,
    HotBackupManager,
    IntegrityAndRecoveryTool,
    QueryPlanAuditor,
    SQLiteVaultConfig,
    WriteContentionExhaustedError,
    WriteTransactionMetrics,
    checkpoint_wal,
    connect_wal,
    run_write_transaction,
    wal_connection,
)
from webhook_replay_core import (
    IdempotentWebhookStore,
    InvalidStateTransitionError,
    PayloadMismatchError,
    PermanentWebhookError,
    PipelineAction,
    ReplayGuard,
    WebhookIngestionPipeline,
    WebhookSignatureEngine,
    WebhookStatus,
    deterministic_jitter,
)


class FakeClock:
    """Deterministic controllable clock for timestamp window and backoff tests."""

    def __init__(self, start_ts: float = 1_750_000_000.0) -> None:
        self._now = float(start_ts)

    def __call__(self) -> float:
        return self._now

    def advance(self, seconds: float) -> float:
        self._now += float(seconds)
        return self._now


class TestSQLiteVaultWALAndTransactions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.db_path = self.root / "vault.db"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_connect_wal_enforces_production_pragmas(self) -> None:
        cfg = SQLiteVaultConfig(
            db_path=self.db_path,
            busy_timeout_ms=4200,
            synchronous="NORMAL",
            journal_mode="WAL",
            foreign_keys=True,
            temp_store="MEMORY",
            wal_autocheckpoint=750,
            cache_size_kib=32000,
        )
        with wal_connection(cfg) as conn:
            self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
            self.assertEqual(conn.execute("PRAGMA synchronous").fetchone()[0], 1)
            self.assertEqual(conn.execute("PRAGMA busy_timeout").fetchone()[0], 4200)
            self.assertEqual(conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)
            self.assertEqual(conn.execute("PRAGMA temp_store").fetchone()[0], 2)
            self.assertEqual(conn.execute("PRAGMA wal_autocheckpoint").fetchone()[0], 750)
            self.assertEqual(conn.execute("PRAGMA cache_size").fetchone()[0], -32000)

    def test_config_validation_rejects_invalid_modes(self) -> None:
        with self.assertRaises(ValueError):
            SQLiteVaultConfig(db_path=self.db_path, journal_mode="INVALID")
        with self.assertRaises(ValueError):
            SQLiteVaultConfig(db_path=self.db_path, synchronous="TURBO")
        with self.assertRaises(ValueError):
            SQLiteVaultConfig(db_path=self.db_path, temp_store="NVME")
        with self.assertRaises(ValueError):
            SQLiteVaultConfig(db_path=self.db_path, busy_timeout_ms=-1)
        with self.assertRaises(ValueError):
            SQLiteVaultConfig(db_path=self.db_path, cache_size_kib=0)

    def test_read_only_connection_blocks_writes(self) -> None:
        cfg = SQLiteVaultConfig(db_path=self.db_path)
        with wal_connection(cfg) as conn:
            conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
            conn.execute("INSERT INTO items (name) VALUES ('alpha')")

        with wal_connection(cfg, read_only=True) as ro_conn:
            row = ro_conn.execute("SELECT name FROM items").fetchone()
            self.assertEqual(row["name"], "alpha")
            with self.assertRaises(sqlite3.OperationalError):
                ro_conn.execute("INSERT INTO items (name) VALUES ('beta')")

    def test_wal_connection_context_manager_rolls_back_on_error(self) -> None:
        cfg = SQLiteVaultConfig(db_path=self.db_path)
        with wal_connection(cfg) as conn:
            conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")

        with self.assertRaises(RuntimeError):
            with wal_connection(cfg) as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("INSERT INTO notes (body) VALUES ('uncommitted')")
                raise RuntimeError("simulated crash")

        with wal_connection(cfg) as conn:
            count = conn.execute("SELECT COUNT(*) FROM notes").fetchone()[0]
            self.assertEqual(count, 0)

    def test_run_write_transaction_succeeds_and_records_metrics(self) -> None:
        cfg = SQLiteVaultConfig(db_path=self.db_path)
        sink: list[WriteTransactionMetrics] = []
        with wal_connection(cfg) as conn:
            conn.execute("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT)")
            outcome = run_write_transaction(
                conn,
                lambda c: c.execute("INSERT INTO kv VALUES ('a', '1')").rowcount,
                metrics_sink=sink,
            )
            self.assertEqual(outcome.value, 1)
            self.assertTrue(outcome.metrics.succeeded)
            self.assertEqual(outcome.metrics.attempts, 1)
            self.assertEqual(outcome.metrics.retries, 0)
            self.assertEqual(len(sink), 1)

    def test_run_write_transaction_retries_on_busy_and_succeeds(self) -> None:
        cfg = SQLiteVaultConfig(db_path=self.db_path, busy_timeout_ms=0)
        with wal_connection(cfg) as setup_conn:
            setup_conn.execute("CREATE TABLE ledger (id INTEGER PRIMARY KEY, val INTEGER)")

        blocker_ready = threading.Event()

        def _hold_write_lock() -> None:
            blocker = connect_wal(cfg)
            try:
                blocker.execute("BEGIN IMMEDIATE")
                blocker.execute("INSERT INTO ledger (val) VALUES (10)")
                blocker_ready.set()
                time.sleep(0.08)
                blocker.execute("COMMIT")
            finally:
                blocker.close()

        t = threading.Thread(target=_hold_write_lock)
        t.start()
        blocker_ready.wait(timeout=2.0)

        with wal_connection(cfg) as writer:
            outcome = run_write_transaction(
                writer,
                lambda c: c.execute("INSERT INTO ledger (val) VALUES (20)").rowcount,
                max_retries=6,
                base_backoff_s=0.02,
                max_backoff_s=0.1,
            )
        t.join(timeout=2.0)

        self.assertEqual(outcome.value, 1)
        self.assertTrue(outcome.metrics.succeeded)
        self.assertGreaterEqual(outcome.metrics.retries, 1)
        self.assertGreater(outcome.metrics.lock_wait_ms, 0.0)

        with wal_connection(cfg) as verify_conn:
            vals = [r[0] for r in verify_conn.execute("SELECT val FROM ledger ORDER BY val")]
            self.assertEqual(vals, [10, 20])

    def test_run_write_transaction_exhausts_retries_raises_contention_error(self) -> None:
        cfg = SQLiteVaultConfig(db_path=self.db_path, busy_timeout_ms=0)
        with wal_connection(cfg) as conn:
            conn.execute("CREATE TABLE lock_test (id INTEGER PRIMARY KEY)")

        holder = connect_wal(cfg)
        sink: list[WriteTransactionMetrics] = []
        try:
            holder.execute("BEGIN IMMEDIATE")
            holder.execute("INSERT INTO lock_test DEFAULT VALUES")

            with wal_connection(cfg) as contender:
                with self.assertRaises(WriteContentionExhaustedError):
                    run_write_transaction(
                        contender,
                        lambda c: c.execute("INSERT INTO lock_test DEFAULT VALUES"),
                        max_retries=3,
                        base_backoff_s=0.005,
                        max_backoff_s=0.01,
                        metrics_sink=sink,
                    )
            self.assertEqual(len(sink), 1)
            self.assertFalse(sink[0].succeeded)
            self.assertEqual(sink[0].attempts, 4)
            self.assertEqual(sink[0].retries, 3)
        finally:
            holder.execute("ROLLBACK")
            holder.close()

    def test_concurrent_multi_thread_writers_zero_data_loss(self) -> None:
        cfg = SQLiteVaultConfig(db_path=self.db_path, busy_timeout_ms=2000)
        with wal_connection(cfg) as conn:
            conn.execute("CREATE TABLE hits (id INTEGER PRIMARY KEY AUTOINCREMENT, worker INTEGER)")

        errors: list[Exception] = []

        def _worker(worker_id: int) -> None:
            try:
                with wal_connection(cfg) as conn:
                    for _ in range(20):
                        run_write_transaction(
                            conn,
                            lambda c: c.execute(
                                "INSERT INTO hits (worker) VALUES (?)", (worker_id,)
                            ),
                            max_retries=8,
                            base_backoff_s=0.005,
                        )
            except Exception as exc:  # pragma: no cover - assertion verifies empty
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        self.assertEqual(errors, [])
        with wal_connection(cfg) as conn:
            total = conn.execute("SELECT COUNT(*) FROM hits").fetchone()[0]
            self.assertEqual(total, 120)

    def test_checkpoint_wal_passive_and_truncate_modes(self) -> None:
        cfg = SQLiteVaultConfig(db_path=self.db_path, wal_autocheckpoint=0)
        with wal_connection(cfg) as conn:
            conn.execute("CREATE TABLE blobs (id INTEGER PRIMARY KEY, payload TEXT)")
            run_write_transaction(
                conn,
                lambda c: c.executemany(
                    "INSERT INTO blobs (payload) VALUES (?)",
                    [("x" * 2048,) for _ in range(40)],
                ),
            )
            passive = checkpoint_wal(conn, self.db_path, mode="PASSIVE")
            self.assertEqual(passive.mode, "PASSIVE")
            self.assertEqual(passive.busy, 0)
            self.assertGreater(passive.log_frames, 0)
            self.assertGreater(passive.wal_bytes_before, 0)
            self.assertTrue(passive.fully_checkpointed)

            trunc = checkpoint_wal(conn, self.db_path, mode="TRUNCATE")
            self.assertEqual(trunc.mode, "TRUNCATE")
            self.assertEqual(trunc.busy, 0)
            self.assertEqual(trunc.wal_bytes_after, 0)

            with self.assertRaises(ValueError):
                checkpoint_wal(conn, self.db_path, mode="INVALID_MODE")

    def test_checkpoint_wal_blocked_by_active_read_snapshot(self) -> None:
        cfg = SQLiteVaultConfig(db_path=self.db_path, wal_autocheckpoint=0, busy_timeout_ms=50)
        with wal_connection(cfg) as writer:
            writer.execute("CREATE TABLE stream (id INTEGER PRIMARY KEY, body TEXT)")
            writer.execute("INSERT INTO stream (body) VALUES ('v1')")

            reader = connect_wal(cfg, read_only=True)
            try:
                reader.execute("BEGIN")
                _ = reader.execute("SELECT COUNT(*) FROM stream").fetchone()

                run_write_transaction(
                    writer,
                    lambda c: c.executemany(
                        "INSERT INTO stream (body) VALUES (?)",
                        [("payload-" + "y" * 1024,) for _ in range(15)],
                    ),
                )

                blocked = checkpoint_wal(writer, self.db_path, mode="TRUNCATE")
                self.assertEqual(blocked.busy, 1)

                reader.execute("COMMIT")
            finally:
                reader.close()

            cleared = checkpoint_wal(writer, self.db_path, mode="TRUNCATE")
            self.assertEqual(cleared.busy, 0)
            self.assertEqual(cleared.wal_bytes_after, 0)


class TestHotBackupAndRecovery(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.db_path = self.root / "live.db"
        self.backup_path = self.root / "backups" / "live_backup.db"
        self.backup_mgr = HotBackupManager()
        self.recovery = IntegrityAndRecoveryTool()

        cfg = SQLiteVaultConfig(db_path=self.db_path)
        with wal_connection(cfg) as conn:
            conn.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, balance INTEGER NOT NULL)")
            conn.executemany(
                "INSERT INTO accounts (balance) VALUES (?)",
                [(i * 100,) for i in range(1, 201)],
            )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_hot_backup_creates_verified_db_and_manifest(self) -> None:
        progress_calls: list[tuple[int, int, int]] = []
        manifest = self.backup_mgr.create_hot_backup(
            self.db_path,
            self.backup_path,
            pages_per_step=4,
            sleep_between_steps=0.0,
            progress_callback=lambda status, rem, total: progress_calls.append(
                (status, rem, total)
            ),
        )
        self.assertGreater(len(progress_calls), 0)
        self.assertEqual(manifest.integrity_status, "ok")
        self.assertEqual(len(manifest.sha256), 64)
        self.assertGreater(manifest.page_count, 0)
        self.assertTrue(HotBackupManager.manifest_path_for(self.backup_path).exists())

        verification = self.backup_mgr.verify_backup(self.backup_path)
        self.assertTrue(verification.valid)
        self.assertTrue(verification.sha256_match)
        self.assertTrue(verification.size_match)
        self.assertTrue(verification.integrity_ok)
        self.assertEqual(verification.errors, ())

    def test_hot_backup_while_writer_active_preserves_consistency(self) -> None:
        stop_flag = threading.Event()
        cfg = SQLiteVaultConfig(db_path=self.db_path)

        def _continuous_writer() -> None:
            with wal_connection(cfg) as conn:
                idx = 1000
                while not stop_flag.is_set():
                    idx += 1
                    run_write_transaction(
                        conn,
                        lambda c, v=idx: c.execute(
                            "INSERT INTO accounts (balance) VALUES (?)", (v,)
                        ),
                    )
                    time.sleep(0.002)

        writer_thread = threading.Thread(target=_continuous_writer)
        writer_thread.start()
        try:
            time.sleep(0.02)
            self.backup_mgr.create_hot_backup(
                self.db_path,
                self.backup_path,
                pages_per_step=2,
                sleep_between_steps=0.002,
            )
        finally:
            stop_flag.set()
            writer_thread.join(timeout=3.0)

        verification = self.backup_mgr.verify_backup(self.backup_path)
        self.assertTrue(verification.valid)
        self.assertTrue(verification.integrity_ok)

    def test_verify_backup_detects_single_byte_tampering(self) -> None:
        self.backup_mgr.create_hot_backup(self.db_path, self.backup_path)
        raw = bytearray(self.backup_path.read_bytes())
        raw[-1] ^= 0xFF
        self.backup_path.write_bytes(bytes(raw))

        verification = self.backup_mgr.verify_backup(self.backup_path)
        self.assertFalse(verification.valid)
        self.assertFalse(verification.sha256_match)
        self.assertTrue(any("SHA-256" in err for err in verification.errors))

    def test_verify_backup_detects_missing_or_corrupt_manifest(self) -> None:
        self.backup_mgr.create_hot_backup(self.db_path, self.backup_path)
        manifest_path = HotBackupManager.manifest_path_for(self.backup_path)
        manifest_path.write_text("{not valid json", encoding="utf-8")

        corrupt_res = self.backup_mgr.verify_backup(self.backup_path)
        self.assertFalse(corrupt_res.valid)
        self.assertTrue(any("Corrupt manifest" in err for err in corrupt_res.errors))

        manifest_path.unlink()
        missing_res = self.backup_mgr.verify_backup(self.backup_path)
        self.assertFalse(missing_res.valid)
        self.assertTrue(any("Manifest file missing" in err for err in missing_res.errors))

    def test_restore_verified_backup_atomically_replaces_target_and_cleans_sidecars(self) -> None:
        self.backup_mgr.create_hot_backup(self.db_path, self.backup_path)

        # Mutate live DB after backup so WAL sidecar exists and row count changes
        cfg = SQLiteVaultConfig(db_path=self.db_path, wal_autocheckpoint=0)
        with wal_connection(cfg) as conn:
            conn.execute("INSERT INTO accounts (balance) VALUES (999999)")
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0], 201)

        report = self.backup_mgr.restore_verified_backup(self.backup_path, self.db_path)
        self.assertTrue(report.quick_check_ok)
        self.assertEqual(len(report.verified_sha256), 64)

        with wal_connection(SQLiteVaultConfig(db_path=self.db_path)) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0], 200)

    def test_restore_refuses_tampered_backup(self) -> None:
        self.backup_mgr.create_hot_backup(self.db_path, self.backup_path)
        data = bytearray(self.backup_path.read_bytes())
        data[128] ^= 0x01
        self.backup_path.write_bytes(bytes(data))

        with self.assertRaises(BackupVerificationError):
            self.backup_mgr.restore_verified_backup(self.backup_path, self.db_path)

        # Live database remains untouched and healthy
        audit = self.recovery.full_audit(self.db_path)
        self.assertTrue(audit.healthy)

    def test_integrity_audit_detects_foreign_key_violations(self) -> None:
        fk_db = self.root / "fk_test.db"
        cfg = SQLiteVaultConfig(db_path=fk_db, foreign_keys=False)
        with wal_connection(cfg) as conn:
            conn.execute("CREATE TABLE parents (id INTEGER PRIMARY KEY)")
            conn.execute(
                "CREATE TABLE children ("
                "id INTEGER PRIMARY KEY, "
                "parent_id INTEGER NOT NULL REFERENCES parents(id)"
                ")"
            )
            conn.execute("INSERT INTO parents (id) VALUES (1)")
            conn.execute("INSERT INTO children (id, parent_id) VALUES (10, 999)")

        audit = self.recovery.full_audit(fk_db)
        self.assertTrue(audit.quick_check_ok)
        self.assertTrue(audit.integrity_check_ok)
        self.assertFalse(audit.healthy)
        self.assertEqual(len(audit.foreign_key_violations), 1)
        self.assertEqual(audit.foreign_key_violations[0]["table"], "children")

    def test_logical_rescue_clean_iterdump_rebuilds_wal_db(self) -> None:
        rescued_path = self.root / "rescued_clean.db"
        report = self.recovery.logical_rescue(self.db_path, rescued_path)
        self.assertFalse(report.fallback_used)
        self.assertTrue(report.integrity_ok)
        self.assertIn("accounts", report.tables_rescued)
        self.assertGreater(report.statements_replayed, 200)

        with wal_connection(SQLiteVaultConfig(db_path=rescued_path)) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0], 200)

    def test_logical_rescue_salvages_corrupted_btree_via_fallback(self) -> None:
        damaged_db = self.root / "damaged.db"
        conn = sqlite3.connect(str(damaged_db), isolation_level=None)
        try:
            conn.execute("PRAGMA page_size = 4096")
            conn.execute("PRAGMA journal_mode = DELETE")
            conn.execute("CREATE TABLE alpha_good (id INTEGER PRIMARY KEY, label TEXT)")
            conn.execute("CREATE TABLE omega_big (id INTEGER PRIMARY KEY, blob_text TEXT)")
            conn.executemany(
                "INSERT INTO alpha_good (label) VALUES (?)",
                [(f"ok-{i}",) for i in range(1, 26)],
            )
            conn.executemany(
                "INSERT INTO omega_big (blob_text) VALUES (?)",
                [(f"row-{i}-" + "Z" * 800,) for i in range(1, 80)],
            )
        finally:
            conn.close()

        # Corrupt a trailing page inside omega_big's B-tree while leaving page 1 & alpha_good intact
        raw = bytearray(damaged_db.read_bytes())
        total_pages = len(raw) // 4096
        self.assertGreaterEqual(total_pages, 6)
        corrupt_offset = (total_pages - 1) * 4096
        raw[corrupt_offset : corrupt_offset + 512] = b"\xFF" * 512
        damaged_db.write_bytes(bytes(raw))

        audit_before = self.recovery.full_audit(damaged_db)
        self.assertFalse(audit_before.integrity_check_ok)

        rescued_db = self.root / "rescued_damaged.db"
        rescue_report = self.recovery.logical_rescue(damaged_db, rescued_db)
        self.assertTrue(rescue_report.integrity_ok)
        self.assertIn("alpha_good", rescue_report.tables_rescued)

        with wal_connection(SQLiteVaultConfig(db_path=rescued_db)) as rescued_conn:
            good_count = rescued_conn.execute("SELECT COUNT(*) FROM alpha_good").fetchone()[0]
            self.assertEqual(good_count, 25)


class TestQueryPlanAuditor(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "eqp.db"
        self.cfg = SQLiteVaultConfig(db_path=self.db_path)
        self.conn = connect_wal(self.cfg)
        self.auditor = QueryPlanAuditor()
        self.conn.execute(
            """
            CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                total_cents INTEGER NOT NULL
            )
            """
        )

    def tearDown(self) -> None:
        self.conn.close()
        self._tmp.cleanup()

    def test_auditor_flags_full_table_scan_and_temp_btree_as_critical(self) -> None:
        report = self.auditor.analyze(
            self.conn,
            "SELECT id, total_cents FROM orders WHERE tenant_id = ? AND status = ? ORDER BY created_at DESC",
            ("t1", "OPEN"),
        )
        self.assertTrue(report.has_full_table_scan)
        self.assertTrue(report.has_temp_btree)
        self.assertEqual(report.grade, "CRITICAL")
        self.assertIn("orders", report.scanned_tables)
        self.assertGreaterEqual(len(report.recommendations), 2)

    def test_auditor_flags_full_table_scan_warning(self) -> None:
        report = self.auditor.analyze(
            self.conn,
            "SELECT id FROM orders WHERE status = ?",
            ("PAID",),
        )
        self.assertTrue(report.has_full_table_scan)
        self.assertFalse(report.has_temp_btree)
        self.assertEqual(report.grade, "WARNING")

    def test_auditor_recognizes_covering_index_as_optimal(self) -> None:
        self.conn.execute(
            "CREATE INDEX idx_orders_covering "
            "ON orders(tenant_id, status, created_at DESC, total_cents)"
        )
        report = self.auditor.analyze(
            self.conn,
            "SELECT id, total_cents FROM orders "
            "WHERE tenant_id = ? AND status = ? ORDER BY created_at DESC",
            ("t1", "OPEN"),
        )
        self.assertFalse(report.has_full_table_scan)
        self.assertFalse(report.has_temp_btree)
        self.assertTrue(report.has_covering_index)
        self.assertEqual(report.grade, "OPTIMAL")

    def test_auditor_format_tree_renders_hierarchy(self) -> None:
        report = self.auditor.analyze(
            self.conn,
            "SELECT id FROM orders WHERE status = ? ORDER BY created_at",
            ("NEW",),
        )
        rendered = report.format_tree()
        self.assertIn("QUERY PLAN", rendered)
        self.assertTrue("|--" in rendered or "`--" in rendered)

    def test_webhook_store_queries_avoid_full_table_scans(self) -> None:
        _ = IdempotentWebhookStore(self.conn)
        due_report = self.auditor.analyze(
            self.conn,
            "SELECT event_id FROM webhook_events "
            "WHERE status = ? AND next_retry_at <= ? "
            "ORDER BY next_retry_at ASC, event_id ASC LIMIT ?",
            ("RETRY_SCHEDULED", 1_750_000_100.0, 25),
        )
        self.assertFalse(due_report.has_full_table_scan)
        self.assertFalse(due_report.has_temp_btree)
        self.assertTrue(due_report.has_covering_index)
        self.assertEqual(due_report.grade, "OPTIMAL")

        attempts_report = self.auditor.analyze(
            self.conn,
            "SELECT attempt_id, attempt_number, outcome FROM delivery_attempts "
            "WHERE event_id = ? ORDER BY attempt_id ASC",
            ("evt_1",),
        )
        self.assertFalse(attempts_report.has_full_table_scan)
        self.assertFalse(attempts_report.has_temp_btree)


class TestWebhookSignatureAndReplayGuard(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "replay.db"
        self.conn = connect_wal(SQLiteVaultConfig(db_path=self.db_path))
        self.clock = FakeClock(1_750_000_000.0)
        self.guard = ReplayGuard(
            self.conn,
            max_past_skew_s=300,
            max_future_skew_s=30,
            clock=self.clock,
        )

    def tearDown(self) -> None:
        self.conn.close()
        self._tmp.cleanup()

    def test_hmac_sign_and_verify_roundtrip(self) -> None:
        engine = WebhookSignatureEngine(["salt_alpha_2026"])
        ts = 1_750_000_000
        nonce = "nonce-001"
        payload_a = {"b": 2, "a": 1, "nested": {"y": True, "x": "ok"}}
        payload_b = {"nested": {"x": "ok", "y": True}, "a": 1, "b": 2}

        header = engine.sign(ts, nonce, payload_a)
        self.assertTrue(header.startswith("v1="))
        self.assertEqual(len(header), 3 + 64)

        res = engine.verify(header, ts, nonce, payload_b)
        self.assertTrue(res.valid)
        self.assertEqual(res.matched_salt_index, 0)
        self.assertEqual(res.reason, "OK")

    def test_hmac_multi_salt_zero_downtime_rotation(self) -> None:
        legacy_engine = WebhookSignatureEngine(["salt_v1_legacy"])
        rotated_engine = WebhookSignatureEngine(["salt_v2_current", "salt_v1_legacy"])
        retired_engine = WebhookSignatureEngine(["salt_v2_current"])

        ts = 1_750_000_000
        payload = {"invoice_id": "inv_42", "amount": 8900}

        legacy_sig = legacy_engine.sign(ts, "n-legacy", payload)
        current_sig = rotated_engine.sign(ts, "n-current", payload)

        res_legacy = rotated_engine.verify(legacy_sig, ts, "n-legacy", payload)
        self.assertTrue(res_legacy.valid)
        self.assertEqual(res_legacy.matched_salt_index, 1)

        res_current = rotated_engine.verify(current_sig, ts, "n-current", payload)
        self.assertTrue(res_current.valid)
        self.assertEqual(res_current.matched_salt_index, 0)

        res_after_retire = retired_engine.verify(legacy_sig, ts, "n-legacy", payload)
        self.assertFalse(res_after_retire.valid)
        self.assertEqual(res_after_retire.reason, "SIGNATURE_MISMATCH")

    def test_hmac_multi_signature_header_parsing(self) -> None:
        engine = WebhookSignatureEngine(["channel_salt_prod"])
        ts = 1_750_000_000
        payload = b'{"event":"ping"}'
        valid_sig = engine.sign(ts, "n-multi", payload)
        bogus_sig = "v1=" + ("0" * 64)
        combined_header = f"v0=legacyhex, {bogus_sig}, {valid_sig}"

        res = engine.verify(combined_header, ts, "n-multi", payload)
        self.assertTrue(res.valid)

    def test_hmac_rejects_tampered_payload_timestamp_or_nonce(self) -> None:
        engine = WebhookSignatureEngine(["verifier_seed_99"])
        ts = 1_750_000_000
        nonce = "n-tamper"
        payload = {"amount": 100}
        sig = engine.sign(ts, nonce, payload)

        self.assertFalse(engine.verify(sig, ts, nonce, {"amount": 999}).valid)
        self.assertFalse(engine.verify(sig, ts + 1, nonce, payload).valid)
        self.assertFalse(engine.verify(sig, ts, "n-other", payload).valid)

    def test_hmac_rejects_missing_or_malformed_headers_and_bad_nonce(self) -> None:
        engine = WebhookSignatureEngine(["hmac_seed_01"])
        ts = 1_750_000_000

        self.assertEqual(
            engine.verify("", ts, "n1", b"{}").reason,
            "MISSING_SIGNATURE_HEADER",
        )
        self.assertEqual(
            engine.verify("v1=short", ts, "n1", b"{}").reason,
            "MALFORMED_SIGNATURE_HEADER",
        )
        self.assertEqual(
            engine.verify("v1=" + "a" * 64, ts, "bad.nonce", b"{}").reason,
            "INVALID_NONCE_FORMAT",
        )
        with self.assertRaises(ValueError):
            WebhookSignatureEngine([])

    def test_hmac_uses_constant_time_compare_digest(self) -> None:
        engine = WebhookSignatureEngine(["salt_const_time"])
        ts = 1_750_000_000
        sig = engine.sign(ts, "n-ct", b"hello")

        with mock.patch("webhook_replay_core.hmac.compare_digest", wraps=hmac.compare_digest) as spy:
            res = engine.verify(sig, ts, "n-ct", b"hello")
            self.assertTrue(res.valid)
            self.assertGreaterEqual(spy.call_count, 1)

    def test_replay_guard_accepts_fresh_timestamp_and_nonce(self) -> None:
        ts = int(self.clock())
        res = self.guard.check_and_record(ts, "nonce-fresh-1")
        self.assertTrue(res.accepted)
        self.assertEqual(res.reason, "OK")
        self.assertEqual(res.expires_at, ts + 300)
        self.assertEqual(self.guard.count_active_nonces(), 1)

    def test_replay_guard_rejects_expired_and_future_timestamps(self) -> None:
        now = int(self.clock())

        self.assertTrue(self.guard.validate_timestamp(now - 300).valid)
        self.assertTrue(self.guard.validate_timestamp(now + 30).valid)

        expired = self.guard.check_and_record(now - 301, "n-old")
        self.assertFalse(expired.accepted)
        self.assertEqual(expired.reason, "EXPIRED_TIMESTAMP")

        future = self.guard.check_and_record(now + 31, "n-future")
        self.assertFalse(future.accepted)
        self.assertEqual(future.reason, "FUTURE_TIMESTAMP")
        self.assertEqual(self.guard.count_active_nonces(), 0)

    def test_replay_guard_blocks_duplicate_nonce_atomically(self) -> None:
        now = int(self.clock())
        first = self.guard.check_and_record(now, "nonce-dup-1")
        second = self.guard.check_and_record(now, "nonce-dup-1")
        self.assertTrue(first.accepted)
        self.assertFalse(second.accepted)
        self.assertEqual(second.reason, "REPLAY_DETECTED")

        # Concurrent race across 6 threads on the exact same nonce
        results: list[bool] = []
        barrier = threading.Barrier(6)
        lock = threading.Lock()

        def _race() -> None:
            c = connect_wal(SQLiteVaultConfig(db_path=self.db_path))
            try:
                g = ReplayGuard(c, clock=self.clock)
                barrier.wait(timeout=3.0)
                r = g.check_and_record(now, "nonce-concurrent-race")
                with lock:
                    results.append(r.accepted)
            finally:
                c.close()

        threads = [threading.Thread(target=_race) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)

        self.assertEqual(results.count(True), 1)
        self.assertEqual(results.count(False), 5)

    def test_replay_guard_prunes_expired_nonces_in_batches(self) -> None:
        start = int(self.clock())
        for i in range(12):
            self.assertTrue(self.guard.check_and_record(start, f"old-{i}").accepted)

        self.clock.advance(250)
        mid = int(self.clock())
        for i in range(3):
            self.assertTrue(self.guard.check_and_record(mid, f"fresh-{i}").accepted)

        # Advance past expiry of old-* (start + 300) but before fresh-* (mid + 300)
        self.clock.advance(60)  # total +310
        self.assertEqual(self.guard.prune_expired_nonces(batch_limit=5), 5)
        self.assertEqual(self.guard.prune_expired_nonces(batch_limit=5), 5)
        self.assertEqual(self.guard.prune_expired_nonces(batch_limit=5), 2)
        self.assertEqual(self.guard.prune_expired_nonces(batch_limit=5), 0)
        self.assertEqual(self.guard.count_active_nonces(), 3)


class TestIdempotentStoreBackoffAndDLQ(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "webhook_store.db"
        self.conn = connect_wal(SQLiteVaultConfig(db_path=self.db_path))
        self.clock = FakeClock(1_750_000_000.0)
        self.store = IdempotentWebhookStore(
            self.conn,
            max_attempts=3,
            base_backoff_s=10.0,
            max_backoff_s=60.0,
            clock=self.clock,
        )
        self.signer = WebhookSignatureEngine(["signing_salt_prod_v1"])
        self.replay = ReplayGuard(self.conn, clock=self.clock)
        self.pipeline = WebhookIngestionPipeline(
            self.signer,
            self.replay,
            self.store,
            clock=self.clock,
        )

    def tearDown(self) -> None:
        self.conn.close()
        self._tmp.cleanup()

    def test_ingest_event_is_idempotent_for_identical_payload(self) -> None:
        payload = {"order_id": "ord-100", "cents": 4900}
        first = self.store.ingest_event("evt-100", "order.paid", payload)
        second = self.store.ingest_event("evt-100", "order.paid", {"cents": 4900, "order_id": "ord-100"})
        self.assertFalse(first.is_duplicate)
        self.assertTrue(second.is_duplicate)
        self.assertEqual(first.payload_sha256, second.payload_sha256)
        self.assertEqual(self.store.status_counts(), {"RECEIVED": 1})

    def test_ingest_event_raises_payload_mismatch_for_conflicting_body(self) -> None:
        self.store.ingest_event("evt-200", "order.paid", {"cents": 4900})
        with self.assertRaises(PayloadMismatchError):
            self.store.ingest_event("evt-200", "order.paid", {"cents": 9900})

        rec = self.store.get_event("evt-200")
        assert rec is not None
        self.assertIn("4900", rec.payload_body)

    def test_state_machine_full_success_lifecycle_and_audit_trail(self) -> None:
        self.store.ingest_event("evt-300", "invoice.created", {"id": "inv-1"})
        claimed = self.store.claim_for_processing("evt-300")
        assert claimed is not None
        self.assertEqual(claimed.status, WebhookStatus.PROCESSING)
        self.assertEqual(claimed.attempt_count, 1)

        started = self.clock()
        self.clock.advance(0.125)
        done = self.store.mark_completed("evt-300", started)
        self.assertEqual(done.status, WebhookStatus.COMPLETED)
        self.assertIsNotNone(done.completed_at)

        attempts = self.store.get_delivery_attempts("evt-300")
        self.assertEqual(len(attempts), 1)
        self.assertEqual(attempts[0].outcome, "SUCCEEDED")
        self.assertAlmostEqual(attempts[0].duration_ms, 125.0, places=3)

    def test_illegal_state_transition_raises_error(self) -> None:
        self.store.ingest_event("evt-400", "invoice.paid", {"id": "inv-4"})
        with self.assertRaises(InvalidStateTransitionError):
            self.store.mark_completed("evt-400", self.clock())
        with self.assertRaises(InvalidStateTransitionError):
            self.store.mark_failed("evt-400", "not processing", self.clock())

    def test_exponential_backoff_with_deterministic_jitter(self) -> None:
        d1_a = self.store.compute_backoff_delay(1, "evt-jitter-1")
        d1_b = self.store.compute_backoff_delay(1, "evt-jitter-1")
        self.assertEqual(d1_a, d1_b)
        self.assertGreaterEqual(d1_a, 10.0)
        self.assertLessEqual(d1_a, 12.5)

        d2 = self.store.compute_backoff_delay(2, "evt-jitter-1")
        self.assertGreaterEqual(d2, 20.0)
        self.assertLessEqual(d2, 25.0)

        d5_capped = self.store.compute_backoff_delay(5, "evt-jitter-1")
        self.assertEqual(d5_capped, 60.0)

        j_other = deterministic_jitter(10.0, 1, "evt-jitter-2")
        j_first = deterministic_jitter(10.0, 1, "evt-jitter-1")
        self.assertNotEqual(j_first, j_other)

    def test_transient_failures_retry_then_move_to_dlq_at_max_attempts(self) -> None:
        self.store.ingest_event("evt-retry", "payout.sent", {"id": "po-1"})

        for expected_attempt in (1, 2):
            rec = self.store.claim_for_processing("evt-retry")
            assert rec is not None
            self.assertEqual(rec.attempt_count, expected_attempt)
            failed = self.store.mark_failed("evt-retry", "upstream 503", self.clock())
            self.assertEqual(failed.status, WebhookStatus.RETRY_SCHEDULED)
            assert failed.next_retry_at is not None
            # Not due before next_retry_at
            self.assertEqual(self.store.fetch_due_retries(), [])
            self.clock.advance((failed.next_retry_at - self.clock()) + 0.1)
            self.assertEqual(len(self.store.fetch_due_retries()), 1)

        # Third and final attempt transitions into DEAD_LETTER
        rec3 = self.store.claim_for_processing("evt-retry")
        assert rec3 is not None
        self.assertEqual(rec3.attempt_count, 3)
        dead = self.store.mark_failed("evt-retry", "upstream 503", self.clock())
        self.assertEqual(dead.status, WebhookStatus.DEAD_LETTER)
        self.assertIn("MAX_ATTEMPTS_EXCEEDED", dead.dlq_reason or "")

        attempts = self.store.get_delivery_attempts("evt-retry")
        self.assertEqual([a.outcome for a in attempts], ["FAILED_RETRYABLE", "FAILED_RETRYABLE", "MOVED_TO_DLQ"])

    def test_permanent_error_routes_directly_to_dlq(self) -> None:
        self.store.ingest_event("evt-poison", "schema.broken", {"bad": True})
        _ = self.store.claim_for_processing("evt-poison")
        dead = self.store.mark_failed(
            "evt-poison", "missing required customer_id", self.clock(), permanent=True
        )
        self.assertEqual(dead.status, WebhookStatus.DEAD_LETTER)
        self.assertEqual(dead.attempt_count, 1)
        self.assertIn("PERMANENT_ERROR", dead.dlq_reason or "")
        attempts = self.store.get_delivery_attempts("evt-poison")
        self.assertEqual(attempts[0].outcome, "FAILED_PERMANENT")

    def test_dlq_inspection_filtering_and_selective_requeue(self) -> None:
        cases = [
            ("evt-dlq-1", "upstream 503 timeout"),
            ("evt-dlq-2", "upstream 503 timeout"),
            ("evt-dlq-3", "invalid currency code"),
        ]
        for eid, err in cases:
            self.store.ingest_event(eid, "charge.updated", {"id": eid})
            self.store.claim_for_processing(eid)
            self.store.mark_failed(eid, err, self.clock(), permanent=True)

        all_dlq = self.store.list_dead_letters()
        self.assertEqual(len(all_dlq), 3)

        timeout_dlq = self.store.list_dead_letters(reason_contains="503 timeout")
        self.assertEqual({e.event_id for e in timeout_dlq}, {"evt-dlq-1", "evt-dlq-2"})

        requeued = self.store.requeue_dead_letters(reason_contains="503 timeout", reset_attempts=True)
        self.assertEqual(set(requeued), {"evt-dlq-1", "evt-dlq-2"})

        # Only evt-dlq-3 stays in DEAD_LETTER
        remaining = self.store.list_dead_letters()
        self.assertEqual([e.event_id for e in remaining], ["evt-dlq-3"])

        due = self.store.fetch_due_retries()
        self.assertEqual({e.event_id for e in due}, {"evt-dlq-1", "evt-dlq-2"})
        for e in due:
            self.assertEqual(e.attempt_count, 0)
            self.assertIsNone(e.dlq_reason)

    def test_pipeline_end_to_end_inbound_dedup_and_security_gates(self) -> None:
        now = int(self.clock())
        payload = {"sub_id": "sub_88", "plan": "pro"}
        executed: list[str] = []

        def _handler(rec) -> None:
            executed.append(rec.event_id)

        # 1. Valid inbound delivery
        sig1 = self.signer.sign(now, "nonce-e2e-1", payload)
        out1 = self.pipeline.process_inbound(
            event_id="evt-e2e-1",
            event_type="subscription.activated",
            timestamp=now,
            nonce="nonce-e2e-1",
            signature_header=sig1,
            payload=payload,
            handler=_handler,
        )
        self.assertEqual(out1.action, PipelineAction.PROCESSED)
        self.assertEqual(executed, ["evt-e2e-1"])

        # 2. Exact nonce replay rejected before store
        out_replay = self.pipeline.process_inbound(
            event_id="evt-e2e-1",
            event_type="subscription.activated",
            timestamp=now,
            nonce="nonce-e2e-1",
            signature_header=sig1,
            payload=payload,
            handler=_handler,
        )
        self.assertEqual(out_replay.action, PipelineAction.REJECTED_REPLAY)

        # 3. Redelivery with fresh nonce -> idempotent duplicate skipped
        sig2 = self.signer.sign(now, "nonce-e2e-2", payload)
        out_dup = self.pipeline.process_inbound(
            event_id="evt-e2e-1",
            event_type="subscription.activated",
            timestamp=now,
            nonce="nonce-e2e-2",
            signature_header=sig2,
            payload=payload,
            handler=_handler,
        )
        self.assertEqual(out_dup.action, PipelineAction.DUPLICATE_SKIPPED)
        self.assertEqual(executed, ["evt-e2e-1"])

        # 4. Same event_id with altered payload -> PAYLOAD_MISMATCH
        tampered_payload = {"sub_id": "sub_88", "plan": "enterprise"}
        sig3 = self.signer.sign(now, "nonce-e2e-3", tampered_payload)
        out_mismatch = self.pipeline.process_inbound(
            event_id="evt-e2e-1",
            event_type="subscription.activated",
            timestamp=now,
            nonce="nonce-e2e-3",
            signature_header=sig3,
            payload=tampered_payload,
            handler=_handler,
        )
        self.assertEqual(out_mismatch.action, PipelineAction.REJECTED_PAYLOAD_MISMATCH)

        # 5. Bad signature rejected
        out_sig = self.pipeline.process_inbound(
            event_id="evt-e2e-2",
            event_type="subscription.activated",
            timestamp=now,
            nonce="nonce-e2e-4",
            signature_header="v1=" + "f" * 64,
            payload=payload,
            handler=_handler,
        )
        self.assertEqual(out_sig.action, PipelineAction.REJECTED_SIGNATURE)

        # 6. Stale timestamp rejected
        stale_ts = now - 600
        sig_stale = self.signer.sign(stale_ts, "nonce-e2e-5", payload)
        out_ts = self.pipeline.process_inbound(
            event_id="evt-e2e-3",
            event_type="subscription.activated",
            timestamp=stale_ts,
            nonce="nonce-e2e-5",
            signature_header=sig_stale,
            payload=payload,
            handler=_handler,
        )
        self.assertEqual(out_ts.action, PipelineAction.REJECTED_TIMESTAMP)

    def test_pipeline_transient_outage_dlq_and_batch_replay_recovery(self) -> None:
        now = int(self.clock())
        downstream_healthy = False
        processed_ids: list[str] = []

        def _flaky_handler(rec) -> None:
            if rec.event_type == "poison.event":
                raise PermanentWebhookError("unsupported schema v99")
            if not downstream_healthy:
                raise ConnectionError("downstream billing API unavailable")
            processed_ids.append(rec.event_id)

        # Ingest 2 transient-fail events and 1 poison pill
        for idx, (eid, etype) in enumerate(
            [
                ("evt-rec-1", "charge.succeeded"),
                ("evt-rec-2", "charge.succeeded"),
                ("evt-poison-1", "poison.event"),
            ],
            start=1,
        ):
            body = {"idx": idx}
            sig = self.signer.sign(now, f"nonce-rec-{idx}", body)
            out = self.pipeline.process_inbound(
                event_id=eid,
                event_type=etype,
                timestamp=now,
                nonce=f"nonce-rec-{idx}",
                signature_header=sig,
                payload=body,
                handler=_flaky_handler,
            )
            if etype == "poison.event":
                self.assertEqual(out.action, PipelineAction.DEAD_LETTERED)
            else:
                self.assertEqual(out.action, PipelineAction.RETRY_SCHEDULED)

        # Exhaust remaining 2 retry attempts during outage
        for _ in range(2):
            self.clock.advance(120.0)
            self.pipeline.process_due_retries(_flaky_handler)

        self.assertEqual(self.store.status_counts(), {"DEAD_LETTER": 3})

        # Outage resolved: requeue only billing API failures, leave poison pill quarantined
        downstream_healthy = True
        requeued = self.store.requeue_dead_letters(reason_contains="billing API unavailable")
        self.assertEqual(set(requeued), {"evt-rec-1", "evt-rec-2"})

        outcomes = self.pipeline.process_due_retries(_flaky_handler)
        self.assertEqual(len(outcomes), 2)
        self.assertTrue(all(o.action == PipelineAction.PROCESSED for o in outcomes))
        self.assertEqual(set(processed_ids), {"evt-rec-1", "evt-rec-2"})
        self.assertEqual(self.store.status_counts(), {"COMPLETED": 2, "DEAD_LETTER": 1})

        # Verify complete multi-attempt audit history (3 failed + 1 succeeded = 4 rows)
        attempts = self.store.get_delivery_attempts("evt-rec-1")
        self.assertEqual(len(attempts), 4)
        self.assertEqual(attempts[-1].outcome, "SUCCEEDED")


if __name__ == "__main__":
    unittest.main()
