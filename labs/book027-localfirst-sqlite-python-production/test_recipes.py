#!/usr/bin/env python3
"""
Local-First SQLite & Python Production Engineering Handbook
Companion Verification Suite (20 Production-Grade Unit Tests)

Zero third-party dependencies — runs exclusively on the Python standard library.
Execute with:
    PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v code_samples/test_recipes.py
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import random
import re
import sqlite3
import stat
import tempfile
import threading
import time
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence


# ---------------------------------------------------------------------------
# Core Production Primitives (Chapters 1 - 10)
# ---------------------------------------------------------------------------

def open_production_db(
    db_path: str | os.PathLike[str],
    *,
    busy_timeout_ms: int = 5000,
    cache_size_kib: int = 16384,
    page_size: int = 4096,
    wal_autocheckpoint: int = 1000,
    read_only: bool = False,
) -> sqlite3.Connection:
    """Recipe 01-03: Deterministic local-first connection factory."""
    path_str = os.fspath(db_path)
    if read_only:
        uri = f"file:{path_str}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=busy_timeout_ms / 1000.0, isolation_level=None)
    else:
        conn = sqlite3.connect(path_str, timeout=busy_timeout_ms / 1000.0, isolation_level=None)

    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute(f"PRAGMA cache_size = -{int(cache_size_kib)}")
    conn.execute("PRAGMA temp_store = MEMORY")

    if not read_only:
        # Page size only takes effect before the first table is created.
        current_pages = conn.execute("PRAGMA page_count").fetchone()[0]
        if current_pages == 0:
            conn.execute(f"PRAGMA page_size = {int(page_size)}")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute(f"PRAGMA wal_autocheckpoint = {int(wal_autocheckpoint)}")
    return conn


@contextlib.contextmanager
def write_transaction(
    conn: sqlite3.Connection,
    *,
    max_retries: int = 8,
    base_delay_s: float = 0.005,
):
    """Recipe 04-05: BEGIN IMMEDIATE write transaction with jittered backoff."""
    attempt = 0
    while True:
        try:
            conn.execute("BEGIN IMMEDIATE")
            break
        except sqlite3.OperationalError as exc:
            msg = str(exc).lower()
            if ("locked" in msg or "busy" in msg) and attempt < max_retries:
                attempt += 1
                sleep_s = base_delay_s * (2 ** min(attempt, 6)) + random.uniform(0.0, base_delay_s)
                time.sleep(sleep_s)
                continue
            raise
    try:
        yield conn
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def run_wal_checkpoint(conn: sqlite3.Connection, mode: str = "PASSIVE") -> tuple[int, int, int]:
    """Recipe 06: Controlled WAL checkpoint returning (busy, log_frames, checkpointed_frames)."""
    allowed = {"PASSIVE", "FULL", "RESTART", "TRUNCATE"}
    mode_upper = mode.upper()
    if mode_upper not in allowed:
        raise ValueError(f"Unsupported checkpoint mode: {mode}")
    row = conn.execute(f"PRAGMA wal_checkpoint({mode_upper})").fetchone()
    return int(row[0]), int(row[1]), int(row[2])


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    sql: str

    @property
    def checksum(self) -> str:
        normalized = "\n".join(line.strip() for line in self.sql.strip().splitlines() if line.strip())
        return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


class MigrationDriftError(RuntimeError):
    """Raised when an already-applied migration's checksum differs from history."""


def apply_migrations(conn: sqlite3.Connection, migrations: Sequence[Migration]) -> list[int]:
    """Recipe 07 & 09: Atomic user_version migrator with SHA-256 checksum guard."""
    ordered = sorted(migrations, key=lambda m: m.version)
    with write_transaction(conn):
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version     INTEGER PRIMARY KEY,
                name        TEXT NOT NULL,
                checksum    TEXT NOT NULL,
                applied_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
            ) STRICT
            """
        )

    applied_rows = {
        int(r["version"]): r["checksum"]
        for r in conn.execute("SELECT version, checksum FROM schema_migrations").fetchall()
    }
    current_version = int(conn.execute("PRAGMA user_version").fetchone()[0])

    # Verify checksum integrity for already-applied migrations first.
    for mig in ordered:
        if mig.version in applied_rows and applied_rows[mig.version] != mig.checksum:
            raise MigrationDriftError(
                f"Migration v{mig.version} ({mig.name}) checksum mismatch: "
                f"expected {applied_rows[mig.version][:12]}, got {mig.checksum[:12]}"
            )

    newly_applied: list[int] = []
    for mig in ordered:
        if mig.version <= current_version:
            continue
        with write_transaction(conn):
            for stmt in _split_sql_statements(mig.sql):
                conn.execute(stmt)
            conn.execute(
                "INSERT INTO schema_migrations (version, name, checksum) VALUES (?, ?, ?)",
                (mig.version, mig.name, mig.checksum),
            )
            conn.execute(f"PRAGMA user_version = {int(mig.version)}")
        current_version = mig.version
        newly_applied.append(mig.version)
    return newly_applied


def _split_sql_statements(sql_script: str) -> list[str]:
    """Split a migration script into complete SQL statements using sqlite3.complete_statement."""
    statements: list[str] = []
    buf: list[str] = []
    for line in sql_script.splitlines():
        buf.append(line)
        candidate = "\n".join(buf).strip()
        if candidate and sqlite3.complete_statement(candidate):
            statements.append(candidate)
            buf = []
    tail = "\n".join(buf).strip()
    if tail:
        statements.append(tail)
    return statements


def sanitize_fts5_query(raw_query: str, *, prefix: bool = True, max_terms: int = 12) -> str:
    """Recipe 12: Neutralize hostile FTS5 syntax while preserving safe prefix matching."""
    tokens = re.findall(r"[0-9A-Za-z_]+", raw_query)
    if not tokens:
        return ""
    cleaned: list[str] = []
    for tok in tokens[:max_terms]:
        escaped = tok.replace('"', '""')
        if prefix and len(escaped) >= 2:
            cleaned.append(f'"{escaped}"*')
        else:
            cleaned.append(f'"{escaped}"')
    return " AND ".join(cleaned)


def atomic_vacuum_snapshot(conn: sqlite3.Connection, target_path: Path) -> str:
    """Recipe 17: Create an atomic compacted cold snapshot via VACUUM INTO and return its SHA-256."""
    if target_path.exists():
        target_path.unlink()
    conn.execute("VACUUM INTO ?", (str(target_path),))
    h = hashlib.sha256()
    with target_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def rotate_snapshots(backup_dir: Path, prefix: str, keep: int) -> list[Path]:
    """Recipe 18: Retain the newest `keep` checksummed snapshot files and prune older ones."""
    files = sorted(backup_dir.glob(f"{prefix}*.sqlite"), key=lambda p: p.name)
    removed: list[Path] = []
    while len(files) > keep:
        victim = files.pop(0)
        victim.unlink(missing_ok=True)
        sha_sidecar = victim.with_suffix(".sqlite.sha256")
        sha_sidecar.unlink(missing_ok=True)
        removed.append(victim)
    return removed


def explain_query_plan(conn: sqlite3.Connection, sql: str, params: Sequence[Any] = ()) -> list[str]:
    """Recipe 22: Return EXPLAIN QUERY PLAN detail strings for automated index regression tests."""
    rows = conn.execute(f"EXPLAIN QUERY PLAN {sql}", params).fetchall()
    return [str(r["detail"]) for r in rows]


def install_readonly_authorizer(conn: sqlite3.Connection) -> None:
    """Recipe 26: Restrict a connection to read-only SELECT and safe function execution."""
    allowed_actions = {
        sqlite3.SQLITE_SELECT,
        sqlite3.SQLITE_READ,
        sqlite3.SQLITE_FUNCTION,
    }

    def authorizer(action_code: int, arg1: str | None, arg2: str | None, db_name: str | None, trigger: str | None) -> int:
        if action_code in allowed_actions:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    conn.set_authorizer(authorizer)


def harden_database_permissions(db_path: Path) -> None:
    """Recipe 27: Enforce owner-only 0600 permissions on DB, WAL, and SHM files."""
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        if p.exists():
            os.chmod(p, 0o600)


class SlowQueryProfiler:
    """Recipe 28: Lightweight trace hook and timed executor for slow-query observability."""

    def __init__(self, threshold_ms: float = 5.0) -> None:
        self.threshold_ms = threshold_ms
        self.traced_statements: list[str] = []
        self.slow_queries: list[dict[str, Any]] = []

    def attach(self, conn: sqlite3.Connection) -> None:
        conn.set_trace_callback(self._on_trace)

    def _on_trace(self, statement: str) -> None:
        self.traced_statements.append(statement)

    def execute_timed(
        self,
        conn: sqlite3.Connection,
        sql: str,
        params: Sequence[Any] = (),
    ) -> list[sqlite3.Row]:
        t0 = time.perf_counter()
        rows = conn.execute(sql, params).fetchall()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if elapsed_ms >= self.threshold_ms:
            normalized = re.sub(r"\s+", " ", sql).strip()
            self.slow_queries.append({"sql": normalized, "elapsed_ms": round(elapsed_ms, 3), "rows": len(rows)})
        return rows


def graceful_shutdown(conn: sqlite3.Connection) -> tuple[int, int, int]:
    """Recipe 30: Optimize query planner statistics, truncate WAL, and close cleanly."""
    conn.execute("PRAGMA optimize")
    ckpt = run_wal_checkpoint(conn, "TRUNCATE")
    conn.close()
    return ckpt


# ---------------------------------------------------------------------------
# Test Suite (20 Independent Production Tests)
# ---------------------------------------------------------------------------

class TestLocalFirstSQLiteHandbook(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db_path = self.root / "app.sqlite"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    # --- Chapter 1 ---

    def test_01_deterministic_connection_factory_and_pragmas(self) -> None:
        conn = open_production_db(self.db_path, busy_timeout_ms=4500, cache_size_kib=8192, page_size=4096)
        try:
            self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
            # synchronous=NORMAL corresponds to integer 1
            self.assertEqual(conn.execute("PRAGMA synchronous").fetchone()[0], 1)
            self.assertEqual(conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)
            self.assertEqual(conn.execute("PRAGMA busy_timeout").fetchone()[0], 4500)
            self.assertEqual(conn.execute("PRAGMA cache_size").fetchone()[0], -8192)
            self.assertEqual(conn.execute("PRAGMA temp_store").fetchone()[0], 2)
            self.assertEqual(conn.execute("PRAGMA page_size").fetchone()[0], 4096)
        finally:
            conn.close()

    def test_02_foreign_key_enforcement_and_cascade_guardrails(self) -> None:
        conn = open_production_db(self.db_path)
        try:
            with write_transaction(conn):
                conn.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL) STRICT")
                conn.execute(
                    """
                    CREATE TABLE tokens (
                        id INTEGER PRIMARY KEY,
                        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                        digest TEXT NOT NULL
                    ) STRICT
                    """
                )
            with self.assertRaises(sqlite3.IntegrityError):
                with write_transaction(conn):
                    conn.execute("INSERT INTO tokens (account_id, digest) VALUES (999, 'orphan')")

            with write_transaction(conn):
                conn.execute("INSERT INTO accounts (id, email) VALUES (1, 'ops@example.com')")
                conn.execute("INSERT INTO tokens (account_id, digest) VALUES (1, 'tok_a'), (1, 'tok_b')")
                conn.execute("DELETE FROM accounts WHERE id = 1")

            remaining = conn.execute("SELECT COUNT(*) FROM tokens").fetchone()[0]
            self.assertEqual(remaining, 0)
            self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])
        finally:
            conn.close()

    # --- Chapter 2 ---

    def test_03_concurrent_begin_immediate_writes_zero_lock_errors(self) -> None:
        setup_conn = open_production_db(self.db_path)
        with write_transaction(setup_conn):
            setup_conn.execute(
                "CREATE TABLE events (id INTEGER PRIMARY KEY, worker INTEGER NOT NULL, seq INTEGER NOT NULL) STRICT"
            )
        setup_conn.close()

        num_workers = 12
        writes_per_worker = 25
        errors: list[Exception] = []
        barrier = threading.Barrier(num_workers)

        def worker(worker_id: int) -> None:
            conn = open_production_db(self.db_path, busy_timeout_ms=5000)
            try:
                barrier.wait()
                for seq in range(writes_per_worker):
                    with write_transaction(conn, max_retries=10):
                        conn.execute("INSERT INTO events (worker, seq) VALUES (?, ?)", (worker_id, seq))
            except Exception as exc:
                errors.append(exc)
            finally:
                conn.close()

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(num_workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        verify = open_production_db(self.db_path)
        try:
            total = verify.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            self.assertEqual(total, num_workers * writes_per_worker)
        finally:
            verify.close()

    def test_04_wal_checkpoint_passive_vs_truncate(self) -> None:
        conn = open_production_db(self.db_path, wal_autocheckpoint=0)
        try:
            with write_transaction(conn):
                conn.execute("CREATE TABLE blobs (id INTEGER PRIMARY KEY, body TEXT NOT NULL) STRICT")
                conn.executemany(
                    "INSERT INTO blobs (body) VALUES (?)",
                    [("x" * 2048,) for _ in range(80)],
                )
            wal_file = Path(f"{self.db_path}-wal")
            self.assertTrue(wal_file.exists())
            wal_size_before = wal_file.stat().st_size
            self.assertGreater(wal_size_before, 0)

            busy_p, log_p, ckpt_p = run_wal_checkpoint(conn, "PASSIVE")
            self.assertEqual(busy_p, 0)
            self.assertEqual(log_p, ckpt_p)

            busy_t, log_t, ckpt_t = run_wal_checkpoint(conn, "TRUNCATE")
            self.assertEqual(busy_t, 0)
            self.assertEqual(log_t, 0)
            self.assertEqual(ckpt_t, 0)
            self.assertEqual(wal_file.stat().st_size, 0)
        finally:
            conn.close()

    # --- Chapter 3 ---

    def test_05_user_version_transactional_migrator_and_rollback(self) -> None:
        conn = open_production_db(self.db_path)
        try:
            m1 = Migration(1, "create_users", "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL) STRICT;")
            m2 = Migration(
                2,
                "broken_step",
                """
                CREATE TABLE audit_temp (id INTEGER PRIMARY KEY) STRICT;
                INSERT INTO non_existent_table (x) VALUES (1);
                """,
            )
            applied = apply_migrations(conn, [m1])
            self.assertEqual(applied, [1])
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 1)

            with self.assertRaises(sqlite3.OperationalError):
                apply_migrations(conn, [m1, m2])

            # Rollback must keep user_version at 1 and prevent partial DDL creation.
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 1)
            tbl = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='audit_temp'").fetchone()
            self.assertIsNone(tbl)
        finally:
            conn.close()

    def test_06_safe_table_rebuild_pattern_with_fk_preservation(self) -> None:
        conn = open_production_db(self.db_path)
        try:
            with write_transaction(conn):
                conn.execute("CREATE TABLE projects (id INTEGER PRIMARY KEY, slug TEXT NOT NULL) STRICT")
                conn.execute(
                    """
                    CREATE TABLE tasks (
                        id INTEGER PRIMARY KEY,
                        project_id INTEGER NOT NULL REFERENCES projects(id),
                        priority TEXT NOT NULL
                    ) STRICT
                    """
                )
                conn.execute("INSERT INTO projects (id, slug) VALUES (10, 'core')")
                conn.execute("INSERT INTO tasks (id, project_id, priority) VALUES (1, 10, 'high')")

            # 12-step safe rebuild: disable FK checks outside transaction, rebuild, verify, re-enable.
            conn.execute("PRAGMA foreign_keys = OFF")
            try:
                with write_transaction(conn):
                    conn.execute(
                        """
                        CREATE TABLE projects_new (
                            id INTEGER PRIMARY KEY,
                            slug TEXT NOT NULL UNIQUE CHECK(length(slug) >= 2),
                            archived INTEGER NOT NULL DEFAULT 0 CHECK(archived IN (0, 1))
                        ) STRICT
                        """
                    )
                    conn.execute("INSERT INTO projects_new (id, slug) SELECT id, slug FROM projects")
                    conn.execute("DROP TABLE projects")
                    conn.execute("ALTER TABLE projects_new RENAME TO projects")
                    fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
                    self.assertEqual(fk_violations, [])
            finally:
                conn.execute("PRAGMA foreign_keys = ON")

            # Verify new constraint is enforced while child rows remain intact.
            with self.assertRaises(sqlite3.IntegrityError):
                with write_transaction(conn):
                    conn.execute("INSERT INTO projects (slug) VALUES ('x')")
            task_row = conn.execute("SELECT project_id, priority FROM tasks WHERE id = 1").fetchone()
            self.assertEqual((task_row["project_id"], task_row["priority"]), (10, "high"))
        finally:
            conn.close()

    def test_07_idempotent_migration_checksum_guard(self) -> None:
        conn = open_production_db(self.db_path)
        try:
            v1 = Migration(1, "init_kv", "CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT NOT NULL) STRICT;")
            self.assertEqual(apply_migrations(conn, [v1]), [1])
            # Re-running the same migration is strictly idempotent.
            self.assertEqual(apply_migrations(conn, [v1]), [])
            # Tampering with already-applied migration raises MigrationDriftError.
            v1_tampered = Migration(1, "init_kv", "CREATE TABLE kv (k TEXT PRIMARY KEY, v BLOB NOT NULL) STRICT;")
            with self.assertRaises(MigrationDriftError):
                apply_migrations(conn, [v1_tampered])
        finally:
            conn.close()

    # --- Chapter 4 ---

    def test_08_fts5_external_content_triggers_bm25_and_snippets(self) -> None:
        conn = open_production_db(self.db_path)
        try:
            with write_transaction(conn):
                conn.execute(
                    """
                    CREATE TABLE docs (
                        id INTEGER PRIMARY KEY,
                        title TEXT NOT NULL,
                        body TEXT NOT NULL
                    ) STRICT
                    """
                )
                conn.execute(
                    """
                    CREATE VIRTUAL TABLE docs_fts USING fts5(
                        title,
                        body,
                        content='docs',
                        content_rowid='id',
                        tokenize='porter unicode61'
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TRIGGER docs_ai AFTER INSERT ON docs BEGIN
                        INSERT INTO docs_fts(rowid, title, body) VALUES (new.id, new.title, new.body);
                    END
                    """
                )
                conn.execute(
                    """
                    CREATE TRIGGER docs_ad AFTER DELETE ON docs BEGIN
                        INSERT INTO docs_fts(docs_fts, rowid, title, body) VALUES('delete', old.id, old.title, old.body);
                    END
                    """
                )
                conn.execute(
                    """
                    CREATE TRIGGER docs_au AFTER UPDATE ON docs BEGIN
                        INSERT INTO docs_fts(docs_fts, rowid, title, body) VALUES('delete', old.id, old.title, old.body);
                        INSERT INTO docs_fts(rowid, title, body) VALUES (new.id, new.title, new.body);
                    END
                    """
                )
                conn.execute(
                    "INSERT INTO docs (id, title, body) VALUES (1, 'Backup Notes', 'How WAL checkpointing works under heavy writes.')"
                )
                conn.execute(
                    "INSERT INTO docs (id, title, body) VALUES (2, 'WAL Checkpointing Guide', 'Production tuning for local-first databases.')"
                )

            # Weight title 10x higher than body (lower/more-negative bm25 score is better in SQLite FTS5).
            rows = conn.execute(
                """
                SELECT d.id, d.title,
                       bm25(docs_fts, 10.0, 1.0) AS score,
                       snippet(docs_fts, 1, '[', ']', '...', 8) AS excerpt
                FROM docs_fts
                JOIN docs d ON d.id = docs_fts.rowid
                WHERE docs_fts MATCH ?
                ORDER BY score ASC
                """,
                ("checkpoint*",),
            ).fetchall()
            self.assertEqual([r["id"] for r in rows], [2, 1])
            self.assertIn("[checkpointing]", rows[1]["excerpt"].lower())

            # Updating and deleting source rows must keep external-content FTS5 strictly in sync.
            with write_transaction(conn):
                conn.execute("DELETE FROM docs WHERE id = 2")
            after_del = conn.execute("SELECT rowid FROM docs_fts WHERE docs_fts MATCH 'checkpoint*'").fetchall()
            self.assertEqual([r[0] for r in after_del], [1])
        finally:
            conn.close()

    def test_09_fts5_query_sanitizer_prevents_syntax_errors(self) -> None:
        conn = open_production_db(self.db_path)
        try:
            with write_transaction(conn):
                conn.execute("CREATE VIRTUAL TABLE notes_fts USING fts5(content, tokenize='porter unicode61')")
                conn.execute("INSERT INTO notes_fts (content) VALUES ('SQLite WAL mode handles concurrent readers')")

            hostile_inputs = [
                'sqlite" OR (unclosed',
                'NEAR/0 --- "wal" NOT',
                'title:sqlite AND ^wal*',
                'concurrent-readers!!!',
            ]
            for raw in hostile_inputs:
                safe = sanitize_fts5_query(raw)
                self.assertTrue(safe)
                hits = conn.execute("SELECT content FROM notes_fts WHERE notes_fts MATCH ?", (safe,)).fetchall()
                self.assertGreaterEqual(len(hits), 0)

            match_hits = conn.execute(
                "SELECT content FROM notes_fts WHERE notes_fts MATCH ?",
                (sanitize_fts5_query("sqlite-wal concurrent!!!"),),
            ).fetchall()
            self.assertEqual(len(match_hits), 1)
            self.assertEqual(sanitize_fts5_query("!!! --- ???"), "")
        finally:
            conn.close()

    # --- Chapter 5 ---

    def test_10_json1_generated_columns_partial_index_and_plan(self) -> None:
        conn = open_production_db(self.db_path)
        try:
            with write_transaction(conn):
                conn.execute(
                    """
                    CREATE TABLE orders (
                        id INTEGER PRIMARY KEY,
                        payload TEXT NOT NULL CHECK(json_valid(payload)),
                        status TEXT GENERATED ALWAYS AS (json_extract(payload, '$.status')) STORED,
                        customer_id TEXT GENERATED ALWAYS AS (json_extract(payload, '$.customer_id')) VIRTUAL
                    ) STRICT
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX idx_orders_open_customer
                    ON orders(customer_id)
                    WHERE status = 'open'
                    """
                )
                for i in range(120):
                    st = "open" if i % 10 == 0 else "closed"
                    payload = json.dumps({"status": st, "customer_id": f"cust_{i:03d}", "cents": i * 100})
                    conn.execute("INSERT INTO orders (payload) VALUES (?)", (payload,))

            plan = explain_query_plan(
                conn,
                "SELECT id FROM orders WHERE status = 'open' AND customer_id = ?",
                ("cust_020",),
            )
            self.assertTrue(any("USING INDEX idx_orders_open_customer" in line for line in plan), msg=str(plan))
            rows = conn.execute(
                "SELECT id FROM orders WHERE status = 'open' AND customer_id = ?",
                ("cust_020",),
            ).fetchall()
            self.assertEqual(len(rows), 1)
        finally:
            conn.close()

    def test_11_json_patch_atomic_upsert_and_json_each_analytics(self) -> None:
        conn = open_production_db(self.db_path)
        try:
            with write_transaction(conn):
                conn.execute("CREATE TABLE profiles (user_id TEXT PRIMARY KEY, doc TEXT NOT NULL CHECK(json_valid(doc))) STRICT")
                conn.execute(
                    "INSERT INTO profiles (user_id, doc) VALUES (?, ?)",
                    ("u1", json.dumps({"theme": "dark", "beta": True, "tags": ["sqlite", "python"]})),
                )
                conn.execute(
                    "INSERT INTO profiles (user_id, doc) VALUES (?, ?)",
                    ("u2", json.dumps({"theme": "light", "tags": ["sqlite", "rust"]})),
                )
                # RFC 7396 json_patch updates theme, adds region, and removes beta (via null).
                patch = json.dumps({"theme": "solarized", "beta": None, "region": "us-west"})
                conn.execute("UPDATE profiles SET doc = json_patch(doc, ?) WHERE user_id = 'u1'", (patch,))

            doc = json.loads(conn.execute("SELECT doc FROM profiles WHERE user_id = 'u1'").fetchone()[0])
            self.assertEqual(doc["theme"], "solarized")
            self.assertEqual(doc["region"], "us-west")
            self.assertNotIn("beta", doc)

            tag_counts = dict(
                conn.execute(
                    """
                    SELECT j.value AS tag, COUNT(*) AS cnt
                    FROM profiles p, json_each(p.doc, '$.tags') j
                    GROUP BY j.value
                    """
                ).fetchall()
            )
            self.assertEqual(tag_counts, {"sqlite": 2, "python": 1, "rust": 1})
        finally:
            conn.close()

    def test_12_json_strict_check_constraint_validation(self) -> None:
        conn = open_production_db(self.db_path)
        try:
            with write_transaction(conn):
                conn.execute(
                    """
                    CREATE TABLE ledger_entries (
                        id INTEGER PRIMARY KEY,
                        meta TEXT NOT NULL CHECK(
                            json_valid(meta)
                            AND json_type(meta) = 'object'
                            AND json_type(meta, '$.currency') = 'text'
                            AND json_type(meta, '$.amount_cents') = 'integer'
                            AND json_extract(meta, '$.amount_cents') > 0
                        )
                    ) STRICT
                    """
                )
                conn.execute(
                    "INSERT INTO ledger_entries (meta) VALUES (?)",
                    (json.dumps({"currency": "USD", "amount_cents": 899}),),
                )

            invalid_docs = [
                "{broken json",
                json.dumps([1, 2, 3]),
                json.dumps({"currency": "USD", "amount_cents": "899"}),
                json.dumps({"currency": "USD", "amount_cents": -50}),
            ]
            for bad in invalid_docs:
                with self.assertRaises(sqlite3.IntegrityError):
                    with write_transaction(conn):
                        conn.execute("INSERT INTO ledger_entries (meta) VALUES (?)", (bad,))
        finally:
            conn.close()

    # --- Chapter 6 ---

    def test_13_online_backup_api_with_progress_hook_under_load(self) -> None:
        src = open_production_db(self.db_path)
        with write_transaction(src):
            src.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, payload TEXT NOT NULL) STRICT")
            src.executemany("INSERT INTO items (payload) VALUES (?)", [("p" * 1024,) for _ in range(150)])

        backup_path = self.root / "online_backup.sqlite"
        progress_log: list[tuple[int, int, int]] = []
        stop_writer = threading.Event()

        def background_writer() -> None:
            wconn = open_production_db(self.db_path)
            try:
                i = 0
                while not stop_writer.is_set() and i < 20:
                    with write_transaction(wconn):
                        wconn.execute("INSERT INTO items (payload) VALUES (?)", (f"live_{i}",))
                    i += 1
                    time.sleep(0.002)
            finally:
                wconn.close()

        writer = threading.Thread(target=background_writer)
        writer.start()
        dst = sqlite3.connect(str(backup_path))
        try:
            def on_progress(status: int, remaining: int, total: int) -> None:
                progress_log.append((status, remaining, total))

            src.backup(dst, pages=5, progress=on_progress, sleep=0.001)
        finally:
            stop_writer.set()
            writer.join()
            dst.close()
            src.close()

        self.assertGreater(len(progress_log), 0)
        self.assertEqual(progress_log[-1][1], 0)
        check = open_production_db(backup_path, read_only=True)
        try:
            self.assertEqual(check.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            count = check.execute("SELECT COUNT(*) FROM items").fetchone()[0]
            self.assertGreaterEqual(count, 150)
        finally:
            check.close()

    def test_14_vacuum_into_atomic_cold_snapshot_and_checksum_rotation(self) -> None:
        conn = open_production_db(self.db_path)
        try:
            with write_transaction(conn):
                conn.execute("CREATE TABLE docs (id INTEGER PRIMARY KEY, data TEXT NOT NULL) STRICT")
                conn.executemany("INSERT INTO docs (data) VALUES (?)", [("z" * 4096,) for _ in range(40)])
                conn.execute("DELETE FROM docs WHERE id > 10")

            snap_dir = self.root / "snapshots"
            snap_dir.mkdir()
            for idx in range(1, 5):
                target = snap_dir / f"snap_20261208_000{idx}.sqlite"
                digest = atomic_vacuum_snapshot(conn, target)
                target.with_suffix(".sqlite.sha256").write_text(f"{digest}  {target.name}\n", encoding="utf-8")
                self.assertEqual(len(digest), 64)
                # Cold snapshot must not leave -wal sidecars and must pass integrity_check.
                self.assertFalse(Path(f"{target}-wal").exists())

            removed = rotate_snapshots(snap_dir, prefix="snap_", keep=2)
            self.assertEqual(len(removed), 2)
            remaining = sorted(p.name for p in snap_dir.glob("snap_*.sqlite"))
            self.assertEqual(remaining, ["snap_20261208_0003.sqlite", "snap_20261208_0004.sqlite"])

            latest = open_production_db(snap_dir / remaining[-1], read_only=True)
            try:
                self.assertEqual(latest.execute("SELECT COUNT(*) FROM docs").fetchone()[0], 10)
                self.assertEqual(latest.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            finally:
                latest.close()
        finally:
            conn.close()

    # --- Chapter 7 ---

    def test_15_sqlite_job_queue_atomic_leasing_and_visibility_reclaim(self) -> None:
        setup = open_production_db(self.db_path)
        with write_transaction(setup):
            setup.execute(
                """
                CREATE TABLE jobs (
                    id INTEGER PRIMARY KEY,
                    payload TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'queued',
                    lease_owner TEXT,
                    lease_until REAL NOT NULL DEFAULT 0,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL DEFAULT 2
                ) STRICT
                """
            )
            setup.executemany("INSERT INTO jobs (payload) VALUES (?)", [(f"job_{i}",) for i in range(40)])
        setup.close()

        claimed: list[int] = []
        claim_lock = threading.Lock()
        barrier = threading.Barrier(8)

        def lease_worker(worker_name: str) -> None:
            conn = open_production_db(self.db_path)
            try:
                barrier.wait()
                while True:
                    now = time.time()
                    with write_transaction(conn):
                        row = conn.execute(
                            """
                            UPDATE jobs
                            SET status = 'leased',
                                lease_owner = ?,
                                lease_until = ?,
                                attempts = attempts + 1
                            WHERE id = (
                                SELECT id FROM jobs
                                WHERE status = 'queued'
                                ORDER BY id ASC
                                LIMIT 1
                            )
                            RETURNING id
                            """,
                            (worker_name, now + 30.0),
                        ).fetchone()
                    if row is None:
                        break
                    with claim_lock:
                        claimed.append(int(row["id"]))
            finally:
                conn.close()

        workers = [threading.Thread(target=lease_worker, args=(f"w{i}",)) for i in range(8)]
        for w in workers:
            w.start()
        for w in workers:
            w.join()

        # Exactly 40 unique jobs leased — zero double-claims.
        self.assertEqual(len(claimed), 40)
        self.assertEqual(len(set(claimed)), 40)

        # Simulate expired lease and verify visibility timeout reclaim + dead-letter routing.
        mgr = open_production_db(self.db_path)
        try:
            with write_transaction(mgr):
                mgr.execute("UPDATE jobs SET lease_until = 1.0 WHERE id IN (1, 2)")
                mgr.execute("UPDATE jobs SET attempts = 2 WHERE id = 2")
                # Dead-letter exhausted leases; re-queue recoverable leases.
                mgr.execute(
                    """
                    UPDATE jobs
                    SET status = CASE WHEN attempts >= max_attempts THEN 'dead_letter' ELSE 'queued' END,
                        lease_owner = NULL
                    WHERE status = 'leased' AND lease_until < ?
                    """,
                    (time.time(),),
                )
            st1 = mgr.execute("SELECT status FROM jobs WHERE id = 1").fetchone()[0]
            st2 = mgr.execute("SELECT status FROM jobs WHERE id = 2").fetchone()[0]
            self.assertEqual(st1, "queued")
            self.assertEqual(st2, "dead_letter")
        finally:
            mgr.close()

    def test_16_transactional_outbox_idempotent_relay(self) -> None:
        conn = open_production_db(self.db_path)
        try:
            with write_transaction(conn):
                conn.execute("CREATE TABLE invoices (id TEXT PRIMARY KEY, amount_cents INTEGER NOT NULL) STRICT")
                conn.execute(
                    """
                    CREATE TABLE outbox (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        idempotency_key TEXT NOT NULL UNIQUE,
                        topic TEXT NOT NULL,
                        payload TEXT NOT NULL,
                        published INTEGER NOT NULL DEFAULT 0
                    ) STRICT
                    """
                )

            def create_invoice(inv_id: str, amount_cents: int, idem_key: str) -> None:
                with write_transaction(conn):
                    conn.execute("INSERT OR IGNORE INTO invoices (id, amount_cents) VALUES (?, ?)", (inv_id, amount_cents))
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO outbox (idempotency_key, topic, payload)
                        VALUES (?, 'invoice.created', ?)
                        """,
                        (idem_key, json.dumps({"invoice_id": inv_id, "amount_cents": amount_cents})),
                    )

            create_invoice("inv_001", 899, "idem_inv_001")
            # Duplicate retry with same idempotency_key must not create a second outbox event.
            create_invoice("inv_001", 899, "idem_inv_001")

            pending = conn.execute("SELECT seq, topic, payload FROM outbox WHERE published = 0 ORDER BY seq ASC").fetchall()
            self.assertEqual(len(pending), 1)

            with write_transaction(conn):
                conn.execute("UPDATE outbox SET published = 1 WHERE seq = ?", (pending[0]["seq"],))
            remaining = conn.execute("SELECT COUNT(*) FROM outbox WHERE published = 0").fetchone()[0]
            self.assertEqual(remaining, 0)
        finally:
            conn.close()

    # --- Chapter 8 ---

    def test_17_recursive_cte_hierarchy_and_window_rollup(self) -> None:
        conn = open_production_db(self.db_path)
        try:
            with write_transaction(conn):
                conn.execute(
                    """
                    CREATE TABLE categories (
                        id INTEGER PRIMARY KEY,
                        parent_id INTEGER REFERENCES categories(id),
                        name TEXT NOT NULL
                    ) STRICT
                    """
                )
                conn.executemany(
                    "INSERT INTO categories (id, parent_id, name) VALUES (?, ?, ?)",
                    [(1, None, "Root"), (2, 1, "Databases"), (3, 2, "SQLite"), (4, 2, "Postgres")],
                )
                conn.execute("CREATE TABLE daily_sales (day TEXT NOT NULL, revenue INTEGER NOT NULL) STRICT")
                conn.executemany(
                    "INSERT INTO daily_sales (day, revenue) VALUES (?, ?)",
                    [("2026-12-01", 100), ("2026-12-02", 250), ("2026-12-03", 150)],
                )

            tree = conn.execute(
                """
                WITH RECURSIVE tree(id, name, depth, path) AS (
                    SELECT id, name, 0, name FROM categories WHERE parent_id IS NULL
                    UNION ALL
                    SELECT c.id, c.name, t.depth + 1, t.path || '/' || c.name
                    FROM categories c
                    JOIN tree t ON c.parent_id = t.id
                )
                SELECT id, depth, path FROM tree ORDER BY id
                """
            ).fetchall()
            self.assertEqual([(r["id"], r["depth"], r["path"]) for r in tree], [
                (1, 0, "Root"),
                (2, 1, "Root/Databases"),
                (3, 2, "Root/Databases/SQLite"),
                (4, 2, "Root/Databases/Postgres"),
            ])

            running = conn.execute(
                """
                SELECT day,
                       SUM(revenue) OVER (ORDER BY day ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS cum_rev
                FROM daily_sales
                ORDER BY day
                """
            ).fetchall()
            self.assertEqual([r["cum_rev"] for r in running], [100, 350, 500])
        finally:
            conn.close()

    def test_18_covering_index_explain_query_plan_auditor(self) -> None:
        conn = open_production_db(self.db_path)
        try:
            with write_transaction(conn):
                conn.execute(
                    """
                    CREATE TABLE metrics (
                        id INTEGER PRIMARY KEY,
                        tenant_id TEXT NOT NULL,
                        ts INTEGER NOT NULL,
                        latency_ms REAL NOT NULL
                    ) STRICT
                    """
                )
                conn.execute("CREATE INDEX idx_metrics_cover ON metrics(tenant_id, ts, latency_ms)")
                conn.executemany(
                    "INSERT INTO metrics (tenant_id, ts, latency_ms) VALUES (?, ?, ?)",
                    [(f"t{i % 5}", 1700000000 + i, float(i % 40)) for i in range(200)],
                )

            plan = explain_query_plan(
                conn,
                "SELECT ts, latency_ms FROM metrics WHERE tenant_id = ? AND ts >= ? ORDER BY ts",
                ("t1", 1700000050),
            )
            self.assertTrue(any("COVERING INDEX idx_metrics_cover" in line for line in plan), msg=str(plan))
            self.assertFalse(any(line.startswith("SCAN ") for line in plan), msg=str(plan))
        finally:
            conn.close()

    # --- Chapter 9 ---

    def test_19_integrity_check_authorizer_sandbox_and_file_permissions(self) -> None:
        conn = open_production_db(self.db_path)
        with write_transaction(conn):
            conn.execute("CREATE TABLE secrets (id INTEGER PRIMARY KEY, label TEXT NOT NULL) STRICT")
            conn.execute("INSERT INTO secrets (label) VALUES ('public_summary')")

        self.assertEqual(conn.execute("PRAGMA quick_check").fetchone()[0], "ok")
        self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        harden_database_permissions(self.db_path)
        mode = stat.S_IMODE(self.db_path.stat().st_mode)
        self.assertEqual(mode, 0o600)
        conn.close()

        # Sandboxed read-only analytics connection using set_authorizer.
        ro = open_production_db(self.db_path, read_only=True)
        try:
            install_readonly_authorizer(ro)
            rows = ro.execute("SELECT label FROM secrets").fetchall()
            self.assertEqual([r["label"] for r in rows], ["public_summary"])

            for forbidden in (
                "DROP TABLE secrets",
                "DELETE FROM secrets",
                "ATTACH DATABASE ':memory:' AS aux",
            ):
                with self.assertRaises(sqlite3.DatabaseError):
                    ro.execute(forbidden)
        finally:
            ro.close()

    # --- Chapter 10 ---

    def test_20_slow_query_trace_profiler_and_graceful_shutdown(self) -> None:
        conn = open_production_db(self.db_path)
        profiler = SlowQueryProfiler(threshold_ms=0.0)
        profiler.attach(conn)
        with write_transaction(conn):
            conn.execute("CREATE TABLE readings (id INTEGER PRIMARY KEY, val REAL NOT NULL) STRICT")
            conn.executemany("INSERT INTO readings (val) VALUES (?)", [(float(i),) for i in range(100)])

        rows = profiler.execute_timed(conn, "SELECT COUNT(*) AS c, AVG(val) AS avg_v FROM readings")
        self.assertEqual(rows[0]["c"], 100)
        self.assertGreater(len(profiler.traced_statements), 0)
        self.assertEqual(len(profiler.slow_queries), 1)
        self.assertIn("SELECT COUNT(*) AS c", profiler.slow_queries[0]["sql"])

        busy, log_frames, ckpt_frames = graceful_shutdown(conn)
        self.assertEqual((busy, log_frames, ckpt_frames), (0, 0, 0))
        # Confirm connection is closed cleanly.
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")


if __name__ == "__main__":
    unittest.main(verbosity=2)
