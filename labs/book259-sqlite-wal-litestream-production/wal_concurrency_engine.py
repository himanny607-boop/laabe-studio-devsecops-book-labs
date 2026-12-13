#!/usr/bin/env python3
"""
Book259 — 2027 SQLite WAL, Litestream & Single-Node Production Mastery
Module 2: Real SQLite WAL Concurrency Engine, Single-Writer Pool, EXPLAIN Plan Gate & Checkpoint Governor
Zero third-party dependencies (Python 3.11+ stdlib sqlite3 only).
"""
from __future__ import annotations

import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator


@dataclass(frozen=True)
class PragmaProfile:
    journal_mode: str = "WAL"
    synchronous: str = "NORMAL"
    busy_timeout_ms: int = 5000
    foreign_keys: bool = True
    cache_size_kb: int = 64000
    temp_store: str = "MEMORY"
    mmap_size_bytes: int = 268435456  # 256 MiB
    wal_autocheckpoint: int = 1000


def apply_production_pragmas(conn: sqlite3.Connection, profile: PragmaProfile | None = None) -> dict[str, Any]:
    """Apply and read back production SQLite PRAGMAs on an open connection."""
    p = profile or PragmaProfile()
    if p.synchronous.upper() in ("OFF", "0"):
        raise ValueError("Refusing to set synchronous=OFF in production profile")
    if p.busy_timeout_ms < 1000:
        raise ValueError("busy_timeout_ms must be >= 1000ms")
    if p.mmap_size_bytes > 8 * 1024 * 1024 * 1024:
        raise ValueError("mmap_size_bytes exceeds 8 GiB safety cap")

    cur = conn.cursor()
    cur.execute(f"PRAGMA journal_mode = {p.journal_mode}")
    actual_jm = cur.fetchone()[0]
    cur.execute(f"PRAGMA synchronous = {p.synchronous}")
    cur.execute(f"PRAGMA busy_timeout = {int(p.busy_timeout_ms)}")
    cur.execute(f"PRAGMA foreign_keys = {'ON' if p.foreign_keys else 'OFF'}")
    cur.execute(f"PRAGMA cache_size = -{abs(int(p.cache_size_kb))}")
    cur.execute(f"PRAGMA temp_store = {p.temp_store}")
    cur.execute(f"PRAGMA mmap_size = {int(p.mmap_size_bytes)}")
    cur.execute(f"PRAGMA wal_autocheckpoint = {int(p.wal_autocheckpoint)}")

    return {
        "journal_mode": str(actual_jm).lower(),
        "synchronous": cur.execute("PRAGMA synchronous").fetchone()[0],
        "busy_timeout": cur.execute("PRAGMA busy_timeout").fetchone()[0],
        "foreign_keys": cur.execute("PRAGMA foreign_keys").fetchone()[0],
        "cache_size": cur.execute("PRAGMA cache_size").fetchone()[0],
        "wal_autocheckpoint": cur.execute("PRAGMA wal_autocheckpoint").fetchone()[0],
    }


@dataclass
class QueryPlanReport:
    sql: str
    details: list[str]
    has_full_table_scan: bool
    uses_covering_index: bool
    uses_index: bool
    verdict: str


def inspect_query_plan(conn: sqlite3.Connection, sql: str, params: tuple[Any, ...] = ()) -> QueryPlanReport:
    """Run EXPLAIN QUERY PLAN and classify scan/index behavior."""
    rows = conn.execute(f"EXPLAIN QUERY PLAN {sql}", params).fetchall()
    details = [str(r[-1]) for r in rows]
    full_scan = any(
        d.upper().startswith("SCAN ") and "USING COVERING INDEX" not in d.upper() and "USING INDEX" not in d.upper() and "CONSTANT ROW" not in d.upper()
        for d in details
    )
    covering = any("USING COVERING INDEX" in d.upper() for d in details)
    indexed = covering or any(
        "USING INDEX" in d.upper() or "USING INTEGER PRIMARY KEY" in d.upper() or "USING PRIMARY KEY" in d.upper()
        for d in details
    )
    if full_scan:
        verdict = "WARN_FULL_TABLE_SCAN"
    elif covering:
        verdict = "OPTIMAL_COVERING_INDEX"
    elif indexed:
        verdict = "PASS_INDEXED_SEARCH"
    else:
        verdict = "PASS_NON_SCAN"
    return QueryPlanReport(
        sql=sql,
        details=details,
        has_full_table_scan=full_scan,
        uses_covering_index=covering,
        uses_index=indexed,
        verdict=verdict,
    )


@dataclass
class PoolMetrics:
    writes_committed: int = 0
    writes_rolled_back: int = 0
    reads_executed: int = 0
    retries_performed: int = 0
    slow_queries: int = 0
    max_write_ms: float = 0.0


class SingleWriterPool:
    """
    Production single-node SQLite pool:
      - Exactly 1 serialized writer connection using BEGIN IMMEDIATE
      - N concurrent read-only connections (query_only=ON)
    """

    def __init__(
        self,
        db_path: str | Path,
        *,
        reader_count: int = 4,
        profile: PragmaProfile | None = None,
        slow_query_ms: float = 50.0,
    ) -> None:
        if reader_count < 1:
            raise ValueError("reader_count must be >= 1")
        self.db_path = Path(db_path)
        self.profile = profile or PragmaProfile()
        self.slow_query_ms = slow_query_ms
        self._write_lock = threading.Lock()
        self._reader_sem = threading.Semaphore(reader_count)
        self._reader_lock = threading.Lock()
        self.metrics = PoolMetrics()

        # Writer connection (autocommit / manual BEGIN IMMEDIATE)
        self._writer = sqlite3.connect(
            str(self.db_path),
            isolation_level=None,
            check_same_thread=False,
            timeout=self.profile.busy_timeout_ms / 1000.0,
        )
        self._writer.row_factory = sqlite3.Row
        self.writer_pragmas = apply_production_pragmas(self._writer, self.profile)

        # Read-only reader pool
        self._readers: list[sqlite3.Connection] = []
        for _ in range(reader_count):
            rc = sqlite3.connect(
                str(self.db_path),
                isolation_level=None,
                check_same_thread=False,
                timeout=self.profile.busy_timeout_ms / 1000.0,
            )
            rc.row_factory = sqlite3.Row
            rc.execute(f"PRAGMA busy_timeout = {int(self.profile.busy_timeout_ms)}")
            rc.execute("PRAGMA query_only = ON")
            rc.execute(f"PRAGMA cache_size = -{abs(int(self.profile.cache_size_kb))}")
            self._readers.append(rc)

    @contextmanager
    def write_transaction(self, max_retries: int = 3) -> Iterator[sqlite3.Connection]:
        """Acquire serialized writer lock and run an explicit BEGIN IMMEDIATE transaction."""
        with self._write_lock:
            attempt = 0
            while True:
                t0 = time.perf_counter()
                try:
                    self._writer.execute("BEGIN IMMEDIATE")
                    break
                except sqlite3.OperationalError as exc:
                    if "locked" in str(exc).lower() and attempt < max_retries:
                        attempt += 1
                        self.metrics.retries_performed += 1
                        time.sleep(0.01 * attempt)
                        continue
                    raise
            try:
                yield self._writer
                self._writer.execute("COMMIT")
                self.metrics.writes_committed += 1
            except Exception:
                try:
                    self._writer.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                self.metrics.writes_rolled_back += 1
                raise
            finally:
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                if elapsed_ms > self.metrics.max_write_ms:
                    self.metrics.max_write_ms = elapsed_ms
                if elapsed_ms > self.slow_query_ms:
                    self.metrics.slow_queries += 1

    def read_query(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        """Execute a concurrent read-only query on a pooled reader connection."""
        self._reader_sem.acquire()
        conn: sqlite3.Connection | None = None
        t0 = time.perf_counter()
        try:
            with self._reader_lock:
                conn = self._readers.pop()
            rows = conn.execute(sql, params).fetchall()
            self.metrics.reads_executed += 1
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if elapsed_ms > self.slow_query_ms:
                self.metrics.slow_queries += 1
            return [dict(r) for r in rows]
        finally:
            if conn is not None:
                with self._reader_lock:
                    self._readers.append(conn)
            self._reader_sem.release()

    def quick_check(self) -> tuple[bool, list[str]]:
        with self._write_lock:
            rows = [r[0] for r in self._writer.execute("PRAGMA quick_check").fetchall()]
            return (rows == ["ok"], rows)

    def optimize(self) -> None:
        with self._write_lock:
            self._writer.execute("PRAGMA optimize")

    def close(self) -> None:
        self.optimize()
        with self._write_lock:
            self._writer.close()
        with self._reader_lock:
            for r in self._readers:
                r.close()
            self._readers.clear()


@dataclass
class CheckpointDecision:
    state: str  # NORMAL | PASSIVE_RECOMMENDED | TRUNCATE_REQUIRED | CIRCUIT_OPEN
    wal_bytes: int
    wal_mb: float
    disk_free_pct: float
    reason: str
    executed_result: dict[str, int] | None = None


class CheckpointGovernor:
    """Monitors WAL growth & free disk headroom and issues deterministic checkpoint decisions."""

    def __init__(
        self,
        *,
        passive_mb: float = 64.0,
        truncate_mb: float = 256.0,
        circuit_mb: float = 512.0,
        min_free_disk_pct: float = 15.0,
    ) -> None:
        self.passive_mb = passive_mb
        self.truncate_mb = truncate_mb
        self.circuit_mb = circuit_mb
        self.min_free_disk_pct = min_free_disk_pct

    def evaluate(self, wal_bytes: int, disk_free_pct: float) -> CheckpointDecision:
        wal_mb = round(wal_bytes / (1024 * 1024), 4)
        if disk_free_pct < self.min_free_disk_pct:
            return CheckpointDecision(
                state="CIRCUIT_OPEN",
                wal_bytes=wal_bytes,
                wal_mb=wal_mb,
                disk_free_pct=disk_free_pct,
                reason=f"Free disk {disk_free_pct:.1f}% below safety floor {self.min_free_disk_pct:.1f}%",
            )
        if wal_mb >= self.circuit_mb:
            return CheckpointDecision(
                state="CIRCUIT_OPEN",
                wal_bytes=wal_bytes,
                wal_mb=wal_mb,
                disk_free_pct=disk_free_pct,
                reason=f"WAL size {wal_mb:.2f}MB exceeded circuit breaker {self.circuit_mb:.1f}MB (check stalled readers)",
            )
        if wal_mb >= self.truncate_mb:
            return CheckpointDecision(
                state="TRUNCATE_REQUIRED",
                wal_bytes=wal_bytes,
                wal_mb=wal_mb,
                disk_free_pct=disk_free_pct,
                reason=f"WAL size {wal_mb:.2f}MB >= {self.truncate_mb:.1f}MB truncate threshold",
            )
        if wal_mb >= self.passive_mb:
            return CheckpointDecision(
                state="PASSIVE_RECOMMENDED",
                wal_bytes=wal_bytes,
                wal_mb=wal_mb,
                disk_free_pct=disk_free_pct,
                reason=f"WAL size {wal_mb:.2f}MB >= {self.passive_mb:.1f}MB passive checkpoint mark",
            )
        return CheckpointDecision(
            state="NORMAL",
            wal_bytes=wal_bytes,
            wal_mb=wal_mb,
            disk_free_pct=disk_free_pct,
            reason="WAL size and disk headroom within healthy bounds",
        )

    def inspect_and_checkpoint(self, conn: sqlite3.Connection, db_path: str | Path, mode: str = "PASSIVE") -> dict[str, int]:
        valid = {"PASSIVE", "FULL", "RESTART", "TRUNCATE"}
        m = mode.upper()
        if m not in valid:
            raise ValueError(f"Unsupported checkpoint mode: {mode}")
        wal_file = Path(f"{db_path}-wal")
        pre_bytes = wal_file.stat().st_size if wal_file.exists() else 0
        busy, log_frames, checkpointed = conn.execute(f"PRAGMA wal_checkpoint({m})").fetchone()
        post_bytes = wal_file.stat().st_size if wal_file.exists() else 0
        return {
            "busy": int(busy),
            "log_frames": int(log_frames),
            "checkpointed_frames": int(checkpointed),
            "pre_wal_bytes": pre_bytes,
            "post_wal_bytes": post_bytes,
        }


def run_benchmark_ops(db_path: str | Path, write_rows: int = 100, read_ops: int = 200) -> dict[str, Any]:
    """Self-contained local single-node WAL write/read latency benchmark."""
    pool = SingleWriterPool(db_path, reader_count=4)
    try:
        with pool.write_transaction() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                ) STRICT
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_tenant_created ON events(tenant_id, created_at)")

        t_w0 = time.perf_counter()
        with pool.write_transaction() as conn:
            conn.executemany(
                "INSERT INTO events (tenant_id, payload, created_at) VALUES (?, ?, ?)",
                [(f"tenant-{i % 5}", f"evt-{i}", 1700000000 + i) for i in range(write_rows)],
            )
        write_ms = (time.perf_counter() - t_w0) * 1000.0

        t_r0 = time.perf_counter()
        for i in range(read_ops):
            pool.read_query(
                "SELECT id, created_at FROM events WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 5",
                (f"tenant-{i % 5}",),
            )
        read_ms = (time.perf_counter() - t_r0) * 1000.0
        plan = inspect_query_plan(
            pool._writer,
            "SELECT id, created_at FROM events WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 5",
            ("tenant-0",),
        )
        ok, qc = pool.quick_check()
        return {
            "write_rows": write_rows,
            "write_ms": round(write_ms, 3),
            "read_ops": read_ops,
            "read_ms": round(read_ms, 3),
            "avg_read_ms": round(read_ms / max(1, read_ops), 4),
            "query_plan_verdict": plan.verdict,
            "quick_check_ok": ok,
            "quick_check": qc,
        }
    finally:
        pool.close()
