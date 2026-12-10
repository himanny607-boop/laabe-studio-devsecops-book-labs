#!/usr/bin/env python3
"""
zeroops_wal_engine.py — Zero-Ops SQLite WAL Concurrency, Migration & Verified Online Backup Engine.
Pure Python 3.11+ standard library. Companion production codebase for:
"SQLite Query Planning & Zero-Ops Indexing Handbook" (Laabe Studio).
"""
from __future__ import annotations

import contextlib
import dataclasses
import datetime
import hashlib
import random
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple


@dataclasses.dataclass(frozen=True)
class PragmaProfile:
    """Deterministic production pragma contract for edge & single-node SQLite deployments."""
    journal_mode: str = "WAL"
    synchronous: str = "NORMAL"
    foreign_keys: bool = True
    busy_timeout_ms: int = 5000
    cache_size_kib: int = 64000  # stored as negative KiB pragma (-64000)
    temp_store: str = "MEMORY"
    wal_autocheckpoint_pages: int = 1000
    mmap_size_bytes: int = 0  # safe default; opt-in on 64-bit Linux/macOS


@dataclasses.dataclass(frozen=True)
class CheckpointResult:
    """Result tuple returned by PRAGMA wal_checkpoint(MODE)."""
    mode: str
    busy: int
    log_frames: int
    checkpointed_frames: int

    @property
    def fully_checkpointed(self) -> bool:
        return self.busy == 0 and self.checkpointed_frames == self.log_frames


@dataclasses.dataclass(frozen=True)
class SchemaMigration:
    """Versioned, checksum-protected SQLite DDL migration."""
    version: int
    name: str
    sql: str

    @property
    def checksum(self) -> str:
        return hashlib.sha256(self.sql.strip().encode("utf-8")).hexdigest()


@dataclasses.dataclass(frozen=True)
class BackupReceipt:
    """Cryptographically verified online SQLite backup receipt."""
    source_path: str
    backup_path: str
    size_bytes: int
    sha256: str
    integrity_ok: bool
    quick_check_ok: bool
    duration_ms: float
    created_utc: str


@dataclasses.dataclass(frozen=True)
class HealthSnapshot:
    """Zero-ops observability snapshot for a live SQLite database."""
    journal_mode: str
    page_size: int
    page_count: int
    freelist_count: int
    freelist_ratio: float
    db_size_bytes: int
    wal_size_bytes: int
    user_version: int
    foreign_keys_enabled: bool


def configure_connection(
    conn: sqlite3.Connection,
    profile: Optional[PragmaProfile] = None,
    *,
    read_only: bool = False,
) -> Dict[str, Any]:
    """
    Apply a production PragmaProfile to an open SQLite connection and read back
    verified effective settings.
    """
    prof = profile or PragmaProfile()
    conn.execute(f"PRAGMA busy_timeout = {int(prof.busy_timeout_ms)}")
    conn.execute(f"PRAGMA foreign_keys = {'ON' if prof.foreign_keys else 'OFF'}")
    conn.execute(f"PRAGMA cache_size = -{abs(int(prof.cache_size_kib))}")
    conn.execute(f"PRAGMA temp_store = {prof.temp_store}")
    if prof.mmap_size_bytes >= 0:
        conn.execute(f"PRAGMA mmap_size = {int(prof.mmap_size_bytes)}")

    if not read_only:
        conn.execute(f"PRAGMA journal_mode = {prof.journal_mode}")
        conn.execute(f"PRAGMA synchronous = {prof.synchronous}")
        conn.execute(f"PRAGMA wal_autocheckpoint = {int(prof.wal_autocheckpoint_pages)}")

    effective = {
        "journal_mode": str(conn.execute("PRAGMA journal_mode").fetchone()[0]).upper(),
        "synchronous": int(conn.execute("PRAGMA synchronous").fetchone()[0]),
        "foreign_keys": bool(conn.execute("PRAGMA foreign_keys").fetchone()[0]),
        "busy_timeout": int(conn.execute("PRAGMA busy_timeout").fetchone()[0]),
        "cache_size": int(conn.execute("PRAGMA cache_size").fetchone()[0]),
    }
    return effective


class ZeroOpsSQLiteEngine:
    """
    Production zero-ops SQLite connection manager enforcing:
    - WAL mode with concurrent non-blocking readers
    - BEGIN IMMEDIATE write transactions with jittered SQLITE_BUSY backoff
    - Explicit checkpointing & PRAGMA optimize maintenance
    """

    def __init__(
        self,
        db_path: Path | str,
        profile: Optional[PragmaProfile] = None,
        max_write_retries: int = 5,
        base_backoff_sec: float = 0.015,
    ) -> None:
        self.db_path = Path(db_path)
        self.profile = profile or PragmaProfile()
        self.max_write_retries = max_write_retries
        self.base_backoff_sec = base_backoff_sec
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        # Initialize file & WAL mode deterministically
        conn = self._open_raw(read_only=False)
        try:
            configure_connection(conn, self.profile, read_only=False)
        finally:
            conn.close()

    def _open_raw(self, *, read_only: bool) -> sqlite3.Connection:
        if read_only:
            uri = f"file:{self.db_path}?mode=ro"
            conn = sqlite3.connect(uri, uri=True, isolation_level=None, check_same_thread=False)
        else:
            conn = sqlite3.connect(str(self.db_path), isolation_level=None, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    @contextlib.contextmanager
    def read_connection(self) -> Iterator[sqlite3.Connection]:
        """Yield a read-only snapshot connection safe to run concurrently alongside writers."""
        conn = self._open_raw(read_only=True)
        try:
            configure_connection(conn, self.profile, read_only=True)
            conn.execute("PRAGMA query_only = ON")
            yield conn
        finally:
            conn.close()

    @contextlib.contextmanager
    def write_transaction(self) -> Iterator[sqlite3.Connection]:
        """
        Acquire a BEGIN IMMEDIATE write transaction with bounded jittered retry on lock contention.
        Prevents SQLITE_BUSY deadlocks caused by deferred read-to-write lock upgrades.
        """
        conn = self._open_raw(read_only=False)
        try:
            configure_connection(conn, self.profile, read_only=False)
            attempt = 0
            while True:
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    break
                except sqlite3.OperationalError as exc:
                    msg = str(exc).lower()
                    if ("locked" in msg or "busy" in msg) and attempt < self.max_write_retries:
                        attempt += 1
                        delay = self.base_backoff_sec * (2 ** (attempt - 1)) * (0.75 + 0.5 * random.random())
                        time.sleep(delay)
                        continue
                    raise

            try:
                yield conn
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()

    def checkpoint(self, mode: str = "PASSIVE") -> CheckpointResult:
        """Execute PRAGMA wal_checkpoint(MODE) and return structured frame counts."""
        valid = {"PASSIVE", "FULL", "RESTART", "TRUNCATE"}
        m = mode.upper()
        if m not in valid:
            raise ValueError(f"Unsupported checkpoint mode '{mode}'; choose from {sorted(valid)}")
        conn = self._open_raw(read_only=False)
        try:
            configure_connection(conn, self.profile, read_only=False)
            row = conn.execute(f"PRAGMA wal_checkpoint({m})").fetchone()
            return CheckpointResult(
                mode=m,
                busy=int(row[0]),
                log_frames=int(row[1]),
                checkpointed_frames=int(row[2]),
            )
        finally:
            conn.close()

    def optimize(self) -> None:
        """Run SQLite query-planner statistics refresh (PRAGMA optimize)."""
        conn = self._open_raw(read_only=False)
        try:
            configure_connection(conn, self.profile, read_only=False)
            conn.execute("PRAGMA optimize")
        finally:
            conn.close()

    def health_snapshot(self) -> HealthSnapshot:
        """Collect zero-ops health telemetry (page counts, freelist ratio, WAL size)."""
        conn = self._open_raw(read_only=False)
        try:
            jmode = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).upper()
            page_size = int(conn.execute("PRAGMA page_size").fetchone()[0])
            page_count = int(conn.execute("PRAGMA page_count").fetchone()[0])
            freelist = int(conn.execute("PRAGMA freelist_count").fetchone()[0])
            u_ver = int(conn.execute("PRAGMA user_version").fetchone()[0])
            fk_on = bool(conn.execute("PRAGMA foreign_keys").fetchone()[0])
        finally:
            conn.close()

        wal_file = Path(f"{self.db_path}-wal")
        wal_size = wal_file.stat().st_size if wal_file.exists() else 0
        db_size = self.db_path.stat().st_size if self.db_path.exists() else 0
        ratio = round((freelist / page_count), 6) if page_count > 0 else 0.0

        return HealthSnapshot(
            journal_mode=jmode,
            page_size=page_size,
            page_count=page_count,
            freelist_count=freelist,
            freelist_ratio=ratio,
            db_size_bytes=db_size,
            wal_size_bytes=wal_size,
            user_version=u_ver,
            foreign_keys_enabled=fk_on,
        )


class MigrationDriftError(RuntimeError):
    """Raised when an already-applied migration's SQL checksum no longer matches."""


class MigrationRunner:
    """Transactional, checksum-verified SQLite schema migration runner."""

    BOOTSTRAP_SQL = """
    CREATE TABLE IF NOT EXISTS _schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        checksum TEXT NOT NULL,
        applied_utc TEXT NOT NULL
    ) STRICT;
    """

    def __init__(self, engine: ZeroOpsSQLiteEngine) -> None:
        self.engine = engine

    def apply_all(self, migrations: Sequence[SchemaMigration]) -> List[int]:
        """Apply pending migrations in strict ascending version order; return newly applied versions."""
        ordered = sorted(migrations, key=lambda m: m.version)
        versions_seen = set()
        for m in ordered:
            if m.version in versions_seen:
                raise ValueError(f"Duplicate migration version: {m.version}")
            versions_seen.add(m.version)

        applied_now: List[int] = []
        with self.engine.write_transaction() as conn:
            conn.execute(self.BOOTSTRAP_SQL)
            existing = {
                int(r["version"]): str(r["checksum"])
                for r in conn.execute("SELECT version, checksum FROM _schema_migrations").fetchall()
            }

        for mig in ordered:
            if mig.version in existing:
                if existing[mig.version] != mig.checksum:
                    raise MigrationDriftError(
                        f"Migration v{mig.version} ({mig.name}) checksum mismatch: "
                        f"expected {existing[mig.version]}, got {mig.checksum}"
                    )
                continue

            with self.engine.write_transaction() as conn:
                # Execute individual statements inside the active BEGIN IMMEDIATE transaction
                for stmt in _split_sql_statements(mig.sql):
                    conn.execute(stmt)
                now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                conn.execute(
                    "INSERT INTO _schema_migrations (version, name, checksum, applied_utc) VALUES (?, ?, ?, ?)",
                    (mig.version, mig.name, mig.checksum, now_utc),
                )
                conn.execute(f"PRAGMA user_version = {int(mig.version)}")
                applied_now.append(mig.version)

        return applied_now

    def current_version(self) -> int:
        with self.engine.read_connection() as conn:
            return int(conn.execute("PRAGMA user_version").fetchone()[0])


def _split_sql_statements(sql_script: str) -> List[str]:
    """Safely split a multi-statement SQL string using sqlite3.complete_statement."""
    stmts: List[str] = []
    buf = ""
    for line in sql_script.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("--"):
            continue
        buf += line + "\n"
        if sqlite3.complete_statement(buf):
            stmts.append(buf.strip())
            buf = ""
    if buf.strip():
        stmts.append(buf.strip())
    return stmts


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def online_backup_verified(
    source_path: Path | str,
    dest_path: Path | str,
    *,
    pages_per_step: int = 250,
) -> BackupReceipt:
    """
    Create a hot, transactionally consistent SQLite backup using the native Online Backup API,
    then verify PRAGMA quick_check, PRAGMA integrity_check, and compute a SHA-256 receipt.
    """
    src = Path(source_path)
    dst = Path(dest_path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        dst.unlink()

    t0 = time.perf_counter()
    src_conn = sqlite3.connect(str(src))
    dst_conn = sqlite3.connect(str(dst))
    try:
        src_conn.backup(dst_conn, pages=pages_per_step)
        dst_conn.commit()
    finally:
        dst_conn.close()
        src_conn.close()

    # Verify target integrity independently
    verify_conn = sqlite3.connect(f"file:{dst}?mode=ro", uri=True)
    try:
        qc = str(verify_conn.execute("PRAGMA quick_check").fetchone()[0]).lower()
        ic = str(verify_conn.execute("PRAGMA integrity_check").fetchone()[0]).lower()
    finally:
        verify_conn.close()

    duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    return BackupReceipt(
        source_path=str(src.name),
        backup_path=str(dst.name),
        size_bytes=dst.stat().st_size,
        sha256=_sha256_file(dst),
        integrity_ok=(ic == "ok"),
        quick_check_ok=(qc == "ok"),
        duration_ms=duration_ms,
        created_utc=now_utc,
    )
