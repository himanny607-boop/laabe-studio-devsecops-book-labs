"""Production SQLite WAL Engine, Online Hot Backup, Recovery, and Query Plan Auditor.

Zero-dependency Python 3.11+ standard-library implementation for single-node
production workloads built on SQLite in Write-Ahead Logging (WAL) mode.
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import tempfile
import time
from typing import Any, Callable, Generic, Iterator, Sequence, TypeVar

T = TypeVar("T")

VALID_JOURNAL_MODES = frozenset({"DELETE", "TRUNCATE", "PERSIST", "MEMORY", "WAL", "OFF"})
VALID_SYNCHRONOUS_MODES = frozenset({"OFF", "NORMAL", "FULL", "EXTRA"})
VALID_TEMP_STORES = frozenset({"DEFAULT", "FILE", "MEMORY"})
VALID_CHECKPOINT_MODES = frozenset({"PASSIVE", "FULL", "RESTART", "TRUNCATE"})


class SQLiteVaultError(Exception):
    """Base exception for SQLiteVault operational failures."""


class BackupVerificationError(SQLiteVaultError):
    """Raised when a backup file fails SHA-256 or SQLite integrity checks."""


class WriteContentionExhaustedError(SQLiteVaultError):
    """Raised when a BEGIN IMMEDIATE write exhausts all retry attempts."""


@dataclass(frozen=True, slots=True)
class SQLiteVaultConfig:
    """Validated runtime configuration for a production SQLite WAL database."""

    db_path: Path | str
    busy_timeout_ms: int = 5000
    synchronous: str = "NORMAL"
    journal_mode: str = "WAL"
    foreign_keys: bool = True
    temp_store: str = "MEMORY"
    wal_autocheckpoint: int = 1000
    cache_size_kib: int = 64000
    journal_size_limit_bytes: int = 67_108_864  # 64 MiB
    read_only: bool = False
    max_write_retries: int = 5
    base_backoff_s: float = 0.025
    max_backoff_s: float = 1.0

    def __post_init__(self) -> None:
        if self.journal_mode.upper() not in VALID_JOURNAL_MODES:
            raise ValueError(f"Unsupported journal_mode: {self.journal_mode}")
        if self.synchronous.upper() not in VALID_SYNCHRONOUS_MODES:
            raise ValueError(f"Unsupported synchronous mode: {self.synchronous}")
        if self.temp_store.upper() not in VALID_TEMP_STORES:
            raise ValueError(f"Unsupported temp_store: {self.temp_store}")
        if self.busy_timeout_ms < 0:
            raise ValueError("busy_timeout_ms must be non-negative")
        if self.wal_autocheckpoint < 0:
            raise ValueError("wal_autocheckpoint must be non-negative")
        if self.cache_size_kib <= 0:
            raise ValueError("cache_size_kib must be positive")
        if self.max_write_retries < 0:
            raise ValueError("max_write_retries must be non-negative")

    @property
    def resolved_path(self) -> Path:
        return Path(self.db_path).expanduser().resolve()


@dataclass(frozen=True, slots=True)
class WriteTransactionMetrics:
    """Execution telemetry emitted for each BEGIN IMMEDIATE write transaction."""

    attempts: int
    retries: int
    elapsed_ms: float
    lock_wait_ms: float
    succeeded: bool


@dataclass(frozen=True, slots=True)
class TransactionOutcome(Generic[T]):
    """Container pairing the transaction return value with lock metrics."""

    value: T
    metrics: WriteTransactionMetrics


@dataclass(frozen=True, slots=True)
class CheckpointReport:
    """Result returned by PRAGMA wal_checkpoint(<mode>) with WAL size telemetry."""

    mode: str
    busy: int
    log_frames: int
    checkpointed_frames: int
    wal_bytes_before: int
    wal_bytes_after: int
    db_bytes_after: int
    elapsed_ms: float

    @property
    def fully_checkpointed(self) -> bool:
        return self.busy == 0 and self.log_frames == self.checkpointed_frames


@dataclass(frozen=True, slots=True)
class BackupManifest:
    """Cryptographic and structural metadata written beside every hot backup."""

    schema_version: int
    created_at_utc: str
    source_filename: str
    backup_filename: str
    byte_size: int
    sha256: str
    page_size: int
    page_count: int
    integrity_status: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "created_at_utc": self.created_at_utc,
            "source_filename": self.source_filename,
            "backup_filename": self.backup_filename,
            "byte_size": self.byte_size,
            "sha256": self.sha256,
            "page_size": self.page_size,
            "page_count": self.page_count,
            "integrity_status": self.integrity_status,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BackupManifest:
        return cls(
            schema_version=int(data["schema_version"]),
            created_at_utc=str(data["created_at_utc"]),
            source_filename=str(data["source_filename"]),
            backup_filename=str(data["backup_filename"]),
            byte_size=int(data["byte_size"]),
            sha256=str(data["sha256"]),
            page_size=int(data["page_size"]),
            page_count=int(data["page_count"]),
            integrity_status=str(data["integrity_status"]),
        )


@dataclass(frozen=True, slots=True)
class BackupVerificationResult:
    """Outcome of cryptographic hash and SQLite integrity verification."""

    valid: bool
    sha256_match: bool
    size_match: bool
    integrity_ok: bool
    errors: tuple[str, ...]
    manifest: BackupManifest | None


@dataclass(frozen=True, slots=True)
class RestoreReport:
    """Audit report emitted after an atomic verified backup restoration."""

    backup_path: Path
    target_path: Path
    verified_sha256: str
    quick_check_ok: bool
    removed_sidecars: tuple[str, ...]
    restored_at_utc: str


@dataclass(frozen=True, slots=True)
class IntegrityReport:
    """Combined quick_check, integrity_check, and foreign_key_check diagnostics."""

    db_path: Path
    quick_check_ok: bool
    quick_check_messages: tuple[str, ...]
    integrity_check_ok: bool
    integrity_check_messages: tuple[str, ...]
    foreign_key_violations: tuple[dict[str, Any], ...]

    @property
    def healthy(self) -> bool:
        return (
            self.quick_check_ok
            and self.integrity_check_ok
            and len(self.foreign_key_violations) == 0
        )


@dataclass(frozen=True, slots=True)
class RescueReport:
    """Summary of an offline logical dump-and-rebuild rescue operation."""

    source_path: Path
    rescued_path: Path
    statements_replayed: int
    statements_failed: int
    tables_rescued: tuple[str, ...]
    fallback_used: bool
    integrity_ok: bool
    errors: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class QueryPlanNode:
    """Single row emitted by EXPLAIN QUERY PLAN."""

    node_id: int
    parent_id: int
    detail: str


@dataclass(frozen=True, slots=True)
class QueryPlanAuditReport:
    """Structured analysis of a SQL statement's EXPLAIN QUERY PLAN output."""

    sql: str
    nodes: tuple[QueryPlanNode, ...]
    has_full_table_scan: bool
    scanned_tables: tuple[str, ...]
    has_temp_btree: bool
    has_covering_index: bool
    has_auto_index: bool
    grade: str
    warnings: tuple[str, ...]
    recommendations: tuple[str, ...]

    def format_tree(self) -> str:
        children: dict[int, list[QueryPlanNode]] = {}
        for node in self.nodes:
            children.setdefault(node.parent_id, []).append(node)

        lines: list[str] = ["QUERY PLAN"]

        def _walk(parent_id: int, prefix: str) -> None:
            siblings = children.get(parent_id, [])
            for idx, node in enumerate(siblings):
                is_last = idx == len(siblings) - 1
                branch = "`-- " if is_last else "|-- "
                lines.append(f"{prefix}{branch}{node.detail}")
                next_prefix = prefix + ("    " if is_last else "|   ")
                _walk(node.node_id, next_prefix)

        _walk(0, "")
        return "\n".join(lines)


def _sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _is_busy_or_locked(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def connect_wal(
    config: SQLiteVaultConfig,
    *,
    read_only: bool | None = None,
) -> sqlite3.Connection:
    """Open a SQLite connection configured for production WAL operation.

    Connections use ``isolation_level=None`` (explicit transaction control) so
    callers can reliably issue ``BEGIN IMMEDIATE`` without hidden Python DB-API
    implicit ``BEGIN DEFERRED`` upgrades.
    """
    effective_ro = config.read_only if read_only is None else read_only
    db_path = config.resolved_path

    if effective_ro:
        if not db_path.exists():
            raise FileNotFoundError(f"SQLite database does not exist: {db_path}")
        uri = f"file:{db_path.as_posix()}?mode=ro"
        conn = sqlite3.connect(
            uri,
            uri=True,
            timeout=config.busy_timeout_ms / 1000.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout = {config.busy_timeout_ms}")
        conn.execute(f"PRAGMA foreign_keys = {'ON' if config.foreign_keys else 'OFF'}")
        conn.execute(f"PRAGMA temp_store = {config.temp_store.upper()}")
        conn.execute(f"PRAGMA cache_size = -{config.cache_size_kib}")
        conn.execute("PRAGMA query_only = ON")
        return conn

    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(
        str(db_path),
        timeout=config.busy_timeout_ms / 1000.0,
        isolation_level=None,
        check_same_thread=False,
    )
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout = {config.busy_timeout_ms}")
    actual_mode = conn.execute(f"PRAGMA journal_mode = {config.journal_mode.upper()}").fetchone()[0]
    if str(actual_mode).upper() != config.journal_mode.upper():
        conn.close()
        raise SQLiteVaultError(
            f"Failed to set journal_mode={config.journal_mode}; got {actual_mode}"
        )
    conn.execute(f"PRAGMA synchronous = {config.synchronous.upper()}")
    conn.execute(f"PRAGMA foreign_keys = {'ON' if config.foreign_keys else 'OFF'}")
    conn.execute(f"PRAGMA temp_store = {config.temp_store.upper()}")
    conn.execute(f"PRAGMA wal_autocheckpoint = {config.wal_autocheckpoint}")
    conn.execute(f"PRAGMA cache_size = -{config.cache_size_kib}")
    conn.execute(f"PRAGMA journal_size_limit = {config.journal_size_limit_bytes}")
    return conn


@contextlib.contextmanager
def wal_connection(
    config: SQLiteVaultConfig,
    *,
    read_only: bool | None = None,
) -> Iterator[sqlite3.Connection]:
    """Context manager guaranteeing clean connection closure."""
    conn = connect_wal(config, read_only=read_only)
    try:
        yield conn
    finally:
        if conn.in_transaction:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK")
        conn.close()


def run_write_transaction(
    conn: sqlite3.Connection,
    operation: Callable[[sqlite3.Connection], T],
    *,
    max_retries: int = 5,
    base_backoff_s: float = 0.025,
    max_backoff_s: float = 1.0,
    sleep_fn: Callable[[float], None] = time.sleep,
    metrics_sink: list[WriteTransactionMetrics] | None = None,
) -> TransactionOutcome[T]:
    """Execute a write callback inside ``BEGIN IMMEDIATE`` with busy backoff.

    Acquiring the RESERVED write lock at transaction start prevents the classic
    read-to-write upgrade deadlock where SQLite ignores ``busy_timeout`` and
    immediately throws ``SQLITE_BUSY``.
    """
    start_ns = time.perf_counter_ns()
    lock_wait_ms = 0.0
    attempts = 0

    while True:
        attempts += 1
        try:
            conn.execute("BEGIN IMMEDIATE")
            result = operation(conn)
            conn.execute("COMMIT")
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            metrics = WriteTransactionMetrics(
                attempts=attempts,
                retries=attempts - 1,
                elapsed_ms=elapsed_ms,
                lock_wait_ms=lock_wait_ms,
                succeeded=True,
            )
            if metrics_sink is not None:
                metrics_sink.append(metrics)
            return TransactionOutcome(value=result, metrics=metrics)
        except sqlite3.OperationalError as exc:
            if conn.in_transaction:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
            if _is_busy_or_locked(exc) and (attempts - 1) < max_retries:
                delay_s = min(max_backoff_s, base_backoff_s * (2 ** (attempts - 1)))
                sleep_fn(delay_s)
                lock_wait_ms += delay_s * 1000.0
                continue
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            metrics = WriteTransactionMetrics(
                attempts=attempts,
                retries=attempts - 1,
                elapsed_ms=elapsed_ms,
                lock_wait_ms=lock_wait_ms,
                succeeded=False,
            )
            if metrics_sink is not None:
                metrics_sink.append(metrics)
            if _is_busy_or_locked(exc):
                raise WriteContentionExhaustedError(
                    f"Write lock contention persisted after {attempts} attempts: {exc}"
                ) from exc
            raise
        except Exception:
            if conn.in_transaction:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
            raise


def checkpoint_wal(
    conn: sqlite3.Connection,
    db_path: Path | str,
    mode: str = "PASSIVE",
) -> CheckpointReport:
    """Run ``PRAGMA wal_checkpoint(<mode>)`` and return frame and byte metrics."""
    normalized_mode = mode.upper()
    if normalized_mode not in VALID_CHECKPOINT_MODES:
        raise ValueError(
            f"Unsupported checkpoint mode '{mode}'. Choose from {sorted(VALID_CHECKPOINT_MODES)}."
        )

    resolved = Path(db_path).expanduser().resolve()
    wal_path = Path(f"{resolved}-wal")
    wal_before = wal_path.stat().st_size if wal_path.exists() else 0

    start_ns = time.perf_counter_ns()
    row = conn.execute(f"PRAGMA wal_checkpoint({normalized_mode})").fetchone()
    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0

    busy = int(row[0])
    log_frames = int(row[1])
    checkpointed_frames = int(row[2])
    wal_after = wal_path.stat().st_size if wal_path.exists() else 0
    db_after = resolved.stat().st_size if resolved.exists() else 0

    return CheckpointReport(
        mode=normalized_mode,
        busy=busy,
        log_frames=log_frames,
        checkpointed_frames=checkpointed_frames,
        wal_bytes_before=wal_before,
        wal_bytes_after=wal_after,
        db_bytes_after=db_after,
        elapsed_ms=elapsed_ms,
    )


class HotBackupManager:
    """Non-blocking online SQLite hot backup with cryptographic manifests."""

    MANIFEST_SUFFIX = ".manifest.json"
    SCHEMA_VERSION = 1

    @classmethod
    def manifest_path_for(cls, backup_db: Path | str) -> Path:
        resolved = Path(backup_db).expanduser().resolve()
        return Path(f"{resolved}{cls.MANIFEST_SUFFIX}")

    def create_hot_backup(
        self,
        source_db: Path | str,
        dest_db: Path | str,
        *,
        pages_per_step: int = 128,
        sleep_between_steps: float = 0.01,
        progress_callback: Callable[[int, int, int], None] | None = None,
    ) -> BackupManifest:
        """Create an atomic online backup using ``sqlite3.Connection.backup``.

        Copies pages incrementally so concurrent WAL writers are never blocked
        across the entire backup duration, then verifies integrity and emits a
        sidecar ``.manifest.json`` containing the SHA-256 checksum.
        """
        src_path = Path(source_db).expanduser().resolve()
        dst_path = Path(dest_db).expanduser().resolve()
        if not src_path.exists():
            raise FileNotFoundError(f"Source database not found: {src_path}")
        dst_path.parent.mkdir(parents=True, exist_ok=True)

        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{dst_path.name}.",
            suffix=".tmp",
            dir=str(dst_path.parent),
        )
        os.close(fd)
        tmp_path = Path(tmp_name)

        src_conn: sqlite3.Connection | None = None
        dst_conn: sqlite3.Connection | None = None
        try:
            src_cfg = SQLiteVaultConfig(db_path=src_path, read_only=False)
            src_conn = connect_wal(src_cfg, read_only=False)

            dst_conn = sqlite3.connect(str(tmp_path), isolation_level=None)
            src_conn.backup(
                dst_conn,
                pages=pages_per_step,
                progress=progress_callback,
                sleep=sleep_between_steps,
            )

            # Force backup artifact into a clean, self-contained single file.
            dst_conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            dst_conn.execute("PRAGMA journal_mode = DELETE")
            quick_rows = [r[0] for r in dst_conn.execute("PRAGMA quick_check").fetchall()]
            integrity_status = quick_rows[0] if len(quick_rows) == 1 else "; ".join(quick_rows)
            if integrity_status.lower() != "ok":
                raise BackupVerificationError(
                    f"Backup failed post-copy quick_check: {integrity_status}"
                )

            page_size = int(dst_conn.execute("PRAGMA page_size").fetchone()[0])
            page_count = int(dst_conn.execute("PRAGMA page_count").fetchone()[0])
            dst_conn.close()
            dst_conn = None

            # Clean up any residual WAL/SHM created beside the temporary file.
            for suffix in ("-wal", "-shm"):
                sidecar = Path(f"{tmp_path}{suffix}")
                if sidecar.exists():
                    sidecar.unlink()

            os.replace(tmp_path, dst_path)
            digest = _sha256_file(dst_path)
            byte_size = dst_path.stat().st_size

            manifest = BackupManifest(
                schema_version=self.SCHEMA_VERSION,
                created_at_utc=datetime.now(timezone.utc).isoformat(),
                source_filename=src_path.name,
                backup_filename=dst_path.name,
                byte_size=byte_size,
                sha256=digest,
                page_size=page_size,
                page_count=page_count,
                integrity_status=integrity_status,
            )

            manifest_path = self.manifest_path_for(dst_path)
            m_fd, m_tmp_name = tempfile.mkstemp(
                prefix=f".{manifest_path.name}.",
                suffix=".tmp",
                dir=str(manifest_path.parent),
            )
            with os.fdopen(m_fd, "w", encoding="utf-8") as handle:
                json.dump(manifest.to_dict(), handle, indent=2, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(m_tmp_name, manifest_path)
            return manifest
        except Exception:
            if dst_conn is not None:
                with contextlib.suppress(sqlite3.Error):
                    dst_conn.close()
            if tmp_path.exists():
                with contextlib.suppress(OSError):
                    tmp_path.unlink()
            for suffix in ("-wal", "-shm"):
                sidecar = Path(f"{tmp_path}{suffix}")
                if sidecar.exists():
                    with contextlib.suppress(OSError):
                        sidecar.unlink()
            raise
        finally:
            if src_conn is not None:
                with contextlib.suppress(sqlite3.Error):
                    src_conn.close()

    def verify_backup(
        self,
        backup_db: Path | str,
        manifest_path: Path | str | None = None,
    ) -> BackupVerificationResult:
        """Verify backup SHA-256 digest, byte size, and SQLite integrity."""
        b_path = Path(backup_db).expanduser().resolve()
        m_path = (
            Path(manifest_path).expanduser().resolve()
            if manifest_path is not None
            else self.manifest_path_for(b_path)
        )
        errors: list[str] = []

        if not b_path.exists():
            return BackupVerificationResult(
                valid=False,
                sha256_match=False,
                size_match=False,
                integrity_ok=False,
                errors=(f"Backup file missing: {b_path}",),
                manifest=None,
            )
        if not m_path.exists():
            return BackupVerificationResult(
                valid=False,
                sha256_match=False,
                size_match=False,
                integrity_ok=False,
                errors=(f"Manifest file missing: {m_path}",),
                manifest=None,
            )

        try:
            manifest = BackupManifest.from_dict(json.loads(m_path.read_text(encoding="utf-8")))
        except (ValueError, KeyError, OSError) as exc:
            return BackupVerificationResult(
                valid=False,
                sha256_match=False,
                size_match=False,
                integrity_ok=False,
                errors=(f"Corrupt manifest JSON: {exc}",),
                manifest=None,
            )

        actual_size = b_path.stat().st_size
        size_match = actual_size == manifest.byte_size
        if not size_match:
            errors.append(
                f"Byte size mismatch: expected {manifest.byte_size}, got {actual_size}"
            )

        actual_sha = _sha256_file(b_path)
        sha256_match = hmac.compare_digest(actual_sha, manifest.sha256)
        if not sha256_match:
            errors.append("SHA-256 checksum mismatch (backup file was altered or truncated)")

        integrity_ok = False
        try:
            uri = f"file:{b_path.as_posix()}?mode=ro"
            conn = sqlite3.connect(uri, uri=True, isolation_level=None)
            try:
                rows = [r[0] for r in conn.execute("PRAGMA integrity_check").fetchall()]
                integrity_ok = rows == ["ok"]
                if not integrity_ok:
                    errors.append(f"SQLite integrity_check failed: {'; '.join(rows)}")
            finally:
                conn.close()
        except sqlite3.DatabaseError as exc:
            errors.append(f"SQLite failed to open backup database: {exc}")

        valid = sha256_match and size_match and integrity_ok and len(errors) == 0
        return BackupVerificationResult(
            valid=valid,
            sha256_match=sha256_match,
            size_match=size_match,
            integrity_ok=integrity_ok,
            errors=tuple(errors),
            manifest=manifest,
        )

    def restore_verified_backup(
        self,
        backup_db: Path | str,
        target_db: Path | str,
        manifest_path: Path | str | None = None,
    ) -> RestoreReport:
        """Atomically restore a cryptographically verified backup to ``target_db``."""
        verification = self.verify_backup(backup_db, manifest_path=manifest_path)
        if not verification.valid or verification.manifest is None:
            raise BackupVerificationError(
                "Refusing to restore unverified backup: " + "; ".join(verification.errors)
            )

        b_path = Path(backup_db).expanduser().resolve()
        t_path = Path(target_db).expanduser().resolve()
        t_path.parent.mkdir(parents=True, exist_ok=True)

        fd, stage_name = tempfile.mkstemp(
            prefix=f".{t_path.name}.restore.",
            suffix=".tmp",
            dir=str(t_path.parent),
        )
        os.close(fd)
        stage_path = Path(stage_name)

        removed_sidecars: list[str] = []
        try:
            shutil.copyfile(b_path, stage_path)
            with stage_path.open("rb") as handle:
                os.fsync(handle.fileno())

            for suffix in ("-wal", "-shm"):
                sidecar = Path(f"{t_path}{suffix}")
                if sidecar.exists():
                    sidecar.unlink()
                    removed_sidecars.append(sidecar.name)

            os.replace(stage_path, t_path)

            cfg = SQLiteVaultConfig(db_path=t_path)
            with wal_connection(cfg) as conn:
                rows = [r[0] for r in conn.execute("PRAGMA quick_check").fetchall()]
                quick_ok = rows == ["ok"]
                if not quick_ok:
                    raise BackupVerificationError(
                        f"Restored database failed quick_check: {rows}"
                    )

            return RestoreReport(
                backup_path=b_path,
                target_path=t_path,
                verified_sha256=verification.manifest.sha256,
                quick_check_ok=quick_ok,
                removed_sidecars=tuple(removed_sidecars),
                restored_at_utc=datetime.now(timezone.utc).isoformat(),
            )
        except Exception:
            if stage_path.exists():
                with contextlib.suppress(OSError):
                    stage_path.unlink()
            raise


class IntegrityAndRecoveryTool:
    """Corruption diagnostics and offline logical dump-and-rebuild salvage."""

    def run_quick_check(self, conn: sqlite3.Connection) -> list[str]:
        return [str(row[0]) for row in conn.execute("PRAGMA quick_check").fetchall()]

    def run_integrity_check(
        self, conn: sqlite3.Connection, max_errors: int = 100
    ) -> list[str]:
        return [
            str(row[0])
            for row in conn.execute(f"PRAGMA integrity_check({int(max_errors)})").fetchall()
        ]

    def run_foreign_key_check(self, conn: sqlite3.Connection) -> list[dict[str, Any]]:
        rows = conn.execute("PRAGMA foreign_key_check").fetchall()
        return [
            {
                "table": row[0],
                "rowid": row[1],
                "parent": row[2],
                "fkid": row[3],
            }
            for row in rows
        ]

    def full_audit(self, db_path: Path | str) -> IntegrityReport:
        resolved = Path(db_path).expanduser().resolve()
        quick_msgs: list[str] = []
        integrity_msgs: list[str] = []
        fk_violations: list[dict[str, Any]] = []

        try:
            conn = sqlite3.connect(str(resolved), isolation_level=None)
            try:
                quick_msgs = self.run_quick_check(conn)
                integrity_msgs = self.run_integrity_check(conn)
                fk_violations = self.run_foreign_key_check(conn)
            finally:
                conn.close()
        except sqlite3.DatabaseError as exc:
            msg = f"database_error: {exc}"
            quick_msgs = [msg]
            integrity_msgs = [msg]

        return IntegrityReport(
            db_path=resolved,
            quick_check_ok=quick_msgs == ["ok"],
            quick_check_messages=tuple(quick_msgs),
            integrity_check_ok=integrity_msgs == ["ok"],
            integrity_check_messages=tuple(integrity_msgs),
            foreign_key_violations=tuple(fk_violations),
        )

    def logical_rescue(
        self,
        corrupt_db: Path | str,
        rescued_db: Path | str,
    ) -> RescueReport:
        """Rebuild a clean WAL database from a damaged or degraded SQLite file.

        First attempts ``Connection.iterdump()``. If B-tree or page corruption
        interrupts ``iterdump()``, falls back to table-by-table DDL + rowid
        salvage so every readable row is preserved into the new database.
        """
        src_path = Path(corrupt_db).expanduser().resolve()
        dst_path = Path(rescued_db).expanduser().resolve()
        if not src_path.exists():
            raise FileNotFoundError(f"Source database missing: {src_path}")
        if dst_path.exists():
            dst_path.unlink()
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{dst_path}{suffix}")
            if sidecar.exists():
                sidecar.unlink()
        dst_path.parent.mkdir(parents=True, exist_ok=True)

        errors: list[str] = []
        statements: list[str] = []
        fallback_used = False

        src_conn = sqlite3.connect(str(src_path), isolation_level=None)
        try:
            try:
                for line in src_conn.iterdump():
                    statements.append(line)
            except sqlite3.DatabaseError as exc:
                fallback_used = True
                errors.append(f"iterdump interrupted ({exc}); switching to table-level salvage")
                statements = self._table_level_salvage_sql(src_conn, errors)
        finally:
            src_conn.close()

        replayed = 0
        failed = 0
        dst_cfg = SQLiteVaultConfig(db_path=dst_path, foreign_keys=False)
        with wal_connection(dst_cfg) as dst_conn:
            for stmt in statements:
                upper = stmt.strip().upper()
                if upper in {"BEGIN TRANSACTION;", "COMMIT;", "ROLLBACK;"}:
                    continue
                try:
                    dst_conn.execute(stmt)
                    replayed += 1
                except sqlite3.Error as exc:
                    failed += 1
                    errors.append(f"Statement failed: {exc}")

            dst_conn.execute("PRAGMA foreign_keys = ON")
            tables = tuple(
                row[0]
                for row in dst_conn.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
                ).fetchall()
            )
            integrity = self.run_integrity_check(dst_conn)
            integrity_ok = integrity == ["ok"]

        return RescueReport(
            source_path=src_path,
            rescued_path=dst_path,
            statements_replayed=replayed,
            statements_failed=failed,
            tables_rescued=tables,
            fallback_used=fallback_used,
            integrity_ok=integrity_ok,
            errors=tuple(errors),
        )

    def _table_level_salvage_sql(
        self,
        src_conn: sqlite3.Connection,
        errors: list[str],
    ) -> list[str]:
        statements: list[str] = []
        try:
            schema_rows = src_conn.execute(
                "SELECT type, name, sql FROM sqlite_master "
                "WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' "
                "ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'index' THEN 1 ELSE 2 END"
            ).fetchall()
        except sqlite3.DatabaseError as exc:
            errors.append(f"Unable to read sqlite_master: {exc}")
            return statements

        table_names: list[str] = []
        deferred_ddl: list[str] = []
        for obj_type, name, ddl in schema_rows:
            if obj_type == "table":
                statements.append(f"{ddl};")
                table_names.append(str(name))
            else:
                deferred_ddl.append(f"{ddl};")

        for table in table_names:
            quoted = '"' + table.replace('"', '""') + '"'
            try:
                cols = [
                    str(r[1])
                    for r in src_conn.execute(f"PRAGMA table_info({quoted})").fetchall()
                ]
            except sqlite3.DatabaseError as exc:
                errors.append(f"Failed PRAGMA table_info({table}): {exc}")
                continue

            if not cols:
                continue
            col_list = ", ".join('"' + c.replace('"', '""') + '"' for c in cols)
            try:
                cursor = src_conn.execute(f"SELECT {col_list} FROM {quoted}")
                while True:
                    try:
                        row = cursor.fetchone()
                    except sqlite3.DatabaseError as exc:
                        errors.append(f"Corrupt row skipped in {table}: {exc}")
                        break
                    if row is None:
                        break
                    literals = ", ".join(self._sql_literal(v) for v in row)
                    statements.append(f"INSERT INTO {quoted} ({col_list}) VALUES ({literals});")
            except sqlite3.DatabaseError as exc:
                errors.append(f"Table scan aborted for {table}: {exc}")

        statements.extend(deferred_ddl)
        return statements

    @staticmethod
    def _sql_literal(value: Any) -> str:
        if value is None:
            return "NULL"
        if isinstance(value, bool):
            return "1" if value else "0"
        if isinstance(value, (int, float)):
            return repr(value)
        if isinstance(value, (bytes, bytearray)):
            return f"X'{bytes(value).hex()}'"
        escaped = str(value).replace("'", "''")
        return f"'{escaped}'"


class QueryPlanAuditor:
    """EXPLAIN QUERY PLAN analyzer that flags scans, temp B-trees, and covering wins."""

    _SCAN_TABLE_RE = re.compile(
        r"\bSCAN\s+(?:TABLE\s+)?([A-Za-z_][A-Za-z0-9_]*)",
        re.IGNORECASE,
    )
    _USING_INDEX_RE = re.compile(r"\bUSING\s+(?:COVERING\s+)?INDEX\b", re.IGNORECASE)
    _COVERING_RE = re.compile(r"\bUSING\s+COVERING\s+INDEX\b", re.IGNORECASE)
    _TEMP_BTREE_RE = re.compile(r"\bUSE\s+TEMP\s+B-TREE\b", re.IGNORECASE)
    _AUTO_INDEX_RE = re.compile(r"\bAUTOMATIC\s+(?:PARTIAL\s+)?COVERING\s+INDEX\b", re.IGNORECASE)

    def analyze(
        self,
        conn: sqlite3.Connection,
        sql: str,
        params: Sequence[Any] = (),
    ) -> QueryPlanAuditReport:
        """Inspect a query's execution plan and generate optimization guidance."""
        rows = conn.execute(f"EXPLAIN QUERY PLAN {sql}", params).fetchall()
        nodes = tuple(
            QueryPlanNode(node_id=int(r[0]), parent_id=int(r[1]), detail=str(r[3]))
            for r in rows
        )

        scanned_tables: list[str] = []
        has_temp_btree = False
        has_covering_index = False
        has_auto_index = False
        warnings: list[str] = []
        recommendations: list[str] = []

        for node in nodes:
            detail = node.detail
            if self._COVERING_RE.search(detail):
                has_covering_index = True
            if self._AUTO_INDEX_RE.search(detail):
                has_auto_index = True
                warnings.append(f"Transient automatic index built at runtime: {detail}")
                recommendations.append(
                    "Replace the transient automatic index with a permanent composite index "
                    "matching the join or filter columns."
                )
            if self._TEMP_BTREE_RE.search(detail):
                has_temp_btree = True
                warnings.append(f"Temporary B-tree materialization detected: {detail}")
                recommendations.append(
                    "Align ORDER BY / GROUP BY columns as trailing keys of the active B-tree "
                    "index to eliminate USE TEMP B-TREE sorting overhead."
                )

            scan_match = self._SCAN_TABLE_RE.search(detail)
            if scan_match and not self._USING_INDEX_RE.search(detail):
                table_name = scan_match.group(1)
                if table_name.upper() not in {"SUBQUERY", "CONSTANT"}:
                    scanned_tables.append(table_name)
                    warnings.append(f"Full-table SCAN on '{table_name}': {detail}")
                    recommendations.append(
                        f"Add a selective B-tree or covering index on '{table_name}' covering "
                        "the equality predicates first, followed by range/sort columns."
                    )

        has_full_scan = len(scanned_tables) > 0
        if has_full_scan and has_temp_btree:
            grade = "CRITICAL"
        elif has_full_scan or has_auto_index:
            grade = "WARNING"
        elif has_temp_btree:
            grade = "ACCEPTABLE"
        elif has_covering_index:
            grade = "OPTIMAL"
        else:
            grade = "GOOD"

        return QueryPlanAuditReport(
            sql=sql.strip(),
            nodes=nodes,
            has_full_table_scan=has_full_scan,
            scanned_tables=tuple(dict.fromkeys(scanned_tables)),
            has_temp_btree=has_temp_btree,
            has_covering_index=has_covering_index,
            has_auto_index=has_auto_index,
            grade=grade,
            warnings=tuple(warnings),
            recommendations=tuple(dict.fromkeys(recommendations)),
        )


__all__ = [
    "BackupManifest",
    "BackupVerificationError",
    "BackupVerificationResult",
    "CheckpointReport",
    "HotBackupManager",
    "IntegrityAndRecoveryTool",
    "IntegrityReport",
    "QueryPlanAuditReport",
    "QueryPlanAuditor",
    "QueryPlanNode",
    "RescueReport",
    "RestoreReport",
    "SQLiteVaultConfig",
    "SQLiteVaultError",
    "TransactionOutcome",
    "WriteContentionExhaustedError",
    "WriteTransactionMetrics",
    "checkpoint_wal",
    "connect_wal",
    "run_write_transaction",
    "wal_connection",
]
