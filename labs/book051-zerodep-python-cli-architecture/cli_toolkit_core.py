#!/usr/bin/env python3
"""Zero-Dependency Python CLI Architecture — Production Reference Engine.

A complete, self-contained local-first CLI architecture reference built
exclusively on the Python 3.11+ standard library. Demonstrates:
  1. Composable argparse subcommand trees, exit-code contracts, and dual TTY/JSON streams.
  2. Deterministic layered configuration (defaults < TOML/JSON < env < CLI flags)
     with POSIX 0600 file hygiene.
  3. Embedded sqlite3 engineering with WAL mode, STRICT typed tables, and
     forward-only idempotent schema migrations.
  4. High-throughput streaming SHA-256 file pipelines, delta snapshotting, and
     crash-safe atomic writes (os.replace + fsync).
  5. Self-contained HTML5 + inline XML-valid SVG diagnostic report generation
     with strict HTML/XSS escaping.
  6. Offline-first commercial entitlement envelopes using canonical JSON,
     URL-safe Base64, HMAC-SHA256, constant-time verification, and tier gating.
  7. Reproducible, zero-bytecode single-file zipapp packaging.

Author: Laabe Studio (QuanTong Master Inc.)
License: Companion Reference Code for Zero-Dependency Python CLI Architecture
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import IntEnum
import fnmatch
import hashlib
import hmac
import html
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import tempfile
import time
import tomllib
from typing import Any, Callable, Iterable, Mapping, Sequence, TextIO
import zipfile

ENGINE_VERSION = "1.0.0"
SCHEMA_ENVELOPE_VERSION = 1
ENTITLEMENT_PREFIX = "LS1"
CHUNK_SIZE_BYTES = 65536
REPRODUCIBLE_ZIP_DT = (2026, 1, 1, 0, 0, 0)

TIER_RANK: dict[str, int] = {
    "community": 0,
    "pro": 1,
    "team": 2,
    "enterprise": 3,
}

TIER_DEFAULT_FEATURES: dict[str, tuple[str, ...]] = {
    "community": ("scan", "doctor"),
    "pro": ("scan", "doctor", "report", "diff"),
    "team": ("scan", "doctor", "report", "diff", "bundle", "audit"),
    "enterprise": ("scan", "doctor", "report", "diff", "bundle", "audit", "fleet"),
}


class ExitCode(IntEnum):
    """Stable POSIX-aligned exit-code contract for shell and CI automation."""

    OK = 0
    RUNTIME_ERROR = 1
    USAGE_ERROR = 2
    CONFIG_ERROR = 3
    IO_ERROR = 4
    INTEGRITY_ERROR = 5
    LICENSE_ERROR = 6
    INTERRUPTED = 130


class ToolkitError(Exception):
    """Base domain exception carrying a deterministic CLI exit code."""

    def __init__(self, message: str, exit_code: ExitCode = ExitCode.RUNTIME_ERROR) -> None:
        super().__init__(message)
        self.message = message
        self.exit_code = exit_code


class ConfigError(ToolkitError):
    def __init__(self, message: str) -> None:
        super().__init__(message, ExitCode.CONFIG_ERROR)


class StorageError(ToolkitError):
    def __init__(self, message: str) -> None:
        super().__init__(message, ExitCode.IO_ERROR)


class IntegrityError(ToolkitError):
    def __init__(self, message: str) -> None:
        super().__init__(message, ExitCode.INTEGRITY_ERROR)


class EntitlementError(ToolkitError):
    def __init__(self, message: str) -> None:
        super().__init__(message, ExitCode.LICENSE_ERROR)


class Clock:
    """Injectable clock interface for deterministic testing and virtual time."""

    def now_epoch(self) -> int:
        return int(time.time())

    def now_iso(self) -> str:
        return datetime.fromtimestamp(self.now_epoch(), tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )


class FixedClock(Clock):
    """Deterministic virtual clock whose timestamp only moves when advanced."""

    def __init__(self, epoch: int) -> None:
        self._epoch = int(epoch)

    def now_epoch(self) -> int:
        return self._epoch

    def advance(self, seconds: int) -> int:
        self._epoch += int(seconds)
        return self._epoch


# ---------------------------------------------------------------------------
# Layer 1: Dual TTY/JSON Output Renderer & Structured Envelope
# ---------------------------------------------------------------------------


class OutputRenderer:
    """Routes machine-readable payloads to stdout and diagnostics to stderr."""

    def __init__(
        self,
        output_format: str = "text",
        stdout: TextIO | None = None,
        stderr: TextIO | None = None,
        clock: Clock | None = None,
        quiet: bool = False,
    ) -> None:
        if output_format not in ("text", "json"):
            raise ConfigError(f"Unsupported output format: {output_format!r}")
        self.output_format = output_format
        self.stdout = stdout if stdout is not None else sys.stdout
        self.stderr = stderr if stderr is not None else sys.stderr
        self.clock = clock if clock is not None else Clock()
        self.quiet = quiet

    def emit_note(self, message: str) -> None:
        """Write human diagnostic note strictly to stderr."""
        if not self.quiet:
            self.stderr.write(f"[info] {message}\n")
            self.stderr.flush()

    def emit_result(
        self,
        command: str,
        data: Mapping[str, Any],
        text_lines: Sequence[str],
        exit_code: ExitCode = ExitCode.OK,
    ) -> None:
        """Emit structured JSON envelope or aligned plain-text lines to stdout."""
        if self.output_format == "json":
            envelope = {
                "schema_version": SCHEMA_ENVELOPE_VERSION,
                "engine_version": ENGINE_VERSION,
                "ok": exit_code == ExitCode.OK,
                "command": command,
                "exit_code": int(exit_code),
                "timestamp_utc": self.clock.now_iso(),
                "data": dict(data),
                "error": None,
            }
            self.stdout.write(json.dumps(envelope, indent=2, sort_keys=True) + "\n")
            self.stdout.flush()
            return

        for line in text_lines:
            self.stdout.write(f"{line}\n")
        self.stdout.flush()

    def emit_error(
        self,
        command: str,
        message: str,
        exit_code: ExitCode,
    ) -> None:
        """Emit structured error envelope (JSON) or stderr diagnostic (text)."""
        if self.output_format == "json":
            envelope = {
                "schema_version": SCHEMA_ENVELOPE_VERSION,
                "engine_version": ENGINE_VERSION,
                "ok": False,
                "command": command,
                "exit_code": int(exit_code),
                "timestamp_utc": self.clock.now_iso(),
                "data": None,
                "error": {
                    "code": exit_code.name,
                    "message": message,
                },
            }
            self.stdout.write(json.dumps(envelope, indent=2, sort_keys=True) + "\n")
            self.stdout.flush()
            return

        self.stderr.write(f"error[{exit_code.name}]: {message}\n")
        self.stderr.flush()


# ---------------------------------------------------------------------------
# Layer 2: Crash-Safe Atomic Writes & POSIX 0600 Hygiene
# ---------------------------------------------------------------------------


def atomic_write_bytes(
    target_path: Path,
    payload: bytes,
    mode: int | None = None,
    fsync_dir: bool = False,
) -> Path:
    """Atomically write bytes via sibling temp file, fsync, optional chmod, and os.replace."""
    target = Path(target_path)
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)

    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None and os.name == "posix":
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
        if fsync_dir and os.name == "posix":
            dir_fd = os.open(str(parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        return target
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_write_text(
    target_path: Path,
    text: str,
    mode: int | None = None,
    encoding: str = "utf-8",
) -> Path:
    """Atomically write UTF-8 text using atomic_write_bytes."""
    return atomic_write_bytes(target_path, text.encode(encoding), mode=mode)


def check_posix_mode_strict(path: Path, max_mode: int = 0o600) -> tuple[bool, int]:
    """Check whether a file on POSIX avoids granting permissions beyond max_mode."""
    if os.name != "posix":
        return True, max_mode
    actual = stat.S_IMODE(Path(path).stat().st_mode)
    disallowed = actual & (~max_mode & 0o777)
    return (disallowed == 0), actual


# ---------------------------------------------------------------------------
# Layer 3: Deterministic Layered Configuration (Defaults < File < Env < Flags)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ToolkitConfig:
    """Immutable effective runtime configuration resolved across four layers."""

    db_path: str = ".ltcli/ledger.sqlite3"
    report_title: str = "Local-First CLI Workspace Diagnostics"
    output_format: str = "text"
    max_file_mb: int = 64
    follow_symlinks: bool = False
    ignore_patterns: tuple[str, ...] = (".git", ".git/*", "__pycache__", "*.pyc", ".ltcli", ".ltcli/*")
    product_code: str = "LTCLI-PRO"
    provenance: dict[str, str] = field(default_factory=dict)

    def to_public_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["ignore_patterns"] = list(self.ignore_patterns)
        return payload


DEFAULT_CONFIG_VALUES: dict[str, Any] = {
    "db_path": ".ltcli/ledger.sqlite3",
    "report_title": "Local-First CLI Workspace Diagnostics",
    "output_format": "text",
    "max_file_mb": 64,
    "follow_symlinks": False,
    "ignore_patterns": [".git", ".git/*", "__pycache__", "*.pyc", ".ltcli", ".ltcli/*"],
    "product_code": "LTCLI-PRO",
}


def _parse_bool(raw: Any, field_name: str) -> bool:
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        norm = raw.strip().lower()
        if norm in ("1", "true", "yes", "on"):
            return True
        if norm in ("0", "false", "no", "off"):
            return False
    raise ConfigError(f"Invalid boolean value for {field_name}: {raw!r}")


def _parse_positive_int(raw: Any, field_name: str) -> int:
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"Invalid integer value for {field_name}: {raw!r}") from exc
    if value <= 0:
        raise ConfigError(f"Configuration field {field_name} must be > 0, got {value}")
    return value


def load_config_file(config_path: Path) -> dict[str, Any]:
    """Parse a TOML (.toml) or JSON (.json) configuration file with strict validation."""
    path = Path(config_path)
    if not path.exists():
        raise ConfigError(f"Configuration file not found: {path}")
    suffix = path.suffix.lower()
    raw_bytes = path.read_bytes()
    try:
        if suffix == ".toml":
            parsed = tomllib.loads(raw_bytes.decode("utf-8"))
        elif suffix == ".json":
            parsed = json.loads(raw_bytes.decode("utf-8"))
        else:
            raise ConfigError(f"Unsupported config file extension {suffix!r}; use .toml or .json")
    except ConfigError:
        raise
    except Exception as exc:
        raise ConfigError(f"Failed to parse config file {path}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ConfigError("Top-level configuration structure must be a mapping/table")

    # Support optional [toolkit] table in TOML/JSON while keeping flat keys valid.
    section = parsed.get("toolkit", parsed)
    if not isinstance(section, dict):
        raise ConfigError("The [toolkit] configuration section must be a table")
    return dict(section)


def resolve_layered_config(
    config_path: Path | None = None,
    env: Mapping[str, str] | None = None,
    cli_overrides: Mapping[str, Any] | None = None,
) -> ToolkitConfig:
    """Resolve configuration with precedence: defaults < file < env < CLI flags."""
    merged: dict[str, Any] = dict(DEFAULT_CONFIG_VALUES)
    provenance: dict[str, str] = {key: "default" for key in DEFAULT_CONFIG_VALUES}

    # Layer 2: File (TOML / JSON)
    if config_path is not None:
        file_values = load_config_file(config_path)
        for key, value in file_values.items():
            if key in DEFAULT_CONFIG_VALUES and value is not None:
                merged[key] = value
                provenance[key] = f"file:{config_path.name}"

    # Layer 3: Environment variables (LTCLI_*)
    env_map = env if env is not None else os.environ
    env_bindings: dict[str, str] = {
        "LTCLI_DB_PATH": "db_path",
        "LTCLI_REPORT_TITLE": "report_title",
        "LTCLI_OUTPUT_FORMAT": "output_format",
        "LTCLI_MAX_FILE_MB": "max_file_mb",
        "LTCLI_FOLLOW_SYMLINKS": "follow_symlinks",
        "LTCLI_IGNORE_PATTERNS": "ignore_patterns",
        "LTCLI_PRODUCT_CODE": "product_code",
    }
    for env_key, field_name in env_bindings.items():
        if env_key in env_map and env_map[env_key] != "":
            raw_val: Any = env_map[env_key]
            if field_name == "ignore_patterns":
                raw_val = [item.strip() for item in str(raw_val).split(",") if item.strip()]
            merged[field_name] = raw_val
            provenance[field_name] = f"env:{env_key}"

    # Layer 4: Explicit CLI overrides
    if cli_overrides:
        for key, value in cli_overrides.items():
            if key in DEFAULT_CONFIG_VALUES and value is not None:
                merged[key] = value
                provenance[key] = "cli_flag"

    # Normalize & validate types
    output_format = str(merged["output_format"]).strip().lower()
    if output_format not in ("text", "json"):
        raise ConfigError(f"output_format must be 'text' or 'json', got {output_format!r}")

    max_file_mb = _parse_positive_int(merged["max_file_mb"], "max_file_mb")
    follow_symlinks = _parse_bool(merged["follow_symlinks"], "follow_symlinks")

    raw_patterns = merged["ignore_patterns"]
    if isinstance(raw_patterns, str):
        patterns = tuple(p.strip() for p in raw_patterns.split(",") if p.strip())
    elif isinstance(raw_patterns, (list, tuple)):
        patterns = tuple(str(p).strip() for p in raw_patterns if str(p).strip())
    else:
        raise ConfigError("ignore_patterns must be a list of glob strings")

    return ToolkitConfig(
        db_path=str(merged["db_path"]),
        report_title=str(merged["report_title"]),
        output_format=output_format,
        max_file_mb=max_file_mb,
        follow_symlinks=follow_symlinks,
        ignore_patterns=patterns,
        product_code=str(merged["product_code"]).strip(),
        provenance=provenance,
    )


def write_default_config_toml(target_path: Path, db_path: str = ".ltcli/ledger.sqlite3") -> Path:
    """Create a hardened POSIX 0600 starter TOML configuration file atomically."""
    content = (
        "# Zero-Dependency Python CLI Toolkit Configuration\n"
        "[toolkit]\n"
        f'db_path = "{db_path}"\n'
        'report_title = "Local-First CLI Workspace Diagnostics"\n'
        'output_format = "text"\n'
        "max_file_mb = 64\n"
        "follow_symlinks = false\n"
        'product_code = "LTCLI-PRO"\n'
        'ignore_patterns = [".git", ".git/*", "__pycache__", "*.pyc", ".ltcli", ".ltcli/*"]\n'
    )
    return atomic_write_text(target_path, content, mode=0o600)


# ---------------------------------------------------------------------------
# Layer 4: Embedded sqlite3 Engineering (WAL + STRICT + Forward Migrations)
# ---------------------------------------------------------------------------

MIGRATIONS: tuple[tuple[int, str, str], ...] = (
    (
        1,
        "create_scan_runs_and_file_artifacts",
        """
        CREATE TABLE IF NOT EXISTS scan_runs (
            run_id INTEGER PRIMARY KEY AUTOINCREMENT,
            root_path TEXT NOT NULL,
            scanned_at_utc TEXT NOT NULL,
            file_count INTEGER NOT NULL,
            total_bytes INTEGER NOT NULL,
            tree_digest TEXT NOT NULL
        ) STRICT;

        CREATE TABLE IF NOT EXISTS file_artifacts (
            artifact_id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL,
            rel_path TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            sha256_hex TEXT NOT NULL,
            ext TEXT NOT NULL,
            mtime_ns INTEGER NOT NULL,
            FOREIGN KEY (run_id) REFERENCES scan_runs(run_id) ON DELETE CASCADE
        ) STRICT;

        CREATE INDEX IF NOT EXISTS idx_file_artifacts_run_path
            ON file_artifacts(run_id, rel_path);
        """,
    ),
    (
        2,
        "create_audit_events",
        """
        CREATE TABLE IF NOT EXISTS audit_events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            occurred_at_utc TEXT NOT NULL,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            summary TEXT NOT NULL,
            payload_json TEXT NOT NULL
        ) STRICT;

        CREATE INDEX IF NOT EXISTS idx_audit_events_category
            ON audit_events(category, occurred_at_utc);
        """,
    ),
    (
        3,
        "create_entitlement_cache",
        """
        CREATE TABLE IF NOT EXISTS entitlement_cache (
            product_code TEXT PRIMARY KEY,
            holder_email TEXT NOT NULL,
            tier TEXT NOT NULL,
            verified_at_utc TEXT NOT NULL,
            expires_at_epoch INTEGER NOT NULL,
            envelope_digest TEXT NOT NULL
        ) STRICT;
        """,
    ),
)


@dataclass(frozen=True)
class FileRecord:
    rel_path: str
    size_bytes: int
    sha256_hex: str
    ext: str
    mtime_ns: int


@dataclass(frozen=True)
class SnapshotDelta:
    added: tuple[str, ...]
    modified: tuple[str, ...]
    removed: tuple[str, ...]
    unchanged: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "added": list(self.added),
            "modified": list(self.modified),
            "removed": list(self.removed),
            "unchanged": self.unchanged,
        }


class LedgerStore:
    """Crash-safe SQLite WAL storage engine with forward-only STRICT migrations."""

    def __init__(self, db_path: Path, clock: Clock | None = None) -> None:
        self.db_path = Path(db_path)
        self.clock = clock if clock is not None else Clock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = self._open_connection()
        self.apply_migrations()
        if os.name == "posix" and self.db_path.exists():
            os.chmod(self.db_path, 0o600)

    def _open_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None  # type: ignore[assignment]

    def __enter__(self) -> LedgerStore:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def apply_migrations(self) -> list[int]:
        """Apply any unapplied forward migrations idempotently inside transactions."""
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at_utc TEXT NOT NULL
            ) STRICT;
            """
        )
        applied_rows = self._conn.execute("SELECT version FROM schema_migrations").fetchall()
        applied_versions = {int(row["version"]) for row in applied_rows}
        newly_applied: list[int] = []

        for version, name, ddl in MIGRATIONS:
            if version in applied_versions:
                continue
            with self._conn:
                self._conn.executescript(ddl)
                self._conn.execute(
                    "INSERT INTO schema_migrations(version, name, applied_at_utc) VALUES (?, ?, ?)",
                    (version, name, self.clock.now_iso()),
                )
            newly_applied.append(version)
        return newly_applied

    def schema_version(self) -> int:
        row = self._conn.execute(
            "SELECT COALESCE(MAX(version), 0) AS ver FROM schema_migrations"
        ).fetchone()
        return int(row["ver"]) if row is not None else 0

    def journal_mode(self) -> str:
        row = self._conn.execute("PRAGMA journal_mode;").fetchone()
        return str(row[0]).lower() if row is not None else "unknown"

    def integrity_ok(self) -> bool:
        row = self._conn.execute("PRAGMA integrity_check;").fetchone()
        return bool(row is not None and str(row[0]).lower() == "ok")

    def checkpoint_truncate(self) -> tuple[int, int, int]:
        row = self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
        return (int(row[0]), int(row[1]), int(row[2]))

    def record_scan(
        self,
        root_path: str,
        records: Sequence[FileRecord],
        tree_digest: str,
    ) -> int:
        total_bytes = sum(r.size_bytes for r in records)
        now_iso = self.clock.now_iso()
        with self._conn:
            cursor = self._conn.execute(
                """
                INSERT INTO scan_runs(root_path, scanned_at_utc, file_count, total_bytes, tree_digest)
                VALUES (?, ?, ?, ?, ?)
                """,
                (root_path, now_iso, len(records), total_bytes, tree_digest),
            )
            run_id = int(cursor.lastrowid)
            self._conn.executemany(
                """
                INSERT INTO file_artifacts(run_id, rel_path, size_bytes, sha256_hex, ext, mtime_ns)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (run_id, r.rel_path, r.size_bytes, r.sha256_hex, r.ext, r.mtime_ns)
                    for r in records
                ],
            )
            self._conn.execute(
                """
                INSERT INTO audit_events(occurred_at_utc, category, severity, summary, payload_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    now_iso,
                    "scan",
                    "info",
                    f"Scanned {len(records)} files ({total_bytes} bytes)",
                    json.dumps({"run_id": run_id, "tree_digest": tree_digest}, sort_keys=True),
                ),
            )
        return run_id

    def get_latest_runs(self, limit: int = 10) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT run_id, root_path, scanned_at_utc, file_count, total_bytes, tree_digest
            FROM scan_runs
            ORDER BY run_id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]

    def get_run_artifacts(self, run_id: int) -> dict[str, FileRecord]:
        rows = self._conn.execute(
            """
            SELECT rel_path, size_bytes, sha256_hex, ext, mtime_ns
            FROM file_artifacts
            WHERE run_id = ?
            ORDER BY rel_path ASC
            """,
            (run_id,),
        ).fetchall()
        return {
            str(r["rel_path"]): FileRecord(
                rel_path=str(r["rel_path"]),
                size_bytes=int(r["size_bytes"]),
                sha256_hex=str(r["sha256_hex"]),
                ext=str(r["ext"]),
                mtime_ns=int(r["mtime_ns"]),
            )
            for r in rows
        }

    def get_extension_breakdown(self, run_id: int) -> list[tuple[str, int, int]]:
        rows = self._conn.execute(
            """
            SELECT ext, COUNT(*) AS file_count, SUM(size_bytes) AS total_bytes
            FROM file_artifacts
            WHERE run_id = ?
            GROUP BY ext
            ORDER BY total_bytes DESC, ext ASC
            """,
            (run_id,),
        ).fetchall()
        return [(str(r["ext"]), int(r["file_count"]), int(r["total_bytes"])) for r in rows]

    def log_audit_event(
        self,
        category: str,
        severity: str,
        summary: str,
        payload: Mapping[str, Any] | None = None,
    ) -> int:
        with self._conn:
            cursor = self._conn.execute(
                """
                INSERT INTO audit_events(occurred_at_utc, category, severity, summary, payload_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    self.clock.now_iso(),
                    category,
                    severity,
                    summary,
                    json.dumps(dict(payload or {}), sort_keys=True),
                ),
            )
            return int(cursor.lastrowid)

    def list_audit_events(self, limit: int = 20) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT event_id, occurred_at_utc, category, severity, summary, payload_json
            FROM audit_events
            ORDER BY event_id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]

    def cache_entitlement(
        self,
        product_code: str,
        holder_email: str,
        tier: str,
        expires_at_epoch: int,
        envelope_digest: str,
    ) -> None:
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO entitlement_cache(
                    product_code, holder_email, tier, verified_at_utc, expires_at_epoch, envelope_digest
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(product_code) DO UPDATE SET
                    holder_email=excluded.holder_email,
                    tier=excluded.tier,
                    verified_at_utc=excluded.verified_at_utc,
                    expires_at_epoch=excluded.expires_at_epoch,
                    envelope_digest=excluded.envelope_digest
                """,
                (
                    product_code,
                    holder_email,
                    tier,
                    self.clock.now_iso(),
                    expires_at_epoch,
                    envelope_digest,
                ),
            )


# ---------------------------------------------------------------------------
# Layer 5: High-Throughput Streaming SHA-256 File Pipeline & Delta Engine
# ---------------------------------------------------------------------------


def hash_file_sha256(path: Path, chunk_size: int = CHUNK_SIZE_BYTES) -> str:
    """Compute SHA-256 hex digest using bounded-memory streaming reads."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _matches_any_pattern(rel_posix: str, name: str, patterns: Sequence[str]) -> bool:
    for pattern in patterns:
        if fnmatch.fnmatch(rel_posix, pattern) or fnmatch.fnmatch(name, pattern):
            return True
    return False


def scan_directory(
    root_dir: Path,
    ignore_patterns: Sequence[str] = DEFAULT_CONFIG_VALUES["ignore_patterns"],
    follow_symlinks: bool = False,
    max_file_mb: int = 64,
) -> tuple[list[FileRecord], str]:
    """Deterministically scan a directory tree and return sorted FileRecords + tree SHA-256."""
    root = Path(root_dir).resolve()
    if not root.exists() or not root.is_dir():
        raise StorageError(f"Scan target is not an existing directory: {root_dir}")

    max_bytes = max_file_mb * 1024 * 1024
    records: list[FileRecord] = []

    for current_dir, dirnames, filenames in os.walk(root, followlinks=follow_symlinks):
        current_path = Path(current_dir)
        rel_dir = current_path.relative_to(root).as_posix()

        # Prune ignored or symlinked directories deterministically in-place.
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            candidate = current_path / dname
            rel_candidate = dname if rel_dir == "." else f"{rel_dir}/{dname}"
            if not follow_symlinks and candidate.is_symlink():
                continue
            if _matches_any_pattern(rel_candidate, dname, ignore_patterns):
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = current_path / fname
            rel_posix = fname if rel_dir == "." else f"{rel_dir}/{fname}"
            if not follow_symlinks and fpath.is_symlink():
                continue
            if _matches_any_pattern(rel_posix, fname, ignore_patterns):
                continue
            try:
                st = fpath.stat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_size > max_bytes:
                continue
            ext = fpath.suffix.lower() or "(no-ext)"
            records.append(
                FileRecord(
                    rel_path=rel_posix,
                    size_bytes=int(st.st_size),
                    sha256_hex=hash_file_sha256(fpath),
                    ext=ext,
                    mtime_ns=int(st.st_mtime_ns),
                )
            )

    records.sort(key=lambda r: r.rel_path)

    tree_hasher = hashlib.sha256()
    for rec in records:
        tree_hasher.update(f"{rec.rel_path}\t{rec.size_bytes}\t{rec.sha256_hex}\n".encode("utf-8"))
    return records, tree_hasher.hexdigest()


def diff_snapshots(
    previous: Mapping[str, FileRecord],
    current: Mapping[str, FileRecord],
) -> SnapshotDelta:
    """Compute deterministic added, modified, removed, and unchanged counts."""
    prev_keys = set(previous.keys())
    curr_keys = set(current.keys())

    added = tuple(sorted(curr_keys - prev_keys))
    removed = tuple(sorted(prev_keys - curr_keys))
    modified_list: list[str] = []
    unchanged = 0

    for key in sorted(prev_keys & curr_keys):
        if previous[key].sha256_hex != current[key].sha256_hex:
            modified_list.append(key)
        else:
            unchanged += 1

    return SnapshotDelta(
        added=added,
        modified=tuple(modified_list),
        removed=removed,
        unchanged=unchanged,
    )


# ---------------------------------------------------------------------------
# Layer 6: Self-Contained HTML5 & Inline XML-Valid SVG Diagnostic Reports
# ---------------------------------------------------------------------------


def render_distribution_svg(
    breakdown: Sequence[tuple[str, int, int]],
    width: int = 680,
) -> str:
    """Render an XML-valid horizontal bar chart SVG of byte share by file extension."""
    rows = list(breakdown[:8])
    row_height = 34
    top_pad = 44
    bottom_pad = 22
    height = max(140, top_pad + len(rows) * row_height + bottom_pad)
    max_bytes = max((item[2] for item in rows), default=1) or 1
    bar_max_w = width - 270

    palette = ("#2563EB", "#0EA5E9", "#10B981", "#F59E0B", "#8B5CF6", "#EC4899", "#14B8A6", "#64748B")
    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="{width}" height="{height}" role="img" aria-label="Storage distribution by file extension">',
        f'<rect x="0" y="0" width="{width}" height="{height}" rx="10" fill="#0F172A"/>',
        '<text x="20" y="28" fill="#F8FAFC" font-family="ui-sans-serif, system-ui, sans-serif" '
        'font-size="14" font-weight="700">Storage Distribution by File Extension (Bytes)</text>',
    ]

    if not rows:
        parts.append(
            '<text x="20" y="80" fill="#94A3B8" font-family="ui-monospace, monospace" '
            'font-size="13">No file artifacts recorded yet.</text>'
        )
    else:
        for idx, (ext, count, size_bytes) in enumerate(rows):
            y = top_pad + idx * row_height
            bar_w = max(4, int(round((size_bytes / max_bytes) * bar_max_w)))
            color = palette[idx % len(palette)]
            safe_ext = html.escape(ext, quote=True)
            label_text = html.escape(f"{size_bytes:,} B ({count})", quote=True)
            parts.append(
                f'<text x="20" y="{y + 18}" fill="#E2E8F0" font-family="ui-monospace, monospace" '
                f'font-size="12">{safe_ext}</text>'
            )
            parts.append(
                f'<rect x="115" y="{y + 5}" width="{bar_max_w}" height="18" rx="4" fill="#1E293B"/>'
            )
            parts.append(
                f'<rect x="115" y="{y + 5}" width="{bar_w}" height="18" rx="4" fill="{color}"/>'
            )
            parts.append(
                f'<text x="{125 + bar_max_w}" y="{y + 18}" fill="#CBD5E1" '
                f'font-family="ui-monospace, monospace" font-size="11">{label_text}</text>'
            )

    parts.append("</svg>")
    return "\n".join(parts)


def render_run_trend_svg(runs: Sequence[Mapping[str, Any]], width: int = 680, height: int = 210) -> str:
    """Render an XML-valid inline SVG trend polyline of scanned file counts over recent runs."""
    ordered = list(reversed(runs[:12]))
    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="{width}" height="{height}" role="img" aria-label="Recent scan file count trend">',
        f'<rect x="0" y="0" width="{width}" height="{height}" rx="10" fill="#0F172A"/>',
        '<text x="20" y="28" fill="#F8FAFC" font-family="ui-sans-serif, system-ui, sans-serif" '
        'font-size="14" font-weight="700">Recent Scan History (File Count Trend)</text>',
    ]

    plot_x0, plot_y0 = 56, 48
    plot_w, plot_h = width - 86, height - 86
    parts.append(
        f'<rect x="{plot_x0}" y="{plot_y0}" width="{plot_w}" height="{plot_h}" '
        f'fill="#111827" stroke="#334155" stroke-width="1"/>'
    )

    if not ordered:
        parts.append(
            '<text x="72" y="110" fill="#94A3B8" font-family="ui-monospace, monospace" '
            'font-size="13">No scan runs available.</text>'
        )
    else:
        max_files = max(int(r["file_count"]) for r in ordered) or 1
        step_x = plot_w / max(1, len(ordered) - 1) if len(ordered) > 1 else 0.0
        points: list[str] = []
        circles: list[str] = []
        for idx, run in enumerate(ordered):
            count = int(run["file_count"])
            cx = plot_x0 + (idx * step_x if len(ordered) > 1 else plot_w / 2.0)
            cy = plot_y0 + plot_h - ((count / max_files) * (plot_h - 18)) - 8
            points.append(f"{cx:.1f},{cy:.1f}")
            circles.append(
                f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="4" fill="#38BDF8" stroke="#0F172A" stroke-width="1.5"/>'
            )
            run_label = html.escape(f"#{run['run_id']}", quote=True)
            circles.append(
                f'<text x="{cx:.1f}" y="{plot_y0 + plot_h + 18}" text-anchor="middle" '
                f'fill="#94A3B8" font-family="ui-monospace, monospace" font-size="10">{run_label}</text>'
            )
        if len(points) >= 2:
            parts.append(
                f'<polyline fill="none" stroke="#38BDF8" stroke-width="2.5" points="{" ".join(points)}"/>'
            )
        parts.extend(circles)
        parts.append(
            f'<text x="{plot_x0 - 8}" y="{plot_y0 + 12}" text-anchor="end" fill="#94A3B8" '
            f'font-family="ui-monospace, monospace" font-size="10">{max_files}</text>'
        )
        parts.append(
            f'<text x="{plot_x0 - 8}" y="{plot_y0 + plot_h}" text-anchor="end" fill="#94A3B8" '
            f'font-family="ui-monospace, monospace" font-size="10">0</text>'
        )

    parts.append("</svg>")
    return "\n".join(parts)


def build_diagnostic_html_report(
    title: str,
    runs: Sequence[Mapping[str, Any]],
    breakdown: Sequence[tuple[str, int, int]],
    audit_events: Sequence[Mapping[str, Any]],
    generated_at_utc: str,
) -> str:
    """Generate a single-file, zero-CDN, XSS-safe HTML5 diagnostic report."""
    safe_title = html.escape(title, quote=True)
    safe_generated = html.escape(generated_at_utc, quote=True)
    latest = runs[0] if runs else None

    latest_files = f"{int(latest['file_count']):,}" if latest else "0"
    latest_bytes = f"{int(latest['total_bytes']):,} B" if latest else "0 B"
    latest_digest = html.escape(str(latest["tree_digest"])[:16], quote=True) if latest else "n/a"
    total_runs = str(len(runs))

    dist_svg = render_distribution_svg(breakdown)
    trend_svg = render_run_trend_svg(runs)

    event_rows_html: list[str] = []
    for ev in audit_events[:15]:
        event_rows_html.append(
            "<tr>"
            f"<td>{html.escape(str(ev['occurred_at_utc']), quote=True)}</td>"
            f"<td><span class=\"pill\">{html.escape(str(ev['category']), quote=True)}</span></td>"
            f"<td>{html.escape(str(ev['severity']), quote=True)}</td>"
            f"<td>{html.escape(str(ev['summary']), quote=True)}</td>"
            "</tr>"
        )
    if not event_rows_html:
        event_rows_html.append('<tr><td colspan="4">No audit events recorded.</td></tr>')

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{safe_title}</title>
<style>
  :root {{
    color-scheme: dark;
    --bg: #020617;
    --card: #0F172A;
    --border: #1E293B;
    --text: #F8FAFC;
    --muted: #94A3B8;
    --accent: #38BDF8;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 28px; background: var(--bg); color: var(--text);
    font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; line-height: 1.5;
  }}
  .wrap {{ max-width: 980px; margin: 0 auto; }}
  header {{ display: flex; justify-content: space-between; align-items: baseline; border-bottom: 1px solid var(--border); padding-bottom: 14px; margin-bottom: 22px; }}
  h1 {{ margin: 0; font-size: 1.45rem; }}
  .meta {{ color: var(--muted); font-size: 0.85rem; font-family: ui-monospace, monospace; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 14px; margin-bottom: 22px; }}
  .kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }}
  .kpi .label {{ color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; }}
  .kpi .val {{ font-size: 1.35rem; font-weight: 700; margin-top: 6px; font-family: ui-monospace, monospace; color: var(--accent); }}
  .charts {{ display: grid; grid-template-columns: 1fr; gap: 16px; margin-bottom: 24px; }}
  .chart-box {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 12px; overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); font-size: 0.88rem; }}
  th {{ color: var(--muted); font-weight: 600; background: #111827; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; background: #1E293B; color: #38BDF8; font-family: ui-monospace, monospace; font-size: 0.78rem; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>{safe_title}</h1>
    <div class="meta">Generated {safe_generated} | Engine v{ENGINE_VERSION}</div>
  </header>
  <section class="kpi-grid">
    <div class="kpi"><div class="label">Latest Scan Files</div><div class="val">{latest_files}</div></div>
    <div class="kpi"><div class="label">Latest Total Bytes</div><div class="val">{latest_bytes}</div></div>
    <div class="kpi"><div class="label">Tree SHA-256 Prefix</div><div class="val">{latest_digest}</div></div>
    <div class="kpi"><div class="label">Recorded Runs</div><div class="val">{total_runs}</div></div>
  </section>
  <section class="charts">
    <div class="chart-box">{dist_svg}</div>
    <div class="chart-box">{trend_svg}</div>
  </section>
  <section>
    <h2>Recent Audit Ledger</h2>
    <table>
      <thead><tr><th>Timestamp (UTC)</th><th>Category</th><th>Severity</th><th>Summary</th></tr></thead>
      <tbody>{"".join(event_rows_html)}</tbody>
    </table>
  </section>
</div>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Layer 7: Offline-First Commercial Licensing (Signed Entitlement Envelopes)
# ---------------------------------------------------------------------------


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    try:
        return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))
    except Exception as exc:
        raise EntitlementError("Malformed base64url segment in entitlement envelope") from exc


@dataclass(frozen=True)
class EntitlementClaims:
    product_code: str
    holder_email: str
    tier: str
    issued_at: int
    expires_at: int
    features: tuple[str, ...]
    seat_count: int = 1
    envelope_id: str = ""

    def has_feature(self, feature: str) -> bool:
        return feature in self.features

    def meets_tier(self, required_tier: str) -> bool:
        if required_tier not in TIER_RANK:
            raise EntitlementError(f"Unknown required tier: {required_tier!r}")
        return TIER_RANK.get(self.tier, -1) >= TIER_RANK[required_tier]

    def to_dict(self) -> dict[str, Any]:
        return {
            "product_code": self.product_code,
            "holder_email": self.holder_email,
            "tier": self.tier,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "features": list(self.features),
            "seat_count": self.seat_count,
            "envelope_id": self.envelope_id,
        }


def issue_entitlement_envelope(
    signing_material: bytes | str,
    product_code: str,
    holder_email: str,
    tier: str,
    issued_at: int,
    valid_days: int = 365,
    features: Sequence[str] | None = None,
    seat_count: int = 1,
    envelope_id: str | None = None,
) -> str:
    """Issue a tamper-evident offline commercial entitlement envelope (LS1.<payload>.<mac>)."""
    norm_tier = tier.strip().lower()
    if norm_tier not in TIER_RANK:
        raise EntitlementError(f"Unsupported license tier: {tier!r}")
    if not holder_email or "@" not in holder_email:
        raise EntitlementError("holder_email must be a valid email address")
    if valid_days <= 0:
        raise EntitlementError("valid_days must be positive")
    if seat_count <= 0:
        raise EntitlementError("seat_count must be positive")

    material_bytes = (
        signing_material.encode("utf-8") if isinstance(signing_material, str) else bytes(signing_material)
    )
    if len(material_bytes) < 16:
        raise EntitlementError("signing_material must be at least 16 bytes")

    effective_features = (
        tuple(sorted({f.strip().lower() for f in features if f.strip()}))
        if features is not None
        else TIER_DEFAULT_FEATURES[norm_tier]
    )
    expires_at = int(issued_at) + int(valid_days) * 86400
    eid = envelope_id or hashlib.sha256(
        f"{product_code}:{holder_email}:{issued_at}:{norm_tier}".encode("utf-8")
    ).hexdigest()[:16]

    payload = {
        "v": 1,
        "product_code": product_code.strip(),
        "holder_email": holder_email.strip().lower(),
        "tier": norm_tier,
        "issued_at": int(issued_at),
        "expires_at": expires_at,
        "features": list(effective_features),
        "seat_count": int(seat_count),
        "envelope_id": eid,
    }
    canonical_json = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_b64 = _b64url_encode(canonical_json)
    signing_input = f"{ENTITLEMENT_PREFIX}.{payload_b64}".encode("ascii")
    mac = hmac.new(material_bytes, signing_input, hashlib.sha256).digest()
    mac_b64 = _b64url_encode(mac)
    return f"{ENTITLEMENT_PREFIX}.{payload_b64}.{mac_b64}"


def verify_entitlement_envelope(
    envelope: str,
    signing_material: bytes | str,
    expected_product_code: str,
    now_epoch: int,
    required_tier: str | None = None,
    required_feature: str | None = None,
) -> EntitlementClaims:
    """Verify HMAC-SHA256 integrity, product binding, time window, and tier/feature gates."""
    parts = envelope.strip().split(".")
    if len(parts) != 3:
        raise EntitlementError("Entitlement envelope must have exactly three dot-separated parts")
    prefix, payload_b64, provided_mac_b64 = parts
    if prefix != ENTITLEMENT_PREFIX:
        raise EntitlementError(f"Unsupported entitlement prefix: {prefix!r}")

    material_bytes = (
        signing_material.encode("utf-8") if isinstance(signing_material, str) else bytes(signing_material)
    )
    signing_input = f"{prefix}.{payload_b64}".encode("ascii")
    expected_mac = hmac.new(material_bytes, signing_input, hashlib.sha256).digest()
    provided_mac = _b64url_decode(provided_mac_b64)

    if not hmac.compare_digest(expected_mac, provided_mac):
        raise EntitlementError("Entitlement signature verification failed (tampered or wrong material)")

    try:
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise EntitlementError("Entitlement payload is not valid UTF-8 JSON") from exc

    if not isinstance(payload, dict) or payload.get("v") != 1:
        raise EntitlementError("Unsupported entitlement payload schema version")

    product_code = str(payload.get("product_code", ""))
    if product_code != expected_product_code:
        raise EntitlementError(
            f"Entitlement product mismatch: expected {expected_product_code!r}, got {product_code!r}"
        )

    issued_at = int(payload.get("issued_at", 0))
    expires_at = int(payload.get("expires_at", 0))
    if now_epoch < issued_at:
        raise EntitlementError("Entitlement is not yet valid (clock precedes issued_at)")
    if now_epoch > expires_at:
        raise EntitlementError("Entitlement has expired")

    tier = str(payload.get("tier", "")).lower()
    if tier not in TIER_RANK:
        raise EntitlementError(f"Invalid tier inside entitlement: {tier!r}")

    features = tuple(str(f) for f in payload.get("features", ()))
    claims = EntitlementClaims(
        product_code=product_code,
        holder_email=str(payload.get("holder_email", "")),
        tier=tier,
        issued_at=issued_at,
        expires_at=expires_at,
        features=features,
        seat_count=int(payload.get("seat_count", 1)),
        envelope_id=str(payload.get("envelope_id", "")),
    )

    if required_tier is not None and not claims.meets_tier(required_tier):
        raise EntitlementError(
            f"Entitlement tier {claims.tier!r} does not satisfy required tier {required_tier!r}"
        )
    if required_feature is not None and not claims.has_feature(required_feature):
        raise EntitlementError(
            f"Entitlement does not unlock required feature {required_feature!r}"
        )

    return claims


# ---------------------------------------------------------------------------
# Layer 8: Reproducible Zero-Bytecode Single-File zipapp Packager
# ---------------------------------------------------------------------------


def build_reproducible_zipapp(
    source_dir: Path,
    output_pyz: Path,
    main_spec: str,
    interpreter: str = "/usr/bin/env python3",
) -> dict[str, Any]:
    """Package source_dir into a deterministic, zero-bytecode executable .pyz archive."""
    src = Path(source_dir).resolve()
    if not src.exists() or not src.is_dir():
        raise StorageError(f"Source directory does not exist: {source_dir}")
    if ":" not in main_spec:
        raise ConfigError(f"main_spec must have 'module:callable' form, got {main_spec!r}")

    mod_name, func_name = main_spec.split(":", 1)
    entry_code = (
        "# -*- coding: utf-8 -*-\n"
        f"import {mod_name}\n"
        "import sys\n"
        f"if __name__ == '__main__':\n"
        f"    sys.exit({mod_name}.{func_name}())\n"
    ).encode("utf-8")

    # Collect clean source files in strict lexicographic order; exclude bytecode artifacts.
    file_entries: list[tuple[str, bytes]] = []
    for current_dir, dirnames, filenames in os.walk(src):
        dirnames[:] = sorted(
            d for d in dirnames if d not in ("__pycache__", ".git", ".pytest_cache", ".mypy_cache")
        )
        for fname in sorted(filenames):
            if fname.endswith((".pyc", ".pyo")) or fname.startswith(".DS_Store"):
                continue
            fpath = Path(current_dir) / fname
            if not fpath.is_file():
                continue
            arcname = fpath.relative_to(src).as_posix()
            if arcname == "__main__.py":
                continue
            file_entries.append((arcname, fpath.read_bytes()))

    file_entries.sort(key=lambda item: item[0])

    buf = io.BytesIO()
    shebang = f"#!{interpreter}\n".encode("utf-8")
    buf.write(shebang)

    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for arcname, raw_bytes in file_entries:
            zi = zipfile.ZipInfo(filename=arcname, date_time=REPRODUCIBLE_ZIP_DT)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, raw_bytes)

        main_zi = zipfile.ZipInfo(filename="__main__.py", date_time=REPRODUCIBLE_ZIP_DT)
        main_zi.compress_type = zipfile.ZIP_DEFLATED
        main_zi.external_attr = 0o644 << 16
        zf.writestr(main_zi, entry_code)

    bundle_bytes = buf.getvalue()
    atomic_write_bytes(output_pyz, bundle_bytes, mode=0o755)
    sha256_hex = hashlib.sha256(bundle_bytes).hexdigest()

    return {
        "output_path": str(output_pyz),
        "file_count": len(file_entries) + 1,
        "size_bytes": len(bundle_bytes),
        "sha256_hex": sha256_hex,
        "main_spec": main_spec,
    }


# ---------------------------------------------------------------------------
# Layer 9: Composable argparse Subcommand Tree & CLI Dispatch
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ltcli",
        description="Zero-Dependency Python CLI Architecture Reference Toolkit.",
    )
    parser.add_argument("--version", action="version", version=f"ltcli {ENGINE_VERSION}")
    parser.add_argument("--config", type=Path, default=None, help="Path to TOML or JSON config file")
    parser.add_argument("--db", type=str, default=None, help="Override SQLite ledger database path")
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=("text", "json"),
        default=None,
        help="Output stream format (text or json)",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress stderr diagnostic notes")

    subparsers = parser.add_subparsers(dest="command", required=True)

    # init
    p_init = subparsers.add_parser("init", help="Initialize workspace config (0600) and SQLite WAL ledger")
    p_init.add_argument("--config-out", type=Path, default=Path("ltcli.toml"), help="Output TOML config path")

    # config inspect
    p_cfg = subparsers.add_parser("config", help="Inspect effective layered configuration")
    cfg_sub = p_cfg.add_subparsers(dest="config_action", required=True)
    cfg_sub.add_parser("inspect", help="Show merged configuration values and layer provenance")

    # scan
    p_scan = subparsers.add_parser("scan", help="Scan directory tree, compute SHA-256 hashes, and record delta")
    p_scan.add_argument("target_dir", type=Path, help="Directory to scan")

    # report
    p_report = subparsers.add_parser("report", help="Generate self-contained HTML5 + inline SVG report")
    p_report.add_argument("--out", type=Path, required=True, help="Destination HTML file path")
    p_report.add_argument("--title", type=str, default=None, help="Override report title")

    # license issue / verify
    p_lic = subparsers.add_parser("license", help="Issue or verify offline commercial entitlement envelopes")
    lic_sub = p_lic.add_subparsers(dest="license_action", required=True)

    p_lic_issue = lic_sub.add_parser("issue", help="Sign an offline commercial entitlement envelope")
    p_lic_issue.add_argument("--holder", required=True, help="Licensed customer email")
    p_lic_issue.add_argument("--tier", required=True, choices=tuple(TIER_RANK.keys()))
    p_lic_issue.add_argument("--days", type=int, default=365, help="Validity duration in days")
    p_lic_issue.add_argument("--seats", type=int, default=1, help="Authorized seat count")
    p_lic_issue.add_argument("--material-env", default="LTCLI_SIGNING_MATERIAL", help="Env var holding signing material")
    p_lic_issue.add_argument("--now-epoch", type=int, default=None, help="Optional virtual epoch for deterministic issuance")

    p_lic_verify = lic_sub.add_parser("verify", help="Verify an offline entitlement envelope")
    p_lic_verify.add_argument("--envelope", required=True, help="Signed LS1.<payload>.<mac> envelope string")
    p_lic_verify.add_argument("--require-tier", default=None, choices=tuple(TIER_RANK.keys()))
    p_lic_verify.add_argument("--require-feature", default=None)
    p_lic_verify.add_argument("--material-env", default="LTCLI_SIGNING_MATERIAL", help="Env var holding signing material")
    p_lic_verify.add_argument("--now-epoch", type=int, default=None, help="Optional virtual epoch for deterministic verification")

    # bundle
    p_bundle = subparsers.add_parser("bundle", help="Build a reproducible zero-bytecode zipapp .pyz")
    p_bundle.add_argument("source_dir", type=Path, help="Source package directory")
    p_bundle.add_argument("--out", type=Path, required=True, help="Output .pyz file path")
    p_bundle.add_argument("--main", required=True, help="Entrypoint spec in module:callable form")

    # doctor
    subparsers.add_parser("doctor", help="Run environment, SQLite WAL, and POSIX permission diagnostics")

    return parser


def _cmd_init(args: argparse.Namespace, cfg: ToolkitConfig, renderer: OutputRenderer, clock: Clock) -> int:
    cfg_out = write_default_config_toml(args.config_out, db_path=cfg.db_path)
    with LedgerStore(Path(cfg.db_path), clock=clock) as store:
        ver = store.schema_version()
        jmode = store.journal_mode()
        store.log_audit_event("init", "info", "Initialized local workspace", {"config": str(cfg_out)})
    data = {
        "config_path": str(cfg_out),
        "db_path": cfg.db_path,
        "schema_version": ver,
        "journal_mode": jmode,
    }
    renderer.emit_result(
        "init",
        data,
        [
            f"Initialized config : {cfg_out} (mode 0600)",
            f"Initialized ledger : {cfg.db_path} (journal={jmode}, schema=v{ver})",
        ],
    )
    return int(ExitCode.OK)


def _cmd_config_inspect(cfg: ToolkitConfig, renderer: OutputRenderer) -> int:
    data = cfg.to_public_dict()
    lines = ["Effective Layered Configuration:"]
    for key in sorted(DEFAULT_CONFIG_VALUES.keys()):
        lines.append(f"  {key:18s} = {data[key]!r}  [{cfg.provenance.get(key, 'unknown')}]")
    renderer.emit_result("config.inspect", data, lines)
    return int(ExitCode.OK)


def _cmd_scan(args: argparse.Namespace, cfg: ToolkitConfig, renderer: OutputRenderer, clock: Clock) -> int:
    records, tree_digest = scan_directory(
        args.target_dir,
        ignore_patterns=cfg.ignore_patterns,
        follow_symlinks=cfg.follow_symlinks,
        max_file_mb=cfg.max_file_mb,
    )
    current_map = {r.rel_path: r for r in records}
    with LedgerStore(Path(cfg.db_path), clock=clock) as store:
        previous_runs = store.get_latest_runs(limit=1)
        prev_map = store.get_run_artifacts(int(previous_runs[0]["run_id"])) if previous_runs else {}
        delta = diff_snapshots(prev_map, current_map)
        run_id = store.record_scan(str(args.target_dir.resolve()), records, tree_digest)

    total_bytes = sum(r.size_bytes for r in records)
    data = {
        "run_id": run_id,
        "file_count": len(records),
        "total_bytes": total_bytes,
        "tree_digest": tree_digest,
        "delta": delta.to_dict(),
    }
    renderer.emit_result(
        "scan",
        data,
        [
            f"Scan Run #{run_id} completed",
            f"  Files      : {len(records)}",
            f"  Total Size : {total_bytes:,} bytes",
            f"  Tree SHA256: {tree_digest}",
            f"  Delta      : +{len(delta.added)} added, ~{len(delta.modified)} modified, -{len(delta.removed)} removed, ={delta.unchanged} unchanged",
        ],
    )
    return int(ExitCode.OK)


def _cmd_report(args: argparse.Namespace, cfg: ToolkitConfig, renderer: OutputRenderer, clock: Clock) -> int:
    with LedgerStore(Path(cfg.db_path), clock=clock) as store:
        runs = store.get_latest_runs(limit=12)
        breakdown = store.get_extension_breakdown(int(runs[0]["run_id"])) if runs else []
        events = store.list_audit_events(limit=15)
        report_title = args.title or cfg.report_title
        html_doc = build_diagnostic_html_report(
            title=report_title,
            runs=runs,
            breakdown=breakdown,
            audit_events=events,
            generated_at_utc=clock.now_iso(),
        )
        out_path = atomic_write_text(args.out, html_doc, mode=0o644)
        store.log_audit_event("report", "info", f"Rendered report to {out_path}", {"bytes": len(html_doc)})

    data = {
        "report_path": str(out_path),
        "bytes_written": len(html_doc.encode("utf-8")),
        "runs_included": len(runs),
    }
    renderer.emit_result(
        "report",
        data,
        [
            f"Generated self-contained HTML5 report: {out_path}",
            f"  Size : {data['bytes_written']:,} bytes ({len(runs)} runs summarized)",
        ],
    )
    return int(ExitCode.OK)


def _cmd_license(
    args: argparse.Namespace,
    cfg: ToolkitConfig,
    renderer: OutputRenderer,
    clock: Clock,
    env: Mapping[str, str],
) -> int:
    material = env.get(args.material_env, "")
    if not material:
        raise EntitlementError(
            f"Signing material environment variable {args.material_env!r} is not set"
        )
    now_epoch = args.now_epoch if args.now_epoch is not None else clock.now_epoch()

    if args.license_action == "issue":
        envelope = issue_entitlement_envelope(
            signing_material=material,
            product_code=cfg.product_code,
            holder_email=args.holder,
            tier=args.tier,
            issued_at=now_epoch,
            valid_days=args.days,
            seat_count=args.seats,
        )
        data = {
            "product_code": cfg.product_code,
            "holder_email": args.holder.strip().lower(),
            "tier": args.tier,
            "envelope": envelope,
        }
        renderer.emit_result(
            "license.issue",
            data,
            [
                f"Issued offline entitlement for {data['holder_email']} ({args.tier})",
                f"Envelope: {envelope}",
            ],
        )
        return int(ExitCode.OK)

    claims = verify_entitlement_envelope(
        envelope=args.envelope,
        signing_material=material,
        expected_product_code=cfg.product_code,
        now_epoch=now_epoch,
        required_tier=args.require_tier,
        required_feature=args.require_feature,
    )
    env_digest = hashlib.sha256(args.envelope.encode("utf-8")).hexdigest()
    with LedgerStore(Path(cfg.db_path), clock=clock) as store:
        store.cache_entitlement(
            claims.product_code,
            claims.holder_email,
            claims.tier,
            claims.expires_at,
            env_digest,
        )
        store.log_audit_event("license", "info", f"Verified {claims.tier} entitlement for {claims.holder_email}")

    data = claims.to_dict()
    renderer.emit_result(
        "license.verify",
        data,
        [
            f"Entitlement VERIFIED: {claims.product_code} [{claims.tier}]",
            f"  Holder   : {claims.holder_email} (seats={claims.seat_count})",
            f"  Features : {', '.join(claims.features)}",
        ],
    )
    return int(ExitCode.OK)


def _cmd_bundle(args: argparse.Namespace, renderer: OutputRenderer) -> int:
    result = build_reproducible_zipapp(args.source_dir, args.out, args.main)
    renderer.emit_result(
        "bundle",
        result,
        [
            f"Built reproducible zipapp: {result['output_path']}",
            f"  Files  : {result['file_count']}",
            f"  Size   : {result['size_bytes']:,} bytes",
            f"  SHA256 : {result['sha256_hex']}",
        ],
    )
    return int(ExitCode.OK)


def _cmd_doctor(args: argparse.Namespace, cfg: ToolkitConfig, renderer: OutputRenderer, clock: Clock) -> int:
    db_file = Path(cfg.db_path)
    db_exists = db_file.exists()
    db_ok = False
    journal_mode = "missing"
    schema_ver = 0
    db_mode_ok = True
    db_mode_oct = "n/a"

    if db_exists:
        db_mode_ok, actual_mode = check_posix_mode_strict(db_file, 0o600)
        db_mode_oct = oct(actual_mode)
        with LedgerStore(db_file, clock=clock) as store:
            db_ok = store.integrity_ok()
            journal_mode = store.journal_mode()
            schema_ver = store.schema_version()

    cfg_mode_ok = True
    cfg_mode_oct = "n/a"
    if args.config is not None and Path(args.config).exists():
        cfg_mode_ok, actual_cfg_mode = check_posix_mode_strict(Path(args.config), 0o600)
        cfg_mode_oct = oct(actual_cfg_mode)

    healthy = (not db_exists or (db_ok and journal_mode == "wal" and db_mode_ok)) and cfg_mode_ok
    data = {
        "engine_version": ENGINE_VERSION,
        "python_version": sys.version.split()[0],
        "sqlite_version": sqlite3.sqlite_version,
        "db_exists": db_exists,
        "db_integrity_ok": db_ok,
        "journal_mode": journal_mode,
        "schema_version": schema_ver,
        "db_mode_strict": db_mode_ok,
        "db_mode_octal": db_mode_oct,
        "config_mode_strict": cfg_mode_ok,
        "config_mode_octal": cfg_mode_oct,
        "healthy": healthy,
    }
    exit_code = ExitCode.OK if healthy else ExitCode.INTEGRITY_ERROR
    renderer.emit_result(
        "doctor",
        data,
        [
            f"Doctor Status : {'HEALTHY' if healthy else 'DEGRADED'}",
            f"  Python      : {data['python_version']} | SQLite {data['sqlite_version']}",
            f"  Ledger DB   : exists={db_exists}, integrity={db_ok}, journal={journal_mode}, schema=v{schema_ver}, mode={db_mode_oct}",
            f"  Config Mode : strict={cfg_mode_ok} ({cfg_mode_oct})",
        ],
        exit_code=exit_code,
    )
    return int(exit_code)


def run_cli(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    clock: Clock | None = None,
) -> int:
    """Testable top-level CLI entry point returning a deterministic POSIX exit code."""
    effective_env = env if env is not None else os.environ
    effective_clock = clock if clock is not None else Clock()
    out_stream = stdout if stdout is not None else sys.stdout
    err_stream = stderr if stderr is not None else sys.stderr
    parser = build_parser()

    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else int(ExitCode.USAGE_ERROR)

    pre_format = args.output_format or effective_env.get("LTCLI_OUTPUT_FORMAT", "text")
    if pre_format not in ("text", "json"):
        pre_format = "text"
    renderer = OutputRenderer(
        output_format=pre_format,
        stdout=out_stream,
        stderr=err_stream,
        clock=effective_clock,
        quiet=bool(getattr(args, "quiet", False)),
    )

    try:
        cfg = resolve_layered_config(
            config_path=args.config,
            env=effective_env,
            cli_overrides={
                "db_path": args.db,
                "output_format": args.output_format,
            },
        )
        renderer = OutputRenderer(
            output_format=cfg.output_format,
            stdout=out_stream,
            stderr=err_stream,
            clock=effective_clock,
            quiet=bool(args.quiet),
        )
        if args.command == "init":
            return _cmd_init(args, cfg, renderer, effective_clock)
        if args.command == "config" and args.config_action == "inspect":
            return _cmd_config_inspect(cfg, renderer)
        if args.command == "scan":
            return _cmd_scan(args, cfg, renderer, effective_clock)
        if args.command == "report":
            return _cmd_report(args, cfg, renderer, effective_clock)
        if args.command == "license":
            return _cmd_license(args, cfg, renderer, effective_clock, effective_env)
        if args.command == "bundle":
            return _cmd_bundle(args, renderer)
        if args.command == "doctor":
            return _cmd_doctor(args, cfg, renderer, effective_clock)
        raise ToolkitError(f"Unhandled command: {args.command}", ExitCode.USAGE_ERROR)
    except ToolkitError as exc:
        renderer.emit_error(getattr(args, "command", "cli"), exc.message, exc.exit_code)
        return int(exc.exit_code)
    except KeyboardInterrupt:
        renderer.emit_error(getattr(args, "command", "cli"), "Interrupted by user", ExitCode.INTERRUPTED)
        return int(ExitCode.INTERRUPTED)
    except Exception as exc:
        renderer.emit_error(getattr(args, "command", "cli"), str(exc), ExitCode.RUNTIME_ERROR)
        return int(ExitCode.RUNTIME_ERROR)


def main() -> int:
    return run_cli()


if __name__ == "__main__":
    sys.exit(main())
