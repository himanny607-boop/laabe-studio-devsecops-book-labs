#!/usr/bin/env python3
"""
SQLite WAL High-Throughput Engine Auditor & Concurrent Benchmark Harness (WAL-001..WAL-020).

Zero-dependency Python 3.11+ toolkit using only stdlib (`sqlite3`, `threading`, `time`,
`statistics`, `pathlib`, `json`, `math`, `re`).

Capabilities:
  1. Live SQLite PRAGMA & Storage Header Auditor (WAL-001..WAL-010)
  2. WAL File Growth, Checkpoint Starvation & Snapshot Pinning Analyzer (WAL-011..WAL-013)
  3. Live EXPLAIN QUERY PLAN & DDL Schema Optimizer (WAL-014..WAL-018)
  4. Real Multi-Threaded Concurrent Read-Pool + Serialized Single-Writer Benchmark Harness
     with exact p50 / p95 / p99 / p99.9 latency percentiles and SQLITE_BUSY detection (WAL-019..WAL-020)

Companion tool for Book122 (tool_87, tool_88, LS-57).
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sqlite3
import statistics
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from http3_quic_edge_auditor import AuditFinding, RuleSpec


WAL_RULE_SPECS: dict[str, RuleSpec] = {
    "WAL-001": RuleSpec(
        rule_id="WAL-001",
        title="SQLite Journal Mode Not Set to WAL",
        severity="CRITICAL",
        rfc_ref="SQLite WAL Specification §2",
        description="High-concurrency edge databases must run in journal_mode=WAL to allow non-blocking concurrent readers.",
        remediation="Execute PRAGMA journal_mode=WAL; during database initialization.",
    ),
    "WAL-002": RuleSpec(
        rule_id="WAL-002",
        title="SQLite synchronous Mode Misconfigured for WAL",
        severity="HIGH",
        rfc_ref="SQLite PRAGMA synchronous & WAL Durability",
        description="synchronous=OFF risks database corruption on OS crash; synchronous=FULL/EXTRA adds unnecessary fsync latency under WAL.",
        remediation="Set PRAGMA synchronous=NORMAL (1) for WAL workloads (never OFF=0).",
    ),
    "WAL-003": RuleSpec(
        rule_id="WAL-003",
        title="busy_timeout Disabled or Outside Safe Window",
        severity="HIGH",
        rfc_ref="SQLite File Locking & SQLITE_BUSY Handling",
        description="A zero or tiny busy_timeout triggers immediate SQLITE_BUSY failures under brief single-writer bursts.",
        remediation="Configure PRAGMA busy_timeout=5000 (within [2000, 30000] ms).",
    ),
    "WAL-004": RuleSpec(
        rule_id="WAL-004",
        title="SQLite Page Cache (cache_size) Undersized or Unbounded",
        severity="MEDIUM",
        rfc_ref="SQLite PRAGMA cache_size",
        description="The default 2 MiB cache (-2000) causes hot B-tree page thrashing under high read throughput.",
        remediation="Set PRAGMA cache_size=-65536 (64 MiB) within [16 MiB, 1024 MiB].",
    ),
    "WAL-005": RuleSpec(
        rule_id="WAL-005",
        title="Memory-Mapped I/O (mmap_size) Disabled or Oversized",
        severity="MEDIUM",
        rfc_ref="SQLite Memory-Mapped I/O",
        description="Enabling mmap_size eliminates pread() syscall overhead on hot B-tree pages.",
        remediation="Set PRAGMA mmap_size=268435456 (256 MiB) within [64 MiB, 32 GiB].",
    ),
    "WAL-006": RuleSpec(
        rule_id="WAL-006",
        title="temp_store Not Configured to MEMORY",
        severity="MEDIUM",
        rfc_ref="SQLite PRAGMA temp_store",
        description="Disk-backed temp stores contend with WAL writes for NVMe IOPS during sorts and CTEs.",
        remediation="Set PRAGMA temp_store=MEMORY (2) on every connection.",
    ),
    "WAL-007": RuleSpec(
        rule_id="WAL-007",
        title="Foreign Key Constraints Disabled",
        severity="HIGH",
        rfc_ref="SQLite Foreign Key Support",
        description="SQLite defaults foreign_keys=OFF per connection, risking silent referential drift.",
        remediation="Execute PRAGMA foreign_keys=ON (1) upon opening every connection.",
    ),
    "WAL-008": RuleSpec(
        rule_id="WAL-008",
        title="wal_autocheckpoint Disabled Without External Checkpointer or Extreme",
        severity="MEDIUM",
        rfc_ref="SQLite Automatic Checkpointing",
        description="Disabling wal_autocheckpoint without a dedicated checkpointer causes unbounded -wal file growth.",
        remediation="Set PRAGMA wal_autocheckpoint=1000 (within [250, 10000] pages) or declare an active external checkpointer.",
    ),
    "WAL-009": RuleSpec(
        rule_id="WAL-009",
        title="Database page_size Not Aligned to 4096 or 8192 Bytes",
        severity="MEDIUM",
        rfc_ref="SQLite Database File Format §1.3.2",
        description="Non-aligned page sizes hurt OS virtual memory page alignment and NVMe write amplification.",
        remediation="Initialize database with PRAGMA page_size=4096 or 8192 before creating tables.",
    ),
    "WAL-010": RuleSpec(
        rule_id="WAL-010",
        title="auto_vacuum=FULL Causes Write Amplification",
        severity="MEDIUM",
        rfc_ref="SQLite PRAGMA auto_vacuum",
        description="FULL auto_vacuum shuffles B-tree pages on every delete commit, inflating WAL frames and latency.",
        remediation="Use PRAGMA auto_vacuum=INCREMENTAL (2) or NONE (0) with off-peak maintenance.",
    ),
    "WAL-011": RuleSpec(
        rule_id="WAL-011",
        title="WAL File Bloat or Checkpoint Starvation Detected",
        severity="CRITICAL",
        rfc_ref="SQLite WAL Checkpoint Starvation",
        description="Uncheckpointed -wal files degrade read hash-table lookups and risk disk/OOM exhaustion.",
        remediation="Run periodic PASSIVE/TRUNCATE checkpoints and terminate stalled read snapshots.",
    ),
    "WAL-012": RuleSpec(
        rule_id="WAL-012",
        title="Long-Running Read Transaction Pinning WAL Snapshot",
        severity="HIGH",
        rfc_ref="SQLite WAL-Index Read Marks (-shm)",
        description="Read transactions lasting > 5 seconds pin aReadMark slots, preventing WAL frame reclamation.",
        remediation="Keep read transactions short (< 500 ms), enforce query timeouts, and close cursors promptly.",
    ),
    "WAL-013": RuleSpec(
        rule_id="WAL-013",
        title="Unsafe Checkpoint Mode or Missing journal_size_limit",
        severity="HIGH",
        rfc_ref="SQLite PRAGMA wal_checkpoint & journal_size_limit",
        description="Running RESTART/TRUNCATE on request threads stalls writers; missing journal_size_limit leaves huge -wal files.",
        remediation="Set PRAGMA journal_size_limit=67108864 (64 MiB) and offload RESTART/TRUNCATE checkpoints off the hot path.",
    ),
    "WAL-014": RuleSpec(
        rule_id="WAL-014",
        title="EXPLAIN QUERY PLAN Full Table Scan Detected",
        severity="HIGH",
        rfc_ref="SQLite Query Optimizer & EXPLAIN QUERY PLAN",
        description="Full table SCAN operations blow up CPU and tail latency under 100k+ reads/sec workloads.",
        remediation="Create targeted B-tree indexes matching WHERE/JOIN predicates and re-verify EXPLAIN QUERY PLAN.",
    ),
    "WAL-015": RuleSpec(
        rule_id="WAL-015",
        title="EXPLAIN QUERY PLAN Temporary B-Tree for ORDER BY / GROUP BY",
        severity="MEDIUM",
        rfc_ref="SQLite Query Optimizer Sorting",
        description="USE TEMP B-TREE forces O(N log N) sorting in ephemeral structures instead of index-ordered streaming.",
        remediation="Add ORDER BY / GROUP BY columns in sort order to the trailing columns of the composite index.",
    ),
    "WAL-016": RuleSpec(
        rule_id="WAL-016",
        title="Hot Lookup Query Missing Covering Index",
        severity="MEDIUM",
        rfc_ref="SQLite Covering Indexes",
        description="Non-covering index searches perform an extra random B-tree table lookup per matching row.",
        remediation="Append projected columns to the index so EXPLAIN QUERY PLAN reports USING COVERING INDEX.",
    ),
    "WAL-017": RuleSpec(
        rule_id="WAL-017",
        title="Table Schema Missing STRICT Mode or WITHOUT ROWID Optimization",
        severity="MEDIUM",
        rfc_ref="SQLite STRICT Tables & WITHOUT ROWID",
        description="Untyped tables allow silent affinity coercion bugs; narrow key-value tables waste space with redundant rowids.",
        remediation="Define tables with STRICT and apply WITHOUT ROWID to narrow non-integer primary-key lookup tables.",
    ),
    "WAL-018": RuleSpec(
        rule_id="WAL-018",
        title="Random TEXT/UUID Primary Key B-Tree Fragmentation Risk",
        severity="HIGH",
        rfc_ref="SQLite B-Tree Locality & Page Splits",
        description="Random TEXT/UUID primary keys scatter inserts across leaf pages, causing 50% page fill and write amplification.",
        remediation="Use INTEGER PRIMARY KEY (monotonic rowid) or monotonic ULID/UUIDv7 keys with a surrogate integer PK.",
    ),
    "WAL-019": RuleSpec(
        rule_id="WAL-019",
        title="Concurrent WAL Write Contention (SQLITE_BUSY) or Missing BEGIN IMMEDIATE",
        severity="HIGH",
        rfc_ref="SQLite Write Serialization & BEGIN IMMEDIATE",
        description="Deferred write transactions upgrade locks mid-flight, causing immediate SQLITE_BUSY ignoring busy_timeout.",
        remediation="Start every write transaction with BEGIN IMMEDIATE, serialize writers, and keep busy_errors == 0.",
    ),
    "WAL-020": RuleSpec(
        rule_id="WAL-020",
        title="Concurrent WAL Benchmark Throughput or Tail-Latency (p99/p99.9) Regression",
        severity="HIGH",
        rfc_ref="Edge Performance SLO Engineering Standard",
        description="Observed multi-threaded SQLite WAL throughput or tail latency breached configured SLO thresholds.",
        remediation="Tune write batching, cache_size/mmap_size, covering indexes, and checkpoint cadence to meet SLOs.",
    ),
}


@dataclass
class BenchmarkSLO:
    """Performance and reliability thresholds enforced by WAL-019 and WAL-020."""

    min_read_ops_per_sec: float = 1000.0
    min_write_ops_per_sec: float = 200.0
    max_read_p99_ms: float = 25.0
    max_write_p99_ms: float = 50.0
    max_write_p999_ms: float = 100.0
    max_busy_errors: int = 0
    max_write_retry_ratio: float = 0.02


@dataclass
class LatencyStats:
    """Exact percentile summary in milliseconds."""

    count: int
    mean_ms: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    p999_ms: float
    max_ms: float


@dataclass
class BenchmarkResult:
    """Result payload from the real multi-threaded SQLite WAL benchmark harness."""

    duration_sec: float
    reader_threads: int
    write_batch_size: int
    total_reads: int
    total_writes: int
    read_ops_per_sec: float
    write_ops_per_sec: float
    total_ops_per_sec: float
    read_latency: LatencyStats
    write_latency: LatencyStats
    busy_errors: int
    write_retries: int
    uses_begin_immediate: bool
    wal_size_bytes: int
    checkpoint_busy: int
    checkpoint_log_frames: int
    checkpoint_done_frames: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def exact_percentile(sorted_samples: list[float], percentile: float) -> float:
    """Compute exact interpolated percentile on a pre-sorted non-empty list."""
    if not sorted_samples:
        return 0.0
    if percentile <= 0.0:
        return sorted_samples[0]
    if percentile >= 100.0:
        return sorted_samples[-1]
    n = len(sorted_samples)
    rank = (percentile / 100.0) * (n - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return sorted_samples[lo]
    frac = rank - lo
    return sorted_samples[lo] + frac * (sorted_samples[hi] - sorted_samples[lo])


def summarize_latencies_ms(samples_ms: list[float]) -> LatencyStats:
    """Compute exact mean, p50, p95, p99, p99.9, and max in milliseconds."""
    if not samples_ms:
        return LatencyStats(0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
    ordered = sorted(samples_ms)
    return LatencyStats(
        count=len(ordered),
        mean_ms=round(statistics.fmean(ordered), 4),
        p50_ms=round(exact_percentile(ordered, 50.0), 4),
        p95_ms=round(exact_percentile(ordered, 95.0), 4),
        p99_ms=round(exact_percentile(ordered, 99.0), 4),
        p999_ms=round(exact_percentile(ordered, 99.9), 4),
        max_ms=round(ordered[-1], 4),
    )


def apply_recommended_wal_pragmas(
    conn: sqlite3.Connection,
    *,
    busy_timeout_ms: int = 5000,
    cache_size_kib: int = -65536,
    mmap_size_bytes: int = 268435456,
    wal_autocheckpoint: int = 1000,
    journal_size_limit: int = 67108864,
    synchronous: str = "NORMAL",
    auto_vacuum: str | None = None,
    page_size: int | None = None,
) -> None:
    """Apply production-grade SQLite WAL PRAGMAs to an open connection."""
    if page_size is not None:
        conn.execute(f"PRAGMA page_size = {int(page_size)}")
    if auto_vacuum is not None:
        conn.execute(f"PRAGMA auto_vacuum = {auto_vacuum}")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute(f"PRAGMA synchronous = {synchronous}")
    conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
    conn.execute(f"PRAGMA cache_size = {int(cache_size_kib)}")
    conn.execute(f"PRAGMA mmap_size = {int(mmap_size_bytes)}")
    conn.execute("PRAGMA temp_store = MEMORY")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute(f"PRAGMA wal_autocheckpoint = {int(wal_autocheckpoint)}")
    conn.execute(f"PRAGMA journal_size_limit = {int(journal_size_limit)}")


def create_compliant_wal_database(db_path: str | Path) -> Path:
    """Create a production-compliant SQLite WAL database with STRICT schema and covering index."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), isolation_level=None)
    try:
        apply_recommended_wal_pragmas(conn, auto_vacuum="INCREMENTAL", page_size=4096)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS edge_items (
                id INTEGER PRIMARY KEY,
                tenant_id INTEGER NOT NULL,
                sku TEXT NOT NULL,
                price_cents INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            ) STRICT
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_edge_items_tenant_updated_cover
            ON edge_items(tenant_id, updated_at DESC, sku, price_cents)
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS kv_flags (
                flag_key TEXT PRIMARY KEY,
                flag_val INTEGER NOT NULL
            ) STRICT, WITHOUT ROWID
            """
        )
        conn.execute("BEGIN IMMEDIATE")
        conn.executemany(
            "INSERT OR REPLACE INTO edge_items(id, tenant_id, sku, price_cents, updated_at) VALUES (?, ?, ?, ?, ?)",
            [(i, (i % 16) + 1, f"SKU-{i:05d}", 999 + (i % 500), 1700000000 + i) for i in range(1, 501)],
        )
        conn.execute("INSERT OR REPLACE INTO kv_flags(flag_key, flag_val) VALUES ('h3_canary', 1)")
        conn.execute("COMMIT")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        conn.close()
    return path


def inspect_connection_pragmas(conn: sqlite3.Connection) -> dict[str, Any]:
    """Read live SQLite PRAGMA settings from an active connection."""
    def _one(pragma_sql: str) -> Any:
        row = conn.execute(pragma_sql).fetchone()
        return row[0] if row else None

    journal_mode = str(_one("PRAGMA journal_mode") or "").lower()
    synchronous = int(_one("PRAGMA synchronous") or 0)
    busy_timeout = int(_one("PRAGMA busy_timeout") or 0)
    cache_size = int(_one("PRAGMA cache_size") or 0)
    mmap_size = int(_one("PRAGMA mmap_size") or 0)
    temp_store = int(_one("PRAGMA temp_store") or 0)
    foreign_keys = int(_one("PRAGMA foreign_keys") or 0)
    wal_autocheckpoint = int(_one("PRAGMA wal_autocheckpoint") or 0)
    page_size = int(_one("PRAGMA page_size") or 4096)
    auto_vacuum = int(_one("PRAGMA auto_vacuum") or 0)
    journal_size_limit = int(_one("PRAGMA journal_size_limit") or -1)

    cache_bytes = abs(cache_size) * 1024 if cache_size < 0 else cache_size * page_size

    return {
        "journal_mode": journal_mode,
        "synchronous": synchronous,
        "busy_timeout": busy_timeout,
        "cache_size": cache_size,
        "cache_bytes": cache_bytes,
        "mmap_size": mmap_size,
        "temp_store": temp_store,
        "foreign_keys": foreign_keys,
        "wal_autocheckpoint": wal_autocheckpoint,
        "page_size": page_size,
        "auto_vacuum": auto_vacuum,
        "journal_size_limit": journal_size_limit,
    }


def run_wal_benchmark(
    db_path: str | Path,
    *,
    reader_threads: int = 4,
    duration_sec: float = 0.25,
    warmup_sec: float = 0.05,
    write_batch_size: int = 10,
    busy_timeout_ms: int = 5000,
    use_begin_immediate: bool = True,
    synchronous: str = "NORMAL",
    seed_rows: int = 500,
) -> BenchmarkResult:
    """
    Execute a deterministic real multi-threaded SQLite WAL benchmark:
      - N concurrent read-only pooled reader threads executing covering-index queries
      - 1 serialized writer thread executing batched writes under BEGIN IMMEDIATE
      - Exact p50/p95/p99/p99.9 latency histograms and WAL checkpoint metrics
    """
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    setup_conn = sqlite3.connect(str(path), isolation_level=None)
    try:
        apply_recommended_wal_pragmas(
            setup_conn,
            busy_timeout_ms=busy_timeout_ms,
            synchronous=synchronous,
            auto_vacuum="INCREMENTAL",
            page_size=4096,
        )
        setup_conn.execute(
            """
            CREATE TABLE IF NOT EXISTS bench_records (
                id INTEGER PRIMARY KEY,
                shard_id INTEGER NOT NULL,
                payload TEXT NOT NULL,
                version INTEGER NOT NULL
            ) STRICT
            """
        )
        setup_conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_bench_shard_cover
            ON bench_records(shard_id, id, version, payload)
            """
        )
        existing = setup_conn.execute("SELECT COUNT(*) FROM bench_records").fetchone()[0]
        if existing < seed_rows:
            setup_conn.execute("BEGIN IMMEDIATE")
            setup_conn.executemany(
                "INSERT OR IGNORE INTO bench_records(id, shard_id, payload, version) VALUES (?, ?, ?, ?)",
                [(i, i % 16, f"val-{i:06d}", 1) for i in range(1, seed_rows + 1)],
            )
            setup_conn.execute("COMMIT")
        setup_conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
    finally:
        setup_conn.close()

    stop_event = threading.Event()
    measure_event = threading.Event()
    read_latencies_all: list[list[float]] = [[] for _ in range(reader_threads)]
    write_latencies: list[float] = []
    errors_lock = threading.Lock()
    counters = {"busy_errors": 0, "write_retries": 0, "total_writes": 0}

    def _reader_worker(tid: int) -> None:
        uri = f"file:{path.resolve()}?mode=ro"
        rconn = sqlite3.connect(uri, uri=True, isolation_level=None)
        try:
            rconn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
            rconn.execute("PRAGMA cache_size = -16384")
            rconn.execute("PRAGMA mmap_size = 134217728")
            rconn.execute("PRAGMA temp_store = MEMORY")
            local_lat = read_latencies_all[tid]
            idx = tid
            while not stop_event.is_set():
                shard = idx % 16
                idx += 1
                t0 = time.perf_counter_ns()
                try:
                    rows = rconn.execute(
                        "SELECT id, version, payload FROM bench_records WHERE shard_id = ? LIMIT 8",
                        (shard,),
                    ).fetchall()
                    _ = len(rows)
                except sqlite3.OperationalError as exc:
                    if "locked" in str(exc).lower() or "busy" in str(exc).lower():
                        with errors_lock:
                            counters["busy_errors"] += 1
                    continue
                t1 = time.perf_counter_ns()
                if measure_event.is_set():
                    local_lat.append((t1 - t0) / 1_000_000.0)
        finally:
            rconn.close()

    def _writer_worker() -> None:
        wconn = sqlite3.connect(str(path), isolation_level=None)
        try:
            apply_recommended_wal_pragmas(
                wconn,
                busy_timeout_ms=busy_timeout_ms,
                synchronous=synchronous,
            )
            seq = seed_rows + 1
            batch_counter = 0
            while not stop_event.is_set():
                t0 = time.perf_counter_ns()
                committed = False
                for attempt in range(3):
                    try:
                        wconn.execute("BEGIN IMMEDIATE" if use_begin_immediate else "BEGIN DEFERRED")
                        batch_rows = [
                            (seq + k, (seq + k) % 16, f"w-{seq + k}", 1)
                            for k in range(write_batch_size)
                        ]
                        wconn.executemany(
                            "INSERT OR REPLACE INTO bench_records(id, shard_id, payload, version) VALUES (?, ?, ?, ?)",
                            batch_rows,
                        )
                        wconn.execute("COMMIT")
                        committed = True
                        break
                    except sqlite3.OperationalError as exc:
                        try:
                            wconn.execute("ROLLBACK")
                        except sqlite3.Error:
                            pass
                        if "locked" in str(exc).lower() or "busy" in str(exc).lower():
                            with errors_lock:
                                if attempt < 2:
                                    counters["write_retries"] += 1
                                else:
                                    counters["busy_errors"] += 1
                        else:
                            break
                t1 = time.perf_counter_ns()
                if committed:
                    seq += write_batch_size
                    batch_counter += 1
                    if measure_event.is_set():
                        write_latencies.append((t1 - t0) / 1_000_000.0)
                        with errors_lock:
                            counters["total_writes"] += write_batch_size
                    if batch_counter % 25 == 0:
                        wconn.execute("PRAGMA wal_checkpoint(PASSIVE)")
        finally:
            wconn.close()

    threads = [threading.Thread(target=_reader_worker, args=(i,), daemon=True) for i in range(reader_threads)]
    writer = threading.Thread(target=_writer_worker, daemon=True)

    for th in threads:
        th.start()
    writer.start()

    if warmup_sec > 0:
        time.sleep(warmup_sec)
    t_start = time.perf_counter()
    measure_event.set()
    time.sleep(max(duration_sec, 0.05))
    stop_event.set()
    t_end = time.perf_counter()

    for th in threads:
        th.join(timeout=5.0)
    writer.join(timeout=5.0)

    elapsed = max(t_end - t_start, 1e-6)
    flat_reads = [x for sub in read_latencies_all for x in sub]

    # Inspect WAL size and passive checkpoint status
    wal_path = Path(f"{path}-wal")
    wal_size_bytes = wal_path.stat().st_size if wal_path.exists() else 0
    chk_conn = sqlite3.connect(str(path), isolation_level=None)
    try:
        chk_row = chk_conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone() or (0, 0, 0)
        chk_busy, chk_log, chk_done = int(chk_row[0]), int(chk_row[1]), int(chk_row[2])
    finally:
        chk_conn.close()

    total_reads = len(flat_reads)
    total_writes = counters["total_writes"]
    read_ops = round(total_reads / elapsed, 2)
    write_ops = round(total_writes / elapsed, 2)

    return BenchmarkResult(
        duration_sec=round(elapsed, 4),
        reader_threads=reader_threads,
        write_batch_size=write_batch_size,
        total_reads=total_reads,
        total_writes=total_writes,
        read_ops_per_sec=read_ops,
        write_ops_per_sec=write_ops,
        total_ops_per_sec=round(read_ops + write_ops, 2),
        read_latency=summarize_latencies_ms(flat_reads),
        write_latency=summarize_latencies_ms(write_latencies),
        busy_errors=counters["busy_errors"],
        write_retries=counters["write_retries"],
        uses_begin_immediate=use_begin_immediate,
        wal_size_bytes=wal_size_bytes,
        checkpoint_busy=chk_busy,
        checkpoint_log_frames=chk_log,
        checkpoint_done_frames=chk_done,
    )


def _emit_wal(rule_id: str, message: str, artifact: str, evidence: dict[str, Any]) -> AuditFinding:
    spec = WAL_RULE_SPECS[rule_id]
    return AuditFinding(
        rule_id=spec.rule_id,
        severity=spec.severity,
        title=spec.title,
        message=message,
        remediation=spec.remediation,
        rfc_ref=spec.rfc_ref,
        artifact=artifact,
        evidence=evidence,
    )


def audit_sqlite_wal_database(
    db_or_conn: str | Path | sqlite3.Connection,
    *,
    workload_queries: list[str] | None = None,
    runtime_telemetry: dict[str, Any] | None = None,
    benchmark_result: BenchmarkResult | None = None,
    slo: BenchmarkSLO | None = None,
    artifact_name: str | None = None,
) -> tuple[list[AuditFinding], dict[str, Any]]:
    """
    Audit a live SQLite database connection or path against WAL-001..WAL-020.
    Returns (findings, snapshot_metadata).
    """
    telemetry = dict(runtime_telemetry or {})
    slo_cfg = slo or BenchmarkSLO()
    owned_conn = False

    if isinstance(db_or_conn, sqlite3.Connection):
        conn = db_or_conn
        db_file_row = conn.execute("PRAGMA database_list").fetchone()
        db_path_str = db_file_row[2] if db_file_row and len(db_file_row) > 2 else ":memory:"
        artifact = artifact_name or (Path(db_path_str).name if db_path_str else "sqlite_memory")
    else:
        db_path_str = str(db_or_conn)
        artifact = artifact_name or Path(db_path_str).name
        conn = sqlite3.connect(db_path_str, isolation_level=None)
        owned_conn = True

    findings: list[AuditFinding] = []
    try:
        pragmas = inspect_connection_pragmas(conn)

        # WAL-001: journal_mode == wal
        if pragmas["journal_mode"] != "wal":
            findings.append(
                _emit_wal(
                    "WAL-001",
                    f"Database journal_mode is '{pragmas['journal_mode']}', expected 'wal'.",
                    artifact,
                    {"journal_mode": pragmas["journal_mode"]},
                )
            )

        # WAL-002: synchronous == NORMAL (1)
        sync_val = pragmas["synchronous"]
        if sync_val != 1:
            msg = (
                "synchronous=OFF (0) risks silent database corruption on OS crash."
                if sync_val == 0
                else f"synchronous={sync_val} (FULL/EXTRA) incurs avoidable fsync overhead in WAL mode; use NORMAL (1)."
            )
            findings.append(
                _emit_wal("WAL-002", msg, artifact, {"synchronous": sync_val})
            )

        # WAL-003: busy_timeout in [2000, 30000]
        bt = pragmas["busy_timeout"]
        if not (2000 <= bt <= 30000):
            findings.append(
                _emit_wal(
                    "WAL-003",
                    f"PRAGMA busy_timeout={bt} ms is outside recommended [2000, 30000] ms window.",
                    artifact,
                    {"busy_timeout": bt},
                )
            )

        # WAL-004: cache_size in [16 MiB, 1024 MiB]
        cbytes = pragmas["cache_bytes"]
        if not (16 * 1024 * 1024 <= cbytes <= 1024 * 1024 * 1024):
            findings.append(
                _emit_wal(
                    "WAL-004",
                    f"SQLite cache_size={pragmas['cache_size']} ({cbytes // (1024 * 1024)} MiB) is outside [16, 1024] MiB.",
                    artifact,
                    {"cache_size": pragmas["cache_size"], "cache_bytes": cbytes},
                )
            )

        # WAL-005: mmap_size in [64 MiB, 32 GiB]
        mmap_sz = pragmas["mmap_size"]
        if not (64 * 1024 * 1024 <= mmap_sz <= 32 * 1024 * 1024 * 1024):
            findings.append(
                _emit_wal(
                    "WAL-005",
                    f"PRAGMA mmap_size={mmap_sz} bytes is disabled or outside [64 MiB, 32 GiB].",
                    artifact,
                    {"mmap_size": mmap_sz},
                )
            )

        # WAL-006: temp_store == MEMORY (2)
        if pragmas["temp_store"] != 2:
            findings.append(
                _emit_wal(
                    "WAL-006",
                    f"PRAGMA temp_store={pragmas['temp_store']} is not MEMORY (2).",
                    artifact,
                    {"temp_store": pragmas["temp_store"]},
                )
            )

        # WAL-007: foreign_keys == ON (1)
        if pragmas["foreign_keys"] != 1:
            findings.append(
                _emit_wal(
                    "WAL-007",
                    "PRAGMA foreign_keys is OFF (0); referential integrity constraints are ignored.",
                    artifact,
                    {"foreign_keys": pragmas["foreign_keys"]},
                )
            )

        # WAL-008: wal_autocheckpoint
        wac = pragmas["wal_autocheckpoint"]
        ext_chk = bool(telemetry.get("external_checkpointer", False))
        if (wac == 0 and not ext_chk) or (wac != 0 and not (250 <= wac <= 10000)):
            findings.append(
                _emit_wal(
                    "WAL-008",
                    f"PRAGMA wal_autocheckpoint={wac} (external_checkpointer={ext_chk}) is disabled or outside [250, 10000].",
                    artifact,
                    {"wal_autocheckpoint": wac, "external_checkpointer": ext_chk},
                )
            )

        # WAL-009: page_size in {4096, 8192}
        if pragmas["page_size"] not in {4096, 8192}:
            findings.append(
                _emit_wal(
                    "WAL-009",
                    f"Database page_size={pragmas['page_size']} is not 4096 or 8192 bytes.",
                    artifact,
                    {"page_size": pragmas["page_size"]},
                )
            )

        # WAL-010: auto_vacuum != FULL (1)
        if pragmas["auto_vacuum"] == 1:
            findings.append(
                _emit_wal(
                    "WAL-010",
                    "PRAGMA auto_vacuum=FULL (1) causes heavy page shuffling and write amplification; use INCREMENTAL (2) or NONE (0).",
                    artifact,
                    {"auto_vacuum": pragmas["auto_vacuum"]},
                )
            )

        # WAL-011: WAL file bloat / checkpoint starvation
        wal_path = Path(f"{db_path_str}-wal") if db_path_str and db_path_str != ":memory:" else None
        live_wal_bytes = wal_path.stat().st_size if wal_path and wal_path.exists() else 0
        reported_wal_bytes = int(telemetry.get("wal_size_bytes", live_wal_bytes))
        max_wal_bytes = int(telemetry.get("max_wal_size_bytes", 64 * 1024 * 1024))
        chk_busy = int(telemetry.get("checkpoint_busy", 0))
        chk_uncheckpointed = int(telemetry.get("uncheckpointed_frames", 0))
        if reported_wal_bytes > max_wal_bytes or (chk_busy == 1 and chk_uncheckpointed > 4000):
            findings.append(
                _emit_wal(
                    "WAL-011",
                    (
                        f"WAL bloat / checkpoint starvation detected "
                        f"(wal_size_bytes={reported_wal_bytes}, limit={max_wal_bytes}, "
                        f"checkpoint_busy={chk_busy}, uncheckpointed_frames={chk_uncheckpointed})."
                    ),
                    artifact,
                    {
                        "wal_size_bytes": reported_wal_bytes,
                        "max_wal_size_bytes": max_wal_bytes,
                        "checkpoint_busy": chk_busy,
                        "uncheckpointed_frames": chk_uncheckpointed,
                    },
                )
            )

        # WAL-012: Long-running read transaction snapshot pinning
        longest_read_ms = float(telemetry.get("longest_read_txn_ms", 0.0))
        pinned_slots = int(telemetry.get("pinned_read_mark_slots", 0))
        if longest_read_ms > 5000.0 or pinned_slots > 0:
            findings.append(
                _emit_wal(
                    "WAL-012",
                    f"Long-running read snapshot pinning WAL frames (longest_read_txn_ms={longest_read_ms}, pinned_slots={pinned_slots}).",
                    artifact,
                    {"longest_read_txn_ms": longest_read_ms, "pinned_read_mark_slots": pinned_slots},
                )
            )

        # WAL-013: Checkpoint strategy & journal_size_limit
        jsl = pragmas["journal_size_limit"]
        chk_mode = str(telemetry.get("checkpoint_mode", "PASSIVE")).upper()
        chk_on_hot = bool(telemetry.get("checkpoint_on_hot_path", False))
        valid_modes = {"PASSIVE", "FULL", "RESTART", "TRUNCATE"}
        bad_jsl = jsl < 0 or jsl > 512 * 1024 * 1024
        unsafe_hot_chk = chk_on_hot and chk_mode in {"FULL", "RESTART", "TRUNCATE"}
        if chk_mode not in valid_modes or bad_jsl or unsafe_hot_chk:
            findings.append(
                _emit_wal(
                    "WAL-013",
                    f"Unsafe checkpoint strategy (mode={chk_mode}, on_hot_path={chk_on_hot}, journal_size_limit={jsl}).",
                    artifact,
                    {
                        "checkpoint_mode": chk_mode,
                        "checkpoint_on_hot_path": chk_on_hot,
                        "journal_size_limit": jsl,
                    },
                )
            )

        # WAL-014, WAL-015, WAL-016: EXPLAIN QUERY PLAN analysis
        if workload_queries:
            full_scans: list[dict[str, str]] = []
            temp_btrees: list[dict[str, str]] = []
            non_covering: list[dict[str, str]] = []
            for sql in workload_queries:
                q = sql.strip()
                if not q:
                    continue
                try:
                    plan_rows = conn.execute(f"EXPLAIN QUERY PLAN {q}").fetchall()
                except sqlite3.Error as exc:
                    full_scans.append({"query": q, "detail": f"EXPLAIN ERROR: {exc}"})
                    continue
                details = [str(row[-1]) for row in plan_rows]
                for det in details:
                    up = det.upper()
                    if (
                        up.startswith("SCAN ")
                        and "CONSTANT ROW" not in up
                        and "SUBQUERY" not in up
                        and "USING COVERING INDEX" not in up
                    ):
                        full_scans.append({"query": q, "detail": det})
                    if "USE TEMP B-TREE" in up:
                        temp_btrees.append({"query": q, "detail": det})
                    if "SEARCH " in up and "USING INDEX " in up and "USING COVERING INDEX" not in up:
                        non_covering.append({"query": q, "detail": det})

            if full_scans:
                findings.append(
                    _emit_wal(
                        "WAL-014",
                        f"{len(full_scans)} workload query plan(s) perform a full table SCAN.",
                        artifact,
                        {"full_scans": full_scans},
                    )
                )
            if temp_btrees:
                findings.append(
                    _emit_wal(
                        "WAL-015",
                        f"{len(temp_btrees)} workload query plan(s) allocate a TEMP B-TREE for sorting/grouping.",
                        artifact,
                        {"temp_btrees": temp_btrees},
                    )
                )
            if non_covering:
                findings.append(
                    _emit_wal(
                        "WAL-016",
                        f"{len(non_covering)} hot lookup query plan(s) use a non-covering index (extra table B-tree hop).",
                        artifact,
                        {"non_covering": non_covering},
                    )
                )

        # WAL-017 & WAL-018: Schema DDL audit (STRICT / WITHOUT ROWID / Random UUID TEXT PK)
        tables = conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
        missing_strict_or_wr: list[dict[str, Any]] = []
        random_text_pks: list[dict[str, Any]] = []

        for tbl_name, ddl in tables:
            ddl_str = ddl or ""
            has_strict = bool(re.search(r"\bSTRICT\b", ddl_str, re.IGNORECASE))
            has_without_rowid = bool(re.search(r"\bWITHOUT\s+ROWID\b", ddl_str, re.IGNORECASE))
            cols = conn.execute(f'PRAGMA table_info("{tbl_name}")').fetchall()
            # cols: (cid, name, type, notnull, dflt_value, pk)
            pk_cols = [c for c in cols if c[5] > 0]
            narrow_non_int_pk = (
                len(cols) <= 2
                and len(pk_cols) == 1
                and str(pk_cols[0][2]).upper() != "INTEGER"
            )
            if not has_strict or (narrow_non_int_pk and not has_without_rowid):
                missing_strict_or_wr.append(
                    {
                        "table": tbl_name,
                        "has_strict": has_strict,
                        "narrow_non_int_pk": narrow_non_int_pk,
                        "has_without_rowid": has_without_rowid,
                    }
                )
            # WAL-018: Single-column TEXT/UUID PK on a general table (>2 cols or uuid-named)
            if len(pk_cols) == 1:
                pk_name = str(pk_cols[0][1]).lower()
                pk_type = str(pk_cols[0][2]).upper()
                is_text_pk = any(tok in pk_type for tok in ("TEXT", "CHAR", "CLOB", "UUID"))
                is_monotonic_hint = "ulid" in pk_name or "uuidv7" in pk_name
                if is_text_pk and not is_monotonic_hint and (len(cols) > 2 or "uuid" in pk_name or "guid" in pk_name):
                    random_text_pks.append(
                        {"table": tbl_name, "pk_column": pk_cols[0][1], "pk_type": pk_type}
                    )

        if missing_strict_or_wr:
            findings.append(
                _emit_wal(
                    "WAL-017",
                    f"{len(missing_strict_or_wr)} table(s) omit STRICT typing or WITHOUT ROWID on narrow KV tables.",
                    artifact,
                    {"tables": missing_strict_or_wr},
                )
            )

        if random_text_pks:
            findings.append(
                _emit_wal(
                    "WAL-018",
                    f"{len(random_text_pks)} table(s) use a non-monotonic TEXT/UUID PRIMARY KEY risking B-tree page fragmentation.",
                    artifact,
                    {"tables": random_text_pks},
                )
            )

        # WAL-019: SQLITE_BUSY contention or missing BEGIN IMMEDIATE
        uses_imm = telemetry.get(
            "uses_begin_immediate",
            benchmark_result.uses_begin_immediate if benchmark_result else True,
        )
        busy_errs = int(
            telemetry.get(
                "busy_errors",
                benchmark_result.busy_errors if benchmark_result else 0,
            )
        )
        retry_ratio = 0.0
        if benchmark_result and benchmark_result.total_writes > 0:
            batches = max(benchmark_result.total_writes / max(benchmark_result.write_batch_size, 1), 1.0)
            retry_ratio = benchmark_result.write_retries / batches
        elif "write_retry_ratio" in telemetry:
            retry_ratio = float(telemetry["write_retry_ratio"])

        if not uses_imm or busy_errs > slo_cfg.max_busy_errors or retry_ratio > slo_cfg.max_write_retry_ratio:
            findings.append(
                _emit_wal(
                    "WAL-019",
                    (
                        f"Write contention or locking violation "
                        f"(uses_begin_immediate={uses_imm}, busy_errors={busy_errs}, retry_ratio={retry_ratio:.4f})."
                    ),
                    artifact,
                    {
                        "uses_begin_immediate": uses_imm,
                        "busy_errors": busy_errs,
                        "write_retry_ratio": round(retry_ratio, 4),
                    },
                )
            )

        # WAL-020: Benchmark throughput & tail latency SLOs
        if benchmark_result is not None:
            breaches: list[str] = []
            if benchmark_result.read_ops_per_sec < slo_cfg.min_read_ops_per_sec:
                breaches.append(
                    f"read_ops_per_sec={benchmark_result.read_ops_per_sec} < {slo_cfg.min_read_ops_per_sec}"
                )
            if benchmark_result.write_ops_per_sec < slo_cfg.min_write_ops_per_sec:
                breaches.append(
                    f"write_ops_per_sec={benchmark_result.write_ops_per_sec} < {slo_cfg.min_write_ops_per_sec}"
                )
            if benchmark_result.read_latency.p99_ms > slo_cfg.max_read_p99_ms:
                breaches.append(
                    f"read_p99_ms={benchmark_result.read_latency.p99_ms} > {slo_cfg.max_read_p99_ms}"
                )
            if benchmark_result.write_latency.p99_ms > slo_cfg.max_write_p99_ms:
                breaches.append(
                    f"write_p99_ms={benchmark_result.write_latency.p99_ms} > {slo_cfg.max_write_p99_ms}"
                )
            if benchmark_result.write_latency.p999_ms > slo_cfg.max_write_p999_ms:
                breaches.append(
                    f"write_p999_ms={benchmark_result.write_latency.p999_ms} > {slo_cfg.max_write_p999_ms}"
                )
            if breaches:
                findings.append(
                    _emit_wal(
                        "WAL-020",
                        "Benchmark SLO regression: " + "; ".join(breaches),
                        artifact,
                        {"breaches": breaches, "benchmark": benchmark_result.to_dict()},
                    )
                )

        metadata = {
            "db_path": db_path_str,
            "pragmas": pragmas,
            "wal_size_bytes": reported_wal_bytes,
            "table_count": len(tables),
        }
        return findings, metadata
    finally:
        if owned_conn:
            conn.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit SQLite WAL database & run multi-threaded benchmark (WAL-001..WAL-020)."
    )
    parser.add_argument("--db", type=Path, help="Path to SQLite database file.")
    parser.add_argument("--benchmark", action="store_true", help="Run real multi-threaded WAL benchmark.")
    parser.add_argument("--readers", type=int, default=4, help="Number of concurrent reader threads.")
    parser.add_argument("--duration", type=float, default=0.5, help="Benchmark measurement window in seconds.")
    parser.add_argument("--batch-size", type=int, default=10, help="Rows per write transaction batch.")
    args = parser.parse_args(argv)

    if not args.db:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_db = Path(tmpdir) / "demo_wal.db"
            create_compliant_wal_database(tmp_db)
            bench = run_wal_benchmark(
                tmp_db,
                reader_threads=args.readers,
                duration_sec=args.duration,
                write_batch_size=args.batch_size,
            )
            print(json.dumps(bench.to_dict(), indent=2))
            return 0

    if not args.db.exists():
        print(f"ERROR: SQLite database not found: {args.db}", file=sys.stderr)
        return 2

    bench = (
        run_wal_benchmark(
            args.db,
            reader_threads=args.readers,
            duration_sec=args.duration,
            write_batch_size=args.batch_size,
        )
        if args.benchmark
        else None
    )
    conn = sqlite3.connect(str(args.db), isolation_level=None)
    try:
        findings, meta = audit_sqlite_wal_database(conn, benchmark_result=bench)
    finally:
        conn.close()

    payload = {
        "engine": "sqlite_wal_bench_auditor",
        "rules_evaluated": len(WAL_RULE_SPECS),
        "finding_count": len(findings),
        "metadata": meta,
        "benchmark": bench.to_dict() if bench else None,
        "findings": [f.to_dict() for f in findings],
    }
    print(json.dumps(payload, indent=2))
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
