#!/usr/bin/env python3
"""
Idempotent Job Lock, Fencing Token, Retry/DLQ & SLO Monitor Engine
==================================================================
Pure Python 3.11+ standard-library implementation accompanying:
  Book74: Deterministic Cron Scheduling & Job Reliability (Laabe Studio)

Features:
- SQLite WAL-backed atomic lease locks with strictly monotonic fencing tokens.
- Split-brain write guard (`verify_fencing_token`) rejecting stale workers.
- Deterministic idempotency-key registry preventing duplicate side effects across
  retries, failovers, and DST fall-back re-dispatches.
- Exponential backoff with deterministic/seeded Full Jitter and Dead-Letter Queue (DLQ).
- Schedule reliability SLO calculator (on-time start rate, success rate, p95/p99
  dispatch lag, and multi-window error-budget burn-rate alerts).
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import math
import sqlite3
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple


class StaleFencingTokenError(RuntimeError):
    """Raised when a worker attempts a side effect with an outdated fencing token."""


@dataclasses.dataclass(frozen=True)
class LeaseHandle:
    job_key: str
    owner_id: str
    fencing_token: int
    acquired_at: float
    expires_at: float


@dataclasses.dataclass(frozen=True)
class ExecutionRecord:
    idempotency_key: str
    job_id: str
    status: str  # SUCCEEDED | FAILED | DEAD_LETTER
    fencing_token: int
    scheduled_ts: float
    started_ts: float
    finished_ts: float
    attempt: int
    result_json: str
    error_message: str


@dataclasses.dataclass(frozen=True)
class SLOReport:
    total_runs: int
    succeeded_runs: int
    failed_runs: int
    dead_letter_runs: int
    success_rate: float
    on_time_rate: float
    p50_dispatch_lag_sec: float
    p95_dispatch_lag_sec: float
    p99_dispatch_lag_sec: float
    error_budget_remaining: float
    burn_rate: float
    alert_state: str  # OK | WARN_BURN | CRITICAL_BURN


class IdempotentLeaseStore:
    """SQLite-backed atomic job lease manager with monotonic fencing tokens and DLQ."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(self._db_path, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        if self._db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute("PRAGMA busy_timeout=5000;")
        self._init_schema()

    def close(self) -> None:
        self._conn.close()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS job_leases (
                job_key TEXT PRIMARY KEY,
                owner_id TEXT NOT NULL,
                fencing_token INTEGER NOT NULL,
                acquired_at REAL NOT NULL,
                expires_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS fencing_high_water (
                resource_key TEXT PRIMARY KEY,
                highest_token INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS idempotency_ledger (
                idempotency_key TEXT PRIMARY KEY,
                job_id TEXT NOT NULL,
                status TEXT NOT NULL,
                fencing_token INTEGER NOT NULL,
                scheduled_ts REAL NOT NULL,
                started_ts REAL NOT NULL,
                finished_ts REAL NOT NULL,
                attempt INTEGER NOT NULL,
                result_json TEXT NOT NULL,
                error_message TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS dead_letter_queue (
                dlq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                idempotency_key TEXT NOT NULL,
                job_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                attempts INTEGER NOT NULL,
                last_error TEXT NOT NULL,
                enqueued_at REAL NOT NULL,
                replayed INTEGER NOT NULL DEFAULT 0
            );
            """
        )

    def acquire_lease(
        self,
        job_key: str,
        owner_id: str,
        ttl_seconds: float,
        now_ts: float,
    ) -> Optional[LeaseHandle]:
        """Atomically acquire or take over an expired lease with strictly increasing fencing_token."""
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be > 0")
        expires_at = now_ts + ttl_seconds
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE;")
        try:
            row = cur.execute(
                "SELECT owner_id, fencing_token, expires_at FROM job_leases WHERE job_key = ?",
                (job_key,),
            ).fetchone()
            if row is None:
                token = 1
                cur.execute(
                    "INSERT INTO job_leases(job_key, owner_id, fencing_token, acquired_at, expires_at) VALUES (?, ?, ?, ?, ?)",
                    (job_key, owner_id, token, now_ts, expires_at),
                )
            elif row["expires_at"] <= now_ts:
                token = int(row["fencing_token"]) + 1
                cur.execute(
                    "UPDATE job_leases SET owner_id=?, fencing_token=?, acquired_at=?, expires_at=? WHERE job_key=?",
                    (owner_id, token, now_ts, expires_at, job_key),
                )
            else:
                cur.execute("ROLLBACK;")
                return None

            cur.execute("COMMIT;")
            return LeaseHandle(
                job_key=job_key,
                owner_id=owner_id,
                fencing_token=token,
                acquired_at=now_ts,
                expires_at=expires_at,
            )
        except Exception:
            cur.execute("ROLLBACK;")
            raise

    def renew_lease(self, lease: LeaseHandle, ttl_seconds: float, now_ts: float) -> Optional[LeaseHandle]:
        """Renew an active lease only if owner and fencing_token still match and lease has not expired."""
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be > 0")
        new_exp = now_ts + ttl_seconds
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE;")
        try:
            row = cur.execute(
                "SELECT owner_id, fencing_token, expires_at FROM job_leases WHERE job_key = ?",
                (lease.job_key,),
            ).fetchone()
            if (
                row is None
                or row["owner_id"] != lease.owner_id
                or int(row["fencing_token"]) != lease.fencing_token
                or float(row["expires_at"]) <= now_ts
            ):
                cur.execute("ROLLBACK;")
                return None
            cur.execute(
                "UPDATE job_leases SET expires_at = ? WHERE job_key = ? AND owner_id = ? AND fencing_token = ?",
                (new_exp, lease.job_key, lease.owner_id, lease.fencing_token),
            )
            cur.execute("COMMIT;")
            return LeaseHandle(
                job_key=lease.job_key,
                owner_id=lease.owner_id,
                fencing_token=lease.fencing_token,
                acquired_at=lease.acquired_at,
                expires_at=new_exp,
            )
        except Exception:
            cur.execute("ROLLBACK;")
            raise

    def release_lease(self, lease: LeaseHandle) -> bool:
        """Release lease only if caller still holds the exact fencing token (mark expired immediately)."""
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE;")
        try:
            # Keep the row so fencing_token monotonicity is never reset to 1!
            cur.execute(
                "UPDATE job_leases SET expires_at = 0.0 WHERE job_key = ? AND owner_id = ? AND fencing_token = ?",
                (lease.job_key, lease.owner_id, lease.fencing_token),
            )
            changed = cur.rowcount > 0
            cur.execute("COMMIT;")
            return changed
        except Exception:
            cur.execute("ROLLBACK;")
            raise

    def guard_fenced_write(self, resource_key: str, fencing_token: int) -> None:
        """
        Enforce monotonic fencing token on a downstream resource.
        Rejects any paused/zombie worker whose token is lower than the high-water mark.
        """
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE;")
        try:
            row = cur.execute(
                "SELECT highest_token FROM fencing_high_water WHERE resource_key = ?",
                (resource_key,),
            ).fetchone()
            if row is not None and fencing_token < int(row["highest_token"]):
                cur.execute("ROLLBACK;")
                raise StaleFencingTokenError(
                    f"Rejected stale fencing token {fencing_token} < high-water {row['highest_token']} on '{resource_key}'"
                )
            if row is None:
                cur.execute(
                    "INSERT INTO fencing_high_water(resource_key, highest_token) VALUES (?, ?)",
                    (resource_key, fencing_token),
                )
            elif fencing_token > int(row["highest_token"]):
                cur.execute(
                    "UPDATE fencing_high_water SET highest_token = ? WHERE resource_key = ?",
                    (fencing_token, resource_key),
                )
            cur.execute("COMMIT;")
        except Exception:
            if self._conn.in_transaction:
                cur.execute("ROLLBACK;")
            raise

    @staticmethod
    def build_idempotency_key(job_id: str, scheduled_epoch_sec: int, payload_fingerprint: str = "") -> str:
        raw = f"{job_id}:{scheduled_epoch_sec}:{payload_fingerprint}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]

    def get_idempotent_record(self, idempotency_key: str) -> Optional[ExecutionRecord]:
        row = self._conn.execute(
            "SELECT * FROM idempotency_ledger WHERE idempotency_key = ?",
            (idempotency_key,),
        ).fetchone()
        if row is None:
            return None
        return ExecutionRecord(**dict(row))

    def record_execution(self, rec: ExecutionRecord) -> None:
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE;")
        try:
            cur.execute(
                """
                INSERT OR REPLACE INTO idempotency_ledger(
                    idempotency_key, job_id, status, fencing_token,
                    scheduled_ts, started_ts, finished_ts, attempt,
                    result_json, error_message
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.idempotency_key,
                    rec.job_id,
                    rec.status,
                    rec.fencing_token,
                    rec.scheduled_ts,
                    rec.started_ts,
                    rec.finished_ts,
                    rec.attempt,
                    rec.result_json,
                    rec.error_message,
                ),
            )
            cur.execute("COMMIT;")
        except Exception:
            cur.execute("ROLLBACK;")
            raise

    def enqueue_dlq(
        self,
        *,
        idempotency_key: str,
        job_id: str,
        payload: Dict[str, Any],
        attempts: int,
        last_error: str,
        now_ts: float,
    ) -> int:
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE;")
        try:
            cur.execute(
                """
                INSERT INTO dead_letter_queue(
                    idempotency_key, job_id, payload_json, attempts, last_error, enqueued_at, replayed
                ) VALUES (?, ?, ?, ?, ?, ?, 0)
                """,
                (idempotency_key, job_id, json.dumps(payload, sort_keys=True), attempts, last_error, now_ts),
            )
            dlq_id = int(cur.lastrowid)
            cur.execute("COMMIT;")
            return dlq_id
        except Exception:
            cur.execute("ROLLBACK;")
            raise

    def list_pending_dlq(self) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM dead_letter_queue WHERE replayed = 0 ORDER BY dlq_id ASC"
        ).fetchall()
        return [dict(r) for r in rows]

    def mark_dlq_replayed(self, dlq_id: int) -> None:
        self._conn.execute("UPDATE dead_letter_queue SET replayed = 1 WHERE dlq_id = ?", (dlq_id,))

    def list_execution_records(self, job_id: Optional[str] = None) -> List[ExecutionRecord]:
        if job_id:
            rows = self._conn.execute(
                "SELECT * FROM idempotency_ledger WHERE job_id = ? ORDER BY scheduled_ts ASC",
                (job_id,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM idempotency_ledger ORDER BY scheduled_ts ASC"
            ).fetchall()
        return [ExecutionRecord(**dict(r)) for r in rows]


def compute_backoff_full_jitter(
    attempt: int,
    *,
    base_delay_sec: float = 1.0,
    max_delay_sec: float = 60.0,
    seed_key: str = "default",
) -> float:
    """
    Deterministic Full-Jitter exponential backoff:
      cap = min(max_delay_sec, base_delay_sec * 2^(attempt-1))
      delay = Uniform_Hash(0, cap)
    Uses SHA-256 over (seed_key, attempt) so unit tests and replay audits are 100% reproducible.
    """
    if attempt < 1:
        raise ValueError("attempt must be >= 1")
    cap = min(max_delay_sec, base_delay_sec * (2 ** (attempt - 1)))
    digest = hashlib.sha256(f"{seed_key}:{attempt}".encode("utf-8")).digest()
    unit_float = int.from_bytes(digest[:8], "big") / float(1 << 64)
    return round(unit_float * cap, 6)


def execute_idempotent_job(
    store: IdempotentLeaseStore,
    *,
    job_id: str,
    owner_id: str,
    scheduled_ts: float,
    now_ts: float,
    payload: Dict[str, Any],
    handler: Callable[[Dict[str, Any], int], Any],
    ttl_seconds: float = 60.0,
    max_attempts: int = 3,
    base_delay_sec: float = 1.0,
    max_delay_sec: float = 30.0,
) -> Tuple[ExecutionRecord, bool, List[float]]:
    """
    Execute a scheduled job with lease protection, monotonic fencing token,
    idempotency deduplication, bounded retries, and automatic DLQ handoff.

    Returns (execution_record, was_deduplicated, retry_backoff_delays).
    """
    payload_fp = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:16]
    idem_key = store.build_idempotency_key(job_id, int(scheduled_ts), payload_fp)

    existing = store.get_idempotent_record(idem_key)
    if existing is not None and existing.status == "SUCCEEDED":
        return existing, True, []

    lease = store.acquire_lease(f"job:{job_id}", owner_id, ttl_seconds, now_ts)
    if lease is None:
        raise RuntimeError(f"Lease already held for job '{job_id}'")

    delays: List[float] = []
    last_err = ""
    sim_time = now_ts
    try:
        for attempt in range(1, max_attempts + 1):
            try:
                store.guard_fenced_write(f"resource:{job_id}", lease.fencing_token)
                result = handler(payload, lease.fencing_token)
                rec = ExecutionRecord(
                    idempotency_key=idem_key,
                    job_id=job_id,
                    status="SUCCEEDED",
                    fencing_token=lease.fencing_token,
                    scheduled_ts=scheduled_ts,
                    started_ts=now_ts,
                    finished_ts=sim_time + 0.05,
                    attempt=attempt,
                    result_json=json.dumps(result, sort_keys=True),
                    error_message="",
                )
                store.record_execution(rec)
                return rec, False, delays
            except Exception as exc:
                last_err = f"{type(exc).__name__}: {exc}"
                if attempt < max_attempts:
                    d = compute_backoff_full_jitter(
                        attempt,
                        base_delay_sec=base_delay_sec,
                        max_delay_sec=max_delay_sec,
                        seed_key=idem_key,
                    )
                    delays.append(d)
                    sim_time += d

        # All attempts exhausted -> record DEAD_LETTER and enqueue DLQ
        rec = ExecutionRecord(
            idempotency_key=idem_key,
            job_id=job_id,
            status="DEAD_LETTER",
            fencing_token=lease.fencing_token,
            scheduled_ts=scheduled_ts,
            started_ts=now_ts,
            finished_ts=sim_time,
            attempt=max_attempts,
            result_json="{}",
            error_message=last_err,
        )
        store.record_execution(rec)
        store.enqueue_dlq(
            idempotency_key=idem_key,
            job_id=job_id,
            payload=payload,
            attempts=max_attempts,
            last_error=last_err,
            now_ts=sim_time,
        )
        return rec, False, delays
    finally:
        store.release_lease(lease)


def _percentile_nist_type7(values: Sequence[float], pct: float) -> float:
    """Exact NIST Type-7 linear interpolation percentile (matches NumPy/R default)."""
    if not values:
        return 0.0
    xs = sorted(values)
    n = len(xs)
    if n == 1:
        return float(xs[0])
    h = (n - 1) * (pct / 100.0)
    lo = math.floor(h)
    hi = math.ceil(h)
    if lo == hi:
        return float(xs[lo])
    return float(xs[lo] + (h - lo) * (xs[hi] - xs[lo]))


def evaluate_job_slo(
    records: Sequence[ExecutionRecord],
    *,
    slo_target: float = 0.995,
    on_time_lag_budget_sec: float = 5.0,
) -> SLOReport:
    """
    Evaluate schedule reliability SLO:
      - success_rate
      - on_time_rate (started_ts - scheduled_ts <= on_time_lag_budget_sec)
      - dispatch lag p50 / p95 / p99
      - error budget remaining & burn rate
    """
    total = len(records)
    if total == 0:
        return SLOReport(0, 0, 0, 0, 1.0, 1.0, 0.0, 0.0, 0.0, 1.0, 0.0, "OK")

    succeeded = sum(1 for r in records if r.status == "SUCCEEDED")
    dlq = sum(1 for r in records if r.status == "DEAD_LETTER")
    failed = total - succeeded
    lags = [max(0.0, r.started_ts - r.scheduled_ts) for r in records]
    on_time = sum(1 for lag in lags if lag <= on_time_lag_budget_sec)

    success_rate = succeeded / total
    on_time_rate = on_time / total
    error_budget = max(1e-9, 1.0 - slo_target)
    observed_error_rate = failed / total
    burn_rate = observed_error_rate / error_budget
    budget_remaining = max(0.0, 1.0 - burn_rate)

    if burn_rate >= 6.0:
        alert = "CRITICAL_BURN"
    elif burn_rate >= 2.0:
        alert = "WARN_BURN"
    else:
        alert = "OK"

    return SLOReport(
        total_runs=total,
        succeeded_runs=succeeded,
        failed_runs=failed,
        dead_letter_runs=dlq,
        success_rate=round(success_rate, 6),
        on_time_rate=round(on_time_rate, 6),
        p50_dispatch_lag_sec=round(_percentile_nist_type7(lags, 50.0), 4),
        p95_dispatch_lag_sec=round(_percentile_nist_type7(lags, 95.0), 4),
        p99_dispatch_lag_sec=round(_percentile_nist_type7(lags, 99.0), 4),
        error_budget_remaining=round(budget_remaining, 6),
        burn_rate=round(burn_rate, 4),
        alert_state=alert,
    )
