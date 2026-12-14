#!/usr/bin/env python3
"""
Book292 Companion Lab -- Module 2: Expand-Contract State Machine, Lock Queue Impact Analyzer & Live SQLite Harness.

Zero-dependency Python 3.11+ zero-downtime migration engines:
  - ExpandContractStateMachine: strict monotonic phase gate (INIT->EXPAND->DUAL_WRITE->BACKFILL->VERIFY->READ_SWITCH->STOP_OLD_WRITE->CONTRACT->COMPLETED)
    with instant rollback prior to CONTRACT and hard block against post-contract unsafe rollbacks
  - LockQueueImpactAnalyzer: models PostgreSQL DDL lock modes (AccessShare/ShareUpdateExclusive/Share/AccessExclusive),
    long-running query queue pileup, and lock_timeout retry survival
  - LiveSQLiteExpandContractHarness: live stdlib sqlite3 database executing real expand, dual-write,
    keyset-cursor batched backfill, parity checksum verification, and read cutover
"""
from __future__ import annotations

import hashlib
import sqlite3
from typing import Any


ORDERED_PHASES = [
    "INIT",
    "EXPAND",
    "DUAL_WRITE",
    "BACKFILL",
    "VERIFY",
    "READ_SWITCH",
    "STOP_OLD_WRITE",
    "CONTRACT",
    "COMPLETED",
]

SAFE_ROLLBACK_PHASES = {"EXPAND", "DUAL_WRITE", "BACKFILL", "VERIFY", "READ_SWITCH"}


class ExpandContractStateMachine:
    """Monotonic Expand-Contract orchestrator with pre-contract instant rollback and point-of-no-return guard."""

    def __init__(self, migration_id: str) -> None:
        self.migration_id = migration_id
        self.phase = "INIT"
        self.history: list[tuple[str, str, str]] = []
        self.gates_passed: dict[str, bool] = {
            "pitr_snapshot": False,
            "dual_write_active": False,
            "backfill_complete": False,
            "parity_verified": False,
            "old_readers_zero": False,
            "old_writers_zero": False,
        }

    def satisfy_gate(self, gate_name: str) -> None:
        if gate_name not in self.gates_passed:
            raise ValueError(f"Unknown gate: {gate_name}")
        self.gates_passed[gate_name] = True

    def advance(self, target_phase: str) -> dict[str, Any]:
        if target_phase not in ORDERED_PHASES:
            return {"ok": False, "phase": self.phase, "reason": f"UNKNOWN_PHASE:{target_phase}"}
        cur_idx = ORDERED_PHASES.index(self.phase)
        tgt_idx = ORDERED_PHASES.index(target_phase)
        if tgt_idx != cur_idx + 1:
            return {
                "ok": False,
                "phase": self.phase,
                "reason": f"NON_SEQUENTIAL_TRANSITION:{self.phase}->{target_phase}",
            }

        req_gate = {
            "EXPAND": "pitr_snapshot",
            "BACKFILL": "dual_write_active",
            "VERIFY": "backfill_complete",
            "READ_SWITCH": "parity_verified",
            "STOP_OLD_WRITE": "old_readers_zero",
            "CONTRACT": "old_writers_zero",
        }.get(target_phase)

        if req_gate and not self.gates_passed[req_gate]:
            return {
                "ok": False,
                "phase": self.phase,
                "reason": f"MISSING_PRECONDITION_GATE:{req_gate}",
            }

        prev = self.phase
        self.phase = target_phase
        self.history.append((prev, target_phase, "ADVANCE"))
        return {"ok": True, "previous_phase": prev, "phase": self.phase, "reason": "ADVANCED"}

    def rollback(self, reason: str = "operator_trigger") -> dict[str, Any]:
        if self.phase == "INIT":
            return {"ok": True, "phase": "INIT", "reason": "ALREADY_AT_INIT"}
        if self.phase not in SAFE_ROLLBACK_PHASES:
            return {
                "ok": False,
                "phase": self.phase,
                "reason": f"POINT_OF_NO_RETURN_PASSED:{self.phase}",
            }
        prev = self.phase
        target = "DUAL_WRITE" if self.phase == "READ_SWITCH" else "INIT"
        self.phase = target
        self.history.append((prev, target, f"ROLLBACK:{reason}"))
        return {"ok": True, "previous_phase": prev, "phase": target, "reason": f"ROLLED_BACK:{reason}"}


LOCK_CONFLICT_MATRIX: dict[str, dict[str, Any]] = {
    "AccessShareLock": {"blocks_reads": False, "blocks_writes": False, "risk": "LOW"},
    "ShareUpdateExclusiveLock": {"blocks_reads": False, "blocks_writes": False, "risk": "LOW"},
    "ShareLock": {"blocks_reads": False, "blocks_writes": True, "risk": "HIGH"},
    "ExclusiveLock": {"blocks_reads": False, "blocks_writes": True, "risk": "HIGH"},
    "AccessExclusiveLock": {"blocks_reads": True, "blocks_writes": True, "risk": "CRITICAL"},
}

DDL_OPERATION_LOCKS: dict[str, str] = {
    "CREATE_INDEX_CONCURRENTLY": "ShareUpdateExclusiveLock",
    "VALIDATE_CONSTRAINT": "ShareUpdateExclusiveLock",
    "CREATE_INDEX_BLOCKING": "ShareLock",
    "ADD_COLUMN_NULLABLE": "AccessExclusiveLock",
    "ADD_CONSTRAINT_NOT_VALID": "ShareRowExclusiveLock",
    "ALTER_COLUMN_TYPE": "AccessExclusiveLock",
    "SET_NOT_NULL_DIRECT": "AccessExclusiveLock",
    "DROP_COLUMN": "AccessExclusiveLock",
}


class LockQueueImpactAnalyzer:
    """Analyze DDL lock-queue pileup risk when an active long-running query holds AccessShareLock."""

    def analyze(
        self,
        operation: str,
        active_long_query_ms: int,
        lock_timeout_ms: int,
        incoming_qps: int,
        ddl_hold_ms: int = 50,
    ) -> dict[str, Any]:
        if operation not in DDL_OPERATION_LOCKS:
            raise ValueError(f"Unknown DDL operation: {operation}")
        if active_long_query_ms < 0 or lock_timeout_ms < 0 or incoming_qps < 0:
            raise ValueError("Timing and QPS metrics must be non-negative")

        lock_mode = DDL_OPERATION_LOCKS[operation]
        info = LOCK_CONFLICT_MATRIX.get(lock_mode, {"blocks_reads": False, "blocks_writes": True, "risk": "MEDIUM"})
        blocks_reads = info["blocks_reads"]
        blocks_writes = info["blocks_writes"]

        # Queue pileup occurs when AccessExclusiveLock waits behind a long query and blocks new queries behind it
        waits_for_long_query = (lock_mode == "AccessExclusiveLock") and (active_long_query_ms > 0)
        timed_out_safely = waits_for_long_query and (lock_timeout_ms > 0) and (lock_timeout_ms < active_long_query_ms)

        if not waits_for_long_query:
            blocked_window_ms = ddl_hold_ms if (blocks_reads or blocks_writes) else 0
            queued_requests = int(round((blocked_window_ms / 1000.0) * incoming_qps)) if (blocks_reads or blocks_writes) else 0
            verdict = "SAFE" if not blocks_reads and not blocks_writes else ("CAUTION_BRIEF_LOCK" if blocked_window_ms <= 200 else "OUTAGE_RISK")
        elif timed_out_safely:
            blocked_window_ms = lock_timeout_ms
            queued_requests = int(round((lock_timeout_ms / 1000.0) * incoming_qps))
            verdict = "ABORTED_BY_LOCK_TIMEOUT_RETRY"
        else:
            # No lock_timeout or lock_timeout >= long query -> full pileup!
            blocked_window_ms = active_long_query_ms + ddl_hold_ms
            queued_requests = int(round((blocked_window_ms / 1000.0) * incoming_qps))
            verdict = "LOCK_QUEUE_PILEUP_OUTAGE"

        return {
            "operation": operation,
            "lock_mode": lock_mode,
            "blocks_reads": blocks_reads,
            "blocks_writes": blocks_writes,
            "timed_out_safely": timed_out_safely,
            "blocked_window_ms": blocked_window_ms,
            "estimated_queued_requests": queued_requests,
            "verdict": verdict,
        }


class LiveSQLiteExpandContractHarness:
    """Runnable stdlib sqlite3 demonstration of Expand -> Dual-Write -> Batched Backfill -> Parity -> Cutover."""

    def __init__(self) -> None:
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute("PRAGMA foreign_keys = ON;")
        self.dual_write_enabled = False
        self.read_from_v2 = False
        self.conn.execute(
            """
            CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                customer_id TEXT NOT NULL,
                amount_dollars REAL NOT NULL
            );
            """
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def seed_legacy_orders(self, rows: list[tuple[int, str, float]]) -> None:
        self.conn.executemany(
            "INSERT INTO orders (id, customer_id, amount_dollars) VALUES (?, ?, ?)",
            rows,
        )
        self.conn.commit()

    def expand_schema_add_minor_cents(self) -> None:
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(orders)").fetchall()}
        if "amount_cents_v2" not in cols:
            self.conn.execute("ALTER TABLE orders ADD COLUMN amount_cents_v2 INTEGER;")
            self.conn.commit()

    def enable_dual_write(self, enabled: bool = True) -> None:
        self.dual_write_enabled = enabled

    def insert_order(self, order_id: int, customer_id: str, amount_dollars: float) -> None:
        cents = int(round(amount_dollars * 100))
        if self.dual_write_enabled:
            self.conn.execute(
                "INSERT INTO orders (id, customer_id, amount_dollars, amount_cents_v2) VALUES (?, ?, ?, ?)",
                (order_id, customer_id, amount_dollars, cents),
            )
        else:
            self.conn.execute(
                "INSERT INTO orders (id, customer_id, amount_dollars) VALUES (?, ?, ?)",
                (order_id, customer_id, amount_dollars),
            )
        self.conn.commit()

    def backfill_batch(self, last_id: int, batch_size: int) -> dict[str, Any]:
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1")
        rows = self.conn.execute(
            "SELECT id, amount_dollars FROM orders WHERE id > ? AND amount_cents_v2 IS NULL ORDER BY id ASC LIMIT ?",
            (last_id, batch_size),
        ).fetchall()
        if not rows:
            return {"updated": 0, "next_cursor": last_id, "done": True}
        updates = [(int(round(amt * 100)), oid) for oid, amt in rows]
        self.conn.executemany(
            "UPDATE orders SET amount_cents_v2 = ? WHERE id = ? AND amount_cents_v2 IS NULL",
            updates,
        )
        self.conn.commit()
        return {"updated": len(updates), "next_cursor": rows[-1][0], "done": False}

    def verify_parity(self) -> dict[str, Any]:
        rows = self.conn.execute("SELECT id, amount_dollars, amount_cents_v2 FROM orders ORDER BY id ASC").fetchall()
        mismatches: list[int] = []
        null_count = 0
        h_v1 = hashlib.sha256()
        h_v2 = hashlib.sha256()
        for oid, amt_d, amt_c in rows:
            exp_c = int(round(amt_d * 100))
            h_v1.update(f"{oid}:{exp_c}|".encode("utf-8"))
            if amt_c is None:
                null_count += 1
                mismatches.append(oid)
                h_v2.update(f"{oid}:NULL|".encode("utf-8"))
            else:
                h_v2.update(f"{oid}:{amt_c}|".encode("utf-8"))
                if amt_c != exp_c:
                    mismatches.append(oid)
        d1 = h_v1.hexdigest()
        d2 = h_v2.hexdigest()
        return {
            "total_rows": len(rows),
            "null_v2_rows": null_count,
            "mismatches": mismatches,
            "checksum_v1": d1,
            "checksum_v2": d2,
            "parity_match": (len(mismatches) == 0 and d1 == d2),
        }

    def switch_reads_to_v2(self) -> dict[str, Any]:
        p = self.verify_parity()
        if not p["parity_match"]:
            return {"switched": False, "reason": "PARITY_CHECK_FAILED", "mismatches": p["mismatches"]}
        self.read_from_v2 = True
        return {"switched": True, "reason": "READS_ON_V2", "checksum": p["checksum_v2"]}

    def read_order_cents(self, order_id: int) -> int | None:
        row = self.conn.execute(
            "SELECT amount_dollars, amount_cents_v2 FROM orders WHERE id = ?",
            (order_id,),
        ).fetchone()
        if row is None:
            return None
        if self.read_from_v2:
            return row[1]
        return int(round(row[0] * 100))
