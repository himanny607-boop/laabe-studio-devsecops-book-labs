#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Lab #117 (Book 328) -- Lock-Safe DDL Planner, Expand-Contract FSM & Chunked Backfill Controller
Zero-dependency Python 3.11+ stdlib implementation:
  - PostgreSQL / MySQL DDL lock-level classifier & lock-queue amplification simulator
  - Strict Expand-Contract state machine (EXPAND -> DUAL_WRITE -> BACKFILL -> VERIFY -> SWITCH_READ -> CONTRACT)
  - Adaptive ChunkedBackfillController with replica-lag backpressure, bloat throttle, and resume checkpoints
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


EXPAND_CONTRACT_PHASES = [
    "INIT",
    "EXPAND",
    "DUAL_WRITE",
    "BACKFILL",
    "VERIFY",
    "SWITCH_READ",
    "CONTRACT",
]

LOCK_SEVERITY = {
    "ACCESS SHARE": 1,
    "ROW SHARE": 2,
    "ROW EXCLUSIVE": 3,
    "SHARE UPDATE EXCLUSIVE": 4,
    "SHARE": 5,
    "SHARE ROW EXCLUSIVE": 6,
    "EXCLUSIVE": 7,
    "ACCESS EXCLUSIVE": 8,
}


def classify_ddl_lock(sql: str) -> Dict[str, Any]:
    """Classify lock mode and rewrite hazard for a PostgreSQL DDL statement."""
    s = sql.strip()
    su = re.sub(r"\s+", " ", s).upper()
    if "CREATE INDEX CONCURRENTLY" in su or "CREATE UNIQUE INDEX CONCURRENTLY" in su or "DROP INDEX CONCURRENTLY" in su:
        return {"lock_mode": "SHARE UPDATE EXCLUSIVE", "blocks_reads": False, "blocks_writes": False, "rewrites_table": False}
    if "VALIDATE CONSTRAINT" in su:
        return {"lock_mode": "SHARE UPDATE EXCLUSIVE", "blocks_reads": False, "blocks_writes": False, "rewrites_table": False}
    if "CREATE INDEX" in su or "CREATE UNIQUE INDEX" in su:
        return {"lock_mode": "SHARE", "blocks_reads": False, "blocks_writes": True, "rewrites_table": False}
    if "ALTER COLUMN" in su and " TYPE " in su:
        return {"lock_mode": "ACCESS EXCLUSIVE", "blocks_reads": True, "blocks_writes": True, "rewrites_table": True}
    if "ADD CONSTRAINT" in su and "NOT VALID" in su:
        return {"lock_mode": "SHARE ROW EXCLUSIVE", "blocks_reads": False, "blocks_writes": True, "rewrites_table": False}
    if "ADD COLUMN" in su and any(v in su for v in ("RANDOM(", "GEN_RANDOM_UUID(", "CLOCK_TIMESTAMP(")):
        return {"lock_mode": "ACCESS EXCLUSIVE", "blocks_reads": True, "blocks_writes": True, "rewrites_table": True}
    if "ADD COLUMN" in su:
        return {"lock_mode": "ACCESS EXCLUSIVE", "blocks_reads": True, "blocks_writes": True, "rewrites_table": False}
    if "DROP COLUMN" in su or "RENAME " in su or "SET NOT NULL" in su or "DROP INDEX" in su:
        return {"lock_mode": "ACCESS EXCLUSIVE", "blocks_reads": True, "blocks_writes": True, "rewrites_table": False}
    return {"lock_mode": "SHARE UPDATE EXCLUSIVE", "blocks_reads": False, "blocks_writes": False, "rewrites_table": False}


def simulate_lock_queue(
    ddl_sql: str,
    lock_timeout_ms: int,
    active_queries_ms: List[int],
    max_retries: int = 3,
) -> Dict[str, Any]:
    """Simulate whether a DDL statement acquires its lock safely or triggers lock-queue pileup."""
    info = classify_ddl_lock(ddl_sql)
    if lock_timeout_ms <= 0:
        return {
            "safe": False,
            "reason": "unbounded_lock_timeout",
            "lock_mode": info["lock_mode"],
            "estimated_queue_wait_ms": max(active_queries_ms, default=0),
        }
    longest_active = max(active_queries_ms, default=0)
    if info["lock_mode"] == "ACCESS EXCLUSIVE":
        if longest_active > lock_timeout_ms:
            return {
                "safe": True,
                "outcome": "TIMEOUT_ABORT_SAFE",
                "lock_mode": info["lock_mode"],
                "longest_blocker_ms": longest_active,
                "retries_remaining": max(0, max_retries - 1),
                "outage_prevented": True,
            }
        return {
            "safe": not info["rewrites_table"],
            "outcome": "ACQUIRED_WITH_REWRITE_HAZARD" if info["rewrites_table"] else "ACQUIRED_FAST",
            "lock_mode": info["lock_mode"],
            "longest_blocker_ms": longest_active,
            "outage_prevented": not info["rewrites_table"],
        }
    return {
        "safe": not info["blocks_writes"],
        "outcome": "ONLINE_ACQUIRED" if not info["blocks_writes"] else "WRITE_BLOCKING_LOCK",
        "lock_mode": info["lock_mode"],
        "longest_blocker_ms": longest_active,
        "outage_prevented": not info["blocks_writes"],
    }


@dataclass
class ExpandContractStateMachine:
    migration_id: str
    phase: str = "INIT"
    history: List[str] = field(default_factory=list)
    dual_write_active: bool = False
    backfill_complete: bool = False
    parity_verified: bool = False
    n_minus_1_drained: bool = False

    def advance(self, target_phase: str) -> str:
        if target_phase not in EXPAND_CONTRACT_PHASES:
            raise ValueError(f"Unknown phase '{target_phase}'")
        cur_idx = EXPAND_CONTRACT_PHASES.index(self.phase)
        tgt_idx = EXPAND_CONTRACT_PHASES.index(target_phase)
        if tgt_idx != cur_idx + 1:
            raise RuntimeError(f"Illegal phase jump {self.phase} -> {target_phase}; must advance sequentially")
        if target_phase == "BACKFILL" and not self.dual_write_active:
            raise RuntimeError("Cannot start BACKFILL before dual_write_active is True")
        if target_phase == "VERIFY" and not self.backfill_complete:
            raise RuntimeError("Cannot enter VERIFY before backfill_complete is True")
        if target_phase == "SWITCH_READ" and not self.parity_verified:
            raise RuntimeError("Cannot SWITCH_READ before parity_verified is True")
        if target_phase == "CONTRACT" and not self.n_minus_1_drained:
            raise RuntimeError("Cannot CONTRACT before N-1 instances are drained")
        self.phase = target_phase
        self.history.append(target_phase)
        return self.phase

    def rollback_reads(self) -> str:
        if self.phase != "SWITCH_READ":
            raise RuntimeError("Instant read rollback is only valid during SWITCH_READ bake window")
        self.phase = "VERIFY"
        self.history.append("ROLLBACK->VERIFY")
        return self.phase


@dataclass
class BackfillCheckpoint:
    last_pk: int = 0
    rows_processed: int = 0
    batches_completed: int = 0
    pauses_triggered: int = 0
    current_batch_size: int = 1000


class ChunkedBackfillController:
    """Adaptive chunked backfill scheduler with replica-lag and dead-tuple backpressure."""

    def __init__(
        self,
        initial_batch_size: int = 2000,
        min_batch_size: int = 200,
        max_batch_size: int = 5000,
        max_replica_lag_ms: int = 1500,
        max_bloat_pct: float = 20.0,
    ) -> None:
        if initial_batch_size <= 0 or max_batch_size > 10000 or min_batch_size <= 0 or min_batch_size > max_batch_size:
            raise ValueError("Invalid backfill batch bounds")
        self.min_batch_size = min_batch_size
        self.max_batch_size = max_batch_size
        self.max_replica_lag_ms = max_replica_lag_ms
        self.max_bloat_pct = max_bloat_pct
        self.checkpoint = BackfillCheckpoint(current_batch_size=min(initial_batch_size, max_batch_size))

    def step(
        self,
        total_rows: int,
        replica_lag_ms: int,
        dead_tuple_bloat_pct: float = 5.0,
    ) -> Dict[str, Any]:
        remaining = max(0, total_rows - self.checkpoint.last_pk)
        if remaining == 0:
            return {"action": "DONE", "processed": 0, "checkpoint_pk": self.checkpoint.last_pk}

        if replica_lag_ms > self.max_replica_lag_ms or dead_tuple_bloat_pct > self.max_bloat_pct:
            self.checkpoint.pauses_triggered += 1
            self.checkpoint.current_batch_size = max(self.min_batch_size, self.checkpoint.current_batch_size // 2)
            return {
                "action": "PAUSE_BACKPRESSURE",
                "processed": 0,
                "next_batch_size": self.checkpoint.current_batch_size,
                "replica_lag_ms": replica_lag_ms,
                "dead_tuple_bloat_pct": dead_tuple_bloat_pct,
                "checkpoint_pk": self.checkpoint.last_pk,
            }

        chunk = min(remaining, self.checkpoint.current_batch_size)
        self.checkpoint.last_pk += chunk
        self.checkpoint.rows_processed += chunk
        self.checkpoint.batches_completed += 1

        # Gentle ramp-up if lag is comfortably below 40% ceiling
        if replica_lag_ms < int(self.max_replica_lag_ms * 0.4) and dead_tuple_bloat_pct < self.max_bloat_pct * 0.5:
            self.checkpoint.current_batch_size = min(
                self.max_batch_size,
                int(self.checkpoint.current_batch_size * 1.25),
            )
        return {
            "action": "PROCESS_BATCH",
            "processed": chunk,
            "next_batch_size": self.checkpoint.current_batch_size,
            "checkpoint_pk": self.checkpoint.last_pk,
            "progress_pct": round((self.checkpoint.last_pk / max(1, total_rows)) * 100.0, 2),
        }
