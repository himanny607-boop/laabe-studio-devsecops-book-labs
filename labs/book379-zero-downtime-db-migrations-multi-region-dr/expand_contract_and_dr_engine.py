#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 379 Companion Lab (Lab #142): Expand-Contract Planner, Multi-Region DR & Backfill Throttle Engine
Zero third-party dependencies (Python 3.11+ pure stdlib).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


class UnsafeMigrationError(ValueError):
    """Raised in strict mode when an online DDL or multi-region failover invariant is violated."""


@dataclass(frozen=True)
class MigrationStep:
    step_id: str
    ddl_type: str  # ADD_NULLABLE, CREATE_INDEX_CONCURRENTLY, DUAL_WRITE_TRIGGER, BACKFILL_BATCH, DROP_COLUMN_CONTRACT
    table_rows: int
    lock_timeout_ms: int
    uses_concurrently: bool
    has_expand_phase: bool = True


class ExpandContractMigrationPlanner:
    """Validates schema changes against zero-downtime lock-safety and 4-phase expand/contract rules."""

    BLOCKING_TYPES = frozenset({"DROP_COLUMN_CONTRACT", "ALTER_NOT_NULL_FULL_SCAN", "REWRITE_TABLE"})

    def evaluate_plan(self, steps: List[MigrationStep], strict: bool = False) -> Dict[str, Any]:
        unsafe: List[Dict[str, Any]] = []
        max_lock_risk_ms = 0
        for st in steps:
            max_lock_risk_ms = max(max_lock_risk_ms, st.lock_timeout_ms)
            issues: List[str] = []
            if st.lock_timeout_ms > 2000 or st.lock_timeout_ms <= 0:
                issues.append("lock_timeout_out_of_bounds")
            if st.ddl_type == "CREATE_INDEX" and not st.uses_concurrently:
                issues.append("blocking_index_build")
            if st.ddl_type in self.BLOCKING_TYPES and not st.has_expand_phase:
                issues.append("missing_expand_phase")
            if st.ddl_type == "DROP_COLUMN_CONTRACT" and st.table_rows > 0 and not st.has_expand_phase:
                issues.append("premature_drop")
            if issues:
                if strict:
                    raise UnsafeMigrationError(f"Unsafe step {st.step_id}: {','.join(issues)}")
                unsafe.append({"step_id": st.step_id, "ddl_type": st.ddl_type, "issues": issues})

        return {
            "total_steps": len(steps),
            "safe": len(unsafe) == 0,
            "unsafe_count": len(unsafe),
            "unsafe_steps": unsafe,
            "max_lock_timeout_ms": max_lock_risk_ms,
        }


class MultiRegionReplicationSimulator:
    """Models multi-region quorum RPO/RTO, split-brain fencing epochs, and failover readiness."""

    def evaluate_failover(
        self,
        regions: int,
        wal_lag_ms: float,
        health_probe_interval_s: float,
        promotion_drain_s: float,
        fencing_epoch_current: int,
        fencing_epoch_new: int,
    ) -> Dict[str, Any]:
        rpo_seconds = round(wal_lag_ms / 1000.0, 3)
        rto_seconds = round((health_probe_interval_s * 3.0) + promotion_drain_s + (wal_lag_ms / 1000.0), 2)
        fencing_valid = fencing_epoch_new > fencing_epoch_current
        quorum_ok = regions >= 3 or (regions >= 2 and fencing_valid)
        sla_met = quorum_ok and fencing_valid and rpo_seconds <= 5.0 and rto_seconds <= 60.0
        readiness_score = 100.0
        if not fencing_valid:
            readiness_score -= 50.0
        if not quorum_ok:
            readiness_score -= 25.0
        if rpo_seconds > 5.0:
            readiness_score -= 15.0
        if rto_seconds > 60.0:
            readiness_score -= 15.0
        return {
            "regions": regions,
            "rpo_seconds": rpo_seconds,
            "rto_seconds": rto_seconds,
            "fencing_valid": fencing_valid,
            "quorum_ok": quorum_ok,
            "sla_met": sla_met,
            "dr_readiness_pct": max(0.0, round(readiness_score, 2)),
        }


class BackfillBatchThrottleCalculator:
    """Computes lag-aware batch sizes and zero-impact backfill duration for billion-row tables."""

    def compute_schedule(
        self,
        total_rows: int,
        current_replica_lag_ms: float,
        max_lag_budget_ms: float = 1000.0,
        base_batch_rows: int = 2500,
        base_sleep_ms: int = 50,
    ) -> Dict[str, Any]:
        ratio = current_replica_lag_ms / max(1.0, max_lag_budget_ms)
        if ratio >= 1.0:
            effective_batch = max(100, int(base_batch_rows * 0.1))
            sleep_ms = base_sleep_ms * 8
            mode = "THROTTLED_HEAVY"
        elif ratio >= 0.6:
            effective_batch = max(250, int(base_batch_rows * 0.5))
            sleep_ms = base_sleep_ms * 3
            mode = "THROTTLED_MODERATE"
        else:
            effective_batch = min(5000, base_batch_rows)
            sleep_ms = base_sleep_ms
            mode = "NOMINAL"
        total_batches = max(1, (total_rows + effective_batch - 1) // effective_batch)
        est_minutes = round((total_batches * (sleep_ms + 12.0)) / 60_000.0, 2)
        return {
            "mode": mode,
            "effective_batch_rows": effective_batch,
            "sleep_ms": sleep_ms,
            "total_batches": total_batches,
            "estimated_minutes": est_minutes,
        }
