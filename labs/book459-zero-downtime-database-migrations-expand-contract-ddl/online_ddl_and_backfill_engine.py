#!/usr/bin/env python3
"""Expand-Contract online DDL planner, chunked backfill lag throttler & shard micro-cent ledger."""
from __future__ import annotations

from typing import Any


class ExpandContractDdlPlanAuditor:
    """Validates DDL migration steps for lock_timeout, concurrent indexes & two-step constraints."""

    def evaluate_ddl_plan(self, steps: list[dict[str, Any]]) -> dict[str, Any]:
        if not steps:
            raise ValueError("Non-empty DDL steps list required")

        violations: list[str] = []
        max_lock_ms = 0

        for st in steps:
            sid = str(st.get("step_id", "")).strip()
            op = str(st.get("operation", "")).strip().upper()
            lock_ms = int(st.get("lock_timeout_ms", 999999))
            stmt_ms = int(st.get("statement_timeout_ms", 999999))
            concurrent = bool(st.get("concurrent_index", False))
            not_valid_two_step = bool(st.get("not_valid_two_step", False))
            has_hold_window = bool(st.get("deprecation_hold_met", False))
            if not sid or not op or lock_ms <= 0 or stmt_ms <= 0:
                raise ValueError("Each DDL step requires valid step_id, operation, and positive timeouts")

            max_lock_ms = max(max_lock_ms, lock_ms)
            if lock_ms > 2000 or stmt_ms > 30000:
                violations.append(f"{sid}:UNBOUNDED_TIMEOUT")
            if op == "CREATE_INDEX" and not concurrent:
                violations.append(f"{sid}:BLOCKING_INDEX_BUILD")
            if op in {"ADD_CHECK", "ADD_FK"} and not not_valid_two_step:
                violations.append(f"{sid}:LOCKING_CONSTRAINT_VALIDATION")
            if op in {"DROP_COLUMN", "DROP_TABLE"} and not has_hold_window:
                violations.append(f"{sid}:PREMATURE_CONTRACT_DROP")

        return {
            "steps_evaluated": len(steps),
            "max_lock_timeout_ms": max_lock_ms,
            "violation_count": len(violations),
            "violations": violations,
            "ddl_plan_safe": len(violations) == 0,
        }


class ChunkedBackfillAndLagThrottler:
    """Evaluates chunked table backfill batches, replica lag breakers & shadow-diff parity."""

    def evaluate_batches(self, batches: list[dict[str, Any]]) -> dict[str, Any]:
        if not batches:
            raise ValueError("Non-empty batches list required")

        total_rows = 0
        mismatched_rows = 0
        throttled_batches = 0
        violations: list[str] = []

        for b in batches:
            bid = str(b.get("batch_id", "")).strip()
            rows = int(b.get("batch_rows", 0))
            lag_ms = float(b.get("replica_lag_ms", 99999.0))
            mismatches = int(b.get("shadow_mismatch_rows", -1))
            if not bid or rows <= 0 or mismatches < 0 or lag_ms < 0:
                raise ValueError("Invalid batch metrics")

            total_rows += rows
            mismatched_rows += mismatches
            if rows > 10000:
                violations.append(f"{bid}:BATCH_SIZE_GT_10000")
            if lag_ms > 1500.0:
                throttled_batches += 1
                violations.append(f"{bid}:REPLICA_LAG_BREAKER_TRIPPED")

        mismatch_pct = round((mismatched_rows / total_rows) * 100.0, 6) if total_rows > 0 else 0.0
        if mismatch_pct > 0.01:
            violations.append("SHADOW_PARITY_MISMATCH_GT_0_01_PCT")

        return {
            "batches_evaluated": len(batches),
            "total_rows_processed": total_rows,
            "throttled_batches": throttled_batches,
            "shadow_mismatch_pct": mismatch_pct,
            "violation_count": len(violations),
            "violations": violations,
            "backfill_compliant": len(violations) == 0,
        }


class MigrationCostAndShardMicroCentLedger:
    """Allocates migration compute, shadow-cluster & backfill IO spend in exact integer micro-cents."""

    def reconcile_shard_migration_cost(
        self,
        total_migration_usd: float,
        shard_shares: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if total_migration_usd <= 0 or not shard_shares:
            raise ValueError("Positive total_migration_usd and non-empty shard_shares required")

        total_micro_cents = int(round(total_migration_usd * 1_000_000))
        total_units = sum(float(s.get("backfill_rows_millions", 0.0)) for s in shard_shares)
        if total_units <= 0:
            raise ValueError("Total backfill_rows_millions must be positive")

        allocations: dict[str, int] = {}
        allocated = 0
        for idx, sh in enumerate(shard_shares):
            shard = str(sh.get("shard_id", "")).strip()
            units = float(sh.get("backfill_rows_millions", -1.0))
            if not shard or units < 0:
                raise ValueError("Each shard share requires shard_id and units >= 0")
            if idx < len(shard_shares) - 1:
                share = int((units / total_units) * total_micro_cents)
                allocations[shard] = allocations.get(shard, 0) + share
                allocated += share
            else:
                remainder = total_micro_cents - allocated
                allocations[shard] = allocations.get(shard, 0) + remainder
                allocated += remainder

        imbalance = total_micro_cents - sum(allocations.values())
        return {
            "total_micro_cents": total_micro_cents,
            "allocated_micro_cents": sum(allocations.values()),
            "imbalance_micro_cents": imbalance,
            "shard_allocations_micro_cents": allocations,
            "reconciled": imbalance == 0,
        }
