#!/usr/bin/env python3
"""Cloud Data Warehouse credit/slot optimizer, storage pruning guard & micro-cent chargeback ledger."""
from __future__ import annotations

from typing import Any


class WarehouseCreditAndSlotOptimizer:
    """Computes Snowflake credit, BigQuery slot/TB, and Databricks DBU cost savings."""

    def evaluate_compute_savings(
        self,
        workloads: list[dict[str, Any]],
        auto_suspend_target_sec: int = 60,
    ) -> dict[str, Any]:
        if not workloads or auto_suspend_target_sec <= 0:
            raise ValueError("Non-empty workloads and positive auto_suspend_target_sec required")

        baseline_usd = 0.0
        optimized_usd = 0.0
        engines: set[str] = set()
        auto_suspend_compliant = True

        for w in workloads:
            eng = str(w.get("engine", "")).strip().lower()
            base_cost = float(w.get("baseline_monthly_usd", -1.0))
            opt_ratio = float(w.get("optimized_cost_ratio", -1.0))
            suspend_sec = int(w.get("auto_suspend_sec", 60))
            if eng not in ("snowflake", "bigquery", "databricks") or base_cost <= 0 or not (0.0 < opt_ratio <= 1.0):
                raise ValueError("Invalid workload record for compute optimization")
            if suspend_sec > auto_suspend_target_sec:
                auto_suspend_compliant = False
            engines.add(eng)
            baseline_usd += base_cost
            optimized_usd += base_cost * opt_ratio

        savings_usd = round(baseline_usd - optimized_usd, 2)
        savings_pct = round((savings_usd / baseline_usd) * 100.0, 2)
        return {
            "workloads_evaluated": len(workloads),
            "engines_covered": sorted(engines),
            "baseline_monthly_usd": round(baseline_usd, 2),
            "optimized_monthly_usd": round(optimized_usd, 2),
            "monthly_savings_usd": savings_usd,
            "savings_pct": savings_pct,
            "auto_suspend_compliant": auto_suspend_compliant,
            "savings_target_met": savings_pct >= 30.0 and auto_suspend_compliant,
        }


class StorageLifecycleAndPartitionGuard:
    """Evaluates Time-Travel/Delta Vacuum storage reclamation and partition pruning efficiency."""

    def evaluate_storage_and_pruning(
        self,
        tables: list[dict[str, Any]],
        max_time_travel_days: int = 7,
    ) -> dict[str, Any]:
        if not tables or max_time_travel_days <= 0:
            raise ValueError("Non-empty tables and positive max_time_travel_days required")

        total_gb = 0.0
        reclaimed_gb = 0.0
        pruned_ratios: list[float] = []
        oversized_tt_tables: list[str] = []

        for tbl in tables:
            tname = str(tbl.get("table_name", "")).strip()
            active_gb = float(tbl.get("active_gb", -1.0))
            stale_tt_gb = float(tbl.get("stale_time_travel_vacuum_gb", -1.0))
            tt_days = int(tbl.get("retention_days", -1))
            pruning_pct = float(tbl.get("partition_pruning_pct", -1.0))
            if not tname or active_gb < 0 or stale_tt_gb < 0 or tt_days < 0 or not (0.0 <= pruning_pct <= 100.0):
                raise ValueError("Invalid table metadata for storage & partition evaluation")
            total_gb += active_gb + stale_tt_gb
            reclaimed_gb += stale_tt_gb
            pruned_ratios.append(pruning_pct)
            if tt_days > max_time_travel_days:
                oversized_tt_tables.append(tname)

        avg_pruning = round(sum(pruned_ratios) / len(pruned_ratios), 2)
        return {
            "tables_audited": len(tables),
            "total_footprint_gb": round(total_gb, 2),
            "reclaimable_bloat_gb": round(reclaimed_gb, 2),
            "avg_partition_pruning_pct": avg_pruning,
            "oversized_retention_tables": oversized_tt_tables,
            "storage_hygiene_met": len(oversized_tt_tables) == 0 and avg_pruning >= 85.0,
        }


class DataWarehouseChargebackLedger:
    """Allocates Snowflake/BigQuery/Databricks bills in exact integer micro-cents (zero imbalance)."""

    def reconcile_chargeback(
        self,
        total_bill_usd: float,
        team_shares: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if total_bill_usd <= 0 or not team_shares:
            raise ValueError("Positive total_bill_usd and non-empty team_shares required")

        total_micro_cents = int(round(total_bill_usd * 1_000_000))
        total_credits = sum(float(t.get("units", 0.0)) for t in team_shares)
        if total_credits <= 0:
            raise ValueError("Total usage units must be positive")

        allocations: dict[str, int] = {}
        allocated = 0
        for idx, t in enumerate(team_shares):
            team = str(t.get("team", "")).strip()
            units = float(t.get("units", -1.0))
            if not team or units < 0:
                raise ValueError("Each team share requires non-empty team and units >= 0")
            if idx < len(team_shares) - 1:
                share = int((units / total_credits) * total_micro_cents)
                allocations[team] = allocations.get(team, 0) + share
                allocated += share
            else:
                remainder = total_micro_cents - allocated
                allocations[team] = allocations.get(team, 0) + remainder
                allocated += remainder

        imbalance = total_micro_cents - sum(allocations.values())
        return {
            "total_micro_cents": total_micro_cents,
            "allocated_micro_cents": sum(allocations.values()),
            "imbalance_micro_cents": imbalance,
            "team_allocations_micro_cents": allocations,
            "reconciled": imbalance == 0,
        }
