#!/usr/bin/env python3
"""
Book271 Companion Lab -- Zero-Warehouse FinOps, Out-of-Core Spill & Incremental Watermark Engine.
Zero-dependency Python 3.11+ analytical architecture & TCO calculator covering:
  - Out-of-core DuckDB memory_limit, thread pinning, and NVMe temp_directory spill sizing
  - Cloud Data Warehouse (Snowflake/BigQuery-style) vs Local-First DuckDB + S3/R2 Parquet TCO
  - Incremental watermark & idempotent partition rewrite planner
  - End-to-end Zero-Warehouse migration ROI & SLA gate evaluation
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class WorkloadProfile:
    name: str
    dataset_tb: float
    daily_scanned_tb: float
    daily_compute_hours: float
    warehouse_credit_usd_per_hr: float = 6.0  # e.g., Medium warehouse ~2-4 credits/hr
    warehouse_storage_usd_per_tb_mo: float = 23.0
    object_store_usd_per_tb_mo: float = 15.0  # R2/S3 Standard-IA
    duckdb_node_usd_per_hr: float = 0.65  # e.g., 16 vCPU / 64 GB RAM NVMe spot/ephemeral
    duckdb_speedup_factor: float = 1.6  # Local NVMe + zero cold-start + Parquet pruning
    monthly_egress_tb: float = 0.0
    egress_usd_per_tb: float = 0.0  # $0 on Cloudflare R2 or same-region VPC endpoint


def plan_duckdb_memory_and_spill(
    host_ram_gb: float,
    vcpus: int,
    *,
    build_side_rows: int,
    avg_build_row_bytes: int,
    ram_utilization_ratio: float = 0.75,
    spill_safety_multiplier: float = 2.5,
) -> dict[str, Any]:
    """Compute safe DuckDB memory_limit, pinned threads, and NVMe temp_directory spill budget."""
    if host_ram_gb <= 0 or vcpus <= 0:
        raise ValueError("host_ram_gb and vcpus must be positive")
    if build_side_rows < 0 or avg_build_row_bytes <= 0:
        raise ValueError("Invalid build-side row parameters")
    if not (0.4 <= ram_utilization_ratio <= 0.85):
        raise ValueError("ram_utilization_ratio must be in [0.4, 0.85]")

    memory_limit_gb = round(host_ram_gb * ram_utilization_ratio, 2)
    os_headroom_gb = round(host_ram_gb - memory_limit_gb, 2)
    # Hash table overhead ~1.65x raw build-side payload
    est_hash_table_gb = round((build_side_rows * avg_build_row_bytes * 1.65) / (1024 ** 3), 3)
    will_spill = est_hash_table_gb > (memory_limit_gb * 0.70)
    recommended_nvme_spill_gb = (
        round(max(20.0, est_hash_table_gb * spill_safety_multiplier), 1) if will_spill else round(max(16.0, memory_limit_gb * 0.5), 1)
    )
    pinned_threads = max(1, vcpus)

    return {
        "host_ram_gb": host_ram_gb,
        "recommended_memory_limit_gb": memory_limit_gb,
        "os_page_cache_headroom_gb": os_headroom_gb,
        "recommended_threads": pinned_threads,
        "est_hash_table_gb": est_hash_table_gb,
        "will_spill_to_disk": will_spill,
        "recommended_temp_directory_gb": recommended_nvme_spill_gb,
        "preserve_insertion_order": False if will_spill or est_hash_table_gb >= 4.0 else True,
        "sql_pragmas": [
            f"SET memory_limit = '{memory_limit_gb}GB';",
            f"SET threads = {pinned_threads};",
            "SET temp_directory = '/mnt/nvme/duckdb_spill';",
            f"SET preserve_insertion_order = {'false' if (will_spill or est_hash_table_gb >= 4.0) else 'true'};",
        ],
    }


def compare_zero_warehouse_tco(
    profile: WorkloadProfile,
    *,
    migration_engineering_usd: float = 4500.0,
    pruning_io_reduction_ratio: float = 0.65,
) -> dict[str, Any]:
    """Compare monthly & annual TCO between Cloud Data Warehouse and DuckDB + Parquet Zero-Warehouse."""
    if profile.dataset_tb <= 0 or profile.daily_compute_hours < 0:
        raise ValueError("Invalid dataset_tb or daily_compute_hours")
    if not (0.0 <= pruning_io_reduction_ratio <= 0.95):
        raise ValueError("pruning_io_reduction_ratio must be in [0.0, 0.95]")

    days_mo = 30.0
    # Cloud Data Warehouse monthly cost (compute + storage)
    wh_compute_mo = profile.daily_compute_hours * days_mo * profile.warehouse_credit_usd_per_hr
    wh_storage_mo = profile.dataset_tb * profile.warehouse_storage_usd_per_tb_mo
    wh_total_mo = wh_compute_mo + wh_storage_mo

    # Zero-Warehouse DuckDB + Parquet monthly cost
    effective_duckdb_hours_day = (
        profile.daily_compute_hours * (1.0 - pruning_io_reduction_ratio * 0.45) / max(profile.duckdb_speedup_factor, 0.5)
    )
    duck_compute_mo = effective_duckdb_hours_day * days_mo * profile.duckdb_node_usd_per_hr
    # Parquet ZSTD typically saves ~20% vs proprietary warehouse compressed TB billing or matches it closely
    duck_storage_mo = profile.dataset_tb * profile.object_store_usd_per_tb_mo
    duck_egress_mo = profile.monthly_egress_tb * profile.egress_usd_per_tb
    duck_total_mo = duck_compute_mo + duck_storage_mo + duck_egress_mo

    monthly_savings = wh_total_mo - duck_total_mo
    annual_savings = monthly_savings * 12.0
    savings_pct = (monthly_savings / wh_total_mo * 100.0) if wh_total_mo > 0 else 0.0
    payback_days = (
        round((migration_engineering_usd / (monthly_savings / days_mo)), 1)
        if monthly_savings > 0
        else None
    )

    return {
        "workload": profile.name,
        "warehouse_monthly_usd": round(wh_total_mo, 2),
        "warehouse_compute_monthly_usd": round(wh_compute_mo, 2),
        "warehouse_storage_monthly_usd": round(wh_storage_mo, 2),
        "zero_warehouse_monthly_usd": round(duck_total_mo, 2),
        "duckdb_compute_monthly_usd": round(duck_compute_mo, 2),
        "object_storage_monthly_usd": round(duck_storage_mo, 2),
        "egress_monthly_usd": round(duck_egress_mo, 2),
        "monthly_savings_usd": round(monthly_savings, 2),
        "annual_savings_usd": round(annual_savings, 2),
        "cost_reduction_pct": round(savings_pct, 2),
        "payback_days": payback_days,
        "recommended_architecture": (
            "ZERO_WAREHOUSE_DUCKDB_PARQUET"
            if (profile.dataset_tb <= 10.0 and savings_pct >= 35.0)
            else "HYBRID_DUCKDB_PLUS_CLOUD_WAREHOUSE"
        ),
    }


def plan_incremental_watermark_batch(
    last_watermark_ts: int,
    incoming_events: list[dict[str, Any]],
    *,
    late_arrival_grace_s: int = 3600,
    partition_granularity_s: int = 86400,
) -> dict[str, Any]:
    """
    Deterministic incremental watermark & idempotent partition rewrite planner.
    Separates on-time events, late-arriving backfill partitions, and out-of-window drops.
    """
    if last_watermark_ts < 0 or late_arrival_grace_s < 0 or partition_granularity_s <= 0:
        raise ValueError("Invalid watermark or granularity parameters")

    accepted_ids: set[str] = set()
    deduped_events: list[dict[str, Any]] = []
    duplicate_count = 0
    dropped_too_old = 0
    touched_partitions: set[int] = set()
    max_ts = last_watermark_ts
    min_cutoff = max(0, last_watermark_ts - late_arrival_grace_s)

    for ev in incoming_events:
        eid = str(ev["event_id"])
        ets = int(ev["event_ts"])
        if eid in accepted_ids:
            duplicate_count += 1
            continue
        if ets < min_cutoff:
            dropped_too_old += 1
            continue
        accepted_ids.add(eid)
        deduped_events.append(ev)
        part_bucket = ets // partition_granularity_s
        touched_partitions.add(part_bucket)
        if ets > max_ts:
            max_ts = ets

    return {
        "previous_watermark_ts": last_watermark_ts,
        "next_watermark_ts": max_ts,
        "incoming_total": len(incoming_events),
        "accepted_unique": len(deduped_events),
        "duplicates_removed": duplicate_count,
        "dropped_outside_grace": dropped_too_old,
        "partitions_to_rewrite": sorted(touched_partitions),
        "partition_rewrite_count": len(touched_partitions),
        "idempotent_atomic_swap_required": len(touched_partitions) > 0,
    }


def evaluate_zero_warehouse_sla(
    query_latencies_ms: list[float],
    *,
    p95_sla_ms: float = 2500.0,
    p99_sla_ms: float = 5000.0,
) -> dict[str, Any]:
    if not query_latencies_ms:
        raise ValueError("query_latencies_ms must not be empty")
    if any(x < 0 for x in query_latencies_ms):
        raise ValueError("Latencies must be non-negative")
    ordered = sorted(query_latencies_ms)
    n = len(ordered)

    def _pct(p: float) -> float:
        idx = min(n - 1, max(0, math.ceil(p * n) - 1))
        return round(ordered[idx], 2)

    p50 = _pct(0.50)
    p95 = _pct(0.95)
    p99 = _pct(0.99)
    passed = p95 <= p95_sla_ms and p99 <= p99_sla_ms
    return {
        "samples": n,
        "p50_ms": p50,
        "p95_ms": p95,
        "p99_ms": p99,
        "p95_sla_ms": p95_sla_ms,
        "p99_sla_ms": p99_sla_ms,
        "sla_passed": passed,
    }
