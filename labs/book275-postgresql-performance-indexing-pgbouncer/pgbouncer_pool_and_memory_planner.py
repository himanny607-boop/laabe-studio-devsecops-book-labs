#!/usr/bin/env python3
"""
Book275 Companion Lab -- PostgreSQL Memory Budget, PgBouncer Transaction Pool Sizing,
Lock Queue Blast-Radius Simulator & FinOps Right-Sizing Calculator.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import math
from typing import Any


def plan_postgres_memory_budget(
    host_ram_gb: float,
    host_vcpus: int,
    max_active_backends: int,
    *,
    avg_sort_ops_per_backend: float = 2.0,
    backend_base_mb: float = 10.0,
    os_reserve_pct: float = 0.15,
) -> dict[str, Any]:
    """Compute OOM-safe shared_buffers, effective_cache_size, work_mem, and maintenance_work_mem."""
    if host_ram_gb <= 0 or host_vcpus <= 0 or max_active_backends <= 0:
        raise ValueError("host_ram_gb, host_vcpus, and max_active_backends must be positive")
    ram_mb = host_ram_gb * 1024.0
    shared_buffers_mb = round(min(ram_mb * 0.25, max(256.0, ram_mb * 0.25)), 1)
    os_reserve_mb = round(ram_mb * os_reserve_pct, 1)
    backend_overhead_mb = round(max_active_backends * backend_base_mb, 1)
    autovacuum_workers = max(3, min(8, host_vcpus // 2))
    maintenance_work_mem_mb = round(min(2048.0, max(64.0, (ram_mb * 0.05) / autovacuum_workers)), 1)
    maint_total_mb = round(maintenance_work_mem_mb * autovacuum_workers, 1)

    available_for_work_mem = max(
        64.0,
        ram_mb - shared_buffers_mb - os_reserve_mb - backend_overhead_mb - maint_total_mb,
    )
    work_mem_pool_mb = available_for_work_mem * 0.40
    raw_work_mem_mb = work_mem_pool_mb / max(1.0, max_active_backends * avg_sort_ops_per_backend)
    work_mem_mb = int(max(4, min(64, math.floor(raw_work_mem_mb))))
    effective_cache_size_mb = int(round(ram_mb * 0.72))

    worst_case_pg_mb = round(
        shared_buffers_mb + backend_overhead_mb + maint_total_mb + (max_active_backends * avg_sort_ops_per_backend * work_mem_mb),
        1,
    )
    oom_safe = worst_case_pg_mb < (ram_mb - os_reserve_mb)
    return {
        "host_ram_mb": int(ram_mb),
        "shared_buffers_mb": int(round(shared_buffers_mb)),
        "effective_cache_size_mb": effective_cache_size_mb,
        "work_mem_mb": work_mem_mb,
        "maintenance_work_mem_mb": int(round(maintenance_work_mem_mb)),
        "autovacuum_max_workers": autovacuum_workers,
        "worst_case_pg_ram_mb": worst_case_pg_mb,
        "headroom_mb": round(ram_mb - worst_case_pg_mb, 1),
        "oom_safe": oom_safe,
    }


def size_pgbouncer_pool(
    app_instances: int,
    conns_per_instance: int,
    db_vcpus: int,
    avg_tx_ms: float,
    target_tps: float,
    *,
    per_backend_ram_mb: float = 12.0,
    max_queue_wait_ms: float = 15.0,
) -> dict[str, Any]:
    """Use Little's Law & CPU-core bounds to size PgBouncer transaction pool and quantify RAM savings."""
    if app_instances <= 0 or conns_per_instance <= 0 or db_vcpus <= 0 or avg_tx_ms <= 0 or target_tps <= 0:
        raise ValueError("All workload parameters must be positive")
    total_client_conns = app_instances * conns_per_instance
    active_concurrency = target_tps * (avg_tx_ms / 1000.0)
    littles_needed = math.ceil(active_concurrency / 0.70)
    cpu_optimal_cap = max(8, db_vcpus * 3)
    default_pool_size = max(8, min(cpu_optimal_cap, max(littles_needed, db_vcpus * 2)))
    reserve_pool_size = max(4, math.ceil(default_pool_size * 0.25))
    min_pool_size = max(4, math.ceil(default_pool_size * 0.30))
    max_client_conn = int(math.ceil(total_client_conns * 1.35))
    pg_max_connections = default_pool_size + reserve_pool_size + 20

    utilization = round(active_concurrency / default_pool_size, 4)
    saturated = active_concurrency >= default_pool_size * 0.95
    est_queue_ms = round(
        (avg_tx_ms * (utilization / max(0.05, 1.0 - min(0.95, utilization)))) / max(1, default_pool_size / 4.0),
        2,
    )
    direct_ram_mb = round(total_client_conns * per_backend_ram_mb, 1)
    pooled_ram_mb = round((default_pool_size + reserve_pool_size) * per_backend_ram_mb, 1)
    ram_saved_mb = round(max(0.0, direct_ram_mb - pooled_ram_mb), 1)
    ram_saved_pct = round((ram_saved_mb / max(1.0, direct_ram_mb)) * 100.0, 2)

    return {
        "pool_mode": "transaction",
        "total_client_conns": total_client_conns,
        "active_concurrency_littles_law": round(active_concurrency, 2),
        "default_pool_size": default_pool_size,
        "min_pool_size": min_pool_size,
        "reserve_pool_size": reserve_pool_size,
        "max_client_conn": max_client_conn,
        "recommended_pg_max_connections": pg_max_connections,
        "pool_utilization": utilization,
        "estimated_queue_wait_ms": est_queue_ms,
        "meets_queue_sla": (not saturated) and (est_queue_ms <= max_queue_wait_ms),
        "saturated": saturated,
        "direct_backend_ram_mb": direct_ram_mb,
        "pooled_backend_ram_mb": pooled_ram_mb,
        "ram_saved_mb": ram_saved_mb,
        "ram_saved_pct": ram_saved_pct,
    }


def simulate_lock_queue_impact(
    ddl_wait_seconds: float,
    incoming_rps: float,
    pool_size: int,
    *,
    lock_timeout_seconds: float | None = 2.0,
) -> dict[str, Any]:
    """Model AccessExclusiveLock queue pile-up during online DDL with vs. without lock_timeout."""
    if ddl_wait_seconds < 0 or incoming_rps < 0 or pool_size <= 0:
        raise ValueError("Invalid lock simulation inputs")
    effective_block_s = min(ddl_wait_seconds, lock_timeout_seconds) if lock_timeout_seconds is not None else ddl_wait_seconds
    blocked_requests = int(round(incoming_rps * effective_block_s))
    pool_exhausted = blocked_requests >= pool_size
    aborted_safely = lock_timeout_seconds is not None and ddl_wait_seconds > lock_timeout_seconds
    return {
        "effective_block_seconds": round(effective_block_s, 3),
        "blocked_requests": blocked_requests,
        "pool_exhausted": pool_exhausted,
        "ddl_aborted_safely_by_lock_timeout": aborted_safely,
        "risk_level": "SAFE" if (not pool_exhausted) else ("CONTAINED" if aborted_safely else "OUTAGE"),
    }


def evaluate_pg_sla_and_finops(
    latencies_ms: list[float],
    *,
    p95_budget_ms: float = 25.0,
    p99_budget_ms: float = 60.0,
    current_monthly_db_usd: float = 2400.0,
    optimized_monthly_db_usd: float = 850.0,
    engineering_hours: float = 16.0,
    hourly_rate_usd: float = 125.0,
) -> dict[str, Any]:
    """Evaluate P50/P95/P99 query latencies against SLA budgets and compute optimization FinOps ROI."""
    if not latencies_ms:
        raise ValueError("latencies_ms cannot be empty")
    ordered = sorted(float(x) for x in latencies_ms)
    n = len(ordered)

    def pct(p: float) -> float:
        idx = min(n - 1, max(0, math.ceil((p / 100.0) * n) - 1))
        return round(ordered[idx], 3)

    p50, p95, p99 = pct(50), pct(95), pct(99)
    monthly_savings = round(current_monthly_db_usd - optimized_monthly_db_usd, 2)
    annual_savings = round(monthly_savings * 12.0, 2)
    savings_pct = round((monthly_savings / max(1.0, current_monthly_db_usd)) * 100.0, 2)
    impl_cost = round(engineering_hours * hourly_rate_usd, 2)
    payback_days = round((impl_cost / max(0.01, monthly_savings)) * 30.0, 1) if monthly_savings > 0 else float("inf")

    return {
        "sample_count": n,
        "p50_ms": p50,
        "p95_ms": p95,
        "p99_ms": p99,
        "sla_passed": (p95 <= p95_budget_ms) and (p99 <= p99_budget_ms),
        "monthly_savings_usd": monthly_savings,
        "annual_savings_usd": annual_savings,
        "savings_pct": savings_pct,
        "implementation_cost_usd": impl_cost,
        "payback_days": payback_days,
    }
