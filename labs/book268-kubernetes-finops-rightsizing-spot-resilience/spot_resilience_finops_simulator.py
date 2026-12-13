#!/usr/bin/env python3
"""
Book268 Companion Lab -- Module 3: Spot Resilience Drain Simulator, Commitment Optimizer & Showback.
Models AWS/GCP/Azure 120-second Spot interruption graceful drain (PDB + preStop + replacement boot),
On-Demand base + diversified Spot capacity mix, Savings Plan/CUD/Spot 3-tier FinOps coverage,
and multi-tenant namespace/label cost allocation (showback/chargeback) with shared-cost weighting.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class SpotDrainPlan:
    workload: str
    total_replicas: int
    on_demand_replicas: int
    spot_replicas: int
    pdb_min_available: int
    prestop_sleep_s: int
    app_drain_s: int
    replacement_boot_s: int
    spot_notice_window_s: int = 120


def simulate_spot_interruption_drain(plan: SpotDrainPlan, interrupted_spot_pods: int = 1) -> dict[str, Any]:
    """
    Verify whether a Spot interruption drains cleanly within the 120-second notice window
    without dropping in-flight traffic or violating PodDisruptionBudget availability.
    """
    if plan.total_replicas < 1 or interrupted_spot_pods < 0:
        raise ValueError("Invalid replica or interruption counts")
    if plan.on_demand_replicas + plan.spot_replicas != plan.total_replicas:
        raise ValueError("on_demand_replicas + spot_replicas must equal total_replicas")

    actual_lost = min(plan.spot_replicas, interrupted_spot_pods)
    surviving = plan.total_replicas - actual_lost
    total_shutdown_s = plan.prestop_sleep_s + plan.app_drain_s
    drain_fits_window = total_shutdown_s <= (plan.spot_notice_window_s - 10)  # 10s SIGKILL margin
    zero_dropped_requests = plan.prestop_sleep_s >= 5 and drain_fits_window
    pdb_preserved = surviving >= plan.pdb_min_available
    replacement_before_kill = plan.replacement_boot_s <= plan.spot_notice_window_s

    status = "RESILIENT"
    if surviving == 0:
        status = "OUTAGE_ZERO_REPLICAS"
    elif not pdb_preserved or not drain_fits_window:
        status = "DEGRADED_RISK"

    return {
        "workload": plan.workload,
        "status": status,
        "surviving_replicas": surviving,
        "total_shutdown_s": total_shutdown_s,
        "drain_fits_window": drain_fits_window,
        "zero_dropped_requests": zero_dropped_requests,
        "pdb_preserved": pdb_preserved,
        "replacement_before_kill": replacement_before_kill,
    }


def optimize_commitment_mix(
    hourly_vcpu_profile: list[float],
    on_demand_vcpu_hr: float = 0.045,
    commitment_discount: float = 0.35,
    spot_discount: float = 0.70,
    spot_eligible_ratio: float = 0.60,
) -> dict[str, Any]:
    """
    Optimize 3-tier Kubernetes compute procurement across an hourly vCPU demand curve:
    - Tier 1 (Base): Savings Plan / CUD pinned to P15 steady baseline (zero idle waste)
    - Tier 2 (Elastic Spot): Eligible portion of demand above baseline at Spot discount
    - Tier 3 (On-Demand): Non-spot-eligible peak burst above baseline
    """
    if not hourly_vcpu_profile or any(v < 0 for v in hourly_vcpu_profile):
        raise ValueError("hourly_vcpu_profile must be non-empty with non-negative values")
    if not (0.0 <= commitment_discount < 0.9 and 0.0 <= spot_discount < 0.95):
        raise ValueError("Invalid discount bounds")
    if not (0.0 <= spot_eligible_ratio <= 1.0):
        raise ValueError("spot_eligible_ratio must be in [0.0, 1.0]")

    sorted_dem = sorted(hourly_vcpu_profile)
    p15_idx = min(len(sorted_dem) - 1, int(len(sorted_dem) * 0.15))
    committed_vcpu = sorted_dem[p15_idx]

    comm_rate = on_demand_vcpu_hr * (1.0 - commitment_discount)
    spot_rate = on_demand_vcpu_hr * (1.0 - spot_discount)

    baseline_all_od_cost = sum(v * on_demand_vcpu_hr for v in hourly_vcpu_profile)
    total_opt_cost = 0.0
    total_comm_vcpu_hrs = 0.0
    total_spot_vcpu_hrs = 0.0
    total_od_vcpu_hrs = 0.0

    for demand in hourly_vcpu_profile:
        # Commitment is paid whether used or not
        total_opt_cost += committed_vcpu * comm_rate
        total_comm_vcpu_hrs += min(demand, committed_vcpu)
        burst = max(0.0, demand - committed_vcpu)
        spot_part = burst * spot_eligible_ratio
        od_part = burst - spot_part
        total_opt_cost += spot_part * spot_rate + od_part * on_demand_vcpu_hr
        total_spot_vcpu_hrs += spot_part
        total_od_vcpu_hrs += od_part

    savings_usd = baseline_all_od_cost - total_opt_cost
    savings_pct = (savings_usd / baseline_all_od_cost * 100.0) if baseline_all_od_cost > 0 else 0.0
    return {
        "committed_base_vcpu": round(committed_vcpu, 2),
        "all_on_demand_cost_usd": round(baseline_all_od_cost, 2),
        "optimized_cost_usd": round(total_opt_cost, 2),
        "savings_usd": round(savings_usd, 2),
        "savings_pct": round(savings_pct, 2),
        "tier_vcpu_hours": {
            "commitment": round(total_comm_vcpu_hrs, 2),
            "spot": round(total_spot_vcpu_hrs, 2),
            "on_demand": round(total_od_vcpu_hrs, 2),
        },
    }


def allocate_namespace_showback(
    namespaces: list[dict[str, Any]],
    shared_platform_usd: float,
    unallocated_idle_usd: float = 0.0,
) -> dict[str, Any]:
    """
    Fairly allocate direct Kubernetes compute + shared platform (control plane, ingress,
    observability) + idle node slack proportionally across teams so total reconciled cost
    equals 100.00% of the cloud invoice (zero unattributed gap).
    """
    if shared_platform_usd < 0 or unallocated_idle_usd < 0:
        raise ValueError("Shared and idle costs must be non-negative")
    if not namespaces:
        raise ValueError("namespaces must be non-empty")

    total_direct = sum(float(ns["direct_usd"]) for ns in namespaces)
    if total_direct <= 0:
        raise ValueError("Total direct namespace cost must be positive")

    pool_to_distribute = shared_platform_usd + unallocated_idle_usd
    allocations: list[dict[str, Any]] = []
    running_total = 0.0

    for idx, ns in enumerate(namespaces):
        direct = float(ns["direct_usd"])
        share = direct / total_direct
        if idx == len(namespaces) - 1:
            # Absorb rounding residual in final bucket for penny-exact reconciliation
            expected_grand = round(total_direct + pool_to_distribute, 2)
            total_ns = round(expected_grand - running_total, 2)
            overhead = round(total_ns - direct, 2)
        else:
            overhead = round(pool_to_distribute * share, 2)
            total_ns = round(direct + overhead, 2)
            running_total = round(running_total + total_ns, 2)
        allocations.append(
            {
                "namespace": ns["namespace"],
                "team": ns.get("team", "unassigned"),
                "direct_usd": round(direct, 2),
                "allocated_overhead_usd": overhead,
                "total_chargeback_usd": total_ns,
                "cost_share_pct": round(share * 100.0, 2),
            }
        )

    reconciled_sum = round(sum(a["total_chargeback_usd"] for a in allocations), 2)
    invoice_total = round(total_direct + pool_to_distribute, 2)
    return {
        "invoice_total_usd": invoice_total,
        "reconciled_total_usd": reconciled_sum,
        "drift_usd": round(invoice_total - reconciled_sum, 4),
        "allocations": allocations,
    }


def calculate_spot_diversification_availability(
    pool_interruption_rates: list[float],
    replicas: int,
) -> dict[str, Any]:
    """
    Estimate probability that all Spot replicas in diversified pools fail simultaneously
    within the same 2-minute drain window (assuming independent per-family capacity pools).
    """
    if not pool_interruption_rates or any(not (0.0 <= r <= 1.0) for r in pool_interruption_rates):
        raise ValueError("Interruption rates must be in [0.0, 1.0]")
    if replicas < 1:
        raise ValueError("replicas must be >= 1")

    # Spread replicas round-robin across distinct pools
    num_pools = len(pool_interruption_rates)
    active_pools = min(num_pools, replicas)
    # Simultaneous loss of all distinct active pools in one window
    simultaneous_all_fail = 1.0
    for i in range(active_pools):
        # Convert monthly interruption rate (~730h = 21900 2-min windows) to per-window probability
        per_window = pool_interruption_rates[i] / 21900.0
        simultaneous_all_fail *= per_window
    availability_nines = -math.log10(max(1e-15, simultaneous_all_fail))
    return {
        "distinct_pools_used": active_pools,
        "simultaneous_window_failure_prob": simultaneous_all_fail,
        "estimated_availability_nines": round(availability_nines, 2),
    }
