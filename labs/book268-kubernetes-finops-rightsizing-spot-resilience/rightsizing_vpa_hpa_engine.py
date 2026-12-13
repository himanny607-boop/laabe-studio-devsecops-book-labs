#!/usr/bin/env python3
"""
Book268 Companion Lab -- Module 2: VPA Right-Sizing, HPA Conflict Guard & Bin-Packing Engine.
Computes P95/P99 telemetry-driven CPU & memory right-sizing recommendations with OOMKill safety
buffers, detects HPA/VPA feedback loops, simulates Karpenter/Cluster-Autoscaler First-Fit-Decreasing
bin-packing efficiency, and identifies zombie/idle workloads and unattached volumes.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class WorkloadTelemetry:
    name: str
    replicas: int
    current_cpu_req_m: int
    current_mem_req_mi: int
    p50_cpu_m: int
    p95_cpu_m: int
    p99_cpu_m: int
    max_mem_mi: int
    p95_mem_mi: int
    oom_kills_7d: int = 0
    cpu_throttled_ratio: float = 0.0
    cpu_hour_usd: float = 0.032
    mem_gib_hour_usd: float = 0.004


def recommend_rightsizing(
    tel: WorkloadTelemetry,
    cpu_headroom: float = 1.25,
    mem_headroom: float = 1.20,
    min_cpu_m: int = 50,
    min_mem_mi: int = 64,
) -> dict[str, Any]:
    """
    Recommend right-sized CPU and memory requests from 7-day telemetry:
    - CPU request anchored to P95 * headroom (bumped further if CFS throttling > 5%)
    - Memory request/limit anchored to max(P95 * headroom, max_mem * 1.15) and bumped +30% on OOMKills
    """
    if tel.replicas < 1:
        raise ValueError("replicas must be >= 1")
    if cpu_headroom < 1.0 or mem_headroom < 1.0:
        raise ValueError("headroom multipliers must be >= 1.0")

    # CPU calculation rounded to 25m steps
    raw_cpu = max(min_cpu_m, tel.p95_cpu_m * cpu_headroom)
    if tel.cpu_throttled_ratio > 0.05:
        raw_cpu = max(raw_cpu, tel.p99_cpu_m * 1.20)
    rec_cpu_m = int(math.ceil(raw_cpu / 25.0) * 25)

    # Memory calculation rounded to 32Mi steps with OOMKill safety bump
    base_mem = max(min_mem_mi, tel.p95_mem_mi * mem_headroom, tel.max_mem_mi * 1.15)
    if tel.oom_kills_7d > 0:
        base_mem = max(base_mem, tel.current_mem_req_mi * 1.30)
    rec_mem_mi = int(math.ceil(base_mem / 32.0) * 32)

    hours_month = 730.0
    cur_monthly = tel.replicas * hours_month * (
        (tel.current_cpu_req_m / 1000.0) * tel.cpu_hour_usd
        + (tel.current_mem_req_mi / 1024.0) * tel.mem_gib_hour_usd
    )
    rec_monthly = tel.replicas * hours_month * (
        (rec_cpu_m / 1000.0) * tel.cpu_hour_usd
        + (rec_mem_mi / 1024.0) * tel.mem_gib_hour_usd
    )
    savings = round(cur_monthly - rec_monthly, 2)
    action = "KEEP"
    if rec_cpu_m < tel.current_cpu_req_m or rec_mem_mi < tel.current_mem_req_mi:
        action = "DOWNSIZE"
    if rec_mem_mi > tel.current_mem_req_mi or rec_cpu_m > tel.current_cpu_req_m:
        action = "UPSIZE_SAFETY" if tel.oom_kills_7d > 0 or tel.cpu_throttled_ratio > 0.05 else "ADJUST"

    return {
        "name": tel.name,
        "recommended_cpu_req_m": rec_cpu_m,
        "recommended_mem_req_mi": rec_mem_mi,
        "recommended_mem_limit_mi": rec_mem_mi,  # Guaranteed memory QoS
        "action": action,
        "current_monthly_usd": round(cur_monthly, 2),
        "recommended_monthly_usd": round(rec_monthly, 2),
        "monthly_savings_usd": savings,
    }


def detect_hpa_vpa_conflict(
    hpa_metrics: list[str],
    vpa_update_mode: str,
    vpa_controlled_resources: list[str],
) -> dict[str, Any]:
    """Detect conflicting HPA + VPA control loops on CPU or memory."""
    h_set = {m.lower() for m in hpa_metrics}
    v_set = {r.lower() for r in vpa_controlled_resources}
    active_vpa = vpa_update_mode in ("Auto", "Recreate", "Initial")
    overlap = sorted(h_set.intersection(v_set)) if active_vpa else []
    return {
        "has_conflict": len(overlap) > 0,
        "conflicting_resources": overlap,
        "safe_configuration": len(overlap) == 0,
        "advice": (
            f"Remove {overlap} from VPA controlledResources or set VPA updateMode=Off."
            if overlap
            else "No control-loop conflict detected."
        ),
    }


@dataclass(frozen=True)
class PodRequest:
    pod_id: str
    cpu_m: int
    mem_mi: int


@dataclass
class PackedNode:
    node_id: int
    allocatable_cpu_m: int
    allocatable_mem_mi: int
    used_cpu_m: int = 0
    used_mem_mi: int = 0
    pods: list[str] | None = None

    def __post_init__(self) -> None:
        if self.pods is None:
            self.pods = []


def simulate_bin_packing(
    pods: list[PodRequest],
    node_allocatable_cpu_m: int = 7500,
    node_allocatable_mem_mi: int = 28672,
) -> dict[str, Any]:
    """
    First-Fit-Decreasing (FFD) 2D bin-packing simulator for Kubernetes scheduler / Karpenter.
    Returns node count, CPU & memory utilization ratios, and stranded resource waste.
    """
    if node_allocatable_cpu_m <= 0 or node_allocatable_mem_mi <= 0:
        raise ValueError("Node allocatable CPU and memory must be positive")
    if not pods:
        return {
            "nodes_needed": 0,
            "avg_cpu_utilization": 0.0,
            "avg_mem_utilization": 0.0,
            "stranded_cpu_m": 0,
            "stranded_mem_mi": 0,
        }

    # Sort descending by normalized dominant resource share
    ordered = sorted(
        pods,
        key=lambda p: max(p.cpu_m / node_allocatable_cpu_m, p.mem_mi / node_allocatable_mem_mi),
        reverse=True,
    )
    nodes: list[PackedNode] = []
    for p in ordered:
        if p.cpu_m > node_allocatable_cpu_m or p.mem_mi > node_allocatable_mem_mi:
            raise ValueError(f"Pod {p.pod_id} exceeds single-node allocatable capacity")
        placed = False
        for n in nodes:
            if (n.used_cpu_m + p.cpu_m <= n.allocatable_cpu_m) and (n.used_mem_mi + p.mem_mi <= n.allocatable_mem_mi):
                n.used_cpu_m += p.cpu_m
                n.used_mem_mi += p.mem_mi
                n.pods.append(p.pod_id)
                placed = True
                break
        if not placed:
            new_node = PackedNode(
                node_id=len(nodes) + 1,
                allocatable_cpu_m=node_allocatable_cpu_m,
                allocatable_mem_mi=node_allocatable_mem_mi,
                used_cpu_m=p.cpu_m,
                used_mem_mi=p.mem_mi,
                pods=[p.pod_id],
            )
            nodes.append(new_node)

    total_cap_cpu = len(nodes) * node_allocatable_cpu_m
    total_cap_mem = len(nodes) * node_allocatable_mem_mi
    total_used_cpu = sum(n.used_cpu_m for n in nodes)
    total_used_mem = sum(n.used_mem_mi for n in nodes)
    return {
        "nodes_needed": len(nodes),
        "avg_cpu_utilization": round(total_used_cpu / total_cap_cpu, 4),
        "avg_mem_utilization": round(total_used_mem / total_cap_mem, 4),
        "stranded_cpu_m": total_cap_cpu - total_used_cpu,
        "stranded_mem_mi": total_cap_mem - total_used_mem,
    }


def scan_zombie_workloads_and_volumes(
    workloads: list[dict[str, Any]],
    volumes: list[dict[str, Any]],
    idle_cpu_threshold_m: int = 5,
    unattached_days_threshold: int = 7,
) -> dict[str, Any]:
    """Identify zero-traffic/near-zero-CPU zombie deployments and stale unattached PVCs."""
    zombie_workloads = []
    reclaimable_usd = 0.0
    for w in workloads:
        if int(w.get("p95_cpu_m", 0)) <= idle_cpu_threshold_m and int(w.get("requests_24h", 0)) == 0:
            cost = float(w.get("monthly_usd", 0.0))
            reclaimable_usd += cost
            zombie_workloads.append({"name": w["name"], "monthly_usd": round(cost, 2)})

    orphan_volumes = []
    for v in volumes:
        if (not bool(v.get("attached", True))) and int(v.get("unattached_days", 0)) >= unattached_days_threshold:
            cost = float(v.get("size_gib", 0)) * float(v.get("gb_month_usd", 0.08))
            reclaimable_usd += cost
            orphan_volumes.append({"pvc": v["pvc"], "size_gib": v["size_gib"], "monthly_usd": round(cost, 2)})

    return {
        "zombie_workloads": zombie_workloads,
        "orphan_volumes": orphan_volumes,
        "total_reclaimable_monthly_usd": round(reclaimable_usd, 2),
    }
