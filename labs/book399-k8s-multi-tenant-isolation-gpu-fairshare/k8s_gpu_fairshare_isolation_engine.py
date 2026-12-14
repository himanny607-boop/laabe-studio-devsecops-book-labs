#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 399 Companion Lab (Lab #152): DRF Fair-Share Planner, MIG GPU Allocator & Noisy-Neighbor Simulator
Pure Python 3.11+ deterministic multi-tenant Kubernetes calculators. Zero third-party dependencies.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


class UnsafeMultiTenantIsolationError(ValueError):
    """Raised when GPU fair-share, MIG packing, or noisy-neighbor containment invariants fail."""


@dataclass(frozen=True)
class TenantGpuQuotaSample:
    tenant_id: str
    allocated_gpus: float
    memory_gb: float
    api_rps: float


class DominantResourceFairnessPlanner:
    """Computes Dominant Resource Fairness (DRF) shares and multi-tenant cluster skew."""

    def analyze(
        self,
        samples: List[TenantGpuQuotaSample],
        cluster_total_gpus: float,
        cluster_total_mem_gb: float,
        max_single_tenant_share_pct: float = 35.0,
        strict: bool = True,
    ) -> Dict[str, Any]:
        if not samples or cluster_total_gpus <= 0.0 or cluster_total_mem_gb <= 0.0:
            raise UnsafeMultiTenantIsolationError("Samples and cluster capacities must be positive")
        shares: Dict[str, float] = {}
        total_gpu_used = 0.0
        for s in samples:
            gpu_share = (s.allocated_gpus / cluster_total_gpus) * 100.0
            mem_share = (s.memory_gb / cluster_total_mem_gb) * 100.0
            shares[s.tenant_id] = round(max(gpu_share, mem_share), 2)
            total_gpu_used += s.allocated_gpus
        max_share = max(shares.values())
        min_share = min(shares.values())
        skew_pct = round(max_share - min_share, 2)
        if strict and (max_share > max_single_tenant_share_pct or total_gpu_used > cluster_total_gpus):
            raise UnsafeMultiTenantIsolationError(
                f"DRF fair-share violation: max_share={max_share:.1f}% total_gpu={total_gpu_used:.1f}/{cluster_total_gpus:.1f}"
            )
        return {
            "tenant_count": len(samples),
            "dominant_shares_pct": shares,
            "max_dominant_share_pct": max_share,
            "fairshare_skew_pct": skew_pct,
            "cluster_gpu_allocated_pct": round((total_gpu_used / cluster_total_gpus) * 100.0, 2),
        }


class MigGpuPartitionAllocator:
    """Evaluates NVIDIA MIG slice packing and utilization efficiency for multi-tenant isolation."""

    SLICE_GPUS = {"1g.10gb": 1, "2g.20gb": 2, "3g.40gb": 4, "7g.80gb": 7}

    def allocate(
        self,
        requested_slices: List[str],
        total_mig_units_per_node: int,
        node_count: int,
        active_sm_util_pct: float,
        strict: bool = True,
    ) -> Dict[str, Any]:
        if node_count <= 0 or total_mig_units_per_node <= 0:
            raise UnsafeMultiTenantIsolationError("Node count and MIG units must be positive")
        used_units = 0
        for sl in requested_slices:
            if sl not in self.SLICE_GPUS:
                raise UnsafeMultiTenantIsolationError(f"Unsupported MIG profile: {sl}")
            used_units += self.SLICE_GPUS[sl]
        capacity = total_mig_units_per_node * node_count
        pack_pct = round((used_units / capacity) * 100.0, 2)
        if strict and (used_units > capacity or active_sm_util_pct < 65.0):
            raise UnsafeMultiTenantIsolationError(
                f"Unsafe MIG allocation: used={used_units}/{capacity} sm_util={active_sm_util_pct:.1f}%"
            )
        return {
            "used_mig_units": used_units,
            "capacity_mig_units": capacity,
            "packing_efficiency_pct": pack_pct,
            "active_sm_util_pct": round(active_sm_util_pct, 2),
            "hardware_isolated": True,
        }


class NoisyNeighborContainmentSimulator:
    """Simulates APF request throttling, noisy-neighbor blast containment, and isolation readiness score."""

    def simulate(
        self,
        tenant_rps: Dict[str, float],
        apf_limit_rps_per_tenant: float,
        unisolated_pods: int,
    ) -> Dict[str, Any]:
        total = len(tenant_rps)
        if total == 0 or apf_limit_rps_per_tenant <= 0.0:
            return {
                "tenant_count": 0,
                "throttled_tenants": 0,
                "healthy_tenants": 0,
                "isolation_readiness_score_pct": 0.0,
            }
        throttled = sum(1 for rps in tenant_rps.values() if rps > apf_limit_rps_per_tenant)
        healthy = total - throttled
        contained_pct = ((healthy + throttled) / total) * 100.0 if unisolated_pods == 0 else max(0.0, 100.0 - unisolated_pods * 25.0)
        penalty = max(0.0, (throttled / total) * 100.0 - 20.0) * 0.5
        score = max(0.0, min(100.0, round(contained_pct - penalty, 2)))
        return {
            "tenant_count": total,
            "throttled_tenants": throttled,
            "healthy_tenants": healthy,
            "unisolated_pods": unisolated_pods,
            "isolation_readiness_score_pct": score,
        }
