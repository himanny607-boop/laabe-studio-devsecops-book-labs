#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 344 Companion Lab (Lab #125) -- Module 2:
Multi-Cloud Rightsizing, Spot/Commitment Modeling, K8s FFD Node Bin-Packing,
and Cross-AZ / NAT Gateway Egress Savings Engine (Pure Python 3.11+ stdlib).
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, List, Sequence, Tuple

HOURS_PER_MONTH = 730.0


@dataclass(frozen=True)
class CloudInstanceRate:
    provider: str
    family: str
    arch: str  # x86_64 | arm64
    vcpu: int
    memory_gib: int
    ondemand_hourly: float
    spot_hourly: float
    commitment_1yr_hourly: float


PRICING_CATALOG: Dict[str, CloudInstanceRate] = {
    "aws:m6i.2xlarge": CloudInstanceRate("aws", "m6i.2xlarge", "x86_64", 8, 32, 0.384, 0.134, 0.242),
    "aws:m7g.2xlarge": CloudInstanceRate("aws", "m7g.2xlarge", "arm64", 8, 32, 0.326, 0.105, 0.205),
    "gcp:n2-standard-8": CloudInstanceRate("gcp", "n2-standard-8", "x86_64", 8, 32, 0.388, 0.116, 0.244),
    "gcp:t2a-standard-8": CloudInstanceRate("gcp", "t2a-standard-8", "arm64", 8, 32, 0.308, 0.092, 0.194),
    "azure:D8s_v5": CloudInstanceRate("azure", "D8s_v5", "x86_64", 8, 32, 0.384, 0.125, 0.238),
    "azure:D8ps_v5": CloudInstanceRate("azure", "D8ps_v5", "arm64", 8, 32, 0.307, 0.098, 0.190),
}


@dataclass(frozen=True)
class WorkloadSpec:
    name: str
    requested_vcpu: float
    requested_gib: float
    p95_vcpu: float
    p95_gib: float
    replicas: int
    stateless: bool = True


@dataclass(frozen=True)
class RightsizingRecommendation:
    workload: str
    recommended_vcpu: float
    recommended_gib: float
    baseline_monthly_usd: float
    optimized_monthly_usd: float
    monthly_savings_usd: float
    savings_pct: float


class WorkloadRightsizingEngine:
    """Computes safe P95+headroom rightsizing and Spot+Commitment blended cloud savings."""

    def __init__(self, headroom_multiplier: float = 1.25, vcpu_monthly_rate: float = 28.0, gib_monthly_rate: float = 3.5) -> None:
        if headroom_multiplier < 1.05 or headroom_multiplier > 2.0:
            raise ValueError("headroom_multiplier must be within 1.05..2.0")
        self.headroom = headroom_multiplier
        self.vcpu_rate = vcpu_monthly_rate
        self.gib_rate = gib_monthly_rate

    def evaluate_workload(
        self,
        spec: WorkloadSpec,
        spot_fraction: float = 0.60,
        spot_discount: float = 0.65,
        commitment_discount: float = 0.37,
        arm64_discount: float = 0.15,
    ) -> RightsizingRecommendation:
        if spec.replicas <= 0:
            raise ValueError("replicas must be >= 1")
        if not (0.0 <= spot_fraction <= 1.0):
            raise ValueError("spot_fraction must be within 0..1")

        target_vcpu = round(min(spec.requested_vcpu, max(0.1, spec.p95_vcpu * self.headroom)), 3)
        target_gib = round(min(spec.requested_gib, max(0.25, spec.p95_gib * self.headroom)), 3)

        base_monthly = (spec.requested_vcpu * self.vcpu_rate + spec.requested_gib * self.gib_rate) * spec.replicas
        rightsized_od = (target_vcpu * self.vcpu_rate + target_gib * self.gib_rate) * spec.replicas

        effective_spot = spot_fraction if spec.stateless else 0.0
        blended_multiplier = (
            effective_spot * (1.0 - spot_discount)
            + (1.0 - effective_spot) * (1.0 - commitment_discount)
        ) * (1.0 - arm64_discount)

        opt_monthly = round(rightsized_od * blended_multiplier, 2)
        base_monthly = round(base_monthly, 2)
        savings = round(max(0.0, base_monthly - opt_monthly), 2)
        pct = round((savings / base_monthly * 100.0) if base_monthly > 0 else 0.0, 2)
        return RightsizingRecommendation(
            workload=spec.name,
            recommended_vcpu=target_vcpu,
            recommended_gib=target_gib,
            baseline_monthly_usd=base_monthly,
            optimized_monthly_usd=opt_monthly,
            monthly_savings_usd=savings,
            savings_pct=pct,
        )


@dataclass(frozen=True)
class BinPackResult:
    nodes_before: int
    nodes_after: int
    nodes_saved: int
    cpu_pack_efficiency: float
    mem_pack_efficiency: float
    monthly_savings_usd: float


class K8sNodeBinPacker:
    """First-Fit Decreasing (FFD) Kubernetes bin-packer for node consolidation modeling."""

    def __init__(self, node_vcpu: float = 8.0, node_gib: float = 32.0, node_hourly_usd: float = 0.326) -> None:
        if node_vcpu <= 0 or node_gib <= 0:
            raise ValueError("node capacity must be positive")
        self.node_vcpu = node_vcpu
        self.node_gib = node_gib
        self.node_hourly_usd = node_hourly_usd

    def consolidate(self, pods: Sequence[Tuple[float, float]], current_nodes: int) -> BinPackResult:
        if current_nodes <= 0:
            raise ValueError("current_nodes must be >= 1")
        ordered = sorted(pods, key=lambda x: max(x[0] / self.node_vcpu, x[1] / self.node_gib), reverse=True)
        bins: List[List[float]] = []  # [rem_cpu, rem_mem]

        total_cpu = 0.0
        total_mem = 0.0
        for cpu, mem in ordered:
            if cpu <= 0 or mem <= 0 or cpu > self.node_vcpu or mem > self.node_gib:
                raise ValueError(f"Pod ({cpu} vCPU, {mem} GiB) invalid for node ({self.node_vcpu}, {self.node_gib})")
            total_cpu += cpu
            total_mem += mem
            placed = False
            for b in bins:
                if b[0] >= cpu - 1e-9 and b[1] >= mem - 1e-9:
                    b[0] -= cpu
                    b[1] -= mem
                    placed = True
                    break
            if not placed:
                bins.append([self.node_vcpu - cpu, self.node_gib - mem])

        nodes_after = max(1, len(bins))
        nodes_saved = max(0, current_nodes - nodes_after)
        cpu_eff = round(total_cpu / (nodes_after * self.node_vcpu), 4)
        mem_eff = round(total_mem / (nodes_after * self.node_gib), 4)
        monthly_save = round(nodes_saved * self.node_hourly_usd * HOURS_PER_MONTH, 2)
        return BinPackResult(
            nodes_before=current_nodes,
            nodes_after=nodes_after,
            nodes_saved=nodes_saved,
            cpu_pack_efficiency=cpu_eff,
            mem_pack_efficiency=mem_eff,
            monthly_savings_usd=monthly_save,
        )


class CrossAZEgressEstimator:
    """Calculates monthly cloud savings from Topology-Aware Routing and VPC Gateway Endpoints."""

    def __init__(self, cross_az_per_gb: float = 0.02, nat_per_gb: float = 0.045) -> None:
        self.cross_az_per_gb = cross_az_per_gb
        self.nat_per_gb = nat_per_gb

    def estimate_savings(
        self,
        monthly_cross_az_gb: float,
        monthly_nat_object_store_gb: float,
        topology_reduction_ratio: float = 0.75,
    ) -> Dict[str, float]:
        if monthly_cross_az_gb < 0 or monthly_nat_object_store_gb < 0:
            raise ValueError("GB volumes must be non-negative")
        baseline_cross_az = monthly_cross_az_gb * self.cross_az_per_gb
        baseline_nat = monthly_nat_object_store_gb * self.nat_per_gb
        saved_cross_az = baseline_cross_az * topology_reduction_ratio
        saved_nat = baseline_nat  # VPC Gateway Endpoint for S3/GCS eliminates NAT per-GB charge
        total_base = round(baseline_cross_az + baseline_nat, 2)
        total_saved = round(saved_cross_az + saved_nat, 2)
        pct = round((total_saved / total_base * 100.0) if total_base > 0 else 0.0, 2)
        return {
            "baseline_monthly_usd": total_base,
            "optimized_monthly_usd": round(total_base - total_saved, 2),
            "monthly_savings_usd": total_saved,
            "savings_pct": pct,
        }


def compare_cloud_migration_savings(source_key: str, target_key: str, node_count: int, mode: str = "commitment_1yr") -> Dict[str, float]:
    src = PRICING_CATALOG[source_key]
    dst = PRICING_CATALOG[target_key]
    if node_count <= 0:
        raise ValueError("node_count must be >= 1")
    src_hr = src.ondemand_hourly
    dst_hr = getattr(dst, f"{mode}_hourly")
    base = round(src_hr * node_count * HOURS_PER_MONTH, 2)
    opt = round(dst_hr * node_count * HOURS_PER_MONTH, 2)
    saved = round(max(0.0, base - opt), 2)
    pct = round((saved / base * 100.0) if base > 0 else 0.0, 2)
    return {
        "baseline_monthly_usd": base,
        "optimized_monthly_usd": opt,
        "monthly_savings_usd": saved,
        "savings_pct": pct,
    }
