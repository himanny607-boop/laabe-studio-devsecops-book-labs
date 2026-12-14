#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 391 Companion Lab (Lab #148): Cloud Egress & NAT Gateway FinOps Engines
Models NAT Gateway offload, Cross-AZ topology affinity savings, and CDN Origin Shield reduction.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List


class UnsafeEgressFinOpsError(ValueError):
    """Raised when unsafe egress routing, uncapped NAT exposure, or invalid transfer parameters occur."""


@dataclass(frozen=True)
class HourlyEgressSample:
    hour_index: int
    s3_ddb_gb: float
    registry_gb: float
    public_api_gb: float


class NatGatewayOffloadAnalyzer:
    """Computes NAT Gateway savings from S3/DDB Gateway Endpoints and pull-through registry caches."""

    NAT_PER_GB_USD = 0.045
    PRIVATELINK_PER_GB_USD = 0.010

    def analyze_offload(
        self,
        samples: List[HourlyEgressSample],
        use_gateway_endpoints: bool = True,
        use_pull_through_cache: bool = True,
        cache_hit_pct: float = 85.0,
        strict: bool = True,
    ) -> Dict[str, float]:
        if not samples:
            raise UnsafeEgressFinOpsError("At least one hourly egress sample is required")
        if not (0.0 <= cache_hit_pct <= 100.0):
            raise UnsafeEgressFinOpsError("cache_hit_pct must be between 0 and 100")

        total_s3_ddb = sum(max(0.0, s.s3_ddb_gb) for s in samples)
        total_reg = sum(max(0.0, s.registry_gb) for s in samples)
        total_pub = sum(max(0.0, s.public_api_gb) for s in samples)
        total_gb = total_s3_ddb + total_reg + total_pub
        if total_gb <= 0.0:
            raise UnsafeEgressFinOpsError("Total egress volume must be positive")

        baseline_nat_cost = total_gb * self.NAT_PER_GB_USD
        remaining_s3_ddb = 0.0 if use_gateway_endpoints else total_s3_ddb
        remaining_reg = total_reg * (1.0 - (cache_hit_pct / 100.0)) if use_pull_through_cache else total_reg
        nat_routed_gb = remaining_s3_ddb + remaining_reg + total_pub
        optimized_cost = nat_routed_gb * self.NAT_PER_GB_USD
        if use_pull_through_cache:
            optimized_cost += (total_reg - remaining_reg) * 0.0

        nat_share_pct = round((nat_routed_gb / total_gb) * 100.0, 2)
        savings_usd = round(baseline_nat_cost - optimized_cost, 2)
        savings_pct = round((savings_usd / baseline_nat_cost) * 100.0, 2)

        if strict and savings_pct < 60.0:
            raise UnsafeEgressFinOpsError(f"NAT offload savings {savings_pct}% below 60% target")

        return {
            "total_gb": round(total_gb, 2),
            "nat_routed_gb": round(nat_routed_gb, 2),
            "nat_share_pct": nat_share_pct,
            "baseline_nat_cost_usd": round(baseline_nat_cost, 2),
            "optimized_cost_usd": round(optimized_cost, 2),
            "savings_usd": savings_usd,
            "savings_pct": savings_pct,
        }


class CrossAzAffinityPlanner:
    """Evaluates cross-AZ data transfer reduction via topology-aware routing and zstd compression."""

    CROSS_AZ_PER_GB_USD = 0.02  # $0.01 egress + $0.01 ingress across AZs

    def plan(
        self,
        monthly_internal_rpc_gb: float,
        current_az_local_pct: float,
        target_az_local_pct: float,
        compression_ratio: float = 0.45,
        strict: bool = True,
    ) -> Dict[str, float]:
        if monthly_internal_rpc_gb <= 0:
            raise UnsafeEgressFinOpsError("monthly_internal_rpc_gb must be positive")
        if not (0.0 <= current_az_local_pct <= 100.0 and 0.0 <= target_az_local_pct <= 100.0):
            raise UnsafeEgressFinOpsError("AZ affinity percentages must be within 0..100")
        if not (0.1 <= compression_ratio <= 1.0):
            raise UnsafeEgressFinOpsError("compression_ratio must be within 0.1..1.0")
        if strict and target_az_local_pct < 85.0:
            raise UnsafeEgressFinOpsError(f"Target AZ-local affinity {target_az_local_pct}% below 85% SLA")

        baseline_cross_gb = monthly_internal_rpc_gb * (1.0 - current_az_local_pct / 100.0)
        optimized_cross_gb = monthly_internal_rpc_gb * (1.0 - target_az_local_pct / 100.0) * compression_ratio
        baseline_cost = baseline_cross_gb * self.CROSS_AZ_PER_GB_USD
        optimized_cost = optimized_cross_gb * self.CROSS_AZ_PER_GB_USD
        monthly_savings = round(baseline_cost - optimized_cost, 2)
        reduction_pct = round(((baseline_cross_gb - optimized_cross_gb) / max(baseline_cross_gb, 1e-6)) * 100.0, 2)

        return {
            "baseline_cross_az_gb": round(baseline_cross_gb, 2),
            "optimized_cross_az_gb": round(optimized_cross_gb, 2),
            "monthly_savings_usd": monthly_savings,
            "reduction_pct": reduction_pct,
        }


class CdnOriginEgressReducer:
    """Calculates internet egress cost cuts from Cloudflare/CloudFront Origin Shield and cache hit ratio."""

    CLOUD_ORIGIN_EGRESS_PER_GB = 0.085
    CDN_EDGE_PER_GB = 0.015

    def evaluate_egress(
        self,
        monthly_egress_gb: float,
        cache_hit_ratio_pct: float,
        compression_savings_pct: float = 35.0,
    ) -> Dict[str, object]:
        if monthly_egress_gb <= 0:
            raise UnsafeEgressFinOpsError("monthly_egress_gb must be positive")
        if not (0.0 <= cache_hit_ratio_pct <= 100.0):
            raise UnsafeEgressFinOpsError("cache_hit_ratio_pct must be within 0..100")

        effective_gb = monthly_egress_gb * (1.0 - max(0.0, min(80.0, compression_savings_pct)) / 100.0)
        origin_miss_gb = effective_gb * (1.0 - cache_hit_ratio_pct / 100.0)
        baseline_cost = monthly_egress_gb * self.CLOUD_ORIGIN_EGRESS_PER_GB
        optimized_cost = (origin_miss_gb * self.CLOUD_ORIGIN_EGRESS_PER_GB) + (effective_gb * self.CDN_EDGE_PER_GB)
        savings_pct = round(((baseline_cost - optimized_cost) / baseline_cost) * 100.0, 2)
        efficiency_score = round(min(100.0, max(0.0, cache_hit_ratio_pct * 0.7 + savings_pct * 0.35)), 2)

        return {
            "baseline_cost_usd": round(baseline_cost, 2),
            "optimized_cost_usd": round(optimized_cost, 2),
            "origin_miss_gb": round(origin_miss_gb, 2),
            "egress_savings_pct": savings_pct,
            "egress_efficiency_score_pct": efficiency_score,
            "meets_efficiency_floor": efficiency_score >= 88.0 and savings_pct >= 65.0,
        }
