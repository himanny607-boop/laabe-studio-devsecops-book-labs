#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 387 Companion Lab (Lab #146): RI/Savings-Plan Optimizer, Spot Arbitrage & Waste Reclaimer
Zero third-party dependencies (Python 3.11+ pure stdlib).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


class UnsafeFinOpsCapacityError(ValueError):
    """Raised in strict mode when commitment waste, Spot risk, or idle spend breaches bounds."""


@dataclass(frozen=True)
class HourlyComputeSample:
    hour_index: int
    ondemand_equivalent_usd: float
    spot_eligible_pct: float = 0.25


class CommitmentPortfolioOptimizer:
    """Computes effective Savings Plan / RI hourly commitment floor, ESR, and waste exposure."""

    def optimize_commitment(
        self,
        hourly_samples: List[HourlyComputeSample],
        target_coverage_pct: float = 68.0,
        sp_discount_rate: float = 0.34,
        strict: bool = False,
    ) -> Dict[str, Any]:
        if not hourly_samples or not (0.0 < sp_discount_rate < 0.85):
            raise UnsafeFinOpsCapacityError("Invalid compute samples or discount rate")

        sorted_od = sorted(s.ondemand_equivalent_usd for s in hourly_samples)
        percentile_idx = max(0, min(len(sorted_od) - 1, int((target_coverage_pct / 100.0) * (len(sorted_od) - 1))))
        recommended_hourly_od_covered = sorted_od[percentile_idx]
        hourly_commitment_usd = round(recommended_hourly_od_covered * (1.0 - sp_discount_rate), 4)

        total_od = sum(s.ondemand_equivalent_usd for s in hourly_samples)
        covered_od = sum(min(s.ondemand_equivalent_usd, recommended_hourly_od_covered) for s in hourly_samples)
        commitment_spend = hourly_commitment_usd * len(hourly_samples)
        uncovered_od_spend = sum(max(0.0, s.ondemand_equivalent_usd - recommended_hourly_od_covered) for s in hourly_samples)
        realized_total_spend = commitment_spend + uncovered_od_spend

        utilization_pct = round(min(100.0, (covered_od * (1.0 - sp_discount_rate) / max(1e-9, commitment_spend)) * 100.0), 2)
        effective_savings_rate_pct = round(((total_od - realized_total_spend) / max(1e-9, total_od)) * 100.0, 2)
        coverage_pct = round((covered_od / max(1e-9, total_od)) * 100.0, 2)

        if strict and utilization_pct < 90.0:
            raise UnsafeFinOpsCapacityError(f"Commitment utilization {utilization_pct}% < 90.0% floor")

        return {
            "recommended_hourly_commitment_usd": hourly_commitment_usd,
            "total_ondemand_baseline_usd": round(total_od, 2),
            "realized_total_spend_usd": round(realized_total_spend, 2),
            "coverage_pct": coverage_pct,
            "utilization_pct": utilization_pct,
            "effective_savings_rate_pct": effective_savings_rate_pct,
        }


class SpotArbitragePlanner:
    """Evaluates multi-AZ Spot pool diversity, interruption resilience, and arbitrage savings."""

    def evaluate_fleet(
        self,
        spot_pools: List[Dict[str, Any]],
        has_ondemand_fallback: bool,
        stateful_on_spot: bool,
        strict: bool = False,
    ) -> Dict[str, Any]:
        eligible_pools = [
            p for p in spot_pools
            if p.get("interruption_rate_pct", 100.0) <= 10.0 and p.get("discount_pct", 0.0) >= 45.0
        ]
        azs = {p.get("az") for p in eligible_pools if p.get("az")}
        reasons: List[str] = []
        if len(eligible_pools) < 3:
            reasons.append("insufficient_spot_pool_diversity")
        if len(azs) < 2:
            reasons.append("single_az_concentration")
        if not has_ondemand_fallback:
            reasons.append("missing_ondemand_fallback")
        if stateful_on_spot:
            reasons.append("stateful_workload_on_spot")

        avg_discount = round(
            sum(p.get("discount_pct", 0.0) for p in eligible_pools) / max(1, len(eligible_pools)),
            2,
        )
        if strict and reasons:
            raise UnsafeFinOpsCapacityError(f"Unsafe Spot configuration: {','.join(reasons)}")

        return {
            "resilient": len(reasons) == 0,
            "reasons": reasons,
            "eligible_pool_count": len(eligible_pools),
            "distinct_az_count": len(azs),
            "average_spot_discount_pct": avg_discount,
        }


class IdleWasteReclaimer:
    """Quantifies monthly savings from orphan EBS cleanup, idle GPU scale-to-zero, and rightsizing."""

    def calculate_reclamation(
        self,
        orphan_ebs_gb: float,
        idle_gpu_hours_per_month: float,
        overprovisioned_cpu_monthly_usd: float,
        target_finops_efficiency_floor: float = 95.0,
    ) -> Dict[str, Any]:
        ebs_savings = round(orphan_ebs_gb * 0.10, 2)
        gpu_savings = round(idle_gpu_hours_per_month * 3.80, 2)
        rightsize_savings = round(overprovisioned_cpu_monthly_usd * 0.35, 2)
        total_reclaimed_usd = round(ebs_savings + gpu_savings + rightsize_savings, 2)

        waste_penalty = min(40.0, (orphan_ebs_gb / 500.0) * 5.0 + (idle_gpu_hours_per_month / 100.0) * 8.0)
        efficiency_score = round(max(0.0, 100.0 - waste_penalty), 2)

        return {
            "ebs_savings_usd": ebs_savings,
            "gpu_savings_usd": gpu_savings,
            "rightsize_savings_usd": rightsize_savings,
            "total_monthly_reclaimed_usd": total_reclaimed_usd,
            "capacity_efficiency_score_pct": efficiency_score,
            "meets_efficiency_floor": efficiency_score >= target_finops_efficiency_floor,
        }
