#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 368 Companion Lab (Lab #137): S3 / CloudFront / R2 Egress Arbitrage,
Lifecycle Tiering & Small-Object Compaction FinOps Engine. Zero third-party deps.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict


@dataclass(frozen=True)
class StorageWorkloadProfile:
    stored_tb: float
    monthly_egress_tb: float
    monthly_put_millions: float
    monthly_get_millions: float
    small_object_pct: float = 0.0
    incomplete_mpu_tb: float = 0.0


class ObjectStorageTcoCalculator:
    S3_STD_PER_GB = 0.023
    S3_GIR_PER_GB = 0.004
    R2_STD_PER_GB = 0.015
    S3_EGRESS_PER_GB = 0.090
    CF_EGRESS_PER_GB = 0.085  # First 10TB blended average before volume discount
    R2_EGRESS_PER_GB = 0.0
    S3_PUT_PER_1K = 0.005
    S3_GET_PER_1K = 0.0004
    R2_CLASS_A_PER_1M = 4.50
    R2_CLASS_B_PER_1M = 0.36

    def compare_architectures(
        self,
        profile: StorageWorkloadProfile,
        cdn_cache_hit_ratio: float = 0.92,
        r2_hot_egress_share: float = 0.80,
    ) -> Dict[str, Any]:
        stored_gb = profile.stored_tb * 1024.0
        egress_gb = profile.monthly_egress_tb * 1024.0
        mpu_gb = profile.incomplete_mpu_tb * 1024.0

        # Baseline: Direct S3 Standard + orphan MPU + uncompacted small objects
        s3_storage_cost = (stored_gb + mpu_gb) * self.S3_STD_PER_GB
        s3_egress_cost = egress_gb * self.S3_EGRESS_PER_GB
        s3_req_cost = (profile.monthly_put_millions * 1000.0 * self.S3_PUT_PER_1K) + (
            profile.monthly_get_millions * 1000.0 * self.S3_GET_PER_1K
        )
        naive_total = round(s3_storage_cost + s3_egress_cost + s3_req_cost, 2)

        # Hardened Hybrid: Hot egress on R2 ($0 egress) + Cold archive on S3 Glacier Instant Retrieval + CloudFront cache
        hot_tb_gb = stored_gb * 0.25
        cold_tb_gb = stored_gb * 0.75
        compaction_factor = 1.0 - (0.35 * min(1.0, max(0.0, profile.small_object_pct / 100.0)))
        hardened_storage_cost = (hot_tb_gb * self.R2_STD_PER_GB) + (cold_tb_gb * self.S3_GIR_PER_GB)
        s3_origin_egress_gb = egress_gb * (1.0 - r2_hot_egress_share) * (1.0 - cdn_cache_hit_ratio)
        hardened_egress_cost = s3_origin_egress_gb * self.CF_EGRESS_PER_GB
        effective_put_m = profile.monthly_put_millions * compaction_factor
        effective_get_m = profile.monthly_get_millions * (1.0 - cdn_cache_hit_ratio * 0.65)
        hardened_req_cost = (effective_put_m * self.R2_CLASS_A_PER_1M) + (effective_get_m * self.R2_CLASS_B_PER_1M)
        hardened_total = round(hardened_storage_cost + hardened_egress_cost + hardened_req_cost, 2)

        savings_usd = round(max(0.0, naive_total - hardened_total), 2)
        savings_pct = round((savings_usd / naive_total) * 100.0, 2) if naive_total > 0 else 0.0
        return {
            "naive_monthly_usd": naive_total,
            "hardened_monthly_usd": hardened_total,
            "monthly_savings_usd": savings_usd,
            "savings_pct": savings_pct,
        }


class SmallObjectCompactionPlanner:
    def evaluate_compaction(self, object_count: int, avg_kb: float, target_bundle_mb: float = 64.0) -> Dict[str, Any]:
        if object_count <= 0 or avg_kb <= 0:
            raise ValueError("object_count and avg_kb must be positive")
        raw_gb = (object_count * avg_kb) / (1024.0 * 1024.0)
        # Intelligent-Tiering monitoring fee is $0.0025 per 1,000 objects, and <128KB objects stay in Frequent Access
        naive_monitoring_usd = (object_count / 1000.0) * 0.0025
        naive_put_usd = (object_count / 1000.0) * 0.005
        bundled_count = max(1, int((raw_gb * 1024.0) / target_bundle_mb) + 1)
        compacted_put_usd = (bundled_count / 1000.0) * 0.005
        compacted_monitoring_usd = (bundled_count / 1000.0) * 0.0025
        return {
            "raw_objects": object_count,
            "compacted_bundles": bundled_count,
            "request_and_monitoring_savings_usd": round(
                (naive_monitoring_usd + naive_put_usd) - (compacted_monitoring_usd + compacted_put_usd), 2
            ),
            "put_reduction_ratio": round(object_count / bundled_count, 2),
        }
