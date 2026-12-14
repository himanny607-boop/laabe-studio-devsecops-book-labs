#!/usr/bin/env python3
"""Cache stampede coalescing simulator, Redis hot-key skew analyzer & CDN Origin Shield savings planner."""
from __future__ import annotations

from typing import Any


class CacheStampedeCoalescingSimulator:
    """Quantifies origin DB query amplification without vs. with singleflight + SWR + jitter."""

    def simulate(
        self,
        concurrent_miss_rps: int,
        origin_latency_ms: float,
        singleflight_enabled: bool = True,
        swr_coverage_ratio: float = 0.85,
    ) -> dict[str, Any]:
        if concurrent_miss_rps <= 0 or origin_latency_ms <= 0:
            raise ValueError("Positive concurrent_miss_rps and origin_latency_ms required")
        if not (0.0 <= swr_coverage_ratio <= 1.0):
            raise ValueError("swr_coverage_ratio must be in [0.0, 1.0]")

        in_flight_window_s = origin_latency_ms / 1000.0
        unprotected_origin_qps = round(concurrent_miss_rps * max(1.0, in_flight_window_s * 10.0), 2)
        if singleflight_enabled:
            effective_misses = concurrent_miss_rps * (1.0 - swr_coverage_ratio)
            # Singleflight collapses concurrent misses per key into 1 origin fetch per refresh window
            protected_origin_qps = round(max(1.0, min(effective_misses, 1.0 / max(0.005, in_flight_window_s))), 2)
        else:
            protected_origin_qps = unprotected_origin_qps

        collapse_factor = round(unprotected_origin_qps / max(1.0, protected_origin_qps), 2)
        return {
            "unprotected_origin_qps": unprotected_origin_qps,
            "protected_origin_qps": protected_origin_qps,
            "stampede_collapse_factor": collapse_factor,
            "origin_protected": singleflight_enabled and collapse_factor >= 5.0,
        }


class RedisHotKeySkewAnalyzer:
    """Detects Redis Cluster shard skew and recommends L1 local replication or key-salting."""

    def analyze(self, shard_qps: list[float], hotkey_qps: float, l1_ttl_ms: int = 500) -> dict[str, Any]:
        if not shard_qps or any(q <= 0 for q in shard_qps) or hotkey_qps < 0 or l1_ttl_ms <= 0:
            raise ValueError("Invalid shard QPS, hotkey QPS, or l1_ttl_ms")

        sorted_qps = sorted(shard_qps)
        mid = len(sorted_qps) // 2
        median_qps = sorted_qps[mid] if len(sorted_qps) % 2 == 1 else (sorted_qps[mid - 1] + sorted_qps[mid]) / 2.0
        max_qps = max(sorted_qps)
        skew_ratio = round(max_qps / median_qps, 3)

        needs_l1 = hotkey_qps >= 5000.0 or skew_ratio > 2.0
        # 500ms L1 cache serves (hotkey_qps * l1_ttl_ms / 1000) hits locally per refresh per worker
        l1_offload_pct = 92.0 if needs_l1 and l1_ttl_ms >= 250 else (75.0 if needs_l1 else 0.0)
        return {
            "median_shard_qps": round(median_qps, 2),
            "peak_shard_qps": round(max_qps, 2),
            "skew_ratio": skew_ratio,
            "skew_breached": skew_ratio > 2.0,
            "l1_replication_required": needs_l1,
            "projected_redis_offload_pct": l1_offload_pct,
            "mitigation_strategy": "l1_inproc_plus_salted_key_replicas" if needs_l1 else "standard_cluster_routing",
        }


class CdnOriginShieldSavingsCalculator:
    """Calculates origin egress and compute savings from multi-POP CDN Origin Shield + compression."""

    ORIGIN_EGRESS_GB_USD = 0.085
    SHIELD_REQUEST_MILLION_USD = 0.45

    def evaluate(
        self,
        edge_pops: int,
        monthly_miss_requests_m: float,
        avg_payload_kb: float,
        origin_shield_enabled: bool = True,
    ) -> dict[str, Any]:
        if edge_pops < 1 or monthly_miss_requests_m <= 0 or avg_payload_kb <= 0:
            raise ValueError("Positive edge_pops, requests, and payload size required")

        payload_gb_per_million = (avg_payload_kb * 1_000_000.0) / (1024.0 * 1024.0)
        unshielded_egress_gb = monthly_miss_requests_m * payload_gb_per_million * min(edge_pops, 12) * 0.25
        unshielded_usd = round(unshielded_egress_gb * self.ORIGIN_EGRESS_GB_USD, 2)

        if origin_shield_enabled:
            # Origin Shield consolidates regional POP misses (~85% collapse)
            shield_egress_gb = unshielded_egress_gb * 0.15
            shielded_usd = round(
                shield_egress_gb * self.ORIGIN_EGRESS_GB_USD + monthly_miss_requests_m * self.SHIELD_REQUEST_MILLION_USD * 0.15,
                2,
            )
        else:
            shielded_usd = unshielded_usd

        savings_pct = round(max(0.0, (unshielded_usd - shielded_usd) / max(0.01, unshielded_usd) * 100.0), 2)
        return {
            "unshielded_monthly_usd": unshielded_usd,
            "shielded_monthly_usd": shielded_usd,
            "savings_pct": savings_pct,
            "meets_finops_target": origin_shield_enabled and savings_pct >= 65.0,
        }
