#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 352 Companion Lab (Lab #129) — Cloud Egress Topology Cost Modeler,
Serverless Bill-Shock Blast-Radius Simulator & Zero-Egress Migration Advisor.

Zero third-party dependencies (Python 3.11+ stdlib only). MIT License.
Copyright (c) 2026 QuanTong Master Inc. / Laabe Studio.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


# Published 2026/2027 baseline reference rates (USD)
AWS_INTERNET_EGRESS_PER_GB = 0.09
AWS_NAT_DATA_PROCESSING_PER_GB = 0.045
AWS_NAT_HOURLY_MONTHLY_FIXED = 32.85  # $0.045/hr * 730h per NAT GW
AWS_CROSS_AZ_PER_GB = 0.02  # $0.01 out + $0.01 in
AWS_CLOUDFRONT_PER_GB = 0.085
CLOUDFLARE_R2_STORAGE_PER_GB_MONTH = 0.015
CLOUDFLARE_R2_EGRESS_PER_GB = 0.00
VERCEL_FAST_DATA_TRANSFER_OVERAGE_PER_GB = 0.15
VERCEL_IMAGE_OPT_PER_1000_SOURCE = 5.00
LAMBDA_GB_SECOND_X86 = 0.0000166667
LAMBDA_GB_SECOND_ARM64 = 0.0000133334
LAMBDA_REQUEST_PER_MILLION = 0.20


@dataclass(frozen=True)
class EgressWorkload:
    name: str
    monthly_egress_gb: float
    storage_gb: float
    nat_processed_gb: float = 0.0
    nat_gateway_count: int = 0
    cross_az_gb: float = 0.0
    cdn_cache_hit_ratio: float = 0.0


class CloudEgressCostModeler:
    """Calculates monthly egress costs across AWS Direct, AWS+CloudFront, Vercel, and Cloudflare R2."""

    def model_monthly_egress(self, workload: EgressWorkload) -> Dict[str, Any]:
        if workload.monthly_egress_gb < 0 or workload.storage_gb < 0:
            raise ValueError("GB volumes must be non-negative.")
        if not (0.0 <= workload.cdn_cache_hit_ratio <= 1.0):
            raise ValueError("cdn_cache_hit_ratio must be within [0.0, 1.0].")

        aws_direct_internet = workload.monthly_egress_gb * AWS_INTERNET_EGRESS_PER_GB
        aws_nat = (
            workload.nat_processed_gb * AWS_NAT_DATA_PROCESSING_PER_GB
            + workload.nat_gateway_count * AWS_NAT_HOURLY_MONTHLY_FIXED
        )
        aws_cross_az = workload.cross_az_gb * AWS_CROSS_AZ_PER_GB
        aws_total = aws_direct_internet + aws_nat + aws_cross_az

        # With CDN in front (e.g. CloudFront)
        origin_miss_gb = workload.monthly_egress_gb * (1.0 - workload.cdn_cache_hit_ratio)
        aws_cf_total = workload.monthly_egress_gb * AWS_CLOUDFRONT_PER_GB + aws_cross_az

        # Vercel Fast Data Transfer overage model (after 1 TB Pro baseline)
        vercel_billable_gb = max(0.0, workload.monthly_egress_gb - 1024.0)
        vercel_overage_total = vercel_billable_gb * VERCEL_FAST_DATA_TRANSFER_OVERAGE_PER_GB

        # Cloudflare R2 zero-egress model (storage + zero egress; eliminates NAT for S3)
        r2_total = (
            workload.storage_gb * CLOUDFLARE_R2_STORAGE_PER_GB_MONTH
            + workload.monthly_egress_gb * CLOUDFLARE_R2_EGRESS_PER_GB
        )

        savings_vs_aws = max(0.0, aws_total - r2_total)
        savings_pct = round((savings_vs_aws / aws_total) * 100.0, 2) if aws_total > 0 else 0.0

        return {
            "workload": workload.name,
            "monthly_egress_gb": workload.monthly_egress_gb,
            "origin_miss_gb": round(origin_miss_gb, 2),
            "aws_direct_and_nat_usd": round(aws_total, 2),
            "aws_nat_component_usd": round(aws_nat, 2),
            "aws_cross_az_component_usd": round(aws_cross_az, 2),
            "aws_cloudfront_usd": round(aws_cf_total, 2),
            "vercel_overage_usd": round(vercel_overage_total, 2),
            "cloudflare_r2_usd": round(r2_total, 2),
            "r2_monthly_savings_vs_aws_usd": round(savings_vs_aws, 2),
            "r2_savings_pct": savings_pct,
        }

    def estimate_lambda_monthly_cost(
        self,
        *,
        invocations: int,
        avg_duration_ms: float,
        memory_mb: int,
        arch: str = "x86_64",
    ) -> Dict[str, Any]:
        if invocations < 0 or avg_duration_ms < 0 or memory_mb < 128:
            raise ValueError("Invalid Lambda sizing parameters.")
        if arch not in ("x86_64", "arm64"):
            raise ValueError("arch must be 'x86_64' or 'arm64'.")
        gb_seconds = invocations * (avg_duration_ms / 1000.0) * (memory_mb / 1024.0)
        rate = LAMBDA_GB_SECOND_ARM64 if arch == "arm64" else LAMBDA_GB_SECOND_X86
        compute_usd = gb_seconds * rate
        req_usd = (invocations / 1_000_000.0) * LAMBDA_REQUEST_PER_MILLION
        total = compute_usd + req_usd
        x86_equiv = gb_seconds * LAMBDA_GB_SECOND_X86 + req_usd
        return {
            "arch": arch,
            "gb_seconds": round(gb_seconds, 2),
            "compute_usd": round(compute_usd, 4),
            "request_usd": round(req_usd, 4),
            "total_usd": round(total, 4),
            "arm64_savings_usd": round(max(0.0, x86_equiv - total), 4),
        }


class ServerlessBillShockSimulator:
    """Quantifies 24-hour bill-shock incidents and circuit-breaker mitigation savings."""

    def simulate_recursive_lambda_loop(
        self,
        *,
        concurrency: int,
        duration_ms: float,
        memory_mb: int,
        hours_unmitigated: float,
        circuit_breaker_minutes: float = 5.0,
    ) -> Dict[str, Any]:
        if concurrency <= 0 or duration_ms <= 0 or hours_unmitigated <= 0:
            raise ValueError("Simulation inputs must be positive.")
        invocations_per_sec = concurrency * (1000.0 / duration_ms)
        total_seconds = hours_unmitigated * 3600.0
        unmitigated_invocations = int(invocations_per_sec * total_seconds)
        cb_seconds = min(total_seconds, circuit_breaker_minutes * 60.0)
        mitigated_invocations = int(invocations_per_sec * cb_seconds)

        modeler = CloudEgressCostModeler()
        unmit = modeler.estimate_lambda_monthly_cost(
            invocations=unmitigated_invocations,
            avg_duration_ms=duration_ms,
            memory_mb=memory_mb,
            arch="x86_64",
        )
        mit = modeler.estimate_lambda_monthly_cost(
            invocations=mitigated_invocations,
            avg_duration_ms=duration_ms,
            memory_mb=memory_mb,
            arch="x86_64",
        )
        avoided = max(0.0, unmit["total_usd"] - mit["total_usd"])
        return {
            "scenario": "RECURSIVE_LAMBDA_LOOP",
            "unmitigated_invocations": unmitigated_invocations,
            "mitigated_invocations": mitigated_invocations,
            "unmitigated_cost_usd": round(unmit["total_usd"], 2),
            "mitigated_cost_usd": round(mit["total_usd"], 2),
            "bill_shock_avoided_usd": round(avoided, 2),
        }

    def simulate_edos_bandwidth_attack(
        self,
        *,
        attack_rps: int,
        payload_kb: float,
        duration_hours: float,
        platform: str = "vercel",
        waf_block_ratio: float = 0.99,
    ) -> Dict[str, Any]:
        if attack_rps <= 0 or payload_kb <= 0 or duration_hours <= 0:
            raise ValueError("Attack parameters must be positive.")
        if platform not in ("vercel", "aws", "cloudflare_r2"):
            raise ValueError("Unsupported platform.")
        total_requests = attack_rps * 3600 * duration_hours
        total_gb = (total_requests * payload_kb) / (1024.0 * 1024.0)
        rate = (
            VERCEL_FAST_DATA_TRANSFER_OVERAGE_PER_GB
            if platform == "vercel"
            else (AWS_INTERNET_EGRESS_PER_GB if platform == "aws" else 0.0)
        )
        unmitigated_usd = total_gb * rate
        mitigated_usd = total_gb * (1.0 - waf_block_ratio) * rate
        return {
            "scenario": "L7_EDOS_BANDWIDTH_ATTACK",
            "platform": platform,
            "attack_egress_gb": round(total_gb, 2),
            "unmitigated_cost_usd": round(unmitigated_usd, 2),
            "mitigated_cost_usd": round(mitigated_usd, 2),
            "bill_shock_avoided_usd": round(max(0.0, unmitigated_usd - mitigated_usd), 2),
        }


class ArchitectureMigrationAdvisor:
    """Recommends ranked FinOps refactors based on actual spend components."""

    def recommend(self, profile: Dict[str, Any]) -> List[Dict[str, Any]]:
        recs: List[Dict[str, Any]] = []
        if float(profile.get("nat_s3_gb_monthly", 0.0)) >= 500.0:
            est = round(float(profile["nat_s3_gb_monthly"]) * AWS_NAT_DATA_PROCESSING_PER_GB, 2)
            recs.append({
                "priority": "P0",
                "action": "ENABLE_S3_DYNAMODB_VPC_GATEWAY_ENDPOINTS",
                "estimated_monthly_savings_usd": est,
            })
        if float(profile.get("public_media_egress_gb_monthly", 0.0)) >= 2000.0:
            est = round(float(profile["public_media_egress_gb_monthly"]) * AWS_INTERNET_EGRESS_PER_GB, 2)
            recs.append({
                "priority": "P0",
                "action": "MIGRATE_MEDIA_ORIGIN_TO_CLOUDFLARE_R2",
                "estimated_monthly_savings_usd": est,
            })
        if float(profile.get("vercel_overage_gb_monthly", 0.0)) >= 500.0:
            est = round(float(profile["vercel_overage_gb_monthly"]) * VERCEL_FAST_DATA_TRANSFER_OVERAGE_PER_GB, 2)
            recs.append({
                "priority": "P0",
                "action": "ENFORCE_VERCEL_ISR_AND_OFFLOAD_ASSETS_TO_R2",
                "estimated_monthly_savings_usd": est,
            })
        if float(profile.get("cross_az_gb_monthly", 0.0)) >= 1000.0:
            est = round(float(profile["cross_az_gb_monthly"]) * AWS_CROSS_AZ_PER_GB * 0.75, 2)
            recs.append({
                "priority": "P1",
                "action": "ENABLE_AZ_AWARE_TOPOLOGY_ROUTING",
                "estimated_monthly_savings_usd": est,
            })
        if float(profile.get("lambda_x86_monthly_usd", 0.0)) >= 200.0:
            est = round(float(profile["lambda_x86_monthly_usd"]) * 0.20, 2)
            recs.append({
                "priority": "P2",
                "action": "MIGRATE_LAMBDA_TO_GRAVITON_ARM64",
                "estimated_monthly_savings_usd": est,
            })
        recs.sort(key=lambda r: r["estimated_monthly_savings_usd"], reverse=True)
        return recs
