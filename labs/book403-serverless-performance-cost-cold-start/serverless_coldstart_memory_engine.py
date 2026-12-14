#!/usr/bin/env python3
"""Serverless cold-start simulator, memory-to-vCPU sweet-spot optimizer & concurrency arbitrage engine."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class MemoryProfile:
    memory_mb: int
    duration_ms: float
    cold_init_ms: float
    gb_sec_price_usd: float


class MemorySweetSpotOptimizer:
    """Finds the cost-optimal memory tier meeting latency SLO using CPU-scaling physics."""

    ARM64_GB_SEC_USD = 0.0000133334
    X86_GB_SEC_USD = 0.0000166667
    REQUEST_PRICE_PER_M = 0.20

    def evaluate_tiers(
        self,
        base_cpu_work_ms: float,
        io_wait_ms: float,
        tiers_mb: list[int] | None = None,
        arch: str = "arm64",
        slo_p99_ms: float = 250.0,
    ) -> dict[str, Any]:
        if base_cpu_work_ms <= 0 or io_wait_ms < 0:
            raise ValueError("Invalid workload parameters")
        tiers = tiers_mb or [256, 512, 1024, 1536, 1769, 2048, 3008]
        gb_sec_rate = self.ARM64_GB_SEC_USD if arch == "arm64" else self.X86_GB_SEC_USD
        candidates: list[dict[str, Any]] = []
        for mem in tiers:
            vcpu_ratio = max(0.145, mem / 1769.0)
            cpu_ms = base_cpu_work_ms / min(2.0, vcpu_ratio)
            total_ms = round(cpu_ms + io_wait_ms, 2)
            gb_sec_per_inv = (mem / 1024.0) * (total_ms / 1000.0)
            cost_per_m = round(self.REQUEST_PRICE_PER_M + (gb_sec_per_inv * gb_sec_rate * 1_000_000.0), 4)
            candidates.append(
                {
                    "memory_mb": mem,
                    "vcpu_ratio": round(vcpu_ratio, 3),
                    "duration_ms": total_ms,
                    "cost_per_million_usd": cost_per_m,
                    "meets_slo": total_ms <= slo_p99_ms,
                }
            )
        feasible = [c for c in candidates if c["meets_slo"]]
        best = min(feasible, key=lambda c: c["cost_per_million_usd"]) if feasible else min(
            candidates, key=lambda c: c["duration_ms"]
        )
        return {
            "arch": arch,
            "slo_p99_ms": slo_p99_ms,
            "optimal_memory_mb": best["memory_mb"],
            "optimal_cost_per_million_usd": best["cost_per_million_usd"],
            "optimal_duration_ms": best["duration_ms"],
            "slo_satisfied": bool(feasible),
            "candidates": candidates,
        }


class ColdStartBreakdownSimulator:
    """Models cold-start p99 latency across artifact size, runtime, SnapStart, and VPC/TLS."""

    RUNTIME_BASE_MS = {
        "rust_provided": 18.0,
        "go_provided": 26.0,
        "python312": 65.0,
        "nodejs22": 72.0,
        "java21_snapstart": 88.0,
        "java21_cold": 680.0,
    }

    def simulate(
        self,
        runtime: str,
        bundle_mb: float,
        vpc_privatelink: bool,
        keepalive_tls_reuse: bool,
        memory_mb: int,
    ) -> dict[str, Any]:
        if runtime not in self.RUNTIME_BASE_MS:
            raise ValueError(f"Unsupported runtime: {runtime}")
        base_ms = self.RUNTIME_BASE_MS[runtime]
        download_unpack_ms = max(4.0, bundle_mb * 4.2)
        cpu_boost = 1024.0 / max(256, min(3008, memory_mb))
        init_ms = round((base_ms + download_unpack_ms) * (0.65 + 0.35 * cpu_boost), 2)
        vpc_ms = 8.0 if vpc_privatelink else 95.0
        tls_ms = 6.0 if keepalive_tls_reuse else 42.0
        p99_cold_ms = round(init_ms + vpc_ms + tls_ms, 2)
        return {
            "runtime": runtime,
            "init_ms": init_ms,
            "vpc_ms": vpc_ms,
            "tls_ms": tls_ms,
            "p99_cold_ms": p99_cold_ms,
            "within_250ms_slo": p99_cold_ms <= 250.0,
        }


class ConcurrencyCostArbitragePlanner:
    """Calculates break-even utilization between On-Demand and Provisioned Concurrency."""

    PROV_GB_HR_USD = 0.0120
    PROV_EXEC_GB_SEC_USD = 0.0000077778
    ONDEMAND_GB_SEC_USD = 0.0000133334

    def plan(
        self,
        memory_mb: int,
        avg_duration_ms: float,
        peak_rps: float,
        steady_utilization_ratio: float,
    ) -> dict[str, Any]:
        if memory_mb <= 0 or avg_duration_ms <= 0 or peak_rps <= 0:
            raise ValueError("Inputs must be positive")
        util = max(0.01, min(1.0, steady_utilization_ratio))
        mem_gb = memory_mb / 1024.0
        req_per_hour = peak_rps * 3600.0 * util
        exec_gb_sec_hr = req_per_hour * mem_gb * (avg_duration_ms / 1000.0)
        ondemand_hr = round(exec_gb_sec_hr * self.ONDEMAND_GB_SEC_USD + (req_per_hour / 1_000_000.0) * 0.20, 4)
        needed_concurrency = max(1, int((peak_rps * (avg_duration_ms / 1000.0)) + 0.999))
        prov_hr = round(
            needed_concurrency * mem_gb * self.PROV_GB_HR_USD
            + exec_gb_sec_hr * self.PROV_EXEC_GB_SEC_USD
            + (req_per_hour / 1_000_000.0) * 0.20,
            4,
        )
        recommend_provisioned = prov_hr <= ondemand_hr
        return {
            "needed_concurrency": needed_concurrency,
            "ondemand_hourly_usd": ondemand_hr,
            "provisioned_hourly_usd": prov_hr,
            "recommended_mode": "provisioned_concurrency" if recommend_provisioned else "on_demand",
            "hourly_savings_usd": round(abs(ondemand_hr - prov_hr), 4),
        }
