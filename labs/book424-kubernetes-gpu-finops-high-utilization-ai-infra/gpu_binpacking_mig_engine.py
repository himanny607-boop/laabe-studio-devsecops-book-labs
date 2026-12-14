#!/usr/bin/env python3
"""Kubernetes MIG slice bin-packing planner, Spot arbitrage engine & GPU chargeback ledger."""
from __future__ import annotations

from typing import Any


class MigSliceBinPackingPlanner:
    """First-Fit-Decreasing MIG VRAM bin-packer eliminating stranded GPU node capacity."""

    def pack_pods(
        self,
        pod_vram_requests_gb: list[int],
        gpu_vram_capacity_gb: int = 80,
    ) -> dict[str, Any]:
        if not pod_vram_requests_gb or gpu_vram_capacity_gb <= 0:
            raise ValueError("Non-empty pod_vram_requests_gb and positive gpu_vram_capacity_gb required")
        for req in pod_vram_requests_gb:
            if req <= 0 or req > gpu_vram_capacity_gb:
                raise ValueError(f"Invalid pod VRAM request {req}GB for {gpu_vram_capacity_gb}GB GPU")

        sorted_reqs = sorted(pod_vram_requests_gb, reverse=True)
        gpus_remaining: list[int] = []
        for req in sorted_reqs:
            placed = False
            for idx, rem in enumerate(gpus_remaining):
                if rem >= req:
                    gpus_remaining[idx] = rem - req
                    placed = True
                    break
            if not placed:
                gpus_remaining.append(gpu_vram_capacity_gb - req)

        total_requested = sum(pod_vram_requests_gb)
        gpus_used = len(gpus_remaining)
        total_allocated = gpus_used * gpu_vram_capacity_gb
        packing_efficiency_pct = round((total_requested / total_allocated) * 100.0, 2)
        naive_gpus = len(pod_vram_requests_gb)
        gpus_saved = naive_gpus - gpus_used
        return {
            "pods_scheduled": len(pod_vram_requests_gb),
            "gpus_used": gpus_used,
            "naive_exclusive_gpus": naive_gpus,
            "gpus_saved": gpus_saved,
            "vram_packing_efficiency_pct": packing_efficiency_pct,
            "high_utilization_met": packing_efficiency_pct >= 75.0,
        }


class KarpenterGpuSpotArbitrageEngine:
    """Evaluates blended GPU hourly savings across Reserved, Spot, and On-Demand NodePools."""

    def evaluate_fleet_mix(
        self,
        total_gpu_hours: int,
        reserved_ratio: float,
        spot_ratio: float,
        ondemand_rate_cents_per_hr: int,
        reserved_discount: float = 0.42,
        spot_discount: float = 0.65,
    ) -> dict[str, Any]:
        if total_gpu_hours <= 0 or ondemand_rate_cents_per_hr <= 0:
            raise ValueError("Positive total_gpu_hours and ondemand_rate_cents_per_hr required")
        if reserved_ratio < 0 or spot_ratio < 0 or (reserved_ratio + spot_ratio) > 1.0:
            raise ValueError("Invalid reserved_ratio and spot_ratio combination")
        if not (0.0 < reserved_discount < 0.9) or not (0.0 < spot_discount < 0.95):
            raise ValueError("Discount bounds out of range")

        ondemand_ratio = 1.0 - reserved_ratio - spot_ratio
        res_hrs = int(round(total_gpu_hours * reserved_ratio))
        spot_hrs = int(round(total_gpu_hours * spot_ratio))
        od_hrs = max(0, total_gpu_hours - res_hrs - spot_hrs)

        baseline_cents = total_gpu_hours * ondemand_rate_cents_per_hr
        res_cost = int(round(res_hrs * ondemand_rate_cents_per_hr * (1.0 - reserved_discount)))
        spot_cost = int(round(spot_hrs * ondemand_rate_cents_per_hr * (1.0 - spot_discount)))
        od_cost = od_hrs * ondemand_rate_cents_per_hr
        blended_cents = res_cost + spot_cost + od_cost
        savings_pct = round(((baseline_cents - blended_cents) / baseline_cents) * 100.0, 2)
        return {
            "baseline_ondemand_cents": baseline_cents,
            "blended_fleet_cents": blended_cents,
            "ondemand_share_pct": round(ondemand_ratio * 100.0, 2),
            "blended_savings_pct": savings_pct,
            "finops_target_met": savings_pct >= 35.0,
        }


class GpuUtilizationChargebackLedger:
    """Double-entry Kubernetes namespace GPU chargeback ledger with integer micro-cent precision."""

    def __init__(self) -> None:
        self._entries: list[dict[str, Any]] = []

    def post_namespace_charge(
        self,
        tx_id: str,
        debit_namespace: str,
        credit_nodepool: str,
        gpu_minutes: int,
        rate_micro_cents_per_min: int,
    ) -> dict[str, Any]:
        if not tx_id or not debit_namespace or not credit_nodepool or debit_namespace == credit_nodepool:
            raise ValueError("Distinct namespace/nodepool accounts and non-empty tx_id required")
        if gpu_minutes <= 0 or rate_micro_cents_per_min <= 0:
            raise ValueError("gpu_minutes and rate_micro_cents_per_min must be positive")
        amount = gpu_minutes * rate_micro_cents_per_min
        rec = {
            "tx_id": tx_id,
            "debit_account": debit_namespace,
            "credit_account": credit_nodepool,
            "debit_micro_cents": amount,
            "credit_micro_cents": amount,
        }
        self._entries.append(rec)
        return rec

    def reconcile(self) -> dict[str, Any]:
        total_debits = sum(e["debit_micro_cents"] for e in self._entries)
        total_credits = sum(e["credit_micro_cents"] for e in self._entries)
        return {
            "entries": len(self._entries),
            "total_debits_micro_cents": total_debits,
            "total_credits_micro_cents": total_credits,
            "imbalance_micro_cents": abs(total_debits - total_credits),
            "balanced": total_debits == total_credits,
        }
