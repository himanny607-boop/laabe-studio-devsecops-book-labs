#!/usr/bin/env python3
"""GPU chargeback allocator, tiered model cost router & board-level unit economics ledger."""
from __future__ import annotations

from typing import Any


class GpuChargebackCalculator:
    """Deterministic integer micro-cent GPU-second & idle-pool pro-rata chargeback allocator."""

    def allocate(
        self,
        workloads: list[dict[str, Any]],
        gpu_rate_micro_cents_per_sec: int,
        shared_idle_pool_cents: int = 0,
    ) -> dict[str, Any]:
        if not workloads or gpu_rate_micro_cents_per_sec <= 0 or shared_idle_pool_cents < 0:
            raise ValueError("Non-empty workloads, positive gpu_rate_micro_cents_per_sec, and non-negative idle pool required")

        seen_jobs: set[str] = set()
        per_tenant_gpu_sec: dict[str, int] = {}
        duplicate_jobs_dropped = 0
        total_gpu_seconds = 0

        for w in workloads:
            jid = str(w.get("job_id", "")).strip()
            tenant = str(w.get("tenant", "")).strip()
            gpu_sec = int(w.get("gpu_seconds", 0))
            if not jid or not tenant or gpu_sec <= 0:
                raise ValueError("Each workload requires job_id, tenant, and positive gpu_seconds")
            if jid in seen_jobs:
                duplicate_jobs_dropped += 1
                continue
            seen_jobs.add(jid)
            total_gpu_seconds += gpu_sec
            per_tenant_gpu_sec[tenant] = per_tenant_gpu_sec.get(tenant, 0) + gpu_sec

        direct_micro_cents = total_gpu_seconds * gpu_rate_micro_cents_per_sec
        direct_cents = (direct_micro_cents + 999) // 1000
        tenant_allocations_cents: dict[str, int] = {}
        allocated_idle = 0
        sorted_tenants = sorted(per_tenant_gpu_sec.keys())
        for idx, t in enumerate(sorted_tenants):
            t_direct = (per_tenant_gpu_sec[t] * gpu_rate_micro_cents_per_sec + 999) // 1000
            if idx == len(sorted_tenants) - 1:
                t_idle = shared_idle_pool_cents - allocated_idle
            else:
                t_idle = (shared_idle_pool_cents * per_tenant_gpu_sec[t]) // total_gpu_seconds
                allocated_idle += t_idle
            tenant_allocations_cents[t] = t_direct + t_idle

        return {
            "unique_jobs": len(seen_jobs),
            "duplicate_jobs_dropped": duplicate_jobs_dropped,
            "total_gpu_seconds": total_gpu_seconds,
            "direct_cents": direct_cents,
            "shared_idle_pool_cents": shared_idle_pool_cents,
            "tenant_allocations_cents": tenant_allocations_cents,
            "reconciled_total_cents": sum(tenant_allocations_cents.values()),
        }


class ModelTierCostRouter:
    """Computes blended token COGS savings by routing simple queries to compact quantized tiers."""

    def evaluate_mix(
        self,
        total_requests: int,
        compact_routed_ratio: float,
        flagship_cost_per_req_micro_cents: int,
        compact_cost_per_req_micro_cents: int,
        cache_hit_ratio: float = 0.65,
    ) -> dict[str, Any]:
        if total_requests <= 0 or not (0.0 <= compact_routed_ratio <= 1.0) or not (0.0 <= cache_hit_ratio <= 0.95):
            raise ValueError("Invalid request volume or ratio bounds")
        if flagship_cost_per_req_micro_cents <= 0 or compact_cost_per_req_micro_cents <= 0:
            raise ValueError("Model tier unit costs must be positive")

        baseline_micro_cents = total_requests * flagship_cost_per_req_micro_cents
        compact_reqs = int(round(total_requests * compact_routed_ratio))
        flagship_reqs = total_requests - compact_reqs
        routed_raw = (
            flagship_reqs * flagship_cost_per_req_micro_cents
            + compact_reqs * compact_cost_per_req_micro_cents
        )
        cache_discount_factor = 1.0 - (cache_hit_ratio * 0.45)
        optimized_micro_cents = int(round(routed_raw * cache_discount_factor))
        savings_pct = round(((baseline_micro_cents - optimized_micro_cents) / baseline_micro_cents) * 100.0, 2)
        return {
            "baseline_cents": (baseline_micro_cents + 999) // 1000,
            "optimized_cents": (optimized_micro_cents + 999) // 1000,
            "cost_reduction_pct": savings_pct,
            "finops_target_met": savings_pct >= 35.0,
        }


class BoardUnitEconomicsLedger:
    """Double-entry AI FinOps chargeback ledger + board-level gross margin & LTV/COGS evaluator."""

    def __init__(self) -> None:
        self._postings: list[dict[str, Any]] = []

    def post_chargeback(
        self,
        tx_id: str,
        debit_cost_center: str,
        credit_gpu_pool: str,
        amount_micro_cents: int,
    ) -> dict[str, Any]:
        if not tx_id or not debit_cost_center or not credit_gpu_pool or debit_cost_center == credit_gpu_pool:
            raise ValueError("Distinct cost-center accounts and non-empty tx_id required")
        if amount_micro_cents <= 0:
            raise ValueError("amount_micro_cents must be positive integer")
        rec = {
            "tx_id": tx_id,
            "debit_account": debit_cost_center,
            "credit_account": credit_gpu_pool,
            "debit_micro_cents": amount_micro_cents,
            "credit_micro_cents": amount_micro_cents,
        }
        self._postings.append(rec)
        return rec

    def evaluate_board_economics(
        self,
        ai_arr_usd: float,
        gpu_inference_cogs_usd: float,
        token_api_cogs_usd: float,
        vector_infra_cogs_usd: float,
    ) -> dict[str, Any]:
        if ai_arr_usd <= 0 or min(gpu_inference_cogs_usd, token_api_cogs_usd, vector_infra_cogs_usd) < 0:
            raise ValueError("Positive ai_arr_usd and non-negative COGS components required")
        total_cogs = gpu_inference_cogs_usd + token_api_cogs_usd + vector_infra_cogs_usd
        gross_profit = ai_arr_usd - total_cogs
        gross_margin_pct = round((gross_profit / ai_arr_usd) * 100.0, 2)
        total_debits = sum(p["debit_micro_cents"] for p in self._postings)
        total_credits = sum(p["credit_micro_cents"] for p in self._postings)
        return {
            "ledger_entries": len(self._postings),
            "imbalance_micro_cents": abs(total_debits - total_credits),
            "ai_gross_margin_pct": gross_margin_pct,
            "board_margin_healthy": gross_margin_pct >= 65.0 and total_debits == total_credits,
        }
