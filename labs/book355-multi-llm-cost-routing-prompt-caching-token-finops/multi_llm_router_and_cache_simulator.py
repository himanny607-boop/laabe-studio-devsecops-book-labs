#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 355 Companion Lab (Lab #130) — Multi-LLM Cost Router, Prompt Cache Economics & Burst Simulator
Zero third-party dependencies. MIT License.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List


@dataclass(frozen=True)
class ModelTierSpec:
    name: str
    tier: str
    input_per_1m_usd: float
    cached_input_per_1m_usd: float
    output_per_1m_usd: float
    p95_latency_ms: int
    max_context_tokens: int


DEFAULT_TIERS: Dict[str, ModelTierSpec] = {
    "frontier": ModelTierSpec("frontier-reasoning-v2", "frontier", 3.00, 0.30, 15.00, 2400, 200000),
    "balanced": ModelTierSpec("balanced-workhorse-v2", "balanced", 0.80, 0.08, 3.20, 950, 128000),
    "fast_slm": ModelTierSpec("fast-slm-8b", "fast_slm", 0.10, 0.02, 0.40, 260, 64000),
    "local_slm": ModelTierSpec("local-quantized-4bit", "local_slm", 0.02, 0.005, 0.05, 140, 32000),
}


@dataclass(frozen=True)
class PromptWorkload:
    task_type: str
    complexity_score: float
    monthly_requests: int
    avg_system_prefix_tokens: int
    avg_dynamic_input_tokens: int
    avg_output_tokens: int
    cache_hit_ratio: float
    batch_eligible: bool = False


class MultiModelCostRouter:
    """Deterministic complexity-aware model router with prompt caching and batch discount support."""

    def __init__(self, tiers: Dict[str, ModelTierSpec] | None = None) -> None:
        self.tiers = tiers or dict(DEFAULT_TIERS)

    def select_tier(self, workload: PromptWorkload) -> ModelTierSpec:
        if workload.task_type in ("classification", "extraction") and workload.complexity_score < 0.40:
            return self.tiers["local_slm"] if workload.complexity_score < 0.20 else self.tiers["fast_slm"]
        if workload.complexity_score < 0.45:
            return self.tiers["fast_slm"]
        if workload.complexity_score < 0.78 and workload.task_type != "complex_reasoning":
            return self.tiers["balanced"]
        return self.tiers["frontier"]

    def estimate_monthly_cost(self, workload: PromptWorkload, tier_override: str | None = None) -> Dict[str, float | str]:
        spec = self.tiers[tier_override] if tier_override else self.select_tier(workload)
        reqs = max(0, workload.monthly_requests)
        prefix = max(0, workload.avg_system_prefix_tokens)
        dyn = max(0, workload.avg_dynamic_input_tokens)
        out = max(0, workload.avg_output_tokens)
        hit = min(max(workload.cache_hit_ratio, 0.0), 1.0)

        cached_prefix_tokens = reqs * prefix * hit
        uncached_input_tokens = reqs * (prefix * (1.0 - hit) + dyn)
        total_output_tokens = reqs * out

        input_cost = (cached_prefix_tokens / 1_000_000.0) * spec.cached_input_per_1m_usd + (uncached_input_tokens / 1_000_000.0) * spec.input_per_1m_usd
        output_cost = (total_output_tokens / 1_000_000.0) * spec.output_per_1m_usd
        total = (input_cost + output_cost) * (0.50 if workload.batch_eligible else 1.0)
        return {"selected_tier": spec.tier, "model_name": spec.name, "monthly_usd": round(total, 4), "cached_prefix_tokens": round(cached_prefix_tokens), "uncached_input_tokens": round(uncached_input_tokens), "total_output_tokens": round(total_output_tokens)}

    def compare_vs_all_frontier(self, workloads: List[PromptWorkload]) -> Dict[str, float]:
        frontier_total = 0.0
        routed_total = 0.0
        for wl in workloads:
            no_cache_wl = PromptWorkload(wl.task_type, wl.complexity_score, wl.monthly_requests, wl.avg_system_prefix_tokens, wl.avg_dynamic_input_tokens, wl.avg_output_tokens, 0.0, False)
            frontier_total += float(self.estimate_monthly_cost(no_cache_wl, tier_override="frontier")["monthly_usd"])
            routed_total += float(self.estimate_monthly_cost(wl)["monthly_usd"])
        savings = max(0.0, frontier_total - routed_total)
        pct = (savings / frontier_total * 100.0) if frontier_total > 0 else 0.0
        return {"naive_frontier_monthly_usd": round(frontier_total, 2), "routed_cached_monthly_usd": round(routed_total, 2), "monthly_savings_usd": round(savings, 2), "savings_pct": round(pct, 2)}


class PromptCachingSavingsCalculator:
    """Computes break-even TTL economics for KV prompt caching."""

    def evaluate_prefix_cache(self, *, prefix_tokens: int, requests_per_ttl_window: int, base_input_per_1m_usd: float, cache_write_multiplier: float = 1.25, cache_read_multiplier: float = 0.10) -> Dict[str, float | bool]:
        if prefix_tokens <= 0 or requests_per_ttl_window <= 0:
            return {"profitable": False, "uncached_usd": 0.0, "cached_usd": 0.0, "savings_pct": 0.0}
        uncached = (prefix_tokens * requests_per_ttl_window / 1_000_000.0) * base_input_per_1m_usd
        write_cost = (prefix_tokens / 1_000_000.0) * base_input_per_1m_usd * cache_write_multiplier
        read_cost = (prefix_tokens * max(0, requests_per_ttl_window - 1) / 1_000_000.0) * base_input_per_1m_usd * cache_read_multiplier
        cached = write_cost + read_cost
        savings = uncached - cached
        pct = (savings / uncached * 100.0) if uncached > 0 else 0.0
        return {"profitable": cached < uncached, "uncached_usd": round(uncached, 6), "cached_usd": round(cached, 6), "savings_usd": round(savings, 6), "savings_pct": round(pct, 2)}


class TokenBudgetBurstSimulator:
    """Simulates runaway agent recursion and context-bloat attacks over a 24-hour window."""

    def simulate_runaway_agent_loop(self, *, hourly_sessions: int, loop_steps: int, tokens_per_step_growth: int, base_context_tokens: int, output_tokens_per_step: int, tier: ModelTierSpec, hard_step_cap: int | None = None) -> Dict[str, float | int]:
        effective_steps = min(loop_steps, hard_step_cap) if hard_step_cap is not None else loop_steps
        total_in = sum(base_context_tokens + step * tokens_per_step_growth for step in range(effective_steps))
        total_out = effective_steps * output_tokens_per_step
        cost_24h = (hourly_sessions * 24) * ((total_in / 1_000_000.0) * tier.input_per_1m_usd + (total_out / 1_000_000.0) * tier.output_per_1m_usd)
        return {"effective_steps": effective_steps, "tokens_per_session": total_in + total_out, "cost_24h_usd": round(cost_24h, 2)}
