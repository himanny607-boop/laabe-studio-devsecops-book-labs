#!/usr/bin/env python3
"""Prompt caching savings engine, Batch API & tiered model router, and micro-cent margin ledger."""
from __future__ import annotations

import hashlib
import re
from typing import Any


CACHE_BUSTER_PATTERNS = (
    re.compile(r"\b20\d{2}-\d{2}-\d{2}T\d{2}:\d{2}"),
    re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE),
)


class PromptCacheAndPrefixSavingsEngine:
    """Validates static prompt prefix stability (no cache busters) and computes 90% cache discount."""

    def evaluate_prompts(
        self,
        requests: list[dict[str, Any]],
        uncached_input_usd_per_1m: float = 3.00,
        cache_discount_ratio: float = 0.90,
    ) -> dict[str, Any]:
        if not requests or uncached_input_usd_per_1m <= 0 or not (0.0 < cache_discount_ratio < 1.0):
            raise ValueError("Non-empty requests, positive rate, and valid discount ratio required")

        seen_prefixes: set[str] = set()
        cache_hits = 0
        uncached_cost = 0.0
        cached_cost = 0.0
        violations: list[str] = []

        for req in requests:
            rid = str(req.get("request_id", "")).strip()
            prefix = str(req.get("static_prefix", ""))
            prefix_tokens = int(req.get("prefix_tokens", -1))
            dynamic_tokens = int(req.get("dynamic_tokens", -1))
            if not rid or not prefix or prefix_tokens <= 0 or dynamic_tokens < 0:
                raise ValueError("Invalid prompt cache request record")

            if any(rx.search(prefix) for rx in CACHE_BUSTER_PATTERNS):
                violations.append(f"{rid}:CACHE_BUSTER_IN_PREFIX")
                key = f"BUST-{rid}"
            else:
                key = hashlib.sha256(prefix.encode("utf-8")).hexdigest()

            is_hit = key in seen_prefixes and prefix_tokens >= 1024
            seen_prefixes.add(key)
            if is_hit:
                cache_hits += 1

            base_req_cost = ((prefix_tokens + dynamic_tokens) / 1_000_000.0) * uncached_input_usd_per_1m
            uncached_cost += base_req_cost
            if is_hit:
                prefix_cost = (prefix_tokens / 1_000_000.0) * uncached_input_usd_per_1m * (1.0 - cache_discount_ratio)
                dyn_cost = (dynamic_tokens / 1_000_000.0) * uncached_input_usd_per_1m
                cached_cost += prefix_cost + dyn_cost
            else:
                cached_cost += base_req_cost

        hit_rate_pct = round((cache_hits / len(requests)) * 100.0, 2)
        savings_pct = round(((uncached_cost - cached_cost) / uncached_cost) * 100.0, 2) if uncached_cost > 0 else 0.0
        return {
            "requests_evaluated": len(requests),
            "cache_hits": cache_hits,
            "cache_hit_rate_pct": hit_rate_pct,
            "uncached_cost_usd": round(uncached_cost, 6),
            "cached_cost_usd": round(cached_cost, 6),
            "input_savings_pct": savings_pct,
            "violation_count": len(violations),
            "violations": violations,
            "prefix_hygiene_clean": len(violations) == 0,
        }


class BatchApiAndTieredModelRouter:
    """Routes workloads across mini/mid/frontier tiers and async Batch API (50% cost reduction)."""

    TIER_USD_PER_1M = {
        "mini": 0.25,
        "mid": 1.20,
        "frontier": 6.00,
    }

    def route_workloads(self, jobs: list[dict[str, Any]]) -> dict[str, Any]:
        if not jobs:
            raise ValueError("Non-empty jobs list required")

        frontier_count = 0
        batch_count = 0
        baseline_cost = 0.0
        routed_cost = 0.0
        violations: list[str] = []

        for j in jobs:
            jid = str(j.get("job_id", "")).strip()
            complexity = float(j.get("complexity_score", -1.0))
            interactive = bool(j.get("is_interactive", True))
            tokens = int(j.get("total_tokens", 0))
            eval_parity = float(j.get("tier_eval_parity_pct", 100.0))
            if not jid or not (0.0 <= complexity <= 1.0) or tokens <= 0:
                raise ValueError("Invalid workload routing record")

            if complexity < 0.45:
                tier = "mini"
            elif complexity < 0.82:
                tier = "mid"
            else:
                tier = "frontier"
                frontier_count += 1

            use_batch = not interactive
            if use_batch:
                batch_count += 1
            if eval_parity < 98.0:
                violations.append(f"{jid}:EVAL_PARITY_BELOW_98")

            baseline_cost += (tokens / 1_000_000.0) * self.TIER_USD_PER_1M["frontier"]
            unit_rate = self.TIER_USD_PER_1M[tier] * (0.50 if use_batch else 1.0)
            routed_cost += (tokens / 1_000_000.0) * unit_rate

        cogs_reduction_pct = round(((baseline_cost - routed_cost) / baseline_cost) * 100.0, 2) if baseline_cost > 0 else 0.0
        frontier_share_pct = round((frontier_count / len(jobs)) * 100.0, 2)
        return {
            "jobs_routed": len(jobs),
            "frontier_share_pct": frontier_share_pct,
            "batch_offload_count": batch_count,
            "baseline_frontier_usd": round(baseline_cost, 6),
            "routed_cost_usd": round(routed_cost, 6),
            "cogs_reduction_pct": cogs_reduction_pct,
            "violation_count": len(violations),
            "violations": violations,
            "routing_compliant": len(violations) == 0,
        }


class InferenceGrossMarginMicroCentLedger:
    """Computes blended gross margin and reconciles tenant LLM COGS in integer micro-cents."""

    def reconcile_tenant_margins(
        self,
        total_cogs_usd: float,
        tenants: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if total_cogs_usd <= 0 or not tenants:
            raise ValueError("Positive total_cogs_usd and non-empty tenants required")

        total_cogs_mc = int(round(total_cogs_usd * 1_000_000))
        total_units = sum(float(t.get("weighted_token_units", 0.0)) for t in tenants)
        if total_units <= 0:
            raise ValueError("Total weighted_token_units must be positive")

        allocations: dict[str, int] = {}
        allocated = 0
        total_rev_mc = 0

        for idx, t in enumerate(tenants):
            tid = str(t.get("tenant_id", "")).strip()
            units = float(t.get("weighted_token_units", -1.0))
            rev_usd = float(t.get("subscription_rev_usd", -1.0))
            if not tid or units < 0 or rev_usd <= 0:
                raise ValueError("Each tenant requires non-empty tenant_id, units >= 0, and rev > 0")
            total_rev_mc += int(round(rev_usd * 1_000_000))
            if idx < len(tenants) - 1:
                share = int((units / total_units) * total_cogs_mc)
                allocations[tid] = allocations.get(tid, 0) + share
                allocated += share
            else:
                rem = total_cogs_mc - allocated
                allocations[tid] = allocations.get(tid, 0) + rem
                allocated += rem

        imbalance = total_cogs_mc - sum(allocations.values())
        gross_margin_pct = round(((total_rev_mc - total_cogs_mc) / total_rev_mc) * 100.0, 2)
        return {
            "total_cogs_micro_cents": total_cogs_mc,
            "allocated_cogs_micro_cents": sum(allocations.values()),
            "imbalance_micro_cents": imbalance,
            "total_revenue_micro_cents": total_rev_mc,
            "blended_gross_margin_pct": gross_margin_pct,
            "tenant_cogs_micro_cents": allocations,
            "reconciled": imbalance == 0,
        }
