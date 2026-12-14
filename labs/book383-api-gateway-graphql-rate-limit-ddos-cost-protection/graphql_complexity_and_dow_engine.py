#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 383 Companion Lab (Lab #144): GraphQL Complexity, Token-Bucket Rate Limiter & DoW Cost Engine
Zero third-party dependencies (Python 3.11+ pure stdlib).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


class UnsafeApiGatewayError(ValueError):
    """Raised in strict mode when GraphQL complexity, rate limit, or DoW cost bounds are violated."""


@dataclass(frozen=True)
class GraphQlOperation:
    operation_name: str
    ast_depth: int
    resolver_cost: int
    alias_count: int
    is_introspection: bool = False


class GraphQlQueryCostAnalyzer:
    """Validates GraphQL AST depth, weighted resolver complexity, alias multiplication, and introspection."""

    def __init__(self, max_depth: int = 8, max_complexity: int = 250, max_aliases: int = 8) -> None:
        self.max_depth = max_depth
        self.max_complexity = max_complexity
        self.max_aliases = max_aliases

    def evaluate_operations(self, ops: List[GraphQlOperation], strict: bool = False) -> Dict[str, Any]:
        blocked: List[Dict[str, Any]] = []
        total_cost = 0
        for op in ops:
            effective_cost = op.resolver_cost * max(1, op.alias_count)
            total_cost += effective_cost
            reasons: List[str] = []
            if op.is_introspection:
                reasons.append("introspection_blocked")
            if op.ast_depth > self.max_depth or op.ast_depth <= 0:
                reasons.append("depth_exceeded")
            if op.alias_count > self.max_aliases or op.alias_count <= 0:
                reasons.append("alias_multiplier_exceeded")
            if effective_cost > self.max_complexity:
                reasons.append("complexity_budget_exceeded")
            if reasons:
                if strict:
                    raise UnsafeApiGatewayError(f"Blocked GraphQL op {op.operation_name}: {','.join(reasons)}")
                blocked.append({"operation": op.operation_name, "effective_cost": effective_cost, "reasons": reasons})

        return {
            "total_operations": len(ops),
            "safe": len(blocked) == 0,
            "blocked_count": len(blocked),
            "blocked_operations": blocked,
            "total_effective_cost": total_cost,
        }


class TokenBucketRateLimitSimulator:
    """Deterministic token-bucket rate limiter modeling burst absorption and HTTP 429 shedding."""

    def simulate_burst(
        self,
        refill_rps: float,
        bucket_capacity: float,
        incoming_requests: int,
        elapsed_seconds: float,
    ) -> Dict[str, Any]:
        available_tokens = min(bucket_capacity, bucket_capacity * 0.5 + refill_rps * max(0.0, elapsed_seconds))
        allowed = min(incoming_requests, int(available_tokens))
        throttled_429 = max(0, incoming_requests - allowed)
        shed_ratio = round((throttled_429 / max(1, incoming_requests)) * 100.0, 2)
        retry_after_s = 0 if throttled_429 == 0 else max(1, int((throttled_429 / max(1.0, refill_rps)) + 0.99))
        return {
            "incoming_requests": incoming_requests,
            "allowed_requests": allowed,
            "throttled_429": throttled_429,
            "shed_ratio_pct": shed_ratio,
            "retry_after_seconds": retry_after_s,
        }


class DdosWalletCostProtectionEngine:
    """Computes Denial-of-Wallet (DoW) financial blast radius and edge-cache savings under L7 floods."""

    def evaluate_flood(
        self,
        attack_rps: int,
        duration_seconds: int,
        cache_hit_ratio: float,
        waf_block_ratio: float,
        cost_per_million_origin_reqs_usd: float = 12.0,
        egress_gb_per_million_reqs: float = 85.0,
        egress_usd_per_gb: float = 0.09,
        daily_budget_cap_usd: float = 500.0,
    ) -> Dict[str, Any]:
        total_reqs = max(0, attack_rps) * max(0, duration_seconds)
        surviving_waf = total_reqs * max(0.0, min(1.0, 1.0 - waf_block_ratio))
        origin_reqs = surviving_waf * max(0.0, min(1.0, 1.0 - cache_hit_ratio))

        unprotected_cost = ((total_reqs / 1_000_000.0) * cost_per_million_origin_reqs_usd) + (
            (total_reqs / 1_000_000.0) * egress_gb_per_million_reqs * egress_usd_per_gb
        )
        protected_cost = ((origin_reqs / 1_000_000.0) * cost_per_million_origin_reqs_usd) + (
            (origin_reqs / 1_000_000.0) * egress_gb_per_million_reqs * egress_usd_per_gb
        )
        savings_usd = max(0.0, unprotected_cost - protected_cost)
        within_cap = protected_cost <= daily_budget_cap_usd
        protection_score = 100.0
        if not within_cap:
            protection_score -= 40.0
        if waf_block_ratio < 0.7:
            protection_score -= 25.0
        if cache_hit_ratio < 0.5:
            protection_score -= 20.0
        return {
            "total_attack_requests": total_reqs,
            "origin_requests": int(origin_reqs),
            "unprotected_dow_cost_usd": round(unprotected_cost, 2),
            "protected_dow_cost_usd": round(protected_cost, 2),
            "cost_saved_usd": round(savings_usd, 2),
            "within_daily_cap": within_cap,
            "cost_protection_score_pct": max(0.0, round(protection_score, 2)),
        }
