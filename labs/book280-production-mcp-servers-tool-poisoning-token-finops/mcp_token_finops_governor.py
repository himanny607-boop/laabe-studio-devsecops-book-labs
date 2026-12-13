#!/usr/bin/env python3
"""
Book280 Companion Lab -- Module 3: AI Token FinOps, Prompt-Cache Optimizer, Lazy Tool Router & Circuit Breakers.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

_VOLATILE_PREFIX_PATTERNS = (
    re.compile(r"\b20\d{2}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"),
    re.compile(r"\b(?:request_id|trace_id|session_nonce|uuid)\s*[:=]\s*[A-Za-z0-9\-]{8,}", re.I),
    re.compile(r"\bcurrent_time\s*[:=]", re.I),
)


@dataclass(frozen=True)
class ModelPricing:
    name: str
    input_per_1m_usd: float
    cached_input_per_1m_usd: float
    output_per_1m_usd: float


MODEL_CATALOG: dict[str, ModelPricing] = {
    "frontier": ModelPricing("frontier-reasoning", 3.00, 0.30, 15.00),
    "balanced": ModelPricing("balanced-production", 1.25, 0.125, 5.00),
    "fast_mini": ModelPricing("fast-routing-mini", 0.25, 0.025, 1.00),
}


def estimate_tokens(text: str) -> int:
    """Deterministic ~4-chars-per-token estimator for offline budget math."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def audit_prompt_cache_prefix(system_prompt: str, tool_schemas_json: str) -> dict[str, Any]:
    """Verify that byte-0 system + MCP tool schema prefix is static and eligible for 70-90% prompt caching."""
    combined = f"{system_prompt}\n{tool_schemas_json}"
    volatile_hits: list[str] = []
    for pat in _VOLATILE_PREFIX_PATTERNS:
        m = pat.search(combined)
        if m:
            volatile_hits.append(m.group(0))
    prefix_tokens = estimate_tokens(combined)
    cache_eligible = (not volatile_hits) and prefix_tokens >= 1024
    prefix_sha = hashlib.sha256(combined.encode("utf-8")).hexdigest()
    return {
        "cache_eligible": cache_eligible,
        "prefix_tokens": prefix_tokens,
        "volatile_hits": volatile_hits,
        "prefix_sha256": prefix_sha,
    }


def model_prompt_cache_savings(
    *,
    prefix_tokens: int,
    dynamic_input_tokens: int,
    output_tokens: int,
    calls_per_day: int,
    cache_hit_ratio: float,
    tier: str = "frontier",
) -> dict[str, Any]:
    """Calculate daily and monthly USD savings from stable-prefix prompt caching."""
    if not (0.0 <= cache_hit_ratio <= 1.0):
        raise ValueError("cache_hit_ratio must be within [0.0, 1.0]")
    p = MODEL_CATALOG[tier]
    uncached_in_per_call = (prefix_tokens + dynamic_input_tokens) * p.input_per_1m_usd / 1_000_000.0
    out_per_call = output_tokens * p.output_per_1m_usd / 1_000_000.0
    baseline_daily = calls_per_day * (uncached_in_per_call + out_per_call)

    hit_prefix_cost = prefix_tokens * p.cached_input_per_1m_usd / 1_000_000.0
    miss_prefix_cost = prefix_tokens * p.input_per_1m_usd / 1_000_000.0
    eff_prefix_cost = cache_hit_ratio * hit_prefix_cost + (1.0 - cache_hit_ratio) * miss_prefix_cost
    dyn_in_cost = dynamic_input_tokens * p.input_per_1m_usd / 1_000_000.0
    optimized_daily = calls_per_day * (eff_prefix_cost + dyn_in_cost + out_per_call)

    savings_daily = max(0.0, baseline_daily - optimized_daily)
    savings_pct = (savings_daily / baseline_daily * 100.0) if baseline_daily > 0 else 0.0
    return {
        "tier": tier,
        "baseline_daily_usd": round(baseline_daily, 4),
        "optimized_daily_usd": round(optimized_daily, 4),
        "daily_savings_usd": round(savings_daily, 4),
        "monthly_savings_usd": round(savings_daily * 30.0, 2),
        "savings_pct": round(savings_pct, 2),
    }


def select_lazy_tools(
    user_query: str,
    tool_catalog: list[dict[str, Any]],
    max_tools: int = 6,
) -> dict[str, Any]:
    """Progressive tool disclosure: route only top-K relevant MCP tools to cut schema-token bloat."""
    q_terms = set(re.findall(r"[a-z0-9_]+", user_query.lower()))
    scored: list[tuple[int, str, dict[str, Any]]] = []
    full_tokens = sum(estimate_tokens(json.dumps(t, sort_keys=True)) for t in tool_catalog)
    for tool in tool_catalog:
        blob = f"{tool.get('name', '')} {tool.get('description', '')} {' '.join(tool.get('tags', []))}".lower()
        t_terms = set(re.findall(r"[a-z0-9_]+", blob))
        overlap = len(q_terms & t_terms)
        scored.append((overlap, tool.get("name", ""), tool))
    scored.sort(key=lambda x: (-x[0], x[1]))
    chosen = [item[2] for item in scored[:max_tools]]
    chosen_tokens = sum(estimate_tokens(json.dumps(t, sort_keys=True)) for t in chosen)
    reduction_pct = ((full_tokens - chosen_tokens) / full_tokens * 100.0) if full_tokens > 0 else 0.0
    return {
        "selected_tools": [t.get("name", "") for t in chosen],
        "full_catalog_tokens": full_tokens,
        "selected_tokens": chosen_tokens,
        "schema_token_reduction_pct": round(reduction_pct, 2),
    }


class AgentLoopGuard:
    """Enforces recursion depth caps and halts repetitive tool+argument infinite loops."""

    def __init__(self, max_loops: int = 8, max_identical_calls: int = 2) -> None:
        if max_loops <= 0 or max_identical_calls <= 0:
            raise ValueError("max_loops and max_identical_calls must be positive")
        self.max_loops = max_loops
        self.max_identical_calls = max_identical_calls
        self.total_calls = 0
        self.fingerprints: dict[str, int] = {}

    def record_call(self, tool_fqn: str, arguments: dict[str, Any]) -> dict[str, Any]:
        self.total_calls += 1
        sig = hashlib.sha256(
            json.dumps({"tool": tool_fqn, "args": arguments}, sort_keys=True).encode("utf-8")
        ).hexdigest()
        self.fingerprints[sig] = self.fingerprints.get(sig, 0) + 1
        if self.total_calls > self.max_loops:
            return {"allowed": False, "reason": "max_loops_exceeded", "total_calls": self.total_calls}
        if self.fingerprints[sig] > self.max_identical_calls:
            return {"allowed": False, "reason": "duplicate_tool_loop_detected", "repeat_count": self.fingerprints[sig]}
        return {"allowed": True, "reason": "ok", "total_calls": self.total_calls}


class TenantTokenCircuitBreaker:
    """Hard per-tenant daily USD and session token circuit breaker against Denial-of-Wallet attacks."""

    def __init__(self, max_daily_usd: float, max_session_tokens: int) -> None:
        if max_daily_usd <= 0 or max_session_tokens <= 0:
            raise ValueError("Limits must be positive")
        self.max_daily_usd = float(max_daily_usd)
        self.max_session_tokens = int(max_session_tokens)
        self.tenant_spend_usd: dict[str, float] = {}
        self.session_tokens: dict[str, int] = {}

    def charge(
        self,
        *,
        tenant_id: str,
        session_id: str,
        input_tokens: int,
        cached_input_tokens: int,
        output_tokens: int,
        tier: str = "balanced",
    ) -> dict[str, Any]:
        p = MODEL_CATALOG[tier]
        billable_uncached = max(0, input_tokens - cached_input_tokens)
        cost = (
            billable_uncached * p.input_per_1m_usd
            + cached_input_tokens * p.cached_input_per_1m_usd
            + output_tokens * p.output_per_1m_usd
        ) / 1_000_000.0
        new_usd = self.tenant_spend_usd.get(tenant_id, 0.0) + cost
        new_tok = self.session_tokens.get(session_id, 0) + input_tokens + output_tokens
        if new_usd > self.max_daily_usd:
            return {
                "allowed": False,
                "reason": "tenant_daily_usd_cap_exceeded",
                "projected_usd": round(new_usd, 6),
                "limit_usd": self.max_daily_usd,
            }
        if new_tok > self.max_session_tokens:
            return {
                "allowed": False,
                "reason": "session_token_cap_exceeded",
                "projected_tokens": new_tok,
                "limit_tokens": self.max_session_tokens,
            }
        self.tenant_spend_usd[tenant_id] = new_usd
        self.session_tokens[session_id] = new_tok
        return {
            "allowed": True,
            "reason": "ok",
            "call_usd": round(cost, 6),
            "tenant_daily_usd": round(new_usd, 6),
            "session_tokens": new_tok,
        }


def route_model_tier(complexity_score: float, requires_tool_reasoning: bool, pii_sensitive: bool = False) -> str:
    """Deterministic FinOps model router avoiding frontier-model overspend on simple classification/routing."""
    if complexity_score >= 0.75 or (requires_tool_reasoning and complexity_score >= 0.60):
        return "frontier"
    if complexity_score >= 0.35 or requires_tool_reasoning or pii_sensitive:
        return "balanced"
    return "fast_mini"
