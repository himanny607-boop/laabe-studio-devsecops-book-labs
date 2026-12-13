#!/usr/bin/env python3
"""Volume III Core Module: Multi-LLM FinOps Governor, Router & Circuit Breaker.

Zero-dependency Python 3.11+ FinOps control plane implementing multi-vendor
model pricing catalogs (Anthropic, OpenAI, Google, Local), prefix-stable prompt
cache normalization and hit-rate prediction, complexity-aware model routing,
retry-storm loop detection, context compaction planning, tenant/session USD
circuit breakers with graceful downgrade, and unit-cost attribution ledgers.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class ModelSpec:
    """Pricing and capability metadata for a single LLM inference tier."""

    model_id: str
    provider: str
    tier: str  # local | fast | balanced | frontier
    input_per_1m_usd: float
    output_per_1m_usd: float
    cache_read_per_1m_usd: float
    cache_write_per_1m_usd: float
    context_limit: int
    supports_caching: bool = True
    local_residency: bool = False


MODEL_CATALOG: dict[str, ModelSpec] = {
    "local-qwen3-coder-32b": ModelSpec(
        model_id="local-qwen3-coder-32b",
        provider="local",
        tier="local",
        input_per_1m_usd=0.05,
        output_per_1m_usd=0.10,
        cache_read_per_1m_usd=0.01,
        cache_write_per_1m_usd=0.05,
        context_limit=131072,
        supports_caching=True,
        local_residency=True,
    ),
    "gemini-2.5-flash": ModelSpec(
        model_id="gemini-2.5-flash",
        provider="google",
        tier="fast",
        input_per_1m_usd=0.30,
        output_per_1m_usd=1.20,
        cache_read_per_1m_usd=0.075,
        cache_write_per_1m_usd=0.35,
        context_limit=1000000,
        supports_caching=True,
    ),
    "gpt-5-mini": ModelSpec(
        model_id="gpt-5-mini",
        provider="openai",
        tier="fast",
        input_per_1m_usd=0.40,
        output_per_1m_usd=1.60,
        cache_read_per_1m_usd=0.10,
        cache_write_per_1m_usd=0.40,
        context_limit=256000,
        supports_caching=True,
    ),
    "claude-haiku-4.5": ModelSpec(
        model_id="claude-haiku-4.5",
        provider="anthropic",
        tier="fast",
        input_per_1m_usd=0.80,
        output_per_1m_usd=4.00,
        cache_read_per_1m_usd=0.08,
        cache_write_per_1m_usd=1.00,
        context_limit=200000,
        supports_caching=True,
    ),
    "claude-sonnet-4.6": ModelSpec(
        model_id="claude-sonnet-4.6",
        provider="anthropic",
        tier="balanced",
        input_per_1m_usd=3.00,
        output_per_1m_usd=15.00,
        cache_read_per_1m_usd=0.30,
        cache_write_per_1m_usd=3.75,
        context_limit=200000,
        supports_caching=True,
    ),
    "gpt-5.2": ModelSpec(
        model_id="gpt-5.2",
        provider="openai",
        tier="balanced",
        input_per_1m_usd=2.50,
        output_per_1m_usd=10.00,
        cache_read_per_1m_usd=0.25,
        cache_write_per_1m_usd=2.50,
        context_limit=256000,
        supports_caching=True,
    ),
    "gemini-2.5-pro": ModelSpec(
        model_id="gemini-2.5-pro",
        provider="google",
        tier="balanced",
        input_per_1m_usd=2.00,
        output_per_1m_usd=12.00,
        cache_read_per_1m_usd=0.50,
        cache_write_per_1m_usd=2.50,
        context_limit=1000000,
        supports_caching=True,
    ),
    "claude-opus-4.6": ModelSpec(
        model_id="claude-opus-4.6",
        provider="anthropic",
        tier="frontier",
        input_per_1m_usd=15.00,
        output_per_1m_usd=75.00,
        cache_read_per_1m_usd=1.50,
        cache_write_per_1m_usd=18.75,
        context_limit=200000,
        supports_caching=True,
    ),
}

VOLATILE_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("iso_timestamp", re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"), "<STATIC_TIMESTAMP>"),
    ("uuid", re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<STATIC_UUID>"),
    ("request_id", re.compile(r"\b(req|trace|span|corr|session)_[A-Za-z0-9]{8,}\b", re.IGNORECASE), "<STATIC_REQ_ID>"),
    ("unix_epoch", re.compile(r"\b1[678]\d{8}(?:\d{3})?\b"), "<STATIC_EPOCH>"),
)


@dataclass(frozen=True)
class TurnCostBreakdown:
    """Exact USD cost breakdown for a single LLM inference turn."""

    model_id: str
    input_tokens: int
    output_tokens: int
    cache_read_tokens: int
    cache_write_tokens: int
    input_cost_usd: float
    output_cost_usd: float
    cache_read_cost_usd: float
    cache_write_cost_usd: float
    total_cost_usd: float
    uncached_baseline_usd: float
    cache_savings_usd: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_turn_cost(
    model_id: str,
    input_tokens: int,
    output_tokens: int,
    cache_read_tokens: int = 0,
    cache_write_tokens: int = 0,
    catalog: dict[str, ModelSpec] | None = None,
) -> TurnCostBreakdown:
    """Compute USD spend and prompt-cache savings for a single turn."""
    models = catalog or MODEL_CATALOG
    if model_id not in models:
        raise KeyError(f"Unknown model_id '{model_id}'")
    for name, val in (
        ("input_tokens", input_tokens),
        ("output_tokens", output_tokens),
        ("cache_read_tokens", cache_read_tokens),
        ("cache_write_tokens", cache_write_tokens),
    ):
        if val < 0:
            raise ValueError(f"{name} must be non-negative")

    spec = models[model_id]
    in_cost = (input_tokens / 1_000_000.0) * spec.input_per_1m_usd
    out_cost = (output_tokens / 1_000_000.0) * spec.output_per_1m_usd
    cr_cost = (cache_read_tokens / 1_000_000.0) * spec.cache_read_per_1m_usd
    cw_cost = (cache_write_tokens / 1_000_000.0) * spec.cache_write_per_1m_usd
    total = in_cost + out_cost + cr_cost + cw_cost

    baseline_input_tokens = input_tokens + cache_read_tokens + cache_write_tokens
    baseline = (baseline_input_tokens / 1_000_000.0) * spec.input_per_1m_usd + out_cost
    savings = max(0.0, baseline - total)

    return TurnCostBreakdown(
        model_id=model_id,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cache_read_tokens=cache_read_tokens,
        cache_write_tokens=cache_write_tokens,
        input_cost_usd=round(in_cost, 6),
        output_cost_usd=round(out_cost, 6),
        cache_read_cost_usd=round(cr_cost, 6),
        cache_write_cost_usd=round(cw_cost, 6),
        total_cost_usd=round(total, 6),
        uncached_baseline_usd=round(baseline, 6),
        cache_savings_usd=round(savings, 6),
    )


class PromptPrefixNormalizer:
    """Normalizes static prompt prefixes and tool definitions for maximum cache hits."""

    def __init__(self) -> None:
        self._last_prefix_hash: dict[str, str] = {}
        self._hits: int = 0
        self._misses: int = 0

    def normalize_prefix(
        self,
        system_prompt: str,
        tool_definitions: list[dict[str, Any]] | None = None,
        static_docs: list[str] | None = None,
    ) -> dict[str, Any]:
        """Return deterministic canonical prefix text, stripped volatile tags, and SHA-256 hash."""
        normalized_prompt = system_prompt.replace("\r\n", "\n").strip()
        stripped_types: list[str] = []
        for label, pattern, placeholder in VOLATILE_PATTERNS:
            if pattern.search(normalized_prompt):
                stripped_types.append(label)
                normalized_prompt = pattern.sub(placeholder, normalized_prompt)

        sorted_tools: list[dict[str, Any]] = []
        if tool_definitions:
            sorted_tools = sorted(tool_definitions, key=lambda t: str(t.get("name", "")))

        canonical_tools = json.dumps(sorted_tools, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        canonical_docs = "\n---\n".join(doc.replace("\r\n", "\n").strip() for doc in (static_docs or []))
        combined = f"{normalized_prompt}\n<TOOLS>{canonical_tools}</TOOLS>\n<DOCS>{canonical_docs}</DOCS>"
        prefix_hash = hashlib.sha256(combined.encode("utf-8")).hexdigest()

        return {
            "normalized_prompt": normalized_prompt,
            "canonical_tools_count": len(sorted_tools),
            "stripped_volatile_types": stripped_types,
            "prefix_hash": prefix_hash,
            "estimated_tokens": max(1, len(combined) // 4),
        }

    def predict_cache_event(self, session_id: str, prefix_hash: str) -> dict[str, Any]:
        """Track prefix stability across turns and compute running cache hit ratio."""
        prev = self._last_prefix_hash.get(session_id)
        if prev == prefix_hash:
            self._hits += 1
            event = "CACHE_HIT"
        else:
            self._misses += 1
            self._last_prefix_hash[session_id] = prefix_hash
            event = "CACHE_WRITE" if prev is None else "CACHE_BUST"

        total = self._hits + self._misses
        hit_rate = round(self._hits / total, 4) if total > 0 else 0.0
        return {
            "session_id": session_id,
            "event": event,
            "prefix_hash": prefix_hash,
            "hit_rate": hit_rate,
            "hits": self._hits,
            "misses": self._misses,
        }


@dataclass(frozen=True)
class RoutingRequest:
    """Task complexity and policy profile for Multi-LLM capability routing."""

    task_type: str  # triage | lint | summarize | code_edit | refactor | architecture | security_audit
    files_touched: int = 1
    estimated_input_tokens: int = 12000
    security_critical: bool = False
    require_local_residency: bool = False
    preferred_provider: str | None = None
    max_turn_usd: float | None = None


@dataclass(frozen=True)
class RoutingDecision:
    """Selected model, tier rationale, and fallback chain."""

    selected_model: str
    tier: str
    complexity_score: int
    reason: str
    fallback_chain: tuple[str, ...]


class MultiLLMCapabilityRouter:
    """Routes tasks across local, fast, balanced, and frontier LLM tiers."""

    TASK_BASE_SCORES: dict[str, int] = {
        "triage": 10,
        "lint": 15,
        "summarize": 20,
        "test_fix": 40,
        "code_edit": 50,
        "refactor": 65,
        "security_audit": 80,
        "architecture": 85,
    }

    TIER_DEFAULTS: dict[str, tuple[str, ...]] = {
        "local": ("local-qwen3-coder-32b",),
        "fast": ("claude-haiku-4.5", "gemini-2.5-flash", "gpt-5-mini"),
        "balanced": ("claude-sonnet-4.6", "gpt-5.2", "gemini-2.5-pro"),
        "frontier": ("claude-opus-4.6", "claude-sonnet-4.6", "gpt-5.2"),
    }

    def __init__(self, catalog: dict[str, ModelSpec] | None = None) -> None:
        self.catalog = catalog or MODEL_CATALOG

    def score_complexity(self, req: RoutingRequest) -> int:
        score = self.TASK_BASE_SCORES.get(req.task_type, 50)
        if req.files_touched >= 15:
            score += 20
        elif req.files_touched >= 5:
            score += 10
        if req.estimated_input_tokens >= 120000:
            score += 15
        if req.security_critical:
            score += 20
        return min(100, max(0, score))

    def route(self, req: RoutingRequest, force_max_tier: str | None = None) -> RoutingDecision:
        if req.require_local_residency:
            return RoutingDecision(
                selected_model="local-qwen3-coder-32b",
                tier="local",
                complexity_score=self.score_complexity(req),
                reason="strict_local_data_residency",
                fallback_chain=("local-qwen3-coder-32b",),
            )

        score = self.score_complexity(req)
        if score < 30:
            tier = "fast"
        elif score < 75:
            tier = "balanced"
        else:
            tier = "frontier"

        # Context window overflow promotion to 1M-context model if needed
        if req.estimated_input_tokens > 200000:
            selected = "gemini-2.5-pro" if score >= 40 else "gemini-2.5-flash"
            return RoutingDecision(
                selected_model=selected,
                tier="balanced" if score >= 40 else "fast",
                complexity_score=score,
                reason="long_context_routing_over_200k",
                fallback_chain=("gemini-2.5-pro", "gemini-2.5-flash"),
            )

        tier_rank = {"local": 0, "fast": 1, "balanced": 2, "frontier": 3}
        if force_max_tier and tier_rank.get(tier, 2) > tier_rank.get(force_max_tier, 2):
            tier = force_max_tier

        candidates = list(self.TIER_DEFAULTS[tier])
        if req.preferred_provider:
            preferred = [m for m in candidates if self.catalog[m].provider == req.preferred_provider]
            others = [m for m in candidates if self.catalog[m].provider != req.preferred_provider]
            candidates = preferred + others

        if req.max_turn_usd is not None:
            affordable: list[str] = []
            for model_id in candidates:
                est = compute_turn_cost(
                    model_id,
                    input_tokens=req.estimated_input_tokens,
                    output_tokens=min(4000, max(500, req.estimated_input_tokens // 10)),
                    catalog=self.catalog,
                )
                if est.total_cost_usd <= req.max_turn_usd:
                    affordable.append(model_id)
            if affordable:
                candidates = affordable
            else:
                # Downgrade to cheapest fast model
                return RoutingDecision(
                    selected_model="gemini-2.5-flash",
                    tier="fast",
                    complexity_score=score,
                    reason="cost_cap_downgrade",
                    fallback_chain=("gemini-2.5-flash", "gpt-5-mini", "local-qwen3-coder-32b"),
                )

        return RoutingDecision(
            selected_model=candidates[0],
            tier=tier,
            complexity_score=score,
            reason=f"complexity_score_{score}",
            fallback_chain=tuple(candidates),
        )


class RetryStormDetector:
    """Detects identical consecutive failure loops and burst error storms."""

    def __init__(self, max_consecutive_identical: int = 3, burst_window: int = 6, burst_threshold: int = 5) -> None:
        self.max_consecutive_identical = max_consecutive_identical
        self.burst_window = burst_window
        self.burst_threshold = burst_threshold
        self._history: list[tuple[str, bool]] = []

    def _fingerprint(self, tool_name: str, error_msg: str, args_digest: str = "") -> str:
        norm_err = re.sub(r"\b\d+\b", "<N>", error_msg.strip().lower())
        raw = f"{tool_name}|{norm_err}|{args_digest}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def record_outcome(self, tool_name: str, succeeded: bool, error_msg: str = "", args_digest: str = "") -> dict[str, Any]:
        fp = "OK" if succeeded else self._fingerprint(tool_name, error_msg, args_digest)
        self._history.append((fp, succeeded))

        consecutive = 0
        if not succeeded:
            for item_fp, item_ok in reversed(self._history):
                if not item_ok and item_fp == fp:
                    consecutive += 1
                else:
                    break

        recent = self._history[-self.burst_window:]
        recent_errors = sum(1 for _, ok in recent if not ok)
        storm_tripped = (consecutive >= self.max_consecutive_identical) or (
            len(recent) >= self.burst_window and recent_errors >= self.burst_threshold
        )

        reason = "ok"
        if consecutive >= self.max_consecutive_identical:
            reason = f"identical_error_loop_x{consecutive}"
        elif storm_tripped:
            reason = f"error_burst_{recent_errors}_of_{len(recent)}"

        return {
            "storm_tripped": storm_tripped,
            "consecutive_identical": consecutive,
            "recent_errors": recent_errors,
            "fingerprint": fp,
            "reason": reason,
        }


class ContextCompactionPlanner:
    """Computes context utilization signals and executes deterministic log pruning."""

    def __init__(self, warn_ratio: float = 0.70, hard_ratio: float = 0.85) -> None:
        self.warn_ratio = warn_ratio
        self.hard_ratio = hard_ratio

    def evaluate_window(self, used_tokens: int, model_id: str, catalog: dict[str, ModelSpec] | None = None) -> dict[str, Any]:
        models = catalog or MODEL_CATALOG
        limit = models[model_id].context_limit
        ratio = used_tokens / float(limit) if limit > 0 else 1.0
        if ratio >= self.hard_ratio:
            action = "COMPACT_REQUIRED"
        elif ratio >= self.warn_ratio:
            action = "COMPACT_RECOMMENDED"
        else:
            action = "KEEP"
        return {
            "model_id": model_id,
            "used_tokens": used_tokens,
            "context_limit": limit,
            "utilization_ratio": round(ratio, 4),
            "action": action,
        }

    def compact_messages(self, messages: list[dict[str, str]], keep_recent: int = 4, max_tool_chars: int = 400) -> list[dict[str, str]]:
        """Preserve system prompt and recent turns while pruning stale verbose tool outputs."""
        if len(messages) <= keep_recent + 1:
            return list(messages)

        compacted: list[dict[str, str]] = []
        cutoff = len(messages) - keep_recent
        for idx, msg in enumerate(messages):
            role = msg.get("role", "user")
            content = msg.get("content", "")
            if role == "system" or idx >= cutoff:
                compacted.append(dict(msg))
            elif role == "tool" and len(content) > max_tool_chars:
                summary = content[: max_tool_chars // 2] + " ... [COMPACTED_STALE_TOOL_OUTPUT] ... " + content[-(max_tool_chars // 4):]
                compacted.append({"role": role, "content": summary})
            else:
                compacted.append(dict(msg))
        return compacted


@dataclass
class SpendLimitPolicy:
    """USD ceiling and graceful degradation settings for a session or tenant."""

    session_cap_usd: float = 5.00
    tenant_daily_cap_usd: float = 100.00
    per_turn_cap_usd: float = 1.50
    soft_warn_ratio: float = 0.75


class FinOpsCircuitBreaker:
    """Enforces session, per-turn, and tenant USD ceilings with automatic tier downgrade."""

    def __init__(self, policy: SpendLimitPolicy | None = None) -> None:
        self.policy = policy or SpendLimitPolicy()
        self._session_spend: dict[str, float] = {}
        self._tenant_spend: dict[str, float] = {}
        self._tripped_sessions: set[str] = set()

    def record_and_evaluate(
        self,
        tenant_id: str,
        session_id: str,
        turn_cost_usd: float,
    ) -> dict[str, Any]:
        if turn_cost_usd < 0:
            raise ValueError("turn_cost_usd must be non-negative")

        new_session = round(self._session_spend.get(session_id, 0.0) + turn_cost_usd, 6)
        new_tenant = round(self._tenant_spend.get(tenant_id, 0.0) + turn_cost_usd, 6)
        self._session_spend[session_id] = new_session
        self._tenant_spend[tenant_id] = new_tenant

        status = "OK"
        recommended_max_tier: str | None = None
        reasons: list[str] = []

        if turn_cost_usd > self.policy.per_turn_cap_usd:
            status = "TRIPPED"
            reasons.append(f"per_turn_cap_exceeded ({turn_cost_usd:.4f} > {self.policy.per_turn_cap_usd:.4f})")

        if new_session >= self.policy.session_cap_usd:
            status = "TRIPPED"
            self._tripped_sessions.add(session_id)
            reasons.append(f"session_cap_exceeded ({new_session:.4f} >= {self.policy.session_cap_usd:.4f})")
        elif new_session >= self.policy.session_cap_usd * self.policy.soft_warn_ratio:
            if status != "TRIPPED":
                status = "DEGRADE_TO_FAST"
                recommended_max_tier = "fast"
            reasons.append("session_soft_threshold_reached")

        if new_tenant >= self.policy.tenant_daily_cap_usd:
            status = "TRIPPED"
            self._tripped_sessions.add(session_id)
            reasons.append(f"tenant_daily_cap_exceeded ({new_tenant:.4f} >= {self.policy.tenant_daily_cap_usd:.4f})")
        elif new_tenant >= self.policy.tenant_daily_cap_usd * self.policy.soft_warn_ratio and status == "OK":
            status = "DEGRADE_TO_BALANCED"
            recommended_max_tier = "balanced"
            reasons.append("tenant_soft_threshold_reached")

        return {
            "tenant_id": tenant_id,
            "session_id": session_id,
            "status": status,
            "halted": status == "TRIPPED",
            "recommended_max_tier": recommended_max_tier,
            "session_spend_usd": new_session,
            "tenant_spend_usd": new_tenant,
            "session_remaining_usd": round(max(0.0, self.policy.session_cap_usd - new_session), 6),
            "tenant_remaining_usd": round(max(0.0, self.policy.tenant_daily_cap_usd - new_tenant), 6),
            "reasons": reasons,
        }

    def is_session_halted(self, session_id: str) -> bool:
        return session_id in self._tripped_sessions


@dataclass(frozen=True)
class AttributionRecord:
    """Immutable FinOps cost-attribution entry for chargeback and ROI reporting."""

    timestamp_utc: str
    tenant_id: str
    team: str
    repo: str
    workflow: str
    session_id: str
    model_id: str
    total_cost_usd: float
    cache_savings_usd: float
    uncached_baseline_usd: float
    input_tokens: int
    output_tokens: int
    cache_read_tokens: int


class FinOpsAttributionLedger:
    """Aggregates AI agent spend by tenant, team, repo, and workflow for FinOps showback."""

    def __init__(self) -> None:
        self._records: list[AttributionRecord] = []

    @property
    def records(self) -> list[AttributionRecord]:
        return list(self._records)

    def record_turn(
        self,
        tenant_id: str,
        team: str,
        repo: str,
        workflow: str,
        session_id: str,
        breakdown: TurnCostBreakdown,
        timestamp_utc: str | None = None,
    ) -> AttributionRecord:
        rec = AttributionRecord(
            timestamp_utc=timestamp_utc or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            tenant_id=tenant_id,
            team=team,
            repo=repo,
            workflow=workflow,
            session_id=session_id,
            model_id=breakdown.model_id,
            total_cost_usd=breakdown.total_cost_usd,
            cache_savings_usd=breakdown.cache_savings_usd,
            uncached_baseline_usd=breakdown.uncached_baseline_usd,
            input_tokens=breakdown.input_tokens,
            output_tokens=breakdown.output_tokens,
            cache_read_tokens=breakdown.cache_read_tokens,
        )
        self._records.append(rec)
        return rec

    def rollup_by(self, dimension: str = "team") -> dict[str, dict[str, Any]]:
        if dimension not in ("tenant_id", "team", "repo", "workflow", "model_id"):
            raise ValueError(f"Unsupported rollup dimension '{dimension}'")
        grouped: dict[str, dict[str, Any]] = {}
        for rec in self._records:
            key = getattr(rec, dimension)
            bucket = grouped.setdefault(
                key,
                {
                    "turns": 0,
                    "total_cost_usd": 0.0,
                    "cache_savings_usd": 0.0,
                    "uncached_baseline_usd": 0.0,
                    "cache_read_tokens": 0,
                },
            )
            bucket["turns"] += 1
            bucket["total_cost_usd"] = round(bucket["total_cost_usd"] + rec.total_cost_usd, 6)
            bucket["cache_savings_usd"] = round(bucket["cache_savings_usd"] + rec.cache_savings_usd, 6)
            bucket["uncached_baseline_usd"] = round(bucket["uncached_baseline_usd"] + rec.uncached_baseline_usd, 6)
            bucket["cache_read_tokens"] += rec.cache_read_tokens
        return grouped

    def generate_roi_report(self, completed_tasks: int, engineer_hours_saved: float, hourly_rate_usd: float = 125.0) -> dict[str, Any]:
        total_spend = round(sum(r.total_cost_usd for r in self._records), 6)
        total_savings = round(sum(r.cache_savings_usd for r in self._records), 6)
        baseline = round(sum(r.uncached_baseline_usd for r in self._records), 6)
        cache_discount_pct = round((total_savings / baseline) * 100.0, 2) if baseline > 0 else 0.0
        value_created = round(engineer_hours_saved * hourly_rate_usd, 2)
        net_roi_usd = round(value_created - total_spend, 2)
        cost_per_task = round(total_spend / completed_tasks, 4) if completed_tasks > 0 else 0.0
        roi_multiple = round(value_created / total_spend, 2) if total_spend > 0 else 0.0

        return {
            "turns_recorded": len(self._records),
            "completed_tasks": completed_tasks,
            "total_spend_usd": total_spend,
            "uncached_baseline_usd": baseline,
            "cache_savings_usd": total_savings,
            "cache_discount_pct": cache_discount_pct,
            "cost_per_task_usd": cost_per_task,
            "engineering_value_usd": value_created,
            "net_roi_usd": net_roi_usd,
            "roi_multiple": roi_multiple,
            "by_team": self.rollup_by("team"),
            "by_model": self.rollup_by("model_id"),
        }


def main(argv: list[str] | None = None) -> int:
    """CLI utility for estimating turn costs and simulating Multi-LLM routing."""
    parser = argparse.ArgumentParser(description="Book244 Volume III: Multi-LLM FinOps Governor")
    parser.add_argument("--task-type", default="code_edit")
    parser.add_argument("--files", type=int, default=3)
    parser.add_argument("--input-tokens", type=int, default=24000)
    parser.add_argument("--cache-read-tokens", type=int, default=20000)
    parser.add_argument("--output-tokens", type=int, default=1200)
    parser.add_argument("--local-only", action="store_true")
    args = parser.parse_args(argv)

    router = MultiLLMCapabilityRouter()
    decision = router.route(RoutingRequest(
        task_type=args.task_type,
        files_touched=args.files,
        estimated_input_tokens=args.input_tokens + args.cache_read_tokens,
        require_local_residency=args.local_only,
    ))
    cost = compute_turn_cost(
        decision.selected_model,
        input_tokens=args.input_tokens,
        output_tokens=args.output_tokens,
        cache_read_tokens=args.cache_read_tokens,
    )
    print(json.dumps({"routing": asdict(decision), "cost": cost.to_dict()}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
