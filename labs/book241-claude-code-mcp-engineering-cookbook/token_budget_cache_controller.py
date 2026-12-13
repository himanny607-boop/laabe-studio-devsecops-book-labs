#!/usr/bin/env python3
"""
Autonomous Agent Token Budget, Prompt Caching & Loop Circuit-Breaker Controller (Book 241 — Patterns 29-40).
Zero-dependency Python 3.11+ FinOps guardrail engine for Claude Code & MCP multi-turn sessions.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

# USD per 1,000,000 tokens (illustrative tier pricing matrix)
MODEL_PRICING_PER_M: dict[str, dict[str, float]] = {
    "haiku": {"input": 0.80, "cache_write": 1.00, "cache_read": 0.08, "output": 4.00},
    "sonnet": {"input": 3.00, "cache_write": 3.75, "cache_read": 0.30, "output": 15.00},
    "opus": {"input": 15.00, "cache_write": 18.75, "cache_read": 1.50, "output": 75.00},
}


@dataclass
class TurnUsage:
    turn_id: int
    model_tier: str
    input_tokens: int
    cache_write_tokens: int
    cache_read_tokens: int
    output_tokens: int
    tool_signature: str
    tool_succeeded: bool
    cost_usd: float = 0.0


@dataclass
class BudgetStatus:
    allowed: bool
    action: str  # "continue" | "warn" | "compact" | "downshift" | "halt"
    reason: str
    cumulative_usd: float
    cache_hit_ratio: float
    context_utilization: float


def compute_turn_cost(
    model_tier: str,
    input_tokens: int,
    cache_write_tokens: int = 0,
    cache_read_tokens: int = 0,
    output_tokens: int = 0,
) -> float:
    if model_tier not in MODEL_PRICING_PER_M:
        raise ValueError(f"Unsupported model tier: {model_tier}")
    if min(input_tokens, cache_write_tokens, cache_read_tokens, output_tokens) < 0:
        raise ValueError("Token counts must be non-negative")
    p = MODEL_PRICING_PER_M[model_tier]
    usd = (
        input_tokens * p["input"]
        + cache_write_tokens * p["cache_write"]
        + cache_read_tokens * p["cache_read"]
        + output_tokens * p["output"]
    ) / 1_000_000.0
    return round(usd, 6)


def normalize_prompt_prefix(system_prompt: str, tools: list[dict[str, Any]]) -> tuple[str, str]:
    """
    Canonicalize static prefix and tool definitions in deterministic order
    to maximize prompt cache hit rates (Pattern 30).
    """
    sorted_tools = sorted(tools, key=lambda t: str(t.get("name", "")))
    payload = {
        "system": system_prompt.strip(),
        "tools": sorted_tools,
    }
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    prefix_hash = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    return serialized, prefix_hash


def route_model_tier(task_type: str, estimated_files: int = 1, security_critical: bool = False) -> str:
    """Deterministic model tier router (Pattern 33)."""
    t = task_type.strip().lower()
    if security_critical or t in ("architecture", "threat_model", "incident_root_cause"):
        return "opus"
    if t in ("search", "lint", "classify", "summarize", "log_triage") and estimated_files <= 3:
        return "haiku"
    return "sonnet"


class TokenBudgetController:
    """Enforces session USD ceilings, context compaction triggers, and retry-loop circuit breakers."""

    def __init__(
        self,
        session_budget_usd: float = 2.50,
        warn_ratio: float = 0.75,
        max_context_tokens: int = 200_000,
        compaction_threshold: float = 0.70,
        max_identical_failures: int = 3,
        max_turns: int = 40,
    ):
        if session_budget_usd <= 0:
            raise ValueError("session_budget_usd must be positive")
        self.session_budget_usd = session_budget_usd
        self.warn_ratio = warn_ratio
        self.max_context_tokens = max_context_tokens
        self.compaction_threshold = compaction_threshold
        self.max_identical_failures = max_identical_failures
        self.max_turns = max_turns
        self.history: list[TurnUsage] = []
        self.halted: bool = False
        self.halt_reason: str = ""

    @property
    def total_cost_usd(self) -> float:
        return round(sum(t.cost_usd for t in self.history), 6)

    @property
    def cache_hit_ratio(self) -> float:
        total_in = sum(t.input_tokens + t.cache_write_tokens + t.cache_read_tokens for t in self.history)
        if total_in == 0:
            return 0.0
        cached = sum(t.cache_read_tokens for t in self.history)
        return round(cached / total_in, 4)

    def _consecutive_same_failures(self, tool_sig: str) -> int:
        count = 0
        for turn in reversed(self.history):
            if not turn.tool_succeeded and turn.tool_signature == tool_sig:
                count += 1
            else:
                break
        return count

    def record_turn(
        self,
        model_tier: str,
        input_tokens: int,
        cache_write_tokens: int,
        cache_read_tokens: int,
        output_tokens: int,
        tool_signature: str = "noop",
        tool_succeeded: bool = True,
    ) -> BudgetStatus:
        if self.halted:
            return BudgetStatus(False, "halt", self.halt_reason, self.total_cost_usd, self.cache_hit_ratio, 1.0)

        turn_cost = compute_turn_cost(model_tier, input_tokens, cache_write_tokens, cache_read_tokens, output_tokens)
        turn = TurnUsage(
            turn_id=len(self.history) + 1,
            model_tier=model_tier,
            input_tokens=input_tokens,
            cache_write_tokens=cache_write_tokens,
            cache_read_tokens=cache_read_tokens,
            output_tokens=output_tokens,
            tool_signature=tool_signature,
            tool_succeeded=tool_succeeded,
            cost_usd=turn_cost,
        )
        self.history.append(turn)

        cum = self.total_cost_usd
        ctx_tokens = input_tokens + cache_write_tokens + cache_read_tokens + output_tokens
        ctx_util = round(ctx_tokens / self.max_context_tokens, 4)

        if len(self.history) >= self.max_turns:
            self.halted = True
            self.halt_reason = f"Turn cap reached ({self.max_turns})"
            return BudgetStatus(False, "halt", self.halt_reason, cum, self.cache_hit_ratio, ctx_util)

        if cum >= self.session_budget_usd:
            self.halted = True
            self.halt_reason = f"Session budget exceeded: ${cum:.4f} >= ${self.session_budget_usd:.4f}"
            return BudgetStatus(False, "halt", self.halt_reason, cum, self.cache_hit_ratio, ctx_util)

        if not tool_succeeded and self._consecutive_same_failures(tool_signature) >= self.max_identical_failures:
            self.halted = True
            self.halt_reason = f"Loop circuit breaker tripped: '{tool_signature}' failed {self.max_identical_failures}x consecutively"
            return BudgetStatus(False, "halt", self.halt_reason, cum, self.cache_hit_ratio, ctx_util)

        if ctx_util >= self.compaction_threshold:
            return BudgetStatus(True, "compact", f"Context utilization {ctx_util:.1%} >= {self.compaction_threshold:.0%}; trigger /compact", cum, self.cache_hit_ratio, ctx_util)

        if cum >= self.session_budget_usd * self.warn_ratio:
            return BudgetStatus(True, "downshift", f"Budget warning ({cum / self.session_budget_usd:.1%}); downshift non-critical turns to haiku", cum, self.cache_hit_ratio, ctx_util)

        return BudgetStatus(True, "continue", "Within budget and context guardrails", cum, self.cache_hit_ratio, ctx_util)

    def export_ledger(self, session_id: str, team_tag: str = "platform") -> dict[str, Any]:
        entries = [
            {
                "turn": t.turn_id,
                "tier": t.model_tier,
                "input": t.input_tokens,
                "cache_write": t.cache_write_tokens,
                "cache_read": t.cache_read_tokens,
                "output": t.output_tokens,
                "tool": t.tool_signature,
                "ok": t.tool_succeeded,
                "cost_usd": t.cost_usd,
            }
            for t in self.history
        ]
        payload = {
            "session_id": session_id,
            "team": team_tag,
            "turns": len(entries),
            "total_cost_usd": self.total_cost_usd,
            "cache_hit_ratio": self.cache_hit_ratio,
            "halted": self.halted,
            "halt_reason": self.halt_reason,
            "entries": entries,
        }
        payload["ledger_sha256"] = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
        return payload
