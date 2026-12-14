#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 372 Companion Lab (Lab #139): Trajectory Replay Verifier, Judge Calibration & Cost SLA Engine
Zero third-party dependencies (Python 3.11+ pure stdlib).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Sequence, Tuple


class TrajectoryPolicyViolationError(ValueError):
    """Raised when an agent trajectory violates tool allowlist, step budget, or loop rules."""


@dataclass(frozen=True)
class ToolStep:
    tool_name: str
    args_fingerprint: str
    tokens_in: int
    tokens_out: int
    latency_ms: float
    status: str = "OK"


class TrajectoryPolicyVerifier:
    """Verifies tool-call trajectories against allowlist, max steps, and repeat-loop caps."""

    def __init__(self, allowed_tools: Iterable[str], max_steps: int = 12, max_identical_repeats: int = 2) -> None:
        self.allowed_tools = frozenset(allowed_tools)
        self.max_steps = max_steps
        self.max_identical_repeats = max_identical_repeats

    def verify(self, steps: Sequence[ToolStep], required_tools: Iterable[str] = ()) -> Dict[str, Any]:
        if len(steps) > self.max_steps:
            raise TrajectoryPolicyViolationError(f"Step budget exceeded: {len(steps)} > {self.max_steps}")

        seen_tools = set()
        prev_sig: Tuple[str, str] | None = None
        repeat_count = 0
        total_tokens = 0
        total_latency_ms = 0.0

        for step in steps:
            if step.tool_name not in self.allowed_tools:
                raise TrajectoryPolicyViolationError(f"Forbidden tool invoked: {step.tool_name}")
            sig = (step.tool_name, step.args_fingerprint)
            if sig == prev_sig:
                repeat_count += 1
                if repeat_count > self.max_identical_repeats:
                    raise TrajectoryPolicyViolationError(f"Infinite retry loop detected on {step.tool_name}")
            else:
                prev_sig = sig
                repeat_count = 1
            seen_tools.add(step.tool_name)
            total_tokens += step.tokens_in + step.tokens_out
            total_latency_ms += step.latency_ms

        missing_req = sorted(set(required_tools) - seen_tools)
        if missing_req:
            raise TrajectoryPolicyViolationError(f"Missing required trajectory tools: {missing_req}")

        return {
            "valid": True,
            "steps_count": len(steps),
            "total_tokens": total_tokens,
            "total_latency_ms": round(total_latency_ms, 2),
        }


class GoldenRegressionEvaluator:
    """Computes golden-set accuracy, regression delta, and Cohen's kappa judge calibration."""

    @staticmethod
    def cohens_kappa(human_labels: Sequence[bool], judge_labels: Sequence[bool]) -> float:
        if len(human_labels) != len(judge_labels) or not human_labels:
            raise ValueError("Label lists must be non-empty and equal length")
        n = len(human_labels)
        tp = sum(1 for h, j in zip(human_labels, judge_labels) if h and j)
        tn = sum(1 for h, j in zip(human_labels, judge_labels) if (not h) and (not j))
        fp = sum(1 for h, j in zip(human_labels, judge_labels) if (not h) and j)
        fn = sum(1 for h, j in zip(human_labels, judge_labels) if h and (not j))
        po = (tp + tn) / n
        p_yes = ((tp + fn) / n) * ((tp + fp) / n)
        p_no = ((tn + fp) / n) * ((tn + fn) / n)
        pe = p_yes + p_no
        if pe >= 1.0:
            return 1.0
        return round((po - pe) / (1.0 - pe), 4)

    def compare_runs(
        self,
        baseline_pass_pct: float,
        candidate_pass_pct: float,
        max_regression_delta_pct: float = 1.5,
        min_pass_pct: float = 95.0,
    ) -> Dict[str, Any]:
        delta = round(baseline_pass_pct - candidate_pass_pct, 3)
        approved = candidate_pass_pct >= min_pass_pct and delta <= max_regression_delta_pct
        return {
            "approved": approved,
            "baseline_pass_pct": baseline_pass_pct,
            "candidate_pass_pct": candidate_pass_pct,
            "regression_delta_pct": delta,
        }


class AgentCostSLACalculator:
    """Calculates per-task USD cost, prompt-cache savings, and SLA compliance."""

    def evaluate_task_sla(
        self,
        tokens_in: int,
        tokens_out: int,
        cache_hit_pct: float,
        p95_latency_ms: float,
        input_price_per_1m: float = 2.50,
        output_price_per_1m: float = 10.00,
        budget_cap_usd: float = 0.08,
        latency_sla_ms: float = 4500.0,
    ) -> Dict[str, Any]:
        cached_in = tokens_in * (cache_hit_pct / 100.0)
        uncached_in = tokens_in - cached_in
        cost_in = (uncached_in / 1_000_000.0) * input_price_per_1m + (cached_in / 1_000_000.0) * (input_price_per_1m * 0.25)
        cost_out = (tokens_out / 1_000_000.0) * output_price_per_1m
        total_cost_usd = round(cost_in + cost_out, 6)
        uncached_baseline = round((tokens_in / 1_000_000.0) * input_price_per_1m + cost_out, 6)
        sla_ok = total_cost_usd <= budget_cap_usd and p95_latency_ms <= latency_sla_ms
        return {
            "total_cost_usd": total_cost_usd,
            "uncached_baseline_usd": uncached_baseline,
            "cache_savings_usd": round(max(0.0, uncached_baseline - total_cost_usd), 6),
            "p95_latency_ms": p95_latency_ms,
            "sla_compliant": sla_ok,
        }
