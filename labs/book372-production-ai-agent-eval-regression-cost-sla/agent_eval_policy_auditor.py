#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 372 Companion Lab (Lab #139): Production AI Agent Evaluation, Regression & Cost SLA Policy Auditor
18 deterministic rules (AGEV001..AGEV018) with OASIS SARIF 2.1.0 export. Zero third-party deps.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Tuple

RuleSpec = Tuple[str, str, str, Callable[[Dict[str, Any]], bool], str]


def build_hardened_agent_eval_policy() -> Dict[str, Any]:
    return {
        "trajectory_verification": {
            "deterministic_tool_schema_check": True,
            "max_agent_steps_per_task": 12,
            "tool_loop_circuit_breaker_enabled": True,
            "forbidden_tool_allowlist_enforced": True,
            "seed_locked_replay_harness": True,
        },
        "regression_and_judge": {
            "golden_dataset_ci_gate_enabled": True,
            "min_golden_pass_rate_pct": 95.0,
            "judge_human_kappa_min": 0.82,
            "pairwise_position_bias_swap_enabled": True,
            "max_regression_delta_pct": 1.0,
        },
        "cost_and_latency_sla": {
            "per_task_token_budget_cap": 32000,
            "prompt_cache_hit_target_pct": 65.0,
            "p95_end_to_end_latency_sla_ms": 4500,
            "tiered_model_routing_enabled": True,
        },
        "safety_and_containment": {
            "prompt_injection_canary_eval_enabled": True,
            "pii_secret_redaction_before_judge": True,
            "human_approval_for_destructive_tools": True,
            "eval_trace_retention_days": 30,
        },
    }


def _get(d: Dict[str, Any], section: str, key: str, default: Any = None) -> Any:
    sec = d.get(section)
    if not isinstance(sec, dict):
        return default
    return sec.get(key, default)


RULE_CATALOG: List[RuleSpec] = [
    ("AGEV001", "error", "Enforce deterministic JSON-schema validation on every tool call", lambda p: _get(p, "trajectory_verification", "deterministic_tool_schema_check") is True, "Validate tool arguments against strict schemas before execution."),
    ("AGEV002", "error", "Cap maximum agent reasoning/tool steps <= 15 per task", lambda p: isinstance(_get(p, "trajectory_verification", "max_agent_steps_per_task"), (int, float)) and 2 <= _get(p, "trajectory_verification", "max_agent_steps_per_task") <= 15, "Bound max_agent_steps_per_task between 2 and 15 to stop infinite loops."),
    ("AGEV003", "error", "Enable consecutive identical tool-call loop circuit breaker", lambda p: _get(p, "trajectory_verification", "tool_loop_circuit_breaker_enabled") is True, "Abort and escalate if identical tool+args repeat >= 3 times."),
    ("AGEV004", "error", "Enforce strict tool allowlist and forbidden-action policy", lambda p: _get(p, "trajectory_verification", "forbidden_tool_allowlist_enforced") is True, "Block undeclared shell/network/DB mutation tools in agent sandbox."),
    ("AGEV005", "warning", "Run deterministic seed-locked tool-mock replay in CI", lambda p: _get(p, "trajectory_verification", "seed_locked_replay_harness") is True, "Pin model seed/temperature=0 and mock external tools during PR checks."),
    ("AGEV006", "error", "Require golden-dataset regression gate on every prompt/model PR", lambda p: _get(p, "regression_and_judge", "golden_dataset_ci_gate_enabled") is True, "Block deployment when golden regression suite fails."),
    ("AGEV007", "error", "Enforce minimum golden-set pass rate >= 95%", lambda p: isinstance(_get(p, "regression_and_judge", "min_golden_pass_rate_pct"), (int, float)) and _get(p, "regression_and_judge", "min_golden_pass_rate_pct") >= 95.0, "Set min_golden_pass_rate_pct >= 95.0% before production promotion."),
    ("AGEV008", "error", "Calibrate LLM-as-Judge against human labels (Cohen's kappa >= 0.80)", lambda p: isinstance(_get(p, "regression_and_judge", "judge_human_kappa_min"), (int, float)) and _get(p, "regression_and_judge", "judge_human_kappa_min") >= 0.80, "Re-calibrate judge rubric whenever Cohen's kappa drops below 0.80."),
    ("AGEV009", "warning", "Swap A/B candidate order in pairwise LLM-judge evaluations", lambda p: _get(p, "regression_and_judge", "pairwise_position_bias_swap_enabled") is True, "Mitigate position bias by evaluating both (A,B) and (B,A) orderings."),
    ("AGEV010", "warning", "Bound allowed pass-rate regression delta <= 1.5% vs baseline", lambda p: isinstance(_get(p, "regression_and_judge", "max_regression_delta_pct"), (int, float)) and 0.0 <= _get(p, "regression_and_judge", "max_regression_delta_pct") <= 1.5, "Reject releases exhibiting > 1.5% accuracy drop on critical slices."),
    ("AGEV011", "error", "Enforce per-task hard token budget cap <= 50,000 tokens", lambda p: isinstance(_get(p, "cost_and_latency_sla", "per_task_token_budget_cap"), (int, float)) and 1000 <= _get(p, "cost_and_latency_sla", "per_task_token_budget_cap") <= 50000, "Prevent runaway context windows with hard per-task token ceilings."),
    ("AGEV012", "warning", "Maintain prefix prompt-cache hit rate >= 50%", lambda p: isinstance(_get(p, "cost_and_latency_sla", "prompt_cache_hit_target_pct"), (int, float)) and _get(p, "cost_and_latency_sla", "prompt_cache_hit_target_pct") >= 50.0, "Stabilize system/tool prompt prefixes to keep cache hit rate >= 50%."),
    ("AGEV013", "error", "Enforce p95 end-to-end agent latency SLA <= 6,000 ms", lambda p: isinstance(_get(p, "cost_and_latency_sla", "p95_end_to_end_latency_sla_ms"), (int, float)) and 500 <= _get(p, "cost_and_latency_sla", "p95_end_to_end_latency_sla_ms") <= 6000, "Enforce streaming, parallel tool execution, and fast-tier routing."),
    ("AGEV014", "warning", "Route simple intents to lightweight models via complexity router", lambda p: _get(p, "cost_and_latency_sla", "tiered_model_routing_enabled") is True, "Avoid frontier-model tax on classification and boilerplate tool calls."),
    ("AGEV015", "error", "Include indirect prompt-injection canaries in regression suite", lambda p: _get(p, "safety_and_containment", "prompt_injection_canary_eval_enabled") is True, "Verify tool outputs cannot hijack system instructions."),
    ("AGEV016", "error", "Redact PII and API keys from trajectories prior to external judge calls", lambda p: _get(p, "safety_and_containment", "pii_secret_redaction_before_judge") is True, "Scrub tokens, emails, and SSNs before sending traces to judge models."),
    ("AGEV017", "error", "Require explicit human-in-the-loop approval for destructive tool actions", lambda p: _get(p, "safety_and_containment", "human_approval_for_destructive_tools") is True, "Gate irreversible writes, refunds, and deletes behind explicit approval."),
    ("AGEV018", "warning", "Retain immutable evaluation trajectories >= 14 days for audit", lambda p: isinstance(_get(p, "safety_and_containment", "eval_trace_retention_days"), (int, float)) and _get(p, "safety_and_containment", "eval_trace_retention_days") >= 14, "Keep eval trajectories for >= 14 days to diagnose production drift."),
]


def audit_agent_eval_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(policy, dict):
        policy = {}
    findings: List[Dict[str, Any]] = []
    sarif_results: List[Dict[str, Any]] = []
    blocking_failed = False

    for rule_id, level, title, predicate, remediation in RULE_CATALOG:
        ok = False
        try:
            ok = bool(predicate(policy))
        except Exception:
            ok = False
        if not ok:
            if level == "error":
                blocking_failed = True
            findings.append({
                "rule_id": rule_id,
                "level": level,
                "title": title,
                "remediation": remediation,
            })
            sarif_results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{title} — {remediation}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "agent-eval-sla-policy.json"}}}],
            })

    total = len(RULE_CATALOG)
    failed = len(findings)
    score = round(((total - failed) / total) * 100)
    return {
        "passed": failed == 0,
        "blocking_failed": blocking_failed,
        "score": score,
        "total_rules": total,
        "failed_rules": failed,
        "findings": findings,
        "sarif": {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Laabe AI Agent Eval & Cost SLA Auditor",
                            "version": "2.38.0",
                            "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        }
                    },
                    "results": sarif_results,
                }
            ],
        },
    }
