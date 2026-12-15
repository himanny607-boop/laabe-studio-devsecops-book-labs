#!/usr/bin/env python3
"""LLM Inference Margin Engineering 18-rule static auditor + OASIS SARIF 2.1.0 exporter."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("LIME001", "error", "PromptCachingPrefixPinningActive", "Static system prompts and tool schemas must be prefix-pinned for KV/prompt caching."),
    ("LIME002", "error", "PromptCacheHitRateFloorMet", "Cacheable prompt prefix hit rate must remain >= 70.0% across production requests."),
    ("LIME003", "error", "AsyncBatchApiOffloadingEnabled", "Non-interactive eval, backfill, and digest workloads must route to 50%-off Batch APIs."),
    ("LIME004", "error", "TieredModelCascadeRouterActive", "Confidence-gated model routing must deflect simple tasks away from frontier models."),
    ("LIME005", "error", "OutputTokenMaxBudgetCapped", "Every LLM endpoint must enforce explicit max_tokens caps to block runaway verbosity COGS."),
    ("LIME006", "error", "GrossMarginFloorEnforced", "Blended SaaS AI feature gross margin must remain >= 72.0% after token COGS."),
    ("LIME007", "error", "ZeroPlaintextApiKeysOrPiiInLogs", "Prompt cache telemetry and router logs must redact provider API keys and PII."),
    ("LIME008", "error", "CacheInvalidationBustingBlocked", "Timestamps or random UUIDs must never precede static system instructions in prompt prefixes."),
    ("LIME009", "error", "QualityEvalParityGuardActive", "Routed small/mid-tier models must sustain >= 98.0% eval parity against frontier baselines."),
    ("LIME010", "error", "MicroCentTenantMarginReconciled", "Per-tenant inference COGS and revenue must reconcile in integer micro-cents (0 imbalance)."),
    ("LIME011", "error", "HmacLimeAuditLedgerEnabled", "Model routing table changes, price overrides, and cache policies must anchor in HMAC-SHA256."),
    ("LIME012", "error", "CircuitBreakerTokenRateLimitActive", "Per-tenant token-per-minute circuit breakers must shed abusive retry loops."),
    ("LIME013", "warning", "BatchOffloadRatioTarget", "At least 35% of eligible async inference volume should execute via Batch API queues."),
    ("LIME014", "warning", "FrontierTierTrafficShareCapped", "Expensive frontier-tier token spend must stay <= 25% of total routed requests."),
    ("LIME015", "warning", "TtftInteractiveSlaProtected", "Interactive streaming TTFT p99 must stay <= 600ms under tiered fallback routing."),
    ("LIME016", "warning", "UnattributedInferenceVarianceCapped", "Unattributed GPU/API token spend variance must remain <= 1.0%."),
    ("LIME017", "warning", "MandatoryLimeAttributionTags", "Every model router and batch pool must carry service, owner, cost_center, and env tags."),
    ("LIME018", "warning", "WeeklyEvalAndMarginSweep", "Automated quality-parity + gross-margin regression sweeps must run <= every 7 days."),
]


def build_hardened_lime_policy() -> dict[str, Any]:
    """Return a compliant 2027 LLM Inference Margin Engineering policy manifest."""
    return {
        "org_name": "laabe-llm-margin-prod",
        "prompt_caching_prefix_pinned": True,
        "prompt_cache_hit_rate_pct": 82.0,
        "async_batch_api_enabled": True,
        "tiered_model_router_active": True,
        "max_tokens_cap_enforced": True,
        "blended_gross_margin_pct": 78.5,
        "log_secret_pii_redaction_enabled": True,
        "prefix_timestamp_busting_blocked": True,
        "routed_eval_parity_pct": 98.8,
        "micro_cent_ledger_reconciled": True,
        "hmac_lime_ledger_enabled": True,
        "tenant_token_circuit_breaker_active": True,
        "batch_offload_share_pct": 44.0,
        "frontier_traffic_share_pct": 18.0,
        "interactive_ttft_p99_ms": 420.0,
        "unattributed_token_variance_pct": 0.3,
        "tags": {
            "service": "llm-margin-router",
            "owner": "ai-finops-platform",
            "cost_center": "cc-7300-lime",
            "env": "production",
        },
        "eval_margin_sweep_days": 3,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "LIME001": lambda p: bool(p.get("prompt_caching_prefix_pinned")),
        "LIME002": lambda p: float(p.get("prompt_cache_hit_rate_pct", 0.0)) >= 70.0,
        "LIME003": lambda p: bool(p.get("async_batch_api_enabled")),
        "LIME004": lambda p: bool(p.get("tiered_model_router_active")),
        "LIME005": lambda p: bool(p.get("max_tokens_cap_enforced")),
        "LIME006": lambda p: float(p.get("blended_gross_margin_pct", 0.0)) >= 72.0,
        "LIME007": lambda p: bool(p.get("log_secret_pii_redaction_enabled")),
        "LIME008": lambda p: bool(p.get("prefix_timestamp_busting_blocked")),
        "LIME009": lambda p: float(p.get("routed_eval_parity_pct", 0.0)) >= 98.0,
        "LIME010": lambda p: bool(p.get("micro_cent_ledger_reconciled")),
        "LIME011": lambda p: bool(p.get("hmac_lime_ledger_enabled")),
        "LIME012": lambda p: bool(p.get("tenant_token_circuit_breaker_active")),
        "LIME013": lambda p: float(p.get("batch_offload_share_pct", 0.0)) >= 35.0,
        "LIME014": lambda p: float(p.get("frontier_traffic_share_pct", 99.0)) <= 25.0,
        "LIME015": lambda p: 10.0 <= float(p.get("interactive_ttft_p99_ms", 9999.0)) <= 600.0,
        "LIME016": lambda p: 0.0 <= float(p.get("unattributed_token_variance_pct", 99.0)) <= 1.0,
        "LIME017": lambda p: all(
            bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "cost_center", "env")
        ),
        "LIME018": lambda p: 1 <= int(p.get("eval_margin_sweep_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_lime_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit LLM Inference Margin Engineering manifest against 18 LIME rules."""
    findings = _check_rules(policy)
    errors = [f for f in findings if f[1] == "error"]
    warnings = [f for f in findings if f[1] == "warning"]
    score = max(0, 100 - len(errors) * 8 - len(warnings) * 3)
    return {
        "passed": len(errors) == 0,
        "score": score,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "failed_rule_ids": [f[0] for f in findings],
        "error_rule_ids": [f[0] for f in errors],
        "findings": [
            {"rule_id": r, "severity": s, "name": n, "message": m}
            for r, s, n, m in findings
        ],
    }


def export_lime_sarif(policy: dict[str, Any], uri: str = "lime-policy.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON payload."""
    audit = audit_lime_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-llm-inference-margin-auditor",
                        "version": "2.58.0",
                        "rules": [
                            {"id": r, "name": n, "shortDescription": {"text": m}}
                            for r, _, n, m in RULE_CATALOG
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f["rule_id"],
                        "level": "error" if f["severity"] == "error" else "warning",
                        "message": {"text": f["message"]},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                    }
                    for f in audit["findings"]
                ],
            }
        ],
    }


RULE_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "LIME001": lambda p: p.__setitem__("prompt_caching_prefix_pinned", False),
    "LIME002": lambda p: p.__setitem__("prompt_cache_hit_rate_pct", 34.0),
    "LIME003": lambda p: p.__setitem__("async_batch_api_enabled", False),
    "LIME004": lambda p: p.__setitem__("tiered_model_router_active", False),
    "LIME005": lambda p: p.__setitem__("max_tokens_cap_enforced", False),
    "LIME006": lambda p: p.__setitem__("blended_gross_margin_pct", 48.0),
    "LIME007": lambda p: p.__setitem__("log_secret_pii_redaction_enabled", False),
    "LIME008": lambda p: p.__setitem__("prefix_timestamp_busting_blocked", False),
    "LIME009": lambda p: p.__setitem__("routed_eval_parity_pct", 89.0),
    "LIME010": lambda p: p.__setitem__("micro_cent_ledger_reconciled", False),
    "LIME011": lambda p: p.__setitem__("hmac_lime_ledger_enabled", False),
    "LIME012": lambda p: p.__setitem__("tenant_token_circuit_breaker_active", False),
    "LIME013": lambda p: p.__setitem__("batch_offload_share_pct", 11.0),
    "LIME014": lambda p: p.__setitem__("frontier_traffic_share_pct", 76.0),
    "LIME015": lambda p: p.__setitem__("interactive_ttft_p99_ms", 1950.0),
    "LIME016": lambda p: p.__setitem__("unattributed_token_variance_pct", 9.2),
    "LIME017": lambda p: p["tags"].pop("cost_center", None),
    "LIME018": lambda p: p.__setitem__("eval_margin_sweep_days", 28),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened LIME policy and inject a single violation."""
    p = deepcopy(build_hardened_lime_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
