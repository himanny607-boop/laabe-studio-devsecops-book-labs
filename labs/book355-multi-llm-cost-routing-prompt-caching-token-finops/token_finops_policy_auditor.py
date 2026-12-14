#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 355 Companion Lab (Lab #130) — Multi-LLM Token FinOps Policy Auditor
18 deterministic FinOps-as-Code rules (MLFR001-MLFR018) with OASIS SARIF 2.1.0 export.
Zero third-party dependencies. MIT License.
"""
from __future__ import annotations

import copy
from typing import Any, Dict, List

RULE_CATALOG: Dict[str, Dict[str, str]] = {
    "MLFR001": {"title": "Complexity-based multi-LLM tier routing enabled", "severity": "error", "domain": "routing"},
    "MLFR002": {"title": "Prompt system-prefix byte stability >= 85% for KV caching", "severity": "error", "domain": "caching"},
    "MLFR003": {"title": "Prompt KV cache hit ratio >= 70% on eligible workloads", "severity": "error", "domain": "caching"},
    "MLFR004": {"title": "RAG retrieval context budget capped <= 24,000 tokens", "severity": "error", "domain": "context"},
    "MLFR005": {"title": "Explicit max_output_tokens enforced on every completion call", "severity": "error", "domain": "output"},
    "MLFR006": {"title": "Non-interactive batch workloads routed to 50%-off Batch API", "severity": "warning", "domain": "batch"},
    "MLFR007": {"title": "Semantic embedding cache enabled for high-repeat FAQ traffic", "severity": "warning", "domain": "caching"},
    "MLFR008": {"title": "Multi-provider fallback circuit breaker & jittered backoff active", "severity": "error", "domain": "resilience"},
    "MLFR009": {"title": "Agentic tool/reflection loop capped <= 6 iterations", "severity": "error", "domain": "agents"},
    "MLFR010": {"title": "LLM telemetry scrubber strips API keys, JWTs, PAN & PII", "severity": "error", "domain": "security"},
    "MLFR011": {"title": "Per-tenant daily token spend hard quota enforced", "severity": "error", "domain": "quotas"},
    "MLFR012": {"title": "Shadow-model quality delta <= 2.0% before tier downgrade", "severity": "warning", "domain": "eval"},
    "MLFR013": {"title": "Simple classification/extraction offloaded to fast SLM tier (>=40%)", "severity": "warning", "domain": "routing"},
    "MLFR014": {"title": "Cost-per-resolved-task attribution coverage >= 95%", "severity": "warning", "domain": "attribution"},
    "MLFR015": {"title": "Real-time spend anomaly alerting SLA <= 15 minutes", "severity": "error", "domain": "alerting"},
    "MLFR016": {"title": "Prompt template compression removes redundant JSON schema bloat", "severity": "warning", "domain": "context"},
    "MLFR017": {"title": "Streaming early-abort enabled on client disconnect", "severity": "warning", "domain": "output"},
    "MLFR018": {"title": "CI/CD prompt-bloat PR gate blocks unreviewed token growth > 15%", "severity": "error", "domain": "governance"},
}


def build_hardened_token_finops_policy() -> Dict[str, Any]:
    """Return a clean baseline policy passing all 18 MLFR rules with score 100."""
    return {
        "routing": {
            "complexity_router_enabled": True,
            "frontier_share_pct": 18.0,
            "slm_offload_share_pct": 52.0,
            "multi_provider_circuit_breaker": True,
            "max_retry_attempts": 3,
            "shadow_eval_quality_delta_pct": 0.9,
        },
        "caching": {
            "system_prefix_stability_ratio": 0.94,
            "kv_cache_hit_ratio": 0.82,
            "semantic_cache_enabled": True,
            "semantic_similarity_threshold": 0.93,
            "batch_api_offload_ratio": 0.78,
        },
        "context_and_output": {
            "max_rag_context_tokens": 12000,
            "explicit_max_output_tokens": True,
            "max_output_tokens_cap": 1800,
            "max_agent_loop_steps": 5,
            "schema_compression_enabled": True,
            "streaming_early_abort_enabled": True,
        },
        "governance": {
            "telemetry_pii_scrubber_enabled": True,
            "per_tenant_hard_quota_usd": 250.0,
            "cost_attribution_coverage_pct": 98.5,
            "anomaly_alert_sla_minutes": 5,
            "ci_prompt_bloat_gate_enabled": True,
            "pr_token_growth_pct": 4.2,
        },
    }


def _evaluate_rules(policy: Dict[str, Any]) -> List[Dict[str, str]]:
    r = policy.get("routing", {})
    c = policy.get("caching", {})
    co = policy.get("context_and_output", {})
    g = policy.get("governance", {})
    findings: List[Dict[str, str]] = []

    def fail(rid: str, msg: str) -> None:
        meta = RULE_CATALOG[rid]
        findings.append({"rule_id": rid, "severity": meta["severity"], "domain": meta["domain"], "title": meta["title"], "message": msg})

    if not r.get("complexity_router_enabled", False) or float(r.get("frontier_share_pct", 100.0)) > 35.0:
        fail("MLFR001", "Complexity-based tier routing disabled or frontier model share exceeds 35%.")
    if float(c.get("system_prefix_stability_ratio", 0.0)) < 0.85:
        fail("MLFR002", "Dynamic timestamps/UUIDs break KV prefix stability below 85%.")
    if float(c.get("kv_cache_hit_ratio", 0.0)) < 0.70:
        fail("MLFR003", "Prompt KV cache hit ratio fell below 70% SLA.")
    if int(co.get("max_rag_context_tokens", 999999)) > 24000:
        fail("MLFR004", "RAG retrieval context budget exceeds 24,000 token ceiling.")
    if not co.get("explicit_max_output_tokens", False) or int(co.get("max_output_tokens_cap", 99999)) > 4096:
        fail("MLFR005", "Missing explicit max_output_tokens or cap exceeds 4,096 tokens.")
    if float(c.get("batch_api_offload_ratio", 0.0)) < 0.60:
        fail("MLFR006", "Eligible asynchronous jobs below 60% Batch API 50%-discount offload.")
    if not c.get("semantic_cache_enabled", False) or float(c.get("semantic_similarity_threshold", 0.0)) < 0.88:
        fail("MLFR007", "Semantic cache disabled or cosine threshold unsafe (<0.88).")
    if not r.get("multi_provider_circuit_breaker", False) or int(r.get("max_retry_attempts", 99)) > 4:
        fail("MLFR008", "Provider failover circuit breaker missing or retry cap > 4.")
    if int(co.get("max_agent_loop_steps", 99)) > 6:
        fail("MLFR009", "Autonomous agent loop steps exceed hard ceiling of 6 iterations.")
    if not g.get("telemetry_pii_scrubber_enabled", False):
        fail("MLFR010", "LLM prompt/response telemetry scrubber for keys and PII is disabled.")
    if float(g.get("per_tenant_hard_quota_usd", 0.0)) <= 0.0:
        fail("MLFR011", "Per-tenant daily USD token spend hard quota is missing.")
    if float(r.get("shadow_eval_quality_delta_pct", 100.0)) > 2.0:
        fail("MLFR012", "Shadow-model quality regression exceeds 2.0% threshold.")
    if float(r.get("slm_offload_share_pct", 0.0)) < 40.0:
        fail("MLFR013", "Fast SLM offload share below 40% target for simple tasks.")
    if float(g.get("cost_attribution_coverage_pct", 0.0)) < 95.0:
        fail("MLFR014", "Tenant/feature cost attribution coverage below 95%.")
    if int(g.get("anomaly_alert_sla_minutes", 999)) > 15:
        fail("MLFR015", "Spend anomaly detection SLA exceeds 15-minute ceiling.")
    if not co.get("schema_compression_enabled", False):
        fail("MLFR016", "Prompt JSON/tool-schema minification is disabled.")
    if not co.get("streaming_early_abort_enabled", False):
        fail("MLFR017", "SSE streaming abort on client disconnect is disabled.")
    if not g.get("ci_prompt_bloat_gate_enabled", False) or float(g.get("pr_token_growth_pct", 100.0)) > 15.0:
        fail("MLFR018", "CI/CD prompt-bloat PR gate disabled or token growth > 15%.")

    return findings


def _to_sarif(findings: List[Dict[str, str]]) -> Dict[str, Any]:
    rules = [
        {"id": rid, "name": meta["title"], "shortDescription": {"text": meta["title"]}, "defaultConfiguration": {"level": "error" if meta["severity"] == "error" else "warning"}}
        for rid, meta in sorted(RULE_CATALOG.items())
    ]
    results = [
        {"ruleId": f["rule_id"], "level": "error" if f["severity"] == "error" else "warning", "message": {"text": f["message"]}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "finops/multi_llm_policy.json"}, "region": {"startLine": 1}}}]}
        for f in findings
    ]
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{"tool": {"driver": {"name": "laabe-multi-llm-token-finops-auditor", "version": "2.34.0", "rules": rules}}, "results": results}]}


def audit_token_finops_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    """Run all 18 deterministic MLFR rules and return scored audit + SARIF 2.1.0 payload."""
    snapshot = copy.deepcopy(policy)
    findings = _evaluate_rules(snapshot)
    error_count = sum(1 for f in findings if f["severity"] == "error")
    warning_count = sum(1 for f in findings if f["severity"] == "warning")
    passed_rules = len(RULE_CATALOG) - len(findings)
    return {
        "passed": len(findings) == 0,
        "finops_score": round((passed_rules / len(RULE_CATALOG)) * 100),
        "total_rules": len(RULE_CATALOG),
        "passed_rules": passed_rules,
        "finding_count": len(findings),
        "error_count": error_count,
        "warning_count": warning_count,
        "findings": findings,
        "sarif": _to_sarif(findings),
    }


if __name__ == "__main__":
    import json
    print(json.dumps(audit_token_finops_policy(build_hardened_token_finops_policy()), indent=2))
