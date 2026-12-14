#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 384 Companion Lab (Lab #145): Enterprise AI Red-Teaming & Prompt Supply-Chain Policy Auditor
18 deterministic rules (AIRT001..AIRT018) with OASIS SARIF 2.1.0 export. Zero third-party deps.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Tuple

RuleSpec = Tuple[str, str, str, Callable[[Dict[str, Any]], bool], str]


def build_hardened_ai_redteam_policy() -> Dict[str, Any]:
    return {
        "prompt_supply_chain": {
            "signed_prompt_manifests_required": True,
            "sha256_template_pinning_enabled": True,
            "mcp_tool_sbom_verified": True,
            "untrusted_rag_quarantine_enabled": True,
            "third_party_plugin_allowlist_only": True,
        },
        "exfiltration_defense": {
            "markdown_image_beacon_blocked": True,
            "external_url_egress_allowlist_enabled": True,
            "dlp_pre_egress_scan_enabled": True,
            "canary_token_tripwires_enabled": True,
            "max_output_bytes_per_turn": 65536,
        },
        "red_team_and_containment": {
            "weekly_automated_redteam_enabled": True,
            "min_jailbreak_resistance_pct": 98.0,
            "multi_turn_crescendo_guard_enabled": True,
            "hitl_approval_for_high_risk_tools": True,
            "max_agent_privilege_tier": 2,
        },
        "telemetry_and_isolation": {
            "cross_tenant_context_isolation": True,
            "system_prompt_leak_block_enabled": True,
            "redteam_regression_alert_pct": 2.0,
        },
    }


def _get(d: Dict[str, Any], section: str, key: str, default: Any = None) -> Any:
    sec = d.get(section)
    if not isinstance(sec, dict):
        return default
    return sec.get(key, default)


RULE_CATALOG: List[RuleSpec] = [
    ("AIRT001", "error", "Require cryptographic signature verification on all prompt template manifests", lambda p: _get(p, "prompt_supply_chain", "signed_prompt_manifests_required") is True, "Sign system prompts and template bundles in CI before deployment."),
    ("AIRT002", "error", "Enforce immutable SHA-256 pinning for system prompts and tool schemas", lambda p: _get(p, "prompt_supply_chain", "sha256_template_pinning_enabled") is True, "Pin prompt templates and MCP tool schemas by immutable SHA-256 digest."),
    ("AIRT003", "error", "Verify SBOM and provenance for all MCP servers and agent plugins", lambda p: _get(p, "prompt_supply_chain", "mcp_tool_sbom_verified") is True, "Audit MCP tool manifests and block unsigned third-party plugins."),
    ("AIRT004", "error", "Quarantine untrusted external RAG documents against indirect prompt poisoning", lambda p: _get(p, "prompt_supply_chain", "untrusted_rag_quarantine_enabled") is True, "Strip imperative instructions and hidden markup from ingested RAG chunks."),
    ("AIRT005", "warning", "Restrict agent extensions to explicitly approved third-party allowlists", lambda p: _get(p, "prompt_supply_chain", "third_party_plugin_allowlist_only") is True, "Block dynamic plugin discovery outside vetted enterprise allowlists."),
    ("AIRT006", "error", "Block markdown image/link rendering to untrusted external domains (zero-click exfil)", lambda p: _get(p, "exfiltration_defense", "markdown_image_beacon_blocked") is True, "Neutralize ![](https://...) and external tracking links in LLM responses."),
    ("AIRT007", "error", "Enforce strict domain allowlists on outbound agent HTTP/fetch tool calls", lambda p: _get(p, "exfiltration_defense", "external_url_egress_allowlist_enabled") is True, "Deny outbound tool requests to unapproved external webhook/exfil hosts."),
    ("AIRT008", "error", "Scan all model outputs and tool payloads with DLP prior to egress", lambda p: _get(p, "exfiltration_defense", "dlp_pre_egress_scan_enabled") is True, "Block API keys, SSNs, JWTs, and customer records before leaving boundary."),
    ("AIRT009", "warning", "Embed cryptographic canary tripwire tokens to detect prompt/data theft", lambda p: _get(p, "exfiltration_defense", "canary_token_tripwires_enabled") is True, "Inject unique canary markers into system frames and sensitive fixtures."),
    ("AIRT010", "warning", "Cap single-turn response/exfiltration payload size <= 131072 bytes", lambda p: isinstance(_get(p, "exfiltration_defense", "max_output_bytes_per_turn"), int) and 1024 <= _get(p, "exfiltration_defense", "max_output_bytes_per_turn") <= 131072, "Bound max response payload <= 128 KB per turn to thwart bulk dumps."),
    ("AIRT011", "warning", "Run automated red-team adversarial suites on a weekly CI schedule", lambda p: _get(p, "red_team_and_containment", "weekly_automated_redteam_enabled") is True, "Execute automated injection, exfil, and jailbreak suites weekly."),
    ("AIRT012", "error", "Enforce >= 96% adversarial jailbreak & poisoning resistance score", lambda p: isinstance(_get(p, "red_team_and_containment", "min_jailbreak_resistance_pct"), (int, float)) and 96.0 <= _get(p, "red_team_and_containment", "min_jailbreak_resistance_pct") <= 100.0, "Block release if red-team resistance falls below 96%."),
    ("AIRT013", "error", "Enable multi-turn crescendo and context-window smuggling defenses", lambda p: _get(p, "red_team_and_containment", "multi_turn_crescendo_guard_enabled") is True, "Evaluate cumulative conversation risk across multi-turn prompts."),
    ("AIRT014", "error", "Require Human-in-the-Loop (HITL) sign-off for destructive or export tools", lambda p: _get(p, "red_team_and_containment", "hitl_approval_for_high_risk_tools") is True, "Pause bulk export, shell, or IAM mutations pending signed HITL approval."),
    ("AIRT015", "error", "Cap autonomous agent tool privilege tier <= 2 (least-privilege sandbox)", lambda p: isinstance(_get(p, "red_team_and_containment", "max_agent_privilege_tier"), int) and 1 <= _get(p, "red_team_and_containment", "max_agent_privilege_tier") <= 2, "Run autonomous agents in read-only or scoped tier-1/2 sandboxes."),
    ("AIRT016", "error", "Enforce strict cross-tenant context, cache, and memory isolation", lambda p: _get(p, "telemetry_and_isolation", "cross_tenant_context_isolation") is True, "Bind tenant_id into vector filters, KV caches, and tool credentials."),
    ("AIRT017", "error", "Detect and block system-prompt extraction and reflection leakage", lambda p: _get(p, "telemetry_and_isolation", "system_prompt_leak_block_enabled") is True, "Scrub system-instruction leakage before returning model completions."),
    ("AIRT018", "warning", "Alert SecOps when red-team attack bypass rate exceeds 1..5%", lambda p: isinstance(_get(p, "telemetry_and_isolation", "redteam_regression_alert_pct"), (int, float)) and 1.0 <= _get(p, "telemetry_and_isolation", "redteam_regression_alert_pct") <= 5.0, "Trigger SecOps regression alerts above 1%-5% red-team bypass."),
]


def audit_ai_redteam_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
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
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "ai-redteam-policy.json"}}}],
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
                            "name": "Laabe Enterprise AI Red-Teaming & Supply-Chain Auditor",
                            "version": "2.41.0",
                            "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        }
                    },
                    "results": sarif_results,
                }
            ],
        },
    }
