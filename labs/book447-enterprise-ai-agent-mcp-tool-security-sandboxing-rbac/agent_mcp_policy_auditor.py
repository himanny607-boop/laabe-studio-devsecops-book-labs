#!/usr/bin/env python3
"""Enterprise AI Agent & MCP Tool Security 18-rule static auditor + OASIS SARIF 2.1.0 exporter."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("AGMC001", "error", "MicroVmToolSandboxEnforced", "All MCP tool servers must run inside isolated microVM or gVisor/seccomp sandboxes."),
    ("AGMC002", "error", "LeastPrivilegeRbacToolScopes", "Agent identities must hold scoped RBAC permissions with zero wildcard `*` admin grants."),
    ("AGMC003", "error", "ToolManifestSha256Pinned", "Every MCP tool schema and description must be pinned to an immutable SHA-256 lockfile."),
    ("AGMC004", "error", "PromptInjectionFirewallBlocking", "Indirect prompt-injection and hidden tool-poisoning scanners must run fail-closed."),
    ("AGMC005", "error", "EgressSsrfAndImdsBlocked", "Tool sandboxes must block RFC1918 private CIDRs and cloud IMDS (169.254.169.254) egress."),
    ("AGMC006", "error", "HitlDestructiveApprovalEnabled", "Destructive MCP tool calls (delete, transfer, IAM write) must require explicit HITL approval."),
    ("AGMC007", "error", "OidcShortLivedAgentTokens", "Agent-to-MCP authentication must use OIDC/mTLS tokens with TTL <= 15 minutes."),
    ("AGMC008", "error", "ZeroPlaintextSecretsInAgentContext", "System prompts, tool outputs, and agent traces must redact credentials and PII."),
    ("AGMC009", "error", "CrossServerToolShadowingBlocked", "Strict namespace isolation must prevent one MCP server from shadowing another's tools."),
    ("AGMC010", "error", "RecursionAndDelegationDepthCapped", "Multi-agent delegation depth and tool-call loops must be capped at <= 5 hops."),
    ("AGMC011", "error", "HmacAgentAuditLedgerEnabled", "All MCP tool invocations, HITL grants, and policy mutations must anchor in HMAC-SHA256."),
    ("AGMC012", "error", "StrictJsonSchemaArgumentValidation", "Every MCP tool input must pass strict JSON Schema validation rejecting unknown fields."),
    ("AGMC013", "warning", "SandboxIsolationCoverageTarget", "At least 98% of production agent tool calls must execute inside verified sandboxes."),
    ("AGMC014", "warning", "PromptInjectionBlockRateTarget", "Red-team indirect injection & poisoning detection rate must remain >= 99.0%."),
    ("AGMC015", "warning", "AgentBudgetVarianceCapped", "Unallocated micro-cent token and tool-call cost variance must stay <= 1.0%."),
    ("AGMC016", "warning", "EphemeralSandboxLifetimeCapped", "Per-session tool sandboxes must recycle deterministically within <= 30 minutes."),
    ("AGMC017", "warning", "MandatoryAgmcAttributionTags", "Every MCP server and agent worker must carry service, owner, cost_center, and env tags."),
    ("AGMC018", "warning", "WeeklyAgentRedTeamSweep", "Automated MCP manifest rug-pull & prompt-injection red-team sweeps must run <= every 7 days."),
]


def build_hardened_agmc_policy() -> dict[str, Any]:
    """Return a compliant 2027 Enterprise AI Agent & MCP Tool Security policy manifest."""
    return {
        "org_name": "laabe-agent-mcp-sec-prod",
        "microvm_sandbox_enforced": True,
        "wildcard_rbac_grants_count": 0,
        "tool_manifest_sha256_pinned": True,
        "prompt_injection_firewall_blocking": True,
        "egress_ssrf_imds_blocked": True,
        "hitl_destructive_approval_enabled": True,
        "agent_token_ttl_minutes": 10,
        "context_secret_redaction_enabled": True,
        "cross_server_shadowing_blocked": True,
        "max_delegation_depth": 3,
        "hmac_agmc_ledger_enabled": True,
        "strict_json_schema_enabled": True,
        "sandbox_isolation_pct": 100.0,
        "prompt_injection_block_rate_pct": 99.6,
        "unallocated_budget_variance_pct": 0.4,
        "sandbox_max_lifetime_minutes": 15,
        "tags": {
            "service": "enterprise-mcp-gateway",
            "owner": "ai-secops-platform",
            "cost_center": "cc-7100-agmc",
            "env": "production",
        },
        "redteam_sweep_days": 3,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "AGMC001": lambda p: bool(p.get("microvm_sandbox_enforced")),
        "AGMC002": lambda p: int(p.get("wildcard_rbac_grants_count", 99)) == 0,
        "AGMC003": lambda p: bool(p.get("tool_manifest_sha256_pinned")),
        "AGMC004": lambda p: bool(p.get("prompt_injection_firewall_blocking")),
        "AGMC005": lambda p: bool(p.get("egress_ssrf_imds_blocked")),
        "AGMC006": lambda p: bool(p.get("hitl_destructive_approval_enabled")),
        "AGMC007": lambda p: 1 <= int(p.get("agent_token_ttl_minutes", 999)) <= 15,
        "AGMC008": lambda p: bool(p.get("context_secret_redaction_enabled")),
        "AGMC009": lambda p: bool(p.get("cross_server_shadowing_blocked")),
        "AGMC010": lambda p: 1 <= int(p.get("max_delegation_depth", 99)) <= 5,
        "AGMC011": lambda p: bool(p.get("hmac_agmc_ledger_enabled")),
        "AGMC012": lambda p: bool(p.get("strict_json_schema_enabled")),
        "AGMC013": lambda p: float(p.get("sandbox_isolation_pct", 0.0)) >= 98.0,
        "AGMC014": lambda p: float(p.get("prompt_injection_block_rate_pct", 0.0)) >= 99.0,
        "AGMC015": lambda p: 0.0 <= float(p.get("unallocated_budget_variance_pct", 100.0)) <= 1.0,
        "AGMC016": lambda p: 1 <= int(p.get("sandbox_max_lifetime_minutes", 999)) <= 30,
        "AGMC017": lambda p: all(
            bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "cost_center", "env")
        ),
        "AGMC018": lambda p: 1 <= int(p.get("redteam_sweep_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_agmc_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit Enterprise AI Agent & MCP Tool Security manifest against 18 AGMC rules."""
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


def export_agmc_sarif(policy: dict[str, Any], uri: str = "agmc-policy.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON payload."""
    audit = audit_agmc_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-enterprise-agent-mcp-security-auditor",
                        "version": "2.57.0",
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
    "AGMC001": lambda p: p.__setitem__("microvm_sandbox_enforced", False),
    "AGMC002": lambda p: p.__setitem__("wildcard_rbac_grants_count", 4),
    "AGMC003": lambda p: p.__setitem__("tool_manifest_sha256_pinned", False),
    "AGMC004": lambda p: p.__setitem__("prompt_injection_firewall_blocking", False),
    "AGMC005": lambda p: p.__setitem__("egress_ssrf_imds_blocked", False),
    "AGMC006": lambda p: p.__setitem__("hitl_destructive_approval_enabled", False),
    "AGMC007": lambda p: p.__setitem__("agent_token_ttl_minutes", 120),
    "AGMC008": lambda p: p.__setitem__("context_secret_redaction_enabled", False),
    "AGMC009": lambda p: p.__setitem__("cross_server_shadowing_blocked", False),
    "AGMC010": lambda p: p.__setitem__("max_delegation_depth", 18),
    "AGMC011": lambda p: p.__setitem__("hmac_agmc_ledger_enabled", False),
    "AGMC012": lambda p: p.__setitem__("strict_json_schema_enabled", False),
    "AGMC013": lambda p: p.__setitem__("sandbox_isolation_pct", 71.0),
    "AGMC014": lambda p: p.__setitem__("prompt_injection_block_rate_pct", 84.0),
    "AGMC015": lambda p: p.__setitem__("unallocated_budget_variance_pct", 9.5),
    "AGMC016": lambda p: p.__setitem__("sandbox_max_lifetime_minutes", 480),
    "AGMC017": lambda p: p["tags"].pop("cost_center", None),
    "AGMC018": lambda p: p.__setitem__("redteam_sweep_days", 30),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened AGMC policy and inject a single violation."""
    p = deepcopy(build_hardened_agmc_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
