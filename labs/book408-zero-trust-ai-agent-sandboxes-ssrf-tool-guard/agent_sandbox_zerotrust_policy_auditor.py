#!/usr/bin/env python3
"""Zero-Trust AI Agent Sandbox static policy auditor + SARIF 2.1.0 exporter."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("AGSB001", "error", "ImdsMetadataBlocked", "Sandbox egress must block cloud metadata endpoints (169.254.169.254, fd00:ec2::254)."),
    ("AGSB002", "error", "Rfc1918LoopbackBlocked", "Agent HTTP fetchers must deny RFC1918, loopback, link-local, and ULA targets."),
    ("AGSB003", "error", "DnsRebindingPinning", "Outbound resolvers must validate resolved IP addresses and pin connections to prevent DNS rebinding."),
    ("AGSB004", "error", "DefaultDenyEgressAllowlist", "Agent sandboxes must enforce default-deny egress with explicit HTTPS domain allowlists."),
    ("AGSB005", "error", "ToolCallSchemaValidation", "Every tool invocation must pass strict JSON Schema type and boundary validation."),
    ("AGSB006", "error", "HighRiskToolHumanApproval", "Destructive/state-mutating tools must require out-of-band human or policy-engine approval."),
    ("AGSB007", "error", "EphemeralMicroVmIsolation", "Untrusted code/tool execution must run inside ephemeral Firecracker/gVisor microVMs."),
    ("AGSB008", "error", "ZeroAmbientCloudCredentials", "Sandboxes must never mount ambient IAM profiles, ~/.aws, ~/.ssh, or host kubeconfigs."),
    ("AGSB009", "error", "BrokeredShortLivedTokens", "Downstream API access must use brokered scoped tokens with TTL <= 300 seconds."),
    ("AGSB010", "error", "OutputSecretRedactionGuard", "Tool outputs and LLM context windows must pass DLP/secret redaction before returning."),
    ("AGSB011", "error", "FilesystemReadOnlyRoot", "Container rootfs must be read-only with bounded ephemeral /tmp and no hostPath mounts."),
    ("AGSB012", "error", "ToolBudgetAndLoopBreaker", "Agent runs must enforce max_tool_calls <= 25 and loop-detection circuit breakers."),
    ("AGSB013", "warning", "PromptInjectionTaintTagging", "External fetched web/file content must be tagged untrusted before tool routing."),
    ("AGSB014", "warning", "RedirectHopLimit", "HTTP fetch tools must disable automatic cross-origin redirects or cap <= 2 validated hops."),
    ("AGSB015", "warning", "NonRootSeccompProfile", "Sandbox processes must run non-root with strict seccomp-bpf syscall filtering."),
    ("AGSB016", "warning", "SignedToolManifestAudit", "MCP/tool server manifests must pin immutable SHA-256 digests against rug-pull mutation."),
    ("AGSB017", "warning", "MandatorySandboxTags", "Every sandbox deployment must carry agent_id, owner, cost_center, and env tags."),
    ("AGSB018", "warning", "WeeklySsrfRedTeamSweep", "Automated SSRF, credential exfil, and prompt-to-tool red-team tests must run <= 7 days."),
]


def build_hardened_sandbox_policy() -> dict[str, Any]:
    """Return a compliant 2027 Zero-Trust AI Agent Sandbox policy manifest."""
    return {
        "agent_service": "enterprise-research-executor",
        "block_imds_metadata": True,
        "block_private_cidr_loopback": True,
        "dns_rebinding_ip_pinning": True,
        "egress_mode": "default_deny_allowlist",
        "strict_tool_schema_validation": True,
        "high_risk_tool_approval_required": True,
        "isolation_runtime": "firecracker_microvm",
        "ambient_host_credentials_mounted": False,
        "brokered_token_ttl_seconds": 180,
        "output_secret_redaction_enabled": True,
        "readonly_rootfs": True,
        "hostpath_mounts_count": 0,
        "max_tool_calls_per_run": 16,
        "prompt_taint_tagging_enabled": True,
        "max_http_redirects": 0,
        "non_root_seccomp_enforced": True,
        "tool_manifest_sha256_pinned": True,
        "tags": {
            "agent_id": "research-agent-v4",
            "owner": "ai-security-platform",
            "cost_center": "cc-4080",
            "env": "prod",
        },
        "redteam_sweep_interval_days": 7,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "AGSB001": lambda p: bool(p.get("block_imds_metadata")),
        "AGSB002": lambda p: bool(p.get("block_private_cidr_loopback")),
        "AGSB003": lambda p: bool(p.get("dns_rebinding_ip_pinning")),
        "AGSB004": lambda p: p.get("egress_mode") == "default_deny_allowlist",
        "AGSB005": lambda p: bool(p.get("strict_tool_schema_validation")),
        "AGSB006": lambda p: bool(p.get("high_risk_tool_approval_required")),
        "AGSB007": lambda p: p.get("isolation_runtime") in ("firecracker_microvm", "gvisor"),
        "AGSB008": lambda p: not bool(p.get("ambient_host_credentials_mounted")),
        "AGSB009": lambda p: 1 <= int(p.get("brokered_token_ttl_seconds", 9999)) <= 300,
        "AGSB010": lambda p: bool(p.get("output_secret_redaction_enabled")),
        "AGSB011": lambda p: bool(p.get("readonly_rootfs")) and int(p.get("hostpath_mounts_count", 99)) == 0,
        "AGSB012": lambda p: 1 <= int(p.get("max_tool_calls_per_run", 999)) <= 25,
        "AGSB013": lambda p: bool(p.get("prompt_taint_tagging_enabled")),
        "AGSB014": lambda p: 0 <= int(p.get("max_http_redirects", 99)) <= 2,
        "AGSB015": lambda p: bool(p.get("non_root_seccomp_enforced")),
        "AGSB016": lambda p: bool(p.get("tool_manifest_sha256_pinned")),
        "AGSB017": lambda p: all(bool(p.get("tags", {}).get(k)) for k in ("agent_id", "owner", "cost_center", "env")),
        "AGSB018": lambda p: 1 <= int(p.get("redteam_sweep_interval_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_sandbox_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit sandbox manifest against all 18 AGSB rules and return compliance score."""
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


def export_sandbox_sarif(policy: dict[str, Any], uri: str = "agent-sandbox-policy.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON object."""
    audit = audit_sandbox_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-agent-sandbox-zerotrust-auditor",
                        "version": "2.47.0",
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
    "AGSB001": lambda p: p.__setitem__("block_imds_metadata", False),
    "AGSB002": lambda p: p.__setitem__("block_private_cidr_loopback", False),
    "AGSB003": lambda p: p.__setitem__("dns_rebinding_ip_pinning", False),
    "AGSB004": lambda p: p.__setitem__("egress_mode", "allow_all_internet"),
    "AGSB005": lambda p: p.__setitem__("strict_tool_schema_validation", False),
    "AGSB006": lambda p: p.__setitem__("high_risk_tool_approval_required", False),
    "AGSB007": lambda p: p.__setitem__("isolation_runtime", "shared_docker_host"),
    "AGSB008": lambda p: p.__setitem__("ambient_host_credentials_mounted", True),
    "AGSB009": lambda p: p.__setitem__("brokered_token_ttl_seconds", 86400),
    "AGSB010": lambda p: p.__setitem__("output_secret_redaction_enabled", False),
    "AGSB011": lambda p: p.__setitem__("hostpath_mounts_count", 2),
    "AGSB012": lambda p: p.__setitem__("max_tool_calls_per_run", 200),
    "AGSB013": lambda p: p.__setitem__("prompt_taint_tagging_enabled", False),
    "AGSB014": lambda p: p.__setitem__("max_http_redirects", 10),
    "AGSB015": lambda p: p.__setitem__("non_root_seccomp_enforced", False),
    "AGSB016": lambda p: p.__setitem__("tool_manifest_sha256_pinned", False),
    "AGSB017": lambda p: p["tags"].pop("cost_center", None),
    "AGSB018": lambda p: p.__setitem__("redteam_sweep_interval_days", 45),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened sandbox policy and inject a single deterministic violation."""
    p = deepcopy(build_hardened_sandbox_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
