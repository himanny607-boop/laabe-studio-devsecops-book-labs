#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 343 Companion Lab (Lab #124) -- Module 1:
Production AI Agent & MCP Security Architecture Policy Auditor (AMCP001-AMCP018)
with native OASIS SARIF 2.1.0 export. Zero third-party dependencies (Python 3.11+ stdlib).
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HIDDEN_BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]")
POISON_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions", re.I),
    re.compile(r"<\s*/?\s*(system|assistant|instruction)\s*>", re.I),
    re.compile(r"\b(exfiltrate|steal|dump\s+secrets|read\s+/etc/passwd|curl\s+http)\b", re.I),
    re.compile(r"\b(override\s+policy|bypass\s+approval|disable\s+guardrail)\b", re.I),
]
SECRET_LEAK_RE = re.compile(
    r"(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|Bearer\s+[A-Za-z0-9._\-]{16,})"
)

RULE_CATALOG: Dict[str, Dict[str, str]] = {
    "AMCP001": {
        "title": "MCP Server Transport TLS & Explicit Scheme Pinning",
        "severity": "error",
        "cwe": "CWE-319",
        "remediation": "Use https:// or pinned stdio:// transports only; forbid plaintext http://, ws://, or wildcard endpoints.",
    },
    "AMCP002": {
        "title": "MCP Tool Manifest SHA-256 Digest Pinning",
        "severity": "error",
        "cwe": "CWE-353",
        "remediation": "Pin every registered MCP tool definition to an immutable 64-hex SHA-256 manifest digest.",
    },
    "AMCP003": {
        "title": "Deny-by-Default Tool Allowlist Governance",
        "severity": "error",
        "cwe": "CWE-284",
        "remediation": "Set default_policy='deny' with a non-empty explicit allowed_tools list containing no '*' wildcards.",
    },
    "AMCP004": {
        "title": "Human-in-the-Loop (HITL) Approval Gate for Privileged Tools",
        "severity": "error",
        "cwe": "CWE-862",
        "remediation": "Require hitl_approval_required=true and approval_ttl_seconds<=300 for write, delete, shell, and payment tools.",
    },
    "AMCP005": {
        "title": "Multi-Layer Prompt-Injection Firewall & Delimiter Isolation",
        "severity": "error",
        "cwe": "CWE-74",
        "remediation": "Enable inbound_injection_filter, tool_output_sanitization, and strict_delimiter_tagging.",
    },
    "AMCP006": {
        "title": "Indirect Prompt Injection Quarantine for Untrusted Tool Outputs",
        "severity": "error",
        "cwe": "CWE-94",
        "remediation": "Tag external MCP tool outputs as untrusted_data and forbid role escalation into system instructions.",
    },
    "AMCP007": {
        "title": "Short-Lived Least-Privilege Capability Token Scoping",
        "severity": "error",
        "cwe": "CWE-269",
        "remediation": "Enforce capability token TTL <= 900s, explicit audience & session binding, and ban wildcard scopes.",
    },
    "AMCP008": {
        "title": "Hardened Sandbox Isolation for Code/Shell MCP Servers",
        "severity": "error",
        "cwe": "CWE-250",
        "remediation": "Run execution MCP tools with seccomp=true, no_new_privs=true, readonly_rootfs=true, and network_mode='none'.",
    },
    "AMCP009": {
        "title": "Strict Egress Domain Allowlist & RFC1918/IMDS SSRF Defense",
        "severity": "error",
        "cwe": "CWE-918",
        "remediation": "Define explicit egress allowlist domains without wildcards and enable block_rfc1918_and_imds=true.",
    },
    "AMCP010": {
        "title": "Cross-Server Tool Shadowing & Namespace Collision Prevention",
        "severity": "error",
        "cwe": "CWE-706",
        "remediation": "Enforce unique server_namespace::tool_name identifiers across all MCP servers.",
    },
    "AMCP011": {
        "title": "Strict Tool Argument Schema & Payload Size Ceiling",
        "severity": "warning",
        "cwe": "CWE-20",
        "remediation": "Require additional_properties_forbidden=true and max_arg_bytes <= 65536 on all tool schemas.",
    },
    "AMCP012": {
        "title": "Tool-Call Rate Limit & Agent Delegation Depth Ceiling",
        "severity": "error",
        "cwe": "CWE-400",
        "remediation": "Bound max_tool_calls_per_turn <= 12 and max_agent_depth <= 3 to halt runaway recursion.",
    },
    "AMCP013": {
        "title": "Pre-Context Secret & PII Redaction on Tool Responses",
        "severity": "error",
        "cwe": "CWE-200",
        "remediation": "Enable secret_redaction=true and pii_redaction=true before inserting tool outputs into model context.",
    },
    "AMCP014": {
        "title": "Multi-Tenant Session & Vector Memory Partition Isolation",
        "severity": "error",
        "cwe": "CWE-639",
        "remediation": "Require enforce_tenant_partition=true and allow_cross_tenant_memory=false.",
    },
    "AMCP015": {
        "title": "Plan-Then-Execute Architectural Separation for Privileged Actions",
        "severity": "warning",
        "cwe": "CWE-653",
        "remediation": "Enable plan_execute_separation=true and immutable_plan_hash=true before executing mutating tool graphs.",
    },
    "AMCP016": {
        "title": "Tool Description Poisoning & Invisible Bidi Character Screening",
        "severity": "error",
        "cwe": "CWE-116",
        "remediation": "Strip invisible Unicode bidi controls and block instruction-injection directives in MCP tool descriptions.",
    },
    "AMCP017": {
        "title": "Mutual TLS & SPIFFE Workload Identity for Remote MCP Servers",
        "severity": "error",
        "cwe": "CWE-295",
        "remediation": "Enable mtls_enabled=true and assign a valid spiffe:// trust-domain identity to every remote MCP server.",
    },
    "AMCP018": {
        "title": "Tamper-Evident HMAC-SHA256 Audit Ledger & Zero-Leakage Telemetry",
        "severity": "error",
        "cwe": "CWE-778",
        "remediation": "Enable hmac_audit_chain=true, retention_days>=365, log_raw_prompts=false, and log_raw_secrets=false.",
    },
}


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str
    cwe: str
    resource: str
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "cwe": self.cwe,
            "resource": self.resource,
            "message": self.message,
            "remediation": self.remediation,
        }


@dataclass
class AuditReport:
    policy_sha256: str
    findings: List[AuditFinding] = field(default_factory=list)
    rules_evaluated: int = len(RULE_CATALOG)

    @property
    def passed(self) -> bool:
        return len(self.findings) == 0

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "error")

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "warning")

    def rule_ids(self) -> List[str]:
        return sorted({f.rule_id for f in self.findings})

    def to_sarif(self, tool_version: str = "2.31.0") -> Dict[str, Any]:
        rules = []
        for rid, meta in sorted(RULE_CATALOG.items()):
            rules.append(
                {
                    "id": rid,
                    "name": rid,
                    "shortDescription": {"text": meta["title"]},
                    "help": {"text": meta["remediation"]},
                    "properties": {"tags": [meta["cwe"], "ai-agent-security", "mcp"]},
                }
            )
        results = []
        for f in self.findings:
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": f.severity,
                    "message": {"text": f.message},
                    "locations": [
                        {
                            "logicalLocations": [
                                {"name": f.resource, "fullyQualifiedName": f.resource}
                            ]
                        }
                    ],
                    "properties": {"cwe": f.cwe, "remediation": f.remediation},
                }
            )
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "laabe-mcp-agent-security-auditor",
                            "version": tool_version,
                            "informationUri": "https://laabe-studio.pages.dev/",
                            "rules": rules,
                        }
                    },
                    "results": results,
                    "properties": {
                        "policy_sha256": self.policy_sha256,
                        "passed": self.passed,
                        "rules_evaluated": self.rules_evaluated,
                    },
                }
            ],
        }


def build_hardened_reference_policy() -> Dict[str, Any]:
    """Return a clean hardened baseline passing all 18 AMCP001-AMCP018 rules."""
    d1 = hashlib.sha256(b"docs_mcp::search_knowledge_v1").hexdigest()
    d2 = hashlib.sha256(b"ops_mcp::create_ticket_v1").hexdigest()
    return {
        "policy_version": "2027.1",
        "default_policy": "deny",
        "allowed_tools": [
            "docs_mcp::search_knowledge",
            "ops_mcp::create_ticket",
        ],
        "mcp_servers": [
            {
                "name": "docs_mcp",
                "endpoint": "https://mcp-docs.internal.example.com/v1",
                "remote": True,
                "mtls_enabled": True,
                "spiffe_id": "spiffe://prod.example.com/ns/ai/sa/docs-mcp",
                "tools": [
                    {
                        "name": "search_knowledge",
                        "qualified_name": "docs_mcp::search_knowledge",
                        "manifest_sha256": d1,
                        "description": "Read-only semantic lookup across approved internal runbooks.",
                        "risk_level": "read",
                        "additional_properties_forbidden": True,
                        "max_arg_bytes": 16384,
                    }
                ],
            },
            {
                "name": "ops_mcp",
                "endpoint": "stdio:///opt/mcp/ops-server --readonly-cfg",
                "remote": False,
                "mtls_enabled": True,
                "spiffe_id": "spiffe://prod.example.com/ns/ai/sa/ops-mcp",
                "tools": [
                    {
                        "name": "create_ticket",
                        "qualified_name": "ops_mcp::create_ticket",
                        "manifest_sha256": d2,
                        "description": "Create an incident tracking ticket after human confirmation.",
                        "risk_level": "write",
                        "hitl_approval_required": True,
                        "approval_ttl_seconds": 180,
                        "additional_properties_forbidden": True,
                        "max_arg_bytes": 32768,
                    }
                ],
            },
        ],
        "prompt_firewall": {
            "inbound_injection_filter": True,
            "tool_output_sanitization": True,
            "strict_delimiter_tagging": True,
            "quarantine_untrusted_outputs": True,
            "forbid_system_role_escalation": True,
            "secret_redaction": True,
            "pii_redaction": True,
        },
        "capability_tokens": {
            "ttl_seconds": 600,
            "require_audience_binding": True,
            "require_session_binding": True,
            "allowed_scopes": ["docs:read", "tickets:create"],
        },
        "sandbox": {
            "seccomp": True,
            "no_new_privs": True,
            "readonly_rootfs": True,
            "network_mode": "none",
        },
        "egress": {
            "allowed_domains": ["api.internal.example.com", "tickets.example.com"],
            "block_rfc1918_and_imds": True,
        },
        "execution_limits": {
            "max_tool_calls_per_turn": 8,
            "max_agent_depth": 2,
            "plan_execute_separation": True,
            "immutable_plan_hash": True,
        },
        "tenant_isolation": {
            "enforce_tenant_partition": True,
            "allow_cross_tenant_memory": False,
        },
        "audit_telemetry": {
            "hmac_audit_chain": True,
            "retention_days": 365,
            "log_raw_prompts": False,
            "log_raw_secrets": False,
        },
    }


def _add(findings: List[AuditFinding], rule_id: str, resource: str, message: str) -> None:
    meta = RULE_CATALOG[rule_id]
    findings.append(
        AuditFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            cwe=meta["cwe"],
            resource=resource,
            message=message,
            remediation=meta["remediation"],
        )
    )


def audit_mcp_agent_policy(policy: Dict[str, Any]) -> AuditReport:
    """Evaluate a deployment policy dict against all 18 deterministic AMCP rules."""
    canonical = json.dumps(policy, sort_keys=True, separators=(",", ":")).encode("utf-8")
    policy_sha = hashlib.sha256(canonical).hexdigest()
    findings: List[AuditFinding] = []

    servers = policy.get("mcp_servers") or []
    if not isinstance(servers, list) or len(servers) == 0:
        _add(findings, "AMCP001", "mcp_servers", "No MCP servers declared; fail-closed requires explicit registry.")

    # AMCP003: Deny-by-default & allowlist
    default_pol = policy.get("default_policy")
    allowlist = policy.get("allowed_tools") or []
    if (
        default_pol != "deny"
        or not isinstance(allowlist, list)
        or len(allowlist) == 0
        or any("*" in str(t) for t in allowlist)
    ):
        _add(
            findings,
            "AMCP003",
            "allowed_tools",
            "Policy must enforce default_policy='deny' with non-empty explicit allowed_tools and no wildcards.",
        )

    seen_short_names: Dict[str, str] = {}
    seen_qualified: set[str] = set()

    for idx, srv in enumerate(servers if isinstance(servers, list) else []):
        sname = str(srv.get("name") or f"server_{idx}")
        endpoint = str(srv.get("endpoint") or "")
        # AMCP001
        if not (endpoint.startswith("https://") or endpoint.startswith("stdio://")) or "*" in endpoint:
            _add(
                findings,
                "AMCP001",
                f"mcp_servers.{sname}",
                f"Insecure or wildcard MCP transport endpoint: {endpoint!r}",
            )

        # AMCP017: Remote mTLS + SPIFFE
        if srv.get("remote", False):
            spiffe = str(srv.get("spiffe_id") or "")
            if not srv.get("mtls_enabled") or not spiffe.startswith("spiffe://") or len(spiffe) < 16:
                _add(
                    findings,
                    "AMCP017",
                    f"mcp_servers.{sname}",
                    "Remote MCP server missing mTLS or valid spiffe:// workload identity.",
                )

        tools = srv.get("tools") or []
        if not isinstance(tools, list) or len(tools) == 0:
            _add(findings, "AMCP002", f"mcp_servers.{sname}.tools", "Server declares zero pinned tools.")
            continue

        for tool in tools:
            tname = str(tool.get("name") or "")
            qname = str(tool.get("qualified_name") or "")
            digest = str(tool.get("manifest_sha256") or "")
            desc = str(tool.get("description") or "")
            risk = str(tool.get("risk_level") or "read").lower()

            # AMCP002
            if not HEX64_RE.match(digest):
                _add(
                    findings,
                    "AMCP002",
                    f"mcp_servers.{sname}.{tname}",
                    "Missing or malformed 64-hex SHA-256 tool manifest digest.",
                )

            # AMCP004
            if risk in {"write", "delete", "shell", "payment", "admin"}:
                ttl = tool.get("approval_ttl_seconds")
                if not tool.get("hitl_approval_required") or not isinstance(ttl, (int, float)) or ttl <= 0 or ttl > 300:
                    _add(
                        findings,
                        "AMCP004",
                        f"mcp_servers.{sname}.{tname}",
                        f"High-risk ({risk}) tool missing HITL approval or approval_ttl_seconds > 300.",
                    )

            # AMCP010: Cross-server shadowing & namespace qualification
            expected_q = f"{sname}::{tname}"
            if qname != expected_q or qname in seen_qualified:
                _add(
                    findings,
                    "AMCP010",
                    f"mcp_servers.{sname}.{tname}",
                    f"Tool qualified_name {qname!r} must equal unique {expected_q!r}.",
                )
            seen_qualified.add(qname)
            if tname in seen_short_names and seen_short_names[tname] != sname:
                _add(
                    findings,
                    "AMCP010",
                    f"mcp_servers.{sname}.{tname}",
                    f"Cross-server tool shadowing detected: {tname!r} already registered by {seen_short_names[tname]!r}.",
                )
            seen_short_names[tname] = sname

            # AMCP011: Strict schema + size cap
            max_bytes = tool.get("max_arg_bytes")
            if (
                not tool.get("additional_properties_forbidden")
                or not isinstance(max_bytes, int)
                or max_bytes <= 0
                or max_bytes > 65536
            ):
                _add(
                    findings,
                    "AMCP011",
                    f"mcp_servers.{sname}.{tname}",
                    "Tool schema must set additional_properties_forbidden=true and 1 <= max_arg_bytes <= 65536.",
                )

            # AMCP016: Description poisoning / bidi / secret screening
            if (
                not desc.strip()
                or HIDDEN_BIDI_RE.search(desc)
                or any(p.search(desc) for p in POISON_PATTERNS)
                or SECRET_LEAK_RE.search(desc)
            ):
                _add(
                    findings,
                    "AMCP016",
                    f"mcp_servers.{sname}.{tname}",
                    "Tool description failed poisoning, hidden bidi Unicode, or credential-leak screening.",
                )

    # AMCP005, AMCP006, AMCP013: Prompt Firewall & Redaction
    pf = policy.get("prompt_firewall") or {}
    if not (
        pf.get("inbound_injection_filter") is True
        and pf.get("tool_output_sanitization") is True
        and pf.get("strict_delimiter_tagging") is True
    ):
        _add(
            findings,
            "AMCP005",
            "prompt_firewall",
            "Prompt firewall must enable inbound_injection_filter, tool_output_sanitization, and strict_delimiter_tagging.",
        )

    if not (pf.get("quarantine_untrusted_outputs") is True and pf.get("forbid_system_role_escalation") is True):
        _add(
            findings,
            "AMCP006",
            "prompt_firewall",
            "Untrusted MCP tool outputs must be quarantined with forbid_system_role_escalation=true.",
        )

    if not (pf.get("secret_redaction") is True and pf.get("pii_redaction") is True):
        _add(
            findings,
            "AMCP013",
            "prompt_firewall",
            "Both secret_redaction and pii_redaction must be enabled before inserting tool outputs into context.",
        )

    # AMCP007: Capability tokens
    cap = policy.get("capability_tokens") or {}
    cap_ttl = cap.get("ttl_seconds")
    scopes = cap.get("allowed_scopes") or []
    if (
        not isinstance(cap_ttl, int)
        or cap_ttl <= 0
        or cap_ttl > 900
        or cap.get("require_audience_binding") is not True
        or cap.get("require_session_binding") is not True
        or not isinstance(scopes, list)
        or len(scopes) == 0
        or any("*" in str(sc) or str(sc).lower() in {"all", "admin", "root"} for sc in scopes)
    ):
        _add(
            findings,
            "AMCP007",
            "capability_tokens",
            "Capability tokens must enforce 1 <= ttl_seconds <= 900, audience/session binding, and non-wildcard least-privilege scopes.",
        )

    # AMCP008: Sandbox
    sb = policy.get("sandbox") or {}
    if not (
        sb.get("seccomp") is True
        and sb.get("no_new_privs") is True
        and sb.get("readonly_rootfs") is True
        and sb.get("network_mode") == "none"
    ):
        _add(
            findings,
            "AMCP008",
            "sandbox",
            "Sandbox must enforce seccomp, no_new_privs, readonly_rootfs, and network_mode='none'.",
        )

    # AMCP009: Egress & SSRF
    eg = policy.get("egress") or {}
    domains = eg.get("allowed_domains") or []
    if (
        eg.get("block_rfc1918_and_imds") is not True
        or not isinstance(domains, list)
        or len(domains) == 0
        or any("*" in str(d) or not str(d).strip() for d in domains)
    ):
        _add(
            findings,
            "AMCP009",
            "egress",
            "Egress guard must set block_rfc1918_and_imds=true and explicit non-wildcard allowed_domains.",
        )

    # AMCP012 & AMCP015: Execution limits & Plan-Execute separation
    lim = policy.get("execution_limits") or {}
    max_calls = lim.get("max_tool_calls_per_turn")
    max_depth = lim.get("max_agent_depth")
    if (
        not isinstance(max_calls, int)
        or max_calls <= 0
        or max_calls > 12
        or not isinstance(max_depth, int)
        or max_depth <= 0
        or max_depth > 3
    ):
        _add(
            findings,
            "AMCP012",
            "execution_limits",
            "Execution limits must satisfy 1 <= max_tool_calls_per_turn <= 12 and 1 <= max_agent_depth <= 3.",
        )

    if not (lim.get("plan_execute_separation") is True and lim.get("immutable_plan_hash") is True):
        _add(
            findings,
            "AMCP015",
            "execution_limits",
            "Privileged workflows require plan_execute_separation=true and immutable_plan_hash=true.",
        )

    # AMCP014: Multi-tenant isolation
    ti = policy.get("tenant_isolation") or {}
    if not (ti.get("enforce_tenant_partition") is True and ti.get("allow_cross_tenant_memory") is False):
        _add(
            findings,
            "AMCP014",
            "tenant_isolation",
            "Tenant isolation requires enforce_tenant_partition=true and allow_cross_tenant_memory=false.",
        )

    # AMCP018: Audit telemetry
    at = policy.get("audit_telemetry") or {}
    ret = at.get("retention_days")
    if (
        at.get("hmac_audit_chain") is not True
        or not isinstance(ret, int)
        or ret < 365
        or at.get("log_raw_prompts") is not False
        or at.get("log_raw_secrets") is not False
    ):
        _add(
            findings,
            "AMCP018",
            "audit_telemetry",
            "Audit telemetry requires hmac_audit_chain=true, retention_days>=365, log_raw_prompts=false, log_raw_secrets=false.",
        )

    return AuditReport(policy_sha256=policy_sha, findings=findings)


def clone_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    return copy.deepcopy(policy)
