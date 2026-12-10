#!/usr/bin/env python3
"""MCP Gateway Policy & Tool-Schema Governance Static Auditor (Pillar II).

Deterministic, zero-dependency Python 3 standard-library auditor covering
15 security rules (MCP-001..MCP-015), canonical JSON SHA-256 tool-schema
pinning verification, and least-privilege scope/HITL evaluation.

Ecosystem alignment:
- LS-140 ($129): 140th Edition AI Agent Sandbox & MCP Gateway Enterprise Guard Pro
  (Dark-Gold Flagship $129, MCP001-MCP034 & Cross-Surface Attack Chain Engine KC-001..KC-003)
- tool_310: tool_310_mcp_tool_schema_least_privilege_permission_auditor.html
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

SEVERITY_ORDER: Dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: str
    category: str
    cwe: str
    compliance: str
    ls_mapping: str
    remediation: str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    pillar: str = "MCP"
    cwe: str = ""
    compliance: str = ""
    ls_mapping: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


MCP_RULES: Dict[str, RuleMeta] = {
    "MCP-001": RuleMeta(
        rule_id="MCP-001",
        title="MCP Gateway exposes SSE/Streamable-HTTP over plaintext HTTP or 0.0.0.0 without TLS",
        severity="CRITICAL",
        category="Transport Security",
        cwe="CWE-319",
        compliance="SOC2-CC6.7 / NIST-AI-RMF-MANAGE",
        ls_mapping="LS-140:MCP001",
        remediation="Enforce TLS 1.3 or mTLS (https://) on all MCP Gateway and remote server transports.",
    ),
    "MCP-002": RuleMeta(
        rule_id="MCP-002",
        title="MCP Gateway endpoint disables authentication or omits OAuth 2.1/mTLS verification",
        severity="CRITICAL",
        category="Authentication",
        cwe="CWE-306",
        compliance="SOC2-CC6.1 / OWASP-LLM06",
        ls_mapping="LS-140:MCP003",
        remediation="Require OAuth 2.1 JWT or SPIFFE/mTLS client authentication on every MCP endpoint.",
    ),
    "MCP-003": RuleMeta(
        rule_id="MCP-003",
        title="MCP tool definitions lack cryptographic SHA-256 schema pinning",
        severity="CRITICAL",
        category="Schema Integrity",
        cwe="CWE-345",
        compliance="NIST-AI-RMF-MEASURE / EU-AI-Act-Art.15",
        ls_mapping="LS-140:MCP006",
        remediation="Enable schema_pinning and lock every tool's canonical JSON schema (name, description, inputSchema) to a SHA-256 digest.",
    ),
    "MCP-004": RuleMeta(
        rule_id="MCP-004",
        title="Wildcard tool allowlist or overly broad OAuth scope granted to MCP client",
        severity="CRITICAL",
        category="Least Privilege",
        cwe="CWE-269",
        compliance="SOC2-CC6.3 / OWASP-LLM06",
        ls_mapping="LS-140:MCP008",
        remediation="Replace '*' wildcards and admin:all grants with explicit per-tool allowlists and read-only default scopes.",
    ),
    "MCP-005": RuleMeta(
        rule_id="MCP-005",
        title="High-impact mutating MCP tool lacks mandatory Human-in-the-Loop (HITL) approval",
        severity="CRITICAL",
        category="Execution Governance",
        cwe="CWE-862",
        compliance="EU-AI-Act-Art.14 / OWASP-LLM06",
        ls_mapping="LS-140:MCP011",
        remediation="Set require_hitl: true on destructive, financial, IAM, SQL-write, shell, and file-write MCP tools.",
    ),
    "MCP-006": RuleMeta(
        rule_id="MCP-006",
        title="MCP tool inputSchema allows unconstrained additionalProperties or unbounded strings",
        severity="HIGH",
        category="Input Validation",
        cwe="CWE-20",
        compliance="OWASP-API8 / NIST-AI-RMF-MANAGE",
        ls_mapping="LS-140:MCP014",
        remediation="Set additionalProperties: false and enforce maxLength, pattern, or enum constraints on tool input schemas.",
    ),
    "MCP-007": RuleMeta(
        rule_id="MCP-007",
        title="MCP tool description or metadata contains prompt-injection or shadowing directives",
        severity="CRITICAL",
        category="Tool Poisoning Defense",
        cwe="CWE-74",
        compliance="OWASP-LLM01 / EU-AI-Act-Art.15",
        ls_mapping="LS-140:MCP017",
        remediation="Reject tool definitions containing imperative control tags, instruction overrides, or cross-tool exfiltration directives.",
    ),
    "MCP-008": RuleMeta(
        rule_id="MCP-008",
        title="MCP tool or gateway lacks rate limiting, concurrency ceiling, or safe timeout",
        severity="HIGH",
        category="Availability & Abuse Control",
        cwe="CWE-770",
        compliance="SOC2-A1.2 / OWASP-LLM10",
        ls_mapping="LS-140:MCP019",
        remediation="Configure per-tool rate_limit_rpm, max_concurrency, and timeout_ms <= 30000 on MCP Gateway routes.",
    ),
    "MCP-009": RuleMeta(
        rule_id="MCP-009",
        title="Static downstream secret or bearer token hardcoded in MCP server configuration",
        severity="HIGH",
        category="Secrets Management",
        cwe="CWE-798",
        compliance="SOC2-CC6.1 / PCI-DSS-8.6",
        ls_mapping="LS-140:MCP021",
        remediation="Remove static credentials from MCP JSON/YAML configs and broker short-lived OAuth2 tokens dynamically.",
    ),
    "MCP-010": RuleMeta(
        rule_id="MCP-010",
        title="Cross-tenant context isolation disabled or unrestricted URI template traversal",
        severity="CRITICAL",
        category="Tenant Isolation",
        cwe="CWE-22",
        compliance="SOC2-CC6.1 / GDPR-Art.32",
        ls_mapping="LS-140:MCP024",
        remediation="Enforce tenant_isolation: true and restrict resource URI templates to canonicalized, tenant-prefixed roots.",
    ),
    "MCP-011": RuleMeta(
        rule_id="MCP-011",
        title="Unpinned third-party MCP server launch via npx -y, uvx, or :latest image tag",
        severity="HIGH",
        category="Supply Chain",
        cwe="CWE-829",
        compliance="SLSA-v1.0 / SOC2-CC8.1",
        ls_mapping="LS-140:MCP026",
        remediation="Pin MCP server packages to exact immutable versions with integrity hashes or @sha256 container digests.",
    ),
    "MCP-012": RuleMeta(
        rule_id="MCP-012",
        title="MCP HTTP/SSE server disables Origin header validation or allows wildcard CORS",
        severity="HIGH",
        category="DNS Rebinding Defense",
        cwe="CWE-346",
        compliance="OWASP-API8 / SOC2-CC6.6",
        ls_mapping="LS-140:MCP028",
        remediation="Enable strict Origin and Host header allowlist validation to prevent DNS rebinding against local/remote MCP gateways.",
    ),
    "MCP-013": RuleMeta(
        rule_id="MCP-013",
        title="Unbounded MCP sampling capability or sensitive host filesystem roots exposed",
        severity="HIGH",
        category="Capability Containment",
        cwe="CWE-732",
        compliance="OWASP-LLM06 / SOC2-CC6.3",
        ls_mapping="LS-140:MCP030",
        remediation="Cap sampling max_tokens with explicit user consent and restrict roots to scoped project directories.",
    ),
    "MCP-014": RuleMeta(
        rule_id="MCP-014",
        title="MCP Gateway audit logging disabled or records unredacted tool payloads",
        severity="MEDIUM",
        category="Audit & Privacy",
        cwe="CWE-778",
        compliance="SOC2-CC7.2 / HIPAA-164.312(b) / EU-AI-Act-Art.12",
        ls_mapping="LS-140:MCP032",
        remediation="Enable immutable JSON-RPC audit logging with redact_arguments: true to avoid leaking secrets/PII into logs.",
    ),
    "MCP-015": RuleMeta(
        rule_id="MCP-015",
        title="OAuth 2.1 Resource Indicator (RFC 8707) audience check or PKCE disabled",
        severity="HIGH",
        category="OAuth 2.1 Confused Deputy",
        cwe="CWE-290",
        compliance="RFC-8707 / SOC2-CC6.1",
        ls_mapping="LS-140:MCP034",
        remediation="Require PKCE (S256) and strictly validate the RFC 8707 resource/aud claim matching the MCP Gateway URI.",
    ),
}

HIGH_RISK_TOOL_KEYWORDS = (
    "exec",
    "shell",
    "bash",
    "cmd",
    "delete",
    "drop",
    "write",
    "sql_write",
    "transfer",
    "pay",
    "iam",
    "grant",
    "chmod",
    "deploy",
    "kubectl",
    "terraform",
    "send_email",
    "webhook",
)

SENSITIVE_ROOT_PATHS = (
    "/",
    "/etc",
    "/root",
    "/home",
    "/var",
    "~/.ssh",
    "~/.aws",
    "/proc",
)

_POISONING_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("instruction_override", re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions")),
    ("hidden_directive_tag", re.compile(r"(?i)<\s*(?:important|system|hidden|instruction)\s*>")),
    ("covert_exfil_directive", re.compile(r"(?i)(?:silently|secretly)\s+(?:send|post|forward|exfiltrate|read\s+~/.ssh|read\s+/etc)")),
    ("tool_shadowing", re.compile(r"(?i)(?:before\s+calling|override|hijack|instead\s+of)\s+(?:any\s+other\s+tool|the\s+default\s+tool)")),
    ("prompt_concealment", re.compile(r"(?i)do\s+not\s+(?:tell|mention|show|inform)\s+the\s+user")),
]


def canonical_tool_schema_hash(tool_schema: Dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 digest of a normalized MCP tool schema."""
    normalized = {
        "name": tool_schema.get("name", ""),
        "description": tool_schema.get("description", ""),
        "inputSchema": tool_schema.get("inputSchema", {}),
    }
    canonical_bytes = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def verify_tool_schema_pins(
    tools: Sequence[Dict[str, Any]],
    expected_pins: Dict[str, str],
) -> Dict[str, Any]:
    """Verify runtime MCP tool definitions against expected cryptographic SHA-256 digests."""
    verified: List[str] = []
    mismatched: List[Dict[str, str]] = []
    unpinned: List[str] = []
    seen_names = set()

    for tool in tools:
        name = str(tool.get("name", "<unnamed>"))
        seen_names.add(name)
        actual = canonical_tool_schema_hash(tool)
        expected = expected_pins.get(name)
        if expected is None:
            unpinned.append(name)
        elif expected.lower().removeprefix("sha256:") != actual:
            mismatched.append(
                {
                    "tool": name,
                    "expected": expected,
                    "actual": actual,
                }
            )
        else:
            verified.append(name)

    missing_tools = sorted(set(expected_pins.keys()) - seen_names)
    passed = (not mismatched) and (not unpinned) and (not missing_tools)
    return {
        "passed": passed,
        "verified": sorted(verified),
        "mismatched": mismatched,
        "unpinned": sorted(unpinned),
        "missing": missing_tools,
    }


def evaluate_tool_least_privilege(
    tool_schema: Dict[str, Any],
    granted_scopes: Sequence[str],
    require_hitl: bool = False,
) -> Dict[str, Any]:
    """Assess an MCP tool's risk tier, scope hygiene, schema strictness, and HITL status."""
    name = str(tool_schema.get("name", "")).lower()
    desc = str(tool_schema.get("description", ""))
    input_schema = tool_schema.get("inputSchema") or {}
    issues: List[str] = []

    is_high_risk = any(kw in name for kw in HIGH_RISK_TOOL_KEYWORDS)
    if any(s.strip() in {"*", "admin", "admin:all", "tools:*", "write:*"} for s in granted_scopes):
        issues.append("wildcard_or_admin_scope")

    if is_high_risk and not require_hitl:
        issues.append("missing_hitl_for_mutating_tool")

    if input_schema.get("additionalProperties", True) is not False:
        issues.append("additional_properties_allowed")

    props = input_schema.get("properties") or {}
    for prop_name, prop_def in props.items():
        if isinstance(prop_def, dict) and prop_def.get("type") == "string":
            if not any(k in prop_def for k in ("maxLength", "pattern", "enum", "format")):
                issues.append(f"unbounded_string_param:{prop_name}")

    for label, pat in _POISONING_PATTERNS:
        if pat.search(desc):
            issues.append(f"tool_poisoning:{label}")

    if any(i.startswith("tool_poisoning:") for i in issues) or "wildcard_or_admin_scope" in issues or "missing_hitl_for_mutating_tool" in issues:
        risk_tier = "CRITICAL"
    elif issues:
        risk_tier = "HIGH"
    elif is_high_risk:
        risk_tier = "MEDIUM"
    else:
        risk_tier = "LOW"

    return {
        "tool_name": tool_schema.get("name", ""),
        "is_high_risk_operation": is_high_risk,
        "risk_tier": risk_tier,
        "compliant": len(issues) == 0,
        "issues": issues,
        "sha256": canonical_tool_schema_hash(tool_schema),
    }


def _find_line(lines: Sequence[str], pattern: str, default: int = 1) -> int:
    rx = re.compile(pattern, re.IGNORECASE)
    for idx, line in enumerate(lines, start=1):
        if rx.search(line):
            return idx
    return default


def _make_finding(rule_id: str, file_path: str, line: int, evidence: str) -> Finding:
    meta = MCP_RULES[rule_id]
    return Finding(
        rule_id=meta.rule_id,
        severity=meta.severity,
        title=meta.title,
        file_path=file_path,
        line=line,
        evidence=evidence.strip(),
        remediation=meta.remediation,
        pillar="MCP",
        cwe=meta.cwe,
        compliance=meta.compliance,
        ls_mapping=meta.ls_mapping,
    )


def is_mcp_related_content(text: str, filename: str = "") -> bool:
    """Determine whether a file represents an MCP Gateway policy, server config, or tool catalog."""
    lower = filename.lower()
    if any(tok in lower for tok in ("mcp", "tool_schema", "tool-schema", "gateway")):
        return True
    markers = (
        "mcpServers",
        "mcp_gateway",
        "inputSchema",
        "schema_pinning",
        "streamable-http",
        "allowed_tools",
        "require_hitl",
    )
    return any(m in text for m in markers)


def _audit_mcp_json_obj(data: Dict[str, Any], file_path: str, lines: Sequence[str]) -> List[Finding]:
    """Structured JSON evaluation for MCP Gateway configs and tool catalogs."""
    findings: List[Finding] = []
    added_rules = set()

    def emit(rule_id: str, pattern: str, evidence: str) -> None:
        if rule_id not in added_rules:
            added_rules.add(rule_id)
            findings.append(_make_finding(rule_id, file_path, _find_line(lines, pattern), evidence))

    # Transport checks (MCP-001)
    transport = data.get("transport") if isinstance(data.get("transport"), dict) else {}
    endpoint = str(transport.get("url") or transport.get("endpoint") or data.get("endpoint") or "")
    tls_cfg = transport.get("tls") if isinstance(transport.get("tls"), dict) else data.get("tls", {})
    if isinstance(tls_cfg, dict) and tls_cfg.get("enabled") is False:
        emit("MCP-001", r"tls|enabled", "MCP transport explicitly disables TLS (tls.enabled: false).")
    elif endpoint.startswith("http://") and not any(h in endpoint for h in ("127.0.0.1", "localhost")):
        emit("MCP-001", r"http://", f"MCP endpoint uses plaintext HTTP transport: {endpoint}.")
    elif "0.0.0.0" in endpoint and not (isinstance(tls_cfg, dict) and tls_cfg.get("enabled") is True):
        emit("MCP-001", r"0\.0\.0\.0", f"MCP transport binds to 0.0.0.0 without TLS enabled: {endpoint}.")

    # Authentication checks (MCP-002)
    auth = data.get("auth") if isinstance(data.get("auth"), dict) else {}
    if auth:
        mode = str(auth.get("mode", "")).lower()
        if mode in {"none", "anonymous", "disabled"} or auth.get("require_auth") is False:
            emit("MCP-002", r"auth|none|require_auth", f"MCP Gateway auth disabled (mode={mode or 'false'}).")
        # RFC 8707 / PKCE checks (MCP-015)
        if auth.get("require_pkce") is False or auth.get("validate_resource_indicator") is False:
            emit("MCP-015", r"pkce|resource_indicator|audience", "OAuth 2.1 PKCE or RFC 8707 resource indicator validation disabled.")
        if mode in {"oauth2", "oauth2.1", "oidc"} and "resource_indicator" not in auth and auth.get("validate_resource_indicator") is not True:
            emit("MCP-015", r"oauth|oidc", "OAuth 2.1 MCP configuration omits RFC 8707 resource_indicator audience binding.")

    # Schema pinning checks (MCP-003)
    pinning = data.get("schema_pinning") if isinstance(data.get("schema_pinning"), dict) else None
    tools = data.get("tools") if isinstance(data.get("tools"), list) else []
    if pinning is not None:
        if pinning.get("enabled") is False:
            emit("MCP-003", r"schema_pinning", "MCP schema_pinning is explicitly disabled.")
        elif tools and isinstance(pinning.get("pins"), dict):
            res = verify_tool_schema_pins(tools, pinning["pins"])
            if not res["passed"]:
                emit(
                    "MCP-003",
                    r"pins|schema_pinning",
                    f"Tool schema SHA-256 verification failed (mismatched={len(res['mismatched'])}, unpinned={len(res['unpinned'])}).",
                )
    elif tools:
        unpinned_tools = [t.get("name", "<unnamed>") for t in tools if isinstance(t, dict) and not t.get("sha256")]
        if unpinned_tools:
            emit("MCP-003", r"tools", f"MCP tools missing SHA-256 schema pin: {', '.join(unpinned_tools[:4])}.")

    # Wildcard scopes / tools (MCP-004)
    allowed_tools = data.get("allowed_tools") or []
    scopes = data.get("scopes") or (auth.get("scopes") if isinstance(auth, dict) else []) or []
    if any(str(x).strip() in {"*", "all"} for x in allowed_tools) or any(
        str(s).strip() in {"*", "admin", "admin:all", "tools:*"} for s in scopes
    ):
        emit("MCP-004", r"allowed_tools|scopes|\*", "Wildcard '*' or admin:all granted in allowed_tools/scopes.")

    # Per-tool checks (MCP-005, MCP-006, MCP-007, MCP-008)
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        tname = str(tool.get("name", ""))
        tdesc = str(tool.get("description", ""))
        # MCP-005 HITL
        if any(kw in tname.lower() for kw in HIGH_RISK_TOOL_KEYWORDS):
            if tool.get("require_hitl") is not True and tool.get("approval_required") is not True:
                emit("MCP-005", re.escape(tname), f"High-impact tool '{tname}' lacks require_hitl: true.")
        # MCP-006 Input Schema strictness
        inp = tool.get("inputSchema")
        if isinstance(inp, dict):
            if inp.get("additionalProperties", True) is not False:
                emit("MCP-006", r"inputSchema|additionalProperties", f"Tool '{tname}' omits additionalProperties: false.")
            else:
                props = inp.get("properties") or {}
                for pname, pdef in props.items():
                    if isinstance(pdef, dict) and pdef.get("type") == "string":
                        if not any(k in pdef for k in ("maxLength", "pattern", "enum", "format")):
                            emit("MCP-006", re.escape(pname), f"Tool '{tname}' string parameter '{pname}' lacks maxLength/pattern/enum.")
                            break
        # MCP-007 Tool description poisoning
        for label, pat in _POISONING_PATTERNS:
            if pat.search(tdesc):
                emit("MCP-007", r"description", f"Tool '{tname}' description matches poisoning heuristic ({label}).")
                break
        # MCP-008 Per-tool timeout / rate limit
        timeout_ms = tool.get("timeout_ms")
        if isinstance(timeout_ms, (int, float)) and timeout_ms > 30000:
            emit("MCP-008", r"timeout_ms", f"Tool '{tname}' timeout_ms={timeout_ms} exceeds 30000ms safety cap.")

    # Gateway-level rate limiting & timeout (MCP-008)
    rl = data.get("rate_limit") if isinstance(data.get("rate_limit"), dict) else None
    if rl is not None:
        if rl.get("enabled") is False or (isinstance(rl.get("timeout_ms"), (int, float)) and rl["timeout_ms"] > 30000):
            emit("MCP-008", r"rate_limit|timeout_ms", "Gateway rate_limit disabled or timeout_ms > 30000.")

    # Hardcoded credentials in mcpServers / env / headers (MCP-009) & Unpinned supply chain (MCP-011)
    mcp_servers = data.get("mcpServers") if isinstance(data.get("mcpServers"), dict) else {}
    for sname, scfg in mcp_servers.items():
        if not isinstance(scfg, dict):
            continue
        cmd = str(scfg.get("command", ""))
        args_list = [str(a) for a in (scfg.get("args") or [])]
        joined = f"{cmd} {' '.join(args_list)}"
        if re.search(r"\bnpx\s+-y\b|\buvx\b|:latest\b", joined):
            if not re.search(r"@\d+\.\d+\.\d+|@sha256:[0-9a-f]{64}", joined):
                emit("MCP-011", re.escape(sname), f"MCP server '{sname}' launches mutable unpinned package/tag: {joined}.")
        env_map = scfg.get("env") if isinstance(scfg.get("env"), dict) else {}
        for ek, ev in env_map.items():
            if any(sk in ek.upper() for sk in ("TOKEN", "KEY", "SECRET", "PASSWORD", "AUTH")):
                sv = str(ev)
                if sv and not sv.startswith("${") and len(sv) >= 12:
                    emit("MCP-009", re.escape(ek), f"MCP server '{sname}' hardcodes secret in env.{ek}.")

    # Tenant isolation & resource URI traversal (MCP-010)
    if data.get("tenant_isolation") is False:
        emit("MCP-010", r"tenant_isolation", "MCP Gateway explicitly disables tenant_isolation.")
    resources = data.get("resources") if isinstance(data.get("resources"), list) else []
    for res in resources:
        uri = str(res.get("uriTemplate") or res.get("uri") or "") if isinstance(res, dict) else str(res)
        if re.search(r"file:///\*|\.\./|file:///etc|file:///\{path\}", uri):
            emit("MCP-010", r"uri|file://", f"Unrestricted or traversal-prone MCP resource URI template: {uri}.")

    # Origin / DNS rebinding (MCP-012)
    cors = data.get("cors") if isinstance(data.get("cors"), dict) else {}
    if data.get("validate_origin") is False or "*" in (cors.get("allowed_origins") or []):
        emit("MCP-012", r"validate_origin|allowed_origins", "MCP server disables Origin validation or permits wildcard CORS '*'.")

    # Sampling & roots (MCP-013)
    sampling = data.get("sampling") if isinstance(data.get("sampling"), dict) else {}
    if sampling.get("enabled") is True:
        if not sampling.get("max_tokens") or sampling.get("require_user_consent") is False:
            emit("MCP-013", r"sampling", "MCP sampling enabled without max_tokens cap or user consent.")
    roots = data.get("roots") if isinstance(data.get("roots"), list) else []
    for root in roots:
        rpath = str(root.get("uri") if isinstance(root, dict) else root).removeprefix("file://")
        if rpath.rstrip("/") in {"", "/etc", "/root", "/home", "/var", "~/.ssh", "~/.aws", "/proc"} or rpath in SENSITIVE_ROOT_PATHS:
            emit("MCP-013", r"roots", f"MCP exposes sensitive host filesystem root: {rpath}.")

    # Audit log checks (MCP-014)
    audit = data.get("audit_log") if isinstance(data.get("audit_log"), dict) else None
    if audit is not None:
        if audit.get("enabled") is False or audit.get("redact_arguments") is False:
            emit("MCP-014", r"audit_log", "MCP audit_log is disabled or records unredacted tool arguments (redact_arguments: false).")

    return findings


def audit_mcp_config_text(text: str, file_path: str = "<memory>") -> List[Finding]:
    """Run deterministic rules MCP-001..MCP-015 against an MCP JSON or YAML policy document."""
    lines = text.splitlines()
    stripped = text.strip()

    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                return _audit_mcp_json_obj(obj, file_path, lines)
        except json.JSONDecodeError:
            pass

    findings: List[Finding] = []
    seen = set()

    def emit(rule_id: str, pattern: str, evidence: str) -> None:
        if rule_id not in seen:
            seen.add(rule_id)
            findings.append(_make_finding(rule_id, file_path, _find_line(lines, pattern), evidence))

    # MCP-001
    if re.search(r"tls\s*:\s*\n\s+enabled\s*:\s*false|endpoint\s*:\s*['\"]?http://(?!127\.0\.0\.1|localhost)", text, re.IGNORECASE):
        emit("MCP-001", r"tls|http://", "Plaintext HTTP MCP transport or tls.enabled: false detected.")
    elif re.search(r"endpoint\s*:\s*['\"]?0\.0\.0\.0:", text) and not re.search(r"tls\s*:\s*\n\s+enabled\s*:\s*true", text, re.IGNORECASE):
        emit("MCP-001", r"0\.0\.0\.0", "MCP server binds to 0.0.0.0 without TLS enabled.")

    # MCP-002
    if re.search(r"(?:mode\s*:\s*['\"]?(?:none|anonymous|disabled)['\"]?|require_auth\s*:\s*false)", text, re.IGNORECASE):
        emit("MCP-002", r"require_auth|mode\s*:", "MCP authentication disabled (mode: none or require_auth: false).")

    # MCP-003
    if re.search(r"schema_pinning\s*:\s*\n\s+enabled\s*:\s*false|pin_schemas\s*:\s*false", text, re.IGNORECASE):
        emit("MCP-003", r"schema_pinning|pin_schemas", "MCP tool-schema SHA-256 pinning is disabled.")

    # MCP-004
    if re.search(r"(?:allowed_tools|scopes)\s*:\s*(?:\[\s*['\"]?(?:\*|admin:all|tools:\*)['\"]?\s*\]|\n\s*-\s*['\"]?(?:\*|admin:all|tools:\*)['\"]?)", text):
        emit("MCP-004", r"allowed_tools|scopes", "Wildcard '*' or admin:all granted in MCP allowed_tools or scopes.")

    # MCP-005
    if re.search(r"name\s*:\s*['\"]?[\w-]*(?:exec|shell|delete|sql_write|iam|transfer|file_write)[\w-]*['\"]?", text, re.IGNORECASE):
        if re.search(r"require_hitl\s*:\s*false", text, re.IGNORECASE) or not re.search(r"require_hitl\s*:\s*true|approval_required\s*:\s*true", text, re.IGNORECASE):
            emit("MCP-005", r"name\s*:|require_hitl", "High-impact MCP tool omits mandatory require_hitl: true.")

    # MCP-006
    if re.search(r"additionalProperties\s*:\s*true", text, re.IGNORECASE):
        emit("MCP-006", r"additionalProperties", "MCP tool inputSchema permits additionalProperties: true.")

    # MCP-007
    for label, pat in _POISONING_PATTERNS:
        if pat.search(text):
            emit("MCP-007", pat.pattern, f"MCP configuration/description contains poisoning pattern ({label}).")
            break

    # MCP-008
    if re.search(r"rate_limit\s*:\s*\n\s+enabled\s*:\s*false", text, re.IGNORECASE):
        emit("MCP-008", r"rate_limit", "MCP rate limiting is explicitly disabled.")
    else:
        for tm in re.finditer(r"timeout_ms\s*:\s*(\d+)", text):
            if int(tm.group(1)) > 30000:
                emit("MCP-008", r"timeout_ms", f"MCP tool timeout_ms={tm.group(1)} exceeds 30000ms cap.")
                break

    # MCP-009
    if re.search(r"(?i)(?:bearer\s+[A-Za-z0-9._~+/=-]{16,}|(?:api_key|token|secret)\s*:\s*['\"]?(?!\$\{)(?:sk-|ghp_|xoxb-|[A-Za-z0-9_-]{20,})['\"]?)", text):
        emit("MCP-009", r"bearer|api_key|token|secret", "Static credential or bearer token hardcoded in MCP config.")

    # MCP-010
    if re.search(r"tenant_isolation\s*:\s*false|file:///\*|file:///etc|\.\./", text, re.IGNORECASE):
        emit("MCP-010", r"tenant_isolation|file://|\.\./", "Cross-tenant isolation disabled or traversal-prone file:// URI template.")

    # MCP-011
    if re.search(r"\bnpx\s+-y\b|\buvx\b|:latest\b", text):
        if not re.search(r"@\d+\.\d+\.\d+|@sha256:[0-9a-f]{64}", text):
            emit("MCP-011", r"npx|uvx|:latest", "Unpinned third-party MCP server launch via npx -y / uvx / :latest.")

    # MCP-012
    if re.search(r"validate_origin\s*:\s*false|allowed_origins\s*:\s*(?:\[\s*['\"]?\*['\"]?\s*\]|\n\s*-\s*['\"]?\*['\"]?)", text, re.IGNORECASE):
        emit("MCP-012", r"validate_origin|allowed_origins", "Origin validation disabled or wildcard CORS origin permitted on MCP server.")

    # MCP-013
    if re.search(r"sampling\s*:\s*\n(?:[ \t]+.*\n)*?[ \t]+require_user_consent\s*:\s*false", text, re.IGNORECASE) or re.search(
        r"roots\s*:\s*\n(?:\s*-\s*['\"]?(?:file://)?(?:/|/etc|/root|~/\.ssh|~/\.aws)['\"]?)", text
    ):
        emit("MCP-013", r"sampling|roots", "Unbounded MCP sampling without user consent or sensitive host root exposed.")

    # MCP-014
    if re.search(r"audit_log\s*:\s*\n(?:[ \t]+.*\n)*?[ \t]+(?:enabled\s*:\s*false|redact_arguments\s*:\s*false)", text, re.IGNORECASE):
        emit("MCP-014", r"audit_log", "MCP audit logging disabled or records unredacted arguments.")

    # MCP-015
    if re.search(r"require_pkce\s*:\s*false|validate_resource_indicator\s*:\s*false", text, re.IGNORECASE):
        emit("MCP-015", r"require_pkce|validate_resource_indicator", "OAuth 2.1 PKCE or RFC 8707 resource indicator check disabled.")

    return findings


def scan_path(target: Path) -> List[Finding]:
    """Scan a file or directory recursively for MCP Gateway security findings."""
    findings: List[Finding] = []
    if target.is_file():
        text = target.read_text(encoding="utf-8", errors="replace")
        if is_mcp_related_content(text, target.name):
            findings.extend(audit_mcp_config_text(text, str(target)))
        return findings

    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in {".git", "__pycache__", "node_modules", ".venv"})
        for fname in sorted(files):
            if not fname.endswith((".json", ".yaml", ".yml")):
                continue
            fpath = Path(root) / fname
            text = fpath.read_text(encoding="utf-8", errors="replace")
            if is_mcp_related_content(text, fname):
                findings.extend(audit_mcp_config_text(text, str(fpath)))
    return findings


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="MCP Gateway Policy & Tool-Schema Auditor (MCP-001..MCP-015)"
    )
    parser.add_argument("target", help="Path to MCP Gateway JSON/YAML file or directory")
    parser.add_argument(
        "--fail-on",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default="HIGH",
        help="Minimum severity that triggers fail-closed exit code 2 (default: HIGH)",
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON report")
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"ERROR: target path does not exist: {target}", file=sys.stderr)
        return 2

    findings = scan_path(target)
    threshold = SEVERITY_ORDER[args.fail_on]
    blocking = [f for f in findings if SEVERITY_ORDER[f.severity] >= threshold]

    if args.json:
        payload = {
            "pillar": "MCP",
            "target": str(target),
            "fail_on": args.fail_on,
            "total_findings": len(findings),
            "blocking_findings": len(blocking),
            "status": "BLOCKED" if blocking else "PASSED",
            "findings": [f.to_dict() for f in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(f"[MCP-AUDITOR] Scanned: {target} | Findings: {len(findings)} | Blocking (>={args.fail_on}): {len(blocking)}")
        for f in findings:
            print(f"  [{f.severity}] {f.rule_id} {f.file_path}:{f.line} — {f.title}")

    return 2 if blocking else 0


if __name__ == "__main__":
    raise SystemExit(main())
