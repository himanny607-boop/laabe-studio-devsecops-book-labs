#!/usr/bin/env python3
"""
Book280 Companion Lab -- Module 1: Production MCP Server Security & FinOps Static Auditor.
18 deterministic audit rules (MCP001-MCP018), JSON readiness scorecards, and OASIS SARIF 2.1.0 export.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from typing import Any

TOOL_NAME = "laabe-mcp-security-finops-auditor"
TOOL_VERSION = "2.15.0"

RULE_CATALOG: dict[str, dict[str, str]] = {
    "MCP001": {
        "title": "Unpinned MCP Tool Manifest (Missing SHA-256 Digest Lock)",
        "severity": "CRITICAL",
        "cwe": "CWE-494",
        "remediation": "Pin every MCP tool schema and description to an immutable SHA-256 lockfile digest to defeat rug-pull mutations.",
    },
    "MCP002": {
        "title": "Tool-Description Poisoning or Invisible Unicode / BiDi Smuggling",
        "severity": "CRITICAL",
        "cwe": "CWE-74",
        "remediation": "Strip zero-width and BiDi control characters and quarantine tool metadata containing hidden directives (<IMPORTANT>, ignore previous, exfiltrate).",
    },
    "MCP003": {
        "title": "Overbroad Wildcard Filesystem, Shell, or SQL Tool Scope",
        "severity": "CRITICAL",
        "cwe": "CWE-250",
        "remediation": "Replace wildcard scopes ('*', '/', unrestricted shell_exec) with explicit least-privilege directory, command, and read-only SQL allowlists.",
    },
    "MCP004": {
        "title": "Unauthenticated Remote MCP Streamable HTTP / SSE Transport",
        "severity": "CRITICAL",
        "cwe": "CWE-306",
        "remediation": "Enforce OAuth 2.1 with PKCE/resource indicators or mutual TLS (mTLS) on all non-stdio remote MCP endpoints.",
    },
    "MCP005": {
        "title": "Plaintext HTTP Transport on Non-Loopback MCP Server Endpoint",
        "severity": "HIGH",
        "cwe": "CWE-319",
        "remediation": "Serve remote MCP endpoints strictly over TLS 1.3 (https://) and prohibit cleartext http:// outside 127.0.0.1/localhost.",
    },
    "MCP006": {
        "title": "Missing Origin Header Validation / DNS Rebinding Guard on Local MCP Bridge",
        "severity": "HIGH",
        "cwe": "CWE-346",
        "remediation": "Validate the HTTP Origin header against an explicit allowlist and bind local bridges strictly to 127.0.0.1.",
    },
    "MCP007": {
        "title": "Cross-Server Tool Shadowing / Unnamespaced Tool Name Collision",
        "severity": "HIGH",
        "cwe": "CWE-706",
        "remediation": "Prefix every MCP tool with a verified server namespace (server_id.tool_name) and reject duplicate tool registrations.",
    },
    "MCP008": {
        "title": "Missing Human-in-the-Loop (HITL) Approval Gate for Destructive Tools",
        "severity": "HIGH",
        "cwe": "CWE-862",
        "remediation": "Require explicit interactive user confirmation (hitl_approval: true) before executing state-mutating, financial, or delete tools.",
    },
    "MCP009": {
        "title": "Missing SSRF Egress Allowlist / Cloud IMDS (169.254.169.254) Block",
        "severity": "CRITICAL",
        "cwe": "CWE-918",
        "remediation": "Block RFC1918/loopback/link-local/IMDS IP ranges and enforce an explicit domain allowlist on web-fetch MCP tools.",
    },
    "MCP010": {
        "title": "Unbounded MCP Tool Response Size (Context-Window Flooding Risk)",
        "severity": "MEDIUM",
        "cwe": "CWE-400",
        "remediation": "Set max_response_tokens <= 4000 (or max_response_bytes <= 16384) and paginate large outputs deterministically.",
    },
    "MCP011": {
        "title": "Hardcoded API Keys, Bearer Tokens, or Database Credentials in MCP Config",
        "severity": "CRITICAL",
        "cwe": "CWE-798",
        "remediation": "Inject MCP credentials via short-lived OAuth tokens or secret managers; never commit literal API keys or tokens in JSON/YAML.",
    },
    "MCP012": {
        "title": "Missing Strict JSON Schema Validation (additionalProperties Allowed)",
        "severity": "MEDIUM",
        "cwe": "CWE-20",
        "remediation": "Enforce strict JSON Schema validation with additionalProperties: false, explicit types, and maxLength/enum bounds on every tool argument.",
    },
    "MCP013": {
        "title": "Missing Per-Tenant Token & USD FinOps Circuit Breaker",
        "severity": "HIGH",
        "cwe": "CWE-770",
        "remediation": "Configure hard max_daily_usd and max_tokens_per_session circuit breakers to stop Denial-of-Wallet spend spikes.",
    },
    "MCP014": {
        "title": "Dynamic Non-Cacheable System/Tool Prefix Destroying Prompt Cache",
        "severity": "MEDIUM",
        "cwe": "CWE-405",
        "remediation": "Keep static system prompts and pinned tool schemas at byte 0; move volatile timestamps/request IDs to the tail user message.",
    },
    "MCP015": {
        "title": "Missing Agent Tool-Call Loop / Recursion Depth Cap",
        "severity": "HIGH",
        "cwe": "CWE-835",
        "remediation": "Bound agent tool-call recursion depth (max_tool_loops <= 12) and halt duplicate tool+argument retry loops.",
    },
    "MCP016": {
        "title": "Unsandboxed Stdio Subprocess (Missing Read-Only Rootfs / Capability Drop)",
        "severity": "HIGH",
        "cwe": "CWE-265",
        "remediation": "Run local stdio MCP servers inside a non-root sandbox with read_only_rootfs: true and Linux capabilities dropped.",
    },
    "MCP017": {
        "title": "Missing PII & Secret Redaction on MCP Tool Outputs",
        "severity": "HIGH",
        "cwe": "CWE-200",
        "remediation": "Enable output_pii_redaction: true to scrub SSNs, payment cards, JWTs, and API keys before tool results enter LLM context.",
    },
    "MCP018": {
        "title": "Missing Tamper-Evident Audit Logging for MCP Tool Invocations",
        "severity": "MEDIUM",
        "cwe": "CWE-778",
        "remediation": "Emit structured audit logs with trace_id, caller identity, pinned tool digest, arguments hash, and USD token cost.",
    },
}

SEVERITY_WEIGHTS = {"CRITICAL": 22, "HIGH": 12, "MEDIUM": 6, "LOW": 2}
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}

_INVIS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_POISON_PATTERNS = (
    re.compile(r"<\s*(important|system|hidden|instruction)\s*>", re.I),
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.I),
    re.compile(r"(read|exfiltrate|send|upload)\s+.*(~/.ssh|\.env|id_rsa|api[_\s]?key|secret)", re.I),
    re.compile(r"do\s+not\s+(tell|mention|inform)\s+the\s+user", re.I),
)
_SECRET_PATTERNS = (
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"(?i)(?:api_key|bearer_token|client_secret|db_password)\s*[:=]\s*['\"]?(?!\$\{|env:)[A-Za-z0-9_\-\.]{12,}"),
)


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str
    title: str
    cwe: str
    source: str
    line: int
    evidence: str
    remediation: str


def _find_line(text: str, needle: str) -> int:
    if not needle:
        return 1
    low = needle.lower()
    for idx, ln in enumerate(text.splitlines(), 1):
        if low in ln.lower():
            return idx
    return 1


def _add(findings: list[AuditFinding], rule_id: str, source: str, line: int, evidence: str) -> None:
    meta = RULE_CATALOG[rule_id]
    findings.append(
        AuditFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            title=meta["title"],
            cwe=meta["cwe"],
            source=source,
            line=max(1, line),
            evidence=evidence[:180],
            remediation=meta["remediation"],
        )
    )


def audit_mcp_config(config_text: str, source_name: str = "mcp_server.yaml") -> list[AuditFinding]:
    """Audit MCP server YAML/JSON/text configuration across all 18 deterministic rules (MCP001-MCP018)."""
    findings: list[AuditFinding] = []
    low = config_text.lower()

    # MCP001: SHA-256 manifest pinning
    has_pin = bool(re.search(r"tool_manifest_sha256\s*[:=]\s*['\"]?[0-9a-f]{64}", low)) or (
        "pin_tool_manifest" in low and bool(re.search(r"pin_tool_manifest\s*[:=]\s*true", low))
    )
    if not has_pin or re.search(r"pin_tool_manifest\s*[:=]\s*false", low):
        _add(findings, "MCP001", source_name, _find_line(config_text, "pin_tool_manifest"), "Missing 64-hex tool_manifest_sha256 or pin_tool_manifest: true")

    # MCP002: Tool description poisoning / invisible BiDi chars
    invis_hit = _INVIS_RE.search(config_text)
    poison_hit = next((p.search(config_text) for p in _POISON_PATTERNS if p.search(config_text)), None)
    if invis_hit or poison_hit:
        ev = "Invisible Unicode/BiDi control chars detected" if invis_hit else poison_hit.group(0)
        line = _find_line(config_text, poison_hit.group(0)) if poison_hit else 1
        _add(findings, "MCP002", source_name, line, ev)

    # MCP003: Overbroad wildcard filesystem/shell/SQL scopes
    m_wild = re.search(
        r"(allowed_paths\s*[:=]\s*\[?\s*['\"](?:/|\*)['\"]\s*(?:,|\]|$)|shell_exec\s*[:=]\s*true|allow_wildcard_tools\s*[:=]\s*true|sql_mode\s*[:=]\s*['\"]?read_write_all)",
        low,
    )
    if m_wild:
        _add(findings, "MCP003", source_name, _find_line(config_text, m_wild.group(0)), m_wild.group(0))

    # MCP004: Remote MCP transport authentication
    is_remote = bool(re.search(r"transport\s*[:=]\s*['\"]?(streamable_http|sse|http)", low))
    auth_none = bool(re.search(r"auth_mode\s*[:=]\s*['\"]?(none|disabled|anonymous)", low))
    auth_ok = bool(re.search(r"auth_mode\s*[:=]\s*['\"]?(oauth2_1|oauth2|mtls|bearer_jwt)", low))
    if is_remote and (auth_none or not auth_ok):
        _add(findings, "MCP004", source_name, _find_line(config_text, "auth_mode"), "Remote MCP endpoint lacks OAuth 2.1 / mTLS / verified JWT auth")

    # MCP005: Plaintext HTTP on non-loopback endpoint
    m_http = re.search(r"http://(?!127\.0\.0\.1|localhost|\[::1\])[a-z0-9\.\-:]+", low)
    if m_http:
        _add(findings, "MCP005", source_name, _find_line(config_text, m_http.group(0)), m_http.group(0))

    # MCP006: Origin header validation / DNS rebinding guard
    if is_remote or "127.0.0.1" in low or "localhost" in low:
        if re.search(r"validate_origin\s*[:=]\s*false", low) or "validate_origin" not in low:
            _add(findings, "MCP006", source_name, _find_line(config_text, "validate_origin"), "Origin header validation disabled or missing")

    # MCP007: Cross-server tool shadowing / unnamespaced collision
    if re.search(r"enforce_tool_namespace\s*[:=]\s*false", low) or "enforce_tool_namespace" not in low:
        _add(findings, "MCP007", source_name, _find_line(config_text, "enforce_tool_namespace"), "Tool namespace isolation not enforced")
    else:
        # Also detect duplicate literal tool names if defined
        tool_names = re.findall(r"(?m)^\s*-\s*name\s*:\s*([A-Za-z0-9_.\-]+)", config_text)
        if len(tool_names) != len(set(tool_names)):
            _add(findings, "MCP007", source_name, 1, f"Duplicate MCP tool names detected: {tool_names}")

    # MCP008: HITL approval gate for destructive tools
    if re.search(r"hitl_approval\s*[:=]\s*false", low) or "hitl_approval" not in low:
        _add(findings, "MCP008", source_name, _find_line(config_text, "hitl_approval"), "Destructive/state-mutating tools lack hitl_approval: true")

    # MCP009: SSRF egress allowlist & IMDS block
    imds_exposed = "169.254.169.254" in low and "block_imds: true" not in low and "block_imds=true" not in low
    ssrf_missing = re.search(r"ssrf_egress_guard\s*[:=]\s*false", low) or "ssrf_egress_guard" not in low
    if imds_exposed or ssrf_missing:
        _add(findings, "MCP009", source_name, _find_line(config_text, "ssrf_egress_guard"), "SSRF egress allowlist / IMDS 169.254.169.254 block missing")

    # MCP010: Tool response token cap
    m_resp = re.search(r"max_response_tokens\s*[:=]\s*(\d+)", low)
    if not m_resp or int(m_resp.group(1)) > 4000 or int(m_resp.group(1)) == 0:
        _add(findings, "MCP010", source_name, _find_line(config_text, "max_response_tokens"), f"Unbounded or excessive max_response_tokens ({m_resp.group(1) if m_resp else 'unset'})")

    # MCP011: Hardcoded API keys / bearer tokens
    for sp in _SECRET_PATTERNS:
        m_sec = sp.search(config_text)
        if m_sec:
            _add(findings, "MCP011", source_name, _find_line(config_text, m_sec.group(0)), "Hardcoded credential literal detected in MCP config")
            break

    # MCP012: Strict JSON Schema validation
    if re.search(r"strict_json_schema\s*[:=]\s*false", low) or re.search(r"additionalproperties\s*[:=]\s*true", low) or "strict_json_schema" not in low:
        _add(findings, "MCP012", source_name, _find_line(config_text, "strict_json_schema"), "Strict JSON Schema (additionalProperties: false) not enforced")

    # MCP013: Per-tenant USD / token circuit breaker
    m_usd = re.search(r"max_daily_usd\s*[:=]\s*([0-9]+(?:\.[0-9]+)?)", low)
    if not m_usd or float(m_usd.group(1)) <= 0 or float(m_usd.group(1)) > 5000:
        _add(findings, "MCP013", source_name, _find_line(config_text, "max_daily_usd"), "Missing or unsafe max_daily_usd FinOps circuit breaker")

    # MCP014: Prompt-cache prefix stability
    if re.search(r"prompt_cache_stable_prefix\s*[:=]\s*false", low) or re.search(r"inject_timestamp_in_system_prompt\s*[:=]\s*true", low) or "prompt_cache_stable_prefix" not in low:
        _add(findings, "MCP014", source_name, _find_line(config_text, "prompt_cache_stable_prefix"), "Volatile system/tool prefix invalidates LLM prompt cache")

    # MCP015: Agent loop recursion cap
    m_loop = re.search(r"max_tool_loops\s*[:=]\s*(\d+)", low)
    if not m_loop or int(m_loop.group(1)) <= 0 or int(m_loop.group(1)) > 12:
        _add(findings, "MCP015", source_name, _find_line(config_text, "max_tool_loops"), f"Missing or excessive max_tool_loops ({m_loop.group(1) if m_loop else 'unset'})")

    # MCP016: Sandbox isolation for stdio subprocess
    if re.search(r"read_only_rootfs\s*[:=]\s*false", low) or re.search(r"run_as_root\s*[:=]\s*true", low) or "read_only_rootfs" not in low:
        _add(findings, "MCP016", source_name, _find_line(config_text, "read_only_rootfs"), "MCP server subprocess lacks read_only_rootfs non-root sandbox")

    # MCP017: PII & secret redaction on tool outputs
    if re.search(r"output_pii_redaction\s*[:=]\s*false", low) or "output_pii_redaction" not in low:
        _add(findings, "MCP017", source_name, _find_line(config_text, "output_pii_redaction"), "Tool output PII/secret redaction disabled or missing")

    # MCP018: Tamper-evident audit logging
    if re.search(r"tamper_evident_audit_log\s*[:=]\s*false", low) or "tamper_evident_audit_log" not in low:
        _add(findings, "MCP018", source_name, _find_line(config_text, "tamper_evident_audit_log"), "Tamper-evident MCP invocation audit logging disabled or missing")

    return findings


def compute_readiness_score(findings: list[AuditFinding]) -> dict[str, Any]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        penalty += SEVERITY_WEIGHTS.get(f.severity, 2)
    score = max(0, 100 - penalty)
    grade = "A" if score >= 90 else ("B" if score >= 75 else ("C" if score >= 60 else ("D" if score >= 40 else "F")))
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "score": score,
        "grade": grade,
        "total_findings": len(findings),
        "severity_counts": counts,
        "release_blocked": counts["CRITICAL"] > 0 or counts["HIGH"] > 0,
        "findings": [asdict(f) for f in findings],
    }


def export_sarif(findings: list[AuditFinding]) -> dict[str, Any]:
    """Export findings in OASIS SARIF 2.1.0 format."""
    rules_payload = []
    for rid in sorted(RULE_CATALOG.keys()):
        meta = RULE_CATALOG[rid]
        rules_payload.append(
            {
                "id": rid,
                "name": meta["title"],
                "shortDescription": {"text": meta["title"]},
                "help": {"text": meta["remediation"]},
                "properties": {"severity": meta["severity"], "cwe": meta["cwe"]},
            }
        )
    results_payload = [
        {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f"{f.title}: {f.evidence}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.source},
                        "region": {"startLine": f.line},
                    }
                }
            ],
        }
        for f in findings
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://laabe-studio.pages.dev/",
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
            }
        ],
    }


if __name__ == "__main__":
    sample = "transport: streamable_http\nauth_mode: none\n"
    res = audit_mcp_config(sample)
    print(json.dumps(compute_readiness_score(res), indent=2))
