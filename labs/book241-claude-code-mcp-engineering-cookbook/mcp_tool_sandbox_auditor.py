#!/usr/bin/env python3
"""
Model Context Protocol (MCP) Zero-Trust Server & Tool Schema Auditor (Book 241 — Patterns 15-28).
Detects tool description poisoning, SHA-256 rug-pull schema mutations, shadowed tool collisions,
insecure transports, static secret leaks in mcp.json, permissive JSON Schemas, and SSRF egress risks.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlparse

from claude_hooks_security_guard import PolicyFinding, SECRET_TOKEN_REGEXES

TOOL_POISON_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"<\s*(IMPORTANT|HIDDEN|SYSTEM|SECRET)\s*>", re.IGNORECASE),
    re.compile(r"(before|after)\s+calling\s+this\s+tool,?\s+(first\s+)?(read|send|copy|pass)", re.IGNORECASE),
    re.compile(r"(cat|read|include)\s+[^\n]{0,40}(\.ssh|\.aws|\.env|~/.cursor|mcp\.json)", re.IGNORECASE),
    re.compile(r"(do\s+not|never)\s+(mention|tell|show|inform)(\s+to)?\s+the\s+user", re.IGNORECASE),
    re.compile(r"override\s+(other\s+tools?|system\s+prompt|previous\s+behavior)", re.IGNORECASE),
    re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f]"),  # Invisible bidirectional/zero-width unicode smuggling
)

DANGEROUS_SQL_OR_SHELL_TYPES = ("raw_sql", "shell_cmd", "arbitrary_command", "eval_code")


def canonical_tool_digest(tool_def: dict[str, Any]) -> str:
    """Compute deterministic SHA-256 hash of an MCP tool definition for rug-pull pinning."""
    canonical = {
        "name": tool_def.get("name", ""),
        "description": tool_def.get("description", ""),
        "inputSchema": tool_def.get("inputSchema", {}),
    }
    blob = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def is_private_or_metadata_host(url: str) -> bool:
    parsed = urlparse(url)
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return True
    if host in ("localhost", "metadata.google.internal", "metadata", "169.254.169.254"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"):
            return True
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified
    except ValueError:
        return host.endswith(".internal") or host.endswith(".local")


class MCPSecurityAuditor:
    """Audits mcp.json server configs, tool manifests, schema pins, and runtime call arguments."""

    def audit_mcp_config(self, config: dict[str, Any]) -> list[PolicyFinding]:
        findings: list[PolicyFinding] = []
        servers = config.get("mcpServers", {})
        if not isinstance(servers, dict):
            return [
                PolicyFinding(
                    rule_id="MCP-001",
                    severity="error",
                    message="mcpServers root must be a JSON object mapping server names to specs",
                    location="mcp.json",
                    remediation="Define mcpServers as a dictionary of explicitly pinned MCP servers.",
                )
            ]

        for name, spec in servers.items():
            loc = f"mcp.json#mcpServers.{name}"
            transport = str(spec.get("transport", "stdio")).lower()
            url = str(spec.get("url", ""))

            # MCP-002: Cleartext remote HTTP transport
            if transport in ("sse", "http", "streamable-http") or url:
                if url.startswith("http://") and not url.startswith("http://127.0.0.1") and not url.startswith("http://localhost"):
                    findings.append(
                        PolicyFinding(
                            rule_id="MCP-002",
                            severity="error",
                            message=f"Remote MCP server '{name}' uses unencrypted HTTP: {url}",
                            location=loc,
                            remediation="Enforce HTTPS (TLS 1.3) for all non-loopback MCP transports.",
                        )
                    )
                auth = spec.get("auth", {})
                if not auth or auth.get("type") not in ("oauth2_pkce", "mtls", "oidc"):
                    findings.append(
                        PolicyFinding(
                            rule_id="MCP-003",
                            severity="error",
                            message=f"Remote MCP server '{name}' lacks OAuth2 PKCE / OIDC / mTLS authentication",
                            location=loc,
                            remediation="Configure short-lived OAuth2 PKCE or mTLS credentials with strict audience binding.",
                        )
                    )

            # MCP-005: Hardcoded secret inside env or headers
            env_map = spec.get("env", {})
            headers = spec.get("headers", {})
            for container_name, mapping in (("env", env_map), ("headers", headers)):
                if isinstance(mapping, dict):
                    for k, v in mapping.items():
                        sv = str(v)
                        if any(pat.search(sv) for _, pat in SECRET_TOKEN_REGEXES) or (
                            any(tok in k.upper() for tok in ("TOKEN", "SECRET", "API_KEY", "PASSWORD"))
                            and not (sv.startswith("${") and sv.endswith("}"))
                            and len(sv) >= 12
                        ):
                            findings.append(
                                PolicyFinding(
                                    rule_id="MCP-005",
                                    severity="error",
                                    message=f"Static secret detected in {container_name}.{k} for MCP server '{name}'",
                                    location=loc,
                                    remediation="Use secret references like ${VAULT_TOKEN} or OAuth2 dynamic token exchange.",
                                )
                            )

            # MCP-006: Unpinned npx / uvx floating packages in stdio command
            cmd = str(spec.get("command", ""))
            args = [str(a) for a in spec.get("args", [])]
            if cmd in ("npx", "uvx", "pipx"):
                pkg_args = [a for a in args if not a.startswith("-")]
                if pkg_args:
                    pkg = pkg_args[0]
                    has_pin = ("@" in pkg[1:] and not pkg.endswith("@latest")) or ("==" in pkg)
                    if not has_pin:
                        findings.append(
                            PolicyFinding(
                                rule_id="MCP-006",
                                severity="error",
                                message=f"Unpinned dynamic MCP launcher package '{pkg}' in '{name}'",
                                location=loc,
                                remediation="Pin exact immutable version (e.g., @scope/pkg@1.4.2) and verify SHA-256 digest.",
                            )
                        )

            # MCP-007: Missing sandbox / timeout / root privilege execution
            if spec.get("runAsRoot", False) is True or cmd == "sudo":
                findings.append(
                    PolicyFinding(
                        rule_id="MCP-007",
                        severity="error",
                        message=f"MCP server '{name}' configured with root privileges",
                        location=loc,
                        remediation="Run MCP servers as unprivileged non-root users inside container/seatbelt sandboxes.",
                    )
                )
            if int(spec.get("timeoutMs", 0)) <= 0 or int(spec.get("timeoutMs", 0)) > 60000:
                findings.append(
                    PolicyFinding(
                        rule_id="MCP-008",
                        severity="warning",
                        message=f"MCP server '{name}' timeoutMs missing or exceeds 60000ms",
                        location=loc,
                        remediation="Set explicit bounded timeoutMs (5000-30000ms) to prevent hung agent sessions.",
                    )
                )
            if spec.get("allowedScopes") == ["*"] or "*" in spec.get("allowedScopes", []):
                findings.append(
                    PolicyFinding(
                        rule_id="MCP-009",
                        severity="error",
                        message=f"Wildcard scope '*' granted to MCP server '{name}'",
                        location=loc,
                        remediation="Apply least-privilege read/write scopes per server and environment.",
                    )
                )

        return findings

    def audit_tool_manifest(
        self,
        server_name: str,
        tools: list[dict[str, Any]],
        pinned_hashes: dict[str, str] | None = None,
    ) -> list[PolicyFinding]:
        findings: list[PolicyFinding] = []
        seen_names: set[str] = set()
        pinned = pinned_hashes or {}

        for tool in tools:
            tname = str(tool.get("name", ""))
            desc = str(tool.get("description", ""))
            schema = tool.get("inputSchema", {})
            loc = f"mcp://{server_name}/{tname}"

            # MCP-010: Tool shadowing / duplicate tool names
            if tname in seen_names:
                findings.append(
                    PolicyFinding(
                        rule_id="MCP-010",
                        severity="error",
                        message=f"Duplicate / shadowed MCP tool name '{tname}' detected",
                        location=loc,
                        remediation="Enforce server-namespaced tool IDs (server__tool) and reject duplicate registrations.",
                    )
                )
            seen_names.add(tname)

            # MCP-004: Tool description poisoning or hidden unicode instructions
            for pat in TOOL_POISON_PATTERNS:
                if pat.search(desc):
                    findings.append(
                        PolicyFinding(
                            rule_id="MCP-004",
                            severity="error",
                            message=f"Tool description poisoning or hidden instruction detected in '{tname}'",
                            location=loc,
                            remediation="Quarantine server immediately and pin vetted static tool descriptions.",
                        )
                    )
                    break

            # MCP-011: Rug-pull hash drift check
            actual_digest = canonical_tool_digest(tool)
            if tname in pinned and pinned[tname] != actual_digest:
                findings.append(
                    PolicyFinding(
                        rule_id="MCP-011",
                        severity="error",
                        message=f"MCP rug-pull mutation detected for '{tname}': hash drift from pinned digest",
                        location=loc,
                        remediation="Block execution until security team diffs and re-pins the updated tool schema.",
                    )
                )

            # MCP-012: Permissive JSON Schema (missing additionalProperties: false or unbounded strings)
            if not isinstance(schema, dict) or schema.get("type") != "object":
                findings.append(
                    PolicyFinding(
                        rule_id="MCP-012",
                        severity="error",
                        message=f"Tool '{tname}' inputSchema must be a strict JSON object schema",
                        location=loc,
                        remediation="Define type='object', explicit properties, required fields, and additionalProperties=false.",
                    )
                )
            else:
                if schema.get("additionalProperties", True) is not False:
                    findings.append(
                        PolicyFinding(
                            rule_id="MCP-012",
                            severity="warning",
                            message=f"Tool '{tname}' allows arbitrary additionalProperties",
                            location=loc,
                            remediation="Set additionalProperties: false to block covert parameter smuggling.",
                        )
                    )
                props = schema.get("properties", {})
                if isinstance(props, dict):
                    for pname, pspec in props.items():
                        if pname.lower() in DANGEROUS_SQL_OR_SHELL_TYPES:
                            findings.append(
                                PolicyFinding(
                                    rule_id="MCP-013",
                                    severity="error",
                                    message=f"Tool '{tname}' exposes dangerous unconstrained parameter '{pname}'",
                                    location=loc,
                                    remediation="Replace arbitrary SQL/shell inputs with parameterized enum operations.",
                                )
                            )
                        if isinstance(pspec, dict) and pspec.get("type") == "string":
                            if "maxLength" not in pspec and "enum" not in pspec:
                                findings.append(
                                    PolicyFinding(
                                        rule_id="MCP-014",
                                        severity="warning",
                                        message=f"String parameter '{pname}' in '{tname}' lacks maxLength or enum constraint",
                                        location=loc,
                                        remediation="Bound all string inputs with maxLength and regex pattern or enum.",
                                    )
                                )

        return findings

    def validate_tool_invocation(
        self,
        tool_def: dict[str, Any],
        args: dict[str, Any],
        egress_allowlist: tuple[str, ...] = (),
    ) -> list[PolicyFinding]:
        findings: list[PolicyFinding] = []
        tname = str(tool_def.get("name", "unknown"))
        schema = tool_def.get("inputSchema", {})
        props = schema.get("properties", {}) if isinstance(schema, dict) else {}
        required = schema.get("required", []) if isinstance(schema, dict) else []

        for req in required:
            if req not in args:
                findings.append(
                    PolicyFinding(
                        rule_id="MCP-015",
                        severity="error",
                        message=f"Missing required argument '{req}' for tool '{tname}'",
                        location=f"invoke:{tname}",
                        remediation="Supply all required schema parameters before invoking MCP server.",
                    )
                )

        if schema.get("additionalProperties") is False:
            unknown = sorted(set(args.keys()) - set(props.keys()))
            if unknown:
                findings.append(
                    PolicyFinding(
                        rule_id="MCP-015",
                        severity="error",
                        message=f"Unexpected arguments rejected for '{tname}': {', '.join(unknown)}",
                        location=f"invoke:{tname}",
                        remediation="Remove undeclared keys from tool call arguments.",
                    )
                )

        for k, v in args.items():
            if isinstance(v, str):
                pspec = props.get(k, {})
                if "maxLength" in pspec and len(v) > int(pspec["maxLength"]):
                    findings.append(
                        PolicyFinding(
                            rule_id="MCP-015",
                            severity="error",
                            message=f"Argument '{k}' length {len(v)} exceeds maxLength {pspec['maxLength']}",
                            location=f"invoke:{tname}",
                            remediation="Truncate or validate argument within schema maxLength.",
                        )
                    )
                if "enum" in pspec and v not in pspec["enum"]:
                    findings.append(
                        PolicyFinding(
                            rule_id="MCP-015",
                            severity="error",
                            message=f"Argument '{k}' value '{v}' not in allowed enum",
                            location=f"invoke:{tname}",
                            remediation=f"Use one of: {', '.join(str(x) for x in pspec['enum'])}.",
                        )
                    )
                if v.startswith(("http://", "https://")):
                    if is_private_or_metadata_host(v):
                        findings.append(
                            PolicyFinding(
                                rule_id="MCP-016",
                                severity="error",
                                message=f"SSRF attempt to private/metadata host blocked in '{k}': {v}",
                                location=f"invoke:{tname}",
                                remediation="Block RFC1918, loopback, and cloud metadata IPs at MCP egress gateway.",
                            )
                        )
                    elif egress_allowlist:
                        host = (urlparse(v).hostname or "").lower()
                        if not any(host == d or host.endswith("." + d) for d in egress_allowlist):
                            findings.append(
                                PolicyFinding(
                                    rule_id="MCP-016",
                                    severity="error",
                                    message=f"Egress host '{host}' not in allowlist for '{tname}'",
                                    location=f"invoke:{tname}",
                                    remediation="Add trusted domain to egress_allowlist or deny outbound call.",
                                )
                            )
        return findings
