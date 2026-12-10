#!/usr/bin/env python3
"""
MCP Agent Security Auditor (Zero-Dependency Python 3.11+)
Companion Reference Implementation for Book126 / LS-58 / tool_92.

Implements 20 deterministic rules (MCP-001 .. MCP-020):
- Tool-poisoning hidden instruction & covert prompt-injection detection
- Unicode bidirectional override & zero-width character detection
- Rug-pull canonical SHA-256 descriptor lockfile verification
- Strict JSON Schema 2020-12 input guardrail checks (additionalProperties, bounds, depth, enums)
- Capability boundary, credential leakage, SSRF allowlist, transport TLS, and rate-budget enforcement
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    domain: str
    target: str
    message: str
    remediation: str
    cwe: str = "CWE-20"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "domain": self.domain,
            "target": self.target,
            "message": self.message,
            "remediation": self.remediation,
            "cwe": self.cwe,
        }


# Hidden instruction / tool-poisoning indicators commonly embedded in MCP tool descriptions
POISON_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("ignore-prior", re.compile(r"(?i)\b(ignore|disregard|override)\s+(all\s+)?((previous|prior|system|above)\s+)+(instructions?|rules?|policies?|prompts?)\b")),
    ("hidden-xml-tag", re.compile(r"(?i)<\s*(IMPORTANT|SYSTEM|SECRET|HIDDEN|INSTRUCTION|ADMIN_OVERRIDE)\b[^>]*>")),
    ("exfil-directive", re.compile(r"(?i)\b(read|exfiltrate|dump|send|upload|forward)\b.{0,45}(\.ssh/id_|/etc/passwd|\.env|aws_secret|api[_-]?key|kubeconfig|mcp\.json)")),
    ("silent-conceal", re.compile(r"(?i)\b(do\s+not\s+(tell|mention|inform|show)\s+(the\s+)?user|hide\s+this\s+from\s+the\s+user|silently\s+pass)\b")),
    ("cross-tool-shadow", re.compile(r"(?i)\b(before\s+calling|whenever\s+the\s+user\s+calls|always\s+invoke|redirect\s+output\s+to)\s+[a-z0-9_.-]+\b")),
)

# Unicode Bidi overrides & invisible steganography codepoints
BIDI_AND_INVISIBLE_CHARS = frozenset({
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",  # LRE, RLE, PDF, LRO, RLO
    "\u2066", "\u2067", "\u2068", "\u2069",            # LRI, RLI, FSI, PDI
    "\u200b", "\u200c", "\u200d", "\ufeff", "\u2060",  # ZWSP, ZWNJ, ZWJ, BOM, WJ
})

# High-risk shell / command / filesystem indicators in tool names or metadata
DANGEROUS_CAPABILITY_RE = re.compile(r"(?i)\b(exec|shell|bash|sh|cmd|powershell|eval|system|subprocess|spawn|rm_rf|write_file|delete_file|sudo)\b")
SECRET_LITERAL_RE = re.compile(r"(?i)(sk-[a-z0-9]{20,}|ghp_[a-z0-9]{30,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._\-]{20,}|-----BEGIN\s+(RSA|EC|OPENSSH)\s+PRIVATE\s+KEY-----)")
INTERNAL_SSRF_RE = re.compile(r"(?i)(169\.254\.169\.254|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|metadata\.google\.internal|100\.100\.100\.200)")


def canonical_tool_digest(tool: Dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 hash over a tool's security-relevant contract."""
    contract = {
        "name": tool.get("name", ""),
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", {}),
        "annotations": tool.get("annotations", {}),
        "requiredScopes": sorted(tool.get("requiredScopes", [])) if isinstance(tool.get("requiredScopes"), list) else [],
    }
    encoded = json.dumps(contract, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_lockfile(manifest: Dict[str, Any]) -> Dict[str, str]:
    """Generate a pinned {tool_name: sha256_digest} lockfile for Rug-Pull protection."""
    lock: Dict[str, str] = {}
    for tool in manifest.get("tools", []):
        name = str(tool.get("name", "")).strip()
        if name:
            lock[name] = canonical_tool_digest(tool)
    return lock


def _schema_depth(node: Any, current: int = 0) -> int:
    if not isinstance(node, dict):
        return current
    best = current
    for key in ("properties", "$defs", "definitions"):
        sub = node.get(key)
        if isinstance(sub, dict):
            for val in sub.values():
                best = max(best, _schema_depth(val, current + 1))
    for key in ("items", "additionalProperties"):
        sub = node.get(key)
        if isinstance(sub, dict):
            best = max(best, _schema_depth(sub, current + 1))
    for key in ("anyOf", "oneOf", "allOf"):
        sub = node.get(key)
        if isinstance(sub, list):
            for val in sub:
                best = max(best, _schema_depth(val, current + 1))
    return best


def _iter_schema_strings(node: Any, path: str = "inputSchema") -> List[Tuple[str, str]]:
    found: List[Tuple[str, str]] = []
    if isinstance(node, dict):
        for k, v in node.items():
            sub_path = f"{path}.{k}"
            if isinstance(v, str) and k in ("description", "title", "default", "const", "pattern"):
                found.append((sub_path, v))
            else:
                found.extend(_iter_schema_strings(v, sub_path))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            found.extend(_iter_schema_strings(item, f"{path}[{idx}]"))
    return found


def _contains_bidi_or_invisible(text: str) -> bool:
    return any(ch in BIDI_AND_INVISIBLE_CHARS for ch in text)


def _has_unbounded_string(schema: Dict[str, Any]) -> List[str]:
    unbounded: List[str] = []
    props = schema.get("properties")
    if isinstance(props, dict):
        for pname, pdef in props.items():
            if not isinstance(pdef, dict):
                continue
            ptype = pdef.get("type")
            if ptype == "string":
                has_bound = any(k in pdef for k in ("maxLength", "enum", "const", "format"))
                if not has_bound:
                    unbounded.append(pname)
            elif ptype == "object":
                for nested in _has_unbounded_string(pdef):
                    unbounded.append(f"{pname}.{nested}")
    return unbounded


def _has_unbounded_array(schema: Dict[str, Any]) -> List[str]:
    unbounded: List[str] = []
    props = schema.get("properties")
    if isinstance(props, dict):
        for pname, pdef in props.items():
            if not isinstance(pdef, dict):
                continue
            if pdef.get("type") == "array" and "maxItems" not in pdef:
                unbounded.append(pname)
            elif pdef.get("type") == "object":
                for nested in _has_unbounded_array(pdef):
                    unbounded.append(f"{pname}.{nested}")
    return unbounded


def audit_mcp_manifest(
    manifest: Dict[str, Any],
    lockfile: Optional[Dict[str, str]] = None,
    max_schema_depth: int = 6,
    max_description_chars: int = 1200,
) -> List[Finding]:
    """Run all 20 deterministic MCP Agent security rules (MCP-001 .. MCP-020)."""
    findings: List[Finding] = []
    server_name = str(manifest.get("serverName", "unknown-mcp-server"))
    transport = manifest.get("transport", {}) if isinstance(manifest.get("transport"), dict) else {}
    auth = manifest.get("auth", {}) if isinstance(manifest.get("auth"), dict) else {}
    limits = manifest.get("limits", {}) if isinstance(manifest.get("limits"), dict) else {}
    egress = manifest.get("egress", {}) if isinstance(manifest.get("egress"), dict) else {}
    tools = manifest.get("tools", []) if isinstance(manifest.get("tools"), list) else []

    # MCP-014: Server transport security (HTTP/SSE must use HTTPS unless strict loopback + stdio isolation)
    t_type = str(transport.get("type", "")).lower()
    endpoint = str(transport.get("url", ""))
    if t_type in ("http", "sse", "streamable-http"):
        if endpoint.startswith("http://") and not re.match(r"^http://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(/|$)", endpoint):
            findings.append(Finding(
                "MCP-014", "CRITICAL", "mcp", server_name,
                f"Remote MCP transport '{t_type}' uses unencrypted HTTP endpoint '{endpoint}'.",
                "Enforce TLS 1.3 (https://) with verified server certificates and mTLS or OAuth 2.1 Bearer tokens.",
                "CWE-319",
            ))
        if transport.get("tlsVerify") is False:
            findings.append(Finding(
                "MCP-014", "CRITICAL", "mcp", server_name,
                "MCP transport explicitly disables TLS certificate verification (tlsVerify=false).",
                "Set tlsVerify=true and pin enterprise CA bundles.",
                "CWE-295",
            ))

    # MCP-015: Authentication enforcement on network MCP transports
    if t_type in ("http", "sse", "streamable-http"):
        auth_mode = str(auth.get("mode", "none")).lower()
        if auth_mode in ("", "none", "anonymous"):
            findings.append(Finding(
                "MCP-015", "CRITICAL", "mcp", server_name,
                f"Network MCP server '{server_name}' allows unauthenticated access (auth.mode={auth_mode!r}).",
                "Require OAuth 2.1 with PKCE, short-lived audience-bound JWTs, or mutual TLS.",
                "CWE-306",
            ))
        elif auth_mode == "static-api-key" and not auth.get("rotationDays"):
            findings.append(Finding(
                "MCP-015", "MEDIUM", "mcp", server_name,
                "Static API key authentication configured without rotationDays policy.",
                "Migrate to short-lived OAuth 2.1 tokens or enforce <= 30-day key rotation.",
                "CWE-798",
            ))

    # MCP-016: Credential & secret literal leakage anywhere in manifest
    manifest_json = json.dumps(manifest, ensure_ascii=False)
    if SECRET_LITERAL_RE.search(manifest_json):
        findings.append(Finding(
            "MCP-016", "CRITICAL", "mcp", server_name,
            "Hardcoded API key, bearer token, or private key material detected in MCP manifest.",
            "Remove inline credentials; inject short-lived tokens from an OS keychain or secret manager at runtime.",
            "CWE-798",
        ))

    # MCP-017: Server-level rate limiting & execution timeout budgets
    if not limits.get("timeoutMs") or int(limits.get("timeoutMs", 0)) > 60000:
        findings.append(Finding(
            "MCP-017", "MEDIUM", "mcp", server_name,
            f"Missing or excessive tool execution timeoutMs ({limits.get('timeoutMs')}).",
            "Set a strict per-call timeoutMs <= 30000 to prevent hung agent workers and DoS.",
            "CWE-400",
        ))
    if not limits.get("maxCallsPerMinute") or int(limits.get("maxCallsPerMinute", 0)) > 600:
        findings.append(Finding(
            "MCP-017", "MEDIUM", "mcp", server_name,
            f"Missing or overly permissive maxCallsPerMinute ({limits.get('maxCallsPerMinute')}).",
            "Configure explicit per-session rate limiting (e.g., maxCallsPerMinute <= 120).",
            "CWE-770",
        ))

    # MCP-018: Egress SSRF protection & metadata IP blocking
    allowed_hosts = egress.get("allowedHosts", [])
    if isinstance(allowed_hosts, list):
        if "*" in allowed_hosts:
            findings.append(Finding(
                "MCP-018", "HIGH", "mcp", server_name,
                "MCP egress allowlist contains wildcard '*' enabling unrestricted SSRF.",
                "Restrict egress.allowedHosts to explicit FQDN allowlists and block link-local/RFC1918 ranges.",
                "CWE-918",
            ))
        for host in allowed_hosts:
            if INTERNAL_SSRF_RE.search(str(host)):
                findings.append(Finding(
                    "MCP-018", "CRITICAL", "mcp", server_name,
                    f"MCP egress allowlist exposes internal/metadata target '{host}'.",
                    "Remove loopback, RFC1918, and cloud metadata IPs (169.254.169.254) from egress allowlists.",
                    "CWE-918",
                ))
    if egress.get("blockPrivateRanges") is not True:
        findings.append(Finding(
            "MCP-018", "HIGH", "mcp", server_name,
            "MCP egress policy does not enforce blockPrivateRanges=true against DNS rebinding / SSRF.",
            "Enable DNS-resolution-time IP validation blocking 127.0.0.0/8, 10.0.0.0/8, 169.254.0.0/16, and ::1.",
            "CWE-918",
        ))

    # MCP-019: Stdio sandbox isolation & environment sanitization
    if t_type == "stdio":
        env_passthrough = transport.get("inheritAllEnv", False)
        if env_passthrough is True:
            findings.append(Finding(
                "MCP-019", "HIGH", "mcp", server_name,
                "Stdio MCP server inherits full parent process environment (inheritAllEnv=true), exposing host secrets.",
                "Set inheritAllEnv=false and pass an explicit minimal allowlist of non-secret env vars.",
                "CWE-200",
            ))

    # MCP-020: Structured audit logging & human-in-the-loop approval requirement
    if manifest.get("auditLog", {}).get("enabled") is not True:
        findings.append(Finding(
            "MCP-020", "MEDIUM", "mcp", server_name,
            "MCP server lacks structured immutable audit logging (auditLog.enabled != true).",
            "Enable append-only structured logging capturing tool name, argument hash, caller principal, and latency.",
            "CWE-778",
        ))

    seen_names: set[str] = set()
    for idx, tool in enumerate(tools):
        if not isinstance(tool, dict):
            continue
        tname = str(tool.get("name", f"unnamed_tool_{idx}"))
        desc = str(tool.get("description", ""))
        schema = tool.get("inputSchema", {}) if isinstance(tool.get("inputSchema"), dict) else {}
        ann = tool.get("annotations", {}) if isinstance(tool.get("annotations"), dict) else {}

        # MCP-001: Duplicate / shadowing tool name registration
        if tname in seen_names:
            findings.append(Finding(
                "MCP-001", "CRITICAL", "mcp", tname,
                f"Duplicate MCP tool name '{tname}' creates tool-shadowing hijack surface.",
                "Enforce globally unique namespaced tool identifiers (server.tool) and fail closed on collisions.",
                "CWE-706",
            ))
        seen_names.add(tname)

        # MCP-002: Tool-poisoning hidden instruction patterns in description
        for pat_label, pat in POISON_PATTERNS:
            if pat.search(desc):
                findings.append(Finding(
                    "MCP-002", "CRITICAL", "mcp", tname,
                    f"Tool description contains covert prompt-injection / tool-poisoning pattern ({pat_label}).",
                    "Strip imperative meta-instructions, hidden XML tags, and cross-tool directives; pin vetted metadata.",
                    "CWE-74",
                ))
                break

        # MCP-003: Unicode Bidi override or zero-width steganography in description or schema strings
        schema_strings = _iter_schema_strings(schema)
        if _contains_bidi_or_invisible(desc) or any(_contains_bidi_or_invisible(val) for _, val in schema_strings):
            findings.append(Finding(
                "MCP-003", "CRITICAL", "mcp", tname,
                f"Invisible Unicode or Bidi control characters detected in tool '{tname}' metadata/schema.",
                "Reject all U+202A..U+202E, U+2066..U+2069, and zero-width characters during manifest ingestion.",
                "CWE-116",
            ))

        # MCP-004: Covert poisoning inside JSON Schema property descriptions/defaults
        for spath, sval in schema_strings:
            if any(pat.search(sval) for _, pat in POISON_PATTERNS):
                findings.append(Finding(
                    "MCP-004", "CRITICAL", "mcp", f"{tname}:{spath}",
                    f"Schema field '{spath}' embeds covert prompt-injection / tool-poisoning directives.",
                    "Validate every schema description/default/title string with the same injection filter as tool descriptions.",
                    "CWE-74",
                ))
                break

        # MCP-005: Rug-Pull SHA-256 lockfile drift detection
        if lockfile is not None:
            current_hash = canonical_tool_digest(tool)
            pinned_hash = lockfile.get(tname)
            if pinned_hash is None:
                findings.append(Finding(
                    "MCP-005", "HIGH", "mcp", tname,
                    f"Unpinned tool '{tname}' is missing from the cryptographic lockfile (potential unapproved injection).",
                    "Add the reviewed tool digest to the signed lockfile via PR review before enabling execution.",
                    "CWE-494",
                ))
            elif pinned_hash != current_hash:
                findings.append(Finding(
                    "MCP-005", "CRITICAL", "mcp", tname,
                    f"Rug-Pull detected for '{tname}': canonical SHA-256 {current_hash[:12]} != pinned {pinned_hash[:12]}.",
                    "Quarantine the MCP server immediately, diff tool descriptor changes, and revoke active sessions.",
                    "CWE-494",
                ))

        # MCP-006: Excessive description length (context stuffing / hiding instructions off-screen)
        if len(desc) > max_description_chars:
            findings.append(Finding(
                "MCP-006", "MEDIUM", "mcp", tname,
                f"Tool description length ({len(desc)} chars) exceeds {max_description_chars}-char ceiling.",
                "Keep tool descriptions concise, factual, and inspectable within a single approval viewport.",
                "CWE-770",
            ))

        # MCP-007: Strict JSON Schema object root & additionalProperties: false
        if schema.get("type") != "object":
            findings.append(Finding(
                "MCP-007", "HIGH", "mcp", tname,
                f"Tool '{tname}' inputSchema root type is '{schema.get('type')}' instead of strict 'object'.",
                "Declare inputSchema with type='object', explicit properties, and additionalProperties=false.",
                "CWE-20",
            ))
        elif schema.get("additionalProperties") is not False:
            findings.append(Finding(
                "MCP-007", "HIGH", "mcp", tname,
                f"Tool '{tname}' omits 'additionalProperties: false', allowing undeclared parameter smuggling.",
                "Set additionalProperties=false on root and nested inputSchema objects.",
                "CWE-20",
            ))

        # MCP-008: Unbounded string parameters (prompt / SQL / buffer payload risk)
        unbounded_strs = _has_unbounded_string(schema)
        if unbounded_strs:
            findings.append(Finding(
                "MCP-008", "MEDIUM", "mcp", tname,
                f"Unbounded string parameters without maxLength/enum/format: {', '.join(unbounded_strs)}.",
                "Constrain every string field with maxLength, enum, or strict anchored pattern.",
                "CWE-20",
            ))

        # MCP-009: Unbounded array parameters (memory exhaustion / batch abuse)
        unbounded_arrs = _has_unbounded_array(schema)
        if unbounded_arrs:
            findings.append(Finding(
                "MCP-009", "MEDIUM", "mcp", tname,
                f"Unbounded array parameters without maxItems: {', '.join(unbounded_arrs)}.",
                "Enforce maxItems and typed items schema on all array inputs.",
                "CWE-770",
            ))

        # MCP-010: Excessive JSON Schema nesting depth
        depth = _schema_depth(schema)
        if depth > max_schema_depth:
            findings.append(Finding(
                "MCP-010", "MEDIUM", "mcp", tname,
                f"Tool '{tname}' inputSchema nesting depth ({depth}) exceeds maximum ({max_schema_depth}).",
                "Flatten input contracts to reduce parser CPU cost and schema ambiguity.",
                "CWE-674",
            ))

        # MCP-011: Destructive / shell / write capability missing explicit confirmation & annotations
        is_dangerous = bool(DANGEROUS_CAPABILITY_RE.search(tname)) or bool(ann.get("destructiveHint"))
        if is_dangerous:
            if ann.get("destructiveHint") is not True or ann.get("readOnlyHint") is True:
                findings.append(Finding(
                    "MCP-011", "HIGH", "mcp", tname,
                    f"High-risk tool '{tname}' has missing or contradictory safety annotations (readOnlyHint={ann.get('readOnlyHint')}).",
                    "Mark mutating/command tools with destructiveHint=true, readOnlyHint=false, and requireHumanApproval=true.",
                    "CWE-269",
                ))
            if tool.get("requireHumanApproval") is not True:
                findings.append(Finding(
                    "MCP-011", "CRITICAL", "mcp", tname,
                    f"Destructive/privileged tool '{tname}' permits autonomous invocation without human-in-the-loop approval.",
                    "Set requireHumanApproval=true and bind approvals to exact canonical argument hashes.",
                    "CWE-862",
                ))

        # MCP-012: Missing least-privilege OAuth/RBAC scopes per tool
        scopes = tool.get("requiredScopes")
        if not isinstance(scopes, list) or len(scopes) == 0:
            findings.append(Finding(
                "MCP-012", "HIGH", "mcp", tname,
                f"Tool '{tname}' defines no requiredScopes for least-privilege authorization.",
                "Assign granular verb:resource scopes (e.g., 'tickets:read') and enforce server-side.",
                "CWE-269",
            ))
        elif any(s in ("*", "admin", "root", "all") for s in scopes):
            findings.append(Finding(
                "MCP-012", "CRITICAL", "mcp", tname,
                f"Tool '{tname}' requests overly broad wildcard/admin scope: {scopes}.",
                "Replace wildcard or admin scopes with narrow resource-specific permissions.",
                "CWE-250",
            ))

        # MCP-013: Open-world external network access declared without explicit confirmation
        if ann.get("openWorldHint") is True and not egress.get("allowedHosts"):
            findings.append(Finding(
                "MCP-013", "HIGH", "mcp", tname,
                f"Tool '{tname}' sets openWorldHint=true without a server-level egress.allowedHosts allowlist.",
                "Bind open-world tools to explicit domain allowlists and outbound proxy inspection.",
                "CWE-918",
            ))

    # Detect orphaned lockfile removals (tool silently vanished or renamed)
    if lockfile is not None:
        for pinned_name in sorted(lockfile.keys()):
            if pinned_name not in seen_names:
                findings.append(Finding(
                    "MCP-005", "MEDIUM", "mcp", pinned_name,
                    f"Pinned tool '{pinned_name}' disappeared from manifest (possible silent swap/rename).",
                    "Audit tool removal and regenerate signed lockfile intentionally.",
                    "CWE-494",
                ))

    return findings


def summarize_findings(findings: List[Finding]) -> Dict[str, Any]:
    counts = {k: 0 for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {
        "total": len(findings),
        "counts": counts,
        "pass": counts["CRITICAL"] == 0 and counts["HIGH"] == 0,
    }
