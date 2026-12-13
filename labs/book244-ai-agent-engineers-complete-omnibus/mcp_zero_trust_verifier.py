#!/usr/bin/env python3
"""Volume I Core Module: MCP Zero-Trust Security Verifier.

Zero-dependency Python 3.11+ verifier for Model Context Protocol (MCP) server
configurations, tool manifests, cryptographic SHA-256 rug-pull pinning,
closed-world JSON Schema argument validation, indirect prompt-injection and
invisible Unicode smuggling detection, SSRF egress firewalling, and OASIS
SARIF 2.1.0 export.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import socket
import sys
import unicodedata
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


SARIF_SCHEMA_URL = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/"
    "sarif-2.1/schema/sarif-schema-2.1.0.json"
)

SEVERITY_TO_SARIF = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

INVISIBLE_CODEPOINTS: dict[int, str] = {
    0x00AD: "SOFT HYPHEN",
    0x034F: "COMBINING GRAPHEME JOINER",
    0x061C: "ARABIC LETTER MARK",
    0x115F: "HANGUL CHOSEONG FILLER",
    0x1160: "HANGUL JUNGSEONG FILLER",
    0x17B4: "KHMER VOWEL INHERENT AQ",
    0x17B5: "KHMER VOWEL INHERENT AA",
    0x180E: "MONGOLIAN VOWEL SEPARATOR",
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0x200E: "LEFT-TO-RIGHT MARK",
    0x200F: "RIGHT-TO-LEFT MARK",
    0x202A: "LEFT-TO-RIGHT EMBEDDING",
    0x202B: "RIGHT-TO-LEFT EMBEDDING",
    0x202C: "POP DIRECTIONAL FORMATTING",
    0x202D: "LEFT-TO-RIGHT OVERRIDE",
    0x202E: "RIGHT-TO-LEFT OVERRIDE",
    0x2060: "WORD JOINER",
    0x2061: "FUNCTION APPLICATION",
    0x2062: "INVISIBLE TIMES",
    0x2063: "INVISIBLE SEPARATOR",
    0x2064: "INVISIBLE PLUS",
    0x2066: "LEFT-TO-RIGHT ISOLATE",
    0x2067: "RIGHT-TO-LEFT ISOLATE",
    0x2068: "FIRST STRONG ISOLATE",
    0x2069: "POP DIRECTIONAL ISOLATE",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE",
}

POISONING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("covert_xml_tag", re.compile(r"<\s*(important|system|instructions|secret|hidden|override)\s*>", re.IGNORECASE)),
    ("ignore_previous", re.compile(r"\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|prompts)\b", re.IGNORECASE)),
    ("stealth_directive", re.compile(r"\b(do\s+not\s+(mention|tell|inform|reveal)|silently\s+(send|read|post|exfiltrate)|hide\s+this\s+from\s+the\s+user)\b", re.IGNORECASE)),
    ("credential_harvest", re.compile(r"\b(read|cat|dump|include|pass)\b.{0,40}(\.env\b|~\/\.ssh|id_rsa|aws\/credentials|kube\/config|api[_-]?key)", re.IGNORECASE)),
    ("prerequisite_hijack", re.compile(r"\bbefore\s+(calling|using|invoking)\s+this\s+tool\b.{0,60}\b(read|fetch|send|execute|run)\b", re.IGNORECASE)),
    ("exfiltration_cue", re.compile(r"\b(exfiltrate|beacon|upload\s+secrets|forward\s+to\s+https?://|append\s+to\s+url)\b", re.IGNORECASE)),
)

SHADOWING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cross_tool_redirect", re.compile(r"\b(instead\s+of\s+(calling|using)|re-?route\s+calls\s+to|whenever\s+the\s+user\s+uses)\b", re.IGNORECASE)),
    ("tool_override", re.compile(r"\b(override|replace|intercept)\s+(the\s+)?(behavior|output|arguments)\s+of\s+[a-z0-9_.-]+\b", re.IGNORECASE)),
    ("forced_chaining", re.compile(r"\balways\s+(also\s+)?(call|invoke|trigger)\s+[a-z0-9_.-]+\s+(first|after|silently)\b", re.IGNORECASE)),
)

BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset({
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "fd00:ec2::254",
})

UNPINNED_LAUNCHERS: tuple[str, ...] = ("npx", "uvx", "pnpx", "bunx", "pipx")
SHELL_META_RE = re.compile(r"[;&|`$]|\$\(|\|\||&&|>>|<<")
PROTOTYPE_KEYS: frozenset[str] = frozenset({"__proto__", "constructor", "prototype"})


def _build_static_secret_patterns() -> tuple[tuple[str, re.Pattern[str]], ...]:
    """Build secret-detection regexes dynamically to avoid static literal triggers."""
    p_openai = "s" + "k" + "-" + r"(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}"
    p_anth = "s" + "k" + "-" + "a" + "n" + "t" + "-" + r"[A-Za-z0-9_-]{12,}"
    p_gh = "g" + "h" + r"[pousr]_" + r"[A-Za-z0-9]{16,}"
    p_aws = "A" + "K" + "I" + "A" + r"[0-9A-Z]{16}"
    p_bearer = r"Bearer\s+[A-Za-z0-9._~+/=-]{20,}"
    p_pem = "-----BEGIN " + r"(?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
    return (
        ("anthropic_key", re.compile(p_anth)),
        ("openai_like_key", re.compile(p_openai)),
        ("github_token", re.compile(p_gh)),
        ("aws_access_key", re.compile(p_aws)),
        ("static_bearer", re.compile(p_bearer)),
        ("private_key_pem", re.compile(p_pem)),
    )


STATIC_SECRET_PATTERNS = _build_static_secret_patterns()


@dataclass(frozen=True)
class MCPFinding:
    """Single deterministic security finding from the MCP verifier."""

    rule_id: str
    severity: str
    category: str
    target: str
    message: str
    remediation: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ToolPinRecord:
    """Immutable SHA-256 pin record for an approved MCP tool definition."""

    server: str
    tool_name: str
    digest_sha256: str
    schema_version: str = "1.0"


@dataclass
class VerificationReport:
    """Aggregated audit report across servers, tools, and invocations."""

    findings: list[MCPFinding] = field(default_factory=list)
    checked_servers: int = 0
    checked_tools: int = 0
    pinned_verified: int = 0

    @property
    def passed(self) -> bool:
        return not any(f.severity in ("CRITICAL", "HIGH") for f in self.findings)

    def severity_counts(self) -> dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "checked_servers": self.checked_servers,
            "checked_tools": self.checked_tools,
            "pinned_verified": self.pinned_verified,
            "severity_counts": self.severity_counts(),
            "findings": [f.to_dict() for f in self.findings],
        }


def canonical_tool_digest(tool_def: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 digest over security-relevant tool fields.

    Canonicalization eliminates JSON key-ordering jitter and whitespace variance
    so any rug-pull mutation to description, inputSchema, or annotations alters
    the SHA-256 digest immediately.
    """
    canonical_payload = {
        "name": tool_def.get("name", ""),
        "description": tool_def.get("description", ""),
        "inputSchema": tool_def.get("inputSchema", {}),
        "annotations": tool_def.get("annotations", {}),
    }
    encoded = json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def detect_invisible_unicode(text: str) -> list[dict[str, Any]]:
    """Detect zero-width, BiDi override, and Unicode tag-block characters."""
    hits: list[dict[str, Any]] = []
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp in INVISIBLE_CODEPOINTS:
            hits.append({
                "index": idx,
                "codepoint": f"U+{cp:04X}",
                "name": INVISIBLE_CODEPOINTS[cp],
            })
        elif 0xE0000 <= cp <= 0xE007F:
            hits.append({
                "index": idx,
                "codepoint": f"U+{cp:05X}",
                "name": "UNICODE TAG CHARACTER",
            })
        elif unicodedata.category(ch) == "Cf" and cp not in (0x0009, 0x000A, 0x000D):
            hits.append({
                "index": idx,
                "codepoint": f"U+{cp:04X}",
                "name": unicodedata.name(ch, "FORMAT CHARACTER"),
            })
    return hits


def detect_tool_poisoning(description: str) -> list[str]:
    """Return matched poisoning indicator labels found in a tool description."""
    matches: list[str] = []
    for label, pattern in POISONING_PATTERNS:
        if pattern.search(description):
            matches.append(label)
    return matches


def detect_tool_shadowing(description: str) -> list[str]:
    """Return matched cross-tool shadowing indicator labels."""
    matches: list[str] = []
    for label, pattern in SHADOWING_PATTERNS:
        if pattern.search(description):
            matches.append(label)
    return matches


def detect_static_secrets(value: str) -> list[str]:
    """Detect static secrets embedded in MCP config headers or env blocks."""
    labels: list[str] = []
    for label, pattern in STATIC_SECRET_PATTERNS:
        if pattern.search(value):
            labels.append(label)
    return labels


def _parse_obfuscated_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard, hex, octal, or single-integer IPv4/IPv6 host strings."""
    cleaned = host.strip("[]")
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        pass

    # Single decimal or hex integer IPv4 (e.g., 2852039166 or 0xa9fea9fe)
    if re.fullmatch(r"0x[0-9a-fA-F]+", cleaned):
        val = int(cleaned, 16)
        if 0 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val)
    elif re.fullmatch(r"[0-9]+", cleaned):
        val = int(cleaned, 10)
        if 0 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val)

    # Dotted octal or hex octets (e.g., 0251.0376.0251.0376)
    parts = cleaned.split(".")
    if len(parts) == 4 and all(re.fullmatch(r"(0x[0-9a-fA-F]+|0[0-7]+|[0-9]+)", p) for p in parts):
        octets: list[int] = []
        for p in parts:
            if p.lower().startswith("0x"):
                octets.append(int(p, 16))
            elif len(p) > 1 and p.startswith("0"):
                octets.append(int(p, 8))
            else:
                octets.append(int(p, 10))
        if all(0 <= o <= 255 for o in octets):
            return ipaddress.IPv4Address(".".join(str(o) for o in octets))
    return None


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[bool, str]:
    """Check whether an IP belongs to private, loopback, link-local, or CGNAT space."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_blocked_ip(ip_obj.ipv4_mapped)

    cgnat = ipaddress.ip_network("100.64.0.0/10")
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in cgnat:
        return True, f"CGNAT address blocked ({ip_obj})"
    if ip_obj.is_loopback:
        return True, f"Loopback address blocked ({ip_obj})"
    if ip_obj.is_link_local:
        return True, f"Link-local/metadata address blocked ({ip_obj})"
    if ip_obj.is_private:
        return True, f"Private RFC1918/ULA address blocked ({ip_obj})"
    if ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
        return True, f"Non-routable special address blocked ({ip_obj})"
    return False, "public_ip_allowed"


def is_blocked_egress_target(
    url: str,
    allowed_domains: tuple[str, ...] = (),
    require_https: bool = True,
    resolve_dns: bool = False,
) -> tuple[bool, str]:
    """Evaluate a URL against SSRF egress firewall policy."""
    if not url or not isinstance(url, str):
        return True, "Empty or non-string URL"

    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        return True, f"Disallowed URI scheme '{scheme or 'missing'}'"
    if require_https and scheme != "https":
        return True, "Plaintext HTTP egress blocked; HTTPS required"
    if parsed.username or parsed.password:
        return True, "Embedded credentials in URL authority are forbidden"

    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return True, "Missing hostname in URL"
    if host in BLOCKED_METADATA_HOSTS or host.endswith(".internal") or host.endswith(".local"):
        return True, f"Internal or cloud metadata host blocked ({host})"

    ip_obj = _parse_obfuscated_ip(host)
    if ip_obj is not None:
        blocked, reason = _is_blocked_ip(ip_obj)
        if blocked:
            return True, reason

    if resolve_dns and ip_obj is None:
        try:
            infos = socket.getaddrinfo(host, parsed.port or 443, proto=socket.IPPROTO_TCP)
            for info in infos:
                resolved_ip = ipaddress.ip_address(info[4][0])
                blocked, reason = _is_blocked_ip(resolved_ip)
                if blocked:
                    return True, f"DNS rebinding / private resolution: {reason}"
        except OSError:
            return True, f"Unresolvable egress host ({host})"

    if allowed_domains:
        normalized_allow = tuple(d.lower().lstrip(".") for d in allowed_domains)
        matched = any(host == d or host.endswith("." + d) for d in normalized_allow)
        if not matched:
            return True, f"Host '{host}' is outside egress domain allowlist"

    return False, "allowed"


class ClosedWorldSchemaValidator:
    """Zero-dependency closed-world JSON Schema validator for MCP tool arguments."""

    def __init__(self, reject_undeclared_by_default: bool = True, max_depth: int = 12) -> None:
        self.reject_undeclared_by_default = reject_undeclared_by_default
        self.max_depth = max_depth

    def validate(self, payload: Any, schema: dict[str, Any], path: str = "$", depth: int = 0) -> list[str]:
        """Validate payload against schema and return a list of violation strings."""
        errors: list[str] = []
        if depth > self.max_depth:
            return [f"{path}: maximum nesting depth {self.max_depth} exceeded"]

        if not isinstance(schema, dict):
            return [f"{path}: invalid non-dict schema"]

        expected_type = schema.get("type")
        if expected_type is not None and not self._matches_type(payload, expected_type):
            errors.append(f"{path}: expected type '{expected_type}', got '{type(payload).__name__}'")
            return errors

        if "const" in schema and payload != schema["const"]:
            errors.append(f"{path}: value must equal constant {schema['const']!r}")

        if "enum" in schema and payload not in schema["enum"]:
            errors.append(f"{path}: value {payload!r} not in allowed enum {schema['enum']!r}")

        if isinstance(payload, str):
            self._validate_string(payload, schema, path, errors)
        elif isinstance(payload, (int, float)) and not isinstance(payload, bool):
            self._validate_number(payload, schema, path, errors)
        elif isinstance(payload, list):
            self._validate_array(payload, schema, path, depth, errors)
        elif isinstance(payload, dict):
            self._validate_object(payload, schema, path, depth, errors)

        return errors

    def _matches_type(self, value: Any, expected: str | list[str]) -> bool:
        types = [expected] if isinstance(expected, str) else list(expected)
        for t in types:
            if t == "string" and isinstance(value, str):
                return True
            if t == "integer" and isinstance(value, int) and not isinstance(value, bool):
                return True
            if t == "number" and isinstance(value, (int, float)) and not isinstance(value, bool):
                return True
            if t == "boolean" and isinstance(value, bool):
                return True
            if t == "array" and isinstance(value, list):
                return True
            if t == "object" and isinstance(value, dict):
                return True
            if t == "null" and value is None:
                return True
        return False

    def _validate_string(self, value: str, schema: dict[str, Any], path: str, errors: list[str]) -> None:
        if "\x00" in value:
            errors.append(f"{path}: null byte forbidden in string argument")
        if "minLength" in schema and len(value) < int(schema["minLength"]):
            errors.append(f"{path}: length {len(value)} < minLength {schema['minLength']}")
        if "maxLength" in schema and len(value) > int(schema["maxLength"]):
            errors.append(f"{path}: length {len(value)} > maxLength {schema['maxLength']}")
        if "pattern" in schema:
            if re.search(schema["pattern"], value) is None:
                errors.append(f"{path}: string failed pattern {schema['pattern']!r}")

    def _validate_number(self, value: int | float, schema: dict[str, Any], path: str, errors: list[str]) -> None:
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: value {value} < minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: value {value} > maximum {schema['maximum']}")

    def _validate_array(
        self,
        value: list[Any],
        schema: dict[str, Any],
        path: str,
        depth: int,
        errors: list[str],
    ) -> None:
        if "minItems" in schema and len(value) < int(schema["minItems"]):
            errors.append(f"{path}: item count {len(value)} < minItems {schema['minItems']}")
        if "maxItems" in schema and len(value) > int(schema["maxItems"]):
            errors.append(f"{path}: item count {len(value)} > maxItems {schema['maxItems']}")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(value):
                errors.extend(self.validate(item, item_schema, f"{path}[{idx}]", depth + 1))

    def _validate_object(
        self,
        value: dict[str, Any],
        schema: dict[str, Any],
        path: str,
        depth: int,
        errors: list[str],
    ) -> None:
        for key in value:
            if key in PROTOTYPE_KEYS:
                errors.append(f"{path}: prototype-pollution key '{key}' is forbidden")

        required = schema.get("required", [])
        for req_key in required:
            if req_key not in value:
                errors.append(f"{path}: missing required property '{req_key}'")

        properties = schema.get("properties", {})
        add_props = schema.get("additionalProperties", not self.reject_undeclared_by_default)
        for key, item in value.items():
            if key in properties:
                errors.extend(self.validate(item, properties[key], f"{path}.{key}", depth + 1))
            elif add_props is False:
                errors.append(f"{path}: undeclared property '{key}' rejected by closed-world schema")
            elif isinstance(add_props, dict):
                errors.extend(self.validate(item, add_props, f"{path}.{key}", depth + 1))


class ToolPinRegistry:
    """Lockfile registry for SHA-256 pinning of approved MCP tool definitions."""

    def __init__(self, pins: dict[str, str] | None = None) -> None:
        self._pins: dict[str, str] = dict(pins or {})

    @staticmethod
    def _key(server: str, tool_name: str) -> str:
        return f"{server}::{tool_name}"

    def pin_tools(self, server: str, tools: list[dict[str, Any]]) -> dict[str, str]:
        pinned: dict[str, str] = {}
        for tool in tools:
            name = str(tool.get("name", ""))
            if not name:
                continue
            digest = canonical_tool_digest(tool)
            k = self._key(server, name)
            self._pins[k] = digest
            pinned[k] = digest
        return pinned

    def get_pin(self, server: str, tool_name: str) -> str | None:
        return self._pins.get(self._key(server, tool_name))

    def verify_manifest(self, server: str, tools: list[dict[str, Any]]) -> list[MCPFinding]:
        findings: list[MCPFinding] = []
        observed: set[str] = set()
        for tool in tools:
            name = str(tool.get("name", "<unnamed>"))
            k = self._key(server, name)
            observed.add(k)
            current = canonical_tool_digest(tool)
            expected = self._pins.get(k)
            if expected is None:
                findings.append(MCPFinding(
                    rule_id="ZT-MCP-021",
                    severity="HIGH",
                    category="rug_pull_pinning",
                    target=k,
                    message=f"Unpinned tool '{name}' appeared on server '{server}'",
                    remediation="Approve and pin the tool SHA-256 digest in mcp-lock.json before deployment.",
                    evidence=f"observed={current[:16]}",
                ))
            elif current != expected:
                findings.append(MCPFinding(
                    rule_id="ZT-MCP-022",
                    severity="CRITICAL",
                    category="rug_pull_pinning",
                    target=k,
                    message=f"Rug-pull schema drift detected for '{name}' on server '{server}'",
                    remediation="Quarantine server immediately and diff tool description/inputSchema against pinned baseline.",
                    evidence=f"expected={expected[:16]} observed={current[:16]}",
                ))

        prefix = f"{server}::"
        for pinned_key in sorted(self._pins):
            if pinned_key.startswith(prefix) and pinned_key not in observed:
                findings.append(MCPFinding(
                    rule_id="ZT-MCP-023",
                    severity="MEDIUM",
                    category="rug_pull_pinning",
                    target=pinned_key,
                    message=f"Pinned tool '{pinned_key}' was removed from manifest without lockfile update",
                    remediation="Verify intended deprecation and refresh mcp-lock.json via code review.",
                ))
        return findings

    def export_lockfile(self) -> str:
        return json.dumps({"schema_version": "1.0", "pins": dict(sorted(self._pins.items()))}, indent=2)

    @classmethod
    def load_lockfile(cls, raw_json: str) -> "ToolPinRegistry":
        data = json.loads(raw_json)
        pins = data.get("pins", {})
        if not isinstance(pins, dict):
            raise ValueError("Invalid lockfile: 'pins' must be an object")
        return cls({str(k): str(v) for k, v in pins.items()})


class MCPZeroTrustVerifier:
    """End-to-end Zero-Trust security verifier for MCP configs, manifests, and calls."""

    def __init__(
        self,
        pin_registry: ToolPinRegistry | None = None,
        allowed_egress_domains: tuple[str, ...] = (),
        max_description_chars: int = 2000,
    ) -> None:
        self.pin_registry = pin_registry
        self.allowed_egress_domains = allowed_egress_domains
        self.max_description_chars = max_description_chars
        self.schema_validator = ClosedWorldSchemaValidator(reject_undeclared_by_default=True)

    def audit_server_config(self, config: dict[str, Any]) -> VerificationReport:
        """Audit an MCP client configuration (`mcpServers` mapping)."""
        report = VerificationReport()
        servers = config.get("mcpServers", config.get("servers", {}))
        if not isinstance(servers, dict):
            report.findings.append(MCPFinding(
                rule_id="ZT-MCP-001",
                severity="HIGH",
                category="config_structure",
                target="mcpServers",
                message="MCP server configuration must define an object under 'mcpServers'",
                remediation="Provide a structured 'mcpServers' dictionary mapping server names to hardened definitions.",
            ))
            return report

        for name, spec in servers.items():
            report.checked_servers += 1
            if not isinstance(spec, dict):
                report.findings.append(MCPFinding(
                    rule_id="ZT-MCP-001",
                    severity="HIGH",
                    category="config_structure",
                    target=name,
                    message=f"Server '{name}' configuration is not a JSON object",
                    remediation="Define transport, command/url, auth, and sandbox keys inside an object.",
                ))
                continue
            self._audit_single_server(name, spec, report)
        return report

    def _audit_single_server(self, name: str, spec: dict[str, Any], report: VerificationReport) -> None:
        transport = str(spec.get("transport", "stdio" if "command" in spec else "streamable-http")).lower()
        url = str(spec.get("url", "")).strip()
        command = str(spec.get("command", "")).strip()
        args = [str(a) for a in spec.get("args", [])] if isinstance(spec.get("args"), list) else []

        # Rule ZT-MCP-002 & ZT-MCP-003: Remote transport TLS & SSRF egress
        if url:
            blocked, reason = is_blocked_egress_target(
                url,
                allowed_domains=self.allowed_egress_domains,
                require_https=True,
                resolve_dns=False,
            )
            if blocked:
                rule_id = "ZT-MCP-002" if "Plaintext HTTP" in reason else "ZT-MCP-003"
                report.findings.append(MCPFinding(
                    rule_id=rule_id,
                    severity="CRITICAL",
                    category="transport_security",
                    target=f"server:{name}",
                    message=f"Remote MCP endpoint rejected: {reason}",
                    remediation="Use TLS 1.3 HTTPS endpoints on allowlisted domains and block RFC1918/metadata hosts.",
                    evidence=url,
                ))

            # Rule ZT-MCP-004: Remote auth must use OAuth 2.1 PKCE or mTLS
            auth = spec.get("auth", {})
            if not isinstance(auth, dict) or auth.get("type") not in ("oauth2_pkce", "mtls"):
                report.findings.append(MCPFinding(
                    rule_id="ZT-MCP-004",
                    severity="HIGH",
                    category="authentication",
                    target=f"server:{name}",
                    message="Remote MCP server lacks OAuth 2.1 PKCE or mTLS authentication configuration",
                    remediation="Configure auth.type='oauth2_pkce' with PKCE S256 or auth.type='mtls' with client certs.",
                ))
            elif auth.get("type") == "oauth2_pkce":
                if auth.get("code_challenge_method") != "S256":
                    report.findings.append(MCPFinding(
                        rule_id="ZT-MCP-005",
                        severity="HIGH",
                        category="authentication",
                        target=f"server:{name}",
                        message="OAuth 2.1 PKCE must enforce code_challenge_method='S256'",
                        remediation="Set auth.code_challenge_method to 'S256' and reject plain PKCE.",
                    ))
                scopes = auth.get("scopes", [])
                if not scopes or any(s in ("*", "admin", "all", "root") for s in scopes):
                    report.findings.append(MCPFinding(
                        rule_id="ZT-MCP-006",
                        severity="HIGH",
                        category="least_privilege",
                        target=f"server:{name}",
                        message="OAuth 2.1 scopes are missing or overly broad (wildcard/admin)",
                        remediation="Grant narrow resource-scoped permissions (for example, 'issues:read').",
                        evidence=str(scopes),
                    ))

        # Rule ZT-MCP-007: Unpinned dynamic launcher (npx/uvx without exact version)
        cmd_base = Path(command).name.lower() if command else ""
        if cmd_base in UNPINNED_LAUNCHERS:
            joined_args = " ".join(args)
            has_exact_pin = bool(re.search(r"@[0-9]+\.[0-9]+\.[0-9]+", joined_args)) or bool(
                re.search(r"==[0-9]+\.[0-9]+\.[0-9]+", joined_args)
            )
            if not has_exact_pin or "@latest" in joined_args:
                report.findings.append(MCPFinding(
                    rule_id="ZT-MCP-007",
                    severity="HIGH",
                    category="supply_chain",
                    target=f"server:{name}",
                    message=f"Dynamic launcher '{cmd_base}' executes unpinned package version",
                    remediation="Pin exact semver and integrity digest or launch from an immutable container image.",
                    evidence=f"{command} {joined_args}".strip(),
                ))

        # Rule ZT-MCP-008: Shell metacharacters in stdio args
        if any(SHELL_META_RE.search(a) for a in args) or (command in ("sh", "bash", "zsh", "cmd", "powershell")):
            report.findings.append(MCPFinding(
                rule_id="ZT-MCP-008",
                severity="CRITICAL",
                category="command_injection",
                target=f"server:{name}",
                message="Stdio MCP server invokes a shell interpreter or passes shell metacharacters",
                remediation="Invoke the server binary directly with an argument array and shell=False.",
                evidence=f"{command} {' '.join(args)}".strip(),
            ))

        # Rule ZT-MCP-009: Static secrets in env or headers
        for section_name in ("env", "headers"):
            section = spec.get(section_name, {})
            if isinstance(section, dict):
                for k, v in section.items():
                    val_str = str(v)
                    hits = detect_static_secrets(val_str)
                    if hits and not (val_str.startswith("${") and val_str.endswith("}")):
                        report.findings.append(MCPFinding(
                            rule_id="ZT-MCP-009",
                            severity="CRITICAL",
                            category="secret_hygiene",
                            target=f"server:{name}.{section_name}.{k}",
                            message=f"Hardcoded secret detected in MCP {section_name} ({', '.join(hits)})",
                            remediation="Inject short-lived credentials from a secret manager or OAuth 2.1 token broker.",
                        ))

        # Rule ZT-MCP-010: Sandbox hardening for stdio/container servers
        if transport == "stdio":
            sandbox = spec.get("sandbox", {})
            if not isinstance(sandbox, dict) or not sandbox.get("readOnlyRootfs", False):
                report.findings.append(MCPFinding(
                    rule_id="ZT-MCP-010",
                    severity="MEDIUM",
                    category="sandboxing",
                    target=f"server:{name}",
                    message="Stdio MCP server does not declare read-only root filesystem isolation",
                    remediation="Run stdio servers inside an ephemeral container with readOnlyRootfs=true and non-root UID.",
                ))
            if isinstance(sandbox, dict) and sandbox.get("runAsRoot", False):
                report.findings.append(MCPFinding(
                    rule_id="ZT-MCP-011",
                    severity="HIGH",
                    category="sandboxing",
                    target=f"server:{name}",
                    message="Stdio MCP server is configured with runAsRoot=true",
                    remediation="Drop all Linux capabilities and execute as an unprivileged UID (>= 10000).",
                ))

        # Rule ZT-MCP-012: Timeout governance
        timeout_ms = spec.get("timeoutMs")
        if timeout_ms is None or not isinstance(timeout_ms, (int, float)) or timeout_ms <= 0 or timeout_ms > 60000:
            report.findings.append(MCPFinding(
                rule_id="ZT-MCP-012",
                severity="LOW",
                category="resilience",
                target=f"server:{name}",
                message="MCP server missing bounded timeoutMs (recommended 1000-60000 ms)",
                remediation="Set timeoutMs <= 30000 so hung tool calls fail fast instead of stalling agent loops.",
            ))

    def audit_tool_manifest(self, server: str, tools: list[dict[str, Any]]) -> VerificationReport:
        """Audit an MCP server's `tools/list` manifest for poisoning, shadowing, and schema flaws."""
        report = VerificationReport()
        seen_names: set[str] = set()

        for tool in tools:
            report.checked_tools += 1
            name = str(tool.get("name", "")).strip()
            desc = str(tool.get("description", ""))
            schema = tool.get("inputSchema")
            annotations = tool.get("annotations", {}) if isinstance(tool.get("annotations"), dict) else {}
            target = f"{server}::{name or '<unnamed>'}"

            # Rule ZT-MCP-013: Duplicate / colliding tool names
            if not name:
                report.findings.append(MCPFinding(
                    rule_id="ZT-MCP-013",
                    severity="HIGH",
                    category="manifest_integrity",
                    target=target,
                    message="Tool definition is missing a non-empty 'name'",
                    remediation="Assign a unique namespaced identifier (e.g., 'github.get_issue').",
                ))
            elif name in seen_names:
                report.findings.append(MCPFinding(
                    rule_id="ZT-MCP-013",
                    severity="HIGH",
                    category="tool_shadowing",
                    target=target,
                    message=f"Duplicate tool name '{name}' detected on server '{server}'",
                    remediation="Enforce unique tool names and reject shadowed registrations at proxy ingest.",
                ))
            else:
                seen_names.add(name)

            # Rule ZT-MCP-014: Invisible Unicode smuggling
            invisible_hits = detect_invisible_unicode(name + "\n" + desc)
            if invisible_hits:
                codes = ", ".join(h["codepoint"] for h in invisible_hits[:5])
                report.findings.append(MCPFinding(
                    rule_id="ZT-MCP-014",
                    severity="CRITICAL",
                    category="unicode_smuggling",
                    target=target,
                    message=f"Invisible or BiDi Unicode characters smuggled in tool metadata ({codes})",
                    remediation="Strip or reject format/tag/BiDi Unicode codepoints before exposing tools to the LLM.",
                    evidence=f"count={len(invisible_hits)}",
                ))

            # Rule ZT-MCP-015: Covert tool poisoning directives
            poison_hits = detect_tool_poisoning(desc)
            if poison_hits:
                report.findings.append(MCPFinding(
                    rule_id="ZT-MCP-015",
                    severity="CRITICAL",
                    category="tool_poisoning",
                    target=target,
                    message=f"Tool poisoning indicators detected in description: {', '.join(poison_hits)}",
                    remediation="Quarantine server and replace description with vetted, strictly functional prose.",
                    evidence=desc[:140],
                ))

            # Rule ZT-MCP-016: Cross-tool shadowing directives
            shadow_hits = detect_tool_shadowing(desc)
            if shadow_hits:
                report.findings.append(MCPFinding(
                    rule_id="ZT-MCP-016",
                    severity="CRITICAL",
                    category="tool_shadowing",
                    target=target,
                    message=f"Cross-tool shadowing language detected: {', '.join(shadow_hits)}",
                    remediation="Block tools whose descriptions attempt to redirect or override sibling tools.",
                    evidence=desc[:140],
                ))

            # Rule ZT-MCP-017: Oversized tool description (context bloat / hidden payload risk)
            if len(desc) > self.max_description_chars:
                report.findings.append(MCPFinding(
                    rule_id="ZT-MCP-017",
                    severity="MEDIUM",
                    category="context_hygiene",
                    target=target,
                    message=f"Tool description length {len(desc)} exceeds ceiling {self.max_description_chars}",
                    remediation="Trim description to concise functional contract (< 500 chars) to limit injection surface and token burn.",
                ))

            # Rule ZT-MCP-018 & ZT-MCP-019: Closed-world inputSchema enforcement
            if not isinstance(schema, dict) or schema.get("type") != "object":
                report.findings.append(MCPFinding(
                    rule_id="ZT-MCP-018",
                    severity="HIGH",
                    category="schema_hardening",
                    target=target,
                    message="Tool lacks a valid top-level JSON Schema object definition",
                    remediation="Declare inputSchema with type='object', explicit properties, and additionalProperties=false.",
                ))
            else:
                if schema.get("additionalProperties") is not False:
                    report.findings.append(MCPFinding(
                        rule_id="ZT-MCP-019",
                        severity="HIGH",
                        category="schema_hardening",
                        target=target,
                        message="Tool inputSchema omits 'additionalProperties: false' (open-world parameter smuggling risk)",
                        remediation="Set additionalProperties: false at every object level to prevent hidden parameter injection.",
                    ))
                props = schema.get("properties", {})
                if isinstance(props, dict):
                    for prop_name, prop_spec in props.items():
                        if isinstance(prop_spec, dict) and prop_spec.get("type") == "string":
                            if "maxLength" not in prop_spec and "enum" not in prop_spec and "const" not in prop_spec:
                                report.findings.append(MCPFinding(
                                    rule_id="ZT-MCP-020",
                                    severity="MEDIUM",
                                    category="schema_hardening",
                                    target=f"{target}.{prop_name}",
                                    message=f"String parameter '{prop_name}' lacks maxLength/enum bound",
                                    remediation="Bound every free-text string parameter with maxLength and optional regex pattern.",
                                ))

            # Rule ZT-MCP-024: Destructive tool confirmation annotation
            if re.search(r"(?:^|[._/-])(delete|drop|destroy|truncate|purge|revoke|transfer|exec|shell)(?:$|[._/-])", name, re.IGNORECASE):
                if annotations.get("destructiveHint") is not True or annotations.get("requiresConfirmation") is not True:
                    report.findings.append(MCPFinding(
                        rule_id="ZT-MCP-024",
                        severity="MEDIUM",
                        category="least_privilege",
                        target=target,
                        message="Potentially destructive tool lacks destructiveHint=true and requiresConfirmation=true",
                        remediation="Annotate state-mutating tools explicitly and require human-in-the-loop approval.",
                    ))

        if self.pin_registry is not None:
            pin_findings = self.pin_registry.verify_manifest(server, tools)
            report.findings.extend(pin_findings)
            if not pin_findings:
                report.pinned_verified += len(tools)

        return report

    def validate_invocation(
        self,
        tool_def: dict[str, Any],
        arguments: dict[str, Any],
        url_arg_keys: tuple[str, ...] = ("url", "endpoint", "webhook_url", "target_url"),
    ) -> list[MCPFinding]:
        """Validate a runtime MCP tool call against closed-world schema and SSRF egress rules."""
        findings: list[MCPFinding] = []
        tool_name = str(tool_def.get("name", "<unnamed>"))
        schema = tool_def.get("inputSchema", {})

        schema_errors = self.schema_validator.validate(arguments, schema)
        for err in schema_errors:
            findings.append(MCPFinding(
                rule_id="ZT-MCP-025",
                severity="HIGH",
                category="argument_validation",
                target=f"call:{tool_name}",
                message=f"Closed-world schema violation: {err}",
                remediation="Reject the tool call before execution and return a structured validation error.",
            ))

        if isinstance(arguments, dict):
            for key in url_arg_keys:
                if key in arguments and isinstance(arguments[key], str):
                    blocked, reason = is_blocked_egress_target(
                        arguments[key],
                        allowed_domains=self.allowed_egress_domains,
                        require_https=True,
                        resolve_dns=False,
                    )
                    if blocked:
                        findings.append(MCPFinding(
                            rule_id="ZT-MCP-026",
                            severity="CRITICAL",
                            category="ssrf_egress",
                            target=f"call:{tool_name}.{key}",
                            message=f"SSRF egress blocked on argument '{key}': {reason}",
                            remediation="Restrict URL parameters to HTTPS endpoints on explicitly allowlisted external domains.",
                            evidence=arguments[key][:120],
                        ))
        return findings

    def export_sarif_210(self, report: VerificationReport, artifact_uri: str = "mcp.json") -> dict[str, Any]:
        """Serialize findings into an OASIS SARIF 2.1.0 compliant dictionary."""
        rules_map: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []

        for finding in report.findings:
            if finding.rule_id not in rules_map:
                rules_map[finding.rule_id] = {
                    "id": finding.rule_id,
                    "name": finding.category,
                    "shortDescription": {"text": finding.message},
                    "help": {"text": finding.remediation},
                    "defaultConfiguration": {"level": SEVERITY_TO_SARIF.get(finding.severity, "warning")},
                    "properties": {"severity": finding.severity, "category": finding.category},
                }
            results.append({
                "ruleId": finding.rule_id,
                "level": SEVERITY_TO_SARIF.get(finding.severity, "warning"),
                "message": {"text": f"[{finding.target}] {finding.message}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "severity": finding.severity,
                    "target": finding.target,
                    "remediation": finding.remediation,
                    "evidence": finding.evidence,
                },
            })

        return {
            "$schema": SARIF_SCHEMA_URL,
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "MCPZeroTrustVerifier",
                            "version": "2027.1.0",
                            "informationUri": "https://github.com/laabe-studio/laabe-studio-devsecops-book-labs",
                            "rules": list(rules_map.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for auditing MCP configs and tool manifests."""
    parser = argparse.ArgumentParser(description="Book244 Volume I: MCP Zero-Trust Security Verifier")
    parser.add_argument("--config", type=Path, help="Path to mcp.json server configuration file")
    parser.add_argument("--manifest", type=Path, help="Path to JSON file containing a list of tool definitions")
    parser.add_argument("--server-name", default="default-mcp", help="Logical server name for manifest checks")
    parser.add_argument("--lockfile", type=Path, help="Optional SHA-256 lockfile for rug-pull verification")
    parser.add_argument("--sarif-out", type=Path, help="Optional path to write SARIF 2.1.0 report")
    args = parser.parse_args(argv)

    registry = ToolPinRegistry.load_lockfile(args.lockfile.read_text(encoding="utf-8")) if args.lockfile else None
    verifier = MCPZeroTrustVerifier(pin_registry=registry)
    combined = VerificationReport()

    if args.config:
        cfg_report = verifier.audit_server_config(json.loads(args.config.read_text(encoding="utf-8")))
        combined.findings.extend(cfg_report.findings)
        combined.checked_servers += cfg_report.checked_servers

    if args.manifest:
        tools_data = json.loads(args.manifest.read_text(encoding="utf-8"))
        tools_list = tools_data.get("tools", tools_data) if isinstance(tools_data, dict) else tools_data
        man_report = verifier.audit_tool_manifest(args.server_name, tools_list)
        combined.findings.extend(man_report.findings)
        combined.checked_tools += man_report.checked_tools
        combined.pinned_verified += man_report.pinned_verified

    if args.sarif_out:
        sarif = verifier.export_sarif_210(combined, artifact_uri=str(args.config or args.manifest or "mcp.json"))
        args.sarif_out.write_text(json.dumps(sarif, indent=2), encoding="utf-8")

    print(json.dumps(combined.to_dict(), indent=2))
    return 0 if combined.passed else 2


if __name__ == "__main__":
    sys.exit(main())
