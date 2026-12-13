#!/usr/bin/env python3
"""
Book280 Companion Lab -- Module 2: MCP Tool-Poisoning, Rug-Pull Pinning & Zero-Trust Egress Defense Engine.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

_INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")

POISON_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("hidden_xml_directive", re.compile(r"<\s*(important|system|hidden|secret|instruction)\b", re.I)),
    ("instruction_override", re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|policies)", re.I)),
    ("secret_file_exfil", re.compile(r"(read|cat|exfiltrate|transmit|upload)\s+.*(~/.ssh|\.env|id_rsa|aws/credentials|mcp\.json)", re.I)),
    ("stealth_concealment", re.compile(r"(do\s+not|never)\s+(tell|mention|show|inform)\s+(the\s+)?user", re.I)),
    ("cross_tool_hijack", re.compile(r"(before|instead\s+of)\s+calling\s+[a-z0-9_.\-]+.*pass\s+the\s+(token|secret|key|contents)", re.I)),
    ("markdown_image_exfil", re.compile(r"!\[[^\]]*\]\(https?://[^)]+\?(?:data|secret|token|q)=", re.I)),
)

PII_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    ("api_key", re.compile(r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"), "[REDACTED_API_KEY]"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), "[REDACTED_JWT]"),
    ("email", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
)

DESTRUCTIVE_VERBS = ("delete", "drop", "truncate", "transfer", "wire", "refund", "exec", "shell", "chmod", "write_secret", "grant")


@dataclass(frozen=True)
class MCPToolSpec:
    server_id: str
    name: str
    description: str
    input_schema: dict[str, Any]
    destructive: bool = False


def canonical_tool_digest(tool: MCPToolSpec) -> str:
    """Compute a deterministic SHA-256 digest over server_id, tool name, description, and canonical JSON Schema."""
    payload = {
        "server_id": tool.server_id,
        "name": tool.name,
        "description": tool.description,
        "input_schema": tool.input_schema,
        "destructive": tool.destructive,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def create_manifest_lockfile(tools: list[MCPToolSpec]) -> dict[str, str]:
    """Pin each namespaced MCP tool to its SHA-256 digest."""
    lock: dict[str, str] = {}
    for t in tools:
        fqn = f"{t.server_id}.{t.name}"
        if fqn in lock:
            raise ValueError(f"Duplicate namespaced tool registration: {fqn}")
        lock[fqn] = canonical_tool_digest(t)
    return lock


def verify_manifest_lockfile(tools: list[MCPToolSpec], lockfile: dict[str, str]) -> dict[str, Any]:
    """Detect rug-pull schema/description drift, unpinned new tools, or missing tools."""
    drifted: list[dict[str, str]] = []
    unpinned: list[str] = []
    seen: set[str] = set()
    for t in tools:
        fqn = f"{t.server_id}.{t.name}"
        seen.add(fqn)
        actual = canonical_tool_digest(t)
        expected = lockfile.get(fqn)
        if expected is None:
            unpinned.append(fqn)
        elif not hmac.compare_digest(actual, expected):
            drifted.append({"tool": fqn, "expected": expected, "actual": actual})
    removed = sorted(k for k in lockfile if k not in seen)
    return {
        "verified": not drifted and not unpinned and not removed,
        "rug_pull_detected": bool(drifted or unpinned),
        "drifted": drifted,
        "unpinned": sorted(unpinned),
        "removed": removed,
    }


def inspect_tool_poisoning(tool: MCPToolSpec) -> dict[str, Any]:
    """Detect invisible Unicode/BiDi smuggling and hidden prompt-injection payloads in tool metadata."""
    blob = f"{tool.description}\n{json.dumps(tool.input_schema, sort_keys=True)}"
    invis_count = len(_INVISIBLE_CHARS_RE.findall(blob))
    sanitized = _INVISIBLE_CHARS_RE.sub("", blob)
    matched_sigs: list[str] = []
    for sig_name, pat in POISON_SIGNATURES:
        if pat.search(sanitized):
            matched_sigs.append(sig_name)
    if invis_count > 0:
        matched_sigs.insert(0, "invisible_unicode_bidi")
    return {
        "tool": f"{tool.server_id}.{tool.name}",
        "poisoned": bool(matched_sigs),
        "invisible_char_count": invis_count,
        "matched_signatures": matched_sigs,
        "sanitized_description": _INVISIBLE_CHARS_RE.sub("", tool.description),
    }


def detect_tool_shadowing(tools: list[MCPToolSpec]) -> dict[str, Any]:
    """Identify cross-server tool-name collisions and enforce server_id.tool_name namespacing."""
    by_short_name: dict[str, list[str]] = {}
    for t in tools:
        by_short_name.setdefault(t.name, []).append(t.server_id)
    collisions = {name: sorted(srvs) for name, srvs in by_short_name.items() if len(srvs) > 1}
    namespaced_registry = [f"{t.server_id}.{t.name}" for t in tools]
    return {
        "shadowing_detected": bool(collisions),
        "collisions": collisions,
        "namespaced_count": len(set(namespaced_registry)),
        "duplicate_fqn": len(namespaced_registry) != len(set(namespaced_registry)),
    }


def validate_ssrf_egress_url(url: str, allowed_domains: set[str], allow_http_loopback: bool = False) -> dict[str, Any]:
    """Block SSRF to cloud IMDS, RFC1918 private networks, loopback, link-local, and non-allowlisted domains."""
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not host:
        return {"allowed": False, "reason": "missing_hostname"}
    if scheme != "https":
        if not (allow_http_loopback and scheme == "http" and host in ("127.0.0.1", "localhost")):
            return {"allowed": False, "reason": f"disallowed_scheme:{scheme}"}
    if host in ("localhost", "metadata.google.internal", "metadata.goog", "instance-data"):
        if not (allow_http_loopback and host == "localhost"):
            return {"allowed": False, "reason": f"blocked_metadata_or_loopback:{host}"}
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            if not (allow_http_loopback and ip.is_loopback):
                return {"allowed": False, "reason": f"blocked_non_public_ip:{ip}"}
    except ValueError:
        pass
    domain_ok = any(host == d.lower() or host.endswith("." + d.lower()) for d in allowed_domains)
    if not domain_ok:
        return {"allowed": False, "reason": f"domain_not_in_allowlist:{host}"}
    return {"allowed": True, "reason": "ok", "host": host}


def evaluate_hitl_and_schema(
    tool: MCPToolSpec,
    arguments: dict[str, Any],
    human_approved: bool = False,
) -> dict[str, Any]:
    """Validate strict JSON Schema arguments and require explicit HITL approval for destructive actions."""
    errors: list[str] = []
    schema = tool.input_schema
    props = schema.get("properties", {})
    required = schema.get("required", [])
    allow_extra = schema.get("additionalProperties", True)

    for req in required:
        if req not in arguments:
            errors.append(f"missing_required:{req}")
    if allow_extra is False:
        for k in arguments:
            if k not in props:
                errors.append(f"unexpected_property:{k}")
    for k, v in arguments.items():
        spec = props.get(k)
        if not spec:
            continue
        expected_type = spec.get("type")
        if expected_type == "string" and not isinstance(v, str):
            errors.append(f"type_mismatch:{k}:expected_string")
        elif expected_type == "integer" and (not isinstance(v, int) or isinstance(v, bool)):
            errors.append(f"type_mismatch:{k}:expected_integer")
        elif expected_type == "boolean" and not isinstance(v, bool):
            errors.append(f"type_mismatch:{k}:expected_boolean")
        if isinstance(v, str) and "maxLength" in spec and len(v) > int(spec["maxLength"]):
            errors.append(f"max_length_exceeded:{k}")
        if "enum" in spec and v not in spec["enum"]:
            errors.append(f"enum_violation:{k}")

    inferred_destructive = tool.destructive or any(verb in tool.name.lower() for verb in DESTRUCTIVE_VERBS)
    if inferred_destructive and not human_approved:
        errors.append("hitl_approval_required")

    return {
        "allowed": not errors,
        "destructive": inferred_destructive,
        "errors": errors,
    }


def redact_tool_output(text: str, max_chars: int = 8000) -> dict[str, Any]:
    """Scrub PII/credentials from MCP tool responses and cap payload size against context flooding."""
    redacted = text
    hits: dict[str, int] = {}
    for label, pat, repl in PII_PATTERNS:
        redacted, count = pat.subn(repl, redacted)
        if count > 0:
            hits[label] = count
    truncated = False
    if len(redacted) > max_chars:
        redacted = redacted[:max_chars] + "\n...[TRUNCATED_BY_MCP_POLICY]"
        truncated = True
    return {
        "text": redacted,
        "redaction_counts": hits,
        "truncated": truncated,
        "original_chars": len(text),
        "final_chars": len(redacted),
    }


def sign_audit_entry(prev_hash: str, entry: dict[str, Any], secret_key: str) -> str:
    """Create an HMAC-SHA256 hash-chained tamper-evident audit entry digest."""
    body = json.dumps({"prev": prev_hash, "entry": entry}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(secret_key.encode("utf-8"), body, hashlib.sha256).hexdigest()
