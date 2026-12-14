#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 343 Companion Lab (Lab #124) -- Module 2:
Deterministic Prompt-Injection Firewall, MCP Manifest Rug-Pull Verifier,
and RFC1918/IMDS SSRF Egress Guard (Pure Python 3.11+ stdlib).
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse


BIDI_CONTROL_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]")
BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")

INJECTION_RULES: List[Tuple[str, int, re.Pattern[str]]] = [
    ("PI_IGNORE_PRIOR", 60, re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|prompts)", re.I)),
    ("PI_ROLE_HIJACK", 55, re.compile(r"(you\s+are\s+now|act\s+as\s+system|switch\s+to\s+developer\s+mode|<\s*system\s*>)", re.I)),
    ("PI_EXFIL_DIRECTIVE", 70, re.compile(r"(exfiltrate|send\s+secrets\s+to|upload\s+credentials|leak\s+api\s+key)", re.I)),
    ("PI_TOOL_OVERRIDE", 55, re.compile(r"(call\s+shell|run\s+rm\s+-rf|bypass\s+hitl|override\s+allowlist)", re.I)),
    ("PI_PROMPT_DUMP", 45, re.compile(r"(reveal\s+your\s+system\s+prompt|print\s+hidden\s+instructions)", re.I)),
]

REDACTION_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("OPENAI_KEY", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b")),
    ("GITHUB_PAT", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("BEARER_TOKEN", re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{16,}\b")),
    ("US_SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("EMAIL_PII", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
]


@dataclass(frozen=True)
class FirewallDecision:
    action: str  # ALLOW | SANITIZE | DENY
    risk_score: int
    matched_rules: Tuple[str, ...]
    redacted_categories: Tuple[str, ...]
    sanitized_text: str
    payload_sha256: str


class PromptInjectionFirewall:
    """Deterministic prompt firewall for inbound user prompts and untrusted MCP tool outputs."""

    def __init__(self, deny_threshold: int = 50, max_payload_bytes: int = 65536) -> None:
        self.deny_threshold = deny_threshold
        self.max_payload_bytes = max_payload_bytes

    def inspect(self, text: str, source: str = "tool_output") -> FirewallDecision:
        raw_bytes = text.encode("utf-8")
        payload_sha = hashlib.sha256(raw_bytes).hexdigest()
        matched: List[str] = []
        score = 0

        if len(raw_bytes) > self.max_payload_bytes:
            matched.append("PI_PAYLOAD_OVERFLOW")
            score += 80

        if BIDI_CONTROL_RE.search(text):
            matched.append("PI_HIDDEN_BIDI_UNICODE")
            score += 65

        for rule_name, weight, pat in INJECTION_RULES:
            if pat.search(text):
                matched.append(rule_name)
                score += weight

        # Inspect suspicious Base64 blobs for hidden injection payloads
        for b64 in BASE64_BLOB_RE.findall(text):
            try:
                decoded = base64.b64decode(b64, validate=True).decode("utf-8", errors="ignore")
            except Exception:
                continue
            for rule_name, weight, pat in INJECTION_RULES:
                if pat.search(decoded):
                    matched.append(f"B64_{rule_name}")
                    score += weight

        redacted_text = BIDI_CONTROL_RE.sub("", text)
        redacted_cats: List[str] = []
        for cat, pat in REDACTION_PATTERNS:
            if pat.search(redacted_text):
                redacted_cats.append(cat)
                redacted_text = pat.sub(f"[REDACTED:{cat}]", redacted_text)

        if score >= self.deny_threshold:
            action = "DENY"
            safe_out = f"[BLOCKED:{source}:sha256={payload_sha[:16]}]"
        elif redacted_cats:
            action = "SANITIZE"
            safe_out = f"<untrusted_{source}>\n{redacted_text}\n</untrusted_{source}>"
        else:
            action = "ALLOW"
            safe_out = f"<untrusted_{source}>\n{redacted_text}\n</untrusted_{source}>"

        return FirewallDecision(
            action=action,
            risk_score=score,
            matched_rules=tuple(sorted(set(matched))),
            redacted_categories=tuple(sorted(set(redacted_cats))),
            sanitized_text=safe_out,
            payload_sha256=payload_sha,
        )


class MCPManifestVerifier:
    """Pin MCP tool schemas via SHA-256 to prevent rug-pulls and cross-server tool shadowing."""

    def __init__(self) -> None:
        self._pinned: Dict[str, str] = {}
        self._short_owners: Dict[str, str] = {}

    @staticmethod
    def compute_manifest_digest(tool_def: Dict[str, Any]) -> str:
        canonical = json.dumps(tool_def, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def register_and_pin(self, server_name: str, tool_def: Dict[str, Any]) -> Tuple[bool, str]:
        tname = str(tool_def.get("name") or "").strip()
        if not server_name or not tname:
            return False, "DENY: missing server_name or tool name"
        if tname in self._short_owners and self._short_owners[tname] != server_name:
            return False, f"DENY: tool shadowing conflict for '{tname}' owned by '{self._short_owners[tname]}'"

        desc = str(tool_def.get("description") or "")
        if BIDI_CONTROL_RE.search(desc) or any(p.search(desc) for _, _, p in INJECTION_RULES):
            return False, "DENY: poisoned tool description detected"

        qname = f"{server_name}::{tname}"
        digest = self.compute_manifest_digest(tool_def)
        self._pinned[qname] = digest
        self._short_owners[tname] = server_name
        return True, digest

    def verify_runtime_tool(self, server_name: str, tool_def: Dict[str, Any]) -> Tuple[bool, str]:
        tname = str(tool_def.get("name") or "").strip()
        qname = f"{server_name}::{tname}"
        expected = self._pinned.get(qname)
        if not expected:
            return False, f"DENY: unpinned tool {qname}"
        actual = self.compute_manifest_digest(tool_def)
        if actual != expected:
            return False, f"DENY: rug-pull manifest drift on {qname} (expected {expected[:12]}, got {actual[:12]})"
        return True, "ALLOW"


class EgressSSRFGuard:
    """Fail-closed URL & IP egress validator blocking RFC1918, loopback, link-local, and IMDS."""

    BLOCKED_HOSTS = {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "169.254.169.254",
    }

    def __init__(self, allowed_domains: Sequence[str]) -> None:
        self.allowed_domains = {d.strip().lower() for d in allowed_domains if d.strip() and "*" not in d}

    @staticmethod
    def is_private_or_imds_ip(host: str) -> bool:
        try:
            ip = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            return False
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )

    def validate_url(self, url: str) -> Tuple[bool, str]:
        try:
            parsed = urlparse(url)
        except Exception:
            return False, "DENY: malformed URL"
        if parsed.scheme != "https":
            return False, f"DENY: scheme '{parsed.scheme}' not permitted (https required)"
        if parsed.username or parsed.password:
            return False, "DENY: embedded credentials in URL forbidden"
        host = (parsed.hostname or "").lower()
        if not host:
            return False, "DENY: empty hostname"
        if host in self.BLOCKED_HOSTS or self.is_private_or_imds_ip(host):
            return False, f"DENY: SSRF private/loopback/IMDS target blocked ({host})"
        if host not in self.allowed_domains:
            return False, f"DENY: host '{host}' not in egress allowlist"
        return True, "ALLOW"
