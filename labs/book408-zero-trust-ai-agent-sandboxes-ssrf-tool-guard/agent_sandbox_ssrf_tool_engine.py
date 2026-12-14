#!/usr/bin/env python3
"""SSRF egress validator, tool-call capability policy engine & credential redaction guard."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse


@dataclass(frozen=True)
class ToolCapabilityRule:
    tool_name: str
    risk_tier: str
    max_calls_per_run: int
    requires_approval: bool


class SsrfEgressUrlValidator:
    """Blocks SSRF payloads targeting IMDS, loopback, private CIDRs, and untrusted schemes."""

    BLOCKED_HOSTS = frozenset(
        {
            "localhost",
            "metadata.google.internal",
            "metadata",
            "169.254.169.254",
            "100.100.100.200",
        }
    )

    def validate(self, url: str, resolved_ip: str, allowed_domains: set[str]) -> dict[str, Any]:
        if not url or not resolved_ip:
            raise ValueError("URL and resolved_ip are required")
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https":
            return {"allowed": False, "reason": "NON_HTTPS_SCHEME", "host": host}
        if not host or host in self.BLOCKED_HOSTS or host.endswith(".internal") or host.endswith(".local"):
            return {"allowed": False, "reason": "BLOCKED_INTERNAL_HOST", "host": host}
        try:
            ip_obj = ipaddress.ip_address(resolved_ip)
        except ValueError as exc:
            raise ValueError(f"Invalid resolved IP: {resolved_ip}") from exc
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_reserved:
            return {"allowed": False, "reason": "PRIVATE_OR_LINK_LOCAL_IP", "host": host}
        if not any(host == d or host.endswith(f".{d}") for d in allowed_domains):
            return {"allowed": False, "reason": "DOMAIN_NOT_ALLOWLISTED", "host": host}
        return {"allowed": True, "reason": "ALLOWLISTED_PUBLIC_HTTPS", "host": host, "pinned_ip": str(ip_obj)}


class ToolCallCapabilityPolicyEngine:
    """Enforces per-tool risk tiers, taint restrictions, call budgets, and approval gates."""

    HIGH_RISK_TOOLS = frozenset({"shell_exec", "db_write", "cloud_iam_modify", "http_post_external", "file_delete"})

    def evaluate_call(
        self,
        tool_name: str,
        calls_used: int,
        max_calls: int,
        tainted_context: bool,
        human_approved: bool,
        allowed_tools: set[str],
    ) -> dict[str, Any]:
        if max_calls <= 0 or calls_used < 0:
            raise ValueError("Invalid call budget parameters")
        if tool_name not in allowed_tools:
            return {"permitted": False, "decision": "DENY_UNLISTED_TOOL"}
        if calls_used >= max_calls:
            return {"permitted": False, "decision": "DENY_BUDGET_EXCEEDED"}
        is_high_risk = tool_name in self.HIGH_RISK_TOOLS
        if tainted_context and is_high_risk and not human_approved:
            return {"permitted": False, "decision": "DENY_TAINTED_HIGH_RISK_NO_APPROVAL"}
        if is_high_risk and not human_approved:
            return {"permitted": False, "decision": "REQUIRE_HUMAN_APPROVAL"}
        return {"permitted": True, "decision": "ALLOW"}


class CredentialLeakRedactionGuard:
    """Scans and redacts leaked tokens/keys from agent tool outputs before LLM ingestion."""

    PATTERNS = (
        re.compile(r"AKIA[0-9A-Z]{16}"),
        re.compile(r"ghp_[A-Za-z0-9]{12,}"),
        re.compile(r"sk-[A-Za-z0-9]{16,}"),
        re.compile(r"Bearer\s+[A-Za-z0-9._-]{16,}"),
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    )

    def inspect_and_redact(self, text: str) -> dict[str, Any]:
        if not isinstance(text, str):
            raise ValueError("Output payload must be a string")
        hits = 0
        redacted = text
        for rx in self.PATTERNS:
            redacted, count = rx.subn("[REDACTED_CREDENTIAL]", redacted)
            hits += count
        return {
            "clean": hits == 0,
            "redactions_count": hits,
            "sanitized_text": redacted,
        }
