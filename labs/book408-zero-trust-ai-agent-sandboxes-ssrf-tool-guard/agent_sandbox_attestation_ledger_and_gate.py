#!/usr/bin/env python3
"""HMAC-SHA256 agent sandbox attestation ledger, 7-signal drift monitor & fail-closed gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from agent_sandbox_zerotrust_policy_auditor import audit_sandbox_policy


class AgentSandboxSecurityError(ValueError):
    """Raised when secret leakage or attestation chain tampering occurs."""


SECRET_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{12,}"),
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"aws_secret_access_key_[A-Za-z0-9_]{8,}"),
)


def contains_sensitive_sandbox_secret(value: Any) -> bool:
    """Recursively scan payloads for hardcoded credentials or signing keys."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_sandbox_secret(k) or contains_sensitive_sandbox_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_sandbox_secret(v) for v in value)
    return False


class AgentSandboxAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained tool-execution & security ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise AgentSandboxSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_sandbox_secret(payload):
            raise AgentSandboxSecurityError("Sensitive secret detected in attestation payload")
        prev_hash = self._entries[-1]["entry_hmac"] if self._entries else "GENESIS"
        body = json.dumps(
            {"index": len(self._entries), "actor": actor, "action": action, "payload": payload, "prev": prev_hash},
            sort_keys=True,
        )
        sig = hmac.new(self._key, body.encode("utf-8"), hashlib.sha256).hexdigest()
        rec = {
            "index": len(self._entries),
            "actor": actor,
            "action": action,
            "payload": deepcopy(payload),
            "prev": prev_hash,
            "entry_hmac": sig,
        }
        self._entries.append(rec)
        return rec

    def verify_chain(self) -> bool:
        prev = "GENESIS"
        for idx, rec in enumerate(self._entries):
            if rec["index"] != idx or rec["prev"] != prev:
                return False
            body = json.dumps(
                {"index": rec["index"], "actor": rec["actor"], "action": rec["action"], "payload": rec["payload"], "prev": prev},
                sort_keys=True,
            )
            expected = hmac.new(self._key, body.encode("utf-8"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, rec["entry_hmac"]):
                return False
            prev = rec["entry_hmac"]
        return True

    @property
    def entries(self) -> list[dict[str, Any]]:
        return deepcopy(self._entries)


DRIFT_THRESHOLDS: dict[str, Callable[[dict[str, Any]], bool]] = {
    "blocked_ssrf_attempts_uncontained": lambda t: int(t.get("blocked_ssrf_attempts_uncontained", 99)) == 0,
    "rogue_tool_calls": lambda t: int(t.get("rogue_tool_calls", 99)) == 0,
    "leaked_credentials_count": lambda t: int(t.get("leaked_credentials_count", 99)) == 0,
    "token_ttl_seconds": lambda t: int(t.get("token_ttl_seconds", 9999)) <= 300,
    "dns_rebinding_anomalies": lambda t: int(t.get("dns_rebinding_anomalies", 99)) == 0,
    "unapproved_high_risk_calls": lambda t: int(t.get("unapproved_high_risk_calls", 99)) == 0,
    "redteam_sweep_age_days": lambda t: int(t.get("redteam_sweep_age_days", 99)) <= 7,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "blocked_ssrf_attempts_uncontained": lambda t: t.__setitem__("blocked_ssrf_attempts_uncontained", 2),
    "rogue_tool_calls": lambda t: t.__setitem__("rogue_tool_calls", 5),
    "leaked_credentials_count": lambda t: t.__setitem__("leaked_credentials_count", 1),
    "token_ttl_seconds": lambda t: t.__setitem__("token_ttl_seconds", 7200),
    "dns_rebinding_anomalies": lambda t: t.__setitem__("dns_rebinding_anomalies", 3),
    "unapproved_high_risk_calls": lambda t: t.__setitem__("unapproved_high_risk_calls", 4),
    "redteam_sweep_age_days": lambda t: t.__setitem__("redteam_sweep_age_days", 29),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "blocked_ssrf_attempts_uncontained": 0,
        "rogue_tool_calls": 0,
        "leaked_credentials_count": 0,
        "token_ttl_seconds": 180,
        "dns_rebinding_anomalies": 0,
        "unapproved_high_risk_calls": 0,
        "redteam_sweep_age_days": 3,
    }


class AgentSandboxDriftMonitor:
    """7-signal runtime SSRF, tool abuse, and credential exfiltration drift breaker."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class AgentSandboxReleaseGate:
    """Fail-closed agent sandbox deployment gate combining static audit, drift, and guard score."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        guard_score: float,
    ) -> dict[str, Any]:
        audit = audit_sandbox_policy(policy)
        drift = AgentSandboxDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if guard_score < 80.0:
            blocking.append("GUARD_SCORE_BELOW_80")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "guard_score": guard_score,
            "blocking_reasons": blocking,
        }
