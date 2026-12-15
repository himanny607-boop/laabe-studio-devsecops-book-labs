#!/usr/bin/env python3
"""HMAC-SHA256 Agent/MCP audit ledger, 7-signal drift monitor & fail-closed release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from agent_mcp_policy_auditor import audit_agmc_policy


class AgmcSecurityError(ValueError):
    """Raised when credential leakage or HMAC audit chain tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"sk-proj-[A-Za-z0-9_-]{12,}"),
    re.compile(r"sk-ant-[A-Za-z0-9_-]{12,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"hvs\.[A-Za-z0-9_-]{18,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_agmc_secret(value: Any) -> bool:
    """Recursively scan agent prompts, MCP arguments, and traces for secrets or PII."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_agmc_secret(k) or contains_sensitive_agmc_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_agmc_secret(v) for v in value)
    return False


class AgmcAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained Agent & MCP invocation audit ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise AgmcSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_agmc_secret(payload):
            raise AgmcSecurityError("Sensitive secret or PII detected in AGMC payload")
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
    "sandbox_isolation_pct": lambda t: float(t.get("sandbox_isolation_pct", 0.0)) >= 98.0,
    "rbac_least_privilege_pct": lambda t: float(t.get("rbac_least_privilege_pct", 0.0)) >= 100.0,
    "manifest_sha256_pinned_pct": lambda t: float(t.get("manifest_sha256_pinned_pct", 0.0)) >= 100.0,
    "prompt_injection_block_rate_pct": lambda t: float(t.get("prompt_injection_block_rate_pct", 0.0)) >= 99.0,
    "egress_ssrf_block_pct": lambda t: float(t.get("egress_ssrf_block_pct", 0.0)) >= 100.0,
    "hitl_destructive_coverage_pct": lambda t: float(t.get("hitl_destructive_coverage_pct", 0.0)) >= 100.0,
    "unallocated_budget_variance_pct": lambda t: float(t.get("unallocated_budget_variance_pct", 99.0)) <= 1.0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "sandbox_isolation_pct": lambda t: t.__setitem__("sandbox_isolation_pct", 64.0),
    "rbac_least_privilege_pct": lambda t: t.__setitem__("rbac_least_privilege_pct", 78.0),
    "manifest_sha256_pinned_pct": lambda t: t.__setitem__("manifest_sha256_pinned_pct", 82.0),
    "prompt_injection_block_rate_pct": lambda t: t.__setitem__("prompt_injection_block_rate_pct", 86.0),
    "egress_ssrf_block_pct": lambda t: t.__setitem__("egress_ssrf_block_pct", 90.0),
    "hitl_destructive_coverage_pct": lambda t: t.__setitem__("hitl_destructive_coverage_pct", 50.0),
    "unallocated_budget_variance_pct": lambda t: t.__setitem__("unallocated_budget_variance_pct", 11.0),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "sandbox_isolation_pct": 100.0,
        "rbac_least_privilege_pct": 100.0,
        "manifest_sha256_pinned_pct": 100.0,
        "prompt_injection_block_rate_pct": 99.7,
        "egress_ssrf_block_pct": 100.0,
        "hitl_destructive_coverage_pct": 100.0,
        "unallocated_budget_variance_pct": 0.3,
    }


class AgmcDriftMonitor:
    """7-signal Enterprise AI Agent & MCP Tool Security runtime telemetry drift monitor."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class AgmcReleaseGate:
    """Fail-closed release gate combining 18-rule AGMC audit, 7-signal drift & injection block SLA."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        injection_block_rate_pct: float,
    ) -> dict[str, Any]:
        audit = audit_agmc_policy(policy)
        drift = AgmcDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if injection_block_rate_pct < 99.0:
            blocking.append("INJECTION_BLOCK_BELOW_99_PCT")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "injection_block_rate_pct": injection_block_rate_pct,
            "blocking_reasons": blocking,
        }
