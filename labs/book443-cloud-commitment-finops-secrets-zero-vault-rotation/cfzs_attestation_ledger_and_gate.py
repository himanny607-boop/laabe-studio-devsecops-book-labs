#!/usr/bin/env python3
"""HMAC-SHA256 Commitment & Secrets-Zero ledger, 7-signal drift monitor & fail-closed release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from commitment_secrets_policy_auditor import audit_cfzs_policy


class CfzsSecurityError(ValueError):
    """Raised when static credential leakage or HMAC ledger tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"hvs\.[A-Za-z0-9_-]{18,}"),
    re.compile(r"xoxb-[0-9A-Za-z-]{16,}"),
    re.compile(r"sk-proj-[A-Za-z0-9_-]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_cfzs_secret(value: Any) -> bool:
    """Recursively scan commitment payloads, Vault logs, and metadata for secrets or PII."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_cfzs_secret(k) or contains_sensitive_cfzs_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_cfzs_secret(v) for v in value)
    return False


class CfzsAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained Commitment & Secrets-Zero attestation ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise CfzsSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_cfzs_secret(payload):
            raise CfzsSecurityError("Sensitive secret or PII detected in CFZS payload")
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
    "commitment_coverage_pct": lambda t: float(t.get("commitment_coverage_pct", 0.0)) >= 75.0,
    "commitment_utilization_pct": lambda t: float(t.get("commitment_utilization_pct", 0.0)) >= 90.0,
    "static_ci_secrets_count": lambda t: int(t.get("static_ci_secrets_count", 99)) == 0,
    "vault_max_lease_minutes": lambda t: int(t.get("vault_max_lease_minutes", 9999)) <= 60,
    "secret_rotation_days": lambda t: int(t.get("secret_rotation_days", 999)) <= 30,
    "unallocated_discount_pct": lambda t: float(t.get("unallocated_discount_pct", 99.0)) <= 2.0,
    "effective_savings_rate_pct": lambda t: float(t.get("effective_savings_rate_pct", 0.0)) >= 28.0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "commitment_coverage_pct": lambda t: t.__setitem__("commitment_coverage_pct", 31.0),
    "commitment_utilization_pct": lambda t: t.__setitem__("commitment_utilization_pct", 54.0),
    "static_ci_secrets_count": lambda t: t.__setitem__("static_ci_secrets_count", 19),
    "vault_max_lease_minutes": lambda t: t.__setitem__("vault_max_lease_minutes", 2880),
    "secret_rotation_days": lambda t: t.__setitem__("secret_rotation_days", 210),
    "unallocated_discount_pct": lambda t: t.__setitem__("unallocated_discount_pct", 18.0),
    "effective_savings_rate_pct": lambda t: t.__setitem__("effective_savings_rate_pct", 9.0),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "commitment_coverage_pct": 83.0,
        "commitment_utilization_pct": 96.0,
        "static_ci_secrets_count": 0,
        "vault_max_lease_minutes": 30,
        "secret_rotation_days": 14,
        "unallocated_discount_pct": 0.6,
        "effective_savings_rate_pct": 35.0,
    }


class CfzsDriftMonitor:
    """7-signal Cloud Commitment FinOps & Secrets-Zero runtime telemetry drift monitor."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class CfzsReleaseGate:
    """Fail-closed release gate combining 18-rule CFZS audit, 7-signal drift & ESR floor."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        effective_savings_rate_pct: float,
    ) -> dict[str, Any]:
        audit = audit_cfzs_policy(policy)
        drift = CfzsDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if effective_savings_rate_pct < 28.0:
            blocking.append("ESR_BELOW_28_PCT")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "effective_savings_rate_pct": effective_savings_rate_pct,
            "blocking_reasons": blocking,
        }
