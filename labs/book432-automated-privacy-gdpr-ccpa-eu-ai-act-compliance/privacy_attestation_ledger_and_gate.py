#!/usr/bin/env python3
"""HMAC-SHA256 Privacy & EU AI-Act ledger, 7-signal drift monitor & fail-closed release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from privacy_ai_act_policy_auditor import audit_privacy_ai_act_policy


class PrivacyComplianceSecurityError(ValueError):
    """Raised when raw PII/secret leakage or ledger tampering is detected."""


SENSITIVE_PII_SECRET_PATTERNS = (
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"sk-proj-[A-Za-z0-9_-]{12,}"),
    re.compile(r"sk_live_[A-Za-z0-9]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"hf_[A-Za-z0-9]{16,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_pii_or_secret(value: Any) -> bool:
    """Recursively scan consent/DSAR/AI-Act telemetry payloads for raw PII or secrets."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SENSITIVE_PII_SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_pii_or_secret(k) or contains_sensitive_pii_or_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_pii_or_secret(v) for v in value)
    return False


class PrivacyAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained GDPR, CCPA & EU AI-Act compliance ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise PrivacyComplianceSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_pii_or_secret(payload):
            raise PrivacyComplianceSecurityError("Sensitive PII or secret detected in Privacy ledger payload")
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
    "dsar_p95_days": lambda t: int(t.get("dsar_p95_days", 999)) <= 30,
    "gpc_honor_rate_pct": lambda t: float(t.get("gpc_honor_rate_pct", 0.0)) >= 99.0,
    "pii_leak_events": lambda t: int(t.get("pii_leak_events", 999)) == 0,
    "ropa_freshness_hours": lambda t: int(t.get("ropa_freshness_hours", 999)) <= 24,
    "consent_parity_pct": lambda t: float(t.get("consent_parity_pct", 0.0)) >= 98.0,
    "ai_act_fria_coverage_pct": lambda t: float(t.get("ai_act_fria_coverage_pct", 0.0)) >= 100.0,
    "unmapped_vendor_pct": lambda t: float(t.get("unmapped_vendor_pct", 99.0)) <= 1.0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "dsar_p95_days": lambda t: t.__setitem__("dsar_p95_days", 68),
    "gpc_honor_rate_pct": lambda t: t.__setitem__("gpc_honor_rate_pct", 72.0),
    "pii_leak_events": lambda t: t.__setitem__("pii_leak_events", 5),
    "ropa_freshness_hours": lambda t: t.__setitem__("ropa_freshness_hours", 140),
    "consent_parity_pct": lambda t: t.__setitem__("consent_parity_pct", 64.0),
    "ai_act_fria_coverage_pct": lambda t: t.__setitem__("ai_act_fria_coverage_pct", 55.0),
    "unmapped_vendor_pct": lambda t: t.__setitem__("unmapped_vendor_pct", 18.0),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "dsar_p95_days": 11,
        "gpc_honor_rate_pct": 99.9,
        "pii_leak_events": 0,
        "ropa_freshness_hours": 5,
        "consent_parity_pct": 99.8,
        "ai_act_fria_coverage_pct": 100.0,
        "unmapped_vendor_pct": 0.2,
    }


class PrivacyDriftMonitor:
    """7-signal GDPR, CCPA & EU AI-Act continuous privacy drift monitor."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class PrivacyAiActReleaseGate:
    """Fail-closed release gate combining 18-rule PRVA audit, 7-signal drift & readiness floor."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        readiness_score: float,
    ) -> dict[str, Any]:
        audit = audit_privacy_ai_act_policy(policy)
        drift = PrivacyDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if readiness_score < 90.0:
            blocking.append("PRIVACY_READINESS_BELOW_90")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "readiness_score": readiness_score,
            "blocking_reasons": blocking,
        }
