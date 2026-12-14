#!/usr/bin/env python3
"""HMAC-SHA256 compliance evidence ledger, 7-signal drift monitor & fail-closed release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from compliance_policy_auditor import audit_compliance_policy


class ComplianceSecurityError(ValueError):
    """Raised when PII/secret leakage or compliance ledger tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"sk-proj-[A-Za-z0-9_-]{12,}"),
    re.compile(r"sk_live_[A-Za-z0-9]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{12,}"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_compliance_secret(value: Any) -> bool:
    """Recursively scan compliance evidence payloads for raw keys, tokens, or SSNs."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_compliance_secret(k) or contains_sensitive_compliance_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_compliance_secret(v) for v in value)
    return False


class ComplianceAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained SOC2 & ISO-27001 evidence ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise ComplianceSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_compliance_secret(payload):
            raise ComplianceSecurityError("Sensitive secret or PII detected in compliance evidence payload")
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
    "evidence_freshness_hours": lambda t: float(t.get("evidence_freshness_hours", 999.0)) <= 24.0,
    "offboarding_max_hours": lambda t: float(t.get("offboarding_max_hours", 999.0)) <= 4.0,
    "overdue_access_reviews": lambda t: int(t.get("overdue_access_reviews", 999)) == 0,
    "open_critical_cves": lambda t: int(t.get("open_critical_cves", 999)) == 0,
    "siem_coverage_pct": lambda t: float(t.get("siem_coverage_pct", 0.0)) >= 98.0,
    "backup_restore_age_days": lambda t: int(t.get("backup_restore_age_days", 999)) <= 90,
    "unmapped_controls_count": lambda t: int(t.get("unmapped_controls_count", 999)) == 0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "evidence_freshness_hours": lambda t: t.__setitem__("evidence_freshness_hours", 72.0),
    "offboarding_max_hours": lambda t: t.__setitem__("offboarding_max_hours", 18.0),
    "overdue_access_reviews": lambda t: t.__setitem__("overdue_access_reviews", 7),
    "open_critical_cves": lambda t: t.__setitem__("open_critical_cves", 3),
    "siem_coverage_pct": lambda t: t.__setitem__("siem_coverage_pct", 82.5),
    "backup_restore_age_days": lambda t: t.__setitem__("backup_restore_age_days", 195),
    "unmapped_controls_count": lambda t: t.__setitem__("unmapped_controls_count", 4),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "evidence_freshness_hours": 4.5,
        "offboarding_max_hours": 1.2,
        "overdue_access_reviews": 0,
        "open_critical_cves": 0,
        "siem_coverage_pct": 99.4,
        "backup_restore_age_days": 21,
        "unmapped_controls_count": 0,
    }


class ComplianceDriftMonitor:
    """7-signal continuous SOC2 & ISO-27001 control drift detector."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class ComplianceReleaseGate:
    """Fail-closed release gate combining 18-rule audit, 7-signal drift, and readiness score."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        readiness_score: float,
    ) -> dict[str, Any]:
        audit = audit_compliance_policy(policy)
        drift = ComplianceDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if readiness_score < 88.0:
            blocking.append("READINESS_SCORE_BELOW_88")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "readiness_score": readiness_score,
            "blocking_reasons": blocking,
        }
