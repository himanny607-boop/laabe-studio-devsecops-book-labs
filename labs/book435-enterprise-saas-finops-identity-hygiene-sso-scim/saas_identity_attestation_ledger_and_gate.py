#!/usr/bin/env python3
"""HMAC-SHA256 SaaS FinOps & Identity ledger, 7-signal drift monitor & fail-closed release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from saas_finops_identity_auditor import audit_saas_identity_policy


class SaasIdentitySecurityError(ValueError):
    """Raised when API token/PII leakage in SaaS/SCIM logs or ledger tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"xoxb-[0-9A-Za-z-]{16,}"),
    re.compile(r"sk-proj-[A-Za-z0-9_-]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_saas_secret(value: Any) -> bool:
    """Recursively scan SCIM logs and SaaS billing payloads for secrets or PII."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_saas_secret(k) or contains_sensitive_saas_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_saas_secret(v) for v in value)
    return False


class SaasFinOpsAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained SaaS FinOps & Identity Hygiene ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise SaasIdentitySecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_saas_secret(payload):
            raise SaasIdentitySecurityError("Sensitive secret or PII detected in SaaS FinOps payload")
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
    "scim_deprovision_minutes": lambda t: int(t.get("scim_deprovision_minutes", 999)) <= 15,
    "dormant_seat_pct": lambda t: float(t.get("dormant_seat_pct", 99.0)) <= 12.0,
    "shadow_oauth_apps": lambda t: int(t.get("shadow_oauth_apps", 99)) == 0,
    "mfa_phishing_resistant_pct": lambda t: float(t.get("mfa_phishing_resistant_pct", 0.0)) >= 98.0,
    "orphaned_service_accounts": lambda t: int(t.get("orphaned_service_accounts", 99)) == 0,
    "active_seat_utilization_pct": lambda t: float(t.get("active_seat_utilization_pct", 0.0)) >= 82.0,
    "unattributed_saas_spend_pct": lambda t: float(t.get("unattributed_saas_spend_pct", 99.0)) <= 2.0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "scim_deprovision_minutes": lambda t: t.__setitem__("scim_deprovision_minutes", 180),
    "dormant_seat_pct": lambda t: t.__setitem__("dormant_seat_pct", 34.0),
    "shadow_oauth_apps": lambda t: t.__setitem__("shadow_oauth_apps", 11),
    "mfa_phishing_resistant_pct": lambda t: t.__setitem__("mfa_phishing_resistant_pct", 76.0),
    "orphaned_service_accounts": lambda t: t.__setitem__("orphaned_service_accounts", 6),
    "active_seat_utilization_pct": lambda t: t.__setitem__("active_seat_utilization_pct", 54.0),
    "unattributed_saas_spend_pct": lambda t: t.__setitem__("unattributed_saas_spend_pct", 18.0),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "scim_deprovision_minutes": 6,
        "dormant_seat_pct": 5.5,
        "shadow_oauth_apps": 0,
        "mfa_phishing_resistant_pct": 99.6,
        "orphaned_service_accounts": 0,
        "active_seat_utilization_pct": 89.0,
        "unattributed_saas_spend_pct": 0.4,
    }


class SaasIdentityDriftMonitor:
    """7-signal Enterprise SaaS FinOps & SSO/SCIM telemetry drift monitor."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class SaasFinOpsReleaseGate:
    """Fail-closed release gate combining 18-rule SFID audit, 7-signal drift & savings floor."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        savings_pct: float,
    ) -> dict[str, Any]:
        audit = audit_saas_identity_policy(policy)
        drift = SaasIdentityDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if savings_pct < 20.0:
            blocking.append("SAVINGS_PCT_BELOW_20")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "savings_pct": savings_pct,
            "blocking_reasons": blocking,
        }
