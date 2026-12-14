#!/usr/bin/env python3
"""HMAC-SHA256 billing attestation ledger, 7-signal drift monitor & fail-closed release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from billing_policy_auditor import audit_billing_policy


class BillingSecurityError(ValueError):
    """Raised when payment secret leakage or ledger tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"sk_live_[A-Za-z0-9]{12,}"),
    re.compile(r"rk_live_[A-Za-z0-9]{12,}"),
    re.compile(r"whsec_[A-Za-z0-9]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{12,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_billing_secret(value: Any) -> bool:
    """Recursively scan billing payloads for payment or API secret leakage."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_billing_secret(k) or contains_sensitive_billing_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_billing_secret(v) for v in value)
    return False


class BillingAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained rating & invoice audit ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise BillingSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_billing_secret(payload):
            raise BillingSecurityError("Sensitive billing secret detected in attestation payload")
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
    "metering_lag_seconds": lambda t: float(t.get("metering_lag_seconds", 9999.0)) <= 60.0,
    "duplicate_event_leak_rate": lambda t: float(t.get("duplicate_event_leak_rate", 9.9)) <= 0.001,
    "ledger_imbalance_cents": lambda t: int(t.get("ledger_imbalance_cents", 99)) == 0,
    "rating_precision_drift_bps": lambda t: float(t.get("rating_precision_drift_bps", 99.0)) <= 1.0,
    "failed_invoice_dunning_rate": lambda t: float(t.get("failed_invoice_dunning_rate", 9.9)) <= 0.03,
    "ai_gross_margin_pct": lambda t: float(t.get("ai_gross_margin_pct", 0.0)) >= 65.0,
    "unbilled_usage_leakage_pct": lambda t: float(t.get("unbilled_usage_leakage_pct", 99.0)) <= 0.25,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "metering_lag_seconds": lambda t: t.__setitem__("metering_lag_seconds", 540.0),
    "duplicate_event_leak_rate": lambda t: t.__setitem__("duplicate_event_leak_rate", 0.045),
    "ledger_imbalance_cents": lambda t: t.__setitem__("ledger_imbalance_cents", 420),
    "rating_precision_drift_bps": lambda t: t.__setitem__("rating_precision_drift_bps", 28.0),
    "failed_invoice_dunning_rate": lambda t: t.__setitem__("failed_invoice_dunning_rate", 0.14),
    "ai_gross_margin_pct": lambda t: t.__setitem__("ai_gross_margin_pct", 39.0),
    "unbilled_usage_leakage_pct": lambda t: t.__setitem__("unbilled_usage_leakage_pct", 4.8),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "metering_lag_seconds": 11.0,
        "duplicate_event_leak_rate": 0.0,
        "ledger_imbalance_cents": 0,
        "rating_precision_drift_bps": 0.0,
        "failed_invoice_dunning_rate": 0.012,
        "ai_gross_margin_pct": 74.5,
        "unbilled_usage_leakage_pct": 0.04,
    }


class BillingDriftMonitor:
    """7-signal metering, ledger & revenue leakage drift breaker."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class BillingReleaseGate:
    """Fail-closed release gate combining 18-rule audit, 7-signal drift, and billing integrity score."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        integrity_score: float,
    ) -> dict[str, Any]:
        audit = audit_billing_policy(policy)
        drift = BillingDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if integrity_score < 85.0:
            blocking.append("INTEGRITY_SCORE_BELOW_85")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "integrity_score": integrity_score,
            "blocking_reasons": blocking,
        }
