#!/usr/bin/env python3
"""HMAC-SHA256 Global SaaS Tax & Billing ledger, 7-signal drift monitor & fail-closed gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from saas_tax_billing_policy_auditor import audit_gstb_policy


class GstbSecurityError(ValueError):
    """Raised when payment/tax PII leakage or HMAC billing ledger tampering is detected."""


PII_AND_SECRET_PATTERNS = (
    re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14})\b"),
    re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bwhsec_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_gstb_pii(value: Any) -> bool:
    """Recursively scan tax logs, invoices, and webhook payloads for card PANs, SSNs, or keys."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in PII_AND_SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_gstb_pii(k) or contains_sensitive_gstb_pii(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_gstb_pii(v) for v in value)
    return False


class GstbAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained Global SaaS Tax & Billing audit ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise GstbSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_gstb_pii(payload):
            raise GstbSecurityError("Sensitive PAN, SSN, or Stripe secret detected in GSTB payload")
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
    "nexus_monitoring_coverage_pct": lambda t: float(t.get("nexus_monitoring_coverage_pct", 0.0)) >= 100.0,
    "eu_vat_evidence_match_pct": lambda t: float(t.get("eu_vat_evidence_match_pct", 0.0)) >= 98.0,
    "vies_validation_uptime_pct": lambda t: float(t.get("vies_validation_uptime_pct", 0.0)) >= 99.0,
    "idempotent_webhook_success_pct": lambda t: float(t.get("idempotent_webhook_success_pct", 0.0)) >= 99.9,
    "invoice_sequence_integrity_pct": lambda t: float(t.get("invoice_sequence_integrity_pct", 0.0)) >= 100.0,
    "tax_ledger_imbalance_micro_cents": lambda t: int(t.get("tax_ledger_imbalance_micro_cents", 99)) == 0,
    "filing_sla_days": lambda t: int(t.get("filing_sla_days", 99)) <= 15,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "nexus_monitoring_coverage_pct": lambda t: t.__setitem__("nexus_monitoring_coverage_pct", 72.0),
    "eu_vat_evidence_match_pct": lambda t: t.__setitem__("eu_vat_evidence_match_pct", 84.0),
    "vies_validation_uptime_pct": lambda t: t.__setitem__("vies_validation_uptime_pct", 88.0),
    "idempotent_webhook_success_pct": lambda t: t.__setitem__("idempotent_webhook_success_pct", 94.0),
    "invoice_sequence_integrity_pct": lambda t: t.__setitem__("invoice_sequence_integrity_pct", 96.0),
    "tax_ledger_imbalance_micro_cents": lambda t: t.__setitem__("tax_ledger_imbalance_micro_cents", 150),
    "filing_sla_days": lambda t: t.__setitem__("filing_sla_days", 32),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "nexus_monitoring_coverage_pct": 100.0,
        "eu_vat_evidence_match_pct": 99.5,
        "vies_validation_uptime_pct": 99.9,
        "idempotent_webhook_success_pct": 100.0,
        "invoice_sequence_integrity_pct": 100.0,
        "tax_ledger_imbalance_micro_cents": 0,
        "filing_sla_days": 6,
    }


class GstbDriftMonitor:
    """7-signal Global SaaS Tax & Billing runtime telemetry drift monitor."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class GstbReleaseGate:
    """Fail-closed release gate combining 18-rule GSTB audit, 7-signal drift & zero imbalance."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        imbalance_micro_cents: int,
    ) -> dict[str, Any]:
        audit = audit_gstb_policy(policy)
        drift = GstbDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if imbalance_micro_cents != 0:
            blocking.append("TAX_LEDGER_NONZERO_IMBALANCE")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "imbalance_micro_cents": imbalance_micro_cents,
            "blocking_reasons": blocking,
        }
