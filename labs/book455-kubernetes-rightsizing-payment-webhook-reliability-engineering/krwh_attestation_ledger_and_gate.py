#!/usr/bin/env python3
"""HMAC-SHA256 K8s Rightsizing & Payment Webhook audit ledger, 7-signal drift monitor & release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from k8s_webhook_policy_auditor import audit_krwh_policy


class KrwhSecurityError(ValueError):
    """Raised when webhook/cloud credentials leak or HMAC audit chain tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"whsec_[A-Za-z0-9]{16,}"),
    re.compile(r"sk_live_[A-Za-z0-9]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_krwh_secret(value: Any) -> bool:
    """Recursively scan K8s manifests, webhook DLQ dumps, and audit payloads for plaintext secrets."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_krwh_secret(k) or contains_sensitive_krwh_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_krwh_secret(v) for v in value)
    return False


class KrwhAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained K8s rightsizing & webhook governance ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise KrwhSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_krwh_secret(payload):
            raise KrwhSecurityError("Sensitive webhook or cloud secret detected in KRWH payload")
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
    "cluster_cpu_slack_pct": lambda t: float(t.get("cluster_cpu_slack_pct", 99.0)) <= 25.0,
    "cluster_memory_slack_pct": lambda t: float(t.get("cluster_memory_slack_pct", 99.0)) <= 20.0,
    "orphan_pvc_count": lambda t: int(t.get("orphan_pvc_count", 999)) == 0,
    "webhook_hmac_pass_rate_pct": lambda t: float(t.get("webhook_hmac_pass_rate_pct", 0.0)) >= 100.0,
    "webhook_ack_p99_ms": lambda t: float(t.get("webhook_ack_p99_ms", 9999.0)) <= 250.0,
    "dlq_max_unresolved_hours": lambda t: float(t.get("dlq_max_unresolved_hours", 99.0)) <= 4.0,
    "double_charge_incident_count": lambda t: int(t.get("double_charge_incident_count", 99)) == 0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "cluster_cpu_slack_pct": lambda t: t.__setitem__("cluster_cpu_slack_pct", 64.0),
    "cluster_memory_slack_pct": lambda t: t.__setitem__("cluster_memory_slack_pct", 52.0),
    "orphan_pvc_count": lambda t: t.__setitem__("orphan_pvc_count", 19),
    "webhook_hmac_pass_rate_pct": lambda t: t.__setitem__("webhook_hmac_pass_rate_pct", 94.0),
    "webhook_ack_p99_ms": lambda t: t.__setitem__("webhook_ack_p99_ms", 1800.0),
    "dlq_max_unresolved_hours": lambda t: t.__setitem__("dlq_max_unresolved_hours", 36.0),
    "double_charge_incident_count": lambda t: t.__setitem__("double_charge_incident_count", 3),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "cluster_cpu_slack_pct": 12.0,
        "cluster_memory_slack_pct": 10.5,
        "orphan_pvc_count": 0,
        "webhook_hmac_pass_rate_pct": 100.0,
        "webhook_ack_p99_ms": 88.0,
        "dlq_max_unresolved_hours": 0.5,
        "double_charge_incident_count": 0,
    }


class KrwhDriftMonitor:
    """7-signal Kubernetes Rightsizing & Payment Webhook runtime drift monitor."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class KrwhReleaseGate:
    """Fail-closed release gate combining 18-rule KRWH audit, 7-signal drift & idempotency SLA."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        idempotency_coverage_pct: float,
    ) -> dict[str, Any]:
        audit = audit_krwh_policy(policy)
        drift = KrwhDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if idempotency_coverage_pct < 100.0:
            blocking.append("IDEMPOTENCY_COVERAGE_BELOW_100")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "idempotency_coverage_pct": idempotency_coverage_pct,
            "blocking_reasons": blocking,
        }
