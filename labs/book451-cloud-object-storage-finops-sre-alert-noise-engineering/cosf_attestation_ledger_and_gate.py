#!/usr/bin/env python3
"""HMAC-SHA256 Storage FinOps & SRE Alert-Noise audit ledger, 7-signal drift monitor & release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from object_storage_sre_policy_auditor import audit_cosf_policy


class CosfSecurityError(ValueError):
    """Raised when storage/cloud credentials leak or HMAC audit chain tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"GOOG[A-Za-z0-9_-]{20,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"xoxb-[0-9A-Za-z-]{18,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_cosf_secret(value: Any) -> bool:
    """Recursively scan bucket policies, lifecycle logs, and alert payloads for plaintext keys."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_cosf_secret(k) or contains_sensitive_cosf_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_cosf_secret(v) for v in value)
    return False


class CosfAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained Storage FinOps & SRE alert governance ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise CosfSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_cosf_secret(payload):
            raise CosfSecurityError("Sensitive storage or alert secret detected in COSF payload")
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
    "lifecycle_bucket_coverage_pct": lambda t: float(t.get("lifecycle_bucket_coverage_pct", 0.0)) >= 98.0,
    "egress_cost_share_pct": lambda t: float(t.get("egress_cost_share_pct", 99.0)) <= 12.0,
    "orphan_multipart_gb": lambda t: float(t.get("orphan_multipart_gb", 9999.0)) <= 5.0,
    "actionable_page_ratio_pct": lambda t: float(t.get("actionable_page_ratio_pct", 0.0)) >= 85.0,
    "alert_flap_rate_pct": lambda t: float(t.get("alert_flap_rate_pct", 99.0)) <= 3.0,
    "p95_mtta_minutes": lambda t: float(t.get("p95_mtta_minutes", 99.0)) <= 5.0,
    "unallocated_storage_variance_pct": lambda t: float(t.get("unallocated_storage_variance_pct", 99.0)) <= 1.0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "lifecycle_bucket_coverage_pct": lambda t: t.__setitem__("lifecycle_bucket_coverage_pct", 61.0),
    "egress_cost_share_pct": lambda t: t.__setitem__("egress_cost_share_pct", 38.0),
    "orphan_multipart_gb": lambda t: t.__setitem__("orphan_multipart_gb", 420.0),
    "actionable_page_ratio_pct": lambda t: t.__setitem__("actionable_page_ratio_pct", 39.0),
    "alert_flap_rate_pct": lambda t: t.__setitem__("alert_flap_rate_pct", 19.0),
    "p95_mtta_minutes": lambda t: t.__setitem__("p95_mtta_minutes", 24.0),
    "unallocated_storage_variance_pct": lambda t: t.__setitem__("unallocated_storage_variance_pct", 14.0),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "lifecycle_bucket_coverage_pct": 100.0,
        "egress_cost_share_pct": 6.0,
        "orphan_multipart_gb": 0.2,
        "actionable_page_ratio_pct": 93.0,
        "alert_flap_rate_pct": 1.1,
        "p95_mtta_minutes": 2.8,
        "unallocated_storage_variance_pct": 0.2,
    }


class CosfDriftMonitor:
    """7-signal Cloud Object-Storage FinOps & SRE Alert-Noise runtime drift monitor."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class CosfReleaseGate:
    """Fail-closed release gate combining 18-rule COSF audit, 7-signal drift & actionable-page SLA."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        actionable_page_ratio_pct: float,
    ) -> dict[str, Any]:
        audit = audit_cosf_policy(policy)
        drift = CosfDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if actionable_page_ratio_pct < 85.0:
            blocking.append("ACTIONABLE_PAGE_RATIO_BELOW_85")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "actionable_page_ratio_pct": actionable_page_ratio_pct,
            "blocking_reasons": blocking,
        }
