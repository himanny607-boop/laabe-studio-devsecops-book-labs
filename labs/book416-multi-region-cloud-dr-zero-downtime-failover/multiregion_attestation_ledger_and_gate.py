#!/usr/bin/env python3
"""HMAC-SHA256 multi-region DR attestation ledger, 7-signal drift monitor & fail-closed gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from multiregion_dr_policy_auditor import audit_multiregion_dr_policy


class MultiRegionDrSecurityError(ValueError):
    """Raised when credential leakage or DR audit tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{12,}"),
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"postgres://[^:\s]+:[^@\s]{6,}@"),
)


def contains_sensitive_dr_secret(value: Any) -> bool:
    """Recursively scan DR audit payloads for cloud or DB credential leakage."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_dr_secret(k) or contains_sensitive_dr_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_dr_secret(v) for v in value)
    return False


class MultiRegionDrAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained regional failover & gameday drill ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise MultiRegionDrSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_dr_secret(payload):
            raise MultiRegionDrSecurityError("Sensitive credential detected in DR attestation payload")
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
    "replication_lag_seconds": lambda t: float(t.get("replication_lag_seconds", 999.0)) <= 5.0,
    "rto_drill_seconds": lambda t: float(t.get("rto_drill_seconds", 999.0)) <= 60.0,
    "standby_warmth_ratio": lambda t: float(t.get("standby_warmth_ratio", 0.0)) >= 0.75,
    "health_check_false_positive_rate": lambda t: float(t.get("health_check_false_positive_rate", 9.9)) <= 0.01,
    "split_brain_fence_violations": lambda t: int(t.get("split_brain_fence_violations", 99)) == 0,
    "cross_region_egress_anomaly_pct": lambda t: float(t.get("cross_region_egress_anomaly_pct", 999.0)) <= 20.0,
    "pitr_backup_age_hours": lambda t: float(t.get("pitr_backup_age_hours", 999.0)) <= 24.0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "replication_lag_seconds": lambda t: t.__setitem__("replication_lag_seconds", 62.0),
    "rto_drill_seconds": lambda t: t.__setitem__("rto_drill_seconds", 340.0),
    "standby_warmth_ratio": lambda t: t.__setitem__("standby_warmth_ratio", 0.22),
    "health_check_false_positive_rate": lambda t: t.__setitem__("health_check_false_positive_rate", 0.19),
    "split_brain_fence_violations": lambda t: t.__setitem__("split_brain_fence_violations", 2),
    "cross_region_egress_anomaly_pct": lambda t: t.__setitem__("cross_region_egress_anomaly_pct", 88.0),
    "pitr_backup_age_hours": lambda t: t.__setitem__("pitr_backup_age_hours", 96.0),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "replication_lag_seconds": 1.6,
        "rto_drill_seconds": 36.0,
        "standby_warmth_ratio": 0.88,
        "health_check_false_positive_rate": 0.002,
        "split_brain_fence_violations": 0,
        "cross_region_egress_anomaly_pct": 4.5,
        "pitr_backup_age_hours": 3.0,
    }


class MultiRegionDrDriftMonitor:
    """7-signal replication lag, standby warmth & split-brain DR drift breaker."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class MultiRegionDrReleaseGate:
    """Fail-closed release gate combining 18-rule audit, 7-signal drift, and failover readiness score."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        readiness_score: float,
    ) -> dict[str, Any]:
        audit = audit_multiregion_dr_policy(policy)
        drift = MultiRegionDrDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if readiness_score < 85.0:
            blocking.append("READINESS_SCORE_BELOW_85")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "readiness_score": readiness_score,
            "blocking_reasons": blocking,
        }
