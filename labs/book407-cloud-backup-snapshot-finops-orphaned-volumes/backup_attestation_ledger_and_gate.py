#!/usr/bin/env python3
"""HMAC-SHA256 backup attestation ledger, 7-signal FinOps drift monitor & fail-closed gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from backup_snapshot_finops_policy_auditor import audit_backup_policy


class BackupSecurityError(ValueError):
    """Raised when secret leakage or ledger tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{12,}"),
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"aws_secret_access_key_[A-Za-z0-9_]{8,}"),
)


def contains_sensitive_backup_secret(value: Any) -> bool:
    """Recursively scan payloads for accidental credential leakage."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_backup_secret(k) or contains_sensitive_backup_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_backup_secret(v) for v in value)
    return False


class BackupAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained backup & sweep ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise BackupSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_backup_secret(payload):
            raise BackupSecurityError("Sensitive secret detected in attestation payload")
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
    "orphaned_volumes_count": lambda t: int(t.get("orphaned_volumes_count", 999)) == 0,
    "unreferenced_snapshots_count": lambda t: int(t.get("unreferenced_snapshots_count", 999)) == 0,
    "blended_cost_per_tb_usd": lambda t: float(t.get("blended_cost_per_tb_usd", 999.0)) <= 22.0,
    "unencrypted_snapshots": lambda t: int(t.get("unencrypted_snapshots", 99)) == 0,
    "restore_drill_age_days": lambda t: int(t.get("restore_drill_age_days", 999)) <= 30,
    "cross_region_waste_pct": lambda t: float(t.get("cross_region_waste_pct", 100.0)) <= 5.0,
    "vault_lock_bypass_events": lambda t: int(t.get("vault_lock_bypass_events", 99)) == 0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "orphaned_volumes_count": lambda t: t.__setitem__("orphaned_volumes_count", 17),
    "unreferenced_snapshots_count": lambda t: t.__setitem__("unreferenced_snapshots_count", 64),
    "blended_cost_per_tb_usd": lambda t: t.__setitem__("blended_cost_per_tb_usd", 58.90),
    "unencrypted_snapshots": lambda t: t.__setitem__("unencrypted_snapshots", 3),
    "restore_drill_age_days": lambda t: t.__setitem__("restore_drill_age_days", 95),
    "cross_region_waste_pct": lambda t: t.__setitem__("cross_region_waste_pct", 34.0),
    "vault_lock_bypass_events": lambda t: t.__setitem__("vault_lock_bypass_events", 1),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "orphaned_volumes_count": 0,
        "unreferenced_snapshots_count": 0,
        "blended_cost_per_tb_usd": 14.20,
        "unencrypted_snapshots": 0,
        "restore_drill_age_days": 10,
        "cross_region_waste_pct": 1.2,
        "vault_lock_bypass_events": 0,
    }


class BackupFinOpsDriftMonitor:
    """7-signal backup storage waste & security drift breaker."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class BackupFinOpsReleaseGate:
    """Fail-closed backup governance gate combining policy audit, drift, and savings score."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        savings_score: float,
    ) -> dict[str, Any]:
        audit = audit_backup_policy(policy)
        drift = BackupFinOpsDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if savings_score < 80.0:
            blocking.append("SAVINGS_SCORE_BELOW_80")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "savings_score": savings_score,
            "blocking_reasons": blocking,
        }
