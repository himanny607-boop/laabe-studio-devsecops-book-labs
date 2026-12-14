#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 379 Companion Lab (Lab #142): DB Migration & DR Attestation Ledger, Drift Monitor & Release Gate
Zero third-party dependencies (Python 3.11+ pure stdlib).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

from db_migration_dr_policy_auditor import audit_db_dr_policy

SENSITIVE_DB_PATTERNS = [
    re.compile(r"postgres(?:ql)?://[^:\s]+:[^@\s]+@"),
    re.compile(r"mysql://[^:\s]+:[^@\s]+@"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"db_rep_secret_[A-Za-z0-9_-]{12,}"),
    re.compile(r"pitr_kms_tok_[A-Za-z0-9]{12,}"),
]


class DbDrSecurityError(ValueError):
    """Raised when raw database credentials or ledger tampering are detected."""


def contains_sensitive_db_secret(payload: Any) -> bool:
    text = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    return any(p.search(text) for p in SENSITIVE_DB_PATTERNS)


class DbDrAttestationLedger:
    """Append-only HMAC-SHA256 chained attestation ledger for schema cutovers and DR failover drills."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise DbDrSecurityError("HMAC key must be at least 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: List[Dict[str, Any]] = []

    def append(self, actor: str, action: str, details: Dict[str, Any]) -> Dict[str, Any]:
        if contains_sensitive_db_secret(details):
            raise DbDrSecurityError("Raw database credential or secret detected in attestation payload")
        prev_hash = self._entries[-1]["entry_hmac"] if self._entries else "0" * 64
        body = {
            "seq": len(self._entries) + 1,
            "actor": actor,
            "action": action,
            "details": details,
            "prev_hash": prev_hash,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        entry = {**body, "entry_hmac": sig}
        self._entries.append(entry)
        return entry

    def verify_chain(self) -> bool:
        expected_prev = "0" * 64
        for idx, entry in enumerate(self._entries, start=1):
            if entry.get("seq") != idx or entry.get("prev_hash") != expected_prev:
                return False
            body = {k: entry[k] for k in ("seq", "actor", "action", "details", "prev_hash")}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            sig = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, entry.get("entry_hmac", "")):
                return False
            expected_prev = sig
        return True


class DbDrDriftMonitor:
    """7-signal runtime drift breaker for database migrations and multi-region DR health."""

    THRESHOLDS = {
        "replication_lag_ms": ("max", 1200.0),
        "blocked_lock_waiters": ("max", 2),
        "deadlocks_per_min": ("max", 1),
        "rpo_breach_events": ("max", 0),
        "split_brain_alerts": ("max", 0),
        "pitr_wal_age_seconds": ("max", 60.0),
        "pool_saturation_pct": ("max", 82.0),
    }

    def evaluate(self, telemetry: Dict[str, Any]) -> Dict[str, Any]:
        breached: List[str] = []
        for signal, (mode, limit) in self.THRESHOLDS.items():
            val = telemetry.get(signal)
            if not isinstance(val, (int, float)):
                breached.append(signal)
                continue
            if mode == "max" and val > limit:
                breached.append(signal)
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(self.THRESHOLDS),
        }


class DbDrReleaseGate:
    """Combined release gate blocking unsafe migrations or degraded DR readiness."""

    def evaluate(self, policy: Dict[str, Any], telemetry: Dict[str, Any], dr_readiness_pct: float) -> Dict[str, Any]:
        audit = audit_db_dr_policy(policy)
        drift = DbDrDriftMonitor().evaluate(telemetry)
        reasons: List[str] = [f["rule_id"] for f in audit["findings"] if f["level"] == "error"]
        reasons.extend(drift["breached_signals"])
        if dr_readiness_pct < 95.0:
            reasons.append("dr_readiness_below_95")
        return {
            "approved": len(reasons) == 0,
            "blocking_reasons": reasons,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "dr_readiness_pct": dr_readiness_pct,
        }
