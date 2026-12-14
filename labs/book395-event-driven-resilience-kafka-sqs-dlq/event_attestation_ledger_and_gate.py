#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 395 Companion Lab (Lab #150): Event Resilience Attestation Ledger, 7-Signal Drift Monitor & Gate
Tamper-evident HMAC-SHA256 ledger blocking raw Kafka SASL / AWS keys + fail-closed release gate.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

from event_dlq_policy_auditor import audit_event_dlq_policy

SENSITIVE_EVENT_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sasl_password_[A-Za-z0-9_-]{12,}"),
    re.compile(r"schema_registry_secret_[A-Za-z0-9_-]{10,}"),
    re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    re.compile(r"xoxb-[0-9A-Za-z-]{20,}"),
]


class EventResilienceSecurityError(ValueError):
    """Raised when raw broker credentials or ledger tampering are detected."""


def contains_sensitive_event_secret(payload: Any) -> bool:
    text = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    return any(p.search(text) for p in SENSITIVE_EVENT_PATTERNS)


class EventAttestationLedger:
    """Append-only HMAC-SHA256 chained ledger for schema evolutions, DLQ replays, and redrive actions."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise EventResilienceSecurityError("HMAC key must be at least 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: List[Dict[str, Any]] = []

    def append(self, actor: str, action: str, details: Dict[str, Any]) -> Dict[str, Any]:
        if contains_sensitive_event_secret(details):
            raise EventResilienceSecurityError("Raw Kafka/SQS credential or private key detected in payload")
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


class EventResilienceDriftMonitor:
    """7-signal runtime drift monitor for lag, DLQ inflow, rebalance storms, skew & visibility ratio."""

    THRESHOLDS = {
        "consumer_lag_p99_sec": ("max", 30.0),
        "dlq_inflow_rate_pct": ("max", 1.0),
        "rebalance_per_hour": ("max", 2.0),
        "visibility_timeout_ratio": ("min", 6.0),
        "partition_skew_pct": ("max", 15.0),
        "dedup_hit_integrity_pct": ("min", 99.9),
        "dlq_oldest_age_hours": ("max", 24.0),
    }

    def evaluate(self, telemetry: Dict[str, Any]) -> Dict[str, Any]:
        breached: List[str] = []
        for signal, (mode, limit) in self.THRESHOLDS.items():
            val = telemetry.get(signal)
            if not isinstance(val, (int, float)):
                breached.append(signal)
                continue
            if mode == "min" and val < limit:
                breached.append(signal)
            elif mode == "max" and val > limit:
                breached.append(signal)
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(self.THRESHOLDS),
        }


class EventResilienceReleaseGate:
    """Fail-closed release gate blocking deployments when EVDLQ policy, drift, or replay score fails."""

    def evaluate(
        self,
        policy: Dict[str, Any],
        telemetry: Dict[str, Any],
        resilience_readiness_score_pct: float,
    ) -> Dict[str, Any]:
        audit = audit_event_dlq_policy(policy)
        drift = EventResilienceDriftMonitor().evaluate(telemetry)
        reasons: List[str] = [f["rule_id"] for f in audit["findings"] if f["level"] == "error"]
        reasons.extend(drift["breached_signals"])
        if resilience_readiness_score_pct < 88.0:
            reasons.append("resilience_readiness_below_88")
        return {
            "approved": len(reasons) == 0,
            "blocking_reasons": reasons,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "resilience_readiness_score_pct": resilience_readiness_score_pct,
        }
