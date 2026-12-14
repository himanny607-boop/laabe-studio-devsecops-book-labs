#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 371 Companion Lab (Lab #138): Observability Attestation Ledger, Drift Monitor & Release Gate
Zero third-party dependencies (Python 3.11+ pure stdlib).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

from observability_finops_policy_auditor import audit_observability_finops_policy

SENSITIVE_OBS_PATTERNS = [
    re.compile(r"dd_api_[A-Za-z0-9]{16,}"),
    re.compile(r"dd_app_[A-Za-z0-9]{16,}"),
    re.compile(r"glsa_[A-Za-z0-9_]{16,}"),
    re.compile(r"prom_tok_[A-Za-z0-9]{16,}"),
    re.compile(r"sk_live_[A-Za-z0-9]{16,}"),
]


class ObservabilitySecurityError(ValueError):
    """Raised when raw observability tokens or ledger tampering are detected."""


def contains_sensitive_observability_secret(payload: Any) -> bool:
    text = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    return any(p.search(text) for p in SENSITIVE_OBS_PATTERNS)


class ObservabilityAttestationLedger:
    """Append-only HMAC-SHA256 chained attestation log for OTel/FinOps config releases."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise ObservabilitySecurityError("HMAC key must be at least 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: List[Dict[str, Any]] = []

    def append(self, actor: str, action: str, details: Dict[str, Any]) -> Dict[str, Any]:
        if contains_sensitive_observability_secret(details):
            raise ObservabilitySecurityError("Raw observability API/app key detected in attestation payload")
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


class ObservabilityDriftMonitor:
    """7-signal runtime drift breaker for observability cost & collector reliability."""

    THRESHOLDS = {
        "cardinality_growth_pct": ("max", 15.0),
        "untagged_spend_pct": ("max", 2.0),
        "tail_sampler_drop_error_count": ("max", 0),
        "collector_queue_utilization_pct": ("max", 75.0),
        "log_index_daily_gb": ("max", 250.0),
        "pii_leak_events": ("max", 0),
        "monthly_burn_pace_pct": ("max", 102.0),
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


class ObservabilityReleaseGate:
    """Combined CI/CD release gate blocking unbudgeted cardinality or cost regressions."""

    def evaluate(self, policy: Dict[str, Any], telemetry: Dict[str, Any], savings_pct: float) -> Dict[str, Any]:
        audit = audit_observability_finops_policy(policy)
        drift = ObservabilityDriftMonitor().evaluate(telemetry)
        reasons: List[str] = [f["rule_id"] for f in audit["findings"] if f["level"] == "error"]
        reasons.extend(drift["breached_signals"])
        if savings_pct < 50.0:
            reasons.append("savings_pct_below_50")
        return {
            "approved": len(reasons) == 0,
            "blocking_reasons": reasons,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "savings_pct": savings_pct,
        }
