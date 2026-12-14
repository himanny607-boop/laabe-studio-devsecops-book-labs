#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 392 Companion Lab (Lab #149): Resilience Attestation Ledger, 7-Signal Drift Monitor & Release Gate
Tamper-evident HMAC-SHA256 evidence ledger + 7-signal resilience drift monitor + fail-closed gate.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

from dora_iso_soc2_policy_auditor import audit_resilience_policy

SENSITIVE_COMPLIANCE_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"dora_regulator_secret_[A-Za-z0-9_-]{12,}"),
    re.compile(r"soc2_auditor_token_[A-Za-z0-9_-]{12,}"),
    re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    re.compile(r"xoxb-[0-9A-Za-z-]{20,}"),
]


class ResilienceSecurityError(ValueError):
    """Raised when raw audit credentials, private keys, or ledger tampering are detected."""


def contains_sensitive_compliance_secret(payload: Any) -> bool:
    text = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    return any(p.search(text) for p in SENSITIVE_COMPLIANCE_PATTERNS)


class ResilienceAttestationLedger:
    """Append-only HMAC-SHA256 chained ledger for DORA drills, ISO evidence, and SOC 2 sign-offs."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise ResilienceSecurityError("HMAC key must be at least 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: List[Dict[str, Any]] = []

    def append(self, actor: str, action: str, details: Dict[str, Any]) -> Dict[str, Any]:
        if contains_sensitive_compliance_secret(details):
            raise ResilienceSecurityError("Raw compliance token or private key detected in payload")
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


class ResilienceDriftMonitor:
    """7-signal runtime drift monitor for RTO/RPO, unpatched CVEs, backup age, access reviews & evidence."""

    THRESHOLDS = {
        "evidence_automation_pct": ("min", 95.0),
        "tier0_rto_minutes": ("max", 15.0),
        "tier0_rpo_minutes": ("max", 5.0),
        "overdue_critical_cves": ("max", 0.0),
        "backup_restore_age_days": ("max", 7.0),
        "overdue_access_reviews": ("max", 0.0),
        "untested_critical_vendors": ("max", 0.0),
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


class OperationalResilienceReleaseGate:
    """Fail-closed release gate blocking deployments if DORA/ISO27001/SOC2 controls or drills drift."""

    def evaluate(
        self,
        policy: Dict[str, Any],
        telemetry: Dict[str, Any],
        resilience_readiness_score_pct: float,
    ) -> Dict[str, Any]:
        audit = audit_resilience_policy(policy)
        drift = ResilienceDriftMonitor().evaluate(telemetry)
        reasons: List[str] = [f["rule_id"] for f in audit["findings"] if f["level"] == "error"]
        reasons.extend(drift["breached_signals"])
        if resilience_readiness_score_pct < 95.0:
            reasons.append("resilience_readiness_below_95")
        return {
            "approved": len(reasons) == 0,
            "blocking_reasons": reasons,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "resilience_readiness_score_pct": resilience_readiness_score_pct,
        }
