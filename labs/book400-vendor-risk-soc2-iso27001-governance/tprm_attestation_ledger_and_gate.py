#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 400 🏆 400th Milestone Companion Lab (Lab #153): TPRM & SOC2/ISO27001 Attestation Ledger, Drift Monitor & Gate
Tamper-evident HMAC-SHA256 ledger blocking raw vendor API secrets/keys + fail-closed governance gate.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

from tprm_soc2_iso27001_policy_auditor import audit_tprm_governance_policy

SENSITIVE_TPRM_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"vendor_api_secret_[A-Za-z0-9_-]{12,}"),
    re.compile(r"soc2_signing_token_[A-Za-z0-9_-]{10,}"),
    re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    re.compile(r"sk_live_[A-Za-z0-9]{20,}"),
]


class TprmGovernanceSecurityError(ValueError):
    """Raised when raw vendor/audit credentials or ledger tampering are detected."""


def contains_sensitive_tprm_secret(payload: Any) -> bool:
    text = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    return any(p.search(text) for p in SENSITIVE_TPRM_PATTERNS)


class TprmAttestationLedger:
    """Append-only HMAC-SHA256 chained ledger for vendor reviews, SOC 2 evidence packs, and exit drills."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise TprmGovernanceSecurityError("HMAC key must be at least 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: List[Dict[str, Any]] = []

    def append(self, actor: str, action: str, details: Dict[str, Any]) -> Dict[str, Any]:
        if contains_sensitive_tprm_secret(details):
            raise TprmGovernanceSecurityError("Raw vendor secret, audit token, or private key detected")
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


class TprmContinuousDriftMonitor:
    """7-signal runtime drift monitor for SOC2/ISO evidence freshness, vendor CVEs, concentration & recerts."""

    THRESHOLDS = {
        "evidence_staleness_hours": ("max", 24.0),
        "overdue_vendor_reviews": ("max", 0.0),
        "critical_vendor_cve_age_days": ("max", 14.0),
        "shadow_vendor_count": ("max", 0.0),
        "vendor_concentration_pct": ("max", 30.0),
        "access_recert_compliance_pct": ("min", 98.0),
        "breach_sla_violations": ("max", 0.0),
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


class TprmGovernanceReleaseGate:
    """Fail-closed release gate blocking vendor onboarding or audit sign-off when TPRM/SOC2/ISO fails."""

    def evaluate(
        self,
        policy: Dict[str, Any],
        telemetry: Dict[str, Any],
        governance_readiness_score_pct: float,
    ) -> Dict[str, Any]:
        audit = audit_tprm_governance_policy(policy)
        drift = TprmContinuousDriftMonitor().evaluate(telemetry)
        reasons: List[str] = [f["rule_id"] for f in audit["findings"] if f["level"] == "error"]
        reasons.extend(drift["breached_signals"])
        if governance_readiness_score_pct < 88.0:
            reasons.append("governance_readiness_below_88")
        return {
            "approved": len(reasons) == 0,
            "blocking_reasons": reasons,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "governance_readiness_score_pct": governance_readiness_score_pct,
        }
