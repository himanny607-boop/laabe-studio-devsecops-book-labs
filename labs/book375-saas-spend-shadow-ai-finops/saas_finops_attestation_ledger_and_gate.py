#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 375 Companion Lab (Lab #140): SaaS FinOps Attestation Ledger, Drift Monitor & Release Gate
Zero third-party dependencies (Python 3.11+ pure stdlib).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

from saas_shadow_ai_policy_auditor import audit_saas_finops_policy

SENSITIVE_SAAS_PATTERNS = [
    re.compile(r"sk_proj_[A-Za-z0-9_-]{16,}"),
    re.compile(r"xoxb-[0-9A-Za-z-]{16,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"sso_tok_[A-Za-z0-9]{16,}"),
    re.compile(r"vcard_sec_[A-Za-z0-9]{16,}"),
]


class SaaSFinOpsSecurityError(ValueError):
    """Raised when raw SaaS/AI credentials or ledger tampering are detected."""


def contains_sensitive_saas_secret(payload: Any) -> bool:
    text = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    return any(p.search(text) for p in SENSITIVE_SAAS_PATTERNS)


class SaaSFinOpsAttestationLedger:
    """Append-only HMAC-SHA256 chained attestation ledger for SaaS license & AI gateway changes."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise SaaSFinOpsSecurityError("HMAC key must be at least 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: List[Dict[str, Any]] = []

    def append(self, actor: str, action: str, details: Dict[str, Any]) -> Dict[str, Any]:
        if contains_sensitive_saas_secret(details):
            raise SaaSFinOpsSecurityError("Raw SaaS/AI API credential detected in attestation payload")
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


class SaaSFinOpsDriftMonitor:
    """7-signal runtime drift breaker for SaaS waste and Shadow AI sprawl."""

    THRESHOLDS = {
        "dormant_seat_pct": ("max", 8.0),
        "unapproved_shadow_ai_apps": ("max", 0),
        "orphan_offboarded_accounts": ("max", 0),
        "duplicate_ai_copilot_pct": ("max", 3.0),
        "untagged_saas_spend_pct": ("max", 2.5),
        "dlp_shadow_ai_incidents": ("max", 0),
        "monthly_saas_burn_pace_pct": ("max", 102.0),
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


class SaaSFinOpsReleaseGate:
    """Combined governance gate blocking unbudgeted SaaS renewals or Shadow AI drift."""

    def evaluate(self, policy: Dict[str, Any], telemetry: Dict[str, Any], recovery_pct: float) -> Dict[str, Any]:
        audit = audit_saas_finops_policy(policy)
        drift = SaaSFinOpsDriftMonitor().evaluate(telemetry)
        reasons: List[str] = [f["rule_id"] for f in audit["findings"] if f["level"] == "error"]
        reasons.extend(drift["breached_signals"])
        if recovery_pct < 25.0:
            reasons.append("recovery_pct_below_25")
        return {
            "approved": len(reasons) == 0,
            "blocking_reasons": reasons,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "recovery_pct": recovery_pct,
        }
