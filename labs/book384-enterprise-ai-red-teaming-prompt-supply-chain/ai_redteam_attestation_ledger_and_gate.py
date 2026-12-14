#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 384 Companion Lab (Lab #145): AI Red-Team Attestation Ledger, 7-Signal Drift Monitor & Release Gate
Zero third-party dependencies (Python 3.11+ pure stdlib).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

from ai_redteam_policy_auditor import audit_ai_redteam_policy

SENSITIVE_AI_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"mcp_srv_tok_[A-Za-z0-9_-]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
]


class AiRedTeamLedgerError(ValueError):
    """Raised when raw secrets or ledger tampering are detected."""


def contains_sensitive_ai_secret(payload: Any) -> bool:
    text = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    return any(p.search(text) for p in SENSITIVE_AI_PATTERNS)


class AiRedTeamAttestationLedger:
    """Append-only HMAC-SHA256 chained ledger for prompt manifests, red-team campaigns, and DLP audits."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise AiRedTeamLedgerError("HMAC key must be at least 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: List[Dict[str, Any]] = []

    def append(self, actor: str, action: str, details: Dict[str, Any]) -> Dict[str, Any]:
        if contains_sensitive_ai_secret(details):
            raise AiRedTeamLedgerError("Raw API key, SSN, or private key detected in red-team ledger payload")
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


class AiRedTeamDriftMonitor:
    """7-signal runtime defense monitor for prompt poisoning, markdown beacons, canaries & exfil."""

    THRESHOLDS = {
        "jailbreak_bypass_pct": ("max", 2.0),
        "exfiltration_beacon_hits": ("max", 0),
        "canary_leak_events": ("max", 0),
        "unsigned_prompt_loads": ("max", 0),
        "rag_poisoning_escapes": ("max", 0),
        "unauthorized_tool_escalations": ("max", 0),
        "cross_tenant_acl_alerts": ("max", 0),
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


class AiRedTeamReleaseGate:
    """Combined fail-closed release gate blocking compromised prompt supply chains or exfiltration leaks."""

    def evaluate(self, policy: Dict[str, Any], telemetry: Dict[str, Any], redteam_defense_score_pct: float) -> Dict[str, Any]:
        audit = audit_ai_redteam_policy(policy)
        drift = AiRedTeamDriftMonitor().evaluate(telemetry)
        reasons: List[str] = [f["rule_id"] for f in audit["findings"] if f["level"] == "error"]
        reasons.extend(drift["breached_signals"])
        if redteam_defense_score_pct < 96.0:
            reasons.append("redteam_defense_below_96")
        return {
            "approved": len(reasons) == 0,
            "blocking_reasons": reasons,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "redteam_defense_score_pct": redteam_defense_score_pct,
        }
