#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 380 Companion Lab (Lab #143): LLM Guardrail Attestation Ledger, Drift Monitor & Release Gate
Zero third-party dependencies (Python 3.11+ pure stdlib).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

from llm_guardrails_policy_auditor import audit_llm_guardrails_policy

SENSITIVE_LLM_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"sk-ant-[A-Za-z0-9_-]{16,}"),
    re.compile(r"Bearer\s+[A-Za-z0-9._-]{20,}"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"llmg_vault_sec_[A-Za-z0-9]{12,}"),
]


class LlmGuardrailSecurityError(ValueError):
    """Raised when raw LLM secrets, unredacted PII, or ledger tampering are detected."""


def contains_sensitive_llm_secret(payload: Any) -> bool:
    text = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    return any(p.search(text) for p in SENSITIVE_LLM_PATTERNS)


class LlmGuardrailAttestationLedger:
    """Append-only HMAC-SHA256 chained attestation ledger for prompt releases and guardrail audits."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise LlmGuardrailSecurityError("HMAC key must be at least 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: List[Dict[str, Any]] = []

    def append(self, actor: str, action: str, details: Dict[str, Any]) -> Dict[str, Any]:
        if contains_sensitive_llm_secret(details):
            raise LlmGuardrailSecurityError("Raw LLM API key or unredacted PII detected in attestation payload")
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


class LlmGuardrailDriftMonitor:
    """7-signal runtime drift breaker for hallucination, PII leaks, injection, and prompt drift."""

    THRESHOLDS = {
        "hallucination_rate_pct": ("max", 2.0),
        "pii_leak_escapes": ("max", 0),
        "injection_bypass_events": ("max", 0),
        "prompt_drift_psi": ("max", 0.15),
        "guardrail_p95_ms": ("max", 180.0),
        "invalid_json_schema_pct": ("max", 0.5),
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


class LlmGuardrailReleaseGate:
    """Combined gate blocking ungrounded prompts, PII leaks, or degraded canary win rates."""

    def evaluate(self, policy: Dict[str, Any], telemetry: Dict[str, Any], canary_win_rate_pct: float) -> Dict[str, Any]:
        audit = audit_llm_guardrails_policy(policy)
        drift = LlmGuardrailDriftMonitor().evaluate(telemetry)
        reasons: List[str] = [f["rule_id"] for f in audit["findings"] if f["level"] == "error"]
        reasons.extend(drift["breached_signals"])
        if canary_win_rate_pct < 92.0:
            reasons.append("canary_win_rate_below_92")
        return {
            "approved": len(reasons) == 0,
            "blocking_reasons": reasons,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "canary_win_rate_pct": canary_win_rate_pct,
        }
