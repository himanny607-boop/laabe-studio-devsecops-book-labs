#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 372 Companion Lab (Lab #139): Agent Eval Attestation Ledger, Drift Monitor & Release Gate
Zero third-party dependencies (Python 3.11+ pure stdlib).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

from agent_eval_policy_auditor import audit_agent_eval_policy

SENSITIVE_AGENT_PATTERNS = [
    re.compile(r"sk-proj-[A-Za-z0-9_-]{16,}"),
    re.compile(r"sk-ant-[A-Za-z0-9_-]{16,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{24,}"),
    re.compile(r"hf_[A-Za-z0-9]{16,}"),
    re.compile(r"sk_live_[A-Za-z0-9]{16,}"),
]


class AgentEvalSecurityError(ValueError):
    """Raised when raw model API keys or attestation chain tampering are detected."""


def contains_sensitive_agent_secret(payload: Any) -> bool:
    text = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    return any(p.search(text) for p in SENSITIVE_AGENT_PATTERNS)


class AgentEvalAttestationLedger:
    """Append-only HMAC-SHA256 attestation ledger for agent prompt/model promotions."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise AgentEvalSecurityError("HMAC key must be at least 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: List[Dict[str, Any]] = []

    def append(self, actor: str, action: str, details: Dict[str, Any]) -> Dict[str, Any]:
        if contains_sensitive_agent_secret(details):
            raise AgentEvalSecurityError("Raw LLM/provider API key detected in eval attestation payload")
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


class AgentEvalDriftMonitor:
    """7-signal runtime drift breaker for production AI agent quality & cost SLA."""

    THRESHOLDS = {
        "eval_pass_rate_drop_pct": ("max", 1.5),
        "hallucination_rate_pct": ("max", 1.0),
        "tool_policy_violation_count": ("max", 0),
        "p95_latency_ms": ("max", 4500.0),
        "cost_per_task_usd": ("max", 0.08),
        "judge_kappa_score": ("min", 0.80),
        "retry_loop_rate_pct": ("max", 0.5),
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
            elif mode == "min" and val < limit:
                breached.append(signal)
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(self.THRESHOLDS),
        }


class AgentEvalReleaseGate:
    """Combined CI/CD release gate blocking uncalibrated judges, SLA breaches, or quality regressions."""

    def evaluate(self, policy: Dict[str, Any], telemetry: Dict[str, Any], golden_pass_pct: float) -> Dict[str, Any]:
        audit = audit_agent_eval_policy(policy)
        drift = AgentEvalDriftMonitor().evaluate(telemetry)
        reasons: List[str] = [f["rule_id"] for f in audit["findings"] if f["level"] == "error"]
        reasons.extend(drift["breached_signals"])
        if golden_pass_pct < 95.0:
            reasons.append("golden_pass_below_95")
        return {
            "approved": len(reasons) == 0,
            "blocking_reasons": reasons,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "golden_pass_pct": golden_pass_pct,
        }
