#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 396 Companion Lab (Lab #151): AI Economics Attestation Ledger, 7-Signal Drift Monitor & Gate
Tamper-evident HMAC-SHA256 ledger blocking raw LLM/VectorDB API keys + fail-closed TCO/drift gate.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

from rag_ft_economics_policy_auditor import audit_rag_ft_policy

SENSITIVE_AI_KEY_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"sk-ant-[A-Za-z0-9_-]{16,}"),
    re.compile(r"hf_[A-Za-z0-9]{20,}"),
    re.compile(r"pcsk_[A-Za-z0-9_-]{16,}"),
    re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
]


class AiEconomicsSecurityError(ValueError):
    """Raised when raw LLM/VectorDB credentials or ledger tampering are detected."""


def contains_sensitive_ai_secret(payload: Any) -> bool:
    text = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    return any(p.search(text) for p in SENSITIVE_AI_KEY_PATTERNS)


class AiEconomicsAttestationLedger:
    """Append-only HMAC-SHA256 chained ledger for embedding cutovers, LoRA promotions & TCO audits."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise AiEconomicsSecurityError("HMAC key must be at least 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: List[Dict[str, Any]] = []

    def append(self, actor: str, action: str, details: Dict[str, Any]) -> Dict[str, Any]:
        if contains_sensitive_ai_secret(details):
            raise AiEconomicsSecurityError("Raw LLM/VectorDB secret or private key detected in payload")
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


class RagDriftMonitor:
    """7-signal runtime drift monitor for embedding PSI, Recall@k, context fill, prefix cache & TCO."""

    THRESHOLDS = {
        "embedding_drift_psi": ("max", 0.15),
        "recall_at_k_pct": ("min", 88.0),
        "context_utilization_pct": ("max", 65.0),
        "prefix_cache_hit_pct": ("min", 70.0),
        "grounded_citation_pct": ("min", 92.0),
        "unit_cost_per_1k_usd": ("max", 2.50),
        "corpus_freshness_min": ("max", 60.0),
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


class AiEconomicsReleaseGate:
    """Fail-closed release gate blocking deployments when RAG/FT policy, drift, or TCO fails."""

    def evaluate(
        self,
        policy: Dict[str, Any],
        telemetry: Dict[str, Any],
        economics_efficiency_score_pct: float,
    ) -> Dict[str, Any]:
        audit = audit_rag_ft_policy(policy)
        drift = RagDriftMonitor().evaluate(telemetry)
        reasons: List[str] = [f["rule_id"] for f in audit["findings"] if f["level"] == "error"]
        reasons.extend(drift["breached_signals"])
        if economics_efficiency_score_pct < 88.0:
            reasons.append("economics_efficiency_below_88")
        return {
            "approved": len(reasons) == 0,
            "blocking_reasons": reasons,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "economics_efficiency_score_pct": economics_efficiency_score_pct,
        }
