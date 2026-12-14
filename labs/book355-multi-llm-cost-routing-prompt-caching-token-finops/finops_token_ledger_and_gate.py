#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 355 Companion Lab (Lab #130) — HMAC-SHA256 Token FinOps Ledger, 7-Signal Circuit Breaker & Gate
Zero third-party dependencies. MIT License.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"sk-ant-[A-Za-z0-9_-]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
]


class TokenFinOpsSecurityError(ValueError):
    """Raised when unredacted provider keys or JWTs are passed into ledger telemetry."""


def contains_raw_llm_secret(payload: Any) -> bool:
    serialized = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return any(pat.search(serialized) for pat in SECRET_PATTERNS)


class TokenFinOpsAuditLedger:
    """Append-only HMAC-SHA256 hash-chained FinOps decision ledger."""

    def __init__(self, hmac_key: bytes) -> None:
        if len(hmac_key) < 16:
            raise ValueError("HMAC key must be at least 16 bytes")
        self._key = hmac_key
        self._entries: List[Dict[str, Any]] = []
        self._prev_digest = "0" * 64

    def append_event(self, event_type: str, tenant_id: str, metadata: Dict[str, Any], ts_epoch: int) -> Dict[str, Any]:
        if contains_raw_llm_secret(metadata):
            raise TokenFinOpsSecurityError("Raw API key, AWS credential, or JWT rejected from FinOps ledger")
        if self._entries and ts_epoch < int(self._entries[-1]["ts_epoch"]):
            raise ValueError("Non-monotonic timestamp rejected")
        seq = len(self._entries) + 1
        body = {"seq": seq, "ts_epoch": ts_epoch, "event_type": event_type, "tenant_id": tenant_id, "metadata": metadata, "prev_digest": self._prev_digest}
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        digest = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        entry = dict(body)
        entry["hmac_sha256"] = digest
        self._entries.append(entry)
        self._prev_digest = digest
        return entry

    def verify_chain(self) -> bool:
        expected_prev = "0" * 64
        for idx, entry in enumerate(self._entries, start=1):
            if entry.get("seq") != idx or entry.get("prev_digest") != expected_prev:
                return False
            body = {k: entry[k] for k in ("seq", "ts_epoch", "event_type", "tenant_id", "metadata", "prev_digest")}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            expected_hmac = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected_hmac, entry.get("hmac_sha256", "")):
                return False
            expected_prev = expected_hmac
        return True

    @property
    def entries(self) -> List[Dict[str, Any]]:
        return list(self._entries)


class TokenSpendCircuitBreaker:
    """7-signal runtime Token FinOps circuit breaker matrix."""

    def evaluate(self, signals: Dict[str, float]) -> Dict[str, Any]:
        triggered: List[str] = []
        if signals.get("hourly_burn_multiplier", 1.0) >= 4.0:
            triggered.append("HOURLY_BURN_SPIKE")
        if signals.get("tenant_quota_utilization_pct", 0.0) >= 100.0:
            triggered.append("TENANT_QUOTA_EXHAUSTED")
        if signals.get("kv_cache_hit_ratio", 1.0) < 0.45:
            triggered.append("KV_CACHE_COLLAPSE")
        if signals.get("avg_agent_loop_steps", 0.0) > 6.0:
            triggered.append("AGENT_LOOP_RUNAWAY")
        if signals.get("provider_429_rate_pct", 0.0) >= 15.0:
            triggered.append("PROVIDER_RATE_LIMIT_STORM")
        if signals.get("p95_output_tokens", 0.0) > 4096.0:
            triggered.append("OUTPUT_TOKEN_BLOAT")
        if signals.get("unattributed_spend_pct", 0.0) > 10.0:
            triggered.append("UNATTRIBUTED_SHADOW_TRAFFIC")

        if "TENANT_QUOTA_EXHAUSTED" in triggered or len(triggered) >= 3:
            action = "HARD_QUOTA_OPEN"
        elif "KV_CACHE_COLLAPSE" in triggered or len(triggered) == 2:
            action = "FORCE_CACHE_ONLY"
        elif len(triggered) == 1:
            action = "DOWNGRADE_TIER"
        else:
            action = "NOMINAL"
        return {"action": action, "triggered_signals": triggered, "signal_count": len(triggered)}


class TokenFinOpsReleaseGate:
    """CI/CD deployment release gate combining policy audit, ledger integrity, and live breaker status."""

    def evaluate_release(self, *, audit_report: Dict[str, Any], ledger: TokenFinOpsAuditLedger, runtime_signals: Dict[str, float]) -> Dict[str, Any]:
        breaker = TokenSpendCircuitBreaker().evaluate(runtime_signals)
        ledger_ok = ledger.verify_chain()
        policy_ok = audit_report.get("error_count", 1) == 0
        breaker_ok = breaker["action"] in ("NOMINAL", "DOWNGRADE_TIER")
        return {"decision": "ALLOW" if (ledger_ok and policy_ok and breaker_ok) else "BLOCK", "ledger_verified": ledger_ok, "policy_errors": audit_report.get("error_count", 0), "breaker_action": breaker["action"]}
