#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 383 Companion Lab (Lab #144): API Gateway Attestation Ledger, 7-Signal Drift Monitor & Release Gate
Zero third-party dependencies (Python 3.11+ pure stdlib).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

from api_gateway_ddos_policy_auditor import audit_api_gateway_policy

SENSITIVE_GATEWAY_PATTERNS = [
    re.compile(r"gw_admin_[A-Za-z0-9_-]{12,}"),
    re.compile(r"cf_edge_tok_[A-Za-z0-9_-]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
]


class ApiGatewaySecurityError(ValueError):
    """Raised when raw gateway secrets or ledger tampering are detected."""


def contains_sensitive_gateway_secret(payload: Any) -> bool:
    text = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    return any(p.search(text) for p in SENSITIVE_GATEWAY_PATTERNS)


class ApiGatewayAttestationLedger:
    """Append-only HMAC-SHA256 chained attestation ledger for WAF, rate-limit, and GraphQL safelist releases."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise ApiGatewaySecurityError("HMAC key must be at least 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: List[Dict[str, Any]] = []

    def append(self, actor: str, action: str, details: Dict[str, Any]) -> Dict[str, Any]:
        if contains_sensitive_gateway_secret(details):
            raise ApiGatewaySecurityError("Raw API gateway secret or private key detected in payload")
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


class ApiGatewayDriftMonitor:
    """7-signal runtime drift monitor for GraphQL depth abuse, 429 saturation, origin egress & DoW cost."""

    THRESHOLDS = {
        "gateway_5xx_pct": ("max", 2.0),
        "p99_gateway_latency_ms": ("max", 250.0),
        "graphql_depth_violations_per_min": ("max", 5),
        "daily_egress_spend_usd": ("max", 500.0),
        "origin_cpu_saturation_pct": ("max", 80.0),
        "unauthenticated_bypass_events": ("max", 0),
        "waf_bypass_rate_pct": ("max", 5.0),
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


class ApiGatewayReleaseGate:
    """Combined fail-closed release gate blocking unsafe GraphQL/WAF configs or DoW exposure."""

    def evaluate(self, policy: Dict[str, Any], telemetry: Dict[str, Any], cost_protection_score_pct: float) -> Dict[str, Any]:
        audit = audit_api_gateway_policy(policy)
        drift = ApiGatewayDriftMonitor().evaluate(telemetry)
        reasons: List[str] = [f["rule_id"] for f in audit["findings"] if f["level"] == "error"]
        reasons.extend(drift["breached_signals"])
        if cost_protection_score_pct < 95.0:
            reasons.append("cost_protection_below_95")
        return {
            "approved": len(reasons) == 0,
            "blocking_reasons": reasons,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "cost_protection_score_pct": cost_protection_score_pct,
        }
