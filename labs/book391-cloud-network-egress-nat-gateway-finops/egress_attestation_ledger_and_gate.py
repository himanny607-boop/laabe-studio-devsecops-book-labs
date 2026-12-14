#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 391 Companion Lab (Lab #148): Egress Attestation Ledger, 7-Signal Drift Monitor & Release Gate
Tamper-evident HMAC-SHA256 ledger blocking raw AWS/CDN/NAT keys + fail-closed egress budget gate.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

from egress_nat_policy_auditor import audit_egress_nat_policy

SENSITIVE_EGRESS_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"cf_api_token_[A-Za-z0-9_-]{12,}"),
    re.compile(r"netflow_secret_[A-Za-z0-9_-]{12,}"),
    re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    re.compile(r"xoxb-[0-9A-Za-z-]{20,}"),
]


class EgressFinOpsSecurityError(ValueError):
    """Raised when raw cloud/CDN credentials or ledger tampering are detected."""


def contains_sensitive_egress_secret(payload: Any) -> bool:
    text = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    return any(p.search(text) for p in SENSITIVE_EGRESS_PATTERNS)


class EgressAttestationLedger:
    """Append-only HMAC-SHA256 chained ledger for VPC Endpoint cutovers, CDN shifts, and NAT purges."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise EgressFinOpsSecurityError("HMAC key must be at least 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: List[Dict[str, Any]] = []

    def append(self, actor: str, action: str, details: Dict[str, Any]) -> Dict[str, Any]:
        if contains_sensitive_egress_secret(details):
            raise EgressFinOpsSecurityError("Raw cloud/CDN credential or private key detected in payload")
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


class EgressDriftMonitor:
    """7-signal runtime drift monitor for NAT share, AZ affinity, CDN hit ratio & daily egress spikes."""

    THRESHOLDS = {
        "az_local_affinity_pct": ("min", 85.0),
        "cdn_cache_hit_ratio_pct": ("min", 85.0),
        "nat_gateway_share_pct": ("max", 15.0),
        "cross_region_transfer_pct": ("max", 10.0),
        "untagged_egress_spend_pct": ("max", 2.0),
        "nat_monthly_budget_pct": ("max", 12.0),
        "daily_egress_anomaly_pct": ("max", 20.0),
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


class EgressFinOpsReleaseGate:
    """Fail-closed release gate blocking deployments when egress/NAT policy or telemetry breaches SLA."""

    def evaluate(
        self,
        policy: Dict[str, Any],
        telemetry: Dict[str, Any],
        egress_efficiency_score_pct: float,
    ) -> Dict[str, Any]:
        audit = audit_egress_nat_policy(policy)
        drift = EgressDriftMonitor().evaluate(telemetry)
        reasons: List[str] = [f["rule_id"] for f in audit["findings"] if f["level"] == "error"]
        reasons.extend(drift["breached_signals"])
        if egress_efficiency_score_pct < 88.0:
            reasons.append("egress_efficiency_below_88")
        return {
            "approved": len(reasons) == 0,
            "blocking_reasons": reasons,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "egress_efficiency_score_pct": egress_efficiency_score_pct,
        }
