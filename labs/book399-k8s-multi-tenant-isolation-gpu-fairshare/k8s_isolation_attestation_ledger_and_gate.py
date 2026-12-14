#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 399 Companion Lab (Lab #152): K8s Multi-Tenant Isolation Attestation Ledger, 7-Signal Drift Monitor & Gate
Tamper-evident HMAC-SHA256 ledger blocking raw kubeconfig/SPIFFE/cloud secrets + fail-closed release gate.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

from k8s_multitenant_gpu_policy_auditor import audit_k8s_multitenant_gpu_policy

SENSITIVE_K8S_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"kubeconfig_token_[A-Za-z0-9_-]{12,}"),
    re.compile(r"spiffe_private_key_[A-Za-z0-9_-]{10,}"),
    re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
]


class K8sIsolationSecurityError(ValueError):
    """Raised when raw cluster credentials or ledger tampering are detected."""


def contains_sensitive_k8s_secret(payload: Any) -> bool:
    text = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    return any(p.search(text) for p in SENSITIVE_K8S_PATTERNS)


class K8sIsolationAttestationLedger:
    """Append-only HMAC-SHA256 chained ledger for quota updates, MIG rebalances, and APF changes."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise K8sIsolationSecurityError("HMAC key must be at least 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: List[Dict[str, Any]] = []

    def append(self, actor: str, action: str, details: Dict[str, Any]) -> Dict[str, Any]:
        if contains_sensitive_k8s_secret(details):
            raise K8sIsolationSecurityError("Raw Kubernetes token, SPIFFE key, or cloud secret detected")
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


class K8sIsolationDriftMonitor:
    """7-signal runtime drift monitor for API latency, noisy-neighbor throttling, GPU fairshare & isolation."""

    THRESHOLDS = {
        "api_p99_latency_ms": ("max", 250.0),
        "noisy_neighbor_throttle_pct": ("max", 5.0),
        "gpu_fairshare_skew_pct": ("max", 15.0),
        "gpu_utilization_pct": ("min", 65.0),
        "oom_kill_per_hour": ("max", 1.0),
        "unisolated_pod_count": ("max", 0.0),
        "schedule_queue_wait_sec": ("max", 25.0),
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


class K8sIsolationReleaseGate:
    """Fail-closed release gate blocking deployments when KMGF policy, drift, or isolation readiness fails."""

    def evaluate(
        self,
        policy: Dict[str, Any],
        telemetry: Dict[str, Any],
        isolation_readiness_score_pct: float,
    ) -> Dict[str, Any]:
        audit = audit_k8s_multitenant_gpu_policy(policy)
        drift = K8sIsolationDriftMonitor().evaluate(telemetry)
        reasons: List[str] = [f["rule_id"] for f in audit["findings"] if f["level"] == "error"]
        reasons.extend(drift["breached_signals"])
        if isolation_readiness_score_pct < 88.0:
            reasons.append("isolation_readiness_below_88")
        return {
            "approved": len(reasons) == 0,
            "blocking_reasons": reasons,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "isolation_readiness_score_pct": isolation_readiness_score_pct,
        }
