#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 363 Companion Lab (Lab #134) — FinOps Attestation Ledger, Drift Monitor & Release Gate
HMAC-SHA256 hash-chained GPU FinOps ledger, secret leak blocker, 7-signal runtime breaker & gate.
Zero third-party dependencies. MIT License.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

from gpu_finops_policy_auditor import audit_gpu_finops_policy


class GpuFinopsSecurityError(RuntimeError):
    """Raised on credential exposure, tampering, or critical budget violation."""


SENSITIVE_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"hf_[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*"),
]


def contains_sensitive_finops_payload(text: str) -> bool:
    return any(pat.search(text) for pat in SENSITIVE_PATTERNS)


class FinopsAttestationLedger:
    """Append-only HMAC-SHA256 hash-chained ledger of inference FinOps attestations."""

    def __init__(self, secret_key: bytes) -> None:
        if not secret_key or len(secret_key) < 16:
            raise ValueError("secret_key must be at least 16 bytes")
        self._key = secret_key
        self._entries: List[Dict[str, Any]] = []

    def append(self, event_type: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        if contains_sensitive_finops_payload(serialized):
            raise GpuFinopsSecurityError("Raw credential or API token detected in FinOps ledger payload")
        prev_hash = self._entries[-1]["entry_hash"] if self._entries else "0" * 64
        seq = len(self._entries) + 1
        canonical = f"{seq}|{event_type}|{prev_hash}|{serialized}".encode("utf-8")
        entry_hash = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        record = {
            "seq": seq,
            "event_type": event_type,
            "prev_hash": prev_hash,
            "payload": payload,
            "entry_hash": entry_hash,
        }
        self._entries.append(record)
        return record

    def verify_chain(self) -> bool:
        expected_prev = "0" * 64
        for idx, rec in enumerate(self._entries, start=1):
            if rec["seq"] != idx or rec["prev_hash"] != expected_prev:
                return False
            serialized = json.dumps(rec["payload"], sort_keys=True, separators=(",", ":"))
            canonical = f"{rec['seq']}|{rec['event_type']}|{rec['prev_hash']}|{serialized}".encode("utf-8")
            computed = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(computed, rec["entry_hash"]):
                return False
            expected_prev = rec["entry_hash"]
        return True

    @property
    def entries(self) -> List[Dict[str, Any]]:
        return list(self._entries)


class InferenceCostDriftMonitor:
    """7-signal runtime GPU FinOps & latency anomaly detector."""

    def evaluate_signals(self, telemetry: Dict[str, Any]) -> Dict[str, Any]:
        triggers: List[str] = []
        if float(telemetry.get("cost_per_1m_tokens_delta_pct", 0.0)) > 15.0:
            triggers.append("cost_per_1m_tok_spike")
        if float(telemetry.get("gpu_utilization_pct", 100.0)) < 50.0:
            triggers.append("gpu_util_drop")
        if float(telemetry.get("prefix_cache_hit_ratio", 1.0)) < 0.30:
            triggers.append("prefix_cache_miss")
        if int(telemetry.get("ttft_p95_ms", 0)) > 500:
            triggers.append("ttft_p95_breach")
        if float(telemetry.get("spot_evictions_per_hour", 0.0)) > 6.0:
            triggers.append("spot_eviction_storm")
        if float(telemetry.get("frontier_escalation_pct", 0.0)) > 35.0:
            triggers.append("frontier_escalation_surge")
        if int(telemetry.get("orphan_idle_gpus", 0)) > 0:
            triggers.append("orphan_idle_gpu_detected")

        severity = "CRITICAL" if len(triggers) >= 2 else ("WARNING" if len(triggers) == 1 else "HEALTHY")
        return {
            "circuit_breaker_tripped": len(triggers) >= 2,
            "severity": severity,
            "triggered_signals": triggers,
            "signal_count": len(triggers),
        }


class GpuFinopsReleaseGate:
    """Unified CI/CD release gate combining policy audit, savings target & runtime drift."""

    def evaluate(self, policy: Dict[str, Any], telemetry: Dict[str, Any], cost_reduction_pct: float) -> Dict[str, Any]:
        audit = audit_gpu_finops_policy(policy)
        drift = InferenceCostDriftMonitor().evaluate_signals(telemetry)
        savings_ok = cost_reduction_pct >= 55.0
        approved = audit["passed"] and not drift["circuit_breaker_tripped"] and savings_ok
        return {
            "approved": approved,
            "finops_score": audit["finops_score"],
            "cost_reduction_pct": cost_reduction_pct,
            "savings_target_met": savings_ok,
            "drift_severity": drift["severity"],
            "blocking_reasons": (
                [f["rule_id"] for f in audit["findings"]]
                + drift["triggered_signals"]
                + ([] if savings_ok else ["SAVINGS_BELOW_55_PCT"])
            ),
        }
