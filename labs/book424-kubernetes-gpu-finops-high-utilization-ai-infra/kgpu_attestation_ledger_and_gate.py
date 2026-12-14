#!/usr/bin/env python3
"""HMAC-SHA256 Kubernetes GPU FinOps attestation ledger, 7-signal drift monitor & release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from k8s_gpu_finops_policy_auditor import audit_k8s_gpu_policy


class K8sGpuSecurityError(ValueError):
    """Raised when telemetry secret leakage or cluster ledger tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"sk-proj-[A-Za-z0-9_-]{12,}"),
    re.compile(r"sk_live_[A-Za-z0-9]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{12,}"),
    re.compile(r"Bearer\s+[A-Za-z0-9._-]{16,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_gpu_secret(value: Any) -> bool:
    """Recursively scan Kubernetes GPU FinOps records for raw keys or bearer tokens."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_gpu_secret(k) or contains_sensitive_gpu_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_gpu_secret(v) for v in value)
    return False


class K8sGpuAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained Kubernetes GPU FinOps ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise K8sGpuSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_gpu_secret(payload):
            raise K8sGpuSecurityError("Sensitive credential detected in K8s GPU FinOps payload")
        prev_hash = self._entries[-1]["entry_hmac"] if self._entries else "GENESIS"
        body = json.dumps(
            {"index": len(self._entries), "actor": actor, "action": action, "payload": payload, "prev": prev_hash},
            sort_keys=True,
        )
        sig = hmac.new(self._key, body.encode("utf-8"), hashlib.sha256).hexdigest()
        rec = {
            "index": len(self._entries),
            "actor": actor,
            "action": action,
            "payload": deepcopy(payload),
            "prev": prev_hash,
            "entry_hmac": sig,
        }
        self._entries.append(rec)
        return rec

    def verify_chain(self) -> bool:
        prev = "GENESIS"
        for idx, rec in enumerate(self._entries):
            if rec["index"] != idx or rec["prev"] != prev:
                return False
            body = json.dumps(
                {"index": rec["index"], "actor": rec["actor"], "action": rec["action"], "payload": rec["payload"], "prev": prev},
                sort_keys=True,
            )
            expected = hmac.new(self._key, body.encode("utf-8"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, rec["entry_hmac"]):
                return False
            prev = rec["entry_hmac"]
        return True

    @property
    def entries(self) -> list[dict[str, Any]]:
        return deepcopy(self._entries)


DRIFT_THRESHOLDS: dict[str, Callable[[dict[str, Any]], bool]] = {
    "dcgm_tensor_utilization_pct": lambda t: float(t.get("dcgm_tensor_utilization_pct", 0.0)) >= 72.0,
    "vram_packing_efficiency_pct": lambda t: float(t.get("vram_packing_efficiency_pct", 0.0)) >= 75.0,
    "idle_gpu_node_minutes": lambda t: float(t.get("idle_gpu_node_minutes", 999.0)) <= 15.0,
    "queue_wait_p99_seconds": lambda t: float(t.get("queue_wait_p99_seconds", 999.0)) <= 30.0,
    "spot_interruption_recovery_sec": lambda t: float(t.get("spot_interruption_recovery_sec", 999.0)) <= 90.0,
    "cross_az_egress_pct": lambda t: float(t.get("cross_az_egress_pct", 99.0)) <= 5.0,
    "ledger_imbalance_micro_cents": lambda t: int(t.get("ledger_imbalance_micro_cents", 99)) == 0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "dcgm_tensor_utilization_pct": lambda t: t.__setitem__("dcgm_tensor_utilization_pct", 31.0),
    "vram_packing_efficiency_pct": lambda t: t.__setitem__("vram_packing_efficiency_pct", 44.0),
    "idle_gpu_node_minutes": lambda t: t.__setitem__("idle_gpu_node_minutes", 68.0),
    "queue_wait_p99_seconds": lambda t: t.__setitem__("queue_wait_p99_seconds", 140.0),
    "spot_interruption_recovery_sec": lambda t: t.__setitem__("spot_interruption_recovery_sec", 260.0),
    "cross_az_egress_pct": lambda t: t.__setitem__("cross_az_egress_pct", 19.5),
    "ledger_imbalance_micro_cents": lambda t: t.__setitem__("ledger_imbalance_micro_cents", 4200),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "dcgm_tensor_utilization_pct": 79.0,
        "vram_packing_efficiency_pct": 84.5,
        "idle_gpu_node_minutes": 6.0,
        "queue_wait_p99_seconds": 16.5,
        "spot_interruption_recovery_sec": 45.0,
        "cross_az_egress_pct": 1.8,
        "ledger_imbalance_micro_cents": 0,
    }


class K8sGpuDriftMonitor:
    """7-signal Kubernetes GPU utilization, bin-packing & egress drift breaker."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class K8sGpuReleaseGate:
    """Fail-closed release gate combining 18-rule K8s GPU audit, 7-signal drift, and efficiency score."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        efficiency_score: float,
    ) -> dict[str, Any]:
        audit = audit_k8s_gpu_policy(policy)
        drift = K8sGpuDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if efficiency_score < 85.0:
            blocking.append("EFFICIENCY_SCORE_BELOW_85")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "efficiency_score": efficiency_score,
            "blocking_reasons": blocking,
        }
