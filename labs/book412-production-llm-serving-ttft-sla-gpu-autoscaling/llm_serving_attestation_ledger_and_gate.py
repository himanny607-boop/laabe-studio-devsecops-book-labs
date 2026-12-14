#!/usr/bin/env python3
"""HMAC-SHA256 LLM serving attestation ledger, 7-signal SLA drift monitor & fail-closed gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from llm_serving_policy_auditor import audit_llm_serving_policy


class LlmServingSecurityError(ValueError):
    """Raised when secret leakage or ledger tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{12,}"),
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
    re.compile(r"hf_[A-Za-z0-9]{16,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_serving_secret(value: Any) -> bool:
    """Recursively scan payloads for accidental HF/OpenAI/AWS credential leakage."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_serving_secret(k) or contains_sensitive_serving_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_serving_secret(v) for v in value)
    return False


class LlmServingAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained GPU rollout & model weight ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise LlmServingSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_serving_secret(payload):
            raise LlmServingSecurityError("Sensitive secret detected in LLM serving ledger payload")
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
    "ttft_p99_ms": lambda t: float(t.get("ttft_p99_ms", 9999.0)) <= 450.0,
    "tpot_p99_ms": lambda t: float(t.get("tpot_p99_ms", 999.0)) <= 35.0,
    "kv_cache_utilization_pct": lambda t: float(t.get("kv_cache_utilization_pct", 100.0)) <= 88.0,
    "preemption_events_per_min": lambda t: int(t.get("preemption_events_per_min", 99)) == 0,
    "prefix_cache_hit_ratio": lambda t: float(t.get("prefix_cache_hit_ratio", 0.0)) >= 0.65,
    "queue_wait_p99_ms": lambda t: float(t.get("queue_wait_p99_ms", 9999.0)) <= 120.0,
    "gpu_oom_restarts": lambda t: int(t.get("gpu_oom_restarts", 99)) == 0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "ttft_p99_ms": lambda t: t.__setitem__("ttft_p99_ms", 1850.0),
    "tpot_p99_ms": lambda t: t.__setitem__("tpot_p99_ms", 92.0),
    "kv_cache_utilization_pct": lambda t: t.__setitem__("kv_cache_utilization_pct", 97.4),
    "preemption_events_per_min": lambda t: t.__setitem__("preemption_events_per_min", 14),
    "prefix_cache_hit_ratio": lambda t: t.__setitem__("prefix_cache_hit_ratio", 0.18),
    "queue_wait_p99_ms": lambda t: t.__setitem__("queue_wait_p99_ms", 940.0),
    "gpu_oom_restarts": lambda t: t.__setitem__("gpu_oom_restarts", 2),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "ttft_p99_ms": 310.0,
        "tpot_p99_ms": 21.0,
        "kv_cache_utilization_pct": 72.5,
        "preemption_events_per_min": 0,
        "prefix_cache_hit_ratio": 0.84,
        "queue_wait_p99_ms": 34.0,
        "gpu_oom_restarts": 0,
    }


class LlmServingDriftMonitor:
    """7-signal TTFT, TPOT, KV preemption & GPU OOM drift breaker."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class LlmServingReleaseGate:
    """Fail-closed GPU rollout gate combining 18-rule audit, 7-signal SLA drift, and SLA score."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        sla_score: float,
    ) -> dict[str, Any]:
        audit = audit_llm_serving_policy(policy)
        drift = LlmServingDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if sla_score < 85.0:
            blocking.append("SLA_SCORE_BELOW_85")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "sla_score": sla_score,
            "blocking_reasons": blocking,
        }
