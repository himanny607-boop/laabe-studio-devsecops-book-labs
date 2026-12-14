#!/usr/bin/env python3
"""HMAC-SHA256 caching attestation ledger, 7-signal drift monitor & fail-closed release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from caching_policy_auditor import audit_caching_policy


class CachingSecurityError(ValueError):
    """Raised when secret leakage or ledger tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{12,}"),
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"redis://:[^@\s]{6,}@"),
)


def contains_sensitive_cache_secret(value: Any) -> bool:
    """Recursively scan payloads for accidental Redis auth URI or credential leakage."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_cache_secret(k) or contains_sensitive_cache_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_cache_secret(v) for v in value)
    return False


class CachingAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained cache config & purge ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise CachingSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_cache_secret(payload):
            raise CachingSecurityError("Sensitive secret detected in cache attestation payload")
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
    "edge_cache_hit_ratio": lambda t: float(t.get("edge_cache_hit_ratio", 0.0)) >= 0.94,
    "hotkey_shard_skew_ratio": lambda t: float(t.get("hotkey_shard_skew_ratio", 99.0)) <= 2.0,
    "redis_p99_latency_ms": lambda t: float(t.get("redis_p99_latency_ms", 999.0)) <= 3.5,
    "origin_stampede_qps": lambda t: float(t.get("origin_stampede_qps", 99999.0)) <= 120.0,
    "evicted_keys_per_sec": lambda t: float(t.get("evicted_keys_per_sec", 99999.0)) <= 50.0,
    "mem_fragmentation_ratio": lambda t: float(t.get("mem_fragmentation_ratio", 9.9)) <= 1.50,
    "big_key_violations_count": lambda t: int(t.get("big_key_violations_count", 99)) == 0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "edge_cache_hit_ratio": lambda t: t.__setitem__("edge_cache_hit_ratio", 0.61),
    "hotkey_shard_skew_ratio": lambda t: t.__setitem__("hotkey_shard_skew_ratio", 7.8),
    "redis_p99_latency_ms": lambda t: t.__setitem__("redis_p99_latency_ms", 48.0),
    "origin_stampede_qps": lambda t: t.__setitem__("origin_stampede_qps", 8400.0),
    "evicted_keys_per_sec": lambda t: t.__setitem__("evicted_keys_per_sec", 1900.0),
    "mem_fragmentation_ratio": lambda t: t.__setitem__("mem_fragmentation_ratio", 2.95),
    "big_key_violations_count": lambda t: t.__setitem__("big_key_violations_count", 6),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "edge_cache_hit_ratio": 0.975,
        "hotkey_shard_skew_ratio": 1.18,
        "redis_p99_latency_ms": 1.4,
        "origin_stampede_qps": 18.0,
        "evicted_keys_per_sec": 4.0,
        "mem_fragmentation_ratio": 1.15,
        "big_key_violations_count": 0,
    }


class CachingDriftMonitor:
    """7-signal hot-key, stampede & latency drift breaker."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class CachingReleaseGate:
    """Fail-closed release gate combining 18-rule audit, 7-signal drift, and hit-resilience score."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        resilience_score: float,
    ) -> dict[str, Any]:
        audit = audit_caching_policy(policy)
        drift = CachingDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if resilience_score < 85.0:
            blocking.append("RESILIENCE_SCORE_BELOW_85")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "resilience_score": resilience_score,
            "blocking_reasons": blocking,
        }
