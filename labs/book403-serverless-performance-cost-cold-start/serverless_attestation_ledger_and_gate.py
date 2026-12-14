#!/usr/bin/env python3
"""HMAC-SHA256 attestation ledger, 7-signal runtime drift monitor & fail-closed release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from serverless_perf_cost_policy_auditor import audit_serverless_policy


class ServerlessSecurityError(ValueError):
    """Raised when secret leakage or ledger tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{12,}"),
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"aws_secret_access_key_[A-Za-z0-9_]{8,}"),
)


def contains_sensitive_serverless_secret(value: Any) -> bool:
    """Recursively check payloads for hardcoded credentials or tokens."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_serverless_secret(k) or contains_sensitive_serverless_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_serverless_secret(v) for v in value)
    return False


class ServerlessAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained attestation ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise ServerlessSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_serverless_secret(payload):
            raise ServerlessSecurityError("Sensitive secret detected in attestation payload")
        prev_hash = self._entries[-1]["entry_hmac"] if self._entries else "GENESIS"
        body = json.dumps(
            {"index": len(self._entries), "actor": actor, "action": action, "payload": payload, "prev": prev_hash},
            sort_keys=True,
        )
        sig = hmac.new(self._key, body.encode("utf-8"), hashlib.sha256).hexdigest()
        rec = {"index": len(self._entries), "actor": actor, "action": action, "payload": deepcopy(payload), "prev": prev_hash, "entry_hmac": sig}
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
    "cold_start_p99_ms": lambda t: float(t.get("cold_start_p99_ms", 9999.0)) <= 250.0,
    "init_duration_ms": lambda t: float(t.get("init_duration_ms", 9999.0)) <= 180.0,
    "bundle_mb": lambda t: float(t.get("bundle_mb", 999.0)) <= 15.0,
    "oom_kill_rate": lambda t: float(t.get("oom_kill_rate", 1.0)) <= 0.001,
    "throttled_invocations": lambda t: int(t.get("throttled_invocations", 999)) == 0,
    "nat_egress_usd_per_m": lambda t: float(t.get("nat_egress_usd_per_m", 99.0)) <= 0.10,
    "cost_per_million_usd": lambda t: float(t.get("cost_per_million_usd", 99.0)) <= 1.80,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "cold_start_p99_ms": lambda t: t.__setitem__("cold_start_p99_ms", 620.0),
    "init_duration_ms": lambda t: t.__setitem__("init_duration_ms", 490.0),
    "bundle_mb": lambda t: t.__setitem__("bundle_mb", 38.0),
    "oom_kill_rate": lambda t: t.__setitem__("oom_kill_rate", 0.045),
    "throttled_invocations": lambda t: t.__setitem__("throttled_invocations", 19),
    "nat_egress_usd_per_m": lambda t: t.__setitem__("nat_egress_usd_per_m", 1.45),
    "cost_per_million_usd": lambda t: t.__setitem__("cost_per_million_usd", 4.10),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "cold_start_p99_ms": 140.0,
        "init_duration_ms": 95.0,
        "bundle_mb": 6.4,
        "oom_kill_rate": 0.0,
        "throttled_invocations": 0,
        "nat_egress_usd_per_m": 0.02,
        "cost_per_million_usd": 0.94,
    }


class ServerlessDriftMonitor:
    """7-signal runtime performance & FinOps drift breaker."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class ServerlessReleaseGate:
    """Fail-closed production deployment gate combining static audit, drift, and optimization score."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        optimization_score: float,
    ) -> dict[str, Any]:
        audit = audit_serverless_policy(policy)
        drift = ServerlessDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if optimization_score < 80.0:
            blocking.append("OPTIMIZATION_SCORE_BELOW_80")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "optimization_score": optimization_score,
            "blocking_reasons": blocking,
        }
