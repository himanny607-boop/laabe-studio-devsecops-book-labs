#!/usr/bin/env python3
"""HMAC-SHA256 PostgreSQL & Edge Bot-Defense ledger, 7-signal drift monitor & fail-closed gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from pg_bot_defense_auditor import audit_pg_edge_policy


class PgEdgeSecurityError(ValueError):
    """Raised when DSN password/WAF secret leakage or ledger tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"postgres(?:ql)?://[^:\s]+:[^@\s]+@"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"sk-proj-[A-Za-z0-9_-]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_db_edge_secret(value: Any) -> bool:
    """Recursively scan pg_stat exports and edge WAF logs for DSN secrets or PII."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_db_edge_secret(k) or contains_sensitive_db_edge_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_db_edge_secret(v) for v in value)
    return False


class PgEdgeAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained PostgreSQL & Edge Bot-Defense ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise PgEdgeSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_db_edge_secret(payload):
            raise PgEdgeSecurityError("Sensitive secret or PII detected in DB/Edge payload")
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
    "pg_pool_saturation_pct": lambda t: float(t.get("pg_pool_saturation_pct", 99.0)) <= 75.0,
    "read_replica_lag_p95_ms": lambda t: float(t.get("read_replica_lag_p95_ms", 9999.0)) <= 150.0,
    "table_bloat_pct": lambda t: float(t.get("table_bloat_pct", 99.0)) <= 15.0,
    "edge_bot_intercept_pct": lambda t: float(t.get("edge_bot_intercept_pct", 0.0)) >= 92.0,
    "waf_false_positive_pct": lambda t: float(t.get("waf_false_positive_pct", 99.0)) <= 0.5,
    "idle_in_tx_sessions": lambda t: int(t.get("idle_in_tx_sessions", 99)) == 0,
    "cache_stampede_origin_bursts": lambda t: int(t.get("cache_stampede_origin_bursts", 99)) == 0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "pg_pool_saturation_pct": lambda t: t.__setitem__("pg_pool_saturation_pct", 95.0),
    "read_replica_lag_p95_ms": lambda t: t.__setitem__("read_replica_lag_p95_ms", 740.0),
    "table_bloat_pct": lambda t: t.__setitem__("table_bloat_pct", 36.0),
    "edge_bot_intercept_pct": lambda t: t.__setitem__("edge_bot_intercept_pct", 64.0),
    "waf_false_positive_pct": lambda t: t.__setitem__("waf_false_positive_pct", 2.9),
    "idle_in_tx_sessions": lambda t: t.__setitem__("idle_in_tx_sessions", 14),
    "cache_stampede_origin_bursts": lambda t: t.__setitem__("cache_stampede_origin_bursts", 5),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "pg_pool_saturation_pct": 54.0,
        "read_replica_lag_p95_ms": 38.0,
        "table_bloat_pct": 6.2,
        "edge_bot_intercept_pct": 97.4,
        "waf_false_positive_pct": 0.08,
        "idle_in_tx_sessions": 0,
        "cache_stampede_origin_bursts": 0,
    }


class PgEdgeDriftMonitor:
    """7-signal High-Scale PostgreSQL & API Bot-Defense telemetry drift monitor."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class PgEdgeReleaseGate:
    """Fail-closed release gate combining 18-rule PGED audit, 7-signal drift & bot shield floor."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        edge_intercept_pct: float,
    ) -> dict[str, Any]:
        audit = audit_pg_edge_policy(policy)
        drift = PgEdgeDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if edge_intercept_pct < 92.0:
            blocking.append("EDGE_INTERCEPT_BELOW_92")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "edge_intercept_pct": edge_intercept_pct,
            "blocking_reasons": blocking,
        }
