#!/usr/bin/env python3
"""HMAC-SHA256 Multi-Tenant Isolation ledger, 7-signal drift monitor & fail-closed release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from tenant_isolation_policy_auditor import audit_mtsi_policy


class MtsiSecurityError(ValueError):
    """Raised when cross-tenant secret/PII leakage or HMAC ledger tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"xoxb-[0-9A-Za-z-]{16,}"),
    re.compile(r"sk-proj-[A-Za-z0-9_-]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_mtsi_secret(value: Any) -> bool:
    """Recursively scan tenant queue metadata, DLQs, and ledger payloads for secrets or PII."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_mtsi_secret(k) or contains_sensitive_mtsi_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_mtsi_secret(v) for v in value)
    return False


class MtsiAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained Multi-Tenant Isolation attestation ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise MtsiSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_mtsi_secret(payload):
            raise MtsiSecurityError("Sensitive secret or PII detected in MTSI payload")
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
    "victim_p99_drift_multiplier": lambda t: float(t.get("victim_p99_drift_multiplier", 99.0)) <= 1.20,
    "max_shard_blast_radius_pct": lambda t: float(t.get("max_shard_blast_radius_pct", 100.0)) <= 12.5,
    "max_tenant_pool_share_pct": lambda t: float(t.get("max_tenant_pool_share_pct", 100.0)) <= 15.0,
    "db_statement_timeout_ms": lambda t: int(t.get("db_statement_timeout_ms", 999999)) <= 5000,
    "breaker_trip_seconds": lambda t: int(t.get("breaker_trip_seconds", 999)) <= 5,
    "rls_bypass_events_count": lambda t: int(t.get("rls_bypass_events_count", 99)) == 0,
    "unattributed_cogs_pct": lambda t: float(t.get("unattributed_cogs_pct", 99.0)) <= 1.0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "victim_p99_drift_multiplier": lambda t: t.__setitem__("victim_p99_drift_multiplier", 6.5),
    "max_shard_blast_radius_pct": lambda t: t.__setitem__("max_shard_blast_radius_pct", 62.5),
    "max_tenant_pool_share_pct": lambda t: t.__setitem__("max_tenant_pool_share_pct", 88.0),
    "db_statement_timeout_ms": lambda t: t.__setitem__("db_statement_timeout_ms", 95000),
    "breaker_trip_seconds": lambda t: t.__setitem__("breaker_trip_seconds", 180),
    "rls_bypass_events_count": lambda t: t.__setitem__("rls_bypass_events_count", 4),
    "unattributed_cogs_pct": lambda t: t.__setitem__("unattributed_cogs_pct", 17.0),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "victim_p99_drift_multiplier": 1.06,
        "max_shard_blast_radius_pct": 6.25,
        "max_tenant_pool_share_pct": 9.5,
        "db_statement_timeout_ms": 2800,
        "breaker_trip_seconds": 2,
        "rls_bypass_events_count": 0,
        "unattributed_cogs_pct": 0.3,
    }


class MtsiDriftMonitor:
    """7-signal Multi-Tenant SaaS Isolation runtime telemetry drift monitor."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class MtsiReleaseGate:
    """Fail-closed release gate combining 18-rule MTSI audit, 7-signal drift & blast-radius bound."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        single_tenant_worker_pct: float,
    ) -> dict[str, Any]:
        audit = audit_mtsi_policy(policy)
        drift = MtsiDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if single_tenant_worker_pct > 12.5:
            blocking.append("BLAST_RADIUS_ABOVE_12_5_PCT")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "single_tenant_worker_pct": single_tenant_worker_pct,
            "blocking_reasons": blocking,
        }
