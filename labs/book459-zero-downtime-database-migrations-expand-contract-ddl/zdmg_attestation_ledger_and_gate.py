#!/usr/bin/env python3
"""HMAC-SHA256 Zero-Downtime DB Migration ledger, 7-signal drift monitor & release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from db_migration_policy_auditor import audit_zdmg_policy


class ZdmgSecurityError(ValueError):
    """Raised when DB credentials leak or HMAC migration audit chain tampering is detected."""


CREDENTIAL_PATTERNS = (
    re.compile(r"postgres(?:ql)?://[^:\s]+:[^@\s]+@"),
    re.compile(r"mysql://[^:\s]+:[^@\s]+@"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_db_credential(value: Any) -> bool:
    """Recursively scan migration manifests and logs for plaintext DB credentials or secrets."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in CREDENTIAL_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_db_credential(k) or contains_sensitive_db_credential(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_db_credential(v) for v in value)
    return False


class ZdmgAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained DDL approval & schema cutover ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise ZdmgSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_db_credential(payload):
            raise ZdmgSecurityError("Sensitive DB DSN or cloud secret detected in ZDMG payload")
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
    "lock_timeout_ms": lambda t: int(t.get("lock_timeout_ms", 99999)) <= 2000,
    "replica_lag_ms": lambda t: float(t.get("replica_lag_ms", 99999.0)) <= 1000.0,
    "blocked_query_count": lambda t: int(t.get("blocked_query_count", 999)) <= 5,
    "dead_tuple_bloat_pct": lambda t: float(t.get("dead_tuple_bloat_pct", 99.0)) <= 15.0,
    "dual_write_mismatch_pct": lambda t: float(t.get("dual_write_mismatch_pct", 99.0)) <= 0.01,
    "unverified_ddl_count": lambda t: int(t.get("unverified_ddl_count", 99)) == 0,
    "failed_pitr_drill_count": lambda t: int(t.get("failed_pitr_drill_count", 99)) == 0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "lock_timeout_ms": lambda t: t.__setitem__("lock_timeout_ms", 45000),
    "replica_lag_ms": lambda t: t.__setitem__("replica_lag_ms", 8200.0),
    "blocked_query_count": lambda t: t.__setitem__("blocked_query_count", 64),
    "dead_tuple_bloat_pct": lambda t: t.__setitem__("dead_tuple_bloat_pct", 44.0),
    "dual_write_mismatch_pct": lambda t: t.__setitem__("dual_write_mismatch_pct", 2.5),
    "unverified_ddl_count": lambda t: t.__setitem__("unverified_ddl_count", 4),
    "failed_pitr_drill_count": lambda t: t.__setitem__("failed_pitr_drill_count", 1),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "lock_timeout_ms": 1000,
        "replica_lag_ms": 240.0,
        "blocked_query_count": 0,
        "dead_tuple_bloat_pct": 5.2,
        "dual_write_mismatch_pct": 0.0,
        "unverified_ddl_count": 0,
        "failed_pitr_drill_count": 0,
    }


class ZdmgDriftMonitor:
    """7-signal Zero-Downtime Database Migration runtime drift monitor."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class ZdmgReleaseGate:
    """Fail-closed release gate combining 18-rule ZDMG audit, 7-signal drift & expand-contract SLA."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        expand_contract_coverage_pct: float,
    ) -> dict[str, Any]:
        audit = audit_zdmg_policy(policy)
        drift = ZdmgDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if expand_contract_coverage_pct < 100.0:
            blocking.append("EXPAND_CONTRACT_COVERAGE_BELOW_100")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "expand_contract_coverage_pct": expand_contract_coverage_pct,
            "blocking_reasons": blocking,
        }
