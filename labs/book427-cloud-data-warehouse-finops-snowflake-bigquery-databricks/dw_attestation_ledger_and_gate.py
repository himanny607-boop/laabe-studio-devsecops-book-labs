#!/usr/bin/env python3
"""HMAC-SHA256 Cloud DW FinOps ledger, 7-signal drift monitor & fail-closed release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from dw_finops_policy_auditor import audit_dw_finops_policy


class DwFinopsSecurityError(ValueError):
    """Raised when secret/PII leakage in query logs or ledger tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"sk-proj-[A-Za-z0-9_-]{12,}"),
    re.compile(r"sk_live_[A-Za-z0-9]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"dapi[a-f0-9]{16,}"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_dw_secret(value: Any) -> bool:
    """Recursively scan Data Warehouse query logs and chargeback exports for secrets/PII."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_dw_secret(k) or contains_sensitive_dw_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_dw_secret(v) for v in value)
    return False


class DwFinopsAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained Cloud DW FinOps ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise DwFinopsSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_dw_secret(payload):
            raise DwFinopsSecurityError("Sensitive secret or PII detected in DW FinOps payload")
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
    "snowflake_auto_suspend_sec": lambda t: int(t.get("snowflake_auto_suspend_sec", 999)) <= 60,
    "databricks_idle_term_min": lambda t: int(t.get("databricks_idle_term_min", 999)) <= 15,
    "unfiltered_bq_scans": lambda t: int(t.get("unfiltered_bq_scans", 999)) == 0,
    "partition_pruning_pct": lambda t: float(t.get("partition_pruning_pct", 0.0)) >= 85.0,
    "delta_vacuum_age_days": lambda t: int(t.get("delta_vacuum_age_days", 999)) <= 7,
    "unattributed_spend_pct": lambda t: float(t.get("unattributed_spend_pct", 99.0)) <= 2.0,
    "query_cache_hit_pct": lambda t: float(t.get("query_cache_hit_pct", 0.0)) >= 35.0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "snowflake_auto_suspend_sec": lambda t: t.__setitem__("snowflake_auto_suspend_sec", 900),
    "databricks_idle_term_min": lambda t: t.__setitem__("databricks_idle_term_min", 180),
    "unfiltered_bq_scans": lambda t: t.__setitem__("unfiltered_bq_scans", 14),
    "partition_pruning_pct": lambda t: t.__setitem__("partition_pruning_pct", 42.0),
    "delta_vacuum_age_days": lambda t: t.__setitem__("delta_vacuum_age_days", 45),
    "unattributed_spend_pct": lambda t: t.__setitem__("unattributed_spend_pct", 24.5),
    "query_cache_hit_pct": lambda t: t.__setitem__("query_cache_hit_pct", 11.0),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "snowflake_auto_suspend_sec": 45,
        "databricks_idle_term_min": 10,
        "unfiltered_bq_scans": 0,
        "partition_pruning_pct": 92.5,
        "delta_vacuum_age_days": 5,
        "unattributed_spend_pct": 0.4,
        "query_cache_hit_pct": 49.0,
    }


class DwFinopsDriftMonitor:
    """7-signal Snowflake/BigQuery/Databricks FinOps telemetry drift monitor."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class DwFinopsReleaseGate:
    """Fail-closed release gate combining 18-rule DWFO audit, 7-signal drift & savings floor."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        savings_pct: float,
    ) -> dict[str, Any]:
        audit = audit_dw_finops_policy(policy)
        drift = DwFinopsDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if savings_pct < 30.0:
            blocking.append("SAVINGS_PCT_BELOW_30")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "savings_pct": savings_pct,
            "blocking_reasons": blocking,
        }
