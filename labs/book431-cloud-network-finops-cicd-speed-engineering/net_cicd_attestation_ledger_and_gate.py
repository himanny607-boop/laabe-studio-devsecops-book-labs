#!/usr/bin/env python3
"""HMAC-SHA256 Network & CI FinOps ledger, 7-signal drift monitor & fail-closed release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from net_cicd_finops_auditor import audit_net_cicd_policy


class NetCicdSecurityError(ValueError):
    """Raised when secret/PII leakage in flow/CI logs or ledger tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"sk-proj-[A-Za-z0-9_-]{12,}"),
    re.compile(r"sk_live_[A-Za-z0-9]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_net_cicd_secret(value: Any) -> bool:
    """Recursively scan VPC Flow Logs and CI runner telemetry for secrets/PII."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_net_cicd_secret(k) or contains_sensitive_net_cicd_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_net_cicd_secret(v) for v in value)
    return False


class NetCicdAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained Cloud Network & CI FinOps ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise NetCicdSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_net_cicd_secret(payload):
            raise NetCicdSecurityError("Sensitive secret or PII detected in Network/CI FinOps payload")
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
    "nat_egress_share_pct": lambda t: float(t.get("nat_egress_share_pct", 99.0)) <= 15.0,
    "cross_az_share_pct": lambda t: float(t.get("cross_az_share_pct", 99.0)) <= 12.0,
    "cdn_cache_hit_pct": lambda t: float(t.get("cdn_cache_hit_pct", 0.0)) >= 85.0,
    "ci_remote_cache_hit_pct": lambda t: float(t.get("ci_remote_cache_hit_pct", 0.0)) >= 70.0,
    "ci_p95_duration_min": lambda t: float(t.get("ci_p95_duration_min", 99.0)) <= 8.0,
    "runner_idle_term_min": lambda t: int(t.get("runner_idle_term_min", 99)) <= 5,
    "unattributed_spend_pct": lambda t: float(t.get("unattributed_spend_pct", 99.0)) <= 2.0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "nat_egress_share_pct": lambda t: t.__setitem__("nat_egress_share_pct", 44.0),
    "cross_az_share_pct": lambda t: t.__setitem__("cross_az_share_pct", 31.0),
    "cdn_cache_hit_pct": lambda t: t.__setitem__("cdn_cache_hit_pct", 54.0),
    "ci_remote_cache_hit_pct": lambda t: t.__setitem__("ci_remote_cache_hit_pct", 21.0),
    "ci_p95_duration_min": lambda t: t.__setitem__("ci_p95_duration_min", 22.0),
    "runner_idle_term_min": lambda t: t.__setitem__("runner_idle_term_min", 35),
    "unattributed_spend_pct": lambda t: t.__setitem__("unattributed_spend_pct", 19.5),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "nat_egress_share_pct": 8.2,
        "cross_az_share_pct": 6.8,
        "cdn_cache_hit_pct": 91.5,
        "ci_remote_cache_hit_pct": 84.0,
        "ci_p95_duration_min": 5.6,
        "runner_idle_term_min": 3,
        "unattributed_spend_pct": 0.5,
    }


class NetCicdDriftMonitor:
    """7-signal Cloud Network FinOps & CI/CD Speed telemetry drift monitor."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class NetCicdReleaseGate:
    """Fail-closed release gate combining 18-rule NCFN audit, 7-signal drift & savings floor."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        savings_pct: float,
    ) -> dict[str, Any]:
        audit = audit_net_cicd_policy(policy)
        drift = NetCicdDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if savings_pct < 35.0:
            blocking.append("SAVINGS_PCT_BELOW_35")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "savings_pct": savings_pct,
            "blocking_reasons": blocking,
        }
