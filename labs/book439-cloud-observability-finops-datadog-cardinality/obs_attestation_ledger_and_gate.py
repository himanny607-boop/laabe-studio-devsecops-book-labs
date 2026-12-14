#!/usr/bin/env python3
"""HMAC-SHA256 Observability FinOps ledger, 7-signal drift monitor & fail-closed release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from obs_finops_policy_auditor import audit_obs_finops_policy


class ObsFinOpsSecurityError(ValueError):
    """Raised when telemetry secret/PII leakage or HMAC ledger tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"xoxb-[0-9A-Za-z-]{16,}"),
    re.compile(r"sk-proj-[A-Za-z0-9_-]{12,}"),
    re.compile(r"ddapi_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_obs_secret(value: Any) -> bool:
    """Recursively scan span attributes, log samples, and billing payloads for secrets or PII."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_obs_secret(k) or contains_sensitive_obs_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_obs_secret(v) for v in value)
    return False


class ObsFinOpsAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained Observability FinOps attestation ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise ObsFinOpsSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_obs_secret(payload):
            raise ObsFinOpsSecurityError("Sensitive secret or PII detected in Observability FinOps payload")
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
    "max_active_series_per_metric": lambda t: int(t.get("max_active_series_per_metric", 999999)) <= 500,
    "noise_log_drop_pct": lambda t: float(t.get("noise_log_drop_pct", 0.0)) >= 55.0,
    "tail_sampling_healthy_pct": lambda t: float(t.get("tail_sampling_healthy_pct", 100.0)) <= 10.0,
    "apm_indexed_span_pct": lambda t: float(t.get("apm_indexed_span_pct", 100.0)) <= 15.0,
    "obs_to_infra_spend_pct": lambda t: float(t.get("obs_to_infra_spend_pct", 99.0)) <= 8.0,
    "ingest_spike_multiplier": lambda t: float(t.get("ingest_spike_multiplier", 99.0)) <= 3.0,
    "unattributed_obs_spend_pct": lambda t: float(t.get("unattributed_obs_spend_pct", 99.0)) <= 2.0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "max_active_series_per_metric": lambda t: t.__setitem__("max_active_series_per_metric", 64000),
    "noise_log_drop_pct": lambda t: t.__setitem__("noise_log_drop_pct", 8.0),
    "tail_sampling_healthy_pct": lambda t: t.__setitem__("tail_sampling_healthy_pct", 95.0),
    "apm_indexed_span_pct": lambda t: t.__setitem__("apm_indexed_span_pct", 78.0),
    "obs_to_infra_spend_pct": lambda t: t.__setitem__("obs_to_infra_spend_pct", 26.0),
    "ingest_spike_multiplier": lambda t: t.__setitem__("ingest_spike_multiplier", 14.5),
    "unattributed_obs_spend_pct": lambda t: t.__setitem__("unattributed_obs_spend_pct", 21.0),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "max_active_series_per_metric": 310,
        "noise_log_drop_pct": 69.0,
        "tail_sampling_healthy_pct": 7.5,
        "apm_indexed_span_pct": 11.0,
        "obs_to_infra_spend_pct": 5.4,
        "ingest_spike_multiplier": 1.6,
        "unattributed_obs_spend_pct": 0.5,
    }


class ObsFinOpsDriftMonitor:
    """7-signal Cloud Observability FinOps runtime telemetry drift monitor."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class ObsFinOpsReleaseGate:
    """Fail-closed release gate combining 18-rule OBSF audit, 7-signal drift & savings floor."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        savings_pct: float,
    ) -> dict[str, Any]:
        audit = audit_obs_finops_policy(policy)
        drift = ObsFinOpsDriftMonitor().evaluate(telemetry)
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
