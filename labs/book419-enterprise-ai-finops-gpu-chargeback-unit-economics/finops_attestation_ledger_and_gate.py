#!/usr/bin/env python3
"""HMAC-SHA256 AI FinOps attestation ledger, 7-signal drift monitor & fail-closed release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from finops_policy_auditor import audit_finops_policy


class FinOpsSecurityError(ValueError):
    """Raised when billing/API secret leakage or ledger tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"sk-proj-[A-Za-z0-9_-]{12,}"),
    re.compile(r"sk_live_[A-Za-z0-9]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{12,}"),
    re.compile(r"whsec_[A-Za-z0-9]{12,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_finops_secret(value: Any) -> bool:
    """Recursively scan AI FinOps telemetry and chargeback records for raw secret leakage."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_finops_secret(k) or contains_sensitive_finops_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_finops_secret(v) for v in value)
    return False


class FinOpsAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained GPU chargeback & board unit-economics ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise FinOpsSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_finops_secret(payload):
            raise FinOpsSecurityError("Sensitive credential detected in AI FinOps attestation payload")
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
    "gpu_idle_waste_pct": lambda t: float(t.get("gpu_idle_waste_pct", 99.0)) <= 12.0,
    "chargeback_reconcile_variance_pct": lambda t: float(t.get("chargeback_reconcile_variance_pct", 99.0)) <= 0.5,
    "ledger_imbalance_micro_cents": lambda t: int(t.get("ledger_imbalance_micro_cents", 99)) == 0,
    "token_cost_per_1m_usd": lambda t: float(t.get("token_cost_per_1m_usd", 999.0)) <= 2.50,
    "prompt_cache_hit_ratio": lambda t: float(t.get("prompt_cache_hit_ratio", 0.0)) >= 0.60,
    "ai_gross_margin_pct": lambda t: float(t.get("ai_gross_margin_pct", 0.0)) >= 65.0,
    "unattributed_spend_pct": lambda t: float(t.get("unattributed_spend_pct", 99.0)) <= 1.0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "gpu_idle_waste_pct": lambda t: t.__setitem__("gpu_idle_waste_pct", 38.5),
    "chargeback_reconcile_variance_pct": lambda t: t.__setitem__("chargeback_reconcile_variance_pct", 4.9),
    "ledger_imbalance_micro_cents": lambda t: t.__setitem__("ledger_imbalance_micro_cents", 1500),
    "token_cost_per_1m_usd": lambda t: t.__setitem__("token_cost_per_1m_usd", 11.20),
    "prompt_cache_hit_ratio": lambda t: t.__setitem__("prompt_cache_hit_ratio", 0.19),
    "ai_gross_margin_pct": lambda t: t.__setitem__("ai_gross_margin_pct", 42.0),
    "unattributed_spend_pct": lambda t: t.__setitem__("unattributed_spend_pct", 14.0),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "gpu_idle_waste_pct": 5.2,
        "chargeback_reconcile_variance_pct": 0.12,
        "ledger_imbalance_micro_cents": 0,
        "token_cost_per_1m_usd": 1.15,
        "prompt_cache_hit_ratio": 0.74,
        "ai_gross_margin_pct": 72.5,
        "unattributed_spend_pct": 0.2,
    }


class FinOpsDriftMonitor:
    """7-signal GPU utilization, token COGS & chargeback drift breaker."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class FinOpsReleaseGate:
    """Fail-closed release gate combining 18-rule audit, 7-signal drift, and unit-economics score."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        economics_score: float,
    ) -> dict[str, Any]:
        audit = audit_finops_policy(policy)
        drift = FinOpsDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if economics_score < 85.0:
            blocking.append("ECONOMICS_SCORE_BELOW_85")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "economics_score": economics_score,
            "blocking_reasons": blocking,
        }
