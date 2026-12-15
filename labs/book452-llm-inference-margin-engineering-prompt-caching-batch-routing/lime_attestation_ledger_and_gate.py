#!/usr/bin/env python3
"""HMAC-SHA256 LLM Inference Margin ledger, 7-signal drift monitor & fail-closed release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from llm_margin_policy_auditor import audit_lime_policy


class LimeSecurityError(ValueError):
    """Raised when LLM API keys/PII leak or HMAC audit chain tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"sk-proj-[A-Za-z0-9_-]{12,}"),
    re.compile(r"sk-ant-[A-Za-z0-9_-]{12,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_lime_secret(value: Any) -> bool:
    """Recursively scan LLM router configs, cache metadata, and prompt traces for keys or PII."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_lime_secret(k) or contains_sensitive_lime_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_lime_secret(v) for v in value)
    return False


class LimeAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained LLM routing & margin governance ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise LimeSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_lime_secret(payload):
            raise LimeSecurityError("Sensitive API key or PII detected in LIME payload")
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
    "prompt_cache_hit_rate_pct": lambda t: float(t.get("prompt_cache_hit_rate_pct", 0.0)) >= 70.0,
    "batch_offload_share_pct": lambda t: float(t.get("batch_offload_share_pct", 0.0)) >= 35.0,
    "frontier_traffic_share_pct": lambda t: float(t.get("frontier_traffic_share_pct", 99.0)) <= 25.0,
    "blended_gross_margin_pct": lambda t: float(t.get("blended_gross_margin_pct", 0.0)) >= 72.0,
    "routed_eval_parity_pct": lambda t: float(t.get("routed_eval_parity_pct", 0.0)) >= 98.0,
    "interactive_ttft_p99_ms": lambda t: float(t.get("interactive_ttft_p99_ms", 9999.0)) <= 600.0,
    "unattributed_token_variance_pct": lambda t: float(t.get("unattributed_token_variance_pct", 99.0)) <= 1.0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "prompt_cache_hit_rate_pct": lambda t: t.__setitem__("prompt_cache_hit_rate_pct", 28.0),
    "batch_offload_share_pct": lambda t: t.__setitem__("batch_offload_share_pct", 9.0),
    "frontier_traffic_share_pct": lambda t: t.__setitem__("frontier_traffic_share_pct", 84.0),
    "blended_gross_margin_pct": lambda t: t.__setitem__("blended_gross_margin_pct", 41.0),
    "routed_eval_parity_pct": lambda t: t.__setitem__("routed_eval_parity_pct", 87.5),
    "interactive_ttft_p99_ms": lambda t: t.__setitem__("interactive_ttft_p99_ms", 2100.0),
    "unattributed_token_variance_pct": lambda t: t.__setitem__("unattributed_token_variance_pct", 12.0),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "prompt_cache_hit_rate_pct": 83.5,
        "batch_offload_share_pct": 45.0,
        "frontier_traffic_share_pct": 16.0,
        "blended_gross_margin_pct": 79.2,
        "routed_eval_parity_pct": 99.1,
        "interactive_ttft_p99_ms": 395.0,
        "unattributed_token_variance_pct": 0.25,
    }


class LimeDriftMonitor:
    """7-signal LLM Inference Margin runtime telemetry drift monitor."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class LimeReleaseGate:
    """Fail-closed release gate combining 18-rule LIME audit, 7-signal drift & gross-margin SLA."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        blended_gross_margin_pct: float,
    ) -> dict[str, Any]:
        audit = audit_lime_policy(policy)
        drift = LimeDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if blended_gross_margin_pct < 72.0:
            blocking.append("GROSS_MARGIN_BELOW_72_PCT")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "blended_gross_margin_pct": blended_gross_margin_pct,
            "blocking_reasons": blocking,
        }
