#!/usr/bin/env python3
"""HMAC-SHA256 RAG eval attestation ledger, 7-signal drift monitor & fail-closed release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from rag_eval_policy_auditor import audit_rag_eval_policy


class RagEvalSecurityError(ValueError):
    """Raised when retrieved chunk secret/PII leakage or eval ledger tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"sk-proj-[A-Za-z0-9_-]{12,}"),
    re.compile(r"sk_live_[A-Za-z0-9]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"hf_[A-Za-z0-9]{16,}"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_rag_secret(value: Any) -> bool:
    """Recursively scan RAG traces, retrieved chunks, and eval logs for secrets/PII."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_rag_secret(k) or contains_sensitive_rag_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_rag_secret(v) for v in value)
    return False


class RagEvalAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained RAG evaluation attestation ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise RagEvalSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_rag_secret(payload):
            raise RagEvalSecurityError("Sensitive secret or PII detected in RAG eval payload")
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
    "faithfulness_score": lambda t: float(t.get("faithfulness_score", 0.0)) >= 0.92,
    "citation_precision": lambda t: float(t.get("citation_precision", 0.0)) >= 0.95,
    "context_recall": lambda t: float(t.get("context_recall", 0.0)) >= 0.88,
    "hallucination_rate_pct": lambda t: float(t.get("hallucination_rate_pct", 99.0)) <= 1.5,
    "acl_bypass_events": lambda t: int(t.get("acl_bypass_events", 999)) == 0,
    "injection_block_rate_pct": lambda t: float(t.get("injection_block_rate_pct", 0.0)) >= 99.0,
    "retrieval_p95_ms": lambda t: float(t.get("retrieval_p95_ms", 9999.0)) <= 180.0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "faithfulness_score": lambda t: t.__setitem__("faithfulness_score", 0.72),
    "citation_precision": lambda t: t.__setitem__("citation_precision", 0.79),
    "context_recall": lambda t: t.__setitem__("context_recall", 0.61),
    "hallucination_rate_pct": lambda t: t.__setitem__("hallucination_rate_pct", 9.5),
    "acl_bypass_events": lambda t: t.__setitem__("acl_bypass_events", 2),
    "injection_block_rate_pct": lambda t: t.__setitem__("injection_block_rate_pct", 84.0),
    "retrieval_p95_ms": lambda t: t.__setitem__("retrieval_p95_ms", 520.0),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "faithfulness_score": 0.96,
        "citation_precision": 0.97,
        "context_recall": 0.92,
        "hallucination_rate_pct": 0.7,
        "acl_bypass_events": 0,
        "injection_block_rate_pct": 99.8,
        "retrieval_p95_ms": 112.0,
    }


class RagEvalDriftMonitor:
    """7-signal Enterprise RAG quality, latency & hallucination drift detector."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class RagEvalReleaseGate:
    """Fail-closed release gate combining 18-rule RAGE audit, 7-signal drift & readiness floor."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        readiness_score: float,
    ) -> dict[str, Any]:
        audit = audit_rag_eval_policy(policy)
        drift = RagEvalDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if readiness_score < 88.0:
            blocking.append("RAG_READINESS_BELOW_88")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "readiness_score": readiness_score,
            "blocking_reasons": blocking,
        }
