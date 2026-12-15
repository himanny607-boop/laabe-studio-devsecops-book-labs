#!/usr/bin/env python3
"""HMAC-SHA256 GenAI DLP Privacy Gateway audit ledger, 7-signal drift monitor & release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from genai_dlp_policy_auditor import audit_gdlp_policy


class GdlpSecurityError(ValueError):
    """Raised when unredacted PII/secrets leak into audit logs or HMAC chain tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"sk-proj-[A-Za-z0-9_-]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_gdlp_secret(value: Any) -> bool:
    """Recursively scan DLP gateway logs, bypass waivers, and audit records for raw PII or secrets."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_gdlp_secret(k) or contains_sensitive_gdlp_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_gdlp_secret(v) for v in value)
    return False


class GdlpAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained Enterprise GenAI DLP & Privacy Gateway ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise GdlpSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_gdlp_secret(payload):
            raise GdlpSecurityError("Sensitive PII or secret detected in GDLP audit payload")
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
    "dlp_recall_pct": lambda t: float(t.get("dlp_recall_pct", 0.0)) >= 99.0,
    "dlp_inspection_p99_ms": lambda t: float(t.get("dlp_inspection_p99_ms", 999.0)) <= 45.0,
    "shadow_ai_attempt_pct": lambda t: float(t.get("shadow_ai_attempt_pct", 99.0)) <= 1.0,
    "zdr_header_compliance_pct": lambda t: float(t.get("zdr_header_compliance_pct", 0.0)) >= 100.0,
    "rag_acl_enforcement_pct": lambda t: float(t.get("rag_acl_enforcement_pct", 0.0)) >= 100.0,
    "expired_vault_tokens_pending": lambda t: int(t.get("expired_vault_tokens_pending", 99)) == 0,
    "unattributed_ai_egress_pct": lambda t: float(t.get("unattributed_ai_egress_pct", 99.0)) <= 1.0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "dlp_recall_pct": lambda t: t.__setitem__("dlp_recall_pct", 86.0),
    "dlp_inspection_p99_ms": lambda t: t.__setitem__("dlp_inspection_p99_ms", 260.0),
    "shadow_ai_attempt_pct": lambda t: t.__setitem__("shadow_ai_attempt_pct", 18.0),
    "zdr_header_compliance_pct": lambda t: t.__setitem__("zdr_header_compliance_pct", 74.0),
    "rag_acl_enforcement_pct": lambda t: t.__setitem__("rag_acl_enforcement_pct", 82.0),
    "expired_vault_tokens_pending": lambda t: t.__setitem__("expired_vault_tokens_pending", 42),
    "unattributed_ai_egress_pct": lambda t: t.__setitem__("unattributed_ai_egress_pct", 11.0),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "dlp_recall_pct": 99.7,
        "dlp_inspection_p99_ms": 19.5,
        "shadow_ai_attempt_pct": 0.2,
        "zdr_header_compliance_pct": 100.0,
        "rag_acl_enforcement_pct": 100.0,
        "expired_vault_tokens_pending": 0,
        "unattributed_ai_egress_pct": 0.1,
    }


class GdlpDriftMonitor:
    """7-signal Enterprise GenAI DLP & Data Privacy Gateway runtime drift monitor."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class GdlpReleaseGate:
    """Fail-closed release gate combining 18-rule GDLP audit, 7-signal drift & ZDR coverage."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        zdr_coverage_pct: float,
    ) -> dict[str, Any]:
        audit = audit_gdlp_policy(policy)
        drift = GdlpDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if zdr_coverage_pct < 100.0:
            blocking.append("ZDR_COVERAGE_BELOW_100")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "zdr_coverage_pct": zdr_coverage_pct,
            "blocking_reasons": blocking,
        }
