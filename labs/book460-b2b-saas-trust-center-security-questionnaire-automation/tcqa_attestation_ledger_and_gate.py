#!/usr/bin/env python3
"""HMAC-SHA256 Trust-Center audit ledger, 7-signal drift monitor & release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from trust_center_policy_auditor import audit_tcqa_policy


class TcqaSecurityError(ValueError):
    """Raised when secrets leak in Trust Center exports or HMAC audit chain tampering occurs."""


SECRET_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk_live_[A-Za-z0-9]{16,}"),
    re.compile(r"whsec_[A-Za-z0-9]{16,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def contains_sensitive_trust_secret(value: Any) -> bool:
    """Recursively scan Trust Center artifacts and Q&A payloads for plaintext secrets."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_trust_secret(k) or contains_sensitive_trust_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_trust_secret(v) for v in value)
    return False


class TcqaAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained NDA approval & questionnaire sign-off ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise TcqaSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_trust_secret(payload):
            raise TcqaSecurityError("Sensitive credential detected in Trust Center export payload")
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
    "questionnaire_turnaround_hours": lambda t: float(t.get("questionnaire_turnaround_hours", 999.0)) <= 24.0,
    "citation_coverage_pct": lambda t: float(t.get("citation_coverage_pct", 0.0)) >= 95.0,
    "stale_evidence_pct": lambda t: float(t.get("stale_evidence_pct", 99.0)) <= 2.0,
    "nda_approval_p99_min": lambda t: float(t.get("nda_approval_p99_min", 999.0)) <= 15.0,
    "ungrounded_answer_count": lambda t: int(t.get("ungrounded_answer_count", 99)) == 0,
    "unwatermarked_download_count": lambda t: int(t.get("unwatermarked_download_count", 99)) == 0,
    "subprocessor_notice_gap_count": lambda t: int(t.get("subprocessor_notice_gap_count", 99)) == 0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "questionnaire_turnaround_hours": lambda t: t.__setitem__("questionnaire_turnaround_hours", 110.0),
    "citation_coverage_pct": lambda t: t.__setitem__("citation_coverage_pct", 68.0),
    "stale_evidence_pct": lambda t: t.__setitem__("stale_evidence_pct", 16.5),
    "nda_approval_p99_min": lambda t: t.__setitem__("nda_approval_p99_min", 180.0),
    "ungrounded_answer_count": lambda t: t.__setitem__("ungrounded_answer_count", 4),
    "unwatermarked_download_count": lambda t: t.__setitem__("unwatermarked_download_count", 2),
    "subprocessor_notice_gap_count": lambda t: t.__setitem__("subprocessor_notice_gap_count", 1),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "questionnaire_turnaround_hours": 4.0,
        "citation_coverage_pct": 98.5,
        "stale_evidence_pct": 0.4,
        "nda_approval_p99_min": 2.5,
        "ungrounded_answer_count": 0,
        "unwatermarked_download_count": 0,
        "subprocessor_notice_gap_count": 0,
    }


class TcqaDriftMonitor:
    """7-signal B2B SaaS Trust-Center & Security-Questionnaire runtime drift monitor."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class TcqaReleaseGate:
    """Fail-closed release gate combining 18-rule TCQA audit, 7-signal drift & human sign-off SLA."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        human_signoff_coverage_pct: float,
    ) -> dict[str, Any]:
        audit = audit_tcqa_policy(policy)
        drift = TcqaDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if human_signoff_coverage_pct < 100.0:
            blocking.append("HUMAN_SIGNOFF_COVERAGE_BELOW_100")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "human_signoff_coverage_pct": human_signoff_coverage_pct,
            "blocking_reasons": blocking,
        }
