#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 364 Companion Lab (Lab #135) — Privacy Attestation Ledger, Drift Monitor & Release Gate
HMAC-SHA256 hash-chained DSAR/consent proof ledger, raw PII leak blocker, 7-signal runtime breaker & gate.
Zero third-party dependencies. MIT License.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

from privacy_pipeline_policy_auditor import audit_privacy_policy


class PrivacyEngineeringSecurityError(RuntimeError):
    """Raised on raw PII/secret exposure, ledger tampering, or critical privacy breach."""


RAW_PII_PATTERNS = [
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),  # US SSN
    re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14})\b"),  # Card PAN
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),  # Raw email
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
]


def contains_raw_pii_or_secret(text: str) -> bool:
    return any(pat.search(text) for pat in RAW_PII_PATTERNS)


class PrivacyAttestationLedger:
    """Append-only HMAC-SHA256 hash-chained ledger for pseudonymous DSAR & consent proofs."""

    def __init__(self, secret_key: bytes) -> None:
        if not secret_key or len(secret_key) < 16:
            raise ValueError("secret_key must be at least 16 bytes")
        self._key = secret_key
        self._entries: List[Dict[str, Any]] = []

    def append(self, event_type: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        if contains_raw_pii_or_secret(serialized):
            raise PrivacyEngineeringSecurityError("Raw PII or credential detected in privacy proof ledger")
        prev_hash = self._entries[-1]["entry_hash"] if self._entries else "0" * 64
        seq = len(self._entries) + 1
        canonical = f"{seq}|{event_type}|{prev_hash}|{serialized}".encode("utf-8")
        entry_hash = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        record = {
            "seq": seq,
            "event_type": event_type,
            "prev_hash": prev_hash,
            "payload": payload,
            "entry_hash": entry_hash,
        }
        self._entries.append(record)
        return record

    def verify_chain(self) -> bool:
        expected_prev = "0" * 64
        for idx, rec in enumerate(self._entries, start=1):
            if rec["seq"] != idx or rec["prev_hash"] != expected_prev:
                return False
            serialized = json.dumps(rec["payload"], sort_keys=True, separators=(",", ":"))
            canonical = f"{rec['seq']}|{rec['event_type']}|{rec['prev_hash']}|{serialized}".encode("utf-8")
            computed = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(computed, rec["entry_hash"]):
                return False
            expected_prev = rec["entry_hash"]
        return True


class PrivacyRuntimeDriftMonitor:
    """7-signal runtime privacy compliance & consent-bypass circuit breaker."""

    def evaluate_signals(self, telemetry: Dict[str, Any]) -> Dict[str, Any]:
        triggers: List[str] = []
        if int(telemetry.get("dsar_oldest_pending_days", 0)) > 27:
            triggers.append("dsar_sla_breach_imminent")
        if float(telemetry.get("gpc_honored_pct", 100.0)) < 100.0:
            triggers.append("gpc_signal_ignored")
        if int(telemetry.get("untagged_pii_sinks_detected", 0)) > 0:
            triggers.append("untagged_pii_sink_detected")
        if int(telemetry.get("raw_pii_log_events", 0)) > 0:
            triggers.append("raw_pii_in_app_logs")
        if int(telemetry.get("zombie_pii_restores", 0)) > 0:
            triggers.append("backup_restore_zombie_pii")
        if int(telemetry.get("unapproved_cross_border_flows", 0)) > 0:
            triggers.append("cross_border_transfer_unapproved")
        if int(telemetry.get("subprocessor_ack_timeouts", 0)) > 0:
            triggers.append("subprocessor_erasure_ack_timeout")

        severity = "CRITICAL" if len(triggers) >= 2 else ("WARNING" if len(triggers) == 1 else "HEALTHY")
        return {
            "circuit_breaker_tripped": len(triggers) >= 2,
            "severity": severity,
            "triggered_signals": triggers,
            "signal_count": len(triggers),
        }


class PrivacyReleaseGate:
    """CI/CD release gate combining privacy policy audit, crypto-erasure readiness & runtime drift."""

    def evaluate(self, policy: Dict[str, Any], telemetry: Dict[str, Any], erasure_readiness_score: float) -> Dict[str, Any]:
        audit = audit_privacy_policy(policy)
        drift = PrivacyRuntimeDriftMonitor().evaluate_signals(telemetry)
        erasure_ok = erasure_readiness_score >= 90.0
        approved = audit["passed"] and not drift["circuit_breaker_tripped"] and erasure_ok
        return {
            "approved": approved,
            "privacy_score": audit["privacy_score"],
            "erasure_readiness_score": erasure_readiness_score,
            "erasure_ok": erasure_ok,
            "drift_severity": drift["severity"],
            "blocking_reasons": (
                [f["rule_id"] for f in audit["findings"]]
                + drift["triggered_signals"]
                + ([] if erasure_ok else ["ERASURE_READINESS_BELOW_90"])
            ),
        }
