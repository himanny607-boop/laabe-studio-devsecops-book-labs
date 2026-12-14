#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 367 Companion Lab (Lab #136): Append-Only Attestation Ledger, Secret Blocker,
7-Signal Webhook/Ledger Drift Breaker & CI/CD Release Gate. Zero third-party deps.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

from webhook_idempotency_policy_auditor import audit_webhook_ledger_policy

SECRET_PATTERNS = [
    re.compile(r"whsec_[A-Za-z0-9]{16,}"),
    re.compile(r"sk_(?:live|test)_[A-Za-z0-9]{16,}"),
    re.compile(r"\b4[0-9]{15}\b"),
    re.compile(r"\b5[1-5][0-9]{14}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
]


class WebhookSecurityError(ValueError):
    pass


def contains_sensitive_webhook_payload(text: str) -> bool:
    return any(p.search(text) for p in SECRET_PATTERNS)


class WebhookAttestationLedger:
    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise WebhookSecurityError("HMAC key must be >= 16 chars")
        self._key = hmac_key.encode("utf-8")
        self.records: List[Dict[str, Any]] = []

    def append(self, actor: str, action: str, metadata: Dict[str, Any]) -> Dict[str, Any]:
        serialized = json.dumps(metadata, sort_keys=True, separators=(",", ":"))
        if contains_sensitive_webhook_payload(serialized) or contains_sensitive_webhook_payload(actor):
            raise WebhookSecurityError("Blocked raw webhook secret, PAN, or private key in attestation metadata")
        prev_hash = self.records[-1]["entry_hash"] if self.records else "0" * 64
        body = f"{len(self.records)+1}|{prev_hash}|{actor}|{action}|{serialized}"
        entry_hash = hmac.new(self._key, body.encode("utf-8"), hashlib.sha256).hexdigest()
        rec = {
            "seq": len(self.records) + 1,
            "prev_hash": prev_hash,
            "actor": actor,
            "action": action,
            "metadata": metadata,
            "entry_hash": entry_hash,
        }
        self.records.append(rec)
        return rec

    def verify_chain(self) -> bool:
        expected_prev = "0" * 64
        for idx, rec in enumerate(self.records, start=1):
            if rec["seq"] != idx or rec["prev_hash"] != expected_prev:
                return False
            serialized = json.dumps(rec["metadata"], sort_keys=True, separators=(",", ":"))
            body = f"{rec['seq']}|{rec['prev_hash']}|{rec['actor']}|{rec['action']}|{serialized}"
            expected_hash = hmac.new(self._key, body.encode("utf-8"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected_hash, rec["entry_hash"]):
                return False
            expected_prev = rec["entry_hash"]
        return True


class WebhookDriftMonitor:
    THRESHOLDS = {
        "signature_fail_rate_pct": ("max", 1.5),
        "replay_attempt_rate_pct": ("max", 0.5),
        "dlq_backlog_count": ("max", 25),
        "outbox_lag_seconds": ("max", 15.0),
        "ledger_imbalance_count": ("max", 0),
        "idempotency_collision_pct": ("max", 0.2),
        "p99_webhook_dispatch_ms": ("max", 1200.0),
    }

    def evaluate(self, telemetry: Dict[str, Any]) -> Dict[str, Any]:
        breached: List[str] = []
        for sig, (_, limit) in self.THRESHOLDS.items():
            val = telemetry.get(sig, 0)
            if val > limit:
                breached.append(sig)
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
        }


class WebhookLedgerReleaseGate:
    def evaluate(self, policy: Dict[str, Any], telemetry: Dict[str, Any], delivery_success_pct: float) -> Dict[str, Any]:
        audit = audit_webhook_ledger_policy(policy)
        drift = WebhookDriftMonitor().evaluate(telemetry)
        reasons: List[str] = [f["rule_id"] for f in audit["findings"] if f["level"] == "error"]
        reasons.extend(drift["breached_signals"])
        if delivery_success_pct < 99.95:
            reasons.append("delivery_sla_below_99_95")
        return {
            "approved": len(reasons) == 0 and audit["passed"],
            "blocking_reasons": reasons,
            "policy_score": audit["score"],
        }
