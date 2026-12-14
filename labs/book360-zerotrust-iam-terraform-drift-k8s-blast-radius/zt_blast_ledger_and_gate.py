#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 360 Companion Lab (Lab #133) — HMAC-SHA256 Zero-Trust Audit Ledger, 7-Signal Drift Breaker & Gate
Zero third-party dependencies. MIT License.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ASIA[0-9A-Z]{16}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
]


class ZeroTrustCredentialLeakError(ValueError):
    """Raised when unredacted IAM keys, STS tokens, JWTs, or private keys enter audit logs."""


def contains_raw_credential(payload: Any) -> bool:
    serialized = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return any(p.search(serialized) for p in SECRET_PATTERNS)


class ZeroTrustAuditLedger:
    """Append-only HMAC-SHA256 hash-chained IAM, Drift & K8s governance ledger."""

    def __init__(self, hmac_key: bytes) -> None:
        if len(hmac_key) < 16:
            raise ValueError("HMAC key must be at least 16 bytes")
        self._key = hmac_key
        self._entries: List[Dict[str, Any]] = []
        self._prev_digest = "0" * 64

    def append_event(self, event_type: str, actor: str, metadata: Dict[str, Any], ts_epoch: int) -> Dict[str, Any]:
        if contains_raw_credential(metadata):
            raise ZeroTrustCredentialLeakError("Unredacted AWS key, STS credential, JWT, or PEM key rejected")
        if self._entries and ts_epoch < int(self._entries[-1]["ts_epoch"]):
            raise ValueError("Non-monotonic timestamp rejected")
        seq = len(self._entries) + 1
        body = {"seq": seq, "ts_epoch": ts_epoch, "event_type": event_type, "actor": actor, "metadata": metadata, "prev_digest": self._prev_digest}
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        digest = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        entry = dict(body)
        entry["hmac_sha256"] = digest
        self._entries.append(entry)
        self._prev_digest = digest
        return entry

    def verify_chain(self) -> bool:
        expected_prev = "0" * 64
        for idx, entry in enumerate(self._entries, start=1):
            if entry.get("seq") != idx or entry.get("prev_digest") != expected_prev:
                return False
            body = {k: entry[k] for k in ("seq", "ts_epoch", "event_type", "actor", "metadata", "prev_digest")}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            expected_hmac = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected_hmac, entry.get("hmac_sha256", "")):
                return False
            expected_prev = expected_hmac
        return True

    @property
    def entries(self) -> List[Dict[str, Any]]:
        return list(self._entries)


class ZeroTrustDriftMonitor:
    """7-signal runtime IAM, Terraform Drift & Kubernetes blast-radius detector."""

    def evaluate(self, signals: Dict[str, float]) -> Dict[str, Any]:
        triggered: List[str] = []
        if float(signals.get("static_iam_keys_detected", 0.0)) > 0.0:
            triggered.append("STATIC_IAM_KEY_CREATED")
        if float(signals.get("clickops_iam_drift_count", 0.0)) > 0.0:
            triggered.append("CLICKOPS_IAM_DRIFT")
        if float(signals.get("tf_drift_poll_age_minutes", 0.0)) > 15.0:
            triggered.append("TERRAFORM_DRIFT_POLL_STALE")
        if float(signals.get("k8s_privileged_pod_count", 0.0)) > 0.0:
            triggered.append("PRIVILEGED_POD_ESCAPE_RISK")
        if float(signals.get("wildcard_rbac_binding_count", 0.0)) > 0.0:
            triggered.append("WILDCARD_RBAC_ESCALATION")
        if float(signals.get("uncontained_netpol_namespaces", 0.0)) > 0.0:
            triggered.append("MISSING_DEFAULT_DENY_NETPOL")
        if float(signals.get("cross_account_unverified_assumes", 0.0)) > 0.0:
            triggered.append("CONFUSED_DEPUTY_ASSUME_ROLE")

        if "STATIC_IAM_KEY_CREATED" in triggered or "PRIVILEGED_POD_ESCAPE_RISK" in triggered or len(triggered) >= 3:
            action = "REVOKE_AND_QUARANTINE"
        elif "CLICKOPS_IAM_DRIFT" in triggered or len(triggered) == 2:
            action = "LOCK_TERRAFORM_APPLY"
        elif len(triggered) == 1:
            action = "ALERT_PLATFORM_ONCALL"
        else:
            action = "NOMINAL"
        return {"triggered_signals": triggered, "signal_count": len(triggered), "action": action}


class ZeroTrustReleaseGate:
    """Deterministic CI/CD release gate combining ZT policy audit, HMAC ledger, and runtime signals."""

    def evaluate_release(self, *, audit_report: Dict[str, Any], ledger: ZeroTrustAuditLedger, runtime_signals: Dict[str, float]) -> Dict[str, Any]:
        drift = ZeroTrustDriftMonitor().evaluate(runtime_signals)
        chain_ok = ledger.verify_chain()
        error_count = int(audit_report.get("error_count", 0))
        allow = error_count == 0 and chain_ok and drift["action"] == "NOMINAL"
        return {"decision": "ALLOW" if allow else "BLOCK", "error_count": error_count, "ledger_intact": chain_ok, "drift_action": drift["action"]}
