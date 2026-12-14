#!/usr/bin/env python3
"""HMAC-SHA256 Zero-Trust gateway attestation ledger, 7-signal drift monitor & fail-closed gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from zt_gateway_policy_auditor import audit_zt_gateway_policy


class ZeroTrustGatewaySecurityError(ValueError):
    """Raised when token/key leakage or attestation ledger tampering is detected."""


SECRET_PATTERNS = (
    re.compile(r"Bearer\s+[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"sk_live_[A-Za-z0-9]{12,}"),
    re.compile(r"whsec_[A-Za-z0-9]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{12,}"),
)


def contains_sensitive_gateway_secret(value: Any) -> bool:
    """Recursively scan gateway logs and audit records for raw credentials or private keys."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_gateway_secret(k) or contains_sensitive_gateway_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_gateway_secret(v) for v in value)
    return False


class ZeroTrustAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained gateway policy & SVID rotation audit ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise ZeroTrustGatewaySecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_gateway_secret(payload):
            raise ZeroTrustGatewaySecurityError("Sensitive token or key detected in Zero-Trust attestation payload")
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
    "mtls_handshake_failure_rate": lambda t: float(t.get("mtls_handshake_failure_rate", 9.9)) <= 0.005,
    "unauthenticated_route_count": lambda t: int(t.get("unauthenticated_route_count", 99)) == 0,
    "svid_max_ttl_hours": lambda t: int(t.get("svid_max_ttl_hours", 999)) <= 24,
    "jwt_replay_leak_count": lambda t: int(t.get("jwt_replay_leak_count", 99)) == 0,
    "stream_consumer_lag_seconds": lambda t: float(t.get("stream_consumer_lag_seconds", 999.0)) <= 10.0,
    "dlq_error_ratio": lambda t: float(t.get("dlq_error_ratio", 9.9)) <= 0.001,
    "egress_ssrf_probe_bypass": lambda t: int(t.get("egress_ssrf_probe_bypass", 99)) == 0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "mtls_handshake_failure_rate": lambda t: t.__setitem__("mtls_handshake_failure_rate", 0.09),
    "unauthenticated_route_count": lambda t: t.__setitem__("unauthenticated_route_count", 3),
    "svid_max_ttl_hours": lambda t: t.__setitem__("svid_max_ttl_hours", 168),
    "jwt_replay_leak_count": lambda t: t.__setitem__("jwt_replay_leak_count", 4),
    "stream_consumer_lag_seconds": lambda t: t.__setitem__("stream_consumer_lag_seconds", 75.0),
    "dlq_error_ratio": lambda t: t.__setitem__("dlq_error_ratio", 0.032),
    "egress_ssrf_probe_bypass": lambda t: t.__setitem__("egress_ssrf_probe_bypass", 2),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "mtls_handshake_failure_rate": 0.0004,
        "unauthenticated_route_count": 0,
        "svid_max_ttl_hours": 12,
        "jwt_replay_leak_count": 0,
        "stream_consumer_lag_seconds": 2.4,
        "dlq_error_ratio": 0.0001,
        "egress_ssrf_probe_bypass": 0,
    }


class ZeroTrustDriftMonitor:
    """7-signal mTLS, gateway authz & streaming security drift breaker."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class ZeroTrustReleaseGate:
    """Fail-closed release gate combining 18-rule audit, 7-signal drift, and security posture score."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        posture_score: float,
    ) -> dict[str, Any]:
        audit = audit_zt_gateway_policy(policy)
        drift = ZeroTrustDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if posture_score < 85.0:
            blocking.append("POSTURE_SCORE_BELOW_85")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "posture_score": posture_score,
            "blocking_reasons": blocking,
        }
