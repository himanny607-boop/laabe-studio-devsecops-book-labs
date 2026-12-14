#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 388 Companion Lab (Lab #147): Secrets/KMS/TLS Attestation Ledger, 7-Signal Drift Monitor & Gate
Zero third-party dependencies (Python 3.11+ pure stdlib).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

from secrets_kms_tls_policy_auditor import audit_secrets_kms_tls_policy

SENSITIVE_CRYPTO_PATTERNS = [
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
    re.compile(r"vault_root_tok_[A-Za-z0-9_-]{12,}"),
    re.compile(r"kms_raw_kek_[A-Za-z0-9_-]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
]


class SecretsRotationSecurityError(ValueError):
    """Raised when raw private keys, root Vault tokens, or ledger tampering are detected."""


def contains_sensitive_crypto_material(payload: Any) -> bool:
    text = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    return any(p.search(text) for p in SENSITIVE_CRYPTO_PATTERNS)


class SecretsTlsAttestationLedger:
    """Append-only HMAC-SHA256 chained ledger for secret rotations, KMS re-wraps, and TLS renewals."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise SecretsRotationSecurityError("HMAC key must be at least 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: List[Dict[str, Any]] = []

    def append(self, actor: str, action: str, details: Dict[str, Any]) -> Dict[str, Any]:
        if contains_sensitive_crypto_material(details):
            raise SecretsRotationSecurityError("Raw private key or Vault/KMS root secret detected in payload")
        prev_hash = self._entries[-1]["entry_hmac"] if self._entries else "0" * 64
        body = {
            "seq": len(self._entries) + 1,
            "actor": actor,
            "action": action,
            "details": details,
            "prev_hash": prev_hash,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        entry = {**body, "entry_hmac": sig}
        self._entries.append(entry)
        return entry

    def verify_chain(self) -> bool:
        expected_prev = "0" * 64
        for idx, entry in enumerate(self._entries, start=1):
            if entry.get("seq") != idx or entry.get("prev_hash") != expected_prev:
                return False
            body = {k: entry[k] for k in ("seq", "actor", "action", "details", "prev_hash")}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            sig = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, entry.get("entry_hmac", "")):
                return False
            expected_prev = sig
        return True


class SecretsKmsTlsDriftMonitor:
    """7-signal runtime drift monitor for rotation failures, auth 401/403 spikes, KMS errors & TLS expiry."""

    THRESHOLDS = {
        "min_cert_days_remaining": ("min", 15),
        "rotation_auth_401_spike_pct": ("max", 0.5),
        "kms_throttle_error_pct": ("max", 0.5),
        "stale_secret_age_days": ("max", 90),
        "tls_handshake_failure_pct": ("max", 0.2),
        "unencrypted_secret_findings": ("max", 0),
        "pending_kms_key_deletions": ("max", 0),
    }

    def evaluate(self, telemetry: Dict[str, Any]) -> Dict[str, Any]:
        breached: List[str] = []
        for signal, (mode, limit) in self.THRESHOLDS.items():
            val = telemetry.get(signal)
            if not isinstance(val, (int, float)):
                breached.append(signal)
                continue
            if mode == "min" and val < limit:
                breached.append(signal)
            elif mode == "max" and val > limit:
                breached.append(signal)
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(self.THRESHOLDS),
        }


class SecretsKmsTlsReleaseGate:
    """Fail-closed release gate blocking promotions on weak crypto policies, drift, or expiry risk."""

    def evaluate(
        self,
        policy: Dict[str, Any],
        telemetry: Dict[str, Any],
        rotation_readiness_score_pct: float,
    ) -> Dict[str, Any]:
        audit = audit_secrets_kms_tls_policy(policy)
        drift = SecretsKmsTlsDriftMonitor().evaluate(telemetry)
        reasons: List[str] = [f["rule_id"] for f in audit["findings"] if f["level"] == "error"]
        reasons.extend(drift["breached_signals"])
        if rotation_readiness_score_pct < 95.0:
            reasons.append("rotation_readiness_below_95")
        return {
            "approved": len(reasons) == 0,
            "blocking_reasons": reasons,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "rotation_readiness_score_pct": rotation_readiness_score_pct,
        }
