#!/usr/bin/env python3
"""HMAC-SHA256 SLSA attestation ledger, 7-signal supply-chain drift monitor & release gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from copy import deepcopy
from typing import Any, Callable

from slsa_l3_hermetic_policy_auditor import audit_slsa_policy


class SlsaSecurityError(ValueError):
    """Raised when CI secrets leak into provenance or ledger tampering occurs."""


SECRET_PATTERNS = (
    re.compile(r"ghp_[A-Za-z0-9]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"glpat-[A-Za-z0-9_-]{12,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"cosign_key_pass_[A-Za-z0-9_]{8,}"),
)


def contains_sensitive_slsa_secret(value: Any) -> bool:
    """Recursively scan payloads for leaked CI/signing secrets."""
    if isinstance(value, str):
        return any(rx.search(value) for rx in SECRET_PATTERNS)
    if isinstance(value, dict):
        return any(contains_sensitive_slsa_secret(k) or contains_sensitive_slsa_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(contains_sensitive_slsa_secret(v) for v in value)
    return False


class SlsaAttestationLedger:
    """Tamper-evident HMAC-SHA256 hash-chained SLSA provenance ledger."""

    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise SlsaSecurityError("HMAC key must be >= 16 characters")
        self._key = hmac_key.encode("utf-8")
        self._entries: list[dict[str, Any]] = []

    def append(self, actor: str, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if contains_sensitive_slsa_secret(payload):
            raise SlsaSecurityError("Sensitive secret detected in SLSA ledger payload")
        prev_hash = self._entries[-1]["entry_hmac"] if self._entries else "GENESIS"
        body = json.dumps(
            {"index": len(self._entries), "actor": actor, "action": action, "payload": payload, "prev": prev_hash},
            sort_keys=True,
        )
        sig = hmac.new(self._key, body.encode("utf-8"), hashlib.sha256).hexdigest()
        rec = {"index": len(self._entries), "actor": actor, "action": action, "payload": deepcopy(payload), "prev": prev_hash, "entry_hmac": sig}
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


DRIFT_THRESHOLDS: dict[str, Callable[[dict[str, Any]], bool]] = {
    "unsigned_artifacts": lambda t: int(t.get("unsigned_artifacts", 99)) == 0,
    "mutable_tag_refs": lambda t: int(t.get("mutable_tag_refs", 99)) == 0,
    "network_egress_bytes_during_build": lambda t: int(t.get("network_egress_bytes_during_build", 999)) == 0,
    "rekor_inclusion_lag_s": lambda t: float(t.get("rekor_inclusion_lag_s", 999.0)) <= 15.0,
    "ephemeral_runner_reuse_count": lambda t: int(t.get("ephemeral_runner_reuse_count", 99)) == 0,
    "sbom_missing_count": lambda t: int(t.get("sbom_missing_count", 99)) == 0,
    "provenance_verify_fail_rate": lambda t: float(t.get("provenance_verify_fail_rate", 1.0)) == 0.0,
}

DRIFT_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "unsigned_artifacts": lambda t: t.__setitem__("unsigned_artifacts", 3),
    "mutable_tag_refs": lambda t: t.__setitem__("mutable_tag_refs", 4),
    "network_egress_bytes_during_build": lambda t: t.__setitem__("network_egress_bytes_during_build", 8192),
    "rekor_inclusion_lag_s": lambda t: t.__setitem__("rekor_inclusion_lag_s", 120.0),
    "ephemeral_runner_reuse_count": lambda t: t.__setitem__("ephemeral_runner_reuse_count", 2),
    "sbom_missing_count": lambda t: t.__setitem__("sbom_missing_count", 1),
    "provenance_verify_fail_rate": lambda t: t.__setitem__("provenance_verify_fail_rate", 0.05),
}


def build_healthy_telemetry() -> dict[str, Any]:
    return {
        "unsigned_artifacts": 0,
        "mutable_tag_refs": 0,
        "network_egress_bytes_during_build": 0,
        "rekor_inclusion_lag_s": 2.4,
        "ephemeral_runner_reuse_count": 0,
        "sbom_missing_count": 0,
        "provenance_verify_fail_rate": 0.0,
    }


class SlsaBuildDriftMonitor:
    """7-signal supply-chain & hermetic sandbox drift detector."""

    def evaluate(self, telemetry: dict[str, Any]) -> dict[str, Any]:
        breached = [sig for sig, fn in DRIFT_THRESHOLDS.items() if not fn(telemetry)]
        return {
            "healthy": len(breached) == 0,
            "breached_signals": breached,
            "checked_signals": len(DRIFT_THRESHOLDS),
        }


class SlsaReleaseGate:
    """Fail-closed admission & release gate requiring SLSA L3 compliance + zero drift."""

    def evaluate(
        self,
        policy: dict[str, Any],
        telemetry: dict[str, Any],
        slsa_readiness_score: float,
    ) -> dict[str, Any]:
        audit = audit_slsa_policy(policy)
        drift = SlsaBuildDriftMonitor().evaluate(telemetry)
        blocking: list[str] = list(audit["error_rule_ids"])
        for sig in drift["breached_signals"]:
            blocking.append(f"DRIFT:{sig}")
        if slsa_readiness_score < 85.0:
            blocking.append("SLSA_READINESS_BELOW_85")
        return {
            "approved": len(blocking) == 0,
            "policy_score": audit["score"],
            "drift_healthy": drift["healthy"],
            "slsa_readiness_score": slsa_readiness_score,
            "blocking_reasons": blocking,
        }
