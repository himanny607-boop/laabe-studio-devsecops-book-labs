#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 356 Companion Lab (Lab #131) — HMAC-SHA256 Supply Chain Attestation Ledger, Threat Monitor & Gate
Zero third-party dependencies. MIT License.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

CI_SECRET_PATTERNS = [
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"npm_[A-Za-z0-9]{20,}"),
    re.compile(r"pypi-[A-Za-z0-9_-]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]


class SupplyChainSecurityError(ValueError):
    """Raised when unredacted CI/CD credentials or private signing keys enter the attestation ledger."""


def contains_raw_ci_secret(payload: Any) -> bool:
    serialized = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return any(pat.search(serialized) for pat in CI_SECRET_PATTERNS)


class SupplyChainAttestationLedger:
    """Append-only HMAC-SHA256 hash chain recording build, SBOM, and admission attestations."""

    def __init__(self, hmac_key: bytes) -> None:
        if len(hmac_key) < 16:
            raise ValueError("HMAC key must be >= 16 bytes")
        self._key = hmac_key
        self._entries: List[Dict[str, Any]] = []
        self._prev_digest = "0" * 64

    def append_attestation(self, stage: str, artifact_digest: str, metadata: Dict[str, Any], ts_epoch: int) -> Dict[str, Any]:
        if contains_raw_ci_secret(metadata):
            raise SupplyChainSecurityError("Raw CI/CD token or PEM private key rejected from ledger")
        if self._entries and ts_epoch < int(self._entries[-1]["ts_epoch"]):
            raise ValueError("Non-monotonic timestamp rejected")
        seq = len(self._entries) + 1
        body = {"seq": seq, "ts_epoch": ts_epoch, "stage": stage, "artifact_digest": artifact_digest, "metadata": metadata, "prev_digest": self._prev_digest}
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
            body = {k: entry[k] for k in ("seq", "ts_epoch", "stage", "artifact_digest", "metadata", "prev_digest")}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            expected_hmac = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected_hmac, entry.get("hmac_sha256", "")):
                return False
            expected_prev = expected_hmac
        return True

    @property
    def entries(self) -> List[Dict[str, Any]]:
        return list(self._entries)


class PipelineThreatMonitor:
    """7-signal runtime supply-chain threat matrix."""

    def evaluate(self, signals: Dict[str, float]) -> Dict[str, Any]:
        triggered: List[str] = []
        if signals.get("unsigned_image_pull_attempts", 0.0) > 0.0:
            triggered.append("UNSIGNED_IMAGE_ATTEMPT")
        if signals.get("runner_outbound_unknown_ips", 0.0) > 0.0:
            triggered.append("RUNNER_EXFILTRATION_EGRESS")
        if signals.get("lockfile_hash_mismatches", 0.0) > 0.0:
            triggered.append("LOCKFILE_TAMPER_DETECTED")
        if signals.get("unpinned_action_prs", 0.0) > 0.0:
            triggered.append("UNPINNED_ACTION_INJECTION")
        if signals.get("typosquat_similarity_alerts", 0.0) > 0.0:
            triggered.append("TYPOSQUAT_PACKAGE_ALERT")
        if signals.get("slsa_provenance_failures", 0.0) > 0.0:
            triggered.append("PROVENANCE_VERIFICATION_FAIL")
        if signals.get("sbom_drift_unapproved_pkgs", 0.0) > 0.0:
            triggered.append("UNAPPROVED_SBOM_DRIFT")

        if "RUNNER_EXFILTRATION_EGRESS" in triggered or "LOCKFILE_TAMPER_DETECTED" in triggered or len(triggered) >= 3:
            action = "FREEZE_RUNNER_POOL"
        elif "UNSIGNED_IMAGE_ATTEMPT" in triggered or "PROVENANCE_VERIFICATION_FAIL" in triggered or len(triggered) == 2:
            action = "BLOCK_PROMOTION"
        elif len(triggered) == 1:
            action = "QUARANTINE_ARTIFACT"
        else:
            action = "NOMINAL"
        return {"action": action, "triggered_signals": triggered, "signal_count": len(triggered)}


class ZeroTrustArtifactReleaseGate:
    """Final admission gate combining SCSC audit, SLSA provenance, VEX triage, ledger & threat monitor."""

    def evaluate_promotion(self, *, audit_report: Dict[str, Any], provenance_result: Dict[str, Any], vex_result: Dict[str, Any], ledger: SupplyChainAttestationLedger, threat_signals: Dict[str, float]) -> Dict[str, Any]:
        threat = PipelineThreatMonitor().evaluate(threat_signals)
        ok = audit_report.get("error_count", 1) == 0 and provenance_result.get("verified", False) and vex_result.get("gate_pass", False) and ledger.verify_chain() and threat["action"] == "NOMINAL"
        return {"decision": "ALLOW" if ok else "BLOCK", "threat_action": threat["action"], "ledger_verified": ledger.verify_chain(), "provenance_verified": provenance_result.get("verified", False), "vex_gate_pass": vex_result.get("gate_pass", False)}
