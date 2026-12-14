#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 351 Companion Lab (Lab #128) — Tamper-Evident HMAC-SHA256 Evidence Ledger,
Continuous Control Drift Monitor & CI/CD Compliance Release Gate.

Zero third-party dependencies (Python 3.11+ stdlib only). MIT License.
Copyright (c) 2026 QuanTong Master Inc. / Laabe Studio.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from compliance_evidence_policy_auditor import audit_compliance_policy
from cross_framework_control_mapper import detect_sensitive_data


class EvidenceLedgerSecurityError(ValueError):
    """Raised when raw PAN/SSN/secret leakage or cryptographic tampering is detected."""


@dataclass
class EvidenceLedgerEntry:
    sequence: int
    timestamp_epoch: int
    unified_control_id: str
    framework_tags: List[str]
    collector: str
    artifact_sha256: str
    status: str
    summary: str
    prev_hash: str
    entry_hmac: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sequence": self.sequence,
            "timestamp_epoch": self.timestamp_epoch,
            "unified_control_id": self.unified_control_id,
            "framework_tags": list(self.framework_tags),
            "collector": self.collector,
            "artifact_sha256": self.artifact_sha256,
            "status": self.status,
            "summary": self.summary,
            "prev_hash": self.prev_hash,
            "entry_hmac": self.entry_hmac,
        }


class TamperEvidentEvidenceLedger:
    """Append-only HMAC-SHA256 chained evidence ledger rejecting raw PAN/SSN/credentials."""

    GENESIS_HASH = "0" * 64

    def __init__(self, hmac_secret: str) -> None:
        if len(hmac_secret) < 16:
            raise EvidenceLedgerSecurityError("HMAC signing secret must be at least 16 characters.")
        self._secret = hmac_secret.encode("utf-8")
        self._entries: List[EvidenceLedgerEntry] = []

    def _compute_hmac(self, payload: Dict[str, Any]) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(self._secret, canonical, hashlib.sha256).hexdigest()

    def append(
        self,
        *,
        timestamp_epoch: int,
        unified_control_id: str,
        framework_tags: List[str],
        collector: str,
        artifact_sha256: str,
        status: str,
        summary: str,
    ) -> EvidenceLedgerEntry:
        if status not in ("pass", "fail", "waived"):
            raise ValueError(f"Unsupported evidence status: {status}")

        leaks = detect_sensitive_data(f"{unified_control_id} {collector} {summary}")
        if leaks:
            raise EvidenceLedgerSecurityError(
                f"Rejected evidence entry due to raw sensitive data: {', '.join(leaks)}"
            )

        if self._entries and timestamp_epoch < self._entries[-1].timestamp_epoch:
            raise EvidenceLedgerSecurityError("Non-monotonic timestamp rejected by append-only ledger.")

        seq = len(self._entries) + 1
        prev_hash = self._entries[-1].entry_hmac if self._entries else self.GENESIS_HASH
        body = {
            "sequence": seq,
            "timestamp_epoch": int(timestamp_epoch),
            "unified_control_id": unified_control_id,
            "framework_tags": sorted(framework_tags),
            "collector": collector,
            "artifact_sha256": artifact_sha256,
            "status": status,
            "summary": summary,
            "prev_hash": prev_hash,
        }
        digest = self._compute_hmac(body)
        entry = EvidenceLedgerEntry(
            sequence=seq,
            timestamp_epoch=int(timestamp_epoch),
            unified_control_id=unified_control_id,
            framework_tags=sorted(framework_tags),
            collector=collector,
            artifact_sha256=artifact_sha256,
            status=status,
            summary=summary,
            prev_hash=prev_hash,
            entry_hmac=digest,
        )
        self._entries.append(entry)
        return entry

    def verify_chain(self) -> Dict[str, Any]:
        expected_prev = self.GENESIS_HASH
        for idx, entry in enumerate(self._entries, start=1):
            if entry.sequence != idx:
                return {"valid": False, "broken_at_sequence": idx, "reason": "SEQUENCE_MISMATCH"}
            if entry.prev_hash != expected_prev:
                return {"valid": False, "broken_at_sequence": idx, "reason": "PREV_HASH_BROKEN"}
            body = {
                "sequence": entry.sequence,
                "timestamp_epoch": entry.timestamp_epoch,
                "unified_control_id": entry.unified_control_id,
                "framework_tags": entry.framework_tags,
                "collector": entry.collector,
                "artifact_sha256": entry.artifact_sha256,
                "status": entry.status,
                "summary": entry.summary,
                "prev_hash": entry.prev_hash,
            }
            expected_hmac = self._compute_hmac(body)
            if not hmac.compare_digest(entry.entry_hmac, expected_hmac):
                return {"valid": False, "broken_at_sequence": idx, "reason": "HMAC_MISMATCH"}
            expected_prev = entry.entry_hmac
        return {
            "valid": True,
            "entry_count": len(self._entries),
            "head_hmac": expected_prev,
        }

    @property
    def entries(self) -> List[EvidenceLedgerEntry]:
        return list(self._entries)

    def export_auditor_bundle(self) -> Dict[str, Any]:
        verification = self.verify_chain()
        return {
            "bundle_version": "2027.1",
            "chain_verified": verification["valid"],
            "entry_count": len(self._entries),
            "head_hmac": verification.get("head_hmac", self.GENESIS_HASH),
            "entries": [e.to_dict() for e in self._entries],
        }


class ContinuousDriftMonitor:
    """Detects real-time compliance drift in cloud posture, encryption, TLS, MFA & evidence age."""

    def evaluate_snapshot(self, snapshot: Dict[str, Any]) -> Dict[str, Any]:
        alerts: List[Dict[str, str]] = []

        if int(snapshot.get("public_s3_buckets_in_cde", 0)) > 0:
            alerts.append({"code": "DRIFT_PUBLIC_CDE_STORAGE", "severity": "critical"})
        if int(snapshot.get("unencrypted_ephi_volumes", 0)) > 0:
            alerts.append({"code": "DRIFT_UNENCRYPTED_EPHI", "severity": "critical"})
        if int(snapshot.get("mfa_disabled_privileged_users", 0)) > 0:
            alerts.append({"code": "DRIFT_MFA_DISABLED", "severity": "critical"})
        if int(snapshot.get("unauthorized_payment_scripts", 0)) > 0:
            alerts.append({"code": "DRIFT_PAYMENT_SCRIPT_TAMPER", "severity": "critical"})
        if float(snapshot.get("oldest_evidence_hours", 0.0)) > 24.0:
            alerts.append({"code": "DRIFT_STALE_EVIDENCE", "severity": "high"})
        if int(snapshot.get("siem_ingest_lag_minutes", 0)) > 15:
            alerts.append({"code": "DRIFT_SIEM_LAG", "severity": "high"})
        if int(snapshot.get("expiring_tls_cert_days", 90)) < 14:
            alerts.append({"code": "DRIFT_TLS_CERT_EXPIRING", "severity": "high"})

        critical_count = sum(1 for a in alerts if a["severity"] == "critical")
        action = "PAGE_INCIDENT_COMMANDER_AND_BLOCK" if critical_count > 0 else ("ALERT_COMPLIANCE_OPS" if alerts else "NOMINAL")
        return {
            "drifted": len(alerts) > 0,
            "critical_count": critical_count,
            "alert_count": len(alerts),
            "recommended_action": action,
            "alerts": alerts,
        }


class ComplianceReleaseGate:
    """CI/CD deployment release gate enforcing policy audit, ledger integrity & non-expired waivers."""

    def evaluate_release(
        self,
        policy: Dict[str, Any],
        ledger: TamperEvidentEvidenceLedger,
        drift_snapshot: Dict[str, Any],
        *,
        waivers: Optional[List[Dict[str, Any]]] = None,
        now_epoch: int = 1800000000,
    ) -> Dict[str, Any]:
        audit = audit_compliance_policy(policy)
        chain = ledger.verify_chain()
        drift = ContinuousDriftMonitor().evaluate_snapshot(drift_snapshot)

        active_waived_rules = set()
        expired_waivers: List[str] = []
        for w in (waivers or []):
            rid = str(w.get("rule_id", ""))
            exp = int(w.get("expires_at_epoch", 0))
            approved_by = str(w.get("approved_by", ""))
            if exp >= now_epoch and approved_by:
                # Only warning-level findings may ever be waived; error-level controls cannot be waived.
                active_waived_rules.add(rid)
            else:
                expired_waivers.append(rid or "UNKNOWN")

        blocking_findings = []
        for f in audit["findings"]:
            if f["severity"] == "error":
                blocking_findings.append(f["rule_id"])
            elif f["rule_id"] not in active_waived_rules:
                blocking_findings.append(f["rule_id"])

        reasons: List[str] = []
        if blocking_findings:
            reasons.append(f"POLICY_VIOLATIONS:{','.join(sorted(blocking_findings))}")
        if not chain["valid"]:
            reasons.append(f"LEDGER_INTEGRITY_FAILED:{chain.get('reason', 'UNKNOWN')}")
        if ledger.verify_chain().get("entry_count", 0) == 0:
            reasons.append("EMPTY_EVIDENCE_LEDGER")
        if drift["critical_count"] > 0:
            reasons.append("CRITICAL_RUNTIME_DRIFT")
        if expired_waivers:
            reasons.append(f"EXPIRED_WAIVERS:{','.join(sorted(expired_waivers))}")

        decision = "ALLOW" if not reasons else "BLOCK"
        return {
            "decision": decision,
            "compliance_score": audit["compliance_score"],
            "blocking_reasons": reasons,
            "blocking_findings": blocking_findings,
            "ledger_valid": chain["valid"],
            "drift_critical_count": drift["critical_count"],
        }
