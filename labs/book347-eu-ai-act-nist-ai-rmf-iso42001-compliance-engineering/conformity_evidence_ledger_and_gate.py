#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 347 Companion Lab (Lab #126) -- Conformity Evidence Ledger, Post-Market Drift Monitor & Release Gate
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

from ai_compliance_policy_auditor import audit_ai_compliance_policy

SECRET_PATTERNS = (
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
)


class EvidenceSecurityError(ValueError):
    """Raised when raw secrets or PII are detected in an audit evidence payload."""


class ConformityEvidenceLedger:
    """Append-only HMAC-SHA256 hash-chained evidence vault for EU AI Act Art. 12/18 & ISO 42001 Cl. 7.5."""

    def __init__(self, signing_key: str) -> None:
        if len(signing_key) < 16:
            raise ValueError("signing_key must be at least 16 characters")
        self._key = signing_key.encode("utf-8")
        self._entries: List[Dict[str, Any]] = []

    def _scan_payload_for_secrets(self, payload: Dict[str, Any]) -> None:
        serialized = json.dumps(payload, sort_keys=True)
        for pat in SECRET_PATTERNS:
            if pat.search(serialized):
                raise EvidenceSecurityError("Raw secret or unredacted SSN detected in evidence payload")

    def append(self, event_type: str, actor: str, payload: Dict[str, Any], timestamp_utc: str) -> Dict[str, Any]:
        self._scan_payload_for_secrets(payload)
        prev_hash = self._entries[-1]["entry_hmac"] if self._entries else "0" * 64
        body = {
            "seq": len(self._entries) + 1,
            "event_type": event_type,
            "actor": actor,
            "timestamp_utc": timestamp_utc,
            "prev_hash": prev_hash,
            "payload": payload,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        record = dict(body)
        record["entry_hmac"] = sig
        self._entries.append(record)
        return dict(record)

    def verify_chain(self) -> Tuple[bool, str]:
        expected_prev = "0" * 64
        for idx, rec in enumerate(self._entries, start=1):
            if rec.get("seq") != idx:
                return (False, f"sequence_mismatch_at_{idx}")
            if rec.get("prev_hash") != expected_prev:
                return (False, f"prev_hash_mismatch_at_{idx}")
            body = {k: v for k, v in rec.items() if k != "entry_hmac"}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            calc = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(calc, str(rec.get("entry_hmac", ""))):
                return (False, f"hmac_tamper_at_{idx}")
            expected_prev = calc
        return (True, "ok")

    @property
    def entries(self) -> List[Dict[str, Any]]:
        return self._entries

    def root_digest(self) -> str:
        return self._entries[-1]["entry_hmac"] if self._entries else "0" * 64


@dataclass(frozen=True)
class DriftEvaluation:
    healthy: bool
    alerts: Tuple[str, ...]
    required_reporting_sla_days: int
    trigger_kill_switch: bool


class PostMarketDriftMonitor:
    """EU AI Act Art. 72/73 post-market accuracy, fairness disparity, and latency monitor."""

    def __init__(
        self,
        min_accuracy: float = 0.90,
        max_disparity: float = 0.05,
        max_p99_ms: float = 250.0,
        max_psi: float = 0.20,
    ) -> None:
        self.min_accuracy = min_accuracy
        self.max_disparity = max_disparity
        self.max_p99_ms = max_p99_ms
        self.max_psi = max_psi

    def evaluate(
        self,
        accuracy: float,
        subgroup_disparity: float,
        p99_latency_ms: float,
        population_stability_index: float,
        critical_infra_impact: bool = False,
        fundamental_rights_breach: bool = False,
    ) -> DriftEvaluation:
        alerts: List[str] = []
        if accuracy < self.min_accuracy:
            alerts.append(f"accuracy_drop:{accuracy:.3f}<{self.min_accuracy:.3f}")
        if subgroup_disparity > self.max_disparity:
            alerts.append(f"bias_disparity:{subgroup_disparity:.3f}>{self.max_disparity:.3f}")
        if p99_latency_ms > self.max_p99_ms:
            alerts.append(f"latency_breach:{p99_latency_ms:.1f}>{self.max_p99_ms:.1f}")
        if population_stability_index > self.max_psi:
            alerts.append(f"feature_drift_psi:{population_stability_index:.3f}>{self.max_psi:.3f}")
        if critical_infra_impact:
            alerts.append("art73_critical_infra_incident")
        if fundamental_rights_breach:
            alerts.append("art73_fundamental_rights_incident")

        if critical_infra_impact:
            sla_days = 2
        elif fundamental_rights_breach:
            sla_days = 10
        elif alerts:
            sla_days = 15
        else:
            sla_days = 0

        kill = bool(critical_infra_impact or fundamental_rights_breach or accuracy < (self.min_accuracy - 0.10))
        return DriftEvaluation(
            healthy=(len(alerts) == 0),
            alerts=tuple(alerts),
            required_reporting_sla_days=sla_days,
            trigger_kill_switch=kill,
        )


class ReleaseComplianceGate:
    """CI/CD production release gate combining policy audit, evidence chain integrity, and drift telemetry."""

    def evaluate_release(
        self,
        policy: Dict[str, Any],
        ledger: ConformityEvidenceLedger,
        drift: DriftEvaluation,
        min_evidence_entries: int = 1,
    ) -> Dict[str, Any]:
        report = audit_ai_compliance_policy(policy)
        chain_ok, chain_reason = ledger.verify_chain()
        blockers: List[str] = []

        if not report.compliant:
            blockers.append(f"policy_findings:{len(report.findings)}")
        if not chain_ok:
            blockers.append(f"ledger_invalid:{chain_reason}")
        if len(ledger.entries) < min_evidence_entries:
            blockers.append(f"insufficient_evidence:{len(ledger.entries)}<{min_evidence_entries}")
        if not drift.healthy:
            blockers.append(f"drift_alerts:{len(drift.alerts)}")
        if drift.trigger_kill_switch:
            blockers.append("kill_switch_triggered")

        return {
            "decision": "ALLOW" if not blockers else "BLOCK",
            "policy_score": report.score,
            "ledger_root_hmac": ledger.root_digest(),
            "blockers": blockers,
        }
