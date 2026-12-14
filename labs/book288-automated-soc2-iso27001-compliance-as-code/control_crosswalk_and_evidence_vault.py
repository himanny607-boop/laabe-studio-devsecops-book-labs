#!/usr/bin/env python3
"""
Book288 Companion Lab -- Module 2: SOC 2 / ISO 27001:2022 Crosswalk, HMAC Evidence Vault & Continuous Monitor.
Implements "collect once, satisfy many" dual-framework control crosswalk mapping, SHA-256 + HMAC-SHA256
hash-chained tamper-evident evidence storage, Type II observation-window freshness tracking, and time-bound
exception waiver governance.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class UnifiedControl:
    control_id: str
    title: str
    cadence_days: int
    soc2_criteria: tuple[str, ...]
    iso27001_annex: tuple[str, ...]


DEFAULT_CONTROLS: tuple[UnifiedControl, ...] = (
    UnifiedControl("CTL-IAM-01", "SSO & Phishing-Resistant MFA Enforcement", 7, ("CC6.1",), ("A.8.5",)),
    UnifiedControl("CTL-IAM-02", "HRIS-Driven 24h Offboarding & Quarterly Access Review", 90, ("CC6.2", "CC6.3"), ("A.5.18", "A.8.2")),
    UnifiedControl("CTL-CHG-01", "Protected Branch, Ticket Link & Independent PR SoD", 1, ("CC8.1",), ("A.8.32",)),
    UnifiedControl("CTL-CRY-01", "TLS 1.3 In Transit & KMS AES-256 At Rest", 30, ("CC6.1", "CC6.7"), ("A.8.24",)),
    UnifiedControl("CTL-LOG-01", "Immutable WORM Audit Logs >= 365 Days", 7, ("CC7.2",), ("A.8.15",)),
    UnifiedControl("CTL-VUL-01", "Automated SCA/CVE Scanning & 7d/30d Patch SLAs", 7, ("CC7.1",), ("A.8.8",)),
    UnifiedControl("CTL-BCP-01", "Quarterly Automated Backup Restore & RPO/RTO Drill", 90, ("A1.2",), ("A.8.13",)),
    UnifiedControl("CTL-VND-01", "Annual Critical Subprocessor SOC 2 & DPA Review", 365, ("CC9.2",), ("A.5.19",)),
    UnifiedControl("CTL-INC-01", "Incident Response Playbook & Tabletop Exercise", 365, ("CC7.3",), ("A.5.24",)),
    UnifiedControl("CTL-END-01", "MDM Full-Disk Encryption & Active EDR Telemetry", 7, ("CC6.8",), ("A.8.7",)),
    UnifiedControl("CTL-RSK-01", "Annual Risk Register & Treatment Sign-Off", 365, ("CC3.2",), ("A.5.7",)),
    UnifiedControl("CTL-DAT-01", "Customer PII Retention & Cryptographic Disposal", 30, ("C1.2",), ("A.8.10",)),
)


class DualFrameworkCrosswalk:
    """Collect-once, satisfy-many crosswalk between internal controls, SOC 2 TSC, and ISO 27001:2022."""

    def __init__(self, controls: tuple[UnifiedControl, ...] = DEFAULT_CONTROLS) -> None:
        self.controls: dict[str, UnifiedControl] = {c.control_id: c for c in controls}

    def map_control(self, control_id: str) -> dict[str, Any]:
        if control_id not in self.controls:
            raise KeyError(f"Unknown control_id: {control_id}")
        c = self.controls[control_id]
        return {
            "control_id": c.control_id,
            "title": c.title,
            "cadence_days": c.cadence_days,
            "soc2_criteria": list(c.soc2_criteria),
            "iso27001_annex": list(c.iso27001_annex),
        }

    def coverage_report(self, passing_controls: set[str]) -> dict[str, Any]:
        all_soc2 = {s for c in self.controls.values() for s in c.soc2_criteria}
        all_iso = {a for c in self.controls.values() for a in c.iso27001_annex}
        sat_soc2 = {s for cid, c in self.controls.items() if cid in passing_controls for s in c.soc2_criteria}
        sat_iso = {a for cid, c in self.controls.items() if cid in passing_controls for a in c.iso27001_annex}
        return {
            "controls_total": len(self.controls),
            "controls_passing": len(passing_controls & set(self.controls.keys())),
            "soc2_coverage_pct": round(100.0 * len(sat_soc2) / max(1, len(all_soc2)), 2),
            "iso27001_coverage_pct": round(100.0 * len(sat_iso) / max(1, len(all_iso)), 2),
            "soc2_missing": sorted(all_soc2 - sat_soc2),
            "iso27001_missing": sorted(all_iso - sat_iso),
        }


class TamperEvidentEvidenceVault:
    """Append-only SHA-256 + HMAC-SHA256 hash-chained evidence vault for Type II audit windows."""

    def __init__(self, hmac_secret: str) -> None:
        if len(hmac_secret) < 16:
            raise ValueError("hmac_secret must be >= 16 characters")
        self._key = hmac_secret.encode("utf-8")
        self.records: list[dict[str, Any]] = []

    def record_evidence(
        self,
        *,
        control_id: str,
        collector: str,
        status: str,
        collected_ts: int,
        artifact_payload: dict[str, Any],
    ) -> dict[str, Any]:
        if status not in ("PASS", "FAIL", "WAIVED"):
            raise ValueError(f"Invalid evidence status: {status}")
        if collected_ts <= 0:
            raise ValueError("collected_ts must be positive epoch seconds")
        artifact_bytes = json.dumps(artifact_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        artifact_sha256 = hashlib.sha256(artifact_bytes).hexdigest()
        prev_mac = self.records[-1]["chain_hmac"] if self.records else "0" * 64
        body = {
            "seq": len(self.records) + 1,
            "control_id": control_id,
            "collector": collector,
            "status": status,
            "collected_ts": collected_ts,
            "artifact_sha256": artifact_sha256,
            "prev_hmac": prev_mac,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        chain_hmac = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        rec = dict(body)
        rec["chain_hmac"] = chain_hmac
        self.records.append(rec)
        return rec

    def verify_chain(self) -> dict[str, Any]:
        expected_prev = "0" * 64
        for idx, rec in enumerate(self.records, 1):
            if rec.get("seq") != idx or rec.get("prev_hmac") != expected_prev:
                return {"valid": False, "failed_seq": idx, "reason": "broken_link"}
            body = {k: v for k, v in rec.items() if k != "chain_hmac"}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            calc = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(calc, str(rec.get("chain_hmac", ""))):
                return {"valid": False, "failed_seq": idx, "reason": "hmac_mismatch"}
            expected_prev = calc
        return {"valid": True, "records_verified": len(self.records)}


class ContinuousControlMonitor:
    """Evaluates evidence freshness against control SLAs and governs time-bound exception waivers."""

    def __init__(self, crosswalk: DualFrameworkCrosswalk) -> None:
        self.crosswalk = crosswalk
        self.waivers: dict[str, dict[str, Any]] = {}

    def register_waiver(
        self,
        *,
        control_id: str,
        approver: str,
        compensating_control: str,
        expires_ts: int,
        now_ts: int,
    ) -> dict[str, Any]:
        if control_id not in self.crosswalk.controls:
            raise KeyError(f"Unknown control_id: {control_id}")
        if not approver.strip() or not compensating_control.strip():
            raise ValueError("Waiver requires approver and compensating_control")
        max_days = 90
        if expires_ts <= now_ts or (expires_ts - now_ts) > max_days * 86400:
            raise ValueError(f"Waiver TTL must be between 1 second and {max_days} days")
        entry = {
            "control_id": control_id,
            "approver": approver.strip(),
            "compensating_control": compensating_control.strip(),
            "created_ts": now_ts,
            "expires_ts": expires_ts,
        }
        self.waivers[control_id] = entry
        return entry

    def evaluate_window(self, vault: TamperEvidentEvidenceVault, now_ts: int) -> dict[str, Any]:
        latest: dict[str, dict[str, Any]] = {}
        for rec in vault.records:
            cid = rec["control_id"]
            if cid not in latest or rec["collected_ts"] >= latest[cid]["collected_ts"]:
                latest[cid] = rec

        passing: set[str] = set()
        stale: list[str] = []
        failing: list[str] = []
        waived_active: list[str] = []

        for cid, ctrl in self.crosswalk.controls.items():
            waiver = self.waivers.get(cid)
            if waiver and waiver["expires_ts"] >= now_ts:
                waived_active.append(cid)
                passing.add(cid)
                continue
            rec = latest.get(cid)
            if rec is None:
                stale.append(cid)
                continue
            age_days = (now_ts - rec["collected_ts"]) / 86400.0
            if rec["status"] == "FAIL":
                failing.append(cid)
            elif age_days > ctrl.cadence_days:
                stale.append(cid)
            else:
                passing.add(cid)

        cov = self.crosswalk.coverage_report(passing)
        return {
            "now_ts": now_ts,
            "passing": sorted(passing),
            "failing": sorted(failing),
            "stale": sorted(stale),
            "waived_active": sorted(waived_active),
            "coverage": cov,
            "type2_window_healthy": (len(failing) == 0 and len(stale) == 0),
        }
