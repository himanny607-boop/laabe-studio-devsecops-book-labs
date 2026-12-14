#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 351 Companion Lab (Lab #128) — Cross-Framework Control Mapper (PCI-DSS 4.0 <->
SOC2 TSC <-> HIPAA Security Rule), Scope Reduction Analyzer & Evidence Artifact Validator.

Zero third-party dependencies (Python 3.11+ stdlib only). MIT License.
Copyright (c) 2026 QuanTong Master Inc. / Laabe Studio.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Set, Tuple

REQUIRED_EVIDENCE_FIELDS = (
    "evidence_id",
    "unified_control_id",
    "collector_source",
    "collected_at_epoch",
    "ttl_hours",
    "artifact_sha256",
    "status",
    "summary",
)

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CANDIDATE_PAN_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
SECRET_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"sk_live_[A-Za-z0-9]{16,}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
)


def passes_luhn(digits: str) -> bool:
    """Validate a candidate payment card number using the Luhn checksum."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    rev = digits[::-1]
    for i, ch in enumerate(rev):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def detect_sensitive_data(text: str) -> List[str]:
    """Detect raw PAN (Luhn-valid), US SSN, or live cloud/API private credentials."""
    hits: List[str] = []
    if SSN_RE.search(text):
        hits.append("RAW_SSN")
    for m in CANDIDATE_PAN_RE.finditer(text):
        digits = re.sub(r"[^0-9]", "", m.group(0))
        if passes_luhn(digits):
            hits.append("RAW_PAN_LUHN")
            break
    for pat in SECRET_PATTERNS:
        if pat.search(text):
            hits.append("RAW_SECRET_CREDENTIAL")
            break
    return hits


@dataclass(frozen=True)
class UnifiedControl:
    unified_id: str
    domain: str
    description: str
    pci_dss_refs: Tuple[str, ...]
    soc2_refs: Tuple[str, ...]
    hipaa_refs: Tuple[str, ...]
    automated_collector: str


UNIFIED_CONTROL_MATRIX: Tuple[UnifiedControl, ...] = (
    UnifiedControl(
        "UCF-01", "Network & Segmentation",
        "Default-deny boundary controls and CDE/ePHI VPC isolation",
        ("PCI-1.2.1", "PCI-1.3.1", "PCI-1.4.1"),
        ("CC6.6", "CC6.7"),
        ("164.312(e)(1)",),
        "aws_vpc_sg_nacl_collector",
    ),
    UnifiedControl(
        "UCF-02", "Identity & Phishing-Resistant MFA",
        "Unique user IDs, SSO, hardware MFA, and automated deprovisioning <= 4h",
        ("PCI-7.2.2", "PCI-8.2.1", "PCI-8.4.2"),
        ("CC6.1", "CC6.2", "CC6.3"),
        ("164.312(a)(2)(i)", "164.312(d)", "164.308(a)(3)(ii)(C)"),
        "okta_idp_scim_collector",
    ),
    UnifiedControl(
        "UCF-03", "Encryption at Rest & KMS Rotation",
        "AES-256-GCM / HSM encryption of PAN and ePHI with <=365d key rotation",
        ("PCI-3.5.1", "PCI-3.6.1"),
        ("CC6.1", "C1.1"),
        ("164.312(a)(2)(iv)",),
        "kms_hsm_policy_collector",
    ),
    UnifiedControl(
        "UCF-04", "Encryption in Transit & TLS 1.3",
        "TLS 1.2+/1.3 strong ciphers, mTLS east-west, HSTS enforcement",
        ("PCI-4.2.1",),
        ("CC6.7",),
        ("164.312(e)(2)(ii)",),
        "tls_ingress_probe_collector",
    ),
    UnifiedControl(
        "UCF-05", "Immutable Audit Logging & SIEM",
        "WORM audit trails >=365d, NTP sync, 24/7 SIEM anomaly alerting",
        ("PCI-10.2.1", "PCI-10.4.1", "PCI-10.5.1", "PCI-10.6.1"),
        ("CC7.2", "CC7.3"),
        ("164.312(b)", "164.308(a)(1)(ii)(D)"),
        "siem_cloudtrail_worm_collector",
    ),
    UnifiedControl(
        "UCF-06", "Change Management & CI/CD Gates",
        "Peer-reviewed PRs, signed commits, SAST/SCA/SARIF gates, zero prod hot-edits",
        ("PCI-6.5.1", "PCI-6.5.2"),
        ("CC8.1",),
        ("164.308(a)(8)",),
        "github_branch_protection_collector",
    ),
    UnifiedControl(
        "UCF-07", "Vulnerability & Payment Script Integrity",
        "Quarterly ASV scans, annual pentest, Req 6.4.3/11.6.1 CSP/SRI monitoring",
        ("PCI-6.4.3", "PCI-11.3.1", "PCI-11.4.1", "PCI-11.6.1"),
        ("CC7.1",),
        ("164.308(a)(1)(ii)(A)",),
        "asv_csp_integrity_collector",
    ),
    UnifiedControl(
        "UCF-08", "Backup, DR & Availability Resilience",
        "Multi-AZ encrypted backups with tested <=90d restore drills meeting RTO/RPO",
        ("PCI-12.10.1",),
        ("A1.2", "A1.3"),
        ("164.308(a)(7)(ii)(A)", "164.308(a)(7)(ii)(B)"),
        "backup_restore_drill_collector",
    ),
    UnifiedControl(
        "UCF-09", "Third-Party Vendor & BAA/TPSP Governance",
        "Signed HIPAA BAAs, PCI TPSP responsibility matrices, annual SOC2 vendor review",
        ("PCI-12.8.1", "PCI-12.8.5"),
        ("CC9.2",),
        ("164.308(b)(1)", "164.314(a)(1)"),
        "vendor_baa_tpsp_registry_collector",
    ),
    UnifiedControl(
        "UCF-10", "Workforce Training, Endpoint FDE & Breach SLA",
        "Annual security/HIPAA training >=98%, 100% MDM FDE, <=60d breach readiness",
        ("PCI-12.6.1", "PCI-12.10.5"),
        ("CC1.4", "CC2.2", "CC7.4"),
        ("164.308(a)(5)", "164.310(b)", "164.404"),
        "mdm_lms_breach_readiness_collector",
    ),
)


class CrossFrameworkControlMapper:
    """Collect-once, map-many engine across PCI-DSS 4.0, SOC2 TSC, and HIPAA."""

    def __init__(self) -> None:
        self._by_id: Dict[str, UnifiedControl] = {c.unified_id: c for c in UNIFIED_CONTROL_MATRIX}

    def list_controls(self) -> List[UnifiedControl]:
        return list(UNIFIED_CONTROL_MATRIX)

    def get_control(self, unified_id: str) -> UnifiedControl:
        if unified_id not in self._by_id:
            raise KeyError(f"Unknown unified control id: {unified_id}")
        return self._by_id[unified_id]

    def calculate_deduplication_metrics(self) -> Dict[str, Any]:
        pci_total = sum(len(c.pci_dss_refs) for c in UNIFIED_CONTROL_MATRIX)
        soc2_total = sum(len(c.soc2_refs) for c in UNIFIED_CONTROL_MATRIX)
        hipaa_total = sum(len(c.hipaa_refs) for c in UNIFIED_CONTROL_MATRIX)
        raw_total = pci_total + soc2_total + hipaa_total
        unified_count = len(UNIFIED_CONTROL_MATRIX)
        reduction_ratio = round(1.0 - (unified_count / raw_total), 4) if raw_total else 0.0
        return {
            "unified_control_count": unified_count,
            "pci_dss_mappings": pci_total,
            "soc2_mappings": soc2_total,
            "hipaa_mappings": hipaa_total,
            "total_framework_mappings": raw_total,
            "collection_effort_reduction_ratio": reduction_ratio,
        }

    def analyze_coverage_gaps(self, passing_unified_ids: Iterable[str]) -> Dict[str, Any]:
        passed_set: Set[str] = set(passing_unified_ids)
        missing_controls: List[str] = []
        impacted_pci: List[str] = []
        impacted_soc2: List[str] = []
        impacted_hipaa: List[str] = []

        for ctrl in UNIFIED_CONTROL_MATRIX:
            if ctrl.unified_id not in passed_set:
                missing_controls.append(ctrl.unified_id)
                impacted_pci.extend(ctrl.pci_dss_refs)
                impacted_soc2.extend(ctrl.soc2_refs)
                impacted_hipaa.extend(ctrl.hipaa_refs)

        total = len(UNIFIED_CONTROL_MATRIX)
        covered = total - len(missing_controls)
        return {
            "total_unified_controls": total,
            "covered_controls": covered,
            "coverage_ratio": round(covered / total, 4) if total else 0.0,
            "missing_unified_ids": missing_controls,
            "impacted_pci_refs": impacted_pci,
            "impacted_soc2_refs": impacted_soc2,
            "impacted_hipaa_refs": impacted_hipaa,
            "audit_ready": len(missing_controls) == 0,
        }

    def analyze_scope_reduction(self, services: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Classify services into CDE/ePHI/Out-of-Scope and compute blast-radius reduction."""
        cde_services: List[str] = []
        ephi_services: List[str] = []
        dual_scope: List[str] = []
        out_of_scope: List[str] = []

        for svc in services:
            name = str(svc.get("name", "unnamed"))
            handles_pan = bool(svc.get("handles_pan", False))
            tokenized = bool(svc.get("tokenized_only", False))
            handles_ephi = bool(svc.get("handles_ephi", False))
            segmented = bool(svc.get("network_segmented", False))

            in_cde = handles_pan and not tokenized
            in_hipaa = handles_ephi

            if in_cde and in_hipaa:
                dual_scope.append(name)
            elif in_cde:
                cde_services.append(name)
            elif in_hipaa:
                ephi_services.append(name)
            else:
                if segmented or (not handles_pan and not handles_ephi):
                    out_of_scope.append(name)
                else:
                    cde_services.append(name)

        total = len(services)
        in_scope = len(cde_services) + len(ephi_services) + len(dual_scope)
        reduction = round(len(out_of_scope) / total, 4) if total else 0.0
        return {
            "total_services": total,
            "in_scope_count": in_scope,
            "out_of_scope_count": len(out_of_scope),
            "scope_reduction_ratio": reduction,
            "cde_only": cde_services,
            "ephi_only": ephi_services,
            "dual_pci_hipaa": dual_scope,
            "out_of_scope": out_of_scope,
        }


class EvidenceArtifactValidator:
    """Validates Evidence-as-Code JSON artifacts for schema, freshness, SHA-256 & zero PII/PAN leaks."""

    def validate(self, artifact: Dict[str, Any], now_epoch: int) -> Dict[str, Any]:
        errors: List[str] = []
        for field in REQUIRED_EVIDENCE_FIELDS:
            if field not in artifact or artifact[field] in (None, ""):
                errors.append(f"MISSING_FIELD:{field}")

        digest = str(artifact.get("artifact_sha256", ""))
        if digest and not SHA256_RE.match(digest):
            errors.append("INVALID_SHA256_FORMAT")

        collected = artifact.get("collected_at_epoch")
        ttl_hours = artifact.get("ttl_hours")
        age_hours = 0.0
        if isinstance(collected, (int, float)) and isinstance(ttl_hours, (int, float)):
            age_hours = round(max(0.0, (now_epoch - float(collected)) / 3600.0), 3)
            if collected > now_epoch + 300:
                errors.append("FUTURE_TIMESTAMP_SKEW")
            if ttl_hours <= 0:
                errors.append("INVALID_TTL")
            elif age_hours > float(ttl_hours):
                errors.append("STALE_EVIDENCE")

        if artifact.get("status") not in ("pass", "fail", "waived"):
            errors.append("INVALID_STATUS")

        serialized = json.dumps(artifact, sort_keys=True, ensure_ascii=True)
        sensitive_hits = detect_sensitive_data(serialized)
        for hit in sensitive_hits:
            errors.append(f"SENSITIVE_DATA_LEAK:{hit}")

        return {
            "valid": len(errors) == 0,
            "evidence_id": artifact.get("evidence_id", ""),
            "age_hours": age_hours,
            "errors": errors,
        }

    @staticmethod
    def compute_canonical_sha256(payload: Dict[str, Any]) -> str:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()
