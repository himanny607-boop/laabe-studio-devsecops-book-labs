#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 351 Companion Lab (Lab #128) — PCI-DSS 4.0, SOC2 & HIPAA Continuous Compliance
Automation: Deterministic Policy Auditor & OASIS SARIF 2.1.0 Exporter.

Zero third-party dependencies (Python 3.11+ stdlib only). MIT License.
Copyright (c) 2026 QuanTong Master Inc. / Laabe Studio.
"""
from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_TLS_VERSIONS = {"1.2", "1.3"}
REQUIRED_SOC2_CRITERIA = ("CC1", "CC2", "CC3", "CC4", "CC5", "CC6", "CC7", "CC8", "CC9", "A1", "C1")
REQUIRED_HIPAA_SUBPARTS = ("164.308", "164.310", "164.312", "164.314", "164.316")
REQUIRED_PCI_REQS = tuple(f"Req-{i}" for i in range(1, 13))


@dataclass(frozen=True)
class ComplianceRuleMeta:
    rule_id: str
    framework: str
    control_ref: str
    severity: str  # "error" | "warning"
    title: str
    remediation: str


RULE_CATALOG: Dict[str, ComplianceRuleMeta] = {
    "CSHP001": ComplianceRuleMeta(
        "CSHP001", "PCI-DSS 4.0", "Req 1.2 / 2.2", "error",
        "CDE network segmentation, default-deny firewall & zero default credentials",
        "Enforce default-deny ingress/egress around the CDE, remove all vendor defaults, and enforce explicit egress allowlists.",
    ),
    "CSHP002": ComplianceRuleMeta(
        "CSHP002", "PCI-DSS 4.0", "Req 3.3 / 3.5 / 3.6", "error",
        "Stored PAN tokenization/encryption, zero SAD retention & KMS key rotation <= 365d",
        "Prohibit CVV/SAD storage post-authorization, enforce AES-256-GCM/HSM encryption or vault tokenization, and rotate keys annually.",
    ),
    "CSHP003": ComplianceRuleMeta(
        "CSHP003", "PCI-DSS 4.0", "Req 4.2.1", "error",
        "Strong cryptography in transit (TLS 1.2+/1.3 only, HSTS & valid certs)",
        "Disable TLS 1.0/1.1 and weak ciphers across all CDE/ePHI endpoints; enable HSTS with >=180d max-age.",
    ),
    "CSHP004": ComplianceRuleMeta(
        "CSHP004", "PCI-DSS 4.0", "Req 5.2 / 6.4.3 / 11.6.1", "error",
        "Payment-page script authorization (CSP/SRI) & tamper detection <= 7d",
        "Inventory and authorize all payment-page scripts via CSP/SRI hashes and monitor HTTP headers/DOM integrity at least every 7 days.",
    ),
    "CSHP005": ComplianceRuleMeta(
        "CSHP005", "PCI-DSS 4.0", "Req 7.2 / 8.3.6 / 8.4.2", "error",
        "Least-privilege RBAC, phishing-resistant MFA for all CDE access & >=12-char passwords",
        "Require FIDO2/WebAuthn or hardware MFA for all CDE access, enforce >=12-char passwords, and cap idle session timeouts at <=15 minutes.",
    ),
    "CSHP006": ComplianceRuleMeta(
        "CSHP006", "PCI-DSS 4.0", "Req 10.2 / 10.4 / 10.5 / 10.6", "error",
        "Immutable audit logging (>=365d total, >=90d hot), NTP sync & daily automated review",
        "Enable WORM/immutable audit log storage for >=365 days (>=90 days immediately available), enforce authenticated NTP sync, and run daily automated anomaly reviews.",
    ),
    "CSHP007": ComplianceRuleMeta(
        "CSHP007", "PCI-DSS 4.0", "Req 11.3 / 11.4", "error",
        "Quarterly passing ASV scans (<=90d), annual pentest (<=365d) & segmentation test (<=180d)",
        "Execute passing quarterly ASV external scans, authenticated internal scans, semi-annual CDE segmentation validation, and annual penetration tests.",
    ),
    "CSHP008": ComplianceRuleMeta(
        "CSHP008", "PCI-DSS 4.0", "Req 12.3 / 12.8 / 12.10", "warning",
        "Targeted Risk Analysis (TRA), TPSP responsibility matrix & annual IR tabletop",
        "Maintain current Targeted Risk Analyses (<=365d), verify TPSP AoCs/responsibility matrices, and execute annual incident response drills.",
    ),
    "CSHP009": ComplianceRuleMeta(
        "CSHP009", "SOC2", "CC6.1 / CC6.2 / CC6.3", "error",
        "Quarterly access reviews (<=90d), SSO enforcement & termination revocation SLA <= 4h",
        "Automate IdP deprovisioning within 4 hours of HR termination and complete signed quarterly access reviews for all production/CDE systems.",
    ),
    "CSHP010": ComplianceRuleMeta(
        "CSHP010", "SOC2", "CC7.2 / CC7.3 / CC7.4", "error",
        "24/7 SIEM correlation, alerting coverage >= 98% & incident MTTA <= 15m",
        "Ensure >=98% production asset telemetry ingestion into SIEM with automated paging and MTTA <= 15 minutes.",
    ),
    "CSHP011": ComplianceRuleMeta(
        "CSHP011", "SOC2", "CC8.1", "error",
        "Change management gates: mandatory peer review, signed commits & zero direct prod pushes",
        "Enforce branch protection with >=1 independent reviewer, signed commits, automated CI checks, and block direct pushes to production branches.",
    ),
    "CSHP012": ComplianceRuleMeta(
        "CSHP012", "SOC2", "A1.2 / A1.3", "error",
        "Multi-AZ encrypted backups, RTO <= 60m, RPO <= 15m & DR restore drill <= 90d",
        "Replicate encrypted backups across zones/regions and validate automated restore drills every <=90 days meeting RTO/RPO targets.",
    ),
    "CSHP013": ComplianceRuleMeta(
        "CSHP013", "HIPAA", "45 CFR §164.308(a)(1)-(8) / §164.308(b)", "error",
        "Annual HIPAA SRA (<=365d), workforce training >= 98% & 100% signed ePHI BAAs",
        "Complete annual Security Risk Analysis, maintain >=98% workforce HIPAA training completion, and verify active signed BAAs for every ePHI vendor.",
    ),
    "CSHP014": ComplianceRuleMeta(
        "CSHP014", "HIPAA", "45 CFR §164.310(a)-(d)", "warning",
        "Physical/workstation safeguards: 100% FDE, 6-year retention (>=2190d) & NIST 800-88 disposal",
        "Enforce 100% MDM full-disk encryption, retain facility/HIPAA policy records for >=6 years (2190 days), and certify media sanitization.",
    ),
    "CSHP015": ComplianceRuleMeta(
        "CSHP015", "HIPAA", "45 CFR §164.312(a)-(e)", "error",
        "ePHI technical safeguards: unique IDs, break-glass auditing, AES-256 at rest & <=15m logoff",
        "Eliminate shared ePHI accounts, enforce AES-256 encryption at rest and TLS 1.2+/1.3 in transit, log break-glass elevation, and auto-logoff <=15m.",
    ),
    "CSHP016": ComplianceRuleMeta(
        "CSHP016", "HIPAA", "45 CFR §164.404 / §164.408", "error",
        "HIPAA breach notification workflow readiness (<=60d SLA) & forensic preservation",
        "Maintain tested breach risk-assessment playbooks capable of notifying affected individuals and HHS within <=60 days with forensic log holds.",
    ),
    "CSHP017": ComplianceRuleMeta(
        "CSHP017", "Evidence-as-Code", "EAC-FRESH-01", "error",
        "Continuous evidence automation ratio >= 85% & evidence freshness age <= 24h",
        "Replace manual spreadsheet screenshots with API-collected evidence (>=85% automated) refreshed within <=24 hours with zero orphaned controls.",
    ),
    "CSHP018": ComplianceRuleMeta(
        "CSHP018", "Evidence-as-Code", "EAC-PROV-02", "error",
        "Cryptographic evidence provenance (SHA-256 + HMAC/signature) & zero raw PII/PAN/secret leaks",
        "Digest every evidence artifact with SHA-256, sign attestations cryptographically, and scrub all raw PAN, SSN, ePHI, and credentials before storage.",
    ),
}


@dataclass(frozen=True)
class ComplianceFinding:
    rule_id: str
    framework: str
    control_ref: str
    severity: str
    message: str
    resource: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "framework": self.framework,
            "control_ref": self.control_ref,
            "severity": self.severity,
            "message": self.message,
            "resource": self.resource,
            "remediation": self.remediation,
        }


def build_hardened_reference_policy() -> Dict[str, Any]:
    """Return a fully compliant 2027 PCI-DSS 4.0 + SOC2 + HIPAA baseline policy document."""
    return {
        "organization": "Laabe Studio FinHealth Cloud",
        "environment": "prod-us-east-1",
        "frameworks_in_scope": ["PCI-DSS-4.0.1", "SOC2-Type-II", "HIPAA-Security-Rule"],
        "pci_dss": {
            "cde_segmentation_verified": True,
            "default_deny_firewall": True,
            "default_credentials_present": False,
            "egress_allowlist_enforced": True,
            "pan_encrypted_or_tokenized": True,
            "sad_cvv_stored_post_auth": False,
            "kms_key_rotation_days": 180,
            "tls_versions_enabled": ["1.2", "1.3"],
            "weak_ciphers_enabled": False,
            "hsts_max_age_seconds": 31536000,
            "payment_page_scripts_authorized": True,
            "csp_sri_enforced": True,
            "tamper_detection_interval_days": 1,
            "anti_malware_active": True,
            "cde_mfa_enforced": True,
            "phishing_resistant_mfa": True,
            "password_min_length": 14,
            "idle_session_timeout_minutes": 15,
            "least_privilege_rbac": True,
            "immutable_audit_logs": True,
            "audit_log_retention_days": 400,
            "audit_log_online_days": 90,
            "ntp_time_sync_authenticated": True,
            "daily_automated_log_review": True,
            "asv_scan_passing": True,
            "asv_scan_days_ago": 42,
            "pentest_days_ago": 180,
            "segmentation_test_days_ago": 90,
            "tra_last_reviewed_days_ago": 120,
            "tpsp_responsibility_matrix_current": True,
            "ir_tabletop_days_ago": 150,
        },
        "soc2": {
            "criteria_mapped": list(REQUIRED_SOC2_CRITERIA),
            "sso_enforced": True,
            "access_review_days_ago": 45,
            "termination_revocation_hours": 1.5,
            "siem_coverage_ratio": 0.995,
            "siem_alerting_24x7": True,
            "incident_mtta_minutes": 8,
            "peer_review_required": True,
            "signed_commits_required": True,
            "ci_security_gates_enforced": True,
            "direct_prod_pushes_blocked": True,
            "multi_az_encrypted_backups": True,
            "rto_minutes": 30,
            "rpo_minutes": 5,
            "dr_restore_drill_days_ago": 40,
        },
        "hipaa": {
            "subparts_covered": list(REQUIRED_HIPAA_SUBPARTS),
            "sra_days_ago": 110,
            "workforce_training_ratio": 0.992,
            "sanction_policy_active": True,
            "unverified_baa_vendors": [],
            "workstation_fde_ratio": 1.0,
            "policy_retention_days": 2555,
            "nist_800_88_disposal_verified": True,
            "unique_user_ids_enforced": True,
            "shared_ephi_accounts": 0,
            "ephi_encrypted_at_rest": True,
            "ephi_encrypted_in_transit": True,
            "break_glass_audited": True,
            "ephi_auto_logoff_minutes": 10,
            "breach_notification_sla_days": 30,
            "forensic_log_hold_enabled": True,
        },
        "evidence_as_code": {
            "automated_collection_ratio": 0.94,
            "max_evidence_age_hours": 6.0,
            "orphaned_controls_count": 0,
            "artifact_sha256": "a" * 64,
            "attestation_signed": True,
            "raw_sensitive_data_detected": False,
        },
    }


def clone_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    return copy.deepcopy(policy)


def _add(findings: List[ComplianceFinding], rule_id: str, message: str, resource: str) -> None:
    meta = RULE_CATALOG[rule_id]
    findings.append(
        ComplianceFinding(
            rule_id=meta.rule_id,
            framework=meta.framework,
            control_ref=meta.control_ref,
            severity=meta.severity,
            message=message,
            resource=resource,
            remediation=meta.remediation,
        )
    )


def audit_compliance_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    """Run all 18 deterministic compliance-as-code checks across PCI-DSS 4.0, SOC2 & HIPAA."""
    findings: List[ComplianceFinding] = []
    pci = policy.get("pci_dss", {})
    soc2 = policy.get("soc2", {})
    hipaa = policy.get("hipaa", {})
    eac = policy.get("evidence_as_code", {})

    # CSHP001: PCI Req 1 & 2
    if (
        not pci.get("cde_segmentation_verified")
        or not pci.get("default_deny_firewall")
        or pci.get("default_credentials_present", True)
        or not pci.get("egress_allowlist_enforced")
    ):
        _add(
            findings, "CSHP001",
            "CDE segmentation, default-deny firewall, egress allowlist, or default-credential elimination failed.",
            "pci_dss.network_segmentation",
        )

    # CSHP002: PCI Req 3
    if (
        not pci.get("pan_encrypted_or_tokenized")
        or pci.get("sad_cvv_stored_post_auth", True)
        or int(pci.get("kms_key_rotation_days", 9999)) > 365
    ):
        _add(
            findings, "CSHP002",
            "Stored PAN protection violated: missing encryption/tokenization, SAD stored post-auth, or KMS key rotation > 365d.",
            "pci_dss.cardholder_data_storage",
        )

    # CSHP003: PCI Req 4
    tls_versions = set(pci.get("tls_versions_enabled", []))
    if (
        not tls_versions
        or not tls_versions.issubset(ALLOWED_TLS_VERSIONS)
        or pci.get("weak_ciphers_enabled", True)
        or int(pci.get("hsts_max_age_seconds", 0)) < 15552000
    ):
        _add(
            findings, "CSHP003",
            "In-transit cryptography failed: deprecated TLS versions, weak ciphers, or HSTS max-age < 180 days.",
            "pci_dss.tls_transport",
        )

    # CSHP004: PCI Req 5, 6.4.3 & 11.6.1
    if (
        not pci.get("payment_page_scripts_authorized")
        or not pci.get("csp_sri_enforced")
        or int(pci.get("tamper_detection_interval_days", 99)) > 7
        or not pci.get("anti_malware_active")
    ):
        _add(
            findings, "CSHP004",
            "Payment-page script integrity (Req 6.4.3/11.6.1) or anti-malware controls failed.",
            "pci_dss.payment_page_integrity",
        )

    # CSHP005: PCI Req 7 & 8
    if (
        not pci.get("cde_mfa_enforced")
        or not pci.get("phishing_resistant_mfa")
        or int(pci.get("password_min_length", 0)) < 12
        or int(pci.get("idle_session_timeout_minutes", 99)) > 15
        or not pci.get("least_privilege_rbac")
    ):
        _add(
            findings, "CSHP005",
            "CDE access control violation: missing phishing-resistant MFA, password < 12 chars, idle timeout > 15m, or missing RBAC.",
            "pci_dss.identity_access",
        )

    # CSHP006: PCI Req 10
    if (
        not pci.get("immutable_audit_logs")
        or int(pci.get("audit_log_retention_days", 0)) < 365
        or int(pci.get("audit_log_online_days", 0)) < 90
        or not pci.get("ntp_time_sync_authenticated")
        or not pci.get("daily_automated_log_review")
    ):
        _add(
            findings, "CSHP006",
            "Audit logging violation: logs not immutable, retention < 365d/90d hot, missing authenticated NTP, or no daily automated review.",
            "pci_dss.audit_logging",
        )

    # CSHP007: PCI Req 11
    if (
        not pci.get("asv_scan_passing")
        or int(pci.get("asv_scan_days_ago", 999)) > 90
        or int(pci.get("pentest_days_ago", 999)) > 365
        or int(pci.get("segmentation_test_days_ago", 999)) > 180
    ):
        _add(
            findings, "CSHP007",
            "Vulnerability management SLA breached: ASV scan > 90d or failing, pentest > 365d, or segmentation test > 180d.",
            "pci_dss.vuln_testing",
        )

    # CSHP008: PCI Req 12
    if (
        int(pci.get("tra_last_reviewed_days_ago", 999)) > 365
        or not pci.get("tpsp_responsibility_matrix_current")
        or int(pci.get("ir_tabletop_days_ago", 999)) > 365
    ):
        _add(
            findings, "CSHP008",
            "Governance gap: Targeted Risk Analysis > 365d, outdated TPSP matrix, or annual IR tabletop overdue.",
            "pci_dss.governance",
        )

    # CSHP009: SOC2 CC6
    if (
        not soc2.get("sso_enforced")
        or int(soc2.get("access_review_days_ago", 999)) > 90
        or float(soc2.get("termination_revocation_hours", 999.0)) > 4.0
    ):
        _add(
            findings, "CSHP009",
            "SOC2 CC6 logical access failed: SSO missing, quarterly access review > 90d, or termination revocation > 4h.",
            "soc2.cc6_access",
        )

    # CSHP010: SOC2 CC7
    if (
        float(soc2.get("siem_coverage_ratio", 0.0)) < 0.98
        or not soc2.get("siem_alerting_24x7")
        or int(soc2.get("incident_mtta_minutes", 999)) > 15
    ):
        _add(
            findings, "CSHP010",
            "SOC2 CC7 monitoring failed: SIEM coverage < 98%, 24/7 alerting disabled, or MTTA > 15 minutes.",
            "soc2.cc7_monitoring",
        )

    # CSHP011: SOC2 CC8
    if (
        not soc2.get("peer_review_required")
        or not soc2.get("signed_commits_required")
        or not soc2.get("ci_security_gates_enforced")
        or not soc2.get("direct_prod_pushes_blocked")
    ):
        _add(
            findings, "CSHP011",
            "SOC2 CC8 change management failed: missing peer review, unsigned commits, bypassed CI gates, or direct prod push allowed.",
            "soc2.cc8_change_mgmt",
        )

    # CSHP012: SOC2 A1
    if (
        not soc2.get("multi_az_encrypted_backups")
        or int(soc2.get("rto_minutes", 999)) > 60
        or int(soc2.get("rpo_minutes", 999)) > 15
        or int(soc2.get("dr_restore_drill_days_ago", 999)) > 90
    ):
        _add(
            findings, "CSHP012",
            "SOC2 A1 availability failed: missing multi-AZ encrypted backups, RTO > 60m, RPO > 15m, or restore drill > 90d.",
            "soc2.a1_availability",
        )

    # CSHP013: HIPAA §164.308
    if (
        int(hipaa.get("sra_days_ago", 999)) > 365
        or float(hipaa.get("workforce_training_ratio", 0.0)) < 0.98
        or not hipaa.get("sanction_policy_active")
        or len(hipaa.get("unverified_baa_vendors", ["unknown"])) > 0
    ):
        _add(
            findings, "CSHP013",
            "HIPAA §164.308 administrative safeguard failed: overdue SRA, training < 98%, missing sanction policy, or unsigned BAAs.",
            "hipaa.admin_safeguards",
        )

    # CSHP014: HIPAA §164.310
    if (
        float(hipaa.get("workstation_fde_ratio", 0.0)) < 1.0
        or int(hipaa.get("policy_retention_days", 0)) < 2190
        or not hipaa.get("nist_800_88_disposal_verified")
    ):
        _add(
            findings, "CSHP014",
            "HIPAA §164.310 physical safeguard gap: FDE < 100%, 6-year (2190d) retention unmet, or media disposal unverified.",
            "hipaa.physical_safeguards",
        )

    # CSHP015: HIPAA §164.312
    if (
        not hipaa.get("unique_user_ids_enforced")
        or int(hipaa.get("shared_ephi_accounts", 1)) > 0
        or not hipaa.get("ephi_encrypted_at_rest")
        or not hipaa.get("ephi_encrypted_in_transit")
        or not hipaa.get("break_glass_audited")
        or int(hipaa.get("ephi_auto_logoff_minutes", 99)) > 15
    ):
        _add(
            findings, "CSHP015",
            "HIPAA §164.312 technical safeguard failed: shared ePHI accounts, unencrypted ePHI, unaudited break-glass, or logoff > 15m.",
            "hipaa.technical_safeguards",
        )

    # CSHP016: HIPAA Breach Notification
    if (
        int(hipaa.get("breach_notification_sla_days", 999)) > 60
        or not hipaa.get("forensic_log_hold_enabled")
    ):
        _add(
            findings, "CSHP016",
            "HIPAA Breach Notification readiness failed: notification SLA > 60 days or forensic log hold disabled.",
            "hipaa.breach_readiness",
        )

    # CSHP017: Evidence-as-Code Freshness
    if (
        float(eac.get("automated_collection_ratio", 0.0)) < 0.85
        or float(eac.get("max_evidence_age_hours", 999.0)) > 24.0
        or int(eac.get("orphaned_controls_count", 1)) > 0
    ):
        _add(
            findings, "CSHP017",
            "Evidence-as-Code freshness failed: automation < 85%, evidence older than 24h, or orphaned controls detected.",
            "evidence_as_code.freshness",
        )

    # CSHP018: Cryptographic Provenance & Zero-Secret Hygiene
    digest = str(eac.get("artifact_sha256", ""))
    if (
        not SHA256_RE.match(digest)
        or not eac.get("attestation_signed")
        or eac.get("raw_sensitive_data_detected", True)
    ):
        _add(
            findings, "CSHP018",
            "Evidence provenance failed: invalid SHA-256 digest, unsigned attestation, or raw PAN/ePHI/secret detected in evidence.",
            "evidence_as_code.provenance",
        )

    error_count = sum(1 for f in findings if f.severity == "error")
    warning_count = sum(1 for f in findings if f.severity == "warning")
    passed = error_count == 0 and warning_count == 0
    score = max(0, 100 - error_count * 7 - warning_count * 4)

    return {
        "organization": policy.get("organization", "unknown"),
        "environment": policy.get("environment", "unknown"),
        "total_rules": len(RULE_CATALOG),
        "finding_count": len(findings),
        "error_count": error_count,
        "warning_count": warning_count,
        "compliance_score": score,
        "passed": passed,
        "findings": [f.to_dict() for f in findings],
        "sarif": to_sarif_210(findings, artifact_uri="policy/compliance_baseline.json"),
    }


def to_sarif_210(
    findings: List[ComplianceFinding],
    artifact_uri: str = "policy/compliance_baseline.json",
) -> Dict[str, Any]:
    """Export findings to strict OASIS SARIF 2.1.0 format for GitHub Code Scanning & CI/CD gates."""
    rules_payload = []
    for meta in RULE_CATALOG.values():
        rules_payload.append(
            {
                "id": meta.rule_id,
                "name": f"{meta.framework.replace(' ', '')}_{meta.rule_id}",
                "shortDescription": {"text": meta.title},
                "help": {"text": meta.remediation},
                "properties": {
                    "framework": meta.framework,
                    "control_ref": meta.control_ref,
                },
            }
        )

    results_payload = []
    for idx, f in enumerate(findings, start=1):
        results_payload.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity,
                "message": {"text": f"[{f.framework} {f.control_ref}] {f.message}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": idx},
                        }
                    }
                ],
                "properties": {
                    "resource": f.resource,
                    "framework": f.framework,
                    "control_ref": f.control_ref,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeStudioContinuousComplianceAuditor",
                        "version": "2.33.0",
                        "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
            }
        ],
    }


if __name__ == "__main__":
    baseline = build_hardened_reference_policy()
    report = audit_compliance_policy(baseline)
    print(json.dumps({k: v for k, v in report.items() if k != "sarif"}, indent=2))
