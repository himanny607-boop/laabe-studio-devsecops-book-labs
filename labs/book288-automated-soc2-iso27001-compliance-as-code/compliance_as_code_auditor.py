#!/usr/bin/env python3
"""
Book288 Companion Lab -- Module 1: Automated SOC 2 & ISO/IEC 27001:2022 Compliance-as-Code Auditor.
18 deterministic audit rules (SOC001-SOC018) mapped to AICPA SOC 2 Trust Services Criteria and
ISO/IEC 27001:2022 Annex A, JSON readiness scorecards, and OASIS SARIF 2.1.0 export.

EDUCATIONAL & NON-ATTESTATION DISCLAIMER:
Provided strictly for engineering compliance automation, control testing, and audit-readiness education.
This software does NOT constitute a formal AICPA SOC 2 Type I/II CPA attestation report, an accredited
ISO/IEC 27001:2022 certification audit, or legal/regulatory counsel. Formal SOC 2 examinations must be
performed by an independent licensed CPA firm, and ISO 27001 certifications by an accredited registrar.

Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from typing import Any

TOOL_NAME = "laabe-soc2-iso27001-compliance-auditor"
TOOL_VERSION = "2.17.0"
DISCLAIMER = (
    "Educational compliance-as-code readiness output only; not a formal AICPA SOC 2 CPA attestation "
    "or accredited ISO/IEC 27001:2022 certification."
)

RULE_CATALOG: dict[str, dict[str, str]] = {
    "SOC001": {
        "title": "Missing Mandatory SSO / Phishing-Resistant MFA on Production Identity Provider",
        "severity": "CRITICAL",
        "soc2": "CC6.1",
        "iso27001": "A.8.5",
        "cwe": "CWE-308",
        "remediation": "Enforce SSO + FIDO2/WebAuthn MFA for 100% of production IdP, cloud console, and repository users.",
    },
    "SOC002": {
        "title": "Terminated User Deprovisioning SLA Exceeded (> 24h) or Stale Accounts (> 90d)",
        "severity": "CRITICAL",
        "soc2": "CC6.2",
        "iso27001": "A.5.18",
        "cwe": "CWE-287",
        "remediation": "Automate HRIS-to-IdP SCIM offboarding within <= 24 hours and revoke accounts inactive > 90 days.",
    },
    "SOC003": {
        "title": "Standing Wildcard Production Admin Privileges Without Least-Privilege Scoping",
        "severity": "CRITICAL",
        "soc2": "CC6.3",
        "iso27001": "A.8.2",
        "cwe": "CWE-269",
        "remediation": "Eliminate standing wildcard admin roles (`*:*` / `roles/owner`) and enforce quarterly RBAC recertification with JIT elevation.",
    },
    "SOC004": {
        "title": "Unprotected Production Branch Allowing Direct Push or Self-Approved PR Merge",
        "severity": "HIGH",
        "soc2": "CC8.1",
        "iso27001": "A.8.32",
        "cwe": "CWE-693",
        "remediation": "Enable branch protection requiring linked change tickets, >= 1 independent peer review (SoD), and passing CI checks.",
    },
    "SOC005": {
        "title": "Unencrypted Data in Transit (TLS < 1.2 or Plaintext HTTP Endpoint)",
        "severity": "CRITICAL",
        "soc2": "CC6.7",
        "iso27001": "A.8.24",
        "cwe": "CWE-319",
        "remediation": "Enforce TLS 1.2/1.3 with modern AEAD ciphers across all external and internal service-to-service endpoints.",
    },
    "SOC006": {
        "title": "Unencrypted Data at Rest (Missing AES-256 / KMS Encryption on Storage or Backups)",
        "severity": "CRITICAL",
        "soc2": "CC6.1",
        "iso27001": "A.8.24",
        "cwe": "CWE-311",
        "remediation": "Enable AES-256 / KMS customer-managed encryption at rest across all databases, object buckets, volumes, and snapshots.",
    },
    "SOC007": {
        "title": "Missing Immutable Centralized Audit Logging or Retention Under 365 Days",
        "severity": "HIGH",
        "soc2": "CC7.2",
        "iso27001": "A.8.15",
        "cwe": "CWE-778",
        "remediation": "Stream tamper-resistant audit logs to an append-only WORM archive retained for >= 365 days.",
    },
    "SOC008": {
        "title": "Critical or High Vulnerability Remediation SLA Breached (> 7d Crit / > 30d High)",
        "severity": "HIGH",
        "soc2": "CC7.1",
        "iso27001": "A.8.8",
        "cwe": "CWE-1104",
        "remediation": "Enforce automated SCA/container scanning with hard SLAs: patch Critical CVEs <= 7 days and High CVEs <= 30 days.",
    },
    "SOC009": {
        "title": "Untested Backup Restoration or Overdue DR / RPO / RTO Exercise (> 90 Days)",
        "severity": "HIGH",
        "soc2": "A1.2",
        "iso27001": "A.8.13",
        "cwe": "CWE-755",
        "remediation": "Execute and record cryptographic evidence of automated backup restore drills at least every 90 days.",
    },
    "SOC010": {
        "title": "Hardcoded Credentials or KMS / API Key Rotation Cadence Exceeding 90 Days",
        "severity": "HIGH",
        "soc2": "CC6.1",
        "iso27001": "A.8.24",
        "cwe": "CWE-798",
        "remediation": "Remove static credentials from code/configs and enforce automated <= 90-day key rotation or short-lived OIDC tokens.",
    },
    "SOC011": {
        "title": "Critical Subprocessor / Vendor Missing Annual SOC 2 Report & DPA Review",
        "severity": "MEDIUM",
        "soc2": "CC9.2",
        "iso27001": "A.5.19",
        "cwe": "CWE-829",
        "remediation": "Maintain a subprocessor inventory verifying current SOC 2 Type II / ISO 27001 certificates and signed DPAs annually.",
    },
    "SOC012": {
        "title": "Publicly Exposed Database or Admin Management Port (0.0.0.0/0)",
        "severity": "HIGH",
        "soc2": "CC6.6",
        "iso27001": "A.8.20",
        "cwe": "CWE-284",
        "remediation": "Restrict SSH (22), RDP (3389), PostgreSQL (5432), and MySQL (3306) strictly to private VPC subnets or Zero-Trust tunnels.",
    },
    "SOC013": {
        "title": "Incomplete Security Awareness Training or Unsigned Acceptable-Use Policy (< 100%)",
        "severity": "MEDIUM",
        "soc2": "CC1.4",
        "iso27001": "A.6.3",
        "cwe": "CWE-1059",
        "remediation": "Require 100% annual security awareness training completion and signed policy acknowledgment for all personnel.",
    },
    "SOC014": {
        "title": "Missing Incident Response Playbook, Alert Routing, or Annual Tabletop Drill",
        "severity": "HIGH",
        "soc2": "CC7.3",
        "iso27001": "A.5.24",
        "cwe": "CWE-755",
        "remediation": "Maintain a versioned IR playbook with SIEM/on-call escalation and document annual incident tabletop exercises.",
    },
    "SOC015": {
        "title": "Workstations Missing Full-Disk Encryption (FDE) or Active EDR Agent Check-In",
        "severity": "MEDIUM",
        "soc2": "CC6.8",
        "iso27001": "A.8.7",
        "cwe": "CWE-311",
        "remediation": "Enforce MDM-verified FileVault/BitLocker full-disk encryption, auto screen-lock, and EDR telemetry on 100% of endpoints.",
    },
    "SOC016": {
        "title": "Overdue Annual Risk Register Review or Unapproved High Residual Risk",
        "severity": "HIGH",
        "soc2": "CC3.2",
        "iso27001": "A.5.7",
        "cwe": "CWE-1059",
        "remediation": "Conduct formal annual risk assessments under ISO 27001 Clause 6.1.2 / SOC 2 CC3.2 with executive sign-off on treatments.",
    },
    "SOC017": {
        "title": "Missing Customer Data Retention & Cryptographic Disposal Schedule",
        "severity": "MEDIUM",
        "soc2": "C1.2",
        "iso27001": "A.8.10",
        "cwe": "CWE-459",
        "remediation": "Automate customer PII retention expiry and cryptographic erasure jobs with verifiable deletion receipts.",
    },
    "SOC018": {
        "title": "Missing Cryptographic Hash-Chaining for Continuous Compliance Evidence Integrity",
        "severity": "HIGH",
        "soc2": "CC4.1",
        "iso27001": "A.5.36",
        "cwe": "CWE-354",
        "remediation": "Sign every automated compliance evidence snapshot into an HMAC-SHA256 hash-chained ledger to prove Type II non-tampering.",
    },
}

SEVERITY_PENALTY = {"CRITICAL": 18, "HIGH": 10, "MEDIUM": 5, "LOW": 2}
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


@dataclass(frozen=True)
class ComplianceFinding:
    rule_id: str
    severity: str
    soc2_criteria: str
    iso27001_annex: str
    title: str
    cwe: str
    source: str
    line: int
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _find_line(text: str, pattern: str) -> int:
    for idx, ln in enumerate(text.splitlines(), 1):
        if re.search(pattern, ln, re.I):
            return idx
    return 1


def _add(findings: list[ComplianceFinding], rule_id: str, source: str, line: int, evidence: str) -> None:
    meta = RULE_CATALOG[rule_id]
    findings.append(
        ComplianceFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            soc2_criteria=meta["soc2"],
            iso27001_annex=meta["iso27001"],
            title=meta["title"],
            cwe=meta["cwe"],
            source=source,
            line=max(1, line),
            evidence=evidence.strip()[:220],
            remediation=meta["remediation"],
        )
    )


def audit_compliance_manifest(manifest_text: str, source_name: str = "compliance_controls.yaml") -> list[ComplianceFinding]:
    """Deterministically evaluate a Compliance-as-Code control manifest across SOC001-SOC018."""
    findings: list[ComplianceFinding] = []
    text = manifest_text or ""
    low = text.lower()

    # SOC001: SSO & MFA enforcement
    if not (re.search(r"sso_enforced\s*[:=]\s*true", low) and re.search(r"mfa_enforced\s*[:=]\s*true", low)):
        _add(findings, "SOC001", source_name, _find_line(text, r"sso_enforced|mfa_enforced"), "sso_enforced=true and mfa_enforced=true are both required")

    # SOC002: Offboarding SLA <= 24h & stale account check <= 90d
    m_off = re.search(r"offboarding_sla_hours\s*[:=]\s*(\d+)", low)
    m_stale = re.search(r"max_inactive_account_days\s*[:=]\s*(\d+)", low)
    if not m_off or int(m_off.group(1)) > 24 or int(m_off.group(1)) <= 0 or not m_stale or int(m_stale.group(1)) > 90:
        _add(findings, "SOC002", source_name, _find_line(text, r"offboarding_sla|inactive_account"), "offboarding_sla_hours must be 1..24 and max_inactive_account_days <= 90")

    # SOC003: Standing wildcard admin prohibited + quarterly RBAC review
    if re.search(r"standing_wildcard_admin\s*[:=]\s*true", low) or not re.search(r"standing_wildcard_admin\s*[:=]\s*false", low) or not re.search(r"quarterly_access_review\s*[:=]\s*true", low):
        _add(findings, "SOC003", source_name, _find_line(text, r"wildcard_admin|access_review"), "standing_wildcard_admin=false and quarterly_access_review=true required")

    # SOC004: Branch protection, peer review SoD, CI pass
    if not (
        re.search(r"branch_protection_enabled\s*[:=]\s*true", low)
        and re.search(r"require_independent_pr_approval\s*[:=]\s*true", low)
        and re.search(r"allow_direct_push_main\s*[:=]\s*false", low)
    ):
        _add(findings, "SOC004", source_name, _find_line(text, r"branch_protection|direct_push"), "Branch protection, independent PR approval, and allow_direct_push_main=false required")

    # SOC005: TLS >= 1.2 in transit & no plaintext http://
    m_tls = re.search(r"""min_tls_version\s*[:=]\s*["']?([0-9.]+)["']?""", low)
    if re.search(r"http://(?!localhost|127\.0\.0\.1)", low) or not m_tls or float(m_tls.group(1)) < 1.2:
        _add(findings, "SOC005", source_name, _find_line(text, r"min_tls_version|http://"), "min_tls_version must be >= 1.2 with zero plaintext http:// endpoints")

    # SOC006: AES-256 / KMS encryption at rest
    if not (re.search(r"encryption_at_rest_kms\s*[:=]\s*true", low) and re.search(r"backup_encryption_enabled\s*[:=]\s*true", low)):
        _add(findings, "SOC006", source_name, _find_line(text, r"encryption_at_rest|backup_encryption"), "encryption_at_rest_kms=true and backup_encryption_enabled=true required")

    # SOC007: Immutable audit logs >= 365 days
    m_ret = re.search(r"audit_log_retention_days\s*[:=]\s*(\d+)", low)
    if not re.search(r"immutable_worm_audit_logs\s*[:=]\s*true", low) or not m_ret or int(m_ret.group(1)) < 365:
        _add(findings, "SOC007", source_name, _find_line(text, r"audit_log_retention|worm_audit"), "immutable_worm_audit_logs=true and audit_log_retention_days >= 365 required")

    # SOC008: Critical <= 7d & High <= 30d CVE SLA
    m_crit = re.search(r"cve_critical_sla_days\s*[:=]\s*(\d+)", low)
    m_high = re.search(r"cve_high_sla_days\s*[:=]\s*(\d+)", low)
    if not m_crit or int(m_crit.group(1)) > 7 or int(m_crit.group(1)) <= 0 or not m_high or int(m_high.group(1)) > 30:
        _add(findings, "SOC008", source_name, _find_line(text, r"cve_critical|cve_high"), "cve_critical_sla_days <= 7 and cve_high_sla_days <= 30 required")

    # SOC009: Backup restore drill <= 90 days
    m_dr = re.search(r"days_since_last_restore_drill\s*[:=]\s*(\d+)", low)
    if not m_dr or int(m_dr.group(1)) > 90:
        _add(findings, "SOC009", source_name, _find_line(text, r"restore_drill"), "Backup restore drill must be verified within <= 90 days")

    # SOC010: Hardcoded secrets or key rotation > 90 days
    m_rot = re.search(r"key_rotation_max_days\s*[:=]\s*(\d+)", low)
    has_secret = bool(re.search(r"""(?:akia[0-9a-z]{16}|sk_live_[0-9a-z]{12,}|password\s*[:=]\s*["'](?![\s$<{])[^"']{6,}["'])""", text, re.I))
    if has_secret or not m_rot or int(m_rot.group(1)) > 90 or int(m_rot.group(1)) <= 0:
        _add(findings, "SOC010", source_name, _find_line(text, r"key_rotation|akia|sk_live_|password"), "Hardcoded credential detected or key_rotation_max_days > 90")

    # SOC011: Critical vendor annual SOC 2 / DPA review
    if not (re.search(r"vendor_annual_soc2_review\s*[:=]\s*true", low) and re.search(r"vendor_dpa_signed\s*[:=]\s*true", low)):
        _add(findings, "SOC011", source_name, _find_line(text, r"vendor_"), "vendor_annual_soc2_review=true and vendor_dpa_signed=true required")

    # SOC012: Public DB / admin port exposure
    if re.search(r"public_db_or_ssh_cidr\s*[:=]\s*[\"']?0\.0\.0\.0/0", low) or not re.search(r"private_vpc_db_isolation\s*[:=]\s*true", low):
        _add(findings, "SOC012", source_name, _find_line(text, r"public_db|private_vpc"), "Public 0.0.0.0/0 DB/SSH exposure or private_vpc_db_isolation != true")

    # SOC013: 100% security training & policy ack
    m_trn = re.search(r"security_training_completion_pct\s*[:=]\s*(\d+)", low)
    if not m_trn or int(m_trn.group(1)) < 100 or not re.search(r"policy_acknowledgment_complete\s*[:=]\s*true", low):
        _add(findings, "SOC013", source_name, _find_line(text, r"security_training|policy_ack"), "security_training_completion_pct == 100 and policy_acknowledgment_complete=true required")

    # SOC014: IR playbook & tabletop drill
    if not (re.search(r"ir_playbook_tested_annually\s*[:=]\s*true", low) and re.search(r"siem_alert_routing_active\s*[:=]\s*true", low)):
        _add(findings, "SOC014", source_name, _find_line(text, r"ir_playbook|siem_alert"), "ir_playbook_tested_annually=true and siem_alert_routing_active=true required")

    # SOC015: Endpoint FDE & EDR
    if not (re.search(r"endpoint_full_disk_encryption\s*[:=]\s*true", low) and re.search(r"endpoint_edr_enrolled\s*[:=]\s*true", low)):
        _add(findings, "SOC015", source_name, _find_line(text, r"endpoint_"), "endpoint_full_disk_encryption=true and endpoint_edr_enrolled=true required")

    # SOC016: Annual risk register & executive sign-off
    if not (re.search(r"annual_risk_register_reviewed\s*[:=]\s*true", low) and re.search(r"high_risk_exec_signoff\s*[:=]\s*true", low)):
        _add(findings, "SOC016", source_name, _find_line(text, r"risk_register|exec_signoff"), "annual_risk_register_reviewed=true and high_risk_exec_signoff=true required")

    # SOC017: PII retention & cryptographic disposal
    if not re.search(r"pii_crypto_disposal_schedule\s*[:=]\s*true", low):
        _add(findings, "SOC017", source_name, _find_line(text, r"pii_crypto_disposal"), "pii_crypto_disposal_schedule=true is required")

    # SOC018: Evidence cryptographic hash-chaining
    if not re.search(r"evidence_hmac_hash_chain\s*[:=]\s*true", low):
        _add(findings, "SOC018", source_name, _find_line(text, r"evidence_hmac"), "evidence_hmac_hash_chain=true is required for continuous Type II integrity")

    return findings


def compute_compliance_readiness(findings: list[ComplianceFinding]) -> dict[str, Any]:
    by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    soc2_gaps: set[str] = set()
    iso_gaps: set[str] = set()
    penalty = 0
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        soc2_gaps.add(f.soc2_criteria)
        iso_gaps.add(f.iso27001_annex)
        penalty += SEVERITY_PENALTY.get(f.severity, 5)
    score = max(0, 100 - penalty)
    if score >= 95 and by_sev["CRITICAL"] == 0 and by_sev["HIGH"] == 0:
        grade = "A"
    elif score >= 85 and by_sev["CRITICAL"] == 0:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "disclaimer": DISCLAIMER,
        "score": score,
        "grade": grade,
        "total_findings": len(findings),
        "by_severity": by_sev,
        "soc2_criteria_gaps": sorted(soc2_gaps),
        "iso27001_annex_gaps": sorted(iso_gaps),
        "audit_gate_blocked": by_sev["CRITICAL"] > 0 or by_sev["HIGH"] > 0,
    }


def export_sarif_210(findings: list[ComplianceFinding], source_name: str = "compliance_controls.yaml") -> dict[str, Any]:
    rules_sarif = []
    for rid in sorted(RULE_CATALOG.keys()):
        m = RULE_CATALOG[rid]
        rules_sarif.append(
            {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": m["title"]},
                "fullDescription": {"text": m["remediation"]},
                "properties": {
                    "soc2": m["soc2"],
                    "iso27001": m["iso27001"],
                    "tags": ["compliance-as-code", "soc2", "iso27001-2022", m["soc2"], m["iso27001"], m["cwe"]],
                },
            }
        )
    results = [
        {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f"[{f.soc2_criteria} | ISO {f.iso27001_annex}] {f.title} -- {f.evidence}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.source or source_name},
                        "region": {"startLine": f.line},
                    }
                }
            ],
            "properties": {
                "severity": f.severity,
                "soc2": f.soc2_criteria,
                "iso27001": f.iso27001_annex,
                "cwe": f.cwe,
            },
        }
        for f in findings
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        "rules": rules_sarif,
                    }
                },
                "results": results,
                "properties": {"disclaimer": DISCLAIMER},
            }
        ],
    }


def hardened_reference_manifest() -> str:
    return "\n".join(
        [
            "sso_enforced: true",
            "mfa_enforced: true",
            "offboarding_sla_hours: 4",
            "max_inactive_account_days: 60",
            "standing_wildcard_admin: false",
            "quarterly_access_review: true",
            "branch_protection_enabled: true",
            "require_independent_pr_approval: true",
            "allow_direct_push_main: false",
            'min_tls_version: "1.3"',
            'api_endpoint: "https://api.example.com/v1"',
            "encryption_at_rest_kms: true",
            "backup_encryption_enabled: true",
            "immutable_worm_audit_logs: true",
            "audit_log_retention_days: 400",
            "cve_critical_sla_days: 5",
            "cve_high_sla_days: 21",
            "days_since_last_restore_drill: 45",
            "key_rotation_max_days: 60",
            "vendor_annual_soc2_review: true",
            "vendor_dpa_signed: true",
            "private_vpc_db_isolation: true",
            "security_training_completion_pct: 100",
            "policy_acknowledgment_complete: true",
            "ir_playbook_tested_annually: true",
            "siem_alert_routing_active: true",
            "endpoint_full_disk_encryption: true",
            "endpoint_edr_enrolled: true",
            "annual_risk_register_reviewed: true",
            "high_risk_exec_signoff: true",
            "pii_crypto_disposal_schedule: true",
            "evidence_hmac_hash_chain: true",
        ]
    )


if __name__ == "__main__":
    fnd = audit_compliance_manifest(hardened_reference_manifest())
    print(json.dumps(compute_compliance_readiness(fnd), indent=2))
