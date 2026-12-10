#!/usr/bin/env python3
"""Book190 Pillar 3: Zero-Dependency ISO/IEC 27001:2022 Annex A Security & Compliance Auditor (ISO-001..ISO-025).

Aligned with LS-108 (ISO27001:2022 AnnexAGuard Pro) and tool_223.
Pure Python 3.11+ standard library only; zero third-party dependencies.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import date
from typing import Any

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 12,
    "HIGH": 7,
    "MEDIUM": 4,
    "LOW": 2,
}

# ISO/IEC 27001:2022 Annex A total control counts across 4 themes = 93 controls
ANNEX_A_2022_THEME_COUNTS: dict[str, int] = {
    "A.5_Organizational": 37,
    "A.6_People": 8,
    "A.7_Physical": 14,
    "A.8_Technological": 34,
}
ANNEX_A_2022_TOTAL = 93

ISO27001_RULES: dict[str, dict[str, str]] = {
    "ISO-001": {"severity": "CRITICAL", "title": "Incomplete Statement of Applicability (SoA < 93 controls or blank justifications)", "iso": "Clause 6.1.3"},
    "ISO-002": {"severity": "HIGH", "title": "Risk Treatment Plan (RTP) unlinked from SoA control owners", "iso": "Clause 6.1.3"},
    "ISO-003": {"severity": "MEDIUM", "title": "A.5.1 Information Security Policies stale (> 365 days without leadership sign-off)", "iso": "A.5.1"},
    "ISO-004": {"severity": "HIGH", "title": "A.5.7 Threat Intelligence intake feed or triage SLA missing", "iso": "A.5.7"},
    "ISO-005": {"severity": "HIGH", "title": "A.5.15/A.5.18 Quarterly privileged access review overdue (> 90 days)", "iso": "A.5.15/A.5.18"},
    "ISO-006": {"severity": "HIGH", "title": "A.5.23 Cloud services shared-responsibility matrix missing", "iso": "A.5.23"},
    "ISO-007": {"severity": "HIGH", "title": "A.5.24-A.5.26 Incident response tabletop drill overdue (> 180 days)", "iso": "A.5.24"},
    "ISO-008": {"severity": "HIGH", "title": "A.5.30 ICT business continuity backup restore verification missing", "iso": "A.5.30"},
    "ISO-009": {"severity": "MEDIUM", "title": "A.6.1/A.6.3 Security awareness training or background screening < 98%", "iso": "A.6.1/A.6.3"},
    "ISO-010": {"severity": "CRITICAL", "title": "A.6.5 Offboarding access revocation SLA exceeded (> 24 hours)", "iso": "A.6.5"},
    "ISO-011": {"severity": "MEDIUM", "title": "A.7.1/A.7.4 Physical perimeter badge/CCTV audit logs incomplete", "iso": "A.7.1/A.7.4"},
    "ISO-012": {"severity": "HIGH", "title": "A.7.10/A.7.14 Storage media cryptographic erasure certificates missing", "iso": "A.7.10/A.7.14"},
    "ISO-013": {"severity": "CRITICAL", "title": "A.8.2 Standing privileged admin access without JIT elevation", "iso": "A.8.2"},
    "ISO-014": {"severity": "CRITICAL", "title": "A.8.5 Phishing-resistant FIDO2/WebAuthn MFA not enforced", "iso": "A.8.5"},
    "ISO-015": {"severity": "HIGH", "title": "A.8.8 Critical/High technical vulnerability remediation SLA breached", "iso": "A.8.8"},
    "ISO-016": {"severity": "HIGH", "title": "A.8.9 Automated configuration management & IaC drift detection missing", "iso": "A.8.9"},
    "ISO-017": {"severity": "HIGH", "title": "A.8.10/A.8.11 PII information deletion or data masking policy absent", "iso": "A.8.10/A.8.11"},
    "ISO-018": {"severity": "HIGH", "title": "A.8.12 Data Leakage Prevention (DLP) & CI secret-scanning gate disabled", "iso": "A.8.12"},
    "ISO-019": {"severity": "CRITICAL", "title": "A.8.15/A.8.16 Immutable WORM audit logging or SIEM alerting absent", "iso": "A.8.15/A.8.16"},
    "ISO-020": {"severity": "MEDIUM", "title": "A.8.17 NTP/PTP/NTS clock synchronization drift exceeds tolerance", "iso": "A.8.17"},
    "ISO-021": {"severity": "HIGH", "title": "A.8.20/A.8.22 Flat network architecture lacking mTLS segmentation", "iso": "A.8.20/A.8.22"},
    "ISO-022": {"severity": "CRITICAL", "title": "A.8.24 Deprecated cryptography (TLS 1.0/1.1, SHA-1, RSA-1024) active", "iso": "A.8.24"},
    "ISO-023": {"severity": "HIGH", "title": "A.8.25/A.8.28 Secure SDLC SAST/SARIF merge gate disabled", "iso": "A.8.25/A.8.28"},
    "ISO-024": {"severity": "HIGH", "title": "Continuous audit evidence freshness SLA breached (> 30 days stale)", "iso": "Clause 9.1"},
    "ISO-025": {"severity": "CRITICAL", "title": "Expired or unapproved compliance waiver lacking compensating control", "iso": "Clause 10.2"},
}


@dataclass(frozen=True)
class ISOFinding:
    rule_id: str
    severity: str
    title: str
    message: str
    remediation: str
    iso_control: str
    artifact: str = "isms/iso27001_posture.json"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _parse_iso_date(val: Any) -> date | None:
    if not val:
        return None
    try:
        return date.fromisoformat(str(val).strip()[:10])
    except ValueError:
        return None


def _days_since(d_str: Any, ref: date) -> int:
    parsed = _parse_iso_date(d_str)
    if parsed is None:
        return 99999
    return (ref - parsed).days


def audit_iso27001_posture(posture: dict[str, Any], reference_date: str = "2026-12-10") -> dict[str, Any]:
    """Evaluate an ISO/IEC 27001:2022 ISMS & Annex A posture against ISO-001..ISO-025."""
    ref = _parse_iso_date(reference_date) or date(2026, 12, 10)
    findings: list[ISOFinding] = []

    soa = posture.get("soa", {})
    rtp = posture.get("risk_treatment_plan", {})
    org = posture.get("organizational_a5", {})
    ppl = posture.get("people_a6", {})
    phy = posture.get("physical_a7", {})
    tech = posture.get("technological_a8", {})
    ev = posture.get("continuous_evidence", {})
    waivers = posture.get("waivers", [])

    def add(rule_id: str, message: str, remediation: str, artifact: str = "isms/iso27001_posture.json") -> None:
        meta = ISO27001_RULES[rule_id]
        findings.append(
            ISOFinding(
                rule_id=rule_id,
                severity=meta["severity"],
                title=meta["title"],
                message=message,
                remediation=remediation,
                iso_control=meta["iso"],
                artifact=artifact,
            )
        )

    # ISO-001: Complete 93-control SoA with non-empty justifications
    total_controls = int(soa.get("controls_covered", 0))
    missing_just = int(soa.get("missing_justifications", 0))
    theme_counts = soa.get("theme_counts", {})
    themes_ok = all(int(theme_counts.get(k, 0)) == v for k, v in ANNEX_A_2022_THEME_COUNTS.items())
    if total_controls != ANNEX_A_2022_TOTAL or missing_just > 0 or not themes_ok:
        add(
            "ISO-001",
            f"Incomplete 2022 Annex A SoA: covered={total_controls}/93, missing_justifications={missing_just}, themes_ok={themes_ok}.",
            "Account for all 93 ISO/IEC 27001:2022 Annex A controls (37 A.5, 8 A.6, 14 A.7, 34 A.8) with explicit inclusion/exclusion rationales.",
            artifact="isms/soa_2022.json",
        )

    # ISO-002: RTP linked to SoA owners
    if not rtp.get("linked_to_soa", False) or int(rtp.get("unassigned_risks", 1)) > 0:
        add(
            "ISO-002",
            f"Risk Treatment Plan linkage defect: linked={rtp.get('linked_to_soa')}, unassigned_risks={rtp.get('unassigned_risks')}.",
            "Map every identified risk treatment action to named control owners and target completion dates.",
            artifact="isms/rtp.json",
        )

    # ISO-003: A.5.1 Policy annual review
    pol_age = _days_since(org.get("policy_last_approved_date"), ref)
    if pol_age > 365 or not org.get("executive_signed", False):
        add(
            "ISO-003",
            f"Information Security Policy stale ({pol_age} days old) or unsigned by executive management.",
            "Conduct annual management review and cryptographically record CISO/CEO approval.",
        )

    # ISO-004: A.5.7 Threat intelligence
    if not org.get("threat_intel_feed_active", False) or int(org.get("threat_triage_sla_hours", 999)) > 24:
        add(
            "ISO-004",
            f"A.5.7 Threat intelligence defect: feed_active={org.get('threat_intel_feed_active')}, triage_sla_h={org.get('threat_triage_sla_hours')}.",
            "Integrate automated CVE/KEV threat-intel ingestion with <= 24h triage SLA.",
        )

    # ISO-005: A.5.15/A.5.18 Quarterly privileged access review
    rev_age = _days_since(org.get("last_privileged_access_review_date"), ref)
    if rev_age > 90:
        add(
            "ISO-005",
            f"Privileged access review is {rev_age} days old (> 90 day quarterly limit).",
            "Execute quarterly RBAC/ACL entitlement recertification across Kafka, Redis/Valkey, and cloud IAM.",
        )

    # ISO-006: A.5.23 Cloud shared-responsibility matrix
    if not org.get("cloud_shared_responsibility_documented", False) or not org.get("cloud_exit_plan_tested", False):
        add(
            "ISO-006",
            "A.5.23 Cloud shared-responsibility matrix or cloud exit/portability plan missing.",
            "Publish cloud security baseline, shared-responsibility demarcation, and annual exit-plan test.",
        )

    # ISO-007: A.5.24-A.5.26 Incident response tabletop drill
    ir_age = _days_since(org.get("last_ir_tabletop_date"), ref)
    if ir_age > 180 or not org.get("ir_runbook_current", False):
        add(
            "ISO-007",
            f"Incident response tabletop drill is {ir_age} days old (> 180d) or runbook outdated.",
            "Run semi-annual IR simulation covering streaming/cache compromise and archive post-exercise lessons.",
        )

    # ISO-008: A.5.30 ICT business continuity backup restore test
    bc_age = _days_since(org.get("last_backup_restore_test_date"), ref)
    if bc_age > 90 or not org.get("rpo_rto_verified", False):
        add(
            "ISO-008",
            f"Backup restore verification stale ({bc_age}d) or RPO/RTO not validated.",
            "Automate quarterly isolated backup restore drills verifying RPO/RTO metrics.",
        )

    # ISO-009: A.6.1/A.6.3 Training & screening >= 98%
    train_pct = float(ppl.get("security_training_completion_pct", 0.0))
    screen_pct = float(ppl.get("pre_employment_screening_pct", 0.0))
    if train_pct < 98.0 or screen_pct < 98.0:
        add(
            "ISO-009",
            f"People controls below threshold: training={train_pct:.1f}%, screening={screen_pct:.1f}% (< 98%).",
            "Enforce mandatory onboarding screening and annual security training with >= 98% completion.",
        )

    # ISO-010: A.6.5 Offboarding revocation <= 24h
    offboard_h = float(ppl.get("max_offboarding_revocation_hours", 999.0))
    if offboard_h > 24.0 or not ppl.get("scim_auto_deprovision", False):
        add(
            "ISO-010",
            f"Offboarding revocation SLA exceeded: max_hours={offboard_h:.1f} (> 24h), scim_auto={ppl.get('scim_auto_deprovision')}.",
            "Automate HRIS-to-IdP SCIM 2.0 deprovisioning so terminated credentials expire within <= 4 hours (hard cap 24h).",
        )

    # ISO-011: A.7.1/A.7.4 Physical perimeter & CCTV/badge logs
    if not phy.get("badge_access_logged", False) or int(phy.get("cctv_retention_days", 0)) < 90:
        add(
            "ISO-011",
            f"Physical monitoring gap: badge_logged={phy.get('badge_access_logged')}, cctv_days={phy.get('cctv_retention_days')}.",
            "Maintain automated badge-entry logs and >= 90-day tamper-evident CCTV retention for restricted zones.",
        )

    # ISO-012: A.7.10/A.7.14 Cryptographic media erasure
    if not phy.get("nist_800_88_erasure_certs", False):
        add(
            "ISO-012",
            "Missing NIST SP 800-88 cryptographic erasure/destruction certificates for decommissioned media.",
            "Require signed sanitization certificates for every retired disk, HSM module, or backup tape.",
        )

    # ISO-013: A.8.2 Standing admin without JIT
    if not tech.get("jit_privileged_access", False) or int(tech.get("standing_admin_accounts", 1)) > 0:
        add(
            "ISO-013",
            f"Standing privileged accounts detected ({tech.get('standing_admin_accounts')}) or JIT elevation disabled.",
            "Eliminate standing admin credentials and enforce time-bounded JIT approval workflows.",
        )

    # ISO-014: A.8.5 Phishing-resistant FIDO2/WebAuthn MFA
    if not tech.get("fido2_mfa_enforced", False):
        add(
            "ISO-014",
            "Phishing-resistant FIDO2/WebAuthn hardware MFA is not enforced for workforce and admin access.",
            "Mandate FIDO2/WebAuthn passkeys or hardware security keys across SSO, Git, Kafka, and cloud consoles.",
        )

    # ISO-015: A.8.8 Vulnerability remediation SLA
    crit_open = int(tech.get("overdue_critical_cves", 1))
    high_open = int(tech.get("overdue_high_cves", 1))
    if crit_open > 0 or high_open > 0:
        add(
            "ISO-015",
            f"Technical vulnerability SLA breached: overdue_critical={crit_open}, overdue_high={high_open}.",
            "Remediate Critical CVEs within 7 days and High CVEs within 30 days via automated patch pipelines.",
        )

    # ISO-016: A.8.9 Configuration management & drift detection
    if not tech.get("iac_drift_detection_enabled", False) or not tech.get("hardened_baseline_enforced", False):
        add(
            "ISO-016",
            "Automated configuration drift detection or hardened CIS/NIST baseline enforcement missing.",
            "Enable continuous IaC drift scanning and immutable configuration baselines.",
        )

    # ISO-017: A.8.10/A.8.11 Information deletion & data masking
    if not tech.get("pii_deletion_automated", False) or not tech.get("nonprod_data_masking_enforced", False):
        add(
            "ISO-017",
            f"PII governance gap: deletion_auto={tech.get('pii_deletion_automated')}, nonprod_masking={tech.get('nonprod_data_masking_enforced')}.",
            "Automate retention-bound PII deletion (A.8.10) and cryptographic tokenization/masking in non-prod (A.8.11).",
        )

    # ISO-018: A.8.12 Data Leakage Prevention (DLP)
    if not tech.get("dlp_egress_enabled", False) or not tech.get("ci_secret_scanning_enabled", False):
        add(
            "ISO-018",
            "A.8.12 DLP egress scanning or pre-commit/CI secret scanning is disabled.",
            "Enforce automated secret scanning on every pull request and egress DLP inspection.",
        )

    # ISO-019: A.8.15/A.8.16 Immutable WORM logging & SIEM
    if not tech.get("worm_audit_log_sink", False) or not tech.get("siem_realtime_alerting", False):
        add(
            "ISO-019",
            f"Audit telemetry gap: worm_sink={tech.get('worm_audit_log_sink')}, siem_alerting={tech.get('siem_realtime_alerting')}.",
            "Forward all security logs to S3 Object Lock / WORM storage with real-time SIEM correlation.",
        )

    # ISO-020: A.8.17 Clock synchronization
    drift_ms = float(tech.get("max_clock_drift_ms", 9999.0))
    if not tech.get("nts_or_ptp_enabled", False) or drift_ms > 50.0:
        add(
            "ISO-020",
            f"Clock synchronization out of tolerance: nts_or_ptp={tech.get('nts_or_ptp_enabled')}, max_drift_ms={drift_ms:.1f}.",
            "Enforce authenticated NTS/PTP time synchronization holding cluster drift <= 50 ms.",
        )

    # ISO-021: A.8.20/A.8.22 Network segmentation & mTLS
    if not tech.get("zero_trust_segmentation", False) or not tech.get("east_west_mtls", False):
        add(
            "ISO-021",
            "Network lacks zero-trust micro-segmentation or east-west mTLS.",
            "Isolate Kafka, Redis/Valkey, and application tiers using default-deny NetworkPolicies and mTLS.",
        )

    # ISO-022: A.8.24 Deprecated cryptography
    deprecated_algos = [a for a in tech.get("active_crypto_algorithms", []) if str(a).upper() in ("TLS1.0", "TLS1.1", "SHA-1", "MD5", "RSA-1024", "3DES", "RC4")]
    if deprecated_algos or not tech.get("kms_key_rotation_enabled", False):
        add(
            "ISO-022",
            f"Weak cryptography in active inventory: deprecated={deprecated_algos}, kms_rotation={tech.get('kms_key_rotation_enabled')}.",
            "Eradicate legacy TLS/SHA-1/RSA-1024 algorithms and enforce annual KMS key rotation.",
        )

    # ISO-023: A.8.25/A.8.28 Secure SDLC & SAST/SARIF CI gate
    if not tech.get("sast_sarif_gate_enforced", False) or not tech.get("peer_review_required", False):
        add(
            "ISO-023",
            "Secure coding gate defect: SAST/SARIF merge gating or mandatory peer review disabled.",
            "Require passing SARIF 2.1.0 security scans and two-person review before merging to main.",
        )

    # ISO-024: Continuous evidence freshness <= 30 days
    ev_age = _days_since(ev.get("last_automated_collection_date"), ref)
    if ev_age > 30 or not ev.get("sha256_manifest_verified", False):
        add(
            "ISO-024",
            f"Continuous compliance evidence stale ({ev_age} days > 30d) or SHA-256 manifest unverified.",
            "Schedule daily/weekly automated evidence capture with SHA-256 integrity attestations.",
            artifact="isms/evidence_manifest.json",
        )

    # ISO-025: Time-bounded waivers with CISO approval & compensating control
    bad_waivers = []
    for w in waivers:
        exp = _parse_iso_date(w.get("expires_on"))
        if exp is None or exp < ref or not w.get("ciso_approved", False) or not str(w.get("compensating_control", "")).strip():
            bad_waivers.append(str(w.get("id", "unknown")))
    if bad_waivers:
        add(
            "ISO-025",
            f"Invalid or expired compliance waiver(s): {', '.join(bad_waivers)}.",
            "Revoke expired waivers immediately; require <= 90-day expiry, compensating controls, and CISO sign-off.",
            artifact="isms/waivers.json",
        )

    deduction = sum(SEVERITY_WEIGHTS[f.severity] for f in findings)
    score = max(0, 100 - deduction)
    return {
        "pillar": "iso27001_2022_annex_a",
        "sku_alignment": "LS-108 ISO27001:2022 AnnexAGuard Pro / tool_223",
        "reference_date": ref.isoformat(),
        "rules_evaluated": len(ISO27001_RULES),
        "finding_count": len(findings),
        "score": score,
        "findings": [f.to_dict() for f in findings],
    }


def build_hardened_iso27001_baseline(reference_date: str = "2026-12-10") -> dict[str, Any]:
    """Return a 100/100 hardened ISO/IEC 27001:2022 ISMS posture."""
    return {
        "soa": {
            "controls_covered": 93,
            "missing_justifications": 0,
            "theme_counts": dict(ANNEX_A_2022_THEME_COUNTS),
        },
        "risk_treatment_plan": {
            "linked_to_soa": True,
            "unassigned_risks": 0,
        },
        "organizational_a5": {
            "policy_last_approved_date": "2026-09-15",
            "executive_signed": True,
            "threat_intel_feed_active": True,
            "threat_triage_sla_hours": 12,
            "last_privileged_access_review_date": "2026-11-10",
            "cloud_shared_responsibility_documented": True,
            "cloud_exit_plan_tested": True,
            "last_ir_tabletop_date": "2026-10-01",
            "ir_runbook_current": True,
            "last_backup_restore_test_date": "2026-11-20",
            "rpo_rto_verified": True,
        },
        "people_a6": {
            "security_training_completion_pct": 99.5,
            "pre_employment_screening_pct": 100.0,
            "max_offboarding_revocation_hours": 2.0,
            "scim_auto_deprovision": True,
        },
        "physical_a7": {
            "badge_access_logged": True,
            "cctv_retention_days": 180,
            "nist_800_88_erasure_certs": True,
        },
        "technological_a8": {
            "jit_privileged_access": True,
            "standing_admin_accounts": 0,
            "fido2_mfa_enforced": True,
            "overdue_critical_cves": 0,
            "overdue_high_cves": 0,
            "iac_drift_detection_enabled": True,
            "hardened_baseline_enforced": True,
            "pii_deletion_automated": True,
            "nonprod_data_masking_enforced": True,
            "dlp_egress_enabled": True,
            "ci_secret_scanning_enabled": True,
            "worm_audit_log_sink": True,
            "siem_realtime_alerting": True,
            "nts_or_ptp_enabled": True,
            "max_clock_drift_ms": 4.2,
            "zero_trust_segmentation": True,
            "east_west_mtls": True,
            "active_crypto_algorithms": ["TLS1.3", "AES-256-GCM", "SHA-384", "ED25519", "ML-KEM-1024"],
            "kms_key_rotation_enabled": True,
            "sast_sarif_gate_enforced": True,
            "peer_review_required": True,
        },
        "continuous_evidence": {
            "last_automated_collection_date": reference_date,
            "sha256_manifest_verified": True,
        },
        "waivers": [
            {
                "id": "WVR-2026-019",
                "expires_on": "2027-02-01",
                "ciso_approved": True,
                "compensating_control": "Isolated VLAN + hardware firewall strict allowlist",
            }
        ],
    }


def build_vulnerable_iso27001_sample() -> dict[str, Any]:
    """Return a vulnerable ISO/IEC 27001:2022 posture triggering all 25 ISO rules."""
    return {
        "soa": {
            "controls_covered": 71,
            "missing_justifications": 14,
            "theme_counts": {"A.5_Organizational": 30, "A.6_People": 6, "A.7_Physical": 10, "A.8_Technological": 25},
        },
        "risk_treatment_plan": {
            "linked_to_soa": False,
            "unassigned_risks": 9,
        },
        "organizational_a5": {
            "policy_last_approved_date": "2024-01-10",
            "executive_signed": False,
            "threat_intel_feed_active": False,
            "threat_triage_sla_hours": 168,
            "last_privileged_access_review_date": "2025-06-01",
            "cloud_shared_responsibility_documented": False,
            "cloud_exit_plan_tested": False,
            "last_ir_tabletop_date": "2024-11-15",
            "ir_runbook_current": False,
            "last_backup_restore_test_date": "2025-01-20",
            "rpo_rto_verified": False,
        },
        "people_a6": {
            "security_training_completion_pct": 81.2,
            "pre_employment_screening_pct": 90.0,
            "max_offboarding_revocation_hours": 72.0,
            "scim_auto_deprovision": False,
        },
        "physical_a7": {
            "badge_access_logged": False,
            "cctv_retention_days": 30,
            "nist_800_88_erasure_certs": False,
        },
        "technological_a8": {
            "jit_privileged_access": False,
            "standing_admin_accounts": 7,
            "fido2_mfa_enforced": False,
            "overdue_critical_cves": 3,
            "overdue_high_cves": 11,
            "iac_drift_detection_enabled": False,
            "hardened_baseline_enforced": False,
            "pii_deletion_automated": False,
            "nonprod_data_masking_enforced": False,
            "dlp_egress_enabled": False,
            "ci_secret_scanning_enabled": False,
            "worm_audit_log_sink": False,
            "siem_realtime_alerting": False,
            "nts_or_ptp_enabled": False,
            "max_clock_drift_ms": 620.0,
            "zero_trust_segmentation": False,
            "east_west_mtls": False,
            "active_crypto_algorithms": ["TLS1.0", "SHA-1", "RSA-1024"],
            "kms_key_rotation_enabled": False,
            "sast_sarif_gate_enforced": False,
            "peer_review_required": False,
        },
        "continuous_evidence": {
            "last_automated_collection_date": "2026-08-01",
            "sha256_manifest_verified": False,
        },
        "waivers": [
            {
                "id": "WVR-2025-EXPIRED",
                "expires_on": "2026-01-01",
                "ciso_approved": False,
                "compensating_control": "",
            }
        ],
    }
