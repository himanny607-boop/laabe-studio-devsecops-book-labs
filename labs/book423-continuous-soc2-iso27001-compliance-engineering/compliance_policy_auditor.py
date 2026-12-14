#!/usr/bin/env python3
"""Continuous SOC2 Type II & ISO/IEC 27001:2022 18-rule static auditor + SARIF 2.1.0 exporter."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("COMP001", "error", "SsoPhishingResistantMfaEnforced", "All production IAM, cloud consoles, and IdPs must enforce SSO + FIDO2/WebAuthn MFA."),
    ("COMP002", "error", "AutomatedOffboardingWithin4Hours", "Terminated employee and contractor tokens/sessions must revoke automatically within <= 4 hours."),
    ("COMP003", "error", "QuarterlyAccessRecertificationSla", "Privileged production roles and repo permissions must be recertified at least every <= 90 days."),
    ("COMP004", "error", "SignedPeerReviewedChangeControl", "Every production merge must enforce signed commits, >= 2 approvals, and CI policy gates (CC8.1)."),
    ("COMP005", "error", "AutomatedEvidenceFreshnessSla", "Continuous compliance collectors must refresh control evidence artifacts within <= 24 hours."),
    ("COMP006", "error", "CriticalAndHighCveSlaEnforcement", "Critical CVEs must be patched/mitigated within <= 7 days and High CVEs within <= 30 days."),
    ("COMP007", "error", "ImmutableWormAuditLogRetention", "CloudTrail, K8s audit, and IdP logs must be written to WORM immutable storage for >= 365 days."),
    ("COMP008", "error", "EncryptionAtRestAndTls13Transit", "All customer data stores and internal/external transport must enforce KMS AES-256 and TLS 1.3."),
    ("COMP009", "error", "ZeroSecretsOrPiiInEvidenceBundles", "Automated evidence snapshots and compliance exports must redact raw tokens, keys, and PII."),
    ("COMP010", "error", "CrossFrameworkControlMappingCoverage", "SOC 2 TSC (CC6/CC7/CC8/A1) and ISO 27001:2022 Annex A controls must maintain 100% owner mapping."),
    ("COMP011", "error", "MultiAzBackupAndRestoreDrillSla", "Encrypted backups must satisfy <= 24h RPO and pass automated restore verification drills <= 90 days."),
    ("COMP012", "error", "TamperEvidentEvidenceChainProof", "Every collected evidence snapshot must be SHA-256 hashed and anchored into an HMAC-chained ledger."),
    ("COMP013", "warning", "EvidenceAutomationRatioFloor", "At least >= 88% of SOC 2 and ISO 27001 evidence controls must be collected automatically via API/CI."),
    ("COMP014", "warning", "SiemTelemetryCoverageFloor", "Production SIEM/EDR telemetry ingestion coverage must remain >= 98% across active workloads."),
    ("COMP015", "warning", "IncidentResponseTabletopCadence", "Security incident response and breach-notification tabletop drills must run at least every <= 180 days."),
    ("COMP016", "warning", "ThirdPartyVendorSoc2IsoReview", "Tier-0 and Tier-1 subprocessors must hold valid SOC 2 Type II or ISO 27001:2022 attestations."),
    ("COMP017", "warning", "MandatoryComplianceOwnershipTags", "Every audited service and control domain must carry service, owner, framework_scope, and env tags."),
    ("COMP018", "warning", "WeeklyPolicyDriftSweepCadence", "Continuous control posture drift sweeps must execute at least every <= 7 days."),
]


def build_hardened_compliance_policy() -> dict[str, Any]:
    """Return a compliant 2027 Continuous SOC2 & ISO-27001 compliance manifest."""
    return {
        "org_name": "laabe-studio-enterprise-prod",
        "sso_phishing_resistant_mfa_pct": 100.0,
        "offboarding_revocation_hours": 1.5,
        "access_recertification_days": 60,
        "signed_peer_reviewed_ci_gate": True,
        "evidence_freshness_hours": 6.0,
        "critical_cve_remediation_days": 4,
        "high_cve_remediation_days": 18,
        "worm_audit_log_retention_days": 400,
        "aes256_and_tls13_enforced": True,
        "evidence_pii_secret_redaction": True,
        "cross_framework_mapping_pct": 100.0,
        "backup_rpo_hours": 4.0,
        "restore_drill_interval_days": 30,
        "hmac_evidence_chain_enabled": True,
        "automated_evidence_ratio_pct": 94.0,
        "siem_telemetry_coverage_pct": 99.2,
        "ir_tabletop_drill_days": 90,
        "tier0_vendor_cert_verified_pct": 100.0,
        "tags": {
            "service": "continuous-soc2-iso27001",
            "owner": "secops-grc-platform",
            "framework_scope": "soc2-type2-iso27001-2022",
            "env": "prod",
        },
        "drift_sweep_interval_days": 1,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "COMP001": lambda p: float(p.get("sso_phishing_resistant_mfa_pct", 0.0)) >= 100.0,
        "COMP002": lambda p: 0.0 < float(p.get("offboarding_revocation_hours", 99.0)) <= 4.0,
        "COMP003": lambda p: 1 <= int(p.get("access_recertification_days", 999)) <= 90,
        "COMP004": lambda p: bool(p.get("signed_peer_reviewed_ci_gate")),
        "COMP005": lambda p: 0.0 < float(p.get("evidence_freshness_hours", 999.0)) <= 24.0,
        "COMP006": lambda p: (
            1 <= int(p.get("critical_cve_remediation_days", 999)) <= 7
            and 1 <= int(p.get("high_cve_remediation_days", 999)) <= 30
        ),
        "COMP007": lambda p: int(p.get("worm_audit_log_retention_days", 0)) >= 365,
        "COMP008": lambda p: bool(p.get("aes256_and_tls13_enforced")),
        "COMP009": lambda p: bool(p.get("evidence_pii_secret_redaction")),
        "COMP010": lambda p: float(p.get("cross_framework_mapping_pct", 0.0)) >= 100.0,
        "COMP011": lambda p: (
            0.0 < float(p.get("backup_rpo_hours", 999.0)) <= 24.0
            and 1 <= int(p.get("restore_drill_interval_days", 999)) <= 90
        ),
        "COMP012": lambda p: bool(p.get("hmac_evidence_chain_enabled")),
        "COMP013": lambda p: float(p.get("automated_evidence_ratio_pct", 0.0)) >= 88.0,
        "COMP014": lambda p: float(p.get("siem_telemetry_coverage_pct", 0.0)) >= 98.0,
        "COMP015": lambda p: 1 <= int(p.get("ir_tabletop_drill_days", 999)) <= 180,
        "COMP016": lambda p: float(p.get("tier0_vendor_cert_verified_pct", 0.0)) >= 100.0,
        "COMP017": lambda p: all(
            bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "framework_scope", "env")
        ),
        "COMP018": lambda p: 1 <= int(p.get("drift_sweep_interval_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_compliance_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit Continuous SOC2 & ISO-27001 manifest against all 18 COMP rules."""
    findings = _check_rules(policy)
    errors = [f for f in findings if f[1] == "error"]
    warnings = [f for f in findings if f[1] == "warning"]
    score = max(0, 100 - len(errors) * 8 - len(warnings) * 3)
    return {
        "passed": len(errors) == 0,
        "score": score,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "failed_rule_ids": [f[0] for f in findings],
        "error_rule_ids": [f[0] for f in errors],
        "findings": [
            {"rule_id": r, "severity": s, "name": n, "message": m}
            for r, s, n, m in findings
        ],
    }


def export_compliance_sarif(policy: dict[str, Any], uri: str = "soc2-iso27001-compliance-manifest.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON object."""
    audit = audit_compliance_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-soc2-iso27001-auditor",
                        "version": "2.51.0",
                        "rules": [
                            {"id": r, "name": n, "shortDescription": {"text": m}}
                            for r, _, n, m in RULE_CATALOG
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f["rule_id"],
                        "level": "error" if f["severity"] == "error" else "warning",
                        "message": {"text": f["message"]},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                    }
                    for f in audit["findings"]
                ],
            }
        ],
    }


RULE_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "COMP001": lambda p: p.__setitem__("sso_phishing_resistant_mfa_pct", 84.0),
    "COMP002": lambda p: p.__setitem__("offboarding_revocation_hours", 48.0),
    "COMP003": lambda p: p.__setitem__("access_recertification_days", 210),
    "COMP004": lambda p: p.__setitem__("signed_peer_reviewed_ci_gate", False),
    "COMP005": lambda p: p.__setitem__("evidence_freshness_hours", 96.0),
    "COMP006": lambda p: p.__setitem__("critical_cve_remediation_days", 28),
    "COMP007": lambda p: p.__setitem__("worm_audit_log_retention_days", 90),
    "COMP008": lambda p: p.__setitem__("aes256_and_tls13_enforced", False),
    "COMP009": lambda p: p.__setitem__("evidence_pii_secret_redaction", False),
    "COMP010": lambda p: p.__setitem__("cross_framework_mapping_pct", 68.0),
    "COMP011": lambda p: p.__setitem__("restore_drill_interval_days", 240),
    "COMP012": lambda p: p.__setitem__("hmac_evidence_chain_enabled", False),
    "COMP013": lambda p: p.__setitem__("automated_evidence_ratio_pct", 52.0),
    "COMP014": lambda p: p.__setitem__("siem_telemetry_coverage_pct", 78.0),
    "COMP015": lambda p: p.__setitem__("ir_tabletop_drill_days", 380),
    "COMP016": lambda p: p.__setitem__("tier0_vendor_cert_verified_pct", 75.0),
    "COMP017": lambda p: p["tags"].pop("framework_scope", None),
    "COMP018": lambda p: p.__setitem__("drift_sweep_interval_days", 30),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened SOC2/ISO-27001 policy and inject a single deterministic violation."""
    p = deepcopy(build_hardened_compliance_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
