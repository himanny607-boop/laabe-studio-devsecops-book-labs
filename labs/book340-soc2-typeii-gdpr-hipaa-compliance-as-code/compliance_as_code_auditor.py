#!/usr/bin/env python3
"""
Book 340 (340th Milestone) Companion Lab (Lab #123) -- SOC2 Type II, GDPR & HIPAA Compliance-as-Code Auditor
Zero-dependency Python 3.11+ engine enforcing 18 unified compliance rules (COMP001-COMP018)
with native OASIS SARIF 2.1.0 export. Companion commercial pro kit: LS-220 ($29).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional

TOOL_NAME = "LaabeComplianceAsCodeAuditor"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

RULES_CATALOG: Dict[str, Dict[str, str]] = {
    "COMP001": {
        "framework": "SOC2-CC6.1",
        "title": "Enforce 100% MFA and SSO Coverage on Production and Admin Identities",
        "severity": "error",
        "cwe": "CWE-308",
        "remediation": "Set soc2_access.mfa_coverage_pct=100 and sso_enforced=true.",
    },
    "COMP002": {
        "framework": "SOC2-CC6.2",
        "title": "Enforce Quarterly Least-Privilege Access Reviews and Rapid Offboarding Revocation",
        "severity": "error",
        "cwe": "CWE-285",
        "remediation": "Set soc2_access.access_review_days <= 90 and offboarding_revoke_hours <= 4.",
    },
    "COMP003": {
        "framework": "SOC2-CC8.1",
        "title": "Enforce Change-Management PR Reviews, Branch Protection, and Mandatory CI Gates",
        "severity": "error",
        "cwe": "CWE-693",
        "remediation": "Require pr_approvals_min >= 1, direct_main_push_blocked=true, and ci_gate_required=true.",
    },
    "COMP004": {
        "framework": "SOC2-CC7.1",
        "title": "Enforce Critical and High Vulnerability Remediation SLAs",
        "severity": "error",
        "cwe": "CWE-1104",
        "remediation": "Set vulnerability_mgmt.critical_sla_days <= 7 and high_sla_days <= 30 with scanner_enabled=true.",
    },
    "COMP005": {
        "framework": "SOC2-CC7.2",
        "title": "Maintain Centralized SIEM Alerting and Semi-Annual Incident Response Drills",
        "severity": "warning",
        "cwe": "CWE-778",
        "remediation": "Enable incident_response.siem_enabled=true and execute IR drills every <= 180 days.",
    },
    "COMP006": {
        "framework": "SOC2-A1.2",
        "title": "Verify Encrypted Backups, RPO Ceiling, and Quarterly Restore Drills",
        "severity": "error",
        "cwe": "CWE-693",
        "remediation": "Set availability.backup_encrypted=true, restore_drill_days_ago <= 90, and rpo_hours <= 24.",
    },
    "COMP007": {
        "framework": "GDPR-Art.5/30",
        "title": "Maintain Current Record of Processing Activities (RoPA) and Retention TTLs",
        "severity": "error",
        "cwe": "CWE-359",
        "remediation": "Update gdpr_governance.ropa_updated_days_ago <= 180 and enforce retention_policy_enforced=true.",
    },
    "COMP008": {
        "framework": "GDPR-Art.6/7",
        "title": "Enforce Documented Lawful Basis and Auditable Opt-In Consent Ledger",
        "severity": "error",
        "cwe": "CWE-359",
        "remediation": "Set gdpr_consent.lawful_basis_documented=true, consent_ledger_enabled=true, and prechecked_boxes=false.",
    },
    "COMP009": {
        "framework": "GDPR-Art.17",
        "title": "Automate Right-to-Erasure (DSAR) Cascade Deletion Within 30-Day Statutory SLA",
        "severity": "error",
        "cwe": "CWE-459",
        "remediation": "Configure gdpr_dsar.sla_days <= 30 and cascade_delete_verified=true.",
    },
    "COMP010": {
        "framework": "GDPR-Art.28",
        "title": "Require Executed DPAs and Advance Subprocessor Notice Window",
        "severity": "error",
        "cwe": "CWE-284",
        "remediation": "Ensure gdpr_vendors.all_subprocessors_have_dpa=true and subprocessor_notice_days >= 14.",
    },
    "COMP011": {
        "framework": "GDPR-Art.32",
        "title": "Enforce AES-256 Encryption at Rest, TLS 1.3 in Transit, and PII Pseudonymization",
        "severity": "error",
        "cwe": "CWE-311",
        "remediation": "Set gdpr_security.encryption_at_rest='AES-256', tls_min_version='1.3', and pii_pseudonymized=true.",
    },
    "COMP012": {
        "framework": "GDPR-Art.33",
        "title": "Maintain 72-Hour Supervisory Authority Breach Notification SLA and DPO Contact",
        "severity": "error",
        "cwe": "CWE-778",
        "remediation": "Set gdpr_breach.notify_sla_hours <= 72 and dpo_contact_configured=true.",
    },
    "COMP013": {
        "framework": "GDPR-Art.44",
        "title": "Enforce Approved Cross-Border Transfer Safeguards and Transfer Impact Assessment",
        "severity": "error",
        "cwe": "CWE-359",
        "remediation": "Use transfer_mechanism in ('SCC_2021', 'EU_US_DPF', 'EU_ONLY') with tia_completed=true.",
    },
    "COMP014": {
        "framework": "HIPAA-164.308(b)",
        "title": "Require Executed Business Associate Agreements (BAAs) for All ePHI Vendors",
        "severity": "error",
        "cwe": "CWE-284",
        "remediation": "Set hipaa_baa.all_ephi_vendors_have_baa=true and baa_registry_verified=true.",
    },
    "COMP015": {
        "framework": "HIPAA-164.312(a)",
        "title": "Enforce ePHI KMS Envelope Encryption, Annual Key Rotation, and Zero ePHI in Logs",
        "severity": "error",
        "cwe": "CWE-312",
        "remediation": "Set hipaa_ephi.kms_encrypted=true, kms_rotation_days <= 365, and ephi_in_logs=false.",
    },
    "COMP016": {
        "framework": "HIPAA-164.312(a)(2)(iii)",
        "title": "Enforce Automatic Session Idle Logoff (<= 15m) and Zero Shared Clinical/Admin Accounts",
        "severity": "error",
        "cwe": "CWE-613",
        "remediation": "Set hipaa_access.idle_logoff_minutes <= 15 and shared_accounts_count=0.",
    },
    "COMP017": {
        "framework": "HIPAA-164.312(b)",
        "title": "Enforce Immutable WORM 6-Year (2190-Day) ePHI and Compliance Audit Log Retention",
        "severity": "error",
        "cwe": "CWE-778",
        "remediation": "Set audit_retention.retention_days >= 2190 and worm_immutable_storage=true.",
    },
    "COMP018": {
        "framework": "UNIFIED-EVIDENCE",
        "title": "Enforce Tamper-Evident HMAC-SHA256 Compliance Evidence Chain with Zero PII Leakage",
        "severity": "error",
        "cwe": "CWE-354",
        "remediation": "Enable evidence_ledger.hmac_enabled=true, algorithm='HMAC-SHA256', and pii_redaction_enforced=true.",
    },
}

APPROVED_TRANSFER_MECHANISMS = {"SCC_2021", "EU_US_DPF", "EU_ONLY"}


@dataclass(frozen=True)
class ComplianceFinding:
    rule_id: str
    framework: str
    severity: str
    cwe: str
    resource: str
    message: str
    remediation: str


def hardened_compliance_bundle() -> Dict[str, Any]:
    return {
        "bundle_id": "prod-soc2-gdpr-hipaa-baseline-2027",
        "soc2_access": {
            "mfa_coverage_pct": 100,
            "sso_enforced": True,
            "access_review_days": 60,
            "offboarding_revoke_hours": 2,
        },
        "change_mgmt": {
            "pr_approvals_min": 2,
            "direct_main_push_blocked": True,
            "ci_gate_required": True,
        },
        "vulnerability_mgmt": {
            "scanner_enabled": True,
            "critical_sla_days": 3,
            "high_sla_days": 14,
        },
        "incident_response": {
            "siem_enabled": True,
            "ir_drill_days_ago": 90,
        },
        "availability": {
            "backup_encrypted": True,
            "restore_drill_days_ago": 45,
            "rpo_hours": 4,
        },
        "gdpr_governance": {
            "ropa_updated_days_ago": 60,
            "retention_policy_enforced": True,
        },
        "gdpr_consent": {
            "lawful_basis_documented": True,
            "consent_ledger_enabled": True,
            "prechecked_boxes": False,
        },
        "gdpr_dsar": {
            "sla_days": 15,
            "cascade_delete_verified": True,
        },
        "gdpr_vendors": {
            "all_subprocessors_have_dpa": True,
            "subprocessor_notice_days": 30,
        },
        "gdpr_security": {
            "encryption_at_rest": "AES-256",
            "tls_min_version": "1.3",
            "pii_pseudonymized": True,
        },
        "gdpr_breach": {
            "notify_sla_hours": 48,
            "dpo_contact_configured": True,
        },
        "gdpr_transfers": {
            "transfer_mechanism": "SCC_2021",
            "tia_completed": True,
        },
        "hipaa_baa": {
            "all_ephi_vendors_have_baa": True,
            "baa_registry_verified": True,
        },
        "hipaa_ephi": {
            "kms_encrypted": True,
            "kms_rotation_days": 180,
            "ephi_in_logs": False,
        },
        "hipaa_access": {
            "idle_logoff_minutes": 10,
            "shared_accounts_count": 0,
        },
        "audit_retention": {
            "retention_days": 2555,
            "worm_immutable_storage": True,
        },
        "evidence_ledger": {
            "hmac_enabled": True,
            "algorithm": "HMAC-SHA256",
            "pii_redaction_enforced": True,
        },
    }


def vulnerable_compliance_bundle() -> Dict[str, Any]:
    return {
        "bundle_id": "vuln-soc2-gdpr-hipaa-gaps-2027",
        "soc2_access": {
            "mfa_coverage_pct": 64,
            "sso_enforced": False,
            "access_review_days": 365,
            "offboarding_revoke_hours": 72,
        },
        "change_mgmt": {
            "pr_approvals_min": 0,
            "direct_main_push_blocked": False,
            "ci_gate_required": False,
        },
        "vulnerability_mgmt": {
            "scanner_enabled": False,
            "critical_sla_days": 45,
            "high_sla_days": 120,
        },
        "incident_response": {
            "siem_enabled": False,
            "ir_drill_days_ago": 500,
        },
        "availability": {
            "backup_encrypted": False,
            "restore_drill_days_ago": 400,
            "rpo_hours": 96,
        },
        "gdpr_governance": {
            "ropa_updated_days_ago": 420,
            "retention_policy_enforced": False,
        },
        "gdpr_consent": {
            "lawful_basis_documented": False,
            "consent_ledger_enabled": False,
            "prechecked_boxes": True,
        },
        "gdpr_dsar": {
            "sla_days": 60,
            "cascade_delete_verified": False,
        },
        "gdpr_vendors": {
            "all_subprocessors_have_dpa": False,
            "subprocessor_notice_days": 3,
        },
        "gdpr_security": {
            "encryption_at_rest": "NONE",
            "tls_min_version": "1.1",
            "pii_pseudonymized": False,
        },
        "gdpr_breach": {
            "notify_sla_hours": 168,
            "dpo_contact_configured": False,
        },
        "gdpr_transfers": {
            "transfer_mechanism": "UNPROTECTED_US",
            "tia_completed": False,
        },
        "hipaa_baa": {
            "all_ephi_vendors_have_baa": False,
            "baa_registry_verified": False,
        },
        "hipaa_ephi": {
            "kms_encrypted": False,
            "kms_rotation_days": 900,
            "ephi_in_logs": True,
        },
        "hipaa_access": {
            "idle_logoff_minutes": 120,
            "shared_accounts_count": 4,
        },
        "audit_retention": {
            "retention_days": 90,
            "worm_immutable_storage": False,
        },
        "evidence_ledger": {
            "hmac_enabled": False,
            "algorithm": "MD5",
            "pii_redaction_enforced": False,
        },
    }


def _add(findings: List[ComplianceFinding], rule_id: str, resource: str, message: str) -> None:
    meta = RULES_CATALOG[rule_id]
    findings.append(
        ComplianceFinding(
            rule_id=rule_id,
            framework=meta["framework"],
            severity=meta["severity"],
            cwe=meta["cwe"],
            resource=resource,
            message=message,
            remediation=meta["remediation"],
        )
    )


def audit_compliance_bundle(bundle: Dict[str, Any]) -> List[ComplianceFinding]:
    findings: List[ComplianceFinding] = []
    if not isinstance(bundle, dict):
        _add(findings, "COMP001", "bundle", "Compliance bundle must be a JSON object.")
        return findings

    # COMP001: SOC2 CC6.1 MFA + SSO
    sa = bundle.get("soc2_access") or {}
    if sa.get("mfa_coverage_pct") != 100 or sa.get("sso_enforced") is not True:
        _add(findings, "COMP001", "soc2_access", f"MFA/SSO gap: mfa_coverage_pct={sa.get('mfa_coverage_pct')}, sso={sa.get('sso_enforced')}.")

    # COMP002: SOC2 CC6.2/6.3 Access reviews & offboarding
    rev = sa.get("access_review_days", 999)
    off = sa.get("offboarding_revoke_hours", 999)
    if not isinstance(rev, int) or rev <= 0 or rev > 90 or not isinstance(off, (int, float)) or off <= 0 or off > 4:
        _add(findings, "COMP002", "soc2_access.reviews", f"Review/offboarding SLA violated: review_days={rev}, offboard_hrs={off}.")

    # COMP003: SOC2 CC8.1 Change management
    cm = bundle.get("change_mgmt") or {}
    if int(cm.get("pr_approvals_min", 0) or 0) < 1 or cm.get("direct_main_push_blocked") is not True or cm.get("ci_gate_required") is not True:
        _add(findings, "COMP003", "change_mgmt", f"Change management controls incomplete: {cm}.")

    # COMP004: SOC2 CC7.1 Vulnerability SLAs
    vm = bundle.get("vulnerability_mgmt") or {}
    crit_sla = vm.get("critical_sla_days", 999)
    high_sla = vm.get("high_sla_days", 999)
    if vm.get("scanner_enabled") is not True or not isinstance(crit_sla, int) or crit_sla <= 0 or crit_sla > 7 or not isinstance(high_sla, int) or high_sla <= 0 or high_sla > 30:
        _add(findings, "COMP004", "vulnerability_mgmt", f"Vulnerability SLA non-compliant: {vm}.")

    # COMP005: SOC2 CC7.2 SIEM & IR drills
    ir = bundle.get("incident_response") or {}
    ir_days = ir.get("ir_drill_days_ago", 999)
    if ir.get("siem_enabled") is not True or not isinstance(ir_days, int) or ir_days < 0 or ir_days > 180:
        _add(findings, "COMP005", "incident_response", f"SIEM or IR drill cadence non-compliant: {ir}.")

    # COMP006: SOC2 A1.2 Backups & restore drill
    av = bundle.get("availability") or {}
    rst = av.get("restore_drill_days_ago", 999)
    rpo = av.get("rpo_hours", 999)
    if av.get("backup_encrypted") is not True or not isinstance(rst, int) or rst < 0 or rst > 90 or not isinstance(rpo, (int, float)) or rpo <= 0 or rpo > 24:
        _add(findings, "COMP006", "availability", f"Backup/restore posture violated: {av}.")

    # COMP007: GDPR Art.5/30 RoPA & retention
    gg = bundle.get("gdpr_governance") or {}
    ropa = gg.get("ropa_updated_days_ago", 999)
    if not isinstance(ropa, int) or ropa < 0 or ropa > 180 or gg.get("retention_policy_enforced") is not True:
        _add(findings, "COMP007", "gdpr_governance", f"RoPA stale or retention policy disabled: {gg}.")

    # COMP008: GDPR Art.6/7 Lawful basis & consent
    gc = bundle.get("gdpr_consent") or {}
    if gc.get("lawful_basis_documented") is not True or gc.get("consent_ledger_enabled") is not True or gc.get("prechecked_boxes") is not False:
        _add(findings, "COMP008", "gdpr_consent", f"GDPR consent governance failed: {gc}.")

    # COMP009: GDPR Art.17 DSAR erasure SLA
    gd = bundle.get("gdpr_dsar") or {}
    dsla = gd.get("sla_days", 999)
    if not isinstance(dsla, int) or dsla <= 0 or dsla > 30 or gd.get("cascade_delete_verified") is not True:
        _add(findings, "COMP009", "gdpr_dsar", f"DSAR Art.17 SLA or cascade verification failed: {gd}.")

    # COMP010: GDPR Art.28 DPAs & subprocessor notice
    gv = bundle.get("gdpr_vendors") or {}
    notice = gv.get("subprocessor_notice_days", 0)
    if gv.get("all_subprocessors_have_dpa") is not True or not isinstance(notice, int) or notice < 14:
        _add(findings, "COMP010", "gdpr_vendors", f"Subprocessor DPA or notice gap: {gv}.")

    # COMP011: GDPR Art.32 Security of processing
    gs = bundle.get("gdpr_security") or {}
    if str(gs.get("encryption_at_rest", "")).upper() != "AES-256" or str(gs.get("tls_min_version", "")) != "1.3" or gs.get("pii_pseudonymized") is not True:
        _add(findings, "COMP011", "gdpr_security", f"GDPR Art.32 encryption/pseudonymization non-compliant: {gs}.")

    # COMP012: GDPR Art.33 72h breach notice
    gb = bundle.get("gdpr_breach") or {}
    bh = gb.get("notify_sla_hours", 999)
    if not isinstance(bh, (int, float)) or bh <= 0 or bh > 72 or gb.get("dpo_contact_configured") is not True:
        _add(findings, "COMP012", "gdpr_breach", f"GDPR Art.33 72h breach SLA or DPO gap: {gb}.")

    # COMP013: GDPR Art.44 Cross-border transfers
    gt = bundle.get("gdpr_transfers") or {}
    if str(gt.get("transfer_mechanism", "")) not in APPROVED_TRANSFER_MECHANISMS or gt.get("tia_completed") is not True:
        _add(findings, "COMP013", "gdpr_transfers", f"Cross-border transfer mechanism invalid or TIA missing: {gt}.")

    # COMP014: HIPAA 164.308(b) BAAs
    hb = bundle.get("hipaa_baa") or {}
    if hb.get("all_ephi_vendors_have_baa") is not True or hb.get("baa_registry_verified") is not True:
        _add(findings, "COMP014", "hipaa_baa", f"HIPAA BAA coverage incomplete: {hb}.")

    # COMP015: HIPAA ePHI encryption & zero log leakage
    he = bundle.get("hipaa_ephi") or {}
    krot = he.get("kms_rotation_days", 999)
    if he.get("kms_encrypted") is not True or not isinstance(krot, int) or krot <= 0 or krot > 365 or he.get("ephi_in_logs") is not False:
        _add(findings, "COMP015", "hipaa_ephi", f"HIPAA ePHI encryption/rotation/log hygiene violated: {he}.")

    # COMP016: HIPAA idle logoff & zero shared accounts
    ha = bundle.get("hipaa_access") or {}
    idle = ha.get("idle_logoff_minutes", 999)
    shared = ha.get("shared_accounts_count", 999)
    if not isinstance(idle, int) or idle <= 0 or idle > 15 or not isinstance(shared, int) or shared != 0:
        _add(findings, "COMP016", "hipaa_access", f"HIPAA idle logoff (>15m) or shared accounts detected: {ha}.")

    # COMP017: HIPAA 6-year (2190-day) WORM audit retention
    ar = bundle.get("audit_retention") or {}
    rdays = ar.get("retention_days", 0)
    if not isinstance(rdays, int) or rdays < 2190 or ar.get("worm_immutable_storage") is not True:
        _add(findings, "COMP017", "audit_retention", f"6-year (2190d) WORM audit retention violated: {ar}.")

    # COMP018: Tamper-evident HMAC-SHA256 evidence ledger
    el = bundle.get("evidence_ledger") or {}
    if el.get("hmac_enabled") is not True or str(el.get("algorithm", "")).upper() != "HMAC-SHA256" or el.get("pii_redaction_enforced") is not True:
        _add(findings, "COMP018", "evidence_ledger", f"Unified HMAC-SHA256 evidence chain or PII redaction disabled: {el}.")

    return findings


def export_sarif_210(findings: List[ComplianceFinding], target_uri: str = "compliance_bundle.json") -> Dict[str, Any]:
    rules = []
    for rid in sorted(RULES_CATALOG):
        meta = RULES_CATALOG[rid]
        rules.append(
            {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": meta["title"]},
                "fullDescription": {"text": meta["remediation"]},
                "defaultConfiguration": {"level": meta["severity"]},
                "properties": {"framework": meta["framework"], "cwe": meta["cwe"], "tags": ["soc2", "gdpr", "hipaa", "compliance-as-code"]},
            }
        )

    results = []
    for f in findings:
        fp = hashlib.sha256(f"{f.rule_id}:{f.resource}:{f.message}".encode("utf-8")).hexdigest()[:32]
        results.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity,
                "message": {"text": f"[{f.framework}] {f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": target_uri},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [{"fullyQualifiedName": f.resource}],
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": fp},
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://laabe-studio.pages.dev/",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SOC2 Type II, GDPR & HIPAA Compliance-as-Code Auditor (COMP001-COMP018)")
    parser.add_argument("--list-rules", action="store_true", help="List all 18 unified compliance rules")
    parser.add_argument("--audit", type=str, help="Path to JSON compliance bundle")
    parser.add_argument("--format", choices=["json", "sarif"], default="json", help="Output format")
    args = parser.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES_CATALOG, indent=2, sort_keys=True))
        return 0
    if args.audit:
        p = Path(args.audit)
        bundle = json.loads(p.read_text(encoding="utf-8"))
        findings = audit_compliance_bundle(bundle)
        if args.format == "sarif":
            print(json.dumps(export_sarif_210(findings, target_uri=p.name), indent=2))
        else:
            print(json.dumps({"finding_count": len(findings), "findings": [asdict(f) for f in findings]}, indent=2))
        return 1 if any(f.severity == "error" for f in findings) else 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
