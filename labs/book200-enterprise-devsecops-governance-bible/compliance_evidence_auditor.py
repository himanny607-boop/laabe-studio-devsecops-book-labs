"""Domain 6: Five-Framework Automated Compliance Evidence Chain Auditor.

Evaluates rules ENT-COMP-001 through ENT-COMP-010 spanning SOC 2 Type II,
ISO/IEC 27001:2022, HIPAA, PCI-DSS 4.0, and the EU AI Act:
change approval ticket traceability, SHA-256 evidence immutability anchoring,
quarterly access reviews, pentest/vulnerability SLA compliance, HIPAA BAA &
ePHI encryption evidence, PCI-DSS 4.0 CDE segmentation & ASV scans, EU AI Act
Articles 9/12/14/15 conformity package, DR drill RPO/RTO verification,
90-day key rotation SLA evidence, and third-party vendor risk assessments.

Zero third-party dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import re
import sys
from typing import Any, Dict, List, Sequence, Tuple

from core_engine import (
    DomainAuditResult,
    Finding,
    RuleSpec,
    extract_section,
    make_finding,
    run_domain_cli,
    summarize_domain,
)

DOMAIN_NAME = "compliance_evidence"
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")

COMP_RULES: Tuple[RuleSpec, ...] = (
    RuleSpec(
        rule_id="ENT-COMP-001",
        domain=DOMAIN_NAME,
        title="Production Change Missing Approved Ticket and Peer-Review Traceability",
        severity="HIGH",
        description=(
            "Every production deployment must link a verified change ticket, independent "
            "peer approval, and CI test pass artifact to satisfy SOC 2 CC8.1 & ISO A.8.32."
        ),
        remediation=(
            "Enforce branch protection with mandatory independent PR approval, change "
            "ticket regex validation, and automated CI attestation checks."
        ),
        frameworks={
            "SOC2_Type_II": ("CC8.1",),
            "ISO_27001_2022": ("A.8.32",),
            "HIPAA": ("164.308(a)(8)",),
            "PCI_DSS_4_0": ("6.5.1",),
            "EU_AI_Act": ("Art.11", "Art.17"),
        },
        cwe="CWE-693",
        tool_ref="tool_250",
    ),
    RuleSpec(
        rule_id="ENT-COMP-002",
        domain=DOMAIN_NAME,
        title="Compliance Evidence Missing SHA-256 Immutability Anchor",
        severity="CRITICAL",
        description=(
            "Audit evidence artifacts lacking valid 64-hex SHA-256 hashes and WORM "
            "anchoring can be silently altered prior to external audit inspection."
        ),
        remediation=(
            "Hash every compliance artifact with SHA-256 at collection time and anchor "
            "manifests into an immutable S3 Object Lock Compliance vault."
        ),
        frameworks={
            "SOC2_Type_II": ("CC7.2", "CC7.3"),
            "ISO_27001_2022": ("A.8.15", "A.5.33"),
            "HIPAA": ("164.312(c)(1)",),
            "PCI_DSS_4_0": ("10.3.4",),
            "EU_AI_Act": ("Art.12",),
        },
        cwe="CWE-354",
        tool_ref="tool_250",
    ),
    RuleSpec(
        rule_id="ENT-COMP-003",
        domain=DOMAIN_NAME,
        title="Quarterly Access Review Attestation Overdue or Incomplete",
        severity="HIGH",
        description=(
            "Privileged cloud, Kubernetes, and lakehouse entitlements must undergo "
            "documented quarterly (<= 90 days) manager/security owner recertification."
        ),
        remediation=(
            "Run automated quarterly IAM/RBAC entitlement snapshots with signed "
            "revocation proof within 90-day cycles."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.2", "CC6.3"),
            "ISO_27001_2022": ("A.5.18",),
            "HIPAA": ("164.308(a)(4)(ii)(C)",),
            "PCI_DSS_4_0": ("7.2.4", "7.2.5"),
            "EU_AI_Act": ("Art.14",),
        },
        cwe="CWE-269",
        tool_ref="tool_250",
    ),
    RuleSpec(
        rule_id="ENT-COMP-004",
        domain=DOMAIN_NAME,
        title="Penetration Test or Critical Vulnerability Remediation SLA Breached",
        severity="HIGH",
        description=(
            "Annual third-party penetration tests must remain current (<= 365 days) "
            "and zero open critical vulnerabilities may breach the 15-day remediation SLA."
        ),
        remediation=(
            "Maintain annual CREST/OSCP penetration test reports and enforce automated "
            "ticket escalation to close Critical CVEs within <= 15 days."
        ),
        frameworks={
            "SOC2_Type_II": ("CC7.1",),
            "ISO_27001_2022": ("A.8.8",),
            "HIPAA": ("164.308(a)(8)",),
            "PCI_DSS_4_0": ("6.3.3", "11.4.1"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-1035",
        tool_ref="tool_250",
    ),
    RuleSpec(
        rule_id="ENT-COMP-005",
        domain=DOMAIN_NAME,
        title="HIPAA BAA or ePHI Encryption-at-Rest/Transit Evidence Missing",
        severity="CRITICAL",
        description=(
            "Workloads processing electronic Protected Health Information (ePHI) must "
            "have executed Business Associate Agreements (BAA) and verified AES-256/TLS 1.3 proof."
        ),
        remediation=(
            "Store signed HIPAA BAAs for all subprocessors and attach automated KMS "
            "AES-256 and TLS 1.3 attestation snapshots to every release evidence pack."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.7", "CC9.2"),
            "ISO_27001_2022": ("A.5.31", "A.8.24"),
            "HIPAA": ("164.308(b)(1)", "164.312(a)(2)(iv)", "164.312(e)(2)(ii)"),
            "PCI_DSS_4_0": ("3.5.1", "4.2.1"),
            "EU_AI_Act": ("Art.10",),
        },
        cwe="CWE-311",
        tool_ref="tool_250",
    ),
    RuleSpec(
        rule_id="ENT-COMP-006",
        domain=DOMAIN_NAME,
        title="PCI-DSS 4.0 CDE Segmentation or Quarterly ASV Scan Evidence Missing",
        severity="CRITICAL",
        description=(
            "Cardholder Data Environments (CDE) require validated network segmentation "
            "tests and passing quarterly (<= 90 days) Approved Scanning Vendor (ASV) reports."
        ),
        remediation=(
            "Execute quarterly external ASV scans with zero High/Critical CVSS >= 4.0 "
            "failures and bi-annual CDE penetration segmentation verification."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.6", "CC7.1"),
            "ISO_27001_2022": ("A.8.22", "A.8.8"),
            "HIPAA": ("164.312(e)(1)",),
            "PCI_DSS_4_0": ("1.2.1", "11.3.2", "11.4.5"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-284",
        tool_ref="tool_250",
    ),
    RuleSpec(
        rule_id="ENT-COMP-007",
        domain=DOMAIN_NAME,
        title="EU AI Act Articles 9, 12, 14, 15 Conformity Package Incomplete",
        severity="CRITICAL",
        description=(
            "Enterprise AI platforms operating in the EU must maintain a complete "
            "conformity bundle covering Art. 9 (Risk), Art. 12 (Logging), Art. 14 "
            "(Human Oversight), and Art. 15 (Accuracy/Robustness/Cybersecurity)."
        ),
        remediation=(
            "Generate and sign the EU AI Act conformity evidence package verifying "
            "Articles 9, 12, 14, and 15 continuously on every model or prompt release."
        ),
        frameworks={
            "SOC2_Type_II": ("CC3.2", "CC7.2"),
            "ISO_27001_2022": ("A.5.31", "A.5.36"),
            "HIPAA": ("164.308(a)(1)(ii)(A)",),
            "PCI_DSS_4_0": ("12.3.1",),
            "EU_AI_Act": ("Art.9", "Art.12", "Art.14", "Art.15"),
        },
        cwe="CWE-693",
        tool_ref="tool_250",
    ),
    RuleSpec(
        rule_id="ENT-COMP-008",
        domain=DOMAIN_NAME,
        title="Disaster Recovery Drill RPO/RTO Verification Evidence Stale",
        severity="HIGH",
        description=(
            "Business continuity requires live DR failover drills at least every 180 "
            "days proving actual measured RPO and RTO meet contractual SLAs."
        ),
        remediation=(
            "Conduct semi-annual automated multi-region DR failover tests and archive "
            "timestamped RPO/RTO telemetry proof in the compliance evidence vault."
        ),
        frameworks={
            "SOC2_Type_II": ("A1.2", "A1.3"),
            "ISO_27001_2022": ("A.5.29", "A.5.30"),
            "HIPAA": ("164.308(a)(7)(ii)(D)",),
            "PCI_DSS_4_0": ("12.10.1",),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-693",
        tool_ref="tool_250",
    ),
    RuleSpec(
        rule_id="ENT-COMP-009",
        domain=DOMAIN_NAME,
        title="Cryptographic Key Rotation 90-Day SLA Evidence Missing",
        severity="HIGH",
        description=(
            "Data-encryption, signing, and API integration keys must demonstrate "
            "automated cryptographic rotation within the 90-day governance SLA."
        ),
        remediation=(
            "Enable automated 90-day KMS/Vault key rotation policies and export "
            "cryptographic rotation logs into the SARIF evidence archive."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "CC6.7"),
            "ISO_27001_2022": ("A.8.24",),
            "HIPAA": ("164.312(a)(2)(iv)",),
            "PCI_DSS_4_0": ("3.6.1", "3.7.4"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-320",
        tool_ref="tool_250",
    ),
    RuleSpec(
        rule_id="ENT-COMP-010",
        domain=DOMAIN_NAME,
        title="Third-Party Vendor Risk Assessment and SOC 2 Review Overdue",
        severity="MEDIUM",
        description=(
            "Critical cloud, SaaS, and model-API vendors must undergo annual (<= 365 "
            "days) security questionnaires and SOC 2 Type II / ISO 27001 review."
        ),
        remediation=(
            "Complete annual TPRM reviews for all Tier-1 subprocessors and record "
            "bridge-letter / SOC 2 Type II exception dispositions."
        ),
        frameworks={
            "SOC2_Type_II": ("CC9.2",),
            "ISO_27001_2022": ("A.5.19", "A.5.22"),
            "HIPAA": ("164.308(b)(1)",),
            "PCI_DSS_4_0": ("12.8.4",),
            "EU_AI_Act": ("Art.25",),
        },
        cwe="CWE-1357",
        tool_ref="tool_250",
    ),
)

_RULE_BY_ID: Dict[str, RuleSpec] = {r.rule_id: r for r in COMP_RULES}


def audit_compliance_evidence(config: Dict[str, Any], artifact_uri: str = "compliance_evidence.json") -> DomainAuditResult:
    """Run all 10 Five-Framework Compliance Evidence Chain rules."""
    data = extract_section(config, ("compliance_evidence", "compliance", "evidence", "domain6_compliance"))
    findings: List[Finding] = []

    # ENT-COMP-001: Change approval ticket traceability
    chg = data.get("change_management", {})
    if isinstance(chg, dict):
        ticket_req = bool(chg.get("ticket_traceability_enforced", False))
        peer_rev = bool(chg.get("independent_peer_approval", False))
        untracked = chg.get("untracked_prod_changes", 0)
        if (not ticket_req) or (not peer_rev) or (isinstance(untracked, (int, float)) and untracked > 0):
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-COMP-001"],
                    resource="compliance:change-management",
                    message=(
                        f"Change management traceability failed (ticket={ticket_req}, "
                        f"peer_approval={peer_rev}, untracked={untracked})."
                    ),
                    artifact_uri=artifact_uri,
                    evidence={"ticket_traceability_enforced": ticket_req, "independent_peer_approval": peer_rev, "untracked_prod_changes": untracked},
                )
            )

    # ENT-COMP-002: Evidence SHA-256 immutability anchor
    anchor = data.get("evidence_anchoring", {})
    if isinstance(anchor, dict):
        sha = str(anchor.get("manifest_sha256", "")).strip()
        worm = bool(anchor.get("worm_vault_locked", False))
        if (not SHA256_HEX_RE.match(sha)) or (not worm):
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-COMP-002"],
                    resource="compliance:evidence-anchor",
                    message=f"Evidence SHA-256 anchor invalid (valid_sha256={bool(SHA256_HEX_RE.match(sha))}, worm={worm}).",
                    artifact_uri=artifact_uri,
                    evidence={"manifest_sha256": sha, "worm_vault_locked": worm},
                )
            )

    # ENT-COMP-003: Quarterly access review attestation <= 90 days
    acc = data.get("access_reviews", {})
    if isinstance(acc, dict):
        days = acc.get("days_since_last_review", 999)
        complete = bool(acc.get("all_privileged_roles_attested", False))
        if (not complete) or (not isinstance(days, (int, float))) or days > 90:
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-COMP-003"],
                    resource="compliance:quarterly-access-review",
                    message=f"Quarterly access review overdue ({days}d > 90d) or incomplete ({complete}).",
                    artifact_uri=artifact_uri,
                    evidence={"days_since_last_review": days, "all_privileged_roles_attested": complete},
                )
            )

    # ENT-COMP-004: Pentest <= 365d & Critical CVE SLA
    vuln = data.get("vulnerability_sla", {})
    if isinstance(vuln, dict):
        pentest_days = vuln.get("days_since_pentest", 999)
        overdue_crit = vuln.get("overdue_critical_cves", 1)
        if (not isinstance(pentest_days, (int, float))) or pentest_days > 365 or (isinstance(overdue_crit, (int, float)) and overdue_crit > 0):
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-COMP-004"],
                    resource="compliance:pentest-vuln-sla",
                    message=f"Pentest age ({pentest_days}d) or overdue Critical CVEs ({overdue_crit}) violates SLA.",
                    artifact_uri=artifact_uri,
                    evidence={"days_since_pentest": pentest_days, "overdue_critical_cves": overdue_crit},
                )
            )

    # ENT-COMP-005: HIPAA BAA & ePHI encryption evidence
    hipaa = data.get("hipaa_evidence", {})
    if isinstance(hipaa, dict):
        baa = bool(hipaa.get("baa_executed", False))
        enc_rest = bool(hipaa.get("ephi_aes256_at_rest_verified", False))
        enc_transit = bool(hipaa.get("ephi_tls13_in_transit_verified", False))
        if not (baa and enc_rest and enc_transit):
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-COMP-005"],
                    resource="compliance:hipaa-ephi",
                    message=f"HIPAA evidence incomplete (baa={baa}, aes256={enc_rest}, tls13={enc_transit}).",
                    artifact_uri=artifact_uri,
                    evidence={"baa_executed": baa, "ephi_aes256_at_rest_verified": enc_rest, "ephi_tls13_in_transit_verified": enc_transit},
                )
            )

    # ENT-COMP-006: PCI-DSS 4.0 CDE segmentation & quarterly ASV scan
    pci = data.get("pci_dss_4_0", {})
    if isinstance(pci, dict):
        cde_seg = bool(pci.get("cde_segmentation_verified", False))
        asv_pass = bool(pci.get("quarterly_asv_scan_passed", False))
        asv_days = pci.get("days_since_asv_scan", 999)
        if (not cde_seg) or (not asv_pass) or (not isinstance(asv_days, (int, float))) or asv_days > 90:
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-COMP-006"],
                    resource="compliance:pci-dss-4-0",
                    message=f"PCI-DSS 4.0 evidence failed (cde_seg={cde_seg}, asv_pass={asv_pass}, asv_days={asv_days}).",
                    artifact_uri=artifact_uri,
                    evidence={"cde_segmentation_verified": cde_seg, "quarterly_asv_scan_passed": asv_pass, "days_since_asv_scan": asv_days},
                )
            )

    # ENT-COMP-007: EU AI Act Art. 9/12/14/15 conformity package
    eu = data.get("eu_ai_act_package", {})
    if isinstance(eu, dict):
        art9 = bool(eu.get("art9_risk_management", False))
        art12 = bool(eu.get("art12_record_keeping", False))
        art14 = bool(eu.get("art14_human_oversight", False))
        art15 = bool(eu.get("art15_robustness_cybersecurity", False))
        if not (art9 and art12 and art14 and art15):
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-COMP-007"],
                    resource="compliance:eu-ai-act-conformity",
                    message=f"EU AI Act package incomplete (Art9={art9}, Art12={art12}, Art14={art14}, Art15={art15}).",
                    artifact_uri=artifact_uri,
                    evidence={"art9_risk_management": art9, "art12_record_keeping": art12, "art14_human_oversight": art14, "art15_robustness_cybersecurity": art15},
                )
            )

    # ENT-COMP-008: DR drill RPO/RTO verification <= 180 days
    dr = data.get("disaster_recovery", {})
    if isinstance(dr, dict):
        dr_days = dr.get("days_since_last_drill", 999)
        rpo_met = bool(dr.get("rpo_sla_met", False))
        rto_met = bool(dr.get("rto_sla_met", False))
        if (not rpo_met) or (not rto_met) or (not isinstance(dr_days, (int, float))) or dr_days > 180:
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-COMP-008"],
                    resource="compliance:dr-rpo-rto",
                    message=f"DR drill evidence non-compliant (days={dr_days}, rpo_met={rpo_met}, rto_met={rto_met}).",
                    artifact_uri=artifact_uri,
                    evidence={"days_since_last_drill": dr_days, "rpo_sla_met": rpo_met, "rto_sla_met": rto_met},
                )
            )

    # ENT-COMP-009: Key rotation 90-day SLA
    kr = data.get("key_rotation", {})
    if isinstance(kr, dict):
        kr_days = kr.get("max_key_age_days", 999)
        auto_rot = bool(kr.get("automated_rotation_verified", False))
        if (not auto_rot) or (not isinstance(kr_days, (int, float))) or kr_days > 90:
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-COMP-009"],
                    resource="compliance:key-rotation-sla",
                    message=f"Key rotation 90-day SLA violated (auto={auto_rot}, max_key_age={kr_days}d).",
                    artifact_uri=artifact_uri,
                    evidence={"automated_rotation_verified": auto_rot, "max_key_age_days": kr_days},
                )
            )

    # ENT-COMP-010: Third-party vendor risk assessment <= 365 days
    tprm = data.get("vendor_risk", {})
    if isinstance(tprm, dict):
        overdue_vendors = tprm.get("overdue_tier1_vendors", 1)
        max_review_age = tprm.get("max_days_since_review", 999)
        if (isinstance(overdue_vendors, (int, float)) and overdue_vendors > 0) or (not isinstance(max_review_age, (int, float))) or max_review_age > 365:
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-COMP-010"],
                    resource="compliance:vendor-tprm",
                    message=f"Vendor TPRM overdue (overdue_vendors={overdue_vendors}, max_age={max_review_age}d).",
                    artifact_uri=artifact_uri,
                    evidence={"overdue_tier1_vendors": overdue_vendors, "max_days_since_review": max_review_age},
                )
            )

    return summarize_domain(DOMAIN_NAME, COMP_RULES, findings)


def get_rules() -> Sequence[RuleSpec]:
    return COMP_RULES


if __name__ == "__main__":
    sys.exit(
        run_domain_cli(
            audit_compliance_evidence,
            "Domain 6: Five-Framework Compliance Evidence Chain Auditor (ENT-COMP-001..010)",
        )
    )
