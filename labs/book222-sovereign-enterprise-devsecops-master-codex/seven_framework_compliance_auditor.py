"""Domain 4 Auditor: Seven-Framework Converged Continuous Compliance Hub covering
EU DORA, EU NIS2, SOC 2 Type II, ISO/IEC 27001:2022, HIPAA Security Rule,
PCI-DSS v4.0, and the EU AI Act.

Implements 12 deterministic rules: SOV-7FW-001 through SOV-7FW-012.
Zero third-party dependencies. Compatible with Python 3.11+.
"""

from __future__ import annotations

from typing import Any

from core_engine import (
    ALL_SEVEN_FRAMEWORKS,
    FW_EU_AI_ACT,
    FW_EU_DORA,
    FW_EU_NIS2,
    FW_HIPAA,
    FW_ISO27001,
    FW_PCI_DSS,
    FW_SOC2,
    Finding,
    FrameworkControl,
    Severity,
)

DOMAIN_NAME = "SEVEN_FRAMEWORK_COMPLIANCE"

MAX_TLPT_AGE_DAYS = 365
MAX_RTO_MINUTES = 240
MAX_RPO_MINUTES = 15
MAX_DORA_INITIAL_NOTICE_HOURS = 4
MAX_NIS2_EARLY_WARNING_HOURS = 24
MAX_NIS2_NOTIFICATION_HOURS = 72
MAX_CRITICAL_CVE_PATCH_HOURS = 72
MIN_AUDIT_RETENTION_DAYS = 365
MAX_ACCESS_REVIEW_AGE_DAYS = 90


def audit_seven_frameworks(config: dict[str, Any]) -> list[Finding]:
    """Audit seven-framework regulatory governance, operational resilience, and evidence integrity."""
    findings: list[Finding] = []
    section = config.get("seven_framework_compliance", config)
    file_path = str(section.get("source_file", "sovereign_compliance_evidence.json"))

    dora = section.get("eu_dora", {})
    nis2 = section.get("eu_nis2", {})
    audit_logs = section.get("immutable_audit_logs", {})
    soc2 = section.get("soc2_type2", {})
    iso27001 = section.get("iso_27001_2022", {})
    hipaa_pci = section.get("hipaa_pci_converged", {})
    eu_ai = section.get("eu_ai_act", {})
    bundle = section.get("unified_evidence_bundle", {})

    # SOV-7FW-001: EU DORA ICT Risk Framework, TLPT & RTO/RPO Resilience
    if dora:
        tlpt_age = int(dora.get("last_tlpt_days_ago", 999))
        rto_min = int(dora.get("critical_service_rto_minutes", 999))
        rpo_min = int(dora.get("critical_service_rpo_minutes", 999))
        board_approved = bool(dora.get("ict_risk_framework_board_approved", False))
        if (
            not board_approved
            or tlpt_age > MAX_TLPT_AGE_DAYS
            or rto_min > MAX_RTO_MINUTES
            or rpo_min > MAX_RPO_MINUTES
        ):
            findings.append(
                Finding(
                    rule_id="SOV-7FW-001",
                    domain=DOMAIN_NAME,
                    title="EU DORA ICT Risk Framework, TLPT Testing, or RTO/RPO SLA Non-Compliant",
                    severity=Severity.HIGH,
                    resource="compliance/eu-dora-resilience",
                    message=(
                        f"EU DORA resilience check failed: board_approved={board_approved}, "
                        f"last_tlpt_days_ago={tlpt_age} (max {MAX_TLPT_AGE_DAYS}), "
                        f"RTO={rto_min}m (max {MAX_RTO_MINUTES}m), RPO={rpo_min}m (max {MAX_RPO_MINUTES}m)."
                    ),
                    remediation=(
                        "Secure annual management-body approval of the DORA ICT Risk Framework, execute "
                        "Threat-Led Penetration Testing (TLPT) <= 365 days, and enforce RTO <= 4h / RPO <= 15m."
                    ),
                    file_path=file_path,
                    line=10,
                    frameworks=(
                        FrameworkControl(FW_EU_DORA, "Art.6/Art.26", "ICT risk management framework and TLPT"),
                        FrameworkControl(FW_ISO27001, "A.5.30", "ICT readiness for business continuity"),
                    ),
                )
            )

        # SOV-7FW-002: EU DORA Third-Party Provider (TPP) Register & Exit Strategy
        roi_maintained = bool(dora.get("tpp_register_of_information_complete", False))
        exit_plan_tested = bool(dora.get("critical_tpp_exit_plan_tested", False))
        concentration_assessed = bool(dora.get("vendor_concentration_risk_assessed", False))
        if not roi_maintained or not exit_plan_tested or not concentration_assessed:
            findings.append(
                Finding(
                    rule_id="SOV-7FW-002",
                    domain=DOMAIN_NAME,
                    title="EU DORA ICT Third-Party Register of Information or Exit Strategy Incomplete",
                    severity=Severity.HIGH,
                    resource="compliance/eu-dora-tpp",
                    message=(
                        f"DORA ICT third-party oversight incomplete: RoI={roi_maintained}, "
                        f"exit_plan_tested={exit_plan_tested}, concentration_risk_assessed={concentration_assessed}."
                    ),
                    remediation=(
                        "Maintain a complete DORA Register of Information (RoI) for all critical cloud/edge "
                        "TPPs, quantify vendor concentration risk, and run annual multi-cloud exit drills."
                    ),
                    file_path=file_path,
                    line=20,
                    frameworks=(
                        FrameworkControl(FW_EU_DORA, "Art.28(3)/Art.28(8)", "TPP Register of Information and exit strategy"),
                        FrameworkControl(FW_ISO27001, "A.5.19", "Information security in supplier relationships"),
                        FrameworkControl(FW_SOC2, "CC9.2", "Vendor and third-party risk management"),
                    ),
                )
            )

        # SOV-7FW-003: EU DORA Major ICT Incident Classification & Reporting SLA
        dora_auto_classify = bool(dora.get("major_incident_classifier_automated", False))
        initial_notice_hrs = int(dora.get("initial_notification_sla_hours", 48))
        if not dora_auto_classify or initial_notice_hrs > MAX_DORA_INITIAL_NOTICE_HOURS:
            findings.append(
                Finding(
                    rule_id="SOV-7FW-003",
                    domain=DOMAIN_NAME,
                    title="EU DORA Major ICT Incident Classification or 4-Hour Notification Pipeline Missing",
                    severity=Severity.CRITICAL,
                    resource="compliance/eu-dora-incident",
                    message=(
                        f"DORA major incident reporting non-compliant: automated_classifier={dora_auto_classify}, "
                        f"initial_notification_sla_hours={initial_notice_hrs} (max {MAX_DORA_INITIAL_NOTICE_HOURS}h)."
                    ),
                    remediation=(
                        "Deploy deterministic major ICT incident materiality scoring and automated regulatory "
                        "reporting pipelines meeting the <= 4h initial notice ceiling after classification."
                    ),
                    file_path=file_path,
                    line=30,
                    frameworks=(
                        FrameworkControl(FW_EU_DORA, "Art.19", "Reporting of major ICT-related incidents"),
                        FrameworkControl(FW_EU_NIS2, "Art.23", "Aligned significant incident notification obligations"),
                    ),
                )
            )

    # SOV-7FW-004 & SOV-7FW-005: EU NIS2 24h Early Warning, 72h Notification & Supply-Chain CVD
    if nis2:
        early_warning_hrs = int(nis2.get("early_warning_sla_hours", 72))
        full_notice_hrs = int(nis2.get("incident_notification_sla_hours", 168))
        csirt_verified = bool(nis2.get("csirt_escalation_runbook_verified", False))

        # SOV-7FW-004: NIS2 24h early warning & 72h notification
        if (
            early_warning_hrs > MAX_NIS2_EARLY_WARNING_HOURS
            or full_notice_hrs > MAX_NIS2_NOTIFICATION_HOURS
            or not csirt_verified
        ):
            findings.append(
                Finding(
                    rule_id="SOV-7FW-004",
                    domain=DOMAIN_NAME,
                    title="EU NIS2 24-Hour Early Warning or CSIRT Escalation Runbook Non-Compliant",
                    severity=Severity.CRITICAL,
                    resource="compliance/eu-nis2-reporting",
                    message=(
                        f"NIS2 reporting SLA gap: early_warning={early_warning_hrs}h (max {MAX_NIS2_EARLY_WARNING_HOURS}h), "
                        f"full_notification={full_notice_hrs}h (max {MAX_NIS2_NOTIFICATION_HOURS}h), "
                        f"csirt_verified={csirt_verified}."
                    ),
                    remediation=(
                        "Establish tested 24-hour CSIRT early-warning and 72-hour incident assessment workflows "
                        "integrated directly with SOAR alerting and SARIF telemetry."
                    ),
                    file_path=file_path,
                    line=40,
                    frameworks=(
                        FrameworkControl(FW_EU_NIS2, "Art.23(4)", "24h early warning and 72h incident notification"),
                        FrameworkControl(FW_EU_DORA, "Art.19", "Harmonized cross-directive incident escalation"),
                    ),
                )
            )

        # SOV-7FW-005: NIS2 Supply-Chain & Coordinated Vulnerability Disclosure (CVD)
        cvd_published = bool(nis2.get("cvd_policy_published", False))
        crit_cve_hours = int(nis2.get("critical_cve_mttr_hours", 240))
        supplier_audit = bool(nis2.get("supply_chain_security_assessment_current", False))
        if not cvd_published or crit_cve_hours > MAX_CRITICAL_CVE_PATCH_HOURS or not supplier_audit:
            findings.append(
                Finding(
                    rule_id="SOV-7FW-005",
                    domain=DOMAIN_NAME,
                    title="EU NIS2 Coordinated Vulnerability Disclosure or 72-Hour Critical CVE SLA Breached",
                    severity=Severity.HIGH,
                    resource="compliance/eu-nis2-supply-chain",
                    message=(
                        f"NIS2 supply-chain hygiene failed: cvd_published={cvd_published}, "
                        f"critical_cve_mttr_hours={crit_cve_hours} (max {MAX_CRITICAL_CVE_PATCH_HOURS}h), "
                        f"supplier_audit={supplier_audit}."
                    ),
                    remediation=(
                        "Publish an RFC 9116 security.txt / CVD policy, enforce <= 72h patching for KEV/critical "
                        "CVEs, and require SLSA provenance from upstream software suppliers."
                    ),
                    file_path=file_path,
                    line=50,
                    frameworks=(
                        FrameworkControl(FW_EU_NIS2, "Art.21(2)(d)/(e)", "Supply-chain security and vulnerability handling"),
                        FrameworkControl(FW_ISO27001, "A.8.8", "Management of technical vulnerabilities"),
                        FrameworkControl(FW_PCI_DSS, "Req.6.3.3", "Timely critical security patch remediation"),
                    ),
                )
            )

    # SOV-7FW-006: Sovereign Data Residency & Immutable WORM Hash-Chained Audit Logs
    if audit_logs:
        retention_days = int(audit_logs.get("retention_days", 30))
        worm_lock = bool(audit_logs.get("worm_immutability_lock", False))
        hash_chain = bool(audit_logs.get("sha256_hash_chain_verified", False))
        residency_enforced = bool(audit_logs.get("sovereign_residency_enforced", False))
        if (
            retention_days < MIN_AUDIT_RETENTION_DAYS
            or not worm_lock
            or not hash_chain
            or not residency_enforced
        ):
            findings.append(
                Finding(
                    rule_id="SOV-7FW-006",
                    domain=DOMAIN_NAME,
                    title="Mutable Audit Logs, Short Retention (< 365d), or Sovereign Residency Violation",
                    severity=Severity.CRITICAL,
                    resource="compliance/immutable-audit-vault",
                    message=(
                        f"Audit vault failed immutability/sovereignty checks: retention_days={retention_days} "
                        f"(min {MIN_AUDIT_RETENTION_DAYS}), worm_lock={worm_lock}, hash_chain={hash_chain}, "
                        f"residency_enforced={residency_enforced}."
                    ),
                    remediation=(
                        "Store security and compliance logs in WORM-locked sovereign vaults for >= 365 days "
                        "with continuous SHA-256 hash-chain tamper verification."
                    ),
                    file_path=file_path,
                    line=60,
                    frameworks=(
                        FrameworkControl(FW_SOC2, "CC7.2", "Tamper-evident audit log retention and monitoring"),
                        FrameworkControl(FW_PCI_DSS, "Req.10.5.1", "Retain immutable audit logs for at least 12 months"),
                        FrameworkControl(FW_HIPAA, "164.312(b)", "Audit controls and log integrity"),
                        FrameworkControl(FW_EU_DORA, "Art.10", "Forensic audit trail preservation"),
                        FrameworkControl(FW_ISO27001, "A.8.15", "Protection of log information against tampering"),
                    ),
                )
            )

    # SOV-7FW-007: SOC 2 Type II Continuous Control Monitoring (CC6/CC7/CC8)
    if soc2:
        access_review_days = int(soc2.get("last_privileged_access_review_days_ago", 180))
        change_traceability = bool(soc2.get("ci_pr_approval_traceability_100pct", False))
        drift_detection = bool(soc2.get("continuous_control_monitoring_enabled", False))
        if access_review_days > MAX_ACCESS_REVIEW_AGE_DAYS or not change_traceability or not drift_detection:
            findings.append(
                Finding(
                    rule_id="SOV-7FW-007",
                    domain=DOMAIN_NAME,
                    title="SOC 2 Type II Continuous Control Evidence Drift (Access Review or Change Lineage)",
                    severity=Severity.HIGH,
                    resource="compliance/soc2-type2",
                    message=(
                        f"SOC 2 Type II continuous monitoring gap: last_access_review={access_review_days}d "
                        f"(max {MAX_ACCESS_REVIEW_AGE_DAYS}d), change_traceability={change_traceability}, "
                        f"drift_detection={drift_detection}."
                    ),
                    remediation=(
                        "Automate quarterly (<= 90d) privileged access recertifications, enforce 100% PR-to-deploy "
                        "cryptographic lineage, and continuously collect CC6/CC7/CC8 telemetry."
                    ),
                    file_path=file_path,
                    line=70,
                    frameworks=(
                        FrameworkControl(FW_SOC2, "CC6.2/CC8.1", "Access recertification and authorized change lineage"),
                        FrameworkControl(FW_ISO27001, "A.5.18", "Periodic review of user access rights"),
                    ),
                )
            )

    # SOV-7FW-008: ISO/IEC 27001:2022 Statement of Applicability (SoA) & Internal Audit Currency
    if iso27001:
        soa_complete = bool(iso27001.get("statement_of_applicability_2022_complete", False))
        annex_a8_mapped = bool(iso27001.get("annex_a8_controls_automated", False))
        internal_audit_days = int(iso27001.get("last_internal_audit_days_ago", 500))
        if not soa_complete or not annex_a8_mapped or internal_audit_days > MAX_TLPT_AGE_DAYS:
            findings.append(
                Finding(
                    rule_id="SOV-7FW-008",
                    domain=DOMAIN_NAME,
                    title="ISO/IEC 27001:2022 Statement of Applicability or Annual ISMS Audit Overdue",
                    severity=Severity.MEDIUM,
                    resource="compliance/iso-27001-2022",
                    message=(
                        f"ISO/IEC 27001:2022 ISMS gap: soa_complete={soa_complete}, "
                        f"annex_a8_automated={annex_a8_mapped}, last_internal_audit={internal_audit_days}d."
                    ),
                    remediation=(
                        "Maintain a complete 2022-aligned Statement of Applicability mapping all 93 Annex A "
                        "controls to automated evidence feeds and complete ISMS internal audits <= 365 days."
                    ),
                    file_path=file_path,
                    line=80,
                    frameworks=(
                        FrameworkControl(FW_ISO27001, "Clause 6.1.3/9.2", "Statement of Applicability and internal ISMS audit"),
                        FrameworkControl(FW_SOC2, "CC4.1", "Ongoing monitoring evaluations"),
                    ),
                )
            )

    # SOV-7FW-009: HIPAA Security Rule & PCI-DSS 4.0 Converged Safeguards
    if hipaa_pci:
        processes_phi = bool(hipaa_pci.get("processes_ephi", False))
        baa_executed = bool(hipaa_pci.get("hipaa_baa_executed_all_subprocessors", False))
        processes_pan = bool(hipaa_pci.get("processes_cardholder_data", False))
        pci_script_integrity = bool(hipaa_pci.get("pci_4_0_req_6_4_3_11_6_1_enforced", False))
        pci_tra_complete = bool(hipaa_pci.get("pci_4_0_req_12_3_1_targeted_risk_analysis", False))

        hipaa_fail = processes_phi and not baa_executed
        pci_fail = processes_pan and (not pci_script_integrity or not pci_tra_complete)
        if hipaa_fail or pci_fail:
            findings.append(
                Finding(
                    rule_id="SOV-7FW-009",
                    domain=DOMAIN_NAME,
                    title="HIPAA BAA or PCI-DSS v4.0 Client-Side Script Integrity & TRA Controls Missing",
                    severity=Severity.CRITICAL,
                    resource="compliance/hipaa-pci-converged",
                    message=(
                        f"Regulated data control breach: hipaa_fail={hipaa_fail} (BAA={baa_executed}), "
                        f"pci_fail={pci_fail} (Req 6.4.3/11.6.1={pci_script_integrity}, Req 12.3.1 TRA={pci_tra_complete})."
                    ),
                    remediation=(
                        "Execute signed HIPAA BAAs with every ePHI subprocessor; for PCI-DSS v4.0 enforce "
                        "payment-page SRI/CSP script integrity (Req 6.4.3 & 11.6.1) and annual Targeted Risk Analyses."
                    ),
                    file_path=file_path,
                    line=90,
                    frameworks=(
                        FrameworkControl(FW_HIPAA, "164.308(b)(1)", "Business Associate Contracts and ePHI safeguards"),
                        FrameworkControl(FW_PCI_DSS, "Req.6.4.3/11.6.1/12.3.1", "Payment script integrity and targeted risk analysis"),
                    ),
                )
            )

    # SOV-7FW-010 & SOV-7FW-011: EU AI Act High-Risk AI Governance
    if eu_ai:
        has_high_risk_ai = bool(eu_ai.get("deploys_high_risk_ai_systems", False))
        annex_iv_docs = bool(eu_ai.get("annex_iv_technical_documentation_complete", False))
        art9_risk_mgmt = bool(eu_ai.get("art9_risk_management_system_active", False))
        art12_auto_logging = bool(eu_ai.get("art12_automatic_event_logging_enabled", False))
        art14_human_oversight = bool(eu_ai.get("art14_human_oversight_kill_switch_enabled", False))
        dataset_lineage = bool(eu_ai.get("art10_dataset_lineage_and_bias_audited", False))

        # SOV-7FW-010: Annex IV Tech Docs & Art. 9 Risk Management
        if has_high_risk_ai and (not annex_iv_docs or not art9_risk_mgmt):
            findings.append(
                Finding(
                    rule_id="SOV-7FW-010",
                    domain=DOMAIN_NAME,
                    title="EU AI Act High-Risk AI Technical Documentation (Annex IV) or Risk System Missing",
                    severity=Severity.CRITICAL,
                    resource="compliance/eu-ai-act-risk-docs",
                    message=(
                        f"High-risk AI deployment missing mandatory EU AI Act controls: "
                        f"annex_iv_docs={annex_iv_docs}, art9_risk_management={art9_risk_mgmt}."
                    ),
                    remediation=(
                        "Publish version-controlled EU AI Act Annex IV technical documentation and operate a "
                        "continuous Article 9 Risk Management System tied to model registry promotion gates."
                    ),
                    file_path=file_path,
                    line=100,
                    frameworks=(
                        FrameworkControl(FW_EU_AI_ACT, "Art.9/Art.11/Annex IV", "High-risk AI risk management and technical documentation"),
                        FrameworkControl(FW_ISO27001, "A.5.31", "Legal, statutory, regulatory and contractual requirements"),
                    ),
                )
            )

        # SOV-7FW-011: Art. 12 Auto Logging, Art. 14 Human Oversight & Art. 10 Data Lineage
        if has_high_risk_ai and (not art12_auto_logging or not art14_human_oversight or not dataset_lineage):
            findings.append(
                Finding(
                    rule_id="SOV-7FW-011",
                    domain=DOMAIN_NAME,
                    title="EU AI Act Human Oversight (Art. 14), Automatic Logging (Art. 12), or Data Lineage Gap",
                    severity=Severity.HIGH,
                    resource="compliance/eu-ai-act-oversight",
                    message=(
                        f"High-risk AI operational safeguards incomplete: art12_logging={art12_auto_logging}, "
                        f"art14_human_oversight={art14_human_oversight}, art10_dataset_lineage={dataset_lineage}."
                    ),
                    remediation=(
                        "Enable immutable Article 12 inference/decision logging, implement human-in-the-loop "
                        "override kill switches (Art. 14), and certify Article 10 dataset provenance/bias audits."
                    ),
                    file_path=file_path,
                    line=110,
                    frameworks=(
                        FrameworkControl(FW_EU_AI_ACT, "Art.10/Art.12/Art.14", "Data governance, automatic logging, and human oversight"),
                        FrameworkControl(FW_EU_DORA, "Art.10", "Continuous automated telemetry for critical AI services"),
                        FrameworkControl(FW_SOC2, "CC7.2", "Operational monitoring and manual intervention capability"),
                    ),
                )
            )

    # SOV-7FW-012: Seven-Framework Unified Evidence Bundle Integrity & SARIF Crosswalk Attestation
    if bundle:
        signed = bool(bundle.get("cryptographically_signed", False))
        sarif_enabled = bool(bundle.get("sarif_2_1_0_export_enabled", False))
        mapped_fws = {str(f) for f in bundle.get("mapped_frameworks", [])}
        missing_fws = sorted(set(ALL_SEVEN_FRAMEWORKS) - mapped_fws)
        if not signed or not sarif_enabled or missing_fws:
            findings.append(
                Finding(
                    rule_id="SOV-7FW-012",
                    domain=DOMAIN_NAME,
                    title="Seven-Framework Unified SARIF 2.1.0 Evidence Bundle Unsigned or Incomplete",
                    severity=Severity.HIGH,
                    resource="compliance/unified-sarif-bundle",
                    message=(
                        f"Unified compliance bundle incomplete: signed={signed}, sarif_2_1_0={sarif_enabled}, "
                        f"unmapped_frameworks={missing_fws}."
                    ),
                    remediation=(
                        "Map all seven regulated frameworks (EU DORA, EU NIS2, SOC 2 Type II, ISO 27001:2022, "
                        "HIPAA, PCI-DSS 4.0, EU AI Act) into a signed OASIS SARIF 2.1.0 evidence vault."
                    ),
                    file_path=file_path,
                    line=120,
                    frameworks=tuple(
                        FrameworkControl(fw, "UNIFIED-CROSSWALK", "Converged SARIF 2.1.0 audit bundle integrity")
                        for fw in ALL_SEVEN_FRAMEWORKS
                    ),
                )
            )

    return findings
