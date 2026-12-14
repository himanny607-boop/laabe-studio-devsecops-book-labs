#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 347 Companion Lab (Lab #126) -- EU AI Act, NIST AI RMF & ISO 42001 Compliance Auditor
18 deterministic compliance-as-code rules (AICP001-AICP018) with OASIS SARIF 2.1.0 export.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
PROHIBITED_PRACTICES = frozenset({
    "subliminal_manipulation",
    "vulnerability_exploitation",
    "social_scoring",
    "untargeted_facial_scraping",
    "workplace_emotion_inference",
    "biometric_categorization_sensitive",
    "predictive_policing_profiling_only",
    "realtime_remote_biometric_public_unexempted",
})
HIGH_RISK_DOMAINS = frozenset({
    "biometrics",
    "critical_infrastructure",
    "education_vocational",
    "employment_hr",
    "essential_private_public_services",
    "credit_scoring",
    "insurance_risk_pricing",
    "law_enforcement",
    "migration_asylum_border",
    "justice_democratic_processes",
    "medical_device_safety_component",
})
REQUIRED_NIST_FUNCTIONS = frozenset({"GOVERN", "MAP", "MEASURE", "MANAGE"})
REQUIRED_ISO42001_CLAUSES = frozenset({
    "A.2_policies",
    "A.3_internal_org",
    "A.4_resources",
    "A.5_impact_assessment",
    "A.6_lifecycle",
    "A.7_data",
    "A.8_information_interested_parties",
    "A.9_use_of_ai",
    "A.10_third_party",
})


@dataclass(frozen=True)
class ComplianceRule:
    rule_id: str
    title: str
    severity: str
    eu_ai_act_ref: str
    nist_rmf_ref: str
    iso42001_ref: str
    remediation: str


RULE_CATALOG: Dict[str, ComplianceRule] = {
    "AICP001": ComplianceRule(
        "AICP001", "EU AI Act Art. 5 Prohibited AI Practice Ban", "CRITICAL",
        "EU AI Act Art. 5", "GOVERN 1.1", "ISO 42001 Cl. 4.2 / A.2.2",
        "Decommission prohibited AI practices immediately before deployment.",
    ),
    "AICP002": ComplianceRule(
        "AICP002", "High-Risk AI Classification & FRIA Completeness", "CRITICAL",
        "EU AI Act Art. 6, Art. 27, Annex III", "MAP 1.1 / MAP 5.1", "ISO 42001 A.5.2",
        "Classify Annex III systems as high_risk and complete Fundamental Rights Impact Assessment.",
    ),
    "AICP003": ComplianceRule(
        "AICP003", "Continuous Lifecycle Risk Management System", "HIGH",
        "EU AI Act Art. 9", "GOVERN 1.3 / MANAGE 1.1", "ISO 42001 Cl. 6.1.2",
        "Maintain an active iterative risk register reviewed at least every 90 days.",
    ),
    "AICP004": ComplianceRule(
        "AICP004", "Training Data Governance, Lineage & Bias Testing", "HIGH",
        "EU AI Act Art. 10", "MEASURE 2.11 / MAP 2.3", "ISO 42001 A.7.2 / A.7.4",
        "Enforce cryptographic dataset lineage, PII minimization, and subgroup bias thresholds <= 0.05.",
    ),
    "AICP005": ComplianceRule(
        "AICP005", "Annex IV Technical Documentation & Model Card Completeness", "HIGH",
        "EU AI Act Art. 11, Annex IV", "MAP 1.6 / GOVERN 1.4", "ISO 42001 A.6.2.4",
        "Publish complete Annex IV technical dossier with SHA-256 artifact digest and intended purpose.",
    ),
    "AICP006": ComplianceRule(
        "AICP006", "Automatic Event Logging & 180-Day Minimum Retention", "HIGH",
        "EU AI Act Art. 12, Art. 19", "MEASURE 2.8 / MANAGE 4.1", "ISO 42001 A.6.2.8",
        "Enable automated inference/decision audit logging with tamper-evident retention >= 180 days.",
    ),
    "AICP007": ComplianceRule(
        "AICP007", "Transparency & Deployer Instructions for Use", "MEDIUM",
        "EU AI Act Art. 13", "MAP 3.4 / GOVERN 4.2", "ISO 42001 A.8.2",
        "Deliver clear deployer instructions specifying capabilities, limitations, and oversight controls.",
    ),
    "AICP008": ComplianceRule(
        "AICP008", "Human Oversight, Override & Kill-Switch SLA", "CRITICAL",
        "EU AI Act Art. 14", "GOVERN 3.2 / MANAGE 2.4", "ISO 42001 A.9.3",
        "Enforce human-in-the-loop override capability with verified kill-switch SLA <= 60 seconds.",
    ),
    "AICP009": ComplianceRule(
        "AICP009", "Accuracy, Robustness & Adversarial Cybersecurity Thresholds", "HIGH",
        "EU AI Act Art. 15", "MEASURE 2.5 / MEASURE 2.7", "ISO 42001 A.6.2.5",
        "Verify benchmark accuracy, adversarial red-team pass rate >= 0.95, and prompt/poisoning defenses.",
    ),
    "AICP010": ComplianceRule(
        "AICP010", "Synthetic Content Watermarking & Art. 50 Disclosure", "MEDIUM",
        "EU AI Act Art. 50", "GOVERN 4.1 / MAP 3.5", "ISO 42001 A.8.3",
        "Embed C2PA/cryptographic provenance watermarks and user-facing AI interaction notices.",
    ),
    "AICP011": ComplianceRule(
        "AICP011", "GPAI Model Technical Dossier, Copyright & Systemic Risk Gate", "HIGH",
        "EU AI Act Art. 51, Art. 53, Art. 55", "MAP 2.2 / MEASURE 2.6", "ISO 42001 A.6.2.2",
        "Publish training summary, copyright opt-out compliance, and systemic-risk red-teaming when >= 1e25 FLOPs.",
    ),
    "AICP012": ComplianceRule(
        "AICP012", "Post-Market Monitoring & Serious Incident Reporting SLA", "HIGH",
        "EU AI Act Art. 72, Art. 73", "MANAGE 4.1 / MANAGE 4.2", "ISO 42001 Cl. 9.1 / Cl. 10.2",
        "Operate continuous drift telemetry and incident notification SLA <= 15 days (<= 2 days critical).",
    ),
    "AICP013": ComplianceRule(
        "AICP013", "NIST AI RMF 1.0 Four-Function Lifecycle Coverage", "HIGH",
        "EU AI Act Art. 17 QMS Alignment", "GOVERN / MAP / MEASURE / MANAGE", "ISO 42001 Cl. 4-10",
        "Verify active controls and owners across all four NIST AI RMF functions (GOVERN, MAP, MEASURE, MANAGE).",
    ),
    "AICP014": ComplianceRule(
        "AICP014", "ISO/IEC 42001:2023 AIMS Statement of Applicability (SoA)", "HIGH",
        "EU AI Act Art. 17 QMS", "GOVERN 1.2 / GOVERN 1.7", "ISO 42001 Cl. 6.1.3 / Annex A",
        "Maintain signed Statement of Applicability covering Annex A.2 through A.10 with annual internal audit.",
    ),
    "AICP015": ComplianceRule(
        "AICP015", "Third-Party AI Supply Chain & Vendor Attestation", "MEDIUM",
        "EU AI Act Art. 25, Art. 28", "GOVERN 6.1 / GOVERN 6.2", "ISO 42001 A.10.2 / A.10.3",
        "Require signed supplier conformity attestations, SBOM/AI-BOM hashes, and DPA clauses for all external models.",
    ),
    "AICP016": ComplianceRule(
        "AICP016", "EU Database Registration & Conformity Assessment Sign-Off", "HIGH",
        "EU AI Act Art. 43, Art. 47, Art. 49", "GOVERN 1.4 / GOVERN 2.2", "ISO 42001 Cl. 9.3",
        "Record EU declaration of conformity, CE marking readiness, and EU public database registration ID.",
    ),
    "AICP017": ComplianceRule(
        "AICP017", "Cryptographic Evidence Integrity & Secret-Free Audit Trail", "HIGH",
        "EU AI Act Art. 12, Art. 18", "MEASURE 2.8 / GOVERN 1.6", "ISO 42001 Cl. 7.5",
        "Sign evidence bundles with HMAC-SHA256 / SHA-256 digests and strip raw secrets/PII from logs.",
    ),
    "AICP018": ComplianceRule(
        "AICP018", "AI Literacy, Role Accountability & Annual Board Review", "MEDIUM",
        "EU AI Act Art. 4", "GOVERN 2.1 / GOVERN 2.3", "ISO 42001 Cl. 5.3 / Cl. 7.2",
        "Track staff AI literacy completion >= 95%, named AI Compliance Officer, and management review <= 365 days.",
    ),
}


@dataclass
class AuditFinding:
    rule_id: str
    severity: str
    message: str
    path: str
    eu_ai_act_ref: str
    nist_rmf_ref: str
    iso42001_ref: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "path": self.path,
            "eu_ai_act_ref": self.eu_ai_act_ref,
            "nist_rmf_ref": self.nist_rmf_ref,
            "iso42001_ref": self.iso42001_ref,
            "remediation": self.remediation,
        }


@dataclass
class AuditReport:
    system_id: str
    findings: List[AuditFinding] = field(default_factory=list)
    passed_rules: List[str] = field(default_factory=list)
    score: int = 100

    @property
    def compliant(self) -> bool:
        return len(self.findings) == 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "system_id": self.system_id,
            "compliant": self.compliant,
            "score": self.score,
            "finding_count": len(self.findings),
            "passed_count": len(self.passed_rules),
            "findings": [f.to_dict() for f in self.findings],
            "passed_rules": list(self.passed_rules),
        }

    def to_sarif(self) -> Dict[str, Any]:
        sev_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
        rules_sarif = []
        for rid, rule in sorted(RULE_CATALOG.items()):
            rules_sarif.append({
                "id": rid,
                "name": rule.title,
                "shortDescription": {"text": rule.title},
                "help": {"text": rule.remediation},
                "properties": {
                    "severity": rule.severity,
                    "eu_ai_act": rule.eu_ai_act_ref,
                    "nist_ai_rmf": rule.nist_rmf_ref,
                    "iso_42001": rule.iso42001_ref,
                },
            })
        results = []
        for f in self.findings:
            results.append({
                "ruleId": f.rule_id,
                "level": sev_map.get(f.severity, "warning"),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.path},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "severity": f.severity,
                    "eu_ai_act": f.eu_ai_act_ref,
                    "nist_ai_rmf": f.nist_rmf_ref,
                    "iso_42001": f.iso42001_ref,
                },
            })
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "laabe-ai-compliance-auditor",
                            "version": "2027.1.0",
                            "informationUri": "https://laabe-studio.pages.dev/",
                            "rules": rules_sarif,
                        }
                    },
                    "results": results,
                }
            ],
        }


def build_hardened_reference_policy() -> Dict[str, Any]:
    """Return a 100% compliant 2027 reference AI governance manifest passing AICP001-AICP018."""
    return {
        "system_id": "fin-credit-underwriting-ai-2027",
        "organization": "QuanTong Master Financial Services EU GmbH",
        "domain": "credit_scoring",
        "risk_tier": "high_risk",
        "prohibited_practices_detected": [],
        "fria_completed": True,
        "fria_review_age_days": 30,
        "risk_management": {
            "active_register": True,
            "continuous_lifecycle": True,
            "last_review_days_ago": 21,
            "residual_risk_accepted_by": "Chief AI Risk Officer",
        },
        "data_governance": {
            "dataset_lineage_sha256": "a" * 64,
            "pii_minimized": True,
            "bias_audit_completed": True,
            "max_subgroup_disparity": 0.024,
            "representativeness_verified": True,
        },
        "technical_documentation": {
            "annex_iv_complete": True,
            "model_card_present": True,
            "intended_purpose_defined": True,
            "model_artifact_sha256": "b" * 64,
            "version": "2027.4.1",
        },
        "logging": {
            "automatic_event_logging": True,
            "retention_days": 365,
            "tamper_evident": True,
            "clock_sync_ntp": True,
        },
        "transparency": {
            "deployer_instructions_published": True,
            "known_limitations_documented": True,
            "user_ai_disclosure_banner": True,
        },
        "human_oversight": {
            "hitl_override_enabled": True,
            "automation_bias_safeguards": True,
            "kill_switch_verified": True,
            "kill_switch_sla_seconds": 15,
        },
        "robustness_cybersecurity": {
            "accuracy_score": 0.94,
            "accuracy_min_threshold": 0.90,
            "adversarial_redteam_pass_rate": 0.98,
            "data_poisoning_controls": True,
            "prompt_injection_shield": True,
        },
        "synthetic_content": {
            "generates_synthetic_media_or_text": True,
            "c2pa_watermark_enabled": True,
            "machine_readable_marking": True,
            "disclosure_shown": True,
        },
        "gpai": {
            "is_gpai": True,
            "training_compute_flops": 2.5e25,
            "training_data_summary_published": True,
            "copyright_opt_out_policy": True,
            "systemic_risk_redteam_completed": True,
            "eu_ai_office_notified": True,
        },
        "post_market_monitoring": {
            "drift_telemetry_enabled": True,
            "serious_incident_sla_days": 10,
            "critical_infra_incident_sla_days": 2,
            "corrective_action_playbook": True,
        },
        "nist_ai_rmf": {
            "active_functions": ["GOVERN", "MAP", "MEASURE", "MANAGE"],
            "function_owners": {
                "GOVERN": "VP AI Governance",
                "MAP": "Lead ML Architect",
                "MEASURE": "Head of AI Validation",
                "MANAGE": "Director of ML SRE",
            },
            "playbook_profile_version": "NIST-AI-RMF-1.0-2027",
        },
        "iso_42001": {
            "aims_certified_or_ready": True,
            "soa_signed": True,
            "covered_controls": sorted(REQUIRED_ISO42001_CLAUSES),
            "internal_audit_age_days": 60,
        },
        "supply_chain": {
            "vendors": [
                {
                    "name": "eu-sovereign-llm-provider",
                    "conformity_attested": True,
                    "aibom_sha256": "c" * 64,
                    "dpa_signed": True,
                },
                {
                    "name": "vector-store-cloud-eu",
                    "conformity_attested": True,
                    "aibom_sha256": "d" * 64,
                    "dpa_signed": True,
                },
            ]
        },
        "conformity_registration": {
            "assessment_completed": True,
            "eu_declaration_signed": True,
            "ce_marking_ready": True,
            "eu_database_registration_id": "EU-AI-DB-2027-0049182",
        },
        "evidence_integrity": {
            "hmac_signed_bundle": True,
            "evidence_root_sha256": "e" * 64,
            "pii_redaction_enforced": True,
            "raw_secrets_in_logs": False,
        },
        "governance_literacy": {
            "ai_literacy_completion_pct": 98.5,
            "named_compliance_officer": "Dr. Elena Weber, CIPP/E",
            "board_review_age_days": 90,
        },
    }


def clone_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    return copy.deepcopy(policy)


def _add_finding(findings: List[AuditFinding], rule_id: str, msg: str, path: str) -> None:
    rule = RULE_CATALOG[rule_id]
    findings.append(
        AuditFinding(
            rule_id=rule_id,
            severity=rule.severity,
            message=msg,
            path=path,
            eu_ai_act_ref=rule.eu_ai_act_ref,
            nist_rmf_ref=rule.nist_rmf_ref,
            iso42001_ref=rule.iso42001_ref,
            remediation=rule.remediation,
        )
    )


def audit_ai_compliance_policy(policy: Dict[str, Any]) -> AuditReport:
    """Execute all 18 deterministic compliance rules (AICP001-AICP018)."""
    system_id = str(policy.get("system_id", "unknown-ai-system"))
    findings: List[AuditFinding] = []
    failed_ids = set()

    def fail(rid: str, msg: str, path: str) -> None:
        failed_ids.add(rid)
        _add_finding(findings, rid, msg, path)

    # AICP001: Art. 5 prohibited practices
    prohibited = [p for p in policy.get("prohibited_practices_detected", []) if p in PROHIBITED_PRACTICES]
    if prohibited:
        fail("AICP001", f"Prohibited EU AI Act Art. 5 practice(s) detected: {', '.join(sorted(prohibited))}", "policy.prohibited_practices_detected")

    # AICP002: High-risk classification & FRIA
    domain = str(policy.get("domain", ""))
    risk_tier = str(policy.get("risk_tier", ""))
    if domain in HIGH_RISK_DOMAINS:
        if risk_tier != "high_risk":
            fail("AICP002", f"Annex III domain '{domain}' must be classified as 'high_risk' (got '{risk_tier}')", "policy.risk_tier")
        elif not policy.get("fria_completed", False) or int(policy.get("fria_review_age_days", 999)) > 365:
            fail("AICP002", "High-risk AI system missing current Fundamental Rights Impact Assessment (<=365 days)", "policy.fria_completed")

    # AICP003: Art. 9 continuous risk management
    rm = policy.get("risk_management", {})
    if not (rm.get("active_register") and rm.get("continuous_lifecycle") and int(rm.get("last_review_days_ago", 999)) <= 90 and str(rm.get("residual_risk_accepted_by", "")).strip()):
        fail("AICP003", "Risk management system must be active, continuous, reviewed <=90 days, with executive risk acceptance", "policy.risk_management")

    # AICP004: Art. 10 data governance & bias
    dg = policy.get("data_governance", {})
    lineage = str(dg.get("dataset_lineage_sha256", ""))
    if not (HEX64_RE.match(lineage) and dg.get("pii_minimized") and dg.get("bias_audit_completed") and dg.get("representativeness_verified") and float(dg.get("max_subgroup_disparity", 1.0)) <= 0.05):
        fail("AICP004", "Data governance failed: require 64-hex lineage digest, PII minimization, representativeness, and bias disparity <= 0.05", "policy.data_governance")

    # AICP005: Art. 11 Annex IV technical documentation
    td = policy.get("technical_documentation", {})
    art_hash = str(td.get("model_artifact_sha256", ""))
    if not (td.get("annex_iv_complete") and td.get("model_card_present") and td.get("intended_purpose_defined") and HEX64_RE.match(art_hash)):
        fail("AICP005", "Incomplete Annex IV technical documentation or missing 64-hex model artifact SHA-256", "policy.technical_documentation")

    # AICP006: Art. 12 logging & retention >= 180 days
    lg = policy.get("logging", {})
    if not (lg.get("automatic_event_logging") and lg.get("tamper_evident") and lg.get("clock_sync_ntp") and int(lg.get("retention_days", 0)) >= 180):
        fail("AICP006", "Automatic event logging requires tamper-evident storage, NTP sync, and >=180 days retention", "policy.logging")

    # AICP007: Art. 13 transparency
    tr = policy.get("transparency", {})
    if not (tr.get("deployer_instructions_published") and tr.get("known_limitations_documented") and tr.get("user_ai_disclosure_banner")):
        fail("AICP007", "Deployer instructions, known limitations, and user AI disclosure banner are mandatory", "policy.transparency")

    # AICP008: Art. 14 human oversight & kill switch
    ho = policy.get("human_oversight", {})
    if not (ho.get("hitl_override_enabled") and ho.get("automation_bias_safeguards") and ho.get("kill_switch_verified") and 0 < int(ho.get("kill_switch_sla_seconds", 999)) <= 60):
        fail("AICP008", "Human oversight requires HITL override, automation bias safeguards, and verified kill-switch SLA <= 60s", "policy.human_oversight")

    # AICP009: Art. 15 accuracy, robustness & cybersecurity
    rc = policy.get("robustness_cybersecurity", {})
    acc = float(rc.get("accuracy_score", 0.0))
    acc_min = float(rc.get("accuracy_min_threshold", 0.90))
    redteam = float(rc.get("adversarial_redteam_pass_rate", 0.0))
    if not (acc >= acc_min and redteam >= 0.95 and rc.get("data_poisoning_controls") and rc.get("prompt_injection_shield")):
        fail("AICP009", "Robustness/cybersecurity below threshold: require accuracy >= threshold, red-team >= 0.95, poisoning & prompt shields", "policy.robustness_cybersecurity")

    # AICP010: Art. 50 synthetic content watermarking
    sc = policy.get("synthetic_content", {})
    if sc.get("generates_synthetic_media_or_text", False):
        if not (sc.get("c2pa_watermark_enabled") and sc.get("machine_readable_marking") and sc.get("disclosure_shown")):
            fail("AICP010", "Synthetic output requires C2PA/cryptographic watermark, machine-readable marking, and disclosure", "policy.synthetic_content")

    # AICP011: Art. 51/53/55 GPAI & systemic risk
    gp = policy.get("gpai", {})
    if gp.get("is_gpai", False):
        flops = float(gp.get("training_compute_flops", 0.0))
        base_ok = bool(gp.get("training_data_summary_published") and gp.get("copyright_opt_out_policy"))
        sys_ok = True if flops < 1e25 else bool(gp.get("systemic_risk_redteam_completed") and gp.get("eu_ai_office_notified"))
        if not (base_ok and sys_ok):
            fail("AICP011", "GPAI compliance requires training summary, copyright opt-out, and systemic-risk red-team + EU AI Office notice when >= 1e25 FLOPs", "policy.gpai")

    # AICP012: Art. 72/73 post-market monitoring & incident reporting
    pm = policy.get("post_market_monitoring", {})
    if not (pm.get("drift_telemetry_enabled") and pm.get("corrective_action_playbook") and 0 < int(pm.get("serious_incident_sla_days", 99)) <= 15 and 0 < int(pm.get("critical_infra_incident_sla_days", 99)) <= 2):
        fail("AICP012", "Post-market monitoring requires drift telemetry, CAPA playbook, serious incident SLA <= 15d and critical SLA <= 2d", "policy.post_market_monitoring")

    # AICP013: NIST AI RMF 1.0 four-function coverage
    nist = policy.get("nist_ai_rmf", {})
    funcs = set(nist.get("active_functions", []))
    owners = nist.get("function_owners", {})
    owners_ok = all(str(owners.get(fn, "")).strip() for fn in REQUIRED_NIST_FUNCTIONS)
    if not (REQUIRED_NIST_FUNCTIONS.issubset(funcs) and owners_ok):
        fail("AICP013", "NIST AI RMF requires active GOVERN, MAP, MEASURE, MANAGE functions with named owners", "policy.nist_ai_rmf")

    # AICP014: ISO/IEC 42001:2023 AIMS SoA
    iso = policy.get("iso_42001", {})
    covered = set(iso.get("covered_controls", []))
    if not (iso.get("aims_certified_or_ready") and iso.get("soa_signed") and REQUIRED_ISO42001_CLAUSES.issubset(covered) and int(iso.get("internal_audit_age_days", 999)) <= 365):
        fail("AICP014", "ISO/IEC 42001 AIMS requires signed SoA covering Annex A.2-A.10 and internal audit <= 365 days", "policy.iso_42001")

    # AICP015: Third-party AI supply chain
    vendors = policy.get("supply_chain", {}).get("vendors", [])
    if not vendors or any(not (v.get("conformity_attested") and v.get("dpa_signed") and HEX64_RE.match(str(v.get("aibom_sha256", "")))) for v in vendors):
        fail("AICP015", "Every AI supply-chain vendor must provide conformity attestation, signed DPA, and 64-hex AI-BOM SHA-256", "policy.supply_chain.vendors")

    # AICP016: Conformity assessment & EU database registration
    cr = policy.get("conformity_registration", {})
    if risk_tier == "high_risk":
        if not (cr.get("assessment_completed") and cr.get("eu_declaration_signed") and cr.get("ce_marking_ready") and str(cr.get("eu_database_registration_id", "")).startswith("EU-AI-DB-")):
            fail("AICP016", "High-risk AI requires conformity assessment, signed EU declaration, CE marking readiness, and EU-AI-DB-* registration ID", "policy.conformity_registration")

    # AICP017: Cryptographic evidence integrity
    ev = policy.get("evidence_integrity", {})
    if not (ev.get("hmac_signed_bundle") and HEX64_RE.match(str(ev.get("evidence_root_sha256", ""))) and ev.get("pii_redaction_enforced") and not ev.get("raw_secrets_in_logs", False)):
        fail("AICP017", "Evidence bundle must be HMAC-signed with 64-hex root digest, PII redaction enabled, and zero raw secrets in logs", "policy.evidence_integrity")

    # AICP018: AI literacy & board oversight
    gl = policy.get("governance_literacy", {})
    if not (float(gl.get("ai_literacy_completion_pct", 0.0)) >= 95.0 and str(gl.get("named_compliance_officer", "")).strip() and int(gl.get("board_review_age_days", 999)) <= 365):
        fail("AICP018", "Art. 4 AI literacy must be >= 95% with a named Compliance Officer and annual board review <= 365 days", "policy.governance_literacy")

    passed_rules = [rid for rid in sorted(RULE_CATALOG.keys()) if rid not in failed_ids]
    penalty = 0
    for f in findings:
        penalty += {"CRITICAL": 18, "HIGH": 10, "MEDIUM": 5, "LOW": 2}.get(f.severity, 5)
    score = max(0, 100 - penalty)
    return AuditReport(system_id=system_id, findings=findings, passed_rules=passed_rules, score=score)


if __name__ == "__main__":
    ref = build_hardened_reference_policy()
    rep = audit_ai_compliance_policy(ref)
    print(json.dumps(rep.to_dict(), indent=2))
