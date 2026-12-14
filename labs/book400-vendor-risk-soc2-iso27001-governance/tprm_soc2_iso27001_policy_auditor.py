#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 400 🏆 400th Milestone Companion Lab (Lab #153): Enterprise TPRM, SOC2 & ISO 27001 Policy Auditor
18 deterministic rules (TPRM001..TPRM018) with OASIS SARIF 2.1.0 export. Zero third-party deps.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Tuple

RuleSpec = Tuple[str, str, str, Callable[[Dict[str, Any]], bool], str]


def build_hardened_tprm_governance_policy() -> Dict[str, Any]:
    """Return a baseline 2027 TPRM + SOC 2 + ISO 27001 continuous governance policy passing all 18 rules."""
    return {
        "vendor_onboarding_and_contracts": {
            "vendor_risk_tiering_required": True,
            "soc2_or_iso27001_cert_valid": True,
            "dpa_and_scc_verified": True,
            "vendor_breach_sla_hours_max": 24,
            "max_vendor_concentration_pct": 22.0,
            "subprocessor_notice_days_max": 30,
            "tier0_exit_plan_tested": True,
        },
        "access_and_security_controls": {
            "vendor_access_revocation_hours_max": 2.0,
            "vendor_critical_cve_sla_days": 14,
            "ai_vendor_zero_retention_enforced": True,
            "access_recert_days_max": 90,
            "byok_tls13_enforced": True,
            "shadow_vendor_drift_pct_max": 2.0,
        },
        "continuous_evidence_and_audit": {
            "continuous_evidence_freshness_hours": 12,
            "worm_evidence_retention_days_min": 365,
            "residual_risk_reduction_min_pct": 80.0,
            "mandatory_vendor_registry_tags": True,
            "vendor_tabletop_drill_days_max": 90,
        },
    }


def _get(d: Dict[str, Any], section: str, key: str, default: Any = None) -> Any:
    sec = d.get(section)
    if not isinstance(sec, dict):
        return default
    return sec.get(key, default)


RULE_CATALOG: List[RuleSpec] = [
    ("TPRM001", "error", "Mandate inherent risk tiering (Tier-0/1/2) prior to third-party vendor onboarding",
     lambda p: _get(p, "vendor_onboarding_and_contracts", "vendor_risk_tiering_required") is True,
     "Require completed inherent-risk questionnaire and Tier classification before provisioning."),
    ("TPRM002", "error", "Require current SOC 2 Type II or ISO/IEC 27001:2022 attestation for Tier-0/1 vendors",
     lambda p: _get(p, "vendor_onboarding_and_contracts", "soc2_or_iso27001_cert_valid") is True,
     "Verify active SOC 2 Type II or ISO 27001 certificate with zero unaddressed qualified exceptions."),
    ("TPRM003", "warning", "Verify executed DPA and EU SCC / Data Privacy Framework cross-border clauses",
     lambda p: _get(p, "vendor_onboarding_and_contracts", "dpa_and_scc_verified") is True,
     "Attach signed DPA + SCC/DPF annex to vendor registry prior to processing PII."),
    ("TPRM004", "error", "Enforce <= 24h contractual breach notification SLA across all critical suppliers",
     lambda p: isinstance(_get(p, "vendor_onboarding_and_contracts", "vendor_breach_sla_hours_max"), (int, float)) and 1 <= _get(p, "vendor_onboarding_and_contracts", "vendor_breach_sla_hours_max") <= 24,
     "Bind third-party vendors to <= 24-hour security incident notification in MSAs."),
    ("TPRM005", "error", "Cap single Tier-0 vendor operational concentration <= 30% to avoid single-vendor lock-in",
     lambda p: isinstance(_get(p, "vendor_onboarding_and_contracts", "max_vendor_concentration_pct"), (int, float)) and 5.0 <= _get(p, "vendor_onboarding_and_contracts", "max_vendor_concentration_pct") <= 30.0,
     "Maintain multi-vendor failover capability so no single provider exceeds 30% dependency."),
    ("TPRM006", "error", "Revoke compromised or offboarded vendor OAuth/IAM access within <= 4 hours",
     lambda p: isinstance(_get(p, "access_and_security_controls", "vendor_access_revocation_hours_max"), (int, float)) and 0.1 <= _get(p, "access_and_security_controls", "vendor_access_revocation_hours_max") <= 4.0,
     "Automate SCIM/OAuth revocation hooks for all third-party integrations within <= 4 hours."),
    ("TPRM007", "warning", "Monitor fourth-party subprocessor changes with <= 90-day advance notice tracking",
     lambda p: isinstance(_get(p, "vendor_onboarding_and_contracts", "subprocessor_notice_days_max"), int) and 7 <= _get(p, "vendor_onboarding_and_contracts", "subprocessor_notice_days_max") <= 90,
     "Subscribe to subprocessor RSS/webhooks and review fourth-party changes automatically."),
    ("TPRM008", "error", "Enforce SOC 2 CC6/CC7 & ISO 27001 A.5.19 continuous evidence freshness <= 24 hours",
     lambda p: isinstance(_get(p, "continuous_evidence_and_audit", "continuous_evidence_freshness_hours"), (int, float)) and 1 <= _get(p, "continuous_evidence_and_audit", "continuous_evidence_freshness_hours") <= 24,
     "Collect automated CI/CD, IAM, and vendor posture telemetry at least every 24 hours."),
    ("TPRM009", "error", "Require signed vendor SBOM/AI-BOM and <= 14-day critical CVE remediation SLA",
     lambda p: isinstance(_get(p, "access_and_security_controls", "vendor_critical_cve_sla_days"), int) and 1 <= _get(p, "access_and_security_controls", "vendor_critical_cve_sla_days") <= 14,
     "Enforce <= 14-day critical vulnerability patching SLA and OpenVEX attestations."),
    ("TPRM010", "error", "Maintain and test annual exit & data-portability plans for every Tier-0 vendor",
     lambda p: _get(p, "vendor_onboarding_and_contracts", "tier0_exit_plan_tested") is True,
     "Rehearse data export and cold-standby provider cutover annually for Tier-0 suppliers."),
    ("TPRM011", "warning", "Keep Shadow SaaS / unapproved AI vendor drift <= 5% via SSO & CASB discovery",
     lambda p: isinstance(_get(p, "access_and_security_controls", "shadow_vendor_drift_pct_max"), (int, float)) and 0.0 <= _get(p, "access_and_security_controls", "shadow_vendor_drift_pct_max") <= 5.0,
     "Block unapproved OAuth apps and corporate card SaaS spend via SSO CASB guardrails."),
    ("TPRM012", "warning", "Retain immutable WORM SOC 2 / ISO 27001 audit evidence >= 365 days",
     lambda p: isinstance(_get(p, "continuous_evidence_and_audit", "worm_evidence_retention_days_min"), int) and _get(p, "continuous_evidence_and_audit", "worm_evidence_retention_days_min") >= 365,
     "Store signed compliance artifacts in Object Lock WORM buckets for >= 365 days."),
    ("TPRM013", "error", "Enforce Zero-Data-Retention / no-model-training contracts on external AI vendors",
     lambda p: _get(p, "access_and_security_controls", "ai_vendor_zero_retention_enforced") is True,
     "Mandate zero-retention AI vendor DPAs and scrub PII prior to external LLM calls."),
    ("TPRM014", "error", "Execute quarterly (<= 90d) privileged & vendor access recertification (SOC 2 CC6.2)",
     lambda p: isinstance(_get(p, "access_and_security_controls", "access_recert_days_max"), int) and 1 <= _get(p, "access_and_security_controls", "access_recert_days_max") <= 90,
     "Run automated quarterly IAM and third-party API token recertification campaigns."),
    ("TPRM015", "error", "Achieve >= 75% inherent-to-residual risk reduction across Tier-0 vendor portfolio",
     lambda p: isinstance(_get(p, "continuous_evidence_and_audit", "residual_risk_reduction_min_pct"), (int, float)) and _get(p, "continuous_evidence_and_audit", "residual_risk_reduction_min_pct") >= 75.0,
     "Verify compensating controls reduce residual vendor risk >= 75% below inherent risk."),
    ("TPRM016", "error", "Enforce TLS 1.3 in-transit and customer-managed KMS BYOK/HYOK for Tier-0 vendors",
     lambda p: _get(p, "access_and_security_controls", "byok_tls13_enforced") is True,
     "Require TLS 1.3 and revocable KMS BYOK encryption for sensitive vendor repositories."),
    ("TPRM017", "warning", "Require vendor_owner, risk_tier, dpa_id, and exit_runbook tags in TPRM register",
     lambda p: _get(p, "continuous_evidence_and_audit", "mandatory_vendor_registry_tags") is True,
     "Reject incomplete vendor entries lacking accountable owner and exit runbook metadata."),
    ("TPRM018", "warning", "Run third-party outage & supply-chain incident tabletop drills every <= 90 days",
     lambda p: isinstance(_get(p, "continuous_evidence_and_audit", "vendor_tabletop_drill_days_max"), int) and 1 <= _get(p, "continuous_evidence_and_audit", "vendor_tabletop_drill_days_max") <= 90,
     "Conduct quarterly supply-chain breach and SaaS outage tabletop exercises."),
]


def audit_tprm_governance_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate all 18 TPRM/SOC2/ISO27001 rules deterministically and return findings + OASIS SARIF 2.1.0."""
    findings: List[Dict[str, str]] = []
    error_count = 0
    warning_count = 0
    for rule_id, level, title, predicate, remediation in RULE_CATALOG:
        try:
            passed = bool(predicate(policy))
        except Exception:
            passed = False
        if not passed:
            findings.append({
                "rule_id": rule_id,
                "level": level,
                "title": title,
                "remediation": remediation,
            })
            if level == "error":
                error_count += 1
            else:
                warning_count += 1

    passed_count = len(RULE_CATALOG) - len(findings)
    score = round((passed_count / len(RULE_CATALOG)) * 100.0, 2)
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "laabe-tprm-soc2-iso27001-auditor",
                    "version": "2027.1.0",
                    "rules": [{"id": r[0], "shortDescription": {"text": r[2]}} for r in RULE_CATALOG],
                }
            },
            "results": [
                {
                    "ruleId": f["rule_id"],
                    "level": f["level"],
                    "message": {"text": f"{f['title']} — Remediation: {f['remediation']}"},
                }
                for f in findings
            ],
        }],
    }
    return {
        "passed": error_count == 0 and warning_count == 0,
        "score": score,
        "total_rules": len(RULE_CATALOG),
        "passed_rules": passed_count,
        "error_count": error_count,
        "warning_count": warning_count,
        "findings": findings,
        "sarif": sarif,
    }
