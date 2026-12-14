#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 392 Companion Lab (Lab #149): EU DORA, ISO 27001 & SOC2 Operational Resilience Policy Auditor
18 deterministic rules (RESIL001..RESIL018) with OASIS SARIF 2.1.0 export. Zero third-party deps.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Tuple

RuleSpec = Tuple[str, str, str, Callable[[Dict[str, Any]], bool], str]


def build_hardened_resilience_policy() -> Dict[str, Any]:
    """Return a baseline 2027 production EU DORA, ISO 27001 & SOC2 policy passing all 18 rules."""
    return {
        "dora_ict_and_reporting": {
            "initial_incident_triage_hours": 1.5,
            "major_incident_notification_hours": 4.0,
            "ict_third_party_register_complete": True,
            "critical_vendor_exit_plan_tested": True,
            "tlpt_red_team_cadence_days": 90,
            "concentration_risk_multi_provider": True,
        },
        "iso27001_and_soc2_controls": {
            "automated_evidence_collection_enabled": True,
            "quarterly_access_recertification_days": 60,
            "immutable_audit_log_retention_days": 400,
            "critical_vuln_patch_sla_days": 7,
            "dual_approval_prod_changes_enabled": True,
            "kms_tls_crypto_baseline_enforced": True,
        },
        "operational_continuity": {
            "tier0_rto_minutes": 10.0,
            "tier0_rpo_minutes": 2.0,
            "multi_region_failover_drills_days": 60,
            "backup_restore_verified_days": 5,
            "chaos_fault_injection_enabled": True,
            "board_resilience_scorecard_monthly": True,
        },
    }


def _get(d: Dict[str, Any], section: str, key: str, default: Any = None) -> Any:
    sec = d.get(section)
    if not isinstance(sec, dict):
        return default
    return sec.get(key, default)


RULE_CATALOG: List[RuleSpec] = [
    ("RESIL001", "error", "Triage & classify ICT security/availability incidents within <= 2 hours (DORA Art. 17)",
     lambda p: isinstance(_get(p, "dora_ict_and_reporting", "initial_incident_triage_hours"), (int, float)) and 0.1 <= _get(p, "dora_ict_and_reporting", "initial_incident_triage_hours") <= 2.0,
     "Automate SIEM/SOAR severity classification so triage completes within 2 hours."),
    ("RESIL002", "error", "Submit major ICT incident initial regulator notification within <= 4 hours (DORA Art. 19)",
     lambda p: isinstance(_get(p, "dora_ict_and_reporting", "major_incident_notification_hours"), (int, float)) and 0.5 <= _get(p, "dora_ict_and_reporting", "major_incident_notification_hours") <= 4.0,
     "Pre-wire regulator notification templates and runbooks within the 4-hour DORA SLA."),
    ("RESIL003", "error", "Maintain 100% complete DORA Register of Information for ICT third-party providers",
     lambda p: _get(p, "dora_ict_and_reporting", "ict_third_party_register_complete") is True,
     "Track every SaaS, cloud, and sub-processor contract in an audited Register of Information."),
    ("RESIL004", "error", "Test documented exit strategies for critical ICT third-party vendors annually",
     lambda p: _get(p, "dora_ict_and_reporting", "critical_vendor_exit_plan_tested") is True,
     "Validate portable backups, IaC re-deployment, and DNS cutover for critical vendor exits."),
    ("RESIL005", "warning", "Execute Threat-Led Penetration Testing (TLPT) / purple-team drills <= 180 days",
     lambda p: isinstance(_get(p, "dora_ict_and_reporting", "tlpt_red_team_cadence_days"), int) and 1 <= _get(p, "dora_ict_and_reporting", "tlpt_red_team_cadence_days") <= 180,
     "Run TIBER-EU / TLPT adversarial resilience exercises at least semi-annually."),
    ("RESIL006", "warning", "Avoid single-provider ICT concentration risk for Tier-0 financial/core workloads",
     lambda p: _get(p, "dora_ict_and_reporting", "concentration_risk_multi_provider") is True,
     "Maintain warm standby or portable multi-provider architecture for critical functions."),
    ("RESIL007", "error", "Collect ISO 27001:2022 & SOC 2 Type II control evidence continuously via API",
     lambda p: _get(p, "iso27001_and_soc2_controls", "automated_evidence_collection_enabled") is True,
     "Replace point-in-time screenshots with signed continuous CI/cloud evidence snapshots."),
    ("RESIL008", "error", "Complete privileged & RBAC access recertification within <= 90 days (CC6 / A.5.18)",
     lambda p: isinstance(_get(p, "iso27001_and_soc2_controls", "quarterly_access_recertification_days"), int) and 1 <= _get(p, "iso27001_and_soc2_controls", "quarterly_access_recertification_days") <= 90,
     "Enforce automated 90-day access reviews with auto-revocation on non-approval."),
    ("RESIL009", "error", "Retain immutable WORM audit logs for >= 365 days across cloud, IdP, and DB tiers",
     lambda p: isinstance(_get(p, "iso27001_and_soc2_controls", "immutable_audit_log_retention_days"), int) and _get(p, "iso27001_and_soc2_controls", "immutable_audit_log_retention_days") >= 365,
     "Enable Object Lock / WORM retention >= 365 days on centralized security audit buckets."),
    ("RESIL010", "error", "Remediate critical CVEs and KEV vulnerabilities within <= 14 days (A.8.8 / CC7.1)",
     lambda p: isinstance(_get(p, "iso27001_and_soc2_controls", "critical_vuln_patch_sla_days"), int) and 1 <= _get(p, "iso27001_and_soc2_controls", "critical_vuln_patch_sla_days") <= 14,
     "Enforce CI/CD deployment blocks on unpatched critical CVEs older than 14 days."),
    ("RESIL011", "error", "Require dual peer approval & signed commits for production changes (CC8.1)",
     lambda p: _get(p, "iso27001_and_soc2_controls", "dual_approval_prod_changes_enabled") is True,
     "Block self-approved production merges and require branch protection + SBOM provenance."),
    ("RESIL012", "warning", "Enforce TLS 1.3 and KMS-backed encryption at rest across all ICT assets (A.8.24)",
     lambda p: _get(p, "iso27001_and_soc2_controls", "kms_tls_crypto_baseline_enforced") is True,
     "Mandate customer-managed KMS keys and modern TLS 1.3 cipher suites everywhere."),
    ("RESIL013", "error", "Enforce Tier-0 Recovery Time Objective (RTO) <= 15 minutes",
     lambda p: isinstance(_get(p, "operational_continuity", "tier0_rto_minutes"), (int, float)) and 0.5 <= _get(p, "operational_continuity", "tier0_rto_minutes") <= 15.0,
     "Automate health-checked DNS/BGP failover and warm read-replica promotion <= 15 minutes."),
    ("RESIL014", "error", "Enforce Tier-0 Recovery Point Objective (RPO) <= 5 minutes",
     lambda p: isinstance(_get(p, "operational_continuity", "tier0_rpo_minutes"), (int, float)) and 0.0 <= _get(p, "operational_continuity", "tier0_rpo_minutes") <= 5.0,
     "Stream synchronous/near-sync WAL replication and verify RPO <= 5 minutes continuously."),
    ("RESIL015", "error", "Conduct full multi-region failover drills at least every <= 90 days",
     lambda p: isinstance(_get(p, "operational_continuity", "multi_region_failover_drills_days"), int) and 1 <= _get(p, "operational_continuity", "multi_region_failover_drills_days") <= 90,
     "Execute scheduled regional evacuation game days quarterly and archive timing proof."),
    ("RESIL016", "warning", "Verify automated backup restore integrity via sandbox restore within <= 7 days",
     lambda p: isinstance(_get(p, "operational_continuity", "backup_restore_verified_days"), int) and 1 <= _get(p, "operational_continuity", "backup_restore_verified_days") <= 7,
     "Run weekly automated restore-and-checksum verification jobs on production snapshots."),
    ("RESIL017", "warning", "Run continuous chaos / fault-injection testing in staging/canary (DORA Art. 25)",
     lambda p: _get(p, "operational_continuity", "chaos_fault_injection_enabled") is True,
     "Test AZ blackholes, KMS throttling, and packet loss automatically in pre-prod pipelines."),
    ("RESIL018", "warning", "Deliver monthly executive & board ICT operational resilience scorecards",
     lambda p: _get(p, "operational_continuity", "board_resilience_scorecard_monthly") is True,
     "Report DORA, ISO 27001, and SOC 2 resilience SLAs to management every month."),
]


def audit_resilience_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate all 18 RESIL rules deterministically and return structured findings + OASIS SARIF 2.1.0."""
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
                    "name": "laabe-dora-iso-soc2-resilience-auditor",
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
