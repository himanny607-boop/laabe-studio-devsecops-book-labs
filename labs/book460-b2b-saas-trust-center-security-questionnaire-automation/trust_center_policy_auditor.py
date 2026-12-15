#!/usr/bin/env python3
"""B2B SaaS Trust-Center & Security-Questionnaire Automation 18-rule static auditor + OASIS SARIF 2.1.0."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("TCQA001", "error", "PublicTrustCenterPortalActive", "B2B SaaS organizations must publish a live Trust Center with real-time control status."),
    ("TCQA002", "error", "NdaGatedSensitiveArtifactVault", "SOC 2 Type II, ISO 27001, pen-test reports, and architecture diagrams require clickwrap NDA gating."),
    ("TCQA003", "error", "AutoQuestionnaireRagGroundedOnly", "AI security-questionnaire drafters must cite verified canonical control evidence with zero fabrication."),
    ("TCQA004", "error", "HumanSecuritySignOffBeforeSend", "100% of external enterprise security questionnaires require AppSec/GRC sign-off prior to export."),
    ("TCQA005", "error", "SubprocessorRegistryAndNoticeActive", "Public subprocessor directory must be current with >= 30-day advance webhook/email notice."),
    ("TCQA006", "error", "ContinuousControlEvidenceFreshness", "Automated cloud, GitHub, and MDM evidence collectors must refresh within <= 24 hours."),
    ("TCQA007", "error", "TenantIsolationAndCrmAccessScoped", "Buyer NDA deal-room tokens and artifact exports must enforce strict tenant ACL isolation."),
    ("TCQA008", "error", "MicroCentDealAccelerationLedger", "Trust-Center review costs and enterprise ARR attribution must reconcile in integer micro-cents."),
    ("TCQA009", "error", "ZeroPlaintextSecretsInEvidenceExports", "Trust Center artifacts and questionnaire exports must redact AKIA, sk_live_, whsec_, and ghp_ secrets."),
    ("TCQA010", "error", "NdaDownloadWatermarkingEnabled", "Every NDA-gated PDF download must embed buyer email, timestamp, and trace ID watermark."),
    ("TCQA011", "error", "HmacTrustCenterAuditLedgerEnabled", "All NDA approvals, Q&A sign-offs, and evidence overrides must anchor in an HMAC-SHA256 ledger."),
    ("TCQA012", "error", "FailClosedLowConfidenceCitationGate", "Drafted questionnaire items below confidence threshold or missing citations must route to human SME."),
    ("TCQA013", "warning", "QuestionnaireTurnaroundTimeCapped", "Median enterprise security-questionnaire turnaround SLA must remain <= 24 hours."),
    ("TCQA014", "warning", "AutoAnswerCitationCoverageFloored", "Canonical evidence citation coverage across drafted answers must remain >= 95%."),
    ("TCQA015", "warning", "StaleEvidenceControlRatioCapped", "Controls with stale (>24h) automated evidence must remain <= 2%."),
    ("TCQA016", "warning", "NdaApprovalLatencyCapped", "Enterprise buyer NDA access approval p99 latency must remain <= 15 minutes."),
    ("TCQA017", "warning", "MandatoryTcqaAttributionTags", "Every Trust Center workspace and evidence connector must carry service, owner, cost_center, and env tags."),
    ("TCQA018", "warning", "WeeklyTrustCorpusAndLinkSweep", "Canonical Q&A corpus audit, broken-link verification, and subprocessor sync must run <= every 7 days."),
]


def build_hardened_tcqa_policy() -> dict[str, Any]:
    """Return a compliant 2027 B2B SaaS Trust-Center & Security-Questionnaire Automation policy manifest."""
    return {
        "org_name": "laabe-b2b-saas-enterprise",
        "trust_center_portal_active": True,
        "nda_gating_enforced": True,
        "rag_grounded_citations_only": True,
        "human_signoff_required": True,
        "subprocessor_notice_days": 30,
        "evidence_refresh_hours": 6,
        "tenant_acl_isolated": True,
        "micro_cent_ledger_reconciled": True,
        "export_secret_redaction_enabled": True,
        "nda_pdf_watermarking_enabled": True,
        "hmac_tcqa_ledger_enabled": True,
        "low_confidence_fail_closed": True,
        "median_turnaround_hours": 4.5,
        "auto_citation_coverage_pct": 98.5,
        "stale_evidence_pct": 0.5,
        "nda_approval_p99_min": 3.0,
        "tags": {
            "service": "b2b-trust-center-core",
            "owner": "grc-appsec-eng",
            "cost_center": "cc-7500-tcqa",
            "env": "production",
        },
        "corpus_sweep_interval_days": 3,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "TCQA001": lambda p: bool(p.get("trust_center_portal_active")),
        "TCQA002": lambda p: bool(p.get("nda_gating_enforced")),
        "TCQA003": lambda p: bool(p.get("rag_grounded_citations_only")),
        "TCQA004": lambda p: bool(p.get("human_signoff_required")),
        "TCQA005": lambda p: int(p.get("subprocessor_notice_days", 0)) >= 30,
        "TCQA006": lambda p: 1 <= int(p.get("evidence_refresh_hours", 999)) <= 24,
        "TCQA007": lambda p: bool(p.get("tenant_acl_isolated")),
        "TCQA008": lambda p: bool(p.get("micro_cent_ledger_reconciled")),
        "TCQA009": lambda p: bool(p.get("export_secret_redaction_enabled")),
        "TCQA010": lambda p: bool(p.get("nda_pdf_watermarking_enabled")),
        "TCQA011": lambda p: bool(p.get("hmac_tcqa_ledger_enabled")),
        "TCQA012": lambda p: bool(p.get("low_confidence_fail_closed")),
        "TCQA013": lambda p: 0.1 <= float(p.get("median_turnaround_hours", 999.0)) <= 24.0,
        "TCQA014": lambda p: float(p.get("auto_citation_coverage_pct", 0.0)) >= 95.0,
        "TCQA015": lambda p: float(p.get("stale_evidence_pct", 99.0)) <= 2.0,
        "TCQA016": lambda p: 0.1 <= float(p.get("nda_approval_p99_min", 999.0)) <= 15.0,
        "TCQA017": lambda p: all(
            bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "cost_center", "env")
        ),
        "TCQA018": lambda p: 1 <= int(p.get("corpus_sweep_interval_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_tcqa_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit Trust-Center & Security-Questionnaire Automation manifest against 18 TCQA rules."""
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


def export_tcqa_sarif(policy: dict[str, Any], uri: str = "tcqa-policy.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON payload."""
    audit = audit_tcqa_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-b2b-trust-center-qa-auditor",
                        "version": "2.60.0",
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
    "TCQA001": lambda p: p.__setitem__("trust_center_portal_active", False),
    "TCQA002": lambda p: p.__setitem__("nda_gating_enforced", False),
    "TCQA003": lambda p: p.__setitem__("rag_grounded_citations_only", False),
    "TCQA004": lambda p: p.__setitem__("human_signoff_required", False),
    "TCQA005": lambda p: p.__setitem__("subprocessor_notice_days", 5),
    "TCQA006": lambda p: p.__setitem__("evidence_refresh_hours", 168),
    "TCQA007": lambda p: p.__setitem__("tenant_acl_isolated", False),
    "TCQA008": lambda p: p.__setitem__("micro_cent_ledger_reconciled", False),
    "TCQA009": lambda p: p.__setitem__("export_secret_redaction_enabled", False),
    "TCQA010": lambda p: p.__setitem__("nda_pdf_watermarking_enabled", False),
    "TCQA011": lambda p: p.__setitem__("hmac_tcqa_ledger_enabled", False),
    "TCQA012": lambda p: p.__setitem__("low_confidence_fail_closed", False),
    "TCQA013": lambda p: p.__setitem__("median_turnaround_hours", 120.0),
    "TCQA014": lambda p: p.__setitem__("auto_citation_coverage_pct", 62.0),
    "TCQA015": lambda p: p.__setitem__("stale_evidence_pct", 18.0),
    "TCQA016": lambda p: p.__setitem__("nda_approval_p99_min", 240.0),
    "TCQA017": lambda p: p["tags"].pop("cost_center", None),
    "TCQA018": lambda p: p.__setitem__("corpus_sweep_interval_days", 45),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened TCQA policy and inject a single violation."""
    p = deepcopy(build_hardened_tcqa_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
