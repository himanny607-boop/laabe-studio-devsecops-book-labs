#!/usr/bin/env python3
"""Automated Privacy Engineering (GDPR, CCPA, EU AI-Act) 18-rule auditor + SARIF 2.1.0 exporter."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("PRVA001", "error", "AutomatedDsarSlaWithin30d", "GDPR Art. 15/17 and CCPA DSAR pipelines must fulfill verified erasure/export requests within <= 30 days."),
    ("PRVA002", "error", "GlobalPrivacyControlEdgeHonored", "Web and API edge gateways must honor Sec-GPC: 1 and CCPA opt-out headers automatically."),
    ("PRVA003", "error", "ConsentBannerEqualProminence", "Consent interfaces must provide equal-prominence Accept/Reject All parity and verifiable opt-in state."),
    ("PRVA004", "error", "PerSubjectCryptoErasureDek", "Personal data stores must encrypt records with per-subject or per-tenant rotatable DEKs for cryptographic erasure."),
    ("PRVA005", "error", "EuAiActArt5ProhibitedBanEnforced", "AI deployments must pass EU AI Act Art. 5 prohibited-practice screening prior to release."),
    ("PRVA006", "error", "EuAiActAnnexIiiHighRiskClassified", "Production AI models must declare Annex III risk tier, FRIA status, and human-oversight kill switch."),
    ("PRVA007", "error", "PrePromptAndRagPiiRedaction", "LLM prompts, RAG chunks, and fine-tuning corpora must scrub raw PII, SSNs, and credentials."),
    ("PRVA008", "error", "ZeroRawPiiInTelemetryAndLogs", "Observability logs, analytics streams, and audit exports must redact emails, SSNs, keys, and raw IPs."),
    ("PRVA009", "error", "CrossBorderSccAndTiaValidated", "Cross-border EEA/UK transfers must bind valid EU SCC 2021 or DPF mechanisms and Transfer Impact Assessments."),
    ("PRVA010", "error", "DataRetentionTtlDecayEnforced", "Personal data tables and backups must enforce bounded TTL expiration <= 365 days."),
    ("PRVA011", "error", "HmacConsentAndComplianceLedger", "Consent receipts, DSAR erasures, and AI Act conformity verdicts must anchor in an HMAC-SHA256 ledger."),
    ("PRVA012", "error", "BreachNotification72hReadiness", "Incident pipelines must guarantee GDPR Art. 33 <= 72-hour regulator breach notification readiness."),
    ("PRVA013", "warning", "PiiDataLineageCatalogFreshness", "Automated PII discovery and Art. 30 RoPA lineage catalog must refresh <= every 24 hours."),
    ("PRVA014", "warning", "SubprocessorOptOutPropagationSla", "Downstream subprocessor DSAR and consent revocations must propagate within <= 3600 seconds."),
    ("PRVA015", "warning", "AiTrainingOptOutAndSyntheticWatermark", "AI training opt-outs and Art. 50 C2PA synthetic watermarks must achieve >= 99.0% coverage."),
    ("PRVA016", "warning", "MinorAgeGateAndSensitivePiCap", "Minor < 16 opt-in verification and CPRA Sensitive PI limitation controls must be active."),
    ("PRVA017", "warning", "MandatoryPrivacyGovernanceTags", "Every dataset, AI system, and DSAR connector must carry domain, dpo_owner, jurisdiction, and env tags."),
    ("PRVA018", "warning", "WeeklyPrivacyAndAiActDriftSweep", "Automated privacy-by-design, DSAR SLA, and EU AI Act drift sweeps must run <= every 7 days."),
]


def build_hardened_privacy_policy() -> dict[str, Any]:
    """Return a compliant 2027 GDPR + CCPA + EU AI-Act Privacy Engineering manifest."""
    return {
        "platform_name": "laabe-privacy-ai-act-prod",
        "dsar_fulfillment_sla_days": 14,
        "gpc_edge_enforced": True,
        "consent_reject_parity": True,
        "crypto_erasure_enabled": True,
        "eu_ai_act_art5_screened": True,
        "high_risk_ai_fria_valid": True,
        "ai_pipeline_pii_scrubbed": True,
        "telemetry_pii_redacted": True,
        "cross_border_scc_tia_valid": True,
        "max_pii_retention_days": 180,
        "hmac_privacy_ledger_enabled": True,
        "breach_notify_sla_hours": 36,
        "ropa_catalog_freshness_hours": 6,
        "subprocessor_propagation_sec": 900,
        "ai_optout_watermark_pct": 99.6,
        "minor_and_sensitive_pi_guard": True,
        "tags": {
            "domain": "customer-identity-ai",
            "dpo_owner": "privacy-eng-dpo",
            "jurisdiction": "eu-us-global",
            "env": "prod",
        },
        "privacy_drift_sweep_days": 3,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "PRVA001": lambda p: 1 <= int(p.get("dsar_fulfillment_sla_days", 999)) <= 30,
        "PRVA002": lambda p: bool(p.get("gpc_edge_enforced")),
        "PRVA003": lambda p: bool(p.get("consent_reject_parity")),
        "PRVA004": lambda p: bool(p.get("crypto_erasure_enabled")),
        "PRVA005": lambda p: bool(p.get("eu_ai_act_art5_screened")),
        "PRVA006": lambda p: bool(p.get("high_risk_ai_fria_valid")),
        "PRVA007": lambda p: bool(p.get("ai_pipeline_pii_scrubbed")),
        "PRVA008": lambda p: bool(p.get("telemetry_pii_redacted")),
        "PRVA009": lambda p: bool(p.get("cross_border_scc_tia_valid")),
        "PRVA010": lambda p: 1 <= int(p.get("max_pii_retention_days", 9999)) <= 365,
        "PRVA011": lambda p: bool(p.get("hmac_privacy_ledger_enabled")),
        "PRVA012": lambda p: 1 <= int(p.get("breach_notify_sla_hours", 999)) <= 72,
        "PRVA013": lambda p: 1 <= int(p.get("ropa_catalog_freshness_hours", 999)) <= 24,
        "PRVA014": lambda p: 1 <= int(p.get("subprocessor_propagation_sec", 99999)) <= 3600,
        "PRVA015": lambda p: float(p.get("ai_optout_watermark_pct", 0.0)) >= 99.0,
        "PRVA016": lambda p: bool(p.get("minor_and_sensitive_pi_guard")),
        "PRVA017": lambda p: all(
            bool(p.get("tags", {}).get(k)) for k in ("domain", "dpo_owner", "jurisdiction", "env")
        ),
        "PRVA018": lambda p: 1 <= int(p.get("privacy_drift_sweep_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_privacy_ai_act_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit GDPR, CCPA & EU AI-Act privacy engineering manifest against all 18 PRVA rules."""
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


def export_privacy_ai_act_sarif(policy: dict[str, Any], uri: str = "privacy-ai-act-manifest.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON object."""
    audit = audit_privacy_ai_act_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-privacy-ai-act-auditor",
                        "version": "2.53.0",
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
    "PRVA001": lambda p: p.__setitem__("dsar_fulfillment_sla_days", 90),
    "PRVA002": lambda p: p.__setitem__("gpc_edge_enforced", False),
    "PRVA003": lambda p: p.__setitem__("consent_reject_parity", False),
    "PRVA004": lambda p: p.__setitem__("crypto_erasure_enabled", False),
    "PRVA005": lambda p: p.__setitem__("eu_ai_act_art5_screened", False),
    "PRVA006": lambda p: p.__setitem__("high_risk_ai_fria_valid", False),
    "PRVA007": lambda p: p.__setitem__("ai_pipeline_pii_scrubbed", False),
    "PRVA008": lambda p: p.__setitem__("telemetry_pii_redacted", False),
    "PRVA009": lambda p: p.__setitem__("cross_border_scc_tia_valid", False),
    "PRVA010": lambda p: p.__setitem__("max_pii_retention_days", 1825),
    "PRVA011": lambda p: p.__setitem__("hmac_privacy_ledger_enabled", False),
    "PRVA012": lambda p: p.__setitem__("breach_notify_sla_hours", 240),
    "PRVA013": lambda p: p.__setitem__("ropa_catalog_freshness_hours", 168),
    "PRVA014": lambda p: p.__setitem__("subprocessor_propagation_sec", 86400),
    "PRVA015": lambda p: p.__setitem__("ai_optout_watermark_pct", 74.0),
    "PRVA016": lambda p: p.__setitem__("minor_and_sensitive_pi_guard", False),
    "PRVA017": lambda p: p["tags"].pop("dpo_owner", None),
    "PRVA018": lambda p: p.__setitem__("privacy_drift_sweep_days", 45),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened Privacy & EU AI-Act policy and inject a single deterministic violation."""
    p = deepcopy(build_hardened_privacy_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
