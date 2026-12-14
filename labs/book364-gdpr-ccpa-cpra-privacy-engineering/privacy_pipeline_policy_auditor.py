#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 364 Companion Lab (Lab #135) — GDPR, CCPA & CPRA Privacy Policy Auditor
18 deterministic privacy engineering & DSAR pipeline rules (PRIV001-PRIV018) with OASIS SARIF 2.1.0 export.
Zero third-party dependencies. MIT License.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from typing import Any, Callable, Dict, List


@dataclass(frozen=True)
class PrivacyRule:
    rule_id: str
    severity: str
    category: str
    title: str
    remediation: str
    check: Callable[[Dict[str, Any]], bool]


def build_hardened_privacy_policy() -> Dict[str, Any]:
    return {
        "dsar_pipeline": {
            "dsar_intake_automated": True,
            "dsar_gdpr_sla_days": 25,
            "dsar_cpra_sla_days": 38,
            "dsar_identity_verification_mfa_or_token": True,
            "third_party_subprocessor_webhook_propagation_sec": 900,
        },
        "consent_and_signals": {
            "gpc_global_privacy_control_honored": True,
            "tcf_v22_granular_consent_enforced": True,
            "reject_all_equal_prominence": True,
            "children_under_16_explicit_opt_in": True,
            "sensitive_pi_limit_use_toggle": True,
        },
        "discovery_and_erasure": {
            "pii_discovery_lineage_catalog_enabled": True,
            "shadow_datastore_scan_hours": 12,
            "cryptographic_erasure_per_subject_dek": True,
            "immutable_backup_ttl_days": 30,
            "restore_re_suppression_hook": True,
            "retention_auto_decay_enabled": True,
            "default_pii_ttl_days": 180,
        },
        "governance_and_ai": {
            "purpose_limitation_tag_enforced_at_query": True,
            "zero_raw_pii_in_telemetry_logs": True,
            "cross_border_tia_scc_enforced": True,
            "ai_training_opt_out_respected": True,
            "rag_chunk_pii_redaction_enabled": True,
            "ropa_art30_machine_readable_export": True,
            "breach_notification_72h_runbook_automated": True,
            "consent_proof_hmac_ledger_enabled": True,
        },
    }


RULE_CATALOG: List[PrivacyRule] = [
    PrivacyRule(
        "PRIV001", "error", "dsar_sla",
        "Automated DSAR intake required with GDPR SLA <= 30 days",
        "Automate DSAR intake queue and set GDPR internal SLA threshold <= 30 days.",
        lambda p: bool(p["dsar_pipeline"].get("dsar_intake_automated")) and int(p["dsar_pipeline"].get("dsar_gdpr_sla_days", 99)) <= 30,
    ),
    PrivacyRule(
        "PRIV002", "error", "dsar_verification",
        "CPRA SLA <= 45 days and strong subject identity verification required",
        "Enforce signed token/MFA identity checks before fulfilling access or deletion.",
        lambda p: int(p["dsar_pipeline"].get("dsar_cpra_sla_days", 99)) <= 45 and bool(p["dsar_pipeline"].get("dsar_identity_verification_mfa_or_token")),
    ),
    PrivacyRule(
        "PRIV003", "error", "gpc_signal",
        "Browser Sec-GPC (Global Privacy Control) opt-out signal must be honored",
        "Parse Sec-GPC: 1 at edge gateway and suppress sale/sharing tags automatically.",
        lambda p: bool(p["consent_and_signals"].get("gpc_global_privacy_control_honored")),
    ),
    PrivacyRule(
        "PRIV004", "error", "consent_ux",
        "IAB TCF v2.2 granular consent and equal-prominence Reject All required",
        "Eliminate dark patterns by matching Accept All and Reject All button prominence.",
        lambda p: bool(p["consent_and_signals"].get("tcf_v22_granular_consent_enforced")) and bool(p["consent_and_signals"].get("reject_all_equal_prominence")),
    ),
    PrivacyRule(
        "PRIV005", "warning", "pii_discovery",
        "Automated PII lineage catalog and <= 24h shadow datastore scan required",
        "Run continuous schema & object-store PII classifiers every <= 24 hours.",
        lambda p: bool(p["discovery_and_erasure"].get("pii_discovery_lineage_catalog_enabled")) and int(p["discovery_and_erasure"].get("shadow_datastore_scan_hours", 999)) <= 24,
    ),
    PrivacyRule(
        "PRIV006", "error", "crypto_erasure",
        "Per-subject DEK cryptographic erasure must be enabled",
        "Encrypt subject records/events under per-subject DEKs so key destruction enforces erasure.",
        lambda p: bool(p["discovery_and_erasure"].get("cryptographic_erasure_per_subject_dek")),
    ),
    PrivacyRule(
        "PRIV007", "error", "backup_hygiene",
        "Immutable backup TTL <= 35 days with restore re-suppression hook",
        "Replay DSAR deletion tombstone ledger automatically upon snapshot restore.",
        lambda p: int(p["discovery_and_erasure"].get("immutable_backup_ttl_days", 999)) <= 35 and bool(p["discovery_and_erasure"].get("restore_re_suppression_hook")),
    ),
    PrivacyRule(
        "PRIV008", "error", "purpose_limitation",
        "Purpose-limitation tags must be enforced at data query/pipeline boundary",
        "Reject warehouse/API reads lacking verified lawful-basis purpose claims.",
        lambda p: bool(p["governance_and_ai"].get("purpose_limitation_tag_enforced_at_query")),
    ),
    PrivacyRule(
        "PRIV009", "error", "telemetry_hygiene",
        "Raw PII must be scrubbed before telemetry/application log ingestion",
        "Deploy OpenTelemetry processor scrubbing emails, SSNs, IPv4, and tokens.",
        lambda p: bool(p["governance_and_ai"].get("zero_raw_pii_in_telemetry_logs")),
    ),
    PrivacyRule(
        "PRIV010", "warning", "subprocessors",
        "Downstream subprocessor deletion webhooks must propagate <= 3600s",
        "Emit signed idempotent DSAR cascade webhooks to CRM/analytics vendors.",
        lambda p: int(p["dsar_pipeline"].get("third_party_subprocessor_webhook_propagation_sec", 99999)) <= 3600,
    ),
    PrivacyRule(
        "PRIV011", "error", "schrems_ii",
        "Cross-border transfers require TIA and SCC/DPF policy enforcement",
        "Enforce region-pinned routing and Transfer Impact Assessment metadata.",
        lambda p: bool(p["governance_and_ai"].get("cross_border_tia_scc_enforced")),
    ),
    PrivacyRule(
        "PRIV012", "error", "ai_privacy",
        "AI training opt-out and pre-embedding RAG PII redaction must be active",
        "Exclude opted-out subjects from training corpora and redact PII before vectorization.",
        lambda p: bool(p["governance_and_ai"].get("ai_training_opt_out_respected")) and bool(p["governance_and_ai"].get("rag_chunk_pii_redaction_enabled")),
    ),
    PrivacyRule(
        "PRIV013", "error", "minors_privacy",
        "Explicit opt-in required for users under age 16 (GDPR/CPRA)",
        "Block behavioral profiling for under-16 accounts without verifiable opt-in.",
        lambda p: bool(p["consent_and_signals"].get("children_under_16_explicit_opt_in")),
    ),
    PrivacyRule(
        "PRIV014", "error", "cpra_spi",
        "CPRA Limit the Use of Sensitive Personal Information toggle required",
        "Provide and enforce one-click Sensitive PI restriction across microservices.",
        lambda p: bool(p["consent_and_signals"].get("sensitive_pi_limit_use_toggle")),
    ),
    PrivacyRule(
        "PRIV015", "warning", "retention",
        "Automated retention decay active with default PII TTL <= 365 days",
        "Attach deterministic TTL expiration metadata to every PII table and bucket.",
        lambda p: bool(p["discovery_and_erasure"].get("retention_auto_decay_enabled")) and int(p["discovery_and_erasure"].get("default_pii_ttl_days", 9999)) <= 365,
    ),
    PrivacyRule(
        "PRIV016", "warning", "ropa",
        "GDPR Art. 30 Records of Processing Activities (RoPA) must export as JSON",
        "Generate machine-readable RoPA inventories directly from Terraform/catalog state.",
        lambda p: bool(p["governance_and_ai"].get("ropa_art30_machine_readable_export")),
    ),
    PrivacyRule(
        "PRIV017", "warning", "incident_response",
        "72-hour GDPR Art. 33 breach notification runbook must be automated",
        "Pre-wire severity-1 PII incident pager and supervisory authority dossier export.",
        lambda p: bool(p["governance_and_ai"].get("breach_notification_72h_runbook_automated")),
    ),
    PrivacyRule(
        "PRIV018", "error", "audit_proof",
        "Consent & DSAR cryptographic HMAC proof ledger must be enabled",
        "Persist tamper-evident HMAC-SHA256 consent and erasure receipts.",
        lambda p: bool(p["governance_and_ai"].get("consent_proof_hmac_ledger_enabled")),
    ),
]


def audit_privacy_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    p = deepcopy(policy)
    findings: List[Dict[str, Any]] = []
    sarif_results: List[Dict[str, Any]] = []

    for rule in RULE_CATALOG:
        ok = False
        try:
            ok = bool(rule.check(p))
        except (KeyError, TypeError, ValueError):
            ok = False
        if not ok:
            findings.append({
                "rule_id": rule.rule_id,
                "severity": rule.severity,
                "category": rule.category,
                "title": rule.title,
                "remediation": rule.remediation,
            })
            sarif_results.append({
                "ruleId": rule.rule_id,
                "level": rule.severity,
                "message": {"text": f"{rule.title}. Remediation: {rule.remediation}"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": "privacy-pipeline-policy.json"},
                        "region": {"startLine": 1},
                    }
                }],
            })

    total = len(RULE_CATALOG)
    failed = len(findings)
    passed_count = total - failed
    score = round((passed_count / total) * 100)
    has_errors = any(f["severity"] == "error" for f in findings)

    return {
        "passed": failed == 0,
        "blocking_failed": has_errors,
        "privacy_score": score,
        "total_rules": total,
        "passed_rules": passed_count,
        "failed_rules": failed,
        "findings": findings,
        "sarif": {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "LaabePrivacyEngineeringAuditor",
                        "version": "2027.1.0",
                        "rules": [
                            {
                                "id": r.rule_id,
                                "name": r.category,
                                "shortDescription": {"text": r.title},
                            }
                            for r in RULE_CATALOG
                        ],
                    }
                },
                "results": sarif_results,
            }],
        },
    }
