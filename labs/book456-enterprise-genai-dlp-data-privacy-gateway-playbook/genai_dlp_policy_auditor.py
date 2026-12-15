#!/usr/bin/env python3
"""Enterprise GenAI DLP & Data Privacy Gateway 18-rule static auditor + OASIS SARIF 2.1.0."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("GDLP001", "error", "CentralPrivacyGatewayMandatory", "100% of enterprise Copilot and LLM egress traffic must pass through the central DLP Privacy Gateway."),
    ("GDLP002", "error", "DeterministicPiiTokenizationActive", "Prompts containing SSN, IBAN, Luhn cards, or emails must be reversibly tokenized before model egress."),
    ("GDLP003", "error", "ZeroSourceCodeAndSecretEgress", "Repository secrets (AKIA, sk-proj-, ghp_, PEM keys) and proprietary code must fail-closed at egress."),
    ("GDLP004", "error", "ZeroDataRetentionContractEnforced", "External LLM endpoints must enforce Zero-Data-Retention (ZDR) and non-training contractual headers."),
    ("GDLP005", "error", "ShadowAiDomainEgressBlocked", "Unsanctioned public AI SaaS domains must be blocked at SWG/CASB edge with enterprise Copilot redirect."),
    ("GDLP006", "error", "RagAclPermissionFilteringEnforced", "Enterprise RAG retrievals must enforce document-level RBAC/ABAC ACL intersection before prompt assembly."),
    ("GDLP007", "error", "BiDiAndSteganographicInjectionBlocked", "Invisible Unicode BiDi overrides (U+202E) and encoded exfiltration payloads must be blocked on ingress."),
    ("GDLP008", "error", "TenantVaultKeyIsolationEnforced", "Re-identification token vaults must use per-tenant envelope encryption keys with <= 24h ephemeral TTL."),
    ("GDLP009", "error", "ZeroPlaintextPiiInGatewayAuditLogs", "Gateway audit trails must log SHA-256 prompt digests and redacted counts, never raw PII or secrets."),
    ("GDLP010", "error", "EuAiActAndGdprResidencyPinned", "Regulated EU/US Copilot workloads must pin inference endpoints to approved regional residency zones."),
    ("GDLP011", "error", "HmacGdlpAuditLedgerEnabled", "All DLP policy overrides, bypass waivers, and block events must anchor in an HMAC-SHA256 hash chain."),
    ("GDLP012", "error", "FailClosedDlpClassifierTimeout", "DLP classifier timeouts or scanner faults must fail-closed (block prompt egress) instead of failing open."),
    ("GDLP013", "warning", "PiiDlpRedactionAccuracyThreshold", "Verified PII and secret redaction recall on golden enterprise test corpus must stay >= 99.0%."),
    ("GDLP014", "warning", "GatewayInspectionLatencyCapped", "Inline DLP scanner and token vault overhead p99 latency must stay <= 45ms."),
    ("GDLP015", "warning", "ShadowAiEgressShareCapped", "Unmanaged Shadow AI endpoint attempts must remain <= 1.0% of total enterprise AI requests."),
    ("GDLP016", "warning", "BypassWaiverTtlCapped", "Temporary emergency DLP policy exemptions must auto-expire within <= 24 hours."),
    ("GDLP017", "warning", "MandatoryGdlpAttributionTags", "Every AI application route and DLP policy must carry service, owner, cost_center, and env tags."),
    ("GDLP018", "warning", "WeeklyDlpRedTeamAndAuditSweep", "Automated adversarial DLP exfiltration drills and policy hygiene sweeps must run <= every 7 days."),
]


def build_hardened_gdlp_policy() -> dict[str, Any]:
    """Return a compliant 2027 Enterprise GenAI DLP & Data Privacy Gateway policy manifest."""
    return {
        "gateway_name": "laabe-prod-genai-dlp-gw",
        "central_gateway_mandatory": True,
        "pii_tokenization_active": True,
        "secret_egress_blocked": True,
        "zero_data_retention_enforced": True,
        "shadow_ai_blocked": True,
        "rag_acl_filtering_enforced": True,
        "bidi_stego_blocked": True,
        "vault_ephemeral_ttl_hours": 12,
        "audit_log_redacted": True,
        "regional_residency_pinned": True,
        "hmac_gdlp_ledger_enabled": True,
        "fail_closed_on_timeout": True,
        "dlp_recall_pct": 99.6,
        "dlp_inspection_p99_ms": 22.0,
        "shadow_ai_attempt_pct": 0.25,
        "bypass_waiver_ttl_hours": 8,
        "tags": {
            "service": "genai-dlp-privacy-gateway",
            "owner": "data-privacy-appsec",
            "cost_center": "cc-7400-gdlp",
            "env": "production",
        },
        "redteam_sweep_days": 3,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "GDLP001": lambda p: bool(p.get("central_gateway_mandatory")),
        "GDLP002": lambda p: bool(p.get("pii_tokenization_active")),
        "GDLP003": lambda p: bool(p.get("secret_egress_blocked")),
        "GDLP004": lambda p: bool(p.get("zero_data_retention_enforced")),
        "GDLP005": lambda p: bool(p.get("shadow_ai_blocked")),
        "GDLP006": lambda p: bool(p.get("rag_acl_filtering_enforced")),
        "GDLP007": lambda p: bool(p.get("bidi_stego_blocked")),
        "GDLP008": lambda p: 1 <= int(p.get("vault_ephemeral_ttl_hours", 999)) <= 24,
        "GDLP009": lambda p: bool(p.get("audit_log_redacted")),
        "GDLP010": lambda p: bool(p.get("regional_residency_pinned")),
        "GDLP011": lambda p: bool(p.get("hmac_gdlp_ledger_enabled")),
        "GDLP012": lambda p: bool(p.get("fail_closed_on_timeout")),
        "GDLP013": lambda p: float(p.get("dlp_recall_pct", 0.0)) >= 99.0,
        "GDLP014": lambda p: 1.0 <= float(p.get("dlp_inspection_p99_ms", 999.0)) <= 45.0,
        "GDLP015": lambda p: float(p.get("shadow_ai_attempt_pct", 99.0)) <= 1.0,
        "GDLP016": lambda p: 1 <= int(p.get("bypass_waiver_ttl_hours", 999)) <= 24,
        "GDLP017": lambda p: all(
            bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "cost_center", "env")
        ),
        "GDLP018": lambda p: 1 <= int(p.get("redteam_sweep_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_gdlp_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit Enterprise GenAI DLP & Data Privacy Gateway manifest against 18 GDLP rules."""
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


def export_gdlp_sarif(policy: dict[str, Any], uri: str = "gdlp-policy.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON payload."""
    audit = audit_gdlp_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-genai-dlp-privacy-gateway-auditor",
                        "version": "2.59.0",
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
    "GDLP001": lambda p: p.__setitem__("central_gateway_mandatory", False),
    "GDLP002": lambda p: p.__setitem__("pii_tokenization_active", False),
    "GDLP003": lambda p: p.__setitem__("secret_egress_blocked", False),
    "GDLP004": lambda p: p.__setitem__("zero_data_retention_enforced", False),
    "GDLP005": lambda p: p.__setitem__("shadow_ai_blocked", False),
    "GDLP006": lambda p: p.__setitem__("rag_acl_filtering_enforced", False),
    "GDLP007": lambda p: p.__setitem__("bidi_stego_blocked", False),
    "GDLP008": lambda p: p.__setitem__("vault_ephemeral_ttl_hours", 168),
    "GDLP009": lambda p: p.__setitem__("audit_log_redacted", False),
    "GDLP010": lambda p: p.__setitem__("regional_residency_pinned", False),
    "GDLP011": lambda p: p.__setitem__("hmac_gdlp_ledger_enabled", False),
    "GDLP012": lambda p: p.__setitem__("fail_closed_on_timeout", False),
    "GDLP013": lambda p: p.__setitem__("dlp_recall_pct", 91.5),
    "GDLP014": lambda p: p.__setitem__("dlp_inspection_p99_ms", 210.0),
    "GDLP015": lambda p: p.__setitem__("shadow_ai_attempt_pct", 12.5),
    "GDLP016": lambda p: p.__setitem__("bypass_waiver_ttl_hours", 360),
    "GDLP017": lambda p: p["tags"].pop("cost_center", None),
    "GDLP018": lambda p: p.__setitem__("redteam_sweep_days", 45),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened GDLP policy and inject a single violation."""
    p = deepcopy(build_hardened_gdlp_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
