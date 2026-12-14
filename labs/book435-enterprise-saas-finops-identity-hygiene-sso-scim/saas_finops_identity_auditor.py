#!/usr/bin/env python3
"""Enterprise SaaS FinOps & SSO/SCIM Identity Hygiene 18-rule auditor + SARIF 2.1.0 exporter."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("SFID001", "error", "SsoMandatoryEnforced", "All Tier-0 and Tier-1 SaaS applications must enforce SAML 2.0 or OIDC SSO without local password bypass."),
    ("SFID002", "error", "ScimAutoDeprovisionMinutesCapped", "SCIM 2.0 automated offboarding must revoke SaaS seats and tokens within <= 15 minutes of HR termination."),
    ("SFID003", "error", "DormantSeatReclamationDaysCapped", "Inactive SaaS licenses with zero SSO logins must be automatically reclaimed within <= 30 days."),
    ("SFID004", "error", "ShadowItOauthDiscoveryEnabled", "Continuous IdP OAuth grant and corporate-card shadow SaaS discovery must be enabled across all org units."),
    ("SFID005", "error", "ZeroPlaintextApiTokensInExports", "SaaS billing exports, SCIM sync logs, and IdP audit streams must redact API tokens, SAML certs, and PII."),
    ("SFID006", "error", "LicenseTierDowngradeAutomationEnabled", "Users consuming read-only features must automatically downgrade from Enterprise/Creator SKUs within 14 days."),
    ("SFID007", "error", "DuplicateCategoryToolConsolidationGate", "New SaaS procurement must block duplicate tools in overlapping categories lacking VP FinOps sign-off."),
    ("SFID008", "error", "RenewalNoticeLeadDaysFloor", "Enterprise SaaS contracts must trigger automated usage-review alerts >= 60 days prior to renewal lock-in."),
    ("SFID009", "error", "AutoRenewalClausesBlockedByDefault", "Silent evergreen auto-renewal clauses must be disabled or opt-out verified in procurement records."),
    ("SFID010", "error", "MfaPhishingResistantCoverageFloor", "Phishing-resistant FIDO2/WebAuthn MFA enforcement across IdP and admin consoles must remain >= 98%."),
    ("SFID011", "error", "HmacSaasFinOpsLedgerEnabled", "License reclamation actions, SCIM revocations, and renewal sign-offs must anchor in an HMAC-SHA256 ledger."),
    ("SFID012", "error", "OrphanedServiceAccountPurgeCap", "Unowned OAuth apps and stale SaaS service tokens must rotate or purge within <= 14 days."),
    ("SFID013", "warning", "ActiveSeatUtilizationFloor", "Paid enterprise SaaS seat utilization must remain >= 82% across core productivity and DevTools suites."),
    ("SFID014", "warning", "JitPrivilegedAccessElevationTtlCapped", "Elevated SaaS admin roles must use Just-in-Time approval with TTL <= 4 hours."),
    ("SFID015", "warning", "ContractBenchmarkVarianceCapped", "Negotiated SaaS per-seat unit price variance against market benchmark must remain <= 5.0%."),
    ("SFID016", "warning", "QuarterlyAccessRecertificationEnforced", "RBAC entitlement and group membership recertification campaigns must complete <= every 90 days."),
    ("SFID017", "warning", "MandatorySaasFinOpsAttributionTags", "Every SaaS subscription record must carry app_id, owner, cost_center, and data_tier tags."),
    ("SFID018", "warning", "WeeklySaasReclamationSweepCadence", "Automated seat utilization and shadow OAuth reclamation sweeps must run <= every 7 days."),
]


def build_hardened_saas_identity_policy() -> dict[str, Any]:
    """Return a compliant 2027 Enterprise SaaS FinOps + SSO/SCIM Identity Hygiene manifest."""
    return {
        "org_name": "laabe-enterprise-saas-prod",
        "sso_mandatory_enforced": True,
        "scim_deprovision_minutes": 8,
        "dormant_seat_reclaim_days": 21,
        "shadow_it_oauth_discovery": True,
        "export_log_secret_redaction": True,
        "tier_downgrade_automation": True,
        "duplicate_tool_consolidation_gate": True,
        "renewal_notice_lead_days": 75,
        "auto_renewal_blocked": True,
        "phishing_resistant_mfa_pct": 99.4,
        "hmac_saas_ledger_enabled": True,
        "orphaned_service_token_days": 7,
        "active_seat_utilization_pct": 88.5,
        "jit_admin_ttl_hours": 2,
        "contract_benchmark_variance_pct": 2.4,
        "access_recert_days": 60,
        "tags": {
            "app_id": "saas-core-suite",
            "owner": "it-finops-iam",
            "cost_center": "cc-4100-saas",
            "data_tier": "confidential",
        },
        "reclamation_sweep_days": 3,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "SFID001": lambda p: bool(p.get("sso_mandatory_enforced")),
        "SFID002": lambda p: 1 <= int(p.get("scim_deprovision_minutes", 999)) <= 15,
        "SFID003": lambda p: 1 <= int(p.get("dormant_seat_reclaim_days", 999)) <= 30,
        "SFID004": lambda p: bool(p.get("shadow_it_oauth_discovery")),
        "SFID005": lambda p: bool(p.get("export_log_secret_redaction")),
        "SFID006": lambda p: bool(p.get("tier_downgrade_automation")),
        "SFID007": lambda p: bool(p.get("duplicate_tool_consolidation_gate")),
        "SFID008": lambda p: int(p.get("renewal_notice_lead_days", 0)) >= 60,
        "SFID009": lambda p: bool(p.get("auto_renewal_blocked")),
        "SFID010": lambda p: float(p.get("phishing_resistant_mfa_pct", 0.0)) >= 98.0,
        "SFID011": lambda p: bool(p.get("hmac_saas_ledger_enabled")),
        "SFID012": lambda p: 1 <= int(p.get("orphaned_service_token_days", 999)) <= 14,
        "SFID013": lambda p: float(p.get("active_seat_utilization_pct", 0.0)) >= 82.0,
        "SFID014": lambda p: 1 <= int(p.get("jit_admin_ttl_hours", 99)) <= 4,
        "SFID015": lambda p: 0.0 <= float(p.get("contract_benchmark_variance_pct", 99.0)) <= 5.0,
        "SFID016": lambda p: 1 <= int(p.get("access_recert_days", 999)) <= 90,
        "SFID017": lambda p: all(
            bool(p.get("tags", {}).get(k)) for k in ("app_id", "owner", "cost_center", "data_tier")
        ),
        "SFID018": lambda p: 1 <= int(p.get("reclamation_sweep_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_saas_identity_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit Enterprise SaaS FinOps & SSO/SCIM Identity Hygiene manifest against 18 SFID rules."""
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


def export_saas_identity_sarif(policy: dict[str, Any], uri: str = "saas-finops-identity-manifest.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON object."""
    audit = audit_saas_identity_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-saas-finops-identity-auditor",
                        "version": "2.54.0",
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
    "SFID001": lambda p: p.__setitem__("sso_mandatory_enforced", False),
    "SFID002": lambda p: p.__setitem__("scim_deprovision_minutes", 240),
    "SFID003": lambda p: p.__setitem__("dormant_seat_reclaim_days", 120),
    "SFID004": lambda p: p.__setitem__("shadow_it_oauth_discovery", False),
    "SFID005": lambda p: p.__setitem__("export_log_secret_redaction", False),
    "SFID006": lambda p: p.__setitem__("tier_downgrade_automation", False),
    "SFID007": lambda p: p.__setitem__("duplicate_tool_consolidation_gate", False),
    "SFID008": lambda p: p.__setitem__("renewal_notice_lead_days", 15),
    "SFID009": lambda p: p.__setitem__("auto_renewal_blocked", False),
    "SFID010": lambda p: p.__setitem__("phishing_resistant_mfa_pct", 74.0),
    "SFID011": lambda p: p.__setitem__("hmac_saas_ledger_enabled", False),
    "SFID012": lambda p: p.__setitem__("orphaned_service_token_days", 90),
    "SFID013": lambda p: p.__setitem__("active_seat_utilization_pct", 52.0),
    "SFID014": lambda p: p.__setitem__("jit_admin_ttl_hours", 48),
    "SFID015": lambda p: p.__setitem__("contract_benchmark_variance_pct", 22.0),
    "SFID016": lambda p: p.__setitem__("access_recert_days", 365),
    "SFID017": lambda p: p["tags"].pop("cost_center", None),
    "SFID018": lambda p: p.__setitem__("reclamation_sweep_days", 45),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened SaaS FinOps & Identity policy and inject a single deterministic violation."""
    p = deepcopy(build_hardened_saas_identity_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
