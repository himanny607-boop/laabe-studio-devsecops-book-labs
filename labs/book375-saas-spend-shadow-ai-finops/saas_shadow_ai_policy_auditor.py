#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 375 Companion Lab (Lab #140): SaaS Spend & Shadow AI FinOps Policy Auditor
18 deterministic rules (SFIN001..SFIN018) with OASIS SARIF 2.1.0 export. Zero third-party deps.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Tuple

RuleSpec = Tuple[str, str, str, Callable[[Dict[str, Any]], bool], str]


def build_hardened_saas_finops_policy() -> Dict[str, Any]:
    return {
        "identity_and_licenses": {
            "require_sso_enforcement_all_saas": True,
            "scim_deprovision_sla_hours": 4,
            "dormant_seat_reclaim_days": 30,
            "block_unreviewed_auto_renewals": True,
            "tier_rightsizing_enabled": True,
        },
        "shadow_ai_governance": {
            "block_unapproved_shadow_ai_spend": True,
            "central_ai_gateway_required": True,
            "max_ai_copilot_seats_per_user": 1,
            "oauth_app_allowlist_enforced": True,
            "cost_center_owner_tags_required": True,
        },
        "security_and_procurement": {
            "dlp_shadow_ai_egress_guard_enabled": True,
            "virtual_card_spend_caps_enabled": True,
            "max_tools_per_category": 2,
            "monthly_addon_audit_enabled": True,
            "ai_vendor_soc2_review_required": True,
        },
        "finops_controls": {
            "min_utilization_before_expansion_pct": 80,
            "shadow_ai_spend_circuit_breaker": True,
            "renewal_and_budget_alert_pct": 80,
        },
    }


def _get(d: Dict[str, Any], section: str, key: str, default: Any = None) -> Any:
    sec = d.get(section)
    if not isinstance(sec, dict):
        return default
    return sec.get(key, default)


RULE_CATALOG: List[RuleSpec] = [
    ("SFIN001", "error", "Enforce corporate SSO (SAML/OIDC) across all Tier-1 SaaS applications", lambda p: _get(p, "identity_and_licenses", "require_sso_enforcement_all_saas") is True, "Enforce SAML 2.0 or OIDC SSO on all approved SaaS subscriptions."),
    ("SFIN002", "error", "Deprovision SCIM SaaS seats within <= 24 hours of HR offboarding", lambda p: isinstance(_get(p, "identity_and_licenses", "scim_deprovision_sla_hours"), (int, float)) and 0 < _get(p, "identity_and_licenses", "scim_deprovision_sla_hours") <= 24, "Automate SCIM seat revocation within 24 hours of offboarding."),
    ("SFIN003", "error", "Reclaim dormant SaaS seats after <= 30 days of inactivity", lambda p: isinstance(_get(p, "identity_and_licenses", "dormant_seat_reclaim_days"), (int, float)) and 7 <= _get(p, "identity_and_licenses", "dormant_seat_reclaim_days") <= 30, "Trigger automated license reclamation workflows at <= 30 days idle."),
    ("SFIN004", "warning", "Block silent SaaS auto-renewals without 60-day owner & FinOps review", lambda p: _get(p, "identity_and_licenses", "block_unreviewed_auto_renewals") is True, "Require FinOps and business-owner sign-off prior to contract auto-renewal."),
    ("SFIN005", "warning", "Rightsize paid Enterprise seats down to Viewer/Basic for read-only users", lambda p: _get(p, "identity_and_licenses", "tier_rightsizing_enabled") is True, "Downgrade low-activity Enterprise seats to read-only or free viewer tiers."),
    ("SFIN006", "error", "Block unapproved consumer GenAI / Shadow AI spend on corporate cards", lambda p: _get(p, "shadow_ai_governance", "block_unapproved_shadow_ai_spend") is True, "Decline unapproved Shadow AI SaaS charges via expense policy rules."),
    ("SFIN007", "error", "Route enterprise LLM & AI usage through central SSO-backed AI Gateway", lambda p: _get(p, "shadow_ai_governance", "central_ai_gateway_required") is True, "Consolidate fragmented AI subscriptions onto the governed corporate AI Gateway."),
    ("SFIN008", "warning", "Cap duplicate AI coding/writing copilot seats <= 1 per employee", lambda p: isinstance(_get(p, "shadow_ai_governance", "max_ai_copilot_seats_per_user"), (int, float)) and 1 <= _get(p, "shadow_ai_governance", "max_ai_copilot_seats_per_user") <= 1, "Eliminate overlapping AI assistant seats assigned to the same user."),
    ("SFIN009", "error", "Enforce corporate OAuth app consent allowlist to stop shadow SaaS plugins", lambda p: _get(p, "shadow_ai_governance", "oauth_app_allowlist_enforced") is True, "Restrict Google Workspace / Microsoft 365 OAuth grants to approved apps."),
    ("SFIN010", "warning", "Require cost_center and business_owner tags on 100% of SaaS contracts", lambda p: _get(p, "shadow_ai_governance", "cost_center_owner_tags_required") is True, "Mandate FOCUS cost_center and owner metadata on every SaaS ledger entry."),
    ("SFIN011", "error", "Block raw PII, source code, and secrets from Shadow AI egress endpoints", lambda p: _get(p, "security_and_procurement", "dlp_shadow_ai_egress_guard_enabled") is True, "Deploy browser/CASB DLP rules blocking sensitive uploads to unvetted AI tools."),
    ("SFIN012", "error", "Enforce virtual corporate cards with hard monthly caps for SaaS/AI trials", lambda p: _get(p, "security_and_procurement", "virtual_card_spend_caps_enabled") is True, "Issue single-vendor virtual cards with strict monthly ceiling limits."),
    ("SFIN013", "warning", "Consolidate overlapping SaaS tools to <= 2 vendors per functional category", lambda p: isinstance(_get(p, "security_and_procurement", "max_tools_per_category"), (int, float)) and 1 <= _get(p, "security_and_procurement", "max_tools_per_category") <= 2, "Standardize redundant project, BI, or AI point tools per category."),
    ("SFIN014", "warning", "Run monthly audits on unused premium add-ons and idle sandbox tiers", lambda p: _get(p, "security_and_procurement", "monthly_addon_audit_enabled") is True, "Prune unused storage packs, API add-ons, and idle staging SaaS workspaces."),
    ("SFIN015", "error", "Require SOC 2 / DPIA vendor security review before onboarding AI SaaS", lambda p: _get(p, "security_and_procurement", "ai_vendor_soc2_review_required") is True, "Complete zero-training DPA and SOC 2 checks before enabling AI SaaS vendors."),
    ("SFIN016", "warning", "Require >= 75% active seat utilization before approving license expansion", lambda p: isinstance(_get(p, "finops_controls", "min_utilization_before_expansion_pct"), (int, float)) and 75 <= _get(p, "finops_controls", "min_utilization_before_expansion_pct") <= 100, "Block net-new license purchases when active utilization is below 75%."),
    ("SFIN017", "error", "Enable real-time Shadow AI discovery & expense-spike circuit breaker", lambda p: _get(p, "finops_controls", "shadow_ai_spend_circuit_breaker") is True, "Trip automated card/OAuth containment when unapproved AI spend spikes."),
    ("SFIN018", "warning", "Trigger SaaS renewal and AI token budget alerts at 75%..90% pace", lambda p: isinstance(_get(p, "finops_controls", "renewal_and_budget_alert_pct"), (int, float)) and 75 <= _get(p, "finops_controls", "renewal_and_budget_alert_pct") <= 90, "Alert FinOps and squad leads when SaaS/AI spend pace crosses 75%-90%."),
]


def audit_saas_finops_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(policy, dict):
        policy = {}
    findings: List[Dict[str, Any]] = []
    sarif_results: List[Dict[str, Any]] = []
    blocking_failed = False

    for rule_id, level, title, predicate, remediation in RULE_CATALOG:
        ok = False
        try:
            ok = bool(predicate(policy))
        except Exception:
            ok = False
        if not ok:
            if level == "error":
                blocking_failed = True
            findings.append({
                "rule_id": rule_id,
                "level": level,
                "title": title,
                "remediation": remediation,
            })
            sarif_results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{title} — {remediation}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "saas-shadow-ai-finops-policy.json"}}}],
            })

    total = len(RULE_CATALOG)
    failed = len(findings)
    score = round(((total - failed) / total) * 100)
    return {
        "passed": failed == 0,
        "blocking_failed": blocking_failed,
        "score": score,
        "total_rules": total,
        "failed_rules": failed,
        "findings": findings,
        "sarif": {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Laabe SaaS & Shadow AI FinOps Auditor",
                            "version": "2.39.0",
                            "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        }
                    },
                    "results": sarif_results,
                }
            ],
        },
    }
