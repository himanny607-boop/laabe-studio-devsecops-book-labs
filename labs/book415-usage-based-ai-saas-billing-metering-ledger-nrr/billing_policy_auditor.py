#!/usr/bin/env python3
"""Usage-Based AI & SaaS Billing Architecture 18-rule static auditor + SARIF 2.1.0 exporter."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("BILL001", "error", "IdempotentEventDeduplication", "Usage metering ingestion must enforce deterministic idempotency keys per event ID and tenant."),
    ("BILL002", "error", "IntegerMinorUnitArithmetic", "All rating, tax, credit-burn, and invoice totals must use integer micro-units or cents (no IEEE-754 floats)."),
    ("BILL003", "error", "DoubleEntryImmutableLedger", "Billing ledger postings must balance sum(debits) == sum(credits) in append-only immutable records."),
    ("BILL004", "error", "BoundedMeteringLagSla", "Streaming metering pipeline lag from event emission to rated ledger entry must remain <= 60 seconds."),
    ("BILL005", "error", "PrepaidCreditAtomicReservation", "AI token and seat credit drawdowns must use atomic compare-and-swap reservations to block negative-balance race conditions."),
    ("BILL006", "error", "HardSpendCapCircuitBreaker", "Enterprise and self-serve tenants must support automated hard spend circuit breakers and webhook alerts."),
    ("BILL007", "error", "VersionedPricingCatalogPinning", "Active customer subscriptions must pin immutable versioned price-book SHA-256 digests."),
    ("BILL008", "error", "WebhookHmacAndReplayGuard", "Payment and billing webhooks must verify HMAC-SHA256 signatures within a <= 300s replay window."),
    ("BILL009", "error", "LateArrivingUsageWindow", "Metering pipelines must reconcile late-arriving usage events within a bounded <= 24h settlement grace window."),
    ("BILL010", "error", "AutomatedDunningRetryBackoff", "Failed invoice collection must run smart dunning with exponential backoff and <= 4 retry attempts."),
    ("BILL011", "error", "TaxJurisdictionAndVatIdCheck", "Global B2B invoicing must validate tax jurisdiction, reverse-charge VAT IDs, and W-8/W-9 status before finalization."),
    ("BILL012", "error", "ZeroRawPaymentSecretsInLogs", "Metering, rating, and invoice pipelines must redact Stripe keys, webhook secrets, and PAN tokens."),
    ("BILL013", "warning", "TieredAiGrossMarginFloor", "Usage-based AI SKU pricing must maintain >= 65% projected gross margin after foundation-model COGS."),
    ("BILL014", "warning", "HybridBasePlusUsageMix", "Enterprise SaaS plans should pair predictable base platform commitments with elastic usage tiers."),
    ("BILL015", "warning", "ShadowPriceBookReplayCheck", "Pricing changes must pass >= 7-day historical usage shadow replay before customer rollout."),
    ("BILL016", "warning", "ProactiveUsageThresholdAlerts", "Tenants must receive automated notifications at 75% and 90% of committed monthly token/API quotas."),
    ("BILL017", "warning", "MandatoryFinOpsBillingTags", "Every rated usage SKU must carry service, owner, cost_center, and env attribution tags."),
    ("BILL018", "warning", "WeeklyUnbilledLeakageReconcile", "Raw gateway logs vs. rated invoice totals must reconcile at least every 7 days with <= 0.25% leakage."),
]


def build_hardened_billing_policy() -> dict[str, Any]:
    """Return a compliant 2027 Usage-Based AI & SaaS Billing manifest."""
    return {
        "platform_name": "laabe-ai-billing-core-prod",
        "idempotent_event_dedup_enabled": True,
        "integer_minor_units_only": True,
        "double_entry_immutable_ledger": True,
        "max_metering_lag_sec": 15,
        "atomic_credit_reservation_enabled": True,
        "hard_spend_circuit_breaker_enabled": True,
        "price_book_sha256_pinned": True,
        "webhook_hmac_replay_window_sec": 180,
        "late_event_settlement_hours": 12,
        "dunning_max_retries": 4,
        "tax_vat_jurisdiction_validation": True,
        "secret_and_pan_redaction_enabled": True,
        "projected_ai_gross_margin_pct": 74.0,
        "hybrid_base_plus_usage_enabled": True,
        "shadow_pricebook_replay_days": 14,
        "proactive_quota_alerts_pct": [75, 90],
        "tags": {
            "service": "ai-metering-ledger",
            "owner": "revenue-eng",
            "cost_center": "cc-4150",
            "env": "prod",
        },
        "leakage_reconciliation_interval_days": 7,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "BILL001": lambda p: bool(p.get("idempotent_event_dedup_enabled")),
        "BILL002": lambda p: bool(p.get("integer_minor_units_only")),
        "BILL003": lambda p: bool(p.get("double_entry_immutable_ledger")),
        "BILL004": lambda p: 1 <= int(p.get("max_metering_lag_sec", 9999)) <= 60,
        "BILL005": lambda p: bool(p.get("atomic_credit_reservation_enabled")),
        "BILL006": lambda p: bool(p.get("hard_spend_circuit_breaker_enabled")),
        "BILL007": lambda p: bool(p.get("price_book_sha256_pinned")),
        "BILL008": lambda p: 1 <= int(p.get("webhook_hmac_replay_window_sec", 9999)) <= 300,
        "BILL009": lambda p: 1 <= int(p.get("late_event_settlement_hours", 999)) <= 24,
        "BILL010": lambda p: 1 <= int(p.get("dunning_max_retries", 0)) <= 4,
        "BILL011": lambda p: bool(p.get("tax_vat_jurisdiction_validation")),
        "BILL012": lambda p: bool(p.get("secret_and_pan_redaction_enabled")),
        "BILL013": lambda p: float(p.get("projected_ai_gross_margin_pct", 0.0)) >= 65.0,
        "BILL014": lambda p: bool(p.get("hybrid_base_plus_usage_enabled")),
        "BILL015": lambda p: int(p.get("shadow_pricebook_replay_days", 0)) >= 7,
        "BILL016": lambda p: set(p.get("proactive_quota_alerts_pct", [])) >= {75, 90},
        "BILL017": lambda p: all(bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "cost_center", "env")),
        "BILL018": lambda p: 1 <= int(p.get("leakage_reconciliation_interval_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_billing_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit usage-based billing manifest against all 18 BILL rules."""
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


def export_billing_sarif(policy: dict[str, Any], uri: str = "billing-architecture-manifest.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON object."""
    audit = audit_billing_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-usage-billing-auditor",
                        "version": "2.49.0",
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
    "BILL001": lambda p: p.__setitem__("idempotent_event_dedup_enabled", False),
    "BILL002": lambda p: p.__setitem__("integer_minor_units_only", False),
    "BILL003": lambda p: p.__setitem__("double_entry_immutable_ledger", False),
    "BILL004": lambda p: p.__setitem__("max_metering_lag_sec", 420),
    "BILL005": lambda p: p.__setitem__("atomic_credit_reservation_enabled", False),
    "BILL006": lambda p: p.__setitem__("hard_spend_circuit_breaker_enabled", False),
    "BILL007": lambda p: p.__setitem__("price_book_sha256_pinned", False),
    "BILL008": lambda p: p.__setitem__("webhook_hmac_replay_window_sec", 3600),
    "BILL009": lambda p: p.__setitem__("late_event_settlement_hours", 96),
    "BILL010": lambda p: p.__setitem__("dunning_max_retries", 0),
    "BILL011": lambda p: p.__setitem__("tax_vat_jurisdiction_validation", False),
    "BILL012": lambda p: p.__setitem__("secret_and_pan_redaction_enabled", False),
    "BILL013": lambda p: p.__setitem__("projected_ai_gross_margin_pct", 41.5),
    "BILL014": lambda p: p.__setitem__("hybrid_base_plus_usage_enabled", False),
    "BILL015": lambda p: p.__setitem__("shadow_pricebook_replay_days", 0),
    "BILL016": lambda p: p.__setitem__("proactive_quota_alerts_pct", []),
    "BILL017": lambda p: p["tags"].pop("cost_center", None),
    "BILL018": lambda p: p.__setitem__("leakage_reconciliation_interval_days", 30),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened billing policy and inject a single deterministic violation."""
    p = deepcopy(build_hardened_billing_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
