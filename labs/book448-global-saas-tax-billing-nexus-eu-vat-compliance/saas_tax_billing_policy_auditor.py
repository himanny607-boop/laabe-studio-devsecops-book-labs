#!/usr/bin/env python3
"""Global SaaS Tax & Billing 18-rule static auditor + OASIS SARIF 2.1.0 exporter."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("GSTB001", "error", "UsEconomicNexusTrackerEnabled", "Rolling 12-month US state economic nexus ($100k / 200 txns) monitoring must be active."),
    ("GSTB002", "error", "EuVatOssDualEvidenceEnforced", "EU B2C SaaS sales must verify >= 2 non-contradictory location proofs (IP, billing, BIN)."),
    ("GSTB003", "error", "B2bViesVatReverseChargeVerified", "EU B2B reverse-charge exemptions require live or cached VIES VAT ID validation proof."),
    ("GSTB004", "error", "ZeroTaxCalculationRoundingImbalance", "Tax calculation and invoice splits must use integer micro-cents with zero imbalance."),
    ("GSTB005", "error", "ImmutableSequentialInvoiceNumbering", "Issued SaaS tax invoices must follow gap-free sequential numbering and credit-note reversals."),
    ("GSTB006", "error", "IdempotentBillingWebhookLedger", "Payment and tax webhooks must deduplicate via idempotency keys before mutating ledgers."),
    ("GSTB007", "error", "ZeroPlaintextCardPanOrTinInLogs", "Billing exports, tax logs, and webhook payloads must redact PANs, SSNs, EINs, and API keys."),
    ("GSTB008", "error", "TaxJurisdictionProductCodeMapped", "Every SaaS SKU must map to an explicit jurisdiction-aware taxability code (SaaS vs B2B)."),
    ("GSTB009", "error", "HmacTaxFilingAuditLedgerEnabled", "All tax rate overrides, nexus registrations, and OSS filings must anchor in HMAC-SHA256."),
    ("GSTB010", "error", "AutomatedFilingSlaWithinDeadline", "Monthly/quarterly US sales tax and EU OSS returns must submit <= 15 days post-period."),
    ("GSTB011", "error", "ZeroUnregisteredBreachedNexusStates", "No US state exceeding 100% economic nexus threshold may operate unregistered."),
    ("GSTB012", "error", "CreditNoteReversalPreservesAuditTrail", "Refunds and voids must issue immutable credit notes rather than mutating finalized invoices."),
    ("GSTB013", "warning", "NexusMonitoringCoverageTarget", "At least 100% of active billing currencies and US states must feed the nexus engine."),
    ("GSTB014", "warning", "EuVatEvidenceMatchRateTarget", "EU B2C dual location evidence match rate must remain >= 98.0%."),
    ("GSTB015", "warning", "ViesValidationAvailabilityTarget", "VIES VAT validation pipeline success rate with retry cache must stay >= 99.0%."),
    ("GSTB016", "warning", "AutomatedDunningAndTaxRetryEnabled", "Failed tax-inclusive renewal invoices must follow deterministic dunning before write-off."),
    ("GSTB017", "warning", "MandatoryGstbAttributionTags", "Every billing pipeline and tax ledger must carry service, owner, cost_center, and env tags."),
    ("GSTB018", "warning", "WeeklyTaxAndNexusReconciliationSweep", "Automated tax-to-bank ledger and nexus threshold sweeps must run <= every 7 days."),
]


def build_hardened_gstb_policy() -> dict[str, Any]:
    """Return a compliant 2027 Global SaaS Tax & Billing Engineering policy manifest."""
    return {
        "org_name": "laabe-global-saas-tax-prod",
        "us_nexus_tracker_enabled": True,
        "eu_vat_min_location_proofs": 2,
        "vies_reverse_charge_verified": True,
        "micro_cent_imbalance": 0,
        "sequential_invoice_enforced": True,
        "idempotent_webhook_ledger_enabled": True,
        "pii_pan_redaction_enabled": True,
        "sku_tax_code_mapped": True,
        "hmac_gstb_ledger_enabled": True,
        "filing_sla_days": 7,
        "unregistered_breached_states": 0,
        "credit_note_reversal_only": True,
        "nexus_monitoring_coverage_pct": 100.0,
        "eu_vat_evidence_match_pct": 99.4,
        "vies_validation_uptime_pct": 99.8,
        "automated_dunning_enabled": True,
        "tags": {
            "service": "global-tax-billing-core",
            "owner": "finops-tax-engineering",
            "cost_center": "cc-7200-gstb",
            "env": "production",
        },
        "reconciliation_sweep_days": 2,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "GSTB001": lambda p: bool(p.get("us_nexus_tracker_enabled")),
        "GSTB002": lambda p: int(p.get("eu_vat_min_location_proofs", 0)) >= 2,
        "GSTB003": lambda p: bool(p.get("vies_reverse_charge_verified")),
        "GSTB004": lambda p: int(p.get("micro_cent_imbalance", 999)) == 0,
        "GSTB005": lambda p: bool(p.get("sequential_invoice_enforced")),
        "GSTB006": lambda p: bool(p.get("idempotent_webhook_ledger_enabled")),
        "GSTB007": lambda p: bool(p.get("pii_pan_redaction_enabled")),
        "GSTB008": lambda p: bool(p.get("sku_tax_code_mapped")),
        "GSTB009": lambda p: bool(p.get("hmac_gstb_ledger_enabled")),
        "GSTB010": lambda p: 1 <= int(p.get("filing_sla_days", 99)) <= 15,
        "GSTB011": lambda p: int(p.get("unregistered_breached_states", 99)) == 0,
        "GSTB012": lambda p: bool(p.get("credit_note_reversal_only")),
        "GSTB013": lambda p: float(p.get("nexus_monitoring_coverage_pct", 0.0)) >= 100.0,
        "GSTB014": lambda p: float(p.get("eu_vat_evidence_match_pct", 0.0)) >= 98.0,
        "GSTB015": lambda p: float(p.get("vies_validation_uptime_pct", 0.0)) >= 99.0,
        "GSTB016": lambda p: bool(p.get("automated_dunning_enabled")),
        "GSTB017": lambda p: all(
            bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "cost_center", "env")
        ),
        "GSTB018": lambda p: 1 <= int(p.get("reconciliation_sweep_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_gstb_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit Global SaaS Tax & Billing policy manifest against 18 GSTB rules."""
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


def export_gstb_sarif(policy: dict[str, Any], uri: str = "gstb-policy.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON payload."""
    audit = audit_gstb_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-global-saas-tax-billing-auditor",
                        "version": "2.57.0",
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
    "GSTB001": lambda p: p.__setitem__("us_nexus_tracker_enabled", False),
    "GSTB002": lambda p: p.__setitem__("eu_vat_min_location_proofs", 1),
    "GSTB003": lambda p: p.__setitem__("vies_reverse_charge_verified", False),
    "GSTB004": lambda p: p.__setitem__("micro_cent_imbalance", 42),
    "GSTB005": lambda p: p.__setitem__("sequential_invoice_enforced", False),
    "GSTB006": lambda p: p.__setitem__("idempotent_webhook_ledger_enabled", False),
    "GSTB007": lambda p: p.__setitem__("pii_pan_redaction_enabled", False),
    "GSTB008": lambda p: p.__setitem__("sku_tax_code_mapped", False),
    "GSTB009": lambda p: p.__setitem__("hmac_gstb_ledger_enabled", False),
    "GSTB010": lambda p: p.__setitem__("filing_sla_days", 45),
    "GSTB011": lambda p: p.__setitem__("unregistered_breached_states", 3),
    "GSTB012": lambda p: p.__setitem__("credit_note_reversal_only", False),
    "GSTB013": lambda p: p.__setitem__("nexus_monitoring_coverage_pct", 76.0),
    "GSTB014": lambda p: p.__setitem__("eu_vat_evidence_match_pct", 89.0),
    "GSTB015": lambda p: p.__setitem__("vies_validation_uptime_pct", 91.0),
    "GSTB016": lambda p: p.__setitem__("automated_dunning_enabled", False),
    "GSTB017": lambda p: p["tags"].pop("cost_center", None),
    "GSTB018": lambda p: p.__setitem__("reconciliation_sweep_days", 31),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened GSTB policy and inject a single violation."""
    p = deepcopy(build_hardened_gstb_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
