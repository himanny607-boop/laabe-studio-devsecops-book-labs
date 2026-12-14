#!/usr/bin/env python3
"""
Book308 (Lab #107): SaaS Billing Engineering: Idempotent Webhooks & Ledger Reconciliation Auditor.
Zero-dependency Python 3.11+ static configuration auditor (18 rules: SBE001-SBE018) with OASIS SARIF 2.1.0 export.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

RULES: dict[str, dict[str, str]] = {
    "SBE001": {
        "name": "FloatingPointMoneyEnabled",
        "severity": "error",
        "category": "MoneyPrecision",
        "description": "Billing systems must store and compute money strictly in integer minor units (cents), never binary float.",
        "remediation": "Set money_representation = \"integer_minor_units\" and allow_float_currency = false.",
    },
    "SBE002": {
        "name": "MissingWebhookHmacVerification",
        "severity": "error",
        "category": "WebhookSecurity",
        "description": "Incoming PSP webhooks must verify HMAC-SHA256 signatures using constant-time comparison.",
        "remediation": "Set webhook_hmac_verification = true and webhook_constant_time_compare = true.",
    },
    "SBE003": {
        "name": "ExcessiveWebhookReplayWindow",
        "severity": "error",
        "category": "WebhookSecurity",
        "description": "Webhook timestamp tolerance must be <= 300 seconds to prevent replay attacks.",
        "remediation": "Set webhook_replay_window_seconds <= 300 (recommended: 300).",
    },
    "SBE004": {
        "name": "MissingIdempotencyKeyPersistence",
        "severity": "error",
        "category": "Idempotency",
        "description": "Every charge, refund, and webhook handler must persist durable idempotency keys with >= 24h TTL.",
        "remediation": "Set durable_idempotency_store = true and idempotency_ttl_hours >= 24.",
    },
    "SBE005": {
        "name": "MissingOutOfOrderEventGuard",
        "severity": "error",
        "category": "StateMachine",
        "description": "Webhook consumers must enforce monotonic event sequence/version checks so stale webhooks cannot regress state.",
        "remediation": "Set monotonic_event_version_guard = true.",
    },
    "SBE006": {
        "name": "MutableLedgerEntriesAllowed",
        "severity": "error",
        "category": "DoubleEntryLedger",
        "description": "Posted double-entry ledger rows must be strictly append-only; corrections use reversing entries or credit notes.",
        "remediation": "Set ledger_append_only = true and allow_ledger_row_update = false.",
    },
    "SBE007": {
        "name": "UnbalancedJournalEntriesPermitted",
        "severity": "error",
        "category": "DoubleEntryLedger",
        "description": "Every posted journal entry must enforce sum(debits) == sum(credits) per currency at commit time.",
        "remediation": "Set enforce_double_entry_balance = true.",
    },
    "SBE008": {
        "name": "FinalizedInvoiceMutationAllowed",
        "severity": "error",
        "category": "Invoicing",
        "description": "Finalized invoices must be immutable; post-issuance adjustments require numbered Credit Notes.",
        "remediation": "Set finalized_invoice_immutable = true and credit_note_required_for_adjustments = true.",
    },
    "SBE009": {
        "name": "NondeterministicProrationRounding",
        "severity": "warning",
        "category": "Proration",
        "description": "Mid-cycle plan upgrades and downgrades must use explicit deterministic rounding (half_even or half_up).",
        "remediation": "Set proration_rounding_mode = \"half_even\" (or \"half_up\").",
    },
    "SBE010": {
        "name": "MissingDunningStateMachine",
        "severity": "warning",
        "category": "Dunning",
        "description": "Failed recurring renewals require bounded exponential dunning retries and explicit grace-period transitions.",
        "remediation": "Set dunning_retry_schedule_enabled = true and dunning_max_retries between 3 and 8.",
    },
    "SBE011": {
        "name": "UnseparatedTaxAndVatLines",
        "severity": "error",
        "category": "TaxAccounting",
        "description": "Sales tax / VAT must be posted to a dedicated Tax Payable liability account, never booked as SaaS revenue.",
        "remediation": "Set separate_tax_liability_account = true.",
    },
    "SBE012": {
        "name": "MissingChargebackDisputeReserve",
        "severity": "warning",
        "category": "Risk",
        "description": "Disputes and chargebacks must automatically isolate funds into a Dispute Reserve ledger account.",
        "remediation": "Set dispute_reserve_accounting = true.",
    },
    "SBE013": {
        "name": "MissingDailyPspReconciliation",
        "severity": "error",
        "category": "Reconciliation",
        "description": "Automated daily PSP payout-to-ledger reconciliation with zero-cent variance tolerance must be enabled.",
        "remediation": "Set daily_psp_reconciliation_enabled = true and reconciliation_tolerance_cents = 0.",
    },
    "SBE014": {
        "name": "RawPaymentCardDataLogging",
        "severity": "error",
        "category": "PCIScope",
        "description": "Billing logs and webhook archives must never store raw PAN, CVV, or unmasked PSP secret keys.",
        "remediation": "Set log_raw_payment_payloads = false and tokenize_psp_only = true.",
    },
    "SBE015": {
        "name": "MissingDeadLetterQueueForWebhooks",
        "severity": "warning",
        "category": "Resilience",
        "description": "Failed webhook deliveries must route to a durable DLQ with replay tooling and lag alerts.",
        "remediation": "Set webhook_dlq_enabled = true.",
    },
    "SBE016": {
        "name": "MissingDeferredRevenueSchedule",
        "severity": "warning",
        "category": "RevRec",
        "description": "Annual prepaid subscriptions must amortize through Deferred Revenue rather than day-1 revenue recognition.",
        "remediation": "Set deferred_revenue_amortization = true.",
    },
    "SBE017": {
        "name": "HardcodedPspApiOrWebhookSecret",
        "severity": "error",
        "category": "Secrets",
        "description": "PSP live API keys (sk_live_, rk_live_) and webhook signing secrets (whsec_) must load from Vault/KMS.",
        "remediation": "Reference secrets via vault:// or kms:// URIs and remove literal sk_live_/whsec_ values.",
    },
    "SBE018": {
        "name": "MissingAuditLedgerHashChain",
        "severity": "warning",
        "category": "Auditability",
        "description": "Financial ledger snapshots and reconciliation sign-offs should be sealed in an HMAC-SHA256 hash chain.",
        "remediation": "Set ledger_hmac_chain_sealing = true.",
    },
}

SEVERITY_PENALTY = {"error": 12, "warning": 5, "note": 2}
SECRET_PATTERN = re.compile(r"\b(sk_live_[A-Za-z0-9]{12,}|rk_live_[A-Za-z0-9]{12,}|whsec_[A-Za-z0-9]{12,})\b")


@dataclass(frozen=True)
class BillingAuditFinding:
    rule_id: str
    severity: str
    category: str
    message: str
    line: int
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "category": self.category,
            "message": self.message,
            "line": self.line,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


def parse_kv_config(raw_text: str) -> tuple[dict[str, tuple[str, int]], list[str]]:
    kv: dict[str, tuple[str, int]] = {}
    lines = raw_text.splitlines()
    for idx, line in enumerate(lines, 1):
        stripped = line.split("#", 1)[0].strip()
        if not stripped or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        kv[key.strip().lower()] = (val.strip().strip('"').strip("'"), idx)
    return kv, lines


def _is_true(kv: dict[str, tuple[str, int]], key: str) -> tuple[bool, int]:
    if key not in kv:
        return False, 1
    v, ln = kv[key]
    return v.lower() in ("true", "1", "yes", "on"), ln


def _is_false(kv: dict[str, tuple[str, int]], key: str) -> tuple[bool, int]:
    if key not in kv:
        return False, 1
    v, ln = kv[key]
    return v.lower() in ("false", "0", "no", "off"), ln


def hardened_reference_config() -> str:
    return "\n".join(
        [
            "# Production SaaS Billing Engineering, Idempotent Webhooks & Ledger Reference Config (2027)",
            'money_representation = "integer_minor_units"',
            "allow_float_currency = false",
            "webhook_hmac_verification = true",
            "webhook_constant_time_compare = true",
            "webhook_replay_window_seconds = 300",
            "durable_idempotency_store = true",
            "idempotency_ttl_hours = 72",
            "monotonic_event_version_guard = true",
            "ledger_append_only = true",
            "allow_ledger_row_update = false",
            "enforce_double_entry_balance = true",
            "finalized_invoice_immutable = true",
            "credit_note_required_for_adjustments = true",
            'proration_rounding_mode = "half_even"',
            "dunning_retry_schedule_enabled = true",
            "dunning_max_retries = 4",
            "separate_tax_liability_account = true",
            "dispute_reserve_accounting = true",
            "daily_psp_reconciliation_enabled = true",
            "reconciliation_tolerance_cents = 0",
            "log_raw_payment_payloads = false",
            "tokenize_psp_only = true",
            "webhook_dlq_enabled = true",
            "deferred_revenue_amortization = true",
            'psp_api_key_ref = "vault://secret/data/billing/psp-live-key"',
            'webhook_secret_ref = "kms://keys/billing-webhook-hmac-2027"',
            "ledger_hmac_chain_sealing = true",
        ]
    ) + "\n"


def audit_saas_billing_config(raw_text: str, source_name: str = "billing/production.toml") -> list[BillingAuditFinding]:
    kv, lines = parse_kv_config(raw_text)
    findings: list[BillingAuditFinding] = []

    def add(rule_id: str, msg: str, line: int, evidence: str) -> None:
        r = RULES[rule_id]
        findings.append(
            BillingAuditFinding(
                rule_id=rule_id,
                severity=r["severity"],
                category=r["category"],
                message=msg,
                line=max(1, line),
                evidence=evidence[:160],
                remediation=r["remediation"],
            )
        )

    # SBE001
    mrep, mln = kv.get("money_representation", ("float", 1))
    f_false, fln = _is_false(kv, "allow_float_currency")
    if mrep.lower() != "integer_minor_units" or not f_false:
        add("SBE001", "Currency amounts must use integer_minor_units with allow_float_currency = false.", mln if mrep != "integer_minor_units" else fln, f"rep={mrep}, allow_float_false={f_false}")

    # SBE002
    hm_ok, hmln = _is_true(kv, "webhook_hmac_verification")
    ct_ok, ctln = _is_true(kv, "webhook_constant_time_compare")
    if not (hm_ok and ct_ok):
        add("SBE002", "Webhook HMAC verification or constant-time digest comparison is disabled.", min(hmln, ctln), f"hmac={hm_ok}, ct={ct_ok}")

    # SBE003
    rw_raw, rw_ln = kv.get("webhook_replay_window_seconds", ("9999", 1))
    try:
        rw_val = int(rw_raw)
    except ValueError:
        rw_val = 9999
    if rw_val <= 0 or rw_val > 300:
        add("SBE003", "Webhook replay tolerance window exceeds 300 seconds or is invalid.", rw_ln, f"webhook_replay_window_seconds={rw_raw}")

    # SBE004
    id_ok, id_ln = _is_true(kv, "durable_idempotency_store")
    ttl_raw, ttl_ln = kv.get("idempotency_ttl_hours", ("0", 1))
    try:
        ttl_h = int(ttl_raw)
    except ValueError:
        ttl_h = 0
    if not id_ok or ttl_h < 24:
        add("SBE004", "Durable idempotency store is missing or TTL is below 24 hours.", id_ln if not id_ok else ttl_ln, f"store={id_ok}, ttl_hours={ttl_raw}")

    # SBE005
    mo_ok, mo_ln = _is_true(kv, "monotonic_event_version_guard")
    if not mo_ok:
        add("SBE005", "Out-of-order webhook event version guard is disabled.", mo_ln, "monotonic_event_version_guard!=true")

    # SBE006
    ao_ok, ao_ln = _is_true(kv, "ledger_append_only")
    up_false, up_ln = _is_false(kv, "allow_ledger_row_update")
    if not (ao_ok and up_false):
        add("SBE006", "Ledger append-only immutability is not enforced.", min(ao_ln, up_ln), f"append_only={ao_ok}, no_update={up_false}")

    # SBE007
    de_ok, de_ln = _is_true(kv, "enforce_double_entry_balance")
    if not de_ok:
        add("SBE007", "Double-entry debit==credit commit check is disabled.", de_ln, "enforce_double_entry_balance!=true")

    # SBE008
    inv_ok, inv_ln = _is_true(kv, "finalized_invoice_immutable")
    cn_ok, cn_ln = _is_true(kv, "credit_note_required_for_adjustments")
    if not (inv_ok and cn_ok):
        add("SBE008", "Finalized invoices are mutable or credit notes are not required for adjustments.", min(inv_ln, cn_ln), f"immutable={inv_ok}, credit_note={cn_ok}")

    # SBE009
    pr_val, pr_ln = kv.get("proration_rounding_mode", ("none", 1))
    if pr_val.lower() not in ("half_even", "half_up"):
        add("SBE009", "Deterministic proration rounding mode (half_even/half_up) is missing.", pr_ln, f"proration_rounding_mode={pr_val}")

    # SBE010
    du_ok, du_ln = _is_true(kv, "dunning_retry_schedule_enabled")
    dr_raw, dr_ln = kv.get("dunning_max_retries", ("0", 1))
    try:
        dr_val = int(dr_raw)
    except ValueError:
        dr_val = 0
    if not du_ok or dr_val < 3 or dr_val > 8:
        add("SBE010", "Dunning retry schedule is disabled or max retries outside 3..8.", du_ln if not du_ok else dr_ln, f"dunning={du_ok}, max_retries={dr_raw}")

    # SBE011
    tx_ok, tx_ln = _is_true(kv, "separate_tax_liability_account")
    if not tx_ok:
        add("SBE011", "Sales tax / VAT is not separated into a Tax Payable liability account.", tx_ln, "separate_tax_liability_account!=true")

    # SBE012
    dp_ok, dp_ln = _is_true(kv, "dispute_reserve_accounting")
    if not dp_ok:
        add("SBE012", "Chargeback and dispute reserve ledger accounting is disabled.", dp_ln, "dispute_reserve_accounting!=true")

    # SBE013
    rec_ok, rec_ln = _is_true(kv, "daily_psp_reconciliation_enabled")
    tol_raw, tol_ln = kv.get("reconciliation_tolerance_cents", ("100", 1))
    try:
        tol_val = int(tol_raw)
    except ValueError:
        tol_val = 100
    if not rec_ok or tol_val != 0:
        add("SBE013", "Daily PSP reconciliation is disabled or cent variance tolerance is non-zero.", rec_ln if not rec_ok else tol_ln, f"daily={rec_ok}, tol_cents={tol_raw}")

    # SBE014
    log_false, log_ln = _is_false(kv, "log_raw_payment_payloads")
    tok_ok, tok_ln = _is_true(kv, "tokenize_psp_only")
    if not (log_false and tok_ok):
        add("SBE014", "Raw payment payload logging or non-tokenized card handling increases PCI scope.", min(log_ln, tok_ln), f"no_raw_log={log_false}, tokenize={tok_ok}")

    # SBE015
    dlq_ok, dlq_ln = _is_true(kv, "webhook_dlq_enabled")
    if not dlq_ok:
        add("SBE015", "Webhook dead-letter queue (DLQ) is disabled.", dlq_ln, "webhook_dlq_enabled!=true")

    # SBE016
    def_ok, def_ln = _is_true(kv, "deferred_revenue_amortization")
    if not def_ok:
        add("SBE016", "Deferred revenue amortization for prepaid subscriptions is disabled.", def_ln, "deferred_revenue_amortization!=true")

    # SBE017
    secret_hit_line = 0
    secret_ev = ""
    for idx, line in enumerate(lines, 1):
        code_part = line.split("#", 1)[0]
        m = SECRET_PATTERN.search(code_part)
        if m:
            secret_hit_line = idx
            secret_ev = m.group(1)[:12] + "..."
            break
    api_ref, api_ln = kv.get("psp_api_key_ref", ("", 1))
    wh_ref, wh_ln = kv.get("webhook_secret_ref", ("", 1))
    refs_ok = api_ref.startswith(("vault://", "kms://")) and wh_ref.startswith(("vault://", "kms://"))
    if secret_hit_line or not refs_ok:
        add("SBE017", "Hardcoded PSP live secret detected or Vault/KMS secret reference missing.", secret_hit_line or min(api_ln, wh_ln), secret_ev or f"api_ref={api_ref}, wh_ref={wh_ref}")

    # SBE018
    hc_ok, hc_ln = _is_true(kv, "ledger_hmac_chain_sealing")
    if not hc_ok:
        add("SBE018", "Ledger HMAC-SHA256 hash-chain sealing is disabled.", hc_ln, "ledger_hmac_chain_sealing!=true")

    findings.sort(key=lambda f: (f.rule_id, f.line))
    return findings


def compute_readiness_score(findings: list[BillingAuditFinding]) -> dict[str, Any]:
    error_count = sum(1 for f in findings if f.severity == "error")
    warning_count = sum(1 for f in findings if f.severity == "warning")
    penalty = sum(SEVERITY_PENALTY.get(f.severity, 2) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 95 and error_count == 0:
        grade = "A"
    elif score >= 85 and error_count == 0:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    return {
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "error_count": error_count,
        "warning_count": warning_count,
        "release_blocked": error_count > 0,
    }


def export_sarif_210(findings: list[BillingAuditFinding], artifact_uri: str = "billing/production.toml") -> dict[str, Any]:
    rules_meta = [
        {
            "id": rid,
            "name": rinfo["name"],
            "shortDescription": {"text": rinfo["description"]},
            "defaultConfiguration": {"level": rinfo["severity"]},
            "properties": {"category": rinfo["category"], "remediation": rinfo["remediation"]},
        }
        for rid, rinfo in sorted(RULES.items())
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": f.severity,
            "message": {"text": f"{f.message} Remediation: {f.remediation}"},
            "locations": [
                {"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": f.line}}}
            ],
            "properties": {"category": f.category, "evidence": f.evidence},
        }
        for f in findings
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeSaasBillingWebhookAuditor",
                        "version": "2.22.0",
                        "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }


if __name__ == "__main__":
    fl = audit_saas_billing_config(hardened_reference_config())
    print(json.dumps({"scorecard": compute_readiness_score(fl), "sarif_version": export_sarif_210(fl)["version"]}, indent=2))
