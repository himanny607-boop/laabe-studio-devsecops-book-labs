#!/usr/bin/env python3
"""
Book260 — 2027 Stripe Subscription Billing, Dunning & Churn Engineering
Module 1: 18-Rule Stripe Webhook, Billing State-Machine & Dunning Auditor (STR001-STR018)
Zero third-party dependencies (Python 3.11+ stdlib only). Supports JSON & OASIS SARIF 2.1.0 output.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

RULES: dict[str, dict[str, str]] = {
    "STR001": {
        "title": "Missing Stripe webhook HMAC-SHA256 signature verification",
        "severity": "CRITICAL",
        "cwe": "CWE-345",
        "remediation": "Verify Stripe-Signature header over raw request bytes via construct_event() or HMAC-SHA256 before processing.",
    },
    "STR002": {
        "title": "Hardcoded Stripe API or webhook signing secret in source",
        "severity": "CRITICAL",
        "cwe": "CWE-798",
        "remediation": "Load Stripe API keys and webhook secrets exclusively from environment variables or a KMS vault.",
    },
    "STR003": {
        "title": "Webhook payload JSON-parsed before signature verification",
        "severity": "CRITICAL",
        "cwe": "CWE-347",
        "remediation": "Pass exact raw HTTP body bytes to signature verification before calling json.loads().",
    },
    "STR004": {
        "title": "Missing or overly loose webhook timestamp replay tolerance (>300s)",
        "severity": "HIGH",
        "cwe": "CWE-294",
        "remediation": "Enforce timestamp tolerance <= 300 seconds to prevent webhook replay attacks.",
    },
    "STR005": {
        "title": "Missing webhook event idempotency deduplication ledger",
        "severity": "CRITICAL",
        "cwe": "CWE-841",
        "remediation": "Persist processed stripe_event_id with a UNIQUE constraint before mutating subscription entitlements.",
    },
    "STR006": {
        "title": "Missing Idempotency-Key on mutating Stripe API write call",
        "severity": "HIGH",
        "cwe": "CWE-841",
        "remediation": "Pass deterministic Idempotency-Key headers on all subscription, invoice, refund, and checkout create requests.",
    },
    "STR007": {
        "title": "Floating-point arithmetic used for currency or proration math",
        "severity": "HIGH",
        "cwe": "CWE-682",
        "remediation": "Represent all currency amounts in integer minor units (cents) or exact Decimal; never use binary float.",
    },
    "STR008": {
        "title": "Blocking synchronous side effects inside webhook HTTP handler",
        "severity": "MEDIUM",
        "cwe": "CWE-400",
        "remediation": "Verify signature, enqueue event durably, and return HTTP 200 within 2 seconds to prevent Stripe retry storms.",
    },
    "STR009": {
        "title": "Client-controlled price or unit_amount trusted in checkout creation",
        "severity": "CRITICAL",
        "cwe": "CWE-472",
        "remediation": "Resolve Stripe price_id exclusively from a server-side allowlisted plan catalog.",
    },
    "STR010": {
        "title": "Missing mandatory subscription lifecycle webhook handlers",
        "severity": "HIGH",
        "cwe": "CWE-755",
        "remediation": "Handle invoice.paid, invoice.payment_failed, customer.subscription.updated, and customer.subscription.deleted.",
    },
    "STR011": {
        "title": "Dunning policy retries hard-decline card codes (fraud/stolen/lost)",
        "severity": "HIGH",
        "cwe": "CWE-840",
        "remediation": "Immediately halt automatic retries on hard declines (fraudulent, stolen_card, lost_card, pickup_card).",
    },
    "STR012": {
        "title": "Missing out-of-order webhook sequence/timestamp monotonicity guard",
        "severity": "HIGH",
        "cwe": "CWE-362",
        "remediation": "Compare incoming event.created against last_applied_event_ts per subscription before overwriting local state.",
    },
    "STR013": {
        "title": "Zero grace period causes immediate customer lockout on soft decline",
        "severity": "MEDIUM",
        "cwe": "CWE-840",
        "remediation": "Grant a 7-14 day past_due dunning grace window with in-app card-update banners before revoking access.",
    },
    "STR014": {
        "title": "Missing 3DS2 / SCA invoice.payment_action_required handling",
        "severity": "MEDIUM",
        "cwe": "CWE-287",
        "remediation": "Listen for invoice.payment_action_required and email the Stripe hosted_invoice_url for customer SCA confirmation.",
    },
    "STR015": {
        "title": "Missing charge.dispute.created chargeback alert workflow",
        "severity": "MEDIUM",
        "cwe": "CWE-778",
        "remediation": "Handle charge.dispute.created immediately to alert ops, freeze abuse accounts, and gather evidence before deadline.",
    },
    "STR016": {
        "title": "Stripe API version not pinned in client configuration",
        "severity": "LOW",
        "cwe": "CWE-1104",
        "remediation": "Pin an explicit Stripe API version string (e.g., 2026-09-30.clover) so webhook schemas stay deterministic.",
    },
    "STR017": {
        "title": "Non-constant-time signature comparison risks timing side channel",
        "severity": "HIGH",
        "cwe": "CWE-208",
        "remediation": "Always verify HMAC digests with hmac.compare_digest() rather than == or !=.",
    },
    "STR018": {
        "title": "Missing daily Stripe Balance Transaction ledger reconciliation",
        "severity": "LOW",
        "cwe": "CWE-1059",
        "remediation": "Schedule an automated daily job reconciling internal ledger cents against Stripe Balance Transactions.",
    },
}

SEVERITY_PENALTY = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6, "LOW": 3}
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
HARD_DECLINES = {"fraudulent", "stolen_card", "lost_card", "pickup_card", "restricted_card"}
REQUIRED_EVENTS = {
    "invoice.paid",
    "invoice.payment_failed",
    "customer.subscription.updated",
    "customer.subscription.deleted",
}


@dataclass
class BillingFinding:
    rule_id: str
    severity: str
    title: str
    message: str
    file_path: str
    line: int
    cwe: str
    remediation: str


@dataclass
class BillingAuditReport:
    target: str
    findings: list[BillingFinding] = field(default_factory=list)
    score: int = 100
    grade: str = "A"
    production_ready: bool = True

    def finalize(self) -> "BillingAuditReport":
        deduct = sum(SEVERITY_PENALTY.get(f.severity, 5) for f in self.findings)
        self.score = max(0, 100 - deduct)
        if self.score >= 90 and not any(f.severity == "CRITICAL" for f in self.findings):
            self.grade = "A"
        elif self.score >= 75:
            self.grade = "B"
        elif self.score >= 60:
            self.grade = "C"
        elif self.score >= 40:
            self.grade = "D"
        else:
            self.grade = "F"
        self.production_ready = not any(f.severity in ("CRITICAL", "HIGH") for f in self.findings)
        return self

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "score": self.score,
            "grade": self.grade,
            "production_ready": self.production_ready,
            "finding_count": len(self.findings),
            "findings": [asdict(f) for f in self.findings],
        }

    def to_sarif(self) -> dict[str, Any]:
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "LaabeStripeBillingSecurityAuditor",
                            "version": "2027.1.0",
                            "rules": [
                                {
                                    "id": rid,
                                    "shortDescription": {"text": meta["title"]},
                                    "help": {"text": meta["remediation"]},
                                    "properties": {"security-severity": meta["severity"], "cwe": meta["cwe"]},
                                }
                                for rid, meta in sorted(RULES.items())
                            ],
                        }
                    },
                    "results": [
                        {
                            "ruleId": f.rule_id,
                            "level": SARIF_LEVEL.get(f.severity, "warning"),
                            "message": {"text": f.message},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": f.file_path},
                                        "region": {"startLine": max(1, f.line)},
                                    }
                                }
                            ],
                        }
                        for f in self.findings
                    ],
                }
            ],
        }


def _add(findings: list[BillingFinding], rule_id: str, msg: str, fpath: str, line: int) -> None:
    meta = RULES[rule_id]
    findings.append(
        BillingFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            title=meta["title"],
            message=msg,
            file_path=fpath,
            line=line,
            cwe=meta["cwe"],
            remediation=meta["remediation"],
        )
    )


def audit_stripe_billing(
    *,
    handler_code: str = "",
    billing_config: dict[str, Any] | None = None,
    target_name: str = "stripe-billing-service",
) -> BillingAuditReport:
    """Audit Stripe webhook handler code and billing/dunning configuration across STR001-STR018."""
    findings: list[BillingFinding] = []
    cfg = billing_config or {}
    code = handler_code or ""

    # STR001: Signature verification
    if code.strip() or "verify_webhook_signature" in cfg:
        has_sig = (
            bool(re.search(r"(construct_event|verify_stripe_signature|verify_signature|hmac\.new)", code))
            or cfg.get("verify_webhook_signature") is True
        )
        if cfg.get("verify_webhook_signature") is False or not has_sig:
            _add(findings, "STR001", "Webhook handler lacks HMAC-SHA256 Stripe-Signature verification.", "webhook.py", 1)

    # STR002: Hardcoded live/webhook keys
    key_pat = re.compile(r"""['"](?:sk_live_|rk_live_|whsec_)[A-Za-z0-9_]{12,}['"]""")
    for m_key in key_pat.finditer(code):
        ln = code[: m_key.start()].count("\n") + 1
        _add(findings, "STR002", "Hardcoded Stripe secret key or webhook signing secret detected.", "webhook.py", ln)

    # STR003: JSON parsed before signature check
    m_json = re.search(r"json\.loads\s*\(|request\.json\b|request\.get_json\s*\(", code)
    m_ver = re.search(r"(construct_event|verify_stripe_signature|verify_signature)", code)
    if m_json and m_ver and m_json.start() < m_ver.start():
        ln = code[: m_json.start()].count("\n") + 1
        _add(findings, "STR003", "Payload parsed as JSON before raw-body HMAC signature verification.", "webhook.py", ln)

    # STR004: Timestamp replay tolerance > 300s
    tol = cfg.get("signature_tolerance_seconds")
    if tol is not None and (int(tol) <= 0 or int(tol) > 300):
        _add(findings, "STR004", f"Webhook replay tolerance {tol}s violates 1..300s safety window.", "billing_config.json", 1)

    # STR005: Idempotency deduplication ledger
    if code.strip() or "idempotency_ledger_enabled" in cfg:
        has_dedup = (
            bool(re.search(r"(stripe_event_id|processed_events|IdempotentEventLedger|already_processed)", code))
            or cfg.get("idempotency_ledger_enabled") is True
        )
        if cfg.get("idempotency_ledger_enabled") is False or not has_dedup:
            _add(findings, "STR005", "No stripe_event_id idempotency deduplication ledger detected.", "webhook.py", 1)

    # STR006: Idempotency-Key on mutating Stripe API calls
    if re.search(r"(Subscription\.create|Invoice\.create|Refund\.create|PaymentIntent\.create|Checkout\.Session\.create)", code):
        if not re.search(r"(idempotency_key|Idempotency-Key)", code):
            _add(findings, "STR006", "Mutating Stripe API call omits Idempotency-Key protection.", "billing_api.py", 1)

    # STR007: Float arithmetic on money
    m_flt = re.search(r"(float\s*\([^)]*(?:amount|price|mrr|cents|proration|total)[^)]*\)|(?:amount|price|mrr|proration)\s*[*/+-]=\s*\d+\.\d+)", code, re.IGNORECASE)
    if m_flt or cfg.get("use_float_currency") is True:
        ln = code[: m_flt.start()].count("\n") + 1 if m_flt else 1
        _add(findings, "STR007", "Floating-point arithmetic detected on currency/proration amounts.", "proration.py", ln)

    # STR008: Synchronous heavy work in webhook handler
    m_sync_heavy = re.search(r"(send_email_sync|generate_pdf_invoice_sync|time\.sleep\s*\(\s*[3-9]|requests\.post\([^)]*timeout\s*=\s*(?:1\d|[2-9]\d))", code)
    if m_sync_heavy or cfg.get("async_webhook_queue") is False:
        ln = code[: m_sync_heavy.start()].count("\n") + 1 if m_sync_heavy else 1
        _add(findings, "STR008", "Blocking synchronous side effect inside webhook handler risks >2s timeout.", "webhook.py", ln)

    # STR009: Client-controlled price/unit_amount
    m_client_price = re.search(r"(unit_amount\s*=\s*request\.|price_id\s*=\s*payload\[|amount\s*=\s*body\.get\()", code)
    if m_client_price or cfg.get("trust_client_price") is True:
        ln = code[: m_client_price.start()].count("\n") + 1 if m_client_price else 1
        _add(findings, "STR009", "Checkout trusts client-supplied price or unit_amount instead of server catalog.", "checkout.py", ln)

    # STR010: Required webhook events
    if "handled_events" in cfg:
        handled = set(cfg.get("handled_events") or [])
        missing = sorted(REQUIRED_EVENTS - handled)
        if missing:
            _add(findings, "STR010", f"Missing required subscription lifecycle events: {', '.join(missing)}.", "billing_config.json", 1)

    # STR011: Retrying hard declines
    retry_codes = set(cfg.get("retry_decline_codes") or [])
    bad_retries = sorted(retry_codes & HARD_DECLINES)
    if bad_retries:
        _add(findings, "STR011", f"Dunning policy retries hard-decline codes: {', '.join(bad_retries)}.", "billing_config.json", 1)

    # STR012: Out-of-order event guard
    if cfg and cfg.get("out_of_order_guard") is False:
        _add(findings, "STR012", "Out-of-order webhook event timestamp guard is disabled.", "billing_config.json", 1)

    # STR013: Grace period >= 3 days
    if "dunning_grace_days" in cfg and int(cfg["dunning_grace_days"]) < 3:
        _add(findings, "STR013", f"dunning_grace_days={cfg['dunning_grace_days']} (<3) causes premature lockout on soft declines.", "billing_config.json", 1)

    # STR014: 3DS2 / SCA handling
    if "handled_events" in cfg and "invoice.payment_action_required" not in set(cfg.get("handled_events") or []):
        _add(findings, "STR014", "Missing invoice.payment_action_required handler for European 3DS2/SCA recovery.", "billing_config.json", 1)

    # STR015: Chargeback dispute workflow
    if "handled_events" in cfg and "charge.dispute.created" not in set(cfg.get("handled_events") or []):
        _add(findings, "STR015", "Missing charge.dispute.created handler for automated chargeback response.", "billing_config.json", 1)

    # STR016: Pinned Stripe API version
    if cfg and not str(cfg.get("stripe_api_version", "")).strip():
        _add(findings, "STR016", "Stripe API version is not pinned in configuration.", "billing_config.json", 1)

    # STR017: Non-constant-time signature compare
    m_cmp = re.search(r"(signature|expected_sig|v1_sig)\s*(==|!=)\s*(computed|expected|sig)", code)
    if m_cmp and "compare_digest" not in code:
        ln = code[: m_cmp.start()].count("\n") + 1
        _add(findings, "STR017", "Webhook signature compared with == instead of hmac.compare_digest().", "webhook.py", ln)

    # STR018: Daily balance reconciliation
    if cfg and cfg.get("daily_balance_reconciliation") is False:
        _add(findings, "STR018", "Daily Stripe Balance Transaction ledger reconciliation job is disabled.", "billing_config.json", 1)

    return BillingAuditReport(target=target_name, findings=findings).finalize()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Book260 18-Rule Stripe Subscription Billing & Dunning Auditor")
    parser.add_argument("--list-rules", action="store_true")
    parser.add_argument("--code", type=Path)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--format", choices=("json", "sarif"), default="json")
    args = parser.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2))
        return 0

    code_txt = args.code.read_text(encoding="utf-8") if args.code and args.code.exists() else ""
    cfg_obj = json.loads(args.config.read_text(encoding="utf-8")) if args.config and args.config.exists() else {}
    rep = audit_stripe_billing(handler_code=code_txt, billing_config=cfg_obj, target_name=str(args.code or args.config or "service"))
    print(json.dumps(rep.to_sarif() if args.format == "sarif" else rep.to_dict(), indent=2))
    return 0 if rep.production_ready else 2


if __name__ == "__main__":
    sys.exit(main())
