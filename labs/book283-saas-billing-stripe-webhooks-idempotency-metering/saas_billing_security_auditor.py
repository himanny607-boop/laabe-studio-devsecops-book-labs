#!/usr/bin/env python3
"""
Book283 Companion Lab -- Module 1: SaaS Billing, Stripe Webhooks & Metering Static Auditor.
18 deterministic audit rules (SBE001-SBE018), JSON readiness scorecards, and OASIS SARIF 2.1.0 export.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from typing import Any

TOOL_NAME = "laabe-saas-billing-security-auditor"
TOOL_VERSION = "2.16.0"

RULE_CATALOG: dict[str, dict[str, str]] = {
    "SBE001": {
        "title": "Unverified Stripe Webhook Signature (Missing HMAC-SHA256 Check)",
        "severity": "CRITICAL",
        "cwe": "CWE-345",
        "remediation": "Verify Stripe-Signature HMAC-SHA256 over the exact raw request bytes with hmac.compare_digest before trusting any webhook event.",
    },
    "SBE002": {
        "title": "Disabled or Excessive Webhook Replay-Window Tolerance (> 300s)",
        "severity": "HIGH",
        "cwe": "CWE-294",
        "remediation": "Enforce webhook_tolerance_seconds between 1 and 300 seconds to prevent stale signed payload replay attacks.",
    },
    "SBE003": {
        "title": "Non-Idempotent Payment or Subscription Mutation (Missing Idempotency-Key)",
        "severity": "CRITICAL",
        "cwe": "CWE-362",
        "remediation": "Require deterministic Idempotency-Key headers and persist payload SHA-256 digests so network retries never double-charge.",
    },
    "SBE004": {
        "title": "Floating-Point Monetary Arithmetic Detected (Use Integer Minor Units / Decimal)",
        "severity": "CRITICAL",
        "cwe": "CWE-681",
        "remediation": "Store and compute all invoice, proration, and ledger amounts in exact integer minor units (e.g., USD cents or JPY yen), never IEEE-754 float.",
    },
    "SBE005": {
        "title": "Missing Webhook Event Deduplication Store (event.id Exactly-Once Guard)",
        "severity": "CRITICAL",
        "cwe": "CWE-841",
        "remediation": "Record every processed Stripe event.id in a unique-indexed table before applying state changes so duplicate deliveries are safely skipped.",
    },
    "SBE006": {
        "title": "Synchronous Heavy Processing Inside Webhook HTTP Handler",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "remediation": "Verify signature, enqueue the raw event asynchronously, and return HTTP 200 in under 1 second to prevent webhook timeouts and retry storms.",
    },
    "SBE007": {
        "title": "Hardcoded Live Stripe Secret Key (sk_live_) or Webhook Signing Secret (whsec_)",
        "severity": "CRITICAL",
        "cwe": "CWE-798",
        "remediation": "Inject STRIPE_SECRET_KEY and STRIPE_WEBHOOK_SECRET from a secrets manager; never hardcode sk_live_, rk_live_, or whsec_ literals.",
    },
    "SBE008": {
        "title": "Unbounded Usage-Metering Ingestion Without Deduplication Identifier",
        "severity": "HIGH",
        "cwe": "CWE-840",
        "remediation": "Require a unique idempotent event identifier on every usage-metering record to prevent double-counted API calls or compute units.",
    },
    "SBE009": {
        "title": "Missing Out-of-Order Webhook State Machine Guard (Stale Event Overwrite)",
        "severity": "HIGH",
        "cwe": "CWE-367",
        "remediation": "Compare monotonic event_created timestamps or resource version counters before mutating subscription status to prevent stale-event regressions.",
    },
    "SBE010": {
        "title": "Missing Dunning Retry Schedule / Grace-Period Entitlement Policy",
        "severity": "MEDIUM",
        "cwe": "CWE-755",
        "remediation": "Define explicit grace-period days and multi-step dunning retries (e.g., Day 1/3/7/14) before hard-locking past_due customer accounts.",
    },
    "SBE011": {
        "title": "Missing Zero-Decimal Currency Handling (JPY / KRW / VND Scaling Hazard)",
        "severity": "HIGH",
        "cwe": "CWE-682",
        "remediation": "Use an explicit ISO-4217 zero-decimal currency registry so JPY/KRW amounts are never accidentally multiplied or divided by 100.",
    },
    "SBE012": {
        "title": "Missing Double-Entry Billing Ledger Balance Invariant (Debits == Credits)",
        "severity": "HIGH",
        "cwe": "CWE-840",
        "remediation": "Post every charge, refund, credit memo, and payout as balanced double-entry journal lines and assert sum(debits) == sum(credits).",
    },
    "SBE013": {
        "title": "Missing Deterministic Mid-Cycle Proration & Half-Even Rounding Policy",
        "severity": "MEDIUM",
        "cwe": "CWE-682",
        "remediation": "Enable deterministic second-granularity proration with explicit integer rounding rules so mid-cycle upgrades and downgrades reconcile to the cent.",
    },
    "SBE014": {
        "title": "Uncapped Usage Overages / Missing Customer Spend-Cap Circuit Breaker",
        "severity": "HIGH",
        "cwe": "CWE-770",
        "remediation": "Configure per-customer soft alerts and hard monthly spend-cap circuit breakers to prevent runaway usage bills and chargeback disputes.",
    },
    "SBE015": {
        "title": "Tax / VAT / Sales-Tax Commingled With Net MRR Recognition",
        "severity": "MEDIUM",
        "cwe": "CWE-840",
        "remediation": "Separate sales tax and VAT liabilities into dedicated ledger accounts so reported Net MRR/ARR excludes pass-through tax collections.",
    },
    "SBE016": {
        "title": "Plaintext HTTP Webhook Endpoint or Missing TLS 1.3 Enforcement",
        "severity": "CRITICAL",
        "cwe": "CWE-319",
        "remediation": "Serve all production billing webhook endpoints exclusively over HTTPS/TLS 1.3 and reject cleartext http:// webhook URLs.",
    },
    "SBE017": {
        "title": "Missing Dead-Letter Queue (DLQ) & Nightly Backfill Reconciliation Job",
        "severity": "MEDIUM",
        "cwe": "CWE-755",
        "remediation": "Route failed webhook workers to a replayable DLQ and run scheduled Stripe API backfill reconciliation to heal missed events.",
    },
    "SBE018": {
        "title": "Missing Tamper-Evident Audit Trail for Refunds, Credits & Manual Overrides",
        "severity": "MEDIUM",
        "cwe": "CWE-778",
        "remediation": "Log every manual refund, credit issuance, and subscription override to an HMAC-SHA256 chained append-only audit ledger.",
    },
}

SEVERITY_PENALTIES = {"CRITICAL": 18, "HIGH": 10, "MEDIUM": 5, "LOW": 2}
SARIF_LEVEL_MAP = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str
    cwe: str
    title: str
    source: str
    line: int
    evidence: str
    remediation: str


def _parse_kv_lines(config_text: str) -> list[tuple[int, str, str, str]]:
    parsed: list[tuple[int, str, str, str]] = []
    for lineno, raw in enumerate(config_text.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = re.match(r'^"?([a-zA-Z0-9_.-]+)"?\s*:\s*(.*)$', stripped)
        if m:
            key = m.group(1).strip().lower()
            val = m.group(2).strip().rstrip(",").strip().strip('"').strip("'")
            parsed.append((lineno, key, val, stripped))
    return parsed


def _find_line(config_text: str, pattern: str, default: int = 1) -> int:
    rx = re.compile(pattern, re.IGNORECASE)
    for idx, line in enumerate(config_text.splitlines(), start=1):
        if rx.search(line):
            return idx
    return default


def audit_billing_config(config_text: str, source_name: str = "billing_config.yaml") -> list[AuditFinding]:
    """Audit a SaaS billing YAML/JSON/code configuration string against all 18 rules (SBE001-SBE018)."""
    findings: list[AuditFinding] = []
    seen: set[str] = set()
    kv_rows = _parse_kv_lines(config_text)
    kv_map: dict[str, tuple[int, str, str]] = {k: (ln, v, raw) for ln, k, v, raw in kv_rows}

    def add(rule_id: str, line: int, evidence: str) -> None:
        if rule_id in seen:
            return
        seen.add(rule_id)
        meta = RULE_CATALOG[rule_id]
        findings.append(
            AuditFinding(
                rule_id=rule_id,
                severity=meta["severity"],
                cwe=meta["cwe"],
                title=meta["title"],
                source=source_name,
                line=max(1, line),
                evidence=evidence[:180],
                remediation=meta["remediation"],
            )
        )

    # SBE001: Webhook signature verification
    sig_row = kv_map.get("verify_webhook_signature")
    if sig_row is None or sig_row[1].lower() not in ("true", "1", "yes", "strict"):
        add("SBE001", sig_row[0] if sig_row else 1, sig_row[2] if sig_row else "verify_webhook_signature missing or disabled")

    # SBE002: Replay-window tolerance <= 300s
    tol_row = kv_map.get("webhook_tolerance_seconds")
    if tol_row is None:
        add("SBE002", 1, "webhook_tolerance_seconds not configured")
    else:
        try:
            tol_val = int(float(tol_row[1]))
            if tol_val <= 0 or tol_val > 300:
                add("SBE002", tol_row[0], f"webhook_tolerance_seconds={tol_val} outside 1..300s")
        except ValueError:
            add("SBE002", tol_row[0], f"invalid webhook_tolerance_seconds: {tol_row[1]}")

    # SBE003: Idempotency-Key enforcement
    idem_row = kv_map.get("enforce_idempotency_key")
    if idem_row is None or idem_row[1].lower() not in ("true", "1", "yes"):
        add("SBE003", idem_row[0] if idem_row else 1, idem_row[2] if idem_row else "enforce_idempotency_key missing or false")

    # SBE004: Integer minor units / no floating-point money
    money_row = kv_map.get("monetary_unit_mode")
    if re.search(r"\bfloat\s*\(\s*(?:amount|price|total|fee|tax)", config_text, re.IGNORECASE):
        add("SBE004", _find_line(config_text, r"float\s*\("), "floating-point cast detected on monetary field")
    elif money_row is None or money_row[1].lower() not in ("integer_minor_units", "cents_int", "decimal_exact"):
        add("SBE004", money_row[0] if money_row else 1, money_row[2] if money_row else "monetary_unit_mode missing or floating-point")

    # SBE005: Webhook event.id deduplication store
    dedup_row = kv_map.get("webhook_event_dedup_store")
    if dedup_row is None or dedup_row[1].lower() in ("false", "none", "disabled", "off", "0"):
        add("SBE005", dedup_row[0] if dedup_row else 1, dedup_row[2] if dedup_row else "webhook_event_dedup_store missing")

    # SBE006: Async webhook queue processing
    async_row = kv_map.get("async_webhook_queue")
    if async_row is None or async_row[1].lower() not in ("true", "1", "yes"):
        add("SBE006", async_row[0] if async_row else 1, async_row[2] if async_row else "async_webhook_queue missing or synchronous handler")

    # SBE007: Hardcoded live Stripe secret key or webhook signing secret
    secret_pat = r"(?:sk_live_[A-Za-z0-9]{12,}|rk_live_[A-Za-z0-9]{12,}|whsec_[A-Za-z0-9]{16,})"
    m_sec = re.search(secret_pat, config_text)
    if m_sec:
        add("SBE007", _find_line(config_text, secret_pat), f"Hardcoded Stripe secret literal detected: {m_sec.group(0)[:12]}...")

    # SBE008: Usage metering deduplication identifier
    meter_row = kv_map.get("metering_dedup_identifier")
    if meter_row is None or meter_row[1].lower() not in ("true", "1", "yes", "required"):
        add("SBE008", meter_row[0] if meter_row else 1, meter_row[2] if meter_row else "metering_dedup_identifier missing or false")

    # SBE009: Out-of-order state machine guard
    ooo_row = kv_map.get("out_of_order_event_guard")
    if ooo_row is None or ooo_row[1].lower() not in ("true", "1", "yes"):
        add("SBE009", ooo_row[0] if ooo_row else 1, ooo_row[2] if ooo_row else "out_of_order_event_guard missing or false")

    # SBE010: Dunning grace-period policy
    dun_row = kv_map.get("dunning_grace_period_days")
    if dun_row is None:
        add("SBE010", 1, "dunning_grace_period_days missing")
    else:
        try:
            d_val = int(float(dun_row[1]))
            if d_val < 3 or d_val > 30:
                add("SBE010", dun_row[0], f"dunning_grace_period_days={d_val} outside recommended 3..30 days")
        except ValueError:
            add("SBE010", dun_row[0], f"invalid dunning_grace_period_days: {dun_row[1]}")

    # SBE011: Zero-decimal currency support
    zdec_row = kv_map.get("zero_decimal_currency_aware")
    if zdec_row is None or zdec_row[1].lower() not in ("true", "1", "yes"):
        add("SBE011", zdec_row[0] if zdec_row else 1, zdec_row[2] if zdec_row else "zero_decimal_currency_aware missing or false")

    # SBE012: Double-entry ledger balance invariant
    led_row = kv_map.get("double_entry_ledger")
    if led_row is None or led_row[1].lower() not in ("true", "1", "yes"):
        add("SBE012", led_row[0] if led_row else 1, led_row[2] if led_row else "double_entry_ledger missing or false")

    # SBE013: Deterministic proration policy
    pro_row = kv_map.get("deterministic_proration")
    if pro_row is None or pro_row[1].lower() not in ("true", "1", "yes"):
        add("SBE013", pro_row[0] if pro_row else 1, pro_row[2] if pro_row else "deterministic_proration missing or false")

    # SBE014: Customer usage spend-cap circuit breaker
    cap_row = kv_map.get("usage_spend_cap_enabled")
    if cap_row is None or cap_row[1].lower() not in ("true", "1", "yes"):
        add("SBE014", cap_row[0] if cap_row else 1, cap_row[2] if cap_row else "usage_spend_cap_enabled missing or false")

    # SBE015: Tax separated from Net MRR
    tax_row = kv_map.get("separate_tax_from_mrr")
    if tax_row is None or tax_row[1].lower() not in ("true", "1", "yes"):
        add("SBE015", tax_row[0] if tax_row else 1, tax_row[2] if tax_row else "separate_tax_from_mrr missing or false")

    # SBE016: HTTPS/TLS 1.3 webhook endpoint
    ep_row = kv_map.get("webhook_endpoint_url")
    if ep_row is None:
        add("SBE016", 1, "webhook_endpoint_url missing")
    else:
        url_l = ep_row[1].lower()
        if not url_l.startswith("https://"):
            add("SBE016", ep_row[0], f"Non-HTTPS webhook endpoint: {ep_row[1]}")

    # SBE017: DLQ and nightly backfill reconciliation
    dlq_row = kv_map.get("webhook_dlq_backfill")
    if dlq_row is None or dlq_row[1].lower() not in ("true", "1", "yes"):
        add("SBE017", dlq_row[0] if dlq_row else 1, dlq_row[2] if dlq_row else "webhook_dlq_backfill missing or false")

    # SBE018: Tamper-evident refund/override audit log
    aud_row = kv_map.get("tamper_evident_billing_audit")
    if aud_row is None or aud_row[1].lower() not in ("true", "1", "yes"):
        add("SBE018", aud_row[0] if aud_row else 1, aud_row[2] if aud_row else "tamper_evident_billing_audit missing or false")

    findings.sort(key=lambda f: (f.rule_id, f.line))
    return findings


def compute_readiness_score(findings: list[AuditFinding]) -> dict[str, Any]:
    """Compute a 0-100 SaaS billing readiness score, grade, and release-gate verdict."""
    penalty = sum(SEVERITY_PENALTIES.get(f.severity, 2) for f in findings)
    score = max(0, 100 - penalty)
    crit = sum(1 for f in findings if f.severity == "CRITICAL")
    high = sum(1 for f in findings if f.severity == "HIGH")
    med = sum(1 for f in findings if f.severity == "MEDIUM")
    if score >= 95 and crit == 0 and high == 0:
        grade = "A"
    elif score >= 85 and crit == 0:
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
        "total_findings": len(findings),
        "critical": crit,
        "high": high,
        "medium": med,
        "release_blocked": (crit > 0 or high > 0),
        "findings": [asdict(f) for f in findings],
    }


def export_sarif(findings: list[AuditFinding]) -> dict[str, Any]:
    """Export findings to OASIS SARIF 2.1.0 format for GitHub Code Scanning / CI gates."""
    rules = [
        {
            "id": rid,
            "name": meta["title"].replace(" ", ""),
            "shortDescription": {"text": meta["title"]},
            "help": {"text": meta["remediation"]},
            "properties": {"tags": ["saas-billing", "stripe", meta["cwe"]], "severity": meta["severity"]},
        }
        for rid, meta in sorted(RULE_CATALOG.items())
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL_MAP.get(f.severity, "warning"),
            "message": {"text": f"{f.title} -- {f.evidence}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.source},
                        "region": {"startLine": f.line},
                    }
                }
            ],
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
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://laabe-studio.pages.dev/",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


if __name__ == "__main__":
    sample = "verify_webhook_signature: false\nwebhook_endpoint_url: http://api.example.com/webhooks/stripe\n"
    res = audit_billing_config(sample, "demo_billing.yaml")
    print(json.dumps(compute_readiness_score(res), indent=2))
