#!/usr/bin/env python3
"""
Pillar I: Stripe PCI-DSS 4.0 Webhook, Idempotency & Payment Security Auditor
=============================================================================
Zero-dependency Python 3.11+ deterministic static auditor + cryptographic
Stripe-Signature HMAC-SHA256 verifier and idempotent event ledger.

Aligned with:
  - LS-133: Stripe Webhook, Idempotency & PCI-DSS 4.0 Payment Security Guard Pro
  - tool_293: AutoFactory Stripe PCI-DSS 4.0 Webhook & Payment Idempotency Auditor

Rules Covered: STR-001 .. STR-015 (15 deterministic OASIS SARIF 2.1.0 rules)
Runtime Contract: Pure Python 3 standard library only, zero bytecode (.pyc = 0).
"""

from __future__ import annotations

import argparse
import ast
import dataclasses
import hashlib
import hmac
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# Shared Data Model (Imported by Pillars II, III, and IV)
# ---------------------------------------------------------------------------

SEVERITY_ORDER: Dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


@dataclasses.dataclass(frozen=True)
class RuleSpec:
    """Deterministic security rule specification for SARIF 2.1.0 emission."""

    rule_id: str
    pillar: str
    severity: str
    title: str
    description: str
    remediation: str
    cwe: str
    compliance: Dict[str, str]
    product: str


@dataclasses.dataclass
class Finding:
    """Concrete static audit finding bound to a file, line, and rule ID."""

    rule_id: str
    severity: str
    file_path: str
    line: int
    message: str
    snippet: str = ""
    pillar: str = "stripe"
    cwe: str = ""
    remediation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "pillar": self.pillar,
            "file_path": self.file_path,
            "line": self.line,
            "message": self.message,
            "snippet": self.snippet,
            "cwe": self.cwe,
            "remediation": self.remediation,
        }


# ---------------------------------------------------------------------------
# Pillar I Rule Catalog (STR-001 .. STR-015)
# ---------------------------------------------------------------------------

STRIPE_RULES: Dict[str, RuleSpec] = {
    "STR-001": RuleSpec(
        rule_id="STR-001",
        pillar="stripe",
        severity="CRITICAL",
        title="Missing Stripe-Signature Verification or JSON Parsed Before Raw-Body Verification",
        description=(
            "Stripe webhook handler either omits cryptographic Stripe-Signature verification "
            "or parses the HTTP body as JSON before validating the HMAC-SHA256 signature "
            "over exact raw bytes, allowing forged billing events."
        ),
        remediation=(
            "Read exact raw request bytes before any JSON deserialization and verify "
            "Stripe-Signature via stripe.Webhook.construct_event(raw_body, sig, secret) "
            "or verify_stripe_webhook_signature()."
        ),
        cwe="CWE-345",
        compliance={
            "PCI-DSS-4.0": "Req 6.2.4 / Req 6.5.1",
            "OWASP-API": "API2:2023 / API8:2023",
            "SOC2": "CC6.1 / CC6.6",
            "GDPR": "Art. 32",
        },
        product="LS-133 / tool_293",
    ),
    "STR-002": RuleSpec(
        rule_id="STR-002",
        pillar="stripe",
        severity="HIGH",
        title="Non-Constant-Time Stripe Webhook Signature Comparison",
        description=(
            "Webhook signature digest is compared using standard string equality (== / != / ===) "
            "instead of constant-time comparison (hmac.compare_digest or crypto.timingSafeEqual), "
            "exposing signature verification to timing side-channel leakage."
        ),
        remediation=(
            "Use hmac.compare_digest(expected, candidate) in Python or "
            "crypto.timingSafeEqual(Buffer.from(...), Buffer.from(...)) in Node.js."
        ),
        cwe="CWE-208",
        compliance={
            "PCI-DSS-4.0": "Req 6.2.4 / Req 4.2.1",
            "OWASP-API": "API2:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-133 / tool_293",
    ),
    "STR-003": RuleSpec(
        rule_id="STR-003",
        pillar="stripe",
        severity="HIGH",
        title="Missing or Excessive Stripe Webhook Timestamp Replay Tolerance Window",
        description=(
            "Webhook signature verification omits timestamp validation, disables tolerance "
            "(tolerance=0 / None), or configures a replay window wider than 300 seconds, "
            "enabling historical webhook replay attacks."
        ),
        remediation=(
            "Enforce strict timestamp tolerance <= 300 seconds (default 300s) and reject "
            "stale or future-skewed t= timestamps."
        ),
        cwe="CWE-294",
        compliance={
            "PCI-DSS-4.0": "Req 6.2.4",
            "OWASP-API": "API2:2023",
            "SOC2": "CC6.6",
            "GDPR": "Art. 32",
        },
        product="LS-133 / tool_293",
    ),
    "STR-004": RuleSpec(
        rule_id="STR-004",
        pillar="stripe",
        severity="CRITICAL",
        title="Missing event.id Idempotency Deduplication Ledger in Webhook Handler",
        description=(
            "Webhook handler processes billing or entitlement state mutations without recording "
            "and deduplicating Stripe event.id in a transactional unique ledger, risking "
            "double-fulfillment, duplicate credits, or race-condition replay."
        ),
        remediation=(
            "Persist event.id in a UNIQUE-constrained idempotency table within the same "
            "database transaction as entitlement fulfillment (INSERT ... ON CONFLICT DO NOTHING)."
        ),
        cwe="CWE-841",
        compliance={
            "PCI-DSS-4.0": "Req 6.2.4 / Req 10.2",
            "OWASP-API": "API6:2023",
            "SOC2": "CC7.1 / PI1.4",
            "GDPR": "Art. 32",
        },
        product="LS-133 / tool_293",
    ),
    "STR-005": RuleSpec(
        rule_id="STR-005",
        pillar="stripe",
        severity="CRITICAL",
        title="Hardcoded Stripe Secret, Restricted, or Webhook Signing Key",
        description=(
            "Source code or configuration embeds a hardcoded Stripe live/restricted API secret "
            "(sk_live_, rk_live_) or webhook signing secret (whsec_), allowing full payment "
            "account compromise or webhook forgery."
        ),
        remediation=(
            "Inject Stripe secrets exclusively via a secrets manager or runtime environment "
            "variables, rotate exposed keys immediately, and use least-privilege restricted keys."
        ),
        cwe="CWE-798",
        compliance={
            "PCI-DSS-4.0": "Req 3.5.1 / Req 8.6.2",
            "OWASP-API": "API2:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-133 / tool_293",
    ),
    "STR-006": RuleSpec(
        rule_id="STR-006",
        pillar="stripe",
        severity="CRITICAL",
        title="Client-Controlled Price, Amount, Currency, or Plan Passed Directly to Stripe",
        description=(
            "PaymentIntent, Checkout Session, or Subscription creation consumes price, amount, "
            "unit_amount, currency, or price_id directly from untrusted HTTP request inputs "
            "without authoritative server-side SKU/catalog resolution."
        ),
        remediation=(
            "Accept only opaque server-recognized SKU or tier identifiers from the client and "
            "resolve authoritative amount, currency, and Stripe price_id from a server-side catalog."
        ),
        cwe="CWE-639",
        compliance={
            "PCI-DSS-4.0": "Req 6.2.4",
            "OWASP-API": "API6:2023 / API3:2023",
            "SOC2": "CC6.1 / PI1.4",
            "GDPR": "Art. 32",
        },
        product="LS-133 / tool_293",
    ),
    "STR-007": RuleSpec(
        rule_id="STR-007",
        pillar="stripe",
        severity="HIGH",
        title="Missing Idempotency-Key on Mutating Stripe Payment/Refund/Payout API Call",
        description=(
            "A mutating Stripe API call (PaymentIntent.create, Charge.create, Refund.create, "
            "Payout.create, Transfer.create) omits idempotency_key / idempotencyKey, exposing "
            "network retries to duplicate customer charges or double payouts."
        ),
        remediation=(
            "Pass a deterministic per-operation UUIDv4 or business-transaction idempotency_key "
            "on every mutating Stripe API call."
        ),
        cwe="CWE-362",
        compliance={
            "PCI-DSS-4.0": "Req 6.2.4",
            "OWASP-API": "API6:2023",
            "SOC2": "PI1.4",
            "GDPR": "Art. 32",
        },
        product="LS-133 / tool_293",
    ),
    "STR-008": RuleSpec(
        rule_id="STR-008",
        pillar="stripe",
        severity="CRITICAL",
        title="PCI-DSS 4.0 Violation: Plaintext PAN/CVV Storage, Logging, or Raw Card Handling",
        description=(
            "Application logs, persists, or directly processes raw Primary Account Numbers (PAN), "
            "CVV/CVC security codes, or raw card objects on backend servers, violating PCI-DSS 4.0 "
            "Req 3.3.1 / 3.5.1 and expanding scope out of SAQ-A."
        ),
        remediation=(
            "Never log or store CVV/CVC or raw PANs. Use Stripe Elements or Stripe Checkout "
            "tokenization so cardholder data never touches application servers (SAQ-A)."
        ),
        cwe="CWE-312",
        compliance={
            "PCI-DSS-4.0": "Req 3.3.1 / Req 3.5.1",
            "OWASP-API": "API3:2023",
            "SOC2": "CC6.7 / C1.1",
            "GDPR": "Art. 5 / Art. 32",
        },
        product="LS-133 / tool_293",
    ),
    "STR-009": RuleSpec(
        rule_id="STR-009",
        pillar="stripe",
        severity="HIGH",
        title="Missing PCI-DSS 4.0 Req 6.4.3 / 11.6.1 Payment Page Script Integrity (SRI / CSP)",
        description=(
            "Payment or checkout HTML/header configuration loads third-party scripts without "
            "Subresource Integrity (integrity=), allows unsafe-inline/unsafe-eval in CSP, or "
            "omits Content-Security-Policy script authorization required by PCI-DSS 4.0 Req 6.4.3 "
            "and tamper monitoring under Req 11.6.1."
        ),
        remediation=(
            "Enforce strict Content-Security-Policy (script-src 'self' https://js.stripe.com "
            "without unsafe-inline/unsafe-eval), pin SRI hashes on third-party scripts, and "
            "deploy Req 11.6.1 header/DOM change-detection alerting."
        ),
        cwe="CWE-353",
        compliance={
            "PCI-DSS-4.0": "Req 6.4.3 / Req 11.6.1",
            "OWASP-API": "API8:2023",
            "SOC2": "CC6.6 / CC7.2",
            "GDPR": "Art. 32",
        },
        product="LS-133 / tool_293",
    ),
    "STR-010": RuleSpec(
        rule_id="STR-010",
        pillar="stripe",
        severity="CRITICAL",
        title="Fulfilling checkout.session.completed Without Checking payment_status == 'paid'",
        description=(
            "Webhook handler grants entitlements on checkout.session.completed without verifying "
            "that session.payment_status equals 'paid'. Asynchronous methods (SEPA, ACH, Boleto) "
            "emit checkout.session.completed while payment_status is still 'unpaid'."
        ),
        remediation=(
            "Verify session['payment_status'] == 'paid' before provisioning entitlements, and "
            "handle checkout.session.async_payment_succeeded / async_payment_failed explicitly."
        ),
        cwe="CWE-840",
        compliance={
            "PCI-DSS-4.0": "Req 6.2.4",
            "OWASP-API": "API6:2023",
            "SOC2": "PI1.4",
            "GDPR": "Art. 32",
        },
        product="LS-133 / tool_293",
    ),
    "STR-011": RuleSpec(
        rule_id="STR-011",
        pillar="stripe",
        severity="MEDIUM",
        title="Missing Explicit Stripe Webhook Event-Type Allowlist",
        description=(
            "Webhook endpoint dispatches or triggers fulfillment logic without constraining "
            "event['type'] against an explicit allowlist of expected Stripe event types."
        ),
        remediation=(
            "Maintain an explicit ALLOWED_STRIPE_EVENTS frozenset and ignore/log unrecognized "
            "event types safely with HTTP 200 without invoking state transitions."
        ),
        cwe="CWE-285",
        compliance={
            "PCI-DSS-4.0": "Req 6.2.4",
            "OWASP-API": "API5:2023 / API8:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-133 / tool_293",
    ),
    "STR-012": RuleSpec(
        rule_id="STR-012",
        pillar="stripe",
        severity="HIGH",
        title="Insecure Plaintext HTTP Stripe Webhook Endpoint or Disabled TLS Verification",
        description=(
            "Stripe webhook endpoint URL uses unencrypted http:// or payment client code "
            "disables TLS verification (verify=False / NODE_TLS_REJECT_UNAUTHORIZED=0), "
            "exposing webhook signatures and billing data to MitM interception."
        ),
        remediation=(
            "Serve all webhook endpoints strictly over HTTPS TLS 1.2+/1.3 with valid CA "
            "certificates and keep TLS certificate verification enabled."
        ),
        cwe="CWE-319",
        compliance={
            "PCI-DSS-4.0": "Req 4.2.1",
            "OWASP-API": "API8:2023",
            "SOC2": "CC6.7",
            "GDPR": "Art. 32",
        },
        product="LS-133 / tool_293",
    ),
    "STR-013": RuleSpec(
        rule_id="STR-013",
        pillar="stripe",
        severity="MEDIUM",
        title="Missing Webhook Secret Rotation Support or Static Single-Secret Pinning",
        description=(
            "Webhook configuration enforces a single non-rotatable secret or sets an "
            "excessive secret rotation window (> 90 days) without dual-secret grace-period "
            "verification, forcing downtime or delaying incident secret rotation."
        ),
        remediation=(
            "Support an ordered list of active webhook signing secrets (e.g., STRIPE_WEBHOOK_SECRETS) "
            "so new secrets roll seamlessly during zero-downtime key rotation."
        ),
        cwe="CWE-324",
        compliance={
            "PCI-DSS-4.0": "Req 3.6.1 / Req 8.6.3",
            "OWASP-API": "API2:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-133 / tool_293",
    ),
    "STR-014": RuleSpec(
        rule_id="STR-014",
        pillar="stripe",
        severity="HIGH",
        title="Unguarded Refund, Dispute, or Subscription Cancellation State Transition",
        description=(
            "Billing codebase either exposes an unauthenticated/unverified refund endpoint or "
            "provisions subscriptions without revoking access on charge.dispute.created, "
            "charge.refunded, invoice.payment_failed, or customer.subscription.deleted."
        ),
        remediation=(
            "Require server-side admin/owner authorization plus idempotency keys on refunds, "
            "and explicitly revoke or downgrade tenant entitlements on dispute, refund, and "
            "subscription deletion webhook events."
        ),
        cwe="CWE-840",
        compliance={
            "PCI-DSS-4.0": "Req 6.2.4 / Req 10.2",
            "OWASP-API": "API5:2023 / API6:2023",
            "SOC2": "CC6.1 / PI1.4",
            "GDPR": "Art. 32",
        },
        product="LS-133 / tool_293",
    ),
    "STR-015": RuleSpec(
        rule_id="STR-015",
        pillar="stripe",
        severity="MEDIUM",
        title="Permissive Wildcard CORS or Unvalidated Redirect URL on Payment/Billing Endpoints",
        description=(
            "Billing portal or checkout session endpoint configures wildcard CORS "
            "(Access-Control-Allow-Origin: *) with credentials or accepts client-controlled "
            "success_url / cancel_url / return_url without origin allowlisting."
        ),
        remediation=(
            "Restrict CORS origins to exact trusted application origins and construct "
            "success_url / cancel_url / return_url strictly from a server-configured base URL."
        ),
        cwe="CWE-601",
        compliance={
            "PCI-DSS-4.0": "Req 6.2.4 / Req 6.4.1",
            "OWASP-API": "API8:2023",
            "SOC2": "CC6.6",
            "GDPR": "Art. 32",
        },
        product="LS-133 / tool_293",
    ),
}

# ---------------------------------------------------------------------------
# Zero-Dependency Cryptographic Stripe-Signature Verifier & Idempotency Ledger
# ---------------------------------------------------------------------------


class StripeSignatureError(ValueError):
    """Raised when a Stripe-Signature header fails cryptographic or replay checks."""


def parse_stripe_signature_header(sig_header: str) -> Tuple[int, List[str]]:
    """
    Parse a Stripe-Signature HTTP header of the form:
        t=1700000000,v1=<hex>,v1=<hex_rotated>,v0=<legacy>

    Returns (timestamp_int, list_of_v1_hex_signatures).
    """
    if not sig_header or not isinstance(sig_header, str):
        raise StripeSignatureError("Empty or non-string Stripe-Signature header.")

    timestamp: Optional[int] = None
    v1_signatures: List[str] = []

    for part in sig_header.split(","):
        token = part.strip()
        if not token or "=" not in token:
            continue
        key, value = token.split("=", 1)
        key = key.strip()
        value = value.strip()
        if key == "t":
            if not re.fullmatch(r"\d+", value):
                raise StripeSignatureError(f"Malformed Stripe timestamp token: {value!r}")
            timestamp = int(value)
        elif key == "v1":
            if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
                raise StripeSignatureError("Malformed v1 HMAC-SHA256 hex digest.")
            v1_signatures.append(value.lower())

    if timestamp is None:
        raise StripeSignatureError("Stripe-Signature header missing timestamp (t=).")
    if not v1_signatures:
        raise StripeSignatureError("Stripe-Signature header missing valid v1= digest.")

    return timestamp, v1_signatures


def compute_stripe_v1_signature(raw_payload: bytes, timestamp: int, secret: str) -> str:
    """
    Compute Stripe's exact v1 webhook signature:
        HMAC-SHA256(key=secret.encode('utf-8'), msg=f'{timestamp}.'.encode('utf-8') + raw_payload)
    """
    if not isinstance(raw_payload, (bytes, bytearray)):
        raise TypeError("raw_payload must be raw bytes (never re-serialized JSON str/dict).")
    if not secret or not isinstance(secret, str):
        raise ValueError("Webhook signing secret must be a non-empty string.")
    signed_payload = f"{int(timestamp)}.".encode("utf-8") + bytes(raw_payload)
    return hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()


def verify_stripe_webhook_signature(
    raw_payload: bytes,
    sig_header: str,
    secrets: Sequence[str],
    *,
    tolerance_seconds: int = 300,
    max_future_skew_seconds: int = 60,
    now: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Zero-dependency, constant-time Stripe webhook verifier with replay window
    and multi-secret rolling rotation support.

    Raises StripeSignatureError on any cryptographic or replay failure.
    Returns structured verification metadata on success.
    """
    if not isinstance(raw_payload, (bytes, bytearray)):
        raise StripeSignatureError("Webhook payload must be exact raw bytes before JSON parsing.")
    if len(raw_payload) == 0:
        raise StripeSignatureError("Webhook raw payload is empty.")
    if tolerance_seconds <= 0 or tolerance_seconds > 300:
        raise StripeSignatureError(
            f"Replay tolerance_seconds must be within 1..300s, got {tolerance_seconds}."
        )
    valid_secrets = [s for s in secrets if isinstance(s, str) and s.strip()]
    if not valid_secrets:
        raise StripeSignatureError("At least one non-empty Stripe webhook signing secret is required.")

    timestamp, candidate_v1s = parse_stripe_signature_header(sig_header)
    current_ts = int(time.time()) if now is None else int(now)

    age_seconds = current_ts - timestamp
    if age_seconds > tolerance_seconds:
        raise StripeSignatureError(
            f"Webhook timestamp expired ({age_seconds}s old > {tolerance_seconds}s tolerance)."
        )
    if age_seconds < -abs(max_future_skew_seconds):
        raise StripeSignatureError(
            f"Webhook timestamp is too far in the future ({-age_seconds}s skew)."
        )

    matched_secret_index: Optional[int] = None
    for idx, secret in enumerate(valid_secrets):
        expected = compute_stripe_v1_signature(raw_payload, timestamp, secret)
        for candidate in candidate_v1s:
            if hmac.compare_digest(expected, candidate):
                matched_secret_index = idx
                break
        if matched_secret_index is not None:
            break

    if matched_secret_index is None:
        raise StripeSignatureError("No Stripe-Signature v1 digest matched active signing secrets.")

    payload_sha256 = hashlib.sha256(raw_payload).hexdigest()
    return {
        "verified": True,
        "timestamp": timestamp,
        "age_seconds": age_seconds,
        "matched_secret_index": matched_secret_index,
        "payload_sha256": payload_sha256,
    }


class IdempotentEventLedger:
    """
    Reference zero-dependency idempotency ledger enforcing Stripe event.id
    single-execution semantics and payload-hash tamper detection.
    """

    def __init__(self) -> None:
        self._records: Dict[str, Dict[str, Any]] = {}

    def claim_event(self, event_id: str, raw_payload: bytes) -> str:
        """
        Attempt to atomically claim an event.id before processing.
        Returns:
          - "CLAIMED"   : first time seeing event_id; proceed to process.
          - "DUPLICATE" : exact same event_id and payload hash already claimed.
          - "CONFLICT"  : same event_id re-submitted with a DIFFERENT payload hash!
        """
        if not event_id or not isinstance(event_id, str):
            raise ValueError("event_id must be a non-empty string.")
        payload_hash = hashlib.sha256(raw_payload).hexdigest()
        existing = self._records.get(event_id)
        if existing is None:
            self._records[event_id] = {
                "payload_hash": payload_hash,
                "status": "IN_PROGRESS",
                "claimed_at": int(time.time()),
            }
            return "CLAIMED"
        if hmac.compare_digest(existing["payload_hash"], payload_hash):
            return "DUPLICATE"
        return "CONFLICT"

    def mark_processed(self, event_id: str) -> None:
        if event_id not in self._records:
            raise KeyError(f"Unknown event_id: {event_id}")
        self._records[event_id]["status"] = "PROCESSED"

    def is_processed(self, event_id: str) -> bool:
        rec = self._records.get(event_id)
        return bool(rec and rec.get("status") == "PROCESSED")


# ---------------------------------------------------------------------------
# Static Pattern Constants & Helpers
# ---------------------------------------------------------------------------

SUPPORTED_STRIPE_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".html",
    ".htm",
    ".json",
    ".yaml",
    ".yml",
    ".env",
    ".conf",
    ".ini",
    ".toml",
}

STRIPE_CONTEXT_RE = re.compile(
    r"(stripe|Stripe-Signature|construct_event|constructEvent|whsec_|sk_live_|rk_live_|"
    r"checkout\.session|PaymentIntent|payment_intent|billing_portal|js\.stripe\.com)",
    re.IGNORECASE,
)

HARDCODED_STRIPE_SECRET_RE = re.compile(
    r"""(?<![A-Za-z0-9_])((?:sk_live|rk_live|whsec)_[A-Za-z0-9]{16,}|sk_test_[A-Za-z0-9]{24,})"""
)

NON_CONSTANT_SIG_CMP_RE = re.compile(
    r"""(?:signature|sig_header|expected_sig|computed_sig|stripe_sig|v1_sig|hmac_digest)\s*(?:===?|!==?)\s*"""
    r"""|(?:===?|!==?)\s*(?:signature|sig_header|expected_sig|computed_sig|stripe_sig|v1_sig|hmac_digest)""",
    re.IGNORECASE,
)

TOLERANCE_RE = re.compile(r"""tolerance(?:_seconds)?\s*[:=]\s*(None|null|false|False|0|\d+)""")

CLIENT_PRICE_INJECTION_RE = re.compile(
    r"""(?:amount|unit_amount|price|price_id|currency|plan_id)\s*[:=]\s*"""
    r"""(?:request\.(?:json|data|form|args|body|POST|GET)|req\.body|body|payload|params|query)"""
    r"""(?:\.get\(|\[|\.)""",
    re.IGNORECASE,
)

MUTATING_STRIPE_CALL_RE = re.compile(
    r"""(?:stripe\.)?(?:PaymentIntent|Charge|Refund|Payout|Transfer|paymentIntents|charges|refunds|payouts|transfers)\s*\.\s*create\s*\(""",
    re.IGNORECASE,
)

PCI_PAN_CVV_RE = re.compile(
    r"""(?:(?:logger|logging|console|print|log)\.[a-z_]*\([^)]*(?:card_number|cardNumber|pan\b|cvv|cvc|security_code|expiry_month)[^)]*\))"""
    r"""|(?:(?:INSERT\s+INTO|CREATE\s+TABLE|UPDATE\s+\w+\s+SET)[^;\n]*(?:\bpan\b|card_number|raw_card|cvv|cvc)\b)"""
    r"""|(?:["'](?:cvv|cvc|card_number|raw_pan)["']\s*:\s*(?:request|req\.body|card|form|data))""",
    re.IGNORECASE,
)

INSECURE_HTTP_WEBHOOK_RE = re.compile(
    r"""(?:webhook_url|endpoint_url|stripe_webhook|callback_url|url)\s*[:=]\s*["']http://(?!localhost|127\.0\.0\.1)[^"']+["']"""
    r"""|(?:verify\s*=\s*False\b|NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*["']?0["']?|rejectUnauthorized\s*:\s*false)""",
    re.IGNORECASE,
)

SCRIPT_TAG_RE = re.compile(r"""<script\b([^>]*)>""", re.IGNORECASE)
CSP_UNSAFE_RE = re.compile(
    r"""Content-Security-Policy[^\n]*(?:unsafe-inline|unsafe-eval|\*\s*;)""",
    re.IGNORECASE,
)

WILDCARD_CORS_OR_REDIRECT_RE = re.compile(
    r"""(?:Access-Control-Allow-Origin["']?\s*[:=]\s*["']\*["'][^\n]*(?:Credentials|true)|"""
    r"""allow_origins\s*=\s*\[\s*["']\*["']\s*\][^\n]*allow_credentials\s*=\s*True|"""
    r"""(?:success_url|cancel_url|return_url)\s*[:=]\s*(?:request\.(?:json|args|form|body)|req\.body|req\.query|payload|params))""",
    re.IGNORECASE,
)


def _make_finding(rule_id: str, file_path: str, line: int, message: str, snippet: str = "") -> Finding:
    spec = STRIPE_RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=spec.severity,
        file_path=file_path,
        line=max(1, line),
        message=message,
        snippet=snippet.strip()[:180],
        pillar="stripe",
        cwe=spec.cwe,
        remediation=spec.remediation,
    )


def _line_number_of_offset(content: str, offset: int) -> int:
    return content.count("\n", 0, offset) + 1


def _get_line(lines: List[str], line_no: int) -> str:
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1]
    return ""


def _is_webhook_handler_text(content: str) -> bool:
    lower = content.lower()
    return any(
        marker in lower
        for marker in (
            "/webhook",
            "stripe_webhook",
            "stripe-signature",
            "construct_event",
            "constructevent",
            "checkout.session.completed",
            "invoice.payment_succeeded",
            "customer.subscription.",
            "webhook_handler",
        )
    )


def _extract_balanced_call(content: str, start_idx: int) -> str:
    """Extract call arguments starting at '(' up to balanced ')' (bounded to 800 chars)."""
    depth = 0
    end = min(len(content), start_idx + 800)
    for i in range(start_idx, end):
        ch = content[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return content[start_idx : i + 1]
    return content[start_idx:end]


# ---------------------------------------------------------------------------
# Python AST Analyzer for Pillar I
# ---------------------------------------------------------------------------


def _audit_python_ast(content: str, file_path: str, lines: List[str]) -> List[Finding]:
    findings: List[Finding] = []
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return findings

    has_webhook_route = _is_webhook_handler_text(content)
    saw_construct_event = False
    saw_json_before_verify = False
    first_json_parse_line: Optional[int] = None
    first_verify_line: Optional[int] = None

    for node in ast.walk(tree):
        # Detect non-constant-time signature comparison in AST Compare nodes
        if isinstance(node, ast.Compare):
            seg = ast.get_source_segment(content, node) or ""
            if any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops):
                if re.search(r"\b(sig|signature|expected_sig|computed_sig|stripe_sig|v1_sig|digest)\b", seg, re.I):
                    if "compare_digest" not in seg and "None" not in seg and '""' not in seg and "''" not in seg:
                        findings.append(
                            _make_finding(
                                "STR-002",
                                file_path,
                                getattr(node, "lineno", 1),
                                "Stripe webhook signature compared with == / != instead of hmac.compare_digest().",
                                seg,
                            )
                        )

        if isinstance(node, ast.Call):
            call_name = ""
            if isinstance(node.func, ast.Attribute):
                call_name = node.func.attr
            elif isinstance(node.func, ast.Name):
                call_name = node.func.id

            lineno = getattr(node, "lineno", 1)
            seg = ast.get_source_segment(content, node) or _get_line(lines, lineno)

            # Track raw-body verification vs JSON parse order
            if call_name in ("construct_event", "verify_stripe_webhook_signature", "verify_header"):
                saw_construct_event = True
                if first_verify_line is None or lineno < first_verify_line:
                    first_verify_line = lineno
                # Check if first argument looks like JSON-parsed data
                if node.args:
                    arg0 = ast.get_source_segment(content, node.args[0]) or ""
                    if re.search(r"(json\.dumps|request\.json|request\.get_json|parsed_body|data_dict)", arg0, re.I):
                        saw_json_before_verify = True
                        findings.append(
                            _make_finding(
                                "STR-001",
                                file_path,
                                lineno,
                                "construct_event() receives re-serialized or parsed JSON instead of exact raw request bytes.",
                                seg,
                            )
                        )
                # Check tolerance keyword argument (STR-003)
                for kw in node.keywords:
                    if kw.arg in ("tolerance", "tolerance_seconds"):
                        val_src = ast.get_source_segment(content, kw.value) or ""
                        if isinstance(kw.value, ast.Constant):
                            v = kw.value.value
                            if v is None or v is False or (isinstance(v, (int, float)) and (v <= 0 or v > 300)):
                                findings.append(
                                    _make_finding(
                                        "STR-003",
                                        file_path,
                                        lineno,
                                        f"Unsafe Stripe webhook replay tolerance={v!r} (must be 1..300 seconds).",
                                        seg,
                                    )
                                )
                        elif val_src in ("None", "0"):
                            findings.append(
                                _make_finding(
                                    "STR-003",
                                    file_path,
                                    lineno,
                                    f"Disabled Stripe webhook replay tolerance={val_src}.",
                                    seg,
                                )
                            )

            if call_name in ("get_json", "json", "loads") and has_webhook_route:
                if re.search(r"(request\.get_json|request\.json|json\.loads)", seg):
                    if first_json_parse_line is None or lineno < first_json_parse_line:
                        first_json_parse_line = lineno

            # Check mutating Stripe API calls for idempotency_key (STR-007)
            if call_name == "create":
                full_func = ast.get_source_segment(content, node.func) or ""
                if re.search(r"(PaymentIntent|Charge|Refund|Payout|Transfer)\.create$", full_func):
                    kw_names = {kw.arg for kw in node.keywords if kw.arg}
                    if "idempotency_key" not in kw_names:
                        findings.append(
                            _make_finding(
                                "STR-007",
                                file_path,
                                lineno,
                                f"Mutating Stripe API call {full_func}() missing idempotency_key.",
                                seg,
                            )
                        )

    if has_webhook_route and saw_construct_event and first_json_parse_line and first_verify_line:
        if first_json_parse_line < first_verify_line and not saw_json_before_verify:
            # Verify whether parsed JSON precedes signature check inside same handler
            findings.append(
                _make_finding(
                    "STR-001",
                    file_path,
                    first_json_parse_line,
                    "Webhook handler parses JSON before verifying raw-body Stripe-Signature.",
                    _get_line(lines, first_json_parse_line),
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Cross-Language File Auditor for Pillar I (STR-001 .. STR-015)
# ---------------------------------------------------------------------------


def audit_stripe_content(content: str, file_path: str) -> List[Finding]:
    """Audit a single file's content against all 15 deterministic rules STR-001..STR-015."""
    findings: List[Finding] = []
    seen_keys: set[Tuple[str, int]] = set()
    lines = content.splitlines()
    ext = Path(file_path).suffix.lower()

    def add(f: Finding) -> None:
        key = (f.rule_id, f.line)
        if key not in seen_keys:
            seen_keys.add(key)
            findings.append(f)

    # Always scan for hardcoded Stripe secrets (STR-005) regardless of context
    for m in HARDCODED_STRIPE_SECRET_RE.finditer(content):
        ln = _line_number_of_offset(content, m.start())
        line_txt = _get_line(lines, ln)
        if not re.search(r"(example|placeholder|your_|dummy|xxxx|replace_me)", line_txt, re.I):
            add(
                _make_finding(
                    "STR-005",
                    file_path,
                    ln,
                    f"Hardcoded Stripe secret key literal detected ({m.group(1)[:12]}...).",
                    line_txt,
                )
            )

    # Always check PCI-DSS 4.0 Req 6.4.3 / 11.6.1 on HTML or payment pages/headers (STR-009)
    is_payment_page = bool(
        re.search(r"(js\.stripe\.com|stripe-elements|checkout|payment-form|card-element)", content, re.I)
    )
    if is_payment_page and ext in (".html", ".htm", ".jsx", ".tsx", ".conf", ".json", ".yaml", ".yml"):
        for m in SCRIPT_TAG_RE.finditer(content):
            attrs = m.group(1)
            src_m = re.search(r"""src\s*=\s*["']([^"']+)["']""", attrs, re.I)
            if src_m:
                src = src_m.group(1)
                is_third_party = src.startswith("http://") or src.startswith("https://")
                is_stripe_official = "js.stripe.com" in src.lower()
                if is_third_party and not is_stripe_official and "integrity=" not in attrs.lower():
                    ln = _line_number_of_offset(content, m.start())
                    add(
                        _make_finding(
                            "STR-009",
                            file_path,
                            ln,
                            f"Third-party script on payment page ({src}) lacks SRI integrity= attribute (PCI-DSS 4.0 Req 6.4.3).",
                            _get_line(lines, ln),
                        )
                    )
        for m in CSP_UNSAFE_RE.finditer(content):
            ln = _line_number_of_offset(content, m.start())
            add(
                _make_finding(
                    "STR-009",
                    file_path,
                    ln,
                    "Payment page Content-Security-Policy allows unsafe-inline, unsafe-eval, or wildcard script-src (PCI-DSS 4.0 Req 6.4.3/11.6.1).",
                    _get_line(lines, ln),
                )
            )
        if ext in (".html", ".htm") and "content-security-policy" not in content.lower():
            add(
                _make_finding(
                    "STR-009",
                    file_path,
                    1,
                    "Payment HTML page lacks Content-Security-Policy header/meta directive (PCI-DSS 4.0 Req 6.4.3 & 11.6.1).",
                    _get_line(lines, 1),
                )
            )

    # Always check PCI-DSS 4.0 PAN/CVV logging or storage (STR-008)
    for m in PCI_PAN_CVV_RE.finditer(content):
        ln = _line_number_of_offset(content, m.start())
        line_txt = _get_line(lines, ln)
        if not re.search(r"(last4|brand|masked|redacted|token|pm_|tok_)", line_txt, re.I):
            add(
                _make_finding(
                    "STR-008",
                    file_path,
                    ln,
                    "Potential PCI-DSS 4.0 violation: raw PAN/CVV/card data logged, stored, or processed directly.",
                    line_txt,
                )
            )

    # Early exit if file has zero Stripe/payment relevance
    if not STRIPE_CONTEXT_RE.search(content) and not _is_webhook_handler_text(content):
        return findings

    # Python AST checks
    if ext == ".py":
        for f in _audit_python_ast(content, file_path, lines):
            add(f)

    # Non-constant-time comparison in non-Python or fallback (STR-002)
    if ext != ".py":
        for m in NON_CONSTANT_SIG_CMP_RE.finditer(content):
            ln = _line_number_of_offset(content, m.start())
            line_txt = _get_line(lines, ln)
            if "timingSafeEqual" not in line_txt and "compare_digest" not in line_txt:
                add(
                    _make_finding(
                        "STR-002",
                        file_path,
                        ln,
                        "Non-constant-time Stripe signature comparison; use crypto.timingSafeEqual / hmac.compare_digest.",
                        line_txt,
                    )
                )

    # Webhook-specific structural checks (STR-001, STR-003, STR-004, STR-010, STR-011, STR-013)
    if _is_webhook_handler_text(content) and ext in (".py", ".js", ".ts", ".jsx", ".tsx"):
        has_sig_verify = bool(
            re.search(
                r"(construct_event|constructEvent|verify_stripe_webhook_signature|verifyHeader|"
                r"hmac\.new\([^)]*sha256|createHmac\(['\"]sha256)",
                content,
                re.I,
            )
        )
        if not has_sig_verify:
            # Locate webhook handler line
            m_wh = re.search(r"(webhook|checkout\.session|stripe)", content, re.I)
            ln = _line_number_of_offset(content, m_wh.start()) if m_wh else 1
            add(
                _make_finding(
                    "STR-001",
                    file_path,
                    ln,
                    "Stripe webhook handler does not verify Stripe-Signature HMAC-SHA256.",
                    _get_line(lines, ln),
                )
            )

        # Express / JS JSON body parser used on webhook route (STR-001)
        m_express_json = re.search(
            r"""(?:app|router)\.post\([^)]*webhook[^)]*express\.json\(|constructEvent\(\s*JSON\.stringify\(""",
            content,
            re.I,
        )
        if m_express_json:
            ln = _line_number_of_offset(content, m_express_json.start())
            add(
                _make_finding(
                    "STR-001",
                    file_path,
                    ln,
                    "Webhook route parses JSON before Stripe-Signature verification; use express.raw({ type: 'application/json' }).",
                    _get_line(lines, ln),
                )
            )

        # Replay tolerance checks (STR-003)
        for m in TOLERANCE_RE.finditer(content):
            raw_val = m.group(1)
            ln = _line_number_of_offset(content, m.start())
            is_bad = raw_val in ("None", "null", "false", "False", "0")
            if not is_bad and raw_val.isdigit() and int(raw_val) > 300:
                is_bad = True
            if is_bad:
                add(
                    _make_finding(
                        "STR-003",
                        file_path,
                        ln,
                        f"Webhook replay tolerance {raw_val} violates <= 300s replay protection window.",
                        _get_line(lines, ln),
                    )
                )
        # Custom HMAC without timestamp check (STR-003)
        if re.search(r"(hmac\.new|createHmac)", content) and not re.search(
            r"(construct_event|constructEvent|verify_stripe_webhook_signature)", content
        ):
            if not re.search(r"(tolerance|timestamp|age_seconds|time\.time|Date\.now)", content):
                m_hm = re.search(r"(hmac\.new|createHmac)", content)
                ln = _line_number_of_offset(content, m_hm.start()) if m_hm else 1
                add(
                    _make_finding(
                        "STR-003",
                        file_path,
                        ln,
                        "Custom HMAC webhook verification omits timestamp (t=) replay-window validation.",
                        _get_line(lines, ln),
                    )
                )

        # Missing event.id idempotency deduplication ledger (STR-004)
        has_state_mutation = bool(
            re.search(
                r"(grant_|provision_|activate_|upgrade_|credit_|fulfill|entitlement|subscription|"
                r"INSERT\s+INTO|UPDATE\s+|upsert|commit\()",
                content,
                re.I,
            )
        )
        has_idempotency = bool(
            re.search(
                r"(IdempotentEventLedger|claim_event|processed_events|stripe_events|event_id|"
                r"idempotency|ON\s+CONFLICT|already_processed|seen_events)",
                content,
                re.I,
            )
        )
        if has_state_mutation and not has_idempotency:
            m_mut = re.search(
                r"(grant_|provision_|activate_|upgrade_|credit_|fulfill|entitlement|subscription)",
                content,
                re.I,
            )
            ln = _line_number_of_offset(content, m_mut.start()) if m_mut else 1
            add(
                _make_finding(
                    "STR-004",
                    file_path,
                    ln,
                    "Webhook handler mutates billing/entitlement state without event.id idempotency deduplication ledger.",
                    _get_line(lines, ln),
                )
            )

        # checkout.session.completed without payment_status == 'paid' check (STR-010)
        m_csc = re.search(r"""checkout\.session\.completed""", content)
        if m_csc:
            has_paid_check = bool(
                re.search(
                    r"""payment_status(?:["']\])?\s*(?:===?|in)\s*(?:["']paid["']|\(\s*["']paid["'])|"""
                    r"""["']paid["']\s*===?\s*[^\n]*payment_status""",
                    content,
                )
            )
            if not has_paid_check:
                ln = _line_number_of_offset(content, m_csc.start())
                add(
                    _make_finding(
                        "STR-010",
                        file_path,
                        ln,
                        "Handles checkout.session.completed without verifying session.payment_status == 'paid'.",
                        _get_line(lines, ln),
                    )
                )

        # Missing explicit webhook event.type allowlist (STR-011)
        has_event_allowlist = bool(
            re.search(
                r"(ALLOWED_STRIPE_EVENTS|ALLOWED_EVENTS|EVENT_ALLOWLIST|SUPPORTED_EVENTS|"
                r"event_type\s+not\s+in|event\.type\s+not\s+in|!ALLOWED_EVENTS\.has)",
                content,
                re.I,
            )
        )
        has_wildcard_dispatch = bool(
            re.search(
                r"(dispatch_all|process_any_event|getattr\s*\([^)]*event|handlers\.get\([^)]*default_fulfill)",
                content,
                re.I,
            )
        )
        if has_wildcard_dispatch or (has_state_mutation and not has_event_allowlist and "event[" not in content and "event.type" not in content and "event_type" not in content):
            m_ev = re.search(r"(dispatch_all|process_any_event|webhook|fulfill)", content, re.I)
            ln = _line_number_of_offset(content, m_ev.start()) if m_ev else 1
            add(
                _make_finding(
                    "STR-011",
                    file_path,
                    ln,
                    "Webhook handler lacks explicit Stripe event.type allowlist before dispatching mutations.",
                    _get_line(lines, ln),
                )
            )

        # Missing secret rotation support (STR-013)
        if re.search(r"(STRIPE_WEBHOOK_SECRET\b|WEBHOOK_SECRET\b)", content) and not re.search(
            r"(STRIPE_WEBHOOK_SECRETS|WEBHOOK_SECRETS|secrets\s*=\s*\[|\.split\(\s*['\"],['\"]\s*\)|for\s+\w+\s+in\s+\w*secret)",
            content,
            re.I,
        ):
            # Trigger STR-013 when rotation window config is excessive or single-secret strict mode is flagged
            m_rot = re.search(r"(rotation_days\s*[:=]\s*(\d+)|SINGLE_SECRET_ONLY\s*=\s*True|STRIPE_WEBHOOK_SECRET\b)", content)
            if m_rot:
                if "rotation_days" in m_rot.group(0):
                    days = int(m_rot.group(2))
                    if days > 90:
                        ln = _line_number_of_offset(content, m_rot.start())
                        add(
                            _make_finding(
                                "STR-013",
                                file_path,
                                ln,
                                f"Webhook secret rotation interval ({days} days) exceeds 90-day security ceiling.",
                                _get_line(lines, ln),
                            )
                        )
                elif "SINGLE_SECRET_ONLY" in m_rot.group(0) or re.search(
                    r"os\.environ\[\s*['\"]STRIPE_WEBHOOK_SECRET['\"]\s*\]|process\.env\.STRIPE_WEBHOOK_SECRET\b",
                    content,
                ):
                    if not re.search(r"STRIPE_WEBHOOK_SECRET_PREV|STRIPE_WEBHOOK_SECRETS|grace", content, re.I):
                        ln = _line_number_of_offset(content, m_rot.start())
                        add(
                            _make_finding(
                                "STR-013",
                                file_path,
                                ln,
                                "Webhook verifier pins a single STRIPE_WEBHOOK_SECRET without dual-secret rotation fallback.",
                                _get_line(lines, ln),
                            )
                        )

        # Missing refund/dispute/cancellation revocation (STR-014)
        provisions_subscription = bool(
            re.search(r"(checkout\.session\.completed|invoice\.payment_succeeded|customer\.subscription\.created)", content)
        )
        handles_revocation = bool(
            re.search(
                r"(charge\.dispute\.created|charge\.refunded|customer\.subscription\.deleted|"
                r"invoice\.payment_failed|revoke_entitlement|downgrade_tenant)",
                content,
            )
        )
        if provisions_subscription and not handles_revocation:
            m_sub = re.search(
                r"(checkout\.session\.completed|invoice\.payment_succeeded|customer\.subscription\.created)",
                content,
            )
            ln = _line_number_of_offset(content, m_sub.start()) if m_sub else 1
            add(
                _make_finding(
                    "STR-014",
                    file_path,
                    ln,
                    "Subscription/checkout webhook provisions entitlements without handling dispute, refund, or subscription deletion revocation.",
                    _get_line(lines, ln),
                )
            )

    # Config-file secret rotation check (STR-013)
    m_cfg_rot = re.search(r"""(?:webhook_secret_rotation_days|secret_rotation_days)\s*[:=]\s*(\d+)""", content, re.I)
    if m_cfg_rot and int(m_cfg_rot.group(1)) > 90:
        ln = _line_number_of_offset(content, m_cfg_rot.start())
        add(
            _make_finding(
                "STR-013",
                file_path,
                ln,
                f"Configured Stripe webhook secret rotation period ({m_cfg_rot.group(1)}d) exceeds 90 days.",
                _get_line(lines, ln),
            )
        )

    # Client-controlled price/amount/currency/plan (STR-006)
    for m in CLIENT_PRICE_INJECTION_RE.finditer(content):
        ln = _line_number_of_offset(content, m.start())
        line_txt = _get_line(lines, ln)
        if not re.search(r"(PRICE_CATALOG|SERVER_CATALOG|ALLOWED_PRICES|lookup_price)", content):
            add(
                _make_finding(
                    "STR-006",
                    file_path,
                    ln,
                    "Client-supplied price, amount, currency, or plan passed to Stripe without server-side catalog lookup.",
                    line_txt,
                )
            )

    # Missing Idempotency-Key in JS/TS mutating Stripe API calls (STR-007)
    if ext in (".js", ".ts", ".jsx", ".tsx"):
        for m in MUTATING_STRIPE_CALL_RE.finditer(content):
            paren_pos = content.find("(", m.start())
            call_block = _extract_balanced_call(content, paren_pos) if paren_pos != -1 else ""
            if "idempotencyKey" not in call_block and "idempotency_key" not in call_block:
                ln = _line_number_of_offset(content, m.start())
                add(
                    _make_finding(
                        "STR-007",
                        file_path,
                        ln,
                        "Mutating Stripe SDK call omits idempotencyKey option.",
                        _get_line(lines, ln),
                    )
                )

    # Insecure plaintext HTTP webhook URL or disabled TLS verify (STR-012)
    for m in INSECURE_HTTP_WEBHOOK_RE.finditer(content):
        ln = _line_number_of_offset(content, m.start())
        add(
            _make_finding(
                "STR-012",
                file_path,
                ln,
                "Insecure plaintext http:// Stripe webhook URL or disabled TLS certificate verification.",
                _get_line(lines, ln),
            )
        )

    # Direct unguarded refund endpoint (STR-014)
    m_refund_route = re.search(r"""(?:@app\.route|router\.post)\([^)]*refund[^)]*\)""", content, re.I)
    if m_refund_route and not re.search(r"(require_admin|require_role|verify_admin|authorize_refund|is_admin)", content, re.I):
        ln = _line_number_of_offset(content, m_refund_route.start())
        add(
            _make_finding(
                "STR-014",
                file_path,
                ln,
                "Refund endpoint lacks explicit server-side admin/owner authorization guard.",
                _get_line(lines, ln),
            )
        )

    # Permissive CORS or unvalidated checkout redirect URLs (STR-015)
    for m in WILDCARD_CORS_OR_REDIRECT_RE.finditer(content):
        ln = _line_number_of_offset(content, m.start())
        add(
            _make_finding(
                "STR-015",
                file_path,
                ln,
                "Permissive wildcard CORS or client-controlled checkout/billing redirect URL detected.",
                _get_line(lines, ln),
            )
        )

    return findings


def _iter_target_files(target: Path, extensions: set[str]) -> Iterable[Path]:
    if target.is_file():
        yield target
        return
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(
            d for d in dirs if d not in {".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build"}
        )
        for fname in sorted(files):
            fpath = Path(root) / fname
            if fpath.suffix.lower() in extensions or fname.startswith(".env"):
                yield fpath


def audit_stripe_target(target_path: str | Path) -> List[Finding]:
    """Audit a file or directory recursively against STR-001..STR-015."""
    target = Path(target_path)
    if not target.exists():
        raise FileNotFoundError(f"Audit target does not exist: {target}")

    all_findings: List[Finding] = []
    for fpath in _iter_target_files(target, SUPPORTED_STRIPE_EXTENSIONS):
        try:
            content = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        all_findings.extend(audit_stripe_content(content, str(fpath)))

    all_findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file_path, f.line, f.rule_id))
    return all_findings


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pillar I: Stripe PCI-DSS 4.0 Webhook & Payment Security Auditor (STR-001..STR-015)"
    )
    parser.add_argument("target", help="File or directory to audit")
    parser.add_argument(
        "--fail-on",
        choices=("LOW", "MEDIUM", "HIGH", "CRITICAL"),
        default="HIGH",
        help="Minimum severity triggering non-zero exit code (default: HIGH)",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    try:
        findings = audit_stripe_target(args.target)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    threshold = SEVERITY_ORDER[args.fail_on]
    blocking = [f for f in findings if SEVERITY_ORDER.get(f.severity, 0) >= threshold]

    if args.json:
        print(
            json.dumps(
                {
                    "auditor": "stripe_pci_webhook_auditor",
                    "product": "LS-133 / tool_293",
                    "total_findings": len(findings),
                    "blocking_findings": len(blocking),
                    "findings": [f.to_dict() for f in findings],
                },
                indent=2,
            )
        )
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} {f.file_path}:{f.line} - {f.message}")
        print(f"Summary: {len(findings)} findings ({len(blocking)} >= {args.fail_on})")

    return 2 if blocking else 0


if __name__ == "__main__":
    sys.exit(main())
