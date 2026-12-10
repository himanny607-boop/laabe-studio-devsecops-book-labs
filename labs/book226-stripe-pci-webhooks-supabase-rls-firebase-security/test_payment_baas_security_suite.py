#!/usr/bin/env python3
"""
Deterministic Zero-Dependency Verification Suite for Book226_EN
===============================================================
Covers:
  - Pillar I:   STR-001..STR-015 + real Stripe-Signature HMAC-SHA256 & replay verifier
  - Pillar II:  SUP-001..SUP-015 + PostgreSQL RLS, JWT, Storage & config.toml parsers
  - Pillar III: FBX-001..FBX-015 + Firestore/Storage Rules, RTDB, App Check & Hosting
  - Pillar IV:  PAY-KC01..PAY-KC06 + OASIS SARIF 2.1.0 + Fail-Closed CLI Gate
  - Hygiene:    AST stdlib-only purity & zero .pyc bytecode footprint

Run with:
    PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_payment_baas_security_suite.py
"""

from __future__ import annotations

import ast
import base64
import hashlib
import hmac
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Dict, List, Set

SUITE_DIR = Path(__file__).resolve().parent
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

import firebase_rules_baas_auditor as fbx_mod
import stripe_pci_webhook_auditor as str_mod
import supabase_rls_postgres_auditor as sup_mod
import unified_payment_baas_sarif_gate as gate_mod


def _rule_ids(findings: List[str_mod.Finding]) -> Set[str]:
    return {f.rule_id for f in findings}


def _make_fake_jwt(payload: Dict[str, object]) -> str:
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    sig = base64.urlsafe_b64encode(b"deterministic_test_signature_bytes").decode().rstrip("=")
    return f"{hdr}.{body}.{sig}"


# ===========================================================================
# 1. Cryptographic Stripe-Signature HMAC-SHA256 & Idempotent Ledger Tests
# ===========================================================================


class TestStripeCryptoAndIdempotency(unittest.TestCase):
    SECRET_A = "whsec" + "_unit_test_primary_secret_alpha_001"
    SECRET_B = "whsec" + "_unit_test_rotated_secret_beta_002"
    PAYLOAD = b'{"id":"evt_1NTest001","type":"checkout.session.completed","data":{"object":{"payment_status":"paid"}}}'
    NOW = 1735689600

    def test_001_parse_single_v1_header(self) -> None:
        digest = "a" * 64
        ts, sigs = str_mod.parse_stripe_signature_header(f"t={self.NOW},v1={digest}")
        self.assertEqual(ts, self.NOW)
        self.assertEqual(sigs, [digest])

    def test_002_parse_multiple_rotated_v1_headers(self) -> None:
        d1, d2 = "a" * 64, "b" * 64
        ts, sigs = str_mod.parse_stripe_signature_header(f"t={self.NOW},v1={d1},v1={d2},v0={'c'*64}")
        self.assertEqual(ts, self.NOW)
        self.assertEqual(sigs, [d1, d2])

    def test_003_parse_header_strips_whitespace_and_lowercases(self) -> None:
        digest = "ABCDEF" + "0" * 58
        ts, sigs = str_mod.parse_stripe_signature_header(f" t = {self.NOW} , v1 = {digest} ")
        self.assertEqual(ts, self.NOW)
        self.assertEqual(sigs, [digest.lower()])

    def test_004_parse_rejects_empty_header(self) -> None:
        with self.assertRaises(str_mod.StripeSignatureError):
            str_mod.parse_stripe_signature_header("")

    def test_005_parse_rejects_missing_timestamp(self) -> None:
        with self.assertRaises(str_mod.StripeSignatureError):
            str_mod.parse_stripe_signature_header(f"v1={'a'*64}")

    def test_006_parse_rejects_non_numeric_timestamp(self) -> None:
        with self.assertRaises(str_mod.StripeSignatureError):
            str_mod.parse_stripe_signature_header(f"t=not_a_number,v1={'a'*64}")

    def test_007_parse_rejects_missing_v1(self) -> None:
        with self.assertRaises(str_mod.StripeSignatureError):
            str_mod.parse_stripe_signature_header(f"t={self.NOW},v0={'a'*64}")

    def test_008_parse_rejects_short_v1_digest(self) -> None:
        with self.assertRaises(str_mod.StripeSignatureError):
            str_mod.parse_stripe_signature_header(f"t={self.NOW},v1=deadbeef")

    def test_009_parse_rejects_non_hex_v1_digest(self) -> None:
        with self.assertRaises(str_mod.StripeSignatureError):
            str_mod.parse_stripe_signature_header(f"t={self.NOW},v1={'z'*64}")

    def test_010_compute_v1_matches_reference_hmac_sha256(self) -> None:
        computed = str_mod.compute_stripe_v1_signature(self.PAYLOAD, self.NOW, self.SECRET_A)
        expected = hmac.new(
            self.SECRET_A.encode("utf-8"),
            f"{self.NOW}.".encode("utf-8") + self.PAYLOAD,
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(computed, expected)
        self.assertEqual(len(computed), 64)

    def test_011_compute_v1_rejects_str_payload(self) -> None:
        with self.assertRaises(TypeError):
            str_mod.compute_stripe_v1_signature("not-bytes", self.NOW, self.SECRET_A)  # type: ignore[arg-type]

    def test_012_compute_v1_rejects_empty_secret(self) -> None:
        with self.assertRaises(ValueError):
            str_mod.compute_stripe_v1_signature(self.PAYLOAD, self.NOW, "")

    def test_013_verify_valid_primary_secret(self) -> None:
        sig = str_mod.compute_stripe_v1_signature(self.PAYLOAD, self.NOW - 12, self.SECRET_A)
        res = str_mod.verify_stripe_webhook_signature(
            self.PAYLOAD, f"t={self.NOW - 12},v1={sig}", [self.SECRET_A], now=self.NOW
        )
        self.assertTrue(res["verified"])
        self.assertEqual(res["age_seconds"], 12)
        self.assertEqual(res["matched_secret_index"], 0)
        self.assertEqual(res["payload_sha256"], hashlib.sha256(self.PAYLOAD).hexdigest())

    def test_014_verify_valid_rotated_secondary_secret(self) -> None:
        sig = str_mod.compute_stripe_v1_signature(self.PAYLOAD, self.NOW - 5, self.SECRET_B)
        res = str_mod.verify_stripe_webhook_signature(
            self.PAYLOAD, f"t={self.NOW - 5},v1={sig}", [self.SECRET_A, self.SECRET_B], now=self.NOW
        )
        self.assertTrue(res["verified"])
        self.assertEqual(res["matched_secret_index"], 1)

    def test_015_verify_accepts_exact_300s_boundary(self) -> None:
        sig = str_mod.compute_stripe_v1_signature(self.PAYLOAD, self.NOW - 300, self.SECRET_A)
        res = str_mod.verify_stripe_webhook_signature(
            self.PAYLOAD, f"t={self.NOW - 300},v1={sig}", [self.SECRET_A], tolerance_seconds=300, now=self.NOW
        )
        self.assertTrue(res["verified"])

    def test_016_verify_rejects_301s_replay(self) -> None:
        sig = str_mod.compute_stripe_v1_signature(self.PAYLOAD, self.NOW - 301, self.SECRET_A)
        with self.assertRaises(str_mod.StripeSignatureError):
            str_mod.verify_stripe_webhook_signature(
                self.PAYLOAD, f"t={self.NOW - 301},v1={sig}", [self.SECRET_A], tolerance_seconds=300, now=self.NOW
            )

    def test_017_verify_rejects_large_future_skew(self) -> None:
        sig = str_mod.compute_stripe_v1_signature(self.PAYLOAD, self.NOW + 120, self.SECRET_A)
        with self.assertRaises(str_mod.StripeSignatureError):
            str_mod.verify_stripe_webhook_signature(
                self.PAYLOAD, f"t={self.NOW + 120},v1={sig}", [self.SECRET_A], now=self.NOW
            )

    def test_018_verify_accepts_small_future_clock_skew(self) -> None:
        sig = str_mod.compute_stripe_v1_signature(self.PAYLOAD, self.NOW + 15, self.SECRET_A)
        res = str_mod.verify_stripe_webhook_signature(
            self.PAYLOAD, f"t={self.NOW + 15},v1={sig}", [self.SECRET_A], now=self.NOW
        )
        self.assertTrue(res["verified"])

    def test_019_verify_rejects_tampered_payload_byte(self) -> None:
        sig = str_mod.compute_stripe_v1_signature(self.PAYLOAD, self.NOW, self.SECRET_A)
        tampered = self.PAYLOAD.replace(b"paid", b"free")
        with self.assertRaises(str_mod.StripeSignatureError):
            str_mod.verify_stripe_webhook_signature(
                tampered, f"t={self.NOW},v1={sig}", [self.SECRET_A], now=self.NOW
            )

    def test_020_verify_rejects_json_reserialized_whitespace_change(self) -> None:
        sig = str_mod.compute_stripe_v1_signature(self.PAYLOAD, self.NOW, self.SECRET_A)
        reserialized = json.dumps(json.loads(self.PAYLOAD.decode()), indent=2).encode()
        with self.assertRaises(str_mod.StripeSignatureError):
            str_mod.verify_stripe_webhook_signature(
                reserialized, f"t={self.NOW},v1={sig}", [self.SECRET_A], now=self.NOW
            )

    def test_021_verify_rejects_wrong_secret(self) -> None:
        sig = str_mod.compute_stripe_v1_signature(self.PAYLOAD, self.NOW, self.SECRET_A)
        with self.assertRaises(str_mod.StripeSignatureError):
            str_mod.verify_stripe_webhook_signature(
                self.PAYLOAD, f"t={self.NOW},v1={sig}", [self.SECRET_B], now=self.NOW
            )

    def test_022_verify_rejects_empty_payload(self) -> None:
        with self.assertRaises(str_mod.StripeSignatureError):
            str_mod.verify_stripe_webhook_signature(b"", f"t={self.NOW},v1={'a'*64}", [self.SECRET_A], now=self.NOW)

    def test_023_verify_rejects_excessive_tolerance(self) -> None:
        sig = str_mod.compute_stripe_v1_signature(self.PAYLOAD, self.NOW, self.SECRET_A)
        with self.assertRaises(str_mod.StripeSignatureError):
            str_mod.verify_stripe_webhook_signature(
                self.PAYLOAD, f"t={self.NOW},v1={sig}", [self.SECRET_A], tolerance_seconds=600, now=self.NOW
            )

    def test_024_verify_rejects_zero_tolerance(self) -> None:
        sig = str_mod.compute_stripe_v1_signature(self.PAYLOAD, self.NOW, self.SECRET_A)
        with self.assertRaises(str_mod.StripeSignatureError):
            str_mod.verify_stripe_webhook_signature(
                self.PAYLOAD, f"t={self.NOW},v1={sig}", [self.SECRET_A], tolerance_seconds=0, now=self.NOW
            )

    def test_025_verify_rejects_empty_secret_list(self) -> None:
        sig = str_mod.compute_stripe_v1_signature(self.PAYLOAD, self.NOW, self.SECRET_A)
        with self.assertRaises(str_mod.StripeSignatureError):
            str_mod.verify_stripe_webhook_signature(self.PAYLOAD, f"t={self.NOW},v1={sig}", [], now=self.NOW)

    def test_026_idempotent_ledger_claim_duplicate_conflict_and_processed(self) -> None:
        ledger = str_mod.IdempotentEventLedger()
        self.assertEqual(ledger.claim_event("evt_1", self.PAYLOAD), "CLAIMED")
        self.assertFalse(ledger.is_processed("evt_1"))
        self.assertEqual(ledger.claim_event("evt_1", self.PAYLOAD), "DUPLICATE")
        self.assertEqual(ledger.claim_event("evt_1", b'{"tampered":true}'), "CONFLICT")
        ledger.mark_processed("evt_1")
        self.assertTrue(ledger.is_processed("evt_1"))

    def test_027_idempotent_ledger_errors_on_unknown_and_empty(self) -> None:
        ledger = str_mod.IdempotentEventLedger()
        with self.assertRaises(ValueError):
            ledger.claim_event("", self.PAYLOAD)
        with self.assertRaises(KeyError):
            ledger.mark_processed("evt_unknown")


# ===========================================================================
# 2. Pillar I: Stripe Webhook & PCI-DSS 4.0 Auditor Tests (STR-001..STR-015)
# ===========================================================================


class TestPillarOneStripeRules(unittest.TestCase):
    def test_028_stripe_catalog_has_exact_15_rules(self) -> None:
        self.assertEqual(len(str_mod.STRIPE_RULES), 15)
        expected = {f"STR-{i:03d}" for i in range(1, 16)}
        self.assertEqual(set(str_mod.STRIPE_RULES.keys()), expected)

    def test_029_str001_detects_missing_signature_verification(self) -> None:
        code = """
def stripe_webhook(request):
    event = request.get_json()
    if event["type"] == "checkout.session.completed":
        grant_entitlement(event["data"]["object"])
"""
        self.assertIn("STR-001", _rule_ids(str_mod.audit_stripe_content(code, "webhook.py")))

    def test_030_str001_detects_json_parsed_before_construct_event(self) -> None:
        code = """
import stripe, json
def stripe_webhook(request):
    parsed_body = request.get_json()
    event = stripe.Webhook.construct_event(json.dumps(parsed_body), request.headers["Stripe-Signature"], secret)
"""
        self.assertIn("STR-001", _rule_ids(str_mod.audit_stripe_content(code, "webhook.py")))

    def test_031_str001_detects_express_json_on_webhook_route(self) -> None:
        code = """
app.post('/stripe/webhook', express.json(), (req, res) => {
  const evt = stripe.webhooks.constructEvent(JSON.stringify(req.body), req.headers['stripe-signature'], secret);
});
"""
        self.assertIn("STR-001", _rule_ids(str_mod.audit_stripe_content(code, "webhook.ts")))

    def test_032_str001_passes_raw_body_construct_event(self) -> None:
        code = """
import os, stripe
ALLOWED_STRIPE_EVENTS = {"checkout.session.completed", "customer.subscription.deleted"}
def stripe_webhook(request):
    raw_body = request.get_data(cache=False, as_text=False)
    secrets = os.environ["STRIPE_WEBHOOK_SECRETS"].split(",")
    event = stripe.Webhook.construct_event(raw_body, request.headers["Stripe-Signature"], secrets[0], tolerance=300)
    if event["type"] not in ALLOWED_STRIPE_EVENTS:
        return 200
    if event["type"] == "checkout.session.completed":
        if event["data"]["object"]["payment_status"] == "paid":
            claim_event(event["id"], raw_body)
            grant_entitlement(event["data"]["object"])
    elif event["type"] == "customer.subscription.deleted":
        revoke_entitlement(event["data"]["object"])
"""
        self.assertNotIn("STR-001", _rule_ids(str_mod.audit_stripe_content(code, "webhook.py")))

    def test_033_str002_detects_python_non_constant_time_sig_eq(self) -> None:
        code = """
import hmac, hashlib
def stripe_webhook(raw_body, sig_header, secret):
    expected_sig = hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
    if expected_sig == sig_header:
        return True
"""
        self.assertIn("STR-002", _rule_ids(str_mod.audit_stripe_content(code, "verify.py")))

    def test_034_str002_detects_js_triple_equals_signature(self) -> None:
        code = """
const stripe = require('stripe');
function verifyStripeSig(expected_sig, stripe_sig) {
  return expected_sig === stripe_sig;
}
"""
        self.assertIn("STR-002", _rule_ids(str_mod.audit_stripe_content(code, "verify.js")))

    def test_035_str002_passes_hmac_compare_digest(self) -> None:
        code = """
import hmac, hashlib, time
def stripe_webhook(raw_body, v1_sig, timestamp, secret):
    if abs(time.time() - timestamp) > 300:
        raise ValueError("stale")
    expected_sig = hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected_sig, v1_sig)
"""
        self.assertNotIn("STR-002", _rule_ids(str_mod.audit_stripe_content(code, "verify.py")))

    def test_036_str003_detects_excessive_tolerance_900(self) -> None:
        code = """
import stripe
def stripe_webhook(raw_body, sig, secrets):
    return stripe.Webhook.construct_event(raw_body, sig, secrets[0], tolerance=900)
"""
        self.assertIn("STR-003", _rule_ids(str_mod.audit_stripe_content(code, "wh.py")))

    def test_037_str003_detects_disabled_tolerance_none(self) -> None:
        code = """
import stripe
def stripe_webhook(raw_body, sig, secrets):
    return stripe.Webhook.construct_event(raw_body, sig, secrets[0], tolerance=None)
"""
        self.assertIn("STR-003", _rule_ids(str_mod.audit_stripe_content(code, "wh.py")))

    def test_038_str003_detects_custom_hmac_missing_timestamp(self) -> None:
        code = """
import hmac, hashlib
def stripe_webhook(raw_body, sig_header, secret):
    expected = hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig_header)
"""
        self.assertIn("STR-003", _rule_ids(str_mod.audit_stripe_content(code, "wh.py")))

    def test_039_str003_passes_tolerance_300(self) -> None:
        code = """
import stripe
def stripe_webhook(raw_body, sig, secrets):
    return stripe.Webhook.construct_event(raw_body, sig, secrets[0], tolerance=300)
"""
        self.assertNotIn("STR-003", _rule_ids(str_mod.audit_stripe_content(code, "wh.py")))

    def test_040_str004_detects_missing_event_id_idempotency_ledger(self) -> None:
        code = """
import stripe
def stripe_webhook(raw_body, sig, secrets):
    event = stripe.Webhook.construct_event(raw_body, sig, secrets[0], tolerance=300)
    if event["type"] == "invoice.payment_succeeded":
        grant_credits(event["data"]["object"]["customer"], 500)
"""
        self.assertIn("STR-004", _rule_ids(str_mod.audit_stripe_content(code, "wh.py")))

    def test_041_str004_passes_with_processed_events_dedup(self) -> None:
        code = """
import stripe
def stripe_webhook(raw_body, sig, secrets, db):
    event = stripe.Webhook.construct_event(raw_body, sig, secrets[0], tolerance=300)
    if not db.execute("INSERT INTO processed_events(event_id) VALUES (%s) ON CONFLICT DO NOTHING", (event["id"],)):
        return 200
    grant_credits(event["data"]["object"]["customer"], 500)
"""
        self.assertNotIn("STR-004", _rule_ids(str_mod.audit_stripe_content(code, "wh.py")))

    def test_042_str005_detects_hardcoded_sk_live_key(self) -> None:
        key_val = "sk_" + "live_" + "99AbCdEfGhIjKlMnOpQrStUv"
        code = f'stripe.api_key = "{key_val}"\n'
        self.assertIn("STR-005", _rule_ids(str_mod.audit_stripe_content(code, "billing.py")))

    def test_043_str005_detects_hardcoded_whsec_key(self) -> None:
        sec_val = "whsec" + "_" + "88ZyXwVuTsRqPoNmLkJiHgFe"
        code = f'WEBHOOK_SECRET = "{sec_val}"\n'
        self.assertIn("STR-005", _rule_ids(str_mod.audit_stripe_content(code, "config.env")))

    def test_044_str005_passes_env_var_secret_lookup(self) -> None:
        code = 'import os, stripe\nstripe.api_key = os.environ["STRIPE_API_KEY"]\n'
        self.assertNotIn("STR-005", _rule_ids(str_mod.audit_stripe_content(code, "billing.py")))

    def test_045_str006_detects_client_controlled_amount(self) -> None:
        code = """
import stripe
def create_intent(request):
    return stripe.PaymentIntent.create(
        amount=request.json["amount"],
        currency="usd",
        idempotency_key=request.headers["X-Idem"],
    )
"""
        self.assertIn("STR-006", _rule_ids(str_mod.audit_stripe_content(code, "pay.py")))

    def test_046_str006_passes_server_side_price_catalog(self) -> None:
        code = """
import stripe
PRICE_CATALOG = {"pro_monthly": 4900}
def create_intent(request, idem_key):
    sku = request.json["sku"]
    return stripe.PaymentIntent.create(
        amount=PRICE_CATALOG[sku],
        currency="usd",
        idempotency_key=idem_key,
    )
"""
        self.assertNotIn("STR-006", _rule_ids(str_mod.audit_stripe_content(code, "pay.py")))

    def test_047_str007_detects_missing_idempotency_key_python(self) -> None:
        code = """
import stripe
def issue_refund(charge_id):
    return stripe.Refund.create(charge=charge_id)
"""
        self.assertIn("STR-007", _rule_ids(str_mod.audit_stripe_content(code, "refund.py")))

    def test_048_str007_detects_missing_idempotency_key_ts(self) -> None:
        code = """
import Stripe from 'stripe';
async function charge(stripe: Stripe, amount: number) {
  return stripe.paymentIntents.create({ amount, currency: 'usd' });
}
"""
        self.assertIn("STR-007", _rule_ids(str_mod.audit_stripe_content(code, "charge.ts")))

    def test_049_str007_passes_with_idempotency_key(self) -> None:
        code = """
import stripe
def issue_refund(charge_id, key):
    return stripe.Refund.create(charge=charge_id, idempotency_key=key)
"""
        self.assertNotIn("STR-007", _rule_ids(str_mod.audit_stripe_content(code, "refund.py")))

    def test_050_str008_detects_logging_card_number_and_cvv(self) -> None:
        code = """
import logging
def process(request):
    logging.info("Charging card_number=%s cvv=%s", request.json["card_number"], request.json["cvv"])
"""
        self.assertIn("STR-008", _rule_ids(str_mod.audit_stripe_content(code, "cards.py")))

    def test_051_str008_passes_masked_last4_logging(self) -> None:
        code = """
import logging
def process(pm):
    logging.info("Attached tokenized card last4=%s brand=%s", pm.card.last4, pm.card.brand)
"""
        self.assertNotIn("STR-008", _rule_ids(str_mod.audit_stripe_content(code, "cards.py")))

    def test_052_str009_detects_third_party_script_without_sri_and_missing_csp(self) -> None:
        html = """
<html><head>
<script src="https://js.stripe.com/v3/"></script>
<script src="https://cdn.example.com/analytics.js"></script>
</head><body><div id="card-element"></div></body></html>
"""
        self.assertIn("STR-009", _rule_ids(str_mod.audit_stripe_content(html, "checkout.html")))

    def test_053_str009_detects_unsafe_inline_csp_on_payment_page(self) -> None:
        cfg = """
# checkout payment header
add_header Content-Security-Policy "script-src 'self' 'unsafe-inline' https://js.stripe.com;";
"""
        self.assertIn("STR-009", _rule_ids(str_mod.audit_stripe_content(cfg, "nginx.conf")))

    def test_054_str009_passes_strict_csp_and_sri(self) -> None:
        html = """
<html><head>
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' https://js.stripe.com https://cdn.example.com;">
<script src="https://js.stripe.com/v3/"></script>
<script src="https://cdn.example.com/ui.js" integrity="sha384-abc123" crossorigin="anonymous"></script>
</head><body><div id="card-element"></div></body></html>
"""
        self.assertNotIn("STR-009", _rule_ids(str_mod.audit_stripe_content(html, "checkout.html")))

    def test_055_str010_detects_checkout_completed_without_paid_check(self) -> None:
        code = """
import stripe
def stripe_webhook(raw_body, sig, secrets, ledger):
    event = stripe.Webhook.construct_event(raw_body, sig, secrets[0], tolerance=300)
    ledger.claim_event(event["id"], raw_body)
    if event["type"] == "checkout.session.completed":
        provision_subscription(event["data"]["object"])
"""
        self.assertIn("STR-010", _rule_ids(str_mod.audit_stripe_content(code, "wh.py")))

    def test_056_str010_passes_when_payment_status_paid_checked(self) -> None:
        code = """
import stripe
def stripe_webhook(raw_body, sig, secrets, ledger):
    event = stripe.Webhook.construct_event(raw_body, sig, secrets[0], tolerance=300)
    ledger.claim_event(event["id"], raw_body)
    if event["type"] == "checkout.session.completed":
        session = event["data"]["object"]
        if session["payment_status"] == "paid":
            provision_subscription(session)
"""
        self.assertNotIn("STR-010", _rule_ids(str_mod.audit_stripe_content(code, "wh.py")))

    def test_057_str011_detects_wildcard_webhook_dispatch(self) -> None:
        code = """
import stripe
def stripe_webhook(raw_body, sig, secrets, ledger):
    event = stripe.Webhook.construct_event(raw_body, sig, secrets[0], tolerance=300)
    ledger.claim_event(event["id"], raw_body)
    process_any_event(event)
"""
        self.assertIn("STR-011", _rule_ids(str_mod.audit_stripe_content(code, "wh.py")))

    def test_058_str011_passes_with_allowed_stripe_events(self) -> None:
        code = """
import stripe
ALLOWED_STRIPE_EVENTS = frozenset({"checkout.session.completed", "customer.subscription.deleted"})
def stripe_webhook(raw_body, sig, secrets, ledger):
    event = stripe.Webhook.construct_event(raw_body, sig, secrets[0], tolerance=300)
    if event["type"] not in ALLOWED_STRIPE_EVENTS:
        return 200
    ledger.claim_event(event["id"], raw_body)
"""
        self.assertNotIn("STR-011", _rule_ids(str_mod.audit_stripe_content(code, "wh.py")))

    def test_059_str012_detects_plaintext_http_webhook_url(self) -> None:
        cfg = 'webhook_url = "http://billing.acme.example.com/stripe/webhook"\n'
        self.assertIn("STR-012", _rule_ids(str_mod.audit_stripe_content(cfg, "stripe.conf")))

    def test_060_str012_detects_disabled_tls_verify(self) -> None:
        code = "import requests\n# stripe webhook relay\nrequests.post(url, verify=False)\n"
        self.assertIn("STR-012", _rule_ids(str_mod.audit_stripe_content(code, "relay.py")))

    def test_061_str012_passes_https_webhook_url(self) -> None:
        cfg = 'webhook_url = "https://billing.acme.example.com/stripe/webhook"\n'
        self.assertNotIn("STR-012", _rule_ids(str_mod.audit_stripe_content(cfg, "stripe.conf")))

    def test_062_str013_detects_single_pinned_secret_without_rotation(self) -> None:
        code = """
import os, stripe
def stripe_webhook(raw_body, sig, ledger):
    secret = os.environ["STRIPE_WEBHOOK_SECRET"]
    event = stripe.Webhook.construct_event(raw_body, sig, secret, tolerance=300)
    ledger.claim_event(event["id"], raw_body)
"""
        self.assertIn("STR-013", _rule_ids(str_mod.audit_stripe_content(code, "wh.py")))

    def test_063_str013_detects_rotation_days_above_90(self) -> None:
        cfg = "stripe_endpoint = 'https://api.example.com/wh'\nwebhook_secret_rotation_days = 365\n"
        self.assertIn("STR-013", _rule_ids(str_mod.audit_stripe_content(cfg, "billing.toml")))

    def test_064_str013_passes_multi_secret_rotation(self) -> None:
        code = """
import os, stripe
def stripe_webhook(raw_body, sig, ledger):
    secrets = os.environ["STRIPE_WEBHOOK_SECRETS"].split(",")
    for s in secrets:
        event = stripe.Webhook.construct_event(raw_body, sig, s, tolerance=300)
    ledger.claim_event(event["id"], raw_body)
"""
        self.assertNotIn("STR-013", _rule_ids(str_mod.audit_stripe_content(code, "wh.py")))

    def test_065_str014_detects_subscription_without_revocation(self) -> None:
        code = """
import stripe
def stripe_webhook(raw_body, sig, secrets, ledger):
    event = stripe.Webhook.construct_event(raw_body, sig, secrets[0], tolerance=300)
    ledger.claim_event(event["id"], raw_body)
    if event["type"] == "invoice.payment_succeeded":
        activate_subscription(event["data"]["object"])
"""
        self.assertIn("STR-014", _rule_ids(str_mod.audit_stripe_content(code, "wh.py")))

    def test_066_str014_detects_unguarded_refund_route(self) -> None:
        code = """
import stripe
@app.route("/api/stripe/refund", methods=["POST"])
def trigger_refund(request):
    return stripe.Refund.create(charge=request.json["charge"], idempotency_key=request.json["key"])
"""
        self.assertIn("STR-014", _rule_ids(str_mod.audit_stripe_content(code, "refund.py")))

    def test_067_str014_passes_with_dispute_and_subscription_deleted_revocation(self) -> None:
        code = """
import stripe
def stripe_webhook(raw_body, sig, secrets, ledger):
    event = stripe.Webhook.construct_event(raw_body, sig, secrets[0], tolerance=300)
    ledger.claim_event(event["id"], raw_body)
    if event["type"] == "invoice.payment_succeeded":
        activate_subscription(event["data"]["object"])
    elif event["type"] in ("charge.dispute.created", "customer.subscription.deleted"):
        revoke_entitlement(event["data"]["object"])
"""
        self.assertNotIn("STR-014", _rule_ids(str_mod.audit_stripe_content(code, "wh.py")))

    def test_068_str015_detects_client_controlled_success_url(self) -> None:
        code = """
import stripe
def create_checkout(request):
    return stripe.checkout.Session.create(
        mode="subscription",
        success_url=request.json["success_url"],
    )
"""
        self.assertIn("STR-015", _rule_ids(str_mod.audit_stripe_content(code, "checkout.py")))

    def test_069_str015_detects_wildcard_cors_with_credentials(self) -> None:
        code = """
# stripe billing portal CORS
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
"""
        self.assertIn("STR-015", _rule_ids(str_mod.audit_stripe_content(code, "cors.py")))

    def test_070_str015_passes_server_constructed_redirect_url(self) -> None:
        code = """
import stripe
APP_ORIGIN = "https://app.example.com"
def create_checkout():
    return stripe.checkout.Session.create(
        mode="subscription",
        success_url=f"{APP_ORIGIN}/billing/success",
    )
"""
        self.assertNotIn("STR-015", _rule_ids(str_mod.audit_stripe_content(code, "checkout.py")))

    def test_071_stripe_cli_exit_codes_and_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            clean_file = Path(tmp) / "clean.py"
            clean_file.write_text('import os, stripe\nstripe.api_key = os.environ["STRIPE_API_KEY"]\n', encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_clean = str_mod.main([str(clean_file), "--json"])
            self.assertEqual(rc_clean, 0)
            self.assertEqual(json.loads(buf.getvalue())["total_findings"], 0)

            bad_file = Path(tmp) / "bad.py"
            bad_file.write_text('stripe.api_key = "' + "sk_" + "live_" + 'ABCDEF1234567890abcdef"\n', encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc_bad = str_mod.main([str(bad_file), "--json"])
            self.assertEqual(rc_bad, 2)
            self.assertGreaterEqual(json.loads(buf2.getvalue())["blocking_findings"], 1)

    def test_072_stripe_cli_missing_target_returns_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = str_mod.main(["/nonexistent/path/book226_str"])
        self.assertEqual(rc, 2)


# ===========================================================================
# 3. Pillar II: Supabase PostgreSQL RLS Auditor Tests (SUP-001..SUP-015)
# ===========================================================================


class TestPillarTwoSupabaseRules(unittest.TestCase):
    def test_073_supabase_catalog_has_exact_15_rules(self) -> None:
        self.assertEqual(len(sup_mod.SUPABASE_RULES), 15)
        expected = {f"SUP-{i:03d}" for i in range(1, 16)}
        self.assertEqual(set(sup_mod.SUPABASE_RULES.keys()), expected)

    def test_074_sup001_detects_public_table_without_enable_rls(self) -> None:
        sql = "CREATE TABLE public.invoices (id uuid PRIMARY KEY, tenant_id uuid, amount int);\n"
        self.assertIn("SUP-001", _rule_ids(sup_mod.audit_supabase_content(sql, "001.sql")))

    def test_075_sup001_detects_implicit_public_table_without_rls(self) -> None:
        sql = "CREATE TABLE customer_profiles (id uuid PRIMARY KEY, email text);\n"
        self.assertIn("SUP-001", _rule_ids(sup_mod.audit_supabase_content(sql, "001.sql")))

    def test_076_sup001_ignores_private_schema_table(self) -> None:
        sql = "CREATE TABLE private.internal_queue (id bigserial PRIMARY KEY);\n"
        self.assertNotIn("SUP-001", _rule_ids(sup_mod.audit_supabase_content(sql, "001.sql")))

    def test_077_sup001_passes_when_enable_and_force_rls_present(self) -> None:
        sql = """
CREATE TABLE public.invoices (id uuid PRIMARY KEY, tenant_id uuid);
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.invoices FORCE ROW LEVEL SECURITY;
"""
        ids = _rule_ids(sup_mod.audit_supabase_content(sql, "001.sql"))
        self.assertNotIn("SUP-001", ids)
        self.assertNotIn("SUP-002", ids)

    def test_078_sup002_detects_missing_force_rls_on_billing_table(self) -> None:
        sql = """
CREATE TABLE public.billing_subscriptions (id uuid PRIMARY KEY, tenant_id uuid);
ALTER TABLE public.billing_subscriptions ENABLE ROW LEVEL SECURITY;
"""
        ids = _rule_ids(sup_mod.audit_supabase_content(sql, "002.sql"))
        self.assertNotIn("SUP-001", ids)
        self.assertIn("SUP-002", ids)

    def test_079_sup002_handles_quoted_identifiers(self) -> None:
        sql = """
CREATE TABLE "public"."tenant_wallets" (id uuid PRIMARY KEY);
ALTER TABLE "public"."tenant_wallets" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."tenant_wallets" FORCE ROW LEVEL SECURITY;
"""
        ids = _rule_ids(sup_mod.audit_supabase_content(sql, "002.sql"))
        self.assertNotIn("SUP-001", ids)
        self.assertNotIn("SUP-002", ids)

    def test_080_sup003_detects_using_true_policy(self) -> None:
        sql = """
CREATE POLICY "open_read" ON public.invoices FOR SELECT TO authenticated USING (true);
"""
        self.assertIn("SUP-003", _rule_ids(sup_mod.audit_supabase_content(sql, "003.sql")))

    def test_081_sup003_detects_with_check_true_policy(self) -> None:
        sql = """
CREATE POLICY "open_insert" ON public.invoices FOR INSERT TO authenticated WITH CHECK (true);
"""
        self.assertIn("SUP-003", _rule_ids(sup_mod.audit_supabase_content(sql, "003.sql")))

    def test_082_sup003_passes_tenant_scoped_policy(self) -> None:
        sql = """
CREATE POLICY "tenant_select" ON public.invoices FOR SELECT TO authenticated
USING (tenant_id = (auth.jwt() -> 'app_metadata' ->> 'tenant_id')::uuid AND (select auth.uid()) IS NOT NULL);
"""
        self.assertNotIn("SUP-003", _rule_ids(sup_mod.audit_supabase_content(sql, "003.sql")))

    def test_083_sup004_detects_user_metadata_in_rls_policy(self) -> None:
        sql = """
CREATE POLICY "admin_all" ON public.invoices FOR ALL TO authenticated
USING ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');
"""
        self.assertIn("SUP-004", _rule_ids(sup_mod.audit_supabase_content(sql, "004.sql")))

    def test_084_sup004_detects_raw_user_meta_data_in_sql(self) -> None:
        sql = """
SELECT raw_user_meta_data ->> 'tenant_id' FROM auth.users WHERE id = auth.uid();
"""
        self.assertIn("SUP-004", _rule_ids(sup_mod.audit_supabase_content(sql, "004.sql")))

    def test_085_sup004_passes_app_metadata_claim(self) -> None:
        sql = """
CREATE POLICY "tenant_read" ON public.invoices FOR SELECT TO authenticated
USING ((auth.jwt() -> 'app_metadata' ->> 'tenant_id')::uuid = tenant_id);
"""
        self.assertNotIn("SUP-004", _rule_ids(sup_mod.audit_supabase_content(sql, "004.sql")))

    def test_086_sup005_detects_security_definer_without_search_path(self) -> None:
        sql = """
CREATE OR REPLACE FUNCTION public.upgrade_tenant(p_tenant uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  UPDATE public.tenants SET plan = 'pro' WHERE id = p_tenant;
END;
$$;
"""
        self.assertIn("SUP-005", _rule_ids(sup_mod.audit_supabase_content(sql, "005.sql")))

    def test_087_sup005_passes_security_definer_with_empty_search_path(self) -> None:
        sql = """
CREATE OR REPLACE FUNCTION public.upgrade_tenant(p_tenant uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
BEGIN
  UPDATE public.tenants SET plan = 'pro' WHERE id = p_tenant;
END;
$$;
"""
        self.assertNotIn("SUP-005", _rule_ids(sup_mod.audit_supabase_content(sql, "005.sql")))

    def test_088_sup005_passes_security_definer_with_pg_catalog_pg_temp(self) -> None:
        sql = """
CREATE FUNCTION public.sync_member() RETURNS trigger LANGUAGE plpgsql
SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  RETURN NEW;
END;
$$;
"""
        self.assertNotIn("SUP-005", _rule_ids(sup_mod.audit_supabase_content(sql, "005.sql")))

    def test_089_sup006_detects_grant_all_to_anon(self) -> None:
        sql = "GRANT ALL PRIVILEGES ON TABLE public.subscriptions TO anon;\n"
        self.assertIn("SUP-006", _rule_ids(sup_mod.audit_supabase_content(sql, "006.sql")))

    def test_090_sup006_detects_sensitive_select_to_public(self) -> None:
        sql = "GRANT SELECT ON public.payment_ledger TO PUBLIC;\n"
        self.assertIn("SUP-006", _rule_ids(sup_mod.audit_supabase_content(sql, "006.sql")))

    def test_091_sup006_passes_grant_select_to_authenticated(self) -> None:
        sql = "REVOKE ALL ON public.invoices FROM anon, PUBLIC;\nGRANT SELECT ON public.invoices TO authenticated;\n"
        self.assertNotIn("SUP-006", _rule_ids(sup_mod.audit_supabase_content(sql, "006.sql")))

    def test_092_sup007_detects_next_public_service_role_key(self) -> None:
        env = "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=super_secret_val\n"
        self.assertIn("SUP-007", _rule_ids(sup_mod.audit_supabase_content(env, ".env.local")))

    def test_093_sup007_detects_vite_service_role_key(self) -> None:
        ts = "const key = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;\n"
        self.assertIn("SUP-007", _rule_ids(sup_mod.audit_supabase_content(ts, "src/client/db.ts")))

    def test_094_sup007_detects_hardcoded_service_role_jwt(self) -> None:
        jwt = _make_fake_jwt({"iss": "supabase", "role": "service_role", "iat": 1700000000})
        ts = f'export const sbKey = "{jwt}";\n'
        self.assertIn("SUP-007", _rule_ids(sup_mod.audit_supabase_content(ts, "src/sb.ts")))

    def test_095_sup007_passes_anon_jwt_and_next_public_anon_key(self) -> None:
        anon_jwt = _make_fake_jwt({"iss": "supabase", "role": "anon", "iat": 1700000000})
        ts = f'const url = process.env.NEXT_PUBLIC_SUPABASE_URL;\nconst key = "{anon_jwt}";\n'
        self.assertNotIn("SUP-007", _rule_ids(sup_mod.audit_supabase_content(ts, "src/sb.ts")))

    def test_096_sup008_detects_update_policy_without_with_check(self) -> None:
        sql = """
CREATE POLICY "update_own" ON public.invoices FOR UPDATE TO authenticated
USING (tenant_id = (auth.jwt() -> 'app_metadata' ->> 'tenant_id')::uuid);
"""
        self.assertIn("SUP-008", _rule_ids(sup_mod.audit_supabase_content(sql, "008.sql")))

    def test_097_sup008_passes_update_policy_with_both_using_and_with_check(self) -> None:
        sql = """
CREATE POLICY "update_own" ON public.invoices FOR UPDATE TO authenticated
USING (tenant_id = (auth.jwt() -> 'app_metadata' ->> 'tenant_id')::uuid)
WITH CHECK (tenant_id = (auth.jwt() -> 'app_metadata' ->> 'tenant_id')::uuid);
"""
        self.assertNotIn("SUP-008", _rule_ids(sup_mod.audit_supabase_content(sql, "008.sql")))

    def test_098_sup009_detects_public_invoice_storage_bucket(self) -> None:
        sql = "INSERT INTO storage.buckets (id, name, public) VALUES ('invoices', 'invoices', true);\n"
        self.assertIn("SUP-009", _rule_ids(sup_mod.audit_supabase_content(sql, "009.sql")))

    def test_099_sup009_detects_storage_objects_policy_missing_foldername(self) -> None:
        sql = """
CREATE POLICY "allow_invoices" ON storage.objects FOR SELECT TO authenticated
USING (bucket_id = 'invoices');
"""
        self.assertIn("SUP-009", _rule_ids(sup_mod.audit_supabase_content(sql, "009.sql")))

    def test_100_sup009_passes_private_bucket_with_foldername_ownership(self) -> None:
        sql = """
INSERT INTO storage.buckets (id, name, public) VALUES ('invoices', 'invoices', false);
CREATE POLICY "tenant_invoices" ON storage.objects FOR SELECT TO authenticated
USING (bucket_id = 'invoices' AND (storage.foldername(name))[1] = (auth.jwt() -> 'app_metadata' ->> 'tenant_id'));
"""
        self.assertNotIn("SUP-009", _rule_ids(sup_mod.audit_supabase_content(sql, "009.sql")))

    def test_101_sup010_detects_public_view_missing_security_invoker(self) -> None:
        sql = "CREATE OR REPLACE VIEW public.tenant_invoice_summary AS SELECT * FROM public.invoices;\n"
        self.assertIn("SUP-010", _rule_ids(sup_mod.audit_supabase_content(sql, "010.sql")))

    def test_102_sup010_passes_public_view_with_security_invoker_true(self) -> None:
        sql = """
CREATE OR REPLACE VIEW public.tenant_invoice_summary
WITH (security_invoker = true) AS
SELECT id, tenant_id, amount FROM public.invoices;
"""
        self.assertNotIn("SUP-010", _rule_ids(sup_mod.audit_supabase_content(sql, "010.sql")))

    def test_103_sup011_detects_policy_targeting_to_public(self) -> None:
        sql = """
CREATE POLICY "read_orders" ON public.orders FOR SELECT TO public
USING (tenant_id = (auth.jwt() -> 'app_metadata' ->> 'tenant_id')::uuid);
"""
        self.assertIn("SUP-011", _rule_ids(sup_mod.audit_supabase_content(sql, "011.sql")))

    def test_104_sup011_passes_policy_targeting_authenticated(self) -> None:
        sql = """
CREATE POLICY "read_orders" ON public.orders FOR SELECT TO authenticated
USING (auth.uid() IS NOT NULL AND tenant_id = (auth.jwt() -> 'app_metadata' ->> 'tenant_id')::uuid);
"""
        self.assertNotIn("SUP-011", _rule_ids(sup_mod.audit_supabase_content(sql, "011.sql")))

    def test_105_sup012_detects_sensitive_realtime_publication(self) -> None:
        sql = "ALTER PUBLICATION supabase_realtime ADD TABLE public.billing_invoices;\n"
        self.assertIn("SUP-012", _rule_ids(sup_mod.audit_supabase_content(sql, "012.sql")))

    def test_106_sup012_detects_client_channel_without_private_true(self) -> None:
        ts = "const ch = supabase.channel('tenant-billing-updates').on('broadcast', {}, fn).subscribe();\n"
        self.assertIn("SUP-012", _rule_ids(sup_mod.audit_supabase_content(ts, "rt.ts")))

    def test_107_sup012_passes_private_realtime_channel(self) -> None:
        ts = "const ch = supabase.channel('tenant-billing-updates', { config: { private: true } }).subscribe();\n"
        self.assertNotIn("SUP-012", _rule_ids(sup_mod.audit_supabase_content(ts, "rt.ts")))

    def test_108_sup013_detects_excessive_max_rows_and_exposed_auth_schema(self) -> None:
        toml = """
[api]
schemas = ["public", "auth"]
max_rows = 50000
"""
        self.assertIn("SUP-013", _rule_ids(sup_mod.audit_supabase_content(toml, "supabase/config.toml")))

    def test_109_sup013_detects_verify_jwt_false_on_admin_edge_function(self) -> None:
        toml = """
[functions.admin-export]
verify_jwt = false
"""
        self.assertIn("SUP-013", _rule_ids(sup_mod.audit_supabase_content(toml, "supabase/config.toml")))

    def test_110_sup013_allows_verify_jwt_false_on_stripe_webhook_function(self) -> None:
        toml = """
[api]
schemas = ["public"]
max_rows = 500

[functions.stripe-webhook]
verify_jwt = false
"""
        self.assertNotIn("SUP-013", _rule_ids(sup_mod.audit_supabase_content(toml, "supabase/config.toml")))

    def test_111_sup014_detects_plpgsql_execute_concatenation(self) -> None:
        sql = """
CREATE FUNCTION public.search_items(q text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE 'SELECT * FROM public.items WHERE name = ' || q;
END;
$$;
"""
        self.assertIn("SUP-014", _rule_ids(sup_mod.audit_supabase_content(sql, "014.sql")))

    def test_112_sup014_detects_edge_function_template_sql_injection(self) -> None:
        ts = "const rows = await pool.query(`SELECT * FROM invoices WHERE tenant = '${tenantId}'`);\n"
        self.assertIn("SUP-014", _rule_ids(sup_mod.audit_supabase_content(ts, "edge.ts")))

    def test_113_sup014_passes_plpgsql_format_using(self) -> None:
        sql = """
CREATE FUNCTION public.search_items(col text, q text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE format('SELECT * FROM public.items WHERE %I = $1', col) USING q;
END;
$$;
"""
        self.assertNotIn("SUP-014", _rule_ids(sup_mod.audit_supabase_content(sql, "014.sql")))

    def test_114_sup015_detects_weak_gotrue_auth_settings(self) -> None:
        toml = """
[auth]
minimum_password_length = 6
additional_redirect_urls = ["*"]

[auth.email]
enable_confirmations = false
"""
        findings = sup_mod.audit_supabase_content(toml, "supabase/config.toml")
        sup15 = [f for f in findings if f.rule_id == "SUP-015"]
        self.assertEqual(len(sup15), 3)

    def test_115_sup015_passes_hardened_gotrue_auth_settings(self) -> None:
        toml = """
[auth]
minimum_password_length = 14
additional_redirect_urls = ["https://app.example.com/auth/callback"]

[auth.email]
enable_confirmations = true
"""
        self.assertNotIn("SUP-015", _rule_ids(sup_mod.audit_supabase_content(toml, "supabase/config.toml")))

    def test_116_sql_comments_do_not_trigger_false_positives(self) -> None:
        sql = """
-- CREATE TABLE public.commented_out (id int);
/* CREATE POLICY "bad" ON public.invoices USING (true); */
CREATE TABLE public.invoices (id uuid PRIMARY KEY);
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.invoices FORCE ROW LEVEL SECURITY;
"""
        self.assertEqual(sup_mod.audit_supabase_content(sql, "comments.sql"), [])

    def test_117_supabase_cli_exit_codes_and_missing_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.sql"
            bad.write_text("CREATE TABLE public.users (id uuid);\n", encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc = sup_mod.main([str(bad), "--json"])
            self.assertEqual(rc, 2)
            self.assertGreaterEqual(json.loads(out.getvalue())["blocking_findings"], 1)

        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(sup_mod.main(["/nonexistent/path/book226_sup"]), 2)


# ===========================================================================
# 4. Pillar III: Firebase Rules & BaaS Auditor Tests (FBX-001..FBX-015)
# ===========================================================================


class TestPillarThreeFirebaseRules(unittest.TestCase):
    def test_118_firebase_catalog_has_exact_15_rules(self) -> None:
        self.assertEqual(len(fbx_mod.FIREBASE_RULES), 15)
        expected = {f"FBX-{i:03d}" for i in range(1, 16)}
        self.assertEqual(set(fbx_mod.FIREBASE_RULES.keys()), expected)

    def test_119_fbx001_detects_open_if_true_rule(self) -> None:
        rules = """
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /tenants/{tenantId} {
      allow read, write: if true;
    }
  }
}
"""
        self.assertIn("FBX-001", _rule_ids(fbx_mod.audit_firebase_content(rules, "firestore.rules")))

    def test_120_fbx001_detects_test_mode_timestamp_expiry(self) -> None:
        rules = """
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /orders/{orderId} {
      allow read, write: if request.time < timestamp.date(2099, 12, 31);
    }
  }
}
"""
        self.assertIn("FBX-001", _rule_ids(fbx_mod.audit_firebase_content(rules, "firestore.rules")))

    def test_121_fbx001_passes_default_deny_floor(self) -> None:
        rules = """
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if false;
    }
  }
}
"""
        self.assertEqual(fbx_mod.audit_firebase_content(rules, "firestore.rules"), [])

    def test_122_fbx002_detects_request_auth_not_null_without_tenant(self) -> None:
        rules = """
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /invoices/{invoiceId} {
      allow read, write: if request.auth != null;
    }
  }
}
"""
        self.assertIn("FBX-002", _rule_ids(fbx_mod.audit_firebase_content(rules, "firestore.rules")))

    def test_123_fbx002_passes_tenant_bound_claim_check(self) -> None:
        rules = """
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /tenants/{tenantId}/projects/{projectId} {
      allow get: if request.auth != null && request.auth.token.tenantId == tenantId;
    }
  }
}
"""
        self.assertNotIn("FBX-002", _rule_ids(fbx_mod.audit_firebase_content(rules, "firestore.rules")))

    def test_124_fbx003_detects_unscoped_list_rule(self) -> None:
        rules = """
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /customers/{customerId} {
      allow list: if request.auth != null && request.auth.token.role == 'member';
    }
  }
}
"""
        self.assertIn("FBX-003", _rule_ids(fbx_mod.audit_firebase_content(rules, "firestore.rules")))

    def test_125_fbx003_passes_scoped_list_with_query_limit(self) -> None:
        rules = """
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /tenants/{tenantId}/customers/{customerId} {
      allow list: if request.auth != null
        && request.auth.token.tenantId == tenantId
        && resource.data.tenantId == request.auth.token.tenantId
        && request.query.limit <= 50;
    }
  }
}
"""
        self.assertNotIn("FBX-003", _rule_ids(fbx_mod.audit_firebase_content(rules, "firestore.rules")))

    def test_126_fbx004_detects_missing_field_immutability_on_users_update(self) -> None:
        rules = """
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow get: if request.auth != null && request.auth.uid == userId;
      allow update: if request.auth != null && request.auth.uid == userId;
    }
  }
}
"""
        self.assertIn("FBX-004", _rule_ids(fbx_mod.audit_firebase_content(rules, "firestore.rules")))

    def test_127_fbx004_passes_affected_keys_allowlist(self) -> None:
        rules = """
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow get: if request.auth != null && request.auth.uid == userId;
      allow update: if request.auth != null
        && request.auth.uid == userId
        && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['displayName', 'avatarUrl']);
    }
  }
}
"""
        self.assertNotIn("FBX-004", _rule_ids(fbx_mod.audit_firebase_content(rules, "firestore.rules")))

    def test_128_fbx005_detects_missing_email_verified_on_billing_write(self) -> None:
        rules = """
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /tenants/{tenantId}/billing/{docId} {
      allow update: if request.auth != null
        && request.auth.token.tenantId == tenantId
        && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['billingEmail']);
    }
  }
}
"""
        self.assertIn("FBX-005", _rule_ids(fbx_mod.audit_firebase_content(rules, "firestore.rules")))

    def test_129_fbx005_passes_when_email_verified_enforced(self) -> None:
        rules = """
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /tenants/{tenantId}/billing/{docId} {
      allow update: if request.auth != null
        && request.auth.token.email_verified == true
        && request.auth.token.tenantId == tenantId
        && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['billingEmail']);
    }
  }
}
"""
        self.assertNotIn("FBX-005", _rule_ids(fbx_mod.audit_firebase_content(rules, "firestore.rules")))

    def test_130_fbx006_detects_storage_write_missing_size_and_mime(self) -> None:
        rules = """
rules_version = '2';
service firebase.storage {
  match /b/{bucket}/o {
    match /tenants/{tenantId}/uploads/{fileName} {
      allow write: if request.auth != null && request.auth.token.tenantId == tenantId;
    }
  }
}
"""
        self.assertIn("FBX-006", _rule_ids(fbx_mod.audit_firebase_content(rules, "storage.rules")))

    def test_131_fbx006_passes_storage_write_with_size_and_mime_allowlist(self) -> None:
        rules = """
rules_version = '2';
service firebase.storage {
  match /b/{bucket}/o {
    match /tenants/{tenantId}/uploads/{fileName} {
      allow write: if request.auth != null
        && request.auth.token.tenantId == tenantId
        && request.resource.size < 10 * 1024 * 1024
        && request.resource.contentType.matches('image/(png|jpeg)|application/pdf');
    }
  }
}
"""
        self.assertEqual(fbx_mod.audit_firebase_content(rules, "storage.rules"), [])

    def test_132_fbx007_detects_missing_rules_version_2(self) -> None:
        rules = """
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} { allow read, write: if false; }
  }
}
"""
        self.assertIn("FBX-007", _rule_ids(fbx_mod.audit_firebase_content(rules, "firestore.rules")))

    def test_133_fbx007_detects_legacy_rules_version_1(self) -> None:
        rules = """
rules_version = '1';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} { allow read, write: if false; }
  }
}
"""
        self.assertIn("FBX-007", _rule_ids(fbx_mod.audit_firebase_content(rules, "firestore.rules")))

    def test_134_fbx008_detects_admin_sdk_service_account_json(self) -> None:
        sa = json.dumps(
            {
                "type": "service_account",
                "project_id": "acme-saas-prod",
                "private_key_id": "1234567890abcdef",
                "private_key": "-----BEGIN " + "PRIVATE KEY-----\nMIIEvAIBADANBg==\n-----END " + "PRIVATE KEY-----\n",
                "client_email": "firebase-adminsdk-abc@acme-saas-prod.iam.gserviceaccount.com",
            }
        )
        self.assertIn("FBX-008", _rule_ids(fbx_mod.audit_firebase_content(sa, "firebase-adminsdk.json")))

    def test_135_fbx008_detects_embedded_pem_in_ts_code(self) -> None:
        pem_hdr = "-----BEGIN " + "PRIVATE KEY-----"
        pem_ftr = "-----END " + "PRIVATE KEY-----"
        ts = (
            "\nimport admin from 'firebase-admin';\n"
            f'const privateKey = "{pem_hdr}\\nFAKE\\n{pem_ftr}";\n'
            "admin.initializeApp({ credential: admin.credential.cert({ privateKey }) });\n"
        )
        self.assertIn("FBX-008", _rule_ids(fbx_mod.audit_firebase_content(ts, "admin.ts")))

    def test_136_fbx008_passes_application_default_credentials(self) -> None:
        ts = "import admin from 'firebase-admin';\nadmin.initializeApp();\n"
        self.assertNotIn("FBX-008", _rule_ids(fbx_mod.audit_firebase_content(ts, "admin.ts")))

    def test_137_fbx009_detects_oncall_missing_enforce_app_check(self) -> None:
        ts = """
import { onCall } from 'firebase-functions/v2/https';
export const createBillingSession = onCall(async (request) => {
  return { ok: true };
});
"""
        self.assertIn("FBX-009", _rule_ids(fbx_mod.audit_firebase_content(ts, "functions/billing.ts")))

    def test_138_fbx009_detects_oncall_enforce_app_check_false(self) -> None:
        ts = """
import { onCall } from 'firebase-functions/v2/https';
export const createBillingSession = onCall({ enforceAppCheck: false }, async (request) => {
  return { ok: true };
});
"""
        self.assertIn("FBX-009", _rule_ids(fbx_mod.audit_firebase_content(ts, "functions/billing.ts")))

    def test_139_fbx009_passes_oncall_enforce_app_check_true(self) -> None:
        ts = """
import { onCall } from 'firebase-functions/v2/https';
export const createBillingSession = onCall({ enforceAppCheck: true, consumeAppCheckToken: true }, async (req) => {
  return { ok: true };
});
"""
        self.assertNotIn("FBX-009", _rule_ids(fbx_mod.audit_firebase_content(ts, "functions/billing.ts")))

    def test_140_fbx010_detects_rtdb_open_read_write(self) -> None:
        rtdb = json.dumps({"rules": {".read": True, ".write": True}})
        self.assertIn("FBX-010", _rule_ids(fbx_mod.audit_firebase_content(rtdb, "database.rules.json")))

    def test_141_fbx010_detects_rtdb_unscoped_auth_not_null(self) -> None:
        rtdb = json.dumps({"rules": {"tenants": {".read": "auth != null", ".write": "auth != null"}}})
        self.assertIn("FBX-010", _rule_ids(fbx_mod.audit_firebase_content(rtdb, "database.rules.json")))

    def test_142_fbx010_passes_tenant_scoped_rtdb_rules(self) -> None:
        rtdb = json.dumps(
            {
                "rules": {
                    ".read": False,
                    ".write": False,
                    "tenants": {
                        "$tenantId": {
                            ".read": "auth != null && auth.token.tenantId === $tenantId",
                            ".write": "auth != null && auth.token.tenantId === $tenantId",
                        }
                    },
                }
            }
        )
        self.assertEqual(fbx_mod.audit_firebase_content(rtdb, "database.rules.json"), [])

    def test_143_fbx011_detects_permissive_recursive_wildcard_shadowing(self) -> None:
        rules = """
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read: if request.auth != null && request.auth.token.tenantId != null;
    }
  }
}
"""
        self.assertIn("FBX-011", _rule_ids(fbx_mod.audit_firebase_content(rules, "firestore.rules")))

    def test_144_fbx012_detects_unauthenticated_set_custom_user_claims(self) -> None:
        ts = """
import { onRequest } from 'firebase-functions/v2/https';
import admin from 'firebase-admin';
export const promoteUser = onRequest(async (req, res) => {
  await admin.auth().setCustomUserClaims(req.body.uid, { role: 'admin' });
  res.json({ ok: true });
});
"""
        self.assertIn("FBX-012", _rule_ids(fbx_mod.audit_firebase_content(ts, "functions/admin.ts")))

    def test_145_fbx012_passes_verified_admin_token_before_custom_claims(self) -> None:
        ts = """
import { onRequest } from 'firebase-functions/v2/https';
import admin from 'firebase-admin';
export const promoteUser = onRequest(async (req, res) => {
  const decoded = await admin.auth().verifyIdToken(req.headers.authorization!.slice(7), true);
  if (!decoded.admin) { res.status(403).end(); return; }
  await admin.auth().setCustomUserClaims(req.body.uid, { tenantId: req.body.tenantId });
  res.json({ ok: true });
});
"""
        self.assertNotIn("FBX-012", _rule_ids(fbx_mod.audit_firebase_content(ts, "functions/admin.ts")))

    def test_146_fbx013_detects_flat_storage_path_missing_tenant_param(self) -> None:
        rules = """
rules_version = '2';
service firebase.storage {
  match /b/{bucket}/o {
    match /uploads/{fileName} {
      allow write: if request.auth != null
        && request.auth.token.tenantId != null
        && request.resource.size < 5 * 1024 * 1024
        && request.resource.contentType.matches('image/png');
    }
  }
}
"""
        self.assertIn("FBX-013", _rule_ids(fbx_mod.audit_firebase_content(rules, "storage.rules")))

    def test_147_fbx014_detects_mutable_audit_logs_collection(self) -> None:
        rules = """
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /tenants/{tenantId}/audit_logs/{logId} {
      allow get: if request.auth != null && request.auth.token.tenantId == tenantId;
      allow delete: if request.auth != null && request.auth.token.tenantId == tenantId;
    }
  }
}
"""
        self.assertIn("FBX-014", _rule_ids(fbx_mod.audit_firebase_content(rules, "firestore.rules")))

    def test_148_fbx014_passes_immutable_audit_logs_collection(self) -> None:
        rules = """
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /tenants/{tenantId}/audit_logs/{logId} {
      allow get: if request.auth != null && request.auth.token.tenantId == tenantId;
      allow create, update, delete: if false;
    }
  }
}
"""
        self.assertNotIn("FBX-014", _rule_ids(fbx_mod.audit_firebase_content(rules, "firestore.rules")))

    def test_149_fbx015_detects_firebase_json_missing_security_headers(self) -> None:
        cfg = json.dumps({"hosting": {"public": "dist", "headers": []}})
        self.assertIn("FBX-015", _rule_ids(fbx_mod.audit_firebase_content(cfg, "firebase.json")))

    def test_150_fbx015_detects_firebase_json_wildcard_cors(self) -> None:
        cfg = json.dumps(
            {
                "hosting": {
                    "public": "dist",
                    "headers": [
                        {
                            "source": "**",
                            "headers": [
                                {"key": "Content-Security-Policy", "value": "default-src 'self'"},
                                {"key": "Strict-Transport-Security", "value": "max-age=63072000"},
                                {"key": "X-Content-Type-Options", "value": "nosniff"},
                                {"key": "Access-Control-Allow-Origin", "value": "*"},
                            ],
                        }
                    ],
                }
            }
        )
        self.assertIn("FBX-015", _rule_ids(fbx_mod.audit_firebase_content(cfg, "firebase.json")))

    def test_151_fbx015_passes_hardened_firebase_json_headers(self) -> None:
        cfg = json.dumps(
            {
                "hosting": {
                    "public": "dist",
                    "headers": [
                        {
                            "source": "**",
                            "headers": [
                                {"key": "Content-Security-Policy", "value": "default-src 'self'; script-src 'self' https://js.stripe.com"},
                                {"key": "Strict-Transport-Security", "value": "max-age=63072000; includeSubDomains; preload"},
                                {"key": "X-Content-Type-Options", "value": "nosniff"},
                            ],
                        }
                    ],
                }
            }
        )
        self.assertEqual(fbx_mod.audit_firebase_content(cfg, "firebase.json"), [])

    def test_152_firebase_helper_function_checks_recognized(self) -> None:
        rules = """
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isVerifiedTenant(tenantId) {
      return request.auth != null
        && request.auth.token.email_verified == true
        && request.auth.token.tenantId == tenantId;
    }
    function validBillingFields() {
      return request.resource.data.diff(resource.data).affectedKeys().hasOnly(['taxId']);
    }
    match /tenants/{tenantId}/billing/{docId} {
      allow get: if isVerifiedTenant(tenantId);
      allow update: if isVerifiedTenant(tenantId) && validBillingFields();
    }
  }
}
"""
        self.assertEqual(fbx_mod.audit_firebase_content(rules, "firestore.rules"), [])

    def test_153_firebase_cli_exit_codes_and_missing_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "firestore.rules"
            bad.write_text("rules_version = '2';\nservice cloud.firestore { match /databases/{database}/documents { match /x/{y} { allow read: if true; } } }\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = fbx_mod.main([str(bad), "--json"])
            self.assertEqual(rc, 2)
            self.assertGreaterEqual(json.loads(buf.getvalue())["blocking_findings"], 1)

        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(fbx_mod.main(["/nonexistent/path/book226_fbx"]), 2)


# ===========================================================================
# 5. Pillar IV: Kill-Chains, SARIF 2.1.0, CLI Gate, Purity & Zero-Bytecode
# ===========================================================================


class TestPillarFourKillChainsSarifAndPurity(unittest.TestCase):
    @staticmethod
    def _f(rule_id: str, file_path: str = "repo/sample.py", severity: str = "CRITICAL") -> str_mod.Finding:
        return str_mod.Finding(rule_id=rule_id, severity=severity, file_path=file_path, line=1, message=f"mock {rule_id}")

    def test_154_unified_catalog_has_exact_51_rules(self) -> None:
        specs = gate_mod.get_all_rule_specs()
        self.assertEqual(len(specs), 51)
        self.assertEqual(len(gate_mod.KILL_CHAIN_SPECS), 6)
        for i in range(1, 7):
            self.assertIn(f"PAY-KC{i:02d}", specs)

    def test_155_pay_kc01_triggers_on_webhook_plus_supabase_rls(self) -> None:
        chains = gate_mod.correlate_kill_chains([self._f("STR-001", "wh.py"), self._f("SUP-001", "001.sql")])
        self.assertIn("PAY-KC01", {c.chain_id for c in chains})

    def test_156_pay_kc01_alternate_clause_str004_plus_sup004(self) -> None:
        chains = gate_mod.correlate_kill_chains([self._f("STR-004", "wh.py"), self._f("SUP-004", "rls.sql")])
        self.assertIn("PAY-KC01", {c.chain_id for c in chains})

    def test_157_pay_kc01_does_not_trigger_on_single_plane_only(self) -> None:
        chains = gate_mod.correlate_kill_chains([self._f("STR-001", "wh.py")])
        self.assertNotIn("PAY-KC01", {c.chain_id for c in chains})

    def test_158_pay_kc02_triggers_on_price_tamper_plus_firebase_field_escalation(self) -> None:
        chains = gate_mod.correlate_kill_chains([self._f("STR-006", "pay.py"), self._f("FBX-004", "firestore.rules")])
        self.assertIn("PAY-KC02", {c.chain_id for c in chains})

    def test_159_pay_kc02_alternate_str010_plus_fbx012(self) -> None:
        chains = gate_mod.correlate_kill_chains([self._f("STR-010", "wh.py"), self._f("FBX-012", "fn.ts")])
        self.assertIn("PAY-KC02", {c.chain_id for c in chains})

    def test_160_pay_kc02_does_not_trigger_partial(self) -> None:
        chains = gate_mod.correlate_kill_chains([self._f("FBX-004", "firestore.rules")])
        self.assertNotIn("PAY-KC02", {c.chain_id for c in chains})

    def test_161_pay_kc03_triggers_on_stripe_key_plus_service_role_leak(self) -> None:
        chains = gate_mod.correlate_kill_chains([self._f("STR-005", ".env"), self._f("SUP-007", "client.ts")])
        self.assertIn("PAY-KC03", {c.chain_id for c in chains})

    def test_162_pay_kc03_alternate_pci_sri_plus_firebase_admin_key(self) -> None:
        chains = gate_mod.correlate_kill_chains([self._f("STR-009", "checkout.html"), self._f("FBX-008", "sa.json")])
        self.assertIn("PAY-KC03", {c.chain_id for c in chains})

    def test_163_pay_kc03_does_not_trigger_partial(self) -> None:
        chains = gate_mod.correlate_kill_chains([self._f("STR-005", ".env")])
        self.assertNotIn("PAY-KC03", {c.chain_id for c in chains})

    def test_164_pay_kc04_triggers_on_view_rls_bypass_plus_public_storage(self) -> None:
        chains = gate_mod.correlate_kill_chains([self._f("SUP-010", "view.sql"), self._f("SUP-009", "storage.sql")])
        self.assertIn("PAY-KC04", {c.chain_id for c in chains})

    def test_165_pay_kc04_alternate_security_definer_plus_pan_logging(self) -> None:
        chains = gate_mod.correlate_kill_chains([self._f("SUP-005", "fn.sql"), self._f("STR-008", "cards.py")])
        self.assertIn("PAY-KC04", {c.chain_id for c in chains})

    def test_166_pay_kc04_does_not_trigger_partial(self) -> None:
        chains = gate_mod.correlate_kill_chains([self._f("SUP-010", "view.sql")])
        self.assertNotIn("PAY-KC04", {c.chain_id for c in chains})

    def test_167_pay_kc05_triggers_on_wildcard_rules_plus_missing_app_check(self) -> None:
        chains = gate_mod.correlate_kill_chains([self._f("FBX-001", "firestore.rules"), self._f("FBX-009", "fn.ts")])
        self.assertIn("PAY-KC05", {c.chain_id for c in chains})

    def test_168_pay_kc05_alternate_unscoped_list_plus_storage_xss(self) -> None:
        chains = gate_mod.correlate_kill_chains([self._f("FBX-003", "firestore.rules"), self._f("FBX-006", "storage.rules")])
        self.assertIn("PAY-KC05", {c.chain_id for c in chains})

    def test_169_pay_kc05_does_not_trigger_partial(self) -> None:
        chains = gate_mod.correlate_kill_chains([self._f("FBX-009", "fn.ts")])
        self.assertNotIn("PAY-KC05", {c.chain_id for c in chains})

    def test_170_pay_kc06_triggers_on_missing_revocation_plus_verify_jwt_false(self) -> None:
        chains = gate_mod.correlate_kill_chains([self._f("STR-014", "wh.py", "HIGH"), self._f("SUP-013", "config.toml", "MEDIUM")])
        self.assertIn("PAY-KC06", {c.chain_id for c in chains})

    def test_171_pay_kc06_alternate_open_redirect_plus_missing_email_verified(self) -> None:
        chains = gate_mod.correlate_kill_chains([self._f("STR-015", "pay.py", "MEDIUM"), self._f("FBX-005", "firestore.rules", "HIGH")])
        self.assertIn("PAY-KC06", {c.chain_id for c in chains})

    def test_172_pay_kc06_does_not_trigger_partial(self) -> None:
        chains = gate_mod.correlate_kill_chains([self._f("STR-014", "wh.py", "HIGH")])
        self.assertNotIn("PAY-KC06", {c.chain_id for c in chains})

    def test_173_unified_audit_full_vulnerable_saas_monorepo_triggers_all_6_killchains(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "webhook.py").write_text(
                'import stripe\n'
                'stripe.api_key = "' + "sk_" + "live_" + '9876543210ABCDEFabcdef"\n'
                'def stripe_webhook(request):\n'
                '    event = request.get_json()\n'
                '    if event["type"] == "checkout.session.completed":\n'
                '        provision_subscription(event["data"]["object"])\n'
                'def pay(request):\n'
                '    return stripe.PaymentIntent.create(amount=request.json["amount"], currency="usd")\n',
                encoding="utf-8",
            )
            (root / "migration.sql").write_text(
                "CREATE TABLE public.invoices (id uuid PRIMARY KEY, tenant_id uuid);\n"
                "CREATE VIEW public.v_invoices AS SELECT * FROM public.invoices;\n"
                "INSERT INTO storage.buckets (id, name, public) VALUES ('invoices', 'invoices', true);\n",
                encoding="utf-8",
            )
            (root / "client.ts").write_text(
                "const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\n",
                encoding="utf-8",
            )
            (root / "supabase").mkdir()
            (root / "supabase" / "config.toml").write_text(
                "[functions.admin-sync]\nverify_jwt = false\n",
                encoding="utf-8",
            )
            (root / "firestore.rules").write_text(
                "rules_version = '2';\nservice cloud.firestore {\n"
                "  match /databases/{database}/documents {\n"
                "    match /users/{userId} {\n"
                "      allow read, write: if true;\n"
                "      allow update: if request.auth != null && request.auth.uid == userId;\n"
                "    }\n"
                "  }\n}\n",
                encoding="utf-8",
            )
            (root / "functions.ts").write_text(
                "import { onCall } from 'firebase-functions/v2/https';\n"
                "export const run = onCall(async (req) => ({ ok: true }));\n",
                encoding="utf-8",
            )

            res = gate_mod.run_unified_audit(root)
            chain_ids = {kc.chain_id for kc in res["kill_chains"]}
            self.assertEqual(chain_ids, {f"PAY-KC{i:02d}" for i in range(1, 7)})
            self.assertGreater(res["summary"]["stripe_findings"], 0)
            self.assertGreater(res["summary"]["supabase_findings"], 0)
            self.assertGreater(res["summary"]["firebase_findings"], 0)

    def test_174_unified_audit_hardened_saas_monorepo_passes_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "webhook.py").write_text(
                "import os, stripe\n"
                "ALLOWED_STRIPE_EVENTS = frozenset({'checkout.session.completed', 'customer.subscription.deleted'})\n"
                "def stripe_webhook(request, ledger):\n"
                "    raw_body = request.get_data(cache=False, as_text=False)\n"
                "    secrets = os.environ['STRIPE_WEBHOOK_SECRETS'].split(',')\n"
                "    event = stripe.Webhook.construct_event(raw_body, request.headers['Stripe-Signature'], secrets[0], tolerance=300)\n"
                "    if event['type'] not in ALLOWED_STRIPE_EVENTS:\n"
                "        return 200\n"
                "    if ledger.claim_event(event['id'], raw_body) != 'CLAIMED':\n"
                "        return 200\n"
                "    if event['type'] == 'checkout.session.completed':\n"
                "        if event['data']['object']['payment_status'] == 'paid':\n"
                "            grant_entitlement(event['data']['object'])\n"
                "    elif event['type'] == 'customer.subscription.deleted':\n"
                "        revoke_entitlement(event['data']['object'])\n",
                encoding="utf-8",
            )
            (root / "schema.sql").write_text(
                "CREATE TABLE public.invoices (id uuid PRIMARY KEY, tenant_id uuid);\n"
                "ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;\n"
                "ALTER TABLE public.invoices FORCE ROW LEVEL SECURITY;\n"
                "CREATE POLICY \"t_sel\" ON public.invoices FOR SELECT TO authenticated\n"
                "USING (auth.uid() IS NOT NULL AND tenant_id = (auth.jwt() -> 'app_metadata' ->> 'tenant_id')::uuid);\n"
                "CREATE VIEW public.v_invoices WITH (security_invoker = true) AS SELECT id, tenant_id FROM public.invoices;\n",
                encoding="utf-8",
            )
            (root / "firestore.rules").write_text(
                "rules_version = '2';\nservice cloud.firestore {\n"
                "  match /databases/{database}/documents {\n"
                "    match /{document=**} { allow read, write: if false; }\n"
                "    match /tenants/{tenantId}/projects/{projectId} {\n"
                "      allow get: if request.auth != null && request.auth.token.tenantId == tenantId;\n"
                "    }\n"
                "  }\n}\n",
                encoding="utf-8",
            )
            res = gate_mod.run_unified_audit(root)
            self.assertEqual(res["summary"]["total_findings"], 0)
            self.assertEqual(res["summary"]["active_kill_chains"], 0)
            code, bf, bk = gate_mod.evaluate_gate_decision(res, fail_on="LOW")
            self.assertEqual(code, 0)
            self.assertEqual(bf, [])
            self.assertEqual(bk, [])

    def test_175_sarif_schema_version_and_51_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "clean.py").write_text("x = 1\n", encoding="utf-8")
            res = gate_mod.run_unified_audit(tmp)
            sarif = gate_mod.generate_sarif_report(res)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertIn("sarif-2.1.0", sarif["$schema"])
            driver = sarif["runs"][0]["tool"]["driver"]
            self.assertEqual(driver["name"], "PaymentBaaSUnifiedSecurityGate")
            self.assertEqual(len(driver["rules"]), 51)
            rule_ids = {r["id"] for r in driver["rules"]}
            self.assertIn("STR-001", rule_ids)
            self.assertIn("SUP-015", rule_ids)
            self.assertIn("FBX-015", rule_ids)
            self.assertIn("PAY-KC06", rule_ids)

    def test_176_sarif_results_include_single_plane_and_kill_chain_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "wh.py").write_text("def stripe_webhook(req):\n  ev = req.get_json()\n  grant_access(ev)\n", encoding="utf-8")
            (root / "db.sql").write_text("CREATE TABLE public.tenants (id uuid);\n", encoding="utf-8")
            res = gate_mod.run_unified_audit(root)
            sarif = gate_mod.generate_sarif_report(res)
            emitted_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
            self.assertIn("STR-001", emitted_ids)
            self.assertIn("SUP-001", emitted_ids)
            self.assertIn("PAY-KC01", emitted_ids)

    def test_177_sarif_rule_properties_include_compliance_and_cwe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "ok.py").write_text("pass\n", encoding="utf-8")
            sarif = gate_mod.generate_sarif_report(gate_mod.run_unified_audit(tmp))
            for rule in sarif["runs"][0]["tool"]["driver"]["rules"]:
                props = rule["properties"]
                self.assertTrue(props["cwe"].startswith("CWE-"))
                self.assertIn("PCI-DSS-4.0", props["compliance"])
                self.assertIn("OWASP-API", props["compliance"])
                self.assertIn("SOC2", props["compliance"])
                self.assertIn("GDPR", props["compliance"])

    def test_178_gate_cli_writes_sarif_file_and_blocks_with_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            (root / "bad.sql").write_text("CREATE TABLE public.invoices (id uuid);\n", encoding="utf-8")
            sarif_out = Path(tmp) / "out" / "report.sarif"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = gate_mod.main([str(root), "--fail-on", "HIGH", "--sarif-out", str(sarif_out), "--json"])
            self.assertEqual(rc, 2)
            self.assertTrue(sarif_out.exists())
            parsed_sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(parsed_sarif["version"], "2.1.0")
            parsed_out = json.loads(buf.getvalue())
            self.assertEqual(parsed_out["gate_status"], "BLOCKED")
            self.assertEqual(parsed_out["ecosystem"]["pillar_4_enterprise_vault"], "LS-130 ($999)")

    def test_179_gate_cli_exit_0_on_clean_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "notes.txt").write_text("clean repo\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = gate_mod.main([tmp, "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["gate_status"], "PASSED")

    def test_180_gate_cli_blocks_on_kill_chain_even_if_fail_on_critical_and_kc_high(self) -> None:
        mock_res = {
            "target": "mock",
            "ecosystem": {},
            "summary": {},
            "findings": [self._f("STR-015", "a.py", "MEDIUM"), self._f("SUP-013", "b.toml", "MEDIUM")],
            "kill_chains": gate_mod.correlate_kill_chains(
                [self._f("STR-015", "a.py", "MEDIUM"), self._f("SUP-013", "b.toml", "MEDIUM")]
            ),
        }
        code_default, _, bk = gate_mod.evaluate_gate_decision(mock_res, fail_on="CRITICAL", allow_kill_chains=False)
        self.assertEqual(code_default, 2)
        self.assertEqual([c.chain_id for c in bk], ["PAY-KC06"])

        code_allow, _, bk2 = gate_mod.evaluate_gate_decision(mock_res, fail_on="CRITICAL", allow_kill_chains=True)
        self.assertEqual(code_allow, 0)
        self.assertEqual(bk2, [])

    def test_181_gate_cli_nonexistent_path_fails_closed_with_exit_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = gate_mod.main(["/nonexistent/book226_repo_missing"])
        self.assertEqual(rc, 2)
        self.assertIn("GATE BLOCKED", err.getvalue())

    def test_182_ast_pure_stdlib_check_all_python_modules(self) -> None:
        local_modules = {
            "stripe_pci_webhook_auditor",
            "supabase_rls_postgres_auditor",
            "firebase_rules_baas_auditor",
            "unified_payment_baas_sarif_gate",
            "test_payment_baas_security_suite",
        }
        allowed = set(sys.stdlib_module_names) | local_modules | {"__future__"}
        py_files = sorted(SUITE_DIR.glob("*.py"))
        self.assertEqual(len(py_files), 5)
        for py_file in py_files:
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertIn(top, allowed, f"Non-stdlib import {top!r} in {py_file.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertIn(top, allowed, f"Non-stdlib from-import {top!r} in {py_file.name}")

    def test_183_zero_pyc_bytecode_footprint(self) -> None:
        pyc_files = list(SUITE_DIR.rglob("*.pyc"))
        self.assertEqual(pyc_files, [], f"Found forbidden .pyc files: {pyc_files}")

    # -----------------------------------------------------------------------
    # Extended Edge-Case & Compliance Matrix Verification (Tests 184 .. 225)
    # -----------------------------------------------------------------------

    def test_184_ecosystem_alignment_ls133_tool293_on_all_stripe_rules(self) -> None:
        for spec in str_mod.STRIPE_RULES.values():
            self.assertIn("LS-133", spec.product)
            self.assertIn("tool_293", spec.product)

    def test_185_ecosystem_alignment_ls135_tool295_on_all_supabase_rules(self) -> None:
        for spec in sup_mod.SUPABASE_RULES.values():
            self.assertIn("LS-135", spec.product)
            self.assertIn("tool_295", spec.product)

    def test_186_ecosystem_alignment_ls135_tool295_on_all_firebase_rules(self) -> None:
        for spec in fbx_mod.FIREBASE_RULES.values():
            self.assertIn("LS-135", spec.product)
            self.assertIn("tool_295", spec.product)

    def test_187_ecosystem_alignment_ls130_999_on_all_kill_chains(self) -> None:
        for spec in gate_mod.KILL_CHAIN_SPECS.values():
            self.assertIn("LS-130 ($999)", spec.product)

    def test_188_finding_to_dict_serializes_clean_json(self) -> None:
        f = self._f("STR-001", "wh.py", "CRITICAL")
        d = f.to_dict()
        self.assertEqual(d["rule_id"], "STR-001")
        self.assertTrue(json.dumps(d))

    def test_189_severity_order_strictly_monotonic(self) -> None:
        o = str_mod.SEVERITY_ORDER
        self.assertLess(o["LOW"], o["MEDIUM"])
        self.assertLess(o["MEDIUM"], o["HIGH"])
        self.assertLess(o["HIGH"], o["CRITICAL"])

    def test_190_str005_ignores_placeholder_example_keys(self) -> None:
        code = 'STRIPE_SECRET = "' + "sk_" + "live_" + 'example_placeholder_1234567890"\n'
        self.assertNotIn("STR-005", _rule_ids(str_mod.audit_stripe_content(code, "example.env")))

    def test_191_str005_detects_restricted_live_key_rk_live(self) -> None:
        code = 'STRIPE_KEY = "' + "rk_" + "live_" + 'AbCdEfGhIjKlMnOpQrStUvWx"\n'
        self.assertIn("STR-005", _rule_ids(str_mod.audit_stripe_content(code, "prod.env")))

    def test_192_str006_detects_client_controlled_price_id_in_js(self) -> None:
        code = """
import Stripe from 'stripe';
async function start(req) {
  return stripe.checkout.sessions.create({ price_id: req.body.priceId });
}
"""
        self.assertIn("STR-006", _rule_ids(str_mod.audit_stripe_content(code, "checkout.js")))

    def test_193_str007_detects_payout_create_without_idempotency(self) -> None:
        code = "import stripe\nstripe.Payout.create(amount=1000, currency='usd')\n"
        self.assertIn("STR-007", _rule_ids(str_mod.audit_stripe_content(code, "payout.py")))

    def test_194_str007_detects_transfer_create_without_idempotency(self) -> None:
        code = "import stripe\nstripe.Transfer.create(amount=500, currency='usd', destination='acct_1')\n"
        self.assertIn("STR-007", _rule_ids(str_mod.audit_stripe_content(code, "transfer.py")))

    def test_195_str008_detects_sql_insert_storing_raw_pan(self) -> None:
        sql = "INSERT INTO payment_methods (user_id, card_number, cvv) VALUES ($1, $2, $3);\n"
        self.assertIn("STR-008", _rule_ids(str_mod.audit_stripe_content(sql, "store.py")))

    def test_196_str012_allows_localhost_http_for_local_cli_forwarding(self) -> None:
        cfg = 'webhook_url = "http://localhost:4242/webhook"\n'
        self.assertNotIn("STR-012", _rule_ids(str_mod.audit_stripe_content(cfg, "local.env")))

    def test_197_str012_detects_node_tls_reject_unauthorized_zero(self) -> None:
        js = "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\nconst s = require('stripe');\n"
        self.assertIn("STR-012", _rule_ids(str_mod.audit_stripe_content(js, "stripe.js")))

    def test_198_str014_passes_authorized_refund_route(self) -> None:
        code = """
import stripe
@app.route("/api/stripe/refund", methods=["POST"])
@require_admin
def trigger_refund(request):
    return stripe.Refund.create(charge=request.json["charge"], idempotency_key=request.json["key"])
"""
        self.assertNotIn("STR-014", _rule_ids(str_mod.audit_stripe_content(code, "refund.py")))

    def test_199_str015_detects_client_controlled_return_url(self) -> None:
        code = """
import stripe
def portal(req):
    return stripe.billing_portal.Session.create(customer="cus_1", return_url=req.body.returnUrl)
"""
        self.assertIn("STR-015", _rule_ids(str_mod.audit_stripe_content(code, "portal.ts")))

    def test_200_sup001_handles_multiple_tables_mixed_rls(self) -> None:
        sql = """
CREATE TABLE public.t1 (id uuid);
ALTER TABLE public.t1 ENABLE ROW LEVEL SECURITY;
CREATE TABLE public.t2 (id uuid);
"""
        findings = sup_mod.audit_supabase_content(sql, "multi.sql")
        sup001 = [f for f in findings if f.rule_id == "SUP-001"]
        self.assertEqual(len(sup001), 1)
        self.assertIn("public.t2", sup001[0].message)

    def test_201_sup002_ignores_non_sensitive_lookup_table(self) -> None:
        sql = """
CREATE TABLE public.countries (code text PRIMARY KEY);
ALTER TABLE public.countries ENABLE ROW LEVEL SECURITY;
"""
        self.assertNotIn("SUP-002", _rule_ids(sup_mod.audit_supabase_content(sql, "countries.sql")))

    def test_202_sup003_case_insensitive_using_true(self) -> None:
        sql = 'create policy "p" on public.items for select to authenticated using ( TRUE );\n'
        self.assertIn("SUP-003", _rule_ids(sup_mod.audit_supabase_content(sql, "ci.sql")))

    def test_203_sup005_ignores_security_invoker_function(self) -> None:
        sql = """
CREATE FUNCTION public.read_mine() RETURNS int LANGUAGE sql SECURITY INVOKER AS $$ SELECT 1; $$;
"""
        self.assertNotIn("SUP-005", _rule_ids(sup_mod.audit_supabase_content(sql, "invoker.sql")))

    def test_204_sup006_detects_delete_grant_to_anon(self) -> None:
        sql = "GRANT DELETE ON public.items TO anon;\n"
        self.assertIn("SUP-006", _rule_ids(sup_mod.audit_supabase_content(sql, "del.sql")))

    def test_205_sup007_detects_use_client_createclient_service_role(self) -> None:
        tsx = """
'use client';
import { createClient } from '@supabase/supabase-js';
export const sb = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY!);
"""
        self.assertIn("SUP-007", _rule_ids(sup_mod.audit_supabase_content(tsx, "app/Billing.tsx")))

    def test_206_sup007_allows_server_only_service_role_usage(self) -> None:
        ts = """
import { createClient } from '@supabase/supabase-js';
export const adminDb = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
"""
        self.assertNotIn("SUP-007", _rule_ids(sup_mod.audit_supabase_content(ts, "supabase/functions/webhook/index.ts")))

    def test_207_sup009_allows_public_avatar_bucket(self) -> None:
        sql = "INSERT INTO storage.buckets (id, name, public) VALUES ('avatars', 'avatars', true);\n"
        self.assertNotIn("SUP-009", _rule_ids(sup_mod.audit_supabase_content(sql, "avatars.sql")))

    def test_208_sup010_ignores_private_schema_view(self) -> None:
        sql = "CREATE VIEW private.admin_stats AS SELECT count(*) FROM public.invoices;\n"
        self.assertNotIn("SUP-010", _rule_ids(sup_mod.audit_supabase_content(sql, "priv.sql")))

    def test_209_sup011_passes_to_service_role_policy(self) -> None:
        sql = 'CREATE POLICY "svc_write" ON public.invoices FOR INSERT TO service_role WITH CHECK (tenant_id IS NOT NULL);\n'
        self.assertNotIn("SUP-011", _rule_ids(sup_mod.audit_supabase_content(sql, "svc.sql")))

    def test_210_sup013_detects_exposed_vault_schema_in_extra_search_path(self) -> None:
        toml = '[api]\nextra_search_path = ["public", "vault"]\n'
        self.assertIn("SUP-013", _rule_ids(sup_mod.audit_supabase_content(toml, "supabase/config.toml")))

    def test_211_sup015_detects_plaintext_http_redirect_url(self) -> None:
        toml = '[auth]\nadditional_redirect_urls = ["http://evil.example.com/cb"]\n'
        self.assertIn("SUP-015", _rule_ids(sup_mod.audit_supabase_content(toml, "supabase/config.toml")))

    def test_212_fbx001_allows_explicit_public_catalog_read(self) -> None:
        rules = """
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /public_catalog/{itemId} {
      allow get: if true;
    }
  }
}
"""
        self.assertNotIn("FBX-001", _rule_ids(fbx_mod.audit_firebase_content(rules, "firestore.rules")))

    def test_213_fbx002_detects_auth_not_null_plus_non_tenant_condition(self) -> None:
        rules = """
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /subscriptions/{subId} {
      allow get: if request.auth != null && request.time != null;
    }
  }
}
"""
        self.assertIn("FBX-002", _rule_ids(fbx_mod.audit_firebase_content(rules, "firestore.rules")))

    def test_214_fbx006_detects_storage_missing_mime_only(self) -> None:
        rules = """
rules_version = '2';
service firebase.storage {
  match /b/{bucket}/o {
    match /tenants/{tenantId}/files/{fileName} {
      allow write: if request.auth != null
        && request.auth.token.tenantId == tenantId
        && request.resource.size < 5 * 1024 * 1024;
    }
  }
}
"""
        self.assertIn("FBX-006", _rule_ids(fbx_mod.audit_firebase_content(rules, "storage.rules")))

    def test_215_fbx006_detects_storage_missing_size_only(self) -> None:
        rules = """
rules_version = '2';
service firebase.storage {
  match /b/{bucket}/o {
    match /tenants/{tenantId}/files/{fileName} {
      allow write: if request.auth != null
        && request.auth.token.tenantId == tenantId
        && request.resource.contentType.matches('application/pdf');
    }
  }
}
"""
        self.assertIn("FBX-006", _rule_ids(fbx_mod.audit_firebase_content(rules, "storage.rules")))

    def test_216_fbx010_detects_string_true_in_rtdb(self) -> None:
        rtdb = json.dumps({"rules": {"billing": {".read": "true"}}})
        self.assertIn("FBX-010", _rule_ids(fbx_mod.audit_firebase_content(rtdb, "rtdb.json")))

    def test_217_fbx011_detects_storage_allpaths_wildcard_grant(self) -> None:
        rules = """
rules_version = '2';
service firebase.storage {
  match /b/{bucket}/o {
    match /{allPaths=**} {
      allow read: if request.auth != null && request.auth.uid != null;
    }
  }
}
"""
        self.assertIn("FBX-011", _rule_ids(fbx_mod.audit_firebase_content(rules, "storage.rules")))

    def test_218_fbx012_allows_set_custom_claims_inside_verified_stripe_webhook(self) -> None:
        ts = """
import { onRequest } from 'firebase-functions/v2/https';
import admin from 'firebase-admin';
export const stripeWebhook = onRequest(async (req, res) => {
  const event = stripe.webhooks.constructEvent(req.rawBody, req.headers['stripe-signature'], secret);
  await admin.auth().setCustomUserClaims(uid, { subscriptionTier: 'pro' });
  res.json({ received: true });
});
"""
        self.assertNotIn("FBX-012", _rule_ids(fbx_mod.audit_firebase_content(ts, "functions/wh.ts")))

    def test_219_fbx014_detects_billing_events_client_create(self) -> None:
        rules = """
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /tenants/{tenantId}/billing_events/{evtId} {
      allow create: if request.auth != null && request.auth.token.tenantId == tenantId;
    }
  }
}
"""
        self.assertIn("FBX-014", _rule_ids(fbx_mod.audit_firebase_content(rules, "firestore.rules")))

    def test_220_fbx015_supports_multi_site_hosting_array(self) -> None:
        cfg = json.dumps({"hosting": [{"target": "billing", "public": "dist", "headers": []}]})
        self.assertIn("FBX-015", _rule_ids(fbx_mod.audit_firebase_content(cfg, "firebase.json")))

    def test_221_firebase_comments_stripped_without_false_positive(self) -> None:
        rules = """
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    // allow read, write: if true;
    /* match /{document=**} { allow read: if request.auth != null; } */
    match /{document=**} { allow read, write: if false; }
  }
}
"""
        self.assertEqual(fbx_mod.audit_firebase_content(rules, "firestore.rules"), [])

    def test_222_sarif_level_mapping_accuracy(self) -> None:
        self.assertEqual(gate_mod._severity_to_sarif_level("CRITICAL"), "error")
        self.assertEqual(gate_mod._severity_to_sarif_level("HIGH"), "error")
        self.assertEqual(gate_mod._severity_to_sarif_level("MEDIUM"), "warning")
        self.assertEqual(gate_mod._severity_to_sarif_level("LOW"), "note")

    def test_223_kill_chain_match_records_sorted_affected_files(self) -> None:
        chains = gate_mod.correlate_kill_chains(
            [self._f("STR-001", "z/wh.py"), self._f("SUP-001", "a/schema.sql")]
        )
        kc1 = [c for c in chains if c.chain_id == "PAY-KC01"][0]
        self.assertEqual(kc1.affected_files, ["a/schema.sql", "z/wh.py"])
        self.assertEqual(kc1.matched_rule_ids, ["STR-001", "SUP-001"])

    def test_224_gate_cli_text_mode_prints_passed_and_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "ok.txt"
            p.write_text("ok\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = gate_mod.main([tmp])
            self.assertEqual(rc, 0)
            self.assertIn("GATE PASSED", buf.getvalue())

            (Path(tmp) / "bad.sql").write_text("CREATE TABLE public.accounts (id uuid);\n", encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = gate_mod.main([tmp])
            self.assertEqual(rc2, 2)
            self.assertIn("GATE BLOCKED", buf2.getvalue())

    def test_225_all_three_pillars_ignore_git_and_node_modules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nm = root / "node_modules" / "pkg"
            nm.mkdir(parents=True)
            (nm / "bad.sql").write_text("CREATE TABLE public.invoices (id uuid);\n", encoding="utf-8")
            (nm / "bad.py").write_text('stripe.api_key = "' + "sk_" + "live_" + 'AbCdEfGhIjKlMnOpQrStUv"\n', encoding="utf-8")
            (nm / "firestore.rules").write_text("service cloud.firestore { match /x/{y} { allow read: if true; } }\n", encoding="utf-8")
            res = gate_mod.run_unified_audit(root)
            self.assertEqual(res["summary"]["total_findings"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
