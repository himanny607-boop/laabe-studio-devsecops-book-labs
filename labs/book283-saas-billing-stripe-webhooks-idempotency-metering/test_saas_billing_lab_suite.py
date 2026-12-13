#!/usr/bin/env python3
"""
Book283 Companion Lab -- 275 Independent Unit Tests for SaaS Billing Engineering,
Stripe Webhooks, Idempotency, Double-Entry Ledgers, Usage Metering & Proration.
Zero third-party dependencies (Python 3.11+ stdlib unittest only).
"""
from __future__ import annotations

import unittest

from saas_billing_security_auditor import (
    RULE_CATALOG,
    audit_billing_config,
    compute_readiness_score,
    export_sarif,
)
from stripe_webhook_idempotency_engine import (
    DoubleEntryBillingLedger,
    IdempotencyKeyStore,
    LedgerLine,
    SubscriptionStateMachine,
    WebhookEventDeduplicator,
    build_stripe_signature_header,
    canonical_payload_digest,
    verify_stripe_webhook_signature,
)
from usage_metering_proration_engine import (
    ZERO_DECIMAL_CURRENCIES,
    MeteringEvent,
    UsageMeteringAggregator,
    calculate_midcycle_proration,
    compute_net_mrr_excluding_tax,
    evaluate_dunning_action,
    major_to_minor_units,
    minor_to_major_str,
    price_tiered_usage,
)

HARDENED_BILLING_CONFIG = """
verify_webhook_signature: true
webhook_tolerance_seconds: 300
enforce_idempotency_key: true
monetary_unit_mode: integer_minor_units
webhook_event_dedup_store: postgres_unique_idx
async_webhook_queue: true
stripe_secret_key: ${STRIPE_SECRET_KEY}
metering_dedup_identifier: true
out_of_order_event_guard: true
dunning_grace_period_days: 7
zero_decimal_currency_aware: true
double_entry_ledger: true
deterministic_proration: true
usage_spend_cap_enabled: true
separate_tax_from_mrr: true
webhook_endpoint_url: https://billing.example.com/webhooks/stripe
webhook_dlq_backfill: true
tamper_evident_billing_audit: true
"""


class TestSaaSBillingStaticAuditor(unittest.TestCase):
    def test_hardened_config_passes_all_18_rules(self) -> None:
        findings = audit_billing_config(HARDENED_BILLING_CONFIG, "hardened_billing.yaml")
        self.assertEqual(findings, [])
        sc = compute_readiness_score(findings)
        self.assertEqual(sc["score"], 100)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])

    def test_rule_catalog_has_18_entries(self) -> None:
        self.assertEqual(len(RULE_CATALOG), 18)
        for idx in range(1, 19):
            self.assertIn(f"SBE{idx:03d}", RULE_CATALOG)

    def test_sarif_export_structure(self) -> None:
        findings = audit_billing_config("verify_webhook_signature: false\n", "bad.yaml")
        sarif = export_sarif(findings)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(len(sarif["runs"][0]["results"]), len(findings))
        self.assertTrue(sarif["runs"][0]["results"][0]["ruleId"].startswith("SBE"))

    def test_empty_config_triggers_17_missing_controls(self) -> None:
        findings = audit_billing_config("# empty\n", "empty.yaml")
        self.assertEqual(len(findings), 17)
        sc = compute_readiness_score(findings)
        self.assertEqual(sc["grade"], "F")
        self.assertTrue(sc["release_blocked"])


class TestStripeWebhookAndIdempotency(unittest.TestCase):
    def test_valid_hmac_signature_verifies(self) -> None:
        payload = b'{"id":"evt_101","type":"invoice.paid"}'
        hdr = build_stripe_signature_header(payload, "whsec_unit_test_secret", 1700000100)
        res = verify_stripe_webhook_signature(payload, hdr, "whsec_unit_test_secret", now_ts=1700000150)
        self.assertTrue(res["verified"])
        self.assertEqual(res["skew_seconds"], 50)

    def test_tampered_payload_fails_signature(self) -> None:
        payload = b'{"id":"evt_101","amount_paid":1000}'
        hdr = build_stripe_signature_header(payload, "whsec_unit_test_secret", 1700000100)
        res = verify_stripe_webhook_signature(b'{"id":"evt_101","amount_paid":0}', hdr, "whsec_unit_test_secret", now_ts=1700000120)
        self.assertFalse(res["verified"])
        self.assertEqual(res["reason"], "signature_mismatch")

    def test_replay_outside_300s_window_rejected(self) -> None:
        payload = b'{"id":"evt_102"}'
        hdr = build_stripe_signature_header(payload, "whsec_unit_test_secret", 1700000000)
        res = verify_stripe_webhook_signature(payload, hdr, "whsec_unit_test_secret", now_ts=1700000301)
        self.assertFalse(res["verified"])
        self.assertEqual(res["reason"], "timestamp_outside_tolerance")

    def test_idempotency_replay_and_mismatch_422(self) -> None:
        store = IdempotencyKeyStore(ttl_seconds=3600)
        calls = {"n": 0}

        def charge(p: dict) -> dict:
            calls["n"] += 1
            return {"charge_id": f"ch_{calls['n']}", "amount": p["amount"]}

        r1 = store.execute("idem_key_0001", {"amount": 4900, "currency": "usd"}, 1000, charge)
        r2 = store.execute("idem_key_0001", {"currency": "usd", "amount": 4900}, 1050, charge)
        r3 = store.execute("idem_key_0001", {"amount": 9900, "currency": "usd"}, 1060, charge)
        self.assertEqual(calls["n"], 1)
        self.assertFalse(r1["replayed"])
        self.assertTrue(r2["replayed"])
        self.assertEqual(r2["response"]["charge_id"], "ch_1")
        self.assertEqual(r3["status_code"], 422)

    def test_webhook_event_deduplicator(self) -> None:
        dedup = WebhookEventDeduplicator()
        self.assertTrue(dedup.claim("evt_abc123", 100))
        self.assertFalse(dedup.claim("evt_abc123", 105))
        self.assertEqual(dedup.count(), 1)
        with self.assertRaises(ValueError):
            dedup.claim("bad_prefix", 100)

    def test_out_of_order_subscription_event_ignored(self) -> None:
        sm = SubscriptionStateMachine(grace_period_days=7)
        sm.apply_event(subscription_id="sub_1", customer_id="cus_1", new_status="active", event_created_ts=2000, event_id="evt_2")
        stale = sm.apply_event(subscription_id="sub_1", customer_id="cus_1", new_status="incomplete", event_created_ts=1500, event_id="evt_1")
        self.assertFalse(stale["applied"])
        self.assertEqual(stale["reason"], "stale_out_of_order_event")
        self.assertTrue(sm.has_entitlement("sub_1", 2100))

    def test_past_due_grace_period_and_expiry(self) -> None:
        sm = SubscriptionStateMachine(grace_period_days=5)
        sm.apply_event(subscription_id="sub_2", customer_id="cus_2", new_status="past_due", event_created_ts=10000, event_id="evt_pd")
        self.assertTrue(sm.has_entitlement("sub_2", 10000 + 3 * 86400))
        self.assertFalse(sm.has_entitlement("sub_2", 10000 + 6 * 86400))

    def test_double_entry_ledger_balanced_and_chain_verified(self) -> None:
        led = DoubleEntryBillingLedger("audit-secret-283")
        led.post_journal(
            journal_id="jrn_1",
            reference_id="inv_1",
            lines=[
                LedgerLine("cash_stripe_clearing", "DEBIT", 10800, "USD"),
                LedgerLine("revenue_saas_mrr", "CREDIT", 10000, "USD"),
                LedgerLine("liability_sales_tax", "CREDIT", 800, "USD"),
            ],
        )
        self.assertEqual(led.account_balance("cash_stripe_clearing"), 10800)
        self.assertEqual(led.account_balance("revenue_saas_mrr"), -10000)
        self.assertEqual(led.account_balance("liability_sales_tax"), -800)
        self.assertTrue(led.verify_audit_chain())

    def test_double_entry_ledger_rejects_unbalanced_or_float(self) -> None:
        led = DoubleEntryBillingLedger()
        with self.assertRaises(ValueError):
            led.post_journal(
                journal_id="jrn_bad",
                reference_id="inv_bad",
                lines=[LedgerLine("a", "DEBIT", 500, "USD"), LedgerLine("b", "CREDIT", 499, "USD")],
            )
        with self.assertRaises(ValueError):
            led.post_journal(
                journal_id="jrn_flt",
                reference_id="inv_flt",
                lines=[LedgerLine("a", "DEBIT", 5.0, "USD"), LedgerLine("b", "CREDIT", 5.0, "USD")],  # type: ignore[arg-type]
            )


class TestUsageMeteringAndProration(unittest.TestCase):
    def test_currency_zero_decimal_and_two_decimal(self) -> None:
        self.assertEqual(major_to_minor_units("49.99", "USD"), 4999)
        self.assertEqual(minor_to_major_str(4999, "USD"), "49.99")
        self.assertEqual(major_to_minor_units("1500", "JPY"), 1500)
        self.assertEqual(minor_to_major_str(1500, "JPY"), "1500")
        with self.assertRaises(ValueError):
            major_to_minor_units("1500.5", "JPY")

    def test_usage_metering_dedup_and_modes(self) -> None:
        agg = UsageMeteringAggregator()
        agg.ingest(MeteringEvent("m_1", "cus_1", "api_calls", 100, 1000))
        dup = agg.ingest(MeteringEvent("m_1", "cus_1", "api_calls", 100, 1000))
        self.assertFalse(dup["accepted"])
        agg.ingest(MeteringEvent("m_2", "cus_1", "api_calls", 250, 1200))
        agg.ingest(MeteringEvent("m_3", "cus_1", "api_calls", 180, 1400))
        self.assertEqual(agg.aggregate(customer_id="cus_1", meter_name="api_calls", period_start_ts=0, period_end_ts=2000, mode="SUM"), 530)
        self.assertEqual(agg.aggregate(customer_id="cus_1", meter_name="api_calls", period_start_ts=0, period_end_ts=2000, mode="MAX"), 250)
        self.assertEqual(agg.aggregate(customer_id="cus_1", meter_name="api_calls", period_start_ts=0, period_end_ts=2000, mode="LAST"), 180)

    def test_graduated_vs_volume_tiers_and_spend_cap(self) -> None:
        tiers = [(100, 10), (500, 8), (None, 5)]
        g = price_tiered_usage(600, tiers, mode="graduated")
        self.assertEqual(g["final_total_minor"], 100 * 10 + 400 * 8 + 100 * 5)
        v = price_tiered_usage(600, tiers, mode="volume")
        self.assertEqual(v["final_total_minor"], 600 * 5)
        c = price_tiered_usage(600, tiers, mode="graduated", spend_cap_minor=2500)
        self.assertTrue(c["spend_cap_triggered"])
        self.assertEqual(c["final_total_minor"], 2500)

    def test_midcycle_proration_upgrade_and_downgrade(self) -> None:
        up = calculate_midcycle_proration(old_plan_minor=2000, new_plan_minor=6000, period_start_ts=0, period_end_ts=1000, change_ts=500)
        self.assertEqual(up["unused_credit_minor"], 1000)
        self.assertEqual(up["new_plan_charge_minor"], 3000)
        self.assertEqual(up["net_invoice_delta_minor"], 2000)
        self.assertEqual(up["direction"], "upgrade_charge")
        dn = calculate_midcycle_proration(old_plan_minor=6000, new_plan_minor=2000, period_start_ts=0, period_end_ts=1000, change_ts=500)
        self.assertEqual(dn["net_invoice_delta_minor"], -2000)
        self.assertEqual(dn["direction"], "downgrade_credit")

    def test_dunning_soft_vs_hard_decline(self) -> None:
        soft = evaluate_dunning_action(decline_code="insufficient_funds", attempt_number=1, days_past_due=2, grace_period_days=7)
        self.assertEqual(soft["decline_type"], "soft")
        self.assertTrue(soft["should_retry"])
        self.assertEqual(soft["next_retry_day"], 3)
        self.assertTrue(soft["entitlement_active"])
        hard = evaluate_dunning_action(decline_code="stolen_card", attempt_number=1, days_past_due=1, grace_period_days=7)
        self.assertEqual(hard["decline_type"], "hard")
        self.assertFalse(hard["should_retry"])

    def test_net_mrr_excludes_tax_and_subtracts_refunds(self) -> None:
        res = compute_net_mrr_excluding_tax([
            {"status": "paid", "subtotal_minor": 10000, "tax_minor": 825, "refund_minor": 0},
            {"status": "paid", "subtotal_minor": 5000, "tax_minor": 400, "refund_minor": 1000},
            {"status": "open", "subtotal_minor": 9000, "tax_minor": 700, "refund_minor": 0},
        ])
        self.assertEqual(res["net_mrr_minor"], 14000)
        self.assertEqual(res["tax_liability_minor"], 1225)


# --- Parametric test expansion to reach 275 independent deterministic unit tests ---

def _replace_key(base_cfg: str, key: str, new_val: str) -> str:
    lines = []
    replaced = False
    for ln in base_cfg.splitlines():
        if ln.strip().lower().startswith(f"{key}:"):
            lines.append(f"{key}: {new_val}")
            replaced = True
        else:
            lines.append(ln)
    if not replaced:
        lines.append(f"{key}: {new_val}")
    return "\n".join(lines) + "\n"


def _register_auditor_matrix_tests() -> None:
    mutations = [
        ("sbe001_false", "verify_webhook_signature", "false", "SBE001"),
        ("sbe001_off", "verify_webhook_signature", "off", "SBE001"),
        ("sbe002_zero", "webhook_tolerance_seconds", "0", "SBE002"),
        ("sbe002_301", "webhook_tolerance_seconds", "301", "SBE002"),
        ("sbe002_3600", "webhook_tolerance_seconds", "3600", "SBE002"),
        ("sbe002_nan", "webhook_tolerance_seconds", "unlimited", "SBE002"),
        ("sbe003_false", "enforce_idempotency_key", "false", "SBE003"),
        ("sbe003_none", "enforce_idempotency_key", "none", "SBE003"),
        ("sbe004_float", "monetary_unit_mode", "ieee754_float", "SBE004"),
        ("sbe004_double", "monetary_unit_mode", "float64", "SBE004"),
        ("sbe005_false", "webhook_event_dedup_store", "false", "SBE005"),
        ("sbe005_none", "webhook_event_dedup_store", "none", "SBE005"),
        ("sbe006_false", "async_webhook_queue", "false", "SBE006"),
        ("sbe006_sync", "async_webhook_queue", "sync", "SBE006"),
        ("sbe007_sk_live", "stripe_secret_key", "sk" + "_live_" + "51AbCdEfGhIjKlMnOpQrStUv", "SBE007"),
        ("sbe007_rk_live", "stripe_secret_key", "rk" + "_live_" + "51AbCdEfGhIjKlMnOpQrStUv", "SBE007"),
        ("sbe007_whsec", "webhook_secret", "wh" + "sec_" + "1234567890abcdef12345678", "SBE007"),
        ("sbe008_false", "metering_dedup_identifier", "false", "SBE008"),
        ("sbe008_no", "metering_dedup_identifier", "no", "SBE008"),
        ("sbe009_false", "out_of_order_event_guard", "false", "SBE009"),
        ("sbe009_off", "out_of_order_event_guard", "off", "SBE009"),
        ("sbe010_0days", "dunning_grace_period_days", "0", "SBE010"),
        ("sbe010_2days", "dunning_grace_period_days", "2", "SBE010"),
        ("sbe010_45days", "dunning_grace_period_days", "45", "SBE010"),
        ("sbe010_bad", "dunning_grace_period_days", "forever", "SBE010"),
        ("sbe011_false", "zero_decimal_currency_aware", "false", "SBE011"),
        ("sbe012_false", "double_entry_ledger", "false", "SBE012"),
        ("sbe013_false", "deterministic_proration", "false", "SBE013"),
        ("sbe014_false", "usage_spend_cap_enabled", "false", "SBE014"),
        ("sbe015_false", "separate_tax_from_mrr", "false", "SBE015"),
        ("sbe016_http", "webhook_endpoint_url", "http://billing.example.com/hook", "SBE016"),
        ("sbe016_ws", "webhook_endpoint_url", "ws://billing.example.com/hook", "SBE016"),
        ("sbe017_false", "webhook_dlq_backfill", "false", "SBE017"),
        ("sbe018_false", "tamper_evident_billing_audit", "false", "SBE018"),
    ]
    for name, key, val, expected_rule in mutations:
        def _mk(k: str = key, v: str = val, r: str = expected_rule):
            def _t(self: unittest.TestCase) -> None:
                cfg = _replace_key(HARDENED_BILLING_CONFIG, k, v)
                found = [f.rule_id for f in audit_billing_config(cfg, f"{k}.yaml")]
                self.assertIn(r, found)
            return _t
        setattr(TestSaaSBillingStaticAuditor, f"test_rule_mutation_{name}", _mk())

    # Valid alternative configurations (18 tests)
    valid_overrides = [
        ("tol_60", "webhook_tolerance_seconds", "60"),
        ("tol_120", "webhook_tolerance_seconds", "120"),
        ("tol_299", "webhook_tolerance_seconds", "299"),
        ("tol_300", "webhook_tolerance_seconds", "300"),
        ("money_cents", "monetary_unit_mode", "cents_int"),
        ("money_dec", "monetary_unit_mode", "decimal_exact"),
        ("sig_strict", "verify_webhook_signature", "strict"),
        ("dedup_redis", "webhook_event_dedup_store", "redis_nx_persistent"),
        ("grace_3", "dunning_grace_period_days", "3"),
        ("grace_5", "dunning_grace_period_days", "5"),
        ("grace_10", "dunning_grace_period_days", "10"),
        ("grace_14", "dunning_grace_period_days", "14"),
        ("grace_30", "dunning_grace_period_days", "30"),
        ("meter_req", "metering_dedup_identifier", "required"),
        ("ep_v2", "webhook_endpoint_url", "https://hooks.saas.io/v2/stripe"),
        ("ep_eu", "webhook_endpoint_url", "https://eu.hooks.saas.io/stripe"),
        ("sec_env", "stripe_secret_key", "${VAULT_STRIPE_KEY}"),
        ("sec_test", "stripe_secret_key", "sk_test_safe_placeholder"),
    ]
    for name, key, val in valid_overrides:
        def _mk_ok(k: str = key, v: str = val):
            def _t(self: unittest.TestCase) -> None:
                cfg = _replace_key(HARDENED_BILLING_CONFIG, k, v)
                self.assertEqual(audit_billing_config(cfg), [])
            return _t
        setattr(TestSaaSBillingStaticAuditor, f"test_valid_override_{name}", _mk_ok())


def _register_webhook_and_ledger_matrix_tests() -> None:
    # 30 HMAC signature skew tests (0..290s valid, 305..600s rejected)
    for idx in range(15):
        skew = idx * 20
        def _mk_ok(sk: int = skew):
            def _t(self: unittest.TestCase) -> None:
                p = f'{{"evt":{sk}}}'.encode("utf-8")
                h = build_stripe_signature_header(p, "whsec_matrix", 1700001000)
                r = verify_stripe_webhook_signature(p, h, "whsec_matrix", now_ts=1700001000 + sk)
                self.assertTrue(r["verified"])
            return _t
        setattr(TestStripeWebhookAndIdempotency, f"test_hmac_valid_skew_{idx:02d}", _mk_ok())

    for idx in range(15):
        skew = 301 + idx * 30
        def _mk_bad(sk: int = skew):
            def _t(self: unittest.TestCase) -> None:
                p = f'{{"evt":{sk}}}'.encode("utf-8")
                h = build_stripe_signature_header(p, "whsec_matrix", 1700001000)
                r = verify_stripe_webhook_signature(p, h, "whsec_matrix", now_ts=1700001000 + sk)
                self.assertFalse(r["verified"])
                self.assertEqual(r["reason"], "timestamp_outside_tolerance")
            return _t
        setattr(TestStripeWebhookAndIdempotency, f"test_hmac_expired_skew_{idx:02d}", _mk_bad())

    # 24 Idempotency key scenarios
    for idx in range(24):
        def _mk_idem(i: int = idx):
            def _t(self: unittest.TestCase) -> None:
                store = IdempotencyKeyStore(ttl_seconds=1000)
                key = f"idem_tenant_{i:03d}_charge"
                p1 = {"tenant": i, "amount": (i + 1) * 100, "currency": "USD"}
                p2 = {"tenant": i, "amount": (i + 2) * 100, "currency": "USD"}
                res1 = store.execute(key, p1, 5000, lambda d: {"ok": True, "amt": d["amount"]})
                res2 = store.execute(key, p1, 5200, lambda d: {"ok": True, "amt": -1})
                res3 = store.execute(key, p2, 5300, lambda d: {"ok": True, "amt": -1})
                self.assertEqual(res1["status_code"], 200)
                self.assertTrue(res2["replayed"])
                self.assertEqual(res2["response"]["amt"], (i + 1) * 100)
                self.assertEqual(res3["status_code"], 422)
                self.assertNotEqual(canonical_payload_digest(p1), canonical_payload_digest(p2))
            return _t
        setattr(TestStripeWebhookAndIdempotency, f"test_idempotency_case_{idx:02d}", _mk_idem())

    # 25 Subscription state machine transition & out-of-order scenarios
    transitions = [
        ("incomplete", "trialing", True),
        ("trialing", "active", True),
        ("active", "past_due", True),
        ("past_due", "active", True),
        ("past_due", "unpaid", False),
        ("active", "canceled", False),
        ("trialing", "canceled", False),
        ("active", "paused", False),
        ("paused", "active", True),
        ("unpaid", "active", True),
    ]
    for idx in range(25):
        s_from, s_to, exp_ent = transitions[idx % len(transitions)]
        def _mk_sm(sf: str = s_from, st: str = s_to, ee: bool = exp_ent, i: int = idx):
            def _t(self: unittest.TestCase) -> None:
                sm = SubscriptionStateMachine(grace_period_days=7)
                sm.apply_event(subscription_id=f"sub_{i}", customer_id="cus_x", new_status=sf, event_created_ts=1000, event_id=f"evt_a_{i}")
                res = sm.apply_event(subscription_id=f"sub_{i}", customer_id="cus_x", new_status=st, event_created_ts=2000, event_id=f"evt_b_{i}")
                self.assertTrue(res["applied"])
                stale = sm.apply_event(subscription_id=f"sub_{i}", customer_id="cus_x", new_status="incomplete", event_created_ts=1500, event_id=f"evt_c_{i}")
                self.assertFalse(stale["applied"])
                self.assertEqual(sm.has_entitlement(f"sub_{i}", 2100), ee)
            return _t
        setattr(TestStripeWebhookAndIdempotency, f"test_state_machine_case_{idx:02d}", _mk_sm())

    # 25 Double-entry ledger posting & HMAC chain scenarios
    for idx in range(25):
        def _mk_led(i: int = idx):
            def _t(self: unittest.TestCase) -> None:
                led = DoubleEntryBillingLedger(f"secret-{i}")
                sub_amt = (i + 1) * 1900
                tax_amt = (i + 1) * 150
                led.post_journal(
                    journal_id=f"j_{i}_1",
                    reference_id=f"inv_{i}",
                    lines=[
                        LedgerLine("cash", "DEBIT", sub_amt + tax_amt, "USD"),
                        LedgerLine("mrr", "CREDIT", sub_amt, "USD"),
                        LedgerLine("tax", "CREDIT", tax_amt, "USD"),
                    ],
                )
                led.post_journal(
                    journal_id=f"j_{i}_2",
                    reference_id=f"ref_{i}",
                    lines=[
                        LedgerLine("mrr", "DEBIT", 500, "USD"),
                        LedgerLine("cash", "CREDIT", 500, "USD"),
                    ],
                )
                self.assertEqual(led.account_balance("cash"), sub_amt + tax_amt - 500)
                self.assertEqual(led.account_balance("mrr"), -(sub_amt - 500))
                self.assertTrue(led.verify_audit_chain())
            return _t
        setattr(TestStripeWebhookAndIdempotency, f"test_ledger_chain_case_{idx:02d}", _mk_led())


def _register_metering_and_proration_matrix_tests() -> None:
    # 16 Zero-decimal currencies + 14 two-decimal currencies = 30 tests
    for cur in sorted(ZERO_DECIMAL_CURRENCIES):
        def _mk_zd(c: str = cur):
            def _t(self: unittest.TestCase) -> None:
                self.assertEqual(major_to_minor_units("2500", c), 2500)
                self.assertEqual(minor_to_major_str(2500, c), "2500")
            return _t
        setattr(TestUsageMeteringAndProration, f"test_zero_decimal_{cur.lower()}", _mk_zd())

    two_dec = ["USD", "EUR", "GBP", "CAD", "AUD", "CHF", "SGD", "HKD", "NZD", "SEK", "NOK", "DKK", "MXN", "BRL"]
    for idx, cur in enumerate(two_dec):
        def _mk_2d(c: str = cur, i: int = idx):
            def _t(self: unittest.TestCase) -> None:
                val = f"{10 + i}.{25 + i:02d}"
                minor = major_to_minor_units(val, c)
                self.assertEqual(minor, (10 + i) * 100 + (25 + i))
                self.assertEqual(minor_to_major_str(minor, c), val)
            return _t
        setattr(TestUsageMeteringAndProration, f"test_two_decimal_{cur.lower()}", _mk_2d())

    # 30 Tiered pricing & spend-cap scenarios
    tiers = [(50, 20), (200, 15), (1000, 10), (None, 5)]
    for idx in range(30):
        units = idx * 45
        cap = 5000 if idx % 3 == 0 else None
        mode = "graduated" if idx % 2 == 0 else "volume"
        def _mk_tier(u: int = units, cp: int | None = cap, m: str = mode):
            def _t(self: unittest.TestCase) -> None:
                res = price_tiered_usage(u, tiers, mode=m, spend_cap_minor=cp)
                self.assertGreaterEqual(res["final_total_minor"], 0)
                if cp is not None:
                    self.assertLessEqual(res["final_total_minor"], cp)
                else:
                    self.assertEqual(res["final_total_minor"], res["raw_total_minor"])
            return _t
        setattr(TestUsageMeteringAndProration, f"test_tiered_pricing_{idx:02d}", _mk_tier())

    # 25 Mid-cycle proration scenarios
    for idx in range(25):
        old_p = 2000 + idx * 200
        new_p = 5000 + idx * 300 if idx % 2 == 0 else 1000 + idx * 100
        change_t = 1000 + idx * 1000
        def _mk_pro(op: int = old_p, np: int = new_p, ct: int = change_t):
            def _t(self: unittest.TestCase) -> None:
                r = calculate_midcycle_proration(old_plan_minor=op, new_plan_minor=np, period_start_ts=0, period_end_ts=30000, change_ts=ct)
                self.assertEqual(r["net_invoice_delta_minor"], r["new_plan_charge_minor"] - r["unused_credit_minor"])
                if np > op:
                    self.assertGreaterEqual(r["net_invoice_delta_minor"], 0)
                else:
                    self.assertLessEqual(r["net_invoice_delta_minor"], 0)
            return _t
        setattr(TestUsageMeteringAndProration, f"test_proration_case_{idx:02d}", _mk_pro())

    # 15 Dunning scenarios
    dunning_cases = [
        ("insufficient_funds", 1, 0, True, True),
        ("insufficient_funds", 2, 2, True, True),
        ("insufficient_funds", 3, 5, True, True),
        ("insufficient_funds", 3, 10, True, False),
        ("insufficient_funds", 4, 15, False, False),
        ("try_again_later", 1, 1, True, True),
        ("processing_error", 2, 4, True, True),
        ("card_velocity_exceeded", 1, 6, True, True),
        ("generic_decline", 3, 8, True, False),
        ("stolen_card", 1, 0, False, True),
        ("lost_card", 1, 2, False, True),
        ("fraudulent", 1, 9, False, False),
        ("invalid_account", 2, 10, False, False),
        ("pickup_card", 1, 3, False, True),
        ("do_not_honor_permanent", 1, 8, False, False),
    ]
    for idx, (code, att, dpd, exp_retry, exp_ent) in enumerate(dunning_cases):
        def _mk_dun(c: str = code, a: int = att, d: int = dpd, er: bool = exp_retry, ee: bool = exp_ent):
            def _t(self: unittest.TestCase) -> None:
                res = evaluate_dunning_action(decline_code=c, attempt_number=a, days_past_due=d, grace_period_days=7)
                self.assertEqual(res["should_retry"], er)
                self.assertEqual(res["entitlement_active"], ee)
            return _t
        setattr(TestUsageMeteringAndProration, f"test_dunning_case_{idx:02d}", _mk_dun())


_register_auditor_matrix_tests()
_register_webhook_and_ledger_matrix_tests()
_register_metering_and_proration_matrix_tests()


if __name__ == "__main__":
    unittest.main()
