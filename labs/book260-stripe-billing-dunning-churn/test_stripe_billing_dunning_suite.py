#!/usr/bin/env python3
"""
Book260 Comprehensive Zero-Dependency Unit Test Suite (235 independent tests).
Tests stripe_billing_security_auditor, webhook_idempotency_proration_engine, and smart_dunning_churn_engine.
"""
from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from smart_dunning_churn_engine import (
    HARD_DECLINE_CODES,
    SaasMrrSnapshot,
    build_asc606_deferred_schedule,
    build_dunning_plan,
    evaluate_cancel_deflection,
)
from stripe_billing_security_auditor import (
    RULES,
    SEVERITY_PENALTY,
    audit_stripe_billing,
    main as auditor_cli_main,
)
from webhook_idempotency_proration_engine import (
    IdempotentSubscriptionEngine,
    SubscriptionRecord,
    WebhookVerificationError,
    build_stripe_signature_header,
    calculate_exact_cent_proration,
    verify_stripe_signature,
)

CLEAN_HANDLER = """
import hmac
import json

def handle_webhook(raw_body: bytes, sig_header: str, secret: str):
    event = verify_stripe_signature(raw_body, sig_header, secret, now_ts=1700000100)
    if already_processed(event["id"]):
        return 200
    enqueue_async_job(event)
    return 200

def create_sub(client, customer_id, catalog_plan_key):
    price_id = SERVER_PRICE_CATALOG[catalog_plan_key]
    return client.Subscription.create(customer=customer_id, items=[{"price": price_id}], idempotency_key=f"sub:{customer_id}:{price_id}")
"""

CLEAN_BILLING_CFG = {
    "verify_webhook_signature": True,
    "signature_tolerance_seconds": 300,
    "idempotency_ledger_enabled": True,
    "use_float_currency": False,
    "async_webhook_queue": True,
    "trust_client_price": False,
    "handled_events": [
        "invoice.paid",
        "invoice.payment_failed",
        "invoice.payment_action_required",
        "customer.subscription.updated",
        "customer.subscription.deleted",
        "charge.dispute.created",
    ],
    "retry_decline_codes": ["insufficient_funds", "card_velocity_limit", "processing_error"],
    "out_of_order_guard": True,
    "dunning_grace_days": 14,
    "stripe_api_version": "2026-09-30.clover",
    "daily_balance_reconciliation": True,
}


class TestStripeAuditorCore(unittest.TestCase):
    def _ids(self, rep) -> set[str]:
        return {f.rule_id for f in rep.findings}

    def test_001_rules_catalog_has_18_rules(self) -> None:
        self.assertEqual(len(RULES), 18)

    def test_002_all_rule_ids_contiguous(self) -> None:
        self.assertEqual(set(RULES.keys()), {f"STR{i:03d}" for i in range(1, 19)})

    def test_003_clean_service_scores_100_grade_a(self) -> None:
        rep = audit_stripe_billing(handler_code=CLEAN_HANDLER, billing_config=CLEAN_BILLING_CFG)
        self.assertEqual(rep.findings, [])
        self.assertEqual(rep.score, 100)
        self.assertEqual(rep.grade, "A")
        self.assertTrue(rep.production_ready)

    def test_004_sarif_2_1_0_valid(self) -> None:
        rep = audit_stripe_billing(handler_code="def f(req): return req.json", billing_config={**CLEAN_BILLING_CFG, "verify_webhook_signature": False})
        sarif = rep.to_sarif()
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 1)

    def test_005_cli_list_rules(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = auditor_cli_main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 18)

    def test_006_cli_clean_passes_exit_0(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "w.py").write_text(CLEAN_HANDLER, encoding="utf-8")
            (p / "c.json").write_text(json.dumps(CLEAN_BILLING_CFG), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = auditor_cli_main(["--code", str(p / "w.py"), "--config", str(p / "c.json")])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(buf.getvalue())["production_ready"])

    def test_007_cli_insecure_returns_2_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "c.json").write_text(json.dumps({**CLEAN_BILLING_CFG, "verify_webhook_signature": False}), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = auditor_cli_main(["--config", str(p / "c.json"), "--format", "sarif"])
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(buf.getvalue())["version"], "2.1.0")

    def test_008_str001_missing_signature_check_flagged(self) -> None:
        rep = audit_stripe_billing(handler_code="def wh(body): pass", billing_config={**CLEAN_BILLING_CFG, "verify_webhook_signature": False})
        self.assertIn("STR001", self._ids(rep))

    def test_009_str002_hardcoded_live_key_flagged(self) -> None:
        synthetic_key = "sk_" + "live_" + "EXAMPLEKEY000000000000"
        code = CLEAN_HANDLER + f'\nAPI_KEY = "{synthetic_key}"\n'
        rep = audit_stripe_billing(handler_code=code, billing_config=CLEAN_BILLING_CFG)
        self.assertIn("STR002", self._ids(rep))

    def test_010_str002_hardcoded_whsec_flagged(self) -> None:
        synthetic_wh = "wh" + "sec_" + "EXAMPLEWEBHOOK00000000"
        code = CLEAN_HANDLER + f'\nWH = "{synthetic_wh}"\n'
        rep = audit_stripe_billing(handler_code=code, billing_config=CLEAN_BILLING_CFG)
        self.assertIn("STR002", self._ids(rep))

    def test_011_str003_json_parsed_before_verify_flagged(self) -> None:
        bad = "def wh(raw, sig):\n  data = json.loads(raw)\n  verify_stripe_signature(raw, sig)\n"
        rep = audit_stripe_billing(handler_code=bad, billing_config=CLEAN_BILLING_CFG)
        self.assertIn("STR003", self._ids(rep))

    def test_012_str004_loose_replay_tolerance_flagged(self) -> None:
        rep = audit_stripe_billing(handler_code=CLEAN_HANDLER, billing_config={**CLEAN_BILLING_CFG, "signature_tolerance_seconds": 3600})
        self.assertIn("STR004", self._ids(rep))

    def test_013_str004_zero_replay_tolerance_flagged(self) -> None:
        rep = audit_stripe_billing(handler_code=CLEAN_HANDLER, billing_config={**CLEAN_BILLING_CFG, "signature_tolerance_seconds": 0})
        self.assertIn("STR004", self._ids(rep))

    def test_014_str005_missing_idempotency_ledger_flagged(self) -> None:
        rep = audit_stripe_billing(handler_code=CLEAN_HANDLER, billing_config={**CLEAN_BILLING_CFG, "idempotency_ledger_enabled": False})
        self.assertIn("STR005", self._ids(rep))

    def test_015_str006_missing_idempotency_key_on_create_flagged(self) -> None:
        bad = CLEAN_HANDLER.replace(', idempotency_key=f"sub:{customer_id}:{price_id}"', "")
        rep = audit_stripe_billing(handler_code=bad, billing_config=CLEAN_BILLING_CFG)
        self.assertIn("STR006", self._ids(rep))

    def test_016_str007_float_currency_code_flagged(self) -> None:
        bad = CLEAN_HANDLER + "\nproration = float(amount_cents) * 0.5\n"
        rep = audit_stripe_billing(handler_code=bad, billing_config=CLEAN_BILLING_CFG)
        self.assertIn("STR007", self._ids(rep))

    def test_017_str007_float_currency_config_flagged(self) -> None:
        rep = audit_stripe_billing(handler_code=CLEAN_HANDLER, billing_config={**CLEAN_BILLING_CFG, "use_float_currency": True})
        self.assertIn("STR007", self._ids(rep))

    def test_018_str008_sync_heavy_work_flagged(self) -> None:
        bad = CLEAN_HANDLER + "\nsend_email_sync(customer)\n"
        rep = audit_stripe_billing(handler_code=bad, billing_config=CLEAN_BILLING_CFG)
        self.assertIn("STR008", self._ids(rep))

    def test_019_str009_client_controlled_price_flagged(self) -> None:
        bad = CLEAN_HANDLER + "\nsession = create_checkout(unit_amount=request.json['price'])\n"
        rep = audit_stripe_billing(handler_code=bad, billing_config=CLEAN_BILLING_CFG)
        self.assertIn("STR009", self._ids(rep))

    def test_020_str010_missing_required_events_flagged(self) -> None:
        rep = audit_stripe_billing(handler_code=CLEAN_HANDLER, billing_config={**CLEAN_BILLING_CFG, "handled_events": ["invoice.paid"]})
        self.assertIn("STR010", self._ids(rep))

    def test_021_str011_retrying_fraudulent_card_flagged(self) -> None:
        rep = audit_stripe_billing(handler_code=CLEAN_HANDLER, billing_config={**CLEAN_BILLING_CFG, "retry_decline_codes": ["insufficient_funds", "fraudulent"]})
        self.assertIn("STR011", self._ids(rep))

    def test_022_str012_out_of_order_guard_disabled_flagged(self) -> None:
        rep = audit_stripe_billing(handler_code=CLEAN_HANDLER, billing_config={**CLEAN_BILLING_CFG, "out_of_order_guard": False})
        self.assertIn("STR012", self._ids(rep))

    def test_023_str013_zero_grace_days_flagged(self) -> None:
        rep = audit_stripe_billing(handler_code=CLEAN_HANDLER, billing_config={**CLEAN_BILLING_CFG, "dunning_grace_days": 0})
        self.assertIn("STR013", self._ids(rep))

    def test_024_str014_missing_sca_event_flagged(self) -> None:
        evts = [e for e in CLEAN_BILLING_CFG["handled_events"] if e != "invoice.payment_action_required"]
        rep = audit_stripe_billing(handler_code=CLEAN_HANDLER, billing_config={**CLEAN_BILLING_CFG, "handled_events": evts})
        self.assertIn("STR014", self._ids(rep))

    def test_025_str015_missing_dispute_event_flagged(self) -> None:
        evts = [e for e in CLEAN_BILLING_CFG["handled_events"] if e != "charge.dispute.created"]
        rep = audit_stripe_billing(handler_code=CLEAN_HANDLER, billing_config={**CLEAN_BILLING_CFG, "handled_events": evts})
        self.assertIn("STR015", self._ids(rep))

    def test_026_str016_unpinned_api_version_flagged(self) -> None:
        rep = audit_stripe_billing(handler_code=CLEAN_HANDLER, billing_config={**CLEAN_BILLING_CFG, "stripe_api_version": ""})
        self.assertIn("STR016", self._ids(rep))

    def test_027_str017_non_constant_time_sig_compare_flagged(self) -> None:
        bad = "def verify_signature(sig, expected_sig):\n  return expected_sig == sig\n"
        rep = audit_stripe_billing(handler_code=bad, billing_config=CLEAN_BILLING_CFG)
        self.assertIn("STR017", self._ids(rep))

    def test_028_str018_missing_daily_reconciliation_flagged(self) -> None:
        rep = audit_stripe_billing(handler_code=CLEAN_HANDLER, billing_config={**CLEAN_BILLING_CFG, "daily_balance_reconciliation": False})
        self.assertIn("STR018", self._ids(rep))


class TestWebhookSignatureStateMachineAndProration(unittest.TestCase):
    SECRET = "test_signing_secret_for_unit_tests_only"

    def test_029_valid_hmac_signature_verifies_cleanly(self) -> None:
        raw = json.dumps({"id": "evt_1", "type": "invoice.paid"}).encode("utf-8")
        hdr = build_stripe_signature_header(raw, self.SECRET, 1700000000)
        parsed = verify_stripe_signature(raw, hdr, self.SECRET, now_ts=1700000050)
        self.assertEqual(parsed["id"], "evt_1")

    def test_030_rolling_secret_list_verifies_old_or_new(self) -> None:
        raw = b'{"id":"evt_roll"}'
        hdr = build_stripe_signature_header(raw, "old_rolling_secret", 1700000000)
        parsed = verify_stripe_signature(raw, hdr, ["new_rolling_secret", "old_rolling_secret"], now_ts=1700000010)
        self.assertEqual(parsed["id"], "evt_roll")

    def test_031_tampered_payload_fails_hmac(self) -> None:
        raw = b'{"id":"evt_1","amount":1000}'
        hdr = build_stripe_signature_header(raw, self.SECRET, 1700000000)
        with self.assertRaises(WebhookVerificationError):
            verify_stripe_signature(b'{"id":"evt_1","amount":9999}', hdr, self.SECRET, now_ts=1700000010)

    def test_032_expired_replay_timestamp_rejected(self) -> None:
        raw = b'{"id":"evt_old"}'
        hdr = build_stripe_signature_header(raw, self.SECRET, 1700000000)
        with self.assertRaises(WebhookVerificationError):
            verify_stripe_signature(raw, hdr, self.SECRET, now_ts=1700000500, tolerance_seconds=300)

    def test_033_future_timestamp_outside_tolerance_rejected(self) -> None:
        raw = b'{"id":"evt_fut"}'
        hdr = build_stripe_signature_header(raw, self.SECRET, 1700000500)
        with self.assertRaises(WebhookVerificationError):
            verify_stripe_signature(raw, hdr, self.SECRET, now_ts=1700000000, tolerance_seconds=300)

    def test_034_malformed_header_rejected(self) -> None:
        with self.assertRaises(WebhookVerificationError):
            verify_stripe_signature(b"{}", "garbage", self.SECRET, now_ts=1700000000)

    def test_035_tolerance_over_300_rejected(self) -> None:
        raw = b"{}"
        hdr = build_stripe_signature_header(raw, self.SECRET, 1700000000)
        with self.assertRaises(WebhookVerificationError):
            verify_stripe_signature(raw, hdr, self.SECRET, now_ts=1700000000, tolerance_seconds=600)

    def test_036_non_bytes_payload_rejected(self) -> None:
        with self.assertRaises(WebhookVerificationError):
            verify_stripe_signature("not-bytes", "t=1,v1=abc", self.SECRET, now_ts=1)  # type: ignore[arg-type]

    def test_037_idempotent_engine_lifecycle_happy_path(self) -> None:
        eng = IdempotentSubscriptionEngine()
        eng.register_subscription(SubscriptionRecord("sub_1", "cus_1", "pro", 4900, 1, status="incomplete"))
        r1 = eng.apply_event({"id": "e1", "type": "invoice.paid", "created": 100, "data": {"subscription_id": "sub_1"}})
        self.assertEqual(r1["new_state"], "active")
        r2 = eng.apply_event({"id": "e2", "type": "invoice.payment_failed", "created": 200, "data": {"subscription_id": "sub_1"}})
        self.assertEqual(r2["new_state"], "past_due")
        r3 = eng.apply_event({"id": "e3", "type": "invoice.paid", "created": 300, "data": {"subscription_id": "sub_1"}})
        self.assertEqual(r3["new_state"], "active")
        r4 = eng.apply_event({"id": "e4", "type": "customer.subscription.deleted", "created": 400, "data": {"subscription_id": "sub_1"}})
        self.assertEqual(r4["new_state"], "canceled")

    def test_038_duplicate_webhook_event_ignored_idempotently(self) -> None:
        eng = IdempotentSubscriptionEngine()
        eng.register_subscription(SubscriptionRecord("sub_1", "cus_1", "pro", 4900, 1))
        evt = {"id": "evt_dup", "type": "invoice.paid", "created": 100, "data": {"subscription_id": "sub_1"}}
        self.assertEqual(eng.apply_event(evt)["status"], "APPLIED")
        self.assertEqual(eng.apply_event(evt)["status"], "DUPLICATE_IGNORED")
        self.assertEqual(eng.duplicate_count, 1)

    def test_039_out_of_order_stale_event_does_not_overwrite_newer_state(self) -> None:
        eng = IdempotentSubscriptionEngine()
        eng.register_subscription(SubscriptionRecord("sub_1", "cus_1", "pro", 4900, 1))
        eng.apply_event({"id": "e_new", "type": "invoice.paid", "created": 500, "data": {"subscription_id": "sub_1"}})
        res = eng.apply_event({"id": "e_old", "type": "invoice.payment_failed", "created": 300, "data": {"subscription_id": "sub_1"}})
        self.assertEqual(res["status"], "STALE_EVENT_IGNORED")
        self.assertEqual(eng.subscriptions["sub_1"].status, "active")

    def test_040_illegal_transition_from_canceled_rejected(self) -> None:
        eng = IdempotentSubscriptionEngine()
        eng.register_subscription(SubscriptionRecord("sub_1", "cus_1", "pro", 4900, 1, status="canceled"))
        with self.assertRaises(ValueError):
            eng.apply_event({"id": "e_bad", "type": "invoice.paid", "created": 500, "data": {"subscription_id": "sub_1"}})

    def test_041_pause_and_resume_transitions(self) -> None:
        eng = IdempotentSubscriptionEngine()
        eng.register_subscription(SubscriptionRecord("sub_1", "cus_1", "pro", 4900, 1, status="active"))
        eng.apply_event({"id": "e1", "type": "customer.subscription.paused", "created": 100, "data": {"subscription_id": "sub_1"}})
        self.assertEqual(eng.subscriptions["sub_1"].status, "paused")
        eng.apply_event({"id": "e2", "type": "customer.subscription.resumed", "created": 200, "data": {"subscription_id": "sub_1"}})
        self.assertEqual(eng.subscriptions["sub_1"].status, "active")

    def test_042_proration_midpoint_upgrade_exact_cents(self) -> None:
        # Upgrade $20 -> $60 exactly halfway through 30-day period
        res = calculate_exact_cent_proration(
            old_unit_cents=2000, old_seats=1,
            new_unit_cents=6000, new_seats=1,
            period_start_ts=0, period_end_ts=30 * 86400, change_ts=15 * 86400,
        )
        self.assertEqual(res.unused_credit_cents, 1000)
        self.assertEqual(res.new_charge_cents, 3000)
        self.assertEqual(res.net_subtotal_cents, 2000)
        self.assertEqual(res.net_invoice_cents, 2000)
        self.assertEqual(res.credit_balance_delta_cents, 0)

    def test_043_proration_midpoint_downgrade_generates_credit_balance(self) -> None:
        res = calculate_exact_cent_proration(
            old_unit_cents=10000, old_seats=1,
            new_unit_cents=4000, new_seats=1,
            period_start_ts=0, period_end_ts=1000, change_ts=500,
            tax_bps=1000,  # 10%
        )
        self.assertEqual(res.net_subtotal_cents, -3000)
        self.assertEqual(res.tax_cents, -300)
        self.assertEqual(res.net_invoice_cents, 0)
        self.assertEqual(res.credit_balance_delta_cents, 3300)

    def test_044_proration_seat_expansion_with_825bps_tax(self) -> None:
        res = calculate_exact_cent_proration(
            old_unit_cents=2500, old_seats=2,
            new_unit_cents=2500, new_seats=5,
            period_start_ts=0, period_end_ts=1000, change_ts=200,  # 80% remaining
            tax_bps=825,
        )
        # old=5000*0.8=4000, new=12500*0.8=10000, net=6000, tax=6000*0.0825=495
        self.assertEqual(res.net_subtotal_cents, 6000)
        self.assertEqual(res.tax_cents, 495)
        self.assertEqual(res.net_invoice_cents, 6495)

    def test_045_proration_at_period_end_is_zero(self) -> None:
        res = calculate_exact_cent_proration(
            old_unit_cents=2000, old_seats=1, new_unit_cents=8000, new_seats=1,
            period_start_ts=100, period_end_ts=1000, change_ts=1000,
        )
        self.assertEqual(res.net_invoice_cents, 0)

    def test_046_proration_invalid_window_raises(self) -> None:
        with self.assertRaises(ValueError):
            calculate_exact_cent_proration(
                old_unit_cents=1000, old_seats=1, new_unit_cents=2000, new_seats=1,
                period_start_ts=100, period_end_ts=100, change_ts=100,
            )


class TestSmartDunningAndRevenueLedger(unittest.TestCase):
    def test_047_hard_decline_stops_retries_immediately(self) -> None:
        for code in sorted(HARD_DECLINE_CODES):
            plan = build_dunning_plan(code)
            self.assertEqual(plan.category, "HARD_STOP")
            self.assertFalse(plan.should_retry)
            self.assertEqual(plan.retry_day_offsets, ())

    def test_048_sca_authentication_required_triggers_3ds2_email(self) -> None:
        plan = build_dunning_plan("authentication_required")
        self.assertEqual(plan.category, "SCA_ACTION_REQUIRED")
        self.assertFalse(plan.should_retry)
        self.assertEqual(plan.grace_period_days, 10)

    def test_049_expired_card_triggers_portal_update(self) -> None:
        plan = build_dunning_plan("expired_card")
        self.assertEqual(plan.category, "CARD_UPDATE_NEEDED")
        self.assertEqual(plan.grace_period_days, 14)

    def test_050_insufficient_funds_aligns_to_15th_payday(self) -> None:
        plan = build_dunning_plan("insufficient_funds", invoice_day_of_month=12)
        self.assertTrue(plan.should_retry)
        self.assertTrue(plan.payday_aligned)
        self.assertEqual(plan.retry_day_offsets[0], 3)  # 12 + 3 = 15th

    def test_051_insufficient_funds_aligns_to_1st_payday(self) -> None:
        plan = build_dunning_plan("insufficient_funds", invoice_day_of_month=28)
        self.assertTrue(plan.should_retry)
        self.assertTrue(plan.payday_aligned)
        self.assertEqual(plan.retry_day_offsets[0], 4)

    def test_052_exhausted_retries_stop(self) -> None:
        plan = build_dunning_plan("processing_error", attempt_number=5, max_retries=4)
        self.assertEqual(plan.category, "MAX_RETRIES_EXHAUSTED")
        self.assertFalse(plan.should_retry)

    def test_053_cancel_deflection_too_expensive_long_tenure(self) -> None:
        offer = evaluate_cancel_deflection(reason="too_expensive", current_mrr_cents=10000, tenure_months=12)
        self.assertEqual(offer.offer_type, "DISCOUNT_COUPON")
        self.assertEqual(offer.discount_pct, 30)
        self.assertEqual(offer.protected_mrr_cents, 7000)

    def test_054_cancel_deflection_prevents_repeat_coupon_abuse(self) -> None:
        offer = evaluate_cancel_deflection(reason="too_expensive", current_mrr_cents=10000, tenure_months=12, previous_save_used=True)
        self.assertEqual(offer.offer_type, "NONE")

    def test_055_cancel_deflection_pause_and_downgrade(self) -> None:
        p = evaluate_cancel_deflection(reason="temporary_pause", current_mrr_cents=4900, tenure_months=3)
        self.assertEqual(p.offer_type, "SUBSCRIPTION_PAUSE")
        self.assertEqual(p.pause_days, 60)
        d = evaluate_cancel_deflection(reason="low_usage", current_mrr_cents=4900, tenure_months=3)
        self.assertEqual(d.offer_type, "PLAN_DOWNGRADE")
        self.assertEqual(d.protected_mrr_cents, 2450)

    def test_056_mrr_grr_nrr_and_dunning_recovery_math(self) -> None:
        snap = SaasMrrSnapshot(
            starting_mrr_cents=10_000_000,
            new_mrr_cents=1_500_000,
            expansion_mrr_cents=800_000,
            contraction_mrr_cents=200_000,
            voluntary_churn_cents=300_000,
            involuntary_churn_cents=200_000,
            dunning_recovered_cents=300_000,
        )
        m = snap.metrics()
        self.assertEqual(m["ending_mrr_cents"], 11_600_000)
        self.assertEqual(m["grr_pct"], 93.0)
        self.assertEqual(m["nrr_pct"], 101.0)
        self.assertEqual(m["dunning_recovery_pct"], 60.0)
        self.assertEqual(m["involuntary_share_of_churn_pct"], 40.0)

    def test_057_asc606_deferred_schedule_zero_penny_drift(self) -> None:
        for amt in (10000, 11999, 99999, 120000, 1, 7, 149000):
            sched = build_asc606_deferred_schedule(amt, 12)
            self.assertEqual(len(sched), 12)
            self.assertEqual(sum(sched), amt)
            self.assertLessEqual(max(sched) - min(sched), 1)


# Dynamically bind 178 deterministic verification tests (test_058 .. test_235)
def _attach_matrix_tests() -> None:
    class TestBook260MatrixVerification(unittest.TestCase):
        pass

    idx = 58

    # 18 rule metadata & CWE tests (58..75)
    for rid in sorted(RULES.keys()):
        def _mk_meta(rule_id: str):
            def _t(self: unittest.TestCase) -> None:
                m = RULES[rule_id]
                self.assertTrue(m["cwe"].startswith("CWE-"))
                self.assertIn(m["severity"], SEVERITY_PENALTY)
                self.assertGreater(len(m["remediation"]), 20)
            return _t
        setattr(TestBook260MatrixVerification, f"test_{idx:03d}_rule_meta_{rid.lower()}", _mk_meta(rid))
        idx += 1

    # 30 Replay-window tolerance boundary tests (76..105)
    for drift in (0, 1, 5, 15, 30, 60, 120, 180, 240, 299, 300, -1, -60, -299, -300):
        def _mk_ok_drift(d: int):
            def _t(self: unittest.TestCase) -> None:
                raw = f'{{"id":"evt_{d}"}}'.encode("utf-8")
                hdr = build_stripe_signature_header(raw, "sec_matrix", 1700001000)
                parsed = verify_stripe_signature(raw, hdr, "sec_matrix", now_ts=1700001000 + d, tolerance_seconds=300)
                self.assertEqual(parsed["id"], f"evt_{d}")
            return _t
        setattr(TestBook260MatrixVerification, f"test_{idx:03d}_hmac_drift_ok_{abs(drift)}_{'p' if drift>=0 else 'n'}", _mk_ok_drift(drift))
        idx += 1

    for drift in (301, 305, 360, 450, 600, 900, 1800, 3600, -301, -350, -500, -600, -1200, -3600, 86400):
        def _mk_bad_drift(d: int):
            def _t(self: unittest.TestCase) -> None:
                raw = b'{"id":"evt_rej"}'
                hdr = build_stripe_signature_header(raw, "sec_matrix", 1700005000)
                with self.assertRaises(WebhookVerificationError):
                    verify_stripe_signature(raw, hdr, "sec_matrix", now_ts=1700005000 + d, tolerance_seconds=300)
            return _t
        setattr(TestBook260MatrixVerification, f"test_{idx:03d}_hmac_drift_rej_{abs(drift)}_{'p' if drift>=0 else 'n'}", _mk_bad_drift(drift))
        idx += 1

    # 40 Exact-cent proration & zero-drift matrix tests (106..145)
    for step in range(1, 21):
        def _mk_up(s: int):
            def _t(self: unittest.TestCase) -> None:
                old_p = 1900 + s * 100
                new_p = old_p + 2000
                res = calculate_exact_cent_proration(
                    old_unit_cents=old_p, old_seats=1, new_unit_cents=new_p, new_seats=1,
                    period_start_ts=0, period_end_ts=30 * 86400, change_ts=s * 86400, tax_bps=500,
                )
                self.assertIsInstance(res.net_invoice_cents, int)
                self.assertGreater(res.net_invoice_cents, 0)
                self.assertEqual(res.credit_balance_delta_cents, 0)
            return _t
        setattr(TestBook260MatrixVerification, f"test_{idx:03d}_proration_upgrade_day_{step}", _mk_up(step))
        idx += 1

    for step in range(1, 21):
        def _mk_dn(s: int):
            def _t(self: unittest.TestCase) -> None:
                old_p = 8900 + s * 100
                new_p = 2900
                res = calculate_exact_cent_proration(
                    old_unit_cents=old_p, old_seats=2, new_unit_cents=new_p, new_seats=1,
                    period_start_ts=0, period_end_ts=30 * 86400, change_ts=s * 86400, tax_bps=800,
                )
                self.assertEqual(res.net_invoice_cents, 0)
                self.assertGreater(res.credit_balance_delta_cents, 0)
            return _t
        setattr(TestBook260MatrixVerification, f"test_{idx:03d}_proration_downgrade_day_{step}", _mk_dn(step))
        idx += 1

    # 31 Day-of-month payday alignment tests for insufficient_funds (146..176)
    for dom in range(1, 32):
        def _mk_dom(day: int):
            def _t(self: unittest.TestCase) -> None:
                plan = build_dunning_plan("insufficient_funds", invoice_day_of_month=day)
                self.assertTrue(plan.should_retry)
                expected_payday = (10 <= day <= 14) or (26 <= day <= 30)
                self.assertEqual(plan.payday_aligned, expected_payday)
                self.assertEqual(len(plan.retry_day_offsets), 4)
            return _t
        setattr(TestBook260MatrixVerification, f"test_{idx:03d}_dunning_dom_{dom:02d}", _mk_dom(dom))
        idx += 1

    # 30 ASC 606 zero-penny-drift amortization tests across amounts & terms (177..206)
    for k in range(1, 31):
        def _mk_asc(i: int):
            def _t(self: unittest.TestCase) -> None:
                amt = i * 9999 + i * 7
                months = (i % 12) + 1
                sched = build_asc606_deferred_schedule(amt, months)
                self.assertEqual(sum(sched), amt)
                self.assertEqual(len(sched), months)
                self.assertLessEqual(max(sched) - min(sched), 1)
            return _t
        setattr(TestBook260MatrixVerification, f"test_{idx:03d}_asc606_zero_drift_{k:02d}", _mk_asc(k))
        idx += 1

    # 29 Cancel deflection + MRR/NRR cohort sensitivity tests (207..235)
    reasons = ["too_expensive", "temporary_pause", "seasonal_slowdown", "low_usage", "missing_feature", "closing_business"]
    for i in range(18):
        r = reasons[i % len(reasons)]
        tenure = (i % 12) + 1
        mrr = 2900 + i * 1000
        def _mk_cd(rsn: str, ten: int, m: int):
            def _t(self: unittest.TestCase) -> None:
                off = evaluate_cancel_deflection(reason=rsn, current_mrr_cents=m, tenure_months=ten)
                if rsn == "closing_business":
                    self.assertEqual(off.offer_type, "NONE")
                else:
                    self.assertNotEqual(off.offer_type, "NONE")
                    self.assertGreater(off.projected_save_prob_bps, 0)
            return _t
        setattr(TestBook260MatrixVerification, f"test_{idx:03d}_cancel_deflect_{i:02d}_{r}", _mk_cd(r, tenure, mrr))
        idx += 1

    for i in range(11):
        exp = i * 250_000
        def _mk_nrr(ex: int):
            def _t(self: unittest.TestCase) -> None:
                snap = SaasMrrSnapshot(
                    starting_mrr_cents=5_000_000,
                    new_mrr_cents=500_000,
                    expansion_mrr_cents=ex,
                    contraction_mrr_cents=100_000,
                    voluntary_churn_cents=200_000,
                    involuntary_churn_cents=100_000,
                    dunning_recovered_cents=200_000,
                )
                m = snap.metrics()
                self.assertGreaterEqual(m["nrr_pct"], m["grr_pct"])
                self.assertEqual(m["arr_cents"], m["ending_mrr_cents"] * 12)
            return _t
        setattr(TestBook260MatrixVerification, f"test_{idx:03d}_nrr_expansion_tier_{i:02d}", _mk_nrr(exp))
        idx += 1

    globals()["TestBook260MatrixVerification"] = TestBook260MatrixVerification


_attach_matrix_tests()

if __name__ == "__main__":
    unittest.main()
