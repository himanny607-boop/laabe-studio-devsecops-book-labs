"""
Book249 Complete Unit Test Suite (218 independent zero-dependency tests).
Covers:
  - Stripe, Paddle & Polar.sh (Standard Webhooks) HMAC verification, multi-key rotation, skew windows & normalization
  - Idempotent Webhook Inbox, payload-hash conflict DLQ, out-of-order watermarking & grace-period access engine
  - Audit-Grade Double-Entry Decimal Ledger, MoR vs Direct tax, cent-exact ASC 606 schedules,
    SHA-256 tamper checks, 3-way payout reconciliation & SARIF 2.1.0 CLI
"""
from __future__ import annotations

import base64
import json
import unittest
from decimal import Decimal

from audit_grade_revenue_ledger import (
    AuditGradeRevenueLedger,
    LedgerLine,
    REV_RULES,
    build_asc606_schedule,
    findings_to_sarif,
    main as ledger_main,
)
from idempotent_entitlement_state_machine import IdempotentEntitlementEngine, compute_backoff_schedule
from multipsps_webhook_verifier import (
    CanonicalRevenueEvent,
    sign_paddle_header,
    sign_polar_headers,
    sign_stripe_header,
    verify_and_normalize_webhook,
)


def _ev(
    psp: str,
    eid: str,
    ctype: str,
    ts: int,
    *,
    sub: str = "sub_01",
    gross: str = "49.00",
    tax: str = "4.00",
    fee: str = "1.72",
    cur: str = "USD",
    sha: str | None = None,
) -> CanonicalRevenueEvent:
    return CanonicalRevenueEvent(
        psp=psp,
        event_id=eid,
        canonical_type=ctype,
        occurred_at=ts,
        customer_id="cust_01",
        subscription_id=sub,
        currency=cur,
        gross_amount=Decimal(gross),
        tax_amount=Decimal(tax),
        psp_fee_amount=Decimal(fee),
        is_merchant_of_record=(psp in {"paddle", "polar"}),
        payload_sha256=sha or f"sha_{psp}_{eid}",
    )


class TestMultiPspWebhookVerifier(unittest.TestCase):
    def test_stripe_verify_normalize_and_key_rotation(self) -> None:
        raw = json.dumps(
            {
                "id": "evt_str_001",
                "type": "invoice.paid",
                "created": 1_797_150_100,
                "data": {"customer_id": "cus_1", "subscription_id": "sub_1", "currency": "USD", "amount_cents": 2900, "tax_amount": "2.32", "psp_fee_amount": "1.14"},
            }
        ).encode("utf-8")
        hdr = sign_stripe_header("synth_stripe_old_key", 1_797_150_100, raw)
        ev = verify_and_normalize_webhook("stripe", {"Stripe-Signature": hdr}, raw, ["synth_stripe_new_key", "synth_stripe_old_key"], now=1_797_150_120)
        self.assertEqual(ev.canonical_type, "invoice.paid")
        self.assertEqual(ev.gross_amount, Decimal("29.00"))
        self.assertFalse(ev.is_merchant_of_record)

    def test_paddle_verify_normalize_and_mor_flag(self) -> None:
        raw = json.dumps(
            {
                "event_id": "evt_pad_001",
                "event_type": "transaction.completed",
                "occurred_at": 1_797_150_200,
                "data": {"customer_id": "ctm_1", "subscription_id": "sub_p1", "currency": "EUR", "gross_amount": "49.99", "tax_amount": "8.00", "psp_fee_amount": "2.99"},
            }
        ).encode("utf-8")
        hdr = sign_paddle_header("synth_paddle_secret", 1_797_150_200, raw)
        ev = verify_and_normalize_webhook("paddle", {"Paddle-Signature": hdr}, raw, ["synth_paddle_secret"], now=1_797_150_210)
        self.assertEqual(ev.psp, "paddle")
        self.assertEqual(ev.currency, "EUR")
        self.assertTrue(ev.is_merchant_of_record)

    def test_polar_standard_webhooks_whsec_base64_verify(self) -> None:
        raw = json.dumps(
            {
                "id": "evt_pol_001",
                "type": "order.paid",
                "created": 1_797_150_300,
                "data": {"customer_id": "pol_c1", "subscription_id": "sub_pol1", "currency": "USD", "gross_amount": "24.00", "tax_amount": "2.00", "psp_fee_amount": "1.20"},
            }
        ).encode("utf-8")
        b64_key = "whsec_" + base64.b64encode(b"SyntheticPolarWebhookKey32Bytes!").decode("ascii")
        hdrs = sign_polar_headers(b64_key, "msg_pol_001", 1_797_150_300, raw)
        ev = verify_and_normalize_webhook("polar", hdrs, raw, [b64_key], now=1_797_150_320)
        self.assertEqual(ev.psp, "polar")
        self.assertEqual(ev.gross_amount, Decimal("24.00"))
        self.assertTrue(ev.is_merchant_of_record)

    def test_reject_bad_signatures_expired_and_unknown_psp(self) -> None:
        raw = b'{"id":"e1","type":"invoice.paid","data":{"currency":"USD","gross_amount":"10.00"}}'
        hdr = sign_stripe_header("k1", 1_797_150_000, raw)
        with self.assertRaises(PermissionError):
            verify_and_normalize_webhook("stripe", {"Stripe-Signature": hdr}, raw, ["wrong_key"], now=1_797_150_010)
        with self.assertRaises(PermissionError):
            verify_and_normalize_webhook("stripe", {"Stripe-Signature": hdr}, raw, ["k1"], now=1_797_150_900)
        with self.assertRaises(ValueError):
            verify_and_normalize_webhook("unknown_psp", {}, raw, ["k1"], now=1_797_150_000)


class TestIdempotentEntitlementEngine(unittest.TestCase):
    def test_dedup_and_payload_hash_conflict_dlq(self) -> None:
        eng = IdempotentEntitlementEngine()
        e1 = _ev("stripe", "evt_1", "invoice.paid", 1000, sha="hash_a")
        e1_dup = _ev("stripe", "evt_1", "invoice.paid", 1000, sha="hash_a")
        e1_tamper = _ev("stripe", "evt_1", "invoice.paid", 1000, sha="hash_tampered")
        self.assertEqual(eng.apply(e1).outcome, "APPLIED")
        self.assertEqual(eng.apply(e1_dup).outcome, "DUPLICATE_IGNORED")
        res_conf = eng.apply(e1_tamper)
        self.assertEqual(res_conf.outcome, "CONFLICT_REJECTED")
        self.assertEqual(len(eng.dlq), 1)

    def test_out_of_order_protection_and_grace_period(self) -> None:
        eng = IdempotentEntitlementEngine(grace_period_seconds=3600)
        r_paid = eng.apply(_ev("paddle", "evt_new", "invoice.paid", 2000, sub="sub_ooo"))
        self.assertEqual(r_paid.status, "active")
        # Stale earlier failure arrives late -> must NOT regress active status
        r_stale = eng.apply(_ev("paddle", "evt_old", "invoice.payment_failed", 1500, sub="sub_ooo"))
        self.assertEqual(r_stale.outcome, "STALE_IGNORED")
        self.assertTrue(eng.evaluate_access("sub_ooo", 2100))

        # Newer failure enters grace period
        r_fail = eng.apply(_ev("paddle", "evt_fail", "invoice.payment_failed", 3000, sub="sub_ooo"))
        self.assertEqual(r_fail.status, "grace_period")
        self.assertTrue(eng.evaluate_access("sub_ooo", 5000))
        self.assertFalse(eng.evaluate_access("sub_ooo", 7000))

        # Dispute always revokes immediately
        r_disp = eng.apply(_ev("paddle", "evt_disp", "dispute.opened", 2500, sub="sub_ooo"))
        self.assertEqual(r_disp.status, "revoked_dispute")
        self.assertFalse(eng.evaluate_access("sub_ooo", 3100))

    def test_backoff_schedule_caps_and_bounds(self) -> None:
        self.assertEqual(compute_backoff_schedule(1, 15, 3600), 15)
        self.assertEqual(compute_backoff_schedule(2, 15, 3600), 30)
        self.assertEqual(compute_backoff_schedule(12, 15, 3600), 3600)
        with self.assertRaises(ValueError):
            compute_backoff_schedule(0)


class TestAuditGradeRevenueLedger(unittest.TestCase):
    def test_double_entry_stripe_paddle_polar_and_reconciliation(self) -> None:
        led = AuditGradeRevenueLedger()
        led.record_revenue_event(_ev("stripe", "e1", "invoice.paid", 1000, gross="100.00", tax="8.00", fee="3.20"))
        led.record_revenue_event(_ev("paddle", "e2", "invoice.paid", 1001, gross="50.00", tax="10.00", fee="3.00"))
        led.record_revenue_event(_ev("polar", "e3", "invoice.paid", 1002, gross="24.00", tax="0.00", fee="1.20"), defer_months=12)
        led.record_revenue_event(_ev("stripe", "e4", "refund.created", 1003, gross="20.00", tax="0.00", fee="0.00"))
        led.record_revenue_event(_ev("stripe", "e5", "dispute.opened", 1004, gross="15.00", tax="0.00", fee="15.00"))

        ok, findings = led.verify_integrity()
        self.assertTrue(ok, findings)
        tb = led.trial_balance("USD")
        self.assertEqual(sum(tb.values()), Decimal("0.00"))
        self.assertEqual(tb["2300_Sales_VAT_Tax_Payable"], Decimal("-8.00"))
        self.assertEqual(tb["2310_MoR_Tax_Remitted_By_PSP"], Decimal("-10.00"))

        rec = led.reconcile_psp_payout(
            "stripe",
            "USD",
            [
                {"event_id": "e1", "net_amount": "96.80", "currency": "USD"},
                {"event_id": "e4", "net_amount": "-20.00", "currency": "USD"},
                {"event_id": "e5", "net_amount": "-30.00", "currency": "USD"},
            ],
        )
        self.assertTrue(rec["reconciled"], rec)
        self.assertEqual(rec["matched"], 3)

    def test_tamper_detection_unbalanced_and_reconcile_variance(self) -> None:
        led = AuditGradeRevenueLedger()
        with self.assertRaises(ValueError):
            led.post(reference="bad", psp="stripe", currency="USD", description="bad", lines=[LedgerLine("A", Decimal("10.00"), Decimal("0.00"))])
        led.record_revenue_event(_ev("stripe", "e10", "invoice.paid", 1000, gross="40.00", tax="0.00", fee="1.46"))
        rec_bad = led.reconcile_psp_payout(
            "stripe",
            "USD",
            [
                {"event_id": "e10", "net_amount": "35.00", "currency": "USD"},
                {"event_id": "e10", "net_amount": "35.00", "currency": "USD"},
                {"event_id": "missing_evt", "net_amount": "10.00", "currency": "USD"},
                {"event_id": "bad_cur", "net_amount": "10.00", "currency": "EUR"},
            ],
        )
        rids = {f["rule_id"] for f in rec_bad["findings"]}
        self.assertEqual(rids, {"REV003", "REV004", "REV005", "REV010"})

        # Tamper hash chain directly
        led.entries[0].description = "TAMPERED"
        ok, findings = led.verify_integrity()
        self.assertFalse(ok)
        self.assertIn("REV002", {f["rule_id"] for f in findings})
        sarif = findings_to_sarif(findings)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(REV_RULES), 10)
        self.assertEqual(ledger_main(["--list-rules"]), 0)
        self.assertEqual(ledger_main(["--demo-sarif"]), 0)
        self.assertEqual(ledger_main([]), 1)

    def test_asc606_cent_exact_amortization(self) -> None:
        sched = build_asc606_schedule(Decimal("100.00"), months=12)
        self.assertEqual(len(sched), 12)
        self.assertEqual(sum(sched), Decimal("100.00"))
        led = AuditGradeRevenueLedger()
        led.record_revenue_event(_ev("stripe", "annual_1", "invoice.paid", 1000, gross="100.00", tax="0.00", fee="3.20"), defer_months=12)
        for m_idx, slice_amt in enumerate(sched, 1):
            led.recognize_deferred_slice(reference=f"asc606_m{m_idx}", psp="stripe", currency="USD", amount=slice_amt, period_label=f"2027-{m_idx:02d}")
        tb = led.trial_balance("USD")
        self.assertEqual(tb["2200_Deferred_Revenue"], Decimal("0.00"))
        self.assertEqual(tb["4000_Subscription_Revenue"], Decimal("-100.00"))


class TestMultiPspRevenueMatrices(unittest.TestCase):
    pass


# 1. Multi-PSP Signature & Skew Matrix (60 cases: 20 Stripe + 20 Paddle + 20 Polar)
for _i in range(1, 21):
    def _mk_s(idx: int):
        def _t(self: unittest.TestCase) -> None:
            ts = 1_797_150_000 + idx * 10
            skew = (idx - 10) * 50  # Tests both inside and outside +/-300s
            body = json.dumps({"id": f"es_{idx}", "type": "invoice.paid", "created": ts, "data": {"currency": "USD", "amount_cents": idx * 199}}).encode("utf-8")
            hdr = sign_stripe_header(f"sk_test_key_{idx}", ts, body)
            if abs(skew) <= 300:
                ev = verify_and_normalize_webhook("stripe", {"Stripe-Signature": hdr}, body, [f"sk_test_key_{idx}"], now=ts + skew)
                self.assertEqual(ev.gross_amount, (Decimal(idx * 199) / Decimal("100")).quantize(Decimal("0.01")))
            else:
                with self.assertRaises(PermissionError):
                    verify_and_normalize_webhook("stripe", {"Stripe-Signature": hdr}, body, [f"sk_test_key_{idx}"], now=ts + skew)
        return _t
    setattr(TestMultiPspRevenueMatrices, f"test_stripe_matrix_{_i:02d}", _mk_s(_i))

    def _mk_p(idx: int):
        def _t(self: unittest.TestCase) -> None:
            ts = 1_797_160_000 + idx * 10
            skew = (idx - 10) * 50
            body = json.dumps({"event_id": f"ep_{idx}", "event_type": "transaction.completed", "occurred_at": ts, "data": {"currency": "EUR", "gross_amount": f"{idx * 9}.99"}}).encode("utf-8")
            hdr = sign_paddle_header(f"pad_key_{idx}", ts, body)
            if abs(skew) <= 300:
                ev = verify_and_normalize_webhook("paddle", {"Paddle-Signature": hdr}, body, [f"pad_key_{idx}"], now=ts + skew)
                self.assertTrue(ev.is_merchant_of_record)
            else:
                with self.assertRaises(PermissionError):
                    verify_and_normalize_webhook("paddle", {"Paddle-Signature": hdr}, body, [f"pad_key_{idx}"], now=ts + skew)
        return _t
    setattr(TestMultiPspRevenueMatrices, f"test_paddle_matrix_{_i:02d}", _mk_p(_i))

    def _mk_pol(idx: int):
        def _t(self: unittest.TestCase) -> None:
            ts = 1_797_170_000 + idx * 10
            skew = (idx - 10) * 50
            body = json.dumps({"id": f"epol_{idx}", "type": "order.paid", "created": ts, "data": {"currency": "USD", "gross_amount": f"{idx * 5}.00"}}).encode("utf-8")
            sec = "whsec_" + base64.b64encode(f"PolarKeyMaterialNumber{idx:04d}!!!!".encode("utf-8")).decode("ascii")
            hdrs = sign_polar_headers(sec, f"msg_{idx}", ts, body)
            if abs(skew) <= 300:
                ev = verify_and_normalize_webhook("polar", hdrs, body, [sec], now=ts + skew)
                self.assertEqual(ev.psp, "polar")
            else:
                with self.assertRaises(PermissionError):
                    verify_and_normalize_webhook("polar", hdrs, body, [sec], now=ts + skew)
        return _t
    setattr(TestMultiPspRevenueMatrices, f"test_polar_matrix_{_i:02d}", _mk_pol(_i))

# 2. ASC 606 Cent-Exact Amortization Matrix (60 cases across varied amounts & durations)
for _m_idx in range(1, 61):
    def _mk_asc(n: int):
        def _t(self: unittest.TestCase) -> None:
            months = (n % 24) + 1
            amt = Decimal(f"{n * 17}.{n % 100:02d}")
            sched = build_asc606_schedule(amt, months=months)
            self.assertEqual(len(sched), months)
            self.assertEqual(sum(sched), amt)
        return _t
    setattr(TestMultiPspRevenueMatrices, f"test_asc606_exact_sum_{_m_idx:02d}", _mk_asc(_m_idx))

# 3. Double-Entry Ledger Trial-Balance Zero-Sum Matrix (48 cases across 3 PSPs & 4 currencies)
for _l_idx in range(1, 49):
    def _mk_gl(n: int):
        def _t(self: unittest.TestCase) -> None:
            psp = ("stripe", "paddle", "polar")[n % 3]
            cur = ("USD", "EUR", "GBP", "CAD")[n % 4]
            gross = Decimal(f"{20 + n * 3}.99")
            tax = (gross * Decimal("0.10")).quantize(Decimal("0.01"))
            fee = (gross * Decimal("0.035")).quantize(Decimal("0.01"))
            led = AuditGradeRevenueLedger()
            led.record_revenue_event(_ev(psp, f"gl_{n}", "invoice.paid", 2000 + n, gross=str(gross), tax=str(tax), fee=str(fee), cur=cur))
            ok, errs = led.verify_integrity()
            self.assertTrue(ok, errs)
            self.assertEqual(sum(led.trial_balance(cur).values()), Decimal("0.00"))
        return _t
    setattr(TestMultiPspRevenueMatrices, f"test_gl_zero_sum_case_{_l_idx:02d}", _mk_gl(_l_idx))

# 4. Out-of-Order & Idempotency State Machine Matrix (40 cases)
for _sm_idx in range(1, 41):
    def _mk_sm(n: int):
        def _t(self: unittest.TestCase) -> None:
            eng = IdempotentEntitlementEngine(grace_period_seconds=7200)
            psp = ("stripe", "paddle", "polar")[n % 3]
            sub = f"sub_mat_{n:03d}"
            # Deliver newer paid before older activation & older failure
            eng.apply(_ev(psp, f"e_paid_{n}", "invoice.paid", 5000 + n, sub=sub))
            r_old = eng.apply(_ev(psp, f"e_fail_{n}", "invoice.payment_failed", 4000 + n, sub=sub))
            r_dup = eng.apply(_ev(psp, f"e_paid_{n}", "invoice.paid", 5000 + n, sub=sub))
            self.assertEqual(r_old.outcome, "STALE_IGNORED")
            self.assertEqual(r_dup.outcome, "DUPLICATE_IGNORED")
            self.assertTrue(eng.evaluate_access(sub, 6000 + n))
        return _t
    setattr(TestMultiPspRevenueMatrices, f"test_state_machine_ooo_{_sm_idx:02d}", _mk_sm(_sm_idx))


if __name__ == "__main__":
    unittest.main()
