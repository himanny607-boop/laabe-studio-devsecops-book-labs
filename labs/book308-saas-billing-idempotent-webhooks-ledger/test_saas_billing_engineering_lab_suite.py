#!/usr/bin/env python3
"""
Book308 Zero-Dependency Test Suite -- 330 Independent Unit Tests (Lab #107).
Covers SBE001-SBE018 + OASIS SARIF 2.1.0, Readiness Scorecard, HMAC-SHA256 Webhook Verification
& Replay Protection, Durable Idempotency & Out-of-Order Version Guard, DLQ Routing, Deterministic
Integer-Cent Proration, Subscription & Dunning State Machine, Append-Only Double-Entry Ledger,
Deferred Revenue Penny-Exact Amortization, Daily PSP Settlement Reconciliation, and HMAC Hash Chain.
"""
from __future__ import annotations

import json
import unittest

from double_entry_ledger_and_reconciliation_engine import (
    DoubleEntryBillingLedger,
    LedgerLine,
    PspSettlementReconciler,
    build_deferred_revenue_schedule,
)
from idempotent_webhook_and_subscription_engine import (
    IdempotentWebhookProcessor,
    SubscriptionDunningMachine,
    calculate_proration_cents,
    sign_webhook_payload,
    verify_webhook_signature,
)
from saas_billing_webhook_auditor import (
    RULES,
    audit_saas_billing_config,
    compute_readiness_score,
    export_sarif_210,
    hardened_reference_config,
)


def _mut(replacements: dict[str, str]) -> str:
    cfg = hardened_reference_config()
    for old, new in replacements.items():
        assert old in cfg, f"Anchor missing: {old}"
        cfg = cfg.replace(old, new, 1)
    return cfg


class TestSbeAuditorCore(unittest.TestCase):
    def test_001_reference_config_zero_findings(self) -> None:
        self.assertEqual(audit_saas_billing_config(hardened_reference_config()), [])

    def test_002_reference_scorecard_grade_a(self) -> None:
        sc = compute_readiness_score(audit_saas_billing_config(hardened_reference_config()))
        self.assertEqual(sc["score"], 100)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])

    def test_003_rules_catalog_exact_18(self) -> None:
        self.assertEqual(set(RULES.keys()), {f"SBE{i:03d}" for i in range(1, 19)})

    def test_004_sarif_210_empty_findings(self) -> None:
        sarif = export_sarif_210([], "prod/billing.toml")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"], [])

    def test_005_sarif_210_json_roundtrip(self) -> None:
        bad = _mut({"allow_float_currency = false": "allow_float_currency = true"})
        sarif = export_sarif_210(audit_saas_billing_config(bad), "ci/billing.toml")
        parsed = json.loads(json.dumps(sarif))
        self.assertEqual(parsed["runs"][0]["results"][0]["ruleId"], "SBE001")
        self.assertEqual(parsed["runs"][0]["results"][0]["level"], "error")

    def test_006_empty_config_triggers_all_18_and_blocks(self) -> None:
        findings = audit_saas_billing_config("# empty\n")
        self.assertEqual(len(findings), 18)
        sc = compute_readiness_score(findings)
        self.assertEqual(sc["score"], 0)
        self.assertEqual(sc["grade"], "F")
        self.assertTrue(sc["release_blocked"])

    def test_007_single_warning_unblocked_grade_a(self) -> None:
        bad = _mut({"webhook_dlq_enabled = true": "webhook_dlq_enabled = false"})
        sc = compute_readiness_score(audit_saas_billing_config(bad))
        self.assertEqual(sc["score"], 95)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])

    def test_008_two_warnings_unblocked_grade_b(self) -> None:
        bad = _mut({
            "webhook_dlq_enabled = true": "webhook_dlq_enabled = false",
            "dispute_reserve_accounting = true": "dispute_reserve_accounting = false",
        })
        sc = compute_readiness_score(audit_saas_billing_config(bad))
        self.assertEqual(sc["score"], 90)
        self.assertEqual(sc["grade"], "B")
        self.assertFalse(sc["release_blocked"])

    def test_009_single_error_blocks_release(self) -> None:
        bad = _mut({"enforce_double_entry_balance = true": "enforce_double_entry_balance = false"})
        sc = compute_readiness_score(audit_saas_billing_config(bad))
        self.assertTrue(sc["release_blocked"])
        self.assertEqual(sc["error_count"], 1)

    def test_010_comments_with_fake_live_key_ignored(self) -> None:
        cfg = hardened_reference_config() + "\n# example only: sk_live_abcdef1234567890\n"
        self.assertEqual(audit_saas_billing_config(cfg), [])

    def test_011_half_up_proration_accepted(self) -> None:
        cfg = _mut({'proration_rounding_mode = "half_even"': 'proration_rounding_mode = "half_up"'})
        self.assertEqual(audit_saas_billing_config(cfg), [])

    def test_012_hardcoded_sk_live_triggers_sbe017(self) -> None:
        bad = hardened_reference_config() + '\napi_key = "sk_live_1234567890abcdef"\n'
        self.assertIn("SBE017", {f.rule_id for f in audit_saas_billing_config(bad)})

    def test_013_hardcoded_whsec_triggers_sbe017(self) -> None:
        bad = hardened_reference_config() + '\nwebhook_secret = "whsec_abcdef1234567890"\n'
        self.assertIn("SBE017", {f.rule_id for f in audit_saas_billing_config(bad)})

    def test_014_findings_sorted_by_rule_id(self) -> None:
        bad = _mut({
            "ledger_hmac_chain_sealing = true": "ledger_hmac_chain_sealing = false",
            "allow_float_currency = false": "allow_float_currency = true",
        })
        self.assertEqual([f.rule_id for f in audit_saas_billing_config(bad)], ["SBE001", "SBE018"])

    def test_015_finding_to_dict_keys(self) -> None:
        bad = _mut({"ledger_append_only = true": "ledger_append_only = false"})
        d = audit_saas_billing_config(bad)[0].to_dict()
        for k in ("rule_id", "severity", "category", "message", "line", "evidence", "remediation"):
            self.assertIn(k, d)

    def test_016_replay_window_exact_300_ok(self) -> None:
        self.assertEqual(audit_saas_billing_config(hardened_reference_config()), [])

    def test_017_replay_window_301_fails_sbe003(self) -> None:
        bad = _mut({"webhook_replay_window_seconds = 300": "webhook_replay_window_seconds = 301"})
        self.assertIn("SBE003", {f.rule_id for f in audit_saas_billing_config(bad)})

    def test_018_idempotency_ttl_23_fails_sbe004(self) -> None:
        bad = _mut({"idempotency_ttl_hours = 72": "idempotency_ttl_hours = 23"})
        self.assertIn("SBE004", {f.rule_id for f in audit_saas_billing_config(bad)})

    def test_019_dunning_retries_bounds(self) -> None:
        self.assertIn("SBE010", {f.rule_id for f in audit_saas_billing_config(_mut({"dunning_max_retries = 4": "dunning_max_retries = 2"}))})
        self.assertIn("SBE010", {f.rule_id for f in audit_saas_billing_config(_mut({"dunning_max_retries = 4": "dunning_max_retries = 9"}))})

    def test_020_reconciliation_tolerance_non_zero_fails_sbe013(self) -> None:
        bad = _mut({"reconciliation_tolerance_cents = 0": "reconciliation_tolerance_cents = 1"})
        self.assertIn("SBE013", {f.rule_id for f in audit_saas_billing_config(bad)})


_SBE_MUTATIONS = [
    ("sbe001_money_float", {'money_representation = "integer_minor_units"': 'money_representation = "float64"'}, "SBE001"),
    ("sbe001_allow_float_true", {"allow_float_currency = false": "allow_float_currency = true"}, "SBE001"),
    ("sbe002_hmac_false", {"webhook_hmac_verification = true": "webhook_hmac_verification = false"}, "SBE002"),
    ("sbe002_ct_false", {"webhook_constant_time_compare = true": "webhook_constant_time_compare = false"}, "SBE002"),
    ("sbe003_window_600", {"webhook_replay_window_seconds = 300": "webhook_replay_window_seconds = 600"}, "SBE003"),
    ("sbe003_window_bad", {"webhook_replay_window_seconds = 300": "webhook_replay_window_seconds = nan"}, "SBE003"),
    ("sbe004_store_false", {"durable_idempotency_store = true": "durable_idempotency_store = false"}, "SBE004"),
    ("sbe004_ttl_12", {"idempotency_ttl_hours = 72": "idempotency_ttl_hours = 12"}, "SBE004"),
    ("sbe005_monotonic_false", {"monotonic_event_version_guard = true": "monotonic_event_version_guard = false"}, "SBE005"),
    ("sbe006_append_false", {"ledger_append_only = true": "ledger_append_only = false"}, "SBE006"),
    ("sbe006_update_true", {"allow_ledger_row_update = false": "allow_ledger_row_update = true"}, "SBE006"),
    ("sbe007_balance_false", {"enforce_double_entry_balance = true": "enforce_double_entry_balance = false"}, "SBE007"),
    ("sbe008_inv_mutable", {"finalized_invoice_immutable = true": "finalized_invoice_immutable = false"}, "SBE008"),
    ("sbe008_cn_false", {"credit_note_required_for_adjustments = true": "credit_note_required_for_adjustments = false"}, "SBE008"),
    ("sbe009_rounding_truncate", {'proration_rounding_mode = "half_even"': 'proration_rounding_mode = "floor"'}, "SBE009"),
    ("sbe010_dunning_false", {"dunning_retry_schedule_enabled = true": "dunning_retry_schedule_enabled = false"}, "SBE010"),
    ("sbe010_dunning_zero", {"dunning_max_retries = 4": "dunning_max_retries = 0"}, "SBE010"),
    ("sbe011_tax_unseparated", {"separate_tax_liability_account = true": "separate_tax_liability_account = false"}, "SBE011"),
    ("sbe012_dispute_false", {"dispute_reserve_accounting = true": "dispute_reserve_accounting = false"}, "SBE012"),
    ("sbe013_daily_rec_false", {"daily_psp_reconciliation_enabled = true": "daily_psp_reconciliation_enabled = false"}, "SBE013"),
    ("sbe013_tol_5", {"reconciliation_tolerance_cents = 0": "reconciliation_tolerance_cents = 5"}, "SBE013"),
    ("sbe014_raw_log_true", {"log_raw_payment_payloads = false": "log_raw_payment_payloads = true"}, "SBE014"),
    ("sbe014_tokenize_false", {"tokenize_psp_only = true": "tokenize_psp_only = false"}, "SBE014"),
    ("sbe015_dlq_false", {"webhook_dlq_enabled = true": "webhook_dlq_enabled = false"}, "SBE015"),
    ("sbe016_deferred_false", {"deferred_revenue_amortization = true": "deferred_revenue_amortization = false"}, "SBE016"),
    ("sbe017_api_ref_plain", {'psp_api_key_ref = "vault://secret/data/billing/psp-live-key"': 'psp_api_key_ref = "env://PLAIN"'}, "SBE017"),
    ("sbe017_wh_ref_plain", {'webhook_secret_ref = "kms://keys/billing-webhook-hmac-2027"': 'webhook_secret_ref = "file:///tmp/key"'}, "SBE017"),
    ("sbe017_rk_live", {'psp_api_key_ref = "vault://secret/data/billing/psp-live-key"': 'psp_api_key_ref = "rk_live_abcdef1234567890"'}, "SBE017"),
    ("sbe018_chain_false", {"ledger_hmac_chain_sealing = true": "ledger_hmac_chain_sealing = false"}, "SBE018"),
    ("sbe003_window_zero", {"webhook_replay_window_seconds = 300": "webhook_replay_window_seconds = 0"}, "SBE003"),
]


class TestSbeRuleMatrix(unittest.TestCase):
    pass


for _idx, (_label, _rep, _exp_rule) in enumerate(_SBE_MUTATIONS, 1):
    def _make_sbe_test(rep=_rep, exp_rule=_exp_rule):
        def _t(self: unittest.TestCase) -> None:
            findings = audit_saas_billing_config(_mut(rep))
            self.assertEqual({f.rule_id for f in findings}, {exp_rule})
            sarif = export_sarif_210(findings, "matrix/billing.toml")
            self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], exp_rule)
        return _t
    setattr(TestSbeRuleMatrix, f"test_{_idx:03d}_{_label}", _make_sbe_test())


class TestWebhooksProrationAndDunning(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = b"whsec_test_signing_key_2027_laabe"
        self.proc = IdempotentWebhookProcessor(self.secret, replay_window_seconds=300, idempotency_ttl_seconds=3600)

    def test_001_valid_signature_accepted(self) -> None:
        body = json.dumps({"id": "evt_1", "entity_id": "sub_1", "version": 1}).encode("utf-8")
        hdr = sign_webhook_payload(self.secret, 1000, body)
        self.assertTrue(verify_webhook_signature(secret=self.secret, header=hdr, raw_body=body, now_ts=1100)["valid"])

    def test_002_tampered_body_rejected(self) -> None:
        body = b'{"id":"evt_1","entity_id":"sub_1","version":1}'
        hdr = sign_webhook_payload(self.secret, 1000, body)
        res = verify_webhook_signature(secret=self.secret, header=hdr, raw_body=body + b" ", now_ts=1050)
        self.assertFalse(res["valid"])
        self.assertEqual(res["reason"], "hmac_mismatch")

    def test_003_replay_outside_window_rejected(self) -> None:
        body = b'{"id":"evt_1","entity_id":"sub_1","version":1}'
        hdr = sign_webhook_payload(self.secret, 1000, body)
        res = verify_webhook_signature(secret=self.secret, header=hdr, raw_body=body, now_ts=1400)
        self.assertFalse(res["valid"])
        self.assertEqual(res["reason"], "timestamp_outside_tolerance")

    def test_004_malformed_signature_header_rejected(self) -> None:
        self.assertEqual(verify_webhook_signature(secret=self.secret, header="garbage", raw_body=b"{}", now_ts=100)["reason"], "malformed_signature_header")
        self.assertEqual(verify_webhook_signature(secret=self.secret, header="t=abc,v1=def", raw_body=b"{}", now_ts=100)["reason"], "invalid_timestamp")

    def test_005_duplicate_event_replayed_idempotently(self) -> None:
        calls = []
        body = json.dumps({"id": "evt_10", "entity_id": "sub_1", "version": 1}).encode("utf-8")
        hdr = sign_webhook_payload(self.secret, 2000, body)
        r1 = self.proc.process_webhook(signature_header=hdr, raw_body=body, now_ts=2010, handler_fn=lambda e: calls.append(e) or {"ok": True})
        r2 = self.proc.process_webhook(signature_header=hdr, raw_body=body, now_ts=2020, handler_fn=lambda e: calls.append(e) or {"ok": True})
        self.assertEqual(r1["status"], "PROCESSED")
        self.assertEqual(r2["status"], "DUPLICATE_REPLAYED")
        self.assertEqual(len(calls), 1)

    def test_006_same_id_different_payload_returns_409_conflict(self) -> None:
        b1 = json.dumps({"id": "evt_11", "entity_id": "sub_1", "version": 1, "amount": 1000}).encode("utf-8")
        b2 = json.dumps({"id": "evt_11", "entity_id": "sub_1", "version": 1, "amount": 9999}).encode("utf-8")
        self.proc.process_webhook(signature_header=sign_webhook_payload(self.secret, 2000, b1), raw_body=b1, now_ts=2005)
        r2 = self.proc.process_webhook(signature_header=sign_webhook_payload(self.secret, 2006, b2), raw_body=b2, now_ts=2006)
        self.assertEqual(r2["http_code"], 409)
        self.assertEqual(r2["status"], "CONFLICT")

    def test_007_out_of_order_stale_version_ignored(self) -> None:
        b2 = json.dumps({"id": "evt_v2", "entity_id": "sub_2", "version": 2}).encode("utf-8")
        b1 = json.dumps({"id": "evt_v1", "entity_id": "sub_2", "version": 1}).encode("utf-8")
        r_hi = self.proc.process_webhook(signature_header=sign_webhook_payload(self.secret, 3000, b2), raw_body=b2, now_ts=3001)
        r_lo = self.proc.process_webhook(signature_header=sign_webhook_payload(self.secret, 3002, b1), raw_body=b1, now_ts=3003)
        self.assertEqual(r_hi["status"], "PROCESSED")
        self.assertEqual(r_lo["status"], "IGNORED_STALE")

    def test_008_handler_exception_routes_to_dlq(self) -> None:
        body = json.dumps({"id": "evt_dlq", "entity_id": "sub_3", "version": 1}).encode("utf-8")
        def boom(_e):
            raise RuntimeError("db_timeout")
        r = self.proc.process_webhook(signature_header=sign_webhook_payload(self.secret, 4000, body), raw_body=body, now_ts=4001, handler_fn=boom)
        self.assertEqual(r["status"], "ROUTED_TO_DLQ")
        self.assertEqual(len(self.proc.dlq_entries()), 1)

    def test_009_purge_expired_idempotency_keys(self) -> None:
        body = json.dumps({"id": "evt_exp", "entity_id": "sub_4", "version": 1}).encode("utf-8")
        self.proc.process_webhook(signature_header=sign_webhook_payload(self.secret, 1000, body), raw_body=body, now_ts=1000)
        self.assertEqual(self.proc.purge_expired(2000), 0)
        self.assertEqual(self.proc.purge_expired(5000), 1)

    def test_010_invalid_json_and_missing_meta_rejected(self) -> None:
        raw = b"{not-json"
        r1 = self.proc.process_webhook(signature_header=sign_webhook_payload(self.secret, 1000, raw), raw_body=raw, now_ts=1001)
        raw2 = b'{"id":"","entity_id":"sub","version":0}'
        r2 = self.proc.process_webhook(signature_header=sign_webhook_payload(self.secret, 1000, raw2), raw_body=raw2, now_ts=1001)
        self.assertEqual(r1["http_code"], 400)
        self.assertEqual(r2["http_code"], 400)

    def test_011_proration_upgrade_mid_cycle(self) -> None:
        p = calculate_proration_cents(old_plan_cents=2900, new_plan_cents=9900, total_period_seconds=30 * 86400, remaining_seconds=15 * 86400)
        self.assertEqual(p["unused_credit_cents"], 1450)
        self.assertEqual(p["new_plan_charge_cents"], 4950)
        self.assertEqual(p["net_proration_cents"], 3500)

    def test_012_proration_downgrade_yields_negative_net_credit(self) -> None:
        p = calculate_proration_cents(old_plan_cents=9900, new_plan_cents=2900, total_period_seconds=30 * 86400, remaining_seconds=10 * 86400)
        self.assertEqual(p["net_proration_cents"], -2333)

    def test_013_proration_half_even_vs_half_up_exact(self) -> None:
        he = calculate_proration_cents(old_plan_cents=0, new_plan_cents=5, total_period_seconds=2, remaining_seconds=1, rounding_mode="half_even")
        hu = calculate_proration_cents(old_plan_cents=0, new_plan_cents=5, total_period_seconds=2, remaining_seconds=1, rounding_mode="half_up")
        self.assertEqual(he["new_plan_charge_cents"], 2)
        self.assertEqual(hu["new_plan_charge_cents"], 3)

    def test_014_proration_invalid_bounds_raise(self) -> None:
        with self.assertRaises(ValueError):
            calculate_proration_cents(old_plan_cents=100, new_plan_cents=200, total_period_seconds=0, remaining_seconds=0)
        with self.assertRaises(ValueError):
            calculate_proration_cents(old_plan_cents=100, new_plan_cents=200, total_period_seconds=100, remaining_seconds=101)
        with self.assertRaises(ValueError):
            calculate_proration_cents(old_plan_cents=-1, new_plan_cents=200, total_period_seconds=100, remaining_seconds=50)

    def test_015_dunning_state_machine_full_lifecycle(self) -> None:
        sm = SubscriptionDunningMachine("sub_1", initial_state="TRIAL", max_retries=4)
        self.assertTrue(sm.transition("ACTIVE", "trial_converted")["allowed"])
        self.assertFalse(sm.transition("UNPAID", "skip_past_due")["allowed"])
        r1 = sm.record_payment_failure(1000)
        self.assertEqual(sm.state, "PAST_DUE")
        self.assertEqual(r1["action"], "SCHEDULE_RETRY")
        sm.record_payment_failure(2000)
        sm.record_payment_failure(3000)
        r4 = sm.record_payment_failure(4000)
        self.assertEqual(r4["action"], "SUSPEND_ENTITLEMENTS")
        self.assertEqual(sm.state, "UNPAID")
        self.assertTrue(sm.transition("ACTIVE", "customer_updated_card")["allowed"])
        self.assertEqual(sm.failed_attempts, 0)

    def test_016_canceled_state_is_terminal(self) -> None:
        sm = SubscriptionDunningMachine("sub_term", initial_state="ACTIVE")
        self.assertTrue(sm.transition("CANCELED", "user_canceled")["allowed"])
        self.assertFalse(sm.transition("ACTIVE", "illegal_reactivate")["allowed"])
        self.assertEqual(sm.record_payment_failure(1000)["action"], "NOOP")

    def test_017_unknown_initial_state_raises(self) -> None:
        with self.assertRaises(ValueError):
            SubscriptionDunningMachine("sub_bad", initial_state="ZOMBIE")

    def test_018_multiple_v1_signatures_rotation_support(self) -> None:
        body = b'{"id":"evt_rot","entity_id":"sub_r","version":1}'
        valid_sig = sign_webhook_payload(self.secret, 5000, body).split("v1=")[1]
        hdr = f"t=5000,v1={'0'*64},v1={valid_sig}"
        self.assertTrue(verify_webhook_signature(secret=self.secret, header=hdr, raw_body=body, now_ts=5010)["valid"])

    def test_019_proration_zero_remaining_yields_zero(self) -> None:
        p = calculate_proration_cents(old_plan_cents=4900, new_plan_cents=9900, total_period_seconds=2592000, remaining_seconds=0)
        self.assertEqual(p["net_proration_cents"], 0)

    def test_020_proration_full_period_remaining_equals_plan_diff(self) -> None:
        p = calculate_proration_cents(old_plan_cents=4900, new_plan_cents=9900, total_period_seconds=2592000, remaining_seconds=2592000)
        self.assertEqual(p["net_proration_cents"], 5000)


class TestDoubleEntryLedgerAndReconciliation(unittest.TestCase):
    def setUp(self) -> None:
        self.ledger = DoubleEntryBillingLedger(b"billing-ledger-hmac-key-2027")

    def test_001_invoice_payment_balances_and_separates_tax_and_fees(self) -> None:
        self.ledger.record_invoice_payment(entry_id="je_1", timestamp=100, invoice_id="inv_1", net_revenue_cents=10000, tax_cents=825, psp_fee_cents=344)
        tb = self.ledger.trial_balance("USD")
        self.assertTrue(tb["balanced"])
        self.assertEqual(self.ledger.account_balance("ASSET:PSP_CLEARING"), 10481)
        self.assertEqual(self.ledger.account_balance("EXPENSE:PSP_FEES"), 344)
        self.assertEqual(self.ledger.account_balance("REVENUE:SAAS_SUBSCRIPTIONS"), -10000)
        self.assertEqual(self.ledger.account_balance("LIABILITY:TAX_PAYABLE"), -825)

    def test_002_unbalanced_journal_entry_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.ledger.post("je_bad", 100, "ref", "bad", [LedgerLine("A", "DEBIT", 100), LedgerLine("B", "CREDIT", 99)])

    def test_003_duplicate_entry_id_rejected(self) -> None:
        self.ledger.record_invoice_payment(entry_id="je_dup", timestamp=100, invoice_id="inv_1", net_revenue_cents=5000, tax_cents=0, psp_fee_cents=175)
        with self.assertRaises(ValueError):
            self.ledger.record_invoice_payment(entry_id="je_dup", timestamp=101, invoice_id="inv_2", net_revenue_cents=5000, tax_cents=0, psp_fee_cents=175)

    def test_004_credit_note_refund_and_dispute_hold_balance(self) -> None:
        self.ledger.record_invoice_payment(entry_id="je_1", timestamp=100, invoice_id="inv_1", net_revenue_cents=10000, tax_cents=800, psp_fee_cents=340)
        self.ledger.record_credit_note_refund(entry_id="je_2", timestamp=200, credit_note_id="cn_1", refund_revenue_cents=2500, refund_tax_cents=200)
        self.ledger.record_dispute_hold(entry_id="je_3", timestamp=300, dispute_id="dp_1", amount_cents=5000, dispute_fee_cents=1500)
        self.assertTrue(self.ledger.trial_balance("USD")["balanced"])
        self.assertTrue(self.ledger.verify_chain()["valid"])

    def test_005_deferred_revenue_schedule_exact_penny_preservation(self) -> None:
        sched = build_deferred_revenue_schedule(10000, 12)
        self.assertEqual(len(sched), 12)
        self.assertEqual(sum(sched), 10000)
        self.assertEqual(sched[:4], [834, 834, 834, 834])
        self.assertEqual(sched[4:], [833] * 8)

    def test_006_reconciler_zero_variance_passes(self) -> None:
        rec = PspSettlementReconciler()
        res = rec.reconcile(ledger_txns={"tx1": 4825, "tx2": 9680}, psp_txns={"tx1": 4825, "tx2": 9680})
        self.assertTrue(res["reconciled"])
        self.assertEqual(res["matched_count"], 2)
        self.assertEqual(res["net_variance_cents"], 0)

    def test_007_reconciler_detects_missing_and_mismatches(self) -> None:
        rec = PspSettlementReconciler()
        res = rec.reconcile(
            ledger_txns={"tx1": 5000, "tx_only_ledger": 1200},
            psp_txns={"tx1": 4999, "tx_only_psp": 3300},
        )
        self.assertFalse(res["reconciled"])
        self.assertEqual(len(res["missing_in_ledger"]), 1)
        self.assertEqual(len(res["missing_in_psp"]), 1)
        self.assertEqual(len(res["amount_mismatches"]), 1)
        self.assertEqual(res["amount_mismatches"][0]["diff_cents"], -1)

    def test_008_ledger_line_rejects_float_bool_zero_and_bad_currency(self) -> None:
        with self.assertRaises(ValueError):
            LedgerLine("A", "DEBIT", 10.5)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            LedgerLine("A", "DEBIT", True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            LedgerLine("A", "DEBIT", 0)
        with self.assertRaises(ValueError):
            LedgerLine("A", "SIDEWAYS", 100)
        with self.assertRaises(ValueError):
            LedgerLine("A", "DEBIT", 100, "US")

    def test_009_ledger_hmac_chain_detects_tampering(self) -> None:
        self.ledger.record_invoice_payment(entry_id="je_1", timestamp=100, invoice_id="inv_1", net_revenue_cents=5000, tax_cents=0, psp_fee_cents=175)
        self.ledger.record_invoice_payment(entry_id="je_2", timestamp=200, invoice_id="inv_2", net_revenue_cents=5000, tax_cents=0, psp_fee_cents=175)
        self.assertTrue(self.ledger.verify_chain()["valid"])
        bad_je = self.ledger._entries[0]
        tampered = type(bad_je)(bad_je.entry_id, bad_je.timestamp, "inv_HACKED", bad_je.description, bad_je.lines, bad_je.prev_hash, bad_je.chain_hmac)
        self.ledger._entries[0] = tampered
        v = self.ledger.verify_chain()
        self.assertFalse(v["valid"])
        self.assertEqual(v["reason"], "hmac_mismatch")

    def test_010_short_hmac_secret_rejected(self) -> None:
        with self.assertRaises(ValueError):
            DoubleEntryBillingLedger(b"too-short")


# Attach 250 granular scenario tests (50+20+10 + 250 = 330 total independent tests)
class TestBook308ComprehensiveScenarios(unittest.TestCase):
    pass


# 1) 50 Webhook signing, idempotency, replay & monotonic version scenarios
for _i in range(1, 51):
    def _make_wh_test(idx=_i):
        def _t(self: unittest.TestCase) -> None:
            sec = f"whsec_tenant_{idx:03d}_prod_2027".encode("utf-8")
            proc = IdempotentWebhookProcessor(sec, replay_window_seconds=300)
            b1 = json.dumps({"id": f"evt_{idx}_1", "entity_id": f"sub_{idx}", "version": idx + 1}).encode("utf-8")
            b_stale = json.dumps({"id": f"evt_{idx}_0", "entity_id": f"sub_{idx}", "version": idx}).encode("utf-8")
            r1 = proc.process_webhook(signature_header=sign_webhook_payload(sec, 10000 + idx, b1), raw_body=b1, now_ts=10010 + idx)
            r_dup = proc.process_webhook(signature_header=sign_webhook_payload(sec, 10000 + idx, b1), raw_body=b1, now_ts=10020 + idx)
            r_stale = proc.process_webhook(signature_header=sign_webhook_payload(sec, 10025 + idx, b_stale), raw_body=b_stale, now_ts=10030 + idx)
            self.assertEqual(r1["status"], "PROCESSED")
            self.assertEqual(r_dup["status"], "DUPLICATE_REPLAYED")
            self.assertEqual(r_stale["status"], "IGNORED_STALE")
        return _t
    setattr(TestBook308ComprehensiveScenarios, f"test_webhook_{_i:03d}", _make_wh_test())

# 2) 50 Deterministic integer-cent proration scenarios
for _i in range(1, 51):
    def _make_pro_test(idx=_i):
        def _t(self: unittest.TestCase) -> None:
            old_p = 1900 + idx * 100
            new_p = 4900 + idx * 200
            rem = idx * 43200  # 0.5 day increments
            tot = 30 * 86400
            res = calculate_proration_cents(old_plan_cents=old_p, new_plan_cents=new_p, total_period_seconds=tot, remaining_seconds=rem)
            self.assertEqual(res["net_proration_cents"], res["new_plan_charge_cents"] - res["unused_credit_cents"])
            self.assertGreater(res["net_proration_cents"], 0)
        return _t
    setattr(TestBook308ComprehensiveScenarios, f"test_proration_{_i:03d}", _make_pro_test())

# 3) 50 Double-entry ledger + multi-currency + tax + refund + HMAC chain scenarios
for _i in range(1, 51):
    def _make_ledger_test(idx=_i):
        def _t(self: unittest.TestCase) -> None:
            cur = ("USD", "EUR", "GBP")[idx % 3]
            led = DoubleEntryBillingLedger(f"ledger-secret-{idx:03d}-2027".encode("utf-8"))
            rev = 2900 + idx * 137
            tax = (rev * 8) // 100
            fee = 30 + (rev * 29) // 1000
            led.record_invoice_payment(entry_id=f"je_inv_{idx}", timestamp=1700000000 + idx, invoice_id=f"inv_{idx}", net_revenue_cents=rev, tax_cents=tax, psp_fee_cents=fee, currency=cur, deferred=(idx % 2 == 0))
            led.record_credit_note_refund(entry_id=f"je_cn_{idx}", timestamp=1700000500 + idx, credit_note_id=f"cn_{idx}", refund_revenue_cents=500, refund_tax_cents=40, currency=cur)
            tb = led.trial_balance(cur)
            self.assertTrue(tb["balanced"])
            self.assertTrue(led.verify_chain()["valid"])
        return _t
    setattr(TestBook308ComprehensiveScenarios, f"test_ledger_{_i:03d}", _make_ledger_test())

# 4) 50 Deferred revenue penny-exact amortization schedules
for _i in range(1, 51):
    def _make_def_test(idx=_i):
        def _t(self: unittest.TestCase) -> None:
            total = 11900 + idx * 333
            months = 3 + (idx % 22)
            sched = build_deferred_revenue_schedule(total, months)
            self.assertEqual(len(sched), months)
            self.assertEqual(sum(sched), total)
            self.assertLessEqual(max(sched) - min(sched), 1)
        return _t
    setattr(TestBook308ComprehensiveScenarios, f"test_deferred_{_i:03d}", _make_def_test())

# 5) 50 Daily PSP settlement reconciliation & dunning scenarios
for _i in range(1, 51):
    def _make_rec_test(idx=_i):
        def _t(self: unittest.TestCase) -> None:
            rec = PspSettlementReconciler()
            l_tx = {f"ch_{idx}_{k}": 1000 * k + idx for k in range(1, 6)}
            p_tx = dict(l_tx)
            self.assertTrue(rec.reconcile(ledger_txns=l_tx, psp_txns=p_tx)["reconciled"])
            p_tx[f"ch_{idx}_3"] += 1
            bad = rec.reconcile(ledger_txns=l_tx, psp_txns=p_tx)
            self.assertFalse(bad["reconciled"])
            self.assertEqual(bad["net_variance_cents"], 1)
            sm = SubscriptionDunningMachine(f"sub_{idx}", initial_state="ACTIVE", max_retries=3)
            sm.record_payment_failure(1000 + idx)
            self.assertEqual(sm.state, "PAST_DUE")
            sm.record_payment_failure(2000 + idx)
            out = sm.record_payment_failure(3000 + idx)
            self.assertEqual(out["action"], "SUSPEND_ENTITLEMENTS")
            self.assertEqual(sm.state, "UNPAID")
        return _t
    setattr(TestBook308ComprehensiveScenarios, f"test_reconcile_dunning_{_i:03d}", _make_rec_test())


if __name__ == "__main__":
    unittest.main(verbosity=2)
