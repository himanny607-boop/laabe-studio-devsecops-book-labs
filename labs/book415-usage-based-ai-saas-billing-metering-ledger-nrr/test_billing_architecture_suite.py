#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 415 Usage-Based AI & SaaS Billing Architecture."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from billing_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    BillingAttestationLedger,
    BillingDriftMonitor,
    BillingReleaseGate,
    BillingSecurityError,
    build_healthy_telemetry,
    contains_sensitive_billing_secret,
)
from billing_metering_nrr_engine import (
    DoubleEntryBillingLedger,
    NrrCohortExpansionCalculator,
    TokenMeteringAggregator,
)
from billing_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_billing_policy,
    build_hardened_billing_policy,
    clone_and_mutate,
    export_billing_sarif,
)


class TestBillingPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_billing_policy(build_hardened_billing_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("BILL003")
        sarif = export_billing_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "BILL003")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_billing_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestBillingPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_billing_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_billing_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestBillingPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestBillingMeteringLedgerAndNrrEngines(unittest.TestCase):
    def test_idempotent_metering_deduplicates_events(self) -> None:
        events = [
            {"event_id": "evt-001", "units": 12000},
            {"event_id": "evt-001", "units": 12000},
            {"event_id": "evt-002", "units": 8000},
        ]
        rep = TokenMeteringAggregator().aggregate(events, unit_price_micro_cents=50)
        self.assertEqual(rep["unique_events"], 2)
        self.assertEqual(rep["duplicate_events_dropped"], 1)
        self.assertEqual(rep["accepted_units"], 20000)
        self.assertEqual(rep["billable_cents"], 1000)

    def test_metering_invalid_inputs_raise(self) -> None:
        with self.assertRaises(ValueError):
            TokenMeteringAggregator().aggregate([], unit_price_micro_cents=10)

    def test_double_entry_ledger_balances_to_zero_diff(self) -> None:
        ledger = DoubleEntryBillingLedger()
        ledger.post_entry("inv-1001", "ar_enterprise", "usage_revenue", 125000)
        ledger.post_entry("inv-1002", "prepaid_credits", "usage_revenue", 48500)
        tb = ledger.trial_balance()
        self.assertTrue(tb["balanced"])
        self.assertEqual(tb["imbalance_cents"], 0)
        self.assertEqual(tb["total_debits_cents"], 173500)

    def test_nrr_cohort_calculator_evaluates_elite_health(self) -> None:
        res = NrrCohortExpansionCalculator().evaluate(
            starting_arr_usd=1_000_000.0,
            expansion_arr_usd=310_000.0,
            contraction_arr_usd=35_000.0,
            churned_arr_usd=30_000.0,
            ai_cogs_usd=280_000.0,
        )
        self.assertTrue(res["elite_saas_health"])
        self.assertGreaterEqual(res["nrr_pct"], 120.0)
        self.assertGreaterEqual(res["ai_gross_margin_pct"], 70.0)


for _units in (1000, 15000, 80000):
    for _price in (10, 25, 50, 100, 250):
        def _mk_meter(units: int = _units, price: int = _price):
            def _t(self: unittest.TestCase) -> None:
                rep = TokenMeteringAggregator().aggregate(
                    [{"event_id": "a", "units": units}, {"event_id": "a", "units": units}],
                    unit_price_micro_cents=price,
                )
                self.assertEqual(rep["accepted_units"], units)
                self.assertEqual(rep["duplicate_events_dropped"], 1)
            return _t
        setattr(TestBillingMeteringLedgerAndNrrEngines, f"test_meter_{_units}_{_price}", _mk_meter())


class TestBillingLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = BillingAttestationLedger("super-secret-billing-hmac-2027")
        ledger.append("billing-eng", "publish_pricebook", {"version": "2027.02", "sha256": "abc123"})
        ledger.append("revops", "close_month", {"leakage_pct": 0.03})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["version"] = "tampered"
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_stripe_and_webhook_secrets(self) -> None:
        ledger = BillingAttestationLedger("super-secret-billing-hmac-2027")
        with self.assertRaises(BillingSecurityError):
            ledger.append("billing-eng", "bad", {"stripe": "sk_" + "live_51AbcDefGhIjKlMnOpQrStUv"})
        self.assertTrue(contains_sensitive_billing_secret("whsec_" + "99887766554433221100"))

    def test_healthy_gate_approves(self) -> None:
        res = BillingReleaseGate().evaluate(build_hardened_billing_policy(), self.healthy_tel, 97.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_integrity_score_blocks_gate(self) -> None:
        res = BillingReleaseGate().evaluate(build_hardened_billing_policy(), self.healthy_tel, 72.0)
        self.assertFalse(res["approved"])
        self.assertIn("INTEGRITY_SCORE_BELOW_85", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = BillingDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestBillingLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [100_000.0, 320_000.0], DRIFT_PAIRS), 427))
for _idx, (_rid, _exp, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, exp: float = _exp, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_billing_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            nrr = NrrCohortExpansionCalculator().evaluate(1_000_000.0, exp, 20_000.0, 20_000.0, 260_000.0)
            score = 96.0 if nrr["elite_saas_health"] else 75.0
            gate = BillingReleaseGate().evaluate(p, tel, score)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestBillingLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_e{int(_exp)}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
