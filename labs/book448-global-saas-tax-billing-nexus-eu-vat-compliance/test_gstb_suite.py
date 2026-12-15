#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 448 Global SaaS Tax & Billing Engineering."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from gstb_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    GstbAttestationLedger,
    GstbDriftMonitor,
    GstbReleaseGate,
    GstbSecurityError,
    build_healthy_telemetry,
    contains_sensitive_gstb_pii,
)
from nexus_vat_and_billing_engine import (
    EuVatMossReverseChargeValidator,
    IntegerMicroCentTaxAndBillingLedger,
    UsEconomicNexusThresholdEngine,
)
from saas_tax_billing_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_gstb_policy,
    build_hardened_gstb_policy,
    clone_and_mutate,
    export_gstb_sarif,
)


class TestGstbPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_gstb_policy(build_hardened_gstb_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("GSTB002")
        sarif = export_gstb_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "GSTB002")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_gstb_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestGstbPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_gstb_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_gstb_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestGstbPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestNexusEuVatAndMicroCentBilling(unittest.TestCase):
    def test_us_economic_nexus_tracker_detects_approaching_and_breached(self) -> None:
        states = [
            {"state": "CA", "rolling_12m_sales_usd": 145000.0, "rolling_12m_txns": 310, "sales_threshold_usd": 500000.0, "txn_threshold": 0, "tax_registered": False},
            {"state": "NY", "rolling_12m_sales_usd": 550000.0, "rolling_12m_txns": 120, "sales_threshold_usd": 500000.0, "txn_threshold": 100, "tax_registered": True},
            {"state": "TX", "rolling_12m_sales_usd": 420000.0, "rolling_12m_txns": 45, "sales_threshold_usd": 500000.0, "txn_threshold": 0, "tax_registered": False},
        ]
        rep = UsEconomicNexusThresholdEngine().evaluate_states(states)
        self.assertTrue(rep["nexus_compliant"])
        self.assertIn("NY", rep["compliant_registered_states"])
        self.assertIn("TX", rep["approaching_states"])

    def test_us_nexus_flags_unregistered_breached_state(self) -> None:
        states = [
            {"state": "WA", "rolling_12m_sales_usd": 120000.0, "rolling_12m_txns": 250, "sales_threshold_usd": 100000.0, "txn_threshold": 200, "tax_registered": False},
        ]
        rep = UsEconomicNexusThresholdEngine().evaluate_states(states)
        self.assertFalse(rep["nexus_compliant"])
        self.assertEqual(rep["breached_unregistered_states"], ["WA"])

    def test_eu_vat_oss_and_b2b_reverse_charge_validator(self) -> None:
        invoices = [
            {"invoice_id": "INV-1001", "sequence_num": 1001, "country": "FR", "is_b2b": False, "vat_id": "", "vies_valid": False, "location_proofs": ["FR", "FR", "DE"], "applied_vat_rate_pct": 20.0},
            {"invoice_id": "INV-1002", "sequence_num": 1002, "country": "DE", "is_b2b": True, "vat_id": "DE123456789", "vies_valid": True, "location_proofs": ["DE", "DE"], "applied_vat_rate_pct": 0.0},
        ]
        rep = EuVatMossReverseChargeValidator().evaluate_invoices(invoices)
        self.assertTrue(rep["eu_vat_compliant"])
        self.assertEqual(rep["b2c_oss_taxed"], 1)
        self.assertEqual(rep["b2b_reverse_charged"], 1)

    def test_micro_cent_tax_settlement_zero_imbalance(self) -> None:
        splits = [
            {"jurisdiction": "CA-STATE", "share_weight": 6.0},
            {"jurisdiction": "CA-COUNTY", "share_weight": 1.25},
            {"jurisdiction": "CA-DISTRICT", "share_weight": 1.0},
        ]
        res = IntegerMicroCentTaxAndBillingLedger().reconcile_tax_settlement(499.00, 8.25, splits)
        self.assertTrue(res["reconciled"])
        self.assertEqual(res["imbalance_micro_cents"], 0)
        self.assertEqual(res["allocated_tax_micro_cents"], res["tax_micro_cents"])


for _country, _rate in (("DE", 19.0), ("FR", 20.0), ("ES", 21.0)):
    for _cnt in (1, 2, 3, 4, 5):
        def _mk_vat(country: str = _country, rate: float = _rate, cnt: int = _cnt):
            def _t(self: unittest.TestCase) -> None:
                invs = [
                    {
                        "invoice_id": f"INV-{country}-{i}",
                        "sequence_num": 2000 + i,
                        "country": country,
                        "is_b2b": False,
                        "vat_id": "",
                        "vies_valid": False,
                        "location_proofs": [country, country],
                        "applied_vat_rate_pct": rate,
                    }
                    for i in range(cnt)
                ]
                rep = EuVatMossReverseChargeValidator().evaluate_invoices(invs)
                self.assertEqual(rep["invoices_evaluated"], cnt)
                self.assertTrue(rep["eu_vat_compliant"])
            return _t
        setattr(TestNexusEuVatAndMicroCentBilling, f"test_eu_vat_{_country}_cnt_{_cnt}", _mk_vat())


class TestGstbLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = GstbAttestationLedger("super-secret-gstb-saas-tax-ledger-key-2027")
        ledger.append("tax-engine", "file_eu_oss_q4", {"country_count": 27, "imbalance_mc": 0})
        ledger.append("billing-worker", "register_nexus_state", {"state": "WA"})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["country_count"] = 99
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_stripe_keys_and_ssn(self) -> None:
        ledger = GstbAttestationLedger("super-secret-gstb-saas-tax-ledger-key-2027")
        with self.assertRaises(GstbSecurityError):
            ledger.append("billing-bot", "bad", {"key": "whsec_AbCdEf0123456789GhIj"})
        self.assertTrue(contains_sensitive_gstb_pii("ssn: 123-45-6789"))

    def test_healthy_gate_approves(self) -> None:
        res = GstbReleaseGate().evaluate(build_hardened_gstb_policy(), self.healthy_tel, 0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_nonzero_imbalance_blocks_gate(self) -> None:
        res = GstbReleaseGate().evaluate(build_hardened_gstb_policy(), self.healthy_tel, 15)
        self.assertFalse(res["approved"])
        self.assertIn("TAX_LEDGER_NONZERO_IMBALANCE", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = GstbDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestGstbLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [0, 25], DRIFT_PAIRS), 427))
for _idx, (_rid, _imb, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, imb: int = _imb, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_gstb_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            gate = GstbReleaseGate().evaluate(p, tel, imb)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestGstbLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_imb{_imb}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
