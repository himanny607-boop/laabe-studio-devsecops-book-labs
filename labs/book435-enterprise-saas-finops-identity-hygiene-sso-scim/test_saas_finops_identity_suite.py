#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 435 Enterprise SaaS FinOps & Identity Hygiene."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from saas_finops_identity_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_saas_identity_policy,
    build_hardened_saas_identity_policy,
    clone_and_mutate,
    export_saas_identity_sarif,
)
from saas_identity_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    SaasFinOpsAttestationLedger,
    SaasFinOpsReleaseGate,
    SaasIdentityDriftMonitor,
    SaasIdentitySecurityError,
    build_healthy_telemetry,
    contains_sensitive_saas_secret,
)
from scim_license_reclamation_engine import (
    SaasChargebackAndRenewalLedger,
    SaasSeatUtilizationAndReclamationEngine,
    ShadowItAndOauthRiskScorer,
)


class TestSaasIdentityPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_saas_identity_policy(build_hardened_saas_identity_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("SFID002")
        sarif = export_saas_identity_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "SFID002")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_saas_identity_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestSaasIdentityPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_saas_identity_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_saas_identity_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestSaasIdentityPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestScimReclamationAndChargeback(unittest.TestCase):
    def test_reclamation_engine_computes_savings(self) -> None:
        apps = [
            {"app_name": "figma-ent", "purchased_seats": 200, "active_seats": 135, "reclaimable_seats": 55, "unit_annual_usd": 540.0, "downgrade_savings_ratio": 0.10},
            {"app_name": "slack-grid", "purchased_seats": 500, "active_seats": 410, "reclaimable_seats": 70, "unit_annual_usd": 180.0, "downgrade_savings_ratio": 0.05},
        ]
        rep = SaasSeatUtilizationAndReclamationEngine().evaluate_reclamation(apps)
        self.assertTrue(rep["reclamation_target_met"])
        self.assertGreaterEqual(rep["savings_pct"], 20.0)
        self.assertEqual(rep["underutilized_apps"], [])

    def test_reclamation_engine_rejects_empty_inputs(self) -> None:
        with self.assertRaises(ValueError):
            SaasSeatUtilizationAndReclamationEngine().evaluate_reclamation([])

    def test_shadow_it_and_oauth_risk_scorer(self) -> None:
        integrations = [
            {"app_name": "okta-salesforce", "sso_enabled": True, "scim_enabled": True, "deprovision_lag_min": 5, "unreviewed_broad_oauth": False},
            {"app_name": "rogue-ai-notetaker", "sso_enabled": False, "scim_enabled": False, "deprovision_lag_min": 999, "unreviewed_broad_oauth": True},
        ]
        rep = ShadowItAndOauthRiskScorer().evaluate_identity_hygiene(integrations)
        self.assertFalse(rep["hygiene_compliant"])
        self.assertEqual(rep["flagged_apps"], ["rogue-ai-notetaker"])

    def test_micro_cent_chargeback_zero_imbalance(self) -> None:
        depts = [
            {"department": "engineering", "seats": 142.0},
            {"department": "sales", "seats": 88.5},
            {"department": "operations", "seats": 41.5},
        ]
        res = SaasChargebackAndRenewalLedger().reconcile_spend(184250.33, depts)
        self.assertTrue(res["reconciled"])
        self.assertEqual(res["imbalance_micro_cents"], 0)
        self.assertEqual(res["allocated_micro_cents"], res["total_micro_cents"])


for _reclaim in (25, 35, 45):
    for _cnt in (1, 2, 3, 4, 5):
        def _mk_app(reclaim: int = _reclaim, cnt: int = _cnt):
            def _t(self: unittest.TestCase) -> None:
                apps = [
                    {
                        "app_name": f"saas-app-{i}",
                        "purchased_seats": 100,
                        "active_seats": 100 - reclaim,
                        "reclaimable_seats": reclaim,
                        "unit_annual_usd": 360.0 + i * 60.0,
                        "downgrade_savings_ratio": 0.08,
                    }
                    for i in range(cnt)
                ]
                rep = SaasSeatUtilizationAndReclamationEngine().evaluate_reclamation(apps)
                self.assertEqual(rep["apps_evaluated"], cnt)
                self.assertTrue(rep["reclamation_target_met"])
            return _t
        setattr(TestScimReclamationAndChargeback, f"test_reclaim_{_reclaim}_cnt_{_cnt}", _mk_app())


class TestSaasLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = SaasFinOpsAttestationLedger("super-secret-saas-finops-hmac-key-2027")
        ledger.append("scim-bot", "reclaim_dormant_seats", {"app": "figma", "seats_reclaimed": 55})
        ledger.append("iam-admin", "enforce_sso_policy", {"sso_pct": 100.0, "scim_min": 6})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["seats_reclaimed"] = 0
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_slack_bot_token_and_ssn(self) -> None:
        ledger = SaasFinOpsAttestationLedger("super-secret-saas-finops-hmac-key-2027")
        with self.assertRaises(SaasIdentitySecurityError):
            ledger.append("scim-bot", "bad", {"token": "xoxb" + "-1234567890-" + "AbCdEfGhIjKlMnOp"})
        self.assertTrue(contains_sensitive_saas_secret("123-45-6789"))

    def test_healthy_gate_approves(self) -> None:
        res = SaasFinOpsReleaseGate().evaluate(build_hardened_saas_identity_policy(), self.healthy_tel, 32.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_savings_blocks_gate(self) -> None:
        res = SaasFinOpsReleaseGate().evaluate(build_hardened_saas_identity_policy(), self.healthy_tel, 8.0)
        self.assertFalse(res["approved"])
        self.assertIn("SAVINGS_PCT_BELOW_20", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = SaasIdentityDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestSaasLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [35, 5], DRIFT_PAIRS), 427))
for _idx, (_rid, _reclaim, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, reclaim: int = _reclaim, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_saas_identity_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            sav = SaasSeatUtilizationAndReclamationEngine().evaluate_reclamation(
                [{"app_name": "saas-core", "purchased_seats": 100, "active_seats": 100 - reclaim, "reclaimable_seats": reclaim, "unit_annual_usd": 480.0, "downgrade_savings_ratio": 0.05}]
            )["savings_pct"]
            gate = SaasFinOpsReleaseGate().evaluate(p, tel, sav)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestSaasLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_r{_reclaim}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
