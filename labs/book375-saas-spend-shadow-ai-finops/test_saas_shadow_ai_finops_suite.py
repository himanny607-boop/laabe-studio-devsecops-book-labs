#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 375 Companion Lab (Lab #140) — 625 Offline Unit Test Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy
from typing import Any, Callable, Dict

from saas_finops_attestation_ledger_and_gate import (
    SaaSFinOpsAttestationLedger,
    SaaSFinOpsDriftMonitor,
    SaaSFinOpsReleaseGate,
    SaaSFinOpsSecurityError,
    contains_sensitive_saas_secret,
)
from saas_license_and_shadow_ai_engine import (
    SaaSBudgetViolationError,
    SaaSSpendRecoveryCalculator,
    SeatAssignment,
    SeatUtilizationReclaimer,
    ShadowAiDiscoveryClassifier,
)
from saas_shadow_ai_policy_auditor import (
    RULE_CATALOG,
    audit_saas_finops_policy,
    build_hardened_saas_finops_policy,
)

RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "SFIN001": lambda p: p["identity_and_licenses"].__setitem__("require_sso_enforcement_all_saas", False),
    "SFIN002": lambda p: p["identity_and_licenses"].__setitem__("scim_deprovision_sla_hours", 120),
    "SFIN003": lambda p: p["identity_and_licenses"].__setitem__("dormant_seat_reclaim_days", 90),
    "SFIN004": lambda p: p["identity_and_licenses"].__setitem__("block_unreviewed_auto_renewals", False),
    "SFIN005": lambda p: p["identity_and_licenses"].__setitem__("tier_rightsizing_enabled", False),
    "SFIN006": lambda p: p["shadow_ai_governance"].__setitem__("block_unapproved_shadow_ai_spend", False),
    "SFIN007": lambda p: p["shadow_ai_governance"].__setitem__("central_ai_gateway_required", False),
    "SFIN008": lambda p: p["shadow_ai_governance"].__setitem__("max_ai_copilot_seats_per_user", 4),
    "SFIN009": lambda p: p["shadow_ai_governance"].__setitem__("oauth_app_allowlist_enforced", False),
    "SFIN010": lambda p: p["shadow_ai_governance"].__setitem__("cost_center_owner_tags_required", False),
    "SFIN011": lambda p: p["security_and_procurement"].__setitem__("dlp_shadow_ai_egress_guard_enabled", False),
    "SFIN012": lambda p: p["security_and_procurement"].__setitem__("virtual_card_spend_caps_enabled", False),
    "SFIN013": lambda p: p["security_and_procurement"].__setitem__("max_tools_per_category", 6),
    "SFIN014": lambda p: p["security_and_procurement"].__setitem__("monthly_addon_audit_enabled", False),
    "SFIN015": lambda p: p["security_and_procurement"].__setitem__("ai_vendor_soc2_review_required", False),
    "SFIN016": lambda p: p["finops_controls"].__setitem__("min_utilization_before_expansion_pct", 40),
    "SFIN017": lambda p: p["finops_controls"].__setitem__("shadow_ai_spend_circuit_breaker", False),
    "SFIN018": lambda p: p["finops_controls"].__setitem__("renewal_and_budget_alert_pct", 98),
}

DRIFT_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "dormant_seat_pct": lambda t: t.__setitem__("dormant_seat_pct", 24.5),
    "unapproved_shadow_ai_apps": lambda t: t.__setitem__("unapproved_shadow_ai_apps", 7),
    "orphan_offboarded_accounts": lambda t: t.__setitem__("orphan_offboarded_accounts", 4),
    "duplicate_ai_copilot_pct": lambda t: t.__setitem__("duplicate_ai_copilot_pct", 18.0),
    "untagged_saas_spend_pct": lambda t: t.__setitem__("untagged_saas_spend_pct", 14.0),
    "dlp_shadow_ai_incidents": lambda t: t.__setitem__("dlp_shadow_ai_incidents", 2),
    "monthly_saas_burn_pace_pct": lambda t: t.__setitem__("monthly_saas_burn_pace_pct", 129.0),
}


class TestSaaSPolicyBaseline(unittest.TestCase):
    def test_hardened_baseline_passes_100(self) -> None:
        rep = audit_saas_finops_policy(build_hardened_saas_finops_policy())
        self.assertTrue(rep["passed"])
        self.assertFalse(rep["blocking_failed"])
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["total_rules"], 18)
        self.assertEqual(rep["sarif"]["version"], "2.1.0")
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 0)

    def test_empty_policy_fails_all_18(self) -> None:
        rep = audit_saas_finops_policy({})
        self.assertFalse(rep["passed"])
        self.assertTrue(rep["blocking_failed"])
        self.assertEqual(rep["failed_rules"], 18)
        self.assertEqual(rep["score"], 0)


class TestSaaSRuleSingleAndPairwise(unittest.TestCase):
    pass


for _rid, _mut in RULE_MUTATIONS.items():
    def _mk_single(rid: str = _rid, mut: Callable[[Dict[str, Any]], None] = _mut):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_saas_finops_policy()
            mut(p)
            rep = audit_saas_finops_policy(p)
            self.assertFalse(rep["passed"])
            self.assertIn(rid, [f["rule_id"] for f in rep["findings"]])
            self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 1)
        return _t
    setattr(TestSaaSRuleSingleAndPairwise, f"test_single_{_rid}", _mk_single())

for _idx, (_r1, _r2) in enumerate(itertools.combinations(sorted(RULE_MUTATIONS.keys()), 2), start=1):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_saas_finops_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            rep = audit_saas_finops_policy(p)
            self.assertEqual(rep["failed_rules"], 2)
            self.assertEqual({f["rule_id"] for f in rep["findings"]}, {r1, r2})
        return _t
    setattr(TestSaaSRuleSingleAndPairwise, f"test_pair_{_idx:03d}_{_r1}_{_r2}", _mk_pair())


class TestReclamationDiscoveryAndSpendRecovery(unittest.TestCase):
    def test_seat_reclaimer_detects_orphans_dormant_and_duplicate_copilots(self) -> None:
        seats = [
            SeatAssignment("alice@acme.io", "Figma", 45.0, 2, True, False, False),
            SeatAssignment("bob@acme.io", "Figma", 45.0, 48, True, False, False),
            SeatAssignment("carol@acme.io", "Notion", 20.0, 5, False, False, False),
            SeatAssignment("alice@acme.io", "CopilotA", 39.0, 1, True, True, False),
            SeatAssignment("alice@acme.io", "CopilotB", 20.0, 1, True, True, False),
            SeatAssignment("dan@acme.io", "BI-Pro", 60.0, 3, True, False, True),
        ]
        reclaimer = SeatUtilizationReclaimer(dormant_days_limit=30)
        with self.assertRaises(SaaSBudgetViolationError):
            reclaimer.analyze_seats(seats, strict=True)
        rep = reclaimer.analyze_seats(seats, strict=False)
        self.assertEqual(rep["reclaim_count"], 3)
        self.assertEqual(rep["downgrade_count"], 1)
        self.assertEqual(rep["duplicate_ai_waste_usd"], 20.0)
        self.assertGreaterEqual(rep["monthly_recoverable_usd"], 120.0)

    def test_shadow_ai_classifier_flags_unvetted_apps(self) -> None:
        clf = ShadowAiDiscoveryClassifier()
        self.assertEqual(clf.classify_app("corporate-ai-gateway", True, True, True)["action"], "ALLOW")
        self.assertEqual(clf.classify_app("unvetted-pdf-chat", False, False, False)["verdict"], "SHADOW_AI_HIGH_RISK")
        self.assertEqual(clf.classify_app("custom-scribe", False, True, True)["verdict"], "UNMANAGED_OAUTH_APP")

    def test_spend_recovery_calculator_hits_30pct_plus(self) -> None:
        rep = SaaSSpendRecoveryCalculator().evaluate_recovery(
            total_employees=400, monthly_saas_spend_usd=90_000.0, monthly_shadow_ai_spend_usd=18_000.0
        )
        self.assertGreaterEqual(rep["recovery_pct"], 30.0)
        self.assertGreater(rep["annual_savings_usd"], 400_000.0)


for _idx, (_emp, _saas, _ai) in enumerate(
    [(100, 20_000.0, 4_000.0), (250, 55_000.0, 10_000.0), (500, 110_000.0, 22_000.0), (1000, 240_000.0, 45_000.0),
     (1500, 360_000.0, 75_000.0), (2500, 620_000.0, 120_000.0), (5000, 1_200_000.0, 250_000.0), (10000, 2_500_000.0, 500_000.0)],
    start=1,
):
    def _mk_rec(e: int = _emp, s: float = _saas, a: float = _ai):
        def _t(self: unittest.TestCase) -> None:
            rep = SaaSSpendRecoveryCalculator().evaluate_recovery(e, s, a)
            self.assertGreaterEqual(rep["recovery_pct"], 30.0)
            self.assertLess(rep["spend_per_employee_after_usd"], rep["spend_per_employee_before_usd"])
        return _t
    setattr(TestReclamationDiscoveryAndSpendRecovery, f"test_recovery_scale_matrix_{_idx:02d}", _mk_rec())


class TestSaaSAttestationDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = {
            "dormant_seat_pct": 2.0,
            "unapproved_shadow_ai_apps": 0,
            "orphan_offboarded_accounts": 0,
            "duplicate_ai_copilot_pct": 0.5,
            "untagged_saas_spend_pct": 0.8,
            "dlp_shadow_ai_incidents": 0,
            "monthly_saas_burn_pace_pct": 88.0,
        }

    def test_attestation_chain_and_secret_blocker(self) -> None:
        led = SaaSFinOpsAttestationLedger("saas_shadow_ai_hmac_secret_2027")
        led.append("finops-bot", "reclaim_dormant", {"seats": 42})
        led.append("gate", "verify", {"version": "v2.39.0"})
        self.assertTrue(led.verify_chain())
        with self.assertRaises(SaaSFinOpsSecurityError):
            led.append("bad-bot", "leak", {"key": "sk_proj_abcdef1234567890_xyz"})
        self.assertTrue(contains_sensitive_saas_secret("vcard_sec_1234567890abcdef"))

    def test_healthy_gate_approves(self) -> None:
        res = SaaSFinOpsReleaseGate().evaluate(build_hardened_saas_finops_policy(), self.healthy_tel, 35.8)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = SaaSFinOpsDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestSaaSAttestationDriftAndGate, f"test_single_drift_{_s}", _mk_drift())

ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [200, 1000], DRIFT_PAIRS), 420))
# 2 + 18 + 153 + 3 + 8 + 2 + 7 + 420 + 12 = 625 tests
for _idx, (_rid, _emp, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, emp: int = _emp, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_saas_finops_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            calc = SaaSSpendRecoveryCalculator().evaluate_recovery(emp, 80_000.0, 15_000.0)
            gate = SaaSFinOpsReleaseGate().evaluate(p, tel, calc["recovery_pct"])
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(sa, gate["blocking_reasons"])
            self.assertIn(sb, gate["blocking_reasons"])
        return _t
    setattr(TestSaaSAttestationDriftAndGate, f"test_integrated_saas_gate_stress_{_idx:03d}", _mk_stress())

for _idx, _rid in enumerate(ERROR_RULES + ["SFIN001", "SFIN006"], start=1):
    def _mk_low_rec(rid: str = _rid):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_saas_finops_policy()
            RULE_MUTATIONS[rid](p)
            gate = SaaSFinOpsReleaseGate().evaluate(p, self.healthy_tel, 14.0)
            self.assertFalse(gate["approved"])
            self.assertIn("recovery_pct_below_25", gate["blocking_reasons"])
            self.assertIn(rid, gate["blocking_reasons"])
        return _t
    setattr(TestSaaSAttestationDriftAndGate, f"test_low_recovery_gate_blocks_{_idx:02d}", _mk_low_rec())


if __name__ == "__main__":
    unittest.main()
