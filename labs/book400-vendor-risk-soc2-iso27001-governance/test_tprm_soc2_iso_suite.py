#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 400 🏆 400th Milestone Companion Lab (Lab #153) — 630 Offline Unit Test Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy
from typing import Any, Callable, Dict

from tprm_attestation_ledger_and_gate import (
    TprmAttestationLedger,
    TprmContinuousDriftMonitor,
    TprmGovernanceReleaseGate,
    TprmGovernanceSecurityError,
    contains_sensitive_tprm_secret,
)
from tprm_soc2_iso27001_policy_auditor import (
    RULE_CATALOG,
    audit_tprm_governance_policy,
    build_hardened_tprm_governance_policy,
)
from tprm_soc2_iso_governance_engine import (
    Soc2IsoControlMapper,
    SubprocessorExitAndSlaSimulator,
    UnsafeVendorGovernanceError,
    VendorPortfolioRiskScorer,
    VendorRiskProfile,
)

RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "TPRM001": lambda p: p["vendor_onboarding_and_contracts"].__setitem__("vendor_risk_tiering_required", False),
    "TPRM002": lambda p: p["vendor_onboarding_and_contracts"].__setitem__("soc2_or_iso27001_cert_valid", False),
    "TPRM003": lambda p: p["vendor_onboarding_and_contracts"].__setitem__("dpa_and_scc_verified", False),
    "TPRM004": lambda p: p["vendor_onboarding_and_contracts"].__setitem__("vendor_breach_sla_hours_max", 72),
    "TPRM005": lambda p: p["vendor_onboarding_and_contracts"].__setitem__("max_vendor_concentration_pct", 65.0),
    "TPRM006": lambda p: p["access_and_security_controls"].__setitem__("vendor_access_revocation_hours_max", 48.0),
    "TPRM007": lambda p: p["vendor_onboarding_and_contracts"].__setitem__("subprocessor_notice_days_max", 180),
    "TPRM008": lambda p: p["continuous_evidence_and_audit"].__setitem__("continuous_evidence_freshness_hours", 168),
    "TPRM009": lambda p: p["access_and_security_controls"].__setitem__("vendor_critical_cve_sla_days", 60),
    "TPRM010": lambda p: p["vendor_onboarding_and_contracts"].__setitem__("tier0_exit_plan_tested", False),
    "TPRM011": lambda p: p["access_and_security_controls"].__setitem__("shadow_vendor_drift_pct_max", 25.0),
    "TPRM012": lambda p: p["continuous_evidence_and_audit"].__setitem__("worm_evidence_retention_days_min", 30),
    "TPRM013": lambda p: p["access_and_security_controls"].__setitem__("ai_vendor_zero_retention_enforced", False),
    "TPRM014": lambda p: p["access_and_security_controls"].__setitem__("access_recert_days_max", 365),
    "TPRM015": lambda p: p["continuous_evidence_and_audit"].__setitem__("residual_risk_reduction_min_pct", 35.0),
    "TPRM016": lambda p: p["access_and_security_controls"].__setitem__("byok_tls13_enforced", False),
    "TPRM017": lambda p: p["continuous_evidence_and_audit"].__setitem__("mandatory_vendor_registry_tags", False),
    "TPRM018": lambda p: p["continuous_evidence_and_audit"].__setitem__("vendor_tabletop_drill_days_max", 365),
}

DRIFT_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "evidence_staleness_hours": lambda t: t.__setitem__("evidence_staleness_hours", 96.0),
    "overdue_vendor_reviews": lambda t: t.__setitem__("overdue_vendor_reviews", 4.0),
    "critical_vendor_cve_age_days": lambda t: t.__setitem__("critical_vendor_cve_age_days", 38.0),
    "shadow_vendor_count": lambda t: t.__setitem__("shadow_vendor_count", 5.0),
    "vendor_concentration_pct": lambda t: t.__setitem__("vendor_concentration_pct", 55.0),
    "access_recert_compliance_pct": lambda t: t.__setitem__("access_recert_compliance_pct", 84.0),
    "breach_sla_violations": lambda t: t.__setitem__("breach_sla_violations", 2.0),
}


class TestTprmSoc2IsoAuditor(unittest.TestCase):
    def test_hardened_baseline_passes_all_18_rules_and_sarif(self) -> None:
        rep = audit_tprm_governance_policy(build_hardened_tprm_governance_policy())
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["score"], 100.0)
        self.assertEqual(rep["sarif"]["version"], "2.1.0")
        self.assertEqual(len(rep["sarif"]["runs"][0]["tool"]["driver"]["rules"]), 18)

    def test_empty_policy_triggers_all_18_rules(self) -> None:
        rep = audit_tprm_governance_policy({})
        self.assertFalse(rep["passed"])
        self.assertEqual(rep["error_count"] + rep["warning_count"], 18)


for _rid, _mut in RULE_MUTATIONS.items():
    def _mk_single(rid: str = _rid, mut: Callable[[Dict[str, Any]], None] = _mut):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_tprm_governance_policy()
            mut(p)
            rep = audit_tprm_governance_policy(p)
            self.assertFalse(rep["passed"])
            self.assertIn(rid, {f["rule_id"] for f in rep["findings"]})
        return _t
    setattr(TestTprmSoc2IsoAuditor, f"test_single_rule_{_rid}", _mk_single())

for _ra, _rb in itertools.combinations(sorted(RULE_MUTATIONS.keys()), 2):
    def _mk_pair(ra: str = _ra, rb: str = _rb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_tprm_governance_policy()
            RULE_MUTATIONS[ra](p)
            RULE_MUTATIONS[rb](p)
            rep = audit_tprm_governance_policy(p)
            ids = {f["rule_id"] for f in rep["findings"]}
            self.assertIn(ra, ids)
            self.assertIn(rb, ids)
        return _t
    setattr(TestTprmSoc2IsoAuditor, f"test_pair_{_ra}_{_rb}", _mk_pair())


class TestTprmGovernanceEngines(unittest.TestCase):
    def test_vendor_portfolio_scorer_healthy(self) -> None:
        vendors = [
            VendorRiskProfile("cloud-a", "Tier-0", 80.0, 82.0, 22.0),
            VendorRiskProfile("idp-b", "Tier-0", 70.0, 80.0, 18.0),
            VendorRiskProfile("llm-c", "Tier-1", 60.0, 85.0, 14.0),
        ]
        rep = VendorPortfolioRiskScorer().analyze(vendors, 30.0, 25.0, strict=True)
        self.assertLessEqual(rep["worst_residual_score"], 25.0)
        self.assertLessEqual(rep["max_concentration_pct"], 30.0)

    def test_vendor_portfolio_rejects_concentration_breach(self) -> None:
        vendors = [VendorRiskProfile("single-isp", "Tier-0", 85.0, 80.0, 62.0)]
        with self.assertRaises(UnsafeVendorGovernanceError):
            VendorPortfolioRiskScorer().analyze(vendors, 30.0, 25.0, strict=True)

    def test_soc2_iso_mapper_and_strict_guard(self) -> None:
        controls = set(Soc2IsoControlMapper.REQUIRED_MAPPINGS.keys())
        ok = Soc2IsoControlMapper().evaluate(controls, 8.0, strict=True)
        self.assertTrue(ok["audit_ready"])
        with self.assertRaises(UnsafeVendorGovernanceError):
            Soc2IsoControlMapper().evaluate({"SOC2_CC6.1_ACCESS"}, 8.0, strict=True)

    def test_exit_and_sla_simulator(self) -> None:
        rep = SubprocessorExitAndSlaSimulator().simulate([12.0, 18.0, 24.0], [True, True, True], 0)
        self.assertEqual(rep["sla_compliant"], 3)
        self.assertEqual(rep["governance_readiness_score_pct"], 100.0)


for _inh in (60.0, 75.0, 90.0):
    for _eff in (80.0, 85.0, 90.0):
        def _mk_v(inh: float = _inh, eff: float = _eff):
            def _t(self: unittest.TestCase) -> None:
                vendors = [VendorRiskProfile("v-1", "Tier-0", inh, eff, 20.0)]
                rep = VendorPortfolioRiskScorer().analyze(vendors, 30.0, 25.0, strict=True)
                self.assertLessEqual(rep["worst_residual_score"], 25.0)
            return _t
        setattr(TestTprmGovernanceEngines, f"test_vendor_grid_i{int(_inh)}_e{int(_eff)}", _mk_v())


class TestTprmAttestationDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = {
            "evidence_staleness_hours": 6.0,
            "overdue_vendor_reviews": 0.0,
            "critical_vendor_cve_age_days": 4.0,
            "shadow_vendor_count": 0.0,
            "vendor_concentration_pct": 21.0,
            "access_recert_compliance_pct": 99.5,
            "breach_sla_violations": 0.0,
        }

    def test_ledger_chain_verifies_and_detects_tamper(self) -> None:
        ledger = TprmAttestationLedger("super-secret-tprm-hmac-key-2027")
        ledger.append("grc-lead", "approve_soc2_pack", {"vendor": "stripe", "tier": "Tier-0"})
        ledger.append("sec-arch", "verify_exit_drill", {"vendor": "aws", "rto_min": 14})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["details"]["tier"] = "Tier-2"
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_raw_vendor_secrets(self) -> None:
        ledger = TprmAttestationLedger("super-secret-tprm-hmac-key-2027")
        with self.assertRaises(TprmGovernanceSecurityError):
            ledger.append("ops", "bad_cfg", {"tok": "vendor_api_secret_abc123456789"})
        self.assertTrue(contains_sensitive_tprm_secret("AKIAIOSFODNN7EXAMPLE"))

    def test_healthy_gate_approves(self) -> None:
        res = TprmGovernanceReleaseGate().evaluate(build_hardened_tprm_governance_policy(), self.healthy_tel, 96.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = TprmContinuousDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestTprmAttestationDriftAndGate, f"test_single_drift_{_s}", _mk_drift())

ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# len(ERROR_RULES) == 12; 12 * 2 * 21 = 504 -> islice 424 for exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [6.0, 12.0], DRIFT_PAIRS), 424))
# 2 + 18 + 153 + 4 + 9 + 3 + 7 + 424 + 10 = 630 tests
for _idx, (_rid, _age, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, age: float = _age, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_tprm_governance_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            m = Soc2IsoControlMapper().evaluate(set(Soc2IsoControlMapper.REQUIRED_MAPPINGS.keys()), age, strict=True)
            score = 96.0 if m["audit_ready"] else 50.0
            gate = TprmGovernanceReleaseGate().evaluate(p, tel, score)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(sa, gate["blocking_reasons"])
            self.assertIn(sb, gate["blocking_reasons"])
        return _t
    setattr(TestTprmAttestationDriftAndGate, f"test_integrated_tprm_gate_stress_{_idx:03d}", _mk_stress())

for _idx, _rid in enumerate(ERROR_RULES[:10], start=1):
    def _mk_low_eff(rid: str = _rid):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_tprm_governance_policy()
            RULE_MUTATIONS[rid](p)
            gate = TprmGovernanceReleaseGate().evaluate(p, self.healthy_tel, 62.0)
            self.assertFalse(gate["approved"])
            self.assertIn("governance_readiness_below_88", gate["blocking_reasons"])
            self.assertIn(rid, gate["blocking_reasons"])
        return _t
    setattr(TestTprmAttestationDriftAndGate, f"test_low_readiness_blocks_{_idx:02d}", _mk_low_eff())


if __name__ == "__main__":
    unittest.main()
