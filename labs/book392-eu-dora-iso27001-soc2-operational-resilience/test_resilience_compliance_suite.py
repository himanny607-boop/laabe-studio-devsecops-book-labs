#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 392 Companion Lab (Lab #149) — 630 Offline Unit Test Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy
from typing import Any, Callable, Dict

from dora_iso_soc2_policy_auditor import (
    RULE_CATALOG,
    audit_resilience_policy,
    build_hardened_resilience_policy,
)
from resilience_attestation_ledger_and_gate import (
    OperationalResilienceReleaseGate,
    ResilienceAttestationLedger,
    ResilienceDriftMonitor,
    ResilienceSecurityError,
    contains_sensitive_compliance_secret,
)
from resilience_tlpt_compliance_engine import (
    CrossFrameworkEvidenceMapper,
    DoraIncidentSlaEvaluator,
    ResilienceSample,
    RtoRpoFailoverSimulator,
    UnsafeResilienceError,
)

RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "RESIL001": lambda p: p["dora_ict_and_reporting"].__setitem__("initial_incident_triage_hours", 8.0),
    "RESIL002": lambda p: p["dora_ict_and_reporting"].__setitem__("major_incident_notification_hours", 16.0),
    "RESIL003": lambda p: p["dora_ict_and_reporting"].__setitem__("ict_third_party_register_complete", False),
    "RESIL004": lambda p: p["dora_ict_and_reporting"].__setitem__("critical_vendor_exit_plan_tested", False),
    "RESIL005": lambda p: p["dora_ict_and_reporting"].__setitem__("tlpt_red_team_cadence_days", 400),
    "RESIL006": lambda p: p["dora_ict_and_reporting"].__setitem__("concentration_risk_multi_provider", False),
    "RESIL007": lambda p: p["iso27001_and_soc2_controls"].__setitem__("automated_evidence_collection_enabled", False),
    "RESIL008": lambda p: p["iso27001_and_soc2_controls"].__setitem__("quarterly_access_recertification_days", 180),
    "RESIL009": lambda p: p["iso27001_and_soc2_controls"].__setitem__("immutable_audit_log_retention_days", 90),
    "RESIL010": lambda p: p["iso27001_and_soc2_controls"].__setitem__("critical_vuln_patch_sla_days", 60),
    "RESIL011": lambda p: p["iso27001_and_soc2_controls"].__setitem__("dual_approval_prod_changes_enabled", False),
    "RESIL012": lambda p: p["iso27001_and_soc2_controls"].__setitem__("kms_tls_crypto_baseline_enforced", False),
    "RESIL013": lambda p: p["operational_continuity"].__setitem__("tier0_rto_minutes", 45.0),
    "RESIL014": lambda p: p["operational_continuity"].__setitem__("tier0_rpo_minutes", 25.0),
    "RESIL015": lambda p: p["operational_continuity"].__setitem__("multi_region_failover_drills_days", 270),
    "RESIL016": lambda p: p["operational_continuity"].__setitem__("backup_restore_verified_days", 30),
    "RESIL017": lambda p: p["operational_continuity"].__setitem__("chaos_fault_injection_enabled", False),
    "RESIL018": lambda p: p["operational_continuity"].__setitem__("board_resilience_scorecard_monthly", False),
}

DRIFT_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "evidence_automation_pct": lambda t: t.__setitem__("evidence_automation_pct", 74.0),
    "tier0_rto_minutes": lambda t: t.__setitem__("tier0_rto_minutes", 38.0),
    "tier0_rpo_minutes": lambda t: t.__setitem__("tier0_rpo_minutes", 14.0),
    "overdue_critical_cves": lambda t: t.__setitem__("overdue_critical_cves", 3),
    "backup_restore_age_days": lambda t: t.__setitem__("backup_restore_age_days", 21),
    "overdue_access_reviews": lambda t: t.__setitem__("overdue_access_reviews", 5),
    "untested_critical_vendors": lambda t: t.__setitem__("untested_critical_vendors", 2),
}


class TestDoraIsoSoc2PolicyAuditor(unittest.TestCase):
    def test_hardened_baseline_passes_all_18_rules_and_sarif(self) -> None:
        rep = audit_resilience_policy(build_hardened_resilience_policy())
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["score"], 100.0)
        self.assertEqual(rep["sarif"]["version"], "2.1.0")
        self.assertEqual(len(rep["sarif"]["runs"][0]["tool"]["driver"]["rules"]), 18)

    def test_empty_policy_triggers_all_18_rules(self) -> None:
        rep = audit_resilience_policy({})
        self.assertFalse(rep["passed"])
        self.assertEqual(rep["error_count"] + rep["warning_count"], 18)


for _rid, _mut in RULE_MUTATIONS.items():
    def _mk_single(rid: str = _rid, mut: Callable[[Dict[str, Any]], None] = _mut):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_resilience_policy()
            mut(p)
            rep = audit_resilience_policy(p)
            self.assertFalse(rep["passed"])
            self.assertIn(rid, {f["rule_id"] for f in rep["findings"]})
        return _t
    setattr(TestDoraIsoSoc2PolicyAuditor, f"test_single_rule_{_rid}", _mk_single())

for _ra, _rb in itertools.combinations(sorted(RULE_MUTATIONS.keys()), 2):
    def _mk_pair(ra: str = _ra, rb: str = _rb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_resilience_policy()
            RULE_MUTATIONS[ra](p)
            RULE_MUTATIONS[rb](p)
            rep = audit_resilience_policy(p)
            ids = {f["rule_id"] for f in rep["findings"]}
            self.assertIn(ra, ids)
            self.assertIn(rb, ids)
        return _t
    setattr(TestDoraIsoSoc2PolicyAuditor, f"test_pair_{_ra}_{_rb}", _mk_pair())


class TestResilienceTlptEngines(unittest.TestCase):
    def test_dora_incident_timeline_passes_and_blocks(self) -> None:
        ev = DoraIncidentSlaEvaluator()
        rep = ev.evaluate_timeline(45.0, 150.0, 24.0, strict=True)
        self.assertTrue(rep["dora_compliant"])
        with self.assertRaises(UnsafeResilienceError):
            ev.evaluate_timeline(150.0, 300.0, 24.0, strict=True)

    def test_rto_rpo_failover_simulator(self) -> None:
        samples = [
            ResilienceSample("eu-central-to-west-1", 8.5, 1.5, 0),
            ResilienceSample("eu-west-to-north-2", 11.0, 2.0, 0),
        ]
        rep = RtoRpoFailoverSimulator().simulate(samples, strict=True)
        self.assertEqual(rep["pass_rate_pct"], 100.0)
        with self.assertRaises(UnsafeResilienceError):
            RtoRpoFailoverSimulator().simulate([ResilienceSample("bad", 22.0, 8.0, 4)], strict=True)

    def test_cross_framework_evidence_mapper_scoring(self) -> None:
        ready = CrossFrameworkEvidenceMapper().score_readiness(98.0, 97.0, 99.0)
        self.assertTrue(ready["audit_ready"])
        not_ready = CrossFrameworkEvidenceMapper().score_readiness(82.0, 90.0, 88.0)
        self.assertFalse(not_ready["audit_ready"])

    def test_invalid_inputs_raise_unsafe_resilience_error(self) -> None:
        with self.assertRaises(UnsafeResilienceError):
            CrossFrameworkEvidenceMapper().score_readiness(110.0, 95.0, 95.0)


for _dora in (95.0, 97.0, 99.0):
    for _iso in (93.0, 96.0, 99.0):
        def _mk_map(d: float = _dora, i: float = _iso):
            def _t(self: unittest.TestCase) -> None:
                rep = CrossFrameworkEvidenceMapper().score_readiness(d, i, 98.0)
                self.assertTrue(rep["audit_ready"])
            return _t
        setattr(TestResilienceTlptEngines, f"test_readiness_grid_d{int(_dora)}_i{int(_iso)}", _mk_map())


class TestResilienceAttestationDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = {
            "evidence_automation_pct": 98.5,
            "tier0_rto_minutes": 9.0,
            "tier0_rpo_minutes": 1.5,
            "overdue_critical_cves": 0,
            "backup_restore_age_days": 3,
            "overdue_access_reviews": 0,
            "untested_critical_vendors": 0,
        }

    def test_ledger_chain_verifies_and_detects_tamper(self) -> None:
        ledger = ResilienceAttestationLedger("super-secret-resilience-hmac-key-2027")
        ledger.append("dora-bot", "tlpt_drill_eu_west", {"rto_min": 8.5, "rpo_min": 1.2})
        ledger.append("iso-auditor", "worm_log_verify", {"retention_days": 400})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["details"]["rto_min"] = 99.0
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_raw_compliance_tokens(self) -> None:
        ledger = ResilienceAttestationLedger("super-secret-resilience-hmac-key-2027")
        with self.assertRaises(ResilienceSecurityError):
            ledger.append("ops", "bad_export", {"key": "dora_regulator_secret_abc123456789"})
        self.assertTrue(contains_sensitive_compliance_secret("AKIAIOSFODNN7EXAMPLE"))

    def test_healthy_gate_approves(self) -> None:
        res = OperationalResilienceReleaseGate().evaluate(build_hardened_resilience_policy(), self.healthy_tel, 97.8)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = ResilienceDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestResilienceAttestationDriftAndGate, f"test_single_drift_{_s}", _mk_drift())

ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# len(ERROR_RULES) == 12; 12 * 2 * 21 = 504 -> islice 424 for exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [96.0, 99.0], DRIFT_PAIRS), 424))
# 2 + 18 + 153 + 4 + 9 + 3 + 7 + 424 + 10 = 630 tests
for _idx, (_rid, _dora_pct, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, dora_pct: float = _dora_pct, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_resilience_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            ev = CrossFrameworkEvidenceMapper().score_readiness(dora_pct, 97.0, 98.0)
            gate = OperationalResilienceReleaseGate().evaluate(p, tel, ev["resilience_readiness_score_pct"])
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(sa, gate["blocking_reasons"])
            self.assertIn(sb, gate["blocking_reasons"])
        return _t
    setattr(TestResilienceAttestationDriftAndGate, f"test_integrated_resilience_gate_stress_{_idx:03d}", _mk_stress())

for _idx, (_rid) in enumerate(ERROR_RULES[:10], start=1):
    def _mk_low_eff(rid: str = _rid):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_resilience_policy()
            RULE_MUTATIONS[rid](p)
            gate = OperationalResilienceReleaseGate().evaluate(p, self.healthy_tel, 81.0)
            self.assertFalse(gate["approved"])
            self.assertIn("resilience_readiness_below_95", gate["blocking_reasons"])
            self.assertIn(rid, gate["blocking_reasons"])
        return _t
    setattr(TestResilienceAttestationDriftAndGate, f"test_low_readiness_blocks_{_idx:02d}", _mk_low_eff())


if __name__ == "__main__":
    unittest.main()
