#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 416 Multi-Region Cloud DR & Failover."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from multiregion_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    MultiRegionDrAttestationLedger,
    MultiRegionDrDriftMonitor,
    MultiRegionDrReleaseGate,
    MultiRegionDrSecurityError,
    build_healthy_telemetry,
    contains_sensitive_dr_secret,
)
from multiregion_dr_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_multiregion_dr_policy,
    build_hardened_multiregion_dr_policy,
    clone_and_mutate,
    export_multiregion_dr_sarif,
)
from multiregion_failover_rpo_engine import (
    RpoRtoFailoverBudgetCalculator,
    SplitBrainFencingValidator,
    StandbyCapacityWarmthPlanner,
)


class TestMultiRegionDrPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_multiregion_dr_policy(build_hardened_multiregion_dr_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("MCDR003")
        sarif = export_multiregion_dr_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "MCDR003")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_multiregion_dr_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestMultiRegionDrPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_multiregion_dr_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_multiregion_dr_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestMultiRegionDrPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestMultiRegionFailoverAndFencingEngines(unittest.TestCase):
    def test_rpo_rto_budget_within_sla(self) -> None:
        rep = RpoRtoFailoverBudgetCalculator().evaluate(1.8, 12.0, 14.0, 15.0)
        self.assertTrue(rep["within_sla"])
        self.assertLessEqual(rep["effective_rto_s"], 60.0)

    def test_rpo_rto_invalid_inputs_raise(self) -> None:
        with self.assertRaises(ValueError):
            RpoRtoFailoverBudgetCalculator().evaluate(-1.0, 10.0, 10.0, 10.0)

    def test_split_brain_fencing_blocks_stale_epoch(self) -> None:
        res = SplitBrainFencingValidator().validate_promotion(current_epoch=14, proposed_epoch=14, quorum_acks=2, total_voters=3)
        self.assertFalse(res["safe_to_promote"])
        self.assertEqual(res["rejection_reason"], "STALE_EPOCH")

    def test_standby_warmth_planner_ready_when_warm_pool_meets_floor(self) -> None:
        res = StandbyCapacityWarmthPlanner().plan(10000.0, 8200.0, 35.0)
        self.assertTrue(res["ready_for_zero_downtime_cutover"])
        self.assertEqual(res["deficit_rps"], 0.0)


for _lag in (0.5, 1.5, 3.0):
    for _det in (5.0, 10.0, 15.0, 20.0, 25.0):
        def _mk_rpo(lag: float = _lag, det: float = _det):
            def _t(self: unittest.TestCase) -> None:
                rep = RpoRtoFailoverBudgetCalculator().evaluate(lag, det, 12.0, 15.0)
                self.assertTrue(rep["within_sla"])
            return _t
        setattr(TestMultiRegionFailoverAndFencingEngines, f"test_rpo_{int(_lag*10)}_{int(_det)}", _mk_rpo())


class TestMultiRegionDrLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = MultiRegionDrAttestationLedger("super-secret-multiregion-hmac-2027")
        ledger.append("sre-lead", "failover_gameday", {"region_from": "us-east-1", "region_to": "us-west-2", "rto_s": 36.0})
        ledger.append("dba-ops", "advance_epoch", {"epoch": 42})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["rto_s"] = 999.0
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_aws_and_postgres_secrets(self) -> None:
        ledger = MultiRegionDrAttestationLedger("super-secret-multiregion-hmac-2027")
        with self.assertRaises(MultiRegionDrSecurityError):
            ledger.append("sre-lead", "bad", {"dsn": "postgres://admin:ProdSecret99@db.internal:5432/app"})
        self.assertTrue(contains_sensitive_dr_secret("AKIAIOSFODNN7EXAMPLE"))

    def test_healthy_gate_approves(self) -> None:
        res = MultiRegionDrReleaseGate().evaluate(build_hardened_multiregion_dr_policy(), self.healthy_tel, 96.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_readiness_score_blocks_gate(self) -> None:
        res = MultiRegionDrReleaseGate().evaluate(build_hardened_multiregion_dr_policy(), self.healthy_tel, 68.0)
        self.assertFalse(res["approved"])
        self.assertIn("READINESS_SCORE_BELOW_85", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = MultiRegionDrDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestMultiRegionDrLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [8000.0, 9200.0], DRIFT_PAIRS), 427))
for _idx, (_rid, _warm, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, warm: float = _warm, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_multiregion_dr_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            plan = StandbyCapacityWarmthPlanner().plan(10000.0, warm, 30.0)
            score = 96.0 if plan["ready_for_zero_downtime_cutover"] else 70.0
            gate = MultiRegionDrReleaseGate().evaluate(p, tel, score)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestMultiRegionDrLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_w{int(_warm)}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
