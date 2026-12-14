#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 431 Cloud Network FinOps & CI/CD Speed Engineering."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from egress_and_runner_optimizer_engine import (
    CiRunnerSpeedAndCacheEvaluator,
    NetworkAndCiChargebackLedger,
    VpcEgressAndNatOffloadOptimizer,
)
from net_cicd_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    NetCicdAttestationLedger,
    NetCicdDriftMonitor,
    NetCicdReleaseGate,
    NetCicdSecurityError,
    build_healthy_telemetry,
    contains_sensitive_net_cicd_secret,
)
from net_cicd_finops_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_net_cicd_policy,
    build_hardened_net_cicd_policy,
    clone_and_mutate,
    export_net_cicd_sarif,
)


class TestNetCicdPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_net_cicd_policy(build_hardened_net_cicd_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("NCFN002")
        sarif = export_net_cicd_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "NCFN002")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_net_cicd_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestNetCicdPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_net_cicd_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_net_cicd_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestNetCicdPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestEgressCiAndChargebackEngines(unittest.TestCase):
    def test_egress_optimizer_evaluates_multi_channel_savings(self) -> None:
        flows = [
            {"channel": "nat_gateway", "baseline_monthly_usd": 14000.0, "optimized_cost_ratio": 0.35, "nat_share_pct": 8.0},
            {"channel": "cross_az", "baseline_monthly_usd": 9000.0, "optimized_cost_ratio": 0.45, "nat_share_pct": 8.0},
            {"channel": "cdn_origin", "baseline_monthly_usd": 11000.0, "optimized_cost_ratio": 0.40, "nat_share_pct": 8.0},
        ]
        rep = VpcEgressAndNatOffloadOptimizer().evaluate_egress_savings(flows)
        self.assertTrue(rep["savings_target_met"])
        self.assertGreaterEqual(rep["savings_pct"], 55.0)
        self.assertEqual(rep["channels_covered"], ["cdn_origin", "cross_az", "nat_gateway"])

    def test_egress_optimizer_rejects_empty_inputs(self) -> None:
        with self.assertRaises(ValueError):
            VpcEgressAndNatOffloadOptimizer().evaluate_egress_savings([])

    def test_ci_runner_speed_and_cache_evaluator(self) -> None:
        pipelines = [
            {"pipeline_name": "api-monorepo", "baseline_p95_min": 22.0, "optimized_p95_min": 5.5, "cache_hit_pct": 84.0, "runner_waste_saved_usd": 3200.0},
            {"pipeline_name": "web-frontend", "baseline_p95_min": 16.0, "optimized_p95_min": 4.2, "cache_hit_pct": 88.0, "runner_waste_saved_usd": 1950.0},
        ]
        rep = CiRunnerSpeedAndCacheEvaluator().evaluate_ci_pipelines(pipelines)
        self.assertTrue(rep["speed_sla_met"])
        self.assertEqual(rep["total_runner_saved_usd"], 5150.0)

    def test_micro_cent_chargeback_zero_imbalance(self) -> None:
        shares = [
            {"team": "checkout-api", "units": 38.4},
            {"team": "ml-serving", "units": 36.6},
            {"team": "core-ci", "units": 25.0},
        ]
        res = NetworkAndCiChargebackLedger().reconcile_chargeback(28450.67, shares)
        self.assertTrue(res["reconciled"])
        self.assertEqual(res["imbalance_micro_cents"], 0)
        self.assertEqual(res["allocated_micro_cents"], res["total_micro_cents"])


for _ratio in (0.35, 0.45, 0.55):
    for _cnt in (1, 2, 3, 4, 5):
        def _mk_flow(ratio: float = _ratio, cnt: int = _cnt):
            def _t(self: unittest.TestCase) -> None:
                channels = ("nat_gateway", "cross_az", "cdn_origin")
                fls = [
                    {
                        "channel": channels[i % 3],
                        "baseline_monthly_usd": 4000.0 + i * 1000.0,
                        "optimized_cost_ratio": ratio,
                        "nat_share_pct": 8.0,
                    }
                    for i in range(cnt)
                ]
                rep = VpcEgressAndNatOffloadOptimizer().evaluate_egress_savings(fls)
                self.assertEqual(rep["flows_evaluated"], cnt)
                self.assertTrue(rep["savings_target_met"])
            return _t
        setattr(TestEgressCiAndChargebackEngines, f"test_flow_ratio_{int(_ratio*100)}_cnt_{_cnt}", _mk_flow())


class TestNetCicdLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = NetCicdAttestationLedger("super-secret-net-cicd-finops-hmac-2027")
        ledger.append("finops-bot", "enable_vpc_endpoints", {"region": "us-east-1", "nat_share": 8.2})
        ledger.append("ci-admin", "tune_remote_cache", {"cache_hit_pct": 84.0, "p95_min": 5.6})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["nat_share"] = 65.0
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_github_pat_and_ssn(self) -> None:
        ledger = NetCicdAttestationLedger("super-secret-net-cicd-finops-hmac-2027")
        with self.assertRaises(NetCicdSecurityError):
            ledger.append("ci-admin", "bad", {"token": "ghp_" + "AbCdEf0123456789GhIjKl"})
        self.assertTrue(contains_sensitive_net_cicd_secret("123-45-6789"))

    def test_healthy_gate_approves(self) -> None:
        res = NetCicdReleaseGate().evaluate(build_hardened_net_cicd_policy(), self.healthy_tel, 55.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_savings_blocks_gate(self) -> None:
        res = NetCicdReleaseGate().evaluate(build_hardened_net_cicd_policy(), self.healthy_tel, 18.0)
        self.assertFalse(res["approved"])
        self.assertIn("SAVINGS_PCT_BELOW_35", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = NetCicdDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestNetCicdLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [0.40, 0.85], DRIFT_PAIRS), 427))
for _idx, (_rid, _opt_ratio, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, opt_ratio: float = _opt_ratio, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_net_cicd_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            sav = VpcEgressAndNatOffloadOptimizer().evaluate_egress_savings(
                [{"channel": "nat_gateway", "baseline_monthly_usd": 10000.0, "optimized_cost_ratio": opt_ratio, "nat_share_pct": 8.0}]
            )["savings_pct"]
            gate = NetCicdReleaseGate().evaluate(p, tel, sav)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestNetCicdLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_r{int(_opt_ratio*100)}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
