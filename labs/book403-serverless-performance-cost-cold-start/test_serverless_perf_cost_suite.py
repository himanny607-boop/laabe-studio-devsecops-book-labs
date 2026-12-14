#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 403 Serverless Performance & Cost Engineering."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from serverless_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    ServerlessAttestationLedger,
    ServerlessDriftMonitor,
    ServerlessReleaseGate,
    ServerlessSecurityError,
    build_healthy_telemetry,
    contains_sensitive_serverless_secret,
)
from serverless_coldstart_memory_engine import (
    ColdStartBreakdownSimulator,
    ConcurrencyCostArbitragePlanner,
    MemorySweetSpotOptimizer,
)
from serverless_perf_cost_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_serverless_policy,
    build_hardened_serverless_policy,
    clone_and_mutate,
    export_serverless_sarif,
)


class TestServerlessPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_serverless_policy(build_hardened_serverless_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("SPCE003")
        sarif = export_serverless_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "SPCE003")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_serverless_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestServerlessPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_serverless_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_serverless_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestServerlessPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestColdStartMemoryAndArbitrage(unittest.TestCase):
    def test_memory_sweet_spot_arm64_beats_x86(self) -> None:
        opt = MemorySweetSpotOptimizer()
        arm = opt.evaluate_tiers(95.0, 22.0, arch="arm64", slo_p99_ms=250.0)
        x86 = opt.evaluate_tiers(95.0, 22.0, arch="x86_64", slo_p99_ms=250.0)
        self.assertTrue(arm["slo_satisfied"])
        self.assertLess(arm["optimal_cost_per_million_usd"], x86["optimal_cost_per_million_usd"])

    def test_memory_optimizer_invalid_input_raises(self) -> None:
        with self.assertRaises(ValueError):
            MemorySweetSpotOptimizer().evaluate_tiers(0.0, 10.0)

    def test_coldstart_snapstart_meets_slo(self) -> None:
        sim = ColdStartBreakdownSimulator()
        snap = sim.simulate("java21_snapstart", 8.0, True, True, 1024)
        cold = sim.simulate("java21_cold", 8.0, False, False, 512)
        self.assertTrue(snap["within_250ms_slo"])
        self.assertFalse(cold["within_250ms_slo"])

    def test_arbitrage_planner_modes(self) -> None:
        planner = ConcurrencyCostArbitragePlanner()
        steady = planner.plan(1024, 120.0, 50.0, 0.92)
        spiky = planner.plan(1024, 120.0, 50.0, 0.08)
        self.assertEqual(steady["recommended_mode"], "provisioned_concurrency")
        self.assertEqual(spiky["recommended_mode"], "on_demand")


for _rt in ("rust_provided", "go_provided", "python312", "nodejs22", "java21_snapstart"):
    for _mem in (512, 1024, 1769):
        def _mk_sim(rt: str = _rt, mem: int = _mem):
            def _t(self: unittest.TestCase) -> None:
                res = ColdStartBreakdownSimulator().simulate(rt, 6.0, True, True, mem)
                self.assertTrue(res["within_250ms_slo"])
            return _t
        setattr(TestColdStartMemoryAndArbitrage, f"test_sim_{_rt}_{_mem}", _mk_sim())


class TestLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = ServerlessAttestationLedger("super-secret-serverless-hmac-2027")
        ledger.append("ci", "deploy", {"memory_mb": 1024, "arch": "arm64"})
        ledger.append("sre", "verify", {"cold_start_p99_ms": 142.0})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["memory_mb"] = 128
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_secrets(self) -> None:
        ledger = ServerlessAttestationLedger("super-secret-serverless-hmac-2027")
        with self.assertRaises(ServerlessSecurityError):
            ledger.append("ci", "bad", {"key": "AKIAIOSFODNN7EXAMPLE"})
        self.assertTrue(contains_sensitive_serverless_secret("ghp_abcdef1234567890"))

    def test_healthy_gate_approves(self) -> None:
        res = ServerlessReleaseGate().evaluate(build_hardened_serverless_policy(), self.healthy_tel, 96.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_opt_score_blocks_gate(self) -> None:
        res = ServerlessReleaseGate().evaluate(build_hardened_serverless_policy(), self.healthy_tel, 65.0)
        self.assertFalse(res["approved"])
        self.assertIn("OPTIMIZATION_SCORE_BELOW_80", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = ServerlessDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, ["arm64", "x86_64"], DRIFT_PAIRS), 427))
for _idx, (_rid, _arch, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, arch: str = _arch, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_serverless_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            opt = MemorySweetSpotOptimizer().evaluate_tiers(90.0, 20.0, arch=arch, slo_p99_ms=250.0)
            score = 95.0 if opt["slo_satisfied"] else 50.0
            gate = ServerlessReleaseGate().evaluate(p, tel, score)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_{_arch}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
