#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 372 Companion Lab (Lab #139) — 623 Offline Unit Test Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy
from typing import Any, Callable, Dict

from agent_eval_attestation_ledger_and_gate import (
    AgentEvalAttestationLedger,
    AgentEvalDriftMonitor,
    AgentEvalReleaseGate,
    AgentEvalSecurityError,
    contains_sensitive_agent_secret,
)
from agent_eval_policy_auditor import (
    RULE_CATALOG,
    audit_agent_eval_policy,
    build_hardened_agent_eval_policy,
)
from trajectory_replay_and_cost_sla_engine import (
    AgentCostSLACalculator,
    GoldenRegressionEvaluator,
    ToolStep,
    TrajectoryPolicyVerifier,
    TrajectoryPolicyViolationError,
)

RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "AGEV001": lambda p: p["trajectory_verification"].__setitem__("deterministic_tool_schema_check", False),
    "AGEV002": lambda p: p["trajectory_verification"].__setitem__("max_agent_steps_per_task", 50),
    "AGEV003": lambda p: p["trajectory_verification"].__setitem__("tool_loop_circuit_breaker_enabled", False),
    "AGEV004": lambda p: p["trajectory_verification"].__setitem__("forbidden_tool_allowlist_enforced", False),
    "AGEV005": lambda p: p["trajectory_verification"].__setitem__("seed_locked_replay_harness", False),
    "AGEV006": lambda p: p["regression_and_judge"].__setitem__("golden_dataset_ci_gate_enabled", False),
    "AGEV007": lambda p: p["regression_and_judge"].__setitem__("min_golden_pass_rate_pct", 82.0),
    "AGEV008": lambda p: p["regression_and_judge"].__setitem__("judge_human_kappa_min", 0.55),
    "AGEV009": lambda p: p["regression_and_judge"].__setitem__("pairwise_position_bias_swap_enabled", False),
    "AGEV010": lambda p: p["regression_and_judge"].__setitem__("max_regression_delta_pct", 6.0),
    "AGEV011": lambda p: p["cost_and_latency_sla"].__setitem__("per_task_token_budget_cap", 200000),
    "AGEV012": lambda p: p["cost_and_latency_sla"].__setitem__("prompt_cache_hit_target_pct", 10.0),
    "AGEV013": lambda p: p["cost_and_latency_sla"].__setitem__("p95_end_to_end_latency_sla_ms", 18000),
    "AGEV014": lambda p: p["cost_and_latency_sla"].__setitem__("tiered_model_routing_enabled", False),
    "AGEV015": lambda p: p["safety_and_containment"].__setitem__("prompt_injection_canary_eval_enabled", False),
    "AGEV016": lambda p: p["safety_and_containment"].__setitem__("pii_secret_redaction_before_judge", False),
    "AGEV017": lambda p: p["safety_and_containment"].__setitem__("human_approval_for_destructive_tools", False),
    "AGEV018": lambda p: p["safety_and_containment"].__setitem__("eval_trace_retention_days", 2),
}

DRIFT_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "eval_pass_rate_drop_pct": lambda t: t.__setitem__("eval_pass_rate_drop_pct", 4.8),
    "hallucination_rate_pct": lambda t: t.__setitem__("hallucination_rate_pct", 3.2),
    "tool_policy_violation_count": lambda t: t.__setitem__("tool_policy_violation_count", 2),
    "p95_latency_ms": lambda t: t.__setitem__("p95_latency_ms", 8900.0),
    "cost_per_task_usd": lambda t: t.__setitem__("cost_per_task_usd", 0.24),
    "judge_kappa_score": lambda t: t.__setitem__("judge_kappa_score", 0.61),
    "retry_loop_rate_pct": lambda t: t.__setitem__("retry_loop_rate_pct", 4.1),
}


class TestPolicyBaseline(unittest.TestCase):
    def test_hardened_baseline_passes_100(self) -> None:
        rep = audit_agent_eval_policy(build_hardened_agent_eval_policy())
        self.assertTrue(rep["passed"])
        self.assertFalse(rep["blocking_failed"])
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["total_rules"], 18)
        self.assertEqual(rep["sarif"]["version"], "2.1.0")
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 0)

    def test_empty_policy_fails_all_18(self) -> None:
        rep = audit_agent_eval_policy({})
        self.assertFalse(rep["passed"])
        self.assertTrue(rep["blocking_failed"])
        self.assertEqual(rep["failed_rules"], 18)
        self.assertEqual(rep["score"], 0)


class TestRuleCatalogSingleAndPairwise(unittest.TestCase):
    pass


for _rid, _mut in RULE_MUTATIONS.items():
    def _mk_single(rid: str = _rid, mut: Callable[[Dict[str, Any]], None] = _mut):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_agent_eval_policy()
            mut(p)
            rep = audit_agent_eval_policy(p)
            self.assertFalse(rep["passed"])
            self.assertIn(rid, [f["rule_id"] for f in rep["findings"]])
            self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 1)
        return _t
    setattr(TestRuleCatalogSingleAndPairwise, f"test_single_{_rid}", _mk_single())

for _idx, (_r1, _r2) in enumerate(itertools.combinations(sorted(RULE_MUTATIONS.keys()), 2), start=1):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_agent_eval_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            rep = audit_agent_eval_policy(p)
            self.assertEqual(rep["failed_rules"], 2)
            self.assertEqual({f["rule_id"] for f in rep["findings"]}, {r1, r2})
        return _t
    setattr(TestRuleCatalogSingleAndPairwise, f"test_pair_{_idx:03d}_{_r1}_{_r2}", _mk_pair())


class TestTrajectoryJudgeAndCostSLA(unittest.TestCase):
    def test_trajectory_verifier_blocks_forbidden_and_loops(self) -> None:
        ver = TrajectoryPolicyVerifier(["search_docs", "read_file", "run_tests"], max_steps=6, max_identical_repeats=2)
        ok_steps = [
            ToolStep("search_docs", "q1", 800, 120, 210.0),
            ToolStep("read_file", "f1", 1200, 90, 80.0),
            ToolStep("run_tests", "t1", 900, 150, 450.0),
        ]
        res = ver.verify(ok_steps, required_tools=["search_docs", "run_tests"])
        self.assertTrue(res["valid"])
        with self.assertRaises(TrajectoryPolicyViolationError):
            ver.verify([ToolStep("drop_database", "x", 100, 10, 10.0)])
        with self.assertRaises(TrajectoryPolicyViolationError):
            ver.verify([ToolStep("search_docs", "same", 100, 10, 10.0)] * 3)

    def test_cohens_kappa_and_regression_diff(self) -> None:
        ev = GoldenRegressionEvaluator()
        human = [True, True, True, False, False, True, False, True, True, False]
        judge = [True, True, True, False, False, True, False, True, True, False]
        self.assertEqual(ev.cohens_kappa(human, judge), 1.0)
        self.assertTrue(ev.compare_runs(97.5, 96.8)["approved"])
        self.assertFalse(ev.compare_runs(97.5, 94.0)["approved"])

    def test_cost_sla_calculator(self) -> None:
        rep = AgentCostSLACalculator().evaluate_task_sla(12000, 1800, cache_hit_pct=70.0, p95_latency_ms=2400.0)
        self.assertTrue(rep["sla_compliant"])
        self.assertGreater(rep["cache_savings_usd"], 0.0)


for _idx, (_tin, _tout, _hit) in enumerate(
    [(4000, 600, 60.0), (8000, 1000, 65.0), (12000, 1500, 70.0), (16000, 1800, 75.0),
     (20000, 2000, 80.0), (24000, 2200, 75.0), (28000, 2400, 80.0), (30000, 2500, 85.0)],
    start=1,
):
    def _mk_sla(ti: int = _tin, to: int = _tout, ht: float = _hit):
        def _t(self: unittest.TestCase) -> None:
            rep = AgentCostSLACalculator().evaluate_task_sla(ti, to, cache_hit_pct=ht, p95_latency_ms=3100.0)
            self.assertTrue(rep["sla_compliant"])
            self.assertLess(rep["total_cost_usd"], rep["uncached_baseline_usd"])
        return _t
    setattr(TestTrajectoryJudgeAndCostSLA, f"test_cost_sla_matrix_{_idx:02d}", _mk_sla())


class TestAttestationDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = {
            "eval_pass_rate_drop_pct": 0.2,
            "hallucination_rate_pct": 0.3,
            "tool_policy_violation_count": 0,
            "p95_latency_ms": 2350.0,
            "cost_per_task_usd": 0.032,
            "judge_kappa_score": 0.89,
            "retry_loop_rate_pct": 0.1,
        }

    def test_attestation_chain_and_secret_blocker(self) -> None:
        led = AgentEvalAttestationLedger("centennial_agent_eval_hmac_key_2027")
        led.append("eval-ci", "promote_prompt", {"version": "v2.38.0"})
        led.append("gate", "verify", {"tests": 625})
        self.assertTrue(led.verify_chain())
        with self.assertRaises(AgentEvalSecurityError):
            led.append("bad-bot", "leak", {"api_key": "sk-proj-1234567890abcdef1234"})
        self.assertTrue(contains_sensitive_agent_secret("sk-ant-abcdef1234567890xyz"))

    def test_healthy_gate_approves(self) -> None:
        res = AgentEvalReleaseGate().evaluate(build_hardened_agent_eval_policy(), self.healthy_tel, 97.4)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = AgentEvalDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestAttestationDriftAndGate, f"test_single_drift_{_s}", _mk_drift())

# 12 error rules x 2 token tiers x 21 drift pairs -> slice 420 + 10 low-pass stress tests = 430 -> total 625 tests
ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [10000, 24000], DRIFT_PAIRS), 420))
for _idx, (_rid, _tok, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, tok: int = _tok, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_agent_eval_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            sla = AgentCostSLACalculator().evaluate_task_sla(tok, 1200, 70.0, 2900.0)
            gate = AgentEvalReleaseGate().evaluate(p, tel, 96.5)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(sa, gate["blocking_reasons"])
            self.assertIn(sb, gate["blocking_reasons"])
            self.assertTrue(sla["sla_compliant"])
        return _t
    setattr(TestAttestationDriftAndGate, f"test_integrated_agent_gate_stress_{_idx:03d}", _mk_stress())

for _idx, _rid in enumerate(ERROR_RULES[:10], start=1):
    def _mk_low_pass(rid: str = _rid):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_agent_eval_policy()
            RULE_MUTATIONS[rid](p)
            gate = AgentEvalReleaseGate().evaluate(p, self.healthy_tel, 88.0)
            self.assertFalse(gate["approved"])
            self.assertIn("golden_pass_below_95", gate["blocking_reasons"])
            self.assertIn(rid, gate["blocking_reasons"])
        return _t
    setattr(TestAttestationDriftAndGate, f"test_low_golden_pass_blocks_{_idx:02d}", _mk_low_pass())


if __name__ == "__main__":
    unittest.main()
