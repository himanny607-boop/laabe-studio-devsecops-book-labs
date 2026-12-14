#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 412 Production LLM Serving Architecture."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from llm_serving_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    LlmServingAttestationLedger,
    LlmServingDriftMonitor,
    LlmServingReleaseGate,
    LlmServingSecurityError,
    build_healthy_telemetry,
    contains_sensitive_serving_secret,
)
from llm_serving_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_llm_serving_policy,
    build_hardened_llm_serving_policy,
    clone_and_mutate,
    export_llm_serving_sarif,
)
from llm_serving_ttft_gpu_engine import (
    GpuAutoscalingQueueController,
    KvCacheMemoryCapacityEngine,
    TtftLatencyBudgetPlanner,
)


class TestLlmServingPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_llm_serving_policy(build_hardened_llm_serving_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("LLMS004")
        sarif = export_llm_serving_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "LLMS004")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_llm_serving_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestLlmServingPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_llm_serving_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_llm_serving_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestLlmServingPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestTtftKvAndAutoscalingEngines(unittest.TestCase):
    def test_prefix_caching_keeps_ttft_within_sla(self) -> None:
        rep = TtftLatencyBudgetPlanner().evaluate(4000, 0.80, 12000.0, 45.0, sla_ms=450.0)
        self.assertTrue(rep["within_sla"])
        self.assertGreater(rep["headroom_ms"], 100.0)

    def test_ttft_planner_invalid_inputs_raise(self) -> None:
        with self.assertRaises(ValueError):
            TtftLatencyBudgetPlanner().evaluate(0, 0.5, 10000.0, 20.0)

    def test_kv_cache_capacity_checks_preemption_safety(self) -> None:
        res = KvCacheMemoryCapacityEngine().evaluate(80.0, 38.0, 0.35, 2048, 30)
        self.assertTrue(res["preemption_safe"])
        self.assertGreaterEqual(res["max_concurrent_requests"], 30)

    def test_gpu_autoscaler_scales_out_on_kv_and_queue_pressure(self) -> None:
        plan = GpuAutoscalingQueueController().plan_replicas(48.0, 12.0, 82.0, 25, min_replicas=2, max_replicas=16)
        self.assertEqual(plan["action"], "scale_out")
        self.assertGreaterEqual(plan["desired_replicas"], 6)


for _tokens in (1000, 2500, 4000):
    for _hit in (0.60, 0.70, 0.80, 0.90, 0.95):
        def _mk_ttft(tokens: int = _tokens, hit: float = _hit):
            def _t(self: unittest.TestCase) -> None:
                res = TtftLatencyBudgetPlanner().evaluate(tokens, hit, 14000.0, 30.0, sla_ms=450.0)
                self.assertTrue(res["within_sla"])
            return _t
        setattr(TestTtftKvAndAutoscalingEngines, f"test_ttft_{_tokens}_{int(_hit*100)}", _mk_ttft())


class TestLlmServingLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = LlmServingAttestationLedger("super-secret-llm-serving-hmac-2027")
        ledger.append("ml-sre", "pin_weights", {"sha256": "abc123", "ttft_sla_ms": 380})
        ledger.append("keda", "scale_pool", {"replicas": 6})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["ttft_sla_ms"] = 2000
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_hf_and_openai_secrets(self) -> None:
        ledger = LlmServingAttestationLedger("super-secret-llm-serving-hmac-2027")
        with self.assertRaises(LlmServingSecurityError):
            ledger.append("ml-sre", "bad", {"token": "hf_AbCdEfGhIjKlMnOpQrStUv"})
        self.assertTrue(contains_sensitive_serving_secret("sk-1234567890abcdef123456"))

    def test_healthy_gate_approves(self) -> None:
        res = LlmServingReleaseGate().evaluate(build_hardened_llm_serving_policy(), self.healthy_tel, 97.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_sla_score_blocks_gate(self) -> None:
        res = LlmServingReleaseGate().evaluate(build_hardened_llm_serving_policy(), self.healthy_tel, 72.0)
        self.assertFalse(res["approved"])
        self.assertIn("SLA_SCORE_BELOW_85", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = LlmServingDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestLlmServingLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [32.0, 64.0], DRIFT_PAIRS), 427))
for _idx, (_rid, _rps, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, rps: float = _rps, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_llm_serving_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            plan = GpuAutoscalingQueueController().plan_replicas(rps, 12.0, 78.0, 15)
            score = 95.0 if plan["desired_replicas"] >= 2 else 60.0
            gate = LlmServingReleaseGate().evaluate(p, tel, score)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestLlmServingLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_r{int(_rps)}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
