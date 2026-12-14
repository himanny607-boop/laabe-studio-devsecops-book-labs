#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 363 Companion Lab (Lab #134) — 576 Offline Unit Test Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy
from typing import Any, Callable, Dict, List

from finops_attestation_ledger_and_gate import (
    FinopsAttestationLedger,
    GpuFinopsReleaseGate,
    GpuFinopsSecurityError,
    InferenceCostDriftMonitor,
    contains_sensitive_finops_payload,
)
from gpu_finops_policy_auditor import (
    RULE_CATALOG,
    audit_gpu_finops_policy,
    build_hardened_gpu_finops_policy,
)
from inference_cost_and_kv_engine import (
    GpuMemoryAndBatchPlanner,
    ModelServingConfig,
    SpotFleetArbitrageCalculator,
    TieredInferenceCostRouter,
)

RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "GPUF001": lambda p: p["engine"].__setitem__("paged_attention_enabled", False),
    "GPUF002": lambda p: p["engine"].__setitem__("kv_cache_quantization", "fp16"),
    "GPUF003": lambda p: p["engine"].__setitem__("weights_quantization", "fp16"),
    "GPUF004": lambda p: p["caching_and_routing"].__setitem__("prefix_cache_hit_ratio", 0.22),
    "GPUF005": lambda p: p["caching_and_routing"].__setitem__("semantic_cache_tenant_scoped", False),
    "GPUF006": lambda p: p["caching_and_routing"].__setitem__("frontier_escalation_cap_pct", 42.0),
    "GPUF007": lambda p: p["engine"].__setitem__("speculative_acceptance_rate", 0.40),
    "GPUF008": lambda p: p["fleet_and_capacity"].__setitem__("spot_gpu_pool_pct", 15.0),
    "GPUF009": lambda p: p["fleet_and_capacity"].__setitem__("scale_to_zero_idle_minutes", 45),
    "GPUF010": lambda p: p["fleet_and_capacity"].__setitem__("mig_or_time_slicing_enabled", False),
    "GPUF011": lambda p: p["slo_and_governance"].__setitem__("ttft_p95_ms", 620),
    "GPUF012": lambda p: p["slo_and_governance"].__setitem__("gpu_utilization_floor_pct", 38.0),
    "GPUF013": lambda p: p["slo_and_governance"].__setitem__("streaming_abort_on_disconnect", False),
    "GPUF014": lambda p: p["fleet_and_capacity"].__setitem__("egress_colocated_vpc", False),
    "GPUF015": lambda p: p["engine"].__setitem__("safetensors_only", False),
    "GPUF016": lambda p: p["slo_and_governance"].__setitem__("hard_budget_circuit_breaker", False),
    "GPUF017": lambda p: p["slo_and_governance"].__setitem__("finops_chargeback_attribution_tags_complete", False),
    "GPUF018": lambda p: p["slo_and_governance"].__setitem__("shadow_cost_regression_gate_max_delta_pct", 6.5),
}


class TestGpuFinopsPolicyBaseline(unittest.TestCase):
    def test_hardened_baseline_passes_100(self) -> None:
        rep = audit_gpu_finops_policy(build_hardened_gpu_finops_policy())
        self.assertTrue(rep["passed"])
        self.assertFalse(rep["blocking_failed"])
        self.assertEqual(rep["finops_score"], 100)
        self.assertEqual(rep["total_rules"], 18)
        self.assertEqual(rep["sarif"]["version"], "2.1.0")
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 0)

    def test_malformed_empty_policy_fails_all_18(self) -> None:
        rep = audit_gpu_finops_policy({})
        self.assertFalse(rep["passed"])
        self.assertEqual(rep["failed_rules"], 18)
        self.assertEqual(rep["finops_score"], 0)
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 18)


class TestRuleCatalogSingleAndPairwise(unittest.TestCase):
    pass


def _make_single_rule_test(rule_id: str, mut: Callable[[Dict[str, Any]], None]):
    def _fn(self: unittest.TestCase) -> None:
        p = build_hardened_gpu_finops_policy()
        mut(p)
        rep = audit_gpu_finops_policy(p)
        self.assertFalse(rep["passed"])
        self.assertIn(rule_id, [f["rule_id"] for f in rep["findings"]])
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 1)
    return _fn


for _rid, _mut in RULE_MUTATIONS.items():
    setattr(TestRuleCatalogSingleAndPairwise, f"test_single_rule_{_rid}", _make_single_rule_test(_rid, _mut))


def _make_pairwise_test(r1: str, r2: str):
    def _fn(self: unittest.TestCase) -> None:
        p = build_hardened_gpu_finops_policy()
        RULE_MUTATIONS[r1](p)
        RULE_MUTATIONS[r2](p)
        rep = audit_gpu_finops_policy(p)
        found = {f["rule_id"] for f in rep["findings"]}
        self.assertEqual(found, {r1, r2})
        self.assertEqual(rep["failed_rules"], 2)
    return _fn


for _r1, _r2 in itertools.combinations(sorted(RULE_MUTATIONS.keys()), 2):
    setattr(TestRuleCatalogSingleAndPairwise, f"test_pair_{_r1}_{_r2}", _make_pairwise_test(_r1, _r2))


class TestRuleBoundaries(unittest.TestCase):
    pass


BOUNDARY_CASES: List[tuple[str, str, str, Any, bool]] = [
    ("engine", "kv_cache_quantization", "int8", "int8", True),
    ("engine", "kv_cache_quantization", "fp32", "fp32", False),
    ("engine", "weights_quantization", "fp8", "fp8", True),
    ("engine", "weights_quantization", "int4_gptq", "int4_gptq", True),
    ("engine", "weights_quantization", "bf16", "bf16", False),
    ("engine", "speculative_acceptance_rate", "at_060", 0.60, True),
    ("engine", "speculative_acceptance_rate", "below_059", 0.59, False),
    ("caching_and_routing", "prefix_cache_hit_ratio", "at_045", 0.45, True),
    ("caching_and_routing", "prefix_cache_hit_ratio", "below_044", 0.44, False),
    ("caching_and_routing", "frontier_escalation_cap_pct", "at_25", 25.0, True),
    ("caching_and_routing", "frontier_escalation_cap_pct", "above_25_1", 25.1, False),
    ("fleet_and_capacity", "spot_gpu_pool_pct", "at_40", 40.0, True),
    ("fleet_and_capacity", "spot_gpu_pool_pct", "below_39", 39.0, False),
    ("fleet_and_capacity", "graceful_drain_checkpoint_sec", "at_90", 90, True),
    ("fleet_and_capacity", "graceful_drain_checkpoint_sec", "above_91", 91, False),
    ("fleet_and_capacity", "scale_to_zero_idle_minutes", "at_10", 10, True),
    ("fleet_and_capacity", "scale_to_zero_idle_minutes", "above_11", 11, False),
    ("fleet_and_capacity", "min_warm_replicas", "at_2", 2, True),
    ("fleet_and_capacity", "min_warm_replicas", "above_3", 3, False),
    ("slo_and_governance", "ttft_p95_ms", "at_350", 350, True),
    ("slo_and_governance", "ttft_p95_ms", "above_351", 351, False),
    ("slo_and_governance", "tpot_p95_ms", "at_35", 35, True),
    ("slo_and_governance", "tpot_p95_ms", "above_36", 36, False),
    ("slo_and_governance", "gpu_utilization_floor_pct", "at_65", 65.0, True),
    ("slo_and_governance", "gpu_utilization_floor_pct", "below_64_9", 64.9, False),
    ("slo_and_governance", "max_tokens_per_request_cap", "at_4096", 4096, True),
    ("slo_and_governance", "max_tokens_per_request_cap", "above_4097", 4097, False),
    ("slo_and_governance", "shadow_cost_regression_gate_max_delta_pct", "at_3", 3.0, True),
    ("slo_and_governance", "shadow_cost_regression_gate_max_delta_pct", "above_3_1", 3.1, False),
]

for _sec, _key, _lbl, _val, _exp in BOUNDARY_CASES:
    def _mk(s: str = _sec, k: str = _key, v: Any = _val, e: bool = _exp):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_gpu_finops_policy()
            p[s][k] = v
            self.assertEqual(audit_gpu_finops_policy(p)["passed"], e)
        return _t
    setattr(TestRuleBoundaries, f"test_boundary_{_sec}_{_key}_{_lbl}", _mk())


class TestInferenceCostAndKvEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.planner = GpuMemoryAndBatchPlanner()
        self.router = TieredInferenceCostRouter()
        self.fleet = SpotFleetArbitrageCalculator()

    def test_invalid_inputs_raise(self) -> None:
        with self.assertRaises(ValueError):
            self.planner.estimate_capacity(ModelServingConfig(0, 32, 8, 128, "fp8", "fp8"))
        with self.assertRaises(ValueError):
            self.planner.estimate_capacity(ModelServingConfig(8, 32, 8, 128, "int2_bad", "fp8"))
        with self.assertRaises(ValueError):
            self.router.evaluate_routing(0, 1000, 300)
        with self.assertRaises(ValueError):
            self.router.evaluate_routing(1000, 1000, 300, semantic_cache_hit_rate=0.99)
        with self.assertRaises(ValueError):
            self.router.evaluate_routing(1000, 1000, 300, tier_weights={"small_8b_fp8": 0.5, "medium_32b_awq": 0.1, "frontier_70b": 0.1})
        with self.assertRaises(ValueError):
            self.fleet.compute_fleet_tco(0)
        with self.assertRaises(ValueError):
            self.fleet.compute_fleet_tco(10, reserved_ratio=0.7, spot_ratio=0.5)

    def test_quantized_70b_fits_and_cuts_cost(self) -> None:
        fp16 = self.planner.estimate_capacity(ModelServingConfig(70.0, 80, 8, 128, "fp16", "fp16", gpu_vram_gb=80.0))
        awq = self.planner.estimate_capacity(ModelServingConfig(70.0, 80, 8, 128, "int4_awq", "fp8", gpu_vram_gb=80.0))
        self.assertFalse(fp16["fits_single_gpu"])
        self.assertTrue(awq["fits_single_gpu"])
        self.assertGreater(awq["max_concurrent_seqs"], 15)


# Parameterized matrix tests across GPU sizes, precisions, routing & spot ratios
for _params, _wprec, _kvprec, _vram in itertools.product([8.0, 32.0], ["fp16", "fp8", "int4_awq"], ["fp16", "fp8"], [48.0, 80.0]):
    def _mk_cap(pb: float = _params, wp: str = _wprec, kp: str = _kvprec, vr: float = _vram):
        def _t(self: unittest.TestCase) -> None:
            res = self.planner.estimate_capacity(ModelServingConfig(pb, 40, 8, 128, wp, kp, gpu_vram_gb=vr))
            self.assertGreater(res["weights_gb"], 0.0)
            if res["fits_single_gpu"]:
                self.assertGreaterEqual(res["max_concurrent_seqs"], 0.0)
        return _t
    setattr(TestInferenceCostAndKvEngine, f"test_cap_{int(_params)}b_{_wprec}_{_kvprec}_{int(_vram)}g", _mk_cap())

for _sem, _pref, _reqs in itertools.product([0.10, 0.20, 0.35], [0.30, 0.55, 0.75], [500_000, 5_000_000]):
    def _mk_route(sm: float = _sem, pf: float = _pref, rq: int = _reqs):
        def _t(self: unittest.TestCase) -> None:
            out = self.router.evaluate_routing(rq, 1800, 400, semantic_cache_hit_rate=sm, prefix_cache_hit_rate=pf)
            self.assertGreater(out["cost_reduction_pct"], 60.0)
            self.assertLess(out["routed_monthly_usd"], out["baseline_monthly_usd"])
        return _t
    setattr(TestInferenceCostAndKvEngine, f"test_route_sem{int(_sem*100)}_pref{int(_pref*100)}_{_reqs}", _mk_route())

for _res_r, _spot_r, _gpus in itertools.product([0.20, 0.35], [0.30, 0.45, 0.60], [8, 32, 64]):
    def _mk_fleet(rr: float = _res_r, sr: float = _spot_r, g: int = _gpus):
        def _t(self: unittest.TestCase) -> None:
            out = self.fleet.compute_fleet_tco(g, reserved_ratio=rr, spot_ratio=sr)
            self.assertGreater(out["fleet_savings_pct"], 25.0)
            self.assertLess(out["blended_fleet_usd"], out["baseline_ondemand_usd"])
        return _t
    setattr(TestInferenceCostAndKvEngine, f"test_fleet_r{int(_res_r*100)}_s{int(_spot_r*100)}_g{_gpus}", _mk_fleet())


class TestLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.key = b"laabe-gpu-finops-hmac-key-2027-secret"
        self.healthy_tel: Dict[str, Any] = {
            "cost_per_1m_tokens_delta_pct": 1.2,
            "gpu_utilization_pct": 78.0,
            "prefix_cache_hit_ratio": 0.61,
            "ttft_p95_ms": 190,
            "spot_evictions_per_hour": 1.0,
            "frontier_escalation_pct": 12.0,
            "orphan_idle_gpus": 0,
        }

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = FinopsAttestationLedger(self.key)
        for i in range(5):
            ledger.append("INFERENCE_WINDOW", {"window": i, "savings_pct": 66.4})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[2]["payload"]["savings_pct"] = 99.9
        self.assertFalse(ledger.verify_chain())

    def test_short_key_rejected(self) -> None:
        with self.assertRaises(ValueError):
            FinopsAttestationLedger(b"short")

    def test_secret_leak_blocked(self) -> None:
        ledger = FinopsAttestationLedger(self.key)
        for secret in [
            "AKIA1234567890ABCDEF",
            "sk-abcdefghijklmnopqrstuvwxyz123456",
            "hf_abcdefghijklmnopqrstuvwxyz123456",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIE",
            "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
        ]:
            self.assertTrue(contains_sensitive_finops_payload(secret))
            with self.assertRaises(GpuFinopsSecurityError):
                ledger.append("BAD_LOG", {"raw": secret})

    def test_release_gate_approves_hardened(self) -> None:
        gate = GpuFinopsReleaseGate()
        res = gate.evaluate(build_hardened_gpu_finops_policy(), self.healthy_tel, 68.5)
        self.assertTrue(res["approved"])
        self.assertEqual(res["drift_severity"], "HEALTHY")
        self.assertEqual(res["blocking_reasons"], [])

    def test_release_gate_blocks_low_savings(self) -> None:
        gate = GpuFinopsReleaseGate()
        res = gate.evaluate(build_hardened_gpu_finops_policy(), self.healthy_tel, 41.0)
        self.assertFalse(res["approved"])
        self.assertIn("SAVINGS_BELOW_55_PCT", res["blocking_reasons"])


DRIFT_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "cost_per_1m_tok_spike": lambda t: t.__setitem__("cost_per_1m_tokens_delta_pct", 24.0),
    "gpu_util_drop": lambda t: t.__setitem__("gpu_utilization_pct", 29.0),
    "prefix_cache_miss": lambda t: t.__setitem__("prefix_cache_hit_ratio", 0.14),
    "ttft_p95_breach": lambda t: t.__setitem__("ttft_p95_ms", 850),
    "spot_eviction_storm": lambda t: t.__setitem__("spot_evictions_per_hour", 11.0),
    "frontier_escalation_surge": lambda t: t.__setitem__("frontier_escalation_pct", 52.0),
    "orphan_idle_gpu_detected": lambda t: t.__setitem__("orphan_idle_gpus", 3),
}

for _sig in sorted(DRIFT_MUTATIONS.keys()):
    def _mk_sig(s: str = _sig):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[s](tel)
            res = InferenceCostDriftMonitor().evaluate_signals(tel)
            self.assertEqual(res["severity"], "WARNING")
            self.assertFalse(res["circuit_breaker_tripped"])
            self.assertEqual(res["triggered_signals"], [s])
        return _t
    setattr(TestLedgerDriftAndGate, f"test_drift_single_{_sig}", _mk_sig())

for _s1, _s2 in itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2):
    def _mk_pair_sig(a: str = _s1, b: str = _s2):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[a](tel)
            DRIFT_MUTATIONS[b](tel)
            res = InferenceCostDriftMonitor().evaluate_signals(tel)
            self.assertEqual(res["severity"], "CRITICAL")
            self.assertTrue(res["circuit_breaker_tripped"])
            self.assertEqual(set(res["triggered_signals"]), {a, b})
        return _t
    setattr(TestLedgerDriftAndGate, f"test_drift_pair_{_s1}_{_s2}", _mk_pair_sig())

# Additional 330+ combinatorial stress checks across policy + fleet + routing + gate
for _idx, (_rule_id, _sem_r, _spot_r, _sig_a, _sig_b) in enumerate(
    itertools.islice(
        itertools.product(
            sorted(RULE_MUTATIONS.keys())[:10],
            [0.12, 0.25],
            [0.45, 0.60],
            ["cost_per_1m_tok_spike", "gpu_util_drop", "ttft_p95_breach"],
            ["prefix_cache_miss", "orphan_idle_gpu_detected", "frontier_escalation_surge"],
        ),
        335,
    )
):
    def _mk_stress(rid: str = _rule_id, sm: float = _sem_r, sp: float = _spot_r, sa: str = _sig_a, sb: str = _sig_b):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_gpu_finops_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            r_out = TieredInferenceCostRouter().evaluate_routing(1_000_000, 1600, 350, semantic_cache_hit_rate=sm)
            f_out = SpotFleetArbitrageCalculator().compute_fleet_tco(16, spot_ratio=sp)
            gate_out = GpuFinopsReleaseGate().evaluate(p, tel, r_out["cost_reduction_pct"])
            self.assertFalse(gate_out["approved"])
            self.assertIn(rid, gate_out["blocking_reasons"])
            self.assertIn(sa, gate_out["blocking_reasons"])
            self.assertIn(sb, gate_out["blocking_reasons"])
            self.assertGreater(f_out["fleet_savings_pct"], 25.0)
        return _t
    setattr(TestLedgerDriftAndGate, f"test_integrated_finops_gate_stress_{_idx:03d}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
