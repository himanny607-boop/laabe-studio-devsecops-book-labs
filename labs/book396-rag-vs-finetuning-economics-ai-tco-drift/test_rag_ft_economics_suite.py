#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 396 Companion Lab (Lab #151) — 630 Offline Unit Test Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy
from typing import Any, Callable, Dict

from ai_tco_attestation_ledger_and_gate import (
    AiEconomicsAttestationLedger,
    AiEconomicsReleaseGate,
    AiEconomicsSecurityError,
    RagDriftMonitor,
    contains_sensitive_ai_secret,
)
from rag_finetune_tco_drift_engine import (
    ContextWindowBudgetOptimizer,
    EmbeddingDriftMonitorEngine,
    RagVsFineTuneTcoCalculator,
    UnsafeAiEconomicsError,
    WorkloadEconomicsProfile,
)
from rag_ft_economics_policy_auditor import (
    RULE_CATALOG,
    audit_rag_ft_policy,
    build_hardened_rag_ft_policy,
)

RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "RAGECON001": lambda p: p["rag_and_context"].__setitem__("tco_workload_routing_matrix_enabled", False),
    "RAGECON002": lambda p: p["rag_and_context"].__setitem__("prompt_prefix_cache_enabled", False),
    "RAGECON003": lambda p: p["rag_and_context"].__setitem__("context_window_utilization_cap_pct", 92.0),
    "RAGECON004": lambda p: p["rag_and_context"].__setitem__("semantic_chunk_dedup_enabled", False),
    "RAGECON005": lambda p: p["rag_and_context"].__setitem__("hybrid_bm25_vector_rerank_enabled", False),
    "RAGECON006": lambda p: p["embedding_and_finetuning"].__setitem__("embedding_model_pinned_version", False),
    "RAGECON007": lambda p: p["embedding_and_finetuning"].__setitem__("shadow_index_blue_green_reembed", False),
    "RAGECON008": lambda p: p["embedding_and_finetuning"].__setitem__("embedding_drift_psi_max", 0.35),
    "RAGECON009": lambda p: p["embedding_and_finetuning"].__setitem__("recall_at_k_regression_floor_pct", 65.0),
    "RAGECON010": lambda p: p["embedding_and_finetuning"].__setitem__("finetuning_eval_roi_gate_enabled", False),
    "RAGECON011": lambda p: p["embedding_and_finetuning"].__setitem__("lora_adapter_isolation_enabled", False),
    "RAGECON012": lambda p: p["finops_and_grounding"].__setitem__("gpu_utilization_floor_pct", 30.0),
    "RAGECON013": lambda p: p["rag_and_context"].__setitem__("pii_acl_pre_retrieval_filter", False),
    "RAGECON014": lambda p: p["finops_and_grounding"].__setitem__("citation_grounding_threshold_pct", 70.0),
    "RAGECON015": lambda p: p["finops_and_grounding"].__setitem__("unit_cost_per_1k_queries_usd_max", 8.50),
    "RAGECON016": lambda p: p["finops_and_grounding"].__setitem__("corpus_freshness_sla_minutes_max", 720),
    "RAGECON017": lambda p: p["finops_and_grounding"].__setitem__("mandatory_ai_finops_tags", False),
    "RAGECON018": lambda p: p["finops_and_grounding"].__setitem__("weekly_tco_drift_showback_enabled", False),
}

DRIFT_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "embedding_drift_psi": lambda t: t.__setitem__("embedding_drift_psi", 0.28),
    "recall_at_k_pct": lambda t: t.__setitem__("recall_at_k_pct", 74.0),
    "context_utilization_pct": lambda t: t.__setitem__("context_utilization_pct", 88.0),
    "prefix_cache_hit_pct": lambda t: t.__setitem__("prefix_cache_hit_pct", 35.0),
    "grounded_citation_pct": lambda t: t.__setitem__("grounded_citation_pct", 79.0),
    "unit_cost_per_1k_usd": lambda t: t.__setitem__("unit_cost_per_1k_usd", 4.90),
    "corpus_freshness_min": lambda t: t.__setitem__("corpus_freshness_min", 240.0),
}


class TestRagFtPolicyAuditor(unittest.TestCase):
    def test_hardened_baseline_passes_all_18_rules_and_sarif(self) -> None:
        rep = audit_rag_ft_policy(build_hardened_rag_ft_policy())
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["score"], 100.0)
        self.assertEqual(rep["sarif"]["version"], "2.1.0")
        self.assertEqual(len(rep["sarif"]["runs"][0]["tool"]["driver"]["rules"]), 18)

    def test_empty_policy_triggers_all_18_rules(self) -> None:
        rep = audit_rag_ft_policy({})
        self.assertFalse(rep["passed"])
        self.assertEqual(rep["error_count"] + rep["warning_count"], 18)


for _rid, _mut in RULE_MUTATIONS.items():
    def _mk_single(rid: str = _rid, mut: Callable[[Dict[str, Any]], None] = _mut):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_rag_ft_policy()
            mut(p)
            rep = audit_rag_ft_policy(p)
            self.assertFalse(rep["passed"])
            self.assertIn(rid, {f["rule_id"] for f in rep["findings"]})
        return _t
    setattr(TestRagFtPolicyAuditor, f"test_single_rule_{_rid}", _mk_single())

for _ra, _rb in itertools.combinations(sorted(RULE_MUTATIONS.keys()), 2):
    def _mk_pair(ra: str = _ra, rb: str = _rb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_rag_ft_policy()
            RULE_MUTATIONS[ra](p)
            RULE_MUTATIONS[rb](p)
            rep = audit_rag_ft_policy(p)
            ids = {f["rule_id"] for f in rep["findings"]}
            self.assertIn(ra, ids)
            self.assertIn(rb, ids)
        return _t
    setattr(TestRagFtPolicyAuditor, f"test_pair_{_ra}_{_rb}", _mk_pair())


class TestRagFtTcoAndDriftEngines(unittest.TestCase):
    def test_tco_calculator_routes_dynamic_rag_vs_lora(self) -> None:
        dyn = WorkloadEconomicsProfile(800_000, 1.0, 2200, 82.0, True)
        rep_rag = RagVsFineTuneTcoCalculator().compare_tco(dyn, 280.0)
        self.assertEqual(rep_rag["recommended_architecture"], "RAG_PREFIX_CACHED")
        static_high = WorkloadEconomicsProfile(12_000_000, 90.0, 4800, 20.0, False)
        rep_ft = RagVsFineTuneTcoCalculator().compare_tco(static_high, 650.0)
        self.assertEqual(rep_ft["recommended_architecture"], "LORA_FINE_TUNE")

    def test_context_window_budget_optimizer_blocks_bloat(self) -> None:
        ok = ContextWindowBudgetOptimizer().optimize(16384, 1200, 24, 350, 8, strict=True)
        self.assertLessEqual(ok["utilization_pct"], 65.0)
        self.assertGreater(ok["token_reduction_pct"], 50.0)
        with self.assertRaises(UnsafeAiEconomicsError):
            ContextWindowBudgetOptimizer().optimize(8192, 1200, 30, 500, 12, strict=True)

    def test_embedding_drift_monitor_flags_psi_and_recall(self) -> None:
        stable = EmbeddingDriftMonitorEngine().evaluate_drift([0.25, 0.25, 0.25, 0.25], [0.26, 0.24, 0.25, 0.25], 93.0, 85.0)
        self.assertFalse(stable["reembed_required"])
        self.assertGreaterEqual(stable["economics_efficiency_score_pct"], 88.0)
        drifted = EmbeddingDriftMonitorEngine().evaluate_drift([0.25, 0.25, 0.25, 0.25], [0.65, 0.15, 0.10, 0.10], 78.0, 60.0)
        self.assertTrue(drifted["reembed_required"])

    def test_tco_rejects_zero_queries(self) -> None:
        with self.assertRaises(UnsafeAiEconomicsError):
            RagVsFineTuneTcoCalculator().compare_tco(WorkloadEconomicsProfile(0, 7.0, 1000, 80.0, True), 100.0)


for _ctx in (16384, 32768, 65536):
    for _topk in (4, 6, 8):
        def _mk_ctx(ctx: int = _ctx, topk: int = _topk):
            def _t(self: unittest.TestCase) -> None:
                rep = ContextWindowBudgetOptimizer().optimize(ctx, 1000, 24, 300, topk, strict=True)
                self.assertLessEqual(rep["utilization_pct"], 65.0)
            return _t
        setattr(TestRagFtTcoAndDriftEngines, f"test_ctx_grid_{_ctx}_k{_topk}", _mk_ctx())


class TestAiTcoAttestationDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = {
            "embedding_drift_psi": 0.04,
            "recall_at_k_pct": 93.5,
            "context_utilization_pct": 48.0,
            "prefix_cache_hit_pct": 84.0,
            "grounded_citation_pct": 95.0,
            "unit_cost_per_1k_usd": 1.45,
            "corpus_freshness_min": 20.0,
        }

    def test_ledger_chain_verifies_and_detects_tamper(self) -> None:
        ledger = AiEconomicsAttestationLedger("super-secret-ai-tco-hmac-key-2027")
        ledger.append("mlops-bot", "promote_shadow_index", {"model": "embed-v4", "psi": 0.03})
        ledger.append("finops-ci", "approve_lora_adapter", {"tenant": "enterprise-eu", "tco_cut_pct": 38.0})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["details"]["psi"] = 0.45
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_raw_llm_secrets(self) -> None:
        ledger = AiEconomicsAttestationLedger("super-secret-ai-tco-hmac-key-2027")
        with self.assertRaises(AiEconomicsSecurityError):
            ledger.append("ops", "bad_cfg", {"openai": "sk-proj1234567890abcdefghijklmnop"})
        self.assertTrue(contains_sensitive_ai_secret("hf_abcdefghijklmnopqrstuvwxyz1234"))

    def test_healthy_gate_approves(self) -> None:
        res = AiEconomicsReleaseGate().evaluate(build_hardened_rag_ft_policy(), self.healthy_tel, 92.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = RagDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestAiTcoAttestationDriftAndGate, f"test_single_drift_{_s}", _mk_drift())

ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# len(ERROR_RULES) == 12; 12 * 2 * 21 = 504 -> islice 424 for exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [84.0, 90.0], DRIFT_PAIRS), 424))
# 2 + 18 + 153 + 4 + 9 + 3 + 7 + 424 + 10 = 630 tests
for _idx, (_rid, _cache, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, cache: float = _cache, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_rag_ft_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            drift = EmbeddingDriftMonitorEngine().evaluate_drift([0.25]*4, [0.25]*4, 93.0, cache)
            gate = AiEconomicsReleaseGate().evaluate(p, tel, drift["economics_efficiency_score_pct"])
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(sa, gate["blocking_reasons"])
            self.assertIn(sb, gate["blocking_reasons"])
        return _t
    setattr(TestAiTcoAttestationDriftAndGate, f"test_integrated_ai_tco_gate_stress_{_idx:03d}", _mk_stress())

for _idx, _rid in enumerate(ERROR_RULES[:10], start=1):
    def _mk_low_eff(rid: str = _rid):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_rag_ft_policy()
            RULE_MUTATIONS[rid](p)
            gate = AiEconomicsReleaseGate().evaluate(p, self.healthy_tel, 62.0)
            self.assertFalse(gate["approved"])
            self.assertIn("economics_efficiency_below_88", gate["blocking_reasons"])
            self.assertIn(rid, gate["blocking_reasons"])
        return _t
    setattr(TestAiTcoAttestationDriftAndGate, f"test_low_efficiency_blocks_{_idx:02d}", _mk_low_eff())


if __name__ == "__main__":
    unittest.main()
