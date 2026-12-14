#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 355 Companion Lab (Lab #130) — 530+ Offline Unit Test Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from typing import Any, Callable, Dict, List

from finops_token_ledger_and_gate import TokenFinOpsAuditLedger, TokenFinOpsReleaseGate, TokenFinOpsSecurityError, TokenSpendCircuitBreaker, contains_raw_llm_secret
from multi_llm_router_and_cache_simulator import DEFAULT_TIERS, MultiModelCostRouter, PromptCachingSavingsCalculator, PromptWorkload, TokenBudgetBurstSimulator
from token_finops_policy_auditor import RULE_CATALOG, audit_token_finops_policy, build_hardened_token_finops_policy

RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "MLFR001": lambda p: p["routing"].__setitem__("complexity_router_enabled", False),
    "MLFR002": lambda p: p["caching"].__setitem__("system_prefix_stability_ratio", 0.55),
    "MLFR003": lambda p: p["caching"].__setitem__("kv_cache_hit_ratio", 0.42),
    "MLFR004": lambda p: p["context_and_output"].__setitem__("max_rag_context_tokens", 48000),
    "MLFR005": lambda p: p["context_and_output"].__setitem__("explicit_max_output_tokens", False),
    "MLFR006": lambda p: p["caching"].__setitem__("batch_api_offload_ratio", 0.25),
    "MLFR007": lambda p: p["caching"].__setitem__("semantic_cache_enabled", False),
    "MLFR008": lambda p: p["routing"].__setitem__("multi_provider_circuit_breaker", False),
    "MLFR009": lambda p: p["context_and_output"].__setitem__("max_agent_loop_steps", 12),
    "MLFR010": lambda p: p["governance"].__setitem__("telemetry_pii_scrubber_enabled", False),
    "MLFR011": lambda p: p["governance"].__setitem__("per_tenant_hard_quota_usd", 0.0),
    "MLFR012": lambda p: p["routing"].__setitem__("shadow_eval_quality_delta_pct", 5.5),
    "MLFR013": lambda p: p["routing"].__setitem__("slm_offload_share_pct", 15.0),
    "MLFR014": lambda p: p["governance"].__setitem__("cost_attribution_coverage_pct", 70.0),
    "MLFR015": lambda p: p["governance"].__setitem__("anomaly_alert_sla_minutes", 45),
    "MLFR016": lambda p: p["context_and_output"].__setitem__("schema_compression_enabled", False),
    "MLFR017": lambda p: p["context_and_output"].__setitem__("streaming_early_abort_enabled", False),
    "MLFR018": lambda p: p["governance"].__setitem__("ci_prompt_bloat_gate_enabled", False),
}

ALT_MUTATIONS: List[tuple[str, str, Callable[[Dict[str, Any]], None]]] = [
    ("MLFR001", "frontier_share_too_high", lambda p: p["routing"].__setitem__("frontier_share_pct", 60.0)),
    ("MLFR005", "output_cap_too_large", lambda p: p["context_and_output"].__setitem__("max_output_tokens_cap", 8192)),
    ("MLFR007", "semantic_threshold_unsafe", lambda p: p["caching"].__setitem__("semantic_similarity_threshold", 0.72)),
    ("MLFR008", "retry_attempts_excessive", lambda p: p["routing"].__setitem__("max_retry_attempts", 9)),
    ("MLFR018", "pr_token_growth_high", lambda p: p["governance"].__setitem__("pr_token_growth_pct", 28.0)),
]


class TestTokenFinOpsBaselineAndSarif(unittest.TestCase):
    def test_hardened_baseline_passes_score_100(self) -> None:
        rep = audit_token_finops_policy(build_hardened_token_finops_policy())
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["finops_score"], 100)
        self.assertEqual(rep["total_rules"], 18)
        self.assertEqual(rep["sarif"]["version"], "2.1.0")
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 0)

    def test_all_18_mutations_combined_triggers_all_rules(self) -> None:
        pol = build_hardened_token_finops_policy()
        for mut in RULE_MUTATIONS.values():
            mut(pol)
        rep = audit_token_finops_policy(pol)
        self.assertFalse(rep["passed"])
        self.assertEqual(rep["finding_count"], 18)
        self.assertEqual(rep["finops_score"], 0)
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 18)

    def test_exact_boundary_thresholds_pass(self) -> None:
        pol = build_hardened_token_finops_policy()
        pol["routing"].update({"frontier_share_pct": 35.0, "max_retry_attempts": 4, "shadow_eval_quality_delta_pct": 2.0, "slm_offload_share_pct": 40.0})
        pol["caching"].update({"system_prefix_stability_ratio": 0.85, "kv_cache_hit_ratio": 0.70, "batch_api_offload_ratio": 0.60, "semantic_similarity_threshold": 0.88})
        pol["context_and_output"].update({"max_rag_context_tokens": 24000, "max_output_tokens_cap": 4096, "max_agent_loop_steps": 6})
        pol["governance"].update({"cost_attribution_coverage_pct": 95.0, "anomaly_alert_sla_minutes": 15, "pr_token_growth_pct": 15.0})
        self.assertTrue(audit_token_finops_policy(pol)["passed"])


class TestSingleRuleIsolation(unittest.TestCase):
    pass


def _attach_single_rule_tests() -> None:
    for rid, mut in RULE_MUTATIONS.items():
        def make_fn(rule_id: str, mutator: Callable[[Dict[str, Any]], None]) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                pol = build_hardened_token_finops_policy()
                mutator(pol)
                rep = audit_token_finops_policy(pol)
                self.assertEqual([f["rule_id"] for f in rep["findings"]], [rule_id])
                self.assertEqual(rep["findings"][0]["severity"], RULE_CATALOG[rule_id]["severity"])
            return test_fn
        setattr(TestSingleRuleIsolation, f"test_isolated_{rid}", make_fn(rid, mut))
    for rid, label, mut in ALT_MUTATIONS:
        def make_alt(rule_id: str, mutator: Callable[[Dict[str, Any]], None]) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                pol = build_hardened_token_finops_policy()
                mutator(pol)
                self.assertEqual([f["rule_id"] for f in audit_token_finops_policy(pol)["findings"]], [rule_id])
            return test_fn
        setattr(TestSingleRuleIsolation, f"test_alt_{rid}_{label}", make_alt(rid, mut))


_attach_single_rule_tests()


class TestPairwiseRuleCombinations(unittest.TestCase):
    pass


def _attach_pairwise_tests() -> None:
    for idx, (r1, r2) in enumerate(itertools.combinations(sorted(RULE_MUTATIONS.keys()), 2)):
        def make_pair(a: str, b: str) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                pol = build_hardened_token_finops_policy()
                RULE_MUTATIONS[a](pol)
                RULE_MUTATIONS[b](pol)
                rep = audit_token_finops_policy(pol)
                self.assertEqual(sorted(f["rule_id"] for f in rep["findings"]), [a, b])
                self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 2)
            return test_fn
        setattr(TestPairwiseRuleCombinations, f"test_pair_{idx:03d}_{r1}_{r2}", make_pair(r1, r2))


_attach_pairwise_tests()


class TestMultiModelRouterMatrix(unittest.TestCase):
    pass


def _attach_router_matrix_tests() -> None:
    router = MultiModelCostRouter()
    cases: List[tuple[str, float, str]] = []
    for task in ("classification", "extraction"):
        for score in (0.05, 0.12, 0.19):
            cases.append((task, score, "local_slm"))
        for score in (0.20, 0.30, 0.39):
            cases.append((task, score, "fast_slm"))
    for task in ("rag_qa", "code_synthesis"):
        for score in (0.10, 0.25, 0.44):
            cases.append((task, score, "fast_slm"))
        for score in (0.45, 0.60, 0.77):
            cases.append((task, score, "balanced"))
        for score in (0.78, 0.90, 0.99):
            cases.append((task, score, "frontier"))
    for score in (0.50, 0.75, 0.95):
        cases.append(("complex_reasoning", score, "frontier"))

    for idx, (task, score, expected_tier) in enumerate(cases):
        for cache_hit in (0.0, 0.5, 0.9):
            for batch in (False, True):
                def make_test(t: str, sc: float, exp: str, hit: float, bat: bool) -> Callable[[unittest.TestCase], None]:
                    def test_fn(self: unittest.TestCase) -> None:
                        res = router.estimate_monthly_cost(PromptWorkload(t, sc, 100_000, 4000, 800, 400, hit, bat))
                        self.assertEqual(res["selected_tier"], exp)
                        self.assertGreaterEqual(float(res["monthly_usd"]), 0.0)
                    return test_fn
                setattr(TestMultiModelRouterMatrix, f"test_route_{idx:02d}_{task}_{int(score*100)}_h{int(cache_hit*10)}_b{int(batch)}", make_test(task, score, expected_tier, cache_hit, batch))


_attach_router_matrix_tests()


class TestRouterAndCachingEconomics(unittest.TestCase):
    def test_routed_cached_portfolio_saves_over_80_pct(self) -> None:
        router = MultiModelCostRouter()
        portfolio = [
            PromptWorkload("classification", 0.15, 2_000_000, 1500, 200, 40, 0.90, False),
            PromptWorkload("rag_qa", 0.55, 500_000, 4000, 1200, 350, 0.85, False),
            PromptWorkload("code_synthesis", 0.85, 50_000, 6000, 1500, 900, 0.80, True),
        ]
        self.assertGreater(router.compare_vs_all_frontier(portfolio)["savings_pct"], 80.0)

    def test_batch_discount_halves_cost(self) -> None:
        router = MultiModelCostRouter()
        c_sync = float(router.estimate_monthly_cost(PromptWorkload("rag_qa", 0.60, 100_000, 2000, 500, 250, 0.80, False))["monthly_usd"])
        c_batch = float(router.estimate_monthly_cost(PromptWorkload("rag_qa", 0.60, 100_000, 2000, 500, 250, 0.80, True))["monthly_usd"])
        self.assertAlmostEqual(c_batch, round(c_sync * 0.5, 4), places=3)


class TestPromptCacheBreakEvenSweep(unittest.TestCase):
    pass


def _attach_cache_sweep_tests() -> None:
    calc = PromptCachingSavingsCalculator()
    for p_idx, ptok in enumerate((1024, 2048, 4096, 8192, 16384)):
        for r_idx, reqs in enumerate((2, 5, 10, 25, 100, 500)):
            for price in (0.80, 3.00):
                def make_fn(pt: int, rq: int, pr: float) -> Callable[[unittest.TestCase], None]:
                    def test_fn(self: unittest.TestCase) -> None:
                        res = calc.evaluate_prefix_cache(prefix_tokens=pt, requests_per_ttl_window=rq, base_input_per_1m_usd=pr)
                        self.assertTrue(res["profitable"])
                        self.assertGreater(float(res["savings_pct"]), 30.0)
                    return test_fn
                setattr(TestPromptCacheBreakEvenSweep, f"test_cache_p{p_idx}_r{r_idx}_pr{int(price*10)}", make_fn(ptok, reqs, price))


_attach_cache_sweep_tests()


class TestRunawayBurstAndLedgerSecurity(unittest.TestCase):
    def test_step_cap_contains_runaway_agent_cost(self) -> None:
        sim = TokenBudgetBurstSimulator()
        uncapped = sim.simulate_runaway_agent_loop(hourly_sessions=50, loop_steps=20, tokens_per_step_growth=2500, base_context_tokens=4000, output_tokens_per_step=500, tier=DEFAULT_TIERS["frontier"])
        capped = sim.simulate_runaway_agent_loop(hourly_sessions=50, loop_steps=20, tokens_per_step_growth=2500, base_context_tokens=4000, output_tokens_per_step=500, tier=DEFAULT_TIERS["frontier"], hard_step_cap=5)
        self.assertGreater(float(uncapped["cost_24h_usd"]), float(capped["cost_24h_usd"]) * 5.0)

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = TokenFinOpsAuditLedger(b"0123456789abcdef0123456789abcdef")
        for i in range(1, 6):
            ledger.append_event("ROUTING_DECISION", f"tenant-{i}", {"tier": "fast_slm", "tokens": 1200 * i}, 1797200000 + i)
        self.assertTrue(ledger.verify_chain())
        ledger._entries[2]["metadata"]["tokens"] = 999999
        self.assertFalse(ledger.verify_chain())

    def test_non_monotonic_timestamp_and_short_key_rejected(self) -> None:
        with self.assertRaises(ValueError):
            TokenFinOpsAuditLedger(b"short")
        ledger = TokenFinOpsAuditLedger(b"0123456789abcdef0123456789abcdef")
        ledger.append_event("BUDGET_CHECK", "t1", {"usd": 1.2}, 1797200100)
        with self.assertRaises(ValueError):
            ledger.append_event("BUDGET_CHECK", "t1", {"usd": 1.3}, 1797200050)


class TestSecretRejectionSweep(unittest.TestCase):
    pass


def _attach_secret_rejection_tests() -> None:
    bad_samples = [
        ("openai", "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456"),
        ("anthropic", "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz"),
        ("aws", "AKIAIOSFODNN7EXAMPLE"),
        ("jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"),
        ("gcp", "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"),
    ]
    for idx, (label, tok) in enumerate(bad_samples):
        def make_fn(secret_val: str) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                self.assertTrue(contains_raw_llm_secret({"prompt_preview": secret_val}))
                ledger = TokenFinOpsAuditLedger(b"0123456789abcdef0123456789abcdef")
                with self.assertRaises(TokenFinOpsSecurityError):
                    ledger.append_event("TRACE", "t1", {"secret": secret_val}, 1797200000)
            return test_fn
        setattr(TestSecretRejectionSweep, f"test_reject_secret_{idx}_{label}", make_fn(tok))


_attach_secret_rejection_tests()


class TestCircuitBreakerMatrix(unittest.TestCase):
    pass


def _attach_circuit_breaker_tests() -> None:
    breaker = TokenSpendCircuitBreaker()
    signal_cases = [
        ("hourly_burn_multiplier", 4.5, "HOURLY_BURN_SPIKE"),
        ("tenant_quota_utilization_pct", 105.0, "TENANT_QUOTA_EXHAUSTED"),
        ("kv_cache_hit_ratio", 0.30, "KV_CACHE_COLLAPSE"),
        ("avg_agent_loop_steps", 8.0, "AGENT_LOOP_RUNAWAY"),
        ("provider_429_rate_pct", 22.0, "PROVIDER_RATE_LIMIT_STORM"),
        ("p95_output_tokens", 6000.0, "OUTPUT_TOKEN_BLOAT"),
        ("unattributed_spend_pct", 18.0, "UNATTRIBUTED_SHADOW_TRAFFIC"),
    ]
    for mask in range(128):
        def make_fn(m: int) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                sigs: Dict[str, float] = {"hourly_burn_multiplier": 1.0, "tenant_quota_utilization_pct": 40.0, "kv_cache_hit_ratio": 0.85, "avg_agent_loop_steps": 3.0, "provider_429_rate_pct": 1.0, "p95_output_tokens": 800.0, "unattributed_spend_pct": 1.0}
                expected: List[str] = []
                for bit, (key, bad_val, name) in enumerate(signal_cases):
                    if m & (1 << bit):
                        sigs[key] = bad_val
                        expected.append(name)
                res = breaker.evaluate(sigs)
                self.assertEqual(res["triggered_signals"], expected)
                if "TENANT_QUOTA_EXHAUSTED" in expected or len(expected) >= 3:
                    self.assertEqual(res["action"], "HARD_QUOTA_OPEN")
                elif "KV_CACHE_COLLAPSE" in expected or len(expected) == 2:
                    self.assertEqual(res["action"], "FORCE_CACHE_ONLY")
                elif len(expected) == 1:
                    self.assertEqual(res["action"], "DOWNGRADE_TIER")
                else:
                    self.assertEqual(res["action"], "NOMINAL")
            return test_fn
        setattr(TestCircuitBreakerMatrix, f"test_breaker_mask_{mask:03d}", make_fn(mask))


_attach_circuit_breaker_tests()


class TestReleaseGate(unittest.TestCase):
    def test_release_gate_allows_clean_state(self) -> None:
        rep = audit_token_finops_policy(build_hardened_token_finops_policy())
        ledger = TokenFinOpsAuditLedger(b"0123456789abcdef0123456789abcdef")
        ledger.append_event("GATE_INIT", "prod", {"status": "ok"}, 1797200000)
        self.assertEqual(TokenFinOpsReleaseGate().evaluate_release(audit_report=rep, ledger=ledger, runtime_signals={"kv_cache_hit_ratio": 0.84})["decision"], "ALLOW")

    def test_release_gate_blocks_on_error(self) -> None:
        pol = build_hardened_token_finops_policy()
        pol["governance"]["telemetry_pii_scrubber_enabled"] = False
        rep = audit_token_finops_policy(pol)
        ledger = TokenFinOpsAuditLedger(b"0123456789abcdef0123456789abcdef")
        self.assertEqual(TokenFinOpsReleaseGate().evaluate_release(audit_report=rep, ledger=ledger, runtime_signals={"kv_cache_hit_ratio": 0.84})["decision"], "BLOCK")


if __name__ == "__main__":
    unittest.main()
