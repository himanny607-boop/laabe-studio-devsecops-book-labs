#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 452 LLM Inference Margin Engineering."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from lime_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    LimeAttestationLedger,
    LimeDriftMonitor,
    LimeReleaseGate,
    LimeSecurityError,
    build_healthy_telemetry,
    contains_sensitive_lime_secret,
)
from llm_margin_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_lime_policy,
    build_hardened_lime_policy,
    clone_and_mutate,
    export_lime_sarif,
)
from prompt_cache_batch_routing_engine import (
    BatchApiAndTieredModelRouter,
    InferenceGrossMarginMicroCentLedger,
    PromptCacheAndPrefixSavingsEngine,
)


class TestLimePolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_lime_policy(build_hardened_lime_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("LIME004")
        sarif = export_lime_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "LIME004")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_lime_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestLimePolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_lime_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_lime_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestLimePolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestPromptCacheRouterAndMarginLedger(unittest.TestCase):
    def test_prompt_caching_savings_and_buster_detection(self) -> None:
        sys_prefix = "You are a deterministic enterprise billing classifier." * 20
        reqs = [
            {"request_id": f"r{i}", "static_prefix": sys_prefix, "prefix_tokens": 4096, "dynamic_tokens": 256}
            for i in range(6)
        ]
        rep = PromptCacheAndPrefixSavingsEngine().evaluate_prompts(reqs)
        self.assertTrue(rep["prefix_hygiene_clean"])
        self.assertEqual(rep["cache_hits"], 5)
        self.assertGreater(rep["input_savings_pct"], 65.0)

        busted = PromptCacheAndPrefixSavingsEngine().evaluate_prompts([
            {"request_id": "bad", "static_prefix": "2027-01-12T10:15:00Z system", "prefix_tokens": 2048, "dynamic_tokens": 100}
        ])
        self.assertFalse(busted["prefix_hygiene_clean"])
        self.assertEqual(busted["violation_count"], 1)

    def test_batch_api_and_tiered_router_reduces_cogs(self) -> None:
        jobs = [
            {"job_id": "j1", "complexity_score": 0.20, "is_interactive": False, "total_tokens": 100_000, "tier_eval_parity_pct": 99.0},
            {"job_id": "j2", "complexity_score": 0.60, "is_interactive": True, "total_tokens": 80_000, "tier_eval_parity_pct": 98.5},
            {"job_id": "j3", "complexity_score": 0.90, "is_interactive": True, "total_tokens": 40_000, "tier_eval_parity_pct": 100.0},
        ]
        rep = BatchApiAndTieredModelRouter().route_workloads(jobs)
        self.assertTrue(rep["routing_compliant"])
        self.assertGreater(rep["cogs_reduction_pct"], 65.0)

    def test_inference_margin_micro_cent_zero_imbalance(self) -> None:
        tenants = [
            {"tenant_id": "acme-ent", "weighted_token_units": 510.0, "subscription_rev_usd": 12000.0},
            {"tenant_id": "globex-pro", "weighted_token_units": 320.0, "subscription_rev_usd": 8500.0},
            {"tenant_id": "initech-std", "weighted_token_units": 170.0, "subscription_rev_usd": 4500.0},
        ]
        res = InferenceGrossMarginMicroCentLedger().reconcile_tenant_margins(5250.37, tenants)
        self.assertTrue(res["reconciled"])
        self.assertEqual(res["imbalance_micro_cents"], 0)
        self.assertGreater(res["blended_gross_margin_pct"], 75.0)


for _comp in (0.15, 0.55, 0.90):
    for _tok in (10_000, 25_000, 50_000, 100_000, 200_000):
        def _mk_rt(c: float = _comp, tk: int = _tok):
            def _t(self: unittest.TestCase) -> None:
                rep = BatchApiAndTieredModelRouter().route_workloads([
                    {"job_id": f"w-{int(c*100)}-{tk}", "complexity_score": c, "is_interactive": False, "total_tokens": tk, "tier_eval_parity_pct": 99.2}
                ])
                self.assertTrue(rep["routing_compliant"])
                self.assertGreaterEqual(rep["cogs_reduction_pct"], 50.0)
            return _t
        setattr(TestPromptCacheRouterAndMarginLedger, f"test_route_c{int(_comp*100)}_t{_tok}", _mk_rt())


class TestLimeLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = LimeAttestationLedger("super-secret-lime-margin-router-key-2027")
        ledger.append("router-ci", "promote_cascade", {"mini_cutoff": 0.45})
        ledger.append("finops-lead", "enable_batch_offload", {"discount_pct": 50})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["mini_cutoff"] = 0.99
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_llm_api_keys_and_pii(self) -> None:
        ledger = LimeAttestationLedger("super-secret-lime-margin-router-key-2027")
        with self.assertRaises(LimeSecurityError):
            ledger.append("router", "bad", {"api_key": "sk-ant-" + "AbCdEf0123456789"})
        self.assertTrue(contains_sensitive_lime_secret("sk-proj-" + "AbCdEf0123456789"))

    def test_healthy_gate_approves(self) -> None:
        res = LimeReleaseGate().evaluate(build_hardened_lime_policy(), self.healthy_tel, 78.5)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_gross_margin_blocks_gate(self) -> None:
        res = LimeReleaseGate().evaluate(build_hardened_lime_policy(), self.healthy_tel, 58.0)
        self.assertFalse(res["approved"])
        self.assertIn("GROSS_MARGIN_BELOW_72_PCT", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = LimeDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestLimeLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 3 + 15 + 4 + 7 = 202; add 428 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [61.0, 78.5], DRIFT_PAIRS), 428))
for _idx, (_rid, _gm_pct, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, gm_pct: float = _gm_pct, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_lime_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            gate = LimeReleaseGate().evaluate(p, tel, gm_pct)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestLimeLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_m{int(_gm_pct)}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
