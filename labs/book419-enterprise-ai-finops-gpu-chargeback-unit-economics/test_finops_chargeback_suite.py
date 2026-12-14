#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 419 Enterprise AI FinOps & GPU Chargeback Engineering."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from finops_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    FinOpsAttestationLedger,
    FinOpsDriftMonitor,
    FinOpsReleaseGate,
    FinOpsSecurityError,
    build_healthy_telemetry,
    contains_sensitive_finops_secret,
)
from finops_chargeback_unit_engine import (
    BoardUnitEconomicsLedger,
    GpuChargebackCalculator,
    ModelTierCostRouter,
)
from finops_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_finops_policy,
    build_hardened_finops_policy,
    clone_and_mutate,
    export_finops_sarif,
)


class TestFinOpsPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_finops_policy(build_hardened_finops_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("FINOPS003")
        sarif = export_finops_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "FINOPS003")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_finops_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestFinOpsPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_finops_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_finops_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestFinOpsPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestFinOpsChargebackAndUnitEngines(unittest.TestCase):
    def test_gpu_chargeback_reconciles_idle_pool_exactly(self) -> None:
        workloads = [
            {"job_id": "job-1", "tenant": "team-search", "gpu_seconds": 3000},
            {"job_id": "job-1", "tenant": "team-search", "gpu_seconds": 3000},
            {"job_id": "job-2", "tenant": "team-copilot", "gpu_seconds": 6000},
        ]
        rep = GpuChargebackCalculator().allocate(workloads, gpu_rate_micro_cents_per_sec=1200, shared_idle_pool_cents=1500)
        self.assertEqual(rep["unique_jobs"], 2)
        self.assertEqual(rep["duplicate_jobs_dropped"], 1)
        self.assertEqual(rep["total_gpu_seconds"], 9000)
        self.assertEqual(rep["reconciled_total_cents"], rep["direct_cents"] + 1500)

    def test_chargeback_invalid_inputs_raise(self) -> None:
        with self.assertRaises(ValueError):
            GpuChargebackCalculator().allocate([], gpu_rate_micro_cents_per_sec=100)

    def test_model_tier_routing_achieves_target_savings(self) -> None:
        res = ModelTierCostRouter().evaluate_mix(
            total_requests=100_000,
            compact_routed_ratio=0.70,
            flagship_cost_per_req_micro_cents=900,
            compact_cost_per_req_micro_cents=120,
            cache_hit_ratio=0.72,
        )
        self.assertTrue(res["finops_target_met"])
        self.assertGreaterEqual(res["cost_reduction_pct"], 50.0)

    def test_board_economics_ledger_zero_imbalance(self) -> None:
        ledger = BoardUnitEconomicsLedger()
        ledger.post_chargeback("cb-001", "cc_copilot", "gpu_h100_pool", 450_000)
        ledger.post_chargeback("cb-002", "cc_rag", "gpu_h100_pool", 280_000)
        res = ledger.evaluate_board_economics(
            ai_arr_usd=2_400_000.0,
            gpu_inference_cogs_usd=420_000.0,
            token_api_cogs_usd=180_000.0,
            vector_infra_cogs_usd=75_000.0,
        )
        self.assertEqual(res["imbalance_micro_cents"], 0)
        self.assertTrue(res["board_margin_healthy"])
        self.assertGreaterEqual(res["ai_gross_margin_pct"], 70.0)


for _gpu_sec in (600, 3600, 14400):
    for _rate in (400, 800, 1200, 2000, 3500):
        def _mk_alloc(gpu_sec: int = _gpu_sec, rate: int = _rate):
            def _t(self: unittest.TestCase) -> None:
                rep = GpuChargebackCalculator().allocate(
                    [{"job_id": "j1", "tenant": "t1", "gpu_seconds": gpu_sec},
                     {"job_id": "j1", "tenant": "t1", "gpu_seconds": gpu_sec}],
                    gpu_rate_micro_cents_per_sec=rate,
                    shared_idle_pool_cents=250,
                )
                self.assertEqual(rep["total_gpu_seconds"], gpu_sec)
                self.assertEqual(rep["duplicate_jobs_dropped"], 1)
            return _t
        setattr(TestFinOpsChargebackAndUnitEngines, f"test_alloc_{_gpu_sec}_{_rate}", _mk_alloc())


class TestFinOpsLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = FinOpsAttestationLedger("super-secret-finops-hmac-2027")
        ledger.append("finops-bot", "publish_chargeback", {"month": "2027-02", "variance_pct": 0.12})
        ledger.append("cfo-office", "approve_unit_econ", {"gross_margin_pct": 72.5})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["month"] = "tampered"
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_api_and_billing_secrets(self) -> None:
        ledger = FinOpsAttestationLedger("super-secret-finops-hmac-2027")
        with self.assertRaises(FinOpsSecurityError):
            ledger.append("finops-bot", "bad", {"openai": "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWx"})
        self.assertTrue(contains_sensitive_finops_secret("AKIA" + "IOSFODNN7EXAMPLE"))

    def test_healthy_gate_approves(self) -> None:
        res = FinOpsReleaseGate().evaluate(build_hardened_finops_policy(), self.healthy_tel, 96.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_economics_score_blocks_gate(self) -> None:
        res = FinOpsReleaseGate().evaluate(build_hardened_finops_policy(), self.healthy_tel, 71.0)
        self.assertFalse(res["approved"])
        self.assertIn("ECONOMICS_SCORE_BELOW_85", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = FinOpsDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestFinOpsLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [0.15, 0.72], DRIFT_PAIRS), 427))
for _idx, (_rid, _compact, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, compact: float = _compact, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_finops_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            router = ModelTierCostRouter().evaluate_mix(50_000, compact, 900, 120, 0.70)
            score = 96.0 if router["finops_target_met"] else 74.0
            gate = FinOpsReleaseGate().evaluate(p, tel, score)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestFinOpsLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_c{int(_compact * 100)}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
