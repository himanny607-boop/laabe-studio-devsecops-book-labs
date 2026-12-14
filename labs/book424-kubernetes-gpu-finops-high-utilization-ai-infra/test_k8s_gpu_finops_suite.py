#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 424 Kubernetes GPU FinOps & High-Utilization AI Infra."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from gpu_binpacking_mig_engine import (
    GpuUtilizationChargebackLedger,
    KarpenterGpuSpotArbitrageEngine,
    MigSliceBinPackingPlanner,
)
from k8s_gpu_finops_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_k8s_gpu_policy,
    build_hardened_k8s_gpu_policy,
    clone_and_mutate,
    export_k8s_gpu_sarif,
)
from kgpu_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    K8sGpuAttestationLedger,
    K8sGpuDriftMonitor,
    K8sGpuReleaseGate,
    K8sGpuSecurityError,
    build_healthy_telemetry,
    contains_sensitive_gpu_secret,
)


class TestK8sGpuPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_k8s_gpu_policy(build_hardened_k8s_gpu_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("KGPU003")
        sarif = export_k8s_gpu_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "KGPU003")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_k8s_gpu_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestK8sGpuPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_k8s_gpu_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_k8s_gpu_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestK8sGpuPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestK8sGpuBinPackingAndChargeback(unittest.TestCase):
    def test_mig_binpacking_eliminates_wasted_gpus(self) -> None:
        res = MigSliceBinPackingPlanner().pack_pods([40, 20, 20, 40, 20, 10], gpu_vram_capacity_gb=80)
        self.assertEqual(res["gpus_used"], 2)
        self.assertEqual(res["gpus_saved"], 4)
        self.assertTrue(res["high_utilization_met"])
        self.assertGreaterEqual(res["vram_packing_efficiency_pct"], 90.0)

    def test_mig_binpacking_invalid_input_raises(self) -> None:
        with self.assertRaises(ValueError):
            MigSliceBinPackingPlanner().pack_pods([], gpu_vram_capacity_gb=80)

    def test_karpenter_spot_arbitrage_savings(self) -> None:
        res = KarpenterGpuSpotArbitrageEngine().evaluate_fleet_mix(
            total_gpu_hours=1000,
            reserved_ratio=0.55,
            spot_ratio=0.30,
            ondemand_rate_cents_per_hr=400,
        )
        self.assertTrue(res["finops_target_met"])
        self.assertGreaterEqual(res["blended_savings_pct"], 40.0)

    def test_gpu_chargeback_ledger_zero_imbalance(self) -> None:
        ledger = GpuUtilizationChargebackLedger()
        ledger.post_namespace_charge("tx-1", "ns-llm-serving", "pool-h100", 120, 2500)
        ledger.post_namespace_charge("tx-2", "ns-rag-embed", "pool-l40s", 240, 900)
        rec = ledger.reconcile()
        self.assertTrue(rec["balanced"])
        self.assertEqual(rec["imbalance_micro_cents"], 0)


for _req_a in (10, 20, 40):
    for _req_b in (10, 20, 30, 40, 60):
        def _mk_pack(ra: int = _req_a, rb: int = _req_b):
            def _t(self: unittest.TestCase) -> None:
                res = MigSliceBinPackingPlanner().pack_pods([ra, rb, 20], gpu_vram_capacity_gb=80)
                self.assertEqual(res["pods_scheduled"], 3)
                self.assertGreaterEqual(res["gpus_used"], 1)
            return _t
        setattr(TestK8sGpuBinPackingAndChargeback, f"test_pack_{_req_a}_{_req_b}", _mk_pack())


class TestK8sGpuLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = K8sGpuAttestationLedger("super-secret-k8s-gpu-hmac-2027")
        ledger.append("karpenter-ctrl", "consolidate_nodepool", {"gpus_reclaimed": 6, "utilization": 81.0})
        ledger.append("kueue-ctrl", "update_cohort_quota", {"cohort": "inference", "share": 0.65})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["gpus_reclaimed"] = 0
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_secrets(self) -> None:
        ledger = K8sGpuAttestationLedger("super-secret-k8s-gpu-hmac-2027")
        with self.assertRaises(K8sGpuSecurityError):
            ledger.append("karpenter-ctrl", "bad", {"auth": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"})
        self.assertTrue(contains_sensitive_gpu_secret("AKIA" + "IOSFODNN7EXAMPLE"))

    def test_healthy_gate_approves(self) -> None:
        res = K8sGpuReleaseGate().evaluate(build_hardened_k8s_gpu_policy(), self.healthy_tel, 95.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_efficiency_score_blocks_gate(self) -> None:
        res = K8sGpuReleaseGate().evaluate(build_hardened_k8s_gpu_policy(), self.healthy_tel, 68.0)
        self.assertFalse(res["approved"])
        self.assertIn("EFFICIENCY_SCORE_BELOW_85", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = K8sGpuDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestK8sGpuLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [0.10, 0.55], DRIFT_PAIRS), 427))
for _idx, (_rid, _res_ratio, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, res_ratio: float = _res_ratio, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_k8s_gpu_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            arb = KarpenterGpuSpotArbitrageEngine().evaluate_fleet_mix(1000, res_ratio, 0.30, 400)
            score = 95.0 if arb["finops_target_met"] else 70.0
            gate = K8sGpuReleaseGate().evaluate(p, tel, score)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestK8sGpuLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_r{int(_res_ratio * 100)}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
