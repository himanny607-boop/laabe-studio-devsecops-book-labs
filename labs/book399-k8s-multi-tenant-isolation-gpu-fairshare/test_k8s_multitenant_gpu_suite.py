#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 399 Companion Lab (Lab #152) — 630 Offline Unit Test Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy
from typing import Any, Callable, Dict

from k8s_gpu_fairshare_isolation_engine import (
    DominantResourceFairnessPlanner,
    MigGpuPartitionAllocator,
    NoisyNeighborContainmentSimulator,
    TenantGpuQuotaSample,
    UnsafeMultiTenantIsolationError,
)
from k8s_isolation_attestation_ledger_and_gate import (
    K8sIsolationAttestationLedger,
    K8sIsolationDriftMonitor,
    K8sIsolationReleaseGate,
    K8sIsolationSecurityError,
    contains_sensitive_k8s_secret,
)
from k8s_multitenant_gpu_policy_auditor import (
    RULE_CATALOG,
    audit_k8s_multitenant_gpu_policy,
    build_hardened_k8s_multitenant_gpu_policy,
)

RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "KMGF001": lambda p: p["namespace_and_security"].__setitem__("default_deny_network_policy_enforced", False),
    "KMGF002": lambda p: p["namespace_and_security"].__setitem__("pod_security_standard_restricted", False),
    "KMGF003": lambda p: p["namespace_and_security"].__setitem__("quota_and_limitrange_coverage_pct", 60.0),
    "KMGF004": lambda p: p["namespace_and_security"].__setitem__("system_critical_priority_isolated", False),
    "KMGF005": lambda p: p["noisy_neighbor_and_gpu"].__setitem__("max_tenant_gpu_burst_pct", 80.0),
    "KMGF006": lambda p: p["noisy_neighbor_and_gpu"].__setitem__("apf_tenant_fairshare_enabled", False),
    "KMGF007": lambda p: p["noisy_neighbor_and_gpu"].__setitem__("ephemeral_storage_cap_gb", 250),
    "KMGF008": lambda p: p["noisy_neighbor_and_gpu"].__setitem__("gpu_isolation_mode", "SHARED_UNISOLATED"),
    "KMGF009": lambda p: p["namespace_and_security"].__setitem__("host_namespace_mounts_blocked", False),
    "KMGF010": lambda p: p["noisy_neighbor_and_gpu"].__setitem__("cgroup_v2_memory_qos_enabled", False),
    "KMGF011": lambda p: p["slo_and_governance"].__setitem__("cross_az_skew_pct_max", 40.0),
    "KMGF012": lambda p: p["noisy_neighbor_and_gpu"].__setitem__("idle_gpu_preemption_minutes", 90),
    "KMGF013": lambda p: p["namespace_and_security"].__setitem__("ebpf_l7_and_imds_blocked", False),
    "KMGF014": lambda p: p["noisy_neighbor_and_gpu"].__setitem__("drf_kueue_fairshare_enabled", False),
    "KMGF015": lambda p: p["slo_and_governance"].__setitem__("p99_schedule_wait_sec_max", 120.0),
    "KMGF016": lambda p: p["namespace_and_security"].__setitem__("mtls_spiffe_and_kms_enabled", False),
    "KMGF017": lambda p: p["slo_and_governance"].__setitem__("mandatory_tenant_chargeback_labels", False),
    "KMGF018": lambda p: p["slo_and_governance"].__setitem__("noisy_neighbor_drill_days_max", 120),
}

DRIFT_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "api_p99_latency_ms": lambda t: t.__setitem__("api_p99_latency_ms", 620.0),
    "noisy_neighbor_throttle_pct": lambda t: t.__setitem__("noisy_neighbor_throttle_pct", 18.0),
    "gpu_fairshare_skew_pct": lambda t: t.__setitem__("gpu_fairshare_skew_pct", 32.0),
    "gpu_utilization_pct": lambda t: t.__setitem__("gpu_utilization_pct", 28.0),
    "oom_kill_per_hour": lambda t: t.__setitem__("oom_kill_per_hour", 7.0),
    "unisolated_pod_count": lambda t: t.__setitem__("unisolated_pod_count", 3.0),
    "schedule_queue_wait_sec": lambda t: t.__setitem__("schedule_queue_wait_sec", 75.0),
}


class TestK8sMultitenantGpuAuditor(unittest.TestCase):
    def test_hardened_baseline_passes_all_18_rules_and_sarif(self) -> None:
        rep = audit_k8s_multitenant_gpu_policy(build_hardened_k8s_multitenant_gpu_policy())
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["score"], 100.0)
        self.assertEqual(rep["sarif"]["version"], "2.1.0")
        self.assertEqual(len(rep["sarif"]["runs"][0]["tool"]["driver"]["rules"]), 18)

    def test_empty_policy_triggers_all_18_rules(self) -> None:
        rep = audit_k8s_multitenant_gpu_policy({})
        self.assertFalse(rep["passed"])
        self.assertEqual(rep["error_count"] + rep["warning_count"], 18)


for _rid, _mut in RULE_MUTATIONS.items():
    def _mk_single(rid: str = _rid, mut: Callable[[Dict[str, Any]], None] = _mut):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_k8s_multitenant_gpu_policy()
            mut(p)
            rep = audit_k8s_multitenant_gpu_policy(p)
            self.assertFalse(rep["passed"])
            self.assertIn(rid, {f["rule_id"] for f in rep["findings"]})
        return _t
    setattr(TestK8sMultitenantGpuAuditor, f"test_single_rule_{_rid}", _mk_single())

for _ra, _rb in itertools.combinations(sorted(RULE_MUTATIONS.keys()), 2):
    def _mk_pair(ra: str = _ra, rb: str = _rb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_k8s_multitenant_gpu_policy()
            RULE_MUTATIONS[ra](p)
            RULE_MUTATIONS[rb](p)
            rep = audit_k8s_multitenant_gpu_policy(p)
            ids = {f["rule_id"] for f in rep["findings"]}
            self.assertIn(ra, ids)
            self.assertIn(rb, ids)
        return _t
    setattr(TestK8sMultitenantGpuAuditor, f"test_pair_{_ra}_{_rb}", _mk_pair())


class TestK8sGpuFairshareEngines(unittest.TestCase):
    def test_drf_planner_healthy(self) -> None:
        samples = [
            TenantGpuQuotaSample("tenant-a", 8.0, 256.0, 120.0),
            TenantGpuQuotaSample("tenant-b", 6.0, 192.0, 90.0),
            TenantGpuQuotaSample("tenant-c", 6.0, 192.0, 80.0),
        ]
        rep = DominantResourceFairnessPlanner().analyze(samples, 32.0, 1024.0, 35.0, strict=True)
        self.assertLessEqual(rep["max_dominant_share_pct"], 35.0)
        self.assertGreater(rep["cluster_gpu_allocated_pct"], 50.0)

    def test_drf_planner_rejects_noisy_gpu_monopoly(self) -> None:
        samples = [
            TenantGpuQuotaSample("tenant-greedy", 24.0, 256.0, 500.0),
            TenantGpuQuotaSample("tenant-b", 2.0, 64.0, 20.0),
        ]
        with self.assertRaises(UnsafeMultiTenantIsolationError):
            DominantResourceFairnessPlanner().analyze(samples, 32.0, 1024.0, 35.0, strict=True)

    def test_mig_allocator_and_strict_guard(self) -> None:
        ok = MigGpuPartitionAllocator().allocate(["1g.10gb", "2g.20gb", "3g.40gb"], 7, 2, 78.0, strict=True)
        self.assertTrue(ok["hardware_isolated"])
        with self.assertRaises(UnsafeMultiTenantIsolationError):
            MigGpuPartitionAllocator().allocate(["7g.80gb", "7g.80gb", "3g.40gb"], 7, 2, 78.0, strict=True)

    def test_noisy_neighbor_containment_simulator(self) -> None:
        rep = NoisyNeighborContainmentSimulator().simulate({"t1": 150.0, "t2": 180.0, "t3": 240.0}, 200.0, 0)
        self.assertEqual(rep["throttled_tenants"], 1)
        self.assertGreaterEqual(rep["isolation_readiness_score_pct"], 90.0)


for _g_a in (4.0, 6.0, 8.0):
    for _cap in (32.0, 40.0, 48.0):
        def _mk_drf(ga: float = _g_a, cap: float = _cap):
            def _t(self: unittest.TestCase) -> None:
                samples = [
                    TenantGpuQuotaSample("t1", ga, 128.0, 80.0),
                    TenantGpuQuotaSample("t2", ga, 128.0, 80.0),
                ]
                rep = DominantResourceFairnessPlanner().analyze(samples, cap, 1024.0, 35.0, strict=True)
                self.assertLessEqual(rep["max_dominant_share_pct"], 35.0)
            return _t
        setattr(TestK8sGpuFairshareEngines, f"test_drf_grid_g{int(_g_a)}_c{int(_cap)}", _mk_drf())


class TestK8sAttestationDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = {
            "api_p99_latency_ms": 85.0,
            "noisy_neighbor_throttle_pct": 0.8,
            "gpu_fairshare_skew_pct": 6.5,
            "gpu_utilization_pct": 81.0,
            "oom_kill_per_hour": 0.0,
            "unisolated_pod_count": 0.0,
            "schedule_queue_wait_sec": 7.5,
        }

    def test_ledger_chain_verifies_and_detects_tamper(self) -> None:
        ledger = K8sIsolationAttestationLedger("super-secret-k8s-hmac-key-2027")
        ledger.append("platform-ops", "apply_kueue_quota", {"tenant": "ml-prod", "gpu_cap": 25})
        ledger.append("gpu-ctrl", "rebalance_mig", {"node": "gpu-04", "profile": "3g.40gb"})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["details"]["gpu_cap"] = 99
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_raw_k8s_secrets(self) -> None:
        ledger = K8sIsolationAttestationLedger("super-secret-k8s-hmac-key-2027")
        with self.assertRaises(K8sIsolationSecurityError):
            ledger.append("ops", "bad_cfg", {"tok": "kubeconfig_token_abc123456789"})
        self.assertTrue(contains_sensitive_k8s_secret("AKIAIOSFODNN7EXAMPLE"))

    def test_healthy_gate_approves(self) -> None:
        res = K8sIsolationReleaseGate().evaluate(build_hardened_k8s_multitenant_gpu_policy(), self.healthy_tel, 96.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = K8sIsolationDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestK8sAttestationDriftAndGate, f"test_single_drift_{_s}", _mk_drift())

ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# len(ERROR_RULES) == 12; 12 * 2 * 21 = 504 -> islice 424 for exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, ["1g.10gb", "3g.40gb"], DRIFT_PAIRS), 424))
# 2 + 18 + 153 + 4 + 9 + 3 + 7 + 424 + 10 = 630 tests
for _idx, (_rid, _mig, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, mig: str = _mig, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_k8s_multitenant_gpu_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            alloc = MigGpuPartitionAllocator().allocate([mig], 7, 1, 78.0, strict=True)
            score = 96.0 if alloc["hardware_isolated"] else 50.0
            gate = K8sIsolationReleaseGate().evaluate(p, tel, score)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(sa, gate["blocking_reasons"])
            self.assertIn(sb, gate["blocking_reasons"])
        return _t
    setattr(TestK8sAttestationDriftAndGate, f"test_integrated_k8s_gate_stress_{_idx:03d}", _mk_stress())

for _idx, _rid in enumerate(ERROR_RULES[:10], start=1):
    def _mk_low_eff(rid: str = _rid):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_k8s_multitenant_gpu_policy()
            RULE_MUTATIONS[rid](p)
            gate = K8sIsolationReleaseGate().evaluate(p, self.healthy_tel, 62.0)
            self.assertFalse(gate["approved"])
            self.assertIn("isolation_readiness_below_88", gate["blocking_reasons"])
            self.assertIn(rid, gate["blocking_reasons"])
        return _t
    setattr(TestK8sAttestationDriftAndGate, f"test_low_readiness_blocks_{_idx:02d}", _mk_low_eff())


if __name__ == "__main__":
    unittest.main()
