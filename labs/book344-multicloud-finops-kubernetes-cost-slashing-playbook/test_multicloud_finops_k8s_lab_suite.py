#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 344 Companion Lab (Lab #125) -- Comprehensive 485-Test Offline Unit Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only).
"""
from __future__ import annotations

import itertools
import unittest
from typing import Any, Callable, Dict, List, Tuple

from cloud_rightsizing_and_k8s_binpacking_engine import (
    PRICING_CATALOG,
    CrossAZEgressEstimator,
    K8sNodeBinPacker,
    WorkloadRightsizingEngine,
    WorkloadSpec,
    compare_cloud_migration_savings,
)
from focus_allocation_and_anomaly_ledger import (
    FOCUSCostNormalizer,
    FinOpsChargebackLedger,
    SpendAnomalyCircuitBreaker,
)
from multicloud_finops_k8s_auditor import (
    RULE_CATALOG,
    audit_multicloud_finops_policy,
    build_hardened_finops_baseline,
    clone_finops_policy,
)


def _mut_mcfn001(p: Dict[str, Any]) -> None:
    p["tagging"]["coverage_ratio"] = 0.85


def _mut_mcfn002(p: Dict[str, Any]) -> None:
    p["kubernetes"]["deployments_with_requests_limits_ratio"] = 0.90


def _mut_mcfn003(p: Dict[str, Any]) -> None:
    p["kubernetes"]["avg_cpu_utilization"] = 0.18


def _mut_mcfn004(p: Dict[str, Any]) -> None:
    p["compute"]["spot_stateless_ratio"] = 0.20


def _mut_mcfn005(p: Dict[str, Any]) -> None:
    p["compute"]["commitment_coverage_ratio"] = 0.30


def _mut_mcfn006(p: Dict[str, Any]) -> None:
    p["storage_and_network"]["orphaned_volumes"] = 14


def _mut_mcfn007(p: Dict[str, Any]) -> None:
    p["compute"]["nonprod_offhours_sleep"] = False


def _mut_mcfn008(p: Dict[str, Any]) -> None:
    p["storage_and_network"]["vpc_gateway_endpoints_enabled"] = False


def _mut_mcfn009(p: Dict[str, Any]) -> None:
    p["storage_and_network"]["lifecycle_tiering_enabled"] = False


def _mut_mcfn010(p: Dict[str, Any]) -> None:
    p["gpu_accelerators"]["avg_gpu_utilization"] = 0.15


def _mut_mcfn011(p: Dict[str, Any]) -> None:
    p["kubernetes"]["consolidation_enabled"] = False


def _mut_mcfn012(p: Dict[str, Any]) -> None:
    p["compute"]["arm64_adoption_ratio"] = 0.10


def _mut_mcfn013(p: Dict[str, Any]) -> None:
    p["observability"]["hot_log_retention_days"] = 90


def _mut_mcfn014(p: Dict[str, Any]) -> None:
    p["storage_and_network"]["idle_load_balancers"] = 5


def _mut_mcfn015(p: Dict[str, Any]) -> None:
    p["governance"]["anomaly_threshold_pct"] = 40.0


def _mut_mcfn016(p: Dict[str, Any]) -> None:
    p["databases"]["idle_connection_ratio"] = 0.82


def _mut_mcfn017(p: Dict[str, Any]) -> None:
    p["kubernetes"]["namespace_quota_enforced"] = False


def _mut_mcfn018(p: Dict[str, Any]) -> None:
    p["governance"]["hmac_ledger_enabled"] = False


RULE_MUTATORS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "MCFN001": _mut_mcfn001,
    "MCFN002": _mut_mcfn002,
    "MCFN003": _mut_mcfn003,
    "MCFN004": _mut_mcfn004,
    "MCFN005": _mut_mcfn005,
    "MCFN006": _mut_mcfn006,
    "MCFN007": _mut_mcfn007,
    "MCFN008": _mut_mcfn008,
    "MCFN009": _mut_mcfn009,
    "MCFN010": _mut_mcfn010,
    "MCFN011": _mut_mcfn011,
    "MCFN012": _mut_mcfn012,
    "MCFN013": _mut_mcfn013,
    "MCFN014": _mut_mcfn014,
    "MCFN015": _mut_mcfn015,
    "MCFN016": _mut_mcfn016,
    "MCFN017": _mut_mcfn017,
    "MCFN018": _mut_mcfn018,
}


class TestFinOpsBaselineAndSARIF(unittest.TestCase):
    def test_hardened_baseline_passes_all_18_rules(self) -> None:
        rep = audit_multicloud_finops_policy(build_hardened_finops_baseline())
        self.assertTrue(rep.passed)
        self.assertEqual(rep.error_count, 0)
        self.assertEqual(rep.warning_count, 0)
        self.assertEqual(rep.rules_evaluated, 18)
        self.assertEqual(len(rep.policy_sha256), 64)

    def test_sarif_export_on_pass(self) -> None:
        rep = audit_multicloud_finops_policy(build_hardened_finops_baseline())
        sarif = rep.to_sarif()
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"], [])
        self.assertTrue(sarif["runs"][0]["properties"]["passed"])

    def test_sarif_export_on_all_18_failures(self) -> None:
        pol = build_hardened_finops_baseline()
        for fn in RULE_MUTATORS.values():
            fn(pol)
        rep = audit_multicloud_finops_policy(pol)
        self.assertFalse(rep.passed)
        self.assertEqual(set(rep.rule_ids()), set(RULE_CATALOG.keys()))
        sarif = rep.to_sarif()
        self.assertEqual(len(sarif["runs"][0]["results"]), 18)
        self.assertFalse(sarif["runs"][0]["properties"]["passed"])

    def test_finding_dict_fields(self) -> None:
        pol = build_hardened_finops_baseline()
        _mut_mcfn001(pol)
        rep = audit_multicloud_finops_policy(pol)
        d = rep.findings[0].to_dict()
        self.assertEqual(set(d.keys()), {"rule_id", "severity", "cwe", "resource", "message", "remediation"})

    def test_deterministic_policy_sha256(self) -> None:
        r1 = audit_multicloud_finops_policy(build_hardened_finops_baseline())
        r2 = audit_multicloud_finops_policy(build_hardened_finops_baseline())
        self.assertEqual(r1.policy_sha256, r2.policy_sha256)


class TestSingleRuleIsolation(unittest.TestCase):
    pass


def _make_single_test(rid: str, mutator: Callable[[Dict[str, Any]], None]) -> Callable[[unittest.TestCase], None]:
    def _test(self: unittest.TestCase) -> None:
        pol = clone_finops_policy(build_hardened_finops_baseline())
        mutator(pol)
        rep = audit_multicloud_finops_policy(pol)
        self.assertFalse(rep.passed)
        self.assertEqual(rep.rule_ids(), [rid])
    return _test


for _rid, _fn in sorted(RULE_MUTATORS.items()):
    setattr(TestSingleRuleIsolation, f"test_single_{_rid.lower()}", _make_single_test(_rid, _fn))


class TestFinOpsBoundaryVariants(unittest.TestCase):
    pass


BOUNDARY_CASES: List[Tuple[str, str, Callable[[Dict[str, Any]], None], bool]] = [
    ("mcfn001_cov_98_ok", "MCFN001", lambda p: p["tagging"].__setitem__("coverage_ratio", 0.98), True),
    ("mcfn001_cov_979_fail", "MCFN001", lambda p: p["tagging"].__setitem__("coverage_ratio", 0.979), False),
    ("mcfn001_missing_owner_tag", "MCFN001", lambda p: p["tagging"].__setitem__("required_keys", ["cost_center", "env", "service"]), False),
    ("mcfn002_ratio_099_fail", "MCFN002", lambda p: p["kubernetes"].__setitem__("deployments_with_requests_limits_ratio", 0.99), False),
    ("mcfn003_cpu_35_ok", "MCFN003", lambda p: p["kubernetes"].__setitem__("avg_cpu_utilization", 0.35), True),
    ("mcfn003_cpu_34_fail", "MCFN003", lambda p: p["kubernetes"].__setitem__("avg_cpu_utilization", 0.34), False),
    ("mcfn003_mem_45_ok", "MCFN003", lambda p: p["kubernetes"].__setitem__("avg_mem_utilization", 0.45), True),
    ("mcfn003_mem_44_fail", "MCFN003", lambda p: p["kubernetes"].__setitem__("avg_mem_utilization", 0.44), False),
    ("mcfn004_spot_50_ok", "MCFN004", lambda p: p["compute"].__setitem__("spot_stateless_ratio", 0.50), True),
    ("mcfn004_spot_49_fail", "MCFN004", lambda p: p["compute"].__setitem__("spot_stateless_ratio", 0.49), False),
    ("mcfn004_pdb_off", "MCFN004", lambda p: p["compute"].__setitem__("pdb_configured", False), False),
    ("mcfn004_fallback_off", "MCFN004", lambda p: p["compute"].__setitem__("ondemand_fallback_enabled", False), False),
    ("mcfn005_comm_65_ok", "MCFN005", lambda p: p["compute"].__setitem__("commitment_coverage_ratio", 0.65), True),
    ("mcfn005_comm_64_fail", "MCFN005", lambda p: p["compute"].__setitem__("commitment_coverage_ratio", 0.64), False),
    ("mcfn006_eip_1_fail", "MCFN006", lambda p: p["storage_and_network"].__setitem__("unattached_public_ips", 1), False),
    ("mcfn006_reaper_8_fail", "MCFN006", lambda p: p["storage_and_network"].__setitem__("orphan_reaper_days", 8), False),
    ("mcfn006_reaper_7_ok", "MCFN006", lambda p: p["storage_and_network"].__setitem__("orphan_reaper_days", 7), True),
    ("mcfn008_topo_off", "MCFN008", lambda p: p["storage_and_network"].__setitem__("topology_aware_routing", False), False),
    ("mcfn009_multipart_7_ok", "MCFN009", lambda p: p["storage_and_network"].__setitem__("abort_incomplete_multipart_days", 7), True),
    ("mcfn009_multipart_8_fail", "MCFN009", lambda p: p["storage_and_network"].__setitem__("abort_incomplete_multipart_days", 8), False),
    ("mcfn010_gpu_40_ok", "MCFN010", lambda p: p["gpu_accelerators"].__setitem__("avg_gpu_utilization", 0.40), True),
    ("mcfn010_gpu_39_fail", "MCFN010", lambda p: p["gpu_accelerators"].__setitem__("avg_gpu_utilization", 0.39), False),
    ("mcfn010_idle_30_ok", "MCFN010", lambda p: p["gpu_accelerators"].__setitem__("idle_shutdown_minutes", 30), True),
    ("mcfn010_idle_31_fail", "MCFN010", lambda p: p["gpu_accelerators"].__setitem__("idle_shutdown_minutes", 31), False),
    ("mcfn010_mig_off", "MCFN010", lambda p: p["gpu_accelerators"].__setitem__("mig_or_timeslicing_enabled", False), False),
    ("mcfn011_delay_300_ok", "MCFN011", lambda p: p["kubernetes"].__setitem__("scale_down_delay_seconds", 300), True),
    ("mcfn011_delay_301_fail", "MCFN011", lambda p: p["kubernetes"].__setitem__("scale_down_delay_seconds", 301), False),
    ("mcfn012_arm_40_ok", "MCFN012", lambda p: p["compute"].__setitem__("arm64_adoption_ratio", 0.40), True),
    ("mcfn012_arm_39_fail", "MCFN012", lambda p: p["compute"].__setitem__("arm64_adoption_ratio", 0.39), False),
    ("mcfn013_log_30_ok", "MCFN013", lambda p: p["observability"].__setitem__("hot_log_retention_days", 30), True),
    ("mcfn013_log_31_fail", "MCFN013", lambda p: p["observability"].__setitem__("hot_log_retention_days", 31), False),
    ("mcfn013_card_off", "MCFN013", lambda p: p["observability"].__setitem__("high_cardinality_cap_enabled", False), False),
    ("mcfn014_snap_90_ok", "MCFN014", lambda p: p["storage_and_network"].__setitem__("max_orphan_snapshot_age_days", 90), True),
    ("mcfn014_snap_91_fail", "MCFN014", lambda p: p["storage_and_network"].__setitem__("max_orphan_snapshot_age_days", 91), False),
    ("mcfn015_anom_15_ok", "MCFN015", lambda p: p["governance"].__setitem__("anomaly_threshold_pct", 15.0), True),
    ("mcfn015_anom_151_fail", "MCFN015", lambda p: p["governance"].__setitem__("anomaly_threshold_pct", 15.1), False),
    ("mcfn015_http_hook_fail", "MCFN015", lambda p: p["governance"].__setitem__("alert_webhook_url", "http://insecure.local"), False),
    ("mcfn015_breaker_off", "MCFN015", lambda p: p["governance"].__setitem__("nonprod_budget_breaker", False), False),
    ("mcfn016_db_auto_off", "MCFN016", lambda p: p["databases"].__setitem__("storage_autoscaling_guarded", False), False),
    ("mcfn016_idle_60_ok", "MCFN016", lambda p: p["databases"].__setitem__("idle_connection_ratio", 0.60), True),
    ("mcfn016_idle_61_fail", "MCFN016", lambda p: p["databases"].__setitem__("idle_connection_ratio", 0.61), False),
    ("mcfn017_limit_range_off", "MCFN017", lambda p: p["kubernetes"].__setitem__("namespace_limit_range_enforced", False), False),
    ("mcfn018_focus_wrong", "MCFN018", lambda p: p["governance"].__setitem__("focus_schema_version", "0.5"), False),
    ("mcfn018_ret_365_ok", "MCFN018", lambda p: p["governance"].__setitem__("retention_days", 365), True),
    ("mcfn018_ret_364_fail", "MCFN018", lambda p: p["governance"].__setitem__("retention_days", 364), False),
]


def _make_boundary_test(rid: str, fn: Callable[[Dict[str, Any]], None], expect_pass: bool) -> Callable[[unittest.TestCase], None]:
    def _test(self: unittest.TestCase) -> None:
        pol = clone_finops_policy(build_hardened_finops_baseline())
        fn(pol)
        rep = audit_multicloud_finops_policy(pol)
        if expect_pass:
            self.assertTrue(rep.passed, f"Expected pass, got {rep.rule_ids()}")
        else:
            self.assertIn(rid, rep.rule_ids())
    return _test


for _name, _rid, _fn, _exp in BOUNDARY_CASES:
    setattr(TestFinOpsBoundaryVariants, f"test_boundary_{_name}", _make_boundary_test(_rid, _fn, _exp))


# 18 choose 2 = 153 pairwise failure combination tests!
class TestPairwiseFinOpsCombinations(unittest.TestCase):
    pass


def _make_pair_test(r1: str, r2: str) -> Callable[[unittest.TestCase], None]:
    def _test(self: unittest.TestCase) -> None:
        pol = clone_finops_policy(build_hardened_finops_baseline())
        RULE_MUTATORS[r1](pol)
        RULE_MUTATORS[r2](pol)
        rep = audit_multicloud_finops_policy(pol)
        self.assertFalse(rep.passed)
        self.assertEqual(set(rep.rule_ids()), {r1, r2})
    return _test


for _r1, _r2 in itertools.combinations(sorted(RULE_MUTATORS.keys()), 2):
    setattr(TestPairwiseFinOpsCombinations, f"test_pair_{_r1.lower()}_{_r2.lower()}", _make_pair_test(_r1, _r2))


class TestRightsizingBinPackingAndEgress(unittest.TestCase):
    def test_stateless_rightsizing_cuts_over_40_pct(self) -> None:
        eng = WorkloadRightsizingEngine(headroom_multiplier=1.25)
        spec = WorkloadSpec("checkout-api", requested_vcpu=4.0, requested_gib=16.0, p95_vcpu=1.6, p95_gib=6.4, replicas=20, stateless=True)
        rec = eng.evaluate_workload(spec, spot_fraction=0.60, arm64_discount=0.15)
        self.assertEqual(rec.recommended_vcpu, 2.0)
        self.assertEqual(rec.recommended_gib, 8.0)
        self.assertGreaterEqual(rec.savings_pct, 70.0)
        self.assertGreater(rec.monthly_savings_usd, 2000.0)

    def test_stateful_workload_excludes_spot_but_keeps_commitment(self) -> None:
        eng = WorkloadRightsizingEngine()
        spec = WorkloadSpec("orders-db", requested_vcpu=8.0, requested_gib=32.0, p95_vcpu=5.0, p95_gib=20.0, replicas=3, stateless=False)
        rec = eng.evaluate_workload(spec, spot_fraction=0.80, commitment_discount=0.37, arm64_discount=0.15)
        self.assertGreaterEqual(rec.savings_pct, 50.0)

    def test_invalid_rightsizing_inputs(self) -> None:
        with self.assertRaises(ValueError):
            WorkloadRightsizingEngine(headroom_multiplier=0.9)
        eng = WorkloadRightsizingEngine()
        with self.assertRaises(ValueError):
            eng.evaluate_workload(WorkloadSpec("bad", 2, 4, 1, 2, replicas=0))
        with self.assertRaises(ValueError):
            eng.evaluate_workload(WorkloadSpec("bad", 2, 4, 1, 2, replicas=1), spot_fraction=1.5)

    def test_k8s_binpacker_consolidates_fragmented_cluster(self) -> None:
        packer = K8sNodeBinPacker(node_vcpu=8.0, node_gib=32.0, node_hourly_usd=0.326)
        pods = [(1.5, 6.0)] * 20  # 30 vCPU, 120 GiB -> fits cleanly on 4 nodes instead of 10
        res = packer.consolidate(pods, current_nodes=10)
        self.assertEqual(res.nodes_after, 4)
        self.assertEqual(res.nodes_saved, 6)
        self.assertGreater(res.cpu_pack_efficiency, 0.90)
        self.assertGreater(res.monthly_savings_usd, 1400.0)

    def test_k8s_binpacker_invalid_pod_rejected(self) -> None:
        packer = K8sNodeBinPacker(node_vcpu=8.0, node_gib=32.0)
        with self.assertRaises(ValueError):
            packer.consolidate([(16.0, 4.0)], current_nodes=2)
        with self.assertRaises(ValueError):
            packer.consolidate([(1.0, 2.0)], current_nodes=0)

    def test_cross_az_and_nat_egress_savings(self) -> None:
        est = CrossAZEgressEstimator()
        out = est.estimate_savings(monthly_cross_az_gb=50_000, monthly_nat_object_store_gb=40_000)
        self.assertEqual(out["baseline_monthly_usd"], 2800.0)
        self.assertGreaterEqual(out["savings_pct"], 90.0)
        self.assertEqual(out["monthly_savings_usd"], 2550.0)

    def test_cloud_arm64_commitment_migration_all_three_clouds(self) -> None:
        pairs = [
            ("aws:m6i.2xlarge", "aws:m7g.2xlarge"),
            ("gcp:n2-standard-8", "gcp:t2a-standard-8"),
            ("azure:D8s_v5", "azure:D8ps_v5"),
        ]
        for src, dst in pairs:
            res = compare_cloud_migration_savings(src, dst, node_count=40, mode="commitment_1yr")
            self.assertGreaterEqual(res["savings_pct"], 45.0, f"{src}->{dst}")
            res_spot = compare_cloud_migration_savings(src, dst, node_count=40, mode="spot")
            self.assertGreaterEqual(res_spot["savings_pct"], 70.0, f"{src}->{dst} spot")


class TestFOCUSNormalizerBreakerAndLedger(unittest.TestCase):
    def setUp(self) -> None:
        self.norm = FOCUSCostNormalizer()
        self.ledger = FinOpsChargebackLedger(b"finops-hmac-signing-key-2027-prod")

    def test_focus_normalization_and_summary(self) -> None:
        rows = [
            {"provider": "aws", "service_name": "EKS", "region": "us-east-1", "billed_cost": 1200.0, "effective_cost": 800.0,
             "tags": {"cost_center": "CC-100", "env": "prod", "owner": "platform", "service": "checkout"}},
            {"provider": "gcp", "service_name": "GKE", "region": "us-central1", "billed_cost": 900.0, "effective_cost": 600.0,
             "tags": {"cost_center": "CC-200", "env": "prod", "owner": "ml", "service": "inference"}},
            {"provider": "azure", "service_name": "AKS", "region": "eastus", "billed_cost": 200.0, "effective_cost": 200.0,
             "tags": {"env": "dev"}},  # untagged -> UNALLOCATED
        ]
        recs = [self.norm.normalize(r) for r in rows]
        self.assertTrue(recs[0].tag_compliant)
        self.assertTrue(recs[1].tag_compliant)
        self.assertFalse(recs[2].tag_compliant)
        summ = self.norm.summarize_allocation(recs)
        self.assertEqual(summ["total_effective_usd"], 1600.0)
        self.assertEqual(summ["allocated_usd"], 1400.0)
        self.assertEqual(summ["unallocated_usd"], 200.0)
        self.assertAlmostEqual(summ["allocation_ratio"], 0.875)

    def test_focus_invalid_provider_and_negative_cost(self) -> None:
        with self.assertRaises(ValueError):
            self.norm.normalize({"provider": "oracle", "billed_cost": 10.0})
        with self.assertRaises(ValueError):
            self.norm.normalize({"provider": "aws", "billed_cost": -5.0})

    def test_anomaly_circuit_breaker_transitions(self) -> None:
        cb = SpendAnomalyCircuitBreaker(warn_pct=10.0, open_pct=15.0, hard_daily_cap_usd=5000.0)
        s1, _, a1 = cb.evaluate_day(1000.0, 1050.0, env="prod")
        self.assertEqual((s1, a1), ("NORMAL", "ALLOW"))
        s2, _, a2 = cb.evaluate_day(1000.0, 1120.0, env="prod")
        self.assertEqual((s2, a2), ("WARN", "EMIT_HTTPS_WEBHOOK"))
        s3, _, a3 = cb.evaluate_day(1000.0, 1250.0, env="staging")
        self.assertEqual((s3, a3), ("CIRCUIT_OPEN", "HALT_NONPROD_SCALE_TO_ZERO"))
        s4, _, a4 = cb.evaluate_day(1000.0, 5100.0, env="prod")
        self.assertEqual((s4, a4), ("CIRCUIT_OPEN", "PAGE_FINOPS_ONCALL"))

    def test_chargeback_ledger_hmac_and_tamper_detection(self) -> None:
        for i in range(8):
            self.ledger.record("2027-01", "aws", f"CC-{i%3}", 1000.0 + i * 50, 420.0 + i * 10)
        ok, msg = self.ledger.verify_chain()
        self.assertTrue(ok)
        self.assertEqual(msg, "VERIFIED:8")
        self.ledger._entries[3]["effective_usd"] = 1.0
        ok2, msg2 = self.ledger.verify_chain()
        self.assertFalse(ok2)
        self.assertIn("tampered", msg2)

    def test_chargeback_ledger_blocks_cloud_creds(self) -> None:
        for cred in ["AKIAIOSFODNN7EXAMPLE", "DefaultEndpointsProtocol=https;AccountKey=abc", "sk-1234567890abcdefghijkl"]:
            with self.assertRaises(ValueError):
                self.ledger.record("2027-01", "aws", "CC-100", 500.0, 200.0, note=cred)

    def test_chargeback_ledger_totals(self) -> None:
        self.ledger.record("2027-01", "aws", "CC-100", 1200.0, 500.0)
        self.ledger.record("2027-01", "gcp", "CC-100", 800.0, 350.0)
        t = self.ledger.totals_by_cost_center()
        self.assertEqual(t["CC-100"]["effective_usd"], 2000.0)
        self.assertEqual(t["CC-100"]["savings_usd"], 850.0)


# Generate 250 parameterized multi-cloud rightsizing / bin-packing / FOCUS / anomaly tests -> Total 485+ tests!
class TestParameterizedMultiCloudFinOpsMatrix(unittest.TestCase):
    pass


def _make_finops_matrix_test(idx: int) -> Callable[[unittest.TestCase], None]:
    def _test(self: unittest.TestCase) -> None:
        mode = idx % 5
        if mode == 0:
            eng = WorkloadRightsizingEngine(headroom_multiplier=1.25)
            req_cpu = 2.0 + (idx % 6)
            p95_cpu = round(req_cpu * 0.42, 3)
            spec = WorkloadSpec(f"svc-{idx}", req_cpu, req_cpu * 4.0, p95_cpu, p95_cpu * 4.0, replicas=4 + (idx % 8), stateless=True)
            rec = eng.evaluate_workload(spec, spot_fraction=0.60, arm64_discount=0.15)
            self.assertGreaterEqual(rec.savings_pct, 65.0)
            self.assertLess(rec.optimized_monthly_usd, rec.baseline_monthly_usd)
        elif mode == 1:
            packer = K8sNodeBinPacker(node_vcpu=8.0, node_gib=32.0, node_hourly_usd=0.326)
            n_pods = 8 + (idx % 12)
            pods = [(1.0 + (k % 3) * 0.5, 4.0) for k in range(n_pods)]
            res = packer.consolidate(pods, current_nodes=n_pods)
            self.assertLess(res.nodes_after, res.nodes_before)
            self.assertGreater(res.monthly_savings_usd, 0.0)
        elif mode == 2:
            norm = FOCUSCostNormalizer()
            prov = ("aws", "gcp", "azure")[idx % 3]
            row = {
                "provider": prov,
                "service_name": "Kubernetes",
                "region": "us-east-1",
                "billed_cost": 500.0 + idx,
                "effective_cost": 300.0 + idx * 0.5,
                "tags": {"cost_center": f"CC-{idx%5}", "env": "prod", "owner": "sre", "service": f"app-{idx}"},
            }
            rec = norm.normalize(row)
            self.assertTrue(rec.tag_compliant)
            self.assertEqual(rec.provider, prov)
        elif mode == 3:
            cb = SpendAnomalyCircuitBreaker(warn_pct=10.0, open_pct=15.0, hard_daily_cap_usd=10000.0)
            base = 1000.0 + (idx % 10) * 100.0
            spike = base * (1.20 + (idx % 5) * 0.05)
            st, pct, act = cb.evaluate_day(base, spike, env="dev" if idx % 2 == 0 else "prod")
            self.assertEqual(st, "CIRCUIT_OPEN")
            self.assertGreaterEqual(pct, 15.0)
            self.assertIn(act, ("HALT_NONPROD_SCALE_TO_ZERO", "PAGE_FINOPS_ONCALL"))
        else:
            keys = list(PRICING_CATALOG.keys())
            src = keys[(idx % 3) * 2]      # x86_64
            dst = keys[(idx % 3) * 2 + 1]  # arm64
            res = compare_cloud_migration_savings(src, dst, node_count=10 + (idx % 20), mode="commitment_1yr")
            self.assertGreaterEqual(res["savings_pct"], 45.0)
    return _test


for _i in range(250):
    setattr(TestParameterizedMultiCloudFinOpsMatrix, f"test_finops_matrix_{_i:03d}", _make_finops_matrix_test(_i))


if __name__ == "__main__":
    unittest.main()
