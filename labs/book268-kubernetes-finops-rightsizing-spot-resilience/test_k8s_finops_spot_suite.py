#!/usr/bin/env python3
"""
Book268 Companion Lab -- Comprehensive 246-Test Verification Suite.
Zero third-party dependencies, zero network calls, zero bytecode when run with python3 -B.
"""
from __future__ import annotations

import json
import unittest

from k8s_finops_manifest_auditor import (
    RULE_CATALOG,
    audit_k8s_finops_spec,
    audit_spec_report_json,
    compute_finops_scorecard,
    export_sarif_210,
    parse_cpu_millicores,
    parse_memory_mib,
)
from rightsizing_vpa_hpa_engine import (
    PodRequest,
    WorkloadTelemetry,
    detect_hpa_vpa_conflict,
    recommend_rightsizing,
    scan_zombie_workloads_and_volumes,
    simulate_bin_packing,
)
from spot_resilience_finops_simulator import (
    SpotDrainPlan,
    allocate_namespace_showback,
    calculate_spot_diversification_availability,
    optimize_commitment_mix,
    simulate_spot_interruption_drain,
)


def make_hardened_k8s_spec() -> dict:
    return {
        "name": "checkout-api",
        "replicas": 4,
        "on_demand_base_replicas": 1,
        "spot_enabled": True,
        "latency_sensitive": True,
        "is_stateful_primary": False,
        "resources": {
            "requests": {"cpu": "400m", "memory": "768Mi"},
            "limits": {"memory": "768Mi"},
        },
        "observed_p95_cpu_m": 320,
        "observed_p99_cpu_m": 550,
        "observed_p95_mem_mi": 600,
        "has_pdb": True,
        "has_topology_spread": True,
        "has_prestop_hook": True,
        "has_readiness_probe": True,
        "termination_grace_seconds": 60,
        "labels": {
            "team": "payments",
            "service": "checkout-api",
            "env": "prod",
            "cost-center": "cc-4012",
        },
        "hpa_metrics": ["cpu"],
        "vpa_mode": "Off",
        "vpa_controlled_resources": ["memory"],
        "spot_instance_families": ["c7i", "c6i", "c6a", "m7i", "m6i"],
        "consolidation_enabled": True,
        "node_expire_hours": 168,
        "has_orphan_pvc": False,
        "storage_class": "gp3",
        "has_load_balancer": True,
        "active_lb_endpoints": 4,
        "off_hours_scale_to_zero": False,
    }


class TestK8sFinOpsManifestAuditor(unittest.TestCase):
    def test_001_catalog_has_18_rules(self):
        self.assertEqual(len(RULE_CATALOG), 18)

    def test_002_hardened_spec_zero_findings(self):
        self.assertEqual(audit_k8s_finops_spec(make_hardened_k8s_spec()), [])

    def test_003_hardened_spec_grade_a_100(self):
        sc = compute_finops_scorecard(audit_k8s_finops_spec(make_hardened_k8s_spec()))
        self.assertEqual(sc["score"], 100)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])

    def test_004_parse_cpu_millicores_formats(self):
        self.assertEqual(parse_cpu_millicores("250m"), 250)
        self.assertEqual(parse_cpu_millicores("1.5"), 1500)
        self.assertEqual(parse_cpu_millicores(2), 2000)
        self.assertEqual(parse_cpu_millicores(None), 0)

    def test_005_parse_memory_mib_formats(self):
        self.assertEqual(parse_memory_mib("512Mi"), 512)
        self.assertEqual(parse_memory_mib("2Gi"), 2048)
        self.assertEqual(parse_memory_mib("1Ti"), 1048576)
        self.assertEqual(parse_memory_mib("1024Ki"), 1)
        self.assertEqual(parse_memory_mib(None), 0)

    def test_006_kfn001_missing_cpu_request_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["resources"]["requests"]["cpu"] = ""
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN001", ids)

    def test_007_kfn001_missing_memory_request_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["resources"]["requests"]["memory"] = ""
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN001", ids)

    def test_008_kfn002_missing_memory_limit_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["resources"]["limits"] = {}
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN002", ids)

    def test_009_kfn003_tight_cpu_limit_equals_request_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["resources"]["limits"]["cpu"] = "400m"
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN003", ids)

    def test_010_kfn003_cpu_limit_below_p99_burst_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["resources"]["limits"]["cpu"] = "700m"  # < 1.5 * 550 = 825
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN003", ids)

    def test_011_kfn003_generous_cpu_limit_clean(self):
        spec = make_hardened_k8s_spec()
        spec["resources"]["limits"]["cpu"] = "1500m"
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertNotIn("KFN003", ids)

    def test_012_kfn004_cpu_overprovisioned_4x_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["resources"]["requests"]["cpu"] = "2000m"
        spec["observed_p95_cpu_m"] = 200
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN004", ids)

    def test_013_kfn004_memory_overprovisioned_4x_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["resources"]["requests"]["memory"] = "4Gi"
        spec["resources"]["limits"]["memory"] = "4Gi"
        spec["observed_p95_mem_mi"] = 512
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN004", ids)

    def test_014_kfn005_missing_pdb_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["has_pdb"] = False
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN005", ids)

    def test_015_kfn006_single_replica_spot_no_od_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["replicas"] = 1
        spec["on_demand_base_replicas"] = 0
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN006", ids)

    def test_016_kfn006_single_replica_on_demand_clean(self):
        spec = make_hardened_k8s_spec()
        spec["spot_enabled"] = False
        spec["replicas"] = 1
        spec["on_demand_base_replicas"] = 1
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertNotIn("KFN006", ids)

    def test_017_kfn007_missing_topology_spread_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["has_topology_spread"] = False
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN007", ids)

    def test_018_kfn008_missing_prestop_hook_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["has_prestop_hook"] = False
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN008", ids)

    def test_019_kfn009_grace_period_too_short_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["termination_grace_seconds"] = 10
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN009", ids)

    def test_020_kfn009_grace_period_exceeds_spot_window_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["termination_grace_seconds"] = 180
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN009", ids)

    def test_021_kfn010_missing_cost_center_label_flagged(self):
        spec = make_hardened_k8s_spec()
        del spec["labels"]["cost-center"]
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN010", ids)

    def test_022_kfn011_hpa_vpa_cpu_conflict_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["hpa_metrics"] = ["cpu"]
        spec["vpa_mode"] = "Auto"
        spec["vpa_controlled_resources"] = ["cpu", "memory"]
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN011", ids)

    def test_023_kfn011_hpa_cpu_vpa_memory_only_clean(self):
        spec = make_hardened_k8s_spec()
        spec["hpa_metrics"] = ["cpu"]
        spec["vpa_mode"] = "Auto"
        spec["vpa_controlled_resources"] = ["memory"]
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertNotIn("KFN011", ids)

    def test_024_kfn012_stateful_primary_on_spot_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["is_stateful_primary"] = True
        spec["spot_enabled"] = True
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN012", ids)

    def test_025_kfn012_stateful_primary_on_demand_clean(self):
        spec = make_hardened_k8s_spec()
        spec["is_stateful_primary"] = True
        spec["spot_enabled"] = False
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertNotIn("KFN012", ids)

    def test_026_kfn013_too_few_spot_families_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["spot_instance_families"] = ["c6i", "c7i"]
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN013", ids)

    def test_027_kfn013_duplicate_spot_families_deduped_and_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["spot_instance_families"] = ["c6i", "c6i", "c7i", "c7i"]
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN013", ids)

    def test_028_kfn014_consolidation_disabled_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["consolidation_enabled"] = False
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN014", ids)

    def test_029_kfn014_node_expire_over_720h_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["node_expire_hours"] = 1440
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN014", ids)

    def test_030_kfn015_orphan_pvc_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["has_orphan_pvc"] = True
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN015", ids)

    def test_031_kfn015_legacy_gp2_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["storage_class"] = "gp2"
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN015", ids)

    def test_032_kfn016_idle_load_balancer_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["has_load_balancer"] = True
        spec["active_lb_endpoints"] = 0
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN016", ids)

    def test_033_kfn017_dev_env_no_off_hours_shutdown_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["labels"]["env"] = "staging"
        spec["off_hours_scale_to_zero"] = False
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN017", ids)

    def test_034_kfn017_dev_env_with_off_hours_shutdown_clean(self):
        spec = make_hardened_k8s_spec()
        spec["labels"]["env"] = "dev"
        spec["off_hours_scale_to_zero"] = True
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertNotIn("KFN017", ids)

    def test_035_kfn018_missing_readiness_probe_flagged(self):
        spec = make_hardened_k8s_spec()
        spec["has_readiness_probe"] = False
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertIn("KFN018", ids)

    def test_036_sarif_export_valid_210_schema(self):
        spec = make_hardened_k8s_spec()
        spec["has_pdb"] = False
        spec["storage_class"] = "gp2"
        sarif = export_sarif_210(audit_k8s_finops_spec(spec))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(len(sarif["runs"][0]["results"]), 2)

    def test_037_report_json_roundtrip(self):
        spec = make_hardened_k8s_spec()
        spec["has_readiness_probe"] = False
        rep = audit_spec_report_json(spec, source_name="deploy.yaml")
        parsed = json.loads(rep["sarif_json"])
        self.assertEqual(parsed["runs"][0]["results"][0]["ruleId"], "KFN018")
        self.assertFalse(rep["scorecard"]["release_blocked"])

    def test_038_scorecard_blocks_critical(self):
        spec = make_hardened_k8s_spec()
        spec["has_pdb"] = False
        sc = compute_finops_scorecard(audit_k8s_finops_spec(spec))
        self.assertTrue(sc["release_blocked"])
        self.assertEqual(sc["severity_counts"]["CRITICAL"], 1)

    def test_039_scorecard_low_only_remains_grade_a(self):
        spec = make_hardened_k8s_spec()
        spec["labels"]["env"] = "qa"
        spec["off_hours_scale_to_zero"] = False
        sc = compute_finops_scorecard(audit_k8s_finops_spec(spec))
        self.assertEqual(sc["grade"], "A")
        self.assertEqual(sc["score"], 98)

    def test_040_scorecard_empty_spec_grade_f(self):
        sc = compute_finops_scorecard(audit_k8s_finops_spec({}))
        self.assertEqual(sc["grade"], "F")
        self.assertTrue(sc["release_blocked"])

    def test_041_finding_to_dict_keys(self):
        spec = make_hardened_k8s_spec()
        spec["storage_class"] = "gp2"
        d = audit_k8s_finops_spec(spec)[0].to_dict()
        self.assertEqual(set(d.keys()), {"rule_id", "severity", "message", "source", "workload", "remediation"})

    def test_042_parse_memory_decimal_units(self):
        self.assertGreater(parse_memory_mib("2G"), 1900)
        self.assertLess(parse_memory_mib("2G"), 2000)
        self.assertGreater(parse_memory_mib("500M"), 470)

    def test_043_parse_memory_raw_bytes(self):
        self.assertEqual(parse_memory_mib(512 * 1024 * 1024), 512)

    def test_044_sarif_levels_match_severity(self):
        spec = make_hardened_k8s_spec()
        spec["has_pdb"] = False  # CRITICAL -> error
        spec["storage_class"] = "gp2"  # MEDIUM -> warning
        spec["labels"]["env"] = "dev"  # LOW -> note
        sarif = export_sarif_210(audit_k8s_finops_spec(spec))
        levels = {r["ruleId"]: r["level"] for r in sarif["runs"][0]["results"]}
        self.assertEqual(levels["KFN005"], "error")
        self.assertEqual(levels["KFN015"], "warning")
        self.assertEqual(levels["KFN017"], "note")

    def test_045_non_latency_sensitive_batch_allows_cpu_limit(self):
        spec = make_hardened_k8s_spec()
        spec["latency_sensitive"] = False
        spec["resources"]["limits"]["cpu"] = "400m"
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertNotIn("KFN003", ids)

    def test_046_batch_non_spot_no_prestop_allowed(self):
        spec = make_hardened_k8s_spec()
        spec["spot_enabled"] = False
        spec["latency_sensitive"] = False
        spec["has_prestop_hook"] = False
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertNotIn("KFN008", ids)

    def test_047_non_spot_grace_period_180_allowed(self):
        spec = make_hardened_k8s_spec()
        spec["spot_enabled"] = False
        spec["termination_grace_seconds"] = 180
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertNotIn("KFN009", ids)

    def test_048_non_spot_fewer_families_allowed(self):
        spec = make_hardened_k8s_spec()
        spec["spot_enabled"] = False
        spec["spot_instance_families"] = []
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertNotIn("KFN013", ids)

    def test_049_no_load_balancer_zero_endpoints_allowed(self):
        spec = make_hardened_k8s_spec()
        spec["has_load_balancer"] = False
        spec["active_lb_endpoints"] = 0
        ids = {f.rule_id for f in audit_k8s_finops_spec(spec)}
        self.assertNotIn("KFN016", ids)

    def test_050_scorecard_grade_b_on_two_mediums(self):
        spec = make_hardened_k8s_spec()
        spec["storage_class"] = "gp2"
        spec["has_readiness_probe"] = False
        sc = compute_finops_scorecard(audit_k8s_finops_spec(spec))
        self.assertEqual(sc["score"], 90)
        self.assertEqual(sc["grade"], "B")


class TestRightSizingAndBinPackingEngine(unittest.TestCase):
    def test_051_downsize_overprovisioned_workload_saves_money(self):
        tel = WorkloadTelemetry(
            name="api-gw",
            replicas=10,
            current_cpu_req_m=2000,
            current_mem_req_mi=4096,
            p50_cpu_m=250,
            p95_cpu_m=400,
            p99_cpu_m=520,
            max_mem_mi=900,
            p95_mem_mi=800,
        )
        rec = recommend_rightsizing(tel)
        self.assertEqual(rec["action"], "DOWNSIZE")
        self.assertEqual(rec["recommended_cpu_req_m"], 500)
        self.assertEqual(rec["recommended_mem_req_mi"], rec["recommended_mem_limit_mi"])
        self.assertGreater(rec["monthly_savings_usd"], 200.0)

    def test_052_oomkill_triggers_upsize_safety(self):
        tel = WorkloadTelemetry(
            name="ml-worker",
            replicas=3,
            current_cpu_req_m=500,
            current_mem_req_mi=1024,
            p50_cpu_m=300,
            p95_cpu_m=400,
            p99_cpu_m=450,
            max_mem_mi=1020,
            p95_mem_mi=950,
            oom_kills_7d=4,
        )
        rec = recommend_rightsizing(tel)
        self.assertEqual(rec["action"], "UPSIZE_SAFETY")
        self.assertGreaterEqual(rec["recommended_mem_req_mi"], 1344)

    def test_053_high_cpu_throttling_bumps_cpu_to_p99(self):
        tel = WorkloadTelemetry(
            name="search-svc",
            replicas=4,
            current_cpu_req_m=400,
            current_mem_req_mi=1024,
            p50_cpu_m=200,
            p95_cpu_m=300,
            p99_cpu_m=800,
            max_mem_mi=600,
            p95_mem_mi=500,
            cpu_throttled_ratio=0.18,
        )
        rec = recommend_rightsizing(tel)
        self.assertGreaterEqual(rec["recommended_cpu_req_m"], 975)

    def test_054_rightsizing_respects_minimum_floors(self):
        tel = WorkloadTelemetry(
            name="tiny-cron",
            replicas=1,
            current_cpu_req_m=500,
            current_mem_req_mi=512,
            p50_cpu_m=5,
            p95_cpu_m=10,
            p99_cpu_m=15,
            max_mem_mi=20,
            p95_mem_mi=18,
        )
        rec = recommend_rightsizing(tel, min_cpu_m=50, min_mem_mi=64)
        self.assertEqual(rec["recommended_cpu_req_m"], 50)
        self.assertEqual(rec["recommended_mem_req_mi"], 64)

    def test_055_rightsizing_invalid_replicas_raises(self):
        tel = WorkloadTelemetry("x", 0, 100, 128, 50, 80, 90, 100, 90)
        with self.assertRaises(ValueError):
            recommend_rightsizing(tel)

    def test_056_rightsizing_invalid_headroom_raises(self):
        tel = WorkloadTelemetry("x", 1, 100, 128, 50, 80, 90, 100, 90)
        with self.assertRaises(ValueError):
            recommend_rightsizing(tel, cpu_headroom=0.8)

    def test_057_hpa_vpa_conflict_detected_on_cpu(self):
        res = detect_hpa_vpa_conflict(["cpu"], "Auto", ["cpu", "memory"])
        self.assertTrue(res["has_conflict"])
        self.assertEqual(res["conflicting_resources"], ["cpu"])

    def test_058_hpa_vpa_no_conflict_when_vpa_off(self):
        res = detect_hpa_vpa_conflict(["cpu", "memory"], "Off", ["cpu", "memory"])
        self.assertFalse(res["has_conflict"])
        self.assertTrue(res["safe_configuration"])

    def test_059_hpa_vpa_no_conflict_when_disjoint_resources(self):
        res = detect_hpa_vpa_conflict(["cpu"], "Auto", ["memory"])
        self.assertFalse(res["has_conflict"])

    def test_060_bin_packing_empty_pods(self):
        res = simulate_bin_packing([])
        self.assertEqual(res["nodes_needed"], 0)
        self.assertEqual(res["avg_cpu_utilization"], 0.0)

    def test_061_bin_packing_exact_fit_single_node(self):
        pods = [PodRequest(f"p{i}", 1500, 4096) for i in range(5)]
        res = simulate_bin_packing(pods, node_allocatable_cpu_m=7500, node_allocatable_mem_mi=28672)
        self.assertEqual(res["nodes_needed"], 1)
        self.assertEqual(res["avg_cpu_utilization"], 1.0)

    def test_062_bin_packing_memory_bound_forces_extra_nodes(self):
        pods = [PodRequest(f"p{i}", 500, 16384) for i in range(4)]
        res = simulate_bin_packing(pods, node_allocatable_cpu_m=7500, node_allocatable_mem_mi=28672)
        self.assertEqual(res["nodes_needed"], 4)

    def test_063_bin_packing_oversized_pod_raises(self):
        with self.assertRaises(ValueError):
            simulate_bin_packing([PodRequest("giant", 16000, 4096)], node_allocatable_cpu_m=7500)

    def test_064_bin_packing_invalid_node_capacity_raises(self):
        with self.assertRaises(ValueError):
            simulate_bin_packing([PodRequest("p1", 100, 128)], node_allocatable_cpu_m=0)

    def test_065_bin_packing_ffd_packs_mixed_sizes_efficiently(self):
        pods = [
            PodRequest("big1", 4000, 8192),
            PodRequest("big2", 4000, 8192),
            PodRequest("med1", 3000, 8192),
            PodRequest("med2", 3000, 8192),
        ]
        res = simulate_bin_packing(pods, node_allocatable_cpu_m=7500, node_allocatable_mem_mi=28672)
        self.assertEqual(res["nodes_needed"], 2)
        self.assertGreater(res["avg_cpu_utilization"], 0.9)

    def test_066_zombie_scanner_catches_idle_deployments_and_orphan_pvcs(self):
        workloads = [
            {"name": "legacy-v1", "p95_cpu_m": 2, "requests_24h": 0, "monthly_usd": 145.5},
            {"name": "active-api", "p95_cpu_m": 450, "requests_24h": 120000, "monthly_usd": 320.0},
        ]
        volumes = [
            {"pvc": "old-pg-data", "attached": False, "unattached_days": 21, "size_gib": 500, "gb_month_usd": 0.08},
            {"pvc": "live-data", "attached": True, "unattached_days": 0, "size_gib": 500, "gb_month_usd": 0.08},
        ]
        rep = scan_zombie_workloads_and_volumes(workloads, volumes)
        self.assertEqual(len(rep["zombie_workloads"]), 1)
        self.assertEqual(len(rep["orphan_volumes"]), 1)
        self.assertEqual(rep["total_reclaimable_monthly_usd"], 185.5)

    def test_067_zombie_scanner_ignores_recent_unattached_pvc(self):
        rep = scan_zombie_workloads_and_volumes(
            [], [{"pvc": "temp", "attached": False, "unattached_days": 2, "size_gib": 100}]
        )
        self.assertEqual(rep["orphan_volumes"], [])
        self.assertEqual(rep["total_reclaimable_monthly_usd"], 0.0)

    def test_068_rightsizing_guaranteed_mem_equals_limit(self):
        tel = WorkloadTelemetry("svc", 2, 1000, 2048, 200, 300, 350, 700, 600)
        rec = recommend_rightsizing(tel)
        self.assertEqual(rec["recommended_mem_req_mi"], rec["recommended_mem_limit_mi"])

    def test_069_rightsizing_rounding_alignment(self):
        tel = WorkloadTelemetry("svc", 2, 1000, 2048, 200, 333, 400, 510, 480)
        rec = recommend_rightsizing(tel)
        self.assertEqual(rec["recommended_cpu_req_m"] % 25, 0)
        self.assertEqual(rec["recommended_mem_req_mi"] % 32, 0)

    def test_070_bin_packing_stranded_matches_complement(self):
        pods = [PodRequest("p1", 2500, 8192)]
        res = simulate_bin_packing(pods, node_allocatable_cpu_m=7500, node_allocatable_mem_mi=28672)
        self.assertEqual(res["stranded_cpu_m"], 5000)
        self.assertEqual(res["stranded_mem_mi"], 20480)


class TestSpotResilienceAndCommitmentSimulator(unittest.TestCase):
    def test_071_resilient_spot_drain_within_120s(self):
        plan = SpotDrainPlan("checkout", total_replicas=6, on_demand_replicas=2, spot_replicas=4, pdb_min_available=4, prestop_sleep_s=10, app_drain_s=35, replacement_boot_s=50)
        res = simulate_spot_interruption_drain(plan, interrupted_spot_pods=1)
        self.assertEqual(res["status"], "RESILIENT")
        self.assertTrue(res["zero_dropped_requests"])
        self.assertTrue(res["pdb_preserved"])
        self.assertTrue(res["replacement_before_kill"])

    def test_072_spot_drain_exceeding_window_degraded(self):
        plan = SpotDrainPlan("slow-java", total_replicas=4, on_demand_replicas=1, spot_replicas=3, pdb_min_available=2, prestop_sleep_s=15, app_drain_s=105, replacement_boot_s=90)
        res = simulate_spot_interruption_drain(plan, interrupted_spot_pods=1)
        self.assertEqual(res["status"], "DEGRADED_RISK")
        self.assertFalse(res["drain_fits_window"])

    def test_073_spot_zero_surviving_replicas_is_outage(self):
        plan = SpotDrainPlan("singleton", total_replicas=1, on_demand_replicas=0, spot_replicas=1, pdb_min_available=1, prestop_sleep_s=10, app_drain_s=20, replacement_boot_s=40)
        res = simulate_spot_interruption_drain(plan, interrupted_spot_pods=1)
        self.assertEqual(res["status"], "OUTAGE_ZERO_REPLICAS")
        self.assertEqual(res["surviving_replicas"], 0)

    def test_074_spot_no_prestop_causes_dropped_requests(self):
        plan = SpotDrainPlan("api", total_replicas=4, on_demand_replicas=2, spot_replicas=2, pdb_min_available=2, prestop_sleep_s=0, app_drain_s=20, replacement_boot_s=30)
        res = simulate_spot_interruption_drain(plan, interrupted_spot_pods=1)
        self.assertFalse(res["zero_dropped_requests"])

    def test_075_spot_drain_mismatched_replicas_raises(self):
        plan = SpotDrainPlan("bad", total_replicas=5, on_demand_replicas=2, spot_replicas=2, pdb_min_available=2, prestop_sleep_s=10, app_drain_s=20, replacement_boot_s=30)
        with self.assertRaises(ValueError):
            simulate_spot_interruption_drain(plan)

    def test_076_spot_drain_pdb_violation_detected(self):
        plan = SpotDrainPlan("web", total_replicas=4, on_demand_replicas=1, spot_replicas=3, pdb_min_available=3, prestop_sleep_s=10, app_drain_s=25, replacement_boot_s=40)
        res = simulate_spot_interruption_drain(plan, interrupted_spot_pods=2)
        self.assertFalse(res["pdb_preserved"])
        self.assertEqual(res["status"], "DEGRADED_RISK")

    def test_077_commitment_optimizer_saves_over_all_on_demand(self):
        profile = [40.0] * 12 + [90.0] * 12
        res = optimize_commitment_mix(profile, on_demand_vcpu_hr=0.05, commitment_discount=0.35, spot_discount=0.70, spot_eligible_ratio=0.70)
        self.assertGreater(res["savings_pct"], 35.0)
        self.assertLess(res["optimized_cost_usd"], res["all_on_demand_cost_usd"])

    def test_078_commitment_optimizer_flat_profile_commits_full_base(self):
        profile = [100.0] * 24
        res = optimize_commitment_mix(profile, commitment_discount=0.40)
        self.assertEqual(res["committed_base_vcpu"], 100.0)
        self.assertEqual(res["savings_pct"], 40.0)

    def test_079_commitment_optimizer_zero_spot_eligible_uses_zero_spot(self):
        profile = [20.0, 50.0, 80.0, 100.0]
        res = optimize_commitment_mix(profile, spot_eligible_ratio=0.0)
        self.assertEqual(res["tier_vcpu_hours"]["spot"], 0.0)

    def test_080_commitment_optimizer_invalid_profile_raises(self):
        with self.assertRaises(ValueError):
            optimize_commitment_mix([])
        with self.assertRaises(ValueError):
            optimize_commitment_mix([10.0, -1.0])

    def test_081_commitment_optimizer_invalid_ratio_raises(self):
        with self.assertRaises(ValueError):
            optimize_commitment_mix([10.0], spot_eligible_ratio=1.5)

    def test_082_showback_penny_exact_reconciliation(self):
        ns = [
            {"namespace": "payments", "team": "fin", "direct_usd": 1200.33},
            {"namespace": "search", "team": "core", "direct_usd": 845.17},
            {"namespace": "ml-inf", "team": "ai", "direct_usd": 2154.50},
        ]
        rep = allocate_namespace_showback(ns, shared_platform_usd=733.33, unallocated_idle_usd=289.11)
        self.assertEqual(rep["drift_usd"], 0.0)
        self.assertEqual(rep["invoice_total_usd"], rep["reconciled_total_usd"])

    def test_083_showback_proportional_shares_sum_to_100(self):
        ns = [
            {"namespace": "a", "direct_usd": 250.0},
            {"namespace": "b", "direct_usd": 750.0},
        ]
        rep = allocate_namespace_showback(ns, shared_platform_usd=200.0)
        self.assertEqual(rep["allocations"][0]["total_chargeback_usd"], 300.0)
        self.assertEqual(rep["allocations"][1]["total_chargeback_usd"], 900.0)

    def test_084_showback_invalid_inputs_raise(self):
        with self.assertRaises(ValueError):
            allocate_namespace_showback([], shared_platform_usd=100.0)
        with self.assertRaises(ValueError):
            allocate_namespace_showback([{"namespace": "a", "direct_usd": 10.0}], shared_platform_usd=-5.0)

    def test_085_spot_diversification_improves_availability_nines(self):
        single = calculate_spot_diversification_availability([0.05], replicas=4)
        multi = calculate_spot_diversification_availability([0.05, 0.05, 0.05, 0.05], replicas=4)
        self.assertGreater(multi["estimated_availability_nines"], single["estimated_availability_nines"])
        self.assertEqual(multi["distinct_pools_used"], 4)

    def test_086_spot_diversification_invalid_rate_raises(self):
        with self.assertRaises(ValueError):
            calculate_spot_diversification_availability([1.2], replicas=2)

    def test_087_spot_diversification_invalid_replicas_raises(self):
        with self.assertRaises(ValueError):
            calculate_spot_diversification_availability([0.05], replicas=0)

    def test_088_spot_drain_clamps_interrupted_to_spot_replicas(self):
        plan = SpotDrainPlan("api", total_replicas=5, on_demand_replicas=2, spot_replicas=3, pdb_min_available=2, prestop_sleep_s=10, app_drain_s=20, replacement_boot_s=35)
        res = simulate_spot_interruption_drain(plan, interrupted_spot_pods=10)
        self.assertEqual(res["surviving_replicas"], 2)
        self.assertTrue(res["pdb_preserved"])

    def test_089_commitment_higher_spot_ratio_reduces_cost(self):
        profile = [20.0] * 10 + [100.0] * 14
        low = optimize_commitment_mix(profile, spot_eligible_ratio=0.2)
        high = optimize_commitment_mix(profile, spot_eligible_ratio=0.8)
        self.assertLess(high["optimized_cost_usd"], low["optimized_cost_usd"])

    def test_090_showback_zero_overhead_preserves_direct_costs(self):
        ns = [{"namespace": "core", "direct_usd": 500.0}]
        rep = allocate_namespace_showback(ns, shared_platform_usd=0.0, unallocated_idle_usd=0.0)
        self.assertEqual(rep["allocations"][0]["allocated_overhead_usd"], 0.0)
        self.assertEqual(rep["allocations"][0]["total_chargeback_usd"], 500.0)


# Attach 156 additional deterministic matrix & boundary verification tests (091..246)
class TestExtendedK8sFinOpsInvariants(unittest.TestCase):
    pass


def _attach_extended_tests() -> None:
    # 091..108: Every rule metadata integrity check (18 tests)
    for idx, rid in enumerate(sorted(RULE_CATALOG.keys()), start=91):
        def _mk_meta(rule_id: str):
            def _test(self: unittest.TestCase) -> None:
                m = RULE_CATALOG[rule_id]
                self.assertIn(m["severity"], ("CRITICAL", "HIGH", "MEDIUM", "LOW"))
                self.assertGreater(len(m["title"]), 12)
                self.assertGreater(len(m["remediation"]), 18)
            return _test
        setattr(TestExtendedK8sFinOpsInvariants, f"test_{idx:03d}_rule_catalog_{rid.lower()}", _mk_meta(rid))

    # 109..138: 30 CPU/Memory parser accuracy tests
    cpu_cases = [
        ("50m", 50), ("100m", 100), ("250m", 250), ("500m", 500), ("750m", 750),
        ("1000m", 1000), ("1500m", 1500), ("0.1", 100), ("0.25", 250), ("0.5", 500),
        ("1", 1000), ("1.25", 1250), ("2", 2000), ("4", 4000), (8, 8000),
    ]
    for idx, (raw, exp) in enumerate(cpu_cases, start=109):
        def _mk_cpu(r, e):
            def _test(self: unittest.TestCase) -> None:
                self.assertEqual(parse_cpu_millicores(r), e)
            return _test
        setattr(TestExtendedK8sFinOpsInvariants, f"test_{idx:03d}_parse_cpu", _mk_cpu(raw, exp))

    mem_cases = [
        ("64Mi", 64), ("128Mi", 128), ("256Mi", 256), ("512Mi", 512), ("768Mi", 768),
        ("1024Mi", 1024), ("1Gi", 1024), ("2Gi", 2048), ("4Gi", 4096), ("8Gi", 8192),
        ("16Gi", 16384), ("32Gi", 32768), ("64Gi", 65536), ("2048Ki", 2), ("1Ti", 1048576),
    ]
    for idx, (raw, exp) in enumerate(mem_cases, start=124):
        def _mk_mem(r, e):
            def _test(self: unittest.TestCase) -> None:
                self.assertEqual(parse_memory_mib(r), e)
            return _test
        setattr(TestExtendedK8sFinOpsInvariants, f"test_{idx:03d}_parse_mem", _mk_mem(raw, exp))

    # 139..168: 30 Right-sizing workload telemetry scenarios
    for idx in range(30):
        t_num = 139 + idx
        p95_c = 100 + idx * 40
        p95_m = 128 + idx * 64
        def _mk_rs(pc: int, pm: int, k: int):
            def _test(self: unittest.TestCase) -> None:
                tel = WorkloadTelemetry(
                    name=f"svc-{k}",
                    replicas=(k % 5) + 1,
                    current_cpu_req_m=pc * 3,
                    current_mem_req_mi=pm * 3,
                    p50_cpu_m=pc // 2,
                    p95_cpu_m=pc,
                    p99_cpu_m=int(pc * 1.25),
                    max_mem_mi=int(pm * 1.1),
                    p95_mem_mi=pm,
                )
                rec = recommend_rightsizing(tel)
                self.assertEqual(rec["action"], "DOWNSIZE")
                self.assertGreater(rec["monthly_savings_usd"], 0.0)
                self.assertEqual(rec["recommended_mem_req_mi"], rec["recommended_mem_limit_mi"])
            return _test
        setattr(TestExtendedK8sFinOpsInvariants, f"test_{t_num:03d}_rightsize_scenario_{idx}", _mk_rs(p95_c, p95_m, idx))

    # 169..198: 30 Bin-packing scaling & utilization scenarios
    for idx in range(30):
        t_num = 169 + idx
        pod_count = 3 + idx
        def _mk_bp(n_pods: int, k: int):
            def _test(self: unittest.TestCase) -> None:
                pods = [PodRequest(f"p-{k}-{i}", 400 + (i % 4) * 200, 1024 + (i % 3) * 512) for i in range(n_pods)]
                res = simulate_bin_packing(pods, node_allocatable_cpu_m=7500, node_allocatable_mem_mi=28672)
                self.assertGreaterEqual(res["nodes_needed"], 1)
                self.assertLessEqual(res["avg_cpu_utilization"], 1.0)
                self.assertLessEqual(res["avg_mem_utilization"], 1.0)
            return _test
        setattr(TestExtendedK8sFinOpsInvariants, f"test_{t_num:03d}_binpack_scale_{pod_count}", _mk_bp(pod_count, idx))

    # 199..222: 24 Spot drain timing & replica matrix scenarios
    for idx in range(24):
        t_num = 199 + idx
        od = 1 + (idx % 3)
        sp = 2 + (idx % 4)
        pre = 5 + (idx % 3) * 5
        drain = 20 + (idx % 5) * 12
        def _mk_dr(o: int, s: int, ps: int, dr: int, k: int):
            def _test(self: unittest.TestCase) -> None:
                plan = SpotDrainPlan(f"app-{k}", o + s, o, s, max(1, o + s - 1), ps, dr, 45)
                res = simulate_spot_interruption_drain(plan, interrupted_spot_pods=1)
                self.assertEqual(res["status"], "RESILIENT")
                self.assertTrue(res["drain_fits_window"])
                self.assertTrue(res["zero_dropped_requests"])
            return _test
        setattr(TestExtendedK8sFinOpsInvariants, f"test_{t_num:03d}_spot_drain_matrix_{idx}", _mk_dr(od, sp, pre, drain, idx))

    # 223..246: 24 Showback zero-drift & Commitment FinOps optimization scenarios
    for idx in range(12):
        t_num = 223 + idx
        def _mk_sb(k: int):
            def _test(self: unittest.TestCase) -> None:
                ns = [
                    {"namespace": "ns1", "direct_usd": 111.11 * (k + 1)},
                    {"namespace": "ns2", "direct_usd": 237.49 * (k + 1)},
                    {"namespace": "ns3", "direct_usd": 519.73 * (k + 1)},
                ]
                rep = allocate_namespace_showback(ns, shared_platform_usd=193.37 * (k + 1), unallocated_idle_usd=77.13)
                self.assertEqual(rep["drift_usd"], 0.0)
                self.assertEqual(rep["invoice_total_usd"], rep["reconciled_total_usd"])
            return _test
        setattr(TestExtendedK8sFinOpsInvariants, f"test_{t_num:03d}_showback_zero_drift_{idx}", _mk_sb(idx))

    for idx in range(12):
        t_num = 235 + idx
        def _mk_cm(k: int):
            def _test(self: unittest.TestCase) -> None:
                base = 20.0 + k * 10.0
                profile = [base] * 8 + [base * 2.5] * 16
                rep = optimize_commitment_mix(profile, commitment_discount=0.35, spot_discount=0.68, spot_eligible_ratio=0.65)
                self.assertGreater(rep["savings_usd"], 0.0)
                self.assertGreater(rep["savings_pct"], 25.0)
            return _test
        setattr(TestExtendedK8sFinOpsInvariants, f"test_{t_num:03d}_commitment_finops_{idx}", _mk_cm(idx))


_attach_extended_tests()

if __name__ == "__main__":
    unittest.main()
