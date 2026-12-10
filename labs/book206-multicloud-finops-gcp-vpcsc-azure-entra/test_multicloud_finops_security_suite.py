#!/usr/bin/env python3
"""
Deterministic Unit Test Suite for Book206_EN Multi-Cloud FinOps,
GCP VPC Service Controls & Azure Entra ID Security Suite.

202 independent explicit unittest.TestCase test methods using Python 3.11+
standard library only (zero external packages, zero bytecode).

Run with:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_multicloud_finops_security_suite.py
"""

from __future__ import annotations

import csv
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

SUITE_DIR = Path(__file__).resolve().parent
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

import azure_entra_aks_auditor as az
import gcp_bigquery_vpcsc_auditor as gcp
import multicloud_finops_auditor as finops
import unified_finops_multicloud_sarif_gate as gate


# ===========================================================================
# Pillar I: Multi-Cloud FinOps & FOCUS 1.0 Ledger Tests (68 tests)
# ===========================================================================


class TestMultiCloudFinOpsRules(unittest.TestCase):
    """Positive, negative zero-FP, math, Terraform, K8s & FOCUS 1.0 Ledger tests."""

    def _ids(self, findings: list[finops.FinOpsFinding]) -> set[str]:
        return {f.rule_id for f in findings}

    # --- FINOPS-001 (6 tests) ---
    def test_001_unattached_ebs_detected(self) -> None:
        data = {"block_volumes": [{"id": "vol-1", "provider": "aws", "state": "available", "size_gb": 500, "price_per_gb_month": 0.10}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(self._ids(res), {"FINOPS-001"})
        self.assertAlmostEqual(res[0].monthly_waste_usd, 50.0)
        self.assertAlmostEqual(res[0].annualized_savings_usd, 600.0)

    def test_002_unattached_gcp_pd_detected(self) -> None:
        data = {"block_volumes": [{"id": "pd-orphan", "provider": "gcp", "attached": False, "monthly_cost_usd": 120.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].provider, "gcp")
        self.assertAlmostEqual(res[0].annualized_savings_usd, 1440.0)

    def test_003_unattached_azure_managed_disk_detected(self) -> None:
        data = {"block_volumes": [{"id": "disk-az-1", "provider": "azure", "state": "unattached", "monthly_cost_usd": 80.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-001")
        self.assertEqual(res[0].provider, "azure")

    def test_004_orphaned_state_detected(self) -> None:
        data = {"block_volumes": [{"id": "vol-orph", "provider": "aws", "state": "orphaned", "size_gb": 200}]}
        res = finops.audit_finops_json_data(data)
        self.assertAlmostEqual(res[0].monthly_waste_usd, 20.0)

    def test_005_attached_ebs_volume_passes(self) -> None:
        data = {"block_volumes": [{"id": "vol-ok", "provider": "aws", "state": "in-use", "attached": True, "size_gb": 500}]}
        self.assertEqual(finops.audit_finops_json_data(data), [])

    def test_006_finops_001_effort_and_category(self) -> None:
        data = {"block_volumes": [{"id": "v2", "provider": "aws", "attached": False, "monthly_cost_usd": 45.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].effort_tier, "LOW")
        self.assertEqual(res[0].category, "Storage")

    # --- FINOPS-002 (6 tests) ---
    def test_007_overprovisioned_ec2_detected_and_rightsized(self) -> None:
        data = {"compute_instances": [{"id": "i-idle", "provider": "aws", "instance_type": "m6i.4xlarge", "cpu_p95": 8.0, "mem_p95": 18.0, "monthly_cost_usd": 600.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-002")
        self.assertEqual(res[0].metadata["target_sku"], "m6i.2xlarge")
        self.assertAlmostEqual(res[0].monthly_waste_usd, 300.0)

    def test_008_idle_gpu_node_detected(self) -> None:
        data = {"compute_instances": [{"id": "gke-gpu-1", "provider": "gcp", "instance_type": "a2-highgpu-1g", "cpu_p95": 40.0, "mem_p95": 50.0, "gpu_p95": 5.0, "monthly_cost_usd": 2000.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-002")
        self.assertAlmostEqual(res[0].monthly_waste_usd, 1300.0)

    def test_009_overprovisioned_gcp_n2_rightsize_target(self) -> None:
        data = {"compute_instances": [{"id": "vm-gcp", "provider": "gcp", "instance_type": "n2-standard-16", "cpu_p95": 10.0, "mem_p95": 15.0, "monthly_cost_usd": 500.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].metadata["target_sku"], "n2-standard-8")

    def test_010_overprovisioned_azure_vm_rightsize_target(self) -> None:
        data = {"compute_instances": [{"id": "vm-az", "provider": "azure", "instance_type": "Standard_D16s_v5", "cpu_p95": 9.0, "mem_p95": 12.0, "monthly_cost_usd": 700.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].metadata["target_sku"], "Standard_D8s_v5")

    def test_011_well_utilized_instance_passes(self) -> None:
        data = {"compute_instances": [{"id": "i-busy", "provider": "aws", "instance_type": "m7g.xlarge", "cpu_p95": 65.0, "mem_p95": 70.0, "monthly_cost_usd": 200.0}]}
        self.assertEqual(finops.audit_finops_json_data(data), [])

    def test_012_high_mem_low_cpu_cache_passes(self) -> None:
        data = {"compute_instances": [{"id": "i-cache", "provider": "azure", "instance_type": "Standard_E8s_v5", "cpu_p95": 10.0, "mem_p95": 82.0, "monthly_cost_usd": 400.0}]}
        self.assertEqual(finops.audit_finops_json_data(data), [])

    # --- FINOPS-003 (4 tests) ---
    def test_013_low_aws_savings_plan_coverage_detected(self) -> None:
        data = {"commitment_coverage": [{"provider": "aws", "account_or_scope": "prod-org", "coverage_pct": 25.0, "steady_state_monthly_spend_usd": 100000.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-003")
        self.assertAlmostEqual(res[0].monthly_waste_usd, 12000.0)
        self.assertAlmostEqual(res[0].metadata["monthly_savings_3yr_usd"], 20800.0)

    def test_014_low_gcp_cud_coverage_detected(self) -> None:
        data = {"commitment_coverage": [{"provider": "gcp", "account_or_scope": "gcp-billing", "coverage_pct": 15.0, "steady_state_monthly_spend_usd": 50000.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].provider, "gcp")
        self.assertAlmostEqual(res[0].monthly_waste_usd, 7500.0)

    def test_015_low_azure_reservation_coverage_detected(self) -> None:
        data = {"commitment_coverage": [{"provider": "azure", "account_or_scope": "sub-1", "coverage_pct": 45.0, "steady_state_monthly_spend_usd": 40000.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].provider, "azure")
        self.assertAlmostEqual(res[0].monthly_waste_usd, 2400.0)

    def test_016_adequate_commitment_coverage_passes(self) -> None:
        data = {"commitment_coverage": [{"provider": "azure", "account_or_scope": "sub-1", "coverage_pct": 72.0, "steady_state_monthly_spend_usd": 80000.0}]}
        self.assertEqual(finops.audit_finops_json_data(data), [])

    # --- FINOPS-004 (4 tests) ---
    def test_017_high_nat_egress_without_endpoints_detected(self) -> None:
        data = {"network_egress": [{"provider": "aws", "vpc_id": "vpc-prod", "nat_processed_gb_monthly": 20000, "cross_az_gb_monthly": 15000, "has_private_endpoints": False}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-004")
        self.assertAlmostEqual(res[0].monthly_waste_usd, 840.0)

    def test_018_cross_az_egress_over_threshold_detected(self) -> None:
        data = {"network_egress": [{"provider": "gcp", "vpc_id": "vpc-data", "nat_processed_gb_monthly": 0, "cross_az_gb_monthly": 25000, "has_private_endpoints": False}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-004")

    def test_019_private_endpoints_enabled_passes(self) -> None:
        data = {"network_egress": [{"provider": "aws", "vpc_id": "vpc-ok", "nat_processed_gb_monthly": 20000, "has_private_endpoints": True}]}
        self.assertEqual(finops.audit_finops_json_data(data), [])

    def test_020_low_nat_volume_passes(self) -> None:
        data = {"network_egress": [{"provider": "gcp", "vpc_id": "vpc-small", "nat_processed_gb_monthly": 100, "has_private_endpoints": False}]}
        self.assertEqual(finops.audit_finops_json_data(data), [])

    # --- FINOPS-005 (4 tests) ---
    def test_021_bigquery_ondemand_runaway_detected(self) -> None:
        data = {"bigquery_workloads": [{"project_or_dataset": "analytics-prod", "pricing_model": "on_demand", "monthly_tib_scanned": 200.0, "require_partition_filter": False, "maximum_bytes_billed": None}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-005")
        self.assertEqual(res[0].severity, "CRITICAL")
        self.assertAlmostEqual(res[0].monthly_waste_usd, 562.5)

    def test_022_bigquery_ondemand_missing_only_max_bytes_detected(self) -> None:
        data = {"bigquery_workloads": [{"project_or_dataset": "bi-prod", "pricing_model": "on_demand", "monthly_tib_scanned": 80.0, "require_partition_filter": True, "maximum_bytes_billed": None}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-005")

    def test_023_bigquery_editions_autoscaling_slots_passes(self) -> None:
        data = {"bigquery_workloads": [{"project_or_dataset": "analytics-slots", "pricing_model": "editions", "monthly_tib_scanned": 500.0, "require_partition_filter": False, "maximum_bytes_billed": None}]}
        self.assertEqual(finops.audit_finops_json_data(data), [])

    def test_024_bigquery_ondemand_with_both_guardrails_passes(self) -> None:
        data = {"bigquery_workloads": [{"project_or_dataset": "analytics-guarded", "pricing_model": "on_demand", "monthly_tib_scanned": 100.0, "require_partition_filter": True, "maximum_bytes_billed": 50000000000}]}
        self.assertEqual(finops.audit_finops_json_data(data), [])

    # --- FINOPS-006 (4 tests) ---
    def test_025_missing_lifecycle_and_abort_mpu_detected(self) -> None:
        data = {"object_buckets": [{"provider": "aws", "name": "raw-lake", "size_tb": 100.0, "has_lifecycle_tiering": False, "has_abort_multipart_rule": False}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-006")
        self.assertAlmostEqual(res[0].monthly_waste_usd, 805.0)

    def test_026_missing_only_abort_mpu_detected(self) -> None:
        data = {"object_buckets": [{"provider": "gcp", "name": "gcs-lake", "size_tb": 50.0, "monthly_cost_usd": 1000.0, "has_lifecycle_tiering": True, "has_abort_multipart_rule": False}]}
        res = finops.audit_finops_json_data(data)
        self.assertAlmostEqual(res[0].monthly_waste_usd, 120.0)

    def test_027_azure_blob_missing_lifecycle_detected(self) -> None:
        data = {"object_buckets": [{"provider": "azure", "name": "adls-raw", "size_tb": 40.0, "monthly_cost_usd": 800.0, "has_lifecycle_tiering": False, "has_abort_multipart_rule": True}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].provider, "azure")

    def test_028_bucket_with_autoclass_and_abort_passes(self) -> None:
        data = {"object_buckets": [{"provider": "gcp", "name": "gcs-clean", "size_tb": 50.0, "has_lifecycle_tiering": True, "has_abort_multipart_rule": True}]}
        self.assertEqual(finops.audit_finops_json_data(data), [])

    # --- FINOPS-007 (4 tests) ---
    def test_029_zombie_ebs_snapshot_over_90d_detected(self) -> None:
        data = {"aged_snapshots_and_images": [{"provider": "aws", "id": "snap-old", "artifact_type": "ebs_snapshot", "age_days": 210, "referenced": False, "monthly_cost_usd": 95.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-007")
        self.assertAlmostEqual(res[0].monthly_waste_usd, 95.0)

    def test_030_unreferenced_container_digest_detected(self) -> None:
        data = {"aged_snapshots_and_images": [{"provider": "azure", "id": "acr@sha256:old", "artifact_type": "container_digest", "age_days": 120, "referenced": False, "size_gb": 400}]}
        res = finops.audit_finops_json_data(data)
        self.assertAlmostEqual(res[0].monthly_waste_usd, 20.0)

    def test_031_snapshot_at_exactly_90d_passes(self) -> None:
        data = {"aged_snapshots_and_images": [{"provider": "aws", "id": "snap-90", "age_days": 90, "referenced": False, "monthly_cost_usd": 50.0}]}
        self.assertEqual(finops.audit_finops_json_data(data), [])

    def test_032_referenced_aged_ami_passes(self) -> None:
        data = {"aged_snapshots_and_images": [{"provider": "aws", "id": "ami-active", "age_days": 180, "referenced": True, "monthly_cost_usd": 50.0}]}
        self.assertEqual(finops.audit_finops_json_data(data), [])

    # --- FINOPS-008 (4 tests) ---
    def test_033_missing_focus_tags_detected(self) -> None:
        data = {"tagged_resources": [{"provider": "aws", "id": "rds-shadow", "tags": {"env": "prod"}, "monthly_cost_usd": 2000.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-008")
        self.assertAlmostEqual(res[0].monthly_waste_usd, 300.0)

    def test_034_empty_gcp_label_value_detected(self) -> None:
        data = {"tagged_resources": [{"provider": "gcp", "id": "vm-blank", "labels": {"cost_center": "", "owner": "a", "env": "prod", "service": "api"}, "monthly_cost_usd": 1000.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertIn("cost_center", res[0].metadata["missing_tags"])

    def test_035_case_insensitive_tag_keys_pass(self) -> None:
        data = {"tagged_resources": [{"provider": "aws", "id": "s3-case", "tags": {"Cost_Center": "CC-1", "Owner": "Ops", "Env": "prod", "Service": "billing"}, "monthly_cost_usd": 1000.0}]}
        self.assertEqual(finops.audit_finops_json_data(data), [])

    def test_036_complete_focus_tags_pass(self) -> None:
        data = {"tagged_resources": [{"provider": "azure", "id": "aks-prod", "tags": {"cost_center": "CC-410", "owner": "platform", "env": "prod", "service": "payments"}, "monthly_cost_usd": 5000.0}]}
        self.assertEqual(finops.audit_finops_json_data(data), [])

    # --- FINOPS-009 (4 tests) ---
    def test_037_k8s_over_requested_cpu_detected(self) -> None:
        data = {"k8s_workloads": [{"provider": "k8s", "workload": "api-deploy", "cpu_request_cores": 16.0, "cpu_p95_cores": 2.0, "mem_request_gi": 32.0, "mem_p95_gi": 20.0, "autoscaler_enabled": True, "spot_enabled": True, "stateless": True, "monthly_cost_usd": 1500.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-009")

    def test_038_k8s_over_requested_memory_detected(self) -> None:
        data = {"k8s_workloads": [{"provider": "k8s", "workload": "mem-heavy", "cpu_request_cores": 4.0, "cpu_p95_cores": 3.0, "mem_request_gi": 64.0, "mem_p95_gi": 10.0, "autoscaler_enabled": True, "spot_enabled": True, "stateless": False, "monthly_cost_usd": 1000.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-009")

    def test_039_stateless_missing_spot_detected(self) -> None:
        data = {"k8s_workloads": [{"provider": "k8s", "workload": "worker-stateless", "cpu_request_cores": 4.0, "cpu_p95_cores": 3.0, "mem_request_gi": 8.0, "mem_p95_gi": 6.0, "autoscaler_enabled": True, "spot_enabled": False, "stateless": True, "monthly_cost_usd": 1000.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertAlmostEqual(res[0].monthly_waste_usd, 550.0)

    def test_040_rightsized_autoscaled_spot_passes(self) -> None:
        data = {"k8s_workloads": [{"provider": "k8s", "workload": "api-clean", "cpu_request_cores": 4.0, "cpu_p95_cores": 3.0, "mem_request_gi": 8.0, "mem_p95_gi": 6.0, "autoscaler_enabled": True, "spot_enabled": True, "stateless": True, "monthly_cost_usd": 800.0}]}
        self.assertEqual(finops.audit_finops_json_data(data), [])

    # --- FINOPS-010 (3 tests) ---
    def test_041_nonprod_staging_24x7_detected(self) -> None:
        data = {"nonprod_schedules": [{"provider": "aws", "id": "rds-staging", "env": "staging", "off_hours_schedule_enabled": False, "running_hours_per_week": 168, "monthly_cost_usd": 1680.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-010")
        self.assertAlmostEqual(res[0].monthly_waste_usd, 1280.0)

    def test_042_prod_24x7_passes(self) -> None:
        data = {"nonprod_schedules": [{"provider": "aws", "id": "rds-prod", "env": "prod", "off_hours_schedule_enabled": False, "running_hours_per_week": 168, "monthly_cost_usd": 5000.0}]}
        self.assertEqual(finops.audit_finops_json_data(data), [])

    def test_043_scheduled_dev_passes(self) -> None:
        data = {"nonprod_schedules": [{"provider": "azure", "id": "aks-dev", "env": "dev", "off_hours_schedule_enabled": True, "running_hours_per_week": 50, "monthly_cost_usd": 600.0}]}
        self.assertEqual(finops.audit_finops_json_data(data), [])

    # --- FINOPS-011 (3 tests) ---
    def test_044_infinite_log_retention_detected(self) -> None:
        data = {"observability_sinks": [{"provider": "aws", "name": "/aws/eks/prod", "retention_days": None, "has_exclusion_filters": False, "cold_archive_routing": False, "monthly_cost_usd": 2000.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-011")
        self.assertAlmostEqual(res[0].monthly_waste_usd, 900.0)

    def test_045_no_exclusion_or_archive_detected(self) -> None:
        data = {"observability_sinks": [{"provider": "azure", "name": "law-prod", "retention_days": 90, "has_exclusion_filters": False, "cold_archive_routing": False, "monthly_cost_usd": 1000.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-011")

    def test_046_bounded_retention_with_exclusion_passes(self) -> None:
        data = {"observability_sinks": [{"provider": "gcp", "name": "_Default", "retention_days": 30, "has_exclusion_filters": True, "cold_archive_routing": True, "monthly_cost_usd": 400.0}]}
        self.assertEqual(finops.audit_finops_json_data(data), [])

    # --- FINOPS-012 (3 tests) ---
    def test_047_legacy_gp2_m5_dv3_detected(self) -> None:
        data = {"generation_inventory": [
            {"provider": "aws", "id": "vol-gp2", "sku_or_type": "gp2", "monthly_cost_usd": 500.0},
            {"provider": "aws", "id": "ec2-m5", "sku_or_type": "m5.2xlarge", "monthly_cost_usd": 1000.0},
            {"provider": "azure", "id": "vm-dv3", "sku_or_type": "Standard_D8s_v3", "monthly_cost_usd": 800.0},
        ]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(len(res), 3)
        self.assertTrue(all(f.rule_id == "FINOPS-012" for f in res))

    def test_048_legacy_gcp_n1_detected(self) -> None:
        data = {"generation_inventory": [{"provider": "gcp", "id": "vm-n1", "sku_or_type": "n1-standard-8", "monthly_cost_usd": 300.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-012")
        self.assertAlmostEqual(res[0].monthly_waste_usd, 60.0)

    def test_049_modern_gp3_graviton_dv5_pass(self) -> None:
        data = {"generation_inventory": [
            {"provider": "aws", "id": "vol-gp3", "sku_or_type": "gp3", "monthly_cost_usd": 400.0},
            {"provider": "aws", "id": "ec2-m7g", "sku_or_type": "m7g.2xlarge", "monthly_cost_usd": 800.0},
            {"provider": "azure", "id": "vm-dv5", "sku_or_type": "Standard_D8s_v5", "monthly_cost_usd": 700.0},
        ]}
        self.assertEqual(finops.audit_finops_json_data(data), [])

    # --- FINOPS-013 (3 tests) ---
    def test_050_idle_alb_and_unassociated_eip_detected(self) -> None:
        data = {"network_assets": [
            {"provider": "aws", "id": "alb-orphan", "kind": "alb", "healthy_targets": 0, "requests_14d": 0},
            {"provider": "aws", "id": "eip-unused", "kind": "eip", "associated": False},
        ]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(len(res), 2)
        self.assertTrue(all(f.rule_id == "FINOPS-013" for f in res))

    def test_051_zero_request_nlb_detected(self) -> None:
        data = {"network_assets": [{"provider": "aws", "id": "nlb-dead", "kind": "nlb", "healthy_targets": 2, "requests_14d": 0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-013")

    def test_052_active_lb_and_bound_ip_pass(self) -> None:
        data = {"network_assets": [
            {"provider": "aws", "id": "alb-live", "kind": "alb", "healthy_targets": 4, "requests_14d": 500000},
            {"provider": "azure", "id": "pip-live", "kind": "public_ip", "associated": True},
        ]}
        self.assertEqual(finops.audit_finops_json_data(data), [])

    # --- FINOPS-014 (3 tests) ---
    def test_053_missing_budget_and_anomaly_detected(self) -> None:
        data = {"budgets_and_anomalies": [{"provider": "aws", "account_id": "111122223333", "budget_configured": False, "anomaly_detection_enabled": False, "forecast_alert_100pct": False, "account_monthly_spend_usd": 40000.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-014")
        self.assertAlmostEqual(res[0].monthly_waste_usd, 2000.0)

    def test_054_missing_only_forecast_alert_detected(self) -> None:
        data = {"budgets_and_anomalies": [{"provider": "azure", "account_id": "sub-x", "budget_configured": True, "anomaly_detection_enabled": True, "forecast_alert_100pct": False, "account_monthly_spend_usd": 20000.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-014")

    def test_055_complete_budget_controls_pass(self) -> None:
        data = {"budgets_and_anomalies": [{"provider": "gcp", "account_id": "proj-1", "budget_configured": True, "anomaly_detection_enabled": True, "forecast_alert_100pct": True, "account_monthly_spend_usd": 40000.0}]}
        self.assertEqual(finops.audit_finops_json_data(data), [])

    # --- FINOPS-015 (3 tests) ---
    def test_056_idle_llm_gpu_and_egress_arbitrage_detected(self) -> None:
        data = {"ai_and_multicloud_egress": [{"provider": "gcp", "workload_id": "llm-serving-h100", "gpu_duty_cycle_pct": 12.0, "prompt_caching_enabled": False, "cross_cloud_egress_tb_monthly": 25.0, "token_quota_enforced": False, "monthly_cost_usd": 10000.0}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-015")
        self.assertEqual(res[0].severity, "CRITICAL")
        self.assertAlmostEqual(res[0].monthly_waste_usd, 4500.0)

    def test_057_cross_cloud_egress_alone_triggers_finops_015(self) -> None:
        data = {"ai_and_multicloud_egress": [{"provider": "aws", "workload_id": "lake-sync", "gpu_duty_cycle_pct": 90.0, "prompt_caching_enabled": True, "cross_cloud_egress_tb_monthly": 15.0, "token_quota_enforced": True}]}
        res = finops.audit_finops_json_data(data)
        self.assertEqual(res[0].rule_id, "FINOPS-015")

    def test_058_optimized_llm_inference_passes(self) -> None:
        data = {"ai_and_multicloud_egress": [{"provider": "aws", "workload_id": "llm-opt", "gpu_duty_cycle_pct": 78.0, "prompt_caching_enabled": True, "cross_cloud_egress_tb_monthly": 1.0, "token_quota_enforced": True, "monthly_cost_usd": 8000.0}]}
        self.assertEqual(finops.audit_finops_json_data(data), [])

    # --- Terraform, K8s YAML, Ledger & CLI (10 tests) ---
    def test_059_terraform_gp2_and_missing_tags_detected(self) -> None:
        tf = 'resource "aws_ebs_volume" "data" {\n  size = 500\n  type = "gp2"\n}\n'
        self.assertEqual(self._ids(finops.audit_finops_terraform(tf, "ebs.tf")), {"FINOPS-012", "FINOPS-008"})

    def test_060_terraform_legacy_ec2_m5_detected(self) -> None:
        tf = 'resource "aws_instance" "app" {\n  instance_type = "m5.xlarge"\n  tags = { cost_center = "cc1", owner = "sre", env = "prod", service = "web" }\n}\n'
        self.assertEqual(self._ids(finops.audit_finops_terraform(tf, "ec2.tf")), {"FINOPS-012"})

    def test_061_terraform_cloudwatch_infinite_retention_detected(self) -> None:
        tf = 'resource "aws_cloudwatch_log_group" "app" {\n  name = "/app/prod"\n}\n'
        self.assertEqual(self._ids(finops.audit_finops_terraform(tf, "cw.tf")), {"FINOPS-011"})

    def test_062_terraform_bigquery_missing_partition_filter_detected(self) -> None:
        tf = 'resource "google_bigquery_table" "events" {\n  dataset_id = "raw"\n  table_id = "events"\n}\n'
        self.assertEqual(self._ids(finops.audit_finops_terraform(tf, "bq.tf")), {"FINOPS-005"})

    def test_063_terraform_gcs_missing_lifecycle_detected(self) -> None:
        tf = 'resource "google_storage_bucket" "lake" {\n  name = "corp-lake"\n}\n'
        self.assertEqual(self._ids(finops.audit_finops_terraform(tf, "gcs.tf")), {"FINOPS-006"})

    def test_064_terraform_hardened_resources_pass(self) -> None:
        tf = (
            'resource "aws_ebs_volume" "ok" {\n  type = "gp3"\n'
            '  tags = { cost_center = "cc1", owner = "ops", env = "prod", service = "db" }\n}\n'
            'resource "aws_cloudwatch_log_group" "ok" {\n  retention_in_days = 30\n}\n'
            'resource "google_bigquery_table" "ok" {\n  require_partition_filter = true\n}\n'
            'resource "google_storage_bucket" "ok" {\n  autoclass { enabled = true }\n}\n'
        )
        self.assertEqual(finops.audit_finops_terraform(tf, "clean.tf"), [])

    def test_065_k8s_yaml_large_cpu_and_missing_labels_detected(self) -> None:
        yml = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: heavy-api\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          resources:\n            requests:\n              cpu: \"12\"\n"
        self.assertEqual(self._ids(finops.audit_finops_k8s_yaml(yml, "deploy.yaml")), {"FINOPS-009", "FINOPS-008"})

    def test_066_k8s_yaml_hardened_deployment_passes(self) -> None:
        yml = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: clean-api\n  labels:\n    cost_center: cc10\n    owner: team\n    env: prod\n    service: api\nspec:\n  template:\n    spec:\n      nodeSelector:\n        karpenter.sh/capacity-type: spot\n      containers:\n        - name: app\n          resources:\n            requests:\n              cpu: \"2000m\"\n"
        self.assertEqual(finops.audit_finops_k8s_yaml(yml, "clean.yaml"), [])

    def test_067_savings_ledger_totals_and_focus_csv(self) -> None:
        data = {
            "block_volumes": [{"id": "vol-1", "provider": "aws", "state": "available", "monthly_cost_usd": 100.0}],
            "bigquery_workloads": [{"project_or_dataset": "bq-1", "pricing_model": "on_demand", "monthly_tib_scanned": 160.0}],
            "nonprod_schedules": [{"provider": "azure", "id": "db-dev", "env": "dev", "monthly_cost_usd": 168.0}],
        }
        ledger = finops.build_savings_ledger(finops.audit_finops_json_data(data, "inv.json"))
        self.assertAlmostEqual(ledger.total_monthly_waste_usd, 678.0)
        self.assertAlmostEqual(ledger.total_annualized_savings_usd, 8136.0)
        self.assertAlmostEqual(ledger.by_provider_monthly_usd["aws"], 100.0)
        self.assertAlmostEqual(ledger.by_provider_monthly_usd["gcp"], 450.0)
        self.assertAlmostEqual(ledger.by_provider_monthly_usd["azure"], 128.0)
        rows = list(csv.DictReader(io.StringIO(ledger.to_focus_csv())))
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0]["ProviderName"], "AWS")

    def test_068_finops_cli_and_error_handling(self) -> None:
        self.assertEqual(finops.main(["--target", "/nonexistent/finops/dir"]), 2)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "inv.json").write_text(json.dumps({"block_volumes": [{"id": "v1", "provider": "aws", "attached": False, "monthly_cost_usd": 50.0}]}), encoding="utf-8")
            rc = finops.main(["--target", str(p), "--json", str(p / "r.json"), "--focus-csv", str(p / "f.csv")])
            self.assertEqual(rc, 0)
            self.assertTrue((p / "r.json").exists() and (p / "f.csv").exists())


# ===========================================================================
# Pillar II: GCP BigQuery & VPC Service Controls Tests (54 tests)
# ===========================================================================


class TestGCPBigQueryVPCSCRules(unittest.TestCase):
    """Positive & negative zero-FP tests for GCPVSC-001..015 across JSON, TF, SQL."""

    def _ids(self, findings: list[gcp.GCPFinding]) -> set[str]:
        return {f.rule_id for f in findings}

    def _hardened_perimeter(self) -> dict:
        return {
            "name": "prod_data_perimeter",
            "use_explicit_dry_run_spec": False,
            "status": {
                "resources": ["projects/123456789012"],
                "restricted_services": [
                    "bigquery.googleapis.com",
                    "storage.googleapis.com",
                    "secretmanager.googleapis.com",
                ],
                "vpc_accessible_services": {
                    "enable_restriction": True,
                    "allowed_services": ["RESTRICTED-SERVICES"],
                },
                "ingress_policies": [
                    {
                        "ingress_from": {
                            "identities": ["serviceAccount:ci-deploy@prod.iam.gserviceaccount.com"],
                            "sources": [{"access_level": "accessPolicies/123/accessLevels/corp_beyondcorp"}],
                        }
                    }
                ],
                "egress_policies": [
                    {
                        "egress_from": {"identities": ["serviceAccount:etl@prod.iam.gserviceaccount.com"]},
                        "egress_to": {"resources": ["projects/987654321098"]},
                    }
                ],
            },
        }

    def test_069_gcpvsc_001_missing_perimeter_when_bq_exists(self) -> None:
        data = {"vpc_sc_perimeters": [], "bigquery_datasets": [{"dataset_id": "ds1", "kms_key_name": "kms/k"}]}
        self.assertIn("GCPVSC-001", self._ids(gcp.audit_gcp_json_data(data)))

    def test_070_gcpvsc_001_missing_secretmanager_service(self) -> None:
        p = self._hardened_perimeter()
        p["status"]["restricted_services"] = ["bigquery.googleapis.com", "storage.googleapis.com"]
        self.assertEqual(self._ids(gcp.audit_gcp_json_data({"vpc_sc_perimeters": [p]})), {"GCPVSC-001"})

    def test_071_gcpvsc_001_missing_bigquery_service(self) -> None:
        p = self._hardened_perimeter()
        p["status"]["restricted_services"] = ["storage.googleapis.com", "secretmanager.googleapis.com"]
        self.assertEqual(self._ids(gcp.audit_gcp_json_data({"vpc_sc_perimeters": [p]})), {"GCPVSC-001"})

    def test_072_gcpvsc_001_hardened_perimeter_passes(self) -> None:
        self.assertEqual(gcp.audit_gcp_json_data({"vpc_sc_perimeters": [self._hardened_perimeter()]}), [])

    def test_073_gcpvsc_002_dry_run_only_perimeter_detected(self) -> None:
        p = {"name": "dryrun_only", "use_explicit_dry_run_spec": True, "status": {}, "spec": self._hardened_perimeter()["status"]}
        self.assertIn("GCPVSC-002", self._ids(gcp.audit_gcp_json_data({"vpc_sc_perimeters": [p]})))

    def test_074_gcpvsc_002_enforced_with_dryrun_staged_passes(self) -> None:
        p = self._hardened_perimeter()
        p["use_explicit_dry_run_spec"] = True
        p["spec"] = self._hardened_perimeter()["status"]
        self.assertNotIn("GCPVSC-002", self._ids(gcp.audit_gcp_json_data({"vpc_sc_perimeters": [p]})))

    def test_075_gcpvsc_003_any_identity_ingress_detected(self) -> None:
        p = self._hardened_perimeter()
        p["status"]["ingress_policies"][0]["ingress_from"]["identity_type"] = "ANY_IDENTITY"
        self.assertIn("GCPVSC-003", self._ids(gcp.audit_gcp_json_data({"vpc_sc_perimeters": [p]})))

    def test_076_gcpvsc_003_any_service_account_ingress_detected(self) -> None:
        p = self._hardened_perimeter()
        p["status"]["ingress_policies"][0]["ingress_from"]["identity_type"] = "ANY_SERVICE_ACCOUNT"
        self.assertIn("GCPVSC-003", self._ids(gcp.audit_gcp_json_data({"vpc_sc_perimeters": [p]})))

    def test_077_gcpvsc_003_wildcard_source_star_detected(self) -> None:
        p = self._hardened_perimeter()
        p["status"]["ingress_policies"][0]["ingress_from"]["sources"] = [{"resource": "*"}]
        self.assertIn("GCPVSC-003", self._ids(gcp.audit_gcp_json_data({"vpc_sc_perimeters": [p]})))

    def test_078_gcpvsc_003_scoped_ingress_passes(self) -> None:
        self.assertNotIn("GCPVSC-003", self._ids(gcp.audit_gcp_json_data({"vpc_sc_perimeters": [self._hardened_perimeter()]})))

    def test_079_gcpvsc_004_wildcard_egress_resources_star_detected(self) -> None:
        p = self._hardened_perimeter()
        p["status"]["egress_policies"][0]["egress_to"]["resources"] = ["*"]
        self.assertEqual(self._ids(gcp.audit_gcp_json_data({"vpc_sc_perimeters": [p]})), {"GCPVSC-004"})

    def test_080_gcpvsc_004_any_identity_egress_detected(self) -> None:
        p = self._hardened_perimeter()
        p["status"]["egress_policies"][0]["egress_from"]["identity_type"] = "ANY_IDENTITY"
        self.assertEqual(self._ids(gcp.audit_gcp_json_data({"vpc_sc_perimeters": [p]})), {"GCPVSC-004"})

    def test_081_gcpvsc_004_scoped_egress_passes(self) -> None:
        self.assertNotIn("GCPVSC-004", self._ids(gcp.audit_gcp_json_data({"vpc_sc_perimeters": [self._hardened_perimeter()]})))

    def test_082_gcpvsc_005_ingress_without_access_level_detected(self) -> None:
        p = self._hardened_perimeter()
        p["status"]["ingress_policies"][0]["ingress_from"]["sources"] = [{"resource": "projects/111"}]
        self.assertEqual(self._ids(gcp.audit_gcp_json_data({"vpc_sc_perimeters": [p]})), {"GCPVSC-005"})

    def test_083_gcpvsc_005_wildcard_access_level_star_detected(self) -> None:
        p = self._hardened_perimeter()
        p["status"]["ingress_policies"][0]["ingress_from"]["sources"] = [{"access_level": "*"}]
        ids = self._ids(gcp.audit_gcp_json_data({"vpc_sc_perimeters": [p]}))
        self.assertTrue({"GCPVSC-003", "GCPVSC-005"}.issubset(ids))

    def test_084_gcpvsc_005_beyondcorp_access_level_passes(self) -> None:
        self.assertNotIn("GCPVSC-005", self._ids(gcp.audit_gcp_json_data({"vpc_sc_perimeters": [self._hardened_perimeter()]})))

    def test_085_gcpvsc_006_vpc_accessible_services_disabled_detected(self) -> None:
        p = self._hardened_perimeter()
        p["status"]["vpc_accessible_services"] = {"enable_restriction": False}
        self.assertEqual(self._ids(gcp.audit_gcp_json_data({"vpc_sc_perimeters": [p]})), {"GCPVSC-006"})

    def test_086_gcpvsc_006_vpc_accessible_services_missing_detected(self) -> None:
        p = self._hardened_perimeter()
        del p["status"]["vpc_accessible_services"]
        self.assertEqual(self._ids(gcp.audit_gcp_json_data({"vpc_sc_perimeters": [p]})), {"GCPVSC-006"})

    def test_087_gcpvsc_006_vpc_accessible_services_enabled_passes(self) -> None:
        self.assertNotIn("GCPVSC-006", self._ids(gcp.audit_gcp_json_data({"vpc_sc_perimeters": [self._hardened_perimeter()]})))

    def test_088_gcpvsc_007_all_users_dataset_detected(self) -> None:
        data = {"bigquery_datasets": [{"dataset_id": "pub_ds", "kms_key_name": "kms/k", "access": [{"special_group": "allUsers"}]}]}
        self.assertEqual(self._ids(gcp.audit_gcp_json_data(data)), {"GCPVSC-007"})

    def test_089_gcpvsc_007_all_authenticated_users_detected(self) -> None:
        data = {"bigquery_datasets": [{"dataset_id": "pub_ds2", "kms_key_name": "kms/k", "access": [{"iam_member": "allAuthenticatedUsers"}]}]}
        self.assertEqual(self._ids(gcp.audit_gcp_json_data(data)), {"GCPVSC-007"})

    def test_090_gcpvsc_007_wildcard_domain_detected(self) -> None:
        data = {"bigquery_datasets": [{"dataset_id": "dom_ds", "kms_key_name": "kms/k", "access": [{"domain": "*"}]}]}
        self.assertEqual(self._ids(gcp.audit_gcp_json_data(data)), {"GCPVSC-007"})

    def test_091_gcpvsc_007_scoped_group_passes(self) -> None:
        data = {"bigquery_datasets": [{"dataset_id": "priv_ds", "kms_key_name": "kms/k", "access": [{"group_by_email": "analysts@corp.example"}]}]}
        self.assertEqual(gcp.audit_gcp_json_data(data), [])

    def test_092_gcpvsc_008_missing_cmek_detected(self) -> None:
        data = {"bigquery_datasets": [{"dataset_id": "no_cmek", "kms_key_name": ""}]}
        self.assertEqual(self._ids(gcp.audit_gcp_json_data(data)), {"GCPVSC-008"})

    def test_093_gcpvsc_008_cmek_configured_passes(self) -> None:
        data = {"bigquery_datasets": [{"dataset_id": "with_cmek", "kms_key_name": "projects/p/locations/us/keyRings/kr/cryptoKeys/bq"}]}
        self.assertEqual(gcp.audit_gcp_json_data(data), [])

    def test_094_gcpvsc_009_unmasked_ssn_column_detected(self) -> None:
        data = {"bigquery_datasets": [{"dataset_id": "crm", "kms_key_name": "kms/k", "tables": [{"table_id": "customers", "large_table": False, "columns": [{"name": "customer_ssn", "policy_tags": [], "data_masking_rule": None}]}]}]}
        self.assertEqual(self._ids(gcp.audit_gcp_json_data(data)), {"GCPVSC-009"})

    def test_095_gcpvsc_009_tagged_without_masking_detected(self) -> None:
        data = {"bigquery_datasets": [{"dataset_id": "crm", "kms_key_name": "kms/k", "tables": [{"table_id": "customers", "large_table": False, "columns": [{"name": "email", "policy_tags": ["tag1"], "data_masking_rule": None}]}]}]}
        self.assertEqual(self._ids(gcp.audit_gcp_json_data(data)), {"GCPVSC-009"})

    def test_096_gcpvsc_009_masked_and_tagged_pii_passes(self) -> None:
        data = {"bigquery_datasets": [{"dataset_id": "crm", "kms_key_name": "kms/k", "tables": [{"table_id": "customers", "large_table": False, "columns": [{"name": "customer_ssn", "policy_tags": ["tag1"], "data_masking_rule": "SHA256"}]}]}]}
        self.assertEqual(gcp.audit_gcp_json_data(data), [])

    def test_097_gcpvsc_010_multitenant_without_rls_detected(self) -> None:
        data = {"bigquery_datasets": [{"dataset_id": "saas", "kms_key_name": "kms/k", "tables": [{"table_id": "orders", "multi_tenant": True, "row_access_policies": [], "large_table": False}]}]}
        self.assertEqual(self._ids(gcp.audit_gcp_json_data(data)), {"GCPVSC-010"})

    def test_098_gcpvsc_010_multitenant_with_rls_passes(self) -> None:
        data = {"bigquery_datasets": [{"dataset_id": "saas", "kms_key_name": "kms/k", "tables": [{"table_id": "orders", "multi_tenant": True, "row_access_policies": ["tenant_rls"], "large_table": False}]}]}
        self.assertEqual(gcp.audit_gcp_json_data(data), [])

    def test_099_gcpvsc_011_direct_base_table_exposure_detected(self) -> None:
        data = {"bigquery_datasets": [{"dataset_id": "raw_fin", "kms_key_name": "kms/k", "contains_raw_base_tables": True, "direct_analyst_access": True, "uses_authorized_views": False}]}
        self.assertEqual(self._ids(gcp.audit_gcp_json_data(data)), {"GCPVSC-011"})

    def test_100_gcpvsc_011_authorized_views_pass(self) -> None:
        data = {"bigquery_datasets": [{"dataset_id": "raw_fin", "kms_key_name": "kms/k", "contains_raw_base_tables": True, "direct_analyst_access": False, "uses_authorized_views": True}]}
        self.assertEqual(gcp.audit_gcp_json_data(data), [])

    def test_101_gcpvsc_012_missing_partition_filter_detected(self) -> None:
        data = {"bigquery_datasets": [{"dataset_id": "events", "kms_key_name": "kms/k", "tables": [{"table_id": "clicks", "large_table": True, "require_partition_filter": False, "maximum_bytes_billed": 1000000}]}]}
        self.assertEqual(self._ids(gcp.audit_gcp_json_data(data)), {"GCPVSC-012"})

    def test_102_gcpvsc_012_missing_max_bytes_billed_detected(self) -> None:
        data = {"bigquery_datasets": [{"dataset_id": "events", "kms_key_name": "kms/k", "tables": [{"table_id": "clicks", "large_table": True, "require_partition_filter": True, "maximum_bytes_billed": None}]}]}
        self.assertEqual(self._ids(gcp.audit_gcp_json_data(data)), {"GCPVSC-012"})

    def test_103_gcpvsc_012_partition_and_bytes_cap_pass(self) -> None:
        data = {"bigquery_datasets": [{"dataset_id": "events", "kms_key_name": "kms/k", "tables": [{"table_id": "clicks", "large_table": True, "require_partition_filter": True, "maximum_bytes_billed": 10000000000}]}]}
        self.assertEqual(gcp.audit_gcp_json_data(data), [])

    def test_104_gcpvsc_013_exported_sa_key_owner_detected(self) -> None:
        data = {"service_accounts": [{"email": "sa@p.iam.gserviceaccount.com", "roles": ["roles/owner"], "user_managed_keys": ["k1"], "workload_identity_federation": False}]}
        self.assertEqual(self._ids(gcp.audit_gcp_json_data(data)), {"GCPVSC-013"})

    def test_105_gcpvsc_013_exported_sa_key_bq_admin_detected(self) -> None:
        data = {"service_accounts": [{"email": "bq@p.iam.gserviceaccount.com", "roles": ["roles/bigquery.admin"], "user_managed_keys": ["k1"], "workload_identity_federation": True}]}
        self.assertEqual(self._ids(gcp.audit_gcp_json_data(data)), {"GCPVSC-013"})

    def test_106_gcpvsc_013_wif_zero_keys_passes(self) -> None:
        data = {"service_accounts": [{"email": "ci@p.iam.gserviceaccount.com", "roles": ["roles/bigquery.dataEditor"], "user_managed_keys": [], "workload_identity_federation": True}]}
        self.assertEqual(gcp.audit_gcp_json_data(data), [])

    def test_107_gcpvsc_014_missing_pga_detected(self) -> None:
        data = {"vpc_subnets": [{"name": "sub-app", "private_ip_google_access": False, "restricted_vip_cidr": "199.36.153.4/30"}]}
        self.assertEqual(self._ids(gcp.audit_gcp_json_data(data)), {"GCPVSC-014"})

    def test_108_gcpvsc_014_private_vip_instead_of_restricted_vip_detected(self) -> None:
        data = {"vpc_subnets": [{"name": "sub-app", "private_ip_google_access": True, "restricted_vip_cidr": "199.36.153.8/30"}]}
        self.assertEqual(self._ids(gcp.audit_gcp_json_data(data)), {"GCPVSC-014"})

    def test_109_gcpvsc_014_pga_and_restricted_vip_pass(self) -> None:
        data = {"vpc_subnets": [{"name": "sub-ok", "private_ip_google_access": True, "restricted_vip_cidr": "199.36.153.4/30"}]}
        self.assertEqual(gcp.audit_gcp_json_data(data), [])

    def test_110_gcpvsc_015_missing_data_write_log_detected(self) -> None:
        data = {"audit_logging": {"project_id": "p1", "bigquery_data_read": True, "bigquery_data_write": False, "vpcsc_violation_siem_sink": True, "sink_bucket_locked": True}}
        self.assertEqual(self._ids(gcp.audit_gcp_json_data(data)), {"GCPVSC-015"})

    def test_111_gcpvsc_015_unlocked_siem_bucket_detected(self) -> None:
        data = {"audit_logging": {"project_id": "p1", "bigquery_data_read": True, "bigquery_data_write": True, "vpcsc_violation_siem_sink": True, "sink_bucket_locked": False}}
        self.assertEqual(self._ids(gcp.audit_gcp_json_data(data)), {"GCPVSC-015"})

    def test_112_gcpvsc_015_complete_immutable_logging_passes(self) -> None:
        data = {"audit_logging": {"project_id": "p1", "bigquery_data_read": True, "bigquery_data_write": True, "vpcsc_violation_siem_sink": True, "sink_bucket_locked": True}}
        self.assertEqual(gcp.audit_gcp_json_data(data), [])

    def test_113_gcp_terraform_vulnerable_perimeter_detected(self) -> None:
        tf = (
            'resource "google_access_context_manager_service_perimeter" "bad" {\n'
            '  use_explicit_dry_run_spec = true\n'
            '  spec {\n'
            '    restricted_services = ["bigquery.googleapis.com"]\n'
            '    ingress_policies { ingress_from { identity_type = "ANY_IDENTITY" } }\n'
            '    egress_policies { egress_to { resources = ["*"] } }\n'
            '  }\n}\n'
        )
        ids = self._ids(gcp.audit_gcp_terraform(tf, "vpcsc.tf"))
        self.assertTrue({"GCPVSC-001", "GCPVSC-002", "GCPVSC-003", "GCPVSC-004", "GCPVSC-006"}.issubset(ids))

    def test_114_gcp_terraform_hardened_perimeter_passes(self) -> None:
        tf = (
            'resource "google_access_context_manager_service_perimeter" "good" {\n'
            '  status {\n'
            '    restricted_services = ["bigquery.googleapis.com", "storage.googleapis.com", "secretmanager.googleapis.com"]\n'
            '    vpc_accessible_services { enable_restriction = true }\n'
            '  }\n}\n'
        )
        self.assertEqual(gcp.audit_gcp_terraform(tf, "ok.tf"), [])

    def test_115_gcp_terraform_public_dataset_and_no_cmek_detected(self) -> None:
        tf = 'resource "google_bigquery_dataset" "pub" {\n  access { special_group = "allUsers" }\n}\n'
        self.assertEqual(self._ids(gcp.audit_gcp_terraform(tf, "bq.tf")), {"GCPVSC-007", "GCPVSC-008"})

    def test_116_gcp_terraform_hardened_dataset_passes(self) -> None:
        tf = 'resource "google_bigquery_dataset" "ok" {\n  default_encryption_configuration { kms_key_name = "projects/p/locations/us/keyRings/r/cryptoKeys/k" }\n}\n'
        self.assertEqual(gcp.audit_gcp_terraform(tf, "bq_ok.tf"), [])

    def test_117_gcp_terraform_sa_key_detected(self) -> None:
        tf = 'resource "google_service_account_key" "ci" { service_account_id = "sa" }\n'
        self.assertEqual(self._ids(gcp.audit_gcp_terraform(tf, "sa.tf")), {"GCPVSC-013"})

    def test_118_gcp_terraform_subnet_pga_disabled_detected(self) -> None:
        tf = 'resource "google_compute_subnetwork" "s1" { name = "s1"\n  private_ip_google_access = false\n}\n'
        self.assertEqual(self._ids(gcp.audit_gcp_terraform(tf, "net.tf")), {"GCPVSC-014"})

    def test_119_gcp_terraform_subnet_pga_enabled_passes(self) -> None:
        tf = 'resource "google_compute_subnetwork" "s1" { name = "s1"\n  private_ip_google_access = true\n}\n'
        self.assertEqual(gcp.audit_gcp_terraform(tf, "net_ok.tf"), [])

    def test_120_gcp_sql_vulnerable_table_and_grant_detected(self) -> None:
        sql = "GRANT `roles/bigquery.dataViewer` ON SCHEMA prod.crm TO 'allUsers';\nCREATE TABLE prod.crm.users (tenant_id STRING, email STRING, ssn STRING);\n"
        self.assertEqual(self._ids(gcp.audit_gcp_bigquery_sql(sql, "schema.sql")), {"GCPVSC-007", "GCPVSC-009", "GCPVSC-010", "GCPVSC-012"})

    def test_121_gcp_sql_hardened_table_passes(self) -> None:
        sql = (
            "CREATE TABLE prod.crm.users (tenant_id STRING, email STRING OPTIONS(policy_tags=('tag1')), dt DATE) "
            "PARTITION BY dt OPTIONS(require_partition_filter=true);\n"
            "CREATE ROW ACCESS POLICY p1 ON prod.crm.users GRANT TO ('group:g@corp') FILTER USING (tenant_id='t1');\n"
        )
        self.assertEqual(gcp.audit_gcp_bigquery_sql(sql, "clean.sql"), [])

    def test_122_gcp_cli_and_error_handling(self) -> None:
        self.assertEqual(gcp.main(["--target", "/nonexistent/gcp/dir"]), 2)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "bq.sql").write_text("CREATE TABLE p.d.t (ssn STRING);\n", encoding="utf-8")
            rc = gcp.main(["--target", str(p), "--json", str(p / "g.json")])
            self.assertEqual(rc, 0)
            self.assertTrue((p / "g.json").exists())


# ===========================================================================
# Pillar III: Azure Entra ID & AKS RBAC Tests (48 tests)
# ===========================================================================


class TestAzureEntraAKSRules(unittest.TestCase):
    """Positive & negative zero-FP tests for AZENT-001..015 across JSON, TF, Bicep, YAML."""

    def _ids(self, findings: list[az.AzureFinding]) -> set[str]:
        return {f.rule_id for f in findings}

    def _hardened_ca_policies(self) -> list[dict]:
        return [
            {
                "displayName": "CA01-Admin-Phishing-Resistant-MFA",
                "state": "enabled",
                "conditions": {"users": {"includeRoles": ["62e90394-69f5-4237-9190-012177145e10"]}},
                "grantControls": {"authenticationStrength": "Phishing-resistant MFA"},
            },
            {
                "displayName": "CA02-Block-Legacy-Auth",
                "state": "enabled",
                "conditions": {"clientAppTypes": ["exchangeActiveSync", "other"]},
                "grantControls": {"builtInControls": ["block"]},
            },
            {
                "displayName": "CA03-High-User-Risk",
                "state": "enabled",
                "conditions": {"userRiskLevels": ["high"]},
                "grantControls": {"builtInControls": ["block"]},
            },
            {
                "displayName": "CA04-High-SignIn-Risk",
                "state": "enabled",
                "conditions": {"signInRiskLevels": ["high", "medium"]},
                "grantControls": {"authenticationStrength": "Phishing-resistant MFA"},
            },
        ]

    def _hardened_aks(self) -> dict:
        return {
            "name": "aks-prod-eastus",
            "disable_local_accounts": True,
            "entra_managed": True,
            "azure_rbac_enabled": True,
            "private_cluster_enabled": True,
            "authorized_ip_ranges": ["203.0.113.0/24"],
            "oidc_issuer_enabled": True,
            "workload_identity_enabled": True,
            "uses_legacy_service_principal": False,
            "azure_policy_enabled": True,
            "pss_restricted_enforced": True,
            "key_vault_csi_enabled": True,
            "etcd_kms_enabled": True,
            "network_policy": "cilium",
            "imds_egress_blocked": True,
            "kube_audit_admin_enabled": True,
            "defender_for_containers_enabled": True,
        }

    def test_123_azent_ca_all_hardened_passes(self) -> None:
        self.assertEqual(az.audit_azure_json_data({"conditional_access_policies": self._hardened_ca_policies()}), [])

    def test_124_azent_001_missing_phishing_resistant_mfa_detected(self) -> None:
        pols = [p for p in self._hardened_ca_policies() if "Admin" not in p["displayName"]]
        self.assertIn("AZENT-001", self._ids(az.audit_azure_json_data({"conditional_access_policies": pols})))

    def test_125_azent_001_report_only_policy_rejected(self) -> None:
        pols = self._hardened_ca_policies()
        pols[0]["state"] = "enabledForReportingButNotEnforced"
        self.assertIn("AZENT-001", self._ids(az.audit_azure_json_data({"conditional_access_policies": pols})))

    def test_126_azent_001_fido2_all_users_passes(self) -> None:
        pols = self._hardened_ca_policies()
        pols[0]["conditions"] = {"users": {"includeUsers": ["All"]}}
        pols[0]["grantControls"] = {"authenticationStrength": "FIDO2 Security Key"}
        self.assertEqual(az.audit_azure_json_data({"conditional_access_policies": pols}), [])

    def test_127_azent_002_missing_legacy_auth_block_detected(self) -> None:
        pols = [p for p in self._hardened_ca_policies() if "Legacy" not in p["displayName"]]
        self.assertEqual(self._ids(az.audit_azure_json_data({"conditional_access_policies": pols})), {"AZENT-002"})

    def test_128_azent_002_partial_legacy_auth_block_detected(self) -> None:
        pols = self._hardened_ca_policies()
        pols[1]["conditions"]["clientAppTypes"] = ["exchangeActiveSync"]
        self.assertEqual(self._ids(az.audit_azure_json_data({"conditional_access_policies": pols})), {"AZENT-002"})

    def test_129_azent_003_permanent_global_admin_detected(self) -> None:
        data = {"role_assignments": [{"principal": "alice@corp.example", "role_name": "Global Administrator", "assignment_type": "permanent"}]}
        self.assertEqual(self._ids(az.audit_azure_json_data(data)), {"AZENT-003"})

    def test_130_azent_003_permanent_privileged_role_admin_detected(self) -> None:
        data = {"role_assignments": [{"principal": "carol@corp.example", "role_name": "Privileged Role Administrator", "assignment_type": "permanent"}]}
        self.assertEqual(self._ids(az.audit_azure_json_data(data)), {"AZENT-003"})

    def test_131_azent_003_permanent_subscription_owner_detected(self) -> None:
        data = {"role_assignments": [{"principal": "bob@corp.example", "role_name": "Owner", "assignment_type": "active_permanent"}]}
        self.assertEqual(self._ids(az.audit_azure_json_data(data)), {"AZENT-003"})

    def test_132_azent_003_pim_eligible_passes(self) -> None:
        data = {"role_assignments": [{"principal": "alice@corp.example", "role_name": "Global Administrator", "assignment_type": "eligible"}]}
        self.assertEqual(az.audit_azure_json_data(data), [])

    def test_133_azent_003_break_glass_exception_passes(self) -> None:
        data = {"role_assignments": [{"principal": "bg01@corp.onmicrosoft.com", "role_name": "Global Administrator", "assignment_type": "permanent", "is_break_glass": True}]}
        self.assertEqual(az.audit_azure_json_data(data), [])

    def test_134_azent_004_long_lived_client_secret_detected(self) -> None:
        data = {"enterprise_apps": [{"display_name": "ci-sp", "federated_identity_credentials": False, "client_secrets": [{"id": "s1", "ttl_days": 365}]}]}
        self.assertEqual(self._ids(az.audit_azure_json_data(data)), {"AZENT-004"})

    def test_135_azent_004_short_secret_under_90d_passes(self) -> None:
        data = {"enterprise_apps": [{"display_name": "rot-sp", "federated_identity_credentials": False, "client_secrets": [{"id": "s1", "ttl_days": 60}]}]}
        self.assertEqual(az.audit_azure_json_data(data), [])

    def test_136_azent_004_federated_identity_zero_secrets_passes(self) -> None:
        data = {"enterprise_apps": [{"display_name": "ci-wif", "federated_identity_credentials": True, "client_secrets": []}]}
        self.assertEqual(az.audit_azure_json_data(data), [])

    def test_137_azent_005_unrestricted_user_oauth_consent_detected(self) -> None:
        data = {"oauth_consent_policy": {"users_can_consent_to_any_app": True, "user_consentable_scopes": [], "admin_consent_workflow_enabled": True}}
        self.assertEqual(self._ids(az.audit_azure_json_data(data)), {"AZENT-005"})

    def test_138_azent_005_high_risk_graph_scope_detected(self) -> None:
        data = {"oauth_consent_policy": {"users_can_consent_to_any_app": False, "user_consentable_scopes": ["Directory.ReadWrite.All"], "admin_consent_workflow_enabled": True}}
        self.assertEqual(self._ids(az.audit_azure_json_data(data)), {"AZENT-005"})

    def test_139_azent_005_disabled_admin_consent_workflow_detected(self) -> None:
        data = {"oauth_consent_policy": {"users_can_consent_to_any_app": False, "user_consentable_scopes": ["User.Read"], "admin_consent_workflow_enabled": False}}
        self.assertEqual(self._ids(az.audit_azure_json_data(data)), {"AZENT-005"})

    def test_140_azent_005_hardened_consent_policy_passes(self) -> None:
        data = {"oauth_consent_policy": {"users_can_consent_to_any_app": False, "user_consentable_scopes": ["User.Read"], "admin_consent_workflow_enabled": True}}
        self.assertEqual(az.audit_azure_json_data(data), [])

    def test_141_azent_006_missing_user_risk_policy_detected(self) -> None:
        pols = [p for p in self._hardened_ca_policies() if "User-Risk" not in p["displayName"]]
        self.assertEqual(self._ids(az.audit_azure_json_data({"conditional_access_policies": pols})), {"AZENT-006"})

    def test_142_azent_006_missing_signin_risk_policy_detected(self) -> None:
        pols = [p for p in self._hardened_ca_policies() if "SignIn-Risk" not in p["displayName"]]
        self.assertEqual(self._ids(az.audit_azure_json_data({"conditional_access_policies": pols})), {"AZENT-006"})

    def test_143_azent_aks_hardened_passes(self) -> None:
        self.assertEqual(az.audit_azure_json_data({"aks_clusters": [self._hardened_aks()]}), [])

    def test_144_azent_007_aks_local_accounts_enabled_detected(self) -> None:
        c = self._hardened_aks()
        c["disable_local_accounts"] = False
        self.assertEqual(self._ids(az.audit_azure_json_data({"aks_clusters": [c]})), {"AZENT-007"})

    def test_145_azent_008_aks_azure_rbac_disabled_detected(self) -> None:
        c = self._hardened_aks()
        c["azure_rbac_enabled"] = False
        self.assertEqual(self._ids(az.audit_azure_json_data({"aks_clusters": [c]})), {"AZENT-008"})

    def test_146_azent_008_aks_entra_unmanaged_detected(self) -> None:
        c = self._hardened_aks()
        c["entra_managed"] = False
        self.assertEqual(self._ids(az.audit_azure_json_data({"aks_clusters": [c]})), {"AZENT-008"})

    def test_147_azent_009_public_aks_no_ip_ranges_detected(self) -> None:
        c = self._hardened_aks()
        c["private_cluster_enabled"] = False
        c["authorized_ip_ranges"] = []
        self.assertEqual(self._ids(az.audit_azure_json_data({"aks_clusters": [c]})), {"AZENT-009"})

    def test_148_azent_009_public_aks_open_0000_detected(self) -> None:
        c = self._hardened_aks()
        c["private_cluster_enabled"] = False
        c["authorized_ip_ranges"] = ["0.0.0.0/0"]
        self.assertEqual(self._ids(az.audit_azure_json_data({"aks_clusters": [c]})), {"AZENT-009"})

    def test_149_azent_009_public_aks_scoped_cidr_passes(self) -> None:
        c = self._hardened_aks()
        c["private_cluster_enabled"] = False
        c["authorized_ip_ranges"] = ["198.51.100.10/32"]
        self.assertEqual(az.audit_azure_json_data({"aks_clusters": [c]}), [])

    def test_150_azent_010_workload_identity_disabled_detected(self) -> None:
        c = self._hardened_aks()
        c["workload_identity_enabled"] = False
        self.assertEqual(self._ids(az.audit_azure_json_data({"aks_clusters": [c]})), {"AZENT-010"})

    def test_151_azent_010_legacy_service_principal_detected(self) -> None:
        c = self._hardened_aks()
        c["uses_legacy_service_principal"] = True
        self.assertEqual(self._ids(az.audit_azure_json_data({"aks_clusters": [c]})), {"AZENT-010"})

    def test_152_azent_011_cluster_admin_binding_detected(self) -> None:
        data = {"k8s_rbac_bindings": [{"name": "dev-admin", "role_ref": "cluster-admin", "subjects": ["aad-group-devs"]}]}
        self.assertEqual(self._ids(az.audit_azure_json_data(data)), {"AZENT-011"})

    def test_153_azent_011_wildcard_verbs_resources_detected(self) -> None:
        data = {"k8s_rbac_bindings": [{"name": "wild-role", "role_ref": "custom", "verbs": ["*"], "resources": ["*"], "subjects": ["team-a"]}]}
        self.assertEqual(self._ids(az.audit_azure_json_data(data)), {"AZENT-011"})

    def test_154_azent_011_system_authenticated_detected(self) -> None:
        data = {"k8s_rbac_bindings": [{"name": "broad", "role_ref": "view", "verbs": ["get"], "resources": ["secrets"], "subjects": ["system:authenticated"]}]}
        self.assertEqual(self._ids(az.audit_azure_json_data(data)), {"AZENT-011"})

    def test_155_azent_011_least_privilege_binding_passes(self) -> None:
        data = {"k8s_rbac_bindings": [{"name": "ns-reader", "role_ref": "pod-reader", "verbs": ["get", "list"], "resources": ["pods"], "subjects": ["aad-sre-readonly"]}]}
        self.assertEqual(az.audit_azure_json_data(data), [])

    def test_156_azent_012_missing_azure_policy_detected(self) -> None:
        c = self._hardened_aks()
        c["azure_policy_enabled"] = False
        self.assertEqual(self._ids(az.audit_azure_json_data({"aks_clusters": [c]})), {"AZENT-012"})

    def test_157_azent_012_missing_pss_restricted_detected(self) -> None:
        c = self._hardened_aks()
        c["pss_restricted_enforced"] = False
        self.assertEqual(self._ids(az.audit_azure_json_data({"aks_clusters": [c]})), {"AZENT-012"})

    def test_158_azent_013_missing_key_vault_csi_detected(self) -> None:
        c = self._hardened_aks()
        c["key_vault_csi_enabled"] = False
        self.assertEqual(self._ids(az.audit_azure_json_data({"aks_clusters": [c]})), {"AZENT-013"})

    def test_159_azent_013_missing_etcd_kms_detected(self) -> None:
        c = self._hardened_aks()
        c["etcd_kms_enabled"] = False
        self.assertEqual(self._ids(az.audit_azure_json_data({"aks_clusters": [c]})), {"AZENT-013"})

    def test_160_azent_014_network_policy_none_detected(self) -> None:
        c = self._hardened_aks()
        c["network_policy"] = "none"
        self.assertEqual(self._ids(az.audit_azure_json_data({"aks_clusters": [c]})), {"AZENT-014"})

    def test_161_azent_014_imds_egress_unblocked_detected(self) -> None:
        c = self._hardened_aks()
        c["imds_egress_blocked"] = False
        self.assertEqual(self._ids(az.audit_azure_json_data({"aks_clusters": [c]})), {"AZENT-014"})

    def test_162_azent_015_missing_kube_audit_and_entra_logs_detected(self) -> None:
        c = self._hardened_aks()
        c["kube_audit_admin_enabled"] = False
        res = az.audit_azure_json_data({"aks_clusters": [c], "entra_diagnostics": {"signin_logs_exported": False, "audit_logs_exported": True}})
        self.assertEqual(len(res), 2)

    def test_163_azent_015_missing_defender_containers_detected(self) -> None:
        c = self._hardened_aks()
        c["defender_for_containers_enabled"] = False
        self.assertEqual(self._ids(az.audit_azure_json_data({"aks_clusters": [c]})), {"AZENT-015"})

    def test_164_azent_015_complete_entra_diagnostics_passes(self) -> None:
        self.assertEqual(az.audit_azure_json_data({"entra_diagnostics": {"signin_logs_exported": True, "audit_logs_exported": True}}), [])

    def test_165_azure_terraform_vulnerable_aks_detected(self) -> None:
        tf = 'resource "azurerm_kubernetes_cluster" "bad" {\n  name = "aks-bad"\n  network_profile { network_policy = "none" }\n}\n'
        self.assertEqual(self._ids(az.audit_azure_iac(tf, "aks.tf")), {"AZENT-007", "AZENT-008", "AZENT-009", "AZENT-010", "AZENT-012", "AZENT-013", "AZENT-014"})

    def test_166_azure_terraform_hardened_aks_passes(self) -> None:
        tf = (
            'resource "azurerm_kubernetes_cluster" "good" {\n'
            '  local_account_disabled = true\n  private_cluster_enabled = true\n'
            '  oidc_issuer_enabled = true\n  workload_identity_enabled = true\n  azure_policy_enabled = true\n'
            '  azure_active_directory_role_based_access_control { azure_rbac_enabled = true }\n'
            '  key_vault_secrets_provider { secret_rotation_enabled = true }\n'
            '  network_profile { network_policy = "cilium" }\n}\n'
        )
        self.assertEqual(az.audit_azure_iac(tf, "good.tf"), [])

    def test_167_azure_bicep_vulnerable_and_hardened_aks(self) -> None:
        bad = "resource aks 'Microsoft.ContainerService/managedClusters@2024-02-01' = {\n  name: 'aks-bicep'\n}\n"
        self.assertEqual(self._ids(az.audit_azure_iac(bad, "bad.bicep")), {"AZENT-007", "AZENT-008", "AZENT-009"})
        good = "resource aks 'Microsoft.ContainerService/managedClusters@2024-02-01' = {\n  properties: { disableLocalAccounts: true\n enableAzureRBAC: true\n enablePrivateCluster: true }\n}\n"
        self.assertEqual(az.audit_azure_iac(good, "ok.bicep"), [])

    def test_168_k8s_rbac_yaml_cluster_admin_detected(self) -> None:
        yml = "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: bad-bind\nroleRef:\n  kind: ClusterRole\n  name: cluster-admin\nsubjects:\n  - kind: Group\n    name: all-devs\n"
        self.assertEqual(self._ids(az.audit_k8s_rbac_yaml(yml, "rbac.yaml")), {"AZENT-011"})

    def test_169_k8s_rbac_yaml_wildcard_clusterrole_detected(self) -> None:
        yml = "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: super-wild\nrules:\n  - apiGroups: [\"*\"]\n    resources: [\"*\"]\n    verbs: [\"*\"]\n"
        self.assertEqual(self._ids(az.audit_k8s_rbac_yaml(yml, "cr.yaml")), {"AZENT-011"})

    def test_170_azure_cli_and_least_privilege_yaml_pass(self) -> None:
        yml = "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: viewer\nrules:\n  - apiGroups: [\"\"]\n    resources: [\"pods\"]\n    verbs: [\"get\", \"list\"]\n"
        self.assertEqual(az.audit_k8s_rbac_yaml(yml, "ok.yaml"), [])
        self.assertEqual(az.main(["--target", "/nonexistent/azure/dir"]), 2)


# ===========================================================================
# Unified Gate, Cross-Plane Kill-Chains, SARIF 2.1.0 & Invariants (32 tests)
# ===========================================================================


class TestUnifiedGateKillChainsAndInvariants(unittest.TestCase):
    """MFS-001..006 correlation, SARIF 2.1.0, compliance mapping, CLI & edge cases."""

    def _f(self, rid: str, sev: str = "HIGH") -> dict:
        return {"rule_id": rid, "severity": sev, "title": rid, "remediation": "fix", "resource": "r", "file_path": "f.json", "line": 1, "message": "m", "compliance": ["SOC 2"]}

    def test_171_mfs_001_standing_admin_plus_aks_local(self) -> None:
        self.assertEqual([k.chain_id for k in gate.correlate_kill_chains([self._f("AZENT-003"), self._f("AZENT-007")])], ["MFS-001"])

    def test_172_mfs_001_oauth_plus_finops_gpu(self) -> None:
        self.assertEqual([k.chain_id for k in gate.correlate_kill_chains([self._f("AZENT-005"), self._f("FINOPS-015")])], ["MFS-001"])

    def test_173_mfs_001_no_false_positive_single_trigger(self) -> None:
        self.assertEqual(gate.correlate_kill_chains([self._f("AZENT-003")]), [])

    def test_174_mfs_002_sa_key_plus_bq_ondemand(self) -> None:
        self.assertEqual([k.chain_id for k in gate.correlate_kill_chains([self._f("GCPVSC-013"), self._f("FINOPS-005")])], ["MFS-002"])

    def test_175_mfs_002_sa_key_plus_dryrun_vpcsc(self) -> None:
        self.assertEqual([k.chain_id for k in gate.correlate_kill_chains([self._f("GCPVSC-013"), self._f("GCPVSC-002")])], ["MFS-002"])

    def test_176_mfs_002_sa_key_plus_wildcard_egress(self) -> None:
        self.assertEqual([k.chain_id for k in gate.correlate_kill_chains([self._f("GCPVSC-013"), self._f("GCPVSC-004")])], ["MFS-002"])

    def test_177_mfs_003_aks_imds_plus_wildcard_rbac(self) -> None:
        self.assertEqual([k.chain_id for k in gate.correlate_kill_chains([self._f("AZENT-014"), self._f("AZENT-011")])], ["MFS-003"])

    def test_178_mfs_003_aks_imds_plus_gcp_wildcard_ingress(self) -> None:
        self.assertEqual([k.chain_id for k in gate.correlate_kill_chains([self._f("AZENT-014"), self._f("GCPVSC-003")])], ["MFS-003"])

    def test_179_mfs_004_unmasked_pii_plus_wildcard_ingress(self) -> None:
        self.assertEqual([k.chain_id for k in gate.correlate_kill_chains([self._f("GCPVSC-009"), self._f("GCPVSC-003")])], ["MFS-004"])

    def test_180_mfs_004_missing_rls_plus_public_dataset(self) -> None:
        self.assertEqual([k.chain_id for k in gate.correlate_kill_chains([self._f("GCPVSC-010"), self._f("GCPVSC-007")])], ["MFS-004"])

    def test_181_mfs_005_untagged_plus_ai_waste(self) -> None:
        self.assertEqual([k.chain_id for k in gate.correlate_kill_chains([self._f("FINOPS-008"), self._f("FINOPS-015")])], ["MFS-005"])

    def test_182_mfs_005_missing_budget_plus_uncapped_logs(self) -> None:
        self.assertEqual([k.chain_id for k in gate.correlate_kill_chains([self._f("FINOPS-014"), self._f("FINOPS-011")])], ["MFS-005"])

    def test_183_mfs_006_missing_audit_logs_both_clouds(self) -> None:
        self.assertEqual([k.chain_id for k in gate.correlate_kill_chains([self._f("AZENT-015"), self._f("GCPVSC-015")])], ["MFS-006"])

    def test_184_mfs_006_single_cloud_missing_log_no_chain(self) -> None:
        self.assertEqual(gate.correlate_kill_chains([self._f("AZENT-015")]), [])

    def test_185_all_six_kill_chains_correlated_simultaneously(self) -> None:
        triggered = [
            self._f("AZENT-003"), self._f("AZENT-007"),
            self._f("GCPVSC-013"), self._f("FINOPS-005"),
            self._f("AZENT-014"), self._f("AZENT-011"),
            self._f("GCPVSC-009"), self._f("GCPVSC-003"),
            self._f("FINOPS-008"), self._f("FINOPS-015"),
            self._f("AZENT-015"), self._f("GCPVSC-015"),
        ]
        self.assertEqual({k.chain_id for k in gate.correlate_kill_chains(triggered)}, {"MFS-001", "MFS-002", "MFS-003", "MFS-004", "MFS-005", "MFS-006"})

    def test_186_unified_audit_end_to_end_fail_closed_and_sarif_schema(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "finops.json").write_text(json.dumps({
                "bigquery_workloads": [{"project_or_dataset": "p1", "pricing_model": "on_demand", "monthly_tib_scanned": 200.0}],
                "tagged_resources": [{"provider": "gcp", "id": "gpu-1", "tags": {}, "monthly_cost_usd": 10000.0}],
                "ai_and_multicloud_egress": [{"provider": "gcp", "workload_id": "llm-1", "gpu_duty_cycle_pct": 10.0, "monthly_cost_usd": 10000.0}],
            }), encoding="utf-8")
            (p / "gcp.json").write_text(json.dumps({
                "service_accounts": [{"email": "sa@p.iam.gserviceaccount.com", "roles": ["roles/bigquery.admin"], "user_managed_keys": ["k1"]}],
                "audit_logging": {"project_id": "p1", "bigquery_data_read": False},
            }), encoding="utf-8")
            (p / "azure.json").write_text(json.dumps({
                "role_assignments": [{"principal": "u@corp", "role_name": "Global Administrator", "assignment_type": "permanent"}],
                "entra_diagnostics": {"signin_logs_exported": False, "audit_logs_exported": False},
            }), encoding="utf-8")
            sarif_p, json_p, csv_p = p / "out.sarif", p / "out.json", p / "focus.csv"
            rc = gate.main(["--target", str(p), "--sarif", str(sarif_p), "--json", str(json_p), "--focus-csv", str(csv_p), "--fail-on", "HIGH"])
            self.assertEqual(rc, 2)
            sarif = json.loads(sarif_p.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["$schema"], gate.SARIF_SCHEMA)
            self.assertGreater(sarif["runs"][0]["properties"]["finops_total_annualized_savings_usd"], 50000.0)
            rep = json.loads(json_p.read_text(encoding="utf-8"))
            self.assertTrue({"MFS-001", "MFS-002", "MFS-005", "MFS-006"}.issubset({k["chain_id"] for k in rep["kill_chains"]}))
            self.assertTrue(csv_p.exists())

    def test_187_unified_cli_clean_repo_returns_0(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "clean.json").write_text(json.dumps({
                "block_volumes": [{"id": "v1", "provider": "aws", "attached": True, "state": "in-use"}],
                "audit_logging": {"project_id": "p", "bigquery_data_read": True, "bigquery_data_write": True, "vpcsc_violation_siem_sink": True, "sink_bucket_locked": True},
                "entra_diagnostics": {"signin_logs_exported": True, "audit_logs_exported": True},
            }), encoding="utf-8")
            self.assertEqual(gate.main(["--target", str(p), "--fail-on", "LOW"]), 0)

    def test_188_unified_cli_min_annual_savings_alert_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "fin.json").write_text(json.dumps({"object_buckets": [{"provider": "aws", "name": "b1", "size_tb": 50.0, "has_lifecycle_tiering": False, "has_abort_multipart_rule": True}]}), encoding="utf-8")
            self.assertEqual(gate.main(["--target", str(p), "--fail-on", "CRITICAL", "--min-annual-savings-alert", "1000"]), 2)

    def test_189_unified_cli_min_annual_savings_below_ceiling_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "fin.json").write_text(json.dumps({"object_buckets": [{"provider": "aws", "name": "b1", "size_tb": 1.0, "monthly_cost_usd": 20.0, "has_lifecycle_tiering": False, "has_abort_multipart_rule": True}]}), encoding="utf-8")
            self.assertEqual(gate.main(["--target", str(p), "--fail-on", "CRITICAL", "--min-annual-savings-alert", "50000"]), 0)

    def test_190_unified_cli_invalid_target_returns_2(self) -> None:
        self.assertEqual(gate.main(["--target", "/does/not/exist/anywhere"]), 2)

    def test_191_compliance_summary_all_six_frameworks(self) -> None:
        findings = [
            finops._make_finding("FINOPS-001", "aws", "v1", "f", 1, "m", 10.0).to_dict(),
            gcp._make_finding("GCPVSC-009", "t1", "f", 1, "m").to_dict(),
            az._make_finding("AZENT-001", "ca1", "f", 1, "m").to_dict(),
        ]
        summary = gate.build_compliance_summary(findings, [])
        for fw in gate.COMPLIANCE_FRAMEWORKS:
            self.assertGreaterEqual(summary[fw]["finding_count"], 1)

    def test_192_malformed_json_gracefully_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "broken.json").write_text("{not valid json", encoding="utf-8")
            self.assertEqual(gate.run_unified_audit(p)["summary"]["total_findings"], 0)

    def test_193_finops_catalog_completeness_15_rules(self) -> None:
        self.assertEqual(set(finops.RULE_CATALOG.keys()), {f"FINOPS-{i:03d}" for i in range(1, 16)})

    def test_194_gcp_catalog_completeness_15_rules(self) -> None:
        self.assertEqual(set(gcp.RULE_CATALOG.keys()), {f"GCPVSC-{i:03d}" for i in range(1, 16)})

    def test_195_azure_catalog_completeness_15_rules(self) -> None:
        self.assertEqual(set(az.RULE_CATALOG.keys()), {f"AZENT-{i:03d}" for i in range(1, 16)})

    def test_196_kill_chain_catalog_completeness_6_chains(self) -> None:
        self.assertEqual({k.chain_id for k in gate.KILL_CHAINS}, {f"MFS-{i:03d}" for i in range(1, 7)})

    def test_197_all_45_rules_have_valid_severity_and_remediation(self) -> None:
        for catalog in (finops.RULE_CATALOG, gcp.RULE_CATALOG, az.RULE_CATALOG):
            for rid, spec in catalog.items():
                self.assertIn(spec["severity"], ("CRITICAL", "HIGH", "MEDIUM", "LOW"), rid)
                self.assertGreater(len(spec["remediation"]), 20, rid)
                self.assertGreaterEqual(len(spec["compliance"]), 1, rid)

    def test_198_sarif_deduplicates_rule_descriptors(self) -> None:
        f1 = finops._make_finding("FINOPS-001", "aws", "v1", "a.json", 1, "m1", 10.0).to_dict()
        f2 = finops._make_finding("FINOPS-001", "aws", "v2", "a.json", 2, "m2", 20.0).to_dict()
        sarif = gate.build_sarif_report([f1, f2], [], finops.FinOpsSavingsLedger())
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 1)
        self.assertEqual(len(sarif["runs"][0]["results"]), 2)

    def test_199_sarif_maps_severity_levels_accurately(self) -> None:
        f_crit = gcp._make_finding("GCPVSC-001", "p", "a.tf", 1, "m").to_dict()
        f_med = finops._make_finding("FINOPS-006", "aws", "b", "b.json", 1, "m", 10.0).to_dict()
        sarif = gate.build_sarif_report([f_crit, f_med], [], finops.FinOpsSavingsLedger())
        levels = {r["ruleId"]: r["level"] for r in sarif["runs"][0]["results"]}
        self.assertEqual(levels["GCPVSC-001"], "error")
        self.assertEqual(levels["FINOPS-006"], "warning")

    def test_200_non_dict_inputs_safe_across_all_three_auditors(self) -> None:
        self.assertEqual(finops.audit_finops_json_data(["bad"]), [])  # type: ignore[arg-type]
        self.assertEqual(gcp.audit_gcp_json_data("bad"), [])  # type: ignore[arg-type]
        self.assertEqual(az.audit_azure_json_data(42), [])  # type: ignore[arg-type]

    def test_201_rightsize_sku_helper_multi_cloud_coverage(self) -> None:
        self.assertEqual(finops._rightsize_target_sku("c6i.8xlarge"), "c6i.4xlarge")
        self.assertEqual(finops._rightsize_target_sku("n2-standard-32"), "n2-standard-16")
        self.assertEqual(finops._rightsize_target_sku("Standard_D4s_v5"), "Standard_D2s_v5")
        self.assertEqual(finops._rightsize_target_sku("custom-a100"), "custom-a100-rightsized-50pct")

    def test_202_evaluate_gate_medium_threshold_blocks_medium_finding(self) -> None:
        report = {
            "findings": [finops._make_finding("FINOPS-006", "aws", "b1", "f.json", 1, "m", 100.0).to_dict()],
            "kill_chains": [],
            "summary": {"total_annualized_savings_usd": 1200.0},
        }
        passed_high, _ = gate.evaluate_gate(report, fail_on="HIGH")
        passed_med, reasons = gate.evaluate_gate(report, fail_on="MEDIUM")
        self.assertTrue(passed_high)
        self.assertFalse(passed_med)
        self.assertTrue(any("MEDIUM" in r for r in reasons))


if __name__ == "__main__":
    unittest.main()
