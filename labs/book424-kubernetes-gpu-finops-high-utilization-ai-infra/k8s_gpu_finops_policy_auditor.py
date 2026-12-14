#!/usr/bin/env python3
"""Kubernetes GPU FinOps & High-Utilization AI Infrastructure 18-rule static auditor + SARIF 2.1.0."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("KGPU001", "error", "MandatoryGpuPodAttributionLabels", "Every GPU pod and Kueue workload must carry team, model, workload, and cost_center labels."),
    ("KGPU002", "error", "MigPartitioningForSubNodeWorkloads", "Workloads requiring <= 40GB VRAM must run on MIG slices rather than pinning full 80GB H100/A100 GPUs."),
    ("KGPU003", "error", "KarpenterGpuConsolidationEnabled", "Karpenter GPU NodePools must enable consolidation and <= 15m idle GPU node scale-down."),
    ("KGPU004", "error", "KueueFairShareAndPreemptionGuard", "Shared GPU clusters must enforce Kueue Cohort fair-share quotas and non-preemptible Tier-0 priority."),
    ("KGPU005", "error", "DrainCheckpointBeforeSpotPreemption", "Spot/Preemptible GPU training or batch nodes must support <= 90s graceful drain and checkpointing."),
    ("KGPU006", "error", "GpuRequestsEqualLimitsStrict", "GPU pods must set identical nvidia.com/gpu requests and limits with explicit CPU/memory bounds."),
    ("KGPU007", "error", "DcgmTensorUtilizationFloor", "Active fleet GPU SM/tensor utilization must stay >= 72% across scheduled inference and training pods."),
    ("KGPU008", "error", "VramPackingEfficiencyFloor", "Scheduled GPU nodes must sustain >= 75% VRAM packing efficiency without fragmented stranded slices."),
    ("KGPU009", "error", "IntegerMicroCentGpuChargeback", "Namespace GPU chargeback accounting must use integer micro-cents and balance sum(debits) == sum(credits)."),
    ("KGPU010", "error", "ZeroSecretsInKubeGpuTelemetry", "DCGM exporters, OpenCost feeds, and pod annotations must scrub API keys, kubeconfigs, and tokens."),
    ("KGPU011", "error", "ColocatedNvmeAndSameAzTopology", "Model weights and datasets must mount colocated NVMe/VPC cache avoiding > 5% cross-AZ GPU egress."),
    ("KGPU012", "error", "ImmutableHmacClusterLedger", "All GPU pool scaling, preemption, and chargeback adjustments must log to an HMAC-chained ledger."),
    ("KGPU013", "warning", "CommittedGpuReservationFloor", "Steady-state GPU baseload capacity must maintain >= 70% Reserved Instance or Savings Plan coverage."),
    ("KGPU014", "warning", "DynamicTimeSlicingForDevNotebooks", "Interactive dev/notebook GPU pods must use time-slicing or MIG rather than exclusive whole GPUs."),
    ("KGPU015", "warning", "OrphanedPvcAndModelCacheCleanup", "Unattached model-weight PVCs and orphaned checkpoint snapshots must expire within <= 7 days."),
    ("KGPU016", "warning", "QueueWaitLatencySlo", "Production inference GPU pods must schedule and pass readiness probes within <= 30s p99 queue wait."),
    ("KGPU017", "warning", "MandatoryClusterFinOpsTags", "Every GPU NodePool and namespace must carry cluster, owner, cost_center, and env tags."),
    ("KGPU018", "warning", "WeeklyMigAndSkuRightSizingAudit", "GPU SKU mix (L40S/H100/B200) and MIG profiles must be audited for right-sizing every <= 7 days."),
]


def build_hardened_k8s_gpu_policy() -> dict[str, Any]:
    """Return a compliant 2027 Kubernetes GPU FinOps & High-Utilization manifest."""
    return {
        "cluster_name": "laabe-k8s-gpu-ai-prod",
        "gpu_pod_attribution_labels_pct": 100.0,
        "mig_enforced_for_sub40gb": True,
        "karpenter_idle_reclaim_minutes": 10,
        "kueue_fairshare_preemption_enabled": True,
        "spot_checkpoint_drain_seconds": 60,
        "gpu_requests_equal_limits": True,
        "dcgm_tensor_utilization_pct": 78.5,
        "vram_packing_efficiency_pct": 82.0,
        "integer_micro_cent_chargeback": True,
        "telemetry_secret_scrubbing": True,
        "cross_az_gpu_egress_pct": 2.1,
        "hmac_cluster_ledger_enabled": True,
        "committed_gpu_reservation_pct": 76.0,
        "dev_notebook_timeslicing_enabled": True,
        "orphaned_pvc_expiry_days": 5,
        "inference_queue_wait_p99_seconds": 18.0,
        "tags": {
            "cluster": "gpu-prod-us-east",
            "owner": "ai-infra-platform",
            "cost_center": "cc-4240",
            "env": "prod",
        },
        "gpu_rightsizing_audit_days": 7,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "KGPU001": lambda p: float(p.get("gpu_pod_attribution_labels_pct", 0.0)) >= 100.0,
        "KGPU002": lambda p: bool(p.get("mig_enforced_for_sub40gb")),
        "KGPU003": lambda p: 1 <= int(p.get("karpenter_idle_reclaim_minutes", 999)) <= 15,
        "KGPU004": lambda p: bool(p.get("kueue_fairshare_preemption_enabled")),
        "KGPU005": lambda p: 1 <= int(p.get("spot_checkpoint_drain_seconds", 999)) <= 90,
        "KGPU006": lambda p: bool(p.get("gpu_requests_equal_limits")),
        "KGPU007": lambda p: float(p.get("dcgm_tensor_utilization_pct", 0.0)) >= 72.0,
        "KGPU008": lambda p: float(p.get("vram_packing_efficiency_pct", 0.0)) >= 75.0,
        "KGPU009": lambda p: bool(p.get("integer_micro_cent_chargeback")),
        "KGPU010": lambda p: bool(p.get("telemetry_secret_scrubbing")),
        "KGPU011": lambda p: 0.0 <= float(p.get("cross_az_gpu_egress_pct", 99.0)) <= 5.0,
        "KGPU012": lambda p: bool(p.get("hmac_cluster_ledger_enabled")),
        "KGPU013": lambda p: float(p.get("committed_gpu_reservation_pct", 0.0)) >= 70.0,
        "KGPU014": lambda p: bool(p.get("dev_notebook_timeslicing_enabled")),
        "KGPU015": lambda p: 1 <= int(p.get("orphaned_pvc_expiry_days", 99)) <= 7,
        "KGPU016": lambda p: 0.0 < float(p.get("inference_queue_wait_p99_seconds", 999.0)) <= 30.0,
        "KGPU017": lambda p: all(
            bool(p.get("tags", {}).get(k)) for k in ("cluster", "owner", "cost_center", "env")
        ),
        "KGPU018": lambda p: 1 <= int(p.get("gpu_rightsizing_audit_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_k8s_gpu_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit Kubernetes GPU FinOps manifest against all 18 KGPU rules."""
    findings = _check_rules(policy)
    errors = [f for f in findings if f[1] == "error"]
    warnings = [f for f in findings if f[1] == "warning"]
    score = max(0, 100 - len(errors) * 8 - len(warnings) * 3)
    return {
        "passed": len(errors) == 0,
        "score": score,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "failed_rule_ids": [f[0] for f in findings],
        "error_rule_ids": [f[0] for f in errors],
        "findings": [
            {"rule_id": r, "severity": s, "name": n, "message": m}
            for r, s, n, m in findings
        ],
    }


def export_k8s_gpu_sarif(policy: dict[str, Any], uri: str = "k8s-gpu-finops-manifest.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON object."""
    audit = audit_k8s_gpu_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-k8s-gpu-finops-auditor",
                        "version": "2.51.0",
                        "rules": [
                            {"id": r, "name": n, "shortDescription": {"text": m}}
                            for r, _, n, m in RULE_CATALOG
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f["rule_id"],
                        "level": "error" if f["severity"] == "error" else "warning",
                        "message": {"text": f["message"]},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                    }
                    for f in audit["findings"]
                ],
            }
        ],
    }


RULE_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "KGPU001": lambda p: p.__setitem__("gpu_pod_attribution_labels_pct", 74.0),
    "KGPU002": lambda p: p.__setitem__("mig_enforced_for_sub40gb", False),
    "KGPU003": lambda p: p.__setitem__("karpenter_idle_reclaim_minutes", 90),
    "KGPU004": lambda p: p.__setitem__("kueue_fairshare_preemption_enabled", False),
    "KGPU005": lambda p: p.__setitem__("spot_checkpoint_drain_seconds", 300),
    "KGPU006": lambda p: p.__setitem__("gpu_requests_equal_limits", False),
    "KGPU007": lambda p: p.__setitem__("dcgm_tensor_utilization_pct", 34.0),
    "KGPU008": lambda p: p.__setitem__("vram_packing_efficiency_pct", 41.0),
    "KGPU009": lambda p: p.__setitem__("integer_micro_cent_chargeback", False),
    "KGPU010": lambda p: p.__setitem__("telemetry_secret_scrubbing", False),
    "KGPU011": lambda p: p.__setitem__("cross_az_gpu_egress_pct", 22.0),
    "KGPU012": lambda p: p.__setitem__("hmac_cluster_ledger_enabled", False),
    "KGPU013": lambda p: p.__setitem__("committed_gpu_reservation_pct", 40.0),
    "KGPU014": lambda p: p.__setitem__("dev_notebook_timeslicing_enabled", False),
    "KGPU015": lambda p: p.__setitem__("orphaned_pvc_expiry_days", 45),
    "KGPU016": lambda p: p.__setitem__("inference_queue_wait_p99_seconds", 115.0),
    "KGPU017": lambda p: p["tags"].pop("cost_center", None),
    "KGPU018": lambda p: p.__setitem__("gpu_rightsizing_audit_days", 30),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened Kubernetes GPU FinOps policy and inject a single deterministic violation."""
    p = deepcopy(build_hardened_k8s_gpu_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
