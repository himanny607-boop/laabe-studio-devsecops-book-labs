#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 344 Companion Lab (Lab #125) -- Module 1:
Multi-Cloud FinOps & Kubernetes Cost Slashing Auditor (MCFN001-MCFN018)
with native OASIS SARIF 2.1.0 export. Zero third-party dependencies (Python 3.11+ stdlib).
"""
from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List

MANDATORY_TAGS = ("cost_center", "env", "owner", "service")

RULE_CATALOG: Dict[str, Dict[str, str]] = {
    "MCFN001": {
        "title": "Mandatory FOCUS Cost-Allocation Tagging Coverage",
        "severity": "error",
        "cwe": "CWE-778",
        "remediation": "Enforce cost_center, env, owner, and service tags with >=98% coverage across AWS, GCP, and Azure.",
    },
    "MCFN002": {
        "title": "Kubernetes Workload CPU & Memory Requests/Limits Governance",
        "severity": "error",
        "cwe": "CWE-770",
        "remediation": "Require explicit cpu/memory requests and limits on 100% of production Kubernetes deployments.",
    },
    "MCFN003": {
        "title": "Cluster Compute Over-Provisioning Ratio Ceiling",
        "severity": "error",
        "cwe": "CWE-400",
        "remediation": "Rightsize workloads so cluster average CPU utilization >=0.35 and memory utilization >=0.45.",
    },
    "MCFN004": {
        "title": "Spot / Preemptible Compute Adoption with PDB Safety",
        "severity": "warning",
        "cwe": "CWE-400",
        "remediation": "Run >=50% of stateless workloads on Spot/Preemptible capacity backed by PodDisruptionBudgets and on-demand fallback.",
    },
    "MCFN005": {
        "title": "Commitment Coverage (Savings Plans / Reserved / CUD) Floor",
        "severity": "warning",
        "cwe": "CWE-840",
        "remediation": "Maintain >=65% commitment coverage on steady-state baseline compute across clouds.",
    },
    "MCFN006": {
        "title": "Zero Orphaned Block Volumes & Unattached Elastic IPs",
        "severity": "error",
        "cwe": "CWE-404",
        "remediation": "Reap unattached EBS/PD/Managed Disks and idle public IPs automatically (orphan count = 0, reaper <= 7 days).",
    },
    "MCFN007": {
        "title": "Non-Production Off-Hours Auto-Sleep Scheduling",
        "severity": "warning",
        "cwe": "CWE-400",
        "remediation": "Enable night and weekend scale-to-zero scheduling for dev and staging clusters.",
    },
    "MCFN008": {
        "title": "Cross-AZ Egress & NAT Gateway Bypass Optimization",
        "severity": "error",
        "cwe": "CWE-400",
        "remediation": "Enable topology_aware_routing=true and VPC/Private Service Connect endpoints to eliminate NAT Gateway object-store fees.",
    },
    "MCFN009": {
        "title": "Object Storage Lifecycle Tiering & Incomplete Multipart Abort",
        "severity": "warning",
        "cwe": "CWE-404",
        "remediation": "Enable automated storage lifecycle tiering and abort incomplete multipart uploads within <=7 days.",
    },
    "MCFN010": {
        "title": "GPU & AI Accelerator Idle Utilization Guardrail",
        "severity": "error",
        "cwe": "CWE-400",
        "remediation": "Enforce GPU average utilization >=0.40, idle auto-shutdown <=30 min, and MIG/time-slicing sharing.",
    },
    "MCFN011": {
        "title": "Karpenter / Cluster Autoscaler Node Consolidation",
        "severity": "error",
        "cwe": "CWE-400",
        "remediation": "Enable active node consolidation with scale_down_delay_seconds <= 300.",
    },
    "MCFN012": {
        "title": "ARM64 / Graviton / Next-Gen Price-Performance Modernization",
        "severity": "warning",
        "cwe": "CWE-710",
        "remediation": "Migrate >=40% of general-purpose stateless nodes to ARM64/Graviton/Tau instances.",
    },
    "MCFN013": {
        "title": "Observability Log Retention & High-Cardinality Metric Caps",
        "severity": "error",
        "cwe": "CWE-779",
        "remediation": "Bound hot log retention <=30 days and enforce high-cardinality metric ingestion caps.",
    },
    "MCFN014": {
        "title": "Idle Load Balancer & Stale Snapshot Hygiene",
        "severity": "warning",
        "cwe": "CWE-404",
        "remediation": "Remove zero-target load balancers (count = 0) and expire orphaned snapshots older than 90 days.",
    },
    "MCFN015": {
        "title": "Multi-Cloud Spend Anomaly Alerting & Non-Prod Budget Circuit-Breaker",
        "severity": "error",
        "cwe": "CWE-754",
        "remediation": "Set anomaly_threshold_pct <= 15, require https:// alert webhook, and enable nonprod_budget_breaker=true.",
    },
    "MCFN016": {
        "title": "Managed Database Rightsizing & Idle Connection Hygiene",
        "severity": "warning",
        "cwe": "CWE-400",
        "remediation": "Enable storage autoscaling guardrails and keep idle_connection_ratio <= 0.60 across RDS/CloudSQL/AzureDB.",
    },
    "MCFN017": {
        "title": "Kubernetes Multi-Tenant Namespace ResourceQuota & LimitRange",
        "severity": "error",
        "cwe": "CWE-770",
        "remediation": "Enforce ResourceQuota and LimitRange on 100% of application namespaces.",
    },
    "MCFN018": {
        "title": "FOCUS 1.0 Schema Normalization & Tamper-Evident HMAC Chargeback Ledger",
        "severity": "error",
        "cwe": "CWE-354",
        "remediation": "Standardize multi-cloud billing exports on FOCUS 1.0 with hmac_ledger_enabled=true and retention_days>=365.",
    },
}


@dataclass(frozen=True)
class FinOpsFinding:
    rule_id: str
    severity: str
    cwe: str
    resource: str
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "cwe": self.cwe,
            "resource": self.resource,
            "message": self.message,
            "remediation": self.remediation,
        }


@dataclass
class FinOpsAuditReport:
    policy_sha256: str
    findings: List[FinOpsFinding] = field(default_factory=list)
    rules_evaluated: int = len(RULE_CATALOG)

    @property
    def passed(self) -> bool:
        return len(self.findings) == 0

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "error")

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "warning")

    def rule_ids(self) -> List[str]:
        return sorted({f.rule_id for f in self.findings})

    def to_sarif(self, tool_version: str = "2.31.0") -> Dict[str, Any]:
        rules = [
            {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": meta["title"]},
                "help": {"text": meta["remediation"]},
                "properties": {"tags": [meta["cwe"], "multicloud-finops", "kubernetes"]},
            }
            for rid, meta in sorted(RULE_CATALOG.items())
        ]
        results = [
            {
                "ruleId": f.rule_id,
                "level": f.severity,
                "message": {"text": f.message},
                "locations": [
                    {"logicalLocations": [{"name": f.resource, "fullyQualifiedName": f.resource}]}
                ],
                "properties": {"cwe": f.cwe, "remediation": f.remediation},
            }
            for f in self.findings
        ]
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "laabe-multicloud-finops-k8s-auditor",
                            "version": tool_version,
                            "informationUri": "https://laabe-studio.pages.dev/",
                            "rules": rules,
                        }
                    },
                    "results": results,
                    "properties": {
                        "policy_sha256": self.policy_sha256,
                        "passed": self.passed,
                        "rules_evaluated": self.rules_evaluated,
                    },
                }
            ],
        }


def build_hardened_finops_baseline() -> Dict[str, Any]:
    """Return a clean hardened multi-cloud FinOps baseline passing all 18 MCFN rules."""
    return {
        "schema_version": "2027.1",
        "tagging": {
            "required_keys": ["cost_center", "env", "owner", "service"],
            "coverage_ratio": 0.992,
        },
        "kubernetes": {
            "deployments_with_requests_limits_ratio": 1.0,
            "avg_cpu_utilization": 0.54,
            "avg_mem_utilization": 0.62,
            "consolidation_enabled": True,
            "scale_down_delay_seconds": 180,
            "namespace_quota_enforced": True,
            "namespace_limit_range_enforced": True,
        },
        "compute": {
            "spot_stateless_ratio": 0.65,
            "pdb_configured": True,
            "ondemand_fallback_enabled": True,
            "commitment_coverage_ratio": 0.72,
            "arm64_adoption_ratio": 0.55,
            "nonprod_offhours_sleep": True,
        },
        "storage_and_network": {
            "orphaned_volumes": 0,
            "unattached_public_ips": 0,
            "orphan_reaper_days": 7,
            "topology_aware_routing": True,
            "vpc_gateway_endpoints_enabled": True,
            "lifecycle_tiering_enabled": True,
            "abort_incomplete_multipart_days": 5,
            "idle_load_balancers": 0,
            "max_orphan_snapshot_age_days": 60,
        },
        "gpu_accelerators": {
            "avg_gpu_utilization": 0.68,
            "idle_shutdown_minutes": 20,
            "mig_or_timeslicing_enabled": True,
        },
        "observability": {
            "hot_log_retention_days": 14,
            "high_cardinality_cap_enabled": True,
        },
        "databases": {
            "storage_autoscaling_guarded": True,
            "idle_connection_ratio": 0.30,
        },
        "governance": {
            "anomaly_threshold_pct": 12.0,
            "alert_webhook_url": "https://finops-alerts.internal.example.com/hook",
            "nonprod_budget_breaker": True,
            "focus_schema_version": "1.0",
            "hmac_ledger_enabled": True,
            "retention_days": 365,
        },
    }


def _add(findings: List[FinOpsFinding], rule_id: str, resource: str, message: str) -> None:
    meta = RULE_CATALOG[rule_id]
    findings.append(
        FinOpsFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            cwe=meta["cwe"],
            resource=resource,
            message=message,
            remediation=meta["remediation"],
        )
    )


def audit_multicloud_finops_policy(policy: Dict[str, Any]) -> FinOpsAuditReport:
    canonical = json.dumps(policy, sort_keys=True, separators=(",", ":")).encode("utf-8")
    policy_sha = hashlib.sha256(canonical).hexdigest()
    findings: List[FinOpsFinding] = []

    tag = policy.get("tagging") or {}
    req_keys = set(tag.get("required_keys") or [])
    cov = tag.get("coverage_ratio", 0.0)
    if not set(MANDATORY_TAGS).issubset(req_keys) or not isinstance(cov, (int, float)) or cov < 0.98:
        _add(findings, "MCFN001", "tagging", "Mandatory FOCUS tags missing or coverage_ratio < 0.98.")

    k8s = policy.get("kubernetes") or {}
    rl_ratio = k8s.get("deployments_with_requests_limits_ratio", 0.0)
    if not isinstance(rl_ratio, (int, float)) or rl_ratio < 1.0:
        _add(findings, "MCFN002", "kubernetes.requests_limits", "Not all production deployments define requests and limits.")

    cpu_u = k8s.get("avg_cpu_utilization", 0.0)
    mem_u = k8s.get("avg_mem_utilization", 0.0)
    if not isinstance(cpu_u, (int, float)) or not isinstance(mem_u, (int, float)) or cpu_u < 0.35 or mem_u < 0.45:
        _add(findings, "MCFN003", "kubernetes.utilization", "Cluster utilization below floor (CPU >= 0.35, Mem >= 0.45).")

    comp = policy.get("compute") or {}
    spot_r = comp.get("spot_stateless_ratio", 0.0)
    if (
        not isinstance(spot_r, (int, float))
        or spot_r < 0.50
        or comp.get("pdb_configured") is not True
        or comp.get("ondemand_fallback_enabled") is not True
    ):
        _add(findings, "MCFN004", "compute.spot", "Spot adoption < 0.50 or missing PDB/on-demand fallback.")

    comm_r = comp.get("commitment_coverage_ratio", 0.0)
    if not isinstance(comm_r, (int, float)) or comm_r < 0.65:
        _add(findings, "MCFN005", "compute.commitments", "Commitment (SP/RI/CUD) coverage below 0.65 floor.")

    sn = policy.get("storage_and_network") or {}
    reaper_d = sn.get("orphan_reaper_days")
    if (
        sn.get("orphaned_volumes", 1) != 0
        or sn.get("unattached_public_ips", 1) != 0
        or not isinstance(reaper_d, int)
        or reaper_d <= 0
        or reaper_d > 7
    ):
        _add(findings, "MCFN006", "storage_and_network.orphans", "Orphaned volumes/IPs present or orphan_reaper_days > 7.")

    if comp.get("nonprod_offhours_sleep") is not True:
        _add(findings, "MCFN007", "compute.nonprod_sleep", "Non-production off-hours auto-sleep is disabled.")

    if sn.get("topology_aware_routing") is not True or sn.get("vpc_gateway_endpoints_enabled") is not True:
        _add(findings, "MCFN008", "storage_and_network.egress", "Cross-AZ topology routing or VPC Gateway Endpoints disabled.")

    mp_days = sn.get("abort_incomplete_multipart_days")
    if (
        sn.get("lifecycle_tiering_enabled") is not True
        or not isinstance(mp_days, int)
        or mp_days <= 0
        or mp_days > 7
    ):
        _add(findings, "MCFN009", "storage_and_network.lifecycle", "Storage lifecycle tiering off or multipart abort > 7 days.")

    gpu = policy.get("gpu_accelerators") or {}
    gpu_u = gpu.get("avg_gpu_utilization", 0.0)
    gpu_idle = gpu.get("idle_shutdown_minutes")
    if (
        not isinstance(gpu_u, (int, float))
        or gpu_u < 0.40
        or not isinstance(gpu_idle, int)
        or gpu_idle <= 0
        or gpu_idle > 30
        or gpu.get("mig_or_timeslicing_enabled") is not True
    ):
        _add(findings, "MCFN010", "gpu_accelerators", "GPU utilization < 0.40, idle shutdown > 30m, or MIG/time-slicing off.")

    sd_delay = k8s.get("scale_down_delay_seconds")
    if (
        k8s.get("consolidation_enabled") is not True
        or not isinstance(sd_delay, int)
        or sd_delay <= 0
        or sd_delay > 300
    ):
        _add(findings, "MCFN011", "kubernetes.consolidation", "Node consolidation off or scale_down_delay_seconds > 300.")

    arm_r = comp.get("arm64_adoption_ratio", 0.0)
    if not isinstance(arm_r, (int, float)) or arm_r < 0.40:
        _add(findings, "MCFN012", "compute.arm64", "ARM64/Graviton adoption ratio below 0.40.")

    obs = policy.get("observability") or {}
    log_d = obs.get("hot_log_retention_days")
    if (
        not isinstance(log_d, int)
        or log_d <= 0
        or log_d > 30
        or obs.get("high_cardinality_cap_enabled") is not True
    ):
        _add(findings, "MCFN013", "observability", "Hot log retention > 30 days or high-cardinality metric cap disabled.")

    snap_age = sn.get("max_orphan_snapshot_age_days")
    if (
        sn.get("idle_load_balancers", 1) != 0
        or not isinstance(snap_age, int)
        or snap_age < 0
        or snap_age > 90
    ):
        _add(findings, "MCFN014", "storage_and_network.hygiene", "Idle load balancers present or orphan snapshots > 90 days.")

    gov = policy.get("governance") or {}
    anom = gov.get("anomaly_threshold_pct")
    hook = str(gov.get("alert_webhook_url") or "")
    if (
        not isinstance(anom, (int, float))
        or anom <= 0
        or anom > 15.0
        or not hook.startswith("https://")
        or gov.get("nonprod_budget_breaker") is not True
    ):
        _add(findings, "MCFN015", "governance.anomaly", "Anomaly threshold > 15%, non-HTTPS webhook, or non-prod breaker disabled.")

    db = policy.get("databases") or {}
    idle_c = db.get("idle_connection_ratio", 1.0)
    if (
        db.get("storage_autoscaling_guarded") is not True
        or not isinstance(idle_c, (int, float))
        or idle_c < 0
        or idle_c > 0.60
    ):
        _add(findings, "MCFN016", "databases", "DB storage autoscaling guard off or idle_connection_ratio > 0.60.")

    if k8s.get("namespace_quota_enforced") is not True or k8s.get("namespace_limit_range_enforced") is not True:
        _add(findings, "MCFN017", "kubernetes.quotas", "Namespace ResourceQuota or LimitRange not enforced.")

    ret_d = gov.get("retention_days")
    if (
        gov.get("focus_schema_version") != "1.0"
        or gov.get("hmac_ledger_enabled") is not True
        or not isinstance(ret_d, int)
        or ret_d < 365
    ):
        _add(findings, "MCFN018", "governance.ledger", "FOCUS 1.0 schema, HMAC ledger, or >=365 day retention missing.")

    return FinOpsAuditReport(policy_sha256=policy_sha, findings=findings)


def clone_finops_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    return copy.deepcopy(policy)
