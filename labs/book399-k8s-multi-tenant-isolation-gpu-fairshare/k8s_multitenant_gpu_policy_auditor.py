#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 399 Companion Lab (Lab #152): Kubernetes Multi-Tenant Isolation & GPU Fair-Share Policy Auditor
18 deterministic rules (KMGF001..KMGF018) with OASIS SARIF 2.1.0 export. Zero third-party deps.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Tuple

RuleSpec = Tuple[str, str, str, Callable[[Dict[str, Any]], bool], str]


def build_hardened_k8s_multitenant_gpu_policy() -> Dict[str, Any]:
    """Return a baseline 2027 Kubernetes multi-tenant isolation & GPU fair-share policy passing all 18 rules."""
    return {
        "namespace_and_security": {
            "default_deny_network_policy_enforced": True,
            "pod_security_standard_restricted": True,
            "quota_and_limitrange_coverage_pct": 100.0,
            "system_critical_priority_isolated": True,
            "host_namespace_mounts_blocked": True,
            "ebpf_l7_and_imds_blocked": True,
            "mtls_spiffe_and_kms_enabled": True,
        },
        "noisy_neighbor_and_gpu": {
            "max_tenant_gpu_burst_pct": 25.0,
            "apf_tenant_fairshare_enabled": True,
            "ephemeral_storage_cap_gb": 30,
            "cgroup_v2_memory_qos_enabled": True,
            "gpu_isolation_mode": "MIG_STRICT",
            "idle_gpu_preemption_minutes": 10,
            "drf_kueue_fairshare_enabled": True,
        },
        "slo_and_governance": {
            "cross_az_skew_pct_max": 10.0,
            "p99_schedule_wait_sec_max": 15.0,
            "mandatory_tenant_chargeback_labels": True,
            "noisy_neighbor_drill_days_max": 30,
        },
    }


def _get(d: Dict[str, Any], section: str, key: str, default: Any = None) -> Any:
    sec = d.get(section)
    if not isinstance(sec, dict):
        return default
    return sec.get(key, default)


RULE_CATALOG: List[RuleSpec] = [
    ("KMGF001", "error", "Enforce default-deny NetworkPolicy across all multi-tenant namespaces",
     lambda p: _get(p, "namespace_and_security", "default_deny_network_policy_enforced") is True,
     "Apply default-deny ingress/egress NetworkPolicy to every tenant namespace."),
    ("KMGF002", "error", "Enforce Pod Security Standards (Restricted) with runAsNonRoot=true",
     lambda p: _get(p, "namespace_and_security", "pod_security_standard_restricted") is True,
     "Label namespaces pod-security.kubernetes.io/enforce=restricted and block privilege escalation."),
    ("KMGF003", "warning", "Enforce 100% ResourceQuota and LimitRange coverage on tenant namespaces",
     lambda p: isinstance(_get(p, "namespace_and_security", "quota_and_limitrange_coverage_pct"), (int, float)) and _get(p, "namespace_and_security", "quota_and_limitrange_coverage_pct") >= 100.0,
     "Provision ResourceQuota + LimitRange via GitOps admission for every tenant namespace."),
    ("KMGF004", "error", "Isolate control-plane system-cluster-critical PriorityClasses from tenant pods",
     lambda p: _get(p, "namespace_and_security", "system_critical_priority_isolated") is True,
     "Block tenant workloads from referencing system-node-critical or system-cluster-critical."),
    ("KMGF005", "error", "Cap single-tenant shared GPU cluster burst <= 35% to prevent GPU starvation",
     lambda p: isinstance(_get(p, "noisy_neighbor_and_gpu", "max_tenant_gpu_burst_pct"), (int, float)) and 5.0 <= _get(p, "noisy_neighbor_and_gpu", "max_tenant_gpu_burst_pct") <= 35.0,
     "Configure Kueue ClusterQueue borrowing limits so one tenant cannot exceed 35% burst share."),
    ("KMGF006", "error", "Enable Kubernetes API Priority and Fairness (APF) FlowSchemas per tenant",
     lambda p: _get(p, "noisy_neighbor_and_gpu", "apf_tenant_fairshare_enabled") is True,
     "Assign isolated APF PriorityLevelConfiguration and FlowSchema per tenant ServiceAccount."),
    ("KMGF007", "warning", "Bound ephemeral storage <= 50 GiB per pod to stop node DiskPressure eviction storms",
     lambda p: isinstance(_get(p, "noisy_neighbor_and_gpu", "ephemeral_storage_cap_gb"), (int, float)) and 1 <= _get(p, "noisy_neighbor_and_gpu", "ephemeral_storage_cap_gb") <= 50,
     "Set pod ephemeral-storage limits <= 50 GiB and isolate scratch volumes."),
    ("KMGF008", "error", "Enforce hardware GPU isolation via MIG_STRICT, DEDICATED_NODE, or CONFIDENTIAL_VGPU",
     lambda p: _get(p, "noisy_neighbor_and_gpu", "gpu_isolation_mode") in {"MIG_STRICT", "DEDICATED_NODE", "CONFIDENTIAL_VGPU"},
     "Eliminate unisolated GPU time-slicing on multi-tenant prod nodes using MIG or dedicated pools."),
    ("KMGF009", "error", "Block hostPath, hostNetwork, hostPID, and hostIPC mounts in tenant workloads",
     lambda p: _get(p, "namespace_and_security", "host_namespace_mounts_blocked") is True,
     "Reject any tenant PodSpec requesting hostNetwork, hostPID, or hostPath volumes."),
    ("KMGF010", "error", "Enable cgroup v2 MemoryQoS and Guaranteed QoS bounds on latency-sensitive pods",
     lambda p: _get(p, "noisy_neighbor_and_gpu", "cgroup_v2_memory_qos_enabled") is True,
     "Enable Kubernetes MemoryQoS (memory.min/memory.high) with cgroup v2."),
    ("KMGF011", "warning", "Cap cross-AZ pod topology skew <= 15% to prevent noisy-neighbor AZ congestion",
     lambda p: isinstance(_get(p, "slo_and_governance", "cross_az_skew_pct_max"), (int, float)) and 1.0 <= _get(p, "slo_and_governance", "cross_az_skew_pct_max") <= 15.0,
     "Enforce topologySpreadConstraints with maxSkew=1 and zone-local routing."),
    ("KMGF012", "warning", "Preempt or scale-to-zero idle tenant GPUs within <= 15 minutes",
     lambda p: isinstance(_get(p, "noisy_neighbor_and_gpu", "idle_gpu_preemption_minutes"), int) and 1 <= _get(p, "noisy_neighbor_and_gpu", "idle_gpu_preemption_minutes") <= 15,
     "Reclaim idle dev/notebook GPU allocations after <= 15 minutes of <5% SM activity."),
    ("KMGF013", "error", "Enforce eBPF L7 tenant egress allowlists and block IMDS 169.254.169.254 access",
     lambda p: _get(p, "namespace_and_security", "ebpf_l7_and_imds_blocked") is True,
     "Apply Cilium/eBPF egress rules blocking metadata endpoints and unapproved external CIDRs."),
    ("KMGF014", "error", "Enforce Dominant Resource Fairness (DRF) & Kueue preemption for GPU fair-share",
     lambda p: _get(p, "noisy_neighbor_and_gpu", "drf_kueue_fairshare_enabled") is True,
     "Enable DRF/Kueue fair-share queuing with starvation-free priority preemption."),
    ("KMGF015", "error", "Maintain p99 tenant scheduling wait latency <= 25 seconds across Tier-0 queues",
     lambda p: isinstance(_get(p, "slo_and_governance", "p99_schedule_wait_sec_max"), (int, float)) and 1.0 <= _get(p, "slo_and_governance", "p99_schedule_wait_sec_max") <= 25.0,
     "Autoscale node groups and tune Kueue admission budgets to keep p99 queue wait <= 25s."),
    ("KMGF016", "error", "Mandate mTLS SPIFFE/SPIRE identity and KMS envelope encryption for tenant secrets",
     lambda p: _get(p, "namespace_and_security", "mtls_spiffe_and_kms_enabled") is True,
     "Require strict SPIFFE mTLS across tenant pods and KMS encryption for etcd Secrets."),
    ("KMGF017", "warning", "Require tenant_id, owner, cost_center, and sla_tier labels on all resources",
     lambda p: _get(p, "slo_and_governance", "mandatory_tenant_chargeback_labels") is True,
     "Enforce 4-label tenant FinOps attribution via admission controller."),
    ("KMGF018", "warning", "Execute automated noisy-neighbor & GPU preemption chaos drills every <= 30 days",
     lambda p: isinstance(_get(p, "slo_and_governance", "noisy_neighbor_drill_days_max"), int) and 1 <= _get(p, "slo_and_governance", "noisy_neighbor_drill_days_max") <= 30,
     "Validate APF throttling, memory QoS, and GPU preemption recovery monthly in staging."),
]


def audit_k8s_multitenant_gpu_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate all 18 KMGF rules deterministically and return findings + OASIS SARIF 2.1.0."""
    findings: List[Dict[str, str]] = []
    error_count = 0
    warning_count = 0
    for rule_id, level, title, predicate, remediation in RULE_CATALOG:
        try:
            passed = bool(predicate(policy))
        except Exception:
            passed = False
        if not passed:
            findings.append({
                "rule_id": rule_id,
                "level": level,
                "title": title,
                "remediation": remediation,
            })
            if level == "error":
                error_count += 1
            else:
                warning_count += 1

    passed_count = len(RULE_CATALOG) - len(findings)
    score = round((passed_count / len(RULE_CATALOG)) * 100.0, 2)
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "laabe-k8s-multitenant-gpu-auditor",
                    "version": "2027.1.0",
                    "rules": [{"id": r[0], "shortDescription": {"text": r[2]}} for r in RULE_CATALOG],
                }
            },
            "results": [
                {
                    "ruleId": f["rule_id"],
                    "level": f["level"],
                    "message": {"text": f"{f['title']} — Remediation: {f['remediation']}"},
                }
                for f in findings
            ],
        }],
    }
    return {
        "passed": error_count == 0 and warning_count == 0,
        "score": score,
        "total_rules": len(RULE_CATALOG),
        "passed_rules": passed_count,
        "error_count": error_count,
        "warning_count": warning_count,
        "findings": findings,
        "sarif": sarif,
    }
