#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 360 Companion Lab (Lab #133) — IAM Reachability, Terraform Drift & Kubernetes Blast-Radius Simulator
Zero third-party dependencies. MIT License.
"""
from __future__ import annotations

import dataclasses
from typing import Any, Dict


@dataclasses.dataclass(frozen=True)
class BlastProfile:
    reachable_accounts: int
    privileged_roles: int
    k8s_namespaces_exposed: int
    has_permission_boundary: bool
    has_default_deny_netpol: bool
    wildcard_rbac: bool


class BlastRadiusScorer:
    """Compute quantitative IAM & Kubernetes lateral-movement blast radius (0-100)."""

    def score_profile(self, prof: BlastProfile) -> Dict[str, Any]:
        if prof.reachable_accounts < 1 or prof.privileged_roles < 0 or prof.k8s_namespaces_exposed < 0:
            raise ValueError("Invalid negative or zero reachability inputs")
        raw = prof.reachable_accounts * 14 + prof.privileged_roles * 9 + prof.k8s_namespaces_exposed * 7
        if not prof.has_permission_boundary:
            raw += 22
        if not prof.has_default_deny_netpol:
            raw += 18
        if prof.wildcard_rbac:
            raw += 28
        score = min(100, raw)
        tier = "CRITICAL" if score >= 75 else "HIGH" if score >= 50 else "MODERATE" if score >= 25 else "CONTAINED"
        return {"blast_score": score, "risk_tier": tier, "contained": score < 25}


class TerraformDriftClassifier:
    """Classify Terraform state drift severity and auto-remediation strategy."""

    CRITICAL_TYPES = {"aws_iam_role_policy", "aws_security_group_rule", "aws_kms_key_policy", "kubernetes_cluster_role_binding"}

    def classify_drift(self, resource_type: str, destroy_count: int, security_sensitive_attr_changed: bool, via_clickops: bool) -> Dict[str, Any]:
        if destroy_count < 0:
            raise ValueError("destroy_count cannot be negative")
        if resource_type in self.CRITICAL_TYPES or security_sensitive_attr_changed or destroy_count > 10:
            severity = "CRITICAL"
            action = "QUARANTINE_AND_LOCK_DEPLOY" if via_clickops else "REQUIRE_SECURITY_APPROVAL"
        elif destroy_count > 0:
            severity = "HIGH"
            action = "REQUIRE_PLATFORM_REVIEW"
        else:
            severity = "LOW"
            action = "AUTO_PR_SYNC"
        return {"resource_type": resource_type, "severity": severity, "action": action, "via_clickops": via_clickops}


class KubernetesPodContainmentEvaluator:
    """Evaluate workload hardening level and pod-to-cluster escape surface."""

    def evaluate_pod(self, *, run_as_non_root: bool, read_only_root_fs: bool, drop_all_caps: bool, automount_sa_token: bool, host_network: bool, netpol_egress_restricted: bool) -> Dict[str, Any]:
        controls = [
            run_as_non_root,
            read_only_root_fs,
            drop_all_caps,
            not automount_sa_token,
            not host_network,
            netpol_egress_restricted,
        ]
        passed = sum(1 for c in controls if c)
        escape_risk = "CRITICAL" if host_network else "HIGH" if passed <= 3 else "LOW" if passed == 6 else "MEDIUM"
        return {"controls_passed": passed, "total_controls": 6, "escape_risk": escape_risk, "pss_compliant": passed == 6}
