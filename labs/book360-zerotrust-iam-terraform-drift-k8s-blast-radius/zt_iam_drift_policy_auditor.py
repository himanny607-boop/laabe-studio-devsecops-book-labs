#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 360 Companion Lab (Lab #133) — Zero-Trust IAM, Terraform Drift & K8s Blast-Radius Policy Auditor
18 deterministic Policy-as-Code rules (ZTIB001-ZTIB018) with OASIS SARIF 2.1.0 export.
Zero third-party dependencies. MIT License.
"""
from __future__ import annotations

import copy
from typing import Any, Dict, List

RULE_CATALOG: Dict[str, Dict[str, str]] = {
    "ZTIB001": {"title": "Static long-lived IAM access keys prohibited (OIDC/STS <= 1h TTL)", "severity": "error", "domain": "iam"},
    "ZTIB002": {"title": "IAM permissions boundary attached to all workload & CI roles", "severity": "error", "domain": "iam"},
    "ZTIB003": {"title": "Cross-account AssumeRole requires ExternalId & OrgId condition", "severity": "error", "domain": "iam"},
    "ZTIB004": {"title": "Zero wildcard Resource='*' on iam:PassRole, sts:AssumeRole & kms:Decrypt", "severity": "error", "domain": "iam"},
    "ZTIB005": {"title": "AWS/GCP Organization SCP denies root usage & public S3/KMS exposure", "severity": "error", "domain": "iam"},
    "ZTIB006": {"title": "Break-glass JIT elevation capped <= 4h with MFA & ticket ID", "severity": "warning", "domain": "iam"},
    "ZTIB007": {"title": "Terraform remote state encrypted (KMS) with DynamoDB/GCS locking", "severity": "error", "domain": "terraform"},
    "ZTIB008": {"title": "Continuous Terraform drift detection polling SLA <= 15 minutes", "severity": "error", "domain": "terraform"},
    "ZTIB009": {"title": "Terraform plan blast-radius cap <= 25 resource destroys per PR", "severity": "error", "domain": "terraform"},
    "ZTIB010": {"title": "OpenTofu/Terraform providers & modules pinned to immutable digests", "severity": "warning", "domain": "terraform"},
    "ZTIB011": {"title": "Manual console click-ops mutations auto-flagged & quarantined", "severity": "error", "domain": "terraform"},
    "ZTIB012": {"title": "OIDC workload federation scopes branch/env claims strictly", "severity": "error", "domain": "terraform"},
    "ZTIB013": {"title": "Kubernetes Pod Security Standards (Restricted) & readOnlyRootFS enforced", "severity": "error", "domain": "kubernetes"},
    "ZTIB014": {"title": "Default-deny NetworkPolicy enforced for ingress & egress per namespace", "severity": "error", "domain": "kubernetes"},
    "ZTIB015": {"title": "RBAC prohibits cluster-admin bindings & wildcard verbs/resources", "severity": "error", "domain": "kubernetes"},
    "ZTIB016": {"title": "automountServiceAccountToken=false enforced unless explicitly required", "severity": "warning", "domain": "kubernetes"},
    "ZTIB017": {"title": "IRSA / Pod Identity scoped to single namespace + ServiceAccount", "severity": "error", "domain": "kubernetes"},
    "ZTIB018": {"title": "CI/CD OPA/Rego admission & SARIF 2.1.0 release gate active", "severity": "error", "domain": "governance"},
}


def build_hardened_zt_policy() -> Dict[str, Any]:
    """Return a clean baseline policy passing all 18 ZTIB rules with score 100."""
    return {
        "iam": {
            "static_access_keys_count": 0,
            "sts_max_session_minutes": 60,
            "permission_boundary_coverage_pct": 100.0,
            "cross_account_external_id_enforced": True,
            "cross_account_org_id_condition": True,
            "wildcard_sensitive_actions_count": 0,
            "org_scp_guardrails_enabled": True,
            "jit_max_hours": 2,
            "jit_mfa_and_ticket_required": True,
        },
        "terraform": {
            "remote_state_kms_encrypted": True,
            "state_locking_enabled": True,
            "drift_poll_interval_minutes": 10,
            "max_plan_destroys_per_pr": 12,
            "provider_digests_pinned": True,
            "clickops_quarantine_enabled": True,
            "oidc_subject_claim_strict": True,
        },
        "kubernetes": {
            "pss_restricted_enforced": True,
            "read_only_root_fs_enforced": True,
            "default_deny_netpol_enforced": True,
            "rbac_wildcard_or_cluster_admin_count": 0,
            "automount_sa_token_disabled_default": True,
            "irsa_namespace_sa_scoped": True,
        },
        "governance": {
            "opa_ci_admission_gate_enabled": True,
            "sarif_export_enabled": True,
        },
    }


def _evaluate_rules(policy: Dict[str, Any]) -> List[Dict[str, str]]:
    iam = policy.get("iam", {})
    tf = policy.get("terraform", {})
    k8s = policy.get("kubernetes", {})
    gov = policy.get("governance", {})
    findings: List[Dict[str, str]] = []

    def fail(rid: str, msg: str) -> None:
        meta = RULE_CATALOG[rid]
        findings.append({"rule_id": rid, "severity": meta["severity"], "domain": meta["domain"], "title": meta["title"], "message": msg})

    if int(iam.get("static_access_keys_count", 1)) > 0 or int(iam.get("sts_max_session_minutes", 999)) > 60:
        fail("ZTIB001", "Zero static IAM keys and STS session <= 60 min required")
    if float(iam.get("permission_boundary_coverage_pct", 0.0)) < 100.0:
        fail("ZTIB002", "100% IAM permission boundary coverage required on workload/CI roles")
    if not (iam.get("cross_account_external_id_enforced") and iam.get("cross_account_org_id_condition")):
        fail("ZTIB003", "Cross-account AssumeRole requires ExternalId and aws:PrincipalOrgID")
    if int(iam.get("wildcard_sensitive_actions_count", 1)) > 0:
        fail("ZTIB004", "Wildcard Resource='*' on PassRole/AssumeRole/KMS prohibited")
    if not iam.get("org_scp_guardrails_enabled"):
        fail("ZTIB005", "Organization SCP guardrails must block root & public exposure")
    if int(iam.get("jit_max_hours", 99)) > 4 or not iam.get("jit_mfa_and_ticket_required"):
        fail("ZTIB006", "Break-glass JIT elevation must be <= 4h with MFA and ticket")
    if not (tf.get("remote_state_kms_encrypted") and tf.get("state_locking_enabled")):
        fail("ZTIB007", "Terraform state must use KMS encryption and state locking")
    if int(tf.get("drift_poll_interval_minutes", 999)) > 15:
        fail("ZTIB008", "Terraform drift polling interval exceeds 15-minute SLA")
    if int(tf.get("max_plan_destroys_per_pr", 999)) > 25:
        fail("ZTIB009", "Terraform plan destroy blast-radius exceeds 25 resources per PR")
    if not tf.get("provider_digests_pinned"):
        fail("ZTIB010", "Terraform/OpenTofu providers and modules must be digest-pinned")
    if not tf.get("clickops_quarantine_enabled"):
        fail("ZTIB011", "Console click-ops drift auto-quarantine must be enabled")
    if not tf.get("oidc_subject_claim_strict"):
        fail("ZTIB012", "OIDC sub claim must pin exact repo, branch, and environment")
    if not (k8s.get("pss_restricted_enforced") and k8s.get("read_only_root_fs_enforced")):
        fail("ZTIB013", "Kubernetes PSS Restricted and readOnlyRootFilesystem required")
    if not k8s.get("default_deny_netpol_enforced"):
        fail("ZTIB014", "Default-deny NetworkPolicy required per namespace")
    if int(k8s.get("rbac_wildcard_or_cluster_admin_count", 1)) > 0:
        fail("ZTIB015", "RBAC wildcard verbs/resources and excess cluster-admin bindings forbidden")
    if not k8s.get("automount_sa_token_disabled_default"):
        fail("ZTIB016", "automountServiceAccountToken=false must be default")
    if not k8s.get("irsa_namespace_sa_scoped"):
        fail("ZTIB017", "IRSA/Pod Identity must scope strictly to namespace + ServiceAccount")
    if not (gov.get("opa_ci_admission_gate_enabled") and gov.get("sarif_export_enabled")):
        fail("ZTIB018", "CI/CD OPA admission gate & OASIS SARIF 2.1.0 export required")
    return findings


def export_sarif_2_1_0(findings: List[Dict[str, str]]) -> Dict[str, Any]:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "laabe-zerotrust-iam-drift-k8s-auditor",
                "version": "2027.1.0",
                "rules": [{"id": k, "shortDescription": {"text": v["title"]}} for k, v in RULE_CATALOG.items()],
            }},
            "results": [{
                "ruleId": f["rule_id"],
                "level": f["severity"],
                "message": {"text": f["message"]},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "zerotrust_blast_policy.json"}}}],
            } for f in findings],
        }],
    }


def audit_zt_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    pol = copy.deepcopy(policy)
    findings = _evaluate_rules(pol)
    error_count = sum(1 for f in findings if f["severity"] == "error")
    warning_count = sum(1 for f in findings if f["severity"] == "warning")
    score = max(0, 100 - error_count * 7 - warning_count * 3)
    return {
        "passed": len(findings) == 0,
        "zt_score": score,
        "total_rules": len(RULE_CATALOG),
        "finding_count": len(findings),
        "error_count": error_count,
        "warning_count": warning_count,
        "findings": findings,
        "sarif": export_sarif_2_1_0(findings),
    }
