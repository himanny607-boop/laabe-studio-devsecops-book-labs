#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Zero-Dependency Multi-Cloud IAM Drift & Privilege Escalation Graph Auditor.

Audits AWS IAM (Policies, Trust Policies, SCPs, Users/Keys, Roles),
GCP IAM (Bindings, Service Account Keys, Workload Identity Pools, Custom Roles),
and Azure RBAC (Role Assignments, Custom Role Definitions, Federated Credentials,
Service Principal Secrets), computes semantic baseline drift, and runs a
deterministic directed privilege-escalation graph analysis across cloud boundaries.

Part of Book142: Multi-Cloud IAM Drift & GraphQL Zero-Trust Engineering Handbook
Companion to LS-71 (MultiCloudIAMDriftGuard Pro) & tool_126.
Pure Python 3.11+ standard library only (zero third-party dependencies).
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections import deque
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

TOOL_NAME = "MultiCloudIAMDriftAuditor"
TOOL_VERSION = "1.42.0"

SEVERITY_RANK: Dict[str, int] = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

SARIF_LEVEL: Dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    title: str
    severity: str
    cloud: str
    category: str
    remediation: str


RULE_CATALOG: Dict[str, RuleSpec] = {
    "IAM-001": RuleSpec(
        "IAM-001",
        "AWS IAM Policy Grants Full Action & Resource Wildcard (*/*)",
        "CRITICAL",
        "aws",
        "Over-Privilege",
        "Replace Action:'*' and Resource:'*' with explicit least-privilege actions and scoped ARNs.",
    ),
    "IAM-002": RuleSpec(
        "IAM-002",
        "AWS IAM Policy Grants High-Risk Service Wildcard on Wildcard Resource",
        "HIGH",
        "aws",
        "Over-Privilege",
        "Enumerate explicit actions instead of iam:*, sts:*, kms:*, s3:*, or organizations:* on '*'.",
    ),
    "IAM-003": RuleSpec(
        "IAM-003",
        "AWS Role Trust Policy Allows Public Principal Without Restricting Condition",
        "CRITICAL",
        "aws",
        "Trust-Boundary",
        "Restrict Principal to explicit account/role ARNs and enforce aws:PrincipalOrgID or external conditions.",
    ),
    "IAM-004": RuleSpec(
        "IAM-004",
        "AWS Cross-Account Trust Policy Missing sts:ExternalId Condition",
        "HIGH",
        "aws",
        "Trust-Boundary",
        "Require sts:ExternalId in trust policy Condition blocks to prevent confused-deputy attacks.",
    ),
    "IAM-005": RuleSpec(
        "IAM-005",
        "AWS OIDC Federation Trust Missing Subject Claim or Using Wildcard Subject",
        "CRITICAL",
        "aws",
        "Federation",
        "Pin OIDC :sub condition to exact repository, branch, or environment claims with StringEquals.",
    ),
    "IAM-006": RuleSpec(
        "IAM-006",
        "AWS Privileged or Delegated IAM Role Missing Permissions Boundary",
        "MEDIUM",
        "aws",
        "Guardrail",
        "Attach an IAM Permissions Boundary to cap maximum effective permissions for delegated roles.",
    ),
    "IAM-007": RuleSpec(
        "IAM-007",
        "AWS Long-Lived IAM Access Key Exceeds Rotation Threshold or Root Key Active",
        "HIGH",
        "aws",
        "Credential-Hygiene",
        "Eliminate root access keys and migrate workloads from static keys (>90d) to short-lived STS/OIDC.",
    ),
    "IAM-008": RuleSpec(
        "IAM-008",
        "AWS IAM Console User Missing Multi-Factor Authentication (MFA)",
        "HIGH",
        "aws",
        "Authentication",
        "Enforce hardware or TOTP MFA on all console-enabled IAM users or migrate to SSO/Identity Center.",
    ),
    "IAM-009": RuleSpec(
        "IAM-009",
        "AWS Organization SCP Missing Essential Telemetry/Org Guardrail Denies",
        "MEDIUM",
        "aws",
        "Guardrail",
        "Add explicit Deny statements in SCPs protecting cloudtrail:StopLogging and organizations:LeaveOrganization.",
    ),
    "IAM-010": RuleSpec(
        "IAM-010",
        "AWS IAM Allow Statement Uses NotAction or NotResource",
        "HIGH",
        "aws",
        "Over-Privilege",
        "Avoid NotAction/NotResource inside Effect:Allow statements; enumerate allowed actions explicitly.",
    ),
    "IAM-011": RuleSpec(
        "IAM-011",
        "AWS IAM Baseline Drift Detected (Out-of-Band Addition or Privilege Expansion)",
        "HIGH",
        "aws",
        "Drift",
        "Reconcile live AWS IAM state against version-controlled Terraform/IaC baseline and revoke manual edits.",
    ),
    "IAM-012": RuleSpec(
        "IAM-012",
        "GCP IAM Binding Grants Access to Public Principal (allUsers/allAuthenticatedUsers)",
        "CRITICAL",
        "gcp",
        "Trust-Boundary",
        "Remove allUsers and allAuthenticatedUsers from IAM bindings unless intentionally public static assets.",
    ),
    "IAM-013": RuleSpec(
        "IAM-013",
        "GCP IAM Binding Assigns Broad Primitive Role (roles/owner or roles/editor)",
        "HIGH",
        "gcp",
        "Over-Privilege",
        "Replace primitive roles/owner and roles/editor with fine-grained predefined or custom IAM roles.",
    ),
    "IAM-014": RuleSpec(
        "IAM-014",
        "GCP User-Managed Service Account Key Present or Past Rotation Window",
        "HIGH",
        "gcp",
        "Credential-Hygiene",
        "Disable user-managed JSON service account keys and adopt Workload Identity Federation or short-lived tokens.",
    ),
    "IAM-015": RuleSpec(
        "IAM-015",
        "GCP Workload Identity Pool Provider Missing CEL attributeCondition",
        "CRITICAL",
        "gcp",
        "Federation",
        "Define a strict CEL attributeCondition filtering repository, issuer, or org claims on every WIF provider.",
    ),
    "IAM-016": RuleSpec(
        "IAM-016",
        "GCP Broad Service Account Impersonation Role Bound at Project or Org Scope",
        "HIGH",
        "gcp",
        "Escalation",
        "Scope roles/iam.serviceAccountTokenCreator and serviceAccountUser to specific target service accounts.",
    ),
    "IAM-017": RuleSpec(
        "IAM-017",
        "GCP Custom Role Contains High-Risk IAM Modification Permissions",
        "HIGH",
        "gcp",
        "Over-Privilege",
        "Remove iam.roles.update and setIamPolicy permissions from application custom roles.",
    ),
    "IAM-018": RuleSpec(
        "IAM-018",
        "GCP IAM Baseline Drift Detected (Unauthorized Member or Role Expansion)",
        "HIGH",
        "gcp",
        "Drift",
        "Audit Cloud Audit Logs for out-of-band setIamPolicy calls and restore the canonical IaC baseline.",
    ),
    "IAM-019": RuleSpec(
        "IAM-019",
        "Azure RBAC Wildcard Custom Role or High-Scope Owner/User Access Admin",
        "CRITICAL",
        "azure",
        "Over-Privilege",
        "Replace wildcard actions ['*'] and subscription/root Owner grants with resource-group scoped least privilege.",
    ),
    "IAM-020": RuleSpec(
        "IAM-020",
        "Azure Custom Role Permits Role Assignment or Role Definition Mutation",
        "HIGH",
        "azure",
        "Escalation",
        "Restrict Microsoft.Authorization/roleAssignments/write and roleDefinitions/write to break-glass PIM workflows.",
    ),
    "IAM-021": RuleSpec(
        "IAM-021",
        "Azure Entra Federated Identity Credential Uses Overly Broad Subject",
        "HIGH",
        "azure",
        "Federation",
        "Constrain federated credential subject to a protected branch or deployment environment, not pull_request or wildcards.",
    ),
    "IAM-022": RuleSpec(
        "IAM-022",
        "Azure Service Principal Long-Lived Client Secret (>90 Days or Unbounded)",
        "MEDIUM",
        "azure",
        "Credential-Hygiene",
        "Replace long-lived client secrets with Managed Identities or short-lived Entra Federated Identity Credentials.",
    ),
    "IAM-023": RuleSpec(
        "IAM-023",
        "Azure RBAC Baseline Drift Detected (Out-of-Band Role Assignment or Scope Widening)",
        "HIGH",
        "azure",
        "Drift",
        "Remove manual Portal/CLI RBAC assignments and enforce state reconciliation via Bicep/Terraform pipelines.",
    ),
    "IAM-024": RuleSpec(
        "IAM-024",
        "AWS Multi-Hop Privilege Escalation Graph Path Detected",
        "CRITICAL",
        "aws",
        "Escalation-Graph",
        "Break escalation edges by restricting iam:PassRole targets, policy versioning, and role-assumption trust chains.",
    ),
    "IAM-025": RuleSpec(
        "IAM-025",
        "GCP Multi-Hop Privilege Escalation Graph Path Detected",
        "CRITICAL",
        "gcp",
        "Escalation-Graph",
        "Separate iam.serviceAccounts.actAs from compute/function deployment roles and scope impersonation narrowly.",
    ),
    "IAM-026": RuleSpec(
        "IAM-026",
        "Azure Multi-Hop Privilege Escalation Graph Path Detected",
        "CRITICAL",
        "azure",
        "Escalation-Graph",
        "Remove transitive roleAssignments/write or automation-runbook control over privileged Managed Identities.",
    ),
    "IAM-027": RuleSpec(
        "IAM-027",
        "Cross-Cloud Federation Pivot Chain Links Unconstrained Identity to High Privilege",
        "HIGH",
        "multi-cloud",
        "Cross-Cloud-Graph",
        "Enforce tight audience/subject conditions and least-privilege target roles across cross-cloud OIDC/WIF bridges.",
    ),
    "IAM-028": RuleSpec(
        "IAM-028",
        "Shadow Admin Principal Reaches Administrative Control via Transitive Hops",
        "HIGH",
        "multi-cloud",
        "Escalation-Graph",
        "Review non-admin principals with <=3-hop reachability to admin identities and eliminate intermediate delegation.",
    ),
}


@dataclass
class Finding:
    rule_id: str
    severity: str
    cloud: str
    resource: str
    message: str
    category: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)
    remediation: str = ""
    fingerprint: str = ""

    def __post_init__(self) -> None:
        spec = RULE_CATALOG.get(self.rule_id)
        if spec:
            if not self.category:
                self.category = spec.category
            if not self.remediation:
                self.remediation = spec.remediation
        if not self.fingerprint:
            raw = f"{self.rule_id}|{self.cloud}|{self.resource}|{self.message}"
            self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DriftRecord:
    cloud: str
    drift_type: str  # ADDED, REMOVED, MODIFIED, ESCALATED
    resource: str
    baseline_value: Any
    live_value: Any
    detail: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class EscalationEdge:
    source: str
    target: str
    cloud: str
    mechanism: str
    risk: str = "HIGH"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AuditReport:
    tool: str
    version: str
    timestamp_utc: str
    findings: List[Finding] = field(default_factory=list)
    drift_records: List[DriftRecord] = field(default_factory=list)
    escalation_paths: List[Dict[str, Any]] = field(default_factory=list)
    suppressed_count: int = 0

    def summary(self) -> Dict[str, Any]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        by_cloud: Dict[str, int] = {}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
            by_cloud[f.cloud] = by_cloud.get(f.cloud, 0) + 1
        return {
            "total_findings": len(self.findings),
            "suppressed": self.suppressed_count,
            "severity_counts": counts,
            "by_cloud": by_cloud,
            "drift_count": len(self.drift_records),
            "escalation_path_count": len(self.escalation_paths),
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": self.tool,
            "version": self.version,
            "timestamp_utc": self.timestamp_utc,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
            "drift_records": [d.to_dict() for d in self.drift_records],
            "escalation_paths": self.escalation_paths,
        }


def _as_list(val: Any) -> List[Any]:
    if val is None:
        return []
    if isinstance(val, list):
        return val
    return [val]


def _normalize_actions(stmt: Dict[str, Any]) -> List[str]:
    return [str(a).strip().lower() for a in _as_list(stmt.get("Action"))]


def _normalize_resources(stmt: Dict[str, Any]) -> List[str]:
    return [str(r).strip() for r in _as_list(stmt.get("Resource"))]


def _extract_aws_account(arn_or_id: str) -> Optional[str]:
    m = re.search(r"arn:aws[^:]*:iam::(\d{12}):", arn_or_id)
    if m:
        return m.group(1)
    if re.fullmatch(r"\d{12}", arn_or_id.strip()):
        return arn_or_id.strip()
    return None


def _condition_has_key(condition: Any, target_key_lower: str) -> Tuple[bool, List[Any]]:
    values: List[Any] = []
    if not isinstance(condition, dict):
        return False, values
    for _op, kv in condition.items():
        if not isinstance(kv, dict):
            continue
        for k, v in kv.items():
            if str(k).lower() == target_key_lower or str(k).lower().endswith(":" + target_key_lower):
                values.extend(_as_list(v))
    return (len(values) > 0), values


def _condition_has_any_restricting_key(condition: Any) -> bool:
    if not isinstance(condition, dict) or not condition:
        return False
    restricting_hints = (
        "principalorgid",
        "sourceaccount",
        "sourcearn",
        "externalid",
        "sourceip",
        "sourcevpce",
        "principalarn",
    )
    for _op, kv in condition.items():
        if isinstance(kv, dict):
            for k in kv:
                kl = str(k).lower()
                if any(h in kl for h in restricting_hints):
                    return True
    return False


HIGH_RISK_AWS_SERVICE_WILDCARDS = {
    "iam:*",
    "sts:*",
    "kms:*",
    "s3:*",
    "organizations:*",
    "ec2:*",
    "lambda:*",
    "secretsmanager:*",
    "ssm:*",
}

AWS_DIRECT_ESCALATION_ACTIONS = {
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:attachrolepolicy",
    "iam:attachuserpolicy",
    "iam:attachgrouppolicy",
    "iam:putrolepolicy",
    "iam:putuserpolicy",
    "iam:putgrouppolicy",
    "iam:updateassumerolepolicy",
    "iam:addusertogroup",
    "iam:createaccesskey",
    "iam:createloginprofile",
    "iam:updateloginprofile",
}

AWS_PASSROLE_DEPLOY_TRIGGERS = {
    "lambda:createfunction",
    "lambda:updatefunctioncode",
    "ec2:runinstances",
    "ecs:runtask",
    "glue:createdevendpoint",
    "cloudformation:createstack",
    "datapipeline:createpipeline",
    "sagemaker:createnotebookinstance",
}

GCP_DANGEROUS_PERMISSIONS = {
    "iam.roles.update",
    "resourcemanager.projects.setiampolicy",
    "resourcemanager.folders.setiampolicy",
    "resourcemanager.organizations.setiampolicy",
    "iam.serviceaccounts.setiampolicy",
    "iam.serviceaccountkeys.create",
    "iam.serviceaccounts.getaccesstoken",
    "iam.serviceaccounts.implicitdelegation",
    "deploymentmanager.deployments.create",
}

GCP_ACTAS_DEPLOY_PERMISSIONS = {
    "cloudfunctions.functions.create",
    "cloudfunctions.functions.update",
    "compute.instances.create",
    "run.services.create",
    "run.services.update",
    "cloudbuild.builds.create",
}

AZURE_HIGH_RISK_ROLES = {
    "owner",
    "user access administrator",
    "role based access control administrator",
}

AZURE_ESCALATION_ACTIONS = {
    "microsoft.authorization/roleassignments/write",
    "microsoft.authorization/roledefinitions/write",
    "microsoft.authorization/elevateaccess/action",
    "microsoft.automation/automationaccounts/runbooks/write",
    "microsoft.compute/virtualmachines/extensions/write",
}


class MultiCloudIAMDriftAuditor:
    """Deterministic static auditor for multi-cloud IAM snapshots, drift, and escalation graphs."""

    def __init__(self, max_key_age_days: int = 90) -> None:
        self.max_key_age_days = max_key_age_days

    def audit(
        self,
        live_snapshot: Dict[str, Any],
        baseline_snapshot: Optional[Dict[str, Any]] = None,
        suppressed_fingerprints: Optional[Set[str]] = None,
    ) -> AuditReport:
        findings: List[Finding] = []
        drift_records: List[DriftRecord] = []

        aws_live = live_snapshot.get("aws", {}) or {}
        gcp_live = live_snapshot.get("gcp", {}) or {}
        azure_live = live_snapshot.get("azure", {}) or {}

        findings.extend(self._audit_aws(aws_live))
        findings.extend(self._audit_gcp(gcp_live))
        findings.extend(self._audit_azure(azure_live))

        if baseline_snapshot is not None:
            aws_base = baseline_snapshot.get("aws", {}) or {}
            gcp_base = baseline_snapshot.get("gcp", {}) or {}
            azure_base = baseline_snapshot.get("azure", {}) or {}
            d_aws, f_aws = self._diff_aws(aws_base, aws_live)
            d_gcp, f_gcp = self._diff_gcp(gcp_base, gcp_live)
            d_az, f_az = self._diff_azure(azure_base, azure_live)
            drift_records.extend(d_aws + d_gcp + d_az)
            findings.extend(f_aws + f_gcp + f_az)

        esc_paths, esc_findings = self._analyze_escalation_graph(live_snapshot)
        findings.extend(esc_findings)

        # Deduplicate findings by fingerprint deterministically
        dedup: Dict[str, Finding] = {}
        for f in findings:
            dedup[f.fingerprint] = f
        ordered = sorted(
            dedup.values(),
            key=lambda x: (-SEVERITY_RANK.get(x.severity, 0), x.rule_id, x.resource, x.fingerprint),
        )

        suppressed_count = 0
        if suppressed_fingerprints:
            kept: List[Finding] = []
            for f in ordered:
                if f.fingerprint in suppressed_fingerprints:
                    suppressed_count += 1
                else:
                    kept.append(f)
            ordered = kept

        return AuditReport(
            tool=TOOL_NAME,
            version=TOOL_VERSION,
            timestamp_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            findings=ordered,
            drift_records=drift_records,
            escalation_paths=esc_paths,
            suppressed_count=suppressed_count,
        )

    # ------------------------------------------------------------------
    # AWS IAM / Trust / SCP / User Hygiene Auditing (IAM-001 .. IAM-010)
    # ------------------------------------------------------------------
    def _audit_aws(self, aws: Dict[str, Any]) -> List[Finding]:
        findings: List[Finding] = []
        account_id = str(aws.get("account_id", "")).strip()

        # Policies (standalone or inline/attached)
        for pol in aws.get("policies", []) or []:
            pol_name = str(pol.get("name") or pol.get("arn") or "unnamed-policy")
            doc = pol.get("document", pol)
            findings.extend(self._audit_aws_policy_doc(pol_name, doc))

        # Roles (trust policies, inline policies, permission boundaries)
        for role in aws.get("roles", []) or []:
            role_name = str(role.get("name") or role.get("arn") or "unnamed-role")
            trust = role.get("trust_policy") or role.get("assume_role_policy_document") or {}
            findings.extend(self._audit_aws_trust_policy(role_name, trust, account_id))

            inline_policies = role.get("inline_policies", []) or []
            is_privileged = bool(role.get("is_privileged", False))
            for ip in inline_policies:
                ip_name = f"{role_name}/{ip.get('name', 'inline')}"
                doc = ip.get("document", ip)
                p_findings = self._audit_aws_policy_doc(ip_name, doc)
                if any(f.rule_id in ("IAM-001", "IAM-002") for f in p_findings):
                    is_privileged = True
                findings.extend(p_findings)

            attached = [str(a) for a in (role.get("attached_policies", []) or [])]
            if any("AdministratorAccess" in a or "PowerUserAccess" in a or "IAMFullAccess" in a for a in attached):
                is_privileged = True

            # IAM-006: Delegated or privileged role without permissions boundary
            if (is_privileged or role.get("delegated", False)) and not role.get("permissions_boundary"):
                findings.append(
                    Finding(
                        rule_id="IAM-006",
                        severity="MEDIUM",
                        cloud="aws",
                        resource=f"aws:role:{role_name}",
                        message=f"Privileged/delegated AWS role '{role_name}' has no permissions_boundary attached.",
                        evidence={"role": role_name, "attached_policies": attached},
                    )
                )

        # Users, Access Keys, MFA (IAM-007, IAM-008)
        for user in aws.get("users", []) or []:
            uname = str(user.get("name") or "unnamed-user")
            if user.get("console_access", False) and not user.get("mfa_enabled", False):
                findings.append(
                    Finding(
                        rule_id="IAM-008",
                        severity="HIGH",
                        cloud="aws",
                        resource=f"aws:user:{uname}",
                        message=f"AWS console user '{uname}' does not have MFA enabled.",
                        evidence={"user": uname, "console_access": True, "mfa_enabled": False},
                    )
                )
            for key in user.get("access_keys", []) or []:
                status = str(key.get("status", "Active")).lower()
                age = int(key.get("age_days", 0))
                kid = str(key.get("id", "unknown-key"))
                is_root = uname.lower() == "root" or bool(user.get("is_root", False))
                if status == "active" and (is_root or age > self.max_key_age_days):
                    findings.append(
                        Finding(
                            rule_id="IAM-007",
                            severity="CRITICAL" if is_root else "HIGH",
                            cloud="aws",
                            resource=f"aws:access_key:{uname}/{kid}",
                            message=(
                                f"Active AWS root access key '{kid}' detected."
                                if is_root
                                else f"Active AWS access key '{kid}' for user '{uname}' is {age} days old (limit {self.max_key_age_days}d)."
                            ),
                            evidence={"user": uname, "key_id": kid, "age_days": age, "is_root": is_root},
                        )
                    )

        # Organization SCPs (IAM-009)
        scps = aws.get("scps", []) or []
        if scps:
            denied_actions: Set[str] = set()
            for scp in scps:
                doc = scp.get("document", scp)
                for stmt in _as_list(doc.get("Statement")):
                    if not isinstance(stmt, dict):
                        continue
                    if str(stmt.get("Effect", "")).lower() == "deny":
                        for act in _normalize_actions(stmt):
                            denied_actions.add(act)
            required_guardrails = {"cloudtrail:stoplogging", "organizations:leaveorganization"}
            missing = sorted(
                req
                for req in required_guardrails
                if req not in denied_actions and (req.split(":")[0] + ":*") not in denied_actions
            )
            if missing:
                findings.append(
                    Finding(
                        rule_id="IAM-009",
                        severity="MEDIUM",
                        cloud="aws",
                        resource="aws:org:scps",
                        message=f"AWS Organization SCP set lacks explicit Deny guardrails for: {', '.join(missing)}.",
                        evidence={"missing_denies": missing},
                    )
                )

        return findings

    def _audit_aws_policy_doc(self, policy_name: str, doc: Dict[str, Any]) -> List[Finding]:
        findings: List[Finding] = []
        for idx, stmt in enumerate(_as_list(doc.get("Statement"))):
            if not isinstance(stmt, dict):
                continue
            effect = str(stmt.get("Effect", "")).lower()
            if effect != "allow":
                continue
            sid = str(stmt.get("Sid") or f"stmt-{idx}")
            actions = _normalize_actions(stmt)
            resources = _normalize_resources(stmt)
            has_wildcard_res = any(r == "*" for r in resources)

            # IAM-010: NotAction or NotResource in Allow
            if "NotAction" in stmt or "NotResource" in stmt:
                findings.append(
                    Finding(
                        rule_id="IAM-010",
                        severity="HIGH",
                        cloud="aws",
                        resource=f"aws:policy:{policy_name}#{sid}",
                        message=f"AWS Allow statement '{sid}' in '{policy_name}' uses NotAction/NotResource creating implicit over-privilege.",
                        evidence={"policy": policy_name, "sid": sid},
                    )
                )

            # IAM-001: Action:* on Resource:*
            if any(a in ("*", "*:*") for a in actions) and has_wildcard_res:
                findings.append(
                    Finding(
                        rule_id="IAM-001",
                        severity="CRITICAL",
                        cloud="aws",
                        resource=f"aws:policy:{policy_name}#{sid}",
                        message=f"AWS policy '{policy_name}' ({sid}) grants full wildcard Action:'*' on Resource:'*'.",
                        evidence={"actions": actions, "resources": resources},
                    )
                )
                continue

            # IAM-002: High-risk service wildcard on Resource:*
            bad_wildcards = sorted(set(actions) & HIGH_RISK_AWS_SERVICE_WILDCARDS)
            if bad_wildcards and has_wildcard_res:
                findings.append(
                    Finding(
                        rule_id="IAM-002",
                        severity="HIGH",
                        cloud="aws",
                        resource=f"aws:policy:{policy_name}#{sid}",
                        message=f"AWS policy '{policy_name}' ({sid}) grants high-risk service wildcard(s) {', '.join(bad_wildcards)} on '*'.",
                        evidence={"wildcards": bad_wildcards, "resources": resources},
                    )
                )
        return findings

    def _audit_aws_trust_policy(self, role_name: str, trust: Dict[str, Any], account_id: str) -> List[Finding]:
        findings: List[Finding] = []
        for idx, stmt in enumerate(_as_list(trust.get("Statement"))):
            if not isinstance(stmt, dict):
                continue
            if str(stmt.get("Effect", "")).lower() != "allow":
                continue
            sid = str(stmt.get("Sid") or f"trust-{idx}")
            principal = stmt.get("Principal")
            condition = stmt.get("Condition") or {}
            actions = _normalize_actions(stmt)

            # Collect principals
            aws_principals: List[str] = []
            fed_principals: List[str] = []
            public_principal = False

            if principal == "*":
                public_principal = True
            elif isinstance(principal, dict):
                for p in _as_list(principal.get("AWS")):
                    ps = str(p).strip()
                    if ps == "*":
                        public_principal = True
                    else:
                        aws_principals.append(ps)
                for fp in _as_list(principal.get("Federated")):
                    fs = str(fp).strip()
                    if fs == "*":
                        public_principal = True
                    else:
                        fed_principals.append(fs)

            # IAM-003: Public principal without restricting condition
            if public_principal and not _condition_has_any_restricting_key(condition):
                findings.append(
                    Finding(
                        rule_id="IAM-003",
                        severity="CRITICAL",
                        cloud="aws",
                        resource=f"aws:trust:{role_name}#{sid}",
                        message=f"AWS role '{role_name}' trusts public Principal '*' without restricting Condition.",
                        evidence={"role": role_name, "principal": principal},
                    )
                )

            # IAM-004: Cross-account trust missing sts:ExternalId
            if account_id:
                for ap in aws_principals:
                    ext_acct = _extract_aws_account(ap)
                    if ext_acct and ext_acct != account_id:
                        has_ext_id, _ = _condition_has_key(condition, "externalid")
                        has_org_id, _ = _condition_has_key(condition, "principalorgid")
                        if not has_ext_id and not has_org_id:
                            findings.append(
                                Finding(
                                    rule_id="IAM-004",
                                    severity="HIGH",
                                    cloud="aws",
                                    resource=f"aws:trust:{role_name}#{sid}",
                                    message=f"AWS role '{role_name}' trusts external account {ext_acct} without sts:ExternalId or aws:PrincipalOrgID.",
                                    evidence={"external_account": ext_acct, "local_account": account_id},
                                )
                            )

            # IAM-005: OIDC / AssumeRoleWithWebIdentity trust missing or wildcard :sub
            is_oidc = any("assumerolewithwebidentity" in a for a in actions) or any(
                "oidc-provider" in fp.lower() or "token.actions.githubusercontent.com" in fp.lower()
                for fp in fed_principals
            )
            if is_oidc:
                has_sub, sub_vals = _condition_has_key(condition, "sub")
                overbroad = False
                if not has_sub:
                    overbroad = True
                else:
                    for sv in sub_vals:
                        sv_s = str(sv).strip()
                        if sv_s in ("*", "repo:*", "repo:*/*") or re.fullmatch(r"repo:[^/:]+/\*", sv_s):
                            overbroad = True
                if overbroad:
                    findings.append(
                        Finding(
                            rule_id="IAM-005",
                            severity="CRITICAL",
                            cloud="aws",
                            resource=f"aws:trust:{role_name}#{sid}",
                            message=f"AWS OIDC role '{role_name}' has missing or overly broad ':sub' claim condition ({sub_vals or 'MISSING'}).",
                            evidence={"federated": fed_principals, "sub_values": sub_vals},
                        )
                    )
        return findings

    # ------------------------------------------------------------------
    # GCP IAM Auditing (IAM-012 .. IAM-017)
    # ------------------------------------------------------------------
    def _audit_gcp(self, gcp: Dict[str, Any]) -> List[Finding]:
        findings: List[Finding] = []
        project = str(gcp.get("project_id") or "gcp-project")

        for b in gcp.get("bindings", []) or []:
            role = str(b.get("role", ""))
            scope = str(b.get("scope") or f"projects/{project}")
            members = [str(m) for m in (b.get("members", []) or [])]

            # IAM-012: Public principal
            pub_members = [m for m in members if m in ("allUsers", "allAuthenticatedUsers")]
            if pub_members:
                findings.append(
                    Finding(
                        rule_id="IAM-012",
                        severity="CRITICAL",
                        cloud="gcp",
                        resource=f"gcp:binding:{scope}:{role}",
                        message=f"GCP binding on '{scope}' grants '{role}' to public principal(s): {', '.join(pub_members)}.",
                        evidence={"scope": scope, "role": role, "members": pub_members},
                    )
                )

            # IAM-013: Primitive roles/owner or roles/editor
            if role in ("roles/owner", "roles/editor"):
                findings.append(
                    Finding(
                        rule_id="IAM-013",
                        severity="HIGH",
                        cloud="gcp",
                        resource=f"gcp:binding:{scope}:{role}",
                        message=f"GCP binding assigns broad primitive role '{role}' at scope '{scope}' to {len(members)} member(s).",
                        evidence={"scope": scope, "role": role, "members": members},
                    )
                )

            # IAM-016: Project/Org wide service account impersonation
            if role in ("roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountUser") and (
                scope.startswith("projects/") or scope.startswith("organizations/") or scope.startswith("folders/")
            ):
                if "/serviceAccounts/" not in scope:
                    findings.append(
                        Finding(
                            rule_id="IAM-016",
                            severity="HIGH",
                            cloud="gcp",
                            resource=f"gcp:binding:{scope}:{role}",
                            message=f"GCP impersonation role '{role}' bound broadly at '{scope}' instead of individual service account.",
                            evidence={"scope": scope, "role": role, "members": members},
                        )
                    )

        # IAM-014: User-managed service account keys
        for sa in gcp.get("service_accounts", []) or []:
            email = str(sa.get("email") or "unknown-sa")
            for key in sa.get("keys", []) or []:
                ktype = str(key.get("key_type", "USER_MANAGED")).upper()
                age = int(key.get("age_days", 0))
                kid = str(key.get("id", "key"))
                if ktype == "USER_MANAGED" and (age > self.max_key_age_days or bool(key.get("disallow_user_managed", True))):
                    findings.append(
                        Finding(
                            rule_id="IAM-014",
                            severity="HIGH",
                            cloud="gcp",
                            resource=f"gcp:sa_key:{email}/{kid}",
                            message=f"GCP user-managed service account key '{kid}' on '{email}' (age {age}d) violates keyless policy.",
                            evidence={"service_account": email, "key_id": kid, "age_days": age},
                        )
                    )

        # IAM-015: Workload Identity Federation providers missing attributeCondition
        for wif in gcp.get("workload_identity_providers", []) or []:
            name = str(wif.get("name") or "unnamed-wif-provider")
            cond = str(wif.get("attribute_condition") or wif.get("attributeCondition") or "").strip()
            if not cond or cond.lower() in ("true", "1 == 1"):
                findings.append(
                    Finding(
                        rule_id="IAM-015",
                        severity="CRITICAL",
                        cloud="gcp",
                        resource=f"gcp:wif:{name}",
                        message=f"GCP Workload Identity Provider '{name}' has missing or tautological CEL attributeCondition.",
                        evidence={"provider": name, "attribute_condition": cond},
                    )
                )

        # IAM-017: Custom roles with dangerous escalation permissions
        for cr in gcp.get("custom_roles", []) or []:
            rname = str(cr.get("name") or "custom-role")
            perms = {str(p).lower() for p in (cr.get("permissions", []) or [])}
            hits = sorted(perms & GCP_DANGEROUS_PERMISSIONS)
            if hits:
                findings.append(
                    Finding(
                        rule_id="IAM-017",
                        severity="HIGH",
                        cloud="gcp",
                        resource=f"gcp:custom_role:{rname}",
                        message=f"GCP custom role '{rname}' includes high-risk IAM escalation permission(s): {', '.join(hits)}.",
                        evidence={"role": rname, "permissions": hits},
                    )
                )

        return findings

    # ------------------------------------------------------------------
    # Azure RBAC & Entra Federation Auditing (IAM-019 .. IAM-022)
    # ------------------------------------------------------------------
    def _audit_azure(self, azure: Dict[str, Any]) -> List[Finding]:
        findings: List[Finding] = []

        # Custom role definitions (IAM-019, IAM-020)
        for rd in azure.get("custom_roles", []) or []:
            rname = str(rd.get("name") or "azure-custom-role")
            actions = [str(a).strip().lower() for a in (rd.get("actions", []) or [])]
            if "*" in actions:
                findings.append(
                    Finding(
                        rule_id="IAM-019",
                        severity="CRITICAL",
                        cloud="azure",
                        resource=f"azure:custom_role:{rname}",
                        message=f"Azure custom role '{rname}' grants wildcard action '*'.",
                        evidence={"role": rname, "actions": actions},
                    )
                )
            esc_hits = sorted(set(actions) & AZURE_ESCALATION_ACTIONS)
            if esc_hits:
                findings.append(
                    Finding(
                        rule_id="IAM-020",
                        severity="HIGH",
                        cloud="azure",
                        resource=f"azure:custom_role:{rname}",
                        message=f"Azure custom role '{rname}' permits role/privilege mutation: {', '.join(esc_hits)}.",
                        evidence={"role": rname, "escalation_actions": esc_hits},
                    )
                )

        # Role assignments (IAM-019)
        for ra in azure.get("role_assignments", []) or []:
            principal = str(ra.get("principal_id") or ra.get("principal") or "unknown")
            role = str(ra.get("role_name") or "")
            scope = str(ra.get("scope") or "/")
            is_high_scope = scope == "/" or re.fullmatch(r"/subscriptions/[^/]+", scope) is not None or scope.startswith("/providers/Microsoft.Management/managementGroups")
            if role.lower() in AZURE_HIGH_RISK_ROLES and is_high_scope and not ra.get("pim_eligible_only", False):
                findings.append(
                    Finding(
                        rule_id="IAM-019",
                        severity="CRITICAL",
                        cloud="azure",
                        resource=f"azure:assignment:{principal}:{scope}",
                        message=f"Azure standing '{role}' assignment granted to '{principal}' at broad scope '{scope}'.",
                        evidence={"principal": principal, "role": role, "scope": scope},
                    )
                )

        # Federated Identity Credentials (IAM-021)
        for fic in azure.get("federated_credentials", []) or []:
            name = str(fic.get("name") or "unnamed-fic")
            subj = str(fic.get("subject") or "").strip()
            if not subj or "*" in subj or ":pull_request" in subj.lower():
                findings.append(
                    Finding(
                        rule_id="IAM-021",
                        severity="HIGH",
                        cloud="azure",
                        resource=f"azure:fic:{name}",
                        message=f"Azure Entra Federated Identity Credential '{name}' uses overly broad subject '{subj or 'EMPTY'}'.",
                        evidence={"name": name, "subject": subj},
                    )
                )

        # Service Principal Secrets (IAM-022)
        for sp in azure.get("service_principals", []) or []:
            sp_name = str(sp.get("name") or sp.get("app_id") or "unnamed-sp")
            for sec in sp.get("client_secrets", []) or []:
                age = int(sec.get("age_days", 0))
                validity = int(sec.get("validity_days", 0))
                sid = str(sec.get("id", "secret"))
                if age > self.max_key_age_days or validity > 180 or sec.get("never_expires", False):
                    findings.append(
                        Finding(
                            rule_id="IAM-022",
                            severity="MEDIUM",
                            cloud="azure",
                            resource=f"azure:sp_secret:{sp_name}/{sid}",
                            message=f"Azure Service Principal '{sp_name}' secret '{sid}' exceeds rotation policy (age={age}d, validity={validity}d).",
                            evidence={"sp": sp_name, "secret_id": sid, "age_days": age, "validity_days": validity},
                        )
                    )

        return findings

    # ------------------------------------------------------------------
    # Semantic Baseline Drift Diffing (IAM-011, IAM-018, IAM-023)
    # ------------------------------------------------------------------
    def _canonical_aws_policy_actions(self, doc: Dict[str, Any]) -> Set[Tuple[str, str, str]]:
        tuples: Set[Tuple[str, str, str]] = set()
        for stmt in _as_list(doc.get("Statement")):
            if not isinstance(stmt, dict):
                continue
            eff = str(stmt.get("Effect", "")).upper()
            for a in _normalize_actions(stmt):
                for r in _normalize_resources(stmt):
                    tuples.add((eff, a, r))
        return tuples

    def _diff_aws(self, base: Dict[str, Any], live: Dict[str, Any]) -> Tuple[List[DriftRecord], List[Finding]]:
        drifts: List[DriftRecord] = []
        findings: List[Finding] = []

        base_pols = {str(p.get("name") or p.get("arn")): p.get("document", p) for p in (base.get("policies", []) or [])}
        live_pols = {str(p.get("name") or p.get("arn")): p.get("document", p) for p in (live.get("policies", []) or [])}

        for name, doc in live_pols.items():
            if name not in base_pols:
                drifts.append(DriftRecord("aws", "ADDED", f"aws:policy:{name}", None, doc, "Out-of-band AWS policy created"))
                findings.append(
                    Finding(
                        rule_id="IAM-011",
                        severity="HIGH",
                        cloud="aws",
                        resource=f"aws:policy:{name}",
                        message=f"AWS baseline drift: policy '{name}' exists in live state but not in declared baseline.",
                        evidence={"drift_type": "ADDED", "policy": name},
                    )
                )
            else:
                b_set = self._canonical_aws_policy_actions(base_pols[name])
                l_set = self._canonical_aws_policy_actions(doc)
                added = sorted(l_set - b_set)
                removed = sorted(b_set - l_set)
                if added:
                    drifts.append(DriftRecord("aws", "ESCALATED", f"aws:policy:{name}", sorted(b_set), sorted(l_set), f"Added grants: {added}"))
                    findings.append(
                        Finding(
                            rule_id="IAM-011",
                            severity="HIGH",
                            cloud="aws",
                            resource=f"aws:policy:{name}",
                            message=f"AWS baseline drift: policy '{name}' gained {len(added)} unauthorized statement grant(s).",
                            evidence={"drift_type": "ESCALATED", "added_grants": [list(x) for x in added]},
                        )
                    )
                elif removed:
                    drifts.append(DriftRecord("aws", "MODIFIED", f"aws:policy:{name}", sorted(b_set), sorted(l_set), f"Removed grants: {removed}"))

        for name in base_pols:
            if name not in live_pols:
                drifts.append(DriftRecord("aws", "REMOVED", f"aws:policy:{name}", base_pols[name], None, "Declared AWS policy missing from live state"))

        base_roles = {str(r.get("name")): set(r.get("attached_policies", []) or []) for r in (base.get("roles", []) or [])}
        live_roles = {str(r.get("name")): set(r.get("attached_policies", []) or []) for r in (live.get("roles", []) or [])}
        for rname, l_att in live_roles.items():
            if rname not in base_roles:
                drifts.append(DriftRecord("aws", "ADDED", f"aws:role:{rname}", None, sorted(l_att), "Out-of-band AWS role created"))
                findings.append(
                    Finding(
                        rule_id="IAM-011",
                        severity="HIGH",
                        cloud="aws",
                        resource=f"aws:role:{rname}",
                        message=f"AWS baseline drift: out-of-band role '{rname}' detected in live state.",
                        evidence={"drift_type": "ADDED", "attached_policies": sorted(l_att)},
                    )
                )
            else:
                extra = sorted(l_att - base_roles[rname])
                if extra:
                    drifts.append(DriftRecord("aws", "ESCALATED", f"aws:role:{rname}", sorted(base_roles[rname]), sorted(l_att), f"Extra attached policies: {extra}"))
                    findings.append(
                        Finding(
                            rule_id="IAM-011",
                            severity="HIGH",
                            cloud="aws",
                            resource=f"aws:role:{rname}",
                            message=f"AWS baseline drift: role '{rname}' gained unapproved attached policies: {', '.join(extra)}.",
                            evidence={"drift_type": "ESCALATED", "extra_policies": extra},
                        )
                    )
        return drifts, findings

    def _gcp_binding_map(self, gcp: Dict[str, Any]) -> Dict[Tuple[str, str], Set[str]]:
        out: Dict[Tuple[str, str], Set[str]] = {}
        proj = str(gcp.get("project_id") or "gcp-project")
        for b in gcp.get("bindings", []) or []:
            key = (str(b.get("scope") or f"projects/{proj}"), str(b.get("role") or ""))
            out.setdefault(key, set()).update(str(m) for m in (b.get("members", []) or []))
        return out

    def _diff_gcp(self, base: Dict[str, Any], live: Dict[str, Any]) -> Tuple[List[DriftRecord], List[Finding]]:
        drifts: List[DriftRecord] = []
        findings: List[Finding] = []
        b_map = self._gcp_binding_map(base)
        l_map = self._gcp_binding_map(live)
        for key, l_members in l_map.items():
            b_members = b_map.get(key, set())
            added = sorted(l_members - b_members)
            if added:
                scope, role = key
                drifts.append(DriftRecord("gcp", "ESCALATED", f"gcp:binding:{scope}:{role}", sorted(b_members), sorted(l_members), f"Added members: {added}"))
                findings.append(
                    Finding(
                        rule_id="IAM-018",
                        severity="HIGH",
                        cloud="gcp",
                        resource=f"gcp:binding:{scope}:{role}",
                        message=f"GCP baseline drift: role '{role}' at '{scope}' gained unauthorized member(s): {', '.join(added)}.",
                        evidence={"scope": scope, "role": role, "added_members": added},
                    )
                )
        for key, b_members in b_map.items():
            l_members = l_map.get(key, set())
            removed = sorted(b_members - l_members)
            if removed:
                scope, role = key
                drifts.append(DriftRecord("gcp", "REMOVED", f"gcp:binding:{scope}:{role}", sorted(b_members), sorted(l_members), f"Removed members: {removed}"))
        return drifts, findings

    def _azure_assignment_set(self, azure: Dict[str, Any]) -> Set[Tuple[str, str, str]]:
        out: Set[Tuple[str, str, str]] = set()
        for ra in azure.get("role_assignments", []) or []:
            out.add((
                str(ra.get("principal_id") or ra.get("principal") or ""),
                str(ra.get("role_name") or ""),
                str(ra.get("scope") or "/"),
            ))
        return out

    def _diff_azure(self, base: Dict[str, Any], live: Dict[str, Any]) -> Tuple[List[DriftRecord], List[Finding]]:
        drifts: List[DriftRecord] = []
        findings: List[Finding] = []
        b_set = self._azure_assignment_set(base)
        l_set = self._azure_assignment_set(live)
        for principal, role, scope in sorted(l_set - b_set):
            drifts.append(DriftRecord("azure", "ADDED", f"azure:assignment:{principal}:{scope}", None, {"role": role, "scope": scope}, "Out-of-band Azure RBAC assignment"))
            findings.append(
                Finding(
                    rule_id="IAM-023",
                    severity="HIGH",
                    cloud="azure",
                    resource=f"azure:assignment:{principal}:{scope}",
                    message=f"Azure baseline drift: unauthorized '{role}' assignment for '{principal}' at '{scope}'.",
                    evidence={"principal": principal, "role": role, "scope": scope},
                )
            )
        for principal, role, scope in sorted(b_set - l_set):
            drifts.append(DriftRecord("azure", "REMOVED", f"azure:assignment:{principal}:{scope}", {"role": role, "scope": scope}, None, "Baseline Azure RBAC assignment removed"))
        return drifts, findings

    # ------------------------------------------------------------------
    # Multi-Cloud Privilege Escalation Graph Analysis (IAM-024 .. IAM-028)
    # ------------------------------------------------------------------
    def _analyze_escalation_graph(self, snapshot: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[Finding]]:
        adj: Dict[str, List[EscalationEdge]] = {}
        admin_nodes: Set[str] = set()
        declared_admins: Set[str] = set()
        findings: List[Finding] = []
        esc_paths: List[Dict[str, Any]] = []

        def add_edge(src: str, dst: str, cloud: str, mechanism: str, risk: str = "HIGH") -> None:
            adj.setdefault(src, []).append(EscalationEdge(src, dst, cloud, mechanism, risk))

        # --- Build AWS Graph ---
        aws = snapshot.get("aws", {}) or {}
        aws_roles = aws.get("roles", []) or []
        aws_role_names = {str(r.get("name")) for r in aws_roles if r.get("name")}
        for r in aws_roles:
            rname = str(r.get("name") or "")
            node = f"aws:role:{rname}"
            if r.get("is_admin", False) or any("AdministratorAccess" in str(a) for a in (r.get("attached_policies", []) or [])):
                admin_nodes.add(node)
                if r.get("declared_admin", False):
                    declared_admins.add(node)

            # Gather all allow actions on this role
            role_actions: Set[str] = set()
            passrole_targets: Set[str] = set()
            assume_targets: Set[str] = set()
            for ip in r.get("inline_policies", []) or []:
                doc = ip.get("document", ip)
                for stmt in _as_list(doc.get("Statement")):
                    if not isinstance(stmt, dict) or str(stmt.get("Effect", "")).lower() != "allow":
                        continue
                    acts = _normalize_actions(stmt)
                    res = _normalize_resources(stmt)
                    for a in acts:
                        role_actions.add(a)
                        if a in ("iam:passrole", "iam:*", "*"):
                            for rv in res:
                                if rv == "*":
                                    passrole_targets.update(aws_role_names)
                                else:
                                    m = re.search(r":role/([^/\s]+)$", rv)
                                    if m:
                                        passrole_targets.add(m.group(1))
                        if a in ("sts:assumerole", "sts:*", "*"):
                            for rv in res:
                                if rv == "*":
                                    assume_targets.update(aws_role_names)
                                else:
                                    m = re.search(r":role/([^/\s]+)$", rv)
                                    if m:
                                        assume_targets.add(m.group(1))

            # Direct AWS escalation primitives
            direct_hits = sorted(role_actions & AWS_DIRECT_ESCALATION_ACTIONS)
            if direct_hits:
                target = "aws:admin:account-control"
                admin_nodes.add(target)
                add_edge(node, target, "aws", f"direct:{direct_hits[0]}", "CRITICAL")

            # PassRole + Deploy compute pivot
            deploy_hits = sorted(role_actions & AWS_PASSROLE_DEPLOY_TRIGGERS)
            if passrole_targets and deploy_hits:
                for tgt in sorted(passrole_targets):
                    if tgt != rname:
                        add_edge(node, f"aws:role:{tgt}", "aws", f"iam:PassRole+{deploy_hits[0]}", "CRITICAL")

            # AssumeRole lateral/vertical movement
            for tgt in sorted(assume_targets):
                if tgt != rname:
                    add_edge(node, f"aws:role:{tgt}", "aws", "sts:AssumeRole", "HIGH")

        # --- Build GCP Graph ---
        gcp = snapshot.get("gcp", {}) or {}
        gcp_principal_perms: Dict[str, Set[str]] = {}
        gcp_sa_nodes: Set[str] = set()
        for sa in gcp.get("service_accounts", []) or []:
            email = str(sa.get("email") or "")
            if email:
                gcp_sa_nodes.add(email)
                if sa.get("is_admin", False):
                    admin_nodes.add(f"gcp:sa:{email}")
                    if sa.get("declared_admin", False):
                        declared_admins.add(f"gcp:sa:{email}")

        custom_role_perms = {
            str(cr.get("name")): {str(p).lower() for p in (cr.get("permissions", []) or [])}
            for cr in (gcp.get("custom_roles", []) or [])
        }
        predefined_map = {
            "roles/owner": {"resourcemanager.projects.setiampolicy", "iam.serviceaccounts.actas"},
            "roles/iam.serviceAccountUser": {"iam.serviceaccounts.actas"},
            "roles/iam.serviceAccountTokenCreator": {"iam.serviceaccounts.getaccesstoken"},
            "roles/cloudfunctions.developer": {"cloudfunctions.functions.create"},
            "roles/run.admin": {"run.services.create"},
            "roles/compute.instanceAdmin.v1": {"compute.instances.create"},
        }
        for b in gcp.get("bindings", []) or []:
            role = str(b.get("role") or "")
            scope = str(b.get("scope") or "")
            perms = set(custom_role_perms.get(role, set())) | set(predefined_map.get(role, set()))
            for m in b.get("members", []) or []:
                ms = str(m)
                pnode = f"gcp:sa:{ms.split(':', 1)[1]}" if ms.startswith("serviceAccount:") else f"gcp:principal:{ms}"
                gcp_principal_perms.setdefault(pnode, set()).update(perms)
                if role == "roles/owner":
                    admin_nodes.add(pnode)
                if role in ("roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountUser") and "/serviceAccounts/" in scope:
                    sa_email = scope.split("/serviceAccounts/", 1)[1]
                    add_edge(pnode, f"gcp:sa:{sa_email}", "gcp", f"impersonate:{role}", "CRITICAL")

        for pnode, perms in gcp_principal_perms.items():
            if "iam.serviceaccounts.actas" in perms and (perms & GCP_ACTAS_DEPLOY_PERMISSIONS):
                trigger = sorted(perms & GCP_ACTAS_DEPLOY_PERMISSIONS)[0]
                for sa_email in sorted(gcp_sa_nodes):
                    tgt = f"gcp:sa:{sa_email}"
                    if tgt != pnode:
                        add_edge(pnode, tgt, "gcp", f"actAs+{trigger}", "CRITICAL")
            if "resourcemanager.projects.setiampolicy" in perms and pnode not in declared_admins:
                target = "gcp:admin:project-iam"
                admin_nodes.add(target)
                add_edge(pnode, target, "gcp", "setIamPolicy", "CRITICAL")

        # --- Build Azure Graph ---
        azure = snapshot.get("azure", {}) or {}
        az_custom_actions = {
            str(rd.get("name")): {str(a).strip().lower() for a in (rd.get("actions", []) or [])}
            for rd in (azure.get("custom_roles", []) or [])
        }
        for ra in azure.get("role_assignments", []) or []:
            pid = str(ra.get("principal_id") or ra.get("principal") or "")
            role = str(ra.get("role_name") or "")
            pnode = f"azure:principal:{pid}"
            if role.lower() in AZURE_HIGH_RISK_ROLES:
                admin_nodes.add(pnode)
                if ra.get("declared_admin", False):
                    declared_admins.add(pnode)
            acts = az_custom_actions.get(role, set())
            if "microsoft.authorization/roleassignments/write" in acts or "microsoft.authorization/elevateaccess/action" in acts:
                target = "azure:admin:subscription-rbac"
                admin_nodes.add(target)
                add_edge(pnode, target, "azure", "roleAssignments/write", "CRITICAL")
            if "microsoft.automation/automationaccounts/runbooks/write" in acts:
                for mi in azure.get("managed_identities", []) or []:
                    mi_node = f"azure:principal:{mi.get('id') or mi.get('name')}"
                    if mi.get("is_admin", False):
                        admin_nodes.add(mi_node)
                    if mi_node != pnode:
                        add_edge(pnode, mi_node, "azure", "runbook->managed_identity", "CRITICAL")

        # --- Build Cross-Cloud Federation Links ---
        for link in snapshot.get("federation_links", []) or []:
            src = str(link.get("source") or "")
            dst = str(link.get("target") or "")
            constrained = bool(link.get("strictly_constrained", False))
            if src and dst:
                add_edge(src, dst, "multi-cloud", f"federation:{link.get('protocol', 'oidc')}", "MEDIUM" if constrained else "HIGH")
                if not constrained:
                    findings.append(
                        Finding(
                            rule_id="IAM-027",
                            severity="HIGH",
                            cloud="multi-cloud",
                            resource=f"federation:{src}->{dst}",
                            message=f"Unconstrained cross-cloud federation link from '{src}' to '{dst}' enables pivot across trust boundaries.",
                            evidence={"source": src, "target": dst, "protocol": link.get("protocol", "oidc")},
                        )
                    )

        # --- BFS Reachability from every non-admin node to any admin node (max depth 4) ---
        all_sources = sorted(adj.keys())
        for start in all_sources:
            if start in admin_nodes:
                continue
            q: deque[Tuple[str, List[EscalationEdge]]] = deque([(start, [])])
            visited: Set[str] = {start}
            while q:
                cur, path = q.popleft()
                if len(path) >= 4:
                    continue
                for edge in adj.get(cur, []):
                    nxt = edge.target
                    new_path = path + [edge]
                    if nxt in admin_nodes:
                        chain_str = " -> ".join([start] + [e.target for e in new_path])
                        mechanisms = [e.mechanism for e in new_path]
                        clouds_touched = sorted({e.cloud for e in new_path})
                        esc_paths.append(
                            {
                                "start": start,
                                "target": nxt,
                                "hops": len(new_path),
                                "clouds": clouds_touched,
                                "mechanisms": mechanisms,
                                "chain": chain_str,
                            }
                        )
                        # Emit cloud-specific escalation finding
                        if "multi-cloud" in clouds_touched or len(clouds_touched) > 1:
                            findings.append(
                                Finding(
                                    rule_id="IAM-027",
                                    severity="HIGH",
                                    cloud="multi-cloud",
                                    resource=f"graph:{start}->{nxt}",
                                    message=f"Cross-cloud privilege escalation chain ({len(new_path)} hops): {chain_str} via {', '.join(mechanisms)}.",
                                    evidence={"chain": chain_str, "mechanisms": mechanisms},
                                )
                            )
                        elif clouds_touched == ["aws"]:
                            findings.append(
                                Finding(
                                    rule_id="IAM-024",
                                    severity="CRITICAL",
                                    cloud="aws",
                                    resource=f"graph:{start}->{nxt}",
                                    message=f"AWS privilege escalation path ({len(new_path)} hops): {chain_str} via {', '.join(mechanisms)}.",
                                    evidence={"chain": chain_str, "mechanisms": mechanisms},
                                )
                            )
                        elif clouds_touched == ["gcp"]:
                            findings.append(
                                Finding(
                                    rule_id="IAM-025",
                                    severity="CRITICAL",
                                    cloud="gcp",
                                    resource=f"graph:{start}->{nxt}",
                                    message=f"GCP privilege escalation path ({len(new_path)} hops): {chain_str} via {', '.join(mechanisms)}.",
                                    evidence={"chain": chain_str, "mechanisms": mechanisms},
                                )
                            )
                        elif clouds_touched == ["azure"]:
                            findings.append(
                                Finding(
                                    rule_id="IAM-026",
                                    severity="CRITICAL",
                                    cloud="azure",
                                    resource=f"graph:{start}->{nxt}",
                                    message=f"Azure privilege escalation path ({len(new_path)} hops): {chain_str} via {', '.join(mechanisms)}.",
                                    evidence={"chain": chain_str, "mechanisms": mechanisms},
                                )
                            )

                        # IAM-028: Shadow Admin detection (<=3 hops to admin)
                        if len(new_path) <= 3 and start not in declared_admins:
                            findings.append(
                                Finding(
                                    rule_id="IAM-028",
                                    severity="HIGH",
                                    cloud=clouds_touched[0] if len(clouds_touched) == 1 else "multi-cloud",
                                    resource=f"shadow_admin:{start}",
                                    message=f"Shadow admin '{start}' reaches administrative target '{nxt}' in {len(new_path)} hop(s).",
                                    evidence={"start": start, "target": nxt, "hops": len(new_path)},
                                )
                            )
                        continue
                    if nxt not in visited:
                        visited.add(nxt)
                        q.append((nxt, new_path))

        return esc_paths, findings


# ----------------------------------------------------------------------
# SARIF 2.1.0 & Markdown Exporters
# ----------------------------------------------------------------------
def report_to_sarif(report: AuditReport, rules_catalog: Optional[Dict[str, RuleSpec]] = None) -> Dict[str, Any]:
    catalog = rules_catalog or RULE_CATALOG
    used_rules: Dict[str, RuleSpec] = {}
    results: List[Dict[str, Any]] = []

    for f in report.findings:
        spec = catalog.get(f.rule_id)
        if spec:
            used_rules[f.rule_id] = spec
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f.message},
                "fingerprints": {"laabeFingerprint/v1": f.fingerprint},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.resource},
                        }
                    }
                ],
                "properties": {
                    "severity": f.severity,
                    "cloud": f.cloud,
                    "category": f.category,
                    "remediation": f.remediation,
                    "evidence": f.evidence,
                },
            }
        )

    driver_rules = [
        {
            "id": spec.rule_id,
            "name": spec.title,
            "shortDescription": {"text": spec.title},
            "help": {"text": spec.remediation},
            "properties": {
                "severity": spec.severity,
                "cloud": spec.cloud,
                "category": spec.category,
            },
        }
        for _, spec in sorted(used_rules.items())
    ]

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": report.tool,
                        "version": report.version,
                        "informationUri": "https://laabe-studio.pages.dev/tools/",
                        "rules": driver_rules,
                    }
                },
                "results": results,
            }
        ],
    }


def report_to_markdown(report: AuditReport) -> str:
    s = report.summary()
    lines = [
        f"# {report.tool} v{report.version} — Audit Report",
        "",
        f"- **Generated (UTC):** `{report.timestamp_utc}`",
        f"- **Total Findings:** `{s['total_findings']}` (Suppressed: `{s['suppressed']}`)",
        f"- **Severity Breakdown:** CRITICAL={s['severity_counts']['CRITICAL']}, HIGH={s['severity_counts']['HIGH']}, MEDIUM={s['severity_counts']['MEDIUM']}, LOW={s['severity_counts']['LOW']}",
        f"- **Drift Records:** `{s['drift_count']}` | **Escalation Paths:** `{s['escalation_path_count']}`",
        "",
        "| Rule | Severity | Cloud | Resource | Message | Fingerprint |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for f in report.findings:
        msg = f.message.replace("|", "\\|")
        lines.append(f"| `{f.rule_id}` | **{f.severity}** | `{f.cloud}` | `{f.resource}` | {msg} | `{f.fingerprint}` |")
    if not report.findings:
        lines.append("| — | PASS | — | — | No IAM drift or policy violations detected. | — |")
    return "\n".join(lines) + "\n"
