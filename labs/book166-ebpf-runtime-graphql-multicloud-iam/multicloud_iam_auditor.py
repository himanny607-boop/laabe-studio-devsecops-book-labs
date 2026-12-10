#!/usr/bin/env python3
"""
Book166 Pillar 3 Auditor — Multi-Cloud Zero-Trust IAM & Workload Identity Federation.
Companion Tool: LS-90 (ZeroTrustIAMGuard Pro) / tool_175.
Rules: MCIAM-001 through MCIAM-020 (20 deterministic zero-dependency security rules).
Python 3.11+ standard library only. Never emits bytecode when run with python3 -B.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

TOOL_ID = "tool_175"
SKU_ID = "LS-90"
PRODUCT_NAME = "ZeroTrustIAMGuard Pro"
PILLAR = "Multi-Cloud Zero-Trust IAM"
VERSION = "1.0.0"

RULE_METADATA: dict[str, dict[str, str]] = {
    "MCIAM-001": {
        "title": "Wildcard Administrative Privileges (*:* / roles/owner / Azure Owner)",
        "severity": "CRITICAL",
        "cwe": "CWE-269",
        "remediation": "Replace wildcard Action/Resource grants, GCP roles/owner, and Azure Owner assignments with least-privilege scoped roles.",
    },
    "MCIAM-002": {
        "title": "Unrestricted iam:PassRole Privilege Escalation Vector",
        "severity": "CRITICAL",
        "cwe": "CWE-269",
        "remediation": "Scope iam:PassRole to explicit role ARNs and require an iam:PassedToService condition key.",
    },
    "MCIAM-003": {
        "title": "Cross-Account or Public Trust Policy Missing ExternalId / PrincipalOrgID",
        "severity": "CRITICAL",
        "cwe": "CWE-284",
        "remediation": "Never trust Principal '*'; require sts:ExternalId or aws:PrincipalOrgID on every cross-account AssumeRole trust policy.",
    },
    "MCIAM-004": {
        "title": "OIDC / Workload Identity Federation Missing sub or aud Claim Binding",
        "severity": "CRITICAL",
        "cwe": "CWE-287",
        "remediation": "Pin exact OIDC sub (org/repo/branch or K8s namespace/SA) and aud claim conditions in AWS/GCP/Azure federation policies.",
    },
    "MCIAM-005": {
        "title": "Long-Lived Static Access Keys or Service Account JSON Keys Enabled",
        "severity": "HIGH",
        "cwe": "CWE-798",
        "remediation": "Eliminate static AWS access keys, GCP service account JSON keys, and Azure client secrets in favor of OIDC/Managed Identity.",
    },
    "MCIAM-006": {
        "title": "Privileged Human / Break-Glass IAM Role Missing MFA Enforcement",
        "severity": "CRITICAL",
        "cwe": "CWE-308",
        "remediation": "Require aws:MultiFactorAuthPresent: true or Entra ID Conditional Access phishing-resistant MFA on privileged roles.",
    },
    "MCIAM-007": {
        "title": "Delegated IAM Role or Role-Creation Policy Missing PermissionsBoundary",
        "severity": "HIGH",
        "cwe": "CWE-266",
        "remediation": "Attach a strict PermissionsBoundary to delegated roles and enforce iam:PermissionsBoundary conditions on iam:CreateRole.",
    },
    "MCIAM-008": {
        "title": "Missing Organization SCP or Cloud Guardrail Deny Controls",
        "severity": "HIGH",
        "cwe": "CWE-693",
        "remediation": "Deploy AWS Organization SCPs and GCP Org Policies denying root usage, CloudTrail tampering, and service account key creation.",
    },
    "MCIAM-009": {
        "title": "Direct IAM Privilege Escalation Primitives Granted",
        "severity": "CRITICAL",
        "cwe": "CWE-269",
        "remediation": "Restrict iam:CreatePolicyVersion, PutUserPolicy, AttachRolePolicy, UpdateAssumeRolePolicy, setIamPolicy, and roleAssignments/write.",
    },
    "MCIAM-010": {
        "title": "Excessive STS / Federated Token MaxSessionDuration (> 3600s)",
        "severity": "HIGH",
        "cwe": "CWE-613",
        "remediation": "Cap MaxSessionDuration / token_lifetime_seconds to <= 3600 seconds (1 hour) for privileged and federated roles.",
    },
    "MCIAM-011": {
        "title": "GCP Public IAM Binding (allUsers or allAuthenticatedUsers)",
        "severity": "CRITICAL",
        "cwe": "CWE-284",
        "remediation": "Remove allUsers and allAuthenticatedUsers members from GCP IAM bindings immediately.",
    },
    "MCIAM-012": {
        "title": "GCP Default Compute/AppEngine Service Account Bound to Broad Editor Role",
        "severity": "HIGH",
        "cwe": "CWE-250",
        "remediation": "Disable default service account usage and bind dedicated least-privilege service accounts per workload.",
    },
    "MCIAM-013": {
        "title": "Azure Permanent Broad Subscription/Root RBAC Assignment Without PIM JIT",
        "severity": "HIGH",
        "cwe": "CWE-269",
        "remediation": "Convert permanent subscription/root Owner, Contributor, and User Access Administrator roles into Entra PIM JIT eligible assignments.",
    },
    "MCIAM-014": {
        "title": "Azure Entra ID Application Granted High-Risk Graph API Permissions",
        "severity": "HIGH",
        "cwe": "CWE-269",
        "remediation": "Replace broad Directory/Application/RoleManagement.ReadWrite.All permissions with scoped least-privilege Managed Identities.",
    },
    "MCIAM-015": {
        "title": "Wildcard KMS Decryption or Secret Manager Read Across All Resources",
        "severity": "HIGH",
        "cwe": "CWE-732",
        "remediation": "Scope kms:Decrypt and secretsmanager:GetSecretValue / secretmanager.versions.access to explicit key/secret ARNs and kms:ViaService.",
    },
    "MCIAM-016": {
        "title": "Cloud Audit Log Tampering Actions Permitted (StopLogging / DeleteTrail / Sinks Delete)",
        "severity": "HIGH",
        "cwe": "CWE-778",
        "remediation": "Deny cloudtrail:StopLogging, DeleteTrail, logging.sinks.delete, and diagnosticSettings/delete via SCP and IAM boundaries.",
    },
    "MCIAM-017": {
        "title": "Privileged Data/Admin Policy Missing Network Perimeter Condition (SourceVpce / VPC-SC)",
        "severity": "MEDIUM",
        "cwe": "CWE-284",
        "remediation": "Constrain privileged IAM policies with aws:SourceVpce, aws:SourceIp, GCP VPC Service Controls, or Entra Named Locations.",
    },
    "MCIAM-018": {
        "title": "AWS Root Account Access Keys Active or Hardware MFA Missing",
        "severity": "HIGH",
        "cwe": "CWE-250",
        "remediation": "Delete root access keys, enforce hardware FIDO2 MFA on the root user, and block root usage via SCP.",
    },
    "MCIAM-019": {
        "title": "Dormant Unrotated Credentials (> 90d) or Access Analyzer Disabled",
        "severity": "MEDIUM",
        "cwe": "CWE-262",
        "remediation": "Enable AWS IAM Access Analyzer / GCP IAM Recommender and revoke credentials unused for more than 90 days.",
    },
    "MCIAM-020": {
        "title": "Cross-Cloud Federation Bridge Missing Tenant/Audience Pinning or Using HTTP Issuer",
        "severity": "HIGH",
        "cwe": "CWE-345",
        "remediation": "Pin explicit allowed_audiences, tenant_id, and HTTPS-only OIDC issuer URLs on every cross-cloud identity bridge.",
    },
}

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

ESCALATION_ACTIONS = {
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:updateassumerolepolicy",
    "iam:createaccesskey",
    "resourcemanager.projects.setiampolicy",
    "microsoft.authorization/roleassignments/write",
}

LOG_TAMPER_ACTIONS = {
    "cloudtrail:stoplogging",
    "cloudtrail:deletetrail",
    "cloudtrail:updatetrail",
    "logging.sinks.delete",
    "microsoft.insights/diagnosticsettings/delete",
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    pillar: str
    tool_id: str
    sku_id: str
    severity: str
    title: str
    message: str
    file_path: str
    line: int
    cwe: str
    remediation: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _find_line(text: str, pattern: str, flags: int = re.IGNORECASE) -> int:
    for idx, line in enumerate(text.splitlines(), start=1):
        if re.search(pattern, line, flags):
            return idx
    return 1


def _make_finding(rule_id: str, message: str, file_path: str, line: int, evidence: str = "") -> Finding:
    meta = RULE_METADATA[rule_id]
    return Finding(
        rule_id=rule_id,
        pillar=PILLAR,
        tool_id=TOOL_ID,
        sku_id=SKU_ID,
        severity=meta["severity"],
        title=meta["title"],
        message=message,
        file_path=file_path,
        line=max(1, line),
        cwe=meta["cwe"],
        remediation=meta["remediation"],
        evidence=evidence[:240],
    )


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    return val if isinstance(val, list) else [val]


def _audit_json_iam(data: dict[str, Any], raw: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()

    def add(rule_id: str, msg: str, pat: str, ev: str = "") -> None:
        if rule_id not in seen:
            seen.add(rule_id)
            findings.append(_make_finding(rule_id, msg, file_path, _find_line(raw, pat), ev))

    # Collect AWS-style statements (top-level, inline_policy, assume_role_policy, policy)
    statements: list[dict[str, Any]] = []
    for key in ("Statement", "statements"):
        if key in data:
            statements.extend(s for s in _as_list(data[key]) if isinstance(s, dict))
    for sub in ("policy", "trust_policy", "assume_role_policy", "permissions_policy"):
        if isinstance(data.get(sub), dict):
            statements.extend(s for s in _as_list(data[sub].get("Statement")) if isinstance(s, dict))

    for stmt in statements:
        effect = str(stmt.get("Effect", "Allow"))
        if effect.lower() != "allow":
            continue
        actions = [str(a).lower() for a in _as_list(stmt.get("Action"))]
        resources = [str(r) for r in _as_list(stmt.get("Resource"))]
        cond = stmt.get("Condition", {})
        cond_str = json.dumps(cond) if isinstance(cond, dict) else ""
        principal = stmt.get("Principal")

        # MCIAM-001: Wildcard * on *
        if any(a in {"*", "*:*"} for a in actions) and any(r == "*" for r in resources):
            add("MCIAM-001", "AWS IAM statement allows Action '*' on Resource '*'.", r"Action|Resource", "Allow * on *")

        # MCIAM-002: Unrestricted iam:PassRole
        if any(a in {"iam:passrole", "iam:*"} for a in actions):
            if any(r == "*" for r in resources) or "iam:PassedToService" not in cond_str:
                add("MCIAM-002", "iam:PassRole granted on '*' or without iam:PassedToService condition.", r"PassRole|iam:\*", "unrestricted iam:PassRole")

        # MCIAM-003: Cross-account or Principal '*' trust without ExternalId / PrincipalOrgID
        if principal is not None:
            p_str = json.dumps(principal)
            is_wildcard_principal = principal == "*" or '"*"' in p_str or "arn:aws:iam::" in p_str
            is_web_identity = "sts:assumerolewithwebidentity" in actions
            if principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*"):
                if "aws:PrincipalOrgID" not in cond_str and "sts:ExternalId" not in cond_str:
                    add("MCIAM-003", "AssumeRole trust policy allows Principal '*' without PrincipalOrgID or ExternalId.", r"Principal", p_str)
            elif not is_web_identity and is_wildcard_principal and "root" in p_str and data.get("cross_account") is not False:
                if "sts:ExternalId" not in cond_str and "aws:PrincipalOrgID" not in cond_str and "aws:MultiFactorAuthPresent" not in cond_str:
                    add("MCIAM-003", "Cross-account trust policy omits sts:ExternalId or aws:PrincipalOrgID condition.", r"Principal|AssumeRole", p_str)

        # MCIAM-004: OIDC AssumeRoleWithWebIdentity missing sub or aud
        if "sts:assumerolewithwebidentity" in actions:
            has_sub = bool(re.search(r":sub[\"']", cond_str))
            has_aud = bool(re.search(r":aud[\"']", cond_str))
            if not (has_sub and has_aud):
                add("MCIAM-004", "OIDC AssumeRoleWithWebIdentity trust policy missing strict :sub and :aud conditions.", r"AssumeRoleWithWebIdentity|Condition", cond_str or "missing Condition")

        # MCIAM-007: iam:CreateRole without PermissionsBoundary condition
        if any(a in {"iam:createrole", "iam:attachrolepolicy", "iam:putrolepolicy"} for a in actions):
            if "iam:PermissionsBoundary" not in cond_str and not data.get("permissions_boundary"):
                add("MCIAM-007", "Role-creation/modification statement lacks iam:PermissionsBoundary condition.", r"CreateRole|AttachRolePolicy|PutRolePolicy", str(actions))

        # MCIAM-009: Privilege escalation primitives
        matched_esc = [a for a in actions if a in ESCALATION_ACTIONS]
        if matched_esc and any(r == "*" for r in resources):
            add("MCIAM-009", f"IAM escalation primitives granted on Resource '*': {matched_esc}.", r"CreatePolicyVersion|PutUserPolicy|Attach|UpdateAssumeRolePolicy|setIamPolicy|roleAssignments", str(matched_esc))

        # MCIAM-015: Wildcard KMS Decrypt / Secrets Manager
        if any(a in {"kms:*", "kms:decrypt", "secretsmanager:getsecretvalue", "secretsmanager:*", "secretmanager.versions.access"} for a in actions):
            if any(r == "*" for r in resources) and "kms:ViaService" not in cond_str:
                add("MCIAM-015", "Wildcard KMS decrypt or Secrets Manager access granted across Resource '*'.", r"kms:|secretsmanager:|secretmanager", str(actions))

        # MCIAM-016: Audit log tampering
        matched_log = [a for a in actions if a in LOG_TAMPER_ACTIONS]
        if matched_log:
            add("MCIAM-016", f"Policy allows audit log tampering actions: {matched_log}.", r"StopLogging|DeleteTrail|sinks\.delete|diagnosticSettings", str(matched_log))

        # MCIAM-017: Privileged policy missing network perimeter condition
        if data.get("require_network_perimeter") is True or (
            any(a.startswith(("s3:", "kms:", "iam:", "secretsmanager:")) for a in actions) and data.get("is_privileged_policy") is True
        ):
            if not re.search(r"aws:SourceVpce|aws:SourceIp|aws:SourceVpc", cond_str):
                add("MCIAM-017", "Privileged IAM policy lacks aws:SourceVpce / aws:SourceIp perimeter condition.", r"Condition|Statement", "missing SourceVpce")

    # Role / Account-level governance attributes
    if data.get("role_type") in {"human_admin", "break_glass", "admin"} and data.get("require_mfa") is not True:
        if "aws:MultiFactorAuthPresent" not in raw:
            add("MCIAM-006", "Privileged human/admin role does not enforce MFA.", r"role_type|require_mfa", "MFA not required")
    if data.get("mfa_enforced") is False:
        add("MCIAM-006", "MFA enforcement explicitly disabled on privileged IAM profile.", r"mfa_enforced", "mfa_enforced=false")

    if data.get("delegated_role") is True and not data.get("permissions_boundary"):
        add("MCIAM-007", "Delegated IAM role missing permissions_boundary.", r"delegated_role|permissions_boundary", "missing permissions_boundary")

    if data.get("scp_enabled") is False or data.get("org_guardrails_enabled") is False:
        add("MCIAM-008", "Organization SCP or cloud guardrail deny policies disabled.", r"scp_enabled|org_guardrails_enabled", "SCP disabled")

    # MCIAM-005: Static keys
    if data.get("static_access_keys_enabled") is True or data.get("service_account_json_keys") is True or data.get("static_client_secret") is True:
        add("MCIAM-005", "Long-lived static access keys or service account JSON keys enabled.", r"static_access_keys|service_account_json_keys|static_client_secret", "static keys enabled")

    # MCIAM-010: MaxSessionDuration
    max_sess = data.get("MaxSessionDuration", data.get("max_session_duration", data.get("token_lifetime_seconds")))
    if isinstance(max_sess, (int, float)) and max_sess > 3600:
        add("MCIAM-010", f"MaxSessionDuration={max_sess}s exceeds 3600s zero-trust limit.", r"MaxSessionDuration|max_session_duration|token_lifetime_seconds", f"duration={max_sess}")

    # GCP IAM bindings (MCIAM-001, MCIAM-011, MCIAM-012)
    bindings = data.get("bindings", [])
    if isinstance(bindings, list):
        for b in bindings:
            if not isinstance(b, dict):
                continue
            role = str(b.get("role", ""))
            members = [str(m) for m in _as_list(b.get("members"))]
            if role in {"roles/owner", "roles/editor"}:
                add("MCIAM-001", f"GCP primitive broad role '{role}' assigned in IAM bindings.", r"roles/owner|roles/editor", role)
            if any(m in {"allUsers", "allAuthenticatedUsers"} for m in members):
                add("MCIAM-011", f"GCP IAM binding grants '{role}' to public principal ({members}).", r"allUsers|allAuthenticatedUsers", str(members))
            if any("compute@developer.gserviceaccount.com" in m or "@appspot.gserviceaccount.com" in m for m in members):
                if role in {"roles/editor", "roles/owner"} or b.get("broad_oauth_scope") is True:
                    add("MCIAM-012", f"GCP default service account bound to broad role '{role}'.", r"developer\.gserviceaccount\.com|appspot\.gserviceaccount\.com", str(members))

    # GCP Workload Identity Federation (MCIAM-004)
    wif = data.get("workload_identity_provider", {})
    if isinstance(wif, dict) and wif:
        attr_cond = str(wif.get("attribute_condition", ""))
        if not attr_cond or ("assertion.sub" not in attr_cond and "assertion.repository" not in attr_cond):
            add("MCIAM-004", "GCP Workload Identity Provider omits strict assertion.sub / assertion.repository attribute_condition.", r"workload_identity_provider|attribute_condition", attr_cond or "empty")

    # Azure RBAC & Entra ID (MCIAM-001, MCIAM-013, MCIAM-014)
    azure_assignments = data.get("role_assignments", data.get("azure_role_assignments", []))
    if isinstance(azure_assignments, list):
        for ra in azure_assignments:
            if not isinstance(ra, dict):
                continue
            rname = str(ra.get("role", ra.get("roleDefinitionName", "")))
            scope = str(ra.get("scope", ""))
            if rname == "Owner" and scope in {"/", "", "/subscriptions/*"}:
                add("MCIAM-001", f"Azure Owner role assigned at broad scope '{scope}'.", r"Owner|roleDefinitionName", f"{rname}@{scope}")
            if rname in {"Owner", "Contributor", "User Access Administrator"} and ra.get("pim_jit_eligible") is not True:
                if scope in {"/", "/subscriptions/*"} or re.match(r"^/subscriptions/[^/]+$", scope):
                    add("MCIAM-013", f"Azure permanent {rname} assignment at subscription/root scope without PIM JIT.", r"role_assignments|pim_jit_eligible|Owner|Contributor", f"{rname}@{scope}")

    graph_perms = data.get("graph_api_permissions", data.get("entra_app_permissions", []))
    if isinstance(graph_perms, list):
        risky_graph = [p for p in graph_perms if str(p) in {"RoleManagement.ReadWrite.Directory", "Application.ReadWrite.All", "Directory.ReadWrite.All", "AppRoleAssignment.ReadWrite.All"}]
        if risky_graph:
            add("MCIAM-014", f"Azure Entra ID app holds high-risk Graph API permissions: {risky_graph}.", r"ReadWrite\.(?:Directory|All)", str(risky_graph))

    # MCIAM-017: GCP VPC-SC / Network perimeter
    if data.get("vpc_sc_enabled") is False or data.get("network_perimeter_enforced") is False:
        add("MCIAM-017", "Cloud IAM network perimeter / VPC Service Controls explicitly disabled.", r"vpc_sc_enabled|network_perimeter_enforced", "perimeter disabled")

    # MCIAM-018: Root account hygiene
    if data.get("root_access_keys_present") is True or data.get("root_hardware_mfa") is False or data.get("root_used_in_automation") is True:
        add("MCIAM-018", "AWS Root account has active access keys, missing hardware MFA, or automated usage.", r"root_access_keys|root_hardware_mfa|root_used", "root hygiene violation")

    # MCIAM-019: Dormant credentials & Access Analyzer
    unused_days = data.get("unused_credential_days")
    if (isinstance(unused_days, (int, float)) and unused_days > 90) or data.get("access_analyzer_enabled") is False:
        add("MCIAM-019", f"Dormant credentials ({unused_days}d > 90d) or IAM Access Analyzer disabled.", r"unused_credential_days|access_analyzer_enabled", f"unused={unused_days}")

    # MCIAM-020: Cross-cloud federation bridge
    bridge = data.get("cross_cloud_federation", {})
    if isinstance(bridge, dict) and bridge:
        issuer = str(bridge.get("issuer_url", ""))
        if issuer.startswith("http://") or not bridge.get("allowed_audiences") or not bridge.get("tenant_id"):
            add("MCIAM-020", "Cross-cloud federation bridge uses non-HTTPS issuer or omits allowed_audiences/tenant_id pinning.", r"cross_cloud_federation|issuer_url|allowed_audiences", str(bridge))

    return findings


def _audit_hcl_or_text(content: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()

    def add(rule_id: str, msg: str, pat: str, ev: str = "") -> None:
        if rule_id not in seen:
            seen.add(rule_id)
            findings.append(_make_finding(rule_id, msg, file_path, _find_line(content, pat), ev))

    # MCIAM-001: Wildcard *:* or roles/owner
    if re.search(r'actions?\s*[:=]\s*\[\s*"\*(?::\*)?"\s*\]', content, re.I) and re.search(r'resources?\s*[:=]\s*\[\s*"\*"\s*\]', content, re.I):
        add("MCIAM-001", "Terraform/IAM policy grants wildcard '*' action on '*' resource.", r'actions?\s*[:=]', "* on *")
    if re.search(r'role\s*[:=]\s*"roles/(?:owner|editor)"', content):
        add("MCIAM-001", "Terraform GCP IAM binding grants primitive roles/owner or roles/editor.", r"roles/(?:owner|editor)", "GCP primitive role")

    # MCIAM-002: iam:PassRole without PassedToService
    if re.search(r"iam:PassRole", content, re.I) and "iam:PassedToService" not in content:
        add("MCIAM-002", "iam:PassRole configured without iam:PassedToService condition.", r"iam:PassRole", "unrestricted iam:PassRole")

    # MCIAM-003: Wildcard Principal in trust policy
    if re.search(r'Principal["\']?\s*[:=]\s*["\']?\*["\']?', content) or re.search(r'identifiers\s*=\s*\[\s*"\*"\s*\]', content):
        if "sts:ExternalId" not in content and "aws:PrincipalOrgID" not in content:
            add("MCIAM-003", "Trust policy allows '*' principal without ExternalId or PrincipalOrgID.", r"Principal|identifiers", "Principal=*")

    # MCIAM-004: OIDC provider without sub/aud
    if re.search(r"AssumeRoleWithWebIdentity|google_iam_workload_identity_pool_provider", content):
        if not (re.search(r":sub|assertion\.sub|assertion\.repository", content) and re.search(r":aud|allowed_audiences|attribute_condition", content)):
            add("MCIAM-004", "OIDC/WIF trust configuration missing strict sub/aud claim binding.", r"AssumeRoleWithWebIdentity|workload_identity_pool_provider", "missing OIDC sub/aud")

    # MCIAM-005: Static access keys / GCP SA JSON keys
    if re.search(r'resource\s+"(?:aws_iam_access_key|google_service_account_key|azuread_application_password)"', content):
        add("MCIAM-005", "Terraform provisions static long-lived IAM/Service Account key resource.", r"aws_iam_access_key|google_service_account_key|azuread_application_password", "static key resource")

    # MCIAM-006: Admin role without MFA
    if re.search(r"mfa_enforced\s*[:=]\s*false\b", content, re.I):
        add("MCIAM-006", "MFA enforcement disabled in IAM configuration.", r"mfa_enforced", "mfa_enforced=false")

    # MCIAM-007: aws_iam_role missing permissions_boundary
    if re.search(r'resource\s+"aws_iam_role"', content) and "permissions_boundary" not in content:
        add("MCIAM-007", "Terraform aws_iam_role omits permissions_boundary guardrail.", r'resource\s+"aws_iam_role"', "missing permissions_boundary")

    # MCIAM-008: SCP disabled
    if re.search(r"scp_enabled\s*[:=]\s*false\b", content, re.I):
        add("MCIAM-008", "AWS Organization SCP guardrails disabled.", r"scp_enabled", "scp_enabled=false")

    # MCIAM-009: Escalation actions
    if re.search(r"iam:(?:CreatePolicyVersion|PutUserPolicy|AttachRolePolicy|UpdateAssumeRolePolicy)|resourcemanager\.projects\.setIamPolicy", content, re.I):
        add("MCIAM-009", "IAM privilege escalation primitive found in HCL/YAML policy.", r"CreatePolicyVersion|PutUserPolicy|AttachRolePolicy|UpdateAssumeRolePolicy|setIamPolicy", "escalation action")

    # MCIAM-010: max_session_duration > 3600
    m_dur = re.search(r"max_session_duration\s*[:=]\s*(\d+)", content, re.I)
    if m_dur and int(m_dur.group(1)) > 3600:
        add("MCIAM-010", f"max_session_duration={m_dur.group(1)} exceeds 3600 seconds.", r"max_session_duration", m_dur.group(0))

    # MCIAM-011: GCP public binding
    if re.search(r'\b(?:allUsers|allAuthenticatedUsers)\b', content):
        add("MCIAM-011", "GCP public IAM principal (allUsers/allAuthenticatedUsers) detected.", r"allUsers|allAuthenticatedUsers", "public GCP binding")

    # MCIAM-012: GCP default compute SA
    if re.search(r"compute@developer\.gserviceaccount\.com|@appspot\.gserviceaccount\.com", content):
        add("MCIAM-012", "GCP default Compute/AppEngine service account referenced.", r"developer\.gserviceaccount\.com|appspot\.gserviceaccount\.com", "default GCP SA")

    # MCIAM-013: Azure permanent Owner/Contributor
    if re.search(r'resource\s+"azurerm_role_assignment"', content) and re.search(r'role_definition_name\s*=\s*"(?:Owner|Contributor|User Access Administrator)"', content):
        if "pim_jit_eligible" not in content:
            add("MCIAM-013", "Permanent Azure Owner/Contributor role assignment without PIM JIT.", r"azurerm_role_assignment", "permanent Azure role")

    # MCIAM-014: Azure Graph API broad permissions
    if re.search(r"RoleManagement\.ReadWrite\.Directory|Application\.ReadWrite\.All|Directory\.ReadWrite\.All", content):
        add("MCIAM-014", "High-risk Microsoft Graph API directory write permission detected.", r"ReadWrite\.(?:Directory|All)", "Graph API write")

    # MCIAM-015: Wildcard KMS / Secrets
    if re.search(r"kms:Decrypt|kms:\*|secretsmanager:GetSecretValue", content, re.I) and re.search(r'resources?\s*[:=]\s*\[\s*"\*"\s*\]', content, re.I):
        add("MCIAM-015", "Wildcard KMS decrypt or Secrets Manager access across '*'.", r"kms:|secretsmanager:", "wildcard kms/secrets")

    # MCIAM-016: Log tampering
    if re.search(r"cloudtrail:StopLogging|cloudtrail:DeleteTrail|logging\.sinks\.delete|diagnosticSettings/delete", content, re.I):
        add("MCIAM-016", "Audit log tampering permission found in IAM policy.", r"StopLogging|DeleteTrail|sinks\.delete|diagnosticSettings", "log tampering")

    # MCIAM-017: VPC-SC disabled
    if re.search(r"vpc_sc_enabled\s*[:=]\s*false\b", content, re.I):
        add("MCIAM-017", "VPC Service Controls / network perimeter disabled.", r"vpc_sc_enabled", "vpc_sc_enabled=false")

    # MCIAM-018: Root MFA missing
    if re.search(r"root_hardware_mfa\s*[:=]\s*false\b|root_access_keys_present\s*[:=]\s*true\b", content, re.I):
        add("MCIAM-018", "AWS root hardware MFA missing or root access keys present.", r"root_hardware_mfa|root_access_keys", "root hygiene")

    # MCIAM-019: Access Analyzer disabled
    if re.search(r"access_analyzer_enabled\s*[:=]\s*false\b", content, re.I):
        add("MCIAM-019", "IAM Access Analyzer disabled.", r"access_analyzer_enabled", "access_analyzer_enabled=false")

    # MCIAM-020: Non-HTTPS OIDC issuer
    if re.search(r'issuer_url\s*[:=]\s*"http://', content, re.I):
        add("MCIAM-020", "Cross-cloud federation issuer_url uses cleartext http://.", r"issuer_url", "http:// issuer")

    return findings


def audit_content(content: str, file_path: str = "<memory>") -> list[Finding]:
    stripped = content.strip()
    if not stripped:
        return []
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, dict):
                return _audit_json_iam(parsed, content, file_path)
        except json.JSONDecodeError:
            pass
    return _audit_hcl_or_text(content, file_path)


def audit_file(path: Path) -> list[Finding]:
    text = path.read_text(encoding="utf-8", errors="replace")
    return audit_content(text, str(path))


def audit_path(target: Path) -> list[Finding]:
    if target.is_file():
        return audit_file(target)
    findings: list[Finding] = []
    exts = {".json", ".tf", ".hcl", ".yaml", ".yml"}
    for file_path in sorted(target.rglob("*")):
        if file_path.is_file() and file_path.suffix.lower() in exts:
            findings.extend(audit_file(file_path))
    return findings


def build_report(target: str, findings: list[Finding]) -> dict[str, Any]:
    counts = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    payload = {
        "tool": {"id": TOOL_ID, "sku": SKU_ID, "name": PRODUCT_NAME, "version": VERSION, "pillar": PILLAR},
        "target": target,
        "summary": {"total_findings": len(findings), "by_severity": counts, "rules_evaluated": len(RULE_METADATA)},
        "findings": [f.to_dict() for f in findings],
    }
    payload["sha256"] = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"{PRODUCT_NAME} ({SKU_ID}/{TOOL_ID}) — Multi-Cloud IAM Security Auditor")
    parser.add_argument("target", help="File or directory to audit (AWS/GCP/Azure JSON, Terraform .tf, YAML)")
    parser.add_argument("--fail-on", default="HIGH", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"])
    parser.add_argument("--json-out", help="Optional path to write JSON report")
    args = parser.parse_args(argv)

    target_path = Path(args.target)
    if not target_path.exists():
        print(f"[ERROR] Target not found: {target_path}", file=sys.stderr)
        return 2

    findings = audit_path(target_path)
    report = build_report(str(target_path), findings)
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.json_out:
        Path(args.json_out).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if args.fail_on == "NONE":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    return 1 if any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
