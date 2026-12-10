#!/usr/bin/env python3
"""
Azure Entra ID & AKS RBAC Zero-Trust Hardening Auditor
======================================================
Pillar III of Book206_EN (aligned with LS-119 / tool_255).

Deterministic, zero-dependency Python 3.11+ static auditor implementing
15 Azure Entra ID and AKS Kubernetes RBAC rules (AZENT-001 through AZENT-015).

Supported native formats:
  - Entra ID Conditional Access / PIM / OAuth / AKS JSON (.json)
  - Azure Terraform HCL (.tf) & Bicep (.bicep)
  - Kubernetes RBAC / ClusterRoleBinding / NetworkPolicy YAML (.yaml / .yml)

Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B azure_entra_aks_auditor.py \
      --target ./azure_infra --json azure_report.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

TOOL_NAME = "AzureEntraAKSAuditor"
TOOL_VERSION = "1.0.0"

PRIVILEGED_ENTRA_ROLES = {
    "global administrator",
    "privileged role administrator",
    "security administrator",
    "application administrator",
    "cloud application administrator",
    "owner",
    "user access administrator",
}

HIGH_RISK_OAUTH_SCOPES = {
    "application.readwrite.all",
    "directory.readwrite.all",
    "rolemanagement.readwrite.directory",
    "mail.read",
    "mail.readwrite",
    "files.readwrite.all",
}

RULE_CATALOG: dict[str, dict[str, Any]] = {
    "AZENT-001": {
        "title": "Entra ID Conditional Access Missing Phishing-Resistant MFA for Privileged Roles",
        "severity": "CRITICAL",
        "compliance": ["NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.5", "PCI-DSS 4.0 Req 8.4"],
        "remediation": (
            "Enforce Entra ID Authentication Strength 'Phishing-resistant MFA' (FIDO2, Windows Hello "
            "for Business, or Certificate-Based Auth) on all Directory Admin and Azure RBAC roles."
        ),
    },
    "AZENT-002": {
        "title": "Legacy Authentication Protocols Not Blocked in Conditional Access",
        "severity": "HIGH",
        "compliance": ["NIST SP 800-207", "SOC 2 CC6.1", "PCI-DSS 4.0 Req 8.4"],
        "remediation": (
            "Create an enforced Conditional Access policy targeting clientAppTypes=['exchangeActiveSync', 'other'] "
            "with builtInControls=['block'] for All Users."
        ),
    },
    "AZENT-003": {
        "title": "Permanent Standing Global Admin / Subscription Owner Instead of Entra PIM JIT",
        "severity": "CRITICAL",
        "compliance": ["NIST SP 800-207", "SOC 2 CC6.2", "ISO 27001:2022 A.8.2", "PCI-DSS 4.0 Req 7.2"],
        "remediation": (
            "Convert all standing Global Administrator, Privileged Role Administrator, and Subscription "
            "Owner assignments to Entra ID PIM Eligible assignments requiring MFA, approval, and <= 4h TTL."
        ),
    },
    "AZENT-004": {
        "title": "Enterprise App / Service Principal Using Long-Lived Client Secrets (> 90 Days)",
        "severity": "HIGH",
        "compliance": ["NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.5", "PCI-DSS 4.0 Req 8.6"],
        "remediation": (
            "Replace static client secrets with OIDC Federated Identity Credentials (Workload Identity "
            "Federation) or enforce <= 90-day automated certificate rotation via Key Vault."
        ),
    },
    "AZENT-005": {
        "title": "Unrestricted User Consent to Third-Party OAuth Apps (Illicit Consent Grant Risk)",
        "severity": "CRITICAL",
        "compliance": ["SOC 2 CC6.1", "ISO 27001:2022 A.8.3", "NIST SP 800-207"],
        "remediation": (
            "Disable default user consent for high-privilege Graph scopes (Application.ReadWrite.All, "
            "Directory.ReadWrite.All, Mail.Read) and require Admin Consent Workflow."
        ),
    },
    "AZENT-006": {
        "title": "Missing Entra ID Identity Protection Risk-Based Conditional Access Policies",
        "severity": "HIGH",
        "compliance": ["NIST SP 800-207", "SOC 2 CC7.2", "ISO 27001:2022 A.8.5"],
        "remediation": (
            "Enable Identity Protection Conditional Access policies blocking or requiring password "
            "reset on high userRiskLevels and phishing-resistant MFA on medium/high signInRiskLevels."
        ),
    },
    "AZENT-007": {
        "title": "AKS Local Kubernetes Accounts Enabled (Admin Bypass of Entra ID)",
        "severity": "CRITICAL",
        "compliance": ["NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.2", "PCI-DSS 4.0 Req 7.2"],
        "remediation": (
            "Set local_account_disabled = true (disableLocalAccounts: true in Bicep) on every AKS "
            "cluster to block 'az aks get-credentials --admin' Entra ID bypass."
        ),
    },
    "AZENT-008": {
        "title": "AKS Cluster Not Enforcing Azure RBAC for Kubernetes Authorization",
        "severity": "HIGH",
        "compliance": ["NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.3"],
        "remediation": (
            "Enable azure_active_directory_role_based_access_control with managed = true and "
            "azure_rbac_enabled = true on all AKS clusters."
        ),
    },
    "AZENT-009": {
        "title": "AKS API Server Publicly Exposed Without Private Cluster or Authorized IP Ranges",
        "severity": "CRITICAL",
        "compliance": ["NIST SP 800-207", "SOC 2 CC6.6", "ISO 27001:2022 A.8.22", "PCI-DSS 4.0 Req 1.3"],
        "remediation": (
            "Enable private_cluster_enabled = true (or API Server VNet Integration) and strictly "
            "scope api_server_access_profile.authorized_ip_ranges to corporate/CI egress CIDRs."
        ),
    },
    "AZENT-010": {
        "title": "AKS Using Legacy Service Principal Instead of Azure AD Workload Identity",
        "severity": "HIGH",
        "compliance": ["NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.5"],
        "remediation": (
            "Enable oidc_issuer_enabled = true and workload_identity_enabled = true on AKS and "
            "decommission legacy Service Principals and aad-pod-identity."
        ),
    },
    "AZENT-011": {
        "title": "Over-Permissive K8s ClusterRoleBinding Granting cluster-admin or Wildcard */*",
        "severity": "CRITICAL",
        "compliance": ["NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.2", "PCI-DSS 4.0 Req 7.2"],
        "remediation": (
            "Revoke cluster-admin and wildcard verbs/resources bindings from broad Entra ID groups "
            "and system:authenticated; scope workload roles to dedicated namespaces."
        ),
    },
    "AZENT-012": {
        "title": "AKS Missing Azure Policy Add-On / Pod Security Standards Restricted Enforcement",
        "severity": "HIGH",
        "compliance": ["SOC 2 CC8.1", "ISO 27001:2022 A.8.9", "PCI-DSS 4.0 Req 2.2"],
        "remediation": (
            "Enable azure_policy_enabled = true and enforce Kubernetes Pod Security Admission "
            "(pod-security.kubernetes.io/enforce: restricted) on workload namespaces."
        ),
    },
    "AZENT-013": {
        "title": "AKS Lacking Key Vault CSI Secret Store Driver or KMS etcd Encryption",
        "severity": "HIGH",
        "compliance": ["SOC 2 CC6.1", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 3.5", "HIPAA 164.312(a)(2)(iv)"],
        "remediation": (
            "Enable key_vault_secrets_provider (CSI driver with secret rotation) and enable "
            "Azure Key Vault KMS etcd encryption (key_management_service) on AKS."
        ),
    },
    "AZENT-014": {
        "title": "AKS Network Policy Disabled Enabling Flat Pod Network & IMDS Credential Theft",
        "severity": "CRITICAL",
        "compliance": ["NIST SP 800-207", "SOC 2 CC6.6", "ISO 27001:2022 A.8.22", "PCI-DSS 4.0 Req 1.3"],
        "remediation": (
            "Configure network_policy = 'cilium' or 'calico' with default-deny NetworkPolicies "
            "blocking pod egress to Azure IMDS (169.254.169.254/32)."
        ),
    },
    "AZENT-015": {
        "title": "Missing Entra ID Diagnostic Logs & AKS kube-audit-admin / Defender Telemetry",
        "severity": "HIGH",
        "compliance": ["SOC 2 CC7.2", "ISO 27001:2022 A.8.15", "PCI-DSS 4.0 Req 10.2", "HIPAA 164.312(b)"],
        "remediation": (
            "Stream Entra ID SignInLogs and AuditLogs plus AKS kube-audit-admin diagnostic categories "
            "to Log Analytics/SIEM and enable Microsoft Defender for Containers."
        ),
    },
}


@dataclass
class AzureFinding:
    rule_id: str
    title: str
    severity: str
    resource: str
    file_path: str
    line: int
    message: str
    remediation: str
    compliance: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _make_finding(
    rule_id: str,
    resource: str,
    file_path: str,
    line: int,
    message: str,
    metadata: dict[str, Any] | None = None,
) -> AzureFinding:
    spec = RULE_CATALOG[rule_id]
    return AzureFinding(
        rule_id=rule_id,
        title=spec["title"],
        severity=spec["severity"],
        resource=resource,
        file_path=file_path,
        line=line,
        message=message,
        remediation=spec["remediation"],
        compliance=list(spec["compliance"]),
        metadata=metadata or {},
    )


# ---------------------------------------------------------------------------
# JSON Snapshot Auditor (AZENT-001 .. AZENT-015)
# ---------------------------------------------------------------------------


def audit_azure_json_data(data: dict[str, Any], file_path: str = "<memory>") -> list[AzureFinding]:
    """Audit Entra ID Conditional Access, PIM, OAuth apps, and AKS JSON snapshots."""
    findings: list[AzureFinding] = []
    if not isinstance(data, dict):
        return findings

    # Conditional Access policies: AZENT-001, AZENT-002, AZENT-006
    ca_policies = data.get("conditional_access_policies")
    if isinstance(ca_policies, list):
        has_phishing_resistant_admin = False
        has_legacy_block = False
        has_user_risk_policy = False
        has_signin_risk_policy = False

        for pol in ca_policies:
            if not isinstance(pol, dict):
                continue
            state = str(pol.get("state", "")).lower()
            if state != "enabled":
                continue
            cond = pol.get("conditions", {}) or {}
            grant = pol.get("grantControls", {}) or {}
            auth_strength = str(grant.get("authenticationStrength", "")).lower()
            built_in = [str(c).lower() for c in grant.get("builtInControls", [])]
            client_apps = [str(c).lower() for c in cond.get("clientAppTypes", [])]
            user_risks = [str(r).lower() for r in cond.get("userRiskLevels", [])]
            signin_risks = [str(r).lower() for r in cond.get("signInRiskLevels", [])]
            users = cond.get("users", {}) or {}
            inc_roles = users.get("includeRoles", []) or []
            inc_users = [str(u).lower() for u in users.get("includeUsers", [])]

            if ("phishing-resistant" in auth_strength or "fido2" in auth_strength) and (
                inc_roles or "all" in inc_users
            ):
                has_phishing_resistant_admin = True
            if "block" in built_in and (
                "exchangeactivesync" in client_apps and "other" in client_apps
            ):
                has_legacy_block = True
            if "high" in user_risks and ("block" in built_in or "passwordchange" in built_in):
                has_user_risk_policy = True
            if ("high" in signin_risks or "medium" in signin_risks) and (
                "mfa" in built_in or "block" in built_in or "phishing-resistant" in auth_strength
            ):
                has_signin_risk_policy = True

        if not has_phishing_resistant_admin:
            findings.append(
                _make_finding(
                    "AZENT-001",
                    "entra-conditional-access/admin-mfa",
                    file_path,
                    1,
                    "No enabled Conditional Access policy enforces phishing-resistant MFA (FIDO2/CBA) for privileged roles.",
                )
            )
        if not has_legacy_block:
            findings.append(
                _make_finding(
                    "AZENT-002",
                    "entra-conditional-access/legacy-auth",
                    file_path,
                    1,
                    "No enabled Conditional Access policy blocks legacy authentication (exchangeActiveSync & other).",
                )
            )
        if not (has_user_risk_policy and has_signin_risk_policy):
            findings.append(
                _make_finding(
                    "AZENT-006",
                    "entra-conditional-access/identity-protection",
                    file_path,
                    1,
                    f"Missing Identity Protection risk-based CA policies (userRisk={has_user_risk_policy}, "
                    f"signInRisk={has_signin_risk_policy}).",
                )
            )

    # AZENT-003: Standing Privileged Roles instead of Entra PIM JIT
    for ra in data.get("role_assignments", []):
        if not isinstance(ra, dict):
            continue
        role = str(ra.get("role_name", "")).lower()
        assignment_type = str(ra.get("assignment_type", "permanent")).lower()
        is_break_glass = bool(ra.get("is_break_glass", False))
        if role in PRIVILEGED_ENTRA_ROLES and assignment_type in ("permanent", "active_permanent") and not is_break_glass:
            findings.append(
                _make_finding(
                    "AZENT-003",
                    f"{ra.get('principal', 'unknown')}:{ra.get('role_name')}",
                    file_path,
                    1,
                    f"Permanent standing '{ra.get('role_name')}' assignment on '{ra.get('principal')}' instead of PIM JIT eligible.",
                )
            )

    # AZENT-004: Enterprise App / Service Principal long-lived client secrets (> 90 days)
    for app in data.get("enterprise_apps", []):
        if not isinstance(app, dict):
            continue
        app_name = str(app.get("display_name", "enterprise-app"))
        has_fic = bool(app.get("federated_identity_credentials", False))
        for secret in app.get("client_secrets", []):
            if not isinstance(secret, dict):
                continue
            ttl = int(secret.get("ttl_days", 365))
            if ttl > 90 or not has_fic:
                if ttl > 90:
                    findings.append(
                        _make_finding(
                            "AZENT-004",
                            app_name,
                            file_path,
                            1,
                            f"Service Principal '{app_name}' uses static client secret with {ttl}-day TTL (> 90d); migrate to Federated Identity Credentials.",
                        )
                    )

    # AZENT-005: Unrestricted user OAuth consent
    consent = data.get("oauth_consent_policy")
    if isinstance(consent, dict):
        allow_all_user = bool(consent.get("users_can_consent_to_any_app", False))
        unreviewed_scopes = [
            s for s in consent.get("user_consentable_scopes", []) if str(s).lower() in HIGH_RISK_OAUTH_SCOPES
        ]
        admin_workflow = bool(consent.get("admin_consent_workflow_enabled", False))
        if allow_all_user or unreviewed_scopes or not admin_workflow:
            findings.append(
                _make_finding(
                    "AZENT-005",
                    "entra-oauth-consent-policy",
                    file_path,
                    1,
                    f"Over-permissive OAuth user consent (allow_all={allow_all_user}, "
                    f"high_risk_scopes={unreviewed_scopes}, admin_workflow={admin_workflow}).",
                )
            )

    # AKS Clusters: AZENT-007 .. AZENT-010, AZENT-012 .. AZENT-015
    for aks in data.get("aks_clusters", []):
        if not isinstance(aks, dict):
            continue
        cname = str(aks.get("name", "aks-cluster"))

        if not bool(aks.get("disable_local_accounts", False)):
            findings.append(
                _make_finding(
                    "AZENT-007",
                    cname,
                    file_path,
                    1,
                    f"AKS cluster '{cname}' allows local Kubernetes admin accounts (disable_local_accounts=false).",
                )
            )
        if not (bool(aks.get("entra_managed", False)) and bool(aks.get("azure_rbac_enabled", False))):
            findings.append(
                _make_finding(
                    "AZENT-008",
                    cname,
                    file_path,
                    1,
                    f"AKS cluster '{cname}' does not enforce managed Entra ID + Azure RBAC for Kubernetes Authorization.",
                )
            )
        private_cluster = bool(aks.get("private_cluster_enabled", False))
        auth_ips = aks.get("authorized_ip_ranges", []) or []
        if not private_cluster and (not auth_ips or "0.0.0.0/0" in auth_ips):
            findings.append(
                _make_finding(
                    "AZENT-009",
                    cname,
                    file_path,
                    1,
                    f"AKS cluster '{cname}' API server is publicly exposed without private_cluster_enabled or scoped authorized_ip_ranges.",
                )
            )
        if not (bool(aks.get("oidc_issuer_enabled", False)) and bool(aks.get("workload_identity_enabled", False))) or bool(
            aks.get("uses_legacy_service_principal", False)
        ):
            findings.append(
                _make_finding(
                    "AZENT-010",
                    cname,
                    file_path,
                    1,
                    f"AKS cluster '{cname}' lacks OIDC Workload Identity or still uses legacy Service Principal/pod-managed identity.",
                )
            )
        if not (bool(aks.get("azure_policy_enabled", False)) and bool(aks.get("pss_restricted_enforced", False))):
            findings.append(
                _make_finding(
                    "AZENT-012",
                    cname,
                    file_path,
                    1,
                    f"AKS cluster '{cname}' missing Azure Policy add-on or Pod Security Standards Restricted enforcement.",
                )
            )
        if not (bool(aks.get("key_vault_csi_enabled", False)) and bool(aks.get("etcd_kms_enabled", False))):
            findings.append(
                _make_finding(
                    "AZENT-013",
                    cname,
                    file_path,
                    1,
                    f"AKS cluster '{cname}' missing Key Vault CSI Secret Store Driver or KMS etcd encryption.",
                )
            )
        net_pol = str(aks.get("network_policy", "none")).lower()
        imds_blocked = bool(aks.get("imds_egress_blocked", False))
        if net_pol in ("", "none", "disabled") or not imds_blocked:
            findings.append(
                _make_finding(
                    "AZENT-014",
                    cname,
                    file_path,
                    1,
                    f"AKS cluster '{cname}' network_policy='{net_pol}', imds_egress_blocked={imds_blocked} (flat pod network / IMDS risk).",
                )
            )
        if not (
            bool(aks.get("kube_audit_admin_enabled", False))
            and bool(aks.get("defender_for_containers_enabled", False))
        ):
            findings.append(
                _make_finding(
                    "AZENT-015",
                    cname,
                    file_path,
                    1,
                    f"AKS cluster '{cname}' missing kube-audit-admin diagnostic logs or Defender for Containers telemetry.",
                )
            )

    # K8s RBAC JSON bindings: AZENT-011
    for crb in data.get("k8s_rbac_bindings", []):
        if not isinstance(crb, dict):
            continue
        bname = str(crb.get("name", "rbac-binding"))
        role_ref = str(crb.get("role_ref", "")).lower()
        verbs = [str(v) for v in crb.get("verbs", [])]
        resources = [str(r) for r in crb.get("resources", [])]
        subjects = [str(s).lower() for s in crb.get("subjects", [])]
        broad_subject = any(
            s in ("system:authenticated", "system:unauthenticated", "all-developers", "everyone")
            for s in subjects
        )
        if role_ref == "cluster-admin" or ("*" in verbs and "*" in resources) or broad_subject:
            findings.append(
                _make_finding(
                    "AZENT-011",
                    bname,
                    file_path,
                    1,
                    f"Over-permissive Kubernetes RBAC '{bname}' (role={role_ref}, subjects={subjects}).",
                )
            )

    # Entra ID Diagnostic Logs: AZENT-015
    entra_diag = data.get("entra_diagnostics")
    if isinstance(entra_diag, dict):
        if not (
            bool(entra_diag.get("signin_logs_exported", False))
            and bool(entra_diag.get("audit_logs_exported", False))
        ):
            findings.append(
                _make_finding(
                    "AZENT-015",
                    "entra-id-diagnostics",
                    file_path,
                    1,
                    "Entra ID SignInLogs and/or AuditLogs diagnostic export to SIEM/Log Analytics is disabled.",
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Azure Terraform HCL & Bicep Static Auditor (.tf / .bicep)
# ---------------------------------------------------------------------------


def audit_azure_iac(text: str, file_path: str = "<memory.tf>") -> list[AzureFinding]:
    """Audit Azure Terraform HCL (azurerm_kubernetes_cluster) & Bicep (managedClusters)."""
    findings: list[AzureFinding] = []

    # Terraform azurerm_kubernetes_cluster
    for m in re.finditer(r'resource\s+"azurerm_kubernetes_cluster"\s+"([^"]+)"\s*\{', text):
        name = f"azurerm_kubernetes_cluster.{m.group(1)}"
        line = text.count("\n", 0, m.start()) + 1
        block = text[m.start() : m.start() + 3500]
        if not re.search(r"local_account_disabled\s*=\s*true", block):
            findings.append(
                _make_finding("AZENT-007", name, file_path, line, "AKS Terraform omits local_account_disabled = true.")
            )
        if not re.search(r"azure_rbac_enabled\s*=\s*true", block):
            findings.append(
                _make_finding("AZENT-008", name, file_path, line, "AKS Terraform omits azure_rbac_enabled = true.")
            )
        if not re.search(r"private_cluster_enabled\s*=\s*true", block) and "authorized_ip_ranges" not in block:
            findings.append(
                _make_finding(
                    "AZENT-009",
                    name,
                    file_path,
                    line,
                    "AKS Terraform lacks private_cluster_enabled = true and authorized_ip_ranges.",
                )
            )
        if not (
            re.search(r"oidc_issuer_enabled\s*=\s*true", block)
            and re.search(r"workload_identity_enabled\s*=\s*true", block)
        ):
            findings.append(
                _make_finding(
                    "AZENT-010",
                    name,
                    file_path,
                    line,
                    "AKS Terraform lacks oidc_issuer_enabled = true and workload_identity_enabled = true.",
                )
            )
        if not re.search(r"azure_policy_enabled\s*=\s*true", block):
            findings.append(
                _make_finding("AZENT-012", name, file_path, line, "AKS Terraform lacks azure_policy_enabled = true.")
            )
        if "key_vault_secrets_provider" not in block:
            findings.append(
                _make_finding("AZENT-013", name, file_path, line, "AKS Terraform omits key_vault_secrets_provider block.")
            )
        if re.search(r'network_policy\s*=\s*"none"', block) or "network_policy" not in block:
            findings.append(
                _make_finding("AZENT-014", name, file_path, line, "AKS Terraform omits network_policy (cilium/calico).")
            )

    # Bicep Microsoft.ContainerService/managedClusters
    for m in re.finditer(r"resource\s+(\w+)\s+'Microsoft\.ContainerService/managedClusters@[^']+'", text):
        name = f"bicep:{m.group(1)}"
        line = text.count("\n", 0, m.start()) + 1
        block = text[m.start() : m.start() + 3500]
        if not re.search(r"disableLocalAccounts:\s*true", block):
            findings.append(
                _make_finding("AZENT-007", name, file_path, line, "AKS Bicep omits disableLocalAccounts: true.")
            )
        if not re.search(r"enableAzureRBAC:\s*true", block):
            findings.append(
                _make_finding("AZENT-008", name, file_path, line, "AKS Bicep omits enableAzureRBAC: true.")
            )
        if not re.search(r"enablePrivateCluster:\s*true", block):
            findings.append(
                _make_finding("AZENT-009", name, file_path, line, "AKS Bicep omits enablePrivateCluster: true.")
            )

    return findings


# ---------------------------------------------------------------------------
# Kubernetes RBAC YAML Static Auditor (.yaml / .yml)
# ---------------------------------------------------------------------------


def audit_k8s_rbac_yaml(text: str, file_path: str = "<memory.yaml>") -> list[AzureFinding]:
    """Audit Kubernetes ClusterRoleBinding and ClusterRole YAML manifests."""
    findings: list[AzureFinding] = []
    docs = re.split(r"(?m)^---\s*$", text)
    for doc in docs:
        if not doc.strip():
            continue
        kind_m = re.search(r"(?m)^\s*kind:\s*(ClusterRoleBinding|ClusterRole)\s*$", doc)
        if not kind_m:
            continue
        kind = kind_m.group(1)
        name_m = re.search(r"(?m)^\s*name:\s*([A-Za-z0-9_.:-]+)\s*$", doc)
        rname = name_m.group(1) if name_m else kind
        if kind == "ClusterRoleBinding":
            if re.search(r"name:\s*cluster-admin\b", doc) or re.search(
                r"name:\s*system:(authenticated|unauthenticated)\b", doc
            ):
                findings.append(
                    _make_finding(
                        "AZENT-011",
                        f"ClusterRoleBinding/{rname}",
                        file_path,
                        1,
                        f"ClusterRoleBinding '{rname}' grants cluster-admin or binds broad system:authenticated subject.",
                    )
                )
        elif kind == "ClusterRole":
            if re.search(r'verbs:\s*\[.*"\*".*\]', doc) and re.search(r'resources:\s*\[.*"\*".*\]', doc):
                findings.append(
                    _make_finding(
                        "AZENT-011",
                        f"ClusterRole/{rname}",
                        file_path,
                        1,
                        f"ClusterRole '{rname}' grants wildcard verbs ['*'] on wildcard resources ['*'].",
                    )
                )
    return findings


def audit_path(target: Path) -> list[AzureFinding]:
    findings: list[AzureFinding] = []
    files = [target] if target.is_file() else sorted(target.rglob("*"))
    for fp in files:
        if not fp.is_file():
            continue
        suffix = fp.suffix.lower()
        if suffix == ".json":
            try:
                data = json.loads(fp.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                continue
            if isinstance(data, dict) and any(
                k in data
                for k in (
                    "conditional_access_policies",
                    "role_assignments",
                    "enterprise_apps",
                    "oauth_consent_policy",
                    "aks_clusters",
                    "k8s_rbac_bindings",
                    "entra_diagnostics",
                )
            ):
                findings.extend(audit_azure_json_data(data, str(fp)))
        elif suffix in (".tf", ".bicep"):
            try:
                text = fp.read_text(encoding="utf-8")
            except OSError:
                continue
            findings.extend(audit_azure_iac(text, str(fp)))
        elif suffix in (".yaml", ".yml"):
            try:
                text = fp.read_text(encoding="utf-8")
            except OSError:
                continue
            findings.extend(audit_k8s_rbac_yaml(text, str(fp)))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Azure Entra ID & AKS RBAC Auditor (AZENT-001..015)")
    parser.add_argument("--target", required=True, help="Target file or directory to audit")
    parser.add_argument("--json", dest="json_out", help="Optional JSON report output path")
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"ERROR: target path does not exist: {target}", file=sys.stderr)
        return 2

    findings = audit_path(target)
    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "finding_count": len(findings),
        "findings": [f.to_dict() for f in findings],
    }
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"[{TOOL_NAME}] Findings={len(findings)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
