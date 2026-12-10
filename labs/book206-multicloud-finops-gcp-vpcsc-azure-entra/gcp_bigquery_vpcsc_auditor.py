#!/usr/bin/env python3
"""
GCP BigQuery & VPC Service Controls Zero-Trust Perimeter Auditor
================================================================
Pillar II of Book206_EN (aligned with LS-118 / tool_254).

Deterministic, zero-dependency Python 3.11+ static auditor implementing
15 GCP zero-trust perimeter and BigQuery data governance rules
(GCPVSC-001 through GCPVSC-015).

Supported native formats:
  - GCP perimeter/IAM/BigQuery JSON snapshots (.json)
  - Terraform HCL (.tf)
  - BigQuery SQL DDL/DCL (.sql)

Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B gcp_bigquery_vpcsc_auditor.py \
      --target ./gcp_infra --json gcp_report.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

TOOL_NAME = "GCPBigQueryVPCSCAuditor"
TOOL_VERSION = "1.0.0"

REQUIRED_PERIMETER_SERVICES = (
    "bigquery.googleapis.com",
    "storage.googleapis.com",
    "secretmanager.googleapis.com",
)

PII_COLUMN_TOKENS = (
    "ssn",
    "email",
    "phone",
    "credit_card",
    "pan",
    "tax_id",
    "dob",
    "passport",
    "national_id",
    "bank_account",
)

RULE_CATALOG: dict[str, dict[str, Any]] = {
    "GCPVSC-001": {
        "title": "Missing VPC Service Controls Perimeter for BigQuery/GCS/SecretManager",
        "severity": "CRITICAL",
        "compliance": ["NIST SP 800-207", "SOC 2 CC6.6", "ISO 27001:2022 A.8.22", "PCI-DSS 4.0 Req 1.3"],
        "remediation": (
            "Enforce a VPC Service Controls perimeter protecting bigquery.googleapis.com, "
            "storage.googleapis.com, and secretmanager.googleapis.com across all sensitive projects."
        ),
    },
    "GCPVSC-002": {
        "title": "VPC-SC Perimeter Stuck in Dry-Run Mode Without Enforced Status",
        "severity": "HIGH",
        "compliance": ["NIST SP 800-207", "SOC 2 CC6.6", "ISO 27001:2022 A.8.22"],
        "remediation": (
            "Promote validated dry-run spec into the enforced status block and disable "
            "use_explicit_dry_run_spec once zero legitimate violations remain."
        ),
    },
    "GCPVSC-003": {
        "title": "Wildcard VPC-SC Ingress Rule Allowing External Access",
        "severity": "CRITICAL",
        "compliance": ["NIST SP 800-207", "SOC 2 CC6.1", "PCI-DSS 4.0 Req 1.3"],
        "remediation": (
            "Replace ANY_IDENTITY, ANY_SERVICE_ACCOUNT, and source='*' ingress rules with "
            "explicit service account identities scoped to approved Access Levels and projects."
        ),
    },
    "GCPVSC-004": {
        "title": "Over-Permissive VPC-SC Egress Rule Enabling BigQuery Data Exfiltration",
        "severity": "CRITICAL",
        "compliance": ["NIST SP 800-207", "SOC 2 CC6.7", "HIPAA 164.312(e)", "PCI-DSS 4.0 Req 1.3"],
        "remediation": (
            "Eliminate to.resources=['*'] and ANY_IDENTITY egress rules; restrict BigQuery EXPORT DATA "
            "and bq extract operations to explicitly enumerated destination project numbers and methods."
        ),
    },
    "GCPVSC-005": {
        "title": "Missing Access Context Manager Access Levels on VPC-SC Ingress",
        "severity": "HIGH",
        "compliance": ["NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.5"],
        "remediation": (
            "Require Access Context Manager Access Levels enforcing BeyondCorp Enterprise device "
            "trust, corporate egress CIDR ranges, and approved geographic regions."
        ),
    },
    "GCPVSC-006": {
        "title": "Missing vpc_accessible_services Restriction Inside Perimeter",
        "severity": "HIGH",
        "compliance": ["NIST SP 800-207", "ISO 27001:2022 A.8.22"],
        "remediation": (
            "Set vpc_accessible_services.enable_restriction = true with allowed_services = "
            "['RESTRICTED-SERVICES'] to block lateral API pivoting inside VPC networks."
        ),
    },
    "GCPVSC-007": {
        "title": "Public or Broad-Domain BigQuery Dataset IAM Grant",
        "severity": "CRITICAL",
        "compliance": ["SOC 2 CC6.1", "ISO 27001:2022 A.8.3", "HIPAA 164.312(a)", "PCI-DSS 4.0 Req 7.2"],
        "remediation": (
            "Revoke allUsers, allAuthenticatedUsers, and broad domain:* bindings from BigQuery "
            "datasets and enforce group-scoped least privilege."
        ),
    },
    "GCPVSC-008": {
        "title": "BigQuery Dataset or Table Missing Cloud KMS CMEK Encryption",
        "severity": "HIGH",
        "compliance": ["ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 3.5", "HIPAA 164.312(a)(2)(iv)"],
        "remediation": (
            "Configure default_encryption_configuration.kms_key_name with a Cloud KMS CMEK key "
            "and enforce constraints/gcp.restrictNonCmekServices org policy."
        ),
    },
    "GCPVSC-009": {
        "title": "Sensitive PII BigQuery Columns Lacking Policy Tags or Dynamic Data Masking",
        "severity": "CRITICAL",
        "compliance": ["SOC 2 CC6.1", "PCI-DSS 4.0 Req 3.4", "HIPAA 164.312(a)", "ISO 27001:2022 A.8.11"],
        "remediation": (
            "Attach Data Catalog Taxonomy Policy Tags with fine-grained reader roles and Dynamic "
            "Data Masking rules (SHA256, DEFAULT_MASKING_VALUE, or ALWAYS_NULL) on all PII columns."
        ),
    },
    "GCPVSC-010": {
        "title": "Multi-Tenant BigQuery Table Lacking Row-Level Access Policies",
        "severity": "HIGH",
        "compliance": ["SOC 2 CC6.1", "ISO 27001:2022 A.8.3", "HIPAA 164.312(a)"],
        "remediation": (
            "Define CREATE ROW ACCESS POLICY predicates filtering by tenant_id / SESSION_USER() "
            "on every multi-tenant BigQuery table."
        ),
    },
    "GCPVSC-011": {
        "title": "BigQuery Consumers Granted Direct Base Table Access Instead of Authorized Views",
        "severity": "MEDIUM",
        "compliance": ["SOC 2 CC6.1", "ISO 27001:2022 A.8.3"],
        "remediation": (
            "Move analyst/BI roles to a presentation dataset exposing Authorized Views or "
            "Authorized Routines while revoking direct dataViewer access on raw base datasets."
        ),
    },
    "GCPVSC-012": {
        "title": "Unconstrained BigQuery Query Cost/Exfiltration (No Partition Filter or Bytes Cap)",
        "severity": "HIGH",
        "compliance": ["FinOps FOCUS 1.0", "SOC 2 CC6.6", "ISO 27001:2022 A.8.6"],
        "remediation": (
            "Enable require_partition_filter = true and enforce project-level maximum_bytes_billed "
            "quotas via Custom Quotas and Data Governance org policies."
        ),
    },
    "GCPVSC-013": {
        "title": "Long-Lived Exported GCP Service Account JSON Keys for Privileged Roles",
        "severity": "CRITICAL",
        "compliance": ["NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001:2022 A.8.5", "PCI-DSS 4.0 Req 8.6"],
        "remediation": (
            "Delete all user-managed Service Account JSON keys, enable org policy "
            "iam.disableServiceAccountKeyCreation, and migrate CI/CD to Workload Identity Federation (WIF)."
        ),
    },
    "GCPVSC-014": {
        "title": "Private Google Access / restricted.googleapis.com VIP Not Enforced",
        "severity": "HIGH",
        "compliance": ["NIST SP 800-207", "SOC 2 CC6.6", "ISO 27001:2022 A.8.22"],
        "remediation": (
            "Enable private_ip_google_access = true on all subnets accessing BigQuery and route "
            "*.googleapis.com via Cloud DNS to the restricted.googleapis.com VIP (199.36.153.4/30)."
        ),
    },
    "GCPVSC-015": {
        "title": "Missing BigQuery Data Access Audit Logs or Immutable VPC-SC Violation Sink",
        "severity": "HIGH",
        "compliance": ["SOC 2 CC7.2", "ISO 27001:2022 A.8.15", "PCI-DSS 4.0 Req 10.2", "HIPAA 164.312(b)"],
        "remediation": (
            "Enable DATA_READ and DATA_WRITE audit logs for bigquery.googleapis.com and export "
            "VPC-SC vpcServiceControlsUniqueIdentifier violations to a Bucket Lock immutable SIEM sink."
        ),
    },
}


@dataclass
class GCPFinding:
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
) -> GCPFinding:
    spec = RULE_CATALOG[rule_id]
    return GCPFinding(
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
# JSON Snapshot Auditor (GCPVSC-001 .. GCPVSC-015)
# ---------------------------------------------------------------------------


def audit_gcp_json_data(data: dict[str, Any], file_path: str = "<memory>") -> list[GCPFinding]:
    """Audit normalized GCP VPC-SC, BigQuery, IAM, VPC, and Logging JSON."""
    findings: list[GCPFinding] = []
    if not isinstance(data, dict):
        return findings

    # VPC-SC Perimeters: GCPVSC-001..006
    perimeters = data.get("vpc_sc_perimeters")
    if isinstance(perimeters, list):
        if len(perimeters) == 0 and data.get("bigquery_datasets"):
            findings.append(
                _make_finding(
                    "GCPVSC-001",
                    "org-vpc-sc-perimeters",
                    file_path,
                    1,
                    "BigQuery datasets exist with zero VPC Service Controls perimeters configured.",
                )
            )
        for p in perimeters:
            if not isinstance(p, dict):
                continue
            pname = str(p.get("name", "unnamed-perimeter"))
            status = p.get("status") if isinstance(p.get("status"), dict) else {}
            spec = p.get("spec") if isinstance(p.get("spec"), dict) else {}
            dry_run = bool(p.get("use_explicit_dry_run_spec", False))

            # GCPVSC-002: Stuck in dry-run without enforced status
            enforced_services = set(status.get("restricted_services", []))
            enforced_resources = list(status.get("resources", []))
            if dry_run and (not enforced_services or not enforced_resources):
                findings.append(
                    _make_finding(
                        "GCPVSC-002",
                        pname,
                        file_path,
                        1,
                        f"VPC-SC perimeter '{pname}' uses dry-run spec without enforced status resources/services.",
                    )
                )

            # Effective services check: GCPVSC-001
            active_services = enforced_services if enforced_services else set(spec.get("restricted_services", []))
            missing_svcs = [s for s in REQUIRED_PERIMETER_SERVICES if s not in active_services]
            if missing_svcs:
                findings.append(
                    _make_finding(
                        "GCPVSC-001",
                        pname,
                        file_path,
                        1,
                        f"VPC-SC perimeter '{pname}' does not restrict critical services: {missing_svcs}.",
                        {"missing_services": missing_svcs},
                    )
                )

            # Effective policies (evaluate both status and spec)
            for block_name, block in (("status", status), ("spec", spec)):
                if not block:
                    continue
                ingress_policies = block.get("ingress_policies", [])
                for idx, pol in enumerate(ingress_policies):
                    if not isinstance(pol, dict):
                        continue
                    ing_from = pol.get("ingress_from", {}) or {}
                    id_type = str(ing_from.get("identity_type", "")).upper()
                    identities = ing_from.get("identities", []) or []
                    sources = ing_from.get("sources", []) or []
                    has_wildcard_source = any(
                        str(s.get("resource", "")).strip() == "*"
                        or str(s.get("access_level", "")).strip() == "*"
                        for s in sources
                        if isinstance(s, dict)
                    )
                    if (
                        id_type in ("ANY_IDENTITY", "ANY_SERVICE_ACCOUNT", "ANY_USER_ACCOUNT")
                        or "*" in identities
                        or has_wildcard_source
                    ):
                        findings.append(
                            _make_finding(
                                "GCPVSC-003",
                                f"{pname}/{block_name}/ingress[{idx}]",
                                file_path,
                                1,
                                f"Wildcard VPC-SC ingress policy (identity_type='{id_type}', wildcard_source={has_wildcard_source}).",
                            )
                        )
                    # GCPVSC-005: Missing Access Context Manager Access Levels
                    has_access_level = any(
                        isinstance(s, dict)
                        and bool(s.get("access_level"))
                        and str(s.get("access_level")).strip() != "*"
                        for s in sources
                    )
                    if not has_access_level:
                        findings.append(
                            _make_finding(
                                "GCPVSC-005",
                                f"{pname}/{block_name}/ingress[{idx}]",
                                file_path,
                                1,
                                "VPC-SC ingress rule lacks a scoped Access Context Manager Access Level (BeyondCorp/CIDR/Geo).",
                            )
                        )

                egress_policies = block.get("egress_policies", [])
                for idx, pol in enumerate(egress_policies):
                    if not isinstance(pol, dict):
                        continue
                    eg_from = pol.get("egress_from", {}) or {}
                    eg_to = pol.get("egress_to", {}) or {}
                    id_type = str(eg_from.get("identity_type", "")).upper()
                    to_resources = eg_to.get("resources", []) or []
                    if "*" in to_resources or id_type in ("ANY_IDENTITY", "ANY_SERVICE_ACCOUNT"):
                        findings.append(
                            _make_finding(
                                "GCPVSC-004",
                                f"{pname}/{block_name}/egress[{idx}]",
                                file_path,
                                1,
                                f"Over-permissive VPC-SC egress rule (identity_type='{id_type}', resources={to_resources}) "
                                "enables BigQuery EXPORT DATA / bq extract exfiltration.",
                            )
                        )

                # GCPVSC-006: vpc_accessible_services restriction
                if block_name == "status" or (block_name == "spec" and not status):
                    vas = block.get("vpc_accessible_services", {}) or {}
                    if not bool(vas.get("enable_restriction", False)):
                        findings.append(
                            _make_finding(
                                "GCPVSC-006",
                                f"{pname}/{block_name}",
                                file_path,
                                1,
                                "vpc_accessible_services.enable_restriction is not true; internal VPC workloads can pivot across unrestricted Google APIs.",
                            )
                        )

    # BigQuery Datasets & Tables: GCPVSC-007 .. GCPVSC-012
    for ds in data.get("bigquery_datasets", []):
        if not isinstance(ds, dict):
            continue
        ds_id = str(ds.get("dataset_id", "unknown-dataset"))
        # GCPVSC-007: Public / broad domain access
        for acc in ds.get("access", []):
            if not isinstance(acc, dict):
                continue
            special = str(acc.get("special_group", "")).lower()
            iam_member = str(acc.get("iam_member", "")).lower()
            domain = str(acc.get("domain", "")).lower()
            if (
                special in ("allusers", "allauthenticatedusers")
                or iam_member in ("allusers", "allauthenticatedusers")
                or domain == "*"
                or iam_member.startswith("domain:*")
            ):
                findings.append(
                    _make_finding(
                        "GCPVSC-007",
                        ds_id,
                        file_path,
                        1,
                        f"BigQuery dataset '{ds_id}' grants access to broad principal ({special or iam_member or domain}).",
                    )
                )

        # GCPVSC-008: Cloud KMS CMEK
        kms_key = str(ds.get("kms_key_name", "")).strip()
        if not kms_key:
            findings.append(
                _make_finding(
                    "GCPVSC-008",
                    ds_id,
                    file_path,
                    1,
                    f"BigQuery dataset '{ds_id}' lacks default_encryption_configuration.kms_key_name (Cloud KMS CMEK).",
                )
            )

        # GCPVSC-011: Direct base table exposure instead of Authorized Views
        if bool(ds.get("contains_raw_base_tables", False)) and bool(
            ds.get("direct_analyst_access", False)
        ) and not bool(ds.get("uses_authorized_views", False)):
            findings.append(
                _make_finding(
                    "GCPVSC-011",
                    ds_id,
                    file_path,
                    1,
                    f"BigQuery raw dataset '{ds_id}' exposes base tables directly to analysts instead of Authorized Views/Routines.",
                )
            )

        # Tables inside dataset
        for tbl in ds.get("tables", []):
            if not isinstance(tbl, dict):
                continue
            tid = f"{ds_id}.{tbl.get('table_id', 'table')}"
            # GCPVSC-008 table-level CMEK override check
            if not kms_key and not str(tbl.get("kms_key_name", "")).strip():
                pass  # already flagged at dataset level
            # GCPVSC-009: PII columns lacking policy tags / dynamic masking
            for col in tbl.get("columns", []):
                if not isinstance(col, dict):
                    continue
                cname = str(col.get("name", "")).lower()
                is_pii = bool(col.get("is_pii", False)) or any(tok in cname for tok in PII_COLUMN_TOKENS)
                has_tag = bool(col.get("policy_tags"))
                has_mask = bool(col.get("data_masking_rule"))
                if is_pii and not (has_tag and has_mask):
                    findings.append(
                        _make_finding(
                            "GCPVSC-009",
                            f"{tid}.{cname}",
                            file_path,
                            1,
                            f"Sensitive PII column '{cname}' in '{tid}' missing Data Catalog Policy Tag or Dynamic Data Masking rule.",
                        )
                    )
            # GCPVSC-010: Multi-tenant table lacking Row-Level Access Policies
            if bool(tbl.get("multi_tenant", False)) and not bool(tbl.get("row_access_policies")):
                findings.append(
                    _make_finding(
                        "GCPVSC-010",
                        tid,
                        file_path,
                        1,
                        f"Multi-tenant BigQuery table '{tid}' has zero Row-Level Access Policies.",
                    )
                )
            # GCPVSC-012: Unconstrained query cost/exfiltration
            if bool(tbl.get("large_table", True)) and (
                not bool(tbl.get("require_partition_filter", False))
                or tbl.get("maximum_bytes_billed") is None
            ):
                findings.append(
                    _make_finding(
                        "GCPVSC-012",
                        tid,
                        file_path,
                        1,
                        f"BigQuery table '{tid}' lacks require_partition_filter or project maximum_bytes_billed cap.",
                    )
                )

    # GCPVSC-013: Exported long-lived GCP Service Account JSON keys
    for sa in data.get("service_accounts", []):
        if not isinstance(sa, dict):
            continue
        email = str(sa.get("email", "unknown-sa"))
        keys = sa.get("user_managed_keys", []) or []
        roles = [str(r).lower() for r in sa.get("roles", [])]
        wif = bool(sa.get("workload_identity_federation", False))
        priv = any(
            r in ("roles/owner", "roles/editor", "roles/bigquery.admin", "roles/iam.securityadmin")
            for r in roles
        )
        if keys and (priv or not wif):
            findings.append(
                _make_finding(
                    "GCPVSC-013",
                    email,
                    file_path,
                    1,
                    f"Service Account '{email}' holds {len(keys)} exported JSON key(s) with roles {roles}; migrate to WIF.",
                )
            )

    # GCPVSC-014: Private Google Access & restricted.googleapis.com VIP
    for sub in data.get("vpc_subnets", []):
        if not isinstance(sub, dict):
            continue
        sname = str(sub.get("name", "subnet"))
        pga = bool(sub.get("private_ip_google_access", False))
        vip = str(sub.get("restricted_vip_cidr", "")).strip()
        if not pga or vip != "199.36.153.4/30":
            findings.append(
                _make_finding(
                    "GCPVSC-014",
                    sname,
                    file_path,
                    1,
                    f"Subnet '{sname}' does not enforce Private Google Access (pga={pga}) and "
                    f"restricted.googleapis.com VIP 199.36.153.4/30 (got '{vip}').",
                )
            )

    # GCPVSC-015: BigQuery DATA_READ/DATA_WRITE Audit Logs & immutable VPC-SC log sink
    logging_cfg = data.get("audit_logging")
    if isinstance(logging_cfg, dict):
        bq_read = bool(logging_cfg.get("bigquery_data_read", False))
        bq_write = bool(logging_cfg.get("bigquery_data_write", False))
        vpcsc_sink = bool(logging_cfg.get("vpcsc_violation_siem_sink", False))
        immutable = bool(logging_cfg.get("sink_bucket_locked", False))
        if not (bq_read and bq_write and vpcsc_sink and immutable):
            findings.append(
                _make_finding(
                    "GCPVSC-015",
                    str(logging_cfg.get("project_id", "gcp-audit-logging")),
                    file_path,
                    1,
                    f"Incomplete GCP audit telemetry (DATA_READ={bq_read}, DATA_WRITE={bq_write}, "
                    f"vpcsc_sink={vpcsc_sink}, bucket_lock={immutable}).",
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Terraform HCL Static Auditor (.tf)
# ---------------------------------------------------------------------------


def audit_gcp_terraform(text: str, file_path: str = "<memory.tf>") -> list[GCPFinding]:
    """Audit GCP Terraform HCL for VPC-SC, BigQuery, SA Keys, and PGA violations."""
    findings: list[GCPFinding] = []

    # 1. VPC-SC Perimeter resource
    for m in re.finditer(
        r'resource\s+"google_access_context_manager_service_perimeter"\s+"([^"]+)"\s*\{', text
    ):
        name = m.group(1)
        line = text.count("\n", 0, m.start()) + 1
        block = text[m.start() : m.start() + 3000]
        if re.search(r"use_explicit_dry_run_spec\s*=\s*true", block) and not re.search(
            r"\bstatus\s*\{", block
        ):
            findings.append(
                _make_finding(
                    "GCPVSC-002",
                    f"google_access_context_manager_service_perimeter.{name}",
                    file_path,
                    line,
                    "VPC-SC perimeter enables use_explicit_dry_run_spec = true without an enforced status block.",
                )
            )
        missing_svcs = [s for s in REQUIRED_PERIMETER_SERVICES if s not in block]
        if missing_svcs:
            findings.append(
                _make_finding(
                    "GCPVSC-001",
                    f"google_access_context_manager_service_perimeter.{name}",
                    file_path,
                    line,
                    f"VPC-SC perimeter missing restricted_services: {missing_svcs}.",
                )
            )
        if re.search(r'identity_type\s*=\s*"(ANY_IDENTITY|ANY_SERVICE_ACCOUNT)"', block):
            if "ingress_policies" in block:
                findings.append(
                    _make_finding(
                        "GCPVSC-003",
                        f"google_access_context_manager_service_perimeter.{name}",
                        file_path,
                        line,
                        "VPC-SC perimeter ingress policy uses wildcard ANY_IDENTITY / ANY_SERVICE_ACCOUNT.",
                    )
                )
        if re.search(r'egress_to\s*\{[^}]*resources\s*=\s*\[\s*"\*"\s*\]', block, re.DOTALL):
            findings.append(
                _make_finding(
                    "GCPVSC-004",
                    f"google_access_context_manager_service_perimeter.{name}",
                    file_path,
                    line,
                    "VPC-SC egress_to allows resources = ['*'], permitting BigQuery exfiltration to external projects.",
                )
            )
        if "vpc_accessible_services" not in block or re.search(
            r"enable_restriction\s*=\s*false", block
        ):
            findings.append(
                _make_finding(
                    "GCPVSC-006",
                    f"google_access_context_manager_service_perimeter.{name}",
                    file_path,
                    line,
                    "VPC-SC perimeter lacks vpc_accessible_services with enable_restriction = true.",
                )
            )

    # 2. BigQuery Dataset Terraform
    for m in re.finditer(r'resource\s+"google_bigquery_dataset"\s+"([^"]+)"\s*\{', text):
        name = m.group(1)
        line = text.count("\n", 0, m.start()) + 1
        block = text[m.start() : m.start() + 1800]
        if re.search(r'"(allUsers|allAuthenticatedUsers)"', block):
            findings.append(
                _make_finding(
                    "GCPVSC-007",
                    f"google_bigquery_dataset.{name}",
                    file_path,
                    line,
                    "BigQuery dataset grants public access (allUsers / allAuthenticatedUsers).",
                )
            )
        if "kms_key_name" not in block:
            findings.append(
                _make_finding(
                    "GCPVSC-008",
                    f"google_bigquery_dataset.{name}",
                    file_path,
                    line,
                    "BigQuery dataset lacks default_encryption_configuration.kms_key_name (CMEK).",
                )
            )

    # 3. Exported Service Account Keys
    for m in re.finditer(r'resource\s+"google_service_account_key"\s+"([^"]+)"\s*\{', text):
        name = m.group(1)
        line = text.count("\n", 0, m.start()) + 1
        findings.append(
            _make_finding(
                "GCPVSC-013",
                f"google_service_account_key.{name}",
                file_path,
                line,
                "Long-lived google_service_account_key resource provisioned; replace with Workload Identity Federation.",
            )
        )

    # 4. Subnet Private Google Access
    for m in re.finditer(r'resource\s+"google_compute_subnetwork"\s+"([^"]+)"\s*\{', text):
        name = m.group(1)
        line = text.count("\n", 0, m.start()) + 1
        block = text[m.start() : m.start() + 1000]
        if "private_ip_google_access" not in block or re.search(
            r"private_ip_google_access\s*=\s*false", block
        ):
            findings.append(
                _make_finding(
                    "GCPVSC-014",
                    f"google_compute_subnetwork.{name}",
                    file_path,
                    line,
                    "Subnetwork lacks private_ip_google_access = true required for restricted.googleapis.com VIP.",
                )
            )

    return findings


# ---------------------------------------------------------------------------
# BigQuery SQL DDL/DCL Static Auditor (.sql)
# ---------------------------------------------------------------------------


def audit_gcp_bigquery_sql(text: str, file_path: str = "<memory.sql>") -> list[GCPFinding]:
    """Audit BigQuery SQL DDL/DCL for public grants, unmasked PII, and missing RLS/partitioning."""
    findings: list[GCPFinding] = []

    if re.search(r"GRANT\s+.+\s+TO\s+['\"]?(allUsers|allAuthenticatedUsers)['\"]?", text, re.IGNORECASE):
        findings.append(
            _make_finding(
                "GCPVSC-007",
                "bigquery_sql_grant",
                file_path,
                1,
                "BigQuery DCL grants privileges to allUsers or allAuthenticatedUsers.",
            )
        )

    for m in re.finditer(r"CREATE\s+(?:OR\s+REPLACE\s+)?TABLE\s+`?([A-Za-z0-9_.-]+)`?", text, re.IGNORECASE):
        tname = m.group(1)
        line = text.count("\n", 0, m.start()) + 1
        stmt_end = text.find(";", m.start())
        stmt = text[m.start() : stmt_end if stmt_end != -1 else len(text)]
        lower_stmt = stmt.lower()
        if any(tok in lower_stmt for tok in PII_COLUMN_TOKENS) and "policy_tags" not in lower_stmt:
            findings.append(
                _make_finding(
                    "GCPVSC-009",
                    tname,
                    file_path,
                    line,
                    f"CREATE TABLE '{tname}' defines PII columns without OPTIONS(policy_tags=...).",
                )
            )
        if "tenant_id" in lower_stmt and "create row access policy" not in text.lower():
            findings.append(
                _make_finding(
                    "GCPVSC-010",
                    tname,
                    file_path,
                    line,
                    f"Multi-tenant table '{tname}' has tenant_id column without CREATE ROW ACCESS POLICY.",
                )
            )
        if "require_partition_filter" not in lower_stmt:
            findings.append(
                _make_finding(
                    "GCPVSC-012",
                    tname,
                    file_path,
                    line,
                    f"BigQuery table '{tname}' DDL lacks OPTIONS(require_partition_filter=true).",
                )
            )

    return findings


def audit_path(target: Path) -> list[GCPFinding]:
    findings: list[GCPFinding] = []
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
                    "vpc_sc_perimeters",
                    "bigquery_datasets",
                    "service_accounts",
                    "vpc_subnets",
                    "audit_logging",
                )
            ):
                findings.extend(audit_gcp_json_data(data, str(fp)))
        elif suffix == ".tf":
            try:
                text = fp.read_text(encoding="utf-8")
            except OSError:
                continue
            findings.extend(audit_gcp_terraform(text, str(fp)))
        elif suffix == ".sql":
            try:
                text = fp.read_text(encoding="utf-8")
            except OSError:
                continue
            findings.extend(audit_gcp_bigquery_sql(text, str(fp)))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GCP BigQuery & VPC Service Controls Auditor (GCPVSC-001..015)")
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
