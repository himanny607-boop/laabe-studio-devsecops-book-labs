#!/usr/bin/env python3
"""
Databricks Unity Catalog Security Auditor (Pillar I: DBUC-001 .. DBUC-015)
==========================================================================
Zero-dependency Python 3.11+ static security analyzer for Databricks Unity
Catalog governance aligned with LS-116 and tool_245.

Supported inputs:
  - Normalized JSON snapshots (.json)
  - Native Terraform HCL configurations (.tf)
  - Native Unity Catalog SQL DDL / DCL files (.sql)

Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B databricks_unity_catalog_auditor.py \
      --target ./lakehouse_infra --json findings.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

PILLAR = "databricks_unity_catalog"
TOOL_TAG = "tool_245"
PRODUCT_LINE = "LS-116"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

PII_COLUMN_TOKENS = (
    "ssn",
    "social_security",
    "email",
    "phone",
    "mobile",
    "credit_card",
    "card_number",
    "pan",
    "dob",
    "date_of_birth",
    "passport",
    "national_id",
    "tax_id",
    "iban",
    "salary",
    "home_address",
)

DANGEROUS_ACCOUNT_USERS_PRIVS = {
    "ALL PRIVILEGES",
    "ALL_PRIVILEGES",
    "MODIFY",
    "CREATE",
    "CREATE TABLE",
    "CREATE_TABLE",
    "CREATE SCHEMA",
    "CREATE_SCHEMA",
    "CREATE CATALOG",
    "CREATE_CATALOG",
    "CREATE EXTERNAL LOCATION",
    "CREATE_EXTERNAL_LOCATION",
    "CREATE STORAGE CREDENTIAL",
    "CREATE_STORAGE_CREDENTIAL",
    "MANAGE",
    "WRITE FILES",
    "WRITE_FILES",
}


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: str
    cwe: str
    compliance: tuple[str, ...]
    remediation: str


RULES: dict[str, RuleMeta] = {
    "DBUC-001": RuleMeta(
        rule_id="DBUC-001",
        title="Over-privileged ALL PRIVILEGES grant on Unity Catalog Metastore or Catalog",
        severity="CRITICAL",
        cwe="CWE-269",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.2", "PCI-DSS 4.0 Req 7.2"),
        remediation=(
            "Replace ALL PRIVILEGES with least-privilege scoped grants "
            "(USE CATALOG, USE SCHEMA, SELECT) bound to dedicated functional groups."
        ),
    ),
    "DBUC-002": RuleMeta(
        rule_id="DBUC-002",
        title="Broad principal 'account users' granted privileged Unity Catalog permissions",
        severity="CRITICAL",
        cwe="CWE-284",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.3", "NIST SP 800-204D"),
        remediation=(
            "Revoke write, CREATE, MANAGE, and ALL PRIVILEGES grants from 'account users'; "
            "assign permissions exclusively to SCIM-synced domain groups."
        ),
    ),
    "DBUC-003": RuleMeta(
        rule_id="DBUC-003",
        title="Legacy DBFS mount or hive_metastore bypasses Unity Catalog lineage and ACLs",
        severity="CRITICAL",
        cwe="CWE-863",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.15", "PCI-DSS 4.0 Req 6.3"),
        remediation=(
            "Eliminate dbutils.fs.mount, databricks_mount, dbfs:/mnt/, and hive_metastore; "
            "migrate object storage access to Unity Catalog External Locations and Volumes."
        ),
    ),
    "DBUC-004": RuleMeta(
        rule_id="DBUC-004",
        title="External Location or Storage Credential uses wildcard bucket or overly broad IAM",
        severity="HIGH",
        cwe="CWE-732",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.2", "NIST SP 800-204D"),
        remediation=(
            "Scope External Locations to dedicated bucket prefixes with read_only=true where "
            "applicable and restrict IAM roles to prefix-level s3:GetObject/PutObject actions."
        ),
    ),
    "DBUC-005": RuleMeta(
        rule_id="DBUC-005",
        title="Sensitive PII column lacks Unity Catalog dynamic Column Mask",
        severity="CRITICAL",
        cwe="CWE-359",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.11", "PCI-DSS 4.0 Req 3.5"),
        remediation=(
            "Attach a deterministic Unity Catalog SQL UDF column mask using "
            "ALTER TABLE ... ALTER COLUMN ... SET MASK governed by is_account_group_member()."
        ),
    ),
    "DBUC-006": RuleMeta(
        rule_id="DBUC-006",
        title="Multi-tenant Unity Catalog table lacks Row Filter isolation",
        severity="HIGH",
        cwe="CWE-284",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.3", "PCI-DSS 4.0 Req 7.2"),
        remediation=(
            "Enforce tenant boundary isolation via ALTER TABLE ... SET ROW FILTER "
            "bound to a SQL UDF validating current_user() / group membership against tenant_id."
        ),
    ),
    "DBUC-007": RuleMeta(
        rule_id="DBUC-007",
        title="Governed or PII Unity Catalog asset missing ABAC data classification tags",
        severity="MEDIUM",
        cwe="CWE-668",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.5.12"),
        remediation=(
            "Apply standardized Unity Catalog tags (data_classification, pii_tier, owner_team) "
            "via ALTER TABLE ... SET TAGS to drive automated ABAC policies."
        ),
    ),
    "DBUC-008": RuleMeta(
        rule_id="DBUC-008",
        title="Cluster uses non-isolated access mode or unpinned legacy DBFS init script",
        severity="HIGH",
        cwe="CWE-494",
        compliance=("SOC 2 CC8.1", "SLSA Level 3", "NIST SP 800-204D"),
        remediation=(
            "Require data_security_mode='USER_ISOLATION' (Shared) or 'SINGLE_USER' and store "
            "immutable, hash-verified init scripts exclusively in Unity Catalog Volumes."
        ),
    ),
    "DBUC-009": RuleMeta(
        rule_id="DBUC-009",
        title="Databricks Workspace lacks IP Access List or PrivateLink network isolation",
        severity="HIGH",
        cwe="CWE-284",
        compliance=("SOC 2 CC6.6", "ISO 27001:2022 A.8.20", "PCI-DSS 4.0 Req 1.3"),
        remediation=(
            "Enable Workspace IP Access Lists, Secure Cluster Connectivity (no_public_ip=true), "
            "and back-end/front-end PrivateLink endpoints."
        ),
    ),
    "DBUC-010": RuleMeta(
        rule_id="DBUC-010",
        title="Databricks Workspace or Metastore missing Customer-Managed Key (CMK) encryption",
        severity="HIGH",
        cwe="CWE-320",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 3.6"),
        remediation=(
            "Configure KMS Customer-Managed Keys for both Managed Services (notebooks/secrets) "
            "and Workspace Storage (DBFS root/EBS/S3) with automated annual rotation."
        ),
    ),
    "DBUC-011": RuleMeta(
        rule_id="DBUC-011",
        title="Delta Sharing recipient uses eternal or excessive bearer token TTL",
        severity="HIGH",
        cwe="CWE-613",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.5", "NIST SP 800-204D"),
        remediation=(
            "Prefer Databricks-to-Databricks (D2D) sharing or OIDC federation; if TOKEN auth is "
            "required, cap token lifetime to <= 90 days (7776000s) and enforce recipient IP allowlists."
        ),
    ),
    "DBUC-012": RuleMeta(
        rule_id="DBUC-012",
        title="Unity Catalog System Tables audit and lineage schemas are disabled",
        severity="MEDIUM",
        cwe="CWE-778",
        compliance=("SOC 2 CC7.2", "ISO 27001:2022 A.8.15", "PCI-DSS 4.0 Req 10.2"),
        remediation=(
            "Enable system.access.audit, system.access.table_lineage, system.access.column_lineage, "
            "and system.billing.usage schemas and stream alerts to SIEM."
        ),
    ),
    "DBUC-013": RuleMeta(
        rule_id="DBUC-013",
        title="External table lacks read-only isolation or exposes mutable consumer grants",
        severity="HIGH",
        cwe="CWE-732",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.3"),
        remediation=(
            "Prefer Managed Tables for governed datasets; where External Tables are necessary, "
            "enforce read-only External Locations and restrict MODIFY/ALL PRIVILEGES to ETL SPNs."
        ),
    ),
    "DBUC-014": RuleMeta(
        rule_id="DBUC-014",
        title="Service Principal relies on static long-lived PAT instead of short-lived OAuth",
        severity="HIGH",
        cwe="CWE-798",
        compliance=("SOC 2 CC6.1", "SLSA Level 3", "NIST SP 800-204D"),
        remediation=(
            "Disable static PATs for CI/CD Service Principals and enforce OAuth M2M or OIDC "
            "federated workload identity tokens with TTL <= 1 hour."
        ),
    ),
    "DBUC-015": RuleMeta(
        rule_id="DBUC-015",
        title="Production Unity Catalog has OPEN isolation mode without workspace bindings",
        severity="MEDIUM",
        cwe="CWE-668",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.22"),
        remediation=(
            "Set isolation_mode='ISOLATED' on sensitive/production catalogs and bind explicitly "
            "to authorized workspaces via databricks_workspace_binding."
        ),
    ),
}


@dataclass
class Finding:
    rule_id: str
    pillar: str
    title: str
    severity: str
    resource: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    cwe: str
    compliance: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _make_finding(
    rule_id: str,
    resource: str,
    file_path: str,
    line: int,
    evidence: str,
    metadata: dict[str, Any] | None = None,
) -> Finding:
    meta = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        pillar=PILLAR,
        title=meta.title,
        severity=meta.severity,
        resource=resource,
        file_path=file_path,
        line=line,
        evidence=evidence,
        remediation=meta.remediation,
        cwe=meta.cwe,
        compliance=list(meta.compliance),
        metadata=metadata or {"tool": TOOL_TAG, "product_line": PRODUCT_LINE},
    )


def _is_pii_column(col_name: str, tags: dict[str, Any] | None = None) -> bool:
    lower = col_name.lower()
    if any(tok in lower for tok in PII_COLUMN_TOKENS):
        return True
    if tags:
        for k, v in tags.items():
            if "pii" in str(k).lower() and str(v).lower() not in ("false", "none", "0", "public"):
                return True
    return False


def _normalize_priv(priv: str) -> str:
    return re.sub(r"\s+", " ", priv.strip().upper().replace("_", " "))


# ---------------------------------------------------------------------------
# JSON Snapshot Auditor
# ---------------------------------------------------------------------------
def audit_unity_catalog_json(data: dict[str, Any], file_path: str = "<memory.json>") -> list[Finding]:
    """Audit a normalized Databricks Unity Catalog governance JSON snapshot."""
    findings: list[Finding] = []

    # 1 & 2: Grants (Metastore, Catalog, Schema, Table)
    for grant in data.get("grants", []):
        securable = str(grant.get("securable_type", "CATALOG")).upper()
        target = str(grant.get("securable_name", grant.get("target", "unknown")))
        principal = str(grant.get("principal", "")).strip()
        raw_privs = grant.get("privileges", [])
        if isinstance(raw_privs, str):
            raw_privs = [raw_privs]
        privs = [_normalize_priv(p) for p in raw_privs]

        if securable in ("METASTORE", "CATALOG") and any(p == "ALL PRIVILEGES" for p in privs):
            findings.append(
                _make_finding(
                    "DBUC-001",
                    f"{securable}:{target}",
                    file_path,
                    int(grant.get("line", 1)),
                    f"Principal '{principal}' granted ALL PRIVILEGES on {securable} '{target}'",
                )
            )

        if principal.lower() in ("account users", "users", "public", "everyone"):
            bad_privs = [p for p in privs if p in DANGEROUS_ACCOUNT_USERS_PRIVS or p.replace(" ", "_") in DANGEROUS_ACCOUNT_USERS_PRIVS]
            if bad_privs:
                findings.append(
                    _make_finding(
                        "DBUC-002",
                        f"{securable}:{target}",
                        file_path,
                        int(grant.get("line", 1)),
                        f"Broad principal '{principal}' granted {', '.join(bad_privs)} on {target}",
                    )
                )

    # 3: Legacy DBFS mounts / hive_metastore references
    for mount in data.get("dbfs_mounts", []):
        name = str(mount.get("name", mount.get("mount_point", "dbfs:/mnt/unknown")))
        findings.append(
            _make_finding(
                "DBUC-003",
                f"dbfs_mount:{name}",
                file_path,
                int(mount.get("line", 1)),
                f"Legacy DBFS mount '{name}' bypasses Unity Catalog governance and audit lineage",
            )
        )
    if data.get("hive_metastore_enabled") is True:
        findings.append(
            _make_finding(
                "DBUC-003",
                "workspace:hive_metastore",
                file_path,
                1,
                "Legacy hive_metastore_enabled=true permits unmonitored non-UC table access",
            )
        )

    # 4: External Locations & Storage Credentials
    for loc in data.get("external_locations", []):
        name = str(loc.get("name", "unknown_location"))
        url = str(loc.get("url", ""))
        iam_actions = [str(a).lower() for a in loc.get("iam_actions", [])]
        wildcard_url = url.endswith("://*") or "/*" in url or re.match(r"^(s3a?|abfss?|gs)://[^/]+/?$", url)
        broad_iam = any(a in ("s3:*", "*", "administratoraccess", "storage blob data owner") for a in iam_actions)
        if wildcard_url or broad_iam or (loc.get("read_only") is False and loc.get("allow_root_bucket") is True):
            findings.append(
                _make_finding(
                    "DBUC-004",
                    f"external_location:{name}",
                    file_path,
                    int(loc.get("line", 1)),
                    f"External Location '{name}' (url='{url}', iam_actions={iam_actions}) has over-broad storage scope",
                )
            )

    for cred in data.get("storage_credentials", []):
        cname = str(cred.get("name", "unknown_cred"))
        role_arn = str(cred.get("role_arn", ""))
        actions = [str(a).lower() for a in cred.get("iam_actions", [])]
        if any(a in ("s3:*", "*", "administratoraccess") for a in actions) or "admin" in role_arn.lower():
            findings.append(
                _make_finding(
                    "DBUC-004",
                    f"storage_credential:{cname}",
                    file_path,
                    int(cred.get("line", 1)),
                    f"Storage Credential '{cname}' references overly broad IAM role/actions ({role_arn or actions})",
                )
            )

    # 5, 6, 7, 13: Tables (Column Masks, Row Filters, ABAC Tags, External Table Isolation)
    for tbl in data.get("tables", []):
        tname = str(tbl.get("full_name", tbl.get("name", "unknown_table")))
        line = int(tbl.get("line", 1))
        tags = tbl.get("tags") or {}
        columns = tbl.get("columns") or []
        has_pii = bool(tbl.get("contains_pii", False))

        for col in columns:
            cname = str(col.get("name", ""))
            ctags = col.get("tags") or {}
            if col.get("pii") is True or _is_pii_column(cname, ctags):
                has_pii = True
                if not col.get("mask") and not col.get("column_mask"):
                    findings.append(
                        _make_finding(
                            "DBUC-005",
                            f"table:{tname}.{cname}",
                            file_path,
                            line,
                            f"Sensitive PII column '{tname}.{cname}' has no Unity Catalog column mask",
                        )
                    )

        col_names_lower = {str(c.get("name", "")).lower() for c in columns}
        is_multi_tenant = bool(tbl.get("multi_tenant", False)) or bool(
            col_names_lower.intersection({"tenant_id", "org_id", "customer_tenant_id"})
        )
        if is_multi_tenant and not tbl.get("row_filter"):
            findings.append(
                _make_finding(
                    "DBUC-006",
                    f"table:{tname}",
                    file_path,
                    line,
                    f"Multi-tenant table '{tname}' has no Unity Catalog row filter attached",
                )
            )

        if has_pii or tbl.get("governed", False):
            tag_keys = {k.lower() for k in tags.keys()}
            if not tag_keys.intersection({"data_classification", "pii_classification", "pii_tier", "classification"}):
                findings.append(
                    _make_finding(
                        "DBUC-007",
                        f"table:{tname}",
                        file_path,
                        line,
                        f"Governed/PII table '{tname}' is missing required ABAC classification tags",
                    )
                )

        table_type = str(tbl.get("table_type", "MANAGED")).upper()
        if table_type == "EXTERNAL":
            consumer_privs = [_normalize_priv(p) for p in tbl.get("consumer_privileges", [])]
            if tbl.get("read_only") is False or any(p in ("MODIFY", "ALL PRIVILEGES") for p in consumer_privs):
                findings.append(
                    _make_finding(
                        "DBUC-013",
                        f"external_table:{tname}",
                        file_path,
                        line,
                        f"External table '{tname}' lacks read-only isolation (read_only={tbl.get('read_only')}, consumer_privs={consumer_privs})",
                    )
                )

    # 8: Clusters (Access Mode & Init Scripts)
    for cl in data.get("clusters", []):
        cl_name = str(cl.get("cluster_name", cl.get("name", "unknown_cluster")))
        line = int(cl.get("line", 1))
        mode = str(cl.get("data_security_mode", "NONE")).upper()
        init_scripts = cl.get("init_scripts", [])
        unsafe_mode = mode in ("NONE", "LEGACY_PASSTHROUGH", "LEGACY_TABLE_ACL", "NO_ISOLATION_SHARED", "")
        unsafe_init = False
        bad_script_path = ""
        for sc in init_scripts:
            if isinstance(sc, str):
                sc_path = sc
                pinned = "@" in sc or "sha256" in sc.lower()
            else:
                sc_path = str(sc.get("path", sc.get("dbfs", sc.get("volumes", ""))))
                pinned = bool(sc.get("sha256") or sc.get("pinned"))
            if sc_path.startswith("dbfs:/") or sc_path.startswith("http://") or (
                sc_path.startswith("/Volumes/") and not pinned and cl.get("require_pinned_init_scripts", True)
            ):
                unsafe_init = True
                bad_script_path = sc_path
                break
        if unsafe_mode or unsafe_init:
            reason = f"data_security_mode='{mode}'" if unsafe_mode else f"unpinned/legacy init script '{bad_script_path}'"
            findings.append(
                _make_finding(
                    "DBUC-008",
                    f"cluster:{cl_name}",
                    file_path,
                    line,
                    f"Cluster '{cl_name}' violates isolation/supply-chain policy: {reason}",
                )
            )

    # 9 & 10: Workspace network & CMK
    workspace = data.get("workspace")
    if isinstance(workspace, dict):
        ws_name = str(workspace.get("name", "default_workspace"))
        ip_enabled = workspace.get("enable_ip_access_lists")
        ip_lists = workspace.get("ip_access_lists")
        privatelink = workspace.get("private_link_enabled")
        no_pub_ip = workspace.get("no_public_ip")
        if ip_enabled is False or (ip_lists is not None and len(ip_lists) == 0) or privatelink is False or no_pub_ip is False:
            findings.append(
                _make_finding(
                    "DBUC-009",
                    f"workspace:{ws_name}",
                    file_path,
                    1,
                    (
                        f"Workspace '{ws_name}' network controls weak "
                        f"(enable_ip_access_lists={ip_enabled}, private_link_enabled={privatelink}, no_public_ip={no_pub_ip})"
                    ),
                )
            )

        if workspace.get("managed_services_cmk_key_id") in (None, "") or workspace.get("storage_cmk_key_id") in (None, ""):
            if "managed_services_cmk_key_id" in workspace or "storage_cmk_key_id" in workspace or workspace.get("cmk_enabled") is False:
                findings.append(
                    _make_finding(
                        "DBUC-010",
                        f"workspace:{ws_name}",
                        file_path,
                        1,
                        f"Workspace '{ws_name}' missing Customer-Managed Key (CMK) for managed services or workspace storage",
                    )
                )

    # 11: Delta Sharing Recipients
    for recip in data.get("delta_sharing_recipients", []):
        rname = str(recip.get("name", "unknown_recipient"))
        auth_type = str(recip.get("authentication_type", "TOKEN")).upper()
        ttl = recip.get("token_lifetime_seconds")
        ip_allow = recip.get("ip_access_list")
        if auth_type == "TOKEN":
            if ttl is None or int(ttl) <= 0 or int(ttl) > 7776000 or not ip_allow:
                findings.append(
                    _make_finding(
                        "DBUC-011",
                        f"delta_sharing_recipient:{rname}",
                        file_path,
                        int(recip.get("line", 1)),
                        f"Delta Sharing recipient '{rname}' has excessive/eternal token TTL ({ttl}s) or missing IP allowlist",
                    )
                )

    # 12: System Tables
    sys_tables = data.get("system_tables")
    if isinstance(sys_tables, dict):
        required_schemas = ("access", "billing")
        enabled = {str(s).lower() for s in sys_tables.get("enabled_schemas", [])}
        if sys_tables.get("audit_enabled") is False or not set(required_schemas).issubset(enabled):
            findings.append(
                _make_finding(
                    "DBUC-012",
                    "metastore:system_tables",
                    file_path,
                    1,
                    f"Unity Catalog System Tables incomplete (enabled={sorted(enabled)}, audit_enabled={sys_tables.get('audit_enabled')})",
                )
            )

    # 14: Service Principals (OAuth vs Static PAT)
    for sp in data.get("service_principals", []):
        sp_name = str(sp.get("display_name", sp.get("application_id", "unknown_sp")))
        auth_type = str(sp.get("auth_type", "")).upper()
        oauth_enabled = sp.get("oauth_enabled")
        pat_ttl = sp.get("pat_lifetime_seconds")
        if auth_type == "PAT" or oauth_enabled is False or (pat_ttl is not None and (int(pat_ttl) <= 0 or int(pat_ttl) > 86400)):
            findings.append(
                _make_finding(
                    "DBUC-014",
                    f"service_principal:{sp_name}",
                    file_path,
                    int(sp.get("line", 1)),
                    f"Service Principal '{sp_name}' uses static/long-lived PAT (auth_type='{auth_type}', pat_ttl={pat_ttl})",
                )
            )

    # 15: Catalog Isolation / Cross-Workspace Bindings
    for cat in data.get("catalogs", []):
        cat_name = str(cat.get("name", "unknown_catalog"))
        env = str(cat.get("environment", "prod")).lower()
        isolation = str(cat.get("isolation_mode", "OPEN")).upper()
        bindings = cat.get("workspace_bindings", [])
        if env in ("prod", "production", "regulated", "pii") and (isolation == "OPEN" or len(bindings) == 0):
            findings.append(
                _make_finding(
                    "DBUC-015",
                    f"catalog:{cat_name}",
                    file_path,
                    int(cat.get("line", 1)),
                    f"Production catalog '{cat_name}' has isolation_mode='{isolation}' with {len(bindings)} workspace bindings",
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Native Unity Catalog SQL DDL/DCL Auditor (.sql)
# ---------------------------------------------------------------------------
def audit_unity_catalog_sql(sql_text: str, file_path: str = "<memory.sql>") -> list[Finding]:
    """Audit raw Unity Catalog SQL DDL/DCL statements."""
    findings: list[Finding] = []
    # Strip line comments for statement matching while tracking approximate lines
    statements: list[tuple[int, str]] = []
    buf: list[str] = []
    start_line = 1
    for lineno, raw_line in enumerate(sql_text.splitlines(), start=1):
        clean_line = re.sub(r"--.*$", "", raw_line)
        if not buf and clean_line.strip():
            start_line = lineno
        buf.append(clean_line)
        if ";" in clean_line:
            joined = "\n".join(buf)
            for part in joined.split(";"):
                if part.strip():
                    statements.append((start_line, part.strip()))
            buf = []
            start_line = lineno + 1
    if buf and "\n".join(buf).strip():
        statements.append((start_line, "\n".join(buf).strip()))

    masked_cols: set[tuple[str, str]] = set()
    row_filtered_tables: set[str] = set()
    tagged_tables: set[str] = set()
    created_tables: list[tuple[int, str, str, bool]] = []

    for lineno, stmt in statements:
        upper = re.sub(r"\s+", " ", stmt).upper()

        # Track ALTER TABLE SET MASK / SET ROW FILTER / SET TAGS
        m_mask = re.search(
            r"ALTER\s+TABLE\s+([A-Z0-9_.\"`]+)\s+ALTER\s+COLUMN\s+([A-Z0-9_\"`]+)\s+SET\s+MASK",
            upper,
        )
        if m_mask:
            t = m_mask.group(1).strip('"`').lower()
            c = m_mask.group(2).strip('"`').lower()
            masked_cols.add((t, c))

        m_rf = re.search(r"ALTER\s+TABLE\s+([A-Z0-9_.\"`]+)\s+SET\s+ROW\s+FILTER", upper)
        if m_rf:
            row_filtered_tables.add(m_rf.group(1).strip('"`').lower())

        m_tags = re.search(r"ALTER\s+TABLE\s+([A-Z0-9_.\"`]+)\s+SET\s+TAGS", upper)
        if m_tags:
            tagged_tables.add(m_tags.group(1).strip('"`').lower())

        # DBUC-001: GRANT ALL PRIVILEGES ON METASTORE/CATALOG
        m_grant_all = re.search(
            r"GRANT\s+ALL\s+PRIVILEGES\s+ON\s+(METASTORE|CATALOG)\s+([A-Z0-9_.\"`]+)?\s*TO\s+([`'\"A-Z0-9_.\- ]+)",
            upper,
        )
        if m_grant_all:
            sec_type = m_grant_all.group(1)
            sec_name = (m_grant_all.group(2) or "metastore").strip('"`')
            principal = m_grant_all.group(3).strip().strip("`'\"")
            findings.append(
                _make_finding(
                    "DBUC-001",
                    f"{sec_type}:{sec_name}",
                    file_path,
                    lineno,
                    f"SQL grants ALL PRIVILEGES on {sec_type} {sec_name} to '{principal}'",
                )
            )

        # DBUC-002: GRANT <dangerous> ... TO `account users`
        m_acct_users = re.search(
            r"GRANT\s+(.+?)\s+ON\s+(.+?)\s+TO\s+[`'\"]?(ACCOUNT\s+USERS|USERS)[`'\"]?\b",
            upper,
        )
        if m_acct_users:
            priv_clause = m_acct_users.group(1)
            target_clause = m_acct_users.group(2)
            if any(p in priv_clause for p in ("ALL PRIVILEGES", "MODIFY", "CREATE", "MANAGE", "WRITE FILES")):
                findings.append(
                    _make_finding(
                        "DBUC-002",
                        target_clause.lower(),
                        file_path,
                        lineno,
                        f"SQL grants privileged permission ({priv_clause}) to `account users` on {target_clause}",
                    )
                )

        # DBUC-003: hive_metastore or dbfs:/mnt/
        if "HIVE_METASTORE" in upper or "DBFS:/MNT/" in upper or "DBUTILS.FS.MOUNT" in upper:
            findings.append(
                _make_finding(
                    "DBUC-003",
                    "sql:legacy_storage",
                    file_path,
                    lineno,
                    f"SQL references legacy hive_metastore or DBFS mount: {stmt[:120]}",
                )
            )

        # DBUC-004: CREATE EXTERNAL LOCATION with root/wildcard URL
        m_ext_loc = re.search(
            r"CREATE\s+EXTERNAL\s+LOCATION\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Z0-9_\"`]+)\s+URL\s+['\"]([^'\"]+)['\"]",
            upper,
        )
        if m_ext_loc:
            loc_name = m_ext_loc.group(1).strip('"`').lower()
            loc_url = m_ext_loc.group(2).lower()
            if loc_url.endswith("*") or re.match(r"^(s3a?|abfss?|gs)://[^/]+/?$", loc_url):
                findings.append(
                    _make_finding(
                        "DBUC-004",
                        f"external_location:{loc_name}",
                        file_path,
                        lineno,
                        f"CREATE EXTERNAL LOCATION '{loc_name}' targets root/wildcard bucket '{loc_url}'",
                    )
                )

        # DBUC-011: CREATE RECIPIENT with TOKEN and no expiration / > 90d
        if re.search(r"CREATE\s+RECIPIENT\b", upper) and "USING ID" not in upper:
            if "TOKEN" in upper or "COMMENT" in upper or "PROPERTIES" not in upper:
                if "EXPIRATION" not in upper and "D2D" not in upper:
                    findings.append(
                        _make_finding(
                            "DBUC-011",
                            "delta_sharing:sql_recipient",
                            file_path,
                            lineno,
                            f"Delta Sharing CREATE RECIPIENT lacks D2D federation or bounded token expiration: {stmt[:100]}",
                        )
                    )

        # Track CREATE [EXTERNAL] TABLE
        m_tbl = re.search(
            r"CREATE\s+(?:OR\s+REPLACE\s+)?(EXTERNAL\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Z0-9_.\"`]+)\s*\((.+)\)",
            stmt,
            flags=re.IGNORECASE | re.DOTALL,
        )
        if m_tbl:
            is_ext = bool(m_tbl.group(1)) or ("LOCATION " in upper)
            tname = m_tbl.group(2).strip('"`').lower()
            col_body = m_tbl.group(3)
            created_tables.append((lineno, tname, col_body, is_ext))
            if "MASK " in col_body.upper():
                for cm in re.finditer(r"([a-zA-Z_][a-zA-Z0-9_]*)\s+[A-Z]+[^,]*\bMASK\b", col_body, flags=re.IGNORECASE):
                    masked_cols.add((tname, cm.group(1).lower()))
            if "ROW FILTER" in upper:
                row_filtered_tables.add(tname)
            if "TBLPROPERTIES" in upper and ("DATA_CLASSIFICATION" in upper or "PII_TIER" in upper):
                tagged_tables.add(tname)
            if is_ext and "READ ONLY" not in upper and "READ_ONLY" not in upper:
                findings.append(
                    _make_finding(
                        "DBUC-013",
                        f"external_table:{tname}",
                        file_path,
                        lineno,
                        f"External table '{tname}' created without read-only isolation controls",
                    )
                )

        # DBUC-015: CREATE CATALOG without ISOLATED
        m_cat = re.search(r"CREATE\s+CATALOG\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Z0-9_\"`]+)", upper)
        if m_cat:
            cname = m_cat.group(1).strip('"`').lower()
            if ("PROD" in cname.upper() or "PII" in cname.upper()) and "ISOLATED" not in upper:
                findings.append(
                    _make_finding(
                        "DBUC-015",
                        f"catalog:{cname}",
                        file_path,
                        lineno,
                        f"Production catalog '{cname}' created without ISOLATED workspace binding mode",
                    )
                )

    # Evaluate collected tables for DBUC-005, DBUC-006, DBUC-007
    for lineno, tname, col_body, _is_ext in created_tables:
        col_defs = [c.strip() for c in col_body.split(",") if c.strip()]
        has_pii = False
        has_tenant = False
        for cdef in col_defs:
            m_col = re.match(r"[`'\"]?([a-zA-Z_][a-zA-Z0-9_]*)[`'\"]?\s+", cdef)
            if not m_col:
                continue
            cname = m_col.group(1).lower()
            if cname in ("constraint", "primary", "foreign", "unique", "partitioned", "cluster"):
                continue
            if _is_pii_column(cname):
                has_pii = True
                if (tname, cname) not in masked_cols:
                    findings.append(
                        _make_finding(
                            "DBUC-005",
                            f"table:{tname}.{cname}",
                            file_path,
                            lineno,
                            f"SQL table '{tname}' defines PII column '{cname}' without SET MASK",
                        )
                    )
            if cname in ("tenant_id", "org_id", "customer_tenant_id"):
                has_tenant = True

        if has_tenant and tname not in row_filtered_tables:
            findings.append(
                _make_finding(
                    "DBUC-006",
                    f"table:{tname}",
                    file_path,
                    lineno,
                    f"SQL multi-tenant table '{tname}' defines tenant key without SET ROW FILTER",
                )
            )
        if has_pii and tname not in tagged_tables:
            findings.append(
                _make_finding(
                    "DBUC-007",
                    f"table:{tname}",
                    file_path,
                    lineno,
                    f"SQL PII table '{tname}' missing ABAC classification tags (SET TAGS / TBLPROPERTIES)",
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Native Terraform HCL Auditor (.tf)
# ---------------------------------------------------------------------------
def _extract_hcl_blocks(tf_text: str) -> list[tuple[str, str, int, str]]:
    """Lightweight brace-balanced HCL resource block extractor (zero deps)."""
    blocks: list[tuple[str, str, int, str]] = []
    pattern = re.compile(r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{', re.MULTILINE)
    for m in pattern.finditer(tf_text):
        res_type = m.group(1)
        res_name = m.group(2)
        start_line = tf_text[: m.start()].count("\n") + 1
        idx = m.end()
        depth = 1
        while idx < len(tf_text) and depth > 0:
            ch = tf_text[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            idx += 1
        body = tf_text[m.end() : idx - 1]
        blocks.append((res_type, res_name, start_line, body))
    return blocks


def audit_unity_catalog_terraform(tf_text: str, file_path: str = "<memory.tf>") -> list[Finding]:
    """Audit Databricks Unity Catalog Terraform HCL files."""
    findings: list[Finding] = []
    blocks = _extract_hcl_blocks(tf_text)

    for res_type, res_name, lineno, body in blocks:
        res_id = f"{res_type}.{res_name}"

        # DBUC-001 & DBUC-002: databricks_grants / databricks_grant
        if res_type in ("databricks_grants", "databricks_grant"):
            is_metastore_or_cat = bool(re.search(r'\b(metastore|catalog)\s*=', body))
            if is_metastore_or_cat and re.search(r'"ALL_PRIVILEGES"|"ALL PRIVILEGES"', body):
                findings.append(
                    _make_finding(
                        "DBUC-001",
                        res_id,
                        file_path,
                        lineno,
                        f"Terraform {res_id} grants ALL_PRIVILEGES on metastore/catalog",
                    )
                )
            if re.search(r'principal\s*=\s*"(account users|users)"', body, re.IGNORECASE):
                if re.search(r'"(ALL_PRIVILEGES|ALL PRIVILEGES|MODIFY|CREATE|CREATE_TABLE|CREATE_SCHEMA|CREATE_CATALOG|MANAGE)"', body):
                    findings.append(
                        _make_finding(
                            "DBUC-002",
                            res_id,
                            file_path,
                            lineno,
                            f"Terraform {res_id} assigns privileged permissions to 'account users'",
                        )
                    )

        # DBUC-003: databricks_mount or dbfs:/mnt/
        if res_type == "databricks_mount" or "dbfs:/mnt/" in body:
            findings.append(
                _make_finding(
                    "DBUC-003",
                    res_id,
                    file_path,
                    lineno,
                    f"Terraform {res_id} provisions legacy DBFS mount bypassing Unity Catalog",
                )
            )

        # DBUC-004: databricks_external_location / databricks_storage_credential
        if res_type == "databricks_external_location":
            m_url = re.search(r'url\s*=\s*"([^"]+)"', body)
            if m_url:
                u = m_url.group(1)
                if u.endswith("*") or re.match(r"^(s3a?|abfss?|gs)://[^/]+/?$", u):
                    findings.append(
                        _make_finding(
                            "DBUC-004",
                            res_id,
                            file_path,
                            lineno,
                            f"Terraform External Location {res_id} targets root/wildcard bucket '{u}'",
                        )
                    )
        if res_type == "databricks_storage_credential":
            if re.search(r'admin|s3:\*|\*\s*"', body, re.IGNORECASE):
                findings.append(
                    _make_finding(
                        "DBUC-004",
                        res_id,
                        file_path,
                        lineno,
                        f"Terraform Storage Credential {res_id} references over-permissive IAM role",
                    )
                )

        # DBUC-008: databricks_cluster
        if res_type == "databricks_cluster":
            m_mode = re.search(r'data_security_mode\s*=\s*"([^"]+)"', body)
            mode = m_mode.group(1).upper() if m_mode else "NONE"
            bad_mode = mode in ("NONE", "LEGACY_PASSTHROUGH", "NO_ISOLATION_SHARED")
            bad_init = bool(re.search(r'init_scripts\s*\{[^}]*dbfs\s*\{', body, re.DOTALL))
            if bad_mode or bad_init:
                findings.append(
                    _make_finding(
                        "DBUC-008",
                        res_id,
                        file_path,
                        lineno,
                        f"Terraform Cluster {res_id} has unsafe data_security_mode='{mode}' or legacy dbfs init_scripts",
                    )
                )

        # DBUC-009 & DBUC-010: databricks_mws_workspaces / databricks_workspace_conf
        if res_type in ("databricks_mws_workspaces", "databricks_workspace_conf"):
            if re.search(r'enableIpAccessLists"\s*=\s*"false"|no_public_ip\s*=\s*false', body):
                findings.append(
                    _make_finding(
                        "DBUC-009",
                        res_id,
                        file_path,
                        lineno,
                        f"Terraform {res_id} disables IP Access Lists or Secure Cluster Connectivity",
                    )
                )
            if res_type == "databricks_mws_workspaces":
                if "private_access_settings_id" not in body:
                    findings.append(
                        _make_finding(
                            "DBUC-009",
                            res_id,
                            file_path,
                            lineno,
                            f"Terraform workspace {res_id} omits private_access_settings_id (PrivateLink)",
                        )
                    )
                if "managed_services_customer_managed_key_id" not in body or "storage_customer_managed_key_id" not in body:
                    findings.append(
                        _make_finding(
                            "DBUC-010",
                            res_id,
                            file_path,
                            lineno,
                            f"Terraform workspace {res_id} omits Customer-Managed Key (CMK) IDs",
                        )
                    )

        # DBUC-011: databricks_recipient / databricks_metastore delta_sharing_recipient_token_lifetime_in_seconds
        if res_type == "databricks_metastore":
            m_ttl = re.search(r'delta_sharing_recipient_token_lifetime_in_seconds\s*=\s*(\d+)', body)
            if m_ttl and (int(m_ttl.group(1)) == 0 or int(m_ttl.group(1)) > 7776000):
                findings.append(
                    _make_finding(
                        "DBUC-011",
                        res_id,
                        file_path,
                        lineno,
                        f"Metastore {res_id} sets Delta Sharing token TTL to {m_ttl.group(1)}s (> 90d or eternal)",
                    )
                )
        if res_type == "databricks_recipient":
            if re.search(r'authentication_type\s*=\s*"TOKEN"', body) and "ip_access_list" not in body:
                findings.append(
                    _make_finding(
                        "DBUC-011",
                        res_id,
                        file_path,
                        lineno,
                        f"Delta Sharing recipient {res_id} uses TOKEN auth without ip_access_list restriction",
                    )
                )

        # DBUC-012: databricks_system_schema
        if res_type == "databricks_system_schema":
            if re.search(r'state\s*=\s*"DISABLE"', body, re.IGNORECASE):
                findings.append(
                    _make_finding(
                        "DBUC-012",
                        res_id,
                        file_path,
                        lineno,
                        f"Terraform {res_id} explicitly disables Unity Catalog System Table schema",
                    )
                )

        # DBUC-013: databricks_sql_table EXTERNAL
        if res_type == "databricks_sql_table":
            if re.search(r'table_type\s*=\s*"EXTERNAL"', body) and "read_only" not in body:
                findings.append(
                    _make_finding(
                        "DBUC-013",
                        res_id,
                        file_path,
                        lineno,
                        f"Terraform external table {res_id} lacks read-only isolation controls",
                    )
                )

        # DBUC-014: databricks_obo_token / databricks_token
        if res_type in ("databricks_obo_token", "databricks_token"):
            m_life = re.search(r'lifetime_seconds\s*=\s*(\d+)', body)
            if not m_life or int(m_life.group(1)) <= 0 or int(m_life.group(1)) > 86400:
                findings.append(
                    _make_finding(
                        "DBUC-014",
                        res_id,
                        file_path,
                        lineno,
                        f"Terraform {res_id} provisions static/long-lived PAT instead of short-lived OAuth",
                    )
                )

        # DBUC-015: databricks_catalog isolation_mode
        if res_type == "databricks_catalog":
            m_name = re.search(r'name\s*=\s*"([^"]+)"', body)
            cat_name = m_name.group(1) if m_name else res_name
            if re.search(r"prod|pii|finance|regulated", cat_name, re.IGNORECASE):
                if not re.search(r'isolation_mode\s*=\s*"ISOLATED"', body):
                    findings.append(
                        _make_finding(
                            "DBUC-015",
                            res_id,
                            file_path,
                            lineno,
                            f"Terraform production catalog '{cat_name}' does not set isolation_mode = \"ISOLATED\"",
                        )
                    )

    return findings


def audit_file(path: Path) -> list[Finding]:
    """Dispatch a single file to the appropriate Unity Catalog parser."""
    suffix = path.suffix.lower()
    text = path.read_text(encoding="utf-8")
    if suffix == ".json":
        payload = json.loads(text)
        if isinstance(payload, dict) and any(
            k in payload
            for k in (
                "grants",
                "dbfs_mounts",
                "external_locations",
                "storage_credentials",
                "tables",
                "clusters",
                "workspace",
                "delta_sharing_recipients",
                "system_tables",
                "service_principals",
                "catalogs",
                "hive_metastore_enabled",
            )
        ):
            return audit_unity_catalog_json(payload, str(path))
        return []
    if suffix == ".sql":
        return audit_unity_catalog_sql(text, str(path))
    if suffix == ".tf":
        return audit_unity_catalog_terraform(text, str(path))
    return []


def audit_path(target: Path) -> list[Finding]:
    """Recursively audit a file or directory for Unity Catalog findings."""
    findings: list[Finding] = []
    if target.is_file():
        return audit_file(target)
    for item in sorted(target.rglob("*")):
        if item.is_file() and item.suffix.lower() in (".json", ".sql", ".tf"):
            findings.extend(audit_file(item))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Databricks Unity Catalog Security Auditor (DBUC-001..015)")
    parser.add_argument("--target", required=True, help="File or directory to audit (.json, .tf, .sql)")
    parser.add_argument("--json", dest="json_out", help="Optional path to write JSON findings")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        help="Minimum severity to trigger exit code 2",
    )
    args = parser.parse_args(argv)

    findings = audit_path(Path(args.target))
    report = {
        "pillar": PILLAR,
        "tool": TOOL_TAG,
        "product_line": PRODUCT_LINE,
        "total_findings": len(findings),
        "findings": [f.to_dict() for f in findings],
    }

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    else:
        print(json.dumps(report, indent=2))

    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
