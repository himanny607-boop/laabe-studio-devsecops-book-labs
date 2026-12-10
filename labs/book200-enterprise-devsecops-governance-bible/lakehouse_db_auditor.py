"""Domain 3: Multi-Tenant Database, Snowflake & Unity Catalog Lakehouse Auditor.

Evaluates rules ENT-DATA-001 through ENT-DATA-010 covering ACCOUNTADMIN /
ALL PRIVILEGES abuse, Dynamic Data Masking (PII protection), Row-Level Security,
Customer-Managed Keys (CMK / Tri-Secret Secure), PrivateLink / Network Policy,
legacy DBFS / ungoverned external locations, immutable backups / Time-Travel,
cross-tenant Delta Sharing non-expiring tokens, TLS 1.3 transport enforcement,
and ACCESS_HISTORY / Unity Catalog audit table retention.

Zero third-party dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import sys
from typing import Any, Dict, List, Sequence, Tuple

from core_engine import (
    DomainAuditResult,
    Finding,
    RuleSpec,
    extract_section,
    make_finding,
    run_domain_cli,
    summarize_domain,
)

DOMAIN_NAME = "lakehouse_db"

DATA_RULES: Tuple[RuleSpec, ...] = (
    RuleSpec(
        rule_id="ENT-DATA-001",
        domain=DOMAIN_NAME,
        title="Excessive ACCOUNTADMIN or ALL PRIVILEGES Role Assignment",
        severity="CRITICAL",
        description=(
            "Granting Snowflake ACCOUNTADMIN or Unity Catalog ALL PRIVILEGES to "
            "service principals, BI tools, or more than 2 break-glass humans violates "
            "least privilege and tenant isolation."
        ),
        remediation=(
            "Restrict ACCOUNTADMIN / metastore admin to <= 2 MFA-enforced break-glass "
            "principals and migrate workloads to scoped functional roles."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "CC6.3"),
            "ISO_27001_2022": ("A.5.15", "A.8.2"),
            "HIPAA": ("164.312(a)(1)",),
            "PCI_DSS_4_0": ("7.2.1", "7.2.2"),
            "EU_AI_Act": ("Art.10", "Art.15"),
        },
        cwe="CWE-269",
        tool_ref="LS-116",
    ),
    RuleSpec(
        rule_id="ENT-DATA-002",
        domain=DOMAIN_NAME,
        title="PII Columns Missing Dynamic Data Masking (DDM) Policies",
        severity="CRITICAL",
        description=(
            "Tables containing PII, PHI, or PAN columns without tag-driven Dynamic Data "
            "Masking policies expose cleartext sensitive fields to analysts and AI pipelines."
        ),
        remediation=(
            "Classify sensitive columns with governance tags and bind deterministic "
            "Dynamic Data Masking / column masks enforced by role context."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "C1.1"),
            "ISO_27001_2022": ("A.8.11", "A.8.12"),
            "HIPAA": ("164.514(b)", "164.312(a)(1)"),
            "PCI_DSS_4_0": ("3.3.1", "3.4.1"),
            "EU_AI_Act": ("Art.10",),
        },
        cwe="CWE-359",
        tool_ref="tool_245",
    ),
    RuleSpec(
        rule_id="ENT-DATA-003",
        domain=DOMAIN_NAME,
        title="Multi-Tenant Table Missing Row-Level Security / Row Access Policy",
        severity="CRITICAL",
        description=(
            "Shared multi-tenant warehouse tables lacking Row Access Policies or Unity "
            "Catalog row filters risk cross-tenant data leakage on every query."
        ),
        remediation=(
            "Bind a mandatory Row Access Policy evaluating CURRENT_ROLE()/tenant mapping "
            "tables on every shared multi-tenant table and secure view."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "C1.1"),
            "ISO_27001_2022": ("A.5.15", "A.8.3"),
            "HIPAA": ("164.308(a)(4)",),
            "PCI_DSS_4_0": ("7.2.1",),
            "EU_AI_Act": ("Art.10", "Art.15"),
        },
        cwe="CWE-639",
        tool_ref="LS-116",
    ),
    RuleSpec(
        rule_id="ENT-DATA-004",
        domain=DOMAIN_NAME,
        title="Customer-Managed Keys (CMK / Tri-Secret Secure) Not Enforced",
        severity="HIGH",
        description=(
            "Enterprise regulated lakehouses require Customer-Managed Keys (KMS CMK / "
            "Snowflake Tri-Secret Secure) to maintain cryptographic kill-switch sovereignty."
        ),
        remediation=(
            "Enable KMS Customer-Managed Keys / Tri-Secret Secure with automated annual "
            "rotation and key-usage CloudTrail auditing."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "CC6.7"),
            "ISO_27001_2022": ("A.8.24",),
            "HIPAA": ("164.312(a)(2)(iv)",),
            "PCI_DSS_4_0": ("3.5.1", "3.6.1"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-311",
        tool_ref="LS-116",
    ),
    RuleSpec(
        rule_id="ENT-DATA-005",
        domain=DOMAIN_NAME,
        title="Public Network Exposure Without PrivateLink or Network Policy",
        severity="CRITICAL",
        description=(
            "Exposing Snowflake, Databricks, or PostgreSQL endpoints to 0.0.0.0/0 "
            "without PrivateLink and strict IP Network Policies invites credential stuffing."
        ),
        remediation=(
            "Enforce AWS PrivateLink / Azure Private Link, disable public ingress, and "
            "bind account-level Network Policies permitting only corporate egress CIDRs."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.6",),
            "ISO_27001_2022": ("A.8.20", "A.8.22"),
            "HIPAA": ("164.312(e)(1)",),
            "PCI_DSS_4_0": ("1.2.1", "1.3.1"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-284",
        tool_ref="tool_245",
    ),
    RuleSpec(
        rule_id="ENT-DATA-006",
        domain=DOMAIN_NAME,
        title="Legacy DBFS Root or Ungoverned External Storage Location Enabled",
        severity="HIGH",
        description=(
            "Legacy DBFS root mounts or ungoverned external cloud buckets bypass Unity "
            "Catalog lineage, ACL enforcement, and fine-grained audit trails."
        ),
        remediation=(
            "Disable legacy DBFS root access, migrate datasets into Unity Catalog managed "
            "volumes/tables, and enforce Storage Credentials on every external location."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "CC6.6"),
            "ISO_27001_2022": ("A.8.3", "A.8.12"),
            "HIPAA": ("164.312(a)(1)",),
            "PCI_DSS_4_0": ("7.2.1",),
            "EU_AI_Act": ("Art.10",),
        },
        cwe="CWE-732",
        tool_ref="tool_245",
    ),
    RuleSpec(
        rule_id="ENT-DATA-007",
        domain=DOMAIN_NAME,
        title="Backup Immutability or Time-Travel Retention Governance Disabled",
        severity="HIGH",
        description=(
            "Without immutable WORM backups and adequate Time-Travel/Fail-Safe retention "
            "(>= 14 days), ransomware or rogue DDL can permanently destroy regulated records."
        ),
        remediation=(
            "Enable WORM immutable backup vaults and configure Time-Travel retention "
            "to >= 14 days (90 days for financial/clinical tables) with deletion locks."
        ),
        frameworks={
            "SOC2_Type_II": ("A1.2", "A1.3"),
            "ISO_27001_2022": ("A.8.13",),
            "HIPAA": ("164.308(a)(7)(ii)(A)",),
            "PCI_DSS_4_0": ("10.5.1",),
            "EU_AI_Act": ("Art.12", "Art.15"),
        },
        cwe="CWE-693",
        tool_ref="LS-116",
    ),
    RuleSpec(
        rule_id="ENT-DATA-008",
        domain=DOMAIN_NAME,
        title="Cross-Tenant Delta Sharing Uses Non-Expiring Bearer Token",
        severity="CRITICAL",
        description=(
            "Delta Sharing recipients issued permanent or > 30-day static bearer tokens "
            "without IP access lists create unmonitored external exfiltration channels."
        ),
        remediation=(
            "Use Databricks-to-Databricks federated sharing or rotate Delta Sharing "
            "bearer tokens every <= 30 days with strict recipient IP allowlists."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "CC6.6"),
            "ISO_27001_2022": ("A.5.17", "A.5.19"),
            "HIPAA": ("164.312(d)",),
            "PCI_DSS_4_0": ("8.3.9",),
            "EU_AI_Act": ("Art.10", "Art.15"),
        },
        cwe="CWE-613",
        tool_ref="tool_245",
    ),
    RuleSpec(
        rule_id="ENT-DATA-009",
        domain=DOMAIN_NAME,
        title="Database Client Connections Permit Plaintext or Non-TLS 1.3",
        severity="HIGH",
        description=(
            "Allowing unencrypted JDBC/ODBC/SQL sessions or legacy TLS < 1.3 exposes "
            "query payloads, credentials, and regulated records to interception."
        ),
        remediation=(
            "Enforce TLS 1.3 (minimum TLS 1.3 with verify-full / OCSP fail-closed) on "
            "all warehouse, lakehouse, and relational database listeners."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.7",),
            "ISO_27001_2022": ("A.8.24",),
            "HIPAA": ("164.312(e)(2)(ii)",),
            "PCI_DSS_4_0": ("4.2.1",),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-319",
        tool_ref="LS-116",
    ),
    RuleSpec(
        rule_id="ENT-DATA-010",
        domain=DOMAIN_NAME,
        title="ACCESS_HISTORY or Unity Catalog System Audit Retention Missing",
        severity="HIGH",
        description=(
            "Forensic reconstruction and HIPAA/PCI/SOC 2 audits require continuous "
            "column-level ACCESS_HISTORY / system.access.audit retention for >= 365 days."
        ),
        remediation=(
            "Enable Snowflake ACCESS_HISTORY / Unity Catalog system.access.audit tables "
            "and stream records into immutable SIEM storage with >= 365-day retention."
        ),
        frameworks={
            "SOC2_Type_II": ("CC7.2",),
            "ISO_27001_2022": ("A.8.15",),
            "HIPAA": ("164.312(b)",),
            "PCI_DSS_4_0": ("10.2.1", "10.5.1"),
            "EU_AI_Act": ("Art.12",),
        },
        cwe="CWE-778",
        tool_ref="tool_245",
    ),
)

_RULE_BY_ID: Dict[str, RuleSpec] = {r.rule_id: r for r in DATA_RULES}


def audit_lakehouse_db(config: Dict[str, Any], artifact_uri: str = "lakehouse_db.json") -> DomainAuditResult:
    """Run all 10 Multi-Tenant Database & Lakehouse governance rules."""
    data = extract_section(config, ("lakehouse_db", "lakehouse", "database", "domain3_data"))
    findings: List[Finding] = []

    # ENT-DATA-001: ACCOUNTADMIN / ALL PRIVILEGES abuse
    priv_grants = data.get("privileged_grants", [])
    admin_count = 0
    if isinstance(priv_grants, list):
        for grant in priv_grants:
            if not isinstance(grant, dict):
                continue
            principal = str(grant.get("principal", "unknown"))
            role = str(grant.get("role", "")).upper()
            ptype = str(grant.get("principal_type", "human")).lower()
            if role in ("ACCOUNTADMIN", "ALL PRIVILEGES", "METASTORE_ADMIN", "SUPERUSER"):
                admin_count += 1
                if ptype in ("service", "bi_tool", "pipeline", "ai_agent") or grant.get("all_privileges_wildcard"):
                    findings.append(
                        make_finding(
                            _RULE_BY_ID["ENT-DATA-001"],
                            resource=f"data:grant/{principal}",
                            message=f"Non-human principal '{principal}' holds excessive privilege '{role}'.",
                            artifact_uri=artifact_uri,
                            evidence={"principal": principal, "role": role, "principal_type": ptype},
                        )
                    )
        if admin_count > 2:
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-DATA-001"],
                    resource="data:accountadmin-pool",
                    message=f"Excessive ACCOUNTADMIN/ALL PRIVILEGES count ({admin_count} > 2 maximum).",
                    artifact_uri=artifact_uri,
                    evidence={"admin_count": admin_count, "max_allowed": 2},
                )
            )

    # ENT-DATA-002 & ENT-DATA-003: PII Dynamic Data Masking & Multi-Tenant RLS
    tables = data.get("tables", [])
    if isinstance(tables, list):
        for tbl in tables:
            if not isinstance(tbl, dict):
                continue
            t_name = str(tbl.get("name", "unnamed_table"))
            has_pii = bool(tbl.get("contains_pii", False)) or bool(tbl.get("pii_columns", []))
            ddm_enabled = bool(tbl.get("dynamic_data_masking_enabled", False))
            if has_pii and not ddm_enabled:
                findings.append(
                    make_finding(
                        _RULE_BY_ID["ENT-DATA-002"],
                        resource=f"data:table/{t_name}",
                        message=f"PII table '{t_name}' is missing Dynamic Data Masking policies.",
                        artifact_uri=artifact_uri,
                        evidence={"table": t_name, "pii_columns": tbl.get("pii_columns", []), "ddm_enabled": False},
                    )
                )

            is_multi_tenant = bool(tbl.get("multi_tenant", False))
            rls_enabled = bool(tbl.get("row_level_security_enabled", False))
            if is_multi_tenant and not rls_enabled:
                findings.append(
                    make_finding(
                        _RULE_BY_ID["ENT-DATA-003"],
                        resource=f"data:table/{t_name}",
                        message=f"Multi-tenant table '{t_name}' is missing Row-Level Security / Row Access Policy.",
                        artifact_uri=artifact_uri,
                        evidence={"table": t_name, "multi_tenant": True, "rls_enabled": False},
                    )
                )

    # ENT-DATA-004: CMK / Tri-Secret Secure
    encryption = data.get("encryption", {})
    if isinstance(encryption, dict):
        cmk = bool(encryption.get("cmk_enabled", False)) or bool(encryption.get("tri_secret_secure", False))
        if not cmk:
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-DATA-004"],
                    resource="data:encryption-cmk",
                    message="Customer-Managed Keys (CMK / Tri-Secret Secure) are not enabled.",
                    artifact_uri=artifact_uri,
                    evidence={"cmk_enabled": bool(encryption.get("cmk_enabled", False)), "tri_secret_secure": bool(encryption.get("tri_secret_secure", False))},
                )
            )
    else:
        findings.append(
            make_finding(
                _RULE_BY_ID["ENT-DATA-004"],
                resource="data:encryption-cmk",
                message="Encryption configuration block is missing.",
                artifact_uri=artifact_uri,
                evidence={"encryption_present": False},
            )
        )

    # ENT-DATA-005: Public network exposure without PrivateLink / Network Policy
    network = data.get("network", {})
    if isinstance(network, dict):
        pub_access = bool(network.get("public_access_enabled", True))
        privatelink = bool(network.get("privatelink_enabled", False))
        net_policy = bool(network.get("network_policy_enforced", False))
        if pub_access or (not privatelink) or (not net_policy):
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-DATA-005"],
                    resource="data:network-perimeter",
                    message=(
                        f"Lakehouse network perimeter is exposed (public={pub_access}, "
                        f"privatelink={privatelink}, network_policy={net_policy})."
                    ),
                    artifact_uri=artifact_uri,
                    evidence={
                        "public_access_enabled": pub_access,
                        "privatelink_enabled": privatelink,
                        "network_policy_enforced": net_policy,
                    },
                )
            )

    # ENT-DATA-006: Legacy DBFS / ungoverned external locations
    storage = data.get("storage", {})
    if isinstance(storage, dict):
        legacy_dbfs = bool(storage.get("legacy_dbfs_enabled", False))
        ungoverned = storage.get("ungoverned_external_locations", [])
        if legacy_dbfs or (isinstance(ungoverned, list) and len(ungoverned) > 0):
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-DATA-006"],
                    resource="data:storage-governance",
                    message=(
                        f"Legacy DBFS enabled ({legacy_dbfs}) or ungoverned external storage "
                        f"locations detected ({len(ungoverned) if isinstance(ungoverned, list) else 0})."
                    ),
                    artifact_uri=artifact_uri,
                    evidence={"legacy_dbfs_enabled": legacy_dbfs, "ungoverned_external_locations": ungoverned},
                )
            )

    # ENT-DATA-007: Backup immutability & Time-Travel retention
    backup = data.get("backup", {})
    if isinstance(backup, dict):
        immutable = bool(backup.get("immutable_worm_enabled", False))
        tt_days = backup.get("time_travel_days", 0)
        if (not immutable) or (not isinstance(tt_days, (int, float))) or tt_days < 14:
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-DATA-007"],
                    resource="data:backup-immutability",
                    message=f"Immutable backup ({immutable}) or Time-Travel retention ({tt_days}d < 14d) is non-compliant.",
                    artifact_uri=artifact_uri,
                    evidence={"immutable_worm_enabled": immutable, "time_travel_days": tt_days},
                )
            )

    # ENT-DATA-008: Delta Sharing non-expiring tokens
    shares = data.get("delta_sharing_recipients", [])
    if isinstance(shares, list):
        for rec in shares:
            if not isinstance(rec, dict):
                continue
            r_name = str(rec.get("recipient", "external-recipient"))
            never_expires = bool(rec.get("token_never_expires", False))
            ttl_days = rec.get("token_ttl_days", 999)
            if never_expires or (isinstance(ttl_days, (int, float)) and ttl_days > 30):
                findings.append(
                    make_finding(
                        _RULE_BY_ID["ENT-DATA-008"],
                        resource=f"data:delta-share/{r_name}",
                        message=f"Delta Sharing recipient '{r_name}' uses non-expiring or long-lived token (ttl={ttl_days}d).",
                        artifact_uri=artifact_uri,
                        evidence={"recipient": r_name, "token_never_expires": never_expires, "token_ttl_days": ttl_days},
                    )
                )

    # ENT-DATA-009: Plaintext / non-TLS 1.3 database connections
    transport = data.get("transport", {})
    if isinstance(transport, dict):
        allow_plain = bool(transport.get("allow_plaintext", False))
        min_tls = str(transport.get("min_tls_version", "1.0")).strip()
        if allow_plain or min_tls != "1.3":
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-DATA-009"],
                    resource="data:transport-tls",
                    message=f"Database transport permits plaintext ({allow_plain}) or TLS version '{min_tls}' != '1.3'.",
                    artifact_uri=artifact_uri,
                    evidence={"allow_plaintext": allow_plain, "min_tls_version": min_tls},
                )
            )

    # ENT-DATA-010: ACCESS_HISTORY / Unity Catalog audit retention >= 365 days
    audit_cfg = data.get("audit_logging", {})
    if isinstance(audit_cfg, dict):
        enabled = bool(audit_cfg.get("access_history_enabled", False))
        retention_days = audit_cfg.get("retention_days", 0)
        if (not enabled) or (not isinstance(retention_days, (int, float))) or retention_days < 365:
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-DATA-010"],
                    resource="data:audit-retention",
                    message=f"ACCESS_HISTORY/system audit logging disabled ({enabled}) or retention ({retention_days}d < 365d).",
                    artifact_uri=artifact_uri,
                    evidence={"access_history_enabled": enabled, "retention_days": retention_days},
                )
            )

    return summarize_domain(DOMAIN_NAME, DATA_RULES, findings)


def get_rules() -> Sequence[RuleSpec]:
    return DATA_RULES


if __name__ == "__main__":
    sys.exit(
        run_domain_cli(
            audit_lakehouse_db,
            "Domain 3: Multi-Tenant Database & Lakehouse Governance Auditor (ENT-DATA-001..010)",
        )
    )
