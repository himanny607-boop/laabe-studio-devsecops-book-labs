#!/usr/bin/env python3
"""Pillar III: Data Lakehouse Security Auditor — Apache Iceberg, Delta Lake, Snowflake & BigQuery (LKH-001..LKH-018).

Zero-dependency Python 3.11+ static security auditor for Iceberg REST / Apache
Polaris / Unity Catalog authentication, credential vending, KMS/Parquet Modular
Encryption, column-level PII masking & RLS, GDPR snapshot retention vacuuming,
external table location prefix pinning, Spark/Trino UDF sandboxing, WORM catalog
audit logging, Write-Audit-Publish (WAP) branching, Delta Sharing token scopes,
AI feature view PII masking, VPC bucket policies, connector JAR pinning, orphan
file cleanup, and query scan-byte Denial-of-Wallet guardrails.

Includes `evaluate_lakehouse_retention_masking(...)` aligned with LS-144 ($89)
and tool_321.

Runtime purity: 100% Python 3.11+ standard library, safe for
`PYTHONDONTWRITEBYTECODE=1 python3 -B`.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any


PILLAR_ID = "data_lakehouse"
TOOL_NAME = "LakehouseCatalogPiiAuditor"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

SEVERITY_RANK: dict[str, int] = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SARIF_LEVEL_MAP: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

SENSITIVE_DATA_TAGS: frozenset[str] = frozenset({"pii", "phi", "pci", "restricted", "confidential", "gdpr"})
BROAD_PRINCIPALS: frozenset[str] = frozenset({"public", "all_users", "all_account_users", "*", "everyone", "anonymous"})
DANGEROUS_PRIVILEGES: frozenset[str] = frozenset({"all privileges", "all", "modify", "write", "drop", "manage", "owner"})
SHA256_HEX_RE = re.compile(r"^(?:sha256:)?[0-9a-fA-F]{64}$")
DYNAMIC_VERSION_RE = re.compile(r"(?:latest|snapshot|\+|\*)", re.IGNORECASE)

RULE_CATALOG: dict[str, dict[str, Any]] = {
    "LKH-001": {
        "rule_id": "LKH-001",
        "name": "UnauthenticatedOrStaticKeyCatalogEndpoint",
        "severity": "CRITICAL",
        "cvss": 9.2,
        "cwe": "CWE-306",
        "short_description": "Unauthenticated or static-key Iceberg REST Catalog, Polaris, or Unity Catalog endpoint without OAuth2/OIDC short-lived tokens.",
        "remediation": "Enforce OAuth2/OIDC short-lived bearer tokens (TTL <= 1h) on all Iceberg REST, Polaris, and Unity Catalog endpoints.",
        "frameworks": ["NIST SP 800-207", "SOC 2 CC6.1", "ISO 27001 A.5.15"],
    },
    "LKH-002": {
        "rule_id": "LKH-002",
        "name": "MissingIcebergCredentialVending",
        "severity": "CRITICAL",
        "cvss": 9.0,
        "cwe": "CWE-522",
        "short_description": "Missing credential vending (X-Iceberg-Access-Delegation: vended-credentials) exposes broad static S3/R2/GCS IAM keys to compute engines.",
        "remediation": "Enable catalog credential vending (vended-credentials) issuing table-scoped short-lived STS tokens and purge static IAM keys.",
        "frameworks": ["SOC 2 CC6.3", "NIST SP 800-207", "ISO 27001 A.8.24"],
    },
    "LKH-003": {
        "rule_id": "LKH-003",
        "name": "UnencryptedSensitiveLakehouseStorage",
        "severity": "HIGH",
        "cvss": 8.2,
        "cwe": "CWE-311",
        "short_description": "Unencrypted Lakehouse table storage (missing SSE-KMS CMK or Parquet Modular Encryption) for sensitive/PII training tables.",
        "remediation": "Mandate SSE-KMS customer-managed keys (CMK) and Parquet Modular Encryption on all PII/PHI/PCI lakehouse tables.",
        "frameworks": ["GDPR Art.32", "HIPAA 164.312", "SOC 2 CC6.7"],
    },
    "LKH-004": {
        "rule_id": "LKH-004",
        "name": "MissingColumnMaskingOrRowLevelSecurity",
        "severity": "CRITICAL",
        "cvss": 8.9,
        "cwe": "CWE-359",
        "short_description": "Missing column-level masking or row-level security (RLS) policy on tables tagged with PII, PHI, or PCI classifications.",
        "remediation": "Attach dynamic column masking policies and tenant Row-Level Security (RLS) filters to every PII/PHI/PCI table.",
        "frameworks": ["GDPR Art.25", "SOC 2 CC6.1", "ISO 27001 A.8.11"],
    },
    "LKH-005": {
        "rule_id": "LKH-005",
        "name": "UnboundedTimeTravelSnapshotRetention",
        "severity": "HIGH",
        "cvss": 7.9,
        "cwe": "CWE-459",
        "short_description": "Unbounded Iceberg snapshot or Delta _delta_log time-travel retention (>30 days) violates GDPR/CCPA right-to-erasure vacuum rules.",
        "remediation": "Cap history.expire.max-snapshot-age-ms and delta.deletedFileRetentionDuration to <=30 days and run scheduled expire_snapshots/VACUUM.",
        "frameworks": ["GDPR Art.17", "CCPA 1798.105", "ISO 27001 A.8.10"],
    },
    "LKH-006": {
        "rule_id": "LKH-006",
        "name": "UnconstrainedTableLocationPathTraversal",
        "severity": "CRITICAL",
        "cvss": 8.8,
        "cwe": "CWE-22",
        "short_description": "Unconstrained table location prefix allows cross-tenant s3:// or r2:// path traversal during external table registration.",
        "remediation": "Pin allowed storage location prefixes per namespace in Polaris/Unity Catalog and reject '..' or foreign bucket URIs.",
        "frameworks": ["OWASP API1", "SOC 2 CC6.6", "ISO 27001 A.8.22"],
    },
    "LKH-007": {
        "rule_id": "LKH-007",
        "name": "UnsandboxedArbitraryUdfExecution",
        "severity": "CRITICAL",
        "cvss": 9.3,
        "cwe": "CWE-94",
        "short_description": "Arbitrary Python/Scala/Java UDF execution enabled on shared Spark/Trino clusters without sandbox allowlist or code signing.",
        "remediation": "Disable arbitrary ad-hoc UDFs on multi-tenant Spark/Trino clusters and require signed, allowlisted sandboxed UDF bundles.",
        "frameworks": ["NIST SP 800-190", "SOC 2 CC6.1", "CWE-94"],
    },
    "LKH-008": {
        "rule_id": "LKH-008",
        "name": "MissingImmutableWormCatalogAuditLogging",
        "severity": "HIGH",
        "cvss": 7.7,
        "cwe": "CWE-778",
        "short_description": "Missing immutable catalog audit logging (metadata commits, DROP TABLE, snapshot rollback, grant changes) to WORM archive.",
        "remediation": "Stream all catalog DDL, commit, rollback, and GRANT/REVOKE events to an Object-Lock WORM archive with >=365-day retention.",
        "frameworks": ["SOC 2 CC7.2", "ISO 27001 A.8.15", "EU AI Act Art.12"],
    },
    "LKH-009": {
        "rule_id": "LKH-009",
        "name": "OverlyPermissivePublicCatalogGrant",
        "severity": "HIGH",
        "cvss": 8.4,
        "cwe": "CWE-732",
        "short_description": "Overly permissive catalog grants (ALL PRIVILEGES or MODIFY to PUBLIC/all_users) on curated Gold or AI-Feature namespaces.",
        "remediation": "Revoke ALL PRIVILEGES/MODIFY from PUBLIC/all_users and enforce least-privilege role-based grants on Gold/AI-Feature schemas.",
        "frameworks": ["SOC 2 CC6.3", "ISO 27001 A.5.15", "NIST SP 800-207"],
    },
    "LKH-010": {
        "rule_id": "LKH-010",
        "name": "UnverifiedExternalDatasetIngestion",
        "severity": "HIGH",
        "cvss": 8.1,
        "cwe": "CWE-345",
        "short_description": "Unverified external dataset ingestion into Bronze/Silver zones lacks SHA-256 lineage manifest and data-poisoning anomaly checks.",
        "remediation": "Require verified SHA-256 dataset manifests and statistical poisoning/schema anomaly gates prior to Bronze/Silver ingestion.",
        "frameworks": ["OWASP LLM03", "EU AI Act Art.10", "NIST AI RMF"],
    },
    "LKH-011": {
        "rule_id": "LKH-011",
        "name": "CleartextLakehouseMetadataTransport",
        "severity": "HIGH",
        "cvss": 7.8,
        "cwe": "CWE-319",
        "short_description": "Cleartext Trino/Spark/Iceberg metadata transport (http:// or TLS verify disabled) between query coordinators, workers, and catalog.",
        "remediation": "Enforce https:// with TLS certificate verification (ssl.verify=true) across all Trino, Spark, and Iceberg REST endpoints.",
        "frameworks": ["SOC 2 CC6.7", "ISO 27001 A.8.24", "PCI DSS 4.2"],
    },
    "LKH-012": {
        "rule_id": "LKH-012",
        "name": "MissingWapBranchProtectionAndCommitSigning",
        "severity": "HIGH",
        "cvss": 8.0,
        "cwe": "CWE-345",
        "short_description": "Missing Iceberg table commit-signing or branch protection (main branch direct overwrite without Write-Audit-Publish staging).",
        "remediation": "Enforce Write-Audit-Publish (WAP) staging branches with automated data-quality audits and signed fast-forward promotion to main.",
        "frameworks": ["SLSA v1.0", "EU AI Act Art.10", "SOC 2 CC8.1"],
    },
    "LKH-013": {
        "rule_id": "LKH-013",
        "name": "ExcessiveDeltaSharingOrRestTokenTtl",
        "severity": "HIGH",
        "cvss": 8.3,
        "cwe": "CWE-613",
        "short_description": "Exposed Delta Sharing or Iceberg REST bearer tokens with excessive TTL (>24h) or missing IP/VPC endpoint condition restriction.",
        "remediation": "Restrict Delta Sharing and REST bearer token TTL to <=24h and bind tokens to approved IP/VPC endpoint allowlists.",
        "frameworks": ["OWASP API2", "SOC 2 CC6.1", "NIST SP 800-207"],
    },
    "LKH-014": {
        "rule_id": "LKH-014",
        "name": "UnmaskedPiiInAiFeatureViewsOrEmbeddings",
        "severity": "CRITICAL",
        "cvss": 8.7,
        "cwe": "CWE-359",
        "short_description": "Unmasked PII leakage into materialized AI feature views or vector-embedding export pipelines without differential privacy or hashing.",
        "remediation": "Apply deterministic salted hashing, tokenization, or differential privacy before exporting Lakehouse columns to AI features or vector DBs.",
        "frameworks": ["GDPR Art.25", "OWASP LLM06", "EU AI Act Art.10"],
    },
    "LKH-015": {
        "rule_id": "LKH-015",
        "name": "MissingLakehouseBucketVpcOrgPolicy",
        "severity": "HIGH",
        "cvss": 8.0,
        "cwe": "CWE-284",
        "short_description": "Missing cross-account/cross-region bucket policy (aws:SourceVpc or aws:PrincipalOrgID) on underlying Lakehouse object buckets.",
        "remediation": "Attach strict bucket policies enforcing aws:SourceVpc / aws:SourceVpce and aws:PrincipalOrgID to stop credential-exfiltration replays.",
        "frameworks": ["SOC 2 CC6.6", "ISO 27001 A.8.20", "NIST SP 800-207"],
    },
    "LKH-016": {
        "rule_id": "LKH-016",
        "name": "UnpinnedSparkTrinoConnectorJars",
        "severity": "MEDIUM",
        "cvss": 6.9,
        "cwe": "CWE-829",
        "short_description": "Unpinned Spark/Trino connector JARs or Maven coordinates pulled without checksum verification (supply-chain poisoning).",
        "remediation": "Pin exact immutable connector versions with verified SHA-256 checksums mirrored in an internal artifact repository.",
        "frameworks": ["SLSA v1.0", "NIST SSDF PW.4", "SOC 2 CC8.1"],
    },
    "LKH-017": {
        "rule_id": "LKH-017",
        "name": "UnvacuumedOrphanParquetFiles",
        "severity": "HIGH",
        "cvss": 7.5,
        "cwe": "CWE-459",
        "short_description": "Orphan file retention and unvacuumed deleted Parquet data files linger beyond compliance SLA (remove_orphan_files disabled).",
        "remediation": "Enable scheduled Iceberg remove_orphan_files / Delta VACUUM with orphan_retention_days <= 7 to purge deleted Parquet shards.",
        "frameworks": ["GDPR Art.17", "CCPA 1798.105", "SOC 2 CC6.5"],
    },
    "LKH-018": {
        "rule_id": "LKH-018",
        "name": "MissingLakehouseQueryScanByteGuardrail",
        "severity": "MEDIUM",
        "cvss": 6.8,
        "cwe": "CWE-770",
        "short_description": "Missing Lakehouse query cost/scan-byte guardrail (max_bytes_scanned) allows full-table scan Denial-of-Wallet attacks.",
        "remediation": "Configure positive max_bytes_scanned / BigQuery maximum_bytes_billed / Snowflake resource monitor quotas per role.",
        "frameworks": ["FinOps Security", "OWASP API4", "SOC 2 A1.2"],
    },
}


@dataclass(frozen=True)
class Finding:
    """Normalized deterministic security finding."""

    rule_id: str
    pillar: str
    name: str
    severity: str
    cvss: float
    cwe: str
    resource: str
    file_path: str
    line: int
    message: str
    remediation: str
    evidence: str
    frameworks: list[str] = field(default_factory=list)
    fingerprint: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _compute_fingerprint(rule_id: str, resource: str, file_path: str, evidence: str) -> str:
    payload = f"{rule_id}|{resource}|{file_path}|{evidence}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:24]


def _make_finding(
    rule_id: str,
    resource: str,
    file_path: str,
    line: int,
    message: str,
    evidence: str,
) -> Finding:
    meta = RULE_CATALOG[rule_id]
    return Finding(
        rule_id=rule_id,
        pillar=PILLAR_ID,
        name=meta["name"],
        severity=meta["severity"],
        cvss=float(meta["cvss"]),
        cwe=meta["cwe"],
        resource=resource,
        file_path=file_path,
        line=max(1, int(line)),
        message=message,
        remediation=meta["remediation"],
        evidence=evidence,
        frameworks=list(meta["frameworks"]),
        fingerprint=_compute_fingerprint(rule_id, resource, file_path, evidence),
    )


def _parse_properties_text(content: str) -> dict[str, Any]:
    """Parse Trino/Spark .properties key=value config into structured lakehouse dict."""
    props: dict[str, str] = {}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            props[k.strip()] = v.strip()
    if not props:
        return {}
    doc: dict[str, Any] = {"catalog_name": props.get("connector.name", "trino-iceberg"), "properties": props}
    uri = props.get("iceberg.rest-catalog.uri") or props.get("spark.sql.catalog.prod.uri")
    if uri:
        doc["transport"] = {
            "endpoint": uri,
            "tls_verify": props.get("iceberg.rest-catalog.security.tls-verify", "true").lower() != "false",
        }
    auth_type = props.get("iceberg.rest-catalog.security") or props.get("spark.sql.catalog.prod.auth")
    if auth_type:
        doc["catalog_auth"] = {"mode": auth_type}
    if "iceberg.rest-catalog.vended-credentials-enabled" in props:
        doc["credential_vending"] = {
            "enabled": props["iceberg.rest-catalog.vended-credentials-enabled"].lower() == "true",
            "header": "X-Iceberg-Access-Delegation: vended-credentials"
            if props["iceberg.rest-catalog.vended-credentials-enabled"].lower() == "true"
            else "",
        }
    return doc


def _audit_single_document(doc: dict[str, Any], file_path: str, findings: list[Finding]) -> None:
    if not isinstance(doc, dict):
        return

    for bundle_key in ("catalogs", "lakehouses"):
        sub = doc.get(bundle_key)
        if isinstance(sub, list):
            for item in sub:
                if isinstance(item, dict):
                    _audit_single_document(item, file_path, findings)

    cat_name = str(doc.get("catalog_name") or doc.get("name") or "lakehouse-catalog")

    # LKH-001: Unauthenticated or static-key Iceberg REST / Polaris / Unity Catalog
    auth = doc.get("catalog_auth") if isinstance(doc.get("catalog_auth"), dict) else None
    if auth is not None:
        mode = str(auth.get("mode", "")).lower()
        ttl_min = auth.get("token_ttl_minutes", 60)
        static_key = bool(auth.get("static_api_key"))
        if mode not in {"oauth2", "oidc", "oauth2_oidc"} or static_key or (isinstance(ttl_min, (int, float)) and ttl_min > 60):
            findings.append(
                _make_finding(
                    "LKH-001",
                    f"{cat_name}/auth",
                    file_path,
                    1,
                    f"Catalog endpoint uses weak authentication (mode={mode or 'none'}, static_key={static_key}, ttl_min={ttl_min}) instead of short-lived OAuth2/OIDC.",
                    f"mode={mode or 'none'}, static_key={static_key}, ttl_min={ttl_min}",
                )
            )

    # LKH-002: Missing credential vending (X-Iceberg-Access-Delegation: vended-credentials)
    vending = doc.get("credential_vending") if isinstance(doc.get("credential_vending"), dict) else None
    if vending is not None:
        enabled = bool(vending.get("enabled"))
        header = str(vending.get("header") or vending.get("access_delegation") or "").lower()
        static_iam = bool(vending.get("static_iam_keys_distributed"))
        if not enabled or "vended-credentials" not in header or static_iam:
            findings.append(
                _make_finding(
                    "LKH-002",
                    f"{cat_name}/credential-vending",
                    file_path,
                    1,
                    "Lakehouse catalog omits X-Iceberg-Access-Delegation: vended-credentials or distributes static storage IAM keys to compute.",
                    f"enabled={enabled}, header={header or 'missing'}, static_iam={static_iam}",
                )
            )

    # Tables loop covering LKH-003, LKH-004, LKH-005, LKH-006, LKH-012, LKH-017
    tables = doc.get("tables") if isinstance(doc.get("tables"), list) else []
    if isinstance(doc.get("table"), dict):
        tables = tables + [doc["table"]]
    allowed_prefixes = [str(p).rstrip("/") + "/" for p in (doc.get("allowed_location_prefixes") or [])]

    for tbl in tables:
        if not isinstance(tbl, dict):
            continue
        tname = str(tbl.get("name") or tbl.get("table_id") or "unnamed_table")
        tags = {str(t).lower() for t in (tbl.get("tags") or tbl.get("classifications") or [])}
        if tbl.get("classification"):
            tags.add(str(tbl["classification"]).lower())
        is_sensitive = bool(tags & SENSITIVE_DATA_TAGS) or bool(tbl.get("contains_pii"))

        # LKH-003: Unencrypted sensitive Lakehouse table storage
        enc = tbl.get("encryption") if isinstance(tbl.get("encryption"), dict) else None
        if is_sensitive and enc is not None:
            sse_kms = bool(enc.get("sse_kms_cmk"))
            parquet_enc = bool(enc.get("parquet_modular_encryption"))
            if not (sse_kms or parquet_enc):
                findings.append(
                    _make_finding(
                        "LKH-003",
                        f"{cat_name}/{tname}",
                        file_path,
                        1,
                        f"Sensitive table '{tname}' lacks SSE-KMS CMK or Parquet Modular Encryption.",
                        f"tags={sorted(tags)}, sse_kms_cmk={sse_kms}, parquet_modular={parquet_enc}",
                    )
                )
        elif is_sensitive and tbl.get("encrypted") is False:
            findings.append(
                _make_finding(
                    "LKH-003",
                    f"{cat_name}/{tname}",
                    file_path,
                    1,
                    f"Sensitive table '{tname}' explicitly disables storage encryption.",
                    f"tags={sorted(tags)}, encrypted=false",
                )
            )

        # LKH-004: Missing column-level masking or RLS on PII/PHI/PCI tables
        if is_sensitive and (
            "column_masking_enabled" in tbl or "row_level_security_enabled" in tbl or "masking_policies" in tbl
        ):
            col_mask = bool(tbl.get("column_masking_enabled") or (tbl.get("masking_policies") or []))
            rls_ok = bool(tbl.get("row_level_security_enabled") or tbl.get("rls_policy"))
            if not (col_mask and rls_ok):
                findings.append(
                    _make_finding(
                        "LKH-004",
                        f"{cat_name}/{tname}",
                        file_path,
                        1,
                        f"Sensitive PII/PHI/PCI table '{tname}' lacks required column-level masking or Row-Level Security (RLS).",
                        f"column_masking={col_mask}, rls={rls_ok}",
                    )
                )

        # LKH-005: Unbounded snapshot / _delta_log time-travel retention (>30 days)
        ret_days = tbl.get("snapshot_retention_days")
        if ret_days is None and isinstance(tbl.get("properties"), dict):
            ms_val = tbl["properties"].get("history.expire.max-snapshot-age-ms")
            if isinstance(ms_val, (int, float)):
                ret_days = ms_val / 86_400_000.0
        if ret_days is not None and (not isinstance(ret_days, (int, float)) or ret_days > 30 or ret_days <= 0):
            findings.append(
                _make_finding(
                    "LKH-005",
                    f"{cat_name}/{tname}",
                    file_path,
                    1,
                    f"Table '{tname}' snapshot time-travel retention ({ret_days} days) exceeds 30-day GDPR/CCPA erasure limit.",
                    f"snapshot_retention_days={ret_days}",
                )
            )

        # LKH-006: Unconstrained table location prefix / path traversal
        loc = str(tbl.get("location", "")).strip()
        if loc:
            has_traversal = ".." in loc
            tbl_allowed = [str(p).rstrip("/") + "/" for p in (tbl.get("allowed_prefixes") or allowed_prefixes)]
            outside_prefix = bool(tbl_allowed) and not any(loc.startswith(pref) for pref in tbl_allowed)
            if has_traversal or outside_prefix or tbl.get("prefix_pinning_enabled") is False:
                findings.append(
                    _make_finding(
                        "LKH-006",
                        f"{cat_name}/{tname}",
                        file_path,
                        1,
                        f"External table '{tname}' location '{loc}' permits cross-tenant path traversal or escapes pinned bucket prefix.",
                        f"location={loc}, traversal={has_traversal}, outside_prefix={outside_prefix}",
                    )
                )

        # LKH-012: Missing Iceberg commit-signing / branch protection (WAP staging)
        wap = tbl.get("wap_governance") if isinstance(tbl.get("wap_governance"), dict) else None
        if wap is not None:
            wap_en = bool(wap.get("wap_enabled"))
            protect_main = bool(wap.get("protect_main_branch"))
            commit_sig = bool(wap.get("commit_signing_enabled"))
            if not (wap_en and protect_main and commit_sig):
                findings.append(
                    _make_finding(
                        "LKH-012",
                        f"{cat_name}/{tname}",
                        file_path,
                        1,
                        f"Table '{tname}' allows direct main-branch overwrite without Write-Audit-Publish (WAP) staging and commit signing.",
                        f"wap_enabled={wap_en}, protect_main={protect_main}, commit_signing={commit_sig}",
                    )
                )

        # LKH-017: Orphan file retention & unvacuumed deleted Parquet files
        orphan = tbl.get("orphan_cleanup") if isinstance(tbl.get("orphan_cleanup"), dict) else None
        if orphan is not None:
            rem_enabled = bool(orphan.get("remove_orphan_files_enabled"))
            orphan_days = orphan.get("orphan_retention_days", 999)
            if not rem_enabled or (isinstance(orphan_days, (int, float)) and orphan_days > 7):
                findings.append(
                    _make_finding(
                        "LKH-017",
                        f"{cat_name}/{tname}",
                        file_path,
                        1,
                        f"Table '{tname}' leaves deleted Parquet orphan files unvacuumed (enabled={rem_enabled}, days={orphan_days}).",
                        f"remove_orphan_files={rem_enabled}, orphan_retention_days={orphan_days}",
                    )
                )

    # LKH-007: Arbitrary Python/Scala/Java UDF execution on shared Spark/Trino clusters
    udf_cfg = doc.get("udf_policy") if isinstance(doc.get("udf_policy"), dict) else None
    if udf_cfg is not None:
        arb_udf = bool(udf_cfg.get("allow_arbitrary_udf"))
        sandbox = bool(udf_cfg.get("sandbox_allowlist_enforced"))
        signed = bool(udf_cfg.get("code_signing_required"))
        if arb_udf or not (sandbox and signed):
            findings.append(
                _make_finding(
                    "LKH-007",
                    f"{cat_name}/udf-policy",
                    file_path,
                    1,
                    "Shared Spark/Trino cluster permits arbitrary Python/Scala/Java UDF execution without sandbox allowlist and code signing.",
                    f"allow_arbitrary_udf={arb_udf}, sandbox_allowlist={sandbox}, code_signing={signed}",
                )
            )

    # LKH-008: Missing immutable catalog audit logging to WORM archive
    audit_cfg = doc.get("audit_logging") if isinstance(doc.get("audit_logging"), dict) else None
    if audit_cfg is not None:
        enabled = bool(audit_cfg.get("enabled"))
        worm = bool(audit_cfg.get("worm_immutable"))
        events = {str(e).lower() for e in (audit_cfg.get("captured_events") or [])}
        required_events = {"commit", "drop_table", "rollback", "grant_change"}
        missing_ev = sorted(required_events - events)
        if not enabled or not worm or missing_ev:
            findings.append(
                _make_finding(
                    "LKH-008",
                    f"{cat_name}/audit-logging",
                    file_path,
                    1,
                    f"Catalog audit logging lacks WORM immutability or misses critical DDL/commit events {missing_ev}.",
                    f"enabled={enabled}, worm={worm}, missing_events={missing_ev}",
                )
            )

    # LKH-009: Overly permissive catalog grants (ALL PRIVILEGES/MODIFY to PUBLIC/all_users)
    grants = doc.get("grants") if isinstance(doc.get("grants"), list) else []
    for idx, gr in enumerate(grants):
        if not isinstance(gr, dict):
            continue
        principal = str(gr.get("principal", "")).lower()
        ns = str(gr.get("namespace") or gr.get("target") or "default").lower()
        privs = {str(p).lower() for p in (gr.get("privileges") or ([gr["privilege"]] if gr.get("privilege") else []))}
        bad_privs = sorted(privs & DANGEROUS_PRIVILEGES)
        if principal in BROAD_PRINCIPALS and bad_privs:
            findings.append(
                _make_finding(
                    "LKH-009",
                    f"{cat_name}/grant[{idx}]:{ns}",
                    file_path,
                    1,
                    f"Namespace '{ns}' grants excessive privileges {bad_privs} to broad principal '{principal}'.",
                    f"principal={principal}, namespace={ns}, privileges={bad_privs}",
                )
            )

    # LKH-010: Unverified external dataset ingestion lacking SHA-256 lineage & poisoning checks
    ingestions = doc.get("ingestion_pipelines") if isinstance(doc.get("ingestion_pipelines"), list) else []
    if isinstance(doc.get("ingestion"), dict):
        ingestions = ingestions + [doc["ingestion"]]
    for ing in ingestions:
        if not isinstance(ing, dict):
            continue
        iname = str(ing.get("name", "external-ingest"))
        sha_ok = bool(ing.get("sha256_manifest_verified")) or bool(
            SHA256_HEX_RE.match(str(ing.get("manifest_sha256", "")))
        )
        anomaly_ok = bool(ing.get("poisoning_anomaly_checks_enabled"))
        if not (sha_ok and anomaly_ok):
            findings.append(
                _make_finding(
                    "LKH-010",
                    f"{cat_name}/ingest:{iname}",
                    file_path,
                    1,
                    f"External dataset ingestion '{iname}' lacks SHA-256 lineage manifest verification or data-poisoning anomaly checks.",
                    f"sha256_verified={sha_ok}, poisoning_checks={anomaly_ok}",
                )
            )

    # LKH-011: Cleartext Trino/Spark/Iceberg metadata transport
    transports = doc.get("transports") if isinstance(doc.get("transports"), list) else []
    if isinstance(doc.get("transport"), dict):
        transports = transports + [doc["transport"]]
    for idx, tr in enumerate(transports):
        if not isinstance(tr, dict):
            continue
        ep = str(tr.get("endpoint") or tr.get("uri") or "").strip()
        tls_verify = tr.get("tls_verify", True)
        if ep.lower().startswith("http://") or tls_verify is False:
            findings.append(
                _make_finding(
                    "LKH-011",
                    f"{cat_name}/transport[{idx}]",
                    file_path,
                    1,
                    f"Lakehouse metadata transport endpoint '{ep}' uses cleartext http:// or disables TLS certificate verification.",
                    f"endpoint={ep}, tls_verify={tls_verify}",
                )
            )

    # LKH-013: Exposed Delta Sharing / Iceberg REST bearer tokens with excessive TTL (>24h) or missing IP/VPC restriction
    sharing_tokens = doc.get("sharing_tokens") if isinstance(doc.get("sharing_tokens"), list) else []
    if isinstance(doc.get("delta_sharing"), dict):
        sharing_tokens = sharing_tokens + [doc["delta_sharing"]]
    for st in sharing_tokens:
        if not isinstance(st, dict):
            continue
        sname = str(st.get("name", "delta-sharing"))
        ttl_hours = st.get("token_ttl_hours")
        ip_or_vpc = bool(st.get("ip_allowlist") or st.get("vpc_endpoint_condition"))
        if not isinstance(ttl_hours, (int, float)) or ttl_hours > 24 or ttl_hours <= 0 or not ip_or_vpc:
            findings.append(
                _make_finding(
                    "LKH-013",
                    f"{cat_name}/sharing:{sname}",
                    file_path,
                    1,
                    f"Delta Sharing / REST bearer token '{sname}' has excessive TTL ({ttl_hours}h > 24h) or lacks IP/VPC restriction.",
                    f"ttl_hours={ttl_hours}, ip_or_vpc_restricted={ip_or_vpc}",
                )
            )

    # LKH-014: Unmasked PII leakage into materialized AI feature views or vector-embedding exports
    feature_exports = doc.get("ai_feature_exports") if isinstance(doc.get("ai_feature_exports"), list) else []
    if isinstance(doc.get("feature_view"), dict):
        feature_exports = feature_exports + [doc["feature_view"]]
    for fv in feature_exports:
        if not isinstance(fv, dict):
            continue
        fname = str(fv.get("name", "ai-feature-view"))
        source_has_pii = bool(fv.get("source_contains_pii", True))
        masked = bool(
            fv.get("pii_hashed_or_tokenized")
            or fv.get("differential_privacy_enabled")
            or fv.get("pii_stripped")
        )
        if source_has_pii and not masked:
            findings.append(
                _make_finding(
                    "LKH-014",
                    f"{cat_name}/feature-view:{fname}",
                    file_path,
                    1,
                    f"AI feature view / embedding export '{fname}' propagates unmasked PII without hashing, tokenization, or differential privacy.",
                    f"source_contains_pii={source_has_pii}, privacy_transform={masked}",
                )
            )

    # LKH-015: Missing cross-account/cross-region bucket policy (aws:SourceVpc / aws:PrincipalOrgID)
    buckets = doc.get("storage_buckets") if isinstance(doc.get("storage_buckets"), list) else []
    if isinstance(doc.get("bucket_policy"), dict):
        buckets = buckets + [doc["bucket_policy"]]
    for bkt in buckets:
        if not isinstance(bkt, dict):
            continue
        bname = str(bkt.get("name") or bkt.get("bucket") or "lakehouse-bucket")
        conds = bkt.get("conditions") if isinstance(bkt.get("conditions"), dict) else bkt
        has_vpc = bool(conds.get("aws:SourceVpc") or conds.get("aws:SourceVpce") or conds.get("source_vpc_restricted"))
        has_org = bool(conds.get("aws:PrincipalOrgID") or conds.get("principal_org_restricted"))
        if not (has_vpc and has_org):
            findings.append(
                _make_finding(
                    "LKH-015",
                    f"{cat_name}/bucket:{bname}",
                    file_path,
                    1,
                    f"Lakehouse storage bucket '{bname}' lacks aws:SourceVpc/SourceVpce or aws:PrincipalOrgID policy restrictions.",
                    f"source_vpc={has_vpc}, principal_org={has_org}",
                )
            )

    # LKH-016: Unpinned Spark/Trino connector JARs or Maven coordinates without checksum verification
    connectors = doc.get("connectors") if isinstance(doc.get("connectors"), list) else []
    for conn in connectors:
        if not isinstance(conn, dict):
            continue
        cname = str(conn.get("name") or conn.get("coordinate") or "connector-jar")
        ver = str(conn.get("version") or conn.get("coordinate") or "")
        checksum = str(conn.get("sha256") or "")
        if DYNAMIC_VERSION_RE.search(ver) or not SHA256_HEX_RE.match(checksum):
            findings.append(
                _make_finding(
                    "LKH-016",
                    f"{cat_name}/connector:{cname}",
                    file_path,
                    1,
                    f"Lakehouse connector '{cname}' uses unpinned version or lacks SHA-256 checksum verification.",
                    f"version={ver or 'unspecified'}, sha256_valid={bool(SHA256_HEX_RE.match(checksum))}",
                )
            )

    # LKH-018: Missing Lakehouse query cost/scan-byte guardrail (max_bytes_scanned)
    qgov = doc.get("query_governance") if isinstance(doc.get("query_governance"), dict) else None
    if qgov is not None:
        max_bytes = qgov.get("max_bytes_scanned")
        if max_bytes is None:
            max_bytes = qgov.get("maximum_bytes_billed")
        ceiling_bytes = int(qgov.get("max_allowed_bytes", 10 * 1024**4))  # default 10 TiB hard cap
        if not isinstance(max_bytes, (int, float)) or max_bytes <= 0 or max_bytes > ceiling_bytes:
            findings.append(
                _make_finding(
                    "LKH-018",
                    f"{cat_name}/query-governance",
                    file_path,
                    1,
                    f"Lakehouse query scan-byte guardrail max_bytes_scanned ({max_bytes}) is missing or exceeds safe cap.",
                    f"max_bytes_scanned={max_bytes}, ceiling_bytes={ceiling_bytes}",
                )
            )


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    dedup: dict[str, Finding] = {}
    for f in findings:
        dedup[f.fingerprint] = f
    return sorted(
        dedup.values(),
        key=lambda f: (-SEVERITY_RANK[f.severity], f.rule_id, f.file_path, f.line, f.resource, f.fingerprint),
    )


def audit_config(config: dict[str, Any] | list[dict[str, Any]], source_path: str = "<memory>") -> list[Finding]:
    """Audit structured Lakehouse catalog/table config dict(s) across LKH-001..LKH-018."""
    findings: list[Finding] = []
    docs = config if isinstance(config, list) else [config]
    for doc in docs:
        _audit_single_document(doc, source_path, findings)
    return _sort_findings(findings)


def audit_text(content: str, file_path: str = "<memory>") -> list[Finding]:
    """Parse JSON or .properties Lakehouse configuration text and audit all 18 rules."""
    stripped = content.strip()
    if not stripped:
        return []
    if file_path.lower().endswith(".properties"):
        parsed = _parse_properties_text(content)
        return audit_config(parsed, source_path=file_path)
    if stripped.startswith("{") or stripped.startswith("["):
        loaded = json.loads(stripped)
        if isinstance(loaded, dict):
            return audit_config([loaded], source_path=file_path)
        if isinstance(loaded, list):
            return audit_config([d for d in loaded if isinstance(d, dict)], source_path=file_path)
    parsed = _parse_properties_text(content)
    return audit_config(parsed, source_path=file_path)


def audit_path(target: str | Path) -> list[Finding]:
    """Recursively audit Lakehouse config files (.json, .properties) at target."""
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")
    files = [root] if root.is_file() else sorted(
        p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in {".json", ".properties"}
    )
    all_findings: list[Finding] = []
    for path in files:
        content = path.read_text(encoding="utf-8", errors="replace")
        all_findings.extend(audit_text(content, file_path=str(path)))
    return _sort_findings(all_findings)


def evaluate_lakehouse_retention_masking(
    total_pii_columns: int,
    masked_pii_columns: int,
    snapshot_retention_days: int = 30,
    orphan_retention_days: int = 7,
    rls_enabled: bool = True,
    worm_audit_enabled: bool = True,
    max_scan_tb: float = 1.0,
    cost_per_tb_usd: float = 5.0,
) -> dict[str, Any]:
    """Evaluate GDPR Snapshot Retention, PII Column Masking Coverage & Scan DoW cap (LS-144 ($89) / tool_321)."""
    if total_pii_columns < 0 or masked_pii_columns < 0 or masked_pii_columns > total_pii_columns:
        raise ValueError("Invalid PII column counts: 0 <= masked_pii_columns <= total_pii_columns required.")
    if snapshot_retention_days < 0 or orphan_retention_days < 0 or max_scan_tb <= 0 or cost_per_tb_usd < 0:
        raise ValueError("Retention days must be >= 0, max_scan_tb > 0, and cost_per_tb_usd >= 0.")

    masking_coverage_pct = (
        100.0 if total_pii_columns == 0 else round((masked_pii_columns / total_pii_columns) * 100.0, 2)
    )
    gdpr_erasure_compliant = snapshot_retention_days <= 30 and orphan_retention_days <= 7
    max_single_query_cost_usd = round(max_scan_tb * cost_per_tb_usd, 2)

    score = 100
    if masking_coverage_pct < 100.0:
        score -= int(round((100.0 - masking_coverage_pct) * 0.45))
    if not rls_enabled and total_pii_columns > 0:
        score -= 20
    if snapshot_retention_days > 30:
        score -= 20
    if orphan_retention_days > 7:
        score -= 10
    if not worm_audit_enabled:
        score -= 10
    if max_scan_tb > 10.0:
        score -= 10
    score = max(0, score)

    if score >= 90 and gdpr_erasure_compliant and masking_coverage_pct == 100.0:
        tier = "COMPLIANT"
    elif score >= 70:
        tier = "AT_RISK"
    elif score >= 45:
        tier = "NON_COMPLIANT"
    else:
        tier = "CRITICAL"

    return {
        "ecosystem_ref": "LS-144 ($89) / tool_321",
        "total_pii_columns": total_pii_columns,
        "masked_pii_columns": masked_pii_columns,
        "masking_coverage_pct": masking_coverage_pct,
        "snapshot_retention_days": snapshot_retention_days,
        "orphan_retention_days": orphan_retention_days,
        "gdpr_art17_erasure_compliant": gdpr_erasure_compliant,
        "rls_enabled": rls_enabled,
        "worm_audit_enabled": worm_audit_enabled,
        "max_single_query_cost_usd": max_single_query_cost_usd,
        "governance_score": score,
        "compliance_tier": tier,
    }


def build_sarif(findings: list[Finding], target: str) -> dict[str, Any]:
    rules = [
        {
            "id": meta["rule_id"],
            "name": meta["name"],
            "shortDescription": {"text": meta["short_description"]},
            "fullDescription": {"text": f"{meta['short_description']} Remediation: {meta['remediation']}"},
            "defaultConfiguration": {"level": SARIF_LEVEL_MAP[meta["severity"]]},
            "properties": {
                "severity": meta["severity"],
                "cvss": meta["cvss"],
                "cwe": meta["cwe"],
                "frameworks": meta["frameworks"],
            },
        }
        for _, meta in sorted(RULE_CATALOG.items())
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL_MAP[f.severity],
            "message": {"text": f"{f.message} Remediation: {f.remediation}"},
            "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file_path},
                        "region": {"startLine": f.line},
                    }
                }
            ],
            "properties": {
                "pillar": f.pillar,
                "severity": f.severity,
                "cvss": f.cvss,
                "cwe": f.cwe,
                "resource": f.resource,
                "evidence": f.evidence,
                "frameworks": f.frameworks,
            },
        }
        for f in findings
    ]
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {"target": target, "pillar": PILLAR_ID, "ecosystem": "LS-144 ($89) / tool_321"},
            }
        ],
    }


def format_markdown(findings: list[Finding], target: str) -> str:
    lines = [
        f"# Data Lakehouse Catalog & PII Governance Audit (`{target}`)",
        "",
        f"- **Total Findings**: {len(findings)}",
        "- **Ecosystem**: `LS-144 ($89)` / `tool_321`",
        "",
        "| Rule | Severity | CVSS | CWE | Resource | Message |",
        "|------|----------|------|-----|----------|---------|",
    ]
    for f in findings:
        lines.append(f"| `{f.rule_id}` | **{f.severity}** | {f.cvss:.1f} | {f.cwe} | `{f.resource}` | {f.message} |")
    if not findings:
        lines.append("| — | PASS | — | — | — | Zero Data Lakehouse governance findings detected. |")
    return "\n".join(lines) + "\n"


def evaluate_fail_on(findings: list[Finding], fail_on: str | None) -> int:
    if not fail_on:
        return 0
    threshold = SEVERITY_RANK[fail_on.upper()]
    return 2 if any(SEVERITY_RANK[f.severity] >= threshold for f in findings) else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pillar III: Data Lakehouse Catalog & PII Governance Auditor (LKH-001..LKH-018 | LS-144 ($89) / tool_321)"
    )
    parser.add_argument("--input", required=True, help="Lakehouse config file or directory to audit")
    parser.add_argument("--format", choices=["json", "sarif", "markdown"], default="json", help="Output format")
    parser.add_argument(
        "--fail-on",
        choices=["low", "medium", "high", "critical", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default=None,
        help="Exit with code 2 if any finding meets or exceeds this severity",
    )
    parser.add_argument("--out", default=None, help="Optional file path to write formatted report")
    args = parser.parse_args(argv)

    try:
        findings = audit_path(args.input)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if args.format == "sarif":
        rendered = json.dumps(build_sarif(findings, args.input), indent=2)
    elif args.format == "markdown":
        rendered = format_markdown(findings, args.input)
    else:
        payload = {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "pillar": PILLAR_ID,
            "ecosystem": "LS-144 ($89) / tool_321",
            "target": args.input,
            "total_findings": len(findings),
            "findings": [f.to_dict() for f in findings],
        }
        rendered = json.dumps(payload, indent=2)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        print(rendered)

    return evaluate_fail_on(findings, args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
