#!/usr/bin/env python3
"""
Pillar III: Apache Spark, Apache Iceberg & Trino Lakehouse ACL Auditor
======================================================================
Rules LKH-001..LKH-015 (Zero-Dependency Python 3.11+ stdlib).

Analyzes:
  - Apache Spark configuration (`spark-defaults.conf`, `.properties`,
    Spark-on-Kubernetes `SparkApplication` YAML/JSON, PySpark `.py` AST)
  - Apache Iceberg REST / Hive Metastore / Nessie / Glue Catalog configs &
    table metadata manifests (TLS/OAuth2/SigV4, vended credentials, snapshot
    path-traversal, time-travel retention & GDPR erasure)
  - Trino distributed SQL engine configs (`config.properties`,
    `access-control.properties`, `rules.json`, catalog `.properties`) for
    HTTPS/shared-secret, authenticators, impersonation, wildcard ACLs,
    row-level filters, dynamic column masking, and query audit logging.

Product & Ecosystem Alignment:
  - LS-129: Apache Spark, Iceberg & Trino Lakehouse ACL Hardening Guard Pro
  - tool_279: AutoFactory Spark, Iceberg & Trino Lakehouse ACL Auditor
  - LS-115 ($799): 900th Empire 300-Seat Enterprise Complete DevSecOps Master Suite
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from airflow_dag_security_auditor import (
    SEVERITY_ORDER,
    Finding,
    RuleSpec,
    parse_key_value_properties,
    parse_simple_yaml_documents,
    walk_dict_paths,
)

# ---------------------------------------------------------------------------
# Pillar III Rule Catalog (LKH-001 .. LKH-015)
# ---------------------------------------------------------------------------

LAKEHOUSE_RULES: Dict[str, RuleSpec] = {
    "LKH-001": RuleSpec(
        rule_id="LKH-001",
        pillar="LAKEHOUSE_COMPUTE_ACL",
        severity="CRITICAL",
        title="Apache Spark RPC Authentication Disabled (spark.authenticate=false)",
        description=(
            "Spark cluster configuration omits or disables `spark.authenticate`, allowing "
            "unauthenticated rogue executors or network peers to register against the Spark "
            "Driver and execute arbitrary JVM/Python code."
        ),
        remediation=(
            "Set `spark.authenticate true` paired with short-lived per-application secrets "
            "injected by Kubernetes/YARN (`spark.authenticate.secret` via secret mount)."
        ),
        cwe="CWE-306",
        compliance={
            "SOC2": "CC6.1 / CC6.6",
            "ISO27001": "A.8.2 / A.8.20",
            "HIPAA": "§164.312(d)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 8.2",
            "NIST-800-53": "IA-3 / AC-3",
        },
        product="LS-129 / tool_279",
    ),
    "LKH-002": RuleSpec(
        rule_id="LKH-002",
        pillar="LAKEHOUSE_COMPUTE_ACL",
        severity="CRITICAL",
        title="Apache Spark Network RPC, SSL, or Local Shuffle Encryption Disabled",
        description=(
            "Spark disables `spark.network.crypto.enabled`, `spark.io.encryption.enabled`, "
            "or `spark.ssl.enabled`, exposing distributed shuffle blocks, broadcast variables, "
            "and intermediate spill files in plaintext across nodes and ephemeral disks."
        ),
        remediation=(
            "Enable `spark.network.crypto.enabled true`, `spark.io.encryption.enabled true`, "
            "`spark.network.crypto.cipher AES/GCM/NoPadding`, and `spark.ssl.enabled true`."
        ),
        cwe="CWE-319",
        compliance={
            "SOC2": "CC6.7",
            "ISO27001": "A.8.20 / A.8.24",
            "HIPAA": "§164.312(e)(1)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 4.2 / Req 3.5",
            "NIST-800-53": "SC-8 / SC-28",
        },
        product="LS-129 / tool_279",
    ),
    "LKH-003": RuleSpec(
        rule_id="LKH-003",
        pillar="LAKEHOUSE_COMPUTE_ACL",
        severity="HIGH",
        title="Apache Spark UI / History Server ACLs Disabled or Wildcard Permitted",
        description=(
            "Spark disables `spark.acls.enable` or grants wildcard `*` to `spark.ui.view.acls`, "
            "`spark.admin.acls`, or `spark.modify.acls`, allowing any user with UI access to "
            "inspect Spark environment configs, stage SQL plans, or kill running jobs."
        ),
        remediation=(
            "Set `spark.acls.enable true`, configure an authenticating `spark.ui.filters` "
            "SSO/OIDC proxy filter, and replace wildcard `*` ACLs with explicit principal lists."
        ),
        cwe="CWE-732",
        compliance={
            "SOC2": "CC6.1 / CC6.3",
            "ISO27001": "A.8.2 / A.8.3",
            "HIPAA": "§164.312(a)(1)",
            "GDPR": "Art. 25",
            "PCI-DSS": "Req 7.2",
            "NIST-800-53": "AC-3 / AC-6",
        },
        product="LS-129 / tool_279",
    ),
    "LKH-004": RuleSpec(
        rule_id="LKH-004",
        pillar="LAKEHOUSE_COMPUTE_ACL",
        severity="CRITICAL",
        title="Hardcoded Static Cloud Object Storage Keys in Spark, Iceberg, or Trino Config",
        description=(
            "Static AWS (`fs.s3a.access.key` / `fs.s3a.secret.key` / `s3.access-key-id`), "
            "Azure (`fs.azure.account.key`), or GCP private keys are hardcoded in lakehouse "
            "configuration files instead of short-lived federated workload identities."
        ),
        remediation=(
            "Migrate to IRSA (AWS EKS), GCP Workload Identity, or Azure Managed Identity "
            "paired with Iceberg REST Catalog short-lived vended credentials."
        ),
        cwe="CWE-798",
        compliance={
            "SOC2": "CC6.1 / CC6.7",
            "ISO27001": "A.8.24",
            "HIPAA": "§164.312(d)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 3.5 / Req 8.2",
            "NIST-800-53": "IA-5 / SC-12",
        },
        product="LS-129 / tool_279",
    ),
    "LKH-005": RuleSpec(
        rule_id="LKH-005",
        pillar="LAKEHOUSE_COMPUTE_ACL",
        severity="HIGH",
        title="Privileged Spark-on-Kubernetes Pod Template or Unbounded Dynamic Allocation",
        description=(
            "SparkApplication driver/executor pods run as root (`runAsUser: 0`), enable "
            "`privileged: true`, mount `hostPath` scratch volumes, or set unbounded "
            "`spark.dynamicAllocation.maxExecutors` (> 500) creating container escape & EDoS risk."
        ),
        remediation=(
            "Enforce non-root `securityContext` (`runAsNonRoot: true`, `runAsUser >= 1000`, "
            "`allowPrivilegeEscalation: false`), use encrypted emptyDir/ephemeral PVC scratch, "
            "and cap `spark.dynamicAllocation.maxExecutors <= 500`."
        ),
        cwe="CWE-250",
        compliance={
            "SOC2": "CC6.6 / A1.2",
            "ISO27001": "A.8.2 / A.8.6",
            "HIPAA": "§164.312(a)(1)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 2.2",
            "NIST-800-53": "AC-6 / SC-5",
        },
        product="LS-129 / tool_279",
    ),
    "LKH-006": RuleSpec(
        rule_id="LKH-006",
        pillar="LAKEHOUSE_COMPUTE_ACL",
        severity="CRITICAL",
        title="Unauthenticated or Plaintext Apache Iceberg REST / Hive Metastore Catalog",
        description=(
            "Iceberg REST Catalog uses plaintext `http://` URI, omits OAuth2/SigV4 "
            "authentication (`oauth2-server-uri` / `sigv4-enabled` / `token`), or Hive "
            "Metastore disables Kerberos SASL (`hive.metastore.sasl.enabled=false`)."
        ),
        remediation=(
            "Serve Iceberg REST Catalog exclusively over HTTPS/TLS 1.3 with short-lived "
            "OAuth2/OIDC tokens or AWS SigV4 authentication, and require SASL on legacy HMS."
        ),
        cwe="CWE-306",
        compliance={
            "SOC2": "CC6.1 / CC6.7",
            "ISO27001": "A.8.2 / A.8.20",
            "HIPAA": "§164.312(d) / §164.312(e)(1)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 4.2 / Req 8.2",
            "NIST-800-53": "IA-2 / SC-8",
        },
        product="LS-129 / tool_279",
    ),
    "LKH-007": RuleSpec(
        rule_id="LKH-007",
        pillar="LAKEHOUSE_COMPUTE_ACL",
        severity="CRITICAL",
        title="Iceberg Metadata / Snapshot Path-Traversal or Untrusted Warehouse Location",
        description=(
            "Iceberg table location, `write.data.path`, or snapshot `metadata-location` "
            "contains `..` path-traversal sequences, `file://` local paths, or references "
            "untrusted external buckets outside approved warehouse prefixes."
        ),
        remediation=(
            "Enforce catalog-side location allowlisting, reject `..` and `file://` URIs in "
            "Iceberg REST Catalog commit validators, and bind each namespace to an immutable "
            "KMS-encrypted warehouse bucket prefix."
        ),
        cwe="CWE-22",
        compliance={
            "SOC2": "CC6.1 / CC7.1",
            "ISO27001": "A.8.28",
            "HIPAA": "§164.312(c)(1)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 6.2.4",
            "NIST-800-53": "SI-10 / AC-3",
        },
        product="LS-129 / tool_279",
    ),
    "LKH-008": RuleSpec(
        rule_id="LKH-008",
        pillar="LAKEHOUSE_COMPUTE_ACL",
        severity="HIGH",
        title="Disabled Iceberg Credential Vending or Over-Broad Bucket Wildcard IAM",
        description=(
            "Iceberg REST Catalog disables short-lived credential vending (`vended-credentials` "
            "disabled) or assigns wildcard `s3:*` / `*` storage policies to compute engines."
        ),
        remediation=(
            "Enable `X-Iceberg-Access-Delegation: vended-credentials` (STS AssumeRole with "
            "table-prefix session policies) so Spark/Trino executors never hold bucket-wide IAM."
        ),
        cwe="CWE-269",
        compliance={
            "SOC2": "CC6.1 / CC6.3",
            "ISO27001": "A.8.2 / A.8.3",
            "HIPAA": "§164.312(a)(1)",
            "GDPR": "Art. 25",
            "PCI-DSS": "Req 7.2",
            "NIST-800-53": "AC-6",
        },
        product="LS-129 / tool_279",
    ),
    "LKH-009": RuleSpec(
        rule_id="LKH-009",
        pillar="LAKEHOUSE_COMPUTE_ACL",
        severity="MEDIUM",
        title="Missing Iceberg Snapshot Expiration, Orphan Vacuum, or GDPR Retention Bounds",
        description=(
            "Iceberg table properties retain snapshots beyond 30 days (`history.expire."
            "max-snapshot-age-ms > 2592000000`), disable `write.metadata.delete-after-commit."
            "enabled`, or omit branch/tag write protection, breaking GDPR Right to Erasure."
        ),
        remediation=(
            "Set `history.expire.max-snapshot-age-ms <= 2592000000` (<= 30 days), enable "
            "`write.metadata.delete-after-commit.enabled=true`, schedule `expire_snapshots` "
            "& `remove_orphan_files`, and enforce delete-file compaction."
        ),
        cwe="CWE-212",
        compliance={
            "SOC2": "C1.2",
            "ISO27001": "A.8.10",
            "HIPAA": "§164.310(d)(2)",
            "GDPR": "Art. 5(1)(e) / Art. 17",
            "PCI-DSS": "Req 3.2",
            "NIST-800-53": "SI-12",
        },
        product="LS-129 / tool_279",
    ),
    "LKH-010": RuleSpec(
        rule_id="LKH-010",
        pillar="LAKEHOUSE_COMPUTE_ACL",
        severity="CRITICAL",
        title="Trino Wildcard `allow: all` Access Control Rule or Missing Default-Deny",
        description=(
            "Trino `rules.json` or `access-control.properties` uses `allow-all`, grants "
            "wildcard `privileges: [\"ALL\"]` / `allow: \"all\"` to `.*` / `*` users, or "
            "omits a catch-all default-deny rule at the end of the policy chain."
        ),
        remediation=(
            "Replace `allow-all` with file/OPA/Ranger access control, restrict grants to "
            "explicit roles/schemas/tables, and terminate every rule section with a default-deny entry."
        ),
        cwe="CWE-284",
        compliance={
            "SOC2": "CC6.1 / CC6.3",
            "ISO27001": "A.8.2 / A.8.3",
            "HIPAA": "§164.312(a)(1)",
            "GDPR": "Art. 25 / Art. 32",
            "PCI-DSS": "Req 7.2",
            "NIST-800-53": "AC-3 / AC-6",
        },
        product="LS-129 / tool_279",
    ),
    "LKH-011": RuleSpec(
        rule_id="LKH-011",
        pillar="LAKEHOUSE_COMPUTE_ACL",
        severity="HIGH",
        title="Missing Trino Row-Level Security Filters or Column Masking on PII Tables",
        description=(
            "Trino `rules.json` grants query access to regulated/PII tables (`customers`, "
            "`users`, `patients`, `payments`, `transactions`, `pii`) without enforcing row "
            "`filter` expressions or `mask` directives on sensitive columns."
        ),
        remediation=(
            "Attach tenant-scoped row `filter` expressions and dynamic column `mask` "
            "policies (e.g., SHA-256 / partial redaction) for every PII/PHI/PCI table in Trino."
        ),
        cwe="CWE-200",
        compliance={
            "SOC2": "CC6.1 / C1.1",
            "ISO27001": "A.8.11 / A.8.12",
            "HIPAA": "§164.312(a)(1)",
            "GDPR": "Art. 25 / Art. 32",
            "PCI-DSS": "Req 3.4 / Req 7.2",
            "NIST-800-53": "AC-3 / MP-6",
        },
        product="LS-129 / tool_279",
    ),
    "LKH-012": RuleSpec(
        rule_id="LKH-012",
        pillar="LAKEHOUSE_COMPUTE_ACL",
        severity="CRITICAL",
        title="Trino Plaintext HTTP or Missing Coordinator-Worker Shared Secret",
        description=(
            "Trino `config.properties` disables `http-server.https.enabled`, disables "
            "`internal-communication.https.required`, or omits/uses a weak "
            "`internal-communication.shared-secret` (< 32 chars)."
        ),
        remediation=(
            "Enable `http-server.https.enabled=true`, `internal-communication.https.required=true`, "
            "and provision a 32+ byte high-entropy `internal-communication.shared-secret`."
        ),
        cwe="CWE-319",
        compliance={
            "SOC2": "CC6.7",
            "ISO27001": "A.8.20 / A.8.24",
            "HIPAA": "§164.312(e)(1)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 4.2",
            "NIST-800-53": "SC-8 / IA-3",
        },
        product="LS-129 / tool_279",
    ),
    "LKH-013": RuleSpec(
        rule_id="LKH-013",
        pillar="LAKEHOUSE_COMPUTE_ACL",
        severity="HIGH",
        title="Trino Authentication Disabled or Wildcard User Impersonation",
        description=(
            "Trino omits `http-server.authentication.type` (or sets `NONE`), or defines "
            "an `impersonation` rule allowing wildcard `.*` principals to impersonate "
            "`admin` or arbitrary lakehouse users."
        ),
        remediation=(
            "Enforce OAUTH2, JWT, or CERTIFICATE authentication in `config.properties` and "
            "restrict `impersonation` strictly to named BI service accounts targeting scoped roles."
        ),
        cwe="CWE-287",
        compliance={
            "SOC2": "CC6.1 / CC6.2",
            "ISO27001": "A.8.2 / A.8.5",
            "HIPAA": "§164.312(d)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 8.2",
            "NIST-800-53": "IA-2 / AC-3",
        },
        product="LS-129 / tool_279",
    ),
    "LKH-014": RuleSpec(
        rule_id="LKH-014",
        pillar="LAKEHOUSE_COMPUTE_ACL",
        severity="HIGH",
        title="Dynamic SQL Injection in PySpark/Trino Query or Missing Query Audit Logging",
        description=(
            "PySpark/Trino client constructs SQL queries using f-strings or string "
            "concatenation inside `spark.sql(...)` / `cursor.execute(...)`, or Trino "
            "omits query event-listener audit logging."
        ),
        remediation=(
            "Use parameterized Spark SQL (`spark.sql(query, args=...)`) and Trino prepared "
            "statements, and enable a tamper-evident Trino event-listener audit sink."
        ),
        cwe="CWE-89",
        compliance={
            "SOC2": "CC7.1 / CC7.2",
            "ISO27001": "A.8.15 / A.8.28",
            "HIPAA": "§164.312(b)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 6.2.4 / Req 10.2",
            "NIST-800-53": "SI-10 / AU-2",
        },
        product="LS-129 / tool_279",
    ),
    "LKH-015": RuleSpec(
        rule_id="LKH-015",
        pillar="LAKEHOUSE_COMPUTE_ACL",
        severity="MEDIUM",
        title="Unencrypted Object Storage Transport/SSE-KMS or Disabled Lakehouse SSL Verification",
        description=(
            "Lakehouse connector disables S3/GCS TLS (`fs.s3a.connection.ssl.enabled=false`, "
            "`hive.s3.ssl.enabled=false`, `s3.ssl.enabled=false`), disables Trino SSL "
            "verification (`trino.ssl.verification=NONE`), or omits SSE-KMS encryption."
        ),
        remediation=(
            "Require HTTPS (`*.ssl.enabled=true`), enable `FULL` TLS certificate verification, "
            "and enforce `SSE-KMS` (`fs.s3a.server-side-encryption-algorithm=SSE-KMS`) on all buckets."
        ),
        cwe="CWE-311",
        compliance={
            "SOC2": "CC6.7",
            "ISO27001": "A.8.24",
            "HIPAA": "§164.312(a)(2)(iv)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 3.5 / Req 4.2",
            "NIST-800-53": "SC-8 / SC-28",
        },
        product="LS-129 / tool_279",
    ),
}

_STATIC_CLOUD_CRED_KEYS = (
    "fs.s3a.access.key",
    "fs.s3a.secret.key",
    "spark.hadoop.fs.s3a.access.key",
    "spark.hadoop.fs.s3a.secret.key",
    "s3.access-key-id",
    "s3.secret-access-key",
    "hive.s3.aws-access-key",
    "hive.s3.aws-secret-key",
    "fs.azure.account.key",
    "fs.gs.auth.service.account.private.key",
    "aws_secret_access_key",
)

_PII_TABLE_HINTS = (
    "customer",
    "user",
    "patient",
    "payment",
    "transaction",
    "pii",
    "phi",
    "card",
    "account",
    "employee",
    "salary",
    "ssn",
)

_WEAK_SHARED_SECRETS = {"", "changeme", "secret", "trino", "default", "test", "password"}

_UNTRUSTED_BUCKET_HINTS = ("untrusted", "attacker", "evil", "public-dump", "tmp-exfil", "external-raw")


def _make_finding(
    rule_id: str,
    file_path: str,
    line: int,
    message: str,
    evidence: str = "",
) -> Finding:
    spec = LAKEHOUSE_RULES[rule_id]
    return Finding(
        rule_id=spec.rule_id,
        pillar=spec.pillar,
        severity=spec.severity,
        title=spec.title,
        message=message,
        file_path=file_path,
        line=line,
        evidence=evidence[:240],
        remediation=spec.remediation,
        cwe=spec.cwe,
        compliance=dict(spec.compliance),
        product=spec.product,
    )


def _find_line(text: str, needle: str) -> int:
    low = needle.lower()
    for idx, line in enumerate(text.splitlines(), start=1):
        if low in line.lower():
            return idx
    return 1


def _looks_like_lakehouse_file(text: str, file_path: str) -> bool:
    low = file_path.lower()
    if any(tok in low for tok in ("spark", "iceberg", "trino", "hive", "catalog", "rules.json", "access-control", "metadata.json")):
        return True
    markers = (
        "spark.authenticate",
        "spark.network.crypto",
        "spark.acls.enable",
        "spark.sql.catalog",
        "SparkApplication",
        "SparkSession",
        "iceberg",
        "format-version",
        "table-uuid",
        "metadata-location",
        "history.expire.max-snapshot-age-ms",
        "http-server.https.enabled",
        "internal-communication.shared-secret",
        "access-control.name",
        "impersonation",
    )
    return any(m in text for m in markers)


# ---------------------------------------------------------------------------
# Key-Value Properties / spark-defaults.conf / Trino config.properties Auditor
# ---------------------------------------------------------------------------


def audit_lakehouse_properties(text: str, file_path: str) -> List[Finding]:
    """Audit spark-defaults.conf, Iceberg catalog .properties, and Trino .properties."""
    findings: List[Finding] = []
    props = parse_key_value_properties(text)
    if not props:
        return findings

    low_keys = {k.lower(): (v, ln) for k, (v, ln) in props.items()}
    low_name = Path(file_path).name.lower()

    is_spark = "spark" in low_name or any(k.startswith("spark.") for k in low_keys)
    is_trino_config = (
        "trino" in low_name
        or "http-server.https.enabled" in low_keys
        or "internal-communication.shared-secret" in low_keys
        or "http-server.authentication.type" in low_keys
        or "coordinator" in low_keys
    )
    is_trino_acl = "access-control.name" in low_keys
    is_iceberg = (
        "iceberg" in low_name
        or any("iceberg" in k or "iceberg" in v.lower() for k, (v, _) in low_keys.items())
        or "history.expire.max-snapshot-age-ms" in low_keys
        or "warehouse" in low_keys
    )

    # --- Spark Rules (LKH-001, LKH-002, LKH-003, LKH-005) ---
    if is_spark:
        auth_val, auth_ln = low_keys.get("spark.authenticate", ("", 1))
        if auth_val.lower() != "true":
            findings.append(
                _make_finding(
                    "LKH-001",
                    file_path,
                    auth_ln,
                    f"Spark RPC authentication is disabled or missing (`spark.authenticate={auth_val or 'unset'}`).",
                    evidence=f"spark.authenticate={auth_val or 'unset'}",
                )
            )

        crypto_val, crypto_ln = low_keys.get("spark.network.crypto.enabled", ("", 1))
        io_enc_val, io_ln = low_keys.get("spark.io.encryption.enabled", ("", 1))
        ssl_val, ssl_ln = low_keys.get("spark.ssl.enabled", ("", 1))
        if crypto_val.lower() != "true":
            findings.append(
                _make_finding(
                    "LKH-002",
                    file_path,
                    crypto_ln,
                    f"Spark RPC network crypto disabled or omitted (`spark.network.crypto.enabled={crypto_val or 'unset'}`).",
                    evidence=f"spark.network.crypto.enabled={crypto_val or 'unset'}",
                )
            )
        if io_enc_val.lower() == "false" or ssl_val.lower() == "false":
            findings.append(
                _make_finding(
                    "LKH-002",
                    file_path,
                    io_ln if io_enc_val.lower() == "false" else ssl_ln,
                    "Spark local shuffle encryption (`spark.io.encryption.enabled`) or SSL (`spark.ssl.enabled`) is explicitly disabled.",
                    evidence=f"io.encryption={io_enc_val}, ssl={ssl_val}",
                )
            )

        acl_val, acl_ln = low_keys.get("spark.acls.enable", ("", 1))
        if acl_val.lower() == "false" or ("spark.acls.enable" not in low_keys and "spark.ui.view.acls" in low_keys):
            findings.append(
                _make_finding(
                    "LKH-003",
                    file_path,
                    acl_ln,
                    f"Spark UI/History ACLs disabled (`spark.acls.enable={acl_val or 'unset'}`).",
                    evidence=f"spark.acls.enable={acl_val or 'unset'}",
                )
            )
        for acl_k in ("spark.ui.view.acls", "spark.admin.acls", "spark.modify.acls"):
            if acl_k in low_keys and low_keys[acl_k][0].strip() == "*":
                findings.append(
                    _make_finding(
                        "LKH-003",
                        file_path,
                        low_keys[acl_k][1],
                        f"Spark UI/Admin ACL `{acl_k}=*` grants wildcard access to every user.",
                        evidence=f"{acl_k}=*",
                    )
                )

        max_exec_val, max_exec_ln = low_keys.get("spark.dynamicallocation.maxexecutors", ("", 1))
        if max_exec_val.isdigit() and int(max_exec_val) > 500:
            findings.append(
                _make_finding(
                    "LKH-005",
                    file_path,
                    max_exec_ln,
                    f"Spark dynamic allocation sets excessive `spark.dynamicAllocation.maxExecutors={max_exec_val}` (> 500).",
                    evidence=f"spark.dynamicAllocation.maxExecutors={max_exec_val}",
                )
            )

    # --- LKH-004: Static Cloud Storage Keys ---
    for k, (v, ln) in low_keys.items():
        if any(k == bad or k.endswith("." + bad) or bad in k for bad in _STATIC_CLOUD_CRED_KEYS):
            if v and not v.startswith(("$", "{{", "vault:", "env:")):
                findings.append(
                    _make_finding(
                        "LKH-004",
                        file_path,
                        ln,
                        f"Hardcoded static cloud storage credential `{k}` detected in lakehouse configuration.",
                        evidence=f"{k}=<redacted:{len(v)} chars>",
                    )
                )

    # --- Iceberg Catalog & Retention Rules (LKH-006, LKH-007, LKH-008, LKH-009) ---
    if is_iceberg:
        for k, (v, ln) in low_keys.items():
            # Plaintext REST catalog URI
            if (k.endswith(".uri") or k in ("uri", "iceberg.rest-catalog.uri")) and v.lower().startswith("http://"):
                findings.append(
                    _make_finding(
                        "LKH-006",
                        file_path,
                        ln,
                        f"Iceberg REST Catalog configured over plaintext HTTP URI `{v}`.",
                        evidence=f"{k}={v}",
                    )
                )
            # HMS SASL disabled
            if k == "hive.metastore.sasl.enabled" and v.lower() == "false":
                findings.append(
                    _make_finding(
                        "LKH-006",
                        file_path,
                        ln,
                        "Hive Metastore catalog disables Kerberos/SASL authentication (`hive.metastore.sasl.enabled=false`).",
                        evidence=f"{k}={v}",
                    )
                )
            # Iceberg REST catalog auth disabled explicitly
            if k in ("iceberg.rest-catalog.security", "rest.auth.type") and v.lower() in ("none", "disabled"):
                findings.append(
                    _make_finding(
                        "LKH-006",
                        file_path,
                        ln,
                        f"Iceberg REST Catalog disables authentication (`{k}={v}`).",
                        evidence=f"{k}={v}",
                    )
                )
            # Path traversal or untrusted warehouse
            if any(tok in k for tok in ("warehouse", "write.data.path", "metadata-location", "location")):
                if ".." in v or v.lower().startswith("file://") or any(u in v.lower() for u in _UNTRUSTED_BUCKET_HINTS):
                    findings.append(
                        _make_finding(
                            "LKH-007",
                            file_path,
                            ln,
                            f"Iceberg location `{k}={v}` uses path traversal (`..`), local `file://`, or an untrusted bucket.",
                            evidence=f"{k}={v}",
                        )
                    )
            # Disabled credential vending
            if k in ("iceberg.rest-catalog.vended-credentials-enabled", "header.x-iceberg-access-delegation") and v.lower() in ("false", "none", "disabled"):
                findings.append(
                    _make_finding(
                        "LKH-008",
                        file_path,
                        ln,
                        f"Iceberg Catalog disables short-lived credential vending (`{k}={v}`).",
                        evidence=f"{k}={v}",
                    )
                )
            # Snapshot retention > 30 days (2592000000 ms)
            if k == "history.expire.max-snapshot-age-ms" and v.isdigit() and int(v) > 2592000000:
                days = int(v) // 86400000
                findings.append(
                    _make_finding(
                        "LKH-009",
                        file_path,
                        ln,
                        f"Iceberg snapshot expiration `{v}ms` ({days} days) exceeds 30-day GDPR retention bound.",
                        evidence=f"{k}={v}",
                    )
                )
            if k == "write.metadata.delete-after-commit.enabled" and v.lower() == "false":
                findings.append(
                    _make_finding(
                        "LKH-009",
                        file_path,
                        ln,
                        "Iceberg disables `write.metadata.delete-after-commit.enabled`, leaving orphaned metadata files indefinitely.",
                        evidence=f"{k}={v}",
                    )
                )

    # --- Trino Access Control Properties (LKH-010) ---
    if is_trino_acl:
        ac_name, ac_ln = low_keys["access-control.name"]
        if ac_name.lower() in ("allow-all", "none", "disabled"):
            findings.append(
                _make_finding(
                    "LKH-010",
                    file_path,
                    ac_ln,
                    f"Trino access control is configured to `{ac_name}`, permitting unrestricted queries across all catalogs.",
                    evidence=f"access-control.name={ac_name}",
                )
            )

    # --- Trino Config Properties (LKH-012, LKH-013, LKH-014) ---
    if is_trino_config:
        https_val, https_ln = low_keys.get("http-server.https.enabled", ("", 1))
        if https_val.lower() != "true":
            findings.append(
                _make_finding(
                    "LKH-012",
                    file_path,
                    https_ln,
                    f"Trino HTTPS server is disabled or missing (`http-server.https.enabled={https_val or 'unset'}`).",
                    evidence=f"http-server.https.enabled={https_val or 'unset'}",
                )
            )
        int_https, int_https_ln = low_keys.get("internal-communication.https.required", ("", 1))
        if int_https.lower() == "false":
            findings.append(
                _make_finding(
                    "LKH-012",
                    file_path,
                    int_https_ln,
                    "Trino disables internal HTTPS between coordinator and workers (`internal-communication.https.required=false`).",
                    evidence="internal-communication.https.required=false",
                )
            )
        shared, shared_ln = low_keys.get("internal-communication.shared-secret", ("", 1))
        if shared.lower() in _WEAK_SHARED_SECRETS or (
            not shared.startswith("${") and len(shared) < 32
        ):
            findings.append(
                _make_finding(
                    "LKH-012",
                    file_path,
                    shared_ln,
                    "Trino `internal-communication.shared-secret` is missing, default, or shorter than 32 characters.",
                    evidence=f"internal-communication.shared-secret={shared[:12]!r}",
                )
            )

        auth_type, auth_ln = low_keys.get("http-server.authentication.type", ("", 1))
        if not auth_type or auth_type.upper() == "NONE":
            findings.append(
                _make_finding(
                    "LKH-013",
                    file_path,
                    auth_ln,
                    f"Trino disables or omits client authentication (`http-server.authentication.type={auth_type or 'unset'}`).",
                    evidence=f"http-server.authentication.type={auth_type or 'unset'}",
                )
            )

        if "event-listener.config-files" not in low_keys and "query.audit.enabled" not in low_keys:
            if low_keys.get("coordinator", ("", 1))[0].lower() == "true":
                findings.append(
                    _make_finding(
                        "LKH-014",
                        file_path,
                        1,
                        "Trino coordinator omits `event-listener.config-files` query audit logging.",
                        evidence="coordinator=true without event-listener.config-files",
                    )
                )

    # --- LKH-015: Object Storage SSL / Verification / SSE-KMS ---
    for ssl_key in (
        "fs.s3a.connection.ssl.enabled",
        "spark.hadoop.fs.s3a.connection.ssl.enabled",
        "hive.s3.ssl.enabled",
        "s3.ssl.enabled",
    ):
        if ssl_key in low_keys and low_keys[ssl_key][0].lower() == "false":
            findings.append(
                _make_finding(
                    "LKH-015",
                    file_path,
                    low_keys[ssl_key][1],
                    f"Object storage transport encryption explicitly disabled (`{ssl_key}=false`).",
                    evidence=f"{ssl_key}=false",
                )
            )
    if "trino.ssl.verification" in low_keys and low_keys["trino.ssl.verification"][0].upper() == "NONE":
        findings.append(
            _make_finding(
                "LKH-015",
                file_path,
                low_keys["trino.ssl.verification"][1],
                "Trino client/catalog disables TLS verification (`trino.ssl.verification=NONE`).",
                evidence="trino.ssl.verification=NONE",
            )
        )
    for sse_key in ("fs.s3a.server-side-encryption-algorithm", "spark.hadoop.fs.s3a.server-side-encryption-algorithm"):
        if sse_key in low_keys and low_keys[sse_key][0].upper() in ("NONE", "DISABLED"):
            findings.append(
                _make_finding(
                    "LKH-015",
                    file_path,
                    low_keys[sse_key][1],
                    f"S3 server-side encryption disabled (`{sse_key}={low_keys[sse_key][0]}`); enforce SSE-KMS.",
                    evidence=f"{sse_key}={low_keys[sse_key][0]}",
                )
            )

    return findings


# ---------------------------------------------------------------------------
# JSON / YAML Auditor (Trino rules.json, SparkApplication YAML, Iceberg YAML/JSON)
# ---------------------------------------------------------------------------


def _audit_trino_rules_json(doc: Dict[str, Any], text: str, file_path: str) -> List[Finding]:
    """Audit Trino File-Based Access Control `rules.json` for LKH-010, LKH-011, LKH-013."""
    findings: List[Finding] = []
    # Check catalogs / schemas / tables for wildcard allow: all (LKH-010)
    for section in ("catalogs", "schemas", "tables"):
        rules = doc.get(section)
        if not isinstance(rules, list):
            continue
        has_default_deny = False
        for entry in rules:
            if not isinstance(entry, dict):
                continue
            user = str(entry.get("user", ".*"))
            group = str(entry.get("group", ""))
            allow = str(entry.get("allow", "")).lower()
            privs = entry.get("privileges", [])
            table = str(entry.get("table", ""))

            # Detect default-deny catch-all at bottom
            if allow == "none" or (isinstance(privs, list) and len(privs) == 0 and section == "tables"):
                has_default_deny = True

            # Wildcard allow-all
            is_wildcard_principal = user in (".*", "*") and not group
            if is_wildcard_principal and (
                allow == "all"
                or (isinstance(privs, list) and any(str(p).upper() == "ALL" for p in privs))
            ):
                findings.append(
                    _make_finding(
                        "LKH-010",
                        file_path,
                        _find_line(text, section),
                        f"Trino `{section}` rule grants wildcard ALL privileges to every principal (`user={user!r}`).",
                        evidence=str(entry)[:180],
                    )
                )

            # LKH-011: PII/Regulated table without row filter or column masking
            if section == "tables" and table and any(h in table.lower() for h in _PII_TABLE_HINTS):
                if allow != "none" and not (isinstance(privs, list) and len(privs) == 0):
                    has_filter = bool(entry.get("filter"))
                    cols = entry.get("columns", [])
                    has_mask = isinstance(cols, list) and any(
                        isinstance(c, dict) and (c.get("mask") or c.get("allow") is False)
                        for c in cols
                    )
                    if not has_filter and not has_mask:
                        findings.append(
                            _make_finding(
                                "LKH-011",
                                file_path,
                                _find_line(text, table),
                                f"Trino PII/regulated table `{table}` grants access without row-level `filter` or dynamic column `mask`.",
                                evidence=str(entry)[:180],
                            )
                        )
        if rules and not has_default_deny and section == "tables":
            findings.append(
                _make_finding(
                    "LKH-010",
                    file_path,
                    _find_line(text, "tables"),
                    "Trino `tables` access-control list omits a trailing default-deny rule (`privileges: []`).",
                    evidence="tables section missing catch-all deny",
                )
            )

    # LKH-013: Wildcard impersonation
    imp_rules = doc.get("impersonation")
    if isinstance(imp_rules, list):
        for entry in imp_rules:
            if not isinstance(entry, dict):
                continue
            orig = str(entry.get("original_user", ""))
            new_u = str(entry.get("new_user", ""))
            allow_imp = entry.get("allow", True)
            if allow_imp is not False and (orig in (".*", "*") or new_u in (".*", "*", "admin")):
                findings.append(
                    _make_finding(
                        "LKH-013",
                        file_path,
                        _find_line(text, "impersonation"),
                        f"Trino unsafe user impersonation rule (`original_user={orig!r}` -> `new_user={new_u!r}`).",
                        evidence=str(entry)[:160],
                    )
                )
    return findings


def audit_lakehouse_yaml_json(text: str, file_path: str) -> List[Finding]:
    """Audit SparkApplication YAML, Iceberg Catalog/Metadata YAML/JSON, and Trino rules.json."""
    findings: List[Finding] = []
    if not _looks_like_lakehouse_file(text, file_path):
        return findings

    docs = parse_simple_yaml_documents(text)
    for doc in docs:
        if not isinstance(doc, dict):
            continue

        # 1. Trino rules.json
        if any(k in doc for k in ("catalogs", "schemas", "tables", "impersonation")):
            findings.extend(_audit_trino_rules_json(doc, text, file_path))

        # 2. SparkApplication Kubernetes CRD (LKH-001, LKH-002, LKH-003, LKH-004, LKH-005)
        if doc.get("kind") == "SparkApplication" or "sparkConf" in str(doc):
            spec = doc.get("spec", doc)
            if isinstance(spec, dict):
                spark_conf = spec.get("sparkConf", {})
                if isinstance(spark_conf, dict) and spark_conf:
                    synthetic = "\n".join(f"{k}={v}" for k, v in spark_conf.items())
                    findings.extend(audit_lakehouse_properties(synthetic, file_path))

                # Driver & executor pod securityContext & hostPath checks (LKH-005)
                for path, val in walk_dict_paths(spec):
                    leaf = path.split(".")[-1].lower()
                    if leaf == "privileged" and val is True:
                        findings.append(
                            _make_finding(
                                "LKH-005",
                                file_path,
                                _find_line(text, "privileged"),
                                f"SparkApplication sets `privileged: true` at `{path}`.",
                                evidence=f"{path}: true",
                            )
                        )
                    if leaf == "runasuser" and val == 0:
                        findings.append(
                            _make_finding(
                                "LKH-005",
                                file_path,
                                _find_line(text, "runAsUser"),
                                f"SparkApplication runs container as root (`runAsUser: 0`) at `{path}`.",
                                evidence=f"{path}: 0",
                            )
                        )
                    if leaf == "hostpath" and isinstance(val, dict) and val:
                        findings.append(
                            _make_finding(
                                "LKH-005",
                                file_path,
                                _find_line(text, "hostPath"),
                                f"SparkApplication mounts hostPath volume at `{path}`, risking host breakout.",
                                evidence=f"{path}: {val}",
                            )
                        )

        # 3. Iceberg Catalog / Table Metadata YAML or JSON (LKH-004, LKH-006, LKH-007, LKH-008, LKH-009)
        is_iceberg_doc = any(
            k in doc
            for k in (
                "format-version",
                "metadata-location",
                "table-uuid",
                "catalog",
                "iceberg",
                "warehouse",
                "snapshots",
            )
        )
        if is_iceberg_doc:
            for path, val in walk_dict_paths(doc):
                leaf = path.split(".")[-1].lower()
                if isinstance(val, str):
                    if leaf in ("uri", "catalog-uri", "rest-uri") and val.lower().startswith("http://"):
                        findings.append(
                            _make_finding(
                                "LKH-006",
                                file_path,
                                _find_line(text, val),
                                f"Iceberg REST Catalog uses plaintext HTTP endpoint `{val}` at `{path}`.",
                                evidence=f"{path}: {val}",
                            )
                        )
                    if leaf in ("location", "metadata-location", "manifest-list", "warehouse", "write.data.path"):
                        if ".." in val or val.lower().startswith("file://") or any(u in val.lower() for u in _UNTRUSTED_BUCKET_HINTS):
                            findings.append(
                                _make_finding(
                                    "LKH-007",
                                    file_path,
                                    _find_line(text, val),
                                    f"Iceberg path-traversal or untrusted warehouse URI `{val}` at `{path}`.",
                                    evidence=f"{path}: {val}",
                                )
                            )
                    if leaf in ("action", "actions") and val.strip() in ("s3:*", "*"):
                        findings.append(
                            _make_finding(
                                "LKH-008",
                                file_path,
                                _find_line(text, val),
                                f"Iceberg storage IAM policy grants over-broad wildcard action `{val}` at `{path}`.",
                                evidence=f"{path}: {val}",
                            )
                        )
                    if leaf in ("access-key-id", "secret-access-key", "aws_secret_access_key") and not val.startswith(("$", "{{")):
                        findings.append(
                            _make_finding(
                                "LKH-004",
                                file_path,
                                _find_line(text, path.split(".")[-1]),
                                f"Hardcoded static storage key at Iceberg config `{path}`.",
                                evidence=f"{path}: <redacted>",
                            )
                        )
                elif isinstance(val, list) and leaf in ("action", "actions"):
                    if any(str(a).strip() in ("s3:*", "*") for a in val):
                        findings.append(
                            _make_finding(
                                "LKH-008",
                                file_path,
                                _find_line(text, "s3:*"),
                                f"Iceberg storage IAM policy grants wildcard actions `{val}` at `{path}`.",
                                evidence=f"{path}: {val}",
                            )
                        )
                elif isinstance(val, bool) and leaf in ("vended-credentials", "vended_credentials", "vended-credentials-enabled"):
                    if val is False:
                        findings.append(
                            _make_finding(
                                "LKH-008",
                                file_path,
                                _find_line(text, path.split(".")[-1]),
                                f"Iceberg catalog disables vended credentials (`{path}: false`).",
                                evidence=f"{path}: false",
                            )
                        )
                if path.lower().endswith("history.expire.max-snapshot-age-ms"):
                    try:
                        ms = int(str(val))
                        if ms > 2592000000:
                            findings.append(
                                _make_finding(
                                    "LKH-009",
                                    file_path,
                                    _find_line(text, str(val)),
                                    f"Iceberg snapshot retention `{ms}ms` exceeds 30-day GDPR erasure window.",
                                    evidence=f"{path}: {ms}",
                                )
                            )
                    except ValueError:
                        pass

    return findings


# ---------------------------------------------------------------------------
# PySpark / Trino Python AST Auditor (LKH-004, LKH-014, LKH-015)
# ---------------------------------------------------------------------------


def audit_lakehouse_python(source: str, file_path: str = "<memory>.py") -> List[Finding]:
    """Audit PySpark and Trino Python scripts for SQL injection and hardcoded storage keys."""
    findings: List[Finding] = []
    if not any(m in source for m in ("SparkSession", "spark.sql", "spark.conf", "trino.dbapi", "pyspark")):
        return findings

    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError:
        return findings

    lines = source.splitlines()

    def _line_text(lineno: int) -> str:
        return lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else ""

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        lineno = getattr(node, "lineno", 1)
        if isinstance(node.func, ast.Attribute):
            attr = node.func.attr
            # LKH-014: spark.sql(f"...") or cursor.execute(f"..." / "..." + var)
            if attr in ("sql", "execute") and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.JoinedStr) or (
                    isinstance(arg0, ast.BinOp) and isinstance(arg0.op, (ast.Add, ast.Mod))
                ):
                    findings.append(
                        _make_finding(
                            "LKH-014",
                            file_path,
                            lineno,
                            f"Dynamic SQL string interpolation detected in `.{attr}(...)`; use parameterized queries.",
                            evidence=_line_text(lineno),
                        )
                    )
                elif isinstance(arg0, ast.Call) and isinstance(arg0.func, ast.Attribute) and arg0.func.attr == "format":
                    findings.append(
                        _make_finding(
                            "LKH-014",
                            file_path,
                            lineno,
                            f"Dynamic `.format()` SQL interpolation in `.{attr}(...)` enables SQL injection.",
                            evidence=_line_text(lineno),
                        )
                    )

            # LKH-004 / LKH-015: spark.conf.set("fs.s3a.secret.key", "...") or .config(...)
            if attr in ("set", "config") and len(node.args) >= 2:
                k_node, v_node = node.args[0], node.args[1]
                if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str) and isinstance(v_node, ast.Constant) and isinstance(v_node.value, str):
                    k_low = k_node.value.lower()
                    v_str = v_node.value
                    if any(bad in k_low for bad in _STATIC_CLOUD_CRED_KEYS) and not v_str.startswith("$"):
                        findings.append(
                            _make_finding(
                                "LKH-004",
                                file_path,
                                lineno,
                                f"PySpark hardcodes cloud credential `{k_node.value}` in SparkSession configuration.",
                                evidence=_line_text(lineno),
                            )
                        )
                    if k_low.endswith("ssl.enabled") and v_str.lower() == "false":
                        findings.append(
                            _make_finding(
                                "LKH-015",
                                file_path,
                                lineno,
                                f"PySpark explicitly disables SSL via `{k_node.value}=false`.",
                                evidence=_line_text(lineno),
                            )
                        )

    return findings


def audit_lakehouse_file(file_path: Path) -> List[Finding]:
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    ext = file_path.suffix.lower()
    if ext == ".py":
        return audit_lakehouse_python(text, str(file_path))
    if ext in (".conf", ".properties", ".cfg", ".env"):
        if _looks_like_lakehouse_file(text, str(file_path)):
            return audit_lakehouse_properties(text, str(file_path))
        return []
    if ext in (".yaml", ".yml", ".json"):
        return audit_lakehouse_yaml_json(text, str(file_path))
    return []


def audit_lakehouse_target(target: Path) -> List[Finding]:
    findings: List[Finding] = []
    if target.is_file():
        return audit_lakehouse_file(target)
    if not target.is_dir():
        return findings
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in (".git", "__pycache__", ".venv", "node_modules"))
        for fname in sorted(files):
            fpath = Path(root) / fname
            if fpath.suffix.lower() in (".py", ".conf", ".properties", ".cfg", ".env", ".yaml", ".yml", ".json"):
                findings.extend(audit_lakehouse_file(fpath))
    return findings


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pillar III: Apache Spark, Iceberg & Trino Lakehouse ACL Auditor (LKH-001..LKH-015 | LS-129 / tool_279)"
    )
    parser.add_argument("--target", required=True, help="Target file or directory to audit")
    parser.add_argument("--json", dest="json_out", help="Optional path to write JSON report")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        help="Minimum severity threshold causing fail-closed exit code 2 (default: HIGH)",
    )
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        sys.stderr.write(f"[ERROR] Target path does not exist: {target}\n")
        return 2

    findings = audit_lakehouse_target(target)
    threshold = SEVERITY_ORDER[args.fail_on]
    blocked = any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings)

    report = {
        "auditor": "spark_iceberg_trino_acl_auditor",
        "product_alignment": "LS-129 / tool_279 / LS-115 ($799)",
        "target": str(target),
        "total_findings": len(findings),
        "fail_on": args.fail_on,
        "gate_decision": "BLOCKED" if blocked else "PASSED",
        "findings": [f.to_dict() for f in findings],
    }

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    else:
        print(json.dumps(report, indent=2))

    return 2 if blocked else 0


if __name__ == "__main__":
    raise SystemExit(main())
