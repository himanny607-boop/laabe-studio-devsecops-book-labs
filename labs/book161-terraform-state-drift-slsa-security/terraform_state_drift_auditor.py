#!/usr/bin/env python3
"""Book161 Pillar 1 Auditor: Terraform State Drift & Backend Hardening (TFDRIFT-001..TFDRIFT-020).

Zero-dependency Python 3.11+ static, state, plan, and live-snapshot drift analyzer.
Companion CLI implementation for LS-85 (TerraformDriftGuard Pro) / tool_165.

Analyzes:
  - Terraform state files (*.tfstate, *.tfstate.json, state JSON payloads)
  - Terraform plan JSON (`terraform show -json plan.out`)
  - Live cloud inventory snapshots (*live*snapshot*.json / drift bundles)
  - Terraform HCL source files (*.tf)

Zero third-party imports. Safe for air-gapped CI/CD runners under:
  PYTHONDONTWRITEBYTECODE=1 python3 -B terraform_state_drift_auditor.py <path> [--json]
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 0,
}

RULE_CATALOG: dict[str, dict[str, str]] = {
    "TFDRIFT-001": {
        "title": "Plaintext Secrets or Cloud Credentials Exposed in Terraform State",
        "severity": "CRITICAL",
        "cwe": "CWE-312",
        "companion": "LS-85 / TerraformDriftGuard Pro / tool_165",
        "remediation": (
            "Remove static credentials from Terraform resources, rotate exposed secrets immediately, "
            "use ephemeral OIDC/STS credentials or Secrets Manager references, and encrypt remote state with KMS."
        ),
    },
    "TFDRIFT-002": {
        "title": "Unencrypted Remote Terraform State Backend",
        "severity": "CRITICAL",
        "cwe": "CWE-311",
        "companion": "LS-85 / TerraformDriftGuard Pro / tool_165",
        "remediation": (
            "Set encrypt = true and specify a dedicated customer-managed kms_key_id in the S3/GCS/AzureRM "
            "backend configuration, and enforce bucket-level SSE-KMS."
        ),
    },
    "TFDRIFT-003": {
        "title": "Missing Remote Terraform State Locking Mechanism",
        "severity": "HIGH",
        "cwe": "CWE-362",
        "companion": "LS-85 / TerraformDriftGuard Pro / tool_165",
        "remediation": (
            "Enable state locking using dynamodb_table or S3 native use_lockfile = true (Terraform >=1.10), "
            "or GCS/AzureRM native lease locking to prevent concurrent state corruption."
        ),
    },
    "TFDRIFT-004": {
        "title": "IAM Policy Wildcard Privilege Escalation Drift",
        "severity": "CRITICAL",
        "cwe": "CWE-732",
        "companion": "LS-85 / TerraformDriftGuard Pro / tool_165",
        "remediation": (
            "Replace wildcard Action '*' or Resource '*' statements with least-privilege scoped actions "
            "and explicit resource ARNs; enforce IAM Access Analyzer policy checks in CI."
        ),
    },
    "TFDRIFT-005": {
        "title": "Out-of-Band Console or Shadow Resource Mutation Drift Detected",
        "severity": "HIGH",
        "cwe": "CWE-693",
        "companion": "LS-85 / TerraformDriftGuard Pro / tool_165",
        "remediation": (
            "Reconcile drifted resource attributes back into Git-tracked HCL or revert unauthorized console "
            "mutations; restrict production write access to CI/CD automation roles."
        ),
    },
    "TFDRIFT-006": {
        "title": "Public S3 Bucket ACL or Disabled Public Access Block Drift",
        "severity": "CRITICAL",
        "cwe": "CWE-284",
        "companion": "LS-85 / TerraformDriftGuard Pro / tool_165",
        "remediation": (
            "Set bucket ACL to private and enforce aws_s3_bucket_public_access_block with all four "
            "public access block flags set to true."
        ),
    },
    "TFDRIFT-007": {
        "title": "Unrestricted Security Group Ingress 0.0.0.0/0 or ::/0 on Sensitive Port",
        "severity": "CRITICAL",
        "cwe": "CWE-284",
        "companion": "LS-85 / TerraformDriftGuard Pro / tool_165",
        "remediation": (
            "Restrict ingress CIDRs to internal corporate/VPC ranges or zero-trust bastion tunnels; "
            "never expose SSH (22), RDP (3389), database ports, or all ports to 0.0.0.0/0 or ::/0."
        ),
    },
    "TFDRIFT-008": {
        "title": "Unpinned Terraform Provider Version or Mutable Module Git Reference",
        "severity": "HIGH",
        "cwe": "CWE-829",
        "companion": "LS-85 / TerraformDriftGuard Pro / tool_165",
        "remediation": (
            "Pin provider versions with pessimistic constraints (~>) and .terraform.lock.hcl, and pin "
            "Git module sources to full 40-character commit SHAs (?ref=<sha>) or immutable registry versions."
        ),
    },
    "TFDRIFT-009": {
        "title": "Sensitive Terraform Output Exposed Without sensitive = true",
        "severity": "HIGH",
        "cwe": "CWE-200",
        "companion": "LS-85 / TerraformDriftGuard Pro / tool_165",
        "remediation": (
            "Mark outputs containing secrets, tokens, keys, passwords, or connection strings with "
            "sensitive = true and avoid emitting raw credentials via Terraform outputs."
        ),
    },
    "TFDRIFT-010": {
        "title": "KMS Customer-Managed Key Automatic Rotation Disabled",
        "severity": "MEDIUM",
        "cwe": "CWE-324",
        "companion": "LS-85 / TerraformDriftGuard Pro / tool_165",
        "remediation": (
            "Set enable_key_rotation = true on aws_kms_key resources (or configure rotation_period on GCP KMS) "
            "to enforce annual cryptographic key rotation."
        ),
    },
    "TFDRIFT-011": {
        "title": "Terraform State Lineage Change, Serial Regression, or Legacy Format Anomaly",
        "severity": "HIGH",
        "cwe": "CWE-345",
        "companion": "LS-85 / TerraformDriftGuard Pro / tool_165",
        "remediation": (
            "Investigate unexpected lineage UUID changes or serial rollbacks immediately for state tampering "
            "or uncoordinated force-push operations; upgrade legacy state formats to version >= 4."
        ),
    },
    "TFDRIFT-012": {
        "title": "Destructive Replacement Planned on Stateful Tier-0 Resource",
        "severity": "CRITICAL",
        "cwe": "CWE-665",
        "companion": "LS-85 / TerraformDriftGuard Pro / tool_165",
        "remediation": (
            "Block automated apply for delete/replace actions on stateful databases, buckets, and KMS keys; "
            "use moved blocks, blue/green migration, and lifecycle { prevent_destroy = true }."
        ),
    },
    "TFDRIFT-013": {
        "title": "Local Terraform Backend Configured or Raw State File Stored in Workspace",
        "severity": "HIGH",
        "cwe": "CWE-522",
        "companion": "LS-85 / TerraformDriftGuard Pro / tool_165",
        "remediation": (
            "Migrate from backend 'local' to an encrypted, locked remote backend (S3+KMS, GCS, AzureRM) "
            "and add *.tfstate* to .gitignore."
        ),
    },
    "TFDRIFT-014": {
        "title": "State Storage Bucket Missing Versioning or MFA Delete Protection",
        "severity": "HIGH",
        "cwe": "CWE-693",
        "companion": "LS-85 / TerraformDriftGuard Pro / tool_165",
        "remediation": (
            "Enable S3 bucket versioning (status = 'Enabled') and MFA Delete on Terraform remote state "
            "buckets to enable point-in-time recovery against state corruption or ransomware."
        ),
    },
    "TFDRIFT-015": {
        "title": "Orphaned or Unmanaged Shadow Cloud Resource Detected Outside Terraform State",
        "severity": "MEDIUM",
        "cwe": "CWE-1059",
        "companion": "LS-85 / TerraformDriftGuard Pro / tool_165",
        "remediation": (
            "Import legitimate live cloud resources into Terraform via import blocks or decommission "
            "unauthorized shadow infrastructure immediately."
        ),
    },
    "TFDRIFT-016": {
        "title": "Storage or Database Encryption-at-Rest Disabled in State, Plan, or HCL",
        "severity": "HIGH",
        "cwe": "CWE-311",
        "companion": "LS-85 / TerraformDriftGuard Pro / tool_165",
        "remediation": (
            "Enforce storage_encrypted = true on RDS/Aurora, encrypted = true on EBS/EFS volumes, "
            "and server-side encryption on all object storage buckets."
        ),
    },
    "TFDRIFT-017": {
        "title": "Missing Terraform required_version Pin or Unsupported Legacy Runtime Version",
        "severity": "MEDIUM",
        "cwe": "CWE-1104",
        "companion": "LS-85 / TerraformDriftGuard Pro / tool_165",
        "remediation": (
            "Declare required_version = '>= 1.5.0, < 2.0.0' in the terraform {} block and upgrade "
            "workspaces running deprecated Terraform CLI versions (< 1.5.0)."
        ),
    },
    "TFDRIFT-018": {
        "title": "Over-Permissive Cross-Account IAM Trust Policy Without ExternalId or Org Condition",
        "severity": "HIGH",
        "cwe": "CWE-285",
        "companion": "LS-85 / TerraformDriftGuard Pro / tool_165",
        "remediation": (
            "Eliminate Principal '*' in assume_role_policy and require sts:ExternalId or aws:PrincipalOrgID "
            "conditions for cross-account IAM role assumption."
        ),
    },
    "TFDRIFT-019": {
        "title": "Stateful Tier-0 Resource Missing lifecycle prevent_destroy = true Guardrail",
        "severity": "MEDIUM",
        "cwe": "CWE-693",
        "companion": "LS-85 / TerraformDriftGuard Pro / tool_165",
        "remediation": (
            "Add lifecycle { prevent_destroy = true } to production databases, KMS keys, DynamoDB tables, "
            "and state/audit S3 buckets."
        ),
    },
    "TFDRIFT-020": {
        "title": "Stale Terraform State or Unreconciled Drift SLA Window Exceeded",
        "severity": "MEDIUM",
        "cwe": "CWE-1059",
        "companion": "LS-85 / TerraformDriftGuard Pro / tool_165",
        "remediation": (
            "Run scheduled automated drift detection at least every 24 hours and reconcile detected "
            "infrastructure drift within the 7-day (168h) governance SLA."
        ),
    },
}

STATEFUL_TIER0_TYPES: set[str] = {
    "aws_db_instance",
    "aws_rds_cluster",
    "aws_s3_bucket",
    "aws_kms_key",
    "aws_dynamodb_table",
    "google_sql_database_instance",
    "google_storage_bucket",
    "azurerm_mssql_database",
}

SENSITIVE_PORTS: set[int] = {22, 23, 3389, 3306, 5432, 6379, 27017, 9200, 1433, 5984}

SECRET_KEY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ASIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"glpat-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_\-]{30,}"),
)

SENSITIVE_FIELD_NAMES: tuple[str, ...] = (
    "password",
    "master_password",
    "db_password",
    "secret",
    "secret_key",
    "secret_access_key",
    "client_secret",
    "private_key",
    "api_key",
    "access_token",
    "auth_token",
    "connection_string",
    "dsn",
)

PLACEHOLDER_VALUES: set[str] = {
    "",
    "null",
    "none",
    "redacted",
    "***",
    "changeme",
    "placeholder",
    "<redacted>",
    "example",
}


@dataclass
class Finding:
    """Single deterministic security finding produced by a Book161 auditor."""

    rule_id: str
    pillar: str
    severity: str
    title: str
    message: str
    file_path: str
    line: int = 1
    resource: str = ""
    cwe: str = ""
    remediation: str = ""
    companion: str = "LS-85 / TerraformDriftGuard Pro / tool_165"
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _make_finding(
    rule_id: str,
    message: str,
    file_path: str,
    line: int = 1,
    resource: str = "",
    evidence: dict[str, Any] | None = None,
) -> Finding:
    meta = RULE_CATALOG[rule_id]
    return Finding(
        rule_id=rule_id,
        pillar="TFDRIFT",
        severity=meta["severity"],
        title=meta["title"],
        message=message,
        file_path=file_path,
        line=max(1, line),
        resource=resource,
        cwe=meta["cwe"],
        remediation=meta["remediation"],
        companion=meta["companion"],
        evidence=evidence or {},
    )


def _parse_semver(version_str: str) -> tuple[int, int, int] | None:
    match = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", version_str or "")
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3) or 0)


def _is_sensitive_name(name: str) -> bool:
    low = name.lower()
    return any(tok in low for tok in SENSITIVE_FIELD_NAMES)


def _looks_like_real_secret_value(key: str, value: Any) -> bool:
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if not stripped or stripped.lower() in PLACEHOLDER_VALUES:
        return False
    # Ignore Terraform interpolation or ARN / KMS references
    if stripped.startswith(("arn:", "${", "var.", "data.", "aws_kms", "kms:", "vault:")):
        return False
    for pat in SECRET_KEY_PATTERNS:
        if pat.search(stripped):
            return True
    if _is_sensitive_name(key) and len(stripped) >= 6:
        # Ignore hashed/bcrypt markers or explicit redaction
        if stripped.startswith(("$2a$", "$2b$", "sha256:", "REDACTED")):
            return False
        return True
    return False


def _walk_json_secrets(
    obj: Any,
    path_prefix: str = "",
) -> list[tuple[str, str]]:
    hits: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            cur = f"{path_prefix}.{k}" if path_prefix else str(k)
            if isinstance(v, (dict, list)):
                hits.extend(_walk_json_secrets(v, cur))
            elif _looks_like_real_secret_value(str(k), v):
                masked = str(v)[:4] + "***" if len(str(v)) > 4 else "***"
                hits.append((cur, masked))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            cur = f"{path_prefix}[{idx}]"
            if isinstance(item, (dict, list)):
                hits.extend(_walk_json_secrets(item, cur))
            elif isinstance(item, str):
                for pat in SECRET_KEY_PATTERNS:
                    if pat.search(item):
                        hits.append((cur, item[:4] + "***"))
                        break
    return hits


def _parse_policy_document(raw_policy: Any) -> dict[str, Any] | None:
    if isinstance(raw_policy, dict):
        return raw_policy
    if isinstance(raw_policy, str) and raw_policy.strip().startswith("{"):
        try:
            parsed = json.loads(raw_policy)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            return None
    return None


def _check_iam_policy_doc(
    policy_doc: dict[str, Any],
    file_path: str,
    resource_addr: str,
    findings: list[Finding],
    line: int = 1,
) -> None:
    statements = policy_doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        return
    for stmt in statements:
        if not isinstance(stmt, dict):
            continue
        effect = str(stmt.get("Effect", "Allow")).lower()
        if effect != "allow":
            continue
        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        resources = stmt.get("Resource", [])
        if isinstance(resources, str):
            resources = [resources]
        has_wild_action = any(
            a in ("*", "iam:*", "s3:*", "sts:*", "kms:*") for a in actions if isinstance(a, str)
        )
        has_wild_resource = any(r == "*" for r in resources if isinstance(r, str))
        if has_wild_action and has_wild_resource:
            findings.append(
                _make_finding(
                    "TFDRIFT-004",
                    f"IAM policy on {resource_addr} allows wildcard actions {actions} on Resource '*'.",
                    file_path,
                    line=line,
                    resource=resource_addr,
                    evidence={"actions": actions, "resources": resources},
                )
            )
            return


def _check_assume_role_policy(
    policy_doc: dict[str, Any],
    file_path: str,
    resource_addr: str,
    findings: list[Finding],
    line: int = 1,
) -> None:
    statements = policy_doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        return
    for stmt in statements:
        if not isinstance(stmt, dict):
            continue
        if str(stmt.get("Effect", "Allow")).lower() != "allow":
            continue
        principal = stmt.get("Principal")
        condition = stmt.get("Condition") or {}
        cond_str = json.dumps(condition)
        has_guard = ("sts:ExternalId" in cond_str) or ("aws:PrincipalOrgID" in cond_str)
        if principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*"):
            findings.append(
                _make_finding(
                    "TFDRIFT-018",
                    f"IAM trust policy on {resource_addr} permits wildcard Principal '*'.",
                    file_path,
                    line=line,
                    resource=resource_addr,
                    evidence={"principal": principal},
                )
            )
            return
        if isinstance(principal, dict):
            aws_principals = principal.get("AWS", [])
            if isinstance(aws_principals, str):
                aws_principals = [aws_principals]
            for p in aws_principals:
                if isinstance(p, str) and ":root" in p and not has_guard:
                    findings.append(
                        _make_finding(
                            "TFDRIFT-018",
                            f"Cross-account IAM trust policy on {resource_addr} grants root principal '{p}' without sts:ExternalId or aws:PrincipalOrgID.",
                            file_path,
                            line=line,
                            resource=resource_addr,
                            evidence={"principal": p},
                        )
                    )
                    return


def _port_range_is_sensitive(from_port: Any, to_port: Any, protocol: Any = "tcp") -> bool:
    proto = str(protocol).lower()
    if proto in ("-1", "all"):
        return True
    try:
        fp = int(from_port)
        tp = int(to_port)
    except (TypeError, ValueError):
        return False
    if fp == 0 and tp in (0, 65535):
        return True
    for sp in SENSITIVE_PORTS:
        if fp <= sp <= tp:
            return True
    return False


def _audit_resource_attributes(
    res_type: str,
    res_addr: str,
    attrs: dict[str, Any],
    file_path: str,
    findings: list[Finding],
    line: int = 1,
) -> None:
    if not isinstance(attrs, dict):
        return

    # TFDRIFT-001: Plaintext secrets in state/resource attributes
    secret_hits = _walk_json_secrets(attrs)
    if secret_hits:
        findings.append(
            _make_finding(
                "TFDRIFT-001",
                f"Plaintext secret/credential value(s) detected in {res_addr}: {', '.join(h[0] for h in secret_hits[:3])}.",
                file_path,
                line=line,
                resource=res_addr,
                evidence={"fields": [h[0] for h in secret_hits]},
            )
        )

    # TFDRIFT-004: IAM policy wildcard
    if res_type in ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"):
        pdoc = _parse_policy_document(attrs.get("policy"))
        if pdoc:
            _check_iam_policy_doc(pdoc, file_path, res_addr, findings, line=line)

    # TFDRIFT-018: IAM role trust policy
    if res_type == "aws_iam_role":
        tdoc = _parse_policy_document(attrs.get("assume_role_policy"))
        if tdoc:
            _check_assume_role_policy(tdoc, file_path, res_addr, findings, line=line)

    # TFDRIFT-006: Public S3 bucket or disabled public access block
    if res_type in ("aws_s3_bucket", "aws_s3_bucket_acl"):
        acl = str(attrs.get("acl", "")).lower()
        if acl in ("public-read", "public-read-write", "authenticated-read"):
            findings.append(
                _make_finding(
                    "TFDRIFT-006",
                    f"S3 resource {res_addr} exposes public ACL '{acl}'.",
                    file_path,
                    line=line,
                    resource=res_addr,
                    evidence={"acl": acl},
                )
            )
    if res_type == "aws_s3_bucket_public_access_block":
        pab_flags = (
            "block_public_acls",
            "block_public_policy",
            "ignore_public_acls",
            "restrict_public_buckets",
        )
        disabled = [f for f in pab_flags if attrs.get(f) is not True]
        if disabled:
            findings.append(
                _make_finding(
                    "TFDRIFT-006",
                    f"S3 Public Access Block {res_addr} has disabled protections: {', '.join(disabled)}.",
                    file_path,
                    line=line,
                    resource=res_addr,
                    evidence={"disabled_flags": disabled},
                )
            )

    # TFDRIFT-007: Unrestricted SG ingress 0.0.0.0/0 or ::/0 on sensitive ports
    if res_type == "aws_security_group":
        ingresses = attrs.get("ingress", [])
        if isinstance(ingresses, list):
            for rule in ingresses:
                if not isinstance(rule, dict):
                    continue
                cidrs = list(rule.get("cidr_blocks") or []) + list(rule.get("ipv6_cidr_blocks") or [])
                if any(c in ("0.0.0.0/0", "::/0") for c in cidrs):
                    if _port_range_is_sensitive(rule.get("from_port"), rule.get("to_port"), rule.get("protocol", "tcp")):
                        findings.append(
                            _make_finding(
                                "TFDRIFT-007",
                                f"Security group {res_addr} allows world ingress {cidrs} on sensitive port range {rule.get('from_port')}-{rule.get('to_port')}.",
                                file_path,
                                line=line,
                                resource=res_addr,
                                evidence={"cidrs": cidrs, "from_port": rule.get("from_port"), "to_port": rule.get("to_port")},
                            )
                        )
                        break
    if res_type == "aws_security_group_rule" and str(attrs.get("type", "")).lower() == "ingress":
        cidrs = list(attrs.get("cidr_blocks") or []) + list(attrs.get("ipv6_cidr_blocks") or [])
        if any(c in ("0.0.0.0/0", "::/0") for c in cidrs):
            if _port_range_is_sensitive(attrs.get("from_port"), attrs.get("to_port"), attrs.get("protocol", "tcp")):
                findings.append(
                    _make_finding(
                        "TFDRIFT-007",
                        f"Security group ingress rule {res_addr} opens sensitive port {attrs.get('from_port')}-{attrs.get('to_port')} to {cidrs}.",
                        file_path,
                        line=line,
                        resource=res_addr,
                        evidence={"cidrs": cidrs},
                    )
                )

    # TFDRIFT-010: KMS key rotation disabled
    if res_type == "aws_kms_key":
        if attrs.get("enable_key_rotation") is not True:
            findings.append(
                _make_finding(
                    "TFDRIFT-010",
                    f"KMS key {res_addr} does not have automatic key rotation enabled (enable_key_rotation != true).",
                    file_path,
                    line=line,
                    resource=res_addr,
                    evidence={"enable_key_rotation": attrs.get("enable_key_rotation")},
                )
            )
    if res_type == "google_kms_crypto_key" and not attrs.get("rotation_period"):
        findings.append(
            _make_finding(
                "TFDRIFT-010",
                f"GCP KMS key {res_addr} is missing rotation_period.",
                file_path,
                line=line,
                resource=res_addr,
            )
        )

    # TFDRIFT-014: State bucket versioning / MFA delete
    if res_type == "aws_s3_bucket_versioning":
        vc = attrs.get("versioning_configuration")
        if isinstance(vc, list) and vc:
            vc = vc[0]
        if isinstance(vc, dict):
            status = str(vc.get("status", "")).lower()
            mfa_delete = str(vc.get("mfa_delete", "")).lower()
            is_state_bucket = "state" in res_addr.lower() or "tfstate" in str(attrs.get("bucket", "")).lower()
            if status != "enabled" or (is_state_bucket and mfa_delete != "enabled"):
                findings.append(
                    _make_finding(
                        "TFDRIFT-014",
                        f"S3 bucket versioning {res_addr} is weakened (status='{vc.get('status')}', mfa_delete='{vc.get('mfa_delete')}').",
                        file_path,
                        line=line,
                        resource=res_addr,
                        evidence={"status": vc.get("status"), "mfa_delete": vc.get("mfa_delete")},
                    )
                )

    # TFDRIFT-016: Encryption at rest disabled
    if res_type in ("aws_db_instance", "aws_rds_cluster"):
        if attrs.get("storage_encrypted") is not True:
            findings.append(
                _make_finding(
                    "TFDRIFT-016",
                    f"Database resource {res_addr} has storage_encrypted disabled ({attrs.get('storage_encrypted')}).",
                    file_path,
                    line=line,
                    resource=res_addr,
                    evidence={"storage_encrypted": attrs.get("storage_encrypted")},
                )
            )
    if res_type in ("aws_ebs_volume", "aws_efs_file_system"):
        if attrs.get("encrypted") is not True:
            findings.append(
                _make_finding(
                    "TFDRIFT-016",
                    f"Storage volume {res_addr} has encryption-at-rest disabled (encrypted != true).",
                    file_path,
                    line=line,
                    resource=res_addr,
                    evidence={"encrypted": attrs.get("encrypted")},
                )
            )
    if res_type == "aws_s3_bucket":
        if attrs.get("server_side_encryption_enabled") is False:
            findings.append(
                _make_finding(
                    "TFDRIFT-016",
                    f"S3 bucket {res_addr} explicitly disables server-side encryption.",
                    file_path,
                    line=line,
                    resource=res_addr,
                )
            )


def audit_tfstate_payload(
    data: dict[str, Any],
    file_path: str,
    previous_meta: dict[str, Any] | None = None,
    live_snapshot: dict[str, Any] | None = None,
    reference_time: _dt.datetime | None = None,
    check_workspace_commit: bool = False,
) -> list[Finding]:
    """Audit a parsed Terraform state JSON dictionary (version 4 state + optional drift metadata)."""
    findings: list[Finding] = []
    now = reference_time or _dt.datetime.now(_dt.timezone.utc)

    # TFDRIFT-013: Flag raw .tfstate stored in workspace when enabled
    if check_workspace_commit or data.get("stored_in_git_repo") is True:
        findings.append(
            _make_finding(
                "TFDRIFT-013",
                f"Raw Terraform state file detected inside repository workspace ({Path(file_path).name}).",
                file_path,
                resource="terraform.state",
            )
        )

    # TFDRIFT-011: State format version, lineage, serial anomaly checks
    version = data.get("version")
    serial = data.get("serial")
    lineage = data.get("lineage")
    if isinstance(version, int) and version < 4:
        findings.append(
            _make_finding(
                "TFDRIFT-011",
                f"Legacy Terraform state format version {version} detected (expected >= 4).",
                file_path,
                resource="terraform.state",
                evidence={"version": version},
            )
        )
    if not lineage or not isinstance(lineage, str):
        findings.append(
            _make_finding(
                "TFDRIFT-011",
                "Terraform state is missing a valid lineage UUID.",
                file_path,
                resource="terraform.state",
            )
        )
    prev = previous_meta or data.get("previous_state_metadata")
    if isinstance(prev, dict):
        prev_lineage = prev.get("lineage")
        prev_serial = prev.get("serial")
        if prev_lineage and lineage and prev_lineage != lineage:
            findings.append(
                _make_finding(
                    "TFDRIFT-011",
                    f"Terraform state lineage changed unexpectedly from '{prev_lineage}' to '{lineage}'.",
                    file_path,
                    resource="terraform.state",
                    evidence={"previous_lineage": prev_lineage, "current_lineage": lineage},
                )
            )
        if isinstance(prev_serial, int) and isinstance(serial, int) and serial < prev_serial:
            findings.append(
                _make_finding(
                    "TFDRIFT-011",
                    f"Terraform state serial regressed from {prev_serial} to {serial} (possible rollback/tampering).",
                    file_path,
                    resource="terraform.state",
                    evidence={"previous_serial": prev_serial, "current_serial": serial},
                )
            )

    # TFDRIFT-017: Terraform runtime version check
    tf_ver_str = str(data.get("terraform_version", ""))
    parsed_ver = _parse_semver(tf_ver_str)
    if parsed_ver is None or parsed_ver < (1, 5, 0):
        findings.append(
            _make_finding(
                "TFDRIFT-017",
                f"Terraform runtime version '{tf_ver_str or 'missing'}' is below minimum hardened baseline 1.5.0.",
                file_path,
                resource="terraform.version",
                evidence={"terraform_version": tf_ver_str},
            )
        )

    # Backend metadata embedded in extended state/audit envelope
    backend_cfg = data.get("backend")
    if isinstance(backend_cfg, dict):
        b_type = str(backend_cfg.get("type", "")).lower()
        b_opts = backend_cfg.get("config", backend_cfg)
        if b_type == "local":
            findings.append(
                _make_finding(
                    "TFDRIFT-013",
                    "Terraform state uses local backend instead of hardened remote backend.",
                    file_path,
                    resource="backend.local",
                )
            )
        elif b_type in ("s3", "gcs", "azurerm"):
            if b_type == "s3":
                if b_opts.get("encrypt") is not True or not b_opts.get("kms_key_id"):
                    findings.append(
                        _make_finding(
                            "TFDRIFT-002",
                            "Remote S3 state backend lacks encrypt=true or customer-managed kms_key_id.",
                            file_path,
                            resource="backend.s3",
                            evidence={"encrypt": b_opts.get("encrypt"), "kms_key_id": b_opts.get("kms_key_id")},
                        )
                    )
                if not b_opts.get("dynamodb_table") and b_opts.get("use_lockfile") is not True:
                    findings.append(
                        _make_finding(
                            "TFDRIFT-003",
                            "Remote S3 state backend does not configure dynamodb_table or use_lockfile=true locking.",
                            file_path,
                            resource="backend.s3",
                        )
                    )
            else:
                if b_opts.get("encrypt") is False or b_opts.get("encryption_key") is False:
                    findings.append(
                        _make_finding(
                            "TFDRIFT-002",
                            f"Remote {b_type} state backend disables encryption.",
                            file_path,
                            resource=f"backend.{b_type}",
                        )
                    )
                if b_opts.get("state_locking") is False:
                    findings.append(
                        _make_finding(
                            "TFDRIFT-003",
                            f"Remote {b_type} state backend disables state locking.",
                            file_path,
                            resource=f"backend.{b_type}",
                        )
                    )

    # TFDRIFT-009: Sensitive outputs exposed without sensitive = true
    outputs = data.get("outputs")
    if isinstance(outputs, dict):
        for out_name, out_obj in outputs.items():
            if not isinstance(out_obj, dict):
                continue
            is_sens = out_obj.get("sensitive") is True
            val = out_obj.get("value")
            if not is_sens and (_is_sensitive_name(out_name) or _looks_like_real_secret_value(out_name, val)):
                findings.append(
                    _make_finding(
                        "TFDRIFT-009",
                        f"Terraform output '{out_name}' exposes sensitive data without sensitive = true.",
                        file_path,
                        resource=f"output.{out_name}",
                        evidence={"output": out_name, "sensitive": is_sens},
                    )
                )

    # Iterate state resources
    state_index: dict[str, dict[str, Any]] = {}
    resources = data.get("resources", [])
    if isinstance(resources, list):
        for res in resources:
            if not isinstance(res, dict):
                continue
            res_type = str(res.get("type", ""))
            res_name = str(res.get("name", ""))
            module_prefix = f"{res['module']}." if res.get("module") else ""
            res_addr = f"{module_prefix}{res_type}.{res_name}"
            instances = res.get("instances", [])
            if isinstance(instances, list):
                for idx, inst in enumerate(instances):
                    if not isinstance(inst, dict):
                        continue
                    attrs = inst.get("attributes", {})
                    if not isinstance(attrs, dict):
                        continue
                    inst_addr = f"{res_addr}[{idx}]" if len(instances) > 1 else res_addr
                    state_index[inst_addr] = attrs
                    if "id" in attrs and isinstance(attrs["id"], str):
                        state_index[attrs["id"]] = attrs
                    _audit_resource_attributes(res_type, inst_addr, attrs, file_path, findings)

    # TFDRIFT-005 & TFDRIFT-015: Compare against live cloud snapshot if present
    live = live_snapshot or data.get("live_snapshot")
    if isinstance(live, dict):
        live_resources = live.get("resources", live)
        if isinstance(live_resources, dict):
            for live_addr, live_attrs in live_resources.items():
                if not isinstance(live_attrs, dict):
                    continue
                matched = state_index.get(live_addr)
                if matched is None and isinstance(live_attrs.get("id"), str):
                    matched = state_index.get(live_attrs["id"])
                if matched is None:
                    findings.append(
                        _make_finding(
                            "TFDRIFT-015",
                            f"Live cloud resource '{live_addr}' is unmanaged (not tracked in Terraform state).",
                            file_path,
                            resource=live_addr,
                            evidence={"live_resource": live_addr},
                        )
                    )
                    continue
                drifted_keys: list[str] = []
                for k, v in live_attrs.items():
                    if k in matched and matched[k] != v:
                        drifted_keys.append(k)
                if drifted_keys:
                    findings.append(
                        _make_finding(
                            "TFDRIFT-005",
                            f"Out-of-band console drift on '{live_addr}' across attributes: {', '.join(sorted(drifted_keys))}.",
                            file_path,
                            resource=live_addr,
                            evidence={"drifted_attributes": sorted(drifted_keys)},
                        )
                    )

    # TFDRIFT-020: Stale state / unreconciled drift SLA (> 168h)
    age_hours = data.get("state_snapshot_age_hours")
    last_applied = data.get("last_applied_timestamp")
    max_sla_hours = float(data.get("drift_sla_hours", 168))
    if age_hours is None and isinstance(last_applied, str):
        try:
            ts = _dt.datetime.fromisoformat(last_applied.replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=_dt.timezone.utc)
            age_hours = (now - ts).total_seconds() / 3600.0
        except ValueError:
            age_hours = None
    if isinstance(age_hours, (int, float)) and age_hours > max_sla_hours:
        findings.append(
            _make_finding(
                "TFDRIFT-020",
                f"Terraform state reconciliation age ({age_hours:.1f}h) exceeds governance SLA ({max_sla_hours:.0f}h).",
                file_path,
                resource="terraform.drift_sla",
                evidence={"age_hours": round(float(age_hours), 2), "sla_hours": max_sla_hours},
            )
        )
    elif data.get("drift_reconciliation_schedule") in (None, "", "manual", "none") and data.get("require_drift_schedule") is True:
        findings.append(
            _make_finding(
                "TFDRIFT-020",
                "Terraform workspace lacks an automated drift reconciliation schedule.",
                file_path,
                resource="terraform.drift_sla",
            )
        )

    return findings


def audit_tfplan_payload(data: dict[str, Any], file_path: str) -> list[Finding]:
    """Audit a `terraform show -json <plan>` payload."""
    findings: list[Finding] = []

    tf_ver = str(data.get("terraform_version", ""))
    parsed = _parse_semver(tf_ver)
    if tf_ver and (parsed is None or parsed < (1, 5, 0)):
        findings.append(
            _make_finding(
                "TFDRIFT-017",
                f"Terraform plan generated by outdated CLI version '{tf_ver}' (< 1.5.0).",
                file_path,
                resource="terraform.plan",
            )
        )

    # TFDRIFT-005: resource_drift in Terraform plan JSON
    for drift in data.get("resource_drift", []) or []:
        if not isinstance(drift, dict):
            continue
        addr = str(drift.get("address", "unknown"))
        change = drift.get("change", {}) if isinstance(drift.get("change"), dict) else {}
        actions = change.get("actions", [])
        if any(a in ("update", "delete", "create") for a in actions):
            findings.append(
                _make_finding(
                    "TFDRIFT-005",
                    f"Terraform plan detected out-of-band resource_drift on {addr} (actions={actions}).",
                    file_path,
                    resource=addr,
                    evidence={"actions": actions},
                )
            )
        after = change.get("after")
        if isinstance(after, dict):
            _audit_resource_attributes(str(drift.get("type", "")), addr, after, file_path, findings)

    # TFDRIFT-012 & attribute inspection on resource_changes
    for rc in data.get("resource_changes", []) or []:
        if not isinstance(rc, dict):
            continue
        addr = str(rc.get("address", "unknown"))
        rtype = str(rc.get("type", ""))
        change = rc.get("change", {}) if isinstance(rc.get("change"), dict) else {}
        actions = change.get("actions", [])
        if rtype in STATEFUL_TIER0_TYPES and "delete" in actions:
            findings.append(
                _make_finding(
                    "TFDRIFT-012",
                    f"Terraform plan schedules destructive action {actions} on stateful Tier-0 resource {addr}.",
                    file_path,
                    resource=addr,
                    evidence={"actions": actions, "resource_type": rtype},
                )
            )
        after = change.get("after")
        if isinstance(after, dict):
            _audit_resource_attributes(rtype, addr, after, file_path, findings)

    # Check output_changes for exposed sensitive outputs
    output_changes = data.get("output_changes", {})
    if isinstance(output_changes, dict):
        for oname, ochange in output_changes.items():
            if not isinstance(ochange, dict):
                continue
            after_sens = ochange.get("after_sensitive") is True
            after_val = ochange.get("after")
            if not after_sens and (_is_sensitive_name(oname) or _looks_like_real_secret_value(oname, after_val)):
                findings.append(
                    _make_finding(
                        "TFDRIFT-009",
                        f"Planned Terraform output '{oname}' exposes sensitive value without sensitive = true.",
                        file_path,
                        resource=f"output.{oname}",
                    )
                )

    return findings


def _extract_brace_body(text: str, open_brace_idx: int) -> tuple[str, int] | None:
    """Return (body, close_brace_idx) for a brace-balanced block starting at open_brace_idx."""
    depth = 0
    in_str = False
    escaped = False
    length = len(text)
    i = open_brace_idx
    while i < length:
        ch = text[i]
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return text[open_brace_idx + 1 : i], i
        i += 1
    return None


def _extract_hcl_blocks(text: str) -> list[tuple[str, list[str], int, str]]:
    """Lightweight brace-balanced HCL block extractor (zero external dependencies)."""
    blocks: list[tuple[str, list[str], int, str]] = []
    # Match block headers both at start-of-line and nested inline (e.g. terraform { backend "s3" { ... } })
    header_re = re.compile(
        r"(?:^|[ \t{;])(resource|data|module|output|terraform|backend|provider)\b([^{;\n]*)\{",
        re.MULTILINE,
    )
    pos = 0
    length = len(text)
    while pos < length:
        m = header_re.search(text, pos)
        if not m:
            break
        btype = m.group(1)
        labels = re.findall(r'"([^"]*)"', m.group(2))
        line_no = text.count("\n", 0, m.start()) + 1
        brace_start = m.end() - 1
        extracted = _extract_brace_body(text, brace_start)
        if extracted is not None:
            body, _ = extracted
            blocks.append((btype, labels, line_no, body))
        pos = m.end()
    return blocks


def audit_hcl_source(text: str, file_path: str) -> list[Finding]:
    """Audit raw Terraform HCL (.tf) source text across TFDRIFT rules."""
    findings: list[Finding] = []
    blocks = _extract_hcl_blocks(text)
    has_terraform_block = False
    has_required_version = False

    # TFDRIFT-001: Hardcoded secrets in HCL
    for line_idx, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if stripped.startswith(("#", "//")):
            continue
        for pat in SECRET_KEY_PATTERNS:
            if pat.search(stripped):
                findings.append(
                    _make_finding(
                        "TFDRIFT-001",
                        "Hardcoded cloud credential or private key literal found in Terraform HCL.",
                        file_path,
                        line=line_idx,
                        resource="hcl.literal",
                    )
                )
                break

    for btype, labels, line_no, body in blocks:
        # terraform {} block checks
        if btype == "terraform":
            has_terraform_block = True
            if re.search(r"\brequired_version\s*=", body):
                has_required_version = True
                ver_m = re.search(r'required_version\s*=\s*"([^"]+)"', body)
                if ver_m:
                    parsed = _parse_semver(ver_m.group(1))
                    if parsed and parsed < (1, 5, 0) and not ver_m.group(1).strip().startswith(">="):
                        findings.append(
                            _make_finding(
                                "TFDRIFT-017",
                                f"Terraform required_version '{ver_m.group(1)}' targets unsupported version < 1.5.0.",
                                file_path,
                                line=line_no,
                                resource="terraform.required_version",
                            )
                        )
            # Check required_providers pinning (TFDRIFT-008) using brace-balanced extraction
            rp_header = re.search(r"\brequired_providers\s*\{", body)
            if rp_header:
                rp_extracted = _extract_brace_body(body, rp_header.end() - 1)
                if rp_extracted is not None:
                    rp_body, _ = rp_extracted
                    for p_m in re.finditer(r"(\w+)\s*=\s*\{([^{}]*)\}", rp_body, re.S):
                        pname, pbody = p_m.group(1), p_m.group(2)
                        v_m = re.search(r'version\s*=\s*"([^"]+)"', pbody)
                        if not v_m or v_m.group(1).strip() in ("*", ">= 0.0.0", ">=0.0.0"):
                            findings.append(
                                _make_finding(
                                    "TFDRIFT-008",
                                    f"Provider '{pname}' in required_providers lacks a pinned version constraint.",
                                    file_path,
                                    line=line_no,
                                    resource=f"provider.{pname}",
                                )
                            )

        # backend "..." {} checks
        if btype == "backend" and labels:
            backend_name = labels[0].lower()
            if backend_name == "local":
                findings.append(
                    _make_finding(
                        "TFDRIFT-013",
                        "Terraform HCL configures backend 'local' instead of a remote encrypted backend.",
                        file_path,
                        line=line_no,
                        resource="backend.local",
                    )
                )
            elif backend_name == "s3":
                enc_true = bool(re.search(r"\bencrypt\s*=\s*true\b", body))
                has_kms = bool(re.search(r"\bkms_key_id\s*=", body))
                if not enc_true or not has_kms:
                    findings.append(
                        _make_finding(
                            "TFDRIFT-002",
                            "S3 backend block is missing encrypt = true and/or kms_key_id.",
                            file_path,
                            line=line_no,
                            resource="backend.s3",
                        )
                    )
                has_ddb = bool(re.search(r"\bdynamodb_table\s*=", body))
                has_lockfile = bool(re.search(r"\buse_lockfile\s*=\s*true\b", body))
                if not has_ddb and not has_lockfile:
                    findings.append(
                        _make_finding(
                            "TFDRIFT-003",
                            "S3 backend block does not enable state locking (missing dynamodb_table or use_lockfile = true).",
                            file_path,
                            line=line_no,
                            resource="backend.s3",
                        )
                    )

        # module "..." {} pinning (TFDRIFT-008)
        if btype == "module" and labels:
            mod_name = labels[0]
            src_m = re.search(r'source\s*=\s*"([^"]+)"', body)
            ver_m = re.search(r'version\s*=\s*"([^"]+)"', body)
            if src_m:
                src = src_m.group(1)
                is_local = src.startswith(("./", "../"))
                is_git = src.startswith(("git::", "github.com/", "git@"))
                if is_git:
                    ref_m = re.search(r"[?&]ref=([A-Za-z0-9._/\-]+)", src)
                    if not ref_m or not re.fullmatch(r"[0-9a-fA-F]{40}", ref_m.group(1)):
                        findings.append(
                            _make_finding(
                                "TFDRIFT-008",
                                f"Git module '{mod_name}' source '{src}' is not pinned to a 40-char commit SHA.",
                                file_path,
                                line=line_no,
                                resource=f"module.{mod_name}",
                            )
                        )
                elif not is_local and not ver_m:
                    findings.append(
                        _make_finding(
                            "TFDRIFT-008",
                            f"Registry module '{mod_name}' source '{src}' is missing a pinned version constraint.",
                            file_path,
                            line=line_no,
                            resource=f"module.{mod_name}",
                        )
                    )

        # output "..." {} sensitive flag (TFDRIFT-009)
        if btype == "output" and labels:
            oname = labels[0]
            has_sens = bool(re.search(r"\bsensitive\s*=\s*true\b", body))
            if _is_sensitive_name(oname) and not has_sens:
                findings.append(
                    _make_finding(
                        "TFDRIFT-009",
                        f"HCL output '{oname}' appears sensitive but lacks sensitive = true.",
                        file_path,
                        line=line_no,
                        resource=f"output.{oname}",
                    )
                )

        # resource "<type>" "<name>" {} checks
        if btype == "resource" and len(labels) >= 2:
            rtype, rname = labels[0], labels[1]
            raddr = f"{rtype}.{rname}"

            # TFDRIFT-019: prevent_destroy on stateful Tier-0 resources
            if rtype in STATEFUL_TIER0_TYPES:
                if not re.search(r"prevent_destroy\s*=\s*true", body):
                    findings.append(
                        _make_finding(
                            "TFDRIFT-019",
                            f"Stateful Tier-0 resource {raddr} lacks lifecycle {{ prevent_destroy = true }}.",
                            file_path,
                            line=line_no,
                            resource=raddr,
                        )
                    )

            # TFDRIFT-004: IAM wildcard in HCL
            if rtype in ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy"):
                has_wild_act = bool(re.search(r'"Action"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])', body))
                has_wild_res = bool(re.search(r'"Resource"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])', body))
                if has_wild_act and has_wild_res:
                    findings.append(
                        _make_finding(
                            "TFDRIFT-004",
                            f"HCL IAM policy {raddr} grants wildcard Action '*' on Resource '*'.",
                            file_path,
                            line=line_no,
                            resource=raddr,
                        )
                    )

            # TFDRIFT-018: IAM role assume_role_policy wildcard/root without guard
            if rtype == "aws_iam_role":
                if re.search(r'"Principal"\s*:\s*(?:"\*"|\{\s*"AWS"\s*:\s*"\*"\s*\})', body):
                    findings.append(
                        _make_finding(
                            "TFDRIFT-018",
                            f"HCL IAM role {raddr} allows wildcard Principal '*' in assume_role_policy.",
                            file_path,
                            line=line_no,
                            resource=raddr,
                        )
                    )
                elif re.search(r"arn:aws:iam::\d{12}:root", body) and not (
                    "sts:ExternalId" in body or "aws:PrincipalOrgID" in body
                ):
                    findings.append(
                        _make_finding(
                            "TFDRIFT-018",
                            f"HCL IAM role {raddr} allows cross-account root principal without sts:ExternalId or aws:PrincipalOrgID.",
                            file_path,
                            line=line_no,
                            resource=raddr,
                        )
                    )

            # TFDRIFT-006: S3 public ACL or disabled public access block
            if rtype in ("aws_s3_bucket", "aws_s3_bucket_acl"):
                acl_m = re.search(r'acl\s*=\s*"(public-read(?:-write)?|authenticated-read)"', body)
                if acl_m:
                    findings.append(
                        _make_finding(
                            "TFDRIFT-006",
                            f"HCL S3 resource {raddr} configures public ACL '{acl_m.group(1)}'.",
                            file_path,
                            line=line_no,
                            resource=raddr,
                        )
                    )
            if rtype == "aws_s3_bucket_public_access_block":
                for flag in (
                    "block_public_acls",
                    "block_public_policy",
                    "ignore_public_acls",
                    "restrict_public_buckets",
                ):
                    if re.search(rf"\b{flag}\s*=\s*false\b", body):
                        findings.append(
                            _make_finding(
                                "TFDRIFT-006",
                                f"HCL S3 Public Access Block {raddr} sets {flag} = false.",
                                file_path,
                                line=line_no,
                                resource=raddr,
                            )
                        )
                        break

            # TFDRIFT-007: SG 0.0.0.0/0 on sensitive ports
            if rtype in ("aws_security_group", "aws_security_group_rule"):
                if re.search(r'"(?:0\.0\.0\.0/0|::/0)"', body):
                    fp_m = re.search(r"from_port\s*=\s*(-?\d+)", body)
                    tp_m = re.search(r"to_port\s*=\s*(-?\d+)", body)
                    pr_m = re.search(r'protocol\s*=\s*"([^"]+)"', body)
                    fp = int(fp_m.group(1)) if fp_m else 0
                    tp = int(tp_m.group(1)) if tp_m else 65535
                    proto = pr_m.group(1) if pr_m else "tcp"
                    if _port_range_is_sensitive(fp, tp, proto):
                        findings.append(
                            _make_finding(
                                "TFDRIFT-007",
                                f"HCL security group {raddr} permits world ingress on sensitive port {fp}-{tp}.",
                                file_path,
                                line=line_no,
                                resource=raddr,
                            )
                        )

            # TFDRIFT-010: KMS rotation
            if rtype == "aws_kms_key" and not re.search(r"\benable_key_rotation\s*=\s*true\b", body):
                findings.append(
                    _make_finding(
                        "TFDRIFT-010",
                        f"HCL KMS key {raddr} lacks enable_key_rotation = true.",
                        file_path,
                        line=line_no,
                        resource=raddr,
                    )
                )

            # TFDRIFT-014: S3 versioning
            if rtype == "aws_s3_bucket_versioning":
                status_ok = bool(re.search(r'status\s*=\s*"Enabled"', body))
                mfa_ok = bool(re.search(r'mfa_delete\s*=\s*"Enabled"', body))
                is_state = "state" in rname.lower() or "tfstate" in body.lower()
                if not status_ok or (is_state and not mfa_ok):
                    findings.append(
                        _make_finding(
                            "TFDRIFT-014",
                            f"HCL state bucket versioning {raddr} does not enforce Enabled status and MFA Delete.",
                            file_path,
                            line=line_no,
                            resource=raddr,
                        )
                    )

            # TFDRIFT-016: Encryption at rest
            if rtype in ("aws_db_instance", "aws_rds_cluster"):
                if not re.search(r"\bstorage_encrypted\s*=\s*true\b", body):
                    findings.append(
                        _make_finding(
                            "TFDRIFT-016",
                            f"HCL database {raddr} does not set storage_encrypted = true.",
                            file_path,
                            line=line_no,
                            resource=raddr,
                        )
                    )
            if rtype in ("aws_ebs_volume", "aws_efs_file_system"):
                if not re.search(r"\bencrypted\s*=\s*true\b", body):
                    findings.append(
                        _make_finding(
                            "TFDRIFT-016",
                            f"HCL storage volume {raddr} does not set encrypted = true.",
                            file_path,
                            line=line_no,
                            resource=raddr,
                        )
                    )

    if has_terraform_block and not has_required_version:
        findings.append(
            _make_finding(
                "TFDRIFT-017",
                "terraform {} block omits required_version constraint.",
                file_path,
                resource="terraform.required_version",
            )
        )

    return findings


def _is_tfstate_dict(data: dict[str, Any]) -> bool:
    return (
        ("resources" in data and ("version" in data or "lineage" in data or "serial" in data))
        or "live_snapshot" in data
        or "previous_state_metadata" in data
    )


def _is_tfplan_dict(data: dict[str, Any]) -> bool:
    return "format_version" in data and (
        "resource_changes" in data or "resource_drift" in data or "planned_values" in data
    )


def audit_file(
    path: Path,
    reference_time: _dt.datetime | None = None,
    flag_workspace_tfstate: bool = False,
) -> list[Finding]:
    """Audit a single Terraform HCL, state JSON, or plan JSON file."""
    file_str = str(path)
    suffix = path.suffix.lower()
    name_low = path.name.lower()

    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        return [
            Finding(
                rule_id="TFDRIFT-ERR",
                pillar="TFDRIFT",
                severity="INFO",
                title="Unreadable Terraform Artifact",
                message=f"Could not read file {file_str}: {exc}",
                file_path=file_str,
            )
        ]

    if suffix == ".tf":
        return audit_hcl_source(raw, file_str)

    if suffix in (".tfstate", ".json") or ".tfstate" in name_low:
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            return []
        if not isinstance(payload, dict):
            return []
        findings: list[Finding] = []
        if _is_tfplan_dict(payload):
            findings.extend(audit_tfplan_payload(payload, file_str))
        if _is_tfstate_dict(payload):
            findings.extend(
                audit_tfstate_payload(
                    payload,
                    file_str,
                    reference_time=reference_time,
                    check_workspace_commit=flag_workspace_tfstate and ".tfstate" in name_low,
                )
            )
        return findings

    return []


def audit_target(
    target: Path,
    reference_time: _dt.datetime | None = None,
    flag_workspace_tfstate: bool = False,
) -> dict[str, Any]:
    """Audit a file or recursively scan a directory for Terraform HCL, state, and plan artifacts."""
    findings: list[Finding] = []
    scanned_files: list[str] = []

    if target.is_file():
        scanned_files.append(str(target))
        findings.extend(audit_file(target, reference_time=reference_time, flag_workspace_tfstate=flag_workspace_tfstate))
    elif target.is_dir():
        for root, dirs, files in os.walk(target):
            dirs[:] = sorted(d for d in dirs if d not in (".git", ".terraform", "__pycache__", "node_modules"))
            for fname in sorted(files):
                fpath = Path(root) / fname
                low = fname.lower()
                if fpath.suffix.lower() in (".tf", ".tfstate", ".json") or ".tfstate" in low:
                    scanned_files.append(str(fpath))
                    findings.extend(
                        audit_file(fpath, reference_time=reference_time, flag_workspace_tfstate=flag_workspace_tfstate)
                    )

    # Deduplicate exact (rule_id, file_path, resource, message) entries deterministically
    seen: set[tuple[str, str, str, str]] = set()
    unique_findings: list[Finding] = []
    for f in findings:
        key = (f.rule_id, f.file_path, f.resource, f.message)
        if key not in seen:
            seen.add(key)
            unique_findings.append(f)

    unique_findings.sort(key=lambda x: (-SEVERITY_ORDER.get(x.severity, 0), x.rule_id, x.file_path, x.line))

    counts = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for f in unique_findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    risk_score = min(100, sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in unique_findings))
    return {
        "auditor": "terraform_state_drift_auditor",
        "companion": "LS-85 / TerraformDriftGuard Pro / tool_165",
        "target": str(target),
        "scanned_files": len(scanned_files),
        "risk_score": risk_score,
        "severity_counts": counts,
        "total_findings": len(unique_findings),
        "findings": [f.to_dict() for f in unique_findings],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Book161 Terraform State Drift & Backend Hardening Auditor (TFDRIFT-001..TFDRIFT-020)."
    )
    parser.add_argument("target", help="Path to Terraform file (.tf, .tfstate, plan .json) or directory")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output")
    parser.add_argument(
        "--fail-on",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"),
        default="NONE",
        help="Exit with code 2 if any finding meets or exceeds severity",
    )
    parser.add_argument(
        "--flag-workspace-tfstate",
        action="store_true",
        help="Flag raw *.tfstate files present inside repository directories (TFDRIFT-013)",
    )
    args = parser.parse_args(argv)

    target_path = Path(args.target)
    if not target_path.exists():
        print(f"ERROR: Target path does not exist: {target_path}", file=sys.stderr)
        return 1

    report = audit_target(target_path, flag_workspace_tfstate=args.flag_workspace_tfstate)
    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(
            f"[TFDRIFT] Scanned {report['scanned_files']} file(s) | "
            f"Findings: {report['total_findings']} | Risk Score: {report['risk_score']}/100"
        )
        for item in report["findings"]:
            print(
                f"  - [{item['severity']}] {item['rule_id']} ({item['resource'] or item['file_path']}): "
                f"{item['message']}"
            )

    if args.fail_on != "NONE":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(f["severity"], 0) >= threshold for f in report["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
