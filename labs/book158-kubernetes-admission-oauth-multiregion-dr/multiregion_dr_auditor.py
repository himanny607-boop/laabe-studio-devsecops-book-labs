#!/usr/bin/env python3
"""
Book158 Pillar 3 Auditor: Multi-Region Immutable Disaster Recovery & Cryptographic Resilience Auditor
Aligned with Companion Tooling: LS-84 / tool_159

Zero-dependency Python 3.11+ standard library only.
Implements 20 deterministic rules (MRDR-001 through MRDR-020) covering Terraform HCL (.tf) and JSON DR configs:
  - S3 Object Lock COMPLIANCE mode, minimum retention, BypassGovernanceRetention IAM guardrails
  - S3 Versioning, MFA Delete, Public Access Block, and SSE-KMS encryption
  - Cross-Region Replication (CRR) to an isolated secondary security AWS account
  - AWS KMS Multi-Region Keys (MRK), annual rotation, and least-privilege key policies
  - AWS Backup Vault Lock (min_retention_days) and vault deletion protection
  - RDS/Aurora Global Clusters & DynamoDB Global Tables PITR + encryption + deletion protection
  - RPO/RTO SLA compliance, periodic Chaos/Failover drill verification, and DR state quorum controls

Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B multiregion_dr_auditor.py <path> [--json]
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib
import re
import sys
from typing import Any


PILLAR_NAME = "MultiRegionDR"
TOOL_ID = "LS-84/tool_159"

MRDR_RULE_CATALOG: dict[str, dict[str, str]] = {
    "MRDR-001": {
        "title": "S3 Backup Bucket Missing Object Lock Enablement",
        "severity": "CRITICAL",
        "category": "Immutable Storage",
        "remediation": "Enable object_lock_enabled = true at bucket creation for all immutable backup and DR buckets.",
    },
    "MRDR-002": {
        "title": "S3 Object Lock Configured in GOVERNANCE Mode Instead of COMPLIANCE",
        "severity": "CRITICAL",
        "category": "Immutable Storage",
        "remediation": "Switch S3 Object Lock default_retention mode from GOVERNANCE to COMPLIANCE to prevent privileged retention overrides.",
    },
    "MRDR-003": {
        "title": "S3 Object Lock Retention Period Below 30-Day Compliance Floor",
        "severity": "HIGH",
        "category": "Immutable Storage",
        "remediation": "Set default_retention days >= 30 (or years >= 1) on immutable backup buckets.",
    },
    "MRDR-004": {
        "title": "IAM Policy Allows BypassGovernanceRetention or Backup Version Deletion",
        "severity": "CRITICAL",
        "category": "Access Control",
        "remediation": "Explicitly deny s3:BypassGovernanceRetention, s3:DeleteObjectVersion, and s3:PutBucketObjectLockConfiguration.",
    },
    "MRDR-005": {
        "title": "S3 Versioning Disabled or Suspended on DR Bucket",
        "severity": "CRITICAL",
        "category": "Immutable Storage",
        "remediation": "Set aws_s3_bucket_versioning status = \"Enabled\" on all primary and replica DR buckets.",
    },
    "MRDR-006": {
        "title": "S3 MFA Delete Disabled on Primary Backup Bucket",
        "severity": "HIGH",
        "category": "Immutable Storage",
        "remediation": "Enable mfa_delete = \"Enabled\" on primary backup buckets to require hardware MFA for version deletion.",
    },
    "MRDR-007": {
        "title": "Cross-Region Replication Missing or Targets Same Region",
        "severity": "CRITICAL",
        "category": "Geo-Redundancy",
        "remediation": "Configure S3 CRR targeting a distinct geographic AWS region with replica_kms_key_id encryption.",
    },
    "MRDR-008": {
        "title": "Cross-Region Replication Lacks Cross-Account Air-Gapped Isolation",
        "severity": "HIGH",
        "category": "Blast Radius Isolation",
        "remediation": "Replicate backups into a dedicated isolated security/DR AWS account with access_control_translation owner = Destination.",
    },
    "MRDR-009": {
        "title": "DR KMS Key Missing Multi-Region Key Configuration (multi_region = true)",
        "severity": "HIGH",
        "category": "Cryptographic Resilience",
        "remediation": "Provision AWS KMS Multi-Region Keys (multi_region = true) with replica keys in the secondary DR region.",
    },
    "MRDR-010": {
        "title": "AWS KMS Key Automatic Annual Rotation Disabled",
        "severity": "MEDIUM",
        "category": "Cryptographic Resilience",
        "remediation": "Set enable_key_rotation = true on all customer-managed KMS keys protecting backups and databases.",
    },
    "MRDR-011": {
        "title": "Overly Permissive KMS Key Policy or Unprotected Key Deletion",
        "severity": "CRITICAL",
        "category": "Cryptographic Resilience",
        "remediation": "Remove Principal '*' and wildcard 'kms:*' statements; restrict kms:ScheduleKeyDeletion and kms:DisableKey.",
    },
    "MRDR-012": {
        "title": "AWS Backup Vault Lock Missing or Retention Below 30 Days",
        "severity": "CRITICAL",
        "category": "Immutable Storage",
        "remediation": "Attach aws_backup_vault_lock_configuration with min_retention_days >= 30 and changeable_for_days >= 3.",
    },
    "MRDR-013": {
        "title": "AWS Backup Vault Policy Permits Recovery Point or Vault Deletion",
        "severity": "CRITICAL",
        "category": "Access Control",
        "remediation": "Deny backup:DeleteRecoveryPoint and backup:DeleteBackupVault in the backup vault access policy.",
    },
    "MRDR-014": {
        "title": "RDS / Aurora Cluster Lacks Encryption, Deletion Protection, or 14-Day Backup Retention",
        "severity": "HIGH",
        "category": "Database Continuity",
        "remediation": "Set storage_encrypted = true, deletion_protection = true, and backup_retention_period >= 14.",
    },
    "MRDR-015": {
        "title": "RDS / Aurora Missing Multi-Region Global Cluster or Cross-Region Snapshot Copy",
        "severity": "HIGH",
        "category": "Geo-Redundancy",
        "remediation": "Deploy aws_rds_global_cluster or automated cross-region encrypted snapshot replication for Tier-1 databases.",
    },
    "MRDR-016": {
        "title": "DynamoDB Global Table Missing PITR, Deletion Protection, or Secondary Replica",
        "severity": "HIGH",
        "category": "Database Continuity",
        "remediation": "Enable point_in_time_recovery, deletion_protection_enabled = true, and at least one cross-region replica block.",
    },
    "MRDR-017": {
        "title": "Disaster Recovery RPO/RTO Targets Exceed Tier-1 SLA Bounds",
        "severity": "HIGH",
        "category": "Operational Resilience",
        "remediation": "Ensure documented and tested RPO <= 15 minutes and RTO <= 60 minutes for Tier-1 production workloads.",
    },
    "MRDR-018": {
        "title": "Missing or Stale Multi-Region Failover / Chaos GameDay Drill Evidence",
        "severity": "MEDIUM",
        "category": "Operational Resilience",
        "remediation": "Execute and attest multi-region failover drills at least every 90 days (failover_drill_verified: true).",
    },
    "MRDR-019": {
        "title": "S3 DR Bucket Missing Full Public Access Block or SSE-KMS Encryption",
        "severity": "HIGH",
        "category": "Storage Hardening",
        "remediation": "Enable all four aws_s3_bucket_public_access_block flags and enforce aws:kms server-side encryption.",
    },
    "MRDR-020": {
        "title": "DR State Backend or Break-Glass Pipeline Lacks Locking, Replication, or Quorum Approval",
        "severity": "HIGH",
        "category": "Control Plane Resilience",
        "remediation": "Enable Terraform state encryption/locking, cross-region state replication, and min_approvers >= 2 break-glass quorum.",
    },
}


@dataclasses.dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    pillar: str
    severity: str
    title: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    category: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def _make_finding(rule_id: str, file_path: str, line: int, evidence: str) -> AuditFinding:
    meta = MRDR_RULE_CATALOG[rule_id]
    return AuditFinding(
        rule_id=rule_id,
        pillar=PILLAR_NAME,
        severity=meta["severity"],
        title=meta["title"],
        file_path=file_path,
        line=max(1, line),
        evidence=evidence[:220],
        remediation=meta["remediation"],
        category=meta["category"],
    )


def _find_line(text: str, pattern: str) -> int:
    for idx, line in enumerate(text.splitlines(), start=1):
        if re.search(pattern, line):
            return idx
    return 1


def _extract_hcl_blocks(text: str) -> list[tuple[str, str, int, str]]:
    """Extract top-level Terraform resource/data/terraform blocks as (type, name, start_line, body)."""
    blocks: list[tuple[str, str, int, str]] = []
    lines = text.splitlines()
    i = 0
    n = len(lines)
    header_re = re.compile(r'^\s*(resource|data)\s+"([^"]+)"\s+"([^"]+)"\s*\{')
    tf_re = re.compile(r'^\s*(terraform)\s*\{')
    while i < n:
        line = lines[i]
        m = header_re.match(line)
        tm = tf_re.match(line) if not m else None
        if m or tm:
            start_line = i + 1
            b_type = m.group(2) if m else "terraform"
            b_name = m.group(3) if m else "backend"
            depth = line.count("{") - line.count("}")
            body_lines = [line]
            i += 1
            while i < n and depth > 0:
                depth += lines[i].count("{") - lines[i].count("}")
                body_lines.append(lines[i])
                i += 1
            blocks.append((b_type, b_name, start_line, "\n".join(body_lines)))
        else:
            i += 1
    return blocks


def _audit_hcl_text(text: str, file_path: str) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    blocks = _extract_hcl_blocks(text)
    if not blocks:
        return findings

    for b_type, b_name, start_line, body in blocks:
        # MRDR-001: S3 bucket object_lock_enabled
        if b_type == "aws_s3_bucket":
            if re.search(r"object_lock_enabled\s*=\s*false", body) or (
                any(k in b_name.lower() for k in ("backup", "dr", "vault", "worm", "immutable"))
                and not re.search(r"object_lock_enabled\s*=\s*true", body)
            ):
                findings.append(_make_finding("MRDR-001", file_path, start_line, f"aws_s3_bucket.{b_name} lacks object_lock_enabled = true"))

        # MRDR-002 & MRDR-003: S3 object lock configuration
        elif b_type == "aws_s3_bucket_object_lock_configuration":
            if re.search(r'mode\s*=\s*"GOVERNANCE"', body):
                ln = start_line + _find_line(body, r'mode\s*=\s*"GOVERNANCE"') - 1
                findings.append(_make_finding("MRDR-002", file_path, ln, f"{b_name} uses GOVERNANCE mode instead of COMPLIANCE"))
            days_m = re.search(r"\bdays\s*=\s*(\d+)", body)
            years_m = re.search(r"\byears\s*=\s*(\d+)", body)
            if days_m and int(days_m.group(1)) < 30 and not (years_m and int(years_m.group(1)) >= 1):
                ln = start_line + _find_line(body, r"\bdays\s*=") - 1
                findings.append(_make_finding("MRDR-003", file_path, ln, f"{b_name} retention days={days_m.group(1)} < 30"))

        # MRDR-004: IAM policies
        elif b_type in {"aws_iam_policy", "aws_iam_role_policy", "aws_iam_policy_document"}:
            norm_body = body.replace('\\"', '"')
            if re.search(r"s3:BypassGovernanceRetention|s3:DeleteObjectVersion|s3:PutBucketObjectLockConfiguration", norm_body) and not re.search(r'effect\s*=\s*"Deny"|"Effect"\s*:\s*"Deny"', norm_body, re.I):
                ln = start_line + _find_line(body, r"BypassGovernanceRetention|DeleteObjectVersion|PutBucketObjectLockConfiguration") - 1
                findings.append(_make_finding("MRDR-004", file_path, ln, f"{b_name} permits destructive S3 Object Lock/version action"))

        # MRDR-005 & MRDR-006: S3 versioning & MFA delete
        elif b_type == "aws_s3_bucket_versioning":
            if re.search(r'status\s*=\s*"(?:Suspended|Disabled)"', body):
                ln = start_line + _find_line(body, r"status\s*=") - 1
                findings.append(_make_finding("MRDR-005", file_path, ln, f"{b_name} S3 versioning is not Enabled"))
            if re.search(r'mfa_delete\s*=\s*"Disabled"', body) or (
                not re.search(r'mfa_delete\s*=\s*"Enabled"', body)
                and any(k in b_name.lower() for k in ("primary", "backup", "dr", "worm"))
            ):
                ln = start_line + _find_line(body, r"mfa_delete|versioning_configuration") - 1
                findings.append(_make_finding("MRDR-006", file_path, ln, f"{b_name} missing mfa_delete = \"Enabled\""))

        # MRDR-007 & MRDR-008: S3 Cross-Region & Cross-Account Replication
        elif b_type == "aws_s3_bucket_replication_configuration":
            if re.search(r'status\s*=\s*"Disabled"', body) or re.search(r"same_region\s*=\s*true", body):
                ln = start_line + _find_line(body, r"status|same_region") - 1
                findings.append(_make_finding("MRDR-007", file_path, ln, f"{b_name} replication disabled or targeting same region"))
            if not re.search(r"\baccount\s*=", body) or not re.search(r"access_control_translation", body):
                ln = start_line + _find_line(body, r"destination|aws_s3_bucket_replication_configuration") - 1
                findings.append(_make_finding("MRDR-008", file_path, ln, f"{b_name} lacks cross-account destination isolation & ownership translation"))

        # MRDR-009, MRDR-010, MRDR-011: KMS Multi-Region Keys
        elif b_type == "aws_kms_key":
            if not re.search(r"multi_region\s*=\s*true", body):
                findings.append(_make_finding("MRDR-009", file_path, start_line, f"aws_kms_key.{b_name} lacks multi_region = true"))
            if re.search(r"enable_key_rotation\s*=\s*false", body) or not re.search(r"enable_key_rotation\s*=\s*true", body):
                ln = start_line + _find_line(body, r"enable_key_rotation|aws_kms_key") - 1
                findings.append(_make_finding("MRDR-010", file_path, ln, f"aws_kms_key.{b_name} lacks enable_key_rotation = true"))
            norm_body = body.replace('\\"', '"')
            if re.search(r'"Principal"\s*:\s*"\*"|"AWS"\s*:\s*"\*"', norm_body) or (
                re.search(r'"Action"\s*:\s*"kms:\*"', norm_body) and not re.search(r":root", norm_body)
            ):
                ln = start_line + _find_line(body, r'Principal|kms:\*') - 1
                findings.append(_make_finding("MRDR-011", file_path, ln, f"aws_kms_key.{b_name} has overly permissive key policy"))

        # MRDR-012: AWS Backup Vault Lock
        elif b_type == "aws_backup_vault_lock_configuration":
            min_m = re.search(r"min_retention_days\s*=\s*(\d+)", body)
            chg_m = re.search(r"changeable_for_days\s*=\s*(\d+)", body)
            if (not min_m or int(min_m.group(1)) < 30) or (chg_m is not None and int(chg_m.group(1)) < 3):
                ln = start_line + _find_line(body, r"min_retention_days|changeable_for_days|aws_backup_vault_lock") - 1
                findings.append(_make_finding("MRDR-012", file_path, ln, f"{b_name} vault lock retention/grace period insufficient"))

        # MRDR-013: AWS Backup Vault Policy
        elif b_type == "aws_backup_vault_policy":
            norm_body = body.replace('\\"', '"')
            if re.search(r"backup:DeleteRecoveryPoint|backup:DeleteBackupVault", norm_body) and not re.search(r'"Effect"\s*:\s*"Deny"|effect\s*=\s*"Deny"', norm_body, re.I):
                ln = start_line + _find_line(body, r"DeleteRecoveryPoint|DeleteBackupVault") - 1
                findings.append(_make_finding("MRDR-013", file_path, ln, f"{b_name} allows backup recovery point or vault deletion"))

        # MRDR-014 & MRDR-015: RDS / Aurora Clusters
        elif b_type in {"aws_rds_cluster", "aws_db_instance"}:
            enc_bad = re.search(r"storage_encrypted\s*=\s*false", body) or not re.search(r"storage_encrypted\s*=\s*true", body)
            del_bad = re.search(r"deletion_protection\s*=\s*false", body) or not re.search(r"deletion_protection\s*=\s*true", body)
            ret_m = re.search(r"backup_retention_period\s*=\s*(\d+)", body)
            ret_bad = (not ret_m) or int(ret_m.group(1)) < 14
            if enc_bad or del_bad or ret_bad:
                findings.append(_make_finding("MRDR-014", file_path, start_line, f"{b_type}.{b_name} missing encryption, deletion_protection, or >=14d backup retention"))
            if b_type == "aws_rds_cluster" and not re.search(r"global_cluster_identifier\s*=|replication_source_identifier\s*=", body):
                findings.append(_make_finding("MRDR-015", file_path, start_line, f"aws_rds_cluster.{b_name} not attached to a multi-region global cluster"))

        # MRDR-016: DynamoDB Global Tables
        elif b_type == "aws_dynamodb_table":
            has_pitr = bool(re.search(r"point_in_time_recovery\s*\{[^}]*enabled\s*=\s*true", body, re.S))
            has_delprot = bool(re.search(r"deletion_protection_enabled\s*=\s*true", body))
            has_replica = bool(re.search(r"\breplica\s*\{", body))
            if not (has_pitr and has_delprot and has_replica):
                findings.append(_make_finding("MRDR-016", file_path, start_line, f"aws_dynamodb_table.{b_name} gap (pitr={has_pitr}, delProt={has_delprot}, replica={has_replica})"))

        # MRDR-019: S3 Public Access Block & SSE-KMS
        elif b_type == "aws_s3_bucket_public_access_block":
            flags = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
            if any(not re.search(rf"{fl}\s*=\s*true", body) for fl in flags):
                findings.append(_make_finding("MRDR-019", file_path, start_line, f"{b_name} does not enable all four S3 Public Access Block controls"))
        elif b_type == "aws_s3_bucket_server_side_encryption_configuration":
            if not re.search(r'sse_algorithm\s*=\s*"aws:kms"', body):
                ln = start_line + _find_line(body, r"sse_algorithm|aws_s3_bucket_server_side_encryption") - 1
                findings.append(_make_finding("MRDR-019", file_path, ln, f"{b_name} uses non-KMS server-side encryption"))

        # MRDR-020: Terraform backend locking & encryption
        elif b_type == "terraform" and re.search(r'backend\s+"s3"', body):
            has_enc = bool(re.search(r"encrypt\s*=\s*true", body))
            has_lock = bool(re.search(r"dynamodb_table\s*=|use_lockfile\s*=\s*true", body))
            if not (has_enc and has_lock):
                findings.append(_make_finding("MRDR-020", file_path, start_line, f"Terraform S3 backend missing encrypt=true ({has_enc}) or state locking ({has_lock})"))

    return findings


def _is_dr_json_document(data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    markers = {
        "dr_policy",
        "rpo_minutes",
        "rto_minutes",
        "failover_drill_verified",
        "last_failover_drill_days",
        "s3_object_lock",
        "cross_region_replication",
        "kms_multi_region",
        "backup_vault_lock",
        "break_glass_quorum",
        "database_continuity",
    }
    return bool(markers.intersection(data.keys()))


def _audit_dr_json(data: dict[str, Any], raw_text: str, file_path: str) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    cfg = data.get("dr_policy") if isinstance(data.get("dr_policy"), dict) else data

    # S3 Object Lock JSON block
    ol = cfg.get("s3_object_lock") if isinstance(cfg.get("s3_object_lock"), dict) else {}
    if ol:
        if ol.get("enabled") is False:
            findings.append(_make_finding("MRDR-001", file_path, _find_line(raw_text, "s3_object_lock"), "s3_object_lock.enabled is false"))
        if str(ol.get("mode", "")).upper() == "GOVERNANCE":
            findings.append(_make_finding("MRDR-002", file_path, _find_line(raw_text, "GOVERNANCE"), "s3_object_lock.mode is GOVERNANCE"))
        ret_days = ol.get("retention_days")
        if isinstance(ret_days, (int, float)) and ret_days < 30:
            findings.append(_make_finding("MRDR-003", file_path, _find_line(raw_text, "retention_days"), f"retention_days={ret_days} < 30"))
        if ol.get("allow_bypass_governance") is True:
            findings.append(_make_finding("MRDR-004", file_path, _find_line(raw_text, "allow_bypass_governance"), "allow_bypass_governance is true"))
        if ol.get("versioning_enabled") is False:
            findings.append(_make_finding("MRDR-005", file_path, _find_line(raw_text, "versioning_enabled"), "versioning_enabled is false"))
        if ol.get("mfa_delete_enabled") is False:
            findings.append(_make_finding("MRDR-006", file_path, _find_line(raw_text, "mfa_delete_enabled"), "mfa_delete_enabled is false"))
        if ol.get("public_access_blocked") is False or str(ol.get("sse_algorithm", "aws:kms")).lower() != "aws:kms":
            findings.append(_make_finding("MRDR-019", file_path, _find_line(raw_text, "s3_object_lock"), "S3 public access block or SSE-KMS missing"))

    # CRR JSON block
    crr = cfg.get("cross_region_replication") if isinstance(cfg.get("cross_region_replication"), dict) else {}
    if crr:
        src_r = str(crr.get("source_region", ""))
        dst_r = str(crr.get("destination_region", ""))
        if crr.get("enabled") is False or (src_r and dst_r and src_r == dst_r):
            findings.append(_make_finding("MRDR-007", file_path, _find_line(raw_text, "cross_region_replication"), f"CRR disabled or same region ({src_r} -> {dst_r})"))
        src_a = str(crr.get("source_account_id", ""))
        dst_a = str(crr.get("destination_account_id", ""))
        if crr.get("cross_account_isolated") is False or (src_a and dst_a and src_a == dst_a):
            findings.append(_make_finding("MRDR-008", file_path, _find_line(raw_text, "destination_account_id"), "CRR destination is in the same AWS account"))

    # KMS JSON block
    kms = cfg.get("kms_multi_region") if isinstance(cfg.get("kms_multi_region"), dict) else {}
    if kms:
        if kms.get("multi_region") is False:
            findings.append(_make_finding("MRDR-009", file_path, _find_line(raw_text, "multi_region"), "KMS multi_region is false"))
        if kms.get("auto_rotation") is False:
            findings.append(_make_finding("MRDR-010", file_path, _find_line(raw_text, "auto_rotation"), "KMS auto_rotation is false"))
        if kms.get("wildcard_principal") is True:
            findings.append(_make_finding("MRDR-011", file_path, _find_line(raw_text, "wildcard_principal"), "KMS key policy allows wildcard principal"))

    # Backup Vault Lock JSON block
    vl = cfg.get("backup_vault_lock") if isinstance(cfg.get("backup_vault_lock"), dict) else {}
    if vl:
        if vl.get("locked") is False or (isinstance(vl.get("min_retention_days"), (int, float)) and vl["min_retention_days"] < 30):
            findings.append(_make_finding("MRDR-012", file_path, _find_line(raw_text, "backup_vault_lock"), f"Vault lock weak (locked={vl.get('locked')}, min_days={vl.get('min_retention_days')})"))
        if vl.get("allow_delete_recovery_point") is True:
            findings.append(_make_finding("MRDR-013", file_path, _find_line(raw_text, "allow_delete_recovery_point"), "Backup vault policy permits recovery point deletion"))

    # Database Continuity JSON block
    db = cfg.get("database_continuity") if isinstance(cfg.get("database_continuity"), dict) else {}
    if db:
        if db.get("storage_encrypted") is False or db.get("deletion_protection") is False or (isinstance(db.get("backup_retention_days"), (int, float)) and db["backup_retention_days"] < 14):
            findings.append(_make_finding("MRDR-014", file_path, _find_line(raw_text, "database_continuity"), "Database missing encryption, deletion protection, or >=14d retention"))
        if db.get("cross_region_global_cluster") is False:
            findings.append(_make_finding("MRDR-015", file_path, _find_line(raw_text, "cross_region_global_cluster"), "Database lacks cross-region global cluster / snapshot copy"))
        if db.get("dynamodb_pitr_enabled") is False or db.get("dynamodb_global_replicas", 1) < 1:
            findings.append(_make_finding("MRDR-016", file_path, _find_line(raw_text, "dynamodb"), "DynamoDB PITR or cross-region replica missing"))

    # MRDR-017: RPO / RTO SLA compliance
    rpo = cfg.get("rpo_minutes")
    rto = cfg.get("rto_minutes")
    if (isinstance(rpo, (int, float)) and rpo > 15) or (isinstance(rto, (int, float)) and rto > 60):
        findings.append(_make_finding("MRDR-017", file_path, _find_line(raw_text, "rpo_minutes"), f"SLA violation: rpo_minutes={rpo} (>15) or rto_minutes={rto} (>60)"))

    # MRDR-018: Chaos / Failover GameDay drills
    drill_days = cfg.get("last_failover_drill_days")
    drill_ok = cfg.get("failover_drill_verified")
    if drill_ok is False or (isinstance(drill_days, (int, float)) and drill_days > 90):
        findings.append(_make_finding("MRDR-018", file_path, _find_line(raw_text, "failover_drill"), f"Failover drill stale/unverified (verified={drill_ok}, age_days={drill_days})"))

    # MRDR-020: Break-glass quorum & DR state protection
    bg = cfg.get("break_glass_quorum") if isinstance(cfg.get("break_glass_quorum"), dict) else {}
    if bg:
        min_app = bg.get("min_approvers", 0)
        state_rep = bg.get("state_cross_region_replicated", True)
        state_lock = bg.get("state_locking_enabled", True)
        if (isinstance(min_app, (int, float)) and min_app < 2) or not state_rep or not state_lock:
            findings.append(_make_finding("MRDR-020", file_path, _find_line(raw_text, "break_glass_quorum"), f"Quorum/state gap (min_approvers={min_app}, state_rep={state_rep}, state_lock={state_lock})"))

    return findings


def audit_multiregion_dr_text(text: str, file_path: str = "<memory>") -> list[AuditFinding]:
    """Audit a Terraform HCL (.tf) or DR JSON policy string for MRDR-001..MRDR-020."""
    if not text or not text.strip():
        return []
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            data = json.loads(text)
            if isinstance(data, dict) and _is_dr_json_document(data):
                return _audit_dr_json(data, text, file_path)
        except json.JSONDecodeError:
            return []
        return []
    return _audit_hcl_text(text, file_path)


def audit_path(target: str | pathlib.Path) -> list[AuditFinding]:
    """Audit a single file or recursively scan a directory of Terraform/JSON DR configs."""
    p = pathlib.Path(target)
    if not p.exists():
        raise FileNotFoundError(f"Target path not found: {p}")
    files = [p] if p.is_file() else sorted(
        f for f in p.rglob("*")
        if f.is_file() and f.suffix.lower() in {".tf", ".hcl", ".json"}
    )
    results: list[AuditFinding] = []
    for fpath in files:
        try:
            content = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        results.extend(audit_multiregion_dr_text(content, str(fpath)))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Book158 Pillar 3: Multi-Region Immutable DR & KMS Auditor (LS-84 / tool_159)"
    )
    parser.add_argument("target", help="Terraform (.tf) or DR JSON file/directory to audit")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = parser.parse_args(argv)
    try:
        findings = audit_path(args.target)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps({"tool": TOOL_ID, "pillar": PILLAR_NAME, "count": len(findings), "findings": [f.to_dict() for f in findings]}, indent=2))
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} {f.file_path}:{f.line} — {f.title} ({f.evidence})")
        print(f"Total findings ({TOOL_ID}): {len(findings)}")
    return 2 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
