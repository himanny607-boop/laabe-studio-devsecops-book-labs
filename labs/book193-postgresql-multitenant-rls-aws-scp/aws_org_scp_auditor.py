#!/usr/bin/env python3
"""
AWS Organizations SCP, RCP & Break-Glass Security Auditor (LS-110 / tool_230).

Zero-dependency Python 3.11+ deterministic AWS Organizations guardrail auditor
implementing 20 security rules (AWSSCP-001 through AWSSCP-020) across SCP JSON
documents, OU inheritance trees, 5,120-byte minified quotas, 5-SCP attachment
limits, Resource Control Policies (RCPs), and Break-Glass MFA exemptions.

Aligned with:
  - Product SKU: LS-110 (AWS IAM SCP & OrgGuardrail Pro)
  - Enterprise Suite: LS-100 ($699)
  - Tool Registry: tool_230
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

TOOL_NAME = "AWS IAM SCP & OrgGuardrail Pro"
TOOL_SKU = "LS-110"
TOOL_ID = "tool_230"

MAX_SCP_BYTES = 5120
MAX_SCPS_PER_TARGET = 5
VALID_POLICY_VERSION = "2012-10-17"

RULES: dict[str, dict[str, Any]] = {
    "AWSSCP-001": {
        "id": "AWSSCP-001",
        "severity": "CRITICAL",
        "title": "Missing explicit Deny on AWS root user API actions",
        "cwe": "CWE-250",
        "compliance": ["SOC2-CC6.1", "CIS-AWS-1.4", "ISO27001-A.8.2", "PCI-DSS-4.0-7.2"],
        "remediation": "Attach a root-level SCP denying `*` where `ArnLike: {\"aws:PrincipalArn\": \"arn:aws:iam::*:root\"}`.",
    },
    "AWSSCP-002": {
        "id": "AWSSCP-002",
        "severity": "CRITICAL",
        "title": "Missing organizations:LeaveOrganization explicit Deny",
        "cwe": "CWE-284",
        "compliance": ["SOC2-CC6.1", "ISO27001-A.5.36", "AWS-FSBP-Org.1"],
        "remediation": "Attach an Org-root SCP explicitly denying `organizations:LeaveOrganization` for all member accounts.",
    },
    "AWSSCP-003": {
        "id": "AWSSCP-003",
        "severity": "CRITICAL",
        "title": "Missing CloudTrail tamper protection in SCPs",
        "cwe": "CWE-778",
        "compliance": ["SOC2-CC7.2", "PCI-DSS-4.0-10.3", "HIPAA-164.312(b)", "CIS-AWS-3.1"],
        "remediation": "Explicitly deny `cloudtrail:StopLogging`, `cloudtrail:DeleteTrail`, and `cloudtrail:UpdateTrail` except for the security tooling role.",
    },
    "AWSSCP-004": {
        "id": "AWSSCP-004",
        "severity": "HIGH",
        "title": "Missing GuardDuty and Security Hub disablement protection",
        "cwe": "CWE-693",
        "compliance": ["SOC2-CC7.2", "ISO27001-A.8.16", "PCI-DSS-4.0-11.5"],
        "remediation": "Explicitly deny `guardduty:DeleteDetector`, `guardduty:UpdateDetector`, `securityhub:DisableSecurityHub`, and disassociation actions.",
    },
    "AWSSCP-005": {
        "id": "AWSSCP-005",
        "severity": "HIGH",
        "title": "Missing AWS Config recorder tamper protection",
        "cwe": "CWE-693",
        "compliance": ["SOC2-CC7.1", "CIS-AWS-3.5", "ISO27001-A.8.9"],
        "remediation": "Explicitly deny `config:StopConfigurationRecorder`, `config:DeleteConfigurationRecorder`, and `config:DeleteDeliveryChannel`.",
    },
    "AWSSCP-006": {
        "id": "AWSSCP-006",
        "severity": "HIGH",
        "title": "Missing approved AWS Region allow-list fence (aws:RequestedRegion)",
        "cwe": "CWE-284",
        "compliance": ["GDPR-Art.44", "SOC2-CC6.1", "ISO27001-A.5.34"],
        "remediation": "Attach a region restriction SCP using `NotAction` for global services and `StringNotEquals` on `aws:RequestedRegion`.",
    },
    "AWSSCP-007": {
        "id": "AWSSCP-007",
        "severity": "CRITICAL",
        "title": "Missing S3 Account Public Access Block tamper protection",
        "cwe": "CWE-732",
        "compliance": ["SOC2-CC6.1", "PCI-DSS-4.0-1.3", "HIPAA-164.312(a)(1)"],
        "remediation": "Explicitly deny `s3:PutAccountPublicAccessBlock` and `s3:DeleteAccountPublicAccessBlock` across workload OUs.",
    },
    "AWSSCP-008": {
        "id": "AWSSCP-008",
        "severity": "HIGH",
        "title": "Missing EBS default encryption guardrail",
        "cwe": "CWE-311",
        "compliance": ["PCI-DSS-4.0-3.5", "HIPAA-164.312(a)(2)(iv)", "ISO27001-A.8.24"],
        "remediation": "Explicitly deny `ec2:DisableEbsEncryptionByDefault` and `ec2:CreateVolume` where `ec2:Encrypted != true`.",
    },
    "AWSSCP-009": {
        "id": "AWSSCP-009",
        "severity": "CRITICAL",
        "title": "Missing RDS/Aurora encryption-at-rest and public-accessibility deny",
        "cwe": "CWE-311",
        "compliance": ["PCI-DSS-4.0-3.5", "HIPAA-164.312(a)(2)(iv)", "GDPR-Art.32", "SOC2-CC6.1"],
        "remediation": "Deny `rds:CreateDBInstance` and `rds:CreateDBCluster` when `rds:StorageEncrypted` is false or public accessibility is enabled.",
    },
    "AWSSCP-010": {
        "id": "AWSSCP-010",
        "severity": "CRITICAL",
        "title": "Missing RDS/Aurora cross-account snapshot sharing deny",
        "cwe": "CWE-200",
        "compliance": ["GDPR-Art.32", "HIPAA-164.312(e)(1)", "SOC2-CC6.7", "PCI-DSS-4.0-3.5"],
        "remediation": "Explicitly deny `rds:ModifyDBSnapshotAttribute` and `rds:ModifyDBClusterSnapshotAttribute` to block snapshot exfiltration.",
    },
    "AWSSCP-011": {
        "id": "AWSSCP-011",
        "severity": "CRITICAL",
        "title": "Missing KMS key deletion and disablement protection",
        "cwe": "CWE-320",
        "compliance": ["PCI-DSS-4.0-3.6", "ISO27001-A.8.24", "SOC2-CC6.1"],
        "remediation": "Explicitly deny `kms:ScheduleKeyDeletion` and `kms:DisableKey` outside tightly gated security break-glass roles.",
    },
    "AWSSCP-012": {
        "id": "AWSSCP-012",
        "severity": "HIGH",
        "title": "Missing EC2 IMDSv2 enforcement guardrail",
        "cwe": "CWE-918",
        "compliance": ["SOC2-CC6.1", "CIS-AWS-5.6", "ISO27001-A.8.9"],
        "remediation": "Deny `ec2:RunInstances` unless `ec2:MetadataHttpTokens` equals `required`, and deny `ec2:ModifyInstanceMetadataOptions` downgrades.",
    },
    "AWSSCP-013": {
        "id": "AWSSCP-013",
        "severity": "MEDIUM",
        "title": "Missing IAM Access Analyzer and password policy tamper protection",
        "cwe": "CWE-693",
        "compliance": ["CIS-AWS-1.8", "SOC2-CC6.1", "ISO27001-A.8.5"],
        "remediation": "Explicitly deny `access-analyzer:DeleteAnalyzer`, `iam:DeleteAccountPasswordPolicy`, and unauthorized `iam:UpdateAccountPasswordPolicy`.",
    },
    "AWSSCP-014": {
        "id": "AWSSCP-014",
        "severity": "HIGH",
        "title": "SCP exceeds 5,120-byte minified limit or has invalid policy syntax/version",
        "cwe": "CWE-20",
        "compliance": ["AWS-Org-Quota", "SOC2-CC8.1"],
        "remediation": "Keep minified SCP JSON at or below 5,120 UTF-8 bytes, set `Version` to `2012-10-17`, and ensure non-empty valid `Statement` entries.",
    },
    "AWSSCP-015": {
        "id": "AWSSCP-015",
        "severity": "HIGH",
        "title": "OU/Account exceeds 5-SCP quota or detaches FullAWSAccess without Allow replacement",
        "cwe": "CWE-284",
        "compliance": ["AWS-Org-Quota", "SOC2-CC6.1", "ISO27001-A.8.3"],
        "remediation": "Consolidate SCPs to stay within the 5-SCP per target limit and retain `FullAWSAccess` (or an explicit Allow baseline) to avoid service lockout.",
    },
    "AWSSCP-016": {
        "id": "AWSSCP-016",
        "severity": "CRITICAL",
        "title": "Overly broad Break-Glass exemption or missing MFA condition",
        "cwe": "CWE-287",
        "compliance": ["SOC2-CC6.2", "PCI-DSS-4.0-8.4", "ISO27001-A.8.5"],
        "remediation": "Scope Break-Glass `aws:PrincipalArn` exemptions to a named emergency role ARN and require `Bool: {\"aws:MultiFactorAuthPresent\": \"true\"}`.",
    },
    "AWSSCP-017": {
        "id": "AWSSCP-017",
        "severity": "HIGH",
        "title": "Missing Resource Control Policy (RCP) aws:PrincipalOrgID data perimeter for S3/KMS/SQS",
        "cwe": "CWE-284",
        "compliance": ["SOC2-CC6.7", "GDPR-Art.32", "ISO27001-A.8.20"],
        "remediation": "Attach AWS Organizations RCPs enforcing `StringNotEqualsIfExists: {\"aws:PrincipalOrgID\": \"${aws:ResourceOrgID}\"}` across S3, KMS, and SQS.",
    },
    "AWSSCP-018": {
        "id": "AWSSCP-018",
        "severity": "CRITICAL",
        "title": "Application workloads hosted inside the AWS Management Account",
        "cwe": "CWE-250",
        "compliance": ["SOC2-CC6.1", "CIS-AWS-Org", "ISO27001-A.8.22"],
        "remediation": "Migrate all application and database workloads out of the Management Account (which is exempt from SCPs) into dedicated Workload OUs.",
    },
    "AWSSCP-019": {
        "id": "AWSSCP-019",
        "severity": "HIGH",
        "title": "Missing VPC Internet Gateway / unauthorized VPC peering / public subnet guardrail",
        "cwe": "CWE-284",
        "compliance": ["PCI-DSS-4.0-1.3", "SOC2-CC6.6", "ISO27001-A.8.20"],
        "remediation": "Deny `ec2:AttachInternetGateway`, `ec2:CreateInternetGateway`, and `ec2:CreateVpcPeeringConnection` in private/data OUs outside the Network role.",
    },
    "AWSSCP-020": {
        "id": "AWSSCP-020",
        "severity": "HIGH",
        "title": "Missing IAM Permission Boundary enforcement on delegated role creation",
        "cwe": "CWE-269",
        "compliance": ["SOC2-CC6.3", "ISO27001-A.8.2", "PCI-DSS-4.0-7.2"],
        "remediation": "Attach an SCP denying `iam:CreateRole` unless `iam:PermissionsBoundary` matches your approved organization boundary ARN.",
    },
}


@dataclass(frozen=True)
class Finding:
    """Deterministic AWS Organizations SCP/RCP audit finding."""

    rule_id: str
    severity: str
    title: str
    resource: str
    detail: str
    remediation: str
    compliance: list[str] = field(default_factory=list)
    cwe: str = ""
    source: str = "aws_org_scp_auditor"
    tool_ref: str = f"{TOOL_SKU}/{TOOL_ID}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _make_finding(rule_id: str, resource: str, detail: str) -> Finding:
    meta = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=meta["severity"],
        title=meta["title"],
        resource=resource,
        detail=detail,
        remediation=meta["remediation"],
        compliance=list(meta["compliance"]),
        cwe=meta["cwe"],
    )


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    if isinstance(val, list):
        return val
    return [val]


def minify_scp_bytes(document: dict[str, Any]) -> int:
    """Compute exact UTF-8 byte size of minified SCP JSON per AWS Organizations quota."""
    return len(json.dumps(document, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def _action_matches(pattern: str, target_action: str) -> bool:
    return fnmatch.fnmatchcase(target_action.lower(), pattern.lower())


def _is_root_only_or_region_fence_stmt(stmt: dict[str, Any]) -> bool:
    """Return True if a Deny statement only triggers for root users or out-of-region calls."""
    for op, key, vals in _iter_condition_entries(stmt):
        kl = key.lower()
        opl = op.lower()
        if kl == "aws:principalarn" and opl in ("arnlike", "arnequals", "stringlike", "stringequals"):
            if any(":root" in str(v).lower() for v in vals):
                return True
        if kl == "aws:requestedregion" and opl in ("stringnotequals", "stringnotlike"):
            return True
    return False


def _statement_denies_action(
    stmt: dict[str, Any],
    target_action: str,
    *,
    allow_scoped_only: bool = False,
) -> bool:
    if str(stmt.get("Effect", "")).lower() != "deny":
        return False
    if not allow_scoped_only and _is_root_only_or_region_fence_stmt(stmt):
        return False
    actions = [str(a) for a in _as_list(stmt.get("Action"))]
    if actions:
        return any(_action_matches(pat, target_action) for pat in actions)
    not_actions = [str(a) for a in _as_list(stmt.get("NotAction"))]
    if not_actions:
        return not any(_action_matches(pat, target_action) for pat in not_actions)
    return False


def _iter_condition_entries(stmt: dict[str, Any]):
    cond = stmt.get("Condition")
    if not isinstance(cond, dict):
        return
    for op, kv in cond.items():
        if not isinstance(kv, dict):
            continue
        for key, val in kv.items():
            yield str(op), str(key), _as_list(val)


def _has_condition_key(stmt: dict[str, Any], key_lower: str, ops: tuple[str, ...] | None = None) -> bool:
    for op, key, _ in _iter_condition_entries(stmt):
        if key.lower() == key_lower:
            if ops is None or op.lower() in tuple(o.lower() for o in ops):
                return True
    return False


def _normalize_scps(org_config: dict[str, Any]) -> list[dict[str, Any]]:
    """Return list of SCP objects `{id, name, document}` from org_config."""
    raw_scps = org_config.get("scps", [])
    normalized: list[dict[str, Any]] = []
    if isinstance(raw_scps, dict):
        for scp_id, doc in raw_scps.items():
            if isinstance(doc, dict) and "document" in doc:
                normalized.append({"id": scp_id, "name": doc.get("name", scp_id), "document": doc["document"]})
            else:
                normalized.append({"id": scp_id, "name": scp_id, "document": doc})
    elif isinstance(raw_scps, list):
        for idx, item in enumerate(raw_scps):
            if isinstance(item, dict) and "document" in item:
                normalized.append(
                    {
                        "id": str(item.get("id", f"scp-{idx + 1}")),
                        "name": str(item.get("name", item.get("id", f"scp-{idx + 1}"))),
                        "document": item["document"],
                    }
                )
            elif isinstance(item, dict) and "Statement" in item:
                normalized.append({"id": f"scp-{idx + 1}", "name": f"scp-{idx + 1}", "document": item})
    return normalized


def _all_statements(scps: list[dict[str, Any]]) -> list[tuple[str, dict[str, Any]]]:
    stmts: list[tuple[str, dict[str, Any]]] = []
    for scp in scps:
        doc = scp.get("document")
        if not isinstance(doc, dict):
            continue
        for st in _as_list(doc.get("Statement")):
            if isinstance(st, dict):
                stmts.append((scp["name"], st))
    return stmts


def resolve_effective_scps(org_config: dict[str, Any], target_id: str) -> list[dict[str, Any]]:
    """Resolve inherited SCPs from Root -> parent OUs -> target OU/Account."""
    scp_map = {s["id"]: s for s in _normalize_scps(org_config)}
    tree = org_config.get("organization", {})
    root_scps = list(tree.get("root_attached_scps", []))

    ous_by_id: dict[str, dict[str, Any]] = {}
    for ou in tree.get("ous", []):
        if "id" in ou:
            ous_by_id[str(ou["id"])] = ou

    accounts_by_id: dict[str, dict[str, Any]] = {}
    for acct in tree.get("accounts", []):
        if "id" in acct:
            accounts_by_id[str(acct["id"])] = acct

    chain_ids: list[str] = []
    # Walk upward from target to root
    cur_ou_id: str | None = None
    if target_id in accounts_by_id:
        acct = accounts_by_id[target_id]
        chain_ids = list(acct.get("attached_scps", []))
        cur_ou_id = acct.get("parent_ou")
    elif target_id in ous_by_id:
        cur_ou_id = target_id

    visited: set[str] = set()
    ou_chain: list[str] = []
    while cur_ou_id and cur_ou_id in ous_by_id and cur_ou_id not in visited:
        visited.add(cur_ou_id)
        ou = ous_by_id[cur_ou_id]
        ou_chain = list(ou.get("attached_scps", [])) + ou_chain
        cur_ou_id = ou.get("parent_ou")

    ordered_ids = root_scps + ou_chain + chain_ids
    seen: set[str] = set()
    resolved: list[dict[str, Any]] = []
    for sid in ordered_ids:
        if sid in scp_map and sid not in seen:
            seen.add(sid)
            resolved.append(scp_map[sid])
    return resolved


def _is_broad_break_glass_arn(arn: str) -> bool:
    s = arn.strip().lower()
    if s in ("*", "arn:aws:iam::*:*", "arn:aws:iam::*:root", "arn:aws:iam::*:role/*", "arn:aws:sts::*:assumed-role/*"):
        return True
    if s.endswith(":role/*") or s.endswith(":user/*") or s == "*:*":
        return True
    return False


def audit_aws_org(org_config: dict[str, Any]) -> list[Finding]:
    """Run all 20 deterministic AWS Organizations SCP/RCP rules (AWSSCP-001..020)."""
    findings: list[Finding] = []
    scps = _normalize_scps(org_config)
    stmts = _all_statements(scps)
    deny_stmts = [(name, st) for name, st in stmts if str(st.get("Effect", "")).lower() == "deny"]

    # ---- AWSSCP-001: Explicit Deny on root user API actions ----
    has_root_deny = False
    for _, st in deny_stmts:
        if _statement_denies_action(st, "iam:CreateAccessKey", allow_scoped_only=True) or _statement_denies_action(
            st, "*", allow_scoped_only=True
        ):
            for op, key, vals in _iter_condition_entries(st):
                if key.lower() == "aws:principalarn" and op.lower() in ("arnlike", "arnequals", "stringlike", "stringequals"):
                    if any(":root" in str(v).lower() for v in vals):
                        has_root_deny = True
                        break
        if has_root_deny:
            break
    if not has_root_deny:
        findings.append(
            _make_finding(
                "AWSSCP-001",
                "org:root-scp",
                "No SCP explicitly denies API actions performed by AWS account root users (aws:PrincipalArn :root).",
            )
        )

    # ---- AWSSCP-002: Missing organizations:LeaveOrganization Deny ----
    if not any(_statement_denies_action(st, "organizations:LeaveOrganization") for _, st in deny_stmts):
        findings.append(
            _make_finding(
                "AWSSCP-002",
                "org:leave-protection",
                "No SCP explicitly denies organizations:LeaveOrganization, allowing member accounts to detach and bypass all SCPs.",
            )
        )

    # ---- AWSSCP-003: CloudTrail tamper protection ----
    ct_required = ("cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail")
    ct_missing = [
        act for act in ct_required if not any(_statement_denies_action(st, act) for _, st in deny_stmts)
    ]
    if ct_missing:
        findings.append(
            _make_finding(
                "AWSSCP-003",
                "scp:cloudtrail",
                f"SCPs do not deny critical CloudTrail tamper actions: {', '.join(ct_missing)}.",
            )
        )

    # ---- AWSSCP-004: GuardDuty & Security Hub disablement protection ----
    gd_protected = any(
        _statement_denies_action(st, "guardduty:DeleteDetector")
        and _statement_denies_action(st, "guardduty:UpdateDetector")
        for _, st in deny_stmts
    ) or (
        any(_statement_denies_action(st, "guardduty:DeleteDetector") for _, st in deny_stmts)
        and any(_statement_denies_action(st, "guardduty:DisassociateFromMasterAccount") for _, st in deny_stmts)
    )
    sh_protected = any(_statement_denies_action(st, "securityhub:DisableSecurityHub") for _, st in deny_stmts)
    if not (gd_protected and sh_protected):
        missing_parts = []
        if not gd_protected:
            missing_parts.append("GuardDuty")
        if not sh_protected:
            missing_parts.append("Security Hub")
        findings.append(
            _make_finding(
                "AWSSCP-004",
                "scp:threat-detection",
                f"SCPs lack tamper/disablement protection for: {', '.join(missing_parts)}.",
            )
        )

    # ---- AWSSCP-005: AWS Config recorder tamper protection ----
    cfg_required = (
        "config:StopConfigurationRecorder",
        "config:DeleteConfigurationRecorder",
        "config:DeleteDeliveryChannel",
    )
    cfg_missing = [
        act for act in cfg_required if not any(_statement_denies_action(st, act) for _, st in deny_stmts)
    ]
    if cfg_missing:
        findings.append(
            _make_finding(
                "AWSSCP-005",
                "scp:aws-config",
                f"SCPs do not protect AWS Config from tampering; missing Deny for: {', '.join(cfg_missing)}.",
            )
        )

    # ---- AWSSCP-006: Approved AWS Region allow-list fence ----
    has_region_fence = False
    for _, st in deny_stmts:
        for op, key, vals in _iter_condition_entries(st):
            if key.lower() == "aws:requestedregion" and op.lower() in ("stringnotequals", "stringnotlike") and vals:
                has_region_fence = True
                break
        if has_region_fence:
            break
    if not has_region_fence:
        findings.append(
            _make_finding(
                "AWSSCP-006",
                "scp:region-fence",
                "No SCP enforces an approved AWS Region allow-list using StringNotEquals on aws:RequestedRegion.",
            )
        )

    # ---- AWSSCP-007: S3 Account Public Access Block protection ----
    has_s3_pab = any(
        _statement_denies_action(st, "s3:PutAccountPublicAccessBlock")
        or _statement_denies_action(st, "s3:DeleteAccountPublicAccessBlock")
        for _, st in deny_stmts
    )
    if not has_s3_pab:
        findings.append(
            _make_finding(
                "AWSSCP-007",
                "scp:s3-public-access-block",
                "No SCP protects S3 Account Public Access Block (s3:PutAccountPublicAccessBlock / DeleteAccountPublicAccessBlock).",
            )
        )

    # ---- AWSSCP-008: EBS default encryption enforcement ----
    has_ebs_guard = False
    for _, st in deny_stmts:
        if _statement_denies_action(st, "ec2:DisableEbsEncryptionByDefault"):
            has_ebs_guard = True
            break
        if _statement_denies_action(st, "ec2:CreateVolume"):
            for op, key, vals in _iter_condition_entries(st):
                if key.lower() == "ec2:encrypted" and any(str(v).lower() == "false" for v in vals):
                    has_ebs_guard = True
                    break
        if has_ebs_guard:
            break
    if not has_ebs_guard:
        findings.append(
            _make_finding(
                "AWSSCP-008",
                "scp:ebs-encryption",
                "No SCP enforces EBS default encryption or denies unencrypted ec2:CreateVolume.",
            )
        )

    # ---- AWSSCP-009: RDS/Aurora encryption-at-rest and public-accessibility deny ----
    has_rds_enc = False
    has_rds_nopub = False
    for _, st in deny_stmts:
        denies_rds_create = _statement_denies_action(st, "rds:CreateDBInstance") or _statement_denies_action(
            st, "rds:CreateDBCluster"
        )
        if denies_rds_create:
            for op, key, vals in _iter_condition_entries(st):
                k = key.lower()
                v_low = [str(v).lower() for v in vals]
                if k == "rds:storageencrypted" and (
                    ("false" in v_low and op.lower() in ("bool", "boolifexists", "stringequals"))
                    or ("true" in v_low and op.lower() in ("stringnotequals",))
                ):
                    has_rds_enc = True
                if k in ("rds:publiclyaccessible", "rds:publicaccess") and "true" in v_low:
                    has_rds_nopub = True
            # Also accept unconditional deny of publicly accessible via custom tag or condition check
        if _statement_denies_action(st, "rds:ModifyDBInstance"):
            for op, key, vals in _iter_condition_entries(st):
                if key.lower() in ("rds:publiclyaccessible", "rds:publicaccess") and any(
                    str(v).lower() == "true" for v in vals
                ):
                    has_rds_nopub = True
    if not (has_rds_enc and has_rds_nopub):
        missing = []
        if not has_rds_enc:
            missing.append("storage encryption enforcement")
        if not has_rds_nopub:
            missing.append("public accessibility deny")
        findings.append(
            _make_finding(
                "AWSSCP-009",
                "scp:rds-baseline",
                f"RDS/Aurora SCP baseline is missing: {', '.join(missing)}.",
            )
        )

    # ---- AWSSCP-010: RDS/Aurora cross-account snapshot sharing deny ----
    has_db_snap = any(_statement_denies_action(st, "rds:ModifyDBSnapshotAttribute") for _, st in deny_stmts)
    has_cluster_snap = any(
        _statement_denies_action(st, "rds:ModifyDBClusterSnapshotAttribute") for _, st in deny_stmts
    )
    if not (has_db_snap and has_cluster_snap):
        findings.append(
            _make_finding(
                "AWSSCP-010",
                "scp:rds-snapshot-sharing",
                "SCPs do not deny both rds:ModifyDBSnapshotAttribute and rds:ModifyDBClusterSnapshotAttribute.",
            )
        )

    # ---- AWSSCP-011: KMS key deletion/disablement protection ----
    kms_required = ("kms:ScheduleKeyDeletion", "kms:DisableKey")
    kms_missing = [
        act for act in kms_required if not any(_statement_denies_action(st, act) for _, st in deny_stmts)
    ]
    if kms_missing:
        findings.append(
            _make_finding(
                "AWSSCP-011",
                "scp:kms-protection",
                f"SCPs do not deny destructive KMS lifecycle actions: {', '.join(kms_missing)}.",
            )
        )

    # ---- AWSSCP-012: EC2 IMDSv2 enforcement ----
    has_imdsv2 = False
    for _, st in deny_stmts:
        if _statement_denies_action(st, "ec2:RunInstances"):
            for op, key, vals in _iter_condition_entries(st):
                if key.lower() == "ec2:metadatahttptokens" and op.lower() in (
                    "stringnotequals",
                    "stringnotequalsifexists",
                ) and any(str(v).lower() == "required" for v in vals):
                    has_imdsv2 = True
                    break
        if has_imdsv2:
            break
    if not has_imdsv2:
        findings.append(
            _make_finding(
                "AWSSCP-012",
                "scp:ec2-imdsv2",
                "No SCP denies ec2:RunInstances when ec2:MetadataHttpTokens is not 'required' (IMDSv2).",
            )
        )

    # ---- AWSSCP-013: IAM Access Analyzer / password policy tamper protection ----
    has_aa = any(_statement_denies_action(st, "access-analyzer:DeleteAnalyzer") for _, st in deny_stmts)
    has_pw_pol = any(
        _statement_denies_action(st, "iam:DeleteAccountPasswordPolicy")
        or _statement_denies_action(st, "iam:UpdateAccountPasswordPolicy")
        for _, st in deny_stmts
    )
    if not (has_aa and has_pw_pol):
        findings.append(
            _make_finding(
                "AWSSCP-013",
                "scp:iam-governance",
                f"SCPs lack tamper protection for IAM governance (AccessAnalyzer={has_aa}, PasswordPolicy={has_pw_pol}).",
            )
        )

    # ---- AWSSCP-014: SCP 5,120-byte minified limit or invalid Version/Statement ----
    for scp in scps:
        scp_name = scp["name"]
        doc = scp.get("document")
        if not isinstance(doc, dict):
            findings.append(
                _make_finding(
                    "AWSSCP-014",
                    f"scp:{scp_name}",
                    f"SCP '{scp_name}' document is not a valid JSON object.",
                )
            )
            continue
        size_bytes = minify_scp_bytes(doc)
        version = doc.get("Version")
        statements = _as_list(doc.get("Statement"))
        issues = []
        if size_bytes > MAX_SCP_BYTES:
            issues.append(f"minified size {size_bytes} bytes exceeds AWS {MAX_SCP_BYTES}-byte limit")
        if version != VALID_POLICY_VERSION:
            issues.append(f"invalid policy Version '{version}' (must be '{VALID_POLICY_VERSION}')")
        if not statements:
            issues.append("missing or empty Statement array")
        if issues:
            findings.append(
                _make_finding(
                    "AWSSCP-014",
                    f"scp:{scp_name}",
                    f"SCP '{scp_name}' failed AWS Organizations policy validation: {'; '.join(issues)}.",
                )
            )

    # ---- AWSSCP-015: 5-SCP attachment quota or FullAWSAccess detached without replacement ----
    scp_by_id = {s["id"]: s for s in scps}

    def _has_allow_scp(attached_ids: list[str]) -> bool:
        for sid in attached_ids:
            if sid in ("p-FullAWSAccess", "FullAWSAccess"):
                return True
            scp_obj = scp_by_id.get(sid)
            if scp_obj and isinstance(scp_obj.get("document"), dict):
                for st in _as_list(scp_obj["document"].get("Statement")):
                    if isinstance(st, dict) and str(st.get("Effect", "")).lower() == "allow":
                        return True
        return False

    org_tree = org_config.get("organization", {})
    if org_tree:
        targets: list[tuple[str, list[str], bool]] = []
        if "root_attached_scps" in org_tree:
            targets.append(("org:root", list(org_tree.get("root_attached_scps", [])), True))
        for ou in org_tree.get("ous", []):
            if "attached_scps" in ou:
                targets.append((f"ou:{ou.get('name', ou.get('id', 'unknown'))}", list(ou.get("attached_scps", [])), True))
        for acct in org_tree.get("accounts", []):
            if "attached_scps" in acct:
                targets.append(
                    (f"account:{acct.get('name', acct.get('id', 'unknown'))}", list(acct.get("attached_scps", [])), True)
                )

        for target_label, attached, check_allow in targets:
            if len(attached) > MAX_SCPS_PER_TARGET:
                findings.append(
                    _make_finding(
                        "AWSSCP-015",
                        target_label,
                        f"Target '{target_label}' attaches {len(attached)} SCPs, exceeding the AWS Organizations limit of {MAX_SCPS_PER_TARGET}.",
                    )
                )
            if check_allow and not _has_allow_scp(attached):
                findings.append(
                    _make_finding(
                        "AWSSCP-015",
                        target_label,
                        f"Target '{target_label}' detaches FullAWSAccess without an explicit Allow replacement policy, causing implicit deny-all lockout.",
                    )
                )

    # ---- AWSSCP-016: Overly broad Break-Glass exemption or missing MFA ----
    for scp_name, st in deny_stmts:
        has_bg_exemption = False
        broad_arns: list[str] = []
        has_mfa_guard = False
        for op, key, vals in _iter_condition_entries(st):
            kl = key.lower()
            opl = op.lower()
            if kl == "aws:principalarn" and opl in ("arnnotlike", "arnnotequals", "stringnotlike", "stringnotequals"):
                has_bg_exemption = True
                for v in vals:
                    if _is_broad_break_glass_arn(str(v)):
                        broad_arns.append(str(v))
            if kl == "aws:multifactorauthpresent" and any(str(v).lower() in ("true", "false") for v in vals):
                has_mfa_guard = True
        if broad_arns:
            findings.append(
                _make_finding(
                    "AWSSCP-016",
                    f"scp:{scp_name}",
                    f"SCP '{scp_name}' uses an overly broad Break-Glass principal exemption: {', '.join(broad_arns)}.",
                )
            )
        elif has_bg_exemption and org_config.get("require_mfa_on_scp_exemptions", False) and not has_mfa_guard:
            findings.append(
                _make_finding(
                    "AWSSCP-016",
                    f"scp:{scp_name}",
                    f"SCP '{scp_name}' exempts a principal ARN without enforcing aws:MultiFactorAuthPresent.",
                )
            )

    bg_cfg = org_config.get("break_glass")
    if isinstance(bg_cfg, dict):
        bg_arns = [str(a) for a in _as_list(bg_cfg.get("role_arns", bg_cfg.get("role_arn")))]
        mfa_req = bool(bg_cfg.get("mfa_required", False))
        for arn in bg_arns:
            if _is_broad_break_glass_arn(arn):
                findings.append(
                    _make_finding(
                        "AWSSCP-016",
                        f"break_glass:{arn}",
                        f"Break-Glass metadata configures overly broad wildcard ARN '{arn}'.",
                    )
                )
        if not mfa_req:
            findings.append(
                _make_finding(
                    "AWSSCP-016",
                    "break_glass:mfa",
                    "Break-Glass emergency role configuration does not require MFA (aws:MultiFactorAuthPresent).",
                )
            )

    # ---- AWSSCP-017: Missing RCP / aws:PrincipalOrgID data perimeter for S3/KMS/SQS ----
    rcps = org_config.get("rcps", [])
    covered_rcp_services: set[str] = set()
    for rcp in rcps:
        doc = rcp.get("document", rcp) if isinstance(rcp, dict) else {}
        for st in _as_list(doc.get("Statement")):
            if not isinstance(st, dict) or str(st.get("Effect", "")).lower() != "deny":
                continue
            has_org_cond = _has_condition_key(
                st,
                "aws:principalorgid",
                ("StringNotEquals", "StringNotEqualsIfExists"),
            )
            if not has_org_cond:
                continue
            for svc in ("s3", "kms", "sqs"):
                if _statement_denies_action(st, f"{svc}:GetObject") or _statement_denies_action(
                    st, f"{svc}:Decrypt"
                ) or _statement_denies_action(st, f"{svc}:ReceiveMessage"):
                    covered_rcp_services.add(svc)

    missing_rcp = sorted({"s3", "kms", "sqs"} - covered_rcp_services)
    if missing_rcp:
        findings.append(
            _make_finding(
                "AWSSCP-017",
                "org:rcp-data-perimeter",
                f"Resource Control Policy (RCP) aws:PrincipalOrgID data perimeter missing for service(s): {', '.join(missing_rcp)}.",
            )
        )

    # ---- AWSSCP-018: Workloads placed directly in Management Account ----
    mgmt = org_config.get("management_account", {})
    if isinstance(mgmt, dict):
        has_workloads = bool(
            mgmt.get("has_workloads", False)
            or mgmt.get("workload_services")
            or mgmt.get("rds_instances")
            or mgmt.get("ec2_instances")
        )
        if has_workloads:
            findings.append(
                _make_finding(
                    "AWSSCP-018",
                    f"management_account:{mgmt.get('account_id', 'root')}",
                    "Application or database workloads run directly inside the AWS Management Account, which cannot be restricted by SCPs.",
                )
            )

    # ---- AWSSCP-019: VPC Internet Gateway / unauthorized VPC peering / public subnet guardrail ----
    vpc_igw = any(
        _statement_denies_action(st, "ec2:AttachInternetGateway")
        or _statement_denies_action(st, "ec2:CreateInternetGateway")
        for _, st in deny_stmts
    )
    vpc_peering = any(
        _statement_denies_action(st, "ec2:CreateVpcPeeringConnection")
        or _statement_denies_action(st, "ec2:AcceptVpcPeeringConnection")
        for _, st in deny_stmts
    )
    if not (vpc_igw and vpc_peering):
        missing_vpc = []
        if not vpc_igw:
            missing_vpc.append("Internet Gateway creation/attachment")
        if not vpc_peering:
            missing_vpc.append("unauthorized VPC peering")
        findings.append(
            _make_finding(
                "AWSSCP-019",
                "scp:vpc-network-perimeter",
                f"SCPs lack network egress/ingress guardrails for: {', '.join(missing_vpc)}.",
            )
        )

    # ---- AWSSCP-020: IAM Permission Boundary enforcement on delegated role creation ----
    has_pb_guard = False
    for _, st in deny_stmts:
        if _statement_denies_action(st, "iam:CreateRole"):
            if _has_condition_key(
                st,
                "iam:permissionsboundary",
                ("StringNotLike", "StringNotEquals", "ArnNotLike", "ArnNotEquals", "Null"),
            ):
                has_pb_guard = True
                break
    if not has_pb_guard:
        findings.append(
            _make_finding(
                "AWSSCP-020",
                "scp:iam-permission-boundary",
                "No SCP enforces iam:PermissionsBoundary attachment when principals call iam:CreateRole.",
            )
        )

    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=f"{TOOL_NAME} ({TOOL_SKU}/{TOOL_ID}) - AWS Organizations SCP & RCP Auditor"
    )
    parser.add_argument("--input", required=True, help="Path to AWS Org/SCP JSON configuration")
    parser.add_argument("--json-out", help="Optional path to write JSON findings")
    args = parser.parse_args(argv)

    org_config = json.loads(Path(args.input).read_text(encoding="utf-8"))
    findings = audit_aws_org(org_config)
    payload = {
        "tool": TOOL_NAME,
        "sku": TOOL_SKU,
        "tool_id": TOOL_ID,
        "finding_count": len(findings),
        "findings": [f.to_dict() for f in findings],
    }
    output = json.dumps(payload, indent=2)
    if args.json_out:
        Path(args.json_out).write_text(output + "\n", encoding="utf-8")
    else:
        print(output)
    return 2 if any(f.severity in ("CRITICAL", "HIGH") for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
