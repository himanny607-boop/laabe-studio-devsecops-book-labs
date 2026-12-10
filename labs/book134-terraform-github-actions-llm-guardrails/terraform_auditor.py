#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Zero-Dependency Terraform HCL & Plan JSON Security & Blast-Radius Auditor.
Companion engine to LS-64 / tool_109 and Book134 DevSecOps Handbook.
Implements rules TF-001 through TF-020 using Python 3.11+ standard library only.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


SEVERITY_WEIGHT = {"CRITICAL": 10, "HIGH": 6, "MEDIUM": 3, "LOW": 1}

ADMIN_PORTS = {22, 3389, 5432, 3306, 6379, 27017, 9200, 2379}
STATEFUL_RESOURCE_TYPES = {
    "aws_db_instance",
    "aws_rds_cluster",
    "aws_s3_bucket",
    "aws_kms_key",
    "aws_dynamodb_table",
    "google_sql_database_instance",
    "azurerm_mssql_database",
}

SECRET_PATTERNS = [
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS Access Key ID"),
    (re.compile(r"\bASIA[0-9A-Z]{16}\b"), "AWS Temporary Access Key"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "PEM Private Key"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"), "GitHub Personal Access Token"),
    (re.compile(r'(?i)(?:password|secret_key|api_key|db_password)\s*=\s*"[^"$]{8,}"'), "Hardcoded Credential Literal"),
]

WEAK_TLS_POLICIES = {
    "ELBSecurityPolicy-2016-08",
    "ELBSecurityPolicy-TLS-1-0-2015-04",
    "ELBSecurityPolicy-TLS-1-1-2017-01",
    "TLSv1",
    "TLSv1.1",
}


@dataclass
class Finding:
    rule_id: str
    severity: str
    domain: str
    title: str
    message: str
    location: str
    remediation: str
    resource: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _extract_hcl_blocks(text: str) -> List[Tuple[str, str, str, int, str]]:
    """
    Lightweight brace-balanced HCL block extractor.
    Returns list of (block_kind, type_label, name_label, start_line, body).
    """
    blocks: List[Tuple[str, str, str, int, str]] = []
    header_re = re.compile(
        r'^\s*(resource|data|module|terraform|provider|variable|locals)\s*'
        r'(?:"([^"]+)")?\s*(?:"([^"]+)")?\s*\{',
        re.MULTILINE,
    )
    pos = 0
    n = len(text)
    while pos < n:
        m = header_re.search(text, pos)
        if not m:
            break
        kind = m.group(1)
        t_label = m.group(2) or ""
        n_label = m.group(3) or ""
        start_line = text[: m.start()].count("\n") + 1
        brace_depth = 1
        i = m.end()
        in_str = False
        esc = False
        while i < n and brace_depth > 0:
            ch = text[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "{":
                    brace_depth += 1
                elif ch == "}":
                    brace_depth -= 1
            i += 1
        body = text[m.end() : i - 1]
        blocks.append((kind, t_label, n_label, start_line, body))
        pos = i
    return blocks


def audit_hcl_text(text: str, source_name: str = "main.tf") -> List[Finding]:
    findings: List[Finding] = []
    blocks = _extract_hcl_blocks(text)

    # TF-011: Hardcoded secrets anywhere in HCL
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith("//"):
            continue
        for pat, desc in SECRET_PATTERNS:
            if pat.search(line):
                findings.append(
                    Finding(
                        rule_id="TF-011",
                        severity="CRITICAL",
                        domain="terraform",
                        title="Hardcoded Secret in Terraform Configuration",
                        message=f"Detected {desc} embedded directly in HCL source.",
                        location=f"{source_name}:{line_no}",
                        remediation="Inject credentials via dynamic OIDC, AWS Secrets Manager data sources, or ephemeral CI environment variables.",
                    )
                )
                break

    s3_buckets: Dict[str, int] = {}
    s3_pab_refs: set[str] = set()
    s3_enc_refs: set[str] = set()
    s3_ver_refs: set[str] = set()

    for kind, btype, bname, line_no, body in blocks:
        res_id = f"{btype}.{bname}" if bname else (btype or kind)
        loc = f"{source_name}:{line_no}"

        # TF-001 & TF-002: IAM policies
        if kind in ("resource", "data") and btype in (
            "aws_iam_policy",
            "aws_iam_role_policy",
            "aws_iam_policy_document",
            "aws_iam_user_policy",
        ):
            has_star_action = bool(re.search(r'"Action"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])|actions\s*=\s*\[\s*"\*"\s*\]', body))
            has_star_res = bool(re.search(r'"Resource"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])|resources\s*=\s*\[\s*"\*"\s*\]', body))
            if has_star_action and has_star_res:
                findings.append(
                    Finding(
                        rule_id="TF-001",
                        severity="CRITICAL",
                        domain="terraform",
                        title="IAM Wildcard Action and Resource",
                        message=f"IAM policy {res_id} grants unrestricted Action='*' on Resource='*'.",
                        location=loc,
                        remediation="Scope actions to explicit service API verbs and restrict resources to exact ARNs.",
                        resource=res_id,
                    )
                )
            if re.search(r"iam:PassRole|sts:AssumeRole|iam:AttachRolePolicy|iam:PutRolePolicy", body) and has_star_res:
                findings.append(
                    Finding(
                        rule_id="TF-002",
                        severity="HIGH",
                        domain="terraform",
                        title="IAM Privilege Escalation Surface on Wildcard Resource",
                        message=f"IAM policy {res_id} allows PassRole/AssumeRole/Policy mutation on Resource='*'.",
                        location=loc,
                        remediation="Constrain PassRole and AssumeRole targets to explicit approved role ARNs with iam:PassedToService condition.",
                        resource=res_id,
                    )
                )

        # S3 bucket tracking and TF-003/004/005
        if kind == "resource" and btype == "aws_s3_bucket":
            s3_buckets[bname] = line_no
            if re.search(r'acl\s*=\s*"public-read(?:-write)?"', body):
                findings.append(
                    Finding(
                        rule_id="TF-003",
                        severity="CRITICAL",
                        domain="terraform",
                        title="Public S3 Bucket ACL",
                        message=f"S3 bucket {res_id} specifies a public ACL.",
                        location=loc,
                        remediation="Remove public ACL and attach aws_s3_bucket_public_access_block with all four flags true.",
                        resource=res_id,
                    )
                )
            if "server_side_encryption_configuration" in body:
                s3_enc_refs.add(bname)
            if "versioning" in body and re.search(r"enabled\s*=\s*true", body):
                s3_ver_refs.add(bname)
        elif kind == "resource" and btype == "aws_s3_bucket_public_access_block":
            m_ref = re.search(r"aws_s3_bucket\.([A-Za-z0-9_-]+)\.id", body)
            if m_ref:
                if all(
                    re.search(rf"{flag}\s*=\s*true", body)
                    for flag in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
                ):
                    s3_pab_refs.add(m_ref.group(1))
        elif kind == "resource" and btype == "aws_s3_bucket_server_side_encryption_configuration":
            m_ref = re.search(r"aws_s3_bucket\.([A-Za-z0-9_-]+)\.id", body)
            if m_ref:
                s3_enc_refs.add(m_ref.group(1))
        elif kind == "resource" and btype == "aws_s3_bucket_versioning":
            m_ref = re.search(r"aws_s3_bucket\.([A-Za-z0-9_-]+)\.id", body)
            if m_ref and re.search(r'status\s*=\s*"Enabled"', body):
                s3_ver_refs.add(m_ref.group(1))

        # TF-006: Security group 0.0.0.0/0 on admin ports
        if kind == "resource" and btype in ("aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule"):
            if ("ingress" in body or btype != "aws_security_group") and re.search(r'"0\.0\.0\.0/0"|"::/0"', body):
                ports = [int(p) for p in re.findall(r"(?:from_port|to_port)\s*=\s*(-?\d+)", body)]
                exposed = False
                if not ports:
                    exposed = True
                elif 0 in ports or -1 in ports:
                    exposed = True
                else:
                    p_min, p_max = min(ports), max(ports)
                    if any(p_min <= ap <= p_max for ap in ADMIN_PORTS):
                        exposed = True
                if exposed:
                    findings.append(
                        Finding(
                            rule_id="TF-006",
                            severity="CRITICAL",
                            domain="terraform",
                            title="Unrestricted Public Ingress on Administrative Port",
                            message=f"Security group {res_id} exposes sensitive port(s) {ports} to 0.0.0.0/0 or ::/0.",
                            location=loc,
                            remediation="Restrict ingress CIDRs to corporate VPN, bastion security group IDs, or AWS SSM Session Manager.",
                            resource=res_id,
                        )
                    )

        # TF-007 & TF-008: RDS / EBS / EFS
        if kind == "resource" and btype in ("aws_db_instance", "aws_rds_cluster"):
            if re.search(r"publicly_accessible\s*=\s*true", body):
                findings.append(
                    Finding(
                        rule_id="TF-007",
                        severity="CRITICAL",
                        domain="terraform",
                        title="Publicly Accessible Relational Database",
                        message=f"Database {res_id} sets publicly_accessible = true.",
                        location=loc,
                        remediation="Set publicly_accessible = false and place DB instances in isolated private subnets.",
                        resource=res_id,
                    )
                )
            if not re.search(r"storage_encrypted\s*=\s*true", body):
                findings.append(
                    Finding(
                        rule_id="TF-008",
                        severity="HIGH",
                        domain="terraform",
                        title="Unencrypted Database Storage",
                        message=f"Database {res_id} does not enforce storage_encrypted = true.",
                        location=loc,
                        remediation="Enable storage_encrypted = true with a customer-managed KMS key.",
                        resource=res_id,
                    )
                )
        if kind == "resource" and btype in ("aws_ebs_volume", "aws_efs_file_system"):
            if not re.search(r"encrypted\s*=\s*true", body):
                findings.append(
                    Finding(
                        rule_id="TF-008",
                        severity="HIGH",
                        domain="terraform",
                        title="Unencrypted Block/File Storage",
                        message=f"Storage resource {res_id} omits encrypted = true.",
                        location=loc,
                        remediation="Set encrypted = true and attach a customer-managed KMS key ARN.",
                        resource=res_id,
                    )
                )

        # TF-009: EC2 IMDSv2 enforcement
        if kind == "resource" and btype in ("aws_instance", "aws_launch_template"):
            if not re.search(r'http_tokens\s*=\s*"required"', body):
                findings.append(
                    Finding(
                        rule_id="TF-009",
                        severity="HIGH",
                        domain="terraform",
                        title="EC2 IMDSv2 Not Enforced",
                        message=f"Compute resource {res_id} permits IMDSv1 metadata queries (missing http_tokens = 'required').",
                        location=loc,
                        remediation="Add metadata_options { http_tokens = \"required\"; http_put_response_hop_limit = 1 }.",
                        resource=res_id,
                    )
                )

        # TF-010: KMS key rotation
        if kind == "resource" and btype == "aws_kms_key":
            if not re.search(r"enable_key_rotation\s*=\s*true", body):
                findings.append(
                    Finding(
                        rule_id="TF-010",
                        severity="MEDIUM",
                        domain="terraform",
                        title="KMS Automatic Key Rotation Disabled",
                        message=f"KMS key {res_id} does not enable annual automatic key rotation.",
                        location=loc,
                        remediation="Set enable_key_rotation = true on symmetric customer-managed KMS keys.",
                        resource=res_id,
                    )
                )

        # TF-012: Remote state backend encryption
        if kind == "terraform":
            m_be = re.search(r'backend\s+"s3"\s*\{([^}]*)\}', body, re.DOTALL)
            if m_be:
                be_body = m_be.group(1)
                if not re.search(r"encrypt\s*=\s*true", be_body) or not re.search(r"dynamodb_table|use_lockfile", be_body):
                    findings.append(
                        Finding(
                            rule_id="TF-012",
                            severity="HIGH",
                            domain="terraform",
                            title="Insecure Terraform Remote State Backend",
                            message="S3 backend lacks encrypt = true or state locking (dynamodb_table / use_lockfile).",
                            location=loc,
                            remediation="Enable encrypt = true, kms_key_id, and state locking to prevent concurrent state corruption.",
                            resource="terraform.backend.s3",
                        )
                    )
            # TF-016: Unpinned provider version
            if "required_providers" in body:
                if re.search(r'version\s*=\s*"(?:>=|>|\*)"', body) or (
                    "source" in body and "version" not in body
                ):
                    findings.append(
                        Finding(
                            rule_id="TF-016",
                            severity="MEDIUM",
                            domain="terraform",
                            title="Unpinned Terraform Provider Version Constraint",
                            message="required_providers omits a strict pessimistic (~>) or exact (=) version constraint.",
                            location=loc,
                            remediation="Pin provider versions with '~> X.Y' and commit .terraform.lock.hcl.",
                            resource="terraform.required_providers",
                        )
                    )

        # TF-016: Unpinned Git module reference
        if kind == "module":
            m_src = re.search(r'source\s*=\s*"([^"]+)"', body)
            if m_src:
                src = m_src.group(1)
                if ("git::" in src or "github.com/" in src) and not re.search(r"\?ref=[0-9a-f]{40}\b", src):
                    findings.append(
                        Finding(
                            rule_id="TF-016",
                            severity="HIGH",
                            domain="terraform",
                            title="Unpinned Remote Git Terraform Module",
                            message=f"Module '{btype}' references mutable Git source '{src}' without a 40-char commit SHA.",
                            location=loc,
                            remediation="Pin remote module sources to an immutable 40-character Git commit hash (?ref=<sha>).",
                            resource=f"module.{btype}",
                        )
                    )

        # TF-013: CloudTrail log file validation
        if kind == "resource" and btype == "aws_cloudtrail":
            if not re.search(r"enable_log_file_validation\s*=\s*true", body):
                findings.append(
                    Finding(
                        rule_id="TF-013",
                        severity="MEDIUM",
                        domain="terraform",
                        title="CloudTrail Log File Integrity Validation Disabled",
                        message=f"CloudTrail {res_id} lacks enable_log_file_validation = true.",
                        location=loc,
                        remediation="Enable SHA-256 digest delivery via enable_log_file_validation = true.",
                        resource=res_id,
                    )
                )

        # TF-014: EKS public endpoint
        if kind == "resource" and btype == "aws_eks_cluster":
            if re.search(r"endpoint_public_access\s*=\s*true", body) and (
                '0.0.0.0/0' in body or "public_access_cidrs" not in body
            ):
                findings.append(
                    Finding(
                        rule_id="TF-014",
                        severity="HIGH",
                        domain="terraform",
                        title="EKS Control Plane Publicly Exposed to Internet",
                        message=f"EKS cluster {res_id} exposes Kubernetes API endpoint publicly without CIDR restrictions.",
                        location=loc,
                        remediation="Set endpoint_public_access = false or restrict public_access_cidrs to known bastion IPs.",
                        resource=res_id,
                    )
                )

        # TF-015: Plaintext secrets in Lambda/ECS environment blocks
        if kind == "resource" and btype in ("aws_lambda_function", "aws_ecs_task_definition"):
            if re.search(r'(?i)(?:API_KEY|DB_PASS|SECRET_TOKEN|PRIVATE_KEY)["\s:=]+["\'][^"\'$]{6,}["\']', body):
                findings.append(
                    Finding(
                        rule_id="TF-015",
                        severity="HIGH",
                        domain="terraform",
                        title="Plaintext Secret in Compute Environment Variables",
                        message=f"Resource {res_id} embeds a plaintext secret inside environment variables.",
                        location=loc,
                        remediation="Reference AWS Secrets Manager or SSM Parameter Store SecureString ARNs at runtime.",
                        resource=res_id,
                    )
                )

        # TF-018: Unrestricted Network ACL ingress/egress
        if kind == "resource" and btype in ("aws_network_acl_rule", "aws_network_acl"):
            if re.search(r'rule_action\s*=\s*"allow"', body) and re.search(r'cidr_block\s*=\s*"0\.0\.0\.0/0"', body) and re.search(r'protocol\s*=\s*"-1"', body):
                findings.append(
                    Finding(
                        rule_id="TF-018",
                        severity="MEDIUM",
                        domain="terraform",
                        title="Overly Broad Network ACL Rule",
                        message=f"Network ACL {res_id} allows all protocols (-1) from/to 0.0.0.0/0.",
                        location=loc,
                        remediation="Restrict subnet NACL rules to specific TCP/UDP ports and VPC CIDR ranges.",
                        resource=res_id,
                    )
                )

        # TF-019: Weak TLS policy on ALB/CloudFront
        if kind == "resource" and btype in ("aws_lb_listener", "aws_alb_listener", "aws_cloudfront_distribution"):
            for weak in WEAK_TLS_POLICIES:
                if weak in body:
                    findings.append(
                        Finding(
                            rule_id="TF-019",
                            severity="HIGH",
                            domain="terraform",
                            title="Deprecated TLS Security Policy",
                            message=f"Listener/CDN {res_id} configures legacy TLS policy '{weak}'.",
                            location=loc,
                            remediation="Upgrade to ELBSecurityPolicy-TLS13-1-2-2021-06 or TLSv1.2_2021 minimum.",
                            resource=res_id,
                        )
                    )
                    break

        # TF-017: Stateful resource missing prevent_destroy in HCL
        if kind == "resource" and btype in STATEFUL_RESOURCE_TYPES:
            if not re.search(r"prevent_destroy\s*=\s*true", body):
                findings.append(
                    Finding(
                        rule_id="TF-017",
                        severity="MEDIUM",
                        domain="terraform",
                        title="Stateful Resource Lacks prevent_destroy Guard",
                        message=f"Stateful resource {res_id} omits lifecycle {{ prevent_destroy = true }}.",
                        location=loc,
                        remediation="Add lifecycle { prevent_destroy = true } to block accidental destroy/replace operations.",
                        resource=res_id,
                    )
                )

    # Emit S3 bucket findings for missing companion resources
    for bname, line_no in s3_buckets.items():
        res_id = f"aws_s3_bucket.{bname}"
        loc = f"{source_name}:{line_no}"
        if bname not in s3_pab_refs:
            findings.append(
                Finding(
                    rule_id="TF-003",
                    severity="HIGH",
                    domain="terraform",
                    title="S3 Bucket Missing Public Access Block",
                    message=f"S3 bucket {res_id} has no complete aws_s3_bucket_public_access_block resource.",
                    location=loc,
                    remediation="Attach aws_s3_bucket_public_access_block with all four block flags set to true.",
                    resource=res_id,
                )
            )
        if bname not in s3_enc_refs:
            findings.append(
                Finding(
                    rule_id="TF-004",
                    severity="HIGH",
                    domain="terraform",
                    title="S3 Bucket Missing Server-Side Encryption",
                    message=f"S3 bucket {res_id} has no server-side encryption configuration.",
                    location=loc,
                    remediation="Attach aws_s3_bucket_server_side_encryption_configuration using aws:kms.",
                    resource=res_id,
                )
            )
        if bname not in s3_ver_refs:
            findings.append(
                Finding(
                    rule_id="TF-005",
                    severity="MEDIUM",
                    domain="terraform",
                    title="S3 Bucket Versioning Not Enabled",
                    message=f"S3 bucket {res_id} does not enable object versioning for ransomware recovery.",
                    location=loc,
                    remediation="Attach aws_s3_bucket_versioning with status = 'Enabled'.",
                    resource=res_id,
                )
            )

    return findings


def compute_blast_radius(plan: Dict[str, Any]) -> Dict[str, Any]:
    """Compute quantitative blast radius metrics from a Terraform `show -json` plan."""
    changes = plan.get("resource_changes", [])
    drifts = plan.get("resource_drift", [])
    creates = updates = deletes = replaces = 0
    stateful_destructive: List[str] = []
    modules_touched: set[str] = set()

    for rc in changes:
        addr = rc.get("address", "")
        rtype = rc.get("type", "")
        actions = rc.get("change", {}).get("actions", [])
        mod = addr.split(".resource")[0] if addr.startswith("module.") else "root"
        if actions != ["no-op"]:
            modules_touched.add(mod)
        if actions == ["create"]:
            creates += 1
        elif actions == ["update"]:
            updates += 1
        elif actions == ["delete"]:
            deletes += 1
            if rtype in STATEFUL_RESOURCE_TYPES:
                stateful_destructive.append(addr)
        elif "delete" in actions and "create" in actions:
            replaces += 1
            if rtype in STATEFUL_RESOURCE_TYPES:
                stateful_destructive.append(addr)

    score = creates * 1 + updates * 2 + deletes * 8 + replaces * 10 + len(stateful_destructive) * 25 + len(drifts) * 5
    risk_tier = "LOW"
    if score >= 50 or stateful_destructive:
        risk_tier = "CRITICAL"
    elif score >= 25:
        risk_tier = "HIGH"
    elif score >= 10:
        risk_tier = "MEDIUM"

    return {
        "creates": creates,
        "updates": updates,
        "deletes": deletes,
        "replaces": replaces,
        "drift_count": len(drifts),
        "stateful_destructive": stateful_destructive,
        "modules_touched": sorted(modules_touched),
        "blast_radius_score": score,
        "risk_tier": risk_tier,
    }


def audit_terraform_plan(plan: Dict[str, Any], source_name: str = "tfplan.json") -> Tuple[List[Finding], Dict[str, Any]]:
    findings: List[Finding] = []
    blast = compute_blast_radius(plan)

    # TF-017: Destructive plan action on stateful resources
    for addr in blast["stateful_destructive"]:
        findings.append(
            Finding(
                rule_id="TF-017",
                severity="CRITICAL",
                domain="terraform",
                title="Destructive Plan Action on Stateful Infrastructure",
                message=f"Plan schedules delete/replace on stateful resource '{addr}' (blast radius score={blast['blast_radius_score']}).",
                location=f"{source_name}:{addr}",
                remediation="Halt automated apply, verify snapshot backups, and require explicit change-control approval.",
                resource=addr,
            )
        )

    # TF-020: Out-of-band drift detection in resource_drift
    for d in plan.get("resource_drift", []):
        addr = d.get("address", "unknown")
        actions = d.get("change", {}).get("actions", [])
        if actions and actions != ["no-op"]:
            findings.append(
                Finding(
                    rule_id="TF-020",
                    severity="HIGH",
                    domain="terraform",
                    title="Out-of-Band Infrastructure Drift Detected",
                    message=f"Resource '{addr}' drifted outside Terraform state (actions={actions}).",
                    location=f"{source_name}:drift:{addr}",
                    remediation="Investigate CloudTrail for console/CLI mutations and reconcile state before applying.",
                    resource=addr,
                )
            )

    # Inspect planned values for IAM wildcards, public RDS, IMDSv1
    for rc in plan.get("resource_changes", []):
        addr = rc.get("address", "")
        rtype = rc.get("type", "")
        after = rc.get("change", {}).get("after") or {}
        if not isinstance(after, dict):
            continue
        if rtype in ("aws_db_instance", "aws_rds_cluster"):
            if after.get("publicly_accessible") is True:
                findings.append(
                    Finding(
                        rule_id="TF-007",
                        severity="CRITICAL",
                        domain="terraform",
                        title="Planned Public RDS Exposure",
                        message=f"Planned resource '{addr}' sets publicly_accessible=true.",
                        location=f"{source_name}:{addr}",
                        remediation="Set publicly_accessible=false prior to apply.",
                        resource=addr,
                    )
                )
            if after.get("storage_encrypted") is False:
                findings.append(
                    Finding(
                        rule_id="TF-008",
                        severity="HIGH",
                        domain="terraform",
                        title="Planned Unencrypted RDS Storage",
                        message=f"Planned resource '{addr}' sets storage_encrypted=false.",
                        location=f"{source_name}:{addr}",
                        remediation="Set storage_encrypted=true with a KMS key.",
                        resource=addr,
                    )
                )
        if rtype == "aws_iam_policy" and isinstance(after.get("policy"), str):
            try:
                doc = json.loads(after["policy"])
                for st in doc.get("Statement", []):
                    if st.get("Effect") == "Allow" and st.get("Action") in ("*", ["*"]) and st.get("Resource") in ("*", ["*"]):
                        findings.append(
                            Finding(
                                rule_id="TF-001",
                                severity="CRITICAL",
                                domain="terraform",
                                title="Planned Wildcard IAM Policy",
                                message=f"Planned IAM policy '{addr}' allows Action='*' on Resource='*'.",
                                location=f"{source_name}:{addr}",
                                remediation="Replace wildcard statements with least-privilege permissions.",
                                resource=addr,
                            )
                        )
            except json.JSONDecodeError:
                pass
        if rtype == "aws_instance":
            meta = after.get("metadata_options") or []
            tokens = meta[0].get("http_tokens") if (isinstance(meta, list) and meta and isinstance(meta[0], dict)) else None
            if tokens != "required":
                findings.append(
                    Finding(
                        rule_id="TF-009",
                        severity="HIGH",
                        domain="terraform",
                        title="Planned EC2 Instance Allows IMDSv1",
                        message=f"Planned EC2 instance '{addr}' does not enforce metadata_options.http_tokens='required'.",
                        location=f"{source_name}:{addr}",
                        remediation="Enforce IMDSv2 with http_tokens='required'.",
                        resource=addr,
                    )
                )

    return findings, blast


def audit_terraform_path(path: Path) -> Tuple[List[Finding], Dict[str, Any]]:
    if path.suffix == ".json":
        plan = json.loads(path.read_text(encoding="utf-8"))
        return audit_terraform_plan(plan, source_name=path.name)
    text = path.read_text(encoding="utf-8")
    return audit_hcl_text(text, source_name=path.name), {"risk_tier": "STATIC_HCL", "blast_radius_score": 0}
