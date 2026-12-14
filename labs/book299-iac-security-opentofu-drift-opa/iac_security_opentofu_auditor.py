#!/usr/bin/env python3
"""
Book299 Companion Module 1 -- Static OpenTofu / Terraform IaC Security, State & OPA Auditor.
18 deterministic audit rules (IAC001-IAC018), 0-100 readiness scorecard (A-F + CI release gate),
and OASIS SARIF 2.1.0 report exporter. Zero external dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str
    title: str
    message: str
    line: int
    remediation: str
    cwe: str = "CWE-1032"


RULES_META: dict[str, dict[str, str]] = {
    "IAC001": {
        "severity": "CRITICAL",
        "title": "Hardcoded Cloud Credentials or Static Secrets in HCL/tfstate Config",
        "cwe": "CWE-798",
        "remediation": "Remove literal AWS/GCP/Azure/token secrets; inject ephemeral OIDC or Vault/KMS references.",
    },
    "IAC002": {
        "severity": "CRITICAL",
        "title": "Unencrypted Remote State Backend or Local State in Production",
        "cwe": "CWE-311",
        "remediation": "Configure remote backend with encryption=true, KMS key ARN, and OpenTofu client-side state encryption.",
    },
    "IAC003": {
        "severity": "HIGH",
        "title": "Missing State Locking on Remote Backend",
        "cwe": "CWE-362",
        "remediation": "Enable state locking (use_lockfile=true, dynamodb_table, or PostgreSQL advisory lock).",
    },
    "IAC004": {
        "severity": "CRITICAL",
        "title": "Publicly Accessible Object Storage Bucket or ACL Enabled",
        "cwe": "CWE-284",
        "remediation": "Set public_access_block=true, block_public_acls=true, and restrict_public_buckets=true.",
    },
    "IAC005": {
        "severity": "CRITICAL",
        "title": "Overly Permissive Security Group Ingress (0.0.0.0/0 on Sensitive Port)",
        "cwe": "CWE-284",
        "remediation": "Restrict ingress CIDRs for SSH(22), RDP(3389), Postgres(5432), MySQL(3306), and Redis(6379) to private subnets.",
    },
    "IAC006": {
        "severity": "CRITICAL",
        "title": "Wildcard IAM Policy Action or Resource (*:* Admin Equivalent)",
        "cwe": "CWE-269",
        "remediation": "Scope IAM policy actions and resource ARNs to least-privilege prefixes; ban Action='*' with Resource='*'.",
    },
    "IAC007": {
        "severity": "HIGH",
        "title": "Unpinned OpenTofu Provider Version or Missing Dependency Lockfile",
        "cwe": "CWE-1104",
        "remediation": "Pin exact or pessimistic (~>) provider versions and enforce .terraform.lock.hcl verification in CI.",
    },
    "IAC008": {
        "severity": "HIGH",
        "title": "Mutable Git Branch or Unverified Remote Module Source",
        "cwe": "CWE-829",
        "remediation": "Pin remote Git modules to immutable 40-char commit SHA refs and allowlisted private registries.",
    },
    "IAC009": {
        "severity": "HIGH",
        "title": "Unencrypted Database, Block Volume, or KMS Key Rotation Disabled",
        "cwe": "CWE-311",
        "remediation": "Set storage_encrypted=true, kms_key_rotation=true, and enforce TLS 1.2/1.3 in transit.",
    },
    "IAC010": {
        "severity": "HIGH",
        "title": "Missing OpenTofu Client-Side State & Plan Encryption Block",
        "cwe": "CWE-311",
        "remediation": "Configure OpenTofu encryption { key_provider / method aes_gcm / state / plan } with enforce=true.",
    },
    "IAC011": {
        "severity": "CRITICAL",
        "title": "Unbounded Destructive Auto-Approve Without Saved Plan Gate",
        "cwe": "CWE-754",
        "remediation": "Ban tofu apply -auto-approve in CI; require saved encrypted plan file + OPA policy gate + human approval on destroy.",
    },
    "IAC012": {
        "severity": "HIGH",
        "title": "Missing OPA / Conftest Policy-as-Code Gate Before Apply",
        "cwe": "CWE-693",
        "remediation": "Enforce fail-closed OPA/Rego evaluation against tofu show -json tfplan before any state mutation.",
    },
    "IAC013": {
        "severity": "MEDIUM",
        "title": "Missing Scheduled Drift Detection & Alerting Cadence",
        "cwe": "CWE-693",
        "remediation": "Run scheduled read-only tofu plan -detailed-exitcode drift checks every <= 24 hours.",
    },
    "IAC014": {
        "severity": "HIGH",
        "title": "Sensitive Variable or Output Not Marked sensitive = true",
        "cwe": "CWE-532",
        "remediation": "Mark password, token, secret, and private_key variables and outputs with sensitive = true.",
    },
    "IAC015": {
        "severity": "MEDIUM",
        "title": "Missing Mandatory FinOps & Ownership Resource Tags",
        "cwe": "CWE-1059",
        "remediation": "Require default_tags covering owner, environment, cost_center, and data_classification.",
    },
    "IAC016": {
        "severity": "HIGH",
        "title": "Missing prevent_destroy Lifecycle Guard on Stateful Production Data Stores",
        "cwe": "CWE-754",
        "remediation": "Add lifecycle { prevent_destroy = true } on production RDS/Aurora, KMS keys, and S3 audit buckets.",
    },
    "IAC017": {
        "severity": "HIGH",
        "title": "IMDSv1 Allowed or Metadata Hop Limit Unbounded on Compute Instances",
        "cwe": "CWE-918",
        "remediation": "Enforce metadata_options { http_tokens = 'required', http_put_response_hop_limit = 1 }.",
    },
    "IAC018": {
        "severity": "MEDIUM",
        "title": "Audit Logging, VPC Flow Logs, or CloudTrail Multi-Region Disabled",
        "cwe": "CWE-778",
        "remediation": "Enable multi-region audit trails, VPC flow logs, and immutable WORM log retention >= 365 days.",
    },
}

SEVERITY_WEIGHTS = {"CRITICAL": 18, "HIGH": 10, "MEDIUM": 5, "LOW": 2}
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


def hardened_reference_config() -> str:
    """Return a clean, hardened 2027 OpenTofu + OPA reference configuration passing all 18 rules."""
    return """# Hardened 2027 OpenTofu + OPA Security Reference (Zero Findings)
terraform {
  required_version = ">= 1.9.0"
  backend "s3" {
    bucket         = "prod-tofu-state-vault"
    key            = "platform/core/terraform.tfstate"
    region         = "us-east-1"
    encrypt        = true
    kms_key_id     = "arn:aws:kms:us-east-1:111122223333:key/88aa1122-33bb-44cc-55dd-66ee77ff8899"
    use_lockfile   = true
    dynamodb_table = "prod-tofu-state-locks"
  }
  encryption {
    key_provider "aws_kms" "state_key" {
      kms_key_id = "arn:aws:kms:us-east-1:111122223333:key/88aa1122-33bb-44cc-55dd-66ee77ff8899"
    }
    method "aes_gcm" "state_method" {
      keys = key_provider.aws_kms.state_key
    }
    state {
      method   = method.aes_gcm.state_method
      enforced = true
    }
    plan {
      method   = method.aes_gcm.state_method
      enforced = true
    }
  }
  required_providers {
    aws = {
      source  = "registry.opentofu.org/hashicorp/aws"
      version = "~> 5.80.0"
    }
  }
  provider_lockfile_verified = true
}

provider "aws" {
  region = "us-east-1"
  default_tags {
    tags = {
      owner               = "platform-secops"
      environment         = "production"
      cost_center         = "CC-4100"
      data_classification = "confidential"
    }
  }
}

module "vpc_core" {
  source = "git::https://github.com/org-internal/tofu-vpc-core.git?ref=4b825dc642cb6eb9a060e54bf8d69288fbee4904"
}

resource "aws_s3_bucket_public_access_block" "audit" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_security_group" "app_tier" {
  ingress_cidr = "10.20.0.0/16"
  ingress_port = 443
}

resource "aws_iam_policy" "reader" {
  policy_action   = "s3:GetObject"
  policy_resource = "arn:aws:s3:::prod-tofu-state-vault/app/*"
}

resource "aws_db_instance" "orders" {
  storage_encrypted = true
  kms_key_rotation  = true
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_instance" "worker" {
  http_tokens                 = "required"
  http_put_response_hop_limit = 1
}

variable "db_master_password" {
  type      = string
  sensitive = true
}

pipeline_governance {
  saved_plan_required        = true
  auto_approve_disabled      = true
  opa_policy_gate            = "enforce"
  drift_detection_interval_h = 6
  audit_trail_multi_region   = true
  vpc_flow_logs_enabled      = true
  log_retention_days         = 365
}
"""


def _find_line(text: str, pattern: str, flags: int = re.IGNORECASE) -> int:
    m = re.search(pattern, text, flags)
    if not m:
        return 1
    return text.count("\n", 0, m.start()) + 1


def _add(findings: list[AuditFinding], rule_id: str, message: str, line: int) -> None:
    meta = RULES_META[rule_id]
    findings.append(
        AuditFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            title=meta["title"],
            message=message,
            line=max(1, line),
            remediation=meta["remediation"],
            cwe=meta["cwe"],
        )
    )


def audit_iac_config(config_text: str, source_path: str = "main.tf") -> list[AuditFinding]:
    """Run all 18 deterministic OpenTofu/Terraform/OPA security rules against HCL/governance text."""
    findings: list[AuditFinding] = []
    text = config_text or ""
    low = text.lower()

    # IAC001: Hardcoded secrets
    secret_patterns = [
        (r"AKIA[0-9A-Z]{16}", "Literal AWS Access Key ID (AKIA...) detected."),
        (r"aws_secret_access_key\s*=\s*[\"'][A-Za-z0-9/+=]{20,}[\"']", "Literal AWS Secret Access Key detected."),
        (r"(?:api_key|client_secret|db_password|private_token)\s*=\s*[\"'](?![\$\{])[^\"']{10,}[\"']", "Hardcoded literal credential assignment detected."),
        (r"ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{16,}", "Literal API/GitHub token detected in IaC manifest."),
    ]
    for pat, msg in secret_patterns:
        if re.search(pat, text):
            _add(findings, "IAC001", f"{source_path}: {msg}", _find_line(text, pat, 0))
            break

    # IAC002: Remote encrypted state backend
    if re.search(r'backend\s+"local"', low) or "backend " not in low:
        _add(findings, "IAC002", f"{source_path}: Production IaC uses local or missing remote backend.", _find_line(text, r"backend"))
    elif re.search(r"\bencrypt\s*=\s*false\b", low) or not re.search(r"\bencrypt\s*=\s*true\b", low):
        _add(findings, "IAC002", f"{source_path}: Remote state backend missing encrypt = true.", _find_line(text, r"backend"))

    # IAC003: State locking
    has_lock = bool(
        re.search(r"\buse_lockfile\s*=\s*true\b", low)
        or re.search(r"\bdynamodb_table\s*=\s*[\"'][^\"']+[\"']", low)
        or re.search(r"\bstate_locking\s*=\s*true\b", low)
    )
    if not has_lock or re.search(r"\buse_lockfile\s*=\s*false\b", low):
        _add(findings, "IAC003", f"{source_path}: Remote state locking is disabled or unconfigured.", _find_line(text, r"backend"))

    # IAC004: Public object storage bucket / ACL
    if re.search(r'\bacl\s*=\s*["\']public-read', low) or re.search(r"\bblock_public_acls\s*=\s*false\b", low) or re.search(r"\brestrict_public_buckets\s*=\s*false\b", low):
        _add(findings, "IAC004", f"{source_path}: Public bucket ACL or disabled public access block detected.", _find_line(text, r"public"))
    elif "block_public_acls" not in low or "restrict_public_buckets" not in low:
        _add(findings, "IAC004", f"{source_path}: Missing explicit S3/object storage public access block controls.", 1)

    # IAC005: Open security group ingress 0.0.0.0/0 or ::/0 on sensitive ports
    if re.search(r"(?:0\.0\.0\.0/0|::/0)", text):
        sensitive_port = re.search(r"\b(?:22|3389|5432|3306|6379|27017|0)\b", text)
        if sensitive_port or "ingress" in low:
            _add(findings, "IAC005", f"{source_path}: Unrestricted 0.0.0.0/0 or ::/0 ingress rule detected.", _find_line(text, r"0\.0\.0\.0/0|::/0"))

    # IAC006: Wildcard IAM policy (*:*)
    has_wild_act = bool(re.search(r'(?:policy_action|actions?)\s*=\s*\[?\s*["\']\*["\']', low))
    has_wild_res = bool(re.search(r'(?:policy_resource|resources?)\s*=\s*\[?\s*["\']\*["\']', low))
    if (has_wild_act and has_wild_res) or "administratoraccess" in low:
        _add(findings, "IAC006", f"{source_path}: Wildcard IAM policy (*/*) or AdministratorAccess grant detected.", _find_line(text, r"policy_action|administratoraccess"))

    # IAC007: Unpinned provider version or unverified lockfile
    if re.search(r'\bversion\s*=\s*["\']\s*(?:>=|>|\*|latest)', low) or "required_providers" not in low:
        _add(findings, "IAC007", f"{source_path}: Provider version is unpinned or missing required_providers constraint.", _find_line(text, r"required_providers|version"))
    elif re.search(r"\bprovider_lockfile_verified\s*=\s*false\b", low) or "provider_lockfile_verified" not in low:
        _add(findings, "IAC007", f"{source_path}: Dependency lockfile (.terraform.lock.hcl) verification not enforced.", _find_line(text, r"required_providers"))

    # IAC008: Mutable Git module ref
    if re.search(r"ref=(?:main|master|head|latest|develop)\b", low) or (
        re.search(r'source\s*=\s*["\']git::', low) and not re.search(r"ref=[0-9a-f]{40}\b", low)
    ):
        _add(findings, "IAC008", f"{source_path}: Remote Git module uses mutable branch/tag instead of 40-char commit SHA.", _find_line(text, r"source\s*="))

    # IAC009: Unencrypted DB/volume or KMS rotation disabled
    if re.search(r"\bstorage_encrypted\s*=\s*false\b", low) or re.search(r"\bkms_key_rotation\s*=\s*false\b", low):
        _add(findings, "IAC009", f"{source_path}: Database/storage encryption or KMS key rotation explicitly disabled.", _find_line(text, r"storage_encrypted|kms_key_rotation"))
    elif "storage_encrypted" not in low or "kms_key_rotation" not in low:
        _add(findings, "IAC009", f"{source_path}: Missing explicit storage_encrypted=true and kms_key_rotation=true controls.", 1)

    # IAC010: OpenTofu client-side state & plan encryption
    has_enc_block = "encryption {" in low and bool(re.search(r'method\s+"aes_gcm"', low)) and bool(re.search(r"\benforced\s*=\s*true\b", low))
    if not has_enc_block or re.search(r"\benforced\s*=\s*false\b", low):
        _add(findings, "IAC010", f"{source_path}: OpenTofu client-side state/plan encryption block missing or not enforced.", _find_line(text, r"encryption"))

    # IAC011: Auto-approve without saved plan
    if re.search(r"-auto-approve", low) or re.search(r"\bauto_approve_disabled\s*=\s*false\b", low) or re.search(r"\bsaved_plan_required\s*=\s*false\b", low):
        _add(findings, "IAC011", f"{source_path}: Unchecked auto-approve enabled or saved plan requirement bypassed.", _find_line(text, r"auto_approve|auto-approve|saved_plan"))
    elif "saved_plan_required" not in low or "auto_approve_disabled" not in low:
        _add(findings, "IAC011", f"{source_path}: Missing saved_plan_required=true and auto_approve_disabled=true pipeline guards.", 1)

    # IAC012: OPA / Conftest policy gate
    if re.search(r'\bopa_policy_gate\s*=\s*["\'](?:off|disabled|warn|advisory)["\']', low) or "opa_policy_gate" not in low:
        _add(findings, "IAC012", f"{source_path}: Fail-closed OPA/Rego policy gate is missing or set to advisory/off.", _find_line(text, r"opa_policy_gate"))

    # IAC013: Drift detection cadence
    m_drift = re.search(r"\bdrift_detection_interval_h\s*=\s*(\d+)", low)
    if not m_drift or int(m_drift.group(1)) <= 0 or int(m_drift.group(1)) > 24:
        _add(findings, "IAC013", f"{source_path}: Scheduled drift detection missing or interval exceeds 24 hours.", _find_line(text, r"drift_detection"))

    # IAC014: Sensitive variable/output marking
    if re.search(r'variable\s+"[^"]*(?:password|secret|token|key)[^"]*"', low):
        if re.search(r"\bsensitive\s*=\s*false\b", low) or not re.search(r"\bsensitive\s*=\s*true\b", low):
            _add(findings, "IAC014", f"{source_path}: Secret/password variable lacks sensitive = true protection.", _find_line(text, r"variable"))
    elif "sensitive = true" not in low:
        _add(findings, "IAC014", f"{source_path}: No sensitive=true variable protection declared for secrets.", 1)

    # IAC015: Mandatory FinOps & ownership tags
    req_tags = ("owner", "environment", "cost_center", "data_classification")
    missing_tags = [t for t in req_tags if not re.search(rf"\b{t}\s*=", low)]
    if missing_tags or "default_tags" not in low:
        _add(findings, "IAC015", f"{source_path}: Missing default_tags or mandatory keys: {', '.join(missing_tags) or 'default_tags'}.", _find_line(text, r"default_tags"))

    # IAC016: prevent_destroy on stateful stores
    if re.search(r"\bprevent_destroy\s*=\s*false\b", low) or "prevent_destroy" not in low:
        _add(findings, "IAC016", f"{source_path}: Stateful production storage/DB missing lifecycle prevent_destroy = true.", _find_line(text, r"prevent_destroy|lifecycle"))

    # IAC017: IMDSv2 & hop limit
    m_hop = re.search(r"\bhttp_put_response_hop_limit\s*=\s*(\d+)", low)
    if re.search(r'\bhttp_tokens\s*=\s*["\']optional["\']', low) or not re.search(r'\bhttp_tokens\s*=\s*["\']required["\']', low):
        _add(findings, "IAC017", f"{source_path}: IMDSv2 (http_tokens = 'required') is not enforced.", _find_line(text, r"http_tokens"))
    elif not m_hop or int(m_hop.group(1)) > 1:
        _add(findings, "IAC017", f"{source_path}: IMDS metadata hop limit must be <= 1 to stop container SSRF.", _find_line(text, r"http_put_response_hop_limit"))

    # IAC018: Audit trail, VPC flow logs & retention
    m_ret = re.search(r"\blog_retention_days\s*=\s*(\d+)", low)
    if (
        re.search(r"\baudit_trail_multi_region\s*=\s*false\b", low)
        or re.search(r"\bvpc_flow_logs_enabled\s*=\s*false\b", low)
        or "audit_trail_multi_region" not in low
        or "vpc_flow_logs_enabled" not in low
        or not m_ret
        or int(m_ret.group(1)) < 365
    ):
        _add(findings, "IAC018", f"{source_path}: Multi-region audit trail, VPC flow logs, or >=365d retention missing.", _find_line(text, r"audit_trail|log_retention"))

    return findings


def compute_readiness_score(findings: list[AuditFinding]) -> dict[str, Any]:
    """Compute 0-100 IaC security readiness score, letter grade, and fail-closed CI release gate."""
    deductions = sum(SEVERITY_WEIGHTS.get(f.severity, 5) for f in findings)
    score = max(0, 100 - deductions)
    by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1

    if score >= 95 and by_sev["CRITICAL"] == 0:
        grade = "A"
    elif score >= 85 and by_sev["CRITICAL"] == 0:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"

    release_blocked = by_sev["CRITICAL"] > 0 or by_sev["HIGH"] >= 3 or score < 80
    return {
        "score": score,
        "grade": grade,
        "total_findings": len(findings),
        "severity_counts": by_sev,
        "release_blocked": release_blocked,
    }


def export_sarif_210(findings: list[AuditFinding], artifact_uri: str = "main.tf") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON object."""
    rules_list = []
    for rid in sorted(RULES_META.keys()):
        meta = RULES_META[rid]
        rules_list.append(
            {
                "id": rid,
                "name": meta["title"],
                "shortDescription": {"text": meta["title"]},
                "help": {"text": meta["remediation"]},
                "properties": {"severity": meta["severity"], "cwe": meta["cwe"]},
            }
        )
    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": f.line},
                        }
                    }
                ],
                "properties": {"severity": f.severity, "cwe": f.cwe, "remediation": f.remediation},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Laabe-OpenTofu-IaC-Security-Auditor",
                        "version": "2.20.0",
                        "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        "rules": rules_list,
                    }
                },
                "results": results,
            }
        ],
    }
