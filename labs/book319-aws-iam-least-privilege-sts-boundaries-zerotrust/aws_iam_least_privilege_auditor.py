#!/usr/bin/env python3
"""
AWS IAM Least-Privilege, STS Boundaries & Zero-Trust Cloud Identity Auditor
Book 319 (Lab #112) — Laabe Studio Zero-Dependency Python 3.11+ Security Lab
18 Deterministic Audit Rules (IAM001-IAM018) + Native OASIS SARIF 2.1.0 Export.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Tuple

RULE_CATALOG: Dict[str, Dict[str, Any]] = {
    "IAM001": {
        "title": "Ban Wildcard Admin Actions or Unscoped Wildcard Resources",
        "severity": "critical",
        "weight": 12,
        "cwe": "CWE-269",
        "frameworks": ["SOC2-CC6.1", "ISO27001-A.8.2", "NIST-AC-6", "CIS-AWS-1.16"],
        "remediation": "Replace Action:'*' and Resource:'*' with explicit service actions and resource ARN prefixes.",
    },
    "IAM002": {
        "title": "Require IAM Permissions Boundaries on Delegated Roles",
        "severity": "high",
        "weight": 8,
        "cwe": "CWE-266",
        "frameworks": ["SOC2-CC6.3", "NIST-AC-6(1)", "ISO27001-A.5.15"],
        "remediation": "Attach an immutable IAM Permissions Boundary ARN to every delegated CI/CD and developer role.",
    },
    "IAM003": {
        "title": "Enforce AWS Organizations SCP Guardrails & Region Allowlist",
        "severity": "critical",
        "weight": 10,
        "cwe": "CWE-284",
        "frameworks": ["SOC2-CC6.1", "ISO27001-A.5.15", "NIST-CM-7"],
        "remediation": "Enable Organizations SCPs denying root usage, CloudTrail tampering, and unapproved AWS regions.",
    },
    "IAM004": {
        "title": "Eliminate Long-Lived Static IAM Access Keys",
        "severity": "critical",
        "weight": 10,
        "cwe": "CWE-798",
        "frameworks": ["SOC2-CC6.1", "PCI-DSS-8.6", "CIS-AWS-1.12"],
        "remediation": "Migrate workloads and humans to STS short-lived tokens, OIDC federation, and IAM Identity Center.",
    },
    "IAM005": {
        "title": "Bound STS AssumeRole Max Session Duration",
        "severity": "high",
        "weight": 6,
        "cwe": "CWE-613",
        "frameworks": ["SOC2-CC6.2", "NIST-AC-12", "ISO27001-A.8.5"],
        "remediation": "Set MaxSessionDuration <= 3600 seconds for standard roles and <= 900 seconds for break-glass roles.",
    },
    "IAM006": {
        "title": "Require Confused-Deputy Protection (ExternalId / SourceAccount / SourceArn)",
        "severity": "critical",
        "weight": 9,
        "cwe": "CWE-441",
        "frameworks": ["SOC2-CC6.1", "NIST-AC-3", "ISO27001-A.5.19"],
        "remediation": "Require sts:ExternalId and aws:SourceAccount/aws:SourceArn on all cross-account and service trusts.",
    },
    "IAM007": {
        "title": "Enforce Exact OIDC Federation Claims Without Wildcard Subjects",
        "severity": "critical",
        "weight": 9,
        "cwe": "CWE-287",
        "frameworks": ["SOC2-CC6.1", "NIST-IA-8", "SLSA-L3"],
        "remediation": "Pin aud=sts.amazonaws.com and exact repo/branch/environment sub claims in OIDC trust policies.",
    },
    "IAM008": {
        "title": "Scope iam:PassRole With Resource ARN and iam:PassedToService Condition",
        "severity": "critical",
        "weight": 9,
        "cwe": "CWE-269",
        "frameworks": ["SOC2-CC6.3", "NIST-AC-6(5)", "CIS-AWS-1.16"],
        "remediation": "Never grant iam:PassRole on Resource:'*'; restrict to explicit target role ARNs and iam:PassedToService.",
    },
    "IAM009": {
        "title": "Enforce ABAC Tenant Isolation With PrincipalTag/ResourceTag Parity",
        "severity": "high",
        "weight": 6,
        "cwe": "CWE-863",
        "frameworks": ["SOC2-CC6.3", "NIST-AC-3(7)", "ISO27001-A.5.15"],
        "remediation": "Require aws:PrincipalTag/TenantId == aws:ResourceTag/TenantId and deny untagged resource writes.",
    },
    "IAM010": {
        "title": "Require Hardware FIDO2 MFA on Root & Privileged Break-Glass Roles",
        "severity": "critical",
        "weight": 9,
        "cwe": "CWE-308",
        "frameworks": ["SOC2-CC6.1", "PCI-DSS-8.4", "CIS-AWS-1.5"],
        "remediation": "Enforce hardware FIDO2/WebAuthn MFA, delete root access keys, and require aws:MultiFactorAuthPresent.",
    },
    "IAM011": {
        "title": "Enforce EC2/EKS IMDSv2 With Hop Limit 1",
        "severity": "high",
        "weight": 6,
        "cwe": "CWE-918",
        "frameworks": ["SOC2-CC6.6", "NIST-SC-7", "CIS-AWS-5.6"],
        "remediation": "Require HttpTokens=required and HttpPutResponseHopLimit=1 to block SSRF credential theft.",
    },
    "IAM012": {
        "title": "Enforce AWS Data Perimeter (PrincipalOrgID & SourceVpce)",
        "severity": "high",
        "weight": 6,
        "cwe": "CWE-284",
        "frameworks": ["SOC2-CC6.6", "NIST-SC-7", "ISO27001-A.8.20"],
        "remediation": "Bind S3, KMS, and Secrets Manager resource policies to aws:PrincipalOrgID and aws:SourceVpce.",
    },
    "IAM013": {
        "title": "Prohibit Inline Policies and Direct User Policy Attachments",
        "severity": "medium",
        "weight": 4,
        "cwe": "CWE-732",
        "frameworks": ["CIS-AWS-1.15", "SOC2-CC6.3", "ISO27001-A.5.15"],
        "remediation": "Manage permissions strictly via IaC-versioned customer managed policies attached to IAM roles/groups.",
    },
    "IAM014": {
        "title": "Require Multi-Region CloudTrail With Log Validation, KMS & WORM Lock",
        "severity": "high",
        "weight": 6,
        "cwe": "CWE-778",
        "frameworks": ["SOC2-CC7.2", "ISO27001-A.8.15", "PCI-DSS-10.2"],
        "remediation": "Enable multi-region CloudTrail with digest validation, KMS encryption, and S3 Object Lock WORM >= 90d.",
    },
    "IAM015": {
        "title": "Require Continuous IAM Access Analyzer & Stale Permission Pruning",
        "severity": "medium",
        "weight": 4,
        "cwe": "CWE-272",
        "frameworks": ["SOC2-CC6.2", "NIST-AC-2(3)", "ISO27001-A.5.18"],
        "remediation": "Enable IAM Access Analyzer unused-access scans and prune stale roles/permissions within <= 30 days.",
    },
    "IAM016": {
        "title": "Zero Hardcoded AWS Access Keys or Secret Tokens in IaC Specs",
        "severity": "critical",
        "weight": 10,
        "cwe": "CWE-798",
        "frameworks": ["SOC2-CC6.1", "PCI-DSS-3.5", "OWASP-A07"],
        "remediation": "Remove all hardcoded AKIA/ASIA access keys and 40-char secrets; source credentials via STS/Vault.",
    },
    "IAM017": {
        "title": "Enforce Separation of Duties on KMS Key Policies",
        "severity": "high",
        "weight": 5,
        "cwe": "CWE-269",
        "frameworks": ["SOC2-CC6.1", "NIST-AC-5", "PCI-DSS-3.6"],
        "remediation": "Separate KMS Key Administrator (kms:PutKeyPolicy) principals from cryptographic usage (kms:Decrypt).",
    },
    "IAM018": {
        "title": "Require Fail-Closed IAM Policy Gate & HMAC-SHA256 Audit Ledger",
        "severity": "high",
        "weight": 6,
        "cwe": "CWE-636",
        "frameworks": ["SOC2-CC7.2", "NIST-AU-9", "DORA-Art11"],
        "remediation": "Configure fail_closed=True and seal every IAM/STS authorization decision into an HMAC-SHA256 ledger.",
    },
}

SECRET_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("aws_permanent_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("aws_temp_key", re.compile(r"\bASIA[0-9A-Z]{16}\b")),
    ("aws_secret_assign", re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{24,}['\"]?")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    title: str
    severity: str
    message: str
    location: str
    cwe: str
    remediation: str
    frameworks: List[str]


@dataclass(frozen=True)
class AuditReport:
    target: str
    score: int
    passed: bool
    fail_closed_triggered: bool
    rules_evaluated: int
    findings: List[AuditFinding]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "score": self.score,
            "passed": self.passed,
            "fail_closed_triggered": self.fail_closed_triggered,
            "rules_evaluated": self.rules_evaluated,
            "finding_count": len(self.findings),
            "findings": [asdict(f) for f in self.findings],
        }


def _add(findings: List[AuditFinding], rule_id: str, message: str, location: str) -> None:
    meta = RULE_CATALOG[rule_id]
    findings.append(
        AuditFinding(
            rule_id=rule_id,
            title=meta["title"],
            severity=meta["severity"],
            message=message,
            location=location,
            cwe=meta["cwe"],
            remediation=meta["remediation"],
            frameworks=list(meta["frameworks"]),
        )
    )


def _as_list(val: Any) -> List[Any]:
    if val is None:
        return []
    return val if isinstance(val, list) else [val]


def audit_aws_iam_config(config: Dict[str, Any], target: str = "aws-iam-stack.json", min_score: int = 80) -> AuditReport:
    findings: List[AuditFinding] = []
    roles = config.get("roles", [])
    policies = config.get("policies", [])
    org = config.get("organization", {})
    root_cfg = config.get("root_account", {})
    compute = config.get("compute", {})
    perimeter = config.get("data_perimeter", {})
    cloudtrail = config.get("cloudtrail", {})
    analyzer = config.get("access_analyzer", {})
    kms_keys = config.get("kms_keys", [])
    governance = config.get("governance", {})

    # IAM001: Wildcard actions/resources across policies & role policies
    all_statements: List[Tuple[str, Dict[str, Any]]] = []
    for p in policies:
        pname = p.get("name", "unnamed-policy")
        for idx, st in enumerate(p.get("statements", [])):
            all_statements.append((f"policies.{pname}.statements[{idx}]", st))
    for r in roles:
        rname = r.get("name", "unnamed-role")
        for idx, st in enumerate(r.get("statements", [])):
            all_statements.append((f"roles.{rname}.statements[{idx}]", st))

    for loc, st in all_statements:
        if str(st.get("Effect", "")).lower() != "allow":
            continue
        actions = [str(a) for a in _as_list(st.get("Action"))]
        resources = [str(res) for res in _as_list(st.get("Resource"))]
        cond = st.get("Condition") or {}
        if "*" in actions or any(a.endswith(":*") and "*" in resources and not cond for a in actions):
            _add(findings, "IAM001", f"Overly broad wildcard Allow detected (Action={actions}, Resource={resources}).", loc)
        elif "*" in resources and any(a.lower().startswith(("iam:", "kms:", "s3:put", "s3:delete", "sts:assume")) for a in actions):
            _add(findings, "IAM001", f"Sensitive action(s) {actions} granted on Resource:'*'.", loc)

    # IAM002: Permissions boundary required on delegated roles
    for r in roles:
        rname = r.get("name", "unnamed-role")
        if r.get("delegated", True):
            pb = str(r.get("permissions_boundary_arn", "")).strip()
            if not pb.startswith("arn:aws:iam::") or ":policy/" not in pb:
                _add(findings, "IAM002", f"Delegated role '{rname}' lacks valid permissions_boundary_arn.", f"roles.{rname}")

    # IAM003: Organization SCP guardrails
    scp_enabled = bool(org.get("scp_enabled", False))
    scp_deny_root = bool(org.get("scp_deny_root_actions", False))
    scp_protect_audit = bool(org.get("scp_protect_cloudtrail", False))
    allowed_regions = org.get("scp_allowed_regions", [])
    if not (scp_enabled and scp_deny_root and scp_protect_audit and isinstance(allowed_regions, list) and 1 <= len(allowed_regions) <= 6):
        _add(
            findings,
            "IAM003",
            "Organizations SCP guardrails incomplete (need scp_enabled, scp_deny_root_actions, scp_protect_cloudtrail, and bounded scp_allowed_regions).",
            "organization",
        )

    # IAM004: Zero long-lived static IAM access keys
    static_keys = int(config.get("static_access_keys_count", 0))
    if static_keys > 0 or not bool(config.get("identity_center_sso_enabled", False)):
        _add(
            findings,
            "IAM004",
            f"Static IAM access keys present ({static_keys}) or IAM Identity Center SSO disabled.",
            "static_access_keys_count",
        )

    # IAM005: Bounded STS session duration
    for r in roles:
        rname = r.get("name", "unnamed-role")
        max_dur = int(r.get("max_session_duration_seconds", 43200))
        is_bg = bool(r.get("break_glass", False))
        limit = 900 if is_bg else 3600
        if max_dur <= 0 or max_dur > limit:
            _add(
                findings,
                "IAM005",
                f"Role '{rname}' max_session_duration_seconds={max_dur} exceeds limit {limit}s.",
                f"roles.{rname}.max_session_duration_seconds",
            )

    # IAM006: Confused deputy protection on cross-account / service trusts
    for r in roles:
        rname = r.get("name", "unnamed-role")
        trust = r.get("trust_policy", {})
        if trust.get("cross_account", False):
            ext_id = str(trust.get("external_id", "")).strip()
            src_acct = str(trust.get("source_account", "")).strip()
            src_arn = str(trust.get("source_arn", "")).strip()
            if len(ext_id) < 16 or (not src_acct and not src_arn):
                _add(
                    findings,
                    "IAM006",
                    f"Cross-account role '{rname}' missing strong external_id (>=16 chars) and source_account/source_arn.",
                    f"roles.{rname}.trust_policy",
                )

    # IAM007: OIDC federation exact sub & aud checks
    for r in roles:
        rname = r.get("name", "unnamed-role")
        oidc = r.get("oidc_federation")
        if oidc:
            aud = str(oidc.get("aud", ""))
            sub = str(oidc.get("sub_pattern", ""))
            if aud != "sts.amazonaws.com" or not sub or "*" in sub:
                _add(
                    findings,
                    "IAM007",
                    f"Role '{rname}' OIDC trust has unsafe aud='{aud}' or wildcard sub_pattern='{sub}'.",
                    f"roles.{rname}.oidc_federation",
                )

    # IAM008: iam:PassRole scoping
    for loc, st in all_statements:
        if str(st.get("Effect", "")).lower() != "allow":
            continue
        actions = [str(a).lower() for a in _as_list(st.get("Action"))]
        if any(a in ("iam:passrole", "iam:*", "*") for a in actions):
            resources = [str(res) for res in _as_list(st.get("Resource"))]
            cond = st.get("Condition") or {}
            has_passed_to = False
            for op_map in cond.values():
                if isinstance(op_map, dict) and "iam:PassedToService" in op_map:
                    has_passed_to = True
            if "*" in resources or not has_passed_to:
                _add(
                    findings,
                    "IAM008",
                    "iam:PassRole allowed without explicit target role ARN and iam:PassedToService condition.",
                    loc,
                )

    # IAM009: ABAC tenant isolation
    abac = config.get("abac", {})
    if not (
        bool(abac.get("enforce_principal_resource_tenant_tag", False))
        and bool(abac.get("deny_untagged_resource_creation", False))
        and bool(abac.get("restrict_tag_mutation", False))
    ):
        _add(
            findings,
            "IAM009",
            "ABAC controls incomplete (require principal/resource TenantId match, deny untagged writes, restrict tag mutation).",
            "abac",
        )

    # IAM010: Hardware FIDO2 MFA on root & break-glass roles
    if not (
        bool(root_cfg.get("hardware_fido2_mfa", False))
        and int(root_cfg.get("root_access_keys", 1)) == 0
        and bool(root_cfg.get("break_glass_mfa_enforced", False))
    ):
        _add(
            findings,
            "IAM010",
            "Root hardware FIDO2 MFA, zero root access keys, or break-glass MFA enforcement missing.",
            "root_account",
        )

    # IAM011: IMDSv2 enforcement
    if not (
        str(compute.get("imds_http_tokens", "")).lower() == "required"
        and int(compute.get("imds_hop_limit", 2)) == 1
    ):
        _add(
            findings,
            "IAM011",
            "IMDSv2 not strictly enforced (require imds_http_tokens='required' and imds_hop_limit=1).",
            "compute",
        )

    # IAM012: Data Perimeter (PrincipalOrgID + SourceVpce)
    if not (
        str(perimeter.get("principal_org_id", "")).startswith("o-")
        and bool(perimeter.get("enforce_source_vpce", False))
        and bool(perimeter.get("enforce_resource_org_id", False))
    ):
        _add(
            findings,
            "IAM012",
            "AWS Data Perimeter missing valid principal_org_id ('o-...'), enforce_source_vpce, or enforce_resource_org_id.",
            "data_perimeter",
        )

    # IAM013: Ban inline policies & direct user policy attachments
    inline_cnt = int(config.get("inline_policies_count", 0))
    direct_user_pols = int(config.get("direct_user_policy_attachments", 0))
    if inline_cnt > 0 or direct_user_pols > 0:
        _add(
            findings,
            "IAM013",
            f"Found inline_policies_count={inline_cnt} or direct_user_policy_attachments={direct_user_pols}.",
            "inline_policies_count",
        )

    # IAM014: Multi-region CloudTrail + validation + KMS + WORM
    if not (
        bool(cloudtrail.get("multi_region", False))
        and bool(cloudtrail.get("log_file_validation", False))
        and bool(cloudtrail.get("kms_encrypted", False))
        and int(cloudtrail.get("worm_retention_days", 0)) >= 90
    ):
        _add(
            findings,
            "IAM014",
            "CloudTrail must be multi-region with log_file_validation, kms_encrypted, and WORM retention >= 90 days.",
            "cloudtrail",
        )

    # IAM015: IAM Access Analyzer & stale permission pruning
    if not (
        bool(analyzer.get("external_access_enabled", False))
        and bool(analyzer.get("unused_access_enabled", False))
        and int(analyzer.get("max_unused_permission_days", 999)) <= 30
    ):
        _add(
            findings,
            "IAM015",
            "IAM Access Analyzer external/unused scans missing or max_unused_permission_days > 30.",
            "access_analyzer",
        )

    # IAM016: Hardcoded AWS keys or PEM secrets anywhere in config JSON
    serialized = json.dumps(config, sort_keys=True)
    for pat_name, pat in SECRET_PATTERNS:
        if pat.search(serialized):
            _add(findings, "IAM016", f"Hardcoded credential pattern '{pat_name}' detected in configuration.", "config")
            break

    # IAM017: KMS separation of duties
    if not kms_keys:
        _add(findings, "IAM017", "No KMS key separation-of-duties descriptors provided.", "kms_keys")
    else:
        for idx, k in enumerate(kms_keys):
            admins = set(k.get("key_admins", []))
            users = set(k.get("key_users", []))
            if not admins or not users or bool(admins & users):
                _add(
                    findings,
                    "IAM017",
                    f"KMS key '{k.get('alias', idx)}' violates admin/usage separation of duties (overlap={sorted(admins & users)}).",
                    f"kms_keys[{idx}]",
                )

    # IAM018: Fail-closed gate & HMAC audit ledger
    if not (bool(governance.get("fail_closed", False)) and bool(governance.get("hmac_audit_ledger_enabled", False))):
        _add(
            findings,
            "IAM018",
            "Governance requires fail_closed=True and hmac_audit_ledger_enabled=True.",
            "governance",
        )

    # Deduplicate weight deduction per triggered rule_id
    triggered_rules = {f.rule_id for f in findings}
    penalty = sum(RULE_CATALOG[rid]["weight"] for rid in triggered_rules)
    score = max(0, 100 - penalty)
    has_critical = any(f.severity == "critical" for f in findings)
    fail_closed_triggered = has_critical or score < min_score
    passed = not fail_closed_triggered

    return AuditReport(
        target=target,
        score=score,
        passed=passed,
        fail_closed_triggered=fail_closed_triggered,
        rules_evaluated=len(RULE_CATALOG),
        findings=findings,
    )


def export_sarif_2_1_0(report: AuditReport) -> Dict[str, Any]:
    level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    rules_sarif = []
    for rid, meta in sorted(RULE_CATALOG.items()):
        rules_sarif.append(
            {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": meta["title"]},
                "help": {"text": meta["remediation"]},
                "defaultConfiguration": {"level": level_map.get(meta["severity"], "warning")},
                "properties": {
                    "cwe": meta["cwe"],
                    "severity": meta["severity"],
                    "frameworks": meta["frameworks"],
                },
            }
        )

    results = []
    for f in report.findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": level_map.get(f.severity, "warning"),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": report.target},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [{"fullyQualifiedName": f.location}],
                    }
                ],
                "properties": {"cwe": f.cwe, "remediation": f.remediation},
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeStudioAwsIamLeastPrivilegeAuditor",
                        "version": "2027.1.0",
                        "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        "rules": rules_sarif,
                    }
                },
                "results": results,
                "properties": {
                    "score": report.score,
                    "passed": report.passed,
                    "failClosedTriggered": report.fail_closed_triggered,
                    "rulesEvaluated": report.rules_evaluated,
                },
            }
        ],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="AWS IAM Least-Privilege & Zero-Trust Auditor (IAM001-IAM018)")
    parser.add_argument("config_file", help="Path to JSON IAM configuration snapshot")
    parser.add_argument("--sarif", help="Optional output path for OASIS SARIF 2.1.0 report")
    parser.add_argument("--min-score", type=int, default=80, help="Minimum passing score (default 80)")
    args = parser.parse_args(argv)

    with open(args.config_file, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    report = audit_aws_iam_config(cfg, target=args.config_file, min_score=args.min_score)
    if args.sarif:
        with open(args.sarif, "w", encoding="utf-8") as out:
            json.dump(export_sarif_2_1_0(report), out, indent=2)
    print(json.dumps(report.to_dict(), indent=2))
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
