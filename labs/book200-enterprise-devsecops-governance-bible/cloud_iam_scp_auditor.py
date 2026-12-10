"""Domain 1: Multi-Cloud IAM & Organizations SCP Governance Auditor.

Evaluates rules ENT-IAM-001 through ENT-IAM-010 across AWS Organizations SCPs,
IAM permissions boundaries, wildcard policies, cross-account trust policies,
OIDC federation claims, static access keys, break-glass emergency roles,
iam:PassRole privilege escalation chains, KMS key policies, and multi-region
CloudTrail tamper-proof logging.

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

DOMAIN_NAME = "cloud_iam_scp"

IAM_RULES: Tuple[RuleSpec, ...] = (
    RuleSpec(
        rule_id="ENT-IAM-001",
        domain=DOMAIN_NAME,
        title="AWS Organizations SCP Missing or Permitting Root Account Actions",
        severity="CRITICAL",
        description=(
            "Every member account OU must attach a Deny-Root Service Control Policy "
            "(SCP) blocking root user API actions and protecting security guardrails."
        ),
        remediation=(
            "Attach an AWS Organizations SCP at the Root/OU level that explicitly "
            "denies all actions when aws:PrincipalArn matches arn:aws:iam::*:root."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "CC6.3"),
            "ISO_27001_2022": ("A.5.15", "A.8.2"),
            "HIPAA": ("164.312(a)(1)",),
            "PCI_DSS_4_0": ("7.2.1", "8.2.2"),
            "EU_AI_Act": ("Art.9", "Art.15"),
        },
        cwe="CWE-269",
        tool_ref="LS-115",
    ),
    RuleSpec(
        rule_id="ENT-IAM-002",
        domain=DOMAIN_NAME,
        title="IAM Principal Missing Permissions Boundary",
        severity="HIGH",
        description=(
            "Delegated developer, CI/CD, and platform IAM roles must attach an "
            "explicit permissions boundary to cap maximum effective privileges."
        ),
        remediation=(
            "Attach a centrally managed PermissionsBoundary ARN to every delegated "
            "role and enforce iam:PermissionsBoundary condition on iam:CreateRole."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.2", "CC6.3"),
            "ISO_27001_2022": ("A.5.18", "A.8.2"),
            "HIPAA": ("164.308(a)(4)",),
            "PCI_DSS_4_0": ("7.2.2",),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-250",
        tool_ref="LS-115",
    ),
    RuleSpec(
        rule_id="ENT-IAM-003",
        domain=DOMAIN_NAME,
        title="Wildcard Administrative IAM Policy (*:* Action and Resource)",
        severity="CRITICAL",
        description=(
            "Inline or managed IAM policies granting Effect=Allow with Action='*' "
            "and Resource='*' violate least privilege and enable full account takeover."
        ),
        remediation=(
            "Replace wildcard Action/Resource statements with scoped service actions "
            "and explicit resource ARNs bounded by condition keys."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "CC6.3"),
            "ISO_27001_2022": ("A.5.15", "A.8.2"),
            "HIPAA": ("164.312(a)(1)",),
            "PCI_DSS_4_0": ("7.2.1", "7.2.2"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-732",
        tool_ref="LS-115",
    ),
    RuleSpec(
        rule_id="ENT-IAM-004",
        domain=DOMAIN_NAME,
        title="Cross-Account Trust Policy Missing sts:ExternalId Condition",
        severity="HIGH",
        description=(
            "Third-party and cross-account assume-role trust policies without "
            "sts:ExternalId are vulnerable to the confused deputy attack."
        ),
        remediation=(
            "Require StringEquals sts:ExternalId (and aws:PrincipalOrgID for internal "
            "accounts) in every cross-account sts:AssumeRole trust statement."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "CC9.2"),
            "ISO_27001_2022": ("A.5.19", "A.5.20"),
            "HIPAA": ("164.312(d)",),
            "PCI_DSS_4_0": ("12.8.2",),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-441",
        tool_ref="LS-115",
    ),
    RuleSpec(
        rule_id="ENT-IAM-005",
        domain=DOMAIN_NAME,
        title="OIDC Federation Trust Policy Uses Wildcard sub Claim",
        severity="CRITICAL",
        description=(
            "GitHub Actions, GitLab, or Kubernetes OIDC federation trust policies "
            "with unconstrained or wildcard sub claims allow unauthorized repositories "
            "or branches to assume cloud production roles."
        ),
        remediation=(
            "Pin the OIDC sub claim to exact org/repo and protected branch/environment "
            "(e.g., repo:org/repo:environment:prod) and validate aud == sts.amazonaws.com."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "CC8.1"),
            "ISO_27001_2022": ("A.8.5", "A.8.32"),
            "HIPAA": ("164.312(d)",),
            "PCI_DSS_4_0": ("6.4.1", "8.3.1"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-287",
        tool_ref="LS-115",
    ),
    RuleSpec(
        rule_id="ENT-IAM-006",
        domain=DOMAIN_NAME,
        title="Long-Lived Static IAM Access Key Exceeding 90 Days",
        severity="HIGH",
        description=(
            "Static IAM access keys older than 90 days or permanently active create "
            "unrevocable credential leakage risk across developer endpoints and CI."
        ),
        remediation=(
            "Decommission static IAM user keys in favor of IAM Identity Center / STS "
            "OIDC short-lived sessions; enforce automated 90-day rotation where required."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "CC6.6"),
            "ISO_27001_2022": ("A.5.17", "A.8.5"),
            "HIPAA": ("164.312(a)(2)(i)",),
            "PCI_DSS_4_0": ("8.3.9", "8.6.3"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-798",
        tool_ref="LS-115",
    ),
    RuleSpec(
        rule_id="ENT-IAM-007",
        domain=DOMAIN_NAME,
        title="Break-Glass Emergency Role Lacks MFA or Real-Time Audit Alerting",
        severity="HIGH",
        description=(
            "Break-glass emergency administrative roles must enforce hardware MFA, "
            "short session duration (<= 3600s), and instant SIEM/PagerDuty alerting."
        ),
        remediation=(
            "Require aws:MultiFactorAuthPresent=true, cap MaxSessionDuration to 3600s, "
            "and route AssumeRole events to an immutable real-time security alarm."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "CC7.2"),
            "ISO_27001_2022": ("A.8.2", "A.8.15"),
            "HIPAA": ("164.312(a)(2)(ii)",),
            "PCI_DSS_4_0": ("7.2.2", "8.4.2", "10.2.1"),
            "EU_AI_Act": ("Art.12", "Art.14"),
        },
        cwe="CWE-308",
        tool_ref="LS-115",
    ),
    RuleSpec(
        rule_id="ENT-IAM-008",
        domain=DOMAIN_NAME,
        title="Unconstrained iam:PassRole Privilege Escalation Chain",
        severity="CRITICAL",
        description=(
            "Granting iam:PassRole on Resource='*' without iam:PassedToService "
            "conditions enables lateral privilege escalation via compute/serverless services."
        ),
        remediation=(
            "Restrict iam:PassRole to explicit role ARNs and add a StringEquals "
            "iam:PassedToService condition matching the exact target AWS service."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.3",),
            "ISO_27001_2022": ("A.8.2",),
            "HIPAA": ("164.312(a)(1)",),
            "PCI_DSS_4_0": ("7.2.1", "7.2.2"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-269",
        tool_ref="LS-115",
    ),
    RuleSpec(
        rule_id="ENT-IAM-009",
        domain=DOMAIN_NAME,
        title="Overly Permissive KMS Key Policy (kms:* to Broad Principal)",
        severity="HIGH",
        description=(
            "KMS key policies granting kms:* to '*' or non-dedicated principals "
            "collapse separation of duties between key administrators and data users."
        ),
        remediation=(
            "Enforce separation of duties in KMS key policies: limit kms:PutKeyPolicy "
            "to dedicated key-admin roles and scope kms:Decrypt via kms:ViaService."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "CC6.7"),
            "ISO_27001_2022": ("A.8.24",),
            "HIPAA": ("164.312(a)(2)(iv)",),
            "PCI_DSS_4_0": ("3.6.1", "3.7.1"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-320",
        tool_ref="LS-115",
    ),
    RuleSpec(
        rule_id="ENT-IAM-010",
        domain=DOMAIN_NAME,
        title="Multi-Region CloudTrail Tamper-Proof Log File Validation Disabled",
        severity="CRITICAL",
        description=(
            "CloudTrail must run as a multi-region organization trail with log file "
            "integrity validation (SHA-256 digest chaining) and KMS encryption enabled."
        ),
        remediation=(
            "Enable an Organization multi-region CloudTrail with EnableLogFileValidation=true, "
            "KmsKeyId set, and S3 Object Lock in Compliance mode on the log archive bucket."
        ),
        frameworks={
            "SOC2_Type_II": ("CC7.2", "CC7.3"),
            "ISO_27001_2022": ("A.8.15",),
            "HIPAA": ("164.312(b)",),
            "PCI_DSS_4_0": ("10.2.1", "10.3.2", "10.3.4"),
            "EU_AI_Act": ("Art.12",),
        },
        cwe="CWE-778",
        tool_ref="LS-115",
    ),
)

_RULE_BY_ID: Dict[str, RuleSpec] = {r.rule_id: r for r in IAM_RULES}


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _statement_has_wildcard_action(actions: Any) -> bool:
    for act in _as_list(actions):
        if isinstance(act, str) and act.strip() in ("*", "*:*"):
            return True
    return False


def _statement_has_wildcard_resource(resources: Any) -> bool:
    for res in _as_list(resources):
        if isinstance(res, str) and res.strip() == "*":
            return True
    return False


def _action_matches_passrole(actions: Any) -> bool:
    for act in _as_list(actions):
        if not isinstance(act, str):
            continue
        low = act.strip().lower()
        if low in ("iam:passrole", "iam:*", "*", "*:*"):
            return True
    return False


def audit_cloud_iam_scp(config: Dict[str, Any], artifact_uri: str = "cloud_iam.json") -> DomainAuditResult:
    """Run all 10 Cloud IAM & SCP rules against a configuration dictionary."""
    data = extract_section(config, ("cloud_iam", "iam", "aws_iam", "domain1_iam"))
    findings: List[Finding] = []

    # ENT-IAM-001: AWS Organizations SCP missing or allowing root
    org = data.get("organizations", {})
    if isinstance(org, dict):
        scps = org.get("scps", [])
        scp_enabled = bool(org.get("scp_enabled", bool(scps)))
        root_denied = False
        if isinstance(scps, list):
            for scp in scps:
                if not isinstance(scp, dict):
                    continue
                if scp.get("denies_root_account") is True:
                    root_denied = True
                for stmt in _as_list(scp.get("Statement", scp.get("statements", []))):
                    if not isinstance(stmt, dict):
                        continue
                    if str(stmt.get("Effect", "")).lower() == "deny":
                        cond_str = str(stmt.get("Condition", ""))
                        if "root" in cond_str.lower() or stmt.get("deny_root") is True:
                            root_denied = True
        if not scp_enabled or not root_denied:
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-IAM-001"],
                    resource=str(org.get("org_id", "aws-organization")),
                    message="AWS Organizations SCP is missing or does not explicitly deny root account actions.",
                    artifact_uri=artifact_uri,
                    evidence={"scp_enabled": scp_enabled, "root_denied": root_denied, "scp_count": len(scps) if isinstance(scps, list) else 0},
                )
            )
    else:
        findings.append(
            make_finding(
                _RULE_BY_ID["ENT-IAM-001"],
                resource="aws-organization",
                message="Organizations SCP configuration block is missing or malformed.",
                artifact_uri=artifact_uri,
                evidence={"organizations_present": False},
            )
        )

    # ENT-IAM-002: Permissions boundaries on delegated roles
    roles = data.get("roles", [])
    if isinstance(roles, list):
        for role in roles:
            if not isinstance(role, dict):
                continue
            role_name = str(role.get("name", "unnamed-role"))
            requires_boundary = role.get("delegated", True)
            boundary_arn = role.get("permissions_boundary_arn") or role.get("permissions_boundary")
            if requires_boundary and not boundary_arn:
                findings.append(
                    make_finding(
                        _RULE_BY_ID["ENT-IAM-002"],
                        resource=f"iam:role/{role_name}",
                        message=f"IAM role '{role_name}' lacks an attached permissions boundary.",
                        artifact_uri=artifact_uri,
                        evidence={"role": role_name, "permissions_boundary_arn": boundary_arn},
                    )
                )

    # ENT-IAM-003 & ENT-IAM-008: Policies (*:* wildcard and unconstrained iam:PassRole)
    policies = data.get("policies", [])
    if isinstance(policies, list):
        for pol in policies:
            if not isinstance(pol, dict):
                continue
            pol_name = str(pol.get("name", "unnamed-policy"))
            stmts = _as_list(pol.get("Statement", pol.get("statements", [])))
            for idx, stmt in enumerate(stmts):
                if not isinstance(stmt, dict):
                    continue
                if str(stmt.get("Effect", "")).lower() != "allow":
                    continue
                actions = stmt.get("Action", stmt.get("actions", []))
                resources = stmt.get("Resource", stmt.get("resources", []))
                cond = stmt.get("Condition", stmt.get("condition", {})) or {}

                if _statement_has_wildcard_action(actions) and _statement_has_wildcard_resource(resources):
                    findings.append(
                        make_finding(
                            _RULE_BY_ID["ENT-IAM-003"],
                            resource=f"iam:policy/{pol_name}#stmt-{idx}",
                            message=f"Policy '{pol_name}' grants wildcard '*:*' on Resource='*'.",
                            artifact_uri=artifact_uri,
                            evidence={"policy": pol_name, "statement_index": idx, "actions": actions, "resources": resources},
                        )
                    )

                if _action_matches_passrole(actions):
                    has_service_cond = "iam:passedtoservice" in str(cond).lower()
                    if _statement_has_wildcard_resource(resources) and not has_service_cond:
                        findings.append(
                            make_finding(
                                _RULE_BY_ID["ENT-IAM-008"],
                                resource=f"iam:policy/{pol_name}#stmt-{idx}",
                                message=f"Policy '{pol_name}' permits unconstrained iam:PassRole on '*' without iam:PassedToService.",
                                artifact_uri=artifact_uri,
                                evidence={"policy": pol_name, "statement_index": idx, "has_passed_to_service": has_service_cond},
                            )
                        )

    # ENT-IAM-004: Cross-account trust missing ExternalId
    cross_trusts = data.get("cross_account_trusts", [])
    if isinstance(cross_trusts, list):
        for trust in cross_trusts:
            if not isinstance(trust, dict):
                continue
            role_name = str(trust.get("role_name", "cross-account-role"))
            is_external = bool(trust.get("is_third_party", True))
            ext_id = trust.get("external_id")
            has_org_id = bool(trust.get("principal_org_id"))
            if is_external and not ext_id:
                findings.append(
                    make_finding(
                        _RULE_BY_ID["ENT-IAM-004"],
                        resource=f"iam:trust/{role_name}",
                        message=f"Cross-account trust '{role_name}' is missing required sts:ExternalId condition.",
                        artifact_uri=artifact_uri,
                        evidence={"role_name": role_name, "external_id_present": False, "principal_org_id": has_org_id},
                    )
                )

    # ENT-IAM-005: OIDC federation sub wildcard
    oidc_trusts = data.get("oidc_trusts", [])
    if isinstance(oidc_trusts, list):
        for oidc in oidc_trusts:
            if not isinstance(oidc, dict):
                continue
            role_name = str(oidc.get("role_name", "oidc-role"))
            sub_claim = str(oidc.get("sub_claim", "")).strip()
            aud_claim = str(oidc.get("aud_claim", "")).strip()
            if (not sub_claim) or sub_claim == "*" or sub_claim.endswith(":*") or ":*:" in sub_claim or not aud_claim:
                findings.append(
                    make_finding(
                        _RULE_BY_ID["ENT-IAM-005"],
                        resource=f"iam:oidc/{role_name}",
                        message=f"OIDC trust '{role_name}' uses an overly broad or wildcard sub claim ('{sub_claim}') or missing aud.",
                        artifact_uri=artifact_uri,
                        evidence={"role_name": role_name, "sub_claim": sub_claim, "aud_claim": aud_claim},
                    )
                )

    # ENT-IAM-006: Long-lived static IAM access keys > 90 days
    access_keys = data.get("access_keys", [])
    if isinstance(access_keys, list):
        for key in access_keys:
            if not isinstance(key, dict):
                continue
            status = str(key.get("status", "Active")).lower()
            age_days = key.get("age_days", 0)
            user_name = str(key.get("user", "iam-user"))
            if status == "active" and isinstance(age_days, (int, float)) and age_days > 90:
                findings.append(
                    make_finding(
                        _RULE_BY_ID["ENT-IAM-006"],
                        resource=f"iam:user/{user_name}",
                        message=f"Active static IAM access key for '{user_name}' is {age_days} days old (limit: 90 days).",
                        artifact_uri=artifact_uri,
                        evidence={"user": user_name, "age_days": age_days, "status": status},
                    )
                )

    # ENT-IAM-007: Break-glass emergency role audit & MFA
    break_glass = data.get("break_glass_roles", [])
    if isinstance(break_glass, list):
        for bg in break_glass:
            if not isinstance(bg, dict):
                continue
            bg_name = str(bg.get("name", "break-glass-admin"))
            mfa_req = bool(bg.get("mfa_required", False))
            alerting = bool(bg.get("realtime_alerting_enabled", False))
            max_sec = bg.get("max_session_seconds", 43200)
            if (not mfa_req) or (not alerting) or (isinstance(max_sec, (int, float)) and max_sec > 3600):
                findings.append(
                    make_finding(
                        _RULE_BY_ID["ENT-IAM-007"],
                        resource=f"iam:break-glass/{bg_name}",
                        message=(
                            f"Break-glass role '{bg_name}' fails emergency governance "
                            f"(mfa={mfa_req}, alerting={alerting}, max_session={max_sec}s)."
                        ),
                        artifact_uri=artifact_uri,
                        evidence={"name": bg_name, "mfa_required": mfa_req, "realtime_alerting_enabled": alerting, "max_session_seconds": max_sec},
                    )
                )

    # ENT-IAM-009: Permissive KMS key policy
    kms_keys = data.get("kms_keys", [])
    if isinstance(kms_keys, list):
        for kms in kms_keys:
            if not isinstance(kms, dict):
                continue
            key_id = str(kms.get("key_id", "kms-key"))
            allows_wildcard = bool(kms.get("allows_kms_wildcard_principal", False))
            for stmt in _as_list(kms.get("policy_statements", [])):
                if not isinstance(stmt, dict):
                    continue
                if str(stmt.get("Effect", "")).lower() == "allow":
                    principal = str(stmt.get("Principal", ""))
                    actions = _as_list(stmt.get("Action", []))
                    if ("*" in principal) and any(str(a).lower() in ("kms:*", "*") for a in actions):
                        allows_wildcard = True
            if allows_wildcard:
                findings.append(
                    make_finding(
                        _RULE_BY_ID["ENT-IAM-009"],
                        resource=f"kms:key/{key_id}",
                        message=f"KMS key '{key_id}' grants kms:* to a wildcard or overly broad principal.",
                        artifact_uri=artifact_uri,
                        evidence={"key_id": key_id, "allows_kms_wildcard_principal": True},
                    )
                )

    # ENT-IAM-010: Multi-region CloudTrail tamper-proof validation
    trail = data.get("cloudtrail", {})
    if isinstance(trail, dict):
        is_multi = bool(trail.get("is_multi_region", False))
        log_val = bool(trail.get("log_file_validation_enabled", False))
        kms_enc = bool(trail.get("kms_encrypted", False))
        obj_lock = bool(trail.get("s3_object_lock_compliance", False))
        if not (is_multi and log_val and kms_enc and obj_lock):
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-IAM-010"],
                    resource=str(trail.get("name", "org-cloudtrail")),
                    message=(
                        "Multi-region tamper-proof CloudTrail requirement not met "
                        f"(multi_region={is_multi}, validation={log_val}, kms={kms_enc}, object_lock={obj_lock})."
                    ),
                    artifact_uri=artifact_uri,
                    evidence={
                        "is_multi_region": is_multi,
                        "log_file_validation_enabled": log_val,
                        "kms_encrypted": kms_enc,
                        "s3_object_lock_compliance": obj_lock,
                    },
                )
            )
    else:
        findings.append(
            make_finding(
                _RULE_BY_ID["ENT-IAM-010"],
                resource="org-cloudtrail",
                message="CloudTrail audit configuration block is missing.",
                artifact_uri=artifact_uri,
                evidence={"cloudtrail_present": False},
            )
        )

    return summarize_domain(DOMAIN_NAME, IAM_RULES, findings)


def get_rules() -> Sequence[RuleSpec]:
    return IAM_RULES


if __name__ == "__main__":
    sys.exit(
        run_domain_cli(
            audit_cloud_iam_scp,
            "Domain 1: Multi-Cloud IAM & Organizations SCP Governance Auditor (ENT-IAM-001..010)",
        )
    )
