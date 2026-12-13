#!/usr/bin/env python3
"""
Book284 Companion Lab -- Module 2: Multi-Cloud IAM Policy Evaluator (Explicit-Deny + Boundary + SCP),
Privilege-Escalation Graph Detector, OIDC Claim Validator & Activity-Based Rightsizer.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class PolicyStatement:
    sid: str
    effect: str  # "Allow" or "Deny"
    actions: tuple[str, ...]
    resources: tuple[str, ...]
    conditions: tuple[tuple[str, str], ...] = ()


def _matches_any(value: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatchcase(value, pat) for pat in patterns)


def _conditions_satisfied(conditions: tuple[tuple[str, str], ...], context: dict[str, str]) -> bool:
    for k, expected in conditions:
        actual = context.get(k)
        if actual is None or not fnmatch.fnmatchcase(actual, expected):
            return False
    return True


def _eval_statement_set(
    statements: list[PolicyStatement],
    action: str,
    resource: str,
    context: dict[str, str],
) -> tuple[bool, bool, str]:
    """Return (explicit_deny, explicit_allow, matched_sid)."""
    allow_sid = ""
    for st in statements:
        if _matches_any(action, st.actions) and _matches_any(resource, st.resources) and _conditions_satisfied(st.conditions, context):
            if st.effect == "Deny":
                return True, False, st.sid
            if st.effect == "Allow" and not allow_sid:
                allow_sid = st.sid
    return False, bool(allow_sid), allow_sid


def evaluate_effective_access(
    *,
    identity_statements: list[PolicyStatement],
    action: str,
    resource: str,
    context: dict[str, str] | None = None,
    permission_boundary: list[PolicyStatement] | None = None,
    org_scp: list[PolicyStatement] | None = None,
) -> dict[str, Any]:
    """Evaluate AWS/GCP/Azure style effective access: Explicit Deny > SCP > Boundary > Identity Allow > Implicit Deny."""
    ctx = context or {}

    if org_scp is not None:
        scp_deny, scp_allow, scp_sid = _eval_statement_set(org_scp, action, resource, ctx)
        if scp_deny:
            return {"allowed": False, "decision": "EXPLICIT_DENY_SCP", "matched_sid": scp_sid}
        if not scp_allow:
            return {"allowed": False, "decision": "IMPLICIT_DENY_SCP", "matched_sid": ""}

    if permission_boundary is not None:
        pb_deny, pb_allow, pb_sid = _eval_statement_set(permission_boundary, action, resource, ctx)
        if pb_deny:
            return {"allowed": False, "decision": "EXPLICIT_DENY_BOUNDARY", "matched_sid": pb_sid}
        if not pb_allow:
            return {"allowed": False, "decision": "IMPLICIT_DENY_BOUNDARY", "matched_sid": ""}

    id_deny, id_allow, id_sid = _eval_statement_set(identity_statements, action, resource, ctx)
    if id_deny:
        return {"allowed": False, "decision": "EXPLICIT_DENY_IDENTITY", "matched_sid": id_sid}
    if id_allow:
        return {"allowed": True, "decision": "ALLOW", "matched_sid": id_sid}
    return {"allowed": False, "decision": "IMPLICIT_DENY", "matched_sid": ""}


ESCALATION_SIGNATURES: list[tuple[str, set[str], str]] = [
    ("aws_passrole_lambda", {"iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"}, "CRITICAL"),
    ("aws_passrole_ec2", {"iam:PassRole", "ec2:RunInstances"}, "CRITICAL"),
    ("aws_policy_version_takeover", {"iam:CreatePolicyVersion"}, "CRITICAL"),
    ("aws_default_policy_rollback", {"iam:SetDefaultPolicyVersion"}, "HIGH"),
    ("aws_attach_user_policy", {"iam:AttachUserPolicy"}, "CRITICAL"),
    ("aws_attach_role_policy", {"iam:AttachRolePolicy"}, "CRITICAL"),
    ("aws_put_role_policy", {"iam:PutRolePolicy"}, "CRITICAL"),
    ("gcp_sa_token_impersonation", {"iam.serviceAccounts.getAccessToken"}, "HIGH"),
    ("gcp_sa_key_creation", {"iam.serviceAccountKeys.create"}, "CRITICAL"),
    ("azure_role_assignment_write", {"Microsoft.Authorization/roleAssignments/write"}, "CRITICAL"),
]


def detect_privilege_escalation_paths(granted_actions: set[str]) -> dict[str, Any]:
    """Identify known single-step and multi-action privilege escalation vectors across AWS, GCP, and Azure."""
    hits: list[dict[str, Any]] = []
    has_wildcard = "*" in granted_actions or "iam:*" in granted_actions
    for vector_id, required, sev in ESCALATION_SIGNATURES:
        matched = has_wildcard or all(
            any(fnmatch.fnmatchcase(req, g) for g in granted_actions)
            for req in required
        )
        if matched:
            hits.append({"vector": vector_id, "severity": sev, "required_actions": sorted(required)})
    return {
        "escalation_detected": bool(hits),
        "vector_count": len(hits),
        "vectors": hits,
    }


def validate_oidc_trust_claim(
    *,
    issuer: str,
    audience: str,
    sub_pattern: str,
    expected_org: str,
    expected_repo: str,
) -> dict[str, Any]:
    """Validate GitHub/GitLab OIDC Workload Identity trust policy claims against confused-deputy & wildcard abuse."""
    issues: list[str] = []
    if not issuer.startswith("https://"):
        issues.append("issuer_not_https")
    if not audience or audience == "*":
        issues.append("wildcard_or_empty_audience")
    if "*" in sub_pattern:
        issues.append("wildcard_in_sub_claim")
    expected_prefix = f"repo:{expected_org}/{expected_repo}:"
    if not sub_pattern.startswith(expected_prefix):
        issues.append("sub_not_pinned_to_repo")
    if not re.search(r":(?:ref:refs/heads/main|environment:[a-zA-Z0-9_-]+)$", sub_pattern):
        issues.append("sub_not_pinned_to_branch_or_environment")
    return {
        "valid": not issues,
        "issues": issues,
        "sub_pattern": sub_pattern,
    }


def rightsize_policy_from_activity(
    *,
    granted_actions: set[str],
    observed_actions: set[str],
    always_keep: set[str] | None = None,
) -> dict[str, Any]:
    """Compute minimal least-privilege action set and reduction ratio from observed CloudTrail/Audit logs."""
    keep = always_keep or set()
    recommended = sorted((granted_actions & observed_actions) | (granted_actions & keep))
    removed = sorted(granted_actions - set(recommended))
    reduction_pct = round((len(removed) / len(granted_actions)) * 100.0, 2) if granted_actions else 0.0
    return {
        "original_count": len(granted_actions),
        "recommended_count": len(recommended),
        "removed_count": len(removed),
        "reduction_pct": reduction_pct,
        "recommended_actions": recommended,
        "removed_actions": removed,
    }
