#!/usr/bin/env python3
"""Zero-Dependency Cloud IAM (AWS & GCP) Least-Privilege & Escalation Graph Auditor.

Companion reference implementation for Book121:
"Zero-Dependency SBOM (CycloneDX & SPDX) & Cloud IAM Least-Privilege Engineering Guide"
and LS-56 IAMLeastPriv Pro (https://laabe-studio.pages.dev/tools/).

Implements 20 deterministic rules (IAM-001 through IAM-020), exact AWS IAM policy
evaluation precedence (Explicit Deny > SCP > Permissions Boundary > Session/Identity Allow),
GCP IAM binding/custom-role inspection, and a Directed Privilege-Escalation Graph Engine
(BFS & Dijkstra shortest attack-path finder + cut-set remediation recommendations) using
only the Python 3.11+ standard library.
"""

from __future__ import annotations

import argparse
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from fnmatch import fnmatchcase
import heapq
import json
from pathlib import Path
import sys
from typing import Any


SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

IAM_RULE_METADATA: dict[str, dict[str, str]] = {
    "IAM-001": {
        "title": "AWS Full Wildcard Administrative Action",
        "severity": "CRITICAL",
        "description": "Policy allows '*' or '*:*' administrative actions.",
    },
    "IAM-002": {
        "title": "AWS Broad Service-Level Wildcard Action",
        "severity": "HIGH",
        "description": "Policy grants broad service wildcard such as iam:*, s3:*, kms:*, sts:*, ec2:*, or lambda:*.",
    },
    "IAM-003": {
        "title": "AWS Wildcard Resource Paired With Privileged Action",
        "severity": "HIGH",
        "description": "Sensitive write, IAM, KMS, or data-plane mutation action targets Resource '*'.",
    },
    "IAM-004": {
        "title": "AWS Public or Unscoped Trust Policy Principal",
        "severity": "CRITICAL",
        "description": "AssumeRole trust policy allows Principal '*' without aws:PrincipalOrgID or aws:SourceAccount.",
    },
    "IAM-005": {
        "title": "AWS Cross-Account Trust Policy Missing Confused-Deputy Guard",
        "severity": "HIGH",
        "description": "Cross-account AssumeRole trust omits sts:ExternalId, aws:SourceArn, and aws:SourceAccount.",
    },
    "IAM-006": {
        "title": "AWS Privileged Role or Action Missing MFA Enforcement",
        "severity": "HIGH",
        "description": "Human/privileged AssumeRole or sensitive IAM policy lacks aws:MultiFactorAuthPresent=true.",
    },
    "IAM-007": {
        "title": "AWS Public KMS Key or S3 Bucket Resource Policy",
        "severity": "CRITICAL",
        "description": "KMS or S3 resource policy exposes access to Principal '*' without org/account/VPC restriction.",
    },
    "IAM-008": {
        "title": "AWS Root Account Access Keys Active or MFA Disabled",
        "severity": "CRITICAL",
        "description": "Root account has active programmatic keys, disabled MFA, or recent programmatic use.",
    },
    "IAM-009": {
        "title": "AWS Long-Lived or Stale IAM User Access Key",
        "severity": "HIGH",
        "description": "Active static access key exceeds rotation threshold (default 90 days).",
    },
    "IAM-010": {
        "title": "AWS Over-Permissive Inline IAM Policy",
        "severity": "MEDIUM",
        "description": "Inline policy grants broad or administrative permissions instead of scoped managed policies.",
    },
    "IAM-011": {
        "title": "AWS Privileged Principal Missing Permissions Boundary",
        "severity": "HIGH",
        "description": "Principal with IAM/role-creation or privilege-delegation actions lacks a Permissions Boundary.",
    },
    "IAM-012": {
        "title": "AWS Organization SCP Missing Core Guardrail Denies",
        "severity": "HIGH",
        "description": "Active SCP omits explicit deny guardrails for CloudTrail tampering or org departure.",
    },
    "IAM-013": {
        "title": "Effective AWS Policy Evaluation Confirms Administrative Access",
        "severity": "CRITICAL",
        "description": "Full AWS evaluation (Deny > SCP > Boundary > Session > Identity) still permits dangerous action.",
    },
    "IAM-014": {
        "title": "AWS Privilege-Escalation Graph Path Discovered",
        "severity": "CRITICAL",
        "description": "Shortest-path graph search found a concrete AWS escalation chain to privileged control.",
    },
    "IAM-015": {
        "title": "GCP Basic/Primitive Role Bound (roles/owner or roles/editor)",
        "severity": "CRITICAL",
        "description": "GCP IAM binding assigns overly broad primitive role roles/owner or roles/editor.",
    },
    "IAM-016": {
        "title": "GCP Public IAM Binding (allUsers / allAuthenticatedUsers)",
        "severity": "CRITICAL",
        "description": "GCP resource exposes IAM role to allUsers or allAuthenticatedUsers.",
    },
    "IAM-017": {
        "title": "GCP Custom Role Contains High-Risk Escalation Permissions",
        "severity": "HIGH",
        "description": "Custom GCP role includes actAs, getAccessToken, signJwt, setIamPolicy, or role mutation.",
    },
    "IAM-018": {
        "title": "GCP Service Account Impersonation or Long-Lived JSON Key Risk",
        "severity": "HIGH",
        "description": "Broad ServiceAccountTokenCreator/User binding or user-managed SA key exceeds 90 days.",
    },
    "IAM-019": {
        "title": "GCP Privilege-Escalation Graph Path Discovered",
        "severity": "CRITICAL",
        "description": "Shortest-path graph search found a concrete GCP actAs/impersonation escalation path.",
    },
    "IAM-020": {
        "title": "Excessive Session Duration or Unconditioned Privileged Binding",
        "severity": "MEDIUM",
        "description": "AWS role MaxSessionDuration exceeds 3600s or privileged GCP binding lacks an IAM Condition.",
    },
}

BROAD_AWS_SERVICE_WILDCARDS = {
    "iam:*",
    "s3:*",
    "kms:*",
    "sts:*",
    "ec2:*",
    "lambda:*",
    "secretsmanager:*",
    "ssm:*",
    "organizations:*",
    "cloudtrail:*",
    "eks:*",
    "ecs:*",
}

SENSITIVE_AWS_ACTION_PREFIXES = (
    "iam:create",
    "iam:put",
    "iam:attach",
    "iam:update",
    "iam:passrole",
    "iam:add",
    "iam:set",
    "kms:decrypt",
    "kms:put",
    "kms:schedule",
    "s3:putbucketpolicy",
    "s3:delete",
    "secretsmanager:getsecretvalue",
    "ssm:getparameter",
    "lambda:createfunction",
    "lambda:updatefunctioncode",
    "ec2:runinstances",
    "sts:assumerole",
)

GCP_DANGEROUS_PERMISSIONS = {
    "iam.serviceAccounts.actAs",
    "iam.serviceAccounts.getAccessToken",
    "iam.serviceAccounts.signBlob",
    "iam.serviceAccounts.signJwt",
    "iam.serviceAccounts.implicitDelegation",
    "iam.roles.update",
    "resourcemanager.projects.setIamPolicy",
    "resourcemanager.folders.setIamPolicy",
    "resourcemanager.organizations.setIamPolicy",
    "cloudfunctions.functions.create",
    "cloudfunctions.functions.update",
    "deploymentmanager.deployments.create",
    "compute.instances.create",
    "run.services.create",
}

REQUIRED_SCP_GUARDRAIL_ACTIONS = (
    "cloudtrail:StopLogging",
    "cloudtrail:DeleteTrail",
    "organizations:LeaveOrganization",
)


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    if isinstance(val, list):
        return val
    return [val]


def aws_action_matches(pattern: str, action: str) -> bool:
    """Case-insensitive AWS IAM action wildcard matcher."""
    return fnmatchcase(action.lower(), pattern.lower())


def aws_resource_matches(pattern: str, resource: str) -> bool:
    """AWS ARN wildcard matcher."""
    if pattern == "*":
        return True
    return fnmatchcase(resource, pattern)


def _eval_condition_operator(op: str, key_val: Any, expected_vals: list[Any]) -> bool:
    op_clean = op.removesuffix("IfExists")
    if op_clean == "Null":
        want_null = str(expected_vals[0]).lower() == "true"
        return (key_val is None) == want_null

    if key_val is None:
        return op.endswith("IfExists")

    actuals = [str(v) for v in _as_list(key_val)]
    expecteds = [str(v) for v in expected_vals]

    if op_clean == "StringEquals":
        return any(a in expecteds for a in actuals)
    if op_clean == "StringEqualsIgnoreCase":
        low_exp = {e.lower() for e in expecteds}
        return any(a.lower() in low_exp for a in actuals)
    if op_clean == "StringNotEquals":
        return all(a not in expecteds for a in actuals)
    if op_clean == "StringLike":
        return any(fnmatchcase(a, e) for a in actuals for e in expecteds)
    if op_clean == "StringNotLike":
        return all(not fnmatchcase(a, e) for a in actuals for e in expecteds)
    if op_clean == "ArnLike":
        return any(fnmatchcase(a, e) for a in actuals for e in expecteds)
    if op_clean == "ArnEquals":
        return any(a in expecteds for a in actuals)
    if op_clean == "Bool":
        norm_act = {a.lower() for a in actuals}
        norm_exp = {e.lower() for e in expecteds}
        return bool(norm_act & norm_exp)
    if op_clean == "IpAddress":
        return any(a in expecteds or e == "0.0.0.0/0" for a in actuals for e in expecteds)
    return False


def conditions_match(condition_block: dict[str, Any] | None, context: dict[str, Any]) -> bool:
    """Evaluate AWS IAM Condition block (AND across operators and keys, OR across values)."""
    if not condition_block:
        return True
    ctx_lower = {k.lower(): v for k, v in context.items()}
    for op, kv_map in condition_block.items():
        if not isinstance(kv_map, dict):
            continue
        for key, raw_expected in kv_map.items():
            key_val = ctx_lower.get(key.lower())
            if not _eval_condition_operator(op, key_val, _as_list(raw_expected)):
                return False
    return True


def _statement_matches(
    stmt: dict[str, Any], action: str, resource: str, context: dict[str, Any]
) -> bool:
    actions = [str(a) for a in _as_list(stmt.get("Action"))]
    not_actions = [str(a) for a in _as_list(stmt.get("NotAction"))]
    if actions:
        act_hit = any(aws_action_matches(pat, action) for pat in actions)
    elif not_actions:
        act_hit = not any(aws_action_matches(pat, action) for pat in not_actions)
    else:
        act_hit = False
    if not act_hit:
        return False

    resources = [str(r) for r in _as_list(stmt.get("Resource"))]
    not_resources = [str(r) for r in _as_list(stmt.get("NotResource"))]
    if resources:
        res_hit = any(aws_resource_matches(pat, resource) for pat in resources)
    elif not_resources:
        res_hit = not any(aws_resource_matches(pat, resource) for pat in not_resources)
    else:
        res_hit = True
    if not res_hit:
        return False

    return conditions_match(stmt.get("Condition"), context)


@dataclass(frozen=True)
class EvaluationResult:
    decision: str  # "ALLOW", "EXPLICIT_DENY", "IMPLICIT_DENY"
    reason: str
    trace: tuple[str, ...]


class AWSPolicyEvaluator:
    """Deterministic AWS IAM Policy Evaluation Engine.

    Enforces exact AWS precedence:
      1. Explicit Deny in ANY applicable policy (SCP, Boundary, Session, Identity, Resource) -> DENY
      2. Organizations SCP (if present) MUST explicitly allow -> else IMPLICIT_DENY
      3. Permissions Boundary (if present) MUST explicitly allow -> else IMPLICIT_DENY
      4. Session Policy (if present) MUST explicitly allow -> else IMPLICIT_DENY
      5. Identity Policy OR Resource Policy MUST explicitly allow -> ALLOW, else IMPLICIT_DENY
    """

    @staticmethod
    def _eval_policy_set(
        policies: list[dict[str, Any]],
        action: str,
        resource: str,
        context: dict[str, Any],
    ) -> tuple[bool, bool]:
        """Return (explicit_deny, explicit_allow)."""
        denied = False
        allowed = False
        for pol in policies:
            for stmt in _as_list(pol.get("Statement")):
                if not isinstance(stmt, dict):
                    continue
                if _statement_matches(stmt, action, resource, context):
                    effect = str(stmt.get("Effect", "")).lower()
                    if effect == "deny":
                        denied = True
                    elif effect == "allow":
                        allowed = True
        return denied, allowed

    @classmethod
    def evaluate(
        cls,
        action: str,
        resource: str,
        identity_policies: list[dict[str, Any]],
        scps: list[dict[str, Any]] | None = None,
        permissions_boundary: dict[str, Any] | None = None,
        session_policies: list[dict[str, Any]] | None = None,
        resource_policies: list[dict[str, Any]] | None = None,
        context: dict[str, Any] | None = None,
    ) -> EvaluationResult:
        ctx = context or {}
        trace: list[str] = []

        scp_list = scps or []
        boundary_list = [permissions_boundary] if permissions_boundary else []
        sess_list = session_policies or []
        res_list = resource_policies or []

        # Step 1: Check Explicit Deny across ALL layers
        for layer_name, plist in (
            ("SCP", scp_list),
            ("PermissionsBoundary", boundary_list),
            ("SessionPolicy", sess_list),
            ("IdentityPolicy", identity_policies),
            ("ResourcePolicy", res_list),
        ):
            if not plist:
                continue
            denied, _ = cls._eval_policy_set(plist, action, resource, ctx)
            if denied:
                trace.append(f"{layer_name}:EXPLICIT_DENY")
                return EvaluationResult(
                    decision="EXPLICIT_DENY",
                    reason=f"Explicit Deny in {layer_name}",
                    trace=tuple(trace),
                )

        # Step 2: Organizations SCP intersection (every SCP layer attached must allow)
        if scp_list:
            for idx, scp in enumerate(scp_list):
                _, allowed = cls._eval_policy_set([scp], action, resource, ctx)
                if not allowed:
                    trace.append(f"SCP[{idx}]:IMPLICIT_DENY")
                    return EvaluationResult(
                        decision="IMPLICIT_DENY",
                        reason=f"Action not allowed by SCP[{idx}]",
                        trace=tuple(trace),
                    )
            trace.append("SCP:ALLOW")

        # Step 3: Permissions Boundary intersection
        if boundary_list:
            _, b_allow = cls._eval_policy_set(boundary_list, action, resource, ctx)
            if not b_allow:
                trace.append("PermissionsBoundary:IMPLICIT_DENY")
                return EvaluationResult(
                    decision="IMPLICIT_DENY",
                    reason="Action not permitted by Permissions Boundary",
                    trace=tuple(trace),
                )
            trace.append("PermissionsBoundary:ALLOW")

        # Step 4: Session Policy intersection
        if sess_list:
            _, s_allow = cls._eval_policy_set(sess_list, action, resource, ctx)
            if not s_allow:
                trace.append("SessionPolicy:IMPLICIT_DENY")
                return EvaluationResult(
                    decision="IMPLICIT_DENY",
                    reason="Action not permitted by Session Policy",
                    trace=tuple(trace),
                )
            trace.append("SessionPolicy:ALLOW")

        # Step 5: Identity or Resource policy Allow
        _, id_allow = cls._eval_policy_set(identity_policies, action, resource, ctx)
        _, res_allow = cls._eval_policy_set(res_list, action, resource, ctx)
        if id_allow or res_allow:
            src = "IdentityPolicy" if id_allow else "ResourcePolicy"
            trace.append(f"{src}:ALLOW")
            return EvaluationResult(
                decision="ALLOW",
                reason=f"Allowed by {src} within all guardrails",
                trace=tuple(trace),
            )

        trace.append("IdentityPolicy:IMPLICIT_DENY")
        return EvaluationResult(
            decision="IMPLICIT_DENY",
            reason="No matching Allow statement",
            trace=tuple(trace),
        )


# ---------------------------------------------------------------------------
# Directed Privilege-Escalation Graph Engine (BFS & Dijkstra Shortest-Path)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class EscalationEdge:
    source: str
    target: str
    technique: str
    cloud: str  # "AWS" or "GCP"
    cost: float = 1.0
    required_permissions: tuple[str, ...] = ()
    remediation: str = ""


@dataclass(frozen=True)
class EscalationPath:
    cloud: str
    start_principal: str
    target_principal: str
    total_cost: float
    hops: tuple[EscalationEdge, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "cloud": self.cloud,
            "start_principal": self.start_principal,
            "target_principal": self.target_principal,
            "hop_count": len(self.hops),
            "total_cost": self.total_cost,
            "chain": [
                {
                    "from": e.source,
                    "to": e.target,
                    "technique": e.technique,
                    "cost": e.cost,
                    "required_permissions": list(e.required_permissions),
                    "remediation": e.remediation,
                }
                for e in self.hops
            ],
        }


class PrivilegeEscalationGraph:
    """Directed graph modeling AWS and GCP IAM privilege-escalation paths."""

    def __init__(self) -> None:
        self.adj: dict[str, list[EscalationEdge]] = defaultdict(list)
        self.privileged_targets: set[str] = set()

    def add_edge(self, edge: EscalationEdge) -> None:
        self.adj[edge.source].append(edge)

    def mark_privileged(self, node: str) -> None:
        self.privileged_targets.add(node)

    def shortest_path_bfs(self, start: str, targets: set[str] | None = None) -> EscalationPath | None:
        """Unweighted minimum-hop shortest path via BFS."""
        goal_set = targets if targets is not None else self.privileged_targets
        if not goal_set or start not in self.adj:
            return None
        visited: set[str] = {start}
        queue: deque[tuple[str, list[EscalationEdge]]] = deque([(start, [])])
        while queue:
            curr, path = queue.popleft()
            for edge in sorted(self.adj.get(curr, []), key=lambda e: (e.target, e.technique)):
                nxt_path = path + [edge]
                if edge.target in goal_set and edge.target != start:
                    return EscalationPath(
                        cloud=edge.cloud,
                        start_principal=start,
                        target_principal=edge.target,
                        total_cost=sum(e.cost for e in nxt_path),
                        hops=tuple(nxt_path),
                    )
                if edge.target not in visited:
                    visited.add(edge.target)
                    queue.append((edge.target, nxt_path))
        return None

    def shortest_path_dijkstra(
        self, start: str, targets: set[str] | None = None
    ) -> EscalationPath | None:
        """Weighted minimum-cost shortest escalation path via Dijkstra."""
        goal_set = targets if targets is not None else self.privileged_targets
        if not goal_set or start not in self.adj:
            return None
        heap: list[tuple[float, int, str, list[EscalationEdge]]] = [(0.0, 0, start, [])]
        best_cost: dict[str, float] = {start: 0.0}
        tie = 0
        while heap:
            cost, _, curr, path = heapq.heappop(heap)
            if path and curr in goal_set and curr != start:
                return EscalationPath(
                    cloud=path[0].cloud,
                    start_principal=start,
                    target_principal=curr,
                    total_cost=round(cost, 4),
                    hops=tuple(path),
                )
            if cost > best_cost.get(curr, float("inf")):
                continue
            for edge in sorted(self.adj.get(curr, []), key=lambda e: (e.cost, e.target, e.technique)):
                new_cost = cost + edge.cost
                if new_cost < best_cost.get(edge.target, float("inf")):
                    best_cost[edge.target] = new_cost
                    tie += 1
                    heapq.heappush(heap, (new_cost, tie, edge.target, path + [edge]))
        return None

    def recommend_cut_set(self, paths: list[EscalationPath]) -> list[dict[str, Any]]:
        """Greedy hitting-set cut recommendation to sever all discovered paths with minimal changes."""
        if not paths:
            return []
        remaining = list(range(len(paths)))
        cuts: list[dict[str, Any]] = []
        while remaining:
            edge_cover: dict[tuple[str, str, str], list[int]] = defaultdict(list)
            edge_obj: dict[tuple[str, str, str], EscalationEdge] = {}
            for idx in remaining:
                for edge in paths[idx].hops:
                    key = (edge.source, edge.target, edge.technique)
                    if idx not in edge_cover[key]:
                        edge_cover[key].append(idx)
                        edge_obj[key] = edge
            best_key = max(
                sorted(edge_cover.keys()),
                key=lambda k: (len(edge_cover[k]), -edge_obj[k].cost),
            )
            chosen = edge_obj[best_key]
            covered = set(edge_cover[best_key])
            cuts.append(
                {
                    "source": chosen.source,
                    "target": chosen.target,
                    "technique": chosen.technique,
                    "paths_severed": len(covered),
                    "remediation": chosen.remediation,
                }
            )
            remaining = [i for i in remaining if i not in covered]
        return cuts


# ---------------------------------------------------------------------------
# IAM Findings & Comprehensive Auditor (IAM-001 through IAM-020)
# ---------------------------------------------------------------------------

@dataclass
class IAMFinding:
    rule_id: str
    severity: str
    cloud: str
    principal: str
    title: str
    message: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _iam_finding(
    rule_id: str,
    cloud: str,
    principal: str,
    message: str,
    evidence: dict[str, Any] | None = None,
) -> IAMFinding:
    meta = IAM_RULE_METADATA[rule_id]
    return IAMFinding(
        rule_id=rule_id,
        severity=meta["severity"],
        cloud=cloud,
        principal=principal,
        title=meta["title"],
        message=message,
        evidence=evidence or {},
    )


def _parse_iso_days_old(ts: str, reference_time: datetime) -> int | None:
    if not ts:
        return None
    try:
        cleaned = ts.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = reference_time - dt
        return max(0, delta.days)
    except ValueError:
        return None


def _principal_allows_action(
    principal_obj: dict[str, Any],
    action: str,
    resource: str,
    scps: list[dict[str, Any]],
) -> bool:
    policies = list(principal_obj.get("managed_policies") or []) + list(
        principal_obj.get("inline_policies") or []
    )
    boundary = principal_obj.get("permissions_boundary")
    res = AWSPolicyEvaluator.evaluate(
        action=action,
        resource=resource,
        identity_policies=policies,
        scps=scps,
        permissions_boundary=boundary,
    )
    return res.decision == "ALLOW"


def _has_condition_key(condition: dict[str, Any] | None, target_key: str) -> bool:
    if not isinstance(condition, dict):
        return False
    low = target_key.lower()
    for kv_map in condition.values():
        if isinstance(kv_map, dict):
            for k in kv_map:
                if k.lower() == low:
                    return True
    return False


def _audit_aws_section(
    aws_cfg: dict[str, Any],
    ref_time: datetime,
    key_max_age_days: int,
    findings: list[IAMFinding],
    graph: PrivilegeEscalationGraph,
) -> None:
    account_id = str(aws_cfg.get("account_id", "111122223333"))
    scps = list(aws_cfg.get("scps") or [])
    principals = list(aws_cfg.get("principals") or [])
    resource_policies = list(aws_cfg.get("resource_policies") or [])
    cred_report = list(aws_cfg.get("credential_report") or [])

    # IAM-012: Organization SCP guardrail completeness
    if scps:
        missing_guardrails: list[str] = []
        for req_action in REQUIRED_SCP_GUARDRAIL_ACTIONS:
            denied, _ = AWSPolicyEvaluator._eval_policy_set(scps, req_action, "*", {})
            if not denied:
                missing_guardrails.append(req_action)
        if missing_guardrails:
            findings.append(
                _iam_finding(
                    "IAM-012",
                    "AWS",
                    f"org-account:{account_id}",
                    f"Active SCPs do not explicitly deny core guardrail actions: {', '.join(missing_guardrails)}",
                    {"missing_guardrail_denies": missing_guardrails},
                )
            )

    # IAM-007: Public KMS Key or S3 Bucket resource policies
    for rp in resource_policies:
        res_arn = str(rp.get("resource_arn") or rp.get("name") or "<resource>")
        pol = rp.get("policy") if isinstance(rp.get("policy"), dict) else {}
        for stmt in _as_list(pol.get("Statement")):
            if not isinstance(stmt, dict) or str(stmt.get("Effect", "")).lower() != "allow":
                continue
            princ = stmt.get("Principal")
            is_public = princ == "*" or (
                isinstance(princ, dict)
                and any(v == "*" or (isinstance(v, list) and "*" in v) for v in princ.values())
            )
            cond = stmt.get("Condition")
            has_guard = (
                _has_condition_key(cond, "aws:PrincipalOrgID")
                or _has_condition_key(cond, "aws:SourceAccount")
                or _has_condition_key(cond, "aws:SourceArn")
                or _has_condition_key(cond, "aws:SourceVpce")
            )
            if is_public and not has_guard:
                findings.append(
                    _iam_finding(
                        "IAM-007",
                        "AWS",
                        res_arn,
                        f"Public resource policy on {res_arn} grants Principal '*' without org/account/VPC condition",
                        {"statement_sid": stmt.get("Sid", ""), "actions": _as_list(stmt.get("Action"))},
                    )
                )

    # IAM-008 & IAM-009: Credential Report (Root account & long-lived access keys)
    for row in cred_report:
        user = str(row.get("user", ""))
        if user in {"<root_account>", "root"}:
            issues: list[str] = []
            if row.get("access_key_1_active") or row.get("access_key_2_active"):
                issues.append("root access key active")
            if row.get("mfa_active") is False:
                issues.append("root MFA disabled")
            if issues:
                findings.append(
                    _iam_finding(
                        "IAM-008",
                        "AWS",
                        f"arn:aws:iam::{account_id}:root",
                        f"Root account security violation: {', '.join(issues)}",
                        {"issues": issues},
                    )
                )
        else:
            for key_idx in ("1", "2"):
                if row.get(f"access_key_{key_idx}_active"):
                    rotated = str(row.get(f"access_key_{key_idx}_last_rotated", ""))
                    age = _parse_iso_days_old(rotated, ref_time)
                    if age is not None and age > key_max_age_days:
                        findings.append(
                            _iam_finding(
                                "IAM-009",
                                "AWS",
                                f"arn:aws:iam::{account_id}:user/{user}",
                                f"Access key {key_idx} is {age} days old (threshold {key_max_age_days} days)",
                                {"key_index": key_idx, "age_days": age, "threshold": key_max_age_days},
                            )
                        )

    # Track high-privilege roles/targets for escalation graph
    admin_node = f"arn:aws:iam::{account_id}:privilege/AdminAccess"
    graph.mark_privileged(admin_node)
    roles_by_arn: dict[str, dict[str, Any]] = {}

    for p in principals:
        arn = str(p.get("arn") or p.get("name") or "<unknown-principal>")
        ptype = str(p.get("type", "role")).lower()
        if ptype == "role":
            roles_by_arn[arn] = p
        if p.get("is_privileged") or _principal_allows_action(p, "iam:AttachRolePolicy", "*", scps):
            graph.mark_privileged(arn)

    # Per-principal policy & hygiene checks (IAM-001..006, 010, 011, 013, 020)
    for p in principals:
        arn = str(p.get("arn") or p.get("name") or "<unknown-principal>")
        ptype = str(p.get("type", "role")).lower()
        managed = list(p.get("managed_policies") or [])
        inline = list(p.get("inline_policies") or [])
        all_policies = managed + inline
        trust = p.get("trust_policy") if isinstance(p.get("trust_policy"), dict) else None
        boundary = p.get("permissions_boundary")

        # IAM-020: Excessive MaxSessionDuration
        max_sess = p.get("max_session_duration")
        if isinstance(max_sess, (int, float)) and max_sess > 3600:
            findings.append(
                _iam_finding(
                    "IAM-020",
                    "AWS",
                    arn,
                    f"Role MaxSessionDuration is {int(max_sess)}s (recommended <= 3600s for least privilege)",
                    {"max_session_duration": int(max_sess)},
                )
            )

        # Inline policy audit (IAM-010)
        for inl in inline:
            for stmt in _as_list(inl.get("Statement")):
                if not isinstance(stmt, dict) or str(stmt.get("Effect", "")).lower() != "allow":
                    continue
                acts = [str(a).lower() for a in _as_list(stmt.get("Action"))]
                res_list = [str(r) for r in _as_list(stmt.get("Resource"))]
                if any(a in {"*", "*:*"} or a.endswith(":*") for a in acts) or "*" in res_list:
                    findings.append(
                        _iam_finding(
                            "IAM-010",
                            "AWS",
                            arn,
                            "Over-permissive inline policy attached directly to principal",
                            {"actions": acts, "resources": res_list},
                        )
                    )
                    break

        # Statement-level checks across managed + inline policies
        has_delegation_priv = False
        for pol in all_policies:
            for stmt in _as_list(pol.get("Statement")):
                if not isinstance(stmt, dict) or str(stmt.get("Effect", "")).lower() != "allow":
                    continue
                acts = [str(a) for a in _as_list(stmt.get("Action"))]
                acts_low = [a.lower() for a in acts]
                resources = [str(r) for r in _as_list(stmt.get("Resource"))]
                cond = stmt.get("Condition")

                # IAM-001: Full wildcard administrative action
                if any(a in {"*", "*:*"} for a in acts_low):
                    findings.append(
                        _iam_finding(
                            "IAM-001",
                            "AWS",
                            arn,
                            "Policy statement grants full wildcard administrative action ('*' or '*:*')",
                            {"actions": acts, "resources": resources},
                        )
                    )

                # IAM-002: Service-level wildcard
                broad_hits = sorted(a for a in acts_low if a in BROAD_AWS_SERVICE_WILDCARDS)
                if broad_hits:
                    findings.append(
                        _iam_finding(
                            "IAM-002",
                            "AWS",
                            arn,
                            f"Policy statement grants broad service wildcard(s): {', '.join(broad_hits)}",
                            {"actions": broad_hits},
                        )
                    )

                # IAM-003: Wildcard resource paired with sensitive action
                if "*" in resources:
                    sens_hits = [
                        a
                        for a in acts_low
                        if a in {"*", "*:*"}
                        or a in BROAD_AWS_SERVICE_WILDCARDS
                        or any(a.startswith(pref) for pref in SENSITIVE_AWS_ACTION_PREFIXES)
                    ]
                    if sens_hits:
                        findings.append(
                            _iam_finding(
                                "IAM-003",
                                "AWS",
                                arn,
                                f"Sensitive action(s) paired with wildcard Resource '*': {', '.join(sorted(set(sens_hits)))}",
                                {"actions": sorted(set(sens_hits)), "resource": "*"},
                            )
                        )

                # Track delegation privileges for IAM-011
                if any(
                    aws_action_matches(a, cand)
                    for a in acts_low
                    for cand in ("iam:CreateRole", "iam:PassRole", "iam:AttachRolePolicy", "iam:PutRolePolicy")
                ):
                    has_delegation_priv = True

                # IAM-006: Sensitive IAM mutations by human user without MFA condition
                if ptype == "user" and any(
                    aws_action_matches(a, "iam:CreateAccessKey") or aws_action_matches(a, "iam:AttachUserPolicy")
                    for a in acts_low
                ):
                    if not _has_condition_key(cond, "aws:MultiFactorAuthPresent"):
                        findings.append(
                            _iam_finding(
                                "IAM-006",
                                "AWS",
                                arn,
                                "Human IAM user granted privileged IAM mutation without aws:MultiFactorAuthPresent condition",
                                {"actions": acts},
                            )
                        )

        # IAM-011: Missing Permissions Boundary on delegation-capable principal
        if has_delegation_priv and not boundary:
            findings.append(
                _iam_finding(
                    "IAM-011",
                    "AWS",
                    arn,
                    "Principal with IAM creation/delegation permissions has no Permissions Boundary attached",
                )
            )

        # Trust Policy checks (IAM-004, IAM-005, IAM-006)
        if trust:
            for stmt in _as_list(trust.get("Statement")):
                if not isinstance(stmt, dict) or str(stmt.get("Effect", "")).lower() != "allow":
                    continue
                princ = stmt.get("Principal")
                cond = stmt.get("Condition")
                aws_princs: list[str] = []
                if princ == "*":
                    aws_princs = ["*"]
                elif isinstance(princ, dict):
                    aws_princs = [str(x) for x in _as_list(princ.get("AWS"))]
                    svc_princs = [str(x) for x in _as_list(princ.get("Service"))]
                else:
                    svc_princs = []

                if "*" in aws_princs and not (
                    _has_condition_key(cond, "aws:PrincipalOrgID")
                    or _has_condition_key(cond, "aws:SourceAccount")
                ):
                    findings.append(
                        _iam_finding(
                            "IAM-004",
                            "AWS",
                            arn,
                            "Trust policy allows Principal '*' without aws:PrincipalOrgID or aws:SourceAccount",
                            {"principal": princ},
                        )
                    )

                for ap in aws_princs:
                    if ap != "*" and f":{account_id}:" not in ap and "arn:aws:iam::" in ap:
                        has_cd_guard = (
                            _has_condition_key(cond, "sts:ExternalId")
                            or _has_condition_key(cond, "aws:SourceArn")
                            or _has_condition_key(cond, "aws:SourceAccount")
                        )
                        if not has_cd_guard:
                            findings.append(
                                _iam_finding(
                                    "IAM-005",
                                    "AWS",
                                    arn,
                                    f"Cross-account trust for {ap} omits sts:ExternalId, aws:SourceArn, and aws:SourceAccount",
                                    {"trusted_principal": ap},
                                )
                            )

                if p.get("human_assumable") and not _has_condition_key(
                    cond, "aws:MultiFactorAuthPresent"
                ):
                    findings.append(
                        _iam_finding(
                            "IAM-006",
                            "AWS",
                            arn,
                            "Human-assumable privileged role trust policy does not require aws:MultiFactorAuthPresent",
                        )
                    )

        # IAM-013: Effective Policy Evaluation check (Explicit Deny > SCP > Boundary > Session > Identity)
        if not p.get("breakglass_exempt", False):
            eff = AWSPolicyEvaluator.evaluate(
                action="iam:AttachRolePolicy",
                resource="*",
                identity_policies=all_policies,
                scps=scps,
                permissions_boundary=boundary,
                session_policies=p.get("session_policies"),
            )
            if eff.decision == "ALLOW":
                findings.append(
                    _iam_finding(
                        "IAM-013",
                        "AWS",
                        arn,
                        "Effective AWS policy evaluation (after SCP and Permissions Boundary) still ALLOWS iam:AttachRolePolicy on '*'",
                        {"decision": eff.decision, "trace": list(eff.trace)},
                    )
                )

        # Build Directed Privilege-Escalation Graph edges for this AWS principal
        if not p.get("is_privileged", False):
            # Direct self-escalation primitives
            if _principal_allows_action(p, "iam:CreatePolicyVersion", "*", scps):
                graph.add_edge(
                    EscalationEdge(
                        source=arn,
                        target=admin_node,
                        technique="AWS:CreatePolicyVersion",
                        cloud="AWS",
                        cost=1.0,
                        required_permissions=("iam:CreatePolicyVersion",),
                        remediation="Remove iam:CreatePolicyVersion or enforce a Permissions Boundary.",
                    )
                )
            if _principal_allows_action(p, "iam:AttachUserPolicy", "*", scps) or _principal_allows_action(
                p, "iam:AttachRolePolicy", "*", scps
            ):
                graph.add_edge(
                    EscalationEdge(
                        source=arn,
                        target=admin_node,
                        technique="AWS:AttachPolicyToAdmin",
                        cloud="AWS",
                        cost=1.0,
                        required_permissions=("iam:AttachUserPolicy|iam:AttachRolePolicy",),
                        remediation="Restrict policy attachment with iam:PolicyARN condition and Permissions Boundary.",
                    )
                )
            if _principal_allows_action(p, "iam:PutUserPolicy", "*", scps) or _principal_allows_action(
                p, "iam:PutRolePolicy", "*", scps
            ):
                graph.add_edge(
                    EscalationEdge(
                        source=arn,
                        target=admin_node,
                        technique="AWS:PutInlinePolicy",
                        cloud="AWS",
                        cost=1.2,
                        required_permissions=("iam:PutUserPolicy|iam:PutRolePolicy",),
                        remediation="Deny inline policy mutation via SCP and Permissions Boundary.",
                    )
                )

            # PassRole + Compute/Lambda execution edges to target roles
            can_lambda = _principal_allows_action(p, "lambda:CreateFunction", "*", scps) and (
                _principal_allows_action(p, "lambda:InvokeFunction", "*", scps)
                or _principal_allows_action(p, "lambda:CreateEventSourceMapping", "*", scps)
            )
            can_ec2 = _principal_allows_action(p, "ec2:RunInstances", "*", scps)

            for role_arn, role_obj in roles_by_arn.items():
                if role_arn == arn:
                    continue
                if can_lambda and _principal_allows_action(p, "iam:PassRole", role_arn, scps):
                    # Verify role trust permits lambda service if trust is provided
                    trust_str = json.dumps(role_obj.get("trust_policy") or {})
                    if not role_obj.get("trust_policy") or "lambda.amazonaws.com" in trust_str:
                        graph.add_edge(
                            EscalationEdge(
                                source=arn,
                                target=role_arn,
                                technique="AWS:PassRole+LambdaCreateFunction",
                                cloud="AWS",
                                cost=1.5,
                                required_permissions=("iam:PassRole", "lambda:CreateFunction"),
                                remediation=f"Scope iam:PassRole away from {role_arn} and require iam:PassedToService.",
                            )
                        )
                if can_ec2 and _principal_allows_action(p, "iam:PassRole", role_arn, scps):
                    trust_str = json.dumps(role_obj.get("trust_policy") or {})
                    if not role_obj.get("trust_policy") or "ec2.amazonaws.com" in trust_str:
                        graph.add_edge(
                            EscalationEdge(
                                source=arn,
                                target=role_arn,
                                technique="AWS:PassRole+EC2RunInstances",
                                cloud="AWS",
                                cost=1.8,
                                required_permissions=("iam:PassRole", "ec2:RunInstances"),
                                remediation=f"Scope iam:PassRole away from {role_arn} and restrict EC2 instance profiles.",
                            )
                        )
                # sts:AssumeRole chain edges
                if _principal_allows_action(p, "sts:AssumeRole", role_arn, scps):
                    trust_pol = role_obj.get("trust_policy") or {}
                    trust_stmts = _as_list(trust_pol.get("Statement"))
                    trust_allows = False
                    for ts in trust_stmts:
                        if not isinstance(ts, dict) or str(ts.get("Effect", "")).lower() != "allow":
                            continue
                        tp = ts.get("Principal")
                        if tp == "*":
                            trust_allows = True
                        elif isinstance(tp, dict):
                            awsp = [str(x) for x in _as_list(tp.get("AWS"))]
                            if (
                                "*" in awsp
                                or arn in awsp
                                or f"arn:aws:iam::{account_id}:root" in awsp
                            ):
                                trust_allows = True
                    if trust_allows:
                        graph.add_edge(
                            EscalationEdge(
                                source=arn,
                                target=role_arn,
                                technique="AWS:AssumeRole",
                                cloud="AWS",
                                cost=1.0,
                                required_permissions=("sts:AssumeRole",),
                                remediation=f"Tighten trust policy on {role_arn} to deny assumption from {arn}.",
                            )
                        )


def _audit_gcp_section(
    gcp_cfg: dict[str, Any],
    ref_time: datetime,
    key_max_age_days: int,
    findings: list[IAMFinding],
    graph: PrivilegeEscalationGraph,
) -> None:
    project_id = str(gcp_cfg.get("project_id", "default-project"))
    bindings = list(gcp_cfg.get("bindings") or [])
    custom_roles = {
        str(r.get("name")): list(r.get("permissions") or [])
        for r in (gcp_cfg.get("custom_roles") or [])
        if isinstance(r, dict) and r.get("name")
    }
    service_accounts = list(gcp_cfg.get("service_accounts") or [])

    # Built-in role -> effective key permissions expansion for graph modeling
    builtin_role_perms: dict[str, set[str]] = {
        "roles/owner": set(GCP_DANGEROUS_PERMISSIONS),
        "roles/editor": {
            "iam.serviceAccounts.actAs",
            "cloudfunctions.functions.create",
            "deploymentmanager.deployments.create",
            "compute.instances.create",
        },
        "roles/iam.serviceAccountUser": {"iam.serviceAccounts.actAs"},
        "roles/iam.serviceAccountTokenCreator": {
            "iam.serviceAccounts.getAccessToken",
            "iam.serviceAccounts.signJwt",
        },
        "roles/cloudfunctions.developer": {
            "cloudfunctions.functions.create",
            "cloudfunctions.functions.update",
        },
        "roles/deploymentmanager.editor": {"deploymentmanager.deployments.create"},
        "roles/compute.instanceAdmin.v1": {"compute.instances.create"},
        "roles/iam.securityAdmin": {"resourcemanager.projects.setIamPolicy"},
    }

    # IAM-017: Custom role dangerous permission audit
    for role_name, perms in sorted(custom_roles.items()):
        hits = sorted(set(perms) & GCP_DANGEROUS_PERMISSIONS)
        if hits:
            findings.append(
                _iam_finding(
                    "IAM-017",
                    "GCP",
                    role_name,
                    f"Custom role grants high-risk escalation/impersonation permissions: {', '.join(hits)}",
                    {"dangerous_permissions": hits},
                )
            )

    # Track effective permissions per member for escalation graph
    member_perms: dict[str, set[str]] = defaultdict(set)
    sa_actas_targets: dict[str, set[str]] = defaultdict(set)
    sa_token_targets: dict[str, set[str]] = defaultdict(set)

    gcp_admin_node = f"gcp:project/{project_id}:AdminControl"
    graph.mark_privileged(gcp_admin_node)

    all_sas: set[str] = set()
    for sa in service_accounts:
        email = str(sa.get("email", ""))
        if not email:
            continue
        member_id = f"serviceAccount:{email}"
        all_sas.add(member_id)
        if sa.get("is_privileged"):
            graph.mark_privileged(member_id)
        # IAM-018: Long-lived user-managed SA JSON keys
        for k in sa.get("keys") or []:
            if not isinstance(k, dict):
                continue
            if str(k.get("key_type", "USER_MANAGED")).upper() != "USER_MANAGED":
                continue
            age = _parse_iso_days_old(str(k.get("created_at", "")), ref_time)
            if age is not None and age > key_max_age_days:
                findings.append(
                    _iam_finding(
                        "IAM-018",
                        "GCP",
                        member_id,
                        f"User-managed GCP service account key {k.get('key_id', '<id>')} is {age} days old (threshold {key_max_age_days}d)",
                        {"key_id": k.get("key_id", ""), "age_days": age},
                    )
                )

    for b in bindings:
        role = str(b.get("role", ""))
        members = [str(m) for m in (b.get("members") or [])]
        resource = str(b.get("resource") or f"projects/{project_id}")
        condition = b.get("condition")
        target_sa = str(b.get("target_service_account") or "")

        effective_perms = set(builtin_role_perms.get(role, set())) | set(custom_roles.get(role, []))

        for m in members:
            member_perms[m].update(effective_perms)
            if target_sa:
                t_id = target_sa if target_sa.startswith("serviceAccount:") else f"serviceAccount:{target_sa}"
                if "iam.serviceAccounts.actAs" in effective_perms:
                    sa_actas_targets[m].add(t_id)
                if "iam.serviceAccounts.getAccessToken" in effective_perms:
                    sa_token_targets[m].add(t_id)

            # IAM-015: Primitive roles owner/editor
            if role in {"roles/owner", "roles/editor"}:
                findings.append(
                    _iam_finding(
                        "IAM-015",
                        "GCP",
                        m,
                        f"Primitive GCP role '{role}' bound on {resource}",
                        {"role": role, "resource": resource},
                    )
                )
                if role == "roles/owner":
                    graph.mark_privileged(m)

            # IAM-016: Public bindings allUsers / allAuthenticatedUsers
            if m in {"allUsers", "allAuthenticatedUsers"}:
                findings.append(
                    _iam_finding(
                        "IAM-016",
                        "GCP",
                        m,
                        f"Public GCP principal '{m}' granted '{role}' on {resource}",
                        {"role": role, "resource": resource},
                    )
                )

            # IAM-018: Broad SA impersonation roles at project scope
            if role in {"roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountUser"} and not target_sa:
                findings.append(
                    _iam_finding(
                        "IAM-018",
                        "GCP",
                        m,
                        f"Project-wide '{role}' binding allows impersonation of any service account in {resource}",
                        {"role": role, "resource": resource},
                    )
                )

            # IAM-020: Privileged binding lacking IAM Condition
            if role in {"roles/iam.securityAdmin", "roles/resourcemanager.projectIamAdmin"} and not condition:
                findings.append(
                    _iam_finding(
                        "IAM-020",
                        "GCP",
                        m,
                        f"Sensitive GCP administrative role '{role}' on {resource} has no IAM Condition (time/resource scope)",
                        {"role": role, "resource": resource},
                    )
                )

    # Build GCP Directed Escalation Graph
    for member, perms in sorted(member_perms.items()):
        if member in graph.privileged_targets:
            continue
        if "resourcemanager.projects.setIamPolicy" in perms or "iam.roles.update" in perms:
            graph.add_edge(
                EscalationEdge(
                    source=member,
                    target=gcp_admin_node,
                    technique="GCP:SetIamPolicyOrRoleUpdate",
                    cloud="GCP",
                    cost=1.0,
                    required_permissions=tuple(
                        sorted(perms & {"resourcemanager.projects.setIamPolicy", "iam.roles.update"})
                    ),
                    remediation="Remove project-level setIamPolicy/roles.update or enforce delegated IAM conditions.",
                )
            )

        # actAs + Cloud Functions / Deployment Manager / Compute Engine
        deploy_perms = perms & {
            "cloudfunctions.functions.create",
            "deploymentmanager.deployments.create",
            "compute.instances.create",
        }
        if "iam.serviceAccounts.actAs" in perms and deploy_perms:
            targets = sa_actas_targets.get(member) or all_sas
            for t_sa in sorted(targets):
                if t_sa == member:
                    continue
                graph.add_edge(
                    EscalationEdge(
                        source=member,
                        target=t_sa,
                        technique=f"GCP:ActAs+{sorted(deploy_perms)[0]}",
                        cloud="GCP",
                        cost=1.4,
                        required_permissions=("iam.serviceAccounts.actAs", sorted(deploy_perms)[0]),
                        remediation=f"Scope iam.serviceAccounts.actAs on {t_sa} and separate deploy/runtime SAs.",
                    )
                )

        # getAccessToken direct impersonation
        if "iam.serviceAccounts.getAccessToken" in perms:
            targets = sa_token_targets.get(member) or all_sas
            for t_sa in sorted(targets):
                if t_sa == member:
                    continue
                graph.add_edge(
                    EscalationEdge(
                        source=member,
                        target=t_sa,
                        technique="GCP:GetAccessTokenImpersonation",
                        cloud="GCP",
                        cost=1.1,
                        required_permissions=("iam.serviceAccounts.getAccessToken",),
                        remediation=f"Revoke roles/iam.serviceAccountTokenCreator from {member} on {t_sa}.",
                    )
                )


def audit_iam_snapshot(
    snapshot: dict[str, Any],
    reference_time: datetime | None = None,
    key_max_age_days: int = 90,
) -> dict[str, Any]:
    """Run all 20 IAM rules (IAM-001..IAM-020) and shortest-path escalation discovery."""
    if not isinstance(snapshot, dict):
        raise ValueError("IAM snapshot must be a JSON object")
    ref_time = reference_time or datetime(2026, 12, 9, tzinfo=timezone.utc)
    findings: list[IAMFinding] = []
    graph = PrivilegeEscalationGraph()

    if isinstance(snapshot.get("aws"), dict):
        _audit_aws_section(snapshot["aws"], ref_time, key_max_age_days, findings, graph)
    if isinstance(snapshot.get("gcp"), dict):
        _audit_gcp_section(snapshot["gcp"], ref_time, key_max_age_days, findings, graph)

    # Shortest-path privilege-escalation graph discovery (IAM-014 for AWS, IAM-019 for GCP)
    discovered_paths: list[EscalationPath] = []
    for start_node in sorted(graph.adj.keys()):
        if start_node in graph.privileged_targets:
            continue
        path = graph.shortest_path_dijkstra(start_node)
        if path is not None:
            discovered_paths.append(path)
            rule_id = "IAM-014" if path.cloud == "AWS" else "IAM-019"
            chain_str = " -> ".join(
                [path.start_principal] + [f"[{e.technique}] {e.target}" for e in path.hops]
            )
            findings.append(
                _iam_finding(
                    rule_id,
                    path.cloud,
                    path.start_principal,
                    f"Shortest privilege-escalation path ({len(path.hops)} hops, cost={path.total_cost}): {chain_str}",
                    path.to_dict(),
                )
            )

    cut_set = graph.recommend_cut_set(discovered_paths)

    findings.sort(
        key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id, f.principal, f.message)
    )
    counts = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    return {
        "schema_version": "1.0.0",
        "engine": "iam_leastpriv_auditor",
        "summary": {
            "total_findings": len(findings),
            "by_severity": counts,
            "escalation_paths_found": len(discovered_paths),
        },
        "escalation_paths": [p.to_dict() for p in discovered_paths],
        "recommended_cut_set": cut_set,
        "findings": [f.to_dict() for f in findings],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-Dependency Cloud IAM (AWS & GCP) Least-Privilege & Escalation Auditor"
    )
    parser.add_argument("--snapshot", required=True, help="Path to AWS/GCP IAM snapshot JSON")
    parser.add_argument(
        "--max-key-age",
        type=int,
        default=90,
        help="Maximum allowed age in days for static credentials (default: 90)",
    )
    parser.add_argument(
        "--format",
        choices=("json", "summary"),
        default="json",
        help="Output format (default: json)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW"),
        default="HIGH",
        help="Severity threshold that triggers exit code 1 (default: HIGH)",
    )
    args = parser.parse_args(argv)

    try:
        with Path(args.snapshot).open("r", encoding="utf-8") as fh:
            snapshot = json.load(fh)
        report = audit_iam_snapshot(snapshot, key_max_age_days=args.max_key_age)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        s = report["summary"]
        print(
            f"IAM Audit Complete: {s['total_findings']} findings, "
            f"{s['escalation_paths_found']} escalation paths"
        )
        for f in report["findings"]:
            print(f"  [{f['severity']}] {f['rule_id']} ({f['cloud']}) {f['principal']}: {f['message']}")

    thresh = SEVERITY_ORDER[args.fail_on]
    violated = any(
        SEVERITY_ORDER.get(f["severity"], 0) >= thresh for f in report["findings"]
    )
    return 1 if violated else 0


if __name__ == "__main__":
    raise SystemExit(main())
