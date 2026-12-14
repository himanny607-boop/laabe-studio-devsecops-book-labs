#!/usr/bin/env python3
"""
AWS IAM Policy Evaluator, Permissions Boundary Intersection, Privilege Escalation
Graph Detector & Least-Privilege Access Analyzer (Book 319 / Lab #112)
Zero third-party dependencies — pure Python 3.11+ standard library.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

VAR_PATTERN = re.compile(r"\$\{([A-Za-z0-9:_\-/]+)\}")


def _to_list(val: Any) -> List[Any]:
    if val is None:
        return []
    return list(val) if isinstance(val, (list, tuple, set)) else [val]


def _substitute_vars(value: str, context: Dict[str, Any]) -> str:
    def repl(match: re.Match[str]) -> str:
        key = match.group(1)
        if key in context:
            return str(context[key])
        return match.group(0)
    return VAR_PATTERN.sub(repl, value)


def _match_wildcard(pattern: str, candidate: str, case_insensitive: bool = False) -> bool:
    if case_insensitive:
        return fnmatch.fnmatchcase(candidate.lower(), pattern.lower())
    return fnmatch.fnmatchcase(candidate, pattern)


def _eval_condition_block(condition: Optional[Dict[str, Dict[str, Any]]], context: Dict[str, Any]) -> bool:
    if not condition:
        return True
    for op, key_map in condition.items():
        if not isinstance(key_map, dict):
            return False
        for ctx_key, expected_raw in key_map.items():
            expected_vals = [_substitute_vars(str(v), context) for v in _to_list(expected_raw)]
            actual_exists = ctx_key in context and context[ctx_key] is not None
            actual_val = context.get(ctx_key)

            if op == "Null":
                want_null = str(expected_vals[0]).lower() == "true"
                if want_null != (not actual_exists):
                    return False
                continue

            if not actual_exists:
                if op.endswith("IfExists"):
                    continue
                return False

            base_op = op[:-8] if op.endswith("IfExists") else op
            actual_list = [str(v) for v in _to_list(actual_val)]

            if base_op == "StringEquals":
                if not any(a in expected_vals for a in actual_list):
                    return False
            elif base_op == "StringNotEquals":
                if any(a in expected_vals for a in actual_list):
                    return False
            elif base_op == "StringEqualsIgnoreCase":
                exp_low = [e.lower() for e in expected_vals]
                if not any(a.lower() in exp_low for a in actual_list):
                    return False
            elif base_op == "StringLike":
                if not any(_match_wildcard(exp, a) for a in actual_list for exp in expected_vals):
                    return False
            elif base_op == "StringNotLike":
                if any(_match_wildcard(exp, a) for a in actual_list for exp in expected_vals):
                    return False
            elif base_op == "ArnLike":
                if not any(_match_wildcard(exp, a, case_insensitive=False) for a in actual_list for exp in expected_vals):
                    return False
            elif base_op == "Bool":
                exp_bool = [e.lower() == "true" for e in expected_vals]
                act_bool = [str(a).lower() == "true" for a in actual_list]
                if not any(ab in exp_bool for ab in act_bool):
                    return False
            elif base_op == "NumericLessThanEquals":
                try:
                    act_nums = [float(a) for a in actual_list]
                    exp_nums = [float(e) for e in expected_vals]
                except ValueError:
                    return False
                if not any(an <= en for an in act_nums for en in exp_nums):
                    return False
            elif base_op == "NumericGreaterThanEquals":
                try:
                    act_nums = [float(a) for a in actual_list]
                    exp_nums = [float(e) for e in expected_vals]
                except ValueError:
                    return False
                if not any(an >= en for an in act_nums for en in exp_nums):
                    return False
            elif base_op == "IpAddress":
                matched_ip = False
                for a in actual_list:
                    try:
                        ip_obj = ipaddress.ip_address(a)
                    except ValueError:
                        continue
                    for cidr in expected_vals:
                        try:
                            if ip_obj in ipaddress.ip_network(cidr, strict=False):
                                matched_ip = True
                                break
                        except ValueError:
                            continue
                if not matched_ip:
                    return False
            elif base_op == "NotIpAddress":
                for a in actual_list:
                    try:
                        ip_obj = ipaddress.ip_address(a)
                    except ValueError:
                        return False
                    for cidr in expected_vals:
                        try:
                            if ip_obj in ipaddress.ip_network(cidr, strict=False):
                                return False
                        except ValueError:
                            continue
            elif base_op == "ForAllValues:StringEquals":
                if not actual_list or not all(a in expected_vals for a in actual_list):
                    return False
            else:
                # Fail closed on unknown condition operator
                return False
    return True


def _statement_matches(stmt: Dict[str, Any], action: str, resource: str, context: Dict[str, Any]) -> bool:
    if "Action" in stmt:
        acts = [str(a) for a in _to_list(stmt["Action"])]
        if not any(_match_wildcard(pat, action, case_insensitive=True) for pat in acts):
            return False
    elif "NotAction" in stmt:
        not_acts = [str(a) for a in _to_list(stmt["NotAction"])]
        if any(_match_wildcard(pat, action, case_insensitive=True) for pat in not_acts):
            return False
    else:
        return False

    if "Resource" in stmt:
        res_list = [_substitute_vars(str(r), context) for r in _to_list(stmt["Resource"])]
        if not any(_match_wildcard(pat, resource, case_insensitive=False) for pat in res_list):
            return False
    elif "NotResource" in stmt:
        not_res = [_substitute_vars(str(r), context) for r in _to_list(stmt["NotResource"])]
        if any(_match_wildcard(pat, resource, case_insensitive=False) for pat in not_res):
            return False
    else:
        return False

    return _eval_condition_block(stmt.get("Condition"), context)


def _eval_policy_set(policies: Sequence[Dict[str, Any]], action: str, resource: str, context: Dict[str, Any]) -> Tuple[bool, bool, Optional[str]]:
    """Returns (explicit_deny, explicit_allow, matched_sid)."""
    explicit_allow = False
    allow_sid: Optional[str] = None
    for pol in policies:
        for st in pol.get("Statement", []):
            if _statement_matches(st, action, resource, context):
                eff = str(st.get("Effect", "")).lower()
                sid = str(st.get("Sid", "unnamed"))
                if eff == "deny":
                    return True, False, sid
                if eff == "allow":
                    explicit_allow = True
                    if allow_sid is None:
                        allow_sid = sid
    return False, explicit_allow, allow_sid


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str
    matched_stage: str
    matched_sid: Optional[str] = None


class AwsIamPolicyEvaluator:
    """
    Deterministic AWS IAM evaluation engine implementing:
    1. Explicit Deny across ALL layers (SCP, Resource Policy, Identity Policy, Boundary, Session Policy)
    2. Organizations SCP intersection (if provided)
    3. Identity Policy or Resource-Based Policy allow (same-account union, cross-account intersection)
    4. IAM Permissions Boundary intersection (if attached)
    5. STS Session Policy intersection (if present)
    6. Implicit Deny default (fail-closed)
    """

    def evaluate(
        self,
        *,
        action: str,
        resource: str,
        context: Optional[Dict[str, Any]] = None,
        identity_policies: Sequence[Dict[str, Any]] = (),
        scp_policies: Sequence[Dict[str, Any]] = (),
        permissions_boundary: Optional[Dict[str, Any]] = None,
        session_policy: Optional[Dict[str, Any]] = None,
        resource_policy: Optional[Dict[str, Any]] = None,
        cross_account: bool = False,
    ) -> PolicyDecision:
        ctx = dict(context or {})

        # Step 1: Explicit Deny check across every applicable policy layer
        layers: List[Tuple[str, Sequence[Dict[str, Any]]]] = [
            ("scp", scp_policies),
            ("resource_policy", [resource_policy] if resource_policy else []),
            ("identity_policy", identity_policies),
            ("permissions_boundary", [permissions_boundary] if permissions_boundary else []),
            ("session_policy", [session_policy] if session_policy else []),
        ]
        for layer_name, pols in layers:
            if not pols:
                continue
            denied, _, sid = _eval_policy_set(pols, action, resource, ctx)
            if denied:
                return PolicyDecision(False, f"Explicit Deny in {layer_name}", layer_name, sid)

        # Step 2: Organizations SCP must explicitly allow if SCPs are enforced
        if scp_policies:
            _, scp_allow, _ = _eval_policy_set(scp_policies, action, resource, ctx)
            if not scp_allow:
                return PolicyDecision(False, "Implicit Deny by Organizations SCP", "scp", None)

        # Step 3: Resource vs Identity policy allow
        _, id_allow, id_sid = _eval_policy_set(identity_policies, action, resource, ctx)
        res_allow = False
        res_sid = None
        if resource_policy:
            _, res_allow, res_sid = _eval_policy_set([resource_policy], action, resource, ctx)

        if cross_account:
            if not (id_allow and res_allow):
                return PolicyDecision(
                    False,
                    "Cross-account access requires explicit Allow in BOTH identity and resource policy",
                    "cross_account_intersection",
                    None,
                )
        else:
            if not (id_allow or res_allow):
                return PolicyDecision(False, "Implicit Deny (no Allow in identity or resource policy)", "identity_policy", None)

        # Step 4: Permissions Boundary intersection (applies when identity policy grants access or always on delegated roles)
        if permissions_boundary is not None:
            _, pb_allow, _ = _eval_policy_set([permissions_boundary], action, resource, ctx)
            if not pb_allow:
                return PolicyDecision(False, "Implicit Deny by IAM Permissions Boundary", "permissions_boundary", None)

        # Step 5: Session Policy intersection
        if session_policy is not None:
            _, sess_allow, _ = _eval_policy_set([session_policy], action, resource, ctx)
            if not sess_allow:
                return PolicyDecision(False, "Implicit Deny by STS Session Policy", "session_policy", None)

        return PolicyDecision(True, "Explicit Allow satisfied all boundary and guardrail intersections", "allowed", id_sid or res_sid)


@dataclass(frozen=True)
class EscalationFinding:
    vector_id: str
    severity: str
    required_actions: Tuple[str, ...]
    description: str


ESCALATION_VECTORS: List[Tuple[str, str, Tuple[str, ...], str]] = [
    ("ESC01", "critical", ("iam:createpolicyversion",), "Can create a new admin policy version and set it as default."),
    ("ESC02", "critical", ("iam:setdefaultpolicyversion",), "Can revert a managed policy to an older overly permissive version."),
    ("ESC03", "critical", ("iam:attachrolepolicy",), "Can attach AdministratorAccess to a controlled IAM role."),
    ("ESC04", "critical", ("iam:putrolepolicy",), "Can inject an inline administrator policy onto an IAM role."),
    ("ESC05", "critical", ("iam:updateassumerolepolicy",), "Can rewrite trust policy of a privileged role to assume it."),
    ("ESC06", "critical", ("iam:passrole", "lambda:createfunction", "lambda:invokefunction"), "PassRole + Lambda creation/invocation escalates to target execution role."),
    ("ESC07", "critical", ("iam:passrole", "ec2:runinstances"), "PassRole + EC2 launch steals privileged instance profile via IMDS."),
    ("ESC08", "high", ("iam:createaccesskey",), "Can mint permanent AKIA keys for another IAM user."),
    ("ESC09", "critical", ("iam:deletepermissionsboundary",), "Can strip permissions boundary to unlock full identity policy."),
    ("ESC10", "high", ("iam:putrolepermissionsboundary",), "Can replace strict permissions boundary with a permissive policy."),
]


class PrivilegeEscalationGraphDetector:
    """Detects known single-action and multi-action AWS IAM privilege escalation vectors."""

    def analyze(self, granted_actions: Sequence[str], boundary_actions: Optional[Sequence[str]] = None) -> List[EscalationFinding]:
        granted = [a.lower() for a in granted_actions]
        boundary = [a.lower() for a in boundary_actions] if boundary_actions is not None else None

        def is_effective(req_action: str) -> bool:
            ok_grant = any(_match_wildcard(g, req_action, case_insensitive=True) for g in granted)
            if not ok_grant:
                return False
            if boundary is not None:
                return any(_match_wildcard(b, req_action, case_insensitive=True) for b in boundary)
            return True

        hits: List[EscalationFinding] = []
        for vid, sev, reqs, desc in ESCALATION_VECTORS:
            if all(is_effective(r) for r in reqs):
                hits.append(EscalationFinding(vid, sev, reqs, desc))
        return hits


@dataclass(frozen=True)
class LeastPrivilegeSummary:
    role_name: str
    granted_count: int
    used_count: int
    unused_actions: Tuple[str, ...]
    overprivilege_ratio: float
    tightened_policy: Dict[str, Any]


class LeastPrivilegeAccessAnalyzer:
    """Compares granted IAM actions against observed CloudTrail action history to synthesize least-privilege policies."""

    def synthesize(
        self,
        role_name: str,
        granted_actions: Sequence[str],
        observed_cloudtrail_events: Sequence[Dict[str, str]],
        resource_allowlist: Optional[Sequence[str]] = None,
    ) -> LeastPrivilegeSummary:
        granted_set: Set[str] = {a.strip() for a in granted_actions if a.strip()}
        used_actions: Set[str] = set()
        used_resources: Set[str] = set()
        for ev in observed_cloudtrail_events:
            act = ev.get("action", "").strip()
            res = ev.get("resource", "").strip()
            if act:
                used_actions.add(act)
            if res:
                used_resources.add(res)

        unused: List[str] = []
        for g in sorted(granted_set):
            if not any(_match_wildcard(g, u, case_insensitive=True) for u in used_actions):
                unused.append(g)

        ratio = round(len(unused) / len(granted_set), 4) if granted_set else 0.0
        final_resources = sorted(set(resource_allowlist)) if resource_allowlist else (sorted(used_resources) or ["arn:aws:s3:::none-placeholder"])
        tightened = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": f"LeastPrivilege{re.sub(r'[^A-Za-z0-9]', '', role_name)}",
                    "Effect": "Allow",
                    "Action": sorted(used_actions),
                    "Resource": final_resources,
                }
            ] if used_actions else [],
        }
        return LeastPrivilegeSummary(
            role_name=role_name,
            granted_count=len(granted_set),
            used_count=len(used_actions),
            unused_actions=tuple(unused),
            overprivilege_ratio=ratio,
            tightened_policy=tightened,
        )
