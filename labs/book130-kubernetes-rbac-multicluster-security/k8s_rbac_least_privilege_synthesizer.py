#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Zero-Dependency Kubernetes RBAC Least-Privilege Role Synthesizer
(Book130 130th Edition / LS-63 / tool_103).
Synthesizes minimal namespace-scoped Roles and RoleBindings from Kubernetes API
audit event streams and computes exact over-privilege reduction metrics.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Set, Tuple


DANGEROUS_VERBS = {"*", "escalate", "bind", "impersonate"}
DANGEROUS_RESOURCES = {"secrets", "pods/exec", "pods/attach", "nodes/proxy", "clusterrolebindings"}


def synthesize_least_privilege_roles(
    audit_events: List[Dict[str, Any]],
    forbid_wildcards: bool = True,
) -> Dict[str, Any]:
    """
    Convert raw Kubernetes Audit Event dicts into minimal Role & RoleBinding specs.

    Each audit event expects:
      user: str (e.g., "system:serviceaccount:payments:ledger-worker")
      verb: str (e.g., "get", "list", "watch", "create", "update", "patch")
      objectRef: {apiGroup, resource, subresource, namespace, name}
      responseStatus: {code: int}
    """
    # Map (ns, sa_name) -> {(apiGroup, resource_full) -> set(verbs)}
    grouped: Dict[Tuple[str, str], Dict[Tuple[str, str], Set[str]]] = defaultdict(lambda: defaultdict(set))
    resource_names_map: Dict[Tuple[str, str, str, str], Set[str]] = defaultdict(set)
    skipped_events = 0
    flagged_sensitive: List[Dict[str, Any]] = []

    for ev in audit_events:
        status = int((ev.get("responseStatus") or {}).get("code", 200))
        if status >= 400:
            skipped_events += 1
            continue
        user = str(ev.get("user", ""))
        verb = str(ev.get("verb", "")).lower()
        obj = ev.get("objectRef") or {}
        if not user.startswith("system:serviceaccount:") or not verb or not obj.get("resource"):
            skipped_events += 1
            continue
        if forbid_wildcards and verb in DANGEROUS_VERBS:
            skipped_events += 1
            continue

        parts = user.split(":")
        if len(parts) < 4:
            skipped_events += 1
            continue
        sa_ns, sa_name = parts[2], parts[3]
        target_ns = str(obj.get("namespace") or sa_ns)
        api_group = str(obj.get("apiGroup", ""))
        res = str(obj.get("resource", ""))
        subres = str(obj.get("subresource", ""))
        full_res = f"{res}/{subres}" if subres else res
        rname = str(obj.get("name", ""))

        grouped[(target_ns, sa_name)][(api_group, full_res)].add(verb)
        if rname and full_res in ("secrets", "configmaps"):
            resource_names_map[(target_ns, sa_name, api_group, full_res)].add(rname)
        if full_res in DANGEROUS_RESOURCES:
            flagged_sensitive.append({"user": user, "namespace": target_ns, "resource": full_res, "verb": verb})

    roles: List[Dict[str, Any]] = []
    role_bindings: List[Dict[str, Any]] = []

    for (ns, sa_name), res_map in sorted(grouped.items()):
        role_name = f"lp-{sa_name}-role"
        rules: List[Dict[str, Any]] = []
        for (api_group, full_res), verbs in sorted(res_map.items()):
            rule: Dict[str, Any] = {
                "apiGroups": [api_group],
                "resources": [full_res],
                "verbs": sorted(verbs),
            }
            rnames = sorted(resource_names_map.get((ns, sa_name, api_group, full_res), set()))
            if rnames and len(rnames) <= 10 and "list" not in verbs and "watch" not in verbs:
                rule["resourceNames"] = rnames
            rules.append(rule)

        roles.append({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": role_name, "namespace": ns},
            "rules": rules,
        })
        role_bindings.append({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": f"lp-{sa_name}-binding", "namespace": ns},
            "subjects": [{"kind": "ServiceAccount", "name": sa_name, "namespace": ns}],
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": role_name},
        })

    return {
        "roles": roles,
        "role_bindings": role_bindings,
        "skipped_events": skipped_events,
        "flagged_sensitive_access": flagged_sensitive,
    }


def compute_privilege_reduction_ratio(
    existing_rule_tuples: int,
    synthesized_rule_tuples: int,
) -> float:
    """Compute percentage reduction in effective permission surface (0.0 to 100.0)."""
    if existing_rule_tuples <= 0:
        return 0.0
    reduced = max(0, existing_rule_tuples - synthesized_rule_tuples)
    return round((reduced / existing_rule_tuples) * 100.0, 2)
