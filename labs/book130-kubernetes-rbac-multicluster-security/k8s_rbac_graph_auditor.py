#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Zero-Dependency Kubernetes RBAC Least-Privilege & Privilege-Escalation Graph Auditor
(Book130 130th Edition / LS-63 / tool_103).
Implements rules RBAC-001..RBAC-030 and ESCL-001..ESCL-010 plus multi-hop BFS
escalation path discovery using Python 3 standard library only.
"""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple


@dataclass
class K8sFinding:
    rule_id: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    domain: str    # RBAC, ESCL, MCLS
    cluster: str
    subject: str
    message: str
    remediation: str
    evidence: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _match(items: List[str], target: str) -> bool:
    return "*" in items or target in items


def _rule_grants(rule: Dict[str, Any], api_group: str, resource: str, verb: str) -> bool:
    groups = rule.get("apiGroups", [""])
    resources = rule.get("resources", [])
    verbs = rule.get("verbs", [])
    return _match(groups, api_group) and _match(resources, resource) and _match(verbs, verb)


def _subject_key(subj: Dict[str, Any], binding_ns: Optional[str] = None) -> str:
    kind = subj.get("kind", "Unknown")
    name = subj.get("name", "unknown")
    ns = subj.get("namespace") or binding_ns or ""
    if kind == "ServiceAccount":
        return f"SA:{ns or 'default'}/{name}"
    return f"{kind}:{name}"


def index_rbac_objects(manifest: Dict[str, Any]) -> Tuple[
    Dict[Tuple[str, str], Dict[str, Any]],
    Dict[str, Dict[str, Any]],
    List[Dict[str, Any]],
]:
    """Index Roles, ClusterRoles, RoleBindings, and ClusterRoleBindings from a cluster manifest."""
    roles: Dict[Tuple[str, str], Dict[str, Any]] = {}
    cluster_roles: Dict[str, Dict[str, Any]] = {}
    bindings: List[Dict[str, Any]] = []

    for r in manifest.get("roles", []) or []:
        ns = r.get("metadata", {}).get("namespace", "default")
        name = r.get("metadata", {}).get("name", "")
        roles[(ns, name)] = r
    for cr in manifest.get("cluster_roles", []) or []:
        name = cr.get("metadata", {}).get("name", "")
        cluster_roles[name] = cr
    for rb in manifest.get("role_bindings", []) or []:
        bindings.append({**rb, "_kind": "RoleBinding"})
    for crb in manifest.get("cluster_role_bindings", []) or []:
        bindings.append({**crb, "_kind": "ClusterRoleBinding"})
    return roles, cluster_roles, bindings


def resolve_effective_permissions(
    manifest: Dict[str, Any],
) -> Dict[str, List[Dict[str, Any]]]:
    """
    Resolve each subject to its list of effective permission grants:
    [{scope: 'cluster'|ns, role_name, apiGroups, resources, verbs, resourceNames, binding_name}]
    """
    roles, cluster_roles, bindings = index_rbac_objects(manifest)
    grants: Dict[str, List[Dict[str, Any]]] = {}

    for b in bindings:
        b_kind = b["_kind"]
        b_meta = b.get("metadata", {})
        b_name = b_meta.get("name", "unnamed-binding")
        b_ns = b_meta.get("namespace") if b_kind == "RoleBinding" else None
        scope = b_ns if b_kind == "RoleBinding" else "cluster"
        ref = b.get("roleRef", {})
        ref_kind = ref.get("kind", "")
        ref_name = ref.get("name", "")

        role_obj: Optional[Dict[str, Any]] = None
        if ref_kind == "ClusterRole":
            role_obj = cluster_roles.get(ref_name)
        elif ref_kind == "Role" and b_ns:
            role_obj = roles.get((b_ns, ref_name))

        rules = (role_obj or {}).get("rules", [])
        # Built-in cluster-admin implicit wildcard if not explicitly listed
        if ref_kind == "ClusterRole" and ref_name == "cluster-admin" and not rules:
            rules = [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]

        for subj in b.get("subjects", []) or []:
            skey = _subject_key(subj, b_ns)
            for rule in rules:
                grants.setdefault(skey, []).append({
                    "scope": scope,
                    "role_kind": ref_kind,
                    "role_name": ref_name,
                    "binding_name": b_name,
                    "apiGroups": list(rule.get("apiGroups", [""])),
                    "resources": list(rule.get("resources", [])),
                    "verbs": list(rule.get("verbs", [])),
                    "resourceNames": list(rule.get("resourceNames", [])),
                    "nonResourceURLs": list(rule.get("nonResourceURLs", [])),
                })
    return grants


def build_escalation_graph(manifest: Dict[str, Any]) -> Dict[str, List[Tuple[str, str, str]]]:
    """
    Build a directed privilege-escalation graph:
      node -> [(next_node, edge_rule_id, technique_description), ...]
    Tracks multi-hop paths from any subject to 'CLUSTER_ADMIN' or high-value service accounts.
    """
    grants = resolve_effective_permissions(manifest)
    graph: Dict[str, List[Tuple[str, str, str]]] = {}

    def add_edge(src: str, dst: str, rid: str, desc: str) -> None:
        graph.setdefault(src, [])
        edge = (dst, rid, desc)
        if edge not in graph[src]:
            graph[src].append(edge)

    pod_sas_by_ns: Dict[str, Set[str]] = {}
    for pod in manifest.get("pods", []) or []:
        ns = pod.get("namespace", "default")
        sa = pod.get("serviceAccountName", "default")
        pod_sas_by_ns.setdefault(ns, set()).add(f"SA:{ns}/{sa}")

    for skey, g_list in grants.items():
        for g in g_list:
            scope = g["scope"]
            is_cluster = (scope == "cluster")

            # Direct cluster-admin or wildcard-all at cluster scope
            if is_cluster and (g["role_name"] == "cluster-admin" or _rule_grants(g, "*", "*", "*")):
                add_edge(skey, "CLUSTER_ADMIN", "ESCL-001", "Direct cluster-admin or wildcard (*/*/*) binding")

            # ESCL-002: bind or escalate on ClusterRoles / ClusterRoleBindings
            if _rule_grants(g, "rbac.authorization.k8s.io", "clusterrolebindings", "create") or _rule_grants(g, "rbac.authorization.k8s.io", "clusterrolebindings", "patch") or _rule_grants(g, "rbac.authorization.k8s.io", "clusterrolebindings", "update"):
                add_edge(skey, "CLUSTER_ADMIN", "ESCL-002", "Can create/mutate ClusterRoleBindings to self-bind cluster-admin")
            if _rule_grants(g, "rbac.authorization.k8s.io", "clusterroles", "bind") or _rule_grants(g, "rbac.authorization.k8s.io", "clusterroles", "escalate"):
                add_edge(skey, "CLUSTER_ADMIN", "ESCL-003", "Holds rbac bind/escalate verb on ClusterRoles")

            # ESCL-004: Impersonate users/groups/serviceaccounts
            if _rule_grants(g, "", "users", "impersonate") or _rule_grants(g, "", "groups", "impersonate"):
                add_edge(skey, "CLUSTER_ADMIN", "ESCL-004", "Can impersonate system:masters group or privileged users")
            if _rule_grants(g, "", "serviceaccounts", "impersonate"):
                for target_sa in (pod_sas_by_ns.get(scope, set()) if not is_cluster else set().union(*pod_sas_by_ns.values()) if pod_sas_by_ns else set()):
                    if target_sa != skey:
                        add_edge(skey, target_sa, "ESCL-004", f"Can impersonate {target_sa}")

            # ESCL-005: ServiceAccount TokenRequest minting
            if _rule_grants(g, "", "serviceaccounts/token", "create"):
                targets = (
                    set().union(*pod_sas_by_ns.values()) if (is_cluster and pod_sas_by_ns)
                    else pod_sas_by_ns.get(scope, set())
                )
                for target_sa in targets:
                    if target_sa != skey:
                        add_edge(skey, target_sa, "ESCL-005", f"Can mint projected JWT via serviceaccounts/token for {target_sa}")

            # ESCL-006: Pod creation / workload deployment with arbitrary ServiceAccount
            if any(_rule_grants(g, grp, res, v) for grp, res in [("", "pods"), ("apps", "deployments"), ("apps", "daemonsets"), ("batch", "cronjobs")] for v in ("create", "patch", "update")):
                targets = (
                    set().union(*pod_sas_by_ns.values()) if (is_cluster and pod_sas_by_ns)
                    else pod_sas_by_ns.get(scope, set())
                )
                for target_sa in targets:
                    if target_sa != skey:
                        add_edge(skey, target_sa, "ESCL-006", f"Can schedule workload mounting token of {target_sa}")

            # ESCL-007: pods/exec or pods/attach lateral pivot into running pods
            if _rule_grants(g, "", "pods/exec", "create") or _rule_grants(g, "", "pods/attach", "create"):
                targets = (
                    set().union(*pod_sas_by_ns.values()) if (is_cluster and pod_sas_by_ns)
                    else pod_sas_by_ns.get(scope, set())
                )
                for target_sa in targets:
                    if target_sa != skey:
                        add_edge(skey, target_sa, "ESCL-007", f"Can exec/attach into running pod to steal {target_sa} token")

            # ESCL-008: Secrets read/list steals ServiceAccount tokens or webhook TLS keys
            if is_cluster and (_rule_grants(g, "", "secrets", "get") or _rule_grants(g, "", "secrets", "list")):
                add_edge(skey, "CLUSTER_ADMIN", "ESCL-008", "Cluster-wide secrets read/list exposes privileged credentials & tokens")

            # ESCL-010: MutatingWebhookConfiguration or nodes/proxy hijack
            if _rule_grants(g, "admissionregistration.k8s.io", "mutatingwebhookconfigurations", "create") or _rule_grants(g, "admissionregistration.k8s.io", "mutatingwebhookconfigurations", "patch"):
                add_edge(skey, "CLUSTER_ADMIN", "ESCL-010", "Can register MutatingWebhook to intercept all API requests/secrets")
            if _rule_grants(g, "", "nodes/proxy", "create") or _rule_grants(g, "", "nodes/proxy", "get"):
                add_edge(skey, "CLUSTER_ADMIN", "ESCL-010", "Can bypass API server RBAC/audit via kubelet nodes/proxy")

        # ESCL-009: Aggregate across all rules held by subject for CSR approval + signer approval
        has_csr_upd = any(_rule_grants(g, "certificates.k8s.io", "certificatesigningrequests/approval", "update") for g in g_list)
        has_signer_app = any(_rule_grants(g, "certificates.k8s.io", "signers", "approve") or _rule_grants(g, "certificates.k8s.io", "*", "*") for g in g_list)
        if has_csr_upd and has_signer_app:
            add_edge(skey, "CLUSTER_ADMIN", "ESCL-009", "Can approve CSRs for kubernetes.io/kube-apiserver-client -> system:masters cert")

    return graph


def find_escalation_paths(
    graph: Dict[str, List[Tuple[str, str, str]]],
    start_subject: str,
    target_node: str = "CLUSTER_ADMIN",
    max_depth: int = 5,
) -> List[List[Tuple[str, str, str, str]]]:
    """BFS shortest privilege-escalation path finder from start_subject to target_node."""
    paths: List[List[Tuple[str, str, str, str]]] = []
    queue: deque = deque([(start_subject, [])])
    visited_best: Dict[str, int] = {start_subject: 0}

    while queue:
        curr, path = queue.popleft()
        if len(path) >= max_depth:
            continue
        for nxt, rid, desc in graph.get(curr, []):
            new_path = path + [(curr, nxt, rid, desc)]
            if nxt == target_node:
                paths.append(new_path)
                continue
            if nxt not in visited_best or visited_best[nxt] >= len(new_path):
                visited_best[nxt] = len(new_path)
                queue.append((nxt, new_path))
    return paths


def audit_k8s_rbac(manifest: Dict[str, Any]) -> List[K8sFinding]:
    """
    Run full RBAC hygiene (RBAC-001..RBAC-030) and escalation graph analysis (ESCL-001..ESCL-010).
    """
    cluster = str(manifest.get("cluster_name", "default-cluster"))
    findings: List[K8sFinding] = []
    roles, cluster_roles, bindings = index_rbac_objects(manifest)
    grants = resolve_effective_permissions(manifest)

    # Check ClusterRole / Role definitions
    for cr_name, cr in cluster_roles.items():
        if cr.get("aggregationRule"):
            findings.append(K8sFinding(
                rule_id="RBAC-021", severity="MEDIUM", domain="RBAC", cluster=cluster, subject=f"ClusterRole:{cr_name}",
                message=f"Aggregated ClusterRole '{cr_name}' dynamically inherits rules via label selector.",
                remediation="Restrict ClusterRole create/label permissions so untrusted roles cannot inject rules into aggregation selectors.",
                evidence={"aggregationRule": cr["aggregationRule"]},
            ))

    # Binding-level checks
    for b in bindings:
        b_kind = b["_kind"]
        b_name = b.get("metadata", {}).get("name", "unnamed")
        b_ns = b.get("metadata", {}).get("namespace")
        ref = b.get("roleRef", {})
        ref_name = ref.get("name", "")
        ref_kind = ref.get("kind", "")

        for subj in b.get("subjects", []) or []:
            skey = _subject_key(subj, b_ns)
            sname = subj.get("name", "")
            skind = subj.get("kind", "")

            # RBAC-001: Unauthenticated or anonymous binding
            if sname in ("system:unauthenticated", "system:anonymous"):
                findings.append(K8sFinding(
                    rule_id="RBAC-001", severity="CRITICAL", domain="RBAC", cluster=cluster, subject=skey,
                    message=f"Binding '{b_name}' grants role '{ref_name}' to anonymous/unauthenticated users.",
                    remediation="Remove system:unauthenticated and system:anonymous from all RoleBindings/ClusterRoleBindings.",
                    evidence={"binding": b_name, "role": ref_name},
                ))

            # RBAC-002: Broad system:authenticated binding to non-discovery role
            if sname == "system:authenticated" and ref_name not in ("system:discovery", "system:public-info-viewer", "system:basic-user"):
                findings.append(K8sFinding(
                    rule_id="RBAC-002", severity="HIGH", domain="RBAC", cluster=cluster, subject=skey,
                    message=f"Binding '{b_name}' grants '{ref_name}' to every authenticated identity (system:authenticated).",
                    remediation="Bind roles strictly to dedicated OIDC groups or specific ServiceAccounts.",
                    evidence={"binding": b_name, "role": ref_name},
                ))

            # RBAC-003: cluster-admin bound to non-break-glass workload or user
            if ref_kind == "ClusterRole" and ref_name == "cluster-admin" and sname != "system:masters":
                findings.append(K8sFinding(
                    rule_id="RBAC-003", severity="CRITICAL", domain="RBAC", cluster=cluster, subject=skey,
                    message=f"Direct cluster-admin privilege granted to '{skey}' via '{b_name}'.",
                    remediation="Replace cluster-admin with namespace-scoped least-privilege Roles or time-bound JIT elevation.",
                    evidence={"binding": b_name},
                ))

            # RBAC-004: Default ServiceAccount given explicit RBAC permissions
            if skind == "ServiceAccount" and sname == "default":
                findings.append(K8sFinding(
                    rule_id="RBAC-004", severity="HIGH", domain="RBAC", cluster=cluster, subject=skey,
                    message=f"Default ServiceAccount '{skey}' bound to role '{ref_name}' via '{b_name}'.",
                    remediation="Create dedicated per-workload ServiceAccounts and leave 'default' unprivileged.",
                    evidence={"binding": b_name, "role": ref_name},
                ))

            # RBAC-005: Cross-namespace ServiceAccount bound in another namespace's RoleBinding
            if b_kind == "RoleBinding" and skind == "ServiceAccount" and subj.get("namespace") and b_ns and subj.get("namespace") != b_ns:
                findings.append(K8sFinding(
                    rule_id="RBAC-005", severity="MEDIUM", domain="RBAC", cluster=cluster, subject=skey,
                    message=f"Cross-namespace RoleBinding '{b_name}' in ns '{b_ns}' grants access to SA from ns '{subj.get('namespace')}'.",
                    remediation="Keep ServiceAccount bindings strictly within their owning namespace unless formally approved.",
                    evidence={"binding_ns": b_ns, "sa_ns": subj.get("namespace")},
                ))

    # Effective permission checks per subject (RBAC-006..RBAC-030)
    for skey, g_list in grants.items():
        emitted: Set[str] = set()

        def emit(rid: str, sev: str, msg: str, rem: str, ev: Dict[str, Any]) -> None:
            if rid not in emitted:
                emitted.add(rid)
                findings.append(K8sFinding(rid, sev, "RBAC", cluster, skey, msg, rem, ev))

        for g in g_list:
            verbs = g["verbs"]
            resources = g["resources"]
            groups = g["apiGroups"]
            scope = g["scope"]
            rnames = g["resourceNames"]

            if "*" in verbs:
                emit("RBAC-006", "HIGH", f"Wildcard verb '*' granted via '{g['role_name']}'.", "Enumerate exact required verbs (get, list, watch).", g)
            if "*" in resources:
                emit("RBAC-007", "HIGH", f"Wildcard resource '*' granted via '{g['role_name']}'.", "Specify explicit Kubernetes resource types.", g)
            if "*" in groups:
                emit("RBAC-008", "HIGH", f"Wildcard apiGroup '*' granted via '{g['role_name']}'.", "Pin exact API groups (e.g., '', 'apps', 'batch').", g)
            if _rule_grants(g, "", "secrets", "get") or _rule_grants(g, "", "secrets", "list") or _rule_grants(g, "", "secrets", "watch"):
                sev = "CRITICAL" if scope == "cluster" else "HIGH"
                if not rnames:
                    emit("RBAC-009", sev, f"Unscoped secrets read ({scope}) via '{g['role_name']}'.", "Restrict secrets access using resourceNames or external secret CSI driver.", g)
            if _rule_grants(g, "", "pods/exec", "create") or _rule_grants(g, "", "pods/attach", "create"):
                emit("RBAC-010", "HIGH", f"Interactive container pods/exec or pods/attach granted ({scope}).", "Restrict pods/exec to break-glass JIT roles with full audit capture.", g)
            if _rule_grants(g, "", "pods/portforward", "create"):
                emit("RBAC-011", "MEDIUM", f"pods/portforward granted ({scope}), bypassing ingress/NetworkPolicy.", "Remove pods/portforward from standard developer/workload roles.", g)
            if _rule_grants(g, "", "pods", "create") or _rule_grants(g, "apps", "daemonsets", "create"):
                emit("RBAC-012", "HIGH", f"Direct Pod/DaemonSet creation privilege ({scope}) enables node/SA pivot.", "Delegate workload creation to GitOps controllers with PSS restricted enforcement.", g)
            if _rule_grants(g, "rbac.authorization.k8s.io", "roles", "escalate") or _rule_grants(g, "rbac.authorization.k8s.io", "clusterroles", "escalate"):
                emit("RBAC-013", "CRITICAL", "RBAC 'escalate' verb bypasses Kubernetes privilege-escalation protection.", "Remove 'escalate' verb from all non-bootstrap roles.", g)
            if _rule_grants(g, "rbac.authorization.k8s.io", "roles", "bind") or _rule_grants(g, "rbac.authorization.k8s.io", "clusterroles", "bind"):
                emit("RBAC-014", "CRITICAL", "RBAC 'bind' verb allows binding arbitrary unowned Roles/ClusterRoles.", "Remove 'bind' verb and manage bindings via reviewed GitOps.", g)
            if any(_rule_grants(g, "rbac.authorization.k8s.io", r, v) for r in ("rolebindings", "clusterrolebindings") for v in ("create", "patch", "update")):
                emit("RBAC-015", "CRITICAL", f"Can create/modify RBAC bindings ({scope}).", "Lock RBAC binding mutation strictly to platform GitOps controller.", g)
            if any(_rule_grants(g, "", r, "impersonate") for r in ("users", "groups", "serviceaccounts")):
                emit("RBAC-016", "CRITICAL", "Impersonation privilege granted without narrow resourceNames scope.", "Eliminate impersonate verb or restrict strictly to named low-privilege identities.", g)
            if _rule_grants(g, "", "serviceaccounts/token", "create") and not rnames:
                emit("RBAC-017", "CRITICAL", f"Unrestricted ServiceAccount TokenRequest creation ({scope}).", "Remove serviceaccounts/token create or pin resourceNames.", g)
            if _rule_grants(g, "certificates.k8s.io", "certificatesigningrequests/approval", "update"):
                emit("RBAC-018", "CRITICAL", "CSR approval privilege can issue cluster-admin X.509 client certificates.", "Restrict CSR approval exclusively to kube-controller-manager.", g)
            if _rule_grants(g, "admissionregistration.k8s.io", "mutatingwebhookconfigurations", "create") or _rule_grants(g, "admissionregistration.k8s.io", "validatingwebhookconfigurations", "delete"):
                emit("RBAC-019", "CRITICAL", "Admission webhook tampering privilege can intercept traffic or disable policy gates.", "Lock webhook configurations to platform bootstrap controllers only.", g)
            if _rule_grants(g, "", "nodes/proxy", "get") or _rule_grants(g, "", "nodes/proxy", "create"):
                emit("RBAC-020", "CRITICAL", "nodes/proxy grants direct kubelet API access bypassing API server RBAC/audit.", "Remove nodes/proxy permission; use read-only nodes/stats or Prometheus scrape.", g)
            if _rule_grants(g, "", "persistentvolumes", "create") and scope == "cluster":
                emit("RBAC-022", "MEDIUM", "Cluster-wide PersistentVolume creation permits hostPath mount abuse.", "Use StorageClass dynamic provisioning and forbid manual hostPath PVs.", g)
            if _rule_grants(g, "", "nodes", "patch") or _rule_grants(g, "", "nodes", "update"):
                emit("RBAC-023", "HIGH", "Node mutation allows label/taint manipulation to redirect sensitive pods.", "Restrict node writes to kubelet NodeAuthorizer and cluster autoscaler.", g)
            if _rule_grants(g, "networking.k8s.io", "networkpolicies", "delete"):
                emit("RBAC-024", "HIGH", "NetworkPolicy deletion privilege can collapse namespace micro-segmentation.", "Manage NetworkPolicies via immutable GitOps; remove delete from workload roles.", g)
            if _rule_grants(g, "apiextensions.k8s.io", "customresourcedefinitions", "create") or _rule_grants(g, "apiextensions.k8s.io", "customresourcedefinitions", "patch"):
                emit("RBAC-025", "HIGH", "CRD mutation can inject conversion webhooks to hijack cluster objects.", "Restrict CRD lifecycle to cluster-platform pipelines.", g)
            if _rule_grants(g, "", "configmaps", "patch") and scope == "cluster":
                emit("RBAC-026", "HIGH", "Cluster-wide ConfigMap write can poison kube-system/coredns or aws-auth.", "Scope ConfigMap writes to dedicated application namespaces and resourceNames.", g)
            if _rule_grants(g, "policy", "podsecuritypolicies", "use") or _rule_grants(g, "", "namespaces", "patch"):
                emit("RBAC-027", "HIGH", "Namespace label mutation can downgrade Pod Security Admission from restricted to privileged.", "Protect namespace labels with ValidatingAdmissionPolicy.", g)
            if g.get("nonResourceURLs") and ("*" in g["nonResourceURLs"] or "/metrics" in g["nonResourceURLs"]):
                emit("RBAC-028", "MEDIUM", f"Broad nonResourceURLs access: {g['nonResourceURLs']}", "Limit nonResourceURLs strictly to /healthz or authenticated telemetry collectors.", g)
            if _rule_grants(g, "", "endpoints", "patch") or _rule_grants(g, "discovery.k8s.io", "endpointslices", "create"):
                emit("RBAC-029", "HIGH", "Manual Endpoint/EndpointSlice write enables cluster-internal traffic hijacking (CVE-2021-25740 class).", "Remove endpoints/endpointslices write permissions from non-controller principals.", g)

    # RBAC-030: Pods mounting ServiceAccount tokens unnecessarily
    for pod in manifest.get("pods", []) or []:
        if pod.get("automountServiceAccountToken", True) is True and pod.get("needs_k8s_api", False) is False:
            pname = f"{pod.get('namespace', 'default')}/{pod.get('name', 'pod')}"
            findings.append(K8sFinding(
                rule_id="RBAC-030", severity="MEDIUM", domain="RBAC", cluster=cluster, subject=f"Pod:{pname}",
                message=f"Pod '{pname}' automounts ServiceAccount token despite not requiring Kubernetes API access.",
                remediation="Set automountServiceAccountToken: false on ServiceAccount and PodSpec.",
                evidence={"pod": pname, "serviceAccountName": pod.get("serviceAccountName", "default")},
            ))

    # Multi-hop Escalation Graph analysis
    graph = build_escalation_graph(manifest)
    for skey in sorted(grants.keys()):
        if skey in ("Group:system:masters",):
            continue
        paths = find_escalation_paths(graph, skey, "CLUSTER_ADMIN", max_depth=4)
        if paths:
            shortest = min(paths, key=len)
            hop_summary = " -> ".join([shortest[0][0]] + [step[1] for step in shortest])
            top_rid = shortest[0][2]
            findings.append(K8sFinding(
                rule_id=top_rid,
                severity="CRITICAL",
                domain="ESCL",
                cluster=cluster,
                subject=skey,
                message=f"{len(shortest)}-hop privilege escalation path to CLUSTER_ADMIN detected: {hop_summary}",
                remediation="Break the escalation chain by removing intermediary bind/exec/token-mint/workload-create edges.",
                evidence={"hops": len(shortest), "chain": [{"from": a, "to": b, "rule": r, "via": d} for a, b, r, d in shortest]},
            ))

    return findings
