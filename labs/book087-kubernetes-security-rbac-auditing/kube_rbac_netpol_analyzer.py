#!/usr/bin/env python3
"""Zero-Dependency Kubernetes RBAC Privilege Graph & NetworkPolicy Analyzer.

Pure Python 3.11+ standard library static security analyzer for:
1. Kubernetes RBAC (`Role`, `ClusterRole`, `RoleBinding`, `ClusterRoleBinding`,
   `ServiceAccount`) privilege escalation graph construction and detection
   across 12 rules (RBAC-001 through RBAC-012).
2. Zero-Trust `NetworkPolicy` coverage gap analysis and `ValidatingAdmissionPolicy`
   / `ValidatingAdmissionPolicyBinding` enforcement auditing across 8 rules
   (NETPOL-001 through NETPOL-008).
3. Automatic generation of zero-trust hardening YAML patches for unprotected
   namespaces and fail-open admission policies.
4. Deterministic 0-100 risk score, JSON, OASIS SARIF 2.1.0, and CI gate CLI.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import sys
from pathlib import Path
from typing import Any

try:
    from kube_yaml_security_auditor import (
        SARIF_LEVEL,
        SEVERITY_ORDER,
        SEVERITY_PENALTY,
        WORKLOAD_KINDS,
        ParsedDocument,
        YAMLParseError,
        parse_yaml_documents,
    )
except ImportError:
    from .kube_yaml_security_auditor import (
        SARIF_LEVEL,
        SEVERITY_ORDER,
        SEVERITY_PENALTY,
        WORKLOAD_KINDS,
        ParsedDocument,
        YAMLParseError,
        parse_yaml_documents,
    )

__version__ = "1.0.0"

# =============================================================================
# Section 1: Rule Catalog (RBAC-001..012 & NETPOL-001..008)
# =============================================================================


@dataclasses.dataclass(frozen=True, slots=True)
class PolicyRule:
    rule_id: str
    title: str
    severity: str
    domain: str  # "rbac", "netpol", or "admission"
    description: str
    remediation: str


POLICY_RULES: dict[str, PolicyRule] = {
    "RBAC-001": PolicyRule(
        rule_id="RBAC-001",
        title="cluster-admin ClusterRole bound to subject",
        severity="CRITICAL",
        domain="rbac",
        description="Binding grants full cluster-admin superuser control across all namespaces and resources.",
        remediation="Replace cluster-admin with a scoped Role or least-privilege ClusterRole.",
    ),
    "RBAC-002": PolicyRule(
        rule_id="RBAC-002",
        title="Wildcard '*' used in RBAC verbs, resources, or apiGroups",
        severity="CRITICAL",
        domain="rbac",
        description="Wildcard permissions violate least privilege and automatically inherit future CRDs and subresources.",
        remediation="Enumerate explicit apiGroups, resources, and minimal verbs.",
    ),
    "RBAC-003": PolicyRule(
        rule_id="RBAC-003",
        title="Broad Secrets read access granted",
        severity="HIGH",
        domain="rbac",
        description="Role grants get/list/watch on secrets without resourceNames restriction, enabling credential harvesting.",
        remediation="Scope secret access to specific resourceNames or use external secret stores.",
    ),
    "RBAC-004": PolicyRule(
        rule_id="RBAC-004",
        title="Pod exec, attach, or portforward permitted",
        severity="CRITICAL",
        domain="rbac",
        description="Permission on pods/exec, pods/attach, or pods/portforward enables arbitrary code execution inside pods.",
        remediation="Remove pods/exec and pods/attach from workload roles; restrict break-glass access with JIT auditing.",
    ),
    "RBAC-005": PolicyRule(
        rule_id="RBAC-005",
        title="Direct RBAC escalation verbs (escalate, bind, impersonate)",
        severity="CRITICAL",
        domain="rbac",
        description="Subject can mint higher-privileged roles or impersonate cluster-admin identities.",
        remediation="Revoke escalate, bind, and impersonate verbs from non-control-plane principals.",
    ),
    "RBAC-006": PolicyRule(
        rule_id="RBAC-006",
        title="Control-plane, node proxy, CSR approval, or token minting access",
        severity="CRITICAL",
        domain="rbac",
        description="Access to nodes/proxy, certificatesigningrequests/approval, or serviceaccounts/token yields cluster takeover.",
        remediation="Remove control-plane administrative subresources from application and CI roles.",
    ),
    "RBAC-007": PolicyRule(
        rule_id="RBAC-007",
        title="Admission webhook or policy modification permitted",
        severity="CRITICAL",
        domain="rbac",
        description="Write access to validating/mutating webhook configurations or admission policies lets attackers bypass security gates.",
        remediation="Restrict webhook and ValidatingAdmissionPolicy write access exclusively to GitOps platform controllers.",
    ),
    "RBAC-008": PolicyRule(
        rule_id="RBAC-008",
        title="Unauthenticated or anonymous principal bound in RBAC",
        severity="CRITICAL",
        domain="rbac",
        description="Binding grants permissions to system:unauthenticated, system:anonymous, or overly broad system:authenticated.",
        remediation="Remove all non-discovery bindings for system:unauthenticated and system:anonymous.",
    ),
    "RBAC-009": PolicyRule(
        rule_id="RBAC-009",
        title="Workload creation or mutation enables indirect ServiceAccount takeover",
        severity="HIGH",
        domain="rbac",
        description="Write verbs on pods/deployments/daemonsets allow scheduling a pod mounting any ServiceAccount in scope.",
        remediation="Restrict workload write access to dedicated namespace-scoped deployers with Pod Security enforcement.",
    ),
    "RBAC-010": PolicyRule(
        rule_id="RBAC-010",
        title="Default ServiceAccount bound to privileges",
        severity="HIGH",
        domain="rbac",
        description="Binding assigns RBAC permissions to the 'default' ServiceAccount, exposing every unlabeled pod in that namespace.",
        remediation="Bind roles exclusively to dedicated per-workload ServiceAccounts.",
    ),
    "RBAC-011": PolicyRule(
        rule_id="RBAC-011",
        title="Cluster-scoped CRD or PersistentVolume mutation permitted",
        severity="MEDIUM",
        domain="rbac",
        description="Modifying CustomResourceDefinitions or PersistentVolumes can compromise cluster stability or host storage.",
        remediation="Confine CRD and PV lifecycle permissions to dedicated cluster-operator controllers.",
    ),
    "RBAC-012": PolicyRule(
        rule_id="RBAC-012",
        title="ServiceAccount auto-mounts tokens or binding references undefined role",
        severity="MEDIUM",
        domain="rbac",
        description="ServiceAccount omits automountServiceAccountToken: false or a Binding targets a missing Role/ClusterRole.",
        remediation="Set automountServiceAccountToken: false on ServiceAccounts and remove dangling RoleBindings.",
    ),
    "NETPOL-001": PolicyRule(
        rule_id="NETPOL-001",
        title="Namespace missing default-deny Ingress NetworkPolicy",
        severity="HIGH",
        domain="netpol",
        description="Without a default-deny ingress policy, all pods in the namespace accept traffic from any cluster endpoint.",
        remediation="Apply a namespace-wide NetworkPolicy with podSelector: {} and policyTypes: [Ingress] with no ingress rules.",
    ),
    "NETPOL-002": PolicyRule(
        rule_id="NETPOL-002",
        title="Namespace missing default-deny Egress NetworkPolicy",
        severity="HIGH",
        domain="netpol",
        description="Without a default-deny egress policy, compromised pods can exfiltrate data or reach cloud metadata endpoints.",
        remediation="Apply a default-deny egress NetworkPolicy and explicitly allow only required DNS and service destinations.",
    ),
    "NETPOL-003": PolicyRule(
        rule_id="NETPOL-003",
        title="Overly permissive 0.0.0.0/0, ::/0, or unrestricted peer in NetworkPolicy",
        severity="HIGH",
        domain="netpol",
        description="NetworkPolicy allows unrestricted internet/cluster traffic via 0.0.0.0/0, ::/0, or empty '{}' peer rules.",
        remediation="Restrict ipBlock CIDRs with explicit 'except' blocks (RFC1918 + 169.254.169.254/32) or use pod/namespace selectors.",
    ),
    "NETPOL-004": PolicyRule(
        rule_id="NETPOL-004",
        title="Egress policy missing explicit minimal DNS (UDP/TCP 53) constraint",
        severity="MEDIUM",
        domain="netpol",
        description="Namespace configures egress policies without a minimal UDP/TCP 53 DNS egress policy or omits port scoping.",
        remediation="Add a dedicated allow-coredns-egress policy scoped to kube-system CoreDNS pods on UDP/TCP port 53.",
    ),
    "NETPOL-005": PolicyRule(
        rule_id="NETPOL-005",
        title="Workload pods not matched by any NetworkPolicy",
        severity="HIGH",
        domain="netpol",
        description="One or more workloads in a namespace are not selected by any NetworkPolicy podSelector.",
        remediation="Ensure every namespace has a catch-all podSelector: {} policy and explicit per-app label policies.",
    ),
    "NETPOL-006": PolicyRule(
        rule_id="NETPOL-006",
        title="Empty namespaceSelector '{}' grants unrestricted cross-namespace access",
        severity="HIGH",
        domain="netpol",
        description="A NetworkPolicy peer uses namespaceSelector: {} without podSelector scoping, allowing all namespaces.",
        remediation="Match specific namespace labels (e.g., kubernetes.io/metadata.name) and target pod labels.",
    ),
    "NETPOL-007": PolicyRule(
        rule_id="NETPOL-007",
        title="ValidatingAdmissionPolicyBinding does not enforce Deny action",
        severity="MEDIUM",
        domain="admission",
        description="Admission binding only runs in Audit or Warn mode rather than actively denying non-compliant requests.",
        remediation="Include 'Deny' in validationActions once dry-run audit verification completes.",
    ),
    "NETPOL-008": PolicyRule(
        rule_id="NETPOL-008",
        title="ValidatingAdmissionPolicy uses fail-open failurePolicy: Ignore",
        severity="HIGH",
        domain="admission",
        description="failurePolicy: Ignore allows unvalidated resources into the cluster if policy evaluation encounters an error.",
        remediation="Set spec.failurePolicy: Fail on security-critical ValidatingAdmissionPolicy resources.",
    ),
}

WRITE_VERBS = frozenset({"create", "update", "patch", "delete", "deletecollection", "*"})
SECRET_READ_VERBS = frozenset({"get", "list", "watch", "*"})
WORKLOAD_RESOURCES = frozenset(
    {"pods", "deployments", "daemonsets", "statefulsets", "replicasets", "jobs", "cronjobs", "replicationcontrollers"}
)
WEBHOOK_RESOURCES = frozenset(
    {
        "validatingwebhookconfigurations",
        "mutatingwebhookconfigurations",
        "validatingadmissionpolicies",
        "validatingadmissionpolicybindings",
    }
)
CONTROL_PLANE_SUBRESOURCES = frozenset(
    {
        "nodes/proxy",
        "nodes/status",
        "certificatesigningrequests/approval",
        "serviceaccounts/token",
        "tokenreviews",
    }
)
EXEC_SUBRESOURCES = frozenset({"pods/exec", "pods/attach", "pods/portforward", "pods/ephemeralcontainers"})
ESCALATION_VERBS = frozenset({"escalate", "bind", "impersonate"})


@dataclasses.dataclass(slots=True)
class PolicyFinding:
    rule_id: str
    severity: str
    domain: str
    resource_kind: str
    resource_name: str
    namespace: str
    subject: str
    source: str
    line: int
    message: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(slots=True)
class SubjectPrivilegeSummary:
    subject_id: str
    kind: str
    name: str
    namespace: str
    blast_radius: str
    bindings: list[str]
    roles: list[str]
    escalation_vectors: list[str]

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(slots=True)
class ZeroTrustReport:
    files_scanned: int
    documents_parsed: int
    score: int
    findings: list[PolicyFinding]
    subject_graph: list[SubjectPrivilegeSummary]
    namespace_coverage: dict[str, dict[str, Any]]
    recommended_patches: dict[str, str]
    parse_errors: list[dict[str, Any]]

    def severity_counts(self) -> dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "kube_rbac_netpol_analyzer",
            "version": __version__,
            "summary": {
                "files_scanned": self.files_scanned,
                "documents_parsed": self.documents_parsed,
                "total_findings": len(self.findings),
                "score": self.score,
                "severity_counts": self.severity_counts(),
                "subjects_analyzed": len(self.subject_graph),
                "namespaces_analyzed": len(self.namespace_coverage),
                "parse_error_count": len(self.parse_errors),
            },
            "findings": [f.to_dict() for f in self.findings],
            "rbac_privilege_graph": [s.to_dict() for s in self.subject_graph],
            "namespace_network_coverage": self.namespace_coverage,
            "recommended_patches": self.recommended_patches,
            "parse_errors": self.parse_errors,
        }

    def to_sarif(self) -> dict[str, Any]:
        triggered = sorted({f.rule_id for f in self.findings})
        rules_meta: list[dict[str, Any]] = []
        for rid in triggered:
            pr = POLICY_RULES.get(rid)
            if not pr:
                continue
            rules_meta.append(
                {
                    "id": pr.rule_id,
                    "name": pr.title.replace(" ", ""),
                    "shortDescription": {"text": pr.title},
                    "fullDescription": {"text": pr.description},
                    "help": {"text": pr.remediation},
                    "defaultConfiguration": {"level": SARIF_LEVEL.get(pr.severity, "warning")},
                    "properties": {"severity": pr.severity, "domain": pr.domain},
                }
            )

        results: list[dict[str, Any]] = []
        for f in self.findings:
            subj = f" -> {f.subject}" if f.subject else ""
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": SARIF_LEVEL.get(f.severity, "warning"),
                    "message": {
                        "text": f"[{f.resource_kind}/{f.namespace}/{f.resource_name}{subj}] {f.message}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.source},
                                "region": {"startLine": max(1, f.line)},
                            }
                        }
                    ],
                    "properties": {"severity": f.severity, "domain": f.domain, "remediation": f.remediation},
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "kube-rbac-netpol-analyzer",
                            "version": __version__,
                            "informationUri": "https://laabe-studio.pages.dev/tools/",
                            "rules": rules_meta,
                        }
                    },
                    "results": results,
                }
            ],
        }


# =============================================================================
# Section 2: RBAC, NetworkPolicy & Admission Analyzer Engine
# =============================================================================


def _selector_matches_labels(selector: dict[str, Any] | None, labels: dict[str, str]) -> bool:
    """Evaluate Kubernetes LabelSelector (`matchLabels` and `matchExpressions`)."""
    if selector is None:
        return False
    if selector == {}:
        return True
    match_labels = selector.get("matchLabels")
    if isinstance(match_labels, dict):
        for k, v in match_labels.items():
            if labels.get(str(k)) != str(v):
                return False
    match_exprs = selector.get("matchExpressions")
    if isinstance(match_exprs, list):
        for expr in match_exprs:
            if not isinstance(expr, dict):
                continue
            key = str(expr.get("key") or "")
            op = str(expr.get("operator") or "")
            vals = [str(x) for x in (expr.get("values") or [])] if isinstance(expr.get("values"), list) else []
            present = key in labels
            val = labels.get(key)
            if op == "In" and (not present or val not in vals):
                return False
            if op == "NotIn" and present and val in vals:
                return False
            if op == "Exists" and not present:
                return False
            if op == "DoesNotExist" and present:
                return False
    return True


class KubeRBACNetPolAnalyzer:
    """Unified static analyzer for Kubernetes RBAC, NetworkPolicy, and ValidatingAdmissionPolicy."""

    def __init__(self, ignore_rules: set[str] | None = None) -> None:
        self.ignore_rules = {r.upper() for r in (ignore_rules or set())}

    def analyze_text(self, yaml_text: str, source: str = "<string>") -> ZeroTrustReport:
        try:
            docs = parse_yaml_documents(yaml_text, source=source)
        except YAMLParseError as exc:
            return ZeroTrustReport(
                files_scanned=1,
                documents_parsed=0,
                score=0,
                findings=[],
                subject_graph=[],
                namespace_coverage={},
                recommended_patches={},
                parse_errors=[{"source": source, "line": exc.line, "error": str(exc)}],
            )
        return self._analyze_documents(docs, files_scanned=1, parse_errors=[])

    def analyze_paths(self, paths: list[str | Path]) -> ZeroTrustReport:
        yaml_files: list[Path] = []
        for p in paths:
            path = Path(p)
            if path.is_file():
                yaml_files.append(path)
            elif path.is_dir():
                for root, dirs, files in os.walk(path):
                    dirs.sort()
                    for fname in sorted(files):
                        if fname.endswith((".yaml", ".yml")):
                            yaml_files.append(Path(root) / fname)

        all_docs: list[ParsedDocument] = []
        parse_errors: list[dict[str, Any]] = []
        for fp in yaml_files:
            try:
                text = fp.read_text(encoding="utf-8")
                all_docs.extend(parse_yaml_documents(text, source=str(fp)))
            except (OSError, YAMLParseError) as exc:
                line = exc.line if isinstance(exc, YAMLParseError) else 0
                parse_errors.append({"source": str(fp), "line": line, "error": str(exc)})

        return self._analyze_documents(all_docs, files_scanned=len(yaml_files), parse_errors=parse_errors)

    def _emit(
        self,
        findings: list[PolicyFinding],
        rule_id: str,
        kind: str,
        name: str,
        namespace: str,
        subject: str,
        doc: ParsedDocument,
        message: str,
    ) -> None:
        if rule_id in self.ignore_rules:
            return
        pr = POLICY_RULES[rule_id]
        findings.append(
            PolicyFinding(
                rule_id=rule_id,
                severity=pr.severity,
                domain=pr.domain,
                resource_kind=kind,
                resource_name=name,
                namespace=namespace,
                subject=subject,
                source=doc.source,
                line=doc.start_line,
                message=message,
                remediation=pr.remediation,
            )
        )

    def _analyze_documents(
        self,
        docs: list[ParsedDocument],
        files_scanned: int,
        parse_errors: list[dict[str, Any]],
    ) -> ZeroTrustReport:
        # Flatten List documents
        flat_docs: list[ParsedDocument] = []
        for doc in docs:
            if isinstance(doc.data, dict) and doc.data.get("kind") == "List" and isinstance(doc.data.get("items"), list):
                for item in doc.data["items"]:
                    if isinstance(item, dict):
                        flat_docs.append(ParsedDocument(item, doc.source, doc.doc_index, doc.start_line))
            elif isinstance(doc.data, dict):
                flat_docs.append(doc)

        # Partition resources by kind
        roles: dict[tuple[str, str, str], ParsedDocument] = {}  # (kind, namespace, name) -> doc
        bindings: list[ParsedDocument] = []
        service_accounts: list[ParsedDocument] = []
        netpols: list[ParsedDocument] = []
        namespaces: dict[str, ParsedDocument] = {}
        workloads: list[tuple[str, str, str, dict[str, str], ParsedDocument]] = []  # (kind, ns, name, pod_labels, doc)
        vaps: list[ParsedDocument] = []
        vap_bindings: list[ParsedDocument] = []

        for doc in flat_docs:
            data = doc.data
            kind = str(data.get("kind") or "")
            meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
            name = str(meta.get("name") or "<unnamed>")
            ns = str(meta.get("namespace") or "default")

            if kind == "Role":
                roles[("Role", ns, name)] = doc
            elif kind == "ClusterRole":
                roles[("ClusterRole", "", name)] = doc
            elif kind in ("RoleBinding", "ClusterRoleBinding"):
                bindings.append(doc)
            elif kind == "ServiceAccount":
                service_accounts.append(doc)
            elif kind == "NetworkPolicy":
                netpols.append(doc)
                namespaces.setdefault(ns, doc)
            elif kind == "Namespace":
                namespaces[name] = doc
            elif kind in WORKLOAD_KINDS:
                pod_labels = self._extract_pod_labels(kind, data, meta)
                workloads.append((kind, ns, name, pod_labels, doc))
                namespaces.setdefault(ns, doc)
            elif kind == "ValidatingAdmissionPolicy":
                vaps.append(doc)
            elif kind == "ValidatingAdmissionPolicyBinding":
                vap_bindings.append(doc)

        findings: list[PolicyFinding] = []
        role_risks: dict[tuple[str, str, str], list[str]] = {}

        # 1. Analyze Roles & ClusterRoles
        for role_key, rdoc in roles.items():
            risks = self._audit_role(role_key, rdoc, findings)
            role_risks[role_key] = risks

        # 2. Analyze ServiceAccounts
        for sadoc in service_accounts:
            self._audit_service_account(sadoc, findings)

        # 3. Analyze Bindings & Build RBAC Privilege Graph
        subject_graph = self._audit_bindings_and_build_graph(bindings, roles, role_risks, findings)

        # 4. Analyze NetworkPolicies & Namespace Coverage
        namespace_coverage, patches = self._audit_network_policies(namespaces, workloads, netpols, findings)

        # 5. Analyze ValidatingAdmissionPolicies & Bindings
        self._audit_admission_policies(vaps, vap_bindings, findings)

        score = 0 if (parse_errors and not flat_docs) else self._compute_score(findings)
        return ZeroTrustReport(
            files_scanned=files_scanned,
            documents_parsed=len(flat_docs),
            score=score,
            findings=findings,
            subject_graph=subject_graph,
            namespace_coverage=namespace_coverage,
            recommended_patches=patches,
            parse_errors=parse_errors,
        )

    @staticmethod
    def _extract_pod_labels(kind: str, data: dict[str, Any], meta: dict[str, Any]) -> dict[str, str]:
        if kind == "Pod":
            raw = meta.get("labels")
        elif kind == "CronJob":
            spec = data.get("spec") if isinstance(data.get("spec"), dict) else {}
            jt = spec.get("jobTemplate") if isinstance(spec.get("jobTemplate"), dict) else {}
            js = jt.get("spec") if isinstance(jt.get("spec"), dict) else {}
            tpl = js.get("template") if isinstance(js.get("template"), dict) else {}
            tmeta = tpl.get("metadata") if isinstance(tpl.get("metadata"), dict) else {}
            raw = tmeta.get("labels")
        else:
            spec = data.get("spec") if isinstance(data.get("spec"), dict) else {}
            tpl = spec.get("template") if isinstance(spec.get("template"), dict) else {}
            tmeta = tpl.get("metadata") if isinstance(tpl.get("metadata"), dict) else {}
            raw = tmeta.get("labels")
        if not isinstance(raw, dict):
            return {}
        return {str(k): str(v) for k, v in raw.items()}

    def _audit_role(
        self,
        role_key: tuple[str, str, str],
        doc: ParsedDocument,
        findings: list[PolicyFinding],
    ) -> list[str]:
        kind, ns, name = role_key
        ns_display = ns or "<cluster>"
        rules = doc.data.get("rules")
        vectors: list[str] = []

        if not isinstance(rules, list):
            return vectors

        for rule in rules:
            if not isinstance(rule, dict):
                continue
            api_groups = {str(x) for x in (rule.get("apiGroups") or [])} if isinstance(rule.get("apiGroups"), list) else set()
            resources = {str(x) for x in (rule.get("resources") or [])} if isinstance(rule.get("resources"), list) else set()
            verbs = {str(x) for x in (rule.get("verbs") or [])} if isinstance(rule.get("verbs"), list) else set()
            res_names = rule.get("resourceNames") if isinstance(rule.get("resourceNames"), list) else []

            # RBAC-002: Wildcard checks
            wildcards: list[str] = []
            if "*" in api_groups:
                wildcards.append("apiGroups")
            if "*" in resources:
                wildcards.append("resources")
            if "*" in verbs:
                wildcards.append("verbs")
            if wildcards:
                vectors.append(f"wildcard:{','.join(wildcards)}")
                self._emit(
                    findings,
                    "RBAC-002",
                    kind,
                    name,
                    ns_display,
                    "",
                    doc,
                    f"{kind} '{name}' uses wildcard '*' in {', '.join(wildcards)}.",
                )

            # RBAC-003: Secrets read without resourceNames scoping
            if ("secrets" in resources or "*" in resources) and (verbs & SECRET_READ_VERBS) and not res_names:
                vectors.append("secrets:read")
                self._emit(
                    findings,
                    "RBAC-003",
                    kind,
                    name,
                    ns_display,
                    "",
                    doc,
                    f"{kind} '{name}' grants broad secret read access ({sorted(verbs & SECRET_READ_VERBS)}) without resourceNames.",
                )

            # RBAC-004: pods/exec, pods/attach, pods/portforward
            exec_hits = resources & EXEC_SUBRESOURCES
            if exec_hits and (verbs & {"create", "get", "*"}):
                vectors.append(f"exec:{','.join(sorted(exec_hits))}")
                self._emit(
                    findings,
                    "RBAC-004",
                    kind,
                    name,
                    ns_display,
                    "",
                    doc,
                    f"{kind} '{name}' permits container execution/tunneling on {sorted(exec_hits)}.",
                )

            # RBAC-005: escalate / bind / impersonate
            esc_hits = verbs & ESCALATION_VERBS
            if esc_hits:
                vectors.append(f"rbac_escalation:{','.join(sorted(esc_hits))}")
                self._emit(
                    findings,
                    "RBAC-005",
                    kind,
                    name,
                    ns_display,
                    "",
                    doc,
                    f"{kind} '{name}' grants direct privilege escalation verbs: {sorted(esc_hits)}.",
                )

            # RBAC-006: Control-plane / node proxy / CSR approval / token minting
            cp_hits = resources & CONTROL_PLANE_SUBRESOURCES
            if cp_hits and (verbs & (WRITE_VERBS | {"get", "approve"})):
                vectors.append(f"control_plane:{','.join(sorted(cp_hits))}")
                self._emit(
                    findings,
                    "RBAC-006",
                    kind,
                    name,
                    ns_display,
                    "",
                    doc,
                    f"{kind} '{name}' grants control-plane takeover access on {sorted(cp_hits)}.",
                )

            # RBAC-007: Admission webhook / ValidatingAdmissionPolicy modification
            wh_hits = resources & WEBHOOK_RESOURCES
            if wh_hits and (verbs & WRITE_VERBS):
                vectors.append(f"admission_tamper:{','.join(sorted(wh_hits))}")
                self._emit(
                    findings,
                    "RBAC-007",
                    kind,
                    name,
                    ns_display,
                    "",
                    doc,
                    f"{kind} '{name}' allows modifying admission controls ({sorted(wh_hits)}).",
                )

            # RBAC-009: Workload creation/mutation
            wl_hits = resources & WORKLOAD_RESOURCES
            if wl_hits and (verbs & {"create", "update", "patch", "*"}):
                vectors.append(f"workload_write:{','.join(sorted(wl_hits))}")
                self._emit(
                    findings,
                    "RBAC-009",
                    kind,
                    name,
                    ns_display,
                    "",
                    doc,
                    f"{kind} '{name}' allows creating/mutating workloads ({sorted(wl_hits)}), enabling ServiceAccount escalation.",
                )

            # RBAC-011: CRD / PV mutation
            infra_hits = resources & {"customresourcedefinitions", "persistentvolumes"}
            if infra_hits and (verbs & WRITE_VERBS):
                vectors.append(f"cluster_infra:{','.join(sorted(infra_hits))}")
                self._emit(
                    findings,
                    "RBAC-011",
                    kind,
                    name,
                    ns_display,
                    "",
                    doc,
                    f"{kind} '{name}' allows mutating cluster-level {sorted(infra_hits)}.",
                )

        return sorted(set(vectors))

    def _audit_service_account(self, doc: ParsedDocument, findings: list[PolicyFinding]) -> None:
        meta = doc.data.get("metadata") if isinstance(doc.data.get("metadata"), dict) else {}
        name = str(meta.get("name") or "<unnamed>")
        ns = str(meta.get("namespace") or "default")
        if doc.data.get("automountServiceAccountToken") is not False:
            self._emit(
                findings,
                "RBAC-012",
                "ServiceAccount",
                name,
                ns,
                f"ServiceAccount:{ns}/{name}",
                doc,
                f"ServiceAccount '{ns}/{name}' does not set automountServiceAccountToken: false.",
            )

    def _audit_bindings_and_build_graph(
        self,
        bindings: list[ParsedDocument],
        roles: dict[tuple[str, str, str], ParsedDocument],
        role_risks: dict[tuple[str, str, str], list[str]],
        findings: list[PolicyFinding],
    ) -> list[SubjectPrivilegeSummary]:
        graph_map: dict[str, dict[str, Any]] = {}
        builtin_cluster_roles = {"cluster-admin", "admin", "edit", "view"}

        for doc in bindings:
            data = doc.data
            bkind = str(data.get("kind") or "")
            meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
            bname = str(meta.get("name") or "<unnamed>")
            bns = str(meta.get("namespace") or "default") if bkind == "RoleBinding" else "<cluster>"
            role_ref = data.get("roleRef") if isinstance(data.get("roleRef"), dict) else {}
            ref_kind = str(role_ref.get("kind") or "")
            ref_name = str(role_ref.get("name") or "")
            subjects = data.get("subjects") if isinstance(data.get("subjects"), list) else []

            # Check if referenced Role/ClusterRole exists in scanned manifests (skip well-known built-ins)
            lookup_key = (ref_kind, "" if ref_kind == "ClusterRole" else bns, ref_name)
            role_exists = lookup_key in roles or (ref_kind == "ClusterRole" and ref_name in builtin_cluster_roles)
            if ref_name and not role_exists:
                self._emit(
                    findings,
                    "RBAC-012",
                    bkind,
                    bname,
                    bns,
                    "",
                    doc,
                    f"{bkind} '{bname}' references undefined {ref_kind} '{ref_name}' in scanned manifests.",
                )

            inherited_vectors = list(role_risks.get(lookup_key, []))
            if ref_kind == "ClusterRole" and ref_name == "cluster-admin":
                inherited_vectors.append("cluster-admin")

            for subj in subjects:
                if not isinstance(subj, dict):
                    continue
                skind = str(subj.get("kind") or "Unknown")
                sname = str(subj.get("name") or "<unnamed>")
                sns = str(subj.get("namespace") or (bns if bkind == "RoleBinding" else "<cluster>"))
                subj_id = f"{skind}:{sns}/{sname}" if skind == "ServiceAccount" else f"{skind}:{sname}"

                entry = graph_map.setdefault(
                    subj_id,
                    {
                        "subject_id": subj_id,
                        "kind": skind,
                        "name": sname,
                        "namespace": sns if skind == "ServiceAccount" else "",
                        "bindings": set(),
                        "roles": set(),
                        "vectors": set(),
                        "is_cluster_scoped": False,
                    },
                )
                entry["bindings"].add(f"{bkind}/{bns}/{bname}")
                entry["roles"].add(f"{ref_kind}/{ref_name}")
                entry["vectors"].update(inherited_vectors)
                if bkind == "ClusterRoleBinding":
                    entry["is_cluster_scoped"] = True

                # RBAC-001: cluster-admin binding
                if ref_kind == "ClusterRole" and ref_name == "cluster-admin":
                    self._emit(
                        findings,
                        "RBAC-001",
                        bkind,
                        bname,
                        bns,
                        subj_id,
                        doc,
                        f"{bkind} '{bname}' binds ClusterRole 'cluster-admin' to {subj_id}.",
                    )

                # RBAC-008: Unauthenticated / anonymous / overly broad authenticated binding
                if sname in ("system:unauthenticated", "system:anonymous"):
                    entry["vectors"].add("anonymous_access")
                    self._emit(
                        findings,
                        "RBAC-008",
                        bkind,
                        bname,
                        bns,
                        subj_id,
                        doc,
                        f"{bkind} '{bname}' grants {ref_kind}/{ref_name} to {sname}.",
                    )
                elif sname == "system:authenticated" and (
                    ref_name in ("cluster-admin", "admin", "edit") or bool(inherited_vectors)
                ):
                    entry["vectors"].add("all_authenticated_privileged")
                    self._emit(
                        findings,
                        "RBAC-008",
                        bkind,
                        bname,
                        bns,
                        subj_id,
                        doc,
                        f"{bkind} '{bname}' grants elevated role '{ref_name}' to all 'system:authenticated' users.",
                    )

                # RBAC-010: default ServiceAccount bound to privileges
                if skind == "ServiceAccount" and sname == "default":
                    entry["vectors"].add("default_sa_bound")
                    self._emit(
                        findings,
                        "RBAC-010",
                        bkind,
                        bname,
                        bns,
                        subj_id,
                        doc,
                        f"{bkind} '{bname}' grants {ref_kind}/{ref_name} to the 'default' ServiceAccount in '{sns}'.",
                    )

        summaries: list[SubjectPrivilegeSummary] = []
        for subj_id in sorted(graph_map.keys()):
            info = graph_map[subj_id]
            vectors = sorted(info["vectors"])
            blast = self._classify_blast_radius(vectors, info["is_cluster_scoped"])
            summaries.append(
                SubjectPrivilegeSummary(
                    subject_id=subj_id,
                    kind=info["kind"],
                    name=info["name"],
                    namespace=info["namespace"],
                    blast_radius=blast,
                    bindings=sorted(info["bindings"]),
                    roles=sorted(info["roles"]),
                    escalation_vectors=vectors,
                )
            )
        return summaries

    @staticmethod
    def _classify_blast_radius(vectors: list[str], is_cluster_scoped: bool) -> str:
        vset = set(vectors)
        if "cluster-admin" in vset or any(v.startswith("wildcard:") for v in vset) and is_cluster_scoped:
            return "CLUSTER_ADMIN"
        if any(v.startswith(("rbac_escalation:", "control_plane:", "admission_tamper:")) for v in vset):
            return "CONTROL_PLANE_ESCALATION"
        if any(v.startswith(("exec:", "workload_write:")) for v in vset):
            return "CLUSTER_WORKLOAD_TAKEOVER" if is_cluster_scoped else "NAMESPACE_TAKEOVER"
        if "secrets:read" in vset:
            return "CLUSTER_DATA_EXFILTRATION" if is_cluster_scoped else "NAMESPACE_DATA_EXFILTRATION"
        return "MINIMAL"

    def _audit_network_policies(
        self,
        namespaces: dict[str, ParsedDocument],
        workloads: list[tuple[str, str, str, dict[str, str], ParsedDocument]],
        netpols: list[ParsedDocument],
        findings: list[PolicyFinding],
    ) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
        ns_netpols: dict[str, list[ParsedDocument]] = {ns: [] for ns in namespaces}
        for np_doc in netpols:
            meta = np_doc.data.get("metadata") if isinstance(np_doc.data.get("metadata"), dict) else {}
            ns = str(meta.get("namespace") or "default")
            ns_netpols.setdefault(ns, []).append(np_doc)
            namespaces.setdefault(ns, np_doc)

        coverage: dict[str, dict[str, Any]] = {}
        patches: dict[str, str] = {}

        for ns in sorted(namespaces.keys()):
            np_list = ns_netpols.get(ns, [])
            has_default_deny_ingress = False
            has_default_deny_egress = False
            has_explicit_dns_egress = False

            for np_doc in np_list:
                meta = np_doc.data.get("metadata") if isinstance(np_doc.data.get("metadata"), dict) else {}
                np_name = str(meta.get("name") or "<unnamed>")
                spec = np_doc.data.get("spec") if isinstance(np_doc.data.get("spec"), dict) else {}
                pod_sel = spec.get("podSelector")
                policy_types = (
                    [str(pt) for pt in spec.get("policyTypes")]
                    if isinstance(spec.get("policyTypes"), list)
                    else []
                )
                ingress_rules = spec.get("ingress")
                egress_rules = spec.get("egress")

                # Effective policyTypes per Kubernetes semantics
                if not policy_types:
                    policy_types = ["Ingress"]
                    if egress_rules is not None:
                        policy_types.append("Egress")

                is_catch_all = isinstance(pod_sel, dict) and pod_sel == {}
                if is_catch_all and "Ingress" in policy_types and not ingress_rules:
                    has_default_deny_ingress = True
                if is_catch_all and "Egress" in policy_types and not egress_rules:
                    has_default_deny_egress = True

                # Inspect ingress rules
                if isinstance(ingress_rules, list):
                    for irule in ingress_rules:
                        if not isinstance(irule, dict):
                            continue
                        if irule == {}:
                            self._emit(
                                findings,
                                "NETPOL-003",
                                "NetworkPolicy",
                                np_name,
                                ns,
                                "",
                                np_doc,
                                f"NetworkPolicy '{ns}/{np_name}' contains an empty ingress rule '{{}}' allowing all sources.",
                            )
                            continue
                        from_peers = irule.get("from")
                        if isinstance(from_peers, list):
                            self._check_netpol_peers(from_peers, "ingress", np_name, ns, np_doc, findings)

                # Inspect egress rules
                if isinstance(egress_rules, list):
                    for erule in egress_rules:
                        if not isinstance(erule, dict):
                            continue
                        if erule == {}:
                            self._emit(
                                findings,
                                "NETPOL-003",
                                "NetworkPolicy",
                                np_name,
                                ns,
                                "",
                                np_doc,
                                f"NetworkPolicy '{ns}/{np_name}' contains an empty egress rule '{{}}' allowing all destinations.",
                            )
                            continue
                        if self._is_dns_egress_rule(erule):
                            has_explicit_dns_egress = True
                        to_peers = erule.get("to")
                        if isinstance(to_peers, list):
                            self._check_netpol_peers(to_peers, "egress", np_name, ns, np_doc, findings)

            anchor_doc = namespaces[ns]
            if not has_default_deny_ingress:
                self._emit(
                    findings,
                    "NETPOL-001",
                    "Namespace",
                    ns,
                    ns,
                    "",
                    anchor_doc,
                    f"Namespace '{ns}' has no default-deny-ingress NetworkPolicy.",
                )
            if not has_default_deny_egress:
                self._emit(
                    findings,
                    "NETPOL-002",
                    "Namespace",
                    ns,
                    ns,
                    "",
                    anchor_doc,
                    f"Namespace '{ns}' has no default-deny-egress NetworkPolicy.",
                )
            elif not has_explicit_dns_egress:
                self._emit(
                    findings,
                    "NETPOL-004",
                    "Namespace",
                    ns,
                    ns,
                    "",
                    anchor_doc,
                    f"Namespace '{ns}' enables default-deny egress without a scoped UDP/TCP 53 DNS egress policy.",
                )

            # NETPOL-005: Check every workload in this namespace against NetworkPolicy podSelectors
            ns_workloads = [w for w in workloads if w[1] == ns]
            unprotected_workloads: list[str] = []
            for wkind, wns, wname, wlabels, wdoc in ns_workloads:
                covered = False
                for np_doc in np_list:
                    spec = np_doc.data.get("spec") if isinstance(np_doc.data.get("spec"), dict) else {}
                    psel = spec.get("podSelector") if isinstance(spec.get("podSelector"), dict) else None
                    if _selector_matches_labels(psel, wlabels):
                        covered = True
                        break
                if not covered:
                    unprotected_workloads.append(f"{wkind}/{wname}")
                    self._emit(
                        findings,
                        "NETPOL-005",
                        wkind,
                        wname,
                        wns,
                        "",
                        wdoc,
                        f"Workload '{wkind}/{wname}' in namespace '{wns}' is not selected by any NetworkPolicy.",
                    )

            coverage[ns] = {
                "network_policy_count": len(np_list),
                "default_deny_ingress": has_default_deny_ingress,
                "default_deny_egress": has_default_deny_egress,
                "explicit_dns_egress": has_explicit_dns_egress,
                "workloads_total": len(ns_workloads),
                "unprotected_workloads": unprotected_workloads,
            }

            if not (has_default_deny_ingress and has_default_deny_egress and has_explicit_dns_egress):
                patches[ns] = self._generate_zero_trust_netpol_patch(ns)

        return coverage, patches

    def _check_netpol_peers(
        self,
        peers: list[Any],
        direction: str,
        np_name: str,
        ns: str,
        doc: ParsedDocument,
        findings: list[PolicyFinding],
    ) -> None:
        for peer in peers:
            if not isinstance(peer, dict):
                continue
            if peer == {}:
                self._emit(
                    findings,
                    "NETPOL-003",
                    "NetworkPolicy",
                    np_name,
                    ns,
                    "",
                    doc,
                    f"NetworkPolicy '{ns}/{np_name}' {direction} peer is empty '{{}}', permitting all traffic.",
                )
                continue

            ip_block = peer.get("ipBlock")
            if isinstance(ip_block, dict):
                cidr = str(ip_block.get("cidr") or "")
                exc = ip_block.get("except") if isinstance(ip_block.get("except"), list) else []
                if cidr in ("0.0.0.0/0", "::/0") and not exc:
                    self._emit(
                        findings,
                        "NETPOL-003",
                        "NetworkPolicy",
                        np_name,
                        ns,
                        "",
                        doc,
                        f"NetworkPolicy '{ns}/{np_name}' {direction} allows '{cidr}' without 'except' exclusions.",
                    )

            ns_sel = peer.get("namespaceSelector")
            pod_sel = peer.get("podSelector")
            if isinstance(ns_sel, dict) and ns_sel == {} and pod_sel is None:
                self._emit(
                    findings,
                    "NETPOL-006",
                    "NetworkPolicy",
                    np_name,
                    ns,
                    "",
                    doc,
                    f"NetworkPolicy '{ns}/{np_name}' {direction} uses empty namespaceSelector '{{}}' without podSelector.",
                )

    @staticmethod
    def _is_dns_egress_rule(erule: dict[str, Any]) -> bool:
        ports = erule.get("ports")
        if not isinstance(ports, list) or not ports:
            return False
        for p in ports:
            if isinstance(p, dict) and str(p.get("port")) in ("53", "dns"):
                proto = str(p.get("protocol") or "TCP").upper()
                if proto in ("UDP", "TCP"):
                    return True
        return False

    @staticmethod
    def _generate_zero_trust_netpol_patch(namespace: str) -> str:
        lines = [
            "apiVersion: networking.k8s.io/v1",
            "kind: NetworkPolicy",
            "metadata:",
            "  name: default-deny-all",
            f"  namespace: {namespace}",
            "spec:",
            "  podSelector: {}",
            "  policyTypes:",
            "    - Ingress",
            "    - Egress",
            "---",
            "apiVersion: networking.k8s.io/v1",
            "kind: NetworkPolicy",
            "metadata:",
            "  name: allow-coredns-egress",
            f"  namespace: {namespace}",
            "spec:",
            "  podSelector: {}",
            "  policyTypes:",
            "    - Egress",
            "  egress:",
            "    - to:",
            "        - namespaceSelector:",
            "            matchLabels:",
            "              kubernetes.io/metadata.name: kube-system",
            "          podSelector:",
            "            matchLabels:",
            "              k8s-app: kube-dns",
            "      ports:",
            "        - protocol: UDP",
            "          port: 53",
            "        - protocol: TCP",
            "          port: 53",
        ]
        return "\n".join(lines) + "\n"

    def _audit_admission_policies(
        self,
        vaps: list[ParsedDocument],
        vap_bindings: list[ParsedDocument],
        findings: list[PolicyFinding],
    ) -> None:
        for doc in vaps:
            meta = doc.data.get("metadata") if isinstance(doc.data.get("metadata"), dict) else {}
            name = str(meta.get("name") or "<unnamed>")
            spec = doc.data.get("spec") if isinstance(doc.data.get("spec"), dict) else {}
            if str(spec.get("failurePolicy") or "Fail") == "Ignore":
                self._emit(
                    findings,
                    "NETPOL-008",
                    "ValidatingAdmissionPolicy",
                    name,
                    "<cluster>",
                    "",
                    doc,
                    f"ValidatingAdmissionPolicy '{name}' sets failurePolicy: Ignore (fail-open).",
                )

        for doc in vap_bindings:
            meta = doc.data.get("metadata") if isinstance(doc.data.get("metadata"), dict) else {}
            name = str(meta.get("name") or "<unnamed>")
            spec = doc.data.get("spec") if isinstance(doc.data.get("spec"), dict) else {}
            actions = (
                [str(a) for a in spec.get("validationActions")]
                if isinstance(spec.get("validationActions"), list)
                else []
            )
            if "Deny" not in actions:
                self._emit(
                    findings,
                    "NETPOL-007",
                    "ValidatingAdmissionPolicyBinding",
                    name,
                    "<cluster>",
                    "",
                    doc,
                    f"ValidatingAdmissionPolicyBinding '{name}' validationActions {actions} does not include 'Deny'.",
                )

    @staticmethod
    def _compute_score(findings: list[PolicyFinding]) -> int:
        penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
        return max(0, 100 - penalty)


# =============================================================================
# Section 3: CLI & Text Formatting
# =============================================================================


def format_text_report(report: ZeroTrustReport) -> str:
    counts = report.severity_counts()
    lines = [
        "Kubernetes RBAC Privilege Graph & Zero-Trust NetworkPolicy Report",
        f"Files: {report.files_scanned} | Documents: {report.documents_parsed} | "
        f"Subjects: {len(report.subject_graph)} | Namespaces: {len(report.namespace_coverage)}",
        f"Zero-Trust Score: {report.score}/100 | Findings: {len(report.findings)} "
        f"(CRITICAL={counts['CRITICAL']}, HIGH={counts['HIGH']}, MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']})",
        "-" * 78,
    ]
    if report.parse_errors:
        lines.append("PARSE ERRORS:")
        for err in report.parse_errors:
            lines.append(f"  [ERROR] {err['source']}:{err['line']} - {err['error']}")
        lines.append("-" * 78)

    if report.subject_graph:
        lines.append("RBAC SUBJECT BLAST RADIUS:")
        for s in report.subject_graph:
            vecs = ", ".join(s.escalation_vectors) if s.escalation_vectors else "none"
            lines.append(f"  - {s.subject_id} [{s.blast_radius}] roles={s.roles} vectors={vecs}")
        lines.append("-" * 78)

    if not report.findings:
        lines.append("PASS: No RBAC, NetworkPolicy, or AdmissionPolicy violations detected.")
    else:
        for f in report.findings:
            subj = f" -> {f.subject}" if f.subject else ""
            lines.append(f"[{f.severity:8s}] {f.rule_id} ({f.source}:{f.line}) {f.resource_kind}/{f.namespace}/{f.resource_name}{subj}")
            lines.append(f"           {f.message}")
            lines.append(f"           Fix: {f.remediation}")
    return "\n".join(lines)


def evaluate_exit_code(report: ZeroTrustReport, fail_on: str, min_score: int) -> int:
    if report.parse_errors:
        return 2
    if report.score < min_score:
        return 1
    if fail_on != "none":
        threshold = SEVERITY_ORDER[fail_on.upper()]
        if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in report.findings):
            return 1
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kube_rbac_netpol_analyzer",
        description="Zero-dependency Kubernetes RBAC Privilege Graph & NetworkPolicy Zero-Trust Analyzer.",
    )
    parser.add_argument("paths", nargs="+", help="YAML manifest files or directories to analyze.")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    parser.add_argument("--output", default="", help="Optional output file path.")
    parser.add_argument("--emit-patches-dir", default="", help="Optional directory to write generated NetworkPolicy patches.")
    parser.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "none"), default="high")
    parser.add_argument("--min-score", type=int, default=0)
    parser.add_argument("--ignore-rules", default="")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    ignore_rules = {r.strip() for r in args.ignore_rules.split(",") if r.strip()}
    analyzer = KubeRBACNetPolAnalyzer(ignore_rules=ignore_rules)
    report = analyzer.analyze_paths(args.paths)

    if args.emit_patches_dir and report.recommended_patches:
        out_dir = Path(args.emit_patches_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        for ns, patch_yaml in report.recommended_patches.items():
            (out_dir / f"zero-trust-netpol-{ns}.yaml").write_text(patch_yaml, encoding="utf-8")

    if args.format == "json":
        rendered = json.dumps(report.to_dict(), indent=2)
    elif args.format == "sarif":
        rendered = json.dumps(report.to_sarif(), indent=2)
    else:
        rendered = format_text_report(report)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    return evaluate_exit_code(report, fail_on=args.fail_on, min_score=args.min_score)


if __name__ == "__main__":
    sys.exit(main())
