#!/usr/bin/env python3
"""Unified Kubernetes NetworkPolicy & GraphQL Complexity CI Gate (SARIF 2.1.0).

Pure Python 3.11+ standard-library orchestrator that:
  1. Executes K8sNetworkPolicyAuditor (NETPOL-001..NETPOL-020) across YAML manifests.
  2. Executes GraphQLComplexityAuditor (GQL-001..GQL-020) across GraphQL operations.
  3. Enforces cross-layer defense-in-depth rule BIND-001 binding GraphQL gateway pods
     to default-deny ingress/egress, scoped CoreDNS, IMDS isolation, and audited queries.
  4. Emits OASIS SARIF 2.1.0 JSON reports and deterministic CI exit codes:
       0 = clean (zero violations at or above threshold)
       1 = policy/security violations found
       2 = malformed input / file error / runtime error
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from graphql_complexity_auditor import (
    GQL_RULE_CATALOG,
    ComplexityConfig,
    GraphQLComplexityAuditor,
    GraphQLSyntaxError,
    OperationMetrics,
)
from k8s_netpol_auditor import (
    NETPOL_RULE_CATALOG,
    SEVERITY_ORDER,
    AuditFinding,
    K8sNetworkPolicyAuditor,
    PodSpec,
    YAMLParseError,
    effective_policy_types,
    is_default_deny_egress,
    is_default_deny_ingress,
    matches_label_selector,
)

BIND_RULE_CATALOG: Dict[str, Dict[str, str]] = {
    "BIND-001": {
        "severity": "CRITICAL",
        "category": "Cross-Layer Defense-in-Depth",
        "title": "GraphQL gateway workload lacks full NetworkPolicy + Query Complexity governance binding",
        "remediation": (
            "Ensure every GraphQL gateway pod sits in a default-deny Ingress/Egress namespace "
            "with scoped CoreDNS, blocked IMDS 169.254.169.254/32, explicit pod selection, and "
            "an audited GraphQL operation catalog free of CRITICAL complexity/DoS findings."
        ),
    }
}

ALL_RULES_CATALOG: Dict[str, Dict[str, str]] = {
    **NETPOL_RULE_CATALOG,
    **GQL_RULE_CATALOG,
    **BIND_RULE_CATALOG,
}

TOOL_NAME = "NetPolGuard-GraphQLShield-Gate"
TOOL_VERSION = "1.0.0"
TOOL_URI = "https://laabe-studio.pages.dev/tools/"

CRITICAL_GQL_GATE_RULES = frozenset({"GQL-001", "GQL-002", "GQL-003", "GQL-004", "GQL-009", "GQL-015"})


def is_graphql_gateway_pod(pod: PodSpec) -> bool:
    """Identify Kubernetes workloads operating as GraphQL gateways."""
    labels = pod.labels
    if labels.get("app.kubernetes.io/component") == "graphql-gateway":
        return True
    if labels.get("graphql.security/enabled", "").lower() == "true":
        return True
    if "graphql" in pod.name.lower() or "graphql" in labels.get("app", "").lower():
        return True
    return False


def evaluate_cross_layer_binding(
    yaml_sources: Sequence[Tuple[str, str]],
    netpol_findings: Sequence[AuditFinding],
    gql_sources: Sequence[Tuple[str, str]],
    gql_findings: Sequence[AuditFinding],
) -> List[AuditFinding]:
    """Enforce BIND-001 across parsed Kubernetes manifests and GraphQL query catalogs."""
    auditor = K8sNetworkPolicyAuditor()
    all_policies: List[Dict[str, Any]] = []
    gateway_pods: List[Tuple[str, PodSpec]] = []

    for fpath, text in yaml_sources:
        policies, _, pods = auditor.extract_resources(text)
        all_policies.extend(pol for _, pol in policies)
        for pod in pods:
            if is_graphql_gateway_pod(pod):
                gateway_pods.append((fpath, pod))

    if not gateway_pods:
        return []

    findings: List[AuditFinding] = []
    meta = BIND_RULE_CATALOG["BIND-001"]

    # Map namespace -> policies
    policies_by_ns: Dict[str, List[Dict[str, Any]]] = {}
    for pol in all_policies:
        p_meta = pol.get("metadata") or {}
        ns = str(p_meta.get("namespace") or "default")
        policies_by_ns.setdefault(ns, []).append(pol)

    # Check GraphQL-side critical findings
    critical_gql_hits = [f for f in gql_findings if f.rule_id in CRITICAL_GQL_GATE_RULES]

    for fpath, pod in gateway_pods:
        ns = pod.namespace
        ns_pols = policies_by_ns.get(ns, [])
        gaps: List[str] = []

        if not any(is_default_deny_ingress(p) for p in ns_pols):
            gaps.append(f"namespace '{ns}' missing default-deny Ingress")
        if not any(is_default_deny_egress(p) for p in ns_pols):
            gaps.append(f"namespace '{ns}' missing default-deny Egress")

        # Check pod selection for Ingress & Egress
        in_sel = any(
            "Ingress" in effective_policy_types(p.get("spec") or {})
            and matches_label_selector((p.get("spec") or {}).get("podSelector"), pod.labels)
            for p in ns_pols
        )
        eg_sel = any(
            "Egress" in effective_policy_types(p.get("spec") or {})
            and matches_label_selector((p.get("spec") or {}).get("podSelector"), pod.labels)
            for p in ns_pols
        )
        if not in_sel or not eg_sel:
            gaps.append("gateway pod not selected by both Ingress and Egress policies")

        # Check namespace CoreDNS / IMDS findings
        ns_dns_missing = any(
            f.rule_id in ("NETPOL-004", "NETPOL-005") and (f"Namespace/{ns}" == f.resource or f"/{ns}/" in f.resource)
            for f in netpol_findings
        )
        if ns_dns_missing:
            gaps.append(f"namespace '{ns}' has CoreDNS egress gap (NETPOL-004/005)")

        ns_imds_exposed = any(
            f.rule_id == "NETPOL-006" and f"/{ns}/" in f.resource
            for f in netpol_findings
        )
        if ns_imds_exposed:
            gaps.append(f"namespace '{ns}' exposes Cloud IMDS 169.254.169.254/32 (NETPOL-006)")

        # Check GraphQL query governance binding
        if len(gql_sources) == 0:
            gaps.append("no GraphQL operation catalog audited for gateway")
        elif critical_gql_hits:
            hit_ids = sorted({f.rule_id for f in critical_gql_hits})
            gaps.append(f"exposed GraphQL operations have critical DoS violations ({', '.join(hit_ids)})")

        if gaps:
            findings.append(
                AuditFinding(
                    rule_id="BIND-001",
                    severity=meta["severity"],
                    category=meta["category"],
                    resource=f"GraphQLGateway/{ns}/{pod.name}",
                    file_path=fpath,
                    line=pod.line,
                    message=f"GraphQL gateway '{ns}/{pod.name}' violates cross-layer BIND-001: {'; '.join(gaps)}.",
                    remediation=meta["remediation"],
                )
            )

    return findings


def _sarif_level(severity: str) -> str:
    sev = severity.upper()
    if sev in ("CRITICAL", "HIGH"):
        return "error"
    if sev == "MEDIUM":
        return "warning"
    return "note"


def _fingerprint(finding: AuditFinding) -> str:
    raw = f"{finding.rule_id}|{finding.file_path}|{finding.line}|{finding.resource}|{finding.message}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def to_sarif_210(findings: Sequence[AuditFinding]) -> Dict[str, Any]:
    """Serialize findings into an OASIS SARIF 2.1.0 compliant JSON object."""
    used_rule_ids = sorted({f.rule_id for f in findings})
    rules_section: List[Dict[str, Any]] = []
    for rid in used_rule_ids:
        meta = ALL_RULES_CATALOG.get(
            rid,
            {"severity": "MEDIUM", "category": "Security", "title": rid, "remediation": ""},
        )
        rules_section.append(
            {
                "id": rid,
                "name": rid.replace("-", "_"),
                "shortDescription": {"text": meta["title"]},
                "help": {"text": meta["remediation"]},
                "defaultConfiguration": {"level": _sarif_level(meta["severity"])},
                "properties": {
                    "severity": meta["severity"],
                    "category": meta["category"],
                    "tags": ["security", "zero-dependency", meta["category"].lower().replace(" ", "-")],
                },
            }
        )

    results_section: List[Dict[str, Any]] = []
    for f in findings:
        results_section.append(
            {
                "ruleId": f.rule_id,
                "level": _sarif_level(f.severity),
                "message": {"text": f"[{f.resource}] {f.message}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {"startLine": max(1, int(f.line))},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": _fingerprint(f)},
                "properties": {
                    "severity": f.severity,
                    "resource": f.resource,
                    "remediation": f.remediation,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": TOOL_URI,
                        "rules": rules_section,
                    }
                },
                "results": results_section,
            }
        ],
    }


def run_unified_audit(
    yaml_sources: Sequence[Tuple[str, str]],
    gql_sources: Sequence[Tuple[str, str]],
    gql_config: Optional[ComplexityConfig] = None,
) -> Tuple[List[AuditFinding], List[OperationMetrics]]:
    """Run NetworkPolicy + GraphQL + BIND-001 cross-layer audit in memory."""
    netpol_auditor = K8sNetworkPolicyAuditor()
    gql_auditor = GraphQLComplexityAuditor(config=gql_config)

    netpol_findings: List[AuditFinding] = []
    if yaml_sources:
        # Audit each YAML file; if multiple files share cluster context, also combine for cluster-wide baseline
        if len(yaml_sources) == 1:
            fpath, content = yaml_sources[0]
            netpol_findings.extend(netpol_auditor.audit_yaml(content, file_path=fpath))
        else:
            combined_parts: List[str] = []
            for fpath, content in yaml_sources:
                combined_parts.append(content)
            combined_yaml = "\n---\n".join(combined_parts)
            netpol_findings.extend(netpol_auditor.audit_yaml(combined_yaml, file_path=yaml_sources[0][0]))

    gql_findings: List[AuditFinding] = []
    all_metrics: List[OperationMetrics] = []
    for fpath, content in gql_sources:
        f_list, m_list = gql_auditor.audit_query(content, file_path=fpath)
        gql_findings.extend(f_list)
        all_metrics.extend(m_list)

    bind_findings = evaluate_cross_layer_binding(
        yaml_sources=yaml_sources,
        netpol_findings=netpol_findings,
        gql_sources=gql_sources,
        gql_findings=gql_findings,
    )

    all_findings = netpol_findings + gql_findings + bind_findings
    all_findings.sort(key=lambda x: (-SEVERITY_ORDER.get(x.severity, 0), x.rule_id, x.file_path, x.line))
    return all_findings, all_metrics


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint returning deterministic exit codes 0 (clean), 1 (violations), 2 (error)."""
    parser = argparse.ArgumentParser(
        prog="netpol-graphql-ci-gate",
        description="Zero-dependency K8s NetworkPolicy & GraphQL Complexity SARIF 2.1.0 CI Gate.",
    )
    parser.add_argument("--k8s", nargs="*", default=[], help="Kubernetes YAML manifest file(s)")
    parser.add_argument("--graphql", nargs="*", default=[], help="GraphQL query/operation file(s)")
    parser.add_argument("--sarif-out", default="", help="Optional path to write SARIF 2.1.0 JSON report")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        help="Minimum severity triggering exit code 1 (default: HIGH)",
    )
    parser.add_argument("--max-depth", type=int, default=7, help="Maximum GraphQL AST depth (default: 7)")
    parser.add_argument("--max-complexity", type=int, default=1000, help="Maximum GraphQL weighted cost (default: 1000)")
    parser.add_argument("--json", action="store_true", help="Print SARIF JSON to stdout")

    args = parser.parse_args(list(argv) if argv is not None else None)

    if not args.k8s and not args.graphql:
        sys.stderr.write("ERROR: Provide at least one --k8s or --graphql input file.\n")
        return 2

    yaml_sources: List[Tuple[str, str]] = []
    gql_sources: List[Tuple[str, str]] = []

    try:
        for path_str in args.k8s:
            p = Path(path_str)
            if not p.is_file():
                sys.stderr.write(f"ERROR: Kubernetes manifest file not found: {path_str}\n")
                return 2
            yaml_sources.append((str(p), p.read_text(encoding="utf-8")))

        for path_str in args.graphql:
            p = Path(path_str)
            if not p.is_file():
                sys.stderr.write(f"ERROR: GraphQL file not found: {path_str}\n")
                return 2
            gql_sources.append((str(p), p.read_text(encoding="utf-8")))

        cfg = ComplexityConfig(max_depth=args.max_depth, max_complexity=args.max_complexity)
        findings, _ = run_unified_audit(yaml_sources, gql_sources, gql_config=cfg)
    except (YAMLParseError, GraphQLSyntaxError, OSError, ValueError) as exc:
        sys.stderr.write(f"ERROR: Malformed input or runtime failure: {exc}\n")
        return 2

    sarif_doc = to_sarif_210(findings)
    if args.sarif_out:
        Path(args.sarif_out).write_text(json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8")

    if args.json:
        sys.stdout.write(json.dumps(sarif_doc, indent=2) + "\n")
    else:
        for f in findings:
            sys.stdout.write(f"[{f.severity}] {f.rule_id} ({f.file_path}:{f.line}) {f.resource}: {f.message}\n")

    threshold = SEVERITY_ORDER[args.fail_on]
    blocking = [f for f in findings if SEVERITY_ORDER.get(f.severity, 0) >= threshold]
    return 1 if blocking else 0


if __name__ == "__main__":
    raise SystemExit(main())
