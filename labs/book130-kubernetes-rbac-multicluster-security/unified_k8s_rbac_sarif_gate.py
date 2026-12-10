#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Unified Kubernetes RBAC & Multi-Cluster Security SARIF 2.1.0 CI Gate
(Book130 130th Edition / LS-63 / tool_103).
Returns deterministic exit codes: 0 (clean/low), 1 (MEDIUM/HIGH), 2 (CRITICAL).
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Tuple

from k8s_multicluster_policy_auditor import audit_multicluster_fleet
from k8s_rbac_graph_auditor import K8sFinding, audit_k8s_rbac

SARIF_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}


def findings_to_sarif(findings: List[K8sFinding], tool_version: str = "1.30.0") -> Dict[str, Any]:
    """Export Kubernetes RBAC / Escalation / Multi-Cluster findings to OASIS SARIF 2.1.0."""
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in findings:
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "name": f"{f.domain}_{f.rule_id.replace('-', '_')}",
                "shortDescription": {"text": f"Kubernetes {f.domain} rule {f.rule_id}"},
                "help": {"text": f.remediation},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(f.severity, "warning")},
            }
        results.append({
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL_MAP.get(f.severity, "warning"),
            "message": {"text": f"[{f.cluster}] {f.subject}: {f.message} | Remediation: {f.remediation}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f"k8s://{f.cluster}/{f.subject}"},
                }
            }],
            "properties": {
                "severity": f.severity,
                "domain": f.domain,
                "cluster": f.cluster,
                "subject": f.subject,
                "evidence": f.evidence,
            },
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "LaabeStudio-K8s-RBAC-MultiCluster-Auditor",
                    "version": tool_version,
                    "informationUri": "https://laabe-studio.pages.dev/tools/",
                    "rules": list(rules_map.values()),
                }
            },
            "results": results,
        }],
    }


def evaluate_fleet(fleet: Dict[str, Any]) -> Tuple[int, List[K8sFinding], Dict[str, Any]]:
    """Run complete per-cluster RBAC + Escalation Graph + Multi-Cluster Federation audit."""
    all_findings: List[K8sFinding] = []
    for cluster in fleet.get("clusters", []) or []:
        rbac_manifest = cluster.get("rbac_manifest")
        if rbac_manifest:
            m = dict(rbac_manifest)
            m.setdefault("cluster_name", cluster.get("cluster_name", "unnamed-cluster"))
            all_findings.extend(audit_k8s_rbac(m))
    all_findings.extend(audit_multicluster_fleet(fleet))

    sevs = {f.severity for f in all_findings}
    if "CRITICAL" in sevs:
        code = 2
    elif "HIGH" in sevs or "MEDIUM" in sevs:
        code = 1
    else:
        code = 0

    return code, all_findings, findings_to_sarif(all_findings)


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 2:
        print("Usage: python3 -B unified_k8s_rbac_sarif_gate.py <fleet.json>")
        sys.exit(2)
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        payload = json.load(fh)
    rc, _, sarif_doc = evaluate_fleet(payload)
    print(json.dumps(sarif_doc, indent=2))
    sys.exit(rc)
