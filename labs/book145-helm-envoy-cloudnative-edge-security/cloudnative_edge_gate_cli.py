#!/usr/bin/env python3
"""
cloudnative_edge_gate_cli.py - Unified Cloud-Native Edge Security Gate CLI
Part of Book145: Helm, Envoy & Cloud-Native Edge Security Playbook
Aligned with Laabe Studio LS-73 (HelmChartSecGuard Pro) & LS-74 (EnvoyEdgeZeroTrust Pro)

Pure Python 3.11+ standard library implementation.
Orchestrates:
  - helm_chart_auditor.py (20 rules: HELM-001..HELM-020)
  - envoy_edge_auditor.py (20 rules: ENVOY-001..ENVOY-020)
  - k8s_gateway_mtls_auditor.py (15 rules: EDGE-001..EDGE-015)
  - Cross-layer correlation engine (5 rules: EDGECROSS-001..EDGECROSS-005)
Outputs native OASIS SARIF 2.1.0, JSON, and Markdown audit reports with strict CI gate exit codes.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import json
import sys
from pathlib import Path
from typing import Any

from envoy_edge_auditor import RULE_CATALOG as ENVOY_RULES, audit_envoy_path
from helm_chart_auditor import RULE_CATALOG as HELM_RULES, audit_helm_chart
from k8s_gateway_mtls_auditor import RULE_CATALOG as EDGE_RULES, audit_gateway_mtls_path


TOOL_NAME = "CloudNativeEdgeGate"
TOOL_VERSION = "1.0.0"
TOOL_INFO_URI = "https://laabe-studio.pages.dev/tools/"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SEVERITY_RANK: dict[str, int] = {
    "NONE": 99,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

CROSS_RULE_CATALOG: dict[str, dict[str, Any]] = {
    "EDGECROSS-001": {
        "title": "Edge-to-Host Privilege Escalation Chain",
        "severity": "CRITICAL",
        "domain": "Cross-Layer Exposure Chain",
        "remediation": "Enforce Envoy TLS + RBAC at the edge AND remove privileged/host-namespace flags from Helm workloads.",
        "trigger_sets": ({"ENVOY-001", "ENVOY-007"}, {"HELM-001", "HELM-006"}),
    },
    "EDGECROSS-002": {
        "title": "Zero-Trust Mutual TLS Collapse Chain",
        "severity": "CRITICAL",
        "domain": "Cross-Layer Transport Collapse",
        "remediation": "Enforce STRICT PeerAuthentication, ISTIO_MUTUAL DestinationRules, Envoy mTLS, and restricted egress NetworkPolicy.",
        "trigger_sets": ({"EDGE-002", "EDGE-010"}, {"ENVOY-004", "ENVOY-005"}, {"EDGE-006"}),
    },
    "EDGECROSS-003": {
        "title": "Control-Plane & Supply-Chain Takeover Chain",
        "severity": "CRITICAL",
        "domain": "Cross-Layer Control Plane",
        "remediation": "Bind Envoy admin to loopback, verify Wasm/Lua extensions, eliminate cluster-admin RBAC, and remove untrusted tpl calls.",
        "trigger_sets": ({"ENVOY-006", "ENVOY-012"}, {"HELM-016", "HELM-017"}),
    },
    "EDGECROSS-004": {
        "title": "Cross-Namespace Credential & Route Hijack Chain",
        "severity": "HIGH",
        "domain": "Cross-Layer Isolation Breach",
        "remediation": "Restrict Gateway allowedRoutes and ReferenceGrant targets while removing plaintext secrets and auto-mounted SA tokens.",
        "trigger_sets": ({"EDGE-001", "EDGE-008"}, {"HELM-009", "HELM-010"}),
    },
    "EDGECROSS-005": {
        "title": "Edge Availability & Path-Bypass Amplification Chain",
        "severity": "HIGH",
        "domain": "Cross-Layer Resilience & Routing",
        "remediation": "Enable Envoy path normalization, rate limits, and timeouts alongside Helm resource limits and NetworkPolicy.",
        "trigger_sets": ({"ENVOY-010", "ENVOY-016"}, {"ENVOY-008", "ENVOY-014"}, {"HELM-011", "HELM-012"}),
    },
}

ALL_RULES: dict[str, dict[str, str]] = {
    **HELM_RULES,
    **ENVOY_RULES,
    **EDGE_RULES,
    **{
        rid: {
            "title": meta["title"],
            "severity": meta["severity"],
            "domain": meta["domain"],
            "remediation": meta["remediation"],
        }
        for rid, meta in CROSS_RULE_CATALOG.items()
    },
}


@dataclasses.dataclass(frozen=True)
class UnifiedFinding:
    """Normalized finding record across Helm, Envoy, Gateway/Mesh, and Cross-Layer engines."""

    rule_id: str
    severity: str
    title: str
    domain: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    layer: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def _normalize(raw_findings: list[Any]) -> list[UnifiedFinding]:
    return [
        UnifiedFinding(
            rule_id=f.rule_id,
            severity=f.severity,
            title=f.title,
            domain=f.domain,
            file_path=f.file_path,
            line=int(f.line),
            evidence=f.evidence,
            remediation=f.remediation,
            layer=f.layer,
        )
        for f in raw_findings
    ]


def correlate_cross_layer_findings(findings: list[UnifiedFinding]) -> list[UnifiedFinding]:
    """Evaluate EDGECROSS-001..EDGECROSS-005 compound exposure chains across layers."""
    by_rule: dict[str, list[UnifiedFinding]] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)

    triggered_ids = set(by_rule.keys())
    cross_findings: list[UnifiedFinding] = []

    for rule_id, meta in CROSS_RULE_CATALOG.items():
        trigger_sets: tuple[set[str], ...] = meta["trigger_sets"]
        matched_per_group: list[str] = []
        all_matched = True
        anchor_file = "cross-layer-correlation"
        anchor_line = 1

        for group in trigger_sets:
            overlap = sorted(group & triggered_ids)
            if not overlap:
                all_matched = False
                break
            matched_per_group.append("/".join(overlap))
            if anchor_file == "cross-layer-correlation":
                first = by_rule[overlap[0]][0]
                anchor_file = first.file_path
                anchor_line = first.line

        if all_matched:
            evidence = f"Correlated compound risk chain: {' + '.join(matched_per_group)}"
            cross_findings.append(
                UnifiedFinding(
                    rule_id=rule_id,
                    severity=meta["severity"],
                    title=meta["title"],
                    domain=meta["domain"],
                    file_path=anchor_file,
                    line=anchor_line,
                    evidence=evidence,
                    remediation=meta["remediation"],
                    layer="cross-layer",
                )
            )
    return cross_findings


def run_full_audit(
    helm_path: str | Path | None = None,
    envoy_path: str | Path | None = None,
    edge_path: str | Path | None = None,
    scan_dir: str | Path | None = None,
) -> list[UnifiedFinding]:
    """Execute Helm, Envoy, Gateway/Mesh auditors and cross-layer correlation."""
    findings: list[UnifiedFinding] = []

    if scan_dir is not None:
        base = Path(scan_dir)
        findings.extend(_normalize(audit_helm_chart(base)))
        findings.extend(_normalize(audit_envoy_path(base)))
        findings.extend(_normalize(audit_gateway_mtls_path(base)))
    else:
        if helm_path is not None:
            findings.extend(_normalize(audit_helm_chart(helm_path)))
        if envoy_path is not None:
            findings.extend(_normalize(audit_envoy_path(envoy_path)))
        if edge_path is not None:
            findings.extend(_normalize(audit_gateway_mtls_path(edge_path)))

    # Deduplicate identical findings deterministically
    deduped: list[UnifiedFinding] = []
    seen: set[tuple[str, str, int, str]] = set()
    for f in findings:
        key = (f.rule_id, f.file_path, f.line, f.evidence)
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    deduped.extend(correlate_cross_layer_findings(deduped))
    deduped.sort(key=lambda item: (-SEVERITY_RANK.get(item.severity, 0), item.rule_id, item.file_path, item.line))
    return deduped


def _sarif_level(severity: str) -> str:
    if severity in ("CRITICAL", "HIGH"):
        return "error"
    if severity == "MEDIUM":
        return "warning"
    return "note"


def _security_severity_score(severity: str) -> str:
    return {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0"}.get(severity, "1.0")


def build_sarif_report(findings: list[UnifiedFinding]) -> dict[str, Any]:
    """Generate a compliant OASIS SARIF 2.1.0 document."""
    rules_payload: list[dict[str, Any]] = []
    for rid in sorted(ALL_RULES.keys()):
        meta = ALL_RULES[rid]
        rules_payload.append(
            {
                "id": rid,
                "name": meta["title"].replace(" ", ""),
                "shortDescription": {"text": meta["title"]},
                "fullDescription": {"text": f"[{meta['domain']}] {meta['remediation']}"},
                "defaultConfiguration": {"level": _sarif_level(meta["severity"])},
                "properties": {
                    "tags": ["security", "cloud-native", "edge", meta["domain"].lower().replace(" ", "-")],
                    "security-severity": _security_severity_score(meta["severity"]),
                    "severity": meta["severity"],
                },
            }
        )

    results_payload: list[dict[str, Any]] = []
    for f in findings:
        results_payload.append(
            {
                "ruleId": f.rule_id,
                "level": _sarif_level(f.severity),
                "message": {"text": f"{f.title}: {f.evidence}. Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path.replace("\\", "/")},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "properties": {
                    "severity": f.severity,
                    "layer": f.layer,
                    "domain": f.domain,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": TOOL_INFO_URI,
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
            }
        ],
    }


def build_markdown_report(findings: list[UnifiedFinding], fail_on: str) -> str:
    """Render an executive + engineering Markdown security audit report."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        if f.severity in counts:
            counts[f.severity] += 1

    gate_failed = evaluate_gate(findings, fail_on) != 0
    status = "FAILED" if gate_failed else "PASSED"
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    lines = [
        "# Cloud-Native Edge Security Gate Audit Report",
        "",
        f"- **Generated (UTC)**: `{ts}`",
        f"- **Gate Status (`--fail-on {fail_on}`)**: **{status}**",
        f"- **Total Findings**: `{len(findings)}` (CRITICAL: `{counts['CRITICAL']}`, HIGH: `{counts['HIGH']}`, MEDIUM: `{counts['MEDIUM']}`, LOW: `{counts['LOW']}`)",
        "",
        "| Severity | Rule ID | Layer | Location | Finding | Remediation |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for f in findings:
        loc = f"`{f.file_path}:{f.line}`"
        evidence = f.evidence.replace("|", "\\|")
        rem = f.remediation.replace("|", "\\|")
        lines.append(f"| **{f.severity}** | `{f.rule_id}` | `{f.layer}` | {loc} | {f.title} ({evidence}) | {rem} |")
    if not findings:
        lines.append("| NONE | - | - | - | Zero policy violations detected | Maintain baseline |")
    lines.append("")
    return "\n".join(lines)


def evaluate_gate(findings: list[UnifiedFinding], fail_on: str) -> int:
    """Return non-zero exit code if any finding meets or exceeds fail_on threshold."""
    threshold = SEVERITY_RANK.get(fail_on.upper(), SEVERITY_RANK["HIGH"])
    for f in findings:
        if SEVERITY_RANK.get(f.severity, 0) >= threshold:
            return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Unified Cloud-Native Edge Security Gate (60 rules + OASIS SARIF 2.1.0)"
    )
    parser.add_argument("--scan-dir", help="Directory containing Helm, Envoy, and Gateway/Mesh configs")
    parser.add_argument("--helm", help="Path to Helm chart directory or YAML manifest")
    parser.add_argument("--envoy", help="Path to Envoy YAML/JSON config or directory")
    parser.add_argument("--edge", help="Path to K8s Gateway API / Mesh / NetworkPolicy manifests")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"],
        help="Minimum severity threshold that triggers non-zero CI gate exit code (default: HIGH)",
    )
    parser.add_argument("--sarif-out", help="Write OASIS SARIF 2.1.0 report to path")
    parser.add_argument("--json-out", help="Write normalized JSON findings report to path")
    parser.add_argument("--md-out", help="Write Markdown audit report to path")
    parser.add_argument("--summary-only", action="store_true", help="Print concise summary to stdout")
    args = parser.parse_args(argv)

    if not any((args.scan_dir, args.helm, args.envoy, args.edge)):
        parser.error("Provide at least one of --scan-dir, --helm, --envoy, or --edge")

    findings = run_full_audit(
        helm_path=args.helm,
        envoy_path=args.envoy,
        edge_path=args.edge,
        scan_dir=args.scan_dir,
    )

    if args.sarif_out:
        sarif_doc = build_sarif_report(findings)
        Path(args.sarif_out).write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")
    if args.json_out:
        payload = {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "total_rules": len(ALL_RULES),
            "total_findings": len(findings),
            "findings": [f.to_dict() for f in findings],
        }
        Path(args.json_out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    if args.md_out:
        Path(args.md_out).write_text(build_markdown_report(findings, args.fail_on), encoding="utf-8")

    if not args.summary_only:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} ({f.layer}) {f.file_path}:{f.line} - {f.title} :: {f.evidence}")
    exit_code = evaluate_gate(findings, args.fail_on)
    status_label = "FAILED" if exit_code != 0 else "PASSED"
    print(
        f"CloudNativeEdgeGate {status_label}: {len(findings)} finding(s) across {len(ALL_RULES)} rules (fail-on={args.fail_on})"
    )
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
