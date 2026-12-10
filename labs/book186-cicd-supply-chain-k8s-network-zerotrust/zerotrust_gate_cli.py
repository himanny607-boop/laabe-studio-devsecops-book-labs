#!/usr/bin/env python3
"""
zerotrust_gate_cli.py — Unified CI/CD Supply Chain & Kubernetes Network Zero-Trust Gate CLI
Part of Book186_EN: CI/CD Supply Chain & Kubernetes Network Zero-Trust
Ecosystem Alignment: LS-104 (GitHubActionsRunnerGuard Pro) + LS-105 (KubernetesNetworkPolicyGuard Pro)
                     tool_214 + tool_215

Combines:
  - 20 CI/CD Supply Chain rules (CICD-001..CICD-020)
  - 20 Kubernetes Network Zero-Trust rules (KNET-001..KNET-020)
  - 5 Cross-Pillar Attack-Path Correlation rules (ZTX-001..ZTX-005)

Outputs:
  - JSON full report
  - Markdown executive brief
  - OASIS SARIF 2.1.0 report for GitHub Code Scanning / Security Tab

Exit Codes:
  - 0 : Pass (composite score >= min_score and no blocking severity violations)
  - 2 : Policy Gate Block (score below threshold or blocking findings detected)
  - 1 : CLI / Input Error (invalid arguments or missing target paths)
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

from cicd_runner_auditor import (
    AuditFinding as CICDFinding,
    CICDAuditReport,
    RULE_CATALOG as CICD_RULE_CATALOG,
    audit_cicd_path,
)
from k8s_netpol_auditor import (
    KNetAuditReport,
    KNetFinding,
    RULE_CATALOG as KNET_RULE_CATALOG,
    audit_k8s_path,
)


TOOL_NAME = "ZeroTrustGateCLI (LS-104 + LS-105 / tool_214 + tool_215)"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SEVERITY_RANK: dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

SARIF_LEVEL_MAP: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

ZTX_RULE_CATALOG: dict[str, dict[str, Any]] = {
    "ZTX-001": {
        "title": "Fork-PR or Unpinned Runner Paired With Open Kubernetes Egress",
        "severity": "CRITICAL",
        "category": "Cross-Pillar Kill Chain",
        "cicd_triggers": {"CICD-001", "CICD-007", "CICD-008"},
        "knet_triggers": {"KNET-002", "KNET-004", "KNET-007", "KNET-012"},
        "penalty": 15,
        "remediation": "Pin Actions to 40-char SHAs, eliminate pull_request_target/script injection, and enforce default-deny + FQDN egress in Kubernetes.",
    },
    "ZTX-002": {
        "title": "Over-Broad OIDC Claim or Static Cloud Key Paired With Unblocked IMDS 169.254.169.254",
        "severity": "CRITICAL",
        "category": "Cross-Pillar Kill Chain",
        "cicd_triggers": {"CICD-013", "CICD-014"},
        "knet_triggers": {"KNET-006"},
        "penalty": 15,
        "remediation": "Lock OIDC trust policies to exact repo/ref/environment + aud and block 169.254.169.254/32 globally via Calico/Cilium egress deny.",
    },
    "ZTX-003": {
        "title": "Persistent or Unfiltered Self-Hosted Runner Paired With Missing Namespace Default-Deny",
        "severity": "CRITICAL",
        "category": "Cross-Pillar Kill Chain",
        "cicd_triggers": {"CICD-015", "CICD-016"},
        "knet_triggers": {"KNET-001", "KNET-002", "KNET-009"},
        "penalty": 12,
        "remediation": "Migrate to ephemeral ARC scale sets with egress allowlists and enforce strict default-deny Ingress/Egress policies on runner and workload namespaces.",
    },
    "ZTX-004": {
        "title": "Unsigned or Unattested Build Artifact Deployed Into Cluster Without L7 / FQDN Egress Guardrails",
        "severity": "HIGH",
        "category": "Cross-Pillar Kill Chain",
        "cicd_triggers": {"CICD-005", "CICD-019", "CICD-020"},
        "knet_triggers": {"KNET-011", "KNET-012"},
        "penalty": 10,
        "remediation": "Attach SLSA Level 3 provenance and Sigstore Cosign signatures during build, and enforce Cilium L7 HTTP/gRPC + toFQDNs policies at runtime.",
    },
    "ZTX-005": {
        "title": "Over-Privileged Workflow Token or Missing Deploy Gate Paired With Host-Network / Unencrypted Cluster Transport",
        "severity": "HIGH",
        "category": "Cross-Pillar Kill Chain",
        "cicd_triggers": {"CICD-003", "CICD-017"},
        "knet_triggers": {"KNET-017", "KNET-018", "KNET-019"},
        "penalty": 10,
        "remediation": "Enforce least-privilege workflow tokens with protected deployment environments, remove hostNetwork/NodePort bypasses, and enable WireGuard pod encryption.",
    },
}


@dataclass(frozen=True)
class CorrelationFinding:
    rule_id: str
    pillar: str
    severity: str
    title: str
    message: str
    file_path: str
    line: int
    remediation: str
    category: str
    cicd_evidence: list[str] = field(default_factory=list)
    knet_evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class UnifiedZeroTrustReport:
    cicd_report: CICDAuditReport | None
    knet_report: KNetAuditReport | None
    correlations: list[CorrelationFinding]
    composite_score: int
    grade: str
    min_score: int
    fail_on_severity: str | None
    passed: bool
    exit_code: int

    def all_findings(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        if self.cicd_report:
            items.extend(f.to_dict() for f in self.cicd_report.findings)
        if self.knet_report:
            items.extend(f.to_dict() for f in self.knet_report.findings)
        items.extend(c.to_dict() for c in self.correlations)
        return items

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "composite_score": self.composite_score,
            "grade": self.grade,
            "min_score": self.min_score,
            "fail_on_severity": self.fail_on_severity,
            "passed": self.passed,
            "exit_code": self.exit_code,
            "summary": {
                "cicd_score": self.cicd_report.score if self.cicd_report else None,
                "cicd_findings": len(self.cicd_report.findings) if self.cicd_report else 0,
                "knet_score": self.knet_report.score if self.knet_report else None,
                "knet_findings": len(self.knet_report.findings) if self.knet_report else 0,
                "cross_pillar_correlations": len(self.correlations),
                "total_findings": len(self.all_findings()),
            },
            "cicd": self.cicd_report.to_dict() if self.cicd_report else None,
            "k8s_netpol": self.knet_report.to_dict() if self.knet_report else None,
            "correlations": [c.to_dict() for c in self.correlations],
        }


def correlate_pillars(
    cicd_findings: list[CICDFinding],
    knet_findings: list[KNetFinding],
) -> list[CorrelationFinding]:
    """Evaluate ZTX-001..ZTX-005 cross-pillar attack-path correlations."""
    cicd_ids = {f.rule_id for f in cicd_findings}
    knet_ids = {f.rule_id for f in knet_findings}

    cicd_first_file = cicd_findings[0].file_path if cicd_findings else "cicd"
    results: list[CorrelationFinding] = []

    for rule_id, spec in ZTX_RULE_CATALOG.items():
        matched_cicd = sorted(cicd_ids & spec["cicd_triggers"])
        matched_knet = sorted(knet_ids & spec["knet_triggers"])
        if matched_cicd and matched_knet:
            evidence_file = next(
                (f.file_path for f in cicd_findings if f.rule_id in matched_cicd),
                cicd_first_file,
            )
            evidence_line = next(
                (f.line for f in cicd_findings if f.rule_id in matched_cicd),
                1,
            )
            results.append(
                CorrelationFinding(
                    rule_id=rule_id,
                    pillar="CROSS_PILLAR",
                    severity=spec["severity"],
                    title=spec["title"],
                    message=(
                        f"Cross-pillar kill chain detected: CI/CD [{', '.join(matched_cicd)}] "
                        f"+ Kubernetes Network [{', '.join(matched_knet)}] combine into an amplified blast radius."
                    ),
                    file_path=evidence_file,
                    line=evidence_line,
                    remediation=spec["remediation"],
                    category=spec["category"],
                    cicd_evidence=matched_cicd,
                    knet_evidence=matched_knet,
                )
            )
    return results


def compute_composite_score(
    cicd_report: CICDAuditReport | None,
    knet_report: KNetAuditReport | None,
    correlations: list[CorrelationFinding],
) -> tuple[int, str]:
    scores: list[int] = []
    if cicd_report is not None:
        scores.append(cicd_report.score)
    if knet_report is not None:
        scores.append(knet_report.score)
    base = round(sum(scores) / len(scores)) if scores else 100
    corr_penalty = sum(int(ZTX_RULE_CATALOG[c.rule_id]["penalty"]) for c in correlations)
    final_score = max(0, min(100, base - corr_penalty))
    if final_score >= 90:
        grade = "A"
    elif final_score >= 80:
        grade = "B"
    elif final_score >= 70:
        grade = "C"
    elif final_score >= 60:
        grade = "D"
    else:
        grade = "F"
    return final_score, grade


def evaluate_gate(
    cicd_path: str | Path | None = None,
    k8s_path: str | Path | None = None,
    min_score: int = 85,
    fail_on_severity: str | None = None,
) -> UnifiedZeroTrustReport:
    if cicd_path is None and k8s_path is None:
        raise ValueError("At least one of --cicd-path or --k8s-path must be provided.")

    cicd_report = audit_cicd_path(cicd_path) if cicd_path is not None else None
    knet_report = audit_k8s_path(k8s_path) if k8s_path is not None else None

    correlations = correlate_pillars(
        cicd_report.findings if cicd_report else [],
        knet_report.findings if knet_report else [],
    )
    composite_score, grade = compute_composite_score(cicd_report, knet_report, correlations)

    passed = composite_score >= min_score
    if fail_on_severity:
        threshold_rank = SEVERITY_RANK[fail_on_severity.upper()]
        all_items = (
            (cicd_report.findings if cicd_report else [])
            + (knet_report.findings if knet_report else [])
            + correlations
        )
        if any(SEVERITY_RANK.get(item.severity, 0) >= threshold_rank for item in all_items):
            passed = False

    exit_code = 0 if passed else 2
    return UnifiedZeroTrustReport(
        cicd_report=cicd_report,
        knet_report=knet_report,
        correlations=correlations,
        composite_score=composite_score,
        grade=grade,
        min_score=min_score,
        fail_on_severity=fail_on_severity.upper() if fail_on_severity else None,
        passed=passed,
        exit_code=exit_code,
    )


def build_sarif_210(report: UnifiedZeroTrustReport) -> dict[str, Any]:
    """Export findings in strict OASIS SARIF 2.1.0 format."""
    combined_catalog: dict[str, dict[str, Any]] = {}
    combined_catalog.update(CICD_RULE_CATALOG)
    combined_catalog.update(KNET_RULE_CATALOG)
    combined_catalog.update(ZTX_RULE_CATALOG)

    rules: list[dict[str, Any]] = []
    for rule_id in sorted(combined_catalog.keys()):
        meta = combined_catalog[rule_id]
        sev = str(meta["severity"])
        rules.append(
            {
                "id": rule_id,
                "name": rule_id.replace("-", "_"),
                "shortDescription": {"text": meta["title"]},
                "help": {"text": meta["remediation"]},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(sev, "warning")},
                "properties": {
                    "category": meta["category"],
                    "severity": sev,
                    "tags": ["security", "zero-trust", meta["category"].lower().replace(" ", "-")],
                },
            }
        )

    results: list[dict[str, Any]] = []
    for finding in report.all_findings():
        sev = str(finding["severity"])
        uri = str(finding["file_path"]).replace("\\", "/")
        results.append(
            {
                "ruleId": finding["rule_id"],
                "level": SARIF_LEVEL_MAP.get(sev, "warning"),
                "message": {"text": f"[{finding['pillar']}] {finding['message']} Remediation: {finding['remediation']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(1, int(finding["line"]))},
                        }
                    }
                ],
                "properties": {
                    "pillar": finding["pillar"],
                    "severity": sev,
                    "category": finding["category"],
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
                        "informationUri": "https://example.invalid/book186-cicd-k8s-zerotrust",
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "composite_score": report.composite_score,
                    "grade": report.grade,
                    "passed": report.passed,
                    "min_score": report.min_score,
                },
            }
        ],
    }


def render_markdown_brief(report: UnifiedZeroTrustReport) -> str:
    """Render a deterministic Markdown executive summary."""
    status_label = "PASS (Healthy)" if report.passed else "BLOCKED (Policy Violation)"
    lines = [
        "# CI/CD Supply Chain & Kubernetes Network Zero-Trust Audit Brief",
        "",
        f"- **Gate Status**: `{status_label}` (Exit Code `{report.exit_code}`)",
        f"- **Composite Zero-Trust Score**: `{report.composite_score}/100` (Grade `{report.grade}`, Threshold `{report.min_score}`)",
        f"- **Ecosystem Mapping**: `LS-104` (`GitHubActionsRunnerGuard Pro` / `tool_214`) + `LS-105` (`KubernetesNetworkPolicyGuard Pro` / `tool_215`)",
        "",
        "## Pillar Scorecard",
        "",
        "| Pillar | Score | Grade | Findings |",
        "| --- | ---: | :---: | ---: |",
    ]
    if report.cicd_report:
        lines.append(
            f"| Pillar A: CI/CD Supply Chain (LS-104) | {report.cicd_report.score} | {report.cicd_report.grade} | {len(report.cicd_report.findings)} |"
        )
    if report.knet_report:
        lines.append(
            f"| Pillar B: Kubernetes Network Zero-Trust (LS-105) | {report.knet_report.score} | {report.knet_report.grade} | {len(report.knet_report.findings)} |"
        )
    lines.append(
        f"| Cross-Pillar Correlator (ZTX-001..005) | - | - | {len(report.correlations)} |"
    )
    lines.append("")

    if report.correlations:
        lines.append("## Cross-Pillar Kill-Chain Alerts")
        lines.append("")
        for c in report.correlations:
            lines.append(f"- **{c.rule_id} [{c.severity}] — {c.title}**: {c.message}")
        lines.append("")

    all_items = report.all_findings()
    if all_items:
        lines.append("## Detailed Findings")
        lines.append("")
        lines.append("| Rule | Pillar | Severity | Location | Summary |")
        lines.append("| --- | --- | :---: | --- | --- |")
        for item in all_items:
            loc = f"`{item['file_path']}:{item['line']}`"
            msg = str(item["message"]).replace("|", "\\|")
            lines.append(f"| `{item['rule_id']}` | {item['pillar']} | {item['severity']} | {loc} | {msg} |")
    else:
        lines.append("## Detailed Findings")
        lines.append("")
        lines.append("No policy violations detected across all 45 zero-trust rules.")

    return "\n".join(lines) + "\n"


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zerotrust_gate_cli.py",
        description="Unified 45-Rule CI/CD Supply Chain & Kubernetes Network Zero-Trust Auditor (LS-104 + LS-105).",
    )
    parser.add_argument("--cicd-path", help="Path to GitHub Actions workflow, OIDC policy JSON, or directory.")
    parser.add_argument("--k8s-path", help="Path to Kubernetes/Calico/Cilium manifest file or directory.")
    parser.add_argument(
        "--format",
        choices=["json", "markdown", "sarif"],
        default="json",
        help="Primary stdout output format (default: json).",
    )
    parser.add_argument("--min-score", type=int, default=85, help="Minimum passing composite score 0..100 (default: 85).")
    parser.add_argument(
        "--fail-on-severity",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default=None,
        help="Optionally fail gate if any finding meets or exceeds this severity.",
    )
    parser.add_argument("--out-json", help="Optional path to write JSON report.")
    parser.add_argument("--out-md", help="Optional path to write Markdown executive brief.")
    parser.add_argument("--out-sarif", help="Optional path to write OASIS SARIF 2.1.0 JSON.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 1 if exc.code != 0 else 0

    if not args.cicd_path and not args.k8s_path:
        print("Error: specify at least one of --cicd-path or --k8s-path.", file=sys.stderr)
        return 1
    if not (0 <= args.min_score <= 100):
        print("Error: --min-score must be between 0 and 100.", file=sys.stderr)
        return 1

    try:
        report = evaluate_gate(
            cicd_path=args.cicd_path,
            k8s_path=args.k8s_path,
            min_score=args.min_score,
            fail_on_severity=args.fail_on_severity,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"CLI Error: {exc}", file=sys.stderr)
        return 1

    json_payload = json.dumps(report.to_dict(), indent=2)
    md_payload = render_markdown_brief(report)
    sarif_payload = json.dumps(build_sarif_210(report), indent=2)

    if args.out_json:
        Path(args.out_json).write_text(json_payload + "\n", encoding="utf-8")
    if args.out_md:
        Path(args.out_md).write_text(md_payload, encoding="utf-8")
    if args.out_sarif:
        Path(args.out_sarif).write_text(sarif_payload + "\n", encoding="utf-8")

    if args.format == "json":
        print(json_payload)
    elif args.format == "markdown":
        print(md_payload, end="")
    elif args.format == "sarif":
        print(sarif_payload)

    return report.exit_code


if __name__ == "__main__":
    sys.exit(main())
