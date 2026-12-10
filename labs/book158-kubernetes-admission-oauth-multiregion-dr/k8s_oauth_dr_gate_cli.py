#!/usr/bin/env python3
"""
Book158 Unified Kubernetes Admission, OAuth 2.1 & Multi-Region DR Security Gate CLI
(Aligned with Companion Ecosystem: LS-82/83/84 & tool_157/158/159)

Zero-dependency Python 3.11+ standard library only.
Orchestrates:
  - k8s_admission_auditor.py   (20 rules: ADMIT-001..ADMIT-020, LS-82 / tool_157)
  - oauth21_session_auditor.py (20 rules: OAUTH-001..OAUTH-020, LS-83 / tool_158)
  - multiregion_dr_auditor.py  (20 rules: MRDR-001..MRDR-020,   LS-84 / tool_159)
  - Cross-layer correlation    ( 5 rules: K8SODR-X01..K8SODR-X05)
Total: 65 deterministic security rules + OASIS SARIF 2.1.0 + JSON + Markdown outputs.

Exit Codes:
  0 — Gate passed (no findings at or above --fail-on threshold)
  1 — Invalid CLI arguments or nonexistent target path
  2 — Policy gate failed (findings at or above --fail-on threshold)

Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B k8s_oauth_dr_gate_cli.py --target <path> --fail-on HIGH --sarif-out report.sarif
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import pathlib
import sys
from typing import Any

import k8s_admission_auditor
import multiregion_dr_auditor
import oauth21_session_auditor


TOOL_NAME = "K8sOAuthDRGate"
TOOL_VERSION = "1.58.0"
INFO_URI = "https://laabe-studio.pages.dev/tools/"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 99}

CROSS_LAYER_CATALOG: dict[str, dict[str, str]] = {
    "K8SODR-X01": {
        "title": "Cross-Layer Admission Bypass Coupled with Weak OAuth 2.1 Identity Boundary",
        "severity": "CRITICAL",
        "category": "Compound Control-Plane Risk",
        "remediation": "Enforce fail-closed Kubernetes admission policies (Kyverno/CEL/PSA) alongside OAuth 2.1 PKCE S256 and DPoP/mTLS token binding.",
    },
    "K8SODR-X02": {
        "title": "Cross-Layer Unverified Workload Supply Chain Coupled with Mutable Backup Vaults",
        "severity": "CRITICAL",
        "category": "Compound Resilience Risk",
        "remediation": "Require signed digest-pinned images via Kyverno verifyImages and lock backup storage with S3 Object Lock COMPLIANCE + Vault Lock.",
    },
    "K8SODR-X03": {
        "title": "Cross-Layer Unbound Session Tokens Coupled with Cross-Account DR Tampering Exposure",
        "severity": "CRITICAL",
        "category": "Compound Identity-to-DR Risk",
        "remediation": "Enable sender-constrained tokens with refresh rotation and isolate DR replication in a separate AWS account with locked KMS/IAM policies.",
    },
    "K8SODR-X04": {
        "title": "Cross-Layer Webhook Availability Fragility Coupled with Unverified Multi-Region Failover",
        "severity": "HIGH",
        "category": "Compound Continuity Risk",
        "remediation": "Harden admission controller HA/timeouts/kube-system exclusions and maintain quarterly verified multi-region failover drills within SLA.",
    },
    "K8SODR-X05": {
        "title": "Cross-Layer Weak Session Transport Coupled with Unencrypted Multi-Region Storage/KMS",
        "severity": "HIGH",
        "category": "Compound Cryptographic Risk",
        "remediation": "Enforce HTTPS OIDC/JWKS, HttpOnly/Secure/SameSite cookies, SSE-KMS Multi-Region Keys with rotation, and encrypted database backups.",
    },
}


@dataclasses.dataclass(frozen=True)
class UnifiedFinding:
    rule_id: str
    pillar: str
    severity: str
    title: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    category: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def _to_unified(f: Any) -> UnifiedFinding:
    return UnifiedFinding(
        rule_id=f.rule_id,
        pillar=f.pillar,
        severity=f.severity,
        title=f.title,
        file_path=f.file_path,
        line=f.line,
        evidence=f.evidence,
        remediation=f.remediation,
        category=f.category,
    )


def correlate_cross_layer(findings: list[UnifiedFinding]) -> list[UnifiedFinding]:
    """Evaluate 5 deterministic cross-layer correlation chains (K8SODR-X01..X05)."""
    by_rule: dict[str, list[UnifiedFinding]] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)

    def _first(rule_ids: set[str]) -> UnifiedFinding | None:
        for rid in sorted(rule_ids):
            if rid in by_rule:
                return by_rule[rid][0]
        return None

    chains: list[tuple[str, set[str], set[str]]] = [
        ("K8SODR-X01", {"ADMIT-001", "ADMIT-004", "ADMIT-007", "ADMIT-010", "ADMIT-015"}, {"OAUTH-001", "OAUTH-002", "OAUTH-003", "OAUTH-005", "OAUTH-011"}),
        ("K8SODR-X02", {"ADMIT-004", "ADMIT-005", "ADMIT-006", "ADMIT-018"}, {"MRDR-001", "MRDR-002", "MRDR-004", "MRDR-012", "MRDR-013"}),
        ("K8SODR-X03", {"OAUTH-005", "OAUTH-007", "OAUTH-008", "OAUTH-009", "OAUTH-017"}, {"MRDR-004", "MRDR-008", "MRDR-011", "MRDR-013"}),
        ("K8SODR-X04", {"ADMIT-011", "ADMIT-012", "ADMIT-020"}, {"MRDR-007", "MRDR-015", "MRDR-017", "MRDR-018"}),
        ("K8SODR-X05", {"OAUTH-004", "OAUTH-013", "OAUTH-014", "OAUTH-015", "OAUTH-016"}, {"MRDR-009", "MRDR-010", "MRDR-014", "MRDR-019"}),
    ]

    correlated: list[UnifiedFinding] = []
    for chain_id, left_set, right_set in chains:
        left_hit = _first(left_set)
        right_hit = _first(right_set)
        if left_hit and right_hit:
            meta = CROSS_LAYER_CATALOG[chain_id]
            correlated.append(
                UnifiedFinding(
                    rule_id=chain_id,
                    pillar="CrossLayerCorrelation",
                    severity=meta["severity"],
                    title=meta["title"],
                    file_path=left_hit.file_path,
                    line=left_hit.line,
                    evidence=f"Correlated {left_hit.rule_id} ({left_hit.pillar}) + {right_hit.rule_id} ({right_hit.pillar})",
                    remediation=meta["remediation"],
                    category=meta["category"],
                )
            )
    return correlated


def _sort_findings(findings: list[UnifiedFinding]) -> list[UnifiedFinding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id, f.file_path, f.line, f.evidence),
    )


def compute_deterministic_digest(findings: list[UnifiedFinding]) -> str:
    """Compute a reproducible SHA-256 fingerprint across normalized findings."""
    payload = [
        {
            "rule_id": f.rule_id,
            "pillar": f.pillar,
            "severity": f.severity,
            "file_path": pathlib.Path(f.file_path).name,
            "line": f.line,
            "evidence": f.evidence,
        }
        for f in _sort_findings(findings)
    ]
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def run_unified_audit(target: str | pathlib.Path) -> dict[str, Any]:
    """Run all three pillar auditors + cross-layer correlation against target path."""
    p = pathlib.Path(target)
    if not p.exists():
        raise FileNotFoundError(f"Target path not found: {p}")

    p1 = [_to_unified(f) for f in k8s_admission_auditor.audit_path(p)]
    p2 = [_to_unified(f) for f in oauth21_session_auditor.audit_path(p)]
    p3 = [_to_unified(f) for f in multiregion_dr_auditor.audit_path(p)]
    base = p1 + p2 + p3
    cross = correlate_cross_layer(base)
    all_findings = _sort_findings(base + cross)

    counts_by_severity = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    counts_by_pillar: dict[str, int] = {
        "KubernetesAdmission": len(p1),
        "OAuth21Session": len(p2),
        "MultiRegionDR": len(p3),
        "CrossLayerCorrelation": len(cross),
    }
    for f in all_findings:
        if f.severity in counts_by_severity:
            counts_by_severity[f.severity] += 1

    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "companion_ecosystem": ["LS-82/tool_157", "LS-83/tool_158", "LS-84/tool_159"],
        "target": str(p),
        "total_findings": len(all_findings),
        "counts_by_severity": counts_by_severity,
        "counts_by_pillar": counts_by_pillar,
        "deterministic_sha256": compute_deterministic_digest(all_findings),
        "findings": [f.to_dict() for f in all_findings],
    }


def _sarif_level(severity: str) -> str:
    if severity in {"CRITICAL", "HIGH"}:
        return "error"
    if severity == "MEDIUM":
        return "warning"
    return "note"


def build_sarif_report(report: dict[str, Any]) -> dict[str, Any]:
    """Build a standards-compliant OASIS SARIF 2.1.0 JSON document."""
    all_catalogs: dict[str, dict[str, str]] = {}
    all_catalogs.update(k8s_admission_auditor.ADMIT_RULE_CATALOG)
    all_catalogs.update(oauth21_session_auditor.OAUTH_RULE_CATALOG)
    all_catalogs.update(multiregion_dr_auditor.MRDR_RULE_CATALOG)
    all_catalogs.update(CROSS_LAYER_CATALOG)

    triggered_ids = sorted({f["rule_id"] for f in report["findings"]})
    rules = []
    for rid in triggered_ids:
        meta = all_catalogs.get(rid, {"title": rid, "severity": "MEDIUM", "category": "Security", "remediation": ""})
        rules.append(
            {
                "id": rid,
                "name": rid.replace("-", ""),
                "shortDescription": {"text": meta["title"]},
                "help": {"text": meta["remediation"]},
                "defaultConfiguration": {"level": _sarif_level(meta["severity"])},
                "properties": {
                    "category": meta["category"],
                    "severity": meta["severity"],
                },
            }
        )

    results = []
    for f in report["findings"]:
        fp = hashlib.sha256(f"{f['rule_id']}|{f['file_path']}|{f['line']}|{f['evidence']}".encode("utf-8")).hexdigest()[:32]
        results.append(
            {
                "ruleId": f["rule_id"],
                "level": _sarif_level(f["severity"]),
                "message": {"text": f"{f['title']}: {f['evidence']} | Remediation: {f['remediation']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(f["file_path"]).replace("\\", "/")},
                            "region": {"startLine": max(1, int(f["line"]))},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": fp},
                "properties": {"pillar": f["pillar"], "severity": f["severity"]},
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
                        "informationUri": INFO_URI,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "deterministicSha256": report["deterministic_sha256"],
                    "countsBySeverity": report["counts_by_severity"],
                    "countsByPillar": report["counts_by_pillar"],
                },
            }
        ],
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render a concise executive and engineering Markdown summary."""
    sev = report["counts_by_severity"]
    pil = report["counts_by_pillar"]
    lines = [
        f"# {TOOL_NAME} v{TOOL_VERSION} Security Gate Report",
        "",
        f"- **Target:** `{report['target']}`",
        f"- **Ecosystem:** `{', '.join(report['companion_ecosystem'])}`",
        f"- **Total Findings:** `{report['total_findings']}`",
        f"- **Deterministic Digest:** `{report['deterministic_sha256'][:16]}...`",
        "",
        "## Severity Summary",
        "",
        "| CRITICAL | HIGH | MEDIUM | LOW |",
        "| :---: | :---: | :---: | :---: |",
        f"| {sev['CRITICAL']} | {sev['HIGH']} | {sev['MEDIUM']} | {sev['LOW']} |",
        "",
        "## Pillar Breakdown",
        "",
        "| Pillar | Findings |",
        "| :--- | :---: |",
        f"| Kubernetes Admission (`LS-82` / `tool_157`) | {pil['KubernetesAdmission']} |",
        f"| OAuth 2.1 & OIDC Session (`LS-83` / `tool_158`) | {pil['OAuth21Session']} |",
        f"| Multi-Region Immutable DR (`LS-84` / `tool_159`) | {pil['MultiRegionDR']} |",
        f"| Cross-Layer Correlation (`K8SODR-X01..X05`) | {pil['CrossLayerCorrelation']} |",
        "",
    ]
    if report["findings"]:
        lines.extend(
            [
                "## Findings Detail",
                "",
                "| Rule | Severity | Pillar | Location | Evidence |",
                "| :--- | :---: | :--- | :--- | :--- |",
            ]
        )
        for f in report["findings"]:
            loc = f"{pathlib.Path(f['file_path']).name}:{f['line']}"
            ev = str(f["evidence"]).replace("|", "\\|")
            lines.append(f"| `{f['rule_id']}` | `{f['severity']}` | {f['pillar']} | `{loc}` | {ev} |")
    else:
        lines.append("All 65 deterministic security controls passed with zero violations.")
    return "\n".join(lines) + "\n"


def evaluate_gate_exit_code(report: dict[str, Any], fail_on: str) -> int:
    threshold = SEVERITY_ORDER.get(fail_on.upper(), SEVERITY_ORDER["HIGH"])
    for f in report["findings"]:
        if SEVERITY_ORDER.get(f["severity"], 0) >= threshold:
            return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Book158 Unified K8s Admission, OAuth 2.1 & Multi-Region DR Security Gate CLI"
    )
    parser.add_argument("--target", required=True, help="File or directory to scan")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"],
        help="Minimum severity that triggers exit code 2 (default: HIGH)",
    )
    parser.add_argument("--sarif-out", help="Write OASIS SARIF 2.1.0 output to this file")
    parser.add_argument("--json-out", help="Write structured JSON report to this file")
    parser.add_argument("--md-out", help="Write Markdown summary report to this file")
    parser.add_argument("--quiet", action="store_true", help="Suppress stdout summary")
    args = parser.parse_args(argv)

    try:
        report = run_unified_audit(args.target)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.sarif_out:
        pathlib.Path(args.sarif_out).write_text(
            json.dumps(build_sarif_report(report), indent=2) + "\n", encoding="utf-8"
        )
    if args.json_out:
        pathlib.Path(args.json_out).write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8"
        )
    if args.md_out:
        pathlib.Path(args.md_out).write_text(
            render_markdown_report(report), encoding="utf-8"
        )

    if not args.quiet:
        print(render_markdown_report(report))

    return evaluate_gate_exit_code(report, args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
