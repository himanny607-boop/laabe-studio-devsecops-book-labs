#!/usr/bin/env python3
"""Unified SOC 2 Type II & ISO/IEC 27001:2022 Automated Compliance Evidence Gate CLI.

Combines:
- SOC2ControlAuditor (20 rules: SOC2-001..020)
- ISO27001AnnexAAuditor (20 rules: ISO27K-001..020)
- SarifComplianceAggregator (15 rules: EVD-001..015)
- Cross-Standard Cascading Audit Risk Correlator (5 rules: CMPCROSS-001..005)
Total: 60 deterministic zero-dependency compliance rules.

Generates:
- Audit Readiness Score (0-100), Grade (A-F), and CI Gate verdict (PASS/WARN/FAIL)
- Native merged OASIS SARIF 2.1.0 output
- Auditor-ready Markdown & JSON Delivery Packages
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import json
import pathlib
import sys
from typing import Any

from iso27001_annex_a_auditor import ISO27001AnnexAAuditor, ISO27K_RULE_CATALOG
from sarif_compliance_aggregator import (
    EVD_RULE_CATALOG,
    NormalizedSarifResult,
    SarifComplianceAggregator,
)
from soc2_control_auditor import (
    RULE_CATALOG as SOC2_RULE_CATALOG,
    SEVERITY_WEIGHTS,
    ComplianceFinding,
    SOC2ControlAuditor,
    load_evidence_document,
    parse_iso_datetime,
)

CMPCROSS_RULE_CATALOG: dict[str, dict[str, Any]] = {
    "CMPCROSS-001": {
        "title": "Dual-Standard Identity & Access Governance Collapse",
        "severity": "CRITICAL",
        "soc2_triggers": {"SOC2-001", "SOC2-002", "SOC2-003", "SOC2-004"},
        "iso_triggers": {"ISO27K-004", "ISO27K-011"},
        "remediation": "Immediately remediate overlapping IAM/MFA/UAR failures across SOC 2 CC6 and ISO 27001 A.5.15/A.8.5 to prevent dual qualified audit opinions.",
    },
    "CMPCROSS-002": {
        "title": "Change Management & Secure SDLC Integrity Cascade",
        "severity": "CRITICAL",
        "soc2_triggers": {"SOC2-013", "SOC2-014"},
        "iso_triggers": {"ISO27K-018", "ISO27K-019"},
        "remediation": "Re-enable branch protection, peer review, SAST/SCA gates, and dev/prod isolation simultaneously to restore production release integrity.",
    },
    "CMPCROSS-003": {
        "title": "Logging, Telemetry & Forensic Evidence Chain Breakdown",
        "severity": "CRITICAL",
        "soc2_triggers": {"SOC2-010"},
        "iso_triggers": {"ISO27K-015", "ISO27K-016", "EVD-008", "EVD-009", "EVD-010"},
        "remediation": "Restore WORM log retention, NTP clock sync, and SHA-256/HMAC evidence chain integrity before resuming audit evidence collection.",
    },
    "CMPCROSS-004": {
        "title": "Systemic Cryptographic & Confidentiality Exposure",
        "severity": "CRITICAL",
        "soc2_triggers": {"SOC2-005", "SOC2-006", "SOC2-007", "SOC2-018"},
        "iso_triggers": {"ISO27K-014", "ISO27K-017"},
        "remediation": "Eliminate weak crypto algorithms, enforce TLS 1.2+/AES-256, and restore active DLP controls across all sensitive data planes.",
    },
    "CMPCROSS-005": {
        "title": "Resilience, Vulnerability & Type II Observation Continuity Cascade",
        "severity": "HIGH",
        "soc2_triggers": {"SOC2-009", "SOC2-017"},
        "iso_triggers": {"ISO27K-007", "ISO27K-012", "EVD-011", "EVD-014"},
        "remediation": "Close overdue Critical CVEs, complete DR failover drills, and eliminate evidence staleness/window gaps to preserve Type II observation validity.",
    },
}


@dataclasses.dataclass(frozen=True)
class AuditEvaluationSummary:
    """Complete evaluation outcome across SOC 2, ISO 27001, SARIF, and Evidence Chain."""

    evaluated_at: str
    readiness_score: int
    grade: str
    gate_status: str
    total_rules_evaluated: int
    findings: tuple[ComplianceFinding, ...]
    normalized_sarif_results: tuple[NormalizedSarifResult, ...]
    severity_counts: dict[str, int]
    framework_counts: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "evaluated_at": self.evaluated_at,
            "readiness_score": self.readiness_score,
            "grade": self.grade,
            "gate_status": self.gate_status,
            "total_rules_evaluated": self.total_rules_evaluated,
            "severity_counts": self.severity_counts,
            "framework_counts": self.framework_counts,
            "findings": [f.to_dict() for f in self.findings],
            "normalized_sarif_results": [r.to_dict() for r in self.normalized_sarif_results],
        }


def evaluate_cross_standard_risks(
    findings: list[ComplianceFinding],
) -> list[ComplianceFinding]:
    """Correlate co-occurring SOC 2, ISO 27001, and Evidence failures into CMPCROSS-001..005."""
    active_ids = {f.rule_id for f in findings}
    cascades: list[ComplianceFinding] = []
    for cross_id, spec in CMPCROSS_RULE_CATALOG.items():
        soc2_hits = sorted(active_ids.intersection(spec["soc2_triggers"]))
        iso_hits = sorted(active_ids.intersection(spec["iso_triggers"]))
        if soc2_hits and iso_hits:
            cascades.append(
                ComplianceFinding(
                    rule_id=cross_id,
                    framework="CROSS_STANDARD",
                    control_id=f"{'+'.join(soc2_hits)} <-> {'+'.join(iso_hits)}",
                    title=spec["title"],
                    severity=spec["severity"],
                    message=(
                        f"Cascading dual-audit failure detected: SOC 2 rules {soc2_hits} "
                        f"co-occurred with ISO/Evidence rules {iso_hits}."
                    ),
                    evidence_path="cross_standard_correlation",
                    remediation=spec["remediation"],
                    cross_mappings=tuple(soc2_hits + iso_hits),
                    metadata={"soc2_triggers": soc2_hits, "iso_evidence_triggers": iso_hits},
                )
            )
    return cascades


def compute_readiness_score(
    findings: list[ComplianceFinding], min_pass_score: int = 80
) -> tuple[int, str, str]:
    """Compute 0-100 Audit Readiness Score, letter Grade (A-F), and Gate Status."""
    penalty = 0
    has_critical = False
    for f in findings:
        penalty += SEVERITY_WEIGHTS.get(f.severity, 2)
        if f.severity == "CRITICAL":
            has_critical = True
    score = max(0, 100 - penalty)
    if score >= 95:
        grade = "A"
    elif score >= 85:
        grade = "B"
    elif score >= 75:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"

    if has_critical or score < min_pass_score:
        gate_status = "FAIL"
    elif score < 90:
        gate_status = "WARN"
    else:
        gate_status = "PASS"
    return score, grade, gate_status


def export_merged_sarif(summary: AuditEvaluationSummary) -> dict[str, Any]:
    """Export all compliance findings + aggregated scanner results into a valid OASIS SARIF 2.1.0 log."""
    level_map = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
    }
    sev_score_map = {
        "CRITICAL": "9.5",
        "HIGH": "8.0",
        "MEDIUM": "5.5",
        "LOW": "2.5",
    }

    rules_dict: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in summary.findings:
        if finding.rule_id not in rules_dict:
            rules_dict[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.title.replace(" ", ""),
                "shortDescription": {"text": finding.title},
                "help": {"text": finding.remediation},
                "properties": {
                    "security-severity": sev_score_map.get(finding.severity, "5.0"),
                    "tags": [finding.framework, finding.control_id, *finding.cross_mappings],
                },
            }
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": level_map.get(finding.severity, "warning"),
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.evidence_path},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": f"{finding.rule_id}:{finding.evidence_path}"
                },
                "properties": {
                    "framework": finding.framework,
                    "control_id": finding.control_id,
                    "severity": finding.severity,
                    "cross_mappings": list(finding.cross_mappings),
                },
            }
        )

    for sres in summary.normalized_sarif_results:
        if sres.rule_id not in rules_dict:
            rules_dict[sres.rule_id] = {
                "id": sres.rule_id,
                "shortDescription": {"text": f"Aggregated scanner rule {sres.rule_id}"},
                "properties": {
                    "security-severity": sev_score_map.get(sres.severity, "5.0"),
                    "tags": [
                        *(f"SOC2:{c}" for c in sres.soc2_controls),
                        *(f"ISO27001:{c}" for c in sres.iso27001_controls),
                    ],
                },
            }
        entry: dict[str, Any] = {
            "ruleId": sres.rule_id,
            "level": level_map.get(sres.severity, "warning"),
            "message": {"text": sres.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": sres.artifact_uri},
                        "region": {"startLine": sres.start_line},
                    }
                }
            ],
            "partialFingerprints": {"primaryLocationLineHash": sres.fingerprint},
            "properties": {
                "source_tools": list(sres.source_tools),
                "soc2_controls": list(sres.soc2_controls),
                "iso27001_controls": list(sres.iso27001_controls),
            },
        }
        if sres.suppressed:
            entry["suppressions"] = [
                {"kind": "external", "justification": sres.suppression_justification}
            ]
        results.append(entry)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ComplianceEvidenceGate",
                        "version": "2.0.0",
                        "informationUri": "https://laabe-studio.pages.dev/tools/",
                        "rules": list(rules_dict.values()),
                    }
                },
                "results": results,
                "properties": {
                    "readiness_score": summary.readiness_score,
                    "grade": summary.grade,
                    "gate_status": summary.gate_status,
                    "evaluated_at": summary.evaluated_at,
                },
            }
        ],
    }


def render_auditor_markdown_package(summary: AuditEvaluationSummary) -> str:
    """Generate a clean Markdown Auditor Delivery Package summarizing control posture."""
    lines = [
        "# SOC 2 Type II & ISO/IEC 27001:2022 Automated Audit Readiness Package",
        "",
        f"- **Evaluated At (UTC):** `{summary.evaluated_at}`",
        f"- **Audit Readiness Score:** `{summary.readiness_score} / 100` (Grade `{summary.grade}`)",
        f"- **CI Compliance Gate Verdict:** `{summary.gate_status}`",
        f"- **Total Rules Evaluated:** `{summary.total_rules_evaluated}`",
        f"- **Total Open Exceptions:** `{len(summary.findings)}`",
        "",
        "## Severity Breakdown",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        lines.append(f"| {sev} | {summary.severity_counts.get(sev, 0)} |")

    lines.extend(
        [
            "",
            "## Framework Breakdown",
            "",
            "| Framework | Findings |",
            "| --- | ---: |",
        ]
    )
    for fw in ("SOC2", "ISO27001", "EVIDENCE", "CROSS_STANDARD"):
        lines.append(f"| {fw} | {summary.framework_counts.get(fw, 0)} |")

    lines.extend(["", "## Control Exceptions & Remediation Queue", ""])
    if not summary.findings:
        lines.append("All evaluated SOC 2 Type II, ISO/IEC 27001:2022, and Cryptographic Evidence Chain controls passed with zero exceptions.")
    else:
        lines.append("| Rule ID | Framework | Control | Severity | Summary | Cross-Mapping |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for f in summary.findings:
            cm = ", ".join(f.cross_mappings) if f.cross_mappings else "-"
            safe_msg = f.message.replace("|", "\\|")
            lines.append(
                f"| `{f.rule_id}` | {f.framework} | `{f.control_id}` | **{f.severity}** | {safe_msg} | {cm} |"
            )

    if summary.normalized_sarif_results:
        lines.extend(
            [
                "",
                "## Aggregated Multi-Scanner SARIF Findings",
                "",
                "| Fingerprint | Rule | Severity | Tools | SOC 2 | ISO 27001 | Status |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for r in summary.normalized_sarif_results:
            status = "Suppressed" if r.suppressed else "Open"
            lines.append(
                f"| `{r.fingerprint[:12]}` | `{r.rule_id}` | {r.severity} | {', '.join(r.source_tools)} | "
                f"{', '.join(r.soc2_controls) or '-'} | {', '.join(r.iso27001_controls) or '-'} | {status} |"
            )

    lines.append("")
    return "\n".join(lines)


def run_unified_compliance_audit(
    soc2_bundle: dict[str, Any] | None = None,
    iso27k_bundle: dict[str, Any] | None = None,
    sarif_documents: list[tuple[str, dict[str, Any]]] | None = None,
    evidence_manifest: dict[str, Any] | None = None,
    evidence_base_dir: str | pathlib.Path | None = None,
    hmac_key: str | None = None,
    reference_time: datetime.datetime | None = None,
    min_pass_score: int = 80,
) -> AuditEvaluationSummary:
    """Orchestrate full 60-rule compliance evaluation across all inputs."""
    ref_time = reference_time or datetime.datetime.now(datetime.timezone.utc)
    all_findings: list[ComplianceFinding] = []
    normalized_sarif: list[NormalizedSarifResult] = []

    if soc2_bundle is not None:
        all_findings.extend(SOC2ControlAuditor(ref_time).audit(soc2_bundle))
    if iso27k_bundle is not None:
        all_findings.extend(ISO27001AnnexAAuditor(ref_time).audit(iso27k_bundle))

    aggregator = SarifComplianceAggregator(ref_time)
    if sarif_documents:
        normalized_sarif, sarif_findings = aggregator.aggregate_sarif_documents(sarif_documents)
        all_findings.extend(sarif_findings)
    if evidence_manifest is not None:
        all_findings.extend(
            aggregator.verify_evidence_manifest(
                evidence_manifest, base_dir=evidence_base_dir, hmac_key=hmac_key
            )
        )

    all_findings.extend(evaluate_cross_standard_risks(all_findings))
    score, grade, gate_status = compute_readiness_score(all_findings, min_pass_score=min_pass_score)

    sev_counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    fw_counts: dict[str, int] = {"SOC2": 0, "ISO27001": 0, "EVIDENCE": 0, "CROSS_STANDARD": 0}
    for f in all_findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        fw_counts[f.framework] = fw_counts.get(f.framework, 0) + 1

    total_rules = (
        len(SOC2_RULE_CATALOG)
        + len(ISO27K_RULE_CATALOG)
        + len(EVD_RULE_CATALOG)
        + len(CMPCROSS_RULE_CATALOG)
    )

    return AuditEvaluationSummary(
        evaluated_at=ref_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
        readiness_score=score,
        grade=grade,
        gate_status=gate_status,
        total_rules_evaluated=total_rules,
        findings=tuple(all_findings),
        normalized_sarif_results=tuple(normalized_sarif),
        severity_counts=sev_counts,
        framework_counts=fw_counts,
    )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="compliance-evidence-gate",
        description="Zero-dependency SOC 2 Type II & ISO/IEC 27001:2022 Automated Compliance Gate CLI",
    )
    parser.add_argument("--soc2", type=str, help="Path to SOC 2 evidence bundle (JSON or YAML)")
    parser.add_argument("--iso27k", type=str, help="Path to ISO 27001:2022 evidence bundle (JSON or YAML)")
    parser.add_argument(
        "--sarif",
        action="append",
        default=[],
        help="Path to input OASIS SARIF 2.1.0 report (repeatable)",
    )
    parser.add_argument("--manifest", type=str, help="Path to cryptographic evidence manifest JSON")
    parser.add_argument("--evidence-dir", type=str, help="Base directory for evidence artifact files")
    parser.add_argument("--hmac-key", type=str, help="Optional HMAC-SHA256 verification key")
    parser.add_argument("--reference-time", type=str, help="Override UTC ISO-8601 clock for deterministic runs")
    parser.add_argument("--min-score", type=int, default=80, help="Minimum passing readiness score (default: 80)")
    parser.add_argument("--out-json", type=str, help="Write JSON auditor report to path")
    parser.add_argument("--out-md", type=str, help="Write Markdown auditor delivery package to path")
    parser.add_argument("--out-sarif", type=str, help="Write merged OASIS SARIF 2.1.0 output to path")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    ref_time = parse_iso_datetime(args.reference_time) if args.reference_time else None
    soc2_bundle = load_evidence_document(args.soc2) if args.soc2 else None
    iso27k_bundle = load_evidence_document(args.iso27k) if args.iso27k else None
    sarif_docs: list[tuple[str, dict[str, Any]]] = []
    for spath in args.sarif:
        p = pathlib.Path(spath)
        sarif_docs.append((p.name, json.loads(p.read_text(encoding="utf-8"))))
    manifest = json.loads(pathlib.Path(args.manifest).read_text(encoding="utf-8")) if args.manifest else None

    summary = run_unified_compliance_audit(
        soc2_bundle=soc2_bundle,
        iso27k_bundle=iso27k_bundle,
        sarif_documents=sarif_docs or None,
        evidence_manifest=manifest,
        evidence_base_dir=args.evidence_dir,
        hmac_key=args.hmac_key,
        reference_time=ref_time,
        min_pass_score=args.min_score,
    )

    if args.out_json:
        pathlib.Path(args.out_json).write_text(
            json.dumps(summary.to_dict(), indent=2), encoding="utf-8"
        )
    if args.out_md:
        pathlib.Path(args.out_md).write_text(
            render_auditor_markdown_package(summary), encoding="utf-8"
        )
    if args.out_sarif:
        pathlib.Path(args.out_sarif).write_text(
            json.dumps(export_merged_sarif(summary), indent=2), encoding="utf-8"
        )

    print(
        f"[ComplianceEvidenceGate] Score={summary.readiness_score}/100 "
        f"Grade={summary.grade} Gate={summary.gate_status} Findings={len(summary.findings)}"
    )
    return 0 if summary.gate_status != "FAIL" else 1


if __name__ == "__main__":
    sys.exit(main())
