#!/usr/bin/env python3
"""Unified Sovereign Cloud GDPR + HIPAA Static Audit & OASIS SARIF 2.1.0 CI/CD Gate.

Zero-dependency Python 3.11+ CLI combining:
  - 20 Sovereign Cloud & GDPR rules (SCGDPR-001..020) — LS-97 / tool_197
  - 20 HIPAA BAA & ePHI Security rules (HIPAA-001..020) — LS-98 / tool_198
  - 5 Cross-Layer Compound Regulatory Breach rules (SCHP-X01..X05)
Total: 45 deterministic rules with 0-100 Compliance Score, Letter Grade,
OASIS SARIF 2.1.0 JSON export, Executive Markdown report, and CI/CD exit gating
(exit code 2 on CRITICAL/HIGH policy failure).

Part of Book177_EN: Sovereign Cloud, GDPR & HIPAA Security Engineering.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
from typing import Iterable, Sequence

from sovereign_gdpr_auditor import (
    AuditFinding,
    AuditRule,
    SCGDPR_RULES,
    SEVERITY_ORDER,
    SEVERITY_TO_PENALTY,
    SEVERITY_TO_SARIF_LEVEL,
    SEVERITY_TO_SCORE,
    audit_sovereign_gdpr_content,
    audit_sovereign_gdpr_file,
    sort_findings,
)
from hipaa_baa_auditor import (
    HIPAA_RULES,
    audit_hipaa_baa_content,
    audit_hipaa_baa_file,
)

TOOL_NAME = "SovereignHealthGateCLI"
TOOL_VERSION = "1.0.0"
TOOL_URI = "https://github.com/laabestudio/book177-sovereign-gdpr-hipaa-gate"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".yaml",
        ".yml",
        ".hcl",
        ".tf",
        ".tfvars",
        ".json",
        ".conf",
        ".toml",
        ".cfg",
        ".ini",
        ".env",
        ".hl7",
        ".txt",
    }
)

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "__pycache__",
        ".venv",
        "venv",
        "node_modules",
        ".terraform",
    }
)

CROSS_LAYER_RULES: dict[str, AuditRule] = {
    "SCHP-X01": AuditRule(
        rule_id="SCHP-X01",
        title="Cross-Layer Breach Chain: Cross-Border Non-BAA ePHI Export",
        severity="CRITICAL",
        category="cross-layer-chain",
        regulation="GDPR Art.44-48 + 45 CFR 164.308(b)",
        description=(
            "GDPR data residency, Schrems II SCC/TIA, Art.48 isolation, or sovereign egress "
            "violation co-occurs with a missing HIPAA BAA or non-BAA external AI/SaaS ePHI "
            "export, creating dual EU supervisory authority and HHS OCR enforcement exposure."
        ),
        remediation=(
            "Pin workloads to EEA/Swiss sovereign regions with validated SCCs/Art.48 isolation "
            "and block all ePHI routing to services lacking an executed HIPAA BAA."
        ),
        references=("LS-97", "LS-98", "tool_197", "tool_198"),
    ),
    "SCHP-X02": AuditRule(
        rule_id="SCHP-X02",
        title="Cross-Layer Breach Chain: Unencrypted ePHI + Missing HYOK Sovereign Key",
        severity="CRITICAL",
        category="cross-layer-chain",
        regulation="GDPR Art.32 + 45 CFR 164.312(a)(2)(iv)/(e)",
        description=(
            "Absence of customer-held HYOK/FIPS 140-3 HSM keys or confidential compute "
            "attestation co-occurs with unencrypted ePHI storage or plaintext clinical transport, "
            "collapsing both cryptographic sovereignty and HIPAA Safe Harbor breach exemption."
        ),
        remediation=(
            "Enforce HYOK FIPS 140-3 Level 3/4 HSM root keys, AMD SEV-SNP/TDX confidential "
            "compute, AES-256-GCM at rest, and TLS 1.3 + mTLS in transit."
        ),
        references=("LS-97", "LS-98", "tool_197", "tool_198"),
    ),
    "SCHP-X03": AuditRule(
        rule_id="SCHP-X03",
        title="Cross-Layer Breach Chain: Plaintext PII/PHI Telemetry & Log Leakage",
        severity="CRITICAL",
        category="cross-layer-chain",
        regulation="GDPR Art.5/25 + 45 CFR 164.514(b)/164.312(b)",
        description=(
            "Unredacted GDPR PII in observability logs co-occurs with unscrubbed HIPAA Safe "
            "Harbor 18 identifiers or plaintext clinical PHI in application logs/traces, "
            "spreading regulated personal and health records across unencrypted log indices."
        ),
        remediation=(
            "Deploy deterministic PII/PHI scrubbing middleware across all FHIR/HL7/app pipelines "
            "and enforce Safe Harbor 18-identifier redaction before telemetry serialization."
        ),
        references=("LS-97", "LS-98", "tool_197", "tool_198"),
    ),
    "SCHP-X04": AuditRule(
        rule_id="SCHP-X04",
        title="Cross-Layer Breach Chain: Missing Crypto-Shredding + Sub-6yr WORM Audit Gap",
        severity="CRITICAL",
        category="cross-layer-chain",
        regulation="GDPR Art.17/Art.5(1)(e) + 45 CFR 164.316(b)(2)",
        description=(
            "Disabled GDPR Art.17 per-tenant crypto-shredding or unbounded PII retention "
            "co-occurs with sub-2,190-day or mutable non-WORM HIPAA audit trails, creating "
            "irreconcilable legal failure between erasure rights and 6-year forensic retention."
        ),
        remediation=(
            "Separate per-tenant crypto-shredded PII/ePHI stores from immutable 2,190-day "
            "WORM COMPLIANCE-locked pseudonymous audit trails."
        ),
        references=("LS-97", "LS-98", "tool_197", "tool_198"),
    ),
    "SCHP-X05": AuditRule(
        rule_id="SCHP-X05",
        title="Cross-Layer Breach Chain: Public Unauthenticated FHIR Endpoint + No Breach SLA",
        severity="CRITICAL",
        category="cross-layer-chain",
        regulation="GDPR Art.33 + 45 CFR 164.312(a)/164.404",
        description=(
            "Publicly exposed/unauthenticated FHIR or HL7 endpoint (or broken clinical "
            "RBAC/MFA) co-occurs with broken GDPR 72-hour or HIPAA 60-day breach notification "
            "SLAs, turning an active clinical data exposure into a silent statutory violation."
        ),
        remediation=(
            "Lock FHIR/HL7 gateways behind SMART-on-FHIR OAuth2, mTLS, and FIDO2 MFA while "
            "enforcing automated <=72h GDPR Art.33 and <=60d HIPAA breach reporting workflows."
        ),
        references=("LS-97", "LS-98", "tool_197", "tool_198"),
    ),
}

ALL_RULES: dict[str, AuditRule] = {
    **SCGDPR_RULES,
    **HIPAA_RULES,
    **CROSS_LAYER_RULES,
}


def correlate_cross_layer_findings(findings: Sequence[AuditFinding]) -> list[AuditFinding]:
    """Synthesize SCHP-X01..SCHP-X05 compound findings across GDPR & HIPAA planes."""
    by_rule: dict[str, list[AuditFinding]] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)

    rule_ids = set(by_rule.keys())
    compound: list[AuditFinding] = []

    chains: tuple[tuple[str, set[str], set[str]], ...] = (
        (
            "SCHP-X01",
            {"SCGDPR-001", "SCGDPR-002", "SCGDPR-003", "SCGDPR-013", "SCGDPR-019"},
            {"HIPAA-001", "HIPAA-002"},
        ),
        (
            "SCHP-X02",
            {"SCGDPR-004", "SCGDPR-005", "SCGDPR-006", "SCGDPR-017"},
            {"HIPAA-003", "HIPAA-004"},
        ),
        (
            "SCHP-X03",
            {"SCGDPR-012"},
            {"HIPAA-007", "HIPAA-018"},
        ),
        (
            "SCHP-X04",
            {"SCGDPR-008", "SCGDPR-009"},
            {"HIPAA-008", "HIPAA-017"},
        ),
        (
            "SCHP-X05",
            {"HIPAA-016", "HIPAA-005", "HIPAA-006"},
            {"SCGDPR-011", "HIPAA-012"},
        ),
    )

    for chain_id, left_set, right_set in chains:
        left_hits = sorted(rule_ids & left_set)
        right_hits = sorted(rule_ids & right_set)
        if left_hits and right_hits:
            anchor = by_rule[left_hits[0]][0]
            rule = CROSS_LAYER_RULES[chain_id]
            evidence = (
                f"Correlated compound risk: {', '.join(left_hits)} "
                f"+ {', '.join(right_hits)}"
            )
            compound.append(
                AuditFinding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    category=rule.category,
                    regulation=rule.regulation,
                    file_path=anchor.file_path,
                    line_number=anchor.line_number,
                    evidence=evidence,
                    remediation=rule.remediation,
                    references=rule.references,
                )
            )

    return sort_findings(compound)


def compute_compliance_score(findings: Sequence[AuditFinding]) -> tuple[int, str]:
    """Compute deterministic 0-100 compliance score and letter grade."""
    penalty = sum(SEVERITY_TO_PENALTY.get(f.severity, 0) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 98:
        grade = "A+"
    elif score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def discover_files(targets: Sequence[str | Path]) -> list[Path]:
    """Discover all auditable files under one or more file/directory paths."""
    discovered: list[Path] = []
    seen: set[Path] = set()
    for raw in targets:
        path = Path(raw)
        if not path.exists():
            raise FileNotFoundError(f"Audit target does not exist: {path}")
        if path.is_file():
            resolved = path.resolve()
            if resolved not in seen:
                seen.add(resolved)
                discovered.append(path)
        else:
            for item in sorted(path.rglob("*")):
                if any(part in IGNORED_DIRS for part in item.parts):
                    continue
                if item.is_file() and item.suffix.lower() in SUPPORTED_EXTENSIONS:
                    resolved = item.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        discovered.append(item)
    return discovered


def audit_content_unified(content: str, file_path: str = "<memory>") -> list[AuditFinding]:
    """Run all 40 base rules + 5 cross-layer rules on an in-memory text payload."""
    base = audit_sovereign_gdpr_content(content, file_path) + audit_hipaa_baa_content(
        content, file_path
    )
    compound = correlate_cross_layer_findings(base)
    return sort_findings(base + compound)


def audit_targets(targets: Sequence[str | Path]) -> tuple[list[Path], list[AuditFinding]]:
    """Audit all discovered files and synthesize repository-wide compound risks."""
    files = discover_files(targets)
    base_findings: list[AuditFinding] = []
    for file_path in files:
        base_findings.extend(audit_sovereign_gdpr_file(file_path))
        base_findings.extend(audit_hipaa_baa_file(file_path))
    compound = correlate_cross_layer_findings(base_findings)
    return files, sort_findings(base_findings + compound)


def _fingerprint(finding: AuditFinding) -> str:
    payload = f"{finding.rule_id}|{finding.file_path}|{finding.line_number}|{finding.evidence}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def build_sarif_report(
    findings: Sequence[AuditFinding],
    scanned_files: Sequence[str | Path] = (),
) -> dict[str, object]:
    """Build an OASIS SARIF 2.1.0 compliant dictionary."""
    score, grade = compute_compliance_score(findings)
    rules_payload = []
    for rule_id in sorted(ALL_RULES.keys()):
        rule = ALL_RULES[rule_id]
        rules_payload.append(
            {
                "id": rule.rule_id,
                "name": rule.rule_id.replace("-", "_"),
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {
                    "text": f"[{rule.regulation}] {rule.remediation}",
                    "markdown": f"**Regulation**: `{rule.regulation}`\n\n**Remediation**: {rule.remediation}",
                },
                "defaultConfiguration": {
                    "level": SEVERITY_TO_SARIF_LEVEL.get(rule.severity, "warning")
                },
                "properties": {
                    "severity": rule.severity,
                    "category": rule.category,
                    "regulation": rule.regulation,
                    "security-severity": SEVERITY_TO_SCORE.get(rule.severity, "5.0"),
                    "tags": list(rule.references) + [rule.category, rule.regulation],
                },
            }
        )

    results_payload = []
    for f in sort_findings(findings):
        results_payload.append(
            {
                "ruleId": f.rule_id,
                "level": SEVERITY_TO_SARIF_LEVEL.get(f.severity, "warning"),
                "message": {
                    "text": f"{f.title} ({f.regulation}) — Evidence: {f.evidence}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(f.file_path)},
                            "region": {"startLine": f.line_number},
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": _fingerprint(f),
                },
                "properties": {
                    "severity": f.severity,
                    "category": f.category,
                    "regulation": f.regulation,
                    "remediation": f.remediation,
                    "references": list(f.references),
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
                        "informationUri": TOOL_URI,
                        "rules": rules_payload,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "scannedFileCount": len(scanned_files),
                            "complianceScore": score,
                            "complianceGrade": grade,
                            "ecosystem": ["LS-97", "LS-98", "tool_197", "tool_198"],
                        },
                    }
                ],
                "results": results_payload,
            }
        ],
    }


def render_markdown_report(
    findings: Sequence[AuditFinding],
    scanned_files: Sequence[str | Path] = (),
) -> str:
    """Render an executive DPO/CISO Markdown compliance report."""
    ordered = sort_findings(findings)
    counts = Counter(f.severity for f in ordered)
    score, grade = compute_compliance_score(ordered)

    lines: list[str] = [
        "# Sovereign Cloud GDPR & HIPAA Compliance Audit Report",
        "",
        f"- **Tool**: `{TOOL_NAME}` v`{TOOL_VERSION}` (Companion to `LS-97`, `LS-98`, `tool_197`, `tool_198`)",
        f"- **Scanned Files**: `{len(scanned_files)}`",
        f"- **Total Findings**: `{len(ordered)}`",
        f"- **Compliance Score**: **`{score}/100` (Grade `{grade}`)**",
        f"- **Severity Breakdown**: CRITICAL=`{counts['CRITICAL']}`, HIGH=`{counts['HIGH']}`, "
        f"MEDIUM=`{counts['MEDIUM']}`, LOW=`{counts['LOW']}`",
        "",
    ]

    if not ordered:
        lines.append("> **PASS**: Zero Sovereign Cloud GDPR, HIPAA BAA/ePHI, or cross-layer compliance violations detected.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "## Findings Matrix",
            "",
            "| Rule ID | Severity | Regulation | Location | Evidence | Remediation |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for f in ordered:
        safe_ev = f.evidence.replace("|", "\\|")
        safe_rem = f.remediation.replace("|", "\\|")
        lines.append(
            f"| `{f.rule_id}` | **{f.severity}** | `{f.regulation}` | "
            f"`{f.file_path}:{f.line_number}` | `{safe_ev}` | {safe_rem} |"
        )

    return "\n".join(lines) + "\n"


def should_fail_gate(findings: Iterable[AuditFinding], fail_on: str) -> bool:
    """Return True if any finding meets or exceeds the fail_on threshold."""
    threshold_key = fail_on.strip().upper()
    if threshold_key == "NONE":
        return False
    threshold = SEVERITY_ORDER.get(threshold_key, SEVERITY_ORDER["HIGH"])
    return any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings)


def format_rule_catalog() -> str:
    """Format all 45 deterministic rules for --list-rules output."""
    lines = [
        f"{TOOL_NAME} v{TOOL_VERSION} — 45 Deterministic Rules (LS-97 / LS-98 / tool_197 / tool_198)",
        "-" * 96,
    ]
    for rule_id in sorted(ALL_RULES.keys()):
        r = ALL_RULES[rule_id]
        lines.append(f"{r.rule_id:<11} [{r.severity:<8}] ({r.regulation:<26}) {r.title}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sovereign_health_gate_cli.py",
        description=(
            "Zero-dependency 45-rule Sovereign Cloud GDPR & HIPAA static compliance gate "
            "with OASIS SARIF 2.1.0 and Markdown reporting (exit 2 on CRITICAL/HIGH)."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="File(s) or directory(ies) to audit.",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="Print all 45 deterministic rules and exit 0.",
    )
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Minimum severity triggering CI/CD gate failure exit code 2 (default: high).",
    )
    parser.add_argument(
        "--sarif-out",
        type=Path,
        default=None,
        help="Write OASIS SARIF 2.1.0 JSON report to path.",
    )
    parser.add_argument(
        "--md-out",
        type=Path,
        default=None,
        help="Write executive Markdown report to path.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Write structured summary JSON report to path.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress stdout summary output.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        print(format_rule_catalog())
        return 0

    if not args.targets:
        print("Error: at least one target file or directory is required (or use --list-rules).", file=sys.stderr)
        return 1

    try:
        scanned_files, findings = audit_targets(args.targets)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    score, grade = compute_compliance_score(findings)

    if args.sarif_out is not None:
        args.sarif_out.parent.mkdir(parents=True, exist_ok=True)
        sarif_doc = build_sarif_report(findings, scanned_files)
        args.sarif_out.write_text(json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8")

    if args.md_out is not None:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(render_markdown_report(findings, scanned_files), encoding="utf-8")

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        summary = {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "scanned_files": [str(p) for p in scanned_files],
            "compliance_score": score,
            "compliance_grade": grade,
            "total_findings": len(findings),
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "title": f.title,
                    "severity": f.severity,
                    "regulation": f.regulation,
                    "file_path": f.file_path,
                    "line_number": f.line_number,
                    "evidence": f.evidence,
                    "remediation": f.remediation,
                }
                for f in findings
            ],
        }
        args.json_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    if not args.quiet:
        counts = Counter(f.severity for f in findings)
        print(
            f"[{TOOL_NAME}] Scanned {len(scanned_files)} file(s) | "
            f"Score: {score}/100 ({grade}) | "
            f"Findings: {len(findings)} "
            f"(CRITICAL={counts['CRITICAL']}, HIGH={counts['HIGH']}, "
            f"MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']})"
        )
        for f in findings:
            print(f"  - [{f.severity}] {f.rule_id} ({f.file_path}:{f.line_number}): {f.evidence}")

    if should_fail_gate(findings, args.fail_on):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
