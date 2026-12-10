#!/usr/bin/env python3
"""Unified Zero-Dependency API Zero-Trust & SBOM/VEX CI Gate CLI.

Subcommands:
  audit-openapi   Audit an OpenAPI 3.0/3.1 JSON/YAML contract
  audit-kong      Audit a Kong decK JSON/YAML gateway configuration
  audit-sbom      Audit a CycloneDX/SPDX SBOM with optional OpenVEX v0.2.0 & advisories
  audit-all       Run any combination of OpenAPI, Kong, and SBOM/VEX auditors
  sarif           Emit a unified OASIS SARIF 2.1.0 JSON report across all supplied inputs

Exit codes:
  0  Pass (no findings meeting or exceeding --fail-on threshold)
  2  Policy gate failed (blocking findings >= --fail-on threshold)
  1  Runtime, I/O, argument, or schema parsing error

Aligned with Book154 (LS-80 / LS-81 & tool_150 / tool_151). Python 3.11+ stdlib only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from kong_gateway_auditor import KongAuditReport, audit_kong_file
from openapi_zerotrust_auditor import (
    SEVERITY_ORDER,
    OpenAPIAuditReport,
    audit_openapi_file,
)
from sbom_vex_auditor import SBOMVEXAuditReport, audit_sbom_files


TOOL_NAME = "api-sbom-zerotrust-gate"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SEVERITY_TO_SARIF_LEVEL: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

SEVERITY_TO_SECURITY_SCORE: dict[str, str] = {
    "CRITICAL": "9.5",
    "HIGH": "8.0",
    "MEDIUM": "5.5",
    "LOW": "2.5",
    "INFO": "0.0",
}


def normalize_findings_for_sarif(
    openapi_report: OpenAPIAuditReport | None = None,
    kong_report: KongAuditReport | None = None,
    sbom_report: SBOMVEXAuditReport | None = None,
) -> list[dict[str, Any]]:
    """Flatten findings across all three engines into a canonical list."""
    unified: list[dict[str, Any]] = []

    if openapi_report is not None:
        for f in openapi_report.findings:
            loc = f"{f.method.upper()} {f.path}".strip()
            unified.append(
                {
                    "engine": "openapi",
                    "rule_id": f.rule_id,
                    "title": f.title,
                    "severity": f.severity,
                    "category": f.owasp_category,
                    "artifact_uri": openapi_report.source_file,
                    "logical_location": loc,
                    "message": f.message,
                    "remediation": f.remediation,
                    "evidence": f.evidence,
                }
            )

    if kong_report is not None:
        for f in kong_report.findings:
            loc = f"{f.resource_type}:{f.resource_name}"
            unified.append(
                {
                    "engine": "kong",
                    "rule_id": f.rule_id,
                    "title": f.title,
                    "severity": f.severity,
                    "category": f.resource_type,
                    "artifact_uri": kong_report.source_file,
                    "logical_location": loc,
                    "message": f.message,
                    "remediation": f.remediation,
                    "evidence": f.evidence,
                }
            )

    if sbom_report is not None:
        for f in sbom_report.findings:
            unified.append(
                {
                    "engine": "sbom_vex",
                    "rule_id": f.rule_id,
                    "title": f.title,
                    "severity": f.severity,
                    "category": f.category,
                    "artifact_uri": sbom_report.source_file,
                    "logical_location": f.component,
                    "message": f.message,
                    "remediation": f.remediation,
                    "evidence": f.evidence,
                }
            )

    unified.sort(
        key=lambda item: (
            -SEVERITY_ORDER.get(item["severity"], 0),
            item["rule_id"],
            item["logical_location"],
        )
    )
    return unified


def build_sarif_210(
    unified_findings: list[dict[str, Any]],
    *,
    exit_code: int = 0,
) -> dict[str, Any]:
    """Generate a standards-compliant OASIS SARIF 2.1.0 document."""
    rules_map: dict[str, dict[str, Any]] = {}
    rule_indices: dict[str, int] = {}
    results: list[dict[str, Any]] = []

    for item in unified_findings:
        rid = item["rule_id"]
        if rid not in rules_map:
            rule_indices[rid] = len(rules_map)
            rules_map[rid] = {
                "id": rid,
                "name": rid.replace("-", "_"),
                "shortDescription": {"text": item["title"]},
                "fullDescription": {"text": item["title"]},
                "help": {
                    "text": item["remediation"],
                    "markdown": f"**Remediation:** {item['remediation']}",
                },
                "defaultConfiguration": {
                    "level": SEVERITY_TO_SARIF_LEVEL.get(item["severity"], "warning")
                },
                "properties": {
                    "tags": [
                        "security",
                        "zero-trust",
                        item["engine"],
                        item["category"],
                    ],
                    "security-severity": SEVERITY_TO_SECURITY_SCORE.get(
                        item["severity"], "5.0"
                    ),
                },
            }

        fp_seed = f"{item['engine']}|{rid}|{item['artifact_uri']}|{item['logical_location']}|{item['message']}"
        fingerprint = hashlib.sha256(fp_seed.encode("utf-8")).hexdigest()[:32]

        results.append(
            {
                "ruleId": rid,
                "ruleIndex": rule_indices[rid],
                "level": SEVERITY_TO_SARIF_LEVEL.get(item["severity"], "warning"),
                "message": {"text": f"[{item['logical_location']}] {item['message']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": item["artifact_uri"]}
                        },
                        "logicalLocations": [
                            {
                                "name": item["logical_location"],
                                "fullyQualifiedName": f"{item['engine']}::{item['logical_location']}",
                                "kind": item["engine"],
                            }
                        ],
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": fingerprint},
                "properties": {
                    "severity": item["severity"],
                    "engine": item["engine"],
                    "category": item["category"],
                    "remediation": item["remediation"],
                    "evidence": item["evidence"],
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
                        "informationUri": "https://owasp.org/API-Security/",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "exitCode": exit_code,
                        "endTimeUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                ],
            }
        ],
    }


def evaluate_fail_threshold(
    unified_findings: list[dict[str, Any]], fail_on: str
) -> tuple[bool, int]:
    """Return (blocked, count_of_blocking_findings) for --fail-on threshold."""
    threshold_key = fail_on.upper()
    if threshold_key == "NONE":
        return False, 0
    min_rank = SEVERITY_ORDER.get(threshold_key, SEVERITY_ORDER["HIGH"])
    blocking = [
        f for f in unified_findings if SEVERITY_ORDER.get(f["severity"], 0) >= min_rank
    ]
    return bool(blocking), len(blocking)


def render_executive_markdown(
    *,
    openapi_report: OpenAPIAuditReport | None,
    kong_report: KongAuditReport | None,
    sbom_report: SBOMVEXAuditReport | None,
    unified_findings: list[dict[str, Any]],
    fail_on: str,
    blocked: bool,
    blocking_count: int,
) -> str:
    """Render a unified Markdown executive summary for PR comments & CI logs."""
    scores: list[int] = []
    engine_rows: list[str] = []

    if openapi_report is not None:
        scores.append(openapi_report.score)
        engine_rows.append(
            f"| OpenAPI Zero-Trust | `{openapi_report.source_file}` | "
            f"**{openapi_report.score}/100 ({openapi_report.grade})** | {len(openapi_report.findings)} |"
        )
    if kong_report is not None:
        scores.append(kong_report.score)
        engine_rows.append(
            f"| Kong Gateway decK | `{kong_report.source_file}` | "
            f"**{kong_report.score}/100 ({kong_report.grade})** | {len(kong_report.findings)} |"
        )
    if sbom_report is not None:
        scores.append(sbom_report.score)
        engine_rows.append(
            f"| SBOM & OpenVEX | `{sbom_report.source_file}` | "
            f"**{sbom_report.score}/100 ({sbom_report.grade})** | {len(sbom_report.findings)} |"
        )

    composite_score = round(sum(scores) / len(scores)) if scores else 100
    status_badge = "BLOCKED" if blocked else "PASSED"

    counts = {k: 0 for k in SEVERITY_ORDER}
    for f in unified_findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    lines = [
        "# API Zero-Trust & Supply-Chain CI Gate Executive Summary",
        "",
        f"- **Gate Decision**: **{status_badge}** (`--fail-on {fail_on}`, blocking findings: `{blocking_count}`)",
        f"- **Composite Security Score**: **{composite_score}/100**",
        f"- **Total Findings**: `{len(unified_findings)}` "
        f"(CRITICAL={counts['CRITICAL']}, HIGH={counts['HIGH']}, MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']})",
        "",
        "## Engine Scorecard",
        "",
        "| Engine | Artifact | Score | Findings |",
        "|---|---|---|---|",
        *engine_rows,
        "",
    ]

    if sbom_report is not None:
        vs = sbom_report.vex_summary
        lines.extend(
            [
                "## OpenVEX Exploitability Triage",
                "",
                f"- NTIA Minimum Elements: **{'PASS' if sbom_report.ntia_compliant else 'FAIL'}**",
                f"- Verified `not_affected` Exemptions: `{vs.get('verified_not_affected', 0)}`",
                f"- Rejected/Forged `not_affected` Claims: `{vs.get('rejected_not_affected', 0)}`",
                f"- Confirmed `affected` Blockers: `{vs.get('affected', 0)}`",
                f"- Contradicted `fixed` Claims: `{vs.get('fixed_contradicted', 0)}`",
                "",
            ]
        )

    if unified_findings:
        lines.extend(
            [
                "## Prioritized Findings",
                "",
                "| Engine | Rule | Severity | Location | Message |",
                "|---|---|---|---|---|",
            ]
        )
        for item in unified_findings:
            msg = item["message"].replace("|", "\\|")
            lines.append(
                f"| `{item['engine']}` | `{item['rule_id']}` | **{item['severity']}** | "
                f"`{item['logical_location']}` | {msg} |"
            )
    else:
        lines.append("All API zero-trust, gateway hardening, and SBOM/VEX supply-chain gates passed.")

    return "\n".join(lines)


def _add_common_output_flags(parser: argparse.ArgumentParser, default_format: str = "json") -> None:
    parser.add_argument(
        "--format",
        choices=("json", "markdown", "sarif"),
        default=default_format,
        help=f"Output report format (default: {default_format})",
    )
    parser.add_argument(
        "--output",
        type=str,
        default=None,
        help="Optional output file path (writes to stdout if omitted)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Minimum severity that triggers CI exit code 2 (default: high)",
    )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Zero-dependency OpenAPI, Kong decK, and CycloneDX/SPDX + OpenVEX security gate CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # audit-openapi
    p_oapi = sub.add_parser("audit-openapi", help="Audit an OpenAPI 3.0/3.1 JSON/YAML spec")
    p_oapi.add_argument("spec", help="Path to OpenAPI JSON/YAML specification")
    p_oapi.add_argument("--max-pagination", type=int, default=500, help="Max safe pagination limit")
    _add_common_output_flags(p_oapi, default_format="json")

    # audit-kong
    p_kong = sub.add_parser("audit-kong", help="Audit a Kong decK JSON/YAML declarative config")
    p_kong.add_argument("config", help="Path to Kong decK JSON/YAML file")
    p_kong.add_argument("--require-upstream-mtls", action="store_true", help="Require client_certificate on HTTPS services")
    _add_common_output_flags(p_kong, default_format="json")

    # audit-sbom
    p_sbom = sub.add_parser("audit-sbom", help="Audit a CycloneDX/SPDX SBOM + optional OpenVEX")
    p_sbom.add_argument("sbom", help="Path to CycloneDX 1.4/1.5 or SPDX 2.2/2.3 JSON file")
    p_sbom.add_argument("--vex", type=str, default=None, help="Optional OpenVEX v0.2.0 JSON path")
    p_sbom.add_argument("--advisories", type=str, default=None, help="Optional CVE advisories JSON path")
    _add_common_output_flags(p_sbom, default_format="json")

    # audit-all
    p_all = sub.add_parser("audit-all", help="Audit OpenAPI, Kong, and SBOM/VEX together")
    p_all.add_argument("--openapi", type=str, default=None, help="Path to OpenAPI spec")
    p_all.add_argument("--kong", type=str, default=None, help="Path to Kong decK config")
    p_all.add_argument("--sbom", type=str, default=None, help="Path to CycloneDX/SPDX SBOM JSON")
    p_all.add_argument("--vex", type=str, default=None, help="Optional OpenVEX v0.2.0 JSON path")
    p_all.add_argument("--advisories", type=str, default=None, help="Optional CVE advisories JSON path")
    _add_common_output_flags(p_all, default_format="markdown")

    # sarif
    p_sarif = sub.add_parser("sarif", help="Emit unified OASIS SARIF 2.1.0 JSON report")
    p_sarif.add_argument("--openapi", type=str, default=None, help="Path to OpenAPI spec")
    p_sarif.add_argument("--kong", type=str, default=None, help="Path to Kong decK config")
    p_sarif.add_argument("--sbom", type=str, default=None, help="Path to CycloneDX/SPDX SBOM JSON")
    p_sarif.add_argument("--vex", type=str, default=None, help="Optional OpenVEX v0.2.0 JSON path")
    p_sarif.add_argument("--advisories", type=str, default=None, help="Optional CVE advisories JSON path")
    p_sarif.add_argument("--output", type=str, default=None, help="Output SARIF file path")
    p_sarif.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Minimum severity that triggers CI exit code 2 (default: high)",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1

    openapi_report: OpenAPIAuditReport | None = None
    kong_report: KongAuditReport | None = None
    sbom_report: SBOMVEXAuditReport | None = None

    try:
        if args.command == "audit-openapi":
            openapi_report = audit_openapi_file(
                args.spec, max_pagination_limit=args.max_pagination
            )
            fmt = args.format
        elif args.command == "audit-kong":
            kong_report = audit_kong_file(
                args.config, require_upstream_mtls=args.require_upstream_mtls
            )
            fmt = args.format
        elif args.command == "audit-sbom":
            sbom_report = audit_sbom_files(
                args.sbom, vex_path=args.vex, advisories_path=args.advisories
            )
            fmt = args.format
        elif args.command in {"audit-all", "sarif"}:
            if not any((args.openapi, args.kong, args.sbom)):
                print(
                    "Error: supply at least one of --openapi, --kong, or --sbom.",
                    file=sys.stderr,
                )
                return 1
            if args.openapi:
                openapi_report = audit_openapi_file(args.openapi)
            if args.kong:
                kong_report = audit_kong_file(args.kong)
            if args.sbom:
                sbom_report = audit_sbom_files(
                    args.sbom, vex_path=args.vex, advisories_path=args.advisories
                )
            fmt = "sarif" if args.command == "sarif" else args.format
        else:
            return 1
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    unified = normalize_findings_for_sarif(openapi_report, kong_report, sbom_report)
    blocked, blocking_count = evaluate_fail_threshold(unified, args.fail_on)
    exit_code = 2 if blocked else 0

    if fmt == "sarif":
        rendered = json.dumps(build_sarif_210(unified, exit_code=exit_code), indent=2)
    elif fmt == "markdown":
        rendered = render_executive_markdown(
            openapi_report=openapi_report,
            kong_report=kong_report,
            sbom_report=sbom_report,
            unified_findings=unified,
            fail_on=args.fail_on,
            blocked=blocked,
            blocking_count=blocking_count,
        )
    else:
        payload: dict[str, Any] = {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "gate_decision": "BLOCKED" if blocked else "PASSED",
            "fail_on": args.fail_on,
            "blocking_findings": blocking_count,
            "total_findings": len(unified),
            "reports": {},
        }
        if openapi_report is not None:
            payload["reports"]["openapi"] = openapi_report.to_dict()
        if kong_report is not None:
            payload["reports"]["kong"] = kong_report.to_dict()
        if sbom_report is not None:
            payload["reports"]["sbom_vex"] = sbom_report.to_dict()
        rendered = json.dumps(payload, indent=2)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
