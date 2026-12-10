#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unified Zero-Dependency Multi-Cloud IAM Drift & GraphQL Zero-Trust CI/CD Gate CLI.

Subcommands:
  - audit-iam     : Audit live AWS/GCP/Azure IAM snapshot, optional baseline state drift,
                    and multi-cloud privilege escalation graphs (IAM-001 .. IAM-028).
  - audit-graphql : Audit GraphQL SDL schema, executable Query documents, and cross-document
                    AST complexity & AuthZ governance (GQL-001 .. GQL-027).
  - audit-all     : Run both auditors and emit a unified JSON / SARIF 2.1.0 / Markdown gate report.

Exit Codes:
  0 — Gate passed (no findings at or above --fail-on threshold).
  1 — Policy gate failed (one or more findings at or above --fail-on threshold).
  2 — CLI argument error, I/O failure, invalid JSON, or GraphQL syntax error.

Part of Book142: Multi-Cloud IAM Drift & GraphQL Zero-Trust Engineering Handbook
Companion to LS-70 / LS-71 & tool_125 / tool_126.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Set

from multicloud_iam_drift_auditor import (
    AuditReport,
    MultiCloudIAMDriftAuditor,
    RULE_CATALOG as IAM_RULES,
    SEVERITY_RANK,
    report_to_markdown,
    report_to_sarif,
)
from graphql_sdl_ast_auditor import (
    GQL_RULE_CATALOG,
    GraphQLSyntaxError,
    GraphQLZeroTrustAuditor,
)

UNIFIED_TOOL_NAME = "LaabeZeroTrustGateCLI"
UNIFIED_TOOL_VERSION = "1.42.0"
ALL_RULES = {**IAM_RULES, **GQL_RULE_CATALOG}


def _load_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _load_text(path: str) -> str:
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def _load_suppression_baseline(path: Optional[str]) -> Set[str]:
    if not path:
        return set()
    data = _load_json(path)
    if isinstance(data, list):
        return {str(x) for x in data}
    if isinstance(data, dict):
        if "suppressed_fingerprints" in data and isinstance(data["suppressed_fingerprints"], list):
            return {str(x) for x in data["suppressed_fingerprints"]}
        if "findings" in data and isinstance(data["findings"], list):
            return {str(f["fingerprint"]) for f in data["findings"] if isinstance(f, dict) and "fingerprint" in f}
    raise ValueError(f"Unsupported suppression baseline format in '{path}'")


def _merge_reports(reports: Sequence[AuditReport]) -> AuditReport:
    findings = []
    drifts = []
    esc_paths = []
    suppressed = 0
    for r in reports:
        findings.extend(r.findings)
        drifts.extend(r.drift_records)
        esc_paths.extend(r.escalation_paths)
        suppressed += r.suppressed_count
    findings.sort(key=lambda x: (-SEVERITY_RANK.get(x.severity, 0), x.rule_id, x.resource, x.fingerprint))
    return AuditReport(
        tool=UNIFIED_TOOL_NAME,
        version=UNIFIED_TOOL_VERSION,
        timestamp_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        findings=findings,
        drift_records=drifts,
        escalation_paths=esc_paths,
        suppressed_count=suppressed,
    )


def _add_common_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--format",
        choices=("json", "sarif", "markdown"),
        default="json",
        help="Output report format (default: json).",
    )
    p.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Minimum severity triggering non-zero exit code 1 (default: high).",
    )
    p.add_argument(
        "--baseline",
        default=None,
        help="Path to JSON suppression baseline file containing accepted finding fingerprints.",
    )
    p.add_argument(
        "--output",
        default=None,
        help="Optional output path to write report instead of stdout.",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zerotrust_gate_cli",
        description="Zero-Dependency Multi-Cloud IAM Drift & GraphQL Zero-Trust CI/CD Gate",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_iam = sub.add_parser("audit-iam", help="Audit multi-cloud AWS/GCP/Azure IAM drift and escalation graphs.")
    p_iam.add_argument("--live", required=True, help="Path to live multi-cloud IAM snapshot JSON.")
    p_iam.add_argument("--baseline-state", default=None, help="Path to declared IaC baseline IAM snapshot JSON.")
    p_iam.add_argument("--max-key-age", type=int, default=90, help="Max access key age in days (default: 90).")
    _add_common_flags(p_iam)

    p_gql = sub.add_parser("audit-graphql", help="Audit GraphQL SDL schemas and executable query documents.")
    p_gql.add_argument("--sdl", default=None, help="Path to GraphQL SDL schema file.")
    p_gql.add_argument("--query", default=None, help="Path to GraphQL executable query file.")
    p_gql.add_argument("--max-depth", type=int, default=6, help="Maximum AST query depth (default: 6).")
    p_gql.add_argument("--max-aliases", type=int, default=10, help="Maximum aliases per operation (default: 10).")
    p_gql.add_argument("--max-complexity", type=int, default=250, help="Maximum static complexity budget (default: 250).")
    p_gql.add_argument("--max-page-size", type=int, default=100, help="Maximum allowed pagination limit (default: 100).")
    _add_common_flags(p_gql)

    p_all = sub.add_parser("audit-all", help="Run both IAM Drift and GraphQL Zero-Trust audits into a unified report.")
    p_all.add_argument("--live", default=None, help="Path to live multi-cloud IAM snapshot JSON.")
    p_all.add_argument("--baseline-state", default=None, help="Path to declared IaC baseline IAM snapshot JSON.")
    p_all.add_argument("--max-key-age", type=int, default=90, help="Max access key age in days (default: 90).")
    p_all.add_argument("--sdl", default=None, help="Path to GraphQL SDL schema file.")
    p_all.add_argument("--query", default=None, help="Path to GraphQL executable query file.")
    p_all.add_argument("--max-depth", type=int, default=6, help="Maximum AST query depth (default: 6).")
    p_all.add_argument("--max-aliases", type=int, default=10, help="Maximum aliases per operation (default: 10).")
    p_all.add_argument("--max-complexity", type=int, default=250, help="Maximum static complexity budget (default: 250).")
    p_all.add_argument("--max-page-size", type=int, default=100, help="Maximum allowed pagination limit (default: 100).")
    _add_common_flags(p_all)

    return parser


def _render_report(report: AuditReport, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report.to_dict(), indent=2, sort_keys=False) + "\n"
    if fmt == "sarif":
        return json.dumps(report_to_sarif(report, rules_catalog=ALL_RULES), indent=2) + "\n"
    return report_to_markdown(report)


def _should_fail(report: AuditReport, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = SEVERITY_RANK[fail_on.upper()]
    return any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in report.findings)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        suppressed = _load_suppression_baseline(args.baseline)
        reports: List[AuditReport] = []

        if args.command == "audit-iam":
            live_data = _load_json(args.live)
            base_data = _load_json(args.baseline_state) if args.baseline_state else None
            auditor = MultiCloudIAMDriftAuditor(max_key_age_days=args.max_key_age)
            reports.append(auditor.audit(live_data, base_data, suppressed_fingerprints=suppressed))

        elif args.command == "audit-graphql":
            if not args.sdl and not args.query:
                sys.stderr.write("ERROR: audit-graphql requires at least --sdl or --query.\n")
                return 2
            sdl_src = _load_text(args.sdl) if args.sdl else None
            query_src = _load_text(args.query) if args.query else None
            src_name = os.path.basename(args.sdl or args.query or "graphql")
            gql_auditor = GraphQLZeroTrustAuditor(
                max_depth=args.max_depth,
                max_aliases=args.max_aliases,
                max_complexity=args.max_complexity,
                max_page_size=args.max_page_size,
            )
            reports.append(
                gql_auditor.audit(
                    sdl_source=sdl_src,
                    query_source=query_src,
                    source_name=src_name,
                    suppressed_fingerprints=suppressed,
                )
            )

        elif args.command == "audit-all":
            if not args.live and not args.sdl and not args.query:
                sys.stderr.write("ERROR: audit-all requires at least one of --live, --sdl, or --query.\n")
                return 2
            if args.live:
                live_data = _load_json(args.live)
                base_data = _load_json(args.baseline_state) if args.baseline_state else None
                auditor = MultiCloudIAMDriftAuditor(max_key_age_days=args.max_key_age)
                reports.append(auditor.audit(live_data, base_data, suppressed_fingerprints=suppressed))
            if args.sdl or args.query:
                sdl_src = _load_text(args.sdl) if args.sdl else None
                query_src = _load_text(args.query) if args.query else None
                src_name = os.path.basename(args.sdl or args.query or "graphql")
                gql_auditor = GraphQLZeroTrustAuditor(
                    max_depth=args.max_depth,
                    max_aliases=args.max_aliases,
                    max_complexity=args.max_complexity,
                    max_page_size=args.max_page_size,
                )
                reports.append(
                    gql_auditor.audit(
                        sdl_source=sdl_src,
                        query_source=query_src,
                        source_name=src_name,
                        suppressed_fingerprints=suppressed,
                    )
                )

        final_report = reports[0] if len(reports) == 1 else _merge_reports(reports)
        rendered = _render_report(final_report, args.format)

        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(rendered)
        else:
            sys.stdout.write(rendered)

        return 1 if _should_fail(final_report, args.fail_on) else 0

    except (OSError, ValueError, json.JSONDecodeError, GraphQLSyntaxError) as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
