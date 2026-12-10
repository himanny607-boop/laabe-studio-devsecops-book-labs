#!/usr/bin/env python3
"""
pg_zero_trust_gate_cli.py — Unified PostgreSQL & Supabase Zero-Trust CI Security Gate.

Combines:
  - pg_rls_auditor.py        (20 rules: PGRLS-001 .. PGRLS-020)
  - pg_migration_auditor.py  (20 rules: PGMIG-001 .. PGMIG-020)
  - pg_hba_config_auditor.py (15 rules: PGCFG-001 .. PGCFG-015)
  - Cross-Layer Correlator   ( 5 rules: PGCROSS-001 .. PGCROSS-005)
Total: 60 deterministic rules.

Outputs:
  - OASIS SARIF 2.1.0 (--format sarif)
  - Structured JSON   (--format json)
  - Markdown Summary  (--format markdown)

Deterministic Exit Codes:
  - 0: PASS (no finding meets or exceeds --fail-on threshold)
  - 1: FAIL (one or more findings meet or exceed --fail-on threshold)
  - 2: ERROR (invalid arguments, nonexistent target path, or runtime error)

Pure Python 3.11+ standard library only. No third-party packages required.
Companion to:
  PostgreSQL, Supabase RLS & Zero-Trust Database Security Playbook
  Laabe Studio Zero-Dependency Engineering Manuals (Volume 16)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

from pg_hba_config_auditor import CONFIG_RULES, PgHbaConfigAuditor
from pg_migration_auditor import MIGRATION_RULES, PgMigrationAuditor
from pg_rls_auditor import (
    Finding,
    PgRlsAuditor,
    RLS_RULES,
    RuleSpec,
    SEVERITY_ORDER,
)


TOOL_NAME = "pg-zero-trust-gate"
TOOL_VERSION = "1.0.0"
TOOL_INFO_URI = "https://laabe-studio.pages.dev/tools/"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"


CROSS_LAYER_RULES: Dict[str, RuleSpec] = {
    "PGCROSS-001": RuleSpec(
        rule_id="PGCROSS-001",
        title="Compound RLS Nullification: Global row_security=off or BYPASSRLS role active",
        severity="CRITICAL",
        cwe="CWE-862",
        description=(
            "Cross-layer correlation detected either global 'row_security = off' "
            "(PGCFG-009 / PGMIG-019) or a BYPASSRLS/SUPERUSER application role "
            "(PGRLS-010) alongside schema/RLS artifacts, rendering tenant "
            "isolation policies completely inert."
        ),
        remediation=(
            "Restore 'row_security = on' across cluster configuration, strip "
            "BYPASSRLS/SUPERUSER from runtime roles, and verify isolation with "
            "negative multi-tenant integration tests."
        ),
    ),
    "PGCROSS-002": RuleSpec(
        rule_id="PGCROSS-002",
        title="Compound Client Service-Role Takeover: BYPASSRLS credential leaked",
        severity="CRITICAL",
        cwe="CWE-798",
        description=(
            "A Supabase service_role key or privileged DB secret was exposed in "
            "client-public environment variables (PGCFG-012) or version-controlled "
            "SQL migrations (PGMIG-011). Because service_role bypasses RLS, any "
            "external caller obtains full read/write access across every tenant."
        ),
        remediation=(
            "Rotate the compromised Supabase service_role key immediately, scrub "
            "it from client bundles and git history, and isolate privileged "
            "operations behind authenticated server-side APIs."
        ),
    ),
    "PGCROSS-003": RuleSpec(
        rule_id="PGCROSS-003",
        title="Compound Wire Interception: Unencrypted network exposure + weak auth/wildcard bind",
        severity="CRITICAL",
        cwe="CWE-319",
        description=(
            "Unencrypted transport exposure (PGCFG-003 host/hostnossl, PGCFG-005 "
            "ssl=off, or PGCFG-013 weak sslmode) coexists with wildcard interface "
            "binding (PGCFG-007) or weak/cleartext authentication (PGCFG-001, "
            "PGCFG-002, PGCFG-008), creating an exploitable credential interception path."
        ),
        remediation=(
            "Enforce ssl=on with TLSv1.3, switch all pg_hba.conf TCP entries to "
            "hostssl + scram-sha-256, bind listen_addresses privately, and require "
            "sslmode=verify-full on all client DSNs."
        ),
    ),
    "PGCROSS-004": RuleSpec(
        rule_id="PGCROSS-004",
        title="Compound Anonymous Data Exfiltration Chain over PostgREST / Realtime",
        severity="CRITICAL",
        cwe="CWE-200",
        description=(
            "Weak table/policy authorization (PGRLS-001 missing RLS, PGRLS-003 "
            "USING(true), PGRLS-009 anon/PUBLIC write grant, or PGRLS-017 public "
            "materialized view) coexists with Supabase API/anonymous exposure "
            "(PGCFG-014) or Realtime WAL broadcast (PGRLS-018), enabling unauthenticated "
            "bulk data exfiltration."
        ),
        remediation=(
            "Enable and FORCE RLS on all exposed tables, remove anon grants and "
            "public materialized views, restrict Supabase API schemas, and verify "
            "every Realtime-published table enforces tenant-scoped SELECT policies."
        ),
    ),
    "PGCROSS-005": RuleSpec(
        rule_id="PGCROSS-005",
        title="Compound Lock-Queue Outage Chain: Blocking DDL without lock/statement timeouts",
        severity="HIGH",
        cwe="CWE-667",
        description=(
            "A blocking schema migration (PGMIG-003 non-concurrent index, PGMIG-004 "
            "table rewrite, PGMIG-005 validating constraint, or PGMIG-015 VACUUM FULL) "
            "is combined with missing lock_timeout (PGMIG-001) or unbounded server "
            "timeouts (PGCFG-010), creating a high-probability production outage chain."
        ),
        remediation=(
            "Require SET lock_timeout = '2s' and bounded statement_timeout before "
            "every migration, and rewrite blocking DDL using CONCURRENTLY and "
            "NOT VALID expand-and-contract steps."
        ),
    ),
}


ALL_RULES: Dict[str, RuleSpec] = {
    **RLS_RULES,
    **MIGRATION_RULES,
    **CONFIG_RULES,
    **CROSS_LAYER_RULES,
}


def correlate_cross_layer(findings: Sequence[Finding]) -> List[Finding]:
    """
    Evaluate PGCROSS-001 through PGCROSS-005 across all collected single-layer findings.
    """
    by_rule: Dict[str, List[Finding]] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)

    rule_ids: Set[str] = set(by_rule.keys())
    cross_findings: List[Finding] = []

    def _emit_cross(rule_id: str, anchor: Finding, msg: str) -> None:
        spec = CROSS_LAYER_RULES[rule_id]
        cross_findings.append(
            Finding(
                rule_id=spec.rule_id,
                title=spec.title,
                severity=spec.severity,
                cwe=spec.cwe,
                file_path=anchor.file_path,
                line=anchor.line,
                column=anchor.column,
                message=msg,
                remediation=spec.remediation,
                snippet=anchor.snippet,
                category="cross-layer",
            )
        )

    # PGCROSS-001: Global row_security=off or BYPASSRLS role + RLS/schema risk
    bypass_triggers = rule_ids & {"PGCFG-009", "PGMIG-019", "PGRLS-010"}
    rls_context = rule_ids & {
        "PGRLS-001",
        "PGRLS-002",
        "PGRLS-003",
        "PGRLS-005",
        "PGRLS-008",
        "PGRLS-011",
        "PGRLS-018",
    }
    if bypass_triggers and (rls_context or len(bypass_triggers) >= 2):
        primary_id = sorted(bypass_triggers)[0]
        anchor = by_rule[primary_id][0]
        _emit_cross(
            "PGCROSS-001",
            anchor,
            (
                f"Cross-layer RLS bypass chain: {', '.join(sorted(bypass_triggers))} "
                f"combined with {', '.join(sorted(rls_context or bypass_triggers))}."
            ),
        )

    # PGCROSS-002: Client or SQL leaked service_role / privileged secret + RLS schema or auth surface
    secret_leaks = rule_ids & {"PGCFG-012", "PGMIG-011"}
    if secret_leaks and (
        any(r.startswith("PGRLS-") for r in rule_ids) or "PGCFG-014" in rule_ids or len(secret_leaks) >= 2
    ):
        primary_id = sorted(secret_leaks)[0]
        anchor = by_rule[primary_id][0]
        _emit_cross(
            "PGCROSS-002",
            anchor,
            (
                f"Cross-layer service_role takeover risk: secret exposure "
                f"({', '.join(sorted(secret_leaks))}) compromises RLS-protected workspace."
            ),
        )

    # PGCROSS-003: Unencrypted transport + wildcard bind or weak authentication
    tls_gaps = rule_ids & {"PGCFG-003", "PGCFG-005", "PGCFG-013"}
    auth_or_net_gaps = rule_ids & {"PGCFG-001", "PGCFG-002", "PGCFG-004", "PGCFG-007", "PGCFG-008"}
    if tls_gaps and auth_or_net_gaps:
        primary_id = sorted(tls_gaps)[0]
        anchor = by_rule[primary_id][0]
        _emit_cross(
            "PGCROSS-003",
            anchor,
            (
                f"Cross-layer wire exposure: transport weakness ({', '.join(sorted(tls_gaps))}) "
                f"compounded by ({', '.join(sorted(auth_or_net_gaps))})."
            ),
        )

    # PGCROSS-004: Anonymous PostgREST / Realtime exfiltration chain
    data_exposure = rule_ids & {"PGRLS-001", "PGRLS-003", "PGRLS-009", "PGRLS-017"}
    api_amplifiers = rule_ids & {"PGCFG-014", "PGRLS-018", "PGRLS-005"}
    if data_exposure and api_amplifiers:
        primary_id = sorted(data_exposure)[0]
        anchor = by_rule[primary_id][0]
        _emit_cross(
            "PGCROSS-004",
            anchor,
            (
                f"Cross-layer anonymous exfiltration chain: ({', '.join(sorted(data_exposure))}) "
                f"amplified by ({', '.join(sorted(api_amplifiers))})."
            ),
        )

    # PGCROSS-005: Blocking DDL + missing lock/statement timeout
    blocking_ddl = rule_ids & {"PGMIG-003", "PGMIG-004", "PGMIG-005", "PGMIG-015"}
    timeout_gaps = rule_ids & {"PGMIG-001", "PGMIG-002", "PGCFG-010"}
    if blocking_ddl and timeout_gaps:
        primary_id = sorted(blocking_ddl)[0]
        anchor = by_rule[primary_id][0]
        _emit_cross(
            "PGCROSS-005",
            anchor,
            (
                f"Cross-layer lock-queue outage risk: blocking DDL ({', '.join(sorted(blocking_ddl))}) "
                f"without timeout guard ({', '.join(sorted(timeout_gaps))})."
            ),
        )

    return cross_findings


def discover_targets(paths: Sequence[Path]) -> Tuple[List[Path], List[Path]]:
    """
    Discover SQL files and configuration files from one or more file/directory paths.
    Returns (sql_files, config_files).
    """
    sql_files: List[Path] = []
    cfg_files: List[Path] = []
    seen: Set[Path] = set()

    def _classify(p: Path) -> None:
        rp = p.resolve()
        if rp in seen or not rp.is_file():
            return
        seen.add(rp)
        name = p.name.lower()
        if name.endswith(".sql"):
            sql_files.append(p)
        elif (
            "pg_hba" in name
            or ("postgresql" in name and name.endswith(".conf"))
            or name == "config.toml"
            or name.endswith("supabase.toml")
            or name == ".env"
            or name.startswith(".env.")
            or name.endswith(".env")
        ):
            cfg_files.append(p)

    for target in paths:
        if target.is_file():
            _classify(target)
        elif target.is_dir():
            for p in sorted(target.rglob("*")):
                if any(
                    part in {".git", "node_modules", "__pycache__", ".venv", "venv"}
                    for part in p.parts
                ):
                    continue
                if p.is_file():
                    _classify(p)

    sql_files.sort()
    cfg_files.sort()
    return sql_files, cfg_files


def audit_workspace(
    paths: Sequence[Path],
    enable_rls: bool = True,
    enable_migration: bool = True,
    enable_config: bool = True,
) -> List[Finding]:
    """Run all enabled auditors plus cross-layer correlation on target paths."""
    sql_files, cfg_files = discover_targets(paths)
    findings: List[Finding] = []

    if sql_files:
        if enable_rls:
            findings.extend(PgRlsAuditor().audit_files(sql_files))
        if enable_migration:
            findings.extend(PgMigrationAuditor().audit_files(sql_files))

    if cfg_files and enable_config:
        findings.extend(PgHbaConfigAuditor().audit_files(cfg_files))

    findings.extend(correlate_cross_layer(findings))

    findings.sort(
        key=lambda f: (
            -SEVERITY_ORDER.get(f.severity, 0),
            f.file_path,
            f.line,
            f.rule_id,
        )
    )
    return findings


def _sarif_level(severity: str) -> str:
    if severity in {"CRITICAL", "HIGH"}:
        return "error"
    if severity == "MEDIUM":
        return "warning"
    return "note"


def _sarif_security_score(severity: str) -> str:
    return {
        "CRITICAL": "9.5",
        "HIGH": "8.0",
        "MEDIUM": "5.5",
        "LOW": "3.0",
    }.get(severity, "5.0")


def _fingerprint(f: Finding) -> str:
    raw = f"{f.rule_id}|{f.file_path}|{f.line}|{f.snippet}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:32]


def generate_sarif_2_1_0(findings: Sequence[Finding]) -> Dict[str, object]:
    """Build a strict OASIS SARIF 2.1.0 document suitable for GitHub Code Scanning."""
    rules_payload: List[Dict[str, object]] = []
    for rid in sorted(ALL_RULES.keys()):
        spec = ALL_RULES[rid]
        rules_payload.append(
            {
                "id": spec.rule_id,
                "name": spec.rule_id.replace("-", ""),
                "shortDescription": {"text": spec.title},
                "fullDescription": {"text": spec.description},
                "help": {
                    "text": spec.remediation,
                    "markdown": f"**Remediation ({spec.rule_id} / {spec.cwe})**: {spec.remediation}",
                },
                "defaultConfiguration": {"level": _sarif_level(spec.severity)},
                "properties": {
                    "tags": ["security", "postgresql", "supabase", spec.cwe, spec.severity.lower()],
                    "precision": "high",
                    "security-severity": _sarif_security_score(spec.severity),
                },
            }
        )

    results_payload: List[Dict[str, object]] = []
    for f in findings:
        uri = f.file_path.replace("\\", "/")
        results_payload.append(
            {
                "ruleId": f.rule_id,
                "level": _sarif_level(f.severity),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {
                                "startLine": max(1, f.line),
                                "startColumn": max(1, f.column),
                                "snippet": {"text": f.snippet},
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": _fingerprint(f),
                },
                "properties": {
                    "severity": f.severity,
                    "cwe": f.cwe,
                    "category": f.category,
                    "remediation": f.remediation,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URI,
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


def generate_json_report(findings: Sequence[Finding], fail_on: str) -> Dict[str, object]:
    """Build a structured JSON audit report."""
    counts = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    for f in findings:
        if f.severity in counts:
            counts[f.severity] += 1
    threshold = SEVERITY_ORDER[fail_on]
    blocking = [f for f in findings if SEVERITY_ORDER.get(f.severity, 0) >= threshold]
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "rule_catalog_size": len(ALL_RULES),
        "fail_on": fail_on,
        "status": "FAIL" if blocking else "PASS",
        "summary": {
            "total_findings": len(findings),
            "blocking_findings": len(blocking),
            "by_severity": counts,
        },
        "findings": [f.to_dict() for f in findings],
    }


def generate_markdown_report(findings: Sequence[Finding], fail_on: str) -> str:
    """Build a concise Markdown security gate report for PR comments."""
    threshold = SEVERITY_ORDER[fail_on]
    blocking = [f for f in findings if SEVERITY_ORDER.get(f.severity, 0) >= threshold]
    status = "FAIL" if blocking else "PASS"
    counts = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    lines: List[str] = [
        f"## PostgreSQL & Supabase Zero-Trust Security Gate — **{status}**",
        "",
        f"- **Fail-On Threshold**: `{fail_on}`",
        f"- **Total Findings**: `{len(findings)}` (Blocking: `{len(blocking)}`)",
        (
            f"- **Severity Breakdown**: CRITICAL=`{counts['CRITICAL']}` | "
            f"HIGH=`{counts['HIGH']}` | MEDIUM=`{counts['MEDIUM']}` | LOW=`{counts['LOW']}`"
        ),
        "",
    ]
    if not findings:
        lines.append("All 60 zero-trust RLS, migration, configuration, and cross-layer checks passed.")
        return "\n".join(lines) + "\n"

    lines.append("| Rule | Severity | CWE | Location | Message |")
    lines.append("| :--- | :--- | :--- | :--- | :--- |")
    for f in findings:
        loc = f"`{f.file_path}:{f.line}`"
        msg = f.message.replace("|", "\\|")
        lines.append(f"| `{f.rule_id}` | **{f.severity}** | `{f.cwe}` | {loc} | {msg} |")
    lines.append("")
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description=(
            "Zero-dependency PostgreSQL & Supabase RLS, migration lock, and "
            "configuration security gate (60 deterministic rules, SARIF 2.1.0)."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="+",
        help="One or more SQL files, config files, or directories to audit.",
    )
    parser.add_argument(
        "--format",
        choices=("json", "sarif", "markdown"),
        default="json",
        help="Output report format (default: json).",
    )
    parser.add_argument(
        "--output",
        "-o",
        default=None,
        help="Optional path to write report output (defaults to stdout).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW"),
        default="HIGH",
        help="Minimum severity that triggers exit code 1 (default: HIGH).",
    )
    parser.add_argument("--no-rls", action="store_true", help="Disable PGRLS-001..020 rules.")
    parser.add_argument("--no-migration", action="store_true", help="Disable PGMIG-001..020 rules.")
    parser.add_argument("--no-config", action="store_true", help="Disable PGCFG-001..015 rules.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    target_paths: List[Path] = []
    for raw in args.targets:
        p = Path(raw)
        if not p.exists():
            print(f"ERROR: Target path does not exist: {raw}", file=sys.stderr)
            return 2
        target_paths.append(p)

    try:
        findings = audit_workspace(
            target_paths,
            enable_rls=not args.no_rls,
            enable_migration=not args.no_migration,
            enable_config=not args.no_config,
        )

        if args.format == "sarif":
            rendered = json.dumps(generate_sarif_2_1_0(findings), indent=2) + "\n"
        elif args.format == "markdown":
            rendered = generate_markdown_report(findings, args.fail_on)
        else:
            rendered = json.dumps(generate_json_report(findings, args.fail_on), indent=2) + "\n"

        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)

    except Exception as exc:
        print(f"ERROR: Runtime failure during audit: {exc}", file=sys.stderr)
        return 2

    threshold = SEVERITY_ORDER[args.fail_on]
    has_blocking = any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings)
    return 1 if has_blocking else 0


if __name__ == "__main__":
    raise SystemExit(main())
