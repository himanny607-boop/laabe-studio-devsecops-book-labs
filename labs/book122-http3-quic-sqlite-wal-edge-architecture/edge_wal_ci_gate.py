#!/usr/bin/env python3
"""
Cross-Layer HTTP/3 Edge-to-SQLite-WAL Correlator (BIND-001), OASIS SARIF 2.1.0 Emitter
& Deterministic CI Gate.

Exit codes:
  0 — PASS (no findings at or above --fail-on severity)
  1 — FAIL (policy violation, cross-layer BIND-001 breach, or benchmark SLO regression)
  2 — INPUT ERROR (missing file, malformed config/JSON, invalid CLI argument)

Companion tool for Book122 (tool_87, tool_88, LS-57).
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from pathlib import Path
from typing import Any

from http3_quic_edge_auditor import (
    QUIC_RULE_SPECS,
    AuditFinding,
    RuleSpec,
    audit_http3_edge_config,
    parse_edge_config,
)
from sqlite_wal_bench_auditor import (
    WAL_RULE_SPECS,
    BenchmarkResult,
    BenchmarkSLO,
    apply_recommended_wal_pragmas,
    audit_sqlite_wal_database,
    run_wal_benchmark,
)

SEVERITY_RANK: dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

MUTATING_SQL_PATTERN = re.compile(
    r"\b(INSERT|UPDATE|DELETE|REPLACE|UPSERT|CREATE|DROP|ALTER)\b",
    re.IGNORECASE,
)

BIND_RULE_SPECS: dict[str, RuleSpec] = {
    "BIND-001": RuleSpec(
        rule_id="BIND-001",
        title="Cross-Layer Edge-to-WAL Backpressure or 0-RTT Write-Mutation Violation",
        severity="CRITICAL",
        rfc_ref="Book122 Cross-Layer Invariant BIND-001; RFC 8470; SQLite WAL Single-Writer Model",
        description=(
            "Correlates HTTP/3 edge concurrency, retries, and 0-RTT early-data routes against "
            "SQLite WAL write-queue drain latency, busy_timeout, and mutating SQL transactions."
        ),
        remediation=(
            "Bound edge_write_concurrency * (1 + edge_max_retries) within SQLite WAL busy_timeout "
            "and upstream_timeout_ms, and disable 0-RTT early data on every route executing mutating SQL."
        ),
    ),
}

ALL_RULE_SPECS: dict[str, RuleSpec] = {
    **QUIC_RULE_SPECS,
    **WAL_RULE_SPECS,
    **BIND_RULE_SPECS,
}


def correlate_edge_and_wal(
    edge_config: dict[str, Any],
    wal_metadata: dict[str, Any],
    *,
    benchmark_result: BenchmarkResult | None = None,
    route_sql_manifest: list[dict[str, Any]] | None = None,
    artifact_name: str = "edge_wal_binding",
) -> list[AuditFinding]:
    """
    Evaluate BIND-001 cross-layer invariants between the HTTP/3 QUIC edge proxy
    and the SQLite WAL single-writer storage engine.
    """
    findings: list[AuditFinding] = []
    spec = BIND_RULE_SPECS["BIND-001"]

    pragmas = wal_metadata.get("pragmas", {})
    busy_timeout_ms = float(
        pragmas.get("busy_timeout", wal_metadata.get("busy_timeout_ms", 5000))
    )
    upstream_timeout_ms = float(edge_config.get("upstream_timeout_ms", 5000))
    edge_write_conc = int(
        edge_config.get(
            "edge_write_concurrency",
            edge_config.get("upstream_max_inflight", 64),
        )
    )
    edge_max_retries = int(edge_config.get("edge_max_retries", 0))
    effective_writers = edge_write_conc * (1 + max(edge_max_retries, 0))

    if benchmark_result and benchmark_result.write_latency.p99_ms > 0:
        write_p99_ms = benchmark_result.write_latency.p99_ms
        batch_size = max(benchmark_result.write_batch_size, 1)
    else:
        write_p99_ms = float(wal_metadata.get("wal_write_p99_ms", 8.0))
        batch_size = max(int(wal_metadata.get("write_batch_size", 1)), 1)

    # Worst-case serialized single-writer queue drain time
    # Each batch commits serially on the single SQLite WAL writer lock
    queued_batches = max(effective_writers / batch_size, 1.0)
    worst_case_drain_ms = round(queued_batches * write_p99_ms, 2)
    safe_busy_budget_ms = round(busy_timeout_ms * 0.80, 2)

    # Invariant 1A: Worst-case WAL writer drain must stay within 80% of SQLite busy_timeout
    if worst_case_drain_ms > safe_busy_budget_ms:
        findings.append(
            AuditFinding(
                rule_id=spec.rule_id,
                severity=spec.severity,
                title=spec.title,
                message=(
                    f"Backpressure budget breach: edge effective write concurrency {effective_writers} "
                    f"(base={edge_write_conc}, retries={edge_max_retries}) projects {worst_case_drain_ms} ms "
                    f"WAL drain > 80% of busy_timeout ({safe_busy_budget_ms} ms), risking SQLITE_BUSY cascade."
                ),
                remediation=spec.remediation,
                rfc_ref=spec.rfc_ref,
                artifact=artifact_name,
                evidence={
                    "check": "backpressure_busy_timeout",
                    "edge_write_concurrency": edge_write_conc,
                    "edge_max_retries": edge_max_retries,
                    "effective_writers": effective_writers,
                    "write_p99_ms": write_p99_ms,
                    "write_batch_size": batch_size,
                    "worst_case_drain_ms": worst_case_drain_ms,
                    "busy_timeout_ms": busy_timeout_ms,
                    "safe_busy_budget_ms": safe_busy_budget_ms,
                },
            )
        )

    # Invariant 1B: Worst-case WAL drain must not exceed HTTP/3 edge upstream_timeout_ms
    if worst_case_drain_ms > upstream_timeout_ms:
        findings.append(
            AuditFinding(
                rule_id=spec.rule_id,
                severity=spec.severity,
                title=spec.title,
                message=(
                    f"Retry storm hazard: projected WAL write drain {worst_case_drain_ms} ms exceeds "
                    f"HTTP/3 upstream_timeout_ms ({upstream_timeout_ms} ms), causing client/edge retries "
                    f"while SQLite transactions are still queued."
                ),
                remediation=spec.remediation,
                rfc_ref=spec.rfc_ref,
                artifact=artifact_name,
                evidence={
                    "check": "backpressure_upstream_timeout",
                    "worst_case_drain_ms": worst_case_drain_ms,
                    "upstream_timeout_ms": upstream_timeout_ms,
                },
            )
        )

    # Invariant 1C: Retry amplification bound on write endpoints
    if edge_max_retries > 2 and edge_write_conc > 16:
        findings.append(
            AuditFinding(
                rule_id=spec.rule_id,
                severity="HIGH",
                title=spec.title,
                message=(
                    f"Excessive edge retry multiplier (edge_max_retries={edge_max_retries}) with "
                    f"edge_write_concurrency={edge_write_conc} amplifies single-writer WAL contention."
                ),
                remediation="Limit edge_max_retries <= 2 on write-path upstreams and apply jittered backoff.",
                rfc_ref=spec.rfc_ref,
                artifact=artifact_name,
                evidence={
                    "check": "retry_amplification",
                    "edge_max_retries": edge_max_retries,
                    "edge_write_concurrency": edge_write_conc,
                },
            )
        )

    # Invariant 2: 0-RTT Early Data routes must never execute mutating SQLite WAL transactions
    early_data_global = bool(edge_config.get("early_data_enabled", False))
    if early_data_global and route_sql_manifest:
        edge_routes_by_path: dict[str, dict[str, Any]] = {}
        for r in edge_config.get("routes", []):
            if isinstance(r, dict) and "path" in r:
                edge_routes_by_path[str(r["path"])] = r

        violating_bindings: list[dict[str, Any]] = []
        for entry in route_sql_manifest:
            if not isinstance(entry, dict):
                continue
            rpath = str(entry.get("path", ""))
            sql_statements = entry.get("sql", [])
            if isinstance(sql_statements, str):
                sql_statements = [sql_statements]
            mutating_stmts = [
                stmt for stmt in sql_statements if MUTATING_SQL_PATTERN.search(str(stmt))
            ]
            if not mutating_stmts:
                continue

            edge_route = edge_routes_by_path.get(rpath, {})
            route_allows_0rtt = bool(edge_route.get("allow_early_data", False))
            reject_status = edge_route.get(
                "reject_early_data_status",
                edge_config.get("reject_early_data_status", 0),
            )
            # Fail if route allows early data OR if mutating route does not enforce 425 Too Early
            if route_allows_0rtt or reject_status != 425:
                violating_bindings.append(
                    {
                        "path": rpath,
                        "edge_methods": edge_route.get("methods", []),
                        "allow_early_data": route_allows_0rtt,
                        "reject_early_data_status": reject_status,
                        "mutating_sql": mutating_stmts,
                    }
                )

        if violating_bindings:
            findings.append(
                AuditFinding(
                    rule_id=spec.rule_id,
                    severity="CRITICAL",
                    title=spec.title,
                    message=(
                        f"{len(violating_bindings)} HTTP/3 0-RTT route(s) reach write-mutating SQLite WAL "
                        f"transactions, enabling silent replay corruption across the edge-storage boundary."
                    ),
                    remediation=(
                        "Set allow_early_data=false and enforce HTTP 425 Too Early on every route "
                        "whose handler executes INSERT/UPDATE/DELETE/REPLACE against SQLite WAL."
                    ),
                    rfc_ref=spec.rfc_ref,
                    artifact=artifact_name,
                    evidence={
                        "check": "zero_rtt_wal_mutation",
                        "violating_bindings": violating_bindings,
                    },
                )
            )

    return findings


def _severity_to_sarif_level(severity: str) -> str:
    sev = severity.upper()
    if sev in {"CRITICAL", "HIGH"}:
        return "error"
    if sev == "MEDIUM":
        return "warning"
    return "note"


def emit_sarif_2_1_0(
    findings: list[AuditFinding],
    *,
    tool_name: str = "Book122-HTTP3-QUIC-SQLite-WAL-Gate",
    tool_version: str = "1.0.0",
    information_uri: str = "https://laabe-studio.pages.dev/tools/",
) -> dict[str, Any]:
    """Emit a strictly compliant OASIS SARIF 2.1.0 report covering all 41 rules."""
    rules_payload = [
        {
            "id": spec.rule_id,
            "name": spec.rule_id.replace("-", "_"),
            "shortDescription": {"text": spec.title},
            "fullDescription": {"text": spec.description},
            "help": {
                "text": f"{spec.remediation} (Reference: {spec.rfc_ref})",
            },
            "defaultConfiguration": {
                "level": _severity_to_sarif_level(spec.severity),
            },
            "properties": {
                "severity": spec.severity,
                "reference": spec.rfc_ref,
            },
        }
        for spec in ALL_RULE_SPECS.values()
    ]

    results_payload = [
        {
            "ruleId": f.rule_id,
            "level": _severity_to_sarif_level(f.severity),
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.artifact},
                    }
                }
            ],
            "properties": {
                "severity": f.severity,
                "title": f.title,
                "remediation": f.remediation,
                "reference": f.rfc_ref,
                "evidence": f.evidence,
            },
        }
        for f in findings
    ]

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "informationUri": information_uri,
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
                "invocations": [
                    {
                        "executionSuccessful": True,
                    }
                ],
            }
        ],
    }


def should_fail_gate(findings: list[AuditFinding], fail_on: str = "MEDIUM") -> bool:
    """Return True if any finding meets or exceeds the configured severity threshold."""
    threshold = SEVERITY_RANK.get(fail_on.upper())
    if threshold is None:
        raise ValueError(f"Invalid --fail-on severity: {fail_on}")
    return any(SEVERITY_RANK.get(f.severity.upper(), 0) >= threshold for f in findings)


def run_ci_gate(
    *,
    edge_config_path: Path | None = None,
    edge_format: str = "auto",
    db_path: Path | None = None,
    wal_telemetry_path: Path | None = None,
    routes_manifest_path: Path | None = None,
    apply_recommended_session_pragmas: bool = False,
    execute_benchmark: bool = False,
    benchmark_duration_sec: float = 0.25,
    benchmark_readers: int = 4,
    slo: BenchmarkSLO | None = None,
    fail_on: str = "MEDIUM",
) -> tuple[int, dict[str, Any], dict[str, Any]]:
    """
    Execute the complete cross-layer CI gate.
    Returns (exit_code, json_report, sarif_report).
    """
    if fail_on.upper() not in SEVERITY_RANK:
        raise ValueError(f"Unsupported fail_on threshold: {fail_on}")

    all_findings: list[AuditFinding] = []
    edge_cfg: dict[str, Any] | None = None
    wal_meta: dict[str, Any] | None = None
    bench_res: BenchmarkResult | None = None
    route_manifest: list[dict[str, Any]] | None = None
    wal_telemetry: dict[str, Any] = {}
    workload_queries: list[str] | None = None

    if edge_config_path is not None:
        if not edge_config_path.exists():
            raise FileNotFoundError(f"Edge config not found: {edge_config_path}")
        edge_cfg = parse_edge_config(
            edge_config_path.read_text(encoding="utf-8"), fmt=edge_format
        )
        all_findings.extend(
            audit_http3_edge_config(edge_cfg, artifact_name=edge_config_path.name)
        )

    if wal_telemetry_path is not None:
        if not wal_telemetry_path.exists():
            raise FileNotFoundError(f"WAL telemetry JSON not found: {wal_telemetry_path}")
        raw_tel = json.loads(wal_telemetry_path.read_text(encoding="utf-8"))
        if not isinstance(raw_tel, dict):
            raise ValueError("WAL telemetry JSON must be an object")
        wal_telemetry = raw_tel
        if isinstance(raw_tel.get("workload_queries"), list):
            workload_queries = [str(q) for q in raw_tel["workload_queries"]]

    if routes_manifest_path is not None:
        if not routes_manifest_path.exists():
            raise FileNotFoundError(f"Routes manifest not found: {routes_manifest_path}")
        raw_manifest = json.loads(routes_manifest_path.read_text(encoding="utf-8"))
        if not isinstance(raw_manifest, list):
            raise ValueError("Routes manifest JSON must be a list of route-SQL bindings")
        route_manifest = raw_manifest

    if db_path is not None:
        if not db_path.exists():
            raise FileNotFoundError(f"SQLite database not found: {db_path}")
        if execute_benchmark:
            bench_res = run_wal_benchmark(
                db_path,
                reader_threads=benchmark_readers,
                duration_sec=benchmark_duration_sec,
            )
        conn = sqlite3.connect(str(db_path), isolation_level=None)
        try:
            if apply_recommended_session_pragmas:
                apply_recommended_wal_pragmas(conn)
            wal_findings, wal_meta = audit_sqlite_wal_database(
                conn,
                workload_queries=workload_queries,
                runtime_telemetry=wal_telemetry,
                benchmark_result=bench_res,
                slo=slo,
                artifact_name=db_path.name,
            )
            all_findings.extend(wal_findings)
        finally:
            conn.close()
    elif wal_telemetry:
        wal_meta = wal_telemetry

    if edge_cfg is not None and wal_meta is not None:
        all_findings.extend(
            correlate_edge_and_wal(
                edge_cfg,
                wal_meta,
                benchmark_result=bench_res,
                route_sql_manifest=route_manifest,
            )
        )

    failed = should_fail_gate(all_findings, fail_on=fail_on)
    exit_code = 1 if failed else 0

    sarif_doc = emit_sarif_2_1_0(all_findings)
    summary = {
        "status": "FAIL" if failed else "PASS",
        "exit_code": exit_code,
        "fail_on": fail_on.upper(),
        "total_rules_registered": len(ALL_RULE_SPECS),
        "finding_count": len(all_findings),
        "findings_by_severity": {
            sev: sum(1 for f in all_findings if f.severity.upper() == sev)
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        },
        "benchmark": bench_res.to_dict() if bench_res else None,
        "findings": [f.to_dict() for f in all_findings],
    }
    return exit_code, summary, sarif_doc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic HTTP/3 QUIC + SQLite WAL Cross-Layer CI Gate (SARIF 2.1.0)."
    )
    parser.add_argument("--edge-config", type=Path, help="Path to HTTP/3 QUIC edge config (JSON/TOML/Nginx).")
    parser.add_argument("--edge-format", choices=["auto", "json", "toml", "nginx"], default="auto")
    parser.add_argument("--db-path", type=Path, help="Path to live SQLite WAL database.")
    parser.add_argument("--wal-telemetry", type=Path, help="Optional JSON file with WAL telemetry & workload_queries.")
    parser.add_argument("--routes-manifest", type=Path, help="Optional JSON mapping edge routes to SQL statements.")
    parser.add_argument(
        "--apply-session-pragmas",
        action="store_true",
        help="Apply recommended per-connection WAL PRAGMAs when opening --db-path.",
    )
    parser.add_argument("--run-benchmark", action="store_true", help="Run concurrent SQLite WAL benchmark.")
    parser.add_argument("--bench-duration", type=float, default=0.25, help="Benchmark duration in seconds.")
    parser.add_argument("--bench-readers", type=int, default=4, help="Number of benchmark reader threads.")
    parser.add_argument("--min-read-ops", type=float, default=1000.0, help="SLO minimum read ops/sec.")
    parser.add_argument("--max-write-p99-ms", type=float, default=50.0, help="SLO max write p99 latency in ms.")
    parser.add_argument("--fail-on", type=str, default="MEDIUM", help="Severity threshold: LOW|MEDIUM|HIGH|CRITICAL.")
    parser.add_argument("--sarif-out", type=Path, help="Output path for OASIS SARIF 2.1.0 JSON.")
    parser.add_argument("--json-out", type=Path, help="Output path for structured summary JSON.")

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) and exc.code != 0 else 2

    if not args.edge_config and not args.db_path:
        print("ERROR: Provide at least --edge-config or --db-path.", file=sys.stderr)
        return 2

    if args.fail_on.upper() not in SEVERITY_RANK:
        print(f"ERROR: Invalid --fail-on value '{args.fail_on}'.", file=sys.stderr)
        return 2

    slo = BenchmarkSLO(
        min_read_ops_per_sec=args.min_read_ops,
        max_write_p99_ms=args.max_write_p99_ms,
    )

    try:
        exit_code, summary, sarif_doc = run_ci_gate(
            edge_config_path=args.edge_config,
            edge_format=args.edge_format,
            db_path=args.db_path,
            wal_telemetry_path=args.wal_telemetry,
            routes_manifest_path=args.routes_manifest,
            apply_recommended_session_pragmas=args.apply_session_pragmas,
            execute_benchmark=args.run_benchmark,
            benchmark_duration_sec=args.bench_duration,
            benchmark_readers=args.bench_readers,
            slo=slo,
            fail_on=args.fail_on,
        )
    except (FileNotFoundError, ValueError, json.JSONDecodeError, sqlite3.DatabaseError, OSError) as exc:
        print(f"INPUT ERROR: {exc}", file=sys.stderr)
        return 2

    if args.sarif_out:
        args.sarif_out.parent.mkdir(parents=True, exist_ok=True)
        args.sarif_out.write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(json.dumps(summary, indent=2))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
