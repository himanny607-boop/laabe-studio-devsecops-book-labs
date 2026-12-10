#!/usr/bin/env python3
"""
edge_hardening_ci_gate.py — Unified Offline Edge Security CI Gate (SARIF 2.1.0 + Exit Codes 0/1/2)
Companion CLI to Laabe Studio `tool_79` & `tool_80`
Book114: Reverse Proxy, TLS 1.3, SRI & Edge Hardening Handbook

Deterministic Exit Codes:
  0 — Gate PASSED (zero findings at or above --fail-on threshold)
  1 — Policy VIOLATION (one or more findings >= --fail-on threshold)
  2 — Runtime / Configuration / Usage / I/O error
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import sys
from typing import Any, Sequence

from sri_csp3_edge_auditor import (
    SRI_CSP_RULES,
    SriCspFinding,
    audit_csp_policy,
    audit_html_and_headers,
)
from tls13_proxy_auditor import (
    EDGE_RULES,
    EdgeFinding,
    SEVERITY_ORDER,
    audit_proxy_file,
)

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_NAME = "LaabeEdgeHardeningGate"
TOOL_VERSION = "1.0.0"
TOOL_INFO_URI = "https://laabe-studio.pages.dev/tools/"


@dataclass(frozen=True)
class UnifiedFinding:
    rule_id: str
    severity: str
    category: str
    message: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    cwe: str
    engine: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "category": self.category,
            "message": self.message,
            "file_path": self.file_path,
            "line": self.line,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "cwe": self.cwe,
            "engine": self.engine,
        }


def _severity_to_sarif_level(severity: str) -> str:
    if severity in ("CRITICAL", "HIGH"):
        return "error"
    if severity == "MEDIUM":
        return "warning"
    return "note"


def _normalize_edge(f: EdgeFinding) -> UnifiedFinding:
    return UnifiedFinding(
        rule_id=f.rule_id,
        severity=f.severity,
        category=f.category,
        message=f.message,
        file_path=f.file_path,
        line=f.line,
        evidence=f.directive,
        remediation=f.remediation,
        cwe=f.cwe,
        engine="tls13_proxy_auditor",
    )


def _normalize_sri(f: SriCspFinding) -> UnifiedFinding:
    return UnifiedFinding(
        rule_id=f.rule_id,
        severity=f.severity,
        category=f.category,
        message=f.message,
        file_path=f.file_path,
        line=f.line,
        evidence=f.evidence,
        remediation=f.remediation,
        cwe=f.cwe,
        engine="sri_csp3_edge_auditor",
    )


def build_sarif_210(findings: Sequence[UnifiedFinding]) -> dict[str, Any]:
    """Build a valid SARIF 2.1.0 JSON report covering EDGE-001..020 and SRI-001..020."""
    all_rules = {**EDGE_RULES, **SRI_CSP_RULES}
    driver_rules = []
    for rid in sorted(all_rules.keys()):
        meta = all_rules[rid]
        driver_rules.append(
            {
                "id": rid,
                "name": meta["title"].replace(" ", ""),
                "shortDescription": {"text": meta["title"]},
                "fullDescription": {"text": meta["remediation"]},
                "defaultConfiguration": {"level": _severity_to_sarif_level(meta["severity"])},
                "properties": {
                    "severity": meta["severity"],
                    "category": meta["category"],
                    "cwe": meta["cwe"],
                    "tags": ["security", "edge-hardening", meta["category"], meta["cwe"]],
                },
            }
        )

    sarif_results = []
    for f in findings:
        sarif_results.append(
            {
                "ruleId": f.rule_id,
                "level": _severity_to_sarif_level(f.severity),
                "message": {"text": f"{f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {"startLine": max(1, int(f.line))},
                        }
                    }
                ],
                "properties": {
                    "severity": f.severity,
                    "category": f.category,
                    "cwe": f.cwe,
                    "engine": f.engine,
                    "evidence": f.evidence,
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
                        "rules": driver_rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def load_local_assets(assets_dir: str | Path | None) -> dict[str, bytes]:
    if not assets_dir:
        return {}
    base = Path(assets_dir)
    if not base.is_dir():
        raise FileNotFoundError(f"SRI assets directory not found: {assets_dir}")
    out: dict[str, bytes] = {}
    for p in sorted(base.rglob("*")):
        if p.is_file():
            data = p.read_bytes()
            out[p.name] = data
            out[p.relative_to(base).as_posix()] = data
    return out


def evaluate_gate(
    findings: Sequence[UnifiedFinding],
    fail_on: str = "HIGH",
) -> tuple[int, dict[str, Any]]:
    threshold = SEVERITY_ORDER[fail_on.upper()]
    blocking = [f for f in findings if SEVERITY_ORDER.get(f.severity, 0) >= threshold]
    counts = {k: 0 for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    exit_code = 1 if blocking else 0
    summary = {
        "status": "FAIL" if exit_code == 1 else "PASS",
        "exit_code": exit_code,
        "fail_on": fail_on.upper(),
        "total_findings": len(findings),
        "blocking_findings": len(blocking),
        "by_severity": counts,
        "rules_triggered": sorted({f.rule_id for f in findings}),
    }
    return exit_code, summary


def run_cli(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Unified Offline Edge Security CI Gate (Reverse Proxy TLS 1.3 + SRI/CSP3 -> SARIF 2.1.0)"
    )
    ap.add_argument("--nginx", action="append", default=[], help="Path(s) to Nginx configuration file(s)")
    ap.add_argument("--caddy", action="append", default=[], help="Path(s) to Caddyfile(s)")
    ap.add_argument("--html", action="append", default=[], help="Path(s) to HTML document(s) for SRI/CSP3 audit")
    ap.add_argument("--csp", default=None, help="Content-Security-Policy header string")
    ap.add_argument("--headers-json", default=None, help="JSON file of HTTP response headers")
    ap.add_argument("--sri-assets-dir", default=None, help="Directory of local static assets for SRI digest verification")
    ap.add_argument("--allow-tls12", action="store_true", help="Permit TLS 1.2 alongside TLS 1.3")
    ap.add_argument("--require-mtls", action="store_true", help="Enforce strict mTLS client authentication")
    ap.add_argument("--require-isolation", action="store_true", help="Enforce COOP/COEP/CORP isolation headers")
    ap.add_argument(
        "--fail-on",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        default="HIGH",
        help="Minimum finding severity that fails the gate with exit code 1 (default: HIGH)",
    )
    ap.add_argument("--sarif-out", default=None, help="Write SARIF 2.1.0 JSON report to path")
    ap.add_argument("--json-out", default=None, help="Write structured summary JSON report to path")

    args = ap.parse_args(argv)

    if not (args.nginx or args.caddy or args.html or args.csp or args.headers_json):
        print("ERROR: At least one target (--nginx, --caddy, --html, --csp, or --headers-json) is required.", file=sys.stderr)
        return 2

    findings: list[UnifiedFinding] = []
    try:
        for cfg_path in args.nginx:
            res = audit_proxy_file(
                cfg_path,
                fmt="nginx",
                strict_tls13=not args.allow_tls12,
                require_mtls=args.require_mtls,
            )
            findings.extend(_normalize_edge(f) for f in res)

        for cfg_path in args.caddy:
            res = audit_proxy_file(
                cfg_path,
                fmt="caddy",
                strict_tls13=not args.allow_tls12,
                require_mtls=args.require_mtls,
            )
            findings.extend(_normalize_edge(f) for f in res)

        headers_map: dict[str, str] | None = None
        if args.headers_json:
            raw_hdrs = json.loads(Path(args.headers_json).read_text(encoding="utf-8"))
            if not isinstance(raw_hdrs, dict):
                raise ValueError("--headers-json must contain a JSON object of header names to values.")
            headers_map = {str(k): str(v) for k, v in raw_hdrs.items()}

        if args.csp:
            headers_map = dict(headers_map or {})
            headers_map["Content-Security-Policy"] = args.csp

        assets_map = load_local_assets(args.sri_assets_dir)

        for html_path in args.html:
            html_text = Path(html_path).read_text(encoding="utf-8")
            res = audit_html_and_headers(
                html_text,
                file_path=html_path,
                response_headers=headers_map,
                local_assets=assets_map,
                require_isolation_headers=args.require_isolation,
            )
            findings.extend(_normalize_sri(f) for f in res)

        if not args.html and (args.csp or headers_map):
            csp_val = (headers_map or {}).get("Content-Security-Policy") or args.csp
            res = audit_csp_policy(csp_val, file_path=args.headers_json or "cli-csp")
            findings.extend(_normalize_sri(f) for f in res)

        exit_code, summary = evaluate_gate(findings, fail_on=args.fail_on)
        sarif_doc = build_sarif_210(findings)

        if args.sarif_out:
            Path(args.sarif_out).write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")
        if args.json_out:
            Path(args.json_out).write_text(
                json.dumps({"summary": summary, "findings": [f.to_dict() for f in findings]}, indent=2),
                encoding="utf-8",
            )

        print(json.dumps(summary, indent=2))
        return exit_code

    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(run_cli())
