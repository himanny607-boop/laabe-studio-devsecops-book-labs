#!/usr/bin/env python3
"""
auth_redos_ci_gate.py — Unified CI/CD Security Gate combining OAuth 2.1/OIDC & ReDoS AST Auditing.
Companion orchestration gate for Book109 (LS-49 OAuthGate Pro + LS-50 ReDoSGuard Pro).
Zero external dependencies; emits unified SARIF 2.1.0 and deterministic 0/1/2 exit codes.
"""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from oauth21_oidc_auditor import OAuth21OIDCAuditor, OAuthAuditReport, export_oauth_sarif
from redos_ast_analyzer import ReDoSASTAnalyzer, ReDoSReport, extract_regex_literals_from_source


@dataclass
class UnifiedSecurityGateReport:
    service_name: str
    oauth_report: Optional[OAuthAuditReport]
    redos_reports: List[Tuple[str, ReDoSReport]] = field(default_factory=list)
    overall_score: int = 100
    exit_code: int = 0
    passed: bool = True

    def to_sarif(self) -> Dict[str, Any]:
        runs = []
        if self.oauth_report:
            runs.extend(export_oauth_sarif(self.oauth_report)["runs"])
        redos_results = []
        redos_rules: Dict[str, str] = {}
        lvl = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
        for loc, rep in self.redos_reports:
            for f in rep.findings:
                redos_rules[f.rule_id] = f.title
                redos_results.append({
                    "ruleId": f.rule_id,
                    "level": lvl.get(f.severity, "warning"),
                    "message": {
                        "text": f"[{rep.complexity_class}] {f.title} in pattern /{rep.pattern}/: {f.detail} Remediation: {f.remediation}"
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": loc},
                            "region": {"snippet": {"text": rep.pattern}},
                        }
                    }],
                })
        runs.append({
            "tool": {
                "driver": {
                    "name": "ReDoSASTAnalyzer",
                    "version": "1.0.0",
                    "informationUri": "https://laabe-studio.pages.dev/tools/",
                    "rules": [{"id": rid, "shortDescription": {"text": t}} for rid, t in redos_rules.items()],
                }
            },
            "results": redos_results,
        })
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": runs,
        }


class UnifiedAuthReDoSGate:
    def __init__(self) -> None:
        self.oauth = OAuth21OIDCAuditor()
        self.redos = ReDoSASTAnalyzer()

    def evaluate(
        self,
        service_name: str,
        oauth_bundle: Optional[Dict[str, Any]] = None,
        regex_inventory: Optional[List[Tuple[str, str]]] = None,
        source_files: Optional[Dict[str, str]] = None,
        now: Optional[int] = None,
    ) -> UnifiedSecurityGateReport:
        oauth_rep = self.oauth.audit_bundle(oauth_bundle, now=now) if oauth_bundle is not None else None
        patterns: List[Tuple[str, str]] = list(regex_inventory or [])
        for fname, src in (source_files or {}).items():
            for lineno, pat in extract_regex_literals_from_source(src):
                patterns.append((f"{fname}:{lineno}", pat))

        redos_reps: List[Tuple[str, ReDoSReport]] = []
        for loc, pat in patterns:
            redos_reps.append((loc, self.redos.analyze(pat)))

        scores = []
        codes = [0]
        if oauth_rep is not None:
            scores.append(oauth_rep.score)
            codes.append(oauth_rep.exit_code)
        for _, rrep in redos_reps:
            scores.append(rrep.score)
            codes.append(rrep.exit_code)

        overall_score = min(scores) if scores else 100
        exit_code = max(codes)
        return UnifiedSecurityGateReport(
            service_name=service_name,
            oauth_report=oauth_rep,
            redos_reports=redos_reps,
            overall_score=overall_score,
            exit_code=exit_code,
            passed=(exit_code == 0),
        )


def main(argv: List[str]) -> int:
    if len(argv) < 2:
        print("Usage: auth_redos_ci_gate.py <policy_bundle.json>", file=sys.stderr)
        return 2
    with open(argv[1], "r", encoding="utf-8") as fh:
        payload = json.load(fh)
    gate = UnifiedAuthReDoSGate()
    rep = gate.evaluate(
        service_name=payload.get("service_name", "service"),
        oauth_bundle=payload.get("oauth"),
        regex_inventory=[(x["location"], x["pattern"]) for x in payload.get("regexes", [])],
    )
    print(json.dumps(rep.to_sarif(), indent=2))
    return rep.exit_code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
