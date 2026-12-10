#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Unified DevSecOps Cross-Layer Correlation Engine & OASIS SARIF 2.1.0 CI Gate CLI.
Correlates findings across Terraform IaC (TF-001..020), GitHub Actions (GHA-001..020),
and LLM Guardrails (LLM-001..020) into compound attack chains (CROSS-001..005).
Exit codes:
  0 = PASS (no findings at or above fail-on severity threshold)
  1 = POLICY FAIL (one or more findings meet or exceed fail-on threshold)
  2 = INPUT / CONFIGURATION ERROR
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from terraform_auditor import Finding, audit_terraform_path
from gha_workflow_auditor import audit_workflow_path
from llm_guardrails_auditor import audit_llm_envelope


SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SARIF_LEVEL = {"LOW": "note", "MEDIUM": "warning", "HIGH": "error", "CRITICAL": "error"}


def correlate_cross_layer_chains(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Detect compound cross-layer exploit chains (CROSS-001 through CROSS-005)
    by correlating rule IDs fired across Terraform, GitHub Actions, and LLM layers.
    """
    rule_ids = {f["rule_id"] for f in findings}
    cross: List[Dict[str, Any]] = []

    if (rule_ids & {"GHA-002", "GHA-003"}) and (rule_ids & {"TF-001", "TF-002"}):
        cross.append(
            Finding(
                rule_id="CROSS-001",
                severity="CRITICAL",
                domain="cross_layer",
                title="CI-to-Cloud Takeover Chain (PR Injection + Wildcard IAM)",
                message="Untrusted PR workflow injection (GHA-002/003) pairs with wildcard IAM definitions (TF-001/002), enabling full cloud account takeover.",
                location="correlation:github_actions+terraform",
                remediation="Break both halves: isolate PR triggers, sanitize expressions via env:, and enforce least-privilege IAM ARNs.",
            ).to_dict()
        )

    if (rule_ids & {"LLM-004", "LLM-014"}) and ("TF-017" in rule_ids):
        cross.append(
            Finding(
                rule_id="CROSS-002",
                severity="CRITICAL",
                domain="cross_layer",
                title="Agent-to-IaC Autonomous Destruction Chain",
                message="Indirect prompt injection or unapproved destructive tool call (LLM-004/014) converges with unprotected stateful Terraform resources (TF-017).",
                location="correlation:llm_guardrails+terraform",
                remediation="Require signed human approval tokens for IaC mutations and enforce lifecycle { prevent_destroy = true }.",
            ).to_dict()
        )

    if ("GHA-007" in rule_ids) and (rule_ids & {"TF-009", "LLM-011"}):
        cross.append(
            Finding(
                rule_id="CROSS-003",
                severity="CRITICAL",
                domain="cross_layer",
                title="Runner-to-Metadata Credential Theft Chain",
                message="PR-exposed self-hosted runner (GHA-007) coincides with IMDSv1 (TF-009) or metadata SSRF (LLM-011), exposing instance role credentials.",
                location="correlation:github_actions+terraform+llm",
                remediation="Enforce IMDSv2 hop_limit=1, block 169.254.169.254 in agent egress, and retire shared self-hosted PR runners.",
            ).to_dict()
        )

    if (rule_ids & {"GHA-001", "GHA-008"}) and (rule_ids & {"TF-011", "LLM-017"}):
        cross.append(
            Finding(
                rule_id="CROSS-004",
                severity="CRITICAL",
                domain="cross_layer",
                title="Unpinned Supply-Chain Secret Exfiltration Chain",
                message="Mutable third-party actions or inherited secrets (GHA-001/008) combine with plaintext credential exposure (TF-011/LLM-017).",
                location="correlation:supply_chain+secrets",
                remediation="Pin actions to 40-char SHAs, eliminate secrets: inherit, and enforce automated DLP/secret scanning.",
            ).to_dict()
        )

    if (rule_ids & {"LLM-005", "LLM-007"}) and ("GHA-004" in rule_ids):
        cross.append(
            Finding(
                rule_id="CROSS-005",
                severity="CRITICAL",
                domain="cross_layer",
                title="Steganographic RAG-to-Workflow Poisoning Chain",
                message="Hidden/encoded prompt injection (LLM-005/007) paired with permissive workflow tokens (GHA-004) allows silent workflow tampering.",
                location="correlation:llm_guardrails+github_actions",
                remediation="Normalize/decode untrusted RAG text before tool planning and lock workflows to contents: read.",
            ).to_dict()
        )

    return cross


def build_sarif_210(findings: List[Dict[str, Any]], tool_version: str = "1.0.0") -> Dict[str, Any]:
    """Emit a deterministic OASIS SARIF 2.1.0 report."""
    rules_by_id: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in findings:
        rid = f["rule_id"]
        if rid not in rules_by_id:
            rules_by_id[rid] = {
                "id": rid,
                "name": f["title"],
                "shortDescription": {"text": f["title"]},
                "help": {"text": f["remediation"]},
                "properties": {
                    "domain": f["domain"],
                    "severity": f["severity"],
                },
            }
        loc_parts = str(f.get("location", "unknown")).split(":")
        uri = loc_parts[0] or "unknown"
        line_no = int(loc_parts[1]) if len(loc_parts) > 1 and loc_parts[1].isdigit() else 1
        results.append(
            {
                "ruleId": rid,
                "level": SARIF_LEVEL.get(f["severity"], "warning"),
                "message": {"text": f["message"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(1, line_no)},
                        }
                    }
                ],
                "properties": {
                    "domain": f["domain"],
                    "severity": f["severity"],
                    "remediation": f["remediation"],
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeDevSecOpsGate",
                        "version": tool_version,
                        "informationUri": "https://laabe-studio.pages.dev/tools/",
                        "rules": [rules_by_id[k] for k in sorted(rules_by_id.keys())],
                    }
                },
                "results": results,
            }
        ],
    }


def evaluate_gate(
    tf_paths: Sequence[Path] = (),
    gha_paths: Sequence[Path] = (),
    llm_paths: Sequence[Path] = (),
    tool_schemas: Optional[Dict[str, Dict[str, Any]]] = None,
    fail_on: str = "HIGH",
) -> Dict[str, Any]:
    all_findings: List[Dict[str, Any]] = []
    blast_reports: Dict[str, Any] = {}

    for p in tf_paths:
        tf_f, blast = audit_terraform_path(p)
        all_findings.extend(f.to_dict() for f in tf_f)
        blast_reports[p.name] = blast

    for p in gha_paths:
        gha_f = audit_workflow_path(p)
        all_findings.extend(f.to_dict() for f in gha_f)

    for p in llm_paths:
        env = json.loads(p.read_text(encoding="utf-8"))
        llm_f, _ = audit_llm_envelope(env, tool_schemas=tool_schemas, source_name=p.name)
        all_findings.extend(f.to_dict() for f in llm_f)

    cross_f = correlate_cross_layer_chains(all_findings)
    all_findings.extend(cross_f)

    threshold = SEVERITY_RANK.get(fail_on.upper(), 3)
    blocking = [f for f in all_findings if SEVERITY_RANK.get(f["severity"], 0) >= threshold]
    exit_code = 1 if blocking else 0

    return {
        "exit_code": exit_code,
        "fail_on": fail_on.upper(),
        "total_findings": len(all_findings),
        "blocking_findings": len(blocking),
        "cross_layer_chains": len(cross_f),
        "blast_reports": blast_reports,
        "findings": all_findings,
        "sarif": build_sarif_210(all_findings),
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Laabe Studio Zero-Dependency DevSecOps CI Gate")
    parser.add_argument("--terraform", nargs="*", default=[], help="Terraform .tf or plan .json paths")
    parser.add_argument("--workflow", nargs="*", default=[], help="GitHub Actions workflow .yml/.yaml paths")
    parser.add_argument("--llm-envelope", nargs="*", default=[], help="LLM agent envelope .json paths")
    parser.add_argument("--tool-schemas", default=None, help="Optional JSON file with allowed LLM tool schemas")
    parser.add_argument("--fail-on", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], default="HIGH")
    parser.add_argument("--sarif-out", default=None, help="Optional output path for SARIF 2.1.0 JSON")
    args = parser.parse_args(argv)

    if not args.terraform and not args.workflow and not args.llm_envelope:
        sys.stderr.write("ERROR: Provide at least one --terraform, --workflow, or --llm-envelope input.\n")
        return 2

    try:
        tf_paths = [Path(p) for p in args.terraform]
        gha_paths = [Path(p) for p in args.workflow]
        llm_paths = [Path(p) for p in args.llm_envelope]
        for p in tf_paths + gha_paths + llm_paths:
            if not p.is_file():
                sys.stderr.write(f"ERROR: Input file not found: {p}\n")
                return 2
        schemas = None
        if args.tool_schemas:
            sp = Path(args.tool_schemas)
            if not sp.is_file():
                sys.stderr.write(f"ERROR: Tool schema file not found: {sp}\n")
                return 2
            schemas = json.loads(sp.read_text(encoding="utf-8"))

        report = evaluate_gate(
            tf_paths=tf_paths,
            gha_paths=gha_paths,
            llm_paths=llm_paths,
            tool_schemas=schemas,
            fail_on=args.fail_on,
        )
        if args.sarif_out:
            Path(args.sarif_out).write_text(json.dumps(report["sarif"], indent=2), encoding="utf-8")
        print(json.dumps({k: v for k, v in report.items() if k != "sarif"}, indent=2))
        return report["exit_code"]
    except (json.JSONDecodeError, OSError, ValueError) as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
