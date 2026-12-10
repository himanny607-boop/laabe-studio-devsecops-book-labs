#!/usr/bin/env python3
"""Cross-Layer Supply-Chain-to-IAM Blast-Radius Correlator (BIND-001) & OASIS SARIF 2.1.0 CI Gate.

Companion reference implementation for Book121:
"Zero-Dependency SBOM (CycloneDX & SPDX) & Cloud IAM Least-Privilege Engineering Guide"
and LS-55 SBOMDiff Pro / LS-56 IAMLeastPriv Pro / LS-57 (https://laabe-studio.pages.dev/tools/).

Correlates high-risk SBOM supply-chain findings (SBOM-001..020) directly to over-privileged
AWS/GCP IAM principals bound to those workloads (IAM-001..020), emits BIND-001 blast-radius
findings, exports deterministic OASIS SARIF 2.1.0 reports, and enforces CI exit codes:
  0 = pass (no findings >= fail-on threshold)
  1 = policy violation (findings >= fail-on threshold)
  2 = input, schema, or CLI usage error
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

from iam_leastpriv_auditor import IAM_RULE_METADATA, audit_iam_snapshot
from sbom_diff_auditor import (
    RULE_METADATA as SBOM_RULE_METADATA,
    SBOMAuditPolicy,
    audit_sbom,
    load_and_normalize_sbom,
)


SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

BIND_RULE_METADATA: dict[str, dict[str, str]] = {
    "BIND-001": {
        "title": "Cross-Layer Supply-Chain-to-IAM Blast-Radius Exposure",
        "severity": "CRITICAL",
        "description": (
            "Workload combines high-risk SBOM supply-chain findings (hash drift, typosquatting, "
            "dependency confusion, unresolved VEX, unpinned/copyleft packages) with an over-privileged "
            "or escalation-reachable AWS/GCP IAM runtime identity."
        ),
    }
}

ALL_RULE_METADATA: dict[str, dict[str, str]] = {
    **SBOM_RULE_METADATA,
    **IAM_RULE_METADATA,
    **BIND_RULE_METADATA,
}

SARIF_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

SARIF_SECURITY_SCORE_MAP = {
    "CRITICAL": "9.5",
    "HIGH": "8.0",
    "MEDIUM": "5.5",
    "LOW": "3.0",
    "INFO": "1.0",
}

HIGH_RISK_SBOM_RULES = {
    "SBOM-003",
    "SBOM-004",
    "SBOM-006",
    "SBOM-007",
    "SBOM-009",
    "SBOM-010",
    "SBOM-011",
    "SBOM-017",
}

HIGH_RISK_IAM_RULES = {
    "IAM-001",
    "IAM-002",
    "IAM-003",
    "IAM-004",
    "IAM-007",
    "IAM-011",
    "IAM-013",
    "IAM-014",
    "IAM-015",
    "IAM-016",
    "IAM-017",
    "IAM-018",
    "IAM-019",
}


@dataclass
class CorrelatedFinding:
    rule_id: str
    severity: str
    title: str
    workload: str
    principal: str
    blast_radius_score: int
    message: str
    sbom_rules: list[str] = field(default_factory=list)
    iam_rules: list[str] = field(default_factory=list)
    components: list[str] = field(default_factory=list)
    escalation_paths: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _compute_blast_radius_score(
    sbom_hits: list[dict[str, Any]],
    iam_hits: list[dict[str, Any]],
    esc_paths: list[dict[str, Any]],
) -> int:
    """Deterministic 0-100 composite blast-radius score."""
    sbom_weight = 0
    for f in sbom_hits:
        sev = f.get("severity", "LOW")
        sbom_weight += {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}.get(sev, 1)
    sbom_score = min(45, sbom_weight)

    iam_weight = 0
    for f in iam_hits:
        sev = f.get("severity", "LOW")
        iam_weight += {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}.get(sev, 1)
    iam_score = min(40, iam_weight)

    path_bonus = 15 if esc_paths else 0
    return min(100, sbom_score + iam_score + path_bonus)


def correlate_supply_chain_and_iam(
    sbom_reports_by_workload: dict[str, dict[str, Any]],
    iam_report: dict[str, Any],
    bindings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Correlate SBOM findings with IAM findings for each workload-to-identity binding (BIND-001)."""
    iam_findings = list(iam_report.get("findings") or [])
    esc_paths = list(iam_report.get("escalation_paths") or [])

    correlated: list[CorrelatedFinding] = []

    for b in bindings:
        workload = str(b.get("workload", "")).strip()
        principal = str(b.get("iam_principal", "")).strip()
        if not workload or not principal:
            continue

        sbom_rep = sbom_reports_by_workload.get(workload)
        if not sbom_rep:
            continue

        sbom_hits = [
            f
            for f in (sbom_rep.get("findings") or [])
            if f.get("rule_id") in HIGH_RISK_SBOM_RULES
            or SEVERITY_ORDER.get(f.get("severity", "LOW"), 0) >= SEVERITY_ORDER["HIGH"]
        ]
        iam_hits = [
            f
            for f in iam_findings
            if f.get("principal") == principal
            and (
                f.get("rule_id") in HIGH_RISK_IAM_RULES
                or SEVERITY_ORDER.get(f.get("severity", "LOW"), 0) >= SEVERITY_ORDER["HIGH"]
            )
        ]
        matching_paths = [
            p for p in esc_paths if p.get("start_principal") == principal
        ]

        if sbom_hits and (iam_hits or matching_paths):
            score = _compute_blast_radius_score(sbom_hits, iam_hits, matching_paths)
            sbom_rule_ids = sorted({str(f["rule_id"]) for f in sbom_hits})
            iam_rule_ids = sorted({str(f["rule_id"]) for f in iam_hits})
            comps = sorted({str(f.get("component", "")) for f in sbom_hits if f.get("component")})
            sev = "CRITICAL" if score >= 65 or matching_paths else "HIGH"
            msg = (
                f"Workload '{workload}' has {len(sbom_hits)} high-risk SBOM finding(s) "
                f"({', '.join(sbom_rule_ids)}) running under over-privileged IAM identity '{principal}' "
                f"({len(iam_hits)} IAM finding(s), {len(matching_paths)} escalation path(s)); "
                f"composite blast-radius score={score}/100."
            )
            correlated.append(
                CorrelatedFinding(
                    rule_id="BIND-001",
                    severity=sev,
                    title=BIND_RULE_METADATA["BIND-001"]["title"],
                    workload=workload,
                    principal=principal,
                    blast_radius_score=score,
                    message=msg,
                    sbom_rules=sbom_rule_ids,
                    iam_rules=iam_rule_ids,
                    components=comps,
                    escalation_paths=matching_paths,
                )
            )

    correlated.sort(key=lambda c: (-c.blast_radius_score, c.workload, c.principal))
    return [c.to_dict() for c in correlated]


def _fingerprint(rule_id: str, subject: str, message: str) -> str:
    raw = f"{rule_id}|{subject}|{message}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:32]


def build_sarif_210(
    sbom_findings: list[dict[str, Any]],
    iam_findings: list[dict[str, Any]],
    bind_findings: list[dict[str, Any]],
    artifact_uri: str = "ci-manifest.json",
    tool_version: str = "1.0.0",
) -> dict[str, Any]:
    """Emit a deterministic OASIS SARIF 2.1.0 JSON report covering SBOM, IAM, and BIND-001 findings."""
    all_unified: list[dict[str, Any]] = []
    for f in sbom_findings:
        all_unified.append(
            {
                "rule_id": f["rule_id"],
                "severity": f["severity"],
                "subject": f.get("component", "<sbom>"),
                "message": f["message"],
                "layer": "SBOM",
                "uri": f.get("artifact_uri") or artifact_uri,
                "extra": f.get("evidence") or {},
            }
        )
    for f in iam_findings:
        all_unified.append(
            {
                "rule_id": f["rule_id"],
                "severity": f["severity"],
                "subject": f.get("principal", "<iam>"),
                "message": f["message"],
                "layer": f.get("cloud", "IAM"),
                "uri": f.get("artifact_uri") or artifact_uri,
                "extra": f.get("evidence") or {},
            }
        )
    for f in bind_findings:
        all_unified.append(
            {
                "rule_id": f["rule_id"],
                "severity": f["severity"],
                "subject": f"{f.get('workload')}->{f.get('principal')}",
                "message": f["message"],
                "layer": "CROSS-LAYER",
                "uri": artifact_uri,
                "extra": {
                    "blast_radius_score": f.get("blast_radius_score", 0),
                    "sbom_rules": f.get("sbom_rules", []),
                    "iam_rules": f.get("iam_rules", []),
                    "components": f.get("components", []),
                },
            }
        )

    referenced_rule_ids = sorted({item["rule_id"] for item in all_unified})
    rules_block: list[dict[str, Any]] = []
    for rid in referenced_rule_ids:
        meta = ALL_RULE_METADATA.get(
            rid,
            {"title": rid, "severity": "MEDIUM", "description": "Security governance rule."},
        )
        rules_block.append(
            {
                "id": rid,
                "name": meta["title"].replace(" ", ""),
                "shortDescription": {"text": meta["title"]},
                "fullDescription": {"text": meta["description"]},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(meta["severity"], "warning")},
                "properties": {
                    "security-severity": SARIF_SECURITY_SCORE_MAP.get(meta["severity"], "5.5"),
                    "tags": ["security", "supply-chain" if rid.startswith("SBOM") else "iam"],
                },
            }
        )

    results_block: list[dict[str, Any]] = []
    for item in all_unified:
        rid = item["rule_id"]
        sev = item["severity"]
        fp = _fingerprint(rid, item["subject"], item["message"])
        results_block.append(
            {
                "ruleId": rid,
                "level": SARIF_LEVEL_MAP.get(sev, "warning"),
                "message": {"text": f"[{item['layer']}] ({item['subject']}) {item['message']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": item["uri"]},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": fp},
                "properties": {
                    "severity": sev,
                    "layer": item["layer"],
                    "subject": item["subject"],
                    "details": item["extra"],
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
                        "name": "Book121-SBOM-IAM-ZeroDep-Gate",
                        "version": tool_version,
                        "informationUri": "https://laabe-studio.pages.dev/tools/",
                        "rules": rules_block,
                    }
                },
                "results": results_block,
            }
        ],
    }


def evaluate_ci_gate(
    sbom_target_doc: dict[str, Any],
    iam_snapshot_doc: dict[str, Any],
    workload_name: str,
    iam_principal: str,
    sbom_baseline_doc: dict[str, Any] | None = None,
    sbom_policy_doc: dict[str, Any] | None = None,
    fail_on: str = "HIGH",
) -> tuple[int, dict[str, Any], dict[str, Any]]:
    """Run integrated SBOM + IAM + BIND-001 evaluation and return (exit_code, report, sarif)."""
    target_sbom = load_and_normalize_sbom(sbom_target_doc)
    baseline_sbom = load_and_normalize_sbom(sbom_baseline_doc) if sbom_baseline_doc else None
    policy = SBOMAuditPolicy.from_dict(sbom_policy_doc)

    sbom_report = audit_sbom(target_sbom, baseline=baseline_sbom, policy=policy)
    iam_report = audit_iam_snapshot(iam_snapshot_doc)
    bind_findings = correlate_supply_chain_and_iam(
        sbom_reports_by_workload={workload_name: sbom_report},
        iam_report=iam_report,
        bindings=[{"workload": workload_name, "iam_principal": iam_principal}],
    )

    sarif = build_sarif_210(
        sbom_findings=sbom_report["findings"],
        iam_findings=iam_report["findings"],
        bind_findings=bind_findings,
        artifact_uri=f"workloads/{workload_name}",
    )

    all_severities = (
        [f["severity"] for f in sbom_report["findings"]]
        + [f["severity"] for f in iam_report["findings"]]
        + [f["severity"] for f in bind_findings]
    )
    thresh = SEVERITY_ORDER[fail_on]
    violated = any(SEVERITY_ORDER.get(s, 0) >= thresh for s in all_severities)
    exit_code = 1 if violated else 0

    combined_report = {
        "schema_version": "1.0.0",
        "gate_decision": "FAIL" if violated else "PASS",
        "exit_code": exit_code,
        "fail_on": fail_on,
        "workload": workload_name,
        "iam_principal": iam_principal,
        "sbom_summary": sbom_report["summary"],
        "iam_summary": iam_report["summary"],
        "bind_findings_count": len(bind_findings),
        "bind_findings": bind_findings,
        "sbom_report": sbom_report,
        "iam_report": iam_report,
    }
    return exit_code, combined_report, sarif


def _read_json(path: str) -> dict[str, Any]:
    with Path(path).open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Cross-Layer SBOM + Cloud IAM Blast-Radius CI Gate & SARIF 2.1.0 Emitter"
    )
    parser.add_argument("--sbom-target", required=True, help="Path to target SBOM JSON")
    parser.add_argument("--sbom-baseline", default=None, help="Optional baseline SBOM JSON")
    parser.add_argument("--sbom-policy", default=None, help="Optional SBOM policy JSON")
    parser.add_argument("--iam-snapshot", required=True, help="Path to AWS/GCP IAM snapshot JSON")
    parser.add_argument("--workload", required=True, help="Logical workload name (e.g. billing-api)")
    parser.add_argument(
        "--principal",
        required=True,
        help="Runtime IAM principal bound to the workload (AWS Role ARN or GCP serviceAccount:...)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW"),
        default="HIGH",
        help="Minimum severity that causes exit code 1 (default: HIGH)",
    )
    parser.add_argument("--sarif-out", default=None, help="Optional output file path for SARIF 2.1.0 JSON")
    parser.add_argument("--json-out", default=None, help="Optional output file path for combined JSON report")
    args = parser.parse_args(argv)

    try:
        target_doc = _read_json(args.sbom_target)
        baseline_doc = _read_json(args.sbom_baseline) if args.sbom_baseline else None
        policy_doc = _read_json(args.sbom_policy) if args.sbom_policy else None
        iam_doc = _read_json(args.iam_snapshot)
        exit_code, report, sarif = evaluate_ci_gate(
            sbom_target_doc=target_doc,
            iam_snapshot_doc=iam_doc,
            workload_name=args.workload,
            iam_principal=args.principal,
            sbom_baseline_doc=baseline_doc,
            sbom_policy_doc=policy_doc,
            fail_on=args.fail_on,
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.sarif_out:
        Path(args.sarif_out).write_text(
            json.dumps(sarif, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    print(
        f"CI Gate [{report['gate_decision']}]: workload={args.workload}, "
        f"sbom={report['sbom_summary']['total_findings']}, "
        f"iam={report['iam_summary']['total_findings']}, "
        f"bind001={report['bind_findings_count']}"
    )
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
