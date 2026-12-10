#!/usr/bin/env python3
"""Book161 Unified CI/CD Security Gate: Terraform State Drift + SLSA v1.0 Correlation & OASIS SARIF 2.1.0.

Zero-dependency Python 3.11+ orchestrator unifying:
  - Pillar 1 (`terraform_state_drift_auditor.py`): TFDRIFT-001..TFDRIFT-020 (LS-85 / TerraformDriftGuard Pro / tool_165)
  - Pillar 2 (`slsa_supply_chain_auditor.py`):     SLSA-001..SLSA-020       (LS-86 / SupplyChainSLAGuard Pro / tool_166)
  - Cross-Layer Compound Correlation:              TFSLSA-X01..TFSLSA-X05

Outputs:
  - OASIS SARIF 2.1.0 (`--sarif-out`)
  - Structured JSON with deterministic SHA-256 integrity digest (`--json-out`)
  - Executive Markdown summary (`--md-out`)

Exit Codes:
  - 0: Passed policy threshold
  - 1: Invalid CLI arguments or missing target path
  - 2: Policy failure (one or more findings >= --fail-on severity)
"""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import slsa_supply_chain_auditor as slsa_mod
import terraform_state_drift_auditor as tf_mod

TOOL_NAME = "Book161-IaC-SLSA-SARIF-Gate"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 0,
}

SARIF_LEVEL_MAP: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

SARIF_SCORE_MAP: dict[str, str] = {
    "CRITICAL": "9.5",
    "HIGH": "8.0",
    "MEDIUM": "5.5",
    "LOW": "3.0",
    "INFO": "1.0",
}

COMPOUND_RULES: list[dict[str, Any]] = [
    {
        "rule_id": "TFSLSA-X01",
        "severity": "CRITICAL",
        "title": "Privileged Infrastructure Drift Combined With Unverified SLSA Artifact",
        "cwe": "CWE-494",
        "left_rules": {"TFDRIFT-004", "TFDRIFT-005", "TFDRIFT-018"},
        "right_rules": {"SLSA-001", "SLSA-002", "SLSA-003", "SLSA-019"},
        "description": (
            "Drifted IAM wildcard policies, permissive cross-account trusts, or out-of-band console "
            "mutations coexist with unsigned, SLSA Level < 2, or digest-mismatched production artifacts."
        ),
        "remediation": (
            "Lock down drifted IAM policies via GitOps reconciliation (LS-85 / tool_165) and enforce "
            "signed SLSA v1.0 Build L3 provenance + digest verification before deployment (LS-86 / tool_166)."
        ),
    },
    {
        "rule_id": "TFSLSA-X02",
        "severity": "CRITICAL",
        "title": "Terraform State Credential Exposure Combined With Compromisable CI/CD Pipeline",
        "cwe": "CWE-522",
        "left_rules": {"TFDRIFT-001", "TFDRIFT-002", "TFDRIFT-009", "TFDRIFT-013"},
        "right_rules": {"SLSA-004", "SLSA-009", "SLSA-010"},
        "description": (
            "Plaintext secrets in .tfstate, unencrypted remote backends, or unmasked outputs are directly "
            "exposed to exfiltration through unpinned GitHub Actions, pull_request_target injection, or write-all tokens."
        ),
        "remediation": (
            "Rotate exposed state secrets, enforce KMS-encrypted remote backends, pin all GitHub Actions "
            "to 40-char commit SHAs, and lock GITHUB_TOKEN permissions to read-all."
        ),
    },
    {
        "rule_id": "TFSLSA-X03",
        "severity": "CRITICAL",
        "title": "Public Network or Bucket Drift Combined With SLA-Breached Exploitable Vulnerabilities",
        "cwe": "CWE-284",
        "left_rules": {"TFDRIFT-006", "TFDRIFT-007", "TFDRIFT-015"},
        "right_rules": {"SLSA-005", "SLSA-014", "SLSA-015"},
        "description": (
            "Internet-exposed security groups (0.0.0.0/0), public S3 buckets, or shadow resources expose "
            "workloads running mutable container tags or SLA-overdue Critical/High CVEs with invalid VEX waivers."
        ),
        "remediation": (
            "Close public ingress and restore S3 Public Access Blocks immediately, pin containers by SHA-256 "
            "digest, and remediate overdue CVEs or issue justified OpenVEX statements."
        ),
    },
    {
        "rule_id": "TFSLSA-X04",
        "severity": "HIGH",
        "title": "Weak State Locking & Lineage Governance Combined With Non-Hermetic or Non-Reproducible Builds",
        "cwe": "CWE-345",
        "left_rules": {"TFDRIFT-003", "TFDRIFT-011", "TFDRIFT-012", "TFDRIFT-014"},
        "right_rules": {"SLSA-008", "SLSA-011", "SLSA-016", "SLSA-017"},
        "description": (
            "Unlocked, unversioned, or lineage-anomalous Terraform state paired with persistent self-hosted "
            "builders or non-reproducible build digests prevents deterministic rollback and forensic attribution."
        ),
        "remediation": (
            "Enable DynamoDB/lockfile state locking and MFA Delete versioning, migrate builds to ephemeral "
            "hermetic runners, and enforce reproducible SHA-256 rebuild verification."
        ),
    },
    {
        "rule_id": "TFSLSA-X05",
        "severity": "HIGH",
        "title": "Unpinned IaC Supply Chain Combined With Missing Cryptographic Transparency & SBOM Traceability",
        "cwe": "CWE-1104",
        "left_rules": {"TFDRIFT-008", "TFDRIFT-010", "TFDRIFT-017", "TFDRIFT-020"},
        "right_rules": {"SLSA-006", "SLSA-007", "SLSA-012", "SLSA-020"},
        "description": (
            "Unpinned Terraform providers/modules and stale drift windows coincide with missing Fulcio/Rekor "
            "transparency logs, incomplete SBOMs, or missing 365-day attestation governance."
        ),
        "remediation": (
            "Pin Terraform provider and module Git SHAs, enable KMS rotation and automated drift schedules, "
            "and require Fulcio OIDC + Rekor proofs alongside complete CycloneDX/SPDX SBOMs."
        ),
    },
]


def evaluate_compound_correlations(
    tf_findings: list[dict[str, Any]],
    slsa_findings: list[dict[str, Any]],
    target_path: str,
) -> list[dict[str, Any]]:
    """Correlate Pillar 1 (TFDRIFT) and Pillar 2 (SLSA) findings into TFSLSA-X01..X05."""
    tf_ids = {f["rule_id"] for f in tf_findings}
    slsa_ids = {f["rule_id"] for f in slsa_findings}
    compound: list[dict[str, Any]] = []

    for rule in COMPOUND_RULES:
        left_hits = sorted(tf_ids & rule["left_rules"])
        right_hits = sorted(slsa_ids & rule["right_rules"])
        if left_hits and right_hits:
            compound.append(
                {
                    "rule_id": rule["rule_id"],
                    "pillar": "CORRELATION",
                    "severity": rule["severity"],
                    "title": rule["title"],
                    "message": (
                        f"{rule['description']} Triggered by Terraform [{', '.join(left_hits)}] "
                        f"+ Supply Chain [{', '.join(right_hits)}]."
                    ),
                    "file_path": target_path,
                    "line": 1,
                    "resource": f"compound:{'+'.join(left_hits)}::{ '+'.join(right_hits) }",
                    "cwe": rule["cwe"],
                    "remediation": rule["remediation"],
                    "companion": "LS-85 (TerraformDriftGuard Pro) + LS-86 (SupplyChainSLAGuard Pro) / tool_165 + tool_166",
                    "evidence": {
                        "terraform_triggers": left_hits,
                        "slsa_triggers": right_hits,
                    },
                }
            )

    compound.sort(key=lambda x: (-SEVERITY_ORDER.get(x["severity"], 0), x["rule_id"]))
    return compound


def compute_deterministic_digest(report_core: dict[str, Any]) -> str:
    """Compute a stable SHA-256 integrity digest over canonical findings & summary."""
    canonical = json.dumps(
        {
            "total_findings": report_core["total_findings"],
            "severity_counts": report_core["severity_counts"],
            "compound_rules_triggered": [f["rule_id"] for f in report_core["compound_findings"]],
            "finding_keys": [
                (f["rule_id"], f["severity"], f["resource"], f["message"])
                for f in report_core["all_findings"]
            ],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def run_unified_audit(
    target: Path,
    reference_time: _dt.datetime | None = None,
    min_slsa_level: int = 2,
    flag_workspace_tfstate: bool = False,
) -> dict[str, Any]:
    """Execute Pillar 1 (TFDRIFT), Pillar 2 (SLSA), and Compound Correlation (TFSLSA-X)."""
    tf_report = tf_mod.audit_target(
        target,
        reference_time=reference_time,
        flag_workspace_tfstate=flag_workspace_tfstate,
    )
    slsa_report = slsa_mod.audit_target(
        target,
        reference_time=reference_time,
        min_slsa_level=min_slsa_level,
    )

    compound_findings = evaluate_compound_correlations(
        tf_report["findings"],
        slsa_report["findings"],
        str(target),
    )

    all_findings = list(compound_findings) + list(tf_report["findings"]) + list(slsa_report["findings"])
    all_findings.sort(
        key=lambda x: (-SEVERITY_ORDER.get(x["severity"], 0), x["pillar"] != "CORRELATION", x["rule_id"], x["file_path"], x.get("line", 1))
    )

    counts = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for f in all_findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    overall_risk = min(100, sum(SEVERITY_WEIGHTS.get(f["severity"], 0) for f in all_findings))
    result: dict[str, Any] = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "target": str(target),
        "companions": {
            "pillar_1": "LS-85 / TerraformDriftGuard Pro / tool_165",
            "pillar_2": "LS-86 / SupplyChainSLAGuard Pro / tool_166",
        },
        "summary": {
            "tf_scanned_files": tf_report["scanned_files"],
            "slsa_scanned_files": slsa_report["scanned_files"],
            "tf_findings": tf_report["total_findings"],
            "slsa_findings": slsa_report["total_findings"],
            "compound_findings": len(compound_findings),
            "observed_min_slsa_level": slsa_report["observed_min_slsa_level"],
            "overall_risk_score": overall_risk,
        },
        "total_findings": len(all_findings),
        "severity_counts": counts,
        "compound_findings": compound_findings,
        "terraform_findings": tf_report["findings"],
        "slsa_findings": slsa_report["findings"],
        "all_findings": all_findings,
    }
    result["integrity_sha256"] = compute_deterministic_digest(result)
    return result


def build_sarif_210(report: dict[str, Any]) -> dict[str, Any]:
    """Generate a valid OASIS SARIF 2.1.0 document from the unified audit report."""
    rules_map: dict[str, dict[str, Any]] = {}

    for rid, meta in tf_mod.RULE_CATALOG.items():
        rules_map[rid] = {
            "id": rid,
            "name": meta["title"],
            "shortDescription": {"text": meta["title"]},
            "fullDescription": {"text": meta["remediation"]},
            "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(meta["severity"], "warning")},
            "properties": {
                "tags": ["terraform", "iac-drift", meta["cwe"], "LS-85", "tool_165"],
                "security-severity": SARIF_SCORE_MAP.get(meta["severity"], "5.0"),
                "precision": "very-high",
            },
        }

    for rid, meta in slsa_mod.RULE_CATALOG.items():
        rules_map[rid] = {
            "id": rid,
            "name": meta["title"],
            "shortDescription": {"text": meta["title"]},
            "fullDescription": {"text": meta["remediation"]},
            "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(meta["severity"], "warning")},
            "properties": {
                "tags": ["slsa-v1.0", "supply-chain", meta["cwe"], "LS-86", "tool_166"],
                "security-severity": SARIF_SCORE_MAP.get(meta["severity"], "5.0"),
                "precision": "very-high",
            },
        }

    for cr in COMPOUND_RULES:
        rid = cr["rule_id"]
        rules_map[rid] = {
            "id": rid,
            "name": cr["title"],
            "shortDescription": {"text": cr["title"]},
            "fullDescription": {"text": f"{cr['description']} Remediation: {cr['remediation']}"},
            "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(cr["severity"], "error")},
            "properties": {
                "tags": ["compound-risk", "terraform-slsa", cr["cwe"], "LS-85", "LS-86"],
                "security-severity": SARIF_SCORE_MAP.get(cr["severity"], "9.0"),
                "precision": "very-high",
            },
        }

    sarif_results: list[dict[str, Any]] = []
    for f in report["all_findings"]:
        fp_fingerprint = hashlib.sha256(
            f"{f['rule_id']}|{f['file_path']}|{f.get('resource', '')}|{f['message']}".encode("utf-8")
        ).hexdigest()[:32]
        sarif_results.append(
            {
                "ruleId": f["rule_id"],
                "level": SARIF_LEVEL_MAP.get(f["severity"], "warning"),
                "message": {"text": f"{f['message']} Remediation: {f.get('remediation', '')}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(f["file_path"]).replace("\\", "/")},
                            "region": {"startLine": max(1, int(f.get("line", 1)))},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": fp_fingerprint},
                "properties": {
                    "pillar": f["pillar"],
                    "severity": f["severity"],
                    "resource": f.get("resource", ""),
                    "cwe": f.get("cwe", ""),
                    "companion": f.get("companion", ""),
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
                        "informationUri": "https://laabe-studio.pages.dev/tools/",
                        "rules": [rules_map[k] for k in sorted(rules_map.keys())],
                    }
                },
                "results": sarif_results,
                "properties": {
                    "integrity_sha256": report["integrity_sha256"],
                    "overall_risk_score": report["summary"]["overall_risk_score"],
                    "severity_counts": report["severity_counts"],
                },
            }
        ],
    }


def build_markdown_summary(report: dict[str, Any], fail_on: str, gate_passed: bool) -> str:
    """Render an executive Markdown gate summary suitable for PR comments & release audits."""
    status_badge = "PASS" if gate_passed else "FAIL"
    sev = report["severity_counts"]
    lines = [
        f"# Book161 Terraform State Drift & SLSA v1.0 Security Gate — `{status_badge}`",
        "",
        f"- **Target:** `{report['target']}`",
        f"- **Policy Threshold (`--fail-on`):** `{fail_on}`",
        f"- **Overall Risk Score:** `{report['summary']['overall_risk_score']}/100`",
        f"- **Observed Min SLSA Level:** `{report['summary']['observed_min_slsa_level']}`",
        f"- **Deterministic Digest (SHA-256):** `{report['integrity_sha256']}`",
        f"- **Companion Ecosystem:** `LS-85` (`TerraformDriftGuard Pro` / `tool_165`) & `LS-86` (`SupplyChainSLAGuard Pro` / `tool_166`)",
        "",
        "## Severity Breakdown",
        "",
        "| Severity | Count |",
        "| :--- | ---: |",
        f"| CRITICAL | {sev['CRITICAL']} |",
        f"| HIGH | {sev['HIGH']} |",
        f"| MEDIUM | {sev['MEDIUM']} |",
        f"| LOW | {sev['LOW']} |",
        f"| INFO | {sev['INFO']} |",
        f"| **TOTAL** | **{report['total_findings']}** |",
        "",
    ]

    if report["compound_findings"]:
        lines.extend(
            [
                "## Compound Cross-Layer Risk Escalations (`TFSLSA-X01`–`TFSLSA-X05`)",
                "",
                "| Rule | Severity | Title | Triggers |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for cf in report["compound_findings"]:
            ev = cf.get("evidence", {})
            trig = f"TF: {', '.join(ev.get('terraform_triggers', []))} | SLSA: {', '.join(ev.get('slsa_triggers', []))}"
            lines.append(f"| `{cf['rule_id']}` | **{cf['severity']}** | {cf['title']} | `{trig}` |")
        lines.append("")

    if report["all_findings"]:
        lines.extend(
            [
                "## Detailed Findings",
                "",
                "| Rule | Pillar | Severity | Resource | Summary |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in report["all_findings"]:
            msg_safe = str(f["message"]).replace("|", "\\|")
            res_safe = str(f.get("resource") or Path(f["file_path"]).name).replace("|", "\\|")
            lines.append(f"| `{f['rule_id']}` | `{f['pillar']}` | **{f['severity']}** | `{res_safe}` | {msg_safe} |")
    else:
        lines.append("No findings detected. Target satisfies all 45 TFDRIFT, SLSA, and TFSLSA-X controls.")

    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Book161 Unified 45-Rule Terraform State Drift & SLSA v1.0 SARIF 2.1.0 CI/CD Gate."
    )
    parser.add_argument("--target", required=True, help="Target file or directory containing Terraform & SLSA artifacts")
    parser.add_argument(
        "--fail-on",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"),
        default="HIGH",
        help="Fail CI gate (exit code 2) when findings meet or exceed severity (default: HIGH)",
    )
    parser.add_argument(
        "--min-slsa-level",
        type=int,
        choices=(0, 1, 2, 3),
        default=2,
        help="Minimum required SLSA Build Level (default: 2)",
    )
    parser.add_argument(
        "--flag-workspace-tfstate",
        action="store_true",
        help="Flag raw *.tfstate files stored in repository workspace (TFDRIFT-013)",
    )
    parser.add_argument("--sarif-out", help="Write OASIS SARIF 2.1.0 report to path")
    parser.add_argument("--json-out", help="Write structured JSON report to path")
    parser.add_argument("--md-out", help="Write executive Markdown summary to path")
    args = parser.parse_args(argv)

    target_path = Path(args.target)
    if not target_path.exists():
        print(f"ERROR: Target path does not exist: {target_path}", file=sys.stderr)
        return 1

    report = run_unified_audit(
        target_path,
        min_slsa_level=args.min_slsa_level,
        flag_workspace_tfstate=args.flag_workspace_tfstate,
    )

    gate_passed = True
    if args.fail_on != "NONE":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(f["severity"], 0) >= threshold for f in report["all_findings"]):
            gate_passed = False

    if args.sarif_out:
        sarif_doc = build_sarif_210(report)
        Path(args.sarif_out).write_text(json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8")

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.md_out:
        md_text = build_markdown_summary(report, args.fail_on, gate_passed)
        Path(args.md_out).write_text(md_text, encoding="utf-8")

    print(
        f"[{TOOL_NAME}] status={'PASS' if gate_passed else 'FAIL'} "
        f"total={report['total_findings']} compound={report['summary']['compound_findings']} "
        f"risk={report['summary']['overall_risk_score']}/100 digest={report['integrity_sha256'][:16]}"
    )

    return 0 if gate_passed else 2


if __name__ == "__main__":
    raise SystemExit(main())
