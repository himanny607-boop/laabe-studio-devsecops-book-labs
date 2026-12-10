#!/usr/bin/env python3
"""
Unified PostgreSQL Multi-Tenant RLS & AWS Organizations SCP SARIF 2.1.0 Security Gate.

Correlates findings from:
  - LS-109 / tool_229 (`postgres_rls_pii_auditor.py`, PGRLS-001..020)
  - LS-110 / tool_230 (`aws_org_scp_auditor.py`, AWSSCP-001..020)
  - Cross-layer kill-chain correlation engine (`DBORG-001..005`)
  - Enterprise Suite: LS-100 ($699)

Outputs deterministic risk scores (0-100), JSON reports, and OASIS SARIF 2.1.0
files ready for GitHub Advanced Security, GitLab SAST, and CI/CD merge gates.
Zero external dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

try:
    from . import aws_org_scp_auditor as aws_mod
    from . import postgres_rls_pii_auditor as pg_mod
except ImportError:
    import aws_org_scp_auditor as aws_mod  # type: ignore[no-redef]
    import postgres_rls_pii_auditor as pg_mod  # type: ignore[no-redef]

SUITE_NAME = "Unified PostgreSQL RLS & AWS Organizations SCP Security Gate"
SUITE_SKU = "LS-100"
SUITE_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

SEVERITY_ORDER = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SEVERITY_WEIGHTS = {"CRITICAL": 18, "HIGH": 10, "MEDIUM": 5, "LOW": 2}
SARIF_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}
SARIF_SCORE_MAP = {
    "CRITICAL": "9.5",
    "HIGH": "7.8",
    "MEDIUM": "5.3",
    "LOW": "2.5",
}

CORRELATION_RULES: dict[str, dict[str, Any]] = {
    "DBORG-001": {
        "id": "DBORG-001",
        "severity": "CRITICAL",
        "title": "Cross-Layer Kill Chain: Snapshot Exfiltration Bypassing RLS & PII Vault",
        "pg_triggers": {"PGRLS-001", "PGRLS-004", "PGRLS-006", "PGRLS-012"},
        "aws_triggers": {"AWSSCP-009", "AWSSCP-010"},
        "cwe": "CWE-200",
        "compliance": ["SOC2-CC6.1", "GDPR-Art.32", "HIPAA-164.312(a)(1)", "PCI-DSS-4.0-3.5"],
        "detail_template": (
            "Data-plane PostgreSQL RLS/PII weakness ({pg_ids}) combined with missing AWS RDS/Aurora "
            "encryption or snapshot-sharing SCP guardrails ({aws_ids}) enables full cross-tenant database "
            "exfiltration via snapshot copy outside the organization."
        ),
        "remediation": (
            "Enforce PostgreSQL RLS + KMS envelope encryption (LS-109) and attach AWS SCPs denying "
            "rds:ModifyDBSnapshotAttribute, rds:ModifyDBClusterSnapshotAttribute, and unencrypted/public RDS creation (LS-110)."
        ),
    },
    "DBORG-002": {
        "id": "DBORG-002",
        "severity": "CRITICAL",
        "title": "Cross-Layer Kill Chain: KMS Envelope Destruction & Weak Cryptography",
        "pg_triggers": {"PGRLS-012", "PGRLS-013", "PGRLS-014"},
        "aws_triggers": {"AWSSCP-011", "AWSSCP-017"},
        "cwe": "CWE-320",
        "compliance": ["PCI-DSS-4.0-3.6", "ISO27001-A.8.24", "GDPR-Art.32"],
        "detail_template": (
            "PostgreSQL PII cryptographic weakness ({pg_ids}) paired with missing AWS KMS deletion "
            "protection or RCP data perimeter ({aws_ids}) exposes tenant PII to key ransomware or cross-org decryption."
        ),
        "remediation": (
            "Migrate PII columns to AES-256-GCM KMS envelope encryption with <=365-day rotation and enforce "
            "AWS SCPs blocking kms:ScheduleKeyDeletion/DisableKey plus S3/KMS/SQS RCPs."
        ),
    },
    "DBORG-003": {
        "id": "DBORG-003",
        "severity": "CRITICAL",
        "title": "Cross-Layer Kill Chain: Silent Audit Evasion Across Database & Cloud Control Plane",
        "pg_triggers": {"PGRLS-017", "PGRLS-019"},
        "aws_triggers": {"AWSSCP-003", "AWSSCP-004", "AWSSCP-005"},
        "cwe": "CWE-778",
        "compliance": ["SOC2-CC7.2", "PCI-DSS-4.0-10.2", "HIPAA-164.312(b)", "ISO27001-A.8.15"],
        "detail_template": (
            "Database audit/replication blind spot ({pg_ids}) combined with unprotected CloudTrail, "
            "GuardDuty, Security Hub, or AWS Config ({aws_ids}) allows undetected bulk tenant extraction."
        ),
        "remediation": (
            "Enable pgAudit DDL/ROLE/READ logging with filtered replication and lock down CloudTrail, "
            "GuardDuty, Security Hub, and AWS Config via root-level AWS SCPs."
        ),
    },
    "DBORG-004": {
        "id": "DBORG-004",
        "severity": "CRITICAL",
        "title": "Cross-Layer Kill Chain: Network Exposure & Session Hijack to Cross-Tenant Takeover",
        "pg_triggers": {"PGRLS-005", "PGRLS-009", "PGRLS-015", "PGRLS-016"},
        "aws_triggers": {"AWSSCP-009", "AWSSCP-012", "AWSSCP-019"},
        "cwe": "CWE-284",
        "compliance": ["SOC2-CC6.6", "PCI-DSS-4.0-1.3", "PCI-DSS-4.0-4.2.1", "ISO27001-A.8.20"],
        "detail_template": (
            "PostgreSQL session/transport weakness ({pg_ids}) combined with AWS public network, "
            "IMDSv1, or public RDS exposure ({aws_ids}) enables credential theft and cross-tenant session pivoting."
        ),
        "remediation": (
            "Enforce SET LOCAL + fail-closed NULLIF() RLS predicates, scram-sha-256, and TLS verify-full "
            "while applying AWS SCPs for IMDSv2, private-only RDS, and VPC IGW/peering restrictions."
        ),
    },
    "DBORG-005": {
        "id": "DBORG-005",
        "severity": "CRITICAL",
        "title": "Cross-Layer Kill Chain: Privilege Escalation Across Org Governance & DB Runtime",
        "pg_triggers": {"PGRLS-002", "PGRLS-006", "PGRLS-007", "PGRLS-008"},
        "aws_triggers": {"AWSSCP-001", "AWSSCP-002", "AWSSCP-016", "AWSSCP-018", "AWSSCP-020"},
        "cwe": "CWE-269",
        "compliance": ["SOC2-CC6.3", "ISO27001-A.8.2", "PCI-DSS-4.0-7.2"],
        "detail_template": (
            "Database role privilege escalation exposure ({pg_ids}) paired with AWS root, management-account, "
            "break-glass, or permission-boundary gaps ({aws_ids}) allows end-to-end cloud-to-database takeover."
        ),
        "remediation": (
            "Enforce FORCE RLS, least-privilege app roles, and pinned SECURITY DEFINER search_path alongside "
            "AWS root/LeaveOrganization denies, MFA-gated break-glass, Workload OU isolation, and IAM permission boundaries."
        ),
    },
}


@dataclass(frozen=True)
class UnifiedFinding:
    """Unified finding representation across PostgreSQL, AWS SCP, and DBORG correlation layers."""

    rule_id: str
    severity: str
    title: str
    resource: str
    detail: str
    remediation: str
    compliance: list[str] = field(default_factory=list)
    cwe: str = ""
    source: str = "unified_rls_scp_sarif_gate"
    tool_ref: str = f"{SUITE_SKU}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _to_unified(finding: Any) -> UnifiedFinding:
    if isinstance(finding, UnifiedFinding):
        return finding
    d = finding.to_dict() if hasattr(finding, "to_dict") else dict(finding)
    return UnifiedFinding(
        rule_id=str(d["rule_id"]),
        severity=str(d["severity"]).upper(),
        title=str(d["title"]),
        resource=str(d["resource"]),
        detail=str(d["detail"]),
        remediation=str(d["remediation"]),
        compliance=list(d.get("compliance", [])),
        cwe=str(d.get("cwe", "")),
        source=str(d.get("source", "unknown")),
        tool_ref=str(d.get("tool_ref", SUITE_SKU)),
    )


def evaluate_cross_layer_correlations(
    pg_findings: list[Any],
    aws_findings: list[Any],
) -> list[UnifiedFinding]:
    """Evaluate DBORG-001..005 deterministic cross-layer kill-chain rules."""
    pg_rule_ids = {f.rule_id for f in pg_findings}
    aws_rule_ids = {f.rule_id for f in aws_findings}
    correlated: list[UnifiedFinding] = []

    for rule_id in sorted(CORRELATION_RULES.keys()):
        meta = CORRELATION_RULES[rule_id]
        matched_pg = sorted(pg_rule_ids & meta["pg_triggers"])
        matched_aws = sorted(aws_rule_ids & meta["aws_triggers"])
        if matched_pg and matched_aws:
            correlated.append(
                UnifiedFinding(
                    rule_id=rule_id,
                    severity=meta["severity"],
                    title=meta["title"],
                    resource=f"kill-chain:{'+'.join(matched_pg)}->{ '+'.join(matched_aws) }",
                    detail=meta["detail_template"].format(
                        pg_ids=", ".join(matched_pg),
                        aws_ids=", ".join(matched_aws),
                    ),
                    remediation=meta["remediation"],
                    compliance=list(meta["compliance"]),
                    cwe=meta["cwe"],
                    source="cross_layer_correlator",
                    tool_ref=f"{SUITE_SKU}/LS-109+LS-110",
                )
            )
    return correlated


def compute_risk_score(findings: list[UnifiedFinding]) -> tuple[int, str]:
    """Compute a deterministic 0-100 risk score and posture tier."""
    if not findings:
        return 0, "MINIMAL"
    raw = 0
    for f in findings:
        weight = SEVERITY_WEIGHTS.get(f.severity, 2)
        if f.rule_id.startswith("DBORG-"):
            weight += 6  # Cross-layer kill chains carry additional blast-radius weight
        raw += weight
    score = min(100, raw)
    if score >= 75:
        tier = "CRITICAL"
    elif score >= 50:
        tier = "HIGH"
    elif score >= 25:
        tier = "MODERATE"
    else:
        tier = "LOW"
    return score, tier


def build_sarif_report(
    findings: list[UnifiedFinding],
    risk_score: int,
    risk_tier: str,
    pg_artifact: str = "postgres_config",
    aws_artifact: str = "aws_org_config",
) -> dict[str, Any]:
    """Generate an OASIS SARIF 2.1.0 compliant security report."""
    # Collect full rule registry for rules referenced in findings (deterministic ordering)
    all_rule_meta: dict[str, dict[str, Any]] = {}
    all_rule_meta.update(pg_mod.RULES)
    all_rule_meta.update(aws_mod.RULES)
    all_rule_meta.update(CORRELATION_RULES)

    seen_rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        if f.rule_id not in seen_rules:
            meta = all_rule_meta.get(f.rule_id, {})
            seen_rules[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id.replace("-", "_"),
                "shortDescription": {"text": meta.get("title", f.title)},
                "fullDescription": {"text": meta.get("remediation", f.remediation)},
                "help": {
                    "text": f.remediation,
                    "markdown": f"**Remediation ({f.tool_ref}):** {f.remediation}",
                },
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(f.severity, "warning")},
                "properties": {
                    "tags": ["security", f.tool_ref] + list(f.compliance),
                    "precision": "very-high",
                    "security-severity": SARIF_SCORE_MAP.get(f.severity, "5.0"),
                    "cwe": f.cwe,
                },
            }

        if f.rule_id.startswith("PGRLS-"):
            artifact_uri = pg_artifact
        elif f.rule_id.startswith("AWSSCP-"):
            artifact_uri = aws_artifact
        else:
            artifact_uri = f"{pg_artifact}+{aws_artifact}"

        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL_MAP.get(f.severity, "warning"),
                "message": {"text": f"[{f.severity}] {f.title}: {f.detail}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [
                            {
                                "name": f.resource,
                                "fullyQualifiedName": f"{f.source}::{f.resource}",
                                "kind": "resource",
                            }
                        ],
                    }
                ],
                "properties": {
                    "severity": f.severity,
                    "compliance": list(f.compliance),
                    "cwe": f.cwe,
                    "tool_ref": f.tool_ref,
                    "remediation": f.remediation,
                },
            }
        )

    driver_rules = [seen_rules[rid] for rid in sorted(seen_rules.keys())]

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": SUITE_NAME,
                        "version": SUITE_VERSION,
                        "semanticVersion": SUITE_VERSION,
                        "informationUri": "https://example.invalid/ls-100-postgres-rls-aws-scp-guard",
                        "rules": driver_rules,
                    }
                },
                "results": results,
                "properties": {
                    "suite_sku": SUITE_SKU,
                    "components": ["LS-109/tool_229", "LS-110/tool_230"],
                    "risk_score": risk_score,
                    "risk_tier": risk_tier,
                    "total_findings": len(findings),
                },
            }
        ],
    }


def run_unified_audit(
    pg_input: dict[str, Any] | str | None = None,
    aws_config: dict[str, Any] | None = None,
    pg_artifact: str = "postgres_config",
    aws_artifact: str = "aws_org_config",
) -> dict[str, Any]:
    """Execute PostgreSQL audit, AWS SCP audit, cross-layer correlation, and SARIF generation."""
    pg_findings = pg_mod.audit_postgres_input(pg_input) if pg_input is not None else []
    aws_findings = aws_mod.audit_aws_org(aws_config) if aws_config is not None else []
    correlated = evaluate_cross_layer_correlations(pg_findings, aws_findings)

    all_findings = (
        [_to_unified(f) for f in pg_findings]
        + [_to_unified(f) for f in aws_findings]
        + correlated
    )
    risk_score, risk_tier = compute_risk_score(all_findings)
    sarif = build_sarif_report(
        all_findings,
        risk_score=risk_score,
        risk_tier=risk_tier,
        pg_artifact=pg_artifact,
        aws_artifact=aws_artifact,
    )

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in all_findings:
        if f.severity in severity_counts:
            severity_counts[f.severity] += 1

    return {
        "suite": SUITE_NAME,
        "sku": SUITE_SKU,
        "risk_score": risk_score,
        "risk_tier": risk_tier,
        "summary": {
            "total": len(all_findings),
            "postgres": len(pg_findings),
            "aws_scp": len(aws_findings),
            "cross_layer": len(correlated),
            "by_severity": severity_counts,
        },
        "findings": [f.to_dict() for f in all_findings],
        "sarif": sarif,
    }


def should_fail_gate(findings: list[dict[str, Any]] | list[UnifiedFinding], fail_on: str) -> bool:
    """Return True if any finding severity meets or exceeds the fail_on threshold."""
    threshold_name = fail_on.strip().upper()
    if threshold_name == "NONE":
        return False
    threshold = SEVERITY_ORDER.get(threshold_name, SEVERITY_ORDER["HIGH"])
    for f in findings:
        sev = f.severity if isinstance(f, UnifiedFinding) else str(f.get("severity", "LOW")).upper()
        if SEVERITY_ORDER.get(sev, 0) >= threshold:
            return True
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=f"{SUITE_NAME} ({SUITE_SKU}: LS-109/tool_229 + LS-110/tool_230)"
    )
    parser.add_argument("--pg-config", help="Path to PostgreSQL JSON snapshot or .sql DDL file")
    parser.add_argument("--aws-config", help="Path to AWS Organizations SCP/RCP JSON file")
    parser.add_argument("--sarif", help="Optional path to write OASIS SARIF 2.1.0 JSON report")
    parser.add_argument("--json-out", help="Optional path to write structured audit JSON report")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"],
        help="Minimum severity that causes exit code 2 (default: HIGH)",
    )
    args = parser.parse_args(argv)

    if not args.pg_config and not args.aws_config:
        parser.error("At least one of --pg-config or --aws-config must be provided.")

    pg_input: str | None = None
    aws_cfg: dict[str, Any] | None = None
    pg_art = "postgres_config"
    aws_art = "aws_org_config"

    if args.pg_config:
        pg_path = Path(args.pg_config)
        pg_art = pg_path.name
        pg_input = pg_path.read_text(encoding="utf-8")
    if args.aws_config:
        aws_path = Path(args.aws_config)
        aws_art = aws_path.name
        aws_cfg = json.loads(aws_path.read_text(encoding="utf-8"))

    result = run_unified_audit(
        pg_input=pg_input,
        aws_config=aws_cfg,
        pg_artifact=pg_art,
        aws_artifact=aws_art,
    )

    if args.sarif:
        Path(args.sarif).write_text(json.dumps(result["sarif"], indent=2) + "\n", encoding="utf-8")

    json_payload = {k: v for k, v in result.items() if k != "sarif"}
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(json_payload, indent=2) + "\n", encoding="utf-8")
    elif not args.sarif:
        print(json.dumps(json_payload, indent=2))

    return 2 if should_fail_gate(result["findings"], args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
