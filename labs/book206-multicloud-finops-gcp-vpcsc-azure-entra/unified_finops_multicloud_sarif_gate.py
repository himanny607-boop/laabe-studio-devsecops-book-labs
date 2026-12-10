#!/usr/bin/env python3
"""
Unified Multi-Cloud FinOps, GCP VPC-SC & Azure Entra ID SARIF 2.1.0 Gate
========================================================================
Orchestrates all three zero-dependency auditors of Book206_EN:
  - Pillar I:   multicloud_finops_auditor.py  (FINOPS-001..015 | LS-120 ($129) / tool_253)
  - Pillar II:  gcp_bigquery_vpcsc_auditor.py (GCPVSC-001..015 | LS-118 / tool_254)
  - Pillar III: azure_entra_aks_auditor.py    (AZENT-001..015  | LS-119 / tool_255)

Correlates 6 Compound Cross-Plane Kill-Chains & FinOps-Bleed Vectors
(MFS-001 through MFS-006), aggregates FinOpsSavingsLedger executive savings
(monthly/annualized USD + FOCUS 1.0 normalized CSV/JSON), maps findings across
SOC 2, ISO 27001:2022, PCI-DSS 4.0, HIPAA, NIST SP 800-207, and FinOps FOCUS 1.0,
emits OASIS SARIF 2.1.0, and enforces fail-closed CI/CD exit codes:
  - Exit 0: Clean pass
  - Exit 2: Fail-closed gate block (severity breach, active MFS kill-chain,
            annualized FinOps waste >= --min-annual-savings-alert, or bad path)

Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B unified_finops_multicloud_sarif_gate.py \
      --target ./cloud_repo --sarif out.sarif --json report.json \
      --focus-csv focus.csv --fail-on HIGH --min-annual-savings-alert 50000
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import azure_entra_aks_auditor as az_auditor
import gcp_bigquery_vpcsc_auditor as gcp_auditor
import multicloud_finops_auditor as finops_auditor

TOOL_NAME = "UnifiedMultiCloudFinOpsVPCSCEntraSARIFGate"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SARIF_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

COMPLIANCE_FRAMEWORKS = (
    "SOC 2",
    "ISO 27001:2022",
    "PCI-DSS 4.0",
    "HIPAA",
    "NIST SP 800-207",
    "FinOps FOCUS 1.0",
)


@dataclass(frozen=True)
class KillChainSpec:
    chain_id: str
    title: str
    severity: str
    primary_rules: tuple[str, ...]
    secondary_rules: tuple[str, ...]
    attack_path: str
    remediation: str
    compliance: tuple[str, ...]


KILL_CHAINS: tuple[KillChainSpec, ...] = (
    KillChainSpec(
        chain_id="MFS-001",
        title="Entra OAuth / Standing Admin -> AKS Local Admin -> Cross-Cloud Egress & Crypto/GPU FinOps Bleed",
        severity="CRITICAL",
        primary_rules=("AZENT-003", "AZENT-005"),
        secondary_rules=("AZENT-007", "FINOPS-002", "FINOPS-015"),
        attack_path=(
            "Adversary compromises standing Global Admin/Owner (AZENT-003) or illicit OAuth consent "
            "(AZENT-005), bypasses Entra ID via AKS local admin accounts (AZENT-007), and deploys "
            "unauthorized GPU/cryptomining or cross-cloud egress workloads (FINOPS-002/015)."
        ),
        remediation=(
            "Enforce Entra ID PIM JIT + Admin Consent Workflow, disable AKS local accounts, "
            "and gate GPU/egress budgets with programmatic anomaly alerts."
        ),
        compliance=("SOC 2", "ISO 27001:2022", "NIST SP 800-207", "FinOps FOCUS 1.0"),
    ),
    KillChainSpec(
        chain_id="MFS-002",
        title="GCP SA Key Leak + Dry-Run/Missing VPC-SC Egress -> Uncapped BigQuery Full-Table Exfiltration & $6.25/TiB Cost Spike",
        severity="CRITICAL",
        primary_rules=("GCPVSC-013",),
        secondary_rules=("GCPVSC-001", "GCPVSC-002", "GCPVSC-004", "FINOPS-005"),
        attack_path=(
            "Leaked static GCP Service Account JSON key (GCPVSC-013) exploits missing/dry-run VPC-SC "
            "or wildcard egress (GCPVSC-001/002/004) to run uncapped BigQuery full-table exports "
            "(FINOPS-005), simultaneously exfiltrating data and triggering massive $6.25/TiB charges."
        ),
        remediation=(
            "Eliminate exported SA JSON keys in favor of Workload Identity Federation, enforce "
            "VPC-SC perimeters with strict egress policies, and cap BigQuery bytes billed + Editions slots."
        ),
        compliance=("SOC 2", "ISO 27001:2022", "PCI-DSS 4.0", "NIST SP 800-207", "FinOps FOCUS 1.0"),
    ),
    KillChainSpec(
        chain_id="MFS-003",
        title="AKS Flat Pod Network / IMDS Pivot + Over-Scoped ClusterRoleBinding -> Federated Secret Pivot to GCP BigQuery",
        severity="CRITICAL",
        primary_rules=("AZENT-014",),
        secondary_rules=("AZENT-011", "AZENT-010", "GCPVSC-003"),
        attack_path=(
            "Compromised pod traverses flat AKS pod network / Azure IMDS (AZENT-014) combined with "
            "wildcard ClusterRoleBinding (AZENT-011) or legacy SP (AZENT-010) to harvest federated "
            "tokens and pivot across wildcard GCP VPC-SC ingress (GCPVSC-003) into BigQuery."
        ),
        remediation=(
            "Enable Cilium/Calico NetworkPolicies blocking 169.254.169.254/32, revoke cluster-admin "
            "bindings, enforce AKS Workload Identity, and tighten GCP VPC-SC ingress Access Levels."
        ),
        compliance=("SOC 2", "ISO 27001:2022", "NIST SP 800-207", "PCI-DSS 4.0"),
    ),
    KillChainSpec(
        chain_id="MFS-004",
        title="Unmasked BigQuery PII (No Policy Tags / No RLS) + Wildcard VPC-SC Ingress -> Regulatory Breach",
        severity="CRITICAL",
        primary_rules=("GCPVSC-009", "GCPVSC-010"),
        secondary_rules=("GCPVSC-003", "GCPVSC-007"),
        attack_path=(
            "Unmasked BigQuery PII columns without Policy Tags (GCPVSC-009) or multi-tenant tables "
            "without Row-Level Access Policies (GCPVSC-010) exposed via wildcard VPC-SC ingress "
            "(GCPVSC-003) or public dataset IAM (GCPVSC-007) produce an immediate GDPR/SOC2/HIPAA/PCI breach."
        ),
        remediation=(
            "Apply Data Catalog Policy Tags with Dynamic Data Masking, enforce CREATE ROW ACCESS "
            "POLICY predicates, revoke public IAM grants, and restrict VPC-SC ingress to BeyondCorp Access Levels."
        ),
        compliance=("SOC 2", "ISO 27001:2022", "PCI-DSS 4.0", "HIPAA", "NIST SP 800-207"),
    ),
    KillChainSpec(
        chain_id="MFS-005",
        title="Untagged Shadow AI/GPU Workloads + Uncapped Logging + Missing Budgets -> Silent Multi-Cloud FinOps Runaway",
        severity="HIGH",
        primary_rules=("FINOPS-008", "FINOPS-014"),
        secondary_rules=("FINOPS-011", "FINOPS-015"),
        attack_path=(
            "Untagged shadow workloads lacking FOCUS 1.0 tags (FINOPS-008) and missing anomaly "
            "detection budgets (FINOPS-014) conceal runaway AI/LLM GPU inference & cross-cloud egress "
            "(FINOPS-015) alongside uncapped observability ingestion (FINOPS-011)."
        ),
        remediation=(
            "Enforce mandatory FOCUS 1.0 tags via IaC merge gates, activate programmatic anomaly "
            "budgets, cap log retention, and enforce LLM token/GPU duty-cycle quotas."
        ),
        compliance=("FinOps FOCUS 1.0", "SOC 2", "ISO 27001:2022"),
    ),
    KillChainSpec(
        chain_id="MFS-006",
        title="Missing Audit Logs Across Entra ID, AKS & GCP VPC-SC -> Blind Multi-Cloud Lateral Movement",
        severity="HIGH",
        primary_rules=("AZENT-015",),
        secondary_rules=("GCPVSC-015",),
        attack_path=(
            "Disabled Entra ID / AKS kube-audit-admin logging (AZENT-015) coupled with missing "
            "BigQuery DATA_READ/DATA_WRITE & VPC-SC SIEM sinks (GCPVSC-015) blinds SOC incident "
            "responders during cross-cloud lateral movement and exfiltration."
        ),
        remediation=(
            "Enable Entra ID SignInLogs/AuditLogs, AKS kube-audit-admin + Defender for Containers, "
            "BigQuery DATA_READ/DATA_WRITE logs, and Bucket Lock immutable VPC-SC violation sinks."
        ),
        compliance=("SOC 2", "ISO 27001:2022", "PCI-DSS 4.0", "HIPAA"),
    ),
)


@dataclass
class KillChainMatch:
    chain_id: str
    title: str
    severity: str
    matched_primary: list[str]
    matched_secondary: list[str]
    attack_path: str
    remediation: str
    compliance: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def correlate_kill_chains(findings: list[dict[str, Any]]) -> list[KillChainMatch]:
    """Correlate triggered rule IDs across all three planes into MFS-001..006."""
    triggered = {str(f["rule_id"]) for f in findings}
    matches: list[KillChainMatch] = []
    for spec in KILL_CHAINS:
        prim = [r for r in spec.primary_rules if r in triggered]
        sec = [r for r in spec.secondary_rules if r in triggered]
        if prim and sec:
            matches.append(
                KillChainMatch(
                    chain_id=spec.chain_id,
                    title=spec.title,
                    severity=spec.severity,
                    matched_primary=prim,
                    matched_secondary=sec,
                    attack_path=spec.attack_path,
                    remediation=spec.remediation,
                    compliance=list(spec.compliance),
                )
            )
    return matches


def build_compliance_summary(
    findings: list[dict[str, Any]], kill_chains: list[KillChainMatch]
) -> dict[str, dict[str, Any]]:
    """Aggregate findings and kill-chain exposures by enterprise compliance framework."""
    summary: dict[str, dict[str, Any]] = {
        fw: {"framework": fw, "finding_count": 0, "rule_ids": [], "kill_chains": []}
        for fw in COMPLIANCE_FRAMEWORKS
    }
    for f in findings:
        comp_list = f.get("compliance", [])
        for fw in COMPLIANCE_FRAMEWORKS:
            if any(fw.lower() in str(c).lower() for c in comp_list):
                summary[fw]["finding_count"] += 1
                if f["rule_id"] not in summary[fw]["rule_ids"]:
                    summary[fw]["rule_ids"].append(f["rule_id"])
    for kc in kill_chains:
        for fw in COMPLIANCE_FRAMEWORKS:
            if any(fw.lower() in str(c).lower() for c in kc.compliance):
                if kc.chain_id not in summary[fw]["kill_chains"]:
                    summary[fw]["kill_chains"].append(kc.chain_id)
    return summary


def build_sarif_report(
    findings: list[dict[str, Any]],
    kill_chains: list[KillChainMatch],
    ledger: finops_auditor.FinOpsSavingsLedger,
) -> dict[str, Any]:
    """Emit an OASIS SARIF 2.1.0 compliant JSON structure."""
    rules_index: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        rid = str(f["rule_id"])
        if rid not in rules_index:
            rules_index[rid] = {
                "id": rid,
                "name": rid.replace("-", ""),
                "shortDescription": {"text": f["title"]},
                "help": {"text": f["remediation"]},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(f["severity"], "warning")},
                "properties": {
                    "severity": f["severity"],
                    "compliance": f.get("compliance", []),
                },
            }
        uri = str(f.get("file_path", "unknown")).replace("\\", "/")
        line = max(1, int(f.get("line", 1)))
        props: dict[str, Any] = {
            "severity": f["severity"],
            "resource": f.get("resource", ""),
            "plane": f.get("plane", ""),
            "compliance": f.get("compliance", []),
        }
        if "annualized_savings_usd" in f:
            props["monthly_waste_usd"] = f["monthly_waste_usd"]
            props["annualized_savings_usd"] = f["annualized_savings_usd"]
        results.append(
            {
                "ruleId": rid,
                "level": SARIF_LEVEL_MAP.get(f["severity"], "warning"),
                "message": {"text": f"{f['resource']}: {f['message']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": line},
                        }
                    }
                ],
                "properties": props,
            }
        )

    for kc in kill_chains:
        if kc.chain_id not in rules_index:
            rules_index[kc.chain_id] = {
                "id": kc.chain_id,
                "name": kc.chain_id.replace("-", ""),
                "shortDescription": {"text": kc.title},
                "help": {"text": kc.remediation},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(kc.severity, "error")},
                "properties": {
                    "severity": kc.severity,
                    "kill_chain": True,
                    "compliance": kc.compliance,
                },
            }
        results.append(
            {
                "ruleId": kc.chain_id,
                "level": SARIF_LEVEL_MAP.get(kc.severity, "error"),
                "message": {
                    "text": (
                        f"CROSS-PLANE KILL-CHAIN [{kc.chain_id}] {kc.title}: {kc.attack_path} "
                        f"(primary={kc.matched_primary}, secondary={kc.matched_secondary})"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": "cross-plane-correlation"},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "severity": kc.severity,
                    "matched_primary": kc.matched_primary,
                    "matched_secondary": kc.matched_secondary,
                    "compliance": kc.compliance,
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
                        "informationUri": "https://github.com/quantong-enterprise/book206-multicloud-finops-vpcsc-entra",
                        "rules": list(rules_index.values()),
                    }
                },
                "properties": {
                    "finops_total_monthly_waste_usd": ledger.total_monthly_waste_usd,
                    "finops_total_annualized_savings_usd": ledger.total_annualized_savings_usd,
                    "kill_chain_count": len(kill_chains),
                },
                "results": results,
            }
        ],
    }


def run_unified_audit(target: Path) -> dict[str, Any]:
    """Execute all 3 plane auditors, build savings ledger, and correlate MFS-001..006."""
    finops_findings, ledger = finops_auditor.audit_path(target)
    gcp_findings = gcp_auditor.audit_path(target)
    azure_findings = az_auditor.audit_path(target)

    combined: list[dict[str, Any]] = []
    for f in finops_findings:
        d = f.to_dict()
        d["plane"] = "Pillar_I_FinOps"
        combined.append(d)
    for f in gcp_findings:
        d = f.to_dict()
        d["plane"] = "Pillar_II_GCP_VPCSC_BigQuery"
        combined.append(d)
    for f in azure_findings:
        d = f.to_dict()
        d["plane"] = "Pillar_III_Azure_Entra_AKS"
        combined.append(d)

    kill_chains = correlate_kill_chains(combined)
    compliance_summary = build_compliance_summary(combined, kill_chains)
    sarif = build_sarif_report(combined, kill_chains, ledger)

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in combined:
        sev = str(f.get("severity", "INFO")).upper()
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "target": str(target),
        "summary": {
            "total_findings": len(combined),
            "pillar_counts": {
                "finops": len(finops_findings),
                "gcp_vpcsc_bigquery": len(gcp_findings),
                "azure_entra_aks": len(azure_findings),
            },
            "severity_counts": severity_counts,
            "kill_chain_count": len(kill_chains),
            "total_monthly_waste_usd": ledger.total_monthly_waste_usd,
            "total_annualized_savings_usd": ledger.total_annualized_savings_usd,
        },
        "savings_ledger": ledger.to_dict(),
        "kill_chains": [kc.to_dict() for kc in kill_chains],
        "compliance_mapping": compliance_summary,
        "findings": combined,
        "sarif": sarif,
        "_ledger_obj": ledger,
    }


def evaluate_gate(
    report: dict[str, Any],
    fail_on: str = "HIGH",
    min_annual_savings_alert: float | None = None,
) -> tuple[bool, list[str]]:
    """Evaluate fail-closed merge gate policy. Returns (passed, reasons)."""
    reasons: list[str] = []
    threshold = SEVERITY_ORDER.get(fail_on.upper(), SEVERITY_ORDER["HIGH"])

    blocking_findings = [
        f
        for f in report["findings"]
        if SEVERITY_ORDER.get(str(f["severity"]).upper(), 0) >= threshold
    ]
    if blocking_findings:
        reasons.append(
            f"{len(blocking_findings)} finding(s) meet or exceed --fail-on {fail_on.upper()} threshold."
        )

    if report["kill_chains"]:
        ids = [kc["chain_id"] for kc in report["kill_chains"]]
        reasons.append(f"Active cross-plane kill-chain(s) correlated: {ids}.")

    if min_annual_savings_alert is not None:
        annual = float(report["summary"]["total_annualized_savings_usd"])
        if annual >= float(min_annual_savings_alert):
            reasons.append(
                f"Annualized FinOps waste (${annual:,.2f}) exceeds alert ceiling "
                f"(${float(min_annual_savings_alert):,.2f})."
            )

    return (len(reasons) == 0), reasons


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Unified Multi-Cloud FinOps, GCP VPC-SC & Azure Entra ID SARIF 2.1.0 Gate"
    )
    parser.add_argument("--target", required=True, help="Target file or directory to audit")
    parser.add_argument("--sarif", dest="sarif_out", help="Output path for OASIS SARIF 2.1.0 file")
    parser.add_argument("--json", dest="json_out", help="Output path for unified JSON report")
    parser.add_argument("--focus-csv", dest="focus_csv", help="Output path for FinOps FOCUS 1.0 CSV")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW"),
        help="Fail-closed severity threshold (default: HIGH)",
    )
    parser.add_argument(
        "--min-annual-savings-alert",
        type=float,
        default=None,
        help="Optional annualized FinOps waste USD threshold triggering fail-closed exit code 2",
    )
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"BLOCKED: target path does not exist: {target}", file=sys.stderr)
        return 2

    report = run_unified_audit(target)
    ledger: finops_auditor.FinOpsSavingsLedger = report.pop("_ledger_obj")
    sarif = report.pop("sarif")

    if args.sarif_out:
        Path(args.sarif_out).write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    if args.focus_csv:
        Path(args.focus_csv).write_text(ledger.to_focus_csv(), encoding="utf-8")

    passed, reasons = evaluate_gate(
        report,
        fail_on=args.fail_on,
        min_annual_savings_alert=args.min_annual_savings_alert,
    )
    s = report["summary"]
    print(
        f"[{TOOL_NAME}] Status={'PASS' if passed else 'BLOCKED'} | "
        f"Findings={s['total_findings']} | KillChains={s['kill_chain_count']} | "
        f"MonthlyWaste=${s['total_monthly_waste_usd']:,.2f} | "
        f"AnnualizedSavings=${s['total_annualized_savings_usd']:,.2f}"
    )
    for r in reasons:
        print(f"  - GATE REASON: {r}", file=sys.stderr)

    return 0 if passed else 2


if __name__ == "__main__":
    sys.exit(main())
