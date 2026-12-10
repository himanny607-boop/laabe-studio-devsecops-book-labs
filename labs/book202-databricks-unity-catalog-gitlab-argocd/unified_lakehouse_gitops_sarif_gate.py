#!/usr/bin/env python3
"""
Unified Lakehouse + GitOps Cross-Plane Security & SARIF 2.1.0 Gate
==================================================================
Orchestrates all three zero-dependency auditors:
  - Pillar I:   databricks_unity_catalog_auditor.py (DBUC-001..015 | LS-116 / tool_245)
  - Pillar II:  gitlab_ci_runner_auditor.py         (GLCI-001..015 | LS-117 / tool_246)
  - Pillar III: argocd_gitops_auditor.py            (ARGO-001..015 | LS-117 / tool_246)

Correlates 6 Compound Cross-Plane Kill-Chains (LGA-001..LGA-006), maps findings
to 5 enterprise compliance frameworks (SOC 2 CC6.1/CC8.1, ISO 27001:2022 A.8,
SLSA Level 3, NIST SP 800-204D, PCI-DSS 4.0 Req 6.3), emits OASIS SARIF 2.1.0,
and enforces fail-closed CI/CD exit codes (0 = PASS, 2 = BLOCKED).

Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B unified_lakehouse_gitops_sarif_gate.py \
      --target ./repo --sarif out.sarif --json report.json
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import argocd_gitops_auditor as argo_auditor
import databricks_unity_catalog_auditor as dbuc_auditor
import gitlab_ci_runner_auditor as glci_auditor

TOOL_NAME = "UnifiedLakehouseGitOpsSARIFGate"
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
    "SOC 2 CC6.1/CC8.1",
    "ISO 27001:2022 A.8",
    "SLSA Level 3",
    "NIST SP 800-204D",
    "PCI-DSS 4.0 Req 6.3",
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
        chain_id="LGA-001",
        title="Privileged Runner -> Cluster Admin Takeover",
        severity="CRITICAL",
        primary_rules=("GLCI-001",),
        secondary_rules=("ARGO-001", "ARGO-003", "ARGO-004"),
        attack_path=(
            "Attacker escapes privileged docker:dind GitLab Runner (GLCI-001) and pivots into "
            "unscoped 'default' ArgoCD AppProject / wildcard RBAC (ARGO-001/003/004) to gain cluster-admin."
        ),
        remediation=(
            "Eliminate privileged=true DinD runners in favor of rootless Kaniko/BuildKit and lock "
            "ArgoCD Applications into dedicated least-privilege AppProjects."
        ),
        compliance=("SOC 2 CC6.1/CC8.1", "ISO 27001:2022 A.8", "SLSA Level 3", "NIST SP 800-204D"),
    ),
    KillChainSpec(
        chain_id="LGA-002",
        title="Unpinned Include -> Lakehouse ALL PRIVILEGES Escalation",
        severity="CRITICAL",
        primary_rules=("GLCI-005",),
        secondary_rules=("DBUC-001", "DBUC-002"),
        attack_path=(
            "Hijacked mutable GitLab CI include: ref (GLCI-005) injects rogue Terraform/SQL into "
            "a deployment pipeline that exercises ALL PRIVILEGES on Unity Catalog Metastore (DBUC-001/002)."
        ),
        remediation=(
            "Pin all GitLab CI include: references to immutable 40-char Git SHAs and revoke "
            "ALL PRIVILEGES grants on Unity Catalog Metastores and Catalogs."
        ),
        compliance=("SOC 2 CC6.1/CC8.1", "SLSA Level 3", "NIST SP 800-204D", "PCI-DSS 4.0 Req 6.3"),
    ),
    KillChainSpec(
        chain_id="LGA-003",
        title="Static CI Secret -> Unmasked Lakehouse PII Exfiltration",
        severity="CRITICAL",
        primary_rules=("GLCI-003",),
        secondary_rules=("DBUC-005", "DBUC-009"),
        attack_path=(
            "Exfiltrated static long-lived CI token/PAT (GLCI-003) queries Unity Catalog tables "
            "missing PII dynamic column masks (DBUC-005) or PrivateLink IP allowlists (DBUC-009)."
        ),
        remediation=(
            "Migrate GitLab CI authentication to short-lived OIDC id_tokens and attach Unity Catalog "
            "SQL UDF column masks plus Workspace PrivateLink/IP allowlists."
        ),
        compliance=("SOC 2 CC6.1/CC8.1", "ISO 27001:2022 A.8", "PCI-DSS 4.0 Req 6.3"),
    ),
    KillChainSpec(
        chain_id="LGA-004",
        title="Unsigned GitOps Commit -> Databricks Cluster Init-Script RCE",
        severity="HIGH",
        primary_rules=("ARGO-006",),
        secondary_rules=("DBUC-008",),
        attack_path=(
            "Forged or unverified Git commit accepted by ArgoCD without GPG verification (ARGO-006) "
            "deploys a tampered unpinned DBFS cluster init script (DBUC-008) for Spark cluster RCE."
        ),
        remediation=(
            "Enforce AppProject GPG signatureKeys verification in ArgoCD and restrict Databricks "
            "clusters to USER_ISOLATION mode with hash-pinned Unity Catalog Volume init scripts."
        ),
        compliance=("SOC 2 CC6.1/CC8.1", "SLSA Level 3", "NIST SP 800-204D"),
    ),
    KillChainSpec(
        chain_id="LGA-005",
        title="Auto-Sync Prune -> Eternal Delta Sharing Data Leak",
        severity="HIGH",
        primary_rules=("ARGO-009",),
        secondary_rules=("DBUC-011",),
        attack_path=(
            "Unreviewed automated ArgoCD sync with prune: true (ARGO-009) reconciles rogue "
            "infrastructure manifests provisioning an eternal Delta Sharing bearer recipient (DBUC-011)."
        ),
        remediation=(
            "Guard production ArgoCD Applications with syncWindows and PR approval gates, and enforce "
            "D2D sharing or bounded <= 90d Delta Sharing token TTLs with IP allowlists."
        ),
        compliance=("SOC 2 CC6.1/CC8.1", "ISO 27001:2022 A.8", "NIST SP 800-204D"),
    ),
    KillChainSpec(
        chain_id="LGA-006",
        title="Legacy DBFS Lineage Bypass + Unscoped ArgoCD RBAC Persistence",
        severity="HIGH",
        primary_rules=("DBUC-003",),
        secondary_rules=("ARGO-004",),
        attack_path=(
            "Attacker abuses unscoped ArgoCD RBAC (ARGO-004) to persist unauthorized workloads "
            "exfiltrating data through legacy DBFS mounts / hive_metastore (DBUC-003) outside Unity Catalog lineage."
        ),
        remediation=(
            "Decommission all DBFS mounts and hive_metastore access while enforcing deny-by-default "
            "policy.default='' in argocd-rbac-cm."
        ),
        compliance=("SOC 2 CC6.1/CC8.1", "ISO 27001:2022 A.8", "PCI-DSS 4.0 Req 6.3"),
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
    """Correlate triggered findings across the 3 security planes into LGA-001..006."""
    triggered_ids = {f["rule_id"] for f in findings}
    matches: list[KillChainMatch] = []
    for spec in KILL_CHAINS:
        prim = [r for r in spec.primary_rules if r in triggered_ids]
        sec = [r for r in spec.secondary_rules if r in triggered_ids]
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


def scan_target(target: Path) -> dict[str, Any]:
    """Recursively scan target across Databricks Unity Catalog, GitLab CI, and ArgoCD."""
    dbuc_findings = [f.to_dict() for f in dbuc_auditor.audit_path(target)]
    glci_findings = [f.to_dict() for f in glci_auditor.audit_path(target)]
    argo_findings = [f.to_dict() for f in argo_auditor.audit_path(target)]

    all_findings = dbuc_findings + glci_findings + argo_findings
    kill_chains = correlate_kill_chains(all_findings)

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in all_findings:
        sev = f["severity"]
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    # Compliance matrix summary
    compliance_hits: dict[str, list[str]] = {fw: [] for fw in COMPLIANCE_FRAMEWORKS}
    for f in all_findings:
        rid = f["rule_id"]
        for c in f.get("compliance", []):
            for fw in COMPLIANCE_FRAMEWORKS:
                fw_prefix = fw.split(" ")[0]
                if fw_prefix.lower() in c.lower() and rid not in compliance_hits[fw]:
                    compliance_hits[fw].append(rid)

    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "target": str(target),
        "pillars": {
            "databricks_unity_catalog": len(dbuc_findings),
            "gitlab_ci_runner": len(glci_findings),
            "argocd_gitops": len(argo_findings),
        },
        "summary": {
            "total_findings": len(all_findings),
            "severity_counts": severity_counts,
            "active_kill_chains": len(kill_chains),
        },
        "compliance_mapping": compliance_hits,
        "kill_chains": [kc.to_dict() for kc in kill_chains],
        "findings": all_findings,
    }


def _build_sarif_rules() -> list[dict[str, Any]]:
    """Build OASIS SARIF 2.1.0 reportingDescriptor entries for all 45 rules + 6 kill-chains."""
    sarif_rules: list[dict[str, Any]] = []
    for registry in (dbuc_auditor.RULES, glci_auditor.RULES, argo_auditor.RULES):
        for rule_id, meta in registry.items():
            sarif_rules.append(
                {
                    "id": rule_id,
                    "name": rule_id.replace("-", "_"),
                    "shortDescription": {"text": meta.title},
                    "fullDescription": {"text": f"{meta.title}. Remediation: {meta.remediation}"},
                    "defaultConfiguration": {"level": SARIF_LEVEL_MAP[meta.severity]},
                    "properties": {
                        "severity": meta.severity,
                        "cwe": meta.cwe,
                        "compliance": list(meta.compliance),
                        "tags": ["security", meta.cwe, *meta.compliance],
                    },
                }
            )
    for kc in KILL_CHAINS:
        sarif_rules.append(
            {
                "id": kc.chain_id,
                "name": kc.chain_id.replace("-", "_"),
                "shortDescription": {"text": f"[Cross-Plane Kill-Chain] {kc.title}"},
                "fullDescription": {"text": f"{kc.attack_path} Remediation: {kc.remediation}"},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP[kc.severity]},
                "properties": {
                    "severity": kc.severity,
                    "kill_chain": True,
                    "compliance": list(kc.compliance),
                    "tags": ["security", "kill-chain", *kc.compliance],
                },
            }
        )
    return sarif_rules


def generate_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """Generate a compliant OASIS SARIF 2.1.0 document from the unified scan report."""
    results: list[dict[str, Any]] = []

    for f in report["findings"]:
        results.append(
            {
                "ruleId": f["rule_id"],
                "level": SARIF_LEVEL_MAP.get(f["severity"], "warning"),
                "message": {
                    "text": (
                        f"[{f['severity']}] {f['title']} | Resource: {f['resource']} | "
                        f"Evidence: {f['evidence']} | Remediation: {f['remediation']}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["file_path"]},
                            "region": {"startLine": max(1, int(f.get("line", 1)))},
                        }
                    }
                ],
                "properties": {
                    "pillar": f["pillar"],
                    "severity": f["severity"],
                    "cwe": f["cwe"],
                    "compliance": f.get("compliance", []),
                },
            }
        )

    for kc in report["kill_chains"]:
        results.append(
            {
                "ruleId": kc["chain_id"],
                "level": SARIF_LEVEL_MAP.get(kc["severity"], "error"),
                "message": {
                    "text": (
                        f"[{kc['severity']} KILL-CHAIN] {kc['title']} | "
                        f"Triggered: {kc['matched_primary']} + {kc['matched_secondary']} | "
                        f"Attack Path: {kc['attack_path']} | Remediation: {kc['remediation']}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": report["target"]},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "pillar": "cross_plane_kill_chain",
                    "severity": kc["severity"],
                    "matched_primary": kc["matched_primary"],
                    "matched_secondary": kc["matched_secondary"],
                    "compliance": kc.get("compliance", []),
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
                        "informationUri": "https://docs.databricks.com/en/data-governance/unity-catalog/",
                        "rules": _build_sarif_rules(),
                    }
                },
                "results": results,
                "properties": {
                    "pillars": report["pillars"],
                    "summary": report["summary"],
                    "compliance_mapping": report["compliance_mapping"],
                    "product_alignment": ["LS-116", "LS-117", "LS-115", "tool_245", "tool_246"],
                },
            }
        ],
    }


def evaluate_gate(report: dict[str, Any], fail_on: str = "HIGH") -> int:
    """Return exit code 2 (FAIL-CLOSED) if any finding >= fail_on or any kill-chain is active."""
    if report["summary"]["active_kill_chains"] > 0:
        return 2
    threshold = SEVERITY_ORDER[fail_on]
    for f in report["findings"]:
        if SEVERITY_ORDER.get(f["severity"], 0) >= threshold:
            return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Unified Databricks Unity Catalog, GitLab CI & ArgoCD SARIF 2.1.0 Gate"
    )
    parser.add_argument("--target", required=True, help="Repository directory or file to scan")
    parser.add_argument("--sarif", dest="sarif_out", help="Output path for OASIS SARIF 2.1.0 report")
    parser.add_argument("--json", dest="json_out", help="Output path for unified JSON report")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        help="Minimum severity to fail closed with exit code 2 (default: HIGH)",
    )
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"ERROR: Target path does not exist: {target}", file=sys.stderr)
        return 2

    report = scan_target(target)
    sarif_doc = generate_sarif(report)

    if args.sarif_out:
        Path(args.sarif_out).write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    if not args.sarif_out and not args.json_out:
        print(json.dumps(report, indent=2))

    return evaluate_gate(report, fail_on=args.fail_on)


if __name__ == "__main__":
    sys.exit(main())
