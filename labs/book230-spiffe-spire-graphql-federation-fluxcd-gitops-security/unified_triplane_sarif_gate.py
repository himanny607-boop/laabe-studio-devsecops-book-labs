#!/usr/bin/env python3
"""Pillar IV: Unified Tri-Plane Kill-Chain Correlator & OASIS SARIF 2.1.0 CI/CD Gate.

Combines Pillar I (SPIFFE/SPIRE, SPF-001..015), Pillar II (GraphQL Federation &
Apollo Router, GQL-001..015), and Pillar III (FluxCD/Helm/Kustomize GitOps,
FLX-001..015) with 6 Cross-Plane Kill-Chain Correlators (TRI-KC01..TRI-KC06) for a
total of 51 deterministic OASIS SARIF 2.1.0 rule IDs.

Ecosystem Alignment:
  - LS-136: GraphQL Federation & Apollo Router Guard Pro (tool_302)
  - LS-137 ($129): SPIFFE/SPIRE Zero-Trust Workload Identity Guard Pro (tool_301)
  - LS-138: Helm, Kustomize & FluxCD GitOps Supply-Chain Guard Pro (tool_303)
  - LS-130 ($999): 1000th Empire 500-Seat Global Enterprise Sovereign DevSecOps Master Vault

Runtime purity: 100% Python 3 stdlib, safe for PYTHONDONTWRITEBYTECODE=1 python3 -B.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import sys
from typing import Any

import fluxcd_helm_kustomize_gitops_auditor as flux_auditor
import graphql_federation_apollo_auditor as gql_auditor
import spiffe_spire_identity_auditor as spf_auditor


TOOL_NAME = "TriPlaneZeroTrustSarifGate"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SARIF_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

ECOSYSTEM_METADATA: dict[str, Any] = {
    "book": "Book230_EN_SPIFFE_SPIRE_GraphQL_Federation_And_FluxCD_GitOps_Security_9_99USD",
    "products": {
        "LS-136": "GraphQL Federation & Apollo Router Guard Pro (Zero-Dep Schema, Subgraph AuthZ & Query-Plan Audit CLI)",
        "LS-137": "SPIFFE/SPIRE Zero-Trust Workload Identity & SVID Federation Guard Pro ($129)",
        "LS-138": "Helm, Kustomize & FluxCD GitOps Supply-Chain Guard Pro (Zero-Dep Reconciliation & OCI Cosign Audit CLI)",
        "LS-130": "1000th Empire 500-Seat Global Enterprise Sovereign DevSecOps Master Vault ($999)",
    },
    "free_evaluators": {
        "tool_301": "Free Browser-Native SPIFFE/SPIRE SVID & Trust-Domain Policy Evaluator",
        "tool_302": "Free Browser-Native GraphQL Federation & Apollo Router Supergraph Evaluator",
        "tool_303": "Free Browser-Native Helm/Kustomize/FluxCD GitOps Supply-Chain Evaluator",
    },
}


@dataclass(frozen=True)
class KillChainSpec:
    """Declarative cross-plane boolean kill-chain specification."""

    chain_id: str
    name: str
    severity: str
    cwe: str
    clauses: list[set[str]]
    description: str
    attack_path: str
    remediation: str
    frameworks: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class KillChainAlert:
    """Evaluated active cross-plane kill-chain alert."""

    chain_id: str
    name: str
    severity: str
    cwe: str
    triggered_rules: list[str]
    affected_files: list[str]
    attack_path: str
    remediation: str
    frameworks: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


KILL_CHAIN_SPECS: list[KillChainSpec] = [
    KillChainSpec(
        chain_id="TRI-KC01",
        name="GitOpsImpersonationToSpireIdentityTakeover",
        severity="CRITICAL",
        cwe="CWE-269",
        clauses=[
            {"FLX-001", "FLX-009", "FLX-012"},
            {"SPF-002", "SPF-008", "SPF-009"},
        ],
        description="Multi-tenant GitOps RBAC/impersonation gap chains with weak SPIRE workload selectors, admin entries, or hostPath socket mounts.",
        attack_path="Missing Flux serviceAccountName / crossNamespace ref / cluster-admin RBAC -> Rogue Workload Deployment -> SPIRE Socket/Selector Hijack -> Cluster-Wide SVID Minting",
        remediation="Enforce spec.serviceAccountName + --no-cross-namespace-refs=true (FLX-001/009) and bind workloads via SPIFFE CSI + digest selectors (SPF-002/009).",
        frameworks=["NIST SP 800-207", "SLSA v1.0", "CIS Kubernetes", "DORA Art.9"],
    ),
    KillChainSpec(
        chain_id="TRI-KC02",
        name="UnsignedGitOpsArtifactToSubgraphShadowing",
        severity="CRITICAL",
        cwe="CWE-345",
        clauses=[
            {"FLX-002", "FLX-003", "FLX-006"},
            {"GQL-004", "GQL-006", "GQL-011"},
        ],
        description="Unverified OCI/Git artifact or mutable tag deploys a compromised subgraph that exploits plaintext routing, missing Router mTLS, or @shareable/@override shadowing.",
        attack_path="Unsigned Flux OCIRepository / Mutable Tag -> Trojanized Subgraph Rollout -> Direct Subgraph Bypass or @shareable/@override Privilege Field Shadowing",
        remediation="Require Cosign spec.verify + @sha256 digest pinning (FLX-002/003) and lock subgraphs behind SPIFFE mTLS with authoritative field ownership (GQL-004/006/011).",
        frameworks=["SLSA v1.0", "OWASP API5", "OWASP API8", "DORA Art.9"],
    ),
    KillChainSpec(
        chain_id="TRI-KC03",
        name="ReplayedSvidToSupergraphEntitiesIdorExfiltration",
        severity="CRITICAL",
        cwe="CWE-639",
        clauses=[
            {"SPF-001", "SPF-003", "SPF-012"},
            {"GQL-005", "GQL-007", "GQL-008"},
        ],
        description="Excessive SVID TTL, static join_token, or missing JWT audience checks chain with blind header propagation and unguarded GraphQL _entities resolvers.",
        attack_path="Long-Lived SVID / Missing JWT aud Check -> Forged/Replayed Service Identity -> Blind Router Header Forwarding -> Cross-Tenant _entities IDOR Data Exfiltration",
        remediation="Cap X.509-SVID <= 1h and JWT-SVID <= 5m with strict aud validation (SPF-001/012) and enforce @authenticated + ownership checks in __resolveReference (GQL-005/007/008).",
        frameworks=["NIST SP 800-207", "OWASP API1", "OWASP API2", "SOC 2 CC6.1"],
    ),
    KillChainSpec(
        chain_id="TRI-KC04",
        name="TriPlaneCredentialAndPlaintextTransportCollapse",
        severity="CRITICAL",
        cwe="CWE-798",
        clauses=[
            {"FLX-008", "FLX-004"},
            {"SPF-006", "SPF-010"},
            {"GQL-008", "GQL-012", "GQL-004"},
        ],
        description="Plaintext GitOps secrets, unencrypted SPIRE datastore/federation, and exposed GraphQL credentials/PII create simultaneous total tri-plane compromise.",
        attack_path="Plaintext GitOps values.yaml Secrets -> Unencrypted SPIRE SQL/Bundle Interception -> Leaked GraphQL Authorization Headers & PII Fields Across Subgraphs",
        remediation="Encrypt secrets with SOPS/KMS (FLX-008), enforce TLS on SPIRE SQL/Federation (SPF-006/010), and strip sensitive headers and @inaccessible PII fields (GQL-008/012).",
        frameworks=["NIST SP 800-207", "SOC 2 CC6.7", "DORA Art.9", "OWASP API3"],
    ),
    KillChainSpec(
        chain_id="TRI-KC05",
        name="SupergraphReconDoSChainedWithWeakAttestation",
        severity="CRITICAL",
        cwe="CWE-770",
        clauses=[
            {"GQL-001", "GQL-002", "GQL-003", "GQL-013"},
            {"SPF-004", "SPF-007", "SPF-014"},
        ],
        description="Exposed GraphQL introspection and uncapped depth/alias/cycle amplification pair with weak k8s_psat attestation or wildcard trust-domain federation.",
        attack_path="Production Introspection + Query Complexity/Cycle Amplification -> Subgraph Topology Enumeration & Starvation -> Lateral Pivot Across Unscoped SPIFFE Federation",
        remediation="Disable introspection and enforce depth/alias/cost limits (GQL-001..003/013) while tightening k8s_psat and explicit federates_with lists (SPF-004/007/014).",
        frameworks=["OWASP API4", "OWASP API9", "NIST SP 800-207", "DORA Art.11"],
    ),
    KillChainSpec(
        chain_id="TRI-KC06",
        name="UnverifiedGitOpsAutomationToStealthSupergraphDrift",
        severity="HIGH",
        cwe="CWE-94",
        clauses=[
            {"FLX-005", "FLX-011", "FLX-014", "FLX-015"},
            {"GQL-009", "GQL-010", "GQL-014", "SPF-015"},
        ],
        description="Unsafe GitOps automation (exec plugins, unauthenticated webhook receiver, unsigned commits) pairs with disabled persisted queries and missing SPIRE audit logs.",
        attack_path="Unauthenticated Flux Webhook / Exec Plugin / Unsigned Automation -> Silent Config Drift -> Arbitrary GraphQL Queries & Suppressed SPIRE Audit Telemetry",
        remediation="Sign ImageUpdateAutomation commits, lock webhook Receivers, disable Kustomize exec plugins (FLX-011/014/015), enable PQ safelist and SPIRE audit logs (GQL-009/SPF-015).",
        frameworks=["SLSA v1.0", "SOC 2 CC7.2", "SOC 2 CC8.1", "DORA Art.10"],
    ),
]


def get_all_rule_definitions() -> list[dict[str, Any]]:
    """Return all 51 OASIS SARIF 2.1.0 rule definitions (45 single-plane + 6 kill-chains)."""
    rules: list[dict[str, Any]] = []
    for catalog in (spf_auditor.RULE_CATALOG, gql_auditor.RULE_CATALOG, flux_auditor.RULE_CATALOG):
        for rule_id in sorted(catalog.keys()):
            meta = catalog[rule_id]
            rules.append(
                {
                    "id": meta["rule_id"],
                    "name": meta["name"],
                    "shortDescription": {"text": meta["short_description"]},
                    "fullDescription": {"text": f"{meta['short_description']} Remediation: {meta['remediation']}"},
                    "defaultConfiguration": {"level": SARIF_LEVEL_MAP[meta["severity"]]},
                    "properties": {
                        "severity": meta["severity"],
                        "cwe": meta["cwe"],
                        "frameworks": meta["frameworks"],
                    },
                }
            )
    for kc in KILL_CHAIN_SPECS:
        rules.append(
            {
                "id": kc.chain_id,
                "name": kc.name,
                "shortDescription": {"text": kc.description},
                "fullDescription": {"text": f"{kc.attack_path} Remediation: {kc.remediation}"},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP[kc.severity]},
                "properties": {
                    "severity": kc.severity,
                    "cwe": kc.cwe,
                    "frameworks": kc.frameworks,
                    "killChain": True,
                },
            }
        )
    return rules


def correlate_kill_chains(findings: list[dict[str, Any]]) -> list[KillChainAlert]:
    """Evaluate all 6 boolean cross-plane kill-chains against normalized single-plane findings."""
    by_rule: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        by_rule.setdefault(f["rule_id"], []).append(f)

    present_ids = set(by_rule.keys())
    alerts: list[KillChainAlert] = []

    for spec in KILL_CHAIN_SPECS:
        matched_clauses: list[set[str]] = []
        for clause in spec.clauses:
            hit = clause & present_ids
            if not hit:
                matched_clauses = []
                break
            matched_clauses.append(hit)

        if matched_clauses:
            triggered = sorted(set().union(*matched_clauses))
            files = sorted({f["file_path"] for rid in triggered for f in by_rule.get(rid, [])})
            alerts.append(
                KillChainAlert(
                    chain_id=spec.chain_id,
                    name=spec.name,
                    severity=spec.severity,
                    cwe=spec.cwe,
                    triggered_rules=triggered,
                    affected_files=files,
                    attack_path=spec.attack_path,
                    remediation=spec.remediation,
                    frameworks=list(spec.frameworks),
                )
            )
    return alerts


def run_unified_audit(target: str | Path) -> dict[str, Any]:
    """Run all three pillar auditors and cross-plane kill-chain correlation on target."""
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    spf_findings = [f.to_dict() for f in spf_auditor.audit_path(root)]
    gql_findings = [f.to_dict() for f in gql_auditor.audit_path(root)]
    flx_findings = [f.to_dict() for f in flux_auditor.audit_path(root)]

    all_findings = spf_findings + gql_findings + flx_findings
    kill_chains = correlate_kill_chains(all_findings)

    return {
        "target": str(root),
        "ecosystem": ECOSYSTEM_METADATA,
        "pillar_counts": {
            "spiffe_spire": len(spf_findings),
            "graphql_federation": len(gql_findings),
            "fluxcd_gitops": len(flx_findings),
        },
        "total_findings": len(all_findings),
        "active_kill_chains": len(kill_chains),
        "findings": all_findings,
        "kill_chains": [kc.to_dict() for kc in kill_chains],
    }


def build_sarif_report(audit_report: dict[str, Any]) -> dict[str, Any]:
    """Generate a compliant OASIS SARIF 2.1.0 document from unified audit output."""
    sarif_results: list[dict[str, Any]] = []

    for f in audit_report["findings"]:
        sarif_results.append(
            {
                "ruleId": f["rule_id"],
                "level": SARIF_LEVEL_MAP.get(f["severity"], "warning"),
                "message": {"text": f"{f['message']} Remediation: {f['remediation']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(f["file_path"])},
                            "region": {"startLine": max(1, int(f["line"]))},
                        }
                    }
                ],
                "properties": {
                    "pillar": f["pillar"],
                    "severity": f["severity"],
                    "cwe": f["cwe"],
                    "evidence": f.get("evidence", ""),
                    "frameworks": f.get("frameworks", []),
                },
            }
        )

    for kc in audit_report["kill_chains"]:
        primary_uri = kc["affected_files"][0] if kc["affected_files"] else str(audit_report["target"])
        sarif_results.append(
            {
                "ruleId": kc["chain_id"],
                "level": SARIF_LEVEL_MAP.get(kc["severity"], "error"),
                "message": {
                    "text": (
                        f"CROSS-PLANE KILL-CHAIN {kc['chain_id']} ({kc['name']}): "
                        f"{kc['attack_path']} | Triggered by: {', '.join(kc['triggered_rules'])}. "
                        f"Remediation: {kc['remediation']}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": primary_uri},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "killChain": True,
                    "severity": kc["severity"],
                    "cwe": kc["cwe"],
                    "triggeredRules": kc["triggered_rules"],
                    "affectedFiles": kc["affected_files"],
                    "frameworks": kc["frameworks"],
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://quantong.security/book230-triplane-zero-trust",
                        "rules": get_all_rule_definitions(),
                    }
                },
                "results": sarif_results,
                "properties": {
                    "ecosystem": ECOSYSTEM_METADATA,
                    "pillarCounts": audit_report["pillar_counts"],
                    "activeKillChains": audit_report["active_kill_chains"],
                },
            }
        ],
    }


def evaluate_gate(
    audit_report: dict[str, Any],
    fail_on: str = "HIGH",
    allow_kill_chains: bool = False,
) -> tuple[str, int, list[dict[str, Any]]]:
    """Fail-closed CI/CD gate evaluator returning (status, exit_code, blocking_findings)."""
    threshold = SEVERITY_RANK[fail_on]
    blocking = [f for f in audit_report["findings"] if SEVERITY_RANK[f["severity"]] >= threshold]
    kc_blocked = (not allow_kill_chains) and (audit_report["active_kill_chains"] > 0)
    if blocking or kc_blocked:
        return "BLOCKED", 2, blocking
    return "PASSED", 0, []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Unified Tri-Plane Zero-Trust SARIF 2.1.0 CI/CD Gate "
            "(51 Rules: SPF-001..015, GQL-001..015, FLX-001..015, TRI-KC01..06 | "
            "LS-136 / LS-137 ($129) / LS-138 / LS-130 ($999) / tool_301-303)"
        )
    )
    parser.add_argument("target", help="Repository directory or file to audit")
    parser.add_argument(
        "--fail-on",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default="HIGH",
        help="Minimum single-plane severity threshold to block CI (default: HIGH)",
    )
    parser.add_argument(
        "--allow-kill-chains",
        action="store_true",
        help="Do not automatically block on active TRI-KC01..06 kill-chains (not recommended)",
    )
    parser.add_argument("--sarif-out", help="Write OASIS SARIF 2.1.0 JSON report to this file path")
    parser.add_argument("--json", action="store_true", help="Print structured JSON summary to stdout")
    args = parser.parse_args(argv)

    try:
        report = run_unified_audit(args.target)
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    status, exit_code, blocking = evaluate_gate(
        report,
        fail_on=args.fail_on,
        allow_kill_chains=args.allow_kill_chains,
    )
    report["gate_status"] = status
    report["fail_on"] = args.fail_on
    report["blocking_findings"] = len(blocking)

    if args.sarif_out:
        sarif_doc = build_sarif_report(report)
        out_path = Path(args.sarif_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"Tri-Plane Audit Summary ({report['target']}): "
            f"SPF={report['pillar_counts']['spiffe_spire']}, "
            f"GQL={report['pillar_counts']['graphql_federation']}, "
            f"FLX={report['pillar_counts']['fluxcd_gitops']}, "
            f"KillChains={report['active_kill_chains']} -> {status}"
        )
        for kc in report["kill_chains"]:
            print(
                f"  [KILL-CHAIN {kc['severity']}] {kc['chain_id']} {kc['name']}: "
                f"{', '.join(kc['triggered_rules'])}"
            )

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
