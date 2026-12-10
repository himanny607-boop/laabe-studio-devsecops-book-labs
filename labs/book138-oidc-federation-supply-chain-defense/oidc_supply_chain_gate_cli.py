#!/usr/bin/env python3
"""Unified Zero-Dependency OIDC Federation & Supply-Chain Defense Gate CLI.

Correlates findings across OIDC trust policies (OIDC-001..020), lockfile
typosquatting & integrity (LOCK-001..020), and SLSA/Sigstore provenance
(SLSA-001..015) with 5 cross-layer exploit chain rules (SCCROSS-001..005),
OASIS SARIF 2.1.0 output, and deterministic CI exit codes (0 / 1 / 2).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional, Sequence

from oidc_trust_auditor import audit_oidc_json_text
from lockfile_typosquat_auditor import audit_npm_lockfile, audit_python_requirements
from provenance_slsa_auditor import audit_slsa_provenance, audit_sbom_and_containers


SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


@dataclass(frozen=True)
class UnifiedFinding:
    rule_id: str
    severity: str
    category: str
    title: str
    detail: str
    remediation: str
    file_path: str
    location: str
    cwe: str = "CWE-829"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def correlate_cross_layer(findings: Sequence[UnifiedFinding]) -> List[UnifiedFinding]:
    """Detect compound OIDC + Lockfile + Provenance kill chains (SCCROSS-001..005)."""
    ids = {f.rule_id for f in findings}
    cross: List[UnifiedFinding] = []

    # SCCROSS-001: PR/Wildcard OIDC Trust + Malicious Install Hook / Typosquat
    if ids.intersection({"OIDC-005", "OIDC-006", "OIDC-007", "OIDC-008"}) and ids.intersection({"LOCK-004", "LOCK-012", "LOCK-016"}):
        cross.append(UnifiedFinding(
            rule_id="SCCROSS-001",
            severity="CRITICAL",
            category="cross-layer-chain",
            title="Compound CI-to-Cloud OIDC Token Theft via Compromised Dependency",
            detail="Permissive OIDC trust subject (PR/wildcard) combined with typosquat or install lifecycle hook enables immediate cloud role takeover during CI install.",
            remediation="Scope OIDC trust strictly to protected release environments and enforce --ignore-scripts + lockfile hash pinning.",
            file_path="<cross-layer>",
            location="OIDC+LOCK",
            cwe="CWE-285",
        ))

    # SCCROSS-002: Dependency Confusion + Unsigned / Untrusted SLSA Builder
    if ids.intersection({"LOCK-006", "LOCK-013", "LOCK-019"}) and ids.intersection({"SLSA-001", "SLSA-006", "SLSA-008"}):
        cross.append(UnifiedFinding(
            rule_id="SCCROSS-002",
            severity="CRITICAL",
            category="cross-layer-chain",
            title="Unverified Artifact Promotion from Dependency-Confusion Poisoned Build",
            detail="Dependency confusion exposure paired with missing DSSE signature or untrusted SLSA builder permits poisoned packages to ship to production undetected.",
            remediation="Eliminate --extra-index-url / unscoped private packages and enforce signed SLSA L3 provenance verification at deploy time.",
            file_path="<cross-layer>",
            location="LOCK+SLSA",
            cwe="CWE-494",
        ))

    # SCCROSS-003: JWT/JWKS Verifier Weakness + Cleartext Transport
    if ids.intersection({"OIDC-017", "OIDC-018"}) and ids.intersection({"OIDC-003", "LOCK-009", "LOCK-014"}):
        cross.append(UnifiedFinding(
            rule_id="SCCROSS-003",
            severity="CRITICAL",
            category="cross-layer-chain",
            title="MITM Identity Forgery & Cleartext Supply-Chain Downgrade",
            detail="Disabled JWT/JWKS validation paired with HTTP transport or --trusted-host enables active network attackers to forge identities and inject packages.",
            remediation="Enforce HTTPS-only issuers/registries, pinned JWKS URIs, and strict asymmetric JWT verification.",
            file_path="<cross-layer>",
            location="OIDC+TRANSPORT",
            cwe="CWE-345",
        ))

    # SCCROSS-004: Missing Integrity Hashes + Mutable Container Tags + Incomplete SBOM
    if ids.intersection({"LOCK-007", "LOCK-018"}) and ids.intersection({"SLSA-014", "SLSA-015"}):
        cross.append(UnifiedFinding(
            rule_id="SCCROSS-004",
            severity="HIGH",
            category="cross-layer-chain",
            title="Zero-Digest Artifact Drift Across Lockfiles, SBOM, and Base Images",
            detail="Absent lockfile digests combined with mutable container tags or unhashed SBOM components create an end-to-end non-reproducible build graph.",
            remediation="Enforce SHA-256/SHA-512 pinning across lockfiles, CycloneDX SBOMs, and container @sha256 digests.",
            file_path="<cross-layer>",
            location="LOCK+SBOM",
            cwe="CWE-354",
        ))

    # SCCROSS-005: Cross-Cloud Unfiltered WIF/FIC + Missing Sigstore Rekor Proof
    if ids.intersection({"OIDC-013", "OIDC-015"}) and ids.intersection({"SLSA-010", "SLSA-011"}):
        cross.append(UnifiedFinding(
            rule_id="SCCROSS-005",
            severity="HIGH",
            category="cross-layer-chain",
            title="Unbounded Multi-Cloud Federation Without Transparency Log Audit Trail",
            detail="Unfiltered GCP WIF or Azure FIC trust paired with missing Fulcio/Rekor verification removes both preventive and detective identity controls.",
            remediation="Add strict CEL/subject filters on cloud federation and require Rekor transparency-log inclusion proofs.",
            file_path="<cross-layer>",
            location="WIF+SIGSTORE",
            cwe="CWE-778",
        ))

    return cross


def build_sarif_report(findings: Sequence[UnifiedFinding], tool_version: str = "1.0.0") -> Dict[str, Any]:
    """Export findings as a strictly valid OASIS SARIF 2.1.0 JSON object."""
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in findings:
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.remediation},
                "defaultConfiguration": {"level": SARIF_LEVEL.get(f.severity, "warning")},
                "properties": {
                    "category": f.category,
                    "severity": f.severity,
                    "cwe": f.cwe,
                },
            }
        results.append({
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f"{f.detail} Remediation: {f.remediation}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file_path},
                    "region": {"snippet": {"text": f.location}},
                }
            }],
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Laabe-OIDC-SupplyChain-Gate",
                    "version": tool_version,
                    "informationUri": "https://laabe-studio.pages.dev/tools/",
                    "rules": list(rules_map.values()),
                }
            },
            "results": results,
        }],
    }


def evaluate_bundle(
    oidc_files: Sequence[str] = (),
    npm_lockfiles: Sequence[str] = (),
    requirements_files: Sequence[str] = (),
    provenance_files: Sequence[str] = (),
    sbom_files: Sequence[str] = (),
    expected_repo_prefix: Optional[str] = None,
) -> List[UnifiedFinding]:
    """Run all three auditors plus cross-layer correlation over provided files."""
    all_findings: List[UnifiedFinding] = []

    for path in oidc_files:
        with open(path, "r", encoding="utf-8") as fh:
            for item in audit_oidc_json_text(fh.read(), file_path=path):
                all_findings.append(UnifiedFinding(**item.to_dict()))

    for path in npm_lockfiles:
        with open(path, "r", encoding="utf-8") as fh:
            for item in audit_npm_lockfile(fh.read(), file_path=path):
                d = item.to_dict()
                loc = d.pop("package")
                all_findings.append(UnifiedFinding(location=loc, **d))

    for path in requirements_files:
        with open(path, "r", encoding="utf-8") as fh:
            for item in audit_python_requirements(fh.read(), file_path=path):
                d = item.to_dict()
                loc = d.pop("package")
                all_findings.append(UnifiedFinding(location=loc, **d))

    for path in provenance_files:
        with open(path, "r", encoding="utf-8") as fh:
            for item in audit_slsa_provenance(fh.read(), file_path=path, expected_repo_prefix=expected_repo_prefix):
                all_findings.append(UnifiedFinding(**item.to_dict()))

    for path in sbom_files:
        with open(path, "r", encoding="utf-8") as fh:
            for item in audit_sbom_and_containers(fh.read(), file_path=path):
                all_findings.append(UnifiedFinding(**item.to_dict()))

    all_findings.extend(correlate_cross_layer(all_findings))
    all_findings.sort(key=lambda x: (-SEVERITY_ORDER.get(x.severity, 0), x.rule_id, x.file_path))
    return all_findings


def compute_exit_code(findings: Sequence[UnifiedFinding], fail_on: str = "HIGH") -> int:
    """Return 0 if clean below threshold, 1 if findings violate fail_on threshold."""
    cutoff = SEVERITY_ORDER.get(fail_on.upper(), 3)
    for f in findings:
        if SEVERITY_ORDER.get(f.severity, 0) >= cutoff:
            return 1
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="oidc_supply_chain_gate_cli",
        description="Zero-dependency OIDC Federation & Software Supply-Chain CI Gate (Book138 / LS-67 / LS-69).",
    )
    parser.add_argument("--oidc", action="append", default=[], help="OIDC trust/WIF/FIC/JWT JSON file")
    parser.add_argument("--npm-lock", action="append", default=[], help="npm package-lock.json file")
    parser.add_argument("--requirements", action="append", default=[], help="Python requirements.txt file")
    parser.add_argument("--provenance", action="append", default=[], help="SLSA v1.0 / DSSE provenance JSON file")
    parser.add_argument("--sbom", action="append", default=[], help="CycloneDX SBOM / image manifest JSON file")
    parser.add_argument("--expected-repo", default=None, help="Expected source repository URL prefix")
    parser.add_argument("--fail-on", default="HIGH", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"])
    parser.add_argument("--format", default="json", choices=["json", "sarif", "markdown"])
    parser.add_argument("--out", default=None, help="Optional output file path")
    args = parser.parse_args(argv)

    if not any([args.oidc, args.npm_lock, args.requirements, args.provenance, args.sbom]):
        sys.stderr.write("ERROR: Provide at least one input artifact (--oidc, --npm-lock, --requirements, --provenance, --sbom).\n")
        return 2

    try:
        findings = evaluate_bundle(
            oidc_files=args.oidc,
            npm_lockfiles=args.npm_lock,
            requirements_files=args.requirements,
            provenance_files=args.provenance,
            sbom_files=args.sbom,
            expected_repo_prefix=args.expected_repo,
        )
    except Exception as exc:
        sys.stderr.write(f"RUNTIME_ERROR: {exc}\n")
        return 2

    if args.format == "sarif":
        rendered = json.dumps(build_sarif_report(findings), indent=2)
    elif args.format == "markdown":
        lines = ["# OIDC Federation & Supply-Chain Gate Report", "", f"Total Findings: **{len(findings)}**", ""]
        lines.append("| Rule | Severity | Location | Title |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for f in findings:
            lines.append(f"| `{f.rule_id}` | **{f.severity}** | `{f.location}` | {f.title} |")
        rendered = "\n".join(lines) + "\n"
    else:
        rendered = json.dumps({"count": len(findings), "findings": [f.to_dict() for f in findings]}, indent=2)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(rendered)
    else:
        sys.stdout.write(rendered + "\n")

    return compute_exit_code(findings, fail_on=args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
