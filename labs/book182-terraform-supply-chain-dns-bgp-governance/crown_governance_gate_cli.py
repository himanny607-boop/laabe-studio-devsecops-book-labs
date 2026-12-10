#!/usr/bin/env python3
"""Unified Crown Governance Gate CLI — Book182 Flagship 65-Rule Engine.

Integrates:
- Pillar 1: Terraform Supply Chain & Remote Backend (TFSC-001..TFSC-020) — LS-101 / tool_205
- Pillar 2: Zero-Trust DNS, Email & BGP RPKI Routing (ZDNS-001..ZDNS-020) — LS-102 / tool_206
- Pillar 3: Enterprise 200-Seat DevSecOps Governance (EGOV-001..EGOV-020) — LS-100 / tool_207
- Cross-Pillar Risk Correlation Engine (TDE-X01..TDE-X05)
- Deterministic SHA-256 Evidence Digests & OASIS SARIF 2.1.0 / JSON / Markdown outputs

Zero third-party dependencies — Python 3.11+ standard library only.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

from enterprise_governance_auditor import (
    EGOV_RULES,
    audit_enterprise_governance,
    build_hardened_governance_sample,
    build_vulnerable_governance_sample,
)
from terraform_supply_chain_auditor import (
    TFSC_RULES,
    audit_terraform_supply_chain,
    build_hardened_terraform_sample,
    build_vulnerable_terraform_sample,
)
from zerotrust_dns_bgp_auditor import (
    ZDNS_RULES,
    audit_zerotrust_dns_bgp,
    build_hardened_dns_bgp_sample,
    build_vulnerable_dns_bgp_sample,
)

TOOL_NAME = "CrownGovernanceGateCLI"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}
SARIF_LEVEL_MAP = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


@dataclass(frozen=True)
class CorrelationRuleSpec:
    chain_id: str
    title: str
    severity: str
    left_rules: tuple[str, ...]
    right_rules: tuple[str, ...]
    description: str
    remediation: str


@dataclass
class CorrelatedFinding:
    rule_id: str
    pillar: str
    title: str
    severity: str
    category: str
    resource: str
    message: str
    evidence: str
    remediation: str
    file_path: str
    line: int = 1
    references: list[str] = field(default_factory=list)
    left_triggers: list[str] = field(default_factory=list)
    right_triggers: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


CORRELATION_SPECS: tuple[CorrelationRuleSpec, ...] = (
    CorrelationRuleSpec(
        chain_id="TDE-X01",
        title="Terraform Supply-Chain Compromise Amplified by Weak Enterprise Governance & Static CI Secrets",
        severity="CRITICAL",
        left_rules=("TFSC-002", "TFSC-003", "TFSC-005", "TFSC-008", "TFSC-010", "TFSC-011"),
        right_rules=("EGOV-004", "EGOV-006", "EGOV-007", "EGOV-008", "EGOV-011"),
        description=(
            "An unpinned Terraform provider/module, unencrypted/public remote state, or shell provisioner "
            "co-occurs with missing Separation of Duties, unsigned commits, bypassed CODEOWNERS, stale waivers, "
            "or static CI secrets—allowing silent infrastructure state and cloud account takeover."
        ),
        remediation=(
            "Pin providers/modules with verified .terraform.lock.hcl hashes, enforce KMS-encrypted locked backends, "
            "require signed commits + CODEOWNERS + OIDC CI federation, and expire legacy waivers."
        ),
    ),
    CorrelationRuleSpec(
        chain_id="TDE-X02",
        title="IaC State & Drift Exposure Coupled With Unprotected DNS/CAA Enabling Subdomain & Certificate Hijack",
        severity="CRITICAL",
        left_rules=("TFSC-005", "TFSC-010", "TFSC-012", "TFSC-018"),
        right_rules=("ZDNS-001", "ZDNS-008", "ZDNS-010", "ZDNS-011"),
        description=(
            "Exposed Terraform state, hardcoded secrets, or disabled drift checks coincide with missing DNSSEC, "
            "missing CAA controls, dangling CNAME/NS records, or open AXFR—creating a direct subdomain and TLS certificate hijack path."
        ),
        remediation=(
            "Lock down state buckets and rotate leaked credentials, enable daily IaC drift detection, remove dangling DNS records, "
            "and enforce DNSSEC + CAA + TSIG-restricted zone transfers."
        ),
    ),
    CorrelationRuleSpec(
        chain_id="TDE-X03",
        title="Edge BGP/RPKI & Email Spoofing Exposure Without Hardware MFA, Immutable Audit Logs, or Blocking SARIF Gates",
        severity="CRITICAL",
        left_rules=("ZDNS-001", "ZDNS-004", "ZDNS-013", "ZDNS-015", "ZDNS-017"),
        right_rules=("EGOV-003", "EGOV-009", "EGOV-012", "EGOV-015"),
        description=(
            "Missing RPKI ROAs, unenforced ROV drop policies, unauthenticated eBGP peers, or permissive DMARC (p=none) "
            "co-occur with missing admin hardware MFA, mutable short-term audit logs, or unmonitored break-glass access—leaving edge hijack and spoofing undetected."
        ),
        remediation=(
            "Publish minimal-length RPKI ROAs, enable ROV DROP and TCP-AO on eBGP peers, enforce DMARC p=reject, "
            "mandate FIDO2 MFA, and stream WORM audit trails with blocking SARIF gates."
        ),
    ),
    CorrelationRuleSpec(
        chain_id="TDE-X04",
        title="Unverified Terraform Provisioners & Unpinned CI Runners Bypassing Edge Routing & Token Guardrails",
        severity="HIGH",
        left_rules=("TFSC-003", "TFSC-011", "TFSC-015", "TFSC-020"),
        right_rules=("ZDNS-014", "ZDNS-019", "ZDNS-020", "EGOV-010", "EGOV-019"),
        description=(
            "Unverified provider lockfiles, shell provisioners, static credentials, or missing plan gates intersect with "
            "persistent CI runners, over-privileged automation tokens, or missing BGP max-prefix/telemetry guardrails."
        ),
        remediation=(
            "Eliminate local-exec provisioners, enforce terraform plan JSON gates on ephemeral SHA-pinned runners, "
            "scope bot tokens to <=90d PR-only GitHub Apps, and tighten ROA maxLength + BGP telemetry."
        ),
    ),
    CorrelationRuleSpec(
        chain_id="TDE-X05",
        title="Multi-Org Seat/Waiver Governance Blindspot Across Shadow Repositories, Local State, and DNS/IRR Hygiene",
        severity="HIGH",
        left_rules=("EGOV-001", "EGOV-002", "EGOV-008", "EGOV-013", "EGOV-016"),
        right_rules=("TFSC-007", "TFSC-014", "TFSC-017", "ZDNS-003", "ZDNS-012", "ZDNS-016"),
        description=(
            "Enterprise seat overflow, missing SCIM offboarding, expired waivers, shadow repos, or stale accounts coincide with "
            "local/committed Terraform state, cross-environment state coupling, single-provider DNS, or missing AS0 ROA/IRR filters."
        ),
        remediation=(
            "Enforce 200-seat SCIM reconciliation and org rulesets across every repo, purge committed tfstate files, "
            "enable multi-provider DNS + registry lock, and publish AS0 ROAs for unannounced IP blocks."
        ),
    ),
)


def evaluate_cross_pillar_correlations(all_findings: list[dict[str, Any]]) -> list[CorrelatedFinding]:
    """Synthesize cross-pillar compound attack chains (TDE-X01..TDE-X05)."""
    triggered_ids = {str(f["rule_id"]) for f in all_findings}
    correlated: list[CorrelatedFinding] = []
    for spec in CORRELATION_SPECS:
        left_hits = sorted(r for r in spec.left_rules if r in triggered_ids)
        right_hits = sorted(r for r in spec.right_rules if r in triggered_ids)
        if left_hits and right_hits:
            correlated.append(
                CorrelatedFinding(
                    rule_id=spec.chain_id,
                    pillar="cross_pillar_correlation",
                    title=spec.title,
                    severity=spec.severity,
                    category="Compound Attack-Chain Risk",
                    resource=f"correlation.{spec.chain_id}",
                    message=spec.description,
                    evidence=f"left_triggers={left_hits}; right_triggers={right_hits}",
                    remediation=spec.remediation,
                    file_path="governance/crown_bundle.json",
                    line=1,
                    references=["LS-100", "LS-101", "LS-102", *left_hits, *right_hits],
                    left_triggers=left_hits,
                    right_triggers=right_hits,
                )
            )
    return correlated


def run_unified_audit(bundle: dict[str, Any], reference_date: str = "2026-12-10") -> dict[str, Any]:
    """Run all 65 rules (20 TFSC + 20 ZDNS + 20 EGOV + 5 TDE-X) deterministically."""
    tf_report = audit_terraform_supply_chain(bundle.get("terraform", {}))
    dns_bgp_report = audit_zerotrust_dns_bgp(bundle.get("network", bundle))
    gov_report = audit_enterprise_governance(bundle.get("governance", {}), reference_date=reference_date)

    pillar_findings = (
        tf_report["findings"]
        + dns_bgp_report["findings"]
        + gov_report["findings"]
    )
    correlated = evaluate_cross_pillar_correlations(pillar_findings)
    correlated_dicts = [c.to_dict() for c in correlated]

    all_findings = pillar_findings + correlated_dicts
    all_findings.sort(
        key=lambda f: (-SEVERITY_RANK.get(str(f["severity"]), 0), str(f["rule_id"]), str(f["resource"]))
    )

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in all_findings:
        sev = str(f["severity"]).upper()
        if sev in severity_counts:
            severity_counts[sev] += 1

    base_avg = round((tf_report["score"] + dns_bgp_report["score"] + gov_report["score"]) / 3)
    correlation_penalty = sum(10 if c.severity == "CRITICAL" else 5 for c in correlated)
    crown_score = max(0, base_avg - correlation_penalty)

    canonical_payload = {
        "pillars": {
            "terraform_supply_chain": tf_report["evidence_digest"],
            "zerotrust_dns_bgp": dns_bgp_report["evidence_digest"],
            "enterprise_governance": gov_report["evidence_digest"],
        },
        "correlated_chains": [c.rule_id for c in correlated],
        "severity_counts": severity_counts,
        "crown_score": crown_score,
    }
    evidence_digest = hashlib.sha256(
        json.dumps(canonical_payload, sort_keys=True).encode("utf-8")
    ).hexdigest()

    return {
        "schema_version": "book182.crown.v1",
        "tool": TOOL_NAME,
        "tool_version": TOOL_VERSION,
        "reference_date": reference_date,
        "ecosystem": {
            "pillar_1": "LS-101 (TerraformModuleRegistryGuard Pro) / tool_205",
            "pillar_2": "LS-102 (ZeroTrustDNSBGPGuard Pro) / tool_206",
            "pillar_3": "LS-100 ($699 100th Centennial 200-Seat Crown Suite) / tool_207",
        },
        "summary": {
            "total_rules_evaluated": 65,
            "total_findings": len(all_findings),
            "correlated_chains_triggered": len(correlated),
            "severity_counts": severity_counts,
            "pillar_scores": {
                "terraform_supply_chain": tf_report["score"],
                "zerotrust_dns_bgp": dns_bgp_report["score"],
                "enterprise_governance": gov_report["score"],
            },
            "crown_governance_score": crown_score,
            "evidence_digest_sha256": evidence_digest,
        },
        "pillars": {
            "terraform_supply_chain": tf_report,
            "zerotrust_dns_bgp": dns_bgp_report,
            "enterprise_governance": gov_report,
        },
        "correlated_findings": correlated_dicts,
        "findings": all_findings,
    }


def build_sarif_report(report: dict[str, Any]) -> dict[str, Any]:
    """Emit a strictly compliant OASIS SARIF 2.1.0 document from a unified audit report."""
    rules_catalog: list[dict[str, Any]] = []

    for rule_id, spec in sorted(TFSC_RULES.items()):
        rules_catalog.append(
            {
                "id": rule_id,
                "name": spec.title,
                "shortDescription": {"text": spec.title},
                "fullDescription": {"text": spec.description},
                "help": {"text": spec.remediation},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(spec.severity, "warning")},
                "properties": {"pillar": "terraform_supply_chain", "severity": spec.severity, "tags": list(spec.references)},
            }
        )
    for rule_id, spec in sorted(ZDNS_RULES.items()):
        rules_catalog.append(
            {
                "id": rule_id,
                "name": spec.title,
                "shortDescription": {"text": spec.title},
                "fullDescription": {"text": spec.description},
                "help": {"text": spec.remediation},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(spec.severity, "warning")},
                "properties": {"pillar": "zerotrust_dns_bgp", "severity": spec.severity, "tags": list(spec.references)},
            }
        )
    for rule_id, spec in sorted(EGOV_RULES.items()):
        rules_catalog.append(
            {
                "id": rule_id,
                "name": spec.title,
                "shortDescription": {"text": spec.title},
                "fullDescription": {"text": spec.description},
                "help": {"text": spec.remediation},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(spec.severity, "warning")},
                "properties": {"pillar": "enterprise_governance", "severity": spec.severity, "tags": list(spec.frameworks)},
            }
        )
    for cspec in CORRELATION_SPECS:
        rules_catalog.append(
            {
                "id": cspec.chain_id,
                "name": cspec.title,
                "shortDescription": {"text": cspec.title},
                "fullDescription": {"text": cspec.description},
                "help": {"text": cspec.remediation},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(cspec.severity, "error")},
                "properties": {"pillar": "cross_pillar_correlation", "severity": cspec.severity, "tags": ["LS-100", "LS-101", "LS-102"]},
            }
        )

    sarif_results: list[dict[str, Any]] = []
    for f in report["findings"]:
        fp_src = f"{f['rule_id']}|{f['resource']}|{f['file_path']}|{f['line']}"
        fp_hash = hashlib.sha256(fp_src.encode("utf-8")).hexdigest()[:32]
        sarif_results.append(
            {
                "ruleId": f["rule_id"],
                "level": SARIF_LEVEL_MAP.get(str(f["severity"]), "warning"),
                "message": {"text": f"{f['message']} Evidence: {f['evidence']} Remediation: {f['remediation']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(f.get("file_path", "governance/crown_bundle.json"))},
                            "region": {"startLine": max(1, int(f.get("line", 1)))},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": fp_hash},
                "properties": {
                    "pillar": f["pillar"],
                    "severity": f["severity"],
                    "resource": f["resource"],
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://laabe-studio.pages.dev/tools/",
                        "rules": rules_catalog,
                    }
                },
                "automationDetails": {
                    "id": f"book182-crown-gate/{report['summary']['evidence_digest_sha256'][:16]}",
                },
                "results": sarif_results,
                "properties": {
                    "crownGovernanceScore": report["summary"]["crown_governance_score"],
                    "evidenceDigestSha256": report["summary"]["evidence_digest_sha256"],
                },
            }
        ],
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render an executive and engineering Markdown summary suitable for PR comments."""
    s = report["summary"]
    lines = [
        "# Book182 Crown Governance Gate Report",
        "",
        f"- **Crown Governance Score:** `{s['crown_governance_score']} / 100`",
        f"- **Rules Evaluated:** `{s['total_rules_evaluated']}` (60 single-pillar + 5 cross-pillar chains)",
        f"- **Total Findings:** `{s['total_findings']}` (Correlated Chains: `{s['correlated_chains_triggered']}`)",
        f"- **Severity Breakdown:** CRITICAL={s['severity_counts']['CRITICAL']}, HIGH={s['severity_counts']['HIGH']}, MEDIUM={s['severity_counts']['MEDIUM']}, LOW={s['severity_counts']['LOW']}",
        f"- **Evidence Digest (SHA-256):** `{s['evidence_digest_sha256']}`",
        "",
        "## Pillar Scores",
        "",
        "| Pillar | Companion Ecosystem | Score | Findings |",
        "| :--- | :--- | :---: | :---: |",
        f"| Terraform Supply Chain | LS-101 (`TerraformModuleRegistryGuard Pro`) / `tool_205` | {s['pillar_scores']['terraform_supply_chain']}/100 | {report['pillars']['terraform_supply_chain']['finding_count']} |",
        f"| Zero-Trust DNS & BGP RPKI | LS-102 (`ZeroTrustDNSBGPGuard Pro`) / `tool_206` | {s['pillar_scores']['zerotrust_dns_bgp']}/100 | {report['pillars']['zerotrust_dns_bgp']['finding_count']} |",
        f"| Enterprise 200-Seat Governance | LS-100 (Crown Suite `$699`) / `tool_207` | {s['pillar_scores']['enterprise_governance']}/100 | {report['pillars']['enterprise_governance']['finding_count']} |",
        "",
    ]
    if report["correlated_findings"]:
        lines.extend([
            "## Triggered Cross-Pillar Risk Chains (`TDE-X01`..`TDE-X05`)",
            "",
            "| Chain ID | Severity | Triggers | Title |",
            "| :--- | :---: | :--- | :--- |",
        ])
        for cf in report["correlated_findings"]:
            lines.append(
                f"| `{cf['rule_id']}` | **{cf['severity']}** | `{cf['evidence']}` | {cf['title']} |"
            )
        lines.append("")

    if report["findings"]:
        lines.extend([
            "## Detailed Findings",
            "",
            "| Rule ID | Severity | Pillar | Resource | Message |",
            "| :--- | :---: | :--- | :--- | :--- |",
        ])
        for f in report["findings"]:
            lines.append(
                f"| `{f['rule_id']}` | {f['severity']} | {f['pillar']} | `{f['resource']}` | {f['message']} |"
            )
    else:
        lines.append("**All 65 deterministic governance controls passed with zero findings.**")
    return "\n".join(lines) + "\n"


def should_fail_gate(report: dict[str, Any], fail_on: str) -> bool:
    """Return True if any finding meets or exceeds the configured fail_on threshold."""
    threshold = SEVERITY_RANK.get(fail_on.upper(), 0)
    if threshold == 0:
        return False
    return any(SEVERITY_RANK.get(str(f["severity"]).upper(), 0) >= threshold for f in report["findings"])


def build_demo_hardened_bundle() -> dict[str, Any]:
    """Return a complete three-pillar hardened reference bundle scoring 100/100."""
    return {
        "terraform": build_hardened_terraform_sample(),
        "network": build_hardened_dns_bgp_sample(),
        "governance": build_hardened_governance_sample(),
    }


def build_demo_vulnerable_bundle() -> dict[str, Any]:
    """Return a complete three-pillar vulnerable bundle triggering all 65 rules."""
    return {
        "terraform": build_vulnerable_terraform_sample(),
        "network": build_vulnerable_dns_bgp_sample(),
        "governance": build_vulnerable_governance_sample(),
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="crown_governance_gate_cli.py",
        description="Book182 Zero-Dependency 65-Rule Terraform, Zero-Trust DNS/BGP & Enterprise 200-Seat DevSecOps Gate",
    )
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--input", type=Path, help="Path to unified JSON posture bundle.")
    src.add_argument("--demo-hardened", action="store_true", help="Evaluate built-in hardened 3-pillar reference bundle.")
    src.add_argument("--demo-vulnerable", action="store_true", help="Evaluate built-in vulnerable 3-pillar demo bundle.")

    parser.add_argument("--format", choices=("json", "sarif", "markdown"), default="json", help="Output serialization format.")
    parser.add_argument("--output", type=Path, help="Optional output file path (defaults to stdout).")
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Minimum severity threshold that causes exit code 2 (default: high).",
    )
    parser.add_argument(
        "--reference-date",
        default="2026-12-10",
        help="ISO date (YYYY-MM-DD) for deterministic waiver expiry evaluation.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.demo_hardened:
            bundle = build_demo_hardened_bundle()
        elif args.demo_vulnerable:
            bundle = build_demo_vulnerable_bundle()
        else:
            bundle = json.loads(args.input.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: Failed to load input bundle: {exc}", file=sys.stderr)
        return 1

    report = run_unified_audit(bundle, reference_date=args.reference_date)

    if args.format == "sarif":
        rendered = json.dumps(build_sarif_report(report), indent=2, sort_keys=False) + "\n"
    elif args.format == "markdown":
        rendered = render_markdown_report(report)
    else:
        rendered = json.dumps(report, indent=2, sort_keys=False) + "\n"

    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    return 2 if should_fail_gate(report, args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
