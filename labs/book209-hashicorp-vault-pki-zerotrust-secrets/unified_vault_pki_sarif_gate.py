#!/usr/bin/env python3
"""
Unified HashiCorp Vault HCL, Dynamic PKI & Kubernetes Zero-Trust SARIF 2.1.0 Gate
=================================================================================
Orchestrates all three zero-dependency auditors of Book209_EN:
  - Pillar I:   vault_hcl_policy_auditor.py  (VHCL-001..015 | LS-122 ($129) / tool_262)
  - Pillar II:  vault_pki_chain_auditor.py   (VPKI-001..015 | LS-122 ($129) / tool_262)
  - Pillar III: vault_k8s_secrets_auditor.py (VK8S-001..015 | LS-122 ($129) / tool_262)

Correlates 6 Compound Cross-Plane Kill-Chains (VPZ-001 through VPZ-006), maps
findings across 6 enterprise compliance frameworks (NIST SP 800-207, SOC 2,
ISO 27001:2022, PCI-DSS 4.0, HIPAA, FedRAMP), emits OASIS SARIF 2.1.0 JSON,
and enforces fail-closed CI/CD merge-gate exit codes aligned with LS-122 ($129),
LS-115 ($799), and tool_262:
  - Exit 0: Clean pass
  - Exit 2: Fail-closed gate block (severity breach, active VPZ kill-chain, or bad target)

Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B unified_vault_pki_sarif_gate.py \
      --target ./vault_k8s_repo --sarif vault_pki_gate.sarif \
      --json vault_pki_gate.json --fail-on HIGH
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import vault_hcl_policy_auditor as hcl_auditor
import vault_k8s_secrets_auditor as k8s_auditor
import vault_pki_chain_auditor as pki_auditor

TOOL_NAME = "UnifiedVaultPKIZeroTrustSARIFGate"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
PRODUCT_ALIGNMENT = "LS-122 ($129) | LS-115 ($799) | tool_262"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SARIF_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

COMPLIANCE_FRAMEWORKS = (
    "NIST SP 800-207",
    "SOC 2",
    "ISO 27001:2022",
    "PCI-DSS 4.0",
    "HIPAA",
    "FedRAMP",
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


@dataclass
class CorrelatedKillChain:
    chain_id: str
    title: str
    severity: str
    triggered_primary: list[str]
    triggered_secondary: list[str]
    attack_path: str
    remediation: str
    compliance: list[str]
    affected_files: list[str] = field(default_factory=list)
    product_alignment: str = PRODUCT_ALIGNMENT

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


KILL_CHAINS: tuple[KillChainSpec, ...] = (
    KillChainSpec(
        chain_id="VPZ-001",
        title="Kubernetes Wildcard Auth Pivot -> Vault Wildcard HCL / Sudo Control-Plane Takeover",
        severity="CRITICAL",
        primary_rules=("VK8S-001", "VK8S-002"),
        secondary_rules=("VHCL-001", "VHCL-002", "VHCL-003", "VHCL-004"),
        attack_path=(
            "Any pod in an unbound namespace authenticates to Vault via wildcard Kubernetes auth "
            "(VK8S-001/002) and inherits wildcard HCL, sudo/root, or unpinned sys/*/auth/* policies "
            "(VHCL-001..004), achieving full Vault control-plane takeover."
        ),
        remediation=(
            "Pin bound_service_account_names and bound_service_account_namespaces to exact workloads, "
            "eliminate global wildcard HCL paths and sudo/root capabilities, and isolate sys/*/auth/*."
        ),
        compliance=("NIST SP 800-207", "SOC 2", "ISO 27001:2022", "PCI-DSS 4.0", "FedRAMP"),
    ),
    KillChainSpec(
        chain_id="VPZ-002",
        title="Unconstrained PKI Role (allow_any_name / Wildcard Domains) + Permissive PKI ACL -> Rogue X.509 mTLS Forgery",
        severity="CRITICAL",
        primary_rules=("VPKI-001", "VPKI-002", "VPKI-003"),
        secondary_rules=("VPKI-015", "VHCL-001", "VHCL-004", "VPKI-004"),
        attack_path=(
            "A caller with overly permissive PKI/Vault ACLs (VPKI-015/VHCL-001/004) abuses an online Root CA "
            "(VPKI-001), allow_any_name (VPKI-002), or unconstrained allowed_domains (VPKI-003) to mint "
            "long-lived X.509 certificates (VPKI-004) impersonating arbitrary internal services."
        ),
        remediation=(
            "Keep Root CA offline, disable allow_any_name, enforce narrow allowed_domains with leaf TTL <= 72h, "
            "and pin ACL policies strictly to pki_int/issue/<service-role>."
        ),
        compliance=("NIST SP 800-207", "SOC 2", "ISO 27001:2022", "PCI-DSS 4.0", "FedRAMP"),
    ),
    KillChainSpec(
        chain_id="VPZ-003",
        title="Static K8s Secret / Disk-Backed Agent Leak + Unbounded Token/AppRole TTL -> Persistent Offline Exfiltration",
        severity="CRITICAL",
        primary_rules=("VK8S-006", "VK8S-004", "VK8S-005"),
        secondary_rules=("VHCL-008", "VHCL-010", "VK8S-012", "VK8S-015"),
        attack_path=(
            "Secrets exposed via static K8s Secret YAML/env vars (VK8S-006), disk-backed Agent volumes (VK8S-004), "
            "or CSI secretObjects (VK8S-005) combine with multi-use AppRole SecretIDs (VHCL-008), excessive token TTLs "
            "(VHCL-010), over-scoped RBAC (VK8S-012), or non-revoking DB leases (VK8S-015) for persistent access."
        ),
        remediation=(
            "Eliminate static K8s Secrets and env-var dumps, enforce tmpfs memory mounts, cap token/dynamic TTLs <= 1h, "
            "and enforce single-use CIDR-bound AppRole SecretIDs with automated lease revocation."
        ),
        compliance=("NIST SP 800-207", "SOC 2", "ISO 27001:2022", "PCI-DSS 4.0", "HIPAA", "FedRAMP"),
    ),
    KillChainSpec(
        chain_id="VPZ-004",
        title="Flat K8s Pod Network / Privileged Pod + Weak Vault TLS / Exposed UI -> Lateral Interception & IMDS Pivot",
        severity="CRITICAL",
        primary_rules=("VK8S-011", "VK8S-010"),
        secondary_rules=("VHCL-012", "VK8S-014", "VK8S-003", "VK8S-009"),
        attack_path=(
            "A compromised pod lacking PodSecurity Restricted (VK8S-010) or egress/IMDS NetworkPolicy isolation "
            "(VK8S-011) intercepts downgraded/disabled Vault TLS (VHCL-012/VK8S-014), replays unpinned K8s JWTs "
            "(VK8S-003), or pivots via wildcard SPIFFE trust domains (VK8S-009)."
        ),
        remediation=(
            "Enforce PodSecurity Restricted, block 169.254.169.254/32 and isolate Vault TCP/8200 egress via NetworkPolicy, "
            "require TLS 1.3 on all Vault listeners, and pin Kubernetes audience and SPIFFE URI SANs."
        ),
        compliance=("NIST SP 800-207", "SOC 2", "ISO 27001:2022", "PCI-DSS 4.0", "HIPAA", "FedRAMP"),
    ),
    KillChainSpec(
        chain_id="VPZ-005",
        title="Exported CA Key / Missing Auto-Tidy / Disabled CRL + Long-Lived Leaf Certs -> Unrevocable PKI Compromise & Raft OOM",
        severity="HIGH",
        primary_rules=("VPKI-014", "VPKI-010", "VPKI-011"),
        secondary_rules=("VPKI-004", "VPKI-005", "VPKI-013", "VPKI-009"),
        attack_path=(
            "Exportable CA keys (VPKI-014) or broken CRL/OCSP/auto-tidy pipelines (VPKI-010/011) paired with "
            "long-lived or weak leaf certificates (VPKI-004/005), missing AIA URLs (VPKI-009), or unrotated "
            "Intermediate CAs (VPKI-013) prevent emergency revocation and risk Raft storage exhaustion."
        ),
        remediation=(
            "Use internal/KMS CA keys, enforce ECDSA P-256/P-384 or RSA >= 3072 with leaf TTL <= 72h, "
            "enable auto-tidy and Delta CRL/OCSP with valid AIA URLs, and stage cross-signed rotation."
        ),
        compliance=("SOC 2", "ISO 27001:2022", "PCI-DSS 4.0", "HIPAA", "FedRAMP"),
    ),
    KillChainSpec(
        chain_id="VPZ-006",
        title="Missing Dual Audit Sinks / Raw Secret Logging + Standing Root Token / Weak Cluster Config -> Blind Persistence",
        severity="HIGH",
        primary_rules=("VHCL-011", "VHCL-015"),
        secondary_rules=("VHCL-013", "VHCL-003", "VHCL-014", "VK8S-013"),
        attack_path=(
            "Missing redundant audit devices or plaintext log_raw (VHCL-011) combined with standing root tokens "
            "(VHCL-015), missing KMS Auto-Unseal/HA Raft (VHCL-013), exposed raw_storage_endpoint (VHCL-014), "
            "or unrevoked agent leases (VK8S-013) enables undetected control-plane tampering."
        ),
        remediation=(
            "Configure >= 2 independent audit sinks with log_raw=false, revoke all standing root tokens, "
            "deploy KMS/HSM Auto-Unseal with Raft HA, and disable raw_storage_endpoint."
        ),
        compliance=("NIST SP 800-207", "SOC 2", "ISO 27001:2022", "PCI-DSS 4.0", "HIPAA", "FedRAMP"),
    ),
)


def _all_rule_specs() -> dict[str, dict[str, Any]]:
    """Collect unified metadata for all 45 plane rules + 6 kill-chain correlators."""
    specs: dict[str, dict[str, Any]] = {}
    for mapping in (hcl_auditor.RULES, pki_auditor.RULES, k8s_auditor.RULES):
        for rid, spec in mapping.items():
            specs[rid] = {
                "id": spec.rule_id,
                "name": spec.title,
                "severity": spec.severity,
                "shortDescription": {"text": spec.title},
                "fullDescription": {"text": spec.description},
                "help": {"text": spec.remediation},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(spec.severity, "warning")},
                "properties": {
                    "category": spec.category,
                    "compliance": list(spec.compliance),
                    "product_alignment": spec.product_alignment,
                },
            }
    for kc in KILL_CHAINS:
        specs[kc.chain_id] = {
            "id": kc.chain_id,
            "name": kc.title,
            "severity": kc.severity,
            "shortDescription": {"text": kc.title},
            "fullDescription": {"text": kc.attack_path},
            "help": {"text": kc.remediation},
            "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(kc.severity, "error")},
            "properties": {
                "category": "CROSS_PLANE_KILL_CHAIN",
                "primary_rules": list(kc.primary_rules),
                "secondary_rules": list(kc.secondary_rules),
                "compliance": list(kc.compliance),
                "product_alignment": PRODUCT_ALIGNMENT,
            },
        }
    return specs


def correlate_kill_chains(findings: list[dict[str, Any]]) -> list[CorrelatedKillChain]:
    """Deterministically correlate cross-plane findings into active VPZ-001..006 chains."""
    by_rule: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        by_rule.setdefault(f["rule_id"], []).append(f)

    active_chains: list[CorrelatedKillChain] = []
    for spec in KILL_CHAINS:
        prim = [r for r in spec.primary_rules if r in by_rule]
        sec = [r for r in spec.secondary_rules if r in by_rule]
        if prim and sec:
            files = sorted({
                f["file_path"]
                for r in (prim + sec)
                for f in by_rule.get(r, [])
            })
            active_chains.append(
                CorrelatedKillChain(
                    chain_id=spec.chain_id,
                    title=spec.title,
                    severity=spec.severity,
                    triggered_primary=prim,
                    triggered_secondary=sec,
                    attack_path=spec.attack_path,
                    remediation=spec.remediation,
                    compliance=list(spec.compliance),
                    affected_files=files,
                )
            )
    return active_chains


def build_compliance_summary(
    findings: list[dict[str, Any]],
    kill_chains: list[CorrelatedKillChain],
) -> dict[str, dict[str, Any]]:
    """Map findings and kill-chains into 6-framework compliance readiness posture."""
    summary: dict[str, dict[str, Any]] = {}
    for fw in COMPLIANCE_FRAMEWORKS:
        matched_rules = sorted({
            f["rule_id"]
            for f in findings
            if any(fw.lower() in c.lower() for c in f.get("compliance", []))
        })
        matched_chains = sorted({
            kc.chain_id
            for kc in kill_chains
            if any(fw.lower() in c.lower() for c in kc.compliance)
        })
        summary[fw] = {
            "status": "PASS" if (not matched_rules and not matched_chains) else "FAIL",
            "violated_rules": matched_rules,
            "active_kill_chains": matched_chains,
            "violation_count": len(matched_rules) + len(matched_chains),
        }
    return summary


def build_sarif_report(
    findings: list[dict[str, Any]],
    kill_chains: list[CorrelatedKillChain],
) -> dict[str, Any]:
    """Emit a standards-compliant OASIS SARIF 2.1.0 JSON document."""
    rule_catalog = _all_rule_specs()
    sarif_rules = [
        {
            "id": meta["id"],
            "name": meta["name"],
            "shortDescription": meta["shortDescription"],
            "fullDescription": meta["fullDescription"],
            "help": meta["help"],
            "defaultConfiguration": meta["defaultConfiguration"],
            "properties": meta["properties"],
        }
        for _, meta in sorted(rule_catalog.items())
    ]

    results: list[dict[str, Any]] = []
    for f in findings:
        results.append(
            {
                "ruleId": f["rule_id"],
                "level": SARIF_LEVEL_MAP.get(f["severity"], "warning"),
                "message": {
                    "text": f"[{f['severity']}] {f['title']} ({f['resource']}): {f['evidence']}. Remediation: {f['remediation']}"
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
                    "severity": f["severity"],
                    "pillar": f["pillar"],
                    "resource": f["resource"],
                    "compliance": f.get("compliance", []),
                    "product_alignment": f.get("product_alignment", PRODUCT_ALIGNMENT),
                },
            }
        )

    for kc in kill_chains:
        primary_uri = kc.affected_files[0] if kc.affected_files else "cross-plane-correlation"
        results.append(
            {
                "ruleId": kc.chain_id,
                "level": SARIF_LEVEL_MAP.get(kc.severity, "error"),
                "message": {
                    "text": (
                        f"[KILL-CHAIN {kc.severity}] {kc.title} | Primary={kc.triggered_primary} + "
                        f"Secondary={kc.triggered_secondary}. {kc.attack_path} Remediation: {kc.remediation}"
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
                    "severity": kc.severity,
                    "pillar": "UNIFIED_CROSS_PLANE",
                    "triggered_primary": kc.triggered_primary,
                    "triggered_secondary": kc.triggered_secondary,
                    "affected_files": kc.affected_files,
                    "compliance": kc.compliance,
                    "product_alignment": PRODUCT_ALIGNMENT,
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
                        "informationUri": "https://developer.hashicorp.com/vault/docs",
                        "rules": sarif_rules,
                        "properties": {
                            "product_alignment": PRODUCT_ALIGNMENT,
                            "total_rules_registered": len(sarif_rules),
                        },
                    }
                },
                "results": results,
            }
        ],
    }


def run_unified_audit(target: Path) -> dict[str, Any]:
    """Execute all three plane auditors and cross-plane kill-chain correlation."""
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    f_hcl = [f.to_dict() for f in hcl_auditor.audit_target(target)]
    f_pki = [f.to_dict() for f in pki_auditor.audit_target(target)]
    f_k8s = [f.to_dict() for f in k8s_auditor.audit_target(target)]

    # Deduplicate exact (rule_id, file_path, line, resource, evidence) tuples while preserving deterministic order
    seen: set[tuple[str, str, int, str, str]] = set()
    all_findings: list[dict[str, Any]] = []
    for item in f_hcl + f_pki + f_k8s:
        key = (item["rule_id"], item["file_path"], int(item["line"]), item["resource"], item["evidence"])
        if key not in seen:
            seen.add(key)
            all_findings.append(item)

    all_findings.sort(key=lambda x: (-SEVERITY_ORDER.get(x["severity"], 0), x["rule_id"], x["file_path"], int(x["line"])))
    kill_chains = correlate_kill_chains(all_findings)
    compliance_summary = build_compliance_summary(all_findings, kill_chains)

    severity_counts = {lvl: 0 for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    pillar_counts = {
        hcl_auditor.PILLAR: 0,
        pki_auditor.PILLAR: 0,
        k8s_auditor.PILLAR: 0,
    }
    for f in all_findings:
        sev = f["severity"]
        if sev in severity_counts:
            severity_counts[sev] += 1
        pil = f["pillar"]
        if pil in pillar_counts:
            pillar_counts[pil] += 1

    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "product_alignment": PRODUCT_ALIGNMENT,
        "target": str(target),
        "summary": {
            "total_findings": len(all_findings),
            "total_kill_chains": len(kill_chains),
            "severity_counts": severity_counts,
            "pillar_counts": pillar_counts,
            "registered_rules": {
                "vhcl": len(hcl_auditor.RULES),
                "vpki": len(pki_auditor.RULES),
                "vk8s": len(k8s_auditor.RULES),
                "vpz_kill_chains": len(KILL_CHAINS),
            },
        },
        "compliance_matrix": compliance_summary,
        "kill_chains": [kc.to_dict() for kc in kill_chains],
        "findings": all_findings,
    }


def evaluate_gate(
    report: dict[str, Any],
    fail_on: str = "HIGH",
    block_on_kill_chains: bool = True,
) -> tuple[int, list[str]]:
    """Return (exit_code, reasons) with fail-closed semantics (0=pass, 2=block)."""
    threshold = SEVERITY_ORDER.get(fail_on.upper(), SEVERITY_ORDER["HIGH"])
    reasons: list[str] = []

    breached = [
        f for f in report["findings"]
        if SEVERITY_ORDER.get(f["severity"], 0) >= threshold
    ]
    if breached:
        reasons.append(f"{len(breached)} finding(s) at or above severity threshold '{fail_on.upper()}'")

    if block_on_kill_chains and report["kill_chains"]:
        chain_ids = [kc["chain_id"] for kc in report["kill_chains"]]
        reasons.append(f"Active cross-plane kill-chain(s) detected: {', '.join(chain_ids)}")

    return (2, reasons) if reasons else (0, [])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Unified HashiCorp Vault HCL, Dynamic PKI & Kubernetes Zero-Trust SARIF 2.1.0 Gate"
    )
    parser.add_argument("--target", required=True, help="File or directory to audit recursively")
    parser.add_argument("--sarif", dest="sarif_out", help="Path to write OASIS SARIF 2.1.0 output JSON")
    parser.add_argument("--json", dest="json_out", help="Path to write unified JSON audit report")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=list(SEVERITY_ORDER.keys()),
        help="Minimum severity level that triggers exit code 2 (default: HIGH)",
    )
    parser.add_argument(
        "--allow-kill-chains",
        action="store_true",
        help="Do not automatically fail-closed on VPZ-001..006 kill-chains unless severity breaches --fail-on",
    )
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"[ERROR] Target path does not exist: {target}", file=sys.stderr)
        return 2

    report = run_unified_audit(target)
    kill_chain_objs = [
        CorrelatedKillChain(**kc) for kc in report["kill_chains"]
    ]
    sarif = build_sarif_report(report["findings"], kill_chain_objs)

    if args.sarif_out:
        Path(args.sarif_out).write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if not args.sarif_out and not args.json_out:
        print(json.dumps(report, indent=2))

    exit_code, reasons = evaluate_gate(
        report,
        fail_on=args.fail_on,
        block_on_kill_chains=not args.allow_kill_chains,
    )
    if exit_code != 0:
        print(f"[FAIL-CLOSED GATE BLOCK] {'; '.join(reasons)}", file=sys.stderr)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
