#!/usr/bin/env python3
"""
Unified Cilium eBPF, Istio Service Mesh & Gateway API SARIF 2.1.0 Gate
======================================================================
Orchestrates all three zero-dependency auditors of Book214_EN:
  - Pillar I:   cilium_ebpf_falco_auditor.py (CEBF-001..015 | LS-124 / tool_269)
  - Pillar II:  istio_mesh_mtls_auditor.py   (ISTM-001..015 | LS-125 ($129) / tool_270)
  - Pillar III: gateway_api_edge_auditor.py  (GWAP-001..015 | LS-126 / tool_271)

Correlates 6 Cross-Plane Cloud-Native Kill-Chains (CIG-001 through CIG-006),
maps findings deterministically across 6 enterprise standards (CIS Kubernetes,
NSA/CISA K8s, NIST SP 800-204, SOC 2, ISO 27001:2022, PCI-DSS 4.0), emits strict
OASIS SARIF 2.1.0 JSON + structured JSON report, and enforces fail-closed CI/CD
merge-gate exit codes:
  - Exit 0: Clean pass (zero findings >= --fail-on and zero active CIG-001..006 chains)
  - Exit 2: Fail-closed gate block (severity breach, active CIG kill-chain, or invalid path)

Product Alignment: LS-124 | LS-125 ($129) | LS-126 | LS-115 ($799) | tool_269, tool_270, tool_271

Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B unified_mesh_ebpf_sarif_gate.py \
      --target ./k8s_manifests --sarif mesh_ebpf_gate.sarif --json mesh_ebpf_gate.json --fail-on HIGH
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import cilium_ebpf_falco_auditor as cebf_auditor
import gateway_api_edge_auditor as gwap_auditor
import istio_mesh_mtls_auditor as istm_auditor

TOOL_NAME = "UnifiedCiliumIstioGatewaySARIFGate"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
PRODUCT_ALIGNMENT = "LS-124 | LS-125 ($129) | LS-126 | LS-115 ($799) | tool_269 & tool_270 & tool_271"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SARIF_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

COMPLIANCE_FRAMEWORKS = (
    "CIS Kubernetes",
    "NSA/CISA K8s",
    "NIST SP 800-204",
    "SOC 2",
    "ISO 27001:2022",
    "PCI-DSS 4.0",
)


@dataclass(frozen=True)
class KillChainSpec:
    chain_id: str
    title: str
    severity: str
    rule_groups: tuple[tuple[str, ...], ...]
    attack_path: str
    remediation: str
    compliance: tuple[str, ...]
    mitre_chain: tuple[str, ...]


KILL_CHAINS: tuple[KillChainSpec, ...] = (
    KillChainSpec(
        chain_id="CIG-001",
        title="Edge-to-Kernel Breakout & Metadata Takeover",
        severity="CRITICAL",
        rule_groups=(
            ("GWAP-003", "GWAP-004", "GWAP-006"),
            ("CEBF-001", "CEBF-010"),
            ("CEBF-008", "CEBF-009"),
        ),
        attack_path=(
            "Adversary exploits cross-namespace Gateway route hijack or exposed admin endpoint "
            "(GWAP-003/004/006), pivots through absent Cilium default-deny or open cloud IMDS egress "
            "(CEBF-001/010), and escapes to the host kernel unblocked due to missing Tetragon Sigkill "
            "privilege-escalation or namespace-escape enforcement (CEBF-008/009)."
        ),
        remediation=(
            "Lock Gateway allowedRoutes/ReferenceGrant and strip exposed admin routes, enforce default-deny "
            "CiliumNetworkPolicy with 169.254.169.254/32 egressDeny, and deploy Tetragon Sigkill TracingPolicies "
            "for commit_creds/setuid/unshare/setns/mount/bpf/init_module."
        ),
        compliance=(
            "CIS Kubernetes",
            "NSA/CISA K8s",
            "NIST SP 800-204",
            "SOC 2",
            "ISO 27001:2022",
            "PCI-DSS 4.0",
        ),
        mitre_chain=("T1190", "T1552.005", "T1611"),
    ),
    KillChainSpec(
        chain_id="CIG-002",
        title="Cleartext Edge-to-Mesh Downgrade & East-West Credential Interception",
        severity="CRITICAL",
        rule_groups=(
            ("GWAP-001", "GWAP-002", "GWAP-005"),
            ("ISTM-001", "ISTM-004", "ISTM-006"),
            ("CEBF-005", "ISTM-008"),
        ),
        attack_path=(
            "Attacker downgrades or intercepts plaintext edge/backend hops (GWAP-001/002/005), exploits "
            "PERMISSIVE/DISABLE Istio PeerAuthentication, DestinationRule TLS disablement, or ztunnel HBONE "
            "bypass (ISTM-001/004/006), and sniffs unencrypted node-to-node traffic lacking Cilium WireGuard/IPsec "
            "or using legacy TLS 1.0/1.1 ciphers (CEBF-005/ISTM-008)."
        ),
        remediation=(
            "Enforce HTTPS 301/308 redirects, TLS 1.2+ Terminate with BackendTLSPolicy, Istio STRICT mTLS "
            "and ISTIO_MUTUAL DestinationRules with HBONE intact, and Cilium WireGuard node encryption."
        ),
        compliance=(
            "CIS Kubernetes",
            "NSA/CISA K8s",
            "NIST SP 800-204",
            "SOC 2",
            "ISO 27001:2022",
            "PCI-DSS 4.0",
        ),
        mitre_chain=("T1557", "T1040", "T1552"),
    ),
    KillChainSpec(
        chain_id="CIG-003",
        title="Cross-Namespace Route Hijack to Wildcard Mesh Lateral Pivoting",
        severity="CRITICAL",
        rule_groups=(
            ("GWAP-003", "GWAP-004", "GWAP-007"),
            ("ISTM-002", "ISTM-003", "ISTM-012"),
        ),
        attack_path=(
            "A compromised tenant binds a colliding HTTPRoute via Gateway allowedRoutes: All, wildcard "
            "ReferenceGrant, or omitted/wildcard hostnames (GWAP-003/004/007) and pivots laterally across "
            "mesh workloads lacking default-deny AuthorizationPolicy, using wildcard principals/namespaces, "
            "or exposing full-mesh Sidecar XDS egress (ISTM-002/003/012)."
        ),
        remediation=(
            "Restrict Gateway allowedRoutes to Same/Selector, pin explicit ReferenceGrant names and HTTPRoute "
            "FQDNs, deploy mesh default-deny AuthorizationPolicy with SPIFFE principal allowlists, and scope Sidecars."
        ),
        compliance=(
            "CIS Kubernetes",
            "NSA/CISA K8s",
            "NIST SP 800-204",
            "SOC 2",
            "ISO 27001:2022",
            "PCI-DSS 4.0",
        ),
        mitre_chain=("T1190", "T1021", "T1550"),
    ),
    KillChainSpec(
        chain_id="CIG-004",
        title="Unauthenticated API Bypass & Blind DNS/Egress Data Exfiltration",
        severity="CRITICAL",
        rule_groups=(
            ("GWAP-009", "GWAP-010", "ISTM-007"),
            ("ISTM-010", "CEBF-002", "CEBF-003"),
        ),
        attack_path=(
            "Attacker bypasses edge or mesh API authentication via absent SecurityPolicy JWT/ExtAuthz, "
            "credentialed wildcard CORS, or unenforced Istio RequestAuthentication (GWAP-009/010/ISTM-007), "
            "then exfiltrates data through ALLOW_ANY/wildcard ServiceEntry egress, 0.0.0.0/0 Cilium CIDR, "
            "or blind UDP/53 DNS tunneling lacking L7 rules.dns visibility (ISTM-010/CEBF-002/003)."
        ),
        remediation=(
            "Enforce HTTPS-backed JWT/ExtAuthz SecurityPolicy + strict CORS + paired Istio AuthorizationPolicy "
            "requestPrincipals, switch outboundTrafficPolicy to REGISTRY_ONLY, and enforce Cilium toFQDNs + L7 rules.dns."
        ),
        compliance=(
            "NSA/CISA K8s",
            "NIST SP 800-204",
            "SOC 2",
            "ISO 27001:2022",
            "PCI-DSS 4.0",
        ),
        mitre_chain=("T1190", "T1048.003", "T1041"),
    ),
    KillChainSpec(
        chain_id="CIG-005",
        title="Runtime Detection Blinding & Privileged Container Escape",
        severity="HIGH",
        rule_groups=(
            ("CEBF-011", "CEBF-012", "CEBF-013"),
            ("ISTM-011", "CEBF-015"),
            ("CEBF-007", "ISTM-014"),
        ),
        attack_path=(
            "Adversary exploits suppressed/legacy Falco runtime detection (CEBF-011/012/013) alongside "
            "privileged istio-init/sidecar containers or a disabled Cilium Host Firewall (ISTM-011/CEBF-015), "
            "executing lateral host takeover undetected while Hubble flow export and Istio Telemetry are "
            "disabled (CEBF-007/ISTM-014)."
        ),
        remediation=(
            "Migrate Falco to modern_ebpf with drop alerting and un-suppressed critical rules, enable istio-cni "
            "or Ambient ztunnel + Cilium Host Firewall, and enforce TLS-protected Hubble + Istio Telemetry logging."
        ),
        compliance=(
            "CIS Kubernetes",
            "NSA/CISA K8s",
            "NIST SP 800-204",
            "SOC 2",
            "ISO 27001:2022",
            "PCI-DSS 4.0",
        ),
        mitre_chain=("T1562.001", "T1611", "T1562.008"),
    ),
    KillChainSpec(
        chain_id="CIG-006",
        title="L7 Gateway EDoS Storm Cascading Into Mesh Control-Plane Collapse",
        severity="HIGH",
        rule_groups=(
            ("GWAP-008", "GWAP-012"),
            ("ISTM-012", "ISTM-013"),
            ("CEBF-006", "CEBF-014"),
        ),
        attack_path=(
            "Volumetric L7 floods and Slowloris payloads bypass missing Gateway rate limits and unbounded "
            "timeouts/body buffers (GWAP-008/012), cascading into bloated un-scoped Sidecar XDS proxies or "
            "inline Lua EnvoyFilters (ISTM-012/013), while legacy iptables routing or audit-only Cilium mode "
            "(CEBF-006/014) fails to shed kernel-level attack packets."
        ),
        remediation=(
            "Attach BackendTrafficPolicy rate limiting and bounded ClientTrafficPolicy timeouts/buffers, "
            "scope Sidecar egress and remove inline Lua EnvoyFilters, and enforce strict eBPF kubeProxyReplacement "
            "with policyAuditMode=false."
        ),
        compliance=(
            "CIS Kubernetes",
            "NSA/CISA K8s",
            "NIST SP 800-204",
            "SOC 2",
            "ISO 27001:2022",
            "PCI-DSS 4.0",
        ),
        mitre_chain=("T1498", "T1499.002", "T1499.004"),
    ),
)


@dataclass
class KillChainFinding:
    chain_id: str
    title: str
    severity: str
    matched_groups: list[list[str]]
    triggered_rules: list[str]
    affected_files: list[str]
    attack_path: str
    remediation: str
    compliance: list[str]
    mitre_chain: list[str] = field(default_factory=list)


def _normalize_finding(f: Any) -> dict[str, Any]:
    d = asdict(f) if hasattr(f, "__dataclass_fields__") else dict(f)
    return {
        "rule_id": str(d.get("rule_id", "")),
        "title": str(d.get("title", "")),
        "severity": str(d.get("severity", "MEDIUM")).upper(),
        "pillar": str(d.get("pillar", "")),
        "pack": str(d.get("pack", "")),
        "file_path": str(d.get("file_path", "")),
        "resource": str(d.get("resource", "")),
        "evidence": str(d.get("evidence", "")),
        "remediation": str(d.get("remediation", "")),
        "cwe": str(d.get("cwe", "")),
        "compliance": list(d.get("compliance", [])),
        "line": max(1, int(d.get("line", 1) or 1)),
    }


def correlate_kill_chains(findings: list[dict[str, Any]]) -> list[KillChainFinding]:
    """Correlate triggered single-plane rule IDs into compound CIG-001..006 kill-chains."""
    rule_to_files: dict[str, set[str]] = {}
    for f in findings:
        rid = f["rule_id"]
        rule_to_files.setdefault(rid, set()).add(f["file_path"])

    triggered_ids = set(rule_to_files.keys())
    chains: list[KillChainFinding] = []

    for spec in KILL_CHAINS:
        matched_groups: list[list[str]] = []
        all_matched = True
        for group in spec.rule_groups:
            hits = sorted(r for r in group if r in triggered_ids)
            if not hits:
                all_matched = False
                break
            matched_groups.append(hits)

        if all_matched:
            flat_rules = sorted({r for grp in matched_groups for r in grp})
            files: set[str] = set()
            for r in flat_rules:
                files.update(rule_to_files.get(r, set()))
            chains.append(
                KillChainFinding(
                    chain_id=spec.chain_id,
                    title=spec.title,
                    severity=spec.severity,
                    matched_groups=matched_groups,
                    triggered_rules=flat_rules,
                    affected_files=sorted(files),
                    attack_path=spec.attack_path,
                    remediation=spec.remediation,
                    compliance=list(spec.compliance),
                    mitre_chain=list(spec.mitre_chain),
                )
            )
    return chains


def build_compliance_summary(
    findings: list[dict[str, Any]], chains: list[KillChainFinding]
) -> dict[str, dict[str, Any]]:
    """Aggregate findings and kill-chains across all six enterprise compliance frameworks."""
    summary: dict[str, dict[str, Any]] = {
        fw: {"findings_count": 0, "rule_ids": set(), "kill_chains": set()}
        for fw in COMPLIANCE_FRAMEWORKS
    }
    for f in findings:
        for tag in f.get("compliance", []):
            tag_low = str(tag).lower()
            for fw in COMPLIANCE_FRAMEWORKS:
                if fw.lower() in tag_low:
                    summary[fw]["findings_count"] += 1
                    summary[fw]["rule_ids"].add(f["rule_id"])
    for c in chains:
        for fw_tag in c.compliance:
            if fw_tag in summary:
                summary[fw_tag]["kill_chains"].add(c.chain_id)

    return {
        fw: {
            "findings_count": v["findings_count"],
            "unique_rules_impacted": sorted(v["rule_ids"]),
            "kill_chains_impacted": sorted(v["kill_chains"]),
        }
        for fw, v in summary.items()
    }


def _all_rule_catalog() -> list[dict[str, Any]]:
    rules_out: list[dict[str, Any]] = []
    for mod in (cebf_auditor, istm_auditor, gwap_auditor):
        for rid, meta in sorted(mod.RULES.items()):
            rules_out.append(
                {
                    "id": rid,
                    "name": meta.title,
                    "shortDescription": {"text": meta.title},
                    "fullDescription": {"text": meta.remediation},
                    "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(meta.severity, "warning")},
                    "properties": {
                        "severity": meta.severity,
                        "pillar": meta.pillar,
                        "pack": meta.pack,
                        "cwe": meta.cwe,
                        "tags": list(meta.compliance),
                    },
                }
            )
    for spec in KILL_CHAINS:
        rules_out.append(
            {
                "id": spec.chain_id,
                "name": spec.title,
                "shortDescription": {"text": spec.title},
                "fullDescription": {"text": f"{spec.attack_path} Remediation: {spec.remediation}"},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(spec.severity, "error")},
                "properties": {
                    "severity": spec.severity,
                    "pillar": "Pillar IV: Cross-Plane Kill-Chain Correlation",
                    "pack": PRODUCT_ALIGNMENT,
                    "mitre_chain": list(spec.mitre_chain),
                    "tags": list(spec.compliance),
                },
            }
        )
    return rules_out


def _relative_uri(file_path: str, target: Path) -> str:
    try:
        t_resolved = target.resolve()
        f_resolved = Path(file_path).resolve()
        if t_resolved.is_file():
            return f_resolved.name
        return f_resolved.relative_to(t_resolved).as_posix()
    except Exception:
        return Path(file_path).name or file_path


def build_sarif_2_1_0(
    findings: list[dict[str, Any]],
    chains: list[KillChainFinding],
    target: Path,
    compliance_summary: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Generate a strict OASIS SARIF 2.1.0 compliant JSON payload."""
    if compliance_summary is None:
        compliance_summary = build_compliance_summary(findings, chains)

    results: list[dict[str, Any]] = []
    for f in findings:
        uri = _relative_uri(f["file_path"], target)
        results.append(
            {
                "ruleId": f["rule_id"],
                "level": SARIF_LEVEL_MAP.get(f["severity"], "warning"),
                "message": {
                    "text": (
                        f"[{f['severity']}] ({f['pillar']} | {f['pack']}) {f['title']} — "
                        f"Resource: {f['resource']}. Evidence: {f['evidence']} "
                        f"Remediation: {f['remediation']}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(1, int(f.get("line", 1)))},
                        }
                    }
                ],
                "properties": {
                    "severity": f["severity"],
                    "pillar": f["pillar"],
                    "pack": f["pack"],
                    "resource": f["resource"],
                    "cwe": f["cwe"],
                    "compliance": f["compliance"],
                },
            }
        )

    for c in chains:
        first_uri = _relative_uri(c.affected_files[0], target) if c.affected_files else target.name
        results.append(
            {
                "ruleId": c.chain_id,
                "level": SARIF_LEVEL_MAP.get(c.severity, "error"),
                "message": {
                    "text": (
                        f"[CROSS-PLANE KILL-CHAIN {c.chain_id} | {c.severity}] {c.title}. "
                        f"MatchedGroups={c.matched_groups}. "
                        f"Attack Path: {c.attack_path} Remediation: {c.remediation}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": first_uri},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "severity": c.severity,
                    "matched_groups": c.matched_groups,
                    "triggered_rules": c.triggered_rules,
                    "affected_files": c.affected_files,
                    "mitre_chain": c.mitre_chain,
                    "compliance": c.compliance,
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
                        "informationUri": "https://github.com/quantong-security/book214-cilium-istio-gateway",
                        "rules": _all_rule_catalog(),
                    }
                },
                "results": results,
                "properties": {
                    "product_alignment": PRODUCT_ALIGNMENT,
                    "single_plane_findings": len(findings),
                    "correlated_kill_chains": len(chains),
                    "compliance": compliance_summary,
                    "kill_chains": [asdict(c) for c in chains],
                },
            }
        ],
    }


def run_unified_audit(target: Path) -> dict[str, Any]:
    """Parse all .yaml/.yml/.json manifests once and dispatch across all three plane auditors."""
    files = cebf_auditor.collect_manifest_files(target)
    all_docs: list[cebf_auditor.ParsedDocument] = []
    for path in files:
        all_docs.extend(cebf_auditor.parse_manifest_file(path))

    p1 = [_normalize_finding(f) for f in cebf_auditor.audit_documents(all_docs)]
    p2 = [_normalize_finding(f) for f in istm_auditor.audit_documents(all_docs)]
    p3 = [_normalize_finding(f) for f in gwap_auditor.audit_documents(all_docs)]
    all_findings = p1 + p2 + p3

    chains = correlate_kill_chains(all_findings)
    sev_counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in all_findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1

    compliance = build_compliance_summary(all_findings, chains)
    sarif = build_sarif_2_1_0(all_findings, chains, target, compliance)

    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "product_alignment": PRODUCT_ALIGNMENT,
        "target": str(target),
        "files_scanned": len(files),
        "documents_parsed": len(all_docs),
        "summary": {
            "total_rules": len(cebf_auditor.RULES) + len(istm_auditor.RULES) + len(gwap_auditor.RULES),
            "total_correlators": len(KILL_CHAINS),
            "pillar_counts": {
                "cilium_ebpf_falco": len(p1),
                "istio_mesh_mtls": len(p2),
                "gateway_api_edge": len(p3),
            },
            "findings_total": len(all_findings),
            "kill_chains_total": len(chains),
            "severity_counts": sev_counts,
        },
        "compliance_matrix": compliance,
        "kill_chains": [asdict(c) for c in chains],
        "findings": all_findings,
        "sarif": sarif,
    }


def evaluate_gate(
    report: dict[str, Any], fail_on: str = "HIGH", block_on_kill_chain: bool = True
) -> tuple[int, list[str]]:
    """Fail-closed CI/CD exit code evaluation (0 = clean pass, 2 = gate blocked)."""
    reasons: list[str] = []
    threshold = SEVERITY_ORDER.get(fail_on.upper(), 3)

    breaches = [f for f in report["findings"] if SEVERITY_ORDER.get(f["severity"], 0) >= threshold]
    if breaches:
        reasons.append(f"{len(breaches)} finding(s) at or above severity threshold {fail_on.upper()}.")

    if block_on_kill_chain and report["kill_chains"]:
        cids = [c["chain_id"] for c in report["kill_chains"]]
        reasons.append(f"{len(cids)} active cross-plane kill-chain(s) detected: {', '.join(cids)}.")

    return (2 if reasons else 0), reasons


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Unified Cilium eBPF, Istio Mesh & Gateway API SARIF 2.1.0 CI/CD Gate"
    )
    parser.add_argument("--target", required=True, help="Directory or file containing K8s/eBPF/Mesh/Gateway manifests")
    parser.add_argument("--sarif", dest="sarif_out", help="Output path for OASIS SARIF 2.1.0 JSON")
    parser.add_argument("--json", dest="json_out", help="Output path for full unified JSON report")
    parser.add_argument("--fail-on", default="HIGH", choices=list(SEVERITY_ORDER.keys()))
    parser.add_argument("--allow-kill-chains", action="store_true", help="Do not fail solely on CIG kill-chains")
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"[ERROR] Target path does not exist: {target}", file=sys.stderr)
        return 2

    report = run_unified_audit(target)
    sarif_doc = report.pop("sarif")

    if args.sarif_out:
        Path(args.sarif_out).write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")

    exit_code, reasons = evaluate_gate(
        report,
        fail_on=args.fail_on,
        block_on_kill_chain=not args.allow_kill_chains,
    )
    report["gate_decision"] = {
        "status": "BLOCKED" if exit_code != 0 else "PASSED",
        "exit_code": exit_code,
        "fail_on": args.fail_on,
        "reasons": reasons,
    }

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    elif not args.sarif_out:
        print(json.dumps(report, indent=2))

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
