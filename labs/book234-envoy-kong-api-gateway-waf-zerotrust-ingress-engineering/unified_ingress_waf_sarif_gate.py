#!/usr/bin/env python3
"""
Unified Cross-Plane Ingress & WAF Kill-Chain Correlator + OASIS SARIF 2.1.0 CI/CD Gate.

Integrates:
  - Pillar I:   Envoy Proxy & Kong API Gateway Auditor (EKG-001..EKG-015)
  - Pillar II:  Cloud WAF, OWASP CRS & JWT/Header Auditor (WAF-001..WAF-015)
  - Pillar III: Kubernetes Ingress, NetworkPolicy & HPA Auditor (ING-001..ING-015)
  - Pillar IV:  6 Cross-Plane Ingress Kill Chains (IW-KC01..IW-KC06)
  Total deterministic ruleset: 51 rules with OASIS SARIF 2.1.0 output and fail-closed exit codes.

Aligned with Laabe Studio LS-141 ($89), tool_311, tool_313, and LS-130 ($999).

Usage:
    PYTHONDONTWRITEBYTECODE=1 python3 -B unified_ingress_waf_sarif_gate.py \
        --bundle full_stack_ingress.json --sarif-out report.sarif --fail-on HIGH
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set

import cloud_waf_jwt_policy_auditor as waf_mod
import envoy_kong_gateway_auditor as ekg_mod
import k8s_ingress_hpa_resilience_auditor as ing_mod

SEVERITY_ORDER: Dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

SARIF_LEVEL_MAP: Dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

SARIF_SECURITY_SCORE: Dict[str, str] = {
    "CRITICAL": "9.5",
    "HIGH": "7.8",
    "MEDIUM": "5.3",
    "LOW": "3.1",
}

KILL_CHAIN_CATALOG: Dict[str, Dict[str, Any]] = {
    "IW-KC01": {
        "title": "Direct-to-Origin WAF Bypass to Upstream mTLS Spoofing Chain",
        "severity": "CRITICAL",
        "cwe": "CWE-295",
        "owasp_api": "API8:2023",
        "pci_dss": "PCI-DSS 4.0 Req 6.4.2 / 4.2.1",
        "nist_zt": "NIST SP 800-207 Sec 2.1",
        "dora_ref": "EU DORA Art. 9(2)",
        "left_triggers": {"WAF-001", "WAF-003", "WAF-007", "ING-009"},
        "right_triggers": {"EKG-003", "EKG-004", "ING-004"},
        "remediation": (
            "Lock LoadBalancer source ranges exclusively to Cloud WAF CIDRs, enforce BLOCK mode "
            "with OversizeHandling=MATCH, and mandate Envoy/Kong upstream mTLS with SPIFFE/DNS SAN pinning."
        ),
    },
    "IW-KC02": {
        "title": "Edge Path-Normalization / XFF Spoof to Exposed Admin Control Plane",
        "severity": "CRITICAL",
        "cwe": "CWE-22",
        "owasp_api": "API5:2023",
        "pci_dss": "PCI-DSS 4.0 Req 7.2.1",
        "nist_zt": "NIST SP 800-207 Sec 3.2",
        "dora_ref": "EU DORA Art. 9(4)",
        "left_triggers": {"EKG-005", "EKG-006"},
        "right_triggers": {"EKG-007", "ING-003"},
        "remediation": (
            "Enable strict Envoy path normalization (normalize_path + merge_slashes + REJECT_REQUEST), "
            "bind Admin APIs to 127.0.0.1 with mTLS/RBAC, and ban raw Ingress snippet annotations."
        ),
    },
    "IW-KC03": {
        "title": "Economic-DoS (Denial-of-Wallet) HPA & Cluster Autoscaler Exhaustion Chain",
        "severity": "CRITICAL",
        "cwe": "CWE-770",
        "owasp_api": "API4:2023",
        "pci_dss": "PCI-DSS 4.0 Req 1.4.2",
        "nist_zt": "NIST SP 800-207 Sec 4.2",
        "dora_ref": "EU DORA Art. 11(1)",
        "left_triggers": {"WAF-005", "WAF-006", "EKG-008", "EKG-009"},
        "right_triggers": {"ING-010", "ING-011", "ING-015"},
        "remediation": (
            "Couple Cloud WAF rate-based + bot rules with bounded Envoy/Kong token-bucket bursts "
            "(<= 5x, validated in tool_311) and enforce HPA maxReplicas + scaleUp caps + Karpenter "
            "NodePool CPU limits (validated in tool_313)."
        ),
    },
    "IW-KC04": {
        "title": "Cryptographic JWT Forgery / Alg-None to Privileged Admin & Lateral Pivot",
        "severity": "CRITICAL",
        "cwe": "CWE-347",
        "owasp_api": "API2:2023",
        "pci_dss": "PCI-DSS 4.0 Req 8.3.1",
        "nist_zt": "NIST SP 800-207 Sec 2.2",
        "dora_ref": "EU DORA Art. 9(3)",
        "left_triggers": {"WAF-008", "WAF-009", "WAF-010"},
        "right_triggers": {"EKG-007", "ING-006", "ING-007"},
        "remediation": (
            "Pin asymmetric JWT algorithms (RS256/ES256 only), enforce HTTPS JWKS without jku/jwk, "
            "require iss/aud/exp validation, and deploy default-deny Kubernetes NetworkPolicies."
        ),
    },
    "IW-KC05": {
        "title": "Unbounded Payload / Slowloris Amplification to Cascading Upstream Collapse",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "owasp_api": "API4:2023",
        "pci_dss": "PCI-DSS 4.0 Req 6.4.1",
        "nist_zt": "NIST SP 800-207 Sec 4.1",
        "dora_ref": "EU DORA Art. 11(3)",
        "left_triggers": {"WAF-003", "WAF-004", "ING-005"},
        "right_triggers": {"EKG-010", "EKG-011", "ING-013"},
        "remediation": (
            "Block oversize payloads at WAF and Ingress (proxy-body-size), enforce finite Envoy "
            "circuit breakers and stream_idle_timeout, and mandate container CPU/memory limits."
        ),
    },
    "IW-KC06": {
        "title": "Blind-Edge Silent Session Hijacking & Unredacted Credential Exfiltration Chain",
        "severity": "HIGH",
        "cwe": "CWE-532",
        "owasp_api": "API8:2023",
        "pci_dss": "PCI-DSS 4.0 Req 10.2.1",
        "nist_zt": "NIST SP 800-207 Sec 2.3",
        "dora_ref": "EU DORA Art. 10(1)",
        "left_triggers": {"EKG-001", "EKG-013", "WAF-011", "WAF-012"},
        "right_triggers": {"EKG-015", "WAF-014"},
        "remediation": (
            "Enforce TLS 1.3 + strict HSTS/CSP + scoped CORS and enable JSON structured edge/WAF "
            "telemetry with mandatory Authorization/Cookie/X-API-Key redaction."
        ),
    },
}


@dataclasses.dataclass(frozen=True)
class KillChainFinding:
    """Synthesized cross-plane kill chain finding (IW-KC01..IW-KC06)."""

    rule_id: str
    severity: str
    title: str
    resource: str
    message: str
    remediation: str
    cwe: str
    owasp_api: str
    pci_dss: str
    nist_zt: str
    dora_ref: str
    contributing_rules: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def correlate_kill_chains(fired_rule_ids: Set[str]) -> List[KillChainFinding]:
    """Correlate single-plane findings into cross-plane ingress kill chains."""
    chains: List[KillChainFinding] = []
    for kc_id, meta in KILL_CHAIN_CATALOG.items():
        left_hits = sorted(fired_rule_ids & meta["left_triggers"])
        right_hits = sorted(fired_rule_ids & meta["right_triggers"])
        if left_hits and right_hits:
            combined = sorted(set(left_hits + right_hits))
            chains.append(
                KillChainFinding(
                    rule_id=kc_id,
                    severity=meta["severity"],
                    title=meta["title"],
                    resource=f"cross_plane.{kc_id.lower()}",
                    message=(
                        f"Cross-plane kill chain '{meta['title']}' triggered by upstream/edge "
                        f"findings {left_hits} intersecting with downstream/control-plane findings {right_hits}."
                    ),
                    remediation=meta["remediation"],
                    cwe=meta["cwe"],
                    owasp_api=meta["owasp_api"],
                    pci_dss=meta["pci_dss"],
                    nist_zt=meta["nist_zt"],
                    dora_ref=meta["dora_ref"],
                    contributing_rules=combined,
                )
            )
    return chains


def get_all_51_rule_descriptors() -> List[Dict[str, Any]]:
    """Return SARIF 2.1.0 reportingDescriptor entries for all 51 rules."""
    descriptors: List[Dict[str, Any]] = []

    for rule_id, meta in ekg_mod.RULE_CATALOG.items():
        descriptors.append(
            {
                "id": rule_id,
                "name": rule_id.replace("-", "_"),
                "shortDescription": {"text": meta["title"]},
                "help": {"text": meta["remediation"]},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP[meta["severity"]]},
                "properties": {
                    "pillar": "Pillar-I-Envoy-Kong-Gateway",
                    "severity": meta["severity"],
                    "security-severity": SARIF_SECURITY_SCORE[meta["severity"]],
                    "cwe": meta["cwe"],
                    "owasp_api": meta["owasp_api"],
                    "ls141_ref": meta["ls141_ref"],
                },
            }
        )

    for rule_id, meta in waf_mod.RULE_CATALOG.items():
        descriptors.append(
            {
                "id": rule_id,
                "name": rule_id.replace("-", "_"),
                "shortDescription": {"text": meta["title"]},
                "help": {"text": meta["remediation"]},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP[meta["severity"]]},
                "properties": {
                    "pillar": "Pillar-II-Cloud-WAF-JWT-Headers",
                    "severity": meta["severity"],
                    "security-severity": SARIF_SECURITY_SCORE[meta["severity"]],
                    "cwe": meta["cwe"],
                    "owasp_api": meta["owasp_api"],
                    "ls141_ref": meta["ls141_ref"],
                },
            }
        )

    for rule_id, meta in ing_mod.RULE_CATALOG.items():
        descriptors.append(
            {
                "id": rule_id,
                "name": rule_id.replace("-", "_"),
                "shortDescription": {"text": meta["title"]},
                "help": {"text": meta["remediation"]},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP[meta["severity"]]},
                "properties": {
                    "pillar": "Pillar-III-K8s-Ingress-NetPol-HPA",
                    "severity": meta["severity"],
                    "security-severity": SARIF_SECURITY_SCORE[meta["severity"]],
                    "cwe": meta["cwe"],
                    "owasp_api": meta["owasp_api"],
                },
            }
        )

    for kc_id, meta in KILL_CHAIN_CATALOG.items():
        descriptors.append(
            {
                "id": kc_id,
                "name": kc_id.replace("-", "_"),
                "shortDescription": {"text": meta["title"]},
                "help": {"text": meta["remediation"]},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP[meta["severity"]]},
                "properties": {
                    "pillar": "Pillar-IV-Cross-Plane-Kill-Chain",
                    "severity": meta["severity"],
                    "security-severity": SARIF_SECURITY_SCORE[meta["severity"]],
                    "cwe": meta["cwe"],
                    "owasp_api": meta["owasp_api"],
                    "pci_dss": meta["pci_dss"],
                    "nist_zt": meta["nist_zt"],
                    "dora_ref": meta["dora_ref"],
                },
            }
        )

    return descriptors


def evaluate_full_ingress_stack(bundle: Dict[str, Any]) -> Dict[str, Any]:
    """Run all 3 auditors + 6 cross-plane kill chain correlators across a unified bundle."""
    ekg_findings = ekg_mod.audit_envoy_kong_config(bundle.get("gateway", {}))
    waf_findings = waf_mod.audit_waf_jwt_policy(bundle.get("waf_policy", {}))
    ing_findings = ing_mod.audit_k8s_ingress_hpa(bundle.get("kubernetes", {}))

    fired_ids: Set[str] = (
        {f.rule_id for f in ekg_findings}
        | {f.rule_id for f in waf_findings}
        | {f.rule_id for f in ing_findings}
    )
    kill_chains = correlate_kill_chains(fired_ids)

    all_findings: List[Dict[str, Any]] = (
        [f.to_dict() for f in ekg_findings]
        + [f.to_dict() for f in waf_findings]
        + [f.to_dict() for f in ing_findings]
        + [kc.to_dict() for kc in kill_chains]
    )

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for item in all_findings:
        sev = item.get("severity", "LOW")
        if sev in severity_counts:
            severity_counts[sev] += 1

    return {
        "total_rules_defined": 51,
        "summary": {
            "gateway_findings": len(ekg_findings),
            "waf_jwt_findings": len(waf_findings),
            "k8s_ingress_hpa_findings": len(ing_findings),
            "cross_plane_kill_chains": len(kill_chains),
            "total_findings": len(all_findings),
            "severity_counts": severity_counts,
        },
        "findings": all_findings,
        "kill_chains": [kc.to_dict() for kc in kill_chains],
    }


def build_sarif_report(
    evaluation: Dict[str, Any],
    artifact_uri: str = "full_stack_ingress.json",
) -> Dict[str, Any]:
    """Build a compliant OASIS SARIF 2.1.0 document containing all 51 rule descriptors."""
    results: List[Dict[str, Any]] = []
    for item in evaluation["findings"]:
        sev = item["severity"]
        props: Dict[str, Any] = {
            "severity": sev,
            "cwe": item.get("cwe", ""),
            "owasp_api": item.get("owasp_api", ""),
            "resource": item.get("resource", ""),
        }
        if "contributing_rules" in item:
            props["contributing_rules"] = item["contributing_rules"]
        results.append(
            {
                "ruleId": item["rule_id"],
                "level": SARIF_LEVEL_MAP.get(sev, "warning"),
                "message": {"text": item["message"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [
                            {
                                "fullyQualifiedName": item.get("resource", item["rule_id"]),
                                "kind": "resource",
                            }
                        ],
                    }
                ],
                "properties": props,
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Laabe-Studio-Ingress-WAF-ZeroTrust-Gate",
                        "version": "1.0.0",
                        "informationUri": "https://laabe.studio/LS-141",
                        "rules": get_all_51_rule_descriptors(),
                    }
                },
                "results": results,
                "properties": {
                    "ecosystem_alignment": [
                        "LS-141 ($89)",
                        "tool_311",
                        "tool_313",
                        "LS-130 ($999)",
                    ],
                    "summary": evaluation["summary"],
                },
            }
        ],
    }


def gate_should_fail(evaluation: Dict[str, Any], fail_on: str) -> bool:
    """Fail-closed policy decision: returns True if any finding or kill chain >= fail_on."""
    threshold = SEVERITY_ORDER.get(fail_on.upper(), SEVERITY_ORDER["HIGH"])
    return any(
        SEVERITY_ORDER.get(item.get("severity", "LOW"), 0) >= threshold
        for item in evaluation["findings"]
    )


def build_hardened_reference_bundle() -> Dict[str, Any]:
    """Return a full-stack compliant zero-finding bundle spanning all 3 planes."""
    return {
        "gateway": ekg_mod.build_hardened_reference_config(),
        "waf_policy": waf_mod.build_hardened_reference_waf_config(),
        "kubernetes": ing_mod.build_hardened_reference_k8s_config(),
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Unified Envoy/Kong + Cloud WAF + K8s Ingress/HPA SARIF 2.1.0 CI/CD Gate"
    )
    parser.add_argument("--bundle", type=Path, required=True, help="Path to unified stack JSON bundle.")
    parser.add_argument("--sarif-out", type=Path, help="Optional output path for SARIF 2.1.0 JSON.")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        help="Fail-closed exit code 2 threshold (default: HIGH).",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON summary to stdout.")
    args = parser.parse_args(argv)

    bundle = json.loads(args.bundle.read_text(encoding="utf-8"))
    evaluation = evaluate_full_ingress_stack(bundle)
    sarif = build_sarif_report(evaluation, artifact_uri=args.bundle.name)

    if args.sarif_out:
        args.sarif_out.write_text(json.dumps(sarif, indent=2), encoding="utf-8")

    if args.json:
        print(json.dumps(evaluation, indent=2))
    else:
        s = evaluation["summary"]
        print(
            f"[Unified Ingress/WAF Gate] 51 rules evaluated | "
            f"EKG={s['gateway_findings']} WAF={s['waf_jwt_findings']} "
            f"ING={s['k8s_ingress_hpa_findings']} KillChains={s['cross_plane_kill_chains']} "
            f"(Total={s['total_findings']})"
        )

    return 2 if gate_should_fail(evaluation, args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
