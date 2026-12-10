#!/usr/bin/env python3
"""Unified OpenTelemetry PII, MCP Gateway & AI Agent Sandbox SARIF 2.1.0 Gate (Pillar IV).

Correlates deterministic findings across all three planes:
  - Pillar I:   OTEL-001..OTEL-015 (OpenTelemetry Collector & Observability PII Vault)
  - Pillar II:  MCP-001..MCP-015   (MCP Gateway Policy & Tool-Schema Governance)
  - Pillar III: SBX-001..SBX-015   (AI Agent Runtime Sandbox & Egress Containment)
  - Pillar IV:  OM-KC01..OM-KC06   (6 Cross-Plane Kill-Chain Correlators)

Total OASIS SARIF 2.1.0 Rules: 51 (45 single-plane + 6 cross-plane kill chains).
Fail-closed CI/CD Gate: exit 0 (PASSED) or exit 2 (BLOCKED).

Ecosystem alignment:
- LS-139 ($99) / tool_309
- LS-140 ($129) / tool_310
- LS-130 ($999) — 500-Seat Sovereign DevSecOps Master Vault
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import agent_sandbox_isolation_auditor as sbx_mod
import mcp_gateway_policy_auditor as mcp_mod
import otel_collector_pii_auditor as otel_mod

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
    "HIGH": "8.0",
    "MEDIUM": "5.5",
    "LOW": "3.0",
}


@dataclass(frozen=True)
class KillChainSpec:
    chain_id: str
    title: str
    severity: str
    cwe: str
    compliance: str
    clauses: Tuple[Set[str], ...]
    description: str
    remediation: str


@dataclass(frozen=True)
class KillChainHit:
    chain_id: str
    title: str
    severity: str
    matched_rules: List[str]
    affected_files: List[str]
    description: str
    remediation: str
    cwe: str
    compliance: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


KILL_CHAINS: Dict[str, KillChainSpec] = {
    "OM-KC01": KillChainSpec(
        chain_id="OM-KC01",
        title="The Lethal Trifecta: Untrusted Input + Privileged MCP Tool + Unrestricted Egress",
        severity="CRITICAL",
        cwe="CWE-74",
        compliance="OWASP-LLM01 / OWASP-LLM06 / EU-AI-Act-Art.14-15",
        clauses=(
            {"SBX-010", "MCP-007"},
            {"MCP-004", "MCP-005"},
            {"SBX-007", "SBX-011"},
        ),
        description=(
            "Untrusted prompt/tool content without structural delimiters or poisoning defense "
            "combines with wildcard/unapproved privileged MCP tools and unrestricted sandbox egress or disabled DLP."
        ),
        remediation=(
            "Break all three legs: enforce prompt delimiters & SHA-256 tool pinning, require least-privilege scopes + HITL, "
            "and lock down default-deny egress with output DLP."
        ),
    ),
    "OM-KC02": KillChainSpec(
        chain_id="OM-KC02",
        title="Observability Telemetry PII Side-Channel Exfiltration",
        severity="CRITICAL",
        cwe="CWE-359",
        compliance="GDPR-Art.25-32 / HIPAA-164.312 / SOC2-CC6.7",
        clauses=(
            {"OTEL-004", "OTEL-005", "OTEL-006"},
            {"OTEL-001", "OTEL-003", "OTEL-012"},
            {"MCP-014", "SBX-011"},
        ),
        description=(
            "Unredacted MCP tool arguments or agent outputs flow into OTel Collector pipelines lacking redaction/OTTL scrubbing "
            "and traverse plaintext OTLP endpoints or exposed diagnostic interfaces."
        ),
        remediation=(
            "Enable MCP argument redaction and sandbox output DLP, enforce OTel redaction/OTTL scrubbing, "
            "and mandate TLS/mTLS across all OTLP receivers and exporters."
        ),
    ),
    "OM-KC03": KillChainSpec(
        chain_id="OM-KC03",
        title="MCP Supply-Chain Rug-Pull to Agent Sandbox Breakout & IMDS Credential Theft",
        severity="CRITICAL",
        cwe="CWE-829",
        compliance="SLSA-v1.0 / CIS-K8s / SOC2-CC6.1",
        clauses=(
            {"MCP-003", "MCP-011"},
            {"SBX-001", "SBX-002", "SBX-005"},
            {"SBX-006", "SBX-008"},
        ),
        description=(
            "Unpinned MCP tool schemas or mutable npx/uvx/:latest packages execute inside a shared-kernel or privileged container "
            "with reachable cloud IMDS (169.254.169.254) or auto-mounted Kubernetes ServiceAccount tokens."
        ),
        remediation=(
            "Pin MCP servers and tool SHA-256 digests, run agents inside gVisor/Firecracker non-root sandboxes, "
            "block IMDS egress, and disable automountServiceAccountToken."
        ),
    ),
    "OM-KC04": KillChainSpec(
        chain_id="OM-KC04",
        title="Unauthenticated MCP Gateway Confused-Deputy Cross-Tenant Secret Harvesting",
        severity="CRITICAL",
        cwe="CWE-290",
        compliance="RFC-8707 / SOC2-CC6.1 / GDPR-Art.32",
        clauses=(
            {"MCP-001", "MCP-002", "MCP-015"},
            {"MCP-010", "MCP-012", "MCP-013"},
            {"OTEL-010", "MCP-009"},
        ),
        description=(
            "Missing MCP authentication, plaintext transport, or disabled RFC 8707 audience checks combine with cross-tenant "
            "URI traversal/Origin bypass and static credentials hardcoded in MCP or OTel configurations."
        ),
        remediation=(
            "Enforce TLS + OAuth 2.1 with PKCE and RFC 8707 resource indicators, enable strict tenant/origin isolation, "
            "and eliminate all hardcoded tokens in favor of dynamic secret brokering."
        ),
    ),
    "OM-KC05": KillChainSpec(
        chain_id="OM-KC05",
        title="Telemetry Blindness & Stealth Autonomous Agent Amplification",
        severity="HIGH",
        cwe="CWE-770",
        compliance="SOC2-A1.2 / SOC2-CC7.2 / EU-AI-Act-Art.12",
        clauses=(
            {"OTEL-007", "OTEL-009", "OTEL-015"},
            {"MCP-008", "SBX-009", "SBX-015"},
            {"MCP-014", "SBX-014"},
        ),
        description=(
            "Unbounded agent execution loops and missing MCP rate limits combine with missing OTel memory_limiter / "
            "high-cardinality explosions and disabled audit telemetry, blinding SOC detection during autonomous runaway activity."
        ),
        remediation=(
            "Enforce max_steps and MCP rate/timeout caps, place memory_limiter first in OTel pipelines with cardinality controls, "
            "and preserve security audit spans in tail_sampling."
        ),
    ),
    "OM-KC06": KillChainSpec(
        chain_id="OM-KC06",
        title="Host-Level OTel Collector Scrape to Reused Sandbox Secret Harvesting",
        severity="CRITICAL",
        cwe="CWE-250",
        compliance="CIS-K8s-5.2 / SOC2-CC6.1 / HIPAA-164.312",
        clauses=(
            {"OTEL-013", "OTEL-014"},
            {"SBX-012", "SBX-013"},
            {"OTEL-004", "OTEL-010"},
        ),
        description=(
            "A privileged or unscoped OTel filelog DaemonSet scrapes host logs from non-ephemeral sandboxes carrying "
            "inherited host environment variables and ships them through an unredacted telemetry pipeline."
        ),
        remediation=(
            "Harden OTel Collector pods with non-root read-only mounts and filelog excludes, enforce ephemeral sandboxes "
            "with inherit_host_env: false, and enable OTTL/redaction scrubbing."
        ),
    ),
}


def get_all_rule_ids() -> List[str]:
    """Return sorted list of all 51 rule IDs (45 single-plane + 6 cross-plane)."""
    ids = (
        list(otel_mod.OTEL_RULES.keys())
        + list(mcp_mod.MCP_RULES.keys())
        + list(sbx_mod.SBX_RULES.keys())
        + list(KILL_CHAINS.keys())
    )
    return sorted(ids)


def correlate_kill_chains(findings: Sequence[Any]) -> List[KillChainHit]:
    """Evaluate boolean cross-plane kill-chain clauses across all collected findings."""
    by_rule: Dict[str, List[Any]] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)

    active_rules = set(by_rule.keys())
    hits: List[KillChainHit] = []

    for chain_id, spec in KILL_CHAINS.items():
        matched: Set[str] = set()
        all_satisfied = True
        for clause in spec.clauses:
            overlap = active_rules.intersection(clause)
            if not overlap:
                all_satisfied = False
                break
            matched.update(overlap)

        if all_satisfied:
            files = sorted({f.file_path for rid in matched for f in by_rule.get(rid, [])})
            hits.append(
                KillChainHit(
                    chain_id=spec.chain_id,
                    title=spec.title,
                    severity=spec.severity,
                    matched_rules=sorted(matched),
                    affected_files=files,
                    description=spec.description,
                    remediation=spec.remediation,
                    cwe=spec.cwe,
                    compliance=spec.compliance,
                )
            )
    return hits


def scan_all_planes(target: Path) -> Tuple[List[Any], List[KillChainHit]]:
    """Run Pillar I (OTEL), Pillar II (MCP), Pillar III (SBX) and correlate Pillar IV kill chains."""
    otel_findings = otel_mod.scan_path(target)
    mcp_findings = mcp_mod.scan_path(target)
    sbx_findings = sbx_mod.scan_path(target)
    all_findings: List[Any] = [*otel_findings, *mcp_findings, *sbx_findings]
    kill_chains = correlate_kill_chains(all_findings)
    return all_findings, kill_chains


def build_sarif_report(
    findings: Sequence[Any],
    kill_chains: Sequence[KillChainHit],
    tool_version: str = "2.3.3",
) -> Dict[str, Any]:
    """Build a spec-compliant OASIS SARIF 2.1.0 JSON dictionary containing all 51 rules."""
    sarif_rules: List[Dict[str, Any]] = []

    for rule_dict in (otel_mod.OTEL_RULES, mcp_mod.MCP_RULES, sbx_mod.SBX_RULES):
        for rid, meta in rule_dict.items():
            sarif_rules.append(
                {
                    "id": rid,
                    "name": rid.replace("-", "_"),
                    "shortDescription": {"text": meta.title},
                    "fullDescription": {"text": f"{meta.title}. Remediation: {meta.remediation}"},
                    "help": {"text": f"{meta.remediation} (Compliance: {meta.compliance}; Ecosystem: {meta.ls_mapping})"},
                    "defaultConfiguration": {"level": SARIF_LEVEL_MAP[meta.severity]},
                    "properties": {
                        "security-severity": SARIF_SECURITY_SCORE[meta.severity],
                        "severity": meta.severity,
                        "cwe": meta.cwe,
                        "compliance": meta.compliance,
                        "ls_mapping": meta.ls_mapping,
                        "tags": ["security", meta.category.lower().replace(" ", "-"), meta.cwe],
                    },
                }
            )

    for cid, spec in KILL_CHAINS.items():
        sarif_rules.append(
            {
                "id": cid,
                "name": cid.replace("-", "_"),
                "shortDescription": {"text": spec.title},
                "fullDescription": {"text": spec.description},
                "help": {"text": f"{spec.remediation} (Compliance: {spec.compliance})"},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP[spec.severity]},
                "properties": {
                    "security-severity": SARIF_SECURITY_SCORE[spec.severity],
                    "severity": spec.severity,
                    "cwe": spec.cwe,
                    "compliance": spec.compliance,
                    "tags": ["security", "cross-plane-kill-chain", spec.cwe],
                },
            }
        )

    results: List[Dict[str, Any]] = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL_MAP[f.severity],
                "message": {"text": f"{f.title}: {f.evidence}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {"startLine": max(1, int(f.line))},
                        }
                    }
                ],
                "properties": {
                    "pillar": f.pillar,
                    "severity": f.severity,
                    "cwe": f.cwe,
                    "compliance": f.compliance,
                    "ls_mapping": f.ls_mapping,
                },
            }
        )

    for kc in kill_chains:
        primary_uri = kc.affected_files[0] if kc.affected_files else "cross-plane-correlation"
        results.append(
            {
                "ruleId": kc.chain_id,
                "level": SARIF_LEVEL_MAP[kc.severity],
                "message": {
                    "text": (
                        f"CROSS-PLANE KILL CHAIN [{kc.chain_id}] {kc.title} — "
                        f"Triggered by rules: {', '.join(kc.matched_rules)}. {kc.description}"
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
                    "pillar": "CROSS_PLANE",
                    "severity": kc.severity,
                    "matched_rules": kc.matched_rules,
                    "affected_files": kc.affected_files,
                    "cwe": kc.cwe,
                    "compliance": kc.compliance,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeStudio-OTel-MCP-Sandbox-Gate",
                        "version": tool_version,
                        "informationUri": "https://laabestudio.com/security/otel-mcp-gateway-guard",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Unified OpenTelemetry PII, MCP Gateway & AI Agent Sandbox SARIF 2.1.0 Gate (51 Rules)"
    )
    parser.add_argument("target", help="Path to repository, config directory, or single manifest")
    parser.add_argument(
        "--fail-on",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default="HIGH",
        help="Minimum severity triggering fail-closed exit code 2 (default: HIGH)",
    )
    parser.add_argument(
        "--allow-kill-chains",
        action="store_true",
        help="Do not automatically block on active OM-KC01..OM-KC06 kill chains unless severity >= --fail-on",
    )
    parser.add_argument("--sarif-out", default="", help="Optional output path for OASIS SARIF 2.1.0 JSON")
    parser.add_argument("--json", action="store_true", help="Print JSON summary report to stdout")
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"ERROR: target path does not exist: {target}", file=sys.stderr)
        return 2

    findings, kill_chains = scan_all_planes(target)
    threshold = SEVERITY_ORDER[args.fail_on]
    blocking_findings = [f for f in findings if SEVERITY_ORDER[f.severity] >= threshold]
    blocking_chains = (
        [kc for kc in kill_chains if SEVERITY_ORDER[kc.severity] >= threshold]
        if args.allow_kill_chains
        else list(kill_chains)
    )
    blocked = bool(blocking_findings or blocking_chains)

    if args.sarif_out:
        sarif = build_sarif_report(findings, kill_chains)
        out_path = Path(args.sarif_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")

    if args.json:
        summary = {
            "target": str(target),
            "fail_on": args.fail_on,
            "total_rules_registered": len(get_all_rule_ids()),
            "total_findings": len(findings),
            "blocking_findings": len(blocking_findings),
            "active_kill_chains": [kc.chain_id for kc in kill_chains],
            "status": "BLOCKED" if blocked else "PASSED",
            "findings": [f.to_dict() for f in findings],
            "kill_chains": [kc.to_dict() for kc in kill_chains],
        }
        print(json.dumps(summary, indent=2))
    else:
        status = "BLOCKED" if blocked else "PASSED"
        print(
            f"[UNIFIED-OTEL-MCP-GATE] {status} | Target: {target} | "
            f"Findings: {len(findings)} (Blocking: {len(blocking_findings)}) | "
            f"Kill-Chains: {len(kill_chains)}"
        )
        for f in findings:
            print(f"  [{f.pillar}][{f.severity}] {f.rule_id} {f.file_path}:{f.line} — {f.title}")
        for kc in kill_chains:
            print(f"  [KILL-CHAIN][{kc.severity}] {kc.chain_id} ({', '.join(kc.matched_rules)}) — {kc.title}")

    return 2 if blocked else 0


if __name__ == "__main__":
    raise SystemExit(main())
