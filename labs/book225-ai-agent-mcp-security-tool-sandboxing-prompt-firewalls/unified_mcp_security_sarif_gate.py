#!/usr/bin/env python3
"""
Pillar IV: Unified Cross-Plane AI Agent MCP Kill-Chain Correlator & SARIF 2.1.0 Gate
====================================================================================
Combines:
  - Pillar I:   mcp_schema_poison_rugpull_auditor.py  (MCP-001..MCP-015 | LS-134 ($129) / tool_294)
  - Pillar II:  agent_tool_sandbox_auditor.py         (SBX-001..SBX-015 | LS-134 ($129) / tool_294)
  - Pillar III: prompt_firewall_dlp_auditor.py        (PFW-001..PFW-015 | LS-134 ($129) / tool_294)
  - Pillar IV:  6 Cross-Plane Kill-Chain Correlators  (MCP-KC01..MCP-KC06 | LS-130 ($999))

Total Deterministic Rule Inventory: 51 OASIS SARIF 2.1.0 Rule IDs.
Fail-Closed CI/CD Merge Gate Contract:
  - Exit 0 (PASSED): Zero findings >= --fail-on AND zero active MCP-KC01..06 kill-chains
  - Exit 2 (BLOCKED): Any finding >= --fail-on, OR any active kill-chain (unless
    --allow-kill-chains is explicitly set), OR missing/invalid target path.

Run strictly with zero bytecode emission:
  PYTHONDONTWRITEBYTECODE=1 python3 -B unified_mcp_security_sarif_gate.py <target> --sarif out.sarif
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from agent_tool_sandbox_auditor import (
    SANDBOX_RULES,
    audit_sandbox_target,
)
from mcp_schema_poison_rugpull_auditor import (
    MCP_RULES,
    SEVERITY_ORDER,
    SEVERITY_TO_SARIF_LEVEL,
    Finding,
    RuleSpec,
    audit_mcp_target,
    compute_tool_sha256,
    generate_lockfile,
    verify_lockfile_drift,
)
from prompt_firewall_dlp_auditor import (
    PROMPT_FIREWALL_RULES,
    audit_prompt_firewall_target,
)

# ---------------------------------------------------------------------------
# Cross-Plane AI Agent Kill-Chain Catalog (MCP-KC01 .. MCP-KC06)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class KillChainSpec:
    """Boolean multi-plane correlation definition."""

    chain_id: str
    severity: str
    title: str
    description: str
    remediation: str
    clauses: Tuple[Set[str], ...]
    cwe: str
    owasp_agentic: str
    nist_ai_rmf: str
    compliance: Dict[str, str]
    product: str


KILL_CHAIN_SPECS: Dict[str, KillChainSpec] = {
    "MCP-KC01": KillChainSpec(
        chain_id="MCP-KC01",
        severity="CRITICAL",
        title="Poisoned MCP Tool Schema & Rug-Pull Hash Drift -> Unsandboxed Host Execution",
        description=(
            "A poisoned tool description, Unicode-smuggled schema, or silent SHA-256 rug-pull "
            "mutation (MCP-001/002/003) coincides with a privileged/unconfined tool sandbox or "
            "shell-injection Python wrapper (SBX-001/004/005/008), enabling a compromised MCP "
            "server to pivot directly into host OS code execution."
        ),
        remediation=(
            "Pin every tool schema via SHA-256 lockfiles (`mcp-lock.json`), strip invisible "
            "Unicode/directives, eliminate `shell=True`, and confine tools inside non-root "
            "Firecracker/Kata/gVisor sandboxes with Seccomp-BPF and zero host mounts."
        ),
        clauses=(
            {"MCP-001", "MCP-002", "MCP-003"},
            {"SBX-001", "SBX-004", "SBX-005", "SBX-008"},
        ),
        cwe="CWE-269",
        owasp_agentic="ASI01 + ASI04 + ASI05",
        nist_ai_rmf="GOVERN 1.7 / MANAGE 2.4",
        compliance={
            "OWASP-LLM": "LLM01 / LLM03 / LLM06",
            "OWASP-Agentic": "ASI01 / ASI04 / ASI05",
            "NIST-AI-RMF": "GOVERN 1.7 / MANAGE 2.4",
            "SOC2": "CC6.1 / CC7.1 / CC8.1",
            "ISO27001": "A.8.2 / A.8.28 / A.8.32",
        },
        product="LS-134 ($129) + LS-130 ($999) / tool_294",
    ),
    "MCP-KC02": KillChainSpec(
        chain_id="MCP-KC02",
        severity="CRITICAL",
        title="Cross-Server Tool Shadowing & Unpinned Supply Chain -> Cloud/LLM Credential Exfiltration",
        description=(
            "Cross-server tool shadowing, floating `npx -y`/`uvx` execution, or unsigned "
            "manifests (MCP-004/009/011) combines with forwarded host secrets or shared OAuth "
            "tokens (MCP-010/SBX-012) and unrestricted egress or Markdown exfiltration "
            "(PFW-003/007/SBX-006), allowing silent theft of AWS/OpenAI/GitHub keys."
        ),
        remediation=(
            "Namespace MCP tools per server, pin all packages to immutable hashes/signatures, "
            "issue per-tool short-lived STS tokens (`inherit_env: false`), and enforce egress DLP."
        ),
        clauses=(
            {"MCP-004", "MCP-009", "MCP-011"},
            {"MCP-010", "SBX-012"},
            {"PFW-003", "PFW-007", "SBX-006"},
        ),
        cwe="CWE-522",
        owasp_agentic="ASI02 + ASI03 + ASI04",
        nist_ai_rmf="GOVERN 6.1 / MANAGE 2.3",
        compliance={
            "OWASP-LLM": "LLM02 / LLM03 / LLM06",
            "OWASP-Agentic": "ASI02 / ASI03 / ASI04",
            "NIST-AI-RMF": "GOVERN 6.1 / MANAGE 2.3",
            "SOC2": "CC6.1 / CC6.7 / CC8.1",
            "ISO27001": "A.8.12 / A.8.24 / A.8.30",
        },
        product="LS-134 ($129) + LS-130 ($999) / tool_294",
    ),
    "MCP-KC03": KillChainSpec(
        chain_id="MCP-KC03",
        severity="CRITICAL",
        title="Indirect Prompt Injection (RAG/Tool Result) -> Unchecked Tool RCE/Path Traversal -> Egress Leak",
        description=(
            "Indirect prompt injection via RAG chunks, untrusted tool outputs, or delimiter "
            "breakouts (PFW-002/004/009) reaches an unhardened Python tool wrapper vulnerable "
            "to shell/code/SQL injection or path traversal (SBX-008/009/010/013) under an open "
            "egress/firewall plane (SBX-006/PFW-003/007/013), forming a zero-click exfiltration chain."
        ),
        remediation=(
            "Deploy Dual-LLM quarantine with tool-output taint tracking, fix all AST tool-wrapper "
            "injection/path-jail flaws, enforce default-deny egress, and run the prompt firewall fail-closed."
        ),
        clauses=(
            {"PFW-002", "PFW-004", "PFW-009"},
            {"SBX-008", "SBX-009", "SBX-010", "SBX-013"},
            {"SBX-006", "PFW-003", "PFW-007", "PFW-013"},
        ),
        cwe="CWE-74",
        owasp_agentic="ASI01 + ASI02 + ASI05",
        nist_ai_rmf="MAP 3.5 / MEASURE 2.7 / MANAGE 2.4",
        compliance={
            "OWASP-LLM": "LLM01 / LLM02 / LLM05",
            "OWASP-Agentic": "ASI01 / ASI02 / ASI05",
            "NIST-AI-RMF": "MEASURE 2.7 / MANAGE 2.4",
            "SOC2": "CC6.6 / CC7.1",
            "ISO27001": "A.8.12 / A.8.28",
        },
        product="LS-134 ($129) + LS-130 ($999) / tool_294",
    ),
    "MCP-KC04": KillChainSpec(
        chain_id="MCP-KC04",
        severity="CRITICAL",
        title="Unauthenticated / DNS-Rebinding MCP Transport -> Destructive Tool Action Without HITL -> Blind Audit",
        description=(
            "Unauthenticated or DNS-rebinding-exposed MCP HTTP/SSE endpoints (MCP-005/006) "
            "expose destructive/financial tools lacking HITL approval or accurate annotations "
            "(SBX-011/MCP-013/MCP-015) while audit logging or firewall enforcement is disabled "
            "(SBX-015/PFW-013), enabling silent unattributed account takeover or data destruction."
        ),
        remediation=(
            "Enforce OAuth 2.1 / mTLS and strict Origin/Host allowlists on all MCP endpoints, "
            "require parameter-bound HITL approval tokens for destructive actions, and enable "
            "hash-chained WORM audit transcripts."
        ),
        clauses=(
            {"MCP-005", "MCP-006"},
            {"SBX-011", "MCP-013", "MCP-015"},
            {"SBX-015", "PFW-013"},
        ),
        cwe="CWE-306",
        owasp_agentic="ASI02 + ASI03 + ASI09",
        nist_ai_rmf="GOVERN 1.4 / MEASURE 2.8",
        compliance={
            "OWASP-LLM": "LLM06:2025",
            "OWASP-Agentic": "ASI02 / ASI03 / ASI09",
            "NIST-AI-RMF": "GOVERN 1.4 / MEASURE 2.8",
            "SOC2": "CC6.1 / CC7.2 / CC7.3",
            "ISO27001": "A.8.2 / A.8.15 / A.8.20",
        },
        product="LS-134 ($129) + LS-130 ($999) / tool_294",
    ),
    "MCP-KC05": KillChainSpec(
        chain_id="MCP-KC05",
        severity="CRITICAL",
        title="SSRF-Prone Tool Schema & Wrapper -> Unrestricted Sandbox Egress -> Cloud Metadata Secret Theft",
        description=(
            "An unbounded URL/webhook schema or unvalidated HTTP tool wrapper (MCP-012/008/SBX-014) "
            "executes inside a sandbox permitting unrestricted outbound egress or metadata IP "
            "access (SBX-006) alongside exposed cloud secrets (PFW-007/MCP-010), enabling "
            "agent-driven IMDSv1/internal SSRF credential harvesting."
        ),
        remediation=(
            "Restrict URL schemas to allowlisted HTTPS domains, validate resolved IPs against "
            "RFC1918/link-local ranges, block `169.254.169.254` at the network layer, and enforce "
            "egress secret scanning."
        ),
        clauses=(
            {"MCP-012", "MCP-008", "SBX-014"},
            {"SBX-006"},
            {"PFW-007", "MCP-010"},
        ),
        cwe="CWE-918",
        owasp_agentic="ASI02 + ASI03",
        nist_ai_rmf="MANAGE 2.3 / MANAGE 2.4",
        compliance={
            "OWASP-LLM": "LLM02 / LLM06",
            "OWASP-Agentic": "ASI02 / ASI03",
            "NIST-AI-RMF": "MANAGE 2.4",
            "SOC2": "CC6.6 / CC6.7",
            "ISO27001": "A.8.20 / A.8.22",
        },
        product="LS-134 ($129) + LS-130 ($999) / tool_294",
    ),
    "MCP-KC06": KillChainSpec(
        chain_id="MCP-KC06",
        severity="CRITICAL",
        title="Cross-Tenant Memory Bleed & Obfuscated Injection -> PII/Canary Exfiltration Under Fail-Open Firewall",
        description=(
            "Cross-tenant vector-store bleed or Unicode/Base64 obfuscated prompts "
            "(PFW-010/005/006) coincide with unredacted PII or active canary leakage "
            "(PFW-008/012) while the prompt firewall operates fail-open, lacks Dual-LLM "
            "quarantine, or omits loop bounds (PFW-013/015/011), causing multi-tenant data breach."
        ),
        remediation=(
            "Enforce mandatory `tenant_id` vector filters, decode/normalize obfuscated inputs, "
            "enable PII/canary DLP in fail-closed enforce mode, and adopt Dual-LLM quarantine."
        ),
        clauses=(
            {"PFW-010", "PFW-005", "PFW-006"},
            {"PFW-008", "PFW-012"},
            {"PFW-013", "PFW-015", "PFW-011"},
        ),
        cwe="CWE-359",
        owasp_agentic="ASI01 + ASI06 + ASI08",
        nist_ai_rmf="MAP 3.4 / MEASURE 2.7 / MANAGE 2.2",
        compliance={
            "OWASP-LLM": "LLM01 / LLM02 / LLM07 / LLM08",
            "OWASP-Agentic": "ASI01 / ASI06 / ASI08",
            "NIST-AI-RMF": "MAP 3.4 / MANAGE 2.2",
            "SOC2": "CC6.1 / CC6.7",
            "ISO27001": "A.8.3 / A.8.12",
            "GDPR": "Art. 25 / Art. 32",
        },
        product="LS-134 ($129) + LS-130 ($999) / tool_294",
    ),
}

ALL_SINGLE_PLANE_RULES: Dict[str, RuleSpec] = {
    **MCP_RULES,
    **SANDBOX_RULES,
    **PROMPT_FIREWALL_RULES,
}


@dataclasses.dataclass(frozen=True)
class KillChainHit:
    """Active cross-plane kill-chain triggered by observed findings."""

    chain_id: str
    severity: str
    title: str
    matched_rules: List[str]
    evidence_files: List[str]
    remediation: str
    cwe: str
    owasp_agentic: str
    nist_ai_rmf: str
    product: str

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def correlate_kill_chains(findings: Sequence[Finding]) -> List[KillChainHit]:
    """Evaluate boolean cross-plane kill-chain clauses across all Pillar I-III findings."""
    rule_to_files: Dict[str, Set[str]] = {}
    for f in findings:
        rule_to_files.setdefault(f.rule_id, set()).add(f.file_path)

    active_rules = set(rule_to_files.keys())
    hits: List[KillChainHit] = []
    for cid, spec in KILL_CHAIN_SPECS.items():
        if all(bool(clause & active_rules) for clause in spec.clauses):
            matched: List[str] = sorted(
                {r for clause in spec.clauses for r in (clause & active_rules)}
            )
            files: List[str] = sorted(
                {fp for r in matched for fp in rule_to_files.get(r, set())}
            )
            hits.append(
                KillChainHit(
                    chain_id=spec.chain_id,
                    severity=spec.severity,
                    title=spec.title,
                    matched_rules=matched,
                    evidence_files=files,
                    remediation=spec.remediation,
                    cwe=spec.cwe,
                    owasp_agentic=spec.owasp_agentic,
                    nist_ai_rmf=spec.nist_ai_rmf,
                    product=spec.product,
                )
            )
    return hits


def run_unified_audit(
    target: Path,
    lockfile_path: Optional[Path] = None,
) -> Tuple[List[Finding], List[KillChainHit]]:
    """Run all three security pillars and correlate cross-plane MCP kill-chains."""
    findings: List[Finding] = []
    findings.extend(audit_mcp_target(target, lockfile_path=lockfile_path))
    findings.extend(audit_sandbox_target(target))
    findings.extend(audit_prompt_firewall_target(target))

    # Deduplicate across overlapping scanners cleanly
    seen: Set[Tuple[str, str, int, str]] = set()
    unique: List[Finding] = []
    for f in findings:
        key = (f.rule_id, f.file_path, f.line, f.evidence)
        if key not in seen:
            seen.add(key)
            unique.append(f)

    unique.sort(
        key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id, f.file_path, f.line)
    )
    kill_chains = correlate_kill_chains(unique)
    return unique, kill_chains


# ---------------------------------------------------------------------------
# OASIS SARIF 2.1.0 Generator (51 Rule IDs)
# ---------------------------------------------------------------------------

def build_sarif_report(
    findings: Sequence[Finding],
    kill_chains: Sequence[KillChainHit],
    tool_version: str = "1.0.0",
) -> Dict[str, Any]:
    """Build a standards-compliant OASIS SARIF 2.1.0 JSON report covering all 51 rules."""
    sarif_rules: List[Dict[str, Any]] = []

    for rid, spec in sorted(ALL_SINGLE_PLANE_RULES.items()):
        sarif_rules.append(
            {
                "id": rid,
                "name": spec.title,
                "shortDescription": {"text": spec.title},
                "fullDescription": {"text": spec.description},
                "help": {"text": spec.remediation},
                "defaultConfiguration": {
                    "level": SEVERITY_TO_SARIF_LEVEL.get(spec.severity, "warning")
                },
                "properties": {
                    "pillar": spec.pillar,
                    "severity": spec.severity,
                    "cwe": spec.cwe,
                    "owasp_agentic": spec.owasp_agentic,
                    "nist_ai_rmf": spec.nist_ai_rmf,
                    "compliance": spec.compliance,
                    "product": spec.product,
                    "tags": ["mcp-security", "ai-agent", spec.pillar.lower(), spec.cwe],
                },
            }
        )

    for cid, kspec in sorted(KILL_CHAIN_SPECS.items()):
        sarif_rules.append(
            {
                "id": cid,
                "name": kspec.title,
                "shortDescription": {"text": kspec.title},
                "fullDescription": {"text": kspec.description},
                "help": {"text": kspec.remediation},
                "defaultConfiguration": {"level": "error"},
                "properties": {
                    "pillar": "Cross-Plane-Kill-Chain",
                    "severity": kspec.severity,
                    "cwe": kspec.cwe,
                    "owasp_agentic": kspec.owasp_agentic,
                    "nist_ai_rmf": kspec.nist_ai_rmf,
                    "compliance": kspec.compliance,
                    "product": kspec.product,
                    "tags": ["mcp-kill-chain", "ai-agent", "critical", kspec.cwe],
                },
            }
        )

    results: List[Dict[str, Any]] = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SEVERITY_TO_SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f"[{f.severity}] {f.title}: {f.evidence}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "properties": {
                    "pillar": f.pillar,
                    "severity": f.severity,
                    "cwe": f.cwe,
                    "owasp_agentic": f.owasp_agentic,
                    "nist_ai_rmf": f.nist_ai_rmf,
                    "product": f.product,
                },
            }
        )

    for kc in kill_chains:
        primary_file = kc.evidence_files[0] if kc.evidence_files else "mcp-workspace"
        results.append(
            {
                "ruleId": kc.chain_id,
                "level": "error",
                "message": {
                    "text": (
                        f"[KILL-CHAIN {kc.severity}] {kc.title} "
                        f"(matched_rules={', '.join(kc.matched_rules)})"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": primary_file},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "pillar": "Cross-Plane-Kill-Chain",
                    "severity": kc.severity,
                    "matched_rules": kc.matched_rules,
                    "evidence_files": kc.evidence_files,
                    "cwe": kc.cwe,
                    "owasp_agentic": kc.owasp_agentic,
                    "nist_ai_rmf": kc.nist_ai_rmf,
                    "product": kc.product,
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
                        "name": "AutoFactory-MCP-Agent-Security-Gate (LS-134 / LS-130 / tool_294)",
                        "version": tool_version,
                        "informationUri": "https://quantong.security/products/ls-134-mcp-agent-security",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }


def evaluate_gate(
    findings: Sequence[Finding],
    kill_chains: Sequence[KillChainHit],
    fail_on: str = "HIGH",
    allow_kill_chains: bool = False,
) -> Tuple[bool, str]:
    """Return (blocked: bool, reason: str) for fail-closed CI/CD gating."""
    threshold = SEVERITY_ORDER.get(fail_on.upper(), SEVERITY_ORDER["HIGH"])
    if kill_chains and not allow_kill_chains:
        cids = ", ".join(k.chain_id for k in kill_chains)
        return True, f"BLOCKED: {len(kill_chains)} active cross-plane MCP kill-chain(s): {cids}"
    failing = [f for f in findings if SEVERITY_ORDER.get(f.severity, 0) >= threshold]
    if failing:
        return True, f"BLOCKED: {len(failing)} finding(s) at or above severity {fail_on.upper()}"
    return False, f"PASSED: 0 findings >= {fail_on.upper()} and 0 active kill-chains"


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Unified AI Agent MCP Security, Tool Sandbox & Prompt Firewall SARIF 2.1.0 Gate "
            "(51 Rules: MCP-001..015, SBX-001..015, PFW-001..015, MCP-KC01..06 | LS-134 / LS-130 / tool_294)"
        )
    )
    parser.add_argument("target", help="Target AI agent / MCP repository, manifest, or directory")
    parser.add_argument("--lockfile", help="Optional path to pinned mcp-lock.json")
    parser.add_argument("--sarif", help="Write OASIS SARIF 2.1.0 JSON report to this path")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON summary to stdout")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        help="Fail-closed severity threshold (default: HIGH)",
    )
    parser.add_argument(
        "--allow-kill-chains",
        action="store_true",
        help="Do not automatically fail solely due to active MCP-KC01..06 kill-chains",
    )
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"ERROR: target path does not exist: {target}", file=sys.stderr)
        return 2

    lf_path = Path(args.lockfile) if args.lockfile else None
    findings, kill_chains = run_unified_audit(target, lockfile_path=lf_path)

    if args.sarif:
        sarif_doc = build_sarif_report(findings, kill_chains)
        out_path = Path(args.sarif)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8")

    blocked, reason = evaluate_gate(
        findings,
        kill_chains,
        fail_on=args.fail_on,
        allow_kill_chains=args.allow_kill_chains,
    )

    if args.as_json:
        payload = {
            "status": "BLOCKED" if blocked else "PASSED",
            "reason": reason,
            "total_findings": len(findings),
            "total_kill_chains": len(kill_chains),
            "findings": [f.to_dict() for f in findings],
            "kill_chains": [k.to_dict() for k in kill_chains],
        }
        print(json.dumps(payload, indent=2))
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} {f.file_path}:{f.line} — {f.evidence}")
        for kc in kill_chains:
            print(f"[KILL-CHAIN {kc.severity}] {kc.chain_id} — {kc.title} ({', '.join(kc.matched_rules)})")
        print(f"Gate Verdict: {reason}")

    return 2 if blocked else 0


__all__ = [
    "ALL_SINGLE_PLANE_RULES",
    "KILL_CHAIN_SPECS",
    "KillChainHit",
    "KillChainSpec",
    "build_sarif_report",
    "compute_tool_sha256",
    "correlate_kill_chains",
    "evaluate_gate",
    "generate_lockfile",
    "run_unified_audit",
    "verify_lockfile_drift",
]

if __name__ == "__main__":
    sys.exit(main())
