"""Unified 6-Domain Enterprise DevSecOps Control Plane & SARIF 2.1.0 Gate.

Orchestrates all 60 domain compliance rules across Cloud IAM/SCP, Kubernetes/GitOps,
Lakehouse/DB, Edge WAF/Zero Trust, AI Agent/MCP Boundaries, and Five-Framework
Compliance Evidence, correlates 8 Cross-Domain Enterprise Kill-Chains
(ENT-KC-001..ENT-KC-008), computes deterministic SHA-256 evidence fingerprints
and a 0-100 risk score, and emits OASIS SARIF 2.1.0 reports with Fail-Closed
CI/CD exit code semantics.

Zero third-party dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

from ai_agent_boundary_auditor import AI_RULES, audit_ai_agent_boundary
from cloud_iam_scp_auditor import IAM_RULES, audit_cloud_iam_scp
from compliance_evidence_auditor import COMP_RULES, audit_compliance_evidence
from core_engine import (
    ALL_FRAMEWORKS,
    ENGINE_NAME,
    ENGINE_VERSION,
    SARIF_SCHEMA_URI,
    SEVERITY_ORDER,
    SEVERITY_WEIGHTS,
    DomainAuditResult,
    Finding,
    RuleSpec,
    compute_bundle_sha256,
    load_config_file,
    make_finding,
)
from edge_waf_zerotrust_auditor import EDGE_RULES, audit_edge_waf_zerotrust
from k8s_gitops_auditor import K8S_RULES, audit_k8s_gitops
from lakehouse_db_auditor import DATA_RULES, audit_lakehouse_db


@dataclass(frozen=True)
class KillChainSpec:
    """Definition of a cross-domain enterprise kill-chain correlation rule."""

    rule: RuleSpec
    source_triggers: FrozenSet[str]
    target_triggers: FrozenSet[str]
    attack_path: str


KILL_CHAIN_SPECS: Tuple[KillChainSpec, ...] = (
    KillChainSpec(
        rule=RuleSpec(
            rule_id="ENT-KC-001",
            domain="cross_domain_kill_chain",
            title="Kill-Chain: Edge-to-Lakehouse Data Exfiltration Path",
            severity="CRITICAL",
            description=(
                "An exposed Edge perimeter (WAF disabled, origin cloaking absent, or "
                "Zero Trust bypass) paired with Lakehouse public exposure or missing "
                "RLS/DDM creates a direct external-to-warehouse exfiltration path."
            ),
            remediation=(
                "Enforce Edge WAF blocking + Outbound Tunnel Origin Cloaking while "
                "locking Lakehouse behind PrivateLink with mandatory DDM and RLS."
            ),
            frameworks={
                "SOC2_Type_II": ("CC6.1", "CC6.6", "C1.1"),
                "ISO_27001_2022": ("A.8.20", "A.8.11"),
                "HIPAA": ("164.312(e)(1)", "164.514(b)"),
                "PCI_DSS_4_0": ("1.2.1", "6.4.1", "3.4.1"),
                "EU_AI_Act": ("Art.10", "Art.15"),
            },
            cwe="CWE-284",
            tool_ref="LS-115",
        ),
        source_triggers=frozenset({"ENT-EDGE-003", "ENT-EDGE-005", "ENT-EDGE-006"}),
        target_triggers=frozenset({"ENT-DATA-002", "ENT-DATA-003", "ENT-DATA-005"}),
        attack_path="Edge WAF/Origin Exposure -> Lakehouse Unmasked/Public Data",
    ),
    KillChainSpec(
        rule=RuleSpec(
            rule_id="ENT-KC-002",
            domain="cross_domain_kill_chain",
            title="Kill-Chain: GitOps-to-Cloud IAM Admin Takeover Path",
            severity="CRITICAL",
            description=(
                "Unrestricted ArgoCD/CI supply-chain gaps combined with wildcard OIDC "
                "sub claims, *:* IAM policies, or unconstrained iam:PassRole permit "
                "malicious Git commits to seize Cloud Account Administrator control."
            ),
            remediation=(
                "Lock ArgoCD AppProjects to explicit repos with Cosign/SLSA L3 gates "
                "and pin OIDC sub claims while removing wildcard IAM & PassRole chains."
            ),
            frameworks={
                "SOC2_Type_II": ("CC6.1", "CC8.1"),
                "ISO_27001_2022": ("A.8.2", "A.8.32"),
                "HIPAA": ("164.312(a)(1)", "164.312(d)"),
                "PCI_DSS_4_0": ("6.4.1", "7.2.1"),
                "EU_AI_Act": ("Art.15",),
            },
            cwe="CWE-269",
            tool_ref="LS-117",
        ),
        source_triggers=frozenset({"ENT-K8S-005", "ENT-K8S-006", "ENT-K8S-007", "ENT-K8S-008"}),
        target_triggers=frozenset({"ENT-IAM-003", "ENT-IAM-005", "ENT-IAM-008"}),
        attack_path="GitOps/CI Supply Chain Compromise -> Cloud IAM Admin Takeover",
    ),
    KillChainSpec(
        rule=RuleSpec(
            rule_id="ENT-KC-003",
            domain="cross_domain_kill_chain",
            title="Kill-Chain: AI Agent-to-PII Silent Exfiltration Path",
            severity="CRITICAL",
            description=(
                "Prompt-injectable AI agents with unrestricted egress, shell tools, or "
                "missing output DLP querying unmasked PII or over-privileged data roles "
                "enable automated zero-click enterprise PII exfiltration."
            ),
            remediation=(
                "Deploy RAG Prompt-Injection Firewalls, strict egress allowlists, "
                "output DLP redaction, and mandatory Lakehouse DDM policies."
            ),
            frameworks={
                "SOC2_Type_II": ("CC6.1", "C1.1"),
                "ISO_27001_2022": ("A.8.11", "A.8.12"),
                "HIPAA": ("164.514(b)", "164.312(e)(1)"),
                "PCI_DSS_4_0": ("3.3.1", "6.2.4"),
                "EU_AI_Act": ("Art.10", "Art.15"),
            },
            cwe="CWE-200",
            tool_ref="tool_249",
        ),
        source_triggers=frozenset({"ENT-AI-001", "ENT-AI-002", "ENT-AI-003", "ENT-AI-006"}),
        target_triggers=frozenset({"ENT-DATA-001", "ENT-DATA-002"}),
        attack_path="Prompt Injection / Agent Boundary Failure -> Lakehouse PII Exfiltration",
    ),
    KillChainSpec(
        rule=RuleSpec(
            rule_id="ENT-KC-004",
            domain="cross_domain_kill_chain",
            title="Kill-Chain: Kubernetes-to-KMS Cryptographic Key Exfiltration Path",
            severity="CRITICAL",
            description=(
                "Privileged containers, cluster-admin bindings, or plaintext Kubernetes "
                "secrets combined with permissive KMS key policies or missing CMK "
                "controls allow cluster intruders to decrypt cross-account data vaults."
            ),
            remediation=(
                "Enforce PSS Restricted + zero cluster-admin + CSI secret mounts and "
                "enforce least-privilege KMS key policies with kms:ViaService scoping."
            ),
            frameworks={
                "SOC2_Type_II": ("CC6.1", "CC6.7"),
                "ISO_27001_2022": ("A.8.2", "A.8.24"),
                "HIPAA": ("164.312(a)(2)(iv)",),
                "PCI_DSS_4_0": ("3.5.1", "3.6.1"),
                "EU_AI_Act": ("Art.15",),
            },
            cwe="CWE-320",
            tool_ref="tool_246",
        ),
        source_triggers=frozenset({"ENT-K8S-001", "ENT-K8S-004", "ENT-K8S-010"}),
        target_triggers=frozenset({"ENT-IAM-009", "ENT-IAM-003", "ENT-DATA-004"}),
        attack_path="Privileged K8s Workload -> Permissive KMS / Unprotected Data Keys",
    ),
    KillChainSpec(
        rule=RuleSpec(
            rule_id="ENT-KC-005",
            domain="cross_domain_kill_chain",
            title="Kill-Chain: No-SCP-to-Shadow AI Governance Collapse Path",
            severity="CRITICAL",
            description=(
                "Missing AWS Organizations SCPs or IAM permissions boundaries paired "
                "with unpinned models, static agent keys, or disabled tool audit logs "
                "enable ungoverned Shadow AI deployment across cloud accounts."
            ),
            remediation=(
                "Enforce Org SCP guardrails + IAM permissions boundaries and mandate "
                "pinned model SHA-256 digests, ephemeral agent tokens, and WORM logging."
            ),
            frameworks={
                "SOC2_Type_II": ("CC6.1", "CC7.2"),
                "ISO_27001_2022": ("A.5.15", "A.8.15"),
                "HIPAA": ("164.312(b)",),
                "PCI_DSS_4_0": ("7.2.1", "10.2.1"),
                "EU_AI_Act": ("Art.9", "Art.12", "Art.15"),
            },
            cwe="CWE-269",
            tool_ref="LS-115",
        ),
        source_triggers=frozenset({"ENT-IAM-001", "ENT-IAM-002"}),
        target_triggers=frozenset({"ENT-AI-005", "ENT-AI-007", "ENT-AI-008"}),
        attack_path="Missing Org SCP / Boundaries -> Unaudited Shadow AI Deployment",
    ),
    KillChainSpec(
        rule=RuleSpec(
            rule_id="ENT-KC-006",
            domain="cross_domain_kill_chain",
            title="Kill-Chain: Unmasked PII-to-HIPAA Breach & Audit Blindness Path",
            severity="CRITICAL",
            description=(
                "Unmasked PII or missing tenant RLS coupled with absent HIPAA BAA/ePHI "
                "proof, missing ACCESS_HISTORY retention, or unscrubbed edge logs "
                "produces reportable HIPAA violations with unprovable breach scope."
            ),
            remediation=(
                "Enable Lakehouse DDM/RLS, retain ACCESS_HISTORY >= 365 days, scrub "
                "edge telemetry PII, and maintain continuous HIPAA BAA/encryption proof."
            ),
            frameworks={
                "SOC2_Type_II": ("C1.1", "CC7.2"),
                "ISO_27001_2022": ("A.5.31", "A.8.11"),
                "HIPAA": ("164.308(b)(1)", "164.312(b)", "164.514(b)"),
                "PCI_DSS_4_0": ("3.3.1", "10.5.1"),
                "EU_AI_Act": ("Art.10", "Art.12"),
            },
            cwe="CWE-359",
            tool_ref="LS-116",
        ),
        source_triggers=frozenset({"ENT-DATA-002", "ENT-DATA-003"}),
        target_triggers=frozenset({"ENT-COMP-005", "ENT-DATA-010", "ENT-EDGE-010"}),
        attack_path="Unmasked PII / Missing RLS -> HIPAA ePHI Breach & Forensic Blindness",
    ),
    KillChainSpec(
        rule=RuleSpec(
            rule_id="ENT-KC-007",
            domain="cross_domain_kill_chain",
            title="Kill-Chain: WAF-Off-to-PCI-DSS 4.0 CDE Compromise Path",
            severity="CRITICAL",
            description=(
                "Disabled Edge WAF, legacy TLS, or absent API Shield validation paired "
                "with missing PCI-DSS 4.0 CDE segmentation/ASV evidence or weak database "
                "TLS exposes cardholder environments to direct Layer 7 compromise."
            ),
            remediation=(
                "Enforce Full(Strict) TLS 1.3 + blocking Edge WAF + API Shield schema "
                "validation and verify quarterly ASV scans and CDE segmentation."
            ),
            frameworks={
                "SOC2_Type_II": ("CC6.6", "CC6.7"),
                "ISO_27001_2022": ("A.8.20", "A.8.24"),
                "HIPAA": ("164.312(e)(2)(ii)",),
                "PCI_DSS_4_0": ("1.2.1", "4.2.1", "6.4.2", "11.3.2"),
                "EU_AI_Act": ("Art.15",),
            },
            cwe="CWE-693",
            tool_ref="tool_248",
        ),
        source_triggers=frozenset({"ENT-EDGE-001", "ENT-EDGE-003", "ENT-EDGE-008"}),
        target_triggers=frozenset({"ENT-COMP-006", "ENT-DATA-009"}),
        attack_path="Edge WAF/TLS/API Shield Gap -> PCI-DSS 4.0 CDE Breach",
    ),
    KillChainSpec(
        rule=RuleSpec(
            rule_id="ENT-KC-008",
            domain="cross_domain_kill_chain",
            title="Kill-Chain: Configuration Drift-to-EU AI Act Regulatory Violation Path",
            severity="CRITICAL",
            description=(
                "Autonomous high-risk AI agents missing HITL gates or human override "
                "switches combined with untracked production drift, unanchored evidence, "
                "or incomplete EU AI Act conformity dossiers trigger statutory penalties."
            ),
            remediation=(
                "Enforce HITL write gates, tested human kill-switches, peer-approved "
                "change tickets, SHA-256 WORM anchoring, and EU AI Act Art. 9/12/14/15 packs."
            ),
            frameworks={
                "SOC2_Type_II": ("CC8.1", "CC3.2"),
                "ISO_27001_2022": ("A.5.31", "A.8.32"),
                "HIPAA": ("164.308(a)(8)",),
                "PCI_DSS_4_0": ("6.5.1", "12.3.1"),
                "EU_AI_Act": ("Art.9", "Art.12", "Art.14", "Art.15"),
            },
            cwe="CWE-693",
            tool_ref="tool_250",
        ),
        source_triggers=frozenset({"ENT-AI-004", "ENT-AI-010"}),
        target_triggers=frozenset({"ENT-COMP-001", "ENT-COMP-002", "ENT-COMP-007"}),
        attack_path="High-Risk AI Control Gap -> Change Drift & EU AI Act Statutory Breach",
    ),
)


def get_all_domain_rules() -> Tuple[RuleSpec, ...]:
    """Return all 60 domain rules in canonical order."""
    return IAM_RULES + K8S_RULES + DATA_RULES + EDGE_RULES + AI_RULES + COMP_RULES


def get_all_rules() -> Tuple[RuleSpec, ...]:
    """Return all 68 rules (60 domain rules + 8 cross-domain kill-chains)."""
    return get_all_domain_rules() + tuple(kc.rule for kc in KILL_CHAIN_SPECS)


def load_unified_target(target_path: Path) -> Tuple[Dict[str, Any], str]:
    """Load either a single unified JSON file or a directory of per-domain configs."""
    if not target_path.exists():
        raise FileNotFoundError(f"Target path not found: {target_path}")
    if target_path.is_file():
        return load_config_file(target_path)

    if not target_path.is_dir():
        raise ValueError(f"Unsupported target path type: {target_path}")

    merged: Dict[str, Any] = {}
    filename_map = {
        "cloud_iam": "cloud_iam",
        "iam": "cloud_iam",
        "k8s": "k8s_gitops",
        "gitops": "k8s_gitops",
        "lakehouse": "lakehouse_db",
        "database": "lakehouse_db",
        "edge": "edge_waf_zerotrust",
        "waf": "edge_waf_zerotrust",
        "ai": "ai_agent_boundary",
        "mcp": "ai_agent_boundary",
        "compliance": "compliance_evidence",
        "evidence": "compliance_evidence",
    }
    json_files = sorted(target_path.glob("*.json"))
    if not json_files:
        raise ValueError(f"No .json configuration files found in directory: {target_path}")

    for jf in json_files:
        data, _ = load_config_file(jf)
        stem = jf.stem.lower()
        matched_section: Optional[str] = None
        for token, sec_name in filename_map.items():
            if token in stem:
                matched_section = sec_name
                break
        if matched_section and matched_section not in data:
            merged[matched_section] = data
        else:
            merged.update(data)
    return merged, str(target_path.name)


def evaluate_kill_chains(
    domain_findings: Sequence[Finding],
    artifact_uri: str = "enterprise_bundle.json",
) -> List[Finding]:
    """Correlate triggered rule IDs across domains to detect 8 kill-chains."""
    triggered_ids = {f.rule_id for f in domain_findings}
    kc_findings: List[Finding] = []
    for kc in KILL_CHAIN_SPECS:
        matched_sources = sorted(triggered_ids.intersection(kc.source_triggers))
        matched_targets = sorted(triggered_ids.intersection(kc.target_triggers))
        if matched_sources and matched_targets:
            kc_findings.append(
                make_finding(
                    kc.rule,
                    resource=f"kill-chain:{kc.rule.rule_id}",
                    message=(
                        f"Cross-domain kill-chain '{kc.attack_path}' triggered via "
                        f"source={matched_sources} -> target={matched_targets}."
                    ),
                    artifact_uri=artifact_uri,
                    evidence={
                        "attack_path": kc.attack_path,
                        "matched_sources": matched_sources,
                        "matched_targets": matched_targets,
                    },
                )
            )
    return kc_findings


def compute_risk_score(
    domain_findings: Sequence[Finding],
    kill_chain_findings: Sequence[Finding],
) -> int:
    """Compute a deterministic 0-100 enterprise risk score."""
    raw = sum(SEVERITY_WEIGHTS.get(f.severity, 1) for f in domain_findings)
    raw += len(kill_chain_findings) * 25
    return min(100, raw)


def build_framework_summary(
    all_domain_rules: Sequence[RuleSpec],
    domain_findings: Sequence[Finding],
) -> Dict[str, Dict[str, Any]]:
    """Summarize pass/fail posture per compliance framework across all 60 domain rules."""
    failed_rule_ids = {f.rule_id for f in domain_findings}
    summary: Dict[str, Dict[str, Any]] = {}
    for fw in ALL_FRAMEWORKS:
        mapped = [r.rule_id for r in all_domain_rules if fw in r.frameworks]
        failed = [rid for rid in mapped if rid in failed_rule_ids]
        passed = [rid for rid in mapped if rid not in failed_rule_ids]
        pass_rate = round((len(passed) / len(mapped)) * 100.0, 2) if mapped else 100.0
        summary[fw] = {
            "total_mapped_rules": len(mapped),
            "passed_count": len(passed),
            "failed_count": len(failed),
            "failed_rules": failed,
            "compliance_percentage": pass_rate,
            "status": "COMPLIANT" if not failed else "NON_COMPLIANT",
        }
    return summary


def run_unified_audit(
    config: Dict[str, Any],
    artifact_uri: str = "enterprise_bundle.json",
) -> Dict[str, Any]:
    """Execute all 6 domain auditors + 8 kill-chain correlators and assemble SARIF 2.1.0."""
    domain_results: List[DomainAuditResult] = [
        audit_cloud_iam_scp(config, artifact_uri),
        audit_k8s_gitops(config, artifact_uri),
        audit_lakehouse_db(config, artifact_uri),
        audit_edge_waf_zerotrust(config, artifact_uri),
        audit_ai_agent_boundary(config, artifact_uri),
        audit_compliance_evidence(config, artifact_uri),
    ]

    domain_findings: List[Finding] = []
    for dr in domain_results:
        domain_findings.extend(dr.findings)

    kill_chain_findings = evaluate_kill_chains(domain_findings, artifact_uri)
    all_findings = domain_findings + kill_chain_findings
    all_domain_rules = get_all_domain_rules()
    all_rules = get_all_rules()

    risk_score = compute_risk_score(domain_findings, kill_chain_findings)
    framework_summary = build_framework_summary(all_domain_rules, domain_findings)

    has_crit_or_high = any(f.severity in ("CRITICAL", "HIGH") for f in domain_findings)
    if kill_chain_findings or has_crit_or_high:
        posture = "BLOCKED"
    elif domain_findings:
        posture = "CONDITIONAL"
    else:
        posture = "PASS"

    severity_counts = {
        sev: sum(1 for f in all_findings if f.severity == sev)
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    }

    evidence_bundle_sha256 = compute_bundle_sha256(
        {
            "domains": {dr.domain: dr.evidence_sha256 for dr in domain_results},
            "kill_chains": [f.fingerprint_sha256 for f in kill_chain_findings],
            "risk_score": risk_score,
        }
    )

    sarif_report: Dict[str, Any] = {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": ENGINE_NAME,
                        "version": ENGINE_VERSION,
                        "semanticVersion": ENGINE_VERSION,
                        "informationUri": "https://enterprise-devsecops-bible.internal/200th-edition",
                        "rules": [r.to_sarif_rule() for r in all_rules],
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "exitCode": 2 if posture == "BLOCKED" else 0,
                        "properties": {
                            "target": artifact_uri,
                            "domainsEvaluated": len(domain_results),
                            "domainRulesCount": len(all_domain_rules),
                            "killChainRulesCount": len(KILL_CHAIN_SPECS),
                        },
                    }
                ],
                "results": [f.to_sarif_result() for f in all_findings],
                "properties": {
                    "risk_score": risk_score,
                    "compliance_posture": posture,
                    "evidence_bundle_sha256": evidence_bundle_sha256,
                    "kill_chains_triggered": [f.rule_id for f in kill_chain_findings],
                    "severity_counts": severity_counts,
                    "framework_summary": framework_summary,
                },
            }
        ],
    }

    summary_report: Dict[str, Any] = {
        "engine": ENGINE_NAME,
        "version": ENGINE_VERSION,
        "target": artifact_uri,
        "risk_score": risk_score,
        "compliance_posture": posture,
        "evidence_bundle_sha256": evidence_bundle_sha256,
        "total_rules_evaluated": len(all_domain_rules),
        "total_kill_chains_evaluated": len(KILL_CHAIN_SPECS),
        "domain_findings_count": len(domain_findings),
        "kill_chains_triggered_count": len(kill_chain_findings),
        "kill_chains_triggered": [f.rule_id for f in kill_chain_findings],
        "severity_counts": severity_counts,
        "framework_summary": framework_summary,
        "domains": {dr.domain: dr.to_dict() for dr in domain_results},
        "kill_chain_findings": [f.to_dict() for f in kill_chain_findings],
    }

    return {
        "summary": summary_report,
        "sarif": sarif_report,
    }


def determine_exit_code(summary: Dict[str, Any], fail_on: str = "HIGH") -> int:
    """Fail-Closed exit code gate: returns 2 if kill-chain triggered or severity >= fail_on."""
    if summary.get("kill_chains_triggered_count", 0) > 0:
        return 2
    threshold = SEVERITY_ORDER.get(fail_on.upper(), SEVERITY_ORDER["HIGH"])
    if threshold == 0:
        return 0
    counts = summary.get("severity_counts", {})
    for sev, rank in SEVERITY_ORDER.items():
        if rank >= threshold and counts.get(sev, 0) > 0:
            return 2
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint for the Unified 6-Domain Enterprise SARIF 2.1.0 Gate."""
    parser = argparse.ArgumentParser(
        description="200th Edition Unified 6-Domain Enterprise DevSecOps & SARIF 2.1.0 Gate"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Path to unified JSON bundle file or directory containing per-domain JSON configs",
    )
    parser.add_argument("--sarif", default="", help="Output path for OASIS SARIF 2.1.0 JSON report")
    parser.add_argument("--json-out", default="", help="Output path for structured JSON summary")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"],
        help="Fail-closed severity threshold (default: HIGH; kill-chains always exit 2)",
    )
    args = parser.parse_args(argv)

    try:
        config, uri = load_unified_target(Path(args.target))
    except (FileNotFoundError, ValueError, json.JSONDecodeError, OSError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2))
        return 1

    bundle = run_unified_audit(config, uri)
    summary = bundle["summary"]
    sarif = bundle["sarif"]

    if args.sarif:
        Path(args.sarif).write_text(json.dumps(sarif, indent=2, sort_keys=True), encoding="utf-8")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8")
    if not args.sarif and not args.json_out:
        print(json.dumps(summary, indent=2, sort_keys=True))

    return determine_exit_code(summary, args.fail_on)


if __name__ == "__main__":
    sys.exit(main())
