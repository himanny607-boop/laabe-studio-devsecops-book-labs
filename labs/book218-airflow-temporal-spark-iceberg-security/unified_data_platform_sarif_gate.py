#!/usr/bin/env python3
"""
Pillar IV: Unified Cross-Plane Data Platform Kill-Chain Correlator & SARIF 2.1.0 Gate
=====================================================================================
Combines:
  - Pillar I:   airflow_dag_security_auditor.py        (AFW-001..AFW-015 | LS-127 / tool_277)
  - Pillar II:  temporal_workflow_security_auditor.py  (TMP-001..TMP-015 | LS-127 / tool_277)
  - Pillar III: spark_iceberg_trino_acl_auditor.py     (LKH-001..LKH-015 | LS-129 / tool_279)
  - Pillar IV:  6 Cross-Plane Kill-Chain Correlators   (DPS-KC01..DPS-KC06 | LS-115 ($799))

Total Deterministic Rule Inventory: 51 OASIS SARIF 2.1.0 Rule IDs.
Fail-Closed CI/CD Merge Gate Contract:
  - Exit 0 (PASSED): Zero findings >= --fail-on AND zero active DPS-KC01..06 kill-chains
  - Exit 2 (BLOCKED): Any finding >= --fail-on, OR any active kill-chain (unless
    --allow-kill-chains is explicitly set), OR missing/invalid target path.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set

from airflow_dag_security_auditor import (
    AIRFLOW_RULES,
    SEVERITY_ORDER,
    Finding,
    RuleSpec,
    audit_airflow_target,
)
from spark_iceberg_trino_acl_auditor import (
    LAKEHOUSE_RULES,
    audit_lakehouse_target,
)
from temporal_workflow_security_auditor import (
    TEMPORAL_RULES,
    audit_temporal_target,
)

# ---------------------------------------------------------------------------
# Cross-Plane Kill-Chain Catalog (DPS-KC01 .. DPS-KC06)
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
    compliance: Dict[str, str]
    product: str


from typing import Tuple  # noqa: E402


KILL_CHAIN_SPECS: Dict[str, KillChainSpec] = {
    "DPS-KC01": KillChainSpec(
        chain_id="DPS-KC01",
        severity="CRITICAL",
        title="Airflow DAG RCE to Unauthenticated Spark Cluster Takeover & Cloud Credential Theft",
        description=(
            "An orchestration execution flaw in Apache Airflow (AFW-001/002/010) combines "
            "with unauthenticated or unencrypted Apache Spark compute (LKH-001/002/005) and "
            "static credentials (LKH-004/AFW-003), enabling a single compromised DAG commit "
            "or Jinja injection to hijack Spark executors and exfiltrate cloud storage keys."
        ),
        remediation=(
            "Eliminate BashOperator/dynamic code execution flaws, enable spark.authenticate "
            "and spark.network.crypto.enabled, and replace static S3/GCS/Azure keys with "
            "short-lived IRSA/Workload Identity."
        ),
        clauses=(
            {"AFW-001", "AFW-002", "AFW-010"},
            {"LKH-001", "LKH-002", "LKH-005"},
            {"LKH-004", "AFW-003"},
        ),
        cwe="CWE-269",
        compliance={
            "SOC2": "CC6.1 / CC6.6 / CC7.1",
            "ISO27001": "A.8.2 / A.8.20 / A.8.28",
            "HIPAA": "§164.312(a)(1) / §164.312(d)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 6.2.4 / Req 8.2",
            "NIST-800-53": "AC-3 / SI-10 / IA-5",
        },
        product="LS-127 + LS-129 / LS-115 ($799)",
    ),
    "DPS-KC02": KillChainSpec(
        chain_id="DPS-KC02",
        severity="CRITICAL",
        title="Airflow Control-Plane Hijack to Iceberg Catalog Tampering & Snapshot Path-Traversal Poisoning",
        description=(
            "Weak Airflow control-plane authentication, Fernet key, or session secret "
            "(AFW-004/005/006/007) coincides with an unauthenticated Iceberg REST/HMS "
            "Catalog, path-traversal metadata location, or disabled credential vending "
            "(LKH-006/007/008), enabling persistent lakehouse table poisoning."
        ),
        remediation=(
            "Harden Airflow RBAC, Fernet/Flask keys, and expose_config=False; require "
            "HTTPS OAuth2/SigV4 Iceberg REST Catalog with strict location allowlisting and "
            "vended STS credentials."
        ),
        clauses=(
            {"AFW-004", "AFW-005", "AFW-006", "AFW-007"},
            {"LKH-006", "LKH-007", "LKH-008"},
        ),
        cwe="CWE-22",
        compliance={
            "SOC2": "CC6.1 / CC6.7",
            "ISO27001": "A.8.2 / A.8.24",
            "HIPAA": "§164.312(c)(1) / §164.312(d)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 3.5 / Req 7.2",
            "NIST-800-53": "AC-3 / SC-12 / SI-7",
        },
        product="LS-127 + LS-129 / LS-115 ($799)",
    ),
    "DPS-KC03": KillChainSpec(
        chain_id="DPS-KC03",
        severity="CRITICAL",
        title="Temporal Cleartext/Unauthenticated Plane to Event-History PII Harvest & Trino Wildcard Exfiltration",
        description=(
            "Unencrypted or unauthenticated Temporal gRPC/Web UI (TMP-001/002/003/007) "
            "paired with plaintext Temporal Event History / datastore exposure (TMP-004/008/010) "
            "and over-permissive Trino ACLs or missing PII masking (LKH-010/011/013) creates "
            "an end-to-end durable-workflow-to-SQL mass PII exfiltration chain."
        ),
        remediation=(
            "Enforce Temporal frontend & internode mTLS + JWT Authorizer, deploy KMS-backed "
            "PayloadCodec encryption, and lock down Trino rules.json with default-deny plus "
            "row filters and column masks."
        ),
        clauses=(
            {"TMP-001", "TMP-002", "TMP-003", "TMP-007"},
            {"TMP-004", "TMP-008", "TMP-010"},
            {"LKH-010", "LKH-011", "LKH-013"},
        ),
        cwe="CWE-312",
        compliance={
            "SOC2": "CC6.1 / CC6.7",
            "ISO27001": "A.8.3 / A.8.20 / A.8.24",
            "HIPAA": "§164.312(a)(2)(iv) / §164.312(e)(1)",
            "GDPR": "Art. 25 / Art. 32",
            "PCI-DSS": "Req 3.4 / Req 4.2 / Req 7.2",
            "NIST-800-53": "AC-3 / SC-8 / SC-28",
        },
        product="LS-127 + LS-129 / LS-115 ($799)",
    ),
    "DPS-KC04": KillChainSpec(
        chain_id="DPS-KC04",
        severity="CRITICAL",
        title="Orchestration Secret & XCom Leakage Cascading Into Plaintext Lakehouse Interception",
        description=(
            "Cleartext secrets or unencrypted payloads leaked in Airflow/Temporal "
            "orchestration artifacts (AFW-003/009, TMP-004/010) traverse an unencrypted "
            "Spark shuffle, Trino internal HTTP, or non-TLS S3/GCS channel (LKH-002/012/015), "
            "exposing regulated records to passive east-west network interception."
        ),
        remediation=(
            "Eliminate hardcoded credentials and XCom/Event-History plaintext payloads; "
            "enable AES-GCM Spark crypto, Trino HTTPS + 32-byte shared-secret, and S3 SSE-KMS."
        ),
        clauses=(
            {"AFW-003", "AFW-009", "TMP-004", "TMP-010"},
            {"LKH-002", "LKH-012", "LKH-015"},
        ),
        cwe="CWE-319",
        compliance={
            "SOC2": "CC6.7",
            "ISO27001": "A.8.20 / A.8.24",
            "HIPAA": "§164.312(e)(1)",
            "GDPR": "Art. 32",
            "PCI-DSS": "Req 3.5 / Req 4.2",
            "NIST-800-53": "SC-8 / SC-28",
        },
        product="LS-127 + LS-129 / LS-115 ($799)",
    ),
    "DPS-KC05": KillChainSpec(
        chain_id="DPS-KC05",
        severity="HIGH",
        title="Unauthenticated Orchestration & Nexus Lateral Pivot to SQL Impersonation & Unmasked PII Dump",
        description=(
            "Permissive Airflow DAG/RBAC or Temporal wildcard namespace/Nexus grants "
            "(AFW-006/014, TMP-006/014) bridge directly into Trino impersonation abuse, "
            "wildcard catalog grants, or PySpark/Trino SQL injection (LKH-010/011/013/014), "
            "allowing low-privilege tenants to pivot across organizational boundaries."
        ),
        remediation=(
            "Enforce strict tenant-scoped RBAC across Airflow DAGs and Temporal Nexus "
            "endpoints, eliminate Trino wildcard impersonation, and parameterize all SQL."
        ),
        clauses=(
            {"AFW-006", "AFW-014", "TMP-006", "TMP-014"},
            {"LKH-010", "LKH-011", "LKH-013", "LKH-014"},
        ),
        cwe="CWE-863",
        compliance={
            "SOC2": "CC6.1 / CC6.3",
            "ISO27001": "A.8.2 / A.8.3",
            "HIPAA": "§164.312(a)(1)",
            "GDPR": "Art. 25",
            "PCI-DSS": "Req 7.2 / Req 6.2.4",
            "NIST-800-53": "AC-3 / AC-6 / SI-10",
        },
        product="LS-127 + LS-129 / LS-115 ($799)",
    ),
    "DPS-KC06": KillChainSpec(
        chain_id="DPS-KC06",
        severity="HIGH",
        title="Orchestration Retry-Storm / Backfill Exhaustion Cascading Into Compute DoS & GDPR Retention Breach",
        description=(
            "Unbounded Airflow catchup/runs or Temporal shared task-queue/infinite retry "
            "amplification (AFW-012, TMP-011/012) pairs with unbounded Spark dynamic "
            "executors or missing Iceberg/Temporal retention expiry (LKH-005/009, TMP-009), "
            "causing cluster resource exhaustion and uncontrolled orphaned PII proliferation."
        ),
        remediation=(
            "Enforce DAG catchup=False & timeout caps, exponential Temporal RetryPolicy "
            "bounds, Spark maxExecutors <= 500, and automated Iceberg snapshot expiration "
            "<= 30 days."
        ),
        clauses=(
            {"AFW-012", "TMP-011", "TMP-012"},
            {"LKH-005", "LKH-009", "TMP-009"},
        ),
        cwe="CWE-400",
        compliance={
            "SOC2": "A1.2 / C1.2",
            "ISO27001": "A.8.6 / A.8.10",
            "HIPAA": "§164.308(a)(7)",
            "GDPR": "Art. 5(1)(e) / Art. 17",
            "PCI-DSS": "Req 3.2",
            "NIST-800-53": "SC-5 / SI-12",
        },
        product="LS-127 + LS-129 / LS-115 ($799)",
    ),
}


@dataclasses.dataclass
class KillChainMatch:
    """Activated cross-plane kill-chain instance."""

    chain_id: str
    severity: str
    title: str
    description: str
    remediation: str
    matched_rules: List[str]
    affected_files: List[str]
    cwe: str
    compliance: Dict[str, str]
    product: str

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def all_rule_specs() -> Dict[str, RuleSpec]:
    """Return all 45 single-plane rules merged with the 6 kill-chain specs as RuleSpecs."""
    combined: Dict[str, RuleSpec] = {}
    combined.update(AIRFLOW_RULES)
    combined.update(TEMPORAL_RULES)
    combined.update(LAKEHOUSE_RULES)
    for cid, kc in KILL_CHAIN_SPECS.items():
        combined[cid] = RuleSpec(
            rule_id=kc.chain_id,
            pillar="CROSS_PLANE_KILL_CHAIN",
            severity=kc.severity,
            title=kc.title,
            description=kc.description,
            remediation=kc.remediation,
            cwe=kc.cwe,
            compliance=dict(kc.compliance),
            product=kc.product,
        )
    return combined


def correlate_kill_chains(findings: Sequence[Finding]) -> List[KillChainMatch]:
    """Evaluate all 6 boolean cross-plane kill-chain correlators against findings."""
    triggered_by_rule: Dict[str, List[Finding]] = {}
    for f in findings:
        triggered_by_rule.setdefault(f.rule_id, []).append(f)

    active_rule_ids = set(triggered_by_rule.keys())
    matches: List[KillChainMatch] = []

    for cid, spec in KILL_CHAIN_SPECS.items():
        matched_rules: List[str] = []
        satisfied = True
        for clause in spec.clauses:
            hit = sorted(active_rule_ids.intersection(clause))
            if not hit:
                satisfied = False
                break
            matched_rules.extend(hit)
        if satisfied:
            dedup_rules = sorted(set(matched_rules))
            files = sorted({f.file_path for rid in dedup_rules for f in triggered_by_rule.get(rid, [])})
            matches.append(
                KillChainMatch(
                    chain_id=spec.chain_id,
                    severity=spec.severity,
                    title=spec.title,
                    description=spec.description,
                    remediation=spec.remediation,
                    matched_rules=dedup_rules,
                    affected_files=files,
                    cwe=spec.cwe,
                    compliance=dict(spec.compliance),
                    product=spec.product,
                )
            )
    return matches


def _sarif_level(severity: str) -> str:
    if severity in ("CRITICAL", "HIGH"):
        return "error"
    if severity == "MEDIUM":
        return "warning"
    return "note"


def _sarif_security_score(severity: str) -> str:
    return {
        "CRITICAL": "9.5",
        "HIGH": "8.0",
        "MEDIUM": "5.5",
        "LOW": "3.0",
        "INFO": "1.0",
    }.get(severity, "5.0")


def build_sarif_report(
    findings: Sequence[Finding],
    kill_chains: Sequence[KillChainMatch],
    target: str,
) -> Dict[str, Any]:
    """Generate a standards-compliant OASIS SARIF 2.1.0 document containing all 51 rules."""
    specs = all_rule_specs()
    sarif_rules: List[Dict[str, Any]] = []
    for rid in sorted(specs.keys()):
        sp = specs[rid]
        sarif_rules.append(
            {
                "id": sp.rule_id,
                "name": sp.title.replace(" ", ""),
                "shortDescription": {"text": sp.title},
                "fullDescription": {"text": sp.description},
                "help": {
                    "text": sp.remediation,
                    "markdown": f"**Remediation:** {sp.remediation}\n\n**Product Alignment:** `{sp.product}`",
                },
                "defaultConfiguration": {"level": _sarif_level(sp.severity)},
                "properties": {
                    "pillar": sp.pillar,
                    "severity": sp.severity,
                    "security-severity": _sarif_security_score(sp.severity),
                    "cwe": sp.cwe,
                    "compliance": sp.compliance,
                    "product": sp.product,
                    "tags": [
                        "security",
                        "data-platform",
                        sp.pillar.lower(),
                        sp.cwe,
                    ],
                },
            }
        )

    sarif_results: List[Dict[str, Any]] = []
    for f in findings:
        uri = f.file_path.replace("\\", "/")
        sarif_results.append(
            {
                "ruleId": f.rule_id,
                "level": _sarif_level(f.severity),
                "message": {"text": f"{f.message} | Evidence: {f.evidence}" if f.evidence else f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(1, int(f.line))},
                        }
                    }
                ],
                "properties": {
                    "pillar": f.pillar,
                    "severity": f.severity,
                    "cwe": f.cwe,
                    "compliance": f.compliance,
                    "product": f.product,
                },
            }
        )

    for kc in kill_chains:
        primary_uri = (kc.affected_files[0] if kc.affected_files else target).replace("\\", "/")
        sarif_results.append(
            {
                "ruleId": kc.chain_id,
                "level": _sarif_level(kc.severity),
                "message": {
                    "text": (
                        f"[CROSS-PLANE KILL-CHAIN {kc.chain_id}] {kc.title} — "
                        f"Triggered by rules: {', '.join(kc.matched_rules)}"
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
                    "pillar": "CROSS_PLANE_KILL_CHAIN",
                    "severity": kc.severity,
                    "matched_rules": kc.matched_rules,
                    "affected_files": kc.affected_files,
                    "cwe": kc.cwe,
                    "compliance": kc.compliance,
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
                        "name": "UnifiedDataPlatformSecurityGate",
                        "version": "1.0.0",
                        "informationUri": "https://quantong-master.dev/ls-115-data-platform-security",
                        "rules": sarif_rules,
                        "properties": {
                            "ecosystem": "LS-127 | LS-129 | LS-115 ($799) | tool_277 | tool_279",
                            "ruleCount": len(sarif_rules),
                        },
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def run_unified_audit(target: Path) -> Tuple[List[Finding], List[KillChainMatch]]:
    """Run all three pillar auditors and cross-plane kill-chain correlation on target."""
    findings: List[Finding] = []
    findings.extend(audit_airflow_target(target))
    findings.extend(audit_temporal_target(target))
    findings.extend(audit_lakehouse_target(target))
    kill_chains = correlate_kill_chains(findings)
    return findings, kill_chains


def evaluate_gate(
    findings: Sequence[Finding],
    kill_chains: Sequence[KillChainMatch],
    fail_on: str = "HIGH",
    allow_kill_chains: bool = False,
) -> Tuple[bool, str]:
    """Return (blocked, decision_label) using fail-closed policy semantics."""
    threshold = SEVERITY_ORDER[fail_on]
    has_blocking_finding = any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings)
    has_blocking_chain = (not allow_kill_chains) and len(kill_chains) > 0
    blocked = has_blocking_finding or has_blocking_chain
    return blocked, ("BLOCKED" if blocked else "PASSED")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Pillar IV: Unified Airflow, Temporal, Spark, Iceberg & Trino "
            "Kill-Chain Correlator & OASIS SARIF 2.1.0 Fail-Closed CI/CD Gate "
            "(LS-127 / LS-129 / LS-115 ($799) / tool_277 / tool_279)"
        )
    )
    parser.add_argument("--target", required=True, help="Target file or repository directory to audit")
    parser.add_argument("--sarif", dest="sarif_out", help="Output path for OASIS SARIF 2.1.0 JSON file")
    parser.add_argument("--json", dest="json_out", help="Output path for structured JSON summary")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        help="Minimum severity threshold causing fail-closed exit code 2 (default: HIGH)",
    )
    parser.add_argument(
        "--allow-kill-chains",
        action="store_true",
        help="Do not automatically block on active DPS-KC01..06 kill-chains (testing only)",
    )
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        sys.stderr.write(f"[ERROR] Target path does not exist: {target}\n")
        return 2

    findings, kill_chains = run_unified_audit(target)
    blocked, decision = evaluate_gate(
        findings,
        kill_chains,
        fail_on=args.fail_on,
        allow_kill_chains=args.allow_kill_chains,
    )

    sarif_doc = build_sarif_report(findings, kill_chains, str(target))
    if args.sarif_out:
        Path(args.sarif_out).write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")

    severity_counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

    summary = {
        "gate": "unified_data_platform_sarif_gate",
        "ecosystem_alignment": "LS-127 | LS-129 | LS-115 ($799) | tool_277 | tool_279",
        "target": str(target),
        "gate_decision": decision,
        "fail_on": args.fail_on,
        "total_rules_registered": len(all_rule_specs()),
        "total_findings": len(findings),
        "severity_counts": severity_counts,
        "active_kill_chains": len(kill_chains),
        "kill_chains": [kc.to_dict() for kc in kill_chains],
        "findings": [f.to_dict() for f in findings],
    }

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(summary, indent=2), encoding="utf-8")
    elif not args.sarif_out:
        print(json.dumps(summary, indent=2))

    return 2 if blocked else 0


if __name__ == "__main__":
    raise SystemExit(main())
