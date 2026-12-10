#!/usr/bin/env python3
"""
Unified ClickHouse, Vector & OpenSearch High-Volume SIEM SARIF 2.1.0 Gate
=========================================================================
Orchestrates all three zero-dependency auditors of Book210_EN:
  - Pillar I:   clickhouse_vector_auditor.py       (CHVC-001..015 | LS-121 / tool_261)
  - Pillar II:  opensearch_rbac_auditor.py         (OSES-001..015 | LS-123 / tool_263)
  - Pillar III: siem_pipeline_integrity_auditor.py (SIEM-001..015 | LS-115 ($799))

Correlates 6 Compound Cross-Plane SIEM Kill-Chains (COS-001 through COS-006),
maps findings deterministically across SOC 2, ISO 27001:2022, PCI-DSS 4.0,
HIPAA, NIST SP 800-92, and EU NIS2, emits OASIS SARIF 2.1.0 JSON + structured
JSON report, and enforces fail-closed CI/CD merge-gate exit codes:
  - Exit 0: Clean pass (zero findings >= --fail-on and zero active COS-001..006 chains)
  - Exit 2: Fail-closed gate block (severity breach, active COS kill-chain, or bad path)

Product Alignment: LS-121 | LS-123 | LS-115 ($799) | tool_261 & tool_263

Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B unified_siem_sarif_gate.py \
      --target ./siem_infra --sarif siem_gate.sarif --json siem_gate.json --fail-on HIGH
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import clickhouse_vector_auditor as chvc_auditor
import opensearch_rbac_auditor as oses_auditor
import siem_pipeline_integrity_auditor as siem_auditor

TOOL_NAME = "UnifiedClickHouseOpenSearchSIEMSARIFGate"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
PRODUCT_ALIGNMENT = "LS-121 | LS-123 | LS-115 ($799) | tool_261 & tool_263"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SARIF_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

COMPLIANCE_FRAMEWORKS = (
    "SOC 2",
    "ISO 27001:2022",
    "PCI-DSS 4.0",
    "HIPAA",
    "NIST SP 800-92",
    "EU NIS2",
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
    mitre_chain: tuple[str, ...]


KILL_CHAINS: tuple[KillChainSpec, ...] = (
    KillChainSpec(
        chain_id="COS-001",
        title="Unauthenticated ClickHouse / Plaintext Vector Edge -> Raw PII Exfiltration & Backdated Log Forgery",
        severity="CRITICAL",
        primary_rules=("CHVC-001", "CHVC-002", "CHVC-010"),
        secondary_rules=("CHVC-008", "SIEM-002", "SIEM-011"),
        attack_path=(
            "Adversary exploits passwordless/wildcard ClickHouse listener (CHVC-001/002) or plaintext "
            "Vector/Syslog ingestion edge (CHVC-010/SIEM-011) to harvest unredacted PII streams (CHVC-008) "
            "while injecting backdated forged events past detection lookback windows (SIEM-002)."
        ),
        remediation=(
            "Lock down ClickHouse default user & 0.0.0.0 bindings, enforce mTLS/TLS 1.3 on Vector and RFC 5425 "
            "Syslog, enable VRL PII redaction, and stamp immutable server-side ingest_timestamp with <= 300s skew caps."
        ),
        compliance=("SOC 2", "ISO 27001:2022", "PCI-DSS 4.0", "HIPAA", "NIST SP 800-92"),
        mitre_chain=("T1190", "T1552", "T1070.006"),
    ),
    KillChainSpec(
        chain_id="COS-002",
        title="OpenSearch Anonymous / Wildcard Superadmin + Missing TLS -> Cross-Tenant Breach & Audit Blinding",
        severity="CRITICAL",
        primary_rules=("OSES-001", "OSES-002", "OSES-003"),
        secondary_rules=("OSES-004", "OSES-009", "SIEM-003"),
        attack_path=(
            "Attacker leverages disabled transport/HTTP TLS (OSES-001), anonymous auth (OSES-002), or "
            "wildcard all_access roles (OSES-003) to pivot across multi-tenant SIEM indices lacking DLS/namespace "
            "isolation (OSES-004/SIEM-003) while suppressing or blinding security compliance audit logs (OSES-009)."
        ),
        remediation=(
            "Enforce OpenSearch/Elasticsearch transport+HTTP mTLS, disable anonymous auth and wildcard '*' roles, "
            "bind JWT tenant_id DLS filters, and stream compliance audit logs to an isolated sink."
        ),
        compliance=("SOC 2", "ISO 27001:2022", "PCI-DSS 4.0", "HIPAA", "EU NIS2"),
        mitre_chain=("T1078", "T1562.008", "T1530"),
    ),
    KillChainSpec(
        chain_id="COS-003",
        title="Painless Script / ClickHouse External URL-Function SSRF + Unverified SOAR Webhook -> Cloud Metadata Pivot",
        severity="CRITICAL",
        primary_rules=("OSES-011", "CHVC-013"),
        secondary_rules=("SIEM-006", "OSES-008"),
        attack_path=(
            "Adversary abuses unrestricted Painless inline scripting / wildcard remote reindex (OSES-011) or "
            "ClickHouse url()/file()/executable() functions (CHVC-013) chained with SSRF-vulnerable SOAR webhooks "
            "(SIEM-006) or wildcard Cross-Cluster Search (OSES-008) to extract cloud IMDS credentials and pivot internally."
        ),
        remediation=(
            "Disable inline/dynamic Painless scripts and ClickHouse external table functions for non-admins, "
            "enforce HMAC-SHA256 + HTTPS egress allowlists on SOAR webhooks, and scope CCS to explicit aliases."
        ),
        compliance=("SOC 2", "ISO 27001:2022", "PCI-DSS 4.0", "EU NIS2"),
        mitre_chain=("T1190", "T1552.005", "T1021"),
    ),
    KillChainSpec(
        chain_id="COS-004",
        title="Mutable Retention & Non-WORM Snapshots + Missing Merkle Hash-Chain -> Forensic Evidence Destruction",
        severity="CRITICAL",
        primary_rules=("OSES-007", "CHVC-006", "OSES-006"),
        secondary_rules=("SIEM-005", "SIEM-008", "CHVC-012"),
        attack_path=(
            "Ransomware operator or rogue insider truncates mutable MergeTree partitions (CHVC-006), shortens "
            "ISM retention (OSES-006), or overwrites unencrypted/non-WORM S3 snapshots (OSES-007) without triggering "
            "Merkle hash-chain tamper evidence (SIEM-005), legal-hold locks (SIEM-008), or ClickHouse query_log trails (CHVC-012)."
        ),
        remediation=(
            "Enforce S3 Object Lock / GCS Bucket Lock WORM snapshots with SSE-KMS, immutable MergeTree TTLs + "
            "query_log retention, dual-control legal holds, and continuous SHA-256 Merkle root anchoring."
        ),
        compliance=("SOC 2", "ISO 27001:2022", "PCI-DSS 4.0", "HIPAA", "NIST SP 800-92"),
        mitre_chain=("T1070", "T1485", "T1490"),
    ),
    KillChainSpec(
        chain_id="COS-005",
        title="Vector Memory-Buffer Drop / No DLQ + Suppressed Sigma Rules + No Dead-Man's-Switch -> Silent Detection Evasion",
        severity="HIGH",
        primary_rules=("CHVC-009", "CHVC-011"),
        secondary_rules=("SIEM-001", "SIEM-004", "SIEM-015"),
        attack_path=(
            "Attacker triggers log floods to overflow Vector memory-only buffers (CHVC-009) or injects malformed "
            "payloads silently dropped without a DLQ (CHVC-011), bypassing over-suppressed Sigma rules (SIEM-001) "
            "while absent backpressure alerts (SIEM-004) and missing dead-man's-switch canaries (SIEM-015) mask the outage."
        ),
        remediation=(
            "Enable disk-backed blocking Vector buffers with dedicated DLQ sinks, remove wildcard Sigma suppressions, "
            "and deploy dropped_events_total alerts paired with <= 15-minute synthetic canary heartbeats."
        ),
        compliance=("SOC 2", "ISO 27001:2022", "NIST SP 800-92", "EU NIS2"),
        mitre_chain=("T1562.001", "T1499", "T1070"),
    ),
    KillChainSpec(
        chain_id="COS-006",
        title="Uncapped ClickHouse Quotas / OpenSearch Mapping Explosion + Missing Hot-Tier Quotas -> SIEM EDoS Collapse",
        severity="HIGH",
        primary_rules=("CHVC-007", "OSES-013", "OSES-015"),
        secondary_rules=("SIEM-007", "SIEM-009"),
        attack_path=(
            "High-cardinality field floods (SIEM-007) and unrestricted dynamic index mapping (OSES-015) combine "
            "with missing OpenSearch circuit breakers (OSES-013), uncapped ClickHouse query memory/row quotas "
            "(CHVC-007), and absent hot-tier daily ingest circuit breakers (SIEM-009) to trigger cluster OOM and runaway cloud spend."
        ),
        remediation=(
            "Enforce ClickHouse max_memory_usage/max_rows_to_read quotas, OpenSearch strict mappings + <= 95% "
            "breakers, high-cardinality field caps, and per-tenant hot-tier ingestion cost circuit breakers."
        ),
        compliance=("SOC 2", "ISO 27001:2022", "EU NIS2"),
        mitre_chain=("T1499.002", "T1496"),
    ),
)


@dataclass
class CorrelatedChain:
    chain_id: str
    title: str
    severity: str
    primary_matches: list[str]
    secondary_matches: list[str]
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
        "line": int(d.get("line", 1) or 1),
    }


def correlate_kill_chains(findings: list[dict[str, Any]]) -> list[CorrelatedChain]:
    """Correlate triggered single-plane rule IDs into compound COS-001..006 kill-chains."""
    rule_to_files: dict[str, set[str]] = {}
    for f in findings:
        rid = f["rule_id"]
        rule_to_files.setdefault(rid, set()).add(f["file_path"])

    triggered_ids = set(rule_to_files.keys())
    chains: list[CorrelatedChain] = []

    for spec in KILL_CHAINS:
        prim = sorted(r for r in spec.primary_rules if r in triggered_ids)
        sec = sorted(r for r in spec.secondary_rules if r in triggered_ids)
        if prim and sec:
            files: set[str] = set()
            for r in prim + sec:
                files.update(rule_to_files.get(r, set()))
            chains.append(
                CorrelatedChain(
                    chain_id=spec.chain_id,
                    title=spec.title,
                    severity=spec.severity,
                    primary_matches=prim,
                    secondary_matches=sec,
                    affected_files=sorted(files),
                    attack_path=spec.attack_path,
                    remediation=spec.remediation,
                    compliance=list(spec.compliance),
                    mitre_chain=list(spec.mitre_chain),
                )
            )
    return chains


def build_compliance_summary(findings: list[dict[str, Any]], chains: list[CorrelatedChain]) -> dict[str, dict[str, Any]]:
    """Aggregate findings and kill-chains across all six target compliance frameworks."""
    summary: dict[str, dict[str, Any]] = {
        fw: {"findings_count": 0, "rule_ids": set(), "kill_chains": set()}
        for fw in COMPLIANCE_FRAMEWORKS
    }
    for f in findings:
        for tag in f.get("compliance", []):
            for fw in COMPLIANCE_FRAMEWORKS:
                if fw.lower() in str(tag).lower():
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
    for mod in (chvc_auditor, oses_auditor, siem_auditor):
        for rid, meta in sorted(mod.RULES.items()):
            rules_out.append({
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
            })
    for spec in KILL_CHAINS:
        rules_out.append({
            "id": spec.chain_id,
            "name": spec.title,
            "shortDescription": {"text": spec.title},
            "fullDescription": {"text": f"{spec.attack_path} Remediation: {spec.remediation}"},
            "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(spec.severity, "error")},
            "properties": {
                "severity": spec.severity,
                "pillar": "Cross-Plane SIEM Kill-Chain Correlation",
                "pack": PRODUCT_ALIGNMENT,
                "mitre_chain": list(spec.mitre_chain),
                "tags": list(spec.compliance),
            },
        })
    return rules_out


def build_sarif_2_1_0(findings: list[dict[str, Any]], chains: list[CorrelatedChain], target: Path) -> dict[str, Any]:
    """Generate OASIS SARIF 2.1.0 compliant JSON payload."""
    results: list[dict[str, Any]] = []
    for f in findings:
        uri = f["file_path"]
        try:
            rel = Path(uri).resolve().relative_to(target.resolve())
            uri = rel.as_posix()
        except Exception:
            uri = Path(uri).name or uri

        results.append({
            "ruleId": f["rule_id"],
            "level": SARIF_LEVEL_MAP.get(f["severity"], "warning"),
            "message": {
                "text": f"[{f['severity']}] ({f['pillar']} | {f['pack']}) {f['title']} — Resource: {f['resource']}. Evidence: {f['evidence']} Remediation: {f['remediation']}"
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
        })

    for c in chains:
        first_uri = c.affected_files[0] if c.affected_files else str(target)
        try:
            rel = Path(first_uri).resolve().relative_to(target.resolve())
            first_uri = rel.as_posix()
        except Exception:
            first_uri = Path(first_uri).name or first_uri

        results.append({
            "ruleId": c.chain_id,
            "level": SARIF_LEVEL_MAP.get(c.severity, "error"),
            "message": {
                "text": (
                    f"[CROSS-PLANE KILL-CHAIN {c.chain_id} | {c.severity}] {c.title}. "
                    f"Primary={c.primary_matches}, Secondary={c.secondary_matches}. "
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
                "primary_matches": c.primary_matches,
                "secondary_matches": c.secondary_matches,
                "affected_files": c.affected_files,
                "mitre_chain": c.mitre_chain,
                "compliance": c.compliance,
            },
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://github.com/quantong-security/book210-clickhouse-opensearch-siem",
                        "rules": _all_rule_catalog(),
                    }
                },
                "results": results,
                "properties": {
                    "product_alignment": PRODUCT_ALIGNMENT,
                    "single_plane_findings": len(findings),
                    "correlated_kill_chains": len(chains),
                },
            }
        ],
    }


def run_unified_audit(target: Path) -> dict[str, Any]:
    """Execute all three plane auditors and correlate cross-plane COS-001..006 kill-chains."""
    p1 = [_normalize_finding(f) for f in chvc_auditor.audit_target(target)]
    p2 = [_normalize_finding(f) for f in oses_auditor.audit_target(target)]
    p3 = [_normalize_finding(f) for f in siem_auditor.audit_target(target)]
    all_findings = p1 + p2 + p3

    chains = correlate_kill_chains(all_findings)
    sev_counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in all_findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1

    compliance = build_compliance_summary(all_findings, chains)
    sarif = build_sarif_2_1_0(all_findings, chains, target)

    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "product_alignment": PRODUCT_ALIGNMENT,
        "target": str(target),
        "summary": {
            "total_rules": len(chvc_auditor.RULES) + len(oses_auditor.RULES) + len(siem_auditor.RULES),
            "total_correlators": len(KILL_CHAINS),
            "pillar_counts": {
                "clickhouse_vector": len(p1),
                "opensearch_elasticsearch": len(p2),
                "siem_pipeline_integrity": len(p3),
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


def evaluate_gate(report: dict[str, Any], fail_on: str = "HIGH", block_on_kill_chain: bool = True) -> tuple[int, list[str]]:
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
        description="Unified ClickHouse, Vector & OpenSearch High-Volume SIEM SARIF 2.1.0 CI/CD Gate"
    )
    parser.add_argument("--target", required=True, help="Directory or file containing SIEM configs")
    parser.add_argument("--sarif", dest="sarif_out", help="Output path for OASIS SARIF 2.1.0 JSON")
    parser.add_argument("--json", dest="json_out", help="Output path for full unified JSON report")
    parser.add_argument("--fail-on", default="HIGH", choices=list(SEVERITY_ORDER.keys()))
    parser.add_argument("--allow-kill-chains", action="store_true", help="Do not fail solely on COS kill-chains")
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
