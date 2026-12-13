#!/usr/bin/env python3
"""Unified Tri-Plane AI Security Correlator & OASIS SARIF 2.1.0 Gate (60 Deterministic Rules).

Combines Pillar I (`gpu_k8s_isolation_auditor.py`: GPU-001..018), Pillar II
(`cloudflare_edge_waf_auditor.py`: CFE-001..018), and Pillar III
(`lakehouse_catalog_pii_auditor.py`: LKH-001..018) with 6 cross-plane
kill-chain correlators (`GCL-KC01`..`GCL-KC06`) and fail-closed OASIS SARIF 2.1.0
CI/CD merge gating.

Aligned with Laabe Studio Ecosystem:
- LS-143 ($129) / tool_317-318 (AI GPU Kubernetes & NVIDIA MIG)
- LS-142 ($99)  / tool_319-320 (Cloudflare Workers, R2 & Edge WAF)
- LS-144 ($89)  / tool_321     (Snowflake, BigQuery & Lakehouse Data Masking)
- LS-130 ($999) / tool_322     (Enterprise Master Security Vault)

Runtime purity: 100% Python 3.11+ standard library, safe for
`PYTHONDONTWRITEBYTECODE=1 python3 -B`.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

import cloudflare_edge_waf_auditor as cfe_mod
import gpu_k8s_isolation_auditor as gpu_mod
import lakehouse_catalog_pii_auditor as lkh_mod


TOOL_NAME = "UnifiedTriPlaneSarifGate"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

SEVERITY_RANK: dict[str, int] = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SARIF_LEVEL_MAP: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

KILL_CHAIN_CATALOG: dict[str, dict[str, Any]] = {
    "GCL-KC01": {
        "rule_id": "GCL-KC01",
        "name": "EdgeToGpuToLakehouseWeightExfiltration",
        "severity": "CRITICAL",
        "cvss": 9.9,
        "cwe": "CWE-918",
        "short_description": "Edge-to-GPU-to-Lakehouse Weight Exfiltration: Worker SSRF/wildcard Tunnel pivots into unauthenticated GPU pod and harvests static/unencrypted Lakehouse storage.",
        "remediation": "Eliminate Worker SSRF and wildcard Tunnel rules (CFE-007/CFE-011), lock inference auth & egress (GPU-008/GPU-016), and enforce vended credentials + KMS encryption (LKH-002/LKH-003).",
        "frameworks": ["MITRE ATT&CK Cloud", "NIST AI RMF", "SOC 2 CC6.1", "EU AI Act Art.15"],
        "clauses": (
            ("CFE-007", "CFE-011"),
            ("GPU-008", "GPU-016"),
            ("LKH-002", "LKH-003"),
        ),
    },
    "GCL-KC02": {
        "rule_id": "GCL-KC02",
        "name": "PublicEdgeBucketToPoisonedTrainingLoop",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "cwe": "CWE-502",
        "short_description": "Public Edge Bucket to Poisoned Lakehouse Training Loop: Public R2 bucket feeds unverified non-WAP Lakehouse ingestion into unsafe pickle GPU weight loading.",
        "remediation": "Disable public R2 URLs (CFE-003), require SHA-256 lineage and WAP branching (LKH-010/LKH-012), and enforce SafeTensors weight verification (GPU-017).",
        "frameworks": ["OWASP LLM03", "SLSA v1.0", "EU AI Act Art.10", "NIST AI RMF"],
        "clauses": (
            ("CFE-003",),
            ("LKH-010", "LKH-012"),
            ("GPU-017",),
        ),
    },
    "GCL-KC03": {
        "rule_id": "GCL-KC03",
        "name": "MultiTenantGpuSideChannelAndPiiHarvesting",
        "severity": "CRITICAL",
        "cvss": 9.6,
        "cwe": "CWE-200",
        "short_description": "Multi-Tenant GPU Side-Channel & Lakehouse PII Harvesting: Shared IPC/MPS GPU host plus cleartext NCCL fabric leaks unmasked Lakehouse PII gradients.",
        "remediation": "Enforce hardware MIG and disable hostIPC/hostPID (GPU-002/GPU-003), encrypt NCCL/RoCEv2 fabrics (GPU-005), and mandate column masking/PII tokenization (LKH-004/LKH-014).",
        "frameworks": ["GDPR Art.25", "ISO 27001 A.8.24", "NIST AI RMF"],
        "clauses": (
            ("GPU-002", "GPU-003"),
            ("GPU-005",),
            ("LKH-004", "LKH-014"),
        ),
    },
    "GCL-KC04": {
        "rule_id": "GCL-KC04",
        "name": "EdgeWafBypassToGpuFleetEconomicDos",
        "severity": "CRITICAL",
        "cvss": 9.4,
        "cwe": "CWE-770",
        "short_description": "Edge WAF Bypass to GPU Fleet Economic-DoS Exhaustion: Passive WAF or loose rate limits plus missing Bot/Turnstile gates trigger uncapped GPU HPA burn.",
        "remediation": "Switch WAF to block mode and cap inference RPM <= 600 (CFE-002/CFE-008), enable fail-closed Turnstile (CFE-015), and enforce GPU ResourceQuota + HPA ceilings (GPU-009).",
        "frameworks": ["OWASP API4", "FinOps Security", "SOC 2 A1.2"],
        "clauses": (
            ("CFE-002", "CFE-008"),
            ("CFE-015",),
            ("GPU-009",),
        ),
    },
    "GCL-KC05": {
        "rule_id": "GCL-KC05",
        "name": "LakehouseUdfEscapeToGpuHostCompromise",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "cwe": "CWE-250",
        "short_description": "Lakehouse UDF Escape to Kubernetes GPU Host Compromise: Unsandboxed Spark/Trino UDF executes inside privileged or /dev/nvidia* hostPath pod with over-privileged ServiceAccount.",
        "remediation": "Sandbox and sign Lakehouse UDFs (LKH-007), ban privileged GPU containers and /dev/nvidia* hostPaths (GPU-001/GPU-004), and strip worker ServiceAccount RBAC (GPU-010).",
        "frameworks": ["CIS Kubernetes 5.2", "NIST SP 800-190", "SOC 2 CC6.1"],
        "clauses": (
            ("LKH-007",),
            ("GPU-001", "GPU-004"),
            ("GPU-010",),
        ),
    },
    "GCL-KC06": {
        "rule_id": "GCL-KC06",
        "name": "PlaintextEdgeSecretAndGdprTimeTravelResurrection",
        "severity": "CRITICAL",
        "cvss": 9.5,
        "cwe": "CWE-459",
        "short_description": "Plaintext Edge Secret + Unvacuumed Time-Travel GDPR Resurrection: Leaked wrangler.toml secret or direct-origin bypass enables unaudited query of stale >30-day Iceberg snapshots.",
        "remediation": "Move secrets out of wrangler.toml and enforce Origin mTLS (CFE-001/CFE-005), vacuum snapshots <=30d and orphan files <=7d (LKH-005/LKH-017), and enable WORM audit logs (LKH-008).",
        "frameworks": ["GDPR Art.17", "CCPA 1798.105", "SOC 2 CC7.2"],
        "clauses": (
            ("CFE-001", "CFE-005"),
            ("LKH-005", "LKH-017"),
            ("LKH-008",),
        ),
    },
}

ALL_RULES_CATALOG: dict[str, dict[str, Any]] = {
    **gpu_mod.RULE_CATALOG,
    **cfe_mod.RULE_CATALOG,
    **lkh_mod.RULE_CATALOG,
    **KILL_CHAIN_CATALOG,
}


@dataclass(frozen=True)
class UnifiedFinding:
    """Normalized finding across all 3 pillars and 6 cross-plane kill chains."""

    rule_id: str
    pillar: str
    name: str
    severity: str
    cvss: float
    cwe: str
    resource: str
    file_path: str
    line: int
    message: str
    remediation: str
    evidence: str
    frameworks: list[str] = field(default_factory=list)
    fingerprint: str = ""
    contributing_rules: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _normalize_pillar_finding(f: Any) -> UnifiedFinding:
    return UnifiedFinding(
        rule_id=f.rule_id,
        pillar=f.pillar,
        name=f.name,
        severity=f.severity,
        cvss=float(f.cvss),
        cwe=f.cwe,
        resource=f.resource,
        file_path=f.file_path,
        line=int(f.line),
        message=f.message,
        remediation=f.remediation,
        evidence=f.evidence,
        frameworks=list(f.frameworks),
        fingerprint=f.fingerprint,
        contributing_rules=[],
    )


def _compute_kc_fingerprint(kc_id: str, matched_rules: list[str]) -> str:
    payload = f"{kc_id}|{'+'.join(sorted(matched_rules))}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:24]


def correlate_kill_chains(pillar_findings: list[UnifiedFinding], target: str = "<triplane>") -> list[UnifiedFinding]:
    """Evaluate all 6 cross-plane kill-chain correlators (GCL-KC01..GCL-KC06)."""
    by_rule: dict[str, list[UnifiedFinding]] = {}
    for f in pillar_findings:
        by_rule.setdefault(f.rule_id, []).append(f)

    kc_findings: list[UnifiedFinding] = []
    for kc_id, meta in sorted(KILL_CHAIN_CATALOG.items()):
        matched_per_clause: list[list[str]] = []
        all_clauses_satisfied = True
        for clause in meta["clauses"]:
            hits = [rid for rid in clause if rid in by_rule]
            if not hits:
                all_clauses_satisfied = False
                break
            matched_per_clause.append(hits)

        if all_clauses_satisfied:
            flat_rules = sorted({rid for grp in matched_per_clause for rid in grp})
            primary_file = by_rule[flat_rules[0]][0].file_path if flat_rules else target
            clause_expr = " + ".join("/".join(grp) for grp in matched_per_clause)
            kc_findings.append(
                UnifiedFinding(
                    rule_id=kc_id,
                    pillar="cross_plane",
                    name=meta["name"],
                    severity=meta["severity"],
                    cvss=float(meta["cvss"]),
                    cwe=meta["cwe"],
                    resource=f"triplane:{kc_id}",
                    file_path=primary_file,
                    line=1,
                    message=f"Cross-plane kill chain {kc_id} triggered via [{clause_expr}]: {meta['short_description']}",
                    remediation=meta["remediation"],
                    evidence=f"matched_rules={','.join(flat_rules)}",
                    frameworks=list(meta["frameworks"]),
                    fingerprint=_compute_kc_fingerprint(kc_id, flat_rules),
                    contributing_rules=flat_rules,
                )
            )
    return kc_findings


def _sort_unified(findings: list[UnifiedFinding]) -> list[UnifiedFinding]:
    dedup: dict[str, UnifiedFinding] = {}
    for f in findings:
        dedup[f.fingerprint] = f
    return sorted(
        dedup.values(),
        key=lambda f: (
            0 if f.pillar == "cross_plane" else 1,
            -SEVERITY_RANK[f.severity],
            f.rule_id,
            f.file_path,
            f.line,
            f.resource,
            f.fingerprint,
        ),
    )


def audit_triplane_bundle(bundle: dict[str, Any], source_path: str = "<bundle>") -> dict[str, Any]:
    """Audit a combined tri-plane dict containing optional `gpu_k8s`, `cloudflare_edge`, and `data_lakehouse` keys."""
    if not isinstance(bundle, dict):
        raise ValueError("Tri-plane bundle must be a JSON object/dict.")

    gpu_raw = bundle.get("gpu_k8s") or bundle.get("gpu") or {}
    edge_raw = bundle.get("cloudflare_edge") or bundle.get("edge") or {}
    lkh_raw = bundle.get("data_lakehouse") or bundle.get("lakehouse") or {}

    gpu_f = [_normalize_pillar_finding(f) for f in gpu_mod.audit_config(gpu_raw, source_path=f"{source_path}#gpu_k8s")] if gpu_raw else []
    edge_f = [_normalize_pillar_finding(f) for f in cfe_mod.audit_config(edge_raw, source_path=f"{source_path}#cloudflare_edge")] if edge_raw else []
    lkh_f = [_normalize_pillar_finding(f) for f in lkh_mod.audit_config(lkh_raw, source_path=f"{source_path}#data_lakehouse")] if lkh_raw else []

    pillar_all = gpu_f + edge_f + lkh_f
    kc_f = correlate_kill_chains(pillar_all, target=source_path)
    combined = _sort_unified(pillar_all + kc_f)

    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "ecosystem": "LS-130 ($999) / LS-143 ($129) / LS-142 ($99) / LS-144 ($89) / tool_317-322",
        "target": source_path,
        "summary": {
            "total_findings": len(combined),
            "gpu_findings": len(gpu_f),
            "edge_findings": len(edge_f),
            "lakehouse_findings": len(lkh_f),
            "kill_chains_triggered": len(kc_f),
            "triggered_kill_chain_ids": [k.rule_id for k in kc_f],
            "by_severity": {
                sev: sum(1 for f in combined if f.severity == sev)
                for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
            },
        },
        "findings": combined,
    }


def audit_triplane_paths(
    gpu_path: str | Path | None = None,
    edge_path: str | Path | None = None,
    lakehouse_path: str | Path | None = None,
    bundle_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run unified tri-plane audit from either a single JSON bundle or per-pillar paths."""
    if bundle_path is not None:
        bp = Path(bundle_path)
        if not bp.exists():
            raise FileNotFoundError(f"Bundle path does not exist: {bundle_path}")
        raw = json.loads(bp.read_text(encoding="utf-8"))
        return audit_triplane_bundle(raw, source_path=str(bp))

    if not any((gpu_path, edge_path, lakehouse_path)):
        raise ValueError("Provide --bundle or at least one of --gpu, --edge, or --lakehouse.")

    gpu_f = [_normalize_pillar_finding(f) for f in gpu_mod.audit_path(gpu_path)] if gpu_path else []
    edge_f = [_normalize_pillar_finding(f) for f in cfe_mod.audit_path(edge_path)] if edge_path else []
    lkh_f = [_normalize_pillar_finding(f) for f in lkh_mod.audit_path(lakehouse_path)] if lakehouse_path else []

    target_desc = ",".join(str(p) for p in (gpu_path, edge_path, lakehouse_path) if p)
    pillar_all = gpu_f + edge_f + lkh_f
    kc_f = correlate_kill_chains(pillar_all, target=target_desc)
    combined = _sort_unified(pillar_all + kc_f)

    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "ecosystem": "LS-130 ($999) / LS-143 ($129) / LS-142 ($99) / LS-144 ($89) / tool_317-322",
        "target": target_desc,
        "summary": {
            "total_findings": len(combined),
            "gpu_findings": len(gpu_f),
            "edge_findings": len(edge_f),
            "lakehouse_findings": len(lkh_f),
            "kill_chains_triggered": len(kc_f),
            "triggered_kill_chain_ids": [k.rule_id for k in kc_f],
            "by_severity": {
                sev: sum(1 for f in combined if f.severity == sev)
                for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
            },
        },
        "findings": combined,
    }


def build_unified_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """Emit OASIS SARIF 2.1.0 with all 60 rule definitions and cross-plane relatedLocations."""
    findings: list[UnifiedFinding] = report["findings"]
    by_rule: dict[str, list[UnifiedFinding]] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)

    rules = [
        {
            "id": meta["rule_id"],
            "name": meta["name"],
            "shortDescription": {"text": meta["short_description"]},
            "fullDescription": {"text": f"{meta['short_description']} Remediation: {meta['remediation']}"},
            "defaultConfiguration": {"level": SARIF_LEVEL_MAP[meta["severity"]]},
            "properties": {
                "severity": meta["severity"],
                "cvss": meta["cvss"],
                "cwe": meta["cwe"],
                "frameworks": meta["frameworks"],
            },
        }
        for _, meta in sorted(ALL_RULES_CATALOG.items())
    ]

    results: list[dict[str, Any]] = []
    for f in findings:
        entry: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL_MAP[f.severity],
            "message": {"text": f"{f.message} Remediation: {f.remediation}"},
            "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file_path},
                        "region": {"startLine": f.line},
                    }
                }
            ],
            "properties": {
                "pillar": f.pillar,
                "severity": f.severity,
                "cvss": f.cvss,
                "cwe": f.cwe,
                "resource": f.resource,
                "evidence": f.evidence,
                "frameworks": f.frameworks,
                "contributing_rules": f.contributing_rules,
            },
        }
        if f.contributing_rules:
            related: list[dict[str, Any]] = []
            rel_id = 1
            for rid in f.contributing_rules:
                for contrib in by_rule.get(rid, []):
                    related.append(
                        {
                            "id": rel_id,
                            "physicalLocation": {
                                "artifactLocation": {"uri": contrib.file_path},
                                "region": {"startLine": contrib.line},
                            },
                            "message": {"text": f"Contributing finding {contrib.rule_id} on {contrib.resource}: {contrib.message}"},
                        }
                    )
                    rel_id += 1
            if related:
                entry["relatedLocations"] = related
        results.append(entry)

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "target": report["target"],
                    "ecosystem": report["ecosystem"],
                    "summary": report["summary"],
                },
            }
        ],
    }


def format_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    findings: list[UnifiedFinding] = report["findings"]
    lines = [
        f"# Unified Tri-Plane AI Security Gate Report (`{report['target']}`)",
        "",
        f"- **Total Findings**: {s['total_findings']} (GPU: {s['gpu_findings']} | Edge: {s['edge_findings']} | Lakehouse: {s['lakehouse_findings']} | Kill Chains: {s['kill_chains_triggered']})",
        f"- **Triggered Kill Chains**: {', '.join(s['triggered_kill_chain_ids']) if s['triggered_kill_chain_ids'] else 'None'}",
        f"- **Ecosystem**: `{report['ecosystem']}`",
        "",
        "| Rule | Pillar | Severity | CVSS | Resource | Message |",
        "|------|--------|----------|------|----------|---------|",
    ]
    for f in findings:
        lines.append(
            f"| `{f.rule_id}` | `{f.pillar}` | **{f.severity}** | {f.cvss:.1f} | `{f.resource}` | {f.message} |"
        )
    if not findings:
        lines.append("| — | all | PASS | — | — | Zero tri-plane findings and zero cross-plane kill chains detected. |")
    return "\n".join(lines) + "\n"


def evaluate_fail_on(findings: list[UnifiedFinding], fail_on: str | None) -> int:
    if not fail_on:
        return 0
    threshold = SEVERITY_RANK[fail_on.upper()]
    return 2 if any(SEVERITY_RANK[f.severity] >= threshold for f in findings) else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Unified Tri-Plane AI Security Gate (60 Rules: GPU-001..018 + CFE-001..018 + LKH-001..018 + GCL-KC01..06 | LS-130 ($999) / tool_322)"
    )
    parser.add_argument("--bundle", default=None, help="Combined JSON tri-plane bundle path")
    parser.add_argument("--gpu", default=None, help="Pillar I GPU Kubernetes file or directory")
    parser.add_argument("--edge", default=None, help="Pillar II Cloudflare Edge file or directory")
    parser.add_argument("--lakehouse", default=None, help="Pillar III Data Lakehouse file or directory")
    parser.add_argument("--format", choices=["sarif", "json", "markdown"], default="sarif", help="Output format")
    parser.add_argument(
        "--fail-on",
        choices=["low", "medium", "high", "critical", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default="high",
        help="Exit with code 2 if any finding meets or exceeds this severity (default: high)",
    )
    parser.add_argument("--out", default=None, help="Optional file path to write report")
    args = parser.parse_args(argv)

    try:
        report = audit_triplane_paths(
            gpu_path=args.gpu,
            edge_path=args.edge,
            lakehouse_path=args.lakehouse,
            bundle_path=args.bundle,
        )
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if args.format == "sarif":
        rendered = json.dumps(build_unified_sarif(report), indent=2)
    elif args.format == "markdown":
        rendered = format_markdown(report)
    else:
        json_payload = dict(report)
        json_payload["findings"] = [f.to_dict() for f in report["findings"]]
        rendered = json.dumps(json_payload, indent=2)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        print(rendered)

    return evaluate_fail_on(report["findings"], args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
