#!/usr/bin/env python3
"""
Book166 Unified 65-Rule Security Gate CLI & OASIS SARIF 2.1.0 Exporter.
Aggregates:
  - Pillar 1: ebpf_runtime_auditor.py   (EBPF-001..020  | LS-88 eBPFRuntimeGuard Pro  | tool_173)
  - Pillar 2: graphql_api_auditor.py    (GQL-001..020   | LS-89 GraphQLAPIGuard Pro   | tool_174)
  - Pillar 3: multicloud_iam_auditor.py (MCIAM-001..020 | LS-90 ZeroTrustIAMGuard Pro | tool_175)
  - Cross-Layer Attack Chain Engine     (EGIAM-X01..X05 | 5 compound attack chains)

Zero external dependencies (Python 3.11+ stdlib only).
Exit codes: 0 = PASS, 1 = GATE VIOLATION, 2 = CLI / INPUT ERROR.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import ebpf_runtime_auditor as ebpf_mod
import graphql_api_auditor as gql_mod
import multicloud_iam_auditor as iam_mod

GATE_NAME = "Book166 Unified eBPF + GraphQL + Multi-Cloud IAM Security Gate"
GATE_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

CROSS_LAYER_RULES: dict[str, dict[str, Any]] = {
    "EGIAM-X01": {
        "title": "Container Escape to Multi-Cloud Admin Takeover Chain",
        "severity": "CRITICAL",
        "cwe": "CWE-269",
        "left_pillar": "eBPF",
        "left_rules": {"EBPF-001", "EBPF-002", "EBPF-003", "EBPF-004", "EBPF-008"},
        "right_pillar": "Multi-Cloud IAM",
        "right_rules": {"MCIAM-001", "MCIAM-002", "MCIAM-004", "MCIAM-009", "MCIAM-015"},
        "message": "Permissive kernel/container runtime (privileged/CAP_SYS_ADMIN/escape gaps) combined with over-privileged Multi-Cloud IAM enables direct container-escape to cloud admin takeover.",
        "remediation": "Enforce least-privilege CAP_BPF/BPF-LSM container isolation and eliminate wildcard IAM, PassRole, and unbound OIDC trust policies.",
    },
    "EGIAM-X02": {
        "title": "GraphQL AuthZ/IDOR Exposure Amplified by Blind Kernel Runtime",
        "severity": "CRITICAL",
        "cwe": "CWE-862",
        "left_pillar": "GraphQL",
        "left_rules": {"GQL-001", "GQL-006", "GQL-007", "GQL-011", "GQL-012"},
        "right_pillar": "eBPF",
        "right_rules": {"EBPF-006", "EBPF-008", "EBPF-013", "EBPF-014", "EBPF-018"},
        "message": "Unauthenticated/IDOR GraphQL endpoints execute inside containers without inline BPF-LSM/seccomp enforcement or active Tetragon Sigkill policies.",
        "remediation": "Enforce declarative @auth/@requiresScopes on GraphQL resolvers and enable inline BPF-LSM + seccomp RuntimeDefault containment.",
    },
    "EGIAM-X03": {
        "title": "GraphQL Data Exfiltration Coupled with Over-Privileged Multi-Cloud IAM",
        "severity": "CRITICAL",
        "cwe": "CWE-200",
        "left_pillar": "GraphQL",
        "left_rules": {"GQL-001", "GQL-006", "GQL-007", "GQL-008", "GQL-015"},
        "right_pillar": "Multi-Cloud IAM",
        "right_rules": {"MCIAM-001", "MCIAM-005", "MCIAM-011", "MCIAM-015", "MCIAM-017"},
        "message": "Exposed GraphQL schema/fields or missing Trusted Documents paired with wildcard KMS/Secrets/IAM permissions enable rapid cross-cloud data exfiltration.",
        "remediation": "Lock down GraphQL to Trusted Documents + strict @auth and scope backend cloud IAM roles with resource ARNs and VPC endpoint conditions.",
    },
    "EGIAM-X04": {
        "title": "GraphQL Algorithmic DoS Compounded by eBPF Telemetry Blindness",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "left_pillar": "GraphQL",
        "left_rules": {"GQL-002", "GQL-003", "GQL-004", "GQL-005", "GQL-013", "GQL-014", "GQL-016"},
        "right_pillar": "eBPF",
        "right_rules": {"EBPF-007", "EBPF-011", "EBPF-018", "EBPF-020"},
        "message": "Unbounded GraphQL depth/complexity/alias/batch amplification can flood pod syscalls and overflow legacy eBPF perf buffers without lost-event alerting.",
        "remediation": "Enforce GraphQL depth/complexity/alias/batch budgets and migrate eBPF telemetry to BPF_MAP_TYPE_RINGBUF with dropped-event alerting.",
    },
    "EGIAM-X05": {
        "title": "Cross-Cloud OIDC Federation Drift Paired with Unsigned/Mutable Kernel Runtime",
        "severity": "CRITICAL",
        "cwe": "CWE-345",
        "left_pillar": "Multi-Cloud IAM",
        "left_rules": {"MCIAM-003", "MCIAM-004", "MCIAM-005", "MCIAM-010", "MCIAM-016", "MCIAM-020"},
        "right_pillar": "eBPF",
        "right_rules": {"EBPF-009", "EBPF-010", "EBPF-012", "EBPF-017", "EBPF-019"},
        "message": "Weak cross-cloud OIDC/STS trust or audit-log tampering paired with writable /sys/fs/bpf or unsigned eBPF bytecode enables stealth kernel-level persistence.",
        "remediation": "Pin OIDC sub/aud claims, deny StopLogging/DeleteTrail via SCP, sign all eBPF ELF/policy artifacts, and mount /sys/fs/bpf read-only.",
    },
}


@dataclass(frozen=True)
class UnifiedFinding:
    rule_id: str
    pillar: str
    tool_id: str
    sku_id: str
    severity: str
    title: str
    message: str
    file_path: str
    line: int
    cwe: str
    remediation: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _convert(item: Any) -> UnifiedFinding:
    d = item.to_dict() if hasattr(item, "to_dict") else dict(item)
    return UnifiedFinding(
        rule_id=d["rule_id"],
        pillar=d["pillar"],
        tool_id=d["tool_id"],
        sku_id=d["sku_id"],
        severity=d["severity"],
        title=d["title"],
        message=d["message"],
        file_path=d["file_path"],
        line=int(d.get("line", 1)),
        cwe=d["cwe"],
        remediation=d["remediation"],
        evidence=d.get("evidence", ""),
    )


def correlate_findings(base_findings: list[UnifiedFinding]) -> list[UnifiedFinding]:
    by_rule: dict[str, list[UnifiedFinding]] = {}
    for f in base_findings:
        by_rule.setdefault(f.rule_id, []).append(f)

    correlated: list[UnifiedFinding] = []
    for xid, spec in CROSS_LAYER_RULES.items():
        left_hits = sorted(r for r in spec["left_rules"] if r in by_rule)
        right_hits = sorted(r for r in spec["right_rules"] if r in by_rule)
        if left_hits and right_hits:
            anchor = by_rule[left_hits[0]][0]
            evidence = f"{spec['left_pillar']}={','.join(left_hits)} + {spec['right_pillar']}={','.join(right_hits)}"
            correlated.append(
                UnifiedFinding(
                    rule_id=xid,
                    pillar="Cross-Layer Attack Chain Correlation",
                    tool_id="tool_173+tool_174+tool_175",
                    sku_id="LS-88+LS-89+LS-90",
                    severity=spec["severity"],
                    title=spec["title"],
                    message=spec["message"],
                    file_path=anchor.file_path,
                    line=anchor.line,
                    cwe=spec["cwe"],
                    remediation=spec["remediation"],
                    evidence=evidence,
                )
            )
    return correlated


def _collect_pillar_findings(
    ebpf_path: Path | None,
    graphql_path: Path | None,
    iam_path: Path | None,
) -> list[UnifiedFinding]:
    all_findings: list[UnifiedFinding] = []
    if ebpf_path is not None:
        all_findings.extend(_convert(f) for f in ebpf_mod.audit_path(ebpf_path))
    if graphql_path is not None:
        all_findings.extend(_convert(f) for f in gql_mod.audit_path(graphql_path))
    if iam_path is not None:
        all_findings.extend(_convert(f) for f in iam_mod.audit_path(iam_path))
    all_findings.extend(correlate_findings(all_findings))
    all_findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.rule_id, f.file_path, f.line))
    return all_findings


def _all_rule_catalog() -> dict[str, dict[str, str]]:
    catalog: dict[str, dict[str, str]] = {}
    for rid, meta in ebpf_mod.RULE_METADATA.items():
        catalog[rid] = {**meta, "pillar": ebpf_mod.PILLAR}
    for rid, meta in gql_mod.RULE_METADATA.items():
        catalog[rid] = {**meta, "pillar": gql_mod.PILLAR}
    for rid, meta in iam_mod.RULE_METADATA.items():
        catalog[rid] = {**meta, "pillar": iam_mod.PILLAR}
    for rid, meta in CROSS_LAYER_RULES.items():
        catalog[rid] = {
            "title": meta["title"],
            "severity": meta["severity"],
            "cwe": meta["cwe"],
            "remediation": meta["remediation"],
            "pillar": "Cross-Layer Attack Chain Correlation",
        }
    return catalog


def _fingerprint(f: UnifiedFinding) -> str:
    raw = f"{f.rule_id}|{f.file_path}|{f.line}|{f.evidence}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _to_sarif_uri(file_path: str) -> str:
    p = file_path.replace("\\", "/")
    if p.startswith("/"):
        p = p.lstrip("/")
    return p or "unknown"


def build_sarif(findings: list[UnifiedFinding]) -> dict[str, Any]:
    catalog = _all_rule_catalog()
    rules_list = []
    for rid in sorted(catalog.keys()):
        meta = catalog[rid]
        rules_list.append(
            {
                "id": rid,
                "name": rid.replace("-", "_"),
                "shortDescription": {"text": meta["title"]},
                "fullDescription": {"text": meta["remediation"]},
                "defaultConfiguration": {"level": SARIF_LEVEL.get(meta["severity"], "warning")},
                "properties": {
                    "pillar": meta["pillar"],
                    "severity": meta["severity"],
                    "cwe": meta["cwe"],
                    "tags": ["security", meta["cwe"], meta["pillar"]],
                },
            }
        )

    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f"{f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _to_sarif_uri(f.file_path)},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": _fingerprint(f)},
                "properties": {
                    "pillar": f.pillar,
                    "toolId": f.tool_id,
                    "skuId": f.sku_id,
                    "severity": f.severity,
                    "cwe": f.cwe,
                    "evidence": f.evidence,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": GATE_NAME,
                        "version": GATE_VERSION,
                        "informationUri": "https://laabe-studio.pages.dev/tools/",
                        "rules": rules_list,
                    }
                },
                "results": results,
            }
        ],
    }


def build_json_report(
    findings: list[UnifiedFinding],
    targets: dict[str, str | None],
    fail_on: str,
) -> dict[str, Any]:
    by_sev = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    by_pillar: dict[str, int] = {}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        by_pillar[f.pillar] = by_pillar.get(f.pillar, 0) + 1

    threshold = SEVERITY_RANK.get(fail_on, 99) if fail_on != "NONE" else 99
    gate_passed = not any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings)
    cross_hits = [f.rule_id for f in findings if f.rule_id.startswith("EGIAM-X")]

    core = {
        "gate": {
            "name": GATE_NAME,
            "version": GATE_VERSION,
            "rules_total": len(_all_rule_catalog()),
            "companions": {
                "ebpf": {"sku": ebpf_mod.SKU_ID, "product": ebpf_mod.PRODUCT_NAME, "tool_id": ebpf_mod.TOOL_ID},
                "graphql": {"sku": gql_mod.SKU_ID, "product": gql_mod.PRODUCT_NAME, "tool_id": gql_mod.TOOL_ID},
                "multicloud_iam": {"sku": iam_mod.SKU_ID, "product": iam_mod.PRODUCT_NAME, "tool_id": iam_mod.TOOL_ID},
            },
        },
        "targets": targets,
        "fail_on": fail_on,
        "gate_passed": gate_passed,
        "summary": {
            "total_findings": len(findings),
            "by_severity": by_sev,
            "by_pillar": by_pillar,
            "cross_layer_chains": cross_hits,
        },
        "findings": [f.to_dict() for f in findings],
    }
    digest = hashlib.sha256(json.dumps(core, sort_keys=True).encode("utf-8")).hexdigest()
    core["sha256"] = digest
    return core


def format_human_summary(report: dict[str, Any]) -> str:
    s = report["summary"]
    status = "PASS" if report["gate_passed"] else "FAIL"
    lines = [
        f"=== {report['gate']['name']} v{report['gate']['version']} ===",
        f"Status        : {status} (fail-on={report['fail_on']})",
        f"Rules Loaded  : {report['gate']['rules_total']} (20 eBPF + 20 GraphQL + 20 Multi-Cloud IAM + 5 Cross-Layer)",
        f"Findings      : {s['total_findings']} "
        f"(CRITICAL={s['by_severity']['CRITICAL']}, HIGH={s['by_severity']['HIGH']}, "
        f"MEDIUM={s['by_severity']['MEDIUM']}, LOW={s['by_severity']['LOW']})",
        f"Attack Chains : {', '.join(s['cross_layer_chains']) if s['cross_layer_chains'] else 'None'}",
        f"SHA-256       : {report['sha256']}",
    ]
    for f in report["findings"]:
        lines.append(f"  [{f['severity']:8s}] {f['rule_id']:9s} {f['file_path']}:{f['line']} — {f['title']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=GATE_NAME)
    parser.add_argument("--ebpf", help="File or directory for eBPF / Kubernetes runtime audit (LS-88 / tool_173)")
    parser.add_argument("--graphql", help="File or directory for GraphQL SDL / gateway audit (LS-89 / tool_174)")
    parser.add_argument("--iam", help="File or directory for Multi-Cloud IAM / Terraform audit (LS-90 / tool_175)")
    parser.add_argument("--fail-on", default="HIGH", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"])
    parser.add_argument("--json-out", help="Write deterministic JSON report to file")
    parser.add_argument("--sarif-out", help="Write OASIS SARIF 2.1.0 report to file")
    parser.add_argument("--format", default="text", choices=["text", "json"], help="Stdout format")
    args = parser.parse_args(argv)

    if not any((args.ebpf, args.graphql, args.iam)):
        print("[ERROR] At least one target flag (--ebpf, --graphql, or --iam) is required.", file=sys.stderr)
        return 2

    resolved: dict[str, Path | None] = {}
    for name, raw_p in (("ebpf", args.ebpf), ("graphql", args.graphql), ("iam", args.iam)):
        if raw_p is None:
            resolved[name] = None
        else:
            p = Path(raw_p)
            if not p.exists():
                print(f"[ERROR] Path for --{name} does not exist: {p}", file=sys.stderr)
                return 2
            resolved[name] = p

    findings = _collect_pillar_findings(resolved["ebpf"], resolved["graphql"], resolved["iam"])
    targets = {k: (str(v) if v is not None else None) for k, v in resolved.items()}
    report = build_json_report(findings, targets, args.fail_on)

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.sarif_out:
        sarif_doc = build_sarif(findings)
        Path(args.sarif_out).write_text(json.dumps(sarif_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_human_summary(report))

    return 0 if report["gate_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
