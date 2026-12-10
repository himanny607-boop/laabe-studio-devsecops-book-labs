#!/usr/bin/env python3
"""
Book174 Unified 65-Rule Governance Gate CLI & OASIS SARIF 2.1.0 Exporter.
Aggregates:
  - Pillar 1: container_sbom_auditor.py (SBOM-001..020   | LS-94 ContainerImageSBOMGuard Pro   | tool_189)
  - Pillar 2: cloud_finops_auditor.py   (FINOPS-001..020 | LS-95 CloudFinOpsWasteGuard Pro     | tool_190)
  - Pillar 3: pci_dss_4_0_auditor.py    (PCI4-001..020   | LS-96 PCI-DSS 4.0 ComplianceGuard Pro | tool_191)
  - Cross-Layer Risk Correlation Engine (SFP-X01..X05    | 5 compound supply-chain/FinOps/PCI chains)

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

import cloud_finops_auditor as finops_mod
import container_sbom_auditor as sbom_mod
import pci_dss_4_0_auditor as pci_mod

GATE_NAME = "Book174 Unified Container SBOM + Cloud FinOps + PCI-DSS 4.0 Gate"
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
    "SFP-X01": {
        "title": "Unsigned or Vulnerable Container Supply Chain Deployed into Unsegmented PCI-DSS CDE",
        "severity": "CRITICAL",
        "cwe": "CWE-829",
        "left_pillar": "Container SBOM",
        "left_rules": {"SBOM-001", "SBOM-004", "SBOM-007", "SBOM-008", "SBOM-011", "SBOM-019"},
        "right_pillar": "PCI-DSS 4.0",
        "right_rules": {"PCI4-001", "PCI4-002", "PCI4-004", "PCI4-009"},
        "message": "Unpinned, unsigned, or KEV-vulnerable container artifacts coexist with unsegmented CDE boundaries or missing WAF/encryption, creating a direct supply-chain-to-PAN breach path.",
        "remediation": "Enforce digest pinning, Sigstore Cosign keyless verification, SLSA v1.0 provenance, strict CDE micro-segmentation, and blocking WAF rules.",
    },
    "SFP-X02": {
        "title": "Magecart E-Skimming Chain — Unpinned SBOM Integrity Paired with PCI-DSS 4.0 Req 6.4.3 & 11.6.1 Gaps",
        "severity": "CRITICAL",
        "cwe": "CWE-353",
        "left_pillar": "Container SBOM",
        "left_rules": {"SBOM-009", "SBOM-010", "SBOM-014", "SBOM-017", "SBOM-020"},
        "right_pillar": "PCI-DSS 4.0",
        "right_rules": {"PCI4-008", "PCI4-018"},
        "message": "Unpinned build dependencies or incomplete SBOM integrity coupled with unauthorized payment page scripts (missing SRI/CSP) and missing Req 11.6.1 tamper detection expose checkout flows to Magecart skimming.",
        "remediation": "Lock package hashes with CycloneDX 1.5 SBOM diffing, enforce script SRI + strict CSP (Req 6.4.3), and enable <=7-day tamper detection (Req 11.6.1).",
    },
    "SFP-X03": {
        "title": "Shadow Cryptojacking & Egress Drain — Idle Untagged GPU/Cloud Assets Paired with Root/Vulnerable Containers",
        "severity": "CRITICAL",
        "cwe": "CWE-400",
        "left_pillar": "Container SBOM",
        "left_rules": {"SBOM-002", "SBOM-005", "SBOM-006", "SBOM-011", "SBOM-015"},
        "right_pillar": "Cloud FinOps",
        "right_rules": {"FINOPS-001", "FINOPS-003", "FINOPS-004", "FINOPS-013", "FINOPS-018"},
        "message": "Root or bloated containers with hardcoded credentials/CVEs operating beside untagged idle GPU/compute instances and disabled cost anomaly detection conceal cryptojacking and bulk egress exfiltration.",
        "remediation": "Migrate to non-root Distroless/Chainguard images, enforce mandatory FinOps tags, terminate idle GPU/zombie compute, and activate automated cost anomaly alerts.",
    },
    "SFP-X04": {
        "title": "Compliance Blindness & Log-Spend Runaway — Unbounded FinOps Telemetry Paired with Broken PCI-DSS Req 10/11",
        "severity": "HIGH",
        "cwe": "CWE-778",
        "left_pillar": "Cloud FinOps",
        "left_rules": {"FINOPS-001", "FINOPS-002", "FINOPS-011", "FINOPS-014", "FINOPS-018"},
        "right_pillar": "PCI-DSS 4.0",
        "right_rules": {"PCI4-014", "PCI4-015", "PCI4-017", "PCI4-019"},
        "message": "Unbounded log ingestion without storage tiering or FOCUS 1.0 attribution paired with disabled automated SIEM log review or insufficient 12-month retention creates runaway spend alongside compliance blindness.",
        "remediation": "Implement tiered log storage (90-day hot SIEM + 12-month cold archive), FOCUS 1.0 telemetry attribution, and automated PCI-DSS 4.0 Req 10.4.1.1 SIEM correlation.",
    },
    "SFP-X05": {
        "title": "Shadow Non-Prod PCI Scope Creep — Orphaned Volumes, Stale Snapshots & 24x7 Dev Infra Exposing Cardholder Data",
        "severity": "HIGH",
        "cwe": "CWE-200",
        "left_pillar": "Cloud FinOps",
        "left_rules": {"FINOPS-005", "FINOPS-012", "FINOPS-015", "FINOPS-017"},
        "right_pillar": "PCI-DSS 4.0",
        "right_rules": {"PCI4-003", "PCI4-004", "PCI4-012", "PCI4-020"},
        "message": "Orphaned volumes, stale snapshots (>90d), and 24x7 non-production databases coexisting with unmasked/unencrypted PAN or missing CDE MFA expand PCI-DSS audit scope and breach liability.",
        "remediation": "Purge orphaned volumes and stale snapshots, schedule non-prod shutdowns, prohibit live PAN in non-prod (Req 6.5.3), and enforce CDE-wide MFA (Req 8.4.2).",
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
                    pillar="Cross-Layer Risk Correlation",
                    tool_id="tool_189+tool_190+tool_191",
                    sku_id="LS-94+LS-95+LS-96",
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
    sbom_path: Path | None,
    finops_path: Path | None,
    pci_path: Path | None,
) -> list[UnifiedFinding]:
    all_findings: list[UnifiedFinding] = []
    if sbom_path is not None:
        all_findings.extend(_convert(f) for f in sbom_mod.audit_path(sbom_path))
    if finops_path is not None:
        all_findings.extend(_convert(f) for f in finops_mod.audit_path(finops_path))
    if pci_path is not None:
        all_findings.extend(_convert(f) for f in pci_mod.audit_path(pci_path))
    all_findings.extend(correlate_findings(all_findings))
    all_findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.rule_id, f.file_path, f.line))
    return all_findings


def _all_rule_catalog() -> dict[str, dict[str, str]]:
    catalog: dict[str, dict[str, str]] = {}
    for rid, meta in sbom_mod.RULE_METADATA.items():
        catalog[rid] = {**meta, "pillar": sbom_mod.PILLAR}
    for rid, meta in finops_mod.RULE_METADATA.items():
        catalog[rid] = {**meta, "pillar": finops_mod.PILLAR}
    for rid, meta in pci_mod.RULE_METADATA.items():
        catalog[rid] = {**meta, "pillar": pci_mod.PILLAR}
    for rid, meta in CROSS_LAYER_RULES.items():
        catalog[rid] = {
            "title": meta["title"],
            "severity": meta["severity"],
            "cwe": meta["cwe"],
            "remediation": meta["remediation"],
            "pillar": "Cross-Layer Risk Correlation",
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
                    "tags": ["security", "finops", "pci-dss-4.0", meta["cwe"], meta["pillar"]],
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
    cross_hits = [f.rule_id for f in findings if f.rule_id.startswith("SFP-X")]

    core = {
        "gate": {
            "name": GATE_NAME,
            "version": GATE_VERSION,
            "rules_total": len(_all_rule_catalog()),
            "companions": {
                "container_sbom": {"sku": sbom_mod.SKU_ID, "product": sbom_mod.PRODUCT_NAME, "tool_id": sbom_mod.TOOL_ID},
                "cloud_finops": {"sku": finops_mod.SKU_ID, "product": finops_mod.PRODUCT_NAME, "tool_id": finops_mod.TOOL_ID},
                "pci_dss_4_0": {"sku": pci_mod.SKU_ID, "product": pci_mod.PRODUCT_NAME, "tool_id": pci_mod.TOOL_ID},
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
        f"Rules Loaded  : {report['gate']['rules_total']} (20 Container SBOM + 20 Cloud FinOps + 20 PCI-DSS 4.0 + 5 Cross-Layer)",
        f"Findings      : {s['total_findings']} "
        f"(CRITICAL={s['by_severity']['CRITICAL']}, HIGH={s['by_severity']['HIGH']}, "
        f"MEDIUM={s['by_severity']['MEDIUM']}, LOW={s['by_severity']['LOW']})",
        f"Risk Chains   : {', '.join(s['cross_layer_chains']) if s['cross_layer_chains'] else 'None'}",
        f"SHA-256       : {report['sha256']}",
    ]
    for f in report["findings"]:
        lines.append(f"  [{f['severity']:8s}] {f['rule_id']:10s} {f['file_path']}:{f['line']} — {f['title']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=GATE_NAME)
    parser.add_argument("--sbom", help="File or directory for Container SBOM / OCI audit (LS-94 / tool_189)")
    parser.add_argument("--finops", help="File or directory for Cloud FinOps / FOCUS 1.0 audit (LS-95 / tool_190)")
    parser.add_argument("--pci", help="File or directory for PCI-DSS 4.0 Compliance-as-Code audit (LS-96 / tool_191)")
    parser.add_argument("--fail-on", default="HIGH", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"])
    parser.add_argument("--json-out", help="Write deterministic JSON report to file")
    parser.add_argument("--sarif-out", help="Write OASIS SARIF 2.1.0 report to file")
    parser.add_argument("--format", default="text", choices=["text", "json"], help="Stdout format")
    args = parser.parse_args(argv)

    if not any((args.sbom, args.finops, args.pci)):
        print("[ERROR] At least one target flag (--sbom, --finops, or --pci) is required.", file=sys.stderr)
        return 2

    resolved: dict[str, Path | None] = {}
    for name, raw_p in (("sbom", args.sbom), ("finops", args.finops), ("pci", args.pci)):
        if raw_p is None:
            resolved[name] = None
        else:
            p = Path(raw_p)
            if not p.exists():
                print(f"[ERROR] Path for --{name} does not exist: {p}", file=sys.stderr)
                return 2
            resolved[name] = p

    findings = _collect_pillar_findings(resolved["sbom"], resolved["finops"], resolved["pci"])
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
