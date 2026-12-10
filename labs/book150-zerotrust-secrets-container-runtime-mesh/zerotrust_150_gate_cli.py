#!/usr/bin/env python3
"""
Book150 Unified Zero-Trust Secrets, Container Runtime & Service Mesh Security Gate CLI
(150th Flagship Edition — Aligned with LS-76/77/78 & tool_141/142/143)

Zero-dependency Python 3.11+ standard library only.
Integrates:
  - vault_secrets_auditor.py     (20 rules: VAULT-001..020)
  - container_runtime_auditor.py (20 rules: RUNTIME-001..020)
  - spiffe_mesh_auditor.py       (20 rules: MESH-001..020)
  - Cross-layer correlation      ( 5 rules: ZT150-X01..X05)
Total: 65 deterministic security rules + OASIS SARIF 2.1.0 + JSON + Markdown outputs.

Exit Codes:
  0 — Gate passed (no findings at or above --fail-on threshold)
  1 — Invalid CLI arguments or nonexistent target path
  2 — Policy gate failed (findings at or above --fail-on threshold)

Run with:
  PYTHONDONTWRITEBYTECODE=1 python3 -B zerotrust_150_gate_cli.py --target <path> --fail-on HIGH --sarif-out report.sarif
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import pathlib
import sys
from typing import Any

import container_runtime_auditor
import spiffe_mesh_auditor
import vault_secrets_auditor


TOOL_NAME = "ZeroTrust150Gate"
TOOL_VERSION = "1.50.0"
INFO_URI = "https://laabe-studio.pages.dev/tools/"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

CROSS_LAYER_CATALOG: dict[str, dict[str, Any]] = {
    "ZT150-X01": {
        "title": "Cross-Layer Secret-to-Cluster Takeover Chain (Vault/Secrets + Privileged Container)",
        "severity": "CRITICAL",
        "cwe": "CWE-269",
        "security_severity": "9.9",
        "remediation": "Eliminate hardcoded/over-privileged Vault secrets and enforce non-root, unprivileged container securityContext simultaneously.",
    },
    "ZT150-X02": {
        "title": "Cross-Layer Container Breakout to Mesh Identity Impersonation Chain",
        "severity": "CRITICAL",
        "cwe": "CWE-287",
        "security_severity": "9.7",
        "remediation": "Restore container kernel isolation (drop hostPath/hostNetwork, add Seccomp) and enforce SPIRE hardware/PSAT attestation with STRICT mTLS.",
    },
    "ZT150-X03": {
        "title": "Cross-Layer East-West Cleartext Lateral Movement & Egress Exfiltration Chain",
        "severity": "CRITICAL",
        "cwe": "CWE-319",
        "security_severity": "9.6",
        "remediation": "Lock down PeerAuthentication to STRICT, scope AuthorizationPolicy principals, and switch outboundTrafficPolicy to REGISTRY_ONLY.",
    },
    "ZT150-X04": {
        "title": "Cross-Layer Stale Cryptographic Credential Persistence Chain",
        "severity": "HIGH",
        "cwe": "CWE-613",
        "security_severity": "8.4",
        "remediation": "Bound both Vault dynamic/PKI TTLs (<=24h / <=30d) and SPIRE X.509/JWT SVID TTLs (<=24h / <=1h) for synchronized short-lived rotation.",
    },
    "ZT150-X05": {
        "title": "Cross-Layer Supply-Chain Tampering to Mutable Runtime Drift Chain",
        "severity": "HIGH",
        "cwe": "CWE-829",
        "security_severity": "8.7",
        "remediation": "Pin container images by @sha256 digest, enforce readOnlyRootFilesystem + drop ALL capabilities, and scope Sidecar/AuthorizationPolicy boundaries.",
    },
}


@dataclasses.dataclass(frozen=True)
class UnifiedFinding:
    rule_id: str
    pillar: str
    severity: str
    title: str
    file_path: str
    line: int
    message: str
    remediation: str
    cwe: str = ""
    evidence: str = ""

    def fingerprint(self) -> str:
        raw = f"{self.rule_id}|{self.file_path}|{self.line}|{self.message}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]

    def to_dict(self) -> dict[str, Any]:
        d = dataclasses.asdict(self)
        d["fingerprint"] = self.fingerprint()
        return d


def get_full_rule_catalog() -> dict[str, dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for catalog in (
        vault_secrets_auditor.RULE_CATALOG,
        container_runtime_auditor.RULE_CATALOG,
        spiffe_mesh_auditor.RULE_CATALOG,
        CROSS_LAYER_CATALOG,
    ):
        merged.update(catalog)
    return merged


def evaluate_cross_layer_correlations(findings: list[UnifiedFinding], target_label: str) -> list[UnifiedFinding]:
    """Synthesize compound zero-trust exposure chains across Secrets, Runtime, and Mesh pillars."""
    rule_ids = {f.rule_id for f in findings}
    cross: list[UnifiedFinding] = []

    def _add(rule_id: str, msg: str, triggers: list[str]) -> None:
        meta = CROSS_LAYER_CATALOG[rule_id]
        cross.append(
            UnifiedFinding(
                rule_id=rule_id,
                pillar="cross_layer",
                severity=meta["severity"],
                title=meta["title"],
                file_path=target_label,
                line=1,
                message=msg,
                remediation=meta["remediation"],
                cwe=meta["cwe"],
                evidence=f"correlated={','.join(sorted(triggers))}",
            )
        )

    # ZT150-X01: Secret compromise + privileged/root container
    secret_hits = rule_ids & {"VAULT-001", "VAULT-002", "VAULT-009", "VAULT-010", "VAULT-011", "VAULT-012", "VAULT-015"}
    priv_hits = rule_ids & {"RUNTIME-001", "RUNTIME-011", "RUNTIME-015", "RUNTIME-016"}
    if secret_hits and priv_hits:
        _add(
            "ZT150-X01",
            f"Secrets weaknesses ({', '.join(sorted(secret_hits))}) compound with privileged runtime exposure ({', '.join(sorted(priv_hits))}), enabling full cluster/node takeover.",
            list(secret_hits | priv_hits),
        )

    # ZT150-X02: Container breakout + weak SPIRE/mTLS trust
    breakout_hits = rule_ids & {"RUNTIME-011", "RUNTIME-015", "RUNTIME-016", "RUNTIME-017"}
    identity_hits = rule_ids & {"MESH-003", "MESH-005", "MESH-008", "MESH-009", "MESH-014"}
    if breakout_hits and identity_hits:
        _add(
            "ZT150-X02",
            f"Runtime isolation gaps ({', '.join(sorted(breakout_hits))}) compound with weak mesh/SPIRE identity enforcement ({', '.join(sorted(identity_hits))}).",
            list(breakout_hits | identity_hits),
        )

    # ZT150-X03: Cleartext/wildcard east-west + unrestricted egress
    eastwest_hits = rule_ids & {"MESH-009", "MESH-011", "MESH-014"}
    egress_hits = rule_ids & {"MESH-016", "MESH-017"}
    if eastwest_hits and egress_hits:
        _add(
            "ZT150-X03",
            f"Permissive east-west mesh posture ({', '.join(sorted(eastwest_hits))}) paired with unrestricted egress ({', '.join(sorted(egress_hits))}) creates a direct lateral exfiltration path.",
            list(eastwest_hits | egress_hits),
        )

    # ZT150-X04: Stale Vault/ExternalSecret TTL + long-lived SPIRE SVID TTL
    vault_ttl_hits = rule_ids & {"VAULT-006", "VAULT-007", "VAULT-016"}
    spire_ttl_hits = rule_ids & {"MESH-002"}
    if vault_ttl_hits and spire_ttl_hits:
        _add(
            "ZT150-X04",
            f"Excessive secret/PKI TTLs ({', '.join(sorted(vault_ttl_hits))}) combined with long-lived SPIRE SVIDs ({', '.join(sorted(spire_ttl_hits))}) prolong post-compromise credential validity.",
            list(vault_ttl_hits | spire_ttl_hits),
        )

    # ZT150-X05: Supply chain unpinned + mutable rootFS/capabilities + broad mesh
    sc_hits = rule_ids & {"RUNTIME-002", "RUNTIME-003", "RUNTIME-005"}
    mut_hits = rule_ids & {"RUNTIME-013", "RUNTIME-014"}
    mesh_broad = rule_ids & {"MESH-011", "MESH-012", "MESH-018"}
    if sc_hits and mut_hits and mesh_broad:
        _add(
            "ZT150-X05",
            f"Unpinned supply chain ({', '.join(sorted(sc_hits))}) + mutable runtime ({', '.join(sorted(mut_hits))}) + broad mesh visibility ({', '.join(sorted(mesh_broad))}) enable stealth runtime drift.",
            list(sc_hits | mut_hits | mesh_broad),
        )

    return cross


def scan_target(target: str | pathlib.Path) -> list[UnifiedFinding]:
    """Run all three pillar auditors + cross-layer correlation against a file or directory."""
    p = pathlib.Path(target)
    unified: list[UnifiedFinding] = []

    for f in vault_secrets_auditor.audit_vault_path(p):
        unified.append(
            UnifiedFinding(
                rule_id=f.rule_id,
                pillar="vault_secrets",
                severity=f.severity,
                title=f.title,
                file_path=f.file_path,
                line=f.line,
                message=f.message,
                remediation=f.remediation,
                cwe=f.cwe,
                evidence=f.evidence,
            )
        )

    for f in container_runtime_auditor.audit_runtime_path(p):
        unified.append(
            UnifiedFinding(
                rule_id=f.rule_id,
                pillar="container_runtime",
                severity=f.severity,
                title=f.title,
                file_path=f.file_path,
                line=f.line,
                message=f.message,
                remediation=f.remediation,
                cwe=f.cwe,
                evidence=f.evidence,
            )
        )

    for f in spiffe_mesh_auditor.audit_mesh_path(p):
        unified.append(
            UnifiedFinding(
                rule_id=f.rule_id,
                pillar="spiffe_mesh",
                severity=f.severity,
                title=f.title,
                file_path=f.file_path,
                line=f.line,
                message=f.message,
                remediation=f.remediation,
                cwe=f.cwe,
                evidence=f.evidence,
            )
        )

    unified.extend(evaluate_cross_layer_correlations(unified, str(p)))
    unified.sort(key=lambda x: (-SEVERITY_ORDER.get(x.severity, 0), x.rule_id, x.file_path, x.line))
    return unified


def _sarif_level(severity: str) -> str:
    if severity in {"CRITICAL", "HIGH"}:
        return "error"
    if severity == "MEDIUM":
        return "warning"
    return "note"


def build_sarif_report(findings: list[UnifiedFinding], base_dir: pathlib.Path | None = None) -> dict[str, Any]:
    """Generate an OASIS SARIF 2.1.0 compliant log with full 65-rule metadata and fingerprints."""
    catalog = get_full_rule_catalog()
    rules_list: list[dict[str, Any]] = []
    for rid in sorted(catalog.keys()):
        meta = catalog[rid]
        rules_list.append(
            {
                "id": rid,
                "name": rid.replace("-", "_"),
                "shortDescription": {"text": meta["title"]},
                "fullDescription": {"text": f"{meta['title']}. Remediation: {meta['remediation']}"},
                "defaultConfiguration": {"level": _sarif_level(meta["severity"])},
                "helpUri": INFO_URI,
                "properties": {
                    "tags": ["security", "zero-trust", meta.get("cwe", "CWE-693")],
                    "security-severity": meta.get("security_severity", "7.0"),
                    "severity": meta["severity"],
                },
            }
        )

    results_list: list[dict[str, Any]] = []
    for f in findings:
        uri = f.file_path
        if base_dir is not None:
            try:
                uri = str(pathlib.Path(f.file_path).resolve().relative_to(base_dir.resolve()))
            except Exception:
                uri = f.file_path
        uri = uri.replace("\\", "/")
        results_list.append(
            {
                "ruleId": f.rule_id,
                "level": _sarif_level(f.severity),
                "message": {"text": f"{f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(1, int(f.line))},
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": f.fingerprint(),
                },
                "properties": {
                    "pillar": f.pillar,
                    "severity": f.severity,
                    "cwe": f.cwe,
                    "evidence": f.evidence,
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
                        "informationUri": INFO_URI,
                        "rules": rules_list,
                    }
                },
                "results": results_list,
            }
        ],
    }


def build_json_summary(findings: list[UnifiedFinding], target: str, fail_on: str) -> dict[str, Any]:
    counts_by_severity = {k: 0 for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    counts_by_pillar = {"vault_secrets": 0, "container_runtime": 0, "spiffe_mesh": 0, "cross_layer": 0}
    for f in findings:
        if f.severity in counts_by_severity:
            counts_by_severity[f.severity] += 1
        if f.pillar in counts_by_pillar:
            counts_by_pillar[f.pillar] += 1
    threshold = SEVERITY_ORDER[fail_on]
    blocking = [f for f in findings if SEVERITY_ORDER.get(f.severity, 0) >= threshold]
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "edition": "Book150 — 150th Flagship Edition (LS-76/77/78 & tool_141/142/143)",
        "target": target,
        "fail_on": fail_on,
        "gate_passed": len(blocking) == 0,
        "total_rules_registered": len(get_full_rule_catalog()),
        "total_findings": len(findings),
        "blocking_findings": len(blocking),
        "counts_by_severity": counts_by_severity,
        "counts_by_pillar": counts_by_pillar,
        "findings": [f.to_dict() for f in findings],
    }


def build_markdown_report(summary: dict[str, Any]) -> str:
    status = "PASSED" if summary["gate_passed"] else "FAILED"
    lines = [
        "# Zero-Trust 150th Flagship Security Gate Report",
        "",
        f"- **Gate Verdict:** `{status}` (threshold: `{summary['fail_on']}`)",
        f"- **Target:** `{summary['target']}`",
        f"- **Registered Rules:** `{summary['total_rules_registered']}` (Vault/Secrets + Container Runtime + SPIFFE/Mesh + Cross-Layer)",
        f"- **Total Findings:** `{summary['total_findings']}` (`{summary['blocking_findings']}` blocking)",
        "",
        "## Severity Breakdown",
        "",
        "| Severity | Count |",
        "| :--- | ---: |",
    ]
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        lines.append(f"| {sev} | {summary['counts_by_severity'][sev]} |")
    lines.extend(["", "## Pillar Breakdown", "", "| Pillar | Count |", "| :--- | ---: |"])
    for pil, cnt in summary["counts_by_pillar"].items():
        lines.append(f"| `{pil}` | {cnt} |")
    if summary["findings"]:
        lines.extend(["", "## Detailed Findings", "", "| Rule | Severity | Pillar | Location | Message |", "| :--- | :--- | :--- | :--- | :--- |"])
        for f in summary["findings"]:
            msg = f["message"].replace("|", "\\|")
            lines.append(f"| `{f['rule_id']}` | `{f['severity']}` | `{f['pillar']}` | `{f['file_path']}:{f['line']}` | {msg} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Book150 Unified Zero-Trust Secrets, Container Runtime & Service Mesh Security Gate CLI (65 Rules, SARIF 2.1.0)"
    )
    parser.add_argument("--target", "--scan-dir", dest="target", required=True, help="File or directory path to audit")
    parser.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default="HIGH", help="Blocking severity threshold (default: HIGH)")
    parser.add_argument("--json-out", help="Write JSON summary report to path")
    parser.add_argument("--sarif-out", help="Write OASIS SARIF 2.1.0 report to path")
    parser.add_argument("--md-out", help="Write Markdown executive summary to path")
    parser.add_argument("--quiet", action="store_true", help="Suppress stdout summary lines")

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 1 if exc.code != 0 else 0

    target_path = pathlib.Path(args.target)
    if not target_path.exists():
        print(f"Error: target path does not exist: {target_path}", file=sys.stderr)
        return 1

    findings = scan_target(target_path)
    summary = build_json_summary(findings, str(target_path), args.fail_on)
    base_dir = target_path if target_path.is_dir() else target_path.parent
    sarif = build_sarif_report(findings, base_dir=base_dir)

    if args.json_out:
        out_p = pathlib.Path(args.json_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    if args.sarif_out:
        out_p = pathlib.Path(args.sarif_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")

    if args.md_out:
        out_p = pathlib.Path(args.md_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(build_markdown_report(summary), encoding="utf-8")

    if not args.quiet:
        verdict = "PASS" if summary["gate_passed"] else "FAIL"
        print(
            f"[{verdict}] {TOOL_NAME} v{TOOL_VERSION} | target={target_path} | "
            f"total={summary['total_findings']} blocking={summary['blocking_findings']} (fail_on={args.fail_on})"
        )
        for f in findings:
            print(f"  [{f.severity}] {f.rule_id} ({f.pillar}) {f.file_path}:{f.line} — {f.message}")

    return 0 if summary["gate_passed"] else 2


if __name__ == "__main__":
    sys.exit(main())
