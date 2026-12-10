#!/usr/bin/env python3
"""
Book162_EN — Unified Enterprise Zero-Trust Architecture & 700-SKU Compliance Gate CLI
=====================================================================================
Pure Python 3.11+ standard-library orchestrator uniting:
  - ZTID-001..ZTID-020  (Identity & Workload Attestation)
  - ZTNET-001..ZTNET-020 (Network Micro-Segmentation & Service Mesh)
  - ZTE-X01..ZTE-X05    (Cross-Pillar Compound Risk Correlation)

Features:
  * Automated control mapping to NIST SP 800-207, SOC 2 Type II,
    ISO/IEC 27001:2022, and CIS Cloud-Native Benchmarks
  * Enterprise Zero-Trust Maturity Score (0-100) across 5 pillars:
    Identity, Workloads, Network, Data, Telemetry
  * Valid OASIS SARIF 2.1.0 emitter
  * Deterministic SHA-256 audit digest, JSON & Markdown Executive Board Reports
  * Fail-closed CI/CD exit codes (0 = pass, 2 = policy/maturity fail, 1 = runtime/arg error)
  * Companion ecosystem mapping to LS-87 ($599 700-SKU 100-Seat Enterprise
    Master Vault Flagship), tool_167, tool_170, and tool_172.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from zt_identity_workload_auditor import (
    IDENTITY_RULE_CATALOG,
    SEVERITY_ORDER,
    IdentityFinding,
    audit_identity_path,
)
from zt_network_mesh_auditor import (
    NETWORK_RULE_CATALOG,
    NetworkFinding,
    audit_network_path,
)

__all__ = [
    "CompoundFinding",
    "COMPOUND_RULE_CATALOG",
    "ALL_PILLARS",
    "COMPANION_ECOSYSTEM",
    "evaluate_compound_risks",
    "compute_maturity_score",
    "compute_compliance_matrix",
    "build_sarif_210",
    "render_executive_markdown",
    "run_enterprise_gate",
    "main",
]

ALL_PILLARS: tuple[str, ...] = ("Identity", "Workloads", "Network", "Data", "Telemetry")

PILLAR_WEIGHTS: dict[str, float] = {
    "Identity": 0.25,
    "Workloads": 0.20,
    "Network": 0.25,
    "Data": 0.15,
    "Telemetry": 0.15,
}

SEVERITY_PENALTY: dict[str, int] = {
    "CRITICAL": 22,
    "HIGH": 14,
    "MEDIUM": 8,
    "LOW": 4,
}

COMPANION_ECOSYSTEM: dict[str, Any] = {
    "flagship_vault": {
        "sku_id": "LS-87",
        "name": "700-SKU 100-Seat Enterprise Master Vault Flagship",
        "price_usd": 599,
        "seat_license": 100,
        "sku_coverage": 700,
    },
    "interactive_tools": {
        "tool_167": "Zero-Trust Identity, SPIFFE/SPIRE & ABAC Posture Workbench",
        "tool_170": "Cloud-Native Service Mesh mTLS, NetworkPolicy & Egress Auditor",
        "tool_172": "Enterprise Multi-Framework Zero-Trust Maturity & SARIF 2.1.0 Boardroom Scorer",
    },
    "reference_hub": "https://laabe-studio.pages.dev/tools/",
}


@dataclasses.dataclass(frozen=True)
class CompoundRuleMeta:
    rule_id: str
    title: str
    severity: str
    pillar: str
    left_triggers: tuple[str, ...]
    right_triggers: tuple[str, ...]
    nist_800_207: tuple[str, ...]
    soc2: tuple[str, ...]
    iso27001: tuple[str, ...]
    cis_cloud_native: tuple[str, ...]
    description: str
    remediation: str


@dataclasses.dataclass(frozen=True)
class CompoundFinding:
    rule_id: str
    title: str
    severity: str
    pillar: str
    left_matched: tuple[str, ...]
    right_matched: tuple[str, ...]
    message: str
    remediation: str
    file_path: str = "<cross-pillar-correlation>"
    line: int = 1
    resource: str = "enterprise-architecture"

    def to_dict(self) -> dict[str, Any]:
        meta = COMPOUND_RULE_CATALOG[self.rule_id]
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "pillar": self.pillar,
            "file_path": self.file_path,
            "line": self.line,
            "resource": self.resource,
            "left_matched": list(self.left_matched),
            "right_matched": list(self.right_matched),
            "message": self.message,
            "remediation": self.remediation,
            "compliance": {
                "nist_800_207": list(meta.nist_800_207),
                "soc2": list(meta.soc2),
                "iso27001": list(meta.iso27001),
                "cis_cloud_native": list(meta.cis_cloud_native),
            },
        }


COMPOUND_RULE_CATALOG: dict[str, CompoundRuleMeta] = {
    "ZTE-X01": CompoundRuleMeta(
        rule_id="ZTE-X01",
        title="Compound Risk: Permissive Mesh mTLS + Wildcard SPIFFE / IAM Principal",
        severity="CRITICAL",
        pillar="Network",
        left_triggers=("ZTNET-003", "ZTNET-006", "ZTNET-014"),
        right_triggers=("ZTID-002", "ZTID-008", "ZTID-016"),
        nist_800_207=("T2", "T3", "T4", "§3.3-mTLS"),
        soc2=("CC6.1", "CC6.6", "CC6.7"),
        iso27001=("A.5.15", "A.8.20", "A.8.24"),
        cis_cloud_native=("CIS-K8S-5.1.3", "CIS-K8S-5.3.2"),
        description=(
            "Permissive or cleartext mesh transport coexists with wildcard SPIFFE/IAM/OIDC "
            "principals, allowing spoofed or over-privileged workloads to traverse services unchallenged."
        ),
        remediation=(
            "Enforce STRICT mTLS PeerAuthentication, eliminate wildcard AuthorizationPolicy "
            "principals, and scope SPIFFE/IAM identities to least-privilege trust domains."
        ),
    ),
    "ZTE-X02": CompoundRuleMeta(
        rule_id="ZTE-X02",
        title="Compound Risk: Unrestricted Egress / DNS + Long-Lived Static Credentials",
        severity="CRITICAL",
        pillar="Identity",
        left_triggers=("ZTNET-002", "ZTNET-008", "ZTNET-009", "ZTNET-018"),
        right_triggers=("ZTID-005", "ZTID-007", "ZTID-009"),
        nist_800_207=("T2", "T4", "T6", "§3.3-Egress"),
        soc2=("CC6.1", "CC6.6", "CC6.7"),
        iso27001=("A.5.17", "A.8.20", "A.8.22"),
        cis_cloud_native=("CIS-CLOUD-1.12", "CIS-CLOUD-5.2"),
        description=(
            "Missing default-deny egress, open DNS/IMDS, or ALLOW_ANY outbound mesh policy paired "
            "with static IAM keys or legacy ServiceAccount tokens enables rapid credential exfiltration."
        ),
        remediation=(
            "Deploy default-deny Egress NetworkPolicies, REGISTRY_ONLY L7 egress gateways, "
            "IMDSv2 hop-1 blocks, and replace all static credentials with OIDC/SPIFFE federation."
        ),
    ),
    "ZTE-X03": CompoundRuleMeta(
        rule_id="ZTE-X03",
        title="Compound Risk: Blind Audit/Flow Telemetry + Unverified Federation / Unrotated CA",
        severity="CRITICAL",
        pillar="Telemetry",
        left_triggers=("ZTID-020", "ZTNET-019"),
        right_triggers=("ZTNET-012", "ZTID-014", "ZTID-018"),
        nist_800_207=("T5", "T7", "§4.2-Federation"),
        soc2=("CC6.7", "CC7.1", "CC7.2"),
        iso27001=("A.8.15", "A.8.24"),
        cis_cloud_native=("CIS-K8S-3.2.1", "CIS-CLOUD-3.1"),
        description=(
            "Disabled PDP/mesh telemetry combined with unverified multi-cluster trust bundles, "
            "weak node attestation, or unrotated CAs renders federation compromise forensically invisible."
        ),
        remediation=(
            "Enable immutable PDP and Envoy/Hubble telemetry (>=365d retention), enforce TPM/IID "
            "node attestation, rotate intermediate CAs <=90d, and verify HTTPS trust bundles."
        ),
    ),
    "ZTE-X04": CompoundRuleMeta(
        rule_id="ZTE-X04",
        title="Compound Risk: East-West / Shadow Admin Exposure + Weak Break-Glass or Fail-Open PDP",
        severity="CRITICAL",
        pillar="Identity",
        left_triggers=("ZTNET-010", "ZTNET-011", "ZTNET-016"),
        right_triggers=("ZTID-001", "ZTID-011", "ZTID-012", "ZTID-017"),
        nist_800_207=("T1", "T4", "T6", "§2.1-PDP/PEP"),
        soc2=("CC6.1", "CC6.2", "CC6.6"),
        iso27001=("A.5.15", "A.8.2", "A.8.22"),
        cis_cloud_native=("CIS-K8S-5.2.4", "CIS-CLOUD-1.10"),
        description=(
            "Exposed shadow admin ports, hostNetwork bypasses, or unsegmented east-west Tier-0 paths "
            "converge with fail-open PDPs or standing admin accounts lacking FIDO2 MFA and JIT approval."
        ),
        remediation=(
            "Sever flat east-west paths, close shadow admin ports, enforce fail-closed PDP decisions, "
            "and require FIDO2 MFA + dual-control JIT elevation with <=1h TTL."
        ),
    ),
    "ZTE-X05": CompoundRuleMeta(
        rule_id="ZTE-X05",
        title="Compound Risk: Weak Transport/Data Isolation + Long-Lived SVIDs / Unattested Workloads",
        severity="HIGH",
        pillar="Data",
        left_triggers=("ZTNET-004", "ZTNET-005", "ZTNET-013", "ZTNET-015", "ZTNET-020"),
        right_triggers=("ZTID-003", "ZTID-004", "ZTID-006", "ZTID-010", "ZTID-015", "ZTID-019"),
        nist_800_207=("T2", "T3", "T5", "§4.1-DataPlane"),
        soc2=("CC6.1", "CC6.7", "CC6.8"),
        iso27001=("A.8.5", "A.8.9", "A.8.24"),
        cis_cloud_native=("CIS-CLOUD-2.1.5", "CIS-CLOUD-5.1"),
        description=(
            "TLS < 1.3, weak ciphers, missing edge WAF/JWT binding, or public data stores coincide "
            "with long-lived SVIDs, absent continuous posture checks, or unattested binary digests."
        ),
        remediation=(
            "Enforce TLS 1.3 AEAD-only transport, KMS private endpoints, <=1h X.509 / <=5m JWT SVIDs, "
            "continuous device posture checks, and immutable container digest attestation."
        ),
    ),
}


def evaluate_compound_risks(
    identity_findings: list[IdentityFinding],
    network_findings: list[NetworkFinding],
) -> list[CompoundFinding]:
    """Correlate single-pillar findings across ZTID and ZTNET into ZTE-X01..ZTE-X05."""
    present = {f.rule_id for f in identity_findings} | {f.rule_id for f in network_findings}
    compounds: list[CompoundFinding] = []
    for rule_id in sorted(COMPOUND_RULE_CATALOG):
        meta = COMPOUND_RULE_CATALOG[rule_id]
        left_hits = tuple(sorted(r for r in meta.left_triggers if r in present))
        right_hits = tuple(sorted(r for r in meta.right_triggers if r in present))
        if left_hits and right_hits:
            compounds.append(
                CompoundFinding(
                    rule_id=meta.rule_id,
                    title=meta.title,
                    severity=meta.severity,
                    pillar=meta.pillar,
                    left_matched=left_hits,
                    right_matched=right_hits,
                    message=(
                        f"{meta.description} "
                        f"[Triggered by {', '.join(left_hits)} + {', '.join(right_hits)}]"
                    ),
                    remediation=meta.remediation,
                )
            )
    return compounds


def _maturity_tier(score: float) -> str:
    if score >= 90.0:
        return "Optimal"
    if score >= 75.0:
        return "Managed"
    if score >= 60.0:
        return "Defined"
    if score >= 40.0:
        return "Developing"
    return "Initial"


def compute_maturity_score(
    identity_findings: list[IdentityFinding],
    network_findings: list[NetworkFinding],
    compound_findings: list[CompoundFinding],
) -> dict[str, Any]:
    """
    Compute deterministic 0-100 Zero-Trust Maturity Scores across the 5 NIST/CISA pillars
    (Identity, Workloads, Network, Data, Telemetry) using deduplicated rule penalties so
    repeated occurrences of the same rule apply a primary penalty plus bounded drift tax.
    """
    all_items: list[Any] = list(identity_findings) + list(network_findings) + list(compound_findings)
    by_pillar: dict[str, list[Any]] = {p: [] for p in ALL_PILLARS}
    for item in all_items:
        pillar = item.pillar if item.pillar in by_pillar else "Identity"
        by_pillar[pillar].append(item)

    pillar_scores: dict[str, dict[str, Any]] = {}
    weighted_sum = 0.0
    for pillar in ALL_PILLARS:
        items = by_pillar[pillar]
        seen_rules: dict[str, int] = {}
        penalty = 0
        for item in items:
            count = seen_rules.get(item.rule_id, 0)
            base = SEVERITY_PENALTY.get(item.severity, 8)
            if count == 0:
                penalty += base
            elif count <= 2:
                penalty += max(2, base // 4)
            seen_rules[item.rule_id] = count + 1
        score = max(0, 100 - penalty)
        pillar_scores[pillar] = {
            "score": score,
            "tier": _maturity_tier(float(score)),
            "weight": PILLAR_WEIGHTS[pillar],
            "unique_rules_violated": len(seen_rules),
            "finding_count": len(items),
        }
        weighted_sum += score * PILLAR_WEIGHTS[pillar]

    overall = round(weighted_sum, 1)
    return {
        "overall_score": overall,
        "maturity_tier": _maturity_tier(overall),
        "pillars": pillar_scores,
    }


def _all_rule_metadata() -> dict[str, Any]:
    combined: dict[str, Any] = {}
    combined.update(IDENTITY_RULE_CATALOG)
    combined.update(NETWORK_RULE_CATALOG)
    combined.update(COMPOUND_RULE_CATALOG)
    return combined


def compute_compliance_matrix(
    identity_findings: list[IdentityFinding],
    network_findings: list[NetworkFinding],
    compound_findings: list[CompoundFinding],
) -> dict[str, Any]:
    """Build pass/fail control readiness matrices for NIST 800-207, SOC 2, ISO 27001, CIS."""
    violated_ids = (
        {f.rule_id for f in identity_findings}
        | {f.rule_id for f in network_findings}
        | {f.rule_id for f in compound_findings}
    )
    catalog = _all_rule_metadata()
    frameworks = ("nist_800_207", "soc2", "iso27001", "cis_cloud_native")
    labels = {
        "nist_800_207": "NIST SP 800-207",
        "soc2": "SOC 2 Type II",
        "iso27001": "ISO/IEC 27001:2022",
        "cis_cloud_native": "CIS Cloud-Native Benchmarks",
    }

    matrix: dict[str, Any] = {}
    for fw in frameworks:
        control_to_rules: dict[str, list[str]] = {}
        failed_controls: dict[str, list[str]] = {}
        for rid, meta in sorted(catalog.items()):
            for ctrl in getattr(meta, fw):
                control_to_rules.setdefault(ctrl, []).append(rid)
                if rid in violated_ids:
                    failed_controls.setdefault(ctrl, []).append(rid)
        total_ctrls = len(control_to_rules)
        failed_cnt = len(failed_controls)
        passed_cnt = total_ctrls - failed_cnt
        pct = round((passed_cnt / total_ctrls) * 100.0, 1) if total_ctrls else 100.0
        matrix[fw] = {
            "framework_name": labels[fw],
            "total_controls_mapped": total_ctrls,
            "controls_passing": passed_cnt,
            "controls_failing": failed_cnt,
            "readiness_percent": pct,
            "failing_controls": failed_controls,
        }
    return matrix


def _sarif_level(severity: str) -> str:
    if severity in ("CRITICAL", "HIGH"):
        return "error"
    if severity == "MEDIUM":
        return "warning"
    return "note"


def build_sarif_210(
    identity_findings: list[IdentityFinding],
    network_findings: list[NetworkFinding],
    compound_findings: list[CompoundFinding],
    target: str,
) -> dict[str, Any]:
    """Emit a standards-compliant OASIS SARIF 2.1.0 report."""
    catalog = _all_rule_metadata()
    rules_payload: list[dict[str, Any]] = []
    for rid in sorted(catalog):
        meta = catalog[rid]
        tags = (
            [f"pillar:{meta.pillar}", f"severity:{meta.severity}"]
            + [f"NIST-800-207:{c}" for c in meta.nist_800_207]
            + [f"SOC2:{c}" for c in meta.soc2]
            + [f"ISO27001:{c}" for c in meta.iso27001]
            + [f"CIS:{c}" for c in meta.cis_cloud_native]
        )
        rules_payload.append(
            {
                "id": rid,
                "name": rid.replace("-", ""),
                "shortDescription": {"text": meta.title},
                "fullDescription": {"text": meta.remediation},
                "defaultConfiguration": {"level": _sarif_level(meta.severity)},
                "properties": {
                    "severity": meta.severity,
                    "pillar": meta.pillar,
                    "tags": tags,
                    "precision": "very-high",
                },
            }
        )

    results_payload: list[dict[str, Any]] = []
    all_findings: list[Any] = list(identity_findings) + list(network_findings) + list(compound_findings)
    for item in all_findings:
        fp_src = f"{item.rule_id}|{item.file_path}|{item.line}|{item.resource}|{item.message}"
        fingerprint = hashlib.sha256(fp_src.encode("utf-8")).hexdigest()[:24]
        uri = item.file_path.replace("\\", "/")
        results_payload.append(
            {
                "ruleId": item.rule_id,
                "level": _sarif_level(item.severity),
                "message": {"text": f"{item.message} Remediation: {item.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(1, int(item.line))},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": fingerprint},
                "properties": {
                    "severity": item.severity,
                    "pillar": item.pillar,
                    "resource": item.resource,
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
                        "name": "Book162-ZeroTrust-Enterprise-Compliance-Gate",
                        "version": "1.0.0",
                        "informationUri": "https://laabe-studio.pages.dev/tools/",
                        "rules": rules_payload,
                    }
                },
                "automationDetails": {
                    "id": f"book162-zt-gate/{Path(target).name}",
                },
                "results": results_payload,
            }
        ],
    }


def _compute_deterministic_digest(report_core: dict[str, Any]) -> str:
    canonical = json.dumps(report_core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def render_executive_markdown(report: dict[str, Any]) -> str:
    """Render an executive CISO & platform engineering Markdown board report."""
    mat = report["maturity"]
    comp = report["compliance"]
    summary = report["summary"]
    eco = report["companion_ecosystem"]

    lines: list[str] = [
        "# Zero-Trust Cloud-Native Enterprise Architecture & Compliance Board Report",
        "",
        f"- **Target Audited:** `{report['target']}`",
        f"- **Gate Status:** `{report['gate_status']}` (`fail_on={report['fail_on']}`, `min_maturity={report['min_maturity']}`)",
        f"- **Overall Zero-Trust Maturity Score:** **{mat['overall_score']} / 100** (`{mat['maturity_tier']}`)",
        f"- **Deterministic Report SHA-256 Digest:** `{report['report_sha256']}`",
        f"- **Companion Ecosystem:** **{eco['flagship_vault']['sku_id']}** (`${eco['flagship_vault']['price_usd']}` {eco['flagship_vault']['name']}) | `tool_167` | `tool_170` | `tool_172`",
        "",
        "## 1. Executive Severity Summary",
        "",
        "| Metric | Count |",
        "| :--- | ---: |",
        f"| Total Findings (45-Rule Suite) | {summary['total_findings']} |",
        f"| Identity & Workload Findings (`ZTID-001..020`) | {summary['identity_findings']} |",
        f"| Network & Mesh Findings (`ZTNET-001..020`) | {summary['network_findings']} |",
        f"| Cross-Pillar Compound Risks (`ZTE-X01..05`) | {summary['compound_findings']} |",
        f"| CRITICAL | {summary['by_severity']['CRITICAL']} |",
        f"| HIGH | {summary['by_severity']['HIGH']} |",
        f"| MEDIUM | {summary['by_severity']['MEDIUM']} |",
        f"| LOW | {summary['by_severity']['LOW']} |",
        "",
        "## 2. Five-Pillar Enterprise Zero-Trust Maturity Scorecard",
        "",
        "| Pillar | Score (0–100) | Maturity Tier | Weight | Violated Rules | Findings |",
        "| :--- | ---: | :--- | ---: | ---: | ---: |",
    ]
    for p in ALL_PILLARS:
        ps = mat["pillars"][p]
        lines.append(
            f"| {p} | {ps['score']} | {ps['tier']} | {int(ps['weight']*100)}% | "
            f"{ps['unique_rules_violated']} | {ps['finding_count']} |"
        )

    lines.extend(
        [
            "",
            "## 3. Multi-Framework Compliance Readiness Matrix",
            "",
            "| Framework | Mapped Controls | Passing | Failing | Readiness |",
            "| :--- | ---: | ---: | ---: | ---: |",
        ]
    )
    for fw_key in ("nist_800_207", "soc2", "iso27001", "cis_cloud_native"):
        fw = comp[fw_key]
        lines.append(
            f"| {fw['framework_name']} | {fw['total_controls_mapped']} | "
            f"{fw['controls_passing']} | {fw['controls_failing']} | {fw['readiness_percent']}% |"
        )

    lines.extend(["", "## 4. Cross-Pillar Compound Risk Chains (`ZTE-X01..ZTE-X05`)", ""])
    if report["compound_findings"]:
        for cf in report["compound_findings"]:
            lines.append(
                f"- **[{cf['severity']}] `{cf['rule_id']}` — {cf['title']}**: {cf['message']} "
                f"*Remediation:* {cf['remediation']}"
            )
    else:
        lines.append("- None detected. No cross-pillar compound attack paths were correlated.")

    lines.extend(["", "## 5. Detailed Findings Ledger", ""])
    all_single = report["identity_findings"] + report["network_findings"]
    if all_single:
        lines.append("| Rule | Severity | Pillar | Resource | Location | Finding |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for f in all_single:
            loc = f"{Path(f['file_path']).name}:{f['line']}"
            msg = f["message"].replace("|", "\\|")
            lines.append(f"| `{f['rule_id']}` | {f['severity']} | {f['pillar']} | `{f['resource']}` | `{loc}` | {msg} |")
    else:
        lines.append("All 45 enterprise Zero-Trust checks passed with zero findings.")

    lines.extend(
        [
            "",
            "## 6. Enterprise Rollout Companion Mapping",
            "",
            f"- **{eco['flagship_vault']['sku_id']} (`${eco['flagship_vault']['price_usd']}`)**: {eco['flagship_vault']['name']} ({eco['flagship_vault']['sku_coverage']} SKUs, {eco['flagship_vault']['seat_license']}-seat enterprise license)",
            f"- **`tool_167`**: {eco['interactive_tools']['tool_167']}",
            f"- **`tool_170`**: {eco['interactive_tools']['tool_170']}",
            f"- **`tool_172`**: {eco['interactive_tools']['tool_172']}",
            "",
        ]
    )
    return "\n".join(lines)


def run_enterprise_gate(
    target: str | Path,
    fail_on: str = "HIGH",
    min_maturity: float = 0.0,
) -> tuple[dict[str, Any], dict[str, Any], str, int]:
    """Execute full 45-rule enterprise audit and return (json_report, sarif, md_report, exit_code)."""
    id_findings = audit_identity_path(target)
    net_findings = audit_network_path(target)
    comp_findings = evaluate_compound_risks(id_findings, net_findings)

    all_findings: list[Any] = list(id_findings) + list(net_findings) + list(comp_findings)
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for item in all_findings:
        sev_counts[item.severity] = sev_counts.get(item.severity, 0) + 1

    maturity = compute_maturity_score(id_findings, net_findings, comp_findings)
    compliance = compute_compliance_matrix(id_findings, net_findings, comp_findings)

    gate_failed = False
    if fail_on != "NONE":
        threshold = SEVERITY_ORDER[fail_on]
        if any(SEVERITY_ORDER[item.severity] >= threshold for item in all_findings):
            gate_failed = True
    if min_maturity > 0.0 and maturity["overall_score"] < min_maturity:
        gate_failed = True

    gate_status = "FAIL" if gate_failed else "PASS"
    exit_code = 2 if gate_failed else 0

    report_core: dict[str, Any] = {
        "schema_version": "1.0.0",
        "suite": "Book162_EN Zero-Trust Cloud-Native Enterprise Security Suite",
        "rules_total": len(IDENTITY_RULE_CATALOG) + len(NETWORK_RULE_CATALOG) + len(COMPOUND_RULE_CATALOG),
        "target": str(target),
        "fail_on": fail_on,
        "min_maturity": min_maturity,
        "gate_status": gate_status,
        "summary": {
            "total_findings": len(all_findings),
            "identity_findings": len(id_findings),
            "network_findings": len(net_findings),
            "compound_findings": len(comp_findings),
            "by_severity": sev_counts,
        },
        "maturity": maturity,
        "compliance": compliance,
        "companion_ecosystem": COMPANION_ECOSYSTEM,
        "identity_findings": [f.to_dict() for f in id_findings],
        "network_findings": [f.to_dict() for f in net_findings],
        "compound_findings": [f.to_dict() for f in comp_findings],
    }
    digest = _compute_deterministic_digest(report_core)
    report: dict[str, Any] = {
        **report_core,
        "report_sha256": digest,
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    sarif = build_sarif_210(id_findings, net_findings, comp_findings, str(target))
    markdown = render_executive_markdown(report)
    return report, sarif, markdown, exit_code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Book162_EN Unified Enterprise Zero-Trust Architecture & 700-SKU Compliance Gate CLI "
            "(45 deterministic rules: ZTID-001..020, ZTNET-001..020, ZTE-X01..05)"
        )
    )
    parser.add_argument("--target", required=True, help="Target file or enterprise repo directory")
    parser.add_argument(
        "--fail-on",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL", "NONE"],
        default="HIGH",
        help="Fail-closed severity threshold (default: HIGH)",
    )
    parser.add_argument(
        "--min-maturity",
        type=float,
        default=0.0,
        help="Minimum overall Zero-Trust maturity score (0-100) required to pass (default: 0)",
    )
    parser.add_argument("--sarif-out", help="Write OASIS SARIF 2.1.0 report to path")
    parser.add_argument("--json-out", help="Write executive/technical JSON report to path")
    parser.add_argument("--md-out", help="Write Markdown executive board report to path")
    args = parser.parse_args(argv)

    if args.min_maturity < 0.0 or args.min_maturity > 100.0:
        print("ERROR: --min-maturity must be between 0 and 100.", file=sys.stderr)
        return 1

    try:
        report, sarif, markdown, exit_code = run_enterprise_gate(
            target=args.target,
            fail_on=args.fail_on,
            min_maturity=args.min_maturity,
        )
    except (FileNotFoundError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.sarif_out:
        Path(args.sarif_out).write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.md_out:
        Path(args.md_out).write_text(markdown, encoding="utf-8")

    print(
        f"[BOOK162-ZT-GATE] status={report['gate_status']} "
        f"maturity={report['maturity']['overall_score']}/100 ({report['maturity']['maturity_tier']}) "
        f"findings={report['summary']['total_findings']} "
        f"(ZTID={report['summary']['identity_findings']}, "
        f"ZTNET={report['summary']['network_findings']}, "
        f"ZTE-X={report['summary']['compound_findings']}) "
        f"sha256={report['report_sha256'][:16]}"
    )
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
