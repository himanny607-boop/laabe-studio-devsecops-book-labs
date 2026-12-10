"""Zero-dependency SOC 2 Type II Continuous Compliance Gate CLI & Cross-Layer Correlator.

Combines:
  - 20 AICPA Trust Services Criteria continuous rules (SOC2CC-001..SOC2CC-020, LS-99 / tool_199)
  - 20 Automated Evidence Integrity & Merkle Ledger rules (EVID-001..EVID-020, LS-87 / tool_200)
  - 5 Cross-Layer Qualified-Opinion Failure Correlation rules (SOCE-X01..SOCE-X05)
Total: 45 deterministic rules with OASIS SARIF 2.1.0 JSON, CPA Auditor Bundle Manifest
(with Merkle root and inclusion proofs), Markdown Executive Summary, and CI/CD exit gating.

Python 3.11+ standard library only. Zero third-party dependencies.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from audit_evidence_collector import (
    AuditEvidenceCollectorAuditor,
    EVID_RULES,
    HEX64_RE,
    build_compliant_evidence_bundle,
    compute_merkle_root,
    generate_merkle_proof,
    verify_merkle_bundle,
)
from soc2_tsc_control_auditor import (
    AuditFinding,
    RuleSpec,
    SEVERITY_PENALTY,
    SEVERITY_RANK,
    SOC2CC_RULES,
    SOC2TSCControlAuditor,
    build_compliant_control_snapshot,
)

SARIF_SCHEMA_URL = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/"
    "sarif-2.1/schema/sarif-schema-2.1.0.json"
)

TOOL_NAME = "SOC2Type2AutoEvidenceGuard"
TOOL_VERSION = "2.0.0"

CROSS_LAYER_RULES: dict[str, RuleSpec] = {
    "SOCE-X01": RuleSpec(
        rule_id="SOCE-X01",
        severity="critical",
        tsc_criteria="CC8.1 + IPE Completeness",
        domain="Qualified-Opinion Risk",
        title="Bypassed PR peer review or emergency change gap coupled with missing population/IPE proof",
        remediation="Enforce mandatory PR approvals and export 100%-reconciled Git/ITSM populations with logged IPE query parameters.",
    ),
    "SOCE-X02": RuleSpec(
        rule_id="SOCE-X02",
        severity="critical",
        tsc_criteria="CC6.1 + CC6.2 + Type II Window",
        domain="Qualified-Opinion Risk",
        title="Unprotected privileged/admin MFA or wildcard IAM coupled with stale or gapped access review evidence",
        remediation="Enforce 100% phishing-resistant MFA, eliminate wildcard IAM, and close quarterly access review and observation-window gaps.",
    ),
    "SOCE-X03": RuleSpec(
        rule_id="SOCE-X03",
        severity="critical",
        tsc_criteria="A1.2 + Cryptographic Integrity",
        domain="Qualified-Opinion Risk",
        title="Untested disaster recovery backup coupled with evidence hash mismatch or Merkle/WORM failure",
        remediation="Complete a documented DR restore drill meeting RTO/RPO and re-seal all evidence artifacts in WORM storage with verified Merkle roots.",
    ),
    "SOCE-X04": RuleSpec(
        rule_id="SOCE-X04",
        severity="critical",
        tsc_criteria="CC7.1 + CC4.2 Exception Governance",
        domain="Qualified-Opinion Risk",
        title="Overdue critical CVE or pentest finding coupled with unlogged control exception or unmapped TSC proof",
        remediation="Patch critical vulnerabilities within 14 days or log a formal remediation ticket with signed compensating control evidence.",
    ),
    "SOCE-X05": RuleSpec(
        rule_id="SOCE-X05",
        severity="critical",
        tsc_criteria="C1.1 + C1.2 + Auditor Delivery",
        domain="Qualified-Opinion Risk",
        title="Plaintext secret or PII leak inside exported auditor evidence bundle coupled with confidentiality/access gap",
        remediation="Purge and rotate leaked secrets immediately, scrub evidence payloads prior to sealing, and enforce signed read-only auditor delivery.",
    ),
}

ALL_RULES: dict[str, RuleSpec] = {**SOC2CC_RULES, **EVID_RULES, **CROSS_LAYER_RULES}

SARIF_LEVEL_MAP: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


def correlate_cross_layer_findings(
    findings: Sequence[AuditFinding],
    file_path: str = "<correlated>",
) -> list[AuditFinding]:
    """Evaluate 5 deterministic cross-layer qualified-opinion failure rules (SOCE-X01..SOCE-X05)."""
    triggered = {f.rule_id for f in findings}
    correlated: list[AuditFinding] = []

    def add_corr(rule_id: str, reason: str, field_path: str) -> None:
        spec = CROSS_LAYER_RULES[rule_id]
        correlated.append(
            AuditFinding(
                rule_id=spec.rule_id,
                severity=spec.severity,
                tsc_criteria=spec.tsc_criteria,
                domain=spec.domain,
                title=spec.title,
                message=reason,
                file_path=file_path,
                field_path=field_path,
                remediation=spec.remediation,
            )
        )

    # SOCE-X01: Bypassed PR Review + Missing Population/IPE Proof
    if (triggered & {"SOC2CC-005", "SOC2CC-006"}) and (
        triggered & {"EVID-006", "EVID-014", "EVID-015"}
    ):
        add_corr(
            "SOCE-X01",
            "CC8.1 change-control deficiency co-occurs with incomplete population reconciliation or IPE provenance.",
            "cross_layer.change_management_and_population",
        )

    # SOCE-X02: Admin Without MFA/Wildcard IAM + Stale Access Review/Window Evidence
    if (triggered & {"SOC2CC-001", "SOC2CC-004"}) and (
        triggered & {"SOC2CC-002", "EVID-004", "EVID-005"}
    ):
        add_corr(
            "SOCE-X02",
            "Privileged identity/MFA gap co-occurs with overdue access review or stale/gapped Type II evidence.",
            "cross_layer.privileged_access_and_review_cadence",
        )

    # SOCE-X03: Untested DR Backup + Hash Mismatch / Merkle / WORM Integrity Failure
    if ("SOC2CC-011" in triggered) and (triggered & {"EVID-001", "EVID-002", "EVID-009"}):
        add_corr(
            "SOCE-X03",
            "Availability A1.2 DR restore deficiency co-occurs with SHA-256 digest, Merkle root, or WORM archive failure.",
            "cross_layer.availability_and_evidence_integrity",
        )

    # SOCE-X04: Open Critical CVE/Pentest + Unlogged Exception / Unmapped Scope
    if (triggered & {"SOC2CC-009", "SOC2CC-010"}) and (
        triggered & {"EVID-011", "EVID-018"}
    ):
        add_corr(
            "SOCE-X04",
            "Unremediated critical vulnerability/pentest issue co-occurs with unlogged exception or missing TSC evidence mapping.",
            "cross_layer.vulnerability_and_exception_tracking",
        )

    # SOCE-X05: Secret/PII Leak in Exported Bundle + Confidentiality/Delivery/Collector Gap
    if ("EVID-008" in triggered) and (
        triggered & {"SOC2CC-012", "SOC2CC-013", "EVID-009", "EVID-010", "EVID-013"}
    ):
        add_corr(
            "SOCE-X05",
            "Plaintext secret/PII exposure in evidence artifacts co-occurs with encryption, disposal, collector, or auditor delivery gap.",
            "cross_layer.secret_leak_and_confidentiality",
        )

    return correlated


def compute_audit_readiness_score(findings: Sequence[AuditFinding]) -> dict[str, Any]:
    """Compute a 0-100 SOC 2 Type II audit readiness score and CPA opinion risk tier."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    deductions = 0
    for f in findings:
        sev = f.severity.lower()
        if sev in counts:
            counts[sev] += 1
        deductions += SEVERITY_PENALTY.get(sev, 0)

    score = max(0, 100 - deductions)
    cross_layer_hits = sum(1 for f in findings if f.rule_id.startswith("SOCE-X"))

    if counts["critical"] == 0 and counts["high"] == 0 and score >= 90:
        tier = "UNQUALIFIED_READY"
    elif counts["critical"] == 0 and cross_layer_hits == 0 and score >= 75:
        tier = "QUALIFIED_RISK_LOW"
    elif cross_layer_hits == 0 and score >= 50:
        tier = "QUALIFIED_RISK_HIGH"
    else:
        tier = "QUALIFIED_OR_ADVERSE_LIKELY"

    return {
        "score": score,
        "max_score": 100,
        "deductions": deductions,
        "opinion_risk_tier": tier,
        "counts": counts,
        "cross_layer_risk_count": cross_layer_hits,
    }


def run_full_soc2_audit(
    combined_bundle: dict[str, Any],
    file_path: str = "<combined_bundle>",
) -> dict[str, Any]:
    """Execute Pillar I (SOC2CC), Pillar II (EVID), Cross-Layer (SOCE-X), and readiness scoring."""
    controls = combined_bundle.get("controls", {})
    evidence = combined_bundle.get("evidence", {})

    tsc_auditor = SOC2TSCControlAuditor()
    evid_auditor = AuditEvidenceCollectorAuditor()

    tsc_findings = tsc_auditor.audit(controls, file_path=file_path)
    evid_findings = evid_auditor.audit(evidence, file_path=file_path)
    base_findings = tsc_findings + evid_findings
    cross_findings = correlate_cross_layer_findings(base_findings, file_path=file_path)
    all_findings = base_findings + cross_findings

    readiness = compute_audit_readiness_score(all_findings)
    merkle_ok, computed_root, merkle_msg = verify_merkle_bundle(
        evidence if isinstance(evidence, dict) else {}
    )

    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "file_path": file_path,
        "readiness": readiness,
        "merkle_verification": {
            "verified": merkle_ok,
            "computed_merkle_root": computed_root,
            "message": merkle_msg,
        },
        "summary": {
            "total_rules_evaluated": len(ALL_RULES),
            "tsc_findings": len(tsc_findings),
            "evidence_findings": len(evid_findings),
            "cross_layer_findings": len(cross_findings),
            "total_findings": len(all_findings),
        },
        "findings": all_findings,
    }


def build_sarif_report(audit_result: dict[str, Any]) -> dict[str, Any]:
    """Generate a standards-compliant OASIS SARIF 2.1.0 JSON structure."""
    findings: list[AuditFinding] = list(audit_result["findings"])
    rules_payload: list[dict[str, Any]] = []
    for rule_id in sorted(ALL_RULES.keys()):
        spec = ALL_RULES[rule_id]
        rules_payload.append(
            {
                "id": spec.rule_id,
                "name": spec.rule_id,
                "shortDescription": {"text": spec.title},
                "fullDescription": {
                    "text": f"[{spec.tsc_criteria} | {spec.domain}] {spec.title}. Remediation: {spec.remediation}"
                },
                "defaultConfiguration": {
                    "level": SARIF_LEVEL_MAP.get(spec.severity, "warning")
                },
                "properties": {
                    "severity": spec.severity,
                    "tscCriteria": spec.tsc_criteria,
                    "domain": spec.domain,
                    "tags": ["soc2-type2", "aicpa-tsc", spec.domain.lower().replace(" ", "-")],
                },
            }
        )

    results_payload: list[dict[str, Any]] = []
    for f in findings:
        results_payload.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL_MAP.get(f.severity, "warning"),
                "message": {"text": f"{f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                        },
                        "logicalLocations": [
                            {
                                "fullyQualifiedName": f.field_path,
                                "kind": "property",
                            }
                        ],
                    }
                ],
                "properties": {
                    "severity": f.severity,
                    "tscCriteria": f.tsc_criteria,
                    "domain": f.domain,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://laabestudio.com/soc2-type2-autoevidence-guard",
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
                "properties": {
                    "readiness": audit_result["readiness"],
                    "merkleVerification": audit_result["merkle_verification"],
                },
            }
        ],
    }


def build_cpa_auditor_manifest(
    combined_bundle: dict[str, Any],
    audit_result: dict[str, Any],
) -> dict[str, Any]:
    """Generate a CPA-ready immutable Auditor Bundle Manifest JSON with Merkle proofs."""
    evidence = combined_bundle.get("evidence", {}) if isinstance(combined_bundle, dict) else {}
    manifest_in = evidence.get("manifest", {}) if isinstance(evidence, dict) else {}
    artifacts = evidence.get("artifacts", []) if isinstance(evidence, dict) else []
    valid_art_list = [a for a in artifacts if isinstance(a, dict)]

    leaf_digests = [
        str(a.get("sha256", ""))
        for a in valid_art_list
        if HEX64_RE.match(str(a.get("sha256", "")))
    ]
    can_prove = bool(leaf_digests) and len(leaf_digests) == len(valid_art_list)
    computed_root = compute_merkle_root(leaf_digests) if can_prove else ""

    artifact_entries: list[dict[str, Any]] = []
    for idx, art in enumerate(valid_art_list):
        proof = generate_merkle_proof(leaf_digests, idx) if can_prove else []
        artifact_entries.append(
            {
                "artifact_id": art.get("artifact_id", f"index_{idx}"),
                "control_id": art.get("control_id", ""),
                "tsc_criteria": art.get("tsc_criteria", []),
                "collected_at": art.get("collected_at", ""),
                "source_system": art.get("source_system", ""),
                "sha256": art.get("sha256", ""),
                "merkle_proof": proof,
            }
        )

    return {
        "schema_version": "cpa-auditor-manifest/2.0",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "generator": f"{TOOL_NAME} {TOOL_VERSION} (LS-99 / LS-87)",
        "entity_id": manifest_in.get("entity_id", "unknown-entity"),
        "observation_period": {
            "start": manifest_in.get("period_start", ""),
            "end": manifest_in.get("period_end", ""),
        },
        "tsc_scope": manifest_in.get("tsc_scope", []),
        "merkle_ledger": {
            "algorithm": "SHA-256-DOMAIN-SEPARATED-BINARY-MERKLE",
            "declared_merkle_root": evidence.get("merkle_root", ""),
            "computed_merkle_root": computed_root,
            "verified": audit_result["merkle_verification"]["verified"],
            "artifact_count": len(artifact_entries),
        },
        "readiness_assessment": audit_result["readiness"],
        "findings_count": audit_result["summary"]["total_findings"],
        "triggered_rule_ids": sorted({f.rule_id for f in audit_result["findings"]}),
        "artifacts": artifact_entries,
    }


def build_markdown_summary(audit_result: dict[str, Any]) -> str:
    """Render an executive Markdown summary suitable for GitHub PR comments and CPA briefs."""
    readiness = audit_result["readiness"]
    counts = readiness["counts"]
    merkle = audit_result["merkle_verification"]
    findings: list[AuditFinding] = list(audit_result["findings"])

    lines = [
        "# SOC 2 Type II Continuous Compliance & Audit Evidence Gate Summary",
        "",
        f"- **Audit Readiness Score**: **{readiness['score']} / 100**",
        f"- **CPA Opinion Risk Tier**: `{readiness['opinion_risk_tier']}`",
        f"- **Merkle Evidence Ledger**: `{'VERIFIED' if merkle['verified'] else 'FAILED'}` (`{merkle['computed_merkle_root'] or 'N/A'}`)",
        f"- **Rules Evaluated**: {audit_result['summary']['total_rules_evaluated']} (20 AICPA TSC + 20 Evidence Integrity + 5 Cross-Layer)",
        f"- **Findings Breakdown**: Critical={counts['critical']} | High={counts['high']} | Medium={counts['medium']} | Low={counts['low']}",
        "",
    ]

    if not findings:
        lines.append("## Status: PASS — Unqualified Opinion Ready")
        lines.append("")
        lines.append("All 45 deterministic SOC 2 Type II continuous compliance and cryptographic evidence integrity checks passed with zero findings.")
    else:
        lines.append("## Findings Detail")
        lines.append("")
        lines.append("| Rule ID | Severity | AICPA TSC | Domain | Field Path | Message |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for f in sorted(
            findings,
            key=lambda x: (-SEVERITY_RANK.get(x.severity, 0), x.rule_id),
        ):
            safe_msg = f.message.replace("|", "\\|")
            lines.append(
                f"| `{f.rule_id}` | **{f.severity.upper()}** | `{f.tsc_criteria}` | {f.domain} | `{f.field_path}` | {safe_msg} |"
            )

    lines.append("")
    lines.append("---")
    lines.append("*Generated by SOC2Type2AutoEvidenceGuard (LS-99 / LS-87 / tool_199 / tool_200)*")
    return "\n".join(lines) + "\n"


def should_fail_gate(findings: Sequence[AuditFinding], fail_on: str) -> bool:
    """Return True if any finding meets or exceeds the fail_on severity threshold."""
    if fail_on == "none":
        return False
    threshold = SEVERITY_RANK.get(fail_on.lower(), 3)
    return any(SEVERITY_RANK.get(f.severity.lower(), 0) >= threshold for f in findings)


def build_compliant_combined_bundle() -> dict[str, Any]:
    """Return a full compliant combined bundle passing all 45 deterministic rules."""
    return {
        "controls": build_compliant_control_snapshot(),
        "evidence": build_compliant_evidence_bundle(),
    }


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="soc2_evidence_gate_cli",
        description="Zero-dependency SOC 2 Type II Continuous Compliance & Automated Evidence Gate (45 Rules + Merkle + SARIF 2.1.0).",
    )
    parser.add_argument(
        "--bundle",
        required=True,
        help="Path to combined JSON bundle containing 'controls' and 'evidence' sections.",
    )
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Minimum finding severity that triggers exit code 2 (default: high).",
    )
    parser.add_argument(
        "--sarif-out",
        default="",
        help="Optional output path for OASIS SARIF 2.1.0 JSON report.",
    )
    parser.add_argument(
        "--cpa-manifest-out",
        default="",
        help="Optional output path for CPA Auditor Bundle Manifest JSON (with Merkle proofs).",
    )
    parser.add_argument(
        "--markdown-out",
        default="",
        help="Optional output path for Markdown executive summary.",
    )
    parser.add_argument(
        "--json-out",
        default="",
        help="Optional output path for raw JSON audit summary.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1

    bundle_path = Path(args.bundle)
    if not bundle_path.is_file():
        print(f"ERROR: Bundle file not found: {bundle_path}", file=sys.stderr)
        return 1

    try:
        raw_text = bundle_path.read_text(encoding="utf-8")
        combined = json.loads(raw_text)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: Failed to parse JSON bundle: {exc}", file=sys.stderr)
        return 1

    if not isinstance(combined, dict):
        print("ERROR: Top-level JSON bundle must be an object.", file=sys.stderr)
        return 1

    audit_result = run_full_soc2_audit(combined, file_path=str(bundle_path))

    if args.sarif_out:
        sarif_doc = build_sarif_report(audit_result)
        Path(args.sarif_out).write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")

    if args.cpa_manifest_out:
        manifest_doc = build_cpa_auditor_manifest(combined, audit_result)
        Path(args.cpa_manifest_out).write_text(json.dumps(manifest_doc, indent=2), encoding="utf-8")

    if args.markdown_out:
        md_text = build_markdown_summary(audit_result)
        Path(args.markdown_out).write_text(md_text, encoding="utf-8")

    if args.json_out:
        serializable = dict(audit_result)
        serializable["findings"] = [f.to_dict() for f in audit_result["findings"]]
        Path(args.json_out).write_text(json.dumps(serializable, indent=2), encoding="utf-8")

    readiness = audit_result["readiness"]
    print(
        f"[SOC2-GATE] score={readiness['score']}/100 tier={readiness['opinion_risk_tier']} "
        f"findings={audit_result['summary']['total_findings']} "
        f"merkle_verified={audit_result['merkle_verification']['verified']}"
    )

    if should_fail_gate(audit_result["findings"], args.fail_on):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
