#!/usr/bin/env python3
"""Unified OpenTelemetry PII Redaction + SIEM Pipeline Security SARIF 2.1.0 Gate.

Combines tool_231 (LS-111 OpenTelemetryPIIAndLogRedactionGuard Pro) and
tool_236 (LS-100 $699 SIEM Pipeline Auditor) with 5 cross-signal toxicity
escalation rules (OBSSEC-001..OBSSEC-005), deterministic risk scoring (0-100),
and OASIS SARIF 2.1.0 CI/CD reporting.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from otel_pii_redaction_auditor import (
    OtelPiiFinding,
    OtelPiiRedactionAuditor,
    RULE_CATALOG as OTEL_RULE_CATALOG,
)
from siem_pipeline_auditor import (
    RULE_CATALOG as SIEM_RULE_CATALOG,
    SiemPipelineAuditor,
    SiemPipelineFinding,
)

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
GATE_TOOL_NAME = "OTel-SIEM-Security-SARIF-Gate (LS-111 + LS-100)"
GATE_TOOL_VERSION = "1.0.0"

SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "NONE": 0,
}

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 18,
    "HIGH": 10,
    "MEDIUM": 5,
    "LOW": 2,
}

SARIF_LEVEL_MAP: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

OBSSEC_RULE_CATALOG: dict[str, dict[str, Any]] = {
    "OBSSEC-001": {
        "severity": "CRITICAL",
        "title": "Unredacted PII or credential leak combined with insecure telemetry transport/debug export",
        "compliance": ["PCI-DSS-4.0-Req3", "PCI-DSS-4.0-Req4", "GDPR-Art32"],
    },
    "OBSSEC-002": {
        "severity": "CRITICAL",
        "title": "Unredacted PII or secret telemetry flowing into broad-RBAC or non-isolated SIEM indexes",
        "compliance": ["GDPR-Art25", "HIPAA-SafeHarbor", "SOC2-CC6.1"],
    },
    "OBSSEC-003": {
        "severity": "CRITICAL",
        "title": "Log-forging injection exposure paired with tamperable non-WORM SIEM audit archive",
        "compliance": ["PCI-DSS-4.0-Req10.3", "SOC2-CC7.2"],
    },
    "OBSSEC-004": {
        "severity": "HIGH",
        "title": "Unauthenticated public OTLP ingestion paired with blind SIEM ingest/FinOps monitoring",
        "compliance": ["SOC2-CC6.6", "SOC2-A1.2"],
    },
    "OBSSEC-005": {
        "severity": "HIGH",
        "title": "Collector backpressure/cardinality OOM risk paired with SIEM detection coverage gaps",
        "compliance": ["SOC2-CC7.2", "SOC2-A1.2"],
    },
}


@dataclass(frozen=True)
class UnifiedFinding:
    """Normalized finding across OTELPII, SIEMENG, and OBSSEC rule families."""

    rule_id: str
    severity: str
    title: str
    location: str
    remediation: str
    source_engine: str
    compliance_tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def evaluate_cross_signal_escalations(
    otel_findings: list[OtelPiiFinding],
    siem_findings: list[SiemPipelineFinding],
) -> list[UnifiedFinding]:
    """Derive OBSSEC-001..OBSSEC-005 cross-signal toxicity escalations."""
    otel_ids = {f.rule_id for f in otel_findings}
    siem_ids = {f.rule_id for f in siem_findings}
    escalations: list[UnifiedFinding] = []

    pii_or_secret_leaks = {
        "OTELPII-007",
        "OTELPII-008",
        "OTELPII-009",
        "OTELPII-010",
        "OTELPII-011",
        "OTELPII-014",
    }
    pii_pipeline_gaps = pii_or_secret_leaks | {"OTELPII-005", "OTELPII-006"}

    # OBSSEC-001: PII/secret leak + insecure transport or detailed debug exporter
    if (otel_ids & pii_or_secret_leaks) and (
        otel_ids & {"OTELPII-001", "OTELPII-015", "OTELPII-016"}
    ):
        meta = OBSSEC_RULE_CATALOG["OBSSEC-001"]
        escalations.append(
            UnifiedFinding(
                rule_id="OBSSEC-001",
                severity=meta["severity"],
                title=meta["title"],
                location="cross-signal:otel-transport-and-pii",
                remediation="Enforce Collector redaction/OTTL scrubbing, TLS 1.2+/1.3, and disable detailed production debug exports.",
                source_engine="OBSSEC-CROSS-SIGNAL",
                compliance_tags=list(meta["compliance"]),
            )
        )

    # OBSSEC-002: PII/secret exposure + broad RBAC / missing tenancy isolation / missing CMK
    if (otel_ids & pii_pipeline_gaps) and (
        siem_ids & {"SIEMENG-008", "SIEMENG-009", "SIEMENG-010"}
    ):
        meta = OBSSEC_RULE_CATALOG["OBSSEC-002"]
        escalations.append(
            UnifiedFinding(
                rule_id="OBSSEC-002",
                severity=meta["severity"],
                title=meta["title"],
                location="cross-signal:otel-pii-to-siem-access",
                remediation="Scrub PII before SIEM export and lock down SIEM RBAC, tenant isolation, and CMK encryption.",
                source_engine="OBSSEC-CROSS-SIGNAL",
                compliance_tags=list(meta["compliance"]),
            )
        )

    # OBSSEC-003: Log injection hazard + tamperable audit archive
    if (siem_ids & {"SIEMENG-003", "SIEMENG-004"}) and (
        siem_ids & {"SIEMENG-006", "SIEMENG-019", "SIEMENG-020"}
    ):
        meta = OBSSEC_RULE_CATALOG["OBSSEC-003"]
        escalations.append(
            UnifiedFinding(
                rule_id="OBSSEC-003",
                severity=meta["severity"],
                title=meta["title"],
                location="cross-signal:siem-injection-and-worm",
                remediation="Sanitize CRLF/ANSI log injection at ingest and enforce WORM Compliance Mode plus hash-chaining.",
                source_engine="OBSSEC-CROSS-SIGNAL",
                compliance_tags=list(meta["compliance"]),
            )
        )

    # OBSSEC-004: Public unauthenticated OTLP ingestion + blind SIEM ingest/FinOps
    if (otel_ids & {"OTELPII-002", "OTELPII-003", "OTELPII-020"}) and (
        siem_ids & {"SIEMENG-005", "SIEMENG-011", "SIEMENG-018"}
    ):
        meta = OBSSEC_RULE_CATALOG["OBSSEC-004"]
        escalations.append(
            UnifiedFinding(
                rule_id="OBSSEC-004",
                severity=meta["severity"],
                title=meta["title"],
                location="cross-signal:public-otlp-and-siem-blindspot",
                remediation="Require mTLS/OIDC on OTLP receivers and deploy SIEM DLQ, lag watchdogs, and ingest caps.",
                source_engine="OBSSEC-CROSS-SIGNAL",
                compliance_tags=list(meta["compliance"]),
            )
        )

    # OBSSEC-005: Collector backpressure/cardinality OOM risk + SIEM detection gap
    if (otel_ids & {"OTELPII-004", "OTELPII-017", "OTELPII-018", "OTELPII-019"}) and (
        siem_ids & {"SIEMENG-012", "SIEMENG-013", "SIEMENG-014", "SIEMENG-015"}
    ):
        meta = OBSSEC_RULE_CATALOG["OBSSEC-005"]
        escalations.append(
            UnifiedFinding(
                rule_id="OBSSEC-005",
                severity=meta["severity"],
                title=meta["title"],
                location="cross-signal:collector-oom-and-detection-gap",
                remediation="Stabilize Collector memory/batch/queue controls and close SIEM detection and CI replay test gaps.",
                source_engine="OBSSEC-CROSS-SIGNAL",
                compliance_tags=list(meta["compliance"]),
            )
        )

    return escalations


def compute_risk_score(findings: list[UnifiedFinding]) -> int:
    """Compute a deterministic risk score bounded to [0, 100]."""
    raw_score = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    return min(100, max(0, raw_score))


def run_unified_audit(
    otel_config: dict[str, Any] | None = None,
    siem_config: dict[str, Any] | None = None,
    telemetry_samples: dict[str, Any] | None = None,
    production_mode: bool = True,
) -> dict[str, Any]:
    """Run tool_231, tool_236, and OBSSEC cross-signal correlation."""
    otel_auditor = OtelPiiRedactionAuditor(production_mode=production_mode)
    siem_auditor = SiemPipelineAuditor()

    otel_findings = otel_auditor.audit(otel_config or {}, telemetry_samples or {})
    siem_events = (telemetry_samples or {}).get("siem_events") or []
    siem_findings = siem_auditor.audit(siem_config or {}, siem_events)
    cross_findings = evaluate_cross_signal_escalations(otel_findings, siem_findings)

    unified: list[UnifiedFinding] = []
    for f in otel_findings:
        unified.append(
            UnifiedFinding(
                rule_id=f.rule_id,
                severity=f.severity,
                title=f.title,
                location=f.location,
                remediation=f.remediation,
                source_engine=f.tool_ref,
                compliance_tags=list(f.compliance_tags),
            )
        )
    for f in siem_findings:
        unified.append(
            UnifiedFinding(
                rule_id=f.rule_id,
                severity=f.severity,
                title=f.title,
                location=f.location,
                remediation=f.remediation,
                source_engine=f.tool_ref,
                compliance_tags=list(f.compliance_tags),
            )
        )
    unified.extend(cross_findings)

    unified.sort(
        key=lambda item: (-SEVERITY_RANK.get(item.severity, 0), item.rule_id, item.location)
    )

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in unified:
        if f.severity in counts:
            counts[f.severity] += 1

    risk_score = compute_risk_score(unified)
    return {
        "tool": GATE_TOOL_NAME,
        "version": GATE_TOOL_VERSION,
        "risk_score": risk_score,
        "total_findings": len(unified),
        "severity_counts": counts,
        "cross_signal_escalations": [f.rule_id for f in cross_findings],
        "findings": [f.to_dict() for f in unified],
    }


def generate_sarif_report(
    audit_report: dict[str, Any],
    artifact_uri: str = "observability-security-bundle.json",
) -> dict[str, Any]:
    """Generate an OASIS SARIF 2.1.0 compliant JSON structure."""
    all_catalogs: dict[str, dict[str, Any]] = {}
    all_catalogs.update(OTEL_RULE_CATALOG)
    all_catalogs.update(SIEM_RULE_CATALOG)
    all_catalogs.update(OBSSEC_RULE_CATALOG)

    rules_list: list[dict[str, Any]] = []
    for rule_id in sorted(all_catalogs.keys()):
        meta = all_catalogs[rule_id]
        rules_list.append(
            {
                "id": rule_id,
                "name": rule_id.replace("-", ""),
                "shortDescription": {"text": meta["title"]},
                "defaultConfiguration": {
                    "level": SARIF_LEVEL_MAP.get(meta["severity"], "warning")
                },
                "properties": {
                    "severity": meta["severity"],
                    "compliance": list(meta.get("compliance", [])),
                },
            }
        )

    sarif_results: list[dict[str, Any]] = []
    for finding in audit_report.get("findings", []):
        rule_id = finding["rule_id"]
        severity = finding["severity"]
        sarif_results.append(
            {
                "ruleId": rule_id,
                "level": SARIF_LEVEL_MAP.get(severity, "warning"),
                "message": {
                    "text": f"[{severity}] {finding['title']} | Remediation: {finding['remediation']}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri}
                        },
                        "logicalLocations": [
                            {"fullyQualifiedName": finding["location"]}
                        ],
                    }
                ],
                "properties": {
                    "severity": severity,
                    "source_engine": finding["source_engine"],
                    "compliance_tags": finding.get("compliance_tags", []),
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": GATE_TOOL_NAME,
                        "version": GATE_TOOL_VERSION,
                        "informationUri": "https://opentelemetry.io/docs/security/",
                        "rules": rules_list,
                    }
                },
                "properties": {
                    "risk_score": audit_report.get("risk_score", 0),
                    "severity_counts": audit_report.get("severity_counts", {}),
                    "cross_signal_escalations": audit_report.get(
                        "cross_signal_escalations", []
                    ),
                },
                "results": sarif_results,
            }
        ],
    }


def should_fail_gate(audit_report: dict[str, Any], fail_on: str) -> bool:
    """Return True if any finding meets or exceeds the configured fail_on threshold."""
    threshold = SEVERITY_RANK.get(fail_on.upper(), 0)
    if threshold == 0:
        return False
    for finding in audit_report.get("findings", []):
        if SEVERITY_RANK.get(str(finding.get("severity", "")).upper(), 0) >= threshold:
            return True
    return False


def _load_json_file(path_str: str | None) -> dict[str, Any]:
    if not path_str:
        return {}
    path = Path(path_str)
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path_str}")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Unified OpenTelemetry PII Redaction & SIEM Pipeline SARIF 2.1.0 Gate"
    )
    parser.add_argument("--otel-config", help="Path to OTel Collector config JSON file")
    parser.add_argument("--siem-config", help="Path to SIEM pipeline config JSON file")
    parser.add_argument(
        "--telemetry-samples", help="Path to synthetic telemetry canary JSON file"
    )
    parser.add_argument("--sarif", help="Output path for OASIS SARIF 2.1.0 report")
    parser.add_argument("--json-out", help="Output path for unified JSON summary report")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"],
        help="Minimum severity that triggers exit code 2 (default: HIGH)",
    )
    args = parser.parse_args(argv)

    otel_cfg = _load_json_file(args.otel_config)
    siem_cfg = _load_json_file(args.siem_config)
    samples = _load_json_file(args.telemetry_samples)

    report = run_unified_audit(
        otel_config=otel_cfg,
        siem_config=siem_cfg,
        telemetry_samples=samples,
    )
    sarif = generate_sarif_report(
        report,
        artifact_uri=args.otel_config or args.siem_config or "observability-bundle.json",
    )

    if args.sarif:
        Path(args.sarif).write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")

    if not args.json_out and not args.sarif:
        print(json.dumps(report, indent=2))

    return 2 if should_fail_gate(report, args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
