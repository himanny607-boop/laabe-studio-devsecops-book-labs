#!/usr/bin/env python3
"""
pqc_readiness_gate_cli.py — Unified Post-Quantum Cryptography & CBOM Readiness Gate CLI.

Part of Book185_EN: Post-Quantum Cryptography Migration & CBOM Engineering
Ecosystem mapping: LS-103 (PostQuantumPQCReadinessGuard Pro) | tool_213 | LS-100 ($699 200-Seat Crown Suite)

Combines:
  - 20 TLS 1.3 & Certificate rules (PQCTLS-001..PQCTLS-020)
  - 20 CycloneDX 1.6 CBOM rules (CBOM-001..CBOM-020)
  -  5 Cross-Pillar Correlation rules (PQCX-001..PQCX-005)
  = 45 total deterministic Post-Quantum Readiness rules.

Outputs:
  - Unified JSON report
  - Executive Markdown readiness brief
  - Normalized CycloneDX 1.6 CBOM manifest
  - OASIS SARIF 2.1.0 report for GitHub Advanced Security / GitLab CI / CI policy gates

Deterministic Exit Codes:
  0 — Policy gate passed
  2 — Policy gate blocked (findings exceed severity threshold or combined score below --min-score)
  1 — CLI error (missing file, malformed JSON, invalid arguments)
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cbom_inventory_auditor import (
    CBOM_RULE_CATALOG,
    CBOMAuditReport,
    NIST_PQC_OIDS,
    audit_cbom_manifest,
    build_cyclonedx_16_cbom,
)
from pqc_tls_cert_auditor import (
    RULE_CATALOG as TLS_RULE_CATALOG,
    TLSAuditReport,
    audit_tls_configs,
)

TOOL_ID = "tool_213"
CLI_NAME = "PostQuantumPQCReadinessGuard"
CLI_VERSION = "1.0.0"
SKU_PRO = "LS-103"
SKU_CROWN = "LS-100"

SEVERITY_ORDER: dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

SARIF_LEVEL_MAP: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

CROSS_WEIGHTS: dict[str, int] = {
    "CRITICAL": 15,
    "HIGH": 10,
    "MEDIUM": 5,
    "LOW": 2,
}


@dataclass(frozen=True)
class CrossRuleSpec:
    rule_id: str
    title: str
    severity: str
    category: str
    remediation: str


CROSS_RULE_CATALOG: dict[str, CrossRuleSpec] = {
    "PQCX-001": CrossRuleSpec(
        rule_id="PQCX-001",
        title="High-Shelf-Life HNDL Data Exposed Over Classical-Only Non-Hybrid TLS",
        severity="CRITICAL",
        category="Cross-Pillar HNDL Compounding",
        remediation="Immediately deploy X25519MLKEM768 hybrid TLS 1.3 on all listeners terminating traffic for HNDL-breaching CBOM assets.",
    ),
    "PQCX-002": CrossRuleSpec(
        rule_id="PQCX-002",
        title="Unpinned Classical Root CA Trust Store Combined With Missing CBOM Asset Ownership",
        severity="HIGH",
        category="Cross-Pillar Trust Governance",
        remediation="Assign explicit owner_team metadata to every CBOM asset and constrain/pin TLS trust stores before composite CA cutover.",
    ),
    "PQCX-003": CrossRuleSpec(
        rule_id="PQCX-003",
        title="HSM Without FIPS 140-3 PQC Roadmap Backing Long-Lived Classical Certificates",
        severity="CRITICAL",
        category="Cross-Pillar PKI-HSM Lock-In",
        remediation="Shorten leaf validity to <= 90 days via ACME and procure FIPS 140-3 Level 3+ PQC-capable HSM firmware immediately.",
    ),
    "PQCX-004": CrossRuleSpec(
        rule_id="PQCX-004",
        title="Hybrid ML-KEM Enabled Without MTU Guard AND Without Automated Certificate Rotation",
        severity="HIGH",
        category="Cross-Pillar Operational Fragility",
        remediation="Validate network MTU/middlebox handling for hybrid ClientHello and enable automated cert renewal before production rollout.",
    ),
    "PQCX-005": CrossRuleSpec(
        rule_id="PQCX-005",
        title="CNSA 2.0 Regulated Asset Running Legacy TLS / Draft Kyber Without Crypto-Agility Layer",
        severity="HIGH",
        category="Cross-Pillar Regulatory Readiness",
        remediation="Upgrade to TLS 1.3 + standardized FIPS 203 ML-KEM and refactor hardcoded crypto calls behind a Tier >= 2 agility abstraction.",
    ),
}


@dataclass
class CrossFinding:
    rule_id: str
    severity: str
    title: str
    category: str
    target: str
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class UnifiedAuditReport:
    tool_id: str
    tool_name: str
    version: str
    ecosystem_skus: list[str]
    generated_at: str
    tls_score: int
    cbom_score: int
    cross_penalty: int
    overall_score: int
    overall_grade: str
    policy_passed: bool
    severity_counts: dict[str, int]
    tls_report: TLSAuditReport
    cbom_report: CBOMAuditReport
    cross_findings: list[CrossFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_id": self.tool_id,
            "tool_name": self.tool_name,
            "version": self.version,
            "ecosystem_skus": self.ecosystem_skus,
            "generated_at": self.generated_at,
            "tls_score": self.tls_score,
            "cbom_score": self.cbom_score,
            "cross_penalty": self.cross_penalty,
            "overall_score": self.overall_score,
            "overall_grade": self.overall_grade,
            "policy_passed": self.policy_passed,
            "severity_counts": self.severity_counts,
            "tls_report": self.tls_report.to_dict(),
            "cbom_report": self.cbom_report.to_dict(),
            "cross_findings": [f.to_dict() for f in self.cross_findings],
        }


def compute_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _make_cross_finding(rule_id: str, target: str, evidence: str) -> CrossFinding:
    spec = CROSS_RULE_CATALOG[rule_id]
    return CrossFinding(
        rule_id=spec.rule_id,
        severity=spec.severity,
        title=spec.title,
        category=spec.category,
        target=target,
        evidence=evidence,
        remediation=spec.remediation,
    )


def evaluate_cross_pillar_rules(
    tls_report: TLSAuditReport,
    cbom_report: CBOMAuditReport,
) -> list[CrossFinding]:
    """Correlate findings across TLS 1.3 transport and CycloneDX 1.6 CBOM inventory (PQCX-001..005)."""
    tls_rules = {f.rule_id for f in tls_report.findings}
    cbom_rules = {f.rule_id for f in cbom_report.findings}
    cross_findings: list[CrossFinding] = []

    # PQCX-001: HNDL breach in CBOM + classical-only non-hybrid TLS (missing ML-KEM or TLS 1.2 downgrade)
    if "CBOM-006" in cbom_rules and ({"PQCTLS-003", "PQCTLS-002", "PQCTLS-001"} & tls_rules):
        cross_findings.append(
            _make_cross_finding(
                "PQCX-001",
                "cross-pillar:transport+hndl",
                f"Active HNDL Mosca breach (CBOM-006, count={cbom_report.hndl_breach_count}) correlates with non-hybrid/downgradable TLS ({sorted(tls_rules & {'PQCTLS-001', 'PQCTLS-002', 'PQCTLS-003'})})",
            )
        )

    # PQCX-002: Unpinned classical root CA trust store + missing CBOM asset ownership
    if "PQCTLS-019" in tls_rules and "CBOM-003" in cbom_rules:
        cross_findings.append(
            _make_cross_finding(
                "PQCX-002",
                "cross-pillar:trust+ownership",
                "Unpinned classical root CA trust store (PQCTLS-019) correlates with unowned CBOM cryptographic assets (CBOM-003)",
            )
        )

    # PQCX-003: HSM lacks FIPS 140-3 PQC roadmap + long-lived or legacy RSA leaf certificates
    if "CBOM-009" in cbom_rules and ({"PQCTLS-007", "PQCTLS-010"} & tls_rules):
        cross_findings.append(
            _make_cross_finding(
                "PQCX-003",
                "cross-pillar:hsm+pki",
                f"HSM lacking FIPS 140-3 PQC roadmap (CBOM-009) backs legacy/long-lived TLS certificates ({sorted(tls_rules & {'PQCTLS-007', 'PQCTLS-010'})})",
            )
        )

    # PQCX-004: Hybrid TLS enabled without MTU guard AND without automated certificate renewal
    if "PQCTLS-014" in tls_rules and "PQCTLS-020" in tls_rules:
        cross_findings.append(
            _make_cross_finding(
                "PQCX-004",
                "cross-pillar:mtu+automation",
                "Hybrid ML-KEM ClientHello fragmentation unvalidated (PQCTLS-014) while automated renewal is disabled (PQCTLS-020)",
            )
        )

    # PQCX-005: CNSA 2.0 timeline violation + legacy TLS/draft Kyber + hardcoded crypto agility gap
    if ({"CBOM-007", "CBOM-008"} & cbom_rules) and ({"PQCTLS-002", "PQCTLS-005"} & tls_rules) and "CBOM-016" in cbom_rules:
        cross_findings.append(
            _make_cross_finding(
                "PQCX-005",
                "cross-pillar:cnsa2+agility",
                "CNSA 2.0 milestone gap (CBOM-007/008) compounds with TLS 1.2/draft Kyber (PQCTLS-002/005) and hardcoded primitives (CBOM-016)",
            )
        )

    return cross_findings


def run_unified_audit(
    tls_configs: list[dict[str, Any]],
    cbom_manifest: dict[str, Any],
    *,
    min_score: int = 80,
    fail_on: str = "CRITICAL",
    reference_time: datetime | None = None,
) -> UnifiedAuditReport:
    """Execute TLS, CBOM, and Cross-Pillar engines and evaluate policy gate."""
    now = reference_time or datetime.now(timezone.utc)
    tls_report = audit_tls_configs(tls_configs)
    cbom_report = audit_cbom_manifest(cbom_manifest, reference_time=now)
    cross_findings = evaluate_cross_pillar_rules(tls_report, cbom_report)

    cross_penalty = sum(CROSS_WEIGHTS.get(f.severity, 0) for f in cross_findings)
    base_avg = round((tls_report.score + cbom_report.score) / 2)
    overall_score = max(0, min(100, base_avg - cross_penalty))

    severity_counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for sev in severity_counts:
        severity_counts[sev] = (
            tls_report.severity_counts.get(sev, 0)
            + cbom_report.severity_counts.get(sev, 0)
            + sum(1 for f in cross_findings if f.severity == sev)
        )

    fail_rank = SEVERITY_ORDER.get(fail_on.upper(), 4)
    has_blocking_finding = any(
        count > 0 and SEVERITY_ORDER[sev] >= fail_rank
        for sev, count in severity_counts.items()
    )
    policy_passed = (overall_score >= min_score) and (not has_blocking_finding)

    return UnifiedAuditReport(
        tool_id=TOOL_ID,
        tool_name=CLI_NAME,
        version=CLI_VERSION,
        ecosystem_skus=[SKU_PRO, SKU_CROWN],
        generated_at=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        tls_score=tls_report.score,
        cbom_score=cbom_report.score,
        cross_penalty=cross_penalty,
        overall_score=overall_score,
        overall_grade=compute_grade(overall_score),
        policy_passed=policy_passed,
        severity_counts=severity_counts,
        tls_report=tls_report,
        cbom_report=cbom_report,
        cross_findings=cross_findings,
    )


def export_sarif_210(report: UnifiedAuditReport, artifact_uri: str = "pqc-readiness-bundle.json") -> dict[str, Any]:
    """Generate a compliant OASIS SARIF 2.1.0 document containing all 45 rule descriptors and active results."""
    rules_index: list[dict[str, Any]] = []
    for catalog in (TLS_RULE_CATALOG, CBOM_RULE_CATALOG, CROSS_RULE_CATALOG):
        for rule_id, spec in sorted(catalog.items()):
            rules_index.append(
                {
                    "id": rule_id,
                    "name": spec.category.replace(" ", ""),
                    "shortDescription": {"text": spec.title},
                    "fullDescription": {"text": f"{spec.title}. Remediation: {spec.remediation}"},
                    "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(spec.severity, "warning")},
                    "properties": {
                        "category": spec.category,
                        "severity": spec.severity,
                        "tags": ["post-quantum", "pqc", "cbom", "nist-fips", TOOL_ID],
                    },
                }
            )

    results: list[dict[str, Any]] = []
    for f in report.tls_report.findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL_MAP.get(f.severity, "warning"),
                "message": {"text": f"[{f.endpoint}] {f.title} — {f.evidence}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [{"name": f.endpoint, "kind": "tls-endpoint"}],
                    }
                ],
                "properties": {"severity": f.severity, "remediation": f.remediation},
            }
        )
    for f in report.cbom_report.findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL_MAP.get(f.severity, "warning"),
                "message": {"text": f"[{f.asset_ref}] {f.title} — {f.evidence}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [{"name": f.asset_ref, "kind": "cryptographic-asset"}],
                    }
                ],
                "properties": {"severity": f.severity, "remediation": f.remediation},
            }
        )
    for f in report.cross_findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL_MAP.get(f.severity, "error"),
                "message": {"text": f"[{f.target}] {f.title} — {f.evidence}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [{"name": f.target, "kind": "cross-pillar-correlation"}],
                    }
                ],
                "properties": {"severity": f.severity, "remediation": f.remediation},
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": CLI_NAME,
                        "version": CLI_VERSION,
                        "informationUri": "https://cyclonedx.org/capabilities/cbom/",
                        "rules": rules_index,
                        "properties": {
                            "tool_id": TOOL_ID,
                            "ecosystem_skus": report.ecosystem_skus,
                        },
                    }
                },
                "results": results,
                "properties": {
                    "overall_score": report.overall_score,
                    "overall_grade": report.overall_grade,
                    "policy_passed": report.policy_passed,
                    "severity_counts": report.severity_counts,
                },
            }
        ],
    }


def export_markdown_brief(report: UnifiedAuditReport) -> str:
    """Render an executive Markdown brief summarizing TLS, CBOM, and cross-pillar readiness."""
    status = "PASS" if report.policy_passed else "BLOCKED"
    lines: list[str] = [
        f"# Post-Quantum Cryptography & CBOM Readiness Executive Brief ({status})",
        "",
        f"- **Engine**: `{report.tool_name}` v`{report.version}` (`{report.tool_id}` | `{SKU_PRO}` / `{SKU_CROWN}`)",
        f"- **Generated At**: `{report.generated_at}`",
        f"- **Overall Score**: **{report.overall_score}/100** (Grade **{report.overall_grade}**)",
        f"- **TLS 1.3 Pillar Score**: {report.tls_score}/100 ({report.tls_report.endpoints_audited} endpoints)",
        f"- **CycloneDX 1.6 CBOM Pillar Score**: {report.cbom_score}/100 ({report.cbom_report.components_audited} assets, {report.cbom_report.hndl_breach_count} HNDL breaches)",
        f"- **Cross-Pillar Correlation Penalty**: -{report.cross_penalty} ({len(report.cross_findings)} correlated risks)",
        "",
        "## Severity Summary",
        "",
        "| Severity | Count |",
        "| :--- | ---: |",
        f"| CRITICAL | {report.severity_counts['CRITICAL']} |",
        f"| HIGH | {report.severity_counts['HIGH']} |",
        f"| MEDIUM | {report.severity_counts['MEDIUM']} |",
        f"| LOW | {report.severity_counts['LOW']} |",
        "",
    ]

    all_items: list[tuple[str, str, str, str, str]] = []
    for f in report.cross_findings:
        all_items.append((f.rule_id, f.severity, f.target, f.title, f.remediation))
    for f in report.tls_report.findings:
        all_items.append((f.rule_id, f.severity, f.endpoint, f.title, f.remediation))
    for f in report.cbom_report.findings:
        all_items.append((f.rule_id, f.severity, f.asset_ref, f.title, f.remediation))

    if all_items:
        lines.extend(
            [
                "## Priority Findings",
                "",
                "| Rule | Severity | Target | Finding | Remediation |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for rule_id, sev, target, title, rem in all_items:
            lines.append(f"| `{rule_id}` | **{sev}** | `{target}` | {title} | {rem} |")
    else:
        lines.append("## Priority Findings\n\nNo policy violations detected across all 45 PQC & CBOM rules.")

    lines.append("")
    return "\n".join(lines)


def make_demo_clean_bundle(timestamp: str | None = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Return a clean zero-finding baseline TLS + CycloneDX 1.6 CBOM bundle."""
    ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    tls_configs = [
        {
            "endpoint": "api.payments.example.com:443",
            "public_facing": True,
            "data_sensitivity": "critical",
            "min_protocol": "TLSv1.3",
            "protocols": ["TLSv1.3"],
            "key_exchange_groups": ["X25519MLKEM768", "SecP256r1MLKEM768"],
            "cipher_suites": [
                "TLS_AES_256_GCM_SHA384",
                "TLS_CHACHA20_POLY1305_SHA256",
            ],
            "ocsp_stapling": True,
            "estimated_client_hello_bytes": 1580,
            "mtu_fragmentation_validated": True,
            "session_tickets_enabled": True,
            "session_ticket_rotation_hours": 8,
            "early_data_0rtt_enabled": False,
            "early_data_replay_protection": True,
            "hsts_max_age_seconds": 63072000,
            "trust_store_pinned": True,
            "trusted_root_ca_count": 12,
            "certificate": {
                "key_algorithm": "ECDSA",
                "key_bits": 384,
                "signature_algorithm": "ML-DSA-65",
                "signature_hash": "SHA-384",
                "dual_cert_pqc_enabled": True,
                "pqc_migration_plan": True,
                "validity_days": 45,
                "ct_sct_present": True,
                "ca_pqc_composite_ready": True,
                "is_wildcard": False,
                "auto_renewal_enabled": True,
            },
        }
    ]

    cbom = build_cyclonedx_16_cbom(
        system_name="payments-core-pqc",
        timestamp=ts,
        assets=[
            {
                "bom_ref": "kem-edge-tls",
                "name": "Edge Hybrid TLS KEM",
                "algorithm": "ML-KEM-1024",
                "oid": NIST_PQC_OIDS["ML-KEM-1024"],
                "primitive": "kem",
                "nist_quantum_security_level": 5,
                "classical_security_bits": 256,
                "owner_team": "platform-security",
                "criticality": "tier-0",
                "domain": "network-equipment",
                "shelf_life_years": 15,
                "migration_years": 1,
                "crqc_horizon_years": 10,
                "pqc_meta": {
                    "cnsa2_scope": True,
                    "crypto_agility_tier": 3,
                    "rotation_days": 90,
                    "constant_time_verified": True,
                    "third_party_vendor": True,
                    "vendor_pqc_attested": True,
                },
            },
            {
                "bom_ref": "sig-firmware-release",
                "name": "Release Artifact Signer",
                "algorithm": "ML-DSA-87",
                "oid": NIST_PQC_OIDS["ML-DSA-87"],
                "primitive": "signature",
                "nist_quantum_security_level": 5,
                "classical_security_bits": 256,
                "owner_team": "release-engineering",
                "criticality": "tier-0",
                "domain": "firmware-signing",
                "shelf_life_years": 10,
                "migration_years": 1,
                "crqc_horizon_years": 10,
                "pqc_meta": {
                    "cnsa2_scope": True,
                    "crypto_agility_tier": 3,
                    "rotation_days": 180,
                    "constant_time_verified": True,
                },
            },
            {
                "bom_ref": "hsm-root-cluster",
                "name": "Primary FIPS 140-3 HSM",
                "algorithm": "AES-256-GCM",
                "oid": "2.16.840.1.101.3.4.1.46",
                "asset_type": "hardware-security-module",
                "primitive": "ae",
                "nist_quantum_security_level": 5,
                "classical_security_bits": 256,
                "owner_team": "crypto-infra",
                "criticality": "tier-0",
                "domain": "hsm",
                "pqc_meta": {
                    "fips_140_3_level": 3,
                    "hsm_pqc_firmware_ready": True,
                    "crypto_agility_tier": 3,
                    "rotation_days": 180,
                },
            },
        ],
    )
    return tls_configs, cbom


def make_demo_vulnerable_bundle() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Return a deliberately vulnerable TLS + CBOM bundle triggering high-severity and cross-pillar findings."""
    tls_configs = [
        {
            "endpoint": "legacy-portal.example.com:443",
            "public_facing": True,
            "data_sensitivity": "critical",
            "min_protocol": "TLSv1.0",
            "protocols": ["TLSv1.0", "TLSv1.2"],
            "key_exchange_groups": ["X25519", "X25519Kyber768Draft00"],
            "cipher_suites": ["TLS_RSA_WITH_AES_128_CBC_SHA"],
            "ocsp_stapling": False,
            "estimated_client_hello_bytes": 1650,
            "mtu_fragmentation_validated": False,
            "session_tickets_enabled": True,
            "session_ticket_rotation_hours": 72,
            "early_data_0rtt_enabled": True,
            "early_data_replay_protection": False,
            "hsts_max_age_seconds": 0,
            "trust_store_pinned": False,
            "trusted_root_ca_count": 148,
            "certificate": {
                "key_algorithm": "RSA",
                "key_bits": 2048,
                "signature_algorithm": "SHA1withRSA",
                "signature_hash": "SHA-1",
                "dual_cert_pqc_enabled": False,
                "pqc_migration_plan": False,
                "validity_days": 398,
                "ct_sct_present": False,
                "ca_pqc_composite_ready": False,
                "is_wildcard": True,
                "auto_renewal_enabled": False,
            },
        }
    ]

    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "timestamp": "2024-01-01T00:00:00Z",
            "properties": [{"name": "pqc:discovery_source", "value": "manual"}],
        },
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "legacy-rsa-vpn",
                "name": "Legacy RSA-2048 VPN KEX",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.2.840.113549.1.1.1",
                    "algorithmProperties": {
                        "primitive": "key-agree",
                        "parameterSetIdentifier": "RSA-2048",
                        "nistQuantumSecurityLevel": 0,
                        "classicalSecurityLevel": 112,
                    },
                },
                "pqcMeta": {
                    "owner_team": "",
                    "criticality": "",
                    "domain": "network-equipment",
                    "cnsa2_scope": True,
                    "shelf_life_years": 12,
                    "migration_years": 3,
                    "crqc_horizon_years": 10,
                    "migration_target_year": 0,
                    "crypto_agility_tier": 1,
                    "rotation_days": 730,
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "legacy-hsm-01",
                "name": "End-of-Life PKCS11 HSM",
                "cryptoProperties": {
                    "assetType": "hardware-security-module",
                    "oid": "1.2.840.113549.1.1.1",
                    "algorithmProperties": {
                        "primitive": "ae",
                        "parameterSetIdentifier": "AES-128-CBC",
                        "nistQuantumSecurityLevel": 0,
                        "classicalSecurityLevel": 128,
                    },
                },
                "pqcMeta": {
                    "owner_team": "legacy-ops",
                    "criticality": "tier-0",
                    "domain": "hsm",
                    "fips_140_3_level": 2,
                    "hsm_pqc_firmware_ready": False,
                },
            },
        ],
    }
    return tls_configs, cbom


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "PostQuantumPQCReadinessGuard Unified Gate CLI (tool_213 | LS-103 | LS-100). "
            "Runs 45 deterministic TLS 1.3 + CycloneDX 1.6 CBOM + Cross-Pillar rules."
        )
    )
    parser.add_argument("--tls-input", help="Path to TLS endpoints JSON file")
    parser.add_argument("--cbom-input", help="Path to CycloneDX 1.6 CBOM JSON file")
    parser.add_argument("--demo-clean", action="store_true", help="Run built-in clean PQC baseline fixture")
    parser.add_argument("--demo-vulnerable", action="store_true", help="Run built-in vulnerable PQC fixture")
    parser.add_argument("--min-score", type=int, default=80, help="Minimum passing overall score (0..100, default 80)")
    parser.add_argument(
        "--fail-on",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default="CRITICAL",
        help="Block pipeline if any finding meets or exceeds this severity (default CRITICAL)",
    )
    parser.add_argument("--json-out", help="Write unified JSON report to path")
    parser.add_argument("--md-out", help="Write executive Markdown brief to path")
    parser.add_argument("--sarif-out", help="Write OASIS SARIF 2.1.0 report to path")
    parser.add_argument("--cbom-out", help="Write evaluated/normalized CycloneDX 1.6 CBOM JSON to path")
    args = parser.parse_args(argv)

    if args.demo_clean and args.demo_vulnerable:
        print("[ERROR] Cannot combine --demo-clean and --demo-vulnerable", file=sys.stderr)
        return 1

    artifact_uri = "pqc-readiness-bundle.json"
    if args.demo_clean:
        tls_configs, cbom_manifest = make_demo_clean_bundle()
        artifact_uri = "demo-clean-bundle.json"
    elif args.demo_vulnerable:
        tls_configs, cbom_manifest = make_demo_vulnerable_bundle()
        artifact_uri = "demo-vulnerable-bundle.json"
    else:
        if not args.tls_input or not args.cbom_input:
            print(
                "[ERROR] Provide --tls-input and --cbom-input, or use --demo-clean / --demo-vulnerable",
                file=sys.stderr,
            )
            return 1
        try:
            raw_tls = json.loads(Path(args.tls_input).read_text(encoding="utf-8"))
            cbom_manifest = json.loads(Path(args.cbom_input).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"[ERROR] Failed to load input JSON: {exc}", file=sys.stderr)
            return 1
        tls_configs = raw_tls if isinstance(raw_tls, list) else raw_tls.get("tls_endpoints", [raw_tls])
        artifact_uri = Path(args.cbom_input).name

    report = run_unified_audit(
        tls_configs,
        cbom_manifest,
        min_score=args.min_score,
        fail_on=args.fail_on,
    )

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")
    if args.md_out:
        Path(args.md_out).write_text(export_markdown_brief(report), encoding="utf-8")
    if args.sarif_out:
        sarif_doc = export_sarif_210(report, artifact_uri=artifact_uri)
        Path(args.sarif_out).write_text(json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8")
    if args.cbom_out:
        Path(args.cbom_out).write_text(json.dumps(cbom_manifest, indent=2) + "\n", encoding="utf-8")

    if not any([args.json_out, args.md_out, args.sarif_out, args.cbom_out]):
        print(json.dumps(report.to_dict(), indent=2))

    return 0 if report.policy_passed else 2


if __name__ == "__main__":
    raise SystemExit(main())
