"""Core data models, seven-framework compliance crosswalk, deterministic risk
scoring, and OASIS SARIF 2.1.0 serializer for the 1000-SKU Sovereign Enterprise
DevSecOps, Cloudflare Edge, SLSA Level 3 & Post-Quantum CBOM Master Codex.

Zero third-party dependencies. Compatible with Python 3.11+.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
from typing import Any


ENGINE_NAME = "SovereignEnterpriseDevSecOpsAuditHub"
ENGINE_VERSION = "2.22.0"
ENGINE_INFO_URI = "https://quantongmaster.inc/codex/book222-1000sku-sovereign"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

# Canonical Seven-Framework Identifiers
FW_EU_DORA = "EU_DORA"
FW_EU_NIS2 = "EU_NIS2"
FW_SOC2 = "SOC2_TYPE2"
FW_ISO27001 = "ISO_27001_2022"
FW_HIPAA = "HIPAA"
FW_PCI_DSS = "PCI_DSS_4_0"
FW_EU_AI_ACT = "EU_AI_ACT"

ALL_SEVEN_FRAMEWORKS: tuple[str, ...] = (
    FW_EU_DORA,
    FW_EU_NIS2,
    FW_SOC2,
    FW_ISO27001,
    FW_HIPAA,
    FW_PCI_DSS,
    FW_EU_AI_ACT,
)

FRAMEWORK_METADATA: dict[str, dict[str, str]] = {
    FW_EU_DORA: {
        "display_name": "EU DORA (Regulation (EU) 2022/2554)",
        "jurisdiction": "European Union Financial Sector",
        "focus": "ICT risk management, TLPT resilience testing, TPP oversight, major incident reporting",
    },
    FW_EU_NIS2: {
        "display_name": "EU NIS2 Directive (Directive (EU) 2022/2555)",
        "jurisdiction": "European Union Essential & Important Entities",
        "focus": "24h early warning, 72h incident reporting, supply-chain security, CVD",
    },
    FW_SOC2: {
        "display_name": "AICPA SOC 2 Type II (Trust Services Criteria)",
        "jurisdiction": "Global SaaS & Cloud Enterprises",
        "focus": "Logical access (CC6), system operations (CC7), change management (CC8)",
    },
    FW_ISO27001: {
        "display_name": "ISO/IEC 27001:2022 (Annex A Controls)",
        "jurisdiction": "Global Information Security Management",
        "focus": "ISMS governance, A.5 organizational, A.8 technological controls, cryptography",
    },
    FW_HIPAA: {
        "display_name": "HIPAA Security Rule (45 CFR Part 164)",
        "jurisdiction": "United States Healthcare & Covered Entities",
        "focus": "ePHI confidentiality, integrity, transmission security, audit controls, BAA",
    },
    FW_PCI_DSS: {
        "display_name": "PCI-DSS v4.0",
        "jurisdiction": "Global Payment Card Ecosystem",
        "focus": "Strong cryptography, script integrity (6.4.3/11.6.1), zero-trust segmentation",
    },
    FW_EU_AI_ACT: {
        "display_name": "EU AI Act (Regulation (EU) 2024/1689)",
        "jurisdiction": "European Union High-Risk AI Systems",
        "focus": "Art. 9 risk management, Art. 12 logging, Art. 14 human oversight, Art. 15 cybersecurity",
    },
}


class Severity(str, Enum):
    """Canonical finding severity levels ordered from highest to lowest impact."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        order = {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }
        return order[self]

    @property
    def weight(self) -> int:
        weights = {
            Severity.CRITICAL: 18,
            Severity.HIGH: 10,
            Severity.MEDIUM: 5,
            Severity.LOW: 2,
            Severity.INFO: 0,
        }
        return weights[self]

    @property
    def sarif_level(self) -> str:
        mapping = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note",
        }
        return mapping[self]


@dataclass(frozen=True)
class FrameworkControl:
    """Maps a technical audit rule to a specific clause in one of the seven frameworks."""

    framework: str
    control_id: str
    description: str

    def to_dict(self) -> dict[str, str]:
        return {
            "framework": self.framework,
            "control_id": self.control_id,
            "description": self.description,
        }


@dataclass(frozen=True)
class Finding:
    """Single deterministic audit finding emitted by any domain auditor."""

    rule_id: str
    domain: str
    title: str
    severity: Severity
    resource: str
    message: str
    remediation: str
    frameworks: tuple[FrameworkControl, ...] = field(default_factory=tuple)
    file_path: str = "sovereign_manifest.json"
    line: int = 1
    metadata: dict[str, Any] = field(default_factory=dict)

    def fingerprint(self) -> str:
        payload = f"{self.rule_id}|{self.domain}|{self.resource}|{self.file_path}|{self.line}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]

    def framework_names(self) -> tuple[str, ...]:
        return tuple(sorted({fc.framework for fc in self.frameworks}))

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "domain": self.domain,
            "title": self.title,
            "severity": self.severity.value,
            "resource": self.resource,
            "message": self.message,
            "remediation": self.remediation,
            "file_path": self.file_path,
            "line": self.line,
            "fingerprint": self.fingerprint(),
            "frameworks": [fc.to_dict() for fc in self.frameworks],
            "metadata": dict(sorted(self.metadata.items())),
        }


@dataclass(frozen=True)
class KillChainMatch:
    """Represents a compound cross-domain kill-chain attack path."""

    chain_id: str
    name: str
    severity: Severity
    matched_rules: tuple[str, ...]
    domains_involved: tuple[str, ...]
    blast_radius: str
    remediation_priority: str
    impacted_frameworks: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "name": self.name,
            "severity": self.severity.value,
            "matched_rules": list(self.matched_rules),
            "domains_involved": list(self.domains_involved),
            "blast_radius": self.blast_radius,
            "remediation_priority": self.remediation_priority,
            "impacted_frameworks": list(self.impacted_frameworks),
        }


@dataclass(frozen=True)
class FrameworkReadiness:
    """Compliance readiness summary for one of the seven frameworks."""

    framework: str
    display_name: str
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    compliance_score: float
    status: str
    impacted_controls: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "framework": self.framework,
            "display_name": self.display_name,
            "total_findings": self.total_findings,
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "low_count": self.low_count,
            "compliance_score": round(self.compliance_score, 2),
            "status": self.status,
            "impacted_controls": list(self.impacted_controls),
        }


@dataclass(frozen=True)
class AuditReport:
    """Unified, deterministic report returned by the Sovereign SARIF Audit Hub."""

    organization: str
    seat_tier: str
    rules_evaluated: int
    findings: tuple[Finding, ...]
    kill_chains: tuple[KillChainMatch, ...]
    framework_matrix: dict[str, FrameworkReadiness]
    risk_score: int
    risk_tier: str
    gate_passed: bool
    fail_on_threshold: str
    bundle_digest: str

    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "engine": ENGINE_NAME,
            "version": ENGINE_VERSION,
            "organization": self.organization,
            "seat_tier": self.seat_tier,
            "rules_evaluated": self.rules_evaluated,
            "total_findings": len(self.findings),
            "total_kill_chains": len(self.kill_chains),
            "severity_counts": self.severity_counts(),
            "risk_score": self.risk_score,
            "risk_tier": self.risk_tier,
            "gate_passed": self.gate_passed,
            "fail_on_threshold": self.fail_on_threshold,
            "bundle_digest": self.bundle_digest,
            "findings": [f.to_dict() for f in self.findings],
            "kill_chains": [kc.to_dict() for kc in self.kill_chains],
            "seven_framework_matrix": {
                k: v.to_dict() for k, v in sorted(self.framework_matrix.items())
            },
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True)

    def to_sarif(self) -> dict[str, Any]:
        return build_sarif_2_1_0(self)

    def to_sarif_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_sarif(), indent=indent, sort_keys=True)


def sort_findings(findings: list[Finding]) -> tuple[Finding, ...]:
    """Deterministically sort findings by severity desc, rule_id asc, resource asc."""
    return tuple(
        sorted(
            findings,
            key=lambda f: (-f.severity.rank, f.rule_id, f.resource, f.file_path, f.line),
        )
    )


def compute_risk_score(
    findings: tuple[Finding, ...],
    kill_chains: tuple[KillChainMatch, ...],
) -> tuple[int, str]:
    """Compute bounded 0-100 risk score and executive risk tier."""
    raw_score = sum(f.severity.weight for f in findings)
    chain_bonus = sum(
        20 if kc.severity == Severity.CRITICAL else 12 for kc in kill_chains
    )
    bounded = min(100, raw_score + chain_bonus)
    if bounded >= 75:
        tier = "CRITICAL_EXPOSURE"
    elif bounded >= 45:
        tier = "HIGH_RISK"
    elif bounded >= 20:
        tier = "ELEVATED_RISK"
    elif bounded > 0:
        tier = "GUARDED"
    else:
        tier = "SOVEREIGN_COMPLIANT"
    return bounded, tier


def evaluate_gate(
    findings: tuple[Finding, ...],
    kill_chains: tuple[KillChainMatch, ...],
    fail_on: str = "HIGH",
) -> bool:
    """Return True if deployment passes the fail-closed release gate."""
    threshold = fail_on.upper()
    if threshold == "NONE":
        return True
    try:
        min_rank = Severity[threshold].rank
    except KeyError:
        min_rank = Severity.HIGH.rank

    for finding in findings:
        if finding.severity.rank >= min_rank:
            return False
    for chain in kill_chains:
        if chain.severity.rank >= min_rank:
            return False
    return True


def build_seven_framework_matrix(
    findings: tuple[Finding, ...],
) -> dict[str, FrameworkReadiness]:
    """Aggregate findings across all seven regulated enterprise compliance frameworks."""
    matrix: dict[str, FrameworkReadiness] = {}
    for fw_key in ALL_SEVEN_FRAMEWORKS:
        meta = FRAMEWORK_METADATA[fw_key]
        fw_findings = [
            f for f in findings if any(fc.framework == fw_key for fc in f.frameworks)
        ]
        crit = sum(1 for f in fw_findings if f.severity == Severity.CRITICAL)
        high = sum(1 for f in fw_findings if f.severity == Severity.HIGH)
        med = sum(1 for f in fw_findings if f.severity == Severity.MEDIUM)
        low = sum(1 for f in fw_findings if f.severity == Severity.LOW)
        controls = sorted(
            {
                fc.control_id
                for f in fw_findings
                for fc in f.frameworks
                if fc.framework == fw_key
            }
        )
        penalty = crit * 18.0 + high * 10.0 + med * 5.0 + low * 2.0
        score = max(0.0, 100.0 - penalty)
        if crit > 0 or score < 60.0:
            status = "NON_COMPLIANT"
        elif high > 0 or score < 85.0:
            status = "REMEDIATION_REQUIRED"
        elif med > 0 or low > 0:
            status = "AUDIT_OBSERVATION"
        else:
            status = "COMPLIANT"

        matrix[fw_key] = FrameworkReadiness(
            framework=fw_key,
            display_name=meta["display_name"],
            total_findings=len(fw_findings),
            critical_count=crit,
            high_count=high,
            medium_count=med,
            low_count=low,
            compliance_score=score,
            status=status,
            impacted_controls=tuple(controls),
        )
    return matrix


def compute_bundle_digest(
    organization: str,
    findings: tuple[Finding, ...],
    kill_chains: tuple[KillChainMatch, ...],
) -> str:
    """Compute deterministic SHA-256 integrity digest over sorted findings and chains."""
    canonical = json.dumps(
        {
            "organization": organization,
            "findings": [f.to_dict() for f in findings],
            "kill_chains": [kc.to_dict() for kc in kill_chains],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_sarif_2_1_0(report: AuditReport) -> dict[str, Any]:
    """Emit a standards-compliant OASIS SARIF 2.1.0 document for GitHub/GitLab/SIEM."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in report.findings:
        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.title.replace(" ", ""),
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.remediation},
                "defaultConfiguration": {"level": finding.severity.sarif_level},
                "properties": {
                    "domain": finding.domain,
                    "severity": finding.severity.value,
                    "frameworks": list(finding.framework_names()),
                    "tags": [finding.domain, finding.severity.value, *finding.framework_names()],
                },
            }

        results.append(
            {
                "ruleId": finding.rule_id,
                "level": finding.severity.sarif_level,
                "message": {
                    "text": f"[{finding.resource}] {finding.message} Remediation: {finding.remediation}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file_path},
                            "region": {"startLine": max(1, finding.line)},
                        }
                    }
                ],
                "partialFingerprints": {
                    "sovereignFingerprint/v1": finding.fingerprint(),
                },
                "properties": {
                    "domain": finding.domain,
                    "severity": finding.severity.value,
                    "resource": finding.resource,
                    "frameworks": [fc.to_dict() for fc in finding.frameworks],
                },
            }
        )

    for chain in report.kill_chains:
        if chain.chain_id not in rules_by_id:
            rules_by_id[chain.chain_id] = {
                "id": chain.chain_id,
                "name": chain.name.replace(" ", ""),
                "shortDescription": {"text": f"Cross-Domain Kill Chain: {chain.name}"},
                "fullDescription": {"text": chain.blast_radius},
                "defaultConfiguration": {"level": chain.severity.sarif_level},
                "properties": {
                    "domain": "CROSS_DOMAIN_KILL_CHAIN",
                    "severity": chain.severity.value,
                    "matched_rules": list(chain.matched_rules),
                    "tags": ["KILL_CHAIN", chain.severity.value, *chain.impacted_frameworks],
                },
            }
        results.append(
            {
                "ruleId": chain.chain_id,
                "level": chain.severity.sarif_level,
                "message": {
                    "text": (
                        f"Compound Kill Chain {chain.chain_id} ({chain.name}) triggered via "
                        f"{', '.join(chain.matched_rules)}. Blast radius: {chain.blast_radius} "
                        f"Priority: {chain.remediation_priority}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": "sovereign_kill_chain_graph.json"},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "kill_chain": chain.to_dict(),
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
                        "name": ENGINE_NAME,
                        "version": ENGINE_VERSION,
                        "informationUri": ENGINE_INFO_URI,
                        "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "organization": report.organization,
                            "seat_tier": report.seat_tier,
                            "risk_score": report.risk_score,
                            "risk_tier": report.risk_tier,
                            "gate_passed": report.gate_passed,
                            "bundle_digest": report.bundle_digest,
                        },
                    }
                ],
                "results": results,
                "properties": {
                    "seven_framework_matrix": {
                        k: v.to_dict() for k, v in sorted(report.framework_matrix.items())
                    },
                    "kill_chains": [kc.to_dict() for kc in report.kill_chains],
                },
            }
        ],
    }
