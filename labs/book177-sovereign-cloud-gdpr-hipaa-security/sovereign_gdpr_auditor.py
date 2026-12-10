#!/usr/bin/env python3
"""Sovereign Cloud & GDPR Static Security Auditor (SCGDPR-001..SCGDPR-020).

Zero-dependency Python 3.11+ static compliance auditor enforcing 20 deterministic
Sovereign Cloud & EU GDPR security engineering controls across Terraform/HCL,
Kubernetes YAML, JSON data-flow/RoPA manifests, and HSM/KMS policies.

Part of Book177_EN: Sovereign Cloud, GDPR & HIPAA Security Engineering.
Ecosystem alignment: LS-97 (SovereignCloudGDPRGuard Pro) and starter CLI tool_197.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Iterable, Sequence

SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}

SEVERITY_TO_SARIF_LEVEL: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

SEVERITY_TO_PENALTY: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 12,
    "MEDIUM": 5,
    "LOW": 2,
}

SEVERITY_TO_SCORE: dict[str, str] = {
    "CRITICAL": "9.5",
    "HIGH": "8.0",
    "MEDIUM": "5.5",
    "LOW": "3.0",
}

APPROVED_EEA_CH_REGIONS: frozenset[str] = frozenset(
    {
        # AWS EU / Switzerland / European Sovereign Cloud
        "eu-central-1",
        "eu-central-2",
        "eu-west-1",
        "eu-west-3",
        "eu-north-1",
        "eu-south-1",
        "eu-south-2",
        "eusc-de-east-1",
        # GCP Europe / Switzerland
        "europe-west1",
        "europe-west3",
        "europe-west4",
        "europe-west6",
        "europe-west8",
        "europe-west9",
        "europe-west10",
        "europe-west12",
        "europe-north1",
        "europe-central2",
        "europe-southwest1",
        # Azure Europe / Switzerland
        "westeurope",
        "northeurope",
        "germanywestcentral",
        "germanynorth",
        "francecentral",
        "francesouth",
        "swedencentral",
        "switzerlandnorth",
        "switzerlandwest",
        "italynorth",
        "polandcentral",
        "spaincentral",
        "norwayeast",
        "norwaywest",
        # Sovereign EU shorthand tags
        "eu-sovereign",
        "eea-only",
        "ch-sovereign",
    }
)

DISALLOWED_NON_EEA_REGION_PATTERNS: tuple[str, ...] = (
    r"\bus-(?:east|west|central|gov|iso|isob)-[a-z0-9-]+\b",
    r"\b(?:eastus|eastus2|westus|westus2|westus3|centralus|southcentralus|northcentralus)\b",
    r"\b(?:ap|ca|sa|me|af|cn|il)-(?:east|west|south|north|central|southeast|northeast)-[0-9]\b",
    r"\b(?:asia|australia|northamerica|southamerica)-(?:east|west|south|north|central|southeast|northeast)[0-9]\b",
    r"\bus-(?:central1|east1|east4|east5|south1|west1|west2|west3|west4)\b",
)


@dataclass(frozen=True)
class AuditRule:
    """Immutable metadata describing a single deterministic compliance rule."""

    rule_id: str
    title: str
    severity: str
    category: str
    regulation: str
    description: str
    remediation: str
    references: tuple[str, ...] = ()


@dataclass(frozen=True)
class AuditFinding:
    """Concrete deterministic finding produced by auditing a file or manifest."""

    rule_id: str
    title: str
    severity: str
    category: str
    regulation: str
    file_path: str
    line_number: int
    evidence: str
    remediation: str
    references: tuple[str, ...] = ()


SCGDPR_RULES: dict[str, AuditRule] = {
    "SCGDPR-001": AuditRule(
        rule_id="SCGDPR-001",
        title="Non-EEA/Swiss Data Residency Region Pinning Violation",
        severity="CRITICAL",
        category="data-residency",
        regulation="GDPR Art.44-49",
        description=(
            "Workload, storage bucket, database, or IaC provider specifies a non-EEA/non-Swiss "
            "cloud region without sovereign residency enforcement."
        ),
        remediation=(
            "Pin all sovereign cloud resources to approved EEA/Swiss regions "
            "(e.g., eu-central-1, eu-central-2, europe-west3, germanywestcentral, eusc-de-east-1)."
        ),
        references=("LS-97", "tool_197", "GDPR-Art.44"),
    ),
    "SCGDPR-002": AuditRule(
        rule_id="SCGDPR-002",
        title="Missing Schrems II SCC or Transfer Impact Assessment (TIA)",
        severity="CRITICAL",
        category="cross-border-transfer",
        regulation="GDPR Art.46 / Schrems II",
        description=(
            "Cross-border personal data transfer is declared without EU 2021/914 Standard "
            "Contractual Clauses (SCCs) and an approved Transfer Impact Assessment (TIA)."
        ),
        remediation=(
            "Execute EU 2021/914 SCCs, complete a documented Transfer Impact Assessment (TIA), "
            "and enforce supplementary cryptographic controls before permitting egress."
        ),
        references=("LS-97", "tool_197", "GDPR-Art.46"),
    ),
    "SCGDPR-003": AuditRule(
        rule_id="SCGDPR-003",
        title="GDPR Article 48 Non-EEA Government Subpoena Isolation Missing",
        severity="CRITICAL",
        category="sovereign-boundary",
        regulation="GDPR Art.48",
        description=(
            "Sovereign cloud configuration lacks Article 48 subpoena isolation controls "
            "(EU-operator boundary / CLOUD Act shield) or permits non-EEA law-enforcement bypass."
        ),
        remediation=(
            "Enable art48_subpoena_isolation, restrict control-plane operations to EU-domiciled "
            "legal entities, and require customer-held HSM keys for all decrypt operations."
        ),
        references=("LS-97", "tool_197", "GDPR-Art.48"),
    ),
    "SCGDPR-004": AuditRule(
        rule_id="SCGDPR-004",
        title="Cloud-Managed Key Used Instead of HYOK/BYOK Customer-Held HSM Key",
        severity="HIGH",
        category="cryptographic-sovereignty",
        regulation="GDPR Art.32 / EDPB 01/2020",
        description=(
            "Encryption key management relies on provider-managed keys instead of Hold-Your-Own-Key "
            "(HYOK / External Key Store) or customer-controlled HSM BYOK keys."
        ),
        remediation=(
            "Migrate to HYOK / External Key Store (XKS) or customer-held HSM BYOK keys so the "
            "cloud provider cannot independently unwrap sensitive datasets."
        ),
        references=("LS-97", "tool_197", "GDPR-Art.32"),
    ),
    "SCGDPR-005": AuditRule(
        rule_id="SCGDPR-005",
        title="HSM Assurance Below FIPS 140-3 Level 3/4 Hardware Boundary",
        severity="HIGH",
        category="cryptographic-sovereignty",
        regulation="GDPR Art.32 / eIDAS",
        description=(
            "Key protection hardware uses software-only KMS or FIPS Level 1/2 modules rather "
            "than tamper-responsive FIPS 140-3 Level 3 or Level 4 HSMs."
        ),
        remediation=(
            "Provision root and key-wrapping keys exclusively on FIPS 140-3 Level 3 or Level 4 "
            "dedicated sovereign HSM partitions."
        ),
        references=("LS-97", "tool_197", "FIPS-140-3"),
    ),
    "SCGDPR-006": AuditRule(
        rule_id="SCGDPR-006",
        title="Confidential Compute Hardware Attestation Missing (AMD SEV-SNP / Intel TDX)",
        severity="HIGH",
        category="confidential-compute",
        regulation="GDPR Art.32 / EDPB Use Case 6",
        description=(
            "Sovereign compute workloads lack hardware-enforced memory encryption and remote "
            "attestation (AMD SEV-SNP or Intel TDX), leaving data-in-use exposed to hypervisor operators."
        ),
        remediation=(
            "Deploy sensitive workloads on AMD SEV-SNP or Intel TDX confidential VMs/nodes and "
            "gate HSM key release on verified remote attestation quotes."
        ),
        references=("LS-97", "tool_197", "SEV-SNP", "Intel-TDX"),
    ),
    "SCGDPR-007": AuditRule(
        rule_id="SCGDPR-007",
        title="Legacy TLS Protocol or Non-Sovereign Cipher Suite Configured",
        severity="HIGH",
        category="transport-security",
        regulation="GDPR Art.32 / BSI TR-02102-2",
        description=(
            "Endpoint allows deprecated TLS versions (< TLS 1.3) or weak non-AEAD ciphers "
            "(RC4, 3DES, CBC, MD5, SHA1, NULL, EXPORT)."
        ),
        remediation=(
            "Enforce TLS 1.3 minimum with AEAD sovereign cipher suites "
            "(TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256)."
        ),
        references=("LS-97", "tool_197", "BSI-TR-02102-2"),
    ),
    "SCGDPR-008": AuditRule(
        rule_id="SCGDPR-008",
        title="GDPR Article 17 Per-Tenant Crypto-Shredding DEK Missing or SLA Exceeded",
        severity="HIGH",
        category="data-subject-rights",
        regulation="GDPR Art.17",
        description=(
            "Personal data storage shares Data Encryption Keys (DEKs) across tenants, disables "
            "crypto-shredding, or exceeds the 30-day statutory erasure SLA."
        ),
        remediation=(
            "Isolate per-tenant / per-subject DEKs under sovereign HSM KEKs and enforce automated "
            "crypto-shredding completion within <= 30 days."
        ),
        references=("LS-97", "tool_197", "GDPR-Art.17"),
    ),
    "SCGDPR-009": AuditRule(
        rule_id="SCGDPR-009",
        title="Unbounded Data Retention TTL or Policy Ceiling Violation",
        severity="MEDIUM",
        category="storage-limitation",
        regulation="GDPR Art.5(1)(e)",
        description=(
            "Personal data store configures infinite retention, disables automated purge, "
            "or exceeds the 2,555-day (7-year) sovereign retention ceiling."
        ),
        remediation=(
            "Configure finite lifecycle TTL policies with automated purge jobs aligned to "
            "documented RoPA statutory retention ceilings."
        ),
        references=("LS-97", "tool_197", "GDPR-Art.5"),
    ),
    "SCGDPR-010": AuditRule(
        rule_id="SCGDPR-010",
        title="GDPR Article 30 Record of Processing Activities (RoPA) Incomplete",
        severity="MEDIUM",
        category="governance-inventory",
        regulation="GDPR Art.30",
        description=(
            "RoPA inventory manifest omits mandatory Article 30 fields (controller contact, "
            "DPO email, lawful basis, data categories, or retention schedule)."
        ),
        remediation=(
            "Populate all mandatory GDPR Art.30 RoPA fields in version-controlled manifests "
            "and enforce completeness checks in CI/CD."
        ),
        references=("LS-97", "tool_197", "GDPR-Art.30"),
    ),
    "SCGDPR-011": AuditRule(
        rule_id="SCGDPR-011",
        title="GDPR Article 33 72-Hour Supervisory Authority Breach SLA Exceeded",
        severity="HIGH",
        category="incident-response",
        regulation="GDPR Art.33",
        description=(
            "Incident response configuration sets supervisory authority breach reporting above "
            "72 hours or disables automated Article 33 breach alerting."
        ),
        remediation=(
            "Configure automated breach triage workflows with a hard <= 72-hour notification "
            "SLA to the lead EU Supervisory Authority."
        ),
        references=("LS-97", "tool_197", "GDPR-Art.33"),
    ),
    "SCGDPR-012": AuditRule(
        rule_id="SCGDPR-012",
        title="Unredacted PII in Telemetry, Structured Logs, or Tracing Payloads",
        severity="HIGH",
        category="privacy-engineering",
        regulation="GDPR Art.5(1)(c) / Art.32",
        description=(
            "Logging or telemetry pipeline disables PII redaction, logs raw HTTP payloads, "
            "or emits sensitive personal identifiers (email, IBAN, passport, national ID) unmasked."
        ),
        remediation=(
            "Enable deterministic PII redaction middleware before log emission and block raw "
            "personal identifier fields from observability pipelines."
        ),
        references=("LS-97", "tool_197", "GDPR-Art.25"),
    ),
    "SCGDPR-013": AuditRule(
        rule_id="SCGDPR-013",
        title="Unrestricted Sovereign VPC Egress (Missing Sovereign Allowlist)",
        severity="HIGH",
        category="network-sovereignty",
        regulation="GDPR Art.32 / Art.44",
        description=(
            "Network policy or security group allows unrestricted outbound egress (ALLOW_ANY, "
            "wildcard allowlist, or unfiltered 0.0.0.0/0), risking silent cross-border data exfiltration."
        ),
        remediation=(
            "Enforce default-deny egress with explicit sovereign destination allowlists "
            "routed through inspected EEA egress gateways."
        ),
        references=("LS-97", "tool_197", "GDPR-Art.44"),
    ),
    "SCGDPR-014": AuditRule(
        rule_id="SCGDPR-014",
        title="Unapproved Subprocessor or Missing GDPR Article 28 DPA",
        severity="HIGH",
        category="vendor-governance",
        regulation="GDPR Art.28",
        description=(
            "External data processor is referenced without registry approval or an active, "
            "executed GDPR Article 28 Data Processing Agreement (DPA)."
        ),
        remediation=(
            "Register all subprocessors, execute GDPR Art.28 DPAs, and gate deployments on "
            "approved subprocessor allowlists."
        ),
        references=("LS-97", "tool_197", "GDPR-Art.28"),
    ),
    "SCGDPR-015": AuditRule(
        rule_id="SCGDPR-015",
        title="Missing or Outdated GDPR Article 35 DPIA for High-Risk Processing",
        severity="MEDIUM",
        category="risk-assessment",
        regulation="GDPR Art.35",
        description=(
            "High-risk processing (automated profiling, biometric/special-category data, or "
            "large-scale monitoring) lacks a completed, approved Data Protection Impact Assessment."
        ),
        remediation=(
            "Complete and obtain DPO sign-off on a GDPR Art.35 DPIA prior to production deployment."
        ),
        references=("LS-97", "tool_197", "GDPR-Art.35"),
    ),
    "SCGDPR-016": AuditRule(
        rule_id="SCGDPR-016",
        title="GDPR Article 7 Consent Granularity or Opt-In Violation",
        severity="MEDIUM",
        category="consent-management",
        regulation="GDPR Art.7",
        description=(
            "Consent configuration uses pre-checked opt-ins, bundled non-granular consent, "
            "opt-out-only defaults, or lacks an accessible consent withdrawal path."
        ),
        remediation=(
            "Enforce unbundled, opt-in-by-default granular consent records with one-action "
            "withdrawal parity."
        ),
        references=("LS-97", "tool_197", "GDPR-Art.7"),
    ),
    "SCGDPR-017": AuditRule(
        rule_id="SCGDPR-017",
        title="Cloud Operator / Support Plane Unconstrained Access to Sovereign Plane",
        severity="HIGH",
        category="sovereign-boundary",
        regulation="GDPR Art.32 / EUCS High",
        description=(
            "Cloud support or operator plane retains standing access to keys or tenant workloads "
            "without customer-approved just-in-time access transparency locks."
        ),
        remediation=(
            "Enable customer-approved Access Transparency / Lockbox controls and revoke all "
            "standing cloud-operator key or plane permissions."
        ),
        references=("LS-97", "tool_197", "EUCS-High"),
    ),
    "SCGDPR-018": AuditRule(
        rule_id="SCGDPR-018",
        title="GDPR Article 25 Data Minimization or Pseudonymization Disabled",
        severity="MEDIUM",
        category="privacy-by-design",
        regulation="GDPR Art.25",
        description=(
            "Application or pipeline disables pseudonymization, collects unrestricted fields, "
            "or disables privacy-by-default enforcement."
        ),
        remediation=(
            "Enable deterministic tokenization/pseudonymization at ingestion and strictly "
            "allowlist only purpose-bound personal data attributes."
        ),
        references=("LS-97", "tool_197", "GDPR-Art.25"),
    ),
    "SCGDPR-019": AuditRule(
        rule_id="SCGDPR-019",
        title="Unencrypted Backup or Non-EEA Cross-Region Backup Replication",
        severity="HIGH",
        category="resilience-residency",
        regulation="GDPR Art.32 / Art.44",
        description=(
            "Backup snapshot configuration disables encryption or replicates personal data "
            "backups to regions outside the EEA/Switzerland."
        ),
        remediation=(
            "Encrypt all backup snapshots with customer-held sovereign HSM keys and pin "
            "replication strictly to secondary EEA/Swiss sovereign regions."
        ),
        references=("LS-97", "tool_197", "GDPR-Art.32"),
    ),
    "SCGDPR-020": AuditRule(
        rule_id="SCGDPR-020",
        title="Missing Sovereign Data Classification or Compliance Owner Metadata",
        severity="LOW",
        category="governance-metadata",
        regulation="GDPR Art.5(2) Accountability",
        description=(
            "Resource or manifest lacks explicit GDPR data classification tier, accountable "
            "data owner metadata, or sovereign tier tagging."
        ),
        remediation=(
            "Attach mandatory gdpr_classification, sovereign_tier, and data_owner tags to "
            "all production cloud resources and schemas."
        ),
        references=("LS-97", "tool_197", "GDPR-Art.5"),
    ),
}


def sort_findings(findings: Iterable[AuditFinding]) -> list[AuditFinding]:
    """Deterministically sort findings by severity desc, file, line, then rule_id."""
    return sorted(
        findings,
        key=lambda f: (
            -SEVERITY_ORDER.get(f.severity, 0),
            f.file_path,
            f.line_number,
            f.rule_id,
            f.evidence,
        ),
    )


def _make_finding(
    rule_id: str,
    file_path: str,
    line_number: int,
    evidence: str,
) -> AuditFinding:
    rule = SCGDPR_RULES[rule_id]
    snippet = evidence.strip()
    if len(snippet) > 160:
        snippet = snippet[:157] + "..."
    return AuditFinding(
        rule_id=rule.rule_id,
        title=rule.title,
        severity=rule.severity,
        category=rule.category,
        regulation=rule.regulation,
        file_path=file_path,
        line_number=max(1, line_number),
        evidence=snippet,
        remediation=rule.remediation,
        references=rule.references,
    )


def _find_line(lines: Sequence[str], pattern: str) -> int:
    regex = re.compile(pattern, re.IGNORECASE)
    for idx, line in enumerate(lines, start=1):
        if regex.search(line):
            return idx
    return 1


def _is_comment_line(line: str) -> bool:
    stripped = line.strip()
    return not stripped or stripped.startswith("#") or stripped.startswith("//")


def _try_parse_json(content: str) -> object | None:
    stripped = content.lstrip()
    if not stripped.startswith(("{", "[")):
        return None
    try:
        return json.loads(content)
    except (json.JSONDecodeError, ValueError):
        return None


def _contains_non_eea_region(value: str) -> str | None:
    lowered = value.strip().lower()
    if not lowered or lowered in APPROVED_EEA_CH_REGIONS:
        return None
    for pat in DISALLOWED_NON_EEA_REGION_PATTERNS:
        m = re.search(pat, lowered)
        if m:
            return m.group(0)
    return None


def _audit_structured_json(
    data: object,
    content: str,
    lines: Sequence[str],
    file_path: str,
) -> list[AuditFinding]:
    """Evaluate structured JSON manifests for RoPA, sovereign cloud, and data flow controls."""
    findings: list[AuditFinding] = []
    if not isinstance(data, dict):
        return findings

    # SCGDPR-010: RoPA completeness when 'ropa' block or manifest type is present
    ropa = data.get("ropa")
    if isinstance(ropa, dict):
        required = (
            "controller_contact",
            "dpo_email",
            "lawful_basis",
            "data_categories",
            "retention_schedule",
        )
        missing = [
            key
            for key in required
            if not ropa.get(key)
            or (isinstance(ropa.get(key), str) and ropa[key].strip().lower() in {"", "none", "tbd", "unknown"})
        ]
        if missing:
            line = _find_line(lines, r'"ropa"')
            findings.append(
                _make_finding(
                    "SCGDPR-010",
                    file_path,
                    line,
                    f"Incomplete Art.30 RoPA fields: {', '.join(missing)}",
                )
            )

    # SCGDPR-002: Cross-border transfer object lacking SCC/TIA
    if data.get("cross_border_transfer") is True:
        scc = str(data.get("scc_version", "")).strip().lower()
        tia = str(data.get("tia_status", "")).strip().lower()
        if scc in {"", "none", "missing", "false"} or tia not in {"approved", "passed", "verified"}:
            line = _find_line(lines, r'"cross_border_transfer"')
            findings.append(
                _make_finding(
                    "SCGDPR-002",
                    file_path,
                    line,
                    f"cross_border_transfer=true with scc_version={scc!r}, tia_status={tia!r}",
                )
            )

    # SCGDPR-015: High-risk processing without approved DPIA
    high_risk = any(
        data.get(k) is True
        for k in ("high_risk_processing", "automated_profiling", "biometric_data")
    )
    if high_risk:
        dpia_status = str(data.get("dpia_status", "")).strip().lower()
        dpia_completed = data.get("dpia_completed")
        if dpia_completed is False or dpia_status not in {"approved", "completed", "signed_off"}:
            line = _find_line(lines, r'"(?:high_risk_processing|automated_profiling|biometric_data|dpia_)"')
            findings.append(
                _make_finding(
                    "SCGDPR-015",
                    file_path,
                    line,
                    f"High-risk GDPR processing without approved DPIA (status={dpia_status!r})",
                )
            )

    # SCGDPR-014: Subprocessors array validation
    subprocessors = data.get("subprocessors")
    if isinstance(subprocessors, list):
        for sp in subprocessors:
            if isinstance(sp, dict):
                approved = sp.get("approved", True)
                dpa_signed = sp.get("dpa_signed", True)
                dpa_status = str(sp.get("art28_dpa_status", "active")).strip().lower()
                if approved is False or dpa_signed is False or dpa_status in {"missing", "pending", "expired", "unsigned"}:
                    name = sp.get("name", "unnamed-subprocessor")
                    line = _find_line(lines, re.escape(str(name)))
                    findings.append(
                        _make_finding(
                            "SCGDPR-014",
                            file_path,
                            line,
                            f"Subprocessor {name!r} lacks approval or active Art.28 DPA",
                        )
                    )

    return findings


def audit_sovereign_gdpr_content(content: str, file_path: str = "<memory>") -> list[AuditFinding]:
    """Audit raw configuration text against SCGDPR-001 through SCGDPR-020."""
    findings: list[AuditFinding] = []
    seen: set[tuple[str, int]] = set()
    lines = content.splitlines()

    def emit(rule_id: str, line_no: int, evidence: str) -> None:
        key = (rule_id, line_no)
        if key not in seen:
            seen.add(key)
            findings.append(_make_finding(rule_id, file_path, line_no, evidence))

    # Structured JSON checks first
    parsed = _try_parse_json(content)
    if parsed is not None:
        for f in _audit_structured_json(parsed, content, lines, file_path):
            emit(f.rule_id, f.line_number, f.evidence)

    # Multi-line context flags for non-JSON YAML/HCL files
    has_cross_border = bool(
        re.search(r'\b(?:cross_border_transfer|international_transfer)["\']?\s*[:=]\s*true\b', content, re.IGNORECASE)
    )
    has_valid_scc = bool(
        re.search(r'\bscc_version["\']?\s*[:=]\s*["\']?(?:2021/914|eu-2021-914|scc-2021)["\']?', content, re.IGNORECASE)
    )
    has_valid_tia = bool(
        re.search(r'\b(?:tia_status|transfer_impact_assessment)["\']?\s*[:=]\s*["\']?(?:approved|passed|verified)["\']?', content, re.IGNORECASE)
    )
    if has_cross_border and (not has_valid_scc or not has_valid_tia) and parsed is None:
        emit(
            "SCGDPR-002",
            _find_line(lines, r'cross_border_transfer|international_transfer'),
            "cross_border_transfer enabled without valid EU 2021/914 SCC and approved TIA",
        )

    has_high_risk = bool(
        re.search(r'\b(?:high_risk_processing|automated_profiling|biometric_data)["\']?\s*[:=]\s*true\b', content, re.IGNORECASE)
    )
    has_approved_dpia = bool(
        re.search(r'\bdpia_status["\']?\s*[:=]\s*["\']?(?:approved|completed|signed_off)["\']?', content, re.IGNORECASE)
        or re.search(r'\bdpia_completed["\']?\s*[:=]\s*true\b', content, re.IGNORECASE)
    )
    if has_high_risk and not has_approved_dpia and parsed is None:
        emit(
            "SCGDPR-015",
            _find_line(lines, r'high_risk_processing|automated_profiling|biometric_data'),
            "High-risk processing declared without approved GDPR Art.35 DPIA",
        )

    for idx, raw_line in enumerate(lines, start=1):
        if _is_comment_line(raw_line):
            continue
        line = raw_line.strip()

        # SCGDPR-001: Non-EEA/Swiss region pinning (excluding backup_replication_region handled by SCGDPR-019)
        if re.search(
            r'\b(?:region|aws_region|gcp_region|azure_location|location|data_residency_region|allowed_region)["\']?\s*[:=]',
            line,
            re.IGNORECASE,
        ) and not re.search(r'backup_replication_region|backup_region', line, re.IGNORECASE):
            bad_reg = _contains_non_eea_region(line)
            if bad_reg:
                emit("SCGDPR-001", idx, f"Non-EEA/Swiss region '{bad_reg}' in: {line}")

        # SCGDPR-002: Explicit missing SCC / failed TIA flags
        if re.search(
            r'\b(?:scc_enabled["\']?\s*[:=]\s*false|scc_version["\']?\s*[:=]\s*["\']?(?:none|missing|expired)["\']?|tia_status["\']?\s*[:=]\s*["\']?(?:missing|failed|pending|expired)["\']?)',
            line,
            re.IGNORECASE,
        ):
            emit("SCGDPR-002", idx, line)

        # SCGDPR-003: GDPR Art.48 non-EEA subpoena isolation missing
        if re.search(
            r'\b(?:art48_subpoena_isolation["\']?\s*[:=]\s*false|cloud_act_shield["\']?\s*[:=]\s*false|eu_operator_only["\']?\s*[:=]\s*false|non_eea_law_enforcement_access["\']?\s*[:=]\s*true|extradition_bypass["\']?\s*[:=]\s*true)',
            line,
            re.IGNORECASE,
        ):
            emit("SCGDPR-003", idx, line)

        # SCGDPR-004: Cloud-managed key instead of HYOK/BYOK HSM
        if re.search(
            r'\b(?:hyok_enabled["\']?\s*[:=]\s*false|customer_managed_key["\']?\s*[:=]\s*false|key_management["\']?\s*[:=]\s*["\']?(?:cloud_managed|provider_managed|aws_managed|google_managed|microsoft_managed)["\']?|kms_origin["\']?\s*[:=]\s*["\']?AWS_KMS["\']?|sse_algorithm["\']?\s*[:=]\s*["\']?AES256["\']?)',
            line,
            re.IGNORECASE,
        ):
            emit("SCGDPR-004", idx, line)

        # SCGDPR-005: HSM assurance below FIPS 140-3 Level 3/4
        if re.search(
            r'\b(?:hsm_backed["\']?\s*[:=]\s*false|protection_level["\']?\s*[:=]\s*["\']?SOFTWARE["\']?|fips_level["\']?\s*[:=]\s*["\']?[012]["\']?|fips_standard["\']?\s*[:=]\s*["\']?fips-140-2-level-[12]["\']?)',
            line,
            re.IGNORECASE,
        ):
            emit("SCGDPR-005", idx, line)

        # SCGDPR-006: Confidential compute attestation missing (AMD SEV-SNP / Intel TDX)
        if re.search(
            r'\b(?:confidential_compute["\']?\s*[:=]\s*false|attestation_required["\']?\s*[:=]\s*false|tee_type["\']?\s*[:=]\s*["\']?(?:none|disabled|standard)["\']?|memory_encryption["\']?\s*[:=]\s*["\']?none["\']?)',
            line,
            re.IGNORECASE,
        ):
            emit("SCGDPR-006", idx, line)

        # SCGDPR-007: Legacy TLS or weak non-sovereign cipher suites
        if re.search(
            r'\b(?:min_tls_version|tls_min_version|ssl_protocol)["\']?\s*[:=]\s*["\']?(?:TLSv?1\.0|TLSv?1\.1|TLSv?1\.2|1\.0|1\.1|1\.2|SSLv3)["\']?',
            line,
            re.IGNORECASE,
        ) or re.search(
            r'\b(?:TLS_RSA_WITH_3DES|TLS_ECDHE_RSA_WITH_AES_128_CBC|RC4|3DES|EXPORT|NULL_SHA|ELBSecurityPolicy-2016-08)\b',
            line,
            re.IGNORECASE,
        ):
            emit("SCGDPR-007", idx, line)

        # SCGDPR-008: GDPR Art.17 crypto-shredding DEK missing or SLA > 30 days
        if re.search(
            r'\b(?:crypto_shredding_enabled["\']?\s*[:=]\s*false|per_tenant_dek["\']?\s*[:=]\s*false|shared_tenant_dek["\']?\s*[:=]\s*true)',
            line,
            re.IGNORECASE,
        ):
            emit("SCGDPR-008", idx, line)
        erasure_match = re.search(r'\b(?:erasure_sla_days|art17_erasure_days)["\']?\s*[:=]\s*(\d+)\b', line, re.IGNORECASE)
        if erasure_match and int(erasure_match.group(1)) > 30:
            emit("SCGDPR-008", idx, f"Art.17 erasure SLA exceeds 30 days: {line}")

        # SCGDPR-009: Unbounded retention TTL or exceeds 2,555 days
        if re.search(
            r'\b(?:retention_policy["\']?\s*[:=]\s*["\']?(?:indefinite|unlimited|never_delete|forever)["\']?|auto_purge["\']?\s*[:=]\s*false)',
            line,
            re.IGNORECASE,
        ):
            emit("SCGDPR-009", idx, line)
        ret_match = re.search(r'\b(?:data_retention_days|pii_retention_days|retention_ttl_days)["\']?\s*[:=]\s*(\d+)\b', line, re.IGNORECASE)
        if ret_match:
            days = int(ret_match.group(1))
            if days == 0 or days > 2555:
                emit("SCGDPR-009", idx, f"Retention TTL violates policy bounds ({days}d): {line}")

        # SCGDPR-010: RoPA incomplete flags (YAML/HCL/flat)
        if re.search(
            r'\b(?:ropa_complete["\']?\s*[:=]\s*false|lawful_basis["\']?\s*[:=]\s*["\']?(?:none|missing|unknown|tbd)["\']?|dpo_email["\']?\s*[:=]\s*["\']?(?:none|missing|)["\']?\s*(?:,|$))',
            line,
            re.IGNORECASE,
        ):
            emit("SCGDPR-010", idx, line)

        # SCGDPR-011: Art.33 72-hour breach notification SLA
        if re.search(r'\bart33_alerting_enabled["\']?\s*[:=]\s*false\b', line, re.IGNORECASE):
            emit("SCGDPR-011", idx, line)
        breach_hr = re.search(
            r'\b(?:breach_notification_hours|supervisory_authority_sla_hours|gdpr_breach_sla_hours)["\']?\s*[:=]\s*(\d+)\b',
            line,
            re.IGNORECASE,
        )
        if breach_hr and int(breach_hr.group(1)) > 72:
            emit("SCGDPR-011", idx, f"GDPR Art.33 breach SLA > 72h: {line}")

        # SCGDPR-012: PII in telemetry/logs
        if re.search(
            r'\b(?:log_pii_redaction["\']?\s*[:=]\s*false|redact_pii["\']?\s*[:=]\s*false|log_raw_payloads["\']?\s*[:=]\s*true|pii_masking["\']?\s*[:=]\s*false)',
            line,
            re.IGNORECASE,
        ) or re.search(
            r'\blog_fields["\']?\s*[:=].*\b(?:iban|passport_number|national_id|raw_email|full_name)\b',
            line,
            re.IGNORECASE,
        ):
            emit("SCGDPR-012", idx, line)

        # SCGDPR-013: Unrestricted sovereign VPC egress
        if re.search(
            r'\b(?:egress_policy["\']?\s*[:=]\s*["\']?ALLOW_ANY["\']?|nat_egress_unrestricted["\']?\s*[:=]\s*true|egress_allowlist["\']?\s*[:=]\s*\[\s*["\']\*["\']\s*\]|egress_cidr["\']?\s*[:=]\s*["\']?0\.0\.0\.0/0["\']?)',
            line,
            re.IGNORECASE,
        ):
            emit("SCGDPR-013", idx, line)

        # SCGDPR-014: Unapproved subprocessor / missing Art.28 DPA
        if re.search(
            r'\b(?:subprocessor_approved["\']?\s*[:=]\s*false|dpa_signed["\']?\s*[:=]\s*false|art28_dpa_status["\']?\s*[:=]\s*["\']?(?:missing|pending|expired|unsigned)["\']?)',
            line,
            re.IGNORECASE,
        ):
            emit("SCGDPR-014", idx, line)

        # SCGDPR-015: Missing/expired DPIA explicit flags
        if re.search(
            r'\b(?:dpia_completed["\']?\s*[:=]\s*false|dpia_status["\']?\s*[:=]\s*["\']?(?:missing|pending|expired|rejected)["\']?)',
            line,
            re.IGNORECASE,
        ):
            emit("SCGDPR-015", idx, line)

        # SCGDPR-016: Art.7 Consent granularity & opt-in violations
        if re.search(
            r'\b(?:pre_checked_consent["\']?\s*[:=]\s*true|bundled_consent["\']?\s*[:=]\s*true|consent_default["\']?\s*[:=]\s*true|opt_out_only["\']?\s*[:=]\s*true|withdrawal_mechanism["\']?\s*[:=]\s*false)',
            line,
            re.IGNORECASE,
        ):
            emit("SCGDPR-016", idx, line)

        # SCGDPR-017: Cloud provider operator / support plane access
        if re.search(
            r'\b(?:cloud_operator_key_access["\']?\s*[:=]\s*true|access_transparency_lock["\']?\s*[:=]\s*false|breakglass_operator_approval["\']?\s*[:=]\s*false|provider_support_access["\']?\s*[:=]\s*["\']?(?:unrestricted|always_on|standing)["\']?)',
            line,
            re.IGNORECASE,
        ):
            emit("SCGDPR-017", idx, line)

        # SCGDPR-018: Art.25 Data minimization / pseudonymization disabled
        if re.search(
            r'\b(?:pseudonymization_enabled["\']?\s*[:=]\s*false|data_minimization["\']?\s*[:=]\s*false|collect_all_fields["\']?\s*[:=]\s*true|privacy_by_default["\']?\s*[:=]\s*false)',
            line,
            re.IGNORECASE,
        ):
            emit("SCGDPR-018", idx, line)

        # SCGDPR-019: Unencrypted backup or non-EEA backup replication
        if re.search(
            r'\b(?:backup_encrypted["\']?\s*[:=]\s*false|cross_border_backup["\']?\s*[:=]\s*true)',
            line,
            re.IGNORECASE,
        ):
            emit("SCGDPR-019", idx, line)
        if re.search(r'\b(?:backup_replication_region|backup_region)["\']?\s*[:=]', line, re.IGNORECASE):
            bad_bkp = _contains_non_eea_region(line)
            if bad_bkp:
                emit("SCGDPR-019", idx, f"Non-EEA backup replication target '{bad_bkp}': {line}")

        # SCGDPR-020: Missing sovereign classification / compliance owner metadata
        if re.search(
            r'\b(?:gdpr_classification["\']?\s*[:=]\s*["\']?(?:unclassified|none|unknown)["\']?|metadata_tags_enforced["\']?\s*[:=]\s*false|data_owner["\']?\s*[:=]\s*["\']?(?:unknown|none|unassigned)["\']?|sovereign_tier["\']?\s*[:=]\s*["\']?(?:none|unset)["\']?)',
            line,
            re.IGNORECASE,
        ):
            emit("SCGDPR-020", idx, line)

    return sort_findings(findings)


def audit_sovereign_gdpr_file(path: str | Path) -> list[AuditFinding]:
    """Read a UTF-8 file and audit it against all 20 SCGDPR rules."""
    file_path = Path(path)
    content = file_path.read_text(encoding="utf-8", errors="replace")
    return audit_sovereign_gdpr_content(content, str(file_path))
