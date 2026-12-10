#!/usr/bin/env python3
"""HIPAA BAA & ePHI Technical Safeguards Static Auditor (HIPAA-001..HIPAA-020).

Zero-dependency Python 3.11+ static compliance auditor enforcing 20 deterministic
HIPAA Security Rule (45 CFR Part 164), Privacy Rule Safe Harbor, Breach Notification
Rule, and Business Associate Agreement (BAA) governance controls across EHR/FHIR R4
gateways, HL7 v2 configs, BAA registries, Terraform/HCL, IAM/KMS, and audit policies.

Part of Book177_EN: Sovereign Cloud, GDPR & HIPAA Security Engineering.
Ecosystem alignment: LS-98 (HIPAABAAHealthGuard Pro) and starter CLI tool_198.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Sequence

from sovereign_gdpr_auditor import (
    AuditFinding,
    AuditRule,
    sort_findings,
)

HIPAA_RULES: dict[str, AuditRule] = {
    "HIPAA-001": AuditRule(
        rule_id="HIPAA-001",
        title="Missing or Unexecuted Business Associate Agreement (BAA) on ePHI Processor",
        severity="CRITICAL",
        category="baa-governance",
        regulation="45 CFR 164.308(b)(1)",
        description=(
            "A cloud service, vendor, or subcontractor handling electronic Protected Health "
            "Information (ePHI) lacks an executed, active Business Associate Agreement (BAA)."
        ),
        remediation=(
            "Execute a HIPAA-compliant BAA covering all ePHI storage, transmission, and "
            "processing scopes prior to onboarding the service into production."
        ),
        references=("LS-98", "tool_198", "45-CFR-164.308(b)"),
    ),
    "HIPAA-002": AuditRule(
        rule_id="HIPAA-002",
        title="ePHI Leakage to Non-BAA AI/LLM or Unapproved Consumer SaaS Endpoint",
        severity="CRITICAL",
        category="ephi-exfiltration",
        regulation="45 CFR 164.502 / 164.308(b)",
        description=(
            "Clinical or ePHI pipeline transmits data to an external AI/LLM inference endpoint "
            "or consumer SaaS service lacking a HIPAA BAA and zero-data-retention guarantee."
        ),
        remediation=(
            "Block ePHI egress to non-BAA LLM/SaaS endpoints, enforce Safe Harbor de-identification "
            "before inference, or deploy inside a BAA-covered isolated VPC endpoint with ZDR."
        ),
        references=("LS-98", "tool_198", "45-CFR-164.502"),
    ),
    "HIPAA-003": AuditRule(
        rule_id="HIPAA-003",
        title="Missing AES-256-GCM Encryption at Rest or Disabled KMS Key Rotation for ePHI",
        severity="CRITICAL",
        category="encryption-at-rest",
        regulation="45 CFR 164.312(a)(2)(iv)",
        description=(
            "ePHI database, object bucket, volume, or FHIR store disables encryption at rest, "
            "uses weak legacy ciphers, or disables annual KMS key rotation."
        ),
        remediation=(
            "Enforce AES-256-GCM encryption at rest backed by FIPS 140-3 HSM/KMS keys with "
            "automated rotation <= 365 days."
        ),
        references=("LS-98", "tool_198", "45-CFR-164.312(a)(2)(iv)"),
    ),
    "HIPAA-004": AuditRule(
        rule_id="HIPAA-004",
        title="Missing TLS 1.3 or Mutual TLS (mTLS) for ePHI in Transit",
        severity="CRITICAL",
        category="transmission-security",
        regulation="45 CFR 164.312(e)(1)",
        description=(
            "FHIR R4, HL7 v2, or internal clinical microservice transmits ePHI over plaintext "
            "HTTP, legacy TLS (< 1.3), skips certificate validation, or disables mTLS."
        ),
        remediation=(
            "Enforce TLS 1.3 with verified certificate chains and strict mutual TLS (mTLS) "
            "for all east-west and north-south ePHI traffic."
        ),
        references=("LS-98", "tool_198", "45-CFR-164.312(e)(1)"),
    ),
    "HIPAA-005": AuditRule(
        rule_id="HIPAA-005",
        title="Violation of Minimum-Necessary RBAC Principle (Wildcard Clinical Access)",
        severity="HIGH",
        category="access-control",
        regulation="45 CFR 164.502(b) / 164.312(a)(1)",
        description=(
            "Role or SMART-on-FHIR policy grants wildcard clinical scopes (system/*.*, */*.*) "
            "or unrestricted ePHI access, violating HIPAA's Minimum Necessary standard."
        ),
        remediation=(
            "Scope RBAC and SMART-on-FHIR tokens to explicit resource types and clinical "
            "department boundaries (e.g., patient/Observation.read)."
        ),
        references=("LS-98", "tool_198", "45-CFR-164.502(b)"),
    ),
    "HIPAA-006": AuditRule(
        rule_id="HIPAA-006",
        title="Missing Phishing-Resistant MFA (FIDO2/WebAuthn) for ePHI Access",
        severity="HIGH",
        category="authentication",
        regulation="45 CFR 164.312(d)",
        description=(
            "Workforce or clinician authentication policy disables MFA or permits weak "
            "SMS/email OTP factors vulnerable to real-time phishing against EHR portals."
        ),
        remediation=(
            "Mandate phishing-resistant FIDO2/WebAuthn hardware security keys or PIV/smartcard "
            "MFA for all ePHI workforce and administrative access."
        ),
        references=("LS-98", "tool_198", "45-CFR-164.312(d)"),
    ),
    "HIPAA-007": AuditRule(
        rule_id="HIPAA-007",
        title="Unscrubbed HIPAA Safe Harbor 18 Identifiers in FHIR R4 / HL7 v2 Payloads",
        severity="HIGH",
        category="deidentification",
        regulation="45 CFR 164.514(b)(2)",
        description=(
            "FHIR R4 or HL7 v2 export/analytics pipeline disables Safe Harbor de-identification "
            "or exposes raw HIPAA Safe Harbor identifiers (SSN, MRN, full DOB, PID patient name)."
        ),
        remediation=(
            "Run deterministic 18-identifier HIPAA Safe Harbor scrubbing (or Expert Determination) "
            "before exporting FHIR/HL7 datasets to analytics, ML, or non-clinical stores."
        ),
        references=("LS-98", "tool_198", "45-CFR-164.514(b)"),
    ),
    "HIPAA-008": AuditRule(
        rule_id="HIPAA-008",
        title="Sub-6-Year (2,190-Day) or Mutable Non-WORM Audit Log Retention",
        severity="HIGH",
        category="audit-controls",
        regulation="45 CFR 164.312(b) / 164.316(b)(2)",
        description=(
            "Audit log storage configures retention shorter than 6 years (2,190 days), disables "
            "audit logging, or omits immutable WORM (COMPLIANCE Object Lock) protection."
        ),
        remediation=(
            "Configure immutable WORM Object Lock in COMPLIANCE mode with a mandatory "
            "minimum retention period of 2,190 days (6 years) for all ePHI access logs."
        ),
        references=("LS-98", "tool_198", "45-CFR-164.316(b)(2)"),
    ),
    "HIPAA-009": AuditRule(
        rule_id="HIPAA-009",
        title="Break-Glass Emergency Access Lacking Real-Time Alerting or Post-Hoc Review",
        severity="HIGH",
        category="emergency-access",
        regulation="45 CFR 164.312(a)(2)(ii)",
        description=(
            "Emergency Break-Glass access lacks real-time SOC/Privacy alerting, exceeds a "
            "60-minute elevation TTL, or omits mandatory post-event audit review."
        ),
        remediation=(
            "Cap Break-Glass sessions at <= 60 minutes, require clinical reason codes, emit "
            "real-time SIEM alerts, and enforce 24-hour Privacy Officer review."
        ),
        references=("LS-98", "tool_198", "45-CFR-164.312(a)(2)(ii)"),
    ),
    "HIPAA-010": AuditRule(
        rule_id="HIPAA-010",
        title="Automatic Session Idle Timeout Exceeds 15 Minutes",
        severity="MEDIUM",
        category="session-security",
        regulation="45 CFR 164.312(a)(2)(iii)",
        description=(
            "Clinical workstation, EHR web portal, or API token policy disables automatic "
            "logoff or sets session idle timeout beyond 15 minutes (900 seconds)."
        ),
        remediation=(
            "Enforce automatic session termination after <= 15 minutes (900 seconds) of "
            "inactivity across all clinical portals and workstations."
        ),
        references=("LS-98", "tool_198", "45-CFR-164.312(a)(2)(iii)"),
    ),
    "HIPAA-011": AuditRule(
        rule_id="HIPAA-011",
        title="Unencrypted ePHI Disaster Recovery Backups or Unverified Restore Testing",
        severity="MEDIUM",
        category="contingency-planning",
        regulation="45 CFR 164.308(a)(7)",
        description=(
            "Disaster recovery backup policy leaves ePHI snapshots unencrypted, omits periodic "
            "restore verification, or exceeds 90 days since the last verified restore drill."
        ),
        remediation=(
            "Encrypt all ePHI DR backups with immutable air-gapped vaulting and execute "
            "documented restore verification drills at least every 90 days."
        ),
        references=("LS-98", "tool_198", "45-CFR-164.308(a)(7)"),
    ),
    "HIPAA-012": AuditRule(
        rule_id="HIPAA-012",
        title="HIPAA Breach Notification SLA Exceeds 60 Days (45 CFR 164.404/408)",
        severity="HIGH",
        category="breach-notification",
        regulation="45 CFR 164.404 / 164.408",
        description=(
            "Breach response policy configures notification timelines beyond the statutory "
            "60-day HIPAA ceiling or disables HHS OCR breach notification workflows."
        ),
        remediation=(
            "Enforce a <= 60-day Breach Notification SLA with automated 4-factor risk "
            "assessment tracking and HHS OCR / affected-individual reporting hooks."
        ),
        references=("LS-98", "tool_198", "45-CFR-164.404"),
    ),
    "HIPAA-013": AuditRule(
        rule_id="HIPAA-013",
        title="Stale or Missing Workforce HIPAA Security Awareness Training",
        severity="MEDIUM",
        category="administrative-safeguards",
        regulation="45 CFR 164.308(a)(5)",
        description=(
            "Workforce security compliance manifest shows missing HIPAA security awareness "
            "training or training cadence exceeding 365 days."
        ),
        remediation=(
            "Enforce mandatory annual (<= 365 days) HIPAA Security & Privacy awareness "
            "training and gate production ePHI access on verified completion."
        ),
        references=("LS-98", "tool_198", "45-CFR-164.308(a)(5)"),
    ),
    "HIPAA-014": AuditRule(
        rule_id="HIPAA-014",
        title="Shared Clinical Accounts or Missing Unique User Identification",
        severity="HIGH",
        category="access-control",
        regulation="45 CFR 164.312(a)(2)(i)",
        description=(
            "Configuration permits shared clinician logins, disables unique user ID "
            "attribution, or enables interactive login on non-human service accounts."
        ),
        remediation=(
            "Assign a cryptographically verifiable unique user ID to every workforce member "
            "and block shared or interactive service-account clinical logins."
        ),
        references=("LS-98", "tool_198", "45-CFR-164.312(a)(2)(i)"),
    ),
    "HIPAA-015": AuditRule(
        rule_id="HIPAA-015",
        title="Missing NIST SP 800-88 Media Sanitization & Endpoint Disposal Verification",
        severity="MEDIUM",
        category="physical-safeguards",
        regulation="45 CFR 164.310(d)(2)",
        description=(
            "Device and media disposal policy lacks verified NIST SP 800-88 Purge/Destroy "
            "sanitization controls or permits non-compliant quick formats."
        ),
        remediation=(
            "Require NIST SP 800-88 cryptographic erase or physical destruction certificates "
            "for all decommissioned ePHI storage volumes and clinical endpoints."
        ),
        references=("LS-98", "tool_198", "45-CFR-164.310(d)(2)"),
    ),
    "HIPAA-016": AuditRule(
        rule_id="HIPAA-016",
        title="Publicly Exposed or Unauthenticated FHIR R4 / HL7 v2 Clinical Endpoint",
        severity="CRITICAL",
        category="clinical-api-security",
        regulation="45 CFR 164.312(a)(1) / 164.312(d)",
        description=(
            "FHIR R4 server, HL7 v2 MLLP interface, or EHR API gateway allows public "
            "unauthenticated access or disables SMART-on-FHIR OAuth2/OIDC verification."
        ),
        remediation=(
            "Restrict FHIR/HL7 endpoints to private/authenticated ingress and enforce "
            "SMART-on-FHIR OAuth2 + mTLS client authentication on every route."
        ),
        references=("LS-98", "tool_198", "SMART-on-FHIR"),
    ),
    "HIPAA-017": AuditRule(
        rule_id="HIPAA-017",
        title="ePHI Integrity Verification & Cryptographic Tamper Controls Disabled",
        severity="HIGH",
        category="integrity-controls",
        regulation="45 CFR 164.312(c)(1)",
        description=(
            "ePHI repository or audit pipeline disables integrity checksums, FHIR Provenance "
            "signatures, or tamper-evident hash chaining."
        ),
        remediation=(
            "Enable SHA-256/SHA-384 integrity verification, signed FHIR Provenance resources, "
            "and cryptographic hash chaining across ePHI audit trails."
        ),
        references=("LS-98", "tool_198", "45-CFR-164.312(c)(1)"),
    ),
    "HIPAA-018": AuditRule(
        rule_id="HIPAA-018",
        title="Plaintext PHI/ePHI Exposed in Application Logs, Crash Dumps, or Traces",
        severity="HIGH",
        category="logging-hygiene",
        regulation="45 CFR 164.312(b) / 164.502",
        description=(
            "Application or gateway logging disables PHI scrubbing, allows ePHI in logs, "
            "dumps full request stacks, or logs clinical identifiers (diagnosis, MRN, patient_name)."
        ),
        remediation=(
            "Strip all ePHI fields prior to log serialization and replace patient identifiers "
            "with salted opaque correlation IDs."
        ),
        references=("LS-98", "tool_198", "45-CFR-164.312(b)"),
    ),
    "HIPAA-019": AuditRule(
        rule_id="HIPAA-019",
        title="Missing Annual HIPAA Security Risk Analysis (SRA) or Risk Management Plan",
        severity="MEDIUM",
        category="risk-management",
        regulation="45 CFR 164.308(a)(1)(ii)(A)",
        description=(
            "Governance configuration indicates an incomplete or overdue (> 365 days) HIPAA "
            "Security Risk Analysis (SRA) or inactive remediation risk management plan."
        ),
        remediation=(
            "Conduct a comprehensive enterprise HIPAA Security Risk Analysis annually and "
            "track all high/medium findings to closure in an active risk register."
        ),
        references=("LS-98", "tool_198", "45-CFR-164.308(a)(1)"),
    ),
    "HIPAA-020": AuditRule(
        rule_id="HIPAA-020",
        title="Missing HIPAA Privacy/Security Officer Designation or Policy Governance",
        severity="LOW",
        category="governance-documentation",
        regulation="45 CFR 164.308(a)(2) / 164.310(a)",
        description=(
            "HIPAA compliance manifest omits designated Security/Privacy Officer ownership, "
            "physical facility access logging, or up-to-date annual policy review attestation."
        ),
        remediation=(
            "Designate accountable HIPAA Security and Privacy Officers, maintain physical "
            "facility access logs, and review written HIPAA policies annually."
        ),
        references=("LS-98", "tool_198", "45-CFR-164.308(a)(2)"),
    ),
}


def _make_finding(
    rule_id: str,
    file_path: str,
    line_number: int,
    evidence: str,
) -> AuditFinding:
    rule = HIPAA_RULES[rule_id]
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


def _audit_structured_json(
    data: object,
    lines: Sequence[str],
    file_path: str,
) -> list[AuditFinding]:
    """Audit structured JSON BAA registries and FHIR R4 payloads."""
    findings: list[AuditFinding] = []
    if not isinstance(data, dict):
        return findings

    # HIPAA-001: BAA registry list
    vendors = data.get("business_associates") or data.get("ephi_processors")
    if isinstance(vendors, list):
        for vendor in vendors:
            if isinstance(vendor, dict):
                handles_ephi = vendor.get("handles_ephi", True)
                baa_executed = vendor.get("baa_executed", True)
                baa_status = str(vendor.get("baa_status", "active")).strip().lower()
                if handles_ephi and (baa_executed is False or baa_status in {"missing", "pending", "expired", "unsigned"}):
                    name = vendor.get("name", "unnamed-ba")
                    line = _find_line(lines, re.escape(str(name)))
                    findings.append(
                        _make_finding(
                            "HIPAA-001",
                            file_path,
                            line,
                            f"ePHI Business Associate {name!r} lacks executed active BAA (status={baa_status!r})",
                        )
                    )

    # HIPAA-007: FHIR R4 Patient/Bundle payload marked deidentified/export but retaining Safe Harbor identifiers
    resource_type = str(data.get("resourceType", "")).strip()
    is_deid_context = bool(
        data.get("deidentified") is True
        or str(data.get("export_tier", "")).lower() in {"analytics", "research", "deidentified", "ml"}
    )
    if resource_type in {"Patient", "Bundle"} and is_deid_context:
        raw_text = json.dumps(data)
        if (
            data.get("birthDate") and re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(data.get("birthDate")))
            or data.get("name")
            or data.get("telecom")
            or re.search(r"\b\d{3}-\d{2}-\d{4}\b", raw_text)
        ):
            line = _find_line(lines, r'"(?:birthDate|name|telecom|resourceType)"')
            findings.append(
                _make_finding(
                    "HIPAA-007",
                    file_path,
                    line,
                    f"FHIR {resource_type} marked deidentified/analytics still contains Safe Harbor identifiers",
                )
            )

    return findings


def audit_hipaa_baa_content(content: str, file_path: str = "<memory>") -> list[AuditFinding]:
    """Audit raw configuration/manifest text against HIPAA-001 through HIPAA-020."""
    findings: list[AuditFinding] = []
    seen: set[tuple[str, int]] = set()
    lines = content.splitlines()

    def emit(rule_id: str, line_no: int, evidence: str) -> None:
        key = (rule_id, line_no)
        if key not in seen:
            seen.add(key)
            findings.append(_make_finding(rule_id, file_path, line_no, evidence))

    parsed = _try_parse_json(content)
    if parsed is not None:
        for f in _audit_structured_json(parsed, lines, file_path):
            emit(f.rule_id, f.line_number, f.evidence)

    has_structured_ba_registry = isinstance(parsed, dict) and (
        isinstance(parsed.get("business_associates"), list)
        or isinstance(parsed.get("ephi_processors"), list)
    )

    for idx, raw_line in enumerate(lines, start=1):
        if _is_comment_line(raw_line):
            continue
        line = raw_line.strip()

        # HIPAA-001: Missing or unexecuted BAA on ePHI processor
        if not has_structured_ba_registry and re.search(
            r'\b(?:baa_executed["\']?\s*[:=]\s*false|baa_signed["\']?\s*[:=]\s*false|baa_status["\']?\s*[:=]\s*["\']?(?:missing|pending|expired|unsigned|none)["\']?)',
            line,
            re.IGNORECASE,
        ):
            emit("HIPAA-001", idx, line)

        # HIPAA-002: ePHI leakage to non-BAA AI/LLM or consumer SaaS
        if re.search(
            r'\b(?:ephi_to_external_llm["\']?\s*[:=]\s*true|llm_baa_covered["\']?\s*[:=]\s*false|ai_training_opt_out["\']?\s*[:=]\s*false|send_phi_to_saas["\']?\s*[:=]\s*true)',
            line,
            re.IGNORECASE,
        ) or (
            re.search(r'(?:ephi|phi|fhir|clinical)', content, re.IGNORECASE)
            and re.search(
                r'(?:consumer-ai\.example|public-llm|non-baa-ai|chatgpt-consumer|free-tier-llm)',
                line,
                re.IGNORECASE,
            )
        ):
            emit("HIPAA-002", idx, line)

        # HIPAA-003: Missing AES-256-GCM at rest or KMS rotation disabled
        if re.search(
            r'\b(?:ephi_encryption_at_rest["\']?\s*[:=]\s*false|storage_encrypted["\']?\s*[:=]\s*false|kms_key_rotation["\']?\s*[:=]\s*false|enable_key_rotation["\']?\s*[:=]\s*false|encryption_algorithm["\']?\s*[:=]\s*["\']?(?:none|plaintext|des|3des|aes-128-ecb|rc4)["\']?)',
            line,
            re.IGNORECASE,
        ):
            emit("HIPAA-003", idx, line)
        rot_match = re.search(r'\b(?:kms_rotation_days|key_rotation_period_days)["\']?\s*[:=]\s*(\d+)\b', line, re.IGNORECASE)
        if rot_match and int(rot_match.group(1)) > 365:
            emit("HIPAA-003", idx, f"KMS key rotation exceeds 365 days: {line}")

        # HIPAA-004: Missing TLS 1.3 or mTLS for ePHI in transit
        if re.search(
            r'\b(?:ephi_transit_tls["\']?\s*[:=]\s*false|mtls_enabled["\']?\s*[:=]\s*false|insecure_skip_verify["\']?\s*[:=]\s*true|ephi_min_tls["\']?\s*[:=]\s*["\']?(?:1\.0|1\.1|1\.2|TLSv1\.0|TLSv1\.1|TLSv1\.2)["\']?)',
            line,
            re.IGNORECASE,
        ) or re.search(r'http://[^\s"\']*(?:fhir|hl7|ephi|ehr|patient)', line, re.IGNORECASE):
            emit("HIPAA-004", idx, line)

        # HIPAA-005: Minimum-necessary RBAC violation (wildcard clinical access)
        if re.search(
            r'\b(?:minimum_necessary_rbac["\']?\s*[:=]\s*false|wildcard_ephi_access["\']?\s*[:=]\s*true|role["\']?\s*[:=]\s*["\']?ephi_admin_all["\']?)|(?:system/\*\.\*|\*/\*\.\*)|ephi_permissions["\']?\s*[:=]\s*\[\s*["\']\*["\']\s*\]',
            line,
            re.IGNORECASE,
        ):
            emit("HIPAA-005", idx, line)

        # HIPAA-006: Missing phishing-resistant MFA
        if re.search(
            r'\b(?:mfa_enabled["\']?\s*[:=]\s*false|phishing_resistant_mfa["\']?\s*[:=]\s*false|mfa_type["\']?\s*[:=]\s*["\']?(?:sms|email|none|voice)["\']?)',
            line,
            re.IGNORECASE,
        ):
            emit("HIPAA-006", idx, line)

        # HIPAA-007: Unscrubbed HIPAA Safe Harbor 18 identifiers in FHIR/HL7
        if re.search(
            r'\b(?:safe_harbor_scrubbing["\']?\s*[:=]\s*false|deidentification_mode["\']?\s*[:=]\s*["\']?none["\']?|allow_raw_ssn["\']?\s*[:=]\s*true)',
            line,
            re.IGNORECASE,
        ) or re.search(
            r'\b(?:patient_ssn|ssn)["\']?\s*[:=]\s*["\']?\d{3}-\d{2}-\d{4}["\']?',
            line,
            re.IGNORECASE,
        ) or (
            line.startswith("PID|")
            and bool(re.search(r'\b\d{3}-\d{2}-\d{4}\b', line))
        ):
            emit("HIPAA-007", idx, line)

        # HIPAA-008: Sub-6-year (2,190-day) or mutable non-WORM audit log retention
        if re.search(
            r'\b(?:audit_logging_enabled["\']?\s*[:=]\s*false|worm_immutable["\']?\s*[:=]\s*false|object_lock_mode["\']?\s*[:=]\s*["\']?(?:NONE|GOVERNANCE|DISABLED)["\']?)',
            line,
            re.IGNORECASE,
        ):
            emit("HIPAA-008", idx, line)
        aud_ret = re.search(r'\b(?:audit_retention_days|hipaa_audit_log_days|worm_retention_days)["\']?\s*[:=]\s*(\d+)\b', line, re.IGNORECASE)
        if aud_ret and int(aud_ret.group(1)) < 2190:
            emit("HIPAA-008", idx, f"HIPAA audit retention < 2,190 days (6 years): {line}")

        # HIPAA-009: Break-Glass emergency access lacking alerting/review/TTL
        if re.search(
            r'\b(?:break_glass_alerting["\']?\s*[:=]\s*false|emergency_access_audit["\']?\s*[:=]\s*false|break_glass_approval_review["\']?\s*[:=]\s*false)',
            line,
            re.IGNORECASE,
        ):
            emit("HIPAA-009", idx, line)
        bg_ttl = re.search(r'\bbreak_glass_ttl_minutes["\']?\s*[:=]\s*(\d+)\b', line, re.IGNORECASE)
        if bg_ttl and int(bg_ttl.group(1)) > 60:
            emit("HIPAA-009", idx, f"Break-Glass TTL exceeds 60 minutes: {line}")

        # HIPAA-010: Automatic session idle timeout > 15 minutes
        if re.search(r'\bautomatic_logoff["\']?\s*[:=]\s*false\b', line, re.IGNORECASE):
            emit("HIPAA-010", idx, line)
        idle_min = re.search(r'\bsession_idle_timeout_minutes["\']?\s*[:=]\s*(\d+)\b', line, re.IGNORECASE)
        if idle_min and int(idle_min.group(1)) > 15:
            emit("HIPAA-010", idx, f"Session idle timeout > 15 min: {line}")
        idle_sec = re.search(r'\bidle_timeout_seconds["\']?\s*[:=]\s*(\d+)\b', line, re.IGNORECASE)
        if idle_sec and int(idle_sec.group(1)) > 900:
            emit("HIPAA-010", idx, f"Session idle timeout > 900 sec: {line}")

        # HIPAA-011: Unencrypted DR backups or unverified restore tests
        if re.search(
            r'\b(?:dr_backup_encrypted["\']?\s*[:=]\s*false|dr_restore_tested["\']?\s*[:=]\s*false|contingency_plan_verified["\']?\s*[:=]\s*false)',
            line,
            re.IGNORECASE,
        ):
            emit("HIPAA-011", idx, line)
        dr_days = re.search(r'\blast_restore_test_days_ago["\']?\s*[:=]\s*(\d+)\b', line, re.IGNORECASE)
        if dr_days and int(dr_days.group(1)) > 90:
            emit("HIPAA-011", idx, f"DR restore verification stale (> 90d): {line}")

        # HIPAA-012: HIPAA Breach Notification SLA > 60 days
        if re.search(
            r'\b(?:hhs_ocr_notification_enabled["\']?\s*[:=]\s*false|breach_risk_assessment_workflow["\']?\s*[:=]\s*false)',
            line,
            re.IGNORECASE,
        ):
            emit("HIPAA-012", idx, line)
        br_days = re.search(r'\bhipaa_breach_sla_days["\']?\s*[:=]\s*(\d+)\b', line, re.IGNORECASE)
        if br_days and int(br_days.group(1)) > 60:
            emit("HIPAA-012", idx, f"HIPAA breach SLA exceeds 60 days: {line}")

        # HIPAA-013: Stale or missing workforce HIPAA training
        if re.search(r'\bworkforce_training_completed["\']?\s*[:=]\s*false\b', line, re.IGNORECASE):
            emit("HIPAA-013", idx, line)
        tr_days = re.search(
            r'\b(?:training_interval_days|last_hipaa_training_days_ago)["\']?\s*[:=]\s*(\d+)\b',
            line,
            re.IGNORECASE,
        )
        if tr_days and int(tr_days.group(1)) > 365:
            emit("HIPAA-013", idx, f"Workforce HIPAA training interval > 365d: {line}")

        # HIPAA-014: Shared accounts or missing unique user ID
        if re.search(
            r'\b(?:shared_account["\']?\s*[:=]\s*true|unique_user_id_enforced["\']?\s*[:=]\s*false|generic_clinician_login["\']?\s*[:=]\s*true|service_account_interactive_login["\']?\s*[:=]\s*true)',
            line,
            re.IGNORECASE,
        ):
            emit("HIPAA-014", idx, line)

        # HIPAA-015: Media disposal & endpoint sanitization
        if re.search(
            r'\b(?:media_disposal_verified["\']?\s*[:=]\s*false|endpoint_wipe_policy["\']?\s*[:=]\s*false|sanitization_standard["\']?\s*[:=]\s*["\']?(?:none|quick_format|unverified)["\']?)',
            line,
            re.IGNORECASE,
        ):
            emit("HIPAA-015", idx, line)

        # HIPAA-016: Publicly exposed / unauthenticated FHIR or HL7 endpoint
        if re.search(
            r'\b(?:fhir_public_access["\']?\s*[:=]\s*true|hl7_unauthenticated["\']?\s*[:=]\s*true|smart_on_fhir_auth["\']?\s*[:=]\s*false|fhir_auth_required["\']?\s*[:=]\s*false)',
            line,
            re.IGNORECASE,
        ):
            emit("HIPAA-016", idx, line)

        # HIPAA-017: ePHI integrity verification disabled
        if re.search(
            r'\b(?:ephi_integrity_check["\']?\s*[:=]\s*false|checksum_verification["\']?\s*[:=]\s*false|audit_hash_chain["\']?\s*[:=]\s*false|fhir_provenance_signed["\']?\s*[:=]\s*false)',
            line,
            re.IGNORECASE,
        ):
            emit("HIPAA-017", idx, line)

        # HIPAA-018: Plaintext PHI/ePHI in application logs or traces
        if re.search(
            r'\b(?:log_phi_scrubbing["\']?\s*[:=]\s*false|phi_in_logs_allowed["\']?\s*[:=]\s*true|include_stack_payloads["\']?\s*[:=]\s*true)',
            line,
            re.IGNORECASE,
        ) or re.search(
            r'\blog_clinical_fields["\']?\s*[:=].*\b(?:patient_name|diagnosis_code|icd10|medical_record_number)\b',
            line,
            re.IGNORECASE,
        ):
            emit("HIPAA-018", idx, line)

        # HIPAA-019: Missing annual HIPAA Security Risk Analysis (SRA)
        if re.search(
            r'\b(?:annual_sra_completed["\']?\s*[:=]\s*false|risk_management_plan_active["\']?\s*[:=]\s*false)',
            line,
            re.IGNORECASE,
        ):
            emit("HIPAA-019", idx, line)
        sra_days = re.search(r'\blast_sra_days_ago["\']?\s*[:=]\s*(\d+)\b', line, re.IGNORECASE)
        if sra_days and int(sra_days.group(1)) > 365:
            emit("HIPAA-019", idx, f"HIPAA Security Risk Analysis overdue (> 365d): {line}")

        # HIPAA-020: Privacy/Security Officer designation & policy governance
        if re.search(
            r'\b(?:privacy_officer_assigned["\']?\s*[:=]\s*false|security_officer_assigned["\']?\s*[:=]\s*false|facility_access_log["\']?\s*[:=]\s*false|policy_review_overdue["\']?\s*[:=]\s*true)',
            line,
            re.IGNORECASE,
        ):
            emit("HIPAA-020", idx, line)

    return sort_findings(findings)


def audit_hipaa_baa_file(path: str | Path) -> list[AuditFinding]:
    """Read a UTF-8 file and audit it against all 20 HIPAA rules."""
    file_path = Path(path)
    content = file_path.read_text(encoding="utf-8", errors="replace")
    return audit_hipaa_baa_content(content, str(file_path))
