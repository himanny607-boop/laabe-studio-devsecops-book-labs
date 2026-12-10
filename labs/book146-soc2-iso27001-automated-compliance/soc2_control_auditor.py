#!/usr/bin/env python3
"""SOC 2 Type II Trust Services Criteria (TSC) Automated Evidence Auditor.

Zero-dependency Python 3.11+ standard-library compliance engine evaluating
20 core SOC 2 Type II rules (SOC2-001 through SOC2-020) across Security (CC6-CC9),
Availability (A1), Confidentiality (C1), Processing Integrity (PI1), and Privacy (P1-P3).

Supports both JSON and a built-in zero-dependency YAML subset parser for evidence bundles.
"""

from __future__ import annotations

import dataclasses
import datetime
import json
import pathlib
import re
from typing import Any

RULE_CATALOG: dict[str, dict[str, str]] = {
    "SOC2-001": {
        "criterion": "CC6.1",
        "title": "Logical Access MFA and SSO Enforcement Coverage",
        "severity": "CRITICAL",
        "iso_mapping": "A.5.15,A.8.5",
        "remediation": "Enforce phishing-resistant MFA and centralized SSO across 100% of production, IdP, and cloud console accounts.",
    },
    "SOC2-002": {
        "criterion": "CC6.1",
        "title": "Privileged & Standing Administrative Access Hygiene",
        "severity": "HIGH",
        "iso_mapping": "A.5.18,A.8.2",
        "remediation": "Eliminate standing root/admin access; enforce Just-In-Time (JIT) elevation with <= 4-hour session TTL and break-glass alerts.",
    },
    "SOC2-003": {
        "criterion": "CC6.2",
        "title": "Terminated Personnel Access Revocation 24h SLA",
        "severity": "CRITICAL",
        "iso_mapping": "A.5.18,A.6.5",
        "remediation": "Automate HRIS-to-IdP deprovisioning webhooks so all tokens, SSH keys, and SSO sessions are revoked within 24 hours of termination.",
    },
    "SOC2-004": {
        "criterion": "CC6.3",
        "title": "Quarterly User Access Review (UAR) Freshness & Closure",
        "severity": "HIGH",
        "iso_mapping": "A.5.18",
        "remediation": "Complete quarterly least-privilege access recertification (<= 90 days) with documented manager sign-off and 100% revocation closure.",
    },
    "SOC2-005": {
        "criterion": "CC6.6",
        "title": "Encryption in Transit (TLS 1.2+ and Strong Ciphers)",
        "severity": "CRITICAL",
        "iso_mapping": "A.8.24",
        "remediation": "Disable TLS 1.0/1.1 and plaintext HTTP endpoints; enforce TLS 1.2+ with AEAD cipher suites and HSTS.",
    },
    "SOC2-006": {
        "criterion": "CC6.6",
        "title": "Encryption at Rest (AES-256 / KMS-Managed Storage)",
        "severity": "CRITICAL",
        "iso_mapping": "A.8.24",
        "remediation": "Enable AES-256 encryption at rest with KMS customer-managed keys across all databases, object stores, and block volumes.",
    },
    "SOC2-007": {
        "criterion": "CC6.7",
        "title": "Cryptographic Key, Secret & Certificate Rotation SLA",
        "severity": "HIGH",
        "iso_mapping": "A.8.24",
        "remediation": "Rotate KMS master keys annually (<= 365d), service credentials every <= 90 days, and automate TLS certificate renewal before expiry.",
    },
    "SOC2-008": {
        "criterion": "CC6.8",
        "title": "Endpoint EDR & Container Image Malware Scanning Coverage",
        "severity": "HIGH",
        "iso_mapping": "A.8.7",
        "remediation": "Maintain >= 98% active EDR agent coverage on endpoints and enforce pre-deployment malware/SBOM scanning on 100% of container images.",
    },
    "SOC2-009": {
        "criterion": "CC7.1",
        "title": "Vulnerability Scanning Cadence & Critical/High Remediation SLA",
        "severity": "CRITICAL",
        "iso_mapping": "A.8.8",
        "remediation": "Run authenticated vulnerability scans at least every 14 days and remediate Critical CVEs within 7 days and High CVEs within 30 days.",
    },
    "SOC2-010": {
        "criterion": "CC7.2",
        "title": "Centralized SIEM Alerting & 365-Day Audit Log Retention",
        "severity": "CRITICAL",
        "iso_mapping": "A.8.15,A.8.16",
        "remediation": "Stream security, IdP, and production telemetry to a centralized SIEM with >= 365 days immutable retention and active high-severity alerting.",
    },
    "SOC2-011": {
        "criterion": "CC7.3",
        "title": "Incident Response Tabletop Exercise & Postmortem Currency",
        "severity": "MEDIUM",
        "iso_mapping": "A.5.24,A.5.26",
        "remediation": "Execute at least one annual incident response tabletop drill (<= 365d) and close all Severity-1/2 incident postmortems with corrective actions.",
    },
    "SOC2-012": {
        "criterion": "CC7.4",
        "title": "Security Incident Containment & Breach Notification SLA",
        "severity": "HIGH",
        "iso_mapping": "A.5.25,A.5.26",
        "remediation": "Ensure 100% of security incidents are triaged within SLA and customer/regulatory breach notifications meet contractual 72-hour windows.",
    },
    "SOC2-013": {
        "criterion": "CC8.1",
        "title": "Change Management Dual Approval & CI Gate Enforcement",
        "severity": "CRITICAL",
        "iso_mapping": "A.8.32",
        "remediation": "Enforce branch protection prohibiting direct pushes and self-merged PRs; require independent peer review and passing automated CI gates.",
    },
    "SOC2-014": {
        "criterion": "CC8.1",
        "title": "Production Deployment Traceability & Rollback Verification",
        "severity": "HIGH",
        "iso_mapping": "A.8.32,A.8.25",
        "remediation": "Link 100% of production releases to change tickets, immutable build digests, approver identities, and verified rollback procedures.",
    },
    "SOC2-015": {
        "criterion": "CC9.1",
        "title": "Annual Enterprise Risk Assessment & Critical Risk Treatment",
        "severity": "MEDIUM",
        "iso_mapping": "Clause 6.1.2,A.5.1",
        "remediation": "Conduct formal risk assessments at least annually (<= 365d) and maintain executive risk treatment plans for all critical/high risks.",
    },
    "SOC2-016": {
        "criterion": "CC9.2",
        "title": "Critical Vendor & Subprocessor Security Review Currency",
        "severity": "HIGH",
        "iso_mapping": "A.5.19,A.5.21",
        "remediation": "Review SOC 2 Type II / ISO 27001 reports and executed DPAs for all critical vendors annually (<= 365d).",
    },
    "SOC2-017": {
        "criterion": "A1.2",
        "title": "Backup Restoration Drill Currency & RPO/RTO Compliance",
        "severity": "HIGH",
        "iso_mapping": "A.5.30,A.8.13",
        "remediation": "Perform automated backup restoration tests at least every 180 days and verify measured RPO/RTO strictly satisfy contractual targets.",
    },
    "SOC2-018": {
        "criterion": "C1.1/C1.2",
        "title": "Confidential Data Classification, Retention & Disposal Proof",
        "severity": "HIGH",
        "iso_mapping": "A.5.12,A.8.10",
        "remediation": "Classify 100% of confidential data stores and generate cryptographic disposal certificates whenever retention schedules expire.",
    },
    "SOC2-019": {
        "criterion": "PI1.4",
        "title": "Processing Integrity Reconciliation & Checksum Verification",
        "severity": "MEDIUM",
        "iso_mapping": "A.8.25,A.8.26",
        "remediation": "Enforce end-to-end checksum validation and automated batch/transaction reconciliation with zero unresolved integrity variances.",
    },
    "SOC2-020": {
        "criterion": "P1.1/P3.1",
        "title": "Privacy Notice Currency, Consent Ledger & DSAR 30-Day SLA",
        "severity": "MEDIUM",
        "iso_mapping": "A.5.34",
        "remediation": "Maintain a published privacy notice reviewed within 365 days, auditable consent logs, and fulfill 100% of DSAR requests within 30 days.",
    },
}

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 15,
    "HIGH": 10,
    "MEDIUM": 5,
    "LOW": 2,
}


@dataclasses.dataclass(frozen=True)
class ComplianceFinding:
    """Normalized finding emitted by SOC 2, ISO 27001, Evidence, or Cross-Standard rules."""

    rule_id: str
    framework: str
    control_id: str
    title: str
    severity: str
    message: str
    evidence_path: str
    remediation: str
    cross_mappings: tuple[str, ...] = ()
    metadata: dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "framework": self.framework,
            "control_id": self.control_id,
            "title": self.title,
            "severity": self.severity,
            "message": self.message,
            "evidence_path": self.evidence_path,
            "remediation": self.remediation,
            "cross_mappings": list(self.cross_mappings),
            "metadata": self.metadata,
        }


def parse_iso_datetime(value: str | None) -> datetime.datetime | None:
    """Parse an ISO-8601 date or timestamp string into a UTC-aware datetime."""
    if not value or not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.datetime.fromisoformat(raw)
    except ValueError:
        try:
            date_only = datetime.date.fromisoformat(raw[:10])
            parsed = datetime.datetime(
                date_only.year, date_only.month, date_only.day, tzinfo=datetime.timezone.utc
            )
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.astimezone(datetime.timezone.utc)


def days_since(value: str | None, reference_time: datetime.datetime) -> float | None:
    """Return elapsed days between an ISO-8601 timestamp and reference_time."""
    dt = parse_iso_datetime(value)
    if dt is None:
        return None
    return (reference_time - dt).total_seconds() / 86400.0


def _parse_yaml_scalar(token: str) -> Any:
    """Parse a scalar YAML value using stdlib only."""
    text = token.strip()
    if not text or text in ("null", "Null", "NULL", "~"):
        return None
    if text in ("true", "True", "TRUE"):
        return True
    if text in ("false", "False", "FALSE"):
        return False
    if (text.startswith('"') and text.endswith('"')) or (
        text.startswith("'") and text.endswith("'")
    ):
        return text[1:-1]
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(part) for part in inner.split(",")]
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if re.fullmatch(r"-?\d+\.\d+", text):
        return float(text)
    return text


def parse_simple_yaml(content: str) -> Any:
    """Zero-dependency parser for indentation-based YAML mappings, lists, and scalars."""
    stripped = content.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        return json.loads(content)

    raw_lines: list[tuple[int, str]] = []
    for line in content.splitlines():
        clean = line.split("#", 1)[0].rstrip()
        if not clean.strip():
            continue
        indent = len(clean) - len(clean.lstrip(" "))
        raw_lines.append((indent, clean.strip()))

    if not raw_lines:
        return {}

    def parse_block(index: int, min_indent: int) -> tuple[Any, int]:
        if index >= len(raw_lines):
            return {}, index
        indent, text = raw_lines[index]
        if text.startswith("- "):
            items: list[Any] = []
            while index < len(raw_lines):
                cur_indent, cur_text = raw_lines[index]
                if cur_indent < min_indent or not cur_text.startswith("- "):
                    break
                if cur_indent > min_indent:
                    break
                remainder = cur_text[2:].strip()
                if not remainder:
                    val, index = parse_block(index + 1, cur_indent + 2)
                    items.append(val)
                elif ":" in remainder and not remainder.startswith(('"', "'")):
                    key, val_part = remainder.split(":", 1)
                    obj: dict[str, Any] = {}
                    key = key.strip()
                    val_part = val_part.strip()
                    if val_part:
                        obj[key] = _parse_yaml_scalar(val_part)
                        index += 1
                    else:
                        nested, index = parse_block(index + 1, cur_indent + 2)
                        obj[key] = nested
                    while index < len(raw_lines) and raw_lines[index][0] > cur_indent:
                        sub_indent, sub_text = raw_lines[index]
                        if sub_text.startswith("- ") or ":" not in sub_text:
                            break
                        sk, sv = sub_text.split(":", 1)
                        sk = sk.strip()
                        sv = sv.strip()
                        if sv:
                            obj[sk] = _parse_yaml_scalar(sv)
                            index += 1
                        else:
                            nested_val, index = parse_block(index + 1, sub_indent + 2)
                            obj[sk] = nested_val
                    items.append(obj)
                else:
                    items.append(_parse_yaml_scalar(remainder))
                    index += 1
            return items, index

        mapping: dict[str, Any] = {}
        while index < len(raw_lines):
            cur_indent, cur_text = raw_lines[index]
            if cur_indent < min_indent or cur_text.startswith("- "):
                break
            if cur_indent > min_indent:
                break
            if ":" not in cur_text:
                index += 1
                continue
            key, val_part = cur_text.split(":", 1)
            key = key.strip().strip('"').strip("'")
            val_part = val_part.strip()
            if val_part:
                mapping[key] = _parse_yaml_scalar(val_part)
                index += 1
            else:
                if index + 1 < len(raw_lines) and raw_lines[index + 1][0] > cur_indent:
                    nested, index = parse_block(index + 1, raw_lines[index + 1][0])
                    mapping[key] = nested
                else:
                    mapping[key] = None
                    index += 1
        return mapping, index

    parsed, _ = parse_block(0, raw_lines[0][0])
    return parsed


def load_evidence_document(path: str | pathlib.Path) -> dict[str, Any]:
    """Load a JSON or YAML evidence bundle from disk."""
    file_path = pathlib.Path(path)
    raw = file_path.read_text(encoding="utf-8")
    if file_path.suffix.lower() == ".json":
        data = json.loads(raw)
    else:
        data = parse_simple_yaml(raw)
    if not isinstance(data, dict):
        raise ValueError(f"Evidence bundle {file_path} must deserialize to a mapping/object.")
    return data


class SOC2ControlAuditor:
    """Evaluates SOC 2 Type II evidence bundles against rules SOC2-001 through SOC2-020."""

    def __init__(self, reference_time: datetime.datetime | None = None) -> None:
        self.reference_time = reference_time or datetime.datetime.now(datetime.timezone.utc)

    def _emit(
        self,
        rule_id: str,
        message: str,
        evidence_path: str,
        metadata: dict[str, Any] | None = None,
    ) -> ComplianceFinding:
        spec = RULE_CATALOG[rule_id]
        mappings = tuple(m.strip() for m in spec["iso_mapping"].split(",") if m.strip())
        return ComplianceFinding(
            rule_id=rule_id,
            framework="SOC2",
            control_id=spec["criterion"],
            title=spec["title"],
            severity=spec["severity"],
            message=message,
            evidence_path=evidence_path,
            remediation=spec["remediation"],
            cross_mappings=mappings,
            metadata=metadata or {},
        )

    def audit(
        self, bundle: dict[str, Any], source_path: str = "soc2_evidence.json"
    ) -> list[ComplianceFinding]:
        """Run all 20 SOC 2 Type II control checks against a structured evidence bundle."""
        findings: list[ComplianceFinding] = []
        findings.extend(self._check_cc6_access_and_crypto(bundle, source_path))
        findings.extend(self._check_cc7_operations_and_incidents(bundle, source_path))
        findings.extend(self._check_cc8_cc9_change_and_risk(bundle, source_path))
        findings.extend(self._check_availability_confidentiality_pi_privacy(bundle, source_path))
        return findings

    def _check_cc6_access_and_crypto(
        self, bundle: dict[str, Any], source_path: str
    ) -> list[ComplianceFinding]:
        out: list[ComplianceFinding] = []
        access = bundle.get("logical_access", {}) or {}

        # SOC2-001: CC6.1 MFA & SSO coverage
        mfa_pct = float(access.get("mfa_coverage_pct", 0.0))
        sso_pct = float(access.get("sso_coverage_pct", 0.0))
        if mfa_pct < 100.0 or sso_pct < 100.0:
            out.append(
                self._emit(
                    "SOC2-001",
                    f"MFA coverage ({mfa_pct:.1f}%) or SSO coverage ({sso_pct:.1f}%) is below mandatory 100.0% baseline.",
                    source_path,
                    {"mfa_coverage_pct": mfa_pct, "sso_coverage_pct": sso_pct},
                )
            )

        # SOC2-002: CC6.1 Standing admin / root hygiene
        standing_admins = int(access.get("standing_admin_accounts", 0))
        root_mfa = bool(access.get("root_hardware_mfa", False))
        jit_ttl_hours = float(access.get("jit_max_session_hours", 999))
        if standing_admins > 0 or not root_mfa or jit_ttl_hours > 4.0:
            out.append(
                self._emit(
                    "SOC2-002",
                    (
                        f"Privileged access hygiene failed: standing_admin_accounts={standing_admins}, "
                        f"root_hardware_mfa={root_mfa}, jit_max_session_hours={jit_ttl_hours}."
                    ),
                    source_path,
                    {
                        "standing_admin_accounts": standing_admins,
                        "root_hardware_mfa": root_mfa,
                        "jit_max_session_hours": jit_ttl_hours,
                    },
                )
            )

        # SOC2-003: CC6.2 Terminated employee 24h revocation SLA
        offboarding = bundle.get("offboarding", {}) or {}
        terminated = offboarding.get("terminated_users", []) or []
        sla_breaches: list[str] = []
        for record in terminated:
            uid = str(record.get("user_id", "unknown"))
            hours = record.get("revocation_hours")
            active_sessions = int(record.get("active_sessions_remaining", 0))
            if hours is None or float(hours) > 24.0 or active_sessions > 0:
                sla_breaches.append(
                    f"{uid}(hours={hours}, active_sessions={active_sessions})"
                )
        if sla_breaches:
            out.append(
                self._emit(
                    "SOC2-003",
                    f"{len(sla_breaches)} offboarded account(s) exceeded 24h revocation SLA or kept active sessions: {', '.join(sla_breaches[:5])}.",
                    source_path,
                    {"breach_count": len(sla_breaches), "breaches": sla_breaches},
                )
            )

        # SOC2-004: CC6.3 Quarterly User Access Review (<= 90d)
        uar = bundle.get("access_reviews", {}) or {}
        uar_age = days_since(uar.get("last_completed_at"), self.reference_time)
        open_revocations = int(uar.get("open_revocations", 0))
        if uar_age is None or uar_age > 90.0 or open_revocations > 0:
            out.append(
                self._emit(
                    "SOC2-004",
                    f"Quarterly UAR non-compliant: age_days={uar_age}, open_revocations={open_revocations}.",
                    source_path,
                    {"age_days": uar_age, "open_revocations": open_revocations},
                )
            )

        # SOC2-005: CC6.6 Encryption in transit
        crypto = bundle.get("cryptography", {}) or {}
        min_tls = str(crypto.get("min_tls_version", "0.0"))
        plaintext_eps = int(crypto.get("plaintext_endpoints", 0))
        weak_ciphers = list(crypto.get("weak_ciphers_enabled", []) or [])
        if min_tls not in ("1.2", "1.3") or plaintext_eps > 0 or weak_ciphers:
            out.append(
                self._emit(
                    "SOC2-005",
                    (
                        f"Encryption in transit gap: min_tls={min_tls}, "
                        f"plaintext_endpoints={plaintext_eps}, weak_ciphers={weak_ciphers}."
                    ),
                    source_path,
                    {
                        "min_tls_version": min_tls,
                        "plaintext_endpoints": plaintext_eps,
                        "weak_ciphers_enabled": weak_ciphers,
                    },
                )
            )

        # SOC2-006: CC6.6 Encryption at rest
        unencrypted_stores = int(crypto.get("unencrypted_datastores", 0))
        at_rest_alg = str(crypto.get("at_rest_algorithm", "")).upper()
        if unencrypted_stores > 0 or "AES-256" not in at_rest_alg:
            out.append(
                self._emit(
                    "SOC2-006",
                    f"Encryption at rest gap: unencrypted_datastores={unencrypted_stores}, algorithm='{at_rest_alg}'.",
                    source_path,
                    {"unencrypted_datastores": unencrypted_stores, "at_rest_algorithm": at_rest_alg},
                )
            )

        # SOC2-007: CC6.7 Key & secret rotation SLA
        kms_age = float(crypto.get("max_kms_key_age_days", 9999))
        svc_key_age = float(crypto.get("max_service_key_age_days", 9999))
        expired_certs = int(crypto.get("expired_certificates", 0))
        if kms_age > 365.0 or svc_key_age > 90.0 or expired_certs > 0:
            out.append(
                self._emit(
                    "SOC2-007",
                    (
                        f"Key/certificate rotation SLA breached: max_kms_key_age_days={kms_age}, "
                        f"max_service_key_age_days={svc_key_age}, expired_certificates={expired_certs}."
                    ),
                    source_path,
                    {
                        "max_kms_key_age_days": kms_age,
                        "max_service_key_age_days": svc_key_age,
                        "expired_certificates": expired_certs,
                    },
                )
            )

        # SOC2-008: CC6.8 Endpoint EDR & container malware scanning
        malware = bundle.get("malware_defense", {}) or {}
        edr_pct = float(malware.get("edr_coverage_pct", 0.0))
        img_scan_pct = float(malware.get("container_image_scan_pct", 0.0))
        if edr_pct < 98.0 or img_scan_pct < 100.0:
            out.append(
                self._emit(
                    "SOC2-008",
                    f"Malware defense below threshold: edr_coverage_pct={edr_pct:.1f}% (<98%), container_image_scan_pct={img_scan_pct:.1f}% (<100%).",
                    source_path,
                    {"edr_coverage_pct": edr_pct, "container_image_scan_pct": img_scan_pct},
                )
            )

        return out

    def _check_cc7_operations_and_incidents(
        self, bundle: dict[str, Any], source_path: str
    ) -> list[ComplianceFinding]:
        out: list[ComplianceFinding] = []

        # SOC2-009: CC7.1 Vulnerability scanning SLA
        vuln = bundle.get("vulnerability_management", {}) or {}
        scan_age = days_since(vuln.get("last_scan_at"), self.reference_time)
        crit_overdue = int(vuln.get("critical_cves_overdue_7d", 0))
        high_overdue = int(vuln.get("high_cves_overdue_30d", 0))
        if scan_age is None or scan_age > 14.0 or crit_overdue > 0 or high_overdue > 0:
            out.append(
                self._emit(
                    "SOC2-009",
                    (
                        f"Vulnerability management SLA violation: scan_age_days={scan_age}, "
                        f"critical_overdue_7d={crit_overdue}, high_overdue_30d={high_overdue}."
                    ),
                    source_path,
                    {
                        "scan_age_days": scan_age,
                        "critical_cves_overdue_7d": crit_overdue,
                        "high_cves_overdue_30d": high_overdue,
                    },
                )
            )

        # SOC2-010: CC7.2 Centralized SIEM & >=365d log retention
        logging_cfg = bundle.get("logging_monitoring", {}) or {}
        siem_enabled = bool(logging_cfg.get("centralized_siem_enabled", False))
        retention_days = int(logging_cfg.get("log_retention_days", 0))
        alerts_active = bool(logging_cfg.get("security_alerting_active", False))
        if not siem_enabled or retention_days < 365 or not alerts_active:
            out.append(
                self._emit(
                    "SOC2-010",
                    (
                        f"SIEM/logging control failed: centralized_siem_enabled={siem_enabled}, "
                        f"log_retention_days={retention_days} (<365), security_alerting_active={alerts_active}."
                    ),
                    source_path,
                    {
                        "centralized_siem_enabled": siem_enabled,
                        "log_retention_days": retention_days,
                        "security_alerting_active": alerts_active,
                    },
                )
            )

        # SOC2-011: CC7.3 Incident response drill & postmortem closure
        ir = bundle.get("incident_response", {}) or {}
        drill_age = days_since(ir.get("last_tabletop_drill_at"), self.reference_time)
        open_postmortems = int(ir.get("open_high_severity_postmortems", 0))
        if drill_age is None or drill_age > 365.0 or open_postmortems > 0:
            out.append(
                self._emit(
                    "SOC2-011",
                    f"Incident response readiness gap: drill_age_days={drill_age}, open_high_severity_postmortems={open_postmortems}.",
                    source_path,
                    {"drill_age_days": drill_age, "open_high_severity_postmortems": open_postmortems},
                )
            )

        # SOC2-012: CC7.4 Containment & notification SLA
        missed_notifications = int(ir.get("missed_breach_notifications", 0))
        untriaged_incidents = int(ir.get("untriaged_incidents_over_sla", 0))
        if missed_notifications > 0 or untriaged_incidents > 0:
            out.append(
                self._emit(
                    "SOC2-012",
                    f"Incident response execution breach: missed_breach_notifications={missed_notifications}, untriaged_incidents_over_sla={untriaged_incidents}.",
                    source_path,
                    {
                        "missed_breach_notifications": missed_notifications,
                        "untriaged_incidents_over_sla": untriaged_incidents,
                    },
                )
            )

        return out

    def _check_cc8_cc9_change_and_risk(
        self, bundle: dict[str, Any], source_path: str
    ) -> list[ComplianceFinding]:
        out: list[ComplianceFinding] = []
        chg = bundle.get("change_management", {}) or {}

        # SOC2-013: CC8.1 Dual PR approval + CI gate enforcement
        self_approved = int(chg.get("self_approved_prs", 0))
        direct_pushes = int(chg.get("direct_pushes_to_main", 0))
        ci_bypassed = int(chg.get("ci_gate_bypassed_merges", 0))
        if self_approved > 0 or direct_pushes > 0 or ci_bypassed > 0:
            out.append(
                self._emit(
                    "SOC2-013",
                    (
                        f"Change segregation violated: self_approved_prs={self_approved}, "
                        f"direct_pushes_to_main={direct_pushes}, ci_gate_bypassed_merges={ci_bypassed}."
                    ),
                    source_path,
                    {
                        "self_approved_prs": self_approved,
                        "direct_pushes_to_main": direct_pushes,
                        "ci_gate_bypassed_merges": ci_bypassed,
                    },
                )
            )

        # SOC2-014: CC8.1 Production deployment traceability & rollback
        untracked_deploys = int(chg.get("untracked_prod_deployments", 0))
        rollback_tested = bool(chg.get("rollback_verified", False))
        if untracked_deploys > 0 or not rollback_tested:
            out.append(
                self._emit(
                    "SOC2-014",
                    f"Deployment traceability gap: untracked_prod_deployments={untracked_deploys}, rollback_verified={rollback_tested}.",
                    source_path,
                    {"untracked_prod_deployments": untracked_deploys, "rollback_verified": rollback_tested},
                )
            )

        # SOC2-015: CC9.1 Annual Risk Assessment
        risk = bundle.get("risk_management", {}) or {}
        ra_age = days_since(risk.get("last_risk_assessment_at"), self.reference_time)
        unmitigated_crit = int(risk.get("unmitigated_critical_risks", 0))
        if ra_age is None or ra_age > 365.0 or unmitigated_crit > 0:
            out.append(
                self._emit(
                    "SOC2-015",
                    f"Enterprise risk assessment overdue or incomplete: age_days={ra_age}, unmitigated_critical_risks={unmitigated_crit}.",
                    source_path,
                    {"age_days": ra_age, "unmitigated_critical_risks": unmitigated_crit},
                )
            )

        # SOC2-016: CC9.2 Vendor security review currency
        vendors = bundle.get("vendor_management", {}).get("critical_vendors", []) or []
        stale_vendors: list[str] = []
        for vendor in vendors:
            name = str(vendor.get("name", "unnamed-vendor"))
            v_age = days_since(vendor.get("last_reviewed_at"), self.reference_time)
            has_dpa = bool(vendor.get("dpa_signed", False))
            has_report = bool(vendor.get("attestation_on_file", False))
            if v_age is None or v_age > 365.0 or not has_dpa or not has_report:
                stale_vendors.append(name)
        if not vendors or stale_vendors:
            detail = (
                "No critical vendors registered in evidence bundle."
                if not vendors
                else f"Critical vendor security review gaps: {', '.join(stale_vendors[:5])}."
            )
            out.append(
                self._emit(
                    "SOC2-016",
                    detail,
                    source_path,
                    {"vendor_count": len(vendors), "non_compliant_vendors": stale_vendors},
                )
            )

        return out

    def _check_availability_confidentiality_pi_privacy(
        self, bundle: dict[str, Any], source_path: str
    ) -> list[ComplianceFinding]:
        out: list[ComplianceFinding] = []

        # SOC2-017: A1.2 Backup restore drill & RPO/RTO
        avail = bundle.get("availability", {}) or {}
        restore_age = days_since(avail.get("last_restore_test_at"), self.reference_time)
        rto_target = float(avail.get("rto_target_minutes", 60))
        rto_actual = float(avail.get("rto_measured_minutes", 9999))
        rpo_target = float(avail.get("rpo_target_minutes", 15))
        rpo_actual = float(avail.get("rpo_measured_minutes", 9999))
        if (
            restore_age is None
            or restore_age > 180.0
            or rto_actual > rto_target
            or rpo_actual > rpo_target
        ):
            out.append(
                self._emit(
                    "SOC2-017",
                    (
                        f"Backup/DR verification failed: restore_age_days={restore_age}, "
                        f"RTO={rto_actual}/{rto_target}m, RPO={rpo_actual}/{rpo_target}m."
                    ),
                    source_path,
                    {
                        "restore_age_days": restore_age,
                        "rto_measured_minutes": rto_actual,
                        "rto_target_minutes": rto_target,
                        "rpo_measured_minutes": rpo_actual,
                        "rpo_target_minutes": rpo_target,
                    },
                )
            )

        # SOC2-018: C1.1/C1.2 Confidential data classification & disposal certificates
        conf = bundle.get("confidentiality", {}) or {}
        classified_pct = float(conf.get("data_classification_coverage_pct", 0.0))
        missing_disposal = int(conf.get("expired_datasets_missing_disposal_proof", 0))
        if classified_pct < 100.0 or missing_disposal > 0:
            out.append(
                self._emit(
                    "SOC2-018",
                    f"Confidentiality control gap: classification_coverage={classified_pct:.1f}%, missing_disposal_proofs={missing_disposal}.",
                    source_path,
                    {
                        "data_classification_coverage_pct": classified_pct,
                        "expired_datasets_missing_disposal_proof": missing_disposal,
                    },
                )
            )

        # SOC2-019: PI1.4 Processing integrity checksum & reconciliation
        pi = bundle.get("processing_integrity", {}) or {}
        checksum_enabled = bool(pi.get("checksum_verification_enabled", False))
        variances = int(pi.get("unresolved_reconciliation_variances", 0))
        if not checksum_enabled or variances > 0:
            out.append(
                self._emit(
                    "SOC2-019",
                    f"Processing integrity failure: checksum_verification_enabled={checksum_enabled}, unresolved_variances={variances}.",
                    source_path,
                    {
                        "checksum_verification_enabled": checksum_enabled,
                        "unresolved_reconciliation_variances": variances,
                    },
                )
            )

        # SOC2-020: P1.1/P3.1 Privacy notice, consent ledger & DSAR 30d SLA
        priv = bundle.get("privacy", {}) or {}
        notice_age = days_since(priv.get("privacy_notice_reviewed_at"), self.reference_time)
        consent_logged = bool(priv.get("consent_ledger_active", False))
        dsar_overdue = int(priv.get("dsar_requests_overdue_30d", 0))
        if notice_age is None or notice_age > 365.0 or not consent_logged or dsar_overdue > 0:
            out.append(
                self._emit(
                    "SOC2-020",
                    (
                        f"Privacy governance gap: notice_age_days={notice_age}, "
                        f"consent_ledger_active={consent_logged}, dsar_overdue_30d={dsar_overdue}."
                    ),
                    source_path,
                    {
                        "notice_age_days": notice_age,
                        "consent_ledger_active": consent_logged,
                        "dsar_requests_overdue_30d": dsar_overdue,
                    },
                )
            )

        return out

    def audit_file(self, path: str | pathlib.Path) -> list[ComplianceFinding]:
        bundle = load_evidence_document(path)
        return self.audit(bundle, source_path=str(path))
