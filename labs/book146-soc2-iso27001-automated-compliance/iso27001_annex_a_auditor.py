#!/usr/bin/env python3
"""ISO/IEC 27001:2022 Statement of Applicability (SoA) & Annex A Evidence Auditor.

Zero-dependency Python 3.11+ compliance verification engine evaluating 20 rules
(ISO27K-001 through ISO27K-020) across the four ISO/IEC 27001:2022 Annex A themes
(A.5 Organizational, A.6 People, A.7 Physical, A.8 Technological) and Clauses 6/9/10.
"""

from __future__ import annotations

import datetime
import pathlib
from typing import Any

from soc2_control_auditor import (
    ComplianceFinding,
    days_since,
    load_evidence_document,
)

# ISO/IEC 27001:2022 exact Annex A control counts per theme (total = 93 controls).
ANNEX_A_THEME_COUNTS: dict[str, int] = {
    "A.5": 37,
    "A.6": 8,
    "A.7": 14,
    "A.8": 34,
}
ANNEX_A_TOTAL_CONTROLS = sum(ANNEX_A_THEME_COUNTS.values())  # 93

FORBIDDEN_CRYPTO_ALGORITHMS = {
    "MD5",
    "SHA-1",
    "SHA1",
    "RC4",
    "DES",
    "3DES",
    "RSA-1024",
    "TLS1.0",
    "TLS1.1",
    "ECB",
}

ISO27K_RULE_CATALOG: dict[str, dict[str, str]] = {
    "ISO27K-001": {
        "control": "Clause 6.1.3 / SoA",
        "title": "Statement of Applicability (SoA) 93-Control Completeness & Exclusion Justification",
        "severity": "CRITICAL",
        "soc2_mapping": "CC3.2,CC9.1",
        "remediation": "Ensure the SoA explicitly accounts for all 93 ISO/IEC 27001:2022 Annex A controls (A.5:37, A.6:8, A.7:14, A.8:34) with non-empty justification for every exclusion.",
    },
    "ISO27K-002": {
        "control": "A.5.1",
        "title": "Information Security Policy Annual Management Approval",
        "severity": "HIGH",
        "soc2_mapping": "CC1.1,CC2.2",
        "remediation": "Obtain annual executive sign-off on the Information Security Policy (<= 365 days) and publish versioned acknowledgment records.",
    },
    "ISO27K-003": {
        "control": "A.5.7",
        "title": "Threat Intelligence Ingestion & Actionable Triage Cadence",
        "severity": "MEDIUM",
        "soc2_mapping": "CC7.1,CC7.2",
        "remediation": "Ingest at least one authoritative threat intelligence feed (e.g., CISA KEV, vendor advisories) and triage updates within 30 days.",
    },
    "ISO27K-004": {
        "control": "A.5.15/A.5.18",
        "title": "Access Control & Privileged Access Rights Periodic Audit",
        "severity": "CRITICAL",
        "soc2_mapping": "CC6.1,CC6.3",
        "remediation": "Review all privileged accounts every <= 90 days, enforce least privilege, and maintain zero unapproved privileged principals.",
    },
    "ISO27K-005": {
        "control": "A.5.23",
        "title": "Cloud Services Information Security Baseline & CSPM Posture",
        "severity": "HIGH",
        "soc2_mapping": "CC6.6,CC9.2",
        "remediation": "Maintain a documented cloud shared responsibility matrix, CSPM compliance score >= 90%, and zero public unencrypted storage buckets.",
    },
    "ISO27K-006": {
        "control": "A.5.24-A.5.26",
        "title": "Information Security Incident Management & Response Loop",
        "severity": "HIGH",
        "soc2_mapping": "CC7.3,CC7.4",
        "remediation": "Maintain tested incident response runbooks, meet triage SLAs, and document root-cause lessons learned for every security incident.",
    },
    "ISO27K-007": {
        "control": "A.5.30",
        "title": "ICT Readiness for Business Continuity & DR Exercise",
        "severity": "HIGH",
        "soc2_mapping": "A1.2,A1.3",
        "remediation": "Update Business Impact Analysis (BIA) and complete ICT failover/continuity exercises at least every 365 days.",
    },
    "ISO27K-008": {
        "control": "A.6.3",
        "title": "Security Awareness & Training Completion Rate (>= 95%)",
        "severity": "HIGH",
        "soc2_mapping": "CC1.4,CC2.2",
        "remediation": "Maintain >= 95% annual security awareness training completion across all employees and contractors.",
    },
    "ISO27K-009": {
        "control": "A.6.1/A.6.2",
        "title": "Pre-Employment Screening & Signed Confidentiality Agreements",
        "severity": "MEDIUM",
        "soc2_mapping": "CC1.4",
        "remediation": "Complete pre-employment verification and collect signed confidentiality/NDA agreements for 100% of workforce members prior to access grant.",
    },
    "ISO27K-010": {
        "control": "A.7.4",
        "title": "Physical Security Monitoring & Facility Access Log Review",
        "severity": "MEDIUM",
        "soc2_mapping": "CC6.4",
        "remediation": "Review physical badge and visitor escort logs at least quarterly (<= 90 days) or maintain current cloud datacenter SOC 2/ISO physical inheritance attestations.",
    },
    "ISO27K-011": {
        "control": "A.8.5",
        "title": "Secure Authentication Enforcement & Lockout Controls",
        "severity": "CRITICAL",
        "soc2_mapping": "CC6.1",
        "remediation": "Enforce MFA across all interactive logins, automated brute-force account lockout, and modern password/passkey policy standards.",
    },
    "ISO27K-012": {
        "control": "A.8.7/A.8.8",
        "title": "Malware Protection & Technical Vulnerability Patch Management",
        "severity": "CRITICAL",
        "soc2_mapping": "CC6.8,CC7.1",
        "remediation": "Maintain >= 98% anti-malware coverage and remediate exploited/critical vulnerabilities within strict SLA timelines.",
    },
    "ISO27K-013": {
        "control": "A.8.9",
        "title": "Configuration Management & Hardened Baseline Drift Control",
        "severity": "HIGH",
        "soc2_mapping": "CC7.1,CC8.1",
        "remediation": "Detect and remediate unauthorized infrastructure/configuration drift via IaC checks run at least every 7 days.",
    },
    "ISO27K-014": {
        "control": "A.8.12",
        "title": "Data Leakage Prevention (DLP) Policy & Egress Enforcement",
        "severity": "HIGH",
        "soc2_mapping": "C1.1,CC6.7",
        "remediation": "Enable active DLP rules covering email, endpoint egress, and cloud storage sharing with zero uninvestigated high-severity exfiltration alerts.",
    },
    "ISO27K-015": {
        "control": "A.8.15/A.8.16",
        "title": "Tamper-Evident Logging (WORM) & Monitoring Telemetry Coverage",
        "severity": "CRITICAL",
        "soc2_mapping": "CC7.2",
        "remediation": "Store security audit logs in append-only/WORM storage with >= 365-day retention and >= 98% production asset log ingestion coverage.",
    },
    "ISO27K-016": {
        "control": "A.8.17",
        "title": "Clock Synchronization (NTP/Chrony) Across Production Fleet",
        "severity": "MEDIUM",
        "soc2_mapping": "CC7.2",
        "remediation": "Synchronize 100% of production hosts to authoritative NTP/Chrony sources with maximum measured clock skew <= 500ms.",
    },
    "ISO27K-017": {
        "control": "A.8.24",
        "title": "Cryptographic Policy Enforcement & Weak Algorithm Prohibition",
        "severity": "CRITICAL",
        "soc2_mapping": "CC6.6,CC6.7",
        "remediation": "Eliminate MD5, SHA-1, RC4, 3DES, RSA-1024, and TLS 1.0/1.1 from all production services and key stores.",
    },
    "ISO27K-018": {
        "control": "A.8.25/A.8.28",
        "title": "Secure Development Lifecycle (SDLC) & Automated Security Gates",
        "severity": "HIGH",
        "soc2_mapping": "CC8.1",
        "remediation": "Require automated SAST, SCA, and secret scanning across 100% of production repositories before merge.",
    },
    "ISO27K-019": {
        "control": "A.8.31/A.8.32",
        "title": "Dev/Test/Prod Environment Separation & Change Isolation",
        "severity": "HIGH",
        "soc2_mapping": "CC8.1",
        "remediation": "Enforce strict network/account separation between Dev, Staging, and Production and prohibit production PII in non-production environments.",
    },
    "ISO27K-020": {
        "control": "Clause 9.2/9.3/10.2",
        "title": "Internal ISMS Audit, Management Review & CAPA Closure Cycle",
        "severity": "HIGH",
        "soc2_mapping": "CC4.1,CC4.2",
        "remediation": "Conduct internal ISMS audits and executive management reviews annually (<= 365 days) and close all overdue CAPA nonconformities.",
    },
}


class ISO27001AnnexAAuditor:
    """Evaluates ISO/IEC 27001:2022 SoA and ISMS evidence bundles against ISO27K-001..020."""

    def __init__(self, reference_time: datetime.datetime | None = None) -> None:
        self.reference_time = reference_time or datetime.datetime.now(datetime.timezone.utc)

    def _emit(
        self,
        rule_id: str,
        message: str,
        evidence_path: str,
        metadata: dict[str, Any] | None = None,
    ) -> ComplianceFinding:
        spec = ISO27K_RULE_CATALOG[rule_id]
        mappings = tuple(m.strip() for m in spec["soc2_mapping"].split(",") if m.strip())
        return ComplianceFinding(
            rule_id=rule_id,
            framework="ISO27001",
            control_id=spec["control"],
            title=spec["title"],
            severity=spec["severity"],
            message=message,
            evidence_path=evidence_path,
            remediation=spec["remediation"],
            cross_mappings=mappings,
            metadata=metadata or {},
        )

    def audit(
        self, bundle: dict[str, Any], source_path: str = "iso27001_evidence.json"
    ) -> list[ComplianceFinding]:
        """Run all 20 ISO/IEC 27001:2022 ISMS & Annex A rules."""
        findings: list[ComplianceFinding] = []
        findings.extend(self._check_soa_and_organizational(bundle, source_path))
        findings.extend(self._check_people_and_physical(bundle, source_path))
        findings.extend(self._check_technological_controls(bundle, source_path))
        findings.extend(self._check_isms_governance(bundle, source_path))
        return findings

    def _check_soa_and_organizational(
        self, bundle: dict[str, Any], source_path: str
    ) -> list[ComplianceFinding]:
        out: list[ComplianceFinding] = []

        # ISO27K-001: Statement of Applicability completeness & exclusion justification
        soa = bundle.get("statement_of_applicability", {}) or {}
        controls = soa.get("controls", []) or []
        theme_counts = {"A.5": 0, "A.6": 0, "A.7": 0, "A.8": 0}
        unjustified_exclusions: list[str] = []
        seen_ids: set[str] = set()
        for entry in controls:
            cid = str(entry.get("control_id", "")).strip()
            if not cid or cid in seen_ids:
                continue
            seen_ids.add(cid)
            prefix = ".".join(cid.split(".")[:2])
            if prefix in theme_counts:
                theme_counts[prefix] += 1
            applicable = bool(entry.get("applicable", True))
            justification = str(entry.get("justification", "")).strip()
            if not applicable and len(justification) < 10:
                unjustified_exclusions.append(cid)

        missing_themes = [
            f"{k}({theme_counts[k]}/{expected})"
            for k, expected in ANNEX_A_THEME_COUNTS.items()
            if theme_counts[k] != expected
        ]
        if len(seen_ids) != ANNEX_A_TOTAL_CONTROLS or missing_themes or unjustified_exclusions:
            out.append(
                self._emit(
                    "ISO27K-001",
                    (
                        f"SoA integrity failure: controls_present={len(seen_ids)}/{ANNEX_A_TOTAL_CONTROLS}, "
                        f"theme_mismatches={missing_themes}, unjustified_exclusions={unjustified_exclusions}."
                    ),
                    source_path,
                    {
                        "controls_present": len(seen_ids),
                        "theme_counts": theme_counts,
                        "unjustified_exclusions": unjustified_exclusions,
                    },
                )
            )

        # ISO27K-002: A.5.1 Policy approval currency
        policy = bundle.get("security_policy", {}) or {}
        approved = bool(policy.get("executive_approved", False))
        policy_age = days_since(policy.get("last_approved_at"), self.reference_time)
        if not approved or policy_age is None or policy_age > 365.0:
            out.append(
                self._emit(
                    "ISO27K-002",
                    f"Information security policy non-compliant: executive_approved={approved}, age_days={policy_age}.",
                    source_path,
                    {"executive_approved": approved, "age_days": policy_age},
                )
            )

        # ISO27K-003: A.5.7 Threat intelligence
        ti = bundle.get("threat_intelligence", {}) or {}
        feeds = list(ti.get("active_feeds", []) or [])
        ti_age = days_since(ti.get("last_triage_at"), self.reference_time)
        if not feeds or ti_age is None or ti_age > 30.0:
            out.append(
                self._emit(
                    "ISO27K-003",
                    f"Threat intelligence gap: active_feeds={len(feeds)}, last_triage_age_days={ti_age}.",
                    source_path,
                    {"active_feeds": feeds, "last_triage_age_days": ti_age},
                )
            )

        # ISO27K-004: A.5.15 / A.5.18 Privileged access audit
        iam = bundle.get("access_governance", {}) or {}
        priv_audit_age = days_since(iam.get("last_privileged_audit_at"), self.reference_time)
        unapproved_priv = int(iam.get("unapproved_privileged_accounts", 0))
        if priv_audit_age is None or priv_audit_age > 90.0 or unapproved_priv > 0:
            out.append(
                self._emit(
                    "ISO27K-004",
                    f"Privileged access audit failed: audit_age_days={priv_audit_age}, unapproved_privileged_accounts={unapproved_priv}.",
                    source_path,
                    {"audit_age_days": priv_audit_age, "unapproved_privileged_accounts": unapproved_priv},
                )
            )

        # ISO27K-005: A.5.23 Cloud security baseline
        cloud = bundle.get("cloud_security", {}) or {}
        cspm_score = float(cloud.get("cspm_posture_score_pct", 0.0))
        srm_doc = bool(cloud.get("shared_responsibility_documented", False))
        public_buckets = int(cloud.get("public_sensitive_buckets", 0))
        if cspm_score < 90.0 or not srm_doc or public_buckets > 0:
            out.append(
                self._emit(
                    "ISO27K-005",
                    (
                        f"Cloud security baseline breach: cspm_score={cspm_score:.1f}%, "
                        f"shared_responsibility_documented={srm_doc}, public_sensitive_buckets={public_buckets}."
                    ),
                    source_path,
                    {
                        "cspm_posture_score_pct": cspm_score,
                        "shared_responsibility_documented": srm_doc,
                        "public_sensitive_buckets": public_buckets,
                    },
                )
            )

        # ISO27K-006: A.5.24-A.5.26 Incident management
        inc = bundle.get("incident_management", {}) or {}
        runbook_current = bool(inc.get("runbooks_verified", False))
        sla_breaches = int(inc.get("triage_sla_breaches", 0))
        missing_rca = int(inc.get("incidents_missing_lessons_learned", 0))
        if not runbook_current or sla_breaches > 0 or missing_rca > 0:
            out.append(
                self._emit(
                    "ISO27K-006",
                    f"Incident management gap: runbooks_verified={runbook_current}, triage_sla_breaches={sla_breaches}, missing_rca={missing_rca}.",
                    source_path,
                    {
                        "runbooks_verified": runbook_current,
                        "triage_sla_breaches": sla_breaches,
                        "incidents_missing_lessons_learned": missing_rca,
                    },
                )
            )

        # ISO27K-007: A.5.30 ICT business continuity readiness
        bcdr = bundle.get("business_continuity", {}) or {}
        bia_age = days_since(bcdr.get("bia_updated_at"), self.reference_time)
        dr_age = days_since(bcdr.get("last_ict_failover_test_at"), self.reference_time)
        failover_passed = bool(bcdr.get("last_failover_passed", False))
        if (
            bia_age is None
            or bia_age > 365.0
            or dr_age is None
            or dr_age > 365.0
            or not failover_passed
        ):
            out.append(
                self._emit(
                    "ISO27K-007",
                    f"ICT continuity readiness failed: bia_age_days={bia_age}, dr_age_days={dr_age}, failover_passed={failover_passed}.",
                    source_path,
                    {
                        "bia_age_days": bia_age,
                        "dr_age_days": dr_age,
                        "last_failover_passed": failover_passed,
                    },
                )
            )

        return out

    def _check_people_and_physical(
        self, bundle: dict[str, Any], source_path: str
    ) -> list[ComplianceFinding]:
        out: list[ComplianceFinding] = []
        people = bundle.get("people_controls", {}) or {}

        # ISO27K-008: A.6.3 Security awareness training >= 95%
        training_pct = float(people.get("security_training_completion_pct", 0.0))
        training_age = days_since(people.get("training_campaign_completed_at"), self.reference_time)
        if training_pct < 95.0 or training_age is None or training_age > 365.0:
            out.append(
                self._emit(
                    "ISO27K-008",
                    f"Security training non-compliant: completion={training_pct:.1f}% (<95%), campaign_age_days={training_age}.",
                    source_path,
                    {
                        "security_training_completion_pct": training_pct,
                        "campaign_age_days": training_age,
                    },
                )
            )

        # ISO27K-009: A.6.1 / A.6.2 Screening & NDAs
        screening_pct = float(people.get("background_screening_pct", 0.0))
        nda_pct = float(people.get("signed_nda_pct", 0.0))
        if screening_pct < 100.0 or nda_pct < 100.0:
            out.append(
                self._emit(
                    "ISO27K-009",
                    f"Workforce onboarding controls incomplete: background_screening={screening_pct:.1f}%, signed_nda={nda_pct:.1f}%.",
                    source_path,
                    {"background_screening_pct": screening_pct, "signed_nda_pct": nda_pct},
                )
            )

        # ISO27K-010: A.7.4 Physical security monitoring & access log review
        physical = bundle.get("physical_controls", {}) or {}
        cloud_only = bool(physical.get("cloud_inherited_only", False))
        dc_attestation = bool(physical.get("datacenter_attestations_current", False))
        badge_age = days_since(physical.get("last_badge_log_review_at"), self.reference_time)
        visitor_logs = bool(physical.get("visitor_escort_logs_complete", False))
        if cloud_only:
            if not dc_attestation:
                out.append(
                    self._emit(
                        "ISO27K-010",
                        "Cloud-inherited physical controls lack current cloud datacenter ISO 27001/SOC 2 attestations.",
                        source_path,
                        {"cloud_inherited_only": True, "datacenter_attestations_current": dc_attestation},
                    )
                )
        elif badge_age is None or badge_age > 90.0 or not visitor_logs:
            out.append(
                self._emit(
                    "ISO27K-010",
                    f"Physical access review gap: badge_log_review_age_days={badge_age}, visitor_escort_logs_complete={visitor_logs}.",
                    source_path,
                    {"badge_log_review_age_days": badge_age, "visitor_escort_logs_complete": visitor_logs},
                )
            )

        return out

    def _check_technological_controls(
        self, bundle: dict[str, Any], source_path: str
    ) -> list[ComplianceFinding]:
        out: list[ComplianceFinding] = []
        tech = bundle.get("technological_controls", {}) or {}

        # ISO27K-011: A.8.5 Secure authentication
        auth = tech.get("authentication", {}) or {}
        mfa_enforced = bool(auth.get("mfa_enforced_all_users", False))
        lockout = bool(auth.get("brute_force_lockout_enabled", False))
        min_pwd_len = int(auth.get("min_password_length", 0))
        if not mfa_enforced or not lockout or min_pwd_len < 12:
            out.append(
                self._emit(
                    "ISO27K-011",
                    f"Secure authentication baseline failed: mfa={mfa_enforced}, lockout={lockout}, min_password_length={min_pwd_len}.",
                    source_path,
                    {
                        "mfa_enforced_all_users": mfa_enforced,
                        "brute_force_lockout_enabled": lockout,
                        "min_password_length": min_pwd_len,
                    },
                )
            )

        # ISO27K-012: A.8.7 / A.8.8 Malware & technical vulnerability management
        vuln = tech.get("vulnerability_and_malware", {}) or {}
        av_pct = float(vuln.get("anti_malware_coverage_pct", 0.0))
        kev_overdue = int(vuln.get("cisa_kev_overdue", 0))
        crit_overdue = int(vuln.get("critical_patch_sla_breaches", 0))
        if av_pct < 98.0 or kev_overdue > 0 or crit_overdue > 0:
            out.append(
                self._emit(
                    "ISO27K-012",
                    f"Malware/vulnerability control gap: anti_malware_pct={av_pct:.1f}%, kev_overdue={kev_overdue}, crit_patch_breaches={crit_overdue}.",
                    source_path,
                    {
                        "anti_malware_coverage_pct": av_pct,
                        "cisa_kev_overdue": kev_overdue,
                        "critical_patch_sla_breaches": crit_overdue,
                    },
                )
            )

        # ISO27K-013: A.8.9 Configuration baseline & drift control
        cfg = tech.get("configuration_management", {}) or {}
        drift_count = int(cfg.get("unapproved_drift_items", 0))
        iac_age = days_since(cfg.get("last_iac_drift_check_at"), self.reference_time)
        if drift_count > 0 or iac_age is None or iac_age > 7.0:
            out.append(
                self._emit(
                    "ISO27K-013",
                    f"Configuration drift violation: unapproved_drift_items={drift_count}, last_iac_check_age_days={iac_age}.",
                    source_path,
                    {"unapproved_drift_items": drift_count, "last_iac_check_age_days": iac_age},
                )
            )

        # ISO27K-014: A.8.12 Data leakage prevention (DLP)
        dlp = tech.get("dlp", {}) or {}
        dlp_enabled = bool(dlp.get("dlp_enforced", False))
        unreviewed_alerts = int(dlp.get("unreviewed_high_dlp_alerts", 0))
        if not dlp_enabled or unreviewed_alerts > 0:
            out.append(
                self._emit(
                    "ISO27K-014",
                    f"DLP control failure: dlp_enforced={dlp_enabled}, unreviewed_high_dlp_alerts={unreviewed_alerts}.",
                    source_path,
                    {"dlp_enforced": dlp_enabled, "unreviewed_high_dlp_alerts": unreviewed_alerts},
                )
            )

        # ISO27K-015: A.8.15 / A.8.16 Tamper-evident logging & telemetry
        logs = tech.get("logging", {}) or {}
        worm = bool(logs.get("worm_immutability_enabled", False))
        retention = int(logs.get("retention_days", 0))
        asset_cov = float(logs.get("monitored_asset_coverage_pct", 0.0))
        if not worm or retention < 365 or asset_cov < 98.0:
            out.append(
                self._emit(
                    "ISO27K-015",
                    f"Tamper-evident logging failed: worm={worm}, retention_days={retention}, asset_coverage={asset_cov:.1f}%.",
                    source_path,
                    {
                        "worm_immutability_enabled": worm,
                        "retention_days": retention,
                        "monitored_asset_coverage_pct": asset_cov,
                    },
                )
            )

        # ISO27K-016: A.8.17 Clock synchronization
        clocks = tech.get("clock_sync", {}) or {}
        ntp_pct = float(clocks.get("ntp_synced_hosts_pct", 0.0))
        max_skew = float(clocks.get("max_clock_skew_ms", 99999.0))
        if ntp_pct < 100.0 or max_skew > 500.0:
            out.append(
                self._emit(
                    "ISO27K-016",
                    f"Clock synchronization out of tolerance: ntp_synced_hosts={ntp_pct:.1f}%, max_clock_skew_ms={max_skew:.1f}ms (>500ms).",
                    source_path,
                    {"ntp_synced_hosts_pct": ntp_pct, "max_clock_skew_ms": max_skew},
                )
            )

        # ISO27K-017: A.8.24 Cryptography policy & weak algorithms
        crypto = tech.get("cryptography", {}) or {}
        policy_doc = bool(crypto.get("policy_approved", False))
        detected_algos = [str(a).upper().strip() for a in (crypto.get("detected_algorithms", []) or [])]
        forbidden_found = sorted({a for a in detected_algos if a in FORBIDDEN_CRYPTO_ALGORITHMS})
        if not policy_doc or forbidden_found:
            out.append(
                self._emit(
                    "ISO27K-017",
                    f"Cryptographic policy breach: policy_approved={policy_doc}, forbidden_algorithms={forbidden_found}.",
                    source_path,
                    {"policy_approved": policy_doc, "forbidden_algorithms": forbidden_found},
                )
            )

        # ISO27K-018: A.8.25 / A.8.28 Secure SDLC & automated code scanning
        sdlc = tech.get("sdlc", {}) or {}
        sast_pct = float(sdlc.get("sast_repo_coverage_pct", 0.0))
        sca_pct = float(sdlc.get("sca_repo_coverage_pct", 0.0))
        secret_scan = bool(sdlc.get("secret_scanning_blocking", False))
        if sast_pct < 100.0 or sca_pct < 100.0 or not secret_scan:
            out.append(
                self._emit(
                    "ISO27K-018",
                    f"SDLC security gates incomplete: sast={sast_pct:.1f}%, sca={sca_pct:.1f}%, secret_scanning_blocking={secret_scan}.",
                    source_path,
                    {
                        "sast_repo_coverage_pct": sast_pct,
                        "sca_repo_coverage_pct": sca_pct,
                        "secret_scanning_blocking": secret_scan,
                    },
                )
            )

        # ISO27K-019: A.8.31 / A.8.32 Environment separation & change isolation
        env_sep = tech.get("environment_separation", {}) or {}
        isolated = bool(env_sep.get("dev_test_prod_isolated", False))
        prod_pii_in_nonprod = bool(env_sep.get("prod_pii_in_nonprod", True))
        prod_write_by_devs = int(env_sep.get("developers_with_direct_prod_write", 0))
        if not isolated or prod_pii_in_nonprod or prod_write_by_devs > 0:
            out.append(
                self._emit(
                    "ISO27K-019",
                    (
                        f"Environment/change separation breach: isolated={isolated}, "
                        f"prod_pii_in_nonprod={prod_pii_in_nonprod}, devs_with_direct_prod_write={prod_write_by_devs}."
                    ),
                    source_path,
                    {
                        "dev_test_prod_isolated": isolated,
                        "prod_pii_in_nonprod": prod_pii_in_nonprod,
                        "developers_with_direct_prod_write": prod_write_by_devs,
                    },
                )
            )

        return out

    def _check_isms_governance(
        self, bundle: dict[str, Any], source_path: str
    ) -> list[ComplianceFinding]:
        out: list[ComplianceFinding] = []
        gov = bundle.get("isms_governance", {}) or {}

        # ISO27K-020: Internal audit, management review & CAPA cycle
        internal_age = days_since(gov.get("last_internal_audit_at"), self.reference_time)
        mgmt_age = days_since(gov.get("last_management_review_at"), self.reference_time)
        overdue_capa = int(gov.get("overdue_capa_count", 0))
        if (
            internal_age is None
            or internal_age > 365.0
            or mgmt_age is None
            or mgmt_age > 365.0
            or overdue_capa > 0
        ):
            out.append(
                self._emit(
                    "ISO27K-020",
                    (
                        f"ISMS governance cadence breached: internal_audit_age_days={internal_age}, "
                        f"management_review_age_days={mgmt_age}, overdue_capa_count={overdue_capa}."
                    ),
                    source_path,
                    {
                        "internal_audit_age_days": internal_age,
                        "management_review_age_days": mgmt_age,
                        "overdue_capa_count": overdue_capa,
                    },
                )
            )

        return out

    def audit_file(self, path: str | pathlib.Path) -> list[ComplianceFinding]:
        bundle = load_evidence_document(path)
        return self.audit(bundle, source_path=str(path))


def build_complete_soa_template() -> list[dict[str, Any]]:
    """Generate a valid 93-control ISO/IEC 27001:2022 Statement of Applicability skeleton."""
    controls: list[dict[str, Any]] = []
    for theme, count in ANNEX_A_THEME_COUNTS.items():
        for idx in range(1, count + 1):
            controls.append(
                {
                    "control_id": f"{theme}.{idx}",
                    "applicable": True,
                    "status": "implemented",
                    "justification": "Required by ISMS risk treatment plan and contractual commitments.",
                }
            )
    return controls
