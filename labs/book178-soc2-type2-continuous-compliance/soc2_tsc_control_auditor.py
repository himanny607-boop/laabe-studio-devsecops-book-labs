"""Zero-dependency AICPA Trust Services Criteria (SOC 2 Type II) Continuous Control Auditor.

Implements 20 deterministic continuous compliance rules (SOC2CC-001 through SOC2CC-020)
aligned with:
  - AICPA Trust Services Criteria (CC1-CC9, A1, C1, PI1, P1)
  - LS-99 (SOC2Type2AutoEvidenceGuard Pro)
  - tool_199 (Free Baseline CLI)

Python 3.11+ standard library only. Zero third-party dependencies.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}

SEVERITY_PENALTY: dict[str, int] = {
    "critical": 25,
    "high": 12,
    "medium": 5,
    "low": 2,
}


@dataclass(frozen=True)
class RuleSpec:
    """Immutable metadata for a deterministic SOC 2 Type II compliance rule."""

    rule_id: str
    severity: str
    tsc_criteria: str
    domain: str
    title: str
    remediation: str


@dataclass(frozen=True)
class AuditFinding:
    """Single deterministic control or evidence finding."""

    rule_id: str
    severity: str
    tsc_criteria: str
    domain: str
    title: str
    message: str
    file_path: str
    field_path: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


SOC2CC_RULES: dict[str, RuleSpec] = {
    "SOC2CC-001": RuleSpec(
        rule_id="SOC2CC-001",
        severity="critical",
        tsc_criteria="CC6.1",
        domain="Access & Identity",
        title="Phishing-resistant MFA must be enforced at 100% across IdP, cloud, and production",
        remediation="Enforce FIDO2/WebAuthn hardware or platform passkey MFA for 100% of workforce, cloud IAM, and production SSH/bastion access.",
    ),
    "SOC2CC-002": RuleSpec(
        rule_id="SOC2CC-002",
        severity="medium",
        tsc_criteria="CC6.2, CC6.3",
        domain="Access & Identity",
        title="Quarterly (<= 90 days) user access reviews must be completed with formal reviewer sign-off",
        remediation="Execute and document quarterly access recertifications for IdP, cloud, production databases, and source control with manager sign-off.",
    ),
    "SOC2CC-003": RuleSpec(
        rule_id="SOC2CC-003",
        severity="critical",
        tsc_criteria="CC6.2, CC6.3",
        domain="Access & Identity",
        title="Terminated personnel access must be revoked within 24 hours with zero orphaned accounts",
        remediation="Automate HRIS-to-IdP deprovisioning webhooks so terminated identities lose SSO, VPN, SSH, and API tokens within 24 hours.",
    ),
    "SOC2CC-004": RuleSpec(
        rule_id="SOC2CC-004",
        severity="critical",
        tsc_criteria="CC6.3",
        domain="Access & Identity",
        title="Zero wildcard admin IAM policies and zero direct root account usage in production",
        remediation="Remove *:* wildcard policies, enforce least-privilege RBAC roles, lock root accounts with hardware MFA, and require JIT break-glass elevation.",
    ),
    "SOC2CC-005": RuleSpec(
        rule_id="SOC2CC-005",
        severity="critical",
        tsc_criteria="CC8.1",
        domain="Change Management & SDLC",
        title="Branch protection, mandatory PR peer review, and Segregation of Duties (SoD) must be enforced",
        remediation="Protect production branches, require >= 1 independent peer approval, block author self-approval, and eliminate unreviewed production deploys.",
    ),
    "SOC2CC-006": RuleSpec(
        rule_id="SOC2CC-006",
        severity="high",
        tsc_criteria="CC8.1",
        domain="Change Management & SDLC",
        title="Emergency hotfix changes must link to an incident ticket and receive retro-approval within 48 hours",
        remediation="Require an emergency change ticket on every break-glass deploy and enforce automated 48-hour retrospective peer approval checks.",
    ),
    "SOC2CC-007": RuleSpec(
        rule_id="SOC2CC-007",
        severity="high",
        tsc_criteria="CC8.1, PI1.2",
        domain="Change Management & SDLC",
        title="CI/CD release artifacts must be cryptographically signed with verified build provenance",
        remediation="Sign container images and release packages with Sigstore/KMS keys and verify SLSA provenance attestations at admission time.",
    ),
    "SOC2CC-008": RuleSpec(
        rule_id="SOC2CC-008",
        severity="high",
        tsc_criteria="CC7.1, CC7.2",
        domain="Operations & Monitoring",
        title="SIEM log ingestion and EDR protection must cover 100% of production fleet with tamper protection",
        remediation="Deploy SIEM forwarders and EDR agents via immutable base images across 100% of hosts and enable append-only log integrity protection.",
    ),
    "SOC2CC-009": RuleSpec(
        rule_id="SOC2CC-009",
        severity="high",
        tsc_criteria="CC7.1",
        domain="Operations & Monitoring",
        title="Critical CVEs (CVSS >= 9.0) must be remediated within a 14-day SLA under continuous scanning",
        remediation="Run continuous vulnerability scanning across hosts, containers, and dependencies and enforce a hard 14-day remediation SLA for critical CVEs.",
    ),
    "SOC2CC-010": RuleSpec(
        rule_id="SOC2CC-010",
        severity="high",
        tsc_criteria="CC7.1, CC4.1",
        domain="Operations & Monitoring",
        title="Annual independent penetration test must be current (<= 365 days) with all high/critical findings closed",
        remediation="Engage an independent CREST/OSCP-qualified assessor annually and retest/verify closure of all high and critical penetration test findings.",
    ),
    "SOC2CC-011": RuleSpec(
        rule_id="SOC2CC-011",
        severity="high",
        tsc_criteria="A1.2",
        domain="Availability & Resilience",
        title="Encrypted backups and quarterly (<= 90 days) DR restore drills must pass RTO and RPO targets",
        remediation="Enable AES-256 encrypted automated backups and execute quarterly documented disaster recovery restore drills verifying RTO and RPO.",
    ),
    "SOC2CC-012": RuleSpec(
        rule_id="SOC2CC-012",
        severity="high",
        tsc_criteria="C1.1, CC6.1",
        domain="Confidentiality & Encryption",
        title="Production data must use KMS auto-rotated keys (<= 365 days) at rest and TLS 1.3 in transit",
        remediation="Enable automatic annual KMS key rotation, enforce TLS 1.3 (minimum TLS 1.2) on all endpoints, and encrypt every production datastore.",
    ),
    "SOC2CC-013": RuleSpec(
        rule_id="SOC2CC-013",
        severity="medium",
        tsc_criteria="C1.2",
        domain="Confidentiality & Encryption",
        title="Confidential data disposal schedule must be enforced with verifiable erasure certificates",
        remediation="Automate data retention expiry jobs and emit cryptographically signed disposal/crypto-shredding certificates upon customer offboarding.",
    ),
    "SOC2CC-014": RuleSpec(
        rule_id="SOC2CC-014",
        severity="medium",
        tsc_criteria="CC9.2",
        domain="Vendor Risk Management",
        title="Critical subservice vendors must undergo annual SOC 2 Type II, bridge letter, and CUEC reviews",
        remediation="Collect annual SOC 2 Type II reports and current bridge letters for 100% of critical vendors and map every CUEC to an internal control.",
    ),
    "SOC2CC-015": RuleSpec(
        rule_id="SOC2CC-015",
        severity="medium",
        tsc_criteria="CC7.3, CC7.4",
        domain="Incident Response",
        title="Incident Response Plan must be approved and tested via an annual (<= 365 days) tabletop drill",
        remediation="Maintain a board- or CISO-approved Incident Response Plan with severity matrices and run documented annual tabletop simulations.",
    ),
    "SOC2CC-016": RuleSpec(
        rule_id="SOC2CC-016",
        severity="medium",
        tsc_criteria="CC1.4, CC2.2",
        domain="Governance & Workforce",
        title="Annual security awareness training and policy acknowledgement must reach 100% workforce completion",
        remediation="Automate LMS reminders and access-hold escalations to maintain 100% annual security training and policy acknowledgement.",
    ),
    "SOC2CC-017": RuleSpec(
        rule_id="SOC2CC-017",
        severity="medium",
        tsc_criteria="CC1.4",
        domain="Governance & Workforce",
        title="Background checks and confidentiality/NDA agreements must be completed for 100% of hires",
        remediation="Gate production onboarding workflows on verified HRIS completion flags for background screening and executed confidentiality agreements.",
    ),
    "SOC2CC-018": RuleSpec(
        rule_id="SOC2CC-018",
        severity="medium",
        tsc_criteria="CC3.2, CC3.4",
        domain="Risk Management",
        title="Enterprise risk register must be refreshed annually (<= 365 days) with fraud risk and executive sign-off",
        remediation="Conduct an annual formal risk assessment including fraud risk scenarios, document treatment plans, and capture executive approval.",
    ),
    "SOC2CC-019": RuleSpec(
        rule_id="SOC2CC-019",
        severity="high",
        tsc_criteria="PI1.1, PI1.4",
        domain="Processing Integrity",
        title="Data pipelines must enforce schema validation and automated reconciliation with zero unresolved batch errors",
        remediation="Implement strict input schema validation, idempotency keys, and automated end-to-end record count and checksum reconciliations.",
    ),
    "SOC2CC-020": RuleSpec(
        rule_id="SOC2CC-020",
        severity="medium",
        tsc_criteria="P1.1, P4.1, CC1.2",
        domain="Privacy & Oversight",
        title="Privacy notice must be current, DSARs fulfilled within 30 days, and oversight charter reviewed annually",
        remediation="Publish up-to-date privacy notices, enforce <= 30-day automated DSAR workflows, and review the security oversight charter annually.",
    ),
}


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_float(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        return float(value)
    return default


def _as_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    return default


class SOC2TSCControlAuditor:
    """Evaluates a SOC 2 Type II continuous control snapshot against SOC2CC-001..SOC2CC-020."""

    def __init__(self, rules: dict[str, RuleSpec] | None = None) -> None:
        self.rules = rules or SOC2CC_RULES

    def _emit(
        self,
        findings: list[AuditFinding],
        rule_id: str,
        message: str,
        file_path: str,
        field_path: str,
    ) -> None:
        spec = self.rules[rule_id]
        findings.append(
            AuditFinding(
                rule_id=spec.rule_id,
                severity=spec.severity,
                tsc_criteria=spec.tsc_criteria,
                domain=spec.domain,
                title=spec.title,
                message=message,
                file_path=file_path,
                field_path=field_path,
                remediation=spec.remediation,
            )
        )

    def audit(
        self,
        control_snapshot: dict[str, Any],
        file_path: str = "<control_snapshot>",
    ) -> list[AuditFinding]:
        """Run all 20 AICPA Trust Services Criteria continuous control checks."""
        findings: list[AuditFinding] = []
        data = _as_dict(control_snapshot)

        # SOC2CC-001: Phishing-resistant MFA 100%
        ident = _as_dict(data.get("identity"))
        mfa_enforced = ident.get("mfa_enforced") is True
        phish_res = ident.get("phishing_resistant_mfa") is True
        mfa_cov = _as_float(ident.get("mfa_coverage_pct"), 0.0)
        if not (mfa_enforced and phish_res and mfa_cov >= 100.0):
            self._emit(
                findings,
                "SOC2CC-001",
                (
                    f"MFA control gap: mfa_enforced={mfa_enforced}, "
                    f"phishing_resistant_mfa={phish_res}, mfa_coverage_pct={mfa_cov:.1f}%."
                ),
                file_path,
                "controls.identity",
            )

        # SOC2CC-002: Quarterly 90-day access reviews
        acc_rev = _as_dict(data.get("access_review"))
        rev_done = acc_rev.get("completed") is True
        rev_days = _as_int(acc_rev.get("days_since_last_review"), 9999)
        rev_signoff = acc_rev.get("reviewer_signoff") is True
        if not (rev_done and rev_days <= 90 and rev_signoff):
            self._emit(
                findings,
                "SOC2CC-002",
                (
                    f"Quarterly access review overdue or unsigned: completed={rev_done}, "
                    f"days_since_last_review={rev_days}, reviewer_signoff={rev_signoff}."
                ),
                file_path,
                "controls.access_review",
            )

        # SOC2CC-003: 24-hour termination offboarding revocation SLA
        offb = _as_dict(data.get("offboarding"))
        max_rev_hrs = _as_float(offb.get("max_revocation_hours"), 9999.0)
        unrevoked = _as_int(offb.get("unrevoked_terminated_accounts"), 1)
        if max_rev_hrs > 24.0 or unrevoked > 0:
            self._emit(
                findings,
                "SOC2CC-003",
                (
                    f"Offboarding SLA violation: max_revocation_hours={max_rev_hrs:.1f}, "
                    f"unrevoked_terminated_accounts={unrevoked}."
                ),
                file_path,
                "controls.offboarding",
            )

        # SOC2CC-004: Zero wildcard admin IAM & zero root usage
        iam = _as_dict(data.get("iam"))
        wildcard_cnt = _as_int(iam.get("wildcard_admin_policies"), 1)
        root_usage = _as_int(iam.get("direct_root_usage_count"), 1)
        least_priv = iam.get("least_privilege_enforced") is True
        if wildcard_cnt > 0 or root_usage > 0 or not least_priv:
            self._emit(
                findings,
                "SOC2CC-004",
                (
                    f"Excessive IAM privilege detected: wildcard_admin_policies={wildcard_cnt}, "
                    f"direct_root_usage_count={root_usage}, least_privilege_enforced={least_priv}."
                ),
                file_path,
                "controls.iam",
            )

        # SOC2CC-005: Branch protection + PR peer review + SoD (CC8.1)
        cm = _as_dict(data.get("change_management"))
        bp_on = cm.get("branch_protection_enabled") is True
        min_approvals = _as_int(cm.get("min_pr_approvals"), 0)
        self_blocked = cm.get("author_self_approval_blocked") is True
        unrev_deploys = _as_int(cm.get("unreviewed_prod_deploys"), 1)
        if not (bp_on and min_approvals >= 1 and self_blocked and unrev_deploys == 0):
            self._emit(
                findings,
                "SOC2CC-005",
                (
                    f"CC8.1 change control bypass: branch_protection={bp_on}, "
                    f"min_pr_approvals={min_approvals}, self_approval_blocked={self_blocked}, "
                    f"unreviewed_prod_deploys={unrev_deploys}."
                ),
                file_path,
                "controls.change_management",
            )

        # SOC2CC-006: Emergency change tickets & 48h retro-approval
        em_no_ticket = _as_int(cm.get("emergency_changes_without_ticket"), 1)
        em_sla_hrs = _as_float(cm.get("emergency_retro_approval_sla_hours"), 999.0)
        em_overdue = _as_int(cm.get("overdue_emergency_retro_approvals"), 1)
        if em_no_ticket > 0 or em_sla_hrs > 48.0 or em_overdue > 0:
            self._emit(
                findings,
                "SOC2CC-006",
                (
                    f"Emergency change governance gap: without_ticket={em_no_ticket}, "
                    f"retro_approval_sla_hours={em_sla_hrs:.1f}, overdue_retro_approvals={em_overdue}."
                ),
                file_path,
                "controls.change_management.emergency",
            )

        # SOC2CC-007: CI/CD artifact signing & provenance
        sdlc = _as_dict(data.get("sdlc"))
        signing_on = sdlc.get("artifact_signing_enabled") is True
        prov_ok = sdlc.get("provenance_attestation_verified") is True
        unsigned_prod = _as_int(sdlc.get("unsigned_prod_deployments"), 1)
        if not (signing_on and prov_ok and unsigned_prod == 0):
            self._emit(
                findings,
                "SOC2CC-007",
                (
                    f"Build provenance gap: artifact_signing_enabled={signing_on}, "
                    f"provenance_attestation_verified={prov_ok}, unsigned_prod_deployments={unsigned_prod}."
                ),
                file_path,
                "controls.sdlc",
            )

        # SOC2CC-008: SIEM & EDR 100% fleet coverage + tamper protection
        mon = _as_dict(data.get("monitoring"))
        siem_cov = _as_float(mon.get("siem_coverage_pct"), 0.0)
        edr_cov = _as_float(mon.get("edr_coverage_pct"), 0.0)
        log_tamper = mon.get("centralized_log_tamper_protection") is True
        if siem_cov < 100.0 or edr_cov < 100.0 or not log_tamper:
            self._emit(
                findings,
                "SOC2CC-008",
                (
                    f"Monitoring fleet gap: siem_coverage_pct={siem_cov:.1f}%, "
                    f"edr_coverage_pct={edr_cov:.1f}%, log_tamper_protection={log_tamper}."
                ),
                file_path,
                "controls.monitoring",
            )

        # SOC2CC-009: 14-day critical CVE remediation SLA
        vuln = _as_dict(data.get("vulnerability_management"))
        cve_sla = _as_int(vuln.get("critical_cve_sla_days"), 999)
        open_past_sla = _as_int(vuln.get("open_critical_cves_past_sla"), 1)
        cont_scan = vuln.get("continuous_scanning_enabled") is True
        if cve_sla > 14 or open_past_sla > 0 or not cont_scan:
            self._emit(
                findings,
                "SOC2CC-009",
                (
                    f"Vulnerability SLA breach: critical_cve_sla_days={cve_sla}, "
                    f"open_critical_cves_past_sla={open_past_sla}, continuous_scanning={cont_scan}."
                ),
                file_path,
                "controls.vulnerability_management",
            )

        # SOC2CC-010: Annual independent pentest & remediation verification
        pt = _as_dict(data.get("pentest"))
        pt_days = _as_int(pt.get("days_since_last_pentest"), 9999)
        pt_indep = pt.get("independent_assessor") is True
        pt_open = _as_int(pt.get("open_high_critical_findings"), 1)
        if pt_days > 365 or not pt_indep or pt_open > 0:
            self._emit(
                findings,
                "SOC2CC-010",
                (
                    f"Penetration test deficiency: days_since_last_pentest={pt_days}, "
                    f"independent_assessor={pt_indep}, open_high_critical_findings={pt_open}."
                ),
                file_path,
                "controls.pentest",
            )

        # SOC2CC-011: Encrypted backups + quarterly DR restore drill proof (A1.2)
        avail = _as_dict(data.get("availability"))
        enc_bkp = avail.get("encrypted_backups_enabled") is True
        dr_days = _as_int(avail.get("days_since_dr_restore_drill"), 9999)
        dr_passed = avail.get("last_dr_drill_passed") is True
        rto_met = avail.get("rto_met") is True
        rpo_met = avail.get("rpo_met") is True
        if not (enc_bkp and dr_days <= 90 and dr_passed and rto_met and rpo_met):
            self._emit(
                findings,
                "SOC2CC-011",
                (
                    f"Availability A1.2 DR gap: encrypted_backups={enc_bkp}, "
                    f"days_since_dr_restore_drill={dr_days}, last_dr_drill_passed={dr_passed}, "
                    f"rto_met={rto_met}, rpo_met={rpo_met}."
                ),
                file_path,
                "controls.availability",
            )

        # SOC2CC-012: KMS key rotation <= 365d & TLS 1.3 (C1.1)
        enc = _as_dict(data.get("encryption"))
        kms_rot = enc.get("kms_auto_rotation_enabled") is True
        key_age = _as_int(enc.get("max_key_age_days"), 9999)
        tls_min = str(enc.get("tls_min_version", ""))
        tls_13 = enc.get("tls_1_3_enabled") is True
        unenc_stores = _as_int(enc.get("unencrypted_prod_datastores"), 1)
        if not (
            kms_rot
            and key_age <= 365
            and tls_min in ("1.2", "1.3")
            and tls_13
            and unenc_stores == 0
        ):
            self._emit(
                findings,
                "SOC2CC-012",
                (
                    f"Encryption C1.1 deficiency: kms_auto_rotation={kms_rot}, "
                    f"max_key_age_days={key_age}, tls_min_version='{tls_min}', "
                    f"tls_1_3_enabled={tls_13}, unencrypted_prod_datastores={unenc_stores}."
                ),
                file_path,
                "controls.encryption",
            )

        # SOC2CC-013: Confidential data disposal certificates (C1.2)
        conf = _as_dict(data.get("confidentiality"))
        ret_enf = conf.get("retention_schedule_enforced") is True
        disp_cert = conf.get("disposal_certificates_verified") is True
        overdue_disp = _as_int(conf.get("overdue_disposal_requests"), 1)
        if not (ret_enf and disp_cert and overdue_disp == 0):
            self._emit(
                findings,
                "SOC2CC-013",
                (
                    f"Confidentiality C1.2 disposal gap: retention_enforced={ret_enf}, "
                    f"disposal_certificates_verified={disp_cert}, overdue_disposal_requests={overdue_disp}."
                ),
                file_path,
                "controls.confidentiality",
            )

        # SOC2CC-014: Annual critical vendor SOC 2 report & CUEC review (CC9.2)
        vr = _as_dict(data.get("vendor_risk"))
        v_cov = _as_float(vr.get("critical_vendors_reviewed_pct"), 0.0)
        cuec_ok = vr.get("cuec_mapping_verified") is True
        exp_bridge = _as_int(vr.get("expired_bridge_letters"), 1)
        if v_cov < 100.0 or not cuec_ok or exp_bridge > 0:
            self._emit(
                findings,
                "SOC2CC-014",
                (
                    f"Vendor CC9.2 review gap: critical_vendors_reviewed_pct={v_cov:.1f}%, "
                    f"cuec_mapping_verified={cuec_ok}, expired_bridge_letters={exp_bridge}."
                ),
                file_path,
                "controls.vendor_risk",
            )

        # SOC2CC-015: Incident response tabletop drills (CC7.4)
        ir = _as_dict(data.get("incident_response"))
        ir_plan = ir.get("plan_approved") is True
        ir_days = _as_int(ir.get("days_since_tabletop_drill"), 9999)
        ir_esc = ir.get("severity_escalation_defined") is True
        if not (ir_plan and ir_days <= 365 and ir_esc):
            self._emit(
                findings,
                "SOC2CC-015",
                (
                    f"Incident response CC7.4 gap: plan_approved={ir_plan}, "
                    f"days_since_tabletop_drill={ir_days}, severity_escalation_defined={ir_esc}."
                ),
                file_path,
                "controls.incident_response",
            )

        # SOC2CC-016: Security awareness training & policy acknowledgement
        wf = _as_dict(data.get("workforce"))
        train_pct = _as_float(wf.get("security_training_completion_pct"), 0.0)
        pol_pct = _as_float(wf.get("policy_acknowledgement_pct"), 0.0)
        if train_pct < 100.0 or pol_pct < 100.0:
            self._emit(
                findings,
                "SOC2CC-016",
                (
                    f"Workforce awareness gap: security_training_completion_pct={train_pct:.1f}%, "
                    f"policy_acknowledgement_pct={pol_pct:.1f}%."
                ),
                file_path,
                "controls.workforce.training",
            )

        # SOC2CC-017: Background checks & NDA completion
        bg_pct = _as_float(wf.get("background_check_completion_pct"), 0.0)
        nda_pct = _as_float(wf.get("nda_signed_pct"), 0.0)
        if bg_pct < 100.0 or nda_pct < 100.0:
            self._emit(
                findings,
                "SOC2CC-017",
                (
                    f"Onboarding screening gap: background_check_completion_pct={bg_pct:.1f}%, "
                    f"nda_signed_pct={nda_pct:.1f}%."
                ),
                file_path,
                "controls.workforce.screening",
            )

        # SOC2CC-018: Risk register annual refresh & fraud risk assessment
        rm = _as_dict(data.get("risk_management"))
        rm_days = _as_int(rm.get("days_since_risk_assessment"), 9999)
        fraud_ok = rm.get("fraud_risk_evaluated") is True
        exec_ok = rm.get("executive_signoff") is True
        if rm_days > 365 or not fraud_ok or not exec_ok:
            self._emit(
                findings,
                "SOC2CC-018",
                (
                    f"Risk management CC3.2 gap: days_since_risk_assessment={rm_days}, "
                    f"fraud_risk_evaluated={fraud_ok}, executive_signoff={exec_ok}."
                ),
                file_path,
                "controls.risk_management",
            )

        # SOC2CC-019: Processing integrity (PI1.1 / PI1.4)
        pi = _as_dict(data.get("processing_integrity"))
        schema_val = pi.get("input_schema_validation_enabled") is True
        recon_on = pi.get("reconciliation_checks_enabled") is True
        batch_errs = _as_int(pi.get("unreconciled_batch_errors"), 1)
        if not (schema_val and recon_on and batch_errs == 0):
            self._emit(
                findings,
                "SOC2CC-019",
                (
                    f"Processing integrity PI1 gap: input_schema_validation={schema_val}, "
                    f"reconciliation_checks={recon_on}, unreconciled_batch_errors={batch_errs}."
                ),
                file_path,
                "controls.processing_integrity",
            )

        # SOC2CC-020: Privacy notice, DSAR SLA & oversight charter (P1 / CC1.2)
        pg = _as_dict(data.get("privacy_governance"))
        priv_curr = pg.get("privacy_notice_current") is True
        dsar_days = _as_int(pg.get("dsar_max_fulfillment_days"), 999)
        overdue_dsars = _as_int(pg.get("overdue_dsars"), 1)
        charter_days = _as_int(pg.get("oversight_charter_reviewed_days"), 9999)
        if not (priv_curr and dsar_days <= 30 and overdue_dsars == 0 and charter_days <= 365):
            self._emit(
                findings,
                "SOC2CC-020",
                (
                    f"Privacy & governance gap: privacy_notice_current={priv_curr}, "
                    f"dsar_max_fulfillment_days={dsar_days}, overdue_dsars={overdue_dsars}, "
                    f"oversight_charter_reviewed_days={charter_days}."
                ),
                file_path,
                "controls.privacy_governance",
            )

        return findings


def build_compliant_control_snapshot() -> dict[str, Any]:
    """Return a clean reference control snapshot that passes all 20 SOC2CC rules."""
    return {
        "identity": {
            "mfa_enforced": True,
            "phishing_resistant_mfa": True,
            "mfa_coverage_pct": 100.0,
        },
        "access_review": {
            "completed": True,
            "days_since_last_review": 42,
            "reviewer_signoff": True,
        },
        "offboarding": {
            "max_revocation_hours": 4.5,
            "unrevoked_terminated_accounts": 0,
        },
        "iam": {
            "wildcard_admin_policies": 0,
            "direct_root_usage_count": 0,
            "least_privilege_enforced": True,
        },
        "change_management": {
            "branch_protection_enabled": True,
            "min_pr_approvals": 2,
            "author_self_approval_blocked": True,
            "unreviewed_prod_deploys": 0,
            "emergency_changes_without_ticket": 0,
            "emergency_retro_approval_sla_hours": 24.0,
            "overdue_emergency_retro_approvals": 0,
        },
        "sdlc": {
            "artifact_signing_enabled": True,
            "provenance_attestation_verified": True,
            "unsigned_prod_deployments": 0,
        },
        "monitoring": {
            "siem_coverage_pct": 100.0,
            "edr_coverage_pct": 100.0,
            "centralized_log_tamper_protection": True,
        },
        "vulnerability_management": {
            "critical_cve_sla_days": 14,
            "open_critical_cves_past_sla": 0,
            "continuous_scanning_enabled": True,
        },
        "pentest": {
            "days_since_last_pentest": 120,
            "independent_assessor": True,
            "open_high_critical_findings": 0,
        },
        "availability": {
            "encrypted_backups_enabled": True,
            "days_since_dr_restore_drill": 35,
            "last_dr_drill_passed": True,
            "rto_met": True,
            "rpo_met": True,
        },
        "encryption": {
            "kms_auto_rotation_enabled": True,
            "max_key_age_days": 180,
            "tls_min_version": "1.3",
            "tls_1_3_enabled": True,
            "unencrypted_prod_datastores": 0,
        },
        "confidentiality": {
            "retention_schedule_enforced": True,
            "disposal_certificates_verified": True,
            "overdue_disposal_requests": 0,
        },
        "vendor_risk": {
            "critical_vendors_reviewed_pct": 100.0,
            "cuec_mapping_verified": True,
            "expired_bridge_letters": 0,
        },
        "incident_response": {
            "plan_approved": True,
            "days_since_tabletop_drill": 90,
            "severity_escalation_defined": True,
        },
        "workforce": {
            "security_training_completion_pct": 100.0,
            "policy_acknowledgement_pct": 100.0,
            "background_check_completion_pct": 100.0,
            "nda_signed_pct": 100.0,
        },
        "risk_management": {
            "days_since_risk_assessment": 85,
            "fraud_risk_evaluated": True,
            "executive_signoff": True,
        },
        "processing_integrity": {
            "input_schema_validation_enabled": True,
            "reconciliation_checks_enabled": True,
            "unreconciled_batch_errors": 0,
        },
        "privacy_governance": {
            "privacy_notice_current": True,
            "dsar_max_fulfillment_days": 12,
            "overdue_dsars": 0,
            "oversight_charter_reviewed_days": 110,
        },
    }
