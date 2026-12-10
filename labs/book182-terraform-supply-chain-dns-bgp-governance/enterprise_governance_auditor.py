#!/usr/bin/env python3
"""Pillar 3 Auditor: Enterprise 200-Seat DevSecOps Governance & Crown Suite Controls.

Aligned with LS-100 ($699 100th Centennial / 800-SKU Enterprise 200-Seat DevSecOps
Crown Suite — crown100_enterprise_cli.py) and tool_207.
Zero third-party dependencies — Python 3.11+ standard library only.
Implements 20 deterministic static-analysis rules (EGOV-001..EGOV-020).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import date
import hashlib
import json
import re
from typing import Any


SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
REQUIRED_FRAMEWORKS = {"SOC2 Type II", "ISO 27001", "NIST CSF 2.0", "PCI-DSS 4.0"}
SENSITIVE_CODEOWNERS_PATHS = ("terraform/", "dns/", "bgp/", ".github/workflows/")
SHA_40_RE = re.compile(r"^[0-9a-fA-F]{40}$")


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    title: str
    severity: str
    category: str
    description: str
    remediation: str
    frameworks: tuple[str, ...] = ()


@dataclass
class AuditFinding:
    rule_id: str
    pillar: str
    title: str
    severity: str
    category: str
    resource: str
    message: str
    evidence: str
    remediation: str
    file_path: str = "governance/enterprise_posture.json"
    line: int = 1
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


EGOV_RULES: dict[str, RuleSpec] = {
    "EGOV-001": RuleSpec(
        rule_id="EGOV-001",
        title="200-Seat Enterprise License Cap Exceeded or Unverified Entitlement Signature",
        severity="CRITICAL",
        category="Seat & License Governance",
        description="Active seats must remain within the licensed 200-seat enterprise allocation with a verified cryptographic entitlement signature.",
        remediation="Reconcile active seats via SCIM offboarding or expand enterprise seat entitlement and verify HMAC/Ed25519 signature.",
        frameworks=("LS-100", "SOC2 Type II", "ISO 27001"),
    ),
    "EGOV-002": RuleSpec(
        rule_id="EGOV-002",
        title="Missing Enterprise SAML/OIDC SSO Enforcement or Automated SCIM 2.0 Deprovisioning",
        severity="CRITICAL",
        category="Identity & Lifecycle",
        description="All 200 seats across organizations must authenticate via SSO with automated SCIM deprovisioning within <= 1 hour.",
        remediation="Enforce SAML 2.0 / OIDC SSO across every Git/Cloud org and connect SCIM 2.0 with <= 60 minute deprovisioning SLA.",
        frameworks=("LS-100", "SOC2 Type II", "ISO 27001", "NIST CSF 2.0"),
    ),
    "EGOV-003": RuleSpec(
        rule_id="EGOV-003",
        title="Privileged Org-Owners Missing Phishing-Resistant FIDO2/WebAuthn Hardware MFA",
        severity="CRITICAL",
        category="Privileged Access",
        description="Organization owners, security approvers, and cloud admins must enforce hardware-backed FIDO2/WebAuthn MFA.",
        remediation="Require FIDO2 security keys for all privileged principals and disallow SMS/TOTP fallback for admin roles.",
        frameworks=("LS-100", "PCI-DSS 4.0", "NIST CSF 2.0", "SOC2 Type II"),
    ),
    "EGOV-004": RuleSpec(
        rule_id="EGOV-004",
        title="Wildcard Admin Roles or Missing Separation of Duties (SoD) in Production Releases",
        severity="CRITICAL",
        category="RBAC & Separation of Duties",
        description="No single engineer may author, self-approve, and deploy production IaC or DNS/BGP changes; wildcard admin roles must be eliminated.",
        remediation="Enforce independent code review and release approval roles and replace wildcard admin policies with scoped RBAC.",
        frameworks=("LS-100", "SOC2 Type II", "ISO 27001", "PCI-DSS 4.0"),
    ),
    "EGOV-005": RuleSpec(
        rule_id="EGOV-005",
        title="Unprotected Default/Release Branch Allowing Force-Push or Single-Reviewer Merges",
        severity="HIGH",
        category="Source Control Integrity",
        description="Protected branches must require >= 2 approving reviews, dismiss stale reviews on new commits, and prohibit force-pushes and deletions.",
        remediation="Apply org-wide branch rulesets requiring >= 2 reviewers, stale-review dismissal, linear history, and no force-push.",
        frameworks=("LS-100", "SOC2 Type II", "SLSA v1.0"),
    ),
    "EGOV-006": RuleSpec(
        rule_id="EGOV-006",
        title="Unsigned Commits or Release Tags Permitted on Protected Infrastructure Branches",
        severity="CRITICAL",
        category="Cryptographic Provenance",
        description="Every commit and release tag merged into production branches must be cryptographically signed (GPG, SSH, or Sigstore Gitsign).",
        remediation="Enable 'Require signed commits' in org rulesets and onboard all 200 developers to SSH/GPG or keyless Gitsign.",
        frameworks=("LS-100", "NIST SSDF", "SLSA v1.0"),
    ),
    "EGOV-007": RuleSpec(
        rule_id="EGOV-007",
        title="Missing or Bypassable CODEOWNERS Enforcement for Critical Infrastructure Paths",
        severity="HIGH",
        category="Change Governance",
        description="Changes under terraform/, dns/, bgp/, and .github/workflows/ must require mandatory CODEOWNERS approval without admin bypass.",
        remediation="Define explicit security/platform teams in CODEOWNERS for all sensitive directories and enforce ruleset compliance for admins.",
        frameworks=("LS-100", "SOC2 Type II", "ISO 27001"),
    ),
    "EGOV-008": RuleSpec(
        rule_id="EGOV-008",
        title="Permanent, Expired, or Single-Approver Policy Waivers Present",
        severity="CRITICAL",
        category="Exception & Waiver Control",
        description="Policy waivers must be time-bounded (<= 30 days), dual-approved (engineering + security), tied to a tracking ticket, and non-expired.",
        remediation="Revoke expired/permanent waivers immediately and enforce schema-validated JSON waiver files with dual signatures and <= 30d TTL.",
        frameworks=("LS-100", "SOC2 Type II", "PCI-DSS 4.0", "ISO 27001"),
    ),
    "EGOV-009": RuleSpec(
        rule_id="EGOV-009",
        title="Mutable or Short-Retention Governance Audit Logs (< 365 Days / No WORM Object Lock)",
        severity="HIGH",
        category="Audit Immutability",
        description="Governance, VCS, and CI/CD audit trails must stream to WORM/Object-Lock storage with >= 365 days retention and tamper-evident hashing.",
        remediation="Configure S3 Object Lock (Compliance mode) or equivalent immutable SIEM archive with >= 365d retention and daily hash chaining.",
        frameworks=("LS-100", "PCI-DSS 4.0", "SOC2 Type II", "HIPAA"),
    ),
    "EGOV-010": RuleSpec(
        rule_id="EGOV-010",
        title="Unpinned CI/CD Actions or Persistent Shared Runners Lacking Ephemeral Isolation",
        severity="HIGH",
        category="CI/CD Supply Chain",
        description="All third-party workflow actions must be pinned to 40-char commit SHAs and runners must execute in ephemeral single-job sandboxes.",
        remediation="Pin GitHub Actions / CI steps to immutable commit SHAs and migrate persistent self-hosted runners to ephemeral VMs/pods.",
        frameworks=("LS-100", "SLSA v1.0", "NIST CSF 2.0"),
    ),
    "EGOV-011": RuleSpec(
        rule_id="EGOV-011",
        title="CI/CD Pipelines Using Static Cloud Credentials Instead of Short-Lived OIDC Tokens",
        severity="CRITICAL",
        category="Workload Identity",
        description="Deployment pipelines must mint short-lived OIDC tokens (<= 60 min TTL) scoped to repository/environment claims rather than static keys.",
        remediation="Eliminate long-lived cloud secrets from CI vaults and configure OIDC federation restricted to protected production environments.",
        frameworks=("LS-100", "NIST CSF 2.0", "ISO 27001"),
    ),
    "EGOV-012": RuleSpec(
        rule_id="EGOV-012",
        title="Missing Blocking SARIF Security Gate on Pull Request Merge",
        severity="HIGH",
        category="Continuous Enforcement",
        description="Repositories must enforce required SARIF 2.1.0 security checks blocking merge on CRITICAL/HIGH findings.",
        remediation="Require crown_governance_gate_cli.py (--format sarif --fail-on high) as a mandatory branch status check.",
        frameworks=("LS-100", "NIST SSDF", "SOC2 Type II"),
    ),
    "EGOV-013": RuleSpec(
        rule_id="EGOV-013",
        title="Multi-Org Governance Drift or Unmanaged Shadow Repositories Detected",
        severity="HIGH",
        category="Multi-Org Baseline",
        description="Every repository across all enterprise organizations must inherit the central Crown governance ruleset with zero unmanaged shadow repos.",
        remediation="Run automated org baseline reconciliation daily and onboard all shadow repositories under org-level security rulesets.",
        frameworks=("LS-100", "ISO 27001", "NIST CSF 2.0"),
    ),
    "EGOV-014": RuleSpec(
        rule_id="EGOV-014",
        title="Incomplete Multi-Framework Compliance Mapping Across Enterprise Standards",
        severity="MEDIUM",
        category="GRC Mapping",
        description="Enterprise controls must map continuously to SOC2 Type II, ISO 27001, NIST CSF 2.0, and PCI-DSS 4.0.",
        remediation="Enable continuous framework mapping in LS-100 (crown100_enterprise_cli.py) across all required regulatory regimes.",
        frameworks=("LS-100", "SOC2 Type II", "ISO 27001", "PCI-DSS 4.0", "NIST CSF 2.0"),
    ),
    "EGOV-015": RuleSpec(
        rule_id="EGOV-015",
        title="Unmonitored or Persistent Break-Glass Emergency Accounts (> 4 Hour TTL)",
        severity="HIGH",
        category="Emergency Access",
        description="Break-glass emergency privileges must auto-expire within <= 4 hours and fire immediate real-time SIEM/PagerDuty alerts.",
        remediation="Use JIT privileged elevation with automatic 4-hour expiry and mandatory out-of-band alerting on every activation.",
        frameworks=("LS-100", "SOC2 Type II", "ISO 27001", "HIPAA"),
    ),
    "EGOV-016": RuleSpec(
        rule_id="EGOV-016",
        title="Overdue Quarterly Access Recertification or Stale Inactive Accounts (> 60 Days)",
        severity="MEDIUM",
        category="Access Hygiene",
        description="All 200 seats require access recertification <= 90 days and automatic suspension of accounts inactive > 60 days.",
        remediation="Automate 60-day inactivity suspension in IdP and complete quarterly manager access attestations.",
        frameworks=("LS-100", "SOC2 Type II", "ISO 27001", "PCI-DSS 4.0"),
    ),
    "EGOV-017": RuleSpec(
        rule_id="EGOV-017",
        title="Production Releases Missing Cryptographic SHA-256 Attestation Evidence Bundle",
        severity="HIGH",
        category="Release Integrity",
        description="Every production release must attach a deterministic SHA-256 evidence digest and signed governance attestation bundle.",
        remediation="Archive signed JSON + SARIF 2.1.0 attestation manifests from crown_governance_gate_cli.py per release tag.",
        frameworks=("LS-100", "SLSA v1.0", "SOC2 Type II"),
    ),
    "EGOV-018": RuleSpec(
        rule_id="EGOV-018",
        title="Missing Sub-Processor Risk Register or Overdue Annual Penetration Test",
        severity="MEDIUM",
        category="Third-Party & Assurance",
        description="Enterprise programs must maintain a reviewed vendor/sub-processor register and external penetration test evidence <= 365 days old.",
        remediation="Update the vendor risk register quarterly and schedule annual third-party penetration testing with remediated findings.",
        frameworks=("LS-100", "SOC2 Type II", "EU GDPR", "PCI-DSS 4.0"),
    ),
    "EGOV-019": RuleSpec(
        rule_id="EGOV-019",
        title="Over-Privileged Automation/AI Bot Tokens With Persistent Write Access (> 90d TTL)",
        severity="HIGH",
        category="Machine Identity Governance",
        description="Automation and AI agent tokens touching infrastructure repos must use scoped GitHub Apps or fine-grained tokens with <= 90-day TTL and zero direct push to main.",
        remediation="Replace personal access tokens with short-lived GitHub App installation tokens restricted to PR-only workflows.",
        frameworks=("LS-100", "OWASP LLM Top 10", "NIST CSF 2.0"),
    ),
    "EGOV-020": RuleSpec(
        rule_id="EGOV-020",
        title="Missing Executive Remediation SLA Tracking (Critical <= 24h, High <= 7d) or Board Scorecard",
        severity="MEDIUM",
        category="Executive Governance",
        description="Enterprise DevSecOps governance requires enforced MTTR SLAs (Critical <= 24h, High <= 7d) and automated quarterly executive scorecards.",
        remediation="Configure automated SLA escalation and export quarterly LS-100 Crown Suite scorecards to leadership.",
        frameworks=("LS-100", "NIST CSF 2.0", "ISO 27001"),
    ),
}


def _make_finding(
    rule_id: str,
    resource: str,
    message: str,
    evidence: str,
    file_path: str = "governance/enterprise_posture.json",
    line: int = 1,
) -> AuditFinding:
    spec = EGOV_RULES[rule_id]
    return AuditFinding(
        rule_id=spec.rule_id,
        pillar="enterprise_governance",
        title=spec.title,
        severity=spec.severity,
        category=spec.category,
        resource=resource,
        message=message,
        evidence=evidence,
        remediation=spec.remediation,
        file_path=file_path,
        line=line,
        references=list(spec.frameworks),
    )


def audit_enterprise_governance(config: dict[str, Any], reference_date: str = "2026-12-10") -> dict[str, Any]:
    """Run all 20 deterministic Enterprise 200-Seat Governance rules (EGOV-001..EGOV-020)."""
    findings: list[AuditFinding] = []
    gov = config.get("governance", config)
    today = date.fromisoformat(reference_date)

    # EGOV-001: 200-seat license cap & entitlement signature
    lic = gov.get("licensing", {}) or {}
    seat_cap = int(lic.get("licensed_seats", 200) or 200)
    active_seats = int(lic.get("active_seats", 0) or 0)
    sig_valid = bool(lic.get("entitlement_signature_valid", False))
    if active_seats > seat_cap or not sig_valid:
        findings.append(
            _make_finding(
                "EGOV-001",
                "enterprise.licensing.seats",
                "Active seat count exceeds licensed 200-seat cap or entitlement signature is unverified.",
                f"active_seats={active_seats}, licensed_seats={seat_cap}, signature_valid={sig_valid}",
                "governance/license_entitlement.json",
                1,
            )
        )

    # EGOV-002: SSO & SCIM deprovisioning <= 60 min
    idp = gov.get("identity", {}) or {}
    if (
        not bool(idp.get("sso_enforced", False))
        or not bool(idp.get("scim_enabled", False))
        or int(idp.get("deprovision_sla_minutes", 999) or 999) > 60
    ):
        findings.append(
            _make_finding(
                "EGOV-002",
                "enterprise.identity.sso_scim",
                "Enterprise SSO is not enforced or SCIM 2.0 offboarding exceeds 60 minutes.",
                f"sso_enforced={idp.get('sso_enforced', False)}, scim_enabled={idp.get('scim_enabled', False)}, deprovision_sla_minutes={idp.get('deprovision_sla_minutes')}",
                "governance/identity.json",
                1,
            )
        )

    # EGOV-003: Hardware FIDO2/WebAuthn MFA for privileged admins
    if not bool(idp.get("admin_fido2_hardware_mfa", False)):
        findings.append(
            _make_finding(
                "EGOV-003",
                "enterprise.identity.privileged_mfa",
                "Privileged administrators are not required to authenticate with FIDO2/WebAuthn hardware MFA.",
                f"admin_fido2_hardware_mfa={idp.get('admin_fido2_hardware_mfa', False)}",
                "governance/identity.json",
                6,
            )
        )

    # EGOV-004: No wildcard admin roles + Separation of Duties
    rbac = gov.get("rbac", {}) or {}
    if bool(rbac.get("wildcard_admin_roles_present", True)) or not bool(rbac.get("separation_of_duties_enforced", False)):
        findings.append(
            _make_finding(
                "EGOV-004",
                "enterprise.rbac.sod",
                "Wildcard administrator roles exist or Separation of Duties (author != approver != deployer) is not enforced.",
                f"wildcard_admin_roles_present={rbac.get('wildcard_admin_roles_present', True)}, separation_of_duties_enforced={rbac.get('separation_of_duties_enforced', False)}",
                "governance/rbac.json",
                1,
            )
        )

    # EGOV-005: Branch protection (>= 2 reviews, dismiss stale, no force-push)
    bp = gov.get("branch_protection", {}) or {}
    if (
        int(bp.get("required_approving_reviews", 0) or 0) < 2
        or not bool(bp.get("dismiss_stale_reviews", False))
        or bool(bp.get("allow_force_pushes", True))
    ):
        findings.append(
            _make_finding(
                "EGOV-005",
                "vcs.branch_protection.main",
                "Protected branch ruleset allows <2 approvals, keeps stale reviews, or permits force-pushes.",
                f"required_approving_reviews={bp.get('required_approving_reviews', 0)}, dismiss_stale_reviews={bp.get('dismiss_stale_reviews', False)}, allow_force_pushes={bp.get('allow_force_pushes', True)}",
                "governance/vcs_rulesets.json",
                1,
            )
        )

    # EGOV-006: Signed commits & tags required
    if not bool(bp.get("require_signed_commits", False)) or not bool(bp.get("require_signed_tags", False)):
        findings.append(
            _make_finding(
                "EGOV-006",
                "vcs.branch_protection.signatures",
                "Cryptographically signed commits or release tags are not mandatory on protected branches.",
                f"require_signed_commits={bp.get('require_signed_commits', False)}, require_signed_tags={bp.get('require_signed_tags', False)}",
                "governance/vcs_rulesets.json",
                8,
            )
        )

    # EGOV-007: CODEOWNERS enforcement on critical paths without admin bypass
    co = gov.get("codeowners", {}) or {}
    covered_paths = set(co.get("protected_paths", []) or [])
    missing_paths = [p for p in SENSITIVE_CODEOWNERS_PATHS if p not in covered_paths]
    if not bool(co.get("enforced", False)) or bool(co.get("admin_bypass_allowed", True)) or missing_paths:
        findings.append(
            _make_finding(
                "EGOV-007",
                "vcs.codeowners",
                "CODEOWNERS enforcement is disabled, bypassable by admins, or misses sensitive infrastructure paths.",
                f"enforced={co.get('enforced', False)}, admin_bypass_allowed={co.get('admin_bypass_allowed', True)}, missing_paths={missing_paths}",
                ".github/CODEOWNERS",
                1,
            )
        )

    # EGOV-008: Time-bounded dual-approval policy waivers (<= 30 days, non-expired)
    waivers = gov.get("policy_waivers", []) or []
    for w in waivers:
        wid = str(w.get("waiver_id", "unknown"))
        approvers = w.get("approvers", []) or []
        ticket = str(w.get("ticket_id", "")).strip()
        comp_ctrl = str(w.get("compensating_control", "")).strip()
        exp_str = str(w.get("expires_on", "")).strip()
        created_str = str(w.get("created_on", reference_date)).strip()
        permanent = bool(w.get("permanent", False))
        invalid_expiry = False
        duration_days = 999
        expired = False
        if not exp_str:
            invalid_expiry = True
        else:
            try:
                exp_dt = date.fromisoformat(exp_str)
                crt_dt = date.fromisoformat(created_str)
                duration_days = (exp_dt - crt_dt).days
                expired = exp_dt < today
            except ValueError:
                invalid_expiry = True
        if permanent or invalid_expiry or expired or duration_days > 30 or len(set(approvers)) < 2 or not ticket or not comp_ctrl:
            findings.append(
                _make_finding(
                    "EGOV-008",
                    f"governance.waiver.{wid}",
                    f"Policy waiver '{wid}' is permanent, expired, exceeds 30 days, or lacks dual approval/ticket/compensating control.",
                    f"permanent={permanent}, expired={expired}, duration_days={duration_days}, approvers={len(set(approvers))}, ticket={ticket!r}",
                    "governance/waivers.json",
                    1,
                )
            )

    # EGOV-009: Immutable WORM audit logs >= 365 days & hash chaining
    audit_log = gov.get("audit_logging", {}) or {}
    if (
        not bool(audit_log.get("worm_object_lock", False))
        or int(audit_log.get("retention_days", 0) or 0) < 365
        or not bool(audit_log.get("hash_chaining_enabled", False))
    ):
        findings.append(
            _make_finding(
                "EGOV-009",
                "enterprise.audit_logging",
                "Governance audit trail lacks WORM Object Lock, >=365-day retention, or hash chaining.",
                f"worm_object_lock={audit_log.get('worm_object_lock', False)}, retention_days={audit_log.get('retention_days', 0)}, hash_chaining={audit_log.get('hash_chaining_enabled', False)}",
                "governance/audit_logging.json",
                1,
            )
        )

    # EGOV-010: Pinned CI actions (40-hex SHA) & ephemeral runners
    cicd = gov.get("cicd", {}) or {}
    actions = cicd.get("workflow_actions", []) or []
    unpinned_actions = [
        str(a.get("uses", ""))
        for a in actions
        if "@" not in str(a.get("uses", "")) or not SHA_40_RE.match(str(a.get("uses", "")).rsplit("@", 1)[-1])
    ]
    if unpinned_actions or not bool(cicd.get("ephemeral_runners_only", False)):
        findings.append(
            _make_finding(
                "EGOV-010",
                "cicd.runners_and_actions",
                "CI workflows use unpinned action refs or persistent non-ephemeral runners.",
                f"unpinned_actions={unpinned_actions}, ephemeral_runners_only={cicd.get('ephemeral_runners_only', False)}",
                ".github/workflows/ci.yml",
                1,
            )
        )

    # EGOV-011: OIDC deployment identity (<= 60m) vs static secrets
    if bool(cicd.get("static_cloud_secrets_present", True)) or not bool(cicd.get("oidc_federation_enforced", False)) or int(cicd.get("oidc_max_ttl_minutes", 999) or 999) > 60:
        findings.append(
            _make_finding(
                "EGOV-011",
                "cicd.workload_identity",
                "Deployment pipelines rely on static cloud secrets or exceed 60-minute OIDC session TTL.",
                f"static_secrets={cicd.get('static_cloud_secrets_present', True)}, oidc_enforced={cicd.get('oidc_federation_enforced', False)}, oidc_ttl={cicd.get('oidc_max_ttl_minutes')}",
                ".github/workflows/deploy.yml",
                1,
            )
        )

    # EGOV-012: Blocking SARIF security gate on merge
    if not bool(cicd.get("sarif_gate_blocking_merge", False)):
        findings.append(
            _make_finding(
                "EGOV-012",
                "cicd.sarif_gate",
                "OASIS SARIF 2.1.0 security gate is not enforced as a required blocking merge check.",
                f"sarif_gate_blocking_merge={cicd.get('sarif_gate_blocking_merge', False)}",
                ".github/workflows/security-gate.yml",
                1,
            )
        )

    # EGOV-013: Multi-org baseline drift & shadow repositories
    multi_org = gov.get("multi_org", {}) or {}
    shadow_repos = int(multi_org.get("unmanaged_shadow_repos", 0) or 0)
    if shadow_repos > 0 or not bool(multi_org.get("central_ruleset_synced", False)):
        findings.append(
            _make_finding(
                "EGOV-013",
                "enterprise.multi_org.baseline",
                "Unmanaged shadow repositories detected or central organization rulesets have drifted.",
                f"unmanaged_shadow_repos={shadow_repos}, central_ruleset_synced={multi_org.get('central_ruleset_synced', False)}",
                "governance/multi_org.json",
                1,
            )
        )

    # EGOV-014: Continuous compliance framework mapping
    mapped_fw = set(gov.get("mapped_frameworks", []) or [])
    missing_fw = sorted(REQUIRED_FRAMEWORKS - mapped_fw)
    if missing_fw:
        findings.append(
            _make_finding(
                "EGOV-014",
                "enterprise.grc.frameworks",
                "Continuous compliance mapping omits required enterprise regulatory frameworks.",
                f"missing_frameworks={missing_fw}",
                "governance/compliance_map.json",
                1,
            )
        )

    # EGOV-015: Break-glass JIT expiry <= 4h & real-time SIEM alert
    bg = gov.get("break_glass", {}) or {}
    if int(bg.get("max_ttl_hours", 999) or 999) > 4 or not bool(bg.get("realtime_siem_alert", False)):
        findings.append(
            _make_finding(
                "EGOV-015",
                "enterprise.break_glass",
                "Break-glass emergency access exceeds 4-hour auto-expiry or lacks real-time SIEM alerting.",
                f"max_ttl_hours={bg.get('max_ttl_hours')}, realtime_siem_alert={bg.get('realtime_siem_alert', False)}",
                "governance/break_glass.json",
                1,
            )
        )

    # EGOV-016: Quarterly recertification <= 90d & inactive account sweep <= 60d
    hygiene = gov.get("access_hygiene", {}) or {}
    if int(hygiene.get("days_since_recertification", 999) or 999) > 90 or int(hygiene.get("stale_accounts_over_60d", 0) or 0) > 0:
        findings.append(
            _make_finding(
                "EGOV-016",
                "enterprise.access_hygiene",
                "Quarterly access recertification is overdue (>90d) or stale accounts inactive >60 days remain enabled.",
                f"days_since_recertification={hygiene.get('days_since_recertification')}, stale_accounts_over_60d={hygiene.get('stale_accounts_over_60d')}",
                "governance/access_review.json",
                1,
            )
        )

    # EGOV-017: Release SHA-256 attestation bundle
    rel = gov.get("release_attestation", {}) or {}
    if not bool(rel.get("sha256_manifest_attached", False)) or not bool(rel.get("signed_attestation_verified", False)):
        findings.append(
            _make_finding(
                "EGOV-017",
                "enterprise.release.attestation",
                "Production releases lack attached SHA-256 evidence digest or signed attestation verification.",
                f"sha256_manifest_attached={rel.get('sha256_manifest_attached', False)}, signed_attestation_verified={rel.get('signed_attestation_verified', False)}",
                "governance/releases.json",
                1,
            )
        )

    # EGOV-018: Vendor risk register & annual pentest <= 365d
    assurance = gov.get("assurance", {}) or {}
    if not bool(assurance.get("vendor_register_current", False)) or int(assurance.get("days_since_pentest", 999) or 999) > 365:
        findings.append(
            _make_finding(
                "EGOV-018",
                "enterprise.assurance.vendor_pentest",
                "Sub-processor vendor register is stale or annual external penetration test is overdue (>365 days).",
                f"vendor_register_current={assurance.get('vendor_register_current', False)}, days_since_pentest={assurance.get('days_since_pentest')}",
                "governance/assurance.json",
                1,
            )
        )

    # EGOV-019: Scoped bot / AI automation tokens (TTL <= 90d, no direct push to main)
    bots = gov.get("automation_tokens", []) or []
    for bot in bots:
        bname = str(bot.get("name", "bot"))
        ttl_days = int(bot.get("ttl_days", 999) or 999)
        direct_push = bool(bot.get("direct_push_main", False))
        scoped = bool(bot.get("fine_grained_or_app_token", False))
        if ttl_days > 90 or direct_push or not scoped:
            findings.append(
                _make_finding(
                    "EGOV-019",
                    f"enterprise.bot_token.{bname}",
                    f"Automation/AI token '{bname}' has excessive TTL (>90d), direct push to main, or unscoped permissions.",
                    f"ttl_days={ttl_days}, direct_push_main={direct_push}, fine_grained_or_app_token={scoped}",
                    "governance/bot_tokens.json",
                    1,
                )
            )

    # EGOV-020: Executive SLA tracking (Critical <= 24h, High <= 7d) & quarterly board scorecard
    exec_gov = gov.get("executive_reporting", {}) or {}
    if (
        int(exec_gov.get("critical_mttr_sla_hours", 999) or 999) > 24
        or int(exec_gov.get("high_mttr_sla_days", 999) or 999) > 7
        or not bool(exec_gov.get("quarterly_board_scorecard_enabled", False))
    ):
        findings.append(
            _make_finding(
                "EGOV-020",
                "enterprise.executive.sla_scorecard",
                "Remediation SLAs exceed Critical<=24h / High<=7d targets or quarterly board scorecard export is disabled.",
                f"critical_mttr_sla_hours={exec_gov.get('critical_mttr_sla_hours')}, high_mttr_sla_days={exec_gov.get('high_mttr_sla_days')}, scorecard={exec_gov.get('quarterly_board_scorecard_enabled', False)}",
                "governance/executive_kpis.json",
                1,
            )
        )

    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id, f.resource))
    score = _compute_pillar_score(findings)
    digest = hashlib.sha256(
        json.dumps([f.to_dict() for f in findings], sort_keys=True).encode("utf-8")
    ).hexdigest()

    return {
        "pillar": "enterprise_governance",
        "tool_alignment": "LS-100 ($699 100th Centennial 200-Seat Crown Suite) / tool_207",
        "rules_evaluated": len(EGOV_RULES),
        "finding_count": len(findings),
        "score": score,
        "evidence_digest": digest,
        "findings": [f.to_dict() for f in findings],
    }


def _compute_pillar_score(findings: list[AuditFinding]) -> int:
    penalty = 0
    seen_rules: set[str] = set()
    weights = {"CRITICAL": 12, "HIGH": 7, "MEDIUM": 4, "LOW": 2}
    for f in findings:
        if f.rule_id not in seen_rules:
            penalty += weights.get(f.severity, 3)
            seen_rules.add(f.rule_id)
    return max(0, 100 - penalty)


def build_hardened_governance_sample() -> dict[str, Any]:
    """Return a hardened 200-seat enterprise governance posture passing all EGOV-001..EGOV-020 rules."""
    return {
        "licensing": {
            "sku": "LS-100-CENTENNIAL-800SKU-200SEAT",
            "licensed_seats": 200,
            "active_seats": 184,
            "entitlement_signature_valid": True,
        },
        "identity": {
            "sso_enforced": True,
            "scim_enabled": True,
            "deprovision_sla_minutes": 15,
            "admin_fido2_hardware_mfa": True,
        },
        "rbac": {
            "wildcard_admin_roles_present": False,
            "separation_of_duties_enforced": True,
        },
        "branch_protection": {
            "required_approving_reviews": 2,
            "dismiss_stale_reviews": True,
            "allow_force_pushes": False,
            "require_signed_commits": True,
            "require_signed_tags": True,
        },
        "codeowners": {
            "enforced": True,
            "admin_bypass_allowed": False,
            "protected_paths": ["terraform/", "dns/", "bgp/", ".github/workflows/", "policies/"],
        },
        "policy_waivers": [
            {
                "waiver_id": "WVR-2026-041",
                "approvers": ["vp-platform@enterprise.example", "ciso-office@enterprise.example"],
                "ticket_id": "SEC-4821",
                "compensating_control": "Isolated staging VLAN with egress deny-all firewall rule",
                "created_on": "2026-12-01",
                "expires_on": "2026-12-25",
                "permanent": False,
            }
        ],
        "audit_logging": {
            "worm_object_lock": True,
            "retention_days": 730,
            "hash_chaining_enabled": True,
        },
        "cicd": {
            "workflow_actions": [
                {"uses": "actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11"},
                {"uses": "github/codeql-action/upload-sarif@2b7a9c1d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b"},
            ],
            "ephemeral_runners_only": True,
            "static_cloud_secrets_present": False,
            "oidc_federation_enforced": True,
            "oidc_max_ttl_minutes": 30,
            "sarif_gate_blocking_merge": True,
        },
        "multi_org": {
            "unmanaged_shadow_repos": 0,
            "central_ruleset_synced": True,
        },
        "mapped_frameworks": [
            "SOC2 Type II",
            "ISO 27001",
            "NIST CSF 2.0",
            "PCI-DSS 4.0",
            "HIPAA",
            "EU GDPR",
            "OWASP LLM Top 10",
        ],
        "break_glass": {
            "max_ttl_hours": 2,
            "realtime_siem_alert": True,
        },
        "access_hygiene": {
            "days_since_recertification": 32,
            "stale_accounts_over_60d": 0,
        },
        "release_attestation": {
            "sha256_manifest_attached": True,
            "signed_attestation_verified": True,
        },
        "assurance": {
            "vendor_register_current": True,
            "days_since_pentest": 118,
        },
        "automation_tokens": [
            {
                "name": "terraform-pr-bot",
                "ttl_days": 30,
                "direct_push_main": False,
                "fine_grained_or_app_token": True,
            }
        ],
        "executive_reporting": {
            "critical_mttr_sla_hours": 12,
            "high_mttr_sla_days": 5,
            "quarterly_board_scorecard_enabled": True,
        },
    }


def build_vulnerable_governance_sample() -> dict[str, Any]:
    """Return a vulnerable enterprise governance posture triggering all 20 EGOV rules."""
    return {
        "licensing": {
            "sku": "LS-100-CENTENNIAL-800SKU-200SEAT",
            "licensed_seats": 200,
            "active_seats": 227,
            "entitlement_signature_valid": False,
        },
        "identity": {
            "sso_enforced": False,
            "scim_enabled": False,
            "deprovision_sla_minutes": 1440,
            "admin_fido2_hardware_mfa": False,
        },
        "rbac": {
            "wildcard_admin_roles_present": True,
            "separation_of_duties_enforced": False,
        },
        "branch_protection": {
            "required_approving_reviews": 1,
            "dismiss_stale_reviews": False,
            "allow_force_pushes": True,
            "require_signed_commits": False,
            "require_signed_tags": False,
        },
        "codeowners": {
            "enforced": False,
            "admin_bypass_allowed": True,
            "protected_paths": ["terraform/"],
        },
        "policy_waivers": [
            {
                "waiver_id": "WVR-LEGACY-001",
                "approvers": ["solo-dev@legacy.example"],
                "ticket_id": "",
                "compensating_control": "",
                "created_on": "2025-01-01",
                "expires_on": "2026-01-01",
                "permanent": True,
            }
        ],
        "audit_logging": {
            "worm_object_lock": False,
            "retention_days": 30,
            "hash_chaining_enabled": False,
        },
        "cicd": {
            "workflow_actions": [{"uses": "actions/checkout@v4"}],
            "ephemeral_runners_only": False,
            "static_cloud_secrets_present": True,
            "oidc_federation_enforced": False,
            "oidc_max_ttl_minutes": 480,
            "sarif_gate_blocking_merge": False,
        },
        "multi_org": {
            "unmanaged_shadow_repos": 14,
            "central_ruleset_synced": False,
        },
        "mapped_frameworks": ["SOC2 Type II"],
        "break_glass": {
            "max_ttl_hours": 48,
            "realtime_siem_alert": False,
        },
        "access_hygiene": {
            "days_since_recertification": 210,
            "stale_accounts_over_60d": 19,
        },
        "release_attestation": {
            "sha256_manifest_attached": False,
            "signed_attestation_verified": False,
        },
        "assurance": {
            "vendor_register_current": False,
            "days_since_pentest": 540,
        },
        "automation_tokens": [
            {
                "name": "legacy-deploy-pat",
                "ttl_days": 365,
                "direct_push_main": True,
                "fine_grained_or_app_token": False,
            }
        ],
        "executive_reporting": {
            "critical_mttr_sla_hours": 96,
            "high_mttr_sla_days": 30,
            "quarterly_board_scorecard_enabled": False,
        },
    }
