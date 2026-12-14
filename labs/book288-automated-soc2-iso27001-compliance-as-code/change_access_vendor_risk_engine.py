#!/usr/bin/env python3
"""
Book288 Companion Lab -- Module 3: SDLC Change-Control Gate, Quarterly Access Review & Risk Register Engine.
Automates CC8.1 / A.8.32 PR Segregation-of-Duties (SoD) verification, CC6.2 / A.5.18 HRIS-to-Entitlement
ghost-account detection, and ISO 27001 Clause 6.1.2 / SOC 2 CC3.2 & CC9.2 quantitative risk & vendor scoring.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class PullRequestChange:
    pr_id: str
    author: str
    approver: str | None
    ticket_id: str | None
    ci_passed: bool
    sast_passed: bool
    commit_signed: bool
    is_emergency_hotfix: bool = False
    retro_review_hours: float | None = None


class SDLCChangeControlGate:
    """CC8.1 / ISO A.8.32 automated change-management & Segregation-of-Duties (SoD) gate."""

    TICKET_RE = re.compile(r"^[A-Z]{2,10}-\d{1,7}$")

    @classmethod
    def evaluate_change(cls, pr: PullRequestChange) -> dict[str, Any]:
        violations: list[str] = []
        if not pr.ticket_id or not cls.TICKET_RE.match(pr.ticket_id.strip()):
            violations.append("missing_or_invalid_change_ticket")
        if not pr.commit_signed:
            violations.append("unsigned_commit")
        if not pr.ci_passed or not pr.sast_passed:
            violations.append("ci_or_sast_gate_failed")
        if pr.is_emergency_hotfix:
            if pr.retro_review_hours is None or pr.retro_review_hours > 24.0:
                violations.append("emergency_hotfix_missing_24h_retro_review")
            if pr.approver and pr.approver.strip().lower() == pr.author.strip().lower():
                violations.append("self_approval_sod_violation")
        else:
            if not pr.approver or not pr.approver.strip():
                violations.append("missing_independent_approver")
            elif pr.approver.strip().lower() == pr.author.strip().lower():
                violations.append("self_approval_sod_violation")
        return {
            "pr_id": pr.pr_id,
            "compliant": len(violations) == 0,
            "soc2": "CC8.1",
            "iso27001": "A.8.32",
            "violations": violations,
        }


class QuarterlyAccessReviewEngine:
    """CC6.2 / ISO A.5.18 automated HRIS vs. Cloud/IdP entitlement reconciler."""

    PRIVILEGED_ROLES = frozenset({"prod-admin", "db-superuser", "iam-owner", "billing-root"})

    @classmethod
    def reconcile(
        cls,
        *,
        hris_roster: dict[str, dict[str, Any]],
        entitlements: list[dict[str, Any]],
        now_day: int,
        max_review_age_days: int = 90,
    ) -> dict[str, Any]:
        ghost_accounts: list[dict[str, Any]] = []
        terminated_active: list[dict[str, Any]] = []
        overdue_reviews: list[dict[str, Any]] = []
        sod_conflicts: list[dict[str, Any]] = []

        roles_by_user: dict[str, set[str]] = {}
        for ent in entitlements:
            uid = ent["user_id"]
            role = ent["role"]
            roles_by_user.setdefault(uid, set()).add(role)
            hr = hris_roster.get(uid)
            if hr is None:
                ghost_accounts.append(ent)
                continue
            if hr.get("status") == "terminated":
                term_hours = ent.get("hours_since_termination", 999)
                if term_hours > 24 or ent.get("active", True):
                    terminated_active.append({"user_id": uid, "role": role, "hours_since_termination": term_hours})
            last_rev = ent.get("last_reviewed_day")
            if last_rev is None or (now_day - int(last_rev)) > max_review_age_days:
                overdue_reviews.append({"user_id": uid, "role": role, "days_since_review": None if last_rev is None else now_day - int(last_rev)})

        for uid, roles in roles_by_user.items():
            if "code-author" in roles and "prod-release-approver" in roles:
                sod_conflicts.append({"user_id": uid, "conflict": "code-author + prod-release-approver"})
            if "vendor-creator" in roles and "payment-approver" in roles:
                sod_conflicts.append({"user_id": uid, "conflict": "vendor-creator + payment-approver"})

        clean = not (ghost_accounts or terminated_active or overdue_reviews or sod_conflicts)
        return {
            "compliant": clean,
            "ghost_accounts": ghost_accounts,
            "terminated_active": terminated_active,
            "overdue_reviews": overdue_reviews,
            "sod_conflicts": sod_conflicts,
            "total_entitlements_checked": len(entitlements),
        }


class VendorAndRiskRegisterEngine:
    """ISO 27001 Clause 6.1.2 / SOC 2 CC3.2 & CC9.2 quantitative risk register & subprocessor tiering."""

    @staticmethod
    def score_risk(
        *,
        risk_id: str,
        likelihood: int,
        impact: int,
        control_reduction: float = 0.0,
        exec_signed: bool = False,
    ) -> dict[str, Any]:
        if not (1 <= likelihood <= 5) or not (1 <= impact <= 5):
            raise ValueError("likelihood and impact must be integers in 1..5")
        if not (0.0 <= control_reduction <= 0.9):
            raise ValueError("control_reduction must be in [0.0, 0.9]")
        inherent = likelihood * impact
        residual = round(inherent * (1.0 - control_reduction), 2)
        if residual >= 15:
            band = "CRITICAL"
        elif residual >= 10:
            band = "HIGH"
        elif residual >= 5:
            band = "MEDIUM"
        else:
            band = "LOW"
        compliant = True
        if band in ("CRITICAL", "HIGH") and not exec_signed:
            compliant = False
        return {
            "risk_id": risk_id,
            "inherent_score": inherent,
            "residual_score": residual,
            "residual_band": band,
            "exec_signed": exec_signed,
            "treatment_compliant": compliant,
        }

    @staticmethod
    def evaluate_vendor(
        *,
        vendor_name: str,
        tier: int,
        has_soc2_or_iso: bool,
        has_signed_dpa: bool,
        days_since_review: int,
    ) -> dict[str, Any]:
        if tier not in (1, 2, 3):
            raise ValueError("tier must be 1 (Critical), 2 (Important), or 3 (Low)")
        gaps: list[str] = []
        if tier == 1:
            if not has_soc2_or_iso:
                gaps.append("missing_soc2_or_iso27001_report")
            if not has_signed_dpa:
                gaps.append("missing_signed_dpa")
            if days_since_review > 365:
                gaps.append("annual_review_overdue")
        elif tier == 2:
            if not has_signed_dpa:
                gaps.append("missing_signed_dpa")
            if days_since_review > 365:
                gaps.append("annual_review_overdue")
        else:
            if days_since_review > 730:
                gaps.append("biennial_review_overdue")
        return {
            "vendor": vendor_name,
            "tier": tier,
            "compliant": len(gaps) == 0,
            "gaps": gaps,
        }
