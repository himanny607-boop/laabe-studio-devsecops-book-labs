#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 375 Companion Lab (Lab #140): Seat Reclamation, Shadow AI Discovery & Spend Recovery Engine
Zero third-party dependencies (Python 3.11+ pure stdlib).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


class SaaSBudgetViolationError(ValueError):
    """Raised in strict mode on unapproved Shadow AI spend or offboarded orphan seats."""


@dataclass(frozen=True)
class SeatAssignment:
    user_email: str
    app_name: str
    tier_usd_monthly: float
    days_since_last_login: int
    hr_active: bool
    is_ai_copilot: bool = False
    read_only_usage: bool = False


class SeatUtilizationReclaimer:
    """Identifies orphan, dormant, duplicate-AI, and over-tiered SaaS licenses for automated reclamation."""

    def __init__(self, dormant_days_limit: int = 30) -> None:
        self.dormant_days_limit = dormant_days_limit

    def analyze_seats(self, seats: List[SeatAssignment], strict: bool = False) -> Dict[str, Any]:
        reclaim_candidates: List[Dict[str, Any]] = []
        downgrade_candidates: List[Dict[str, Any]] = []
        ai_copilots_by_user: Dict[str, List[SeatAssignment]] = {}
        monthly_waste_usd = 0.0

        for s in seats:
            if not s.hr_active:
                if strict:
                    raise SaaSBudgetViolationError(f"Offboarded orphan seat still active: {s.user_email} on {s.app_name}")
                reclaim_candidates.append({"user": s.user_email, "app": s.app_name, "reason": "hr_offboarded_orphan", "savings_usd": s.tier_usd_monthly})
                monthly_waste_usd += s.tier_usd_monthly
            elif s.days_since_last_login > self.dormant_days_limit:
                reclaim_candidates.append({"user": s.user_email, "app": s.app_name, "reason": "dormant_over_30d", "savings_usd": s.tier_usd_monthly})
                monthly_waste_usd += s.tier_usd_monthly
            elif s.read_only_usage and s.tier_usd_monthly > 12.0:
                saved = round(s.tier_usd_monthly * 0.65, 2)
                downgrade_candidates.append({"user": s.user_email, "app": s.app_name, "reason": "tier_rightsizing", "savings_usd": saved})
                monthly_waste_usd += saved

            if s.is_ai_copilot and s.hr_active:
                ai_copilots_by_user.setdefault(s.user_email, []).append(s)

        duplicate_ai_waste = 0.0
        for user, cop_list in ai_copilots_by_user.items():
            if len(cop_list) > 1:
                sorted_cops = sorted(cop_list, key=lambda x: x.tier_usd_monthly, reverse=True)
                for extra in sorted_cops[1:]:
                    reclaim_candidates.append({"user": user, "app": extra.app_name, "reason": "duplicate_ai_copilot", "savings_usd": extra.tier_usd_monthly})
                    duplicate_ai_waste += extra.tier_usd_monthly
                    monthly_waste_usd += extra.tier_usd_monthly

        return {
            "total_seats": len(seats),
            "reclaim_count": len(reclaim_candidates),
            "downgrade_count": len(downgrade_candidates),
            "reclaim_candidates": reclaim_candidates,
            "downgrade_candidates": downgrade_candidates,
            "duplicate_ai_waste_usd": round(duplicate_ai_waste, 2),
            "monthly_recoverable_usd": round(monthly_waste_usd, 2),
        }


class ShadowAiDiscoveryClassifier:
    """Classifies discovered OAuth, CASB, and card-ledger AI tools against corporate governance rules."""

    APPROVED_GATEWAYS = frozenset({"corporate-ai-gateway", "bedrock-sso", "azure-openai-enterprise"})
    HIGH_RISK_SHADOW_AI = frozenset({"unvetted-pdf-chat", "personal-chatgpt-plus", "free-code-assistant", "shadow-voice-clone"})

    def classify_app(self, app_slug: str, sso_enabled: bool, soc2_verified: bool, dpa_zero_retention: bool) -> Dict[str, Any]:
        slug = app_slug.lower().strip()
        if slug in self.APPROVED_GATEWAYS and sso_enabled and soc2_verified and dpa_zero_retention:
            return {"app": slug, "verdict": "APPROVED_GATEWAY", "risk_score": 5, "action": "ALLOW"}
        if slug in self.HIGH_RISK_SHADOW_AI or not (soc2_verified and dpa_zero_retention):
            return {"app": slug, "verdict": "SHADOW_AI_HIGH_RISK", "risk_score": 92, "action": "BLOCK_AND_MIGRATE"}
        if not sso_enabled:
            return {"app": slug, "verdict": "UNMANAGED_OAUTH_APP", "risk_score": 68, "action": "RESTRICT_AND_ENFORCE_SSO"}
        return {"app": slug, "verdict": "DUPLICATE_REDUNDANT", "risk_score": 40, "action": "CONSOLIDATE"}


class SaaSSpendRecoveryCalculator:
    """Models baseline vs FinOps-governed monthly/annual SaaS + Shadow AI TCO."""

    def evaluate_recovery(
        self,
        total_employees: int,
        monthly_saas_spend_usd: float,
        monthly_shadow_ai_spend_usd: float,
        dormant_reclaim_pct: float = 22.0,
        tier_rightsize_pct: float = 10.0,
        shadow_ai_consolidation_savings_pct: float = 55.0,
    ) -> Dict[str, Any]:
        baseline_total = round(monthly_saas_spend_usd + monthly_shadow_ai_spend_usd, 2)
        saas_saved = monthly_saas_spend_usd * ((dormant_reclaim_pct + tier_rightsize_pct) / 100.0)
        ai_saved = monthly_shadow_ai_spend_usd * (shadow_ai_consolidation_savings_pct / 100.0)
        monthly_savings = round(min(baseline_total, saas_saved + ai_saved), 2)
        optimized_total = round(max(0.0, baseline_total - monthly_savings), 2)
        recovery_pct = round((monthly_savings / baseline_total) * 100.0, 2) if baseline_total > 0 else 0.0
        per_emp_before = round(baseline_total / max(1, total_employees), 2)
        per_emp_after = round(optimized_total / max(1, total_employees), 2)
        return {
            "baseline_monthly_usd": baseline_total,
            "optimized_monthly_usd": optimized_total,
            "monthly_savings_usd": monthly_savings,
            "annual_savings_usd": round(monthly_savings * 12.0, 2),
            "recovery_pct": recovery_pct,
            "spend_per_employee_before_usd": per_emp_before,
            "spend_per_employee_after_usd": per_emp_after,
        }
