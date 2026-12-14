#!/usr/bin/env python3
"""SCIM seat reclamation optimizer, Shadow-IT OAuth risk scorer & micro-cent SaaS chargeback ledger."""
from __future__ import annotations

from typing import Any


class SaasSeatUtilizationAndReclamationEngine:
    """Computes idle-license reclamation, tier downgrades, and net annual SaaS savings."""

    def evaluate_reclamation(
        self,
        apps: list[dict[str, Any]],
        min_utilization_pct: float = 82.0,
    ) -> dict[str, Any]:
        if not apps or min_utilization_pct <= 0:
            raise ValueError("Non-empty apps and positive min_utilization_pct required")

        baseline_annual_usd = 0.0
        optimized_annual_usd = 0.0
        total_purchased = 0
        total_active_or_reclaimed = 0
        underutilized_apps: list[str] = []

        for app in apps:
            name = str(app.get("app_name", "")).strip()
            purchased = int(app.get("purchased_seats", -1))
            active = int(app.get("active_seats", -1))
            reclaimable = int(app.get("reclaimable_seats", -1))
            unit_annual = float(app.get("unit_annual_usd", -1.0))
            downgrade_ratio = float(app.get("downgrade_savings_ratio", 0.0))
            if (
                not name
                or purchased <= 0
                or active < 0
                or reclaimable < 0
                or active + reclaimable > purchased
                or unit_annual <= 0
                or not (0.0 <= downgrade_ratio <= 0.5)
            ):
                raise ValueError("Invalid SaaS seat telemetry record")

            post_reclaim_seats = purchased - reclaimable
            util_pct = (active / post_reclaim_seats) * 100.0 if post_reclaim_seats > 0 else 0.0
            if util_pct < min_utilization_pct:
                underutilized_apps.append(name)

            base_cost = purchased * unit_annual
            opt_cost = post_reclaim_seats * unit_annual * (1.0 - downgrade_ratio)
            baseline_annual_usd += base_cost
            optimized_annual_usd += opt_cost
            total_purchased += purchased
            total_active_or_reclaimed += active

        savings_usd = round(baseline_annual_usd - optimized_annual_usd, 2)
        savings_pct = round((savings_usd / baseline_annual_usd) * 100.0, 2)
        return {
            "apps_evaluated": len(apps),
            "total_purchased_seats": total_purchased,
            "total_active_seats": total_active_or_reclaimed,
            "baseline_annual_usd": round(baseline_annual_usd, 2),
            "optimized_annual_usd": round(optimized_annual_usd, 2),
            "annual_savings_usd": savings_usd,
            "savings_pct": savings_pct,
            "underutilized_apps": underutilized_apps,
            "reclamation_target_met": len(underutilized_apps) == 0 and savings_pct >= 20.0,
        }


class ShadowItAndOauthRiskScorer:
    """Scores unsanctioned SaaS apps, SCIM coverage gaps, and high-scope OAuth grants."""

    def evaluate_identity_hygiene(
        self,
        integrations: list[dict[str, Any]],
        max_scim_lag_min: int = 15,
    ) -> dict[str, Any]:
        if not integrations or max_scim_lag_min <= 0:
            raise ValueError("Non-empty integrations and positive max_scim_lag_min required")

        flagged_apps: list[str] = []
        scim_covered = 0
        sso_covered = 0

        for item in integrations:
            name = str(item.get("app_name", "")).strip()
            has_sso = bool(item.get("sso_enabled"))
            has_scim = bool(item.get("scim_enabled"))
            lag_min = int(item.get("deprovision_lag_min", 999))
            broad_oauth = bool(item.get("unreviewed_broad_oauth"))
            if not name or lag_min < 0:
                raise ValueError("Invalid SaaS identity integration record")
            if has_sso:
                sso_covered += 1
            if has_scim and lag_min <= max_scim_lag_min:
                scim_covered += 1
            if not has_sso or not has_scim or lag_min > max_scim_lag_min or broad_oauth:
                flagged_apps.append(name)

        total = len(integrations)
        sso_pct = round((sso_covered / total) * 100.0, 2)
        scim_pct = round((scim_covered / total) * 100.0, 2)
        return {
            "integrations_audited": total,
            "sso_coverage_pct": sso_pct,
            "scim_sla_coverage_pct": scim_pct,
            "flagged_apps": flagged_apps,
            "hygiene_compliant": len(flagged_apps) == 0,
        }


class SaasChargebackAndRenewalLedger:
    """Allocates enterprise SaaS contract spend in exact integer micro-cents (zero imbalance)."""

    def reconcile_spend(
        self,
        total_contract_usd: float,
        dept_seats: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if total_contract_usd <= 0 or not dept_seats:
            raise ValueError("Positive total_contract_usd and non-empty dept_seats required")

        total_micro_cents = int(round(total_contract_usd * 1_000_000))
        total_seats = sum(float(d.get("seats", 0.0)) for d in dept_seats)
        if total_seats <= 0:
            raise ValueError("Total seat units must be positive")

        allocations: dict[str, int] = {}
        allocated = 0
        for idx, d in enumerate(dept_seats):
            dept = str(d.get("department", "")).strip()
            seats = float(d.get("seats", -1.0))
            if not dept or seats < 0:
                raise ValueError("Each department requires non-empty name and seats >= 0")
            if idx < len(dept_seats) - 1:
                share = int((seats / total_seats) * total_micro_cents)
                allocations[dept] = allocations.get(dept, 0) + share
                allocated += share
            else:
                remainder = total_micro_cents - allocated
                allocations[dept] = allocations.get(dept, 0) + remainder
                allocated += remainder

        imbalance = total_micro_cents - sum(allocations.values())
        return {
            "total_micro_cents": total_micro_cents,
            "allocated_micro_cents": sum(allocations.values()),
            "imbalance_micro_cents": imbalance,
            "department_allocations_micro_cents": allocations,
            "reconciled": imbalance == 0,
        }
