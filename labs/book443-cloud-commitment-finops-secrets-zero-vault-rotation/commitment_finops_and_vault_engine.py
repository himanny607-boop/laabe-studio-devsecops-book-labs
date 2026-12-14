#!/usr/bin/env python3
"""Savings Plan utilization optimizer, Vault dynamic lease/rotation engine & micro-cent amortization ledger."""
from __future__ import annotations

from typing import Any


class SavingsPlanUtilizationOptimizer:
    """Evaluates Savings Plan / CUD commitment utilization and Effective Savings Rate (ESR)."""

    def evaluate_commitments(
        self,
        commitments: list[dict[str, Any]],
        min_utilization_pct: float = 90.0,
    ) -> dict[str, Any]:
        if not commitments or not (0.0 < min_utilization_pct <= 100.0):
            raise ValueError("Non-empty commitments and valid min_utilization_pct required")

        total_committed_hourly = 0.0
        total_used_hourly = 0.0
        total_ondemand_equiv_hourly = 0.0
        underutilized: list[str] = []

        for c in commitments:
            cid = str(c.get("commitment_id", "")).strip()
            committed = float(c.get("committed_hourly_usd", -1.0))
            used = float(c.get("used_hourly_usd", -1.0))
            ondemand_equiv = float(c.get("ondemand_equiv_hourly_usd", -1.0))
            if not cid or committed <= 0 or used < 0 or used > committed or ondemand_equiv < used:
                raise ValueError("Invalid commitment utilization telemetry record")

            util_pct = (used / committed) * 100.0
            if util_pct < min_utilization_pct:
                underutilized.append(cid)

            total_committed_hourly += committed
            total_used_hourly += used
            total_ondemand_equiv_hourly += ondemand_equiv

        overall_util_pct = round((total_used_hourly / total_committed_hourly) * 100.0, 2)
        net_savings_hourly = total_ondemand_equiv_hourly - total_committed_hourly
        esr_pct = round((net_savings_hourly / total_ondemand_equiv_hourly) * 100.0, 2)
        return {
            "commitments_audited": len(commitments),
            "committed_hourly_usd": round(total_committed_hourly, 2),
            "ondemand_equiv_hourly_usd": round(total_ondemand_equiv_hourly, 2),
            "net_savings_hourly_usd": round(net_savings_hourly, 2),
            "utilization_pct": overall_util_pct,
            "effective_savings_rate_pct": esr_pct,
            "underutilized_commitments": underutilized,
            "commitment_healthy": len(underutilized) == 0 and esr_pct >= 28.0,
        }


class VaultDynamicLeaseAndRotationEngine:
    """Validates Vault dynamic lease TTLs, rotation ages, and zero static credential drift."""

    def evaluate_leases(
        self,
        leases: list[dict[str, Any]],
        max_lease_minutes: int = 60,
        max_rotation_days: int = 30,
    ) -> dict[str, Any]:
        if not leases or max_lease_minutes <= 0 or max_rotation_days <= 0:
            raise ValueError("Non-empty leases and positive TTL/rotation limits required")

        non_compliant: list[str] = []
        static_count = 0
        for item in leases:
            mount = str(item.get("mount_path", "")).strip()
            ttl_m = int(item.get("lease_ttl_minutes", -1))
            rot_d = int(item.get("days_since_rotation", -1))
            is_dynamic = bool(item.get("is_dynamic_oidc_or_vault", False))
            if not mount or ttl_m <= 0 or rot_d < 0:
                raise ValueError("Invalid Vault lease telemetry record")
            if not is_dynamic:
                static_count += 1
            if not is_dynamic or ttl_m > max_lease_minutes or rot_d > max_rotation_days:
                non_compliant.append(mount)

        return {
            "mounts_evaluated": len(leases),
            "static_credential_mounts": static_count,
            "non_compliant_mounts": non_compliant,
            "secrets_zero_compliant": len(non_compliant) == 0 and static_count == 0,
        }


class CommitmentChargebackAndAmortizationLedger:
    """Allocates amortized Savings Plan / CUD discounts in exact integer micro-cents (zero imbalance)."""

    def reconcile_amortized_spend(
        self,
        total_amortized_usd: float,
        team_usage: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if total_amortized_usd <= 0 or not team_usage:
            raise ValueError("Positive total_amortized_usd and non-empty team_usage required")

        total_micro_cents = int(round(total_amortized_usd * 1_000_000))
        total_weight = sum(float(t.get("consumed_compute_units", 0.0)) for t in team_usage)
        if total_weight <= 0:
            raise ValueError("Total consumed_compute_units must be positive")

        allocations: dict[str, int] = {}
        allocated = 0
        for idx, t in enumerate(team_usage):
            team = str(t.get("team", "")).strip()
            units = float(t.get("consumed_compute_units", -1.0))
            if not team or units < 0:
                raise ValueError("Each team requires non-empty name and consumed_compute_units >= 0")
            if idx < len(team_usage) - 1:
                share = int((units / total_weight) * total_micro_cents)
                allocations[team] = allocations.get(team, 0) + share
                allocated += share
            else:
                remainder = total_micro_cents - allocated
                allocations[team] = allocations.get(team, 0) + remainder
                allocated += remainder

        imbalance = total_micro_cents - sum(allocations.values())
        return {
            "total_micro_cents": total_micro_cents,
            "allocated_micro_cents": sum(allocations.values()),
            "imbalance_micro_cents": imbalance,
            "team_allocations_micro_cents": allocations,
            "reconciled": imbalance == 0,
        }
