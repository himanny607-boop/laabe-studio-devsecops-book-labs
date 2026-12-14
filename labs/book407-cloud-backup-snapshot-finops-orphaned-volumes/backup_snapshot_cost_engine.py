#!/usr/bin/env python3
"""Orphaned volume detector, snapshot retention bloat calculator & cross-region arbitrage planner."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class BlockVolumeRecord:
    volume_id: str
    size_gb: float
    tier: str
    attached: bool
    unattached_days: int
    monthly_gb_rate_usd: float


class OrphanedVolumeDetector:
    """Identifies unattached block volumes and quantifies monthly FinOps waste."""

    def analyze(self, volumes: list[dict[str, Any]], ttl_days: int = 7) -> dict[str, Any]:
        if ttl_days < 0:
            raise ValueError("ttl_days must be non-negative")
        orphans: list[dict[str, Any]] = []
        total_waste_usd = 0.0
        total_gb = 0.0
        for v in volumes:
            size_gb = float(v["size_gb"])
            if size_gb <= 0:
                raise ValueError("Volume size_gb must be positive")
            rate = float(v.get("monthly_gb_rate_usd", 0.08))
            attached = bool(v.get("attached", False))
            unattached_days = int(v.get("unattached_days", 0))
            if not attached and unattached_days >= ttl_days:
                monthly_usd = round(size_gb * rate, 2)
                total_waste_usd += monthly_usd
                total_gb += size_gb
                orphans.append(
                    {
                        "volume_id": v["volume_id"],
                        "size_gb": size_gb,
                        "unattached_days": unattached_days,
                        "monthly_waste_usd": monthly_usd,
                        "action": "snapshot_archive_then_delete",
                    }
                )
        return {
            "total_scanned": len(volumes),
            "orphan_count": len(orphans),
            "reclaimable_gb": round(total_gb, 2),
            "monthly_savings_usd": round(total_waste_usd, 2),
            "annual_savings_usd": round(total_waste_usd * 12.0, 2),
            "orphans": orphans,
        }


class SnapshotRetentionCostModel:
    """Models incremental snapshot chain bloat vs. warm+archive lifecycle tiering."""

    WARM_GB_MONTH_USD = 0.050
    ARCHIVE_GB_MONTH_USD = 0.0125

    def evaluate(
        self,
        base_volume_gb: float,
        daily_change_pct: float,
        retention_days: int,
        archive_after_days: int = 30,
        dedup_ratio: float = 2.0,
    ) -> dict[str, Any]:
        if base_volume_gb <= 0 or retention_days <= 0 or dedup_ratio <= 0:
            raise ValueError("Positive volume, retention, and dedup ratio required")
        if not (0.0 <= daily_change_pct <= 100.0):
            raise ValueError("daily_change_pct must be between 0 and 100")

        effective_base = base_volume_gb / dedup_ratio
        daily_delta = effective_base * (daily_change_pct / 100.0)
        unoptimized_gb = effective_base * retention_days
        unoptimized_usd = round(unoptimized_gb * self.WARM_GB_MONTH_USD, 2)

        warm_days = min(retention_days, max(1, archive_after_days))
        archive_days = max(0, retention_days - warm_days)
        warm_gb = effective_base + max(0, warm_days - 1) * daily_delta
        archive_gb = archive_days * daily_delta
        optimized_usd = round(
            warm_gb * self.WARM_GB_MONTH_USD + archive_gb * self.ARCHIVE_GB_MONTH_USD,
            2,
        )
        savings_pct = round(max(0.0, (unoptimized_usd - optimized_usd) / max(0.01, unoptimized_usd) * 100.0), 2)
        return {
            "warm_stored_gb": round(warm_gb, 2),
            "archive_stored_gb": round(archive_gb, 2),
            "unoptimized_monthly_usd": unoptimized_usd,
            "optimized_monthly_usd": optimized_usd,
            "savings_pct": savings_pct,
            "meets_finops_target": savings_pct >= 50.0,
        }


class CrossRegionBackupArbitragePlanner:
    """Determines optimal regional DR replication vs. local immutable vaulting."""

    CROSS_REGION_TRANSFER_GB_USD = 0.020
    TARGET_REGION_GB_MONTH_USD = 0.055

    def plan(
        self,
        workload_tier: str,
        stored_tb: float,
        monthly_churn_tb: float,
    ) -> dict[str, Any]:
        if stored_tb <= 0 or monthly_churn_tb < 0:
            raise ValueError("Invalid capacity inputs")
        if workload_tier not in ("tier0", "tier1", "tier2", "dev"):
            raise ValueError(f"Unknown workload tier: {workload_tier}")

        stored_gb = stored_tb * 1024.0
        churn_gb = monthly_churn_tb * 1024.0
        dr_monthly_usd = round(
            stored_gb * self.TARGET_REGION_GB_MONTH_USD + churn_gb * self.CROSS_REGION_TRANSFER_GB_USD,
            2,
        )
        require_dr = workload_tier in ("tier0", "tier1")
        return {
            "workload_tier": workload_tier,
            "replicate_cross_region": require_dr,
            "projected_dr_monthly_usd": dr_monthly_usd if require_dr else 0.0,
            "avoided_dr_waste_usd": 0.0 if require_dr else dr_monthly_usd,
            "vault_strategy": "cross_account_cross_region_worm" if require_dr else "local_immutable_vault_only",
        }
