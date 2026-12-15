#!/usr/bin/env python3
"""Object-storage lifecycle/egress optimizer, SRE burn-rate alert filter & micro-cent ledger."""
from __future__ import annotations

from typing import Any


class ObjectStorageLifecycleAndEgressOptimizer:
    """Computes S3/R2/GCS tiering savings, orphan multipart cleanup, and zero-egress routing."""

    TIER_RATES_USD_PER_GB = {
        "standard": 0.023,
        "ia": 0.0125,
        "glacier_ir": 0.004,
        "deep_archive": 0.00099,
    }

    def evaluate_buckets(self, buckets: list[dict[str, Any]]) -> dict[str, Any]:
        if not buckets:
            raise ValueError("Non-empty buckets list required")

        total_baseline_usd = 0.0
        total_optimized_usd = 0.0
        violations: list[str] = []

        for b in buckets:
            name = str(b.get("bucket_name", "")).strip()
            hot_gb = float(b.get("hot_gb", -1.0))
            cold_gb = float(b.get("cold_gb", -1.0))
            archive_gb = float(b.get("archive_gb", -1.0))
            orphan_mpu_gb = float(b.get("orphan_multipart_gb", 0.0))
            monthly_egress_gb = float(b.get("monthly_egress_gb", 0.0))
            mpu_abort_days = int(b.get("multipart_abort_days", 999))
            r2_cdn_enabled = bool(b.get("zero_egress_cdn_enabled", False))
            if not name or hot_gb < 0 or cold_gb < 0 or archive_gb < 0 or orphan_mpu_gb < 0 or monthly_egress_gb < 0:
                raise ValueError("Invalid bucket capacity or egress metrics")

            baseline = (
                (hot_gb + cold_gb + archive_gb + orphan_mpu_gb) * self.TIER_RATES_USD_PER_GB["standard"]
                + monthly_egress_gb * 0.09
            )
            optimized_storage = (
                hot_gb * self.TIER_RATES_USD_PER_GB["standard"]
                + cold_gb * self.TIER_RATES_USD_PER_GB["ia"]
                + archive_gb * self.TIER_RATES_USD_PER_GB["deep_archive"]
            )
            optimized_egress = 0.0 if r2_cdn_enabled else monthly_egress_gb * 0.09
            optimized = optimized_storage + optimized_egress

            total_baseline_usd += baseline
            total_optimized_usd += optimized

            if mpu_abort_days > 7:
                violations.append(f"{name}:MPU_ABORT_GT_7D")
            if monthly_egress_gb >= 500.0 and not r2_cdn_enabled:
                violations.append(f"{name}:UNSHIELDED_EGRESS")

        savings_usd = round(max(0.0, total_baseline_usd - total_optimized_usd), 2)
        savings_pct = round((savings_usd / total_baseline_usd) * 100.0, 2) if total_baseline_usd > 0 else 0.0
        return {
            "buckets_evaluated": len(buckets),
            "baseline_monthly_usd": round(total_baseline_usd, 2),
            "optimized_monthly_usd": round(total_optimized_usd, 2),
            "monthly_savings_usd": savings_usd,
            "savings_pct": savings_pct,
            "violation_count": len(violations),
            "violations": violations,
            "finops_compliant": len(violations) == 0,
        }


class SreBurnRateAndAlertNoiseFilter:
    """Evaluates multi-window SLO burn-rate pages, runbook hygiene, and duplicate/flap suppression."""

    def evaluate_alert_stream(
        self,
        alerts: list[dict[str, Any]],
        error_budget_window_hours: float = 720.0,
    ) -> dict[str, Any]:
        if not alerts or error_budget_window_hours <= 0:
            raise ValueError("Non-empty alerts and positive error_budget_window_hours required")

        seen_fingerprints: set[str] = set()
        pages_emitted = 0
        suppressed_noise = 0
        actionable_pages = 0
        violations: list[str] = []

        for a in alerts:
            aid = str(a.get("alert_id", "")).strip()
            fp = str(a.get("fingerprint", "")).strip()
            burn_1h = float(a.get("burn_rate_1h", -1.0))
            burn_5m = float(a.get("burn_rate_5m", -1.0))
            runbook = str(a.get("runbook_url", "")).strip()
            actionable = bool(a.get("requires_human_action", False))
            inhibited = bool(a.get("inhibited_by_parent", False))
            if not aid or not fp or burn_1h < 0 or burn_5m < 0:
                raise ValueError("Invalid alert stream record")

            if inhibited or fp in seen_fingerprints:
                suppressed_noise += 1
                continue

            # Multi-window fast-burn SLO gate: 14.4x across both 1h and 5m windows
            if burn_1h >= 14.4 and burn_5m >= 14.4:
                seen_fingerprints.add(fp)
                pages_emitted += 1
                if actionable:
                    actionable_pages += 1
                else:
                    violations.append(f"{aid}:NON_ACTIONABLE_PAGE")
                if not runbook.startswith("https://"):
                    violations.append(f"{aid}:MISSING_RUNBOOK")
            else:
                suppressed_noise += 1

        actionable_pct = round((actionable_pages / pages_emitted) * 100.0, 2) if pages_emitted > 0 else 100.0
        return {
            "alerts_processed": len(alerts),
            "pages_emitted": pages_emitted,
            "suppressed_noise_count": suppressed_noise,
            "actionable_page_ratio_pct": actionable_pct,
            "violation_count": len(violations),
            "violations": violations,
            "noise_hygiene_clean": len(violations) == 0 and actionable_pct >= 85.0,
        }


class StorageAndOncallMicroCentLedger:
    """Allocates object-storage & SRE on-call infrastructure costs in exact integer micro-cents."""

    def reconcile_team_storage_spend(
        self,
        total_invoice_usd: float,
        team_shares: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if total_invoice_usd <= 0 or not team_shares:
            raise ValueError("Positive total_invoice_usd and non-empty team_shares required")

        total_micro_cents = int(round(total_invoice_usd * 1_000_000))
        total_units = sum(float(t.get("weighted_tb_and_egress_units", 0.0)) for t in team_shares)
        if total_units <= 0:
            raise ValueError("Total weighted_tb_and_egress_units must be positive")

        allocations: dict[str, int] = {}
        allocated = 0
        for idx, t in enumerate(team_shares):
            team = str(t.get("team_id", "")).strip()
            units = float(t.get("weighted_tb_and_egress_units", -1.0))
            if not team or units < 0:
                raise ValueError("Each team share requires non-empty team_id and units >= 0")
            if idx < len(team_shares) - 1:
                share = int((units / total_units) * total_micro_cents)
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
