#!/usr/bin/env python3
"""VPC egress offload optimizer, CI runner speed/cache evaluator & micro-cent chargeback ledger."""
from __future__ import annotations

from typing import Any


class VpcEgressAndNatOffloadOptimizer:
    """Computes NAT Gateway, cross-AZ, and CDN origin egress cost savings."""

    def evaluate_egress_savings(
        self,
        flows: list[dict[str, Any]],
        nat_share_target_pct: float = 15.0,
    ) -> dict[str, Any]:
        if not flows or nat_share_target_pct <= 0:
            raise ValueError("Non-empty flows and positive nat_share_target_pct required")

        baseline_usd = 0.0
        optimized_usd = 0.0
        channels: set[str] = set()
        nat_compliant = True

        for f in flows:
            ch = str(f.get("channel", "")).strip().lower()
            base_cost = float(f.get("baseline_monthly_usd", -1.0))
            opt_ratio = float(f.get("optimized_cost_ratio", -1.0))
            nat_share = float(f.get("nat_share_pct", 0.0))
            if ch not in ("nat_gateway", "cross_az", "cdn_origin") or base_cost <= 0 or not (0.0 < opt_ratio <= 1.0):
                raise ValueError("Invalid egress flow record")
            if nat_share > nat_share_target_pct:
                nat_compliant = False
            channels.add(ch)
            baseline_usd += base_cost
            optimized_usd += base_cost * opt_ratio

        savings_usd = round(baseline_usd - optimized_usd, 2)
        savings_pct = round((savings_usd / baseline_usd) * 100.0, 2)
        return {
            "flows_evaluated": len(flows),
            "channels_covered": sorted(channels),
            "baseline_monthly_usd": round(baseline_usd, 2),
            "optimized_monthly_usd": round(optimized_usd, 2),
            "monthly_savings_usd": savings_usd,
            "savings_pct": savings_pct,
            "nat_share_compliant": nat_compliant,
            "savings_target_met": savings_pct >= 35.0 and nat_compliant,
        }


class CiRunnerSpeedAndCacheEvaluator:
    """Evaluates CI/CD p95 build duration SLAs, remote cache hit ratios, and runner savings."""

    def evaluate_ci_pipelines(
        self,
        pipelines: list[dict[str, Any]],
        max_p95_min: float = 8.0,
    ) -> dict[str, Any]:
        if not pipelines or max_p95_min <= 0:
            raise ValueError("Non-empty pipelines and positive max_p95_min required")

        total_saved_usd = 0.0
        cache_hits: list[float] = []
        slow_pipelines: list[str] = []
        speedups: list[float] = []

        for pl in pipelines:
            name = str(pl.get("pipeline_name", "")).strip()
            base_p95 = float(pl.get("baseline_p95_min", -1.0))
            opt_p95 = float(pl.get("optimized_p95_min", -1.0))
            cache_pct = float(pl.get("cache_hit_pct", -1.0))
            saved_usd = float(pl.get("runner_waste_saved_usd", -1.0))
            if not name or base_p95 <= 0 or opt_p95 <= 0 or not (0.0 <= cache_pct <= 100.0) or saved_usd < 0:
                raise ValueError("Invalid CI pipeline telemetry record")
            total_saved_usd += saved_usd
            cache_hits.append(cache_pct)
            speedups.append(round(base_p95 / opt_p95, 2))
            if opt_p95 > max_p95_min:
                slow_pipelines.append(name)

        avg_cache = round(sum(cache_hits) / len(cache_hits), 2)
        avg_speedup = round(sum(speedups) / len(speedups), 2)
        return {
            "pipelines_audited": len(pipelines),
            "total_runner_saved_usd": round(total_saved_usd, 2),
            "avg_cache_hit_pct": avg_cache,
            "avg_speedup_factor": avg_speedup,
            "slow_pipelines": slow_pipelines,
            "speed_sla_met": len(slow_pipelines) == 0 and avg_cache >= 70.0,
        }


class NetworkAndCiChargebackLedger:
    """Allocates network egress and CI runner bills in exact integer micro-cents (zero imbalance)."""

    def reconcile_chargeback(
        self,
        total_bill_usd: float,
        team_shares: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if total_bill_usd <= 0 or not team_shares:
            raise ValueError("Positive total_bill_usd and non-empty team_shares required")

        total_micro_cents = int(round(total_bill_usd * 1_000_000))
        total_units = sum(float(t.get("units", 0.0)) for t in team_shares)
        if total_units <= 0:
            raise ValueError("Total usage units must be positive")

        allocations: dict[str, int] = {}
        allocated = 0
        for idx, t in enumerate(team_shares):
            team = str(t.get("team", "")).strip()
            units = float(t.get("units", -1.0))
            if not team or units < 0:
                raise ValueError("Each team share requires non-empty team and units >= 0")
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
