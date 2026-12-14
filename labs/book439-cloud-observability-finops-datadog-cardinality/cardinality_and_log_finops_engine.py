#!/usr/bin/env python3
"""Metric cardinality pruner, log/trace ingest optimizer & micro-cent observability chargeback ledger."""
from __future__ import annotations

from typing import Any


class MetricCardinalityAndSeriesPruner:
    """Identifies unbounded high-cardinality metric labels and projects custom-metric bill savings."""

    def evaluate_cardinality(
        self,
        metrics: list[dict[str, Any]],
        max_series_per_metric: int = 500,
    ) -> dict[str, Any]:
        if not metrics or max_series_per_metric <= 0:
            raise ValueError("Non-empty metrics and positive max_series_per_metric required")

        baseline_series = 0
        optimized_series = 0
        baseline_monthly_usd = 0.0
        optimized_monthly_usd = 0.0
        offending_metrics: list[str] = []

        for m in metrics:
            name = str(m.get("metric_name", "")).strip()
            raw_series = int(m.get("raw_active_series", -1))
            pruned_series = int(m.get("post_drop_series", -1))
            usd_per_100_series = float(m.get("usd_per_100_series_month", -1.0))
            if (
                not name
                or raw_series <= 0
                or pruned_series <= 0
                or pruned_series > raw_series
                or usd_per_100_series <= 0
            ):
                raise ValueError("Invalid metric cardinality telemetry record")

            if pruned_series > max_series_per_metric:
                offending_metrics.append(name)

            baseline_series += raw_series
            optimized_series += pruned_series
            baseline_monthly_usd += (raw_series / 100.0) * usd_per_100_series
            optimized_monthly_usd += (pruned_series / 100.0) * usd_per_100_series

        savings_usd = round(baseline_monthly_usd - optimized_monthly_usd, 2)
        savings_pct = round((savings_usd / baseline_monthly_usd) * 100.0, 2)
        return {
            "metrics_audited": len(metrics),
            "baseline_active_series": baseline_series,
            "optimized_active_series": optimized_series,
            "baseline_monthly_usd": round(baseline_monthly_usd, 2),
            "optimized_monthly_usd": round(optimized_monthly_usd, 2),
            "monthly_savings_usd": savings_usd,
            "savings_pct": savings_pct,
            "offending_metrics": offending_metrics,
            "cardinality_compliant": len(offending_metrics) == 0 and savings_pct >= 30.0,
        }


class LogVolumeAndTraceSamplingOptimizer:
    """Computes Collector log-drop, tail-sampling, and cold-archive cost reductions."""

    def evaluate_ingest_reduction(
        self,
        pipelines: list[dict[str, Any]],
        min_reduction_pct: float = 40.0,
    ) -> dict[str, Any]:
        if not pipelines or min_reduction_pct <= 0:
            raise ValueError("Non-empty pipelines and positive min_reduction_pct required")

        raw_gb_total = 0.0
        ingested_gb_total = 0.0
        baseline_cost = 0.0
        optimized_cost = 0.0
        underperforming: list[str] = []

        for pipe in pipelines:
            name = str(pipe.get("pipeline_name", "")).strip()
            raw_gb = float(pipe.get("raw_daily_gb", -1.0))
            drop_ratio = float(pipe.get("collector_drop_ratio", -1.0))
            usd_per_gb = float(pipe.get("vendor_usd_per_gb", -1.0))
            archive_usd_per_gb = float(pipe.get("cold_archive_usd_per_gb", 0.03))
            if (
                not name
                or raw_gb <= 0
                or not (0.0 <= drop_ratio < 0.99)
                or usd_per_gb <= 0
                or archive_usd_per_gb < 0
            ):
                raise ValueError("Invalid log/trace pipeline telemetry record")

            kept_gb = raw_gb * (1.0 - drop_ratio)
            raw_gb_total += raw_gb
            ingested_gb_total += kept_gb
            base_c = raw_gb * usd_per_gb
            opt_c = kept_gb * usd_per_gb + (raw_gb * drop_ratio) * archive_usd_per_gb
            baseline_cost += base_c
            optimized_cost += opt_c
            if ((base_c - opt_c) / base_c) * 100.0 < min_reduction_pct:
                underperforming.append(name)

        savings_pct = round(((baseline_cost - optimized_cost) / baseline_cost) * 100.0, 2)
        return {
            "pipelines_evaluated": len(pipelines),
            "raw_daily_gb": round(raw_gb_total, 2),
            "ingested_daily_gb": round(ingested_gb_total, 2),
            "baseline_daily_usd": round(baseline_cost, 2),
            "optimized_daily_usd": round(optimized_cost, 2),
            "savings_pct": savings_pct,
            "underperforming_pipelines": underperforming,
            "ingest_target_met": len(underperforming) == 0 and savings_pct >= min_reduction_pct,
        }


class ObsSpendChargebackAndBudgetLedger:
    """Allocates Datadog/OTel observability bills in exact integer micro-cents (zero imbalance)."""

    def reconcile_obs_spend(
        self,
        total_obs_usd: float,
        service_units: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if total_obs_usd <= 0 or not service_units:
            raise ValueError("Positive total_obs_usd and non-empty service_units required")

        total_micro_cents = int(round(total_obs_usd * 1_000_000))
        total_weight = sum(float(s.get("ingest_units", 0.0)) for s in service_units)
        if total_weight <= 0:
            raise ValueError("Total ingest_units must be positive")

        allocations: dict[str, int] = {}
        allocated = 0
        for idx, s in enumerate(service_units):
            svc = str(s.get("service", "")).strip()
            units = float(s.get("ingest_units", -1.0))
            if not svc or units < 0:
                raise ValueError("Each service requires non-empty name and ingest_units >= 0")
            if idx < len(service_units) - 1:
                share = int((units / total_weight) * total_micro_cents)
                allocations[svc] = allocations.get(svc, 0) + share
                allocated += share
            else:
                remainder = total_micro_cents - allocated
                allocations[svc] = allocations.get(svc, 0) + remainder
                allocated += remainder

        imbalance = total_micro_cents - sum(allocations.values())
        return {
            "total_micro_cents": total_micro_cents,
            "allocated_micro_cents": sum(allocations.values()),
            "imbalance_micro_cents": imbalance,
            "service_allocations_micro_cents": allocations,
            "reconciled": imbalance == 0,
        }
