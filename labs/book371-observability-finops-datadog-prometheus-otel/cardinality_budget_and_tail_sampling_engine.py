#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 371 Companion Lab (Lab #138): Cardinality Budget, Tail-Based Sampler & FinOps Calculator
Zero third-party dependencies (Python 3.11+ pure stdlib).
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Dict, List, Set, Tuple

DISALLOWED_HIGH_CARD_LABELS = frozenset({"user_id", "request_id", "trace_id", "pod_uid", "container_id", "email", "session_id"})
NOISY_HEALTH_ROUTES = frozenset({"/healthz", "/readyz", "/livez", "/metrics", "/favicon.ico"})


class CardinalityBudgetExceededError(ValueError):
    """Raised when metric label combinations exceed per-metric cardinality cap."""


@dataclass(frozen=True)
class TraceSpanSummary:
    trace_id: str
    service: str
    route: str
    status: str
    latency_ms: float
    vip_tenant: bool = False


class SeriesCardinalityGuard:
    """Tracks active label-set cardinality and identifies offending high-cardinality tags."""

    def __init__(self, max_series_per_metric: int = 15000) -> None:
        self.max_series_per_metric = max_series_per_metric
        self._series: Dict[str, Set[Tuple[Tuple[str, str], ...]]] = {}
        self._label_uniques: Dict[str, Dict[str, Set[str]]] = {}

    def ingest(self, metric_name: str, labels: Dict[str, str], strict: bool = False) -> bool:
        bad_keys = sorted(k for k in labels if k in DISALLOWED_HIGH_CARD_LABELS)
        if bad_keys and strict:
            raise CardinalityBudgetExceededError(f"Disallowed high-cardinality labels on {metric_name}: {bad_keys}")

        key_tuple = tuple(sorted((str(k), str(v)) for k, v in labels.items()))
        bucket = self._series.setdefault(metric_name, set())
        if key_tuple not in bucket and len(bucket) >= self.max_series_per_metric:
            if strict:
                raise CardinalityBudgetExceededError(f"Metric {metric_name} exceeded cap {self.max_series_per_metric}")
            return False

        bucket.add(key_tuple)
        lu = self._label_uniques.setdefault(metric_name, {})
        for k, v in key_tuple:
            lu.setdefault(k, set()).add(v)
        return True

    def active_series(self, metric_name: str) -> int:
        return len(self._series.get(metric_name, ()))

    def top_cardinality_culprits(self, metric_name: str, limit: int = 3) -> List[Tuple[str, int]]:
        lu = self._label_uniques.get(metric_name, {})
        ranked = sorted(((k, len(vs)) for k, vs in lu.items()), key=lambda x: (-x[1], x[0]))
        return ranked[:limit]


class TailBasedTraceSampler:
    """Deterministic tail-based sampler keeping 100% errors/slow/VIP while shedding noise."""

    def __init__(self, healthy_sample_pct: float = 5.0, slow_threshold_ms: float = 750.0) -> None:
        self.healthy_sample_pct = max(0.0, min(100.0, healthy_sample_pct))
        self.slow_threshold_ms = slow_threshold_ms

    def decide(self, span: TraceSpanSummary) -> Tuple[str, str]:
        if span.route in NOISY_HEALTH_ROUTES and span.status.upper() != "ERROR":
            return ("DROP", "noisy_health_route")
        if span.status.upper() == "ERROR":
            return ("KEEP", "error_trace_100pct")
        if span.latency_ms >= self.slow_threshold_ms:
            return ("KEEP", "slow_tail_latency")
        if span.vip_tenant:
            return ("KEEP", "vip_tenant_sla")

        digest = hashlib.sha256(span.trace_id.encode("utf-8")).digest()
        bucket = int.from_bytes(digest[:4], "big") % 10000
        threshold = int(round(self.healthy_sample_pct * 100.0))
        if bucket < threshold:
            return ("KEEP", "healthy_baseline_sampled")
        return ("DROP", "healthy_baseline_shed")


class ObservabilityCostCalculator:
    """Computes baseline vs FinOps-optimized monthly spend across metrics, logs, and traces."""

    def evaluate_monthly_finops(
        self,
        custom_series_count: int,
        daily_log_gb: float,
        monthly_spans_millions: float,
        cardinality_reduction_pct: float = 68.0,
        log_exclusion_pct: float = 72.0,
        tail_sample_keep_pct: float = 12.0,
    ) -> Dict[str, Any]:
        # Baseline pricing model (Datadog-equivalent list rates)
        base_metrics_usd = custom_series_count * 0.05
        base_logs_usd = (daily_log_gb * 30.0) * (0.10 + 1.15)  # ingest + hot index
        base_traces_usd = monthly_spans_millions * 1.70
        baseline_total_usd = round(base_metrics_usd + base_logs_usd + base_traces_usd, 2)

        opt_series = custom_series_count * (1.0 - cardinality_reduction_pct / 100.0)
        opt_metrics_usd = opt_series * 0.05

        raw_monthly_gb = daily_log_gb * 30.0
        hot_gb = raw_monthly_gb * (1.0 - log_exclusion_pct / 100.0)
        cold_gb = raw_monthly_gb * (log_exclusion_pct / 100.0)
        opt_logs_usd = (hot_gb * 1.25) + (cold_gb * 0.023)

        opt_spans = monthly_spans_millions * (tail_sample_keep_pct / 100.0)
        opt_traces_usd = opt_spans * 1.70

        optimized_total_usd = round(opt_metrics_usd + opt_logs_usd + opt_traces_usd, 2)
        monthly_savings_usd = round(max(0.0, baseline_total_usd - optimized_total_usd), 2)
        savings_pct = round((monthly_savings_usd / baseline_total_usd) * 100.0, 2) if baseline_total_usd > 0 else 0.0

        return {
            "baseline_total_usd": baseline_total_usd,
            "optimized_total_usd": optimized_total_usd,
            "monthly_savings_usd": monthly_savings_usd,
            "annual_savings_usd": round(monthly_savings_usd * 12.0, 2),
            "savings_pct": savings_pct,
        }
