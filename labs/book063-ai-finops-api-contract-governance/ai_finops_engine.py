"""Zero-dependency AI FinOps engine for exact LLM cost governance.

Implements:
1. Exact Decimal (ROUND_HALF_EVEN, 8-decimal precision) multi-model LLM token
   cost attribution and exact penny-reconciled shared overhead allocation.
2. Prompt-cache ROI breakeven calculator accounting for cold write premiums,
   cache read discounts, TTL windows, and request arrival rates.
3. 36-month Cloud LLM API vs. Local Ollama Total Cost of Ownership (TCO)
   crossover simulator with hardware CapEx, depreciation, power OpEx, and
   sustained throughput capacity checks.
4. Real-time spend anomaly detector and automated cost circuit breaker
   (EWMA + Z-Score + hard budget cap + CLOSED / OPEN / HALF_OPEN state machine).
5. Durable SQLite WAL cost attribution ledger with tenant/feature/model
   chargeback aggregations, CSV exports, and JSONL audit trails.

Compatible with Python 3.11+ using strictly the Python standard library.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
from decimal import Decimal, ROUND_HALF_EVEN
from enum import Enum
import io
import json
import math
from pathlib import Path
import sqlite3
from typing import Any, Mapping, Sequence


DECIMAL_QUANT = Decimal("0.00000001")
USD_CENT_QUANT = Decimal("0.01")
ONE_MILLION = Decimal("1000000")
SECONDS_PER_MONTH = Decimal("2628000")  # 730 hours * 3600 seconds
HOURS_PER_MONTH = Decimal("730")


def quantize_usd(value: Decimal) -> Decimal:
    """Quantize a Decimal USD amount to 8 decimal places with ROUND_HALF_EVEN."""
    return value.quantize(DECIMAL_QUANT, rounding=ROUND_HALF_EVEN)


def quantize_cents(value: Decimal) -> Decimal:
    """Quantize a Decimal USD amount to 2 decimal places with ROUND_HALF_EVEN."""
    return value.quantize(USD_CENT_QUANT, rounding=ROUND_HALF_EVEN)


@dataclass(frozen=True)
class ModelPricing:
    """Exact per-million-token pricing table for an LLM endpoint."""

    provider: str
    model_id: str
    input_per_million: Decimal
    output_per_million: Decimal
    cache_write_per_million: Decimal
    cache_read_per_million: Decimal
    reasoning_per_million: Decimal = Decimal("0")
    effective_date: str = "2026-01-01"

    def __post_init__(self) -> None:
        for field_name in (
            "input_per_million",
            "output_per_million",
            "cache_write_per_million",
            "cache_read_per_million",
            "reasoning_per_million",
        ):
            val = getattr(self, field_name)
            if not isinstance(val, Decimal):
                raise TypeError(f"{field_name} must be a Decimal, got {type(val).__name__}")
            if val < Decimal("0"):
                raise ValueError(f"{field_name} cannot be negative: {val}")


def default_pricing_catalog() -> dict[str, ModelPricing]:
    """Return representative 2026 reference pricing profiles keyed by model_id."""
    profiles = [
        ModelPricing(
            provider="frontier-a",
            model_id="sonnet-4-standard",
            input_per_million=Decimal("3.00"),
            output_per_million=Decimal("15.00"),
            cache_write_per_million=Decimal("3.75"),
            cache_read_per_million=Decimal("0.30"),
            reasoning_per_million=Decimal("15.00"),
        ),
        ModelPricing(
            provider="frontier-b",
            model_id="flash-2.5-workhorse",
            input_per_million=Decimal("0.30"),
            output_per_million=Decimal("2.50"),
            cache_write_per_million=Decimal("0.375"),
            cache_read_per_million=Decimal("0.075"),
            reasoning_per_million=Decimal("3.50"),
        ),
        ModelPricing(
            provider="frontier-c",
            model_id="flagship-reasoning-pro",
            input_per_million=Decimal("2.50"),
            output_per_million=Decimal("10.00"),
            cache_write_per_million=Decimal("2.50"),
            cache_read_per_million=Decimal("1.25"),
            reasoning_per_million=Decimal("10.00"),
        ),
        ModelPricing(
            provider="local-ollama",
            model_id="local-ollama-qwen2.5-14b",
            input_per_million=Decimal("0.00"),
            output_per_million=Decimal("0.00"),
            cache_write_per_million=Decimal("0.00"),
            cache_read_per_million=Decimal("0.00"),
            reasoning_per_million=Decimal("0.00"),
        ),
    ]
    return {p.model_id: p for p in profiles}


@dataclass(frozen=True)
class TokenUsageEvent:
    """Single metered LLM invocation event for cost attribution."""

    event_id: str
    timestamp_utc: str
    tenant_id: str
    feature_id: str
    environment: str
    provider: str
    model_id: str
    prompt_tokens: int
    completion_tokens: int
    cache_write_tokens: int = 0
    cache_read_tokens: int = 0
    reasoning_tokens: int = 0
    request_latency_ms: int = 0
    trace_id: str = ""

    def __post_init__(self) -> None:
        for field_name in (
            "prompt_tokens",
            "completion_tokens",
            "cache_write_tokens",
            "cache_read_tokens",
            "reasoning_tokens",
            "request_latency_ms",
        ):
            val = getattr(self, field_name)
            if val < 0:
                raise ValueError(f"{field_name} cannot be negative: {val}")
        if not self.event_id or not self.tenant_id or not self.model_id:
            raise ValueError("event_id, tenant_id, and model_id must be non-empty")


@dataclass(frozen=True)
class CostAttributionRecord:
    """Exact Decimal cost breakdown attributed to tenant, feature, and model."""

    event_id: str
    timestamp_utc: str
    tenant_id: str
    feature_id: str
    environment: str
    provider: str
    model_id: str
    input_cost_usd: Decimal
    output_cost_usd: Decimal
    cache_write_cost_usd: Decimal
    cache_read_cost_usd: Decimal
    reasoning_cost_usd: Decimal
    total_cost_usd: Decimal
    total_tokens: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize record preserving exact Decimal string formatting."""
        return {
            "event_id": self.event_id,
            "timestamp_utc": self.timestamp_utc,
            "tenant_id": self.tenant_id,
            "feature_id": self.feature_id,
            "environment": self.environment,
            "provider": self.provider,
            "model_id": self.model_id,
            "input_cost_usd": str(self.input_cost_usd),
            "output_cost_usd": str(self.output_cost_usd),
            "cache_write_cost_usd": str(self.cache_write_cost_usd),
            "cache_read_cost_usd": str(self.cache_read_cost_usd),
            "reasoning_cost_usd": str(self.reasoning_cost_usd),
            "total_cost_usd": str(self.total_cost_usd),
            "total_tokens": self.total_tokens,
        }


class DecimalCostCalculator:
    """Exact Decimal LLM token cost attribution and shared-cost allocator."""

    def __init__(self, pricing_catalog: Mapping[str, ModelPricing] | None = None) -> None:
        self._catalog: dict[str, ModelPricing] = dict(
            pricing_catalog if pricing_catalog is not None else default_pricing_catalog()
        )

    def register_pricing(self, pricing: ModelPricing) -> None:
        """Add or update a model pricing profile."""
        self._catalog[pricing.model_id] = pricing

    def get_pricing(self, model_id: str) -> ModelPricing:
        """Look up pricing profile for model_id or raise KeyError."""
        if model_id not in self._catalog:
            raise KeyError(f"Unknown model_id in pricing catalog: '{model_id}'")
        return self._catalog[model_id]

    def calculate(self, event: TokenUsageEvent) -> CostAttributionRecord:
        """Compute exact 8-decimal USD attribution for a single TokenUsageEvent."""
        pricing = self.get_pricing(event.model_id)
        input_cost = quantize_usd(
            (Decimal(event.prompt_tokens) * pricing.input_per_million) / ONE_MILLION
        )
        output_cost = quantize_usd(
            (Decimal(event.completion_tokens) * pricing.output_per_million) / ONE_MILLION
        )
        cache_write_cost = quantize_usd(
            (Decimal(event.cache_write_tokens) * pricing.cache_write_per_million) / ONE_MILLION
        )
        cache_read_cost = quantize_usd(
            (Decimal(event.cache_read_tokens) * pricing.cache_read_per_million) / ONE_MILLION
        )
        reasoning_rate = (
            pricing.reasoning_per_million
            if pricing.reasoning_per_million > Decimal("0")
            else pricing.output_per_million
        )
        reasoning_cost = quantize_usd(
            (Decimal(event.reasoning_tokens) * reasoning_rate) / ONE_MILLION
        )
        total_cost = quantize_usd(
            input_cost + output_cost + cache_write_cost + cache_read_cost + reasoning_cost
        )
        total_tokens = (
            event.prompt_tokens
            + event.completion_tokens
            + event.cache_write_tokens
            + event.cache_read_tokens
            + event.reasoning_tokens
        )
        return CostAttributionRecord(
            event_id=event.event_id,
            timestamp_utc=event.timestamp_utc,
            tenant_id=event.tenant_id,
            feature_id=event.feature_id,
            environment=event.environment,
            provider=event.provider,
            model_id=event.model_id,
            input_cost_usd=input_cost,
            output_cost_usd=output_cost,
            cache_write_cost_usd=cache_write_cost,
            cache_read_cost_usd=cache_read_cost,
            reasoning_cost_usd=reasoning_cost,
            total_cost_usd=total_cost,
            total_tokens=total_tokens,
        )

    @staticmethod
    def allocate_shared_overhead(
        total_overhead_usd: Decimal,
        weights_by_tenant: Mapping[str, Decimal],
    ) -> dict[str, Decimal]:
        """Proportionally allocate shared overhead with exact largest-remainder reconciliation.

        Guarantees `sum(result.values()) == quantize_usd(total_overhead_usd)` with
        zero rounding drift across arbitrary tenant counts.
        """
        target = quantize_usd(total_overhead_usd)
        if target < Decimal("0"):
            raise ValueError("total_overhead_usd cannot be negative")
        if not weights_by_tenant:
            return {}
        total_weight = sum(weights_by_tenant.values(), Decimal("0"))
        if total_weight <= Decimal("0"):
            raise ValueError("Sum of tenant allocation weights must be positive")

        raw_shares: dict[str, Decimal] = {}
        floored: dict[str, Decimal] = {}
        remainders: list[tuple[Decimal, str]] = []

        for tenant_id in sorted(weights_by_tenant):
            weight = weights_by_tenant[tenant_id]
            if weight < Decimal("0"):
                raise ValueError(f"Negative weight for tenant '{tenant_id}'")
            exact_share = (target * weight) / total_weight
            # Floor to 8 decimal places
            scaled_units = int((exact_share / DECIMAL_QUANT).to_integral_value(rounding="ROUND_FLOOR"))
            floor_val = Decimal(scaled_units) * DECIMAL_QUANT
            raw_shares[tenant_id] = exact_share
            floored[tenant_id] = floor_val
            remainders.append((exact_share - floor_val, tenant_id))

        allocated_sum = sum(floored.values(), Decimal("0"))
        residual_units = int(((target - allocated_sum) / DECIMAL_QUANT).to_integral_value())

        # Deterministic tie-breaking: largest remainder first, then tenant_id ascending
        remainders.sort(key=lambda pair: (-pair[0], pair[1]))
        result = dict(floored)
        for idx in range(residual_units):
            _, tenant_id = remainders[idx]
            result[tenant_id] = quantize_usd(result[tenant_id] + DECIMAL_QUANT)
        return result


@dataclass(frozen=True)
class CacheScenario:
    """Workload parameters for evaluating Prompt Cache ROI."""

    pricing: ModelPricing
    cached_prefix_tokens: int
    dynamic_prompt_tokens: int
    completion_tokens: int
    ttl_minutes: Decimal
    requests_per_hour: Decimal
    cache_hit_ratio: Decimal

    def __post_init__(self) -> None:
        if self.cached_prefix_tokens <= 0:
            raise ValueError("cached_prefix_tokens must be positive")
        if self.ttl_minutes <= Decimal("0"):
            raise ValueError("ttl_minutes must be positive")
        if self.requests_per_hour <= Decimal("0"):
            raise ValueError("requests_per_hour must be positive")
        if not (Decimal("0") <= self.cache_hit_ratio <= Decimal("1")):
            raise ValueError("cache_hit_ratio must lie in [0, 1]")


@dataclass(frozen=True)
class CacheROIResult:
    """Exact Decimal ROI and breakeven metrics for prompt caching."""

    baseline_cost_per_request_usd: Decimal
    cached_cost_per_request_usd: Decimal
    net_savings_per_request_usd: Decimal
    savings_percent: Decimal
    breakeven_hits_per_write: Decimal
    expected_hits_per_ttl: Decimal
    is_profitable: bool
    monthly_baseline_usd: Decimal
    monthly_cached_usd: Decimal
    monthly_net_savings_usd: Decimal


class PromptCacheROICalculator:
    """Closed-form and workload-level prompt-cache economics evaluator."""

    @staticmethod
    def breakeven_hits(pricing: ModelPricing) -> Decimal:
        """Compute minimum cache hits required per cold write to break even.

        Formula: (cache_write_rate - input_rate) / (input_rate - cache_read_rate).
        Returns 0 when cache_write_rate <= input_rate (no write surcharge).
        """
        read_discount = pricing.input_per_million - pricing.cache_read_per_million
        if read_discount <= Decimal("0"):
            raise ValueError("cache_read_per_million must be strictly lower than input_per_million")
        write_premium = pricing.cache_write_per_million - pricing.input_per_million
        if write_premium <= Decimal("0"):
            return Decimal("0")
        return quantize_usd(write_premium / read_discount)

    def evaluate(
        self,
        scenario: CacheScenario,
        hours_per_month: Decimal = HOURS_PER_MONTH,
    ) -> CacheROIResult:
        """Evaluate per-request and monthly savings for a caching scenario."""
        p = scenario.pricing
        prefix = Decimal(scenario.cached_prefix_tokens)
        dynamic = Decimal(scenario.dynamic_prompt_tokens)
        completion = Decimal(scenario.completion_tokens)

        baseline_req = quantize_usd(
            ((prefix + dynamic) * p.input_per_million + completion * p.output_per_million)
            / ONE_MILLION
        )

        # Effective prefix cost under hit ratio h:
        # hit pays cache_read_per_million; miss pays cache_write_per_million
        miss_ratio = Decimal("1") - scenario.cache_hit_ratio
        effective_prefix_rate = (
            scenario.cache_hit_ratio * p.cache_read_per_million
            + miss_ratio * p.cache_write_per_million
        )
        cached_req = quantize_usd(
            (
                prefix * effective_prefix_rate
                + dynamic * p.input_per_million
                + completion * p.output_per_million
            )
            / ONE_MILLION
        )

        net_savings_req = quantize_usd(baseline_req - cached_req)
        savings_pct = (
            quantize_usd((net_savings_req / baseline_req) * Decimal("100"))
            if baseline_req > Decimal("0")
            else Decimal("0")
        )

        breakeven = self.breakeven_hits(p)
        expected_requests_per_ttl = scenario.requests_per_hour * (
            scenario.ttl_minutes / Decimal("60")
        )
        expected_hits_per_ttl = quantize_usd(
            max(Decimal("0"), expected_requests_per_ttl - Decimal("1")) * scenario.cache_hit_ratio
        )

        monthly_requests = scenario.requests_per_hour * hours_per_month
        monthly_baseline = quantize_cents(baseline_req * monthly_requests)
        monthly_cached = quantize_cents(cached_req * monthly_requests)
        monthly_savings = quantize_cents(monthly_baseline - monthly_cached)

        return CacheROIResult(
            baseline_cost_per_request_usd=baseline_req,
            cached_cost_per_request_usd=cached_req,
            net_savings_per_request_usd=net_savings_req,
            savings_percent=savings_pct,
            breakeven_hits_per_write=breakeven,
            expected_hits_per_ttl=expected_hits_per_ttl,
            is_profitable=net_savings_req > Decimal("0"),
            monthly_baseline_usd=monthly_baseline,
            monthly_cached_usd=monthly_cached,
            monthly_net_savings_usd=monthly_savings,
        )


@dataclass(frozen=True)
class LocalHardwareProfile:
    """Hardware CapEx, power, maintenance, and throughput profile for local Ollama."""

    profile_name: str
    hardware_capex_usd: Decimal
    depreciation_months: int
    salvage_value_usd: Decimal
    idle_watts: Decimal
    load_watts: Decimal
    electricity_usd_per_kwh: Decimal
    monthly_ops_maintenance_usd: Decimal
    sustained_output_tokens_per_sec: Decimal
    utilization_cap: Decimal = Decimal("0.75")

    def __post_init__(self) -> None:
        if self.hardware_capex_usd < Decimal("0"):
            raise ValueError("hardware_capex_usd cannot be negative")
        if self.depreciation_months <= 0:
            raise ValueError("depreciation_months must be positive")
        if self.sustained_output_tokens_per_sec <= Decimal("0"):
            raise ValueError("sustained_output_tokens_per_sec must be positive")


@dataclass(frozen=True)
class WorkloadProfile:
    """Monthly token volume and growth trajectory for TCO comparison."""

    monthly_input_tokens: int
    monthly_output_tokens: int
    cloud_pricing: ModelPricing
    monthly_growth_rate: Decimal = Decimal("0")
    cloud_cache_hit_ratio: Decimal = Decimal("0")


@dataclass(frozen=True)
class MonthlyTCOPoint:
    """Single month point in a Cloud API vs. Local Ollama TCO simulation."""

    month: int
    monthly_input_tokens: int
    monthly_output_tokens: int
    cloud_monthly_usd: Decimal
    cloud_cumulative_usd: Decimal
    local_monthly_opex_usd: Decimal
    local_cumulative_cash_usd: Decimal
    local_amortized_monthly_usd: Decimal
    capacity_utilization: Decimal
    capacity_exceeded: bool


@dataclass(frozen=True)
class TCOSimulationReport:
    """36-month TCO crossover and hardware saturation analysis report."""

    horizon_months: int
    crossover_month: int | None
    total_cloud_usd: Decimal
    total_local_cash_usd: Decimal
    net_savings_usd: Decimal
    max_utilization_ratio: Decimal
    capacity_saturated_month: int | None
    monthly_series: tuple[MonthlyTCOPoint, ...]

    def to_markdown_table(self, sample_months: Sequence[int] | None = None) -> str:
        """Format selected months as a Markdown comparison table."""
        selected = set(sample_months) if sample_months is not None else {
            m.month for m in self.monthly_series
        }
        lines = [
            "| Month | Cloud Monthly (USD) | Cloud Cumulative (USD) | Local OpEx (USD) | "
            "Local Cumulative Cash (USD) | Utilization | Saturated |",
            "| ---: | ---: | ---: | ---: | ---: | ---: | --- |",
        ]
        for point in self.monthly_series:
            if point.month not in selected:
                continue
            util_pct = quantize_cents(point.capacity_utilization * Decimal("100"))
            lines.append(
                f"| {point.month} | {point.cloud_monthly_usd:.2f} | "
                f"{point.cloud_cumulative_usd:.2f} | {point.local_monthly_opex_usd:.2f} | "
                f"{point.local_cumulative_cash_usd:.2f} | {util_pct:.2f}% | "
                f"{'YES' if point.capacity_exceeded else 'NO'} |"
            )
        return "\n".join(lines) + "\n"


class CloudVsLocalTCOSimulator:
    """Multi-year Cloud LLM API vs. self-hosted Local Ollama TCO simulator."""

    def simulate(
        self,
        workload: WorkloadProfile,
        hardware: LocalHardwareProfile,
        horizon_months: int = 36,
    ) -> TCOSimulationReport:
        """Run a deterministic month-by-month TCO and capacity simulation."""
        if horizon_months <= 0:
            raise ValueError("horizon_months must be positive")

        pricing = workload.cloud_pricing
        monthly_depreciation = (
            hardware.hardware_capex_usd - hardware.salvage_value_usd
        ) / Decimal(hardware.depreciation_months)
        max_monthly_output_tokens = (
            hardware.sustained_output_tokens_per_sec * SECONDS_PER_MONTH
        )

        cloud_cum = Decimal("0")
        local_cash_cum = hardware.hardware_capex_usd
        crossover_month: int | None = None
        saturated_month: int | None = None
        max_util = Decimal("0")
        series: list[MonthlyTCOPoint] = []

        for month in range(1, horizon_months + 1):
            growth_factor = (Decimal("1") + workload.monthly_growth_rate) ** (month - 1)
            in_tokens = int(
                (Decimal(workload.monthly_input_tokens) * growth_factor).to_integral_value(
                    rounding=ROUND_HALF_EVEN
                )
            )
            out_tokens = int(
                (Decimal(workload.monthly_output_tokens) * growth_factor).to_integral_value(
                    rounding=ROUND_HALF_EVEN
                )
            )

            # Effective cloud input rate considering cache hit ratio
            eff_in_rate = (
                workload.cloud_cache_hit_ratio * pricing.cache_read_per_million
                + (Decimal("1") - workload.cloud_cache_hit_ratio) * pricing.input_per_million
            )
            cloud_monthly = quantize_cents(
                (
                    Decimal(in_tokens) * eff_in_rate
                    + Decimal(out_tokens) * pricing.output_per_million
                )
                / ONE_MILLION
            )
            cloud_cum = quantize_cents(cloud_cum + cloud_monthly)

            # Local throughput utilization and duty-cycle electricity OpEx
            raw_util = Decimal(out_tokens) / max_monthly_output_tokens
            bounded_duty = min(Decimal("1"), raw_util)
            avg_watts = (
                hardware.idle_watts * (Decimal("1") - bounded_duty)
                + hardware.load_watts * bounded_duty
            )
            monthly_kwh = (avg_watts * HOURS_PER_MONTH) / Decimal("1000")
            electricity_cost = monthly_kwh * hardware.electricity_usd_per_kwh
            local_opex = quantize_cents(electricity_cost + hardware.monthly_ops_maintenance_usd)
            local_cash_cum = quantize_cents(local_cash_cum + local_opex)

            dep_for_month = (
                monthly_depreciation if month <= hardware.depreciation_months else Decimal("0")
            )
            local_amortized = quantize_cents(dep_for_month + local_opex)

            exceeded = raw_util > hardware.utilization_cap
            if exceeded and saturated_month is None:
                saturated_month = month
            if raw_util > max_util:
                max_util = raw_util
            if crossover_month is None and local_cash_cum <= cloud_cum:
                crossover_month = month

            series.append(
                MonthlyTCOPoint(
                    month=month,
                    monthly_input_tokens=in_tokens,
                    monthly_output_tokens=out_tokens,
                    cloud_monthly_usd=cloud_monthly,
                    cloud_cumulative_usd=cloud_cum,
                    local_monthly_opex_usd=local_opex,
                    local_cumulative_cash_usd=local_cash_cum,
                    local_amortized_monthly_usd=local_amortized,
                    capacity_utilization=quantize_usd(raw_util),
                    capacity_exceeded=exceeded,
                )
            )

        return TCOSimulationReport(
            horizon_months=horizon_months,
            crossover_month=crossover_month,
            total_cloud_usd=cloud_cum,
            total_local_cash_usd=local_cash_cum,
            net_savings_usd=quantize_cents(cloud_cum - local_cash_cum),
            max_utilization_ratio=quantize_usd(max_util),
            capacity_saturated_month=saturated_month,
            monthly_series=tuple(series),
        )


class BreakerState(str, Enum):
    """Finite state machine states for SpendCircuitBreaker."""

    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class FallbackAction(str, Enum):
    """Traffic routing action emitted by the spend circuit breaker."""

    ALLOW = "ALLOW"
    DOWNGRADE_MODEL = "DOWNGRADE_MODEL"
    BLOCK_REQUEST = "BLOCK_REQUEST"


@dataclass(frozen=True)
class CircuitBreakerConfig:
    """Configuration for EWMA + Z-Score anomaly and budget circuit breaker."""

    hard_budget_cap_usd: Decimal
    soft_warning_ratio: Decimal = Decimal("0.80")
    ewma_alpha: Decimal = Decimal("0.25")
    z_score_threshold: Decimal = Decimal("3.0")
    min_baseline_samples: int = 5
    min_variance_floor: Decimal = Decimal("0.0001")
    cooldown_seconds: int = 300
    half_open_probe_limit: int = 3
    fallback_model_id: str = "local-ollama-qwen2.5-14b"


@dataclass(frozen=True)
class BreakerEvaluation:
    """Result of evaluating a spend interval or request against SpendCircuitBreaker."""

    state: BreakerState
    action: FallbackAction
    reason: str
    observed_spend_usd: Decimal
    cumulative_spend_usd: Decimal
    ewma_mean_usd: Decimal
    z_score: Decimal
    recommended_model_id: str


class SpendCircuitBreaker:
    """Sliding-baseline EWMA + Z-Score anomaly and hard-cap spend circuit breaker."""

    def __init__(
        self,
        config: CircuitBreakerConfig,
        primary_model_id: str = "sonnet-4-standard",
    ) -> None:
        self.config = config
        self.primary_model_id = primary_model_id
        self.state: BreakerState = BreakerState.CLOSED
        self.cumulative_spend_usd: Decimal = Decimal("0")
        self.sample_count: int = 0
        self.ewma_mean: Decimal = Decimal("0")
        self.ewma_variance: Decimal = Decimal("0")
        self.opened_at_epoch: float | None = None
        self.half_open_clean_probes: int = 0
        self.hard_cap_tripped: bool = False

    def _compute_z_score(self, spend_usd: Decimal) -> Decimal:
        """Compute Z-score of spend_usd relative to current EWMA baseline."""
        if self.sample_count < self.config.min_baseline_samples:
            return Decimal("0")
        effective_var = max(self.ewma_variance, self.config.min_variance_floor)
        std_dev = Decimal(str(math.sqrt(float(effective_var))))
        if std_dev <= Decimal("0"):
            return Decimal("0")
        return quantize_usd((spend_usd - self.ewma_mean) / std_dev)

    def _update_ewma(self, spend_usd: Decimal) -> None:
        """Update exponentially weighted moving mean and variance."""
        if self.sample_count == 0:
            self.ewma_mean = quantize_usd(spend_usd)
            self.ewma_variance = Decimal("0")
        else:
            alpha = self.config.ewma_alpha
            one_minus = Decimal("1") - alpha
            delta = spend_usd - self.ewma_mean
            self.ewma_mean = quantize_usd(self.ewma_mean + alpha * delta)
            self.ewma_variance = quantize_usd(
                one_minus * (self.ewma_variance + alpha * delta * delta)
            )
        self.sample_count += 1

    def evaluate_spend(
        self,
        spend_usd: Decimal,
        now_epoch: float,
    ) -> BreakerEvaluation:
        """Record an observed spend increment and return routing decision."""
        if spend_usd < Decimal("0"):
            raise ValueError("spend_usd cannot be negative")

        observed = quantize_usd(spend_usd)
        self.cumulative_spend_usd = quantize_usd(self.cumulative_spend_usd + observed)

        # Transition OPEN -> HALF_OPEN once cooldown expires (if not hard-cap locked)
        if (
            self.state == BreakerState.OPEN
            and not self.hard_cap_tripped
            and self.opened_at_epoch is not None
            and (now_epoch - self.opened_at_epoch) >= self.config.cooldown_seconds
        ):
            self.state = BreakerState.HALF_OPEN
            self.half_open_clean_probes = 0

        # 1. Hard budget cap takes absolute precedence
        if self.cumulative_spend_usd >= self.config.hard_budget_cap_usd:
            self.state = BreakerState.OPEN
            self.hard_cap_tripped = True
            self.opened_at_epoch = now_epoch
            return BreakerEvaluation(
                state=self.state,
                action=FallbackAction.BLOCK_REQUEST,
                reason=(
                    f"Hard budget cap {self.config.hard_budget_cap_usd} USD exceeded "
                    f"(cumulative {self.cumulative_spend_usd} USD)."
                ),
                observed_spend_usd=observed,
                cumulative_spend_usd=self.cumulative_spend_usd,
                ewma_mean_usd=self.ewma_mean,
                z_score=self._compute_z_score(observed),
                recommended_model_id=self.config.fallback_model_id,
            )

        # 2. If currently OPEN (inside cooldown), route to fallback model
        if self.state == BreakerState.OPEN:
            return BreakerEvaluation(
                state=self.state,
                action=FallbackAction.DOWNGRADE_MODEL,
                reason="Circuit breaker OPEN during anomaly cooldown; routing to fallback model.",
                observed_spend_usd=observed,
                cumulative_spend_usd=self.cumulative_spend_usd,
                ewma_mean_usd=self.ewma_mean,
                z_score=self._compute_z_score(observed),
                recommended_model_id=self.config.fallback_model_id,
            )

        # 3. Evaluate Z-score against existing baseline BEFORE polluting baseline with anomaly
        z_score = self._compute_z_score(observed)
        is_anomaly = (
            self.sample_count >= self.config.min_baseline_samples
            and z_score >= self.config.z_score_threshold
        )

        if is_anomaly:
            self.state = BreakerState.OPEN
            self.opened_at_epoch = now_epoch
            self.half_open_clean_probes = 0
            return BreakerEvaluation(
                state=self.state,
                action=FallbackAction.DOWNGRADE_MODEL,
                reason=(
                    f"Spend anomaly detected (z={z_score} >= {self.config.z_score_threshold}); "
                    f"opening circuit and downgrading model."
                ),
                observed_spend_usd=observed,
                cumulative_spend_usd=self.cumulative_spend_usd,
                ewma_mean_usd=self.ewma_mean,
                z_score=z_score,
                recommended_model_id=self.config.fallback_model_id,
            )

        # Normal observation: update EWMA baseline
        self._update_ewma(observed)

        # 4. Handle HALF_OPEN probe progression
        if self.state == BreakerState.HALF_OPEN:
            self.half_open_clean_probes += 1
            if self.half_open_clean_probes >= self.config.half_open_probe_limit:
                self.state = BreakerState.CLOSED
                self.opened_at_epoch = None
                return BreakerEvaluation(
                    state=self.state,
                    action=FallbackAction.ALLOW,
                    reason=(
                        f"Recovered to CLOSED after {self.half_open_clean_probes} "
                        f"clean HALF_OPEN probe(s)."
                    ),
                    observed_spend_usd=observed,
                    cumulative_spend_usd=self.cumulative_spend_usd,
                    ewma_mean_usd=self.ewma_mean,
                    z_score=z_score,
                    recommended_model_id=self.primary_model_id,
                )
            return BreakerEvaluation(
                state=self.state,
                action=FallbackAction.ALLOW,
                reason=(
                    f"HALF_OPEN probe {self.half_open_clean_probes}/"
                    f"{self.config.half_open_probe_limit} succeeded."
                ),
                observed_spend_usd=observed,
                cumulative_spend_usd=self.cumulative_spend_usd,
                ewma_mean_usd=self.ewma_mean,
                z_score=z_score,
                recommended_model_id=self.primary_model_id,
            )

        # 5. Soft budget warning check (still CLOSED + ALLOW, or explicit warning reason)
        soft_threshold = quantize_usd(
            self.config.hard_budget_cap_usd * self.config.soft_warning_ratio
        )
        if self.cumulative_spend_usd >= soft_threshold:
            return BreakerEvaluation(
                state=self.state,
                action=FallbackAction.ALLOW,
                reason=(
                    f"Soft budget warning: cumulative {self.cumulative_spend_usd} USD "
                    f"reached >= {soft_threshold} USD."
                ),
                observed_spend_usd=observed,
                cumulative_spend_usd=self.cumulative_spend_usd,
                ewma_mean_usd=self.ewma_mean,
                z_score=z_score,
                recommended_model_id=self.primary_model_id,
            )

        return BreakerEvaluation(
            state=self.state,
            action=FallbackAction.ALLOW,
            reason="Spend within baseline and budget guardrails.",
            observed_spend_usd=observed,
            cumulative_spend_usd=self.cumulative_spend_usd,
            ewma_mean_usd=self.ewma_mean,
            z_score=z_score,
            recommended_model_id=self.primary_model_id,
        )

    def reset_period(self) -> None:
        """Reset period cumulative spend and reopen a hard-cap-locked breaker."""
        self.cumulative_spend_usd = Decimal("0")
        self.hard_cap_tripped = False
        self.state = BreakerState.CLOSED
        self.opened_at_epoch = None
        self.half_open_clean_probes = 0


class SQLiteCostLedger:
    """Durable SQLite WAL cost attribution ledger storing exact Decimal strings."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        self._conn = sqlite3.connect(self.db_path)
        self._conn.row_factory = sqlite3.Row
        self._initialize_schema()

    def _initialize_schema(self) -> None:
        with self._conn:
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cost_ledger (
                    event_id TEXT PRIMARY KEY,
                    timestamp_utc TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    feature_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    model_id TEXT NOT NULL,
                    input_cost_usd TEXT NOT NULL,
                    output_cost_usd TEXT NOT NULL,
                    cache_write_cost_usd TEXT NOT NULL,
                    cache_read_cost_usd TEXT NOT NULL,
                    reasoning_cost_usd TEXT NOT NULL,
                    total_cost_usd TEXT NOT NULL,
                    total_tokens INTEGER NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_ledger_tenant_ts "
                "ON cost_ledger (tenant_id, timestamp_utc)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_ledger_feature_env "
                "ON cost_ledger (feature_id, environment)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_ledger_model ON cost_ledger (model_id)"
            )

    def __enter__(self) -> SQLiteCostLedger:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    def journal_mode(self) -> str:
        """Return active SQLite journal mode (e.g., 'wal' for file-backed DB)."""
        row = self._conn.execute("PRAGMA journal_mode;").fetchone()
        return str(row[0]).lower() if row else ""

    def record(self, attribution: CostAttributionRecord) -> bool:
        """Idempotently persist a CostAttributionRecord. Returns True if newly inserted."""
        with self._conn:
            cursor = self._conn.execute(
                """
                INSERT OR IGNORE INTO cost_ledger (
                    event_id, timestamp_utc, tenant_id, feature_id, environment,
                    provider, model_id, input_cost_usd, output_cost_usd,
                    cache_write_cost_usd, cache_read_cost_usd, reasoning_cost_usd,
                    total_cost_usd, total_tokens
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    attribution.event_id,
                    attribution.timestamp_utc,
                    attribution.tenant_id,
                    attribution.feature_id,
                    attribution.environment,
                    attribution.provider,
                    attribution.model_id,
                    str(attribution.input_cost_usd),
                    str(attribution.output_cost_usd),
                    str(attribution.cache_write_cost_usd),
                    str(attribution.cache_read_cost_usd),
                    str(attribution.reasoning_cost_usd),
                    str(attribution.total_cost_usd),
                    attribution.total_tokens,
                ),
            )
            return cursor.rowcount == 1

    def record_batch(self, records: Sequence[CostAttributionRecord]) -> int:
        """Atomically persist a batch of records; returns count of newly inserted rows."""
        inserted = 0
        with self._conn:
            for item in records:
                cursor = self._conn.execute(
                    """
                    INSERT OR IGNORE INTO cost_ledger (
                        event_id, timestamp_utc, tenant_id, feature_id, environment,
                        provider, model_id, input_cost_usd, output_cost_usd,
                        cache_write_cost_usd, cache_read_cost_usd, reasoning_cost_usd,
                        total_cost_usd, total_tokens
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        item.event_id,
                        item.timestamp_utc,
                        item.tenant_id,
                        item.feature_id,
                        item.environment,
                        item.provider,
                        item.model_id,
                        str(item.input_cost_usd),
                        str(item.output_cost_usd),
                        str(item.cache_write_cost_usd),
                        str(item.cache_read_cost_usd),
                        str(item.reasoning_cost_usd),
                        str(item.total_cost_usd),
                        item.total_tokens,
                    ),
                )
                inserted += cursor.rowcount
        return inserted

    def _sum_group(
        self,
        group_column: str,
        where_clauses: list[str],
        params: list[Any],
    ) -> dict[str, Decimal]:
        """Exact Decimal summation in Python to prevent SQLite REAL float rounding."""
        if group_column not in {"tenant_id", "feature_id", "model_id", "environment"}:
            raise ValueError(f"Unsupported group_column: {group_column}")
        sql = f"SELECT {group_column}, total_cost_usd FROM cost_ledger"
        if where_clauses:
            sql += " WHERE " + " AND ".join(where_clauses)
        sql += f" ORDER BY {group_column} ASC"

        totals: dict[str, Decimal] = {}
        for row in self._conn.execute(sql, params):
            key = str(row[group_column])
            totals[key] = quantize_usd(totals.get(key, Decimal("0")) + Decimal(row["total_cost_usd"]))
        return totals

    def query_by_tenant(
        self,
        *,
        start_utc: str | None = None,
        end_utc: str | None = None,
        environment: str | None = None,
    ) -> dict[str, Decimal]:
        """Return exact Decimal spend totals grouped by tenant_id."""
        clauses: list[str] = []
        params: list[Any] = []
        if start_utc is not None:
            clauses.append("timestamp_utc >= ?")
            params.append(start_utc)
        if end_utc is not None:
            clauses.append("timestamp_utc <= ?")
            params.append(end_utc)
        if environment is not None:
            clauses.append("environment = ?")
            params.append(environment)
        return self._sum_group("tenant_id", clauses, params)

    def query_by_feature(
        self,
        *,
        tenant_id: str | None = None,
        environment: str | None = None,
    ) -> dict[str, Decimal]:
        """Return exact Decimal spend totals grouped by feature_id."""
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if environment is not None:
            clauses.append("environment = ?")
            params.append(environment)
        return self._sum_group("feature_id", clauses, params)

    def query_by_model(
        self,
        *,
        environment: str | None = None,
    ) -> dict[str, Decimal]:
        """Return exact Decimal spend totals grouped by model_id."""
        clauses: list[str] = []
        params: list[Any] = []
        if environment is not None:
            clauses.append("environment = ?")
            params.append(environment)
        return self._sum_group("model_id", clauses, params)

    def total_spend_usd(
        self,
        *,
        tenant_id: str | None = None,
        environment: str | None = None,
    ) -> Decimal:
        """Return exact Decimal grand total spend matching optional filters."""
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if environment is not None:
            clauses.append("environment = ?")
            params.append(environment)
        sql = "SELECT total_cost_usd FROM cost_ledger"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        running = Decimal("0")
        for row in self._conn.execute(sql, params):
            running += Decimal(row["total_cost_usd"])
        return quantize_usd(running)

    def generate_chargeback_csv(
        self,
        *,
        start_utc: str | None = None,
        end_utc: str | None = None,
        output_path: Path | str | None = None,
    ) -> str:
        """Generate a tenant chargeback CSV report (and optionally write to disk)."""
        totals = self.query_by_tenant(start_utc=start_utc, end_utc=end_utc)
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(["tenant_id", "exact_spend_usd", "invoice_rounded_usd"])
        for tenant_id in sorted(totals):
            exact = totals[tenant_id]
            writer.writerow([tenant_id, f"{exact:.8f}", f"{quantize_cents(exact):.2f}"])
        csv_text = buffer.getvalue()
        if output_path is not None:
            Path(output_path).write_text(csv_text, encoding="utf-8")
        return csv_text

    def export_audit_jsonl(self, output_path: Path | str) -> int:
        """Export every ledger row in deterministic order as newline-delimited JSON."""
        rows = self._conn.execute(
            "SELECT * FROM cost_ledger ORDER BY timestamp_utc ASC, event_id ASC"
        ).fetchall()
        lines = [json.dumps(dict(row), sort_keys=True) for row in rows]
        Path(output_path).write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        return len(lines)
